package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/mssqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// dbQueryTool runs one SQL statement on a granted postgres, mssql or mysql target
// with the vaulted credential injected just in time. Same order as ssh_exec:
// grant → deny list → credential → decrypt → connect. `mode` defaults to
// read_only, which the SERVER enforces (on postgres a READ ONLY transaction; on
// SQL Server, Phase 42, the credential's read-only user, impersonated before
// the statement is even compiled), so policy can allow reads and park
// `read_write` for a human without parsing SQL. With an ephemeral_role
// credential (Phase 35) the vaulted login only mints a role for the call, and
// the statement runs as that role. Every connection carries
// `pamvmcp:<agent>:<call id>` as its application name.
type dbQueryTool struct{ s *Server }

func (t *dbQueryTool) Name() string { return "db_query" }
func (t *dbQueryTool) Description() string {
	return "Run one SQL statement on a granted postgres, mssql or mysql target. mode is read_only (default; the server refuses writes) " +
		"or read_write. PAMv2 authenticates with the vaulted role or login, or runs it as a role created for this call and dropped after; " +
		"on SQL Server a read_only statement runs as the credential's read-only user and must be one SELECT, a read_write one a single " +
		"SELECT, SELECT INTO, INSERT, UPDATE, DELETE or MERGE, as the server's own parse counts them; " +
		"the agent receives columns, rows, row_count, truncated or command."
}
func (t *dbQueryTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "sql": "string", "mode": "string?", "username": "string?"}
}
func (t *dbQueryTool) Capability() auth.Capability { return auth.CapCallTool }

func (t *dbQueryTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	name, _ := args["target"].(string)
	sql, _ := args["sql"].(string)
	mode, _ := args["mode"].(string)
	username, _ := args["username"].(string)
	readOnly := true
	switch mode {
	case "", "read_only":
	case "read_write":
		readOnly = false
	default:
		return broker.Result{}, errors.New("mode must be read_only or read_write")
	}
	target, err := t.s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return broker.Result{}, err
	}
	if target.Kind != store.TargetKindPostgres && target.Kind != store.TargetKindMSSQL && target.Kind != store.TargetKindMySQL {
		return broker.Result{}, fmt.Errorf("target %s is not a postgres, mssql or mysql target", target.Name)
	}
	// The same deny list that guards ssh commands guards SQL: one policy for
	// every discrete command path.
	// With the server's allow-list (PAMv2's Phase 10, finding DL) a statement
	// must also be on it, as on the server's database proxies.
	if pattern, blocked := cmdguard.Check(t.s.Guard(), t.s.opts.AllowGuard, sql); blocked {
		t.s.audit(ctx, p.Name, store.ActionCommandBlocked, fmt.Sprintf("target:%s tool:db_query pattern:%s command:%s",
			broker.Field(target.Name, 64), broker.Field(pattern, 80), broker.Field(sql, 160)))
		t.s.alert(ctx, store.ActionCommandBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s", p.Name, target.Name, sql))
		if pattern == cmdguard.NotAllowed {
			return broker.Result{}, errors.New("statement not on the allow list")
		}
		return broker.Result{}, errors.New("statement blocked by the deny list")
	}
	cred, err := t.pickCredential(ctx, p.Name, target, username)
	if err != nil {
		return broker.Result{}, err
	}
	// What needs no connection is refused before anything is opened or, for an
	// ephemeral credential, created on the server.
	precheck := dbexec.Precheck
	switch target.Kind {
	case store.TargetKindMSSQL:
		precheck = mssqlexec.Precheck
	case store.TargetKindMySQL:
		// read_only's rule too, so a call's account is not made for a
		// statement refused without one (PAMv2's Phase 34).
		precheck = func(sql string) error { return mysqlexec.Refused(sql, readOnly) }
	}
	if err := precheck(sql); err != nil {
		return broker.Result{}, err
	}
	secret, err := t.s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		return broker.Result{}, errors.New("credential cannot be opened")
	}
	broker.MarkOpened(ctx, secret) // scrubbed from the rows, whatever the query selects (Phase 21)
	leg := dbexec.Leg{Host: target.Host, Port: target.Port, Database: target.Database, User: cred.Username, Secret: secret,
		App: dbexec.AppName(p.Name, broker.CallIDOf(ctx))}
	data := map[string]any{"target": target.Name, "database": target.Database, "username": cred.Username, "mode": modeName(readOnly)}
	var res dbexec.Result
	if target.Kind == store.TargetKindMySQL && cred.Kind == store.CredEphemeralRole {
		res, err = t.runMySQLEphemeral(ctx, p.Name, target, cred, sql, readOnly, data)
	} else if target.Kind == store.TargetKindMySQL {
		// PAMv2's Phase 29: the server's read-only transaction holds read_only.
		res, err = t.s.opts.MySQL.Query(ctx, mysqlexec.Leg{Host: target.Host, Port: target.Port, Database: target.Database,
			User: cred.Username, Secret: secret, CA: []byte(target.CA)}, sql, readOnly)
	} else if target.Kind == store.TargetKindMSSQL && cred.Kind == store.CredEphemeralRole {
		res, err = t.runMSSQLEphemeral(ctx, p.Name, target, cred, mssqlexec.Leg{Host: target.Host, Port: target.Port, Database: target.Database,
			User: cred.Username, Secret: secret, CA: []byte(target.CA), App: leg.App}, sql, readOnly, data)
	} else if target.Kind == store.TargetKindMSSQL {
		res, err = t.s.opts.MSSQL.Query(ctx, mssqlexec.Leg{Host: target.Host, Port: target.Port, Database: target.Database,
			User: cred.Username, Secret: secret, ReadAs: cred.Template, CA: []byte(target.CA), App: leg.App}, sql, readOnly)
		if readOnly {
			data["run_as"] = cred.Template
		}
	} else if cred.Kind == store.CredEphemeralRole {
		res, err = t.runEphemeral(ctx, p.Name, target, cred, leg, sql, readOnly, data)
	} else {
		res, err = t.s.opts.DB.QueryLeg(ctx, leg, sql, readOnly)
	}
	if err != nil {
		return broker.Result{}, err
	}
	data["row_count"], data["truncated"] = res.RowCount, res.Truncated
	if res.Columns != nil {
		data["columns"], data["rows"] = res.Columns, res.Rows
	}
	if res.Command != "" {
		data["command"] = res.Command
	}
	return broker.Result{Data: data}, nil
}

// newRolePassword makes a minted role's password; a variable only so a test
// can know it and prove it never leaves the call.
var newRolePassword = dbexec.NewRolePassword

// runEphemeral runs the statement as a role minted for this call alone (Phase
// 35): the administrative login creates `pam_<call id>` in the credential's
// template, the statement runs as it, and the role is dropped whatever the
// statement did. Both passwords are marked opened. A drop that fails cannot
// un-run the call: it is recorded under `system` and alerted, and the role's
// VALID UNTIL still ends its logins with the call's window.
func (t *dbQueryTool) runEphemeral(ctx context.Context, agent string, target *store.Target, cred *store.Credential, admin dbexec.Leg, sql string, readOnly bool, data map[string]any) (dbexec.Result, error) {
	db := t.s.opts.DB
	call := broker.CallIDOf(ctx)
	e := dbexec.Ephemeral{Admin: admin, Template: cred.Template, Role: dbexec.RoleName(call), Password: newRolePassword()}
	broker.MarkOpened(ctx, e.Password)
	until, err := db.CreateRole(ctx, e)
	if err != nil {
		return dbexec.Result{}, err
	}
	defer func() {
		if err := db.DropRole(ctx, e); err != nil {
			detail := fmt.Sprintf("target:%s role:%s template:%s call:%s agent:%s valid_until:%s reason:%s",
				broker.Field(target.Name, 64), e.Role, broker.Field(cred.Template, 64), call, broker.Field(agent, 64),
				until.Format(time.RFC3339), broker.Field(err.Error(), 200))
			t.s.audit(ctx, "system", store.ActionDBRoleDropFailed, detail)
			t.s.alert(ctx, store.ActionDBRoleDropFailed, "system", detail)
		}
	}()
	data["username"], data["template"], data["valid_until"] = e.Role, cred.Template, until.Format(time.RFC3339)
	leg := admin
	leg.User, leg.Secret = e.Role, e.Password
	return db.QueryLeg(ctx, leg, sql, readOnly)
}

// newLoginPassword makes a minted SQL Server login's password; a variable
// only so a test can know it and prove it never leaves the call.
var newLoginPassword = mssqlexec.NewLoginPassword

// runMSSQLEphemeral runs the statement as a SQL Server login minted for this
// call alone (Phase 60), in the credential's template role. The login is
// recorded as a pending drop before it is created, so neither a failed drop
// nor a crash can leave it unrecorded; the row is deleted once the login is
// dropped, and a drop that fails is recorded, alerted, and retried by
// SweepPendingDrops. A login that cannot be recorded is not created.
func (t *dbQueryTool) runMSSQLEphemeral(ctx context.Context, agent string, target *store.Target, cred *store.Credential, admin mssqlexec.Leg, sql string, readOnly bool, data map[string]any) (dbexec.Result, error) {
	call := broker.CallIDOf(ctx)
	e := mssqlexec.Ephemeral{Admin: admin, Template: cred.Template, Login: mssqlexec.LoginName(call), Password: newLoginPassword()}
	broker.MarkOpened(ctx, e.Password)
	pending := &store.PendingDrop{TargetID: target.ID, CredentialID: cred.ID, Login: e.Login, CallID: call}
	if err := t.s.store.AddPendingDrop(ctx, pending); err != nil {
		return dbexec.Result{}, errors.New("the login this call would mint cannot be recorded; call refused")
	}
	if err := t.s.opts.MSSQL.CreateLogin(ctx, e); err != nil {
		// Half a creation may have made the login: drop whatever is there,
		// and keep the record unless that succeeds (gap G70).
		t.dropMinted(context.WithoutCancel(ctx), agent, target, cred, e, pending)
		return dbexec.Result{}, err
	}
	defer t.dropMinted(context.WithoutCancel(ctx), agent, target, cred, e, pending)
	data["username"], data["template"] = e.Login, cred.Template
	leg := admin
	leg.User, leg.Secret, leg.Minted = e.Login, e.Password, true
	return t.s.opts.MSSQL.Query(ctx, leg, sql, readOnly)
}

// runMySQLEphemeral runs the statement as a MySQL account made for this call
// alone (PAMv2's Phase 34), with the credential's template: the
// administrative login makes 'pam_<call id>'@'<host>', recorded in the
// server's store and the trail before it is made (mysqlacct.Maker); the
// statement runs as it, its role set and its grants checked before anything
// else; and it is dropped whatever the statement did. A drop that fails is a
// finding and an alert, and pam-server's sweep drops it again. Both passwords
// are marked opened.
func (t *dbQueryTool) runMySQLEphemeral(ctx context.Context, agent string, target *store.Target, cred *store.Credential, sql string, readOnly bool, data map[string]any) (dbexec.Result, error) {
	if t.s.opts.MySQLAccounts == nil {
		return dbexec.Result{}, errors.New("an account made per call needs pam-server's record of the accounts it makes; call refused")
	}
	// The account is PAMv2's: a statement that would change it, its password
	// above all, is refused before it is made (the review of Phase 34).
	if mysqlacct.ChangesAccount(sql) {
		return dbexec.Result{}, errors.New("a call's account is PAMv2's: a statement that changes an account is refused")
	}
	tcfg, err := t.s.opts.MySQL.TLSFor(target.Host, []byte(target.CA))
	if err != nil {
		return dbexec.Result{}, err
	}
	tlsMode := serverstore.TLSAny
	switch {
	case target.CA != "":
		tlsMode = serverstore.TLSTargetCA
	case tcfg != nil:
		tlsMode = serverstore.TLSSystemRoots
	}
	maker := &mysqlacct.Maker{Record: t.s.opts.MySQLAccounts, Audit: t.s.mustAudit, Log: t.s.log, Timeout: t.s.opts.MySQL.Timeout,
		Alert: func(ctx context.Context, actor, action, detail string) { t.s.alert(ctx, action, actor, detail) }}
	call := broker.CallIDOf(ctx)
	made, err := maker.Make(ctx, mysqlacct.Request{Addr: mysqlwire.Addr(target.Host, target.Port), TLS: tcfg, TLSMode: tlsMode,
		TargetID: target.ID, Target: target.Name, CredentialID: cred.ID, User: cred.Username,
		Secret: func(ctx context.Context) (string, error) {
			return t.s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(cred))
		},
		Template: cred.Template, ID: call, Holder: "call:" + call, Actor: agent, Via: "db_query"})
	if err != nil {
		return dbexec.Result{}, err
	}
	broker.MarkOpened(ctx, made.Password)
	defer maker.Drop(context.WithoutCancel(ctx), made)
	data["username"], data["template"] = made.Name, cred.Template
	return t.s.opts.MySQL.Query(ctx, mysqlexec.Leg{Host: target.Host, Port: target.Port, Database: target.Database,
		User: made.Name, Secret: made.Password, CA: []byte(target.CA),
		Ready: func(cl *mysqlwire.Client) error { return maker.Ready(ctx, made, cl, target.Database) }}, sql, readOnly)
}

// dropMinted drops a call's login and forgets its record; a drop that fails
// is recorded, alerted, and left to the sweep with its record kept.
func (t *dbQueryTool) dropMinted(ctx context.Context, agent string, target *store.Target, cred *store.Credential, e mssqlexec.Ephemeral, pending *store.PendingDrop) {
	if err := t.s.opts.MSSQL.DropLogin(ctx, e); err != nil {
		detail := fmt.Sprintf("target:%s login:%s template:%s call:%s agent:%s reason:%s",
			broker.Field(target.Name, 64), e.Login, broker.Field(cred.Template, 64), pending.CallID, broker.Field(agent, 64), broker.Field(err.Error(), 200))
		t.s.audit(ctx, "system", store.ActionDBRoleDropFailed, detail)
		t.s.alert(ctx, store.ActionDBRoleDropFailed, "system", detail+"; a sweep drops it again")
		if err := t.s.store.NotePendingDropFailed(ctx, pending.ID, err.Error()); err != nil {
			t.s.log.Error("pending drop not updated; the sweep still finds it", "login", e.Login, "err", err)
		}
		return
	}
	t.s.forgetPending(ctx, pending)
}

func modeName(readOnly bool) string {
	if readOnly {
		return "read_only"
	}
	return "read_write"
}

func (t *dbQueryTool) pickCredential(ctx context.Context, agent string, target *store.Target, username string) (*store.Credential, error) {
	creds, err := t.s.usableCredentials(ctx, agent, target)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	// `username` names the privileges the statement runs with: a password
	// row's role, or an ephemeral row's template (the administrative role
	// behind it is an operator's detail, not the agent's choice).
	var out []store.Credential
	for _, c := range creds {
		switch c.Kind {
		case store.CredPassword:
			if username == "" || c.Username == username {
				out = append(out, c)
			}
		case store.CredEphemeralRole:
			if username == "" || c.Template == username {
				out = append(out, c)
			}
		}
	}
	switch {
	case len(out) == 0 && username != "":
		return nil, fmt.Errorf("no credential for username %q on this target", username)
	case len(out) == 0:
		return nil, errors.New("target has no password or ephemeral_role credential")
	case len(out) > 1:
		return nil, errors.New("target has several credentials; name one with the username argument")
	}
	return &out[0], nil
}
