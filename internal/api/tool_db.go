package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/broker"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// dbQueryTool runs one SQL statement on a granted postgres target with the
// vaulted role credential injected just in time. Same order as ssh_exec: grant →
// deny list → credential → decrypt → connect. `mode` defaults to read_only, which
// the SERVER enforces (a READ ONLY transaction), so policy can allow reads and
// park `read_write` for a human without parsing SQL.
type dbQueryTool struct{ s *Server }

func (t *dbQueryTool) Name() string { return "db_query" }
func (t *dbQueryTool) Description() string {
	return "Run one SQL statement on a granted postgres target. mode is read_only (default; the server refuses writes) " +
		"or read_write. PAMvMCP authenticates with the vaulted role; the agent receives columns, rows, row_count, truncated or command."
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
	if target.Kind != store.TargetKindPostgres {
		return broker.Result{}, fmt.Errorf("target %s is not a postgres target", target.Name)
	}
	// The same deny list that guards ssh commands guards SQL: one policy for
	// every discrete command path.
	if pattern, blocked := t.s.Guard().Blocked(sql); blocked {
		t.s.audit(ctx, p.Name, store.ActionCommandBlocked, fmt.Sprintf("target:%s tool:db_query pattern:%s command:%s",
			broker.Field(target.Name, 64), broker.Field(pattern, 80), broker.Field(sql, 160)))
		t.s.alert(ctx, store.ActionCommandBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s", p.Name, target.Name, sql))
		return broker.Result{}, errors.New("statement blocked by the deny list")
	}
	cred, err := t.pickCredential(ctx, target.ID, username)
	if err != nil {
		return broker.Result{}, err
	}
	secret, err := t.s.vault.Decrypt(ctx, cred.SecretEnc, store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		return broker.Result{}, errors.New("credential cannot be opened")
	}
	broker.MarkOpened(ctx, secret) // scrubbed from the rows, whatever the query selects (Phase 21)
	res, err := t.s.opts.DB.Query(ctx, target.Host, target.Port, target.Database, cred.Username, secret, sql, readOnly)
	if err != nil {
		return broker.Result{}, err
	}
	data := map[string]any{"target": target.Name, "database": target.Database, "username": cred.Username, "mode": modeName(readOnly),
		"row_count": res.RowCount, "truncated": res.Truncated}
	if res.Columns != nil {
		data["columns"], data["rows"] = res.Columns, res.Rows
	}
	if res.Command != "" {
		data["command"] = res.Command
	}
	return broker.Result{Data: data}, nil
}

func modeName(readOnly bool) string {
	if readOnly {
		return "read_only"
	}
	return "read_write"
}

func (t *dbQueryTool) pickCredential(ctx context.Context, targetID int64, username string) (*store.Credential, error) {
	creds, err := t.s.store.ListCredentials(ctx, targetID)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	var out []store.Credential
	for _, c := range creds {
		if c.Kind == store.CredPassword && (username == "" || c.Username == username) {
			out = append(out, c)
		}
	}
	switch {
	case len(out) == 0 && username != "":
		return nil, fmt.Errorf("no credential for username %q on this target", username)
	case len(out) == 0:
		return nil, errors.New("target has no password credential")
	case len(out) > 1:
		return nil, errors.New("target has several credentials; name one with the username argument")
	}
	return &out[0], nil
}
