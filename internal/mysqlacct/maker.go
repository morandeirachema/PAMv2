package mysqlacct

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditfmt"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/store"
)

// The trail's words for an account's life, the same at both doors.
const (
	// ActionCreate is written before the account is made, and refuses the
	// making when it cannot be: an account nobody can account for is not made.
	ActionCreate = "db.account.create"
	// ActionCreateFailed is a making that did not finish (a finding).
	ActionCreateFailed = "db.account.create_failed"
	// ActionRefused is a template that holds what no such account may (a
	// finding): the session or call is refused and the account dropped.
	ActionRefused = "db.account.refused"
	// ActionDrop is an account dropped, at its end or by the sweep.
	ActionDrop = "db.account.drop"
	// ActionDropFailed is an account a drop did not remove (a finding, and an
	// alert): its record stays, and the sweep drops it again.
	ActionDropFailed = "db.account.drop_failed"
)

const (
	// Beat is how often a session or call that holds an account says so.
	Beat = time.Minute
	// Lease is how long the sweep leaves an account whose holder has not
	// beaten: five beats missed, so a session alive on any replica, whose
	// beat is late by seconds, is never taken for a dead one.
	Lease = 5 * time.Minute
	// Retry is how often the sweep tries one account again.
	Retry = 5 * time.Minute
	// SayAt is the sweep's attempt whose failure it records and alerts: the
	// session's own drop said the first; one the sweep cannot drop either is
	// said once more, for a human to drop.
	SayAt = 3
)

var timeNow = time.Now

// ErrMoved is a recorded account whose target now names another server than
// the one it was made on: the sweep drops nothing (a DROP USER IF EXISTS on
// the new server would pass for a drop), and says so at once, for a human
// to drop it where it was made.
var ErrMoved = errors.New("the target has moved since the account was made")

// Maker makes and drops accounts for one door, and records both.
type Maker struct {
	// Record is where every account is recorded before it is made.
	Record store.MySQLAccountStore
	// Audit writes a row of the trail; the row of a making must land, or the
	// account is not made.
	Audit func(ctx context.Context, actor, action, detail string) error
	// Alert tells the operator (nil tells nobody).
	Alert func(ctx context.Context, actor, action, detail string)
	Log   *slog.Logger
	// Timeout bounds each administrative session; 0 is ten seconds.
	Timeout time.Duration
	// Beat is how often a held account is beaten; 0 is Beat.
	Beat time.Duration
}

// Request is what one account is made for.
type Request struct {
	// Addr is the target, host:port; TLS verifies it (nil trusts any
	// certificate, as the door's own leg does).
	Addr string
	TLS  *tls.Config
	// TLSMode says what TLS verifies (store.TLSAny, TLSUpstream,
	// TLSSystemRoots, TLSTargetCA): recorded, so the sweep never signs in
	// with this login under weaker verification than the door did.
	TLSMode string
	// TargetID and Target name it on record.
	TargetID int64
	Target   string
	// CredentialID and User are the administrative login; Secret opens its
	// password, at the making and again at the drop, so it is not held in
	// between.
	CredentialID int64
	User         string
	Secret       func(ctx context.Context) (string, error)
	// Template is the role the account is made with.
	Template string
	// ID is the session's or the call's id, the account's name after the
	// prefix; Holder says which ("session:<id>", "call:<id>").
	ID     string
	Holder string
	// Actor is the person or agent the account is made for; Via is the door.
	Actor string
	Via   string
}

// Made is an account made, held until Drop.
type Made struct {
	Account
	// Password is the account's, for the one sign-in as it.
	Password string
	req      Request
	row      int64
	stop     context.CancelFunc
	beating  chan struct{}
	once     sync.Once
}

func (m *Maker) timeout() time.Duration {
	if m.Timeout > 0 {
		return m.Timeout
	}
	return 10 * time.Second
}

func (m *Maker) admin(ctx context.Context, req Request) (*Admin, error) {
	secret, err := req.Secret(ctx)
	if err != nil {
		return nil, errors.New("the administrative login cannot be opened")
	}
	return OpenAdmin(ctx, mysqlwire.DialConfig{Addr: req.Addr, User: req.User, Password: secret, TLS: req.TLS, Timeout: m.timeout()})
}

func detail(req Request, a Account) string {
	return fmt.Sprintf("target:%s account:%s host:%s template:%s for:%s via:%s",
		auditfmt.Field(req.Target, 64), a.Name, auditfmt.Field(a.Host, 64), a.Template, req.Holder, req.Via)
}

func (m *Maker) alert(ctx context.Context, actor, action, d string) {
	if m.Alert != nil {
		m.Alert(ctx, actor, action, d)
	}
}

func (m *Maker) logf(msg string, args ...any) {
	if m.Log != nil {
		m.Log.Warn(msg, args...)
	}
}

// Make makes the account of req: it signs in as the administrative login,
// reads where the server sees it from, records the account and writes its
// row of the trail, and only then makes it and grants it the template. A
// making that fails part way drops whatever it made.
func (m *Maker) Make(ctx context.Context, req Request) (*Made, error) {
	acct := Account{Name: Name(req.ID), Template: req.Template}
	fail := func(err error) (*Made, error) {
		_ = m.Audit(ctx, req.Actor, ActionCreateFailed, detail(req, acct)+" reason:"+auditfmt.Field(err.Error(), 200))
		return nil, err
	}
	switch {
	case acct.Name == "":
		return fail(errors.New("mysqlacct: the id an account is named after is not one PAMv2 made"))
	case !ValidTemplate(req.Template):
		return fail(errors.New("mysqlacct: the credential names no template an account may be made with"))
	case m.Record == nil:
		return fail(errors.New("mysqlacct: no record of the accounts made; none is made"))
	}
	admin, err := m.admin(ctx, req)
	if err != nil {
		return fail(err)
	}
	defer admin.Close()
	if acct.Host, err = admin.SeenAs(); err != nil {
		return fail(err)
	}
	row := &store.MySQLAccount{TargetID: req.TargetID, Target: req.Target, CredentialID: req.CredentialID, Account: acct.Name,
		Host: acct.Host, Template: acct.Template, Addr: req.Addr, TLS: req.TLSMode, Holder: req.Holder, Actor: req.Actor}
	if err := m.Record.AddMySQLAccount(ctx, row); err != nil {
		return fail(errors.New("mysqlacct: the account cannot be recorded, so it is not made"))
	}
	if err := m.Audit(ctx, req.Actor, ActionCreate, detail(req, acct)); err != nil {
		_ = m.Record.DeleteMySQLAccount(context.WithoutCancel(ctx), row.ID)
		return nil, errors.New("mysqlacct: the audit trail is unavailable, so the account is not made")
	}
	made := &Made{Account: acct, Password: NewPassword(), req: req, row: row.ID}
	if err := admin.Create(acct, made.Password); err != nil {
		// Half a making (the account made, its grant refused) leaves the
		// account there: drop whatever is.
		m.dropWith(context.WithoutCancel(ctx), admin, made)
		return fail(err)
	}
	beat := m.Beat
	if beat <= 0 {
		beat = Beat
	}
	bctx, stop := context.WithCancel(context.WithoutCancel(ctx))
	made.stop, made.beating = stop, make(chan struct{})
	go func() {
		defer close(made.beating)
		t := time.NewTicker(beat)
		defer t.Stop()
		for {
			select {
			case <-bctx.Done():
				return
			case now := <-t.C:
				if err := m.Record.TouchMySQLAccount(bctx, made.row, now); err != nil {
					m.logf("a held account's beat was not recorded", "account", acct.Name, "err", err)
				}
			}
		}
	}()
	return made, nil
}

// Ready readies a session signed in as made (Activate), and records a
// template refused for what it holds.
func (m *Maker) Ready(ctx context.Context, made *Made, cl *mysqlwire.Client, database string) error {
	err := Activate(cl, made.Account, database)
	var refused *RefusedError
	if errors.As(err, &refused) {
		d := detail(made.req, made.Account) + " holds:" + auditfmt.Field(refused.What, 120)
		_ = m.Audit(ctx, made.req.Actor, ActionRefused, d)
		m.alert(ctx, made.req.Actor, ActionRefused, d)
	}
	return err
}

// Drop drops made, once, whatever happened: called when the session or the
// call ends, after its own connection is closed. A drop that fails is on
// record and alerted, and its row is kept for the sweep.
func (m *Maker) Drop(ctx context.Context, made *Made) {
	if made == nil {
		return
	}
	made.once.Do(func() {
		if made.stop != nil {
			made.stop()
			<-made.beating
		}
		made.Password = ""
		admin, err := m.admin(ctx, made.req)
		if err != nil {
			m.dropFailed(ctx, made, err)
			return
		}
		defer admin.Close()
		m.dropWith(ctx, admin, made)
	})
}

func (m *Maker) dropWith(ctx context.Context, admin *Admin, made *Made) {
	if made.Host == "" {
		return
	}
	if err := admin.Drop(made.Account); err != nil {
		m.dropFailed(ctx, made, err)
		return
	}
	if err := m.Audit(ctx, made.req.Actor, ActionDrop, detail(made.req, made.Account)); err != nil {
		m.logf("an account's drop was not recorded in the trail", "account", made.Name, "err", err)
	}
	if err := m.Record.DeleteMySQLAccount(ctx, made.row); err != nil && !errors.Is(err, store.ErrNotFound) {
		m.logf("a dropped account's record was not deleted; the sweep will find it gone", "account", made.Name, "err", err)
	}
}

func (m *Maker) dropFailed(ctx context.Context, made *Made, err error) {
	d := detail(made.req, made.Account) + " reason:" + auditfmt.Field(err.Error(), 200)
	_ = m.Audit(ctx, made.req.Actor, ActionDropFailed, d)
	m.alert(ctx, made.req.Actor, ActionDropFailed, d+"; the sweep drops it again")
	if err := m.Record.NoteMySQLAccountFailed(ctx, made.row, timeNow(), err.Error()); err != nil {
		m.logf("an account's failed drop was not noted; the sweep still finds its record", "account", made.Name, "err", err)
	}
}

// Sweep drops the accounts recorded that nobody alive holds: a row nobody
// has beaten for a Lease, at most once a Retry each. It is the server's, on
// one replica at a time; open gives the administrative login that made a
// row's account (its target, its credential, opened), or why it cannot. It
// returns how many it dropped.
//
// Only the record is swept, never the server's list of accounts: the record
// is written before an account is made, so it holds every one PAMv2 made,
// and reading the server's list would need the administrative login to read
// the mysql schema, every account's password hash with it. An account named
// pam_… that PAMv2 did not record is not PAMv2's to drop.
func (m *Maker) Sweep(ctx context.Context, now time.Time, open func(ctx context.Context, row store.MySQLAccount) (mysqlwire.DialConfig, error)) (int, error) {
	if m.Record == nil {
		return 0, nil
	}
	rows, err := m.Record.ListMySQLAccounts(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if now.Sub(r.SeenAt) < Lease {
			continue // its session or call beat lately, on this replica or another
		}
		if r.TriedAt != nil && now.Sub(*r.TriedAt) < Retry {
			continue
		}
		acct := Account{Name: r.Account, Host: r.Host, Template: r.Template}
		req := Request{Target: r.Target, Holder: r.Holder, Via: "sweep"}
		err := m.sweepOne(ctx, r, acct, open)
		if err != nil {
			if nerr := m.Record.NoteMySQLAccountFailed(ctx, r.ID, now, err.Error()); nerr != nil {
				m.logf("an account's failed drop was not noted", "account", r.Account, "err", nerr)
			}
			m.logf("a left-behind account was not dropped", "account", r.Account, "attempts", r.Attempts+1, "err", err)
			if r.Attempts+1 == SayAt || (errors.Is(err, ErrMoved) && r.Attempts == 0) {
				d := detail(req, acct) + fmt.Sprintf(" attempts:%d reason:%s", r.Attempts+1, auditfmt.Field(err.Error(), 200))
				_ = m.Audit(ctx, "system", ActionDropFailed, d)
				m.alert(ctx, "system", ActionDropFailed, d+"; the sweep keeps trying")
			}
			continue
		}
		_ = m.Audit(ctx, "system", ActionDrop, detail(req, acct)+fmt.Sprintf(" attempts:%d", r.Attempts+1))
		if err := m.Record.DeleteMySQLAccount(ctx, r.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			m.logf("a swept account's record was not deleted", "account", r.Account, "err", err)
		}
		n++
	}
	return n, nil
}

func (m *Maker) sweepOne(ctx context.Context, r store.MySQLAccount, acct Account, open func(ctx context.Context, row store.MySQLAccount) (mysqlwire.DialConfig, error)) error {
	if !ValidName(acct.Name) || !ValidHost(acct.Host) {
		return errors.New("the record names no account PAMv2 makes")
	}
	cfg, err := open(ctx, r)
	if err != nil {
		return err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = m.timeout()
	}
	admin, err := OpenAdmin(ctx, cfg)
	if err != nil {
		return err
	}
	defer admin.Close()
	return admin.Drop(acct)
}
