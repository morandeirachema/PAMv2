package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s/k8stest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec/mssqltest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 60 — no standing credential for Kubernetes or SQL Server.

const mintingToken = "minting-token-value-42"

// mintingCluster is k8sCluster with a minting service account: its token may
// create tokens for payments/api-reader and do nothing else. The cluster's
// clock is the test's.
func mintingCluster(t *testing.T) (*k8stest.Server, *time.Time, *sync.Mutex) {
	t.Helper()
	srv := k8sCluster(t)
	srv.AllowMinting(mintingToken, "payments/api-reader")
	now, mu := time.Now().UTC(), &sync.Mutex{}
	srv.SetNow(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	return srv, &now, mu
}

// tokenRequestTarget creates prod-cluster with a k8s_token_request credential
// and bot's grant on payments, and returns the target's id.
func tokenRequestTarget(t *testing.T, h *mcpHarness, srv *k8stest.Server) int {
	t.Helper()
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prod-cluster", "kind": "k8s", "url": srv.URL, "ca": string(srv.CA())}, &tgt), 201)
	id := int(tgt["id"].(float64))
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	for _, bad := range []map[string]any{
		{"kind": "k8s_token_request", "username": "pamvmcp-minter", "secret": mintingToken},
		{"kind": "k8s_token_request", "username": "pamvmcp-minter", "template": "api-reader", "secret": mintingToken},
		{"kind": "k8s_token_request", "username": "pamvmcp-minter", "template": "Payments/api-reader", "secret": mintingToken},
		{"kind": "k8s_token_request", "username": "pamvmcp-minter", "template": "payments/", "secret": mintingToken},
	} {
		h.want(h.do("POST", creds, adminKey, bad, nil), 400)
	}
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "k8s_token_request", "username": "pamvmcp-minter", "template": "payments/api-reader", "secret": mintingToken}, &cred), 201)
	if cred["template"] != "payments/api-reader" || strings.Contains(fmt.Sprint(cred), mintingToken) {
		t.Fatalf("credential: %v", cred)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot", "namespaces": []string{"payments"}}, nil), 201)
	return id
}

// TestKubernetesTokenPerCall: a k8s_token_request credential's token only
// mints. Each call runs on a token TokenRequest minted for it, for the API's
// shortest life, recorded before it is used, scrubbed from what comes back
// and refused by the cluster after its life; the minting token reaches no
// call, and the cluster refuses it for anything but minting.
func TestKubernetesTokenPerCall(t *testing.T) {
	srv, now, mu := mintingCluster(t)
	h := newMCPHarnessWith(t, k8sPolicy, func(o *api.Options) { o.K8sTools = k8s.ToolConfig{Timeout: 5 * time.Second, MaxBytes: 8192} })
	tokenRequestTarget(t, h, srv)
	sid := h.initialize(h.botKey)
	get := func(args map[string]any) map[string]any {
		t.Helper()
		base := map[string]any{"target": "prod-cluster", "namespace": "payments", "kind": "pods"}
		for k, v := range args {
			base[k] = v
		}
		return callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "k8s_get", "arguments": base}))
	}
	first := get(nil)
	if first["status"] != "executed" {
		t.Fatalf("k8s_get on a minted token: %v", first)
	}
	// What the cluster sends back is scrubbed of the token it was read with.
	srv.SetLog("payments", "worker-1", "echo", "authenticated with {{bearer}}\n")
	logs := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "k8s_logs", "arguments": map[string]any{"target": "prod-cluster", "namespace": "payments", "pod": "worker-1", "container": "echo"}}))
	if logs["status"] != "executed" || logs["redactions"] == nil || strings.Contains(fmt.Sprint(logs), "minted-") {
		t.Fatalf("a log echoing the minted token: %v", logs)
	}
	// Named by the service account it runs as; never by the minter.
	if res := get(map[string]any{"username": "payments/api-reader"}); res["status"] != "executed" {
		t.Fatalf("named by its service account: %v", res)
	}
	if res := get(map[string]any{"username": "pamvmcp-minter"}); res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "no token for service account") {
		t.Fatalf("named by its minter: %v", res)
	}

	// One token per call, for ten minutes, for the named service account.
	minted := srv.Minted()
	if len(minted) != 3 || minted[0].Token == minted[1].Token {
		t.Fatalf("%d tokens minted for three calls", len(minted))
	}
	for _, m := range minted {
		if m.ServiceAccount != "payments/api-reader" || m.Seconds != k8s.MinTokenSeconds {
			t.Fatalf("minted %+v", m)
		}
	}
	// The minting token asked for tokens and nothing else; each call ran on
	// a minted one.
	for _, r := range srv.Requests() {
		switch {
		case r.Auth == "Bearer "+mintingToken && !(r.Method == "POST" && r.Path == "/api/v1/namespaces/payments/serviceaccounts/api-reader/token"):
			t.Fatalf("the minting token reached a call: %s %s", r.Method, r.Path)
		case r.Method == "GET" && r.Auth != "Bearer "+minted[0].Token && r.Auth != "Bearer "+minted[1].Token && r.Auth != "Bearer "+minted[2].Token:
			t.Fatalf("a call ran on another token: %s %s", r.Method, r.Path)
		}
	}
	// Recorded before use, each with its call, never with a token.
	if n := trailCount(t, h, store.ActionK8sTokenIssued, "service_account:payments/api-reader minted_by:pamvmcp-minter expires_at:"); n != 3 {
		t.Fatalf("%d k8s.token_issued rows", n)
	}
	if trailCount(t, h, store.ActionK8sTokenIssued, "call:"+first["call_id"].(string)) != 1 {
		t.Fatal("the first token's row does not name its call")
	}
	evs, _ := h.st.ListAudit(t.Context(), 5000)
	for _, ev := range evs {
		for _, secret := range []string{mintingToken, minted[0].Token, minted[1].Token, minted[2].Token} {
			if strings.Contains(ev.Detail, secret) {
				t.Fatalf("a token in the trail: %s", ev.Action)
			}
		}
	}
	for _, ev := range mustChain(t, h) {
		for _, secret := range []string{mintingToken, minted[0].Token, minted[1].Token, minted[2].Token} {
			if strings.Contains(ev.Detail, secret) {
				t.Fatalf("a token on the chain: %s", ev.Action)
			}
		}
	}
	// The minting token alone reads nothing; a minted one is refused after
	// its life.
	direct := func(tok string) error {
		c, err := k8s.New(srv.Config(k8s.StaticToken(tok)))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		return c.GetJSON(context.Background(), k8s.Path("api", "v1", "namespaces", "payments", "pods"), nil, &out)
	}
	var se *k8s.StatusError
	if err := direct(mintingToken); !errors.As(err, &se) || se.Code != 403 {
		t.Fatalf("the minting token reading pods: %v", err)
	}
	if err := direct(minted[0].Token); err != nil {
		t.Fatalf("a minted token within its life: %v", err)
	}
	mu.Lock()
	*now = now.Add(11 * time.Minute)
	mu.Unlock()
	if err := direct(minted[0].Token); !errors.As(err, &se) || se.Code != 401 {
		t.Fatalf("a minted token after its life: %v", err)
	}
}

// tokenUnrecorded refuses the row that records a minted token.
type tokenUnrecorded struct{ store.Store }

func (d tokenUnrecorded) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionK8sTokenIssued {
		return errors.New("trail down")
	}
	return d.Store.AppendAudit(ctx, e)
}

// TestKubernetesTokenUnrecordedNotUsed: a token the trail cannot record is
// not presented; the call fails and the cluster sees no request on it.
func TestKubernetesTokenUnrecordedNotUsed(t *testing.T) {
	srv, _, _ := mintingCluster(t)
	h := newMCPHarnessWith(t, k8sPolicy, func(o *api.Options) { o.K8sTools = k8s.ToolConfig{Timeout: 5 * time.Second, MaxBytes: 8192} })
	tokenRequestTarget(t, h, srv)
	quiet, err := api.New(tokenUnrecorded{h.st}, h.vault, h.resolver, api.Options{Version: "test", Agents: h.verifier, Broker: newBrokerOver(t, h.st, k8sPolicy),
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), K8sTools: k8s.ToolConfig{Timeout: 5 * time.Second, MaxBytes: 8192}})
	if err != nil {
		t.Fatal(err)
	}
	qsrv := httptest.NewServer(quiet.Handler())
	t.Cleanup(qsrv.Close)
	q := &mcpHarness{harness: &harness{t: t, srv: qsrv, st: h.st}}
	sid := q.initialize(h.botKey)
	res := callResult(t, mustRPC(q, h.botKey, sid, "tools/call", map[string]any{"name": "k8s_get", "arguments": map[string]any{"target": "prod-cluster", "namespace": "payments", "kind": "pods"}}))
	if res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "token not presented") {
		t.Fatalf("a call whose token could not be recorded: %v", res)
	}
	minted := srv.Minted()
	if len(minted) != 1 {
		t.Fatalf("%d tokens minted", len(minted))
	}
	for _, r := range srv.Requests() {
		if r.Auth == "Bearer "+minted[0].Token {
			t.Fatalf("the unrecorded token was presented: %s %s", r.Method, r.Path)
		}
	}
}

const perCallSQLPolicy = `
rules:
  - id: erp-reads
    tool: db_query
    agents: [bot]
    when: { args.target: erp-sql, args.mode: { present: false } }
    effect: allow
`

// sqlRig is an mssql target whose credential is an ephemeral_role: the
// administrative login pam_admin, minting each call's login into erp_reader.
type sqlRig struct {
	*mcpHarness
	sql *mssqltest.Server
	sid string
}

func newSQLRig(t *testing.T) *sqlRig {
	t.Helper()
	srv := mssqltest.New(t, "pam_admin", mssqlPassword)
	srv.SetScript("SELECT id FROM dbo.invoices", mssqltest.Script{Columns: []mssqltest.Column{{Name: "id", Type: "int"}}, Rows: [][]any{{1}, {2}}})
	h := newMCPHarnessWith(t, perCallSQLPolicy, func(o *api.Options) { o.MSSQL = mssqlexec.Config{Timeout: 5 * time.Second} })
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "port": srv.Port(), "database": "erp", "ca": string(srv.CA())}, &tgt), 201)
	id := int(tgt["id"].(float64))
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	for _, bad := range []map[string]any{
		{"kind": "ephemeral_role", "username": "pam_admin", "secret": mssqlPassword},
		{"kind": "ephemeral_role", "username": "pam_admin", "template": "db_owner", "secret": mssqlPassword},
		{"kind": "ephemeral_role", "username": "pam_admin", "template": "PAM_ADMIN", "secret": mssqlPassword},
		{"kind": "ephemeral_role", "username": "pam_admin", "template": "erp_reader]; DROP LOGIN [x", "secret": mssqlPassword},
	} {
		h.want(h.do("POST", creds, adminKey, bad, nil), 400)
	}
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "ephemeral_role", "username": "pam_admin", "template": "erp_reader", "secret": mssqlPassword}, &cred), 201)
	if cred["template"] != "erp_reader" || strings.Contains(fmt.Sprint(cred), mssqlPassword) {
		t.Fatalf("credential: %v", cred)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	return &sqlRig{mcpHarness: h, sql: srv, sid: h.initialize(h.botKey)}
}

func (r *sqlRig) query() map[string]any {
	r.t.Helper()
	return callResult(r.t, mustRPC(r.mcpHarness, r.botKey, r.sid, "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "erp-sql", "sql": "SELECT id FROM dbo.invoices"}}))
}

// mintedPassword is the password the administrative batch gave login, read
// from what the server was sent.
func mintedPassword(t *testing.T, srv *mssqltest.Server, login string) string {
	t.Helper()
	for _, c := range srv.Conns() {
		for _, b := range c.Batches {
			if strings.HasPrefix(b, "CREATE LOGIN ["+login+"] WITH PASSWORD = N'") {
				rest := strings.TrimPrefix(b, "CREATE LOGIN ["+login+"] WITH PASSWORD = N'")
				return rest[:strings.Index(rest, "'")]
			}
		}
	}
	t.Fatalf("no batch created %s", login)
	return ""
}

// TestMSSQLLoginPerCall: on an ephemeral_role credential, each db_query runs
// as a login minted for its call alone: created in the template role and
// nothing else, used for the statement, dropped after; its password is in no
// result, trail or chain row, and it cannot log in once its call is over.
func TestMSSQLLoginPerCall(t *testing.T) {
	r := newSQLRig(t)
	res := r.query()
	if res["status"] != "executed" {
		t.Fatalf("db_query: %v", res)
	}
	call := res["call_id"].(string)
	login := "pam_" + call
	out := res["result"].(map[string]any)
	if out["username"] != login || out["template"] != "erp_reader" || out["row_count"] != float64(2) {
		t.Fatalf("result: %v", out)
	}
	// Created, used, dropped: it exists no more.
	if c, d := r.sql.Created(), r.sql.Dropped(); len(c) != 1 || c[0] != login || len(d) != 1 || d[0] != login || len(r.sql.Logins()) != 0 {
		t.Fatalf("created %v, dropped %v, still there %v", c, d, r.sql.Logins())
	}
	// Made a member of the template role, and given nothing else; the
	// statement ran as it, read-only intent and no EXECUTE AS.
	var ran bool
	for _, c := range r.sql.Conns() {
		for _, b := range c.Batches {
			if c.Login.User == "pam_admin" && strings.Contains(b, "GRANT") {
				t.Fatalf("the administrative login granted something: %s", b)
			}
			if c.Login.User == "pam_admin" && strings.HasPrefix(b, "CREATE LOGIN") && (strings.Count(b, "ADD MEMBER") != 1 || !strings.Contains(b, "ALTER ROLE [erp_reader] ADD MEMBER ["+login+"]")) {
				t.Fatalf("the login joined something else: %s", b)
			}
		}
		if c.Login.User == login {
			if !c.Login.PasswordOK || !c.Login.ReadOnlyIntent || c.RunAs != "" {
				t.Fatalf("the statement's connection: %+v", c)
			}
			ran = true
		}
	}
	if !ran {
		t.Fatal("no connection ran as the minted login")
	}
	// Its password reached nothing.
	pw := mintedPassword(t, r.sql, login)
	if strings.Contains(fmt.Sprint(res), pw) {
		t.Fatal("the minted password in the result")
	}
	evs, _ := r.st.ListAudit(t.Context(), 5000)
	for _, ev := range evs {
		if strings.Contains(ev.Detail, pw) || strings.Contains(ev.Detail, mssqlPassword) {
			t.Fatalf("a password in the trail: %s", ev.Action)
		}
	}
	for _, ev := range mustChain(t, r.mcpHarness) {
		if strings.Contains(ev.Detail, pw) || strings.Contains(ev.Detail, mssqlPassword) {
			t.Fatalf("a password on the chain: %s", ev.Action)
		}
	}
	// Its record is gone with it, and it cannot log in again.
	if p, _ := r.st.ListPendingDrops(t.Context()); len(p) != 0 {
		t.Fatalf("pending drops after a clean call: %+v", p)
	}
	_, err := (mssqlexec.Config{Timeout: 5 * time.Second}).Query(context.Background(), mssqlexec.Leg{Host: r.sql.Host(), Port: r.sql.Port(), Database: "erp",
		User: login, Secret: pw, CA: r.sql.CA(), Minted: true}, "SELECT id FROM dbo.invoices", false)
	if err == nil || !strings.Contains(err.Error(), "db auth failed") {
		t.Fatalf("the minted login after its call: %v", err)
	}
	// Another call, another login.
	if res := r.query(); res["status"] != "executed" || res["result"].(map[string]any)["username"] == login {
		t.Fatalf("a second call: %v", res)
	}
}

// TestMSSQLLoginDropRetried: a drop that fails is recorded and alerted, and
// the sweep drops the login again; a login whose call never came back is
// swept once its call is presumed gone, and never while it may still run.
func TestMSSQLLoginDropRetried(t *testing.T) {
	r := newSQLRig(t)
	r.sql.FailDrops(1)
	res := r.query()
	if res["status"] != "executed" {
		t.Fatalf("db_query: %v", res)
	}
	login := "pam_" + res["call_id"].(string)
	if l := r.sql.Logins(); len(l) != 1 || l[0].Login != login || l[0].Role != "erp_reader" {
		t.Fatalf("after a failed drop the server holds %v", l)
	}
	pending, _ := r.st.ListPendingDrops(t.Context())
	if len(pending) != 1 || pending[0].Login != login || !strings.Contains(pending[0].LastError, "currently logged in") {
		t.Fatalf("pending: %+v", pending)
	}
	if n := trailCount(t, r.mcpHarness, store.ActionDBRoleDropFailed, "login:"+login); n != 1 {
		t.Fatalf("%d drop failures recorded", n)
	}
	now := time.Now().UTC()
	n, err := r.server.SweepPendingDrops(t.Context(), now)
	if err != nil || n != 1 || len(r.sql.Logins()) != 0 {
		t.Fatalf("the sweep dropped %d (%v); the server holds %v", n, err, r.sql.Logins())
	}
	if p, _ := r.st.ListPendingDrops(t.Context()); len(p) != 0 || trailCount(t, r.mcpHarness, store.ActionDBLoginDropped, "login:"+login+" call:") != 1 {
		t.Fatalf("after the sweep: %+v", p)
	}
	// A login recorded by a call that never came back (a crash between its
	// creation and its drop): left alone while the call may still run,
	// dropped once it is presumed gone, by one sweep.
	k, _ := r.st.ListTargets(t.Context())
	var tid int64
	for _, tg := range k {
		if tg.Name == "erp-sql" {
			tid = tg.ID
		}
	}
	creds, _ := r.st.ListCredentials(t.Context(), tid)
	orphan := &store.PendingDrop{TargetID: tid, CredentialID: creds[0].ID, Login: "pam_0123456789abcdef01234567", CallID: "0123456789abcdef01234567"}
	if err := r.st.AddPendingDrop(t.Context(), orphan); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.server.SweepPendingDrops(t.Context(), now.Add(time.Minute)); n != 0 {
		t.Fatal("a login whose call may still run was swept")
	}
	// Two replicas sweep at once, each listing before either claims: one
	// drops it.
	together := &listTogether{Store: r.st, gate: make(chan struct{})}
	var wg sync.WaitGroup
	dropped := make(chan int, 2)
	for i := 0; i < 2; i++ {
		replica, err := api.New(together, r.vault, r.resolver, api.Options{Version: "test", MSSQL: mssqlexec.Config{Timeout: 5 * time.Second}})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := replica.SweepPendingDrops(context.Background(), now.Add(16*time.Minute))
			if err != nil {
				t.Error(err)
			}
			dropped <- n
		}()
	}
	wg.Wait()
	close(dropped)
	total := 0
	for n := range dropped {
		total += n
	}
	if total != 1 || trailCount(t, r.mcpHarness, store.ActionDBLoginDropped, "login:"+orphan.Login) != 1 {
		t.Fatalf("two replicas dropped the orphan %d times", total)
	}
	if n, _ := r.server.SweepPendingDrops(t.Context(), now.Add(30*time.Minute)); n != 0 {
		t.Fatal("swept again")
	}
}

// listTogether is a store whose pending drops two sweepers both list before
// either goes on: the race the claim settles.
type listTogether struct {
	store.Store
	mu   sync.Mutex
	seen int
	gate chan struct{}
}

func (l *listTogether) ListPendingDrops(ctx context.Context) ([]store.PendingDrop, error) {
	rows, err := l.Store.ListPendingDrops(ctx)
	l.mu.Lock()
	l.seen++
	if l.seen == 2 {
		close(l.gate)
	}
	l.mu.Unlock()
	select {
	case <-l.gate:
	case <-time.After(2 * time.Second):
	}
	return rows, err
}

// TestMSSQLLoginHalfMadeIsRecorded (gap G70): a creation that fails half way
// (the login made, its user refused) and whose undo fails too leaves a login
// on the server; its record must stay, so the sweep drops it.
func TestMSSQLLoginHalfMadeIsRecorded(t *testing.T) {
	r := newSQLRig(t)
	r.sql.FailCreates(1)
	r.sql.FailDrops(1)
	if res := r.query(); res["status"] != "failed" {
		t.Fatalf("a call whose login could not be made: %v", res)
	}
	left := r.sql.Logins()
	if len(left) != 1 {
		t.Fatalf("the server holds %v", left)
	}
	pending, _ := r.st.ListPendingDrops(t.Context())
	if len(pending) != 1 || pending[0].Login != left[0].Login {
		t.Fatalf("the half-made login %s is not recorded: %+v", left[0].Login, pending)
	}
	if n, err := r.server.SweepPendingDrops(t.Context(), time.Now().Add(time.Minute)); err != nil || n != 1 || len(r.sql.Logins()) != 0 {
		t.Fatalf("the sweep dropped %d (%v); the server holds %v", n, err, r.sql.Logins())
	}
}

// TestMSSQLLoginTheSweepCannotDropIsSaid (gap G72): a left-behind login the
// sweep cannot drop, its credential deleted, is said again: at the third
// failed attempt the sweep records and alerts that it must be dropped by
// hand, once.
func TestMSSQLLoginTheSweepCannotDropIsSaid(t *testing.T) {
	r := newSQLRig(t)
	r.sql.FailDrops(1)
	if res := r.query(); res["status"] != "executed" {
		t.Fatalf("db_query: %v", res)
	}
	pending, _ := r.st.ListPendingDrops(t.Context())
	if len(pending) != 1 {
		t.Fatalf("pending: %+v", pending)
	}
	r.want(r.do("DELETE", fmt.Sprintf("/api/credentials/%d", pending[0].CredentialID), adminKey, nil, nil), 204)
	now := time.Now()
	for i := 0; i < 5; i++ {
		if n, err := r.server.SweepPendingDrops(t.Context(), now.Add(time.Duration(1+6*i)*time.Minute)); err != nil || n != 0 {
			t.Fatalf("sweep %d dropped %d (%v)", i, n, err)
		}
	}
	if n := trailCount(t, r.mcpHarness, store.ActionDBRoleDropFailed, "login:"+pending[0].Login); n != 2 {
		t.Fatalf("%d rows say the login is left; want the call's and one from the sweep", n)
	}
	if n := trailCount(t, r.mcpHarness, store.ActionDBRoleDropFailed, "attempts:3 reason:\"its credential is gone: drop the login by hand\""); n != 1 {
		t.Fatal("the sweep did not say it gave up, once")
	}
}
