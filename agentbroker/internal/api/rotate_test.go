package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

const rotPolicy = `
rules:
  - id: bot-ssh
    tool: ssh_exec
    agents: [bot]
    when: { args.target: app-01 }
    effect: allow
`

// pwSeq hands out known passwords in order, so a test can look for each one
// everywhere it must not be.
type pwSeq struct {
	mu     sync.Mutex
	issued []string
}

func (p *pwSeq) next() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	pw := fmt.Sprintf("Rotated%02dPassw0rd%024d", len(p.issued)+1, len(p.issued)+1)
	p.issued = append(p.issued, pw)
	return pw
}

func (p *pwSeq) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.issued...)
}

// lockedBuf collects log lines written from any goroutine.
type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs sends every log line to a buffer for the rest of the test.
func captureLogs(t *testing.T) *lockedBuf {
	t.Helper()
	buf := &lockedBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// noSecretAnywhere fails when any secret appears in the trail, the chain, the
// captured logs or the extra texts (response bodies).
func noSecretAnywhere(t *testing.T, st store.Store, logs *lockedBuf, extra []string, secrets ...string) {
	t.Helper()
	ctx := context.Background()
	trail, err := st.ListAudit(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := st.ListChain(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw1, _ := json.Marshal(trail)
	raw2, _ := json.Marshal(chain)
	texts := append([]string{string(raw1), string(raw2), logs.String()}, extra...)
	for _, s := range secrets {
		for i, text := range texts {
			if strings.Contains(text, s) {
				t.Fatalf("secret %q found in text %d: %.300s", s, i, text[max(0, strings.Index(text, s)-150):])
			}
		}
	}
}

func auditActions(t *testing.T, st store.Store, prefix string) []store.AuditEvent {
	t.Helper()
	all, err := st.ListAudit(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditEvent
	for _, e := range all {
		if strings.HasPrefix(e.Action, prefix) {
			out = append(out, e)
		}
	}
	return out
}

func vaultOpens(t *testing.T, st store.Store, v *vault.Vault, credID int64) string {
	t.Helper()
	c, err := st.GetCredential(context.Background(), credID)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := v.Decrypt(context.Background(), c.SecretEnc, store.CredentialAAD(c.TargetID, c.ID))
	if err != nil {
		t.Fatal(err)
	}
	return pw
}

// TestRotateSSHPassword is the round trip on a host: the vaulted password
// changes on the host and in the vault, the old one stops logging in, the new
// one is proven before the vault moves, the agent's next call works with the
// new one, and the new password is nowhere but the host and the vault.
func TestRotateSSHPassword(t *testing.T) {
	logs := captureLogs(t)
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	srv := sshtest.Start(t, "deploy", "original-ssh-pw-1")
	h := newMCPHarnessWith(t, rotPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "app-01", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	var cred map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "deploy", "secret": "original-ssh-pw-1"}, &cred), 201)
	cid := int64(cred["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	var out map[string]any
	resp := h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", cid), adminKey, nil, &out)
	h.want(resp, 200)
	body, _ := io.ReadAll(resp.Body)
	first := seq.all()[0]
	got := out["credential"].(map[string]any)
	if out["verified"] != true || got["rotated_at"] == nil || got["id"].(float64) != float64(cid) {
		t.Fatalf("rotate: %s", body)
	}
	// The host holds the new password, set once, by the password command,
	// with the password on standard input, never on a command line.
	if srv.Password() != first || len(srv.PasswordChanges()) != 1 {
		t.Fatalf("host password %q, changes %v", srv.Password(), srv.PasswordChanges())
	}
	for _, c := range srv.Commands() {
		if c != "chpasswd" {
			t.Fatalf("unexpected command on the host: %q", c)
		}
	}
	cfg := sshexec.Config{Timeout: 5 * time.Second}
	if err := cfg.CheckPassword(context.Background(), srv.Host, srv.Port, "deploy", "original-ssh-pw-1"); err == nil {
		t.Fatal("the old password still logs in")
	}
	if pw := vaultOpens(t, h.st, h.vault, cid); pw != first {
		t.Fatalf("vault opens to %q", pw)
	}
	// The agent's next call runs with the rotated password it never saw.
	sid := h.initialize(h.botKey)
	_, rpc := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "app-01", "command": "uptime"}})
	if res := callResult(t, rpc); res["status"] != "executed" || !strings.Contains(fmt.Sprint(res["result"]), "ran: uptime") {
		t.Fatalf("ssh_exec after rotation: %v", res)
	}
	// The records (newest first): started, then rotated, under the administrator.
	rows := auditActions(t, h.st, "credential.rot")
	if len(rows) != 2 || rows[1].Action != store.ActionCredentialRotationStarted || rows[0].Action != store.ActionCredentialRotated ||
		rows[0].Actor != "admin" || rows[1].Actor != "admin" || rows[0].ID < rows[1].ID ||
		!strings.Contains(rows[0].Detail, "verified:true") || !strings.Contains(rows[0].Detail, `user:"deploy"`) {
		t.Fatalf("trail: %+v", rows)
	}
	var list []map[string]any
	lr := h.do("GET", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, nil, &list)
	lbody, _ := io.ReadAll(lr.Body)
	if len(list) != 1 || list[0]["rotated_at"] == nil {
		t.Fatalf("listing: %s", lbody)
	}
	noSecretAnywhere(t, h.st, logs, []string{string(body), string(lbody)}, first, "original-ssh-pw-1")

	// A second rotation from the rotated password, and the vault follows.
	h.want(h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", cid), adminKey, nil, nil), 200)
	second := seq.all()[1]
	if srv.Password() != second || vaultOpens(t, h.st, h.vault, cid) != second {
		t.Fatal("second rotation did not land on both sides")
	}
}

// TestRotateSSHFailures: a change the host refuses leaves both sides as they
// were; a change the host takes but a fresh login cannot use is put back over
// the held session; either way the vault keeps the password that logs in.
func TestRotateSSHFailures(t *testing.T) {
	logs := captureLogs(t)
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	srv := sshtest.Start(t, "deploy", "original-ssh-pw-2")
	h := newMCPHarnessWith(t, rotPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "app-01", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	var cred map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "deploy", "secret": "original-ssh-pw-2"}, &cred), 201)
	cid := int64(cred["id"].(float64))
	path := fmt.Sprintf("/api/credentials/%d/rotate", cid)

	// The host refuses the change (chpasswd without the privilege).
	srv.SetPasswordMode(sshtest.PasswordFail)
	var out map[string]string
	resp := h.do("POST", path, adminKey, nil, &out)
	h.want(resp, 502)
	b1, _ := io.ReadAll(resp.Body)
	if out["stage"] != "change" || out["state"] != "unchanged" || !strings.Contains(out["error"], "chpasswd exited 1") {
		t.Fatalf("refused change: %s", b1)
	}
	if srv.Password() != "original-ssh-pw-2" || vaultOpens(t, h.st, h.vault, cid) != "original-ssh-pw-2" {
		t.Fatal("a refused change moved a side")
	}

	// The host takes the change and then refuses the new password.
	srv.SetPasswordMode(sshtest.PasswordUnusable)
	resp = h.do("POST", path, adminKey, nil, &out)
	h.want(resp, 502)
	b2, _ := io.ReadAll(resp.Body)
	if out["stage"] != "verify" || out["state"] != "rolled_back" {
		t.Fatalf("unusable change: %s", b2)
	}
	changes := srv.PasswordChanges()
	if len(changes) != 2 || changes[0] != seq.all()[1] || changes[1] != "original-ssh-pw-2" || srv.Password() != "original-ssh-pw-2" {
		t.Fatalf("the old password was not put back: %v", changes)
	}
	if vaultOpens(t, h.st, h.vault, cid) != "original-ssh-pw-2" {
		t.Fatal("the vault moved on a failed rotation")
	}
	fails := auditActions(t, h.st, store.ActionCredentialRotationFailed) // newest first
	if len(fails) != 2 || !strings.Contains(fails[1].Detail, "stage:change state:unchanged") || !strings.Contains(fails[0].Detail, "stage:verify state:rolled_back") {
		t.Fatalf("failure rows: %+v", fails)
	}
	if len(auditActions(t, h.st, store.ActionCredentialRotated)) != 0 {
		t.Fatal("a failed rotation was recorded as rotated")
	}

	// The host takes the change, refuses the new password and will not take
	// the old one back: neither logs in. The rotation says so, loudly.
	srv.SetPasswordMode(sshtest.PasswordStuck)
	resp = h.do("POST", path, adminKey, nil, &out)
	h.want(resp, 502)
	b3, _ := io.ReadAll(resp.Body)
	if out["stage"] != "verify" || out["state"] != "unknown" || !strings.Contains(out["error"], "reset the account by hand") {
		t.Fatalf("stuck change: %s", b3)
	}
	if vaultOpens(t, h.st, h.vault, cid) != "original-ssh-pw-2" {
		t.Fatal("the vault moved on a failed rotation")
	}
	if fails := auditActions(t, h.st, store.ActionCredentialRotationFailed); !strings.Contains(fails[0].Detail, "stage:verify state:unknown") {
		t.Fatalf("%+v", fails[0])
	}
	noSecretAnywhere(t, h.st, logs, []string{string(b1), string(b2), string(b3)}, append(seq.all(), "original-ssh-pw-2")...)
}

// rotStore fails the vault update on demand: the moment after the target has
// changed and before the vault follows.
type rotStore struct {
	*memstore.Memstore
	mu   sync.Mutex
	fail error
}

func (s *rotStore) RotateCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	s.mu.Lock()
	fail := s.fail
	s.mu.Unlock()
	if fail != nil {
		return fail
	}
	return s.Memstore.RotateCredentialSecret(ctx, id, oldEnc, newEnc, at)
}

// TestRotateVaultFailureRollsBack: when the vault cannot take the new secret
// the host is put back on the old one, which the vault still holds. A
// conflicting writer (a re-wrap between the open and the swap) is 409.
func TestRotateVaultFailureRollsBack(t *testing.T) {
	logs := captureLogs(t)
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	srv := sshtest.Start(t, "deploy", "original-ssh-pw-3")
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := &rotStore{Memstore: memstore.New()}
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "test", SSH: sshexec.Config{Timeout: 5 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	h := &harness{t: t, srv: ts, st: st.Memstore}
	var tgt, cred map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "app-01", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(tgt["id"].(float64))), adminKey, map[string]any{"username": "deploy", "secret": "original-ssh-pw-3"}, &cred), 201)
	cid := int64(cred["id"].(float64))
	path := fmt.Sprintf("/api/credentials/%d/rotate", cid)

	for i, c := range []struct {
		fail   error
		status int
		says   string
	}{
		{errors.New("disk on fire"), 500, "the vault could not be updated"},
		{store.ErrConflict, 409, "changed while it was rotated"},
	} {
		st.mu.Lock()
		st.fail = c.fail
		st.mu.Unlock()
		var out map[string]string
		resp := h.do("POST", path, adminKey, nil, &out)
		h.want(resp, c.status)
		if out["stage"] != "vault" || out["state"] != "rolled_back" || !strings.Contains(out["error"], c.says) {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("case %d: %s", i, b)
		}
		changes := srv.PasswordChanges()
		if srv.Password() != "original-ssh-pw-3" || changes[len(changes)-1] != "original-ssh-pw-3" || changes[len(changes)-2] != seq.all()[i] {
			t.Fatalf("case %d: host not put back: %v", i, changes)
		}
		if vaultOpens(t, st, v, cid) != "original-ssh-pw-3" {
			t.Fatalf("case %d: vault moved", i)
		}
	}
	noSecretAnywhere(t, st, logs, nil, seq.all()...)
}

// TestRotateRefusals: only password credentials on ssh and postgres targets
// rotate; only manage_credentials may ask; a rotation in flight holds the
// credential on every replica, and a lapsed lease does not.
func TestRotateRefusals(t *testing.T) {
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	srv := sshtest.Start(t, "deploy", "original-ssh-pw-4")
	h := newMCPHarnessWith(t, rotPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	var tgt, cred map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "app-01", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "deploy", "secret": "original-ssh-pw-4"}, &cred), 201)
	cid := int64(cred["id"].(float64))
	path := fmt.Sprintf("/api/credentials/%d/rotate", cid)

	// Wrong kinds: a key, an upstream bearer.
	var key, bearer, mcpT map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "ops", "kind": "ssh_key", "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----"}, &key), 201)
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "tools", "kind": "mcp", "url": "https://mcp.example.com/mcp"}, &mcpT), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(mcpT["id"].(float64))), adminKey, map[string]any{"kind": "bearer", "secret": "upstream-bearer-1"}, &bearer), 201)
	for _, c := range []map[string]any{key, bearer} {
		var out map[string]string
		h.want(h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", int(c["id"].(float64))), adminKey, nil, &out), 409)
		if !strings.Contains(out["error"], "only password credentials on ssh and postgres targets") {
			t.Fatalf("%v", out)
		}
	}
	h.want(h.do("POST", "/api/credentials/99999/rotate", adminKey, nil, nil), 404)

	// An approver and an auditor may not rotate.
	for _, role := range []string{"approver", "auditor"} {
		var u map[string]any
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "u-" + role, "role": role}, &u), 201)
		h.want(h.do("POST", path, u["token"].(string), nil, nil), 403)
	}
	// An agent key is not a human key.
	h.want(h.do("POST", path, h.botKey, nil, nil), 401)
	if len(srv.PasswordChanges()) != 0 {
		t.Fatal("a refused request changed the host")
	}

	// Two rotations at once: the second is refused while the first holds the
	// lease; the first completes once the host answers.
	release := srv.HoldPasswordChanges()
	done := make(chan int, 1)
	go func() {
		resp := h.do("POST", path, adminKey, nil, nil)
		done <- resp.StatusCode
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(auditActions(t, h.st, store.ActionCredentialRotationStarted)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first rotation never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var out map[string]string
	h.want(h.do("POST", path, adminKey, nil, &out), 409)
	if !strings.Contains(out["error"], "already in progress") {
		t.Fatalf("%v", out)
	}
	release()
	if code := <-done; code != 200 {
		t.Fatalf("the first rotation: %d", code)
	}
	if len(srv.PasswordChanges()) != 1 || len(auditActions(t, h.st, store.ActionCredentialRotationStarted)) != 1 {
		t.Fatalf("two rotations ran: %v", srv.PasswordChanges())
	}

	// A lease another replica holds is honoured; one whose holder died lapses.
	key2 := fmt.Sprintf("credential_rotation.%d", cid)
	ctx := context.Background()
	if err := h.st.PutSetting(ctx, key2, fmt.Sprintf("%d deadbeef", time.Now().Add(time.Hour).UnixNano())); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("POST", path, adminKey, nil, nil), 409)
	if err := h.st.PutSetting(ctx, key2, fmt.Sprintf("%d deadbeef", time.Now().Add(-time.Second).UnixNano())); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("POST", path, adminKey, nil, nil), 200)
	if v, _ := h.st.GetSetting(ctx, key2); v != "free" {
		t.Fatalf("lease not released: %q", v)
	}
}

// TestRotationReview: with a rotation period, a rotatable password older than
// it is the finding credential_unrotated (and not credential_old); revoking
// the finding rotates the password on the host, and the finding is gone.
func TestRotationReview(t *testing.T) {
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	srv := sshtest.Start(t, "deploy", "original-ssh-pw-5")
	h := newMCPHarnessWith(t, rotPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.RotateAfter = time.Second
	})
	var tgt, cred map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "app-01", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(tgt["id"].(float64))), adminKey, map[string]any{"username": "deploy", "secret": "original-ssh-pw-5"}, &cred), 201)
	cid := int(cred["id"].(float64))
	type reviews struct {
		Findings []struct {
			Kind string `json:"kind"`
			ID   int    `json:"id"`
		} `json:"findings"`
		RotateDays *int `json:"rotate_days"`
	}
	has := func(kind string) bool {
		var r reviews
		h.want(h.do("GET", "/api/reviews", adminKey, nil, &r), 200)
		if r.RotateDays == nil {
			t.Fatal("rotate_days missing")
		}
		for _, f := range r.Findings {
			if f.Kind == kind && f.ID == cid {
				return true
			}
		}
		return false
	}
	if has("credential_unrotated") {
		t.Fatal("a fresh password is a finding")
	}
	time.Sleep(1100 * time.Millisecond)
	if !has("credential_unrotated") || has("credential_old") {
		t.Fatal("the unrotated password is not (only) credential_unrotated")
	}
	var out map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/credential_unrotated/%d/revoke", cid), adminKey, nil, &out), 200)
	if out["action"] != "credential_rotated" || srv.Password() != seq.all()[0] {
		t.Fatalf("revoke: %v (host %q)", out, srv.Password())
	}
	if has("credential_unrotated") {
		t.Fatal("the finding outlived the rotation")
	}
	if rows := auditActions(t, h.st, "review.revoked"); len(rows) != 1 || !strings.Contains(rows[0].Detail, "action:credential_rotated") {
		t.Fatalf("%+v", rows)
	}
}

// TestRotationPasswordShape: generated passwords are 40 characters of letters
// and digits (nothing a shell, SQL or a chpasswd line would read specially),
// and two draws differ.
func TestRotationPasswordShape(t *testing.T) {
	a, b := api.RandomPasswordForTest(40), api.RandomPasswordForTest(40)
	if len(a) != 40 || a == b {
		t.Fatalf("%q %q", a, b)
	}
	for _, r := range a + b {
		if r > unicode.MaxASCII || !(unicode.IsLetter(r) || unicode.IsDigit(r)) {
			t.Fatalf("character %q", r)
		}
	}
}
