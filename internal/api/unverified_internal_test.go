package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// call asks srv as the bootstrap administrator.
func (s *Server) callForTest(t *testing.T, method, path string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader("{}"))
	r.Header.Set("X-API-Key", "testkey")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func lastAudit(t *testing.T, st store.Store, action string) string {
	t.Helper()
	evs, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Action == action {
			return e.Detail
		}
	}
	return ""
}

// Finding FT: a host that does not answer has not refused the password. With
// the real SSH check at an address nobody listens at, a reconcile says
// "unverified", with remediate=true too, where it used to reset a password
// that was right; the scan and the scheduled pass count it apart from drift.
func TestAHostThatDoesNotAnswerIsNotDrift(t *testing.T) {
	fc := &schedFake{actual: "orig"}
	srv, cred := newSchedTestServer(t, fc)
	srv.verifiers["ssh"] = rotate.SSHConnector{Timeout: time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg, _ := srv.store.GetTarget(context.Background(), cred.TargetID)
	tg.Host, tg.Port = "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := srv.store.UpdateTarget(context.Background(), tg); err != nil {
		t.Fatal(err)
	}

	path := fmt.Sprintf("/api/credentials/%d/reconcile", cred.ID)
	for _, q := range []string{"", "?remediate=true"} {
		code, got := srv.callForTest(t, http.MethodPost, path+q)
		if code != http.StatusOK || got["status"] != "unverified" || got["remediated"] != nil {
			t.Fatalf("%q: %d %v, want unverified and nothing reset", q, code, got)
		}
		if d := lastAudit(t, srv.store, "credential.reconcile"); !strings.HasSuffix(d, "status:unverified") {
			t.Fatalf("the trail says %q", d)
		}
	}
	if fc.actual != "orig" || lastAudit(t, srv.store, "credential.rotate_started") != "" {
		t.Fatalf("a password nobody refused was reset: the host holds %q", fc.actual)
	}
	if code, got := srv.callForTest(t, http.MethodGet, "/api/reconcile"); code != http.StatusOK || got["out_of_sync"] != 0.0 || got["unverified"] != 1.0 {
		t.Fatalf("the scan: %d %v", code, got)
	}
	if d := lastAudit(t, srv.store, "credential.reconcile_scan"); d != "checked:1 out_of_sync:0 unverified:1" {
		t.Fatalf("the scan's row: %q", d)
	}
	if rep := srv.runLifecycleOnce(systemContext(context.Background()), 0, time.Now()); rep.OutOfSync != 0 || rep.Unverified != 1 {
		t.Fatalf("the scheduled pass: %+v", rep)
	}
	// Once the host answers and refuses, it is drift, and is reset as asked.
	srv.verifiers["ssh"] = fc
	fc.actual = "changed-out-of-band"
	if _, got := srv.callForTest(t, http.MethodPost, path+"?remediate=true"); got["status"] != "out_of_sync" || got["remediated"] != true {
		t.Fatalf("a refused password: %v", got)
	}
}

// noAnswer is a verifier whose target never answers.
type noAnswer struct{}

func (noAnswer) Verify(context.Context, store.Target, string, string) error {
	return errors.New("dial tcp: i/o timeout")
}

// A credential group with a member whose host does not answer is not rotated,
// as before, and says that, not that the member's password is wrong.
func TestAGroupMemberThatDoesNotAnswerIsNotCalledWrong(t *testing.T) {
	ctx := context.Background()
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	g := &store.CredentialGroup{Name: "cluster"}
	if err := srv.store.CreateCredentialGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.AddCredentialGroupMember(ctx, g.ID, cred.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	srv.verifiers["ssh"] = noAnswer{}
	code, got := srv.callForTest(t, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", g.ID))
	msg := fmt.Sprint(got["error"])
	if code != http.StatusFailedDependency || !strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "reconcile") {
		t.Fatalf("a member that does not answer: %d %v", code, got)
	}
	if d := lastAudit(t, srv.store, "credential.group_rotate_refused"); !strings.HasSuffix(d, "reason:unverified") {
		t.Fatalf("the trail says %q", d)
	}
	if fc.actual != "" {
		t.Fatal("a member was rotated")
	}
}

// A version put back while the host does not answer is untested, not wrong.
func TestARestoredVersionTheHostCouldNotTryIsUntested(t *testing.T) {
	ctx := context.Background()
	srv, cred := newSchedTestServer(t, &schedFake{})
	v := &store.CredentialSecretVersion{CredentialID: cred.ID, TargetID: cred.TargetID, SecretEnc: cred.SecretEnc, Reason: "rotate"}
	if err := srv.store.AddCredentialSecretVersion(ctx, v, 3); err != nil {
		t.Fatal(err)
	}
	srv.verifiers["ssh"] = noAnswer{}
	vs, err := srv.store.ListCredentialSecretVersions(ctx, cred.ID)
	if err != nil || len(vs) != 1 {
		t.Fatalf("versions: %v %v", vs, err)
	}
	code, got := srv.callForTest(t, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", cred.ID, vs[0].ID))
	if code != http.StatusOK || got["verified"] != "untested" {
		t.Fatalf("restore: %d %v, want untested", code, got)
	}
}
