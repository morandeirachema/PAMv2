package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/rotationnotice"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// noticeReceiver is an in-process receiver of rotation notices: an https
// server that keeps each notice whose signature verifies with the secret it
// was given, counts the ones that do not, and can be down.
type noticeReceiver struct {
	srv      *httptest.Server
	mu       sync.Mutex
	secret   string
	down     bool
	verified []rotationnotice.Body
	bodies   []string
	forged   int
	hits     int // every request, down or not
}

func newNoticeReceiver(t *testing.T) *noticeReceiver {
	t.Helper()
	rc := &noticeReceiver{}
	rc.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		rc.hits++
		if rc.down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get(alert.SignatureHeader) != alert.Sign([]byte(rc.secret), raw) {
			rc.forged++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var b rotationnotice.Body
		_ = json.Unmarshal(raw, &b)
		rc.verified, rc.bodies = append(rc.verified, b), append(rc.bodies, string(raw))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *noticeReceiver) setDown(down bool) { rc.mu.Lock(); rc.down = down; rc.mu.Unlock() }

// take returns the notices verified since the last take.
func (rc *noticeReceiver) take() []rotationnotice.Body {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := rc.verified
	rc.verified = nil
	return out
}

// sender is a sender that may call the receiver, or nobody when off.
func (rc *noticeReceiver) sender(on bool) *rotationnotice.Sender {
	u, _ := url.Parse(rc.srv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(rc.srv.Certificate())
	hosts := rotationnotice.Hosts{}
	if on {
		hosts = rotationnotice.ParseHosts(u.Host)
	}
	return rotationnotice.NewSender(hosts, roots, 5*time.Second)
}

// noticeFixture is a server over a memory store with a rotator that always
// works, a receiver, and a way to ask the API as the bootstrap administrator.
type noticeFixture struct {
	t      *testing.T
	srv    *Server
	st     *memstore.Memstore
	v      *vault.Vault
	rc     *noticeReceiver
	fc     *schedFake
	alerts *captureAlerter
}

func newNoticeFixture(t *testing.T, on bool) *noticeFixture {
	t.Helper()
	key, _ := vault.GenerateMasterKey()
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	f := &noticeFixture{t: t, st: memstore.New(), v: v, rc: newNoticeReceiver(t), fc: &schedFake{}, alerts: &captureAlerter{}}
	f.srv = f.server(on)
	return f
}

// server builds a server over the fixture's store and vault: a second one is
// the process after a restart.
func (f *noticeFixture) server(on bool) *Server {
	f.t.Helper()
	resolver, err := auth.NewResolver(f.st, "k", "")
	if err != nil {
		f.t.Fatal(err)
	}
	resolver.WithProfiles(f.st) // custom profiles resolve, as in main
	srv, err := New(f.st, f.v, resolver, nil, Options{
		Rotators: map[string]rotate.Rotator{"ssh": f.fc}, Verifiers: map[string]rotate.Verifier{"ssh": f.fc},
		RotationNotices: f.rc.sender(on), Alerter: f.alerts,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return srv
}

func (f *noticeFixture) call(method, path, key string, body any) (int, map[string]any) {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	f.srv.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{"raw": rec.Body.String()}
	}
	return rec.Code, out
}

func (f *noticeFixture) must(method, path string, body any, want int) map[string]any {
	f.t.Helper()
	code, out := f.call(method, path, "k", body)
	if code != want {
		f.t.Fatalf("%s %s: %d %v, want %d", method, path, code, out, want)
	}
	return out
}

func (f *noticeFixture) target(name, labels string) int64 {
	f.t.Helper()
	body := map[string]any{"name": name, "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"}
	if labels != "" {
		m := map[string]string{}
		for _, kv := range strings.Split(labels, ",") {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		body["labels"] = m
	}
	return int64(f.must(http.MethodPost, "/api/targets", body, http.StatusCreated)["id"].(float64))
}

func (f *noticeFixture) credential(target int64, user string) int64 {
	f.t.Helper()
	return int64(f.must(http.MethodPost, "/api/credentials", map[string]any{"target_id": target, "username": user, "secret": "first-" + user}, http.StatusCreated)["id"].(float64))
}

// TestEveryRotationTellsWhoDependsOnIt is PAMv2's Phase 26, its "done when":
// an in-process receiver gets one verified notice for each path a rotation can
// take, naming what started it. A notice says which credential, where, whose
// and when, and never a secret. The paths: an administrator, the schedule, a
// check-in, the end of a session, a reconciliation that found the target out
// of step, a credential group (each member), and a shared account, once for
// each target that holds it. The agent broker's rotations are the seventh:
// TestTheAgentBrokersRotationIsToldToo, in its own tree.
func TestEveryRotationTellsWhoDependsOnIt(t *testing.T) {
	f := newNoticeFixture(t, true)
	ctx := systemContext(context.Background())
	db := f.target("db-01", "tell=yes")
	cred := f.credential(db, "svc-db")
	made := f.must(http.MethodPost, "/api/rotation-subscriptions", map[string]any{"name": "pipeline", "url": f.rc.srv.URL + "/rotated", "selector": "tell=yes"}, http.StatusCreated)
	secret, _ := made["secret"].(string)
	if len(secret) != 64 {
		t.Fatalf("the subscription's secret, shown once: %v", made)
	}
	f.rc.secret = secret
	subs, _ := f.st.ListRotationSubscriptions(ctx)
	if len(subs) != 1 || subs[0].SecretEnc == "" || strings.Contains(subs[0].SecretEnc, secret) {
		t.Fatalf("the secret as stored: %+v", subs)
	}
	listed := f.must(http.MethodGet, "/api/rotation-notices", nil, http.StatusOK)
	if raw, _ := listed["raw"].(string); strings.TrimSpace(raw) != "[]" {
		t.Fatalf("before any rotation the notices are %v", listed)
	}

	// one sends what is due and returns the one notice the receiver verified.
	sent := func(want int) []rotationnotice.Body {
		t.Helper()
		delivered, failed := f.srv.sendRotationNotices(ctx, time.Now())
		got := f.rc.take()
		if delivered != want || failed != 0 || len(got) != want {
			t.Fatalf("sent %d, failed %d, the receiver verified %d; want %d", delivered, failed, len(got), want)
		}
		return got
	}
	one := func(path, cause string) rotationnotice.Body {
		t.Helper()
		got := sent(1)
		n := got[0]
		if n.Type != rotationnotice.Type || n.CredentialID != cred || n.TargetID != db || n.Target != "db-01" || n.Account != "svc-db" ||
			n.Cause != cause || n.Attempt != 1 || n.RotatedAt.IsZero() || time.Since(n.RotatedAt) > time.Minute {
			t.Fatalf("%s: the notice %+v, want cause %s", path, n, cause)
		}
		return n
	}

	// 1. An administrator rotates it.
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	one("an administrator", store.RotationCauseAdministrator)
	if again, _ := f.srv.sendRotationNotices(ctx, time.Now()); again != 0 || len(f.rc.take()) != 0 {
		t.Fatal("a delivered notice was sent again")
	}
	// 2. The schedule: the secret is older than the policy allows.
	rep := f.srv.runLifecycleOnce(ctx, time.Hour, time.Now().Add(48*time.Hour))
	if rep.Rotated != 1 {
		t.Fatalf("the scheduled pass rotated %d", rep.Rotated)
	}
	one("the schedule", store.RotationCauseSchedule)
	// 3. A check-in.
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", cred), map[string]any{"reason": "maintenance"}, http.StatusCreated)
	if code, out := f.call(http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", cred), "k", nil); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("the check-in: %d %v", code, out)
	}
	one("a check-in", store.RotationCauseCheckIn)
	// 4. The end of a session.
	f.srv.RotateCredentialByID(ctx, cred)
	one("the end of a session", store.RotationCauseSessionEnd)
	// 5. A reconciliation that finds the target out of step, and puts it right.
	f.fc.mu.Lock()
	f.fc.actual = "changed-behind-the-vault"
	f.fc.mu.Unlock()
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/reconcile?remediate=true", cred), nil, http.StatusOK)
	one("a reconciliation", store.RotationCauseReconcile)

	// Every body the receiver was sent: no secret in any, old or new.
	f.rc.mu.Lock()
	bodies := strings.Join(f.rc.bodies, "\n")
	forged := f.rc.forged
	f.rc.mu.Unlock()
	f.fc.mu.Lock()
	current := f.fc.actual
	f.fc.mu.Unlock()
	for _, never := range []string{current, "first-svc-db", "v2:", secret} {
		if never != "" && strings.Contains(bodies, never) {
			t.Fatalf("a notice holds %q", never)
		}
	}
	if forged != 0 {
		t.Fatalf("%d notices did not verify with the shared secret", forged)
	}
	// Each delivery is in the trail.
	events, _ := f.st.ListAudit(ctx, 200)
	deliveredRows := 0
	for _, e := range events {
		if e.Action == "rotation.notice_delivered" && e.Actor == rotationNoticeActor && strings.Contains(e.Detail, "subscription:pipeline") && strings.Contains(e.Detail, "target:db-01") {
			deliveredRows++
		}
	}
	if deliveredRows != 5 {
		t.Fatalf("%d deliveries are in the trail, want 5", deliveredRows)
	}

	// The fake target holds one password for every account: let the new
	// accounts below sign in with theirs.
	anyPassword := func() { f.fc.mu.Lock(); f.fc.actual = ""; f.fc.mu.Unlock() }

	// 6. A credential group: its members rotate together, and each tells.
	anyPassword()
	web := f.target("web-01", "tell=yes")
	c1, c2 := f.credential(web, "svc-a"), f.credential(web, "svc-b")
	gid := int64(f.must(http.MethodPost, "/api/credential-groups", map[string]any{"name": "web-pair"}, http.StatusCreated)["id"].(float64))
	for _, c := range []int64{c1, c2} {
		f.must(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", gid), map[string]any{"credential_id": c}, http.StatusNoContent)
	}
	f.must(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil, http.StatusOK)
	group := sent(2)
	seen := map[int64]bool{}
	for _, n := range group {
		seen[n.CredentialID] = true
		if n.Cause != store.RotationCauseGroup || n.Target != "web-01" {
			t.Fatalf("a group member's notice: %+v", n)
		}
	}
	if !seen[c1] || !seen[c2] {
		t.Fatalf("the group's notices name %v, want both members", seen)
	}

	// 7. A shared account, rotated at its home through one attachment: one
	// rotation, and a notice for each target that holds it and is told.
	anyPassword()
	home := f.target("dc-01", "tell=yes")
	app := f.target("app-01", "tell=yes")
	quiet := f.target("lab-01", "")
	acct := int64(f.must(http.MethodPost, "/api/shared-accounts", map[string]any{"name": "cluster-admin", "username": "cadmin", "secret": "shared-first", "home_target_id": home}, http.StatusCreated)["id"].(float64))
	var attachment int64
	for _, tg := range []int64{home, app, quiet} {
		out := f.must(http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", acct), map[string]any{"target_id": tg}, http.StatusCreated)
		if tg == app {
			attachment = int64(out["id"].(float64))
		}
	}
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", attachment), nil, http.StatusOK)
	shared := sent(2)
	where := map[string]bool{}
	for _, n := range shared {
		where[n.Target] = true
		if n.SharedAccount != "cluster-admin" || n.Account != "cadmin" || n.Cause != store.RotationCauseAdministrator {
			t.Fatalf("a shared account's notice: %+v", n)
		}
	}
	if !where["dc-01"] || !where["app-01"] {
		t.Fatalf("the shared account's notices name %v, want its home and the other target told", where)
	}
}

// TestAReceiverThatIsDown: a subscriber that is down delays its notice and
// never the rotation. The notice waits, is tried again with a growing wait,
// survives a restart of the server, and arrives when the receiver returns;
// one whose receiver never returns is given up on after a day, on record and
// with an alert.
func TestAReceiverThatIsDown(t *testing.T) {
	f := newNoticeFixture(t, true)
	ctx := systemContext(context.Background())
	db := f.target("db-01", "")
	cred := f.credential(db, "svc-db")
	f.rc.secret = f.must(http.MethodPost, "/api/rotation-subscriptions", map[string]any{"name": "pipeline", "url": f.rc.srv.URL + "/rotated", "target_id": db}, http.StatusCreated)["secret"].(string)
	f.rc.setDown(true)

	// The rotation is not held up by a receiver that is down.
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	now := time.Now()
	if d, failed := f.srv.sendRotationNotices(ctx, now); d != 0 || failed != 1 {
		t.Fatalf("with the receiver down: delivered %d, failed %d", d, failed)
	}
	open, _ := f.st.DueRotationNotices(ctx, now.Add(24*time.Hour), 0)
	if len(open) != 1 || open[0].Attempts != 1 || !strings.Contains(open[0].LastError, "503") || open[0].NextAttempt.Sub(now) != time.Minute {
		t.Fatalf("the notice after a failed attempt: %+v", open)
	}
	// Not due again until its wait has passed.
	if d, failed := f.srv.sendRotationNotices(ctx, now.Add(30*time.Second)); d != 0 || failed != 0 {
		t.Fatalf("before its next attempt was due it was tried: %d %d", d, failed)
	}
	// Still down a minute later: the wait doubles.
	if _, failed := f.srv.sendRotationNotices(ctx, now.Add(time.Minute)); failed != 1 {
		t.Fatalf("the second attempt failed %d", failed)
	}
	open, _ = f.st.DueRotationNotices(ctx, now.Add(24*time.Hour), 0)
	if open[0].Attempts != 2 || open[0].NextAttempt.Sub(now.Add(time.Minute)) != 2*time.Minute {
		t.Fatalf("the notice after two failed attempts: %+v", open[0])
	}
	// The server restarts; the receiver returns; the notice arrives, once.
	f.srv = f.server(true)
	f.rc.setDown(false)
	if d, failed := f.srv.sendRotationNotices(ctx, now.Add(10*time.Minute)); d != 1 || failed != 0 {
		t.Fatalf("after the receiver returned: delivered %d, failed %d", d, failed)
	}
	got := f.rc.take()
	if len(got) != 1 || got[0].Attempt != 3 || got[0].CredentialID != cred || got[0].Cause != store.RotationCauseAdministrator {
		t.Fatalf("the notice that arrived: %+v", got)
	}
	wantRow := func(action, needle string) {
		t.Helper()
		events, _ := f.st.ListAudit(ctx, 200)
		for _, e := range events {
			if e.Action == action && strings.Contains(e.Detail, needle) {
				return
			}
		}
		t.Fatalf("no %s row with %q", action, needle)
	}
	wantRow("rotation.notice_delivered", "attempts:3")

	// A receiver that never returns: given up on a day after the rotation.
	f.rc.setDown(true)
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	if _, failed := f.srv.sendRotationNotices(ctx, time.Now()); failed != 1 {
		t.Fatal("the first attempt of the second notice did not fail")
	}
	if _, failed := f.srv.sendRotationNotices(ctx, time.Now().Add(25*time.Hour)); failed != 1 {
		t.Fatal("the attempt a day later did not fail")
	}
	if left, _ := f.st.DueRotationNotices(ctx, time.Now().Add(72*time.Hour), 0); len(left) != 0 {
		t.Fatalf("a notice given up on is still due: %+v", left)
	}
	all, _ := f.st.ListRotationNotices(ctx, 0)
	if len(all) != 2 || all[0].GaveUpAt == nil || all[0].DeliveredAt != nil || all[1].DeliveredAt == nil {
		t.Fatalf("the two notices: %+v", all)
	}
	wantRow("rotation.notice_gave_up", "subscription:pipeline")
	if n := f.alerts.types()["rotation.notice_gave_up"]; n != 1 {
		t.Fatalf("alerts of the giving up: %d", n)
	}
	// The list an administrator reads says what became of each.
	code, _ := f.call(http.MethodGet, "/api/rotation-notices?limit=5", "k", nil)
	if code != http.StatusOK {
		t.Fatalf("the list: %d", code)
	}
	// Removing the subscription removes what is owed to it.
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	subs, _ := f.st.ListRotationSubscriptions(ctx)
	if code, _ := f.call(http.MethodDelete, fmt.Sprintf("/api/rotation-subscriptions/%d", subs[0].ID), "k", nil); code != http.StatusNoContent {
		t.Fatalf("removing the subscription: %d", code)
	}
	if left, _ := f.st.ListRotationNotices(ctx, 0); len(left) != 0 {
		t.Fatalf("a removed subscription's notices are left: %+v", left)
	}
	f.rc.setDown(false)
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	if d, failed := f.srv.sendRotationNotices(ctx, time.Now()); d != 0 || failed != 0 || len(f.rc.take()) != 0 {
		t.Fatal("after the subscription was removed a rotation was told")
	}
}

// TestWhoSubscribesAndWhatAnAddressMustPass: only an administrator
// subscribes an address, the address is https on a host the operator named,
// and it names one target or one selector. With no host named the feature is
// off: its routes are absent, a rotation writes nothing and nobody is called.
func TestWhoSubscribesAndWhatAnAddressMustPass(t *testing.T) {
	f := newNoticeFixture(t, true)
	ctx := systemContext(context.Background())
	db := f.target("db-01", "env=prod")
	cred := f.credential(db, "svc-db")
	ok := map[string]any{"name": "pipeline", "url": f.rc.srv.URL + "/rotated", "target_id": db}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range ok {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	both := with("selector", "env=prod")
	for name, body := range map[string]map[string]any{
		"a host the operator did not name": with("url", "https://elsewhere.example/rotated"),
		"http":                             with("url", strings.Replace(f.rc.srv.URL, "https://", "http://", 1)+"/rotated"),
		"credentials in the address":       with("url", strings.Replace(f.rc.srv.URL, "https://", "https://user:pw@", 1)+"/rotated"),
		"no address":                       with("url", nil),
		"a target and a selector":          both,
		"neither":                          with("target_id", nil),
		"a selector that does not parse":   with("selector", "env prod"),
		"no name":                          with("name", ""),
		"a colon in the name":              with("name", "a:b"),
	} {
		if name == "a selector that does not parse" {
			delete(body, "target_id")
		}
		if code, out := f.call(http.MethodPost, "/api/rotation-subscriptions", "k", body); code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d %v, want 422", name, code, out)
		}
	}
	if code, _ := f.call(http.MethodPost, "/api/rotation-subscriptions", "k", with("target_id", 999999)); code != http.StatusNotFound {
		t.Fatalf("a target that is not there: %d, want 404", code)
	}
	if subs, _ := f.st.ListRotationSubscriptions(ctx); len(subs) != 0 {
		t.Fatalf("a refused subscription was kept: %+v", subs)
	}
	// Whoever manages credentials without being an administrator does not.
	f.must(http.MethodPost, "/api/profiles", map[string]any{"name": "vault-admin", "capabilities": []string{"manage_credentials", "read_inventory", "read_audit"}}, http.StatusCreated)
	delegate := f.must(http.MethodPost, "/api/users", map[string]any{"username": "dee", "role": "vault-admin"}, http.StatusCreated)["token"].(string)
	if code, out := f.call(http.MethodPost, "/api/rotation-subscriptions", delegate, ok); code != http.StatusForbidden {
		t.Fatalf("a delegate subscribing: %d %v, want 403", code, out)
	}
	f.must(http.MethodPost, "/api/rotation-subscriptions", ok, http.StatusCreated)
	if code, _ := f.call(http.MethodPost, "/api/rotation-subscriptions", "k", ok); code != http.StatusConflict {
		t.Fatalf("a second subscription of one name: %d, want 409", code)
	}
	subs, _ := f.st.ListRotationSubscriptions(ctx)
	if code, _ := f.call(http.MethodDelete, fmt.Sprintf("/api/rotation-subscriptions/%d", subs[0].ID), delegate, nil); code != http.StatusForbidden {
		t.Fatalf("a delegate removing a subscription: %d, want 403", code)
	}
	if code, _ := f.call(http.MethodGet, "/api/rotation-subscriptions", delegate, nil); code != http.StatusOK {
		t.Fatalf("a delegate reading the subscriptions: %d", code)
	}
	// The list never holds the secret.
	req := httptest.NewRequest(http.MethodGet, "/api/rotation-subscriptions", nil)
	req.Header.Set("X-API-Key", "k")
	rec := httptest.NewRecorder()
	f.srv.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "v2:") {
		t.Fatalf("the list of subscriptions holds a secret: %s", rec.Body.String())
	}

	// The operator takes the host off the list (a restart with another
	// setting): the notice already owed is not sent to it.
	f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	f.srv = f.server(false)
	if d, failed := f.srv.sendRotationNotices(ctx, time.Now()); d != 0 || failed != 1 || len(f.rc.take()) != 0 {
		t.Fatalf("to a host no longer named: delivered %d, failed %d", d, failed)
	}
	// And with no host named the routes are absent.
	for _, x := range []struct{ method, path string }{
		{http.MethodGet, "/api/rotation-subscriptions"}, {http.MethodPost, "/api/rotation-subscriptions"},
		{http.MethodDelete, "/api/rotation-subscriptions/1"}, {http.MethodGet, "/api/rotation-notices"},
	} {
		if code, _ := f.call(x.method, x.path, "k", ok); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Fatalf("with no host named, %s %s: %d, want 404", x.method, x.path, code)
		}
	}

	// A deployment with no subscription sends nothing and writes nothing.
	plain := newNoticeFixture(t, false)
	pdb := plain.target("db-01", "env=prod")
	pcred := plain.credential(pdb, "svc-db")
	plain.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", pcred), nil, http.StatusOK)
	if d, failed := plain.srv.sendRotationNotices(ctx, time.Now().Add(time.Hour)); d != 0 || failed != 0 {
		t.Fatalf("with no subscription: delivered %d, failed %d", d, failed)
	}
	if all, _ := plain.st.ListRotationNotices(ctx, 0); len(all) != 0 || len(plain.rc.take()) != 0 {
		t.Fatalf("with no subscription a notice exists: %+v", all)
	}
}

// TestADeadReceiverCostsOneTry (the review of 2026-12-16): a receiver that is
// down is tried once a pass, however many of its notices are due; the others
// are counted as failed with its error and wait as it waits.
func TestADeadReceiverCostsOneTry(t *testing.T) {
	f := newNoticeFixture(t, true)
	ctx := systemContext(context.Background())
	db := f.target("db-01", "")
	cred := f.credential(db, "svc-db")
	f.rc.secret = f.must(http.MethodPost, "/api/rotation-subscriptions", map[string]any{"name": "pipeline", "url": f.rc.srv.URL + "/rotated", "target_id": db}, http.StatusCreated)["secret"].(string)
	f.rc.setDown(true)
	for i := 0; i < 3; i++ {
		f.must(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cred), nil, http.StatusOK)
	}
	now := time.Now()
	if d, failed := f.srv.sendRotationNotices(ctx, now); d != 0 || failed != 3 {
		t.Fatalf("three notices to a dead receiver: delivered %d, failed %d", d, failed)
	}
	f.rc.mu.Lock()
	hits := f.rc.hits
	f.rc.mu.Unlock()
	if hits != 1 {
		t.Fatalf("the dead receiver was tried %d times in one pass, want 1", hits)
	}
	open, _ := f.st.DueRotationNotices(ctx, now.Add(24*time.Hour), 0)
	for _, n := range open {
		if n.Attempts != 1 || !strings.Contains(n.LastError, "503") {
			t.Fatalf("a notice counted without a try: %+v", n)
		}
	}
}
