package api

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

type schedFake struct {
	mu          sync.Mutex
	actual      string
	verifyCalls int
	down        bool // the target refuses every rotation
}

// Rotate records newSecret as the on-target password, or fails while down.
func (f *schedFake) Rotate(_ context.Context, _ store.Target, _, _, newSecret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("dial tcp: connection refused")
	}
	f.actual = newSecret
	return nil
}

// setDown makes the fake target refuse, or accept again, every rotation.
func (f *schedFake) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

// Verify returns a non-nil error (drift) when secret does not match the
// on-target password.
func (f *schedFake) Verify(_ context.Context, _ store.Target, _, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyCalls++
	if f.actual != "" && secret != f.actual {
		return context.DeadlineExceeded // any non-nil error = drift
	}
	return nil
}

// newSchedTestServer builds a server with one seeded target and password
// credential wired to the given fake connector, returning the server and credential.
func newSchedTestServer(t *testing.T, fc *schedFake) (*Server, *store.Credential) {
	t.Helper()
	ctx := context.Background()
	masterKey, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	target := &store.Target{Name: "t", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: "password"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, "orig", store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
		t.Fatal(err)
	}
	cred.SecretEnc = enc
	resolver, err := auth.NewResolver(st, "testkey", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, v, resolver, nil, Options{
		Rotators:  map[string]rotate.Rotator{"ssh": fc},
		Verifiers: map[string]rotate.Verifier{"ssh": fc},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, cred
}

// TestLifecycleWorkerReconcileOnly verifies a report-only pass (maxAge 0) rotates
// nothing and reports no drift.
func TestLifecycleWorkerReconcileOnly(t *testing.T) {
	fc := &schedFake{}
	srv, _ := newSchedTestServer(t, fc)
	// maxAge 0 = report only, credential young: nothing rotated, nothing drifted.
	rep := srv.runLifecycleOnce(systemContext(context.Background()), 0, time.Now())
	if rep.Checked != 1 || rep.OutOfSync != 0 || rep.Rotated != 0 {
		t.Fatalf("reconcile-only pass = %+v", rep)
	}
}

// TestLifecycleWorkerDetectsDrift verifies the pass flags an out-of-band password
// change as out_of_sync.
func TestLifecycleWorkerDetectsDrift(t *testing.T) {
	fc := &schedFake{}
	srv, _ := newSchedTestServer(t, fc)
	fc.mu.Lock()
	fc.actual = "changed-out-of-band"
	fc.mu.Unlock()
	rep := srv.runLifecycleOnce(systemContext(context.Background()), 0, time.Now())
	if rep.OutOfSync != 1 {
		t.Fatalf("expected 1 out_of_sync, got %+v", rep)
	}
}

// TestLifecycleWorkerRotatesByMaxAge verifies a credential older than maxAge is
// rotated and re-vaulted, stamping rotated_at.
func TestLifecycleWorkerRotatesByMaxAge(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	// Pretend two hours have passed with a one-hour max age: the credential is
	// stale and must be rotated.
	future := time.Now().Add(2 * time.Hour)
	rep := srv.runLifecycleOnce(systemContext(context.Background()), time.Hour, future)
	if rep.Rotated != 1 {
		t.Fatalf("expected 1 rotation, got %+v", rep)
	}
	// The store now holds a rotated_at and a new secret.
	got, err := srv.store.GetCredential(context.Background(), cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RotatedAt == nil {
		t.Fatal("rotated_at not stamped by the worker")
	}
	secret, err := srv.vault.Decrypt(context.Background(), got.SecretEnc, store.CredentialAAD(got.TargetID, got.ID))
	if err != nil {
		t.Fatal(err)
	}
	if secret == "orig" {
		t.Fatal("secret was not rotated by the worker")
	}
}

// TestRotateCredentialByID proves the proxy's post-session hook rotates the
// credential and stamps rotated_at.
func TestRotateCredentialByID(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	srv.RotateCredentialByID(context.Background(), cred.ID)
	got, err := srv.store.GetCredential(context.Background(), cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RotatedAt == nil {
		t.Fatal("RotateCredentialByID did not rotate the credential")
	}
	// A missing credential is a safe no-op (no panic).
	srv.RotateCredentialByID(context.Background(), 999999)
}

// TestRotateCredentialByIDAuditsStart proves the post-session rotation records
// an attempt (credential.rotate_started) before the external password change, so
// a crash mid-rotation leaves a detectable trail, plus credential.rotate on
// success.
func TestRotateCredentialByIDAuditsStart(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	srv.RotateCredentialByID(context.Background(), cred.ID)
	events, err := srv.store.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var started, done bool
	for _, e := range events {
		switch e.Action {
		case "credential.rotate_started":
			started = true
		case "credential.rotate":
			done = true
		}
	}
	if !started {
		t.Error("expected credential.rotate_started before the rotation")
	}
	if !done {
		t.Error("expected credential.rotate on success")
	}
}

// TestSweepExpiredCheckoutRotates proves the worker invalidates the secret of an
// expired checkout that was never checked back in.
func TestSweepExpiredCheckoutRotates(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	ctx := context.Background()

	// An expired, unreturned checkout (created in the past so it isn't auto-closed).
	co := &store.Checkout{CredentialID: cred.ID, TargetID: cred.TargetID, Holder: "alice", ExpiresAt: time.Now().Add(-time.Hour)}
	if err := srv.store.CreateCheckout(ctx, co, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}

	if n := srv.sweepExpiredCheckouts(ctx, time.Now()); n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	got, err := srv.store.GetCredential(ctx, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RotatedAt == nil {
		t.Fatal("expired checkout should have triggered a rotation")
	}
	if _, err := srv.store.GetActiveCheckout(ctx, cred.ID, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("swept checkout should be returned, got %v", err)
	}
}

// auditFailStore makes AppendAudit fail on demand.
type auditFailStore struct {
	store.Store
	fail bool
}

func (f *auditFailStore) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if f.fail {
		return errors.New("audit store unavailable")
	}
	return f.Store.AppendAudit(ctx, e)
}

// TestRotateRefusedWhenStartCannotBeAudited proves a rotation leaves the target
// untouched when its rotate_started record cannot be written: the vaulted secret
// must not be used to change a privileged account unrecorded.
func TestRotateRefusedWhenStartCannotBeAudited(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	fs := &auditFailStore{Store: srv.store, fail: true}
	srv.store = fs

	target, err := fs.GetTarget(context.Background(), cred.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.rotateCredential(context.Background(), cred, target)
	if !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("rotateCredential with a failing audit store: err = %v, want errAuditUnavailable", err)
	}
	fc.mu.Lock()
	touched := fc.actual != ""
	fc.mu.Unlock()
	if touched {
		t.Fatal("the target's password was changed although the rotation could not be audited")
	}
	got, err := fs.GetCredential(context.Background(), cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RotatedAt != nil {
		t.Fatal("rotated_at was stamped for a refused rotation")
	}
}

// TestReconcileRefusedWhenStartCannotBeAudited proves a reconcile does not log
// in to the target with the vaulted secret when its start record cannot be
// written, and reports the credential "refused" rather than "out_of_sync".
func TestReconcileRefusedWhenStartCannotBeAudited(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	fs := &auditFailStore{Store: srv.store, fail: true}
	srv.store = fs
	target, err := fs.GetTarget(context.Background(), cred.TargetID)
	if err != nil {
		t.Fatal(err)
	}

	res := srv.reconcileOne(context.Background(), cred, target, false)
	if res.Status != "refused" {
		t.Fatalf("status = %q, want refused: %+v", res.Status, res)
	}
	fc.mu.Lock()
	calls := fc.verifyCalls
	fc.mu.Unlock()
	if calls != 0 {
		t.Fatalf("the target was contacted %d time(s) although the reconcile could not be audited", calls)
	}

	fs.fail = false
	if res := srv.reconcileOne(context.Background(), cred, target, false); res.Status != "in_sync" {
		t.Fatalf("with the audit store back, status = %q, want in_sync: %+v", res.Status, res)
	}
}

// TestSweepRetriesAnExpiredCheckoutUntilItRotates proves the sweep does not
// give up on a secret its holder still knows: a pass whose rotation fails
// leaves the lease unreturned, and the next pass rotates it. Before this test
// the first pass closed the lease, and nothing ever tried again.
func TestSweepRetriesAnExpiredCheckoutUntilItRotates(t *testing.T) {
	fc := &schedFake{}
	srv, cred := newSchedTestServer(t, fc)
	ctx := context.Background()
	co := &store.Checkout{CredentialID: cred.ID, TargetID: cred.TargetID, Holder: "alice", ExpiresAt: time.Now().Add(-time.Hour)}
	if err := srv.store.CreateCheckout(ctx, co, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}

	fc.setDown(true)
	for pass := 1; pass <= 2; pass++ {
		if n := srv.sweepExpiredCheckouts(ctx, time.Now()); n != 0 {
			t.Fatalf("pass %d with the target down rotated %d, want 0", pass, n)
		}
		got, err := srv.store.GetCheckout(ctx, co.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ReturnedAt != nil {
			t.Fatalf("pass %d: the lease was closed although its secret still works; nothing would retry it", pass)
		}
	}

	fc.setDown(false)
	if n := srv.sweepExpiredCheckouts(ctx, time.Now()); n != 1 {
		t.Fatalf("with the target back the sweep rotated %d, want 1", n)
	}
	got, err := srv.store.GetCheckout(ctx, co.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ReturnedAt == nil {
		t.Fatal("the lease is still open after its secret was rotated")
	}
	secret, err := srv.vault.Decrypt(ctx, mustCred(t, srv, cred.ID).SecretEnc, store.CredentialAAD(cred.TargetID, cred.ID))
	if err != nil || secret == "orig" {
		t.Fatalf("the vaulted secret is %q (err %v); want the rotated one", secret, err)
	}
}

// mustCred reads a credential from the server's store or fails the test.
func mustCred(t *testing.T, srv *Server, id int64) *store.Credential {
	t.Helper()
	c, err := srv.store.GetCredential(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
