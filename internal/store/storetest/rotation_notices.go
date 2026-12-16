package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// rotationNoticeContract is PAMv2's Phase 26 in the store: a subscription
// covers one target or a label selector; a rotation writes, in the same step,
// one notice for each subscription that covers the credential's target, with
// what started it; a shared account's rotation tells of every target that
// attaches it; the compare-and-swap rotation writes them too, and a refused
// one writes none; and with no subscription nothing is written.
func rotationNoticeContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	mk := func(name, labels string) *store.Target {
		t.Helper()
		tg := &store.Target{Name: name, Host: "10.9.0.1", Port: 22, OSType: "linux", Protocol: "ssh", Labels: labels}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatalf("CreateTarget: %v", err)
		}
		return tg
	}
	cred := func(tg *store.Target, user string) *store.Credential {
		t.Helper()
		c := &store.Credential{TargetID: tg.ID, Username: user, SecretType: "password", SecretEnc: "v2:first"}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatalf("CreateCredential: %v", err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, "v2:first"); err != nil {
			t.Fatalf("UpdateCredentialSecretEnc: %v", err)
		}
		return c
	}
	db, web, other := mk("rn-db-01", "env=prod,tier=db"), mk("rn-web-01", "env=prod"), mk("rn-lab-01", "env=lab")
	cDB, cWeb, cOther := cred(db, "svc-db"), cred(web, "svc-web"), cred(other, "svc-lab")
	// Everything this makes is removed at the end: the rest of the contract
	// counts rows.
	var subs []int64
	var account int64
	defer func() {
		for _, id := range subs {
			_ = st.DeleteRotationSubscription(ctx, id)
		}
		for _, tg := range []*store.Target{db, web, other} {
			if err := st.DeleteTarget(ctx, tg.ID); err != nil {
				t.Errorf("DeleteTarget: %v", err)
			}
		}
		if account != 0 {
			if err := st.DeleteSharedAccount(ctx, account); err != nil {
				t.Errorf("DeleteSharedAccount: %v", err)
			}
		}
	}()
	open := func() []store.RotationNotice {
		t.Helper()
		due, err := st.DueRotationNotices(ctx, time.Now().Add(time.Minute), 0)
		if err != nil {
			t.Fatalf("DueRotationNotices: %v", err)
		}
		return due
	}

	// No subscription: a rotation writes no notice.
	at := time.Now().UTC().Truncate(time.Second)
	if err := st.RotateCredentialSecret(ctx, cDB.ID, "v2:second", at); err != nil {
		t.Fatalf("RotateCredentialSecret: %v", err)
	}
	if n := open(); len(n) != 0 {
		t.Fatalf("with no subscription a rotation wrote %d notices", len(n))
	}

	byTarget := &store.RotationSubscription{Name: "rn-db-pipeline", URL: "https://hooks.example/db", TargetID: &db.ID, CreatedBy: "ann"}
	bySelector := &store.RotationSubscription{Name: "rn-prod-config", URL: "https://hooks.example/prod", Selector: "env=prod", CreatedBy: "ann"}
	for _, s := range []*store.RotationSubscription{byTarget, bySelector} {
		if err := st.CreateRotationSubscription(ctx, s); err != nil || s.ID == 0 || s.CreatedAt.IsZero() {
			t.Fatalf("CreateRotationSubscription: %+v %v", s, err)
		}
		subs = append(subs, s.ID)
	}
	if err := st.CreateRotationSubscription(ctx, &store.RotationSubscription{Name: "rn-db-pipeline", URL: "https://x.example/", Selector: "a=b"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second subscription of one name: want ErrConflict, got %v", err)
	}
	nowhere := int64(999999)
	if err := st.CreateRotationSubscription(ctx, &store.RotationSubscription{Name: "rn-nowhere", URL: "https://x.example/", TargetID: &nowhere}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a subscription to a target that is not there: want ErrNotFound, got %v", err)
	}
	if err := st.SetRotationSubscriptionSecret(ctx, byTarget.ID, "v2:sealed-shared-secret"); err != nil {
		t.Fatalf("SetRotationSubscriptionSecret: %v", err)
	}
	if got, err := st.GetRotationSubscription(ctx, byTarget.ID); err != nil || got.SecretEnc != "v2:sealed-shared-secret" || got.TargetID == nil || *got.TargetID != db.ID || got.URL != byTarget.URL || got.CreatedBy != "ann" {
		t.Fatalf("GetRotationSubscription: %+v %v", got, err)
	}
	if err := st.SetRotationSubscriptionSecret(ctx, 999999, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("SetRotationSubscriptionSecret missing: want ErrNotFound, got %v", err)
	}
	if _, err := st.GetRotationSubscription(ctx, 999999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRotationSubscription missing: want ErrNotFound, got %v", err)
	}
	if all, err := st.ListRotationSubscriptions(ctx); err != nil || len(all) != 2 || all[0].ID != byTarget.ID || all[1].Selector != "env=prod" {
		t.Fatalf("ListRotationSubscriptions: %+v %v", all, err)
	}

	// A rotation on db-01, started by the schedule: both subscriptions cover it.
	at = at.Add(time.Second)
	if err := st.RotateCredentialSecret(store.WithRotationCause(ctx, store.RotationCauseSchedule), cDB.ID, "v2:third", at); err != nil {
		t.Fatalf("RotateCredentialSecret: %v", err)
	}
	due := open()
	if len(due) != 2 || due[0].SubscriptionID != byTarget.ID || due[1].SubscriptionID != bySelector.ID {
		t.Fatalf("the notices of a rotation two subscriptions cover: %+v", due)
	}
	for _, n := range due {
		if n.CredentialID != cDB.ID || n.TargetID != db.ID || n.Target != "rn-db-01" || n.Username != "svc-db" || n.SharedAccount != "" ||
			n.Cause != store.RotationCauseSchedule || !n.RotatedAt.Equal(at) || n.Attempts != 0 || n.DeliveredAt != nil || n.GaveUpAt != nil {
			t.Fatalf("a notice: %+v", n)
		}
	}
	// On web-01 the selector alone; on the lab target nobody; and a rotation
	// whose caller named no cause says so.
	if err := st.RotateCredentialSecret(ctx, cWeb.ID, "v2:w2", at); err != nil {
		t.Fatal(err)
	}
	if err := st.RotateCredentialSecret(ctx, cOther.ID, "v2:o2", at); err != nil {
		t.Fatal(err)
	}
	due = open()
	if len(due) != 3 || due[2].SubscriptionID != bySelector.ID || due[2].Target != "rn-web-01" || due[2].Cause != store.RotationCauseUnsaid {
		t.Fatalf("after rotations on two more targets: %+v", due)
	}

	// The compare-and-swap rotation tells too, and one it refuses does not.
	swapCtx := store.WithRotationCause(ctx, store.RotationCauseAgentBroker)
	if err := st.SwapCredentialSecret(swapCtx, cWeb.ID, "v2:stale", "v2:w3", at); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap from a stale envelope: want ErrConflict, got %v", err)
	}
	if n := open(); len(n) != 3 {
		t.Fatalf("a refused swap wrote a notice: %d", len(n))
	}
	if err := st.SwapCredentialSecret(swapCtx, cWeb.ID, "v2:w2", "v2:w3", at); err != nil {
		t.Fatalf("SwapCredentialSecret: %v", err)
	}
	if err := st.SwapCredentialSecret(swapCtx, 999999, "a", "b", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("SwapCredentialSecret missing: want ErrNotFound, got %v", err)
	}
	if err := st.RotateCredentialSecret(ctx, 999999, "x", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RotateCredentialSecret missing: want ErrNotFound, got %v", err)
	}
	due = open()
	if len(due) != 4 || due[3].Cause != store.RotationCauseAgentBroker || due[3].CredentialID != cWeb.ID {
		t.Fatalf("after a swap: %+v", due)
	}
	// A write marked as one nobody is told of writes no notice, by either way.
	untold := store.WithoutRotationNotice(swapCtx)
	if err := st.SwapCredentialSecret(untold, cWeb.ID, "v2:w3", "v2:w4", at); err != nil {
		t.Fatalf("SwapCredentialSecret: %v", err)
	}
	if err := st.RotateCredentialSecret(untold, cWeb.ID, "v2:w5", at); err != nil {
		t.Fatalf("RotateCredentialSecret: %v", err)
	}
	if n := open(); len(n) != 4 {
		t.Fatalf("a write nobody is told of wrote a notice: %d open", len(n))
	}

	// Attempts: a failure waits, a delivery ends it, a giving up ends it.
	first := due[0]
	first.Attempts, first.NextAttempt, first.LastError = 1, time.Now().Add(time.Hour), "connection refused"
	if err := st.SaveRotationNoticeAttempt(ctx, &first); err != nil {
		t.Fatalf("SaveRotationNoticeAttempt: %v", err)
	}
	if now, _ := st.DueRotationNotices(ctx, time.Now(), 0); len(now) != 3 {
		t.Fatalf("a notice waiting for its next attempt is due now: %d due", len(now))
	}
	if limited, _ := st.DueRotationNotices(ctx, time.Now().Add(2*time.Hour), 2); len(limited) != 2 || limited[0].ID != first.ID || limited[0].Attempts != 1 || limited[0].LastError != "connection refused" {
		t.Fatalf("due notices, oldest first, at most two: %+v", limited)
	}
	done := time.Now().UTC().Truncate(time.Second)
	first.Attempts, first.DeliveredAt, first.LastError = 2, &done, ""
	second := due[1]
	second.Attempts, second.GaveUpAt, second.LastError = 9, &done, "410 Gone"
	for _, n := range []*store.RotationNotice{&first, &second} {
		if err := st.SaveRotationNoticeAttempt(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveRotationNoticeAttempt(ctx, &store.RotationNotice{ID: 999999}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("SaveRotationNoticeAttempt missing: want ErrNotFound, got %v", err)
	}
	if left := open(); len(left) != 2 {
		t.Fatalf("a delivered notice and one given up are still due: %d open", len(left))
	}
	all, err := st.ListRotationNotices(ctx, 0)
	if err != nil || len(all) != 4 || all[0].ID != due[3].ID || all[3].DeliveredAt == nil || !all[3].DeliveredAt.Equal(done) || all[2].GaveUpAt == nil || all[2].LastError != "410 Gone" {
		t.Fatalf("ListRotationNotices, newest first: %+v %v", all, err)
	}
	if two, _ := st.ListRotationNotices(ctx, 2); len(two) != 2 {
		t.Fatalf("ListRotationNotices(2): %d", len(two))
	}

	// A shared account: one rotation, through any attachment, is a notice
	// for each target that holds it and that a subscription covers.
	acct := &store.SharedAccount{Name: "rn-cluster-admin", Username: "cluster-admin", SecretType: "password", SecretEnc: "v2:acct"}
	if err := st.CreateSharedAccount(ctx, acct); err != nil {
		t.Fatalf("CreateSharedAccount: %v", err)
	}
	account = acct.ID
	onDB, err := st.AttachSharedAccount(ctx, acct.ID, db.ID)
	if err != nil {
		t.Fatalf("AttachSharedAccount: %v", err)
	}
	if _, err := st.AttachSharedAccount(ctx, acct.ID, web.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AttachSharedAccount(ctx, acct.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	before := len(open())
	if err := st.RotateCredentialSecret(store.WithRotationCause(ctx, store.RotationCauseAdministrator), onDB.ID, "v2:acct2", at); err != nil {
		t.Fatalf("rotating a shared account: %v", err)
	}
	shared := open()[before:]
	// db-01 by both subscriptions, web-01 by the selector, the lab target by none.
	if len(shared) != 3 {
		t.Fatalf("a shared account's rotation: %d notices, want 3: %+v", len(shared), shared)
	}
	targets := map[string]int{}
	for _, n := range shared {
		targets[n.Target]++
		if n.SharedAccount != "rn-cluster-admin" || n.Cause != store.RotationCauseAdministrator {
			t.Fatalf("a shared account's notice: %+v", n)
		}
	}
	if targets["rn-db-01"] != 2 || targets["rn-web-01"] != 1 {
		t.Fatalf("a shared account's notices by target: %v", targets)
	}

	// A subscription goes with its notices; one bound to a target goes with
	// the target.
	if err := st.DeleteRotationSubscription(ctx, bySelector.ID); err != nil {
		t.Fatalf("DeleteRotationSubscription: %v", err)
	}
	if err := st.DeleteRotationSubscription(ctx, bySelector.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteRotationSubscription again: want ErrNotFound, got %v", err)
	}
	left, _ := st.ListRotationNotices(ctx, 0)
	for _, n := range left {
		if n.SubscriptionID != byTarget.ID {
			t.Fatalf("a deleted subscription's notice is left: %+v", n)
		}
	}
	if len(left) == 0 {
		t.Fatal("deleting one subscription took another's notices")
	}
}
