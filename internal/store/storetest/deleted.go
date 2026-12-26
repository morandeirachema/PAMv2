package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// deletedContract is PAMv2's Phase 37 in the store: what is deleted under
// store.KeepDeleted leaves its table, comes back under its own ids with what
// describes it and without the ways in to it, and is gone after its date or on
// a request that stands.
func deletedContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(err, target error) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Fatalf("got %v, want %v", err, target)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	keep := func() (context.Context, *store.Keep) {
		k := &store.Keep{By: "ada", Until: now.Add(30 * 24 * time.Hour)}
		return store.KeepDeleted(ctx, k), k
	}
	restore := func(id int64, name string) *store.Restored {
		t.Helper()
		r, err := st.RestoreDeleted(ctx, id, store.RestoreOptions{Name: name, At: now})
		must(err)
		return r
	}
	credential := func(target int64, user, kind, enc string) *store.Credential {
		t.Helper()
		c := &store.Credential{TargetID: target, Username: user, SecretType: kind}
		must(st.CreateCredential(ctx, c))
		if enc != "" {
			must(st.UpdateCredentialSecretEnc(ctx, c.ID, enc))
		}
		return c
	}
	var targets []int64
	target := func(name string, safe *int64) *store.Target {
		t.Helper()
		tg := &store.Target{Name: name, Host: "10.9.0.1", Port: 22, OSType: "linux", Protocol: "ssh", SafeID: safe, Labels: "env=prod", Critical: true}
		must(st.CreateTarget(ctx, tg))
		if safe != nil {
			must(st.AssignTargetSafe(ctx, tg.ID, safe))
		}
		targets = append(targets, tg.ID)
		return tg
	}
	defer func() {
		for _, id := range targets {
			_ = st.DeleteTarget(ctx, id)
		}
	}()

	safe := &store.Safe{Name: "kept-safe"}
	must(st.CreateSafe(ctx, safe))
	tg := target("kept-db-01", &safe.ID)
	root := credential(tg.ID, "root", store.SecretTypePassword, "env-root")
	must(st.RotateCredentialSecret(ctx, root.ID, "env-root-2", now))
	must(st.SetCredentialDoubleLock(ctx, root.ID, "bob", "verifier", "dl-enc"))
	version := &store.CredentialSecretVersion{CredentialID: root.ID, TargetID: tg.ID, SecretEnc: "env-root", ReplacedBy: "ada", Reason: "rotate"}
	must(st.AddCredentialSecretVersion(ctx, version, 5))
	must(st.RecordPasswordHistory(ctx, root.ID, "hash-1", now, 5))
	dep := &store.CredentialDependency{CredentialID: root.ID, Kind: "windows_service", Host: "app-01", Port: 5985, Name: "svc"}
	must(st.CreateCredentialDependency(ctx, dep))
	must(st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "carol", CredentialID: &root.ID}))
	co := &store.Checkout{CredentialID: root.ID, TargetID: tg.ID, Holder: "carol", CheckedOutAt: now, ExpiresAt: time.Now().Add(time.Hour)}
	must(st.CreateCheckout(ctx, co, now))
	app := &store.AppKey{Name: "kept-app", TokenHash: "kept-app-hash"}
	must(st.CreateAppKey(ctx, app))
	must(st.GrantAppSecret(ctx, &store.AppSecretGrant{AppID: app.ID, CredentialID: root.ID}))

	// --- without the mark a deletion is final, and so is that of what is never kept ---
	final := credential(tg.ID, "final", store.SecretTypePassword, "env-final")
	must(st.DeleteCredential(ctx, final.ID))
	for _, c := range []*store.Credential{
		credential(tg.ID, "unfinished", store.SecretTypePassword, ""),
		credential(tg.ID, "login", "oauth_login", "env-login"),
	} {
		kctx, k := keep()
		must(st.DeleteCredential(kctx, c.ID))
		if k.Item != nil {
			t.Fatalf("a %s credential was kept: %+v", c.Username, k.Item)
		}
	}
	if all, err := st.ListDeleted(ctx); err != nil || len(all) != 0 {
		t.Fatalf("kept, with nothing to keep: %+v %v", all, err)
	}

	// --- a credential: out of reach, then back as it was, with no way in ---
	kctx, k := keep()
	must(st.DeleteCredential(kctx, root.ID))
	if k.Item == nil {
		t.Fatal("the credential was not kept")
	}
	_, err := st.GetCredential(ctx, root.ID)
	want(err, store.ErrNotFound)
	want(st.DeleteCredential(kctx, root.ID), store.ErrNotFound)
	it, err := st.GetDeleted(ctx, k.Item.ID)
	must(err)
	if it.Kind != store.DeletedCredential || it.RefID != root.ID || it.Name != "root" || it.TargetID != tg.ID || it.Target != tg.Name ||
		it.SecretType != store.SecretTypePassword || it.DeletedBy != "ada" || it.DeletedAt.IsZero() || !it.KeepUntil.Equal(k.Until) ||
		!slices.Equal(it.CheckedOutBy, []string{"carol"}) || it.RemovalBy != "" {
		t.Fatalf("the item: %+v", it)
	}
	if len(it.Lost) != 2 || it.Lost[0].Kind != "application" || it.Lost[0].Subject != "kept-app" ||
		it.Lost[1].Kind != "grant" || it.Lost[1].SubjectType != "user" || it.Lost[1].Subject != "carol" || it.Lost[1].Credential != "root" {
		t.Fatalf("what does not come back: %+v", it.Lost)
	}
	secrets, err := st.ListDeletedSecrets(ctx)
	must(err)
	if len(secrets) != 2 {
		t.Fatalf("the envelopes kept: %+v", secrets)
	}
	for _, s := range secrets { // what -rotate-kek does
		if s.TargetID != tg.ID || s.CredentialID != root.ID || !slices.Equal(s.AADs(), []string{store.CredentialAAD(tg.ID, root.ID)}) {
			t.Fatalf("an envelope kept: %+v", s)
		}
		must(st.UpdateDeletedSecretEnc(ctx, s.ID, s.SecretEnc+"-rewrapped"))
	}
	want(st.UpdateDeletedSecretEnc(ctx, 1<<40, "x"), store.ErrNotFound)
	r := restore(it.ID, "ignored")
	if r.Name != "root" || r.Credentials != 1 || len(r.Item.Lost) != 2 {
		t.Fatalf("restored: %+v", r)
	}
	c, err := st.GetCredential(ctx, root.ID)
	must(err)
	if c.SecretEnc != "env-root-2-rewrapped" || c.TargetID != tg.ID || c.DoubleLockHolder != "bob" || c.DoubleLockVerifier != "verifier" ||
		c.DoubleLockEnc != "dl-enc" || c.RotatedAt == nil || !c.RotatedAt.Equal(now) || c.RestoredAt == nil || !c.RestoredAt.Equal(now) {
		t.Fatalf("the credential restored: %+v", c)
	}
	versions, err := st.ListCredentialSecretVersions(ctx, root.ID)
	must(err)
	if len(versions) != 1 || versions[0].ID != version.ID || versions[0].SecretEnc != "env-root-rewrapped" || versions[0].ReplacedBy != "ada" {
		t.Fatalf("its versions: %+v", versions)
	}
	if h, err := st.RecentPasswordHashes(ctx, root.ID, 5); err != nil || !slices.Equal(h, []string{"hash-1"}) {
		t.Fatalf("its history: %v %v", h, err)
	}
	if d, err := st.ListCredentialDependencies(ctx, root.ID); err != nil || len(d) != 1 || d[0].Name != "svc" {
		t.Fatalf("its dependents: %+v %v", d, err)
	}
	if g, err := st.ListTargetGrants(ctx, tg.ID); err != nil || len(g) != 0 {
		t.Fatalf("a grant came back: %+v %v", g, err)
	}
	if g, err := st.ListAppSecretGrants(ctx, app.ID); err != nil || len(g) != 0 {
		t.Fatalf("an application's grant came back: %+v %v", g, err)
	}
	want(st.RemoveDeletedPast(ctx, it.ID, now), store.ErrNotFound)
	_, err = st.RestoreDeleted(ctx, it.ID, store.RestoreOptions{At: now})
	want(err, store.ErrNotFound)

	// A verification, or a new secret, says it signs in.
	must(st.ClearCredentialRestored(ctx, root.ID))
	if c, err := st.GetCredential(ctx, root.ID); err != nil || c.RestoredAt != nil {
		t.Fatalf("checked, and still restored_at: %+v %v", c, err)
	}
	want(st.ClearCredentialRestored(ctx, 1<<40), store.ErrNotFound)
	kctx, k = keep()
	must(st.DeleteCredential(kctx, root.ID))
	restore(k.Item.ID, "")
	must(st.RotateCredentialSecret(ctx, root.ID, "env-root-3", now))
	if metas, err := st.ListCredentialsMeta(ctx, tg.ID, 0, 0); err != nil || len(metas) != 1 || metas[0].RestoredAt != nil {
		t.Fatalf("rotated, and still restored_at: %+v %v", metas, err)
	}

	// --- a target, with a shared account whose home it is ---
	acct := &store.SharedAccount{Name: "kept-acct", Username: "svc-kept", HomeTargetID: &tg.ID}
	must(st.CreateSharedAccount(ctx, acct))
	must(st.SetSharedAccountSecret(ctx, acct.ID, "env-acct"))
	att, err := st.AttachSharedAccount(ctx, acct.ID, tg.ID)
	must(err)
	zsp := credential(tg.ID, "zsp", store.SecretTypeSSHCA, "")
	credential(tg.ID, "login", "oauth_login", "env-login")
	must(st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "carol"}))
	probe := &store.ProbeRule{TargetID: tg.ID, Kind: store.ProbeRuleProcess, Match: "nc", Action: store.ProbeActionNotify, CreatedBy: "ada"}
	must(st.CreateProbeRule(ctx, probe))
	kctx, k = keep()
	must(st.DeleteTarget(kctx, tg.ID))
	_, err = st.GetTarget(ctx, tg.ID)
	want(err, store.ErrNotFound)
	if left, err := st.ListCredentials(ctx, tg.ID, 0, 0); err != nil || len(left) != 0 {
		t.Fatalf("its credentials are still there: %+v %v", left, err)
	}
	if k.Item == nil || k.Item.Credentials != 3 || k.Item.SafeID == nil || *k.Item.SafeID != safe.ID || len(k.Item.Lost) != 1 {
		t.Fatalf("the target kept: %+v", k.Item)
	}
	taken := target(tg.Name, nil)
	_, err = st.RestoreDeleted(ctx, k.Item.ID, store.RestoreOptions{At: now})
	want(err, store.ErrRestoreNameTaken)
	want(err, store.ErrConflict)
	if left, err := st.ListCredentials(ctx, tg.ID, 0, 0); err != nil || len(left) != 0 {
		t.Fatalf("a refused restore left credentials: %+v %v", left, err)
	}
	r = restore(k.Item.ID, "kept-db-01b")
	if r.Name != "kept-db-01b" || r.Credentials != 3 || r.SafeGone || len(r.NotBack) != 0 {
		t.Fatalf("the target restored: %+v", r)
	}
	back, err := st.GetTarget(ctx, tg.ID)
	must(err)
	if back.Name != "kept-db-01b" || back.Labels != "env=prod" || !back.Critical || !back.RequireGrant || back.SafeID == nil || *back.SafeID != safe.ID || !back.CreatedAt.Equal(tg.CreatedAt) {
		t.Fatalf("the target as it came back: %+v", back)
	}
	if g, err := st.ListTargetGrants(ctx, tg.ID); err != nil || len(g) != 0 {
		t.Fatalf("a grant came back with its target: %+v %v", g, err)
	}
	if rules, err := st.ListProbeRules(ctx); err != nil || !slices.ContainsFunc(rules, func(p store.ProbeRule) bool { return p.ID == probe.ID && p.TargetID == tg.ID }) {
		t.Fatalf("its probe rules: %+v %v", rules, err)
	}
	if a, err := st.GetSharedAccount(ctx, acct.ID); err != nil || a.HomeTargetID == nil || *a.HomeTargetID != tg.ID {
		t.Fatalf("the account's home: %+v %v", a, err)
	}
	if c, err := st.GetCredential(ctx, att.ID); err != nil || c.SecretEnc != "env-acct" || c.RestoredAt != nil {
		t.Fatalf("the attachment: %+v %v", c, err)
	}
	if c, err := st.GetCredential(ctx, zsp.ID); err != nil || c.SecretEnc != "" || c.RestoredAt != nil {
		t.Fatalf("the credential that holds no secret: %+v %v", c, err)
	}

	// --- an attachment needs its account, and an account comes back too ---
	kctx, k = keep()
	must(st.DeleteCredential(kctx, att.ID))
	attItem := k.Item.ID
	again, err := st.AttachSharedAccount(ctx, acct.ID, tg.ID)
	must(err)
	_, err = st.RestoreDeleted(ctx, attItem, store.RestoreOptions{At: now})
	want(err, store.ErrRestoreAttachedAgain)
	must(st.DeleteCredential(ctx, again.ID))
	kctx, k = keep()
	must(st.DeleteSharedAccount(kctx, acct.ID))
	acctItem := k.Item.ID
	_, err = st.RestoreDeleted(ctx, attItem, store.RestoreOptions{At: now})
	want(err, store.ErrRestoreAccountGone)
	other := &store.SharedAccount{Name: "kept-acct", Username: "x"}
	must(st.CreateSharedAccount(ctx, other))
	_, err = st.RestoreDeleted(ctx, acctItem, store.RestoreOptions{At: now})
	want(err, store.ErrRestoreNameTaken)
	must(st.DeleteSharedAccount(ctx, other.ID))
	if r := restore(acctItem, ""); r.HomeGone || r.Name != "kept-acct" {
		t.Fatalf("the account restored: %+v", r)
	}
	restore(attItem, "")
	if c, err := st.GetCredential(ctx, att.ID); err != nil || c.SecretEnc != "env-acct" || c.RestoredAt == nil {
		t.Fatalf("the attachment, after its account: %+v %v", c, err)
	}
	must(st.ClearCredentialRestored(ctx, att.ID))
	if a, err := st.GetSharedAccount(ctx, acct.ID); err != nil || a.RestoredAt != nil {
		t.Fatalf("the account, checked through its attachment: %+v %v", a, err)
	}

	// --- a credential needs its target; a target whose safe is gone ---
	kctx, k = keep()
	must(st.DeleteCredential(kctx, zsp.ID))
	zspItem := k.Item.ID
	kctx, k = keep()
	must(st.DeleteTarget(kctx, tg.ID))
	tgItem := k.Item.ID
	_, err = st.RestoreDeleted(ctx, zspItem, store.RestoreOptions{At: now})
	want(err, store.ErrRestoreTargetGone)
	must(st.DeleteSharedAccount(ctx, acct.ID))
	must(st.DeleteSafe(ctx, safe.ID))
	if all, err := st.ListDeleted(ctx); err != nil || len(all) != 2 || all[0].ID != tgItem || all[1].ID != zspItem {
		t.Fatalf("the list, latest first: %+v %v", all, err)
	}
	r = restore(tgItem, "")
	if !r.SafeGone || r.Credentials != 1 || !slices.Equal(r.NotBack, []string{"svc-kept"}) {
		t.Fatalf("restored without its safe and the account: %+v", r)
	}
	if back, err := st.GetTarget(ctx, tg.ID); err != nil || back.SafeID != nil || !back.RequireGrant {
		t.Fatalf("the target without its safe: %+v %v", back, err)
	}
	restore(zspItem, "")

	// --- gone for good: on a request that stands, or past its date ---
	kctx, k = keep()
	must(st.DeleteCredential(kctx, root.ID))
	id := k.Item.ID
	want(st.RemoveDeletedAsked(ctx, id, ""), store.ErrConflict)
	want(st.RefuseDeletedRemoval(ctx, id), store.ErrConflict)
	must(st.AskDeletedRemoval(ctx, id, "ada", "a test", now))
	want(st.AskDeletedRemoval(ctx, id, "bob", "again", now), store.ErrConflict)
	if it, err := st.GetDeleted(ctx, id); err != nil || it.RemovalBy != "ada" || it.RemovalReason != "a test" || it.RemovalAt == nil || !it.RemovalAt.Equal(now) {
		t.Fatalf("the request: %+v %v", it, err)
	}
	want(st.RemoveDeletedAsked(ctx, id, "bob"), store.ErrConflict)
	must(st.RefuseDeletedRemoval(ctx, id))
	want(st.RemoveDeletedAsked(ctx, id, "ada"), store.ErrConflict)
	must(st.AskDeletedRemoval(ctx, id, "ada", "a test", now))
	must(st.RemoveDeletedAsked(ctx, id, "ada"))
	want(st.AskDeletedRemoval(ctx, id, "ada", "a test", now), store.ErrNotFound)

	kctx, k = keep()
	must(st.DeleteTarget(kctx, tg.ID))
	id = k.Item.ID
	want(st.RemoveDeletedPast(ctx, id, k.Until.Add(-time.Second)), store.ErrConflict)
	_, err = st.RestoreDeleted(ctx, id, store.RestoreOptions{At: k.Until})
	want(err, store.ErrRestorePastDate)
	must(st.RemoveDeletedPast(ctx, id, k.Until))
	_, err = st.GetDeleted(ctx, id)
	want(err, store.ErrNotFound)
	if left, err := st.ListDeletedSecrets(ctx); err != nil || len(left) != 0 {
		t.Fatalf("envelopes left behind: %+v %v", left, err)
	}
	must(st.DeleteTarget(ctx, taken.ID))
	must(st.DeleteAppKey(ctx, app.ID))
}
