package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/escrow"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestAnExportRestoresEverySecret is PAMv2's Phase 20: an export opened with
// nothing but its file and the recipient's private key gives back every
// current secret, each named by its target, host and account; a shared
// account once, with the targets that hold it; a credential with no stored
// secret and a target the deployment keeps are left out, and the export says
// so; the trail recorded the export, with the file's digest, before it was
// written; and a deployment that names no recipient writes nothing.
func TestAnExportRestoresEverySecret(t *testing.T) {
	srv, st, _ := trailServer(t)
	ctx := context.Background()
	seal := func(c *store.Credential, secret string) {
		t.Helper()
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		if secret == "" {
			return
		}
		enc, err := srv.vault.Encrypt(ctx, secret, store.CredentialAAD(c.TargetID, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	target := func(name string) int64 {
		t.Helper()
		tg := &store.Target{Name: name, Host: name + ".corp", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		return tg.ID
	}
	web, db, vaultbox, app1, app2 := target("web"), target("db"), target("vaultbox"), target("app-1"), target("app-2")
	want := map[string]string{"root@web": "web-pw", "postgres@db": "db-pw"}
	seal(&store.Credential{TargetID: web, Username: "root", SecretType: store.SecretTypePassword}, "web-pw")
	seal(&store.Credential{TargetID: db, Username: "postgres", SecretType: store.SecretTypePassword}, "db-pw")
	seal(&store.Credential{TargetID: web, Username: "ca", SecretType: store.SecretTypeSSHCA}, "")
	seal(&store.Credential{TargetID: vaultbox, Username: "root", SecretType: store.SecretTypePassword}, "kept-in")
	a := &store.SharedAccount{Name: "corp-svc", Username: "svc"}
	if err := st.CreateSharedAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	enc, _ := srv.vault.Encrypt(ctx, "domain-pw", store.SharedAccountAAD(a.ID))
	if err := st.SetSharedAccountSecret(ctx, a.ID, enc); err != nil {
		t.Fatal(err)
	}
	for _, tid := range []int64{app1, app2} {
		if _, err := st.AttachSharedAccount(ctx, a.ID, tid); err != nil {
			t.Fatal(err)
		}
	}

	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// No recipient: nothing is written, and nothing runs.
	srv.RunEscrowWorker(ctx, EscrowPolicy{Dir: dir, Interval: time.Hour})
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a deployment that names no recipient wrote %d files", len(entries))
	}

	path, err := srv.escrowExport(ctx, EscrowPolicy{Recipient: &priv.PublicKey, Dir: dir, Interval: time.Hour, Exclude: map[string]bool{"vaultbox": true}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the export file: %v %v", fi, err)
	}
	// Restored with nothing but the file and the key.
	file, err := os.ReadFile(path) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	p, hdr, err := escrow.Open(file, priv)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range p.Secrets {
		if s.SharedAccount != "" {
			got["shared:"+s.SharedAccount+":"+strings.Join(s.Targets, ",")] = s.Secret
			continue
		}
		got[s.Username+"@"+s.Target] = s.Secret
	}
	want["shared:corp-svc:app-1,app-2"] = "domain-pw"
	if len(got) != len(want) {
		t.Fatalf("restored %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("restored %s as %q, want %q", k, got[k], v)
		}
	}
	whys := []string{}
	for _, l := range p.LeftOut {
		whys = append(whys, l.Target+": "+l.Why)
	}
	if len(p.LeftOut) != 2 || !strings.Contains(strings.Join(whys, "|"), "web: no stored secret") || !strings.Contains(strings.Join(whys, "|"), "vaultbox: the deployment marks") {
		t.Fatalf("left out: %v", whys)
	}
	// Recorded with the file's digest.
	sum := sha256.Sum256(file)
	rows, _ := st.ListAudit(ctx, 1000)
	found := false
	for _, e := range rows {
		if e.Action == "escrow.export" && strings.Contains(e.Detail, "sha256:"+hex.EncodeToString(sum[:])) && strings.Contains(e.Detail, "secrets:3") &&
			strings.Contains(e.Detail, "recipient:"+hdr.Recipient) && e.Actor == escrowActor {
			found = true
		}
	}
	if !found {
		t.Fatal("no escrow.export row names the file's digest")
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("the directory holds %d files, want the one export", len(entries))
	}
}

// failingIntent fails the escrow's intent row only.
type failingIntent struct {
	*memstore.Memstore
}

func (f failingIntent) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == "escrow.export_started" {
		return errors.New("audit store unavailable")
	}
	return f.Memstore.AppendAudit(ctx, e)
}

// TestAnExportIsRecordedBeforeItOpensAnything (fixed in v0.3.1): an export
// opens every vaulted secret, so its intent, escrow.export_started, is on the
// trail before the first is opened, and an export whose intent cannot be
// written opens nothing. It opened them all and recorded the export only
// after. A credential here does not decrypt: had the export opened it, it
// would have failed at "open".
func TestAnExportIsRecordedBeforeItOpensAnything(t *testing.T) {
	ctx := context.Background()
	st := failingIntent{memstore.New()}
	key, _ := vault.GenerateMasterKey()
	v, _ := vault.New(key)
	resolver, err := auth.NewResolver(st, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, v, resolver, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tg := &store.Target{Name: "web", Host: "web.corp", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	c := &store.Credential{TargetID: tg.ID, Username: "root", SecretType: store.SecretTypePassword}
	if err := st.CreateCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, c.ID, "v2:does-not-open"); err != nil {
		t.Fatal(err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := srv.escrowExport(ctx, EscrowPolicy{Recipient: &priv.PublicKey, Dir: dir}, time.Now()); err == nil {
		t.Fatal("an export whose intent could not be recorded ran")
	}
	rows, _ := st.ListAudit(ctx, 100)
	stage := ""
	for _, e := range rows {
		if e.Action == "escrow.export_failed" {
			stage = e.Detail
		}
	}
	if !strings.Contains(stage, "stage:audit") {
		t.Fatalf("the export failed at %q, want before anything was opened (stage:audit)", stage)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("%d files written", len(entries))
	}
}

// TestAnExportKeepsBackWhatItMust (fixed in v0.3.1): a DoubleLocked secret is
// guarded from any one administrator by its holder's second password, and an
// export does not carry it; PAM_ESCROW_EXCLUDE keeps a target back whatever
// capitals either was written in, and a name that matches no target is on the
// record, since its secrets are not kept back.
func TestAnExportKeepsBackWhatItMust(t *testing.T) {
	srv, st, _ := trailServer(t)
	ctx := context.Background()
	target := func(name string) int64 {
		t.Helper()
		tg := &store.Target{Name: name, Host: "h.corp", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		return tg.ID
	}
	seal := func(tid int64, user, secret, holder string) {
		t.Helper()
		c := &store.Credential{TargetID: tid, Username: user, SecretType: store.SecretTypePassword, DoubleLockHolder: holder}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		enc, err := srv.vault.Encrypt(ctx, secret, store.CredentialAAD(tid, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	web, hsm := target("web"), target("Prod-HSM")
	seal(web, "root", "web-pw", "")
	seal(web, "dba", "locked-pw", "alice")
	seal(hsm, "admin", "hsm-pw", "")
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	path, err := srv.escrowExport(ctx, EscrowPolicy{Recipient: &priv.PublicKey, Dir: t.TempDir(), Exclude: escrow.ParseExclude("prod-hsm, retired-box")}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(path) // #nosec G304 -- the test's own temporary file
	p, _, err := escrow.Open(file, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Secrets) != 1 || p.Secrets[0].Secret != "web-pw" {
		t.Fatalf("exported %+v, want root@web alone", p.Secrets)
	}
	whys := []string{}
	for _, l := range p.LeftOut {
		whys = append(whys, l.Username+"@"+l.Target+": "+l.Why)
	}
	joined := strings.Join(whys, "|")
	if !strings.Contains(joined, "dba@web: DoubleLocked") || !strings.Contains(joined, "admin@Prod-HSM: the deployment marks") {
		t.Fatalf("left out: %v", whys)
	}
	rows, _ := st.ListAudit(ctx, 100)
	intent := false
	for _, e := range rows {
		intent = intent || (e.Action == "escrow.export_started" && strings.Contains(e.Detail, `exclude_unmatched:"retired-box"`))
	}
	if !intent {
		t.Fatal("the intent row does not name the exclusion that matches no target")
	}
}
