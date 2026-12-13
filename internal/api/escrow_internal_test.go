package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/escrow"
	"github.com/morandeirachema/pamv2/internal/store"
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
