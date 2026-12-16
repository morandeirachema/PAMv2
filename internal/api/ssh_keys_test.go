package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/store"
)

func authLine(t *testing.T, key any, prefix, comment string) (string, string) {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
	if prefix != "" {
		l = prefix + " " + l
	}
	return l, ssh.FingerprintSHA256(pub)
}

// TestStandingKeysAreFound is PAMv2's Phase 28 at the API (its run on a real
// OpenSSH server is .github/scripts/real-software/ssh-key-discovery.sh): a
// scan reads every account's authorized_keys through the target's vaulted
// login, on record, and keeps each key with whether PAMv2 manages it. A key
// a vaulted ssh_key credential holds is managed, and so is a line trusting
// PAMv2's own authority; a key added by hand to root is a high finding; one
// key on two targets, a weak key and an unrestricted one are findings too; a
// file the login could not read is said. The findings are the hygiene
// report's, and a target scanned again reads as it is now.
func TestStandingKeysAreFound(t *testing.T) {
	ca := sshca.New(mustTestSigner(t))
	srv, st := newTestServerOpts(t, nil, api.Options{CA: ca})
	ctx := context.Background()

	_, vaultedPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(vaultedPriv, "")
	vaultedPEM := string(pem.EncodeToMemory(block))
	vaultedLine, vaultedFP := authLine(t, vaultedPriv.Public(), "", "pamv2-managed")
	stranger, _, _ := ed25519.GenerateKey(rand.Reader)
	strangerLine, strangerFP := authLine(t, stranger, "", "someone@laptop")
	// An RSA key of 1024 bits, public half only: a FIPS build refuses to
	// generate one (internal/keyscan's tests hold the same line).
	weakPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDFRcy5KzXKcNnIEzGzcK+NXO+j9BrlQAyUJH8EYtW3p6o6PGCwMR2BNvTQWRjn5FLOH3zIZxjWGvCaEBVnCCrcb4Ep+ZMqpu96nm8aUv54DCL4dYN/TWTcOwl7ueB5Gu5/xERwv02YyThrBKPJKGDSFXJ0M+kWMirNwabmHtRSlQ=="))
	if err != nil {
		t.Fatal(err)
	}
	weakLine, weakFP := authLine(t, weakPub.(ssh.CryptoPublicKey).CryptoPublicKey(), `from="10.0.0.0/8"`, "old")
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	backupLine, _ := authLine(t, &ec.PublicKey, `from="10.1.1.1",command="/usr/bin/backup"`, "backup")
	caLine := "cert-authority " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))) + " pamv2"

	output := func(extra string) string {
		return "\n#PAMV2-KEYS root 0 /root/.ssh/authorized_keys\n=" + strangerLine + "\n=" + caLine + "\n" +
			"\n#PAMV2-KEYS deploy 1000 /home/deploy/.ssh/authorized_keys\n=" + vaultedLine + "\n=" + weakLine + "\n=" + backupLine + "\n" + extra +
			"\n#PAMV2-UNREADABLE alice 1001 /home/alice/.ssh/authorized_keys\n"
	}
	target := func(name, out string, zspFirst bool) (int64, *accountScanSSHServer) {
		t.Helper()
		up := startAccountScanSSHServer(t, "root", "pw", out)
		code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": name, "host": up.host, "port": up.port, "os_type": "linux", "protocol": "ssh"})
		if code != http.StatusCreated {
			t.Fatalf("target %s: %d %s", name, code, td)
		}
		id := int64(jsonMap(t, td)["id"].(float64))
		if zspFirst {
			if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "ops", "secret_type": "ssh_ca"}); c != http.StatusCreated {
				t.Fatalf("an ssh_ca credential: %d %s", c, d)
			}
		}
		if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "root", "secret": "pw"}); c != http.StatusCreated {
			t.Fatalf("login credential: %d %s", c, d)
		}
		return id, up
	}
	db, _ := target("db-01", output(""), false)
	if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": db, "username": "deploy", "secret": vaultedPEM, "secret_type": "ssh_key"}); c != http.StatusCreated {
		t.Fatalf("the vaulted key: %d %s", c, d)
	}
	code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", db), testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("a scan: %d %s", code, body)
	}
	keys, _ := st.ListDiscoveredSSHKeys(ctx, db)
	if len(keys) != 5 {
		t.Fatalf("the scan kept %d keys: %+v", len(keys), keys)
	}
	by := map[string]store.DiscoveredSSHKey{}
	for _, k := range keys {
		by[k.Fingerprint] = k
	}
	if k := by[vaultedFP]; !strings.HasPrefix(k.Managed, "credential:") || k.Account != "deploy" {
		t.Fatalf("the vaulted key: %+v", k)
	}
	if k := by[ssh.FingerprintSHA256(ca.PublicKey())]; k.Managed != "ssh-ca" || !k.CertAuthority || k.Account != "root" {
		t.Fatalf("the line trusting PAMv2's authority: %+v", k)
	}
	if k := by[strangerFP]; k.Managed != "" || !k.Privileged || k.Comment != "someone@laptop" {
		t.Fatalf("the key added by hand: %+v", k)
	}
	if k := by[weakFP]; k.KeyType != ssh.KeyAlgoRSA || k.Bits != 1024 || !k.From {
		t.Fatalf("the weak key: %+v", k)
	}
	scans, _ := st.ListSSHKeyScans(ctx)
	if len(scans) != 1 || len(scans[0].Unreadable) != 1 || !strings.HasPrefix(scans[0].Unreadable[0], "alice ") {
		t.Fatalf("the scan: %+v", scans)
	}
	wantAudit(t, st, "target.ssh_keys_scanned", "target:db-01", "keys:5", "unmanaged:3", "unreadable:1")
	wantAudit(t, st, "credential.use", "keyscan")
	wantAudit(t, st, "credential.use", "keyscan-managed")

	// The same hand-placed key on a second target.
	// web-01's root holds the stranger's key, and deploy's vaulted key of
	// db-01, which is managed on db-01's deploy and nowhere else (the review
	// of 2026-12-16). Its login is an ssh_ca credential first, which holds no
	// secret, and a password after it.
	web, _ := target("web-01", "\n#PAMV2-KEYS root 0 /root/.ssh/authorized_keys\n="+strangerLine+"\n="+vaultedLine+"\n", true)
	if code, b := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", web), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("the second scan: %d %s", code, b)
	}
	code, list := do(t, srv, http.MethodGet, "/api/standing-ssh-keys", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("the listing: %d %s", code, list)
	}
	findings := map[string]string{}
	for _, f := range jsonMap(t, list)["findings"].([]any) {
		m := f.(map[string]any)
		findings[m["id"].(string)] = fmt.Sprint(m["subjects"])
	}
	for id, needle := range map[string]string{
		"ssh_key_unmanaged_privileged":  "root@db-01 " + strangerFP,
		"ssh_key_on_many_targets":       strangerFP + " on db-01, web-01",
		"ssh_key_weak":                  "deploy@db-01 " + weakFP,
		"ssh_key_unrestricted":          "root@web-01 " + strangerFP,
		"ssh_key_unmanaged_privileged ": "root@web-01 " + vaultedFP, // a vaulted key on another account than its own
		"ssh_key_scan_incomplete":       "alice@db-01",
	} {
		if !strings.Contains(findings[strings.TrimSpace(id)], needle) {
			t.Fatalf("%s: %q, want it to name %q", id, findings[id], needle)
		}
	}
	for _, managed := range []string{"deploy@db-01 " + vaultedFP, ssh.FingerprintSHA256(ca.PublicKey())} {
		for id, subjects := range findings {
			if strings.Contains(subjects, managed) {
				t.Fatalf("a managed key is a finding of %s: %s", id, subjects)
			}
		}
	}
	// The listing for one target is that target's.
	if code, one := do(t, srv, http.MethodGet, fmt.Sprintf("/api/standing-ssh-keys?target_id=%d", web), testAPIKey, nil); code != http.StatusOK || len(jsonMap(t, one)["keys"].([]any)) != 2 {
		t.Fatalf("one target's keys: %d %s", code, one)
	}
	// The hygiene report carries the checks and the findings.
	code, rep := do(t, srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(rep), `"ssh_key_unmanaged_privileged"`) || !strings.Contains(string(rep), `"theme":"ssh_keys"`) {
		t.Fatalf("the hygiene report: %d %s", code, rep)
	}
	// Who may: reading is an auditor's, scanning a target manager's.
	auditor := seedUser(t, srv, "audrey", "auditor")
	if code, _ := do(t, srv, http.MethodGet, "/api/standing-ssh-keys", auditor, nil); code != http.StatusOK {
		t.Fatalf("an auditor reading: %d", code)
	}
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", db), auditor, nil); code != http.StatusForbidden {
		t.Fatalf("an auditor scanning: %d", code)
	}
	user := seedUser(t, srv, "uma", "user")
	if code, _ := do(t, srv, http.MethodGet, "/api/standing-ssh-keys", user, nil); code != http.StatusForbidden {
		t.Fatalf("a user reading the keys: %d", code)
	}
	// A target that is not ssh, and one with no login, are not scanned.
	code, wd := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "win-01", "host": "10.0.0.7", "port": 5986, "os_type": "windows", "protocol": "winrm"})
	if code != http.StatusCreated {
		t.Fatal(code)
	}
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", int64(jsonMap(t, wd)["id"].(float64))), testAPIKey, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("a winrm target: %d", code)
	}
}
