package keyscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

func line(t *testing.T, key any, prefix, comment string) (string, string) {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		l += " " + comment
	}
	if prefix != "" {
		l = prefix + " " + l
	}
	return l, ssh.FingerprintSHA256(pub)
}

// TestParseWhatTheCommandPrints: keys by account, file and uid; options read;
// sizes known; unreadable files reported; a line that is not a key counted,
// not guessed at; comments and blank lines passed over.
func TestParseWhatTheCommandPrints(t *testing.T) {
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	l1, fp1 := line(t, ed, "", "ops@laptop")
	l2, fp2 := line(t, &ec.PublicKey, `from="10.0.0.0/8",command="/usr/bin/backup",no-pty`, "backup")
	l3, _ := weakRSALine(t, "", "")
	l4, _ := line(t, ed, `cert-authority,principals="deploy"`, "the old ca")
	// What the command prints: a header, then each line of the file behind
	// "=". A file's own line that looks like a header is content, and moves
	// nothing (the review of 2026-12-16).
	out := "\n#PAMV2-KEYS root 0 /root/.ssh/authorized_keys\n=" + l1 + "\n=# a comment\n=\n=" + l3 + "\n=not a key at all\n" +
		"=#PAMV2-KEYS nobody 65534 /x\n=#PAMV2-KEYS a b\n" +
		"\n#PAMV2-KEYS deploy 1000 /home/deploy/.ssh/authorized_keys\n=" + l2 + "\n=" + l4 + "\n" +
		"\n#PAMV2-UNREADABLE alice 1001 /home/alice/.ssh/authorized_keys\n" +
		"\n#PAMV2-UNREADABLE toor 0 /var/toor/.ssh/authorized_keys2\n=stray line after an unreadable header\n"
	r := Parse(out)
	if len(r.Keys) != 4 || r.Bad != 1 || len(r.Unreadable) != 2 {
		t.Fatalf("parsed %d keys, %d bad, %d unreadable: %+v", len(r.Keys), r.Bad, len(r.Unreadable), r)
	}
	k := r.Keys[0]
	if k.Account != "root" || !k.Privileged || k.Fingerprint != fp1 || k.Type != ssh.KeyAlgoED25519 || k.Bits != 256 || k.Comment != "ops@laptop" || k.From || k.Command {
		t.Fatalf("root's ed25519 key: %+v", k)
	}
	if k := r.Keys[1]; k.Type != ssh.KeyAlgoRSA || k.Bits != 1024 || Weak(k) == "" {
		t.Fatalf("a 1024-bit RSA key: %+v %q", k, Weak(k))
	}
	k = r.Keys[2]
	if k.Account != "deploy" || k.Privileged || k.Fingerprint != fp2 || k.Bits != 384 || !k.From || !k.Command || k.CertAuthority || !strings.Contains(k.Options, "no-pty") {
		t.Fatalf("deploy's restricted key: %+v", k)
	}
	if k := r.Keys[3]; !k.CertAuthority {
		t.Fatalf("a cert-authority line: %+v", k)
	}
	if u := r.Unreadable[1]; u.Account != "toor" || !u.Privileged || !strings.HasSuffix(u.File, "authorized_keys2") {
		t.Fatalf("an unreadable root file: %+v", u)
	}
	if Weak(r.Keys[0]) != "" || Weak(r.Keys[2]) != "" {
		t.Fatal("a sound key judged weak")
	}
}

// TestJudgeTheEstate: each check raises what it should and nothing it should
// not; a managed key, and a line that trusts an authority, are no findings.
func TestJudgeTheEstate(t *testing.T) {
	k := func(acct string, priv bool, fp string, managed string, from bool) Key {
		return Key{Account: acct, Privileged: priv, Fingerprint: fp, Type: ssh.KeyAlgoED25519, Bits: 256, Managed: managed, From: from}
	}
	targets := []Target{
		{Name: "db-01", Keys: []Key{k("root", true, "SHA256:stranger", "", false), k("root", true, "SHA256:vaulted", "credential:7", false), k("deploy", false, "SHA256:shared", "", true)},
			Unreadable: []Unreadable{{Account: "alice", File: "/home/alice/.ssh/authorized_keys"}}},
		{Name: "web-01", Keys: []Key{k("deploy", false, "SHA256:shared", "", true), {Account: "old", Fingerprint: "SHA256:dsa", Type: KeyTypeDSA, Managed: "credential:9"},
			{Account: "deploy", Fingerprint: "SHA256:ca", Type: ssh.KeyAlgoED25519, CertAuthority: true}}, Partial: true},
	}
	got := map[string][]string{}
	for _, f := range Judge(targets) {
		got[f.ID] = f.Subjects
		if len(f.Remediation) == 0 || !strings.HasPrefix(f.Remediation[len(f.Remediation)-1], "Verify:") {
			t.Fatalf("%s: its remediation does not end with how to verify", f.ID)
		}
	}
	want := map[string][]string{
		"ssh_key_unmanaged_privileged": {"root@db-01 SHA256:stranger"},
		"ssh_key_on_many_targets":      {"SHA256:shared on db-01, web-01"},
		"ssh_key_weak":                 {"old@web-01 SHA256:dsa (DSA (OpenSSH has refused it since 7.0))"},
		"ssh_key_unrestricted":         {"deploy@web-01 SHA256:ca", "root@db-01 SHA256:stranger"}, // the foreign authority's line too
		"ssh_key_scan_incomplete":      {"alice@db-01 /home/alice/.ssh/authorized_keys", "web-01 (the answer was cut short)"},
	}
	for id, w := range want {
		if strings.Join(got[id], "|") != strings.Join(w, "|") {
			t.Errorf("%s: %q, want %q", id, got[id], w)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("findings %v", got)
	}
	if f := Judge(nil); len(f) != 0 {
		t.Fatalf("nothing scanned: %v", f)
	}
}

// TestTheCommandIsFixed: it reads and prints, and writes nothing.
func TestTheCommandIsFixed(t *testing.T) {
	for _, w := range []string{" > ", ">>", "rm ", "chmod", "mv ", "tee", "sed -i"} {
		if strings.Contains(Command, w) {
			t.Fatalf("the scan's command holds %q", w)
		}
	}
}

// TestTheCommandInARealShell runs Command in /bin/sh over a passwd file and
// home directories of the test's own (the command's /etc/passwd swapped for
// it), and parses what it printed: keys from both files, a .ssh that cannot be
// entered reported as unreadable, an account with no home passed over.
func TestTheCommandInARealShell(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root every file is readable, which is what this checks is not")
	}
	dir := t.TempDir()
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	l1, fp1 := line(t, ed, "", "first")
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l2, fp2 := line(t, &ec.PublicKey, `from="10.1.2.3"`, "second")
	mk := func(home string, files map[string]string, mode os.FileMode) {
		t.Helper()
		ssh := filepath.Join(dir, home, ".ssh")
		if err := os.MkdirAll(ssh, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(ssh, name), []byte(body+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(ssh, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ssh, 0o700) })
	}
	// root's file also holds a line that looks like a header, which sshd
	// ignores as a comment and the scan must too.
	mk("root", map[string]string{"authorized_keys": "#PAMV2-KEYS nobody 65534 /x\n" + l1, "authorized_keys2": l2}, 0o700)
	mk("locked", map[string]string{"authorized_keys": l1}, 0o000)
	if err := os.MkdirAll(filepath.Join(dir, "closed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "closed"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "closed"), 0o700) })
	// FK: a key file that is a link into /dev or /proc is said and not read:
	// a /proc file reports itself as a regular file, and /proc/kmsg would
	// hold the scan (and, read as root, be emptied). One that links to an
	// ordinary file elsewhere is read, as sshd reads it. /proc is Linux's:
	// where there is none, the /dev case stands for it.
	procLink := false
	if _, err := os.Stat("/proc/self/status"); err == nil {
		procLink = true
		if err := os.MkdirAll(filepath.Join(dir, "proclink", ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/proc/self/status", filepath.Join(dir, "proclink", ".ssh", "authorized_keys")); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"devlink", "filelink"} {
		if err := os.MkdirAll(filepath.Join(dir, h, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "devlink", ".ssh", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(dir, "keys-kept-elsewhere")
	if err := os.WriteFile(elsewhere, []byte(l2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "filelink", ".ssh", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	passwd := filepath.Join(dir, "passwd")
	body := "root:x:0:0:root:" + filepath.Join(dir, "root") + ":/bin/sh\n" +
		"locked:x:1001:1001::" + filepath.Join(dir, "locked") + ":/bin/sh\n" +
		"nobody:x:65534:65534::" + filepath.Join(dir, "absent") + ":/usr/sbin/nologin\n" +
		"homeless:x:1002:1002:::/bin/sh\n" +
		"closed:x:1003:1003::" + filepath.Join(dir, "closed") + ":/bin/sh\n" +
		"devlink:x:1004:1004::" + filepath.Join(dir, "devlink") + ":/bin/sh\n" +
		"filelink:x:1005:1005::" + filepath.Join(dir, "filelink") + ":/bin/sh\n"
	if procLink {
		body += "proclink:x:1006:1006::" + filepath.Join(dir, "proclink") + ":/bin/sh\n"
	}
	if err := os.WriteFile(passwd, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", strings.Replace(Command, "/etc/passwd", passwd, 1))
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the command hung: a link to a device was read")
	}
	if err != nil {
		t.Fatalf("the command in sh: %v\n%s", err, out)
	}
	r := Parse(string(out))
	if len(r.Keys) != 3 || r.Keys[0].Fingerprint != fp1 || !r.Keys[0].Privileged || r.Keys[1].Fingerprint != fp2 || !r.Keys[1].From ||
		!strings.HasSuffix(r.Keys[1].File, "authorized_keys2") || r.Keys[2].Account != "filelink" || r.Keys[2].Fingerprint != fp2 {
		t.Fatalf("keys: %+v\n%s", r.Keys, out)
	}
	var devlink *Unreadable
	for i := range r.Unreadable {
		if r.Unreadable[i].Account == "devlink" {
			devlink = &r.Unreadable[i]
		}
	}
	want := 4
	if procLink {
		want = 5
		if last := r.Unreadable[len(r.Unreadable)-1]; last.Account != "proclink" || !strings.Contains(last.File, "-> /proc/") {
			t.Fatalf("a link into /proc: %+v\n%s", r.Unreadable, out)
		}
	}
	if len(r.Unreadable) != want || r.Unreadable[0].Account != "locked" || r.Unreadable[2].Account != "closed" || r.Bad != 0 ||
		devlink == nil || !strings.HasSuffix(devlink.File, "-> /dev/zero") {
		t.Fatalf("unreadable: %+v bad %d\n%s", r.Unreadable, r.Bad, out)
	}
}

// weakRSA1024 is the public half of an RSA key of 1024 bits, made once with
// ssh-keygen: a FIPS build refuses to generate one, and a weak key is what the
// tests need. Public only; its private half was never kept.
const weakRSA1024 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDFRcy5KzXKcNnIEzGzcK+NXO+j9BrlQAyUJH8EYtW3p6o6PGCwMR2BNvTQWRjn5FLOH3zIZxjWGvCaEBVnCCrcb4Ep+ZMqpu96nm8aUv54DCL4dYN/TWTcOwl7ueB5Gu5/xERwv02YyThrBKPJKGDSFXJ0M+kWMirNwabmHtRSlQ=="

// weakRSALine is weakRSA1024 as an authorized_keys line, and its fingerprint.
func weakRSALine(t *testing.T, prefix, comment string) (string, string) {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(weakRSA1024))
	if err != nil {
		t.Fatal(err)
	}
	l := weakRSA1024
	if comment != "" {
		l += " " + comment
	}
	if prefix != "" {
		l = prefix + " " + l
	}
	return l, ssh.FingerprintSHA256(pub)
}

// TestWhatTheReviewFound (the review of 2026-12-16): a DSA key is read and
// judged weak, a NUL or broken UTF-8 in a comment is stored as text, a line
// past MaxLine cuts the output and says so, and a foreign authority's line
// on root is the high finding.
func TestWhatTheReviewFound(t *testing.T) {
	// A DSA public key: "ssh-dss", p of 1024 bits, then q, g, y.
	mpint := func(n int, b byte) []byte {
		v := make([]byte, n)
		v[0] = b
		return append(binary.BigEndian.AppendUint32(nil, uint32(n)), v...)
	}
	blob := append(binary.BigEndian.AppendUint32(nil, 7), "ssh-dss"...)
	blob = append(blob, mpint(128, 0x7f)...)
	blob = append(blob, mpint(20, 0x01)...)
	blob = append(blob, mpint(128, 0x02)...)
	blob = append(blob, mpint(128, 0x03)...)
	dsa := "ssh-dss " + base64.StdEncoding.EncodeToString(blob) + " old\x00box\xff"
	r := Parse("\n#PAMV2-KEYS root 0 /root/.ssh/authorized_keys\n=" + dsa + "\n=from=\"10.0.0.1\" " + dsa + "\n")
	if len(r.Keys) != 2 || r.Bad != 0 {
		t.Fatalf("DSA lines: %+v", r)
	}
	k := r.Keys[0]
	if k.Type != KeyTypeDSA || k.Bits != 1023 || Weak(k) == "" || !strings.HasPrefix(k.Fingerprint, "SHA256:") || !utf8.ValidString(k.Comment) || strings.ContainsRune(k.Comment, 0) {
		t.Fatalf("a DSA key: %+v", k)
	}
	if !r.Keys[1].From || r.Keys[1].Options != `from="10.0.0.1"` {
		t.Fatalf("a DSA key's options: %+v", r.Keys[1])
	}
	long := "\n#PAMV2-KEYS root 0 /root/.ssh/authorized_keys\n=" + strings.Repeat("A", MaxLine+10) + "\n#PAMV2-KEYS deploy 1000 /home/deploy/.ssh/authorized_keys\n"
	if r := Parse(long); !r.Cut {
		t.Fatal("a line past MaxLine did not cut the output")
	}
	got := map[string][]string{}
	for _, f := range Judge([]Target{{Name: "db-01", Keys: []Key{{Account: "root", Privileged: true, Fingerprint: "SHA256:foreign", Type: "ssh-ed25519", CertAuthority: true, Options: `cert-authority,principals="root"`}}}}) {
		got[f.ID] = f.Subjects
	}
	if strings.Join(got["ssh_key_unmanaged_privileged"], "") != "root@db-01 SHA256:foreign" || len(got["ssh_key_unrestricted"]) != 0 {
		t.Fatalf("a foreign authority on root: %v", got)
	}
}
