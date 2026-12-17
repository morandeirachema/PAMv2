//go:build linux

package keyscan

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// sh runs a command in this machine's /bin/sh, as the target's would.
func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput() // #nosec G204 -- the commands under test
	if err != nil {
		t.Fatalf("sh: %v\n%s", err, out)
	}
	return string(out)
}

func keyLine(t *testing.T, options, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment
	if options != "" {
		line = options + " " + line
	}
	return line, ssh.FingerprintSHA256(sp)
}

// TestARemovalTakesOutTheKeyAndNothingElse runs both commands in a real shell
// against a real file: the stranger's key goes, twice where it is written
// twice, and every other byte of the file stays, a missing final newline, a
// CRLF line, comments and options included; the file keeps its mode.
func TestARemovalTakesOutTheKeyAndNothingElse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "it's home", ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "authorized_keys")
	stranger, fp := keyLine(t, "", "someone@laptop")
	ops, _ := keyLine(t, `from="10.0.0.0/8",no-pty`, "ops")
	backup, _ := keyLine(t, "", "backup")
	content := "# keys of this host\n" + ops + "\r\n" + stranger + "\n\n" + backup + "\n" + "no-agent-forwarding " + stranger + "\n" + "# #PAMV2-REMOVED is no marker here\n" + ops
	if err := os.WriteFile(file, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	read, err := ReadCommand(file)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := ParseRead(sh(t, read))
	if err != nil {
		t.Fatalf("ParseRead: %v", err)
	}
	real, _ := filepath.EvalSymlinks(file)
	if fr.Path != real || len(fr.Hash) != 64 || len(fr.Lines) != 8 {
		t.Fatalf("the read: %+v", fr)
	}
	lines := Lines(fr.Lines, fp)
	if len(lines) != 2 || lines[0] != 3 || lines[1] != 6 {
		t.Fatalf("the stranger's lines: %v", lines)
	}
	rm, err := RemoveCommand(fr.Path, fr.Hash, lines)
	if err != nil {
		t.Fatal(err)
	}
	if err := ParseRemove(sh(t, rm)); err != nil {
		t.Fatalf("the removal: %v", err)
	}
	got, _ := os.ReadFile(file)
	want := "# keys of this host\n" + ops + "\r\n" + "\n" + backup + "\n" + "# #PAMV2-REMOVED is no marker here\n" + ops
	if string(got) != want {
		t.Fatalf("the file after:\n%q\nwant\n%q", got, want)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o640 {
		t.Fatalf("the file's mode is %v", st.Mode().Perm())
	}
	// The hash is the file's before: the same command again finds it changed.
	if err := ParseRemove(sh(t, rm)); !errors.Is(err, ErrChanged) {
		t.Fatalf("a removal against a file that changed: %v, want ErrChanged", err)
	}
	if again, _ := os.ReadFile(file); string(again) != want {
		t.Fatal("a refused removal changed the file")
	}
}

// TestARemovalReadsWhatTheScanReads: a link resolved, a link into /proc and a
// missing file refused, and a path that is not a key file never built.
func TestARemovalReadsWhatTheScanReads(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "keys")
	line, fp := keyLine(t, "", "x")
	if err := os.WriteFile(real, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ssh1 := filepath.Join(root, "a", ".ssh")
	_ = os.MkdirAll(ssh1, 0o700)
	if err := os.Symlink(real, filepath.Join(ssh1, "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	cmd, _ := ReadCommand(filepath.Join(ssh1, "authorized_keys"))
	fr, err := ParseRead(sh(t, cmd))
	resolved, _ := filepath.EvalSymlinks(real)
	if err != nil || fr.Path != resolved || len(Lines(fr.Lines, fp)) != 1 {
		t.Fatalf("a linked file: %+v %v", fr, err)
	}
	ssh2 := filepath.Join(root, "b", ".ssh")
	_ = os.MkdirAll(ssh2, 0o700)
	_ = os.Symlink("/dev/zero", filepath.Join(ssh2, "authorized_keys"))
	cmd, _ = ReadCommand(filepath.Join(ssh2, "authorized_keys"))
	if _, err := ParseRead(sh(t, cmd)); !errors.Is(err, ErrNoFile) {
		t.Fatalf("a link to a device: %v, want ErrNoFile", err)
	}
	cmd, _ = ReadCommand(filepath.Join(root, "c", ".ssh", "authorized_keys"))
	if _, err := ParseRead(sh(t, cmd)); !errors.Is(err, ErrNoFile) {
		t.Fatalf("a missing file: %v, want ErrNoFile", err)
	}
	for _, bad := range []string{"/etc/shadow", "relative/.ssh/authorized_keys", "/root/.ssh/authorized_keys\n/etc/shadow", "/root/.ssh/authorized_keys.bak"} {
		if _, err := ReadCommand(bad); !errors.Is(err, ErrNotAKeyFile) {
			t.Fatalf("ReadCommand(%q): %v, want ErrNotAKeyFile", bad, err)
		}
	}
	if _, err := RemoveCommand("/f", "nothex", []int{1}); !errors.Is(err, ErrNotAKeyFile) {
		t.Fatalf("a removal without a hash: %v", err)
	}
	if _, err := RemoveCommand("/f", strings.Repeat("a", 64), nil); !errors.Is(err, ErrNotAKeyFile) {
		t.Fatalf("a removal of no line: %v", err)
	}
}

// TestAReadIsParsedStrictly: a forged header in the output, a missing hash,
// and an early end are refused.
func TestAReadIsParsedStrictly(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for _, out := range []string{
		"",
		"#PAMV2-FILE /k\n",
		"#PAMV2-FILE /k\n#PAMV2-HASH \n=x\n",
		"#PAMV2-FILE /k\n#PAMV2-HASH " + h + "\nnot behind =\n",
		"junk\n#PAMV2-FILE /k\n#PAMV2-HASH " + h + "\n",
	} {
		if _, err := ParseRead(out); err == nil {
			t.Fatalf("ParseRead(%q) took it", out)
		}
	}
	if fr, err := ParseRead("#PAMV2-FILE /k\n#PAMV2-HASH " + h + "\n=#PAMV2-FILE /etc/shadow\n"); err != nil || len(fr.Lines) != 1 || fr.Path != "/k" {
		t.Fatalf("a file line that looks like a header: %+v %v", fr, err)
	}
	if err := ParseRemove("something else\n"); !errors.Is(err, ErrNotRemoved) {
		t.Fatalf("no confirmation: %v", err)
	}
}

// TestARemovalWritesOnlyTheFileItRead: the path swapped after the read for a
// link to another file, or the file made a hard link to another, is refused,
// and the other file is never written (the review of 2026-12-17: a root
// login wrote an account owner's content into /etc/sudoers.d that way).
func TestARemovalWritesOnlyTheFileItRead(t *testing.T) {
	for _, swap := range []string{"symlink", "hardlink", "replaced"} {
		t.Run(swap, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "home", ".ssh")
			_ = os.MkdirAll(dir, 0o700)
			file := filepath.Join(dir, "authorized_keys")
			weak, fp := keyLine(t, "", "weak")
			bait := weak + "\nbob ALL=(ALL) NOPASSWD: ALL\n"
			_ = os.WriteFile(file, []byte(bait), 0o600)
			read, _ := ReadCommand(file)
			fr, err := ParseRead(sh(t, read))
			if err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(root, "sudoers-bob")
			switch swap {
			case "symlink":
				_ = os.Remove(file)
				_ = os.WriteFile(victim+".src", []byte(bait), 0o600)
				_ = os.Symlink(victim, file)
			case "hardlink":
				_ = os.Link(file, victim)
			case "replaced":
				_ = os.Remove(file)
				_ = os.WriteFile(file, []byte(bait), 0o600) // same bytes, another inode: harmless, but not the file read
			}
			rm, _ := RemoveCommand(fr.Path, fr.Hash, Lines(fr.Lines, fp))
			err = ParseRemove(sh(t, rm))
			switch swap {
			case "symlink":
				if !errors.Is(err, ErrChanged) && !errors.Is(err, ErrNoFile) {
					t.Fatalf("a path swapped for a link: %v", err)
				}
				if _, serr := os.Stat(victim); serr == nil {
					t.Fatal("the link's target was written")
				}
			case "hardlink":
				if !errors.Is(err, ErrChanged) {
					t.Fatalf("a file with two links: %v", err)
				}
				if got, _ := os.ReadFile(victim); string(got) != bait {
					t.Fatalf("the other link changed: %q", got)
				}
			case "replaced":
				// The path names a regular file with the content read: the
				// removal is of that file, which is the account's own.
				if err != nil {
					t.Fatalf("a file rewritten with the same bytes: %v", err)
				}
			}
		})
	}
}
