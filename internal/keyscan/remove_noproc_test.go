//go:build darwin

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

// TestATargetWithoutProcRemovesNothing: a removal holds the file it read
// through /proc; where there is none (this Mac), nothing is removed and the
// file is as it was.
func TestATargetWithoutProcRemovesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	_ = os.MkdirAll(dir, 0o700)
	file := filepath.Join(dir, "authorized_keys")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	_ = os.WriteFile(file, []byte(line+"\n"), 0o600)
	read, _ := ReadCommand(file)
	out, err := exec.Command("/bin/sh", "-c", read).Output() // #nosec G204 -- the command under test
	if err != nil {
		t.Fatal(err)
	}
	fr, err := ParseRead(string(out))
	if err != nil {
		t.Fatal(err)
	}
	rm, _ := RemoveCommand(fr.Path, fr.Hash, Lines(fr.Lines, ssh.FingerprintSHA256(sp)))
	out, _ = exec.Command("/bin/sh", "-c", rm).Output() // #nosec G204 -- the command under test
	if err := ParseRemove(string(out)); !errors.Is(err, ErrNoProc) {
		t.Fatalf("a removal without /proc: %v (%q)", err, out)
	}
	if got, _ := os.ReadFile(file); string(got) != line+"\n" {
		t.Fatal("the file changed")
	}
}
