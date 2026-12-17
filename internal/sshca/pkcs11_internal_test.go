//go:build pkcs11

package sshca

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"
)

// TestADroppedSessionIsOpenedAgain (FL, the review of 2026-12-16): when the
// token drops the signer's session (a restart, a timeout), the next
// signature opens another, logs in, finds the same key, and signs.
func TestADroppedSessionIsOpenedAgain(t *testing.T) {
	module, pin, token := os.Getenv("PAM_TEST_PKCS11_MODULE"), os.Getenv("PAM_TEST_PKCS11_PIN"), os.Getenv("PAM_TEST_PKCS11_TOKEN")
	if module == "" {
		t.Skip("PAM_TEST_PKCS11_MODULE not set")
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	s, err := NewPKCS11Signer(module, pin, token, fmt.Sprintf("pamv2-ssh-ca-reopen-%d", n), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pub := string(s.PublicKey().Marshal())
	if err := s.ctx.CloseSession(s.session); err != nil {
		t.Fatal(err)
	}
	ca := New(s)
	if _, _, err := ca.IssueUser("deploy", time.Minute, "after-a-drop"); err != nil {
		t.Fatalf("signing after the token dropped the session: %v", err)
	}
	if string(s.PublicKey().Marshal()) != pub {
		t.Fatal("the key changed under a reopen")
	}
}
