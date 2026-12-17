//go:build pkcs11

package sshca_test

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/sshca/sshdtest"
)

// TestTheCAKeyNeverLeavesItsToken is PAMv2's Phase 27 for pkcs11, against a
// real PKCS#11 token (SoftHSM2 in CI's pkcs11 job): the authority's key is
// made inside the token, sensitive and not extractable; the token refuses to
// hand its value out; a certificate it signs verifies and is accepted by a
// real OpenSSH server; the next start finds the same key; and a key in the
// token that could be extracted is refused.
func TestTheCAKeyNeverLeavesItsToken(t *testing.T) {
	module, pin, token := os.Getenv("PAM_TEST_PKCS11_MODULE"), os.Getenv("PAM_TEST_PKCS11_PIN"), os.Getenv("PAM_TEST_PKCS11_TOKEN")
	if module == "" {
		t.Skip("PAM_TEST_PKCS11_MODULE not set")
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	label := fmt.Sprintf("pamv2-ssh-ca-%d", n)

	signer, err := sshca.NewPKCS11Signer(module, pin, token, label, nil)
	if err != nil {
		t.Fatalf("making the authority's key in the token: %v", err)
	}
	if !signer.Made {
		t.Fatal("a new label did not make a key")
	}
	ca := sshca.New(signer)
	_, cert, err := ca.IssueUser("deploy", time.Minute, "dana@db-01")
	if err != nil {
		t.Fatalf("signing in the token: %v", err)
	}
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.PublicKey().Marshal()) }}
	if err := checker.CheckCert("deploy", cert); err != nil || cert.SignatureKey.Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("the certificate: %v %s", err, cert.SignatureKey.Type())
	}
	if os.Getenv("PAM_TEST_SSHD") != "" {
		sshd := sshdtest.Start(t, ca.PublicKey())
		cs, _, err := ca.IssueUser(sshd.User, time.Minute, "pamv2-hsm")
		if err != nil {
			t.Fatal(err)
		}
		if out, err := sshd.Login(cs, "echo hsm"); err != nil || out != "hsm" {
			t.Fatalf("a real sshd: %q %v\n%s", out, err, sshd.Log())
		}
	}
	pub := ca.PublicKey().Marshal()
	signer.Close()

	// The token will not hand the key's value to anybody, this process
	// included.
	ctx := pkcs11.New(module)
	_ = ctx.Initialize()
	slots, _ := ctx.GetSlotList(true)
	var slot uint
	for _, s := range slots {
		if ti, err := ctx.GetTokenInfo(s); err == nil && strings.TrimSpace(ti.Label) == token {
			slot = s
		}
	}
	sess, err := ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		t.Fatal(err)
	}
	_ = ctx.Login(sess, pkcs11.CKU_USER, pin)
	_ = ctx.FindObjectsInit(sess, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)})
	objs, _, _ := ctx.FindObjects(sess, 1)
	_ = ctx.FindObjectsFinal(sess)
	if len(objs) != 1 {
		t.Fatalf("the private key in the token: %d objects", len(objs))
	}
	if v, err := ctx.GetAttributeValue(sess, objs[0], []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)}); err == nil && len(v) > 0 && len(v[0].Value) > 0 {
		t.Fatal("the token handed out the authority's private value")
	}
	if _, err := ctx.WrapKey(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_WRAP_PAD, nil)}, objs[0], objs[0]); err == nil {
		t.Fatal("the token wrapped the authority's key out")
	}

	// The next start finds the same key and makes none.
	again, err := sshca.NewPKCS11Signer(module, pin, token, label, nil)
	if err != nil || again.Made || string(again.PublicKey().Marshal()) != string(pub) {
		t.Fatalf("the next start: made %v, same key %v, %v", again != nil && again.Made, again != nil && string(again.PublicKey().Marshal()) == string(pub), err)
	}
	again.Close()

	// A key that could leave the token is refused.
	leaky := label + "-leaky"
	_, _, err = ctx.GenerateKeyPair(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_LABEL, leaky),
			pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07})},
		[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_LABEL, leaky),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true)})
	if err != nil {
		t.Fatalf("making an extractable key to refuse: %v", err)
	}
	if _, err := sshca.NewPKCS11Signer(module, pin, token, leaky, nil); err == nil || !strings.Contains(err.Error(), "could leave the token") {
		t.Fatalf("an extractable key: %v", err)
	}
	_ = ctx.Logout(sess)
	_ = ctx.CloseSession(sess)
}

// TestTwoReplicasMakeOneKey (FL, the review of 2026-12-16): two signers that
// start together against one token under one lock, as two replicas under the
// store's leader lock, make one key between them and both sign with it.
func TestTwoReplicasMakeOneKey(t *testing.T) {
	module, pin, token := os.Getenv("PAM_TEST_PKCS11_MODULE"), os.Getenv("PAM_TEST_PKCS11_PIN"), os.Getenv("PAM_TEST_PKCS11_TOKEN")
	if module == "" {
		t.Skip("PAM_TEST_PKCS11_MODULE not set")
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	label := fmt.Sprintf("pamv2-ssh-ca-two-%d", n)
	var mu sync.Mutex
	lock := func(fn func() error) error { mu.Lock(); defer mu.Unlock(); return fn() }
	var wg sync.WaitGroup
	signers := make([]*sshca.PKCS11Signer, 2)
	errs := make([]error, 2)
	for i := range signers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			signers[i], errs[i] = sshca.NewPKCS11Signer(module, pin, token, label, lock)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	defer signers[0].Close()
	defer signers[1].Close()
	if string(signers[0].PublicKey().Marshal()) != string(signers[1].PublicKey().Marshal()) {
		t.Fatal("two replicas made two keys")
	}
	if signers[0].Made == signers[1].Made {
		t.Fatalf("one replica should have made the key and the other found it: made %v and %v", signers[0].Made, signers[1].Made)
	}
	// A third start finds one key, not an ambiguous label.
	third, err := sshca.NewPKCS11Signer(module, pin, token, label, nil)
	if err != nil {
		t.Fatalf("a later start: %v", err)
	}
	third.Close()
}
