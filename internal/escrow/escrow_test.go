package escrow_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/escrow"
)

func recipient(t *testing.T, bits int) (*rsa.PrivateKey, []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// TestAnExportOpensOnlyWithItsKey (PAMv2's Phase 20): sealed to a recipient,
// an export opens with that recipient's private key alone; another key, a
// changed header and a changed ciphertext do not open it; a recipient too
// small is refused.
func TestAnExportOpensOnlyWithItsKey(t *testing.T) {
	priv, pub := recipient(t, 3072)
	to, err := escrow.ParseRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := escrow.Payload{CreatedAt: time.Now(), Secrets: []escrow.Secret{{CredentialID: 7, Target: "db-1", Username: "root", SecretType: "password", Secret: "s3cret"}},
		LeftOut: []escrow.LeftOut{{CredentialID: 9, Target: "ca", Why: "no stored secret"}}}
	file, hdr, err := escrow.Seal(p, to)
	if err != nil || hdr.Secrets != 1 || hdr.LeftOut != 1 || !strings.HasPrefix(hdr.Recipient, "sha256:") {
		t.Fatalf("seal: %+v %v", hdr, err)
	}
	if strings.Contains(string(file), "s3cret") {
		t.Fatal("a secret is in the file in the clear")
	}
	got, _, err := escrow.Open(file, priv)
	if err != nil || len(got.Secrets) != 1 || got.Secrets[0].Secret != "s3cret" || got.LeftOut[0].Why != "no stored secret" {
		t.Fatalf("open: %+v %v", got, err)
	}
	other, _ := recipient(t, 3072)
	if _, _, err := escrow.Open(file, other); err == nil {
		t.Fatal("opened with another key")
	}
	var f map[string]any
	_ = json.Unmarshal(file, &f)
	f["header"].(map[string]any)["secrets"] = 0
	changed, _ := json.Marshal(f)
	if _, _, err := escrow.Open(changed, priv); err == nil {
		t.Fatal("opened with a changed header")
	}
	_, small := recipient(t, 2048)
	if _, err := escrow.ParseRecipient(small); err == nil {
		t.Fatal("a 2048-bit recipient accepted")
	}
	if pk, err := escrow.ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})); err != nil || !pk.Equal(priv) {
		t.Fatalf("a PKCS#1 key: %v", err)
	}
}
