package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/escrow"
)

// TestOpenEscrowNeedsOnlyTheFileAndTheKey (PAMv2's Phase 20): pam-server
// -open-escrow FILE -key KEY reads nothing else (no environment, no
// database, no KEK) and prints which secret is which.
func TestOpenEscrowNeedsOnlyTheFileAndTheKey(t *testing.T) {
	clearPAMEnv(t)
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	file, _, err := escrow.Seal(escrow.Payload{CreatedAt: time.Now(), Secrets: []escrow.Secret{{CredentialID: 3, Target: "db-1", Host: "db-1.corp", Username: "postgres", SecretType: "password", Secret: "restored-pw"}}}, &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exportPath, keyPath := filepath.Join(dir, "escrow.json"), filepath.Join(dir, "recipient.pem")
	if err := os.WriteFile(exportPath, file, 0o600); err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runOpenEscrow(exportPath, keyPath, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"target": "db-1"`, `"host": "db-1.corp"`, `"username": "postgres"`, `"secret": "restored-pw"`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the opened export lacks %s:\n%s", want, out.String())
		}
	}
	if err := runOpenEscrow(exportPath, "", &out); err == nil {
		t.Fatal("opened without a key")
	}
}
