// Package escrow seals every current secret to a recipient's public key, so
// the secrets survive the PAM (PAMv2's Phase 20): a database backup carries
// the vault, and opening it needs the KEK and a running PAMv2; an escrow
// export needs only itself and the recipient's private key, which PAMv2
// never holds. PAMv2 can write an export and cannot read one.
//
// The format is hybrid: the payload (the secrets, and what was left out) is
// one AES-256-GCM ciphertext under a random key, whose authenticated data is
// the export's own header; that key is wrapped with RSA-OAEP-SHA256 to the
// recipient. Standard library only, so a person can open one with nothing but
// `pam-server -open-escrow` and the key.
package escrow

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/aesgcm"
	"time"
)

// Format names this version of the file.
const Format = "pamv2-escrow-v1"

// MinRecipientBits is the smallest RSA key a recipient may be.
const MinRecipientBits = 3072

// Secret is one secret as the export holds it: enough to say which secret is
// which without a database.
type Secret struct {
	CredentialID int64  `json:"credential_id,omitempty"`
	Target       string `json:"target,omitempty"`
	Host         string `json:"host,omitempty"`
	Port         int    `json:"port,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Username     string `json:"username"`
	SecretType   string `json:"secret_type"`
	Secret       string `json:"secret"`
	// SharedAccount names the shared account this is (PAMv2's Phase 18),
	// with every target it is attached to; such a secret is in the export
	// once, not once per target.
	SharedAccount string   `json:"shared_account,omitempty"`
	Targets       []string `json:"targets,omitempty"`
}

// LeftOut is a secret the export does not carry, and why.
type LeftOut struct {
	CredentialID int64  `json:"credential_id,omitempty"`
	Target       string `json:"target,omitempty"`
	Username     string `json:"username,omitempty"`
	Why          string `json:"why"`
}

// Payload is what an export holds, once opened.
type Payload struct {
	CreatedAt time.Time `json:"created_at"`
	Secrets   []Secret  `json:"secrets"`
	LeftOut   []LeftOut `json:"left_out"`
}

// Header is the export's clear part: what it is, for whom, and how many.
// It is the ciphertext's authenticated data, so none of it can be changed.
type Header struct {
	Format    string    `json:"format"`
	CreatedAt time.Time `json:"created_at"`
	// Recipient is "sha256:" and the SHA-256 of the recipient key's
	// SubjectPublicKeyInfo: which key opens it.
	Recipient string `json:"recipient"`
	Secrets   int    `json:"secrets"`
	LeftOut   int    `json:"left_out"`
}

// File is an export as written.
type File struct {
	Header     Header `json:"header"`
	Key        []byte `json:"key"` // the payload key, wrapped to the recipient
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// ParseRecipient reads a recipient's public key: PEM "PUBLIC KEY" (PKIX), RSA
// of at least MinRecipientBits.
func ParseRecipient(pemBytes []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New(`escrow: the recipient is not a PEM "PUBLIC KEY"`)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("escrow: the recipient: %w", err)
	}
	k, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("escrow: the recipient is not an RSA key")
	}
	if k.N.BitLen() < MinRecipientBits {
		return nil, fmt.Errorf("escrow: the recipient is %d bits, under %d", k.N.BitLen(), MinRecipientBits)
	}
	return k, nil
}

// Fingerprint is how a header names a recipient.
func Fingerprint(k *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Seal seals p to the recipient and returns the file's bytes.
func Seal(p Payload, to *rsa.PublicKey) ([]byte, Header, error) {
	if p.Secrets == nil {
		p.Secrets = []Secret{}
	}
	if p.LeftOut == nil {
		p.LeftOut = []LeftOut{}
	}
	h := Header{Format: Format, CreatedAt: p.CreatedAt.UTC(), Recipient: Fingerprint(to), Secrets: len(p.Secrets), LeftOut: len(p.LeftOut)}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, Header{}, err
	}
	aad, err := json.Marshal(h)
	if err != nil {
		return nil, Header{}, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, Header{}, err
	}
	gcm, err := aesgcm.New(key)
	if err != nil {
		return nil, Header{}, err
	}
	sealed := gcm.Seal(nil, nil, plain, aad) // #nosec G407 -- the random-nonce AEAD (internal/aesgcm): a nil nonce asks the module to draw one
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, to, key, []byte(Format))
	if err != nil {
		return nil, Header{}, err
	}
	out, err := json.MarshalIndent(File{Header: h, Key: wrapped, Nonce: sealed[:aesgcm.NonceSize], Ciphertext: sealed[aesgcm.NonceSize:]}, "", "  ")
	return out, h, err
}

// Open opens an export with the recipient's private key.
func Open(file []byte, with *rsa.PrivateKey) (*Payload, Header, error) {
	var f File
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, Header{}, fmt.Errorf("escrow: not an export: %w", err)
	}
	if f.Header.Format != Format {
		return nil, Header{}, fmt.Errorf("escrow: format %q, want %q", f.Header.Format, Format)
	}
	if f.Header.Recipient != Fingerprint(&with.PublicKey) {
		return nil, Header{}, errors.New("escrow: this export was sealed to another key")
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, with, f.Key, []byte(Format))
	if err != nil {
		return nil, Header{}, errors.New("escrow: the payload key does not open with this key")
	}
	gcm, err := aesgcm.New(key)
	if err != nil || len(f.Nonce) != aesgcm.NonceSize {
		return nil, Header{}, errors.New("escrow: the export is not whole")
	}
	aad, err := json.Marshal(f.Header)
	if err != nil {
		return nil, Header{}, err
	}
	plain, err := gcm.Open(nil, nil, append(f.Nonce, f.Ciphertext...), aad)
	if err != nil {
		return nil, Header{}, errors.New("escrow: the export was altered, or is not whole")
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, Header{}, err
	}
	if len(p.Secrets) != f.Header.Secrets || len(p.LeftOut) != f.Header.LeftOut {
		return nil, Header{}, errors.New("escrow: the export's counts do not match its contents")
	}
	return &p, f.Header, nil
}

// ParsePrivateKey reads the recipient's private key (PEM PKCS#8 or PKCS#1).
func ParsePrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("escrow: the key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("escrow: the key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("escrow: the key is not RSA")
	}
	return rk, nil
}
