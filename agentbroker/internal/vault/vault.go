// Package vault is PAMvMCP's at-rest encryption for every secret it holds: the
// credentials an agent's tool call is executed with, the bearer secrets handed
// to upstream MCP servers, and the long-lived keys the server keeps in custody.
//
// It uses envelope encryption. Each secret is sealed with its own fresh random
// data key (AES-256-GCM, a random nonce per call, additional authenticated data
// bound to the owning record), and that data key is wrapped by a Key Encryption
// Key (KEK). The KEK is pluggable: a local key for development and tests, and a
// KMS/HSM-backed provider in production so the root key never sits beside the
// ciphertext. Tokens carry a version prefix ("v1:") so the format and the keys
// can evolve without a flag day.
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	tokenPrefix = "v1:"
	dekSize     = 32 // AES-256 data key
	nonceSize   = 12 // GCM standard nonce
)

// ErrInvalidToken is returned for any token that fails to decrypt: wrong
// version, tampered bytes, wrong AAD or a KEK that cannot unwrap the data key.
// The cause is deliberately not distinguished — a caller holding ciphertext it
// did not produce learns nothing from the failure mode.
var ErrInvalidToken = errors.New("vault: invalid or tampered token")

// Vault seals and opens secrets under a KEK.
type Vault struct {
	kek KEK
}

// GenerateMasterKey returns a fresh 256-bit key, raw-urlsafe-base64 encoded,
// suitable for PAM_MASTER_KEY with the local KEK.
func GenerateMasterKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key), nil
}

// New builds a vault over a local KEK derived from masterKey (dev/test).
func New(masterKey string) (*Vault, error) {
	kek, err := NewLocalKEK(masterKey)
	if err != nil {
		return nil, err
	}
	return &Vault{kek: kek}, nil
}

// NewWithKEK builds a vault over any KEK provider.
func NewWithKEK(kek KEK) *Vault { return &Vault{kek: kek} }

// KEKID reports the KEK provider identifier, for logging.
func (v *Vault) KEKID() string { return v.kek.ID() }

// Encrypt seals plaintext bound to aad under a fresh data key wrapped by the
// KEK. The token decrypts only with the same aad, so a ciphertext copied onto
// another record fails authentication instead of revealing a secret that does
// not belong there.
//
// Token layout after the prefix, raw-urlsafe-base64:
//
//	uint16(len(wrappedDEK)) || wrappedDEK || nonce(12) || ciphertext
func (v *Vault) Encrypt(ctx context.Context, plaintext, aad string) (string, error) {
	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		return "", err
	}
	defer zero(dek)

	aead, err := newGCM(dek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nil, nonce, []byte(plaintext), []byte(aad))

	wrapped, err := v.kek.Wrap(ctx, dek)
	if err != nil {
		return "", fmt.Errorf("vault: wrap data key: %w", err)
	}
	if len(wrapped) > 0xffff {
		return "", errors.New("vault: wrapped data key too large")
	}
	buf := make([]byte, 2+len(wrapped)+nonceSize+len(ct))
	binary.BigEndian.PutUint16(buf, uint16(len(wrapped)))
	n := 2
	n += copy(buf[n:], wrapped)
	n += copy(buf[n:], nonce)
	copy(buf[n:], ct)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Decrypt reverses Encrypt. Every failure is ErrInvalidToken.
func (v *Vault) Decrypt(ctx context.Context, token, aad string) (string, error) {
	raw, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok {
		return "", fmt.Errorf("%w: unknown token version", ErrInvalidToken)
	}
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil || len(blob) < 2 {
		return "", ErrInvalidToken
	}
	wl := int(binary.BigEndian.Uint16(blob))
	if len(blob) < 2+wl+nonceSize+1 {
		return "", ErrInvalidToken
	}
	wrapped := blob[2 : 2+wl]
	nonce := blob[2+wl : 2+wl+nonceSize]
	ct := blob[2+wl+nonceSize:]

	dek, err := v.kek.Unwrap(ctx, wrapped)
	if err != nil {
		return "", ErrInvalidToken
	}
	defer zero(dek)
	aead, err := newGCM(dek)
	if err != nil {
		return "", ErrInvalidToken
	}
	pt, err := aead.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return "", ErrInvalidToken
	}
	return string(pt), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// zero overwrites transient key material.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
