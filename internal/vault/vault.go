// Package vault implements hardened at-rest encryption for secrets using
// envelope encryption: each secret is sealed with a fresh random data key
// (AES-256-GCM, random nonce, AAD bound to the owning record), and that data
// key is wrapped by a Key Encryption Key (KEK). The KEK is pluggable — a local
// key for dev/test, or a KMS/HSM (e.g. HashiCorp Vault Transit) in production,
// so the root key never lives beside the ciphertext. Tokens are versioned
// ("v2:") to allow the format and keys to evolve.
//
// Both programs use this vault. The agent broker's own vault, until PAMv2's
// Phase 2, wrote "v1:" tokens: the same envelope, its data key wrapped under
// PAM_MASTER_KEY with another AAD. A vault built with ReadsV1 still opens them;
// none writes one, and `pam-server -rewrap` converts them.
package vault

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/aesgcm"
	"strings"
)

const (
	tokenPrefix = "v2:"
	dekSize     = 32 // AES-256 data key
	nonceSize   = 12 // GCM nonce

	// v1Prefix and v1KEKAAD are the agent broker's token format before
	// PAMv2's Phase 2: read through ReadsV1, never written.
	v1Prefix = "v1:"
	v1KEKAAD = "pamvmcp-dek"
)

var ErrInvalidToken = errors.New("vault: invalid or tampered token")

type Vault struct {
	kek KEK
	// v1 opens the data keys of v1: tokens (AES-256-GCM under the master key
	// they were sealed with). Nil unless the vault was built with ReadsV1.
	v1 cipher.AEAD
}

// GenerateMasterKey returns a fresh 256-bit key, urlsafe-base64 encoded,
// suitable for PAM_MASTER_KEY with the local KEK (dev/test).
func GenerateMasterKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key), nil
}

// New builds a vault with a local KEK from masterKey. Convenience for dev/test;
// production wiring should build a KEK via NewKEK and call NewWithKEK.
func New(masterKey string) (*Vault, error) {
	kek, err := NewLocalKEK(masterKey)
	if err != nil {
		return nil, err
	}
	return &Vault{kek: kek}, nil
}

// NewWithKEK builds a vault over any KEK provider.
func NewWithKEK(kek KEK) *Vault { return &Vault{kek: kek} }

// KEKID reports the underlying KEK/provider identifier (for logging).
func (v *Vault) KEKID() string { return v.kek.ID() }

// ReadsV1 returns a vault over the same KEK that also opens the agent broker's
// v1: tokens, whose data keys its own vault wrapped under masterKey (a
// PAM_MASTER_KEY) with the AAD "pamvmcp-dek". It writes v2: like any other:
// a v1: token is read until a re-wrap converts it, and never written again.
func (v *Vault) ReadsV1(masterKey string) (*Vault, error) {
	key, err := decodeB64(strings.TrimSpace(masterKey))
	if err != nil || len(key) != 32 {
		return nil, errors.New("vault: the master key of v1: tokens must be 32 bytes, urlsafe-base64 encoded")
	}
	defer zero(key)
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &Vault{kek: v.kek, v1: aead}, nil
}

// IsCurrent reports whether token is in the format Encrypt writes. A token that
// opens but is not current is one a re-wrap converts.
func IsCurrent(token string) bool { return strings.HasPrefix(token, tokenPrefix) }

// IsV1 reports whether token is one the agent broker sealed before PAMv2's
// Phase 2: only a vault built with ReadsV1 opens it, and -rewrap converts it.
func IsV1(token string) bool { return strings.HasPrefix(token, v1Prefix) }

// Encrypt seals plaintext bound to aad (e.g. "target:42") under a fresh data
// key wrapped by the KEK. The token only decrypts with the same aad, so a token
// copied onto another record fails authentication.
//
// Token layout (after the "v2:" prefix, base64url):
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
	// nonce || ciphertext, the nonce drawn by the module (aesgcm, PAMv2's
	// Phase 22): the layout this token has always had.
	sealed := aead.Seal(nil, nil, []byte(plaintext), []byte(aad)) // #nosec G407 -- the random-nonce AEAD (internal/aesgcm): a nil nonce asks the module to draw one

	wrapped, err := v.kek.Wrap(ctx, dek)
	if err != nil {
		return "", fmt.Errorf("vault: wrap data key: %w", err)
	}
	if len(wrapped) > 0xffff {
		return "", errors.New("vault: wrapped data key too large")
	}

	buf := make([]byte, 2+len(wrapped)+len(sealed))
	binary.BigEndian.PutUint16(buf, uint16(len(wrapped)))
	n := 2
	n += copy(buf[n:], wrapped)
	copy(buf[n:], sealed)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Decrypt reverses Encrypt: it unwraps the data key via the KEK and opens the
// AES-256-GCM ciphertext bound to aad. Any failure — unknown version, tampered
// token, wrong aad, or a KEK/unwrap error — returns ErrInvalidToken without
// distinguishing the cause. What it opens it notes on ctx, for whoever collects
// it there (Opened).
func (v *Vault) Decrypt(ctx context.Context, token, aad string) (string, error) {
	unwrap := v.kek.Unwrap
	raw, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok {
		if raw, ok = strings.CutPrefix(token, v1Prefix); !ok || v.v1 == nil {
			return "", fmt.Errorf("%w: unknown token version", ErrInvalidToken)
		}
		unwrap = v.unwrapV1
	}
	blob, err := decodeB64(raw)
	if err != nil || len(blob) < 2 {
		return "", ErrInvalidToken
	}
	wl := int(binary.BigEndian.Uint16(blob))
	if len(blob) < 2+wl+nonceSize+1 {
		return "", ErrInvalidToken
	}
	wrapped := blob[2 : 2+wl]
	sealed := blob[2+wl:] // nonce || ciphertext

	dek, err := unwrap(ctx, wrapped)
	if err != nil {
		return "", ErrInvalidToken
	}
	defer zero(dek)

	aead, err := newGCM(dek)
	if err != nil {
		return "", ErrInvalidToken
	}
	pt, err := aead.Open(nil, nil, sealed, []byte(aad))
	if err != nil {
		return "", ErrInvalidToken
	}
	plaintext := string(pt)
	MarkOpened(ctx, plaintext)
	return plaintext, nil
}

// unwrapV1 opens a data key the agent broker's own local KEK wrapped:
// nonce(12) || AES-256-GCM(master key, dek, "pamvmcp-dek").
func (v *Vault) unwrapV1(_ context.Context, wrapped []byte) ([]byte, error) {
	if len(wrapped) <= aesgcm.NonceSize {
		return nil, ErrInvalidToken
	}
	dek, err := v.v1.Open(nil, nil, wrapped, []byte(v1KEKAAD))
	if err != nil {
		return nil, ErrInvalidToken
	}
	return dek, nil
}

// newGCM builds an AES-256-GCM AEAD from a 32-byte key.
func newGCM(key []byte) (cipher.AEAD, error) {
	return aesgcm.New(key)
}

// zero overwrites b with zeros; used to wipe transient key material.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// decodeB64 decodes raw-urlsafe base64, tolerating any stray "=" padding.
func decodeB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
