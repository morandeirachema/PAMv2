package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// KEK wraps and unwraps per-secret data keys. The root key behind it never
// leaves the provider: a local KEK holds it in process memory (dev/test), a
// KMS or HSM provider never exposes it at all.
type KEK interface {
	// ID identifies the provider and key for logs ("local", "awskms:<arn>").
	ID() string
	Wrap(ctx context.Context, dek []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped []byte) ([]byte, error)
}

// ErrKEKUnwrap is returned when a wrapped data key fails authentication.
var ErrKEKUnwrap = errors.New("vault: cannot unwrap data key")

// LocalKEK is an in-process AES-256-GCM key: PAM_MASTER_KEY. It is the
// development and test provider; production should hold the root key in a
// KMS or HSM (see docs/ARCHITECTURE-HIGH-LEVEL.md, trust zones).
type LocalKEK struct {
	key []byte
}

// NewLocalKEK parses a raw-urlsafe-base64 256-bit master key.
func NewLocalKEK(masterKey string) (*LocalKEK, error) {
	masterKey = strings.TrimSpace(masterKey)
	if masterKey == "" {
		return nil, errors.New("vault: master key is empty")
	}
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(masterKey, "="))
	if err != nil {
		return nil, fmt.Errorf("vault: master key is not base64url: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("vault: master key must be 32 bytes, got %d", len(key))
	}
	return &LocalKEK{key: key}, nil
}

// ID implements KEK.
func (k *LocalKEK) ID() string { return "local" }

// Wrap seals dek under the master key: nonce(12) || ciphertext.
func (k *LocalKEK) Wrap(_ context.Context, dek []byte) ([]byte, error) {
	aead, err := newGCM(k.key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, dek, []byte("pamvmcp-dek"))...), nil
}

// Unwrap opens a Wrap output.
func (k *LocalKEK) Unwrap(_ context.Context, wrapped []byte) ([]byte, error) {
	if len(wrapped) < nonceSize+1 {
		return nil, ErrKEKUnwrap
	}
	aead, err := newGCM(k.key)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, wrapped[:nonceSize], wrapped[nonceSize:], []byte("pamvmcp-dek"))
	if err != nil {
		return nil, ErrKEKUnwrap
	}
	return dek, nil
}
