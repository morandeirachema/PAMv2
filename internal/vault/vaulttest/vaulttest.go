// Package vaulttest seals vault tokens in formats the vault still reads but no
// longer writes, so a test can set up a database as an older release left it.
// Only tests import it.
package vaulttest

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"github.com/morandeirachema/pamv2/internal/aesgcm"
	"strings"
)

// SealV1 seals plaintext bound to aad as the agent broker's own vault did until
// PAMv2's Phase 2: a "v1:" token, the envelope of a v2: one, whose data key is
// wrapped with AES-256-GCM under masterKey (a PAM_MASTER_KEY) and the AAD
// "pamvmcp-dek". A vault built with ReadsV1(masterKey) opens it.
func SealV1(masterKey, plaintext, aad string) (string, error) {
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(masterKey), "="))
	if err != nil || len(key) != 32 {
		return "", errors.New("vaulttest: the master key must be 32 bytes, urlsafe-base64 encoded")
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return "", err
	}
	data, err := gcm(dek)
	if err != nil {
		return "", err
	}
	sealed := data.Seal(nil, nil, []byte(plaintext), []byte(aad)) // #nosec G407 -- the random-nonce AEAD (internal/aesgcm): a nil nonce asks the module to draw one; nonce || ciphertext

	kek, err := gcm(key)
	if err != nil {
		return "", err
	}
	wrapped := kek.Seal(nil, nil, dek, []byte("pamvmcp-dek")) // #nosec G407 -- the random-nonce AEAD (internal/aesgcm): a nil nonce asks the module to draw one; nonce || wrapped key

	// uint16(len(wrapped)) || wrapped || nonce(12) || ciphertext
	buf := make([]byte, 2+len(wrapped)+len(sealed))
	binary.BigEndian.PutUint16(buf, uint16(len(wrapped)))
	n := 2
	n += copy(buf[n:], wrapped)
	copy(buf[n:], sealed)
	return "v1:" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func gcm(key []byte) (cipher.AEAD, error) { return aesgcm.New(key) }
