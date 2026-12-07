// Package vaulttest seals vault tokens in formats the vault still reads but no
// longer writes, so a test can set up a database as an older release left it.
// Only tests import it.
package vaulttest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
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
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := data.Seal(nil, nonce, []byte(plaintext), []byte(aad))

	kek, err := gcm(key)
	if err != nil {
		return "", err
	}
	wrapNonce := make([]byte, 12)
	if _, err := rand.Read(wrapNonce); err != nil {
		return "", err
	}
	wrapped := append(wrapNonce, kek.Seal(nil, wrapNonce, dek, []byte("pamvmcp-dek"))...)

	// uint16(len(wrapped)) || wrapped || nonce(12) || ciphertext
	buf := make([]byte, 2+len(wrapped)+len(nonce)+len(ct))
	binary.BigEndian.PutUint16(buf, uint16(len(wrapped)))
	n := 2
	n += copy(buf[n:], wrapped)
	n += copy(buf[n:], nonce)
	copy(buf[n:], ct)
	return "v1:" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
