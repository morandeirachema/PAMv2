// Package aesgcm is AES-GCM as every envelope PAMv2 stores has always been
// laid out, a random 96-bit nonce followed by the ciphertext and its tag, in
// the one form FIPS 140-3 enforcing mode allows (PAMv2's Phase 22):
// cipher.NewGCMWithRandomNonce, where the module draws the nonce itself.
//
// The bytes are the same either way: what the standard build sealed with a
// nonce of its own, this opens, and the other way round, so a database moves
// between the standard and the FIPS build of pam-server unchanged.
package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
)

// NonceSize is the nonce at the front of every sealed blob.
const NonceSize = 12

// New returns key's AEAD in its random-nonce form: Seal(nil, nil, plaintext,
// aad) answers nonce || ciphertext || tag, Open(nil, nil, blob, aad) takes
// that whole blob, and Overhead is NonceSize plus the tag.
func New(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
