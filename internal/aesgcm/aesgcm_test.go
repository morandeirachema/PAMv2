package aesgcm_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/rand"
	"testing"

	"github.com/morandeirachema/pamv2/internal/aesgcm"
)

// TestBothFormsReadEachOther (PAMv2's Phase 22): what was sealed with a
// nonce of the caller's own, as every build before the FIPS one did, opens in
// the random-nonce form, and what the random-nonce form seals opens the old
// way: one layout, so stored envelopes move between the builds. The old form
// is reached outside enforcement, which the FIPS build's enforcing mode
// refuses to any caller but a test.
func TestBothFormsReadEachOther(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	aead, err := aesgcm.New(key)
	if err != nil {
		t.Fatal(err)
	}
	if aead.Overhead() != aesgcm.NonceSize+16 {
		t.Fatalf("overhead %d", aead.Overhead())
	}
	var old, opened []byte
	fips140.WithoutEnforcement(func() {
		block, _ := aes.NewCipher(key)
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, aesgcm.NonceSize)
		_, _ = rand.Read(nonce)
		old = gcm.Seal(append([]byte(nil), nonce...), nonce, []byte("stored before"), []byte("aad"))
		fresh := aead.Seal(nil, nil, []byte("stored after"), []byte("aad"))
		if opened, err = gcm.Open(nil, fresh[:aesgcm.NonceSize], fresh[aesgcm.NonceSize:], []byte("aad")); err != nil {
			t.Fatalf("the old form does not open the new: %v", err)
		}
	})
	if !bytes.Equal(opened, []byte("stored after")) {
		t.Fatalf("opened %q", opened)
	}
	pt, err := aead.Open(nil, nil, old, []byte("aad"))
	if err != nil || string(pt) != "stored before" {
		t.Fatalf("the new form does not open the old: %q %v", pt, err)
	}
	if _, err := aead.Open(nil, nil, old, []byte("other")); err == nil {
		t.Fatal("opened under another AAD")
	}
}
