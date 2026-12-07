package auditchain

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestSignersFollowTheLineage holds the lineage both programs sign under: the
// root alone while it is unset; a rotated signer opened, checked against the
// public key the lineage recorded, and signed with; a read at most once per
// ttl, and at once after Forget; a seed that disagrees, or an unreadable
// lineage, refused without changing the signer.
func TestSignersFollowTheLineage(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, KeySize)
	root := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	c, err := New(key, root, newMemStore())
	if err != nil {
		t.Fatal(err)
	}
	rootPub := root.Public().(ed25519.PublicKey)

	raw, opened := "", 0
	seeds := map[string]string{}
	read := func(context.Context) (string, error) { return raw, nil }
	open := func(_ context.Context, name string) (string, error) {
		opened++
		s, ok := seeds[name]
		if !ok {
			return "", errors.New("no such key material")
		}
		return s, nil
	}
	s := NewSigners(c, read, open, time.Hour)

	// Unset: the root alone, and the chain keeps it.
	lineage, err := s.Sync(ctx)
	if err != nil || len(lineage) != 1 || lineage[0].Name != RootSignSeed || lineage[0].PublicKey != hex.EncodeToString(rootPub) {
		t.Fatalf("unset lineage: %+v %v", lineage, err)
	}
	if text, _, _ := s.Lineage(ctx); text != "" {
		t.Fatalf("an unset lineage's text: %q", text)
	}

	// Rotated: the new seed is opened and signs.
	seedText, err := GenerateSignSeedText()
	if err != nil {
		t.Fatal(err)
	}
	next, err := ParseSignSeedText(seedText)
	if err != nil {
		t.Fatal(err)
	}
	nextPub := next.Public().(ed25519.PublicKey)
	name := RootSignSeed + "." + KeyID(nextPub)
	seeds[name] = seedText
	rotated := []LineageEntry{lineage[0], {Name: name, KID: KeyID(nextPub), PublicKey: hex.EncodeToString(nextPub), FromID: 7, Handover: c.SignHandover(nextPub)}}
	b, _ := json.Marshal(rotated)
	raw = string(b)

	// Within the ttl the cached read stands.
	if got, _ := s.Sync(ctx); len(got) != 1 || opened != 0 {
		t.Fatalf("a read inside the ttl: %+v (opened %d)", got, opened)
	}
	s.Forget()
	got, err := s.Sync(ctx)
	if err != nil || len(got) != 2 || !c.PublicKey().Equal(nextPub) || opened != 1 {
		t.Fatalf("after the rotation: %+v %v, signs with %x (opened %d)", got, err, c.PublicKey(), opened)
	}
	h, err := c.Head(ctx)
	if err != nil || !VerifyHead(nextPub, h) || h.KID != KeyID(nextPub) {
		t.Fatalf("the head is not signed by the rotated signer: %+v %v", h, err)
	}
	if _, err := VerifyLineage(got); err != nil {
		t.Fatalf("the lineage does not verify: %v", err)
	}
	// The same signer again is not reopened.
	s.Forget()
	if _, err := s.Sync(ctx); err != nil || opened != 1 {
		t.Fatalf("the signer in force was reopened: %v (opened %d)", err, opened)
	}

	// A seed that disagrees with the lineage is refused; the signer stays.
	other, _ := GenerateSignSeedText()
	otherKey, _ := ParseSignSeedText(other)
	otherPub := otherKey.Public().(ed25519.PublicKey)
	bad := RootSignSeed + "." + KeyID(otherPub)
	seeds[bad] = seedText // not other's seed
	b, _ = json.Marshal(append(rotated, LineageEntry{Name: bad, KID: KeyID(otherPub), PublicKey: hex.EncodeToString(otherPub), FromID: 9}))
	raw = string(b)
	s.Forget()
	if _, err := s.Sync(ctx); err == nil || !strings.Contains(err.Error(), "disagrees") || !c.PublicKey().Equal(nextPub) {
		t.Fatalf("a seed that disagrees: %v, signs with %x", err, c.PublicKey())
	}

	// An unreadable lineage is an error, not the root.
	raw = "{"
	s.Forget()
	if _, err := s.Sync(ctx); err == nil || !c.PublicKey().Equal(nextPub) {
		t.Fatalf("an unreadable lineage: %v", err)
	}

	// Signing records a rotation made here without a read.
	s.Signing(name, rotated)
	if got, err := s.Sync(ctx); err != nil || len(got) != 2 {
		t.Fatalf("after Signing: %+v %v", got, err)
	}
	if s.Chain() != c {
		t.Fatal("Chain")
	}
}

// TestHeadOf signs another store's head with this chain's signer: it
// verifies under this chain's key and names that chain's last row; an empty
// store's head is the zero head.
func TestHeadOf(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, KeySize)
	sk := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	trail, _ := New(key, sk, newMemStore())
	other := newMemStore()
	oc, _ := New(key, sk, other)
	if h, err := trail.HeadOf(ctx, other); err != nil || h.LastID != 0 || h.Head != "" || !VerifyHead(trail.PublicKey(), h) {
		t.Fatalf("an empty chain's head: %+v %v", h, err)
	}
	last, err := oc.Append(ctx, Event{Actor: "a", Action: "x"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := trail.HeadOf(ctx, other)
	if err != nil || h.LastID != last.ID || h.Head != hex.EncodeToString(last.HMAC) || !VerifyHead(trail.PublicKey(), h) {
		t.Fatalf("HeadOf: %+v %v", h, err)
	}
	if own, _ := trail.Head(ctx); own.LastID != 0 {
		t.Fatalf("Head is the trail's own: %+v", own)
	}
}
