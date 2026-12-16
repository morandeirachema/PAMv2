package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// TestAForgedLineageAnchorsNothing (the review of 2026-12-16): somebody's own
// root key endorses the trusted key beneath it and signs a head of its
// choosing. The trusted key anchors itself and what it endorsed, not the key
// above it, so the offline check refuses the file.
func TestAForgedLineageAnchorsNothing(t *testing.T) {
	trustedPub := chain(t).PublicKey()
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	handover := base64.StdEncoding.EncodeToString(ed25519.Sign(aPriv, append([]byte("pamvmcp-signer-handover\x00"), trustedPub...)))
	lineage := []auditchain.LineageEntry{
		{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(aPub), PublicKey: hex.EncodeToString(aPub)},
		{Name: "x", KID: auditchain.KeyID(trustedPub), PublicKey: hex.EncodeToString(trustedPub), FromID: 1, Handover: handover},
	}
	if _, err := auditchain.VerifyLineage(lineage); err != nil {
		t.Fatalf("the forged lineage should hold together on its own, which is the point: %v", err)
	}
	head := []byte("any head the forger likes........")
	msg := append([]byte("pamvmcp-chain-head\x00"), binary.BigEndian.AppendUint64(nil, 4242)...)
	msg = append(msg, head...)
	sh := auditchain.SignedHead{LastID: 4242, Head: hex.EncodeToString(head), KID: auditchain.KeyID(aPub),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(aPriv, msg)), TS: time.Now().UTC().Format(time.RFC3339)}
	dir := t.TempDir()
	if _, err := Write(dir, Name(time.Now(), 4242), File{Head: sh, PublicKey: hex.EncodeToString(aPub), Lineage: lineage}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if ok, err := Check(dir, []string{hex.EncodeToString(trustedPub)}, &out); ok || err != nil || !strings.Contains(out.String(), "nothing anchors it") {
		t.Fatalf("a head the trusted key did not sign verified:\n%s", out.String())
	}
}

// TestTheNewestIsTheHighestRow (the review of 2026-12-16): a genuine older
// checkpoint copied under a later name is not the newest, which is the one of
// the highest row its signed head names; a file whose name names another row
// than its head is passed over; anything with a checkpoint's name that is not
// a regular file is passed over without being opened.
func TestTheNewestIsTheHighestRow(t *testing.T) {
	c := chain(t)
	dir := t.TempDir()
	at := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	add(t, c, 3)
	old := export(t, c, dir, at, nil)
	add(t, c, 3)
	newest := export(t, c, dir, at.Add(time.Hour), nil)
	raw, _ := os.ReadFile(filepath.Join(dir, old))
	for name, body := range map[string][]byte{
		Name(at.Add(5*time.Hour), 3): raw, // the old head, under a later name
		Name(at.Add(6*time.Hour), 9): raw, // and under a row it does not name
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, Name(at.Add(7*time.Hour), 100))); err != nil {
		t.Fatal(err)
	}
	keys, _ := auditchain.VerifyLineage(func() []auditchain.LineageEntry {
		p := c.PublicKey()
		return []auditchain.LineageEntry{{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(p), PublicKey: hex.EncodeToString(p)}}
	}())
	done := make(chan struct{})
	var e Entry
	var ok bool
	var passed []string
	go func() { e, ok, passed, _ = Newest(dir, keys); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a link to a device with a checkpoint's name hung the read")
	}
	if !ok || e.Name != newest {
		t.Fatalf("the newest: %s, want %s (passed over %v)", e.Name, newest, passed)
	}
	if len(passed) != 2 { // the link, and the file renamed to row 9
		t.Fatalf("passed over: %v", passed)
	}
	if _, err := Read(filepath.Join(dir, Name(at.Add(7*time.Hour), 100))); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("reading a link to a device: %v", err)
	}
	_ = context.Background()
}
