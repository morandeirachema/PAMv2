package checkpoint

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// memStore is a Store of versions in memory, as a bucket keeps them.
type memStore struct {
	refs    []Ref
	data    map[Ref][]byte
	failing string // a name whose read fails
}

func (m *memStore) put(name string, raw []byte) {
	if m.data == nil {
		m.data = map[Ref][]byte{}
	}
	r := Ref{Name: name, Version: "v" + string(rune('a'+len(m.refs)))}
	m.refs = append(m.refs, r)
	m.data[r] = raw
}

func (m *memStore) Checkpoints(context.Context) ([]Ref, error) { return m.refs, nil }

func (m *memStore) ReadCheckpoint(_ context.Context, r Ref) ([]byte, error) {
	if r.Name == m.failing {
		return nil, errors.New("the bucket did not answer")
	}
	return m.data[r], nil
}

func (m *memStore) String() string { return "s3://evidence/checkpoints/" }

// TestAStoreIsReadAsADirectoryIs (PAMv2's Phase 32): checkpoints kept in a
// bucket are read as a directory's are. The newest is the highest row its
// own signers signed, found by reading from the top and no further; a copy
// of an older head under a later name, or under a row it does not name, is
// passed over; a name written twice with the same bytes is one checkpoint,
// and with other bytes the offline check says so; and an object that cannot
// be read fails the read rather than letting an older checkpoint stand in.
func TestAStoreIsReadAsADirectoryIs(t *testing.T) {
	ctx := context.Background()
	c := chain(t)
	dir := t.TempDir()
	at := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	add(t, c, 3)
	first := export(t, c, dir, at, nil)
	add(t, c, 3)
	es, _ := List(dir)
	second := export(t, c, dir, at.Add(time.Hour), &Previous{File: first, LastID: es[0].File.Head.LastID, Head: es[0].File.Head.Head, Reach: auditchain.Reached})
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	s := &memStore{}
	s.put(first, read(first))
	s.put(second, read(second))
	s.put(second, read(second))                       // written twice: one checkpoint
	s.put(Name(at.Add(5*time.Hour), 3), read(first))  // an old head under a later name
	s.put(Name(at.Add(6*time.Hour), 99), read(first)) // and under a row it does not name
	s.put("notes.txt", []byte("not a checkpoint"))
	pub := c.PublicKey()
	keys, _ := auditchain.VerifyLineage([]auditchain.LineageEntry{{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(pub), PublicKey: hex.EncodeToString(pub)}})

	e, ok, passed, err := NewestIn(ctx, s, keys)
	if err != nil || !ok || e.Name != second || e.Version == "" {
		t.Fatalf("the newest in the store: %+v %v %v", e, ok, err)
	}
	if len(passed) != 1 || passed[0] != Name(at.Add(6*time.Hour), 99) {
		t.Fatalf("passed over: %v", passed)
	}
	want, _, _, _ := Newest(dir, keys)
	if want.Name != e.Name || want.File.Head != e.File.Head {
		t.Fatalf("the store says %s and the directory %s", e.Name, want.Name)
	}

	// Offline: the honest two verify as a series.
	honest := &memStore{}
	honest.put(first, read(first))
	honest.put(second, read(second))
	honest.put(second, read(second))
	var out bytes.Buffer
	root := hex.EncodeToString(pub)
	if ok, err := CheckStore(ctx, honest, []string{root}, &out); err != nil || !ok || !strings.Contains(out.String(), "VERIFIED: 2 checkpoint(s)") {
		t.Fatalf("the store offline: %v %v\n%s", ok, err, out.String())
	}
	// A second version of a name with other bytes is named.
	other := read(second)
	other = bytes.Replace(other, []byte(`"reach": "reached"`), []byte(`"reach": "cut"`), 1)
	honest.put(second, other)
	out.Reset()
	if ok, err := CheckStore(ctx, honest, []string{root}, &out); err != nil || ok {
		t.Fatalf("a name with two different versions verified: %v %v\n%s", ok, err, out.String())
	}

	// An object that cannot be read is passed over and named, never a refusal
	// of the check: the newest that can be read is the answer.
	s.failing = second
	if e, ok, passed, err := NewestIn(ctx, s, keys); err != nil || !ok || e.File.Head.LastID != es[0].File.Head.LastID ||
		!strings.Contains(strings.Join(passed, " "), second+" (could not be read") {
		t.Fatalf("an unreadable newest: %+v %v %v %v", e.Name, ok, passed, err)
	}
	// ... and offline it is a failure named, not a crash.
	out.Reset()
	if ok, err := CheckStore(ctx, s, []string{root}, &out); err != nil || ok || !strings.Contains(out.String(), "could not be read") {
		t.Fatalf("an unreadable checkpoint offline: %v %v\n%s", ok, err, out.String())
	}
	empty := &memStore{}
	out.Reset()
	if ok, _ := CheckStore(ctx, empty, []string{root}, &out); ok || !strings.Contains(out.String(), "holds no checkpoint") {
		t.Fatalf("an empty store: %s", out.String())
	}
}
