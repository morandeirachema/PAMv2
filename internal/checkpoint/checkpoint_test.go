package checkpoint

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// rows is a chain's store for these tests.
type rows struct {
	mu   sync.Mutex
	rows []auditchain.Event
}

func (m *rows) AppendChainLinked(_ context.Context, link func(head *auditchain.Event) auditchain.Event) (auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var head *auditchain.Event
	if n := len(m.rows); n > 0 {
		h := m.rows[n-1]
		head = &h
	}
	ev := link(head)
	ev.ID = int64(len(m.rows) + 1)
	m.rows = append(m.rows, ev)
	return ev, nil
}

func (m *rows) ListChainAfter(_ context.Context, afterID int64, limit int) ([]auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auditchain.Event
	for _, ev := range m.rows {
		if ev.ID > afterID && (limit <= 0 || len(out) < limit) {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (m *rows) GetChainHead(context.Context) (*auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) == 0 {
		return nil, nil
	}
	h := m.rows[len(m.rows)-1]
	return &h, nil
}

func chain(t *testing.T) *auditchain.Chain {
	t.Helper()
	kt, _ := auditchain.GenerateKeyText()
	key, err := auditchain.ParseKeyText(kt)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := auditchain.GenerateSignSeedText()
	sk, err := auditchain.ParseSignSeedText(st)
	if err != nil {
		t.Fatal(err)
	}
	c, err := auditchain.New(key, sk, &rows{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// export writes the chain's current head into dir as a checkpoint that follows
// prev, and returns its name.
func export(t *testing.T, c *auditchain.Chain, dir string, at time.Time, prev *Previous) string {
	t.Helper()
	head, err := c.Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pub := c.PublicKey()
	f := File{Head: head, PublicKey: hex.EncodeToString(pub), Previous: prev,
		Lineage: []auditchain.LineageEntry{{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(pub), PublicKey: hex.EncodeToString(pub)}}}
	name := Name(at, head.LastID)
	if _, err := Write(dir, name, f); err != nil {
		t.Fatal(err)
	}
	return name
}

func add(t *testing.T, c *auditchain.Chain, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := c.Append(context.Background(), auditchain.Event{Actor: "dana", Action: "credential.reveal", Detail: time.Now().String()}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckpointsAreCheckedOffline is PAMv2's Phase 25 in the files alone: a
// directory of checkpoints verifies with the files and one trusted key and
// without the server; a file that was altered, one nobody trusted signed, one
// taken out of the middle, and one that records rows lost, each fails it.
func TestCheckpointsAreCheckedOffline(t *testing.T) {
	c := chain(t)
	dir := t.TempDir()
	root := hex.EncodeToString(c.PublicKey())
	at := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

	add(t, c, 3)
	first := export(t, c, dir, at, nil)
	h1, _ := c.Head(context.Background())
	add(t, c, 9) // row 12: its name must sort after row 3's by number, not by text
	second := export(t, c, dir, at, &Previous{File: first, LastID: h1.LastID, Head: h1.Head, Reach: auditchain.Reached})
	h2, _ := c.Head(context.Background())
	add(t, c, 2)
	third := export(t, c, dir, at.Add(time.Hour), &Previous{File: second, LastID: h2.LastID, Head: h2.Head, Reach: auditchain.Reached})
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a checkpoint"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := List(dir)
	if err != nil || len(entries) != 3 || entries[0].Name != first || entries[1].Name != second || entries[2].Name != third {
		t.Fatalf("the directory, in the order it was written: %+v %v", entries, err)
	}
	if info, err := os.Stat(filepath.Join(dir, third)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("a checkpoint is readable by its owner alone: %v %v", info.Mode(), err)
	}
	if _, err := Write(dir, third, entries[2].File); err == nil {
		t.Fatal("a checkpoint was written over")
	}
	check := func(path string, trust ...string) (bool, string) {
		t.Helper()
		var out bytes.Buffer
		ok, err := Check(path, trust, &out)
		if err != nil {
			t.Fatal(err)
		}
		return ok, out.String()
	}
	if ok, out := check(dir, root); !ok || !strings.Contains(out, "VERIFIED: 3 checkpoint(s); the newest names row 14") {
		t.Fatalf("a directory as it was written:\n%s", out)
	}
	if ok, out := check(filepath.Join(dir, second), auditchain.KeyID(c.PublicKey())); !ok {
		t.Fatalf("one file, trusted by kid:\n%s", out)
	}
	if ok, out := check(dir); ok || !strings.Contains(out, "nothing anchors it") {
		t.Fatalf("with no trusted key:\n%s", out)
	}
	if ok, out := check(dir, hex.EncodeToString(chain(t).PublicKey())); ok {
		t.Fatalf("with a stranger's key trusted:\n%s", out)
	}
	// The newest of a directory, for the keys that signed it and for none.
	keys, _ := auditchain.VerifyLineage(entries[0].File.Lineage)
	if e, ok, passed, err := Newest(dir, keys); err != nil || !ok || e.Name != third || len(passed) != 0 {
		t.Fatalf("the newest: %+v %v %v %v", e.Name, ok, passed, err)
	}
	strangers, _ := auditchain.VerifyLineage(func() []auditchain.LineageEntry {
		p := chain(t).PublicKey()
		return []auditchain.LineageEntry{{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(p), PublicKey: hex.EncodeToString(p)}}
	}())
	if _, ok, passed, _ := Newest(dir, strangers); ok || len(passed) != 3 {
		t.Fatalf("under keys that signed none of it: found %v, passed over %v", ok, passed)
	}

	// One taken out of the middle.
	mid, _ := os.ReadFile(filepath.Join(dir, second))
	if err := os.Remove(filepath.Join(dir, second)); err != nil {
		t.Fatal(err)
	}
	if ok, out := check(dir, root); ok || !strings.Contains(out, "a checkpoint was removed") {
		t.Fatalf("with one removed:\n%s", out)
	}
	// Put back, altered: the row it names moved.
	altered := bytes.Replace(mid, []byte(`"last_id": 12`), []byte(`"last_id": 11`), 1)
	if bytes.Equal(altered, mid) {
		t.Fatal("the file does not say last_id 12 where the test expects it")
	}
	if err := os.WriteFile(filepath.Join(dir, second), altered, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, out := check(dir, root); ok || !strings.Contains(out, "the file was altered") {
		t.Fatalf("with one altered:\n%s", out)
	}
	if e, ok, passed, _ := Newest(dir, keys); !ok || e.Name != third || len(passed) != 0 {
		t.Fatalf("the newest is still the third: %v %v", e.Name, passed)
	}
	if err := os.WriteFile(filepath.Join(dir, second), mid, 0o600); err != nil {
		t.Fatal(err)
	}

	// A checkpoint that records rows lost before it is what the directory is for.
	h3, _ := c.Head(context.Background())
	add(t, c, 1)
	export(t, c, dir, at.Add(2*time.Hour), &Previous{File: third, LastID: h3.LastID, Head: h3.Head, Reach: auditchain.Unreached, Detail: "row 14 is gone: the chain ends before it"})
	if ok, out := check(dir, root); ok || !strings.Contains(out, "ROWS WERE LOST BEFORE IT") || !strings.Contains(out, "row 14 is gone") {
		t.Fatalf("with a loss on record:\n%s", out)
	}

	// What is not a checkpoint says so.
	junk := filepath.Join(t.TempDir(), Name(at, 1))
	if err := os.WriteFile(junk, []byte(`{"format":"something-else/1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, out := check(junk, root); ok || !strings.Contains(out, "not a checkpoint") {
		t.Fatalf("a file of another format:\n%s", out)
	}
	if ok, out := check(t.TempDir(), root); ok || !strings.Contains(out, "holds no checkpoint") {
		t.Fatalf("an empty directory:\n%s", out)
	}
	if _, err := Check(filepath.Join(dir, "absent"), []string{root}, &bytes.Buffer{}); err == nil {
		t.Fatal("a path that is not there was checked")
	}
}
