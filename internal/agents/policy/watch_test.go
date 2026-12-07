package policy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	write := func(s string) { writeWhole(t, path, s) }
	write("rules:\n  - id: a\n    effect: allow\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes, errs := make(chan *Engine, 4), make(chan error, 4)
	go Watch(ctx, path, 20*time.Millisecond, func(e *Engine) { changes <- e }, func(err error) { errs <- err })
	time.Sleep(50 * time.Millisecond)
	write("rules:\n  - id: b\n    effect: deny\n")
	select {
	case e := <-changes:
		if e.Rules()[0].ID != "b" {
			t.Fatalf("%+v", e.Rules())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("change not seen")
	}
	write("rules:\n  - id: c\n    effect: nonsense\n")
	select {
	case err := <-errs:
		if err == nil {
			t.Fatal("nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bad file not reported")
	}
	// A bad version is reported once, not every tick.
	time.Sleep(80 * time.Millisecond)
	if len(errs) != 0 {
		t.Fatalf("bad file reported %d more times", len(errs))
	}
	if len(changes) != 0 {
		t.Fatal("a bad file must not produce an engine")
	}
}

// writeWhole replaces path by renaming a finished file over it, as a
// ConfigMap update replaces a mounted file. os.WriteFile truncates before it
// writes, and a re-read that lands between the two reads an empty file: a
// version nobody wrote, which the watcher refuses and reports on its own.
func writeWhole(t *testing.T, path, s string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}
