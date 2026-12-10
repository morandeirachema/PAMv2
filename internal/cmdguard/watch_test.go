package cmdguard

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	writeWhole(t, path, "rm -rf\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes, errs := make(chan *Guard, 4), make(chan error, 4)
	go Watch(ctx, path, 20*time.Millisecond, func(g *Guard) { changes <- g }, func(err error) { errs <- err })
	time.Sleep(50 * time.Millisecond)
	writeWhole(t, path, "rm -rf\nmkfs\n")
	select {
	case g := <-changes:
		if g.Size() != 2 {
			t.Fatal(g.Size())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("change not seen")
	}
	writeWhole(t, path, "# nothing left\n")
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("empty guard not refused")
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
