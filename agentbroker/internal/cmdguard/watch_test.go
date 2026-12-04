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
	_ = os.WriteFile(path, []byte("rm -rf\n"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes, errs := make(chan *Guard, 4), make(chan error, 4)
	go Watch(ctx, path, 20*time.Millisecond, func(g *Guard) { changes <- g }, func(err error) { errs <- err })
	time.Sleep(50 * time.Millisecond)
	_ = os.WriteFile(path, []byte("rm -rf\nmkfs\n"), 0o600)
	select {
	case g := <-changes:
		if g.Len() != 2 {
			t.Fatal(g.Len())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("change not seen")
	}
	_ = os.WriteFile(path, []byte("# nothing left\n"), 0o600)
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("empty guard not refused")
	}
}
