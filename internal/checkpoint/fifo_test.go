//go:build unix

package checkpoint

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestAFIFOHangsNothing (the review of 2026-12-16): a FIFO given a
// checkpoint's name would have blocked the listing for ever, inside the
// worker's leader lock and in every verification.
func TestAFIFOHangsNothing(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, Name(time.Now(), 1)), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan []Entry, 1)
	go func() { e, _ := List(dir); done <- e }()
	select {
	case e := <-done:
		if len(e) != 1 || e[0].Err == nil {
			t.Fatalf("the FIFO's entry: %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO with a checkpoint's name hung the listing")
	}
}
