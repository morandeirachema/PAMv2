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
	write := func(s string) { _ = os.WriteFile(path, []byte(s), 0o600) }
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
