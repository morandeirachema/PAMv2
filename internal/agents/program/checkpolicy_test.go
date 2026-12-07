package program

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -checkpolicy loads a file with the server's loader: a good file reports its
// rule count, a bad one fails with the loader's message, a missing one fails.
func TestCheckPolicy(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(good, []byte("rules:\n  - id: inv\n    tool: list_targets\n    effect: allow\n  - id: deny-all\n    effect: deny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := CheckPolicy(good); err != nil || n != 2 {
		t.Fatalf("good file: n=%d err=%v", n, err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("rules:\n  - id: x\n    effect: allow\n    ttl_seconds: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckPolicy(bad); err == nil || !strings.Contains(err.Error(), "ttl_seconds") {
		t.Fatalf("bad file should fail with the loader's message, got %v", err)
	}
	if _, err := CheckPolicy(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing file should fail")
	}
}
