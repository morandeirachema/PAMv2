package cmdguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestLoad is the agent broker's case (PAMv2's Phase 8, from
// internal/agents/cmdguard): a deny file read whole, comments and blank
// lines ignored, a nil guard blocking nothing, and a file with no pattern, a
// bad pattern or no file at all refused.
func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	g, err := Load(write("deny.txt", "# dangerous\n\\brm\\s+-rf\\b\n\nmkfs\\.\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g.Size() != 2 {
		t.Fatalf("len %d", g.Size())
	}
	if p, ok := g.Blocked("sudo rm -rf /"); !ok || p != `\brm\s+-rf\b` {
		t.Fatalf("%q %v", p, ok)
	}
	if _, ok := g.Blocked("uptime"); ok {
		t.Fatal("benign command blocked")
	}
	var nilGuard *Guard
	if _, ok := nilGuard.Blocked("rm -rf /"); ok || nilGuard.Size() != 0 {
		t.Fatal("nil guard must block nothing")
	}
	if _, err := Load(write("empty.txt", "# only comments\n\n")); !errors.Is(err, ErrNoPatterns) {
		t.Fatalf("empty guard accepted: %v", err)
	}
	if _, err := Load(write("bad.txt", "(unbalanced\n")); err == nil {
		t.Fatal("bad regexp accepted")
	}
	if _, err := Load("/nonexistent/deny.txt"); err == nil {
		t.Fatal("missing file accepted")
	}
}
