package cmdguard

import (
	"strings"
	"testing"
)

func TestGuard(t *testing.T) {
	g, err := Parse(strings.NewReader("# dangerous\n\\brm\\s+-rf\\b\n\nmkfs\\.\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g.Len() != 2 {
		t.Fatalf("len %d", g.Len())
	}
	if p, ok := g.Blocked("sudo rm -rf /"); !ok || p != `\brm\s+-rf\b` {
		t.Fatalf("%q %v", p, ok)
	}
	if _, ok := g.Blocked("uptime"); ok {
		t.Fatal("benign command blocked")
	}
	var nilGuard *Guard
	if _, ok := nilGuard.Blocked("rm -rf /"); ok || nilGuard.Len() != 0 {
		t.Fatal("nil guard must block nothing")
	}
	if _, err := Parse(strings.NewReader("# only comments\n\n")); err == nil {
		t.Fatal("empty guard accepted")
	}
	if _, err := Parse(strings.NewReader("(unbalanced\n")); err == nil {
		t.Fatal("bad regexp accepted")
	}
	if _, err := Load("/nonexistent/deny.txt"); err == nil {
		t.Fatal("missing file accepted")
	}
}
