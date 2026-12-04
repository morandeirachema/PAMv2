package mcp_test

import (
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
)

// TestInsufficientScope: a Bearer challenge whose error is
// insufficient_scope names the scopes a client must ask for again; nothing
// else does.
func TestInsufficientScope(t *testing.T) {
	for _, c := range []struct {
		in    []string
		scope string
		ok    bool
	}{
		{[]string{`Bearer error="insufficient_scope", scope="a b"`}, "a b", true},
		{[]string{`Bearer realm="x", error=insufficient_scope, scope="files:read files:write"`}, "files:read files:write", true},
		{[]string{`bearer scope="a", error="insufficient_scope"`}, "a", true},
		{[]string{`Bearer error="insufficient_scope"`}, "", true},
		{[]string{`Basic realm="x"`, `Bearer error="insufficient_scope", scope="c"`}, "c", true},
		{[]string{`Bearer error_description="insufficient_scope", scope="a"`}, "", false},
		{[]string{`Bearer error="invalid_token", scope="a"`}, "", false},
		{[]string{`Basic error="insufficient_scope", scope="a"`}, "", false},
		{[]string{`Bearer error="insufficient_scope", scope="a \\"b"`}, "a", true},
		{[]string{`Bearer error="insufficient_scope", error="invalid_token"`}, "", true},
		{nil, "", false},
	} {
		if scope, ok := mcp.InsufficientScope(c.in); scope != c.scope || ok != c.ok {
			t.Fatalf("%q: %q %v, want %q %v", c.in, scope, ok, c.scope, c.ok)
		}
	}
	long := `Bearer error="insufficient_scope", scope="`
	for i := 0; i < 200; i++ {
		long += "scope-x "
	}
	if scope, ok := mcp.InsufficientScope([]string{long + `"`}); !ok || scope != "" {
		t.Fatalf("an unbounded scope list: %d chars", len(scope))
	}
}
