package broker

import (
	"strings"
	"testing"
)

// TestSummaryArgs (Phase 59): what argsSummary writes reads back, string
// values decoded and others kept as their JSON; quoting inside values, a cut
// value and the marker for keys left out do not derail the parse.
func TestSummaryArgs(t *testing.T) {
	long := strings.Repeat("x", 400)
	got := SummaryArgs(argsSummary(Args{
		"target":  "prd",
		"command": `echo "a=b, c={d}"`,
		"minutes": float64(30),
		"tools":   []any{"list_targets", "ssh_exec"},
		"long":    long,
	}))
	want := map[string]string{
		"target":  "prd",
		"command": `echo "a=b, c={d}"`,
		"minutes": "30",
		"tools":   `["list_targets","ssh_exec"]`,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s read back as %q, want %q", k, got[k], v)
		}
	}
	if !strings.HasSuffix(got["long"], "…") || !strings.HasPrefix(got["long"], `"xxx`) {
		t.Errorf("a cut value read back as %q", got["long"])
	}
	many := Args{}
	for i := 0; i < maxSummaryPairs+3; i++ {
		many[string(rune('a'+i%26))+strings.Repeat("k", i/26)] = "v"
	}
	if n := len(SummaryArgs(argsSummary(many))); n != maxSummaryPairs {
		t.Errorf("%d keys read back from a summary of %d", n, maxSummaryPairs)
	}
	for _, bad := range []string{"", "{}", "x", `{"a"}`, `{"a"=`, `{"a"="\"b\""`, `{"a"="\"b\"" "c"="\"d\""}`} {
		if got := SummaryArgs(bad); len(got) > 1 {
			t.Errorf("%q read back as %v", bad, got)
		}
	}
}
