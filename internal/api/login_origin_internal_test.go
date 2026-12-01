package api

import (
	"strings"
	"testing"
)

// TestCleanUserAgent covers the sanitiser on input no HTTP client can send but
// a hand-written row or a future caller could carry: escape sequences and
// other control characters never survive, and the bound holds.
func TestCleanUserAgent(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (X11; Linux x86_64)": "Mozilla/5.0 (X11; Linux x86_64)",
		"evil\x1b[31mred\x1b[0m":          "evil[31mred[0m",
		"line\r\nbreak":                   "linebreak",
		"  padded  ":                      "padded",
		"caf\u00e9 \u202e rtl":            "caf  rtl",
		"":                                "",
	}
	for in, want := range cases {
		if got := cleanUserAgent(in); got != want {
			t.Errorf("cleanUserAgent(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanUserAgent(strings.Repeat("A", 5000)); len(got) != maxUserAgentLen {
		t.Errorf("a 5000-byte User-Agent was stored as %d bytes, want %d", len(got), maxUserAgentLen)
	}
}
