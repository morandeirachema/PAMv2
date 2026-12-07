package broker

import (
	"strings"
	"testing"
)

// ParseFields must read back exactly what Field wrote: quotes, backslashes,
// control characters, HTML-significant runes json.Marshal escapes, a value at
// the length cap (with the ellipsis Field appends), bare tokens and the braced
// args summary.
func TestParseFieldsRoundTrip(t *testing.T) {
	values := []string{
		`plain`,
		`has "quotes" inside`,
		`back\slash and \"escaped\" quote`,
		"tab\tnewline\nnull\x00bell\x07",
		`<script>&amp;</script>`,
		`colon:and space inside`,
		`unicode ✓ ñ 日本`,
		strings.Repeat("x", 64),
		strings.Repeat("y", 200),
	}
	for _, v := range values {
		detail := "call:abc123 tool:" + Field(v, 64) + " args_sha256:" + strings.Repeat("0", 64) + " args:" + argsSummary(Args{"a": v, "b": 1}) + " rule:" + Field("r-1", 64)
		got := ParseFields(detail)
		want := v
		if r := []rune(v); len(r) > 64 {
			want = string(r[:64]) + "…"
		}
		if got["tool"] != want {
			t.Fatalf("tool: got %q want %q (detail %q)", got["tool"], want, detail)
		}
		if got["call"] != "abc123" || got["args_sha256"] != strings.Repeat("0", 64) || got["rule"] != "r-1" {
			t.Fatalf("bare/trailing fields: %+v", got)
		}
		if !strings.HasPrefix(got["args"], "{") || !strings.HasSuffix(got["args"], "}") {
			t.Fatalf("args summary not kept raw: %q", got["args"])
		}
	}
}

// Malformed or edited rows never panic and yield what was readable.
func TestParseFieldsMalformed(t *testing.T) {
	cases := map[string]map[string]string{
		"":                       {},
		"   ":                    {},
		"nokey":                  {},
		"a:1":                    {"a": "1"},
		"a:":                     {"a": ""},
		`a:"unterminated`:        {},
		`a:{"x"="1" b:2`:         {},
		`a:"ok" b:{"x"="}"} c:3`: {"a": "ok", "b": `{"x"="}"}`, "c": "3"},
		`a:"ok" 9bad:"x"`:        {"a": "ok", "9bad": "x"},
		`a:"ok" -bad:"x"`:        {"a": "ok"},
		`k:"<b>" n:"\"q\""`:      {"k": "<b>", "n": `"q"`},
	}
	for in, want := range cases {
		got := ParseFields(in)
		if len(got) != len(want) {
			t.Fatalf("%q: got %+v want %+v", in, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%q: key %q got %q want %q", in, k, got[k], v)
			}
		}
	}
}

func TestValidToolName(t *testing.T) {
	for _, ok := range []string{"a", "list_targets", "svc__tool-1", strings.Repeat("z", 64)} {
		if !ValidToolName(ok) {
			t.Fatalf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "a b", "tool!", strings.Repeat("z", 65), "ñ"} {
		if ValidToolName(bad) {
			t.Fatalf("%q should be invalid", bad)
		}
	}
}
