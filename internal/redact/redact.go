// Package redact scrubs secrets from what a tool hands back before the agent
// sees it: the exact credential the broker opened for the call, and anything
// shaped like a secret (private keys, cloud and SaaS tokens, password
// assignments, credentials embedded in URLs). It is the guardrail on the way
// out, the counterpart of the command guard on the way in: policy decides what
// runs, the redactor refuses to carry a secret back whatever ran. The built-in
// patterns always apply; an operator file can only add to them.
package redact

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Token replaces an exact credential the broker opened for the call.
const Token = "[REDACTED:credential]"

// tokenPrefix marks every replacement; a value already redacted is never
// redacted again, so one secret counts once.
const tokenPrefix = "[REDACTED:"

// minExact is the shortest exact value scrubbed. Shorter strings would shred
// ordinary text, and a credential that short is a misconfiguration (the
// upstream gateway draws the same line).
const minExact = 8

type pattern struct {
	name  string
	re    *regexp.Regexp
	group int // the capture group replaced; 0 replaces the whole match
}

// Set is an ordered list of named patterns. A nil *Set scrubs with the
// built-ins, so callers need no nil check.
type Set struct {
	patterns []pattern
}

var nameRE = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// builtin is compiled once; the Set it backs is never mutated.
var builtin = []pattern{
	{name: "private_key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{name: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "aws_secret", re: regexp.MustCompile(`(?i)aws_secret_access_key["']?\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})`), group: 1},
	{name: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{name: "assignment", re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)["']?\s*[=:]\s*["']?([^\s"',;]+)`), group: 1},
	{name: "url_userinfo", re: regexp.MustCompile(`://[^/\s:@]+:([^@\s/]+)@`), group: 1},
}

var builtinSet = &Set{patterns: builtin}

// Builtin returns the built-in set. It is shared and immutable.
func Builtin() *Set { return builtinSet }

// Load reads an operator file of extra patterns and returns the built-ins plus
// those. A file that yields no usable pattern is an error rather than a
// silently absent control: an unmounted ConfigMap must fail loudly.
func Load(path string) (*Set, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return nil, fmt.Errorf("redact: %w", err)
	}
	defer f.Close()
	s, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("redact: %s: %w", path, err)
	}
	return s, nil
}

// Parse compiles extra patterns from r on top of the built-ins: one Go regular
// expression per line, an optional `name=` prefix (lowercase, digits, `_`;
// default `custom`), blank lines and '#' comments ignored. An invalid pattern
// is an error; a reader with no pattern is an error.
func Parse(r io.Reader) (*Set, error) {
	s := &Set{patterns: append([]pattern(nil), builtin...)}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	line, extra := 0, 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		name := "custom"
		if i := strings.IndexByte(text, '='); i > 0 && nameRE.MatchString(text[:i]) {
			name, text = text[:i], text[i+1:]
		}
		re, err := regexp.Compile(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		s.patterns = append(s.patterns, pattern{name: name, re: re})
		extra++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if extra == 0 {
		return nil, fmt.Errorf("no usable patterns (the file would add nothing)")
	}
	return s, nil
}

// Len reports the number of patterns, built-ins included.
func (s *Set) Len() int {
	if s == nil {
		return len(builtin)
	}
	return len(s.patterns)
}

func (s *Set) list() []pattern {
	if s == nil {
		return builtin
	}
	return s.patterns
}

// exactList orders the opened values longest first (so a value that contains
// another is replaced whole), drops duplicates and anything under minExact.
func exactList(exact []string) []string {
	out := make([]string, 0, len(exact))
	seen := map[string]bool{}
	for _, e := range exact {
		if len(e) < minExact || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Exact replaces only the opened values in s, longest first.
func Exact(s string, exact []string) (string, int) {
	n := 0
	for _, e := range exactList(exact) {
		if c := strings.Count(s, e); c > 0 {
			s = strings.ReplaceAll(s, e, Token)
			n += c
		}
	}
	return s, n
}

// ScrubString scrubs one string: exact values first, then every pattern.
func (s *Set) ScrubString(text string, exact []string) (string, int) {
	text, n := Exact(text, exact)
	for _, p := range s.list() {
		var m int
		text, m = p.apply(text)
		n += m
	}
	return text, n
}

func (p pattern) apply(text string) (string, int) {
	locs := p.re.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return text, 0
	}
	var b strings.Builder
	last, n := 0, 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if p.group > 0 && 2*p.group+1 < len(loc) && loc[2*p.group] >= 0 {
			start, end = loc[2*p.group], loc[2*p.group+1]
		}
		if start < last || strings.HasPrefix(text[start:], tokenPrefix) {
			continue // overlapping, or already redacted by an earlier step
		}
		b.WriteString(text[last:start])
		b.WriteString(tokenPrefix + p.name + "]")
		last = end
		n++
	}
	if n == 0 {
		return text, 0
	}
	b.WriteString(text[last:])
	return b.String(), n
}

// ScrubValue walks a decoded JSON value and scrubs every string in it, in
// place for maps and slices; keys and non-string scalars are untouched, so a
// result with nothing to redact comes back as the same value. It returns the
// value and the number of replacements.
func (s *Set) ScrubValue(v any, exact []string) (any, int) {
	return s.walk(v, exactList(exact))
}

func (s *Set) walk(v any, exact []string) (any, int) {
	switch x := v.(type) {
	case string:
		return s.ScrubString(x, exact)
	case map[string]any:
		n := 0
		for k, val := range x {
			var m int
			x[k], m = s.walk(val, exact)
			n += m
		}
		return x, n
	case []any:
		n := 0
		for i, val := range x {
			var m int
			x[i], m = s.walk(val, exact)
			n += m
		}
		return x, n
	case []map[string]any:
		n := 0
		for i := range x {
			_, m := s.walk(x[i], exact)
			n += m
		}
		return x, n
	case []string:
		n := 0
		for i, val := range x {
			var m int
			x[i], m = s.ScrubString(val, exact)
			n += m
		}
		return x, n
	case [][]any: // db_query rows (dbexec.Result.Rows): gap G40
		n := 0
		for _, row := range x {
			_, m := s.walk(row, exact)
			n += m
		}
		return x, n
	case nil, bool, json.Number, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return v, 0
	}
	return s.walkOther(v, exact)
}

// walkOther handles every shape the cases above do not name (a typed slice, a
// struct, a named string type), so a tool that returns one can never slip a
// value past the redactor the way db_query's [][]any rows once did (gap G40).
// Anything that encodes as a JSON object, array or string is decoded into the
// generic form and walked; when nothing in it matched, the original value is
// returned untouched, type and all.
func (s *Set) walkOther(v any, exact []string) (any, int) {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || (raw[0] != '{' && raw[0] != '[' && raw[0] != '"') {
		return v, 0
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var g any
	if dec.Decode(&g) != nil {
		return v, 0
	}
	out, n := s.walk(g, exact)
	if n == 0 {
		return v, 0
	}
	return out, n
}

// Scrub scrubs a JSON document: it is decoded (numbers kept verbatim), walked
// with ScrubValue and re-encoded, so a replacement never straddles an escape
// sequence and the output is always valid JSON. Invalid JSON is scrubbed as one
// string. Nothing to redact returns the input unchanged.
func (s *Set) Scrub(b []byte, exact []string) ([]byte, int) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		text, n := s.ScrubString(string(b), exact)
		return []byte(text), n
	}
	v, n := s.ScrubValue(v, exact)
	if n == 0 {
		return b, 0
	}
	out, err := json.Marshal(v)
	if err != nil {
		text, m := s.ScrubString(string(b), exact)
		return []byte(text), m
	}
	return out, n
}
