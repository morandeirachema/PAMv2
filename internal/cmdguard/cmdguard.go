// Package cmdguard is the command deny list: regular expressions, one per
// line, matched against every discrete command before it reaches a target. It
// is a tripwire for the obviously dangerous shape, not a containment boundary;
// policy decides who may run what, the guard refuses what nobody should.
package cmdguard

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Guard holds compiled patterns. A nil *Guard blocks nothing, so callers need
// no nil check at every site.
type Guard struct {
	patterns []*regexp.Regexp
}

// Load reads a deny file. A file that yields no usable pattern is an error
// rather than a silently disabled control: an unmounted ConfigMap must fail
// loudly, not quietly allow everything.
func Load(path string) (*Guard, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured deny-list path
	if err != nil {
		return nil, fmt.Errorf("cmdguard: %w", err)
	}
	defer f.Close()
	g, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("cmdguard: %s: %w", path, err)
	}
	return g, nil
}

// Parse compiles patterns from r: one regular expression per line, blank lines
// and '#' comments ignored. An invalid pattern is an error (fail loud).
func Parse(r io.Reader) (*Guard, error) {
	g := &Guard{}
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		g.patterns = append(g.patterns, re)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(g.patterns) == 0 {
		return nil, fmt.Errorf("no usable patterns (the guard would block nothing)")
	}
	return g, nil
}

// Len reports the number of patterns.
func (g *Guard) Len() int {
	if g == nil {
		return 0
	}
	return len(g.patterns)
}

// Blocked reports whether cmd matches a pattern, and which.
func (g *Guard) Blocked(cmd string) (pattern string, blocked bool) {
	if g == nil {
		return "", false
	}
	for _, re := range g.patterns {
		if re.MatchString(cmd) {
			return re.String(), true
		}
	}
	return "", false
}
