package mcp

import (
	"strings"
	"testing"
	"time"
)

// The declared client string is clipped before it is cached (gap G32).
func TestClientBounded(t *testing.T) {
	r := NewSessions(make([]byte, 32), time.Hour)
	s := r.Open("agent-key:1", Latest)
	r.SetClient(s.ID, strings.Repeat("x", 10*MaxClientLen))
	if got := r.Get(s.ID, "agent-key:1").Client(); len([]rune(got)) != MaxClientLen {
		t.Fatalf("client not bounded: %d runes", len([]rune(got)))
	}
	r.SetClient(s.ID, "claude-code/2")
	if got := r.Get(s.ID, "agent-key:1").Client(); got != "claude-code/2" {
		t.Fatalf("short client altered: %q", got)
	}
}
