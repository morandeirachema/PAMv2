package mcp

import (
	"testing"
	"time"
)

func TestStatelessSessions(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	a := NewSessions(key, time.Hour)
	b := NewSessions(key, time.Hour) // another replica, same key
	now := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return now }
	b.now = a.now
	s := a.Open("agent-key:1", "2025-03-26")
	if s == nil || s.Version != "2025-03-26" {
		t.Fatalf("%+v", s)
	}
	if got := b.Get(s.ID, "agent-key:1"); got == nil || got.Version != "2025-03-26" || !got.OwnedBy("agent-key:1") {
		t.Fatal("another replica must accept the id")
	}
	if b.Get(s.ID, "agent-key:2") != nil {
		t.Fatal("another identity must not drive the session")
	}
	other := NewSessions(append([]byte{1}, key[1:]...), time.Hour)
	other.now = a.now
	if other.Get(s.ID, "agent-key:1") != nil {
		t.Fatal("a different key must not verify")
	}
	tampered := []byte(s.ID)
	tampered[3] ^= 1
	if a.Get(string(tampered), "agent-key:1") != nil || a.Get("short", "agent-key:1") != nil {
		t.Fatal("tampered/malformed id accepted")
	}
	now = now.Add(2 * time.Hour)
	if a.Get(s.ID, "agent-key:1") != nil {
		t.Fatal("expired session accepted")
	}
	now = now.Add(-2 * time.Hour)
	a.SetClient(s.ID, "claude-code/2")
	if a.Get(s.ID, "agent-key:1").Client() != "claude-code/2" || b.Get(s.ID, "agent-key:1").Client() != "" {
		t.Fatal("client cache is per replica")
	}
	a.Close(s.ID)
	if a.Get(s.ID, "agent-key:1").Client() != "" {
		t.Fatal("close forgets the cache")
	}
	for i := 0; i < maxClientCache+10; i++ {
		a.SetClient(a.Open("x", Latest).ID, "c")
	}
	if len(a.clients) > maxClientCache {
		t.Fatal("cache unbounded")
	}
}
