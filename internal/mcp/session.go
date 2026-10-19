package mcp

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"sync/atomic"
	"time"
)

// Session is one Streamable HTTP session: the Mcp-Session-Id the server minted
// at initialize, the identity that owns it, and the provenance the client
// declared. A session carries NO authorization — the bearer is verified on
// every request; the session only correlates calls into one agent run and
// stops a leaked id being driven by someone else.
type Session struct {
	ID       string
	Owner    string // the identity subject that opened it
	Version  string // negotiated protocol revision
	created  time.Time
	lastSeen atomic.Int64
	client   atomic.Value // string: clientInfo name/version, declared, unverified
}

// Client returns the client software the peer declared, or "".
func (s *Session) Client() string {
	v, _ := s.client.Load().(string)
	return v
}

// SetClient records the declared clientInfo.
func (s *Session) SetClient(c string) { s.client.Store(c) }

// OwnedBy reports whether subject opened this session.
func (s *Session) OwnedBy(subject string) bool { return s != nil && s.Owner == subject }

// Sessions is a bounded registry of open sessions.
type Sessions struct {
	mu   sync.Mutex
	byID map[string]*Session
	max  int
	ttl  time.Duration
	now  func() time.Time
}

// NewSessions returns a registry holding at most max sessions, each expiring
// ttl after its last use.
func NewSessions(max int, ttl time.Duration) *Sessions {
	return &Sessions{byID: map[string]*Session{}, max: max, ttl: ttl, now: time.Now}
}

// Open mints a session for owner. When the registry is full the stalest
// session is evicted so an agent that reconnects a thousand times cannot pin
// memory, and the eviction costs that agent one re-initialize.
func (r *Sessions) Open(owner, version string) *Session {
	id := make([]byte, 24)
	if _, err := rand.Read(id); err != nil {
		return nil
	}
	now := r.now()
	s := &Session{ID: base64.RawURLEncoding.EncodeToString(id), Owner: owner, Version: version, created: now}
	s.lastSeen.Store(now.UnixNano())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked(now)
	if len(r.byID) >= r.max {
		var oldest *Session
		for _, e := range r.byID {
			if oldest == nil || e.lastSeen.Load() < oldest.lastSeen.Load() {
				oldest = e
			}
		}
		if oldest != nil {
			delete(r.byID, oldest.ID)
		}
	}
	r.byID[s.ID] = s
	return s
}

// Get returns a live session and refreshes its last-seen stamp.
func (r *Sessions) Get(id string) *Session {
	if id == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.sweepLocked(now)
	s := r.byID[id]
	if s != nil {
		s.lastSeen.Store(now.UnixNano())
	}
	return s
}

// Close ends a session.
func (r *Sessions) Close(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byID, id)
}

// Len reports the live session count.
func (r *Sessions) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID)
}

func (r *Sessions) sweepLocked(now time.Time) {
	if r.ttl <= 0 {
		return
	}
	cutoff := now.Add(-r.ttl).UnixNano()
	for id, s := range r.byID {
		if s.lastSeen.Load() < cutoff {
			delete(r.byID, id)
		}
	}
}
