// Package ratelimit provides a small per-key fixed-window rate limiter shared by
// the API auth endpoints and the SSH/PostgreSQL proxies, so both throttle online
// guessing with identical, tested logic instead of two near-duplicate copies.
// Since PAMv2's Phase 8 it is the agent broker's too (its own copy, which
// internal/agents/ratelimit held, gave way): a window of any length (NewWindow)
// and a check that counts nothing (Exceeded), for failure throttling.
package ratelimit

import (
	"net"
	"sync"
	"time"
)

// Host extracts the host portion of a "host:port" remote address for use as a
// limiter key (source IP), falling back to the raw value when it has no port.
// It is the one definition shared by the API middleware and the session proxies,
// which key this limiter by source IP from an http.Request and a net.Addr
// respectively.
func Host(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// Limiter allows n events per key per window (a fixed window). It is safe for
// concurrent use and evicts expired keys once per window, so the map can't grow
// unbounded under source-IP churn (e.g. an attacker cycling an IPv6 /64).
type Limiter struct {
	perMin    int // the n of a window; per minute when the window is a minute
	window    time.Duration
	mu        sync.Mutex
	hits      map[string]*window
	nextSweep time.Time
	clock     func() time.Time // nil ⇒ time.Now; injectable for tests
}

type window struct {
	count int
	reset time.Time
}

// New builds a limiter allowing perMin events per key per minute. perMin <= 0
// disables limiting (Allow always returns true).
func New(perMin int) *Limiter { return NewWindow(perMin, time.Minute) }

// NewWindow builds a limiter allowing n events per key per window. n <= 0
// disables limiting.
func NewWindow(n int, per time.Duration) *Limiter {
	return &Limiter{perMin: n, window: per, hits: make(map[string]*window)}
}

// now is the limiter's clock; the caller holds mu.
func (l *Limiter) now() time.Time {
	if l.clock != nil {
		return l.clock()
	}
	return time.Now()
}

// Allow reports whether an event for key fits within the current window's budget,
// opening or advancing the window and incrementing the count. A nil limiter or
// n <= 0 never throttles. A window ends at its reset instant: an event then
// opens the next one.
func (l *Limiter) Allow(key string) bool {
	if l == nil || l.perMin <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if !t.Before(l.nextSweep) {
		for k, w := range l.hits {
			if !t.Before(w.reset) {
				delete(l.hits, k)
			}
		}
		l.nextSweep = t.Add(l.window)
	}
	w := l.hits[key]
	if w == nil || !t.Before(w.reset) {
		l.hits[key] = &window{count: 1, reset: t.Add(l.window)}
		return true
	}
	if w.count >= l.perMin {
		return false
	}
	w.count++
	return true
}

// Exceeded reports whether key has already used up its window, without
// counting anything. It is for failure throttling: Allow counts a failure, and
// Exceeded refuses before the next attempt is even tried. A nil or disabled
// limiter is never exceeded.
func (l *Limiter) Exceeded(key string) bool {
	if l == nil || l.perMin <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	return w != nil && l.now().Before(w.reset) && w.count >= l.perMin
}

// SetClock injects a time source (for tests); passing nil restores time.Now.
func (l *Limiter) SetClock(f func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clock = f
}
