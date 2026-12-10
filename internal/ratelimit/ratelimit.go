// Package ratelimit provides a small per-key fixed-window rate limiter shared by
// the API auth endpoints and the SSH/PostgreSQL proxies, so both throttle online
// guessing with identical, tested logic instead of two near-duplicate copies.
// Since PAMv2's Phase 8 it is the agent broker's too (its own copy, which
// internal/agents/ratelimit held, gave way): a window of any length (NewWindow)
// and a check that counts nothing (Exceeded), for failure throttling.
package ratelimit

import (
	"net"
	"net/http"
	"strings"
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

// ClientIP is the address a request comes from, as both halves' limiters
// and IP allowlists key on it (PAMv2's Phase 8: the server's and the agent
// broker's own copies gave way to this one): the TCP peer, or — behind hops
// reverse proxies the deployment controls — the entry that many hops from
// the end of X-Forwarded-For, so a client cannot choose its own key by
// adding entries on the left.
//
// Every X-Forwarded-For line counts, joined in order (PAMv1 Phase 290): a
// proxy that adds its own line rather than appending to the client's puts
// the address it saw on the last one, and RFC 9110 §5.3 makes the lines one
// comma-joined value. A chain shorter than hops is not trusted at all: it is
// what a request that reached the listener without passing every proxy
// carries, so the peer's address is used, which no header can forge.
func ClientIP(r *http.Request, hops int) string {
	direct := Host(r.RemoteAddr)
	if hops <= 0 {
		return direct
	}
	var entries []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for _, e := range strings.Split(line, ",") {
			if e = strings.TrimSpace(e); e != "" {
				entries = append(entries, e)
			}
		}
	}
	if len(entries) < hops {
		return direct
	}
	return entries[len(entries)-hops]
}
