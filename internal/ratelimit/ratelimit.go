// Package ratelimit is a fixed-window per-key limiter: at most n events per key
// per window. It bounds a burst; the daily budget (broker) bounds a total.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter counts events per key in the current window.
type Limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	now    func() time.Time
	counts map[string]*bucket
}

type bucket struct {
	start time.Time
	count int
}

// New allows n events per key per window. n <= 0 disables the limiter.
func New(n int, window time.Duration) *Limiter {
	return &Limiter{n: n, window: window, now: time.Now, counts: map[string]*bucket{}}
}

// Allow reports whether one more event for key fits in the current window and
// counts it if so. A nil or disabled limiter allows everything.
func (l *Limiter) Allow(key string) bool {
	if l == nil || l.n <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.counts[key]
	if b == nil || now.Sub(b.start) >= l.window {
		l.sweepLocked(now)
		b = &bucket{start: now}
		l.counts[key] = b
	}
	if b.count >= l.n {
		return false
	}
	b.count++
	return true
}

// Exceeded reports whether key has already used up its window, without
// counting anything. Used for failure throttling: Allow counts a failure, and
// Exceeded refuses before the next attempt is even tried.
func (l *Limiter) Exceeded(key string) bool {
	if l == nil || l.n <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.counts[key]
	return b != nil && l.now().Sub(b.start) < l.window && b.count >= l.n
}

func (l *Limiter) sweepLocked(now time.Time) {
	for k, b := range l.counts {
		if now.Sub(b.start) >= l.window {
			delete(l.counts, k)
		}
	}
}
