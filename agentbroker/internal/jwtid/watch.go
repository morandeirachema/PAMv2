package jwtid

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// Watch mirrors policy.Watch for the issuers file: a changed file is loaded
// into a fresh Verifier and handed to onChange; an unloadable one goes to
// onError and the previous verifier stays in force.
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(*Verifier), onError func(error)) {
	if interval <= 0 {
		return
	}
	last := digest(path)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d := digest(path)
			if d == last || d == "" {
				continue
			}
			last = d
			issuers, err := LoadIssuers(path)
			if err != nil {
				onError(err)
				continue
			}
			v, err := New(issuers)
			if err != nil {
				onError(err)
				continue
			}
			onChange(v)
		}
	}
}

func digest(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return string(sum[:])
}
