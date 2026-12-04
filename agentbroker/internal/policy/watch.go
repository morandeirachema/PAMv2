package policy

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// Watch re-reads path every interval and, when its content changed, loads it:
// a good policy is handed to onChange (callers swap it in atomically), a bad one
// to onError (callers keep the previous policy in force and say so loudly).
// Edits to a mounted ConfigMap therefore take effect within one interval, and
// a broken edit never silently allows or denies anything (gap G27). Watch
// returns when ctx ends. interval <= 0 disables it.
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(*Engine), onError func(error)) {
	if interval <= 0 {
		return
	}
	last := fileDigest(path)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d := fileDigest(path)
			if d == last || d == "" {
				continue
			}
			eng, err := LoadFile(path)
			if err != nil {
				onError(err)
				last = d // report once per bad version, not every tick
				continue
			}
			last = d
			onChange(eng)
		}
	}
}

// fileDigest is the SHA-256 of a file's bytes, or "" when it cannot be read.
func fileDigest(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return string(sum[:])
}
