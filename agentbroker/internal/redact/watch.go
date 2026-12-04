package redact

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// Watch mirrors cmdguard.Watch for the redaction file: a changed file is
// reloaded and handed to onChange; an unloadable one (including one with no
// patterns) goes to onError and the previous set stays in force.
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(*Set), onError func(error)) {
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
			s, err := Load(path)
			if err != nil {
				onError(err)
				last = d
				continue
			}
			last = d
			onChange(s)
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
