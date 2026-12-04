package cmdguard

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// Watch mirrors policy.Watch for the deny list: a changed file is reloaded and
// handed to onChange; an unloadable one (including one with no patterns) goes to
// onError and the previous guard stays in force (gap G27).
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(*Guard), onError func(error)) {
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
			g, err := Load(path)
			if err != nil {
				onError(err)
				last = d
				continue
			}
			last = d
			onChange(g)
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
