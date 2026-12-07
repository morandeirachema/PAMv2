package broker

import (
	"context"
	"sync"
)

// opened collects the plaintexts a tool opened while executing one call, so
// the broker can scrub them from the result (Phase 21). It lives in the
// execution context only; the broker empties it before the call returns.
type opened struct {
	mu     sync.Mutex
	values []string
}

type openedKey struct{}

func withOpened(ctx context.Context, o *opened) context.Context {
	return context.WithValue(ctx, openedKey{}, o)
}

func openedFrom(ctx context.Context) *opened {
	o, _ := ctx.Value(openedKey{}).(*opened)
	return o
}

// MarkOpened records a plaintext the executing tool opened (a password, a key,
// an injected header value) so that the broker removes it from whatever the
// tool hands back. Outside a brokered execution it does nothing.
func MarkOpened(ctx context.Context, plaintext string) {
	o := openedFrom(ctx)
	if o == nil || plaintext == "" {
		return
	}
	o.mu.Lock()
	o.values = append(o.values, plaintext)
	o.mu.Unlock()
}

// take returns the recorded values and forgets them.
func (o *opened) take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.values
	o.values = nil
	return v
}
