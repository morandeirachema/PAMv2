package vault

import (
	"context"
	"sync"
)

// Opened collects the plaintexts opened on behalf of one piece of work, so that
// whoever started it can remove them from what the work hands back. The agent
// broker starts one around every tool call and scrubs the result by it.
//
// Decrypt notes what it opens by itself: whatever code opens a secret under
// the context, the server's own agent tools included, it cannot forget to say
// so. Until then each tool had to, and the server's two did not (finding FQ).
type Opened struct {
	mu     sync.Mutex
	values []string
}

type openedKey struct{}

// WithOpened is ctx with an empty Opened on it, and that Opened.
func WithOpened(ctx context.Context) (context.Context, *Opened) {
	o := &Opened{}
	return context.WithValue(ctx, openedKey{}, o), o
}

// OpenedFrom is the Opened on ctx, nil when nobody collects there.
func OpenedFrom(ctx context.Context) *Opened {
	o, _ := ctx.Value(openedKey{}).(*Opened)
	return o
}

// MarkOpened notes a secret that did not come out of Decrypt as it is used (a
// token minted from it, a header built around it, a password just made).
// Under a context nobody collects for, it does nothing.
func MarkOpened(ctx context.Context, plaintext string) {
	o := OpenedFrom(ctx)
	if o == nil || plaintext == "" {
		return
	}
	o.mu.Lock()
	o.values = append(o.values, plaintext)
	o.mu.Unlock()
}

// Take returns what was noted and forgets it.
func (o *Opened) Take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.values
	o.values = nil
	return v
}
