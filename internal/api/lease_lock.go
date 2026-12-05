package api

import (
	"context"
	"net/http"
	"sync"
)

// leaseLockBase is the namespace of the per-credential lease lock among the
// store's advisory locks: "ls" in the top two bytes, the credential's id below.
// The fixed keys ("pam_lfc" and the rest) are ASCII tags that start 0x00 or
// 0x70, so none can fall in it.
const leaseLockBase = int64(0x6c73) << 48

// withLease runs fn while no other request is issuing, returning or
// invalidating a lease on the same credential: not on this replica (a mutex,
// which is also all the in-memory store has) and not on another (the store's
// advisory lock, held for the whole of fn). It does not wait: ran is false when
// the credential is busy, and the caller says so or tries later.
//
// Every one of those three operations is "decide what the lease means, then
// act on the secret", and the acting is a rotation that takes seconds. Without
// this a checkout that arrived in those seconds found the lease already closed
// (closing it is how the rotation is claimed), created a new one, and was
// handed the secret as it stood: dead on arrival if the rotation succeeded,
// shared with the previous holder if it failed.
func (s *Server) withLease(ctx context.Context, credentialID int64, fn func()) (ran bool, err error) {
	v, _ := s.leaseLocks.LoadOrStore(credentialID, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	if !mu.TryLock() {
		return false, nil
	}
	defer mu.Unlock()
	return s.store.WithLeaderLock(ctx, leaseLockBase+credentialID, func(context.Context) error {
		fn()
		return nil
	})
}

// underLease is withLease for a handler: fn writes the response when it runs,
// and a busy credential is answered here with 503 and a Retry-After.
func (s *Server) underLease(w http.ResponseWriter, r *http.Request, credentialID int64, fn func()) {
	ran, err := s.withLease(r.Context(), credentialID, fn)
	switch {
	case err != nil:
		storeError(w, err)
	case !ran:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "another request is leasing, returning or rotating this credential; try again in a moment")
	}
}
