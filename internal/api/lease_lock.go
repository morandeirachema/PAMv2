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

// leaseConcurrency is how many lease operations may hold the store's lock at
// once on one replica. The lock is held on a pooled database connection for as
// long as the operation runs, and the operation needs other connections to do
// its work; the pool's default size is four. Unbounded, a few simultaneous
// checkouts would take every connection for their locks and then wait, each
// for a connection none of them would give back, and every other request on
// the replica would wait with them. Two leaves the pool room whatever its
// size, and leases are asked for by people, a few at a time.
const leaseConcurrency = 2

// withLease runs fn while no other request is issuing, returning or
// invalidating a lease on the same credential: not on this replica (a mutex,
// which is also all the in-memory store has) and not on another (the store's
// advisory lock, held for the whole of fn). It does not wait: ran is false when
// the credential is busy, or when leaseConcurrency other lease operations are
// already running on this replica, and the caller says so or tries later.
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
	// A slot, or busy: see leaseConcurrency. Taken after the credential's own
	// mutex, so a second request for a credential already being handled does
	// not use one up just to be told to wait.
	s.leaseSlotsOnce.Do(func() { s.leaseSlots = make(chan struct{}, leaseConcurrency) })
	select {
	case s.leaseSlots <- struct{}{}:
		defer func() { <-s.leaseSlots }()
	default:
		return false, nil
	}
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
