package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestCredentialCheckoutLifecycle covers exclusive checkout, conflict on a double
// checkout, active listing, rotation-on-check-in, and re-checkout returning the
// new secret.
func TestCredentialCheckoutLifecycle(t *testing.T) {
	fc := &fakeConnector{}
	srv, _ := newTestServerOpts(t, nil, api.Options{
		Rotators:  map[string]rotate.Rotator{"ssh": fc},
		Verifiers: map[string]rotate.Verifier{"ssh": fc},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")

	// Checkout returns the secret and opens an exclusive lease.
	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, map[string]any{"reason": "debug prod"})
	if status != http.StatusCreated {
		t.Fatalf("checkout: %d %s", status, data)
	}
	if jsonMap(t, data)["secret"].(string) != "original-secret" {
		t.Fatalf("checkout did not return the secret: %s", data)
	}

	// A second checkout is refused while one is active.
	if status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil); status != http.StatusConflict {
		t.Fatalf("double checkout: want 409, got %d", status)
	}

	// It shows up in the active list.
	_, data = do(t, srv, http.MethodGet, "/api/checkouts?active=true", testAPIKey, nil)
	var active []map[string]any
	if err := json.Unmarshal(data, &active); err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 {
		t.Fatalf("expected 1 active checkout, got %s", data)
	}

	// Check-in rotates the credential (the seen secret is invalidated).
	status, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", credID), testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("checkin: %d %s", status, data)
	}
	if jsonMap(t, data)["rotated"] != true {
		t.Fatalf("checkin did not rotate: %s", data)
	}
	if fc.newSecret() == "" || fc.newSecret() == "original-secret" {
		t.Fatalf("secret was not rotated on check-in: %q", fc.newSecret())
	}

	// After check-in a fresh checkout is possible again, and returns the NEW secret.
	status, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil)
	if status != http.StatusCreated {
		t.Fatalf("re-checkout: %d %s", status, data)
	}
	if jsonMap(t, data)["secret"].(string) != fc.newSecret() {
		t.Fatalf("re-checkout returned a stale secret")
	}
}

// TestCheckoutInvalidatesExpiredLease proves that when a prior lease expired
// without a check-in, a new checkout rotates the credential before issuing the
// new lease — so the expired holder's secret stops working and the new holder is
// handed the fresh one, closing the window where a re-checkout that races ahead
// of the periodic sweep would otherwise reuse the expired holder's secret.
func TestCheckoutInvalidatesExpiredLease(t *testing.T) {
	fc := &fakeConnector{}
	srv, st := newTestServerOpts(t, nil, api.Options{
		Rotators:  map[string]rotate.Rotator{"ssh": fc},
		Verifiers: map[string]rotate.Verifier{"ssh": fc},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")

	cred, err := st.GetCredential(context.Background(), credID)
	if err != nil {
		t.Fatal(err)
	}
	// A lease held by someone else that expired an hour ago and was never returned.
	past := time.Now().Add(-time.Hour)
	if err := st.CreateCheckout(context.Background(), &store.Checkout{
		CredentialID: credID, TargetID: cred.TargetID, Holder: "ghost", ExpiresAt: past,
	}, past); err != nil {
		t.Fatal(err)
	}

	// The new checkout must rotate away the ghost's secret before issuing a lease.
	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil)
	if status != http.StatusCreated {
		t.Fatalf("checkout over an expired lease: %d %s", status, data)
	}
	if fc.newSecret() == "" || fc.newSecret() == "original-secret" {
		t.Fatalf("expired lease was not rotated before re-checkout: %q", fc.newSecret())
	}
	if jsonMap(t, data)["secret"].(string) != fc.newSecret() {
		t.Fatalf("re-checkout returned the expired holder's stale secret")
	}
}

// TestCheckinWithoutCheckout verifies checking in a credential that is not checked
// out returns 409.
func TestCheckinWithoutCheckout(t *testing.T) {
	fc := &fakeConnector{}
	srv, _ := newTestServerOpts(t, nil, api.Options{Rotators: map[string]rotate.Rotator{"ssh": fc}})
	credID := seedTargetCred(t, srv, "ssh", "", "s")
	if status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", credID), testAPIKey, nil); status != http.StatusConflict {
		t.Fatalf("checkin without checkout: want 409, got %d", status)
	}
}

// TestCheckoutRespectsRevealDisabled verifies checkout is refused under the
// reveal-disabled policy except for break-glass.
func TestCheckoutRespectsRevealDisabled(t *testing.T) {
	fc := &fakeConnector{}
	srv, _ := newTestServerOpts(t, nil, api.Options{
		RevealDisabled: true,
		Rotators:       map[string]rotate.Rotator{"ssh": fc},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "s")
	// A normal admin cannot check out when reveal is disabled by policy.
	if status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil); status != http.StatusForbidden {
		t.Fatalf("checkout under reveal-disabled: want 403, got %d", status)
	}
	// Break-glass may still check out.
	if status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), breakGlassKey, nil); status != http.StatusCreated {
		t.Fatalf("break-glass checkout: want 201, got %d", status)
	}
}

// downConnector is a target that refuses every rotation while down is set: the
// ordinary way a rotation fails (unreachable host, refused login).
type downConnector struct {
	fakeConnector
	down atomic.Bool
}

// Rotate fails while the target is down, and otherwise behaves as fakeConnector.
func (d *downConnector) Rotate(ctx context.Context, t store.Target, user, oldSecret, newSecret string) error {
	if d.down.Load() {
		return errors.New("dial tcp: connection refused")
	}
	return d.fakeConnector.Rotate(ctx, t, user, oldSecret, newSecret)
}

// TestCheckoutNeverReusesAnUninvalidatedSecret proves that when the secret an
// expired holder saw cannot be rotated away, the credential is not leased again
// until it can — however many times the checkout is retried. Before this test
// the first attempt was refused and the second succeeded, handing the expired
// holder's still-valid secret to a second person.
func TestCheckoutNeverReusesAnUninvalidatedSecret(t *testing.T) {
	fc := &downConnector{}
	srv, st := newTestServerOpts(t, nil, api.Options{
		Rotators:  map[string]rotate.Rotator{"ssh": fc},
		Verifiers: map[string]rotate.Verifier{"ssh": fc},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
	cred, err := st.GetCredential(context.Background(), credID)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := st.CreateCheckout(context.Background(), &store.Checkout{
		CredentialID: credID, TargetID: cred.TargetID, Holder: "ghost", ExpiresAt: past,
	}, past); err != nil {
		t.Fatal(err)
	}

	fc.down.Store(true)
	for attempt := 1; attempt <= 3; attempt++ {
		status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d with the target down: got %d %s; the ghost's secret is still valid, so this must stay refused (503)", attempt, status, data)
		}
	}

	// The target is back: the next checkout rotates first and hands out the new secret.
	fc.down.Store(false)
	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil)
	if status != http.StatusCreated {
		t.Fatalf("checkout once the target is back: %d %s", status, data)
	}
	got := jsonMap(t, data)["secret"].(string)
	if got == "original-secret" || got != fc.newSecret() {
		t.Fatalf("checkout handed out %q; want the freshly rotated secret %q", got, fc.newSecret())
	}
}

// TestCheckinKeepsTheLeaseWhenRotationFails proves a check-in whose rotation
// fails does not report the credential returned: the lease stays open, so
// nobody else is leased the secret its holder still knows, and a later
// check-in (or the sweep at expiry) finishes the job.
func TestCheckinKeepsTheLeaseWhenRotationFails(t *testing.T) {
	fc := &downConnector{}
	srv, st := newTestServerOpts(t, nil, api.Options{
		Rotators:  map[string]rotate.Rotator{"ssh": fc},
		Verifiers: map[string]rotate.Verifier{"ssh": fc},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
	if status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil); status != http.StatusCreated {
		t.Fatalf("checkout: %d %s", status, data)
	}

	fc.down.Store(true)
	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", credID), testAPIKey, nil)
	if status != http.StatusBadGateway {
		t.Fatalf("check-in with the target down: got %d %s, want 502", status, data)
	}
	if _, err := st.GetActiveCheckout(context.Background(), credID, time.Now()); err != nil {
		t.Fatalf("the lease must stay open after a check-in that could not rotate: %v", err)
	}
	if status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), "", nil); status == http.StatusCreated {
		t.Fatal("a second checkout succeeded while the first holder's secret is still valid")
	}

	fc.down.Store(false)
	status, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", credID), testAPIKey, nil)
	if status != http.StatusOK || jsonMap(t, data)["rotated"] != true {
		t.Fatalf("check-in once the target is back: %d %s", status, data)
	}
	if _, err := st.GetActiveCheckout(context.Background(), credID, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the lease must be closed after a check-in that rotated: %v", err)
	}
}

// TestCheckinOfANonRotatableCredentialStillReturns proves the one case where a
// lease closes without a rotation is kept: a credential nothing can rotate
// (no rotator for its protocol). Retrying could never help, so it is returned
// and the response says the secret was not rotated.
func TestCheckinOfANonRotatableCredentialStillReturns(t *testing.T) {
	// An empty, non-nil map: no protocol has a rotator (nil would select the
	// real SSH and WinRM connectors).
	srv, st := newTestServerOpts(t, nil, api.Options{Rotators: map[string]rotate.Rotator{}})
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
	if status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", credID), testAPIKey, nil); status != http.StatusCreated {
		t.Fatalf("checkout: %d %s", status, data)
	}
	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", credID), testAPIKey, nil)
	if status != http.StatusOK || jsonMap(t, data)["rotated"] != false {
		t.Fatalf("check-in of a non-rotatable credential: %d %s, want 200 rotated:false", status, data)
	}
	if _, err := st.GetActiveCheckout(context.Background(), credID, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the lease must be closed: %v", err)
	}
}

// slowConnector is a target whose password change takes as long as the test
// says: Rotate reports that it has started and then waits to be released.
type slowConnector struct {
	fakeConnector
	started chan struct{}
	release chan struct{}
	fail    atomic.Bool
}

// Rotate signals that the change is in flight, waits, and then succeeds or,
// when told to, fails without changing anything.
func (s *slowConnector) Rotate(ctx context.Context, t store.Target, user, oldSecret, newSecret string) error {
	s.started <- struct{}{}
	<-s.release
	if s.fail.Load() {
		return errors.New("the target refused the change")
	}
	return s.fakeConnector.Rotate(ctx, t, user, oldSecret, newSecret)
}

// TestCheckoutWaitsForARotationInFlight proves a credential is not leased while
// the secret behind it is being rotated for a lease that just ended. A check-in
// claims the lease by closing it and only then rotates, which takes as long as
// the target takes. A checkout arriving in that window used to find nothing in
// its way and was handed the secret as it stood: useless if the rotation then
// succeeded, and, if it failed, the very secret the previous holder still knew.
func TestCheckoutWaitsForARotationInFlight(t *testing.T) {
	for _, rotationFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotation fails=%v", rotationFails), func(t *testing.T) {
			sc := &slowConnector{started: make(chan struct{}, 1), release: make(chan struct{})}
			sc.fail.Store(rotationFails)
			// Whatever this test concludes, the rotation it parked is let go: a
			// failed assertion must fail, not leave a request the server waits for.
			var letGo sync.Once
			release := func() { letGo.Do(func() { close(sc.release) }) }
			defer release()
			srv, _ := newTestServerOpts(t, nil, api.Options{
				Rotators:  map[string]rotate.Rotator{"ssh": sc},
				Verifiers: map[string]rotate.Verifier{"ssh": sc},
			})
			credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
			checkout := fmt.Sprintf("/api/credentials/%d/checkout", credID)
			checkin := fmt.Sprintf("/api/credentials/%d/checkin", credID)
			if status, data := do(t, srv, http.MethodPost, checkout, testAPIKey, nil); status != http.StatusCreated {
				t.Fatalf("checkout: %d %s", status, data)
			}

			// The check-in runs until its rotation is in flight, and stays there.
			done := make(chan int, 1)
			go func() {
				status, _ := do(t, srv, http.MethodPost, checkin, testAPIKey, nil)
				done <- status
			}()
			select {
			case <-sc.started:
			case <-time.After(5 * time.Second):
				t.Fatal("the check-in never reached its rotation")
			}

			status, data := do(t, srv, http.MethodPost, checkout, testAPIKey, nil)
			if status != http.StatusServiceUnavailable {
				// Checked with Errorf and a return: the deferred release must run
				// before the server is closed, which Fatalf's exit order does not promise.
				t.Errorf("a checkout while the rotation is in flight: %d %s; want 503 (busy), not a lease on the secret being rotated", status, data)
				release()
				<-done
				return
			}

			release()
			checkinStatus := <-done
			status, data = do(t, srv, http.MethodPost, checkout, testAPIKey, nil)
			if rotationFails {
				// The lease is open again and its holder's secret still works.
				if checkinStatus != http.StatusBadGateway {
					t.Fatalf("check-in whose rotation failed: %d, want 502", checkinStatus)
				}
				if status != http.StatusConflict {
					t.Fatalf("checkout after a failed check-in: %d %s; want 409, the first lease is still open", status, data)
				}
				return
			}
			if checkinStatus != http.StatusOK {
				t.Fatalf("check-in: %d, want 200", checkinStatus)
			}
			if status != http.StatusCreated {
				t.Fatalf("checkout once the rotation is done: %d %s", status, data)
			}
			if got := jsonMap(t, data)["secret"].(string); got == "original-secret" || got != sc.newSecret() {
				t.Fatalf("checkout handed out %q; want the rotated secret %q", got, sc.newSecret())
			}
		})
	}
}

// TestLeaseOperationsCannotTakeEveryDatabaseConnection proves the bound that
// keeps the lease lock from starving the store's connection pool. Each lease
// operation holds one pooled connection for its lock and needs others for its
// work; with a pool of four, unbounded checkouts would take them all and then
// wait for each other. So only two may run at once on a replica: with two
// check-ins parked in their rotations, a third lease operation, on a credential
// nobody else is touching, is told to try again rather than started.
func TestLeaseOperationsCannotTakeEveryDatabaseConnection(t *testing.T) {
	sc := &slowConnector{started: make(chan struct{}, 2), release: make(chan struct{})}
	srv, _ := newTestServerOpts(t, nil, api.Options{
		Rotators:  map[string]rotate.Rotator{"ssh": sc},
		Verifiers: map[string]rotate.Verifier{"ssh": sc},
	})
	var letGo sync.Once
	release := func() { letGo.Do(func() { close(sc.release) }) }
	defer release()

	creds := []int64{
		seedTargetCred(t, srv, "ssh", "", "secret-one"),
		seedTargetCred(t, srv, "ssh", "", "secret-two"),
		seedTargetCred(t, srv, "ssh", "", "secret-three"),
	}
	for _, c := range creds[:2] {
		if status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", c), testAPIKey, nil); status != http.StatusCreated {
			t.Fatalf("checkout %d: %d %s", c, status, data)
		}
	}
	done := make(chan int, 2)
	for _, c := range creds[:2] {
		go func(c int64) {
			status, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", c), testAPIKey, nil)
			done <- status
		}(c)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-sc.started:
		case <-time.After(5 * time.Second):
			t.Errorf("check-in %d never reached its rotation", i+1)
			return
		}
	}

	status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", creds[2]), testAPIKey, nil)
	if status != http.StatusServiceUnavailable {
		t.Errorf("a third lease operation while two are running: %d %s; want 503 (busy)", status, data)
	}

	release()
	for i := 0; i < 2; i++ {
		if got := <-done; got != http.StatusOK {
			t.Errorf("check-in %d: %d, want 200", i+1, got)
		}
	}
	if status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", creds[2]), testAPIKey, nil); status != http.StatusCreated {
		t.Errorf("the third credential once the others are done: %d %s", status, data)
	}
}
