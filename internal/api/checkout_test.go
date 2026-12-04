package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
