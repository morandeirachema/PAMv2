package api_test

// totp_credential_test.go covers Phase 298: a credential whose secret is a
// TOTP seed gives out the current code and never the seed.

import (
	"context"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/fips/fipstest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/mfa"
)

// rfcSeed is the RFC 6238 test key ("12345678901234567890") in base32.
const rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// totpCred creates a target and a TOTP credential on it from the given
// secret, returning the credential id — or the refusal's status and body.
func totpCred(t *testing.T, srv *httptest.Server, name, secret string) (int64, int, []byte) {
	t.Helper()
	code, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": name, "host": "console.example", "port": 443, "os_type": "linux", "protocol": "ssh",
	})
	if code != http.StatusCreated {
		t.Fatalf("seed target: %d %s", code, data)
	}
	tid := int64(jsonMap(t, data)["id"].(float64))
	code, data = do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "root-mfa", "secret_type": "totp", "secret": secret,
	})
	if code != http.StatusCreated {
		return 0, code, data
	}
	return int64(jsonMap(t, data)["id"].(float64)), code, data
}

// TestATOTPCredentialGivesCodesAndNeverItsSeed is the phase in one test. The
// seed is pasted the way a site shows it — lower case, grouped in fours. The
// code route returns the code an authenticator app would show right now, says
// until when it is good, and audits the asking. Every route that hands a
// stored secret out as data refuses this one, break-glass included.
func TestATOTPCredentialGivesCodesAndNeverItsSeed(t *testing.T) {
	fipstest.Skip(t, "TOTP (HMAC-SHA-1)")
	srv, st := newTestServerOpts(t, nil, api.Options{})
	pasted := "gezd gnbv gy3t qojq gezd gnbv gy3t qojq"
	id, code, data := totpCred(t, srv, "aws-root", pasted)
	if id == 0 {
		t.Fatalf("create totp credential: %d %s", code, data)
	}
	if strings.Contains(strings.ToUpper(string(data)), rfcSeed) {
		t.Fatalf("the create response carries the seed: %s", data)
	}

	before := time.Now()
	code, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", id), testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("totp code: %d %s", code, data)
	}
	m := jsonMap(t, data)
	got, _ := m["code"].(string)
	// The request may have straddled a 30-second boundary: either side is right.
	wantA, _ := mfa.Code(rfcSeed, before)
	wantB, _ := mfa.Code(rfcSeed, time.Now())
	if len(got) != 6 || (got != wantA && got != wantB) {
		t.Fatalf("code = %q, want %q (or %q)", got, wantA, wantB)
	}
	until, err := time.Parse(time.RFC3339, m["valid_until"].(string))
	if err != nil || !until.After(before) || until.Sub(before) > 31*time.Second || until.Unix()%30 != 0 {
		t.Fatalf("valid_until = %v (%v), want the end of the current 30-second step", m["valid_until"], err)
	}
	if strings.Contains(strings.ToUpper(string(data)), rfcSeed) {
		t.Fatalf("the code response carries the seed: %s", data)
	}
	rows := auditRows(t, st, "credential.totp")
	if len(rows) != 1 || !strings.HasPrefix(rows[0].Detail, fmt.Sprintf("credential:%d target:", id)) || strings.Contains(rows[0].Detail, got) {
		t.Fatalf("credential.totp rows = %+v (the code itself must not be on the trail)", rows)
	}

	// The seed stays put, whoever asks and however.
	for _, key := range []string{testAPIKey, breakGlassKey} {
		if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", id), key, nil); code != http.StatusUnprocessableEntity || strings.Contains(strings.ToUpper(string(body)), rfcSeed) {
			t.Fatalf("reveal of a TOTP credential: status %d body %s, want 422 and no seed", code, body)
		}
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", id), testAPIKey, map[string]any{"reason": "x"}); code != http.StatusUnprocessableEntity || strings.Contains(strings.ToUpper(string(body)), rfcSeed) {
		t.Fatalf("checkout of a TOTP credential: status %d body %s, want 422 and no seed", code, body)
	}
	// And nothing anywhere in the trail holds it.
	events, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if strings.Contains(strings.ToUpper(e.Detail), rfcSeed) {
			t.Fatalf("the seed reached the audit trail: %s %s", e.Action, e.Detail)
		}
	}
}

// TestTOTPCodeIsGatedLikeASecretButNotByRevealDisabled: the route needs
// reveal_secret, answers only for a TOTP credential, and keeps working under
// PAM_REVEAL_DISABLED — the policy that no stored secret leaves as data,
// which a code does not break.
func TestTOTPCodeIsGatedLikeASecretButNotByRevealDisabled(t *testing.T) {
	fipstest.Skip(t, "TOTP (HMAC-SHA-1)")
	srv, _ := newTestServerOpts(t, nil, api.Options{RevealDisabled: true})
	id, code, data := totpCred(t, srv, "aws-root", rfcSeed)
	if id == 0 {
		t.Fatalf("create: %d %s", code, data)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", id), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("totp code under reveal-disabled: %d %s", code, body)
	}
	user := seedUser(t, srv, "uma", "user")
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", id), user, nil); code != http.StatusForbidden {
		t.Fatalf("a plain user asking for a code: status %d, want 403", code)
	}
	pw := seedTargetCred(t, srv, "ssh", "", "a-password")
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", pw), testAPIKey, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("a code from a password credential: status %d, want 422", code)
	}
}

// TestTOTPSeedsAreCheckedBeforeTheyAreVaulted: an otpauth:// URI is accepted
// as the QR code gives it; one that asks for parameters PAMv1 does not
// compute with is refused rather than stored to produce wrong codes; so is a
// seed that is too short or not base32.
func TestTOTPSeedsAreCheckedBeforeTheyAreVaulted(t *testing.T) {
	fipstest.Skip(t, "TOTP (HMAC-SHA-1)")
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	uri := "otpauth://totp/Example:root?secret=" + rfcSeed + "&issuer=Example&algorithm=SHA1&digits=6&period=30"
	id, code, data := totpCred(t, srv, "from-uri", uri)
	if id == 0 {
		t.Fatalf("an otpauth:// URI was refused: %d %s", code, data)
	}
	_, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", id), testAPIKey, nil)
	want, _ := mfa.Code(rfcSeed, time.Now())
	if got := jsonMap(t, data)["code"]; got != want {
		// One retry's worth of tolerance for a step boundary.
		_, data = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/totp", id), testAPIKey, nil)
		want, _ = mfa.Code(rfcSeed, time.Now())
		if got := jsonMap(t, data)["code"]; got != want {
			t.Fatalf("code from a URI-seeded credential = %v, want %v", got, want)
		}
	}

	refused := map[string]string{
		"eight digits":   "otpauth://totp/x?secret=" + rfcSeed + "&digits=8",
		"sha256":         "otpauth://totp/x?secret=" + rfcSeed + "&algorithm=SHA256",
		"60s period":     "otpauth://totp/x?secret=" + rfcSeed + "&period=60",
		"hotp":           "otpauth://hotp/x?secret=" + rfcSeed + "&counter=1",
		"no secret":      "otpauth://totp/x?issuer=Example",
		"too short":      "GEZDGNBV",
		"not base32":     "this-is-not-base32-at-all-01890189",
		"only separator": " - - ",
	}
	i := 0
	for why, secret := range refused {
		i++
		if id, code, body := totpCred(t, srv, fmt.Sprintf("bad-%d", i), secret); id != 0 || code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: status %d body %s, want 422", why, code, body)
		}
	}
}

// TestATOTPSeedIsNotAnApplicationSecret: the application-secrets API hands a
// granted secret to a program. A TOTP seed is never one of them.
func TestATOTPSeedIsNotAnApplicationSecret(t *testing.T) {
	fipstest.Skip(t, "TOTP (HMAC-SHA-1)")
	srv, _ := newTestServerOpts(t, nil, api.Options{AppSecretsEnabled: true})
	id, code, data := totpCred(t, srv, "aws-root", rfcSeed)
	if id == 0 {
		t.Fatalf("create: %d %s", code, data)
	}
	_, data = do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "ci-runner", "owner": "team"})
	app := jsonMap(t, data)
	appID, token := int64(app["id"].(float64)), app["token"].(string)
	if s, b := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", appID), testAPIKey, map[string]any{"credential_id": id}); s != http.StatusCreated {
		t.Fatalf("grant: %d %s", s, b)
	}
	s, b := appGet(t, srv, fmt.Sprintf("/v1/app-secrets/%d", id), token)
	if s != http.StatusUnprocessableEntity || strings.Contains(strings.ToUpper(string(b)), rfcSeed) {
		t.Fatalf("an application fetching a TOTP seed: status %d body %s, want 422 and no seed", s, b)
	}
}

// TestADoubleLockedTOTPCredentialNeedsItsPassword: DoubleLock promises that
// nobody uses the secret alone — reveal and checkout ask for the second
// password. The code route is "behind the same gates as reveal" (Phase 298),
// so it asks too: a code is a use of the seed, and for an account whose
// second factor this is, the code IS the access. Until Phase 308 the route
// decrypted the vault's copy directly and answered without it.
func TestADoubleLockedTOTPCredentialNeedsItsPassword(t *testing.T) {
	fipstest.Skip(t, "TOTP (HMAC-SHA-1)")
	srv, st := newTestServerOpts(t, nil, api.Options{})
	id, code, data := totpCred(t, srv, "registrar", rfcSeed)
	if id == 0 {
		t.Fatalf("create totp credential: %d %s", code, data)
	}
	const pw = "a-long-second-password-for-two"
	if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/doublelock", id), testAPIKey,
		map[string]any{"holder": "carol", "password": pw}); code != http.StatusNoContent {
		t.Fatalf("set DoubleLock: %d %s", code, data)
	}
	path := fmt.Sprintf("/api/credentials/%d/totp", id)
	for _, given := range []string{"", "not-the-password-at-all"} {
		header := ""
		if given != "" {
			header = "X-DoubleLock-Password"
		}
		code, data := withHeader(t, srv, http.MethodPost, path, testAPIKey, header, given, "")
		if code != http.StatusForbidden {
			t.Fatalf("code with DoubleLock password %q: status %d body %s, want 403", given, code, data)
		}
	}
	if n := len(auditRows(t, st, "credential.totp")); n != 0 {
		t.Fatalf("a refused code was audited as given: %d credential.totp rows", n)
	}
	if n := len(auditRows(t, st, "credential.doublelock_denied")); n != 2 {
		t.Fatalf("want 2 credential.doublelock_denied rows, got %d", n)
	}
	code, data = withHeader(t, srv, http.MethodPost, path, testAPIKey, "X-DoubleLock-Password", pw, "")
	if code != http.StatusOK {
		t.Fatalf("code with the DoubleLock password: %d %s", code, data)
	}
	want, err := mfa.Code(rfcSeed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonMap(t, data)["code"]; got != want {
		// A step boundary between the two computations is the one benign miss.
		if prev, _ := mfa.Code(rfcSeed, time.Now().Add(-30*time.Second)); got != prev {
			t.Fatalf("code %v, want %s", got, want)
		}
	}
}
