package api_test

// app_oidc_test.go covers Phase 303: an application fetches its secrets with
// a short-lived OIDC token from a trusted issuer instead of a stored key.
// The issuer here is real in every way that matters — it serves a JWKS over
// HTTP and signs RS256 tokens with the matching key — and runs in-process.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv1/internal/api"
	"github.com/morandeirachema/pamv1/internal/store"
)

// fakeIssuer is an OIDC issuer: a signing key, a JWKS endpoint and a
// discovery document.
type fakeIssuer struct {
	srv     *httptest.Server
	key     *rsa.PrivateKey
	kid     string
	fetches atomic.Int64 // JWKS requests served
}

// b64url is unpadded URL-safe base64, as a JWT and a JWK use it.
func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	iss := &fakeIssuer{key: key, kid: "key-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		iss.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": iss.kid, "alg": "RS256", "use": "sig",
			"n": b64url(iss.key.N.Bytes()), "e": b64url(big.NewInt(int64(iss.key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": iss.srv.URL, "jwks_uri": iss.srv.URL + "/jwks",
			"authorization_endpoint": iss.srv.URL + "/authorize", "token_endpoint": iss.srv.URL + "/token",
		})
	})
	iss.srv = httptest.NewServer(mux)
	t.Cleanup(iss.srv.Close)
	return iss
}

// sign mints an RS256 token with the given claims, signed by key under kid.
func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	body, _ := json.Marshal(claims)
	input := b64url(hdr) + "." + b64url(body)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64url(sig)
}

// token mints a token this issuer would give a workload, with overrides.
func (i *fakeIssuer) token(t *testing.T, sub string, override map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iss": i.srv.URL, "sub": sub, "aud": "pamv1",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	}
	for k, v := range override {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return signRS256(t, i.key, i.kid, claims)
}

const ciSubject = "repo:acme/billing:ref:refs/heads/main"

// oidcApps is a server trusting iss, with one credential granted to an
// application bound to ciSubject. It returns the credential's id.
func oidcApps(t *testing.T, iss *fakeIssuer, jwksURL string) (*httptest.Server, store.Store, int64) {
	t.Helper()
	srv, st := newTestServerOpts(t, nil, api.Options{
		AppSecretsEnabled: true,
		AppOIDC:           &api.AppOIDC{Issuer: iss.srv.URL, JWKSURL: jwksURL, Audience: "pamv1"},
	})
	credID := seedTargetCred(t, srv, "ssh", "", "the-deploy-password")
	code, data := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "ci-deploy", "owner": "team", "oidc_subject": ciSubject})
	if code != http.StatusCreated {
		t.Fatalf("create workload-bound app: %d %s", code, data)
	}
	m := jsonMap(t, data)
	if _, has := m["token"]; has {
		t.Fatalf("a workload-bound application was given a key: %s", data)
	}
	if s, b := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", int64(m["id"].(float64))), testAPIKey, map[string]any{"credential_id": credID}); s != http.StatusCreated {
		t.Fatalf("grant: %d %s", s, b)
	}
	return srv, st, credID
}

// TestAWorkloadFetchesItsSecretWithNoStoredKey is the phase in one test. A CI
// job presents the token its platform issued it; PAMv1 verifies the signature
// against the issuer's published keys, the issuer, the audience and the
// expiry, finds the application bound to that exact subject, and hands over
// the secret that application was granted. Nothing was stored in the job.
func TestAWorkloadFetchesItsSecretWithNoStoredKey(t *testing.T) {
	iss := newFakeIssuer(t)
	srv, st, credID := oidcApps(t, iss, iss.srv.URL+"/jwks")
	path := fmt.Sprintf("/v1/app-secrets/%d", credID)

	code, body := appGet(t, srv, path, iss.token(t, ciSubject, nil))
	if code != http.StatusOK || jsonMap(t, body)["secret"] != "the-deploy-password" {
		t.Fatalf("fetch with a workload token: %d %s", code, body)
	}
	rows := auditRows(t, st, "app.secret_retrieved")
	if len(rows) != 1 || rows[0].Actor != "app:ci-deploy" || !strings.HasSuffix(rows[0].Detail, " auth:oidc") {
		t.Fatalf("app.secret_retrieved rows = %+v, want the application as actor and auth:oidc", rows)
	}
	// The key set is fetched once and reused, not once per secret.
	for i := 0; i < 3; i++ {
		if code, _ := appGet(t, srv, path, iss.token(t, ciSubject, nil)); code != http.StatusOK {
			t.Fatalf("repeat fetch %d: status %d", i, code)
		}
	}
	if n := iss.fetches.Load(); n != 1 {
		t.Fatalf("the issuer's JWKS was fetched %d times for four verifications, want 1", n)
	}
	// Default-deny still holds: a credential this application was not granted.
	other := seedTargetCred(t, srv, "ssh", "", "not-for-ci")
	if code, _ := appGet(t, srv, fmt.Sprintf("/v1/app-secrets/%d", other), iss.token(t, ciSubject, nil)); code != http.StatusForbidden {
		t.Fatalf("an ungranted credential with a valid workload token: status %d, want 403", code)
	}
}

// TestEveryWayAWorkloadTokenCanBeWrong: each of these is a token that must
// not work, and each fails the same way to the caller — 401, no reason.
func TestEveryWayAWorkloadTokenCanBeWrong(t *testing.T) {
	iss := newFakeIssuer(t)
	srv, _, credID := oidcApps(t, iss, iss.srv.URL+"/jwks")
	path := fmt.Sprintf("/v1/app-secrets/%d", credID)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	valid := iss.token(t, ciSubject, nil)
	parts := strings.Split(valid, ".")
	noneHdr := b64url([]byte(`{"alg":"none","typ":"JWT"}`))

	bad := map[string]string{
		"another audience":                    iss.token(t, ciSubject, map[string]any{"aud": "some-other-service"}),
		"no audience":                         iss.token(t, ciSubject, map[string]any{"aud": nil}),
		"another issuer's name":               iss.token(t, ciSubject, map[string]any{"iss": "https://evil.example"}),
		"expired":                             iss.token(t, ciSubject, map[string]any{"exp": time.Now().Add(-10 * time.Minute).Unix()}),
		"no expiry":                           iss.token(t, ciSubject, map[string]any{"exp": nil}),
		"not valid yet":                       iss.token(t, ciSubject, map[string]any{"nbf": time.Now().Add(10 * time.Minute).Unix()}),
		"a subject nobody is bound":           iss.token(t, "repo:acme/billing:ref:refs/heads/feature", nil),
		"a subject that only starts the same": iss.token(t, ciSubject+"-evil", nil),
		"no subject":                          iss.token(t, "", nil),
		"signed by another key":               signRS256(t, other, iss.kid, map[string]any{"iss": iss.srv.URL, "sub": ciSubject, "aud": "pamv1", "exp": time.Now().Add(time.Minute).Unix()}),
		"alg none":                            noneHdr + "." + parts[1] + ".",
		"a tampered payload":                  parts[0] + "." + b64url([]byte(`{"iss":"`+iss.srv.URL+`","sub":"`+ciSubject+`","aud":"pamv1","exp":9999999999}`)) + "." + parts[2],
	}
	for why, tok := range bad {
		code, body := appGet(t, srv, path, tok)
		if code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d body %s, want 401", why, code, body)
		}
		if strings.Contains(string(body), "the-deploy-password") {
			t.Fatalf("%s: the secret was returned", why)
		}
	}
	// And the good one still works after all of that.
	if code, _ := appGet(t, srv, path, valid); code != http.StatusOK {
		t.Fatalf("the valid token after the bad ones: status %d", code)
	}
}

// TestAWorkloadBoundApplication: it has no key at all; its subject cannot be
// claimed twice; it cannot be created where workload identity is not
// configured; a disabled one is refused; and an ordinary keyed application
// keeps working beside it.
func TestAWorkloadBoundApplication(t *testing.T) {
	iss := newFakeIssuer(t)
	srv, st, credID := oidcApps(t, iss, iss.srv.URL+"/jwks")
	path := fmt.Sprintf("/v1/app-secrets/%d", credID)

	if code, body := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "impostor", "oidc_subject": ciSubject}); code != http.StatusConflict {
		t.Fatalf("a second application claiming the same subject: %d %s, want 409", code, body)
	}
	for _, bad := range []string{"has a space", "line\nbreak", strings.Repeat("s", 513)} {
		if code, _ := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "x", "oidc_subject": bad}); code != http.StatusUnprocessableEntity {
			t.Fatalf("subject %q: status %d, want 422", bad, code)
		}
	}
	// A keyed application beside it is unaffected.
	_, data := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "legacy", "owner": "team"})
	legacy := jsonMap(t, data)
	if s, b := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", int64(legacy["id"].(float64))), testAPIKey, map[string]any{"credential_id": credID}); s != http.StatusCreated {
		t.Fatalf("grant legacy: %d %s", s, b)
	}
	if code, _ := appGet(t, srv, path, legacy["token"].(string)); code != http.StatusOK {
		t.Fatalf("a keyed application beside a workload-bound one: status %d", code)
	}
	// The listing shows which is which, and never a key.
	_, data = do(t, srv, http.MethodGet, "/v1/apps", testAPIKey, nil)
	if !strings.Contains(string(data), `"oidc_subject":"`+ciSubject+`"`) || strings.Contains(string(data), "pamt_") {
		t.Fatalf("app list = %s", data)
	}
	// Disable the workload-bound application directly in the store: refused.
	apps, _ := st.ListAppKeys(t.Context())
	for _, a := range apps {
		if a.OIDCSubject == ciSubject {
			if err := st.DeleteAppKey(t.Context(), a.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if code, _ := appGet(t, srv, path, iss.token(t, ciSubject, nil)); code != http.StatusUnauthorized {
		t.Fatalf("a token whose application was removed: status %d, want 401", code)
	}

	// Where workload identity is not configured, nothing can be bound and a
	// JWT is just an invalid key.
	plain, _ := newTestServerOpts(t, nil, api.Options{AppSecretsEnabled: true})
	if code, _ := do(t, plain, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "x", "oidc_subject": ciSubject}); code != http.StatusUnprocessableEntity {
		t.Fatalf("binding a subject with no issuer configured: status %d, want 422", code)
	}
	if code, _ := appGet(t, plain, "/v1/app-secrets/1", iss.token(t, ciSubject, nil)); code != http.StatusUnauthorized {
		t.Fatalf("a workload token where none is trusted: status %d, want 401", code)
	}
}

// TestWorkloadKeysAreDiscoveredAndFollowARotation: with no JWKS address
// configured it is taken from the issuer's discovery document; and when the
// issuer starts signing with a new key, a token signed by it is accepted
// after one fresh fetch rather than refused until the cache expires.
func TestWorkloadKeysAreDiscoveredAndFollowARotation(t *testing.T) {
	iss := newFakeIssuer(t)
	srv, _, credID := oidcApps(t, iss, "") // discover
	path := fmt.Sprintf("/v1/app-secrets/%d", credID)
	if code, body := appGet(t, srv, path, iss.token(t, ciSubject, nil)); code != http.StatusOK {
		t.Fatalf("fetch with a discovered JWKS: %d %s", code, body)
	}
	// The issuer rotates its signing key.
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	iss.key, iss.kid = newKey, "key-2"
	if code, body := appGet(t, srv, path, iss.token(t, ciSubject, nil)); code != http.StatusOK {
		t.Fatalf("fetch with a token signed by the issuer's new key: %d %s", code, body)
	}
	if n := iss.fetches.Load(); n != 2 {
		t.Fatalf("JWKS fetches = %d, want 2 (the first, and one for the rotation)", n)
	}
}

// TestAPullRequestBindingIsWarnedAndReported is Phase 311. Binding an
// application to GitHub's pull-request subject is allowed — a team may mean
// it — but the create response says what it opens, and the hygiene report
// names the application until it is replaced. A branch-pinned binding is
// neither warned about nor reported.
func TestAPullRequestBindingIsWarnedAndReported(t *testing.T) {
	iss := newFakeIssuer(t)
	srv, _, _ := oidcApps(t, iss, iss.srv.URL+"/jwks")
	code, data := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "pr-checks", "oidc_subject": "repo:acme/web:pull_request"})
	if code != http.StatusCreated || !strings.Contains(jsonMap(t, data)["warning"].(string), "every pull-request workflow") {
		t.Fatalf("a pull-request binding: %d %s, want 201 with a warning", code, data)
	}
	code, data = do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "deploy", "oidc_subject": "repo:acme/web:ref:refs/heads/main"})
	if code != http.StatusCreated || jsonMap(t, data)["warning"] != nil {
		t.Fatalf("a branch-pinned binding: %d %s, want 201 and no warning", code, data)
	}
	_, data = do(t, srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	var found bool
	for _, raw := range jsonMap(t, data)["findings"].([]any) {
		f := raw.(map[string]any)
		if f["id"] == "workload_binding_unpinned" {
			found = true
			if subs := f["subjects"].([]any); len(subs) != 1 || subs[0] != "pr-checks" {
				t.Fatalf("workload_binding_unpinned subjects = %v, want [pr-checks]", subs)
			}
		}
	}
	if !found {
		t.Fatalf("the hygiene report does not name the pull-request binding: %s", data)
	}
}
