package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/httpexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin/oauthtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 56 — PAMvMCP as an OAuth client by the rules of MCP 2026-07-28: its
// Client ID Metadata Document before dynamic registration, the issuer of an
// authorization response checked before its code goes anywhere (RFC 9207), a
// client never presented to a server other than its own, and a step-up when
// an upstream says a login lacks a scope.

func getPublic(t *testing.T, h *mcpHarness, path string) (int, map[string]any, string) {
	t.Helper()
	resp, err := http.Get(h.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

// pin pins the notes upstream's tools through its login.
func (r *loginRig) pin() {
	r.t.Helper()
	r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/pin", r.tid), adminKey, nil, nil), 200)
}

// sealedLogin opens a login's sealed half as the vault would.
func sealedLogin(t *testing.T, h *mcpHarness, credID int64) map[string]any {
	t.Helper()
	c, err := h.st.GetCredential(t.Context(), credID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := h.vault.Decrypt(t.Context(), c.SecretEnc, store.CredentialAAD(c.TargetID, c.ID))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// TestLoginByMetadataDocument: where the authorization server takes Client
// ID Metadata Documents, PAMvMCP's client_id is the URL of the document it
// publishes, every token request carries an assertion PAMvMCP signed for that
// server, and no client secret exists anywhere: not at the server, not in the
// vault, not in the record.
func TestLoginByMetadataDocument(t *testing.T) {
	r := newLoginRig(t, false, nil)
	r.as.MetadataDocuments = true
	r.as.Reach(loginPublicURL, r.srv.URL)
	docURL := loginPublicURL + "/oauth/client.json"

	// The document and its key set are public, and say what they must.
	status, doc, raw := getPublic(t, r.mcpHarness, "/oauth/client.json")
	if status != 200 || doc["client_id"] != docURL || fmt.Sprint(doc["redirect_uris"]) != "["+loginPublicURL+"/api/oauth/callback]" ||
		doc["token_endpoint_auth_method"] != "private_key_jwt" || doc["jwks_uri"] != loginPublicURL+"/oauth/jwks.json" || doc["client_name"] != "PAMv2 agent broker" ||
		strings.Contains(raw, "secret") {
		t.Fatalf("the document: %d %s", status, raw)
	}
	status, set, raw := getPublic(t, r.mcpHarness, "/oauth/jwks.json")
	keys := set["keys"].([]any)
	if status != 200 || len(keys) != 1 || keys[0].(map[string]any)["kty"] != "EC" || keys[0].(map[string]any)["kid"] == "" || strings.Contains(raw, `"d"`) {
		t.Fatalf("the key set: %d %s", status, raw)
	}

	out := r.connect(r.tid, nil, "acct-1")
	r.pin()
	if out["registration"] != "metadata" || out["client_id"] != docURL || out["registered"] != false {
		t.Fatalf("the start: %v", out)
	}
	if r.as.Registrations() != 0 || r.as.DocumentFetches() == 0 {
		t.Fatalf("registrations %d, documents fetched %d", r.as.Registrations(), r.as.DocumentFetches())
	}
	creds := r.credentials(r.tid)
	if len(creds) != 1 || creds[0]["registration"] != "metadata" || creds[0]["auth_issuer"] != r.as.URL || creds[0]["client_id"] != docURL {
		t.Fatalf("the credential: %v", creds)
	}
	credID := int64(creds[0]["id"].(float64))
	if sec := sealedLogin(t, r.mcpHarness, credID); sec["client_secret"] != nil || sec["auth"] != "private_key_jwt" || sec["refresh_token"] == "" {
		t.Fatalf("the vault holds %v", sec)
	}
	// A call reaches the upstream with a token from an assertion.
	r.as.ExpireAccess()
	if res := call(r.mcpHarness, r.botKey, "notes__query", map[string]any{"sql": "x"}); res["status"] != "executed" {
		t.Fatalf("the call: %v", res)
	}
	for _, req := range r.as.Requests() {
		if !req.OK || req.Auth != "private_key_jwt" || req.ClientID != docURL {
			t.Fatalf("a token request: %+v", req)
		}
	}
	if n := len(r.as.Requests()); n < 2 {
		t.Fatalf("%d token requests, want the exchange and a refresh", n)
	}
	if r.trail(store.ActionOAuthLoginStarted, "registered:metadata") != 1 {
		t.Fatal("the start is not on record as by metadata document")
	}
	// Ending it revokes at the server, with an assertion too.
	r.want(r.do("DELETE", fmt.Sprintf("/api/credentials/%d", credID), adminKey, nil, nil), 204)
	if r.as.Revocations() != 1 {
		t.Fatalf("revocations %d", r.as.Revocations())
	}
	r.recordIsClean()
}

// TestClientKeyRotation: the key is an administrator's to rotate; the new one
// signs, the one before stays published beside it, and logins go on.
func TestClientKeyRotation(t *testing.T) {
	r := newLoginRig(t, false, nil)
	r.as.MetadataDocuments = true
	r.as.Reach(loginPublicURL, r.srv.URL)
	r.connect(r.tid, nil, "acct-1")
	r.pin()
	kid := func() []string {
		_, set, _ := getPublic(t, r.mcpHarness, "/oauth/jwks.json")
		var out []string
		for _, k := range set["keys"].([]any) {
			out = append(out, k.(map[string]any)["kid"].(string))
		}
		return out
	}
	first := kid()
	var approver struct {
		Token string `json:"token"`
	}
	r.want(r.do("POST", "/api/users", adminKey, map[string]any{"username": "apprentice", "role": "approver"}, &approver), 201)
	r.want(r.do("POST", "/api/oauth/client-key/rotate", approver.Token, nil, nil), 403)
	var rot map[string]any
	r.want(r.do("POST", "/api/oauth/client-key/rotate", adminKey, nil, &rot), 200)
	second := kid()
	if len(first) != 1 || rot["previous"] != first[0] || len(second) != 2 || second[0] != first[0] || second[1] != rot["kid"] || rot["kid"] == first[0] {
		t.Fatalf("rotation: %v → %v (%v)", first, second, rot)
	}
	if r.trail(api.ActionOAuthClientKeyRotated, fmt.Sprintf("from:%s to:%s", first[0], rot["kid"])) != 1 {
		t.Fatal("the rotation is not on record")
	}
	// The next refresh is signed with the new key, and the server takes it.
	r.as.ExpireAccess()
	if res := call(r.mcpHarness, r.botKey, "notes__query", map[string]any{"sql": "x"}); res["status"] != "executed" {
		t.Fatalf("a call after the rotation: %v", res)
	}
	reqs := r.as.Requests()
	if last := reqs[len(reqs)-1]; !last.OK || last.Kid != rot["kid"] || reqs[0].Kid != first[0] {
		t.Fatalf("signed with %q after the rotation (first with %q), want %q then %q", last.Kid, reqs[0].Kid, rot["kid"], first[0])
	}
	// Another rotation drops the first key.
	r.want(r.do("POST", "/api/oauth/client-key/rotate", adminKey, nil, &rot), 200)
	if third := kid(); len(third) != 2 || third[0] != second[1] || third[1] != rot["kid"] {
		t.Fatalf("a second rotation: %v → %v", second, third)
	}
}

// TestLoginFallsBackToRegistration: a server without metadata documents is
// registered with, as a web application, on record as such; registration can
// be asked for; metadata cannot be where the server does not take it.
func TestLoginFallsBackToRegistration(t *testing.T) {
	r := newLoginRig(t, false, nil)
	r.as.Reach(loginPublicURL, r.srv.URL)
	if code, out := r.start(r.mcpHarness, adminKey, r.tid, map[string]any{"registration": "metadata"}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "does not take a client metadata document") {
		t.Fatalf("metadata where the server takes none: %d %v", code, out)
	}
	out := r.connect(r.tid, nil, "acct-1")
	if out["registration"] != "dcr" || out["registered"] != true || r.as.Registrations() != 1 || r.as.LastRegistration()["application_type"] != "web" {
		t.Fatalf("the start: %v, registrations %d, %v", out, r.as.Registrations(), r.as.LastRegistration())
	}
	if r.trail(store.ActionOAuthLoginStarted, "registered:dcr") != 1 {
		t.Fatal("the registration is not on record")
	}
	// Where the server takes documents, registration is still the human's
	// to ask for (a server that cannot reach PAMvMCP's public address).
	other := newLoginRig(t, false, nil)
	other.as.MetadataDocuments = true
	if code, out := other.start(other.mcpHarness, adminKey, other.tid, map[string]any{"registration": "dcr"}); code != 200 || out["registration"] != "dcr" {
		t.Fatalf("registration asked for: %d %v", code, out)
	}
	for _, bad := range []map[string]any{{"registration": "magic"}, {"registration": "dcr", "client_id": "by-hand"}} {
		if code, _ := other.start(other.mcpHarness, adminKey, other.tid, bad); code != 400 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	// A server that takes documents only from public clients does not take
	// PAMvMCP's, which signs: registration again.
	public := newLoginRig(t, false, nil)
	public.as.MetadataDocuments, public.as.DocumentsWithoutKeys = true, true
	if code, out := public.start(public.mcpHarness, adminKey, public.tid, nil); code != 200 || out["registration"] != "dcr" {
		t.Fatalf("documents without keys: %d %v", code, out)
	}
}

// replaceParam rewrites one query parameter of a callback ("" removes it).
func replaceParam(t *testing.T, raw, key, value string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func codeGrants(as *oauthtest.Server) int {
	n := 0
	for _, req := range as.Requests() {
		if req.Grant == "authorization_code" {
			n++
		}
	}
	return n
}

// TestLoginMixUpRefused: an authorization response must come from the server
// the login was started with (RFC 9207). One that names another, or names
// none where its server promised to, connects nothing and its code reaches no
// token endpoint; an error it carries is neither acted on nor shown.
func TestLoginMixUpRefused(t *testing.T) {
	r := newLoginRig(t, false, nil)
	r.as.IssParameter = true
	starts := 0
	try := func(rewrite func(string) string, deny bool) (int, string) {
		t.Helper()
		code, out := r.start(r.mcpHarness, adminKey, r.tid, nil)
		if code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		starts++
		cb := r.as.Consent(t, out["authorization_url"].(string), "acct-1")
		if deny {
			cb = r.as.Deny(t, out["authorization_url"].(string))
		}
		if !strings.Contains(cb, "iss="+url.QueryEscape(r.as.URL)) {
			t.Fatalf("the server named no issuer: %s", cb)
		}
		status, page, _ := r.browse(r.mcpHarness, rewrite(cb))
		return status, page
	}
	for name, rewrite := range map[string]func(string) string{
		"another issuer":   func(cb string) string { return replaceParam(t, cb, "iss", "https://evil.example") },
		"a trailing slash": func(cb string) string { return replaceParam(t, cb, "iss", r.as.URL+"/") },
		"no issuer":        func(cb string) string { return replaceParam(t, cb, "iss", "") },
	} {
		status, page := try(rewrite, false)
		if status != 403 || !strings.Contains(page, "did not come from the authorization server") || codeGrants(r.as) != 0 {
			t.Fatalf("%s: %d, %d codes redeemed: %s", name, status, codeGrants(r.as), page)
		}
		if creds := r.credentials(r.tid); len(creds) != 0 {
			t.Fatalf("%s left %v", name, creds)
		}
	}
	// A refusal from another server is neither acted on nor shown.
	status, page := try(func(cb string) string { return replaceParam(t, cb, "iss", "https://evil.example") }, true)
	if status != 403 || strings.Contains(page, "access_denied") || r.trail(store.ActionOAuthLoginFailed, "access_denied") != 0 {
		t.Fatalf("a mixed-up refusal: %d %s", status, page)
	}
	if n := r.trail(store.ActionOAuthLoginFailed, "stage:issuer"); n != 4 {
		t.Fatalf("%d issuer refusals on record, want 4", n)
	}
	// The right issuer connects.
	status, page = try(func(cb string) string { return cb }, false)
	if status != 200 || !strings.Contains(page, "Connected: ") || codeGrants(r.as) != 1 {
		t.Fatalf("the right issuer: %d %s", status, page)
	}
	// Where the server promised nothing, a present issuer is still compared.
	other := newLoginRig(t, false, nil)
	code, out := other.start(other.mcpHarness, adminKey, other.tid, nil)
	if code != 200 {
		t.Fatalf("start: %d", code)
	}
	cb := other.as.Consent(t, out["authorization_url"].(string), "acct-1")
	if strings.Contains(cb, "iss=") {
		t.Fatalf("an unpromised issuer: %s", cb)
	}
	if status, _, _ := other.browse(other.mcpHarness, cb+"&iss="+url.QueryEscape("https://evil.example")); status != 403 || codeGrants(other.as) != 0 {
		t.Fatalf("an unpromised wrong issuer: %d", status)
	}
}

// TestIssAccepted: RFC 9207 §2.4 as MCP 2026-07-28 tabulates it, compared
// without normalization, and nothing for a login with no issuer recorded.
func TestIssAccepted(t *testing.T) {
	const want = "https://as.example/tenant"
	for _, c := range []struct {
		query    string
		required bool
		ok       bool
	}{
		{"iss=" + url.QueryEscape(want), true, true},
		{"", true, false},
		{"iss=" + url.QueryEscape(want), false, true},
		{"", false, true},
		{"iss=" + url.QueryEscape(want+"/"), false, false},
		{"iss=" + url.QueryEscape("HTTPS://as.example/tenant"), true, false},
		{"iss=" + url.QueryEscape("https://as.example:443/tenant"), true, false},
		{"iss=" + url.QueryEscape(want) + "&iss=" + url.QueryEscape(want), true, false},
		{"iss=", false, false},
	} {
		q, _ := url.ParseQuery(c.query)
		if ok, _ := api.IssAccepted(q, want, c.required); ok != c.ok {
			t.Fatalf("%q required=%v: %v", c.query, c.required, ok)
		}
	}
	if ok, why := api.IssAccepted(url.Values{"iss": {want}}, "", false); ok || !strings.Contains(why, "start it again") {
		t.Fatalf("a login with no issuer recorded: %v %s", ok, why)
	}
}

// TestSignInMixUpRefused: the same for a sign-in.
func TestSignInMixUpRefused(t *testing.T) {
	r := newSigninRig(t, "", nil)
	r.idp.NameIssuerInResponses(true)
	before := r.idp.Exchanges()
	for name, rewrite := range map[string]func(string) string{
		"another issuer": func(cb string) string { return replaceParam(t, cb, "iss", "https://evil.example") },
		"no issuer":      func(cb string) string { return replaceParam(t, cb, "iss", "") },
	} {
		code, out, cookie := r.start(r.keys["dana"], nil)
		if code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		cb := r.idp.SignIn(t, out["authorization_url"].(string), "dana-sub")
		if !strings.Contains(cb, "iss=") {
			t.Fatalf("the provider named no issuer: %s", cb)
		}
		status, page, _ := r.back(rewrite(cb), cookie)
		if status != 403 || !strings.Contains(page, "did not come from the identity provider") || r.idp.Exchanges() != before || len(r.bindings()) != 0 {
			t.Fatalf("%s: %d %s, bindings %v", name, status, page, r.bindings())
		}
	}
	if trailCount(t, r.mcpHarness, store.ActionSignInRefused, "reason:\"issuer: ") < 2 {
		t.Fatal("the refusals are not on record")
	}
	// The provider's own issuer proves.
	r.prove(r.keys["dana"], "dana-sub")
	if b := r.bindings(); len(b) != 1 || r.idp.Exchanges() != before+1 {
		t.Fatalf("the right issuer: %v", b)
	}
}

// TestAClientIsNeverPresentedToAnotherServer: a start made again keeps the
// client of the login it replaces only at the server that client belongs to.
// Here two issuers share one token endpoint, the case the token endpoint
// alone could not tell apart.
func TestAClientIsNeverPresentedToAnotherServer(t *testing.T) {
	r := newLoginRig(t, false, nil)
	metadataFor := func(issuer string) []byte {
		raw, _ := json.Marshal(map[string]any{"resource": r.up.URL, "authorization_servers": []string{issuer}, "scopes_supported": []string{"notes.read"}})
		return raw
	}
	first := func() map[string]any {
		t.Helper()
		code, out := r.start(r.mcpHarness, adminKey, r.tid, nil)
		if code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		return out
	}
	a := first()
	if a["registration"] != "dcr" || a["authorization_server"] != r.as.URL {
		t.Fatalf("the first start: %v", a)
	}
	// The resource now names another issuer at the same endpoints.
	r.up.Protect(r.as.Guard(r.up.URL), metadataFor(r.as.Tenant("tenant-b")))
	b := first()
	if b["registration"] != "dcr" || b["authorization_server"] != r.as.Tenant("tenant-b") || b["client_id"] == a["client_id"] || r.as.Registrations() != 2 {
		t.Fatalf("a start at another issuer kept the first one's client: %v (registrations %d)", b, r.as.Registrations())
	}
	// At that issuer, a start made again keeps its client, as gap G68 has it.
	c := first()
	if c["registration"] != "kept" || c["client_id"] != b["client_id"] || r.as.Registrations() != 2 {
		t.Fatalf("a start at the same issuer: %v (registrations %d)", c, r.as.Registrations())
	}
	if r.trail(store.ActionOAuthLoginStarted, "registered:kept") != 1 || r.trail(store.ActionOAuthLoginStarted, "registered:dcr") != 2 {
		t.Fatal("the starts are not on record as they were made")
	}
}

// TestScopeStepUp: an upstream that says the login lacks a scope gets it
// recorded on the login; the agent is told who must connect again; the next
// start is a step-up that asks for what the login had and what it lacked,
// ends the old login at its server, and the call then goes through.
func TestScopeStepUp(t *testing.T) {
	r := newLoginRig(t, false, nil)
	challenge := func(authorization, tool string) string {
		if tool == "query" && !strings.Contains(r.as.ScopeOf(authorization), "notes.write") {
			return "notes.read notes.write"
		}
		return ""
	}
	r.connect(r.tid, nil, "acct-1")
	r.up.ChallengeScope(nil)
	r.pin()
	r.up.ChallengeScope(challenge)
	res := call(r.mcpHarness, r.botKey, "notes__query", map[string]any{"sql": "x"})
	reason := fmt.Sprint(res["reason"])
	if res["status"] != "failed" || !strings.Contains(reason, `needs scope "notes.read notes.write"`) || !strings.Contains(reason, "an administrator must start the login on notes again") {
		t.Fatalf("the challenged call: %v", res)
	}
	creds := r.credentials(r.tid)
	if len(creds) != 1 || creds[0]["scope_challenge"] != "notes.read notes.write" || r.trail(store.ActionOAuthScopeChallenged, `scope:"notes.read notes.write"`) != 1 {
		t.Fatalf("the challenge is not recorded: %v", creds)
	}
	old := int64(creds[0]["id"].(float64))
	// The step-up: a start while connected, asking for the union.
	code, out := r.start(r.mcpHarness, adminKey, r.tid, nil)
	if code != 200 {
		t.Fatalf("the step-up start: %d %v", code, out)
	}
	authURL, _ := url.Parse(out["authorization_url"].(string))
	if got := authURL.Query().Get("scope"); got != "notes.read notes.write" {
		t.Fatalf("the step-up asks for %q", got)
	}
	if _, err := r.st.GetCredential(t.Context(), old); err == nil || r.as.Revocations() != 1 || r.trail("credential.delete", "via:step-up") != 1 {
		t.Fatalf("the old login was not ended (revocations %d)", r.as.Revocations())
	}
	if r.trail(store.ActionOAuthLoginStarted, fmt.Sprintf("step_up_of:%d", old)) != 1 {
		t.Fatal("the start does not say what it steps up")
	}
	// A scope that grows is recorded as such (Phase 63): what the login had,
	// and what this start asks for besides. The first start, which stepped
	// nothing up, says neither.
	if r.trail(store.ActionOAuthLoginStarted, fmt.Sprintf(`step_up_of:%d scope_had:"notes.read" scope_added:"notes.write"`, old)) != 1 || r.trail(store.ActionOAuthLoginStarted, "scope_added:") != 1 {
		t.Fatal("the step-up's start does not say which scopes it adds")
	}
	if r.trail(store.ActionOAuthLoginCompleted, "scope_added:") != 0 {
		t.Fatal("a login that stepped nothing up says it added a scope")
	}
	if status, page, _ := r.browse(r.mcpHarness, r.as.Consent(t, out["authorization_url"].(string), "acct-1")); status != 200 {
		t.Fatalf("the step-up consent: %d %s", status, page)
	}
	// And the completion says what the consent granted beyond the old login,
	// by the server's own word; what the pending login carried to say so is
	// not kept by the connected one.
	if r.trail(store.ActionOAuthLoginCompleted, fmt.Sprintf(`scope:"notes.read notes.write" via:callback step_up_of:%d scope_added:"notes.write"`, old)) != 1 {
		t.Fatal("the step-up's completion does not say which scopes were added")
	}
	stepped := r.credentials(r.tid)
	if len(stepped) != 1 {
		t.Fatalf("credentials after the step-up: %v", stepped)
	}
	if sealed := sealedLogin(t, r.mcpHarness, int64(stepped[0]["id"].(float64))); sealed["step_up_of"] != nil || sealed["had"] != nil || sealed["refresh_token"] == nil {
		t.Fatalf("the connected login's sealed half: %v", keysOf(sealed))
	}
	if res := call(r.mcpHarness, r.botKey, "notes__query", map[string]any{"sql": "x"}); res["status"] != "executed" {
		t.Fatalf("the call after the step-up: %v", res)
	}
	// A connected login with no challenge is still not started over.
	if code, _ := r.start(r.mcpHarness, adminKey, r.tid, nil); code != 409 {
		t.Fatalf("a start over a login with no challenge: %d", code)
	}
	r.recordIsClean()
}

func trailCount(t *testing.T, h *mcpHarness, action, contains string) int {
	t.Helper()
	evs, err := h.st.ListAudit(t.Context(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if ev.Action == action && strings.Contains(ev.Detail, contains) {
			n++
		}
	}
	return n
}

// TestScopeChallengeOnAnHTTPTarget: an API behind a login that answers 403
// insufficient_scope is answered to the agent as it is, with the scopes and
// who must connect again; the login records them; the challenge itself is
// never shown.
func TestScopeChallengeOnAnHTTPTarget(t *testing.T) {
	r := newLoginRig(t, false, func(o *api.Options) { o.HTTP = httpexec.Config{AllowHTTP: true, Timeout: 5 * time.Second} })
	a := r.mcpHarness
	var apiURL string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/.well-known/oauth-protected-resource/v1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(r.as.ResourceMetadata(apiURL+"/v1", "crm.read"))
			return
		}
		if !r.as.Guard(apiURL + "/v1")(req.Header.Get("Authorization")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.Contains(r.as.ScopeOf(req.Header.Get("Authorization")), "crm.write") {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="crm.read crm.write", resource_metadata="`+apiURL+`/.well-known/oauth-protected-resource/v1"`)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(apiSrv.Close)
	apiURL = apiSrv.URL
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm", "kind": "http", "url": apiURL + "/v1", "allow": []string{"GET /items"}}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	r.connect(tid, nil, "acct-crm")
	res := call(a, a.botKey, "http_call", map[string]any{"target": "crm", "method": "GET", "path": "/items"})
	out := res["result"].(map[string]any)
	if res["status"] != "executed" || out["status"] != float64(403) || out["scope_challenge"] != "crm.read crm.write" || !strings.Contains(fmt.Sprint(out["note"]), "an administrator must start the login on crm again") {
		t.Fatalf("the challenged call: %v", res)
	}
	if strings.Contains(res["text"].(string), "insufficient_scope") || strings.Contains(res["text"].(string), "WWW-Authenticate") {
		t.Fatalf("the challenge reached the agent: %s", res["text"])
	}
	creds := r.credentials(tid)
	if len(creds) != 1 || creds[0]["scope_challenge"] != "crm.read crm.write" {
		t.Fatalf("the login: %v", creds)
	}
	// The step-up asks for both, and the call then goes through.
	code, started := r.start(a, adminKey, tid, nil)
	if u, _ := url.Parse(fmt.Sprint(started["authorization_url"])); code != 200 || u.Query().Get("scope") != "crm.read crm.write" {
		t.Fatalf("the step-up: %d %v", code, started)
	}
	if status, page, _ := r.browse(a, r.as.Consent(t, started["authorization_url"].(string), "acct-crm")); status != 200 {
		t.Fatalf("consent: %d %s", status, page)
	}
	if res := call(a, a.botKey, "http_call", map[string]any{"target": "crm", "method": "GET", "path": "/items"}); res["result"].(map[string]any)["status"] != float64(200) {
		t.Fatalf("after the step-up: %v", res)
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
