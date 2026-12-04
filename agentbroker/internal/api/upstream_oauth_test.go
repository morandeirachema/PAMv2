package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
)

const clientSecret = "client-secret-value-1"

// TestSecretlessUpstream proves Phase 27 end to end: with an oauth_client
// credential the upstream MCP server only ever sees short-lived tokens minted
// from the vaulted client secret, which travels to the token endpoint alone;
// a token the upstream stops honouring is replaced once; an expired one is
// re-minted; a wrong secret fails loudly and audits without leaking; a
// deleted credential forgets its token; two replicas mint their own.
func TestSecretlessUpstream(t *testing.T) {
	up := mcptest.Start(t, "static-bearer-never-used", mcptest.Tool{Name: "query", Description: "q", Schema: querySchema})
	up.WithClientCredentials("gw-client", clientSecret, time.Hour)
	h := newMCPHarnessWith(t, gatewayPolicy, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true} })

	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "mcp", "url": up.URL}, &tgt), 201)
	id := int(tgt["id"].(float64))
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)

	// Validation: client_id required, the token url gets the upstream scheme rule.
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": up.TokenURL, "secret": "x"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": "ftp://idp/token", "client_id": "gw-client", "secret": "x"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": "", "client_id": "gw-client", "secret": "x"}, nil), 400)

	// A wrong client secret: the token endpoint refuses, pinning fails loudly,
	// and neither the secret nor a token appears anywhere.
	var wrong map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": up.TokenURL, "client_id": "gw-client", "scope": "mcp:tools", "secret": "wrong-secret-value"}, &wrong), 201)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "bearer", "secret": "second"}, nil), 409) // one credential per upstream
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", id), adminKey, nil, nil), 502)
	if up.TokenRequests() != 1 || len(up.Auths()) != 0 {
		t.Fatalf("token requests %d, mcp requests %d: the upstream must not be reached without a token", up.TokenRequests(), len(up.Auths()))
	}
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(wrong["id"].(float64))), adminKey, nil, nil), 204)

	// The right registration. The listing shows the public parameters, never the secret.
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": up.TokenURL, "client_id": "gw-client", "scope": "mcp:tools", "secret": clientSecret}, &cred), 201)
	credID := int(cred["id"].(float64))
	var listed []map[string]any
	h.want(h.do("GET", creds, adminKey, nil, &listed), 200)
	if len(listed) != 1 || listed[0]["kind"] != "oauth_client" || listed[0]["token_url"] != up.TokenURL || listed[0]["client_id"] != "gw-client" || listed[0]["scope"] != "mcp:tools" {
		t.Fatalf("listing: %v", listed)
	}
	for k, v := range listed[0] {
		if s, ok := v.(string); ok && strings.Contains(s, clientSecret) {
			t.Fatalf("secret in listing field %s", k)
		}
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", id), adminKey, nil, nil), 200)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	if up.TokenRequests() != 2 {
		t.Fatalf("pinning minted %d tokens, want one", up.TokenRequests()-1)
	}

	// The call: executed, the upstream saw only minted bearers, the token was
	// reused from the cache (no new mint), and the result carries neither
	// the secret nor the token.
	sid := h.initialize(h.botKey)
	call := func(hh *mcpHarness) map[string]any {
		_, out := hh.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "billing__query", "arguments": map[string]any{"sql": "select 1"}})
		return callResult(t, out)
	}
	res := call(h)
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	if up.TokenRequests() != 2 {
		t.Fatalf("the call minted again instead of reusing the cached token (%d requests)", up.TokenRequests())
	}
	auths := up.Auths()
	if len(auths) == 0 {
		t.Fatal("upstream saw no requests")
	}
	for _, a := range auths {
		if !strings.HasPrefix(a, "Bearer mint-") || strings.Contains(a, clientSecret) {
			t.Fatalf("upstream saw %q", a)
		}
	}
	first := auths[len(auths)-1]
	if txt := res["text"].(string); strings.Contains(txt, clientSecret) || strings.Contains(txt, strings.TrimPrefix(first, "Bearer ")) {
		t.Fatal("secret material in the result")
	}

	// The upstream rotates: the cached token is refused with 401, forgotten,
	// and the call retried once with a fresh one; the retry is audited.
	up.RevokeTokens()
	if res := call(h); res["status"] != "executed" {
		t.Fatalf("after revocation: %v", res)
	}
	if up.TokenRequests() != 3 {
		t.Fatalf("refresh minted %d tokens in total, want 3", up.TokenRequests())
	}
	auths = up.Auths()
	if auths[len(auths)-1] == first {
		t.Fatal("the retry reused the revoked token")
	}

	// Short-lived tokens: with a one-second TTL every call after expiry mints
	// its own, so the upstream sees different tokens on consecutive calls.
	up.WithClientCredentials("gw-client", clientSecret, time.Second)
	if res := call(h); res["status"] != "executed" { // 401 (minted map reset) → refresh → executed
		t.Fatalf("%v", res)
	}
	n := up.TokenRequests()
	a1 := up.Auths()
	time.Sleep(1200 * time.Millisecond)
	if res := call(h); res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	a2 := up.Auths()
	if up.TokenRequests() <= n || a1[len(a1)-1] == a2[len(a2)-1] {
		t.Fatalf("expired token not re-minted: requests %d → %d", n, up.TokenRequests())
	}

	// A deleted credential forgets its token: back on an hour-long TTL, one
	// call mints, a second reuses, a delete + recreate mints again.
	up.WithClientCredentials("gw-client", clientSecret, time.Hour)
	_ = call(h) // 401 → refresh → mint (hour-long now)
	n = up.TokenRequests()
	_ = call(h)
	if up.TokenRequests() != n {
		t.Fatal("hour-long token not cached")
	}
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", credID), adminKey, nil, nil), 204)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": up.TokenURL, "client_id": "gw-client", "scope": "mcp:tools", "secret": clientSecret}, &cred), 201)
	credID = int(cred["id"].(float64))
	_ = call(h)
	if up.TokenRequests() != n+1 {
		t.Fatalf("the recreated credential did not mint its own token (%d → %d)", n, up.TokenRequests())
	}

	// A second replica over the same store holds its own cache: its first
	// call mints, nothing is shared through the store.
	b := secondReplica(t, h, gatewayPolicy)
	n = up.TokenRequests()
	if res := call(b); res["status"] != "executed" {
		t.Fatalf("replica B: %v", res)
	}
	if up.TokenRequests() != n+1 {
		t.Fatalf("replica B did not mint its own token (%d → %d)", n, up.TokenRequests())
	}

	// A wrong secret at run time: the call fails before the upstream is
	// reached, the reason names the token leg, and the secret is nowhere.
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", credID), adminKey, nil, nil), 204)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": up.TokenURL, "client_id": "gw-client", "secret": "wrong-secret-value"}, nil), 201)
	mcpBefore := len(up.Auths())
	res = call(h)
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "upstream token could not be minted") || !strings.Contains(res["reason"].(string), "HTTP 401") {
		t.Fatalf("%v", res)
	}
	if len(up.Auths()) != mcpBefore {
		t.Fatal("the upstream was reached without a token")
	}
	if strings.Contains(res["reason"].(string), "wrong-secret-value") {
		t.Fatal("secret in the reason")
	}

	// Nothing recorded anywhere carries a secret or a minted token; the trail
	// names the refresh and the failure under the agent.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var sawRefresh, sawFailed bool
	for _, ev := range evs {
		detail := fmt.Sprint(ev["detail"])
		if strings.Contains(detail, clientSecret) || strings.Contains(detail, "wrong-secret-value") || strings.Contains(detail, "mint-") {
			t.Fatalf("secret material in the trail: %v", ev)
		}
		switch ev["action"] {
		case "upstream.token_refreshed":
			sawRefresh = sawRefresh || ev["actor"] == "bot"
		case "upstream.token_failed":
			sawFailed = sawFailed || ev["actor"] == "bot"
		}
	}
	if !sawRefresh || !sawFailed {
		t.Fatalf("trail: refresh=%t failed=%t", sawRefresh, sawFailed)
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, clientSecret) || strings.Contains(ev.Detail, "wrong-secret-value") || strings.Contains(ev.Detail, "mint-") {
			t.Fatalf("secret material in the chain: %v", ev)
		}
	}
}
