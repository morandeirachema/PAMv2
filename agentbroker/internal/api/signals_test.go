package api_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 57 — a Shared Signals receiver.

const signalsAudience = "https://pam.example.test"

// signalsRig: idp mints people's tokens for two copilots and transmits
// signals about its people; sa attests the deployer's workload and transmits
// too; plain is trusted for tokens and transmits nothing.
type signalsRig struct {
	*mcpHarness
	idp, sa, plain *jwtidtest.Issuer
}

func newSignalsRig(t *testing.T) *signalsRig {
	t.Helper()
	idp, sa, plain := jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{
		{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, Signals: &jwtid.Signals{}},
		{Issuer: sa.URL, JWKSURL: sa.JWKSURL(), Audience: "pamvmcp", Signals: &jwtid.Signals{}},
		{Issuer: plain.URL, JWKSURL: plain.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	h := newMCPHarnessWith(t, inventoryPolicy+`
  - id: needs-a-human
    tool: list_credentials
    effect: require_approval
    approvers: [sre]
`, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.PublicURL = signalsAudience
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	for _, a := range []struct{ name, iss, client, sub string }{
		{"copilot", idp.URL, "copilot-client", ""},
		{"copilot-two", idp.URL, "copilot-two-client", ""},
		{"partner-copilot", plain.URL, "copilot-client", ""},
		{"deployer", sa.URL, "", "system:serviceaccount:agents:deployer"},
	} {
		identity := map[string]any{"issuer": a.iss, "subject": a.sub}
		if a.client != "" {
			identity = map[string]any{"issuer": a.iss, "client": a.client}
		}
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": a.name, "owner": "alice", "identity": identity}, nil), 201)
	}
	return &signalsRig{mcpHarness: h, idp: idp, sa: sa, plain: plain}
}

// person is a token idp mints for sub through the client, issued at iat.
func (r *signalsRig) person(client, sub string, iat time.Time) string {
	return r.idp.Token(r.t, "ES256", jwtidtest.Claims{Sub: sub, Iat: iat, Extra: map[string]any{"client_id": client}})
}

// works reports whether a call made with the bearer gets through.
func (r *signalsRig) works(bearer string) bool {
	r.t.Helper()
	status, out := modern(r.mcpHarness, modernMsg{key: bearer, method: "tools/call", params: map[string]any{"name": "list_targets", "arguments": map[string]any{}}})
	switch status {
	case 200:
		if res := callResult(r.t, out); res["status"] != "executed" {
			r.t.Fatalf("a call: %v", res)
		}
		return true
	case 401:
		return false
	}
	r.t.Fatalf("a call answered %d: %v", status, out)
	return false
}

// push delivers a SET as a transmitter does, and returns the status and the
// error code.
func (r *signalsRig) push(set, contentType string) (int, string) {
	r.t.Helper()
	req, _ := http.NewRequest("POST", r.srv.URL+"/api/signals", bytes.NewReader([]byte(set)))
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	code := ""
	if i := strings.Index(string(raw), `"err":"`); i >= 0 {
		code = strings.SplitN(string(raw)[i+7:], `"`, 2)[0]
	}
	return resp.StatusCode, code
}

func (r *signalsRig) signal(iss *jwtidtest.Issuer, event, sub string, payload map[string]any) {
	r.t.Helper()
	if status, code := r.push(iss.SignalAbout(r.t, signalsAudience, event, sub, payload), "application/secevent+jwt"); status != 202 {
		r.t.Fatalf("%s about %s: %d %s", event, sub, status, code)
	}
}

// TestSharedSignals: an identity provider's revoked session stops dana's runs
// on both copilots and no one else's; her tokens from before the event are
// refused and one minted after is accepted; a disabled account is refused
// until it is enabled, a purged one for good; a disabled workload suspends
// its agent; and a SET that is forged, misaddressed, stale, replayed or from
// an issuer that transmits nothing changes nothing.
func TestSharedSignals(t *testing.T) {
	r := newSignalsRig(t)
	before := time.Now().Add(-time.Minute)
	danaOne, danaTwo := r.person("copilot-client", "dana", before), r.person("copilot-two-client", "dana", before)
	erin := r.person("copilot-client", "erin", before)
	partnerDana := r.plain.Token(t, "ES256", jwtidtest.Claims{Sub: "dana", Iat: before, Extra: map[string]any{"client_id": "copilot-client"}})
	for name, tok := range map[string]string{"dana on copilot": danaOne, "dana on copilot-two": danaTwo, "erin": erin, "the partner's dana": partnerDana} {
		if !r.works(tok) {
			t.Fatalf("%s before any signal", name)
		}
	}
	rows := func() int { return trailCount(t, r.mcpHarness, store.ActionSignalReceived, "") }

	// Refused, and nothing changes: each kind of bad SET.
	evil := jwtidtest.New(t, "pamvmcp")
	forged := evil.SET(t, jwtidtest.SETClaims{Iss: r.idp.URL, Aud: signalsAudience, Events: map[string]any{api.EventAccountDisabled: map[string]any{}},
		SubID: map[string]any{"format": "iss_sub", "iss": r.idp.URL, "sub": "dana"}})
	bad := map[string]struct {
		set, ctype, code string
	}{
		"another key":              {forged, "application/secevent+jwt", "invalid_key"},
		"another audience":         {r.idp.SignalAbout(t, "https://elsewhere.example", api.EventAccountDisabled, "dana", nil), "application/secevent+jwt", "invalid_audience"},
		"an issuer that is silent": {r.plain.SignalAbout(t, signalsAudience, api.EventAccountDisabled, "dana", nil), "application/secevent+jwt", "invalid_issuer"},
		"a stranger":               {evil.SignalAbout(t, signalsAudience, api.EventAccountDisabled, "dana", nil), "application/secevent+jwt", "invalid_issuer"},
		"stale":                    {r.idp.SET(t, jwtidtest.SETClaims{Aud: signalsAudience, Iat: time.Now().Add(-25 * time.Hour), Events: map[string]any{api.EventAccountDisabled: map[string]any{}}, SubID: map[string]any{"format": "iss_sub", "iss": r.idp.URL, "sub": "dana"}}), "application/secevent+jwt", "invalid_key"},
		"not typed a SET":          {r.idp.SET(t, jwtidtest.SETClaims{Aud: signalsAudience, Typ: "JWT", Events: map[string]any{api.EventAccountDisabled: map[string]any{}}, SubID: map[string]any{"format": "iss_sub", "iss": r.idp.URL, "sub": "dana"}}), "application/secevent+jwt", "invalid_key"},
		"the wrong media type":     {r.idp.SignalAbout(t, signalsAudience, api.EventAccountDisabled, "dana", nil), "application/json", "invalid_request"},
	}
	for name, c := range bad {
		if status, code := r.push(c.set, c.ctype); status != 400 || code != c.code {
			t.Fatalf("%s: %d %q, want 400 %q", name, status, code, c.code)
		}
	}
	if rows() != 0 || !r.works(danaOne) {
		t.Fatal("a refused SET changed something")
	}
	if trailCount(t, r.mcpHarness, store.ActionSignalRefused, "") == 0 {
		t.Fatal("no refusal is on record")
	}
	// A SET is not an access token, even one that carries every claim an
	// access token would.
	asToken := r.idp.SET(t, jwtidtest.SETClaims{Aud: "pamvmcp", Events: map[string]any{api.EventSessionRevoked: map[string]any{}},
		Extra: map[string]any{"sub": "dana", "client_id": "copilot-client", "exp": time.Now().Add(time.Hour).Unix()}})
	if r.works(asToken) {
		t.Fatal("a SET was taken as an access token")
	}
	// Dana's call waiting for a human.
	status, out := modern(r.mcpHarness, modernMsg{key: danaOne, method: "tools/call", params: map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}})
	if res := callResult(t, out); status != 200 || res["status"] != "pending_approval" {
		t.Fatalf("dana's parked call: %d %v", status, res)
	}

	// Dana's session is revoked: her runs on both copilots stop, erin's and
	// the partner's dana go on, a token minted after the event works.
	revoked := r.idp.SignalAbout(t, signalsAudience, api.EventSessionRevoked, "dana", map[string]any{"event_timestamp": time.Now().Add(-time.Second).Unix()})
	if status, _ := r.push(revoked, "application/secevent+jwt"); status != 202 {
		t.Fatalf("the revocation: %d", status)
	}
	if r.works(danaOne) || r.works(danaTwo) {
		t.Fatal("dana's tokens from before the revocation still work")
	}
	if parked, _ := r.st.ListParkedCalls(t.Context(), time.Now().UTC()); len(parked) != 0 {
		t.Fatalf("dana's parked call was not withdrawn: %d left", len(parked))
	}
	if !r.works(erin) || !r.works(partnerDana) {
		t.Fatal("someone else was stopped")
	}
	if !r.works(r.person("copilot-client", "dana", time.Now())) {
		t.Fatal("a token minted after the revocation is refused")
	}
	// The same SET again is accepted, changes nothing, and is recorded once.
	if status, _ := r.push(revoked, "application/secevent+jwt"); status != 202 || rows() != 1 {
		t.Fatalf("a replay: %d, %d rows", status, rows())
	}

	// Disabled: refused whatever the token, until enabled.
	r.signal(r.idp, api.EventAccountDisabled, "dana", nil)
	if r.works(r.person("copilot-client", "dana", time.Now())) {
		t.Fatal("a disabled account's fresh token works")
	}
	r.signal(r.idp, api.EventAccountEnabled, "dana", nil)
	if !r.works(r.person("copilot-client", "dana", time.Now())) {
		t.Fatal("an enabled account's fresh token is refused")
	}
	if r.works(danaOne) {
		t.Fatal("enabling the account brought back a revoked token")
	}
	// Purged: for good.
	r.signal(r.idp, api.EventAccountPurged, "erin", nil)
	r.signal(r.idp, api.EventAccountEnabled, "erin", nil)
	if r.works(r.person("copilot-client", "erin", time.Now())) {
		t.Fatal("a purged account came back")
	}

	// A workload's account disabled suspends its agent.
	deployer := r.sa.Token(t, "ES256", jwtidtest.Claims{Sub: "system:serviceaccount:agents:deployer", Iat: before})
	if !r.works(deployer) {
		t.Fatal("the deployer before the signal")
	}
	r.signal(r.sa, api.EventAccountDisabled, "system:serviceaccount:agents:deployer", nil)
	if r.works(r.sa.Token(t, "ES256", jwtidtest.Claims{Sub: "system:serviceaccount:agents:deployer", Iat: time.Now()})) {
		t.Fatal("a disabled workload's fresh token works")
	}
	var agents []map[string]any
	r.want(r.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		if a["name"] == "deployer" && (a["status"] != "suspended" || a["disabled"] != true) {
			t.Fatalf("the deployer was not suspended: %v", a)
		}
	}
	if trailCount(t, r.mcpHarness, store.ActionAgentSuspended, "reason:signal") != 1 {
		t.Fatal("the suspension is not on record")
	}
	if n := rows(); n != 6 {
		t.Fatalf("%d signals on record, want 6", n)
	}
	if trailCount(t, r.mcpHarness, store.ActionSignalReceived, `subject:"dana"`) != 3 {
		t.Fatal("dana's signals are not on record with their subject")
	}
}
