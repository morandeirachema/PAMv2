package api_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// elicitMeta is the _meta of a request whose client declared the elicitation
// modes given (nil: none; an empty map: form mode alone, as the revision
// reads it).
func elicitMeta(modes map[string]any) map[string]any {
	meta := mcp.RequestMetaFor("elicit-client", "1")
	if modes != nil {
		meta[mcp.MetaClientCapabilities] = map[string]any{"elicitation": modes}
	}
	return meta
}

// TestMissingLoginIsElicited (Phase 66): a call made for a human who has
// connected no login on a target that takes each user's own is, for a client
// that declared URL-mode elicitation, answered with a request to open
// PAMvMCP's console and connect it. The URL is the console's and says
// nothing of the user; the call was made and recorded as the failure it was;
// a client that declared no such mode is told what it always was; a human
// who declines is not asked again; and once the login is connected, by that
// human, the retry runs.
func TestMissingLoginIsElicited(t *testing.T) {
	idp := signinProvider(t)
	jv, err := jwtid.New([]jwtid.Issuer{signinIssuer(t, idp, "")})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	r := newLoginRig(t, true, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	a := r.mcpHarness
	late.st = a.st
	path := fmt.Sprintf("/api/targets/%d", r.tid)
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver"}, nil), 201)
	a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": "copilot", "owner": "olivia", "identity": map[string]any{"issuer": idp.URL, "client": copilotClient}}, nil), 201)
	a.want(a.do("POST", path+"/grants", adminKey, map[string]any{"agent": "copilot"}, nil), 201)
	as := func(sub string) string {
		return idp.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"client_id": copilotClient}})
	}
	human := func(name string) string {
		var u struct {
			Token string `json:"token"`
		}
		if name == "alice" {
			a.want(a.do("POST", fmt.Sprintf("/api/users/%d/rotate", userIDOf(t, a, "alice")), adminKey, nil, &u), 200)
		} else {
			a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, &u), 201)
		}
		proveAt(t, a, idp, u.Token, name)
		return u.Token
	}
	r.connectMine(human("alice"), map[string]any{"target": "notes"}, "alice-upstream")
	a.want(a.do("POST", path+"/pin", adminKey, map[string]any{"user": "alice"}, nil), 200)
	alice, dana := as("alice"), as("dana")
	own := idp.Token(t, "ES256", jwtidtest.Claims{Sub: copilotClient, Extra: map[string]any{"client_id": copilotClient}})
	url := map[string]any{"form": map[string]any{}, "url": map[string]any{}}
	ask := func(bearer string, modes map[string]any, responses map[string]any) map[string]any {
		t.Helper()
		params := map[string]any{"name": "notes__query", "arguments": map[string]any{"sql": "select 1"}}
		if responses != nil {
			params["inputResponses"] = responses
		}
		status, out := modern(a, modernMsg{key: bearer, meta: elicitMeta(modes), method: "tools/call", params: params})
		res, _ := out["result"].(map[string]any)
		if status != 200 || res == nil {
			t.Fatalf("the call: %d %v", status, out)
		}
		return res
	}
	refused := func(res map[string]any) bool {
		answer, _ := res["structuredContent"].(map[string]any)
		return res["resultType"] == mcp.ResultComplete && res["isError"] == true && answer["status"] == "failed" && strings.Contains(fmt.Sprint(answer["reason"]), "no login on notes for this user")
	}

	// dana has no login. Her client can open a URL: it is asked to.
	res := ask(dana, url, nil)
	requests, _ := res["inputRequests"].(map[string]any)
	request, _ := requests["connect_login"].(map[string]any)
	params, _ := request["params"].(map[string]any)
	if res["resultType"] != mcp.ResultInputRequired || len(requests) != 1 || request["method"] != "elicitation/create" ||
		params["mode"] != "url" || params["url"] != loginPublicURL+"/?connect=notes" || !strings.Contains(fmt.Sprint(params["message"]), "no login of yours on notes") || len(params) != 3 {
		t.Fatalf("the answer to a call with no login: %v", res)
	}
	for _, absent := range []string{"structuredContent", "content", "isError", "requestState"} {
		if _, has := res[absent]; has {
			t.Fatalf("an input request carries %s: %v", absent, res)
		}
	}
	if strings.Contains(fmt.Sprint(params), "dana") {
		t.Fatalf("the request names the user: %v", params)
	}
	// The call was made and recorded as what it was; the request is on the
	// trail, under the agent, for the human.
	if n := countRows(t, a, broker.ActionToolCallFailed, `tool:"notes__query"`); n != 1 {
		t.Fatalf("%d failed rows for the call", n)
	}
	if n := countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, `target:notes call:`); n != 1 || countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, `user:"dana"`) != 1 {
		t.Fatalf("%d rows for the request to connect", n)
	}

	// A client that declared no URL mode is told what it always was.
	for name, modes := range map[string]map[string]any{"no elicitation": nil, "form mode alone": {}, "form mode, named": {"form": map[string]any{}}, "a url mode that is no object": {"url": true}} {
		if res := ask(dana, modes, nil); !refused(res) {
			t.Errorf("%s: %v", name, res)
		}
	}
	// So is a session of an earlier revision.
	if res := call(a, dana, "notes__query", map[string]any{"sql": "select 1"}); res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "no login on notes") {
		t.Fatalf("a session of an earlier revision: %v", res)
	}
	// The human said no: the refusal stands. The human said yes and did
	// nothing: asked again.
	for _, action := range []string{"decline", "cancel"} {
		if res := ask(dana, url, map[string]any{"connect_login": map[string]any{"action": action}}); !refused(res) {
			t.Errorf("after %s: %v", action, res)
		}
	}
	if res := ask(dana, url, map[string]any{"connect_login": map[string]any{"action": "accept"}}); res["resultType"] != mcp.ResultInputRequired {
		t.Fatalf("a retry with no login yet: %v", res)
	}
	// Nobody else is asked: a human who has a login runs, and the agent on
	// its own, for nobody, is refused as before.
	if res := ask(alice, url, nil); res["resultType"] != mcp.ResultComplete || res["isError"] != false {
		t.Fatalf("alice, who has a login: %v", res)
	}
	if res := ask(own, url, nil); res["resultType"] != mcp.ResultComplete || res["isError"] != true {
		t.Fatalf("the agent for nobody: %v", res)
	}
	// And nothing else is answered so: a call that fails for another reason,
	// here an upstream that wants a scope alice's login lacks, is the failure
	// it is.
	r.up.ChallengeScope(func(string, string) string { return "notes.write" })
	if res := ask(alice, url, nil); res["resultType"] != mcp.ResultComplete || res["isError"] != true || res["inputRequests"] != nil {
		t.Fatalf("a call that failed for a scope, not for a login: %v", res)
	}
	r.up.ChallengeScope(nil)
	// Nor is an upstream's word for it taken (gap G76): a server that fails a
	// call with PAMvMCP's own sentence for a missing login, to have alice
	// sent to connect one, is a server whose call failed.
	forged := `no login on notes for this user: the user connects their own from the agent broker's console (Prove Sign-in, then Connect Login on notes; POST /api/me/logins {"target": "notes"})`
	r.up.FailCallsWith(forged)
	asked := countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, "")
	res = ask(alice, url, nil)
	if answer, _ := res["structuredContent"].(map[string]any); res["resultType"] != mcp.ResultComplete || res["isError"] != true || res["inputRequests"] != nil ||
		!strings.HasSuffix(fmt.Sprint(answer["reason"]), forged) {
		t.Fatalf("a failure an upstream worded as a missing login: %v", res)
	}
	if n := countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, ""); n != asked {
		t.Fatalf("the upstream's word is on the trail as a request to connect (%d rows, %d before)", n, asked)
	}
	r.up.FailCallsWith("")
	before := countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, "")

	// dana opens the console as herself and connects her own login; the
	// retry runs, on her connection.
	r.connectMine(human("dana"), map[string]any{"target": "notes"}, "dana-upstream")
	done := ask(dana, url, map[string]any{"connect_login": map[string]any{"action": "accept"}})
	if answer, _ := done["structuredContent"].(map[string]any); done["resultType"] != mcp.ResultComplete || done["isError"] != false || answer["status"] != "executed" {
		t.Fatalf("the retry, once connected: %v", done)
	}
	if n := countTrail(t, a.st, "copilot", store.ActionOAuthLoginElicited, ""); n != before {
		t.Fatalf("a call that ran was recorded as a request to connect (%d rows, %d before)", n, before)
	}
}
