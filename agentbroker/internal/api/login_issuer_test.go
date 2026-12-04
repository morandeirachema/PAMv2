package api_test

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// TestALoginIsOnePersons (gap G61): on a target that takes each user's own
// login, a person is an (issuer, subject). Subject 1001 at the corporate
// provider and subject 1001 at a partner's are two people: neither rides the
// other's connection, neither is shown it, and each can connect their own. A
// start or a pin with several user issuers must say which; one that names an
// issuer that vouches for no user is refused. A login connected before the
// issuer was kept serves the one user issuer while exactly one is declared,
// and nobody while several are.
func TestALoginIsOnePersons(t *testing.T) {
	corp, partner := signinProvider(t), signinProvider(t)
	issuers := func(list ...*jwtidtest.Issuer) *jwtid.Verifier {
		var cfg []jwtid.Issuer
		for _, is := range list {
			cfg = append(cfg, signinIssuer(t, is, ""))
		}
		v, err := jwtid.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	both, corpOnly := issuers(corp, partner), issuers(corp)
	var current atomic.Pointer[jwtid.Verifier]
	current.Store(both)
	get := func() *jwtid.Verifier { return current.Load() }
	late := &lateStore{}
	r := newLoginRig(t, true, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	a := r.mcpHarness
	late.st = a.st
	path := fmt.Sprintf("/api/targets/%d", r.tid)
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver"}, nil), 201)
	for name, is := range map[string]*jwtidtest.Issuer{"copilot": corp, "partner-copilot": partner} {
		a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "olivia", "identity": map[string]any{"issuer": is.URL, "client": copilotClient}}, nil), 201)
		a.want(a.do("POST", path+"/grants", adminKey, map[string]any{"agent": name}, nil), 201)
	}
	token := func(is *jwtidtest.Issuer) string {
		return is.Token(t, "ES256", jwtidtest.Claims{Sub: "1001", Extra: map[string]any{"client_id": copilotClient}})
	}
	corp1001, partner1001 := token(corp), token(partner)
	query := map[string]any{"sql": "select 1"}

	// Each 1001 is a PAMvMCP human who proved it at their own provider:
	// carol at the corporate one, pat at the partner's (Phase 52).
	keys := map[string]string{}
	for name, is := range map[string]*jwtidtest.Issuer{"carol": corp, "pat": partner} {
		var u struct {
			Token string `json:"token"`
		}
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, &u), 201)
		keys[name] = u.Token
		proveAt(t, a, is, u.Token, "1001")
	}
	// The login is the human's own act, for the account they proved, and
	// never one they name: an issuer or a subject they did not prove is not
	// theirs to connect.
	for _, bad := range []map[string]any{{"target": "notes", "issuer": corp.URL + "/"}, {"target": "notes", "issuer": "https://nobody.example"}, {"target": "notes", "subject": "1002"}, {"target": "notes", "issuer": partner.URL}} {
		if code, out := r.startMine(a, keys["carol"], bad); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "no account with that issuer and subject") {
			t.Fatalf("carol's start with %v: %d %v", bad, code, out)
		}
	}
	plain := map[string]any{}
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "shared", "kind": "mcp", "url": r.up.URL}, &plain), 201)
	if code, out := r.start(a, adminKey, int(plain["id"].(float64)), map[string]any{"issuer": corp.URL}); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "retired") {
		t.Fatalf("an issuer on a shared login: %d %v", code, out)
	}
	if code := a.do("POST", path+"/pin", adminKey, map[string]any{"user": "1001"}, nil).StatusCode; code != 400 {
		t.Fatalf("a pin that does not say whose 1001: %d", code)
	}

	// The corporate 1001 connects. The partner's 1001 is someone else.
	if out := r.connectMine(keys["carol"], map[string]any{"target": "notes"}, "corp-1001-upstream"); out["for_user"] != "1001" || out["for_user_issuer"] != corp.URL {
		t.Fatalf("the corporate login: %v", out)
	}
	a.want(a.do("POST", path+"/pin", adminKey, map[string]any{"user": "1001", "issuer": corp.URL}, nil), 200)
	accountOf := func(bearer string) string {
		t.Helper()
		before := len(r.up.Calls())
		res := call(a, bearer, "notes__query", query)
		if res["status"] != "executed" {
			t.Fatalf("the call: %v", res)
		}
		calls := r.up.Calls()
		if len(calls) != before+1 {
			t.Fatalf("the upstream saw %d calls, not one", len(calls)-before)
		}
		return r.as.Account(calls[len(calls)-1].Auth)
	}
	refused := func(who, bearer string) {
		t.Helper()
		before := len(r.up.Calls())
		res := call(a, bearer, "notes__query", query)
		if res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "no login on notes for this user") {
			t.Fatalf("%s: %v", who, res)
		}
		if len(r.up.Calls()) != before {
			t.Fatalf("%s reached the upstream", who)
		}
	}
	shown := func(bearer string) int {
		t.Helper()
		res := call(a, bearer, "list_credentials", map[string]any{"target": "notes"})
		if res["status"] != "executed" {
			t.Fatalf("list_credentials: %v", res)
		}
		return len(res["result"].(map[string]any)["credentials"].([]any))
	}
	if got := accountOf(corp1001); got != "corp-1001-upstream" {
		t.Fatalf("the corporate 1001's call used %q", got)
	}
	refused("the partner's 1001", partner1001)
	if shown(corp1001) != 1 || shown(partner1001) != 0 {
		t.Fatalf("logins shown: corporate %d, partner %d", shown(corp1001), shown(partner1001))
	}

	// And may connect an account of their own, which serves only them.
	r.connectMine(keys["pat"], map[string]any{"target": "notes"}, "partner-1001-upstream")
	if got := accountOf(partner1001); got != "partner-1001-upstream" {
		t.Fatalf("the partner's 1001's call used %q", got)
	}
	if got := accountOf(corp1001); got != "corp-1001-upstream" {
		t.Fatalf("the corporate 1001's call, after the partner connected, used %q", got)
	}
	creds := r.credentials(r.tid)
	if len(creds) != 2 || creds[0]["for_user_issuer"] != corp.URL || creds[1]["for_user_issuer"] != partner.URL {
		t.Fatalf("the logins: %v", creds)
	}
	for _, is := range []*jwtidtest.Issuer{corp, partner} {
		if n := r.trail(store.ActionOAuthLoginCompleted, `for_user:"1001" for_user_issuer:"`+is.URL+`"`); n != 1 {
			t.Fatalf("%d completions on record for 1001 of %s", n, is.URL)
		}
	}
	if code, _ := r.startMine(a, keys["pat"], map[string]any{"target": "notes"}); code != 409 {
		t.Fatalf("a second login for the partner's 1001: %d", code)
	}

	// A login kept before the issuer was: the corporate one, as it would read
	// after the upgrade.
	a.want(a.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(creds[1]["id"].(float64))), adminKey, nil, nil), 204)
	ctx := t.Context()
	old, err := a.st.GetCredential(ctx, int64(creds[0]["id"].(float64)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.st.DeleteCredential(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	kept := *old
	kept.ForUserIssuer, kept.ConnectedAt = "", nil
	if err := a.st.CreateCredential(ctx, &kept); err != nil {
		t.Fatal(err)
	}
	if err := a.st.ConnectCredential(ctx, kept.ID, kept.SecretEnc, kept.SecretEnc, kept.Scope, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// With two providers it cannot be told whose it was: it serves nobody.
	refused("the corporate 1001, on a login that does not say whose", corp1001)
	refused("the partner's 1001, on a login that does not say whose", partner1001)
	if shown(corp1001) != 0 || shown(partner1001) != 0 {
		t.Fatal("a login that does not say whose was shown")
	}
	// So the corporate 1001 may connect again beside it, and with one
	// provider declared, when both would serve, the login that says whose it
	// is wins over the one that does not.
	fresh := r.connectMine(keys["carol"], map[string]any{"target": "notes"}, "corp-1001-again")
	if got := accountOf(corp1001); got != "corp-1001-again" {
		t.Fatalf("the corporate 1001's call, connected again, used %q", got)
	}
	current.Store(corpOnly)
	if got := accountOf(corp1001); got != "corp-1001-again" {
		t.Fatalf("with one provider declared, the call used %q, not the login that names it", got)
	}
	// Without it, the kept login is that one provider's.
	a.want(a.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(fresh["credential_id"].(float64))), adminKey, nil, nil), 204)
	if got := accountOf(corp1001); got != "corp-1001-upstream" {
		t.Fatalf("the kept login, with one provider declared, served %q", got)
	}
	if shown(corp1001) != 1 {
		t.Fatal("the kept login is not shown to its user")
	}
	if code, out := r.startMine(a, keys["carol"], map[string]any{"target": "notes"}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "already connected") {
		t.Fatalf("a start beside the kept login: %d %v", code, out)
	}
	r.recordIsClean()
}
