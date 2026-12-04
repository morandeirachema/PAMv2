package api_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// Phase 52 — a binding proven by signing in.

const (
	signinPublicURL = "https://pam.example.test"
	signinClient    = "pamvmcp-signin"
	signinSecret    = "the-sign-in-client-secret"
)

// signinRig is userRig's world with sign-in: the identity provider that mints
// people's tokens for copilot is also an OpenID provider PAMvMCP is a client
// of. olivia owns copilot; bob, dana, erin and olivia may approve.
type signinRig struct {
	*mcpHarness
	idp  *jwtidtest.Issuer
	ssh  *sshtest.Server
	rec  *alert.Recorder
	keys map[string]string
	jv   *jwtid.Verifier
}

func newSigninRig(t *testing.T, approvers string, tweak func(*api.Options)) *signinRig {
	t.Helper()
	return newSigninRigOf(t, userPolicy, &jwtid.SignIn{Approvers: approvers}, tweak)
}

// newSigninRigOf is newSigninRig under a policy and a sign-in declaration of
// the caller's (its client and secret are filled in).
func newSigninRigOf(t *testing.T, policyYAML string, si *jwtid.SignIn, tweak func(*api.Options)) *signinRig {
	t.Helper()
	idp := jwtidtest.New(t, "pamvmcp")
	idp.OpenID(signinClient, signinSecret, signinPublicURL+"/api/signin/callback")
	secretFile := t.TempDir() + "/signin-secret"
	if err := os.WriteFile(secretFile, []byte(signinSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	si.ClientID, si.ClientSecretFile = signinClient, secretFile
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: si}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	ssh := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, policyYAML, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts, o.ApprovalLinks, o.PublicURL, o.ApprovalLinkKey = rec, true, signinPublicURL, linkKey
		o.OAuthStateKey = loginStateKey
		if tweak != nil {
			tweak(o)
		}
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	r := &signinRig{mcpHarness: h, idp: idp, ssh: ssh, rec: rec, keys: map[string]string{}, jv: jv}
	for _, name := range []string{"bob", "dana", "erin", "olivia"} {
		var u struct {
			Token string `json:"token"`
		}
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "approver", "groups": []string{"sre-oncall"}}, &u), 201)
		r.keys[name] = u.Token
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "copilot", "owner": "olivia", "identity": map[string]any{"issuer": idp.URL, "client": copilotClient}}, nil), 201)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web", "host": ssh.Host, "port": ssh.Port}, &tgt), 201)
	web := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", web), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", web), adminKey, map[string]any{"agent": "copilot"}, nil), 201)
	return r
}

// session is copilot's token for the person whose subject at the provider
// is sub.
func (r *signinRig) session(sub string) string {
	return r.idp.Token(r.t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"client_id": copilotClient}})
}

// park has copilot ask, for sub, for a change that needs a second human.
func (r *signinRig) park(sub string) string {
	r.t.Helper()
	res := call(r.mcpHarness, r.session(sub), "ssh_exec", map[string]any{"target": "web", "command": "systemctl restart nginx"})
	if res["status"] != "pending_approval" {
		r.t.Fatalf("the call did not park: %v", res)
	}
	return res["call_id"].(string)
}

// card waits for the approval card of a parked call.
func (r *signinRig) card(callID string) *alert.Approval {
	r.t.Helper()
	for {
		select {
		case ev := <-r.rec.Events:
			if ev.Approval != nil && ev.Approval.CallID == callID {
				return ev.Approval
			}
		case <-time.After(3 * time.Second):
			r.t.Fatalf("no card for call %s", callID)
		}
	}
}

// start is a human pressing Prove sign-in: the answer, and the cookie their
// browser was given.
func (r *signinRig) start(key string, body any) (int, map[string]any, *http.Cookie) {
	r.t.Helper()
	var out map[string]any
	resp := r.do("POST", "/api/me/subjects/prove", key, body, &out)
	var c *http.Cookie
	for _, k := range resp.Cookies() {
		if strings.HasPrefix(k.Name, "pamvmcp_signin_") {
			c = k
		}
	}
	return resp.StatusCode, out, c
}

// back is the browser following the provider's redirect to the callback,
// carrying cookie (or none): the status, the page, and whether the browser
// was told to forget the cookie.
func (r *signinRig) back(redirect string, cookie *http.Cookie) (int, string, bool) {
	r.t.Helper()
	if !strings.HasPrefix(redirect, signinPublicURL+"/api/signin/callback?") {
		r.t.Fatalf("the provider sent the browser to %s", redirect)
	}
	req, _ := http.NewRequest("GET", r.srv.URL+strings.TrimPrefix(redirect, signinPublicURL), nil)
	if cookie != nil {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	cleared := false
	for _, k := range resp.Cookies() {
		if strings.HasPrefix(k.Name, "pamvmcp_signin_") && k.MaxAge < 0 {
			cleared = true
		}
	}
	return resp.StatusCode, string(page), cleared
}

// prove runs a whole sign-in for the human whose key it is, as sub, in their
// own browser.
func (r *signinRig) prove(key, sub string) string {
	r.t.Helper()
	code, out, cookie := r.start(key, nil)
	if code != 200 || cookie == nil {
		r.t.Fatalf("start: %d %v", code, out)
	}
	status, page, _ := r.back(r.idp.SignIn(r.t, out["authorization_url"].(string), sub), cookie)
	if status != 200 || !strings.Contains(page, "Proven: ") {
		r.t.Fatalf("callback: %d %s", status, page)
	}
	return page
}

// bindings is every binding as GET /api/users lists it: "user subject made".
func (r *signinRig) bindings() []string {
	r.t.Helper()
	var users []map[string]any
	r.want(r.do("GET", "/api/users", adminKey, nil, &users), 200)
	var out []string
	for _, u := range users {
		subs, _ := u["subjects"].([]any)
		for _, s := range subs {
			b := s.(map[string]any)
			if b["issuer"] != r.idp.URL {
				r.t.Fatalf("a binding under another issuer: %v", b)
			}
			if (b["made"] == "proven") != (b["proven_at"] != nil) {
				r.t.Fatalf("made and proven_at disagree: %v", b)
			}
			out = append(out, fmt.Sprintf("%s %s %s", u["username"], b["subject"], b["made"]))
		}
	}
	return out
}

func linkTo(card *alert.Approval, user string) string {
	for _, l := range card.Approvers {
		if l.User == user {
			u, _ := url.Parse(l.URL)
			return u.RequestURI()
		}
	}
	return ""
}

// TestAProofIsTheHumansOwn: dana, whom no administrator bound, proves who she
// is at the provider in her own browser, and four-eyes refuses her own call
// from then on. The link of a proof opened in someone else's browser proves
// nothing. A proof turns an administrator's wrong statement around, and the
// record says whose it was.
func TestAProofIsTheHumansOwn(t *testing.T) {
	r := newSigninRig(t, "", nil)
	const danaSub, erinSub = "00u7f3a9-dana", "00u-erin"

	// Unbound, dana is offered a link to the call she asked for.
	callID := r.park(danaSub)
	danaLink := linkTo(r.card(callID), "dana")
	if danaLink == "" {
		t.Fatal("unbound, dana got no link")
	}

	// The start answers the provider's URL and gives the browser its half.
	code, out, cookie := r.start(r.keys["dana"], nil)
	if code != 200 || cookie == nil || out["issuer"] != r.idp.URL || out["redirect_uri"] != signinPublicURL+"/api/signin/callback" {
		t.Fatalf("start: %d %v %v", code, out, cookie)
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/api/signin/callback" || cookie.MaxAge != 600 {
		t.Fatalf("the cookie: %+v", cookie)
	}
	authURL := out["authorization_url"].(string)

	// dana's link reaches erin, who signs in with her own account in her own
	// browser, which carries a sign-in of erin's own; or any browser without
	// one. Each spends a sign-in of dana's and binds nothing.
	_, _, erinCookie := r.start(r.keys["erin"], nil)
	for i, c := range []*http.Cookie{erinCookie, nil} {
		if i > 0 {
			_, out, _ = r.start(r.keys["dana"], nil)
			authURL = out["authorization_url"].(string)
		}
		redirect := r.idp.SignIn(t, authURL, erinSub)
		status, page, cleared := r.back(redirect, c)
		if status != 403 || !strings.Contains(page, "started in another browser") || !cleared {
			t.Fatalf("browser %d: %d %v %s", i, status, cleared, page)
		}
		// Spent: not even dana's own browser can complete it now.
		if status, _, _ := r.back(redirect, cookie); status != 404 {
			t.Fatalf("the spent sign-in in dana's browser: %d", status)
		}
	}
	if b := r.bindings(); len(b) != 0 {
		t.Fatalf("a sign-in in another browser bound %v", b)
	}
	if n := countTrail(t, r.st, "dana", store.ActionSignInRefused, `reason:"another-browser"`); n != 2 {
		t.Fatalf("%d refusals for another browser on record", n)
	}

	// In her own browser: proven.
	page := r.prove(r.keys["dana"], danaSub)
	if !strings.Contains(page, "Proven: dana is "+danaSub) || !strings.Contains(page, "The binding is new") {
		t.Fatalf("the page: %s", page)
	}
	if b := r.bindings(); strings.Join(b, ";") != "dana "+danaSub+" proven" {
		t.Fatalf("the bindings: %v", b)
	}
	if n := countTrail(t, r.st, "dana", store.ActionUserSubjectProven, `subject:"`+danaSub+`" outcome:created via:signin`); n != 1 {
		t.Fatalf("%d proofs on record", n)
	}
	var me map[string]any
	r.want(r.do("GET", "/api/me", r.keys["dana"], nil, &me), 200)
	if subs, _ := me["subjects"].([]any); len(subs) != 1 || subs[0].(map[string]any)["made"] != "proven" || fmt.Sprint(me["signin_issuers"]) != "["+r.idp.URL+"]" {
		t.Fatalf("/api/me: %v", me)
	}

	// Four-eyes now knows her, though no administrator said a word: neither
	// the queue nor the link she was given lets her decide her own call.
	var e map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["dana"], nil, &e), 403)
	if !strings.Contains(fmt.Sprint(e["error"]), "nor may the user it was made for") {
		t.Fatalf("dana was told: %v", e)
	}
	if code, body := hit(t, r.srv.URL, "POST", danaLink, url.Values{"decision": {"approve"}}, nil, ""); code != 403 {
		t.Fatalf("dana's link to her own call: %d %s", code, body)
	}
	if n := len(r.ssh.Commands()); n != 0 {
		t.Fatalf("the host ran %d commands", n)
	}
	// Her next call's card offers her no link; bob, who proved nothing,
	// decides, as without approvers: proven.
	next := r.park(danaSub)
	card := r.card(next)
	if card.ForUserAccount != "dana" || linkTo(card, "dana") != "" || linkTo(card, "bob") == "" {
		t.Fatalf("the card after the proof: %+v", card)
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["bob"], nil, &decided), 200)
	if decided["status"] != "executed" || len(r.ssh.Commands()) != 1 {
		t.Fatalf("bob: %v", decided)
	}

	// An administrator stated, wrongly, that erin is 00u-real-erin; erin
	// proves it is hers... and dana, who is 00u-real-erin's real owner in
	// this story, proves it: the statement gives way and the record says so.
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, r.mcpHarness, "erin")), adminKey, map[string]any{"issuer": r.idp.URL, "subject": "00u-second-dana"}, nil), 201)
	page = r.prove(r.keys["dana"], "00u-second-dana")
	if !strings.Contains(page, "the binding is now yours") {
		t.Fatalf("the page of a replacement: %s", page)
	}
	if n := countTrail(t, r.st, "dana", store.ActionUserSubjectProven, `subject:"00u-second-dana" outcome:replaced via:signin replaced_user:erin replaced_binding_by:"admin"`); n != 1 {
		t.Fatalf("%d replacements on record", n)
	}
	// A proven binding is not given away by a later proof: erin cannot take
	// dana's subject by signing in as it.
	code, out, cookie = r.start(r.keys["erin"], nil)
	status, page, _ := r.back(r.idp.SignIn(t, out["authorization_url"].(string), danaSub), cookie)
	if code != 200 || status != 409 || !strings.Contains(page, "already proven by user dana") {
		t.Fatalf("erin proving dana's subject: %d %d %s", code, status, page)
	}
	// dana proving again renews her proof.
	if page := r.prove(r.keys["dana"], danaSub); !strings.Contains(page, "the proof is renewed") {
		t.Fatalf("a second proof: %s", page)
	}
	if b := strings.Join(r.bindings(), ";"); b != "dana "+danaSub+" proven;dana 00u-second-dana proven" {
		t.Fatalf("the bindings: %s", b)
	}
}

func userIDOf(t *testing.T, h *mcpHarness, name string) int {
	t.Helper()
	var users []map[string]any
	h.want(h.do("GET", "/api/users", adminKey, nil, &users), 200)
	for _, u := range users {
		if u["username"] == name {
			return int(u["id"].(float64))
		}
	}
	t.Fatalf("no user %s", name)
	return 0
}

// TestWhatAProofIsNot: every sign-in that is not exactly this one, by this
// browser, for this client, answered by this provider, binds nothing.
func TestWhatAProofIsNot(t *testing.T) {
	r := newSigninRig(t, "", nil)
	stranger := jwtidtest.New(t, "pamvmcp")
	const sub = "00u7f3a9-dana"
	before := countTrail(t, r.st, "dana", store.ActionSignInRefused, "")

	// Refused before anything is spent.
	for name, q := range map[string]string{
		"a forged state":        "state=psi1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code=x",
		"a login's state":       "state=pol1.x.y&code=x",
		"no state":              "code=x",
		"a state never issued?": "state=" + url.QueryEscape("psi1..") + "&code=x",
	} {
		if status, page, _ := r.back(signinPublicURL+"/api/signin/callback?"+q, nil); status != 404 || !strings.Contains(page, "not valid") {
			t.Fatalf("%s: %d %s", name, status, page)
		}
	}
	// Each of these spends a real state of dana's, in her own browser, and
	// binds nothing.
	for name, c := range map[string]struct {
		setup    func()
		redirect func(authURL string) string
		status   int
		reason   string
	}{
		"the provider refused": {nil, func(a string) string { return r.idp.Refuse(t, a) }, 502, "consent: the provider answered access_denied"},
		"a code it never issued": {nil, func(a string) string {
			u, _ := url.Parse(r.idp.SignIn(t, a, sub))
			q := u.Query()
			q.Set("code", "a-code-nobody-issued")
			u.RawQuery = q.Encode()
			return u.String()
		}, 502, "exchange:"},
		"no code": {nil, func(a string) string {
			u, _ := url.Parse(r.idp.SignIn(t, a, sub))
			q := u.Query()
			q.Del("code")
			u.RawQuery = q.Encode()
			return u.String()
		}, 400, "consent: no usable code"},
		"an ID token for another client": {func() {
			r.idp.TamperIDToken(func(c map[string]any) { c["aud"] = "another-client"; c["azp"] = "another-client" })
		}, nil, 502, "id-token:"},
		"an ID token with another nonce": {func() { r.idp.TamperIDToken(func(c map[string]any) { c["nonce"] = "a-replayed-nonce" }) }, nil, 502, "id-token:"},
		"an ID token of another issuer":  {func() { r.idp.TamperIDToken(func(c map[string]any) { c["iss"] = stranger.URL }) }, nil, 502, "id-token:"},
		"an ID token signed by another":  {func() { r.idp.SignIDTokensWith(stranger) }, nil, 502, "id-token:"},
	} {
		t.Run(name, func(t *testing.T) {
			r.idp.TamperIDToken(nil)
			r.idp.SignIDTokensWith(nil)
			if c.setup != nil {
				c.setup()
			}
			code, out, cookie := r.start(r.keys["dana"], nil)
			if code != 200 {
				t.Fatalf("start: %d %v", code, out)
			}
			authURL := out["authorization_url"].(string)
			redirect := ""
			if c.redirect != nil {
				redirect = c.redirect(authURL)
			} else {
				redirect = r.idp.SignIn(t, authURL, sub)
			}
			status, page, cleared := r.back(redirect, cookie)
			if status != c.status || !strings.Contains(page, "Nothing was bound") || !cleared {
				t.Fatalf("%d (want %d) cleared:%v %s", status, c.status, cleared, page)
			}
			if n := countTrail(t, r.st, "dana", store.ActionSignInRefused, `reason:"`+c.reason); n < 1 {
				t.Fatalf("no refusal on record with reason %q", c.reason)
			}
			// Spent: the same answer again is no sign-in.
			if status, _, _ := r.back(redirect, cookie); status != 404 {
				t.Fatalf("the same callback again: %d", status)
			}
		})
	}
	r.idp.TamperIDToken(nil)
	r.idp.SignIDTokensWith(nil)
	if b := r.bindings(); len(b) != 0 {
		t.Fatalf("a refused sign-in bound %v", b)
	}
	if n := countTrail(t, r.st, "dana", store.ActionSignInRefused, "") - before; n != 7 {
		t.Fatalf("%d refusals on record under dana, want 7", n)
	}
	// No secret of the exchange is on record.
	evs, _ := r.st.ListAudit(context.Background(), 5000)
	for _, ev := range evs {
		if strings.Contains(ev.Detail, signinSecret) || strings.Contains(ev.Detail, "psi1.") {
			t.Fatalf("a secret on record: %+v", ev)
		}
	}

	// Who may start: a human with a row, never the bootstrap key; an issuer
	// that declares signin, named or the only one.
	if code, out, _ := r.start(adminKey, nil); code != 403 || !strings.Contains(fmt.Sprint(out["error"]), "nobody's") {
		t.Fatalf("the bootstrap key: %d %v", code, out)
	}
	if code, out, _ := r.start(r.keys["dana"], map[string]any{"issuer": stranger.URL}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "declares no signin") {
		t.Fatalf("an issuer that declares no signin: %d %v", code, out)
	}
	if code, _, _ := r.start(r.keys["dana"], map[string]any{"issuer": r.idp.URL}); code != 200 {
		t.Fatalf("the issuer named: %d", code)
	}
	r.idp.TamperDiscovery(func(d map[string]any) { d["issuer"] = stranger.URL })
	if code, out, c := r.start(r.keys["dana"], nil); code != 502 || c != nil {
		t.Fatalf("a provider whose document is another's: %d %v", code, out)
	}
	r.idp.TamperDiscovery(nil)
	// Without a public address there is nowhere to come back to.
	bare := newSigninRig(t, "", func(o *api.Options) { o.PublicURL, o.ApprovalLinks = "", false })
	if code, out, _ := bare.start(bare.keys["dana"], nil); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "PAM_PUBLIC_URL") {
		t.Fatalf("no public address: %d %v", code, out)
	}
}

// TestOnlyTheProvenDecide: with `approvers: proven` a call made for one of
// the issuer's users is decided only by a human who has proven a subject at
// it. Nobody unproven is sent a link or may decide, the bootstrap key
// included; the human who proves becomes one who may; the person the call is
// for, proven, is refused it by four-eyes.
func TestOnlyTheProvenDecide(t *testing.T) {
	r := newSigninRig(t, jwtid.ApproversProven, nil)
	const danaSub = "00u7f3a9-dana"
	callID := r.park(danaSub)
	if card := r.card(callID); len(card.Approvers) != 0 {
		t.Fatalf("links minted for unproven humans: %+v", card.Approvers)
	}
	for _, key := range []string{r.keys["bob"], r.keys["erin"], adminKey} {
		var e map[string]any
		r.want(r.do("POST", "/api/approvals/"+callID+"/approve", key, nil, &e), 403)
		if !strings.Contains(fmt.Sprint(e["error"]), "proven who they are") {
			t.Fatalf("an unproven approver was told: %v", e)
		}
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalRefused, "reason:approver-unproven"); n != 1 {
		t.Fatalf("%d refusals of bob on record", n)
	}
	// An administrator's statement is not a proof.
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, r.mcpHarness, "erin")), adminKey, map[string]any{"issuer": r.idp.URL, "subject": "00u-erin"}, nil), 201)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["erin"], nil, nil), 403)

	// bob proves who he is, and decides.
	r.prove(r.keys["bob"], "00u-bob")
	next := r.park(danaSub)
	if card := r.card(next); linkTo(card, "bob") == "" || linkTo(card, "erin") != "" || linkTo(card, "dana") != "" || linkTo(card, "olivia") != "" {
		t.Fatalf("the links after bob's proof: %+v", card.Approvers)
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["bob"], nil, &decided), 200)
	if decided["status"] != "executed" || len(r.ssh.Commands()) != 1 {
		t.Fatalf("bob, proven: %v", decided)
	}
	// dana proves she is the person behind the call: four-eyes refuses her
	// her own call, whatever her proof.
	r.prove(r.keys["dana"], danaSub)
	var e map[string]any
	r.want(r.do("POST", "/api/approvals/"+next+"/approve", r.keys["dana"], nil, &e), 403)
	if !strings.Contains(fmt.Sprint(e["error"]), "nor may the user it was made for") {
		t.Fatalf("dana on her own call: %v", e)
	}
	// A call made for nobody is not the issuer's: anyone may decide it as
	// before. (copilot's own token carries no user.)
	own := r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: copilotClient, Extra: map[string]any{"client_id": copilotClient}})
	if res := call(r.mcpHarness, own, "ssh_exec", map[string]any{"target": "web", "command": "uptime"}); res["status"] != "denied" {
		t.Fatalf("a call for nobody: %v", res)
	}
}

// subjectsDown is a store whose trail cannot record a proof.
type subjectsDown struct{ store.Store }

func (d subjectsDown) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionUserSubjectProven {
		return errors.New("trail down")
	}
	return d.Store.AppendAudit(ctx, e)
}

// TestAProofTheTrailCannotRecord: a proof whose row cannot be written does
// not stand, whichever kind it was, and what stood before is back as it was.
func TestAProofTheTrailCannotRecord(t *testing.T) {
	r := newSigninRig(t, "", nil)
	s, err := api.New(subjectsDown{r.st}, r.vault, r.resolver, api.Options{Version: "test", Agents: r.verifier, Broker: newBrokerOver(t, r.st, userPolicy),
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second},
		Issuers: func() *jwtid.Verifier { return r.jv }, PublicURL: signinPublicURL, OAuthStateKey: loginStateKey})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &signinRig{mcpHarness: &mcpHarness{harness: &harness{t: t, srv: hs, st: r.st}}, idp: r.idp, keys: r.keys}
	attempt := func() (int, string) {
		t.Helper()
		code, out, cookie := down.start(r.keys["dana"], nil)
		if code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		status, page, _ := down.back(r.idp.SignIn(t, out["authorization_url"].(string), "00u-dana"), cookie)
		return status, page
	}
	// Nothing bound: nothing stands.
	if status, page := attempt(); status != 503 || !strings.Contains(page, "the proof was not kept") {
		t.Fatalf("a new proof the trail cannot record: %d %s", status, page)
	}
	if b := r.bindings(); len(b) != 0 {
		t.Fatalf("it stands: %v", b)
	}
	// An administrator's statement of dana: still a statement.
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, r.mcpHarness, "dana")), adminKey, map[string]any{"issuer": r.idp.URL, "subject": "00u-dana"}, nil), 201)
	if status, _ := attempt(); status != 503 {
		t.Fatalf("an upgrade the trail cannot record: %d", status)
	}
	if b := strings.Join(r.bindings(), ";"); b != "dana 00u-dana stated" {
		t.Fatalf("after an unrecorded upgrade: %s", b)
	}
	// Another human's statement: still theirs, under its own id.
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", userIDOf(t, r.mcpHarness, "dana"), subjectID(t, r, "00u-dana")), adminKey, nil, nil), 200)
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, r.mcpHarness, "erin")), adminKey, map[string]any{"issuer": r.idp.URL, "subject": "00u-dana"}, nil), 201)
	id := subjectID(t, r, "00u-dana")
	if status, _ := attempt(); status != 503 {
		t.Fatalf("a replacement the trail cannot record: %d", status)
	}
	if b := strings.Join(r.bindings(), ";"); b != "erin 00u-dana stated" || subjectID(t, r, "00u-dana") != id {
		t.Fatalf("after an unrecorded replacement: %s (id %d, was %d)", b, subjectID(t, r, "00u-dana"), id)
	}
}

func subjectID(t *testing.T, r *signinRig, sub string) int {
	t.Helper()
	all, err := r.st.ListUserSubjects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range all {
		if b.Subject == sub {
			return int(b.ID)
		}
	}
	return 0
}

// provenDown is an approval store that, while down, cannot say who has proven
// what.
type provenDown struct {
	*memstore.Memstore
	down *atomic.Bool
}

func (p provenDown) ProvenAt(ctx context.Context, username, issuer string) (time.Time, error) {
	if p.down.Load() {
		return time.Time{}, errors.New("store unreachable")
	}
	return p.Memstore.ProvenAt(ctx, username, issuer)
}

// TestALinkOutlivesAnUnreadableProof (Phase 52, with gap G60): with
// approvers: proven, a decision link presented while PAMvMCP cannot say
// whether its human has proven a subject is refused without being spent, and
// decides once it can.
func TestALinkOutlivesAnUnreadableProof(t *testing.T) {
	r := newSigninRig(t, jwtid.ApproversProven, nil)
	down := &atomic.Bool{}
	r.broker.WithApproval(provenDown{r.st, down}, r.vault, time.Hour)
	r.prove(r.keys["bob"], "00u-bob")
	callID := r.park("00u7f3a9-dana")
	bobLink := linkTo(r.card(callID), "bob")
	if bobLink == "" {
		t.Fatal("bob, proven, got no link")
	}
	approve := url.Values{"decision": {"approve"}}
	down.Store(true)
	// The refusal names the lookup that failed (gap G67): the proof, not who
	// the call was made for.
	if code, page := hit(t, r.srv.URL, "POST", bobLink, approve, nil, ""); code != 503 || !strings.Contains(page, "This link still works") ||
		!strings.Contains(page, "whether you have proven an account") || strings.Contains(page, "could not be resolved") {
		t.Fatalf("while proofs cannot be read: %d %s", code, page)
	}
	var e map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["bob"], nil, &e), 503)
	if msg := fmt.Sprint(e["error"]); !strings.Contains(msg, "whether you have proven an account") || !strings.Contains(msg, "nothing was decided") {
		t.Fatalf("the REST answer while proofs cannot be read: %s", msg)
	}
	down.Store(false)
	if code, page := hit(t, r.srv.URL, "POST", bobLink, approve, nil, ""); code != 200 || !strings.Contains(page, "APPROVED by bob") {
		t.Fatalf("the same link once proofs can be read: %d %s", code, page)
	}
}

// signinProvider is an identity provider that is also an OpenID provider
// PAMvMCP is registered at, redirecting to the public address the login
// tests use (Phase 52).
func signinProvider(t *testing.T) *jwtidtest.Issuer {
	t.Helper()
	idp := jwtidtest.New(t, "pamvmcp")
	idp.OpenID(signinClient, signinSecret, signinPublicURL+"/api/signin/callback")
	return idp
}

// signinIssuer declares idp `delegation: user` with sign-in.
func signinIssuer(t *testing.T, idp *jwtidtest.Issuer, approvers string) jwtid.Issuer {
	t.Helper()
	f := t.TempDir() + "/signin-secret"
	if err := os.WriteFile(f, []byte(signinSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	return jwtid.Issuer{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser,
		SignIn: &jwtid.SignIn{ClientID: signinClient, ClientSecretFile: f, Approvers: approvers}}
}

// proveAt runs a whole sign-in at idp, on harness h, for the human whose key
// it is, as sub.
func proveAt(t *testing.T, h *mcpHarness, idp *jwtidtest.Issuer, key, sub string) {
	t.Helper()
	r := &signinRig{mcpHarness: h, idp: idp}
	code, out, cookie := r.start(key, map[string]any{"issuer": idp.URL})
	if code != 200 || cookie == nil {
		t.Fatalf("start: %d %v", code, out)
	}
	if status, page, _ := r.back(idp.SignIn(t, out["authorization_url"].(string), sub), cookie); status != 200 || !strings.Contains(page, "Proven: ") {
		t.Fatalf("callback: %d %s", status, page)
	}
}
