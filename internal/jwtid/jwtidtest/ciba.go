package jwtidtest

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The issuer as a provider of Client-Initiated Backchannel Authentication in
// poll mode (Phase 67): a backchannel authentication endpoint that takes a
// request only from its authenticated client, with the openid scope and
// exactly one hint, and a token endpoint that answers the CIBA grant as the
// specification has it. The human's device is the test: Answer, AnswerAs,
// Decline and Lapse are what they do on it.

const (
	cibaGrant    = "urn:openid:params:grant-type:ciba"
	authReqClaim = "urn:openid:params:jwt:claim:auth_req_id"
)

// Question is one backchannel request as the provider holds it.
type Question struct {
	ID string
	// Hint is the login_hint as sent; Subject whom the provider took it to
	// name.
	Hint            string
	Subject         string
	Binding         string
	RequestedExpiry int
	// State is "pending", "answered", "declined", "lapsed" or "redeemed".
	State string
	// Polls counts the token requests made for it.
	Polls int

	answeredAs string
}

type backchannel struct {
	on        bool
	interval  int // 0: the acknowledgement names none
	lifetime  int
	questions []*Question
	unknown   map[string]bool
	refuse    string // the next request is refused with this error
	slow      int    // this many of the next polls answer slow_down
	slowStep  int    // the interval a slow_down states (0: none)
	named     bool   // the ID token names the request it answers
	down      bool   // the token endpoint answers 503
}

// Backchannel turns backchannel authentication on for the client OpenID
// registered, which must be a confidential one.
func (is *Issuer) Backchannel() {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.bc.on, is.op.bc.lifetime, is.op.bc.named = true, 120, true
	is.op.bc.unknown = map[string]bool{}
}

func (is *Issuer) bc(f func(b *backchannel)) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	f(&is.op.bc)
}

// SetInterval makes acknowledgements name a polling interval (0: none).
func (is *Issuer) SetInterval(secs int) { is.bc(func(b *backchannel) { b.interval = secs }) }

// SetLifetime is the longest the provider keeps a question, whatever the
// client requests.
func (is *Issuer) SetLifetime(secs int) { is.bc(func(b *backchannel) { b.lifetime = secs }) }

// UnknownUser makes the provider not know the human a subject names.
func (is *Issuer) UnknownUser(sub string) { is.bc(func(b *backchannel) { b.unknown[sub] = true }) }

// RefuseNextQuestion makes the next request fail with the error code.
func (is *Issuer) RefuseNextQuestion(code string) { is.bc(func(b *backchannel) { b.refuse = code }) }

// SlowDown makes the next n polls answer slow_down, stating interval when it
// is not 0.
func (is *Issuer) SlowDown(n, interval int) {
	is.bc(func(b *backchannel) { b.slow, b.slowStep = n, interval })
}

// NameRequestInIDToken says whether ID tokens carry the auth_req_id claim
// (on by default; a provider need not in poll mode).
func (is *Issuer) NameRequestInIDToken(on bool) { is.bc(func(b *backchannel) { b.named = on }) }

// TokenEndpointDown makes the token endpoint answer 503 to the CIBA grant.
func (is *Issuer) TokenEndpointDown(down bool) { is.bc(func(b *backchannel) { b.down = down }) }

// Questions lists every request the provider acknowledged, in order.
func (is *Issuer) Questions() []Question {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	out := make([]Question, 0, len(is.op.bc.questions))
	for _, q := range is.op.bc.questions {
		out = append(out, *q)
	}
	return out
}

func (is *Issuer) question(t *testing.T, id string, f func(q *Question)) {
	t.Helper()
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	for _, q := range is.op.bc.questions {
		if q.ID == id {
			f(q)
			return
		}
	}
	t.Fatalf("jwtidtest: no backchannel request %q", id)
}

// Answer is the human the request named authenticating on their device.
func (is *Issuer) Answer(t *testing.T, id string) {
	t.Helper()
	is.question(t, id, func(q *Question) { q.State, q.answeredAs = "answered", q.Subject })
}

// AnswerAs is somebody else authenticating in answer to the request: a
// provider that resolved the hint to another account.
func (is *Issuer) AnswerAs(t *testing.T, id, sub string) {
	t.Helper()
	is.question(t, id, func(q *Question) { q.State, q.answeredAs = "answered", sub })
}

// Decline is the human refusing on their device.
func (is *Issuer) Decline(t *testing.T, id string) {
	t.Helper()
	is.question(t, id, func(q *Question) { q.State = "declined" })
}

// Lapse is the request running out at the provider.
func (is *Issuer) Lapse(t *testing.T, id string) {
	t.Helper()
	is.question(t, id, func(q *Question) { q.State = "lapsed" })
}

// authenticated reads the client of a request to either endpoint; the caller
// holds the lock.
func (is *Issuer) authenticated(r *http.Request, f url.Values) bool {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	return is.op.secret != "" && id == is.op.client && subtle.ConstantTimeCompare([]byte(secret), []byte(is.op.secret)) == 1
}

func jsonAnswer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// backchannelAuth is the backchannel authentication endpoint (§7).
func (is *Issuer) backchannelAuth(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) { jsonAnswer(w, status, map[string]string{"error": code}) }
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	f := r.PostForm
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	b := &is.op.bc
	if !is.op.on || !b.on {
		http.NotFound(w, r)
		return
	}
	if !is.authenticated(r, f) {
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	hints := 0
	for _, h := range []string{"login_hint", "login_hint_token", "id_token_hint"} {
		if f.Get(h) != "" {
			hints++
		}
	}
	hint := f.Get("login_hint")
	sub := hint
	var obj struct {
		Format, Iss, Sub string
	}
	if strings.HasPrefix(hint, "{") {
		if json.Unmarshal([]byte(hint), &obj) != nil || obj.Format != "iss_sub" || obj.Iss != is.URL {
			fail(http.StatusBadRequest, "unknown_user_id")
			return
		}
		sub = obj.Sub
	}
	expiry := b.lifetime
	if raw := f.Get("requested_expiry"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			fail(http.StatusBadRequest, "invalid_request")
			return
		}
		expiry = min(expiry, n)
	}
	switch {
	case !slices.Contains(strings.Fields(f.Get("scope")), "openid"):
		fail(http.StatusBadRequest, "invalid_scope")
		return
	case hints != 1 || hint == "":
		fail(http.StatusBadRequest, "invalid_request")
		return
	case b.refuse != "":
		code := b.refuse
		b.refuse = ""
		status := http.StatusBadRequest
		if code == "access_denied" {
			status = http.StatusForbidden
		}
		fail(status, code)
		return
	case b.unknown[sub]:
		fail(http.StatusBadRequest, "unknown_user_id")
		return
	}
	q := &Question{ID: b64rand(), Hint: hint, Subject: sub, Binding: f.Get("binding_message"), State: "pending"}
	q.RequestedExpiry, _ = strconv.Atoi(f.Get("requested_expiry"))
	b.questions = append(b.questions, q)
	ack := map[string]any{"auth_req_id": q.ID, "expires_in": expiry}
	if b.interval > 0 {
		ack["interval"] = b.interval
	}
	jsonAnswer(w, http.StatusOK, ack)
}

// backchannelToken answers the CIBA grant at the token endpoint (§10.1, §11);
// the caller holds the lock and has authenticated the client.
func (is *Issuer) backchannelToken(w http.ResponseWriter, f url.Values) {
	fail := func(code string, more map[string]any) {
		body := map[string]any{"error": code}
		for k, v := range more {
			body[k] = v
		}
		jsonAnswer(w, http.StatusBadRequest, body)
	}
	b := &is.op.bc
	var q *Question
	for _, e := range b.questions {
		if e.ID == f.Get("auth_req_id") {
			q = e
		}
	}
	switch {
	case !b.on:
		fail("unauthorized_client", nil)
		return
	case q == nil:
		fail("invalid_grant", nil)
		return
	}
	q.Polls++
	if b.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if b.slow > 0 {
		b.slow--
		var more map[string]any
		if b.slowStep > 0 {
			more = map[string]any{"interval": b.slowStep}
		}
		fail("slow_down", more)
		return
	}
	switch q.State {
	case "pending":
		fail("authorization_pending", nil)
		return
	case "declined":
		fail("access_denied", nil)
		return
	case "lapsed":
		fail("expired_token", nil)
		return
	case "redeemed":
		fail("invalid_grant", nil)
		return
	}
	q.State = "redeemed"
	now := time.Now()
	claims := map[string]any{"iss": is.URL, "sub": q.answeredAs, "aud": is.op.client, "azp": is.op.client, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix()}
	if b.named {
		claims[authReqClaim] = q.ID
	}
	if is.op.idTweak != nil {
		is.op.idTweak(claims)
	}
	signer := is
	if is.op.signer != nil {
		signer = is.op.signer
	}
	jsonAnswer(w, http.StatusOK, map[string]any{"access_token": b64rand(), "token_type": "Bearer", "expires_in": 300, "id_token": signer.signNow("ES256", claims)})
}
