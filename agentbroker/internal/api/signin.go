package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin"
	"github.com/morandeirachema/pamv2/agentbroker/internal/signin"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 52 — a binding proven by signing in. Phase 50 binds a human to the
// subjects they sign in with on an administrator's word. Here the human proves
// it: signed on to the console with their own key, they start a sign-in
// (POST /api/me/subjects/prove), which answers the identity provider's
// authorization URL and sets a cookie on the browser that asked. They sign in
// at the provider in that browser, and the provider sends it back to
// <PAM_PUBLIC_URL>/api/signin/callback with a code and the state. The
// callback needs the state and the cookie both: a link carried to another
// browser proves nothing. It exchanges the code (PKCE S256, the verifier and
// the nonce derived from the state under a key only the servers hold),
// verifies the ID token with the keys the front door holds for the issuer,
// and binds its subject to the human who started, as proven.
//
// The sign-in proves who the human is at the provider; it does not sign them
// on to PAMvMCP, which they already are, with their own key. An issuer that
// declares `signin: {approvers: proven}` then has its users' calls decided
// only by a human who has proven a subject at it (broker.Unproven).

const (
	signinStatePrefix = "psi1"
	// The labels separate what is derived from a state's nonce under
	// Options.OAuthStateKey: the MAC that proves PAMvMCP minted it, the PKCE
	// verifier, and the OpenID Connect nonce the ID token must carry. A
	// login's state (Phase 48) is under other labels and another prefix, so
	// one is never the other.
	signinStateLabel   = "pamvmcp-signin-state"
	signinPKCELabel    = "pamvmcp-signin-pkce"
	signinNonceLabel   = "pamvmcp-signin-nonce"
	signinCallbackPath = "/api/signin/callback"
	// signinCookie holds the browser's half of a pending sign-in: 32 random
	// bytes whose hash rests beside the state's.
	signinCookie = "pamvmcp_signin"
	// signinTTL is how long a human has to sign in after a start;
	// signinCompletionBudget bounds what the callback does after the spend.
	signinTTL              = 10 * time.Minute
	signinCompletionBudget = time.Minute
	signinInvalidMsg       = "This sign-in link is not valid: it was used, it expired, or it was never issued. Start again from the console."
)

func (s *Server) signinRoutes() {
	s.mux.Handle("POST /api/me/subjects/prove", s.authz(auth.CapReadInventory, s.startProof))
	// No authz: the state in the query and the cookie are the credential.
	// The human's browser holds no PAMvMCP key the provider could carry.
	s.mux.HandleFunc("GET "+signinCallbackPath, s.signinCallback)
}

// approversMustBeProven is the broker's question (Phase 52): does this
// issuer have its users' calls decided only by proven humans? Read from the
// issuers in force, so a reload applies to the next decision.
func (s *Server) approversMustBeProven(issuer string) bool {
	return s.opts.Issuers != nil && s.opts.Issuers().ApproversProven(issuer)
}

// newSigninState mints a state: 32 random bytes and their MAC.
func (s *Server) newSigninState() (state, nonce string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	nonce = base64.RawURLEncoding.EncodeToString(b)
	return signinStatePrefix + "." + nonce + "." + base64.RawURLEncoding.EncodeToString(s.stateMAC(signinStateLabel, nonce)), nonce
}

// signinNonce checks a presented state's MAC in constant time and returns its
// nonce: a state PAMvMCP never minted fails here, before the store is asked.
func (s *Server) signinNonce(state string) (string, bool) {
	parts := strings.Split(state, ".")
	if len(parts) != 3 || parts[0] != signinStatePrefix || len(parts[1]) != 43 || len(parts[2]) != 43 || len(s.opts.OAuthStateKey) < 16 {
		return "", false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(mac, s.stateMAC(signinStateLabel, parts[1])) != 1 {
		return "", false
	}
	return parts[1], true
}

func (s *Server) signinVerifier(nonce string) string {
	return base64.RawURLEncoding.EncodeToString(s.stateMAC(signinPKCELabel, nonce))
}

func (s *Server) signinOIDCNonce(nonce string) string {
	return base64.RawURLEncoding.EncodeToString(s.stateMAC(signinNonceLabel, nonce))
}

func (s *Server) signinRedirectURI() string {
	return strings.TrimRight(s.opts.PublicURL, "/") + signinCallbackPath
}

// browserCookie is the browser's half of a sign-in (Phase 52) or a login
// (Phase 53), scoped to the callback that needs it: HttpOnly, so no script
// reads it; SameSite=Lax, so it rides the provider's top-level redirect back
// and no cross-site request; Secure whenever the public address is https.
//
// Each start has a cookie of its own, named after its state (cookieFor), so a
// second start in the same browser does not replace the first's and fail it
// as another browser's (gap G64).
func (s *Server) browserCookie(name, path, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: s.publicPath(path), MaxAge: maxAge, HttpOnly: true,
		Secure: strings.HasPrefix(s.opts.PublicURL, "https://"), SameSite: http.SameSiteLaxMode} // #nosec G124 -- Secure whenever the public address is https; plain http is a loopback development address
}

// publicPath is p as a browser reaches it: under the path of PAM_PUBLIC_URL
// when a proxy serves PAMvMCP below one (gap G65), so the cookie is sent to
// the callback the provider redirects to.
func (s *Server) publicPath(p string) string {
	u, err := url.Parse(s.opts.PublicURL)
	if err != nil {
		return p
	}
	return strings.TrimRight(u.Path, "/") + p
}

// cookieFor is the name of the cookie of the start whose state this is: the
// base and 16 hex digits of the state's hash, which the callback computes
// from the state it is presented (gap G64).
func cookieFor(base, state string) string { return base + "_" + auth.TokenHash(state)[:16] }

func (s *Server) signinCookieFor(state, value string, maxAge int) *http.Cookie {
	return s.browserCookie(cookieFor(signinCookie, state), signinCallbackPath, value, maxAge)
}

// startProof begins a sign-in for the human who asks: any human with a user
// row, never the bootstrap key, which is nobody's.
func (s *Server) startProof(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if p.Bootstrap {
		writeError(w, http.StatusForbidden, "the bootstrap key is nobody's: sign on with your own token to prove who you are")
		return
	}
	u, err := s.store.GetUserByName(ctx, p.Name)
	if err != nil {
		writeError(w, http.StatusForbidden, "only a human with a user row can prove a subject")
		return
	}
	var in struct {
		Issuer string `json:"issuer"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	in.Issuer = strings.TrimSpace(in.Issuer)
	switch {
	case s.opts.Issuers == nil:
		writeError(w, http.StatusConflict, "no issuers are declared (PAM_AGENT_ISSUERS_FILE): there is nothing to sign in at")
		return
	case s.opts.PublicURL == "" || len(s.opts.OAuthStateKey) < 16:
		writeError(w, http.StatusConflict, "PAM_PUBLIC_URL is not set: the identity provider needs the administration listener's address to send the browser back to")
		return
	case len(in.Issuer) > maxIssuerLen:
		writeError(w, http.StatusBadRequest, "issuer is too long")
		return
	}
	v := s.opts.Issuers()
	if in.Issuer == "" {
		switch all := v.SignInIssuers(); len(all) {
		case 0:
			writeError(w, http.StatusConflict, "no issuer declares signin: there is nothing to sign in at")
			return
		case 1:
			in.Issuer = all[0]
		default:
			writeError(w, http.StatusBadRequest, "several issuers declare signin: name the one to sign in at ("+strings.Join(all, ", ")+")")
			return
		}
	}
	c, ok := v.SignIn(in.Issuer)
	if !ok {
		writeError(w, http.StatusConflict, "issuer declares no signin: the agent broker is not a client there")
		return
	}
	prov, err := signin.Discover(ctx, c)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the identity provider could not be used: "+err.Error())
		return
	}
	state, nonce := s.newSigninState()
	authURL, err := signin.AuthorizationURL(prov, c.ClientID, s.signinRedirectURI(), state, oauthlogin.Challenge(s.signinVerifier(nonce)), s.signinOIDCNonce(nonce))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	browser := base64.RawURLEncoding.EncodeToString(b)
	expires := time.Now().UTC().Add(signinTTL)
	if err := s.store.CreateSignInState(ctx, &store.SignInState{StateHash: auth.TokenHash(state), BrowserHash: auth.TokenHash(browser), UserID: u.ID, Issuer: c.Issuer,
		IssRequired: prov.IssParameter, ExpiresAt: expires}); err != nil {
		writeError(w, http.StatusInternalServerError, "store error; nothing was started")
		return
	}
	http.SetCookie(w, s.signinCookieFor(state, browser, int(signinTTL/time.Second)))
	noStore(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"authorization_url": authURL, "issuer": c.Issuer, "expires_at": expires, "redirect_uri": s.signinRedirectURI(),
		"note": "open the authorization URL in this same browser: the sign-in completes only where it was started",
	})
}

// signinCallback completes a sign-in: the provider sent the human's browser
// here with a code and the state.
func (s *Server) signinCallback(w http.ResponseWriter, r *http.Request) {
	ip, now := s.clientIP(r), time.Now().UTC()
	if s.opts.AuthFailures.Exceeded(ip) {
		s.signinPage(w, http.StatusTooManyRequests, signinPageData{Error: "Too many failed attempts; slow down."})
		return
	}
	q := r.URL.Query()
	refuse := func(reason string) {
		s.opts.AuthFailures.Allow(ip) // counts the failure, as authz does
		if s.signinMemo.due(ip, time.Now()) {
			s.audit(r.Context(), "anonymous", store.ActionSignInRefused, fmt.Sprintf("ip:%s reason:%s", broker.Field(ip, 64), reason))
		}
		s.signinPage(w, http.StatusNotFound, signinPageData{Error: signinInvalidMsg})
	}
	nonce, ok := s.signinNonce(q.Get("state"))
	if !ok {
		refuse("bad-signature")
		return
	}
	st, err := s.store.ConsumeSignInState(r.Context(), auth.TokenHash(q.Get("state")), now)
	if err != nil {
		refuse("unknown-expired-or-spent")
		return
	}
	// The state is spent: what follows is settled whatever the browser does,
	// and the browser's half of it is no longer needed.
	http.SetCookie(w, s.signinCookieFor(q.Get("state"), "", -1))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signinCompletionBudget)
	defer cancel()
	u, err := s.userByID(ctx, st.UserID)
	if err != nil {
		refuse("user-gone")
		return
	}
	fail := func(status int, reason, shown string) {
		s.audit(ctx, u.Username, store.ActionSignInRefused, fmt.Sprintf("user:%s issuer:%s ip:%s reason:%s", u.Username, broker.Field(st.Issuer, 256), broker.Field(ip, 64), broker.Field(reason, 200)))
		s.signinPage(w, status, signinPageData{Error: shown})
	}
	// The provider that answered must be the one the sign-in was started at
	// (RFC 9207, Phase 56), checked before the response's `error` or code is
	// read: a code from another provider reaches no token endpoint.
	if ok, why := issAccepted(q, st.Issuer, st.IssRequired); !ok {
		s.opts.AuthFailures.Allow(ip)
		fail(http.StatusForbidden, "issuer: "+why, "This answer did not come from the identity provider the sign-in was started at. Nothing was bound; start again from the console.")
		return
	}
	// The browser that started the sign-in, and no other: a link carried to
	// another browser, or a callback forged into this one, proves nothing.
	cookie, err := r.Cookie(cookieFor(signinCookie, q.Get("state")))
	if err != nil || subtle.ConstantTimeCompare([]byte(auth.TokenHash(cookie.Value)), []byte(st.BrowserHash)) != 1 {
		s.opts.AuthFailures.Allow(ip)
		fail(http.StatusForbidden, "another-browser", "This sign-in was started in another browser, so it proves nothing here. Nothing was bound. Start it from the console in the browser you sign in with, at "+s.opts.PublicURL+".")
		return
	}
	if e := q.Get("error"); e != "" {
		fail(http.StatusBadGateway, "consent: the provider answered "+e, "The identity provider did not sign you in ("+clipText(e, 64)+"). Nothing was bound.")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		fail(http.StatusBadRequest, "consent: no usable code", "The provider's answer carried no code. Nothing was bound; start again from the console.")
		return
	}
	v := s.opts.Issuers
	if v == nil {
		fail(http.StatusConflict, "issuer-gone", "The issuer is no longer declared. Nothing was bound.")
		return
	}
	c, ok := v().SignIn(st.Issuer)
	if !ok {
		fail(http.StatusConflict, "issuer-gone", "The issuer no longer declares signin. Nothing was bound.")
		return
	}
	prov, err := signin.Discover(ctx, c)
	if err != nil {
		fail(http.StatusBadGateway, "discovery: "+err.Error(), "The identity provider could not be reached to complete the sign-in. Nothing was bound; start again.")
		return
	}
	idToken, err := signin.Exchange(ctx, c, prov, code, s.signinVerifier(nonce), s.signinRedirectURI())
	if err != nil {
		fail(http.StatusBadGateway, "exchange: "+err.Error(), "The identity provider refused the code. Nothing was bound; start again from the console.")
		return
	}
	sub, err := v().VerifyIDToken(ctx, idToken, st.Issuer, c.ClientID, s.signinOIDCNonce(nonce))
	if err != nil {
		fail(http.StatusBadGateway, "id-token: "+err.Error(), "The identity provider's answer is not a valid sign-in for this request. Nothing was bound.")
		return
	}
	proof, err := s.store.ProveUserSubject(ctx, u.ID, st.Issuer, sub, u.Username, now)
	switch {
	case errors.Is(err, store.ErrConflict):
		holder := "another human"
		if h, herr := s.store.UserBySubject(ctx, st.Issuer, sub); herr == nil {
			holder = "user " + h.Username
		}
		fail(http.StatusConflict, "proven-by-another: "+holder, "That account at the identity provider is already proven by "+holder+" of PAMv2. Nothing was bound. An administrator can remove that binding if it is wrong.")
		return
	case err != nil:
		fail(http.StatusServiceUnavailable, "store: "+err.Error(), "The proof could not be stored. Nothing was bound.")
		return
	}
	detail := subjectDetail(u, &proof.Binding) + " outcome:" + proof.Outcome + " via:signin"
	if proof.Outcome == store.ProofReplaced && proof.Prev != nil {
		if prev, err := s.userByID(ctx, proof.Prev.UserID); err == nil {
			detail += " replaced_user:" + prev.Username
		}
		detail += " replaced_binding_by:" + broker.Field(proof.Prev.CreatedBy, 64)
	}
	// A proof nobody can account for must not stand: audit, or undo it.
	if err := s.mustAudit(ctx, u.Username, store.ActionUserSubjectProven, detail); err != nil {
		if rerr := s.store.RestoreUserSubject(ctx, proof); rerr != nil {
			s.log.Error("signin: trail down and the proof could not be undone", "user", u.Username, "binding", proof.Binding.ID, "err", rerr)
			s.signinPage(w, http.StatusServiceUnavailable, signinPageData{Error: "The audit trail is unavailable, and the proof could not be undone: it may stand with no record of it. Tell an administrator to check GET /api/users."})
			return
		}
		s.signinPage(w, http.StatusServiceUnavailable, signinPageData{Error: "The audit trail is unavailable, so the proof was not kept. Nothing changed; sign in again later."})
		return
	}
	s.signinPage(w, http.StatusOK, signinPageData{Done: true, User: u.Username, Subject: sub, Issuer: st.Issuer, Outcome: proof.Outcome})
}

// SweepSignIns deletes sign-ins nobody completed in time; main's minute
// ticker calls it beside the other sweeps. Nothing is audited: an expired
// state was refused before any sweep.
func SweepSignIns(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepSignInStates(ctx, now)
}

type signinPageData struct {
	Nonce   string
	Error   string
	Done    bool
	User    string
	Subject string
	Issuer  string
	Outcome string
}

// signinPage writes one standalone page: no script, no external resource, a
// style allowed by nonce, nothing a provider said except through the
// template's escaping.
func (s *Server) signinPage(w http.ResponseWriter, status int, d signinPageData) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	d.Nonce = base64.RawStdEncoding.EncodeToString(b)
	noStore(w)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+d.Nonce+"'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	if err := signinPageTmpl.Execute(w, d); err != nil {
		s.log.Error("signin page", "err", err)
	}
}

var signinPageTmpl = template.Must(template.New("signin").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>PAMv2 agent broker - Prove sign-in</title>
<style nonce="{{.Nonce}}">
body{background:#000;color:#3f3;font:15px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:16px}
main{max-width:780px}h1{font-size:15px;color:#fff;margin:0 0 4px}.sub{color:#7fdbff;margin:0 0 14px}
.err{color:#f55}.done{color:#fff}a{color:#7fdbff}
</style></head><body><main>
<h1>PAMV2 BROKER  PROVE SIGN-IN</h1>
{{if .Error}}<p class="err">{{.Error}}</p>
{{else if .Done}}<p class="done">Proven: {{.User}} is {{.Subject}} at {{.Issuer}}.</p>
<p class="sub">{{if eq .Outcome "upgraded"}}An administrator had stated this binding; it is now proven.{{else if eq .Outcome "again"}}You had proven it before; the proof is renewed.{{else if eq .Outcome "replaced"}}Another PAMv2 user had been stated as this account; the binding is now yours, and that is on record.{{else}}The binding is new.{{end}} You may not approve the calls made for this account.</p>{{end}}
<p><a href="../../">Return to the console</a></p>
</main></body></html>
`))
