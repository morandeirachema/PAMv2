package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/netguard"
	"github.com/morandeirachema/pamv2/internal/agents/oauthcc"
	"github.com/morandeirachema/pamv2/internal/agents/oauthlogin"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// Phase 48 — upstreams that need a login. The gateway could inject a bearer,
// a header, or a token minted from client credentials (Phase 27). An MCP
// server or an API that accepts only a user's OAuth login, as most hosted
// ones do, could not be fronted. A credential of kind oauth_login makes
// PAMvMCP that server's OAuth client.
//
// An administrator starts a login (POST /api/targets/{id}/oauth/start):
// PAMvMCP finds the target's authorization server from its 401, registers
// itself there unless given a client id, and answers the URL a human consents
// at. The authorization server sends that human's browser back to
// <PAM_PUBLIC_URL>/api/oauth/callback, on the administration listener, with a
// code and the state: a signed, single-use bearer for that one completion,
// kept only as a hash. The callback exchanges the code (PKCE S256, the
// verifier derived from the state under a key only the servers hold) and the
// refresh token rests in the vault under the credential's AAD.
//
// From then on a call gets an access token minted from the refresh token by
// the minter of Phase 27, naming the target as its RFC 8707 resource. A
// server that rotates refresh tokens has the next one swapped into the vault
// on the envelope that was read, one refresh at a time on every replica. The
// agent sees neither token: both are marked opened and scrubbed from what
// comes back. Deleting the credential revokes it at the server too.
//
// A pending login is a credential row that is not yet connected. It holds the
// client secret (when there is one) sealed like any other, so nothing about a
// login rests outside the vault, the re-wrap and the start-up check; and it
// can open nothing until the consent that connects it.
//
// A target created with user_login takes each session user's own consent
// (Phase 47 names the user): its logins are per user, a call is served with
// the connection of the human it is made for, and a call made for nobody, or
// for someone who has not consented, is refused and told where one is made.

const (
	oauthStatePrefix = "pol1"
	// oauthStateLabel and oauthPKCELabel separate the two things derived from
	// a state's nonce under Options.OAuthStateKey: the MAC that proves PAMvMCP
	// minted it, and the PKCE verifier of the request it belongs to.
	oauthStateLabel   = "pamvmcp-oauth-state"
	oauthPKCELabel    = "pamvmcp-oauth-pkce"
	oauthCallbackPath = "/api/oauth/callback"
	// loginCookie holds the browser's half of a pending login (Phase 53), as
	// signinCookie does for a sign-in.
	loginCookie = "pamvmcp_login"
	// oauthLoginTTL is how long a human has to consent after a start.
	oauthLoginTTL = 10 * time.Minute
	// loginCompletionBudget bounds what a callback does after it spent the
	// state: the exchange, the seal, the row, the record. loginSweepGrace is
	// how long past a login's expiry the sweep leaves it and its pending
	// credential alone, so a consent given in the window's last moment is
	// not deleted from under the callback that is completing it (gap G57).
	loginCompletionBudget = time.Minute
	loginSweepGrace       = 2 * loginCompletionBudget
	// refreshLeasePrefix names the setting that serialises refreshes of one
	// credential across replicas (how long it lasts: refreshLeaseFor).
	refreshLeasePrefix = "oauth_refresh."
	oauthInvalidMsg    = "this login link is not valid: it was used, it expired, or it was never issued; start the login again"
)

// loginSecret is what an oauth_login credential keeps sealed: the refresh
// token once connected, and the client's secret and how it is presented.
type loginSecret struct {
	Refresh      string `json:"refresh_token"`
	ClientSecret string `json:"client_secret,omitempty"`
	Auth         string `json:"auth"`
	// StepUpOf and Had are kept only while a step-up is pending (Phase 63):
	// the login it replaces and the scopes that one had been granted, so the
	// completion can say what the new consent added. Neither is a secret;
	// they ride here because the pending row has nowhere else to keep them.
	StepUpOf int64  `json:"step_up_of,omitempty"`
	Had      string `json:"had,omitempty"`
}

// scopesBeyond is the scopes of now that before does not hold, in order: what
// a step-up adds to a login.
func scopesBeyond(now, before string) string {
	had := strings.Fields(before)
	var out []string
	for _, sc := range strings.Fields(now) {
		if !slices.Contains(had, sc) && !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " ")
}

func (s *Server) oauthLoginRoutes() {
	s.mux.Handle("POST /api/targets/{id}/oauth/start", s.authz(auth.CapManageTargets, s.startLogin))
	// A human's own login on a target that takes each user's own (Phase 53):
	// every human may hold one, never an agent and never the bootstrap key.
	s.mux.Handle("POST /api/me/logins", s.authz(auth.CapReadInventory, s.startMyLogin))
	s.mux.Handle("DELETE /api/me/logins/{id}", s.authz(auth.CapReadInventory, s.deleteMyLogin))
	// No authz: the state in the query is the credential, as a decision link's
	// token is. The human in the browser holds no PAMvMCP key.
	s.mux.HandleFunc("GET "+oauthCallbackPath, s.loginCallback)
}

func (s *Server) stateMAC(label, nonce string) []byte {
	m := hmac.New(sha256.New, s.opts.OAuthStateKey)
	m.Write([]byte(label + "\x00" + nonce))
	return m.Sum(nil)
}

// newLoginState mints a state: 32 random bytes and their MAC.
func (s *Server) newLoginState() (state, nonce string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	nonce = base64.RawURLEncoding.EncodeToString(b)
	return oauthStatePrefix + "." + nonce + "." + base64.RawURLEncoding.EncodeToString(s.stateMAC(oauthStateLabel, nonce)), nonce
}

// loginNonce checks a presented state's MAC in constant time and returns its
// nonce: a state PAMvMCP never minted fails here, before the store is asked.
func (s *Server) loginNonce(state string) (string, bool) {
	parts := strings.Split(state, ".")
	if len(parts) != 3 || parts[0] != oauthStatePrefix || len(parts[1]) != 43 || len(parts[2]) != 43 {
		return "", false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(mac, s.stateMAC(oauthStateLabel, parts[1])) {
		return "", false
	}
	return parts[1], true
}

// loginVerifier is the PKCE code verifier of the request a state belongs to:
// derived, so it is stored nowhere, and only a holder of the key can compute
// it from a state that travelled through a browser.
func (s *Server) loginVerifier(nonce string) string {
	return base64.RawURLEncoding.EncodeToString(s.stateMAC(oauthPKCELabel, nonce))
}

func (s *Server) loginRedirectURI() string {
	return strings.TrimRight(s.opts.PublicURL, "/") + oauthCallbackPath
}

func (s *Server) sealLogin(ctx context.Context, targetID, credID int64, sec loginSecret) (string, error) {
	raw, _ := json.Marshal(sec) // #nosec G117 -- the one place a loginSecret is marshalled, and only to be sealed by the vault on the next line
	return s.vault.Encrypt(ctx, string(raw), store.CredentialAAD(targetID, credID))
}

func (s *Server) openLogin(ctx context.Context, c *store.Credential) (loginSecret, error) {
	var sec loginSecret
	raw, err := s.vault.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c))
	if err != nil {
		return sec, errors.New("credential cannot be opened")
	}
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return sec, errors.New("credential cannot be read")
	}
	return sec, nil
}

// loginFor renders whom a login is for in a trail row: the user and, since
// gap G61, the issuer that vouches for them, which a login connected before
// it was kept does not name.
func loginFor(issuer, user string) string {
	if user == "" {
		return " for:shared"
	}
	out := " for_user:" + broker.Field(user, broker.MaxUserRunes)
	if issuer != "" {
		out += " for_user_issuer:" + broker.Field(issuer, 256)
	}
	return out
}

// loginIssuer is the issuer a per-user login (or a pin through one) is for
// (gap G61): the one named, which must be declared `delegation: user`, or
// the only such issuer when none is named. With several, a login that did not
// say whose it is could serve the same `sub` from the wrong one, so it must
// be named; with none, no session carries a user a login could serve.
func (s *Server) loginIssuer(named string) (string, int, error) {
	var all []string
	if s.opts.Issuers != nil {
		all = s.opts.Issuers().UserIssuers()
	}
	switch {
	case named != "":
		if !slices.Contains(all, named) {
			return "", http.StatusConflict, errors.New("issuer is not one declared `delegation: user`: no session carries a user from it")
		}
		return named, 0, nil
	case len(all) == 1:
		return all[0], 0, nil
	case len(all) == 0:
		return "", http.StatusConflict, errors.New("no issuer is declared `delegation: user`: no session carries a user, so no per-user login could serve one")
	}
	return "", http.StatusBadRequest, errors.New("several issuers are declared `delegation: user`: name the issuer the user signs in at")
}

// startLogin begins a login on an mcp or http target.
// loginInput is what a start may say about the OAuth client: ClientID and
// ClientSecret are a client registered at the authorization server by hand
// (left out, PAMvMCP registers itself, RFC 7591); Scope; AuthorizationServer
// chooses among several the resource lists.
type loginInput struct {
	ClientID            string `json:"client_id"`
	ClientSecret        string `json:"client_secret"`
	Scope               string `json:"scope"`
	AuthorizationServer string `json:"authorization_server"`
	// Registration chooses how PAMvMCP becomes the server's client when no
	// client is named (Phase 56): "" takes the revision's order (its metadata
	// document where the server supports one, else dynamic registration),
	// "metadata" requires the document, "dcr" requires registration (for a
	// server that cannot reach PAM_PUBLIC_URL to fetch the document).
	Registration string `json:"registration"`
}

func (in *loginInput) clean() error {
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.Scope = strings.Join(strings.Fields(in.Scope), " ")
	switch {
	case len(in.ClientID) > 256 || len(in.ClientSecret) > 4096 || len(in.Scope) > 512 || len(in.AuthorizationServer) > 2048:
		return errors.New("client_id (256), client_secret (4096), scope (512) or authorization_server (2048) is too long")
	case in.ClientSecret != "" && in.ClientID == "":
		return errors.New("a client_secret needs its client_id")
	case in.Registration != "" && in.Registration != regMetadata && in.Registration != regDCR:
		return errors.New("registration is metadata or dcr, or left out")
	case in.Registration != "" && in.ClientID != "":
		return errors.New("a client named by hand is not registered: leave registration out")
	}
	return nil
}

// How a login's client was obtained (Phase 56), in the order MCP 2026-07-28
// has a client try them: one named by hand, PAMvMCP's Client ID Metadata
// Document, dynamic registration. A start made again keeps the client of the
// login it replaces when it is the same server's (gap G68), recorded as kept.
const (
	regManual   = "manual"
	regMetadata = "metadata"
	regDCR      = "dcr"
	regKept     = "kept"
)

// keptClient is the client of a login a start replaces, with the server it
// belongs to: it is presented to that server alone.
type keptClient struct {
	client       oauthcc.Client
	issuer       string
	tokenURL     string
	registration string
}

// unionScopes is every scope of the lists, each once, in the order first
// seen: what a step-up asks for is what the login had and what the upstream
// said it lacks (MCP 2026-07-28, step-up authorization).
func unionScopes(lists ...string) string {
	var out []string
	for _, l := range lists {
		for _, sc := range strings.Fields(l) {
			if !slices.Contains(out, sc) {
				out = append(out, sc)
			}
		}
	}
	return strings.Join(out, " ")
}

// startLogin begins the shared login of an mcp or http target: an
// administrator's, who consents in their own browser (Phase 53). A target
// that takes each user's own login takes it from that user (startMyLogin):
// an administrator's start for someone else is retired.
func (s *Server) startLogin(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		loginInput
		// User and Issuer named whom a per-user login was for (Phases 48,
		// 51): retired by Phase 53, refused rather than ignored.
		User   string `json:"user"`
		Issuer string `json:"issuer"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	t, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	switch {
	case t.UserLogin:
		writeError(w, http.StatusConflict, "this target takes each user's own login, which is that user's act: they connect it from their console (Prove Sign-in, then Connect Login), POST /api/me/logins")
		return
	case in.User != "" || in.Issuer != "":
		writeError(w, http.StatusBadRequest, "user and issuer are retired: a per-user login is started by the human it is for (POST /api/me/logins)")
		return
	}
	if err := in.clean(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.beginLogin(w, r, t, userRef{}, principalFrom(r.Context()).Name, in.loginInput)
}

// startMyLogin begins a human's own login on a target that takes each user's
// own (Phase 53), for an account they have proven at its issuer (Phase 52):
// the connection is for that (issuer, subject), chosen among their proofs and
// never typed.
func (s *Server) startMyLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if p.Bootstrap {
		writeError(w, http.StatusForbidden, "the bootstrap key is nobody's: sign on with your own token to connect your own login")
		return
	}
	u, err := s.store.GetUserByName(ctx, p.Name)
	if err != nil {
		writeError(w, http.StatusForbidden, "only a human with a user row has a login of their own")
		return
	}
	var in struct {
		loginInput
		Target  string `json:"target"`
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := in.clean(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.GetTargetByName(ctx, strings.TrimSpace(in.Target))
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	if !t.UserLogin {
		writeError(w, http.StatusConflict, "this target has one login for every agent, an administrator's: there is no login of your own to connect")
		return
	}
	// The accounts this human has proven, at an issuer whose sessions carry
	// users; narrowed by the issuer and the subject they name, if any.
	all, err := s.store.ListUserSubjects(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var mine []userRef
	for _, b := range all {
		if b.UserID != u.ID || b.ProvenAt == nil || s.opts.Issuers == nil || !s.opts.Issuers().UserDelegation(b.Issuer) {
			continue
		}
		if (in.Issuer == "" || in.Issuer == b.Issuer) && (in.Subject == "" || in.Subject == b.Subject) {
			mine = append(mine, userRef{Issuer: b.Issuer, Sub: b.Subject})
		}
	}
	switch {
	case len(mine) == 0 && in.Issuer == "" && in.Subject == "":
		writeError(w, http.StatusConflict, "you have proven no account at an identity provider: prove your sign-in first (Prove Sign-in, POST /api/me/subjects/prove), and the login is for that account")
		return
	case len(mine) == 0:
		writeError(w, http.StatusConflict, "you have proven no account with that issuer and subject")
		return
	case len(mine) > 1:
		names := make([]string, 0, len(mine))
		for _, m := range mine {
			names = append(names, m.Sub+" at "+m.Issuer)
		}
		writeError(w, http.StatusBadRequest, "you have proven several accounts: name the issuer and subject this login is for ("+strings.Join(names, "; ")+")")
		return
	}
	s.beginLogin(w, r, t, mine[0], u.Username, in.loginInput)
}

// beginLogin starts a login on an mcp or http target, for whose (nobody: the
// shared one), started by startedBy, and binds it to the browser that asked.
func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request, t *store.Target, whose userRef, startedBy string, in loginInput) {
	ctx := r.Context()
	switch {
	case t.Kind != store.TargetKindMCP && t.Kind != store.TargetKindHTTP:
		writeError(w, http.StatusBadRequest, "an OAuth login is for an mcp or http target")
		return
	case !s.mcpEnabled():
		// main builds the login's key with the front door; without one there
		// is no agent to reach an upstream, and the reason given must be
		// that one, not a variable that may well be set (gap G59).
		writeError(w, http.StatusConflict, "the MCP front door is off (PAM_MCP_ADDR=off): no agent could use a login, so none is started")
		return
	case s.opts.PublicURL == "" || len(s.opts.OAuthStateKey) < 16:
		writeError(w, http.StatusConflict, "PAM_PUBLIC_URL is not set: the authorization server needs the administration listener's address to send the browser back to")
		return
	}
	// One injected credential per upstream, and one login per user, a user
	// being an (issuer, subject): a pending login of the same user is
	// replaced, so a start that went nowhere need not be waited out.
	existing, err := s.store.ListCredentials(ctx, t.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	// The client of the pending login a start replaces, kept so that a start
	// made again registers nothing new at the server (gap G68), but only at
	// the server it was registered with (Phase 56).
	var kept *keptClient
	keepClient := func(c *store.Credential) {
		if sec, err := s.openLogin(ctx, c); err == nil && c.ClientID != "" && c.AuthIssuer != "" {
			kept = &keptClient{client: s.loginClient(ctx, c, sec), issuer: c.AuthIssuer, tokenURL: c.TokenURL, registration: c.Registration}
		}
	}
	// A connected login an upstream said lacks a scope is stepped up: the new
	// login asks for what it had and what it lacks, and replaces it once the
	// server is found (Phase 56).
	var stepUp *store.Credential
	for i := range existing {
		c := &existing[i]
		switch {
		case c.Kind != store.CredOAuthLogin:
			writeError(w, http.StatusConflict, "the target holds a "+c.Kind+" credential; delete it first")
			return
		case !s.isLoginOf(c, whose):
		case c.Connected() && c.ScopeChallenge == "":
			writeError(w, http.StatusConflict, fmt.Sprintf("a login is already connected (credential %d); delete it to connect again", c.ID))
			return
		case c.Connected():
			stepUp = c
			keepClient(c)
		default:
			keepClient(c)
			// The start it belonged to is on record; so is its end.
			if s.store.DeleteCredential(ctx, c.ID) == nil {
				s.audit(ctx, startedBy, store.ActionOAuthLoginExpired, fmt.Sprintf("target:%s cred:%d%s reason:replaced-by-a-new-start", t.Name, c.ID, loginFor(c.ForUserIssuer, c.ForUser)))
			}
		}
	}
	// Everything fetched from here on is where the target, or the server it
	// names, says to fetch: held to the target's own network (Phase 63).
	ctx = netguard.WithHome(ctx, t.URL)
	srv, err := s.finder.Discover(ctx, t.URL, t.Kind == store.TargetKindMCP, strings.TrimSpace(in.AuthorizationServer))
	if err != nil {
		s.audit(ctx, startedBy, store.ActionOAuthLoginFailed, fmt.Sprintf("target:%s%s stage:discovery reason:%s", t.Name, loginFor(whose.Issuer, whose.Sub), broker.Field(err.Error(), 200)))
		writeError(w, http.StatusBadGateway, "the target's authorization server could not be found: "+err.Error())
		return
	}
	// The client, in the order MCP 2026-07-28 prescribes (Phase 56): one
	// named by hand; the one a start made again keeps, when it is this
	// server's; PAMvMCP's metadata document, where the server takes one;
	// dynamic registration, the deprecated fallback.
	client := oauthcc.Client{ID: in.ClientID, Secret: in.ClientSecret, Method: oauthlogin.PreferredMethod(srv.AuthMethods, in.ClientSecret != "")}
	how, registration := regManual, regManual
	documentURL := s.clientDocumentURL()
	switch {
	case client.ID != "":
	case kept != nil && kept.issuer == srv.Issuer && kept.tokenURL == srv.TokenURL && in.Registration != regDCR && (in.Registration == "" || kept.registration == in.Registration):
		// A start made again by the same person, against the same server,
		// keeps the client the last one registered (gap G68): any human
		// who has proven an account may start their own login, and a
		// registration per start would let them fill the server's. A
		// client is never presented to a server other than its own.
		client, how, registration = kept.client, regKept, kept.registration
	case in.Registration != regDCR && srv.TakesClientKey() && documentURL != "":
		client = oauthcc.Client{ID: documentURL, Method: oauthcc.AuthPrivateKeyJWT}
		how, registration = regMetadata, regMetadata
	case in.Registration == regMetadata:
		why := "the authorization server does not take a client metadata document with a signed assertion (client_id_metadata_document_supported, private_key_jwt with ES256)"
		if documentURL == "" {
			why = "the agent broker publishes no client metadata document: PAM_PUBLIC_URL is not https"
		}
		writeError(w, http.StatusConflict, "registration metadata was asked for, but "+why)
		return
	default:
		if client, err = s.finder.Register(ctx, srv, s.loginRedirectURI(), "PAMv2 agent broker"); err != nil {
			s.audit(ctx, startedBy, store.ActionOAuthLoginFailed, fmt.Sprintf("target:%s%s stage:registration issuer:%s reason:%s", t.Name, loginFor(whose.Issuer, whose.Sub), broker.Field(srv.Issuer, 160), broker.Field(err.Error(), 200)))
			writeError(w, http.StatusBadGateway, "registration at the authorization server failed: "+err.Error())
			return
		}
		how, registration = regDCR, regDCR
	}
	scope := in.Scope
	if scope == "" {
		scope = strings.Join(srv.Scopes, " ")
		if len(scope) > 512 {
			scope = ""
		}
	}
	if stepUp != nil {
		// What the login had, what the upstream said it lacks, and what this
		// start asks for besides; never less than the login had.
		if scope = unionScopes(stepUp.Scope, stepUp.ScopeChallenge, in.Scope); len(scope) > 512 {
			writeError(w, http.StatusBadRequest, "the scopes a step-up must ask for exceed 512 characters")
			return
		}
	}
	state, nonce := s.newLoginState()
	// The browser's half of the login (Phase 53): 32 random bytes in a cookie
	// on the browser that asked, their hash beside the state's. The consent
	// completes only where both come back.
	bb := make([]byte, 32)
	_, _ = rand.Read(bb)
	browser := base64.RawURLEncoding.EncodeToString(bb)
	authURL, err := oauthlogin.AuthorizationURL(srv, client.ID, s.loginRedirectURI(), state, oauthlogin.Challenge(s.loginVerifier(nonce)), scope)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if stepUp != nil {
		// One login per user: the stepped-up one ends here, at its server as
		// well, and calls made for its user have none until the consent
		// completes. Its scopes are in the new one's.
		if err := s.removeCredential(ctx, startedBy, stepUp, " via:step-up"); err != nil {
			writeError(w, http.StatusServiceUnavailable, "the login being stepped up could not be ended; nothing was started")
			return
		}
	}
	credID, err := s.store.ReserveCredentialID(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	pending := loginSecret{ClientSecret: client.Secret, Auth: client.Method}
	if stepUp != nil {
		pending.StepUpOf, pending.Had = stepUp.ID, stepUp.Scope
	}
	enc, err := s.sealLogin(ctx, t.ID, credID, pending)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "vault error")
		return
	}
	c := store.Credential{ID: credID, TargetID: t.ID, Kind: store.CredOAuthLogin, TokenURL: srv.TokenURL, ClientID: client.ID, Scope: scope,
		RevokeURL: srv.RevokeURL, Resource: srv.Resource, ForUser: whose.Sub, ForUserIssuer: whose.Issuer, SecretEnc: enc,
		AuthIssuer: srv.Issuer, Registration: registration}
	if err := s.store.CreateCredential(ctx, &c); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot start the login"))
		return
	}
	expires := time.Now().UTC().Add(oauthLoginTTL)
	if err := s.store.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: auth.TokenHash(state), CredentialID: c.ID, StartedBy: startedBy, BrowserHash: auth.TokenHash(browser),
		IssRequired: srv.IssParameter, ExpiresAt: expires}); err != nil {
		_ = s.store.DeleteCredential(ctx, c.ID)
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	// A login nobody can account for must not exist: audit or undo. The row
	// names the server PAMvMCP is about to trust with a consent, which the
	// upstream chose.
	detail := fmt.Sprintf("target:%s cred:%d%s issuer:%s token_url:%s client_id:%s registered:%s scope:%s iss_required:%t expires_at:%s", t.Name, c.ID, loginFor(whose.Issuer, whose.Sub),
		broker.Field(srv.Issuer, 160), broker.Field(srv.TokenURL, 160), broker.Field(client.ID, 160), how, broker.Field(scope, 160), srv.IssParameter, expires.Format(time.RFC3339))
	if stepUp != nil {
		// A login that asks for more than the one it replaces says so, and
		// what (Phase 63): a scope that grows is a privilege that grows.
		detail += fmt.Sprintf(" step_up_of:%d scope_had:%s scope_added:%s", stepUp.ID, broker.Field(stepUp.Scope, 160), broker.Field(scopesBeyond(scope, stepUp.Scope), 160))
	}
	if err := s.mustAudit(ctx, startedBy, store.ActionOAuthLoginStarted, detail); err != nil {
		_ = s.store.DeleteCredential(ctx, c.ID)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the login was not started")
		return
	}
	http.SetCookie(w, s.browserCookie(cookieFor(loginCookie, state), oauthCallbackPath, browser, int(oauthLoginTTL/time.Second)))
	noStore(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"note":              "open the authorization URL in this same browser: the consent completes only where the login was started",
		"authorization_url": authURL, "expires_at": expires, "credential_id": c.ID, "client_id": client.ID, "registered": how == regDCR, "registration": how,
		"authorization_server": srv.Issuer, "token_endpoint": srv.TokenURL, "redirect_uri": s.loginRedirectURI(), "for_user": whose.Sub, "for_user_issuer": whose.Issuer,
	})
}

// myLogins are the logins on targets that take each user's own that are this
// human's: one whose (issuer, subject) is an account they have proven.
func (s *Server) myLogins(ctx context.Context, userID int64) ([]store.Credential, error) {
	all, err := s.store.ListUserSubjects(ctx)
	if err != nil {
		return nil, err
	}
	var proven []userRef
	for _, b := range all {
		if b.UserID == userID && b.ProvenAt != nil {
			proven = append(proven, userRef{Issuer: b.Issuer, Sub: b.Subject})
		}
	}
	if len(proven) == 0 {
		return nil, nil
	}
	creds, err := s.store.ListCredentials(ctx, 0)
	if err != nil {
		return nil, err
	}
	var out []store.Credential
	for i := range creds {
		c := &creds[i]
		if c.Kind != store.CredOAuthLogin || c.ForUser == "" {
			continue
		}
		for _, u := range proven {
			if s.isLoginOf(c, u) {
				out = append(out, *c)
				break
			}
		}
	}
	return out, nil
}

// deleteMyLogin ends a human's own login (Phase 53): at its server first, as
// an administrator's deletion does, then here.
func (s *Server) deleteMyLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.store.GetUserByName(ctx, p.Name)
	if p.Bootstrap || err != nil {
		writeError(w, http.StatusNotFound, "no such login of yours")
		return
	}
	mine, err := s.myLogins(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	for i := range mine {
		if mine[i].ID == id {
			if err := s.removeCredential(ctx, u.Username, &mine[i], " via:me"); err != nil {
				writeError(w, storeStatus(err), "cannot delete the login")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	// Another human's login, or none: the same answer, so a human cannot map
	// who holds which.
	writeError(w, http.StatusNotFound, "no such login of yours")
}

// stillProven reports whether the human named username holds a proven
// binding to exactly u (Phase 52).
func (s *Server) stillProven(ctx context.Context, username string, u userRef) (bool, error) {
	h, err := s.store.GetUserByName(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	all, err := s.store.ListUserSubjects(ctx)
	if err != nil {
		return false, err
	}
	for _, b := range all {
		if b.UserID == h.ID && b.ProvenAt != nil && b.Issuer == u.Issuer && b.Subject == u.Sub {
			return true, nil
		}
	}
	return false, nil
}

// loginRefusalMemo throttles oauth.login_refused rows per client address.
type loginRefusalMemo = linkRefusalMemo

// loginCallback completes a login: the authorization server sent the
// consenting human's browser here with a code and the state.
func (s *Server) loginCallback(w http.ResponseWriter, r *http.Request) {
	ip, now := s.clientIP(r), time.Now().UTC()
	if s.opts.AuthFailures.Exceeded(ip) {
		s.loginPage(w, http.StatusTooManyRequests, loginPageData{Error: "too many failed attempts; slow down"})
		return
	}
	q := r.URL.Query()
	refuse := func(reason string) {
		s.opts.AuthFailures.Allow(ip) // counts the failure, as authz does
		if s.loginMemo.due(ip, time.Now()) {
			s.audit(r.Context(), "anonymous", store.ActionOAuthLoginRefused, fmt.Sprintf("ip:%s reason:%s", broker.Field(ip, 64), reason))
		}
		s.loginPage(w, http.StatusNotFound, loginPageData{Error: oauthInvalidMsg})
	}
	nonce, ok := s.loginNonce(q.Get("state"))
	if !ok || len(s.opts.OAuthStateKey) < 16 {
		refuse("bad-signature")
		return
	}
	l, err := s.store.ConsumeOAuthLogin(r.Context(), auth.TokenHash(q.Get("state")), now)
	if err != nil {
		refuse("unknown-expired-or-spent")
		return
	}
	// The state is spent: what follows is settled whatever the browser does,
	// and the browser's half of the login is no longer needed.
	http.SetCookie(w, s.browserCookie(cookieFor(loginCookie, q.Get("state")), oauthCallbackPath, "", -1))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), loginCompletionBudget)
	defer cancel()
	c, err := s.store.GetCredential(ctx, l.CredentialID)
	if err != nil || c.Kind != store.CredOAuthLogin || c.Connected() {
		refuse("login-gone")
		return
	}
	t, err := s.store.GetTarget(ctx, c.TargetID)
	if err != nil {
		refuse("login-gone")
		return
	}
	failWith := func(status int, stage, reason, shown string) {
		_ = s.store.DeleteCredential(ctx, c.ID)
		s.minter.Forget(mintKey(c.ID))
		s.audit(ctx, l.StartedBy, store.ActionOAuthLoginFailed, fmt.Sprintf("target:%s cred:%d%s stage:%s reason:%s via:callback", t.Name, c.ID, loginFor(c.ForUserIssuer, c.ForUser), stage, broker.Field(reason, 200)))
		s.loginPage(w, status, loginPageData{Target: t.Name, Error: shown})
	}
	fail := func(stage, reason, shown string) { failWith(http.StatusBadGateway, stage, reason, shown) }
	// The server that answered must be the one the login was started with
	// (RFC 9207, Phase 56), checked before anything else the response says is
	// read, its `error` included: a mix-up sends the code of one server to
	// another's callback, and the code must reach no token endpoint.
	if ok, why := issAccepted(q, c.AuthIssuer, l.IssRequired); !ok {
		s.opts.AuthFailures.Allow(ip)
		failWith(http.StatusForbidden, "issuer", why,
			"This answer did not come from the authorization server the login was started with, so nothing was connected. Start the login again.")
		return
	}
	// The browser that started the login, and no other (Phase 53): a consent
	// URL carried to anyone else, or a callback forged into this browser,
	// connects nothing. A login started before the browser was kept has none
	// and cannot complete.
	cookie, cerr := r.Cookie(cookieFor(loginCookie, q.Get("state")))
	if l.BrowserHash == "" || cerr != nil || subtle.ConstantTimeCompare([]byte(auth.TokenHash(cookie.Value)), []byte(l.BrowserHash)) != 1 {
		s.opts.AuthFailures.Allow(ip)
		failWith(http.StatusForbidden, "browser", "the consent came back to a browser other than the one that started the login",
			"This login was started in another browser, so nothing was connected. Start it again from the console, in the browser you consent in, at "+s.opts.PublicURL+".")
		return
	}
	// A per-user login is for an account its human proved (Phase 52); that
	// must still be so when the consent comes back.
	if c.ForUser != "" {
		if ok, err := s.stillProven(ctx, l.StartedBy, userRef{Issuer: c.ForUserIssuer, Sub: c.ForUser}); err != nil || !ok {
			reason := "the account is no longer proven by the human who started the login"
			if err != nil {
				reason = "whether the account is still proven could not be read"
			}
			failWith(http.StatusConflict, "proof", reason, "The account this login was for is no longer proven as yours, so nothing was connected. Prove your sign-in again and start the login again.")
			return
		}
	}
	if e := q.Get("error"); e != "" {
		fail("consent", "the authorization server answered "+e, "The authorization server did not grant the login ("+clipText(e, 64)+"). Nothing was connected; start the login again.")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		fail("consent", "no usable code in the callback", "The callback carried no code. Nothing was connected; start the login again.")
		return
	}
	sec, err := s.openLogin(ctx, c)
	if err != nil {
		fail("exchange", err.Error(), "The login could not be completed. Nothing was connected.")
		return
	}
	tokens, err := s.minter.Exchange(netguard.WithHome(ctx, t.URL), mintKey(c.ID), c.TokenURL, s.loginClient(ctx, c, sec), code, s.loginVerifier(nonce), s.loginRedirectURI(), c.Resource)
	if err != nil {
		fail("exchange", err.Error(), "The authorization server refused the code. Nothing was connected; start the login again.")
		return
	}
	if tokens.Refresh == "" {
		// Without a refresh token the connection would end with its first
		// access token, and every call after that would fail for no visible reason.
		fail("exchange", "the authorization server issued no refresh token", "The authorization server issued no refresh token, so the connection could not outlive this hour. Ask for a scope that grants offline access and start the login again.")
		return
	}
	sec.Refresh = tokens.Refresh
	// What a pending step-up carried is for the row below, not for the
	// connected login to keep.
	stepUpOf, had := sec.StepUpOf, sec.Had
	sec.StepUpOf, sec.Had = 0, ""
	enc, err := s.sealLogin(ctx, c.TargetID, c.ID, sec)
	if err != nil {
		fail("store", "vault error", "The login could not be stored. Nothing was connected.")
		return
	}
	scope := c.Scope
	if tokens.Scope != "" && len(tokens.Scope) <= 512 {
		scope = tokens.Scope // what was granted, when the server says
	}
	if err := s.store.ConnectCredential(ctx, c.ID, c.SecretEnc, enc, scope, now); err != nil {
		s.revokeAtServer(ctx, c, sec)
		fail("store", "the credential changed while the login completed", "The login could not be stored. Nothing was connected.")
		return
	}
	// A connection nobody can account for must not exist: audit, or undo it
	// here and at the server.
	detail := fmt.Sprintf("target:%s cred:%d%s client_id:%s scope:%s via:callback", t.Name, c.ID, loginFor(c.ForUserIssuer, c.ForUser), broker.Field(c.ClientID, 64), broker.Field(scope, 160))
	if stepUpOf != 0 {
		// What the consent granted beyond the login it replaced (Phase 63):
		// the server's word for it, which may be less than was asked.
		detail += fmt.Sprintf(" step_up_of:%d scope_added:%s", stepUpOf, broker.Field(scopesBeyond(scope, had), 160))
	}
	if err := s.mustAudit(ctx, l.StartedBy, store.ActionOAuthLoginCompleted, detail); err != nil {
		s.revokeAtServer(ctx, c, sec)
		_ = s.store.DeleteCredential(ctx, c.ID)
		s.minter.Forget(mintKey(c.ID))
		s.loginPage(w, http.StatusServiceUnavailable, loginPageData{Target: t.Name, Error: "The audit trail is unavailable, so the login was not kept. Start it again."})
		return
	}
	s.loginPage(w, http.StatusOK, loginPageData{Target: t.Name, For: c.ForUser, Done: true})
}

// issAccepted applies RFC 9207 §2.4 as MCP 2026-07-28 tabulates it to an
// authorization response: an `iss` that is present must equal the issuer the
// request was made to, character for character; one that is absent is
// refused where the server said it always sends one, and accepted otherwise.
// A login started before its server was recorded cannot be checked, and
// completes nothing.
func issAccepted(q url.Values, want string, required bool) (bool, string) {
	got, present := q["iss"]
	switch {
	case want == "":
		return false, "the login was started before its authorization server was recorded: start it again"
	case !present && required:
		return false, "the authorization server says every response names its issuer, and this one names none"
	case !present:
		return true, ""
	case len(got) != 1 || got[0] != want:
		return false, "the response names another authorization server than the login was started with"
	}
	return true, ""
}

// revokeAtServer tells the authorization server a login is over (RFC 7009)
// and reports what came of it: "true", "none" when the server has no
// revocation endpoint or nothing was connected, or "false" with the reason
// in the log. The local deletion never waits on it.
func (s *Server) revokeAtServer(ctx context.Context, c *store.Credential, sec loginSecret) string {
	if sec.Refresh == "" || c.RevokeURL == "" {
		return "none"
	}
	// The revocation endpoint is one the authorization server named: it is
	// reached for the login's target, like its token endpoint (Phase 63).
	named := ctx
	if t, err := s.store.GetTarget(ctx, c.TargetID); err == nil {
		named = netguard.WithHome(ctx, t.URL)
	}
	if err := s.minter.Revoke(named, c.RevokeURL, s.loginClient(ctx, c, sec), sec.Refresh); err != nil {
		s.log.Warn("oauth login: revocation at the authorization server failed; the token is deleted here", "cred", c.ID, "err", err)
		return "false"
	}
	return "true"
}

// revokeLogin ends an oauth_login credential at its authorization server
// before it is deleted here.
func (s *Server) revokeLogin(ctx context.Context, c *store.Credential) string {
	if c.Kind != store.CredOAuthLogin {
		return ""
	}
	sec, err := s.openLogin(ctx, c)
	if err != nil {
		return "false"
	}
	return s.revokeAtServer(ctx, c, sec)
}

// EndLogin is revokeLogin for the server's own deletes, which act on the same
// rows and know nothing of OAuth: it answers "true", "false" or "none" as
// revokeAtServer does, or "" when the credential is not an OAuth login. The
// caller deletes the row afterwards, whatever the answer.
func (s *Server) EndLogin(ctx context.Context, credentialID int64) string {
	c, err := s.store.GetCredential(ctx, credentialID)
	if err != nil {
		return "false"
	}
	revoked := s.revokeLogin(ctx, c)
	s.minter.Forget(mintKey(c.ID))
	return revoked
}

// --- minting, per call ---

var (
	// errLoginPending and the two below are refusals before any token is
	// asked for: there is no connection to mint from.
	errLoginPending = errors.New("the login on this target has not been completed: an administrator must finish or restart it")
	errLoginNoUser  = errors.New("this target takes each user's own login, and this call is made for no user")
)

// errNoLogin tells a call made for a user who has not consented where a
// connection is made.
func errNoLogin(t *store.Target) error {
	return broker.NeedsLogin(fmt.Errorf("no login on %s for this user: the user connects their own from the agent broker's console (Prove Sign-in, then Connect Login on %s; POST /api/me/logins {\"target\": %q})", t.Name, t.Name, t.Name), t.Name)
}

// defaultTokenTimeout is the minter's own bound on a token request when the
// upstream timeout is not configured (oauthcc.NewHTTPClient).
const defaultTokenTimeout = 10 * time.Second

// tokenTimeout is how long one token request may take on this server.
func tokenTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return defaultTokenTimeout
	}
	return configured
}

// refreshLeaseFor is how long the lease that serialises a login's refreshes
// lasts, given the bound on a token request (gap G56). It has to outlast
// everything done under it: the request, however long the operator lets one
// take (PAM_UPSTREAM_TIMEOUT_SEC has no upper limit), and then the swap of a
// rotated refresh token into the vault, which runs under broker.Settled. A
// lease that lapsed first would let another replica read the row before it
// was rewritten and present the same refresh token, which a server that
// rotates them answers by ending the consent. The margin is for clocks.
func refreshLeaseFor(request time.Duration) time.Duration {
	return tokenTimeout(request) + broker.SettleTimeout + 15*time.Second
}

// refreshWaitFor is how long a call waits for another replica's refresh of
// the same login before it gives up: as long as that refresh's request may
// take, so a slow token endpoint queues the calls behind it and fails none.
func refreshWaitFor(request time.Duration) time.Duration {
	return tokenTimeout(request) + 5*time.Second
}

// loginLocks holds one mutex per credential, so calls on this replica make
// one refresh between them.
type loginLocks struct {
	mu sync.Mutex
	m  map[int64]*sync.Mutex
}

func (l *loginLocks) lock(id int64) (unlock func()) {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[int64]*sync.Mutex{}
	}
	mu := l.m[id]
	if mu == nil {
		mu = &sync.Mutex{}
		l.m[id] = mu
	}
	l.mu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// loginToken returns a live access token for a connected login: the cached
// one, or one minted from the vaulted refresh token. One refresh runs at a
// time for a credential, on this replica (the lock) and on every other (the
// lease), and it reads the row afresh under both: a server that rotates
// refresh tokens ends the one presented, so two replicas presenting the same
// one would lose the connection. The next refresh token is swapped into the
// vault on the envelope that was read. Every value opened is marked for the
// broker's redactor and added to red.
func (s *Server) loginToken(ctx context.Context, t *store.Target, c *store.Credential, red *redactor) (string, error) {
	key := mintKey(c.ID)
	if tok, ok := s.minter.Cached(key); ok {
		return tok, nil
	}
	defer s.loginLock.lock(c.ID)()
	if tok, ok := s.minter.Cached(key); ok {
		return tok, nil
	}
	request := s.opts.Upstream.Timeout
	release, err := s.waitLease(ctx, refreshLeasePrefix+strconv.FormatInt(c.ID, 10), refreshLeaseFor(request), refreshWaitFor(request))
	if err != nil {
		return "", errors.New("another replica is refreshing this login; try again")
	}
	defer release()
	cur, err := s.store.GetCredential(ctx, c.ID)
	if err != nil || !cur.Connected() {
		return "", errors.New("the login is no longer connected")
	}
	sec, err := s.openLogin(ctx, cur)
	if err != nil {
		return "", err
	}
	for _, v := range []string{sec.Refresh, sec.ClientSecret} {
		red.add(v)
		broker.MarkOpened(ctx, v)
	}
	tokens, err := s.minter.Refresh(netguard.WithHome(ctx, t.URL), key, cur.TokenURL, s.loginClient(ctx, cur, sec), sec.Refresh, "", cur.Resource)
	if err != nil {
		if errors.Is(err, oauthcc.ErrInvalidGrant) {
			return "", fmt.Errorf("the login on %s is no longer valid at its authorization server; an administrator must connect it again: %w", t.Name, err)
		}
		return "", err
	}
	if tokens.Refresh != "" && tokens.Refresh != sec.Refresh {
		red.add(tokens.Refresh)
		broker.MarkOpened(ctx, tokens.Refresh)
		sec.Refresh = tokens.Refresh
		// Settled: the server has already ended the token the row holds, so
		// the swap must not be cut short by a caller that hangs up.
		sctx, done := broker.Settled(ctx)
		defer done()
		// A refresh token changes at every use: nobody holds a copy to be
		// told of, and a subscriber to this target's rotations is not sent a
		// notice a call (PAMv2's Phase 26).
		sctx = serverstore.WithoutRotationNotice(sctx)
		enc, err := s.sealLogin(sctx, cur.TargetID, cur.ID, sec)
		if err == nil {
			err = s.store.RotateCredentialSecret(sctx, cur.ID, cur.SecretEnc, enc, time.Now().UTC())
		}
		if err != nil {
			// This call still has its access token; the connection will be lost
			// at its next refresh, and the record says why.
			s.log.Error("oauth login: the rotated refresh token could not be stored", "cred", cur.ID, "target", t.Name, "err", err)
			s.audit(sctx, "system", store.ActionUpstreamTokenFailed, fmt.Sprintf("target:%s cred:%d reason:%s", t.Name, cur.ID, broker.Field("the rotated refresh token could not be stored: the login will need connecting again", 160)))
		} else {
			s.audit(sctx, "system", store.ActionOAuthTokenRotated, fmt.Sprintf("target:%s cred:%d%s", t.Name, cur.ID, loginFor(cur.ForUserIssuer, cur.ForUser)))
		}
	}
	return tokens.Access, nil
}

// waitLease takes a setting lease, waiting up to wait for its holder to let
// go: a refresh on another replica is short, and what it leaves in the vault
// is what this one must read.
func (s *Server) waitLease(ctx context.Context, key string, ttl, wait time.Duration) (release func(), err error) {
	deadline := time.Now().Add(wait)
	for {
		release, err = s.acquireSettingLease(ctx, key, ttl)
		if !errors.Is(err, store.ErrConflict) || !time.Now().Before(deadline) {
			return release, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// SweepOAuthLogins deletes logins nobody completed in time and the pending
// credentials they would have connected, each recorded under actor `system`;
// main's minute ticker calls it beside the other sweeps. A credential that
// was connected is kept: only its spent login row goes. A login is left for
// loginSweepGrace after its expiry: its state can no longer be spent then
// (the store refuses it at the expiry), but one spent a moment earlier is
// still being completed (gap G57).
func SweepOAuthLogins(ctx context.Context, st store.Store, now time.Time) (int, error) {
	gone, err := st.SweepOAuthLogins(ctx, now.Add(-loginSweepGrace))
	n := 0
	for _, l := range gone {
		c, gerr := st.GetCredential(ctx, l.CredentialID)
		if gerr != nil || c.Kind != store.CredOAuthLogin || c.Connected() {
			continue
		}
		if st.DeleteCredential(ctx, c.ID) != nil {
			continue
		}
		n++
		name := "#" + strconv.FormatInt(c.TargetID, 10)
		if t, terr := st.GetTarget(ctx, c.TargetID); terr == nil {
			name = t.Name
		}
		_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: store.ActionOAuthLoginExpired,
			Detail: fmt.Sprintf("target:%s cred:%d%s started_by:%s", name, c.ID, loginFor(c.ForUserIssuer, c.ForUser), broker.Field(l.StartedBy, 64))})
	}
	return n, err
}

// --- the page the consenting human lands on ---

type loginPageData struct {
	Nonce  string
	Target string
	For    string
	Done   bool
	Error  string
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// loginPage writes one standalone page: no script, no external resource, a
// style allowed by nonce, nothing a server said except through the template's
// escaping.
func (s *Server) loginPage(w http.ResponseWriter, status int, d loginPageData) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	d.Nonce = base64.RawStdEncoding.EncodeToString(b)
	noStore(w)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+d.Nonce+"'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	if err := loginPageTmpl.Execute(w, d); err != nil {
		s.log.Error("oauth login page", "err", err)
	}
}

var loginPageTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>PAMv2 agent broker - OAuth login</title>
<style nonce="{{.Nonce}}">
body{background:#000;color:#3f3;font:15px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:16px}
main{max-width:780px}h1{font-size:15px;color:#fff;margin:0 0 4px}.sub{color:#7fdbff;margin:0 0 14px}
.err{color:#f55}.done{color:#fff}
</style></head><body><main>
<h1>PAMV2 BROKER  OAUTH LOGIN</h1>
{{if .Error}}<p class="err">{{.Error}}</p>
{{else if .Done}}<p class="done">Connected: {{.Target}}{{if .For}} for {{.For}}{{end}}.</p>
<p class="sub">The refresh token rests in the vault. Agents granted this target reach it through the agent broker and are shown neither token. You can close this page.</p>{{end}}
</main></body></html>
`))
