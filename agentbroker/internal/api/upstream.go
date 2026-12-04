package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// The upstream MCP gateway (Phase 5). An administrator registers another MCP
// server as a target of kind `mcp` with a vaulted bearer or header credential,
// then PINS it: PAMvMCP connects as a client, lists the upstream's tools and
// stores name + description + schema with a hash of the three. Each pinned tool
// is registered with the broker as `<target>__<tool>` and governed by policy
// like a native tool. On an allowed call the gateway re-reads the upstream's
// tool list, refuses if the pinned tool changed (the "rug pull"), and forwards
// the arguments with the credential injected — the agent never sees it.

// upstreamToolRE is the MCP tool-name shape an upstream tool must satisfy to be
// brokered; `<target>__<tool>` must fit in 64 characters too.
var upstreamToolRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// upstreamRoutes are the administrator's side of the gateway.
func (s *Server) upstreamRoutes() {
	s.mux.Handle("POST /api/targets/{id}/pin", s.authz(auth.CapManageTargets, s.pinUpstream))
	s.mux.Handle("GET /api/targets/{id}/tools", s.authz(auth.CapReadInventory, s.listUpstreamTools))
}

// errTokenMint is the failure of the token leg of an oauth_client credential
// (Phase 27): the upstream was never reached, so nothing ran.
var errTokenMint = errors.New("upstream token could not be minted")

// mintKey is the minter's cache key for a credential row: the id, never the secret.
func mintKey(credID int64) string { return "cred:" + strconv.FormatInt(credID, 10) }

// upstreamClient opens a client to an mcp target with its vaulted credential
// injected. The plaintext becomes a header on the client and is returned only
// as a redactor: everything the upstream says back passes through it, so an
// upstream that echoes its request cannot hand the agent the credential (G21).
// For an oauth_client credential the header is a short-lived token minted
// from the vaulted client secret, which travels only to the token endpoint
// (Phase 27); the redactor then carries the mint key so a 401 can forget it.
// On an error the redactor is still returned when it has one.
func (s *Server) upstreamClient(ctx context.Context, t *store.Target) (*mcp.Client, *redactor, error) {
	return s.upstreamClientFor(ctx, t, sessionUserOf(ctx))
}

// upstreamClientFor is upstreamClient with the user whose login to use named:
// the executing call's, or the one an administrator names when pinning a
// target that takes each user's own login (Phase 48).
func (s *Server) upstreamClientFor(ctx context.Context, t *store.Target, user userRef) (*mcp.Client, *redactor, error) {
	hdr, red, err := s.injectedHeaderFor(ctx, t, user)
	if err != nil {
		return nil, red, err
	}
	client, err := mcp.NewClient(s.opts.Upstream, t.URL, hdr)
	if err != nil {
		return nil, red, err
	}
	if err := client.Initialize(ctx); err != nil {
		return nil, red, red.err(err)
	}
	return client, red, nil
}

// injectedHeader opens a target's bearer, header or oauth_client credential
// into the header PAMvMCP sends on the agent's behalf: the gateway's toward an
// mcp target, http_call's toward an http target (Phase 33). Every value is
// marked opened for the broker's redactor and kept in the returned redactor
// for error text; for an oauth_client credential the header carries a token
// minted from the vaulted client secret, and the redactor the mint key. On an
// error the redactor is still returned when it has one.
func (s *Server) injectedHeader(ctx context.Context, t *store.Target) (http.Header, *redactor, error) {
	return s.injectedHeaderFor(ctx, t, sessionUserOf(ctx))
}

// userRef is a person as a per-user login knows them: the `sub` and the
// issuer that vouched for it (gap G61). The same `sub` under another issuer
// is someone else. The zero value is nobody, which is whom the connection
// every agent shares is for.
type userRef struct{ Issuer, Sub string }

// sessionUserOf is the human the executing call is made for (Phase 47) and
// their issuer (Phase 50); nobody outside an execution or for an agent acting
// on its own.
func sessionUserOf(ctx context.Context) userRef {
	if id := broker.IdentityOf(ctx); id != nil && id.User != "" {
		return userRef{Issuer: id.UserIssuer, Sub: id.User}
	}
	return userRef{}
}

// soleUserIssuer is the one issuer declared `delegation: user`, or "" when
// there are none or several.
func (s *Server) soleUserIssuer() string {
	if s.opts.Issuers == nil {
		return ""
	}
	if all := s.opts.Issuers().UserIssuers(); len(all) == 1 {
		return all[0]
	}
	return ""
}

// sameIssuer reports whether two issuers of a user are the same. A side that
// carries none was kept before PAMvMCP recorded it (a login connected, or a
// call parked, before gap G61 or Phase 50): it is read as the one user issuer
// while exactly one is declared, and as nobody's while several are, because
// then it cannot be told whose it was.
func (s *Server) sameIssuer(a, b string) bool {
	if a == b {
		return true
	}
	if a != "" && b != "" {
		return false
	}
	sole := s.soleUserIssuer()
	return sole != "" && (a == sole || b == sole)
}

// isLoginOf reports whether an oauth_login credential is u's connection: the
// same `sub` under the same issuer (gap G61). For nobody, it is the shared one.
func (s *Server) isLoginOf(c *store.Credential, u userRef) bool {
	return c.Kind == store.CredOAuthLogin && c.ForUser == u.Sub && s.sameIssuer(c.ForUserIssuer, u.Issuer)
}

// pickLogin is the one oauth_login credential of creds that serves u: the one
// that names u exactly, else one kept without an issuer that sameIssuer reads
// as u's. Nil when there is none.
func (s *Server) pickLogin(creds []store.Credential, u userRef) *store.Credential {
	var kept *store.Credential
	for i := range creds {
		c := &creds[i]
		switch {
		case c.Kind != store.CredOAuthLogin || c.ForUser != u.Sub:
		case c.ForUserIssuer == u.Issuer:
			return c
		case kept == nil && s.isLoginOf(c, u):
			kept = c
		}
	}
	return kept
}

// injectedHeaderFor is injectedHeader with the session user named. An
// oauth_login credential (Phase 48) puts an access token minted from the
// vaulted refresh token in the header. On a target that takes each user's own
// login the only connection considered is that user's: a call made for nobody,
// or for a user who has not consented, is refused before anything is opened,
// and another user's connection is never a fallback.
func (s *Server) injectedHeaderFor(ctx context.Context, t *store.Target, user userRef) (http.Header, *redactor, error) {
	creds, err := s.store.ListCredentials(ctx, t.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	hdr := http.Header{}
	red := &redactor{}
	want := userRef{} // the login every agent shares
	if t.UserLogin {
		if user.Sub == "" {
			return nil, red, errLoginNoUser
		}
		want = user
	}
	// The one login that serves this call: that person's, by `sub` and
	// issuer (gap G61), and never another person's with the same `sub`.
	login := s.pickLogin(creds, want)
	for i := range creds {
		c := creds[i]
		if c.Kind == store.CredOAuthLogin {
			if login == nil || c.ID != login.ID {
				continue
			}
			if !c.Connected() {
				return nil, red, errLoginPending
			}
			tok, err := s.loginToken(ctx, t, &c, red)
			if err != nil {
				return nil, red, fmt.Errorf("%w: %s", errTokenMint, red.text(err.Error()))
			}
			red.add(tok)
			red.mintKey, red.loginID = mintKey(c.ID), c.ID
			broker.MarkOpened(ctx, tok)
			hdr.Set("Authorization", "Bearer "+tok)
			red.used = append(red.used, c.ID)
			continue
		}
		if c.Kind != store.CredBearer && c.Kind != store.CredHeader && c.Kind != store.CredOAuthClient {
			continue
		}
		secret, err := s.vault.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(t.ID, c.ID))
		if err != nil {
			return nil, nil, errors.New("credential cannot be opened")
		}
		red.add(secret)
		broker.MarkOpened(ctx, secret) // and the broker scrubs it again from the result (Phase 21)
		switch c.Kind {
		case store.CredBearer:
			hdr.Set("Authorization", "Bearer "+secret)
		case store.CredHeader:
			hdr.Set(c.HeaderName, secret)
		case store.CredOAuthClient:
			key := mintKey(c.ID)
			// The client presents its secret, or, holding none, an assertion
			// signed for its authorization server alone (Phase 63).
			client := oauthcc.Client{ID: c.ClientID, Secret: secret, Method: oauthcc.AuthBasic}
			if c.ClientAuth == oauthcc.AuthPrivateKeyJWT {
				client = oauthcc.Client{ID: c.ClientID, Method: oauthcc.AuthPrivateKeyJWT, Assert: s.clientAsserter(ctx, c.ClientID), Issuer: c.AuthIssuer}
			}
			tok, err := s.minter.TokenAs(ctx, key, c.TokenURL, client, c.Scope)
			if err != nil {
				return nil, red, fmt.Errorf("%w: %s", errTokenMint, red.text(err.Error()))
			}
			red.add(tok)
			red.mintKey = key
			broker.MarkOpened(ctx, tok)
			hdr.Set("Authorization", "Bearer "+tok)
		}
		red.used = append(red.used, c.ID)
	}
	if t.UserLogin && len(hdr) == 0 {
		return nil, red, errNoLogin(t)
	}
	return hdr, red, nil
}

// redactor replaces injected secret values with "[redacted]" in anything an
// upstream sends back. Secrets shorter than 8 bytes are not redacted (the
// replacement would mangle ordinary text); such a credential is a misconfiguration.
// mintKey is set when the injected bearer was minted (Phase 27).
type redactor struct {
	secrets []string
	mintKey string
	// loginID is the oauth_login credential the header came from, 0 for any
	// other: where a scope an upstream says is lacking is recorded (Phase 56).
	loginID int64
	// used are the credentials injected into the call, in order (Phase 59:
	// the upstream.call row names them).
	used []int64
}

// credentialsField is the ` credentials:3,7` an upstream.call row carries:
// which vaulted credentials served the call.
func (r *redactor) credentialsField() string {
	if r == nil || len(r.used) == 0 {
		return ""
	}
	ids := make([]string, len(r.used))
	for i, id := range r.used {
		ids[i] = strconv.FormatInt(id, 10)
	}
	return " credentials:" + strings.Join(ids, ",")
}

func (r *redactor) add(s string) {
	if len(s) >= 8 {
		r.secrets = append(r.secrets, s)
	}
}

func (r *redactor) text(s string) string {
	if r == nil {
		return s
	}
	for _, sec := range r.secrets {
		s = strings.ReplaceAll(s, sec, "[redacted]")
	}
	return s
}

func (r *redactor) err(err error) error {
	if err == nil || r == nil {
		return err
	}
	if red := r.text(err.Error()); red != err.Error() {
		return errors.New(red)
	}
	return err
}

// content scrubs the text of upstream content blocks and any string in the
// structured content.
func (r *redactor) content(blocks []map[string]any) []map[string]any {
	for i := range blocks {
		if t, ok := blocks[i]["text"].(string); ok {
			blocks[i]["text"] = r.text(t)
		}
	}
	return blocks
}

func (r *redactor) value(v any) any {
	switch x := v.(type) {
	case string:
		return r.text(x)
	case map[string]any:
		for k, val := range x {
			x[k] = r.value(val)
		}
		return x
	case []any:
		for i, val := range x {
			x[i] = r.value(val)
		}
		return x
	}
	return v
}

// pinHash is the fingerprint of a tool as advertised: name, description and
// the schema bytes, canonicalised through json so key order cannot drift it.
func pinHash(name, description string, schema json.RawMessage) string {
	var canon any
	_ = json.Unmarshal(schema, &canon)
	cb, _ := json.Marshal(canon)
	sum := sha256.Sum256([]byte(name + "\x00" + description + "\x00" + string(cb)))
	return hex.EncodeToString(sum[:])
}

// pinUpstream (re)pins a target's tools: discover, store, (re)register.
func (s *Server) pinUpstream(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.GetTarget(r.Context(), id)
	if err != nil || t.Kind != store.TargetKindMCP {
		writeError(w, http.StatusNotFound, "mcp target not found")
		return
	}
	// A target that takes each user's own login has no connection of its own
	// to list tools with: the administrator names whose to use (Phase 48).
	var in struct {
		User string `json:"user"`
		// Issuer is the issuer that user signs in at (gap G61); left out, the
		// one declared `delegation: user`.
		Issuer string `json:"issuer"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	in.User, in.Issuer = strings.TrimSpace(in.User), strings.TrimSpace(in.Issuer)
	switch {
	case t.UserLogin && in.User == "":
		writeError(w, http.StatusBadRequest, "this target takes each user's own login: name the user whose connection lists its tools")
		return
	case !t.UserLogin && (in.User != "" || in.Issuer != ""):
		writeError(w, http.StatusBadRequest, "user and issuer apply to a target created with user_login")
		return
	}
	whose := userRef{}
	if t.UserLogin {
		issuer, status, err := s.loginIssuer(in.Issuer)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		whose = userRef{Issuer: issuer, Sub: in.User}
	}
	p := principalFrom(r.Context())
	pins, skipped, err := s.discoverPins(r.Context(), t, p.Name, whose)
	if err != nil {
		s.audit(r.Context(), p.Name, "upstream.pin_failed", fmt.Sprintf("target:%s reason:%s", t.Name, broker.Field(err.Error(), 160)))
		writeError(w, http.StatusBadGateway, "upstream discovery failed: "+err.Error())
		return
	}
	if err := s.store.ReplacePins(r.Context(), t.ID, pins); err != nil {
		writeError(w, storeStatus(err), "cannot store pins")
		return
	}
	s.registerUpstreamTools(t, pins)
	names := make([]string, 0, len(pins))
	for _, pin := range pins {
		names = append(names, pin.ToolName)
	}
	s.audit(r.Context(), p.Name, "upstream.pinned", fmt.Sprintf("target:%s tools:%d skipped:%d names:%s", t.Name, len(pins), skipped, broker.Field(strings.Join(names, ","), 400)))
	writeJSON(w, http.StatusOK, map[string]any{"target": t.Name, "pinned": pins, "skipped": skipped})
}

// discoverPins lists the upstream's tools and turns them into pins, skipping
// names the broker cannot carry.
func (s *Server) discoverPins(ctx context.Context, t *store.Target, by string, user userRef) ([]store.UpstreamPin, int, error) {
	client, red, err := s.upstreamClientFor(ctx, t, user)
	if err != nil {
		return nil, 0, err
	}
	defer client.Close(ctx)
	tools, err := client.ListTools(ctx)
	if err != nil {
		return nil, 0, red.err(err)
	}
	now := time.Now().UTC()
	var pins []store.UpstreamPin
	skipped := 0
	for _, tl := range tools {
		if !upstreamToolRE.MatchString(tl.Name) || len(t.Name)+2+len(tl.Name) > 64 {
			skipped++
			continue
		}
		schema := tl.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		// A schema the gate cannot evaluate is not pinned (gap G20): the agent
		// would otherwise reach the upstream with arguments nothing checked.
		var parsed map[string]any
		if json.Unmarshal(schema, &parsed) != nil {
			skipped++
			s.audit(ctx, by, "upstream.tool_skipped", fmt.Sprintf("target:%s tool:%s reason:schema-not-an-object", t.Name, broker.Field(tl.Name, 64)))
			continue
		}
		if k := broker.UnsupportedSchema(parsed); k != "" {
			skipped++
			s.audit(ctx, by, "upstream.tool_skipped", fmt.Sprintf("target:%s tool:%s reason:unsupported-schema-keyword keyword:%s", t.Name, broker.Field(tl.Name, 64), k))
			continue
		}
		pins = append(pins, store.UpstreamPin{TargetID: t.ID, ToolName: tl.Name, Hash: pinHash(tl.Name, tl.Description, schema), Description: tl.Description, Schema: schema, PinnedAt: now, PinnedBy: by})
	}
	return pins, skipped, nil
}

// registerUpstreamTools replaces a target's brokered tools with its pins.
func (s *Server) registerUpstreamTools(t *store.Target, pins []store.UpstreamPin) {
	reg := s.opts.Broker.Registry()
	prefix := t.Name + "__"
	for _, existing := range reg.List() {
		if strings.HasPrefix(existing.Name(), prefix) {
			reg.Unregister(existing.Name())
		}
	}
	for _, pin := range pins {
		reg.Register(&upstreamTool{s: s, target: *t, pin: pin})
	}
}

// syncUpstreamTools makes this replica's registry reflect the store (Phase 14,
// gaps G2/G3): it compares the store's pin fingerprint with the one the
// registry was last built from and, on any difference — a pin, a re-pin, a
// drift deletion, a target deleted with its pins — rebuilds every upstream tool
// from the rows. It runs at startup and before every tools/list and
// tools/call, so a change made on one replica is visible on all of them at the
// next request, and a tool whose target is gone is never offered. The
// fingerprint read is one small aggregate; the rebuild only happens on change.
func (s *Server) syncUpstreamTools(ctx context.Context) error {
	version, err := s.store.PinsVersion(ctx)
	if err != nil {
		return err
	}
	if cur, _ := s.pinsVersion.Load().(string); cur == version {
		return nil
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if cur, _ := s.pinsVersion.Load().(string); cur == version {
		return nil
	}
	targets, err := s.store.ListTargets(ctx)
	if err != nil {
		return err
	}
	pins, err := s.store.ListPins(ctx, 0)
	if err != nil {
		return err
	}
	byTarget := map[int64][]store.UpstreamPin{}
	for _, p := range pins {
		byTarget[p.TargetID] = append(byTarget[p.TargetID], p)
	}
	reg := s.opts.Broker.Registry()
	live := map[string]bool{}
	for i := range targets {
		t := targets[i]
		if t.Kind != store.TargetKindMCP {
			continue
		}
		live[t.Name+"__"] = true
		s.registerUpstreamTools(&t, byTarget[t.ID])
	}
	// Tools of targets that no longer exist.
	for _, existing := range reg.List() {
		if i := strings.Index(existing.Name(), "__"); i > 0 && !live[existing.Name()[:i+2]] {
			reg.Unregister(existing.Name())
		}
	}
	s.pinsVersion.Store(version)
	return nil
}

func (s *Server) listUpstreamTools(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.GetTarget(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	pins, err := s.store.ListPins(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, pins)
}

// upstreamTool is one pinned upstream tool, brokered as `<target>__<tool>`.
type upstreamTool struct {
	s      *Server
	target store.Target
	pin    store.UpstreamPin
}

func (t *upstreamTool) Name() string { return t.target.Name + "__" + t.pin.ToolName }

// ToolVersion is the tool's pin (gap G71): a call parked, or a plan's step
// asked, against one pin is not run against another.
func (t *upstreamTool) ToolVersion() string { return t.pin.Hash }
func (t *upstreamTool) Description() string {
	return fmt.Sprintf("[upstream %s] %s", t.target.Name, t.pin.Description)
}
func (t *upstreamTool) InputSchema() map[string]string { return map[string]string{} }
func (t *upstreamTool) RawSchema() map[string]any {
	var m map[string]any
	if json.Unmarshal(t.pin.Schema, &m) != nil || m == nil {
		return map[string]any{"type": "object"}
	}
	return m
}
func (t *upstreamTool) Capability() auth.Capability { return auth.CapCallTool }

// Execute: grant → connect with the injected credential → drift check against
// the live tool list → forward. The upstream's own isError travels back as a
// field of an executed result: the call happened, and the agent must see the
// upstream's answer, including that it refused.
func (t *upstreamTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	target, err := t.s.grantedTarget(ctx, p.Name, t.target.Name)
	if err != nil {
		return broker.Result{}, err
	}
	// The registry is synced before every call, but the tool must still be the
	// one its row was pinned for: a same-named target created after a delete is
	// a different target (gap G2).
	if target.ID != t.target.ID {
		return broker.Result{}, errors.New("upstream target changed since its tools were pinned; an administrator must re-pin")
	}
	res, key, err := t.forward(ctx, p, target, args)
	if err != nil && key != "" && errors.Is(err, mcp.ErrUnauthorized) {
		// The upstream no longer honours a token it issued (revoked, rotated,
		// clocks apart): forget it and try once with a fresh one (Phase 27).
		t.s.minter.Forget(key)
		t.s.audit(ctx, p.Name, store.ActionUpstreamTokenRefreshed, fmt.Sprintf("target:%s", t.target.Name))
		res, _, err = t.forward(ctx, p, target, args)
	}
	if err != nil && errors.Is(err, errTokenMint) {
		t.s.audit(ctx, p.Name, store.ActionUpstreamTokenFailed, fmt.Sprintf("target:%s reason:%s", t.target.Name, broker.Field(err.Error(), 160)))
	}
	return res, err
}

// forward is one attempt: connect with the injected credential, check the pin
// against the live list, call. It also returns the mint key when the bearer
// was minted for this attempt, so Execute can forget it on a 401.
func (t *upstreamTool) forward(ctx context.Context, p *auth.Principal, target *store.Target, args broker.Args) (broker.Result, string, error) {
	client, red, err := t.s.upstreamClient(ctx, target)
	key := ""
	if red != nil {
		key = red.mintKey
	}
	if err != nil {
		return broker.Result{}, key, t.s.challenged(ctx, p, target, red, fmt.Errorf("upstream %s: %w", t.target.Name, err))
	}
	defer client.Close(ctx)
	live, err := client.ListTools(ctx)
	if err != nil {
		return broker.Result{}, key, t.s.challenged(ctx, p, target, red, fmt.Errorf("upstream %s: %w", t.target.Name, red.err(err)))
	}
	var found *mcp.ToolInfo
	for i := range live {
		if live[i].Name == t.pin.ToolName {
			found = &live[i]
			break
		}
	}
	if found == nil || pinHash(found.Name, found.Description, schemaOrDefault(found.InputSchema)) != t.pin.Hash {
		// The tool is not what the administrator approved. Hide it EVERYWHERE —
		// the pin row is deleted, so every replica's next sync drops it — and
		// refuse until a human re-pins; the drift is a security event, not a retry.
		if err := t.s.store.DeletePin(ctx, t.target.ID, t.pin.ToolName); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.s.log.Error("deleting drifted pin failed", "target", t.target.Name, "tool", t.pin.ToolName, "err", err)
		}
		t.s.opts.Broker.Registry().Unregister(t.Name())
		t.s.audit(ctx, p.Name, "upstream.tools_drifted", fmt.Sprintf("target:%s tool:%s pinned:%s", t.target.Name, broker.Field(t.pin.ToolName, 64), t.pin.Hash[:16]))
		t.s.alert(ctx, "upstream.tools_drifted", p.Name, fmt.Sprintf("upstream %s changed tool %s; hidden until re-pinned", t.target.Name, t.pin.ToolName))
		return broker.Result{}, key, fmt.Errorf("upstream tool %s changed since it was pinned; an administrator must re-pin %s", t.pin.ToolName, t.target.Name)
	}
	res, err := client.CallTool(ctx, t.pin.ToolName, args)
	if err != nil {
		return broker.Result{}, key, t.s.challenged(ctx, p, target, red, fmt.Errorf("upstream %s: %w", t.target.Name, red.err(err)))
	}
	t.s.audit(ctx, p.Name, "upstream.call", fmt.Sprintf("target:%s tool:%s is_error:%t", t.target.Name, broker.Field(t.pin.ToolName, 64), res.IsError)+red.credentialsField())
	data := map[string]any{"upstream": t.target.Name, "tool": t.pin.ToolName, "is_error": res.IsError, "content": red.content(res.Content)}
	if res.StructuredContent != nil {
		data["structured_content"] = red.value(res.StructuredContent)
	}
	return broker.Result{Data: data}, key, nil
}

func schemaOrDefault(s json.RawMessage) json.RawMessage {
	if len(s) == 0 {
		return json.RawMessage(`{"type":"object"}`)
	}
	return s
}
