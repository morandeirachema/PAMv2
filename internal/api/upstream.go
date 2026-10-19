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
	"strings"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/broker"
	"github.com/morandeirachema/pamvmcp/internal/mcp"
	"github.com/morandeirachema/pamvmcp/internal/store"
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

// upstreamClient opens a client to an mcp target with its vaulted credential
// injected. The plaintext is scoped to this function: it becomes a header on
// the client and is never returned.
func (s *Server) upstreamClient(ctx context.Context, t *store.Target) (*mcp.Client, error) {
	creds, err := s.store.ListCredentials(ctx, t.ID)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	hdr := http.Header{}
	for _, c := range creds {
		if c.Kind != store.CredBearer && c.Kind != store.CredHeader {
			continue
		}
		secret, err := s.vault.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(t.ID, c.ID))
		if err != nil {
			return nil, errors.New("credential cannot be opened")
		}
		if c.Kind == store.CredBearer {
			hdr.Set("Authorization", "Bearer "+secret)
		} else {
			hdr.Set(c.HeaderName, secret)
		}
	}
	client, err := mcp.NewClient(s.opts.Upstream, t.URL, hdr)
	if err != nil {
		return nil, err
	}
	if err := client.Initialize(ctx); err != nil {
		return nil, err
	}
	return client, nil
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
	p := principalFrom(r.Context())
	pins, skipped, err := s.discoverPins(r.Context(), t, p.Name)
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
func (s *Server) discoverPins(ctx context.Context, t *store.Target, by string) ([]store.UpstreamPin, int, error) {
	client, err := s.upstreamClient(ctx, t)
	if err != nil {
		return nil, 0, err
	}
	defer client.Close(ctx)
	tools, err := client.ListTools(ctx)
	if err != nil {
		return nil, 0, err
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

// loadUpstreamTools registers every stored pin at startup.
func (s *Server) loadUpstreamTools(ctx context.Context) error {
	targets, err := s.store.ListTargets(ctx)
	if err != nil {
		return err
	}
	for i := range targets {
		t := targets[i]
		if t.Kind != store.TargetKindMCP {
			continue
		}
		pins, err := s.store.ListPins(ctx, t.ID)
		if err != nil {
			return err
		}
		s.registerUpstreamTools(&t, pins)
	}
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
	if _, err := t.s.grantedTarget(ctx, p.Name, t.target.Name); err != nil {
		return broker.Result{}, err
	}
	client, err := t.s.upstreamClient(ctx, &t.target)
	if err != nil {
		return broker.Result{}, fmt.Errorf("upstream %s: %w", t.target.Name, err)
	}
	defer client.Close(ctx)
	live, err := client.ListTools(ctx)
	if err != nil {
		return broker.Result{}, fmt.Errorf("upstream %s: %w", t.target.Name, err)
	}
	var found *mcp.ToolInfo
	for i := range live {
		if live[i].Name == t.pin.ToolName {
			found = &live[i]
			break
		}
	}
	if found == nil || pinHash(found.Name, found.Description, schemaOrDefault(found.InputSchema)) != t.pin.Hash {
		// The tool is not what the administrator approved. Hide it and refuse
		// until a human re-pins; the drift is a security event, not a retry.
		t.s.opts.Broker.Registry().Unregister(t.Name())
		t.s.audit(ctx, p.Name, "upstream.tools_drifted", fmt.Sprintf("target:%s tool:%s pinned:%s", t.target.Name, broker.Field(t.pin.ToolName, 64), t.pin.Hash[:16]))
		t.s.alert(ctx, "upstream.tools_drifted", p.Name, fmt.Sprintf("upstream %s changed tool %s; hidden until re-pinned", t.target.Name, t.pin.ToolName))
		return broker.Result{}, fmt.Errorf("upstream tool %s changed since it was pinned; an administrator must re-pin %s", t.pin.ToolName, t.target.Name)
	}
	res, err := client.CallTool(ctx, t.pin.ToolName, args)
	if err != nil {
		return broker.Result{}, fmt.Errorf("upstream %s: %w", t.target.Name, err)
	}
	t.s.audit(ctx, p.Name, "upstream.call", fmt.Sprintf("target:%s tool:%s is_error:%t", t.target.Name, broker.Field(t.pin.ToolName, 64), res.IsError))
	data := map[string]any{"upstream": t.target.Name, "tool": t.pin.ToolName, "is_error": res.IsError, "content": res.Content}
	if res.StructuredContent != nil {
		data["structured_content"] = res.StructuredContent
	}
	return broker.Result{Data: data}, nil
}

func schemaOrDefault(s json.RawMessage) json.RawMessage {
	if len(s) == 0 {
		return json.RawMessage(`{"type":"object"}`)
	}
	return s
}
