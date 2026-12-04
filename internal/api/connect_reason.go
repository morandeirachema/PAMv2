package api

// connect_reason.go is the API server's half of Phase 301. The session
// proxies hold a session to its justification in their shared gate; the
// sessions the API server hosts or opens itself — a REST WinRM run, a
// Kubernetes operation, a desktop in the portal, the browser terminal, an
// agent's exec — are held to the same rule here, by the same two functions
// (store.EffectiveConnectReason, store.CleanConnectReason), so a target that
// requires a reason cannot be reached around the gate through another door.
//
// What it does NOT cover, on purpose: revealing or checking out a credential.
// Those hand over a secret; they do not open a session, and checkout takes a
// reason of its own.

import (
	"context"
	"fmt"
	"net/http"

	"github.com/morandeirachema/pamv2/internal/store"
)

// connectReasonHeader carries the justification on a REST path that opens a
// session. A header, like the session-MFA ticket, so no request body changes
// shape. The desktop viewer and the browser terminal open a WebSocket from a
// browser, which cannot set headers, and send it as the `reason` query
// parameter instead.
const connectReasonHeader = "X-PAM-Reason"

// reasonJustificationRequired is the audit reason for a refusal here — the
// same token the session proxies write.
const reasonJustificationRequired = "justification-required"

// connectReasonRequired reports whether a session to target, opened by the
// caller in ctx, must begin with a justification. Break-glass is not held to
// one, as on the proxies.
func (s *Server) connectReasonRequired(ctx context.Context, target *store.Target) bool {
	return store.EffectiveConnectReason(target, s.requireConnectReason) && !principalFrom(ctx).BreakGlass
}

// connectReasonGate is the justification gate for an API path that opens a
// session to target. raw is what the caller sent. It returns the reason as it
// will be recorded ("" when none was given and none is needed) and whether
// the path may continue; on a refusal it has audited under the path's own
// denial action and written the response.
func (s *Server) connectReasonGate(w http.ResponseWriter, r *http.Request, target *store.Target, deniedAction, raw string) (string, bool) {
	reason, err := store.CleanConnectReason(raw)
	if err == nil {
		return reason, true
	}
	if !s.connectReasonRequired(r.Context(), target) {
		return "", true // none needed; a too-short one is simply not recorded
	}
	s.audit(r.Context(), deniedAction, "target:"+target.Name+" reason:"+reasonJustificationRequired)
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": fmt.Sprintf("this target requires a justification of %d to %d characters: send it in the %s header (the viewer and the terminal take a `reason` query parameter)",
			store.ConnectReasonMin, store.ConnectReasonMax, connectReasonHeader),
		"reason":          reasonJustificationRequired,
		"reason_required": true,
	})
	return "", false
}

// noteConnectReason writes the justification to the trail under the
// session's own context, so the row carries the session id (Phase 300) and a
// recording's summary lists it with the rest of the session. The proxies put
// the reason on their session.start row; an API-hosted session has no single
// start row shared by every kind, so it gets a row of its own.
func (s *Server) noteConnectReason(ctx context.Context, target *store.Target, path, reason string) {
	if reason == "" {
		return
	}
	s.audit(ctx, "session.reason", fmt.Sprintf("target:%s path:%s reason:%s", target.Name, path, auditField(reason, store.ConnectReasonMax)))
}
