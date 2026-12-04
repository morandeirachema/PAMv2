package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/review"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 25 — access reviews. Findings are computed from the inventory on every
// read (review.Findings), so there is no review to schedule and nothing to go
// stale; the only state is a reviewer's decision to keep a finding, which
// hides it for one period. Revoking applies the finding's own suggestion
// through the same paths the inventory uses, so the trail reads the same
// whether a human clicked the grant or the review.

// Review action names (primary trail, actor is the reviewer).
const (
	ActionReviewCertified = store.ActionReviewCertified
	ActionReviewRevoked   = store.ActionReviewRevoked
)

// Default periods when the operator sets none.
const (
	defaultReviewIdle    = 30 * 24 * time.Hour
	defaultReviewCredAge = 90 * 24 * time.Hour
	maxReviewNoteRunes   = 256
)

func (s *Server) reviewRoutes(m *http.ServeMux) {
	m.Handle("GET /api/reviews", s.authz(auth.CapReadAudit, s.listReviews))
	m.Handle("POST /api/reviews/{kind}/{id}/certify", s.authz(auth.CapManageAgents, s.certifyReview))
	m.Handle("POST /api/reviews/{kind}/{id}/revoke", s.authz(auth.CapManageAgents, s.revokeReview))
}

func (s *Server) reviewIdle() time.Duration {
	if s.opts.ReviewIdle <= 0 {
		return defaultReviewIdle
	}
	return s.opts.ReviewIdle
}

func (s *Server) reviewCredAge() time.Duration {
	if s.opts.ReviewCredAge <= 0 {
		return defaultReviewCredAge
	}
	return s.opts.ReviewCredAge
}

// reviewFindings computes every finding and splits off the certified ones.
func (s *Server) reviewFindings(ctx context.Context, now time.Time) (open, certified []review.Finding, err error) {
	all, err := review.FindingsWith(ctx, s.store, now, review.Periods{Idle: s.reviewIdle(), CredAge: s.reviewCredAge(), RotateAfter: s.opts.RotateAfter})
	if err != nil {
		return nil, nil, err
	}
	// Least privilege from the record (Phase 59). A period too large to read
	// leaves those two out rather than the whole review.
	usage, err := s.usageFindings(ctx, now)
	switch {
	case errors.Is(err, errActivityTooLarge):
		s.log.Warn("review: the period's chain is too large to read; no rule_unmatched or tool_unused findings", "err", err)
	case err != nil:
		return nil, nil, err
	}
	all = append(all, usage...)
	certs, err := s.store.ListCertifications(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	kept := make(map[string]bool, len(certs))
	for _, c := range certs {
		kept[c.Kind+":"+strconv.FormatInt(c.SubjectID, 10)] = true
	}
	for _, f := range all {
		if kept[f.Kind+":"+strconv.FormatInt(f.ID, 10)] {
			certified = append(certified, f)
		} else {
			open = append(open, f)
		}
	}
	if open == nil {
		open = []review.Finding{}
	}
	return open, certified, nil
}

func (s *Server) listReviews(w http.ResponseWriter, r *http.Request) {
	open, certified, err := s.reviewFindings(r.Context(), time.Now())
	if err != nil {
		s.log.Error("review failed", "err", err)
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"findings":  open,
		"certified": len(certified),
		"idle_days": int(s.reviewIdle().Hours() / 24),
		"cred_days": int(s.reviewCredAge().Hours() / 24),
		// Phase 36: the rotation period for rotatable passwords, 0 when unset.
		"rotate_days": int(s.opts.RotateAfter.Hours() / 24),
	})
}

// reviewTarget resolves the {kind}/{id} of a decision to the finding it names,
// among every current finding (certified ones included, so a kept finding can
// still be revoked). An unknown kind or a finding that no longer exists is 404:
// a decision on nothing is a stale screen, not an action.
func (s *Server) reviewTarget(w http.ResponseWriter, r *http.Request) (*review.Finding, bool) {
	kind := r.PathValue("kind")
	if !review.Known(kind) {
		writeError(w, http.StatusNotFound, "unknown finding kind")
		return nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid id")
		return nil, false
	}
	open, certified, err := s.reviewFindings(r.Context(), time.Now())
	if err != nil {
		s.log.Error("review failed", "err", err)
		writeError(w, http.StatusInternalServerError, "store error")
		return nil, false
	}
	for _, f := range append(open, certified...) {
		if f.Kind == kind && f.ID == id {
			return &f, true
		}
	}
	writeError(w, http.StatusNotFound, "no such finding")
	return nil, false
}

// certifyReview keeps the finding as it is for one review period.
func (s *Server) certifyReview(w http.ResponseWriter, r *http.Request) {
	f, ok := s.reviewTarget(w, r)
	if !ok {
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	in.Note = strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(in.Note) > maxReviewNoteRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("note must be at most %d characters", maxReviewNoteRunes))
		return
	}
	p := principalFrom(r.Context())
	now := time.Now().UTC()
	c := store.Certification{Kind: f.Kind, SubjectID: f.ID, By: p.Name, At: now, Until: now.Add(s.reviewIdle()), Note: in.Note}
	if err := s.store.PutCertification(r.Context(), &c); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	if err := s.mustAudit(r.Context(), p.Name, ActionReviewCertified, fmt.Sprintf("kind:%s id:%d subject:%s until:%s note:%s", f.Kind, f.ID, broker.Field(f.Subject, 80), c.Until.Format(time.RFC3339), broker.Field(in.Note, 64))); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the certification was saved but not recorded — certify again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "certification": c})
}

// revokeReview applies the finding's suggestion through the inventory's own
// paths: a grant is deleted as DELETE /api/grants/{id} deletes it, an agent is
// retired as POST /api/agents/{id}/retire retires it, a credential is deleted
// as DELETE /api/credentials/{id} deletes it, an unrotated password is rotated
// as POST /api/credentials/{id}/rotate rotates it (Phase 36). Findings that
// only a human can act on (a key with no expiry, a target nobody reaches)
// answer 409.
func (s *Server) revokeReview(w http.ResponseWriter, r *http.Request) {
	f, ok := s.reviewTarget(w, r)
	if !ok {
		return
	}
	p := principalFrom(r.Context())
	ctx := r.Context()
	var action string
	switch f.Kind {
	case review.KindGrantUnused, review.KindGrantStanding:
		detail := fmt.Sprintf("id:%d", f.ID)
		if grants, err := s.store.ListGrants(ctx, 0); err == nil {
			for _, g := range grants {
				if g.ID == f.ID {
					if t, err := s.store.GetTarget(ctx, g.TargetID); err == nil {
						detail = fmt.Sprintf("target:%s agent:%s id:%d", t.Name, g.Agent, f.ID)
					}
				}
			}
		}
		if err := s.store.DeleteGrant(ctx, f.ID); err != nil {
			writeError(w, storeStatus(err), "grant not found")
			return
		}
		s.audit(ctx, p.Name, "grant.delete", detail)
		action = "grant_deleted"
	case review.KindAgentIdle, review.KindAgentOrphaned:
		k, err := s.store.GetAgentKey(ctx, f.ID)
		if err != nil {
			writeError(w, storeStatus(err), "agent not found")
			return
		}
		if k.RetiredAt != nil {
			writeError(w, http.StatusConflict, "agent is already retired")
			return
		}
		if _, _, err := s.retireAgent(ctx, k, p.Name); err != nil {
			if errors.Is(err, errAuditUnavailable) {
				writeError(w, http.StatusServiceUnavailable, "audit unavailable; the agent was retired but not recorded — record it again")
				return
			}
			writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot retire agent"))
			return
		}
		action = "agent_retired"
	case review.KindCredentialOld:
		c, err := s.store.GetCredential(ctx, f.ID)
		if err != nil {
			writeError(w, storeStatus(err), "credential not found")
			return
		}
		if err := s.store.DeleteCredential(ctx, f.ID); err != nil {
			writeError(w, storeStatus(err), "cannot delete credential")
			return
		}
		s.audit(ctx, p.Name, "credential.delete", fmt.Sprintf("cred:%d target_id:%d user:%s", f.ID, c.TargetID, c.Username))
		action = "credential_deleted"
	case review.KindCredentialUnrotated:
		c, err := s.store.GetCredential(ctx, f.ID)
		if err != nil {
			writeError(w, storeStatus(err), "credential not found")
			return
		}
		t, err := s.store.GetTarget(ctx, c.TargetID)
		if err != nil {
			writeError(w, storeStatus(err), "target not found")
			return
		}
		if err := rotatable(t, c); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		// The rotation writes its own rows (started, then rotated or failed).
		if _, fail := s.rotateWithLease(ctx, p.Name, t, c); fail != nil {
			writeRotationFailure(w, fail)
			return
		}
		action = "credential_rotated"
	default:
		writeError(w, http.StatusConflict, "nothing to revoke; certify it, or act in the inventory")
		return
	}
	if err := s.mustAudit(ctx, p.Name, ActionReviewRevoked, fmt.Sprintf("kind:%s id:%d subject:%s action:%s", f.Kind, f.ID, broker.Field(f.Subject, 80), action)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the revocation was applied but not recorded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "action": action})
}
