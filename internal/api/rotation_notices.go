package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/rotationnotice"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 26: a rotation tells who depends on it. An administrator
// subscribes an address to the rotations of one target, or of the targets a
// label selector matches; the store writes a notice with every rotation that
// a subscription covers; and one replica sends them, signed, again and again
// until each is delivered or given up on.
//
// Who subscribes is an administrator, and what address they may name is the
// operator's list (rotationnotice.CheckURL). A notice never carries a secret,
// so a subscription gives its address no way to read one: only the fact, the
// time and the cause. An agent cannot subscribe and is told nothing: these
// are a person's routes, and no tool of the agent broker reads them.

// rotationNoticeActor is the actor of the sender's rows.
const rotationNoticeActor = "system-rotation-notice"

const rotationNoticeLockKey = int64(0x70616d5f726e74) // "pam_rnt"

// rotationNoticeTimeout bounds one delivery. A receiver that fails is tried
// once a pass: its other notices due in the same pass are counted as failed
// with its error, without a wait, so a dead receiver costs one timeout and
// not one for each of its notices ahead of everybody else's (the review of
// 2026-12-16).
const rotationNoticeTimeout = 10 * time.Second

type rotationSubscriptionIn struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	TargetID *int64 `json:"target_id"`
	Selector string `json:"selector"`
}

// createRotationSubscription implements POST /api/rotation-subscriptions. It
// answers the shared secret once: the receiver verifies each notice with it,
// and only its sealed form is kept.
func (s *Server) createRotationSubscription(w http.ResponseWriter, r *http.Request) {
	if !principalFrom(r.Context()).IsAdmin() {
		s.audit(r.Context(), "authz.denied", "reason:rotation-subscription-needs-admin")
		writeError(w, http.StatusForbidden, "only an administrator subscribes an address to rotations")
		return
	}
	var in rotationSubscriptionIn
	if !readJSON(w, r, &in) {
		return
	}
	if !checkName(w, "name", in.Name) {
		return
	}
	if _, err := rotationnotice.CheckURL(in.URL, s.rotationSender.Hosts()); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	sub := store.RotationSubscription{Name: in.Name, URL: in.URL, CreatedBy: actorFrom(r.Context())}
	scope := ""
	switch {
	case (in.TargetID == nil) == (in.Selector == ""):
		writeError(w, http.StatusUnprocessableEntity, "name a target_id or a selector, one of the two")
		return
	case in.TargetID != nil:
		t, err := s.store.GetTarget(r.Context(), *in.TargetID)
		if err != nil {
			storeError(w, err)
			return
		}
		sub.TargetID, scope = in.TargetID, "target:"+t.Name
	default:
		sel, err := store.ParseLabelSelector(in.Selector)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "selector: "+err.Error())
			return
		}
		sub.Selector, scope = sel.String(), "selector:"+auditField(sel.String(), 128)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, http.StatusInternalServerError, "secret generation failed")
		return
	}
	secret := hex.EncodeToString(raw)
	if err := s.store.CreateRotationSubscription(r.Context(), &sub); err != nil {
		storeError(w, err)
		return
	}
	// Sealed under the row's id, so after the row is made, as a credential is.
	enc, err := s.vault.Encrypt(r.Context(), secret, store.RotationSubscriptionAAD(sub.ID))
	if err == nil {
		err = s.store.SetRotationSubscriptionSecret(r.Context(), sub.ID, enc)
	}
	if err != nil {
		_ = s.store.DeleteRotationSubscription(r.Context(), sub.ID)
		writeError(w, http.StatusInternalServerError, "the subscription's secret could not be sealed")
		return
	}
	s.audit(r.Context(), "rotation.subscription_create", fmt.Sprintf("name:%s url:%s %s", sub.Name, auditField(sub.URL, 256), scope))
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": sub.ID, "name": sub.Name, "url": sub.URL, "target_id": sub.TargetID, "selector": sub.Selector, "secret": secret,
		"note": "Give this secret to the receiver; it is shown once. Each notice carries " + alert.SignatureHeader +
			": sha256=<hex HMAC-SHA256(secret, body)>.",
	})
}

// deleteRotationSubscription implements DELETE /api/rotation-subscriptions/{id}.
// The notices still owed to it go with it, and are not sent.
func (s *Server) deleteRotationSubscription(w http.ResponseWriter, r *http.Request) {
	if !principalFrom(r.Context()).IsAdmin() {
		s.audit(r.Context(), "authz.denied", "reason:rotation-subscription-needs-admin")
		writeError(w, http.StatusForbidden, "only an administrator removes a subscription to rotations")
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	sub, err := s.store.GetRotationSubscription(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if err := s.store.DeleteRotationSubscription(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "rotation.subscription_delete", fmt.Sprintf("name:%s url:%s", sub.Name, auditField(sub.URL, 256)))
	w.WriteHeader(http.StatusNoContent)
}

// listRotationNotices implements GET /api/rotation-notices: the newest
// notices first, with what became of each.
func (s *Server) listRotationNotices(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusUnprocessableEntity, "limit must be between 1 and 1000")
			return
		}
		limit = n
	}
	notices, err := s.store.ListRotationNotices(r.Context(), limit)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, notices)
}

// RunRotationNoticeWorker sends the notices that are due, now and then every
// interval, until ctx is cancelled, on one replica at a time. A deployment
// with no subscription has no notice, and each pass is one read of an empty
// index.
func (s *Server) RunRotationNoticeWorker(ctx context.Context, interval time.Duration) {
	if s.rotationSender == nil || interval <= 0 {
		return
	}
	pass := func() {
		if _, err := s.store.WithLeaderLock(systemContext(ctx), rotationNoticeLockKey, func(c context.Context) error {
			s.sendRotationNotices(c, time.Now())
			return nil
		}); err != nil {
			s.log.Warn("rotation notices did not run", "err", err)
		}
	}
	pass()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass()
		}
	}
}

// sendRotationNotices tries each notice that is due at now, once, and says
// how many were delivered and how many were not. A delivery and a giving up
// are each a row of the trail; a failure in between is the notice's own
// record (its attempts, its next attempt, its last error), not a row an
// unreachable receiver could fill the trail with.
func (s *Server) sendRotationNotices(ctx context.Context, now time.Time) (delivered, failed int) {
	due, err := s.store.DueRotationNotices(ctx, now, 200)
	if err != nil {
		s.log.Warn("rotation notices could not be read", "err", err)
		return 0, 0
	}
	subs := map[int64]*store.RotationSubscription{}
	down := map[int64]error{} // subscriptions whose receiver failed in this pass
	for i := range due {
		n := due[i]
		sub, ok := subs[n.SubscriptionID]
		if !ok {
			if sub, err = s.store.GetRotationSubscription(ctx, n.SubscriptionID); err != nil {
				if !errors.Is(err, store.ErrNotFound) {
					s.log.Warn("a rotation notice's subscription could not be read", "notice", n.ID, "err", err)
				}
				continue // deleted since: its notices went with it
			}
			subs[n.SubscriptionID] = sub
		}
		n.Attempts++
		err, wasDown := down[sub.ID]
		if !wasDown {
			if err = s.sendRotationNotice(ctx, sub, n); err != nil {
				down[sub.ID] = err
			}
		}
		at := now.UTC()
		where := fmt.Sprintf("subscription:%s notice:%d credential:%d target:%s attempts:%d", sub.Name, n.ID, n.CredentialID, n.Target, n.Attempts)
		switch {
		case err == nil:
			n.DeliveredAt, n.LastError = &at, ""
			delivered++
		case now.Sub(n.RotatedAt) >= rotationnotice.GiveUpAfter:
			n.GaveUpAt, n.LastError = &at, auditfmtBound(err.Error(), 300)
			failed++
		default:
			n.NextAttempt, n.LastError = now.Add(rotationnotice.Backoff(n.Attempts)), auditfmtBound(err.Error(), 300)
			failed++
		}
		if serr := s.store.SaveRotationNoticeAttempt(ctx, &n); serr != nil {
			s.log.Warn("a rotation notice's attempt could not be recorded", "notice", n.ID, "err", serr)
			continue
		}
		switch {
		case n.DeliveredAt != nil:
			_ = s.auditAs(ctx, rotationNoticeActor, "rotation.notice_delivered", where)
		case n.GaveUpAt != nil:
			detail := where + " reason:" + auditField(n.LastError, 200)
			_ = s.auditAs(ctx, rotationNoticeActor, "rotation.notice_gave_up", detail)
			s.alerter.Notify(ctx, alert.Event{Type: "rotation.notice_gave_up", Actor: rotationNoticeActor, Detail: detail, Time: now})
		}
	}
	return delivered, failed
}

// sendRotationNotice opens the subscription's shared secret and sends n.
func (s *Server) sendRotationNotice(ctx context.Context, sub *store.RotationSubscription, n store.RotationNotice) error {
	secret, err := s.vault.Decrypt(ctx, sub.SecretEnc, store.RotationSubscriptionAAD(sub.ID))
	if err != nil {
		return errors.New("the subscription's secret could not be opened")
	}
	sctx, cancel := context.WithTimeout(ctx, rotationNoticeTimeout)
	defer cancel()
	return s.rotationSender.Send(sctx, sub.URL, []byte(secret), rotationnotice.Body{
		NoticeID: n.ID, CredentialID: n.CredentialID, TargetID: n.TargetID, Target: n.Target, Account: n.Username,
		SharedAccount: n.SharedAccount, RotatedAt: n.RotatedAt.UTC(), Cause: n.Cause, Attempt: n.Attempts,
	})
}

// auditfmtBound is s cut to limit bytes, for an error kept on a notice.
func auditfmtBound(s string, limit int) string {
	if len(s) > limit {
		return s[:limit]
	}
	return s
}
