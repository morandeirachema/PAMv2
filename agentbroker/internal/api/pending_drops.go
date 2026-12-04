package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 60 — a per-call SQL Server login is recorded before it is created
// and forgotten once it is dropped (tool_db.go). What is left behind, a drop
// that failed or a call that never came back, is dropped again here, as the
// credential's administrative login, until it is gone.

const (
	// pendingDropGrace: a row with no failure recorded belongs to a call
	// that may still be running; only past this age is its call presumed
	// gone (the execution ceiling is far shorter).
	pendingDropGrace = 15 * time.Minute
	// pendingDropRetry: how often one row is tried again.
	pendingDropRetry = 5 * time.Minute
	// pendingDropSay is the attempt whose failure the sweep records and
	// alerts (gap G72): the call alerted the first failure; a login the
	// sweep cannot drop either is said once more, for a human to drop.
	pendingDropSay = 3
)

// forgetPending deletes the record of a login that is gone.
func (s *Server) forgetPending(ctx context.Context, d *store.PendingDrop) {
	if err := s.store.DeletePendingDrop(ctx, d.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("a dropped login's record was not deleted; the sweep will find it gone", "login", d.Login, "err", err)
	}
}

// SweepPendingDrops drops again the per-call logins left behind, each row at
// most once per retry interval and by one replica at a time, and counts those
// it dropped (db.login_dropped). main runs it every minute.
func (s *Server) SweepPendingDrops(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.store.ListPendingDrops(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range rows {
		d := &rows[i]
		if d.LastError == "" && now.Sub(d.CreatedAt) < pendingDropGrace {
			continue // its call may still be running
		}
		if err := s.store.ClaimPendingDrop(ctx, d.ID, now, now.Add(-pendingDropRetry)); err != nil {
			continue // tried lately, by this replica or another, or gone
		}
		target, err := s.dropAgain(ctx, d)
		if err != nil {
			if err := s.store.NotePendingDropFailed(ctx, d.ID, err.Error()); err != nil {
				s.log.Error("pending drop not updated", "login", d.Login, "err", err)
			}
			s.log.Warn("left-behind login not dropped", "login", d.Login, "attempts", d.Attempts+1, "err", err)
			if d.Attempts+1 == pendingDropSay {
				detail := fmt.Sprintf("target:%s login:%s call:%s attempts:%d reason:%s", broker.Field(target, 64), d.Login, d.CallID, d.Attempts+1, broker.Field(err.Error(), 200))
				s.audit(ctx, "system", store.ActionDBRoleDropFailed, detail)
				s.alert(ctx, store.ActionDBRoleDropFailed, "system", detail+"; the sweep keeps trying")
			}
			continue
		}
		s.forgetPending(ctx, d)
		s.audit(ctx, "system", store.ActionDBLoginDropped, fmt.Sprintf("target:%s login:%s call:%s attempts:%d",
			broker.Field(target, 64), d.Login, d.CallID, d.Attempts+1))
		n++
	}
	return n, nil
}

// dropAgain drops a left-behind login as its credential's administrative
// login, and names the target.
func (s *Server) dropAgain(ctx context.Context, d *store.PendingDrop) (string, error) {
	t, err := s.store.GetTarget(ctx, d.TargetID)
	if err != nil {
		return "", errors.New("its target is gone: drop the login by hand")
	}
	c, err := s.store.GetCredential(ctx, d.CredentialID)
	if err != nil || c.TargetID != t.ID || c.Kind != store.CredEphemeralRole {
		return t.Name, errors.New("its credential is gone: drop the login by hand")
	}
	secret, err := s.vault.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(t.ID, c.ID))
	if err != nil {
		return t.Name, errors.New("its credential cannot be opened")
	}
	admin := mssqlexec.Leg{Host: t.Host, Port: t.Port, Database: t.Database, User: c.Username, Secret: secret, CA: []byte(t.CA), App: "pamvmcp sweep"}
	return t.Name, s.opts.MSSQL.DropLogin(ctx, mssqlexec.Ephemeral{Admin: admin, Template: c.Template, Login: d.Login})
}
