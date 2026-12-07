package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/evidence"
)

// Phase 43 — evidence packs and posture. An export gathers a period of the
// record into one file signed by the head signer, which `pam-server
// -verify-export` checks offline; the posture report counts what the
// inventory holds right now.

// maxExportRows bounds the chain rows and the trail rows of one pack each; a
// period holding more is refused, to be asked for in shorter periods.
const maxExportRows = 50000

// exportPage is how many rows a period scan reads per store round trip.
const exportPage = 1000

// errTooManyRows is a period over maxExportRows.
var errTooManyRows = errors.New("too many rows")

var argsDigestRE = regexp.MustCompile(`\bargs_sha256:([0-9a-f]{64})\b`)

// evidenceRoutes need the chain, so they exist with the broker.
func (s *Server) evidenceRoutes() {
	s.mux.Handle("GET /api/audit/export", s.authz(auth.CapReadAudit, s.exportEvidence))
}

// postureRoutes read the inventory alone, on every instance.
func (s *Server) postureRoutes(m *http.ServeMux) {
	m.Handle("GET /api/posture", s.authz(auth.CapReadAudit, s.getPosture))
}

// exportEvidence is GET /api/audit/export?from=&to=: the period [from, to)
// as an evidence pack. to defaults to now and never passes it, so the pack's
// period ends no later than the moment it was produced.
func (s *Server) exportEvidence(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	now := time.Now().UTC()
	from, err := time.Parse(time.RFC3339, r.URL.Query().Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "from must be an RFC 3339 time")
		return
	}
	to := now
	if v := r.URL.Query().Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			writeError(w, http.StatusBadRequest, "to must be an RFC 3339 time")
			return
		}
		if to.After(now) {
			to = now
		}
	}
	from, to = from.UTC(), to.UTC()
	if !from.Before(to) {
		writeError(w, http.StatusBadRequest, "from must be before to (and before now)")
		return
	}
	// The signer the lineage names now, as for a head (Phase 29).
	lineage, err := s.signers.Sync(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	chain := s.opts.Broker.Chain()
	verified, err := chain.Verify(ctx, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chain unreadable")
		return
	}
	if s.opts.ChainBefore != nil {
		// The chain this program kept until its trail joined the one trail
		// (PAMv2's Phase 6): a period across the join carries rows of both,
		// and the export vouches for both.
		before, err := s.opts.ChainBefore.Verify(ctx, 0)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "chain unreadable")
			return
		}
		verified.Count += before.Count
		if !before.OK {
			verified.OK = false
			if verified.BrokeAtID == 0 {
				verified.BrokeAtID = before.BrokeAtID
			}
		}
	}
	rows, err := s.chainPeriod(ctx, from, to)
	if errors.Is(err, errTooManyRows) {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the period holds more than %d chain rows; export it in shorter periods", maxExportRows))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chain unreadable")
		return
	}
	trail, err := s.trailPeriod(ctx, from, to)
	if errors.Is(err, errTooManyRows) {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the period holds more than %d trail rows; export it in shorter periods", maxExportRows))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	args, missing, err := s.periodArguments(ctx, rows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	head, err := chain.Head(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chain unreadable")
		return
	}
	posture, err := s.posture(ctx, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	body := evidence.Body{GeneratedAt: now, GeneratedBy: p.Name, Version: s.opts.Version, From: from, To: to,
		Chain: evidence.Chain{Rows: rows, Verified: verified}, Arguments: args, ArgumentsMissing: missing,
		Trail: evidence.Trail{Rows: evidence.TrailRows(trail)}, Head: head, Lineage: lineage, Posture: posture}
	var kid string
	file, digest, err := evidence.Seal(body, func(b []byte) (string, string) {
		k, sig := chain.SignEvidence(b)
		kid = k
		return k, sig
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encoding error")
		return
	}
	// The signer may have been rotated by another replica since the lineage
	// was read: a pack whose signer is not the lineage's last would not verify.
	if want := lineage[len(lineage)-1].KID; kid != want || head.KID != want {
		writeError(w, http.StatusConflict, "the signer changed while exporting; retry")
		return
	}
	var first, last int64
	if len(rows) > 0 {
		first, last = rows[0].ID, rows[len(rows)-1].ID
	}
	// A pack nobody can account for must not leave: the trail names who took
	// it, the period, and the digest that matches the file to this row.
	detail := fmt.Sprintf("from:%s to:%s chain_rows:%d first_id:%d last_id:%d trail_rows:%d arguments:%d arguments_missing:%d kid:%s sha256:%s",
		from.Format(time.RFC3339), to.Format(time.RFC3339), len(rows), first, last, len(trail), len(args), len(missing), kid, digest)
	if err := s.mustAudit(ctx, p.Name, store.ActionAuditExport, detail); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; nothing exported")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pamvmcp-evidence-%s-%s.json"`, from.Format("20060102T150405Z"), to.Format("20060102T150405Z")))
	w.Header().Set("X-Evidence-SHA256", digest)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(file)
}

// chainPeriod returns the chain rows of [from, to): from the first row (by
// id) stamped at or after from, up to the first stamped at or after to. Rows
// are contiguous by id even when replicas' clocks disagree, and two packs whose
// periods meet partition the chain exactly: the second starts on the row the
// first stopped before.
func (s *Server) chainPeriod(ctx context.Context, from, to time.Time) ([]evidence.ChainRow, error) {
	out := []evidence.ChainRow{}
	started := false
	for after := int64(0); ; {
		evs, err := s.store.ListChainAfter(ctx, after, exportPage)
		if err != nil {
			return nil, err
		}
		for _, ev := range evs {
			after = ev.ID
			if !started {
				if ev.TS.Before(from) {
					continue
				}
				started = true
			}
			if !ev.TS.Before(to) {
				return out, nil
			}
			if len(out) == maxExportRows {
				return nil, errTooManyRows
			}
			out = append(out, evidence.RowOf(ev))
		}
		if len(evs) < exportPage {
			return out, nil
		}
	}
}

// trailPeriod is chainPeriod's rule over the primary trail.
func (s *Server) trailPeriod(ctx context.Context, from, to time.Time) ([]store.AuditEvent, error) {
	out := []store.AuditEvent{}
	started := false
	for after := int64(0); ; {
		evs, err := s.store.ListAuditAfter(ctx, after, store.MaxAuditPage)
		if err != nil {
			return nil, err
		}
		for _, ev := range evs {
			after = ev.ID
			if !started {
				if ev.TS.Before(from) {
					continue
				}
				started = true
			}
			if !ev.TS.Before(to) {
				return out, nil
			}
			if len(out) == maxExportRows {
				return nil, errTooManyRows
			}
			out = append(out, ev)
		}
		if len(evs) == 0 {
			return out, nil
		}
	}
}

// periodArguments resolves every digest the rows name to the canonical
// arguments, as GET /api/runs/args does; a digest the store cannot resolve is
// listed as missing. Arguments stored under a digest they do not hash to are
// carried as stored: the verifier is the one to say so.
func (s *Server) periodArguments(ctx context.Context, rows []evidence.ChainRow) (map[string]json.RawMessage, []string, error) {
	args := map[string]json.RawMessage{}
	var missing []string
	for _, row := range rows {
		for _, m := range argsDigestRE.FindAllStringSubmatch(row.Detail, -1) {
			h := m[1]
			if _, done := args[h]; done || containsString(missing, h) {
				continue
			}
			raw, err := s.store.GetCallArgs(ctx, h)
			if errors.Is(err, store.ErrNotFound) {
				missing = append(missing, h)
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			var obj map[string]any
			if json.Unmarshal(raw, &obj) != nil {
				missing = append(missing, h)
				continue
			}
			canon, _ := json.Marshal(obj)
			args[h] = canon
		}
	}
	return args, missing, nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// getPosture is GET /api/posture.
func (s *Server) getPosture(w http.ResponseWriter, r *http.Request) {
	p, err := s.posture(r.Context(), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// posture counts the inventory at now: agents by status, standing grants
// against time-bound ones, the review's coverage, targets by kind.
func (s *Server) posture(ctx context.Context, now time.Time) (evidence.Posture, error) {
	out := evidence.Posture{At: now, Targets: map[string]int{}}
	keys, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return out, err
	}
	env := make(map[string]string, len(keys))
	for _, k := range keys {
		env[k.Name] = k.Environment
		out.Agents.Total++
		switch k.Status(now) {
		case store.AgentActive:
			out.Agents.Active++
			if k.Issuer != "" {
				out.Agents.WorkloadBound++
			} else if k.ExpiresAt == nil {
				out.Agents.KeysWithoutExpiry++
			}
		case store.AgentSuspended:
			out.Agents.Suspended++
		case store.AgentRetired:
			out.Agents.Retired++
		}
	}
	grants, err := s.store.ListGrants(ctx, 0)
	if err != nil {
		return out, err
	}
	out.Grants.StandingByEnvironment = map[string]int{}
	for _, g := range grants {
		if !g.Live(now) {
			out.Grants.Lapsed++
			continue
		}
		out.Grants.Live++
		if g.ExpiresAt == nil {
			out.Grants.Standing++
			out.Grants.StandingByEnvironment[env[g.Agent]]++
		} else {
			out.Grants.TimeBound++
		}
	}
	if out.Grants.Live > 0 {
		out.Grants.StandingShare = float64(out.Grants.Standing) / float64(out.Grants.Live)
	}
	open, certified, err := s.reviewFindings(ctx, now)
	if err != nil {
		return out, err
	}
	out.Reviews.Open, out.Reviews.Certified = len(open), len(certified)
	out.Reviews.ByKind = map[string]evidence.ReviewCount{}
	for _, f := range open {
		c := out.Reviews.ByKind[f.Kind]
		c.Open++
		out.Reviews.ByKind[f.Kind] = c
	}
	for _, f := range certified {
		c := out.Reviews.ByKind[f.Kind]
		c.Certified++
		out.Reviews.ByKind[f.Kind] = c
	}
	out.Reviews.Coverage = 1
	if n := len(open) + len(certified); n > 0 {
		out.Reviews.Coverage = float64(len(certified)) / float64(n)
	}
	targets, err := s.store.ListTargets(ctx)
	if err != nil {
		return out, err
	}
	for _, t := range targets {
		out.Targets[t.Kind]++
		if t.Disabled() {
			out.TargetsDisabled++
		}
	}
	return out, nil
}
