// Package trail makes the agent broker's audit trail the server's one trail
// in pam-server (PAMv2's Phase 6, step 3b). Its primary rows and its chain's
// are rows of the server's audit_events from the join on, written through
// the server's store and chained by the one trail's chain; its own two tables
// stay as they were at the join, verifiable, and no row is added to them.
// Every reader reads both: its own rows, then the one trail from the joining
// row on.
//
// The joining row (store.TrailJoinedAction on the server's side) is written
// once, at the first start of the agent broker in pam-server. It names the
// last row of the agent broker's own primary table and the head of its own
// chain, signed by the trail's signer. Before it is written, the trail's ids
// are lifted above every id of both own tables, so that the ids its readers
// see are one rising sequence and a cursor into it (the SIEM stream's, an
// export's, a page's after=) means one place.
package trail

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// Join is where the agent broker's trail joined the one trail.
type Join struct {
	// ID is the joining row's id in the one trail.
	ID int64
	// AuditBefore is the last id of the agent broker's own primary rows, and
	// ChainBefore the last of its own chain's (0 when it had none).
	AuditBefore, ChainBefore int64
	// ChainHead is the HMAC of its own chain's last row (nil when it had none).
	ChainHead []byte
}

// joinLockKey serializes the join across replicas ("pam_tjn").
const joinLockKey = int64(0x70616d5f746a6e)

// Open finds where the agent broker's trail joined the one trail c chains in
// srv, or joins it now: the trail's ids lifted above own's, then the joining
// row, which names own's last primary row and own's chain head, signed by c's
// signer. joined reports whether this call wrote the row. One replica joins
// at a time; the others wait for its row.
func Open(ctx context.Context, own store.Store, srv serverstore.Store, c *auditchain.Chain) (j Join, joined bool, err error) {
	for attempt := 0; ; attempt++ {
		if j, ok, err := find(ctx, srv); err != nil || ok {
			return j, false, err
		}
		ran, err := srv.WithLeaderLock(ctx, joinLockKey, func(ctx context.Context) error {
			if _, ok, err := find(ctx, srv); err != nil || ok {
				return err
			}
			j, err = join(ctx, own, srv, c)
			joined = err == nil
			return err
		})
		if err != nil {
			return Join{}, false, err
		}
		if ran {
			if joined {
				return j, true, nil
			}
			continue // another replica joined between the two reads
		}
		if attempt >= 50 {
			return Join{}, false, errors.New("trail: another replica holds the join and has not written it")
		}
		select {
		case <-ctx.Done():
			return Join{}, false, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func join(ctx context.Context, own store.Store, srv serverstore.Store, c *auditchain.Chain) (Join, error) {
	var j Join
	last, err := own.ListAudit(ctx, 1)
	if err != nil {
		return j, err
	}
	if len(last) > 0 {
		j.AuditBefore = last[0].ID
	}
	head, err := c.HeadOf(ctx, own)
	if err != nil {
		return j, err
	}
	j.ChainBefore = head.LastID
	if j.ChainHead, err = hex.DecodeString(head.Head); err != nil {
		return j, err
	}
	if err := srv.ReserveAuditIDs(ctx, max(j.AuditBefore, j.ChainBefore)); err != nil {
		return j, fmt.Errorf("trail: lifting the trail's ids: %w", err)
	}
	row, err := c.Append(ctx, auditchain.Event{Actor: "system", Action: serverstore.TrailJoinedAction,
		Detail: fmt.Sprintf("broker_audit_before:%d %s kid:%s sig:%s", j.AuditBefore, auditchain.JoinField(j.ChainBefore, j.ChainHead), head.KID, head.Sig)})
	if err != nil {
		return j, err
	}
	j.ID = row.ID
	return j, nil
}

// find reads the joining row, the first if a race left two.
func find(ctx context.Context, srv serverstore.Store) (Join, bool, error) {
	rows, err := srv.FindChain(ctx, serverstore.ChainQuery{Action: serverstore.TrailJoinedAction, Contains: []string{"broker_audit_before:"}, Limit: 16})
	if err != nil || len(rows) == 0 {
		return Join{}, false, err
	}
	first := rows[len(rows)-1]
	j, err := parse(first)
	return j, err == nil, err
}

// parse reads a joining row's detail.
func parse(ev auditchain.Event) (Join, error) {
	j := Join{ID: ev.ID}
	var audit, chain bool
	for _, f := range strings.Fields(ev.Detail) {
		k, v, _ := strings.Cut(f, ":")
		switch k {
		case "broker_audit_before":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return j, fmt.Errorf("trail: the joining row %d: %w", ev.ID, err)
			}
			j.AuditBefore, audit = n, true
		case "broker_chain_before":
			id, h, _ := strings.Cut(v, ":")
			n, err := strconv.ParseInt(id, 10, 64)
			if err != nil {
				return j, fmt.Errorf("trail: the joining row %d: %w", ev.ID, err)
			}
			if j.ChainHead, err = hex.DecodeString(h); err != nil {
				return j, fmt.Errorf("trail: the joining row %d: %w", ev.ID, err)
			}
			j.ChainBefore, chain = n, true
		}
	}
	if !audit || !chain {
		return j, fmt.Errorf("trail: the joining row %d does not name both heads", ev.ID)
	}
	return j, nil
}

// Store is the agent broker's store with its trail the one trail: every audit
// and chain method of store.Store goes to the server's store from the join
// on, and reads own's rows before it.
type Store struct {
	store.Store
	srv  serverstore.Store
	join Join

	mu       sync.Mutex
	ownRuns  []store.RunSummary // own's runs, newest first, read once: own is frozen
	ownIndex map[string]bool
}

// Over makes own's trail the one trail srv holds, joined at j.
func Over(own store.Store, srv serverstore.Store, j Join) *Store {
	return &Store{Store: own, srv: srv, join: j}
}

// Join is where the trail joined.
func (s *Store) Join() Join { return s.join }

// Own is the agent broker's own store, whose trail stopped at the join.
func (s *Store) Own() store.Store { return s.Store }

// fromJoin is the first trail id a reader that starts at after reads.
func (s *Store) fromJoin(after int64) int64 { return max(after, s.join.ID-1) }

func primary(e serverstore.AuditEvent) store.AuditEvent {
	return store.AuditEvent{ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action, Detail: e.Detail}
}

// AppendAudit writes a primary row into the one trail, chained.
func (s *Store) AppendAudit(ctx context.Context, ev *store.AuditEvent) error {
	e := serverstore.AuditEvent{Actor: ev.Actor, Action: ev.Action, Detail: ev.Detail}
	if err := s.srv.AppendAudit(ctx, &e); err != nil {
		return err
	}
	ev.ID, ev.TS = e.ID, e.TS
	return nil
}

// ListAudit returns the newest rows: the trail's from the join on, then own's.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]store.AuditEvent, error) {
	limit = store.ClampAuditLimit(limit)
	rows, err := s.srv.ListAudit(ctx, limit)
	if err != nil {
		return nil, err
	}
	out := make([]store.AuditEvent, 0, limit)
	for _, e := range rows {
		if e.ID >= s.join.ID {
			out = append(out, primary(e))
		}
	}
	if len(out) < limit {
		older, err := s.Store.ListAudit(ctx, limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, older...)
	}
	return out, nil
}

// FindAudit returns the primary rows q finds, newest first: the trail's from
// the join on, then own's (PAMv2's Phase 36). What the server wrote for an
// agent's call, ssh.exec among it, is the trail's too, so it is found here.
func (s *Store) FindAudit(ctx context.Context, q store.ChainQuery) ([]store.AuditEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	out := []store.AuditEvent{}
	if q.SessionID != "" {
		return out, nil
	}
	rows, err := s.srv.FindChain(ctx, serverstore.ChainQuery{Action: q.Action, Actor: q.Actor,
		Since: q.Since, Before: q.Before, Contains: q.Contains, Limit: limit})
	if err != nil {
		return nil, err
	}
	for _, e := range rows {
		if e.ID >= s.join.ID {
			out = append(out, store.AuditEvent{ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action, Detail: e.Detail})
		}
	}
	if len(out) < limit {
		q.Limit = limit - len(out)
		own, err := s.Store.FindAudit(ctx, q)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
	}
	return out, nil
}

// ListAuditAfter reads forward from a cursor: own's rows, then the trail's
// from the join on.
func (s *Store) ListAuditAfter(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	limit = store.ClampAuditLimit(limit)
	out := []store.AuditEvent{}
	if after < s.join.AuditBefore {
		own, err := s.Store.ListAuditAfter(ctx, after, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
		if len(own) == limit {
			return out, nil
		}
		if len(own) > 0 {
			after = own[len(own)-1].ID
		}
		// Short of a page and short of own's end: a row may still be
		// settling (the next page starts in own), or own has nothing more
		// after the cursor (rows pruned), and the trail is next.
		if after < s.join.AuditBefore {
			rest, _, err := s.Store.AuditBacklog(ctx, after, 1)
			if err != nil {
				return nil, err
			}
			if rest > 0 {
				return out, nil
			}
		}
	}
	rows, err := s.srv.AuditSince(ctx, s.fromJoin(after), limit-len(out))
	if err != nil {
		return nil, err
	}
	for _, e := range rows {
		out = append(out, primary(e))
	}
	return out, nil
}

// AuditBacklog counts the rows after a cursor, up to max, in own and the
// trail, and reads the highest id, the trail's.
func (s *Store) AuditBacklog(ctx context.Context, after int64, max int) (int, int64, error) {
	n := 0
	if after < s.join.AuditBefore {
		own, _, err := s.Store.AuditBacklog(ctx, after, max)
		if err != nil {
			return 0, 0, err
		}
		n = own
	}
	rows, head, err := s.srv.AuditBacklog(ctx, s.fromJoin(after), max-min(n, max))
	if err != nil {
		return 0, 0, err
	}
	return n + rows, head, nil
}

// CountAuditActions counts an actor's rows of the actions since a time, in
// own and the trail.
func (s *Store) CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	own, err := s.Store.CountAuditActions(ctx, actor, actions, since)
	if err != nil {
		return 0, err
	}
	trail, err := s.srv.CountAuditActions(ctx, actor, actions, since)
	return own + trail, err
}

// AppendChainLinked appends to the one trail.
func (s *Store) AppendChainLinked(ctx context.Context, link func(head *store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	return s.srv.AppendChainLinked(ctx, link)
}

// GetChainHead is the one trail's head.
func (s *Store) GetChainHead(ctx context.Context) (*store.ChainEvent, error) {
	return s.srv.GetChainHead(ctx)
}

// ListChain returns own's chain, then the trail from the join on, oldest
// first, at most limit (0 is all).
func (s *Store) ListChain(ctx context.Context, limit int) ([]store.ChainEvent, error) {
	return s.ListChainAfter(ctx, 0, limit)
}

// ListChainAfter reads the chain forward from a cursor: own's rows, then the
// trail's from the join on.
func (s *Store) ListChainAfter(ctx context.Context, after int64, limit int) ([]store.ChainEvent, error) {
	out := []store.ChainEvent{}
	if after < s.join.ChainBefore {
		own, err := s.Store.ListChainAfter(ctx, after, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
		if limit > 0 && len(out) >= limit {
			return out, nil
		}
		if len(own) > 0 {
			after = own[len(own)-1].ID
		}
	}
	rest := 0
	if limit > 0 {
		rest = limit - len(out)
	}
	rows, err := s.srv.ListChainAfter(ctx, s.fromJoin(after), rest)
	if err != nil {
		return nil, err
	}
	return append(out, rows...), nil
}

// ListChainBetween reads the rows stamped in a window from a cursor: own's,
// then the trail's from the join on.
func (s *Store) ListChainBetween(ctx context.Context, since, until time.Time, after int64, limit int) ([]store.ChainEvent, error) {
	out := []store.ChainEvent{}
	if after < s.join.ChainBefore {
		own, err := s.Store.ListChainBetween(ctx, since, until, after, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
		if limit > 0 && len(out) >= limit {
			return out, nil
		}
		after = s.join.ChainBefore
	}
	rest := 0
	if limit > 0 {
		rest = limit - len(out)
	}
	rows, err := s.srv.ListChainBetween(ctx, since, until, s.fromJoin(after), rest)
	if err != nil {
		return nil, err
	}
	return append(out, rows...), nil
}

// ListChainBySession returns one run's rows: own's, then the trail's.
func (s *Store) ListChainBySession(ctx context.Context, sessionID string) ([]store.ChainEvent, error) {
	own, err := s.Store.ListChainBySession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	rows, err := s.srv.ListChainBySession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	out := append([]store.ChainEvent{}, own...)
	for _, e := range rows {
		if e.ID >= s.join.ID {
			out = append(out, e)
		}
	}
	return out, nil
}

// CountChainActions counts an actor's chain rows of the actions since a time,
// in own and the trail: a rate or a budget counts across the join.
func (s *Store) CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	own, err := s.Store.CountChainActions(ctx, actor, actions, since)
	if err != nil {
		return 0, err
	}
	trail, err := s.srv.CountChainActions(ctx, actor, actions, since)
	return own + trail, err
}

// FindChain returns the rows q finds, newest first: the trail's from the join
// on, then own's.
func (s *Store) FindChain(ctx context.Context, q store.ChainQuery) ([]store.ChainEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	rows, err := s.srv.FindChain(ctx, serverstore.ChainQuery{Action: q.Action, Actor: q.Actor, SessionID: q.SessionID,
		Since: q.Since, Before: q.Before, Contains: q.Contains, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := []store.ChainEvent{}
	for _, e := range rows {
		if e.ID >= s.join.ID {
			out = append(out, e)
		}
	}
	if len(out) < limit {
		q.Limit = limit - len(out)
		own, err := s.Store.FindChain(ctx, q)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
	}
	return out, nil
}

// ListRuns returns the runs, latest first: the trail's, a run that began
// before the join counted whole from both stores' rows, then own's.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]store.RunSummary, error) {
	trail, err := s.srv.ListRuns(ctx, limit)
	if err != nil {
		return nil, err
	}
	own, index, err := s.ownRunsOnce(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.RunSummary, 0, len(trail))
	whole := map[string]bool{}
	for _, r := range trail {
		if index[r.SessionID] {
			rows, err := s.ListChainBySession(ctx, r.SessionID)
			if err != nil {
				return nil, err
			}
			out = append(out, summarize(r.SessionID, rows))
			whole[r.SessionID] = true
			continue
		}
		out = append(out, store.RunSummary{SessionID: r.SessionID, Agent: r.Agent, Owner: r.Owner, Client: r.Client,
			FirstAt: r.FirstAt, LastAt: r.LastAt, Events: r.Events, Executed: r.Executed, Denied: r.Denied, Pending: r.Pending})
	}
	for _, r := range own {
		if limit > 0 && len(out) >= limit {
			break
		}
		if !whole[r.SessionID] {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].LastAt.Equal(out[j].LastAt) {
			return out[i].LastAt.After(out[j].LastAt)
		}
		return out[i].SessionID < out[j].SessionID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ownRunsOnce reads own's runs once: no row is added to own after the join.
func (s *Store) ownRunsOnce(ctx context.Context) ([]store.RunSummary, map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownIndex != nil {
		return s.ownRuns, s.ownIndex, nil
	}
	runs, err := s.Store.ListRuns(ctx, 0)
	if err != nil {
		return nil, nil, err
	}
	index := make(map[string]bool, len(runs))
	for _, r := range runs {
		index[r.SessionID] = true
	}
	s.ownRuns, s.ownIndex = runs, index
	return runs, index, nil
}

// summarize is one run's summary from its rows, oldest first, as the stores
// make it: Pending is the parked calls less the decisions, never below zero.
func summarize(session string, rows []store.ChainEvent) store.RunSummary {
	r := store.RunSummary{SessionID: session}
	decided := map[string]bool{}
	for _, a := range store.RunDecidedActions {
		decided[a] = true
	}
	settled := 0
	for i, ev := range rows {
		if i == 0 {
			r.Agent, r.Owner, r.FirstAt = ev.Actor, ev.OnBehalfOf, ev.TS
		}
		if ev.Client != "" {
			r.Client = ev.Client
		}
		r.LastAt = ev.TS
		r.Events++
		switch {
		case ev.Action == store.ActionToolCallExecuted:
			r.Executed++
		case ev.Action == store.ActionToolCallDenied || ev.Action == store.ActionApprovalDenied:
			r.Denied++
		case ev.Action == store.ActionToolCallPending:
			r.Pending++
		}
		if decided[ev.Action] {
			settled++
		}
	}
	r.Pending = max(r.Pending-settled, 0)
	return r
}
