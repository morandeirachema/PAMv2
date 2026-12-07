// Package siem streams PAMvMCP's primary audit trail to a SIEM (Phase 39): the
// rows after a durable cursor are mapped to OCSF (internal/ocsf, the same
// mapping GET /api/audit/ocsf serves) and shipped in batches to one sink, an
// HTTPS collector or syslog over TLS. The cursor moves only after the sink took
// the batch, so delivery is at-least-once: a batch whose acknowledgement is
// lost is sent again, and each record carries the row id (metadata.uid) a SIEM
// de-duplicates on.
//
// The exporter never sits in a request's path. It runs on its own goroutine
// with its own store reads; a SIEM that is down or slow stops the cursor, not
// the broker. One replica exports at a time: the leader holds a lease in the
// settings table and renews it every step; the others idle and take over when
// it lapses. Cursor and lease are compare-and-swap writes, so two replicas can
// neither both advance the cursor nor move it backwards.
package siem

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/alert"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/logging"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/ocsf"
)

// Store is what the exporter reads and writes: the trail forward, the cursor
// and lease settings, and its own trail rows.
type Store interface {
	store.AuditStreamStore
	store.SettingStore
	AppendAudit(ctx context.Context, ev *store.AuditEvent) error
}

// Record is one trail row and its OCSF rendering, as a sink receives it.
type Record struct {
	Event store.AuditEvent
	OCSF  map[string]any
}

// Sink delivers batches. Send returns nil only when the whole batch was taken
// (an HTTPS 2xx; syslog: written to the TLS stream); anything else leaves the
// cursor where it was, and the batch is sent again.
type Sink interface {
	Kind() string   // "https" or "syslog"
	Target() string // where it delivers, never a secret
	Send(ctx context.Context, recs []Record) error
	Close() error
}

// Settings keys. The cursor is the id of the last row a sink took; the lease
// is "<expiry unix nanos> <replica> <nonce>" while held and "free" after a
// clean release.
const (
	CursorKey = "siem.cursor"
	LeaseKey  = "siem.lease"
	leaseFree = "free"
)

// Defaults and bounds the exporter applies; config enforces the operator's.
const (
	DefaultBatch    = 500
	DefaultInterval = 10 * time.Second
	DefaultTimeout  = 30 * time.Second
	// maxBackoff caps the wait between attempts while the sink keeps failing.
	maxBackoff = 5 * time.Minute
	// failAuditEvery throttles siem.export_failed rows and alerts.
	failAuditEvery = time.Minute
	// lagAlertEvery throttles siem.lagging alerts.
	lagAlertEvery = 5 * time.Minute
	// statusLagCap bounds the backlog count a status read does.
	statusLagCap = 1_000_000
)

// Config wires an exporter.
type Config struct {
	Sink Sink
	// Product names PAMvMCP in each record's metadata.product.name.
	Product string
	// Batch is the most rows one Send carries (default 500, at most
	// store.MaxAuditPage).
	Batch int
	// Interval is the wait between polls once caught up (default 10s).
	Interval time.Duration
	// Timeout bounds one Send (default 30s). The lease outlives a Send by
	// construction, so a leader is never still sending when another takes over.
	Timeout time.Duration
	// LagAlert alerts siem.lagging when at least this many rows wait (0 = off).
	LagAlert int
	// Alerts receives siem.export_failed and siem.lagging; nil drops them.
	Alerts alert.Notifier
	// Replica names this exporter in the lease (default host name + random).
	Replica string
	Log     *slog.Logger
	Now     func() time.Time
}

// Exporter ships the trail. Run drives it; Status reports it.
type Exporter struct {
	st    Store
	cfg   Config
	ttl   time.Duration
	nonce string

	mu            sync.Mutex
	lease         string // the value held, "" when not leading
	failures      int
	failingSince  time.Time
	lastFailAudit time.Time
	lastLagAlert  time.Time
	lastSuccess   time.Time
	lastError     string
	lastErrorAt   time.Time
	shipped       int64
}

// New returns an exporter over st; Run starts it.
func New(st Store, cfg Config) (*Exporter, error) {
	if st == nil || cfg.Sink == nil {
		return nil, errors.New("siem: a store and a sink are required")
	}
	if cfg.Batch <= 0 {
		cfg.Batch = DefaultBatch
	}
	if cfg.Batch > store.MaxAuditPage {
		cfg.Batch = store.MaxAuditPage
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Product == "" {
		cfg.Product = "pamvmcp"
	}
	if cfg.Log == nil {
		cfg.Log = logging.Component("siem")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(b)
	if cfg.Replica == "" {
		h, _ := os.Hostname()
		cfg.Replica = sanitizeName(h) + "-" + nonce[:6]
	}
	cfg.Replica = sanitizeName(cfg.Replica)
	// The lease must outlive the longest step a leader can be inside: one Send
	// plus the store calls around it. Two Sends and two intervals, at least 30s.
	ttl := 2*cfg.Timeout + 2*cfg.Interval
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	return &Exporter{st: st, cfg: cfg, ttl: ttl, nonce: nonce}, nil
}

// Run exports until ctx ends, then releases the lease (so another replica
// takes over at once) and closes the sink.
func (e *Exporter) Run(ctx context.Context) {
	e.cfg.Log.Info("siem export started", "sink", e.cfg.Sink.Kind(), "target", e.cfg.Sink.Target(), "replica", e.cfg.Replica, "batch", e.cfg.Batch, "interval", e.cfg.Interval)
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			e.release(context.WithoutCancel(ctx))
			_ = e.cfg.Sink.Close()
			return
		case <-t.C:
		}
		t.Reset(e.step(ctx))
	}
}

// step is one turn: hold the lease, read the cursor, ship what follows it,
// move the cursor. It returns how long to wait before the next turn.
func (e *Exporter) step(ctx context.Context) time.Duration {
	lead, err := e.holdLease(ctx)
	if err != nil {
		e.noteError(fmt.Errorf("lease: %w", err))
		return e.cfg.Interval
	}
	if !lead {
		return e.cfg.Interval
	}
	raw, cursor, err := e.readCursor(ctx)
	if err != nil {
		return e.failed(ctx, err, 0)
	}
	rows, err := e.st.ListAuditAfter(ctx, cursor, e.cfg.Batch)
	if err != nil {
		return e.failed(ctx, fmt.Errorf("reading the trail: %w", err), cursor)
	}
	if len(rows) == 0 {
		e.checkLag(ctx, cursor)
		return e.cfg.Interval
	}
	recs := make([]Record, len(rows))
	for i, m := range OCSF(rows, e.cfg.Product) {
		recs[i] = Record{Event: rows[i], OCSF: m}
	}
	sctx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	err = e.cfg.Sink.Send(sctx, recs)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			// Shutting down mid-batch: the cursor stays, the next leader
			// sends the batch again; nothing failed.
			return 0
		}
		return e.failed(ctx, err, cursor)
	}
	last := rows[len(rows)-1].ID
	if err := e.st.SwapSetting(ctx, CursorKey, raw, strconv.FormatInt(last, 10)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Someone else moved the cursor: this replica no longer leads.
			// What it sent is a duplicate the SIEM drops by uid.
			e.cfg.Log.Warn("siem cursor moved by another replica; giving up the lead", "had", cursor, "sent_to", last)
			e.mu.Lock()
			e.lease = ""
			e.mu.Unlock()
			return e.cfg.Interval
		}
		return e.failed(ctx, fmt.Errorf("moving the cursor: %w", err), cursor)
	}
	e.succeeded(ctx, len(recs), last)
	e.checkLag(ctx, last)
	if len(rows) == e.cfg.Batch {
		return 0 // more waiting
	}
	return e.cfg.Interval
}

func (e *Exporter) readCursor(ctx context.Context) (string, int64, error) {
	raw, err := e.st.GetSetting(ctx, CursorKey)
	if errors.Is(err, store.ErrNotFound) {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("reading the cursor: %w", err)
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return "", 0, errors.New("the stored cursor is not a row id; refusing to guess where to resume")
	}
	return raw, n, nil
}

// --- lease ---

func (e *Exporter) holdLease(ctx context.Context) (bool, error) {
	now := e.cfg.Now()
	val := fmt.Sprintf("%d %s %s", now.Add(e.ttl).UnixNano(), e.cfg.Replica, e.nonce)
	e.mu.Lock()
	held := e.lease
	e.mu.Unlock()
	if held != "" {
		err := e.st.SwapSetting(ctx, LeaseKey, held, val)
		if err == nil {
			e.setLease(val)
			return true, nil
		}
		if !errors.Is(err, store.ErrConflict) {
			return false, err
		}
		e.setLease("")
		e.cfg.Log.Warn("siem lease lost to another replica", "replica", e.cfg.Replica)
	}
	err := e.st.SwapSetting(ctx, LeaseKey, "", val)
	if errors.Is(err, store.ErrConflict) {
		cur, gerr := e.st.GetSetting(ctx, LeaseKey)
		if gerr != nil {
			return false, gerr
		}
		if !leaseLapsed(cur, now) {
			return false, nil
		}
		err = e.st.SwapSetting(ctx, LeaseKey, cur, val)
		if errors.Is(err, store.ErrConflict) {
			return false, nil // another replica took it first
		}
	}
	if err != nil {
		return false, err
	}
	e.setLease(val)
	e.cfg.Log.Info("siem export leading", "replica", e.cfg.Replica)
	return true, nil
}

func (e *Exporter) setLease(v string) {
	e.mu.Lock()
	e.lease = v
	e.mu.Unlock()
}

func (e *Exporter) release(ctx context.Context) {
	e.mu.Lock()
	held := e.lease
	e.lease = ""
	e.mu.Unlock()
	if held != "" {
		err := e.st.SwapSetting(ctx, LeaseKey, held, leaseFree)
		if err == nil {
			return
		}
		if !errors.Is(err, store.ErrConflict) {
			e.cfg.Log.Warn("siem lease not released; it lapses at its expiry", "err", err)
			return
		}
	}
	// A lease write the shutdown interrupted may have been committed all the
	// same: the database can finish a query its client stopped waiting for,
	// and the exporter then holds a lease it never recorded. The lease is
	// recognised as this exporter's by its nonce, which no other replica
	// writes, and freed; anyone else's is left alone.
	cur, err := e.st.GetSetting(ctx, LeaseKey)
	if err != nil || !e.ours(cur) {
		if held != "" {
			e.cfg.Log.Warn("siem lease not released; another replica holds it", "replica", e.cfg.Replica)
		}
		return
	}
	if err := e.st.SwapSetting(ctx, LeaseKey, cur, leaseFree); err != nil {
		e.cfg.Log.Warn("siem lease not released; it lapses at its expiry", "err", err)
	}
}

// ours reports whether a stored lease is this exporter's own.
func (e *Exporter) ours(v string) bool {
	f := strings.Fields(v)
	return len(f) == 3 && f[1] == e.cfg.Replica && f[2] == e.nonce
}

// leaseLapsed reports whether a stored lease no longer holds anyone.
func leaseLapsed(v string, now time.Time) bool {
	if v == leaseFree {
		return true
	}
	f := strings.Fields(v)
	if len(f) == 0 {
		return true
	}
	exp, err := strconv.ParseInt(f[0], 10, 64)
	return err != nil || now.UnixNano() >= exp
}

// leaseHolder names the replica a live lease belongs to, "" when none.
func leaseHolder(v string, now time.Time) string {
	if leaseLapsed(v, now) {
		return ""
	}
	if f := strings.Fields(v); len(f) >= 2 {
		return f[1]
	}
	return ""
}

// --- outcomes ---

func (e *Exporter) succeeded(ctx context.Context, n int, last int64) {
	now := e.cfg.Now()
	e.mu.Lock()
	failures, since := e.failures, e.failingSince
	e.failures, e.failingSince, e.lastFailAudit = 0, time.Time{}, time.Time{}
	e.lastSuccess = now
	e.shipped += int64(n)
	e.mu.Unlock()
	if failures > 0 {
		e.cfg.Log.Info("siem export recovered", "failures", failures, "cursor", last)
		e.trail(ctx, store.ActionSIEMExportRecovered, fmt.Sprintf("sink:%s failures:%d since:%s cursor:%d", e.cfg.Sink.Kind(), failures, since.UTC().Format(time.RFC3339), last))
	}
}

// failed records a failed turn and returns the backoff before the next one:
// the interval doubled per consecutive failure, capped, with ±20% jitter so
// replicas restarting together do not hammer a recovering SIEM in step.
func (e *Exporter) failed(ctx context.Context, err error, cursor int64) time.Duration {
	// A turn this exporter's own shutdown cut short is not a failure of the
	// sink: the cursor did not move, and whoever holds the lease next ships the
	// batch again. Counting it would write siem.export_failed into the trail and
	// alert on every rolling restart that lands mid-delivery.
	if ctx.Err() != nil {
		return e.cfg.Interval
	}
	now := e.cfg.Now()
	reason := scrub(err.Error())
	e.mu.Lock()
	e.failures++
	if e.failures == 1 {
		e.failingSince = now
	}
	e.lastError, e.lastErrorAt = reason, now
	failures, since := e.failures, e.failingSince
	audit := now.Sub(e.lastFailAudit) >= failAuditEvery
	if audit {
		e.lastFailAudit = now
	}
	e.mu.Unlock()
	e.cfg.Log.Warn("siem export failed", "sink", e.cfg.Sink.Kind(), "failures", failures, "err", reason)
	if audit {
		detail := fmt.Sprintf("sink:%s target:%s failures:%d since:%s cursor:%d reason:%s", e.cfg.Sink.Kind(), broker.Field(e.cfg.Sink.Target(), 200), failures, since.UTC().Format(time.RFC3339), cursor, broker.Field(reason, 200))
		e.trail(ctx, store.ActionSIEMExportFailed, detail)
		e.notify(ctx, store.ActionSIEMExportFailed, detail)
	}
	e.checkLag(ctx, cursor)
	return backoff(e.cfg.Interval, failures)
}

func backoff(interval time.Duration, failures int) time.Duration {
	d := interval
	for i := 1; i < failures && d < maxBackoff; i++ {
		d *= 2
	}
	if d > maxBackoff {
		d = maxBackoff
	}
	j := 0.8 + 0.4*mrand.Float64() // #nosec G404 -- retry jitter, not a secret
	return time.Duration(float64(d) * j)
}

// noteError keeps a store problem visible in the status without a trail row:
// the trail is in that same store.
func (e *Exporter) noteError(err error) {
	e.mu.Lock()
	e.lastError, e.lastErrorAt = scrub(err.Error()), e.cfg.Now()
	e.mu.Unlock()
	e.cfg.Log.Warn("siem export step failed", "err", err)
}

func (e *Exporter) checkLag(ctx context.Context, cursor int64) {
	if e.cfg.LagAlert <= 0 {
		return
	}
	rows, head, err := e.st.AuditBacklog(ctx, cursor, e.cfg.LagAlert)
	if err != nil || rows < e.cfg.LagAlert {
		return
	}
	now := e.cfg.Now()
	e.mu.Lock()
	due := now.Sub(e.lastLagAlert) >= lagAlertEvery
	if due {
		e.lastLagAlert = now
	}
	e.mu.Unlock()
	if !due {
		return
	}
	detail := fmt.Sprintf("sink:%s behind:%d+ cursor:%d head:%d", e.cfg.Sink.Kind(), rows, cursor, head)
	e.cfg.Log.Warn("siem export lagging", "behind", rows, "cursor", cursor, "head", head)
	e.notify(ctx, store.ActionSIEMLagging, detail)
}

func (e *Exporter) trail(ctx context.Context, action, detail string) {
	if err := e.st.AppendAudit(context.WithoutCancel(ctx), &store.AuditEvent{Actor: "system", Action: action, Detail: detail}); err != nil {
		e.cfg.Log.Error("siem trail row not written", "action", action, "err", err)
	}
}

func (e *Exporter) notify(ctx context.Context, typ, detail string) {
	if e.cfg.Alerts != nil {
		e.cfg.Alerts.Notify(ctx, alert.Event{Type: typ, Actor: "system", Detail: detail, Time: e.cfg.Now().UTC()})
	}
}

// --- status ---

// Status is what GET /api/siem/status answers. Cursor, head, lag and leader
// are the cluster's, read from the store; the rest is this replica's.
type Status struct {
	Enabled     bool       `json:"enabled"`
	Sink        string     `json:"sink,omitempty"`
	Target      string     `json:"target,omitempty"`
	Cursor      int64      `json:"cursor"`
	Head        int64      `json:"head"`
	Lag         int        `json:"lag"`
	LagCapped   bool       `json:"lag_capped,omitempty"`
	Leader      string     `json:"leader"`
	Replica     string     `json:"replica,omitempty"`
	Leading     bool       `json:"leading"`
	Shipped     int64      `json:"shipped"`
	Failures    int        `json:"failures"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}

// Status reads the export's state.
func (e *Exporter) Status(ctx context.Context) (Status, error) {
	s := Status{Enabled: true, Sink: e.cfg.Sink.Kind(), Target: e.cfg.Sink.Target(), Replica: e.cfg.Replica}
	_, cursor, err := e.readCursor(ctx)
	if err != nil {
		return s, err
	}
	rows, head, err := e.st.AuditBacklog(ctx, cursor, statusLagCap)
	if err != nil {
		return s, err
	}
	s.Cursor, s.Head, s.Lag, s.LagCapped = cursor, head, rows, rows >= statusLagCap
	now := e.cfg.Now()
	v, err := e.st.GetSetting(ctx, LeaseKey)
	if err == nil {
		s.Leader = leaseHolder(v, now)
	} else if !errors.Is(err, store.ErrNotFound) {
		return s, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s.Leading = e.lease != "" && v == e.lease && s.Leader != ""
	s.Shipped, s.Failures, s.LastError = e.shipped, e.failures, e.lastError
	if !e.lastSuccess.IsZero() {
		t := e.lastSuccess.UTC()
		s.LastSuccess = &t
	}
	if !e.lastErrorAt.IsZero() {
		t := e.lastErrorAt.UTC()
		s.LastErrorAt = &t
	}
	return s, nil
}

// scrub bounds an error for the status and the trail. Sinks never put a
// secret in an error (the token travels in a header, the URL carries no user
// information); this keeps the text one bounded line.
func scrub(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// sanitizeName keeps a replica name to printable ASCII without spaces, as the
// lease format and syslog HOSTNAME need.
func sanitizeName(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < 64; i++ {
		if c := s[i]; c > 32 && c < 127 {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "replica"
	}
	return string(b)
}

// OCSF renders this program's audit rows with the one OCSF mapping (PAMv2's
// Phase 6, internal/ocsf), under product, from the vendor name this program
// has always sent.
func OCSF(rows []store.AuditEvent, product string) []map[string]any {
	recs := make([]ocsf.Record, len(rows))
	for i, r := range rows {
		recs[i] = ocsf.Record{ID: r.ID, TS: r.TS, Actor: r.Actor, Action: r.Action, Detail: r.Detail}
	}
	return ocsf.MapAll(recs, ocsf.Product{Name: product, Vendor: "PAMvMCP"})
}
