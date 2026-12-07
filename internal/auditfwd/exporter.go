package auditfwd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/ocsf"
	"github.com/morandeirachema/pamv2/internal/store"
)

// The exporter is the agent broker's (PAMvMCP Phase 39), the stronger of the
// two the programs had, and both programs' since PAMv2's Phase 6: the rows
// after a durable cursor are rendered and shipped in batches to one sink. The
// cursor moves only after the sink took the batch, so delivery is
// at-least-once: a batch whose acknowledgement is lost is sent again, and each
// record carries the row id a SIEM de-duplicates on.
//
// It never sits in a request's path: it runs on its own goroutine with its
// own reads, and a SIEM that is down or slow stops the cursor, not the
// program. One replica exports at a time: the leader holds a lease in the
// settings and renews it every step; the others idle and take over when it
// lapses. Cursor and lease are compare-and-swap writes, so two replicas can
// neither both advance the cursor nor move it backwards.

// Source is what the exporter reads and writes: the trail forward, its
// backlog, the cursor and lease settings, and its own trail rows.
type Source interface {
	// ListAuditAfter returns the rows after an id, in id order, at most limit.
	ListAuditAfter(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error)
	// AuditBacklog counts the rows after an id, up to max, and reads the highest.
	AuditBacklog(ctx context.Context, after int64, max int) (rows int, head int64, err error)
	// GetSetting reads a setting, or store.ErrNotFound.
	GetSetting(ctx context.Context, key string) (string, error)
	// SwapSetting writes a setting only while it holds old (absent for ""),
	// else store.ErrConflict.
	SwapSetting(ctx context.Context, key, old, value string) error
	// AppendAudit records the exporter's own rows.
	AppendAudit(ctx context.Context, ev *store.AuditEvent) error
}

// Record is one trail row and its OCSF rendering, as a sink receives it.
type Record struct {
	Event store.AuditEvent
	OCSF  map[string]any
}

// Sink delivers batches. Send returns nil only when the whole batch was taken
// (an HTTPS 2xx; syslog: written to the stream); anything else leaves the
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
	// LeaseFree is the lease's value after a clean release.
	LeaseFree = "free"
	leaseFree = LeaseFree
)

// The server's stream keeps its own settings until the stream is one
// (PAMv2's Phase 6, step 4b): the cursor its forwarder kept, and a lease
// beside it.
const (
	ServerCursorKey = "_audit_forward_cursor"
	ServerLeaseKey  = "_audit_forward_lease"
)

// The exporter's own rows.
const (
	ActionExportFailed    = "siem.export_failed"
	ActionExportRecovered = "siem.export_recovered"
	ActionLagging         = "siem.lagging"
)

const (
	DefaultBatch    = 500
	DefaultInterval = 10 * time.Second
	DefaultTimeout  = 30 * time.Second
	// MaxBatch bounds a batch.
	MaxBatch = 5000
	// maxBackoff caps the wait after repeated failures.
	maxBackoff = 5 * time.Minute
	// failAuditEvery throttles the export_failed rows while a sink is down.
	failAuditEvery = time.Minute
	// lagAlertEvery throttles the lag alert.
	lagAlertEvery = 5 * time.Minute
	// statusLagCap bounds the count the status reports.
	statusLagCap = 1_000_000
)

// Config configures the exporter.
type Config struct {
	Sink Sink
	// Product names the program in the OCSF metadata.
	Product ocsf.Product
	// Batch is the most rows a step ships (1 to MaxBatch).
	Batch int
	// Interval is the wait between steps when caught up.
	Interval time.Duration
	// Timeout bounds one delivery.
	Timeout time.Duration
	// LagAlert, when positive, alerts when the cursor is this many rows behind.
	LagAlert int
	// Notify, when set, raises an alert (a failure, a lag).
	Notify func(ctx context.Context, typ, detail string)
	// CursorKey and LeaseKey name the settings the cursor and the lease are
	// kept in (default CursorKey and LeaseKey): until the stream is one
	// (PAMv2's Phase 6), the server's stream keeps its own.
	CursorKey, LeaseKey string
	// StartAtHead, with no cursor stored, starts at the trail's head rather
	// than its first row, and stores it: the server's forwarder started "from
	// now", not replaying the history into a SIEM.
	StartAtHead bool
	// Replica names this process in the lease (default: the host name).
	Replica string
	Log     *slog.Logger
	Now     func() time.Time
}

// Exporter ships the trail to one sink.
type Exporter struct {
	st    Source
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

// New builds an exporter.
func New(st Source, cfg Config) (*Exporter, error) {
	if st == nil || cfg.Sink == nil {
		return nil, errors.New("auditfwd: a source and a sink are required")
	}
	if cfg.Batch <= 0 {
		cfg.Batch = DefaultBatch
	}
	if cfg.Batch > MaxBatch {
		cfg.Batch = MaxBatch
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Product == (ocsf.Product{}) {
		cfg.Product = ocsf.Server
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default().With("component", "siem")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CursorKey == "" {
		cfg.CursorKey = CursorKey
	}
	if cfg.LeaseKey == "" {
		cfg.LeaseKey = LeaseKey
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
	// The lease outlives a slow step: two timeouts and two intervals, at least
	// thirty seconds.
	ttl := 2*cfg.Timeout + 2*cfg.Interval
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	return &Exporter{st: st, cfg: cfg, ttl: ttl, nonce: nonce}, nil
}

// Run exports until ctx ends, then releases the lease and closes the sink.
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

// Step is one turn, for tests: hold the lease, read the cursor, ship what
// follows it, move the cursor. It returns how long to wait before the next.
func (e *Exporter) Step(ctx context.Context) time.Duration { return e.step(ctx) }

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
			return 0
		}
		return e.failed(ctx, err, cursor)
	}
	last := rows[len(rows)-1].ID
	if err := e.st.SwapSetting(ctx, e.cfg.CursorKey, raw, strconv.FormatInt(last, 10)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Another replica moved it: this one is no longer the leader.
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

// readCursor returns the stored text (for the swap) and its value; an absent
// cursor is the trail's start, or its head with StartAtHead.
func (e *Exporter) readCursor(ctx context.Context) (string, int64, error) {
	raw, err := e.st.GetSetting(ctx, e.cfg.CursorKey)
	if errors.Is(err, store.ErrNotFound) {
		if !e.cfg.StartAtHead {
			return "", 0, nil
		}
		_, head, herr := e.st.AuditBacklog(ctx, 0, 0)
		if herr != nil {
			return "", 0, fmt.Errorf("reading the trail's head: %w", herr)
		}
		v := strconv.FormatInt(head, 10)
		if serr := e.st.SwapSetting(ctx, e.cfg.CursorKey, "", v); serr != nil && !errors.Is(serr, store.ErrConflict) {
			return "", 0, fmt.Errorf("storing the cursor: %w", serr)
		}
		raw, err = e.st.GetSetting(ctx, e.cfg.CursorKey)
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

// holdLease renews the lease this replica holds, or takes a free or lapsed
// one; it reports whether this replica leads.
func (e *Exporter) holdLease(ctx context.Context) (bool, error) {
	now := e.cfg.Now()
	val := fmt.Sprintf("%d %s %s", now.Add(e.ttl).UnixNano(), e.cfg.Replica, e.nonce)
	e.mu.Lock()
	held := e.lease
	e.mu.Unlock()
	if held != "" {
		err := e.st.SwapSetting(ctx, e.cfg.LeaseKey, held, val)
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
	err := e.st.SwapSetting(ctx, e.cfg.LeaseKey, "", val)
	if errors.Is(err, store.ErrConflict) {
		cur, gerr := e.st.GetSetting(ctx, e.cfg.LeaseKey)
		if gerr != nil {
			return false, gerr
		}
		if !leaseLapsed(cur, now) {
			return false, nil
		}
		err = e.st.SwapSetting(ctx, e.cfg.LeaseKey, cur, val)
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

// LeaseTTL is how long a lease this exporter takes lasts without renewal.
func (e *Exporter) LeaseTTL() time.Duration { return e.ttl }

// Release gives up the lease this replica holds, so that another can lead at
// once; Run does it when its context ends.
func (e *Exporter) Release(ctx context.Context) { e.release(ctx) }

// release frees the lease this replica holds, so another can lead at once.
func (e *Exporter) release(ctx context.Context) {
	e.mu.Lock()
	held := e.lease
	e.lease = ""
	e.mu.Unlock()
	if held != "" {
		err := e.st.SwapSetting(ctx, e.cfg.LeaseKey, held, leaseFree)
		if err == nil {
			return
		}
		if !errors.Is(err, store.ErrConflict) {
			e.cfg.Log.Warn("siem lease not released; it lapses at its expiry", "err", err)
			return
		}
	}
	cur, err := e.st.GetSetting(ctx, e.cfg.LeaseKey)
	if err != nil || !e.ours(cur) {
		if held != "" {
			e.cfg.Log.Warn("siem lease not released; another replica holds it", "replica", e.cfg.Replica)
		}
		return
	}
	if err := e.st.SwapSetting(ctx, e.cfg.LeaseKey, cur, leaseFree); err != nil {
		e.cfg.Log.Warn("siem lease not released; it lapses at its expiry", "err", err)
	}
}

func (e *Exporter) ours(v string) bool {
	f := strings.Fields(v)
	return len(f) == 3 && f[1] == e.cfg.Replica && f[2] == e.nonce
}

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

func leaseHolder(v string, now time.Time) string {
	if leaseLapsed(v, now) {
		return ""
	}
	if f := strings.Fields(v); len(f) >= 2 {
		return f[1]
	}
	return ""
}

// succeeded counts a delivery and, after failures, records the recovery.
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
		e.trail(ctx, ActionExportRecovered, fmt.Sprintf("sink:%s failures:%d since:%s cursor:%d", e.cfg.Sink.Kind(), failures, since.UTC().Format(time.RFC3339), last))
	}
}

// failed counts a failure, records and alerts on it at most once a minute,
// and returns the backoff.
func (e *Exporter) failed(ctx context.Context, err error, cursor int64) time.Duration {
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
		detail := fmt.Sprintf("sink:%s target:%s failures:%d since:%s cursor:%d reason:%s", e.cfg.Sink.Kind(), field(e.cfg.Sink.Target(), 200), failures, since.UTC().Format(time.RFC3339), cursor, field(reason, 200))
		e.trail(ctx, ActionExportFailed, detail)
		e.notify(ctx, ActionExportFailed, detail)
	}
	e.checkLag(ctx, cursor)
	return backoff(e.cfg.Interval, failures)
}

// backoff doubles the interval per failure up to maxBackoff, with jitter.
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

func (e *Exporter) noteError(err error) {
	e.mu.Lock()
	e.lastError, e.lastErrorAt = scrub(err.Error()), e.cfg.Now()
	e.mu.Unlock()
	e.cfg.Log.Warn("siem export step failed", "err", err)
}

// checkLag alerts, at most every lagAlertEvery, when the cursor is LagAlert
// rows or more behind.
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
	e.notify(ctx, ActionLagging, detail)
}

func (e *Exporter) trail(ctx context.Context, action, detail string) {
	if err := e.st.AppendAudit(context.WithoutCancel(ctx), &store.AuditEvent{Actor: "system", Action: action, Detail: detail}); err != nil {
		e.cfg.Log.Error("siem trail row not written", "action", action, "err", err)
	}
}

func (e *Exporter) notify(ctx context.Context, typ, detail string) {
	if e.cfg.Notify != nil {
		e.cfg.Notify(ctx, typ, detail)
	}
}

// Status is the export's state, for GET /api/siem/status.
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
	v, err := e.st.GetSetting(ctx, e.cfg.LeaseKey)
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

// scrub makes an error printable and bounded for a status or a row.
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

// sanitizeName bounds a replica name to printable ASCII without spaces.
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

// field quotes a value for a row's detail, bounded.
func field(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	q, _ := json.Marshal(s)
	return string(q)
}

// OCSF renders rows with the one mapping (internal/ocsf), for product.
func OCSF(rows []store.AuditEvent, product ocsf.Product) []map[string]any {
	recs := make([]ocsf.Record, len(rows))
	for i, r := range rows {
		recs[i] = ocsf.Record{ID: r.ID, TS: r.TS, Actor: r.Actor, Action: r.Action, Detail: r.Detail}
	}
	return ocsf.MapAll(recs, product)
}

// ServerSource is the server's store as the exporter's source.
func ServerSource(st store.Store) Source { return serverSource{st} }

type serverSource struct{ st store.Store }

func (s serverSource) ListAuditAfter(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	return s.st.AuditSince(ctx, after, limit)
}

func (s serverSource) AuditBacklog(ctx context.Context, after int64, max int) (int, int64, error) {
	return s.st.AuditBacklog(ctx, after, max)
}

func (s serverSource) GetSetting(ctx context.Context, key string) (string, error) {
	set, err := s.st.GetSetting(ctx, key)
	if err != nil {
		return "", err
	}
	return set.Value, nil
}

func (s serverSource) SwapSetting(ctx context.Context, key, old, value string) error {
	return s.st.SwapSetting(ctx, key, old, value)
}

func (s serverSource) AppendAudit(ctx context.Context, ev *store.AuditEvent) error {
	return s.st.AppendAudit(ctx, ev)
}
