// Package siem streams the agent broker's primary audit trail to a SIEM (PAMvMCP
// Phase 39): the rows after a durable cursor are mapped to OCSF (internal/ocsf,
// the same mapping GET /api/audit/ocsf serves) and shipped in batches to one
// sink, an HTTPS collector or syslog over TLS, at least once, from whichever
// replica holds the export lease.
//
// Since PAMv2's Phase 6 the exporter, its sinks and its lease are
// internal/auditfwd, both programs' stream; this package keeps the agent
// broker's names for it: its product, its alerts, its sink defaults, which
// pam-server's one stream uses for the agent broker's PAM_SIEM_* settings.
// New binds the engine to the agent broker's own store, which pam-broker ran
// until Phase 7; no program runs it since, and it stays as the fixture the
// exporter's tests drive the one engine through.
package siem

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/alert"
	"github.com/morandeirachema/pamv2/internal/agents/logging"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditfwd"
	"github.com/morandeirachema/pamv2/internal/ocsf"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// Store is what the exporter reads and writes: the trail forward, the cursor
// and lease settings, and its own trail rows.
type Store interface {
	store.AuditStreamStore
	store.SettingStore
	AppendAudit(ctx context.Context, ev *store.AuditEvent) error
}

// The exporter and its sinks are auditfwd's.
type (
	Exporter     = auditfwd.Exporter
	Record       = auditfwd.Record
	Sink         = auditfwd.Sink
	Status       = auditfwd.Status
	HTTPConfig   = auditfwd.HTTPConfig
	HTTPSink     = auditfwd.HTTPSink
	SyslogConfig = auditfwd.SyslogConfig
	SyslogSink   = auditfwd.SyslogSink
)

const (
	CursorKey       = auditfwd.CursorKey
	LeaseKey        = auditfwd.LeaseKey
	LeaseFree       = auditfwd.LeaseFree
	DefaultBatch    = auditfwd.DefaultBatch
	DefaultInterval = auditfwd.DefaultInterval
	DefaultTimeout  = auditfwd.DefaultTimeout
	HeaderBatch     = auditfwd.HeaderBatch
	HeaderRecords   = auditfwd.HeaderRecords
)

// NewHTTP builds the HTTPS collector sink.
func NewHTTP(c HTTPConfig) (*HTTPSink, error) { return auditfwd.NewHTTP(c) }

// NewSyslog builds the syslog sink as the agent broker has it: OCSF over TLS
// (RFC 5425) from "pamvmcp", unless c says otherwise.
func NewSyslog(c SyslogConfig) (*SyslogSink, error) {
	if c.Network == "" {
		c.Network = "tls"
	}
	if c.Format == "" {
		c.Format = auditfwd.FormatOCSF
	}
	if c.App == "" {
		c.App = "pamvmcp"
	}
	return auditfwd.NewSyslog(c)
}

// Config configures the agent broker's exporter.
type Config struct {
	Sink Sink
	// Product names the program in the OCSF metadata ("pamvmcp <version>").
	Product  string
	Batch    int
	Interval time.Duration
	Timeout  time.Duration
	// LagAlert, when positive, alerts when the cursor is this many rows behind.
	LagAlert int
	Alerts   alert.Notifier
	Replica  string
	Log      *slog.Logger
	Now      func() time.Time
}

// New builds the exporter over the agent broker's store: what pam-broker ran
// until PAMv2's Phase 7, and the exporter's tests run now (see the package
// comment).
func New(st Store, cfg Config) (*Exporter, error) {
	if st == nil {
		return nil, errors.New("siem: a store and a sink are required")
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
	var notify func(context.Context, string, string)
	if cfg.Alerts != nil {
		notify = func(ctx context.Context, typ, detail string) {
			cfg.Alerts.Notify(ctx, alert.Event{Type: typ, Actor: "system", Detail: detail, Time: cfg.Now().UTC()})
		}
	}
	return auditfwd.New(source{st}, auditfwd.Config{
		Sink: cfg.Sink, Product: ocsf.Product{Name: cfg.Product, Vendor: "PAMvMCP"},
		Batch: cfg.Batch, Interval: cfg.Interval, Timeout: cfg.Timeout, LagAlert: cfg.LagAlert,
		Notify: notify, Replica: cfg.Replica, Log: cfg.Log, Now: cfg.Now,
	})
}

// source is the agent broker's store as the exporter's source.
type source struct{ st Store }

func (s source) ListAuditAfter(ctx context.Context, after int64, limit int) ([]serverstore.AuditEvent, error) {
	rows, err := s.st.ListAuditAfter(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]serverstore.AuditEvent, len(rows))
	for i, r := range rows {
		out[i] = serverstore.AuditEvent{ID: r.ID, TS: r.TS, Actor: r.Actor, Action: r.Action, Detail: r.Detail}
	}
	return out, nil
}

func (s source) AuditBacklog(ctx context.Context, after int64, max int) (int, int64, error) {
	return s.st.AuditBacklog(ctx, after, max)
}

func (s source) GetSetting(ctx context.Context, key string) (string, error) {
	v, err := s.st.GetSetting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return "", serverstore.ErrNotFound
	}
	return v, err
}

func (s source) SwapSetting(ctx context.Context, key, old, value string) error {
	err := s.st.SwapSetting(ctx, key, old, value)
	if errors.Is(err, store.ErrConflict) {
		return serverstore.ErrConflict
	}
	return err
}

func (s source) AppendAudit(ctx context.Context, ev *serverstore.AuditEvent) error {
	e := &store.AuditEvent{Actor: ev.Actor, Action: ev.Action, Detail: ev.Detail}
	if err := s.st.AppendAudit(ctx, e); err != nil {
		return err
	}
	ev.ID, ev.TS = e.ID, e.TS
	return nil
}

// OCSF renders the agent broker's rows with the one mapping, for product.
func OCSF(rows []store.AuditEvent, product string) []map[string]any {
	recs := make([]ocsf.Record, len(rows))
	for i, r := range rows {
		recs[i] = ocsf.Record{ID: r.ID, TS: r.TS, Actor: r.Actor, Action: r.Action, Detail: r.Detail}
	}
	return ocsf.MapAll(recs, ocsf.Product{Name: product, Vendor: "PAMvMCP"})
}
