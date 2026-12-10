// Package alert delivers real-time security events to operators: the
// server's (break-glass use, quorum unseal, …) and, since PAMv2's Phase 8,
// the agent broker's (a call parked for a human, a denial, an upstream tool
// that drifted, an agent hitting its limits), whose own package
// (internal/agents/alert) gave way. One webhook delivers both: bounded (events
// queue into a fixed buffer drained by one worker; one that cannot be queued
// is counted and logged, never allowed to block or fail the action), never in
// the request path, and signed with HMAC-SHA256 when a secret is configured,
// so the receiver can tell these events from anyone else's POSTs (gap G30).
// Syslog and e-mail (channels.go) and Slack or Teams cards (cards.go) are the
// other shapes.
package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/morandeirachema/pamv2/internal/logging"
)

// Event is a security-relevant occurrence worth alerting on. Remote is set
// by the server's doors, Approval only on a parked call's alert when the
// deployment renders cards or mints decision links (PAMvMCP Phase 38); each
// is left out of the JSON when unset, so either half's payload is what it
// always was.
type Event struct {
	Type     string    `json:"type"` // e.g. breakglass.access, broker.tool_call.pending_approval
	Actor    string    `json:"actor"`
	Detail   string    `json:"detail"`
	Remote   string    `json:"remote,omitempty"`
	Time     time.Time `json:"time"`
	Approval *Approval `json:"approval,omitempty"`
}

// Notifier delivers an alert. Implementations must not block the caller.
type Notifier interface {
	Notify(ctx context.Context, e Event)
}

// Noop drops alerts (used when no webhook is configured).
type Noop struct{}

// Notify discards the event.
func (Noop) Notify(context.Context, Event) {}

// SignatureHeader carries `sha256=<hex HMAC-SHA256(secret, body)>`.
const SignatureHeader = "X-PAMvMCP-Signature"

// queueSize bounds undelivered events; beyond it new events are dropped.
const queueSize = 256

// Webhook POSTs each event to a URL from one worker, in its format.
type Webhook struct {
	url     string
	format  Format
	secret  []byte
	http    *http.Client
	log     *slog.Logger
	queue   chan Event
	dropped atomic.Int64
}

// NewWebhook returns a notifier for url with a per-delivery timeout and an
// optional signing secret, delivering the JSON event, and starts its worker.
func NewWebhook(url string, timeout time.Duration, secret string) *Webhook {
	return NewWebhookFormat(url, timeout, secret, FormatJSON)
}

// NewWebhookFormat is NewWebhook delivering in the given format (Phase 38):
// the JSON event, a Slack Block Kit message or a Teams Adaptive Card. The
// signature covers whatever body is sent.
func NewWebhookFormat(url string, timeout time.Duration, secret string, f Format) *Webhook {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if f == "" {
		f = FormatJSON
	}
	w := &Webhook{url: url, format: f, secret: []byte(secret), http: &http.Client{Timeout: timeout}, log: logging.Component("alert"), queue: make(chan Event, queueSize)}
	go w.run()
	return w
}

// Notify queues the event; the caller never waits on the operator's endpoint,
// and the request's context is deliberately not used: an alert about a request
// must not die with the request. A full queue drops the event and counts it.
//
// The time is serialized in UTC, matching the syslog and email channels:
// callers construct the Event in whatever zone time.Now() gave them, so
// normalizing here keeps a SIEM from receiving mixed zones.
func (w *Webhook) Notify(_ context.Context, ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	ev.Time = ev.Time.UTC()
	select {
	case w.queue <- ev:
	default:
		n := w.dropped.Add(1)
		w.log.Warn("alert queue full; event dropped", "type", ev.Type, "dropped_total", n)
	}
}

// Dropped reports how many events were never delivered for lack of room.
func (w *Webhook) Dropped() int64 { return w.dropped.Load() }

func (w *Webhook) run() {
	for ev := range w.queue {
		w.deliver(ev)
	}
}

func (w *Webhook) deliver(ev Event) {
	body, err := Render(w.format, ev)
	if err != nil {
		w.log.Warn("alert not rendered", "type", ev.Type, "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), w.http.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if len(w.secret) > 0 {
		req.Header.Set(SignatureHeader, Sign(w.secret, body))
	}
	resp, err := w.http.Do(req)
	if err != nil {
		w.log.Warn("alert delivery failed", "type", ev.Type, "err", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		w.log.Warn("alert endpoint refused", "type", ev.Type, "status", resp.StatusCode)
	}
}

// Sign computes the signature header value for body.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Verify checks a received signature against the body; receivers use it.
func Verify(secret, body []byte, header string) bool {
	return hmac.Equal([]byte(Sign(secret, body)), []byte(header))
}

// Recorder collects events in memory (tests).
type Recorder struct {
	Events chan Event
}

// NewRecorder returns a buffered recorder.
func NewRecorder() *Recorder { return &Recorder{Events: make(chan Event, 64)} }

// Notify implements Notifier.
func (r *Recorder) Notify(_ context.Context, ev Event) {
	select {
	case r.Events <- ev:
	default:
	}
}
