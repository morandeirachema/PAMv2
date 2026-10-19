// Package alert delivers real-time security events (a call parked for a human,
// a denial, an upstream tool that drifted, an agent hitting its limits) to an
// operator's webhook. Delivery is best-effort and bounded: events queue into a
// fixed buffer drained by one worker; an event that cannot be queued is counted
// and logged, never allowed to block or fail the action. Each delivery carries
// an HMAC-SHA256 signature when a secret is configured, so the receiver can
// tell PAMvMCP's events from anyone else's POSTs (gap G30).
package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/logging"
)

// Event is one alert.
type Event struct {
	Type   string    `json:"type"`
	Actor  string    `json:"actor"`
	Detail string    `json:"detail"`
	Time   time.Time `json:"time"`
}

// Notifier delivers events.
type Notifier interface {
	Notify(ctx context.Context, ev Event)
}

// Noop drops everything.
type Noop struct{}

// Notify implements Notifier.
func (Noop) Notify(context.Context, Event) {}

// SignatureHeader carries `sha256=<hex HMAC-SHA256(secret, body)>`.
const SignatureHeader = "X-PAMvMCP-Signature"

// queueSize bounds undelivered events; beyond it new events are dropped.
const queueSize = 256

// Webhook POSTs each event as JSON to a URL from one worker.
type Webhook struct {
	url     string
	secret  []byte
	http    *http.Client
	log     *slog.Logger
	queue   chan Event
	dropped atomic.Int64
}

// NewWebhook returns a notifier for url with a per-delivery timeout and an
// optional signing secret, and starts its worker.
func NewWebhook(url string, timeout time.Duration, secret string) *Webhook {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	w := &Webhook{url: url, secret: []byte(secret), http: &http.Client{Timeout: timeout}, log: logging.Component("alert"), queue: make(chan Event, queueSize)}
	go w.run()
	return w
}

// Notify queues the event; the caller never waits on the operator's endpoint,
// and the request's context is deliberately not used: an alert about a request
// must not die with the request. A full queue drops the event and counts it.
func (w *Webhook) Notify(_ context.Context, ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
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
	body, _ := json.Marshal(ev)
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
