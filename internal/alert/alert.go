// Package alert delivers real-time security events (a call parked for a human,
// a denial, an upstream tool that drifted, an agent hitting its limits) to an
// operator's webhook. Delivery is best-effort and bounded: an alert that cannot
// be delivered is logged, never allowed to block or fail the action.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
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

// Webhook POSTs each event as JSON to a URL.
type Webhook struct {
	url  string
	http *http.Client
	log  *slog.Logger
}

// NewWebhook returns a notifier for url with a per-delivery timeout.
func NewWebhook(url string, timeout time.Duration) *Webhook {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Webhook{url: url, http: &http.Client{Timeout: timeout}, log: logging.Component("alert")}
}

// Notify delivers in the background so the caller never waits on the operator's
// endpoint. The request's context is deliberately not used: an alert about a
// request must not die with the request.
func (w *Webhook) Notify(_ context.Context, ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	go func() {
		body, _ := json.Marshal(ev)
		ctx, cancel := context.WithTimeout(context.Background(), w.http.Timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := w.http.Do(req)
		if err != nil {
			w.log.Warn("alert delivery failed", "type", ev.Type, "err", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			w.log.Warn("alert endpoint refused", "type", ev.Type, "status", resp.StatusCode)
		}
	}()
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
