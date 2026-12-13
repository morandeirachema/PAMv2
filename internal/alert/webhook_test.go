package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookSignedAndBounded(t *testing.T) {
	type got struct {
		ev  Event
		sig string
		ok  bool
	}
	received := make(chan got, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(b, &ev)
		sig := r.Header.Get(SignatureHeader)
		received <- got{ev, sig, Verify([]byte("shh-a-webhook-secret"), b, sig)}
	}))
	defer srv.Close()
	w := NewWebhook(srv.URL, time.Second, "shh-a-webhook-secret")
	w.Notify(context.Background(), Event{Type: "broker.approval.pending", Actor: "bot", Detail: "x"})
	select {
	case g := <-received:
		if g.ev.Type != "broker.approval.pending" || g.ev.Time.IsZero() || !g.ok || g.sig == "" {
			t.Fatalf("%+v", g)
		}
		if Verify([]byte("another-webhook-secret"), []byte("{}"), g.sig) {
			t.Fatal("verified under the wrong secret")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not delivered")
	}

	// A slow endpoint fills the queue; events beyond it are dropped and counted,
	// and Notify never blocks.
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer slow.Close()
	defer close(block)
	ws := NewWebhook(slow.URL, 10*time.Second, "")
	start := time.Now()
	for i := 0; i < queueSize+50; i++ {
		ws.Notify(context.Background(), Event{Type: "x"})
	}
	if time.Since(start) > time.Second {
		t.Fatal("Notify blocked on a slow endpoint")
	}
	if ws.Dropped() < 40 {
		t.Fatalf("expected drops beyond the queue, got %d", ws.Dropped())
	}
	Noop{}.Notify(context.Background(), Event{})
}
