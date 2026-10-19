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

func TestWebhook(t *testing.T) {
	got := make(chan Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(b, &ev)
		got <- ev
	}))
	defer srv.Close()
	w := NewWebhook(srv.URL, time.Second)
	w.Notify(context.Background(), Event{Type: "broker.approval.pending", Actor: "bot", Detail: "x"})
	select {
	case ev := <-got:
		if ev.Type != "broker.approval.pending" || ev.Time.IsZero() {
			t.Fatalf("%+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not delivered")
	}
	dead := NewWebhook("http://127.0.0.1:1", 200*time.Millisecond)
	start := time.Now()
	dead.Notify(context.Background(), Event{Type: "x"})
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("Notify blocked")
	}
	Noop{}.Notify(context.Background(), Event{})
}
