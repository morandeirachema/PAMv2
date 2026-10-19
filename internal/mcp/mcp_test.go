package mcp

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func testDispatcher() Dispatcher {
	return Dispatcher{
		"ping": func(context.Context, json.RawMessage) (any, *Error) { return map[string]any{}, nil },
		"echo": func(_ context.Context, p json.RawMessage) (any, *Error) {
			var v map[string]any
			if err := json.Unmarshal(p, &v); err != nil {
				return nil, Errorf(CodeInvalidParams, "bad params")
			}
			return v, nil
		},
	}
}

func TestDispatch(t *testing.T) {
	d := testDispatcher()
	ctx := context.Background()
	resp, ok := d.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"echo","params":{"a":1}}`))
	if !ok || resp.Error != nil || resp.Result.(map[string]any)["a"].(float64) != 1 {
		t.Fatalf("%+v", resp)
	}
	if resp, ok := d.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"nope"}`)); !ok || resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
		t.Fatalf("%+v", resp)
	}
	if _, ok := d.Handle(ctx, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); ok {
		t.Fatal("notification answered")
	}
	if _, ok := d.Handle(ctx, []byte(`{"jsonrpc":"2.0","method":"unknown-notification"}`)); ok {
		t.Fatal("unknown notification answered")
	}
	if resp, ok := d.Handle(ctx, []byte(`garbage`)); !ok || resp.Error.Code != CodeParse || string(resp.ID) != "null" {
		t.Fatalf("%+v", resp)
	}
	if resp, ok := d.Handle(ctx, []byte(`{"jsonrpc":"1.0","id":3,"method":"ping"}`)); !ok || resp.Error.Code != CodeInvalidRequest {
		t.Fatalf("%+v", resp)
	}
	if resp, ok := d.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":4,"method":"echo","params":"x"}`)); !ok || resp.Error.Code != CodeInvalidParams {
		t.Fatalf("%+v", resp)
	}
}

func TestBatch(t *testing.T) {
	d := testDispatcher()
	ctx := context.Background()
	out, ok := d.HandleBatch(ctx, []byte(` [{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"n"},{"jsonrpc":"2.0","id":2,"method":"nope"}]`))
	if !ok || len(out.([]Response)) != 2 {
		t.Fatalf("%+v", out)
	}
	if _, ok := d.HandleBatch(ctx, []byte(`[{"jsonrpc":"2.0","method":"n"}]`)); ok {
		t.Fatal("notification-only batch answered")
	}
	if out, ok := d.HandleBatch(ctx, []byte(`[]`)); !ok || out.(Response).Error.Code != CodeInvalidRequest {
		t.Fatalf("%+v", out)
	}
	if m := MethodOf([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)); m != "initialize" {
		t.Fatal(m)
	}
	if m := MethodOf([]byte(`[{"method":"initialize"}]`)); m != "" {
		t.Fatal("batch has a method")
	}
}

func TestNegotiate(t *testing.T) {
	if Negotiate("2025-03-26") != "2025-03-26" || Negotiate("1999-01-01") != Latest || Negotiate("") != Latest {
		t.Fatal("negotiation")
	}
	if !IsSupported(Latest) || IsSupported("x") {
		t.Fatal("supported")
	}
}

func TestSessions(t *testing.T) {
	r := NewSessions(2, time.Minute)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	a := r.Open("agent-key:1", Latest)
	b := r.Open("agent-key:2", Latest)
	if a == nil || b == nil || a.ID == b.ID || len(a.ID) < 20 {
		t.Fatal("open")
	}
	if !r.Get(a.ID).OwnedBy("agent-key:1") || r.Get(a.ID).OwnedBy("agent-key:2") {
		t.Fatal("ownership")
	}
	now = now.Add(time.Second)
	_ = r.Get(b.ID) // b is now fresher than a
	c := r.Open("agent-key:3", Latest)
	if r.Get(a.ID) != nil || r.Get(c.ID) == nil || r.Len() != 2 {
		t.Fatal("eviction should drop the stalest session")
	}
	now = now.Add(2 * time.Minute)
	if r.Get(b.ID) != nil {
		t.Fatal("expired session returned")
	}
	r.Close(c.ID)
	if r.Get(c.ID) != nil {
		t.Fatal("closed session returned")
	}
	a.SetClient("claude-code/2.0")
	if a.Client() != "claude-code/2.0" {
		t.Fatal("client")
	}
}
