package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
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
	big := "[" + strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"ping"},`, MaxBatch) + `{"jsonrpc":"2.0","id":1,"method":"ping"}]`
	if out, ok := d.HandleBatch(ctx, []byte(big)); !ok || out.(Response).Error.Code != CodeInvalidRequest {
		t.Fatalf("oversized batch accepted: %+v", out)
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
