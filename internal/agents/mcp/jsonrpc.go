// Package mcp is PAMvMCP's hand-rolled Model Context Protocol layer: a minimal
// JSON-RPC 2.0 core, the protocol-revision negotiation, the session registry
// behind the Streamable HTTP server transport, and (Phase 5) the client used to
// broker upstream MCP servers. It handles framing and dispatch only; the
// methods themselves are supplied by the api layer and route through the
// broker's one policy loop. Standard library only.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
)

// Request is a JSON-RPC 2.0 request. One with no id is a notification.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC 2.0 error object.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
)

// Errorf builds an *Error.
func Errorf(code int, message string) *Error { return &Error{Code: code, Message: message} }

// Method handles one JSON-RPC method.
type Method func(ctx context.Context, params json.RawMessage) (any, *Error)

// Dispatcher routes method names to handlers.
type Dispatcher map[string]Method

// IsNotification reports whether the request is a notification (no id).
func (r Request) IsNotification() bool { return isNotification(r.ID) }

func isNotification(id json.RawMessage) bool {
	return len(id) == 0 || string(id) == "null"
}

// Handle parses one request and dispatches it. ok=false means nothing to send
// (a notification). JSON-RPC-level problems become error responses.
func (d Dispatcher) Handle(ctx context.Context, body []byte) (Response, bool) {
	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		return errorResponse(nil, Errorf(CodeParse, "parse error")), true
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		if isNotification(req.ID) {
			return Response{}, false
		}
		return errorResponse(req.ID, Errorf(CodeInvalidRequest, "invalid request")), true
	}
	method, ok := d[req.Method]
	if !ok {
		if isNotification(req.ID) {
			return Response{}, false
		}
		return errorResponse(req.ID, Errorf(CodeMethodNotFound, "method not found: "+req.Method)), true
	}
	result, rpcErr := method(ctx, req.Params)
	if isNotification(req.ID) {
		return Response{}, false
	}
	if rpcErr != nil {
		return errorResponse(req.ID, rpcErr), true
	}
	return Response{JSONRPC: "2.0", ID: req.ID, Result: result}, true
}

// MaxBatch bounds the items one JSON-RPC batch may carry. A 1 MiB body could
// otherwise hold thousands of tool calls, each a policy evaluation and two
// inserts under one advisory lock (gap G9).
const MaxBatch = 32

// HandleBatch dispatches one request or a JSON array of them. It returns what
// to send (a Response, or []Response with notifications omitted) and whether
// there is anything to send at all. An empty array is one invalid-request error;
// one over MaxBatch items is refused whole.
func (d Dispatcher) HandleBatch(ctx context.Context, body []byte) (any, bool) {
	trimmed := trimLeft(body)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return d.Handle(ctx, body)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return errorResponse(nil, Errorf(CodeParse, "parse error")), true
	}
	if len(items) == 0 {
		return errorResponse(nil, Errorf(CodeInvalidRequest, "invalid request: empty batch")), true
	}
	if len(items) > MaxBatch {
		return errorResponse(nil, Errorf(CodeInvalidRequest, fmt.Sprintf("invalid request: batch of %d exceeds %d items", len(items), MaxBatch))), true
	}
	out := make([]Response, 0, len(items))
	for _, item := range items {
		if resp, ok := d.Handle(ctx, item); ok {
			out = append(out, resp)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// Requests parses one request or a batch into its items, for a transport that
// must look at methods before dispatching (nil for garbage). A batch over
// MaxBatch is returned whole and left for HandleBatch to refuse; items that
// are not objects are skipped here and answered as parse errors there.
func Requests(body []byte) []Request {
	trimmed := trimLeft(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] != '[' {
		var r Request
		if json.Unmarshal(body, &r) != nil {
			return nil
		}
		return []Request{r}
	}
	var items []json.RawMessage
	if json.Unmarshal(body, &items) != nil {
		return nil
	}
	out := make([]Request, 0, len(items))
	for _, item := range items {
		var r Request
		if json.Unmarshal(item, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// MethodOf returns the method name of a single request body ("" for a batch or
// garbage), so a transport can treat `initialize` specially.
func MethodOf(body []byte) string {
	trimmed := trimLeft(body)
	if len(trimmed) == 0 || trimmed[0] == '[' {
		return ""
	}
	var req struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal(body, &req)
	return req.Method
}

// ContainsMethod reports whether a single request, or any item of a batch,
// names method, so a transport can apply a per-method rule ("no initialize on
// a live session") to batches too (gap G33). Garbage contains nothing.
func ContainsMethod(body []byte, method string) bool {
	trimmed := trimLeft(body)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] != '[' {
		return MethodOf(body) == method
	}
	var items []json.RawMessage
	if json.Unmarshal(body, &items) != nil {
		return false
	}
	for _, item := range items {
		if MethodOf(item) == method {
			return true
		}
	}
	return false
}

func trimLeft(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	return b
}

func errorResponse(id json.RawMessage, e *Error) Response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return Response{JSONRPC: "2.0", ID: id, Error: e}
}
