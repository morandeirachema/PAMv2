package mcp

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestTasksExtensionOnTheWire (Phase 66): a request declares the extension in
// its capabilities, as an object under extensions; the error for a request
// that needs it names it as the revision has it; and the task methods mirror
// the task's id in Mcp-Name.
func TestTasksExtensionOnTheWire(t *testing.T) {
	for caps, want := range map[string]bool{
		`{"extensions":{"io.modelcontextprotocol/tasks":{}}}`:                  true,
		`{"extensions":{"io.modelcontextprotocol/tasks":{"revision":"2"}}}`:    true,
		`{"extensions":{"io.modelcontextprotocol/tasks":{},"x.example/y":{}}}`: true,
		`{}`:                                false,
		`{"extensions":{}}`:                 false,
		`{"extensions":{"x.example/y":{}}}`: false,
		`{"extensions":{"io.modelcontextprotocol/tasks":true}}`: false,
		`{"extensions":{"io.modelcontextprotocol/tasks":null}}`: false,
		`{"extensions":["io.modelcontextprotocol/tasks"]}`:      false,
		`{"tasks":{}}`: false,
		`null`:         false,
	} {
		if got := (RequestMeta{Capabilities: json.RawMessage(caps)}).DeclaresExtension(ExtensionTasks); got != want {
			t.Errorf("capabilities %s: declares tasks = %v", caps, got)
		}
	}
	e := MissingExtension(ExtensionTasks)
	raw, _ := json.Marshal(e)
	if e.Code != -32021 || string(raw) != `{"code":-32021,"message":"Missing required client capability","data":{"requiredCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}` {
		t.Fatalf("the missing-capability error: %s", raw)
	}
	if !IsModernCode(e.Code) {
		t.Fatal("-32021 is not in the revision's range")
	}
	// Mcp-Name mirrors params.taskId for the three methods.
	meta := RequestMeta{Version: Modern, Capabilities: json.RawMessage(`{}`)}
	for _, method := range []string{MethodTasksGet, MethodTasksUpdate, MethodTasksCancel} {
		req := Request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: method, Params: json.RawMessage(`{"taskId":"tok.1.2"}`)}
		h := http.Header{}
		h.Set(HeaderProtocolVersion, Modern)
		h.Set(HeaderMethod, method)
		if e := CheckModern(h, req, meta); e == nil || e.Code != CodeHeaderMismatch {
			t.Errorf("%s with no Mcp-Name: %v", method, e)
		}
		h.Set(HeaderName, "tok.1.3")
		if e := CheckModern(h, req, meta); e == nil || e.Code != CodeHeaderMismatch {
			t.Errorf("%s with another task's id in Mcp-Name: %v", method, e)
		}
		h.Set(HeaderName, "tok.1.2")
		if e := CheckModern(h, req, meta); e != nil {
			t.Errorf("%s with its id mirrored: %v", method, e)
		}
	}
}

// TestElicitsURL (Phase 66): URL-mode elicitation is declared as an object
// under elicitation.url; the bare capability is form mode alone.
func TestElicitsURL(t *testing.T) {
	for caps, want := range map[string]bool{
		`{"elicitation":{"form":{},"url":{}}}`: true,
		`{"elicitation":{"url":{}}}`:           true,
		`{"elicitation":{}}`:                   false,
		`{"elicitation":{"form":{}}}`:          false,
		`{"elicitation":{"url":true}}`:         false,
		`{"elicitation":{"url":null}}`:         false,
		`{"elicitation":"url"}`:                false,
		`{"url":{}}`:                           false,
		`{}`:                                   false,
	} {
		if got := (RequestMeta{Capabilities: json.RawMessage(caps)}).ElicitsURL(); got != want {
			t.Errorf("capabilities %s: elicits by URL = %v", caps, got)
		}
	}
}
