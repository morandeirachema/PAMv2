package mcp

import "encoding/json"

// Phase 66 — the Tasks extension (io.modelcontextprotocol/tasks, SEP-2663).
// A server that has negotiated it may answer a tools/call with a task
// instead of a result: a durable handle the client polls (tasks/get),
// answers (tasks/update) and cancels (tasks/cancel). The extension is the
// client's to declare, on every request, in its capabilities:
//
//	params._meta["io.modelcontextprotocol/clientCapabilities"].extensions["io.modelcontextprotocol/tasks"] = {}
//
// and the server's to advertise in server/discover under
// capabilities.extensions. No settings are defined; an empty object is
// support. A task is never returned to a request that did not declare it.

// ExtensionTasks is the extension's identifier.
const ExtensionTasks = "io.modelcontextprotocol/tasks"

// ResultTask is the resultType of a result that is a task (CreateTaskResult).
// No other result carries it.
const ResultTask = "task"

// The statuses of a task. Working and input_required are not terminal.
const (
	TaskWorking       = "working"
	TaskInputRequired = "input_required"
	TaskCompleted     = "completed"
	TaskCancelled     = "cancelled"
	TaskFailed        = "failed"
)

// The extension's methods.
const (
	MethodTasksGet    = "tasks/get"
	MethodTasksUpdate = "tasks/update"
	MethodTasksCancel = "tasks/cancel"
)

// DeclaresExtension reports whether the request's client capabilities name
// the extension: `extensions[id]` present and an object.
func (m RequestMeta) DeclaresExtension(id string) bool {
	var caps struct {
		Extensions map[string]json.RawMessage `json:"extensions"`
	}
	if json.Unmarshal(m.Capabilities, &caps) != nil {
		return false
	}
	raw, ok := caps.Extensions[id]
	if !ok {
		return false
	}
	var settings map[string]any
	return json.Unmarshal(raw, &settings) == nil && settings != nil
}

// MissingExtension is the error for a request that needs an extension its
// client did not declare (-32021), naming it as the revision has it.
func MissingExtension(id string) *Error {
	return &Error{Code: CodeMissingCapability, Message: "Missing required client capability",
		Data: map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{id: map[string]any{}}}}}
}

// ResultInputRequired is the resultType of a result that asks the client for
// input before the request can be served (multi round-trip requests): it
// carries inputRequests, a map of server-chosen keys to requests.
const ResultInputRequired = "input_required"

// ElicitsURL reports whether the request's client declared URL-mode
// elicitation: `elicitation.url` present and an object. A server sends no
// input request of a mode the client did not declare.
func (m RequestMeta) ElicitsURL() bool {
	var caps struct {
		Elicitation map[string]json.RawMessage `json:"elicitation"`
	}
	if json.Unmarshal(m.Capabilities, &caps) != nil {
		return false
	}
	raw, ok := caps.Elicitation["url"]
	if !ok {
		return false
	}
	var settings map[string]any
	return json.Unmarshal(raw, &settings) == nil && settings != nil
}

// taskIDOf is params.taskId, which Mcp-Name mirrors for the task methods.
func taskIDOf(params json.RawMessage) string {
	var p struct {
		TaskID string `json:"taskId"`
	}
	_ = json.Unmarshal(params, &p)
	return p.TaskID
}
