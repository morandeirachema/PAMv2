package api

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

// Phase 66 — parked calls as MCP Tasks. A call a rule sends to a human
// answers `pending_approval`, and the agent's model then has to know to call
// collect_result. A client of MCP 2026-07-28 that declares the Tasks
// extension (io.modelcontextprotocol/tasks, SEP-2663) is given the same
// parked call as a task instead: its SDK polls tasks/get until the human has
// decided, and cancels with tasks/cancel, with no tool for the model to
// learn.
//
// Nothing new is kept. A task is the parked call, and its id is the call's
// resume token with the two moments a task must state beside it: the same
// bearer, bound to the subject that parked the call, that collect_result
// takes. So tasks/get is the collection and tasks/cancel the withdrawal,
// through the same two functions, with the same rows, under the same stops;
// and a task id is as useless to another subject as a resume token is.
//
// Only the waiting travels through the task. The decision never does: a
// task's `input_required` would put the question to the requester's own
// client, the one party four-eyes excludes. PAMvMCP never answers
// input_required and asks nothing through tasks/update.

// taskPollMs is the polling interval a task suggests.
const taskPollMs = 5000

// taskID is a task's identifier: the resume token, then when the call was
// parked and when its approval window ends, in milliseconds, base 36. The
// token is base64url and holds no dot. The two moments are only echoed back
// in the task's fields; nothing is decided on them.
func taskID(token string, created, expires time.Time) string {
	return token + "." + strconv.FormatInt(created.UnixMilli(), 36) + "." + strconv.FormatInt(expires.UnixMilli(), 36)
}

// parseTaskID splits a task id into the token and its two moments. ok is
// false for anything that is not shaped as one.
func parseTaskID(id string) (token string, created, expires time.Time, ok bool) {
	parts := strings.Split(id, ".")
	if len(parts) != 3 || parts[0] == "" || len(id) > 256 {
		return "", time.Time{}, time.Time{}, false
	}
	c, err1 := strconv.ParseInt(parts[1], 36, 64)
	e, err2 := strconv.ParseInt(parts[2], 36, 64)
	if err1 != nil || err2 != nil || c <= 0 || e < c {
		return "", time.Time{}, time.Time{}, false
	}
	return parts[0], time.UnixMilli(c).UTC(), time.UnixMilli(e).UTC(), true
}

// taskFields are the fields every task carries (SEP-2663, `Task`).
func taskFields(id, status, message string, created, updated time.Time, ttlMs int64) map[string]any {
	t := map[string]any{
		"taskId": id, "status": status,
		"createdAt": created.UTC().Format(time.RFC3339), "lastUpdatedAt": updated.UTC().Format(time.RFC3339),
		"ttlMs": ttlMs, "pollIntervalMs": taskPollMs,
	}
	if message != "" {
		t["statusMessage"] = message
	}
	return t
}

// errTaskNotFound is the one answer for a task id that is unknown, another
// subject's, expired, or already delivered: the extension's -32602.
func errTaskNotFound() *mcp.Error {
	return mcp.Errorf(mcp.CodeInvalidParams, "Failed to retrieve task: Task not found")
}

// asTask turns a tools/call answer into a CreateTaskResult when the call was
// parked: the outcome is pending and carries the token to collect it with.
// Anything else is returned as it is.
func asTask(res any) any {
	m, ok := res.(map[string]any)
	if !ok {
		return res
	}
	out, ok := m["structuredContent"].(broker.Outcome)
	if !ok || out.Status != broker.StatusPendingApproval || out.ResumeToken == "" || out.ExpiresAt == nil {
		return res
	}
	// The two moments are kept to the millisecond the id carries, so that
	// every later answer about the task states the same ones.
	created, expires := time.Now().UTC().Truncate(time.Millisecond), out.ExpiresAt.UTC().Truncate(time.Millisecond)
	t := taskFields(taskID(out.ResumeToken, created, expires), mcp.TaskWorking, "awaiting a human's decision: "+out.Reason, created, created, expires.Sub(created).Milliseconds())
	t["resultType"] = mcp.ResultTask
	return t
}

// taskMethods adds the extension to a modern dispatcher: tools/call answers a
// parked call as a task, and the three task methods serve it. declared is
// whether this request named the extension; one that did not is told so.
func (s *Server) taskMethods(d mcp.Dispatcher, id *agentid.Identity, run mcpRun, declared bool) {
	guard := func(h mcp.Method) mcp.Method {
		return func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			if !declared {
				return nil, mcp.MissingExtension(mcp.ExtensionTasks)
			}
			return h(ctx, params)
		}
	}
	if declared {
		call := d["tools/call"]
		d["tools/call"] = func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			res, e := call(ctx, params)
			if e != nil {
				return nil, e
			}
			// collect_result and withdraw_call answer about a call parked
			// earlier; only the call that parks is the task.
			var p struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(params, &p) != nil || policy.ReservedTool(p.Name) {
				return res, nil
			}
			return asTask(res), nil
		}
	}
	d[mcp.MethodTasksGet] = guard(func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		tid, token, created, expires, ok := taskParam(params)
		if !ok {
			return nil, errTaskNotFound()
		}
		// A poll is a call of the run it is made in (gap G69).
		if _, err := run.id(ctx); err != nil {
			s.log.Warn("run not renewed by a task poll", "agent", id.AgentName, "err", err)
		}
		out, ok := s.collectParked(ctx, id, token)
		if !ok {
			return nil, errTaskNotFound()
		}
		now := time.Now().UTC()
		ttl := expires.Sub(created).Milliseconds()
		switch {
		case out.Status == broker.StatusPendingApproval:
			return taskFields(tid, mcp.TaskWorking, "awaiting a human's decision", created, created, ttl), nil
		case broker.IsKillSwitchRefusal(out):
			// Nothing was collected and nothing spent: a stop is in force.
			return taskFields(tid, mcp.TaskWorking, out.Reason, created, now, ttl), nil
		}
		// Decided, and delivered now, once: the task is discarded with this
		// answer, which says so by a time-to-live already past.
		status := mcp.TaskCompleted
		if out.Reason == broker.ReasonWithdrawn {
			status = mcp.TaskCancelled
		}
		t := taskFields(tid, status, "", created, now, 0)
		if status == mcp.TaskCompleted {
			t["result"] = toolResult(out)
		}
		return t, nil
	})
	d[mcp.MethodTasksCancel] = guard(func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		_, token, _, _, ok := taskParam(params)
		if !ok {
			return nil, errTaskNotFound()
		}
		if _, ok := s.withdrawParked(ctx, id, token); !ok {
			return nil, errTaskNotFound()
		}
		return map[string]any{}, nil
	})
	d[mcp.MethodTasksUpdate] = guard(func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		// PAMvMCP asks nothing through a task, so no response is outstanding:
		// one sent to a task that exists is acknowledged and ignored.
		_, token, _, _, ok := taskParam(params)
		if !ok {
			return nil, errTaskNotFound()
		}
		if _, err := s.store.PeekResumeToken(ctx, auth.TokenHash(token), id.Subject(), time.Now().UTC()); err != nil {
			return nil, errTaskNotFound()
		}
		return map[string]any{}, nil
	})
}

// taskParam reads params.taskId.
func taskParam(params json.RawMessage) (id, token string, created, expires time.Time, ok bool) {
	var p struct {
		TaskID string `json:"taskId"`
	}
	if json.Unmarshal(params, &p) != nil {
		return "", "", time.Time{}, time.Time{}, false
	}
	token, created, expires, ok = parseTaskID(p.TaskID)
	return p.TaskID, token, created, expires, ok
}
