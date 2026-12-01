package api_test

// recording_summary_test.go covers Phase 296: GET /api/recordings/{name}/summary
// answers what a recording holds without replaying it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/morandeirachema/pamv1/internal/api"
	"github.com/morandeirachema/pamv1/internal/store"
)

// stampedCast writes a recording and the audit row that stamps it.
func stampedCast(t *testing.T, st store.Store, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	if err := st.AppendAudit(context.Background(), &store.AuditEvent{
		Actor: "alice", Action: "session.record",
		Detail: fmt.Sprintf("target:db-01 cred_user:root file:%s bytes:%d sha256:%s chain:ab", name, len(body), hex.EncodeToString(sum[:])),
	}); err != nil {
		t.Fatal(err)
	}
}

const wipeCast = "{\"version\":2,\"width\":80,\"height\":24}\n" +
	"[0.5,\"o\",\"$ ls\\r\\n\"]\n" +
	"[0.9,\"o\",\"data  logs\\r\\n$ \"]\n" +
	"[60.0,\"o\",\"rm -rf data\\r\\n\"]\n" +
	"[61.0,\"o\",\"$ exit\\r\\n\"]\n"

// TestRecordingSummary: an auditor asks what is in a recording and is told —
// the trail's facts, the recording's own, and the line a deny pattern matches
// with the time to seek to — and the asking is itself on the trail.
func TestRecordingSummary(t *testing.T) {
	dir := t.TempDir()
	srv, st := newTestServerOpts(t, nil, api.Options{RecordingDir: dir, CommandGuard: denyGuard(t, `rm\s+-rf`)})
	stampedCast(t, st, dir, "100_db-01_alice.cast", wipeCast)
	auditor := seedUser(t, srv, "theo", "auditor")

	code, data := do(t, srv, http.MethodGet, "/api/recordings/100_db-01_alice.cast/summary", auditor, nil)
	if code != http.StatusOK {
		t.Fatalf("summary: status %d body %s", code, data)
	}
	m := jsonMap(t, data)
	if m["kind"] != "asciicast" || m["audited"] != true || m["target"] != "db-01" || m["actor"] != "alice" || m["patterns"].(float64) != 1 {
		t.Fatalf("facts = %s", data)
	}
	if len(m["sha256"].(string)) != 64 {
		t.Fatalf("sha256 = %v", m["sha256"])
	}
	c := m["content"].(map[string]any)
	if c["duration_seconds"].(float64) != 61 || c["events"].(float64) != 4 || c["lines"].(float64) != 4 ||
		c["width"].(float64) != 80 || c["longest_idle_at_seconds"].(float64) != 0.9 {
		t.Fatalf("content = %v", c)
	}
	notable := c["notable"].([]any)
	if len(notable) != 1 {
		t.Fatalf("notable = %v, want the one rm line", notable)
	}
	n := notable[0].(map[string]any)
	// Timed from where the line began: the prompt printed at 0.9.
	if n["line"] != "$ rm -rf data" || n["pattern"] != `rm\s+-rf` || n["at_seconds"].(float64) != 0.9 {
		t.Fatalf("notable line = %v", n)
	}

	rows := auditRows(t, st, "session.summary")
	if len(rows) != 1 || rows[0].Actor != "theo" {
		t.Fatalf("session.summary rows = %+v", rows)
	}
	want := fmt.Sprintf("file:100_db-01_alice.cast sha256:%s audited:true patterns:1 notable:1", m["sha256"])
	if rows[0].Detail != want {
		t.Fatalf("session.summary detail = %q, want %q", rows[0].Detail, want)
	}
	// Reading a summary is not a replay, and is not recorded as one.
	if n := len(auditRows(t, st, "session.playback")); n != 0 {
		t.Fatalf("session.playback rows = %d after a summary, want 0", n)
	}

	// read_audit only; a missing file and a non-recording name are refused.
	user := seedUser(t, srv, "uma", "user")
	if code, _ := do(t, srv, http.MethodGet, "/api/recordings/100_db-01_alice.cast/summary", user, nil); code != http.StatusForbidden {
		t.Fatalf("a plain user asking for a summary: status %d, want 403", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/recordings/999_gone_x.cast/summary", auditor, nil); code != http.StatusNotFound {
		t.Fatalf("summary of a missing recording: status %d, want 404", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/recordings/notes.txt/summary", auditor, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("summary of a non-recording name: status %d, want 422", code)
	}
}

// TestRecordingSummarySaysWhenNothingWasLookedFor: with no deny list the
// summary still gives the facts, and says zero patterns were applied — so an
// empty notable list cannot be read as a clean session. An unstamped file is
// reported as not audited, exactly as playback reports it.
func TestRecordingSummarySaysWhenNothingWasLookedFor(t *testing.T) {
	dir := t.TempDir()
	srv, _ := newTestServerOpts(t, nil, api.Options{RecordingDir: dir})
	if err := os.WriteFile(filepath.Join(dir, "200_db-01_mallory.cast"), []byte(wipeCast), 0o600); err != nil {
		t.Fatal(err)
	}
	code, data := do(t, srv, http.MethodGet, "/api/recordings/200_db-01_mallory.cast/summary", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("summary: status %d body %s", code, data)
	}
	m := jsonMap(t, data)
	if m["patterns"].(float64) != 0 || m["audited"] != false {
		t.Fatalf("facts = %s, want patterns 0 and audited false", data)
	}
	c := m["content"].(map[string]any)
	if len(c["notable"].([]any)) != 0 || c["events"].(float64) != 4 {
		t.Fatalf("content = %v", c)
	}
}

// TestRecordingSummaryOfAKindWithNoText: a desktop recording has no text to
// read, so its summary is the trail's facts and no content — not an error,
// and not an empty content block that would look examined.
func TestRecordingSummaryOfAKindWithNoText(t *testing.T) {
	dir := t.TempDir()
	srv, st := newTestServerOpts(t, nil, api.Options{RecordingDir: dir, CommandGuard: denyGuard(t, `rm\s+-rf`)})
	stampedCast(t, st, dir, "300_win-01_alice.guac", "4.size,1.0,4.1024,3.768;")
	stampedCast(t, st, dir, "400_win-01_alice.winrm.log", "PS> whoami\r\ncontoso\\alice\r\nPS> rm -rf C:\\data\r\n")

	code, data := do(t, srv, http.MethodGet, "/api/recordings/300_win-01_alice.guac/summary", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("desktop summary: status %d body %s", code, data)
	}
	m := jsonMap(t, data)
	if m["kind"] != "guacamole" || m["audited"] != true {
		t.Fatalf("desktop facts = %s", data)
	}
	if _, has := m["content"]; has {
		t.Fatalf("a desktop recording was given a content summary: %s", data)
	}

	// A transcript IS text: no timing, the same lines.
	code, data = do(t, srv, http.MethodGet, "/api/recordings/400_win-01_alice.winrm.log/summary", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("transcript summary: status %d body %s", code, data)
	}
	c := jsonMap(t, data)["content"].(map[string]any)
	notable := c["notable"].([]any)
	if c["lines"].(float64) != 3 || len(notable) != 1 || notable[0].(map[string]any)["line"] != `PS> rm -rf C:\data` {
		t.Fatalf("transcript content = %v", c)
	}
}
