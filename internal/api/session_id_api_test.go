package api_test

// session_id_api_test.go covers Phase 300: the sessions the API server hosts
// itself — a desktop in the portal, a brokered WinRM run — stamp their id on
// the trail exactly as a proxied session does, so a recording's summary can
// list the rest of its session whichever door the session came through.

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// rowsOfSession returns the actions of every audit row stamped with sid.
func rowsOfSession(t *testing.T, st store.Store, sid string) map[string]int {
	t.Helper()
	events, err := st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, e := range events {
		if session.AuditIDOf(e.Detail) == sid {
			out[e.Action]++
		}
	}
	return out
}

// TestAWinRMRunIsStampedAndItsTranscriptJoinsItsSession: a REST WinRM run is
// supervised under a session id; its run row carries that id, and the summary
// of the transcript it recorded lists the session by it.
func TestAWinRMRunIsStampedAndItsTranscriptJoinsItsSession(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "contoso\\Administrator\r\n"}}
	recDir := t.TempDir()
	srv, st := newTestServerOpts(t, nil, api.Options{WinRM: fake, RecordingDir: recDir, Sessions: session.NewRegistry()})
	_, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-01", "host": "10.0.0.5", "port": 5986, "os_type": "windows", "protocol": "winrm",
	})
	targetID := int64(jsonMap(t, data)["id"].(float64))
	do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": targetID, "username": "Administrator", "secret": "Win-S3cret!"})

	if code, body := do(t, srv, http.MethodPost, "/api/targets/"+itoa(targetID)+"/winrm", testAPIKey, map[string]any{"command": "whoami"}); code != http.StatusOK {
		t.Fatalf("winrm run: %d %s", code, body)
	}
	runs := auditRows(t, st, "winrm.run")
	if len(runs) != 1 {
		t.Fatalf("winrm.run rows = %d, want 1", len(runs))
	}
	sid := session.AuditIDOf(runs[0].Detail)
	if len(sid) != 16 {
		t.Fatalf("winrm.run detail = %q, want it to carry a session id", runs[0].Detail)
	}
	// The row that seeded the target, and every other row of an ordinary
	// request, is exactly as it was.
	for _, e := range auditRows(t, st, "target.create") {
		if session.AuditIDOf(e.Detail) != "" {
			t.Fatalf("a row outside any session was stamped: %s", e.Detail)
		}
	}

	// The transcript's summary finds the session by the id on its stamp.
	file := filepath.Base(strings.Fields(runs[0].Detail[strings.Index(runs[0].Detail, "file:")+len("file:"):])[0])
	code, data := do(t, srv, http.MethodGet, "/api/recordings/"+file+"/summary", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("summary of %s: %d %s", file, code, data)
	}
	sess, ok := jsonMap(t, data)["session"].(map[string]any)
	if !ok || sess["id"] != sid {
		t.Fatalf("summary session = %v, want id %s (body %s)", sess, sid, data)
	}
	if n, _ := sess["counts"].(map[string]any)["winrm.run"].(float64); n != 1 {
		t.Fatalf("session counts = %v, want the one winrm.run", sess["counts"])
	}
}

// TestADesktopSessionIsStamped: a desktop opened in the portal is listed in
// the registry under an id, and its connect row, its recording stamp and its
// end row all carry that same id.
func TestADesktopSessionIsStamped(t *testing.T) {
	g := newJoinGuacd(t, 0)
	recDir := t.TempDir()
	srv, st := newTestServerOpts(t, nil, api.Options{GuacdAddr: g.addr, RecordingDir: recDir, Sessions: session.NewRegistry()})
	_, data := do(t, srv, "POST", "/api/targets", testAPIKey, map[string]any{
		"name": "win-rdp", "host": "10.0.0.9", "port": 3389, "os_type": "windows", "protocol": "rdp",
	})
	id := int64(jsonMap(t, data)["id"].(float64))
	do(t, srv, "POST", "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "Administrator", "secret": "Rdp-S3cret!"})
	_, data = do(t, srv, "POST", "/api/rdp-token", testAPIKey, nil)
	tok := jsonMap(t, data)["token"].(string)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	owner, _, err := websocket.Dial(ctx, wsBase+"/api/targets/"+itoa(id)+"/rdp?token="+tok, &websocket.DialOptions{Subprotocols: []string{"guacamole"}})
	if err != nil {
		t.Fatalf("owner dial: %v", err)
	}
	defer owner.Close(websocket.StatusNormalClosure, "")
	g.nextHandshake(t)
	for {
		_, b, err := owner.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for the desktop: %v", err)
		}
		if strings.Contains(string(b), ownerBlob) {
			break
		}
	}
	_, data = do(t, srv, "GET", "/api/sessions", testAPIKey, nil)
	var live []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &live); err != nil || len(live) != 1 {
		t.Fatalf("sessions = %s", data)
	}
	sid := live[0].ID
	owner.Close(websocket.StatusNormalClosure, "")

	want := []string{"rdp.connect", "rdp.record", "rdp.end"}
	var got map[string]int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got = rowsOfSession(t, st, sid)
		if got["rdp.connect"] == 1 && got["rdp.record"] == 1 && got["rdp.end"] == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, action := range want {
		if got[action] != 1 {
			t.Fatalf("rows stamped with the registry's id %s = %v, want one each of %v", sid, got, want)
		}
	}
}
