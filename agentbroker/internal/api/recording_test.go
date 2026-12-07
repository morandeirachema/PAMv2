package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

const recordingPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: ssh
    tool: ssh_exec
    agents: [bot]
    when: { args.target: sshd }
    effect: allow
  - id: prd
    tool: ssh_exec
    agents: [bot]
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre-oncall]
`

// movedStore reads every retained result as if a database write had filed it
// under another run (call_results.session_id rewritten).
type movedStore struct {
	*memstore.Memstore
	to string
}

func (m movedStore) GetCallResult(ctx context.Context, callID string) (*store.CallResult, error) {
	r, err := m.Memstore.GetCallResult(ctx, callID)
	if err == nil {
		r.SessionID = m.to
	}
	return r, err
}

// unrecordableStore refuses every retained result.
type unrecordableStore struct{ *memstore.Memstore }

func (unrecordableStore) PutCallResult(context.Context, *store.CallResult) error {
	return errors.New("disk full")
}

// replicaOver is another api.Server over st (a wrapper of h's store) with the
// same vault, verifier and session key: a second pod reading the same rows.
func replicaOver(t *testing.T, h *mcpHarness, st store.Store, tweak func(*api.Options)) *mcpHarness {
	t.Helper()
	opts := api.Options{Version: "test-b", Agents: h.verifier, Broker: newBrokerOver(t, h.st, recordingPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	if tweak != nil {
		tweak(&opts)
	}
	s, err := api.New(st, h.vault, h.resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}, vault: h.vault, verifier: h.verifier, resolver: h.resolver, botKey: h.botKey, rogueKey: h.rogueKey}
}

// TestSessionRecording (Phase 32): with retention on, what each executed call
// returned to the agent — directly, and after a human approved it — is
// retained sealed, readable by an auditor under its run, re-verified against
// the executed chain row, redacted exactly as the agent saw it, and gone after
// the sweep; every read is recorded; a row moved to another run or carrying
// another call's envelope is refused, not served.
func TestSessionRecording(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, recordingPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.ResultRetention = 24 * time.Hour
		o.AdminMCP = true
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ctx := context.Background()
	for _, name := range []string{"sshd", "prd"} {
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	}
	var bob, carol struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)

	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": args})
		return callResult(t, out)
	}
	// The host prints the password the broker opened: the agent gets the token.
	showpw := call(map[string]any{"target": "sshd", "command": "showpw"})
	uptime := call(map[string]any{"target": "sshd", "command": "uptime"})
	if showpw["status"] != "executed" || showpw["result"].(map[string]any)["output"] != "password=[REDACTED:credential]\n" || uptime["status"] != "executed" {
		t.Fatalf("%v\n%v", showpw, uptime)
	}
	// A parked call executes when a human approves it; the agent collects it.
	parked := call(map[string]any{"target": "prd", "command": "systemctl restart nginx"})
	if parked["status"] != "pending_approval" {
		t.Fatalf("%v", parked)
	}
	approvedID := parked["call_id"].(string)
	if _, err := h.st.GetCallResult(ctx, approvedID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a parked call has a recording before it ran: %v", err)
	}
	h.want(h.do("POST", "/api/approvals/"+approvedID+"/approve", bob.Token, map[string]any{"reason": "window"}, nil), 200)
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": parked["resume_token"]})
	collected := callResult(t, out)
	if collected["status"] != "executed" {
		t.Fatalf("%v", collected)
	}

	read := func(hh *mcpHarness, key, sess, callID string, want int) map[string]any {
		t.Helper()
		var body map[string]any
		hh.want(hh.do("GET", "/api/runs/"+sess+"/results/"+callID, key, nil, &body), want)
		return body
	}
	// Each recorded result is what the agent got, verified against the chain.
	for _, c := range []map[string]any{showpw, uptime, collected} {
		id := c["call_id"].(string)
		body := read(h, carol.Token, sid, id, 200)
		if body["verified"] != true || body["call"] != id || body["session"] != sid || body["agent"] != "bot" || body["tool"] != "ssh_exec" ||
			body["chain_result_sha256"] != body["result_sha256"] || body["chain_id"].(float64) <= 0 {
			t.Fatalf("%v", body)
		}
		if !reflect.DeepEqual(body["result"], c["result"]) {
			t.Fatalf("retained %v, the agent got %v", body["result"], c["result"])
		}
	}
	if out := read(h, carol.Token, sid, approvedID, 200)["result"].(map[string]any)["output"]; out != "ran: systemctl restart nginx\n" {
		t.Fatalf("approved call retained %q", out)
	}
	// The auditor's own assistant reads the same thing through /admin/mcp,
	// recorded as the same read.
	asid := h.adminInit(carol.Token)
	sc, msg := h.adminCall(carol.Token, asid, "pam___get_result", map[string]any{"session": sid, "call": approvedID})
	if got, _ := sc.(map[string]any); msg != "" || got["verified"] != true || got["result"].(map[string]any)["output"] != "ran: systemctl restart nginx\n" {
		t.Fatalf("pam___get_result: %v %q", sc, msg)
	}
	if _, msg := h.adminCall(carol.Token, asid, "pam___get_result", map[string]any{"session": "another-run", "call": approvedID}); !strings.Contains(msg, "no recorded result") {
		t.Fatalf("pam___get_result under another run: %q", msg)
	}

	// The plaintext the host printed never rests: not in any stored field, not
	// in the opened envelope.
	for _, c := range []map[string]any{showpw, uptime, collected} {
		id := c["call_id"].(string)
		r, err := h.st.GetCallResult(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		row, _ := json.Marshal(r)
		plain, err := h.vault.Decrypt(ctx, r.Sealed, store.CallResultAAD(id, sid))
		if err != nil || strings.Contains(string(row)+r.Sealed+plain, "vaulted-pw") || strings.Contains(r.Sealed, "ran:") {
			t.Fatalf("row %s / %q / %v", row, plain, err)
		}
	}

	// Addressing: a call is read only under its own run; unknowns are 404.
	sid2 := h.initialize(h.botKey)
	read(h, carol.Token, sid2, showpw["call_id"].(string), 404)
	read(h, carol.Token, sid, "0123456789abcdef01234567", 404)
	// Humans only: an agent key and a wrong key are opaque 401s.
	read(h, h.botKey, sid, showpw["call_id"].(string), 401)
	read(h, "wrong", sid, showpw["call_id"].(string), 401)

	// Every served read is in the trail under the reader.
	var evs []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=500", adminKey, nil, &evs), 200)
	reads := 0
	for _, e := range evs {
		if e.Action == store.ActionRunResultRead && e.Actor == "carol" && strings.Contains(e.Detail, "served:true verified:true") {
			reads++
		}
	}
	if reads != 5 { // four over REST, one through the assistant
		t.Fatalf("%d result reads recorded, want 5", reads)
	}

	// A row filed under another run (as a database write would move it) does
	// not open under that run, and the original run no longer finds it.
	moved := replicaOver(t, h, movedStore{Memstore: h.st, to: sid2}, func(o *api.Options) { o.ResultRetention = 24 * time.Hour })
	body := read(moved, carol.Token, sid2, showpw["call_id"].(string), 409)
	if !strings.Contains(body["error"].(string), "altered or moved") {
		t.Fatalf("%v", body)
	}
	read(moved, carol.Token, sid, showpw["call_id"].(string), 404)

	// Another call's envelope written into this call's row does not open.
	donor, _ := h.st.GetCallResult(ctx, uptime["call_id"].(string))
	if err := h.st.Rewrap(ctx, func(it store.RewrapItem) (string, error) {
		if it.Kind == store.RewrapCallResult && it.CallID == showpw["call_id"] {
			return donor.Sealed, nil
		}
		return it.Token, nil
	}); err != nil {
		t.Fatal(err)
	}
	read(h, carol.Token, sid, showpw["call_id"].(string), 409)
	h.want(h.do("GET", "/api/audit?limit=500", adminKey, nil, &evs), 200)
	refused := 0
	for _, e := range evs {
		if e.Action == store.ActionRunResultRead && strings.Contains(e.Detail, "served:false reason:unopenable") {
			refused++
		}
	}
	if refused != 2 {
		t.Fatalf("%d refused reads recorded, want 2", refused)
	}

	// The sweep expires what is past its retention; reads then 404, and one
	// summary row records it.
	n, err := api.SweepCallResults(ctx, h.st, time.Now().Add(25*time.Hour))
	if err != nil || n != 3 {
		t.Fatalf("swept %d %v", n, err)
	}
	read(h, carol.Token, sid, uptime["call_id"].(string), 404)
	h.want(h.do("GET", "/api/audit?limit=500", adminKey, nil, &evs), 200)
	if evs[0].Action != store.ActionRunResultsExpired || evs[0].Actor != "system" || !strings.HasPrefix(evs[0].Detail, "count:3 ") {
		t.Fatalf("%+v", evs[0])
	}
	if n, _ := api.SweepCallResults(ctx, h.st, time.Now().Add(25*time.Hour)); n != 0 {
		t.Fatalf("second sweep %d", n)
	}
}

// With retention off (the default) nothing is written and the endpoint says
// why; a recording the store refuses is trailed and alerted, and the call
// still ran (Phase 32).
func TestSessionRecordingOffAndUnrecorded(t *testing.T) {
	h := newMCPHarness(t, recordingPolicy)
	ctx := context.Background()
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	res := callResult(t, out)
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	if _, err := h.st.GetCallResult(ctx, res["call_id"].(string)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("recorded with retention off: %v", err)
	}
	var body map[string]any
	h.want(h.do("GET", "/api/runs/"+sid+"/results/"+res["call_id"].(string), adminKey, nil, &body), 404)
	if !strings.Contains(body["error"].(string), "session recording is off") {
		t.Fatalf("%v", body)
	}

	// A replica with retention on whose store refuses the row.
	rec := alert.NewRecorder()
	r := replicaOver(t, h, unrecordableStore{h.st}, func(o *api.Options) {
		o.ResultRetention = time.Hour
		o.Alerts = rec
	})
	_, out = r.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	res = callResult(t, out)
	if res["status"] != "executed" {
		t.Fatalf("an unrecordable result changed the outcome: %v", res)
	}
	var evs []store.AuditEvent
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	found := false
	for _, e := range evs {
		if e.Action == store.ActionRunResultUnrecorded {
			found = e.Actor == "system" && strings.Contains(e.Detail, "call:"+res["call_id"].(string)) && strings.Contains(e.Detail, `reason:"store: disk full"`)
		}
	}
	if !found {
		t.Fatalf("no unrecorded row: %v", evs)
	}
	select {
	case ev := <-rec.Events:
		if ev.Type != store.ActionRunResultUnrecorded || ev.Actor != "bot" {
			t.Fatalf("%+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no alert for an unrecorded result")
	}
}

// TestSessionRecordingPostgres runs the recording over a real database: the
// row the store holds is sealed (no plaintext at rest), a row moved to another
// run by SQL is refused, a row carrying another call's envelope is refused, and
// the sweep is one DELETE (PAM_TEST_DATABASE_URL).
func TestSessionRecordingPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, "SET search_path TO "+pgstore.DefaultSchema); err != nil {
		t.Fatal(err)
	}

	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	eng, err := policy.Load(strings.NewReader(recordingPolicy))
	if err != nil {
		t.Fatal(err)
	}
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	chain, err := auditchain.New(key, sk, st)
	if err != nil {
		t.Fatal(err)
	}
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "test", Agents: agentid.NewStaticVerifier(st),
		Broker: broker.New(eng, broker.NewRegistry(), chain), SessionKey: []byte("0123456789abcdef0123456789abcdef"), ResultRetention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	h := &mcpHarness{harness: &harness{t: t, srv: srv}}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver"}, nil), 201)
	var ag struct {
		Key string `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice"}, &ag), 201)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-01", "host": "10.0.0.5"}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(tgt["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(ag.Key)
	var ids []string
	for range 2 {
		_, out := h.rpc(ag.Key, sid, "", "tools/call", map[string]any{"name": "list_targets"})
		res := callResult(t, out)
		if res["status"] != "executed" {
			t.Fatalf("%v", res)
		}
		ids = append(ids, res["call_id"].(string))
	}
	path := func(sess, id string) string { return "/api/runs/" + sess + "/results/" + id }
	var body map[string]any
	h.want(h.do("GET", path(sid, ids[0]), adminKey, nil, &body), 200)
	if body["verified"] != true || !strings.Contains(fmt.Sprint(body["result"]), "web-01") {
		t.Fatalf("%v", body)
	}
	// Nothing readable rests in the table.
	var plain int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM call_results WHERE sealed LIKE '%web-01%' OR sealed NOT LIKE 'v2:%'`).Scan(&plain); err != nil || plain != 0 {
		t.Fatalf("plaintext at rest: %d %v", plain, err)
	}
	// Moved to another run by SQL: refused there, absent here.
	if _, err := conn.Exec(ctx, `UPDATE call_results SET session_id = 'another-run' WHERE call_id = $1`, ids[0]); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("GET", path("another-run", ids[0]), adminKey, nil, nil), 409)
	h.want(h.do("GET", path(sid, ids[0]), adminKey, nil, nil), 404)
	if _, err := conn.Exec(ctx, `UPDATE call_results SET session_id = $2 WHERE call_id = $1`, ids[0], sid); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("GET", path(sid, ids[0]), adminKey, nil, nil), 200)
	// Another call's envelope in this row: refused.
	if _, err := conn.Exec(ctx, `UPDATE call_results SET sealed = (SELECT sealed FROM call_results WHERE call_id = $1) WHERE call_id = $2`, ids[0], ids[1]); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("GET", path(sid, ids[1]), adminKey, nil, nil), 409)
	// The sweep.
	if n, err := api.SweepCallResults(ctx, st, time.Now().Add(2*time.Hour)); err != nil || n != 2 {
		t.Fatalf("swept %d %v", n, err)
	}
	h.want(h.do("GET", path(sid, ids[0]), adminKey, nil, nil), 404)
}
