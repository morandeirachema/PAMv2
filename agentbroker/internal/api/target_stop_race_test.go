package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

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
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// switchAtOnce sends n disables (or enables) of one target at the same
// moment, alternating between two replicas, each with a reason of its own,
// and returns how many were answered 200 and how many 409. Any other status
// is returned as an error: it runs on goroutines, which must not fail the test.
func switchAtOnce(a, b *mcpHarness, id int, verb string, n int) (won, lost int, err error) {
	var wg sync.WaitGroup
	codes := make(chan int, n)
	for i := range n {
		base := a.srv.URL
		if i%2 == 1 {
			base = b.srv.URL
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, _ := json.Marshal(map[string]any{"reason": fmt.Sprintf("%s by caller %d", verb, i)})
			req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/targets/%d/%s", base, id, verb), bytes.NewReader(body))
			req.Header.Set("X-API-Key", adminKey)
			req.Header.Set("Content-Type", "application/json")
			resp, rerr := http.DefaultClient.Do(req)
			if rerr != nil {
				codes <- -1
				return
			}
			resp.Body.Close()
			codes <- resp.StatusCode
		}()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		switch c {
		case 200:
			won++
		case 409:
			lost++
		default:
			err = fmt.Errorf("a %s answered %d", verb, c)
		}
	}
	return won, lost, err
}

// stopRace is the stop under contention, over whatever store the two
// replicas share: of eight humans disabling one target at once exactly one
// does, one row says so and names the reason that is on the target; the
// agent's next call on either replica is stopped for that reason; of eight
// enabling it at once exactly one does; and the target works as before.
func stopRace(t *testing.T, st store.Store, a, b *mcpHarness, host *sshtest.Server) {
	t.Helper()
	ctx := context.Background()
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "rita", "role": "approver"}, nil), 201)
	var ag struct {
		Key string `json:"key"`
	}
	a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": "racer", "owner": "rita"}, &ag), 201)
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "race", "host": host.Host, "port": host.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "racer"}, nil), 201)
	uptime := map[string]any{"target": "race", "command": "uptime"}
	if res := call(b, ag.Key, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("before the stop: %v", res)
	}
	rowsOf := func(action string) []store.AuditEvent {
		t.Helper()
		evs, err := st.ListAudit(ctx, store.MaxAuditPage)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.AuditEvent
		for _, ev := range evs {
			if ev.Action == action && strings.Contains(ev.Detail, "target:race ") {
				out = append(out, ev)
			}
		}
		return out
	}

	won, lost, err := switchAtOnce(a, b, id, "disable", 8)
	if err != nil || won != 1 || lost != 7 {
		t.Fatalf("eight disables at once: %d took, %d were refused, %v", won, lost, err)
	}
	stopped, err := st.GetTarget(ctx, int64(id))
	if err != nil || !stopped.Disabled() || !strings.HasPrefix(stopped.DisabledReason, "disable by caller ") {
		t.Fatalf("the target: %+v %v", stopped, err)
	}
	if rows := rowsOf(store.ActionTargetDisabled); len(rows) != 1 || !strings.Contains(rows[0].Detail, `reason:"`+stopped.DisabledReason+`"`) {
		t.Fatalf("target.disabled rows: %+v (the target says %q)", rows, stopped.DisabledReason)
	}
	for name, h := range map[string]*mcpHarness{"A": a, "B": b} {
		res := call(h, ag.Key, "ssh_exec", uptime)
		if res["status"] != "failed" || res["reason"] != notAuthorized {
			t.Fatalf("on %s after the stop: %v", name, res)
		}
		chain, err := st.ListChain(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		last := chain[len(chain)-1]
		if last.Action != broker.ActionToolCallStopped || !strings.Contains(last.Detail, "call:"+res["call_id"].(string)) ||
			!strings.Contains(last.Detail, "target race is disabled: "+stopped.DisabledReason) {
			t.Fatalf("on %s the call's last row: %+v", name, last)
		}
	}

	won, lost, err = switchAtOnce(a, b, id, "enable", 8)
	if err != nil || won != 1 || lost != 7 {
		t.Fatalf("eight enables at once: %d took, %d were refused, %v", won, lost, err)
	}
	if rows := rowsOf(store.ActionTargetEnabled); len(rows) != 1 || !strings.Contains(rows[0].Detail, "disabled_at:"+stopped.DisabledAt.UTC().Format(time.RFC3339)) {
		t.Fatalf("target.enabled rows: %+v", rows)
	}
	if got, err := st.GetTarget(ctx, int64(id)); err != nil || got.Disabled() || got.DisabledBy != "" || got.DisabledReason != "" {
		t.Fatalf("the target after the release: %+v %v", got, err)
	}
	if res := call(a, ag.Key, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("after the release: %v", res)
	}
	if cmds := strings.Join(host.Commands(), "|"); cmds != "uptime|uptime" {
		t.Fatalf("the host ran %q", cmds)
	}
}

// TestTargetStopRace is stopRace over the in-memory store; the sixteen
// requests raised two alerts, one for the stop that took and one for the
// release that did.
func TestTargetStopRace(t *testing.T) {
	host := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	a := newMCPHarnessWith(t, stopPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts = rec
	})
	b := replicaWithAlerts(t, a, stopPolicy, rec)
	stopRace(t, a.st, a, b, host)
	if types := collectAlerts(rec); types[store.ActionTargetDisabled] != 1 || types[store.ActionTargetEnabled] != 1 {
		t.Fatalf("alerts: %v", types)
	}
}

// TestTargetStopAcrossReplicasPostgres is stopRace on the engine production
// uses, where the claim is one conditional UPDATE and the three columns of
// migration 0030 are read back by every call.
func TestTargetStopAcrossReplicasPostgres(t *testing.T) {
	dsn := os.Getenv("PAM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	host := sshtest.Start(t, "root", "vaulted-pw")
	replica := func() *mcpHarness {
		eng, err := policy.Load(strings.NewReader(stopPolicy))
		if err != nil {
			t.Fatal(err)
		}
		chain, _ := auditchain.New(key, sk, st)
		b := broker.New(eng, broker.NewRegistry(), chain).WithApproval(st, v, time.Hour)
		s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "pg", Agents: agentid.NewStaticVerifier(st), Broker: b,
			SSH: sshexec.Config{Timeout: 5 * time.Second}, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(s.Handler())
		t.Cleanup(hs.Close)
		return &mcpHarness{harness: &harness{t: t, srv: hs}, server: s, broker: b, vault: v}
	}
	stopRace(t, st, replica(), replica(), host)
}
