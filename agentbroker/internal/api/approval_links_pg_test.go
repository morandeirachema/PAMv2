package api_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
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

// TestApprovalLinksAcrossReplicasPostgres runs the link story on the engine
// production uses: a link minted on replica A for a call parked on A is spent
// by four clicks at once, two on A and two on B; exactly one decides, the host
// runs the command once, the agent collects it on B, and no link of the call
// is left in approval_links.
func TestApprovalLinksAcrossReplicasPostgres(t *testing.T) {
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
	rec := alert.NewRecorder()
	replica := func(alerts alert.Notifier) *mcpHarness {
		eng, err := policy.Load(strings.NewReader(linkPolicy))
		if err != nil {
			t.Fatal(err)
		}
		chain, _ := auditchain.New(key, sk, st)
		b := broker.New(eng, broker.NewRegistry(), chain).WithApproval(st, v, time.Hour)
		s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "pg", Agents: agentid.NewStaticVerifier(st), Broker: b,
			SSH: sshexec.Config{Timeout: 5 * time.Second}, SessionKey: []byte("0123456789abcdef0123456789abcdef"),
			Alerts: alerts, ApprovalLinks: true, PublicURL: "https://pam.example.test", ApprovalLinkKey: linkKey})
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(s.Handler())
		t.Cleanup(hs.Close)
		return &mcpHarness{harness: &harness{t: t, srv: hs}, server: s, broker: b, vault: v}
	}
	a, b := replica(rec), replica(nil)

	for _, u := range []map[string]any{
		{"username": "alice", "role": "approver"},
		{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}},
		{"username": "dave", "role": "approver", "groups": []string{"sre-oncall"}},
	} {
		a.want(a.do("POST", "/api/users", adminKey, u, nil), 201)
	}
	var ag struct {
		Key string `json:"key"`
	}
	a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice"}, &ag), 201)
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": host.Host, "port": host.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := a.initialize(ag.Key)
	_, out := a.rpc(ag.Key, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl reload haproxy"}})
	res := callResult(t, out)
	callID, token := res["call_id"].(string), res["resume_token"].(string)
	var ev alert.Event
	select {
	case ev = <-rec.Events:
	case <-time.After(3 * time.Second):
		t.Fatal("no pending alert")
	}
	if ev.Approval == nil || len(ev.Approval.Approvers) != 2 || ev.Approval.Approvers[0].User != "bob" {
		t.Fatalf("card: %+v", ev.Approval)
	}
	u, _ := url.Parse(ev.Approval.Approvers[0].URL)
	link := u.RequestURI()

	var wg sync.WaitGroup
	codes := make(chan int, 4)
	for i := range 4 {
		base := a.srv.URL
		if i%2 == 1 {
			base = b.srv.URL
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := hit(t, base, "POST", link, url.Values{"decision": {"approve"}}, nil, "")
			codes <- code
		}()
	}
	wg.Wait()
	close(codes)
	won := 0
	for c := range codes {
		if c == 200 {
			won++
		} else if c != 404 {
			t.Fatalf("status %d", c)
		}
	}
	if won != 1 {
		t.Fatalf("%d decisions from one link, want 1", won)
	}
	if cmds := host.Commands(); len(cmds) != 1 {
		t.Fatalf("host ran %v", cmds)
	}
	if got := callResult(t, mustRPC(b, ag.Key, sid, "broker/resume", map[string]any{"token": token})); got["status"] != "executed" {
		t.Fatalf("collected on B: %v", got)
	}
	if n, err := st.DeleteApprovalLinks(ctx, callID); err != nil || n != 0 {
		t.Fatalf("links of the decided call left in approval_links: %d %v", n, err)
	}
	rows, err := st.ListAudit(ctx, store.MaxAuditPage)
	if err != nil {
		t.Fatal(err)
	}
	granted := 0
	for _, e := range rows {
		if e.Action == store.ActionApprovalGranted && e.Actor == "bob" && strings.Contains(e.Detail, "via:link") {
			granted++
		}
	}
	if granted != 1 {
		t.Fatalf("%d granted rows under bob", granted)
	}
}
