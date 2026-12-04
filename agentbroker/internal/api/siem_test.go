package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/ocsf"
	"github.com/morandeirachema/pamv2/agentbroker/internal/siem"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// siemCollector is an in-process HTTPS SIEM: it parses each NDJSON batch and
// keeps the OCSF records in arrival order. hang, while open, holds every
// request until the test ends; inflight counts requests being served.
type siemCollector struct {
	srv      *httptest.Server
	mu       sync.Mutex
	recs     []map[string]any
	hang     chan struct{}
	delay    time.Duration
	inflight atomic.Int32
	maxIn    atomic.Int32
}

func newSIEMCollector(t *testing.T, hang bool) *siemCollector {
	t.Helper()
	c := &siemCollector{}
	if hang {
		c.hang = make(chan struct{})
	}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := c.inflight.Add(1)
		defer c.inflight.Add(-1)
		for m := c.maxIn.Load(); n > m && !c.maxIn.CompareAndSwap(m, n); m = c.maxIn.Load() {
		}
		if c.hang != nil {
			select {
			case <-c.hang:
			case <-r.Context().Done():
			}
			return
		}
		time.Sleep(c.delay)
		body, _ := io.ReadAll(r.Body)
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		c.mu.Lock()
		defer c.mu.Unlock()
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				c.recs = append(c.recs, m)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		if c.hang != nil {
			close(c.hang)
		}
		c.srv.Close()
	})
	return c
}

func (c *siemCollector) sink(t *testing.T) siem.Sink {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(c.srv.Certificate())
	s, err := siem.NewHTTP(siem.HTTPConfig{URL: c.srv.URL + "/ingest", CA: pool, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (c *siemCollector) records() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.recs...)
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// GET /api/siem/status (read_audit) reports the cluster's cursor, head, lag
// and leader beside this replica's export; off, it says so; an agent key or
// no key is a 401 and a human without read_audit cannot exist (every role
// has it), so the auditor is the floor.
func TestSIEMStatus(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.want(h.do("GET", "/api/siem/status", adminKey, nil, nil), 200)
	var off map[string]any
	h.do("GET", "/api/siem/status", adminKey, nil, &off)
	if off["enabled"] != false {
		t.Fatalf("off: %v", off)
	}

	st := memstore.New()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	c := newSIEMCollector(t, false)
	exp, err := siem.New(st, siem.Config{Sink: c.sink(t), Interval: 10 * time.Millisecond, Log: quietLog(), Replica: "replica-a"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "test", SIEM: exp})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	hs := &harness{t: t, srv: srv, st: st}
	var u struct {
		Token string `json:"token"`
	}
	hs.want(hs.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &u), 201)
	hs.want(hs.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-01", "host": "10.0.0.5"}, nil), 201)

	var before siem.Status
	hs.want(hs.do("GET", "/api/siem/status", u.Token, nil, &before), 200)
	if !before.Enabled || before.Sink != "https" || before.Cursor != 0 || before.Lag < 2 || before.Leader != "" || before.Leading {
		t.Fatalf("before the export ran: %+v", before)
	}
	rctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { exp.Run(rctx); close(done) }()
	waitUntil(t, "the export at the head", func() bool {
		var s siem.Status
		hs.do("GET", "/api/siem/status", u.Token, nil, &s)
		return s.Lag == 0 && s.Cursor == s.Head && s.Head > 0
	})
	var after siem.Status
	hs.want(hs.do("GET", "/api/siem/status", adminKey, nil, &after), 200)
	if after.Leader != "replica-a" || !after.Leading || after.Shipped < 2 || after.LastSuccess == nil {
		t.Fatalf("after: %+v", after)
	}
	stop()
	<-done
	hs.want(hs.do("GET", "/api/siem/status", "", nil, nil), 401)
	hs.want(hs.do("GET", "/api/siem/status", "pamd_not-a-human", nil, nil), 401)
}

// Rows the broker writes for real calls leave as OCSF in id order: an
// executed call as API Activity, a denial as a Detection Finding.
func TestSIEMExportsBrokerRows(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	if callResult(t, out)["status"] != "executed" {
		t.Fatalf("%v", out)
	}
	rsid := h.initialize(h.rogueKey)
	_, out = h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	if callResult(t, out)["status"] != "denied" {
		t.Fatalf("%v", out)
	}
	c := newSIEMCollector(t, false)
	exp, _ := siem.New(h.st, siem.Config{Sink: c.sink(t), Batch: 4, Interval: 10 * time.Millisecond, Log: quietLog()})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go exp.Run(ctx)
	head := func() int64 { _, hd, _ := h.st.AuditBacklog(context.Background(), 0, 0); return hd }()
	waitUntil(t, "every row at the collector", func() bool {
		r := c.records()
		return len(r) > 0 && int64(r[len(r)-1]["metadata"].(map[string]any)["uid"].(float64)) == head
	})
	var last float64
	seen := map[string]float64{}
	for _, r := range c.records() {
		u := r["metadata"].(map[string]any)["uid"].(float64)
		if u <= last {
			t.Fatalf("uids out of order: %v after %v", u, last)
		}
		last = u
		seen[r["message"].(string)] = r["class_uid"].(float64)
	}
	if seen[store.ActionToolCallExecuted] != ocsf.ClassAPIActivity || seen[store.ActionToolCallDenied] != ocsf.ClassDetectionFinding || seen["agent.create"] != ocsf.ClassAPIActivity {
		t.Fatalf("classes: %v", seen)
	}
}

// A SIEM that hangs costs a brokered call nothing: with the exporter stuck
// inside a Send, tool calls answer at their usual speed.
func TestSIEMHungSinkDoesNotSlowCalls(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	c := newSIEMCollector(t, true)
	exp, _ := siem.New(h.st, siem.Config{Sink: c.sink(t), Interval: 10 * time.Millisecond, Timeout: 30 * time.Second, Log: quietLog()})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go exp.Run(ctx)
	waitUntil(t, "the exporter stuck in a send", func() bool { return c.inflight.Load() == 1 })
	sid := h.initialize(h.botKey)
	start := time.Now()
	for i := 0; i < 5; i++ {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
		if callResult(t, out)["status"] != "executed" {
			t.Fatalf("%v", out)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("five calls took %v with the SIEM hung", d)
	}
	if c.inflight.Load() != 1 || c.maxIn.Load() != 1 {
		t.Fatalf("the hung send should still be the only one: inflight %d max %d", c.inflight.Load(), c.maxIn.Load())
	}
	s, _ := exp.Status(context.Background())
	if !s.Leading || s.Shipped != 0 || s.Lag == 0 {
		t.Fatalf("status with the sink hung: %+v", s)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
