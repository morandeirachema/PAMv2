package siem

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
)

// collector is an in-process HTTPS SIEM endpoint: it parses every NDJSON body
// it is sent, records the row ids in arrival order, and can be told to refuse
// (failN), to require a bearer, or to hang.
type collector struct {
	srv *httptest.Server

	mu       sync.Mutex
	ids      []int64
	recs     []map[string]any
	batches  []string
	types    []string
	auths    []string
	bodies   [][]byte
	sigs     []string
	token    string // required bearer, "" = none
	inflight atomic.Int32
	maxIn    atomic.Int32
	failN    atomic.Int32
	failCode int
	hang     chan struct{}
	hits     atomic.Int32
	delay    time.Duration
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{failCode: http.StatusServiceUnavailable}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(c.serve))
	t.Cleanup(func() {
		c.mu.Lock()
		if c.hang != nil {
			close(c.hang)
			c.hang = nil
		}
		c.mu.Unlock()
		c.srv.Close()
	})
	return c
}

func (c *collector) serve(w http.ResponseWriter, r *http.Request) {
	n := c.inflight.Add(1)
	defer c.inflight.Add(-1)
	for {
		m := c.maxIn.Load()
		if n <= m || c.maxIn.CompareAndSwap(m, n) {
			break
		}
	}
	c.hits.Add(1)
	c.mu.Lock()
	hang, delay, token := c.hang, c.delay, c.token
	c.mu.Unlock()
	if hang != nil {
		select {
		case <-hang:
		case <-r.Context().Done():
			return
		}
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.auths = append(c.auths, r.Header.Get("Authorization"))
	c.mu.Unlock()
	if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if c.failN.Load() > 0 {
		c.failN.Add(-1)
		w.WriteHeader(c.failCode)
		return
	}
	var recs []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		recs = append(recs, m)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range recs {
		c.ids = append(c.ids, uid(m))
		c.recs = append(c.recs, m)
	}
	c.batches = append(c.batches, r.Header.Get(HeaderBatch))
	c.types = append(c.types, r.Header.Get("Content-Type"))
	c.bodies = append(c.bodies, body)
	c.sigs = append(c.sigs, r.Header.Get("X-PAMvMCP-Signature"))
	w.WriteHeader(http.StatusAccepted)
}

func uid(m map[string]any) int64 {
	md, _ := m["metadata"].(map[string]any)
	f, _ := md["uid"].(float64)
	return int64(f)
}

func (c *collector) received() []int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int64(nil), c.ids...)
}

func (c *collector) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.srv.Certificate())
	return p
}

func (c *collector) sink(t *testing.T, tokenFile, secret string) *HTTPSink {
	t.Helper()
	s, err := NewHTTP(HTTPConfig{URL: c.srv.URL + "/ingest", TokenFile: tokenFile, Secret: secret, CA: c.pool(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sending wraps a sink and counts the batches inside Send at once, across
// every sink it wraps: what one exporter at a time means, measured where the
// exporters are. The collector's own count is the server's view, which still
// holds a request the exporter has already cancelled.
type sending struct {
	Sink
	in, max *atomic.Int32
}

func (s sending) Send(ctx context.Context, recs []Record) error {
	n := s.in.Add(1)
	defer s.in.Add(-1)
	for {
		m := s.max.Load()
		if n <= m || s.max.CompareAndSwap(m, n) {
			break
		}
	}
	return s.Sink.Send(ctx, recs)
}

// clock is a settable time source shared by exporters under test.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Now()} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// appendRows writes n trail rows and returns their ids.
func appendRows(t *testing.T, st store.Store, n int, action string) []int64 {
	t.Helper()
	ids := make([]int64, 0, n)
	for i := 0; i < n; i++ {
		ev := &store.AuditEvent{Actor: "admin", Action: action, Detail: fmt.Sprintf("n:%d", i)}
		if err := st.AppendAudit(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, ev.ID)
	}
	return ids
}

// cursorOf reads the stored cursor (0 when unset).
func cursorOf(t *testing.T, st store.Store) int64 {
	t.Helper()
	v, err := st.GetSetting(context.Background(), CursorKey)
	if errors.Is(err, store.ErrNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	fmt.Sscan(v, &n)
	return n
}

// trailIDs is every row id in the trail, oldest first.
func trailIDs(t *testing.T, st store.Store) []int64 {
	t.Helper()
	evs, err := st.ListAuditAfter(context.Background(), 0, store.MaxAuditPage)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, len(evs))
	for i, e := range evs {
		ids[i] = e.ID
	}
	return ids
}

// actions counts the trail rows by action.
func actions(t *testing.T, st store.Store) map[string][]store.AuditEvent {
	t.Helper()
	evs, err := st.ListAuditAfter(context.Background(), 0, store.MaxAuditPage)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]store.AuditEvent{}
	for _, e := range evs {
		out[e.Action] = append(out[e.Action], e)
	}
	return out
}

// casStore records every cursor value written, to prove it only moves forward.
type casStore struct {
	*memstore.Memstore
	mu      sync.Mutex
	cursors []int64
}

func (c *casStore) SwapSetting(ctx context.Context, key, old, value string) error {
	err := c.Memstore.SwapSetting(ctx, key, old, value)
	if err == nil && key == CursorKey {
		var n int64
		fmt.Sscan(value, &n)
		c.mu.Lock()
		c.cursors = append(c.cursors, n)
		c.mu.Unlock()
	}
	return err
}

func (c *casStore) written() []int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int64(nil), c.cursors...)
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// lastErr is the exporter's last error, as its status reports it.
func lastErr(e *Exporter) string {
	s, _ := e.Status(context.Background())
	return s.LastError
}
