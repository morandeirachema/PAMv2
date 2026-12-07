package api_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/siem"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// cursorWatch records every cursor value a replica wrote, in the order the
// writes were accepted across both replicas.
type cursorWatch struct {
	*pgstore.Store
	mu     *sync.Mutex
	writes *[]int64
}

func (w cursorWatch) SwapSetting(ctx context.Context, key, old, value string) error {
	err := w.Store.SwapSetting(ctx, key, old, value)
	if err == nil && key == siem.CursorKey {
		n, _ := strconv.ParseInt(value, 10, 64)
		w.mu.Lock()
		*w.writes = append(*w.writes, n)
		w.mu.Unlock()
	}
	return err
}

// TestSIEMExportPostgres: two replicas (two pools on one database) export the
// trail at once through the settings lease and the compare-and-swap cursor
// (Phase 39): one batch in flight at a time, the cursor only moving forward,
// every row delivered, the survivor carrying on when the leader stops, and the
// status read from the database by either replica.
func TestSIEMExportPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	stA, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stA.Close() })
	stB, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stB.Close() })
	if err := stA.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	appendTrail := func(n int, action string) {
		for i := 0; i < n; i++ {
			if err := stA.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: action, Detail: fmt.Sprintf("n:%d", i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	appendTrail(60, "target.create")
	c := newSIEMCollector(t, false)
	c.delay = 3 * time.Millisecond
	var mu sync.Mutex
	var writes []int64
	// The exporters' own log is kept, not discarded: a hand-over that stalls
	// prints it with the lease and both replicas' status.
	var logs lockedLog
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, _ := siem.New(cursorWatch{stA, &mu, &writes}, siem.Config{Sink: c.sink(t), Batch: 7, Interval: 10 * time.Millisecond, Log: logger, Replica: "replica-a"})
	b, _ := siem.New(cursorWatch{stB, &mu, &writes}, siem.Config{Sink: c.sink(t), Batch: 7, Interval: 10 * time.Millisecond, Log: logger, Replica: "replica-b"})
	ctxA, stopA := context.WithCancel(ctx)
	ctxB, stopB := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.Run(ctxA) }()
	go func() { defer wg.Done(); b.Run(ctxB) }()
	cursor := func() int64 {
		v, err := stA.GetSetting(ctx, siem.CursorKey)
		if errors.Is(err, store.ErrNotFound) {
			return 0
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	head := func() int64 { _, h, _ := stA.AuditBacklog(ctx, 0, 0); return h }
	waitUntil(t, "the first rows exported", func() bool { return cursor() >= 30 })
	sa, _ := a.Status(ctx)
	survivor, survivorName := b, "replica-b"
	if sa.Leading {
		stopA()
	} else {
		stopB()
		survivor, survivorName = a, "replica-a"
	}
	appendTrail(20, "target.delete")
	want := head()
	deadline := time.Now().Add(10 * time.Second)
	for cursor() != want {
		if time.Now().After(deadline) {
			lease, lerr := stA.GetSetting(ctx, siem.LeaseKey)
			stA2, _ := a.Status(ctx)
			stB2, _ := b.Status(ctx)
			t.Fatalf("timed out waiting for the survivor at the head (%s survives)\nlease %q (%v), cursor %d, want %d, head %d\nreplica-a %+v\nreplica-b %+v\nexporters' log:\n%s",
				survivorName, lease, lerr, cursor(), want, head(), stA2, stB2, logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The status, as either replica's administration API serves it.
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	srvAPI, err := api.New(stB, v, auth.NewResolver(adminKey, stB), api.Options{Version: "test", SIEM: survivor})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srvAPI.Handler())
	t.Cleanup(hs.Close)
	h := &harness{t: t, srv: hs}
	var s siem.Status
	h.want(h.do("GET", "/api/siem/status", adminKey, nil, &s), 200)
	if s.Cursor != want || s.Head < want || !s.Leading || s.Leader == "" {
		t.Fatalf("status %+v (want cursor %d)", s, want)
	}
	stopA()
	stopB()
	wg.Wait()

	if m := c.maxIn.Load(); m != 1 {
		t.Fatalf("%d batches in flight at once across the replicas", m)
	}
	mu.Lock()
	ws := append([]int64(nil), writes...)
	mu.Unlock()
	for i := 1; i < len(ws); i++ {
		if ws[i] <= ws[i-1] {
			t.Fatalf("the cursor moved backwards or stood still: %v", ws)
		}
	}
	got := map[int64]bool{}
	for _, r := range c.records() {
		got[int64(r["metadata"].(map[string]any)["uid"].(float64))] = true
	}
	evs, _ := stA.ListAuditAfter(ctx, 0, store.MaxAuditPage)
	for _, e := range evs {
		if e.ID <= want && !got[e.ID] {
			t.Fatalf("row %d never reached the collector", e.ID)
		}
	}
	if lease, _ := stA.GetSetting(ctx, siem.LeaseKey); lease != "free" {
		t.Fatalf("lease after both stopped: %q", lease)
	}
}

// lockedLog is a log both exporters write to from their own goroutines.
type lockedLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
