package siem

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/alert"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/ocsf"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)) }

// The trail leaves as OCSF, oldest first, in bounded batches; the cursor ends
// on the last row the collector took and the status says nothing is waiting.
func TestExportShipsTheTrailAsOCSF(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	ids := appendRows(t, st, 5, "target.create")
	ids = append(ids, appendRows(t, st, 1, "auth.denied")...)
	ids = append(ids, appendRows(t, st, 1, "agent.create")...)
	c := newCollector(t)
	e, err := New(st, Config{Sink: c.sink(t, "", ""), Product: "pamvmcp test", Batch: 3, Interval: time.Second, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	waits := []time.Duration{}
	for i := 0; i < 4; i++ {
		waits = append(waits, e.Step(ctx))
	}
	got := c.received()
	if len(got) != len(ids) {
		t.Fatalf("received %v, want %v", got, ids)
	}
	for i := range ids {
		if got[i] != ids[i] {
			t.Fatalf("order: got %v want %v", got, ids)
		}
	}
	// A full batch goes straight on; a short one waits the interval.
	if waits[0] != 0 || waits[1] != 0 || waits[2] != time.Second || waits[3] != time.Second {
		t.Fatalf("waits %v", waits)
	}
	if c.batches[0] != strconv.FormatInt(ids[0], 10)+"-"+strconv.FormatInt(ids[2], 10) || c.types[0] != "application/x-ndjson" {
		t.Fatalf("batch header %q, type %q", c.batches[0], c.types[0])
	}
	for _, m := range c.recs {
		md := m["metadata"].(map[string]any)
		if md["product"].(map[string]any)["name"] != "pamvmcp test" {
			t.Fatalf("product: %v", md)
		}
		// The action is the event's label, in the one mapping (PAMv2's Phase 6).
		action := md["labels"].([]any)[0]
		want := float64(ocsf.ClassAPIActivity)
		if action == "auth.denied" {
			want = ocsf.ClassDetectionFinding
		}
		if m["class_uid"] != want {
			t.Fatalf("%v: class %v want %v", action, m["class_uid"], want)
		}
	}
	if cur := cursorOf(t, st); cur != ids[len(ids)-1] {
		t.Fatalf("cursor %d, want %d", cur, ids[len(ids)-1])
	}
	s, err := e.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Enabled || s.Sink != "https" || s.Cursor != ids[len(ids)-1] || s.Head != ids[len(ids)-1] || s.Lag != 0 || !s.Leading || s.Leader != s.Replica || s.Shipped != 7 || s.LastSuccess == nil || s.Failures != 0 {
		t.Fatalf("status %+v", s)
	}
	if !strings.HasSuffix(s.Target, "/ingest") {
		t.Fatalf("target %q", s.Target)
	}
}

// A sink that refuses three times and then recovers receives every row at
// least once; the cursor never moves past what was not taken; the failure is
// trailed at most once a minute and alerted, the recovery trailed once; the
// wait grows with each consecutive failure.
func TestFailureThenRecovery(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	appendRows(t, st, 4, "grant.create")
	c := newCollector(t)
	c.failN.Store(3)
	clk := newClock()
	rec := alert.NewRecorder()
	e, _ := New(st, Config{Sink: c.sink(t, "", ""), Batch: 10, Interval: time.Second, Alerts: rec, Log: quiet(), Now: clk.Now})

	d1 := e.Step(ctx)
	if cursorOf(t, st) != 0 || len(c.received()) != 0 {
		t.Fatal("a refused batch moved the cursor")
	}
	clk.Add(10 * time.Second)
	d2 := e.Step(ctx)
	clk.Add(61 * time.Second)
	d3 := e.Step(ctx)
	if d1 < 800*time.Millisecond || d1 > 1200*time.Millisecond || d2 < 1600*time.Millisecond || d2 > 2400*time.Millisecond || d3 < 3200*time.Millisecond || d3 > 4800*time.Millisecond {
		t.Fatalf("backoff %v %v %v", d1, d2, d3)
	}
	a := actions(t, st)
	if len(a[store.ActionSIEMExportFailed]) != 2 {
		t.Fatalf("export_failed rows: %d (one per minute while failing)", len(a[store.ActionSIEMExportFailed]))
	}
	f := a[store.ActionSIEMExportFailed][1]
	if f.Actor != "system" || !strings.Contains(f.Detail, "failures:3") || !strings.Contains(f.Detail, "answered 503") || !strings.Contains(f.Detail, "sink:https") {
		t.Fatalf("failure row %+v", f)
	}
	if ev := <-rec.Events; ev.Type != store.ActionSIEMExportFailed {
		t.Fatalf("alert %+v", ev)
	}
	s, _ := e.Status(ctx)
	if s.Failures != 3 || !strings.Contains(s.LastError, "503") || s.LastErrorAt == nil {
		t.Fatalf("status while failing %+v", s)
	}
	for i := 0; i < 5 && cursorOf(t, st) < trailIDs(t, st)[len(trailIDs(t, st))-1]; i++ {
		e.Step(ctx)
	}
	a = actions(t, st)
	if len(a[store.ActionSIEMExportRecovered]) != 1 || !strings.Contains(a[store.ActionSIEMExportRecovered][0].Detail, "failures:3") {
		t.Fatalf("recovered rows %+v", a[store.ActionSIEMExportRecovered])
	}
	// Every row, the exporter's own included, reached the collector.
	got := map[int64]bool{}
	for _, id := range c.received() {
		got[id] = true
	}
	for _, id := range trailIDs(t, st) {
		if id <= cursorOf(t, st) && !got[id] {
			t.Fatalf("row %d behind the cursor never reached the collector", id)
		}
	}
	all := trailIDs(t, st)
	if cursorOf(t, st) != all[len(all)-1] {
		t.Fatalf("cursor %d, head %d", cursorOf(t, st), all[len(all)-1])
	}
	if s, _ = e.Status(ctx); s.Failures != 0 || s.Lag != 0 {
		t.Fatalf("status after recovery %+v", s)
	}
}

// A replica that restarts resumes after the stored cursor: nothing at or
// before it is sent again, nothing after it is skipped. A clean stop hands
// the lease over at once; a crashed leader's lease is taken when it lapses.
func TestRestartResumesFromTheCursor(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	first := appendRows(t, st, 4, "user.create")
	c := newCollector(t)
	clk := newClock()
	a, _ := New(st, Config{Sink: c.sink(t, "", ""), Batch: 2, Interval: time.Second, Log: quiet(), Now: clk.Now, Replica: "a"})
	a.Step(ctx)
	if cur := cursorOf(t, st); cur != first[1] {
		t.Fatalf("cursor %d after one batch of two", cur)
	}
	a.Release(ctx)
	more := appendRows(t, st, 3, "user.delete")

	c2 := newCollector(t)
	b, _ := New(st, Config{Sink: c2.sink(t, "", ""), Batch: 10, Interval: time.Second, Log: quiet(), Now: clk.Now, Replica: "b"})
	b.Step(ctx)
	got := c2.received()
	want := append(first[2:], more...)
	if len(got) != len(want) {
		t.Fatalf("after restart got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("after restart got %v, want %v", got, want)
		}
	}

	// b "crashes" holding the lease; c cannot lead until it lapses.
	appendRows(t, st, 2, "agent.disable")
	c3 := newCollector(t)
	cc, _ := New(st, Config{Sink: c3.sink(t, "", ""), Batch: 10, Interval: time.Second, Log: quiet(), Now: clk.Now, Replica: "c"})
	cc.Step(ctx)
	if len(c3.received()) != 0 {
		t.Fatal("a second replica shipped while the lease was held")
	}
	if s, _ := cc.Status(ctx); s.Leader != "b" || s.Leading {
		t.Fatalf("status under b's lease %+v", s)
	}
	clk.Add(b.LeaseTTL() + time.Second)
	cc.Step(ctx)
	if len(c3.received()) != 2 {
		t.Fatalf("after the lease lapsed got %v", c3.received())
	}
	if s, _ := cc.Status(ctx); s.Leader != "c" || !s.Leading {
		t.Fatalf("status after takeover %+v", s)
	}
}

// Two exporters on one store (two replicas) export concurrently for real:
// never two batches in flight at once, the cursor only ever moves forward,
// every row arrives, and when the leader stops the other takes over.
func TestTwoExportersOneLeader(t *testing.T) {
	st := &casStore{Memstore: memstore.New()}
	appendRows(t, st, 120, "broker.tool_call.executed")
	c := newCollector(t)
	c.delay = 2 * time.Millisecond
	ctxA, stopA := context.WithCancel(context.Background())
	ctxB, stopB := context.WithCancel(context.Background())
	defer stopB()
	var in, most atomic.Int32
	a, _ := New(st, Config{Sink: sending{c.sink(t, "", ""), &in, &most}, Batch: 7, Interval: 5 * time.Millisecond, Log: quiet(), Replica: "a"})
	b, _ := New(st, Config{Sink: sending{c.sink(t, "", ""), &in, &most}, Batch: 7, Interval: 5 * time.Millisecond, Log: quiet(), Replica: "b"})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.Run(ctxA) }()
	go func() { defer wg.Done(); b.Run(ctxB) }()
	waitFor(t, 5*time.Second, "half the rows", func() bool { return len(c.received()) >= 60 })
	// Stop whichever leads; the other must carry on to the head.
	sa, _ := a.Status(context.Background())
	if sa.Leading {
		stopA()
	} else {
		stopB()
	}
	appendRows(t, st, 30, "broker.tool_call.denied")
	head := trailIDs(t, st)
	waitFor(t, 5*time.Second, "the cursor at the head", func() bool { return cursorOf(t, st) == head[len(head)-1] })
	stopA()
	stopB()
	wg.Wait()
	// A stop is a shutdown, not a failure: no trail row says the export failed.
	if a := actions(t, st); len(a[store.ActionSIEMExportFailed]) != 0 {
		t.Fatalf("a clean stop was trailed as a failure: %+v", a[store.ActionSIEMExportFailed])
	}
	// One exporter sends at a time. (The collector may still be serving a
	// batch the stopped leader cancelled when the next leader's arrives: that
	// is the server's view of a cancelled request, not two senders.)
	if m := most.Load(); m != 1 {
		t.Fatalf("%d batches were being sent at once", m)
	}
	ws := st.written()
	for i := 1; i < len(ws); i++ {
		if ws[i] <= ws[i-1] {
			t.Fatalf("cursor moved backwards or stood still: %v", ws)
		}
	}
	got := map[int64]bool{}
	for _, id := range c.received() {
		got[id] = true
	}
	for _, id := range head {
		if !got[id] {
			t.Fatalf("row %d never arrived", id)
		}
	}
	if v, _ := st.GetSetting(context.Background(), LeaseKey); v != LeaseFree {
		t.Fatalf("lease after both stopped: %q", v)
	}
}

// The bearer is read from its file for every batch, so a rotation applies to
// the next one; it never appears in a log line, a trail row or the status,
// and an unreadable or malformed file is refused without its content.
func TestTokenRotatesAndNeverLeaks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tf := filepath.Join(dir, "token")
	tokA, tokB := "tok-AAAA-0123456789-secret", "tok-BBBB-9876543210-secret"
	if err := os.WriteFile(tf, []byte(tokA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	appendRows(t, st, 2, "target.create")
	c := newCollector(t)
	c.token = tokA
	var logs bytes.Buffer
	clk := newClock()
	e, _ := New(st, Config{Sink: c.sink(t, tf, ""), Batch: 10, Interval: time.Second, Log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), Now: clk.Now})
	e.Step(ctx)
	if len(c.received()) != 2 {
		t.Fatalf("with the right token: %v", c.received())
	}
	// Rotate the file and the collector together: the next batch uses it.
	_ = os.WriteFile(tf, []byte(tokB), 0o600)
	c.mu.Lock()
	c.token = tokB
	c.mu.Unlock()
	appendRows(t, st, 1, "target.delete")
	e.Step(ctx)
	if len(c.received()) != 3 || c.auths[len(c.auths)-1] != "Bearer "+tokB {
		t.Fatalf("after rotation: %v %v", c.received(), c.auths)
	}
	// The collector now wants a token the file does not hold: refused.
	c.mu.Lock()
	c.token = "another"
	c.mu.Unlock()
	appendRows(t, st, 1, "target.delete")
	e.Step(ctx)
	if !strings.Contains(lastErr(e), "answered 401") {
		t.Fatalf("last error %q", lastErr(e))
	}
	// An unreadable file is a failure naming the file, never its content.
	_ = os.Remove(tf)
	clk.Add(2 * time.Minute)
	e.Step(ctx)
	sj, _ := json.Marshal(func() Status { s, _ := e.Status(ctx); return s }())
	var trail strings.Builder
	for _, ev := range must(st.ListAudit(ctx, 1000)) {
		trail.WriteString(ev.Detail)
		trail.WriteString(" ")
	}
	for _, where := range map[string]string{"logs": logs.String(), "trail": trail.String(), "status": string(sj)} {
		for _, tok := range []string{tokA, tokB} {
			if strings.Contains(where, tok) {
				t.Fatalf("token leaked: %s", where)
			}
		}
	}
	if !strings.Contains(trail.String(), "token file cannot be read") {
		t.Fatalf("trail %s", trail.String())
	}
	for _, bad := range []string{"two words", "", "x\x01y"} {
		_ = os.WriteFile(tf, []byte(bad), 0o600)
		if _, err := NewHTTP(HTTPConfig{URL: c.srv.URL, TokenFile: tf}); err == nil || strings.Contains(err.Error(), "words") {
			t.Fatalf("token %q: %v", bad, err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A 3xx is a refusal, never followed: the batch and its bearer do not move to
// another origin. A signed body verifies with the shared secret.
func TestRedirectRefusedAndBodySigned(t *testing.T) {
	ctx := context.Background()
	other := newCollector(t)
	c := newCollector(t)
	rs := httptest.NewTLSServer(http.RedirectHandler(other.srv.URL+"/ingest", http.StatusTemporaryRedirect))
	t.Cleanup(rs.Close)
	pool := x509.NewCertPool()
	pool.AddCert(rs.Certificate())
	st := memstore.New()
	appendRows(t, st, 1, "target.create")
	s, _ := NewHTTP(HTTPConfig{URL: rs.URL, CA: pool, Timeout: time.Second})
	e, _ := New(st, Config{Sink: s, Interval: time.Second, Log: quiet()})
	e.Step(ctx)
	if other.hits.Load() != 0 || cursorOf(t, st) != 0 || !strings.Contains(lastErr(e), "answered 307") {
		t.Fatalf("redirect: other hits %d, cursor %d, err %q", other.hits.Load(), cursorOf(t, st), lastErr(e))
	}

	secret := "shared-signing-secret"
	e2, _ := New(st, Config{Sink: c.sink(t, "", secret), Interval: time.Second, Log: quiet(), Replica: "signer"})
	e.Release(ctx)
	e2.Step(ctx)
	if len(c.bodies) == 0 || !alert.Verify([]byte(secret), c.bodies[0], c.sigs[0]) {
		t.Fatalf("signature: %v", c.sigs)
	}
}

// A cursor that is not a row id stops the export loudly instead of guessing.
func TestCorruptCursorRefuses(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	appendRows(t, st, 1, "target.create")
	_ = st.PutSetting(ctx, CursorKey, "not-a-number")
	c := newCollector(t)
	e, _ := New(st, Config{Sink: c.sink(t, "", ""), Interval: time.Second, Log: quiet()})
	e.Step(ctx)
	if c.hits.Load() != 0 {
		t.Fatal("shipped from a cursor it could not read")
	}
	if a := actions(t, st); len(a[store.ActionSIEMExportFailed]) != 1 || !strings.Contains(a[store.ActionSIEMExportFailed][0].Detail, "cursor") {
		t.Fatalf("trail %+v", a)
	}
}

// Lag over the threshold alerts, at most once per lagAlertEvery.
func TestLagAlert(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	appendRows(t, st, 12, "target.create")
	c := newCollector(t)
	c.failN.Store(100)
	clk := newClock()
	rec := alert.NewRecorder()
	e, _ := New(st, Config{Sink: c.sink(t, "", ""), Batch: 5, Interval: time.Second, LagAlert: 10, Alerts: rec, Log: quiet(), Now: clk.Now})
	e.Step(ctx)
	clk.Add(10 * time.Second)
	e.Step(ctx)
	var lag []alert.Event
	for len(rec.Events) > 0 {
		if ev := <-rec.Events; ev.Type == store.ActionSIEMLagging {
			lag = append(lag, ev)
		}
	}
	if len(lag) != 1 || !strings.Contains(lag[0].Detail, "behind:10+") {
		t.Fatalf("lag alerts %+v", lag)
	}
	clk.Add(5 * time.Minute) // the lag alert is repeated at most every five minutes
	e.Step(ctx)
	if ev := drainType(rec, store.ActionSIEMLagging); ev == 0 {
		t.Fatal("no second lag alert after the window")
	}
}

func drainType(r *alert.Recorder, typ string) int {
	n := 0
	for len(r.Events) > 0 {
		if ev := <-r.Events; ev.Type == typ {
			n++
		}
	}
	return n
}

// cutShort is a store whose lease writes, once armed, take effect and still
// answer a cancellation: what a query the shutdown interrupted can do, since
// the database may commit it after the client stopped waiting.
type cutShort struct {
	*memstore.Memstore
	armed atomic.Bool
}

func (c *cutShort) SwapSetting(ctx context.Context, key, old, val string) error {
	if err := c.Memstore.SwapSetting(ctx, key, old, val); err != nil || key != LeaseKey || !c.armed.Load() {
		return err
	}
	return context.Canceled
}

// TestLeaseReleasedAfterARenewalCutShort: a renewal the shutdown interrupted
// may have been written all the same; stopping still frees the lease, which
// the exporter knows for its own by its nonce, and never frees another's.
func TestLeaseReleasedAfterARenewalCutShort(t *testing.T) {
	ctx := context.Background()
	st := &cutShort{Memstore: memstore.New()}
	appendRows(t, st.Memstore, 2, "user.create")
	clk := newClock()
	a, _ := New(st, Config{Sink: newCollector(t).sink(t, "", ""), Batch: 10, Interval: time.Second, Log: quiet(), Now: clk.Now, Replica: "a"})
	a.Step(ctx)
	st.armed.Store(true)
	clk.Add(time.Second)
	a.Step(ctx) // renews: written, answered "cancelled"
	st.armed.Store(false)
	a.Release(ctx)
	if lease, _ := st.GetSetting(ctx, LeaseKey); lease != LeaseFree {
		t.Fatalf("lease after a stop that followed a renewal cut short: %q", lease)
	}
	// Another replica's lease is never ours to free.
	b, _ := New(st, Config{Sink: newCollector(t).sink(t, "", ""), Batch: 10, Interval: time.Second, Log: quiet(), Now: clk.Now, Replica: "b"})
	b.Step(ctx)
	held, _ := st.GetSetting(ctx, LeaseKey)
	a.Release(ctx)
	if lease, _ := st.GetSetting(ctx, LeaseKey); lease != held || lease == LeaseFree {
		t.Fatalf("a freed b's lease: %q, was %q", lease, held)
	}
}

// TestAShutdownMidTurnIsNotAFailure: stopping the exporter while one of its own
// store calls is on the way (reading the trail, here; reading or moving the
// cursor take the same path) cuts the turn short, which is not the sink or the
// store failing. Nothing is counted, no siem.export_failed row is written and
// no alert is sent; the cursor stays, so the next leader ships the batch again.
// Before, such a turn was recorded as a failure, and on PostgreSQL, where those
// calls take real time, a stopped leader wrote one row more into the trail.
func TestAShutdownMidTurnIsNotAFailure(t *testing.T) {
	ms := memstore.New()
	appendRows(t, ms, 3, "grant.create")
	entered := make(chan struct{}, 1)
	st := slowTrail{Memstore: ms, entered: entered}
	c := newCollector(t)
	rec := alert.NewRecorder()
	e, _ := New(st, Config{Sink: c.sink(t, "", ""), Batch: 10, Interval: 10 * time.Millisecond, Alerts: rec, Log: quiet()})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	<-entered
	stop()
	<-done
	if a := actions(t, ms); len(a[store.ActionSIEMExportFailed]) != 0 {
		t.Fatalf("a turn the shutdown cut short was recorded as a failure: %+v", a[store.ActionSIEMExportFailed])
	}
	select {
	case ev := <-rec.Events:
		t.Fatalf("a shutdown alerted: %+v", ev)
	default:
	}
	if s, _ := e.Status(context.Background()); s.Failures != 0 || s.LastError != "" {
		t.Fatalf("status after a shutdown %+v", s)
	}
	if cursorOf(t, ms) != 0 || len(c.received()) != 0 {
		t.Fatal("a batch moved or was sent although its turn was cut short")
	}
}

// slowTrail is a store whose read of the trail waits until the caller's context
// ends, as a PostgreSQL query does when the exporter stops during it.
type slowTrail struct {
	*memstore.Memstore
	entered chan struct{}
}

func (c slowTrail) ListAuditAfter(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
