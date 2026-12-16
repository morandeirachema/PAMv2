package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/checkpoint"
	"github.com/morandeirachema/pamv2/internal/evidence"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// checkpointServer is a server whose trail is chained and whose checkpoints
// go to dir ("" for a server that exports none), with its alerts kept.
func checkpointServer(t *testing.T, dir string) (*Server, *memstore.Memstore, *auditchain.Chain, *captureAlerter) {
	t.Helper()
	ctx := context.Background()
	st := memstore.New()
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	key, _ := vault.GenerateMasterKey()
	v, _ := vault.New(key)
	resolver, err := auth.NewResolver(st, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	alerts := &captureAlerter{}
	srv, err := New(st, v, resolver, nil, Options{AuditTrail: trail, CheckpointDir: dir, Alerter: alerts})
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, trail, alerts
}

// verified is GET /api/audit/verify as an administrator: its status and body.
func verified(t *testing.T, srv *Server) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/audit/verify", nil)
	req.Header.Set("X-API-Key", "k")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("verify answered %d %s", rec.Code, rec.Body.String())
	}
	return rec.Code, body
}

func rowsOf(t *testing.T, st *memstore.Memstore, action string) []auditchain.Event {
	t.Helper()
	evs, err := st.ListChainAfter(context.Background(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []auditchain.Event
	for _, e := range evs {
		if action == "" || e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// TestADeletedTailIsFoundFromTheCheckpoint is PAMv2's Phase 25, its "done
// when": the newest rows of a trail are deleted, the chain that is left still
// verifies, and the loss is found from the exported file alone, by
// GET /api/audit/verify, by the next pass of the export (which is also the
// check at start), and offline with the files and a trusted key. A trail in
// which nothing happened writes no checkpoint, and a deployment that sets no
// directory writes none, reads none and answers as before.
func TestADeletedTailIsFoundFromTheCheckpoint(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srv, st, trail, alerts := checkpointServer(t, dir)
	root := hex.EncodeToString(trail.PublicKey())
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	add := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "credential.reveal", Detail: fmt.Sprintf("target:db-01 at:%d", time.Now().UnixNano())}); err != nil {
				t.Fatal(err)
			}
		}
	}
	export := func(now time.Time) string {
		t.Helper()
		name, err := srv.exportCheckpoint(ctx, dir, now)
		if err != nil {
			t.Fatalf("the export: %v", err)
		}
		return name
	}
	files := func() []checkpoint.Entry {
		t.Helper()
		es, err := checkpoint.List(dir)
		if err != nil {
			t.Fatal(err)
		}
		return es
	}

	// Before any checkpoint the verification says there is none, and passes.
	add(5)
	if code, body := verified(t, srv); code != http.StatusOK || body["ok"] != true || body["checkpoint"].(map[string]any)["file"] != nil {
		t.Fatalf("with no checkpoint yet: %d %v", code, body)
	}

	// The first checkpoint: on record before it is written, with the signed
	// head itself, and a file that verifies with a trusted key and no server.
	first := export(at)
	if first == "" || len(files()) != 1 {
		t.Fatalf("the first export wrote %q; the directory holds %d", first, len(files()))
	}
	f1 := files()[0].File
	recorded := rowsOf(t, st, "audit.checkpoint")
	if len(recorded) != 1 || recorded[0].Actor != checkpointActor ||
		!strings.Contains(recorded[0].Detail, fmt.Sprintf("last_id:%d head:%s kid:%s sig:%s file:%s", f1.Head.LastID, f1.Head.Head, f1.Head.KID, f1.Head.Sig, first)) {
		t.Fatalf("the checkpoint's row: %+v", recorded)
	}
	if recorded[0].ID != f1.Head.LastID+1 {
		t.Fatalf("the checkpoint names row %d and its own row is %d: it should be the next one", f1.Head.LastID, recorded[0].ID)
	}
	var out bytes.Buffer
	if ok, err := checkpoint.Check(dir, []string{root}, &out); err != nil || !ok {
		t.Fatalf("the directory offline: %v\n%s", err, out.String())
	}
	// A checkpoint is an archived head wherever one is taken
	// (pam-server -verify-export PACK -head FILE).
	if h, err := evidence.ReadHead(filepath.Join(dir, first)); err != nil || h != f1.Head {
		t.Fatalf("a checkpoint read as an archived head: %+v %v", h, err)
	}

	// Nothing happened: no second checkpoint, however often the export runs.
	for i := 1; i <= 3; i++ {
		if name := export(at.Add(time.Duration(i) * time.Minute)); name != "" {
			t.Fatalf("an idle trail wrote %s", name)
		}
	}
	if n := len(rowsOf(t, st, "")); n != int(f1.Head.LastID+1) {
		t.Fatalf("an idle trail grew to %d rows", n)
	}

	// Something happened: the next checkpoint follows the first.
	add(3)
	second := export(at.Add(time.Hour))
	f2 := files()[1].File
	if second == "" || f2.Previous == nil || f2.Previous.File != first || f2.Previous.Reach != auditchain.Reached {
		t.Fatalf("the second checkpoint and its link: %q %+v", second, f2.Previous)
	}
	add(4)
	third := export(at.Add(2 * time.Hour))
	f3 := files()[2].File
	if code, body := verified(t, srv); code != http.StatusOK || body["checkpoint"].(map[string]any)["file"] != third || body["checkpoint"].(map[string]any)["reach"] != "reached" {
		t.Fatalf("a trail that reaches its checkpoint: %d %v", code, body)
	}

	// The newest rows are deleted: everything after the second checkpoint's
	// own record. The chain that is left verifies, which is the problem.
	cutAt := f2.Head.LastID + 1
	if n := st.DeleteTrailAfter(cutAt); n < 5 {
		t.Fatalf("deleted %d rows", n)
	}
	if res, err := trail.Verify(ctx, 0); err != nil || !res.OK {
		t.Fatalf("the shortened chain should verify on its own: %+v %v", res, err)
	}

	// 1. The verification finds it, from the file.
	code, body := verified(t, srv)
	cp, _ := body["checkpoint"].(map[string]any)
	if code != http.StatusConflict || body["ok"] != false || cp["file"] != third || cp["reach"] != "unreached" || !strings.Contains(fmt.Sprint(cp["detail"]), "is gone") {
		t.Fatalf("the verification after the deletion: %d %v", code, body)
	}
	if trailRes, _ := body["trail"].(map[string]any); trailRes["ok"] != true {
		t.Fatalf("the chain itself verified, and the answer should say so: %v", body["trail"])
	}

	// 2. Rows written afterwards do not hide it, and the next pass of the
	// export (the check at start) records it: a row, an alert, a metric, and
	// a checkpoint that says its predecessor was not reached.
	add(9)
	if code, body := verified(t, srv); code != http.StatusConflict || body["checkpoint"].(map[string]any)["reach"] != "unreached" {
		t.Fatalf("after later rows passed the lost ids: %d %v", code, body)
	}
	fourth := export(at.Add(3 * time.Hour))
	f4 := files()[3].File
	if fourth == "" || f4.Previous == nil || f4.Previous.File != third || f4.Previous.Reach != auditchain.Unreached || f4.Previous.LastID != f3.Head.LastID {
		t.Fatalf("the checkpoint written after the loss: %q %+v", fourth, f4.Previous)
	}
	lost := rowsOf(t, st, "audit.checkpoint_unreached")
	if len(lost) != 1 || !strings.Contains(lost[0].Detail, "file:"+third) || !strings.Contains(lost[0].Detail, fmt.Sprintf("last_id:%d", f3.Head.LastID)) {
		t.Fatalf("the loss on record: %+v", lost)
	}
	if n := alerts.types()["audit.checkpoint_unreached"]; n != 1 {
		t.Fatalf("alerts of the loss: %d (%v)", n, alerts.types())
	}
	var prom bytes.Buffer
	srv.metrics.WritePrometheus(&prom)
	for _, want := range []string{"pam_audit_checkpoint_unreached_total 1\n", "pam_audit_checkpoints_total 4\n", fmt.Sprintf("pam_audit_checkpoint_last_id %d\n", f4.Head.LastID)} {
		if !strings.Contains(prom.String(), want) {
			t.Fatalf("the metrics do not say %q", want)
		}
	}

	// 3. Offline, with the files and a key: the directory says rows were lost.
	out.Reset()
	if ok, err := checkpoint.Check(dir, []string{root}, &out); err != nil || ok || !strings.Contains(out.String(), "ROWS WERE LOST BEFORE IT") || !strings.Contains(out.String(), third) {
		t.Fatalf("the directory offline after the loss: %v %v\n%s", ok, err, out.String())
	}
	// The trail reaches the checkpoint written since, and the loss stays on
	// record in the trail and in the directory.
	if code, body := verified(t, srv); code != http.StatusOK || body["checkpoint"].(map[string]any)["file"] != fourth {
		t.Fatalf("after the checkpoint that recorded the loss: %d %v", code, body)
	}
	if name := export(at.Add(4 * time.Hour)); name != "" {
		t.Fatalf("an idle trail after the loss wrote %s", name)
	}
	if n := alerts.types()["audit.checkpoint_unreached"]; n != 1 {
		t.Fatalf("the loss was alerted %d times", n)
	}

	// A file in the directory that this server's signers did not sign is
	// passed over and named, never believed.
	forged := f4
	forged.Head.LastID += 1000
	raw, _ := json.Marshal(forged)
	forgedName := checkpoint.Name(at.Add(9*time.Hour), forged.Head.LastID)
	if err := os.WriteFile(filepath.Join(dir, forgedName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, body = verified(t, srv)
	cp = body["checkpoint"].(map[string]any)
	if code != http.StatusOK || cp["file"] != fourth || fmt.Sprint(cp["passed_over"]) != fmt.Sprint([]any{forgedName}) {
		t.Fatalf("with a forged checkpoint in the directory: %d %v", code, body)
	}

	// A deployment that sets no directory: no file, no row, the old answer.
	plain, pst, _, _ := checkpointServer(t, "")
	if err := pst.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "credential.reveal"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { plain.RunCheckpointWorker(ctx, CheckpointPolicy{Dir: "", Interval: time.Minute}); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("with no directory the worker should return at once")
	}
	if code, body := verified(t, plain); code != http.StatusOK || body["ok"] != true {
		t.Fatalf("with no directory: %d %v", code, body)
	} else if _, has := body["checkpoint"]; has {
		t.Fatalf("with no directory the answer speaks of a checkpoint: %v", body)
	}
	if n := len(rowsOf(t, pst, "audit.checkpoint")); n != 0 {
		t.Fatalf("with no directory %d checkpoints are on record", n)
	}
}

// TestRetentionStillCuts: a head exported before a retention anchor (Phase
// 17) is reached through the anchor. The trail is cut behind an archive, the
// checkpoint that names a row now gone is not a loss, and the next checkpoint
// says its predecessor was behind the anchor.
func TestRetentionStillCuts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srv, st, trail, alerts := checkpointServer(t, dir)
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create", Detail: fmt.Sprintf("n:%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	older, err := srv.exportCheckpoint(ctx, dir, at)
	if err != nil || older == "" {
		t.Fatalf("the checkpoint before the cut: %q %v", older, err)
	}
	// Retention cuts everything written so far, the checkpoint's row included.
	srv.retentionPass(ctx, time.Now().Add(48*time.Hour), RetentionPolicy{AuditDays: 1, AuditChained: true, ArchiveDir: filepath.Join(t.TempDir(), "worm")})
	through, _, anchored, err := st.ChainAnchor(ctx)
	es, _ := checkpoint.List(dir)
	if err != nil || !anchored || through < es[0].File.Head.LastID {
		t.Fatalf("the cut did not pass the checkpoint: anchor %d (%v), checkpoint at %d, %v", through, anchored, es[0].File.Head.LastID, err)
	}
	if res, err := trail.Verify(ctx, 0); err != nil || !res.OK {
		t.Fatalf("the cut trail: %+v %v", res, err)
	}
	code, body := verified(t, srv)
	cp := body["checkpoint"].(map[string]any)
	if code != http.StatusOK || body["ok"] != true || cp["file"] != older || cp["reach"] != "cut" {
		t.Fatalf("an older head after a cut: %d %v", code, body)
	}
	next, err := srv.exportCheckpoint(ctx, dir, at.Add(time.Hour))
	if err != nil || next == "" {
		t.Fatalf("the checkpoint after the cut: %q %v", next, err)
	}
	es, _ = checkpoint.List(dir)
	if p := es[1].File.Previous; p == nil || p.Reach != auditchain.ReachedCut {
		t.Fatalf("its link: %+v", es[1].File.Previous)
	}
	if n := alerts.types()["audit.checkpoint_unreached"]; n != 0 || len(rowsOf(t, st, "audit.checkpoint_unreached")) != 0 {
		t.Fatalf("a retention cut was reported as a loss (%d alerts)", n)
	}
	var out bytes.Buffer
	if ok, err := checkpoint.Check(dir, []string{hex.EncodeToString(trail.PublicKey())}, &out); err != nil || !ok || !strings.Contains(out.String(), "behind a retention anchor") {
		t.Fatalf("the directory offline after a cut: %v %v\n%s", ok, err, out.String())
	}
}

// TestACheckpointThatCannotBeWritten: the export fails on record and alerts,
// and a directory that cannot be read fails no verification of the chain.
func TestACheckpointThatCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "not-there")
	srv, st, _, alerts := checkpointServer(t, missing)
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create"}); err != nil {
		t.Fatal(err)
	}
	if name, err := srv.exportCheckpoint(ctx, missing, time.Now()); err == nil || name != "" {
		t.Fatalf("an export into a directory that is not there: %q %v", name, err)
	}
	if n := alerts.types()["audit.checkpoint_failed"]; n != 1 || len(rowsOf(t, st, "audit.checkpoint_failed")) != 1 {
		t.Fatalf("the failure: %d alerts, rows %+v", n, rowsOf(t, st, "audit.checkpoint_failed"))
	}
	code, body := verified(t, srv)
	cp, _ := body["checkpoint"].(map[string]any)
	if code != http.StatusOK || body["ok"] != true || cp["checked"] != false {
		t.Fatalf("a verification with an unreadable directory: %d %v", code, body)
	}
}

// TestTheCheckpointWorkerRuns: the worker writes a checkpoint when it starts
// and again at its interval when something has happened, and stops with its
// context.
func TestTheCheckpointWorkerRuns(t *testing.T) {
	dir := t.TempDir()
	srv, st, _, _ := checkpointServer(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		srv.RunCheckpointWorker(ctx, CheckpointPolicy{Dir: dir, Interval: 50 * time.Millisecond})
		close(done)
	}()
	count := func() int {
		es, err := checkpoint.List(dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(es)
	}
	waitFor := func(n int, what string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if count() >= n {
				return
			}
		}
		t.Fatalf("%s: the directory holds %d checkpoint(s), want %d", what, count(), n)
	}
	waitFor(1, "at start")
	time.Sleep(200 * time.Millisecond) // several intervals of an idle trail
	if n := count(); n != 1 {
		t.Fatalf("an idle trail has %d checkpoints", n)
	}
	for i := 0; i < 2; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.update", Detail: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(2, "after something happened")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop with its context")
	}
}
