package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http"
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
	"github.com/morandeirachema/pamv2/internal/worm"
	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// evidenceServer is a server whose trail is chained, whose evidence goes to
// the bucket "evidence" of s (with Object Lock when locked), keeping the
// kinds named, with no checkpoint or archive directory, its recordings in
// recDir, and the bucket's keeper running until the test ends.
func evidenceServer(t *testing.T, s *wormtest.Server, recDir string, kinds ...worm.Kind) (*Server, *memstore.Memstore, *auditchain.Chain, *worm.Bucket, *captureAlerter) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st := memstore.New()
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	b, err := worm.Open(ctx, worm.Config{Endpoint: s.URL, Bucket: "evidence", Region: s.Region, Prefix: "pam",
		AccessKey: s.AccessKey, SecretKey: s.SecretKey, RetainDays: 365, Keep: kinds, HTTPClient: s.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	keeper := worm.NewKeeper(b, nil)
	key, _ := vault.GenerateMasterKey()
	v, _ := vault.New(key)
	resolver, err := auth.NewResolver(st, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	alerts := &captureAlerter{}
	srv, err := New(st, v, resolver, nil, Options{AuditTrail: trail, Alerter: alerts, RecordingDir: recDir, Evidence: b, RecordingKeeper: keeper})
	if err != nil {
		t.Fatal(err)
	}
	keeper.OnFail(srv.RecordingNotKept)
	go keeper.Run(ctx)
	return srv, st, trail, b, alerts
}

// TestEvidenceLandsInALockedBucket is PAMv2's Phase 32, its "done when", in
// process: a checkpoint, an archive and a recording each land in a bucket
// with Object Lock, locked in compliance mode, and removing one before its
// date is refused by the bucket itself. The trail is checked against the
// checkpoint read back from the bucket, with no directory anywhere, and a
// deleted tail is found from it; the archive's pack verifies against its
// head read from the bucket (pam-server -verify-export); the checkpoints
// verify offline from the bucket (-verify-checkpoints); and a recording
// leaves the local disk only once the bucket holds it. Nothing the server
// sends the bucket removes anything.
func TestEvidenceLandsInALockedBucket(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	recDir := t.TempDir()
	srv, st, trail, b, alerts := evidenceServer(t, s, recDir, worm.AllKinds...)
	root := hex.EncodeToString(trail.PublicKey())
	for i := 0; i < 5; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "credential.reveal", Detail: fmt.Sprintf("target:db-01 n:%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	locked := func(key string) {
		t.Helper()
		vs := s.Versions("evidence", key)
		if len(vs) != 1 || vs[0].Mode != "COMPLIANCE" || vs[0].Until.Before(time.Now().Add(364*24*time.Hour)) {
			t.Fatalf("%s in the bucket: %+v", key, vs)
		}
	}

	// A checkpoint: written to the bucket, there being no directory, and
	// read back from it by the verification.
	first, err := srv.exportCheckpoint(ctx, "", time.Now())
	if err != nil || first == "" {
		t.Fatalf("the checkpoint: %q %v", first, err)
	}
	locked("pam/checkpoints/" + first)
	code, body := verified(t, srv)
	cp, _ := body["checkpoint"].(map[string]any)
	if code != http.StatusOK || cp["file"] != first || cp["source"] != "bucket" || cp["reach"] != "reached" {
		t.Fatalf("the verification against the bucket's checkpoint: %d %v", code, body)
	}

	// A recording: sent when it is finished, as it is on disk.
	path, sum := srv.recordExecTranscript("WinRM", ".winrm.log", &store.Target{Name: "web-01", Host: "10.0.0.5", Port: 5986}, "Administrator", "dana", "whoami", "web-01\\administrator", "", "exit: 0")
	if path == "" {
		t.Fatal("no transcript was written")
	}
	// Stamped, as its caller stamps it.
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "winrm.run", Detail: fmt.Sprintf("target:web-01 cred_user:Administrator exit:0 file:%s sha256:%s", path, sum)}); err != nil {
		t.Fatal(err)
	}
	recKey := "pam/recordings/" + filepath.Base(path)
	for deadline := time.Now().Add(5 * time.Second); len(s.Versions("evidence", recKey)) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the recording never reached the bucket: %v", s.Requests())
		}
	}
	locked(recKey)
	onDisk, _ := os.ReadFile(path)
	if v := s.Versions("evidence", recKey)[0]; !bytes.Equal(v.Data, onDisk) || hashHex(string(v.Data)) != sum {
		t.Fatal("the bucket holds other bytes than the recording on record")
	}

	// The archive: retention archives the aged rows and cuts the trail
	// behind an anchor with the bucket alone, and the aged recording leaves
	// the disk because the bucket holds it, without being written twice.
	srv.retentionPass(ctx, time.Now().Add(48*time.Hour), RetentionPolicy{AuditDays: 1, RecordingDays: 1, AuditChained: true})
	archive := s.Keys("evidence", "pam/archive/")
	var pack, head, jsonl string
	for _, k := range archive {
		switch {
		case strings.HasSuffix(k, ".pack.json"):
			pack = k
		case strings.HasSuffix(k, ".head.json"):
			head = k
		case strings.HasSuffix(k, ".jsonl"):
			jsonl = k
		}
	}
	if pack == "" || head == "" || jsonl == "" {
		t.Fatalf("the archive in the bucket: %v", archive)
	}
	for _, k := range archive {
		locked(k)
	}
	if _, _, anchored, _ := st.ChainAnchor(ctx); !anchored {
		t.Fatal("the trail was not cut behind the bucket's archive")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the aged recording is still on disk: %v", err)
	}
	locked(recKey)
	// pam-server -verify-export, the pack and its head read from the bucket.
	read := func(key string) ([]byte, error) { return b.Read(ctx, key, "", 1<<30) }
	var out bytes.Buffer
	if ok, err := evidence.CheckFile(pack, evidence.FileArgs{Trust: []string{root}, Heads: []string{head}, Read: read}, &out); err != nil || !ok {
		t.Fatalf("the archived pack against its head, from the bucket: %v\n%s", err, out.String())
	}

	// The bucket itself refuses to remove any of it before its date.
	var deletes []string
	for _, r := range s.Requests() {
		if strings.HasPrefix(r, http.MethodDelete) {
			deletes = append(deletes, r)
		}
	}
	if len(deletes) != 0 {
		t.Fatalf("the server asked the bucket to remove: %v", deletes)
	}
	for _, k := range append(archive, recKey, "pam/checkpoints/"+first) {
		v := s.Versions("evidence", k)[0]
		resp := s.Send(t, http.MethodDelete, "/evidence/"+strings.ReplaceAll(k, "@", "%40")+"?versionId="+v.ID, nil, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || len(s.Versions("evidence", k)) != 1 {
			t.Fatalf("a delete of %s before its date answered %d", k, resp.StatusCode)
		}
	}

	// A tail deleted after the next checkpoint is found from the bucket.
	for i := 0; i < 3; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "target.update", Detail: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	second, err := srv.exportCheckpoint(ctx, "", time.Now().Add(time.Hour))
	if err != nil || second == "" {
		t.Fatalf("the second checkpoint: %q %v", second, err)
	}
	ckpts := worm.CheckpointsAt(b, b.KeyOf(worm.Checkpoints, ""))
	out.Reset()
	if ok, err := checkpoint.CheckStore(ctx, ckpts, []string{root}, &out); err != nil || !ok || !strings.Contains(out.String(), "VERIFIED: 2 checkpoint(s)") {
		t.Fatalf("the bucket's checkpoints offline: %v %v\n%s", ok, err, out.String())
	}
	es, _ := checkpoint.ListStore(ctx, ckpts)
	if n := st.DeleteTrailAfter(es[1].File.Head.LastID - 2); n < 2 {
		t.Fatalf("deleted %d rows", n)
	}
	code, body = verified(t, srv)
	cp, _ = body["checkpoint"].(map[string]any)
	if code != http.StatusConflict || cp["file"] != second || cp["source"] != "bucket" || cp["reach"] != "unreached" {
		t.Fatalf("a deleted tail against the bucket's checkpoint: %d %v", code, body)
	}
	if n := alerts.types()["recording.bucket_failed"]; n != 0 {
		t.Fatalf("%d recordings were not kept", n)
	}
}

// TestABucketThatCannotKeepPrunesNothing: a bucket that refuses a locked
// write (it has no Object Lock, as one made after the start check would) is
// said at every writer, and nothing is pruned behind it: the trail is not
// cut, the recording stays on disk, the checkpoint's failure and the
// recording's are on record and alerted.
func TestABucketThatCannotKeepPrunesNothing(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", false)
	recDir := t.TempDir()
	srv, st, _, _, alerts := evidenceServer(t, s, recDir, worm.AllKinds...)
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create"}); err != nil {
		t.Fatal(err)
	}
	if name, err := srv.exportCheckpoint(ctx, "", time.Now()); err == nil || name != "" {
		t.Fatalf("a checkpoint the bucket would not lock: %q %v", name, err)
	}
	if rows := rowsOf(t, st, "audit.checkpoint_failed"); len(rows) != 1 || !strings.Contains(rows[0].Detail, "stage:bucket") {
		t.Fatalf("the checkpoint's failure on record: %+v", rows)
	}
	path, _ := srv.recordExecTranscript("Kubernetes", ".k8s.log", &store.Target{Name: "k8s-01"}, "sa", "ann", "get pods", "", "", "status: 200")
	for deadline := time.Now().Add(5 * time.Second); len(rowsOf(t, st, "recording.bucket_failed")) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a recording the bucket refused was never said")
		}
	}
	if n := alerts.types()["recording.bucket_failed"]; n != 1 {
		t.Fatalf("alerts of the recording: %d", n)
	}
	before := len(rowsOf(t, st, ""))
	srv.retentionPass(ctx, time.Now().Add(48*time.Hour), RetentionPolicy{AuditDays: 1, RecordingDays: 1, AuditChained: true})
	if _, _, anchored, _ := st.ChainAnchor(ctx); anchored || len(rowsOf(t, st, "")) < before {
		t.Fatal("the trail was cut behind an archive the bucket refused")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a recording the bucket does not hold left the disk: %v", err)
	}
	if keys := s.Keys("evidence", ""); len(keys) != 0 {
		t.Fatalf("the bucket holds %v", keys)
	}
}
