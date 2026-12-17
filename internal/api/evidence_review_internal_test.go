package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/checkpoint"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/worm"
	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// TestAPlaceThatCannotBeReadSilencesNoOther (the review of Phase 32): the
// directory and the bucket are read and written each on its own. A bucket
// that does not answer stops neither the directory's checkpoint nor the
// check against it, and is said; a directory taken away leaves the trail
// held to the bucket's checkpoint, and a deleted tail is found from it.
func TestAPlaceThatCannotBeReadSilencesNoOther(t *testing.T) {
	ctx := context.Background()
	add := func(st *store.AuditEvent, s interface {
		AppendAudit(context.Context, *store.AuditEvent) error
	}, n int) {
		for i := 0; i < n; i++ {
			e := *st
			e.Detail = fmt.Sprintf("n:%d at:%d", i, time.Now().UnixNano())
			if err := s.AppendAudit(ctx, &e); err != nil {
				t.Fatal(err)
			}
		}
	}
	row := &store.AuditEvent{Actor: "dana", Action: "credential.reveal"}

	// A bucket that does not answer: the directory's checkpoint is written,
	// and the check holds the trail to it.
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	dir := t.TempDir()
	srv, st, _, _, alerts := evidenceServer(t, s, "", worm.Checkpoints)
	srv.checkpointDir = dir
	add(row, st, 4)
	s.Unavailable(1 << 20)
	if _, err := srv.exportCheckpoint(ctx, dir, time.Now()); err == nil {
		t.Fatal("a pass whose bucket refused every write said nothing")
	}
	if es, _ := checkpoint.List(dir); len(es) != 1 {
		t.Fatalf("the directory's checkpoint was not written: %d", len(es))
	}
	said := false
	for _, r := range rowsOf(t, st, "audit.checkpoint_failed") {
		said = said || strings.Contains(r.Detail, "stage:read place:bucket")
	}
	if !said || alerts.types()["audit.checkpoint_failed"] == 0 {
		t.Fatalf("the unreadable bucket was not said: %+v", rowsOf(t, st, "audit.checkpoint_failed"))
	}
	code, body := verified(t, srv)
	cp, _ := body["checkpoint"].(map[string]any)
	if code != http.StatusOK || cp["source"] != "directory" || cp["reach"] != "reached" || cp["unreadable"] == nil {
		t.Fatalf("the check with the bucket down: %d %v", code, body)
	}

	// A directory taken away: the bucket holds the trail, and a deleted tail
	// is found from it.
	s2 := wormtest.New(t)
	s2.MakeBucket("evidence", true)
	dir2 := t.TempDir()
	srv2, st2, _, _, _ := evidenceServer(t, s2, "", worm.Checkpoints)
	srv2.checkpointDir = dir2
	add(row, st2, 4)
	first, err := srv2.exportCheckpoint(ctx, dir2, time.Now())
	if err != nil || first == "" {
		t.Fatalf("the first checkpoint: %q %v", first, err)
	}
	if err := os.RemoveAll(dir2); err != nil {
		t.Fatal(err)
	}
	es, err := checkpoint.ListStore(ctx, worm.CheckpointsAt(srv2.evidence, srv2.evidence.KeyOf(worm.Checkpoints, "")))
	if err != nil || len(es) != 1 {
		t.Fatalf("the bucket's checkpoint: %v %v", es, err)
	}
	if n := st2.DeleteTrailAfter(es[0].File.Head.LastID - 1); n == 0 {
		t.Fatal("nothing deleted")
	}
	code, body = verified(t, srv2)
	cp, _ = body["checkpoint"].(map[string]any)
	if code != http.StatusConflict || cp["source"] != "bucket" || cp["reach"] != "unreached" {
		t.Fatalf("a deleted tail with the directory gone: %d %v", code, body)
	}
	add(row, st2, 2)
	if _, err := srv2.exportCheckpoint(ctx, dir2, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("the directory that is gone was not said")
	}
	if len(rowsOf(t, st2, "audit.checkpoint_unreached")) != 1 {
		t.Fatal("the loss is not on record")
	}
	if keys := s2.Keys("evidence", "pam/checkpoints/"); len(keys) != 2 {
		t.Fatalf("the bucket was not written: %v", keys)
	}
}

// TestTheSweepSendsWhatTheKeeperDidNot (the review of Phase 32): a recording
// the keeper never sent (a server stopped, a long outage) is sent by the
// sweep, retention or not, as the bytes its row names; one that is not those
// bytes is refused and said once; one no row names yet is left.
func TestTheSweepSendsWhatTheKeeperDidNot(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	recDir := t.TempDir()
	srv, st, _, _, alerts := evidenceServer(t, s, recDir, worm.Recordings)
	srv.recKeeper = nil // nothing is sent as it closes
	target := &store.Target{Name: "web-01", Host: "10.0.0.5", Port: 5986}
	stamped := func(cmd string) (string, string) {
		path, sum := srv.recordExecTranscript("WinRM", ".winrm.log", target, "Administrator", "dana", cmd, "ok", "", "exit: 0")
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "winrm.run", Detail: fmt.Sprintf("target:web-01 exit:0 file:%s sha256:%s", path, sum)}); err != nil {
			t.Fatal(err)
		}
		return path, sum
	}
	good, _ := stamped("whoami")
	bad, _ := stamped("hostname")
	if err := os.WriteFile(bad, []byte("altered"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.recordExecTranscript("WinRM", ".winrm.log", target, "Administrator", "dana", "dir", "ok", "", "exit: 0")
	for i := 0; i < 2; i++ {
		if _, err := srv.sweepRecordings(ctx); err != nil {
			t.Fatal(err)
		}
	}
	keys := s.Keys("evidence", "pam/recordings/")
	if len(keys) != 1 || keys[0] != "pam/recordings/"+filepath.Base(good) {
		t.Fatalf("the bucket holds %v", keys)
	}
	if v := s.Versions("evidence", keys[0]); len(v) != 1 || v[0].Mode != "COMPLIANCE" {
		t.Fatalf("sent twice, or unlocked: %+v", v)
	}
	refused := rowsOf(t, st, "recording.bucket_failed")
	if len(refused) != 1 || !strings.Contains(refused[0].Detail, filepath.Base(bad)) || alerts.types()["recording.bucket_failed"] != 1 {
		t.Fatalf("the altered recording, said once: %+v", refused)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("an unstamped recording: %v", err)
	}
}

// TestADirectoryThatRefusesLeavesNoLockedExport (the review of Phase 32): an
// archive directory that refuses its file must not leave a locked export in
// the bucket each pass, which nobody could ever remove.
func TestADirectoryThatRefusesLeavesNoLockedExport(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	srv, st, _, _, _ := evidenceServer(t, s, "", worm.Archive)
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create"}); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		srv.retentionPass(ctx, time.Now().Add(48*time.Hour+time.Duration(i)*time.Hour), RetentionPolicy{AuditDays: 1, AuditChained: true, ArchiveDir: notADir})
	}
	if keys := s.Keys("evidence", "pam/archive/"); len(keys) != 0 {
		t.Fatalf("a refusing directory left locked exports: %v", keys)
	}
}
