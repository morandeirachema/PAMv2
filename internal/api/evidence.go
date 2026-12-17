package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/worm"
)

// PAMv2's Phase 32: evidence on write-once storage. With a bucket with Object
// Lock (Options.Evidence, PAM_EVIDENCE_S3_*), the checkpoints
// (checkpoint_worker.go), the archive retention writes (archive.go) and the
// recordings are written there too, each locked in compliance mode until its
// retention date. Nothing reaches the bucket but these writers: no route
// lists, reads or removes what is there, and no agent tool touches it. The
// client the server holds (internal/worm) has no call that removes.

// evidenceActor is the actor of the rows the evidence bucket's writers add.
const evidenceActor = "system-evidence"

// keepRecording sends a finished recording to the evidence bucket when one
// keeps recordings, off the request's path: as it is on disk, under the
// SHA-256 its row names.
func (s *Server) keepRecording(path, sum string) {
	if s.recKeeper != nil && path != "" {
		s.recKeeper.Keep(path, sum)
	}
}

// RecordingNotKept is told of a recording that did not reach the evidence
// bucket: a row, recording.bucket_failed, and an alert. The local file is
// kept; retention removes it only once the bucket holds it.
func (s *Server) RecordingNotKept(ctx context.Context, name, sum string, err error) {
	detail := fmt.Sprintf("file:%s sha256:%s bucket:%s reason:%s", auditField(name, 200), sum, s.evidence, auditField(err.Error(), 200))
	_ = s.auditAs(ctx, evidenceActor, "recording.bucket_failed", detail)
	s.alerter.Notify(ctx, alert.Event{Type: "recording.bucket_failed", Actor: evidenceActor, Detail: detail, Time: time.Now()})
}

// evidenceStampActions are the rows that stamp a recording with its file and
// SHA-256: the playback list's and those of the command transcripts, the
// forensics report and the probe's log.
var evidenceStampActions = append(append([]string(nil), recordingAuditActionList...),
	"k8s.run", "session.forensics", "session.forensics_unavailable", "probe.record")

// recordedSHA256 is the SHA-256 the row that stamped the recording name
// names, "" when no row names it (a recording still being written, or one
// never stamped). The oldest row naming the file is the stamp.
func (s *Server) recordedSHA256(ctx context.Context, name string) (string, error) {
	for _, action := range evidenceStampActions {
		events, err := s.store.FindAuditEvents(ctx, action, name, recordingStampScan)
		if err != nil {
			return "", err
		}
		for i := range events {
			e := &events[i]
			if filepath.Base(report.Field(e.Detail, "file")) == name {
				if sum := report.Field(e.Detail, "sha256"); sum != "" {
					return sum, nil
				}
			}
		}
	}
	return "", nil
}

// recordingRefused says, once per recording and process, that a recording is
// not the bytes its row names and so is not sent: RecordingNotKept.
func (s *Server) recordingRefused(ctx context.Context, name, sum string, err error) {
	s.sweepMu.Lock()
	if s.sweepSaid == nil {
		s.sweepSaid = map[string]bool{}
	}
	said := s.sweepSaid[name]
	s.sweepSaid[name] = true
	s.sweepMu.Unlock()
	if !said {
		s.RecordingNotKept(ctx, name, sum, err)
	}
}

// recordingSweepLockKey is the sweep's leader lock.
const recordingSweepLockKey = int64(0x70616d5f727377) // "pam_rsw"

// RunRecordingSweep sends to the evidence bucket every recording on disk the
// bucket does not hold, at start and then every interval, on one replica at
// a time: what the keeper could not send (a bucket down for longer than its
// retries, a server stopped with recordings in its queue), whether or not
// retention is on. A recording is sent only as the bytes its row names; one
// that is not is refused and said (recording.bucket_failed, an alert), and
// one no row names yet is left for a later pass. It is a no-op without a
// bucket that keeps recordings. With a recording directory per replica, the
// leader sweeps its own; each replica's keeper sends its own as they close.
func (s *Server) RunRecordingSweep(ctx context.Context, interval time.Duration) {
	if !s.evidence.Keeps(worm.Recordings) || s.recordingDir == "" || interval <= 0 {
		return
	}
	pass := func() {
		ran, err := s.store.WithLeaderLock(systemContext(ctx), recordingSweepLockKey, func(c context.Context) error {
			sent, err := s.sweepRecordings(c)
			if sent > 0 {
				s.log.Info("recordings sent to the evidence bucket by the sweep", "count", sent)
			}
			return err
		})
		if err != nil {
			s.log.Warn("recording sweep did not finish", "err", err)
		} else if !ran {
			s.log.Debug("recording sweep skipped (another replica is leader)")
		}
	}
	pass()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass()
		}
	}
}

// sweepRecordings is one pass of the sweep; it returns how many it sent.
func (s *Server) sweepRecordings(ctx context.Context) (int, error) {
	objs, err := s.evidence.List(ctx, s.evidence.KeyOf(worm.Recordings, ""))
	if err != nil {
		return 0, err
	}
	held := map[string]bool{}
	for _, o := range objs {
		held[filepath.Base(o.Key)] = true
	}
	entries, err := os.ReadDir(s.recordingDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	sent := 0
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || held[name] || !(recordingNameRe.MatchString(name) || strings.HasSuffix(name, ".pcap")) || strings.HasPrefix(name, ".") {
			continue
		}
		recorded, err := s.recordedSHA256(ctx, name)
		if err != nil {
			return sent, err
		}
		if recorded == "" {
			continue // not stamped yet: a recording still being written
		}
		path := filepath.Join(s.recordingDir, name)
		if err := s.evidence.PutFile(ctx, s.evidence.KeyOf(worm.Recordings, name), path, recorded); err != nil {
			if errors.Is(err, worm.ErrNotOnRecord) || errors.Is(err, worm.ErrTaken) {
				s.recordingRefused(ctx, name, recorded, err)
				continue
			}
			s.log.Warn("recording sweep: not sent this pass", "file", name, "err", err)
			continue
		}
		sent++
	}
	return sent, nil
}
