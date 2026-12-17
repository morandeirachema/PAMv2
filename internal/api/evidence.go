package api

import (
	"context"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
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
