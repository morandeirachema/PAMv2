package api

// retention.go bounds the unbounded growth of two data stores: session
// recordings on disk and audit rows in the database. Both are opt-in
// (0 = keep forever) and run under the same leader lock as the other background
// workers, so one replica prunes per tick. The chained trail is cut only behind
// an archive and a signed anchor it verifies from (PAMv2's Phase 17, cutTrail),
// so the integrity guarantee is never traded for space.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/evidence"
	"github.com/morandeirachema/pamv2/internal/store"

	"github.com/morandeirachema/pamv2/internal/maint"
	"github.com/morandeirachema/pamv2/internal/worm"
)

// RetentionPolicy configures the retention worker. Days <= 0 disables that
// dimension. AuditChained is true when the primary audit HMAC chain is on, in
// which case the trail is cut behind an anchor, and only with ArchiveDir.
//
// ArchiveDir, when set, turns pruning into archive-then-prune (Phase 49): what
// is about to be removed is first written to that directory — meant to be
// write-once storage — and the prune runs ONLY if the archive succeeded. A
// failed or full archive therefore costs disk space, never evidence.
type RetentionPolicy struct {
	RecordingDays int
	AuditDays     int
	AuditChained  bool
	ArchiveDir    string
}

// enabled reports whether either dimension will prune anything.
func (p RetentionPolicy) enabled() bool { return p.RecordingDays > 0 || p.AuditDays > 0 }

// RunRetentionWorker prunes aged recordings and audit rows when it starts and
// then every interval until ctx is cancelled. It is a no-op when nothing is
// configured to prune.
//
// The pass at start is PAMv2's Phase 32: until then the first pass came one
// interval after the start, so a server restarted more often than its
// interval (a daily rollout, and the default interval is a day) never pruned,
// and never archived, at all.
func (s *Server) RunRetentionWorker(ctx context.Context, interval time.Duration, p RetentionPolicy) {
	if !p.enabled() || interval <= 0 {
		return
	}
	s.log.Info("retention worker started",
		"interval", interval.String(), "recording_days", p.RecordingDays, "audit_days", p.AuditDays, "audit_chained", p.AuditChained)
	pass := func() {
		ran, err := s.store.WithLeaderLock(systemContext(ctx), retentionLockKey, func(c context.Context) error {
			s.retentionPass(c, time.Now(), p)
			return nil
		})
		if err != nil {
			s.log.Warn("retention lock unavailable; skipping pass", "err", err)
		} else if !ran {
			s.log.Debug("retention pass skipped (another replica is leader)")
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

// retentionPass runs one prune of recordings and audit rows against the given
// now. It audits the count removed in each dimension; a failure in one dimension
// is logged and does not stop the other.
func (s *Server) retentionPass(ctx context.Context, now time.Time, p RetentionPolicy) {
	archives := s.archived(p.ArchiveDir) // a directory, or the evidence bucket (PAMv2's Phase 32)
	if p.RecordingDays > 0 && s.recordingDir != "" {
		cutoff := now.AddDate(0, 0, -p.RecordingDays)
		// With an archive configured, aged recordings are MOVED there rather
		// than deleted — and a failed move means nothing is pruned this pass.
		// With an evidence bucket that keeps recordings, a local recording
		// goes only once the bucket holds it.
		if archives || s.evidence.Keeps(worm.Recordings) {
			moved, err := s.archiveRecordingsBefore(ctx, p.ArchiveDir, cutoff)
			if err != nil {
				s.log.Error("recording retention: archive failed; NOT pruning (evidence is kept)", "archived", moved, "err", err)
			}
		} else {
			removed, err := maint.PruneRecordings(s.recordingDir, cutoff)
			if err != nil {
				s.log.Warn("recording retention: some files could not be pruned", "err", err)
			}
			if removed > 0 {
				s.audit(ctx, "recording.pruned", fmt.Sprintf("count:%d older_than_days:%d", removed, p.RecordingDays))
			}
		}
	}
	if p.AuditDays <= 0 {
		return
	}
	cutoff := now.AddDate(0, 0, -p.AuditDays)

	// Archive first, whether or not the prune can follow: with the HMAC chain on
	// the delete must stay a manual re-anchor, but the operator should still get
	// the scheduled WORM export rather than nothing.
	if archives {
		n, err := s.archiveAuditBefore(ctx, p.ArchiveDir, cutoff)
		if err != nil {
			s.log.Error("audit retention: archive failed; NOT pruning (the trail is kept)", "err", err)
			return
		}
		s.log.Info("audit archived before pruning", "count", n, "dir", p.ArchiveDir, "bucket", s.archiveBucket())
	}

	if p.AuditChained {
		// The chained trail is cut behind a signed anchor (PAMv2's Phase 17),
		// and only after its rows are archived: without an archive, in a
		// directory or the evidence bucket, nothing is deleted, as before.
		if !archives || s.trail == nil {
			s.log.Warn("audit retention skipped: the trail is chained, and is cut only behind an archive; set PAM_RETENTION_ARCHIVE_DIR, or keep the archive in PAM_EVIDENCE_S3_BUCKET")
			return
		}
		cut, err := s.cutTrail(ctx, p.ArchiveDir, cutoff)
		if err != nil {
			s.log.Error("audit retention: the trail was not cut (it is kept whole)", "err", err)
			return
		}
		if cut > 0 {
			s.log.Info("audit trail cut behind a signed anchor", "rows", cut, "dir", p.ArchiveDir, "bucket", s.archiveBucket())
		}
		return
	}
	removed, err := s.store.PruneAuditBefore(ctx, cutoff)
	if err != nil {
		s.log.Warn("audit retention: prune failed", "err", err)
		return
	}
	if removed > 0 {
		s.audit(ctx, "audit.pruned", fmt.Sprintf("count:%d older_than_days:%d", removed, p.AuditDays))
	}
}

// archiveBucket names the bucket the archive is kept in, "" for none.
func (s *Server) archiveBucket() string {
	if !s.evidence.Keeps(worm.Archive) {
		return ""
	}
	return s.evidence.String()
}

// cutTrail cuts the one trail behind a signed anchor (PAMv2's Phase 17): the
// rows after the last anchor and written before cutoff, at most maxPackRows a
// pass, are sealed as an evidence pack and archived beside the head they end
// at (pam-server -verify-export PACK -head HEAD checks one against the other);
// the cut is recorded in the trail (auditchain.ActionTrailCut, naming the
// anchor and the pack); only then are the rows deleted and the anchor kept.
// GET /api/audit/verify verifies from the anchor. Each step that fails stops
// the cut before anything is deleted.
func (s *Server) cutTrail(ctx context.Context, dir string, cutoff time.Time) (int64, error) {
	last, err := s.store.LastChainBefore(ctx, cutoff)
	if err != nil || last == nil {
		return 0, err
	}
	prev, _, _, err := s.store.ChainAnchor(ctx)
	if err != nil {
		return 0, err
	}
	var rows []evidence.ChainRow
	var through int64
	var head []byte
	for after := prev; after < last.ID && len(rows) < maxPackRows; {
		page, err := s.store.ListChainAfter(ctx, after, packPage)
		if err != nil {
			return 0, err
		}
		if len(page) == 0 {
			break
		}
		for _, ev := range page {
			if ev.ID > last.ID || len(rows) == maxPackRows {
				break
			}
			rows = append(rows, evidence.RowOf(ev))
			through, head, after = ev.ID, ev.HMAC, ev.ID
		}
		if len(page) < packPage {
			break
		}
	}
	if len(rows) == 0 {
		return 0, nil
	}
	verified, err := s.trail.Verify(ctx, 0)
	if err != nil {
		return 0, err
	}
	if !verified.OK {
		return 0, fmt.Errorf("the trail does not verify (broke at %d): nothing is cut from a trail that does not", verified.BrokeAtID)
	}
	lineage, err := s.signers.Sync(ctx)
	if err != nil {
		return 0, err
	}
	anchor := s.trail.SignAt(through, head)
	pack, digest, err := s.sealPack(ctx, rows, []string{}, rows[0].TS, cutoff, anchor, lineage, verified, nil)
	if err != nil {
		return 0, err
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	packName := fmt.Sprintf("audit-cut-%d-%s.pack.json", through, stamp)
	if _, err := s.writeArchive(ctx, dir, packName, pack); err != nil {
		return 0, err
	}
	headJSON, err := json.Marshal(anchor)
	if err != nil {
		return 0, err
	}
	if _, err := s.writeArchive(ctx, dir, fmt.Sprintf("audit-cut-%d-%s.head.json", through, stamp), headJSON); err != nil {
		return 0, err
	}
	// The cut is on the record, naming the anchor, before anything goes.
	if err := s.store.AppendAudit(ctx, &store.AuditEvent{Actor: "system-retention", Action: auditchain.ActionTrailCut,
		Detail: auditchain.CutDetail(through, head, fmt.Sprintf("rows:%d pack:%s pack_sha256:%s", len(rows), packName, digest))}); err != nil {
		return 0, err
	}
	return s.store.CutTrail(ctx, through, head)
}
