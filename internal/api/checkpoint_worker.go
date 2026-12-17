package api

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/checkpoint"
	"github.com/morandeirachema/pamv2/internal/worm"
)

// PAMv2's Phase 25: checkpoints that leave the building. The trail's hash
// chain catches an edit, a reorder and a deletion in the middle; a deleted
// tail leaves a shorter chain that still verifies. What catches that is a
// signed head kept outside the database, and until this phase keeping one was
// a scheduled curl the operator wrote. With PAM_AUDIT_CHECKPOINT_DIR set this
// server writes one itself on a schedule, and reads it back: before each new
// checkpoint, at start, and at GET /api/audit/verify, the trail is asked
// whether it still reaches the newest one.
//
// This is not a control at a door, so there is no door to decide it at. The
// agent broker's rows are the trail's rows since Phase 6, and one export
// covers both.
//
// PAMv2's Phase 32: with a bucket with Object Lock that keeps checkpoints
// (PAM_EVIDENCE_S3_*), each checkpoint is written there too, locked until its
// retention date, and the trail is held to the newest checkpoint of the two
// places: a directory, which whoever can delete in it can empty, and the
// bucket, which nobody can before the date. Either may be set alone.

// CheckpointPolicy is where and how often the trail's signed head is
// written: Dir, and the server's evidence bucket when it keeps checkpoints.
type CheckpointPolicy struct {
	Dir      string
	Interval time.Duration
}

const checkpointLockKey = int64(0x70616d5f636b70) // "pam_ckp"

// checkpointActor is the actor of the export's rows.
const checkpointActor = "system-checkpoint"

// RunCheckpointWorker writes a checkpoint now and then every interval, until
// ctx is cancelled, on one replica at a time. Each pass first asks the trail
// whether it reaches the checkpoint before, which makes the first pass the
// check at start. It is a no-op without a directory.
//
// A trail that does not reach its checkpoint does not stop the server from
// starting. It is said in a row, an alert, a metric and the log, at every
// pass, and in every answer of GET /api/audit/verify, until the checkpoint
// it does not reach is moved out of the directory: the newest checkpoint is
// the one of the highest row, which a later, shorter trail never passes. A server that refused to start would turn a restore
// from a backup, whose trail is rightly shorter than the newest checkpoint,
// into an outage of every session, and would give whoever can delete rows a
// way to take the PAM down.
func (s *Server) RunCheckpointWorker(ctx context.Context, p CheckpointPolicy) {
	if !s.checkpointsKept(p.Dir) || p.Interval <= 0 || s.trail == nil {
		return
	}
	s.log.Info("audit checkpoints started", "dir", p.Dir, "bucket", s.checkpointBucket(), "interval", p.Interval.String())
	pass := func() {
		ran, err := s.store.WithLeaderLock(systemContext(ctx), checkpointLockKey, func(c context.Context) error {
			_, err := s.exportCheckpoint(c, p.Dir, time.Now())
			return err
		})
		if err != nil {
			s.log.Warn("audit checkpoint did not run", "err", err)
		} else if !ran {
			s.log.Debug("audit checkpoint skipped (another replica is leader)")
		}
	}
	pass()
	ticker := time.NewTicker(p.Interval)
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

// trailKeys is the public keys of this server's own signer lineage, by kid:
// what a checkpoint read back from the directory must be signed by. The
// file's own word for its lineage is not taken.
func (s *Server) trailKeys(ctx context.Context) ([]auditchain.LineageEntry, map[string]ed25519.PublicKey, error) {
	lineage, err := s.signers.Sync(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("signer state unreadable: %w", err)
	}
	keys, err := auditchain.VerifyLineage(lineage)
	if err != nil {
		return nil, nil, err
	}
	return lineage, keys, nil
}

// checkpointsKept reports whether checkpoints are written anywhere: dir, or
// the evidence bucket.
func (s *Server) checkpointsKept(dir string) bool {
	return dir != "" || s.evidence.Keeps(worm.Checkpoints)
}

// checkpointBucket names the bucket checkpoints are kept in, "" for none.
func (s *Server) checkpointBucket() string {
	if !s.evidence.Keeps(worm.Checkpoints) {
		return ""
	}
	return s.evidence.String()
}

// CheckpointState is what the trail says of the newest checkpoint kept: the
// answer GET /api/audit/verify gives beside the chain's own.
type CheckpointState struct {
	// File is the newest checkpoint this server's signers signed; "" when
	// none is kept.
	File string `json:"file,omitempty"`
	// Source is where it was read: "directory" or "bucket" (PAMv2's Phase
	// 32); the bucket's when both hold it.
	Source string `json:"source,omitempty"`
	LastID int64  `json:"last_id,omitempty"`
	Head   string `json:"head,omitempty"`
	TS     string `json:"ts,omitempty"`
	// Reach is reached, cut (by retention, behind an anchor) or unreached.
	Reach  auditchain.Reach `json:"reach,omitempty"`
	Detail string           `json:"detail,omitempty"`
	// PassedOver are files with a checkpoint's name, newer than File, that do
	// not parse or that none of this server's signers signed.
	PassedOver []string `json:"passed_over,omitempty"`
	// Unreadable are the places that could not be read this time, each with
	// why (PAMv2's Phase 32): the trail was held to the others' newest.
	Unreadable []string `json:"unreadable,omitempty"`
}

// checkpointState reads the newest checkpoint of dir and of the evidence
// bucket, each on its own, and asks the trail whether it reaches the newer
// of those it could read: a checkpoint taken out of one place still holds
// the trail from the other, and a place that cannot be read silences
// neither the other nor the check. A place that could not be read is named
// in Unreadable; the error is a place that could not be read when no other
// could, or the trail's.
func (s *Server) checkpointState(ctx context.Context, dir string) (CheckpointState, *checkpoint.Entry, error) {
	_, keys, err := s.trailKeys(ctx)
	if err != nil {
		return CheckpointState{}, nil, err
	}
	var st CheckpointState
	var newest checkpoint.Entry
	found, read := false, false
	var errs []error
	if dir != "" {
		e, ok, passedOver, err := checkpoint.Newest(dir, keys)
		if err != nil {
			st.Unreadable = append(st.Unreadable, "directory: "+err.Error())
			errs = append(errs, fmt.Errorf("the checkpoint directory: %w", err))
		} else {
			read = true
			st.PassedOver = append(st.PassedOver, passedOver...)
			if ok {
				newest, found, st.Source = e, true, "directory"
			}
		}
	}
	if s.evidence.Keeps(worm.Checkpoints) {
		e, ok, passedOver, err := checkpoint.NewestIn(ctx, s.evidence.Checkpoints(), keys)
		if err != nil {
			st.Unreadable = append(st.Unreadable, "bucket: "+err.Error())
			errs = append(errs, fmt.Errorf("the evidence bucket: %w", err))
		} else {
			read = true
			st.PassedOver = append(st.PassedOver, passedOver...)
			if ok && (!found || e.File.Head.LastID >= newest.File.Head.LastID) {
				newest, found, st.Source = e, true, "bucket"
			}
		}
	}
	if !read && len(errs) > 0 {
		return CheckpointState{}, nil, errors.Join(errs...)
	}
	if !found {
		st.Source = ""
		return st, nil, nil
	}
	h := newest.File.Head
	st.File, st.LastID, st.Head, st.TS = newest.Name, h.LastID, h.Head, h.TS
	if st.Reach, st.Detail, err = s.trail.Reaches(ctx, h); err != nil {
		return CheckpointState{}, nil, err
	}
	return st, &newest, nil
}

// exportCheckpoint is one pass: the trail is checked against the checkpoint
// before, and its head is written as the next one, into dir and into the
// evidence bucket, whichever are set. It returns the name of the checkpoint
// it wrote, or "" when nothing happened in the trail since the last.
//
// The checkpoint is on record before it is written (audit.checkpoint, with
// the signed head itself), so the stream to a SIEM carries every head too:
// a second place outside the database, for whoever has one.
func (s *Server) exportCheckpoint(ctx context.Context, dir string, now time.Time) (string, error) {
	fail := func(stage string, err error) (string, error) {
		detail := fmt.Sprintf("stage:%s reason:%s", stage, auditField(err.Error(), 200))
		_ = s.auditAs(ctx, checkpointActor, "audit.checkpoint_failed", detail)
		s.alerter.Notify(ctx, alert.Event{Type: "audit.checkpoint_failed", Actor: checkpointActor, Detail: detail, Time: now})
		s.log.Error("audit checkpoint failed", "stage", stage, "err", err)
		return "", err
	}
	state, prev, err := s.checkpointState(ctx, dir)
	if err != nil {
		return fail("read", err)
	}
	// A place that could not be read is said, each pass, and the pass goes
	// on with the others: every place is still written below.
	for _, u := range state.Unreadable {
		place, why, _ := strings.Cut(u, ": ")
		detail := fmt.Sprintf("stage:read place:%s reason:%s", place, auditField(why, 200))
		_ = s.auditAs(ctx, checkpointActor, "audit.checkpoint_failed", detail)
		s.alerter.Notify(ctx, alert.Event{Type: "audit.checkpoint_failed", Actor: checkpointActor, Detail: detail, Time: now})
		s.log.Error("a place checkpoints are kept could not be read; the trail is held to the others", "place", place, "err", why)
	}
	if len(state.PassedOver) > 0 {
		s.log.Warn("checkpoints passed over: not this server's, or not readable", "files", state.PassedOver)
	}
	var link *checkpoint.Previous
	if prev != nil {
		link = &checkpoint.Previous{File: state.File, LastID: state.LastID, Head: state.Head, Reach: state.Reach, Detail: state.Detail}
		if state.Reach == auditchain.Unreached {
			s.checkpointUnreached(ctx, state, now)
		}
	}
	lineage, _, err := s.trailKeys(ctx)
	if err != nil {
		return fail("sign", err)
	}
	head, err := s.trail.Head(ctx)
	if err != nil {
		return fail("sign", err)
	}
	if head.LastID == 0 {
		return "", nil // an empty trail has no head to keep
	}
	if prev != nil && state.Reach == auditchain.Reached && head.LastID <= state.LastID+1 {
		// The one row since the last checkpoint is the row that recorded it:
		// nothing happened, and a checkpoint of that would be followed by
		// another, for ever, one row and one file an interval.
		return "", nil
	}
	name := checkpoint.Name(now, head.LastID)
	detail := fmt.Sprintf("last_id:%d head:%s kid:%s sig:%s file:%s", head.LastID, head.Head, head.KID, head.Sig, name)
	if link != nil {
		detail += fmt.Sprintf(" previous:%s reach:%s", link.File, link.Reach)
	}
	// Recorded first: a checkpoint the trail does not know of is not written.
	if err := s.auditAs(ctx, checkpointActor, "audit.checkpoint", detail); err != nil {
		return fail("audit", err)
	}
	f := checkpoint.File{Head: head, PublicKey: hex.EncodeToString(s.trail.PublicKey()), Lineage: lineage, Previous: link}
	// Every place is written, each on its own: the bucket first, the place
	// nobody can empty; a place that failed is said, and the other is
	// written all the same.
	var failed []string
	var errs []error
	if s.evidence.Keeps(worm.Checkpoints) {
		raw, err := checkpoint.Encode(f)
		if err == nil {
			err = s.evidence.Put(ctx, s.evidence.KeyOf(worm.Checkpoints, name), raw)
		}
		if err != nil {
			failed, errs = append(failed, "bucket"), append(errs, err)
		}
	}
	if dir != "" {
		if _, err := checkpoint.Write(dir, name, f); err != nil {
			failed, errs = append(failed, "write"), append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fail(strings.Join(failed, ","), errors.Join(errs...))
	}
	s.metrics.Checkpoint(head.LastID)
	return name, nil
}

// checkpointUnreached records that the trail no longer reaches a checkpoint:
// a row, an alert, a metric and the log. Rows are missing from the end of the
// trail, or the database was restored to a point before the checkpoint; this
// cannot tell which, and says what it found.
func (s *Server) checkpointUnreached(ctx context.Context, st CheckpointState, now time.Time) {
	detail := fmt.Sprintf("file:%s last_id:%d head:%s reason:%s", st.File, st.LastID, st.Head, auditField(st.Detail, 200))
	_ = s.auditAs(ctx, checkpointActor, "audit.checkpoint_unreached", detail)
	s.alerter.Notify(ctx, alert.Event{Type: "audit.checkpoint_unreached", Actor: checkpointActor, Detail: detail, Time: now})
	s.metrics.CheckpointUnreached()
	s.log.Error("THE AUDIT TRAIL NO LONGER REACHES ITS EXPORTED CHECKPOINT: rows are missing from its end, or the database was restored to before it",
		"file", st.File, "last_id", st.LastID, "detail", st.Detail)
}
