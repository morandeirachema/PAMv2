package api

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/escrow"
)

// EscrowPolicy is what the escrow export needs (PAMv2's Phase 20): the
// recipient every export is sealed to, the directory it is written to (a
// WORM mount, as the retention archive), how often, and the targets whose
// secrets never leave. A nil Recipient writes nothing.
type EscrowPolicy struct {
	Recipient *rsa.PublicKey
	Dir       string
	Interval  time.Duration
	Exclude   map[string]bool
}

const escrowLockKey = int64(0x70616d5f657363) // "pam_esc"

// escrowActor is the actor of the export's rows.
const escrowActor = "system-escrow"

// RunEscrowWorker writes an export now and then every interval, until ctx is
// cancelled, on one replica at a time. It is a no-op without a recipient.
func (s *Server) RunEscrowWorker(ctx context.Context, p EscrowPolicy) {
	if p.Recipient == nil || p.Dir == "" || p.Interval <= 0 {
		return
	}
	s.log.Info("escrow export started", "dir", p.Dir, "interval", p.Interval.String(), "recipient", escrow.Fingerprint(p.Recipient), "excluded_targets", len(p.Exclude))
	pass := func() {
		ran, err := s.store.WithLeaderLock(systemContext(ctx), escrowLockKey, func(c context.Context) error {
			_, err := s.escrowExport(c, p, time.Now())
			return err
		})
		if err != nil {
			s.log.Warn("escrow export did not run", "err", err)
		} else if !ran {
			s.log.Debug("escrow export skipped (another replica is leader)")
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

// escrowExport writes one export and returns its path. Every current secret
// is opened and sealed to the recipient in memory; the trail records the
// export (how many, for which key, the file's digest) before the file is
// written, and refuses to write one it could not record; an alert says it
// was written. A failure at any step is a row and an alert too.
func (s *Server) escrowExport(ctx context.Context, p EscrowPolicy, now time.Time) (string, error) {
	fail := func(stage string, err error) (string, error) {
		detail := fmt.Sprintf("stage:%s reason:%s", stage, auditField(err.Error(), 200))
		_ = s.auditAs(ctx, escrowActor, "escrow.export_failed", detail)
		s.alerter.Notify(ctx, alert.Event{Type: "escrow.export_failed", Actor: escrowActor, Detail: detail, Time: now})
		s.log.Error("escrow export failed", "stage", stage, "err", err)
		return "", err
	}
	// The intent is recorded before a single secret is opened (invariant
	// 6.4, as every other opening): an export the trail cannot know of opens
	// nothing.
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		return fail("open", err)
	}
	unmatched := escrow.Unmatched(p.Exclude, targets)
	if len(unmatched) > 0 {
		s.log.Warn("PAM_ESCROW_EXCLUDE names targets that do not exist; their secrets are not kept back", "names", strings.Join(unmatched, ","))
	}
	if err := s.recordEscrowIntent(ctx, p, unmatched); err != nil {
		return fail("audit", err)
	}
	payload, err := escrow.Gather(ctx, s.store, s.vault, p.Exclude, now)
	if err != nil {
		return fail("open", err)
	}
	file, hdr, err := escrow.Seal(payload, p.Recipient)
	if err != nil {
		return fail("seal", err)
	}
	sum := sha256.Sum256(file)
	name := "escrow-" + now.UTC().Format("20060102T150405Z") + ".json"
	detail := fmt.Sprintf("recipient:%s secrets:%d left_out:%d file:%s sha256:%s", hdr.Recipient, hdr.Secrets, hdr.LeftOut, name, hex.EncodeToString(sum[:]))
	// Recorded first: an export the trail does not know of is not written.
	if err := s.auditAs(ctx, escrowActor, "escrow.export", detail); err != nil {
		return fail("audit", err)
	}
	path := filepath.Join(p.Dir, name)
	if err := writeOnce(path, file); err != nil {
		return fail("write", err)
	}
	s.alerter.Notify(ctx, alert.Event{Type: "escrow.export", Actor: escrowActor, Detail: detail, Time: now})
	return path, nil
}

// recordEscrowIntent writes escrow.export_started, the export's intent, before
// any secret is opened for it; an error means nothing may be opened.
func (s *Server) recordEscrowIntent(ctx context.Context, p EscrowPolicy, unmatched []string) error {
	detail := "recipient:" + escrow.Fingerprint(p.Recipient)
	if len(unmatched) > 0 {
		detail += " exclude_unmatched:" + auditField(strings.Join(unmatched, ";"), 256)
	}
	return s.auditAs(ctx, escrowActor, "escrow.export_started", detail)
}

// writeOnce writes data to path through a temporary file in the same
// directory, readable by the owner alone, and never over an existing file.
func writeOnce(path string, data []byte) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s exists", filepath.Base(path))
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".escrow-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
