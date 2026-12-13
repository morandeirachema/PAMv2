package api

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Phase 36 — credential rotation on the target. A password credential on an
// ssh or postgres target is changed where it is used, not only in the vault:
// PAMvMCP logs in with the vaulted password and keeps that session, sets a new
// random password over it, proves the new one with a fresh login, and only
// then swaps the vault row — on condition that the row still holds the
// envelope it opened. Anything that fails after the target changed puts the
// old password back over the held session and proves it with a fresh login.
// The new password is generated here, sealed before the target is touched,
// and never returned, logged or written to a record.

// Rotation states, recorded on every credential.rotation_failed row: what the
// failed rotation left the target holding.
const (
	// rotStateUnchanged: the target never took the new password; the vault
	// keeps the old one, which still logs in.
	rotStateUnchanged = "unchanged"
	// rotStateRolledBack: the target took the new password, was put back,
	// and the old one logs in again; the vault keeps it.
	rotStateRolledBack = "rolled_back"
	// rotStateUnknown: the old password no longer logs in and the new one is
	// not in the vault. A human must reset the account and vault the result.
	rotStateUnknown = "unknown"
)

// rotationPasswordLen is the length of a generated password: 40 characters
// from 62 is about 238 bits, and no character needs quoting anywhere (shell,
// SQL, a chpasswd line).
const rotationPasswordLen = 40

const rotationAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// newRotationPassword generates every rotated password; tests replace it to
// prove the one generated never leaves the rotation.
var newRotationPassword = func() string { return randomPassword(rotationPasswordLen) }

// randomPassword draws n characters uniformly from rotationAlphabet (bytes at
// or above 248 = 4×62 are rejected, so no character is likelier than another).
func randomPassword(n int) string {
	out := make([]byte, 0, n)
	buf := make([]byte, 2*n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			panic("crypto/rand: " + err.Error()) // the platform's randomness is gone; nothing safe remains
		}
		for _, b := range buf {
			if b < 248 && len(out) < n {
				out = append(out, rotationAlphabet[int(b)%len(rotationAlphabet)])
			}
		}
	}
	return string(out)
}

// rotationFailure is a rotation that did not complete: the HTTP answer and
// what the trail records.
type rotationFailure struct {
	status       int
	msg          string
	stage, state string
}

// rotatable reports why c cannot be rotated on its target, or nil when it can:
// only a password, and only where PAMvMCP knows how to change one.
func rotatable(t *store.Target, c *store.Credential) error {
	// A shared account (PAMv2's Phase 18) rotates once, at its home, from the
	// server's console: changed here, at one of its targets, it could change
	// the account where it does not live.
	if c.SharedAccountID != nil {
		return fmt.Errorf("a shared account's credential rotates at the account's home: POST /api/shared-accounts/%d/rotate", *c.SharedAccountID)
	}
	if c.Kind != store.CredPassword {
		return fmt.Errorf("a %s credential does not rotate on the target: only password credentials on ssh and postgres targets do", c.Kind)
	}
	if t.Kind != store.TargetKindSSH && t.Kind != store.TargetKindPostgres {
		return fmt.Errorf("a password on a %s target does not rotate on the target", t.Kind)
	}
	return nil
}

// rotateCredentialHandler is POST /api/credentials/{id}/rotate.
func (s *Server) rotateCredentialHandler(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.store.GetCredential(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "credential not found")
		return
	}
	t, err := s.store.GetTarget(r.Context(), c.TargetID)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	if err := rotatable(t, c); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	updated, fail := s.rotateWithLease(r.Context(), principalFrom(r.Context()).Name, t, c)
	if fail != nil {
		writeRotationFailure(w, fail)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credential": updated, "verified": true})
}

func writeRotationFailure(w http.ResponseWriter, f *rotationFailure) {
	body := map[string]string{"error": f.msg}
	if f.stage != "" {
		body["stage"], body["state"] = f.stage, f.state
	}
	writeJSON(w, f.status, body)
}

// rotationTimeout is the connector timeout of the target's kind: each step of
// a rotation (a login, a change, a proof) is bounded by it.
func (s *Server) rotationTimeout(t *store.Target) time.Duration {
	d := s.opts.SSH.Timeout
	if t.Kind == store.TargetKindPostgres {
		d = s.opts.DB.Timeout
	}
	if d <= 0 {
		d = 15 * time.Second
	}
	return d
}

// rotateWithLease runs one rotation of c under the cluster-wide lease for that
// credential. The rotation is detached from the request: a client that hangs
// up between the change on the target and the vault update must not leave
// the two apart. Its budget is ten steps of the connector timeout.
func (s *Server) rotateWithLease(ctx context.Context, actor string, t *store.Target, c *store.Credential) (*store.Credential, *rotationFailure) {
	budget := 10 * s.rotationTimeout(t)
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	release, err := s.acquireRotationLease(rctx, c.ID, budget+time.Minute)
	if errors.Is(err, store.ErrConflict) {
		return nil, &rotationFailure{status: http.StatusConflict, msg: "a rotation of this credential is already in progress"}
	}
	if err != nil {
		return nil, &rotationFailure{status: http.StatusServiceUnavailable, msg: "store unavailable; nothing was changed"}
	}
	defer release()
	// Under the lease, the row as it is now: a rotation that finished while
	// this request waited must not be undone by one that read the row before.
	cur, err := s.store.GetCredential(rctx, c.ID)
	if err != nil {
		return nil, &rotationFailure{status: storeStatus(err), msg: "credential not found"}
	}
	return s.rotateCredential(rctx, actor, t, cur)
}

// Rotation leases: the setting credential_rotation.<id> holds
// "<expiry unix nanos> <nonce>" while a rotation runs and "free" after it, so
// two rotations of one credential never overlap on any replica. A lease whose
// holder died lapses at its expiry.
const (
	rotationLeasePrefix = "credential_rotation."
	rotationLeaseFree   = "free"
)

func (s *Server) acquireRotationLease(ctx context.Context, credID int64, ttl time.Duration) (release func(), err error) {
	return s.acquireSettingLease(ctx, rotationLeasePrefix+strconv.FormatInt(credID, 10), ttl)
}

// acquireSettingLease takes the lease a setting holds, or ErrConflict while
// another holder's has not lapsed. The rotation of a password (Phase 36) and
// the refresh of an OAuth login (Phase 48) each keep one under their own key.
func (s *Server) acquireSettingLease(ctx context.Context, key string, ttl time.Duration) (release func(), err error) {
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	now := time.Now()
	val := fmt.Sprintf("%d %x", now.Add(ttl).UnixNano(), nonce)
	err = s.store.SwapSetting(ctx, key, "", val)
	if errors.Is(err, store.ErrConflict) {
		cur, gerr := s.store.GetSetting(ctx, key)
		if gerr != nil {
			return nil, gerr
		}
		if !rotationLeaseLapsed(cur, now) {
			return nil, store.ErrConflict
		}
		err = s.store.SwapSetting(ctx, key, cur, val)
	}
	if err != nil {
		return nil, err
	}
	return func() {
		if err := s.store.SwapSetting(context.WithoutCancel(ctx), key, val, rotationLeaseFree); err != nil {
			s.log.Warn("lease not released; it lapses at its expiry", "key", key, "err", err)
		}
	}, nil
}

func rotationLeaseLapsed(v string, now time.Time) bool {
	if v == rotationLeaseFree {
		return true
	}
	f := strings.Fields(v)
	if len(f) == 0 {
		return true
	}
	until, err := strconv.ParseInt(f[0], 10, 64)
	return err != nil || now.UnixNano() > until
}

// rotationLeg is the target side of one rotation: a session held with the
// current password, a change over it, and a fresh login as the proof.
type rotationLeg interface {
	set(ctx context.Context, password string) error
	check(ctx context.Context, password string) error
	close()
}

type sshRotation struct {
	cfg     sshexec.Config
	command string
	ps      *sshexec.PasswordSession
	host    string
	port    int
	user    string
	closed  bool
}

func (r *sshRotation) set(ctx context.Context, pw string) error {
	if r.closed {
		return errors.New("session closed")
	}
	return r.ps.SetPassword(ctx, r.command, pw)
}
func (r *sshRotation) check(ctx context.Context, pw string) error {
	return r.cfg.CheckPassword(ctx, r.host, r.port, r.user, pw)
}
func (r *sshRotation) close() {
	if !r.closed {
		r.closed = true
		_ = r.ps.Close()
	}
}

type pgRotation struct {
	cfg    dbexec.Config
	rs     *dbexec.RoleSession
	leg    dbexec.Leg
	closed bool
}

func (r *pgRotation) set(ctx context.Context, pw string) error {
	if r.closed {
		return errors.New("session closed")
	}
	return r.rs.SetPassword(ctx, pw)
}
func (r *pgRotation) check(ctx context.Context, pw string) error {
	leg := r.leg
	leg.Secret = pw
	return r.cfg.CheckLogin(ctx, leg)
}
func (r *pgRotation) close() {
	if !r.closed {
		r.closed = true
		r.rs.Close()
	}
}

// openRotation logs in to t as c with the current password and holds the
// session.
func (s *Server) openRotation(ctx context.Context, t *store.Target, c *store.Credential, current string) (rotationLeg, error) {
	switch t.Kind {
	case store.TargetKindSSH:
		ps, err := s.opts.SSH.OpenPasswordSession(ctx, t.Host, t.Port, c.Username, current)
		if err != nil {
			return nil, err
		}
		return &sshRotation{cfg: s.opts.SSH, command: s.opts.RotateSSHCommand, ps: ps, host: t.Host, port: t.Port, user: c.Username}, nil
	case store.TargetKindPostgres:
		leg := dbexec.Leg{Host: t.Host, Port: t.Port, Database: t.Database, User: c.Username, Secret: current}
		rs, err := s.opts.DB.OpenRoleSession(ctx, leg)
		if err != nil {
			return nil, err
		}
		return &pgRotation{cfg: s.opts.DB, rs: rs, leg: leg}, nil
	}
	return nil, fmt.Errorf("a %s target does not rotate", t.Kind)
}

// rotateCredential changes c's password on t and in the vault, or leaves both
// as they were, or says exactly what it could not put back. The order is the
// argument: open the current secret and seal the new one before anything is
// touched; record the start fail-closed; change over a session the current
// password opened; prove the new one; swap the vault row on condition.
func (s *Server) rotateCredential(ctx context.Context, actor string, t *store.Target, c *store.Credential) (*store.Credential, *rotationFailure) {
	aad := store.SecretAAD(c)
	base := fmt.Sprintf("target:%s cred:%d user:%s kind:%s", t.Name, c.ID, broker.Field(c.Username, 64), t.Kind)
	var old, next string
	scrub := func(err error) string {
		text := err.Error()
		for _, secret := range []string{old, next} {
			if secret != "" {
				text = strings.ReplaceAll(text, secret, "[redacted]")
			}
		}
		return text
	}
	failed := func(stage, state string, status int, msg string, cause error) *rotationFailure {
		if cause != nil {
			// The target's own words, without either password, bounded.
			why := []rune(scrub(cause))
			if len(why) > 240 {
				why = append(why[:240], '…')
			}
			msg += ": " + string(why)
		}
		s.audit(ctx, actor, store.ActionCredentialRotationFailed, fmt.Sprintf("%s stage:%s state:%s reason:%s", base, stage, state, broker.Field(msg, 200)))
		s.alert(ctx, store.ActionCredentialRotationFailed, actor, fmt.Sprintf("credential %d (%s on %s): stage %s, state %s", c.ID, c.Username, t.Name, stage, state))
		if state == rotStateUnknown {
			msg += "; the target may hold a password the vault does not have: reset the account by hand and vault the result"
		}
		return &rotationFailure{status: status, msg: msg, stage: stage, state: state}
	}

	var err error
	if old, err = s.vault.Decrypt(ctx, c.SecretEnc, aad); err != nil {
		return nil, failed("open", rotStateUnchanged, http.StatusInternalServerError, "the vaulted password cannot be opened; nothing was changed", nil)
	}
	next = newRotationPassword()
	enc, err := s.vault.Encrypt(ctx, next, aad)
	if err != nil {
		return nil, failed("seal", rotStateUnchanged, http.StatusInternalServerError, "vault error; nothing was changed", nil)
	}
	// A change nobody can account for must not happen: the start is recorded
	// before the target is touched, or nothing is.
	if err := s.mustAudit(ctx, actor, store.ActionCredentialRotationStarted, base); err != nil {
		return nil, &rotationFailure{status: http.StatusServiceUnavailable, msg: "audit unavailable; nothing was changed"}
	}
	leg, err := s.openRotation(ctx, t, c, old)
	if err != nil {
		return nil, failed("login", rotStateUnchanged, http.StatusBadGateway, "cannot log in with the vaulted password; nothing was changed", err)
	}
	defer leg.close()

	if err := leg.set(ctx, next); err != nil {
		// The change reported failure. If the new password does not log in,
		// the target kept the old one (or neither works); if it does, the
		// change happened after all and the rotation carries on.
		if leg.check(ctx, next) != nil {
			leg.close()
			state := rotStateUnchanged
			if s.proveOld(ctx, leg, old) != nil {
				state = rotStateUnknown
			}
			return nil, failed("change", state, http.StatusBadGateway, "the target refused the password change", err)
		}
	} else if err := leg.check(ctx, next); err != nil {
		state := s.putBack(ctx, leg, old)
		return nil, failed("verify", state, http.StatusBadGateway, "the new password did not log in; the old one was put back", err)
	}
	now := time.Now().UTC()
	if err := s.store.RotateCredentialSecret(ctx, c.ID, c.SecretEnc, enc, now); err != nil {
		state := s.putBack(ctx, leg, old)
		status, msg := storeStatus(err), "the vault could not be updated; the old password was put back on the target"
		if errors.Is(err, store.ErrConflict) {
			msg = "the credential changed while it was rotated (re-wrapped, rotated or replaced); the old password was put back on the target"
		} else if errors.Is(err, store.ErrNotFound) {
			msg = "the credential was deleted while it was rotated; the old password was put back on the target"
		}
		return nil, failed("vault", state, status, msg, err)
	}
	s.audit(ctx, actor, store.ActionCredentialRotated, base+" verified:true rotated_at:"+now.Format(time.RFC3339))
	updated, err := s.store.GetCredential(ctx, c.ID)
	if err != nil {
		cp := *c
		cp.RotatedAt = &now
		cp.SecretEnc = ""
		return &cp, nil
	}
	return updated, nil
}

// putBack sets the old password over the held session, ends that session and
// proves the old password with a fresh login: rolled_back when it logs in,
// unknown when it does not. The held session is ended first because the
// proof is a second session, which a role with a connection limit of one
// could not open beside it.
func (s *Server) putBack(ctx context.Context, leg rotationLeg, old string) string {
	_ = leg.set(ctx, old)
	leg.close()
	if s.proveOld(ctx, leg, old) == nil {
		return rotStateRolledBack
	}
	return rotStateUnknown
}

// proveOld tries the old password up to three times, a quarter and half a
// second apart: a session that was just ended may still hold its slot on the
// server for a moment.
func (s *Server) proveOld(ctx context.Context, leg rotationLeg, old string) error {
	var err error
	for i, wait := range []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond} {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		if err = leg.check(ctx, old); err == nil {
			return nil
		}
	}
	return err
}
