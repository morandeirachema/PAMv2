package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/keyscan"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 28: standing SSH keys, found. A scan reads every account's
// authorized_keys on an ssh target, through the target's vaulted login,
// with a fixed read-only command (keyscan.Command), and keeps each key's
// fingerprint, type and size, options, account and whether PAMv2 manages it:
// a key a vaulted ssh_key credential of the target holds, or a line trusting
// PAMv2's own certificate authority. What it finds are findings of the
// hygiene report (keyscan.Judge), which the administration MCP's
// pam___findings reads too.
//
// It reports and removes nothing: taking a key out is an administrator's act
// on the target, which the next scan records. It reads public keys only,
// and only what the scanning credential can read; the scan says which files
// it could not. No agent tool scans: an agent's reach is its grants, and a
// key on a target is not one.

// sshKeyScanActor is the actor of the scheduled scan's rows.
const sshKeyScanActor = "system-ssh-key-scan"

const sshKeyScanLockKey = int64(0x70616d5f736b73) // "pam_sks"

// scanSSHKeysHandler implements POST /api/targets/{id}/scan-ssh-keys.
func (s *Server) scanSSHKeysHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	target, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	scan, keys, err := s.scanSSHKeys(r.Context(), target, actorFrom(r.Context()))
	if err != nil {
		switch {
		case errors.Is(err, errSSHKeyScanUnsupported):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		case errors.Is(err, errCommandBlocked):
			writeError(w, http.StatusForbidden, "command blocked by policy")
		case errors.Is(err, errDecryptFailed):
			writeError(w, http.StatusInternalServerError, "decryption failed")
		case errors.Is(err, errAuditUnavailable):
			writeError(w, http.StatusServiceUnavailable, "audit log unavailable; secret access denied")
		default:
			writeError(w, http.StatusBadGateway, "the key scan failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan": scan, "keys": keys})
}

// listSSHKeys implements GET /api/standing-ssh-keys[?target_id=]: the keys the
// latest scans found, each target's scan, and the findings.
func (s *Server) listSSHKeys(w http.ResponseWriter, r *http.Request) {
	var targetID int64
	if v := r.URL.Query().Get("target_id"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusUnprocessableEntity, "target_id must be a target's id")
			return
		}
		targetID = n
	}
	scans, keys, findings, err := s.sshKeyEstate(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	if targetID > 0 {
		scans = filterScans(scans, targetID)
		kept := keys[:0:0]
		for _, k := range keys {
			if k.TargetID == targetID {
				kept = append(kept, k)
			}
		}
		keys = kept
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans, "keys": keys, "findings": findings})
}

func filterScans(scans []store.SSHKeyScan, targetID int64) []store.SSHKeyScan {
	out := scans[:0:0]
	for _, sc := range scans {
		if sc.TargetID == targetID {
			out = append(out, sc)
		}
	}
	return out
}

var errSSHKeyScanUnsupported = errors.New("a key scan reads ssh targets with a password or key credential")

// scanSSHKeys scans one target and stores what it found in place of the
// scan before, on record as target.ssh_keys_scanned (or _scan_failed).
func (s *Server) scanSSHKeys(ctx context.Context, target *store.Target, actor string) (store.SSHKeyScan, []store.DiscoveredSSHKey, error) {
	if target.Protocol != "ssh" || !s.protocolAllowed("ssh") {
		return store.SSHKeyScan{}, nil, errSSHKeyScanUnsupported
	}
	creds, err := s.store.ListCredentials(ctx, target.ID, 0, 0)
	if err != nil {
		return store.SSHKeyScan{}, nil, err
	}
	// The scan signs in with a login that holds a secret: an ssh_ca
	// credential holds none, and choosing one failed every pass on record
	// even when a password came after it (the review of 2026-12-16).
	var login []store.Credential
	for _, c := range store.LoginCredentials(creds) {
		if c.SecretEnc != "" && (c.SecretType == "password" || c.SecretType == "ssh_key" || c.SecretType == "") {
			login = append(login, c)
		}
	}
	if len(login) == 0 {
		return store.SSHKeyScan{}, nil, errSSHKeyScanUnsupported
	}
	cred := login[0]
	fail := func(err error) (store.SSHKeyScan, []store.DiscoveredSSHKey, error) {
		if !errors.Is(err, errCommandBlocked) && !errors.Is(err, errAuditUnavailable) {
			_ = s.auditAs(ctx, actor, "target.ssh_keys_scan_failed", fmt.Sprintf("target:%s credential:%d reason:%s", target.Name, cred.ID, auditField(err.Error(), 200)))
		}
		return store.SSHKeyScan{}, nil, err
	}
	if err := s.guardCommand(ctx, actor, target.Name, "keyscan", keyscan.Command); err != nil {
		return fail(err)
	}
	// What PAMv2 manages here: the public halves of the target's vaulted
	// keys, each opened on record, and its own certificate authority.
	managed, err := s.managedKeys(ctx, actor, target, creds)
	if err != nil {
		return fail(err)
	}
	if err := s.recordUse(ctx, actor, &cred, target.Name, "keyscan"); err != nil {
		return fail(err)
	}
	secret, err := s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(&cred))
	if err != nil {
		s.audit(ctx, "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:keyscan", cred.ID, target.Name))
		return fail(errDecryptFailed)
	}
	res, err := s.sshConnector.Exec(ctx, *target, cred.Username, secret, keyscan.Command)
	secret = ""
	if err != nil {
		return fail(err)
	}
	found := keyscan.Parse(res.Output)
	scan := store.SSHKeyScan{TargetID: target.ID, Target: target.Name, ScannedAt: time.Now().UTC(), CredentialID: cred.ID,
		Partial: res.Truncated || found.Cut, BadLines: found.Bad, Unreadable: []string{}}
	for _, u := range found.Unreadable {
		scan.Unreadable = append(scan.Unreadable, u.Account+" "+u.File)
	}
	keys := make([]store.DiscoveredSSHKey, 0, len(found.Keys))
	unmanaged := 0
	for _, k := range found.Keys {
		// A vaulted key is managed on the account it is vaulted for, and
		// nowhere else: the same key on root is standing access the vault
		// does not account for (the review of 2026-12-16). PAMv2's authority
		// is managed as a cert-authority line, on any account.
		by := ""
		if k.CertAuthority {
			by = managed["ssh-ca\x00"+k.Fingerprint]
		} else {
			by = managed[k.Account+"\x00"+k.Fingerprint]
		}
		if by == "" {
			unmanaged++
		}
		keys = append(keys, store.DiscoveredSSHKey{TargetID: target.ID, Account: k.Account, Privileged: k.Privileged, File: k.File,
			Fingerprint: k.Fingerprint, KeyType: k.Type, Bits: k.Bits, Options: k.Options, Comment: k.Comment,
			From: k.From, Command: k.Command, CertAuthority: k.CertAuthority, Managed: by})
	}
	if err := s.store.ReplaceSSHKeyScan(ctx, scan, keys); err != nil {
		return fail(err)
	}
	detail := fmt.Sprintf("target:%s credential:%d keys:%d unmanaged:%d unreadable:%d", target.Name, cred.ID, len(keys), unmanaged, len(scan.Unreadable))
	if scan.Partial {
		detail += " partial:true"
	}
	_ = s.auditAs(ctx, actor, "target.ssh_keys_scanned", detail)
	return scan, keys, nil
}

// managedKeys is what PAMv2 manages on target, keyed account NUL
// fingerprint: the public half of each vaulted ssh_key credential there
// ("credential:<id>", under its username), each opened on record and
// dropped; and, keyed "ssh-ca" NUL fingerprint, PAMv2's authority.
func (s *Server) managedKeys(ctx context.Context, actor string, target *store.Target, creds []store.Credential) (map[string]string, error) {
	out := map[string]string{}
	if s.sshCA != nil {
		out["ssh-ca\x00"+ssh.FingerprintSHA256(s.sshCA.PublicKey())] = "ssh-ca"
	}
	for i := range creds {
		c := &creds[i]
		if c.SecretType != "ssh_key" || c.SecretEnc == "" {
			continue
		}
		if err := s.recordUse(ctx, actor, c, target.Name, "keyscan-managed"); err != nil {
			return nil, err
		}
		pem, err := s.vault.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c))
		if err != nil {
			s.audit(ctx, "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:keyscan-managed", c.ID, target.Name))
			continue // judged unmanaged, which is the safe side
		}
		signer, err := ssh.ParsePrivateKey([]byte(pem))
		pem = ""
		if err != nil {
			continue
		}
		out[c.Username+"\x00"+ssh.FingerprintSHA256(signer.PublicKey())] = "credential:" + strconv.FormatInt(c.ID, 10)
	}
	return out, nil
}

// sshKeyEstate is every target's latest scan, the keys, and the findings.
func (s *Server) sshKeyEstate(ctx context.Context) ([]store.SSHKeyScan, []store.DiscoveredSSHKey, []keyscan.Finding, error) {
	scans, err := s.store.ListSSHKeyScans(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := s.store.ListDiscoveredSSHKeys(ctx, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	return scans, keys, keyscan.Judge(judgeInput(scans, keys)), nil
}

// judgeInput is the stored scans as keyscan.Judge reads them.
func judgeInput(scans []store.SSHKeyScan, keys []store.DiscoveredSSHKey) []keyscan.Target {
	byTarget := map[int64]*keyscan.Target{}
	var out []keyscan.Target
	for _, sc := range scans {
		t := keyscan.Target{Name: sc.Target, Partial: sc.Partial}
		for _, u := range sc.Unreadable {
			acct, file, _ := cutSpace(u)
			t.Unreadable = append(t.Unreadable, keyscan.Unreadable{Account: acct, File: file})
		}
		out = append(out, t)
	}
	for i := range out {
		byTarget[scans[i].TargetID] = &out[i]
	}
	for _, k := range keys {
		t := byTarget[k.TargetID]
		if t == nil {
			continue
		}
		t.Keys = append(t.Keys, keyscan.Key{Account: k.Account, Privileged: k.Privileged, File: k.File, Type: k.KeyType, Bits: k.Bits,
			Fingerprint: k.Fingerprint, Options: k.Options, From: k.From, Command: k.Command, CertAuthority: k.CertAuthority, Managed: k.Managed})
	}
	return out
}

func cutSpace(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// sshKeyHygiene is the key findings as findings of the hygiene report.
func sshKeyHygiene(findings []keyscan.Finding) []report.HygieneFinding {
	out := make([]report.HygieneFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, report.HygieneFinding{ID: f.ID, Theme: "ssh_keys", Severity: f.Severity, Title: f.Title,
			Subjects: f.Subjects, Detail: f.Detail, Remediation: f.Remediation})
	}
	return out
}

// RunSSHKeyScanWorker scans every ssh target with a login credential now and
// then every interval, until ctx is cancelled, on one replica at a time. A
// target that fails is on record and does not stop the others. With no
// interval it scans nothing and connects to no target.
func (s *Server) RunSSHKeyScanWorker(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	s.log.Info("ssh key scans started", "interval", interval.String())
	pass := func() {
		if _, err := s.store.WithLeaderLock(systemContext(ctx), sshKeyScanLockKey, func(c context.Context) error {
			s.scanAllSSHKeys(c)
			return nil
		}); err != nil {
			s.log.Warn("ssh key scans did not run", "err", err)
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

// scanAllSSHKeys is one pass of the worker: how many targets it scanned.
func (s *Server) scanAllSSHKeys(ctx context.Context) int {
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		s.log.Warn("ssh key scans could not list targets", "err", err)
		return 0
	}
	n := 0
	for i := range targets {
		if targets[i].Protocol != "ssh" {
			continue
		}
		if _, _, err := s.scanSSHKeys(ctx, &targets[i], sshKeyScanActor); err == nil {
			n++
		} else if !errors.Is(err, errSSHKeyScanUnsupported) {
			s.log.Warn("ssh key scan failed", "target", targets[i].Name, "err", err)
		}
	}
	return n
}
