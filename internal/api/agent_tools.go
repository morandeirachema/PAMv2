package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// targetByName resolves a target by its unique name.
func (s *Server) targetByName(ctx context.Context, name string) (*store.Target, error) {
	t, err := s.findTarget(ctx, name)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, fmt.Errorf("target %q not found", name)
	}
	return t, nil
}

// findTarget is the target named name, or nil when there is none.
func (s *Server) findTarget(ctx context.Context, name string) (*store.Target, error) {
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		if targets[i].Name == name {
			return &targets[i], nil
		}
	}
	return nil, nil
}

// agentCanSeeTarget reports whether p may reach target at all: the target's
// direct grants unioned with its safe's membership, evaluated by the same
// auth.CanConnectTarget every operator path uses. It is the single definition of
// "this agent and this target are related", shared by the tools that ACT on a
// target and by the inventory tools that merely name one — an agent that may not
// connect to a host has no business being told the host exists.
//
// A RoleAgent identity's fixed two-capability set (read_inventory, call_tool —
// see AGENT-THREAT-MODEL.md) never includes CapUnlimitedVaultAccess, so the
// personal-safe override this fetches can structurally never fire; the call
// exists for correctness (an agent must be default-deny on a personal safe like
// anyone else), not because an agent is expected to ever use the override.
//
// act (Phase 246) is what the tool will do: an exec tool uses the target, a
// secret-returning tool retrieves from it, and a listing or rotation only needs
// the target reached — so a safe membership admits an agent exactly as far as
// its permissions say, the same reading every operator path makes.
func (s *Server) agentCanSeeTarget(ctx context.Context, p *auth.Principal, target *store.Target, act auth.Action) (bool, error) {
	return s.agentCanUseCredential(ctx, p, target, nil, act)
}

// agentCanUseCredential is agentCanSeeTarget for ONE credential (Phase 252):
// a grant scoped to another credential on the target does not admit it.
func (s *Server) agentCanUseCredential(ctx context.Context, p *auth.Principal, target *store.Target, credID *int64, act auth.Action) (bool, error) {
	grants, err := s.store.EffectiveTargetGrants(ctx, target.ID)
	if err != nil {
		return false, err
	}
	personal, err := store.EffectiveSafePersonal(ctx, s.store, target)
	if err != nil {
		return false, err
	}
	if credID != nil {
		return auth.CanAccessCredentialAt(p, grants, *credID, target.SafeID != nil, personal, s.rt().ungated, time.Now(), act), nil
	}
	return auth.CanAccessTargetAt(p, grants, target.SafeID != nil, personal, s.rt().ungated, time.Now(), act), nil
}

// authorizeAgentTarget resolves a named target and enforces, in one place, the
// target-scoped gates an agent tool must pass before touching it: an optional
// expected protocol, the protocol allowlist, the agent's target grants, and the
// four-eyes approval gate (skipped only when the call was itself human-approved).
// It centralizes the checks winrm_exec and ssh_exec share. One gate cannot live
// here: the vendor-contract gate is scoped to the login *account*, so each tool
// applies vendorGateAgent as soon as it has resolved the credential.
func (s *Server) authorizeAgentTarget(ctx context.Context, p *auth.Principal, name, wantProto string) (*store.Target, error) {
	target, err := s.targetByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if wantProto != "" && target.Protocol != wantProto {
		return nil, fmt.Errorf("target %q is not a %s target", name, wantProto)
	}
	if !s.protocolAllowed(target.Protocol) {
		return nil, fmt.Errorf("%s is not allowed by policy", target.Protocol)
	}
	allowed, err := s.agentCanSeeTarget(ctx, p, target, auth.ActionUse)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("agent not authorized for target %q", name)
	}
	if !approvedByAPerson(ctx) {
		if ok, err := s.enforceApproval(ctx, target); err != nil {
			return nil, err
		} else if !ok {
			return nil, fmt.Errorf("target %q requires an approved access request", name)
		}
		// A target that requires a typed justification (Phase 301): a tool
		// call has nobody to type one. The one thing that stands in for it
		// is a person having approved THIS call with its arguments in view —
		// the branch above — so an unapproved call is refused, by the same
		// rule that refuses a database client.
		if store.EffectiveConnectReason(target, s.requireConnectReason) {
			s.auditAs(ctx, p.Name, "session.denied", "target:"+target.Name+" reason:"+reasonJustificationRequired+" via:agent-broker")
			return nil, fmt.Errorf("target %q requires a typed justification, which an agent's tool call cannot give; it needs a human-approved call", name)
		}
	}
	return target, nil
}

// agentAccount is the credential an agent's command runs with: the account the
// call names in its username argument, or, when it names none, the only account
// there the agent's grants COVER (Phase 252: a grant scoped to one credential
// admits no other) and the tool logs in with (kinds).
//
// The account is what policy decided on (args.username) and what a person who
// approved the call read, so it is never guessed: an account that is not there,
// or that the agent's grants do not cover, is refused with one answer for both,
// and so is a call that names none where there are several. Until then both exec
// tools ran as the first account listed, whatever the call named. Two
// credentials of one account (a password and a key) are one account: the first
// is used.
func (s *Server) agentAccount(ctx context.Context, p *auth.Principal, target *store.Target, tool string, args map[string]any, kinds ...string) (*store.Credential, error) {
	username := ""
	if v, given := args["username"]; given && v != nil {
		name, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("username must be a string")
		}
		username = name
	}
	creds, err := s.store.ListCredentials(ctx, target.ID, 0, 0)
	if err != nil {
		return nil, err
	}
	creds = store.LoginCredentials(creds) // never a vaulted file or a TOTP seed (Phase 298)
	if len(creds) == 0 {
		return nil, fmt.Errorf("target %q has no credential", target.Name)
	}
	covered := false
	var chosen, unusable *store.Credential
	for i := range creds {
		c := &creds[i]
		ok, err := s.agentCanUseCredential(ctx, p, target, &c.ID, auth.ActionUse)
		if err != nil {
			return nil, err
		}
		// A provisioner makes other sessions' accounts: never an agent's
		// credential, and list_credentials names none.
		if !ok || c.Provisioner {
			continue
		}
		covered = true
		switch {
		case username != "" && c.Username != username:
		case !slices.Contains(kinds, c.SecretType):
			unusable = c
		case chosen == nil:
			chosen = c
		case chosen.Username != c.Username:
			return nil, fmt.Errorf("target has several credentials; name one with the username argument")
		}
	}
	switch {
	case chosen != nil:
		return chosen, nil
	case !covered:
		return nil, fmt.Errorf("agent not authorized for any credential on target %q", target.Name)
	case unusable != nil && unusable.IsZSP():
		// Zero Standing Privilege credentials have no stored secret; the ephemeral
		// certificate path is the interactive proxy, not a one-shot exec.
		return nil, fmt.Errorf("%s does not support zero-standing-privilege (%s) credentials", tool, unusable.SecretType)
	case unusable != nil:
		return nil, fmt.Errorf("%s does not log in with a %s credential", tool, unusable.SecretType)
	}
	return nil, fmt.Errorf("no credential for username %q on this target", username)
}

// vendorGateAgent enforces the vendor-contract gate (Phase 29) on an agent
// tool's access to a target account, exactly as every operator path enforces
// it: a vendor identity reaches a target account only while an approved,
// in-window contract grant covers that account. Non-vendor principals pass
// untouched. The gate needs the login account, so it runs after the tool has
// resolved the credential — always before any secret exists. A refusal is
// audited under the same access.denied/vendor-contract vocabulary the proxies
// and the REST paths use, so SIEM export and risk analytics see broker
// refusals like every other kind, on top of the broker's own chained record
// of the failed call.
func (s *Server) vendorGateAgent(ctx context.Context, p *auth.Principal, target *store.Target, account string) error {
	isVendor, allowed, err := s.store.VendorSessionAllowed(ctx, p.Name, target.Name, account, time.Now())
	if err != nil {
		return err
	}
	if isVendor && !allowed {
		s.auditAs(ctx, p.Name, "access.denied", "target:"+target.Name+" reason:vendor-contract")
		return fmt.Errorf("vendor access requires an approved, in-window contract grant for this account")
	}
	return nil
}

// winrmExecTool runs a command on a Windows target over WinRM using the target's
// vaulted credential (injected just-in-time), returning only the command output.
type winrmExecTool struct{ s *Server }

// Execute resolves the target + credential, checks the agent's target grants,
// and runs the command with a just-in-time credential. The credential is never
// part of the returned result.
func (t *winrmExecTool) Execute(ctx context.Context, p *auth.Principal, args map[string]any) (agentResult, error) {
	name, _ := args["target"].(string)
	command, _ := args["command"].(string)
	if name == "" || command == "" {
		return agentResult{}, fmt.Errorf("winrm_exec requires target and command")
	}
	target, err := t.s.authorizeAgentTarget(ctx, p, name, "winrm")
	if err != nil {
		return agentResult{}, err
	}
	cred, err := t.s.agentAccount(ctx, p, target, "winrm_exec", args, store.SecretTypePassword)
	if err != nil {
		return agentResult{}, err
	}
	// Vendor contract gate (Phase 29): account-scoped, so it runs once the
	// credential — and with it the login account — is known.
	if err := t.s.vendorGateAgent(ctx, p, target, cred.Username); err != nil {
		return agentResult{}, err
	}
	// An agent's execution is a supervised session too: capped, listed and killable
	// exactly like an operator's (Phase 40).
	sctx, release, sid, err := t.s.superviseSession(ctx, p.Name, target.Name, "winrm", "broker")
	if err != nil {
		return agentResult{}, err
	}
	defer release()
	res, err := t.s.execWinRM(sctx, target, cred, command, p.Name, sid)
	if err != nil {
		return agentResult{}, err
	}
	return agentResult{Data: map[string]any{
		"target":    target.Name,
		"username":  cred.Username,
		"exit_code": res.ExitCode,
		"stdout":    res.Stdout,
		"stderr":    res.Stderr,
	}}, nil
}

// sshExecTool runs a one-shot command on a Linux/SSH target using the target's
// vaulted credential (injected just-in-time), returning only the output. It is a
// non-interactive exec (no PTY/shell); interactive sessions still go through the
// recording proxy.
type sshExecTool struct{ s *Server }

// Execute authorizes the target, decrypts the credential just-in-time, and runs
// the command over a one-shot SSH connection. The credential never leaves.
func (t *sshExecTool) Execute(ctx context.Context, p *auth.Principal, args map[string]any) (agentResult, error) {
	name, _ := args["target"].(string)
	command, _ := args["command"].(string)
	if name == "" || command == "" {
		return agentResult{}, fmt.Errorf("ssh_exec requires target and command")
	}
	target, err := t.s.authorizeAgentTarget(ctx, p, name, "ssh")
	if err != nil {
		return agentResult{}, err
	}
	// Command control applies to an agent exactly as it does to an operator's
	// `ssh target "cmd"` on the session proxy — same policy, same audit event.
	if err := t.s.guardCommand(ctx, p.Name, target.Name, "ssh_exec", command); err != nil {
		return agentResult{}, err
	}
	cred, err := t.s.agentAccount(ctx, p, target, "ssh_exec", args, store.SecretTypePassword, store.SecretTypeSSHKey)
	if err != nil {
		return agentResult{}, err
	}
	// Vendor contract gate (Phase 29): account-scoped, so it runs once the
	// credential — and with it the login account — is known.
	if err := t.s.vendorGateAgent(ctx, p, target, cred.Username); err != nil {
		return agentResult{}, err
	}
	// Supervise BEFORE the just-in-time decrypt, so a run refused by the
	// concurrent-session cap never causes a secret to exist (Phase 40). The
	// command guard stays ABOVE the supervision on purpose: a blocked command
	// never registers a session, so it cannot consume a session slot.
	sctx, release, sid, err := t.s.superviseSession(ctx, p.Name, target.Name, "ssh_exec", "broker")
	if err != nil {
		return agentResult{}, err
	}
	defer release()
	// Live monitoring: an agent's ssh_exec is watchable exactly like its
	// winrm_exec — a registered session a supervisor can open and see nothing on
	// is worse than no session at all. One-shot exec output never echoes its
	// cause, so the command is echoed first, the way execWinRM does.
	t.s.live.Publish(sid, []byte("ssh_exec> "+command+"\r\n"))
	secret, err := t.s.vault.Decrypt(sctx, cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		t.s.live.Publish(sid, []byte("PAMv2: credential decryption failed; command refused\r\n"))
		return agentResult{}, fmt.Errorf("credential decrypt failed")
	}
	res, err := t.s.sshConnector.Exec(sctx, *target, cred.Username, secret, command)
	if err != nil {
		t.s.live.Publish(sid, []byte(fmt.Sprintf("PAMv2: ssh error: %v\r\n", err)))
		return agentResult{}, err
	}
	// Durable audit BEFORE the agent (or a live watcher) receives the output —
	// the same withheld-result contract as execWinRM: nobody acts on output the
	// system of record never accounted for.
	detail := fmt.Sprintf("target:%s user:%s exit:%d", target.Name, cred.Username, res.ExitCode)
	if res.Truncated {
		detail += " output_truncated:true"
	}
	if err := t.s.auditAs(ctx, p.Name, "ssh.exec", detail); err != nil {
		t.s.live.Publish(sid, []byte("PAMv2: audit log unavailable; output withheld\r\n"))
		return agentResult{}, errAuditUnavailable
	}
	if res.Output != "" && t.s.live.HasSubscribers(sid) {
		t.s.live.Publish(sid, []byte(res.Output))
	}
	// Durable transcript, the same one every other brokered-command path writes
	// (Phase 165). Until now `ssh_exec` was the only one without: WinRM has had
	// `.winrm.log` since Phase 13, Kubernetes got `.k8s.log` in 155, the
	// post-session reconstruction `.forensics.log` in 157 — and a human's SSH
	// session has been recorded as an asciicast since Phase 2. So the single path
	// where an AI agent runs a command on a Linux host was the one place output
	// existed only in the agent's own context.
	//
	// It also carries the FULL output, which is what makes the result cap
	// acceptable: the agent's copy may be a bounded slice, but nothing is lost.
	// Best-effort, like the WinRM twin — the run itself was already audited above.
	if file, sum := t.s.recordExecTranscript("SSH", ".ssh.log", target, cred.Username, p.Name, command,
		res.Output, "", fmt.Sprintf("exit: %d", res.ExitCode)); file != "" {
		if err := t.s.auditAs(ctx, p.Name, "session.record",
			fmt.Sprintf("target:%s cred_user:%s file:%s sha256:%s", target.Name, cred.Username, file, sum)); err != nil {
			t.s.log.Error("ssh_exec transcript not registered in the audit trail", "file", file, "err", err)
		}
	}
	data := map[string]any{
		"target":    target.Name,
		"username":  cred.Username,
		"exit_code": res.ExitCode,
		"output":    res.Output,
	}
	// Structural, not just the marker embedded in the text: the marker travels
	// inside output the REMOTE HOST controls, so an agent matching on it could be
	// fooled by a target that prints the same words. A field PAMv1 sets cannot be.
	if res.Truncated {
		data["truncated"] = true
	}
	return agentResult{Data: data}, nil
}
