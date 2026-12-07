package api

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// sshExecTool runs one command on a granted ssh target with the vaulted
// credential injected just in time. The order inside Execute is the security
// argument: grant → command guard → credential selection → decrypt → dial.
// Nothing is decrypted until every refusal that needs no secret has had its
// chance, and the plaintext lives only between Decrypt and Exec. With an
// ssh_ca credential (Phase 34) the plaintext is an authority that signs a
// per-call certificate and is never presented to the host.
type sshExecTool struct{ s *Server }

func (t *sshExecTool) Name() string { return "ssh_exec" }
func (t *sshExecTool) Description() string {
	return "Run one non-interactive command on a granted ssh target. PAMv2 authenticates to the host " +
		"with the vaulted credential; the agent receives output, exit_code and truncated, never the credential."
}
func (t *sshExecTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "command": "string", "username": "string?"}
}
func (t *sshExecTool) Capability() auth.Capability { return auth.CapCallTool }

func (t *sshExecTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if res, handled, err := t.s.viaServer(ctx, "ssh_exec", p, args); handled {
		return res, err
	}
	name, _ := args["target"].(string)
	command, _ := args["command"].(string)
	username, _ := args["username"].(string)

	target, err := t.s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return broker.Result{}, err
	}
	if target.Kind != store.TargetKindSSH {
		return broker.Result{}, fmt.Errorf("target %s is not an ssh target", target.Name)
	}
	// Command control runs BEFORE the credential is fetched, and a refusal is
	// audited under the same action an operator's blocked command would be.
	if pattern, blocked := t.s.Guard().Blocked(command); blocked {
		t.s.audit(ctx, p.Name, store.ActionCommandBlocked, fmt.Sprintf("target:%s tool:ssh_exec pattern:%s command:%s",
			broker.Field(target.Name, 64), broker.Field(pattern, 80), broker.Field(command, 160)))
		t.s.alert(ctx, store.ActionCommandBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s", p.Name, target.Name, command))
		return broker.Result{}, errors.New("command blocked by the deny list")
	}
	cred, err := t.pickCredential(ctx, p.Name, target, username)
	if err != nil {
		return broker.Result{}, err
	}
	secret, err := t.s.vault.Decrypt(ctx, cred.SecretEnc, store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		return broker.Result{}, errors.New("credential cannot be opened")
	}
	broker.MarkOpened(ctx, secret) // scrubbed from the output, whatever the host prints (Phase 21)
	if cred.Kind == store.CredSSHCA {
		// The secret is the authority, never presented to the host: it signs
		// a certificate for this call and is dropped (Phase 34).
		return t.execCert(ctx, p, target, cred, secret, command)
	}
	res, err := t.s.opts.SSH.Exec(ctx, target.Host, target.Port, cred.Username, secret, command)
	secret = "" //nolint:ineffassign // the plaintext's scope ends here, on purpose
	_ = secret
	if err != nil {
		// Error text from the ssh library never carries the secret; the host and
		// user it names are not secrets either.
		return broker.Result{}, err
	}
	return broker.Result{Data: map[string]any{
		"target": target.Name, "username": cred.Username, "output": res.Output,
		"exit_code": res.ExitCode, "truncated": res.Truncated,
	}}, nil
}

// pickCredential chooses the account to run as: the named username, or the
// target's only credential. Several credentials and no username is a refusal,
// not a guess — the account a command runs as is a policy matter.
func (t *sshExecTool) pickCredential(ctx context.Context, agent string, target *store.Target, username string) (*store.Credential, error) {
	creds, err := t.s.usableCredentials(ctx, agent, target)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	var out []store.Credential
	for _, c := range creds {
		if (c.Kind == store.CredPassword || c.Kind == store.CredSSHKey || c.Kind == store.CredSSHCA) && (username == "" || c.Username == username) {
			out = append(out, c)
		}
	}
	switch {
	case len(out) == 0 && username != "":
		return nil, fmt.Errorf("no credential for username %q on this target", username)
	case len(out) == 0:
		return nil, errors.New("target has no ssh credential")
	case len(out) > 1:
		return nil, errors.New("target has several credentials; name one with the username argument")
	}
	return &out[0], nil
}

// execCert is the ssh_exec path for an ssh_ca credential (Phase 34): sign a
// certificate for this call alone (the credential's principal, a fresh key
// pair, minutes of validity, the configured source-address, the agent and
// call in its key id), record its issuance under the agent BEFORE it is
// presented — a host login nobody can trace must not happen — and log in with
// it. The authority leaves scope once it has signed; the ephemeral private
// key is wiped when the command is over.
func (t *sshExecTool) execCert(ctx context.Context, p *auth.Principal, target *store.Target, cred *store.Credential, caPEM, command string) (broker.Result, error) {
	cfg := t.s.opts.SSH
	call := broker.CallIDOf(ctx)
	uc, err := cfg.IssueUserCert(caPEM, cred.Username, "pamvmcp:"+p.Name+":"+call)
	caPEM = "" //nolint:ineffassign // the authority's scope ends at the signature, on purpose
	_ = caPEM
	if err != nil {
		return broker.Result{}, errors.New("certificate cannot be issued: " + err.Error())
	}
	defer uc.Wipe()
	// The row's public half is what operators installed on the hosts; an
	// authority that no longer matches it is a tampered or confused row, and
	// a host would refuse its certificate anyway. Say so instead.
	ci := uc.Info
	if cred.PublicKey != "" && ci.CAPublicKey != cred.PublicKey {
		return broker.Result{}, errors.New("credential inconsistent: the authority does not match its recorded public key")
	}
	detail := fmt.Sprintf("target:%s call:%s principal:%s serial:%d key_id:%s valid_before:%s ca:%s",
		target.Name, call, broker.Field(ci.Principal, 64), ci.Serial,
		broker.Field(ci.KeyID, 160), ci.ValidBefore.Format(time.RFC3339), ci.CAFingerprint)
	if err := t.s.mustAudit(ctx, p.Name, store.ActionSSHCertIssued, detail); err != nil {
		return broker.Result{}, errors.New("audit log unavailable; certificate not presented")
	}
	res, err := cfg.ExecCert(ctx, target.Host, target.Port, uc, command)
	if err != nil {
		return broker.Result{}, err
	}
	return broker.Result{Data: map[string]any{
		"target": target.Name, "username": cred.Username, "output": res.Output,
		"exit_code": res.ExitCode, "truncated": res.Truncated,
		"certificate": map[string]any{
			"serial": strconv.FormatUint(ci.Serial, 10), "key_id": ci.KeyID,
			"valid_before": ci.ValidBefore.Format(time.RFC3339),
		},
	}}, nil
}
