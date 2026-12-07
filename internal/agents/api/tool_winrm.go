package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/cmdguard"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// winrmExecTool runs one command on a granted winrm target (Phase 41), in
// ssh_exec's order: grant → command guard → credential → decrypt → run. On
// Windows the guard first refuses what would make the command run something
// its text does not say (cmdguard.WindowsEvasion: cmd's caret, variable
// editing, delayed expansion, PowerShell's encoded commands and escapes), then
// matches the deny list case-insensitively; either refusal is command.blocked
// under the agent, before any credential is opened. The password lives only
// between Decrypt and the WinRM call, which sends it as Basic authentication
// inside TLS to the target's endpoint alone.
type winrmExecTool struct{ s *Server }

func (t *winrmExecTool) Name() string { return "winrm_exec" }
func (t *winrmExecTool) Description() string {
	return "Run one non-interactive command on a granted winrm (Windows) target, through cmd.exe over WinRM/HTTPS. PAMv2 " +
		"authenticates with the vaulted password; the agent receives stdout, stderr, exit_code and truncated, never the credential. " +
		"cmd's ^ escape outside quotes, %VAR:...% editing, cmd /v, PowerShell -EncodedCommand and backtick escapes are refused."
}
func (t *winrmExecTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "command": "string", "username": "string?"}
}
func (t *winrmExecTool) Capability() auth.Capability { return auth.CapCallTool }

func (t *winrmExecTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if res, handled, err := t.s.viaServer(ctx, "winrm_exec", p, args); handled {
		return res, err
	}
	name, _ := args["target"].(string)
	command, _ := args["command"].(string)
	username, _ := args["username"].(string)

	target, err := t.s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return broker.Result{}, err
	}
	if target.Kind != store.TargetKindWinRM {
		return broker.Result{}, fmt.Errorf("target %s is not a winrm target", target.Name)
	}
	pattern, blocked := "", false
	if construct, found := cmdguard.WindowsEvasion(command); found {
		pattern, blocked = "builtin:"+construct, true
	} else {
		pattern, blocked = t.s.Guard().BlockedFold(command)
	}
	if blocked {
		t.s.audit(ctx, p.Name, store.ActionCommandBlocked, fmt.Sprintf("target:%s tool:winrm_exec pattern:%s command:%s",
			broker.Field(target.Name, 64), broker.Field(pattern, 80), broker.Field(command, 160)))
		t.s.alert(ctx, store.ActionCommandBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s", p.Name, target.Name, broker.Field(command, 160)))
		if construct, isBuiltin := cutBuiltin(pattern); isBuiltin {
			return broker.Result{}, fmt.Errorf("command blocked: %s makes what runs differ from what is written", construct)
		}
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
	res, err := t.s.opts.WinRM.Exec(ctx, target.URL, []byte(target.CA), cred.Username, secret, command)
	secret = "" //nolint:ineffassign // the plaintext's scope ends here, on purpose
	_ = secret
	if err != nil {
		// winrmexec's errors name the step and the host's answer, never the
		// Authorization header.
		return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
	}
	return broker.Result{Data: map[string]any{
		"target": target.Name, "username": cred.Username, "stdout": res.Stdout, "stderr": res.Stderr,
		"exit_code": res.ExitCode, "truncated": res.Truncated,
	}}, nil
}

// cutBuiltin reads a built-in refusal's construct back out of its pattern.
func cutBuiltin(pattern string) (string, bool) {
	const prefix = "builtin:"
	if len(pattern) > len(prefix) && pattern[:len(prefix)] == prefix {
		return pattern[len(prefix):], true
	}
	return "", false
}

// pickCredential chooses the account: the named username, or the target's
// only password. Several and no username is a refusal, as for ssh_exec.
func (t *winrmExecTool) pickCredential(ctx context.Context, agent string, target *store.Target, username string) (*store.Credential, error) {
	creds, err := t.s.usableCredentials(ctx, agent, target)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	var out []store.Credential
	for _, c := range creds {
		if c.Kind == store.CredPassword && (username == "" || c.Username == username) {
			out = append(out, c)
		}
	}
	switch {
	case len(out) == 0 && username != "":
		return nil, fmt.Errorf("no credential for username %q on this target", username)
	case len(out) == 0:
		return nil, errors.New("target has no winrm credential")
	case len(out) > 1:
		return nil, errors.New("target has several credentials; name one with the username argument")
	}
	return &out[0], nil
}
