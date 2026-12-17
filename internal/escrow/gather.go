package escrow

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Source is the slice of the store an export reads: every target, every
// credential with its envelope, and every shared account with its own.
type Source interface {
	ListTargets(ctx context.Context, limit int, afterID int64) ([]store.Target, error)
	ListCredentials(ctx context.Context, targetID int64, limit int, afterID int64) ([]store.Credential, error)
	ListSharedAccounts(ctx context.Context) ([]store.SharedAccount, error)
	GetSharedAccount(ctx context.Context, id int64) (*store.SharedAccount, error)
}

// ParseExclude reads PAM_ESCROW_EXCLUDE, target names separated by commas,
// into the set Gather takes: each name in lower case, so that it matches the
// target whatever capitals either was written in.
func ParseExclude(list string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out[strings.ToLower(name)] = true
		}
	}
	return out
}

// Unmatched is the names in exclude that name none of targets: a misspelling,
// or a target renamed since, whose secrets the setting no longer keeps back.
func Unmatched(exclude map[string]bool, targets []store.Target) []string {
	have := make(map[string]bool, len(targets))
	for _, t := range targets {
		have[strings.ToLower(t.Name)] = true
	}
	var out []string
	for name := range exclude {
		if !have[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Gather opens every current secret for an export: each credential of the
// one inventory (the agents' door opens these too), each shared account once
// with the targets that hold it, and nothing of key custody (an SSH CA's key,
// host keys), which is not a credential and never leaves. A credential with
// no stored secret (zero standing privilege), one not yet connected (an OAuth
// login nobody completed), a DoubleLocked one, whose secret its holder's
// second password guards from any one administrator, a minting token (PAMv2's
// Phase 31: it makes session tokens through the gateway and is never handed
// out), and every credential of a target named in exclude (ParseExclude: in
// any capitals) are left out, and the payload says so.
func Gather(ctx context.Context, src Source, v *vault.Vault, exclude map[string]bool, now time.Time) (Payload, error) {
	p := Payload{CreatedAt: now.UTC(), Secrets: []Secret{}, LeftOut: []LeftOut{}}
	targets, err := src.ListTargets(ctx, 0, 0)
	if err != nil {
		return p, fmt.Errorf("escrow: targets: %w", err)
	}
	byID := make(map[int64]store.Target, len(targets))
	for _, t := range targets {
		byID[t.ID] = t
	}
	creds, err := src.ListCredentials(ctx, 0, 0, 0)
	if err != nil {
		return p, fmt.Errorf("escrow: credentials: %w", err)
	}
	holders := map[int64][]string{} // shared account -> the targets holding it
	for _, c := range creds {
		t := byID[c.TargetID]
		left := func(why string) {
			p.LeftOut = append(p.LeftOut, LeftOut{CredentialID: c.ID, Target: t.Name, Username: c.Username, Why: why})
		}
		switch {
		case c.SharedAccountID != nil:
			holders[*c.SharedAccountID] = append(holders[*c.SharedAccountID], t.Name)
			continue // the account's one secret, below
		case exclude[strings.ToLower(t.Name)]:
			left("the deployment marks this target's secrets as never leaving (PAM_ESCROW_EXCLUDE)")
			continue
		case c.DoubleLockHolder != "":
			left("DoubleLocked: its holder's second password guards it from any one administrator, and an export would not")
			continue
		case c.IsZSP():
			left("no stored secret: zero standing privilege, minted at each use")
			continue
		case c.MintsTokens():
			left("a minting token: it makes session tokens through the gateway, which nothing outside PAMv2 needs; the cluster's administrator makes another")
			continue
		case c.SecretEnc == "":
			left("no secret yet: a login nobody completed")
			continue
		}
		plain, err := v.Decrypt(ctx, c.SecretEnc, store.SecretAAD(&c))
		if err != nil {
			return p, fmt.Errorf("escrow: credential %d does not open: %w", c.ID, err)
		}
		p.Secrets = append(p.Secrets, Secret{CredentialID: c.ID, Target: t.Name, Host: t.Host, Port: t.Port, Protocol: t.Protocol,
			Username: c.Username, SecretType: c.SecretType, Secret: plain})
	}
	accounts, err := src.ListSharedAccounts(ctx)
	if err != nil {
		return p, fmt.Errorf("escrow: shared accounts: %w", err)
	}
	for _, listed := range accounts {
		a, err := src.GetSharedAccount(ctx, listed.ID)
		if err != nil {
			return p, fmt.Errorf("escrow: shared account %d: %w", listed.ID, err)
		}
		on := holders[a.ID]
		sort.Strings(on)
		excluded := false
		for _, name := range on {
			excluded = excluded || exclude[strings.ToLower(name)]
		}
		switch {
		case excluded:
			p.LeftOut = append(p.LeftOut, LeftOut{Username: a.Username, Target: a.Name, Why: "a shared account held by a target the deployment marks as never leaving (PAM_ESCROW_EXCLUDE)"})
			continue
		case a.SecretEnc == "":
			p.LeftOut = append(p.LeftOut, LeftOut{Username: a.Username, Target: a.Name, Why: "a shared account with no secret yet"})
			continue
		}
		plain, err := v.Decrypt(ctx, a.SecretEnc, store.SharedAccountAAD(a.ID))
		if err != nil {
			return p, fmt.Errorf("escrow: shared account %d does not open: %w", a.ID, err)
		}
		p.Secrets = append(p.Secrets, Secret{Username: a.Username, SecretType: a.SecretType, Secret: plain, SharedAccount: a.Name, Targets: on})
	}
	return p, nil
}
