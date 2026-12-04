// Package review computes access-review findings from the inventory as it is
// right now (Phase 25): nothing is scheduled and nothing is stored but the
// human's decisions. The vendor platforms call this ownership, least privilege
// and decommissioning of stale, orphaned and abandoned identities; here it is
// eight rules over the store, each small enough to be read in one line, so a
// reviewer always knows why a row is in front of them.
package review

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Finding kinds, in the order findings are listed. The kind is part of the
// certify/revoke URL and of the audit detail, so the names are stable.
const (
	KindAgentIdle     = "agent_idle"     // an active agent nobody has used for the review period
	KindAgentOrphaned = "agent_orphaned" // an agent whose owner is no longer a user
	KindKeyNoExpiry   = "key_no_expiry"  // an active agent key that never expires
	KindGrantUnused   = "grant_unused"   // a live grant no call has used for the review period
	KindGrantStanding = "grant_standing" // a live grant with no expiry (standing privilege)
	KindCredentialOld = "credential_old" // a credential older than the rotation age
	// KindCredentialUnrotated (Phase 36): a password PAMvMCP can rotate on its
	// target (ssh, postgres) whose secret is older than the rotation period.
	KindCredentialUnrotated = "credential_unrotated"
	KindTargetUnreachable   = "target_unreachable" // a target no agent holds a live grant to
	// Phase 59, least privilege from the record: a rule of the policy in
	// force no call matched in the review period, and an agent with tools
	// it may call and did not. Both are the policy file's to fix.
	KindRuleUnmatched = "rule_unmatched"
	KindToolUnused    = "tool_unused"
)

// Kinds lists every kind in listing order.
var Kinds = []string{KindAgentIdle, KindAgentOrphaned, KindKeyNoExpiry, KindGrantUnused, KindGrantStanding, KindCredentialOld, KindCredentialUnrotated, KindTargetUnreachable, KindRuleUnmatched, KindToolUnused}

// Known reports whether kind is one of Kinds.
func Known(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Finding is one row a reviewer decides on. ID is the row the decision acts on
// (an agent key, a grant, a credential or a target id, by Kind); Subject names
// it for a human; Evidence says why the rule fired; Suggest is what revoking
// would do, or what to do by hand when revoking is not an action.
type Finding struct {
	Kind     string `json:"kind"`
	Subject  string `json:"subject"`
	ID       int64  `json:"id"`
	Evidence string `json:"evidence"`
	Suggest  string `json:"suggest"`
}

// Source is the slice of the store the rules read. Every list is the full
// one (targetID 0 means every grant and every credential).
type Source interface {
	ListAgentKeys(ctx context.Context) ([]store.AgentKey, error)
	ListGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error)
	ListTargets(ctx context.Context) ([]store.Target, error)
	ListCredentials(ctx context.Context, targetID int64) ([]store.Credential, error)
	ListUsers(ctx context.Context) ([]store.User, error)
}

// Periods are the ages the rules judge by. Idle is the review period (an agent
// or grant unused for longer is a finding); CredAge is the age past which a
// credential's secret should have been replaced; RotateAfter (Phase 36) is the
// rotation period for passwords PAMvMCP rotates on their targets, 0 when no
// rotation period is set.
type Periods struct {
	Idle, CredAge, RotateAfter time.Duration
}

// Findings evaluates the rules at now with no rotation period.
func Findings(ctx context.Context, st Source, now time.Time, idle, credAge time.Duration) ([]Finding, error) {
	return FindingsWith(ctx, st, now, Periods{Idle: idle, CredAge: credAge})
}

// RotatableKind reports whether a credential of kind on a target of
// targetKind can be rotated on the target (Phase 36): a password on ssh or
// postgres.
func RotatableKind(kind, targetKind string) bool {
	return kind == store.CredPassword && (targetKind == store.TargetKindSSH || targetKind == store.TargetKindPostgres)
}

// FindingsWith evaluates the eight rules at now. A secret's age counts from
// its last rotation, or its creation. With a rotation period set, a rotatable
// password is judged by it alone (credential_unrotated, which revoking
// rotates); every other credential by CredAge (credential_old). The result is
// sorted by kind (listing order) then id, so two replicas and two refreshes
// agree.
func FindingsWith(ctx context.Context, st Source, now time.Time, p Periods) ([]Finding, error) {
	idle, credAge := p.Idle, p.CredAge
	keys, err := st.ListAgentKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("review: agents: %w", err)
	}
	grants, err := st.ListGrants(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("review: grants: %w", err)
	}
	targets, err := st.ListTargets(ctx)
	if err != nil {
		return nil, fmt.Errorf("review: targets: %w", err)
	}
	creds, err := st.ListCredentials(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("review: credentials: %w", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("review: users: %w", err)
	}
	owners := make(map[string]bool, len(users))
	for _, u := range users {
		owners[strings.ToLower(u.Username)] = true
	}
	targetName := make(map[int64]string, len(targets))
	targetKind := make(map[int64]string, len(targets))
	for _, t := range targets {
		targetName[t.ID] = t.Name
		targetKind[t.ID] = t.Kind
	}

	var out []Finding
	for _, k := range keys {
		// Retired agents are history, not findings: nothing about them can
		// change any more.
		if k.RetiredAt != nil {
			continue
		}
		if k.Active(now) {
			if since, stale := unusedFor(now, k.CreatedAt, k.LastUsedAt, idle); stale {
				out = append(out, Finding{Kind: KindAgentIdle, Subject: k.Name, ID: k.ID, Evidence: since, Suggest: "retire the agent"})
			}
			if k.ExpiresAt == nil {
				out = append(out, Finding{Kind: KindKeyNoExpiry, Subject: k.Name, ID: k.ID, Evidence: "key never expires; created " + ago(now, k.CreatedAt), Suggest: "rotate the key with an expiry (not a revoke action)"})
			}
		}
		if !owners[strings.ToLower(k.Owner)] {
			out = append(out, Finding{Kind: KindAgentOrphaned, Subject: k.Name, ID: k.ID, Evidence: "owner " + k.Owner + " is no longer a user; status " + k.Status(now), Suggest: "retire the agent, or transfer it to a new owner"})
		}
	}
	reachable := map[int64]bool{}
	for _, g := range grants {
		if !g.Live(now) {
			continue // expired and not yet swept: absent everywhere already
		}
		reachable[g.TargetID] = true
		subject := g.Agent + "@" + nameOr(targetName, g.TargetID)
		if since, stale := unusedFor(now, g.CreatedAt, g.LastUsedAt, idle); stale {
			out = append(out, Finding{Kind: KindGrantUnused, Subject: subject, ID: g.ID, Evidence: since, Suggest: "delete the grant"})
		}
		if g.ExpiresAt == nil {
			by := g.GrantedBy
			if by == "" {
				by = "-"
			}
			out = append(out, Finding{Kind: KindGrantStanding, Subject: subject, ID: g.ID, Evidence: "no expiry; granted by " + by + " " + ago(now, g.CreatedAt), Suggest: "delete the grant and let the agent request a time-bound one"})
		}
	}
	for _, c := range creds {
		subject := nameOr(targetName, c.TargetID) + "/" + c.Kind
		if c.Username != "" {
			subject = nameOr(targetName, c.TargetID) + "/" + c.Username
		}
		since := "created " + ago(now, c.CreatedAt)
		if c.RotatedAt != nil {
			since = "rotated " + ago(now, *c.RotatedAt)
		}
		if p.RotateAfter > 0 && RotatableKind(c.Kind, targetKind[c.TargetID]) {
			if now.Sub(c.SecretSince()) > p.RotateAfter {
				out = append(out, Finding{Kind: KindCredentialUnrotated, Subject: subject, ID: c.ID, Evidence: since + "; rotation period " + days(p.RotateAfter), Suggest: "rotate the password on the target"})
			}
			continue
		}
		if now.Sub(c.SecretSince()) > credAge {
			out = append(out, Finding{Kind: KindCredentialOld, Subject: subject, ID: c.ID, Evidence: since + "; rotation age " + days(credAge), Suggest: "delete the credential and vault a rotated one"})
		}
	}
	for _, t := range targets {
		if !reachable[t.ID] {
			out = append(out, Finding{Kind: KindTargetUnreachable, Subject: t.Name, ID: t.ID, Evidence: "no agent holds a live grant to it; created " + ago(now, t.CreatedAt), Suggest: "grant an agent or delete the target (not a revoke action)"})
		}
	}
	rank := make(map[string]int, len(Kinds))
	for i, k := range Kinds {
		rank[k] = i
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Kind] != rank[out[j].Kind] {
			return rank[out[i].Kind] < rank[out[j].Kind]
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// unusedFor applies the idle rule: never used and created longer ago than
// idle, or last used longer ago than idle. The boundary is strict: exactly
// idle is not yet stale.
func unusedFor(now, created time.Time, lastUsed *time.Time, idle time.Duration) (string, bool) {
	if lastUsed == nil {
		if now.Sub(created) > idle {
			return "never used; created " + ago(now, created), true
		}
		return "", false
	}
	if now.Sub(*lastUsed) > idle {
		return "last used " + ago(now, *lastUsed), true
	}
	return "", false
}

func nameOr(names map[int64]string, id int64) string {
	if n, ok := names[id]; ok {
		return n
	}
	return fmt.Sprintf("target#%d", id)
}

// ago renders an age in whole days, the unit reviews think in.
func ago(now, t time.Time) string { return days(now.Sub(t)) + " ago" }

func days(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
