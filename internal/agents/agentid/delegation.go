package agentid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Delegation chains (Phase 31). An orchestrating agent calls the `delegate`
// tool and receives a short-lived bearer for a registered child agent,
// narrowed to a subset of the tools the parent may call. Presenting it, the
// child authenticates as itself with the chain attached: the trail names the
// child as the actor and the root owner as the accountable human, policy can
// read who delegated, and approval excludes every owner along the chain.
//
// Nothing about a delegation is cached: every request walks the ancestry and
// requires every link live and every agent in the chain active, so revoking a
// delegation, or disabling, killing, suspending or retiring any agent above
// the child, ends the child's authority on every replica at its next request.

const (
	// DelegationTokenPrefix marks a delegated bearer. The rest is 32 random
	// bytes in lowercase hex, which none of the built-in redaction patterns
	// can match, so the minted bearer reaches the parent intact.
	DelegationTokenPrefix = auth.DelegationTokenPrefix
	// DelegationSubjectPrefix is the Subject of a delegated identity.
	DelegationSubjectPrefix = "delegation:"
	// MaxDelegationDepth bounds a chain: at most three hops (a>b>c>d).
	MaxDelegationDepth = 3
)

// NewDelegationToken returns a fresh delegated bearer.
func NewDelegationToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return DelegationTokenPrefix + hex.EncodeToString(b)
}

// DelegationOf reads the delegation id back out of a Subject (0 when the
// subject is not a delegation's).
func DelegationOf(subject string) int64 {
	rest, ok := strings.CutPrefix(subject, DelegationSubjectPrefix)
	if !ok {
		return 0
	}
	var n int64
	for _, c := range rest {
		if c < '0' || c > '9' || n > (1<<62)/10 {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

// SplitChain turns a recorded actor chain back into its agents.
func SplitChain(chain string) []string {
	if chain == "" {
		return nil
	}
	return strings.Split(chain, ">")
}

// DelegationStore is the slice of the store delegated identities need.
type DelegationStore interface {
	GetDelegation(ctx context.Context, id int64) (*store.Delegation, error)
	GetDelegationByTokenHash(ctx context.Context, hash string) (*store.Delegation, error)
	GetAgentKeyByName(ctx context.Context, name string) (*store.AgentKey, error)
	TouchAgentKey(ctx context.Context, id int64, at time.Time) error
}

// ResolveDelegation turns a delegation row into the identity its bearer
// carries, or ErrUnauthenticated. It requires the row and every ancestor live
// (not revoked, not expired) within MaxDelegationDepth links, and every agent
// in the chain active; the chain must end parent>child as the row says. The
// root agent's CURRENT owner is the accountable human.
func ResolveDelegation(ctx context.Context, st DelegationStore, d *store.Delegation, now time.Time) (*Identity, error) {
	cur, links := d, 1
	for ; ; links++ {
		if links > MaxDelegationDepth || !cur.Live(now) {
			return nil, ErrUnauthenticated
		}
		if cur.ParentDelegation == 0 {
			break
		}
		// Every link was minted under the one session user the root had (Phase
		// 47), named by the one issuer (Phase 50), through the same actors
		// (Phase 62): a link that says otherwise is not a link of this chain.
		up, err := st.GetDelegation(ctx, cur.ParentDelegation)
		if err != nil || up.Child != cur.Parent || up.SessionUser != d.SessionUser || up.SessionUserIssuer != d.SessionUserIssuer || up.Actors != d.Actors {
			return nil, ErrUnauthenticated
		}
		cur = up
	}
	id, err := DelegatedIdentity(ctx, st, d)
	if err != nil || len(id.ActorChain) != links+1 {
		return nil, ErrUnauthenticated
	}
	for _, name := range id.ActorChain {
		k, err := st.GetAgentKeyByName(ctx, name)
		if err != nil || !k.Active(now) {
			return nil, ErrUnauthenticated
		}
	}
	return id, nil
}

// DelegatedIdentity builds the identity a delegation row describes from the
// registry, without the liveness checks ResolveDelegation applies: what a
// what-if (`/api/policy/evaluate`) judges.
func DelegatedIdentity(ctx context.Context, st DelegationStore, d *store.Delegation) (*Identity, error) {
	chain := SplitChain(d.ActorChain)
	if len(chain) < 2 || len(chain) > MaxDelegationDepth+1 || chain[len(chain)-1] != d.Child || chain[len(chain)-2] != d.Parent {
		return nil, ErrUnauthenticated
	}
	id := &Identity{Kind: KindDelegated, Delegation: d.ID, Delegator: d.Parent, ActorChain: chain, Tools: append([]string{}, d.Tools...), ExpiresAt: d.ExpiresAt, User: d.SessionUser, UserIssuer: d.SessionUserIssuer, Actors: d.Actors}
	for i, name := range chain {
		k, err := st.GetAgentKeyByName(ctx, name)
		if err != nil {
			return nil, ErrUnauthenticated
		}
		if i == 0 {
			id.OnBehalfOf = k.Owner
		}
		if !slices.ContainsFunc(id.Owners, func(o string) bool { return strings.EqualFold(o, k.Owner) }) {
			id.Owners = append(id.Owners, k.Owner)
		}
		if i == len(chain)-1 {
			id.AgentName, id.KeyID, id.AgentKind, id.Environment, id.Purpose = k.Name, k.ID, k.Kind, k.Environment, k.Purpose
			// The bearer is the child's to present: a child that must
			// prove possession proves it for this bearer too (Phase 65).
			id.ProofRequired, id.ProofJKT = k.DPoPRequired, k.DPoPJKT
			if k.ExpiresAt != nil && k.ExpiresAt.Before(id.ExpiresAt) {
				id.ExpiresAt = *k.ExpiresAt
			}
		}
	}
	return id, nil
}

// CheckDelegation re-resolves a delegation by id: the decision-time check a
// parked delegated call is held to (the same rules as its bearer).
func CheckDelegation(ctx context.Context, st DelegationStore, id int64, now time.Time) (*Identity, error) {
	d, err := st.GetDelegation(ctx, id)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return ResolveDelegation(ctx, st, d, now)
}

// DelegationVerifier resolves delegated bearers.
type DelegationVerifier struct {
	st  DelegationStore
	now func() time.Time
}

// NewDelegationVerifier returns a verifier over the store's delegations.
func NewDelegationVerifier(st DelegationStore) *DelegationVerifier {
	return &DelegationVerifier{st: st, now: time.Now}
}

// Verify implements Verifier. Unknown, revoked, expired and orphaned bearers
// are the same ErrUnauthenticated.
func (v *DelegationVerifier) Verify(ctx context.Context, bearer string) (*Identity, error) {
	bearer = strings.TrimSpace(bearer)
	if !strings.HasPrefix(bearer, DelegationTokenPrefix) {
		return nil, ErrUnauthenticated
	}
	d, err := v.st.GetDelegationByTokenHash(ctx, auth.TokenHash(bearer))
	if err != nil {
		return nil, ErrUnauthenticated
	}
	now := v.now()
	id, err := ResolveDelegation(ctx, v.st, d, now)
	if err != nil {
		return nil, err
	}
	// The child is in use: the dormancy stamp, best-effort and at most once a
	// minute, as for its own key (access reviews read it).
	if k, err := v.st.GetAgentKeyByName(ctx, id.AgentName); err == nil && (k.LastUsedAt == nil || now.Sub(*k.LastUsedAt) >= time.Minute) {
		_ = v.st.TouchAgentKey(ctx, k.ID, now)
	}
	return id, nil
}

// withDelegations puts the delegation verifier in front of another verifier
// for bearers carrying the delegation prefix; every other bearer goes to the
// next verifier alone, since a delegation's hash is only ever of a prefixed
// bearer. A prefixed bearer the delegation verifier refuses still goes to the
// next one, so the refusal is the refusal of both.
type withDelegations struct {
	next, d Verifier
}

// WithDelegations combines next with the delegation verifier d.
func WithDelegations(next, d Verifier) Verifier { return &withDelegations{next: next, d: d} }

func (w *withDelegations) Verify(ctx context.Context, bearer string) (*Identity, error) {
	if strings.HasPrefix(strings.TrimSpace(bearer), DelegationTokenPrefix) {
		if id, err := w.d.Verify(ctx, bearer); err == nil {
			return id, nil
		}
	}
	if w.next == nil {
		return nil, ErrUnauthenticated
	}
	return w.next.Verify(ctx, bearer)
}
