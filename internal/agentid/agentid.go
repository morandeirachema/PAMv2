// Package agentid establishes an AI agent's identity for the broker. An agent
// presents an opaque bearer key; the StaticVerifier resolves it by SHA-256 to
// an AgentKey row and returns a verified Identity carrying the accountable human
// owner. Everything the policy engine and the audit trail know about "who is
// calling" comes from here — never from anything the agent asserts in a call.
//
// A Verifier is an interface so that SPIFFE JWT-SVIDs (roadmap) can be added
// beside static keys without the broker noticing.
package agentid

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// ErrUnauthenticated is returned when no verifier recognizes the presented
// bearer. Unknown, disabled and expired keys are indistinguishable (no oracle).
var ErrUnauthenticated = errors.New("agentid: unrecognized agent credential")

// Identity is a verified agent identity.
type Identity struct {
	AgentName  string
	OnBehalfOf string    // the accountable human (AgentKey.Owner)
	KeyID      int64     // the agent-key row, for re-validation at approval time
	ExpiresAt  time.Time // zero when the key never expires
	// AgentKind and Environment are the registry's context (Phase 19): the
	// client family and the environment an administrator recorded for the key,
	// read by policy as caller.agent_kind and caller.environment. Both come from
	// the store, never from anything the agent declares.
	AgentKind   string
	Environment string
	// Kind is how the identity was established: KindKey (a static agent key)
	// or KindJWT (a workload token bound to the agent, Phase 26); policy reads
	// it as caller.identity_kind.
	Kind string
	// Scopes is the OAuth scope set the identity carries (Phase 28). nil means
	// the identity is not gated by scope at all (a static key, or a token from
	// an issuer that ignores scopes); an empty non-nil set means the token may
	// do nothing on the front door.
	Scopes []string
}

// Principal is the auth.Principal the broker authorizes the call under.
func (id *Identity) Principal() *auth.Principal {
	return &auth.Principal{Name: id.AgentName, Role: auth.RoleAgent}
}

// Subject is the stable identifier a resume token or a session is bound to: the
// key row, because agent names are human-chosen.
func (id *Identity) Subject() string {
	if id == nil {
		return ""
	}
	return "agent-key:" + itoa(id.KeyID)
}

// Verifier turns a presented bearer credential into a verified Identity.
type Verifier interface {
	Verify(ctx context.Context, bearer string) (*Identity, error)
}

// keyStore is the slice of the store the static verifier needs.
type keyStore interface {
	GetAgentKeyByTokenHash(ctx context.Context, hash string) (*store.AgentKey, error)
	TouchAgentKey(ctx context.Context, id int64, at time.Time) error
}

// StaticVerifier verifies opaque agent keys against the store.
type StaticVerifier struct {
	st  keyStore
	now func() time.Time
}

// NewStaticVerifier returns a verifier backed by st.
func NewStaticVerifier(st keyStore) *StaticVerifier {
	return &StaticVerifier{st: st, now: time.Now}
}

// Verify resolves a bearer to an Identity or ErrUnauthenticated. Active() is the
// single definition of "may still authenticate" (not disabled, not expired), so
// the rule lives in one place rather than half in SQL and half here.
func (v *StaticVerifier) Verify(ctx context.Context, bearer string) (*Identity, error) {
	bearer = strings.TrimSpace(bearer)
	if bearer == "" {
		return nil, ErrUnauthenticated
	}
	k, err := v.st.GetAgentKeyByTokenHash(ctx, auth.TokenHash(bearer))
	if err != nil {
		return nil, ErrUnauthenticated
	}
	now := v.now()
	if !k.Active(now) {
		return nil, ErrUnauthenticated
	}
	id := &Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Kind: KindKey}
	if k.ExpiresAt != nil {
		id.ExpiresAt = *k.ExpiresAt
	}
	// Dormancy stamp: best-effort, never blocks an authentication, and written at
	// most once a minute per key so the hot path is not one UPDATE per request.
	if k.LastUsedAt == nil || now.Sub(*k.LastUsedAt) >= time.Minute {
		_ = v.st.TouchAgentKey(ctx, k.ID, now)
	}
	return id, nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
