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
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// ErrUnauthenticated is returned when no verifier recognizes the presented
// bearer. Unknown, disabled and expired keys are indistinguishable (no oracle).
var ErrUnauthenticated = errors.New("agentid: unrecognized agent credential")

// Identity is a verified agent identity.
type Identity struct {
	AgentName  string
	OnBehalfOf string    // the accountable human (AgentKey.Owner)
	KeyID      int64     // the agent-key row, for re-validation at approval time
	ExpiresAt  time.Time // zero when nothing expires: the key, or the earlier of the key and a workload token (Phase 31)
	// AgentKind and Environment are the registry's context (Phase 19): the
	// client family and the environment an administrator recorded for the key,
	// read by policy as caller.agent_kind and caller.environment. Both come from
	// the store, never from anything the agent declares.
	AgentKind   string
	Environment string
	// Purpose is the purpose an administrator recorded for the key (Phase
	// 19), read by policy as caller.purpose since Phase 58.
	Purpose string
	// Kind is how the identity was established: KindKey (a static agent key)
	// or KindJWT (a workload token bound to the agent, Phase 26); policy reads
	// it as caller.identity_kind.
	Kind string
	// Scopes is the OAuth scope set the identity carries (Phase 28). nil means
	// the identity is not gated by scope at all (a static key, or a token from
	// an issuer that ignores scopes); an empty non-nil set means the token may
	// do nothing on the front door.
	Scopes []string
	// Delegation is the delegation row a delegated bearer resolved to (Phase
	// 31; 0 for every other identity). Then AgentName is the child, OnBehalfOf
	// the root agent's owner, Delegator the agent that delegated, ActorChain
	// every agent the authority passed through (root first, the child last),
	// Tools the delegated subset (nil = not narrowed) and Owners every human
	// owning an agent in the chain, none of whom may approve the call.
	Delegation int64
	Delegator  string
	ActorChain []string
	Tools      []string
	Owners     []string
	// User is the human behind the session (Phase 47): the `sub` of a token an
	// issuer declared `delegation: user` minted for this agent, or, for a
	// delegated identity, the user of the root session the authority came
	// from. "" for an agent acting on its own. It comes from the verified
	// token (or the delegation row written from one), never from anything the
	// agent sends. Policy reads it as caller.user, every row of the call
	// records it, and that human may not approve the call.
	User string
	// UserIssuer is the issuer whose token named User (Phase 50), "" when
	// there is no user. It rides beside the `sub` so the decision can resolve
	// who that person is: the PAMvMCP human bound to (issuer, subject) may not
	// approve the call either. Policy and the record do not read it: the same
	// `sub` means in a rule and in a row what it meant before a binding existed.
	UserIssuer string
	// Actors are the actors the token's authority passed through before this
	// agent (Phase 62): the `act` nested inside the token's `act`, rendered as
	// a JSON list of {sub, iss, sub_profile}, most recent first; for a
	// delegated identity, those of the root session. "" for none. From the
	// verified token (or the row written from one). Every row of the call
	// records them beside the user; no rule reads them and nothing is decided
	// on them: the agent is the one acting, whoever acted before it.
	Actors string
	// ProofRequired says the credential is bound to a key (Phase 65): the
	// agent was registered `dpop: required`, or its token names a key
	// (cnf.jkt). ProofJKT is the thumbprint of that key: the agent's
	// registered one for a static key or a delegated bearer, the token's for
	// a workload token; "" when a proof is required and nothing names a key,
	// which no request can satisfy. The front door refuses a request whose
	// proof is not by it and sets Proven on one whose proof is. A verifier
	// never sets Proven.
	ProofRequired bool
	ProofJKT      string
	Proven        bool
	// ProofMethod is how the credential was proven when Proven: "dpop" (a
	// proof of the key its token or registration names, Phase 65) or "mtls"
	// (an X.509-SVID presented as the TLS client certificate, PAMv2's Phase
	// 19, whose key the handshake proved). "" reads as "dpop" for a proven
	// identity, as every row before it did.
	ProofMethod string
	// Token names the token a KindJWT identity was verified from (Phase 55):
	// its issuer and `jti`, or the SHA-256 of the token when it carries no
	// `jti`. "" for a static key and a delegated bearer. A modern MCP request
	// has no session, and its run is keyed by the credential instead: for a
	// token, this. It is never the token itself and never a decision.
	Token string
}

// Delegated reports whether the identity came from a delegated bearer.
func (id *Identity) Delegated() bool { return id != nil && id.Delegation > 0 }

// Chain renders the actor chain as the audit records it (`orch>worker`), or
// "" for an identity that was not delegated.
func (id *Identity) Chain() string {
	if !id.Delegated() {
		return ""
	}
	return strings.Join(id.ActorChain, ">")
}

// MayUse reports whether the identity may name a tool at all: every tool for
// an undelegated identity, only the delegated subset otherwise.
func (id *Identity) MayUse(tool string) bool {
	if id == nil || id.Tools == nil {
		return true
	}
	return slices.Contains(id.Tools, tool)
}

// Principal is the auth.Principal the broker authorizes the call under.
func (id *Identity) Principal() *auth.Principal {
	return &auth.Principal{Name: id.AgentName, Role: auth.RoleAgent}
}

// Subject is the stable identifier a resume token or a session is bound to: the
// key row, because agent names are human-chosen; for a delegated identity the
// delegation row (Phase 31), so a child's session, parked calls and resume
// tokens belong to that one delegation and die with it.
//
// With a human behind the session (Phase 47) the subject is the agent's and
// that human's together: when one agent serves several people, one person's
// session id and resume tokens are useless under another's token, and the
// per-subject cap on parked calls counts each of them apart. The key id is
// digits, so the separator cannot be forged from inside a user's name. A
// delegation needs no such suffix: its row carries the one user it was
// minted under.
func (id *Identity) Subject() string {
	if id == nil {
		return ""
	}
	if id.Delegation > 0 {
		return DelegationSubjectPrefix + itoa(id.Delegation)
	}
	if id.User != "" {
		return "agent-key:" + itoa(id.KeyID) + ";user=" + id.User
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
	id := &Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Purpose: k.Purpose, Kind: KindKey,
		ProofRequired: k.DPoPRequired, ProofJKT: k.DPoPJKT}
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

// Proof is how the identity proved its credential, as rows and policy name
// it: "dpop", "mtls", or "" when it proved nothing.
func (id *Identity) Proof() string {
	switch {
	case id == nil || !id.Proven:
		return ""
	case id.ProofMethod == "":
		return ProofDPoP
	}
	return id.ProofMethod
}

// The ways an identity proves its credential.
const (
	ProofDPoP = "dpop"
	ProofMTLS = "mtls"
)
