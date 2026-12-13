package agentid

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Identity kinds, as policy reads them in caller.identity_kind.
const (
	KindKey = "key" // a static agent key (Phase 2)
	KindJWT = "jwt" // a workload token bound to the agent (Phase 26)
	// KindDelegated is a bearer another agent minted for this one through the
	// delegate tool (Phase 31).
	KindDelegated = "delegated"
)

// KindOf is the identity kind an agent row authenticates by.
func KindOf(k *store.AgentKey) string {
	if k != nil && k.Bound() {
		return KindJWT
	}
	return KindKey
}

// bindingStore is the slice of the store the JWT verifier needs.
type bindingStore interface {
	GetAgentKeyByBinding(ctx context.Context, issuer, actorIssuer, subject string) (*store.AgentKey, error)
	TouchAgentKey(ctx context.Context, id int64, at time.Time) error
	// GetSubjectSignal is what the issuer said of a subject through Shared
	// Signals (Phase 57); ErrNotFound when nothing.
	GetSubjectSignal(ctx context.Context, issuer, subject string) (*store.SubjectSignal, error)
}

// JWTVerifier resolves a workload token to the agent bound to its (issuer,
// subject). The token's signature and claims are jwtid's business; the
// binding, the lifecycle (Active) and the dormancy stamp are the same rules a
// static key obeys. Every failure is ErrUnauthenticated: a token for an
// unbound subject, a bad audience and a forged signature look alike.
//
// A token from an issuer declared `delegation: user` (Phase 47) is a human's,
// obtained for an agent: the agent is the one bound to (issuer, client), the
// client the token was issued to, and the human in `sub` becomes the
// identity's User. The two bindings never cross: such an issuer's token is
// never matched by its subject, and any other issuer's never by a client.
//
// Where such a token names its actor at another issuer (`act.iss`, Phase 62),
// the agent is the one bound to (issuer, that issuer, client): a client of
// the same name at the token's own issuer is another agent, and neither
// binding answers for the other.
type JWTVerifier struct {
	get func() *jwtid.Verifier // the current issuer set (hot-reloaded)
	st  bindingStore
	now func() time.Time
}

// NewJWTVerifier returns a verifier over the issuer set get returns (nil
// means no issuers: everything is refused) and the store's bindings.
func NewJWTVerifier(get func() *jwtid.Verifier, st bindingStore) *JWTVerifier {
	return &JWTVerifier{get: get, st: st, now: time.Now}
}

// Verify implements Verifier.
func (v *JWTVerifier) Verify(ctx context.Context, bearer string) (*Identity, error) {
	bearer = strings.TrimSpace(bearer)
	if bearer == "" || v.get == nil {
		return nil, ErrUnauthenticated
	}
	jv := v.get()
	if jv == nil {
		return nil, ErrUnauthenticated
	}
	claims, err := jv.Verify(ctx, bearer)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	bound := claims.Subject
	if claims.UserDelegation {
		bound = claims.Client
	}
	k, err := v.st.GetAgentKeyByBinding(ctx, claims.Issuer, claims.ActorIssuer, bound)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	now := v.now()
	if !k.Active(now) {
		return nil, ErrUnauthenticated
	}
	// What the issuer said since (Phase 57): a revoked session or credential
	// refuses the tokens issued before it, a disabled or purged account every
	// token; for the agent's own subject, and for the person behind the
	// token. A signal that cannot be read refuses the token: one that might
	// say "revoked" is not ignored. Each subject is looked up at the issuer
	// it is a subject of (Phase 62): an agent named at its own issuer is
	// that issuer's to revoke, and the person is the token issuer's.
	agentAt := claims.Issuer
	if claims.ActorIssuer != "" {
		agentAt = claims.ActorIssuer
	}
	for _, s := range [][2]string{{agentAt, bound}, {claims.Issuer, claims.User}} {
		at, sub := s[0], s[1]
		if sub == "" {
			continue
		}
		sig, err := v.st.GetSubjectSignal(ctx, at, sub)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil || sig.Refuses(claims.IssuedAt) {
			return nil, ErrUnauthenticated
		}
	}
	id := &Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Purpose: k.Purpose, Kind: KindJWT, User: claims.User, Actors: claims.Actors, Token: tokenName(claims, bearer)}
	if id.User != "" {
		id.UserIssuer = claims.Issuer // who vouches for that `sub` (Phase 50)
	}
	// A token its issuer bound to a key needs a proof of that key, whatever
	// the agent was registered as; and an agent registered to prove
	// possession needs a token that names a key (Phase 65).
	id.ProofRequired, id.ProofJKT = k.DPoPRequired || claims.JKT != "", claims.JKT
	// The identity lasts as long as the earlier of the key and the token, so
	// nothing derived from it (a delegation, Phase 31) can outlive the token.
	id.ExpiresAt = claims.Expiry
	if k.ExpiresAt != nil && (id.ExpiresAt.IsZero() || k.ExpiresAt.Before(id.ExpiresAt)) {
		id.ExpiresAt = *k.ExpiresAt
	}
	// Scopes gate the front door only for issuers that enforce them (Phase
	// 28); a token with no scope from such an issuer may do nothing, which is
	// the empty non-nil set, and an ignoring issuer leaves the set nil.
	if claims.ScopesEnforced {
		id.Scopes = claims.Scopes
		if id.Scopes == nil {
			id.Scopes = []string{}
		}
	}
	if k.LastUsedAt == nil || now.Sub(*k.LastUsedAt) >= time.Minute {
		_ = v.st.TouchAgentKey(ctx, k.ID, now)
	}
	return id, nil
}

// chain tries verifiers in an order chosen by the bearer's shape: a compact
// JWS (exactly two dots) goes to the JWT verifier first, anything else to the
// static verifier first; the other is tried after, so a refusal is the
// refusal of both. Nothing about the shape is trusted beyond the ordering.
type chain struct {
	static Verifier
	jwt    Verifier
}

// Chain combines the static-key verifier with the JWT verifier. Either may be
// nil (then it is skipped).
func Chain(static, jwt Verifier) Verifier {
	return &chain{static: static, jwt: jwt}
}

func (c *chain) Verify(ctx context.Context, bearer string) (*Identity, error) {
	bearer = strings.TrimSpace(bearer)
	order := []Verifier{c.static, c.jwt}
	if strings.Count(bearer, ".") == 2 {
		order = []Verifier{c.jwt, c.static}
	}
	for _, v := range order {
		if v == nil {
			continue
		}
		if id, err := v.Verify(ctx, bearer); err == nil {
			return id, nil
		}
	}
	return nil, ErrUnauthenticated
}

// tokenName names one token for a modern MCP client's run (Phase 55): the
// issuer and its `jti` when it has one, which the issuer keeps unique, or a
// digest of the token, which is as unique and reveals nothing of it.
func tokenName(c jwtid.Claims, bearer string) string {
	if c.ID != "" {
		return "jti:" + c.Issuer + "\n" + c.ID
	}
	sum := sha256.Sum256([]byte(bearer))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// KindX509 is an identity established by an X.509-SVID (PAMv2's Phase 19);
// policy reads it as caller.identity_kind.
const KindX509 = "x509"

// VerifyX509 resolves an X.509-SVID presented as the TLS client certificate
// (PAMv2's Phase 19) to the agent bound to its (issuer, SPIFFE ID), by the
// same binding, lifecycle and signals a JWT-SVID with that ID meets. The TLS
// handshake proved the certificate's key, so the identity is Proven, by
// mTLS. Every failure is ErrUnauthenticated.
func (v *JWTVerifier) VerifyX509(ctx context.Context, chain []*x509.Certificate) (*Identity, error) {
	if v.get == nil {
		return nil, ErrUnauthenticated
	}
	jv := v.get()
	if jv == nil {
		return nil, ErrUnauthenticated
	}
	claims, err := jv.VerifyX509SVID(ctx, chain)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	k, err := v.st.GetAgentKeyByBinding(ctx, claims.Issuer, "", claims.Subject)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	now := v.now()
	if !k.Active(now) {
		return nil, ErrUnauthenticated
	}
	if sig, err := v.st.GetSubjectSignal(ctx, claims.Issuer, claims.Subject); err == nil {
		if sig.Refuses(claims.IssuedAt) {
			return nil, ErrUnauthenticated
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, ErrUnauthenticated
	}
	id := &Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Purpose: k.Purpose,
		Kind: KindX509, Proven: true, ProofMethod: ProofMTLS, Token: tokenName(claims, "")}
	id.ExpiresAt = claims.Expiry
	if k.ExpiresAt != nil && k.ExpiresAt.Before(id.ExpiresAt) {
		id.ExpiresAt = *k.ExpiresAt
	}
	if k.LastUsedAt == nil || now.Sub(*k.LastUsedAt) >= time.Minute {
		_ = v.st.TouchAgentKey(ctx, k.ID, now)
	}
	return id, nil
}
