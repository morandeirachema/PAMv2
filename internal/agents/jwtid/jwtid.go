// Package jwtid verifies OIDC-shaped JSON Web Tokens for agent identity
// (Phase 26): a workload presents a token minted by an issuer the operator
// trusts (a Kubernetes service-account token, a SPIFFE JWT-SVID, an OIDC
// provider), PAMvMCP checks the signature against the issuer's JWKS and the
// claims against the issuer's configured audience, and the agentid package
// resolves (issuer, subject) to a bound agent. Standard library only: compact
// JWS parsing, RS256, ES256 and EdDSA, a JWKS cache refreshed on an unknown
// key id at most once a minute, bounded and redirect-free fetches.
//
// What this package does NOT do: issue tokens, accept `alg: none` or any
// algorithm outside the three above, or trust a token for an audience other
// than the one configured for its issuer.
//
// A token is read exactly (Phase 62): the front door takes an access token by
// its type and nothing else an issuer signs (types.go), an actor (`act`) is
// read whole and binds by its own issuer where it names one (actors.go), and
// an issuer declared `spiffe:` is a trust domain whose bundle's JWT-SVID keys
// verify JWT-SVIDs (spiffe.go).
package jwtid

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Issuer is one trusted token issuer: tokens carrying `iss` equal to Issuer
// are verified against the keys at JWKSURL (or in JWKSFile) and must name
// Audience in `aud`. CAFile pins the TLS roots used to fetch the JWKS.
type Issuer struct {
	Issuer   string `yaml:"issuer"`
	JWKSURL  string `yaml:"jwks_url"`
	JWKSFile string `yaml:"jwks_file"`
	Audience string `yaml:"audience"`
	CAFile   string `yaml:"ca_file"`
	// Scopes says whether the token's `scope` claim gates what it may do on
	// the MCP front door (Phase 28): ScopesEnforce (the default) or
	// ScopesIgnore, for attested workload tokens (Kubernetes service accounts,
	// SPIFFE JWT-SVIDs) that carry no scope at all.
	Scopes string `yaml:"scopes"`
	// Delegation says whose tokens the issuer mints (Phase 47). Left out, a
	// token is the agent's own: `sub` is the agent. DelegationUser says the
	// tokens are a human's, obtained for an agent (the OAuth authorization-code
	// flow of an MCP client acting for a user, or an RFC 8693 token exchange):
	// `sub` is the human, and the agent is the client the token was issued to.
	Delegation string `yaml:"delegation"`
	// SignIn lets a human prove which subject of this issuer is theirs by
	// signing in at it (Phase 52): PAMvMCP is then an OpenID Connect relying
	// party of the issuer, with a client registered there by hand. Only for
	// an issuer declared `delegation: user`.
	SignIn *SignIn `yaml:"signin"`
	// Signals makes the issuer a transmitter PAMvMCP receives OpenID Shared
	// Signals from (Phase 57): Security Event Tokens it signs and pushes to
	// <PAM_PUBLIC_URL>/api/signals, about its subjects (people, or agents'
	// workload subjects).
	Signals *Signals `yaml:"signals"`
	// SPIFFE makes the issuer a SPIFFE trust domain (Phase 62): its keys are
	// the JWT-SVID keys of the trust domain's bundle (`jwks_url` is the
	// bundle endpoint, or `jwks_file` a bundle on disk), and its tokens are
	// JWT-SVIDs, whose `sub` is a SPIFFE ID of that trust domain. Not for an
	// issuer declared `delegation: user`: a JWT-SVID is a workload's own.
	SPIFFE *SPIFFE `yaml:"spiffe"`
}

// Signals is an issuer's Shared Signals stream (Phase 57). Audience is what
// each SET's `aud` must name; left out, PAMvMCP's public address.
type Signals struct {
	Audience string `yaml:"audience"`
}

// SignIn is an issuer's sign-in client (Phase 52). ClientID is the client
// registered at the provider with the redirect URI
// <PAM_PUBLIC_URL>/api/signin/callback; ClientSecretFile holds its secret for
// a confidential client, read when the issuers are loaded, and is left out
// for a public one, which PKCE alone binds. Approvers set to ApproversProven
// makes four-eyes require the proof: a call made for one of this issuer's
// users is decided only by a human with a proven binding at it.
//
// Backchannel lets PAMvMCP ask this issuer's proven humans to decide a parked
// call on their authenticator (Phase 67).
type SignIn struct {
	ClientID         string       `yaml:"client_id"`
	ClientSecretFile string       `yaml:"client_secret_file"`
	Approvers        string       `yaml:"approvers"`
	Backchannel      *Backchannel `yaml:"backchannel"`
}

// Backchannel declares that the issuer offers OpenID Client-Initiated
// Backchannel Authentication to the sign-in client, registered there for the
// poll delivery mode (Phase 67). The client must be a confidential one: the
// backchannel endpoint takes no request from a client it cannot authenticate.
// Hint is how the provider is told whom to ask: HintSubject (the default)
// sends the subject the human proved as `login_hint`; HintIssSub sends the
// JSON object {"format":"iss_sub","iss":…,"sub":…}, for a provider that
// takes that form.
//
// ExpirySeconds is the longest PAMvMCP asks the provider to keep one
// question open (`requested_expiry`); left out, DefaultBackchannelExpiry. A
// question is never asked to outlive the call it is about.
type Backchannel struct {
	Hint          string `yaml:"hint"`
	ExpirySeconds int    `yaml:"expiry_seconds"`
}

// DefaultBackchannelExpiry is how long a question is asked to stay open when
// the issuer does not say, and MaxBackchannelExpiry the most it may say.
const (
	DefaultBackchannelExpiry = 5 * time.Minute
	MaxBackchannelExpiry     = 72 * time.Hour
)

// The forms of Backchannel.Hint.
const (
	HintSubject = "sub"
	HintIssSub  = "iss_sub"
)

// ApproversProven is the one value of SignIn.Approvers besides leaving it out.
const ApproversProven = "proven"

// SignInClient is what a relying party needs of one issuer's sign-in: who
// the issuer is, the client PAMvMCP is there, and an HTTP client for its
// endpoints under the issuer's `ca_file`, following no redirect.
type SignInClient struct {
	Issuer          string
	ClientID        string
	ClientSecret    string
	ApproversProven bool
	// Backchannel is set when the issuer declares `backchannel:` (Phase 67),
	// and BackchannelHint is then HintSubject or HintIssSub.
	Backchannel       bool
	BackchannelHint   string
	BackchannelExpiry time.Duration
	HTTP              *http.Client
}

// Scope policies an issuer may declare.
const (
	ScopesEnforce = "enforce"
	ScopesIgnore  = "ignore"
)

// DelegationUser is the one value of Issuer.Delegation besides leaving it out.
const DelegationUser = "user"

// MaxUserLen bounds the `sub` of a human, in bytes: the limit OpenID Connect
// sets on a subject identifier. The value is recorded on every row of that
// human's calls, so it has to be bounded where it is admitted.
const MaxUserLen = 255

// EnforcesScopes reports whether tokens from this issuer are gated by scope.
func (is Issuer) EnforcesScopes() bool { return is.Scopes != ScopesIgnore }

// UserDelegation reports whether the issuer's tokens are a human's, obtained
// for an agent (Phase 47).
func (is Issuer) UserDelegation() bool { return is.Delegation == DelegationUser }

// Claims is what a verified token asserts, reduced to what the broker needs.
type Claims struct {
	Issuer  string
	Subject string
	// ID is the token's `jti`, "" when it has none: what names one token
	// among the issuer's, so a modern MCP client's run lasts as long as its
	// token (Phase 55). Never a decision.
	ID string
	// IssuedAt is the token's `iat`, zero when it has none: a subject the
	// issuer has since signalled revoked (Phase 57) refuses tokens issued
	// before the signal.
	IssuedAt time.Time
	Audience string
	Expiry   time.Time
	// Scopes is the token's `scope` claim split on spaces (or its `scp`
	// array), sorted and deduplicated; nil when the token carries neither.
	Scopes []string
	// ScopesEnforced is the issuer's policy (Phase 28): false means the front
	// door must not gate this token by scope.
	ScopesEnforced bool
	// UserDelegation is true for a token from an issuer declared `delegation:
	// user` (Phase 47). Then Client is the agent, the client the token was
	// issued to (`act.sub` after a token exchange, else `client_id`, else
	// `azp`), and it is what an agent is bound by instead of Subject; and User
	// is the human in `sub`, or "" when `sub` is the client itself, which is a
	// token the agent obtained with its own credentials: nobody is behind it.
	UserDelegation bool
	Client         string
	User           string
	// ActorIssuer is the issuer the token's actor is named at (`act.iss`,
	// Phase 62) when that is not the token's own issuer, and "" otherwise:
	// Client is then a name in that issuer's namespace, and an agent is bound
	// by the three together (issuer, actor issuer, client).
	ActorIssuer string
	// JKT is the thumbprint of the key the token is bound to (`cnf.jkt`, RFC
	// 9449; Phase 65), "" for a bearer token. A bound token is accepted only
	// with a proof of possession of that key, which the front door checks.
	JKT string
	// Actors are the actors the authority passed through before Client (the
	// `act` nested inside `act`, Phase 62), most recent first, rendered as a
	// JSON list of {sub, iss, sub_profile}; "" when the token names none. A
	// record for audit, never a decision: only the outermost actor acts.
	Actors string
}

// ErrInvalid is the sentinel every verification failure wraps; callers that
// must not leak a reason (the agent front door) test for it and answer 401.
var ErrInvalid = errors.New("jwtid: token not accepted")

const (
	skew          = 60 * time.Second
	maxTokenBytes = 16 * 1024
	maxJWKSBytes  = 1 << 20
	fetchTimeout  = 10 * time.Second
	refreshEvery  = time.Minute
	// keyMaxAge is how long keys fetched from an issuer serve before they
	// are fetched again (gap G74): a key the issuer withdrew stops verifying
	// within it, even when no token ever names a key PAMvMCP does not hold.
	keyMaxAge = 5 * time.Minute
	// retryEmpty spaces the attempts at an issuer whose keys have never
	// loaded: sooner than a refresh, but never once per token (gap G42).
	retryEmpty = 10 * time.Second
	minRSABits = 2048
)

// Verifier holds the trusted issuers and their key caches.
type Verifier struct {
	mu      sync.Mutex
	issuers map[string]*issuerState
	// spiffe are the issuers declared `spiffe:`, by trust domain (Phase 62):
	// a JWT-SVID need not carry `iss`, and is then matched by its subject's.
	spiffe map[string]*issuerState
	now    func() time.Time
	// resource, when set, must appear in every token's `aud` beside the
	// issuer's audience (RFC 8707 resource indicator, Phase 28).
	resource string
}

// RequireAudience makes every token name resource in `aud` as well as its
// issuer's audience (RFC 8707): a token minted for another MCP server is then
// refused even by an issuer PAMvMCP trusts. Empty clears nothing and changes
// nothing. It returns v so a reloaded verifier can be configured in one line.
func (v *Verifier) RequireAudience(resource string) *Verifier {
	if v != nil && resource != "" {
		v.resource = resource
	}
	return v
}

// Resource is the RFC 8707 audience the verifier requires ("" when none).
func (v *Verifier) Resource() string {
	if v == nil {
		return ""
	}
	return v.resource
}

type issuerState struct {
	cfg    Issuer
	client *http.Client
	// signin is the sign-in client (Phase 52), nil without `signin:`.
	signin *SignInClient
	keys   map[string]crypto.PublicKey // by kid; "" when the JWKS names none
	// authorities are a SPIFFE bundle's X.509 authorities (PAMv2's Phase
	// 19), read with its keys; used only for an issuer declared x509.
	authorities []*x509.Certificate
	lastRefresh time.Time // the last fetch attempt, successful or not
	fetchedAt   time.Time // the last fetch that succeeded (gap G74)
	// maxAge is how long the keys fetched last serve (zero: keyMaxAge). A
	// SPIFFE bundle says how often to read it again (Phase 62).
	maxAge time.Duration
	// fetchMu lets one fetch per issuer run at a time, outside the verifier
	// lock, so a slow or unreachable JWKS stalls only that issuer's tokens
	// and only once per window (gap G42).
	fetchMu sync.Mutex
}

// New builds a verifier for the issuers. A JWKS file is read now (an
// unreadable or empty one is an error, loud at startup); a JWKS URL is fetched
// on first use and refreshed on an unknown key id.
func New(issuers []Issuer) (*Verifier, error) {
	if len(issuers) == 0 {
		return nil, errors.New("jwtid: no issuers")
	}
	v := &Verifier{issuers: make(map[string]*issuerState, len(issuers)), spiffe: map[string]*issuerState{}, now: time.Now}
	for _, is := range issuers {
		if err := validate(is); err != nil {
			return nil, err
		}
		if _, dup := v.issuers[is.Issuer]; dup {
			return nil, fmt.Errorf("jwtid: issuer %q listed twice", is.Issuer)
		}
		st := &issuerState{cfg: is}
		// The web client, and its ca_file, only for an issuer PAMvMCP
		// fetches from: its JWKS, or its sign-in. An issuer whose keys are a
		// file fetches nothing, and a ca_file it names is not read (gap G66).
		var web *http.Client
		if is.JWKSURL != "" || is.SignIn != nil {
			var err error
			if web, err = webClient(is); err != nil {
				return nil, err
			}
		}
		if is.SignIn != nil {
			sc := &SignInClient{Issuer: is.Issuer, ClientID: is.SignIn.ClientID, ApproversProven: is.SignIn.Approvers == ApproversProven, HTTP: web}
			if is.SignIn.ClientSecretFile != "" {
				raw, err := os.ReadFile(is.SignIn.ClientSecretFile) // #nosec G304 -- operator-configured path
				if err != nil {
					return nil, fmt.Errorf("jwtid: issuer %q: signin.client_secret_file: %w", is.Issuer, err)
				}
				if sc.ClientSecret = strings.TrimSpace(string(raw)); sc.ClientSecret == "" {
					return nil, fmt.Errorf("jwtid: issuer %q: signin.client_secret_file is empty", is.Issuer)
				}
			}
			if bc := is.SignIn.Backchannel; bc != nil {
				sc.Backchannel, sc.BackchannelHint, sc.BackchannelExpiry = true, bc.Hint, time.Duration(bc.ExpirySeconds)*time.Second
				if sc.BackchannelHint == "" {
					sc.BackchannelHint = HintSubject
				}
				if sc.BackchannelExpiry == 0 {
					sc.BackchannelExpiry = DefaultBackchannelExpiry
				}
			}
			st.signin = sc
		}
		if is.JWKSFile != "" {
			raw, err := os.ReadFile(is.JWKSFile) // #nosec G304 -- operator-configured path
			if err != nil {
				return nil, fmt.Errorf("jwtid: issuer %q: %w", is.Issuer, err)
			}
			keys, auths, _, err := parseJWKS(raw, is.SPIFFE != nil)
			if err == nil && len(keys) == 0 && len(auths) == 0 {
				// A verifier with no keys accepts nothing, and would do so
				// silently: a file is checked now, where it is loud.
				err = errors.New("jwks: no usable signing key")
			}
			if err != nil {
				return nil, fmt.Errorf("jwtid: issuer %q: jwks_file: %w", is.Issuer, err)
			}
			st.keys, st.authorities = keys, auths
		} else {
			st.client = web
		}
		v.issuers[is.Issuer] = st
		if is.SPIFFE != nil {
			if other, dup := v.spiffe[is.SPIFFE.TrustDomain]; dup {
				return nil, fmt.Errorf("jwtid: issuers %q and %q both declare the SPIFFE trust domain %q", other.cfg.Issuer, is.Issuer, is.SPIFFE.TrustDomain)
			}
			v.spiffe[is.SPIFFE.TrustDomain] = st
		}
	}
	return v, nil
}

// webClient is how PAMvMCP reaches an issuer over the network, for its JWKS
// and its sign-in endpoints: TLS 1.2 at least, the roots of `ca_file` when
// one is set, a bounded request, and no redirect followed.
func webClient(is Issuer) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if is.CAFile != "" {
		pem, err := os.ReadFile(is.CAFile) // #nosec G304 -- operator-configured path
		if err != nil {
			return nil, fmt.Errorf("jwtid: issuer %q: ca_file: %w", is.Issuer, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("jwtid: issuer %q: ca_file holds no certificate", is.Issuer)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Timeout: fetchTimeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func validate(is Issuer) error {
	if strings.TrimSpace(is.Issuer) == "" {
		return errors.New("jwtid: an issuer needs `issuer`")
	}
	if (is.JWKSURL == "") == (is.JWKSFile == "") {
		return fmt.Errorf("jwtid: issuer %q needs exactly one of jwks_url or jwks_file", is.Issuer)
	}
	if strings.TrimSpace(is.Audience) == "" {
		return fmt.Errorf("jwtid: issuer %q needs `audience`: a token must be minted for the agent broker, not for anything that issuer signs", is.Issuer)
	}
	switch is.Scopes {
	case "", ScopesEnforce, ScopesIgnore:
	default:
		return fmt.Errorf("jwtid: issuer %q: scopes must be %s or %s, got %q", is.Issuer, ScopesEnforce, ScopesIgnore, is.Scopes)
	}
	// A typo here must not load as "the token is the agent's own": that would
	// look for an agent bound to a human's subject.
	if is.Delegation != "" && is.Delegation != DelegationUser {
		return fmt.Errorf("jwtid: issuer %q: delegation must be %s or left out, got %q", is.Issuer, DelegationUser, is.Delegation)
	}
	if is.JWKSURL != "" && !WebURL(is.JWKSURL) {
		return fmt.Errorf("jwtid: issuer %q: jwks_url must be an https URL (http only on loopback)", is.Issuer)
	}
	if sg := is.Signals; sg != nil && sg.Audience != "" && (len(sg.Audience) > 2048 || strings.ContainsAny(sg.Audience, " \t\n")) {
		return fmt.Errorf("jwtid: issuer %q: signals.audience is not a usable audience", is.Issuer)
	}
	if sp := is.SPIFFE; sp != nil {
		switch {
		case !validTrustDomain(sp.TrustDomain):
			return fmt.Errorf("jwtid: issuer %q: spiffe needs trust_domain, a SPIFFE trust domain name (lower-case letters, digits, dots, dashes and underscores; no spiffe:// and no path)", is.Issuer)
		case is.UserDelegation():
			// A JWT-SVID is a workload's own identity: there is no person in it.
			return fmt.Errorf("jwtid: issuer %q: spiffe is not for an issuer declared delegation: %s", is.Issuer, DelegationUser)
		}
	}
	if si := is.SignIn; si != nil {
		switch {
		case !is.UserDelegation():
			return fmt.Errorf("jwtid: issuer %q: signin is for an issuer declared delegation: %s, whose subjects are people", is.Issuer, DelegationUser)
		case strings.TrimSpace(si.ClientID) == "" || si.ClientID != strings.TrimSpace(si.ClientID):
			return fmt.Errorf("jwtid: issuer %q: signin needs client_id, the client registered at the provider", is.Issuer)
		case si.Approvers != "" && si.Approvers != ApproversProven:
			return fmt.Errorf("jwtid: issuer %q: signin.approvers must be %s or left out, got %q", is.Issuer, ApproversProven, si.Approvers)
		case !WebURL(is.Issuer):
			// Discovery is at <issuer>/.well-known/openid-configuration.
			return fmt.Errorf("jwtid: issuer %q: signin needs an issuer that is an https URL (http only on loopback): its discovery document is read from there", is.Issuer)
		}
		if bc := si.Backchannel; bc != nil {
			switch {
			case si.ClientSecretFile == "":
				// CIBA Core §7.1: the client MUST authenticate to the
				// backchannel authentication endpoint.
				return fmt.Errorf("jwtid: issuer %q: signin.backchannel needs client_secret_file: a provider asks nobody for a client it cannot authenticate", is.Issuer)
			case bc.Hint != "" && bc.Hint != HintSubject && bc.Hint != HintIssSub:
				return fmt.Errorf("jwtid: issuer %q: signin.backchannel.hint must be %s or %s, got %q", is.Issuer, HintSubject, HintIssSub, bc.Hint)
			case bc.ExpirySeconds < 0 || time.Duration(bc.ExpirySeconds)*time.Second > MaxBackchannelExpiry:
				return fmt.Errorf("jwtid: issuer %q: signin.backchannel.expiry_seconds must be between 1 and %d, or left out", is.Issuer, int(MaxBackchannelExpiry/time.Second))
			}
		}
	}
	return nil
}

// WebURL reports whether raw is an absolute https URL with a host and no
// user or fragment, or an http one on a loopback host: what PAMvMCP fetches
// from an issuer.
func WebURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	loop := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	return u.Scheme == "https" || u.Scheme == "http" && loop
}

// UserDelegation reports whether the issuer is configured and declared
// `delegation: user` (Phase 47), for the registry: an agent of such an issuer
// is bound by the client its tokens are issued to, never by a subject.
func (v *Verifier) UserDelegation(issuer string) bool {
	if v == nil {
		return false
	}
	st, ok := v.issuers[issuer]
	return ok && st.cfg.UserDelegation()
}

// UserIssuers lists the issuers declared `delegation: user`, sorted. A login
// or a parked call kept from before PAMvMCP recorded which issuer vouched for
// its user is read as the one such issuer while there is exactly one (gap
// G61), so the caller needs to know how many there are.
func (v *Verifier) UserIssuers() []string {
	if v == nil {
		return nil
	}
	var out []string
	for name, st := range v.issuers {
		if st.cfg.UserDelegation() {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Known reports whether the issuer is configured, for the registry's binding
// check: an agent is bound only to an issuer PAMvMCP would ever trust.
func (v *Verifier) Known(issuer string) bool {
	if v == nil {
		return false
	}
	_, ok := v.issuers[issuer]
	return ok
}

// Len is the number of configured issuers.
func (v *Verifier) Len() int {
	if v == nil {
		return 0
	}
	return len(v.issuers)
}

// Issuers lists the configured issuer URLs, sorted by map order (for logs).
func (v *Verifier) Issuers() []string {
	out := make([]string, 0, len(v.issuers))
	for k := range v.issuers {
		out = append(out, k)
	}
	return out
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
	// Crit lists header parameters the token requires its reader to
	// understand (RFC 7515 §4.1.11). PAMvMCP understands no extension, so a
	// token that carries the member at all is refused (Phase 62).
	Crit json.RawMessage `json:"crit"`
}

type payload struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   *int64          `json:"exp"`
	Nbf   *int64          `json:"nbf"`
	Iat   *int64          `json:"iat"`
	Jti   json.RawMessage `json:"jti"`   // read only when a string (jtiOf)
	Scope string          `json:"scope"` // RFC 8693 §4.2 / RFC 6749 §3.3: space-separated
	Scp   json.RawMessage `json:"scp"`   // the array form some providers emit
	Act   json.RawMessage `json:"act"`   // RFC 8693 §4.1, read whole by actorsOf (Phase 62)
	Cnf   json.RawMessage `json:"cnf"`   // RFC 7800, read by confirmation (Phase 65)
}

// jtiOf is the token's `jti` when it is the string RFC 7519 makes it, and ""
// otherwise: a token whose jti is something else is not refused for it, it is
// only named by its digest (Phase 55).
func jtiOf(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// scopesOf reads the scope set in either form: the `scope` string wins when
// present; an `scp` array is accepted otherwise. Sorted, deduplicated, nil
// when the token carries neither.
func scopesOf(p payload) []string {
	var raw []string
	if strings.TrimSpace(p.Scope) != "" {
		raw = strings.Fields(p.Scope)
	} else if len(p.Scp) > 0 {
		_ = json.Unmarshal(p.Scp, &raw)
	}
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Verify checks the token's signature and claims and returns what it asserts.
// Every failure wraps ErrInvalid; the message says why, for the server log.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	st, h, p, rawPayload, err := v.signedRaw(ctx, token, true)
	if err != nil {
		return Claims{}, err
	}
	// The type, when the token states one, must be an access token's (Phase
	// 62): everything else an issuer signs with the same keys is for someone
	// else to read, however valid its signature and its claims.
	if !bearerType(h.Typ) {
		return Claims{}, fmt.Errorf("%w: a token of type %q is not an access token", ErrInvalid, Printable(h.Typ, 64))
	}
	// Claims, only after the signature: an unsigned claim is not a claim.
	now := v.now()
	if p.Sub == "" {
		return Claims{}, fmt.Errorf("%w: no subject", ErrInvalid)
	}
	if sp := st.cfg.SPIFFE; sp != nil && !spiffeIDIn(p.Sub, sp.TrustDomain) {
		return Claims{}, fmt.Errorf("%w: the subject is not a SPIFFE ID of the trust domain %q", ErrInvalid, sp.TrustDomain)
	}
	if !audienceContains(p.Aud, st.cfg.Audience) {
		return Claims{}, fmt.Errorf("%w: audience is not %q", ErrInvalid, st.cfg.Audience)
	}
	// The resource indicator (Phase 28): a token for another MCP server is
	// not a token for this one, whoever signed it.
	if v.resource != "" && !audienceContains(p.Aud, v.resource) {
		return Claims{}, fmt.Errorf("%w: audience does not name the resource %q", ErrInvalid, v.resource)
	}
	if p.Exp == nil {
		return Claims{}, fmt.Errorf("%w: no expiry", ErrInvalid)
	}
	exp := time.Unix(*p.Exp, 0)
	if !now.Before(exp.Add(skew)) {
		return Claims{}, fmt.Errorf("%w: expired", ErrInvalid)
	}
	if p.Nbf != nil && now.Add(skew).Before(time.Unix(*p.Nbf, 0)) {
		return Claims{}, fmt.Errorf("%w: not yet valid", ErrInvalid)
	}
	if p.Iat != nil && now.Add(skew).Before(time.Unix(*p.Iat, 0)) {
		return Claims{}, fmt.Errorf("%w: issued in the future", ErrInvalid)
	}
	// A token bound to a key says which (Phase 65). One bound by a means
	// PAMvMCP cannot check is not a bearer token, and is not taken for one.
	jkt, err := confirmation(p.Cnf)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// The issuer is the configured one, never the claim: a JWT-SVID matched by
	// its trust domain carries no `iss` at all (Phase 62).
	c := Claims{JKT: jkt, Issuer: st.cfg.Issuer, Subject: p.Sub, ID: jtiOf(p.Jti), IssuedAt: unixOrZero(p.Iat), Audience: st.cfg.Audience, Expiry: exp, Scopes: scopesOf(p), ScopesEnforced: st.cfg.EnforcesScopes()}
	if !st.cfg.UserDelegation() {
		// The token is the agent's own, bound by `sub`. One that names an actor
		// says somebody else is presenting it (RFC 8693 §4.1), and `sub` would
		// then not be the caller: it is not accepted as an agent's own (Phase
		// 62).
		if present(p.Act) {
			return Claims{}, fmt.Errorf("%w: the token names an actor (act) and its issuer is not declared delegation: %s, so its subject would not be who presents it", ErrInvalid, DelegationUser)
		}
		return c, nil
	}
	// The token is a human's (Phase 47): which agent it was issued to is in
	// the signed claims, and a token that does not say is not accepted.
	client, actors, err := clientOf(rawPayload)
	if err != nil {
		return Claims{}, err
	}
	c.UserDelegation, c.Client = true, client
	if len(actors) > 0 {
		// The actor is named at its own issuer when the token says so and that
		// issuer is another (Phase 62): the same name at the token's issuer is
		// somebody else.
		if iss := actors[0].Iss; iss != "" && iss != st.cfg.Issuer {
			c.ActorIssuer = iss
		}
		if c.Actors, err = renderActors(actors[1:]); err != nil {
			return Claims{}, err
		}
	}
	// A subject that is the client itself is the agent's own token, and
	// nobody is behind it; but only in one namespace: the same name at
	// another issuer is not the same party.
	if p.Sub != client || c.ActorIssuer != "" {
		if err := validUser(p.Sub); err != nil {
			return Claims{}, err
		}
		c.User = p.Sub
	}
	return c, nil
}

// signed parses a compact JWS, finds the trusted issuer its `iss` names and
// checks the signature with that issuer's keys; nothing in the payload is
// believed before this returns. Verify and VerifyIDToken share it.
func (v *Verifier) signed(ctx context.Context, token string) (*issuerState, payload, []byte, error) {
	st, h, p, raw, err := v.signedRaw(ctx, token, false)
	// A Security Event Token is never an access token, an ID token, or
	// anything else this verifier reads (Phase 57): its type says so.
	if err == nil && isSETType(h.Typ) {
		return nil, payload{}, nil, fmt.Errorf("%w: a security event token is not accepted here", ErrInvalid)
	}
	return st, p, raw, err
}

// signedRaw is signed with the header, whose type a caller holds a token to.
// frontDoor is true for an agent's bearer only: there, and nowhere else, a
// token with no `iss` is a JWT-SVID matched by the trust domain of its
// subject (Phase 62).
func (v *Verifier) signedRaw(ctx context.Context, token string, frontDoor bool) (*issuerState, header, payload, []byte, error) {
	if v == nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: no issuers configured", ErrInvalid)
	}
	token = strings.TrimSpace(token)
	if len(token) > maxTokenBytes {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: token too long", ErrInvalid)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: not a compact JWS", ErrInvalid)
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: header encoding", ErrInvalid)
	}
	var h header
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: header", ErrInvalid)
	}
	switch h.Alg {
	case "RS256", "ES256", "EdDSA":
	default:
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: algorithm %q not accepted", ErrInvalid, h.Alg)
	}
	// An extension the token says must be understood is one PAMvMCP does not
	// understand (RFC 7515 §4.1.11): refused for every token, of every type.
	if len(h.Crit) > 0 {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: the token requires header extensions (crit)", ErrInvalid)
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: payload encoding", ErrInvalid)
	}
	var p payload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: payload", ErrInvalid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: signature encoding", ErrInvalid)
	}
	st, ok := v.issuers[p.Iss]
	if !ok && p.Iss == "" && frontDoor {
		// A JWT-SVID need not say who issued it: its subject's trust domain
		// does, and the signature below must be by that domain's bundle.
		st, ok = v.spiffe[trustDomainOf(p.Sub)]
	}
	if !ok {
		return nil, header{}, payload{}, nil, fmt.Errorf("%w: issuer %q not trusted", ErrInvalid, Printable(p.Iss, 256))
	}
	if st.cfg.SPIFFE != nil {
		// JWT-SVID §3: the algorithm is one of the SPIFFE set (of which
		// PAMvMCP verifies RS256 and ES256) and the key is named.
		if h.Alg == "EdDSA" {
			return nil, header{}, payload{}, nil, fmt.Errorf("%w: algorithm %q is not one a JWT-SVID is signed with", ErrInvalid, h.Alg)
		}
		if h.Kid == "" {
			return nil, header{}, payload{}, nil, fmt.Errorf("%w: a JWT-SVID names its key (kid)", ErrInvalid)
		}
	}
	key, err := v.keyFor(ctx, st, h.Kid)
	if err != nil {
		return nil, header{}, payload{}, nil, err
	}
	if err := verifySignature(h.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, header{}, payload{}, nil, err
	}
	return st, h, p, rawPayload, nil
}

// SignIn is the sign-in client of an issuer that declares `signin:` (Phase
// 52), and whether it does.
func (v *Verifier) SignIn(issuer string) (SignInClient, bool) {
	if v == nil {
		return SignInClient{}, false
	}
	st, ok := v.issuers[issuer]
	if !ok || st.signin == nil {
		return SignInClient{}, false
	}
	return *st.signin, true
}

// SignInIssuers lists the issuers a human can prove a subject at, sorted.
func (v *Verifier) SignInIssuers() []string {
	if v == nil {
		return nil
	}
	var out []string
	for name, st := range v.issuers {
		if st.signin != nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// BackchannelIssuers lists the issuers whose proven humans can be asked on
// their authenticator (Phase 67), sorted.
func (v *Verifier) BackchannelIssuers() []string {
	if v == nil {
		return nil
	}
	var out []string
	for name, st := range v.issuers {
		if st.signin != nil && st.signin.Backchannel {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// ApproversProven reports whether the issuer requires that whoever decides a
// call made for one of its users has proven a subject at it (Phase 52).
func (v *Verifier) ApproversProven(issuer string) bool {
	sc, ok := v.SignIn(issuer)
	return ok && sc.ApproversProven
}

// VerifyIDToken checks an OpenID Connect ID token that the issuer's token
// endpoint answered a sign-in with (Phase 52) and returns its subject. The
// signature is the issuer's, by the keys the front door already holds for it;
// then `iss` must be issuer, `aud` must name clientID and, when it names
// several, `azp` must be clientID (OpenID Connect Core §3.1.3.7), as it must
// whenever present; `exp` and `iat` are required and `nbf` honoured; `nonce`
// must be the one of the request. The subject is held to what a session
// user's is. The resource indicator of Phase 28 does not apply: an ID token
// is for this client, not for the MCP resource.
func (v *Verifier) VerifyIDToken(ctx context.Context, token, issuer, clientID, nonce string) (string, error) {
	return v.idToken(ctx, token, issuer, clientID, func(d idTokenClaims, _ time.Time) error {
		if nonce == "" || d.Nonce == nil || subtle.ConstantTimeCompare([]byte(*d.Nonce), []byte(nonce)) != 1 {
			return fmt.Errorf("%w: the ID token's nonce is not this sign-in's", ErrInvalid)
		}
		return nil
	})
}

// AuthReqIDClaim is the ID token claim that names the backchannel request
// the token answers (CIBA Core §10.3.1): required of a provider only in push
// mode, held to the request whenever it is there.
const AuthReqIDClaim = "urn:openid:params:jwt:claim:auth_req_id"

// VerifyBackchannelIDToken checks the ID token a provider's token endpoint
// answered a backchannel request with (Phase 67, CIBA in poll mode) and
// returns its subject: everything VerifyIDToken checks except the nonce, of
// which such a request has none. In its place the token must have been
// issued no earlier than since, when the provider acknowledged the request,
// so one from before the question was put answers nothing; and when it
// names the request it answers (AuthReqIDClaim) that must be authReqID.
// Whether the subject is the human who was asked is the caller's to check.
func (v *Verifier) VerifyBackchannelIDToken(ctx context.Context, token, issuer, clientID, authReqID string, since time.Time) (string, error) {
	return v.idToken(ctx, token, issuer, clientID, func(d idTokenClaims, iat time.Time) error {
		if since.IsZero() || iat.Add(skew).Before(since) {
			return fmt.Errorf("%w: the ID token was issued before the question was put", ErrInvalid)
		}
		if d.AuthReqID != nil && (authReqID == "" || subtle.ConstantTimeCompare([]byte(*d.AuthReqID), []byte(authReqID)) != 1) {
			return fmt.Errorf("%w: the ID token answers another backchannel request", ErrInvalid)
		}
		return nil
	})
}

// idTokenClaims are the ID token claims the flows read beyond the registered
// ones.
type idTokenClaims struct {
	Azp       *string `json:"azp"`
	Nonce     *string `json:"nonce"`
	AuthReqID *string `json:"urn:openid:params:jwt:claim:auth_req_id"`
}

// idToken is what every ID token is held to, whichever flow answered it;
// bound checks what binds the token to the request of that flow, given the
// claims and the token's issue time.
func (v *Verifier) idToken(ctx context.Context, token, issuer, clientID string, bound func(d idTokenClaims, iat time.Time) error) (string, error) {
	st, p, rawPayload, err := v.signed(ctx, token)
	if err != nil {
		return "", err
	}
	if p.Iss != issuer || st.cfg.Issuer != issuer {
		return "", fmt.Errorf("%w: issued by %q, not %q", ErrInvalid, p.Iss, issuer)
	}
	var d idTokenClaims
	if err := json.Unmarshal(rawPayload, &d); err != nil {
		return "", fmt.Errorf("%w: payload", ErrInvalid)
	}
	if clientID == "" || !audienceContains(p.Aud, clientID) {
		return "", fmt.Errorf("%w: the ID token is not for client %q", ErrInvalid, clientID)
	}
	var many []string
	if json.Unmarshal(p.Aud, &many) == nil && len(many) > 1 && d.Azp == nil {
		return "", fmt.Errorf("%w: the ID token names several audiences and no azp", ErrInvalid)
	}
	if d.Azp != nil && *d.Azp != clientID {
		return "", fmt.Errorf("%w: the ID token was issued to %q (azp)", ErrInvalid, *d.Azp)
	}
	now := v.now()
	if p.Exp == nil || !now.Before(time.Unix(*p.Exp, 0).Add(skew)) {
		return "", fmt.Errorf("%w: the ID token has expired or has no expiry", ErrInvalid)
	}
	if p.Iat == nil || now.Add(skew).Before(time.Unix(*p.Iat, 0)) {
		return "", fmt.Errorf("%w: the ID token has no issue time, or one in the future", ErrInvalid)
	}
	if p.Nbf != nil && now.Add(skew).Before(time.Unix(*p.Nbf, 0)) {
		return "", fmt.Errorf("%w: the ID token is not yet valid", ErrInvalid)
	}
	if err := bound(d, time.Unix(*p.Iat, 0)); err != nil {
		return "", err
	}
	if p.Sub == "" {
		return "", fmt.Errorf("%w: the ID token names no subject", ErrInvalid)
	}
	if err := validUser(p.Sub); err != nil {
		return "", err
	}
	return p.Sub, nil
}

// clientOf reads which client a token from a `delegation: user` issuer was
// issued to. After a token exchange (RFC 8693) the actor is `act.sub`, the
// party acting for the subject, and it wins; otherwise `client_id` (RFC 9068)
// or `azp` (OpenID Connect), which must agree when a token carries both. The
// actors are returned as the token nests them, the one acting first (nil when
// the token carries no `act`).
func clientOf(rawPayload []byte) (string, []Actor, error) {
	var d struct {
		ClientID string          `json:"client_id"`
		Azp      string          `json:"azp"`
		Act      json.RawMessage `json:"act"`
	}
	if err := json.Unmarshal(rawPayload, &d); err != nil {
		return "", nil, fmt.Errorf("%w: client claims", ErrInvalid)
	}
	if present(d.Act) {
		actors, err := actorsOf(d.Act)
		if err != nil {
			return "", nil, err
		}
		return actors[0].Sub, actors, nil
	}
	switch {
	case d.ClientID != "" && d.Azp != "" && d.ClientID != d.Azp:
		return "", nil, fmt.Errorf("%w: client_id and azp disagree", ErrInvalid)
	case d.ClientID != "":
		return d.ClientID, nil, nil
	case d.Azp != "":
		return d.Azp, nil, nil
	}
	return "", nil, fmt.Errorf("%w: the token names no client (client_id, azp or act.sub)", ErrInvalid)
}

// ValidUser reports whether sub could be the human of a `delegation: user`
// token: not empty and within what validUser admits. A binding of a PAMvMCP
// human to a subject (Phase 50) is held to it, so no binding names a subject
// a session could never carry.
func ValidUser(sub string) bool { return sub != "" && validUser(sub) == nil }

// validUser holds a human's subject to what the record can carry: bounded,
// valid UTF-8, no control characters.
func validUser(sub string) error {
	if len(sub) > MaxUserLen {
		return fmt.Errorf("%w: subject longer than %d bytes", ErrInvalid, MaxUserLen)
	}
	if !utf8.ValidString(sub) {
		return fmt.Errorf("%w: subject is not UTF-8", ErrInvalid)
	}
	for _, r := range sub {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: subject holds a control character", ErrInvalid)
		}
	}
	return nil
}

// keyFor returns the issuer's key for kid, fetching the JWKS when the kid is
// unknown or the keys held are older than keyMaxAge (gap G74). The verifier
// lock guards the key maps only and is never held across the network (gap
// G42): one fetch per issuer runs at a time under that issuer's fetchMu.
// Callers with an unknown kid wait for it and look again; callers whose kid is
// held but stale do not wait, and are served the held key. Every attempt,
// failed ones and the first included, opens a window (refreshEvery, or
// retryEmpty while no keys are held) in which nothing is fetched again. The
// key is found before the signature is checked, so this path is reachable
// unauthenticated and must stay cheap.
func (v *Verifier) keyFor(ctx context.Context, st *issuerState, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	k, ok := lookup(st.keys, kid)
	stale := st.client != nil && v.now().Sub(st.fetchedAt) >= st.keyAge()
	v.mu.Unlock()
	if ok && !stale {
		return k, nil
	}
	if st.client == nil { // a file: nothing to refresh
		return nil, unknownKey(st, kid)
	}
	if ok {
		// Known, but fetched longer ago than keyMaxAge (gap G74): one token
		// refreshes the keys, and the others are not held for it; the key
		// PAMvMCP holds serves them meanwhile.
		if !st.fetchMu.TryLock() {
			return k, nil
		}
	} else {
		st.fetchMu.Lock()
	}
	defer st.fetchMu.Unlock()
	v.mu.Lock()
	now := v.now()
	k, ok = lookup(st.keys, kid)
	if ok && now.Sub(st.fetchedAt) < st.keyAge() { // fetched while this caller waited
		v.mu.Unlock()
		return k, nil
	}
	gap := refreshEvery
	if len(st.keys) == 0 {
		gap = retryEmpty
	}
	if !st.lastRefresh.IsZero() && now.Sub(st.lastRefresh) < gap {
		v.mu.Unlock()
		if ok { // the last attempt, a moment ago, failed: keep what was published
			return k, nil
		}
		return nil, unknownKey(st, kid)
	}
	st.lastRefresh = now
	v.mu.Unlock()
	keys, auths, hint, err := fetchJWKS(ctx, st.client, st.cfg.JWKSURL, st.cfg.SPIFFE != nil)
	if err != nil {
		if ok {
			// The issuer's key set cannot be read: the keys it published last
			// stay in force, or an outage of its key set would be an outage of
			// every agent it vouches for. A key set it did publish replaces
			// them whole, even an empty one.
			return k, nil
		}
		return nil, fmt.Errorf("%w: jwks fetch: %v", ErrInvalid, err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	st.keys, st.authorities, st.fetchedAt, st.maxAge = keys, auths, v.now(), hint
	if k, ok := lookup(st.keys, kid); ok {
		return k, nil
	}
	return nil, unknownKey(st, kid)
}

// keyAge is how long the keys held serve before they are read again: what a
// SPIFFE bundle asked for, within bounds, and keyMaxAge otherwise. Called
// with the verifier lock held.
func (st *issuerState) keyAge() time.Duration {
	if st.maxAge > 0 {
		return st.maxAge
	}
	return keyMaxAge
}

// unknownKey is the refusal of a token whose key the issuer does not (or no
// longer) publish; called with the keys as they stand.
func unknownKey(st *issuerState, kid string) error {
	if st.keys != nil && len(st.keys) == 0 {
		return fmt.Errorf("%w: the issuer publishes no key the agent broker can use", ErrInvalid)
	}
	return fmt.Errorf("%w: unknown key id %q", ErrInvalid, kid)
}

// lookup finds the key by kid; a token with no kid matches only a JWKS that
// holds exactly one key, so a missing kid can never pick among several.
func lookup(keys map[string]crypto.PublicKey, kid string) (crypto.PublicKey, bool) {
	if keys == nil {
		return nil, false
	}
	if kid == "" {
		if len(keys) == 1 {
			for _, k := range keys {
				return k, true
			}
		}
		return nil, false
	}
	k, ok := keys[kid]
	return k, ok
}

func verifySignature(alg string, key crypto.PublicKey, input, sig []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: RS256 needs an RSA key", ErrInvalid)
		}
		if pub.N.BitLen() < minRSABits {
			return fmt.Errorf("%w: RSA key under %d bits", ErrInvalid, minRSABits)
		}
		sum := sha256.Sum256(input)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return fmt.Errorf("%w: signature", ErrInvalid)
		}
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return fmt.Errorf("%w: ES256 needs a P-256 key", ErrInvalid)
		}
		if len(sig) != 64 {
			return fmt.Errorf("%w: signature", ErrInvalid)
		}
		// JWS carries R‖S raw (RFC 7518 §3.4); the library verifies DER.
		der, err := asn1.Marshal(ecdsaSignature{R: new(big.Int).SetBytes(sig[:32]), S: new(big.Int).SetBytes(sig[32:])})
		if err != nil {
			return fmt.Errorf("%w: signature", ErrInvalid)
		}
		sum := sha256.Sum256(input)
		if !ecdsa.VerifyASN1(pub, sum[:], der) {
			return fmt.Errorf("%w: signature", ErrInvalid)
		}
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("%w: EdDSA needs an Ed25519 key", ErrInvalid)
		}
		if !ed25519.Verify(pub, input, sig) {
			return fmt.Errorf("%w: signature", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: algorithm %q not accepted", ErrInvalid, alg)
	}
	return nil
}

// ecdsaSignature is the DER shape of an ECDSA signature.
type ecdsaSignature struct {
	R, S *big.Int
}

// audienceContains accepts `aud` as a string or an array of strings (RFC
// 7519 §4.1.3) and requires the configured audience to be among them.
func audienceContains(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

// --- JWKS ---

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	// X5C is a key's certificate chain (RFC 7517 §4.7): what a SPIFFE
	// bundle's `x509-svid` authority is (PAMv2's Phase 19).
	X5C []string `json:"x5c"`
}

func fetchJWKS(ctx context.Context, c *http.Client, rawURL string, bundle bool) (map[string]crypto.PublicKey, []*x509.Certificate, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, 0, fmt.Errorf("jwks: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, nil, 0, err
	}
	if len(body) > maxJWKSBytes {
		return nil, nil, 0, errors.New("jwks: body over 1 MiB")
	}
	return parseJWKS(body, bundle)
}

// parseJWKS turns a JWK Set into public keys by kid. Keys of an unsupported
// type or marked for encryption are skipped. A set that yields nothing usable
// is returned empty, not as an error: published by an issuer, it says that no
// key of the issuer's verifies anything any more (a JWKS file must hold one,
// which New checks).
//
// With bundle set the document is a SPIFFE bundle (Phase 62), which holds the
// trust domain's X.509 authorities beside its JWT ones: only a key whose use
// is `jwt-svid` and that carries a key id is taken, and the second result is
// how long the bundle asks to be served before it is read again
// (`spiffe_refresh_hint`, held to one to five minutes; zero when it names
// none). Without it a `jwt-svid` key is skipped like any key not for
// signatures: a bundle's keys verify nothing for an issuer not declared
// `spiffe:`.
//
// A bundle's `x509-svid` keys are its trust domain's X.509 authorities
// (PAMv2's Phase 19): each one's first `x5c` certificate is returned, for an
// issuer that also takes X.509-SVIDs; a JWK Set that is not a bundle has none.
func parseJWKS(raw []byte, bundle bool) (map[string]crypto.PublicKey, []*x509.Certificate, time.Duration, error) {
	var set struct {
		Keys []jwk           `json:"keys"`
		Hint json.RawMessage `json:"spiffe_refresh_hint"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, nil, 0, fmt.Errorf("jwks: %w", err)
	}
	out := map[string]crypto.PublicKey{}
	var auths []*x509.Certificate
	for _, k := range set.Keys {
		if bundle && k.Use == useX509SVID {
			if len(k.X5C) == 0 {
				continue
			}
			der, err := base64.StdEncoding.DecodeString(k.X5C[0])
			if err != nil {
				return nil, nil, 0, fmt.Errorf("jwks: an x509-svid authority: %w", err)
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, nil, 0, fmt.Errorf("jwks: an x509-svid authority: %w", err)
			}
			auths = append(auths, c)
			continue
		}
		if bundle {
			if k.Use != useJWTSVID || k.Kid == "" {
				continue
			}
		} else if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := publicKey(k)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("jwks: key %q: %w", k.Kid, err)
		}
		if pub == nil {
			continue
		}
		if _, dup := out[k.Kid]; dup {
			return nil, nil, 0, fmt.Errorf("jwks: key id %q listed twice", k.Kid)
		}
		out[k.Kid] = pub
	}
	var hint time.Duration
	if bundle {
		hint = refreshHint(set.Hint)
	}
	return out, auths, hint, nil
}

func publicKey(k jwk) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64(k.E)
		if err != nil {
			return nil, err
		}
		exp := new(big.Int).SetBytes(e)
		if !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31 {
			return nil, errors.New("bad RSA exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
		if pub.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("RSA key under %d bits", minRSABits)
		}
		return pub, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, nil // not ES256 material; skipped
		}
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64(k.Y)
		if err != nil {
			return nil, err
		}
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("bad P-256 coordinates")
		}
		// The uncompressed point form; the parser does the on-curve check.
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, fmt.Errorf("EC point: %w", err)
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, nil
		}
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key length")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, nil
}

func b64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("missing key parameter")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// --- issuers file ---

// LoadIssuers reads the YAML issuers file: `issuers: [{issuer, jwks_url |
// jwks_file, audience, ca_file, scopes, delegation, signin, signals,
// spiffe}]`. Unknown keys and an empty list are refused.
func LoadIssuers(path string) ([]Issuer, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseIssuers(f)
}

// ParseIssuers is LoadIssuers over a reader.
func ParseIssuers(r io.Reader) ([]Issuer, error) {
	var doc struct {
		Issuers []Issuer `yaml:"issuers"`
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("jwtid: issuers file is empty")
		}
		return nil, fmt.Errorf("jwtid: %w", err)
	}
	if len(doc.Issuers) == 0 {
		return nil, errors.New("jwtid: issuers file lists no issuers")
	}
	seen, domains := map[string]bool{}, map[string]bool{}
	for i := range doc.Issuers {
		doc.Issuers[i].Issuer = strings.TrimSpace(doc.Issuers[i].Issuer)
		if err := validate(doc.Issuers[i]); err != nil {
			return nil, err
		}
		if seen[doc.Issuers[i].Issuer] {
			return nil, fmt.Errorf("jwtid: issuer %q listed twice", doc.Issuers[i].Issuer)
		}
		seen[doc.Issuers[i].Issuer] = true
		if sp := doc.Issuers[i].SPIFFE; sp != nil {
			if domains[sp.TrustDomain] {
				return nil, fmt.Errorf("jwtid: the SPIFFE trust domain %q is declared by two issuers", sp.TrustDomain)
			}
			domains[sp.TrustDomain] = true
		}
	}
	return doc.Issuers, nil
}
