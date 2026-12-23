// Package store defines the persistence contract for PAMvMCP: the inventory of
// targets an agent may be brokered to, their vaulted credentials, the agent
// identities and their grants, the humans who administer, approve and audit,
// and the audit trail. The production implementation is PostgreSQL (pgstore,
// Phase 7); memstore backs tests and ephemeral demos.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: already exists")
)

// CredentialAAD is the additional-authenticated-data string that binds a
// vaulted secret to its owning target AND its specific credential row, so a
// ciphertext copied onto another credential (even on the same target) fails to
// decrypt. The API encrypts with it and every tool decrypts with it; both sides
// must call this function. Because it needs the credential's ID, a credential is
// inserted first (to assign the ID) and its secret sealed and stored second.
// Since PAMv2's Phase 8 the format is the server's (internal/store), defined
// once: both halves seal and open the one inventory's secrets, so the two
// spellings must never be able to drift.
func CredentialAAD(targetID, credentialID int64) string {
	return serverstore.CredentialAAD(targetID, credentialID)
}

// SecretAAD is the server's store.SecretAAD for a credential of this program:
// its shared account's AAD when it is attached to one (PAMv2's Phase 18), its
// own otherwise. Every tool that opens a credential asks this.
func SecretAAD(c *Credential) string {
	return serverstore.SecretAAD(&serverstore.Credential{ID: c.ID, TargetID: c.TargetID, SharedAccountID: c.SharedAccountID})
}

// KeyMaterialAAD binds a vault-sealed long-lived key to its name, so one key's
// envelope cannot be swapped in for another's; the server's format (Phase 8).
func KeyMaterialAAD(name string) string { return serverstore.KeyMaterialAAD(name) }

// Target kinds.
const (
	TargetKindSSH      = "ssh"      // a machine reached over SSH by the ssh_exec tool
	TargetKindMCP      = "mcp"      // an upstream MCP server fronted by the gateway (Phase 5)
	TargetKindPostgres = "postgres" // a PostgreSQL database reached by the db_query tool (Phase 10)
	TargetKindHTTP     = "http"     // an HTTP API reached by the http_call tool, inside its allow list (Phase 33)
	TargetKindK8s      = "k8s"      // a Kubernetes API server reached by the k8s_* tools, inside a grant's namespaces (Phase 40)
	TargetKindWinRM    = "winrm"    // a Windows host reached over WinRM/HTTPS by the winrm_exec tool (Phase 41)
	TargetKindMSSQL    = "mssql"    // a SQL Server database reached by the db_query tool (Phase 42)
	TargetKindMySQL    = "mysql"    // a MySQL database reached by the db_query tool (PAMv2's Phase 29)
)

// Target is something privileged an agent may be brokered to. It is never
// reached by the agent directly: a tool executes against it with a credential
// the vault opens just-in-time.
type Target struct {
	ID   int64  `json:"id"`
	Name string `json:"name"` // unique; also the policy's `args.target` value
	Kind string `json:"kind"` // ssh | postgres | mssql | mcp | http | k8s | winrm
	// Host/Port apply to Kind=ssh, Kind=postgres and Kind=mssql; Database to
	// Kind=postgres and Kind=mssql.
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Database string `json:"database,omitempty"`
	// URL applies to Kind=mcp (the upstream server's Streamable HTTP endpoint),
	// Kind=http (the base every http_call path is joined to, Phase 33),
	// Kind=k8s (the API server, https://host[:port], Phase 40) and Kind=winrm
	// (the WS-Management endpoint, https://host:5986/wsman, Phase 41).
	URL string `json:"url,omitempty"`
	// Allow applies to Kind=http: the only requests http_call may make, one
	// "METHOD /path/pattern" per entry (Phase 33). Validated when the target
	// is created; an http target with no entry cannot be created.
	Allow []string `json:"allow,omitempty"`
	// CA applies to Kind=k8s, Kind=winrm and Kind=mssql: the PEM bundle the
	// API server's, the host's or the database server's certificate must chain
	// to (Phases 40, 41, 42); empty trusts the system roots. Public by nature.
	CA        string    `json:"ca,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// DisabledAt, DisabledBy and DisabledReason are set while a human has the
	// target disabled (Phase 46): it is absent for every agent, whatever
	// grants name it, until it is enabled again. Nothing else about the target
	// changes, and nothing of it is deleted.
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	DisabledBy     string     `json:"disabled_by,omitempty"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
	// UserLogin applies to Kind=mcp and Kind=http (Phase 48): the target takes
	// each session user's own OAuth login. Its only credentials are
	// oauth_login rows with a ForUser, a call is served with the connection of
	// the human it is made for, and a call made for nobody, or for someone who
	// has not consented, is refused. Fixed when the target is created.
	UserLogin bool `json:"user_login,omitempty"`
}

// Disabled reports whether a human has stopped the target (Phase 46).
func (t *Target) Disabled() bool { return t != nil && t.DisabledAt != nil }

// Credential kinds.
const (
	CredPassword = "password" // an ssh, postgres, winrm (Phase 41) or mssql (Phase 42) account's password
	CredSSHKey   = "ssh_key"  // OpenSSH PEM private key
	CredBearer   = "bearer"   // Authorization: Bearer <secret> toward an upstream MCP server, an http API or a Kubernetes API server (Phase 40)
	CredHeader   = "header"   // <HeaderName>: <secret> toward an upstream MCP server
	// CredOAuthClient is an OAuth 2.0 client-credentials registration toward an
	// upstream MCP server (Phase 27): the vaulted secret is the client secret,
	// which travels only to TokenURL; the MCP server sees a short-lived access
	// token minted per call and never the secret.
	CredOAuthClient = "oauth_client"
	// CredOAuthLogin is a connection PAMvMCP holds to an upstream as its
	// OAuth client, opened by a human's consent in a browser (Phase 48): the
	// vaulted secret is the refresh token (and the client secret, when the
	// client has one); the upstream sees an access token minted from it per
	// call. It is never created with a secret in a request: an administrator
	// starts a login and the authorization server's callback completes it.
	CredOAuthLogin = "oauth_login"
	// CredSSHCA is an SSH certificate authority for an ssh target (Phase 34):
	// the vaulted secret is the authority's private key, Username the principal
	// every certificate names, PublicKey the line hosts trust. No password or
	// key the host accepts exists anywhere: each call signs its own short-lived
	// certificate.
	CredSSHCA = "ssh_ca"
	// CredEphemeralRole is a postgres administrative login holding CREATEROLE
	// (Phase 35): Username is that role, the vaulted secret its password, and
	// Template the role a login minted per call joins. The statement runs as
	// the minted role, which is dropped after the call; no standing login is
	// used. On an mssql target (Phase 60) Username is a SQL login that may
	// create logins and users, and Template the database role each call's
	// login joins.
	CredEphemeralRole = "ephemeral_role"
	// CredK8sTokenRequest is a minting service account's token on a k8s
	// target (Phase 60): Username names that service account, the vaulted
	// secret is its token, whose only right is to create tokens, and Template
	// is the service account each call runs as, `namespace/name`. Per call a
	// TokenRequest mints that account's token for the API's shortest life;
	// the minting token never reaches a call, and nothing minted is stored.
	CredK8sTokenRequest = "k8s_token_request"
)

// CredKinds is every kind of credential above. The one inventory admits
// exactly these (inventory.credKinds), and the store contract creates one of
// each through every store, the inventory over the server's tables included:
// k8s_token_request was missing from the inventory's own list, and pam-server
// refused to keep one until a real cluster showed it (PAMv2's Phase 15).
var CredKinds = []string{CredPassword, CredSSHKey, CredBearer, CredHeader, CredOAuthClient, CredOAuthLogin,
	CredSSHCA, CredEphemeralRole, CredK8sTokenRequest}

// Credential is a vaulted secret for a target. SecretEnc is the vault token and
// is NEVER serialized: the JSON model cannot carry the ciphertext, let alone the
// plaintext, which exists only inside a tool's Execute.
type Credential struct {
	ID       int64  `json:"id"`
	TargetID int64  `json:"target_id"`
	Username string `json:"username"` // the account (ssh) — empty for bearer/header
	Kind     string `json:"kind"`
	// SharedAccountID is the server's shared account this credential attaches
	// to a target (PAMv2's Phase 18): its secret is the account's, sealed
	// under SecretAAD. nil for a credential of its own.
	SharedAccountID *int64 `json:"shared_account_id,omitempty"`
	// HeaderName applies to Kind=header (e.g. "X-Api-Key").
	HeaderName string `json:"header_name,omitempty"`
	// TokenURL, ClientID and Scope apply to Kind=oauth_client: the token
	// endpoint the client secret is presented to, the public client id and the
	// scope requested (may be empty). None of the three is a secret.
	TokenURL string `json:"token_url,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	// PublicKey applies to Kind=ssh_ca: the authority's public key as an
	// authorized_keys line, the TrustedUserCAKeys entry hosts install. Public
	// by nature; derived from the private key when the row is created.
	PublicKey string `json:"public_key,omitempty"`
	// Template applies to Kind=ephemeral_role: the role whose privileges the
	// per-call login inherits (Phase 35); and to a password on an mssql
	// target: the read-only database user its read_only statements run as
	// (Phase 42). Not a secret.
	Template  string    `json:"template,omitempty"`
	SecretEnc string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	// RotatedAt is when the secret was last changed on the target and the
	// vault updated to match (Phase 36); nil for a secret never rotated, whose
	// age is then counted from CreatedAt.
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	// RevokeURL, Resource, ForUser and ConnectedAt apply to Kind=oauth_login
	// (Phase 48), beside TokenURL, ClientID and Scope. RevokeURL is the
	// authorization server's revocation endpoint ("" when it has none);
	// Resource the identifier every token request names (RFC 8707); ForUser
	// the session user whose consent this is, "" for the one connection every
	// agent of the target shares; ConnectedAt when the consent was completed,
	// nil while the login is pending and the row can open nothing. None is a
	// secret. The column for Resource is oauth_resource.
	RevokeURL string `json:"revoke_url,omitempty"`
	Resource  string `json:"resource,omitempty"`
	ForUser   string `json:"for_user,omitempty"`
	// ForUserIssuer is the issuer whose user ForUser is (gap G61): a person
	// is an (issuer, subject), and the same `sub` from another user issuer is
	// someone else, who never rides this connection. "" for the shared
	// connection, and for a login connected before the issuer was kept, which
	// is read as the one user issuer while exactly one is declared.
	ForUserIssuer string     `json:"for_user_issuer,omitempty"`
	ConnectedAt   *time.Time `json:"connected_at,omitempty"`
	// AuthIssuer, Registration and ScopeChallenge apply to Kind=oauth_login
	// (Phase 56). AuthIssuer is the authorization server the login was made
	// with, as its validated metadata names it: its client is never presented
	// to another server, and the `iss` of the authorization response must be
	// it (RFC 9207). Registration is how the client was obtained: manual (named
	// at the start), metadata (PAMvMCP's Client ID Metadata Document, no
	// secret) or dcr (dynamic registration, the fallback). ScopeChallenge is
	// the scopes an upstream said the login lacks (insufficient_scope), which
	// a step-up login asks for.
	AuthIssuer     string `json:"auth_issuer,omitempty"`
	Registration   string `json:"registration,omitempty"`
	ScopeChallenge string `json:"scope_challenge,omitempty"`
	// ClientAuth applies to Kind=oauth_client (Phase 63): how the client
	// authenticates at TokenURL. "" is its secret in the Authorization
	// header; "private_key_jwt" is an assertion PAMvMCP signs with the client
	// key in custody, addressed to AuthIssuer, and the row then holds no
	// client secret (its SecretEnc seals the empty string).
	ClientAuth string `json:"client_auth,omitempty"`
}

// Connected reports whether an oauth_login credential's consent was completed.
func (c *Credential) Connected() bool { return c != nil && c.ConnectedAt != nil }

// SecretSince is when the credential's current secret came into force: its
// last rotation, or its creation (Phase 36). Reviews judge a secret's age by it.
func (c Credential) SecretSince() time.Time {
	if c.RotatedAt != nil {
		return *c.RotatedAt
	}
	return c.CreatedAt
}

// AgentKey is an AI agent's identity: an opaque bearer stored only as its
// SHA-256. Owner is the accountable human and is mandatory — separation of
// duties (the owner may not approve the agent's own calls) rests on it.
type AgentKey struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`  // unique; the policy's caller.agent
	Owner     string `json:"owner"` // a User.Username
	TokenHash string `json:"-"`
	Disabled  bool   `json:"disabled"`
	// Context (Phase 19): what the agent is for, which client family runs it
	// (policy's caller.agent_kind) and where it lives (caller.environment).
	// Kind and Environment are name-shaped so a rule can match them exactly.
	Purpose     string `json:"purpose,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Environment string `json:"environment,omitempty"`
	// Issuer and Subject bind the agent to a workload identity (Phase 26): a
	// token minted by Issuer whose `sub` is Subject authenticates as this
	// agent. A bound agent holds no static key; TokenHash is the bound sentinel.
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
	// ActorIssuer is the issuer the agent is named at when that is not the
	// issuer of the tokens it arrives in (Phase 62): a token of Issuer, minted
	// for a person, names its actor as Subject at ActorIssuer (`act.iss`).
	// "" for every other binding: the subject is Issuer's own.
	ActorIssuer string `json:"actor_issuer,omitempty"`
	// DPoPRequired makes the agent's credential more than a bearer (Phase
	// 65): every request must carry a proof of possession (RFC 9449) of a
	// private key. For a key agent that key is the one whose thumbprint is
	// DPoPJKT; for an agent bound to an issuer it is the one its token names
	// (cnf.jkt), and DPoPJKT is "".
	DPoPRequired bool   `json:"dpop_required,omitempty"`
	DPoPJKT      string `json:"dpop_jkt,omitempty"`
	// RetiredAt marks a decommissioned agent: the key can never authenticate
	// again, its grants are gone, the row stays for the trail and the name is
	// never reused. Retirement is terminal; Disabled is the reversible stop.
	RetiredAt  *time.Time `json:"retired_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Agent lifecycle states, as Status reports them.
const (
	AgentActive    = "active"
	AgentSuspended = "suspended" // disabled or past expiry; reversible
	AgentRetired   = "retired"   // decommissioned; terminal
)

// Active is the single definition of "this key may still authenticate": not
// retired, not suspended and not past its expiry.
func (k AgentKey) Active(now time.Time) bool {
	return k.Status(now) == AgentActive
}

// Status is the one lifecycle view of a key: retired beats suspended beats
// active, so a retired key that is also disabled or expired reports retired.
func (k AgentKey) Status(now time.Time) string {
	switch {
	case k.RetiredAt != nil:
		return AgentRetired
	case k.Disabled, k.ExpiresAt != nil && !now.Before(*k.ExpiresAt):
		return AgentSuspended
	}
	return AgentActive
}

// MarshalJSON adds the computed status, so every listing and response carries
// the lifecycle view without a second source of truth in the row.
func (k AgentKey) MarshalJSON() ([]byte, error) {
	type plain AgentKey
	return json.Marshal(struct {
		plain
		Status string `json:"status"`
	}{plain(k), k.Status(time.Now())})
}

// RetiredTokenHash is the sentinel a retired key's token_hash holds. The
// column is unique, so it carries the id; a SHA-256 hex can never equal it.
func RetiredTokenHash(id int64) string { return fmt.Sprintf("retired:%d", id) }

// BoundTokenHash is the sentinel a bound agent's token_hash holds (Phase 26):
// the column is UNIQUE and a SHA-256 hex never looks like this, so nothing an
// agent presents can ever resolve to a bound row through the key path.
func BoundTokenHash(id int64) string { return fmt.Sprintf("bound:%d", id) }

// Bound reports whether the agent authenticates by workload identity rather
// than by a static key.
func (k AgentKey) Bound() bool { return k.Issuer != "" }

// TargetGrant is the only path from an agent to a target: it names the agent
// that may be brokered to the target. A target with no grant for an agent is
// invisible to it and unreachable by every tool (zero standing access).
type TargetGrant struct {
	ID       int64  `json:"id"`
	TargetID int64  `json:"target_id"`
	Agent    string `json:"agent"` // AgentKey.Name
	// ExpiresAt bounds a just-in-time grant (Phase 23); nil is a standing grant.
	// GrantedBy names who issued it: an administrator's username, an approver's
	// username, or "policy:<rule id>" when a rule allowed request_access
	// directly. Justification is what the requester said it was for.
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	GrantedBy     string     `json:"granted_by,omitempty"`
	Justification string     `json:"justification,omitempty"`
	// Namespaces applies to a grant on a k8s target (Phase 40): the only
	// namespaces the k8s_* tools may reach through it. The API refuses a k8s
	// grant without one and any other grant with one.
	Namespaces []string   `json:"namespaces,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Live is the single definition of "this grant still counts": no expiry, or an
// expiry still in the future. A grant that is not live is absent for every
// tool and listing, whether or not the sweep has deleted the row yet.
func (g TargetGrant) Live(now time.Time) bool {
	return g.ExpiresAt == nil || now.Before(*g.ExpiresAt)
}

// Covers reports whether the grant names the namespace (Phase 40). A grant
// with no namespaces covers none: there is no wildcard.
func (g TargetGrant) Covers(namespace string) bool {
	return namespace != "" && slices.Contains(g.Namespaces, namespace)
}

// User is a human: an administrator, an approver or an auditor. Groups are the
// approver groups a policy rule may name. The token is stored only as its hash
// and returned once at creation.
type User struct {
	ID        int64    `json:"id"`
	Username  string   `json:"username"`
	Role      string   `json:"role"`
	Groups    []string `json:"groups,omitempty"`
	TokenHash string   `json:"-"`
	// TokenExpiresAt is when the token stops working (PAMv2's Phase 4: the
	// server's PAM_USER_TOKEN_TTL_HOURS); nil never expires.
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// AuditEvent is one row of the primary audit trail: who did what, with enough
// detail to reconstruct it and never a secret.
type AuditEvent struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

// Store is the persistence contract. Every method is safe for concurrent use.
type Store interface {
	TargetStore
	CredentialStore
	AgentKeyStore
	GrantStore
	UserStore
	AuditStore
	ChainStore
	ResumeTokenStore
	ParkedCallStore
	CallOutcomeStore
	CallArgsStore
	UpstreamPinStore
	KeyMaterialStore
	AgentRegistryStore
	SettingStore
	GrantLifecycleStore
	AuditCountStore
	ReviewStore
	AgentBindingStore
	RewrapStore
	DelegationStore
	CallResultStore
	CredentialRotationStore
	ApprovalLinkStore
	AuditStreamStore
	OAuthLoginStore
	UserSubjectStore
	SignInStateStore
	ModernRunStore
	RunStopStore
	SignalStore
	PlanStore
	ActivityStore
	UsageStore
	PendingDropStore
	AcrossStore
	ProofStore
	BackchannelStore
	// Ping reports whether the store can be reached right now (readiness).
	Ping(ctx context.Context) error
	Close() error
}

// TargetStore manages the inventory.
type TargetStore interface {
	// CreateTarget assigns ID and CreatedAt; ErrConflict on a duplicate name.
	CreateTarget(ctx context.Context, t *Target) error
	GetTarget(ctx context.Context, id int64) (*Target, error)
	GetTargetByName(ctx context.Context, name string) (*Target, error)
	ListTargets(ctx context.Context) ([]Target, error)
	// DeleteTarget removes the target and cascades its credentials and grants.
	DeleteTarget(ctx context.Context, id int64) error
	// DisableTarget marks the target disabled (Phase 46) and keeps when, by
	// whom and why. It is conditional on the target not being disabled, so of
	// two humans, or two replicas, disabling it at once exactly one does:
	// ErrConflict for the other, ErrNotFound for an unknown id.
	DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error
	// EnableTarget clears the mark and its three fields; ErrConflict when the
	// target is not disabled, ErrNotFound for an unknown id.
	EnableTarget(ctx context.Context, id int64) error
}

// CredentialStore manages vaulted credentials.
type CredentialStore interface {
	// ReserveCredentialID hands out the next credential id without creating a
	// row, so the caller can seal the secret under CredentialAAD(target, id) and
	// insert it already sealed in one write (hardening: no half-created row).
	ReserveCredentialID(ctx context.Context) (int64, error)
	// CreateCredential inserts the row. With c.ID > 0 (reserved) it is used as
	// is and SecretEnc should already be sealed; with c.ID == 0 an id is
	// assigned and SecretEnc may be set later with SetCredentialSecret.
	CreateCredential(ctx context.Context, c *Credential) error
	SetCredentialSecret(ctx context.Context, id int64, secretEnc string) error
	GetCredential(ctx context.Context, id int64) (*Credential, error)
	// ListCredentials returns the credentials of one target (targetID > 0) or
	// all of them (0), with SecretEnc populated — callers must not serialize it.
	ListCredentials(ctx context.Context, targetID int64) ([]Credential, error)
	DeleteCredential(ctx context.Context, id int64) error
}

// CredentialRotationStore records a secret changed on the target (Phase 36).
type CredentialRotationStore interface {
	// RotateCredentialSecret replaces the sealed secret with newEnc and stamps
	// RotatedAt = at, but only while the row still holds oldEnc: ErrConflict
	// when it does not (a re-wrap, a second rotation, any other writer),
	// ErrNotFound when the row is gone. The compare is what keeps a rotation
	// from overwriting a secret it never verified.
	RotateCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error
}

// AgentKeyStore manages agent identities.
type AgentKeyStore interface {
	CreateAgentKey(ctx context.Context, k *AgentKey) error
	GetAgentKey(ctx context.Context, id int64) (*AgentKey, error)
	GetAgentKeyByName(ctx context.Context, name string) (*AgentKey, error)
	// GetAgentKeyByTokenHash returns the key whatever its state; the verifier
	// applies Active so the rule lives in one place.
	GetAgentKeyByTokenHash(ctx context.Context, hash string) (*AgentKey, error)
	ListAgentKeys(ctx context.Context) ([]AgentKey, error)
	SetAgentKeyDisabled(ctx context.Context, id int64, disabled bool) error
	// SetAgentKeyToken replaces the key's token hash (rotation, G31); grants,
	// owner and expiry are untouched.
	SetAgentKeyToken(ctx context.Context, id int64, tokenHash string) error
	// SetAgentKeyExpiry replaces when the key stops working (nil: never), as
	// a rotation under a ceiling on a key's life does (PAMv2's Phase 11).
	SetAgentKeyExpiry(ctx context.Context, id int64, expiresAt *time.Time) error
	// TouchAgentKey stamps LastUsedAt; best-effort for callers.
	TouchAgentKey(ctx context.Context, id int64, at time.Time) error
	DeleteAgentKey(ctx context.Context, id int64) error
}

// GrantStore manages agent → target grants.
type GrantStore interface {
	// CreateGrant assigns ID; ErrConflict when the (target, agent) pair exists.
	CreateGrant(ctx context.Context, g *TargetGrant) error
	// ListGrants returns one target's grants (targetID > 0) or all (0).
	ListGrants(ctx context.Context, targetID int64) ([]TargetGrant, error)
	DeleteGrant(ctx context.Context, id int64) error
}

// UserStore manages humans.
type UserStore interface {
	CreateUser(ctx context.Context, u *User) error
	GetUserByName(ctx context.Context, username string) (*User, error)
	GetUserByTokenHash(ctx context.Context, hash string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	// SetUserToken replaces the user's token hash and when it expires (nil:
	// never), the rotation of gap G31.
	SetUserToken(ctx context.Context, id int64, tokenHash string, expiresAt *time.Time) error
	DeleteUser(ctx context.Context, id int64) error
	// UpdateUserGroups changes the groups on a person's row (PAMv2's Phase
	// 23), as the server's store does under the same name: change is given
	// the row's groups and answers what they become, and runs while the row
	// is held, so two changes made at once both hold. On PostgreSQL the row
	// is the server's, and a name the change takes away also leaves what the
	// person's last sign-in asserted and their sign-in sessions, which are
	// the server's too: leaving a group ends at the next request. It returns
	// the groups before and after; ErrNotFound if absent.
	UpdateUserGroups(ctx context.Context, id int64, change func(current []string) []string) (before, after []string, err error)
	// EndSessions ends a person's sign-in sessions, which are the server's
	// (PAMv2's Phase 4), as the server does when it rotates their token or
	// deletes them, and says how many it ended. A store without them ends none.
	EndSessions(ctx context.Context, username string) (int, error)
}

// AuditStore is the primary trail.
type AuditStore interface {
	// AppendAudit assigns ID and TS.
	AppendAudit(ctx context.Context, ev *AuditEvent) error
	// ListAudit returns the newest events first, at most limit (clamped to
	// [1, MaxAuditPage]; non-positive means DefaultAuditPage).
	ListAudit(ctx context.Context, limit int) ([]AuditEvent, error)
	// FindAudit returns the primary rows q finds, newest first, as FindChain
	// finds the chain's (PAMv2's Phase 36): of one action, since a moment, of
	// an actor, whose detail holds every fragment. A primary row has no run,
	// so q.SessionID finds nothing.
	FindAudit(ctx context.Context, q ChainQuery) ([]AuditEvent, error)
}

// Audit paging bounds; part of the contract so every implementation agrees,
// and the server's since PAMv2's Phase 8: one trail, one page.
const (
	DefaultAuditPage = serverstore.DefaultAuditPage
	MaxAuditPage     = serverstore.MaxAuditPage
)

// ClampAuditLimit applies the ListAudit limit contract (the server's).
func ClampAuditLimit(limit int) int { return serverstore.ClampAuditLimit(limit) }

// KeyMaterialStore holds vault-sealed long-lived keys under shared custody so
// every replica converges on the same key (the audit chain HMAC key, the
// checkpoint signer seed). Values are vault envelopes, never plaintext.
type KeyMaterialStore interface {
	GetKeyMaterial(ctx context.Context, name string) (string, error)
	// PutKeyMaterial stores value under name only if absent (ErrConflict
	// otherwise), so two replicas racing to generate a key cannot both win.
	PutKeyMaterial(ctx context.Context, name, value string) error
}

// ChainEvent is one row of the agent broker's tamper-evident trail (§2.6 of
// the low-level doc): the chain library's event, since PAMv2's Phase 6 made
// the library one (internal/auditchain).
type ChainEvent = auditchain.Event

// RunSummary is one agent run: every chain event sharing a session id.
type RunSummary struct {
	SessionID string    `json:"session_id"`
	Agent     string    `json:"agent"`
	Owner     string    `json:"owner"`
	Client    string    `json:"client,omitempty"`
	FirstAt   time.Time `json:"first_at"`
	LastAt    time.Time `json:"last_at"`
	Events    int       `json:"events"`
	Executed  int       `json:"executed"`
	Denied    int       `json:"denied"`
	Pending   int       `json:"pending"`
}

// ChainStore persists the broker chain.
type ChainStore interface {
	// AppendChainLinked appends one event whose link is computed from the
	// CURRENT persisted head under a serialization that holds across processes
	// (an advisory lock in pgstore), so two writers cannot fork the chain. link
	// receives the head (nil at genesis) and returns the fully-linked event; the
	// store assigns ID and TS and returns the stored row.
	AppendChainLinked(ctx context.Context, link func(head *ChainEvent) ChainEvent) (ChainEvent, error)
	// ListChain returns events oldest-first; limit <= 0 returns all.
	ListChain(ctx context.Context, limit int) ([]ChainEvent, error)
	// ListChainAfter returns up to limit events with id > afterID, oldest-first:
	// the cursor every paged reader (verification, the API) walks with.
	ListChainAfter(ctx context.Context, afterID int64, limit int) ([]ChainEvent, error)
	// GetChainHead returns the latest event, or nil at genesis.
	GetChainHead(ctx context.Context) (*ChainEvent, error)
	// ListChainBySession returns one run's events oldest-first (Phase 11).
	ListChainBySession(ctx context.Context, sessionID string) ([]ChainEvent, error)
	// ListRuns summarises runs, newest last activity first (session id breaks
	// ties), at most limit; limit <= 0 returns all. Callers clamp.
	ListRuns(ctx context.Context, limit int) ([]RunSummary, error)
	// CountChainActions counts an actor's events with one of the given actions
	// since a moment. The agent budget is enforced from this count, so the number
	// an operator reads and the number the gate enforces are the same number.
	CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
}

// ResumeToken is the single-use ticket an agent spends to collect the result
// of a call a human approved. Only the token's hash (JTI) is stored; Subject is
// the parking agent's identity subject so a stranger holding a leaked token
// spends nothing.
type ResumeToken struct {
	JTI       string     `json:"jti"`
	CallID    string     `json:"call_id"`
	Subject   string     `json:"subject"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
}

// ErrTokenSpent is returned when a resume token was already consumed.
var ErrTokenSpent = errors.New("store: resume token already used")

// ResumeTokenStore persists resume tokens.
type ResumeTokenStore interface {
	CreateResumeToken(ctx context.Context, t *ResumeToken) error
	// PeekResumeToken returns the call a live token refers to without spending
	// it; ErrNotFound for an unknown, expired or foreign-subject token.
	PeekResumeToken(ctx context.Context, jti, subject string, now time.Time) (callID string, err error)
	// ConsumeResumeToken spends a token atomically: exactly one caller ever gets
	// the call id back; later callers get ErrTokenSpent.
	ConsumeResumeToken(ctx context.Context, jti, subject string, now time.Time) (callID string, err error)
	// ExtendResumeToken moves an unspent token's expiry later (never earlier), so
	// a decision taken late in the window leaves the agent time to collect.
	ExtendResumeToken(ctx context.Context, jti string, until time.Time) error
	// SweepResumeTokens drops tokens past their expiry and returns how many (G24).
	SweepResumeTokens(ctx context.Context, now time.Time) (int, error)
}

// UpstreamPin is one upstream MCP tool as it was when an administrator pinned
// it: name, description and input schema, and the hash of the three. A tool
// description is an instruction the agent's model reads, so a change after
// onboarding (the "rug pull") must hide the tool until a human re-pins.
type UpstreamPin struct {
	TargetID    int64           `json:"target_id"`
	ToolName    string          `json:"tool_name"`
	Hash        string          `json:"hash"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"input_schema"`
	PinnedAt    time.Time       `json:"pinned_at"`
	PinnedBy    string          `json:"pinned_by"`
}

// UpstreamPinStore persists pins.
type UpstreamPinStore interface {
	// ReplacePins atomically replaces a target's pin set.
	ReplacePins(ctx context.Context, targetID int64, pins []UpstreamPin) error
	// ListPins returns one target's pins (targetID > 0) or all (0), by tool name.
	ListPins(ctx context.Context, targetID int64) ([]UpstreamPin, error)
	// DeletePin removes one pinned tool (drift hides it everywhere, Phase 14).
	DeletePin(ctx context.Context, targetID int64, toolName string) error
	// PinsVersion is a cheap fingerprint of the whole pin set (count and latest
	// pin time) that changes whenever a pin is added, replaced or removed —
	// including through a target's deletion — so a replica can tell its
	// in-memory tool registry is stale without reading every row.
	PinsVersion(ctx context.Context) (string, error)
}

// ParkedCall is a require_approval call waiting for a human, held in the store
// (Phase 9) so any replica can list, decide, withdraw or sweep it. Args is the
// call's arguments as JSON; nothing here is a credential.
type ParkedCall struct {
	CallID      string          `json:"call_id"`
	Agent       string          `json:"agent"`
	Owner       string          `json:"owner"`
	KeyID       int64           `json:"key_id"`
	Subject     string          `json:"subject"`
	SessionID   string          `json:"session_id,omitempty"`
	Client      string          `json:"client,omitempty"`
	Tool        string          `json:"tool"`
	Args        json.RawMessage `json:"args"`
	RuleID      string          `json:"rule_id,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	Scope       string          `json:"scope,omitempty"`
	Approvers   []string        `json:"approvers"`
	JTI         string          `json:"-"` // the resume token's hash
	RequestedAt time.Time       `json:"requested_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	// ActorChain and Owners are set when a delegated identity parked the call
	// (Phase 31): the agents the authority passed through (`orch>worker`) and
	// every human owning one of them, none of whom may approve it. Owner is the
	// root agent's owner, the human the call is on behalf of.
	ActorChain string   `json:"actor_chain,omitempty"`
	Owners     []string `json:"owners,omitempty"`
	// SessionUser is the human behind the session that parked the call (Phase
	// 47): the `sub` of the token a `delegation: user` issuer minted for the
	// agent; "" for an agent acting on its own. The call keeps it until it is
	// decided: the decision's rows carry it, and that human may not approve it.
	// The column is `for_user`: SESSION_USER is a reserved word in PostgreSQL.
	SessionUser string `json:"session_user,omitempty"`
	// SessionUserIssuer is the issuer whose token named SessionUser (Phase
	// 50), "" when there is no user or the row predates it. With it the
	// decision resolves the PAMvMCP human bound to (issuer, subject), who may
	// not approve the call either.
	SessionUserIssuer string `json:"session_user_issuer,omitempty"`
	// Actors are the actors the session's token passed through before the
	// agent (Phase 62): a JSON list of {sub, iss, sub_profile}, most recent
	// first, "" for none. Not ActorChain, which is PAMvMCP's own delegations:
	// these happened at the issuer, before the token arrived. The rows of the
	// decision carry them; nothing is decided on them.
	Actors string `json:"actors,omitempty"`
	// Proven says the request that parked the call proved possession of the
	// key its credential is bound to (Phase 65): policy, asked again when
	// the call is decided, reads caller.proof as it was.
	Proven bool `json:"proven,omitempty"`
	// Proof is how it was proven (PAMv2's Phase 19): "mtls" for an
	// X.509-SVID; "" reads as "dpop", as every call parked before did.
	Proof string `json:"proof,omitempty"`
	// ToolVersion is the version of the tool the call was asked against
	// (gap G71): an upstream tool's pin hash, "" for a native tool and for a
	// row from before. A tool re-pinned since refuses the decision.
	ToolVersion string `json:"tool_version,omitempty"`
}

// ParkedCallStore persists parked calls. DeleteParkedCall is the claim: the one
// caller that deletes the row is the one that decides it.
type ParkedCallStore interface {
	CreateParkedCall(ctx context.Context, p *ParkedCall) error
	GetParkedCall(ctx context.Context, callID string) (*ParkedCall, error)
	// ListParkedCalls returns live calls oldest-first; expired ones are omitted.
	ListParkedCalls(ctx context.Context, now time.Time) ([]ParkedCall, error)
	// ListExpiredParkedCalls returns calls past their window, for the sweeper.
	ListExpiredParkedCalls(ctx context.Context, now time.Time) ([]ParkedCall, error)
	// DeleteParkedCall removes a call; ErrNotFound when another replica already did.
	DeleteParkedCall(ctx context.Context, callID string) error
	// CountParkedCalls reports live parked calls for one subject ("" = all), for
	// the global and per-agent parked-approval caps.
	CountParkedCalls(ctx context.Context, subject string, now time.Time) (int, error)
}

// CallOutcomeStore holds a decided call's outcome (sealed by the vault) until
// the agent collects it or it expires, so the collection may land on any replica.
type CallOutcomeStore interface {
	PutCallOutcome(ctx context.Context, callID, sealed string, expiresAt time.Time) error
	GetCallOutcome(ctx context.Context, callID string) (string, error)
	DeleteCallOutcome(ctx context.Context, callID string) error
	// SweepCallOutcomes drops expired outcomes and returns how many.
	SweepCallOutcomes(ctx context.Context, now time.Time) (int, error)
}

// CallOutcomeAAD binds a sealed outcome to its call.
func CallOutcomeAAD(callID string) string { return "call-outcome:" + callID }

// CallResultAAD binds a retained result to its call AND the run it belongs to
// (Phase 32), so an envelope copied onto another call, or a row whose
// session_id is rewritten to file it under another run, fails to open.
func CallResultAAD(callID, sessionID string) string {
	return "call-result:" + callID + "/session:" + sessionID
}

// CallResult is one executed call's result exactly as the agent received it —
// after redaction and the result cap — retained for auditors (Phase 32,
// session recording). Sealed is the vault envelope of those bytes under
// CallResultAAD and never leaves the process; SHA256 and Bytes describe the
// same bytes the executed chain row's result_sha256 and result_bytes do.
type CallResult struct {
	CallID    string    `json:"call_id"`
	SessionID string    `json:"session_id"`
	Agent     string    `json:"agent"`
	Tool      string    `json:"tool"`
	SHA256    string    `json:"result_sha256"`
	Bytes     int       `json:"result_bytes"`
	Sealed    string    `json:"-"`
	CreatedAt time.Time `json:"recorded_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Live is the single definition of "this recording may still be read": its
// retention has not run out. A row past it is absent for every reader whether
// or not the sweep has removed it yet.
func (r CallResult) Live(now time.Time) bool { return now.Before(r.ExpiresAt) }

// CallResultStore retains executed calls' results for PAM_RESULT_RETENTION_DAYS
// (Phase 32).
type CallResultStore interface {
	// PutCallResult inserts the row and assigns CreatedAt; ErrConflict when the
	// call already has one (a call executes once, so a second write is a bug or
	// a replay, never an update).
	PutCallResult(ctx context.Context, r *CallResult) error
	// GetCallResult returns a call's row whatever its expiry (callers apply
	// Live); ErrNotFound when none.
	GetCallResult(ctx context.Context, callID string) (*CallResult, error)
	// SweepCallResults deletes every row whose expiry is at or before now in one
	// statement and returns how many went, so two replicas sweeping at once
	// never both count a row.
	SweepCallResults(ctx context.Context, now time.Time) (int, error)
}

// CallArgsStore keeps the FULL arguments of every brokered call, keyed by the
// SHA-256 of their canonical JSON (Phase 13, gap G1). The chain row carries the
// hash, so a reviewer reading a 160-rune prefix in the detail can fetch and
// verify the whole thing; identical argument sets share one row.
type CallArgsStore interface {
	// PutCallArgs stores args under hash; storing the same hash again is a no-op.
	PutCallArgs(ctx context.Context, hash string, args json.RawMessage) error
	GetCallArgs(ctx context.Context, hash string) (json.RawMessage, error)
}

// AgentRegistryStore is the agent registry's lifecycle slice (Phase 19):
// context, accountability transfer and retirement.
type AgentRegistryStore interface {
	// UpdateAgentKeyContext replaces purpose, kind and environment.
	UpdateAgentKeyContext(ctx context.Context, id int64, purpose, kind, environment string) error
	// SetAgentKeyOwner transfers accountability; four-eyes follows the new owner.
	SetAgentKeyOwner(ctx context.Context, id int64, owner string) error
	// RetireAgentKey decommissions the key atomically: retired_at set, disabled,
	// the token hash replaced by RetiredTokenHash (nothing can present it) and
	// every grant naming the agent deleted. It returns how many grants went.
	// An already retired key is ErrConflict; an unknown id ErrNotFound.
	RetireAgentKey(ctx context.Context, id int64, at time.Time) (grantsRemoved int, err error)
}

// SettingStore holds small cluster-wide operational flags as key/value rows
// (Phase 22). The kill switch lives here so every replica reads one truth
// instead of each holding its own.
type SettingStore interface {
	// GetSetting returns the value under key, or ErrNotFound when unset.
	GetSetting(ctx context.Context, key string) (string, error)
	// PutSetting creates or replaces the value under key.
	PutSetting(ctx context.Context, key, value string) error
	// SwapSetting writes value only when the key currently holds old (absent
	// when old is ""), else ErrConflict: a compare-and-swap for state that two
	// replicas may change at once, such as the signer lineage (gap G43).
	SwapSetting(ctx context.Context, key, old, value string) error
}

// GrantLifecycleStore is the time-bound side of grants (Phase 23): use stamps,
// expiry sweeps and the release of one agent's grant on one target.
type GrantLifecycleStore interface {
	// TouchGrant records a use; ErrNotFound for an unknown id.
	TouchGrant(ctx context.Context, id int64, at time.Time) error
	// SweepExpiredGrants deletes every grant whose expiry is at or before now
	// and returns the rows it deleted, so the caller can audit each one.
	SweepExpiredGrants(ctx context.Context, now time.Time) ([]TargetGrant, error)
	// DeleteGrantFor removes the (target, agent) grant; ErrNotFound when none.
	DeleteGrantFor(ctx context.Context, targetID int64, agent string) error
}

// AuditCountStore counts primary-trail rows by actor over a window (Phase 24):
// the twin of ChainStore.CountChainActions for the api layer's refusals, which
// the risk score reads by actor so no point is inferred from detail text.
type AuditCountStore interface {
	CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
}

// AuditStreamStore reads the primary trail forward, for the SIEM export
// (Phase 39): a reader that keeps a cursor (the last id it shipped) asks for
// what came after it, oldest first.
type AuditStreamStore interface {
	// ListAuditAfter returns the rows whose id is above after, oldest first,
	// at most limit (clamped as ListAudit's). It never returns a row past one
	// that may still be committing: ids are drawn before a row commits, so a
	// row can become visible after a higher one has. A store that writes rows
	// one at a time under a lock has no such window; one that does not stops
	// before a gap in the ids until the row above the gap is AuditSettle old,
	// after which the gap is taken to be an id no row will ever use. A cursor
	// moved to the last row returned therefore skips no row that commits
	// within AuditSettle of drawing its id.
	ListAuditAfter(ctx context.Context, after int64, limit int) ([]AuditEvent, error)
	// AuditBacklog counts the rows above after, at most max (a non-positive
	// max counts nothing), and returns the highest id the trail holds (0 when
	// it is empty).
	AuditBacklog(ctx context.Context, after int64, max int) (rows int, head int64, err error)
}

// AuditSettle is how long a gap in the trail's ids is waited on before the
// forward reader passes it (AuditStreamStore).
const AuditSettle = 10 * time.Second

// Certification is a reviewer's decision to keep a finding as it is (Phase
// 25): the finding of that kind on that subject id is hidden until Until, then
// it comes back. One row per (kind, subject id); a second decision replaces it.
type Certification struct {
	Kind      string    `json:"kind"`
	SubjectID int64     `json:"subject_id"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	Until     time.Time `json:"until"`
	Note      string    `json:"note,omitempty"`
}

// ReviewStore keeps certifications. Findings themselves are never stored:
// they are computed from the inventory on every read.
type ReviewStore interface {
	// PutCertification creates or replaces the row for (Kind, SubjectID).
	PutCertification(ctx context.Context, c *Certification) error
	// ListCertifications returns the rows still in force at now, by kind then id.
	ListCertifications(ctx context.Context, now time.Time) ([]Certification, error)
}

// AgentBindingStore resolves a workload identity to its agent (Phase 26).
type AgentBindingStore interface {
	// GetAgentKeyByBinding returns the live (not retired) agent bound to the
	// (issuer, actor issuer, subject) triple, or ErrNotFound; actorIssuer is
	// "" for a subject of the issuer's own (Phase 62), and a binding with one
	// never answers for a lookup without it, nor the reverse. Disabled and
	// expired rows are returned; the verifier decides, as for hashes.
	// CreateAgentKey fills the bound sentinel into TokenHash when Issuer is
	// set and refuses a second live binding of the same triple with
	// ErrConflict.
	GetAgentKeyByBinding(ctx context.Context, issuer, actorIssuer, subject string) (*AgentKey, error)
}

// Vault-token kinds a RewrapItem can carry: the places the store holds a vault
// envelope (Phase 29; retained results since Phase 32). The AAD each was sealed
// under is CredentialAAD, KeyMaterialAAD, CallOutcomeAAD and CallResultAAD
// respectively; the re-wrap tool derives it from the item, never from a string
// typed twice.
const (
	RewrapCredential  = "credential"
	RewrapKeyMaterial = "key_material"
	RewrapCallOutcome = "call_outcome"
	RewrapCallResult  = "call_result"
)

// RewrapItem is one vault token the store holds, with the identifiers the
// AAD is derived from.
type RewrapItem struct {
	Kind      string
	Name      string // key_material
	TargetID  int64  // credential
	ID        int64  // credential
	CallID    string // call_outcome, call_result
	SessionID string // call_result
	Token     string // the vault envelope as stored
}

// RewrapStore walks every vault token the store holds so a PAM_MASTER_KEY
// rotation can re-seal them (Phase 29). fn receives each token and returns the
// one to store; returning the same token means "unchanged" and writes nothing.
// The walk is all-or-nothing: memstore applies the replacements only after
// every call succeeded, pgstore runs the whole walk in one transaction, so an
// error from fn leaves every token exactly as it was and no mixed state can be
// committed. Tokens that are empty are skipped.
type RewrapStore interface {
	Rewrap(ctx context.Context, fn func(item RewrapItem) (string, error)) error
	// VaultTokens visits the same tokens read-only: no transaction, no row
	// locks, nothing written, so the start-up vault check never blocks a live
	// replica (gap G48). An error from fn stops the walk and is returned.
	VaultTokens(ctx context.Context, fn func(item RewrapItem) error) error
}
