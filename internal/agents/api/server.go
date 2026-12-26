// Package api is PAMvMCP's HTTP surface: the administration REST API humans
// use (targets, credentials, agents, grants, users, audit), the authz
// middleware that gates every route on a capability, and — from Phase 2 — the
// MCP front door agents speak to. Every sensitive action appends an audit event
// with the acting principal.
package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/mssqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/netguard"
	"github.com/morandeirachema/pamv2/internal/agents/oauthcc"
	"github.com/morandeirachema/pamv2/internal/agents/oauthlogin"
	"github.com/morandeirachema/pamv2/internal/agents/siem"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/web"
	"github.com/morandeirachema/pamv2/internal/agents/winrmexec"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/ratelimit"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// maxBodyBytes bounds every request body the API decodes.
const maxBodyBytes = 1 << 20

// Options are the knobs main passes in.
type Options struct {
	// Version is reported by /healthz.
	Version string
	// Agents verifies agent bearers and Broker runs their calls. Both set turns
	// the MCP front door on; the api registers its tools into Broker.Registry().
	Agents agentid.Verifier
	// AgentCerts verifies an agent's X.509-SVID presented as its TLS client
	// certificate (PAMv2's Phase 19), for a request that carries no
	// Authorization; nil takes none.
	AgentCerts func(ctx context.Context, chain []*x509.Certificate) (*agentid.Identity, error)
	// ClientCertHeader names the header a TLS-terminating proxy forwards a
	// client certificate in; read only from a TCP peer in ClientCertProxies,
	// the proxy whose handshake proved the key.
	ClientCertHeader  string
	ClientCertProxies []netip.Prefix
	Broker            *broker.Broker
	// Issuers returns the trusted token issuers for bound agents (Phase 26);
	// nil, or a nil result, when PAM_AGENT_ISSUERS_FILE is unset. The registry
	// binds an agent only to an issuer PAMvMCP is configured to trust.
	Issuers func() *jwtid.Verifier
	// OAuthResource is this MCP server's OAuth 2.1 resource identifier (Phase
	// 28, PAM_OAUTH_RESOURCE). Set, the front door publishes RFC 9728 metadata,
	// names it in every 401 challenge, and gates scoped tokens by method; the
	// verifier behind Issuers must then also RequireAudience it. Empty leaves
	// every earlier behaviour untouched. OAuthAuthorizationServers overrides
	// the advertised issuers (default: every configured issuer).
	OAuthResource string
	// MCPURL is the agent listener's MCP endpoint as agents reach it: what a
	// proof of possession is held to when no resource identifier is
	// configured (gap G78).
	MCPURL                    string
	OAuthAuthorizationServers []string
	// SplitMCP serves /mcp only through MCPHandler (a second listener) so the
	// agent surface can sit on a different network from administration.
	SplitMCP bool
	// Guard is the command deny list consulted before any command reaches a
	// target; nil blocks nothing.
	Guard *cmdguard.Guard
	// AllowGuard, when set, is the command allow-list (the server's
	// PAM_COMMAND_ALLOW_FILE, PAMv2's Phase 10): a command it does not hold is
	// refused after the deny list, by cmdguard.Check, as on the server's
	// proxies. Nil leaves every path deny-only.
	AllowGuard *cmdguard.Guard
	// AgentKeyMaxDays is the ceiling on an agent key's life
	// (PAM_AGENT_KEY_MAX_DAYS, PAMv2's Phase 11); 0 sets none.
	AgentKeyMaxDays int
	// DeletedKeepDays is how long a target or credential deleted here is kept
	// by the server's store, where it is restored (PAMv2's Phase 37); 0, the
	// default, makes a deletion final.
	DeletedKeepDays int
	// RiskEngine is the one risk engine (PAMv2's Phase 13): pam-server's
	// analytics, configured as the server's; nil is its defaults.
	RiskEngine *analytics.Engine
	// RiskEvents reads the record one agent's risk is scored from, its own
	// rows from since on: in pam-server the one trail. Nil reads this
	// program's own trail and chain (its tests).
	RiskEvents func(ctx context.Context, agent string, since time.Time) ([]serverstore.AuditEvent, error)
	// ServerInsights is what the administration MCP reads of the server
	// (PAMv2's Phase 13): the one engine's findings and who holds the most
	// privilege, read-only. pam-server gives it; nil, the two tools answer
	// that they are pam-server's.
	ServerInsights ServerInsights
	// ServerGroups changes a person's groups through the server's one way
	// (PAMv2's Phase 23, the review of 2026-12-16): in pam-server it ends a
	// session through a target the change takes out of reach, which this
	// program cannot see, and records the change. nil writes the row here.
	ServerGroups func(ctx context.Context, actor string, id int64, change func(current []string) []string) (before, after []string, err error)
	// SSH configures the ssh_exec connector (timeout, host-key pinning, cap).
	SSH sshexec.Config
	// DB configures the db_query connector (timeout, row cap, sslmode).
	DB dbexec.Config
	// MSSQL configures db_query's SQL Server leg (Phase 42): the same bounds
	// as DB and the TLS posture; each target's CA is its own.
	MSSQL mssqlexec.Config
	// MySQL configures db_query's MySQL leg (PAMv2's Phase 29), with the same
	// bounds.
	MySQL mysqlexec.Config
	// MySQLAccounts is the server's record of the MySQL accounts made per
	// session and per call (PAMv2's Phase 34), which pam-server sweeps: an
	// ephemeral_role credential on a mysql target makes an account for each
	// db_query call, recorded there before it is made. Nil makes none, and
	// such a call is refused.
	MySQLAccounts serverstore.MySQLAccountStore
	// Upstream configures how the gateway reaches upstream MCP servers.
	Upstream mcp.ClientConfig
	// NetGuard decides which addresses a URL named by an upstream or by its
	// authorization server may reach (Phase 63, PAM_OAUTH_PRIVATE_HOSTS). nil
	// is a guard with no host listed: such a URL reaches a private address
	// only on the target's own network.
	NetGuard *netguard.Guard
	// HTTP configures the http_call connector (Phase 33): timeout, response
	// bound, and the upstream TLS roots and plaintext switch.
	HTTP httpexec.Config
	// RatePerMin bounds brokered calls per agent per minute, counted from the
	// chain so it holds across replicas (0 = off).
	RatePerMin int
	// AuthFailures throttles FAILED authentications per client address on both
	// surfaces; nil = off. TrustedProxyHops says which X-Forwarded-For entry is
	// the client when PAMvMCP sits behind proxies you control.
	AuthFailures     *ratelimit.Limiter
	TrustedProxyHops int
	// DeviceHeader names the header a trusted proxy sets to the client
	// certificate's fingerprint; with it, a person whose row binds a device
	// is refused from any other (PAMv2's Phase 4). Empty checks no device.
	DeviceHeader string
	// ServerDoor is the server's own door for an agent onto its inventory,
	// given when pam-server runs this program in its process (PAMv2's Phase
	// 5): ssh_exec and winrm_exec hand it a target this program does not
	// hold. Nil reaches this program's inventory only.
	ServerDoor ServerDoor
	// CertificateStill is the server's check that a request presents the
	// client certificate a person signed in with, still good (PAMv2's Phase
	// 19). A person signed in so is refused at this console without it.
	CertificateStill func(r *http.Request, sha256 string) error
	// UserTokenTTL is how long a person's token works from when it is issued
	// or rotated here: the server's PAM_USER_TOKEN_TTL_HOURS (PAMv2's Phase
	// 4). Zero never expires.
	UserTokenTTL time.Duration
	// BudgetPerDay caps executed + collected calls per agent per rolling day
	// (0 = off), counted from the chain.
	BudgetPerDay int
	// JITMaxMinutes caps one request_access grant (Phase 23); 0 = the default
	// of 480.
	JITMaxMinutes int
	// DelegationMaxMinutes caps one delegated bearer (Phase 31); 0 = the
	// default of 60.
	DelegationMaxMinutes int
	// Alerts receives security events; nil drops them.
	Alerts alert.Notifier
	// SessionKey signs MCP session ids so every replica accepts the ids the
	// others mint (Phase 14). main derives it from the chain key under custody.
	SessionKey []byte
	// RiskWindow is the rolling window the per-agent risk score is counted over
	// (Phase 24; 0 = 24h). RiskSuspendAt is the score at or above which an agent
	// is suspended automatically after a denial, refusal or redaction (0 = off).
	RiskWindow    time.Duration
	RiskSuspendAt int
	// ReviewIdle is the access-review period (Phase 25): an agent or grant
	// unused for longer is a finding, and a certification hides a finding for
	// this long (0 = 30 days). ReviewCredAge is the age past which a credential
	// is a finding (0 = 90 days).
	ReviewIdle    time.Duration
	ReviewCredAge time.Duration
	// UsageLearning is how long an agent's first uses of tools on targets
	// are its baseline rather than a signal (Phase 59): from its creation,
	// or from when usage began to be kept (0 = 7 days).
	UsageLearning time.Duration
	// RotateAfter is the rotation period for passwords PAMvMCP can rotate on
	// their targets (Phase 36): a password on an ssh or postgres target whose
	// secret is older is the review finding credential_unrotated, and revoking
	// that finding rotates it (0 = off). RotateSSHCommand is the command that
	// changes an ssh account's password, reading `user:password` on its
	// standard input (empty = chpasswd).
	RotateAfter      time.Duration
	RotateSSHCommand string
	// AdminMCP serves /admin/mcp on the administration mux: a read-only MCP
	// surface for humans' own assistants, under their own token (Phase 30).
	// Needs the MCP front door (sessions and the broker's read paths).
	AdminMCP bool
	// AllowedOrigins are the browser origins, normalized
	// (mcp.NormalizeOrigin), whose pages may speak to /mcp and /admin/mcp
	// (Phase 55); a request with any other Origin header is refused with 403.
	AllowedOrigins []string
	// ResultRetention keeps every executed call's result, as the agent got it,
	// vault-sealed for auditors this long (Phase 32, session recording);
	// 0 retains nothing.
	ResultRetention time.Duration
	// K8sDiscovery lists the cluster's labelled agent workloads and binds one
	// to a new agent in a call (Phase 37); nil answers 404 on both routes.
	K8sDiscovery *Discovery
	// K8sTools bounds the k8s_* tools' requests to a k8s target's API server
	// (Phase 40): a timeout per request and the bytes read of one answer.
	// Zero values take the client's defaults.
	K8sTools k8s.ToolConfig
	// WinRM configures the winrm_exec connector (Phase 41): the timeout of one
	// call and the output kept. Each target's endpoint and CA are its own.
	WinRM winrmexec.Config
	// ApprovalLinks mints one signed, single-use decision link per human a
	// parked call's rule names and serves /api/approvals/{id}/decide (Phase 38).
	// PublicURL is the administration listener's address as those humans reach
	// it; ApprovalLinkKey signs the links (main derives it from the chain key
	// under custody). AlertCards puts the parked call itself on its alert for a
	// Slack or Teams card even without links.
	ApprovalLinks   bool
	PublicURL       string
	ApprovalLinkKey []byte
	// OAuthStateKey signs the state of an OAuth login toward an upstream and
	// derives its PKCE verifier (Phase 48; main derives it from the chain key
	// under custody, with its own label, so the replica that receives a
	// callback verifies a state any replica minted). Logins need it and
	// PublicURL, the address the authorization server sends the browser back
	// to; without them a start is refused.
	OAuthStateKey []byte
	AlertCards    bool
	// SIEM is the trail's export to a SIEM (Phase 39), which main runs on its
	// own goroutine; the api only reads its state for GET /api/siem/status.
	// nil answers that the export is off.
	SIEM *siem.Exporter
	// Signers, when set, is the signer lineage the broker's chain signs under,
	// kept by the caller: in pam-server the one trail's, which the server's
	// head follows too (PAMv2's Phase 6). Unset, the api keeps its own.
	Signers *auditchain.Signers
	// ChainBefore, when set, is the chain this program kept until its trail
	// joined the one trail (PAMv2's Phase 6, step 3b): verified beside it, by
	// GET /api/audit/verify and in an evidence pack.
	ChainBefore *auditchain.Chain
}

// Server holds the wired dependencies and the route table.
type Server struct {
	store    store.Store
	vault    *vault.Vault
	resolver *auth.Resolver
	opts     Options
	log      *slog.Logger
	mux      *http.ServeMux
	mcpMux   *http.ServeMux
	sessions *mcp.Sessions
	// agents is Options.Agents with delegated bearers in front (Phase 31):
	// what the front door verifies with.
	agents agentid.Verifier
	// pinsVersion is the store's pin fingerprint this replica's registry reflects.
	pinsVersion atomic.Value // string
	syncMu      sync.Mutex
	// guard is the deny list in force, swappable at runtime (gap G27).
	guard atomic.Pointer[cmdguard.Guard]
	// kill caches the cluster-wide kill switch for at most a second (Phase 22).
	kill killCache
	// minter mints and caches short-lived upstream tokens for oauth_client
	// credentials (Phase 27); the static client secret never reaches the MCP server.
	minter *oauthcc.Minter
	// scopeAudit throttles the insufficient-scope trail rows per agent (Phase 28).
	scopeAudit scopeAuditStamps
	// signers keeps the chain signing with the seed the lineage names (Phase
	// 29; auditchain.Signers since PAMv2's Phase 6).
	signers *auditchain.Signers
	// adminRate remembers when a throttled assistant was last told (Phase 30).
	adminRate adminRateMemo
	// linkMemo throttles approval.link_refused rows per address (Phase 38).
	linkMemo linkRefusalMemo
	// finder discovers and registers with an upstream's authorization server;
	// loginLock serialises the refreshes of one login on this replica;
	// loginMemo throttles oauth.login_refused rows per address (Phase 48).
	finder    *oauthlogin.Finder
	loginLock loginLocks
	loginMemo loginRefusalMemo
	// signinMemo throttles signin.refused rows per address (Phase 52).
	signinMemo linkRefusalMemo
	// pdpMemo throttles the alert that the external decision point gives no
	// answer (Phase 68).
	pdpMemo linkRefusalMemo
	// bcProviders keeps the discovery documents of the issuers that offer
	// backchannel authentication (Phase 67).
	bcProviders providerCache
	// signalMemo throttles signal.refused rows per address (Phase 57).
	signalMemo linkRefusalMemo
	// proofMemo throttles auth.dpop_refused rows per agent (Phase 65).
	proofMemo linkRefusalMemo
	// clientKey caches the keys PAMvMCP signs client assertions with (Phase 56).
	clientKey clientKeyCache
}

// New wires the REST API over a store, a vault and a human-key resolver. It
// fails rather than start with a narrowed toolset: a replica that cannot read
// its pinned upstream tools would silently answer "unknown tool" (gap G15).
func New(st store.Store, v *vault.Vault, resolver *auth.Resolver, opts Options) (*Server, error) {
	s := &Server{store: st, vault: v, resolver: resolver, opts: opts, log: logging.Component("api"), mux: http.NewServeMux(), mcpMux: http.NewServeMux()}
	if s.opts.Upstream.Eras == nil {
		// Which era each upstream speaks, found out once per origin (Phase 55).
		s.opts.Upstream.Eras = mcp.NewEras()
	}
	if opts.Guard != nil {
		s.guard.Store(opts.Guard)
	}
	// The URLs a login's servers name are fetched behind a guard (Phase 63).
	oauthCfg := oauthcc.Config{Timeout: opts.Upstream.Timeout, CA: opts.Upstream.CA, AllowHTTP: opts.Upstream.AllowHTTP, Guard: opts.NetGuard}
	s.minter, s.finder = oauthcc.New(oauthCfg), oauthlogin.New(oauthCfg)
	s.routes()
	s.registryRoutes()
	s.discoveryRoutes()
	s.killRoutes()
	s.targetStopRoutes()
	s.userSubjectRoutes()
	s.signinRoutes() // Phase 52: a binding proven by signing in
	s.oauthLoginRoutes()
	s.clientKeyRoutes() // Phase 56: the client metadata document, its keys
	s.siemRoutes()
	if opts.AdminMCP && !s.mcpEnabled() {
		return nil, errors.New("api: Options.AdminMCP needs the MCP front door (Agents and Broker)")
	}
	if opts.ApprovalLinks && (!s.mcpEnabled() || opts.PublicURL == "" || len(opts.ApprovalLinkKey) < 16) {
		return nil, errors.New("api: Options.ApprovalLinks needs the MCP front door, PublicURL and an ApprovalLinkKey of at least 16 bytes")
	}
	if s.mcpEnabled() {
		if len(opts.SessionKey) < 16 {
			return nil, errors.New("api: Options.SessionKey must be at least 16 bytes when the MCP front door is on")
		}
		s.sessions = mcp.NewSessions(opts.SessionKey, 24*time.Hour)
		// A bearer the delegate tool minted is verified against the store on
		// every request (Phase 31); everything else goes to the configured
		// verifier as before.
		s.agents = agentid.WithDelegations(opts.Agents, agentid.NewDelegationVerifier(st))
		s.registerTools(opts.Broker.Registry())
		opts.Broker.WithArgsStore(st)
		opts.Broker.WithRevalidator(s.revalidateAgent)
		opts.Broker.WithOnRedacted(s.onRedacted)
		opts.Broker.WithKillSwitch(s.killSwitchEngaged)
		opts.Broker.WithProvenApprovers(s.approversMustBeProven) // Phase 52
		opts.Broker.WithRunStop(s.runStopped)                    // Phase 57
		opts.Broker.WithPlans(st)                                // Phase 58
		opts.Broker.WithOnUsed(s.onUsed)                         // Phase 59: what each agent uses
		opts.Broker.WithAcross(st)                               // Phase 64: policy across calls
		opts.Broker.WithOnPolicyEvent(s.onPolicyEvent)
		if opts.ResultRetention > 0 {
			opts.Broker.WithOnExecuted(s.recordResult) // Phase 32: session recording
		}
		s.approvalRoutes()
		s.approvalLinkRoutes() // Phase 38: decision links, administration mux only
		s.delegationRoutes()
		s.upstreamRoutes()
		if s.signers = opts.Signers; s.signers == nil {
			s.signers = s.newSigners(opts.Broker.Chain())
		}
		s.auditRoutes()
		s.signerRoutes()
		s.evidenceRoutes() // Phase 43: evidence packs
		s.runStopRoutes()  // Phase 57: a stop for one run
		s.signalRoutes()   // Phase 57: the Shared Signals receiver
		s.activityRoutes() // Phase 59: what each agent uses
		if err := s.syncUpstreamTools(context.Background()); err != nil {
			return nil, fmt.Errorf("api: loading pinned upstream tools: %w", err)
		}
		target := s.mux
		if opts.SplitMCP {
			target = s.mcpMux
		}
		s.mcpRoutes(target)
		s.oauthRoutes(target)
		s.adminMCPRoutes(s.mux) // Phase 30: the administration mux only, never the agent listener
	}
	return s, nil
}

func (s *Server) mcpEnabled() bool { return s.opts.Agents != nil && s.opts.Broker != nil }

// SetGuard swaps the command deny list in force (gap G27).
func (s *Server) SetGuard(g *cmdguard.Guard) { s.guard.Store(g) }

// Guard returns the deny list in force (nil blocks nothing).
func (s *Server) Guard() *cmdguard.Guard { return s.guard.Load() }

// Handler returns the administration handler (and /mcp unless SplitMCP).
func (s *Server) Handler() http.Handler { return s.logRequests(uninterrupted(s.mux)) }

// MCPHandler returns the agent front door alone, for a separate listener.
func (s *Server) MCPHandler() http.Handler { return s.logRequests(uninterrupted(s.mcpMux)) }

// requestCeiling bounds a request its client can no longer interrupt: the
// broker's execution ceiling (ten minutes) and room for the record-keeping
// around it. Longer work bounds itself (an execution, a rotation).
const requestCeiling = 15 * time.Minute

// uninterrupted detaches every request that changes something from its
// client's connection (gap G50). net/http cancels a request's context when the
// client hangs up, and a store refuses a call whose context is done, so a
// handler that acts and then records (a tool call and its trail row, a kill and
// its withdrawals, a credential and its audit row or its rollback) would stop
// between the two at a moment the client chooses. A POST, PATCH or DELETE
// therefore runs to its end once admitted; the broker holds the same rule on
// its own for whoever calls it (broker.Settled). Reads stay cancellable:
// abandoning one loses nothing.
func uninterrupted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), requestCeiling)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// routes is the whole route table, in one place so a reader (and a reviewer)
// can see every door and the capability behind it.
func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.healthz)
	m.HandleFunc("GET /readyz", s.readyz)
	// The console: administration listener only, never the agent front door.
	m.Handle("GET /{$}", web.Handler())
	m.Handle("GET /console", web.Handler())

	m.Handle("GET /api/me", s.authz(auth.CapReadInventory, s.me))

	m.Handle("GET /api/targets", s.authz(auth.CapReadInventory, s.listTargets))
	m.Handle("POST /api/targets", s.authz(auth.CapManageTargets, s.createTarget))
	m.Handle("GET /api/targets/{id}", s.authz(auth.CapReadInventory, s.getTarget))
	// POST /api/targets/{id}/pin and GET /api/targets/{id}/tools: upstreamRoutes (MCP on).
	m.Handle("DELETE /api/targets/{id}", s.authz(auth.CapManageTargets, s.deleteTarget))

	m.Handle("GET /api/targets/{id}/credentials", s.authz(auth.CapReadInventory, s.listCredentials))
	m.Handle("POST /api/targets/{id}/credentials", s.authz(auth.CapManageCredentials, s.createCredential))
	m.Handle("DELETE /api/credentials/{id}", s.authz(auth.CapManageCredentials, s.deleteCredential))
	// Rotation on the target (Phase 36): password credentials on ssh and postgres.
	m.Handle("POST /api/credentials/{id}/rotate", s.authz(auth.CapManageCredentials, s.rotateCredentialHandler))

	m.Handle("GET /api/targets/{id}/grants", s.authz(auth.CapReadInventory, s.listGrants))
	m.Handle("POST /api/targets/{id}/grants", s.authz(auth.CapManageAgents, s.createGrant))
	m.Handle("DELETE /api/grants/{id}", s.authz(auth.CapManageAgents, s.deleteGrant))

	m.Handle("GET /api/agents", s.authz(auth.CapManageAgents, s.listAgents))
	m.Handle("POST /api/agents", s.authz(auth.CapManageAgents, s.createAgent))
	m.Handle("POST /api/agents/{id}/disable", s.authz(auth.CapManageAgents, s.setAgentDisabled(true)))
	m.Handle("POST /api/agents/{id}/enable", s.authz(auth.CapManageAgents, s.setAgentDisabled(false)))
	m.Handle("POST /api/agents/{id}/rotate", s.authz(auth.CapManageAgents, s.rotateAgent))
	m.Handle("DELETE /api/agents/{id}", s.authz(auth.CapManageAgents, s.deleteAgent))

	m.Handle("GET /api/users", s.authz(auth.CapManageUsers, s.listUsers))
	m.Handle("POST /api/users", s.authz(auth.CapManageUsers, s.createUser))
	m.Handle("POST /api/users/{id}/rotate", s.authz(auth.CapManageUsers, s.rotateUser))
	m.Handle("DELETE /api/users/{id}", s.authz(auth.CapManageUsers, s.deleteUser))
	m.Handle("PUT /api/users/{id}/groups", s.authz(auth.CapManageUsers, s.setUserGroups)) // PAMv2's Phase 23

	m.Handle("GET /api/audit", s.authz(auth.CapReadAudit, s.listAudit))
	// Policy rehearsal (Phase 20): evaluate one would-be call, replay the record.
	s.policyRoutes(m)
	// Risk signals (Phase 24): every agent's score, one agent's signals.
	s.riskRoutes(m)
	s.reviewRoutes(m)
	s.postureRoutes(m) // Phase 43
}

// --- middleware ---

type principalKey struct{}

// principalFrom returns the authenticated principal set by authz.
func principalFrom(ctx context.Context) *auth.Principal {
	p, _ := ctx.Value(principalKey{}).(*auth.Principal)
	return p
}

// authz resolves the human key (X-API-Key, or Authorization: Bearer), checks the
// capability and sets the principal on the context. A missing or bad key is
// 401 with no detail; a known principal lacking the capability is 403 and the
// denial is audited under their real name.
func (s *Server) authz(cap auth.Capability, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.opts.AuthFailures.Exceeded(ip) {
			writeError(w, http.StatusTooManyRequests, "too many failed authentications; slow down")
			return
		}
		key := r.Header.Get("X-API-Key")
		if key == "" {
			if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
				key = strings.TrimSpace(h[7:])
			}
		}
		p, err := s.resolver.Resolve(r.Context(), key)
		if err != nil {
			s.opts.AuthFailures.Allow(ip) // counts the failure (gap G5)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !s.passesSourceGates(w, r, p, ip) {
			return
		}
		if !p.Can(cap) {
			s.audit(r.Context(), p.Name, "auth.denied", fmt.Sprintf("capability:%s method:%s path:%s", cap, r.Method, r.URL.Path))
			writeError(w, http.StatusForbidden, "forbidden: requires "+cap.String())
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// passesSourceGates holds a person to the networks and the device their row
// allows, as the server's API does (PAMv2's Phase 4): an IP allowlist, and a
// device binding when DeviceHeader is set. A refusal is 403, audited under
// the person's name. The bootstrap key has no row and passes.
func (s *Server) passesSourceGates(w http.ResponseWriter, r *http.Request, p *auth.Principal, ip string) bool {
	reason, msg := "", ""
	switch {
	case p.CertSHA256 != "" && (s.opts.CertificateStill == nil || s.opts.CertificateStill(r, p.CertSHA256) != nil):
		// A sign-in by client certificate holds while that certificate is
		// presented, still good, at every request (PAMv2's Phase 19).
		reason, msg = "certificate-not-good", "the certificate this sign-in was made with is not presented, or is no longer good"
	case !auth.IPAllowed(p.IPAllowlist, ip):
		reason, msg = "source-ip-not-allowed", "your account may not connect from this network"
	case s.opts.DeviceHeader != "" && p.DeviceFingerprint != "" && r.Header.Get(s.opts.DeviceHeader) != p.DeviceFingerprint:
		reason, msg = "device-not-trusted", "this device is not enrolled for your account"
	default:
		return true
	}
	s.audit(r.Context(), p.Name, "auth.denied", fmt.Sprintf("reason:%s method:%s path:%s", reason, r.Method, r.URL.Path))
	writeError(w, http.StatusForbidden, msg)
	return false
}

// clientIP is the address the failed-authentication limiter and the source
// gates key on: ratelimit.ClientIP over TrustedProxyHops, the server's rule
// too (PAMv2's Phase 8).
func (s *Server) clientIP(r *http.Request) string {
	return ratelimit.ClientIP(r, s.opts.TrustedProxyHops)
}

// logRequests writes one operational log line per request. Never the body,
// never a header value: secrets travel in both.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// --- audit ---

// audit appends a best-effort audit event; a failure is logged, never hidden.
func (s *Server) audit(ctx context.Context, actor, action, detail string) {
	if err := s.store.AppendAudit(ctx, &store.AuditEvent{Actor: actor, Action: action, Detail: detail + sessionUserField(ctx, actor)}); err != nil {
		s.log.Error("audit append failed", "action", action, "err", err)
	}
}

// mustAudit appends an audit event and returns the error, for paths where an
// unrecorded action must not stand (credential and agent lifecycle).
func (s *Server) mustAudit(ctx context.Context, actor, action, detail string) error {
	return s.store.AppendAudit(ctx, &store.AuditEvent{Actor: actor, Action: action, Detail: detail + sessionUserField(ctx, actor)})
}

type agentKey struct{}

// withAgent marks a front-door request's context with the identity it was
// authenticated as, so every trail row written under that agent while the
// request is served can say which human the session is for (Phase 47).
func withAgent(ctx context.Context, id *agentid.Identity) context.Context {
	return context.WithValue(ctx, agentKey{}, id)
}

// sessionUserField is the ` user:"…"` of a trail row written under an agent
// for a human (Phase 47): the row's actor is the agent the request was
// authenticated as, or the agent whose call is executing (a parked call runs
// on its approver's request). Rows under anyone else, and every row of an
// agent acting on its own, get nothing. It is appended here, once, so no
// row a tool writes during a call can forget it.
func sessionUserField(ctx context.Context, actor string) string {
	id, _ := ctx.Value(agentKey{}).(*agentid.Identity)
	if id == nil {
		id = broker.IdentityOf(ctx)
	}
	if id == nil || id.AgentName != actor {
		return ""
	}
	return broker.UserField(id)
}

// --- JSON helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// decodeJSON reads a bounded body into v, refusing unknown fields so a typo in a
// request (e.g. "secrett") is an error and not a silently ignored field.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if dec.More() {
		return errors.New("invalid JSON body: trailing data")
	}
	_, _ = io.Copy(io.Discard, r.Body)
	return nil
}

// pathID parses the {id} path value.
func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// storeStatus maps store sentinels to HTTP statuses.
func storeStatus(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.opts.Version})
}

// readyz is liveness plus the store: a replica whose database is gone must
// leave the Service rather than answer 503 to agents (gap G14).
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "store unreachable", "version": s.opts.Version})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "version": s.opts.Version})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	out := map[string]any{
		"name": p.Name, "role": p.Role, "groups": p.Groups, "capabilities": p.Role.Capabilities(),
		// The bootstrap key is nobody's: the console offers it no screen of a
		// person's own, such as their API tokens (PAMv2's Phase 11).
		"bootstrap": p.Bootstrap,
	}
	// A human with a user row can prove who they are at an issuer that
	// declares sign-in (Phase 52), and is shown the subjects they are bound
	// to and how; the bootstrap key is nobody and is shown neither.
	if !p.Bootstrap {
		if s.opts.Issuers != nil {
			if all := s.opts.Issuers().SignInIssuers(); len(all) > 0 {
				out["signin_issuers"] = all
			}
		}
		if u, err := s.store.GetUserByName(r.Context(), p.Name); err == nil {
			if all, err := s.store.ListUserSubjects(r.Context()); err == nil {
				mine := []subjectView{}
				for _, b := range all {
					if b.UserID == u.ID {
						mine = append(mine, viewOfSubject(b))
					}
				}
				out["subjects"] = mine
			}
			// And the logins of their own on targets that take each user's
			// own (Phase 53), which they may end.
			if creds, err := s.myLogins(r.Context(), u.ID); err == nil {
				logins := []map[string]any{}
				for _, c := range creds {
					target := ""
					if t, err := s.store.GetTarget(r.Context(), c.TargetID); err == nil {
						target = t.Name
					}
					logins = append(logins, map[string]any{"id": c.ID, "target": target, "target_id": c.TargetID, "connected": c.Connected(),
						"issuer": c.ForUserIssuer, "subject": c.ForUser, "scope": c.Scope})
				}
				out["logins"] = logins
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ServerInsights is the server's answer to the administration MCP's findings
// and privilege_ranking tools (PAMv2's Phase 13): internal/api's Insights.
type ServerInsights interface {
	Findings(ctx context.Context, q url.Values) (any, error)
	Ranking(ctx context.Context, limit int) (any, error)
}
