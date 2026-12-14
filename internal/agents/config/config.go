// Package config loads the server configuration from PAM_* environment
// variables (12-factor). Parsing is strict and fails loud: a garbage value on a
// security toggle is an error, never a silent default, and cross-field
// constraints (TLS all-or-nothing, a policy file when the MCP front door is on)
// are validated before anything listens.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/fips"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/morandeirachema/pamv2/internal/agents/authzen"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/netguard"
	serverconfig "github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Config is the flat, fully-parsed runtime configuration. The table of every
// variable, default and meaning lives in docs/ARCHITECTURE-LOW-LEVEL.md §4.
// The two PAM_API_KEY_MODE values (Phase 29): the bootstrap key mints the
// first administrator and then stops working, or it stays one.
const (
	APIKeyModeBootstrap = "bootstrap"
	APIKeyModeAlways    = "always"
)

type Config struct {
	// ListenAddr serves the administration REST API and the console, and — when
	// MCPAddr is empty — the MCP front door too.
	ListenAddr string
	// MCPAddr, when set, moves the MCP front door (the surface AI agents speak
	// to) onto its own listener so it can sit on a different network from the
	// administration surface. "off" disables the front door entirely (an
	// administration-only instance). Empty serves it on ListenAddr.
	MCPAddr string
	// DatabaseURL is a postgres:// URL, or "memory" for the in-memory store
	// (demo and tests; nothing survives a restart).
	DatabaseURL string
	// DatabaseSchema (PAM_DATABASE_SCHEMA) is the PostgreSQL schema every table
	// lives in, created if it is missing, so the agent broker can share the
	// server's database (PAMv2's Phase 3). Empty: "broker" (pgstore.DefaultSchema).
	// Never public, where the tables both programs share go.
	DatabaseSchema string
	// MasterKey is PAM_MASTER_KEY (from `pam-server -genkey`): the key of the
	// local KEK, and the key the v1: tokens this program sealed before PAMv2's
	// Phase 2 open under.
	MasterKey string
	// KEK selects the vault's Key Encryption Key with the server's settings:
	// PAM_KEK_PROVIDER (local, the default; vault-transit; aws-kms; pkcs11) and
	// the PAM_KEK_* variables of the provider chosen.
	KEK vault.KEKOptions
	// APIKey is the bootstrap administrator key presented as X-API-Key.
	APIKey string
	// APIKeyMode says when the bootstrap key is accepted (PAM_API_KEY_MODE,
	// Phase 29): "bootstrap" (default) only while no administrator user exists,
	// "always" as a permanent administrator.
	APIKeyMode string
	// PolicyFile is the YAML broker policy (rules over tool + arguments +
	// caller). Required unless the MCP front door is off: an agent surface with
	// no policy would be deny-everything, which is honest but useless, so it is
	// refused at startup where the operator will see it.
	PolicyFile string
	// CommandDenyFile is an optional file of regular expressions (one per line,
	// '#' comments) refused before any command reaches a target.
	CommandDenyFile string
	// RedactFile is an optional file of extra result-redaction patterns (one Go
	// regular expression per line, an optional `name=` prefix, '#' comments)
	// added to the built-in set, which always applies (Phase 21).
	RedactFile string
	// AgentIssuersFile is an optional YAML file of trusted token issuers
	// (`issuers: [{issuer, jwks_url | jwks_file, audience, ca_file}]`); when
	// set, an agent may be bound to an issuer and subject instead of holding a
	// static key (Phase 26).
	AgentIssuersFile string
	// OAuthResource is the OAuth 2.1 resource identifier of the MCP front door
	// (PAM_OAUTH_RESOURCE, Phase 28): set, the front door publishes RFC 9728
	// metadata, names it in every challenge, requires it in every token's
	// `aud`, and gates scoped tokens by method. Empty leaves all of that off.
	OAuthResource string
	// MCPURL is the agent listener's MCP endpoint as agents reach it
	// (PAM_MCP_URL, for example https://pam.example.com/mcp): the address a
	// proof of possession is held to when PAM_OAUTH_RESOURCE is not set (gap
	// G78). Without either, a proof is taken only on a loopback address.
	MCPURL string
	// OAuthAuthorizationServers overrides the advertised authorization servers
	// (PAM_OAUTH_AUTHORIZATION_SERVERS, comma-separated); empty advertises every
	// configured issuer.
	OAuthAuthorizationServers []string

	LogLevel  string
	LogFormat string

	// TLSCert/TLSKey enable HTTPS on both listeners when both are set.
	TLSCert string
	TLSKey  string
	// RequireHTTPS refuses to start over plaintext when TLS is not configured.
	RequireHTTPS bool

	// AuditHMACKey (base64, 32 bytes) keys the tamper-evident audit chain. When
	// empty a key is generated once and held under custody in the store, sealed
	// by the vault, so every restart converges on the same chain key.
	AuditHMACKey string

	// ApprovalTTL bounds how long a parked (require_approval) call stays
	// decidable and its resume token spendable.
	ApprovalTTL time.Duration
	// MaxArgBytes caps a tool call's serialized arguments (0 = no cap).
	MaxArgBytes int
	// MaxResultBytes caps the bytes of a result returned to an agent
	// (0 = no cap); the transcript keeps the full output.
	MaxResultBytes int
	// AgentRatePerMin limits brokered calls per agent per minute (0 = off),
	// counted from the audit chain so it holds across replicas. It bounds a
	// burst; AgentBudgetPerDay bounds a total. Default 120.
	AgentRatePerMin int
	// AuthRatePerMin limits FAILED authentications per client address per minute
	// on both surfaces (0 = off). Default 30. Successful requests are free.
	AuthRatePerMin int
	// TrustedProxyHops is how many reverse-proxy hops in front of PAMvMCP are
	// yours: 0 keys the auth limiter on the TCP peer; N takes the client address
	// from the Nth-from-last X-Forwarded-For entry.
	TrustedProxyHops int
	// DeviceHeader names the HTTP header a trusted reverse proxy sets to the
	// client certificate's fingerprint (PAM_DEVICE_HEADER, the server's
	// setting): a person whose row binds a device is refused from any other
	// (PAMv2's Phase 4). Empty checks no device, as in the server.
	// ClientCertHeader names the header a TLS-terminating proxy forwards an
	// agent's X.509-SVID in (PAM_CLIENT_CERT_HEADER, PAMv2's Phase 19), read
	// only from a TCP peer in ClientCertProxies (PAM_CLIENT_CERT_PROXIES).
	ClientCertHeader  string
	ClientCertProxies string
	DeviceHeader      string
	// UserTokenTTL is how long a person's token works from when this program
	// issues or rotates it (PAM_USER_TOKEN_TTL_HOURS, the server's setting,
	// PAMv2's Phase 4); zero never expires.
	UserTokenTTL time.Duration
	// ApprovalGrace is how long after a human decision the agent may still
	// collect the outcome, even if the approval window itself has lapsed.
	ApprovalGrace time.Duration
	// ConfigReload is how often the policy file and the deny list are checked
	// for changes and reloaded (0 = never; then a change needs a restart).
	ConfigReload time.Duration
	// AgentBudgetPerDay caps the executed + collected calls one agent may make
	// in a rolling 24 hours (0 = off), counted from the audit chain so the
	// number an operator reads is the number the gate enforces. Denials and
	// failures do not consume it.
	AgentBudgetPerDay int
	// AgentKeyMaxDays is the longest an agent key may live
	// (PAM_AGENT_KEY_MAX_DAYS, PAMv2's Phase 11): a key asked for beyond it,
	// or for ever, is refused, and a rotation brings a longer-lived key within
	// it. 0 (the default) sets no ceiling.
	AgentKeyMaxDays int
	// RiskWindowH is the rolling window, in hours, the per-agent risk score is
	// counted over (Phase 24; 1…720, default 24). RiskSuspendAt is the score at
	// or above which an agent is suspended automatically (0 = off).
	RiskWindowH   int
	RiskSuspendAt int
	// ReviewIdleDays is the access-review period (Phase 25; 1…3650, default
	// 30): an agent or grant unused for longer is a finding, and certifying a
	// finding hides it for this long. ReviewCredDays is the age past which a
	// credential is a finding (1…3650, default 90).
	ReviewIdleDays int
	ReviewCredDays int
	// AgentIdleNoticeDays and AgentIdleDisableDays are the lifecycle of an
	// unused agent (Phase 59, as Entra's): past the first an alert says it
	// is idle, once (0…3650, default 60, 0 = off); past the second it is
	// disabled (0…3650, default 0 = off; 90 is the usual choice), which must
	// come after the notice when both are set.
	AgentIdleNoticeDays  int
	AgentIdleDisableDays int
	// RotateAfterDays is the rotation period, in days, for passwords PAMvMCP
	// can rotate on their targets (Phase 36; 0…3650, default 0 = off): an older
	// one is the review finding credential_unrotated. RotateSSHCommand is the
	// command that changes an ssh account's password, reading `user:password`
	// on its standard input (default chpasswd; e.g. `sudo -n chpasswd`).
	RotateAfterDays  int
	RotateSSHCommand string
	// ResultRetentionDays keeps every executed call's result, as the agent
	// received it, vault-sealed for auditors this many days (Phase 32, session
	// recording; 0…3650, default 0 = off).
	ResultRetentionDays int
	// AlertWebhookURL, when set, receives a JSON POST for every security event:
	// a parked call, a denial, a blocked command, a drifted upstream tool, an
	// agent hitting a limit. Best-effort, never blocks the action.
	AlertWebhookURL string
	// AlertWebhookSecret signs each delivery (X-PAMvMCP-Signature: sha256=…) so
	// the receiver can verify origin. Strongly recommended with a URL.
	AlertWebhookSecret string
	// AlertFormat is the shape of each delivery (Phase 38): json (default, the
	// event as it has always been), slack (Block Kit) or teams (an Adaptive
	// Card in the Workflows webhook envelope).
	AlertFormat string
	// ApprovalLinks puts one signed, single-use decision link per approver on a
	// parked call's alert (Phase 38; off by default). PublicURL is the
	// administration listener's address as approvers reach it, which the links
	// are built on: https, or http only on a loopback host. It is also where
	// an upstream's authorization server sends a browser back to after an
	// OAuth login (Phase 48), so it may be set with links off.
	ApprovalLinks bool
	PublicURL     string

	// SSHKnownHosts pins target host keys (OpenSSH known_hosts). Empty trusts
	// any upstream key and is logged loudly at startup.
	SSHKnownHosts string
	// SSHTimeout bounds one brokered SSH dial + command.
	SSHTimeout time.Duration
	// SSHCertTTL is how long a per-call SSH user certificate is valid (Phase
	// 34; 30 s to 1 h, default 2 min). SSHCertSource, when set, is written into
	// every certificate as its source-address option: comma-separated
	// addresses or CIDRs, normalised without spaces.
	SSHCertTTL    time.Duration
	SSHCertSource string

	// DBTimeout bounds one brokered database connect + statement.
	DBTimeout time.Duration
	// DBMaxRows caps the rows one db_query returns.
	DBMaxRows int
	// JITMaxMin caps the minutes one request_access grant may ask for.
	JITMaxMin int
	// DelegationMaxMin caps the minutes one delegated bearer lives (Phase 31).
	DelegationMaxMin int
	// DBSSLMode is the sslmode toward postgres targets: require (default),
	// verify-full, verify-ca, or disable (lab only).
	DBSSLMode string
	// MSSQLTLS is the TLS posture toward mssql targets (Phase 42): verify
	// (default: the certificate against the target's CA or the system roots),
	// strict (TDS 8.0, verified) or require (encrypted, unverified). There is
	// no plaintext posture.
	MSSQLTLS string
	// UpstreamTimeout bounds one brokered call to an upstream MCP server.
	UpstreamTimeout time.Duration
	// UpstreamCA is a PEM bundle to verify upstream MCP servers' TLS certificates
	// with instead of the system roots.
	UpstreamCA string
	// UpstreamAllowHTTP permits plaintext http:// upstream MCP servers. Off by
	// default: the credential PAMvMCP injects would travel in the clear.
	UpstreamAllowHTTP bool
	// HTTPTimeout bounds one http_call request, connect to last byte, and
	// HTTPMaxBytes the response body read from an http target (Phase 33). The
	// TLS roots and the plaintext switch are the upstream gateway's.
	HTTPTimeout  time.Duration
	HTTPMaxBytes int
	// K8sToolTimeout bounds one request of a k8s_* tool to a k8s target's API
	// server, and K8sToolMaxBytes one answer: a JSON document over it is an
	// error, a log tail is cut at it (Phase 40).
	K8sToolTimeout  time.Duration
	K8sToolMaxBytes int
	// WinRMTimeout bounds one winrm_exec call: the shell, the command and its
	// output (Phase 41).
	WinRMTimeout time.Duration
	// AdminMCP serves a read-only MCP surface for humans' own assistants at
	// /admin/mcp on the administration listener (Phase 30). Off by default.
	AdminMCP bool
	// MCPAllowedOrigins are the browser origins whose pages may speak to the
	// MCP front door and /admin/mcp (Phase 55), each scheme://host[:port]. A
	// request that carries an Origin header not listed is refused with 403,
	// as every revision of the protocol requires against DNS rebinding; an
	// agent sends none. Empty lists none.
	MCPAllowedOrigins []string
	// OAuthPrivateHosts are the hosts on a private network that a URL named by
	// an upstream or by its authorization server may reach (Phase 63): each a
	// DNS name or an IP address, no scheme, port, path or wildcard. Such a
	// URL otherwise reaches a private address only on the target's own
	// network, and never a loopback or link-local one it does not share.
	// Empty lists none.
	OAuthPrivateHosts []string
	// K8sDiscovery turns the Kubernetes discovery connector on (Phase 37):
	// "off" (default), "in-cluster" (the pod's own service account), or the
	// https URL of an API server read with K8sCAFile and K8sTokenFile (an
	// instance outside the cluster). K8sIssuer is the cluster's
	// service-account token issuer, which must be one of the agent issuers;
	// K8sNamespaces the namespaces to scan (empty = every namespace).
	K8sDiscovery  string
	K8sIssuer     string
	K8sNamespaces []string
	K8sCAFile     string
	K8sTokenFile  string
	// SIEM streaming (Phase 39; off unless a sink is set). SIEMURL is an
	// HTTPS collector that receives each batch as NDJSON OCSF, with an
	// optional bearer read from SIEMTokenFile per batch and an optional
	// SIEMSecret signing each body; SIEMSyslog is a receiver for RFC 5424
	// over TLS ("tls://host:port"). One sink at a time. SIEMCA verifies
	// either; SIEMBatch, SIEMInterval and SIEMTimeout pace the export;
	// SIEMLagAlert alerts siem.lagging past that many waiting rows (0 = off).
	SIEMURL       string
	SIEMSyslog    string
	SIEMTokenFile string
	SIEMSecret    string
	SIEMCA        string
	SIEMBatch     int
	SIEMInterval  time.Duration
	SIEMTimeout   time.Duration
	SIEMLagAlert  int
	// An external decision point (Phase 68; off unless AuthZENURL is set):
	// an AuthZEN policy decision point every call policy does not deny is
	// put to as well, both having to permit. AuthZENTokenFile holds the
	// bearer PAMvMCP presents, read for every question; AuthZENCA verifies
	// the decision point's certificate; AuthZENTimeout bounds one question;
	// AuthZENSendArgs puts the call's arguments in it.
	AuthZENURL       string
	AuthZENTokenFile string
	AuthZENCA        string
	AuthZENTimeout   time.Duration
	AuthZENSendArgs  bool
}

// SIEMOn reports whether the trail is streamed to a SIEM.
func (c *Config) SIEMOn() bool { return c.SIEMURL != "" || c.SIEMSyslog != "" }

// K8sDiscoveryOn reports whether the Kubernetes discovery connector is on.
func (c *Config) K8sDiscoveryOn() bool { return c.K8sDiscovery != "off" }

// Load reads and validates the environment.
func Load() (*Config, error) {
	var errs []error
	cfg := &Config{
		ListenAddr:         envOr("PAM_LISTEN_ADDR", ":8080"),
		MCPAddr:            strings.TrimSpace(os.Getenv("PAM_MCP_ADDR")),
		DatabaseURL:        strings.TrimSpace(os.Getenv("PAM_DATABASE_URL")),
		DatabaseSchema:     strings.TrimSpace(os.Getenv("PAM_DATABASE_SCHEMA")),
		MasterKey:          strings.TrimSpace(os.Getenv("PAM_MASTER_KEY")),
		KEK:                kekOptions(),
		APIKey:             strings.TrimSpace(os.Getenv("PAM_API_KEY")),
		APIKeyMode:         strings.ToLower(envOr("PAM_API_KEY_MODE", APIKeyModeBootstrap)),
		PolicyFile:         strings.TrimSpace(os.Getenv("PAM_POLICY_FILE")),
		CommandDenyFile:    strings.TrimSpace(os.Getenv("PAM_COMMAND_DENY_FILE")),
		RedactFile:         strings.TrimSpace(os.Getenv("PAM_REDACT_FILE")),
		AgentIssuersFile:   strings.TrimSpace(os.Getenv("PAM_AGENT_ISSUERS_FILE")),
		OAuthResource:      strings.TrimSpace(os.Getenv("PAM_OAUTH_RESOURCE")),
		MCPURL:             strings.TrimSpace(os.Getenv("PAM_MCP_URL")),
		LogLevel:           envOr("PAM_LOG_LEVEL", "info"),
		LogFormat:          envOr("PAM_LOG_FORMAT", "json"),
		TLSCert:            strings.TrimSpace(os.Getenv("PAM_TLS_CERT")),
		TLSKey:             strings.TrimSpace(os.Getenv("PAM_TLS_KEY")),
		AuditHMACKey:       strings.TrimSpace(os.Getenv("PAM_AUDIT_HMAC_KEY")),
		SSHKnownHosts:      strings.TrimSpace(os.Getenv("PAM_SSH_KNOWN_HOSTS")),
		UpstreamCA:         strings.TrimSpace(os.Getenv("PAM_UPSTREAM_CA")),
		DBSSLMode:          envOr("PAM_DB_SSLMODE", "require"),
		MSSQLTLS:           envOr("PAM_MSSQL_TLS", "verify"),
		AlertWebhookURL:    strings.TrimSpace(os.Getenv("PAM_ALERT_WEBHOOK_URL")),
		AlertWebhookSecret: strings.TrimSpace(os.Getenv("PAM_ALERT_WEBHOOK_SECRET")),
		AlertFormat:        strings.ToLower(envOr("PAM_ALERT_FORMAT", "json")),
		PublicURL:          strings.TrimSpace(os.Getenv("PAM_PUBLIC_URL")),
		RotateSSHCommand:   envOr("PAM_ROTATE_SSH_COMMAND", "chpasswd"),
		K8sDiscovery:       envOr("PAM_K8S_DISCOVERY", "off"),
		K8sIssuer:          strings.TrimSpace(os.Getenv("PAM_K8S_ISSUER")),
		K8sCAFile:          strings.TrimSpace(os.Getenv("PAM_K8S_CA_FILE")),
		K8sTokenFile:       strings.TrimSpace(os.Getenv("PAM_K8S_TOKEN_FILE")),
		SIEMURL:            strings.TrimSpace(os.Getenv("PAM_SIEM_URL")),
		SIEMSyslog:         strings.TrimSpace(os.Getenv("PAM_SIEM_SYSLOG")),
		SIEMTokenFile:      strings.TrimSpace(os.Getenv("PAM_SIEM_TOKEN_FILE")),
		SIEMSecret:         strings.TrimSpace(os.Getenv("PAM_SIEM_SECRET")),
		SIEMCA:             strings.TrimSpace(os.Getenv("PAM_SIEM_CA")),
		AuthZENURL:         strings.TrimSpace(os.Getenv("PAM_AUTHZEN_URL")),
		AuthZENTokenFile:   strings.TrimSpace(os.Getenv("PAM_AUTHZEN_TOKEN_FILE")),
		AuthZENCA:          strings.TrimSpace(os.Getenv("PAM_AUTHZEN_CA")),
	}
	// Bounded in milliseconds before the multiplication: every call waits
	// for the decision point, so the bound is a call's added latency.
	if ms := intEnv("PAM_AUTHZEN_TIMEOUT_MS", int(authzen.DefaultTimeout/time.Millisecond), &errs); ms >= 100 && ms <= 30000 {
		cfg.AuthZENTimeout = time.Duration(ms) * time.Millisecond
	}
	cfg.AuthZENSendArgs = boolEnv("PAM_AUTHZEN_SEND_ARGS", false, &errs)
	cfg.SIEMBatch = intEnv("PAM_SIEM_BATCH", 500, &errs)
	cfg.SIEMLagAlert = intEnv("PAM_SIEM_LAG_ALERT", 10000, &errs)
	// Bounded in seconds before the multiplication, as for http_call.
	if secs := intEnv("PAM_SIEM_INTERVAL_SEC", 10, &errs); secs >= 1 && secs <= 3600 {
		cfg.SIEMInterval = time.Duration(secs) * time.Second
	}
	if secs := intEnv("PAM_SIEM_TIMEOUT_SEC", 30, &errs); secs >= 1 && secs <= 300 {
		cfg.SIEMTimeout = time.Duration(secs) * time.Second
	}
	cfg.K8sNamespaces = listEnv("PAM_K8S_NAMESPACES")
	cfg.MCPAllowedOrigins = listEnv("PAM_MCP_ALLOWED_ORIGINS")
	cfg.OAuthPrivateHosts = listEnv("PAM_OAUTH_PRIVATE_HOSTS")
	cfg.OAuthAuthorizationServers = listEnv("PAM_OAUTH_AUTHORIZATION_SERVERS")
	cfg.RequireHTTPS = boolEnv("PAM_REQUIRE_HTTPS", false, &errs)
	cfg.UpstreamAllowHTTP = boolEnv("PAM_UPSTREAM_ALLOW_HTTP", false, &errs)
	cfg.AdminMCP = boolEnv("PAM_ADMIN_MCP", false, &errs)
	cfg.ApprovalLinks = boolEnv("PAM_APPROVAL_LINKS", false, &errs)
	cfg.ApprovalTTL = time.Duration(intEnv("PAM_APPROVAL_TTL_MIN", 15, &errs)) * time.Minute
	cfg.MaxArgBytes = intEnv("PAM_MAX_ARG_BYTES", 16*1024, &errs)
	cfg.MaxResultBytes = intEnv("PAM_MAX_RESULT_BYTES", 64*1024, &errs)
	cfg.AgentRatePerMin = intEnv("PAM_AGENT_RATE_PER_MIN", 120, &errs)
	cfg.AuthRatePerMin = intEnv("PAM_AUTH_RATE_PER_MIN", 30, &errs)
	cfg.TrustedProxyHops = intEnv("PAM_TRUSTED_PROXY_HOPS", 0, &errs)
	cfg.DeviceHeader = strings.TrimSpace(os.Getenv("PAM_DEVICE_HEADER"))
	cfg.ClientCertHeader = strings.TrimSpace(os.Getenv("PAM_CLIENT_CERT_HEADER"))
	cfg.ClientCertProxies = strings.TrimSpace(os.Getenv("PAM_CLIENT_CERT_PROXIES"))
	cfg.UserTokenTTL = time.Duration(intEnv("PAM_USER_TOKEN_TTL_HOURS", 0, &errs)) * time.Hour
	cfg.ApprovalGrace = time.Duration(intEnv("PAM_APPROVAL_GRACE_MIN", 5, &errs)) * time.Minute
	cfg.ConfigReload = time.Duration(intEnv("PAM_CONFIG_RELOAD_SEC", 30, &errs)) * time.Second
	cfg.AgentBudgetPerDay = intEnv("PAM_AGENT_BUDGET_PER_DAY", 0, &errs)
	cfg.AgentKeyMaxDays = intEnv("PAM_AGENT_KEY_MAX_DAYS", 0, &errs)
	cfg.RiskWindowH = intEnv("PAM_RISK_WINDOW_H", 24, &errs)
	cfg.RiskSuspendAt = intEnv("PAM_RISK_SUSPEND_AT", 0, &errs)
	cfg.ReviewIdleDays = intEnv("PAM_REVIEW_IDLE_DAYS", 30, &errs)
	cfg.ReviewCredDays = intEnv("PAM_REVIEW_CRED_DAYS", 90, &errs)
	cfg.AgentIdleNoticeDays = intEnv("PAM_AGENT_IDLE_NOTICE_DAYS", 60, &errs)
	cfg.AgentIdleDisableDays = intEnv("PAM_AGENT_IDLE_DISABLE_DAYS", 0, &errs)
	cfg.RotateAfterDays = intEnv("PAM_ROTATE_AFTER_DAYS", 0, &errs)
	cfg.ResultRetentionDays = intEnv("PAM_RESULT_RETENTION_DAYS", 0, &errs)
	cfg.SSHTimeout = time.Duration(intEnv("PAM_SSH_TIMEOUT_SEC", 15, &errs)) * time.Second
	cfg.SSHCertTTL = time.Duration(intEnv("PAM_SSH_CERT_TTL_SEC", 120, &errs)) * time.Second
	cfg.SSHCertSource = strings.Join(listEnv("PAM_SSH_CERT_SOURCE"), ",")
	cfg.UpstreamTimeout = time.Duration(intEnv("PAM_UPSTREAM_TIMEOUT_SEC", 30, &errs)) * time.Second
	cfg.DBTimeout = time.Duration(intEnv("PAM_DB_TIMEOUT_SEC", 15, &errs)) * time.Second
	cfg.DBMaxRows = intEnv("PAM_DB_MAX_ROWS", 500, &errs)
	// Bounded in seconds before the multiplication, so no value can overflow
	// into a plausible duration.
	if secs := intEnv("PAM_HTTP_TIMEOUT_SEC", 30, &errs); secs >= 1 && secs <= 600 {
		cfg.HTTPTimeout = time.Duration(secs) * time.Second
	}
	cfg.HTTPMaxBytes = intEnv("PAM_HTTP_MAX_BYTES", 1<<20, &errs)
	if secs := intEnv("PAM_K8S_TOOL_TIMEOUT_SEC", 15, &errs); secs >= 1 && secs <= 120 {
		cfg.K8sToolTimeout = time.Duration(secs) * time.Second
	}
	cfg.K8sToolMaxBytes = intEnv("PAM_K8S_TOOL_MAX_BYTES", 1<<20, &errs)
	if secs := intEnv("PAM_WINRM_TIMEOUT_SEC", 30, &errs); secs >= 1 && secs <= 600 {
		cfg.WinRMTimeout = time.Duration(secs) * time.Second
	}
	cfg.JITMaxMin = intEnv("PAM_JIT_MAX_MIN", 480, &errs)
	cfg.DelegationMaxMin = intEnv("PAM_DELEGATION_MAX_MIN", 60, &errs)

	errs = append(errs, validate(cfg)...)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

// MCPEnabled reports whether the agent-facing front door is served at all.
func (c *Config) MCPEnabled() bool { return !strings.EqualFold(c.MCPAddr, "off") }

// TLSEnabled reports whether both listeners serve HTTPS natively.
func (c *Config) TLSEnabled() bool { return c.TLSCert != "" && c.TLSKey != "" }

func validate(cfg *Config) []error {
	var errs []error
	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("PAM_DATABASE_URL is required (postgres://... or memory)"))
	} else if cfg.DatabaseURL != "memory" && !strings.HasPrefix(cfg.DatabaseURL, "postgres://") && !strings.HasPrefix(cfg.DatabaseURL, "postgresql://") {
		errs = append(errs, errors.New("PAM_DATABASE_URL must be postgres://... or memory"))
	}
	if cfg.DatabaseSchema != "" {
		switch {
		case cfg.DatabaseSchema == "public":
			errs = append(errs, errors.New("PAM_DATABASE_SCHEMA cannot be public: the tables both programs share live there; leave it empty for broker"))
		case !databaseSchema.MatchString(cfg.DatabaseSchema) || strings.HasPrefix(cfg.DatabaseSchema, "pg_") || cfg.DatabaseSchema == "information_schema":
			errs = append(errs, fmt.Errorf("PAM_DATABASE_SCHEMA %q is not a schema name: lower case, [a-z_][a-z0-9_]*, and not one of PostgreSQL's own", cfg.DatabaseSchema))
		case cfg.DatabaseURL == "memory":
			errs = append(errs, errors.New("PAM_DATABASE_SCHEMA needs a PostgreSQL PAM_DATABASE_URL, not memory"))
		}
	}
	switch cfg.KEK.Provider {
	case "local":
		if cfg.MasterKey == "" {
			errs = append(errs, errors.New("PAM_MASTER_KEY is required for the local KEK (generate one with -genkey), or set PAM_KEK_PROVIDER"))
		}
	case "vault-transit", "aws-kms", "pkcs11":
	default:
		errs = append(errs, fmt.Errorf("PAM_KEK_PROVIDER %q is not one of local, vault-transit, aws-kms, pkcs11", cfg.KEK.Provider))
	}
	// One rule for the bootstrap key, the server's (PAMv2's Phase 7): at least
	// 16 characters, unless the store is in memory or PAM_ALLOW_WEAK_API_KEY says so.
	if err := serverconfig.ValidateBootstrapAPIKey(cfg.APIKey, cfg.DatabaseURL); err != nil {
		errs = append(errs, err)
	}
	if cfg.APIKeyMode != APIKeyModeBootstrap && cfg.APIKeyMode != APIKeyModeAlways {
		errs = append(errs, fmt.Errorf("PAM_API_KEY_MODE must be bootstrap or always, got %q", cfg.APIKeyMode))
	}
	if cfg.MCPEnabled() && cfg.PolicyFile == "" {
		errs = append(errs, errors.New("PAM_POLICY_FILE is required while the MCP front door is on (set PAM_MCP_ADDR=off for an administration-only instance)"))
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		errs = append(errs, errors.New("PAM_TLS_CERT and PAM_TLS_KEY must be set together"))
	}
	if cfg.RequireHTTPS && !cfg.TLSEnabled() {
		errs = append(errs, errors.New("PAM_REQUIRE_HTTPS=true but PAM_TLS_CERT/PAM_TLS_KEY are not set"))
	}
	if cfg.AuditHMACKey != "" {
		raw, err := base64.StdEncoding.DecodeString(cfg.AuditHMACKey)
		if err != nil || len(raw) != 32 {
			errs = append(errs, errors.New("PAM_AUDIT_HMAC_KEY must be the standard base64 of 32 bytes"))
		}
	}
	if cfg.ApprovalTTL <= 0 {
		errs = append(errs, errors.New("PAM_APPROVAL_TTL_MIN must be positive"))
	}
	if cfg.AgentKeyMaxDays < 0 || cfg.AgentKeyMaxDays > 3650 {
		errs = append(errs, errors.New("PAM_AGENT_KEY_MAX_DAYS must be 0 (no ceiling) to 3650 days"))
	}
	if cfg.MaxArgBytes < 0 || cfg.MaxResultBytes < 0 || cfg.AgentRatePerMin < 0 || cfg.AgentBudgetPerDay < 0 || cfg.AuthRatePerMin < 0 || cfg.TrustedProxyHops < 0 || cfg.ApprovalGrace < 0 || cfg.ConfigReload < 0 {
		errs = append(errs, errors.New("PAM_MAX_ARG_BYTES, PAM_MAX_RESULT_BYTES, PAM_AGENT_RATE_PER_MIN, PAM_AGENT_BUDGET_PER_DAY, PAM_AUTH_RATE_PER_MIN, PAM_TRUSTED_PROXY_HOPS, PAM_APPROVAL_GRACE_MIN and PAM_CONFIG_RELOAD_SEC must not be negative"))
	}
	// The FIPS build's module refuses an HMAC key under 112 bits (PAMv2's
	// Phase 22): the SIEM stream's signing secret is refused here, by name.
	if fips.HMACKeyTooShort(cfg.SIEMSecret) {
		errs = append(errs, errors.New("PAM_SIEM_SECRET must be at least 14 bytes in the FIPS build (an HMAC key under 112 bits is refused)"))
	}
	if cfg.AdminMCP && !cfg.MCPEnabled() {
		errs = append(errs, errors.New("PAM_ADMIN_MCP=true needs the MCP front door (PAM_MCP_ADDR is off)"))
	}
	if cfg.RiskWindowH < 1 || cfg.RiskWindowH > 720 {
		errs = append(errs, errors.New("PAM_RISK_WINDOW_H must be 1 to 720 hours"))
	}
	if cfg.RiskSuspendAt < 0 {
		errs = append(errs, errors.New("PAM_RISK_SUSPEND_AT must not be negative (0 = off)"))
	}
	if cfg.ReviewIdleDays < 1 || cfg.ReviewIdleDays > 3650 || cfg.ReviewCredDays < 1 || cfg.ReviewCredDays > 3650 {
		errs = append(errs, errors.New("PAM_REVIEW_IDLE_DAYS and PAM_REVIEW_CRED_DAYS must be 1 to 3650 days"))
	}
	if cfg.AgentIdleNoticeDays < 0 || cfg.AgentIdleNoticeDays > 3650 || cfg.AgentIdleDisableDays < 0 || cfg.AgentIdleDisableDays > 3650 {
		errs = append(errs, errors.New("PAM_AGENT_IDLE_NOTICE_DAYS and PAM_AGENT_IDLE_DISABLE_DAYS must be 0 (off) to 3650 days"))
	} else if cfg.AgentIdleNoticeDays > 0 && cfg.AgentIdleDisableDays > 0 && cfg.AgentIdleDisableDays <= cfg.AgentIdleNoticeDays {
		errs = append(errs, errors.New("PAM_AGENT_IDLE_DISABLE_DAYS must come after PAM_AGENT_IDLE_NOTICE_DAYS: an agent is told idle before it is disabled"))
	}
	if cfg.RotateAfterDays < 0 || cfg.RotateAfterDays > 3650 {
		errs = append(errs, errors.New("PAM_ROTATE_AFTER_DAYS must be 0 (off) to 3650 days"))
	}
	if c := cfg.RotateSSHCommand; strings.TrimSpace(c) == "" || len(c) > 256 || strings.ContainsFunc(c, unicode.IsControl) {
		errs = append(errs, errors.New("PAM_ROTATE_SSH_COMMAND must be one line of 1 to 256 characters (default chpasswd)"))
	}
	if cfg.ResultRetentionDays < 0 || cfg.ResultRetentionDays > 3650 {
		errs = append(errs, errors.New("PAM_RESULT_RETENTION_DAYS must be 0 (off) to 3650 days"))
	}
	if cfg.ResultRetentionDays > 0 && !cfg.MCPEnabled() {
		errs = append(errs, errors.New("PAM_RESULT_RETENTION_DAYS records brokered calls and needs the MCP front door (PAM_MCP_ADDR is off)"))
	}
	if cfg.AlertWebhookURL != "" && !strings.HasPrefix(cfg.AlertWebhookURL, "https://") && !strings.HasPrefix(cfg.AlertWebhookURL, "http://") {
		errs = append(errs, errors.New("PAM_ALERT_WEBHOOK_URL must be an http(s) URL"))
	}
	// The OAuth 2.1 protected resource (Phase 28): a resource identifier is an
	// absolute URL, https unless plaintext is explicitly tolerated, and it is
	// meaningless without issuers whose tokens can name it.
	if cfg.OAuthResource != "" {
		if u, err := url.Parse(cfg.OAuthResource); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, errors.New("PAM_OAUTH_RESOURCE must be an absolute http(s) URL, e.g. https://pam.example.com/mcp"))
		} else if u.Scheme != "https" && cfg.RequireHTTPS {
			errs = append(errs, errors.New("PAM_OAUTH_RESOURCE must be https:// while PAM_REQUIRE_HTTPS is on"))
		}
		if cfg.AgentIssuersFile == "" {
			errs = append(errs, errors.New("PAM_OAUTH_RESOURCE needs PAM_AGENT_ISSUERS_FILE: the issuers whose tokens name the resource"))
		}
	} else if len(cfg.OAuthAuthorizationServers) > 0 {
		errs = append(errs, errors.New("PAM_OAUTH_AUTHORIZATION_SERVERS needs PAM_OAUTH_RESOURCE"))
	}
	for _, as := range cfg.OAuthAuthorizationServers {
		if u, err := url.Parse(as); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, fmt.Errorf("PAM_OAUTH_AUTHORIZATION_SERVERS: %q is not an absolute http(s) URL", as))
		}
	}
	if cfg.SSHTimeout <= 0 || cfg.UpstreamTimeout <= 0 || cfg.DBTimeout <= 0 || cfg.DBMaxRows <= 0 {
		errs = append(errs, errors.New("PAM_SSH_TIMEOUT_SEC, PAM_UPSTREAM_TIMEOUT_SEC, PAM_DB_TIMEOUT_SEC and PAM_DB_MAX_ROWS must be positive"))
	}
	if cfg.HTTPTimeout <= 0 {
		errs = append(errs, errors.New("PAM_HTTP_TIMEOUT_SEC must be 1 to 600 seconds"))
	}
	if cfg.HTTPMaxBytes < 1024 || cfg.HTTPMaxBytes > 64<<20 {
		errs = append(errs, errors.New("PAM_HTTP_MAX_BYTES must be 1024 to 67108864 (64 MiB)"))
	}
	if cfg.K8sToolTimeout <= 0 {
		errs = append(errs, errors.New("PAM_K8S_TOOL_TIMEOUT_SEC must be 1 to 120 seconds"))
	}
	if cfg.K8sToolMaxBytes < 64<<10 || cfg.K8sToolMaxBytes > 16<<20 {
		errs = append(errs, errors.New("PAM_K8S_TOOL_MAX_BYTES must be 65536 (64 KiB) to 16777216 (16 MiB)"))
	}
	if cfg.WinRMTimeout <= 0 {
		errs = append(errs, errors.New("PAM_WINRM_TIMEOUT_SEC must be 1 to 600 seconds"))
	}
	if cfg.SSHCertTTL < 30*time.Second || cfg.SSHCertTTL > time.Hour {
		errs = append(errs, errors.New("PAM_SSH_CERT_TTL_SEC must be 30 to 3600"))
	}
	if cfg.SSHCertSource != "" {
		for _, e := range strings.Split(cfg.SSHCertSource, ",") {
			if _, _, err := net.ParseCIDR(e); err != nil && net.ParseIP(e) == nil {
				errs = append(errs, fmt.Errorf("PAM_SSH_CERT_SOURCE: %q is neither an IP address nor a CIDR", e))
			}
		}
	}
	if cfg.JITMaxMin <= 0 || cfg.JITMaxMin > 30*24*60 {
		errs = append(errs, errors.New("PAM_JIT_MAX_MIN must be 1 to 43200 (30 days)"))
	}
	if cfg.DelegationMaxMin <= 0 || cfg.DelegationMaxMin > 24*60 {
		errs = append(errs, errors.New("PAM_DELEGATION_MAX_MIN must be 1 to 1440 (one day)"))
	}
	switch cfg.DBSSLMode {
	case "require", "verify-full", "verify-ca", "disable":
	default:
		errs = append(errs, fmt.Errorf("PAM_DB_SSLMODE must be require, verify-full, verify-ca or disable, got %q", cfg.DBSSLMode))
	}
	switch cfg.MSSQLTLS {
	case "verify", "strict", "require":
	default:
		errs = append(errs, fmt.Errorf("PAM_MSSQL_TLS must be verify, strict or require (there is no plaintext mode), got %q", cfg.MSSQLTLS))
	}
	switch strings.ToLower(cfg.LogFormat) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("PAM_LOG_FORMAT must be json or text, got %q", cfg.LogFormat))
	}
	errs = append(errs, validateK8s(cfg)...)
	errs = append(errs, validateApprovalLinks(cfg)...)
	for i, o := range cfg.MCPAllowedOrigins {
		norm, err := mcp.NormalizeOrigin(o)
		if err != nil {
			errs = append(errs, fmt.Errorf("PAM_MCP_ALLOWED_ORIGINS: %w", err))
			continue
		}
		cfg.MCPAllowedOrigins[i] = norm
	}
	for i, h := range cfg.OAuthPrivateHosts {
		norm, err := netguard.NormalizeHost(h)
		if err != nil {
			errs = append(errs, fmt.Errorf("PAM_OAUTH_PRIVATE_HOSTS: %w", err))
			continue
		}
		cfg.OAuthPrivateHosts[i] = norm
	}
	if cfg.MCPURL != "" {
		// Held to what a decision point's address is: https, or http on a
		// loopback host; no user, query or fragment.
		if err := authzen.ValidURL(cfg.MCPURL); err != nil {
			errs = append(errs, fmt.Errorf("PAM_MCP_URL: %w", err))
		}
	}
	errs = append(errs, validateSIEM(cfg)...)
	errs = append(errs, validateAuthZEN(cfg)...)
	return errs
}

// validateSIEM checks the SIEM streaming (Phase 39): one sink, each named
// exactly, the knobs inside their bounds, and nothing set that a sink would
// not use.
// validateAuthZEN holds the external decision point's settings to what they
// can be: a URL a bearer may be sent to, a bound that bounds, and nothing
// set for a decision point that is not.
func validateAuthZEN(cfg *Config) []error {
	var errs []error
	if cfg.AuthZENTimeout <= 0 {
		errs = append(errs, errors.New("PAM_AUTHZEN_TIMEOUT_MS must be 100 to 30000 milliseconds"))
	}
	if cfg.AuthZENURL == "" {
		if cfg.AuthZENTokenFile != "" || cfg.AuthZENCA != "" || cfg.AuthZENSendArgs {
			errs = append(errs, errors.New("PAM_AUTHZEN_TOKEN_FILE, PAM_AUTHZEN_CA and PAM_AUTHZEN_SEND_ARGS need PAM_AUTHZEN_URL"))
		}
		return errs
	}
	if err := authzen.ValidURL(cfg.AuthZENURL); err != nil {
		errs = append(errs, fmt.Errorf("PAM_AUTHZEN_URL: %w", err))
	}
	return errs
}

func validateSIEM(cfg *Config) []error {
	var errs []error
	if cfg.SIEMBatch < 1 || cfg.SIEMBatch > 5000 {
		errs = append(errs, errors.New("PAM_SIEM_BATCH must be 1 to 5000 rows"))
	}
	if cfg.SIEMInterval <= 0 {
		errs = append(errs, errors.New("PAM_SIEM_INTERVAL_SEC must be 1 to 3600 seconds"))
	}
	if cfg.SIEMTimeout <= 0 {
		errs = append(errs, errors.New("PAM_SIEM_TIMEOUT_SEC must be 1 to 300 seconds"))
	}
	if cfg.SIEMLagAlert < 0 || cfg.SIEMLagAlert > 1_000_000 {
		errs = append(errs, errors.New("PAM_SIEM_LAG_ALERT must be 0 (off) to 1000000 rows"))
	}
	if !cfg.SIEMOn() {
		if cfg.SIEMTokenFile != "" || cfg.SIEMSecret != "" || cfg.SIEMCA != "" {
			errs = append(errs, errors.New("PAM_SIEM_TOKEN_FILE, PAM_SIEM_SECRET and PAM_SIEM_CA need PAM_SIEM_URL or PAM_SIEM_SYSLOG"))
		}
		return errs
	}
	if cfg.SIEMURL != "" && cfg.SIEMSyslog != "" {
		errs = append(errs, errors.New("PAM_SIEM_URL and PAM_SIEM_SYSLOG are exclusive: the export has one cursor, so one sink"))
		return errs
	}
	if cfg.SIEMURL != "" {
		u, err := url.Parse(cfg.SIEMURL)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, fmt.Errorf("PAM_SIEM_URL must be an absolute https URL with no user information or fragment, got %q", cfg.SIEMURL))
		} else if u.Scheme == "http" && (!loopbackHost(u.Hostname()) || cfg.RequireHTTPS) {
			errs = append(errs, errors.New("PAM_SIEM_URL must be https:// (plain http only on a loopback host, and never with PAM_REQUIRE_HTTPS): the trail would cross the network in the clear"))
		}
		return errs
	}
	if cfg.SIEMTokenFile != "" || cfg.SIEMSecret != "" {
		errs = append(errs, errors.New("PAM_SIEM_TOKEN_FILE and PAM_SIEM_SECRET apply to PAM_SIEM_URL; syslog over TLS carries neither"))
	}
	u, err := url.Parse(cfg.SIEMSyslog)
	if err != nil || u.Scheme != "tls" || u.Hostname() == "" || u.Port() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		errs = append(errs, fmt.Errorf("PAM_SIEM_SYSLOG must be tls://host:port (RFC 5425; plaintext syslog is not offered), got %q", cfg.SIEMSyslog))
	}
	return errs
}

// loopbackHost reports whether h names this machine only.
func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// validateApprovalLinks checks the approval channels (Phase 38): a known card
// format, and decision links only with something to deliver them (the alert
// webhook), parked calls to decide (the front door) and an address the
// approvers reach that cannot leak a link in the clear off this machine.
func validateApprovalLinks(cfg *Config) []error {
	var errs []error
	switch cfg.AlertFormat {
	case "json", "slack", "teams":
	default:
		errs = append(errs, fmt.Errorf("PAM_ALERT_FORMAT must be json, slack or teams, got %q", cfg.AlertFormat))
	}
	if cfg.ApprovalLinks && (!cfg.MCPEnabled() || cfg.AlertWebhookURL == "") {
		errs = append(errs, errors.New("PAM_APPROVAL_LINKS needs the MCP front door (parked calls) and PAM_ALERT_WEBHOOK_URL (to deliver the links)"))
	}
	if cfg.PublicURL == "" {
		if cfg.ApprovalLinks {
			errs = append(errs, errors.New("PAM_APPROVAL_LINKS needs PAM_PUBLIC_URL: the administration listener's address as approvers reach it, e.g. https://pam.example.com"))
		}
		return errs
	}
	// Set, it is held to the same rule whatever uses it: a decision link
	// (Phase 38) and the state of an OAuth login's callback (Phase 48) are
	// both credentials that travel to this address.
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		errs = append(errs, fmt.Errorf("PAM_PUBLIC_URL must be an absolute https URL with no user, query or fragment, got %q", cfg.PublicURL))
		return errs
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		loopback := h == "localhost"
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			loopback = true
		}
		if !loopback || cfg.RequireHTTPS {
			errs = append(errs, errors.New("PAM_PUBLIC_URL must be https:// (plain http only on a loopback host, and never with PAM_REQUIRE_HTTPS): a decision link, and the state of an OAuth login, is a credential"))
		}
	}
	return errs
}

// k8sNamespace is a Kubernetes namespace name (an RFC 1123 label).
var k8sNamespace = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// validateK8s checks the Kubernetes discovery connector (Phase 37): off by
// default; when on it binds workloads to agents, so it needs the issuers the
// workloads' tokens come from and the front door they authenticate at.
func validateK8s(cfg *Config) []error {
	var errs []error
	mode := cfg.K8sDiscovery
	files := cfg.K8sCAFile != "" || cfg.K8sTokenFile != ""
	switch {
	case mode == "off":
		if cfg.K8sIssuer != "" || len(cfg.K8sNamespaces) > 0 || files {
			errs = append(errs, errors.New("PAM_K8S_ISSUER, PAM_K8S_NAMESPACES, PAM_K8S_CA_FILE and PAM_K8S_TOKEN_FILE need PAM_K8S_DISCOVERY (off)"))
		}
		return errs
	case mode == "in-cluster":
		if files {
			errs = append(errs, errors.New("PAM_K8S_CA_FILE and PAM_K8S_TOKEN_FILE apply only to an explicit API server URL; in-cluster reads the pod's own mount"))
		}
	default:
		u, err := url.Parse(mode)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			errs = append(errs, fmt.Errorf("PAM_K8S_DISCOVERY must be off, in-cluster or an API server https://host[:port], got %q", mode))
		}
		if cfg.K8sCAFile == "" || cfg.K8sTokenFile == "" {
			errs = append(errs, errors.New("PAM_K8S_DISCOVERY with an API server URL needs PAM_K8S_CA_FILE and PAM_K8S_TOKEN_FILE"))
		}
	}
	if cfg.K8sIssuer == "" {
		errs = append(errs, errors.New("PAM_K8S_DISCOVERY needs PAM_K8S_ISSUER: the cluster's service-account token issuer"))
	}
	if cfg.AgentIssuersFile == "" || !cfg.MCPEnabled() {
		errs = append(errs, errors.New("PAM_K8S_DISCOVERY binds workloads to agents: it needs PAM_AGENT_ISSUERS_FILE and the MCP front door"))
	}
	for _, ns := range cfg.K8sNamespaces {
		if !k8sNamespace.MatchString(ns) {
			errs = append(errs, fmt.Errorf("PAM_K8S_NAMESPACES: %q is not a namespace name", ns))
		}
	}
	return errs
}

// listEnv reads a comma-separated list, trimming entries and dropping empty ones.
func listEnv(key string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(key), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// boolEnv parses a strict boolean: true|false|1|0 (case-insensitive). Anything
// else is an error — "yes", "on" or a typo must never silently mean false.
func boolEnv(key string, def bool, errs *[]error) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	switch strings.ToLower(v) {
	case "true", "1":
		return true
	case "false", "0":
		return false
	}
	*errs = append(*errs, fmt.Errorf("%s must be true or false, got %q", key, v))
	return def
}

func intEnv(key string, def int, errs *[]error) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s must be an integer, got %q", key, v))
		return def
	}
	return n
}

// kekOptions reads the KEK settings as the server reads them, with the master
// key trimmed as every other value here is.
func kekOptions() vault.KEKOptions {
	o := vault.KEKOptionsFromEnv("")
	o.MasterKey = strings.TrimSpace(o.MasterKey)
	return o
}

// databaseSchema is the shape of PAM_DATABASE_SCHEMA (pgstore.ValidSchema
// checks it again where the schema is created).
var databaseSchema = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
