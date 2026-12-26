// Package config loads server configuration from PAM_* environment variables.
package config

import (
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/fips"
	"github.com/morandeirachema/pamv2/internal/worm"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr  string
	DatabaseURL string
	MasterKey   string
	APIKey      string
	// APIKeyMode says when the bootstrap key is accepted (PAM_API_KEY_MODE,
	// shared with the agent broker): APIKeyModeBootstrap, the default, accepts
	// it until a person with the admin role exists, at every door of
	// pam-server; APIKeyModeAlways keeps it a permanent administrator.
	// Before PAMv2's Phase 14 the server read only the latter (finding DM).
	APIKeyMode string
	// BreakGlassKeyHash is the hex SHA-256 of the sealed emergency key
	// (optional; empty disables the break-glass path). Only the hash lives
	// in config so the plaintext key can be kept sealed offline.
	BreakGlassKeyHash string

	// SSHAddr is the session-proxy listen address; "off" disables it.
	SSHAddr string
	// DBAddr is the PostgreSQL session-proxy listen address; "off" disables it
	// (Phase 15). Operators reach postgres targets with psql through this port.
	DBAddr string
	// MSSQLAddr is the SQL Server (TDS) session-proxy listen address; "off"
	// disables it (Phase 53). Operators reach mssql targets with sqlcmd or any
	// TDS client through this port. Both database proxies share every policy
	// knob — TLS, upstream verification, command control, step-up, recording —
	// so an operator never has to reason about one being configured differently
	// from the other.
	MSSQLAddr string
	// MySQLAddr is the MySQL session gateway's listen address (PAMv2's Phase
	// 29); "off", the default, listens on none.
	MySQLAddr string
	// WebAddr is the web session listener's address (PAMv2's Phase 30); "off",
	// the default, listens on none. WebPublicURL is where browsers reach it.
	// WebUpstreamCA / WebUpstreamTLSVerify verify the consoles' certificates.
	WebAddr              string
	WebPublicURL         string
	WebUpstreamCA        string
	WebUpstreamTLSVerify bool
	// SSHHostKeyPath persists the proxy host key; empty = ephemeral key.
	SSHHostKeyPath string
	// SSHCAKeyPath persists the Zero Standing Privilege SSH certificate-authority
	// key (Phase 22). When set, "ssh_ca" credentials are served by minting a
	// short-lived user certificate just-in-time instead of injecting a stored
	// secret. Empty = ZSP disabled. SSHCertTTL is the minted certificate's
	// validity (a small window, since it is minted fresh per session).
	SSHCAKeyPath string
	SSHCertTTL   time.Duration
	// SSHCAProvider is where the authority's key lives (PAMv2's Phase 27):
	// "local" (the default: sealed by the vault, opened into the process,
	// PAM_SSH_CA_KEY), "pkcs11" (made inside a token, never leaving it;
	// module, PIN and token as PAM_SSH_CA_PKCS11_* or else the vault's
	// PAM_KEK_PKCS11_*, and the key's label) or "vault-transit" (Vault's
	// Transit engine signs; address and token as PAM_SSH_CA_TRANSIT_* or else
	// PAM_KEK_TRANSIT_*). Any provider but local turns the authority on by
	// itself.
	SSHCAProvider       string
	SSHCAPKCS11Module   string
	SSHCAPKCS11Pin      string
	SSHCAPKCS11Token    string
	SSHCAPKCS11KeyLabel string
	SSHCATransitAddr    string
	SSHCATransitToken   string
	SSHCATransitKey     string
	// SSHOperatorCertTTL caps an operator-issued SSH certificate (Phase 28): PAMv1
	// signs an operator's own public key for direct target access. Longer than the
	// per-session ZSP TTL (an operator uses it interactively) but still short.
	SSHOperatorCertTTL time.Duration
	// SSHKnownHosts pins upstream target host keys (an OpenSSH known_hosts file).
	// Empty = trust any upstream key (insecure; logged loudly).
	SSHKnownHosts string
	// SSHSFTPMode is the file-transfer policy for SFTP sessions through the proxy:
	// "allow" (default — forward + audit every operation), "readonly" (refuse
	// writes/deletes/renames), or "deny" (refuse the SFTP subsystem entirely).
	SSHSFTPMode string
	// SSHSFTPDenyFile is a file of regular expressions (one per line, '#'
	// comments) matched against every SFTP path. A matching path is refused in
	// EVERY mode, reads included — denying a path an operator can still download
	// protects nothing (Phase 51). Empty disables the path policy.
	SSHSFTPDenyFile string
	// SSHSFTPCapture records the CONTENT of files moved over SFTP (Phase 59):
	// "off" (default), "uploads", "downloads", or "all". Each transferred file
	// becomes a chunk-log artifact stored with the session recordings, sealed
	// when PAM_RECORDING_ENCRYPT is on and hash-chained like a recording. While
	// enabled, an SFTP stream that cannot be parsed is refused (fail closed) —
	// capture is a containment control, not best-effort visibility.
	SSHSFTPCapture string
	// SSHSFTPCaptureMaxMB caps the captured bytes per transferred file
	// (0 = unlimited). Beyond the cap the transfer is REFUSED, not merely
	// unrecorded, mirroring the session-recording cap's posture — which makes
	// it double as a transfer size limit when capture is on.
	SSHSFTPCaptureMaxMB int
	// ICAPURL (Phase 143), when set, submits each finalized SFTP transfer to
	// an ICAP RESPMOD service (icap://host[:port]/service) for AV/DLP
	// scanning — detection only; see docs/ADMIN-GUIDE.md for why a whole-file
	// scan cannot block a transfer already in flight. Requires
	// PAM_SSH_SFTP_CAPTURE to be enabled and PAM_SSH_SFTP_CAPTURE_MAX_MB to
	// be set (validated below): the scan needs a complete captured file, and
	// a deployment that turns on scanning without bounding file size would
	// buffer an unbounded amount of memory per open transfer.
	ICAPURL string
	// ICAPDesktop (PAM_ICAP_DESKTOP, Phase 280) holds desktop transfers in
	// the RDP/VNC viewer until PAM_ICAP_URL has passed them: off, files,
	// clipboard or all. ICAPDesktopMaxMB bounds one held transfer; a larger
	// one is blocked rather than let through unscanned.
	ICAPDesktop      string
	ICAPDesktopMaxMB int
	// SSHJump* route SSH targets through an SSH bastion (for legacy equipment only
	// reachable via a jump host). Empty SSHJumpHost disables it.
	SSHJumpHost string
	SSHJumpUser string
	SSHJumpKey  string // path to the bastion private key (PEM)
	// RecordingDir is where session recordings are written.
	RecordingDir string

	// LogLevel is debug|info|warn|error (default info).
	LogLevel string
	// LogFormat is json|text (default json).
	LogFormat string

	// TLSCert/TLSKey enable native HTTPS on the listen address when both are set.
	TLSCert string
	TLSKey  string
	// AuthRatePerMin limits auth attempts per client IP per minute (0 disables).
	// It budgets both every call to the login endpoints and — on its own window —
	// the FAILED bearer-credential attempts on the REST, agent-broker and
	// application-secrets surfaces (Phase 37).
	AuthRatePerMin int
	// TrustedProxyHops is the number of trusted reverse-proxy hops in front of the
	// API. 0 (default) keys the rate limiter on RemoteAddr; >0 takes the client IP
	// from the last N X-Forwarded-For entries (the hops YOU control), so per-IP
	// throttling still works behind a TLS-terminating proxy without trusting a
	// spoofable header end-to-end.
	TrustedProxyHops int
	// SourceAllowlist is PAM_SOURCE_ALLOWLIST (Phase 313): comma-separated
	// CIDRs that every API request and every proxied session must come from,
	// on top of any per-user allowlist. Empty allows every network.
	SourceAllowlist string
	// ProxyAuthRatePerMin limits failed authentication attempts per client IP per
	// minute on the SSH (:2222) and PostgreSQL (:5433) proxies, throttling online
	// guessing of the operator-chosen PAM_API_KEY (0 disables).
	ProxyAuthRatePerMin int
	// RequireHTTPS refuses to start the API/portal over plaintext HTTP when native
	// TLS (TLSCert/TLSKey) is not configured — fail-closed transport. Leave false
	// only when TLS is terminated by a trusted reverse proxy or for local demos.
	RequireHTTPS bool
	// RequireDBClientTLS refuses to start the PostgreSQL session proxy without TLS
	// on the operator-facing leg (TLSCert/TLSKey), so the operator's PAM key is
	// never sent to the DB proxy in cleartext.
	RequireDBClientTLS bool
	// DBUpstreamCA is a PEM CA bundle used to VERIFY the upstream PostgreSQL
	// server's TLS certificate on the database proxy's target leg. DBUpstreamTLSVerify
	// verifies against the system roots instead. Either enables fail-closed upstream
	// TLS so the JIT-injected DB credential can't be harvested by a MITM; unset
	// keeps the legacy trust-any-with-warning behavior.
	DBUpstreamCA        string
	DBUpstreamTLSVerify bool
	// AuditHMACKey, when set (base64 of 32 bytes), turns on tamper-evident
	// chaining of the PRIMARY audit trail: each event is HMAC-linked to the
	// previous one, so editing/reordering/deleting any event is detectable via
	// GET /api/audit/verify. Unset leaves the plain (unchained) audit table.
	AuditHMACKey string
	// AuditSignSeed, when set (base64 of 32 bytes) alongside AuditHMACKey, is an
	// ed25519 seed for signing audit-chain checkpoints (GET /api/audit/head). An
	// auditor stores a signed head and later detects TAIL TRUNCATION (which the
	// HMAC chain alone cannot catch). Unset disables the checkpoint endpoint.
	AuditSignSeed string
	// AuditForwardAddr, when set (host:port), streams every audit event to a SIEM
	// collector as it is written. AuditForwardProto is "udp" (default), "tcp" or
	// "tls" (syslog over TLS, RFC 5425 — certificate verification is always on);
	// AuditForwardFormat is "rfc5424" (default), "cef" or "leef";
	// AuditForwardCA optionally pins the collector's CA (PEM bundle path) for the
	// tls transport (empty = system roots); AuditForwardIntervalSec is the
	// polling cadence (default 10). Empty AuditForwardAddr disables it.
	AuditForwardAddr        string
	AuditForwardProto       string
	AuditForwardFormat      string
	AuditForwardCA          string
	AuditForwardIntervalSec int
	// RevealDisabled makes credential reveal break-glass-only.
	RevealDisabled bool

	// BreakGlassThreshold (M) enables M-of-N quorum unseal; BreakGlassShares (N)
	// is used by -split-key; BreakGlassTTL is the unsealed session lifetime.
	BreakGlassThreshold int
	BreakGlassShares    int
	BreakGlassTTL       time.Duration
	// AlertWebhook receives real-time break-glass alerts (JSON POST). AlertSyslog
	// ("udp://host:port" or "tcp://…") and the AlertEmail* fields add syslog and
	// SMTP alert channels; any combination fans out. AlertWebhookSecret
	// (PAM_ALERT_WEBHOOK_SECRET, the agent broker's variable, read by both
	// halves since PAMv2's Phase 8) signs each webhook delivery.
	AlertWebhook       string
	AlertWebhookSecret string
	AlertSyslog        string
	AlertEmailSMTP     string
	AlertEmailFrom     string
	AlertEmailTo       string // comma-separated
	AlertEmailUser     string
	AlertEmailPass     string

	// MFARequired makes password login require a confirmed second factor —
	// TOTP or WebAuthn, whichever the user has confirmed.
	MFARequired bool

	// SessionMFA requires a fresh second factor for every session a human
	// opens and every secret or operator certificate handed to one (Phase
	// 244) — not only the one at login. Targets and safes can also require it.
	SessionMFA bool
	// RequireConnectReason — PAM_REQUIRE_CONNECT_REASON (Phase 301, default
	// false) — makes every session begin with a typed justification. A
	// target's own require_reason flag does the same for that target alone.
	RequireConnectReason bool

	// WebAuthnRPID/WebAuthnRPOrigin configure FIDO2/WebAuthn as an alternate
	// second factor to TOTP. Presence enables it, the same idiom OIDC uses —
	// there is no separate boolean flag. RPID is the effective domain (e.g.
	// "pam.example.com", no scheme/port); RPOrigin is the fully-qualified
	// origin browsers will present it as (e.g. "https://pam.example.com").
	// Both are read once at startup: a domain migration is an operational
	// event, not something to hot-reload like OIDC's config.
	WebAuthnRPID     string
	WebAuthnRPOrigin string

	// RotateInterval enables the background credential-lifecycle worker (reconcile
	// + max-age rotation); 0 disables it. RotateMaxAge rotates password
	// credentials older than this (0 = reconcile/report only).
	RotateInterval time.Duration
	RotateMaxAge   time.Duration
	// RotateAfterSession forces credential rotation when a proxied SSH session
	// ends, so a secret used in one session cannot be reused in the next.
	RotateAfterSession bool

	// RequireRecording refuses a proxied session when its recording cannot be
	// created, rather than proceeding unrecorded (fail-closed session auditing).
	RequireRecording bool
	// SSHHostKeyCheck is the upstream host-key policy when PAM_SSH_KNOWN_HOSTS
	// is not set (Phase 272): "tofu" (default) pins each target's key on
	// first contact and refuses a later mismatch; "strict" refuses a target
	// with no pin yet (an administrator seeds it); "off" is the historical
	// trust-any. A known_hosts file, when set, remains authoritative.
	SSHHostKeyCheck string
	// SSHPortForward enables client-initiated direct-tcpip channels (ssh -L
	// style forwarding) on the SSH proxy, scoped to the connected target's
	// own host only (Phase 141). Default true, matching SSHSFTPMode's
	// default-allow posture — an operator already fully authorized for a
	// target loses nothing by also being able to forward to it. Forwarding
	// is refused regardless of this setting for an observer session, or
	// while RequireSupervision/RequireRecording are configured: neither has
	// a mechanism that covers a raw, unrecordable byte stream.
	SSHPortForward bool
	// TCPCapture records a tcp target's tunnel bytes as a .pcap, sealed and
	// chained like a recording (PAMv2's Phase 21); TCPCaptureMaxMB is its
	// ceiling, past which the session ends.
	TCPCapture      bool
	TCPCaptureMaxMB int
	// RequireSupervision refuses an interactive SSH session to proceed until a
	// supervisor actively watches it (GET /api/sessions/{id}/stream) or
	// SupervisionTimeout elapses — after-the-fact review isn't enough for a
	// deployment that sets it. Observer sessions and break-glass access are
	// exempt: an observer session already is the watching role, and an
	// emergency key exists precisely for when no supervisor is reachable.
	RequireSupervision bool
	// SupervisionTimeout bounds how long an interactive session waits for a
	// supervisor to attach before it is refused.
	SupervisionTimeout time.Duration
	// MaxSessionsPerUser / MaxSessionsTotal cap concurrent live proxied sessions
	// per actor and across all actors (0 = unlimited), bounding resource use from
	// a single (or compromised) identity. Per-replica in an HA deployment.
	MaxSessionsPerUser int
	MaxSessionsTotal   int
	// SessionMaxDuration ends any brokered session this long after it
	// started (Phase 240; 0 = unlimited). SessionIdleTimeout ends one that
	// has seen no operator input for this long (0 = never). Both apply to
	// every session type the registry hosts — SSH, WinRM, RDP/VNC, PostgreSQL,
	// SQL Server — and are audited session.killed with their reason.
	SessionMaxDuration time.Duration
	SessionIdleTimeout time.Duration
	// EncryptRecordings seals session recordings and WinRM transcripts at rest,
	// with a per-recording AES-256-GCM data key wrapped by the configured KEK.
	// Opt-in: it changes the on-disk format, so a plain `.cast` can no longer be
	// replayed with asciinema directly (replay through the portal instead).
	// Playback detects the format per file, so existing recordings keep working.
	EncryptRecordings bool
	// OpaqueRecordingNames names recording files by timestamp + random hex
	// instead of target + actor (Phase 48). Sealing (above) protects the
	// CONTENT; the file NAME still told anyone with volume, backup or snapshot
	// access who accessed which system, when. With this on, that metadata lives
	// only in the audited session.record / winrm.run events (which name the
	// file, the target and the actor), where reading it requires read_audit.
	// The console joins the two, so its listing still shows target and actor.
	OpaqueRecordingNames bool
	// MaxRecordingMB caps a single session recording's output in megabytes
	// (0 = unlimited); a session that exceeds it is terminated rather than run
	// unrecorded, so one runaway session can't fill the recording disk.
	MaxRecordingMB int
	// Retention (Phase 36): RecordingRetentionDays prunes recording files older
	// than N days; AuditRetentionDays deletes audit rows older than N days (skipped
	// when the tamper-evident chain is on). RetentionIntervalHours is the sweep
	// cadence. 0 days = keep forever.
	RecordingRetentionDays int
	AuditRetentionDays     int
	RetentionIntervalHours int
	// RetentionArchiveDir, when set, turns pruning into archive-then-prune
	// (Phase 49): aged audit rows are exported as digest-stamped JSON Lines and
	// aged recordings are MOVED into this directory — meant to be write-once
	// storage — and the delete runs only if that archive succeeded. Empty keeps
	// the plain delete-on-expiry behavior.
	RetentionArchiveDir string

	// OT hardening (Phase 8). RequireApproval gates every target's connect paths
	// behind an approved access request (4-eyes / maintenance window).
	// ApprovalWindow is how long an approval stays valid. AirGap disables all
	// outbound network calls (alert webhooks) for isolated deployments.
	RequireApproval bool
	ApprovalWindow  time.Duration
	// ApprovalTimeout (Phase 274) expires a PENDING request nobody decided
	// within it (0 = never); ApprovalCommentRequired makes every approve,
	// deny and cancel carry the approver's comment.
	ApprovalTimeout         time.Duration
	ApprovalCommentRequired bool
	AirGap                  bool
	// ReportDigestTo (Phase 277) is the comma-separated recipients of the
	// daily report digest, mailed through the PAM_ALERT_EMAIL_* relay at
	// ReportDigestHour (UTC, 0-23, default 6); empty disables the digest.
	ReportDigestTo   string
	ReportDigestHour int
	// TelnetEnabled (PAM_TELNET_ENABLED, Phase 279) allows telnet targets.
	// Off by default: telnet carries the injected credential and the whole
	// session in cleartext between PAMv1 and the target, which a deployment
	// must accept knowingly.
	TelnetEnabled bool
	// ITSM / ticketing gate (Phase 20). RequireTicket makes an access request
	// carry a change/incident ticket; TicketPattern is a regex it must match and
	// TicketValidateURL is a webhook the ITSM system answers 2xx for a valid ticket.
	RequireTicket bool
	// RevalidateTicket re-checks the admitting access request's ITSM ticket at
	// the moment access is USED (connect, reveal, checkout, WinRM run, broker
	// tool), not only when the request was filed (Phase 60). Off by default: it
	// puts an ITSM call on the connect path, and it REFUSES when the ticket
	// cannot be confirmed — including when the ITSM is unreachable.
	RevalidateTicket  bool
	TicketPattern     string
	TicketValidateURL string
	// TicketProvider selects the ITSM connector: "webhook" (the default when a
	// URL is set), "servicenow" or "jira". The first-class connectors check the
	// ticket's STATE, its change WINDOW and whether it names the operator —
	// none of which a 2xx webhook can express (Phase 84).
	TicketProvider      string
	TicketURL           string
	TicketUser          string
	TicketToken         string
	TicketStates        []string
	TicketActorFields   []string
	TicketRequireWindow bool
	TicketBindActor     bool
	// Approval workflow (Phase 21). ApprovalsRequired is the default number of
	// distinct approvers an access request needs (multi-tier chains); a request
	// may ask for more. RequireReason rejects an access request with no reason.
	ApprovalsRequired int
	RequireReason     bool
	// OneTimeAccess (Phase 26) makes every access request single-use: the first
	// privileged use its approval admits consumes it. Individual requests can
	// also opt in per-request regardless of this default.
	OneTimeAccess bool
	// VendorAttestURL (Phase 29) is a webhook the vendor-management system answers
	// 2xx for a currently-employed vendor; checked when a contract grant is
	// approved. Empty disables attestation (grants approve without it).
	VendorAttestURL string
	// VendorSweepInterval runs a background sweep that cuts a vendor's live
	// sessions once their contract window closes or they are offboarded (0 = off).
	VendorSweepInterval time.Duration
	// PostureAttestURL (Phase 133) is a webhook the deployment's EDR/posture
	// system answers 2xx for a currently healthy device; checked on every
	// connect (session-proxy admit() and the REST authz middleware), not just
	// once at approval, since posture — unlike vendor employment — can change
	// between one connection and the next. Empty disables posture checking.
	PostureAttestURL string
	// OnCallAttestURL (Phase 232) is a webhook the deployment's on-call
	// scheduler (PagerDuty, Opsgenie, an internal roster) answers 2xx for a
	// currently on-call user; checked on every connect and every
	// authenticated call, the same shape and same reasoning as
	// PostureAttestURL above — schedule-aware access control, the pattern
	// HashiCorp Boundary documents as context-based access via shift status.
	// Empty disables on-call checking.
	OnCallAttestURL string
	// DeviceHeader (Phase 133) is the name of an HTTP header a trusted
	// reverse proxy injects with the terminated client certificate's
	// fingerprint (the common nginx/Envoy mTLS-terminated-upstream pattern).
	// Empty (the default) disables device-identity checking entirely — the
	// header, if present, is never read. When set, a principal whose
	// enrolled store.User.DeviceFingerprint is non-empty must present a
	// matching value in this header to act; a principal with no enrolled
	// fingerprint is unaffected. PAMv1 trusts whatever value arrives in this
	// header verbatim, so it must be deployed behind a reverse proxy that
	// performs real mTLS termination and strips any client-supplied value —
	// setting this without that proxy in place lets a caller self-assert any
	// device identity.
	DeviceHeader string
	// Sign-in by client certificate (PAMv2's Phase 19). ClientCAFile is the
	// PEM bundle of the CAs that issue people's certificates; set, the TLS
	// listener asks for a certificate and POST /api/login/certificate signs
	// its person in; empty, no client is asked for one. ClientCRLFile is a
	// CRL (PEM or DER) re-read whenever it changes. ClientCertName says what
	// names the person: cn (default), email or dns. ClientCertMFA makes the
	// certificate the second factor too. ClientCertHeader names the header a
	// TLS-terminating proxy forwards the certificate in (URL-escaped PEM),
	// read only from a TCP peer in ClientCertProxies (PAM_CLIENT_CERT_PROXIES,
	// addresses and CIDR prefixes): a header proves no key, so only the proxy
	// that verified the handshake may set it.
	ClientCAFile      string
	ClientCRLFile     string
	ClientCertName    string
	ClientCertMFA     bool
	ClientCertHeader  string
	ClientCertProxies string
	// The escrow export (PAMv2's Phase 20). EscrowRecipientFile is the PEM
	// public key (RSA, 3072 bits or more) every export is sealed to; set, an
	// export is written to EscrowDir (a WORM mount) every
	// EscrowIntervalHours (default 24); empty, nothing is written.
	// EscrowExclude names the targets whose secrets never leave.
	EscrowRecipientFile string
	EscrowDir           string
	EscrowIntervalHours int
	EscrowExclude       string
	// Audit checkpoints (PAMv2's Phase 25). With AuditCheckpointDir set (a
	// mount the database's administrators cannot write to, a WORM one at
	// best), the trail's signed head is written there every
	// AuditCheckpointIntervalMin (default 60), and the trail is checked
	// against the newest one before each, at start and at
	// GET /api/audit/verify. Empty, nothing is written and nothing is read.
	AuditCheckpointDir         string
	AuditCheckpointIntervalMin int
	// Evidence on write-once storage (PAMv2's Phase 32). With
	// EvidenceS3Bucket set, the kinds of evidence EvidenceS3Store names
	// (checkpoints, archive, recordings; all three when empty) are written
	// to that S3 bucket with Object Lock, each locked in compliance mode for
	// EvidenceS3RetainDays from its write, beside any directory set for them.
	// The server does not start against a bucket without Object Lock.
	// EvidenceS3Endpoint is https://s3.<region>.amazonaws.com when empty;
	// with neither key set, the AWS default credential chain signs. Never
	// a stored setting: who could change it could send the evidence
	// elsewhere.
	EvidenceS3Endpoint   string
	EvidenceS3Bucket     string
	EvidenceS3Region     string
	EvidenceS3Prefix     string
	EvidenceS3AccessKey  string
	EvidenceS3SecretKey  string
	EvidenceS3RetainDays int
	EvidenceS3Store      string
	// EvidenceS3AllowHTTP accepts an http:// endpoint: refused otherwise,
	// since local evidence is removed on the bucket's answer.
	EvidenceS3AllowHTTP bool
	// Rotation notices (PAMv2's Phase 26). RotationNoticeHosts names the
	// hosts ("host", or "host:port") a notice may be sent to: set, an
	// administrator may subscribe an https address on one of them to the
	// rotations of a target or of a label; empty, the feature is off.
	// RotationNoticeCA is a PEM bundle a receiver's certificate must chain
	// to; empty is the system's roots.
	RotationNoticeHosts string
	RotationNoticeCA    string
	// SSHKeyScanIntervalHours scans every ssh target's authorized_keys
	// (PAMv2's Phase 28) this often; 0, the default, scans none on a schedule
	// and connects to no target for it (a scan on demand still works).
	SSHKeyScanIntervalHours int
	// Just-in-time directory groups (PAMv2's Phase 33). DirectoryGroupsFile
	// names the groups a person may ask to be put in for a window (YAML,
	// internal/dirgroups); empty, the feature is off and no group is ever
	// changed. It needs the directory people sign in with (PAM_LDAP_URL).
	// DirectoryGroupBindDN/Password are the account PAMv2 binds as to change
	// the groups, the sign-in's service account when unset; and
	// DirectoryGroupReconcileMin how often every group is read back.
	DirectoryGroupsFile        string
	DirectoryGroupBindDN       string
	DirectoryGroupBindPassword string
	DirectoryGroupReconcileMin int
	// CheckoutTTL is the lifetime of a credential checkout lease.
	CheckoutTTL time.Duration
	// UserTokenTTL is the default lifetime of a per-user access token (Phase
	// 242; 0 = never expires, the pre-242 behaviour).
	UserTokenTTL time.Duration
	// PersonalTokenMaxDays is the longest a token a person makes for
	// themselves may live (PAM_PERSONAL_TOKEN_MAX_DAYS, PAMv2's Phase 11; 1 to
	// 3650, default 90).
	PersonalTokenMaxDays int
	// LoginTTLHours is a portal login's lifetime (PAM_LOGIN_TTL_HOURS,
	// PAMv2's Phase 12; 1 to 720, default 12, the lifetime it always had), and
	// LoginIdleMin how long one may go unused (PAM_LOGIN_IDLE_MIN; 0, the
	// default, is no idle timeout; else 5 to 1440).
	LoginTTLHours int
	LoginIdleMin  int
	// MFARescueFourEyes has a second administrator approve a second-factor
	// rescue code before it is made (PAM_MFA_RESCUE_FOUR_EYES, PAMv2's
	// Phase 12; default false).
	MFARescueFourEyes bool
	// DeletedKeepDays (PAM_DELETED_KEEP_DAYS) is how many days a deleted
	// target, credential or shared account is kept, sealed and out of reach,
	// and can be restored (PAMv2's Phase 37). 0, the default: a deletion is
	// final.
	DeletedKeepDays int
	// SSHKeyRemoval (PAM_SSH_KEY_REMOVAL) lets a standing key a scan found be
	// removed from its file on an administrator's request and a second
	// one's approval (PAMv2's Phase 35). Off by default: nothing is removed.
	SSHKeyRemoval bool
	// MFARememberMin is how long a browser that proved a second factor is
	// not asked for it again at sign-in (PAM_MFA_REMEMBER_MIN, PAMv2's Phase
	// 12; 0, the default, asks every time; at most 43200, thirty days).
	MFARememberMin int
	// ProxyPublicKeyLogin accepts a person's registered SSH or FIDO2 (sk-)
	// public key at the SSH proxy (PAM_PROXY_PUBLICKEY_LOGIN, PAMv2's Phase
	// 12; default false: the token as a password only, as before).
	ProxyPublicKeyLogin bool
	// CheckoutMaxExtend (Phase 120, PAM_CHECKOUT_MAX_EXTEND_MIN, default 240)
	// is the longest a checkout lease may run in total, measured from
	// CheckedOutAt — the ceiling POST /api/checkouts/{id}/extend enforces, so
	// "extend" can push ExpiresAt out but never past a bound the holder
	// checked out under.
	CheckoutMaxExtend time.Duration
	// ShareInviteTTL (Phase 116) is how long an approved session-share invite
	// stays redeemable — 15 minutes by explicit product decision, not a
	// tunable default to casually raise: short enough that an intercepted
	// email (the external/vendor path) is a narrow window.
	ShareInviteTTL time.Duration
	// ShareGuestSessionTTL (Phase 116) bounds how long a web-redeemed external
	// invite's guest key stays valid, separate from (and much longer than)
	// ShareInviteTTL — the invite link itself is single-use and short-lived,
	// but once redeemed the guest's browser needs to keep streaming/typing for
	// the rest of the viewing, which the 15-minute window is not meant to cap.
	ShareGuestSessionTTL time.Duration
	// ApprovalInviteTTL (Phase 137) is how long a magic-link access-request
	// approval invite stays redeemable. Deliberately much longer than
	// ShareInviteTTL's 15 minutes: this is a decision link an approver may
	// not open for hours, closer in profile to a password-reset link than to
	// a live-session join link — 24 hours by default.
	ApprovalInviteTTL time.Duration
	// SlackWebhookURL (Phase 234) is an incoming webhook PAMv1 posts an
	// interactive Approve/Deny message to when a CapApprove holder asks it
	// to notify Slack about a pending access request — Britive's chat-ops
	// finding. Empty disables the notify route. Requires SlackSigningSecret
	// too (config.go's own validation refuses one without the other).
	SlackWebhookURL string
	// SlackSigningSecret (Phase 234) verifies an inbound Slack interactivity
	// callback really came from Slack (v0 HMAC-SHA256 request signing) —
	// the interactivity route has no other authentication, since Slack's
	// own signature IS the authentication. Empty disables the callback
	// route.
	SlackSigningSecret string
	// AllowedProtocols restricts which target protocols may be created and
	// connected to (comma-separated, e.g. "ssh,winrm"); empty = all allowed. Used
	// in OT zones to forbid protocols like RDP.
	AllowedProtocols string
	// CommandDenyFile is a file of regular expressions (one per line, '#'
	// comments) that block matching commands on the exec/WinRM/SQL paths
	// (Phase 16 command control). Empty disables command control.
	CommandDenyFile string
	// CommandAllowFile (Phase 131) is a file of regular expressions, same
	// format as CommandDenyFile, that — once set — narrows every command-
	// control path to ONLY the listed commands; deny still wins when both
	// would match. Empty leaves every path deny-only, unchanged from before
	// this existed.
	CommandAllowFile string
	// DBStepUpFile (Phase 30) is a file of regex patterns; a matching PostgreSQL
	// statement pauses for a supervisor's live approval before it runs.
	// DBStepUpTTL bounds how long a paused statement waits before it is denied.
	DBStepUpFile string
	DBStepUpTTL  time.Duration

	// Privileged threat analytics (Phase 23). AnalyticsInterval enables the
	// background risk-scoring worker (0 disables it; the read-only risk endpoint
	// stays available). AnalyticsWindow is how far back each scoring pass looks.
	// AnalyticsAutoKill terminates a critical-risk actor's live sessions.
	// AnalyticsBusinessStart/End bound business hours for the off-hours signal,
	// interpreted in AnalyticsTimezone (an IANA name; empty = UTC, matching the
	// UTC audit timestamps).
	AnalyticsInterval     time.Duration
	AnalyticsWindow       time.Duration
	AnalyticsAutoKill     bool
	AnalyticsBaselineDays int
	// AnalyticsSweepLimit — PAM_ANALYTICS_SWEEP_LIMIT (Phase 293, default 5,
	// 0 = off) — distinct credentials an actor may reveal or check out in one
	// scoring window before each further one scores as a vault sweep.
	AnalyticsSweepLimit int
	// AnalyticsMintLimit — PAM_ANALYTICS_MINT_LIMIT (Phase 304, default 3,
	// 0 = off) — distinct identities an actor may issue a credential to in one
	// scoring window before each further one scores as access minting.
	AnalyticsMintLimit     int
	AnalyticsAutoStepUp    bool
	AnalyticsBusinessStart int
	AnalyticsBusinessEnd   int
	AnalyticsTimezone      string

	// AppSecretsEnabled turns on the application-secrets API (Phase 24, Tier-4):
	// a Conjur-style path where a non-agent application retrieves the specific
	// secrets it has been granted with a bearer key. Opt-in (default off) because
	// it delivers plaintext secrets to machines — front it with TLS.
	AppSecretsEnabled bool
	// AppOIDCIssuer, AppOIDCAudience and AppOIDCJWKSURL (Phase 303) let an
	// application authenticate to the application-secrets API with a
	// short-lived OIDC token instead of a stored key: PAM_APP_OIDC_ISSUER is
	// the one issuer trusted, PAM_APP_OIDC_AUDIENCE the `aud` its tokens must
	// carry (required), PAM_APP_OIDC_JWKS_URL where its keys are fetched
	// (empty = the issuer's discovery document).
	AppOIDCIssuer, AppOIDCAudience, AppOIDCJWKSURL string

	// ScimEnabled turns on the SCIM 2.0 provisioning API (Phase 149):
	// /scim/v2/Users, authenticated by a narrowly-scoped bearer key (never a
	// human's own capability set), for push-based IdP user lifecycle —
	// create, deactivate, reactivate — as the real-time complement to the
	// existing pull-based POST /api/identity/reconcile. Opt-in (default
	// off): most deployments have no SCIM-speaking IdP, and this is a new
	// unauthenticated-until-bearer-key-checked surface not worth exposing
	// by default.
	ScimEnabled bool

	// SessionForensics turns on post-session forensic reconstruction (Phase
	// 157): after an interactive SSH session ends, PAMv1 runs ONE fixed,
	// read-only command over that target's own vaulted credential to pull the
	// TARGET's kernel audit record (auditd) of what actually executed during
	// the session window, and stores it beside the recording — the only way a
	// PROXY can answer "what really ran" for a PTY it deliberately never
	// parses. Off by default: it runs an extra command on every target after
	// every session, which a site must consent to, and it needs the credential
	// to be able to read the target's audit log.
	SessionForensics bool
	// SessionForensicsMaxEvents caps the execs one artifact carries (a cap that
	// bites is reported as truncation, never silently), and
	// SessionForensicsTimeoutSec bounds the whole post-session collection.
	SessionForensicsMaxEvents  int
	SessionForensicsTimeoutSec int

	// K8sCAFile is a PEM CA bundle used to VERIFY a Kubernetes API server's TLS
	// certificate on the brokered-operation leg (Phase 155). Unset verifies
	// against the system roots, which is right for a managed cluster with a
	// publicly-rooted endpoint and wrong for the usual private cluster CA — so
	// most on-prem deployments set this. Several clusters' CAs may be
	// concatenated into one bundle. K8sInsecureSkipVerify disables verification
	// entirely (kind/minikube demos): the bearer token would then be handed to
	// whoever answers, so it is a loud, deliberate opt-in and never a default.
	K8sCAFile             string
	K8sInsecureSkipVerify bool
	// K8sTimeoutSec bounds one brokered Kubernetes request end to end, and
	// K8sMaxResponseKB caps the response body — over it the operation fails
	// closed rather than returning a truncated object or log.
	K8sTimeoutSec    int
	K8sMaxResponseKB int
	// K8sExecSessions lets a person open a shell, or run one command, in a
	// pod of a kubernetes target through the SSH gateway and the portal's
	// terminal (PAM_K8S_EXEC_SESSIONS, PAMv2's Phase 31), on a token
	// TokenRequest makes for the session from the target's k8s_token_request
	// credential, bound to a Secret deleted when the session ends. Off unless
	// set: a deployment that does not set it opens no pods/exec.
	K8sExecSessions bool

	// EndpointAgentsEnabled turns on outbound-only endpoint agents (Phase 153,
	// BeyondTrust "Jump Client"-style): the SSH listener accepts the
	// "endpoint-agent:<name>" login (an agent's own bearer key, never a
	// human's), holds the reverse tunnel it requests, and reaches the bound
	// target through it; /api/endpoint-agents manages the agents. Opt-in
	// (default off), the same posture as PAM_SCIM_ENABLED: a new bearer-key
	// identity on a public listener is not worth accepting by default in a
	// deployment with no NAT'd endpoints to reach.
	EndpointAgentsEnabled bool

	BrokerAuditKey      string // PAM_BROKER_AUDIT_KEY — base64 32-byte HMAC chain key (unset = shared custody)
	BrokerAuditSignSeed string // PAM_BROKER_AUDIT_SIGN_SEED — base64 32-byte ed25519 seed (unset = shared custody)
	// CertRemindDays is how many days before a certification campaign's due date
	// the first reminder fires (PAM_CERT_REMIND_DAYS, default 7; 0 disables
	// reminders entirely). After the first, a campaign with pending items is
	// nudged daily until it is closed or emptied.
	CertRemindDays int
	// PasswordMinLength and PasswordMin{Lower,Upper,Digit,Symbol} configure
	// every generated password's shape (Phase 120, PAM_PASSWORD_MIN_LENGTH/
	// _LOWER/_UPPER/_DIGIT/_SYMBOL). Defaults (24, 1, 1, 1, 1) reproduce the
	// hardcoded policy every password had before this field existed, so an
	// unconfigured deployment generates byte-for-byte-equivalent passwords.
	PasswordMinLength int
	// DoubleLockMinLength — PAM_DOUBLELOCK_MIN_LENGTH — minimum length for a
	// DoubleLock password (2026-08-26 audit H-3); 0 uses the built-in floor of 16.
	DoubleLockMinLength                                                     int
	PasswordMinLower, PasswordMinUpper, PasswordMinDigit, PasswordMinSymbol int
	// PasswordHistoryCount is how many of a credential's past rotation hashes
	// are checked to refuse reissuing a recently-used password
	// (PAM_PASSWORD_HISTORY_COUNT, default 0 = off).
	PasswordHistoryCount int
	// SecretVersions — PAM_SECRET_VERSIONS (Phase 302, default 0 = off, max
	// 20) — is how many of a credential's previous secrets are kept,
	// encrypted, so a rotation can be undone from the vault.
	SecretVersions int
	// RotatePrevalidate — PAM_ROTATE_PREVALIDATE (Phase 292, default false) —
	// checks every declared dependent of a credential before a rotation
	// changes anything, and refuses the rotation if one is not ready.
	RotatePrevalidate bool
	// CredentialFileMaxKB caps a SecretTypeFile credential's (base64) content
	// at creation (Phase 145, PAM_CREDENTIAL_FILE_MAX_KB). Refused over the
	// cap, not truncated — the same posture PAM_SSH_SFTP_CAPTURE_MAX_MB
	// already established — because a credential is not general object
	// storage, only somewhere small like a cert bundle or a license key
	// belongs. Unlike the SFTP cap, this one is never "unlimited": a new
	// storage class defaults to a sane ceiling from day one rather than
	// opening one up that has to be dialed back later.
	CredentialFileMaxKB int
	// ExtensionTokenTTLHours bounds how long a browser-extension autofill
	// token (Phase 147, PAM_EXTENSION_TOKEN_TTL_HOURS) stays valid before its
	// holder must mint a new one from the portal. Default 24h: long enough to
	// survive a workday of page loads without asking a user to re-mint
	// constantly, short enough that a token pulled from a compromised
	// endpoint's local storage has a bounded, forensically legible window.
	ExtensionTokenTTLHours int
	// ConjurRefreshMin is how often, in minutes, the refreshable bootstrap
	// secrets are re-read from Conjur (0 = off, the default). Only the secrets
	// that can be adopted by a running server are refreshed; see internal/conjur.
	ConjurRefreshMin    int
	BrokerAuditSignPrev string // PAM_BROKER_AUDIT_SIGN_PREV — comma-separated base64 ed25519 PUBLIC keys still trusted after a signing-key rotation (overlap window)
	// RequireTargetGrant — PAM_REQUIRE_TARGET_GRANT — refuse a connection to a
	// target that has NO grants at all: no direct grant, and not in a safe with
	// members.
	//
	// FALSE IS THE DEFAULT, and it is PAMv1's historical behaviour: a target
	// nobody has restricted is reachable by every connect-capable principal,
	// human or agent. That is an estate-wide default rather than a decision
	// anyone made about a particular system, which is why the reachability review
	// (menu 31, GET /api/access/reach) renders those targets in red — they are
	// the finding, not the happy path.
	//
	// Turning it on is a real change for an existing estate, so it is opt-in
	// rather than flipped underneath anyone: read the review first, see how many
	// targets are reachable for reason "open", grant them deliberately, then set
	// this. Admins still bypass (an explicit decision about a role), and a
	// safe-scoped target was already default-deny.
	RequireTargetGrant bool
	// AgentBrokerURL — PAM_AGENT_BROKER_URL — the address of the agent broker's
	// console (PAMv2's Phase 4): the portal opens it with the person's key, so
	// one sign-in serves both consoles. Unset offers nothing. An absolute https
	// URL (http only on a loopback host), with no query or fragment; set only
	// here, never in the console, because it says where people's keys go.
	AgentBrokerURL string
	// AgentBrokerListenAddr — PAM_AGENT_BROKER_LISTEN_ADDR — where the agent
	// broker listens when this process runs it (PAMv2's Phase 5, with
	// PAM_POLICY_FILE set): since Phase 7 its console and API are this
	// server's, under /agents/, and this listener is the agents' door, /mcp,
	// alone. Default ":8081".
	AgentBrokerListenAddr string

	// WinRMHTTPS uses HTTPS (5986) for WinRM; WinRMInsecure skips TLS verify (dev).
	WinRMHTTPS    bool
	WinRMInsecure bool
	// WinRMNTLM selects NTLMv2 auth (required by most AD-joined hosts).
	WinRMNTLM bool
	// ProxyWinRM enables an interactive WinRM command loop through the SSH proxy
	// (ssh <cred>@<winrm-target>@pam). Opt-in — off by default.
	ProxyWinRM bool
	// GuacdAddr enables RDP brokering via an Apache Guacamole guacd daemon.
	GuacdAddr string
	// GuacdRecordingPath makes guacd record RDP sessions server-side.
	GuacdRecordingPath string
	// GuacdRDPSecurity sets the RDP security mode ("nla", "tls", "rdp", …); empty
	// lets guacd negotiate. GuacdIgnoreCert disables RDP server-cert verification
	// (dev only — default false verifies the certificate).
	GuacdRDPSecurity string
	GuacdIgnoreCert  bool
	// RDPClipboard is the in-portal RDP clipboard policy: "allow" (default),
	// "readonly" (block paste into the target — no clipboard injection), or "deny"
	// (clipboard off both ways). Drive redirection is always disabled.
	RDPClipboard string
	// RDPClipboardAudit records what crosses that bridge (Phase 50): "off"
	// (default), "meta" (direction, mimetype, byte count, SHA-256) or "full"
	// (also the content, truncated). Content auditing is opt-in on purpose: a
	// privileged desktop's clipboard routinely carries a password an operator
	// just copied, and the audit trail is readable by every auditor.
	RDPClipboardAudit string
	// Banners (Phase 276) are the login banner and the session (recording
	// consent) notice, keyed "login"/"session" with per-language variants
	// "login_es"/"session_fr" — from PAM_BANNER_LOGIN, PAM_BANNER_SESSION and
	// PAM_BANNER_LOGIN_<XX> / PAM_BANNER_SESSION_<XX>. Empty = none shown.
	Banners map[string]string
	// RDPDrive / RDPPrinter / RDPAudio / RDPAudioIn are the deployment
	// ceilings for the RDP redirections (Phase 270): a target or grant may
	// list the matching right, but a redirection disabled here stays
	// disabled everywhere. Drive and printer default off (a file leaving
	// through a redirected drive leaves no record; SFTP is the audited
	// path), audio output on, audio input off.
	RDPDrive   bool
	RDPPrinter bool
	RDPAudio   bool
	RDPAudioIn bool

	// KEKProvider selects the vault Key Encryption Key backend:
	// "local" (default, dev/test — uses MasterKey) or "vault-transit".
	KEKProvider string
	// Transit* configure the HashiCorp Vault Transit KEK (production).
	TransitAddr  string
	TransitToken string
	TransitKey   string
	// AWS* configure the AWS KMS KEK (production).
	AWSKMSKeyID string
	AWSRegion   string
	// PKCS11* configure the on-prem HSM KEK (only in builds tagged "pkcs11").
	PKCS11Module     string
	PKCS11Pin        string
	PKCS11KeyLabel   string
	PKCS11TokenLabel string

	// LDAP* configure Active Directory / LDAP login. Empty LDAPURL disables it.
	LDAPURL                string
	LDAPBindDN             string
	LDAPBindPassword       string
	LDAPBaseDN             string
	LDAPUserFilter         string
	LDAPInsecureSkipVerify bool
	LDAPGroupAdmin         string
	LDAPGroupUser          string
	LDAPGroupAuditor       string
	LDAPGroupApprover      string

	// RADIUS* configure a RADIUS (RFC 2865) server as an identity source
	// (Phase 269). Empty RADIUSAddr disables it. RADIUSMode is "login" (the
	// server authenticates username + password, optionally challenging for a
	// one-time code, alongside LDAP/Entra in the chain) or "second_factor"
	// (a directory-authenticated user's one-time code is verified by the
	// server). RADIUSClass* map a Class attribute value returned on accept to
	// a role; RADIUSRole is the role when none matches (default user).
	// RADIUSRequireMessageAuthenticator (default true) refuses a server answer
	// that carries no Message-Authenticator: without one an answer can be
	// forged by a party on the network path (CVE-2024-3596). False is for a
	// server that cannot send it.
	RADIUSRequireMessageAuthenticator bool
	RADIUSAddr                        string
	RADIUSSecret                      string
	RADIUSNASIdentifier               string
	RADIUSMode                        string
	RADIUSRole                        string
	RADIUSClassAdmin                  string
	RADIUSClassUser                   string
	RADIUSClassAuditor                string
	RADIUSClassApprover               string
	// Entra* configure Microsoft Entra ID (Azure AD) login. Empty tenant disables it.
	EntraTenantID      string
	EntraClientID      string
	EntraClientSecret  string
	EntraScope         string
	EntraAuthorityHost string
	EntraRoleAdmin     string
	EntraRoleUser      string
	EntraRoleAuditor   string
	EntraRoleApprover  string

	// OIDC* configure the browser Authorization Code login flow. Empty issuer disables it.
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCRedirectURL  string
	OIDCScopes       string // space-separated; default "openid profile"
	OIDCAuthURL      string // optional; discovered from issuer if empty
	OIDCTokenURL     string
	OIDCJWKSURL      string
	OIDCRoleAdmin    string
	OIDCRoleUser     string
	OIDCRoleAuditor  string
	OIDCRoleApprover string
	PortalURL        string

	// SAML* configure the SAML 2.0 SP-initiated browser login flow (Phase 151),
	// for IdPs with no OIDC endpoint (on-prem ADFS, or a SAML-only Okta/
	// OneLogin/Entra application). Empty SP URL disables it — the same
	// presence-enables idiom as OIDCIssuer. Exactly one of the two IdP-metadata
	// sources must be set when enabled. The two *_FILE settings are env/IaC-only
	// (not hot-swappable): a stored override must never be able to point the
	// server at an arbitrary file on its own host.
	SAMLSPURL           string // PAMv1's public base URL, e.g. https://pam.example.com
	SAMLSPEntityID      string // optional; defaults to <SP URL>/api/auth/saml/metadata
	SAMLIDPMetadataURL  string // fetched once at build (and on hot-swap)
	SAMLIDPMetadataFile string // or the metadata document on disk (air-gapped sites)
	SAMLSPKeyFile       string // optional PEM RSA key: signs AuthnRequests, decrypts assertions
	SAMLSPCertFile      string // its certificate; published in the SP metadata
	SAMLNameAttr        string // optional assertion attribute for the username (default NameID)
	SAMLGroupAttr       string // optional comma-separated group attribute names (default: the common set)
	SAMLRoleAdmin       string
	SAMLRoleUser        string
	SAMLRoleAuditor     string
	SAMLRoleApprover    string
}

// commaList splits a comma-separated setting into trimmed, non-empty entries.
func commaList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// weakAPIKeyAllowed reports the PAM_ALLOW_WEAK_API_KEY escape hatch. Read here
// rather than through Load's `boolean` closure so the rule is usable from the
// refresh path too.
func weakAPIKeyAllowed() bool {
	v, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("PAM_ALLOW_WEAK_API_KEY")))
	return err == nil && v
}

// MinAPIKeyLen is the floor for the bootstrap key.
const MinAPIKeyLen = 16

// ValidateBootstrapAPIKey reports why key is unfit to be PAM_API_KEY.
//
// It is exported because the runtime secret refresh (Phase 78) adopts a new
// bootstrap key without going through Load, and originally applied ANY non-empty
// value — so a running server could accept a three-character admin key that the
// same binary would refuse to start with, and the next restart CrashLooped on the
// error the running process had walked past. One rule, both paths (Phase 80).
func ValidateBootstrapAPIKey(key, databaseURL string) error {
	if key == "" {
		return errors.New("PAM_API_KEY is required")
	}
	if len(key) < MinAPIKeyLen && databaseURL != "memory" && !weakAPIKeyAllowed() {
		// The bootstrap key is presented as the SSH/DB proxy password and grants
		// admin; the proxies now throttle guessing, but a real (non-demo)
		// deployment must not run on a short, human-chosen key. The in-memory demo
		// store and an explicit PAM_ALLOW_WEAK_API_KEY escape hatch are exempt so
		// the quickstart keeps working.
		return fmt.Errorf("PAM_API_KEY must be at least %d characters (set PAM_ALLOW_WEAK_API_KEY=true to override, e.g. for demos)", MinAPIKeyLen)
	}
	return nil
}

// Load reads the full configuration from PAM_* environment variables into a
// Config, applying defaults and validating as it goes. A required variable
// (API key, database URL, or the master key when the local KEK provider is
// used) that is missing is an error. It accumulates every problem rather than
// stopping at the first, so a misconfigured deployment surfaces all of its
// errors in one startup failure. A security toggle with a garbage value fails
// loud here rather than defaulting to a fail-open state.
func Load() (*Config, error) {
	var errs []string
	// boolean parses a strict bool (true/false/1/0/t/f/…) and records an error for
	// any other value rather than silently falling back — a garbage value on a
	// security toggle (MFA, recording, air-gap) must fail loud, not fail open.
	boolean := func(key string, def bool) bool {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			return def
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: invalid boolean %q (use true or false)", key, v))
			return def
		}
		return b
	}
	// integer parses an int and records an error for a non-integer value instead
	// of silently disabling the feature it configures.
	integer := func(key string, def int) int {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: invalid integer %q", key, v))
			return def
		}
		return n
	}
	cfg := &Config{
		ListenAddr:                 sharedSetting("PAM_LISTEN_ADDR", ":8080"),
		DatabaseURL:                sharedSetting("PAM_DATABASE_URL", ""),
		MasterKey:                  sharedSetting("PAM_MASTER_KEY", ""),
		APIKey:                     sharedSetting("PAM_API_KEY", ""),
		APIKeyMode:                 strings.ToLower(sharedSetting("PAM_API_KEY_MODE", APIKeyModeBootstrap)),
		BreakGlassKeyHash:          os.Getenv("PAM_BREAK_GLASS_KEY_HASH"),
		SSHAddr:                    getenv("PAM_SSH_ADDR", ":2222"),
		DBAddr:                     getenv("PAM_DB_ADDR", "off"),
		MSSQLAddr:                  getenv("PAM_MSSQL_ADDR", "off"),
		MySQLAddr:                  getenv("PAM_MYSQL_ADDR", "off"),
		WebAddr:                    getenv("PAM_WEB_ADDR", "off"),
		WebPublicURL:               os.Getenv("PAM_WEB_PUBLIC_URL"),
		WebUpstreamCA:              os.Getenv("PAM_WEB_UPSTREAM_CA"),
		WebUpstreamTLSVerify:       boolean("PAM_WEB_UPSTREAM_TLS_VERIFY", false),
		SSHHostKeyPath:             os.Getenv("PAM_SSH_HOST_KEY"),
		SSHCAKeyPath:               os.Getenv("PAM_SSH_CA_KEY"),
		SSHCertTTL:                 time.Duration(integer("PAM_SSH_CERT_TTL_MIN", 2)) * time.Minute,
		SSHCAProvider:              getenv("PAM_SSH_CA_PROVIDER", "local"),
		SSHCAPKCS11Module:          firstSet(os.Getenv("PAM_SSH_CA_PKCS11_MODULE"), os.Getenv("PAM_KEK_PKCS11_MODULE")),
		SSHCAPKCS11Pin:             firstSet(os.Getenv("PAM_SSH_CA_PKCS11_PIN"), os.Getenv("PAM_KEK_PKCS11_PIN")),
		SSHCAPKCS11Token:           firstSet(os.Getenv("PAM_SSH_CA_PKCS11_TOKEN_LABEL"), os.Getenv("PAM_KEK_PKCS11_TOKEN_LABEL")),
		SSHCAPKCS11KeyLabel:        getenv("PAM_SSH_CA_PKCS11_KEY_LABEL", "pamv2-ssh-ca"),
		SSHCATransitAddr:           firstSet(os.Getenv("PAM_SSH_CA_TRANSIT_ADDR"), os.Getenv("PAM_KEK_TRANSIT_ADDR")),
		SSHCATransitToken:          firstSet(os.Getenv("PAM_SSH_CA_TRANSIT_TOKEN"), os.Getenv("PAM_KEK_TRANSIT_TOKEN")),
		SSHCATransitKey:            os.Getenv("PAM_SSH_CA_TRANSIT_KEY"),
		SSHOperatorCertTTL:         time.Duration(integer("PAM_SSH_OPERATOR_CERT_TTL_MIN", 10)) * time.Minute,
		SSHKnownHosts:              sharedSetting("PAM_SSH_KNOWN_HOSTS", ""),
		SSHSFTPMode:                strings.ToLower(getenv("PAM_SSH_SFTP", "allow")),
		SSHSFTPCapture:             strings.ToLower(getenv("PAM_SSH_SFTP_CAPTURE", "off")),
		SSHSFTPCaptureMaxMB:        integer("PAM_SSH_SFTP_CAPTURE_MAX_MB", 0),
		ICAPURL:                    getenv("PAM_ICAP_URL", ""),
		ICAPDesktop:                strings.ToLower(getenv("PAM_ICAP_DESKTOP", "off")),
		ICAPDesktopMaxMB:           integer("PAM_ICAP_DESKTOP_MAX_MB", 25),
		SSHJumpHost:                os.Getenv("PAM_SSH_JUMP_HOST"),
		SSHJumpUser:                os.Getenv("PAM_SSH_JUMP_USER"),
		SSHJumpKey:                 os.Getenv("PAM_SSH_JUMP_KEY"),
		RecordingDir:               getenv("PAM_RECORDING_DIR", "recordings"),
		LogLevel:                   sharedSetting("PAM_LOG_LEVEL", "info"),
		LogFormat:                  sharedSetting("PAM_LOG_FORMAT", "json"),
		TLSCert:                    sharedSetting("PAM_TLS_CERT", ""),
		TLSKey:                     sharedSetting("PAM_TLS_KEY", ""),
		AuthRatePerMin:             integer("PAM_AUTH_RATE_LIMIT", 20),
		TrustedProxyHops:           integer("PAM_TRUSTED_PROXY_HOPS", 0),
		SourceAllowlist:            os.Getenv("PAM_SOURCE_ALLOWLIST"),
		ProxyAuthRatePerMin:        integer("PAM_PROXY_AUTH_RATE_LIMIT", 10),
		RequireHTTPS:               boolean("PAM_REQUIRE_HTTPS", false),
		ClientCAFile:               os.Getenv("PAM_CLIENT_CA_FILE"),
		ClientCRLFile:              os.Getenv("PAM_CLIENT_CRL_FILE"),
		ClientCertName:             os.Getenv("PAM_CLIENT_CERT_NAME"),
		ClientCertMFA:              boolean("PAM_CLIENT_CERT_MFA", false),
		ClientCertHeader:           sharedSetting("PAM_CLIENT_CERT_HEADER", ""),
		ClientCertProxies:          sharedSetting("PAM_CLIENT_CERT_PROXIES", ""),
		EscrowRecipientFile:        os.Getenv("PAM_ESCROW_RECIPIENT_FILE"),
		EscrowDir:                  os.Getenv("PAM_ESCROW_DIR"),
		EscrowIntervalHours:        integer("PAM_ESCROW_INTERVAL_HOURS", 24),
		EscrowExclude:              os.Getenv("PAM_ESCROW_EXCLUDE"),
		RotationNoticeHosts:        os.Getenv("PAM_ROTATION_NOTICE_HOSTS"),
		SSHKeyScanIntervalHours:    integer("PAM_SSH_KEY_SCAN_INTERVAL_HOURS", 0),
		DirectoryGroupsFile:        os.Getenv("PAM_DIRECTORY_GROUPS_FILE"),
		DirectoryGroupBindDN:       os.Getenv("PAM_DIRECTORY_GROUP_BIND_DN"),
		DirectoryGroupBindPassword: os.Getenv("PAM_DIRECTORY_GROUP_BIND_PASSWORD"),
		DirectoryGroupReconcileMin: integer("PAM_DIRECTORY_GROUP_RECONCILE_MIN", 15),
		RotationNoticeCA:           os.Getenv("PAM_ROTATION_NOTICE_CA"),
		AuditCheckpointDir:         os.Getenv("PAM_AUDIT_CHECKPOINT_DIR"),
		AuditCheckpointIntervalMin: integer("PAM_AUDIT_CHECKPOINT_INTERVAL_MIN", 60),
		EvidenceS3Endpoint:         strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_ENDPOINT")),
		EvidenceS3Bucket:           strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_BUCKET")),
		EvidenceS3Region:           strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_REGION")),
		EvidenceS3Prefix:           strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_PREFIX")),
		EvidenceS3AccessKey:        strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_ACCESS_KEY")),
		EvidenceS3SecretKey:        os.Getenv("PAM_EVIDENCE_S3_SECRET_KEY"),
		EvidenceS3RetainDays:       integer("PAM_EVIDENCE_S3_RETAIN_DAYS", 0),
		EvidenceS3Store:            os.Getenv("PAM_EVIDENCE_S3_STORE"),
		EvidenceS3AllowHTTP:        boolean("PAM_EVIDENCE_S3_ALLOW_HTTP", false),
		RequireDBClientTLS:         boolean("PAM_REQUIRE_DB_CLIENT_TLS", false),
		DBUpstreamCA:               os.Getenv("PAM_DB_UPSTREAM_CA"),
		DBUpstreamTLSVerify:        boolean("PAM_DB_UPSTREAM_TLS_VERIFY", false),
		AuditHMACKey:               sharedSetting("PAM_AUDIT_HMAC_KEY", ""),
		AuditForwardAddr:           os.Getenv("PAM_AUDIT_FORWARD_ADDR"),
		AuditForwardProto:          strings.ToLower(getenv("PAM_AUDIT_FORWARD_PROTO", "udp")),
		AuditForwardFormat:         strings.ToLower(getenv("PAM_AUDIT_FORWARD_FORMAT", "rfc5424")),
		AuditForwardCA:             os.Getenv("PAM_AUDIT_FORWARD_CA"),
		AuditForwardIntervalSec:    integer("PAM_AUDIT_FORWARD_INTERVAL_SEC", 10),
		AuditSignSeed:              os.Getenv("PAM_AUDIT_SIGN_SEED"),
		RevealDisabled:             boolean("PAM_REVEAL_DISABLED", false),
		BreakGlassThreshold:        integer("PAM_BREAK_GLASS_THRESHOLD", 0),
		BreakGlassShares:           integer("PAM_BREAK_GLASS_SHARES", 5),
		BreakGlassTTL:              time.Duration(integer("PAM_BREAK_GLASS_TTL_MIN", 15)) * time.Minute,
		AlertWebhook:               os.Getenv("PAM_ALERT_WEBHOOK"),
		AlertWebhookSecret:         sharedSetting("PAM_ALERT_WEBHOOK_SECRET", ""),
		AlertSyslog:                os.Getenv("PAM_ALERT_SYSLOG"),
		AlertEmailSMTP:             os.Getenv("PAM_ALERT_EMAIL_SMTP"),
		AlertEmailFrom:             os.Getenv("PAM_ALERT_EMAIL_FROM"),
		AlertEmailTo:               os.Getenv("PAM_ALERT_EMAIL_TO"),
		AlertEmailUser:             os.Getenv("PAM_ALERT_EMAIL_USER"),
		AlertEmailPass:             os.Getenv("PAM_ALERT_EMAIL_PASS"),
		MFARequired:                boolean("PAM_MFA_REQUIRED", false),
		SessionMFA:                 boolean("PAM_SESSION_MFA", false),
		RequireConnectReason:       boolean("PAM_REQUIRE_CONNECT_REASON", false),
		WebAuthnRPID:               os.Getenv("PAM_WEBAUTHN_RP_ID"),
		WebAuthnRPOrigin:           os.Getenv("PAM_WEBAUTHN_RP_ORIGIN"),
		RotateInterval:             time.Duration(integer("PAM_ROTATE_INTERVAL_MIN", 0)) * time.Minute,
		RotateMaxAge:               time.Duration(integer("PAM_ROTATE_MAX_AGE_HOURS", 0)) * time.Hour,
		RotateAfterSession:         boolean("PAM_ROTATE_AFTER_SESSION", false),
		RequireRecording:           boolean("PAM_REQUIRE_RECORDING", false),
		SSHPortForward:             boolean("PAM_SSH_PORT_FORWARD", true),
		TCPCapture:                 boolean("PAM_TCP_CAPTURE", false),
		TCPCaptureMaxMB:            integer("PAM_TCP_CAPTURE_MAX_MB", 100),
		RequireSupervision:         boolean("PAM_REQUIRE_LIVE_SUPERVISION", false),
		SupervisionTimeout:         time.Duration(integer("PAM_LIVE_SUPERVISION_TIMEOUT_SEC", 120)) * time.Second,
		MaxSessionsPerUser:         integer("PAM_MAX_SESSIONS_PER_USER", 0),
		MaxSessionsTotal:           integer("PAM_MAX_SESSIONS_TOTAL", 0),
		SessionMaxDuration:         time.Duration(integer("PAM_SESSION_MAX_MIN", 0)) * time.Minute,
		SessionIdleTimeout:         time.Duration(integer("PAM_SESSION_IDLE_MIN", 0)) * time.Minute,
		EncryptRecordings:          boolean("PAM_RECORDING_ENCRYPT", false),
		OpaqueRecordingNames:       boolean("PAM_RECORDING_OPAQUE_NAMES", false),
		Banners:                    bannersFromEnv(),
		RDPDrive:                   boolean("PAM_RDP_DRIVE", false),
		RDPPrinter:                 boolean("PAM_RDP_PRINTER", false),
		RDPAudio:                   boolean("PAM_RDP_AUDIO", true),
		RDPAudioIn:                 boolean("PAM_RDP_AUDIO_IN", false),
		RDPClipboardAudit:          strings.ToLower(getenv("PAM_RDP_CLIPBOARD_AUDIT", "off")),
		MaxRecordingMB:             integer("PAM_MAX_RECORDING_MB", 0),
		RecordingRetentionDays:     integer("PAM_RECORDING_RETENTION_DAYS", 0),
		AuditRetentionDays:         integer("PAM_AUDIT_RETENTION_DAYS", 0),
		RetentionIntervalHours:     integer("PAM_RETENTION_INTERVAL_HOURS", 24),
		RetentionArchiveDir:        os.Getenv("PAM_RETENTION_ARCHIVE_DIR"),
		RequireApproval:            boolean("PAM_REQUIRE_APPROVAL", false),
		ApprovalWindow:             time.Duration(integer("PAM_APPROVAL_WINDOW_MIN", 60)) * time.Minute,
		ApprovalTimeout:            time.Duration(integer("PAM_APPROVAL_TIMEOUT_MIN", 0)) * time.Minute,
		ReportDigestTo:             os.Getenv("PAM_REPORT_DIGEST_TO"),
		ReportDigestHour:           integer("PAM_REPORT_DIGEST_HOUR", 6),
		TelnetEnabled:              boolean("PAM_TELNET_ENABLED", false),
		ApprovalCommentRequired:    boolean("PAM_APPROVAL_COMMENT_REQUIRED", false),
		RequireTicket:              boolean("PAM_REQUIRE_TICKET", false),
		RevalidateTicket:           boolean("PAM_TICKET_REVALIDATE", false),
		TicketPattern:              os.Getenv("PAM_TICKET_PATTERN"),
		TicketValidateURL:          os.Getenv("PAM_TICKET_VALIDATE_URL"),
		TicketProvider:             strings.ToLower(strings.TrimSpace(os.Getenv("PAM_TICKET_PROVIDER"))),
		TicketURL:                  os.Getenv("PAM_TICKET_URL"),
		TicketUser:                 os.Getenv("PAM_TICKET_USER"),
		TicketToken:                os.Getenv("PAM_TICKET_TOKEN"),
		TicketStates:               commaList(os.Getenv("PAM_TICKET_STATES")),
		TicketActorFields:          commaList(os.Getenv("PAM_TICKET_ACTOR_FIELDS")),
		TicketRequireWindow:        boolean("PAM_TICKET_REQUIRE_WINDOW", true),
		// Binding the ticket to the person is the point of a first-class
		// connector, so it is ON by default. Off, a ticket number works as a
		// shared password.
		TicketBindActor:      boolean("PAM_TICKET_BIND_ACTOR", true),
		ApprovalsRequired:    integer("PAM_APPROVALS_REQUIRED", 1),
		RequireReason:        boolean("PAM_REQUIRE_REASON", false),
		OneTimeAccess:        boolean("PAM_ACCESS_ONE_TIME", false),
		VendorAttestURL:      getenv("PAM_VENDOR_ATTEST_URL", ""),
		VendorSweepInterval:  time.Duration(integer("PAM_VENDOR_SWEEP_INTERVAL_MIN", 0)) * time.Minute,
		PostureAttestURL:     getenv("PAM_POSTURE_ATTEST_URL", ""),
		OnCallAttestURL:      getenv("PAM_ONCALL_ATTEST_URL", ""),
		DeviceHeader:         sharedSetting("PAM_DEVICE_HEADER", ""),
		AirGap:               boolean("PAM_OT_AIRGAP", false),
		CheckoutTTL:          time.Duration(integer("PAM_CHECKOUT_TTL_MIN", 30)) * time.Minute,
		UserTokenTTL:         time.Duration(integer("PAM_USER_TOKEN_TTL_HOURS", 0)) * time.Hour,
		PersonalTokenMaxDays: integer("PAM_PERSONAL_TOKEN_MAX_DAYS", 90),
		LoginTTLHours:        integer("PAM_LOGIN_TTL_HOURS", 12),
		LoginIdleMin:         integer("PAM_LOGIN_IDLE_MIN", 0),
		MFARescueFourEyes:    boolean("PAM_MFA_RESCUE_FOUR_EYES", false),
		SSHKeyRemoval:        boolean("PAM_SSH_KEY_REMOVAL", false),
		DeletedKeepDays:      integer("PAM_DELETED_KEEP_DAYS", 0),
		MFARememberMin:       integer("PAM_MFA_REMEMBER_MIN", 0),
		ProxyPublicKeyLogin:  boolean("PAM_PROXY_PUBLICKEY_LOGIN", false),
		CheckoutMaxExtend:    time.Duration(integer("PAM_CHECKOUT_MAX_EXTEND_MIN", 240)) * time.Minute,
		ShareInviteTTL:       time.Duration(integer("PAM_SESSION_SHARE_INVITE_TTL_SEC", 900)) * time.Second,
		ApprovalInviteTTL:    time.Duration(integer("PAM_APPROVAL_INVITE_TTL_MIN", 1440)) * time.Minute,
		SlackWebhookURL:      getenv("PAM_SLACK_WEBHOOK_URL", ""),
		SlackSigningSecret:   getenv("PAM_SLACK_SIGNING_SECRET", ""),
		ShareGuestSessionTTL: time.Duration(integer("PAM_SESSION_SHARE_GUEST_TTL_MIN", 240)) * time.Minute,
		AllowedProtocols:     os.Getenv("PAM_ALLOWED_PROTOCOLS"),
		CommandDenyFile:      sharedSetting("PAM_COMMAND_DENY_FILE", ""),
		CommandAllowFile:     os.Getenv("PAM_COMMAND_ALLOW_FILE"),
		SSHSFTPDenyFile:      os.Getenv("PAM_SSH_SFTP_DENY_FILE"),
		DBStepUpFile:         os.Getenv("PAM_DB_STEPUP_FILE"),
		DBStepUpTTL:          time.Duration(integer("PAM_DB_STEPUP_TTL_SEC", 120)) * time.Second,

		AnalyticsInterval: time.Duration(integer("PAM_ANALYTICS_INTERVAL_MIN", 0)) * time.Minute,
		AnalyticsWindow:   time.Duration(integer("PAM_ANALYTICS_WINDOW_MIN", 60)) * time.Minute,
		AnalyticsAutoKill: boolean("PAM_ANALYTICS_AUTO_KILL", false),
		// 30 days of history for the novelty signal. On by default because a
		// nil baseline simply removes the signal — it never produces a false
		// positive — and because the first-run alert storm it might have caused
		// is already prevented by only scoring actors that HAVE history.
		AnalyticsBaselineDays:      integer("PAM_ANALYTICS_BASELINE_DAYS", 30),
		AnalyticsSweepLimit:        integer("PAM_ANALYTICS_SWEEP_LIMIT", 5),
		AnalyticsMintLimit:         integer("PAM_ANALYTICS_MINT_LIMIT", 3),
		AnalyticsAutoStepUp:        boolean("PAM_ANALYTICS_AUTO_STEPUP", false),
		AnalyticsBusinessStart:     integer("PAM_ANALYTICS_BUSINESS_START", 7),
		AnalyticsBusinessEnd:       integer("PAM_ANALYTICS_BUSINESS_END", 20),
		AnalyticsTimezone:          os.Getenv("PAM_ANALYTICS_TIMEZONE"),
		AppSecretsEnabled:          boolean("PAM_APP_SECRETS_ENABLED", false),
		AppOIDCIssuer:              os.Getenv("PAM_APP_OIDC_ISSUER"),
		AppOIDCAudience:            os.Getenv("PAM_APP_OIDC_AUDIENCE"),
		AppOIDCJWKSURL:             os.Getenv("PAM_APP_OIDC_JWKS_URL"),
		ScimEnabled:                boolean("PAM_SCIM_ENABLED", false),
		EndpointAgentsEnabled:      boolean("PAM_ENDPOINT_AGENTS_ENABLED", false),
		SessionForensics:           boolean("PAM_SESSION_FORENSICS", false),
		SessionForensicsMaxEvents:  integer("PAM_SESSION_FORENSICS_MAX_EVENTS", 500),
		SessionForensicsTimeoutSec: integer("PAM_SESSION_FORENSICS_TIMEOUT_SEC", 30),
		K8sCAFile:                  sharedSetting("PAM_K8S_CA_FILE", ""),
		K8sInsecureSkipVerify:      boolean("PAM_K8S_INSECURE_SKIP_VERIFY", false),
		K8sTimeoutSec:              integer("PAM_K8S_TIMEOUT_SEC", 30),
		K8sMaxResponseKB:           integer("PAM_K8S_MAX_RESPONSE_KB", 1024),
		K8sExecSessions:            boolean("PAM_K8S_EXEC_SESSIONS", false),
		BrokerAuditKey:             os.Getenv("PAM_BROKER_AUDIT_KEY"),
		BrokerAuditSignSeed:        os.Getenv("PAM_BROKER_AUDIT_SIGN_SEED"),
		CertRemindDays:             integer("PAM_CERT_REMIND_DAYS", 7),
		PasswordMinLength:          integer("PAM_PASSWORD_MIN_LENGTH", 24),
		DoubleLockMinLength:        integer("PAM_DOUBLELOCK_MIN_LENGTH", 0),
		PasswordMinLower:           integer("PAM_PASSWORD_MIN_LOWER", 1),
		PasswordMinUpper:           integer("PAM_PASSWORD_MIN_UPPER", 1),
		PasswordMinDigit:           integer("PAM_PASSWORD_MIN_DIGIT", 1),
		PasswordMinSymbol:          integer("PAM_PASSWORD_MIN_SYMBOL", 1),
		PasswordHistoryCount:       integer("PAM_PASSWORD_HISTORY_COUNT", 0),
		RotatePrevalidate:          boolean("PAM_ROTATE_PREVALIDATE", false),
		SecretVersions:             integer("PAM_SECRET_VERSIONS", 0),
		CredentialFileMaxKB:        integer("PAM_CREDENTIAL_FILE_MAX_KB", 1024),
		ExtensionTokenTTLHours:     integer("PAM_EXTENSION_TOKEN_TTL_HOURS", 24),
		ConjurRefreshMin:           integer("PAM_CONJUR_REFRESH_MIN", 0),
		RequireTargetGrant:         boolean("PAM_REQUIRE_TARGET_GRANT", false),
		AgentBrokerURL:             strings.TrimSpace(os.Getenv("PAM_AGENT_BROKER_URL")),
		AgentBrokerListenAddr:      getenv("PAM_AGENT_BROKER_LISTEN_ADDR", ":8081"),
		BrokerAuditSignPrev:        getenv("PAM_BROKER_AUDIT_SIGN_PREV", ""),

		WinRMHTTPS:         boolean("PAM_WINRM_HTTPS", true), // default HTTPS
		WinRMInsecure:      boolean("PAM_WINRM_INSECURE_SKIP_VERIFY", false),
		WinRMNTLM:          os.Getenv("PAM_WINRM_AUTH") == "ntlm",
		ProxyWinRM:         boolean("PAM_PROXY_WINRM", false),
		GuacdAddr:          os.Getenv("PAM_GUACD_ADDR"),
		GuacdRecordingPath: os.Getenv("PAM_GUACD_RECORDING_PATH"),
		GuacdRDPSecurity:   os.Getenv("PAM_GUACD_RDP_SECURITY"),
		GuacdIgnoreCert:    boolean("PAM_GUACD_IGNORE_CERT", false),
		RDPClipboard:       strings.ToLower(getenv("PAM_RDP_CLIPBOARD", "allow")),
		KEKProvider:        getenv("PAM_KEK_PROVIDER", "local"),
		TransitAddr:        os.Getenv("PAM_KEK_TRANSIT_ADDR"),
		TransitToken:       os.Getenv("PAM_KEK_TRANSIT_TOKEN"),
		TransitKey:         os.Getenv("PAM_KEK_TRANSIT_KEY"),
		AWSKMSKeyID:        os.Getenv("PAM_KEK_AWS_KEY_ID"),
		AWSRegion:          os.Getenv("PAM_KEK_AWS_REGION"),
		PKCS11Module:       os.Getenv("PAM_KEK_PKCS11_MODULE"),
		PKCS11Pin:          os.Getenv("PAM_KEK_PKCS11_PIN"),
		PKCS11KeyLabel:     os.Getenv("PAM_KEK_PKCS11_KEY_LABEL"),
		PKCS11TokenLabel:   os.Getenv("PAM_KEK_PKCS11_TOKEN_LABEL"),

		LDAPURL:                os.Getenv("PAM_LDAP_URL"),
		LDAPBindDN:             os.Getenv("PAM_LDAP_BIND_DN"),
		LDAPBindPassword:       os.Getenv("PAM_LDAP_BIND_PASSWORD"),
		LDAPBaseDN:             os.Getenv("PAM_LDAP_BASE_DN"),
		LDAPUserFilter:         os.Getenv("PAM_LDAP_USER_FILTER"),
		LDAPInsecureSkipVerify: boolean("PAM_LDAP_INSECURE_SKIP_VERIFY", false),
		LDAPGroupAdmin:         os.Getenv("PAM_LDAP_GROUP_ADMIN"),
		LDAPGroupUser:          os.Getenv("PAM_LDAP_GROUP_USER"),
		LDAPGroupAuditor:       os.Getenv("PAM_LDAP_GROUP_AUDITOR"),
		LDAPGroupApprover:      os.Getenv("PAM_LDAP_GROUP_APPROVER"),

		SSHHostKeyCheck:                   strings.ToLower(getenv("PAM_SSH_HOST_KEY_CHECK", "tofu")),
		RADIUSAddr:                        os.Getenv("PAM_RADIUS_ADDR"),
		RADIUSSecret:                      os.Getenv("PAM_RADIUS_SECRET"),
		RADIUSNASIdentifier:               getenv("PAM_RADIUS_NAS_ID", "pamv1"),
		RADIUSRequireMessageAuthenticator: boolean("PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR", true),
		RADIUSMode:                        strings.ToLower(getenv("PAM_RADIUS_MODE", "login")),
		RADIUSRole:                        strings.ToLower(getenv("PAM_RADIUS_ROLE", "user")),
		RADIUSClassAdmin:                  os.Getenv("PAM_RADIUS_CLASS_ADMIN"),
		RADIUSClassUser:                   os.Getenv("PAM_RADIUS_CLASS_USER"),
		RADIUSClassAuditor:                os.Getenv("PAM_RADIUS_CLASS_AUDITOR"),
		RADIUSClassApprover:               os.Getenv("PAM_RADIUS_CLASS_APPROVER"),
		EntraTenantID:                     os.Getenv("PAM_ENTRA_TENANT_ID"),
		EntraClientID:                     os.Getenv("PAM_ENTRA_CLIENT_ID"),
		EntraClientSecret:                 os.Getenv("PAM_ENTRA_CLIENT_SECRET"),
		EntraScope:                        os.Getenv("PAM_ENTRA_SCOPE"),
		EntraAuthorityHost:                os.Getenv("PAM_ENTRA_AUTHORITY_HOST"),
		EntraRoleAdmin:                    os.Getenv("PAM_ENTRA_ROLE_ADMIN"),
		EntraRoleUser:                     os.Getenv("PAM_ENTRA_ROLE_USER"),
		EntraRoleAuditor:                  os.Getenv("PAM_ENTRA_ROLE_AUDITOR"),
		EntraRoleApprover:                 os.Getenv("PAM_ENTRA_ROLE_APPROVER"),

		OIDCIssuer:       os.Getenv("PAM_OIDC_ISSUER"),
		OIDCClientID:     os.Getenv("PAM_OIDC_CLIENT_ID"),
		OIDCClientSecret: os.Getenv("PAM_OIDC_CLIENT_SECRET"),
		OIDCRedirectURL:  os.Getenv("PAM_OIDC_REDIRECT_URL"),
		OIDCScopes:       os.Getenv("PAM_OIDC_SCOPES"),
		OIDCAuthURL:      os.Getenv("PAM_OIDC_AUTH_URL"),
		OIDCTokenURL:     os.Getenv("PAM_OIDC_TOKEN_URL"),
		OIDCJWKSURL:      os.Getenv("PAM_OIDC_JWKS_URL"),
		OIDCRoleAdmin:    os.Getenv("PAM_OIDC_ROLE_ADMIN"),
		OIDCRoleUser:     os.Getenv("PAM_OIDC_ROLE_USER"),
		OIDCRoleAuditor:  os.Getenv("PAM_OIDC_ROLE_AUDITOR"),
		OIDCRoleApprover: os.Getenv("PAM_OIDC_ROLE_APPROVER"),
		PortalURL:        os.Getenv("PAM_PORTAL_URL"),

		SAMLSPURL:           os.Getenv("PAM_SAML_SP_URL"),
		SAMLSPEntityID:      os.Getenv("PAM_SAML_SP_ENTITY_ID"),
		SAMLIDPMetadataURL:  os.Getenv("PAM_SAML_IDP_METADATA_URL"),
		SAMLIDPMetadataFile: os.Getenv("PAM_SAML_IDP_METADATA_FILE"),
		SAMLSPKeyFile:       os.Getenv("PAM_SAML_SP_KEY_FILE"),
		SAMLSPCertFile:      os.Getenv("PAM_SAML_SP_CERT_FILE"),
		SAMLNameAttr:        os.Getenv("PAM_SAML_NAME_ATTR"),
		SAMLGroupAttr:       os.Getenv("PAM_SAML_GROUP_ATTR"),
		SAMLRoleAdmin:       os.Getenv("PAM_SAML_ROLE_ADMIN"),
		SAMLRoleUser:        os.Getenv("PAM_SAML_ROLE_USER"),
		SAMLRoleAuditor:     os.Getenv("PAM_SAML_ROLE_AUDITOR"),
		SAMLRoleApprover:    os.Getenv("PAM_SAML_ROLE_APPROVER"),
	}
	// Normalize the disable sentinel so "off"/"OFF"/"Off" all disable the proxy.
	if strings.EqualFold(cfg.SSHAddr, "off") {
		cfg.SSHAddr = "off"
	}
	if strings.EqualFold(cfg.DBAddr, "off") {
		cfg.DBAddr = "off"
	}
	if strings.EqualFold(cfg.MySQLAddr, "off") || cfg.MySQLAddr == "" {
		cfg.MySQLAddr = "off"
	}
	if strings.EqualFold(cfg.WebAddr, "off") || cfg.WebAddr == "" {
		cfg.WebAddr = "off"
	}
	if strings.EqualFold(cfg.MSSQLAddr, "off") {
		cfg.MSSQLAddr = "off"
	}

	errs = append(errs, validate(cfg)...)
	if len(errs) > 0 {
		return nil, fmt.Errorf("config: %s", strings.Join(errs, "; "))
	}
	return cfg, nil
}

// validate checks a loaded Config as a whole — required settings, ranges, and
// combinations that are only wrong together — and returns every problem it
// finds. Load runs it after parsing, so a deployment sees its parse errors
// first and its validation errors after, in one startup failure.

// retiredBrokerSettings are the settings of this server's own broker, which
// gave way to the agent broker in PAMv2's Phase 5: validate refuses each one
// that is still set. The three keys of its old chain (PAM_BROKER_AUDIT_KEY,
// PAM_BROKER_AUDIT_SIGN_SEED, PAM_BROKER_AUDIT_SIGN_PREV) are read still.
var retiredBrokerSettings = []string{
	"PAM_BROKER_POLICY_FILE",
	"PAM_BROKER_TOKEN_TTL_MIN",
	"PAM_BROKER_MAX_ARG_BYTES",
	"PAM_BROKER_MAX_RESULT_BYTES",
	"PAM_BROKER_BUDGET_PER_DAY",
	"PAM_BROKER_RATE_PER_MIN",
	"PAM_BROKER_AUDIT_CHECKPOINT_EVERY",
	"PAM_BROKER_TRUST_DOMAIN_JWKS",
	"PAM_BROKER_TRUST_DOMAIN",
	"PAM_BROKER_AUDIENCE",
	"PAM_BROKER_MAX_DELEGATION_DEPTH",
	"PAM_BROKER_REQUIRE_ENROLLED_SVID",
	"PAM_BROKER_REQUIRE_KNOWN_OWNER",
	"PAM_BROKER_POSTURE_REQUIRED",
	"PAM_BROKER_REQUIRE_POP",
	"PAM_BROKER_MAX_CALLS_PER_TOKEN",
	"PAM_BROKER_PUBLIC_URL",
	"PAM_BROKER_TOKEN_EXCHANGE",
	"PAM_BROKER_EXCHANGE_TTL_MIN",
	"PAM_BROKER_TOKEN_SIGN_SEED",
}

func validate(cfg *Config) []string {
	var errs []string
	// MasterKey is required only for the local KEK provider; a KMS-backed
	// provider (e.g. vault-transit) holds the key material instead. The KEK
	// factory validates provider-specific settings at startup.
	if cfg.KEKProvider == "local" && cfg.MasterKey == "" {
		errs = append(errs, "PAM_MASTER_KEY is required for the local KEK (generate one with: pam-server -genkey), or set PAM_KEK_PROVIDER")
	}
	if cfg.APIKeyMode != APIKeyModeBootstrap && cfg.APIKeyMode != APIKeyModeAlways {
		errs = append(errs, fmt.Sprintf("PAM_API_KEY_MODE must be %s or %s, got %q", APIKeyModeBootstrap, APIKeyModeAlways, cfg.APIKeyMode))
	}
	if cfg.APIKey == "" {
		errs = append(errs, "PAM_API_KEY is required")
	} else if err := ValidateBootstrapAPIKey(cfg.APIKey, cfg.DatabaseURL); err != nil {
		// The bootstrap key is presented as the SSH/DB proxy password and grants
		// admin; the proxies now throttle guessing, but a real (non-demo) deployment
		// must not run on a short, human-chosen key. The in-memory demo store and an
		// explicit PAM_ALLOW_WEAK_API_KEY escape hatch are exempt so the quickstart
		// keeps working.
		errs = append(errs, err.Error())
	}
	if cfg.DatabaseURL == "" {
		errs = append(errs, `PAM_DATABASE_URL is required (postgres://... or "memory" for an ephemeral demo)`)
	}
	// TLS must be all-or-nothing: one of cert/key set without the other would
	// silently downgrade the control plane to plaintext HTTP.
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		errs = append(errs, "PAM_TLS_CERT and PAM_TLS_KEY must both be set (HTTPS) or both empty (HTTP)")
	}
	// A certificate reaches the server over its own TLS, or in the header of
	// a proxy the deployment trusts; a client CA with neither signs nobody in
	// (PAMv2's Phase 19), and a header with no trusted hop would let anyone
	// assert a certificate they hold no key for.
	switch {
	case cfg.ClientCAFile != "" && cfg.TLSCert == "" && cfg.ClientCertHeader == "":
		errs = append(errs, "PAM_CLIENT_CA_FILE needs PAM_TLS_CERT and PAM_TLS_KEY, or PAM_CLIENT_CERT_HEADER behind a trusted proxy")
	case cfg.ClientCertHeader != "" && cfg.ClientCAFile == "":
		errs = append(errs, "PAM_CLIENT_CERT_HEADER needs PAM_CLIENT_CA_FILE: a forwarded certificate is still verified")
	case cfg.ClientCertHeader != "" && cfg.TrustedProxyHops <= 0:
		errs = append(errs, "PAM_CLIENT_CERT_HEADER needs PAM_TRUSTED_PROXY_HOPS above 0: the header is believed only from a trusted proxy")
	case cfg.ClientCertHeader != "" && cfg.ClientCertProxies == "":
		errs = append(errs, "PAM_CLIENT_CERT_HEADER needs PAM_CLIENT_CERT_PROXIES: the addresses of the proxies that may set it, since a header proves no key")
	case cfg.ClientCertProxies != "" && cfg.ClientCertHeader == "":
		errs = append(errs, "PAM_CLIENT_CERT_PROXIES needs PAM_CLIENT_CERT_HEADER")
	case (cfg.ClientCRLFile != "" || cfg.ClientCertName != "" || cfg.ClientCertMFA) && cfg.ClientCAFile == "":
		errs = append(errs, "PAM_CLIENT_CRL_FILE, PAM_CLIENT_CERT_NAME and PAM_CLIENT_CERT_MFA need PAM_CLIENT_CA_FILE")
	}
	if _, err := clientcert.ParseProxies(cfg.ClientCertProxies); err != nil {
		errs = append(errs, "PAM_CLIENT_CERT_PROXIES: "+err.Error())
	}
	// An escrow export is sealed to a recipient and written to a directory:
	// one without the other writes nothing anyone asked for (PAMv2's Phase 20).
	switch {
	case cfg.EscrowRecipientFile != "" && cfg.EscrowDir == "":
		errs = append(errs, "PAM_ESCROW_RECIPIENT_FILE needs PAM_ESCROW_DIR, where the exports are written")
	case cfg.EscrowDir != "" && cfg.EscrowRecipientFile == "":
		errs = append(errs, "PAM_ESCROW_DIR needs PAM_ESCROW_RECIPIENT_FILE, the public key every export is sealed to")
	case cfg.EscrowIntervalHours < 1 || cfg.EscrowIntervalHours > 24*31:
		errs = append(errs, "PAM_ESCROW_INTERVAL_HOURS must be between 1 and 744")
	}
	// Evidence on write-once storage (PAMv2's Phase 32): off unless the
	// bucket is named, and then every setting is checked before the start
	// asks the bucket whether it locks.
	errs = append(errs, validateEvidence(cfg)...)
	// Audit checkpoints (PAMv2's Phase 25): a head a day old vouches for
	// nothing written since, so the interval is a day at most.
	if (cfg.AuditCheckpointDir != "" || cfg.EvidenceKeeps(worm.Checkpoints)) && (cfg.AuditCheckpointIntervalMin < 1 || cfg.AuditCheckpointIntervalMin > 24*60) {
		errs = append(errs, "PAM_AUDIT_CHECKPOINT_INTERVAL_MIN must be between 1 and 1440")
	}
	if cfg.SSHKeyScanIntervalHours < 0 || cfg.SSHKeyScanIntervalHours > 24*31 {
		errs = append(errs, "PAM_SSH_KEY_SCAN_INTERVAL_HOURS must be between 0 (off) and 744")
	}
	// Web sessions (PAMv2's Phase 30): the listener's cookie is the session,
	// so it serves https only, and the portal must know where it is.
	if cfg.WebAddr != "off" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			errs = append(errs, "PAM_WEB_ADDR needs PAM_TLS_CERT and PAM_TLS_KEY: the web session listener serves https only")
		}
		if u, err := url.Parse(cfg.WebPublicURL); cfg.WebPublicURL == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" {
			errs = append(errs, "PAM_WEB_ADDR needs PAM_WEB_PUBLIC_URL, the https address browsers reach it at (https://host:port)")
		}
	} else if cfg.WebPublicURL != "" {
		errs = append(errs, "PAM_WEB_PUBLIC_URL is the web session listener's address, and PAM_WEB_ADDR is off")
	}
	// Just-in-time directory groups (PAMv2's Phase 33) change the groups of
	// the directory people sign in with, and only with a file naming them.
	switch {
	case cfg.DirectoryGroupsFile != "" && cfg.LDAPURL == "":
		errs = append(errs, "PAM_DIRECTORY_GROUPS_FILE needs PAM_LDAP_URL, the directory whose groups it names")
	case cfg.DirectoryGroupsFile == "" && (cfg.DirectoryGroupBindDN != "" || cfg.DirectoryGroupBindPassword != ""):
		errs = append(errs, "PAM_DIRECTORY_GROUP_BIND_DN and PAM_DIRECTORY_GROUP_BIND_PASSWORD need PAM_DIRECTORY_GROUPS_FILE")
	case (cfg.DirectoryGroupBindDN == "") != (cfg.DirectoryGroupBindPassword == ""):
		errs = append(errs, "PAM_DIRECTORY_GROUP_BIND_DN and PAM_DIRECTORY_GROUP_BIND_PASSWORD are set together")
	case cfg.DirectoryGroupReconcileMin < 1 || cfg.DirectoryGroupReconcileMin > 24*60:
		errs = append(errs, "PAM_DIRECTORY_GROUP_RECONCILE_MIN must be between 1 and 1440")
	}
	// A CA for receivers nobody may be sent a notice at is a setting that
	// does nothing (PAMv2's Phase 26).
	if cfg.RotationNoticeCA != "" && strings.TrimSpace(cfg.RotationNoticeHosts) == "" {
		errs = append(errs, "PAM_ROTATION_NOTICE_CA needs PAM_ROTATION_NOTICE_HOSTS, the hosts a notice may be sent to")
	}
	// The FIPS build's module refuses an HMAC key under 112 bits (PAMv2's
	// Phase 22): an operator's signing secret is refused here, by name,
	// rather than at its first use.
	if cfg.WinRMNTLM {
		if err := fips.Refuse("PAM_WINRM_AUTH=ntlm (NTLMv2 is MD4 and MD5; use Basic over HTTPS)"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if cfg.RADIUSAddr != "" {
		if err := fips.Refuse("PAM_RADIUS_ADDR (RADIUS hides the password and signs packets with MD5)"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for name, v := range map[string]string{"PAM_ALERT_WEBHOOK_SECRET": cfg.AlertWebhookSecret, "PAM_SLACK_SIGNING_SECRET": cfg.SlackSigningSecret} {
		if fips.HMACKeyTooShort(v) {
			errs = append(errs, name+" must be at least 14 bytes in the FIPS build (an HMAC key under 112 bits is refused)")
		}
	}
	if cfg.TCPCaptureMaxMB < 1 || cfg.TCPCaptureMaxMB > 100000 {
		errs = append(errs, "PAM_TCP_CAPTURE_MAX_MB must be between 1 and 100000")
	}
	// Break-glass quorum needs a threshold of at least 2; 1 or a negative value
	// would pass startup yet leave the M-of-N unseal path permanently disabled.
	if cfg.BreakGlassThreshold != 0 && (cfg.BreakGlassThreshold < 2 || cfg.BreakGlassThreshold > 255) {
		errs = append(errs, "PAM_BREAK_GLASS_THRESHOLD must be 0 (disabled) or between 2 and 255")
	}
	if cfg.BreakGlassThreshold >= 2 && cfg.BreakGlassShares < cfg.BreakGlassThreshold {
		errs = append(errs, "PAM_BREAK_GLASS_SHARES must be >= PAM_BREAK_GLASS_THRESHOLD")
	}
	// Slack chat-ops approval (Phase 234) needs both halves or neither: the
	// webhook posts a message with no way to decide it back if there is no
	// signing secret to verify the click came from Slack, and a signing
	// secret with no webhook verifies callbacks for a notification that can
	// never be sent.
	if (cfg.SlackWebhookURL == "") != (cfg.SlackSigningSecret == "") {
		errs = append(errs, "PAM_SLACK_WEBHOOK_URL and PAM_SLACK_SIGNING_SECRET must be set together: one enables notifying Slack, the other verifies the click back")
	}
	// A DoubleLock minimum below the built-in floor is silently ignored, and an
	// absurdly high one makes the feature unusable; refuse both rather than
	// surprise the operator. 0 means "use the built-in floor of 16".
	if cfg.DoubleLockMinLength < 0 || cfg.DoubleLockMinLength > 1024 {
		errs = append(errs, "PAM_DOUBLELOCK_MIN_LENGTH must be between 0 (use the default) and 1024")
	}
	// The agent broker's console receives a person's key in the address's
	// fragment: only over TLS, or to this machine.
	if cfg.AgentBrokerURL != "" {
		u, err := url.Parse(cfg.AgentBrokerURL)
		loopback := false
		if err == nil {
			h := u.Hostname()
			ip := net.ParseIP(h)
			loopback = h == "localhost" || (ip != nil && ip.IsLoopback())
		}
		switch {
		case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, fmt.Sprintf("PAM_AGENT_BROKER_URL %q must be an absolute https URL, e.g. https://agents.example.com/", cfg.AgentBrokerURL))
		case u.Scheme == "http" && !loopback:
			errs = append(errs, fmt.Sprintf("PAM_AGENT_BROKER_URL %q must use https: a person's key travels to it", cfg.AgentBrokerURL))
		case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			errs = append(errs, fmt.Sprintf("PAM_AGENT_BROKER_URL %q must have no query, fragment or credentials", cfg.AgentBrokerURL))
		}
	}
	// The server's own broker gave way to the agent broker in PAMv2's Phase 5.
	// Its settings govern nothing now, and a setting that does nothing must not
	// read to an operator as a control: each one still set refuses the start,
	// naming what replaced it. Only the keys that read its old chain remain.
	for _, name := range retiredBrokerSettings {
		if os.Getenv(name) != "" {
			errs = append(errs, name+": this server's own broker gave way to the agent broker in PAMv2's Phase 5; its settings are the agent broker's now (PAM_POLICY_FILE and its own), see deploy/UPGRADING.md")
		}
	}
	// Business-hours bounds must be a valid, non-empty window (the off-hours risk
	// signal is otherwise meaningless or inverted).
	if cfg.AnalyticsBusinessStart < 0 || cfg.AnalyticsBusinessEnd > 24 ||
		cfg.AnalyticsBusinessStart >= cfg.AnalyticsBusinessEnd {
		errs = append(errs, "PAM_ANALYTICS_BUSINESS_START/_END must satisfy 0 <= START < END <= 24")
	}
	// A bad timezone name must fail loud, not silently fall back to UTC and score
	// the off-hours signal in the wrong zone.
	if cfg.AnalyticsTimezone != "" {
		if _, err := time.LoadLocation(cfg.AnalyticsTimezone); err != nil {
			errs = append(errs, fmt.Sprintf("PAM_ANALYTICS_TIMEZONE %q is not a valid IANA timezone", cfg.AnalyticsTimezone))
		}
	}
	// A Zero Standing Privilege certificate must have a positive, short lifetime; a
	// zero/negative TTL would mint an already-expired certificate, and an overly
	// long one silently becomes a standing credential (defeating the point of ZSP).
	if cfg.SSHCAEnabled() && cfg.SSHCertTTL <= 0 {
		errs = append(errs, "PAM_SSH_CERT_TTL_MIN must be >= 1 when PAM_SSH_CA_KEY is set")
	}
	// Where the authority's key lives (PAMv2's Phase 27): each provider is
	// whole or refused, and a key file beside a provider that holds the key
	// elsewhere would be a second authority nobody meant.
	switch cfg.SSHCAProvider {
	case "local":
	case "pkcs11":
		if cfg.SSHCAPKCS11Module == "" {
			errs = append(errs, "PAM_SSH_CA_PROVIDER=pkcs11 needs PAM_SSH_CA_PKCS11_MODULE (or the vault's PAM_KEK_PKCS11_MODULE)")
		}
	case "vault-transit":
		if cfg.SSHCATransitAddr == "" || cfg.SSHCATransitToken == "" || cfg.SSHCATransitKey == "" {
			errs = append(errs, "PAM_SSH_CA_PROVIDER=vault-transit needs PAM_SSH_CA_TRANSIT_KEY and an address and token (PAM_SSH_CA_TRANSIT_ADDR and _TOKEN, or the vault's PAM_KEK_TRANSIT_*)")
		}
	default:
		errs = append(errs, "PAM_SSH_CA_PROVIDER must be local, pkcs11 or vault-transit")
	}
	if cfg.SSHCAProvider != "local" && cfg.SSHCAKeyPath != "" {
		errs = append(errs, "PAM_SSH_CA_KEY is the local provider's key file; with PAM_SSH_CA_PROVIDER="+cfg.SSHCAProvider+" the key is not in a file: unset it")
	}
	if cfg.SSHCAEnabled() && cfg.SSHCertTTL > 24*time.Hour {
		errs = append(errs, "PAM_SSH_CERT_TTL_MIN must be <= 1440 (24h) to keep ZSP certificates short-lived")
	}
	// SFTP file-transfer policy is a fixed enum; a typo must fail loud, not silently
	// fall back to the permissive default.
	switch cfg.SSHSFTPMode {
	case "allow", "readonly", "deny":
	default:
		errs = append(errs, fmt.Sprintf("PAM_SSH_SFTP must be one of allow, readonly, deny (got %q)", cfg.SSHSFTPMode))
	}
	// SFTP content capture is a fixed enum too: a typo must not silently record
	// nothing while the operator believes every transfer leaves evidence.
	switch cfg.SSHSFTPCapture {
	case "off", "uploads", "downloads", "all":
	default:
		errs = append(errs, fmt.Sprintf("PAM_SSH_SFTP_CAPTURE must be one of off, uploads, downloads, all (got %q)", cfg.SSHSFTPCapture))
	}
	// A year of history is plenty and bounds the audit read this performs on
	// every pass; negative is a fat-finger.
	if cfg.AnalyticsBaselineDays < 0 || cfg.AnalyticsBaselineDays > 366 {
		errs = append(errs, "PAM_ANALYTICS_BASELINE_DAYS must be between 0 (off) and 366")
	}
	// Workload identity for applications (Phase 303). The issuer and the key
	// address are the root of trust for a path that hands out secrets, so
	// both must be https; the audience is not optional, or a token the same
	// issuer minted for any other service would be a token for PAMv1.
	if cfg.AppOIDCIssuer != "" {
		// A comma-separated list since Phase 314; every one must be https.
		issuers, badIssuer, seenIssuer, dupIssuer := 0, "", map[string]bool{}, ""
		for _, iss := range strings.Split(cfg.AppOIDCIssuer, ",") {
			if iss = strings.TrimSpace(iss); iss == "" {
				continue
			}
			issuers++
			if !strings.HasPrefix(iss, "https://") && badIssuer == "" {
				badIssuer = iss
			}
			if seenIssuer[iss] {
				dupIssuer = iss
			}
			seenIssuer[iss] = true
		}
		switch {
		case !cfg.AppSecretsEnabled:
			errs = append(errs, "PAM_APP_OIDC_ISSUER requires PAM_APP_SECRETS_ENABLED=true")
		case badIssuer != "":
			errs = append(errs, fmt.Sprintf("PAM_APP_OIDC_ISSUER: %q must be an https:// URL", badIssuer))
		case dupIssuer != "":
			errs = append(errs, fmt.Sprintf("PAM_APP_OIDC_ISSUER names %q twice", dupIssuer))
		case issuers > 1 && cfg.AppOIDCJWKSURL != "":
			errs = append(errs, "PAM_APP_OIDC_JWKS_URL is for a single issuer; with several, each issuer's keys come from its discovery document")
		case cfg.AppOIDCAudience == "":
			errs = append(errs, "PAM_APP_OIDC_AUDIENCE is required with PAM_APP_OIDC_ISSUER")
		case cfg.AppOIDCJWKSURL != "" && !strings.HasPrefix(cfg.AppOIDCJWKSURL, "https://"):
			errs = append(errs, "PAM_APP_OIDC_JWKS_URL must be an https:// URL")
		}
	} else if cfg.AppOIDCAudience != "" || cfg.AppOIDCJWKSURL != "" {
		errs = append(errs, "PAM_APP_OIDC_AUDIENCE and PAM_APP_OIDC_JWKS_URL need PAM_APP_OIDC_ISSUER")
	}
	// Every kept version is a secret that once worked and may work elsewhere;
	// a handful is an undo, a long tail is a liability.
	for _, c := range strings.Split(cfg.SourceAllowlist, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			errs = append(errs, fmt.Sprintf("PAM_SOURCE_ALLOWLIST: %q is not a CIDR (write 10.0.0.0/8, or 192.0.2.7/32 for one address)", c))
		}
	}
	if cfg.DeletedKeepDays < 0 || cfg.DeletedKeepDays > 365 {
		errs = append(errs, "PAM_DELETED_KEEP_DAYS must be between 0 (a deletion is final) and 365")
	}
	if cfg.SecretVersions < 0 || cfg.SecretVersions > 20 {
		errs = append(errs, "PAM_SECRET_VERSIONS must be between 0 (off) and 20")
	}
	// Negative is a fat-finger; the ceiling is far above any real estate's
	// working window and only stops a typo from silently disabling the signal.
	if cfg.AnalyticsSweepLimit < 0 || cfg.AnalyticsSweepLimit > 10000 {
		errs = append(errs, "PAM_ANALYTICS_SWEEP_LIMIT must be between 0 (off) and 10000")
	}
	if cfg.AnalyticsMintLimit < 0 || cfg.AnalyticsMintLimit > 10000 {
		errs = append(errs, "PAM_ANALYTICS_MINT_LIMIT must be between 0 (off) and 10000")
	}
	// A refresh faster than a minute hammers Conjur for values that change
	// rarely; slower than a day is not a refresh.
	if cfg.ConjurRefreshMin < 0 || cfg.ConjurRefreshMin > 1440 {
		errs = append(errs, "PAM_CONJUR_REFRESH_MIN must be between 0 (off) and 1440")
	}
	// A reminder cadence outside a year is a typo, not a schedule. Unbounded, a
	// fat-fingered value silently means "remind immediately, every day, forever",
	// because a due date already inside the window clamps to now.
	if cfg.CertRemindDays < 0 || cfg.CertRemindDays > 366 {
		errs = append(errs, "PAM_CERT_REMIND_DAYS must be between 0 (reminders off) and 366")
	}
	// Each class minimum must be at least 1, not 0: every password generated by
	// this project has always contained at least one of each of the four
	// classes, as an unconditional guarantee, not a policy some deployment can
	// opt out of. (0 is not "disable this class" — it would just silently fall
	// back to the built-in default of 1 inside rotate.PasswordPolicy.Normalized,
	// which is confusing enough to refuse outright at config load instead.)
	if cfg.PasswordMinLength < 12 || cfg.PasswordMinLength > 256 {
		errs = append(errs, "PAM_PASSWORD_MIN_LENGTH must be between 12 and 256")
	}
	if cfg.PasswordMinLower < 1 || cfg.PasswordMinLower > 64 {
		errs = append(errs, "PAM_PASSWORD_MIN_LOWER must be between 1 and 64")
	}
	if cfg.PasswordMinUpper < 1 || cfg.PasswordMinUpper > 64 {
		errs = append(errs, "PAM_PASSWORD_MIN_UPPER must be between 1 and 64")
	}
	if cfg.PasswordMinDigit < 1 || cfg.PasswordMinDigit > 64 {
		errs = append(errs, "PAM_PASSWORD_MIN_DIGIT must be between 1 and 64")
	}
	if cfg.PasswordMinSymbol < 1 || cfg.PasswordMinSymbol > 64 {
		errs = append(errs, "PAM_PASSWORD_MIN_SYMBOL must be between 1 and 64")
	}
	if cfg.PasswordHistoryCount < 0 || cfg.PasswordHistoryCount > 50 {
		errs = append(errs, "PAM_PASSWORD_HISTORY_COUNT must be between 0 (off) and 50")
	}
	// No "0 = unlimited" escape hatch here, unlike the SFTP capture cap: this
	// caps a brand-new storage class rather than tightening an existing one,
	// so it starts bounded rather than opening unbounded and needing to be
	// dialed back later. The 10 MB ceiling is generous for a cert bundle or a
	// short document and still nowhere near "general file storage."
	if cfg.CredentialFileMaxKB < 1 || cfg.CredentialFileMaxKB > 10240 {
		errs = append(errs, "PAM_CREDENTIAL_FILE_MAX_KB must be between 1 and 10240")
	}
	// A 30-day ceiling is generous for "set it up once, use it for weeks" —
	// unlike the checkout-extension ceiling above, this token is meant to
	// outlive a single task, but it is still a bearer credential sitting in
	// an endpoint's local storage, so it does not get to be truly unbounded.
	if cfg.ExtensionTokenTTLHours < 1 || cfg.ExtensionTokenTTLHours > 720 {
		errs = append(errs, "PAM_EXTENSION_TOKEN_TTL_HOURS must be between 1 and 720")
	}
	// A checkout is meant to stay time-boxed even when extended, so the ceiling
	// itself is bounded — a week is generous for any legitimate maintenance
	// window and still far short of "standing access with extra steps."
	if cfg.CheckoutMaxExtend < time.Minute || cfg.CheckoutMaxExtend > 7*24*time.Hour {
		errs = append(errs, "PAM_CHECKOUT_MAX_EXTEND_MIN must be between 1 and 10080 (7 days)")
	}
	// Bounded at both ends: negative is a fat-finger, and a value large enough
	// to overflow the int64 byte count it becomes would wrap into a negative
	// cap — which reads as "unlimited" at one comparison and refuses everything
	// at another. 1 PiB is far above any real per-file transfer.
	if cfg.SSHSFTPCaptureMaxMB < 0 || cfg.SSHSFTPCaptureMaxMB > 1<<30 {
		errs = append(errs, "PAM_SSH_SFTP_CAPTURE_MAX_MB must be between 0 (unlimited) and 1073741824")
	}
	// ICAP scanning needs a COMPLETE captured file to submit, so it is
	// meaningless without capture on, and a deployment that enabled it
	// without also bounding file size would buffer an unbounded amount of
	// memory per open transfer (the same buffer capture's own disk artifact
	// is bounded by, mirrored in memory) — both must fail loud at startup
	// rather than silently scan nothing, or silently have no size ceiling.
	// Desktop scanning (Phase 280) is the second consumer of PAM_ICAP_URL:
	// with it on, SFTP capture is no longer required for the URL to mean
	// something, but each consumer's own bound still is.
	switch cfg.ICAPDesktop {
	case "off", "files", "clipboard", "all":
	default:
		errs = append(errs, fmt.Sprintf("PAM_ICAP_DESKTOP must be off, files, clipboard or all (got %q)", cfg.ICAPDesktop))
	}
	desktopICAP := cfg.ICAPDesktop != "off" && cfg.ICAPDesktop != ""
	if desktopICAP && cfg.ICAPURL == "" {
		errs = append(errs, "PAM_ICAP_DESKTOP requires PAM_ICAP_URL, the ICAP service that judges each transfer")
	}
	if desktopICAP && (cfg.ICAPDesktopMaxMB <= 0 || cfg.ICAPDesktopMaxMB > 1024) {
		errs = append(errs, "PAM_ICAP_DESKTOP_MAX_MB must be 1-1024: a held transfer is buffered in memory")
	}
	if cfg.ICAPURL != "" {
		if cfg.SSHSFTPCapture == "off" && !desktopICAP {
			errs = append(errs, "PAM_ICAP_URL requires PAM_SSH_SFTP_CAPTURE to be uploads, downloads, or all, or PAM_ICAP_DESKTOP to be on")
		}
		if cfg.SSHSFTPCapture != "off" && cfg.SSHSFTPCaptureMaxMB <= 0 {
			errs = append(errs, "PAM_ICAP_URL requires PAM_SSH_SFTP_CAPTURE_MAX_MB to be set (> 0), so the in-memory scan buffer is bounded")
		}
		// A light, stdlib-only shape check: this package deliberately imports
		// no other internal/ package (it is the dependency root every other
		// package's config comes from), so it cannot call internal/icap.
		// NewClient directly. The strict parse — the same one NewClient
		// itself performs — runs again where the client actually gets built;
		// this exists so a malformed URL fails at startup, not on the first
		// file transfer.
		if u, err := url.Parse(cfg.ICAPURL); err != nil || u.Scheme != "icap" || u.Hostname() == "" || strings.TrimPrefix(u.Path, "/") == "" {
			errs = append(errs, fmt.Sprintf("PAM_ICAP_URL must look like icap://host[:port]/service (got %q)", cfg.ICAPURL))
		}
	}
	// RDP clipboard policy is the same fixed enum.
	switch cfg.RDPClipboard {
	case "allow", "readonly", "deny":
	default:
		errs = append(errs, fmt.Sprintf("PAM_RDP_CLIPBOARD must be one of allow, readonly, deny (got %q)", cfg.RDPClipboard))
	}
	// Clipboard auditing is a fixed enum too. A typo must fail loud rather than
	// silently fall back to "off" — an operator who asked for clipboard evidence
	// and got none would not find out until they needed it.
	switch cfg.RDPClipboardAudit {
	case "off", "meta", "full":
	default:
		errs = append(errs, fmt.Sprintf("PAM_RDP_CLIPBOARD_AUDIT must be one of off, meta, full (got %q)", cfg.RDPClipboardAudit))
	}
	// Retention windows are "0 = keep forever"; a negative value is a fat-finger
	// that must fail loud rather than silently delete or disable.
	if cfg.RecordingRetentionDays < 0 || cfg.AuditRetentionDays < 0 || cfg.RetentionIntervalHours < 1 {
		errs = append(errs, "PAM_RECORDING_RETENTION_DAYS / PAM_AUDIT_RETENTION_DAYS must be >= 0 and PAM_RETENTION_INTERVAL_HOURS >= 1")
	}
	// SIEM audit forwarding: validate the transport and format only when enabled,
	// fail-loud on a typo rather than silently not forwarding.
	if cfg.AuditForwardAddr != "" {
		if cfg.AuditForwardProto != "udp" && cfg.AuditForwardProto != "tcp" && cfg.AuditForwardProto != "tls" {
			errs = append(errs, fmt.Sprintf("PAM_AUDIT_FORWARD_PROTO must be udp, tcp or tls (got %q)", cfg.AuditForwardProto))
		}
		if cfg.AuditForwardFormat != "rfc5424" && cfg.AuditForwardFormat != "cef" && cfg.AuditForwardFormat != "leef" {
			errs = append(errs, fmt.Sprintf("PAM_AUDIT_FORWARD_FORMAT must be rfc5424, cef or leef (got %q)", cfg.AuditForwardFormat))
		}
		// A pinned CA only means something on the TLS transport — a typo'd proto
		// must not silently drop the pinning.
		if cfg.AuditForwardCA != "" && cfg.AuditForwardProto != "tls" {
			errs = append(errs, "PAM_AUDIT_FORWARD_CA requires PAM_AUDIT_FORWARD_PROTO=tls")
		}
		if cfg.AuditForwardIntervalSec < 1 {
			errs = append(errs, "PAM_AUDIT_FORWARD_INTERVAL_SEC must be >= 1")
		}
	}
	// Rate limits are "0 = off"; a negative value must fail loud rather than
	// silently disable throttling (a fat-fingered minus turning off brute-force
	// protection).
	if cfg.AuthRatePerMin < 0 {
		errs = append(errs, "PAM_AUTH_RATE_LIMIT must be >= 0 (0 disables)")
	}
	if cfg.MaxSessionsPerUser < 0 || cfg.MaxSessionsTotal < 0 || cfg.MaxRecordingMB < 0 {
		errs = append(errs, "PAM_MAX_SESSIONS_PER_USER / PAM_MAX_SESSIONS_TOTAL / PAM_MAX_RECORDING_MB must be >= 0 (0 disables)")
	}
	if cfg.MFARememberMin < 0 || cfg.MFARememberMin > 43200 {
		errs = append(errs, "PAM_MFA_REMEMBER_MIN must be 0 (ask every time) to 43200 (thirty days)")
	}
	if cfg.LoginTTLHours < 1 || cfg.LoginTTLHours > 720 {
		errs = append(errs, "PAM_LOGIN_TTL_HOURS must be 1 to 720")
	}
	if cfg.LoginIdleMin != 0 && (cfg.LoginIdleMin < 5 || cfg.LoginIdleMin > 1440) {
		errs = append(errs, "PAM_LOGIN_IDLE_MIN must be 0 (no idle timeout) or 5 to 1440")
	}
	if cfg.PersonalTokenMaxDays < 1 || cfg.PersonalTokenMaxDays > 3650 {
		errs = append(errs, "PAM_PERSONAL_TOKEN_MAX_DAYS must be 1 to 3650 (a personal token always expires)")
	}
	if cfg.UserTokenTTL < 0 {
		errs = append(errs, "PAM_USER_TOKEN_TTL_HOURS must be >= 0 (0 = tokens never expire)")
	}
	if cfg.SessionMaxDuration < 0 || cfg.SessionIdleTimeout < 0 {
		errs = append(errs, "PAM_SESSION_MAX_MIN / PAM_SESSION_IDLE_MIN must be >= 0 (0 disables)")
	}
	// Email alerting is all-or-nothing: a partial config silently drops the
	// detective break-glass alert channel while the operator believes it is armed.
	emailSet := 0
	for _, v := range []string{cfg.AlertEmailSMTP, cfg.AlertEmailFrom, cfg.AlertEmailTo} {
		if v != "" {
			emailSet++
		}
	}
	if emailSet != 0 && emailSet != 3 {
		errs = append(errs, "PAM_ALERT_EMAIL_SMTP, PAM_ALERT_EMAIL_FROM and PAM_ALERT_EMAIL_TO must all be set together (or all empty)")
	}
	if cfg.ReportDigestTo != "" && (cfg.AlertEmailSMTP == "" || cfg.AlertEmailFrom == "") {
		errs = append(errs, "PAM_REPORT_DIGEST_TO mails through the alert relay: set PAM_ALERT_EMAIL_SMTP and PAM_ALERT_EMAIL_FROM too")
	}
	if cfg.ReportDigestHour < 0 || cfg.ReportDigestHour > 23 {
		errs = append(errs, "PAM_REPORT_DIGEST_HOUR must be 0-23 (UTC)")
	}
	errs = append(errs, airGapConflicts(cfg)...)
	if cfg.ApprovalTimeout < 0 {
		errs = append(errs, "PAM_APPROVAL_TIMEOUT_MIN must be 0 (never) or positive")
	}
	switch cfg.SSHHostKeyCheck {
	case "tofu", "strict", "off":
	default:
		errs = append(errs, fmt.Sprintf("PAM_SSH_HOST_KEY_CHECK: %q must be tofu, strict or off", cfg.SSHHostKeyCheck))
	}
	if cfg.RADIUSAddr != "" {
		if cfg.RADIUSSecret == "" {
			errs = append(errs, "PAM_RADIUS_SECRET is required when PAM_RADIUS_ADDR is set")
		}
		if _, _, err := net.SplitHostPort(cfg.RADIUSAddr); err != nil {
			errs = append(errs, "PAM_RADIUS_ADDR must be host:port (1812 is the standard port)")
		}
		switch cfg.RADIUSMode {
		case "login", "second_factor":
		default:
			errs = append(errs, fmt.Sprintf("PAM_RADIUS_MODE: %q must be login or second_factor", cfg.RADIUSMode))
		}
		switch cfg.RADIUSRole {
		case "admin", "user", "auditor", "approver":
		default:
			errs = append(errs, fmt.Sprintf("PAM_RADIUS_ROLE: %q must be admin, user, auditor or approver", cfg.RADIUSRole))
		}
	}
	return errs
}

// airGapConflicts reports the integrations that would still reach the network
// while PAM_OT_AIRGAP is set.
//
// The flag's name is a promise, and for a long time the code kept only a small
// part of it: it was consulted in exactly one place — choosing the alerter — so
// the ITSM webhook, the vendor-attestation webhook, the SIEM forwarder, Conjur
// sourcing, a cloud KEK and a cloud identity provider all still made outbound
// calls. An operator sets this flag precisely because they cannot afford egress,
// so a flag that silences alerts and nothing else is worse than no flag: it
// manufactures confidence.
//
// The rule is default-deny with an explicit, per-variable escape hatch, because
// "air-gapped" rarely means "no network" — it usually means "nothing leaves this
// enclave". Several of these integrations can legitimately point at something
// inside the enclave (a local Conjur, an in-DMZ SIEM collector, a self-hosted
// Keycloak), and refusing those outright would push operators to turn the flag
// off, which is the opposite of what it is for. So:
//
//   - Anything that CANNOT be inside an enclave is refused outright: an AWS KMS
//     KEK and a Microsoft Entra tenant are somebody else's cloud by definition.
//   - Anything endpoint-shaped is refused unless the operator names it in
//     PAM_OT_AIRGAP_ALLOW, certifying that it resolves inside the enclave.
//
// The result is that egress is impossible by accident and possible on purpose,
// and the list of exceptions is written down in the deployment rather than
// living in somebody's head.
func airGapConflicts(cfg *Config) []string {
	if !cfg.AirGap {
		return nil
	}
	allowed := map[string]bool{}
	for _, name := range strings.Split(os.Getenv("PAM_OT_AIRGAP_ALLOW"), ",") {
		if n := strings.TrimSpace(name); n != "" {
			allowed[strings.ToUpper(n)] = true
		}
	}

	var errs []string
	// Endpoint-shaped: allowed if declared internal.
	for _, c := range []struct{ name, value string }{
		{"PAM_TICKET_VALIDATE_URL", cfg.TicketValidateURL},
		// The first-class ServiceNow/Jira connector (PAM_TICKET_PROVIDER) calls
		// this URL on every gated request, as the webhook above does; it was
		// missing from this list until the 2026-10-17 audit.
		{"PAM_TICKET_URL", cfg.TicketURL},
		{"PAM_VENDOR_ATTEST_URL", cfg.VendorAttestURL},
		{"PAM_POSTURE_ATTEST_URL", cfg.PostureAttestURL},
		{"PAM_ONCALL_ATTEST_URL", cfg.OnCallAttestURL},
		{"PAM_SLACK_WEBHOOK_URL", cfg.SlackWebhookURL},
		{"PAM_ICAP_URL", cfg.ICAPURL},
		{"PAM_AUDIT_FORWARD_ADDR", cfg.AuditForwardAddr},
		{"PAM_OIDC_ISSUER", cfg.OIDCIssuer},
		{"PAM_SAML_IDP_METADATA_URL", cfg.SAMLIDPMetadataURL},
		{"PAM_CONJUR_URL", os.Getenv("PAM_CONJUR_URL")},
		{"PAM_ALERT_WEBHOOK", cfg.AlertWebhook},
		{"PAM_REPORT_DIGEST_TO", cfg.ReportDigestTo},
		// The evidence bucket (PAMv2's Phase 32): an S3 store inside the
		// enclave, MinIO say, is named by its endpoint.
		{"PAM_EVIDENCE_S3_ENDPOINT", cfg.EvidenceS3Endpoint},
	} {
		if c.value != "" && !allowed[c.name] {
			errs = append(errs, fmt.Sprintf(
				"PAM_OT_AIRGAP is set but %s would make outbound calls; unset it, or add %s to PAM_OT_AIRGAP_ALLOW to certify that it resolves inside the enclave",
				c.name, c.name))
		}
	}
	// Inherently external: no escape hatch, because there is no version of these
	// that lives inside an air-gapped enclave.
	if cfg.KEKProvider == "aws-kms" {
		errs = append(errs, "PAM_OT_AIRGAP is set but PAM_KEK_PROVIDER=aws-kms requires reaching AWS; use local, pkcs11 (an on-prem HSM) or an in-enclave vault-transit")
	}
	if cfg.EntraTenantID != "" {
		errs = append(errs, "PAM_OT_AIRGAP is set but PAM_ENTRA_TENANT_ID requires reaching Microsoft Entra; use LDAP against an in-enclave directory instead")
	}
	if cfg.EvidenceS3Bucket != "" && cfg.EvidenceS3Endpoint == "" {
		errs = append(errs, "PAM_OT_AIRGAP is set but PAM_EVIDENCE_S3_BUCKET with no PAM_EVIDENCE_S3_ENDPOINT is AWS S3; name an in-enclave S3 store's endpoint, and PAM_EVIDENCE_S3_ENDPOINT in PAM_OT_AIRGAP_ALLOW")
	}
	return errs
}

// bannersFromEnv collects PAM_BANNER_LOGIN / PAM_BANNER_SESSION and their
// per-language variants (PAM_BANNER_LOGIN_ES …) into banner.New's key form
// ("login", "login_es"). A literal "\n" in a value is a line break, so a
// multi-line notice fits in one environment variable.
func bannersFromEnv() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		var key string
		switch {
		case k == "PAM_BANNER_LOGIN":
			key = "login"
		case k == "PAM_BANNER_SESSION":
			key = "session"
		case strings.HasPrefix(k, "PAM_BANNER_LOGIN_"):
			key = "login_" + strings.ToLower(strings.TrimPrefix(k, "PAM_BANNER_LOGIN_"))
		case strings.HasPrefix(k, "PAM_BANNER_SESSION_"):
			key = "session_" + strings.ToLower(strings.TrimPrefix(k, "PAM_BANNER_SESSION_"))
		default:
			continue
		}
		out[key] = strings.ReplaceAll(v, "\\n", "\n")
	}
	return out
}

// getenv returns the environment variable key, or def when it is unset or empty.
// sharedSetting reads one of the settings both programs read (PAMv2's Phase
// 7, SharedSettings), trimmed of surrounding whitespace as the agent broker
// always read them: a value from a mounted file often ends in a newline.
func sharedSetting(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// The two PAM_API_KEY_MODE values (PAMv2's Phase 14, finding DM, as the agent
// broker has read them since PAMvMCP Phase 29): the bootstrap key mints the
// first administrator and then stops working, or it stays one.
const (
	APIKeyModeBootstrap = "bootstrap"
	APIKeyModeAlways    = "always"
)

// SharedSettings are the settings both programs read. In pam-server the
// server's configuration reads them once and the agent broker takes their
// values from it (PAMv2's Phase 7): each means one thing.
var SharedSettings = []string{
	"PAM_ALERT_WEBHOOK_SECRET", "PAM_API_KEY", "PAM_API_KEY_MODE", "PAM_AUDIT_HMAC_KEY", "PAM_CLIENT_CERT_HEADER", "PAM_CLIENT_CERT_PROXIES", "PAM_COMMAND_DENY_FILE", "PAM_DATABASE_URL",
	"PAM_DEVICE_HEADER", "PAM_K8S_CA_FILE", "PAM_LISTEN_ADDR", "PAM_LOG_FORMAT",
	"PAM_LOG_LEVEL", "PAM_MASTER_KEY", "PAM_REQUIRE_HTTPS", "PAM_SSH_KNOWN_HOSTS",
	"PAM_TLS_CERT", "PAM_TLS_KEY", "PAM_TRUSTED_PROXY_HOPS", "PAM_USER_TOKEN_TTL_HOURS",
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// EvidenceConfig is the evidence bucket's client configuration (PAMv2's
// Phase 32); its Bucket is "" when none is set.
func (c *Config) EvidenceConfig() worm.Config {
	kinds, _ := worm.ParseKinds(c.EvidenceS3Store)
	return worm.Config{Endpoint: c.EvidenceS3Endpoint, Bucket: c.EvidenceS3Bucket, Region: c.EvidenceS3Region,
		Prefix: c.EvidenceS3Prefix, AccessKey: c.EvidenceS3AccessKey, SecretKey: c.EvidenceS3SecretKey,
		RetainDays: c.EvidenceS3RetainDays, Keep: kinds, AllowHTTP: c.EvidenceS3AllowHTTP}
}

// EvidenceKeeps reports whether the evidence bucket is set and keeps kind k.
func (c *Config) EvidenceKeeps(k worm.Kind) bool {
	if c.EvidenceS3Bucket == "" {
		return false
	}
	kinds, err := worm.ParseKinds(c.EvidenceS3Store)
	if err != nil {
		return false
	}
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// validateEvidence checks the evidence bucket's settings (PAMv2's Phase 32).
func validateEvidence(cfg *Config) []string {
	if cfg.EvidenceS3Bucket == "" {
		for name, v := range map[string]string{
			"PAM_EVIDENCE_S3_ENDPOINT": cfg.EvidenceS3Endpoint, "PAM_EVIDENCE_S3_REGION": cfg.EvidenceS3Region,
			"PAM_EVIDENCE_S3_PREFIX": cfg.EvidenceS3Prefix, "PAM_EVIDENCE_S3_ACCESS_KEY": cfg.EvidenceS3AccessKey,
			"PAM_EVIDENCE_S3_SECRET_KEY": cfg.EvidenceS3SecretKey, "PAM_EVIDENCE_S3_STORE": cfg.EvidenceS3Store,
		} {
			if v != "" {
				return []string{name + " needs PAM_EVIDENCE_S3_BUCKET, the bucket with Object Lock the evidence is written to"}
			}
		}
		if cfg.EvidenceS3AllowHTTP {
			return []string{"PAM_EVIDENCE_S3_ALLOW_HTTP needs PAM_EVIDENCE_S3_BUCKET, the bucket with Object Lock the evidence is written to"}
		}
		if cfg.EvidenceS3RetainDays != 0 {
			return []string{"PAM_EVIDENCE_S3_RETAIN_DAYS needs PAM_EVIDENCE_S3_BUCKET, the bucket with Object Lock the evidence is written to"}
		}
		return nil
	}
	var errs []string
	if cfg.EvidenceS3RetainDays < 1 || cfg.EvidenceS3RetainDays > worm.MaxRetainDays {
		// No default: a lock in compliance mode cannot be shortened, by
		// anyone, so how long it lasts is the operator's to say.
		errs = append(errs, fmt.Sprintf("PAM_EVIDENCE_S3_RETAIN_DAYS must be between 1 and %d: how long each object is locked, which nobody can shorten afterwards", worm.MaxRetainDays))
	}
	if _, err := worm.ParseKinds(cfg.EvidenceS3Store); err != nil {
		errs = append(errs, "PAM_EVIDENCE_S3_STORE: "+err.Error())
	}
	// A recording is sent to the bucket as it closes and removed from disk by
	// retention: the copy kept must still be locked when the other goes.
	if cfg.EvidenceKeeps(worm.Recordings) && cfg.RecordingRetentionDays > 0 && cfg.EvidenceS3RetainDays > 0 &&
		cfg.EvidenceS3RetainDays < cfg.RecordingRetentionDays {
		errs = append(errs, fmt.Sprintf("PAM_EVIDENCE_S3_RETAIN_DAYS (%d) is shorter than PAM_RECORDING_RETENTION_DAYS (%d): a recording's lock in the bucket would end before its copy on disk is removed; lock it at least as long", cfg.EvidenceS3RetainDays, cfg.RecordingRetentionDays))
	}
	check := cfg.EvidenceConfig()
	check.RetainDays = 1
	if err := worm.ValidateConfig(check); err != nil {
		errs = append(errs, "PAM_EVIDENCE_S3_*: "+err.Error())
	}
	// SigV4's first key is "AWS4" and the secret: the FIPS build's module
	// refuses an HMAC key under 112 bits (PAMv2's Phase 22).
	if cfg.EvidenceS3SecretKey != "" && fips.HMACKeyTooShort("AWS4"+cfg.EvidenceS3SecretKey) {
		errs = append(errs, fmt.Sprintf("PAM_EVIDENCE_S3_SECRET_KEY is too short for the FIPS build: SigV4's first key, \"AWS4\" followed by it, must be %d bytes at least", fips.MinHMACKeyBytes))
	}
	return errs
}

// SSHCAEnabled reports whether the SSH certificate authority is on: a local
// key file, or a provider that holds the key elsewhere (PAMv2's Phase 27).
func (c *Config) SSHCAEnabled() bool {
	return c.SSHCAKeyPath != "" || (c.SSHCAProvider != "" && c.SSHCAProvider != "local")
}

// firstSet is the first of values that is not empty.
func firstSet(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
