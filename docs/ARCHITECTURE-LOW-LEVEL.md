# PAMv2 server — Low-Level Architecture

> **Living document.** Update this whenever code structure, packages, schemas,
> wire formats, env vars or algorithms change. This is the engineer's map of
> the codebase; the conceptual view lives in
> [ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md).
>
> Last updated: 2026-12-26 · Reflects: PAMv2 v0.4.7.

**On this page**

- [1. Language, layout, dependencies](#1-language-layout-dependencies)
- [2. Package contracts](#2-package-contracts)
- [3. Proxy wire flow (per connection)](#3-proxy-wire-flow-per-connection)
- [4. Configuration (env `PAM_*`)](#4-configuration-env-pam_)
- [4a. Logging (operational, to stdout)](#4a-logging-operational-to-stdout)
- [5. Audit action vocabulary](#5-audit-action-vocabulary)
- [6. Security-relevant invariants (do not regress)](#6-security-relevant-invariants-do-not-regress)
- [7. Testing](#7-testing)
- [8. Change log](#change-log)

## 1. Language, layout, dependencies

- **Go** (module `github.com/morandeirachema/pamv2`, `go 1.26`; `toolchain go1.27.4` since PAMv2 made the server and the agent broker one module, see the root `README.md`).
- Standard layout: `cmd/` entrypoints, `internal/` non-exported packages.
- Direct deps: [`jackc/pgx/v5`](https://github.com/jackc/pgx) (Postgres), [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) (proxy), [`go-webauthn/webauthn`](https://github.com/go-webauthn/webauthn) (FIDO2 ceremony verification) and [`crewjam/saml`](https://github.com/crewjam/saml) + [`russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) (SAML XML-DSig verification) — the two deliberate crypto-verification library exceptions, reasoned through in PAMv1's roadmap (`history/PAMv1-ROADMAP.md`). Also direct, each where a hand-rolled client would be the wrong trade: [`aws-sdk-go-v2`](https://github.com/aws/aws-sdk-go-v2) (the AWS KMS KEK, `vault/awskms.go`; and its SigV4 signer and default credential chain for the evidence bucket, `worm/`, whose few S3 calls are written here, since PAMv2's Phase 32), [`go-ldap/ldap/v3`](https://github.com/go-ldap/ldap) (AD/LDAP login, `auth/ldap.go`), [`masterzen/winrm`](https://github.com/masterzen/winrm) (the WinRM runner), [`miekg/pkcs11`](https://github.com/miekg/pkcs11) (the HSM KEK, `-tags pkcs11`), [`coder/websocket`](https://github.com/coder/websocket) (the in-portal viewers and terminal), [`skip2/go-qrcode`](https://github.com/skip2/go-qrcode) (session-share QR codes), [`gopkg.in/yaml.v3`](https://github.com/go-yaml/yaml) (broker policy) and [`golang.org/x/sys`](https://pkg.go.dev/golang.org/x/sys) (the probe's Windows calls); test-only, `beevik/etree` (`saml/samltest`) and `fxamacker/cbor/v2` (WebAuthn fixtures). Standard library otherwise for every protocol client PAMv2 hand-rolls.

```
cmd/pam-server/main.go        # wiring, flags (-genkey, -hashkey, -split-key, -rotate-kek, -healthcheck, -version), lifecycle
cmd/archgen/main.go           # regenerates docs/ARCHITECTURE-DIAGRAMS.md (package graph, store ER, route table); CI fails on drift
cmd/pam-agent/main.go         # the outbound-only endpoint agent — runs ON an endpoint, env-configured, -version; PAM_AGENT_MODE=probe makes it the Windows session probe
internal/
  endpointagent/ # the agent's client library: dial out, pin host key, hold the reverse tunnel, pipe streams to ONE local address
  probe/       # the session probe: JSON-lines protocol, rule matching, the agent-side loop, the server-side Hub; platform_windows.go is the only OS-specific file
  config/      # env (PAM_*) -> Config
  logging/     # slog setup (json/text, level) + per-service loggers, both halves' since Phase 8
    vault/       # AES-256-GCM encrypt/decrypt, key gen
    vaulttest/ # test-only: seals the agent broker's v1: tokens
  sshca/       # Zero Standing Privilege SSH certificate authority (mints short-lived user certs)
  analytics/   # privileged threat analytics — behavioral risk scoring over the audit trail
  mfa/         # TOTP (RFC 6238) generate/validate + otpauth URI
  winrm/       # WinRM command Runner (Windows targets) + real client (basic/NTLM)
  guacd/       # Apache Guacamole protocol client (RDP handshake + JIT injection); transfergate.go holds desktop file and clipboard streams until an ICAP verdict
  oidc/        # OIDC Authorization Code + PKCE, RS256 JWKS validation
  jwtutil/     # JWT/JWKS primitives of oidc (id_tokens); shared with the server's own agentid until PAMv2's Phase 5
  radius/      # RADIUS (RFC 2865) PAP client: Access-Accept/Reject/Challenge, response-authenticator verification; radiustest/ is the in-process server the tests run against
  sessionforensics/ # post-session reconstruction of what a PTY actually ran, from the TARGET's kernel audit records
  testutil/    # test-only helpers shared across suites (imported only by _test.go files)
  releasedocs/      # test-only: every image digest a document gives is one CHANGELOG.md records; every document's stamp reflects the newest release; the product's status line, every Markdown link, every README's product-page shape, the maturity word, sequence diagrams without a bare semicolon, and the casing of the project's names in every tracked file
  k8s/         # the one Kubernetes API client (Phase 8): the server's get/logs/apply/delete (operations.go, Client.Run) and the agent broker's tools, discovery and TokenRequest; since Phase 31 a person's exec session (exec.go: ExecPod over WebSocket v5/v4.channel.k8s.io, PodRef, ExecCommand; tokenrequest.go: RequestBoundToken, CreateBindingSecret, DeleteSecret), the SSH gateway's alone; no proxy, no redirect, https://host[:port] only
  saml/        # SAML 2.0 Service Provider (SP-initiated Web Browser SSO; XML-DSig via crewjam/saml)
    samltest/  # a real in-process SAML IdP for tests (signs/encrypts assertions; Tamper helper)
  maint/       # offline maintenance (vault KEK rotation)
  rotate/      # credential rotation/verify connectors (SSH chpasswd, ssh_key, WinRM)
  discovery/   # TCP port scan → onboard targets (ssh/winrm/rdp)
  accountscan/ # parses a fixed read-only account enumeration run on a target the server holds a credential for: which accounts exist, which are managed
  blast/       # read-only identity blast-radius / CIEM engine: AWS IAM effective permissions + escalation paths over an identity graph
  metrics/     # dependency-free Prometheus /metrics
  session/     # live-session registry + hub + cross-replica kill/live/step-up buses, shared proxy↔api
  shamir/      # Shamir secret sharing (GF(2^8)) for break-glass quorum
  alert/       # real-time alert delivery (webhook, syslog, email; Slack/Teams cards), both halves' events since Phase 8
  banner/      # the login banner and the session (recording-consent) notice, per language
  auditfwd/    # the one audit→SIEM engine (PAMv2's Phase 6): lease, at-least-once batches; syslog (OCSF / RFC 5424 / CEF / LEEF over TLS, TCP, UDP) and HTTPS sinks; pam-server's one stream (oneStream)
  auditfmt/    # formats untrusted values for `key:value` audit details (truncate, quote, escape) so input cannot forge fields
    ocsf/        # maps both programs' audit trails to OCSF (PAMv2's Phase 6: one mapping): API Activity 6003, Detection Finding 2004
  ratelimit/   # shared per-key fixed-window limiter (API auth, proxies, the agent broker since Phase 8)
  conjur/      # CyberArk Conjur bootstrap-secret sourcing at startup
  ticket/      # ITSM/ticketing gate — regex + webhook ticket validation
  vendor/      # third-party vendor access: live employment attestation before a contract grant is approved
  posture/     # device posture (EDR health) re-checked before each privileged session
  oncall/      # on-call/shift check before admitting a privileged session
  timeframe/   # the recurring weekly window a standing grant may carry, e.g. "Mon-Fri 08:00-18:00 Europe/Madrid"
  slack/       # interactive Slack access-request approvals: post the message, verify and decode the button callback
  icap/        # minimal RFC 3507 ICAP client: submit a whole object as RESPMOD, report clean or flagged (SFTP and desktop transfer scanning)
  auth/        # roles, capabilities, Principal, Resolver (RBAC), LDAP/Entra/OIDC; door options (gate.go)
    auditchain/  # the chain library both programs use (PAMv2's Phase 6): keyed-HMAC chain, signed heads, signer lineage, signed evidence
      legacy/    # the server's earlier formats: the old broker's chain, verified only; the primary trail's signed checkpoint
  agents/      # the agent broker's packages since PAMv2's Phase 5 (mapped in docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md), which this server runs in-process
  store/       # Store interface + domain types + CredentialAAD
    memstore/  # in-memory impl (tests, demo)
    pgstore/   # PostgreSQL impl + embedded versioned migrations
    storetest/ # shared store-conformance suite (memstore + live pgstore)
  api/         # REST handlers, authz middleware, user administration; the route table is routes.go
  cmdguard/    # command deny- and allow-lists, shared by the proxies AND the API/broker paths; Check is the one deny-then-allow decision; Load, Watch and the Windows checks (windows.go) the agent broker's since Phase 8
  restrict/    # per-subject restriction sets: regex over a command per sub-protocol, SFTP size rules; kill|notify; loaded once at admission
  report/      # operational reports read back from the audit trail: connections by user/target/protocol/day, unused users and targets, the CSV writer and the daily digest text
  inventorycsv/ # the bulk inventory CSV format: five classes referenced by name, strict headers, a 5000-row cap; format only — rows are validated by the API create handlers they are replayed through
  csvcell/     # CSV formula-injection guard shared by every CSV the server writes and reads back
  telnet/      # the client half of TELNET (RFC 854/855) for telnet targets: data with negotiation stripped, IAC/CR escaping, ECHO/SGA accepted, TTYPE/NAWS offered, everything else refused, each (verb, option) answered once
  expect/      # SEND/EXPECT startup scenarios: parse/validate/canonicalise, ${login}/${password} in a send only, Run against a Stream with a per-step timeout, the transcript never returned
  recording/   # at-rest encryption for session recordings (chunked AEAD under the KEK); Keeper, what a finished recording is handed to (Phase 32)
  checkpoint/  # the trail's signed head as a file, written once, read back by the highest row, checked offline (Phase 25); a Store, a bucket's versions, read as a directory is (Phase 32)
  worm/        # evidence on write-once storage (PAMv2's Phase 32): an S3 bucket with Object Lock, hand-rolled S3 calls (GetObjectLockConfiguration, HeadObject, PutObject with a compliance-mode lock and a checksum, GetObject, ListObjectVersions) signed by SigV4, path-style; no call that removes; Keeper sends finished recordings off the session's path
    wormtest/  # test-only: an S3 bucket with Object Lock in process; versions, locks, a refused delete before the date, and its own SigV4 verification
  recarchive/  # the portable recording archive: a tar of MANIFEST.json then recordings/<name> as stored, each file's stamping audit row in the manifest; Write re-hashes as it copies, Read verifies size and SHA-256 per file as it streams
  keycustody/  # shared custody of the SSH host + ZSP CA keys and the old broker's audit keys across replicas
  tds/         # Microsoft SQL Server wire-protocol codec (framing, LOGIN7, refusal tokens)
  proxy/       # SSH + PostgreSQL + SQL Server gateways, JIT injection, recording, sftpguard
  web/         # embedded AS/400 portal (static/index.html) + vendored RDP viewer (guacamole-common.min.js)
```

## 2. Package contracts

### 2.1 `vault`

**Envelope encryption** (the KMS/PAM-vendor pattern). Each secret is sealed with
a fresh random **data key** (AES-256-GCM, 12-byte nonce, `aad` authenticated),
and that data key is **wrapped by a KEK** (Key Encryption Key). Token format is
versioned: `"v2:" + base64url( uint16(len(wrappedDEK)) || wrappedDEK || nonce ||
ciphertext )`. `Encrypt(ctx, plaintext, aad)` / `Decrypt(ctx, token, aad)` are
context-aware because a KMS KEK makes network calls; data keys are zeroed after use.
`Decrypt` also notes what it opens on a context somebody collects for (`WithOpened`, `Opened`,
`MarkOpened`): the agent broker collects around every tool call, this server's agent tools
included, and removes each value from what the agent gets back.

Both programs use this package since PAMv2's Phase 2. `ReadsV1(masterKey)` returns a vault that
also opens the agent broker's older `v1:` tokens (the same envelope, its data key wrapped under
`PAM_MASTER_KEY` with the AAD `pamvmcp-dek`) and never writes one; `IsCurrent` tells a re-wrap
which tokens to convert, and `vaulttest.SealV1` seals them for tests. `KEKOptionsFromEnv(prefix)`
reads `PAM_<prefix>KEK_*` and `PAM_<prefix>MASTER_KEY` for both programs' rotations. Since
PAMv2's Phase 3 the agent broker's keys under custody live in this program's `key_material`,
sealed under the same `KeyMaterialAAD`, so `-rotate-kek` re-seals them with the server's; the
agent broker runs `pgstore.Migrate`, the server's migrations, before its own.

The **KEK is pluggable** (`KEK` interface, `NewKEK(KEKOptions)`):

- `LocalKEK` — AES-256-GCM key from `PAM_MASTER_KEY` (base64). **Dev/test only** —
  the key sits in an env var.
- `TransitKEK` — HashiCorp [Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit)
  over HTTPS (`transit.go`); the KEK never leaves Vault, wrap/unwrap round-trip
  the data key. **Production / vendor-aligned.**
- `AWSKMSKEK` — AWS KMS (`awskms.go`): the data key is Encrypt/Decrypt'd by KMS,
  so the CMK never leaves KMS. **Production.** The `kmsAPI` client is an interface
  (tests inject a fake).
- `PKCS11KEK` — on-prem **HSM** via a PKCS#11 module (`pkcs11.go`, build tag
  `pkcs11`): an AES key inside the token wraps/unwraps the data key
  (`CKM_AES_CBC_PAD`); the KEK never leaves the HSM. Needs cgo + a dynamic loader,
  so it is **excluded from the default static/distroless build** — a `pkcs11_stub.go`
  (`!pkcs11`) returns a clear "not built in" error. Verified against SoftHSM2 in CI.

`GenerateMasterKey()` → 32 random bytes, urlsafe-base64 (seeds the local KEK).
Selected by `PAM_KEK_PROVIDER` (`local` | `vault-transit` | `aws-kms` | `pkcs11`).

### 2.2 `store`

Interface `Store` with `memstore` and `pgstore` implementations. Domain types:
`Target`, `Credential` (field `SecretEnc` is `json:"-"` — **never serialized**),
`AuditEvent`. Sentinel errors `ErrNotFound`, `ErrConflict`.
`CredentialAAD(targetID, credID) = "target:<id>/cred:<id>"` — shared by `api` and `proxy` so vault
AAD matches on both encrypt and decrypt paths. Since PAMv2's Phase 18 a credential may be a **shared
account**'s attachment to its target (`Credential.SharedAccountID`, migration 0095): the account
(`SharedAccount`, `SharedAccountStore`) holds one envelope under `SharedAccountAAD(accountID) =
"shared-account:<id>"`, which the attachment reads (`GetCredential`, `ListCredentials` fill its
`SecretEnc` from the account) and writes (`UpdateCredentialSecretEnc`, `RotateCredentialSecret`,
`SwapCredentialSecret` change the account). Every door opens a credential under `SecretAAD(cred)`,
the one function that picks between the two; a grant still names a target, so holding the account
at one target opens it at no other. A rotation through any attachment runs once at the account's
home (`HomeTargetID`, `api.rotateCredential` → `rotationAtHome`).

The agent broker's inventory (PAMv2's Phase 5, step 5a): `Target`, `Credential` and `TargetGrant`
carry the columns of migration `0078` (every read reads them, a create writes them, `UpdateTarget`
leaves them), a grant to an AI agent has subject type `agent` (`GrantSubjectAgent`) with its
reason and Kubernetes namespaces, and `AgentInventoryStore` holds what only the agent broker asked
of its store: `GetTargetByName`, `DisableTarget`/`EnableTarget` (conditional), `ReserveCredentialID`
(`CreateCredential` keeps a reserved ID), `SwapCredentialSecret` and `ConnectCredential` (from the
envelope the caller opened), `SetScopeChallenge`, `TouchTargetGrant` and `DeleteAgentGrants`.
`storetest`'s `agentInventoryContract` holds both stores to them. Nothing reads them yet: an `agent`
grant matches no principal until the agent door does (step 5b).

**The one trail** (PAMv2's Phase 6, step 3a): `audit_events` carries the chain library's columns
(`on_behalf_of`, `scope`, `session_id`, `client`) and `chain` (0 none, 1 the keyed chain before,
`store.AuditMAC`; 2 the one trail), migration `0081`. `TrailStore` is the library's store side over
the `chain = 2` rows (`AppendChainLinked` under the `pam_audc` lock, `ListChainAfter`,
`GetChainHead`) and `SetTrail`; once set, `AppendAudit` writes every row through the chain.
`store.OpenTrail` writes the opening row (`audit.trail_opened`, `chain_before:<id>:<hmac>` of
the keyed chain's head) once and sets the chain; `VerifyAuditChain` and `GetAuditHead` read the
keyed chain (`chain = 1`) only. `storetest.RunTrailContract` holds both stores to it. The API's
`trailSigners` keeps the trail signing under the signer lineage (`auditchain.Signers` over the
`signer_lineage` setting and the `audit_sign_seed.<kid>` seeds in key custody, read at most once
a second), and `GET /api/audit/head` answers the lineage beside the head (503 while it cannot be
read). `pam-server` makes one (`api.TrailSigners`) and gives it to the agent broker with the
store: there the agent broker's rows are the trail's (step 3b), and `TrailReadStore` is how it
reads them (`ListChain`, `ListChainBySession`, `FindChain`, `CountChainActions`, `ListRuns`,
`ListChainBetween` over `chain = 2`; `CountAuditActions` and `AuditBacklog` over every row).
`ReserveAuditIDs` lifts the id sequence above a mark under the trail's lock, once, when the agent
broker's trail joins, before the joining row (`TrailJoinedAction`, `audit.trail_joined`).
`JoinFrozenChain` names, once, the head of the chain the server's own broker wrote until Phase 5
(`server_broker_chain_before:`). `GET /api/audit/export?format=pack` (`export_pack.go`) seals the
trail's period, scoped by `actor` and `action`, as an evidence pack (`internal/evidence`, moved
from the agent broker; a scoped pack is a selection, `Body.Scope`), and `pam-server
-verify-export` checks one offline (`evidence.CheckFile`). Its tests, and the builder they cut
packs with (`internal/evidence/evidencetest`, over a record in memory of its own), joined it in
Phase 8.

Since step 5b, `auth.SubjectMatches` reads `agent` as an agent of that name (`Principal.IsAgent`:
the role `agent`) and `user` as a person only, so neither names the other; `canAccess` and
`GatedTargetIDs` do not count a grant only an agent can hold (`TargetGrant.ForAgents`: subject
type `agent`, or the role `agent`) as gating a target for a person, and an agent reaches only
what a grant names, whatever `ungated` says (`ReachableTargets` reads it the same way).
`AgentDoor.Admit` is the door's gates for one target: the target and the credentials the agent
may use there; `AdmitIDs` is it in plain types for the agent broker, and `UsableIDs` the
credentials an agent's grants cover, asking and spending nothing (for a listing).
`AgentDoor.Reach` (PAMv2's Phase 36) answers `Reaches` for many agents at once, every target and
what admits the agent to it, from one read of the estate (`auth.LoadReachEstate`), for the agent
broker's lineage and activity map. Since step 5c
`AgentInventoryStore` also has `ListAgentGrants` and `DeleteAgentGrant` (an agent's grant only),
migration `0080` holds one OAuth login per target and person, and `maint.RotateVaultKEK` passes
over a credential with no secret yet; in `pam-server` the agent broker's inventory is these
tables (its `inventory.Over`).

The grant relation is readable from **both sides**: target-indexed
(`ListTargetGrants`, `EffectiveTargetGrants` — the connect gate's question) and,
subject-indexed (`GrantsForSubjects(subjects)` → every grant
naming any of a principal's identifiers, with the path it came from, and
`GatedTargetIDs()` → the targets anything gates at all, which is what makes an
"open" target distinguishable from an unreachable one). The store contract suite
asserts the two agree target for target, since they are one relation and a store
where they disagree would let a review report access the gate does not give.

Objects are **editable in place**: `UpdateTarget` (name/host/port/
os/protocol/approval — never the safe assignment), `UpdateSafe` (name/
description), `UpdateUserRole` and `UpdateVendorOrg`, each `ErrNotFound` on a
missing row and `ErrConflict` on a name collision — so fixing a port no longer
means delete + recreate, which cascades away credentials, grants, dependencies
and safe assignment. Grants and safe members deliberately stay create + delete:
they have no dependents to lose, and two audited events (deleted, created) are a
clearer trail than one mutated row. The top-level list reads (`ListTargets`,
`ListCredentials`, `ListUsers`, `ListSafes`, `ListCheckouts`,
`ListAccessRequests`, `ListVendors`) take a shared **(limit, afterID) window**
— id-ascending, strictly after the cursor, `limit <= 0` = uncapped for
in-process sweeps only; the HTTP layer always clamps (1..500, default 100).

Schema is applied by an embedded **migration runner** (`pgstore/migrate.go`):
ordered `migrations/*.sql` files run once each in a transaction, tracked in a
`schema_migrations` table. `0001_init.sql` is the idempotent baseline (safe on a
pre-migrations database); later changes are new numbered files (through the latest
numbered migration — the highest number in `pgstore/migrations/`), applied under a
`pg_advisory_lock` so concurrent replicas don't race. Since PAMv2's Phase 3 the runner takes
tracks (`Track`, `MigrateTracks`): the server's, and the agent broker's, which it applies in the
agent broker's schema and records under `broker/`, so a database has one migration history;
a history the agent broker kept in its own schema is adopted (`adoptHistory`). Tables: `targets` (since `0055` with `require_session_mfa` — `safes` carries the same flag; since `0078` with the agent broker's columns — `url`, `allow`, `ca`, `database`, `user_login`, the stop — empty on the server's rows, and `credentials` and `target_grants` likewise, so the agent broker's inventory can move in, PAMv2's Phase 3),
`credentials` (FK `ON DELETE CASCADE`), `targets.require_grant` (since `0107`: closed to whoever no grant names), `deleted_items` and `deleted_secrets` (since `0108`: what was deleted and can come back, its rows as JSONB and its envelopes apart, one row each; `credentials.restored_at` and `shared_accounts.restored_at`, not checked since it came back), `target_grants` (since `0053` with `expires_at`/`time_frame` — grant lifetime; `safe_members` carries the same pair; since `0058` with a nullable `credential_id` — a grant scoped to one credential, unique over `(target, subject, COALESCE(credential_id, 0))`), `audit_events` (with the
optional `prev_hash`/`hmac` chain columns from `0018`), `users` (since `0097` with `signin_groups`, the groups the latest full sign-in asserted, which a personal token and an SSH key carry; since `0054` with `locked_reason`/`locked_until` — an administrator's lock — and `token_expires_at`; since `0052` with `slack_user_id`, the Slack identity mapping a chat-ops click is resolved through), `sessions` (since `0055` with `target_id` — the one target a session-MFA ticket is bound to, cascading with it; since `0092` with `groups` — the groups the sign-in asserted, in one spelling, read at every use for grants to a group),
`mfa_enrollments` (since `0083`/`0090` with `sealed_as` — the spelling a secret migration 0083 renamed was sealed under, read by `store.MFASecretAAD` until an enrolment or a KEK rotation seals it under the one name), `mfa_recovery_codes`, `access_requests`, `checkouts` (partial
UNIQUE index — one active lease per credential), `oidc_states`, `sso_subjects` (`0077` — which OIDC subject holds which name, one holder per `lower(username)`; filled as people sign in), `settings` (config
overrides), `profiles` (custom capability sets), `safes` + `safe_members` (since `0056` with `permissions` — `use` / `retrieve` / `approve`), `label_rules` + `targets.labels` (since `0057` — allow/deny rules over target labels),
`credential_dependencies`, `campaigns` + `campaign_items`, `agent_keys` (the server's own broker's, until PAMv2's Phase 5: the agent broker's migration `0055` moves them into its own and drops this table), `agent_call_reservations` (`0050`), `agent_quarantine`, `agent_identities` and `broker_tokens` (the old broker's ledger, stop list, SPIFFE identities and resume tokens: unread since Phase 5),
`broker_audit_events` (the hash-chained audit log of the server's own broker: read-only since Phase 5, `GET /v1/audit…`),
`app_keys` + `app_secret_grants`, `ssh_certificates` (operator-cert revocation
handles, `0020`), `vendors` + `vendor_grants` (`0021`), `key_material`
(shared custody of the host/CA keys and, when not env-set, the broker
audit-chain keys, `0022`), and `live_sessions` (`0025`, **UNLOGGED** — the
cross-replica live-session inventory, heartbeat-refreshed and freshness-filtered
at read time, so it is rebuilt in seconds and crash-losing it is correct).
Cross-process serialization uses Postgres
advisory locks keyed `pam_mig` (migrations), `pam_br` (the old broker's chain), `pam_audc`
(primary audit chain), and `pam_lfc`/`pam_ana` (worker leader election).

### 2.3 `auth`

RBAC. Four `Role`s — `admin`, `user`, `auditor`, `approver` — each granted a set
of `Capability` values by the authoritative `roleCaps` matrix (`Role.Can(cap)`).
Since PAMv2's Phase 4 this is the agent broker's vocabulary too (its `auth` names
these types): `CapManageAgents` (`manage_agents`, held by `admin`) is the agent
broker's and nothing in the server checks it; the server's own broker, which
kept its agent keys under `CapManageUsers`, gave way to it in Phase 5. The agent broker also
resolves people with this `Resolver` since Phase 4's second step; for it a
`Principal` carries the person's `Groups` (from `store.User.Groups`) and a
`Bootstrap` mark (the bootstrap key's principal, which has no row), and `Can` and
`IsAdmin` answer false for a nil principal. Since Phase 4's third step the two programs
share one `users` table (migration `0079` adds `groups`, which `ApproverGroups` now
includes beside the roles: both programs match a rule's `approvers:` on it, never on a
name); the agent broker writes its people there and reads people through this
`Resolver` over this store.
`Principal{Name, Role, BreakGlass}` is the authenticated identity.

`Resolver.Resolve(ctx, key)` maps a presented key to a Principal, trying in
order: the bootstrap admin key (`PAM_API_KEY`) → `admin` (refused once a person with the admin
role exists under `PAM_API_KEY_MODE=bootstrap`, the default since PAMv2's Phase 14:
`BootstrapOnly(serverBootstrapGate(st))` in `main`, the agent broker's rule over the server's
people); the break-glass key →
`admin` with `BreakGlass=true`; a per-user token (`store.GetUserByTokenHash`);
then a **login session token** (`store.GetSessionByTokenHash`, non-expired).
Shared by `api` and `proxy` so both enforce the same identities and roles.
`auth` imports `store` (no cycle).

**Personal tokens** (`gate.go`, `personalToken`, Phase 11). A directory that also implements
`PersonalTokens` (both stores do) resolves a token a person made for themselves
(`store.PersonalTokenStore`, migration `0084`, owned by the `users` row and cascading with it):
refused once expired or once its owner's row is gone, inactive or locked; otherwise its owner,
with their rights, IP allowlist and device binding, and `Principal.PersonalToken` set. A
revocation of its owner's sign-ins and a rotation of their token remove it, and their keys for
the SSH proxy with it (`endStandingSignIns` in `api/users.go`); it does not read the expiry of
its owner's token (SECURITY-GAPS, EE). The API
(`api/personal_tokens.go`): `POST`, `GET /api/me/tokens`, `DELETE /api/me/tokens/{id}` for a
person with a local row, not presenting a personal token; `GET`, `DELETE /api/tokens`
(`manage_users`) for everyone's; `token.create` (before the token is handed over) and
`token.revoke`. Every bearer is minted by one function per kind (`tokens.go`:
`NewPersonToken`, `pamt_`; `NewAgentKey`, `pama_`; the delegation's `pamd_`).

**Door options** (`gate.go`, Phase 8, where the agent broker's shim `internal/agents/auth` gave
way): options a door other than the server's sets before its resolver serves, and which the
server's own resolver sets none of (`TestTheServersResolverSetsNoDoorOption`). `BootstrapOnly(gate)`
refuses the bootstrap key once `gate.AdminExists` says an administrator exists (re-read every
5 s; an error counts as yes; `gate.Refused` called at most once a minute); `NamedBootstrap(name)`
names the bootstrap principal; `WholeIdentitiesOnly()` refuses a narrow-scoped principal and the
break-glass key or its session; `Over(dir, profiles)` sets whom it reads; `Accountable(name)` and
`CapsOf(role or profile)` read the same people and profiles. The agent broker's doors build theirs
with `internal/agents/api.NewResolver`.

**Source-address restriction** (`Principal.IPAllowlist`): a
principal with a backing `store.User` row — resolved from its per-user token
OR from any session token minted for it (an extension or viewer token; the
session path re-reads the row since the 2026-08-27 audit, which found it never
had) — carries `store.User.IPAllowlist` (comma-separated CIDR blocks) through
`Resolve`; empty is unrestricted, and a directory-authenticated principal
(LDAP/Entra/OIDC — no backing `store.User` row) is always unrestricted in v1. `IPAllowed(allowlist, ip) bool` and
`ValidateCIDRList(s) error` are the shared check/validate pair — the API's
`authz` AND `authenticated` middlewares and the viewer tunnel call `IPAllowed`
through one `sourceGates` (IP allowlist, device fingerprint, posture; the tunnel and `authenticated` had run none of the three), and the
proxies' `admit()` gate calls it directly;
`POST`/`PUT /api/users` call `ValidateCIDRList` at write time so a malformed
entry is rejected before it is ever stored, not silently skipped at check
time. Break-glass bypasses it, like every other gate break-glass bypasses.

**Subject-indexed reachability** (`reach.go`): `ReachableTargets(ctx,
st, p)` answers "what can this subject reach?" — the reverse of the question
every other grant lookup asks. It is the same decision `CanConnectTarget` makes,
reproduced target for target (admin bypass → `CapUnlimitedVaultAccess` on a
personal safe → an ungated target outside a safe as open → the grants naming the
subject), plus the **reason** each target is reachable (`ReachViaAdmin` /
`ReachViaUnlimited` / `ReachViaOpen` / `ReachViaGrant` / `ReachViaSafe`), which
is what turns a yes/no gate into something a person can review.
`GrantSubjects(p)` expresses the identifiers a grant may name a principal by
(its username, in canonical form, plus every role it holds) as data, so a store
query can take them; it is the same set `SubjectMatches` compares against, and
`TestGrantSubjectsMatchesSubjectMatches` keeps the two in step.

**One name per person** (Phase 9, finding CX). `CanonicalName` (lower-case, no
surrounding spaces) is the name every sign-in source gives its principal: the
directory, RADIUS and Entra (the token's own name too), OIDC and SAML
(`oidc_handlers.go`, `saml_handlers.go`); a token resolves to its row's name.
The API stores every person's name in it (`personName`, `subjectName` in
`api/names.go`): users from the API, SCIM and vendor onboarding, grants, safe
memberships, label and restriction rules naming a user, collection members. A
`user` subject therefore equals the principal's canonical name, which is what
`SubjectMatches` compares and `GrantSubjects` emits, and the reach queries
(`grantsForSubjects`, exact SQL over stored names) agree with both. Migration
`0082` adds `pam_name_clashes()`, `0083` renames every row that names a person
and refuses while two would become one; `pam-server -one-name` lists the clashes
and `-keep` resolves them (`pgstore.NameClashes`, `pgstore.KeepNames`;
`TestOneNameCoversEveryClash` holds the clash list, the tool and the renames in
step).

The whole answer costs **four store reads regardless of estate size**
(`ListTargets`, `ListSafes`, `GrantsForSubjects`, `GatedTargetIDs`), replacing
the two-reads-per-target loop that was the only way to ask before. That loop was
correct and the drift risk it avoided is real, so the equivalence is pinned
rather than assumed: `TestReachMatchesCanConnect` compares the two answers over a
fixture covering every shape, and a randomized variant does it again over
generated estates. Consumers: `GET /api/access/reach` and the agent door's
`Targets`.

**Password identity sources** (`Authenticator` interface): verify
username+password and return a Principal whose role comes from the directory.
Pluggable and composable via `NewChain` (try each, first success wins):

- `LDAPAuthenticator` (`ldap.go`) — on-prem AD: binds a service account, searches
  the user under `BaseDN`, reads `memberOf`, re-binds as the user to verify the
  password, maps groups → roles (`MatchedRoles` — a user in several mapped groups
  keeps **all** of them, carried on `Principal.Roles`, and `Can` evaluates the
  **union** of their capabilities). The LDAP connection is behind an `ldapConn`
  interface so tests inject a fake; real dial uses LDAPS.
- `EntraAuthenticator` (`entra.go`) — Microsoft Entra ID (Azure AD): OAuth2 ROPC
  grant to the tenant token endpoint (over TLS, back-channel), requesting `openid`
  so Entra returns an **id_token**. It **validates the id_token's RS256 signature
  against the tenant JWKS** (`oidc.VerifyRS256`, plus audience + expiry) before
  reading `roles` (app roles) / `groups` claims and mapping to a role.
  `AuthorityHost` supports sovereign clouds; the endpoints are overridable in
  tests. Note: ROPC still skips IdP-side Conditional Access/MFA (use PAMv2's TOTP;
  prefer the OIDC auth-code flow for production).

- `RADIUSAuthenticator` (`radius.go`) — a RADIUS (RFC 2865) server
  as an identity source, over `internal/radius` (PAP, UDP, bounded retransmits
  of one identifier, every reply's Response Authenticator verified under the
  shared secret or discarded). Two modes, one deployment-wide choice
  (`PAM_RADIUS_MODE`): **login** — the LAST source in the chain, so a directory
  refusal falls through to it; an Access-Accept confers the union of the roles
  its `Class` attributes map to (`PAM_RADIUS_CLASS_*`) or `PAM_RADIUS_ROLE`; an
  Access-Challenge is not a refusal but a `*ChallengeError` carrying the
  server's `State`, which `POST /api/login` returns as `mfa_required` +
  `radius_state` and `Continue` finishes when the client re-posts the code
  with that state (no password re-sent). **second_factor** — not in the chain;
  after the directory vouches for the password, `SecondFactor` asks the server
  about the code and only an Accept is a yes; a server error fails closed
  (`503`, `login.failed reason:radius-unavailable`), never "wrong code". In
  this mode RADIUS is the one second-factor authority for password logins,
  taking precedence over a local TOTP/WebAuthn enrolment.

`POST /api/login` runs the configured authenticator, enforces TOTP if enrolled
(or the RADIUS second factor when configured), and issues a session token (see
`api`). `MatchedRoles` is the shared claim→role mapper used by LDAP, Entra and
OIDC.

**OIDC login** (`internal/oidc`): the production-grade
browser flow. `GET /api/auth/oidc/start` generates PKCE + state + nonce and
persists them via `store.PutOIDCState` (shared, so any replica can complete the
login — HA), then redirects to the IdP. `GET /api/auth/oidc/callback`
atomically takes the state (`store.TakeOIDCState`, single-use), exchanges the
code, and **verifies the ID token's RS256 signature against the IdP JWKS** plus
issuer/audience/nonce/exp, maps roles/groups → role, issues a session, and
redirects to the portal with the token in the URL fragment. Unlike ROPC, the IdP
performs the login (so its Conditional Access / MFA apply); PAMv2 does not layer
its own TOTP on OIDC.

**SAML 2.0 login** (`internal/saml`): the same shape for IdPs that
speak SAML but not OIDC (on-prem AD FS, SAML-only Okta/OneLogin/Entra apps).
`GET /api/auth/saml/start` mints an AuthnRequest (HTTP-Redirect binding, signed
RSA-SHA256 when an SP key pair is configured), persists its **request ID**
through the very same single-use, expiring `PutOIDCState`/`TakeOIDCState` table
(verifier slot = the marker `"saml"`, so neither callback can consume the
other's row) and binds it to the browser with a `pam_saml_state` cookie —
`SameSite=None; Secure` over TLS, because the ACS is a **cross-site POST** from
the IdP's page, which a `Lax` cookie is not sent on. `POST /api/auth/saml/acs`
requires the cookie, takes the row (single-use), then hands the `SAMLResponse`
to `saml.Provider.ParseResponse`, which delegates the XML round-trip check, the
**XML-DSig verification** (Response or Assertion signed; decoy unsigned
assertions never acted on), decryption of an `<EncryptedAssertion>` (SP key
pair), and the `Destination`/`Issuer`/`InResponseTo`/timing/`Audience` checks
to `crewjam/saml` — see PROTOCOLS-AND-CRYPTO.md §2.8 for why this is a library
exception, like WebAuthn — and returns `saml.Claims` (NameID, the configured
username attribute, the group-attribute values, session index). The handler
then maps groups → role with the same `MatchedRoles`, issues a session and
lands on the portal exactly as the OIDC callback does. `GET
/api/auth/saml/metadata` serves the SP descriptor (entity ID, HTTP-POST ACS,
optional signing/encryption certificate) an IdP administrator imports. Built by
`buildSAML` in `main.go` beside `buildOIDC` (presence of `PAM_SAML_SP_URL`
enables; IdP metadata from URL or file — the SP's only outbound call is that
one fetch) and rebuilt by the same `reconfigure` closure on hot-swap. Refused
by design: IdP-initiated logins (no `InResponseTo` to bind), the artifact
binding (would be a server-side outbound call per login) and single logout.

Capability grants: admin = all; user = `CapReadInventory`+`CapConnect`; auditor =
`CapReadInventory`+`CapReadAudit`; approver = auditor + `CapApprove` (approval
endpoints arrive with the OT/approval phase).

### 2.4 `api`

- Router: Go 1.22+ `http.ServeMux` pattern methods (`GET /api/targets/{id}` …).
- `authz(cap, handler)` middleware: resolves the `X-API-Key` into a Principal via
  `auth.Resolver`, emits the loud `breakglass.access` audit if applicable, then
  refuses `EnrollOnly`/`TunnelOnly`/`ExtensionOnly` scoped tokens, refuses a source address
  outside `Principal.IPAllowlist` (`auth.IPAllowed` — break-glass
  bypasses; 403 + `authz.denied reason:source-ip-not-allowed`), and enforces
  `Principal.Role.Can(cap)` (403 + `authz.denied` audit otherwise). The
  Principal goes in the request context; `actorFrom` reads its name for audit.
  `authz` and its one-route-exception twin `authzExtOK` (admits
  `ExtensionOnly` and lets `Can(cap)` decide instead) share this whole
  checklist via a private `authzCore(cap, allowExtension, handler)`.
- Each route declares its required capability (e.g. `POST /api/targets` needs
  `CapManageTargets`, `GET /api/audit` needs `CapReadAudit`).
- User administration (`CapManageUsers`): `POST /api/users` mints a token and
  returns it **once**; only the SHA-256 is stored. `GET`/`DELETE /api/users`.
  `ip_allowlist` is validated with `auth.ValidateCIDRList` on both
  create and update; `PUT /api/users/{id}`'s `ip_allowlist` is a JSON `*string`
  so omitting it leaves an existing restriction untouched (only an explicit
  `""` clears it) — unlike `role`, which every caller already sends every
  time, silently treating an omitted `ip_allowlist` as "clear it" would be a
  security-relevant field failing open on a caller that simply didn't know.
  `slack_user_id` follows the same `*string` discipline: it links
  the user to one Slack member id, the only identity a
  `POST /api/slack/interactivity` click can decide an access request as
  (409 on a duplicate, 422 on whitespace).
- **Break-glass quorum** (`breakglass_handlers.go`): `POST
  /api/breakglass/unseal` (public, rate-limited) collects Shamir shares in an
  in-memory `unsealState`; when `PAM_BREAK_GLASS_THRESHOLD` shares reconstruct a
  key whose SHA-256 matches `PAM_BREAK_GLASS_KEY_HASH`, it issues a short-lived
  session (`SessionScopeBreakGlass` → admin + `BreakGlass=true`, auto-expiring).
  Every break-glass use fires an `alert.Notifier` (webhook). Shares are produced
  offline by `pam-server -split-key`; the server holds none.
- Login (`authn` optional): `POST /api/login` (public) verifies username+password
  via the configured `Authenticator`, then — if the user has a **confirmed TOTP
  enrollment** — requires a valid `otp` (401 `mfa_required` if missing), and
  issues a session token (12h TTL, stored as SHA-256) with the role from the
  directory; `POST /api/logout` revokes it. Returns 503 when no authenticator is
  configured.
- MFA (`internal/mfa`, self-service, authenticated): `POST /api/mfa/enroll`
  generates a TOTP secret (returned once, plus an `otpauth://` URI), stored
  **vault-encrypted** (AAD `mfa:<user>`), unconfirmed; `POST /api/mfa/verify`
  confirms it with a code; `POST /api/mfa/recovery-codes` issues 10 single-use
  backup codes (hashes stored); `GET /api/mfa` status; `DELETE /api/mfa` disables.
  A login OTP accepts a TOTP code **or** a recovery code (consumed on use).
- **Enforce-MFA policy** (`Options.MFARequired`, `PAM_MFA_REQUIRED`): when a user
  with no confirmed MFA logs in, they get an **enrollment-only session**
  (`store.Session.Scope="enroll"` → `Principal.EnrollOnly`) that only the MFA
  endpoints accept — `authz` and the proxy reject it (403 / `session.denied`)
  until enrollment is confirmed and the user re-logs in with a full session.
- **Per-session MFA** (`PAM_SESSION_MFA`, or `require_session_mfa` on
  a target or safe, folded strictest-wins by `store.EffectiveSessionMFA`):
  `auth.CheckSessionMFA` decides it on every path that opens access to a target
  — gate 12 of the proxies' `admit()` (after target authorization, before
  approval), the viewer tunnel in the same position, and the REST paths reveal /
  checkout / `ssh.cert_issue` (`gateSecretDelivery`; `gateOperatorCert` adds the
  the justification step for `ssh.cert_issue`) and WinRM / kubectl
  (`sessionMFAGate`). It is satisfied by a factor proven in-band (the SSH proxy
  answers the password step with `ssh.PartialSuccessError` and a
  keyboard-interactive code prompt; the verified factor rides on
  `Principal.SessionMFAFactor`), by a **ticket**, or by break-glass. A ticket is
  a `sessions` row with scope `session_mfa` and `target_id` (`0055`), TTL 2 min,
  minted by `POST /api/session-mfa` (`{target, otp}` — TOTP or recovery through
  `auth.VerifySecondFactor`, the same check login uses) or
  `POST /api/session-mfa/webauthn/{begin,finish}` (challenge purpose
  `session-mfa:<target id>`); all three are rate-limited and refuse an
  enroll-only session. It resolves to `Principal.SessionMFATicket`, which
  `MayOpenSession` admits at every session door and `authzCore` /
  `authenticated` refuse everywhere else. It arrives as the proxy password, the
  tunnel token, or the `X-PAM-Session-MFA` header (which must resolve to the
  caller's own identity), and is spent by an atomic `DeleteSession` before its
  binding is checked. `POST /api/rdp-token`/`vnc-token` answer 403
  `session_mfa_required` when the body names a `target_id` that requires it.
- **Level-tiered and direct-manager approval** (CyberArk's
  multi-level confirmation): a target or a safe carries an ORDERED approval
  chain, `targets.approval_tiers` / `safes.approval_tiers` (`0059`;
  `"manager; approver:2; admin"`, the vocabulary in
  `internal/store/approvaltiers.go`: `ParseApprovalTiers` /
  `NormalizeApprovalTiers`, tiers of kind `manager`, `user=<name>` or a
  role/profile name, each with a count). `store.EffectiveApprovalPolicy`
  folds it as `ApprovalPolicy.Tiers` — the target's own chain if set, else
  its safe's — and a chain implies `Required`. `users.manager` (`0059`,
  `User.Manager`, `UserStore.UpdateUserManager`) names the one approver a
  manager tier accepts; the API validates it (an existing local user, not
  oneself) and SCIM's enterprise extension `manager.value` maps a SCIM id to
  it. The decision (`api.decideAccessRequest`) re-reads the chain in force
  (`approvalTiersForTarget`, fail-closed on an unreadable chain), replays
  `ApprovedBy` in approval order through `store.TierProgress` — each
  approver credited to the FIRST unsatisfied tier they qualify for
  (`tierQualifier`: the requester's manager, the named user, or the role
  read from the approver's row / principal) — refuses an approver who does
  not satisfy the current tier (`access.decision_denied
  reason:not-in-current-tier tier:N`, nothing recorded) and grants only when
  the chain is complete AND the distinct-approver count is met. A request
  against a chain with a manager tier is refused at creation (422) when the
  requester has no manager. `AccessRequest.Tiers` (never persisted) reports
  per-tier progress on list and decision responses. No new route.
- **Sharing a live RDP/VNC session**
  (`internal/api/desktop_share.go`): the session-share invite workflow, unchanged
  up to redemption. The SSH proxy's `handleJoinConn` refuses an invite to a
  desktop after consuming it (`session.Registry.Get` → protocol,
  `reason:graphical-session`), and `streamShareGuest`/`inputShareGuest`
  answer 409 for one (`isDesktopSession` = present in `viewerJoins`). `POST
  /api/share/desktop/redeem` (`authenticated`) is the internal invitee's
  redemption — consume first, then internal, invitee, `CapConnect` for
  `view_control`, a desktop live here — audited `session.share_joined …
  via:portal` fail-closed, answering a `ShareRegistry.IssueGuestKey` key;
  `redeemShareInvite` now reports `protocol`. `GET /api/share/desktop?key=`
  (`shareDesktop`) joins guacd with `Params{Join, ReadOnly: mode !=
  view_control}` (view-only refused unless `read-only` is advertised),
  audits `session.monitor … via:share mode:`, tracks the join on the share
  roster under `GuestJoinID` (a kick closes it), and bridges: guacd → sharer
  through `watchOutput` (no clipboard stream), sharer → guacd through
  `watchInput` (view-only) or `shareControlInput` (`key`/`mouse`/`touch` +
  keep-alive; input resets the session's idle clock via `viewerJoin.touch`).
  `viewerTunnel` brackets a desktop with `ShareRegistry.Open`/`Close`, so a
  session's end purges its guest keys. `/share.html` renders a desktop with
  the vendored Guacamole client (`web.Share` substitutes `__GUAC_SRC__`; CSP
  gains `data:`/`blob:` images and media). Replica-local.
- **RDP/VNC recording and live watching**
  (`internal/api/graphical_watch.go`): `viewerTunnel` records the guacd →
  browser instruction stream itself (`openViewerRecording` →
  `<title>.guac` in `PAM_RECORDING_DIR`, `recording.NewSealer` when sealing
  is on, SHA-256 over the stored bytes; `bridgeGuacd`'s new `record` hook is
  called before each forward, and its error — `errViewerRecordingLimit` at
  `Options.MaxRecordingBytes`, audited `session.record_limit … protocol:` —
  ends the session) and audits `rdp.record` / `vnc.record` at the end;
  `recordingNameRe` accepts `.guac`, `recordingKind` reports `guacamole`,
  and `recordingAuditActionList` (owners + playback verification) includes
  both actions. Watching joins the operator's guacd connection:
  `viewerTunnel` stores `viewerJoin{conn: gconn.ID, …, done: ctx.Done()}` in
  `Server.viewerJoins` under the registry id; `POST
  /api/sessions/{id}/view-token` (`CapReadAudit`) mints a `watch`-scoped
  session (`auth.SessionScopeWatch` → `Principal.WatchOnly`, `ScopeWatch`;
  refused by both middlewares as `reason:watch-only-token` and served by no
  session door); `GET /api/sessions/{id}/view?token=` resolves only that
  scope, runs `sourceGates`, `guacd.Connect` with `Params{Join, ReadOnly}`
  (refused unless guacd advertises `read-only`), spends the token, audits
  `session.monitor … mode:read-only` fail-closed, and bridges: guacd →
  watcher through `watchOutput` (drops the owner's `clipboard` stream and
  its `blob`/`end`), watcher → guacd through `watchInput` (only
  `sync`/`nop`/`disconnect`, per instruction). Replica-local.
- **In-portal SSH terminal**: the browser draws an xterm.js
  surface over a WebSocket, and the API server is an **SSH client of the
  session proxy** on the operator's behalf — so the session is a proxy
  session in every respect (every `admit()` gate, JIT injection, the
  recording, the live registry, sharing, suspend, supervision, command
  control, the idle clock) and nothing new decides access. The door: `POST
  /api/ssh-token` (`CapConnect`; names the target and optionally a
  credential, refuses what the proxy would refuse so the browser gets an
  answer before any WebSocket, and reports `session_mfa_required`) mints a
  `terminal`-scoped session (`auth.SessionScopeTerminal` →
  `Principal.TerminalOnly` + `TerminalTarget`, `ScopeTerminal`), 60 s,
  bound to one target; `GET /api/targets/{id}/ssh/terminal?token=` resolves
  it (only that scope, only that target), runs `sourceGates` against the
  browser's address, dials the proxy on loopback (`Options.SSHProxyAddr`,
  host key pinned by `Options.SSHProxyHostKey`, wired by `main` through
  `Server.SetSSHProxy` and `api.LoopbackDialAddr(PAM_SSH_ADDR)`) with the
  terminal token — or a session-MFA ticket — as the SSH password, spends the
  token after the dial, requests a PTY and bridges binary frames ↔ the
  session (a text frame `{"resize":{cols,rows}}` is a window change). The
  proxy accepts a terminal token **only over loopback**
  (`isLoopbackAddr`, `admitRequest.serving = ScopeTerminal`), refuses it
  elsewhere `session.denied reason:terminal-token-off-loopback`, refuses it
  for any other target at `gateTerminalTarget`
  (`reason:terminal-token-target`), and reads the browser's address out of
  the SSH client-version string (`auth.TerminalClientVersion` /
  `TerminalRemoteFromVersion`) as the session's remote for the registry and
  the audit trail. The API middleware refuses the token everywhere
  (`reason:terminal-only-token`). xterm.js 6.0.0 (MIT, NOTICE) is vendored
  and served immutable at a content-hashed `/static/xterm.js`, like
  guacamole-common; its stylesheet is inlined in `index.html`. Console: *Work
  with Targets* option **11**; Ctrl+Alt+Q disconnects.
- **Credential-level grants** (CyberArk's object-level access
  control): a direct target grant may carry `credential_id`
  (`TargetGrant.CredentialID`, nil = the whole target, which is every grant made before credential scoping). `TargetGrant.CoversCredential(credID)` is the one
  reading: an unscoped grant covers every credential, a scoped one only its
  own, and a request about the target as a whole (`credID == nil`) is
  covered by any grant. `auth.CanAccessCredentialAt` /
  `CanConnectCredentialAt` (one body, `canAccess`, shared with
  `CanAccessTargetAt`) skip a grant that does not cover the credential — and
  a skipped grant still **gates**, so a subject named on `deploy` finds
  `root` refused rather than open. `GrantDeadlineFor` bounds a session by
  the grants that admitted *that* credential. Every door that knows its
  credential passes it: the proxies' `admit()` (gate 11, after
  `lookupTargetCred`), `api.authorizedForCredential` behind
  `gateCredentialAccess` / `gateSecretDelivery` (reveal, checkout,
  DoubleLock, app grants, rotate, reconcile), `credentialScopeGate` on
  WinRM and kubectl (which choose the credential after their target-level
  gate), the viewer tunnel and the agent door's `agentCanUseCredential`.
  Operator certificates (`signOperatorCert`, for the credential the principal
  names) and a dependency's management credential
  (`gateManagementCredential`, as a retrieval) are credential-scoped too;
  WinRM, kubectl and the viewer decide the scope BEFORE the
  session-MFA and approval gates, so a refusal spends neither. The
  reach view reports `credential_ids` when every admitting grant is scoped.
  `POST /api/targets/{id}/grants` takes `credential_id` (422 unless it is a
  credential on that target); `grant.create` records `cred:` / `cred_user:`;
  a refusal past the target gate audits `reason:credential-scope`.
- **Sub-protocol rights**: a target and a target grant each carry
  a canonical allow-set (`targets.rights`, `target_grants.rights`;
  `store.NormalizeRights` / `ParseRights` / `RightsAllow` in
  `internal/store/rights.go`) over `ssh_shell`, `ssh_exec`, `ssh_sftp`,
  `ssh_forward`, `ssh_x11`, `rdp_drive`, `rdp_printer`, `rdp_audio`,
  `rdp_audio_in`. Empty is "no narrowing", as every row made before rights existed is.
  `auth.EffectiveRights(principal, target, grants, now)` resolves one session's
  set: the target's, intersected with the UNION of the sets on the live allow
  grants matching the principal (a matching grant with no set contributes the
  target's whole set; a principal admitted without a matching grant gets the
  target's set; grants that narrow to nothing the target allows yield the
  explicit `"none"`, never `""`). Deployment switches stay ceilings: a right
  listed on a row cannot turn on what `PAM_SSH_PORT_FORWARD`,
  `PAM_SSH_SFTP=deny` or `PAM_RDP_DRIVE`/`_PRINTER`/`_AUDIO`/`_AUDIO_IN`
  turn off. Folded safe memberships and label rules carry no set.
- **Label rules**: a target carries a canonical label set
  (`targets.labels`, `"env=prod,tier=db"`; `store.NormalizeLabels` /
  `ParseLabels` in `internal/store/labels.go`) and a `label_rules` row grants
  or **denies** a subject every target whose labels match its selector — a
  conjunction of `key=value` / `key=*` terms (`store.ParseLabelSelector`;
  empty and contradictory selectors are refused on write, because an
  unparsable selector matches nothing and would disarm a deny rule silently).
  Both stores fold matching rules into `EffectiveTargetGrants` /
  `GrantsForSubjects` as rows with `Effect` and `Via = GrantViaLabel`, so
  every door that reads grants reads rules. **Deny is decided first** in
  `auth.CanAccessTargetAt` (`DeniedByLabelRule`), ahead of the admin bypass —
  break-glass alone is exempt, as it is from the CIDR allowlist — and a deny
  row **never gates**: only allow rows count toward "is this target gated",
  so excluding one subject cannot close a target to everyone else.
  `GrantDeadline` ignores deny rows; `ReachableTargets` removes denied
  targets before the admin bypass (`ReachViaLabel` for an allow). Routes:
  `POST`/`GET`/`DELETE /api/label-rules` (`CapManageTargets` to write,
  `CapReadInventory` to read); `labels` on `POST`/`PUT /api/targets` (a PUT
  without it clears the set, audited `labels:-`). Console menu **32**.
- **Safe permission sets**: a `safe_members` row carries
  `permissions` (`0056`, default `use,retrieve`), and `EffectiveTargetGrants` /
  `GrantsForSubjects` fold it into `TargetGrant.Permissions` /
  `SubjectGrant.Permissions` — nil on a direct grant. `store.GrantPermits(perms,
  action)` is the one reading: nil admits use and retrieve, a member's set
  admits what it names, `AccessReach` is either. `auth.CanAccessTargetAt(…,
  act)` applies it (a non-permitting grant still gates); `CanConnectTargetAt`
  is `ActionUse`; `GrantDeadline` reads use-permitting grants only;
  `ReachableTargets` skips grants without `reach` and reports `permissions`.
  REST call sites pass their action to `authorizedForTarget` /
  `gateCredentialAccess` / `gateSecretDelivery` (retrieve: reveal, checkout,
  DoubleLock, `app.grant`; use: WinRM, kubectl, `ssh.cert_issue`; reach:
  rotate, reconcile, dependencies), and the agent door to `agentCanSeeTarget` /
  `agentCanUseCredential`. **Delegation:** managing a safe's
  roster reads the same bounds every access decision does — an expired or
  out-of-frame `can_manage` membership no longer manages — and a delegated
  manager grants only what its own live membership carries
  (`store.SafePermissionsCover`; a global `CapManageTargets` manager is
  unconstrained, as a built-in admin is in `Principal.Covers`), refused
  `authz.denied reason:grant-beyond-own-membership`. **Scoped approval:** `GET /api/access-requests`
  and `POST /api/access-requests/{id}/approve|deny` are `CapReadInventory`
  routes whose handlers admit `CapApprove` or a live `approve` membership of
  the request's target's safe (`scopedApprovalTargets` over
  `GrantsForSubjects`, `mayDecideRequest`, `requireDecider`); the Slack
  decision uses the same check, and `/api/me` reports `scoped_approver`.
- Handlers validate input (os_type ∈ {linux,windows}, protocol ∈
  {ssh,winrm,rdp,vnc,postgres,mssql}), translate store errors to HTTP codes, and append
  audit events.
- **Edit-in-place + bounded lists**: `PUT /api/targets/{id}`,
  `/api/safes/{id}` (both `CapManageTargets`), `/api/users/{id}` and
  `/api/vendors/{id}` (both `CapManageUsers`) update an object with the same
  validation and authorization as create — `user.update` also re-runs the
  privilege-escalation guard (`Covers`), so a delegated user-admin cannot
  promote past their own capabilities, and the user's token survives a role
  change (no re-mint). Every top-level inventory list (`/api/targets`,
  `/api/credentials`, `/api/users`, `/api/safes`, `/api/checkouts`,
  `/api/access-requests`, `/api/vendors`) serves a `?limit=&after=` window
  (default 100, clamped 1..500, id-ascending) — `listWindow` — so no
  authenticated caller can pull an unbounded result set; the console drains the
  cursor page by page (`apiAll`).
- **Live session-sharing** (`sessionshare_handlers.go`): a four-eyes
  request→approve workflow over `store.SessionShareInvite`, the same shape as
  access-requests. `POST /api/sessions/{id}/share` (`CapConnect`) files a
  request (`view_only`/`view_control` × `internal`/`external`); a *different*
  principal decides it via `POST /api/share-invites/{id}/{approve,deny}`
  (`CapApprove`) — approving mints a single-use token, TTL `PAM_SESSION_SHARE_INVITE_TTL_SEC`
  (default 900s / 15 minutes). An **internal** approval returns the raw token
  once (same "returned once" handling as a new user's bearer token); an
  **external** approval instead emails it — `sendShareInviteEmail` builds a
  link + an embedded QR (`skip2/go-qrcode`) via `alert.SendDirect`
  (`internal/alert/channels.go`, reusing `PAM_ALERT_EMAIL_*`) and never
  returns the token via the API. `POST /api/share-invites/{id}/revoke` needs
  `CapManageTargets`, mirroring `revokeVendorGrant`. **Guest redemption**
  (unauthenticated, registered without the `authz(...)` wrapper — same
  convention as the RDP/VNC viewer's query-token routes): `POST
  /api/share/redeem/{token}` atomically consumes the token
  (`ConsumeSessionShareInviteByTokenHash`), refuses anything but
  `Kind=="external"` (the internal path is SSH `join:`-only — see 2.5), and
  — fail-closed (`mustAuditAs`, `session.share_joined`) — mints a *separate*
  guest key (`session.ShareRegistry.IssueGuestKey`) the browser then uses
  repeatedly: `GET /api/share/stream?key=` (streamSession's shape, reused for
  a guest key instead of `CapReadAudit`) and, `view_control` only, `POST
  /api/share/input?key=` writes the raw request body into the session's
  input mux. `session.share_ended` records duration on stream close.
  **Roster + kick**: `GET /api/sessions/{id}/share/roster` (`CapReadAudit`,
  same gate as the live stream) lists everyone currently attached
  (`ShareRegistry.Roster`); `POST /api/sessions/{id}/share/kick`
  (`CapManageTargets`, same gate as `DELETE /api/sessions/{id}`) closes the
  channel `ShareRegistry.Track` handed that join at attach time — the SAME
  mechanism whether the join is an SSH `join:` connection (`proxy.go`) or a
  web guest's SSE stream (`streamShareGuest` above), waking its own select
  loop so it disconnects promptly rather than merely being deleted from the
  roster. `Kick` also revokes a web guest's key: a web guest is tracked under
  `session.GuestJoinID` — the SHA-256 of its key, which is the registry's own
  lookup key — so the `join_id` the roster serves to every `read_audit` reader
  identifies the join without being the guest's credential (until the
  2026-08-27 audit it WAS the raw key), and a request already in flight cannot
  be followed by a new one.
- `reveal` (needs `CapRevealSecret`, admin only) decrypts on demand and is audited.
- **WinRM** (`POST /api/targets/{id}/winrm`, needs `CapConnect`): the Windows
  counterpart to the SSH proxy. Resolves the target (must be `protocol=winrm`),
  decrypts its credential **just-in-time**, runs the command via `winrm.Runner`,
  writes a transcript to `RecordingDir` with its SHA-256 in the audit, and
  returns stdout/stderr/exit — the secret is never returned. `winrm.Runner` is an
  interface (tests inject a fake); `winrm.Client` wraps masterzen/winrm over HTTPS
  with basic or NTLMv2 auth (`PAM_WINRM_AUTH`).
- **RDP** (`GET /api/targets/{id}/rdp`, WebSocket, needs `CapConnect`): brokers RDP
  through Apache Guacamole. Authorizes via a `token` query param (browsers can't
  set WS headers), resolves the `protocol=rdp` target, decrypts the credential
  **just-in-time**, and `guacd.Connect` performs the Guacamole handshake injecting
  the credential (`internal/guacd`) — it reaches guacd, never the browser. It
  gates on `session.Registry.AllowNew` (the same `PAM_MAX_SESSIONS_*` cap the SSH
  and PostgreSQL proxies enforce) **before** decrypting the secret, then emits the
  **tunnel prelude** guacamole-common-js requires — an internal tunnel-UUID
  instruction, then a re-emitted `ready` (the handshake consumed guacd's own
  `ready` to learn the connection id) — and bridges the WebSocket ↔ guacd stream.
  The bridge forwards **one whole Guacamole instruction per WebSocket message**
  (`guacd.Conn.NextInstruction`): guacamole-common-js parses each message
  independently and rejects a partial one, so a raw byte-stream copy would split a
  large screen paint and break the viewer. Enabled by `PAM_GUACD_ADDR`; audited
  `rdp.connect`/`rdp.end`.
- **RDP token** (`POST /api/rdp-token`, needs `CapConnect`): mints a short-lived
  (60s) **RDP-tunnel-scoped** session token (`auth.SessionScopeRDP`) so the viewer
  keeps the operator's long-lived key out of the WebSocket URL. The token resolves
  to a `TunnelOnly` principal that the `authz`/`authenticated` middleware refuse
  (403), so a copy leaked from a proxy/access log cannot call any other endpoint
  or re-mint itself; only `rdpTunnel` (which resolves its own principal) accepts
  it. A break-glass caller instead gets a break-glass-scoped token so the tunnel
  still fires the loud `breakglass.access` audit and bypasses the approval gate.
  Audited `rdp.token` (detail `ttl:60s`). The browser viewer is the vendored
  guacamole-common-js served by `web` (`GET /static/guacamole-common.min.js`); the
  portal opens it from *Work with Targets* option 7 and renders to a canvas.
  WebSocket upgrade rides the access-log middleware, so `statusWriter` forwards
  `http.Hijacker` (a missing `Hijack` had broken every upgrade with 501).

- **Credential lifecycle** (`lifecycle_handlers.go` + `internal/rotate`,
  needs `CapManageCredentials`): rotation and reconciliation run over the same
  secure protocols as the proxy.
  - `POST /api/credentials/{id}/rotate`: generates a strong password
    (`rotate.GeneratePassword` — shell-safe alphabet, guaranteed complexity),
    sets it on the target via a protocol `Rotator` (SSH `chpasswd` fed on stdin;
    WinRM `net user`), then re-encrypts it into the vault and stamps `rotated_at`
    (`store.RotateCredentialSecret`). The new secret is **never returned**.
  - `POST /api/credentials/{id}/reconcile[?remediate=true]`: a `Verifier` checks
    the vaulted secret still authenticates (SSH handshake / WinRM probe / MySQL
    sign-in). Only `rotate.ErrLoginRefused`, the target's own refusal, is
    `out_of_sync`; any other error is `unverified` (the target is off, silent or
    not the host it should be), which is never a reason to reset. With
    `remediate=true` a refused password is rotated, which the target takes only
    where the vaulted one still works (a shared account's home).
    The SSH sign-in has a deadline of its own, since `ssh.Dial` bounds only the
    TCP connection.
  - `POST /api/credentials/{id}/secret` (`set_secret.go`, finding FU) vaults the
    secret the target already has, a `password` or an `ssh_key`: `recordUse`
    (`op:set-secret`), then the protocol's `Verifier` on the secret given.
    `ErrLoginRefused` always stops it; no answer, or no verifier, stops it
    unless `accept_unverified`. `displaceSecret` keeps the old envelope as a
    version (`set`), then `store.SwapCredentialSecret` from the envelope read,
    so a rotation that landed meanwhile wins. `gateSetSecret` asks where the
    secret is used: the shared account's every target (`gateSharedAccountReach`),
    the group's members when `rotate` will change them (`gateGroup`), or the
    credential's own.
  - **An action on several accounts is gated by `gateEach`** (findings FV and FW),
    never by one `gateCredentialAccess` after another: every account's grants and
    vendor contract first, then each target's approval once, because an approval
    may be good for one use. `changedByRotation` lists what a rotation changes (the
    group's members; the target named and the shared account's home; or the
    credential), for a rotation and for a reconcile with `remediate=true`. A
    restore, like a secret set by hand, asks wherever the secret is injected
    (`gateVaultedSecret`, finding FX).
  - `GET /api/reconcile`: read-only drift scan over every credential (safe to
    schedule). All three audit `credential.rotate` / `credential.reconcile` /
    `credential.remediate`.
  - **Background worker** (`scheduler.go`, `RunLifecycleWorker`): on
    `PAM_ROTATE_INTERVAL_MIN` it reconciles all credentials and rotates password
    ones older than `PAM_ROTATE_MAX_AGE_HOURS` (actor `system-scheduler`).
  - `Rotator`/`Verifier` are interfaces keyed by protocol in `Options`; tests
    inject fakes, and the SSH connector is proven against an in-process SSH server.
  - **Checkout/check-in** (`store.Checkout`, migration `0003`): `POST
    /api/credentials/{id}/checkout` (needs `CapRevealSecret`) grants an exclusive
    lease (`PAM_CHECKOUT_TTL_MIN`) and returns the secret; a second holder gets
    409. `/checkin` ends the lease and rotates the credential so the seen password
    is dead. `GET /api/checkouts` lists them. Honors `PAM_REVEAL_DISABLED`.
  - **Discovery** (`internal/discovery`, `POST /api/discovery/scan`, needs
    `CapManageTargets`): TCP-probes hosts for known management ports
    (22→ssh, 1433→mssql, 3389→rdp, 5900→vnc, 5985/5986→winrm) and, with `create:true`, onboards new
    targets. Reachability only — no credentials are used.

- **Access-request approval** (`approval_handlers.go` — OT 4-eyes):
  `POST /api/access-requests` (needs `CapConnect`) files a request; `GET
  /api/access-requests` + `POST /api/access-requests/{id}/{approve,deny}` (needs
  `CapApprove`) let an approver decide. The **four-eyes** rule refuses
  self-approval (approver ≠ requester); an approval is valid for
  `PAM_APPROVAL_WINDOW_MIN`. Enforcement (`enforceApproval`): when a target sets
  `require_approval` or the global `PAM_REQUIRE_APPROVAL` is on, the WinRM/RDP
  handlers and the SSH proxy require `store.HasActiveApproval` before brokering;
  **break-glass bypasses**. Decisions audit + fire the `alert.Notifier`.
- **Air-gap mode** (`Options.AirGap`, `PAM_OT_AIRGAP`): forces the alerter to
  `alert.Noop` so an isolated OT deployment makes no outbound calls.
- **Audit export** (`compliance_handlers.go` — NIS2, needs
  `CapReadAudit`): `GET /api/audit/export` returns a `store.ExportAudit` slice
  filtered by `since`/`until`/`actor`/`action` as JSON or CSV, with a **SHA-256**
  over the canonical event list in the body and the `X-PAM-Export-SHA256` header
  (tamper evidence for Art. 23 incident reports). The export is audited
  (`audit.export`).
- **Observability** (unauthenticated like `/healthz` — restrict at the
  network): `GET /metrics` renders a dependency-free Prometheus exposition
  (`internal/metrics`: `pam_http_requests_total{status}`, `pam_audit_events_total`,
  `pam_breakglass_access_total`, `pam_auth_failures_total`,
  `pam_credential_rotations_total`, `pam_active_sessions` gauge). `GET /healthz`
  is liveness; `GET /readyz` is readiness (calls `store.Ping`, 503 if the DB is
  unreachable). All three are skipped by the access log + request counter.

### 2.5 `proxy`

SSH gateway. See §3 for the wire-level flow.

- `New(store, vault, resolver, Config)` → `Proxy`; `ListenAndServe(ctx, addr)` or
  `Serve(ctx, ln)` (tests inject a `127.0.0.1:0` listener).
- **Auth** (`authenticate`): `PasswordCallback` resolves the SSH password (a PAM
  key or per-user token) into a Principal via `auth.Resolver`. The SSH *username*
  selects the target: `splitLogin` parses `creduser@target` (rightmost `@`) or
  bare `target`. Principal name/role + target stashed in `ssh.Permissions.Extensions`.
  Two colon-carrying login forms (target names refuse `:`) bypass that
  parsing: `join:<token>` (a session-share join) and
  `endpoint-agent:<name>` — the latter is a wholly separate,
  non-human identity resolved by `authenticateEndpointAgent` against
  `endpoint_agents` by key hash, never through the human resolver, carrying no
  principal, role or capability at all.
- **Kubernetes exec sessions** (`k8sexec.go`, PAMv2's Phase 31, `PAM_K8S_EXEC_SESSIONS`):
  on a `kubernetes` target the login's account part is a pod,
  `<namespace>/<pod>[/<container>]`, optionally followed by `@<minter>`
  (`k8s.ParsePodLogin`); `lookupTargetCred` resolves it to the
  `k8s_token_request` credential it names, or the target's only one (never a
  standing `k8s_token`; several and none named is refused), and `admit` holds
  the namespace to the namespaces of the grants that admit the principal to a
  session (`auth.NamespaceGranted`: live allow rows permitting use;
  `gateNamespace`, after the target's authorization and before anything is
  spent). `api.runKubectl` asks `auth.NamespaceGranted` too. `proxyable` sees the
  credential, so `k8sRefusal` refuses a pod login with exec sessions off, a
  kubernetes login naming no pod, or a credential that does not mint
  (`session.denied … why:`). `serveK8sExec` registers the session (protocol
  `kubernetes`) through `serveSessionChannels` and serves one channel per
  connection: rights (`ssh_shell`, `ssh_exec`), command control and the
  restriction rules over the canonical `kubectl exec …` line
  (`k8s.ExecCommand`), `k8s.exec` on record before it runs, supervision, the
  recording, the session notice; then `mintSessionToken` (as the minter: the
  empty Secret `pamv2-session-<session id>`, a token of the template's account
  bound to it for `k8s.MinTokenSeconds`, `k8s.token_issued` before it is used)
  and `ExecPod` with that token, both under a context the connection's end
  cancels, and nothing opened if it ended meanwhile (`reason:ended-before-exec`);
  the minting credential is opened only to mint and to delete, never kept; the stream is pumped both ways with the
  terminal's size, and a closed connection (kill, idle, deadline) closes it.
  The deferred `end` deletes the Secret, which ends the token, and writes
  `k8s.token_ended`.
- **Endpoint agents** (`endpointagent.go`): an authenticated
  agent-class connection is handed to `serveEndpointAgent`, which refuses every
  channel the agent opens, accepts exactly one `tcpip-forward` global request
  (registering an `endpointTunnel` in the SHARED `session.EndpointAgents`
  registry, keyed by target), answers `cancel-tcpip-forward` and
  `keepalive@openssh.com`, and audits connect/disconnect. When an operator's
  admit() resolves a target that has an unrevoked `EndpointAgent` row
  (`endpointAgentFor`, looked up inside the `session.start` audit closure so the
  row records `via:endpoint-agent:<name>`), `dialUpstream` opens a
  `forwarded-tcpip` channel back through the agent's connection (`OpenTunnel` →
  `channelConn`, an `ssh.Channel`-as-`net.Conn` adapter) instead of dialing —
  and only that: an offline agent is `ErrEndpointAgentOffline`, never a direct
  dial. Everything after the dial (host-key pinning by the target row's
  address, JIT auth, recording, gates) is unchanged. `Config.EndpointAgents`
  nil disables the whole path.
- **Session probes** (`endpointagent.go` + `internal/probe`): the
  second KIND of endpoint agent (`EndpointAgent.Kind`: `tunnel` | `probe`,
  one live per (target, kind); `GetEndpointAgentForTarget` returns only the
  tunnel, so a probe is never a target's dial). A probe is `pam-agent` run
  with `PAM_AGENT_MODE=probe` INSIDE an operator's Windows logon session with
  that user's own token; it authenticates exactly like a tunnel agent, then
  sends one `probe@pamv1` global request carrying a JSON `probe.Hello`
  (hostname, OS, account, Windows session id). `serveEndpointAgent` admits
  the request only for a probe-kind row (a tunnel key gets
  `probe.refused reason:not-a-probe`; a probe key asking `tcpip-forward` gets
  `endpoint_agent.refused reason:not-a-tunnel`), then `serveProbe` opens the
  ONE `pam-probe@pamv1` channel toward the agent — the agent still opens
  nothing — and hands it to `probe.Hub.Serve`. On that channel, JSON lines
  bounded at `probe.MaxLine`: the probe sends a `Snapshot` (the session's
  processes and TCP/UDP endpoints, row-capped) every `PAM_AGENT_PROBE_INTERVAL`
  seconds and an `Event` for each enforcement; the hub sends the `Policy`
  (the target's `ProbeRule`s plus the global ones, re-pushed by
  `RefreshPolicy` whenever a rule changes) and `kill` `Command`s, answered by
  `Result`s. Enforcement is the probe's: a process matching a process rule
  (case-insensitive glob over image name and path) or holding a connection
  matching a connection rule (remote IP/CIDR, port, proto) is ended with
  `TerminateProcess` under the session user's token — so only what that user
  could end, no firewall rules, and the user can end the probe: a tripwire
  with telemetry, NOT a containment boundary (the desktop twin of `cmdguard`).
  The hub keeps each probe's latest snapshot in memory (never persisted), maps
  a brokered session to its probes by target name + `session.Info.CredUser`
  (`ForSession`, `SameUser` strips `DOMAIN\`/`@domain`), and the command
  vocabulary is closed — pam-server can tell a probe nothing but the rules
  and a PID. `Config.ProbeHub` nil refuses the request (`reason:disabled`).
  **Session metadata**: between scans the probe also reports
  what CHANGED — `process_started` (with the command line), `process_ended`,
  and `foreground_window` (title + owning PID, `GetForegroundWindow` /
  `GetWindowTextW` on Windows via the optional `probe.ForegroundReporter`)
  — and a rule may carry `action: notify` (`rule_notified`: the match is
  reported, the process left running) beside the default `kill`. Metadata
  is never an audit row: the hub writes EVERY event as one JSON line to a
  `probe.Artifact` the proxy opens per probe session (`probeartifact.go`: a
  `.probe.log` beside the recordings, sealed under the recording key when
  recordings are, hashed over the bytes on disk, appended to the recording
  hash chain at close and audited `probe.record file: bytes: sha256: chain:`)
  — an artifact that cannot be opened refuses the probe. The file lists as
  kind `probe`, plays back as text and is content-searchable
  (`recording.SearchLines`), so "which session ran psexec" is one query.
- **Authz**: after the handshake, a connection whose role lacks `CapConnect`
  (e.g. `auditor`, `approver`) is rejected with a `session.denied` audit before
  any target is resolved.
- **Gates** (in order, each denial audited): protocol allowlist
  (`PAM_ALLOWED_PROTOCOLS`), per-target grants (`CanConnectTarget`), and the
  4-eyes approval gate (`HasActiveApproval`; break-glass bypasses). Non-`ssh`
  targets branch to the WinRM loop (`serveWinRM`) when a runner is configured.
- **Resolve + JIT decrypt** (`resolveTarget` → `decryptSecret`): look up target
  by name and pick the credential (matching `creduser` or first) *without*
  decrypting, then **decrypt the secret only after every gate passes** — plaintext
  never exists for a denied session. The AAD binds the ciphertext to
  `(target, credential)` (`store.CredentialAAD`).
- **Upstream** (`dialUpstream`): `ssh.Dial` to `host:port` as the credential
  user, `ssh.Password` or `ssh.PublicKeys` (for `secret_type=ssh_key`). The
  `HostKeyCallback` verifies the target's host key against `PAM_SSH_KNOWN_HOSTS`
  (`knownhosts`) when set; otherwise (`tofu.go`,
  `hostKeyCallbackFor`) the per-target pin in `target_host_keys` decides, in
  the mode `PAM_SSH_HOST_KEY_CHECK` names: **tofu** (default) pins the key
  the target presents on first contact (`target.hostkey_saved`, alerted
  `hostkey.saved`) and refuses every later mismatch (`target.hostkey_mismatch`,
  alerted `hostkey.mismatch`, the session fails with `session.error … host key
  mismatch`; the pin is never re-learned — an administrator resets it,
  `DELETE /api/targets/{id}/host-key`, `target.hostkey_reset`); **strict**
  also refuses a target with no pin (`target.hostkey_unknown`); **off** is the
  historical trust-any, logged loudly. A store error refuses the dial. The
  management connections (rotation, discovery, forensics: `rotate.SSHConnector`)
  keep the known_hosts-or-trust-any rule — they do not consult the pin store.
- **Session** (`handleSession`): for each `session` channel, open an upstream
  session channel and bidirectionally forward: channel requests via
  `pumpRequests` (pty-req, shell, exec, window-change, exit-status), stdin,
  stdout (tee'd into the recording), stderr.
- **Recording** (`record.go`): asciicast v2 (`{header}` line + `[t,"o",data]`
  events) written to `PAM_RECORDING_DIR`, hashed with SHA-256 as it is written;
  on close the audit stores path, byte count, file hash and a **chain hash**
  (`recordChain`: `SHA-256(prev-chain ‖ file-hash)`, head persisted to `.chain`)
  so recordings are tamper-evident as a sequence, not just individually.
- **Host key** (`hostkey.go`): `PAM_SSH_HOST_KEY` PEM path (persisted, generated
  if missing) or ephemeral ed25519.
- **Post-session forensics** (`OnSessionForensics`): when an
  interactive session ends AND at least one session channel was opened, the
  proxy fires a tracked background task (the same drain WaitGroup as
  post-session rotation) carrying the target, credential, actor, session id and
  the window. `api.CollectSessionForensics` then runs ONE fixed read-only
  command over that target's own vaulted credential on a fresh connection and
  turns the target's kernel audit records into a hash-chained artifact. The
  proxy holds no forensic logic itself — it only knows when a session ended and
  what it was.
- **Also**: a `+observe` login suffix opens a read-only session (operator
  keystrokes dropped, output still streamed/recorded); `Config.Jump` reaches
  targets through an SSH bastion (`direct-tcpip`); `Config.WinRMRunner` brokers an
  interactive WinRM command loop; `Config.OnSessionEnd` fires post-session
  credential rotation; `Config.RequireRecording` refuses a session that can't be
  recorded. Shutdown is a **bounded drain**: `Serve` force-closes active
  connections on `ctx` cancel and waits for handlers, and closing audits are
  written detached from the cancelled context.
- **Session-sharing** (`join:<token>`): a whole SSH username of the
  form `join:<token>` redeems an *approved* `SessionShareInvite` instead of
  connecting to a target — checked in `authenticate` before the normal
  `creduser@target` parsing, dispatched in `handleConn` to `handleJoinConn`
  (deliberately **before** the `admit()` gate sequence: a join attaches to a
  session whose own admission already ran, so it grants no new target
  access). Refuses anything but `Kind=="internal"` (the mirror-image refusal
  lives on the web/API side — see 2.4 — for `Kind=="external"`), an invitee
  name mismatch, and, for `view_control`, a joiner lacking `CapConnect`. A
  live session's operator keystrokes and every attached `view_control`
  joiner's keystrokes all feed one small buffered channel per session
  (`session.ShareRegistry`, `internal/session/share.go`) instead of writing
  the upstream SSH channel directly — required because `x/crypto/ssh`
  forbids concurrent writes to one channel; `insp.pump` reads operator input
  from that mux instead of the raw client channel. Multiple simultaneous
  `view_control` joiners are supported (the mux is a plain Go channel,
  which accepts any number of concurrent senders); `view_only` joiners
  never touch the mux, only `session.Hub.Subscribe` output. The primary
  operator gets a `Stderr` banner the instant anyone joins or leaves
  (`ShareRegistry.Notify`).

### 2.5a `sshca` *(Zero Standing Privilege)*

An SSH **certificate authority** for the ZSP model: no standing secret is stored
for an account; the proxy mints a short-lived user certificate just-in-time per
session. `LoadOrCreate(PAM_SSH_CA_KEY)` persists an ed25519 CA key (generated on
first use, like the host key). `IssueUser(principal, ttl, keyID)` generates a
**fresh ephemeral keypair** (used for one dial, then discarded), builds an
`ssh.Certificate` (`UserCert`, `ValidPrincipals=[principal]`, a serial for audit,
`ValidBefore=now+ttl`, standard interactive extensions), signs it with the CA, and
returns an `ssh.NewCertSigner`. A credential of `secret_type="ssh_ca"` stores **no
secret** (`SecretEnc` empty); the proxy's `dialUpstream` branches on it to mint a
cert instead of decrypting — a missing CA fails the session closed (`session.error`).
`GET /api/ca/ssh` (`CapReadInventory`) publishes the CA public key + a
`TrustedUserCAKeys` install hint. Audit `session.cert_issued` (serial · principal ·
valid-before · key-id — never the private key). Reconciliation reports `ssh_ca` as
`unsupported`; post-session rotation and the lifecycle worker skip it.

### 2.5b `analytics` *(privileged threat analytics)*

**The one engine** (Phase 13). It scores people and AI agents alike: the agent broker's own scorer
(`internal/agents/risk`) gave way, and its signals are this engine's (`http.blocked` and
`k8s.blocked` as `command_blocked`; `agent_limits`, `result_redacted`, `first_use`, `tool_failed`,
each in the catalog). A brokered call's outcome, written to the agent broker's chain and to its
primary trail (both rows of the one trail), counts once per `(action, call:<id>)` (`callOf`). The
agent broker scores through `program.Options.RiskEngine` and `RiskEvents` (the server's engine over
`ExportAudit`). `GET /api/analytics/risk` filters findings by `actor`, `signal`, `theme`,
`technique`, `tactic`, `nist` and `review` (`api/risk_filter.go`); `GET /api/access/ranking`
(`api/privilege_ranking.go`) ranks people and agents by reach, from `ReachableTargets` and
`ReachGrantSnapshot`; `Server.Insights` answers the administration MCP's `pam___findings` and
`pam___privilege_ranking`.

A deterministic, explainable behavioral **risk scorer** over the audit trail (no
clock, no I/O, no opaque model in `Score`). Each actor's score is the sum of named
**signals** — `break_glass`, `command_blocked`, `auth_failure`, `off_hours`,
`decrypt_failure`, `high_velocity`, the two history-relative ones (`new_target`,
`peer_outlier`) and `vault_sweep` (the distinct credentials
revealed to, checked out by or given the one-time code of
(`credential.totp`) the actor past `Config.SweepLimit` — the one
signal about what left the vault as data) and `access_minting` (the
distinct identities the actor issued a credential to past `Config.MintLimit`,
from the `mintingActions` map — users, tokens, agent keys, workload identities,
applications, SCIM keys and,, endpoint agents and vendor logins
— the one signal about access that outlives the actor's own) — each with a catalog entry (`analytics.Catalog` /
`Describe`: theme, MITRE ATT&CK technique, NIST 800-53 controls, meaning and
remediation steps; `Signal.Theme` and `Signal.Attack` are copied from it) and a configurable weight and a
per-signal cap; thresholds map the total to low/medium/high/critical. `Config`
carries the weights, thresholds, business hours (for off-hours) and the velocity
limit; `New` fills zero fields from `DefaultConfig` (a single break-glass access
alone reaches **high**). The API wires it up: `GET /api/analytics/signals` (the catalog) and `GET /api/analytics/risk`
(`CapReadAudit`, `?min_level=`/`?window_min=`) scores the recent window over
`store.ExportAudit`; `RunAnalyticsWorker` (`PAM_ANALYTICS_INTERVAL_MIN`) scores each
tick and, for a **newly elevated** high/critical actor, audits `analytics.risk_flagged`
+ alerts, and — with `PAM_ANALYTICS_AUTO_KILL` — terminates a critical actor's live
sessions (`session.Registry.KillByActor`, audit `analytics.auto_response`). A
steady state is not re-alerted; a worsening trend is (a per-actor high-water mark).

### 2.5c `auditfmt` *(one sanitiser for the whole repo)*

`Field(s string, limit int) string` — quote **and** bound an untrusted value
before it goes into an audit detail. An audit detail is a space-separated
`key:value` string read by humans in the console and parsed by the SIEM
forwarder, so raw input lets whoever controls it invent fields; and a quoted
value is still unbounded, so an audit row whose size an attacker chooses is an
audit trail they can flood.

It is a package rather than a helper because the fix kept being re-typed:
`auditField` existed as two byte-identical copies in `api` and `proxy` and was
**absent from `guacd`**, which also writes details — and that is precisely where
the class was live (finding AZ). `api` and `proxy` keep their package-local
`auditField` name delegating here, since it is used on nearly every handler.

**Use it for any value the caller does not choose**: client-supplied paths and
commands, names entered through the API, anything read off a wire. Values with
legitimate colons (SPIFFE IDs) must be quoted **per field at the source** — never
by quoting the assembled detail as one string, which stops a break-out but not an
inner forged field (finding AY).

### 2.6 `web`

Single embedded `static/index.html` (`//go:embed`). 5250-style terminal UI:
Sign On, menu, "Work with…" screens, F-keys, plain JS calling the REST API with
the key/token entered at Sign On. Panels load independently and tolerate a 403,
so a non-admin role gets a working portal (panels it can't see stay empty).
Served with a strict CSP. The console has **full parity** with
the backend: safes (menu 16, members + target assignment), certification
campaigns (menu 17, snapshot/decide/close), risk analytics (menu 18), a live
session watch pane (*Active Sessions* option 5 — the SSE stream read via
`fetch`, since EventSource cannot send the `X-API-Key` header), and the
ticket/N-of-M/window fields on access requests.

A second, separate embedded page, `static/share.html` (`web.Share`), is the session-share **guest viewer** an emailed invite link/QR opens —
deliberately not the portal: its visitor holds an invite token in the URL, not
a PAMv2 login. Same per-request nonce CSP convention as `Index`, minus the
RDP-viewer image/media allowances it has no use for. Its own small inline
script redeems the token (`POST /api/share/redeem/{token}`), then drives
`EventSource` against `GET /api/share/stream?key=` — plain `EventSource`
works here (unlike the portal's own workaround above) because guest auth is a
query parameter, not a header — and, for `view_control`, translates `keydown`
events into terminal byte sequences POSTed to `/api/share/input?key=`.

## 3. Proxy wire flow (per connection)

```mermaid
sequenceDiagram
    participant C as ssh client
    participant P as proxy (handleConn)
    participant V as vault
    participant S as store
    participant U as upstream sshd
    C->>P: TCP + SSH handshake
    C->>P: password = API key, user = "root@web-01"
    P->>P: authenticate() -> ext{target,cred_user}
    P->>S: resolve target + credential
    P->>V: Decrypt(SecretEnc, target:ID)  %% JIT
    V-->>P: plaintext (memory only)
    P->>U: ssh.Dial(host:port, user=root, pw=plaintext)
    P->>S: audit session.start
    loop each session channel
        C->>P: OpenChannel("session")
        P->>U: OpenChannel("session")
        C-->>U: requests + stdin (pumped)
        U-->>C: stdout/stderr (tee -> recording)
        P->>S: audit session.record (file, bytes, sha256)
    end
    C->>P: disconnect
    P->>S: audit session.end
```

Concurrency notes: one goroutine per connection (`handleConn`), one per session
channel (`handleSession`), request pumps and stdin copy run in their own
goroutines; the stdout copy runs in the foreground of `handleSession`. Teardown
is keyed on the connection lifecycle, not on stdin: the client→upstream stdin
copy only `CloseWrite`s on a stdin half-close (so a batch command's remaining
output and `exit-status` still flow back), and the upstream is fully closed by
`handleConn` when the client's channel loop ends — i.e. when the client is
actually gone — which unblocks any session still copying idle/wedged upstream
output. Before the client channel closes we `Wait` on both the upstream→client
request pump (so `exit-status` is delivered) and the client→upstream request
pump (so the `exec`/`shell` reply the client's `Session.Start` blocks on is
flushed first). `Serve`'s shutdown is bounded: on `ctx` cancel it closes the
listener **and** force-closes every tracked client connection, then waits for
handlers to return, so no handler goroutine outlives `Serve` and the drain does
not block on operators voluntarily disconnecting. `main` waits for this drain on
SIGTERM (before closing the store), and the closing audit events (`session.end`,
`session.record`) are written through `auditClosing`, which detaches from the
cancelled shutdown context so they are not dropped mid-drain.

## 4. Configuration (env `PAM_*`)

| Var | Default | Used by |
|---|---|---|
| `PAM_MASTER_KEY` | — (required for local KEK) | local KEK key (base64, dev/test); see `PAM_KEK_PROVIDER` |
| `PAM_API_KEY` | — (required) | api auth, proxy auth |
| `PAM_API_KEY_MODE` | `bootstrap` | when `PAM_API_KEY` is accepted, shared with the agent broker (`config.SharedSettings`): `bootstrap` until a person with the admin role exists, at every door; `always` for ever (PAMv2's Phase 14, DM) |
| `PAM_DATABASE_URL` | — (required); `memory` for demo | store |
| `PAM_BREAK_GLASS_KEY_HASH` | "" (disabled) | api auth |
| `PAM_CONJUR_URL` | "" (off) | Conjur secret-source appliance URL; presence enables sourcing bootstrap `PAM_*` at startup |
| `PAM_CONJUR_ACCOUNT` / `_POLICY_PREFIX` | `default` / `pamv1` | Conjur account + variable-name prefix |
| `PAM_CONJUR_AUTHN_LOGIN` / `PAM_CONJUR_API_KEY` | "" | Conjur authn-api-key credentials (spelled out in full: neither drops the shared `PAM_CONJUR_` prefix, but only the first keeps `AUTHN`) |
| `PAM_CONJUR_AUTHN_JWT_SERVICE_ID` / `PAM_CONJUR_JWT_FILE` | "" | Conjur authn-jwt service id + JWT file (K8s-native); same naming note as above |
| `PAM_CONJUR_CACERT` | "" | PEM CA bundle for TLS to Conjur |
| `PAM_CONJUR_VARS` | "" | per-variable override of the `<prefix>/<suffix>` convention: a comma-separated list of `PAM_SOMETHING=conjur/variable/id`. An unknown name is fail-loud, so a typo cannot be silently ignored |
| `PAM_CONJUR_REFRESH_MIN` | `0` (off, max `1440`) | minutes between re-reads of the **refreshable** bootstrap secrets — `PAM_API_KEY` and `PAM_BREAK_GLASS_KEY_HASH` only. Every replica runs its own (no leader lock): each holds its own copy, so a leader-only refresh would leave the rest authenticating against the retired key. Audited `config.secret_refreshed` |
| `PAM_REQUIRE_TICKET` | `false` | require an ITSM ticket on access requests |
| `PAM_TICKET_PATTERN` / `PAM_TICKET_VALIDATE_URL` | "" | ticket format regex / generic ITSM validation webhook (`POST {"ticket":…,"actor":…}` → 2xx = valid) |
| `PAM_TICKET_PROVIDER` | "" (webhook when a URL is set) | ITSM connector: `webhook`, `servicenow` or `jira` |
| `PAM_TICKET_URL` / `_USER` / `_TOKEN` | "" | ITSM instance URL and HTTP-basic credentials for the first-class connectors |
| `PAM_TICKET_STATES` | `implement,scheduled` (SN) / `in progress` (Jira) | states that authorise access |
| `PAM_TICKET_ACTOR_FIELDS` | `assigned_to,requested_by` (SN) / `assignee,reporter` (Jira) | ticket fields that may name the operator |
| `PAM_TICKET_REQUIRE_WINDOW` | `true` | enforce the change's planned start/end (ServiceNow) |
| `PAM_TICKET_BIND_ACTOR` | `true` | require the ticket to name the operator — off, a ticket number is a shared password |
| `PAM_TICKET_REVALIDATE` | `false` | re-check the admitting request's ticket when access is USED, not only when it was requested — at all five gates, refusing (`access.ticket_revoked`) when the ITSM no longer confirms it or cannot be reached |
| `PAM_APPROVALS_REQUIRED` | `1` | default distinct approvers per access request |
| `PAM_REQUIRE_REASON` | `false` | reject an access request with no reason |
| `PAM_ACCESS_ONE_TIME` | `false` | make every access request single-use: the first privileged use consumes the approval |
| `PAM_LISTEN_ADDR` | `:8080` | http server |
| `PAM_SSH_ADDR` | `:2222`; `off` disables | proxy |
| `PAM_DB_ADDR` | `off` | PostgreSQL session-proxy listen address |
| `PAM_MSSQL_ADDR` | `off` | SQL Server (TDS) session-proxy listen address. Shares every policy knob with the PostgreSQL proxy — TLS, upstream verification, command control, step-up, recording |
| `PAM_MYSQL_ADDR` | `off` | MySQL session-gateway listen address (PAMv2's Phase 29, `proxy.MySQLProxy` over `internal/mysqlwire`): TLS only on both legs; the same policy knobs as the other two database gateways, whose configuration it converts (`proxy.MySQLConfig`). Audit vocabulary is theirs, tagged `via:mysql`. A target with a `db_zsp` credential (PAMv2's Phase 34) needs no setting: its sessions run as accounts its provisioner makes and drops (`db.account.*`), swept every minute by one replica |
| `PAM_WEB_ADDR` | `off` | the web session listener (PAMv2's Phase 30, `proxy.WebProxy` over `internal/webproxy`): https only; spends a web token (`auth.SessionScopeWeb`, `POST /api/web-token`), admits with `gates.admit` (protocol `web`, `serving: ScopeWeb`), makes the target's `web_login` with the vaulted secret, and proxies the session with the console's cookies in its jar |
| `PAM_WEB_PUBLIC_URL` | "" | the https address browsers reach the listener at; required with `PAM_WEB_ADDR`, refused without it |
| `PAM_WEB_UPSTREAM_CA` / `PAM_WEB_UPSTREAM_TLS_VERIFY` | "" / `false` | verify the consoles' certificates (a CA bundle, or the system's roots); unset trusts any, with a warning |
| `PAM_COMMAND_DENY_FILE` | "" (off) | regex denylist file for command control |
| `PAM_COMMAND_ALLOW_FILE` | "" (off) | regex allow-list file, same format; once set, narrows every command-control path to ONLY matching commands — deny still wins |
| `PAM_DB_STEPUP_FILE` | "" (off) | regex file marking SQL statements that pause for a supervisor's live approval — in-session step-up |
| `PAM_DB_STEPUP_TTL_SEC` | `120` | how long a paused statement waits for a supervisor decision before it is denied |
| `PAM_ANALYTICS_INTERVAL_MIN` | `0` (worker off) | privileged-threat-analytics worker interval; the read-only risk endpoint stays available |
| `PAM_ANALYTICS_WINDOW_MIN` | `60` | how far back each risk-scoring pass looks |
| `PAM_ANALYTICS_MINT_LIMIT` | `3` (`0` = off, max `10000`) | distinct identities an actor may issue a credential to (`user.create`, `user.token_rotate`, `agent.create`, `agent.identity_register`, `app.create`, `scim.key_create`, and `endpoint_agent.create` and `vendor.create`) in one scoring window before each further one scores as `access_minting` |
| `PAM_ANALYTICS_SWEEP_LIMIT` | `5` (`0` = off, max `10000`) | distinct credentials an actor may have delivered to them (`credential.reveal`, `credential.checkout`, and `credential.totp`) in one scoring window before each further one scores as `vault_sweep`, 15 points apiece. Application retrievals and JIT injection do not count |
| `PAM_ANALYTICS_BASELINE_DAYS` | `30` (`0` = off, max `366`) | history read for the `new_target` novelty signal, from the window *before* the scored one. Silent when an actor has no history, so a new joiner is not an anomaly |
| `PAM_ANALYTICS_AUTO_STEPUP` | `false` | revoke a **high**-risk actor's portal logins so their next action re-authenticates (a second factor where MFA is enrolled) — the rung below AUTO_KILL |
| `PAM_ANALYTICS_AUTO_KILL` | `false` | terminate a critical-risk actor's live sessions (automated response) |
| `PAM_ANALYTICS_BUSINESS_START` / `_END` | `7` / `20` | business hours for the off-hours risk signal |
| `PAM_ANALYTICS_TIMEZONE` | "" (UTC) | IANA timezone the business hours are interpreted in (audit timestamps are UTC) |
| `PAM_APP_OIDC_ISSUER` / `PAM_APP_OIDC_AUDIENCE` / `PAM_APP_OIDC_JWKS_URL` | *(empty)* | (a comma-separated list of issuers, each verified with its own discovered keys — the JWKS address is single-issuer only — and an application bound by `oidc_issuer` + `oidc_subject`, an empty issuer meaning the first) trusted OIDC issuers whose short-lived tokens an application may present to the application-secrets API instead of a key. Issuer and JWKS address must be `https://`; the audience is required; the JWKS address is discovered from the issuer when empty; needs `PAM_APP_SECRETS_ENABLED`. An application is bound by `oidc_subject` (exact `sub`) |
| `PAM_APP_SECRETS_ENABLED` | `false` | enable the application-secrets API (Tier-4): Conjur-style secret delivery to non-agent apps |
| `PAM_SSH_HOST_KEY` | "" (ephemeral) | proxy host key |
| `PAM_SSH_CA_KEY` | "" (ZSP off) | Zero Standing Privilege SSH CA key path; presence enables `ssh_ca` credentials (mint short-lived certs) |
| `PAM_SSH_CERT_TTL_MIN` | `2` | validity (minutes) of a minted ZSP certificate |
| `PAM_SSH_OPERATOR_CERT_TTL_MIN` | `10` | cap (minutes) on an operator-issued SSH certificate (`POST /api/ca/ssh/sign`) |
| `PAM_VENDOR_ATTEST_URL` | "" (off) | webhook the vendor-management system answers 2xx for a currently-employed vendor; checked on contract-grant approval |
| `PAM_POSTURE_ATTEST_URL` | "" (off) | webhook the EDR/posture system answers 2xx for a currently healthy device; checked on every connect and every authenticated call, not just at approval; an endpoint-shaped knob, so it also joins the `PAM_OT_AIRGAP` conflict list |
| `PAM_ONCALL_ATTEST_URL` | "" (off) | webhook the on-call scheduler (PagerDuty, Opsgenie, an internal roster) answers 2xx for a currently on-call user; checked on every connect and every authenticated call, the same shape as `PAM_POSTURE_ATTEST_URL` above — schedule-aware access, not workload health. Human principals only, structurally unreachable by a `RoleAgent` identity like posture; joins the `PAM_OT_AIRGAP` conflict list |
| `PAM_DEVICE_HEADER` | "" (off) | name of an HTTP header a trusted reverse proxy injects with a terminated client certificate's fingerprint; once set, a principal with a non-empty enrolled `DeviceFingerprint` must present a matching value; REST surface only — the raw SSH/PostgreSQL/SQL Server proxies have no HTTP layer for the header to travel on |
| `PAM_CLIENT_CA_FILE` | "" (off) | client CAs for a person's certificate (PAMv2's Phase 19, `internal/clientcert`): the TLS listener's `ClientAuth` is `VerifyClientCertIfGiven` with them, `NoClientCert` without; `POST /api/login/certificate` |
| `PAM_CLIENT_CRL_FILE` | "" (off) | one CRL per issuing client CA, re-read when the file's size or time changes; a certificate is looked up in its own issuer's CRL (v0.3.1); unreadable, past `NextUpdate`, or no CRL of the certificate's issuer refuses it |
| `PAM_CLIENT_CERT_NAME` | `cn` | `cn`, `email` or `dns`: what names the person |
| `PAM_CLIENT_CERT_MFA` | `false` | the certificate is the second factor too |
| `PAM_CLIENT_CERT_HEADER` | "" (off) | header a TLS-terminating proxy forwards the certificate in (URL-escaped PEM); read only from a TCP peer in `PAM_CLIENT_CERT_PROXIES`, by the server and by the agents' door |
| `PAM_CLIENT_CERT_PROXIES` | "" (off) | the proxies that may set `PAM_CLIENT_CERT_HEADER`: IP addresses and CIDR prefixes matched against the request's TCP peer (`clientcert.ParseProxies`); required with the header (v0.3.1) |
| `PAM_CERT_REMIND_DAYS` | `7` (`0` = off, max `366`) | days before a certification campaign's due date that its first reminder fires; it then repeats daily while items are pending and stops when the campaign closes or empties. Delivered through `PAM_ALERT_*`, audited `certification.reminder` |
| `PAM_VENDOR_SWEEP_INTERVAL_MIN` | `0` (off) | interval for the background sweep that cuts a vendor's live sessions once their contract window closes |
| `PAM_SSH_KNOWN_HOSTS` | "" | pin upstream target host keys from an OpenSSH known_hosts file; authoritative when set |
| `PAM_SSH_HOST_KEY_CHECK` | `tofu` | when no known_hosts file: `tofu` pins each target's key on first contact and refuses a later mismatch; `strict` refuses a target with no pin; `off` trusts any key (loud warning) |
| `PAM_SSH_SFTP` | `allow` | SFTP file-transfer policy: `allow` (forward + audit each op), `readonly` (refuse writes/deletes/renames), `deny` (refuse the subsystem) |
| `PAM_SSH_SFTP_CAPTURE` | `off` | record the CONTENT of files moved over SFTP: `uploads`, `downloads`, or `all` — each transferred file becomes a `.sftp` chunk-log artifact in the recording dir, sealed under `PAM_RECORDING_ENCRYPT`, hash-chained, audited `sftp.file_recorded`; while on, an unparsable SFTP stream fails the transfer closed |
| `PAM_SSH_SFTP_CAPTURE_MAX_MB` | `0` (unlimited) | per-file cap on captured bytes; past it the transfer is REFUSED (permission-denied), not merely unrecorded, so it doubles as a transfer size limit |
| `PAM_ICAP_URL` | "" (off) | `icap://host[:port]/service` — submit every finalized SFTP transfer's captured bytes to an ICAP RESPMOD AV/DLP scanner; detection only, not prevention; requires `PAM_SSH_SFTP_CAPTURE` on and `PAM_SSH_SFTP_CAPTURE_MAX_MB` set; an endpoint-shaped knob, so it also joins the `PAM_OT_AIRGAP` conflict list |
| `PAM_ICAP_DESKTOP` / `PAM_ICAP_DESKTOP_MAX_MB` | `off` / `25` | which desktop transfers the RDP/VNC viewer holds for `PAM_ICAP_URL`: `off`, `files`, `clipboard` or `all`. A held stream is released only when the service returns clean; infected, unscannable (an error) or larger than the cap (1-1024 MB, buffered in memory) is blocked. With it on, `PAM_ICAP_URL` no longer needs SFTP capture |
| `PAM_BANNER_LOGIN` / `PAM_BANNER_SESSION` (+ `_<XX>` per language, e.g. `PAM_BANNER_LOGIN_ES`) | — | the login banner — the SSH pre-authentication banner and the sign-on screen (`GET /api/banner`, public) — and the session notice printed into every SSH session and its recording and acknowledged before a desktop token is minted (`428` until `consent:true`); `\n` is a line break; `session.consent` audits each with `banner_sha256:` |
| `PAM_REPORT_DIGEST_TO` / `PAM_REPORT_DIGEST_HOUR` | — / `6` | recipients (comma-separated) of the daily report digest and the UTC hour it is mailed, through the `PAM_ALERT_EMAIL_*` relay (both `_SMTP` and `_FROM` required); the last 24 h of connections, every connection to a critical target, unused users and targets over 30 days; leader-locked and once a day, the day read back from the last `report.digest_sent`; refused under `PAM_OT_AIRGAP` unless `PAM_OT_AIRGAP_ALLOW` names it |
| `PAM_TELNET_ENABLED` | `false` | allows `telnet` targets: created through the API and brokered by the SSH gateway, logged in to by their startup scenario. Off because telnet carries the injected credential and the session in **cleartext** between PAMv2 and the target |
| `PAM_RDP_DRIVE` / `PAM_RDP_PRINTER` / `PAM_RDP_AUDIO` / `PAM_RDP_AUDIO_IN` | `false` / `false` / `true` / `false` | deployment ceilings for the desktop redirections a target's or grant's `rights` may enable (`rdp_drive`, `rdp_printer`, `rdp_audio`, `rdp_audio_in`); every switch is sent to guacd explicitly (`enable-drive`, `enable-printing`, `disable-audio`, `enable-audio-input`) |
| `PAM_SSH_PORT_FORWARD` | `true` | client-initiated `ssh -L` forwarding, admitted only to the connected target's own host on any port; `false` disables the feature deployment-wide |
| `PAM_TCP_CAPTURE` | `false` | a `tcp` target's tunnel kept as a `.pcap` (PAMv2's Phase 21, `proxy/pcap.go`: LINKTYPE_RAW, synthesized IPv4/TCP, the recording sealer and chain) |
| `PAM_TCP_CAPTURE_MAX_MB` | `100` | the capture's ceiling; past it the session ends (`errCaptureFull`) |
| `PAM_SSH_JUMP_HOST` / `_USER` / `_KEY` | — | reach SSH targets through an SSH bastion (jump host) |
| `PAM_RECORDING_DIR` | `recordings` | proxy recordings |
| `PAM_LOG_LEVEL` | `info` | logging (debug/info/warn/error) |
| `PAM_LOG_FORMAT` | `json` | logging (json/text) |
| `PAM_TLS_CERT` / `PAM_TLS_KEY` | — | native HTTPS (TLS 1.2+) when both set |
| `PAM_AUTH_RATE_LIMIT` | `20` | auth attempts / client IP / minute (0 disables) |
| `PAM_SOURCE_ALLOWLIST` | (empty) | comma-separated CIDRs: `api.withSourceAllowlist` refuses every route but `/healthz`/`/readyz` from outside it (break-glass key exempt; `access.source_denied`, throttled per source to one a minute), and `admit()` gate `gateSourceNetwork` refuses the session on every proxy (`reason:source-network-not-allowed`); both lists are `gates.sourceRefusal`, which the session-share join asks too, since it never runs `admit()`. Validated at startup |
| `PAM_TRUSTED_PROXY_HOPS` | `0` | trusted reverse-proxy hops; picks the client IP from `X-Forwarded-For` for rate limiting (0 = use RemoteAddr) |
| `PAM_PROXY_AUTH_RATE_LIMIT` | `10` | failed-auth throttle / source IP / minute on the SSH (:2222) and DB (:5433) proxies (0 disables) |
| `PAM_REQUIRE_HTTPS` | `false` | refuse to start the API/portal without native TLS (fail-closed transport) |
| `PAM_REQUIRE_DB_CLIENT_TLS` | `false` | refuse to start the DB proxy without operator-leg TLS |
| `PAM_DB_UPSTREAM_CA` | — | PEM CA bundle to VERIFY the upstream PostgreSQL cert (fail-closed upstream TLS) |
| `PAM_DB_UPSTREAM_TLS_VERIFY` | `false` | verify the upstream PostgreSQL cert against the system roots |
| `PAM_ALLOW_WEAK_API_KEY` | `false` | override the 16-char `PAM_API_KEY` floor (demos only; ignored for `memory`) |
| `PAM_AUDIT_HMAC_KEY` | — (custody) | base64 32-byte key: seeds custody `audit_hmac_key` (the one trail's key, PAMv2's Phase 6) when it holds none, and verifies the keyed chain before it (`EnableAuditChain`, `chain = 1` rows) |
| `PAM_AUDIT_SIGN_SEED` | — (custody) | base64 32-byte ed25519 seed: seeds custody `audit_sign_seed` (the trail's head signer) when it holds none |
| `PAM_AUDIT_FORWARD_ADDR` | — (off) | host:port of a SIEM collector; streams every audit event to it. `PAM_AUDIT_FORWARD_PROTO` (udp/tcp/tls — tls is RFC 5425, verification always on), `PAM_AUDIT_FORWARD_FORMAT` (rfc5424/cef/leef), `PAM_AUDIT_FORWARD_CA` (PEM bundle pinning the collector's CA, tls only), `PAM_AUDIT_FORWARD_INTERVAL_SEC` (10) tune it |
| `PAM_RECORDING_RETENTION_DAYS` / `PAM_AUDIT_RETENTION_DAYS` | `0` (keep forever) | prune recording files / audit rows older than N days; the chained trail is cut behind a signed anchor, only with `PAM_RETENTION_ARCHIVE_DIR` (`cutTrail`: a sealed pack and its head, `audit.trail_cut`, `CutTrail`, `audit_anchor`; PAMv2's Phase 17). `PAM_RETENTION_INTERVAL_HOURS` (24) is the sweep cadence |
| `PAM_RETENTION_ARCHIVE_DIR` | — (delete on expiry) | archive-then-prune: aged audit rows are exported as digest-stamped JSON Lines and aged recordings are MOVED here (write-once, `0400`) — and the prune runs **only** if that archive succeeded. Point it at WORM storage, or keep the archive in the evidence bucket (`PAM_EVIDENCE_S3_STORE`, Phase 32), with or without it. The retention worker sweeps at start, then every `PAM_RETENTION_INTERVAL_HOURS` (the sweep at start since Phase 32) |
| `PAM_ESCROW_RECIPIENT_FILE` | "" (off) | the escrow export's recipient, RSA ≥ 3072 PEM PKIX (PAMv2's Phase 20, `internal/escrow`, `api.RunEscrowWorker`) |
| `PAM_ESCROW_DIR` | "" | where `escrow-<UTC>.json` is written (0600, never over a file) |
| `PAM_ESCROW_INTERVAL_HOURS` | `24` | 1 to 744; the first export at start, one replica at a time (`pam_esc` leader lock) |
| `PAM_SSH_KEY_SCAN_INTERVAL_HOURS` | `0` (off) | scan every ssh target's authorized_keys this often (PAMv2's Phase 28, `api.RunSSHKeyScanWorker` under the `pam_sks` leader lock, actor `system-ssh-key-scan`); 0–744 |
| `PAM_SSH_KEY_REMOVAL` | `false` | PAMv2's Phase 35: `POST /api/standing-ssh-keys/{id}/removal`, `POST /api/ssh-key-removals/{id}/approve` (another person than the one who asked) and `/refuse`; the approval runs `keyscan.ReadCommand` and `keyscan.RemoveCommand` through the target's vaulted login (`Server.removeSSHKey`), the file rewritten in place only if its SHA-256 is still the one read; `ssh_key_removals`, migration 0105 |
| `PAM_DIRECTORY_GROUPS_FILE` | "" (off) | the directory groups a person may ask to be put in for a window (PAMv2's Phase 33): YAML, `groups:` each with `name`, `dn`, and optionally `approvers` (an approval chain in a target's syntax), `min_approvers` (0–10) and `max_minutes` (1–10080, default 60); read by `dirgroups.Load`, which refuses an unknown key, a name or a DN twice, and a chain that does not parse. Needs `PAM_LDAP_URL`. Set, `/api/directory-groups` is registered and `api.RunDirectoryGroupWorker` runs under the `pam_dgr` leader lock (actor `system-directory-groups`); unset, a request naming a group is refused and no group is changed |
| `PAM_DIRECTORY_GROUP_BIND_DN` / `PAM_DIRECTORY_GROUP_BIND_PASSWORD` | "" (the sign-in's service account) | the account `auth.LDAPGroups` binds as to read and change the groups; set together, and only with the file. Least privilege: one allowed to write `member` on those groups and nothing else |
| `PAM_DIRECTORY_GROUP_RECONCILE_MIN` | `15` | how often every group is read back (1–1440); a reading on demand is `POST /api/directory-groups/reconcile` |
| `PAM_SSH_CA_PROVIDER` | `local` | where the SSH authority's key lives (PAMv2's Phase 27): `local` (`PAM_SSH_CA_KEY`, key custody), `pkcs11` (`sshca.PKCS11Signer`, the pkcs11 build: a P-256 key made in the token, sensitive and not extractable; `PAM_SSH_CA_PKCS11_MODULE`/`_PIN`/`_TOKEN_LABEL`, else `PAM_KEK_PKCS11_*`, and `_KEY_LABEL`, default `pamv2-ssh-ca`) or `vault-transit` (`sshca.TransitSigner`: the key's version pinned at start and each signature checked against it; `PAM_SSH_CA_TRANSIT_ADDR`/`_TOKEN`, else `PAM_KEK_TRANSIT_*`, and `_KEY`). Either of the last two turns the authority on, and refuses `PAM_SSH_CA_KEY` beside it |
| `PAM_ROTATION_NOTICE_HOSTS` | "" (off) | hosts (`host` or `host:port`) a rotation notice may be sent to (PAMv2's Phase 26, `internal/rotationnotice`, `api.RunRotationNoticeWorker` under the `pam_rnt` leader lock, every 15 s); set, `/api/rotation-subscriptions` and `/api/rotation-notices` are registered. An address is https, on a listed host, with no credentials, and no redirect is followed (`rotationnotice.CheckURL`) |
| `PAM_ROTATION_NOTICE_CA` | "" (system roots) | PEM bundle a receiver's certificate must chain to; refused without the hosts |
| `PAM_AUDIT_CHECKPOINT_DIR` | "" (off) | where `checkpoint-<UTC>-<row>.json` is written (PAMv2's Phase 25, `internal/checkpoint`, `api.RunCheckpointWorker`): the trail's signed head, the signer's key and lineage, and the link to the checkpoint before; 0600, never over a file. Set, the trail is checked against the newest one before each export and at `GET /api/audit/verify` (`auditchain.Chain.Reaches`) |
| `PAM_AUDIT_CHECKPOINT_INTERVAL_MIN` | `60` | 1 to 1440; the first pass at start, one replica at a time (`pam_ckp` leader lock); no file while the only row since the last checkpoint is its own record. Also checked when the evidence bucket keeps checkpoints and no directory is set |
| `PAM_EVIDENCE_S3_BUCKET` | "" (off) | the bucket with Object Lock the evidence is written to (PAMv2's Phase 32, `internal/worm`, `openEvidence` in main): each object `If-None-Match: *`, `x-amz-object-lock-mode: COMPLIANCE`, `-retain-until-date` now + the days, `x-amz-checksum-sha256` (and `Content-MD5` outside the FIPS build's enforcing mode). The start refuses a bucket whose `GetObjectLockConfiguration` does not say `Enabled`, or that does not answer within 30 s. Environment only, never a stored setting |
| `PAM_EVIDENCE_S3_RETAIN_DAYS` | — (required with the bucket) | 1 to 36500: each object's lock, from its write |
| `PAM_EVIDENCE_S3_STORE` | `checkpoints,archive,recordings` | the kinds written there (`worm.ParseKinds`), each under `<prefix><kind>/`: checkpoints (`exportCheckpoint`, beside `PAM_AUDIT_CHECKPOINT_DIR` when set; `checkpointState` reads the newer of the two by `checkpoint.NewestIn`), the archive (`writeArchive`: the audit JSON Lines, the cut's pack and head; retention cuts behind it with no directory), recordings (`worm.Keeper` through `recording.Keeper`, from `proxy`'s `recordChain.append` and `api.keepRecording`; retention removes a local one only after `PutFile` finds the bucket holds the same bytes) |
| `PAM_EVIDENCE_S3_ENDPOINT` / `_REGION` / `_PREFIX` | `https://s3.<region>.amazonaws.com` / `us-east-1` / "" | path-style addressing (`<endpoint>/<bucket>/<key>`), so MinIO works; no redirect is followed; `http://` refused unless `PAM_EVIDENCE_S3_ALLOW_HTTP=true`; every call has a deadline (`worm.DefaultTimeout`, 60 s; ten times for a file) |
| `PAM_EVIDENCE_S3_ACCESS_KEY` / `_SECRET_KEY` | — (the AWS default chain) | both or neither; never logged; in the FIPS build `AWS4`+secret must be 14 bytes at least (the module's HMAC floor) |
| `PAM_ESCROW_EXCLUDE` | "" | target names, in any capitals (`escrow.ParseExclude`), whose credentials (and shared accounts they hold) are left out; a name matching no target is logged and on the intent row |
| `PAM_REVEAL_DISABLED` | `false` | make credential reveal break-glass-only |
| `PAM_BREAK_GLASS_THRESHOLD` / `_SHARES` | `0` / `5` | quorum M / N (M≥2 enables unseal) |
| `PAM_BREAK_GLASS_TTL_MIN` | `15` | break-glass session lifetime (minutes) |
| `PAM_ALERT_WEBHOOK` | — | JSON POST target for break-glass alerts; delivered by one bounded worker (`alert.Webhook`, the agent broker's since Phase 8) |
| `PAM_ALERT_WEBHOOK_SECRET` | — | signs each webhook delivery, `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`; a setting both halves read (Phase 8) |
| `PAM_ALERT_SYSLOG` | — | syslog alert channel, `udp://host:port` or `tcp://host:port` |
| `PAM_ALERT_EMAIL_SMTP` / `_FROM` / `_TO` / `_USER` / `_PASS` | — | SMTP alert channel (comma-separated `_TO`). `_SMTP`/`_FROM`/`_USER`/`_PASS` are also reused to send session-share invite email — `_TO` is not, since each invite has its own dynamic per-invite recipient. Unset `_SMTP`/`_FROM` (or a non-absolute `PAM_PORTAL_URL`) disables external session-share invites (internal ones are unaffected) |
| `PAM_KEK_PROVIDER` | `local` | vault KEK: `local` \| `vault-transit` \| `aws-kms` \| `pkcs11` |
| `PAM_KEK_TRANSIT_ADDR` / `_TOKEN` / `_KEY` | — | HashiCorp Vault Transit KEK (production; `https://` required off-loopback) |
| `PAM_NEW_MASTER_KEY` / `PAM_NEW_KEK_*` | — | target KEK for the `-rotate-kek` run (any provider; `PAM_NEW_KEK_PROVIDER` etc. mirror `PAM_KEK_*`, enabling local→KMS migration) |
| `PAM_KEK_AWS_KEY_ID` / `_AWS_REGION` | — | AWS KMS KEK (`aws-kms` provider) |
| `PAM_KEK_PKCS11_MODULE` / `_PIN` / `_KEY_LABEL` / `_TOKEN_LABEL` | — | on-prem HSM KEK (`pkcs11` provider; **only in the `pkcs11`-tagged build**) |
| `PAM_LDAP_URL` | — (disabled) | AD/LDAP login; `ldaps://…` enables `/api/login` |
| `PAM_LDAP_BIND_DN` / `_BIND_PASSWORD` | — | service account for user search |
| `PAM_LDAP_BASE_DN` / `_USER_FILTER` | — / `(sAMAccountName=%s)` | search base + filter |
| `PAM_LDAP_GROUP_ADMIN` / `_USER` / `_AUDITOR` / `_APPROVER` | — | group DN → role |
| `PAM_LDAP_INSECURE_SKIP_VERIFY` | `false` | disable TLS verify (dev only) |
| `PAM_RADIUS_ADDR` | — (disabled) | RADIUS server `host:port` (1812); set to enable. `PAM_RADIUS_SECRET` (required) is the shared secret |
| `PAM_RADIUS_MODE` | `login` | `login` = RADIUS is a login source behind LDAP/Entra in the chain (Access-Challenge → one-time code prompt); `second_factor` = a directory-authenticated user's one-time code is verified by the server |
| `PAM_RADIUS_ROLE` / `PAM_RADIUS_CLASS_ADMIN` / `_USER` / `_AUDITOR` / `_APPROVER` | `user` / — | login mode: the role when no `Class` attribute matches / `Class` value → role |
| `PAM_RADIUS_NAS_ID` | `pamv1` | the NAS-Identifier PAMv2 sends |
| `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` | `true` | refuse a RADIUS answer that carries no Message-Authenticator (RFC 2869 §5.14): without one an answer can be forged by a party on the network path (CVE-2024-3596). `false` accepts such answers, for a server that cannot send the attribute, and logs a warning at startup. A Message-Authenticator that is present is verified either way, and every request carries one |
| `PAM_ENTRA_TENANT_ID` | — (disabled) | Entra ID login; set to enable |
| `PAM_ENTRA_CLIENT_ID` / `_CLIENT_SECRET` / `_SCOPE` / `_AUTHORITY_HOST` | — | Entra app registration |
| `PAM_ENTRA_ROLE_ADMIN` / `_USER` / `_AUDITOR` / `_APPROVER` | — | Entra app-role/group → role |
| `PAM_MFA_REQUIRED` | `false` | require a confirmed TOTP factor for password login |
| `PAM_LOGIN_TTL_HOURS` | `12` | a portal login's lifetime (Phase 12; 1 to 720) |
| `PAM_LOGIN_IDLE_MIN` | `0` (none) | a full portal login unused this long is refused by the resolver (`WithLoginIdle`; 5 to 1440); `sessions.last_used_at`, migration `0085` |
| `PAM_MFA_REMEMBER_MIN` | `0` (ask every time) | a browser that proved a person's factor is not asked again within it (`mfa_remember`, migration `0087`); never break-glass, approvals or tickets |
| `PAM_MFA_RESCUE_FOUR_EYES` | `false` | a second administrator approves a second-factor rescue code before it is made (migration `0086`) |
| `PAM_PROXY_PUBLICKEY_LOGIN` | `false` | the SSH proxy accepts a person's registered OpenSSH or FIDO2 (`sk-`) key (`authenticateKey`, migration `0088`); a key past its `expires_at` (migration `0091`, the expiry of the token it was registered with, PAMv2's Phase 14) is refused |
| `PAM_REQUIRE_CONNECT_REASON` | `false` | every session must begin with a typed justification of 8–500 characters, recorded with it; a target's `require_reason` does the same for that target (`store.EffectiveConnectReason`). The SSH gateway asks in-band; REST doors take `X-PAM-Reason`, browser-opened ones a `reason` query parameter; the database proxies and unapproved agent calls cannot give one and refuse. Break-glass exempt. Restart-only |
| `PAM_SESSION_MFA` | `false` | require a fresh second factor for every session a human opens and every reveal, checkout and operator certificate; a target's or safe's `require_session_mfa` also requires it, strictest wins |
| `PAM_WEBAUTHN_RP_ID` / `_RP_ORIGIN` | — (disabled) | FIDO2/WebAuthn as an alternate second factor to TOTP; presence enables it, same idiom as OIDC. `_RP_ID` is the effective domain (no scheme/port), `_RP_ORIGIN` the fully-qualified origin browsers present it as. Both read once at startup — a domain migration is operational, not hot-reloaded |
| `PAM_ROTATE_INTERVAL_MIN` | `0` (off) | credential-lifecycle worker interval (minutes) |
| `PAM_ROTATE_MAX_AGE_HOURS` | `0` (report only) | auto-rotate password credentials older than this |
| `PAM_ROTATE_AFTER_SESSION` | `false` | rotate a credential as soon as a proxied session using it ends |
| `PAM_SECRET_VERSIONS` | `0` (off, max `20`) | how many of a credential's previous secrets a rotation keeps, as ciphertext with the credential's own AAD, for `POST /api/credentials/{id}/versions/{vid}/restore`. A DoubleLocked secret is never kept. Re-wrapped by `-rotate-kek`. Restart-only |
| `PAM_DELETED_KEEP_DAYS` | `0` (off, max `365`) | PAMv2's Phase 37: how many days a deleted target, credential or shared account is kept in `deleted_items`, its envelopes in `deleted_secrets`, for `POST /api/deleted/{id}/restore`. The sweep past the date runs whatever the setting. Restart-only |
| `PAM_ROTATE_PREVALIDATE` | `false` | before a rotation changes anything, check every declared dependent of the credential — host and name, command control over the update (dry run), the managing account, and a read-only WinRM query as that account; any dependent not ready refuses the rotation (`424`, `credential.rotate_prevalidation_failed`). Restart-only |
| `PAM_ALLOWED_PROTOCOLS` | — (all) | OT: comma-separated protocol allowlist (e.g. `ssh,winrm`) enforced at create + connect |
| `PAM_REQUIRE_APPROVAL` | `false` | OT: gate every target behind an approved access request (4-eyes) |
| `PAM_REQUIRE_RECORDING` | `false` | refuse a session if its recording cannot be created (fail-closed). Covers **every** path to a target — SSH, WinRM and PostgreSQL proxies, the in-portal RDP/VNC viewer (needs `PAM_RECORDING_DIR` — the portal's own recording — or `PAM_GUACD_RECORDING_PATH`) and the REST WinRM endpoint (needs `PAM_RECORDING_DIR`); checked before anything reaches the target, refusals audited as `rdp.refused`/`winrm.refused` |
| `PAM_REQUIRE_LIVE_SUPERVISION` | `false` | (SSH only) hold an interactive channel — before the upstream channel opens — until a supervisor is watching (`session.Hub.HasSubscribers`, polled) or `PAM_LIVE_SUPERVISION_TIMEOUT_SEC` (default `120`) elapses; timeout refuses, audited `session.unsupervised`. Observer (`+observe`) sessions and break-glass are exempt |
| `PAM_MAX_SESSIONS_PER_USER` | `0` (∞) | cap concurrent live proxied sessions per actor (checked before decrypt; per-replica) |
| `PAM_MAX_SESSIONS_TOTAL` | `0` (∞) | cap concurrent live proxied sessions across all actors (per-replica) |
| `PAM_SESSION_MAX_MIN` | `0` (∞) | end any brokered session — SSH, WinRM, RDP/VNC, PostgreSQL, SQL Server — this many minutes after it started; enforced by `session.Registry`'s lifetime monitor (replica-local), audited `session.killed reason:max-duration` |
| `PAM_SESSION_IDLE_MIN` | `0` (never) | end a session with no **operator input** for this many minutes (keystrokes, typed commands, client DB messages, and on RDP/VNC the browser's `key`/`mouse`/`touch`/`clipboard`/`size`/`put`/`blob` instructions but NOT the tunnel's own `sync`/`nop` keepalives; output alone does not count); audited `session.killed reason:idle-timeout` |
| `PAM_MAX_RECORDING_MB` | `0` (∞) | cap a single session recording's output (MB); a session that exceeds it is terminated (`session.record_limit`) rather than run unrecorded — including,, the portal's recording of an RDP/VNC desktop |
| `PAM_RECORDING_ENCRYPT` | `false` | seal session recordings at rest: a per-recording data key wrapped by the KEK. The audited SHA-256 is taken over the bytes on disk, so the tamper-evidence still describes the stored artifact |
| `PAM_SECRETS_PROVIDER` | "" (env/SOPS) | selects the bootstrap-secret source explicitly; `conjur` makes `PAM_CONJUR_URL` required so a misconfigured deploy fails loudly instead of silently falling back to env vars |
| `PAM_RECORDING_OPAQUE_NAMES` | `false` | name recording files `<unixnano>_<random hex>` instead of `<unixnano>_<target>_<actor>`, so the volume/backup leaks no access metadata; the mapping lives in the audited `session.record`/`winrm.run` event and `GET /api/recordings` resolves it back (read_audit) |
| `PAM_APPROVAL_WINDOW_MIN` | `60` | how long an approved access request stays valid |
| `PAM_APPROVAL_TIMEOUT_MIN` | `0` (never) | a PENDING request nobody decided within this many minutes becomes `expired` (the scheduler's sweep; `access.expired`, alerted) |
| `PAM_APPROVAL_COMMENT_REQUIRED` | `false` | every approve, deny and cancel must carry the approver's `comment` |
| `PAM_APPROVAL_INVITE_TTL_MIN` | `1440` | how long an approval-invite link stays redeemable |
| `PAM_SLACK_WEBHOOK_URL` | "" (off) | incoming webhook a `POST /api/access-requests/{id}/slack-notify` call posts an interactive Approve/Deny message to. Must be set together with `PAM_SLACK_SIGNING_SECRET`; joins the `PAM_OT_AIRGAP` conflict list |
| `PAM_SLACK_SIGNING_SECRET` | "" (off) | verifies `POST /api/slack/interactivity` really came from Slack (v0 HMAC-SHA256 request signing) — the route's only authentication, since the caller has no PAMv2 credential at all |
| `PAM_CHECKOUT_TTL_MIN` | `30` | credential checkout lease lifetime (minutes) |
| `PAM_USER_TOKEN_TTL_HOURS` | `0` (never) | default lifetime of a per-user access token minted by `POST /api/users` or `POST /api/users/{id}/token`; a request's own `token_ttl_hours` overrides it. An expired token is refused by `auth.Resolver.Resolve` like an unknown one; existing tokens are untouched |
| `PAM_PERSONAL_TOKEN_MAX_DAYS` | `90` | longest life of a personal token (`/api/me/tokens`, Phase 11): 1 to 3650 days; a personal token always expires |
| `PAM_CHECKOUT_MAX_EXTEND_MIN` | `240` | ceiling a checkout lease may be extended to, cumulative across extensions |
| `PAM_PASSWORD_MIN_LENGTH` | `24` (range 12–256) | every generated password's minimum length; defaults reproduce the hardcoded policy every password had before this existed, so an unconfigured deployment generates byte-for-byte-equivalent passwords |
| `PAM_PASSWORD_MIN_LOWER` / `_UPPER` / `_DIGIT` / `_SYMBOL` | `1` each (range 1–64) | minimum character-class counts a generated password must satisfy |
| `PAM_PASSWORD_HISTORY_COUNT` | `0` (off, range 0–50) | how many of a credential's past rotation hashes are checked to refuse reissuing a recently-used password |
| `PAM_CREDENTIAL_FILE_MAX_KB` | `1024` (range 1–10240) | caps a `SecretTypeFile` credential's (base64) content at creation. Refused over the cap, not truncated — the same posture `PAM_SSH_SFTP_CAPTURE_MAX_MB` established — because a credential is not general object storage |
| `PAM_DOUBLELOCK_MIN_LENGTH` | `0` (= the built-in floor of 16; max `1024`) | (audit H-3) minimum length, in characters, of a DoubleLock password at enable time. It can raise the floor and never lower it — a misconfiguration cannot weaken the control below what the audit set. The DoubleLock password is the ONLY key protecting `DoubleLockEnc`, a copy of the secret that deliberately lives outside the KEK, so its entropy — not the PBKDF2 count (600 000, stored per record) — is what defeats an offline attack after a database-only compromise |
| `PAM_SESSION_SHARE_INVITE_TTL_SEC` | `900` | how long an approved session-share invite stays redeemable — 15 minutes by explicit product decision, not a default to casually raise |
| `PAM_SESSION_SHARE_GUEST_TTL_MIN` | `240` | how long a web-redeemed external invite's guest key stays valid once redeemed — separate from, and much longer than, the invite TTL above, since it has to last the viewing itself |
| `PAM_EXTENSION_TOKEN_TTL_HOURS` | `24` | how long a browser-extension autofill token (`auth.SessionScopeExtension`) stays valid — hours-to-days, not `rdpTokenTTL`'s seconds, since it lives in the extension's own local storage across many page loads; range 1–720 |
| `PAM_SESSION_FORENSICS` | `false` | after an interactive SSH session ends, pull the TARGET's own kernel audit record (auditd) of what executed in the session window and store it beside the recording. Off by default: one extra read-only command per session |
| `PAM_SESSION_FORENSICS_MAX_EVENTS` / `_TIMEOUT_SEC` | `500` / `30` | events per artifact (a cap that bites reports truncation) and the bound on the whole collection |
| `PAM_K8S_CA_FILE` | — (system roots) | PEM CA bundle verifying a Kubernetes API server's certificate; several clusters' CAs may be concatenated. No trust-any fallback exists — every request carries a bearer token |
| `PAM_K8S_INSECURE_SKIP_VERIFY` | `false` | disable that verification (demos only; warned about at startup) |
| `PAM_K8S_TIMEOUT_SEC` / `PAM_K8S_MAX_RESPONSE_KB` | `30` / `1024` | per-operation timeout, and the response cap over which an operation fails closed rather than returning a truncated object or log |
| `PAM_K8S_EXEC_SESSIONS` | `false` | exec sessions in pods for people (PAMv2's Phase 31, `proxy/k8sexec.go` over `k8s/exec.go`): the SSH gateway brokers a pod login on a `kubernetes` target, `<namespace>/<pod>[/<container>]@<target>`, on a token TokenRequest makes from the target's one `k8s_token_request` credential, bound to the Secret `pamv2-session-<session id>` the session deletes when it ends; the portal's terminal opens one through the gateway. Off: `k8sRefusal` refuses every pod login (`why:k8s-exec-off`) and `POST /api/ssh-token` takes no pod |
| `PAM_ENDPOINT_AGENTS_ENABLED` | `false` | accept outbound-only endpoint agents on the SSH listener (`endpoint-agent:<name>` + bearer key) and register `/api/endpoint-agents`; a target bound to an agent is reached only through its reverse tunnel. Off = login refused, routes absent. The agent binary itself is configured by `PAM_AGENT_SERVERS`/`_NAME`/`_KEY`/`_LOCAL_ADDR`/`_SERVER_HOST_KEY` (see cmd/pam-agent). Also enables **session probes**: a probe-kind agent is `pam-agent` with `PAM_AGENT_MODE=probe` (+ `PAM_AGENT_PROBE_INTERVAL`, default 5 s) and registers `/api/probes`, `/api/probe-rules` and `/api/sessions/{id}/probes` |
| `PAM_SCIM_ENABLED` | `false` | enable the SCIM 2.0 provisioning API — `/v1/scim-keys` admin routes, `/scim/v2/Users`, `/scim/v2/ResourceTypes` and, for a key an administrator minted with `manage_groups` (PAMv2's Phase 23), `/scim/v2/Groups`; presence-enables like `PAM_APP_SECRETS_ENABLED`, a new bearer-key surface most deployments have no IdP to speak it. No variable turns groups on: a deployment whose keys manage none has no group route that answers anything but `403` |
| `PAM_OT_AIRGAP` | `false` | air-gapped sites: forces the no-op alerter **and refuses to start** alongside any integration that would egress (the ITSM webhook (`PAM_TICKET_VALIDATE_URL`) and the ServiceNow/Jira connector (`PAM_TICKET_URL`), vendor, posture and on-call attestation, the Slack webhook, the ICAP scanner, the SIEM forwarder, `PAM_OIDC_ISSUER`, `PAM_SAML_IDP_METADATA_URL`, Conjur, the alert webhook, the report digest and `PAM_EVIDENCE_S3_ENDPOINT`; `airGapConflicts` in `internal/config`) unless named in `PAM_OT_AIRGAP_ALLOW`. `PAM_KEK_PROVIDER=aws-kms`, `PAM_ENTRA_TENANT_ID` and `PAM_EVIDENCE_S3_BUCKET` with no endpoint (AWS S3) are refused outright |
| `PAM_OT_AIRGAP_ALLOW` | — | comma-separated variable names the operator certifies resolve **inside** the enclave, re-permitting them under air-gap |
| `PAM_WINRM_HTTPS` | `true` | use HTTPS (5986) for WinRM |
| `PAM_WINRM_INSECURE_SKIP_VERIFY` | `false` | skip WinRM TLS verify (dev only) |
| `PAM_WINRM_AUTH` | `basic` | `basic` or `ntlm` |
| `PAM_GUACD_ADDR` | — (RDP off) | Guacamole guacd address, e.g. `127.0.0.1:4822` |
| `PAM_GUACD_RECORDING_PATH` | — | server-side path for guacd to record RDP sessions (on guacd's filesystem; independent of the portal's own `.guac` recording in `PAM_RECORDING_DIR`) |
| `PAM_PROXY_WINRM` | `false` | broker an interactive WinRM command loop through the SSH proxy |
| `PAM_GUACD_RDP_SECURITY` / `PAM_GUACD_IGNORE_CERT` | negotiate / `false` (verify) | RDP security mode; cert verification (opt-out for dev) |
| `PAM_SSH_SFTP_DENY_FILE` | — (no path policy) | regex denylist file (same format as `PAM_COMMAND_DENY_FILE`) matched against every SFTP path; a match is refused in EVERY mode including reads, and on both sides of a rename |
| `PAM_RDP_CLIPBOARD` | `allow` | Clipboard policy for **both** in-portal viewers, RDP and VNC (the name predates VNC): `allow`, `readonly` (block paste into the target), `deny` (off both ways). RDP drive redirection and VNC's `enable-sftp` are always off. Per-target `Target.RDPClipboard` tightens it — strictest wins. A policy guacd cannot enforce refuses the session |
| `PAM_RDP_CLIPBOARD_AUDIT` | `off` | audit what crosses the clipboard bridge: `meta` (direction, mimetype, bytes, SHA-256) or `full` (also the content, truncated — the clipboard may hold a just-copied password, so this is opt-in); emits `rdp.clipboard`. Per-target `Target.RDPClipboardAudit` raises it — whichever records more wins |
| `PAM_OIDC_ISSUER` | — (disabled) | OIDC login; set to enable the auth-code flow |
| `PAM_OIDC_CLIENT_ID` / `_CLIENT_SECRET` / `_REDIRECT_URL` / `_SCOPES` | — | OIDC client |
| `PAM_OIDC_AUTH_URL` / `_TOKEN_URL` / `_JWKS_URL` | — (discovered) | override endpoints |
| `PAM_OIDC_ROLE_ADMIN` / `_USER` / `_AUDITOR` / `_APPROVER` | — | OIDC app-role/group → role |
| `PAM_SAML_SP_URL` | — (disabled) | PAMv2's PUBLIC base URL, e.g. `https://pam.example.com`; set to enable the SAML 2.0 SP login flow — the ACS (`…/api/auth/saml/acs`) and SP metadata URL are derived from it. Hot-swappable |
| `PAM_SAML_IDP_METADATA_URL` / `_FILE` | — | exactly one required when enabled: the IdP metadata document (fetched once at build/hot-swap, or read from disk for air-gapped sites — `PAM_OT_AIRGAP` refuses the URL form). `_FILE` is env/IaC-only |
| `PAM_SAML_SP_ENTITY_ID` | — (the metadata URL) | override the SP entity ID registered at the IdP |
| `PAM_SAML_SP_KEY_FILE` / `_CERT_FILE` | — (unsigned requests, no decryption) | optional PEM RSA key pair, set together: signs AuthnRequests (RSA-SHA256) and accepts `<EncryptedAssertion>`; the certificate is published in the SP metadata. Env/IaC-only |
| `PAM_SAML_NAME_ATTR` | — (NameID) | assertion attribute (Name or FriendlyName) whose value is the username |
| `PAM_SAML_GROUP_ATTR` | — (`groups`, `memberOf`, `role`, ADFS Token-Groups/Role and Entra `…/claims/groups`) | comma-separated attribute names whose values are the group/role claims |
| `PAM_SAML_ROLE_ADMIN` / `_USER` / `_AUDITOR` / `_APPROVER` | — | SAML group/role attribute value → role |
| `PAM_PORTAL_URL` | `/` | OIDC callback / SAML ACS redirect base. Also the base a session-share invite's emailed link is built from — external (email+QR) invites additionally need it set to an ABSOLUTE `http(s)://` URL, since the recipient has no other browser context to resolve a relative path against |
| `PAM_BROKER_AUDIT_KEY` | — (shared custody, loaded only when the chain holds a row) | The key of the chain this server's own broker wrote until PAMv2's Phase 5: read, never written (`GET /v1/audit…`, `broker_chain_handlers.go`), a record whose head the one trail names since Phase 6 (`store.JoinFrozenChain`). Every other `PAM_BROKER_*` refuses the start (`config.retiredBrokerSettings`) |
| `PAM_BROKER_AUDIT_SIGN_SEED` | — (shared custody) | base64 32-byte ed25519 seed for signed head checkpoints; unset = shared custody like the HMAC key. Set it explicitly to drive a signing-key rotation |
| `PAM_BROKER_AUDIT_SIGN_PREV` | — | Comma-separated base64 ed25519 **public** keys still trusted to verify older checkpoints during a signing-key rotation overlap |
| `PAM_REQUIRE_TARGET_GRANT` | `false` | Refuse a connection to a target with **no grants at all** — no direct grant, and not in a safe with members. Off by default, which is PAMv2's historical behaviour: such a target is reachable by every connect-capable principal, human or agent. That is an estate-wide default rather than a decision about a particular system, which is why the reachability review renders those targets red. Turning it on is a real change for a running estate — read menu 31 first, grant the `open` targets deliberately, then set it. `targets.require_grant` (migration 0107) is the same decision for one target. Admins still bypass; a safe-scoped target with no members was already default-deny |
| `PAM_POLICY_FILE` | — (off) | The agent broker's policy file (Phase 5): set, `main` builds the agent broker's configuration from the same environment (`agentBrokerConfig`) and runs `internal/agents/program.Run` as one more listener (`serveProxy`), drained with the others; refused beside `PAM_BROKER_POLICY_FILE` |
| `PAM_AGENT_BROKER_LISTEN_ADDR` | `:8081` | The agent broker's listener when this process runs it; `main` hands it `handler.AgentDoor()` (`api/agent_door.go`: `Reaches`, `Exec` over this server's own `ssh_exec` and `winrm_exec` and their gates; `Reaches` decides with `auth.UngatedDeny`, so only a grant to the agent or its role reaches, and `Exec` asks it again; an approval from the agent broker arrives as `broker.WithApproved`) |
| `PAM_AGENT_BROKER_URL` | — (none) | The agent broker's console (Phase 4): `/api/me` names it (`agent_broker_url`) to a person signed in in full, never to a bootstrap or break-glass key, and the portal's menu 43 opens it with the person's key in the address's fragment. Not overridable from the console; absolute https (http to loopback), no query, fragment or credentials |

## 4a. Logging (operational, to stdout)

`internal/logging` installs the process slog logger (`Setup`) and hands each
component a logger tagged `service=<name>` (`Component`). Distinct from the DB
**audit trail**: logs are for ops/debugging/SIEM, the audit trail is the security
record. Highlights: `api` logs one line per HTTP request (method/path/status/
actor/duration) via an access-log middleware + `statusWriter`; `proxy` logs
connection auth, session start/end, denials, upstream errors; `store` (pgstore)
logs the Postgres connect and traces each query at `debug` (SQL text + duration +
rows, **never argument values**). The vault deliberately logs nothing about
secrets. Format `json` (SIEM) or `text` (humans); collect from stdout.

## 5. Audit action vocabulary

**The session field.** Every row a session proxy writes ends
with `session:<16 hex>` — appended by `proxy.appendAuditErr` from the id the
connection's context carries (`session.WithID`, minted before admission and
handed to `Registry.Register`, so it is the id `GET /api/sessions` lists).
It is always the **last** field, so every reader that looks for its own key
is unaffected. Read it with `session.AuditIDOf`, which is quote-aware: a
`session:` typed inside a quoted value is not a field. Supervisory rows name
the session the same way, quoted (`session:"…"`). The
sessions the API server hosts (RDP/VNC viewer, REST WinRM, broker exec
tools, Kubernetes) are stamped too, by `api.auditAs` from the context
`superviseSession` and the viewer mint the id into.

`session.reason` (the typed justification an API-hosted session began with, detail `target:` `path:` `reason:"…"`, under the session's id; a proxied session carries it on `session.start` instead, and a refusal for want of one is the door's own denial action with `reason:justification-required`) · `session.mfa_ticket` · `session.mfa_verified` · `session.mfa_failed` (a single-use session-MFA ticket was minted, detail `target:` `factor:` `ttl:`; a per-session MFA gate was satisfied, detail `target:` `factor:` (`totp` / `recovery` / `ticket`) and `path:` (the target protocol, or the REST action); a code or ceremony failed, detail `target:` or `login:`, `factor:`, `remote:`. A refusal is written under the path's own denial action — `session.denied`, `db.session.denied`, `rdp.refused` / `vnc.refused`, `credential.reveal_denied`, `credential.checkout_denied`, `ssh.cert_issue_denied`, `winrm.denied`, `k8s.denied` — with `reason:session-mfa-required`, `session-mfa-ticket-target`, `session-mfa-ticket-used` or (REST) `session-mfa-ticket-invalid`; a ticket presented as an API key is `authz.denied reason:session-mfa-ticket`, and at the SSH share-join `session.share_join_denied reason:session-mfa-ticket`) · `user.lock` · `user.unlock` · `user.token_rotate` (an administrator locked/unlocked an identity — detail carries the username, `reason:` and `until:` — or minted it a fresh token, detail carrying `token_expires:`; the lock and the rotation both run the `session.revoked` cascade with `reason:locked` / `reason:token-rotated`; a locked identity's login attempt audits `login.failed reason:locked` and its Slack click `access.decision_denied reason:locked`) · `target.create` · `target.update` · `target.delete` · `safe.update` · `user.update` · `vendor.update` · `credential.create` · `credential.reveal` ·
`credential.delete` (the id; an agent broker's OAuth login adds `kind:oauth_login revoked_at_server:true/false/none`, and `target.delete` counts `logins_revoked:` and `logins_not_revoked:`: `api.Options.EndLogin`) · `credential.reveal_denied` · `credential.checkin_denied` · `credential.rotate_orphaned` · `ssh.terminal_token` · `terminal.open` · `terminal.end` · `terminal.refused` · `terminal.denied` (the in-portal terminal's own rows, carrying the BROWSER's address as `remote:`; the proxy's `session.start`/`session.end` for the same session carry it too, read from the client-version string) · `grant.create` (the detail carries `cred:<id> cred_user:<name>` on a credential-scoped grant) · `grant.delete` · `winrm.denied` / `k8s.denied` / `rdp.denied` / `vnc.denied` with `reason:credential-scope` (the target admitted the caller, the chosen credential's grant did not) · `labelrule.create` · `labelrule.delete` (detail carries `rule:`, the quoted `selector:`, the subject and `effect:`; `target.create` / `target.update` carry `labels:`, `-` when cleared) ·
`winrm.denied` · `session.kill` · `breakglass.unseal` · `user.create` · `user.delete` · `login` · `logout` ·
`credential.rotate` · `credential.rotate_denied` · `credential.rotate_started` · `credential.rotate_failed` · `credential.use` (written durably by `recordUse` before a vaulted secret is opened to be used against a host; `credential:` `target:` `cred_user:` and `op:winrm|kubectl|rdp|vnc|rotate|group-rotate|dependency|reconcile|set-secret|discovery|forensics`; a failed append stops the use) · `credential.reconcile` (`status:in_sync|out_of_sync|unverified`) · `credential.reconcile_denied` · `credential.reconcile_scan` (`checked:` `out_of_sync:` `unverified:`) · `credential.remediate` ·
`credential.set_secret` · `credential.set_secret_denied` · `credential.set_secret_refused` (the secret a target already had was vaulted, detail `credential:` `target:` `user:` `verified:yes|untested`; a gate refused the caller; it was not vaulted, `reason:login-refused|unverified|no-check|unchanged|changed-meanwhile`, a finding in OCSF) ·
`credential.version_restore` · `credential.version_restore_denied` · `credential.version_failed` (a kept previous secret was put back as the credential's current one, detail `credential:` `target:` `user:` `version:` `replaced_at:` `verified:yes|no|untested`; the same gates as rotation refused it; the secret a rotation replaced could not be kept as a version) ·
`credential.totp` · `credential.totp_denied` (the current one-time code of a `totp` credential was handed out, written fail-closed before it leaves, detail `credential:` `target:` `user:` and never the code; the same gates as reveal refused it. The seed itself is never delivered: `credential.reveal_denied reason:totp-seed-is-never-revealed`, `app.secret_denied reason:totp-seed-is-never-delivered`) ·
`credential.checkout` · `credential.checkin` · `credential.checkout_denied` · `credential.checkin_rotate_failed` (the secret a lease's holder saw could not be rotated; `lease:kept-open` when the lease stays unreturned and is retried, `lease:closed` when nothing can rotate the credential or the lease could not be reopened) · `credential.decrypt_failed` · `discovery.scan` · `credential.checkout_extended` · `credential.checkout_extend_denied` (a lease extension refused because the caller is not the holder; the extension's twin refusal, which this list carried the success of and not the failure) ·
`login` with `source:certificate via:tls|header cert:<16 hex> mfa:certificate|totp|remembered|none` and `login.failed reason:certificate-absent|untrusted|expired|revoked|no-name|crl-unreadable|no-such-person source:certificate` (PAMv2's Phase 19); a request of a certificate sign-in whose certificate is no longer presented or good is `authz.denied reason:certificate-<kind>` ·
a `tcp` target's tunnel (PAMv2's Phase 21) is `session.start … protocol:tcp`, `session.end target: protocol:tcp sent: received: duration:`, `session.record proto:tcp file: sha256: bytes: chain:` with `PAM_TCP_CAPTURE`, `session.record_limit proto:tcp`, and `forward.refused reason:not-the-target|dial-failed` ·
`escrow.export_started` (actor `system-escrow`, written before any secret is opened: `recipient:` and `exclude_unmatched:` when an exclusion names no target; v0.3.1) · `escrow.export` (actor `system-escrow`, written before the file: `recipient:sha256:<SPKI digest> secrets: left_out: file: sha256:<file digest>`) · `escrow.export_failed` (`stage:open|seal|audit|write reason:`); both alert (PAMv2's Phase 20) ·
`shared_account.create` · `shared_account.create_denied` (the caller may not reach the home named; v0.3.1) · `shared_account.attach` · `shared_account.attach_denied` (the caller may not reach the account at a target holding it or at its home; v0.3.1) · `shared_account.delete` · `shared_account.share` · `shared_account.share_failed` (PAMv2's Phase 18: an account vaulted once, attached to a target as a credential there, removed when no target holds it, a credential group made one with `confirm`, and a member that could not be adopted; detail `shared_account:` `name:` and `target:` `credential:` `group:` `members:`. Opening an attachment is its target's `credential.use` / `credential.reveal` / session rows, and its rotation one `credential.rotate` naming the home) ·
`credential.doublelock_enabled` · `credential.doublelock_disabled` · `credential.doublelock_denied` (the double-lock password itself failing; `op:` names the path — `reveal`, `checkout`, `disable`, `totp`, and `agent-reveal` / `app-secret`, the broker's reveal tool and the application-secrets API, which never deliver a DoubleLocked secret because a program has no second password to give) · `credential.doublelock_enable_denied` · `credential.group_add_denied` (adding a credential the caller may not reach to a group) · `credential.doublelock_disable_denied` (the TARGET-gate refusals, a different event from the one above: `gateCredentialAccess` emits `<action>_denied` for every action name it is given, so each of its nine call sites has a refusal name that must appear here. Pinned by `api.TestGateDenialNamesAreDocumented`) ·
`access.request` · `access.approve` · `access.deny` · `access.denied` · `access.decision_denied` (also `reason:not-an-approver` — a scoped approver deciding a request outside their safes; detail `request:` `target:`) · `audit.export` · `identity.reconcile` · `user.revoked` · `user.signin_groups_changed` (reconciliation replaced the groups a person's last sign-in asserted with the directory's, which their tokens and SSH keys carry; detail `user:` `reason:directory-groups-changed` `groups:`; v0.3.1) · `access.request_recurred` · `access.recurrence_stopped` · `access.invite_created` · `access.invite_revoked` · `access.slack_notified` (an interactive Approve/Deny message was posted to Slack for a pending access request) · `access.slack_decision` (a Slack button click was resolved to a linked PAMv2 user and decided as that identity; detail carries `request`, `decision`, `user`, `slack_user` and `ok`; an unlinked member or a role without `CapApprove` audits `access.decision_denied` with `slack-unlinked`/`slack-not-approver` instead) · `scim.key_create` · `scim.key_revoke` · `scim.user_create` · `scim.user_deactivate` · `scim.user_reactivate` · `target.ssh_keys_scanned` · `target.ssh_keys_scan_failed` (PAMv2's Phase 28: a scan of a target's authorized_keys, detail `target:` `credential:` `keys:` `unmanaged:` `unreadable:` and `partial:true`; or why it failed, `reason:`) · `ssh_key.removal_requested` · `ssh_key.removal_approved` · `ssh_key.removal_refused` · `ssh_key.removing` · `ssh_key.removed` · `ssh_key.removal_failed` (PAMv2's Phase 35: a removal of one key from one file asked for, detail `removal:` `target:` `account:` `file:` `fingerprint:` `reason:`; approved by a second person, `requested_by:`; refused or withdrawn; the lines about to be removed, `path:` `lines:` `sha256:`, before the file changes; and the end, `result:`; each alerted; the key's use of the login is `credential.use op:keyremove`) · `rotation.subscription_create` · `rotation.subscription_delete` · `rotation.notice_delivered` · `rotation.notice_gave_up` (PAMv2's Phase 26: an administrator subscribed or removed an address, detail `name:` `url:` and `target:` or `selector:`; a notice was delivered, or given up on a day after its rotation, actor `system-rotation-notice`, detail `subscription:` `notice:` `credential:` `target:` `attempts:` and `reason:`; a refusal to subscribe is `authz.denied reason:rotation-subscription-needs-admin`; the attempts in between are on the notice, not in the trail) · `audit.checkpoint` · `audit.checkpoint_unreached` · `audit.checkpoint_failed` (PAMv2's Phase 25, actor `system-checkpoint`: a checkpoint was exported, recorded before its file is written, detail `last_id:` `head:` `kid:` `sig:` `file:` and, after the first, `previous:` `reach:`; the trail did not reach the newest checkpoint, detail `file:` `last_id:` `head:` `reason:`, a detection finding and an alert; an export failed, detail `stage:` (`read`, `sign`, `audit`, `write`) `reason:`, with an alert) · `scim.group_create` · `scim.group_update` · `scim.group_delete` (PAMv2's Phase 23: a provider's key created a group, changed how it is written or its external id, or deleted it; detail `group:` `id:` and `external_id:` or `display:`; the key is the actor, `scim:<name>`; a key not made for groups is `authz.denied reason:scim-key-not-for-groups`, and a mint of one by somebody who is not an administrator `authz.denied reason:scim-groups-key-needs-admin key:`) · `user.groups_changed` (Phase 23: the groups on a person's row changed, by an administrator at either console or by a provider's SCIM request, whose key is then the actor; detail `user:` `added:` `removed:` `groups:`, the lists quoted and joined by `;`; nothing changed writes nothing; a refusal of a group the caller is not in is `authz.denied reason:group-not-held group:`, `auth.denied` at the agents' console; the sessions it ends are `session.killed user: targets: killed_here: reason:groups-changed`) ·
`access.request` · `access.approve` · `access.deny` · `access.denied` · `access.decision_denied` (also `reason:not-an-approver` — a scoped approver deciding a request outside their safes; detail `request:` `target:`) · `audit.export` · `identity.reconcile` · `user.revoked` · `user.signin_groups_changed` (reconciliation replaced the groups a person's last sign-in asserted with the directory's, which their tokens and SSH keys carry; detail `user:` `reason:directory-groups-changed` `groups:`; v0.3.1) · `access.request_recurred` · `access.recurrence_stopped` · `access.invite_created` · `access.invite_revoked` · `access.slack_notified` (an interactive Approve/Deny message was posted to Slack for a pending access request) · `access.slack_decision` (a Slack button click was resolved to a linked PAMv2 user and decided as that identity; detail carries `request`, `decision`, `user`, `slack_user` and `ok`; an unlinked member or a role without `CapApprove` audits `access.decision_denied` with `slack-unlinked`/`slack-not-approver` instead) · `scim.key_create` · `scim.key_revoke` · `scim.user_create` · `scim.user_deactivate` · `scim.user_reactivate` · `target.ssh_keys_scanned` · `target.ssh_keys_scan_failed` (PAMv2's Phase 28: a scan of a target's authorized_keys, detail `target:` `credential:` `keys:` `unmanaged:` `unreadable:` and `partial:true`; or why it failed, `reason:`) · `web.token` · `web.session.start` · `web.request` · `web.session.end` · `web.session.denied` · `web.session.error` (PAMv2's Phase 30: a link minted, `target:` `cred_user:` `ttl:`; a session admitted, `target:` `cred_user:` `via:web`; a request that changes something or opens a page, before it is passed on, `request:`; the end, `reason:`; a refusal at the listener, `gate:` `reason:`; a login the console did not take; a refused request is `command.blocked … via:web`, and the API's refusal of a web token is `authz.denied reason:web-only-token`) · `rotation.subscription_create` · `rotation.subscription_delete` · `rotation.notice_delivered` · `rotation.notice_gave_up` (PAMv2's Phase 26: an administrator subscribed or removed an address, detail `name:` `url:` and `target:` or `selector:`; a notice was delivered, or given up on a day after its rotation, actor `system-rotation-notice`, detail `subscription:` `notice:` `credential:` `target:` `attempts:` and `reason:`; a refusal to subscribe is `authz.denied reason:rotation-subscription-needs-admin`; the attempts in between are on the notice, not in the trail) · `audit.checkpoint` · `audit.checkpoint_unreached` · `audit.checkpoint_failed` (PAMv2's Phase 25, actor `system-checkpoint`: a checkpoint was exported, recorded before its file is written, detail `last_id:` `head:` `kid:` `sig:` `file:` and, after the first, `previous:` `reach:`; the trail did not reach the newest checkpoint, detail `file:` `last_id:` `head:` `reason:`, a detection finding and an alert; an export failed, detail `stage:` (`read`, `sign`, `audit`, `write`, and `bucket` since Phase 32: the evidence bucket refused it; `bucket,write` when both places did) `reason:`, with an alert) · `recording.bucket_failed` (PAMv2's Phase 32, actor `system-evidence`: a finished recording did not reach the evidence bucket, after its retries or at once when the bucket refused it for what it is, or when the file was no longer the bytes its row names; detail `file:` `sha256:` `bucket:` `reason:`, with an alert; the local file is kept) · `scim.group_create` · `scim.group_update` · `scim.group_delete` (PAMv2's Phase 23: a provider's key created a group, changed how it is written or its external id, or deleted it; detail `group:` `id:` and `external_id:` or `display:`; the key is the actor, `scim:<name>`; a key not made for groups is `authz.denied reason:scim-key-not-for-groups`, and a mint of one by somebody who is not an administrator `authz.denied reason:scim-groups-key-needs-admin key:`) · `user.groups_changed` (Phase 23: the groups on a person's row changed, by an administrator at either console or by a provider's SCIM request, whose key is then the actor; detail `user:` `added:` `removed:` `groups:`, the lists quoted and joined by `;`; nothing changed writes nothing; a refusal of a group the caller is not in is `authz.denied reason:group-not-held group:`, `auth.denied` at the agents' console; the sessions it ends are `session.killed user: targets: killed_here: reason:groups-changed`) · `directory.group_add` · `directory.group_add_failed` · `directory.group_add_refused` · `directory.group_remove` · `directory.group_remove_failed` · `directory.group_removed_outside` · `directory.group_member_unseen` · `directory.group_member_outside` · `directory.group_reconciled` · `directory.group_reconcile_failed` · `directory.group_end_failed` (PAMv2's Phase 33, actor `system-directory-groups`, the rows of a reading asked for at `POST /api/directory-groups/reconcile` the asker's: a request for a group is `access.request … group:<name>`, and every `access.*` row of one names `group:` where a target's names `target:`. `directory.group_add` is written before the requester's own account is put in the group, detail `request:` `user:` `group:` `dn:` `member:` `until:` and `already_member:true` when the directory had it already; `directory.group_remove` before it is taken out, `reason:` `window-ended`, `cancelled`, `locked`, `user-deleted`, `deactivated`, `vendor-offboarded`, `login-revoked`, `directory-disabled`, `no-account` or `rule-removed`, `now:` the account's DN when it was renamed or moved since (the removal is sent for both DNs and the group asked afterwards), `seen:false` when the reading before it found neither DN a member (it is sent all the same: a reading may be behind), and `kept_by:request:` when another open request of the person's holds it; a row the trail does not take is a change not made. What an addition is about to add is written on the request (`MarkDirectoryGroupAdding`) after its row and before the directory is asked, and a request that has it ends through a removal, never a bare close. The worker checks the person behind every open request on every pass (`personCut`: a row deleted when the request says they had one, inactive, locked, a vendor offboarded) and each account at every reading (gone, or disabled), and ends their memberships whichever door cut them off; `cutUserAccess`, the sign-in revocation and the identity reconcile only wake it. `_add_failed` and `_remove_failed` are a change the directory did not take, `attempts:` `next:` `reason:`, tried again after a backoff of up to five minutes, the first failed removal also an alert; `_add_refused` closes an approved request that put nobody in, `reason:` `no-account`, `rule-removed`, `access-cut`, `cancelled`, `window-ended` or a cut's; `_removed_outside` is a member PAMv2 put there that its removal found gone by either DN, `found:at-removal`; `_member_unseen` one PAMv2 holds that a reading did not find by either DN, said once, `held:true`: it stays held until its removal; `_member_outside` a member PAMv2 did not put there, said once when first read and an alert; `_reconciled` each reading, `members:` `held:` `outside:` `unseen:`; `_reconcile_failed` a group that could not be read; `_end_failed` an access cut whose memberships could not be ended, by the cut's actor. The three that are not routine are Detection Findings in the OCSF mapping. A request for a group from anything but a person signed in as themselves is `authz.denied reason:directory-group-needs-a-person group:`; its requester ending it early is `access.cancel … by:self`, the cancel route admitting `read_inventory` for that case only) ·
`mfa.enroll` · `mfa.confirm` · `mfa.disable` · `mfa.recovery_generated` · `mfa.webauthn_registered` · `mfa.webauthn_register_failed` · `mfa.webauthn_deleted` ·
`mfa.recovery_used` · `session.kill_failed` · `winrm.run` · `winrm.error` · `winrm.refused` · `ssh.exec` · `rdp.token` · `rdp.connect` · `rdp.end` · `rdp.refused` · `vnc.token` · `vnc.connect` · `vnc.end` · `vnc.refused` · `vnc.error` · `vnc.clipboard` · `extension.token_issued` · `session.self_stepup_denied` ·
`vault.kek_rotation_started` (`-rotate-kek`, before the first secret is opened; `vault.kek_rotated` after) · `grant.expired` · `safe.member.expired` (the expiry sweeper removed a target grant / safe membership past its `expires_at`; detail carries the subject and the expiry) · `session.killed` from actor `system-lifetime` with `reason:max-duration` / `idle-timeout` / `grant-expiry` / `time-frame` (the lifetime monitor ended a session at a deployment bound or at the edge of the grant that admitted it) · `rdp.error` · `rdp.clipboard` · `authz.denied` · `login.failed` (a `login` row says `mfa:remembered` when a remembered browser skipped the factor, Phase 12) · `token.create` · `token.revoke` (a personal token, Phase 11) · `mfa.rescue_issued` · `mfa.rescue_approved` · `mfa.rescue_used` (a second-factor rescue, Phase 12; each also alerted) · `ssh_key.add` · `ssh_key.remove` (a person's key for the proxy, Phase 12; `ssh_key.add` carries `expires:` when the key ends with the token it was registered with, and `token.create` `capped_by:token` when a personal token was capped by it, Phase 14) · `auth.bootstrap_refused` (actor `bootstrap`: `PAM_API_KEY` presented once an administrator exists under `PAM_API_KEY_MODE=bootstrap`, at most once a minute per door, Phase 14) · `access.ranking_query` (who holds the most privilege was read, Phase 13) · `login.challenge` (the RADIUS server answered Access-Challenge, so a one-time code is required before it decides; not a refusal, nothing minted; detail `source:radius remote:`) · `api.auth_failed` · `proxy.auth_failed` · `session.revoked` (detail carries `reason:` — `user-deleted`, `role-changed`, `deactivated`, or `login-revoked` for the manual route) · `session.revoke_failed` · `session.killed` · `vault.kek_rotated` · `breakglass.access` · `breakglass.unseal_failed` · `session.relay_start` · `session.start` ·
`session.record` · `session.record_failed` · `session.record_limit` · `session.end` · `session.denied` (a refusal that names a target carries `target:` `protocol:` `reason:`, the protocol since v0.3.1, and the session index counts it as refused; `access.denied` with a `protocol:` is the gateway's refusal too) · `session.error` · `session.cert_issued` · `ssh.cert_issued` · `ssh.cert_issue_denied` · `ssh.cert_denied` · `ssh.cert_revoked` ·
`analytics.risk_flagged` · `analytics.auto_response` · `analytics.review` (a judgment of one actor's risk finding: `actor:` `status:expected|investigating|confirmed|open` `score:` `level:` `until:` `reason:`; the audit actor is the reviewer) · `analytics.review_denied` (`reason:self` — nobody reviews a finding about themselves) ·
`db.session.start` · `db.session.end` · `db.session.denied` (also a reason: `reason:narrow-scoped-token`, a terminal or watch token at a SQL listener, which had been audited `reason:extension-scoped-token`) · `db.session.error` · `db.query` ·
`db.zsp_provisioned` · `db.zsp_provision_failed` · `db.zsp_teardown` · `db.zsp_teardown_failed` ·
`db.account.create` (PAMv2's Phase 34, `mysqlacct.ActionCreate`: an account made on a `mysql` target for one session or call, written with its `mysql_accounts` row **before** `CREATE USER`, and refusing the making when it cannot be; detail `target:` `account:pam_<hex>` `host:` `template:` `for:session:<id>|call:<id>` `via:mysql|db_query`, actor the person or agent) · `db.account.create_failed` (a making that did not finish, `reason:` the server's code only; a finding) · `db.account.refused` (the template holds what no such account may, `holds:`; a finding and an alert) · `db.account.drop` (dropped at its end, or `via:sweep` by actor `system` with `attempts:`) · `db.account.drop_failed` (a finding and an alert; its row stays for the sweep, which says its own third failure again) ·
`recording.collection.create` · `recording.collection.delete` · `recording.collection.item_add` · `recording.collection.item_remove` · `recording.collection.member_add` · `recording.collection.member_remove` · `recording.collection.view` · `recording.collection.denied` (a collection and its contents changed, detail `collection:` `name:` and `file:` or `user:`; a member replayed a recording through a collection — written fail-closed before `session.playback`, and the one row that says under which authority it was read; a read through a collection was refused, `reason:` one of `no-such-collection` / `not-a-member` / `collection-expired` / `not-in-collection` / `recording-gone` / `not-a-recording-name`, a finding in the SIEM export) ·
`recording.archive` · `recording.archive_failed` · `recording.import` · `recording.imported` · `recording.purge` · `recording.purged` · `recording.purge_refused` (an archive's export with `manifest_sha256:` and the filter; an import with the manifest digest and its source; one `recording.imported file: sha256: manifest:` per file put back, which playback reads as provenance — `session.playback` gains `imported:`; a purge, one `recording.purged` per file deleted, and a refusal `reason:not-exported-here` — also `reason:archive-unverified` and `reason:export-failed`, and, as reasons on existing actions, `access.decision_denied reason:delegated-double-approval` and `credential.group_create` · `credential.group_delete` · `credential.group_add` · `credential.group_remove` · `credential.group_rotate_started` · `credential.group_rotate` (`group: members: persist_failed:`) · `credential.group_rotate_failed` (`group: member: rolled_back: not_rolled_back: error:`) · `credential.group_rotate_refused` (shared-secret account groups; each member's own rotation is a `credential.rotate` row with `group:`) · `access.source_denied` (a request from outside `PAM_SOURCE_ALLOWLIST`, actor `network:<ip>`, detail `path: reason:source-network-not-allowed`, at most one a minute per source) · `authz.denied reason:update-beyond-caps` / `lock-` / `unlock-` / `delete-` (also `revoke-beyond-caps`, ending logins whose capabilities the caller does not hold). The telnet and proxied-WinRM `session.record` rows now carry `protocol:`) · reasons on existing actions, not new actions: `authz.denied reason:consent-required` (a desktop tunnel opened without the consent-gated token) and `reason:scenario-types-password`; `access.decision_denied reason:comment-required` (a Slack or magic-link decision under `PAM_APPROVAL_COMMENT_REQUIRED`); `rdp|vnc.refused reason:unframeable-instruction`; `rdp|vnc.transfer_blocked outcome:too-many-transfers`; `session.right_denied right:ssh_shell` and `session.unsupervised` on telnet; `restriction.killed` now also ends a database session · `rdp.transfer_scanned` / `vnc.transfer_scanned` · `rdp.transfer_blocked` / `vnc.transfer_blocked` (a held desktop transfer released clean, or blocked and alerted — `target:` `cred_user:` `kind:file|clipboard` `direction:in|out` the quoted `name:` and `mimetype:`, `bytes:` `sha256:` `outcome:clean|infected|too-large|scan-error`, `reason:` the scanner's) · `session.scenario` (a startup scenario ran — `target:` `cred_user:` `protocol:ssh|telnet` `steps:` `outcome:ok|timeout|closed|failed`; never what was sent. A telnet session is otherwise `session.start`/`session.end` with `protocol:telnet`; `session.error` gains `reason:telnet-needs-password`, `scenario-needs-password`, `bad-scenario`, and telnet `reason:dial-failed`; `session.denied reason:telnet-disabled`; `target.create`/`update` carry `scenario:<digest>` or `scenario:-`) · `inventory.export` · `inventory.import` (`class:` and `rows:`, the import adding `created:` `exists:` `failed:`; every imported object also has its own `*.create` row) · `target.critical_connect` (a session opened to a target flagged `critical` — `target:` `protocol:` `cred_user:`, under the operator's actor, written after the session's own start row and alerted) · `report.view` (`report:unused days:` or `report:connections format: since: until:`, with the row counts; also `report:risk format:csv window_min: findings: rows:`) · `report.digest_sent` / `report.digest_failed` (actor `system-report`: `day:` `recipients:` `connections:`, or `error:`) · `session.consent` (the session notice — `mode:printed` on an SSH session, `mode:acknowledged` on a desktop token, `banner_sha256:` naming the text) · `command.blocked` · `restriction.notified` · `restriction.killed` · `sftp.size_limit` (a subject's own rule matched — `rule:` and the quoted `pattern:`; `killed` ends the session or refuses the REST call; `size_limit` carries `direction:up|down bytes: limit: rule: action:`) · `restriction.create` · `restriction.delete` · `session.monitor` (also a read-only desktop join, `mode:read-only`, and its `refused:` reasons) · `session.view_token` · `rdp.record` · `vnc.record` · `session.playback` · `session.summary` (a recording's summary was read, written fail-closed before it is disclosed; detail `file:` `sha256:` `audited:` `patterns:` `notable:`) · `session.search` · `session.unsupervised` · `db.stepup_required` · `db.stepup_approved` · `db.stepup_denied` · `session.stepup_decided` · `session.stepup_decision_voided` · `blast.analyze` · `access.reach_query` · `app.grant_alias_set` · `app.grant_alias_cleared` ·
`sftp.session` · `sftp.open` · `sftp.modify` · `sftp.blocked` · `sftp.denied` · `sftp.parse_error` · `sftp.file_recorded` · `sftp.capture_failed` · `sftp.extension` · `session.subsystem` ·
`sftp.icap_flagged` · `sftp.icap_scan_failed` · `sftp.icap_skipped` ·
`target.hostkey_saved` · `target.hostkey_mismatch` · `target.hostkey_unknown` · `target.hostkey_reset` (the per-target SSH host-key pin — saved on first contact, a presented key that differs from the pin, a strict-mode refusal of an unpinned target, an administrator's reset; each names `key_type:` and the SHA256 fingerprints) · `forward.start` · `forward.end` · `forward.refused` · `session.right_denied` (`right:<name>` — a shell, exec, sftp, X11 or forward request the session's sub-protocol set does not include) ·
`recording.pruned` · `audit.pruned` · `recording.archived` · `audit.archived` ·
`safe.create` · `safe.delete` · `safe.member.add` (detail carries `permissions:`, `none` for a manage-only member) · `safe.member.remove` · `target.safe_set` · `target.require_grant_set` (a target requires a grant, or was opened; `reason:` when PAMv2 set it: `grant-expired`, `credential-deleted`, `safe-deleted`, `label-rule-deleted`, `certification-revoked`) · `deleted.restoring` · `deleted.restored` · `deleted.restore_failed` · `deleted.removal_requested` · `deleted.removal_refused` · `deleted.removal_approved` · `deleted.removal_failed` · `deleted.removed` · `deleted.expired` (PAMv2's Phase 37; each names `deleted:<id>` and what it was, and `target.delete`, `credential.delete` and a shared account's delete add `deleted:<id> keep_until:<date>` when it is kept) · `safe.personal_override_used` ·
`target.accounts_scanned` · `target.accounts_scan_failed` ·
`dependency.create` · `dependency.create_denied` · `dependency.delete` · `credential.dependency_updated` · `credential.dependency_failed` · `credential.rotate_prevalidated` · `credential.rotate_prevalidation_failed` ·
`certification.campaign_created` · `certification.item_assigned` · `certification.reminder` · `certification.item_certified` · `certification.item_revoked` · `certification.decision_denied` · `certification.campaign_closed` ·
`access.ticket_rejected` · `access.ticket_revoked` · `access.approve_partial` · `access.consumed` · `access.comment` · `access.cancel` · `access.expired` (an approver's comment on a deny — approve rows carry `comment:` and `granted_until:` themselves; an approved request cancelled with `sessions_killed:`; a pending request past `PAM_APPROVAL_TIMEOUT_MIN`, actor `system`) ·
`vendor.create` · `vendor.offboard` · `vendor.grant_created` · `vendor.grant_approved` · `vendor.grant_revoked` · `vendor.grant_decision_denied` · `vendor.attestation_failed` · `vendor.session_expired` · `vendor.evidence_export` ·
`app.create` · `app.revoke` · `app.grant` · `app.grant_denied` · `app.grant_revoked` · `app.secret_retrieved` · `app.secret_denied` ·
`session.forensics` · `session.forensics_unavailable` · `session.forensics_failed` (the post-session reconstruction: the artifact and its hash, the honest "the target could not tell us" FINDING, and PAMv2 being unable to ask) ·
`k8s.run` · `k8s.denied` · `k8s.refused` · `k8s.error` (the brokered Kubernetes twin of the `winrm.*` family; `k8s.run` carries the canonical `kubectl …` command, the cluster's HTTP status, and the transcript + hash) ·
an exec session in a pod (PAMv2's Phase 31) is `session.start … protocol:kubernetes pod:<namespace>/<pod>[/<container>]`, `k8s.exec` (detail `target: pod: cred_user: tty: cmd:"kubectl exec …"`, written before the command runs; a failed write runs nothing), `k8s.token_issued` (the server's, beside the agent broker's of the same name: `target: pod: service_account: minted_by: expires_at: bound:secret/<namespace>/pamv2-session-<id> jti:`, written before the token is used), `k8s.token_ended` (`target: service_account: bound: outcome:deleted|delete-failed jti:`), `session.record … protocol:kubernetes`, `session.end … protocol:kubernetes`; its refusals are `session.denied … namespace:<ns> reason:namespace-not-granted`, `session.denied … reason:protocol-not-proxyable why:k8s-exec-off|no-pod|no-minting-credential`, `session.error reason:token-failed step:secret|token-request`, `reason:exec-failed`, `reason:ended-before-exec`, `reason:bad-template`, and the shared `command.blocked`, `restriction.killed|notified` and `session.right_denied`; `ssh.terminal_token` carries `pod:` when the portal's terminal was minted for one, and `grant.create` carries `namespaces:`; a minting token (`store.Credential.MintsTokens`) is refused as `credential.reveal_denied reason:minting-token-is-never-revealed` (reveal and the extension), at checkout, as `app.secret_denied reason:minting-token-is-never-delivered`, and left out of an escrow export; the brokered kubectl door refuses a namespace a person's grants do not name as `k8s.denied … namespace: reason:namespace-not-granted` ·
`endpoint_agent.create` · `endpoint_agent.revoke` · `endpoint_agent.connected` · `endpoint_agent.disconnected` · `endpoint_agent.auth_failed` · `endpoint_agent.refused` (an endpoint-agent key asking for a channel its kind does not allow, `reason:not-a-tunnel`) (the last four under actor `endpoint-agent:<name>`; a session that rode a tunnel carries `via:endpoint-agent:<name>` on its `session.start` detail) ·
(written by the server's own broker until PAMv2's Phase 5, and still read from older rows by the analytics and the OCSF mapping:) `agent.create` · `agent.revoke` · `agent.disable` · `agent.enable` · `agent.quarantine` · `agent.quarantine_release` · `agent.disable.failed` · `agent.quarantine_refused` · `agent.budget_set` · `agent.budget_exhausted` · `agent.posture_denied` (the calling agent's workload failed, or could not complete, its posture check) · `agent.token_budget_exhausted` · `agent.token_budget_check_failed` (one token has spent its per-token ceiling, or the ceiling could not be evaluated and the call was refused fail-closed. Distinct from `agent.budget_exhausted`, which is about the agent's day rather than one credential; the detail carries the `svid_jti:` of the token in question, written through the same `store.AgentTokenAuditField` the count searches for, so the refusal joins to the calls that spent it and to the `broker.token.exchanged` row that minted it) · `agent.pop_denied` (a key-bound token was presented without a valid RFC 9449 proof of possession, or an unbound one arrived under `PAM_BROKER_REQUIRE_POP`; the detail carries a `reason:` the responder can act on — `proof-header-missing`, `proof-replayed`, `proof-not-bound-to-this-token`, `proof-key-is-not-the-bound-key`, `token-not-key-bound` and the rest — while the CALLER is told only "invalid or missing agent credential") · `broker.approval.four_eyes_unverified` (the decision proceeded, but the agent's owner matches no PAMv2 user, so "a different human approved it" could not be established) · `agent.identity_first_seen` · `agent.identity_enrolled` · `agent.not_enrolled` (an attested identity calling for the FIRST time, audited once rather than per call; an operator claiming a discovered row; and a refusal where enrollment is required) · `agent.identity_register` · `agent.identity_owner_set` · `agent.identity_remove` · `agent.quarantine_failed` (the SPIFFE owner registry's own lifecycle, plus the offboarding cascade's failure record, the quarantine twin of `agent.disable.failed`) · `agent.budget_check_failed` (the cumulative call budget: set/cleared by an admin, hit by an agent, or unevaluable, which refuses the call) (the agent identity's own lifecycle and its stop button; `agent.quarantine_refused` is written under the refused agent's own name, and covers the SVID identities that have no key row; its detail also carries a `subject:` field, present only when the quarantined identity is an actor in the presented token's delegation chain rather than the presenter itself) · `broker.tool_call.requested` · `broker.tool_call.executed` · `broker.tool_call.denied` · `broker.tool_call.pending_approval` · `broker.tool_call.failed` · `broker.tool_call.resumed` · `broker.tool_call.withdrawn` (these names are now written to the **primary trail too**, not only the hash chain: until then the primary trail got a flat `broker.tool_call` with the outcome buried in the detail, so `internal/ocsf`'s Detection-Finding classification of `broker.tool_call.denied` could never fire and `internal/analytics` had no agent action in any signal map. They are spelled once as `broker.ActionToolCall*` constants so both trails and the classifier cannot drift. A brokered call's detail also gained `session:` and `client:` — the caller's DECLARED run id and software, quoted and bounded, recorded for reconstruction and never used for a decision — `target:` when the arguments name one (which is what the risk engine's baseline reads for novelty), and `jti:`, the resume token's id, joining a parked call to its later collection) · `broker.approval.granted` · `broker.approval.denied` · `broker.approval.refused` · `broker.elicit.accepted` · `broker.elicit.declined` · `broker.audit.checkpoint` · `broker.token.exchanged` · `broker.token.refused` · `audit.ocsf_export` · `compliance.nis2_report` ·
`config.update` · `config.revert` · `config.secret_refreshed` (actor `system-conjur`) · `profile.create` · `profile.delete` ·
`session.share_requested` · `session.share_approved` · `session.share_denied` · `session.share_revoked` · `session.share_joined` (`via:portal` for a desktop redeemed in the portal) · `session.share_join_denied` (reasons: `graphical-session`, `not-a-desktop`, `break-glass`, `guacd-join-failed`, `read-only-unenforceable`; from the SSH join door, before the invite is read: `enrollment-incomplete`, `mfa-pending`, `session-mfa-ticket`, `narrow-scoped-token`, `source-ip-not-allowed`, `source-network-not-allowed`, each with `remote:`) · `session.share_ended` · `session.share_kicked` · `session.suspended` · `session.resumed`. The actor is the Principal name
(`bootstrap-admin`, `break-glass`, a username, or an agent name) — or, for a
session-share invite redeemed by an external/vendor recipient with no PAMv2
login at all, `guest:<email>`; an outbound-only endpoint agent's
own connection events use `endpoint-agent:<name>`, as do the session
probe's: `probe.connected`/`.disconnected`/`.refused`/`.error`, and one row per
enforcement the probe reports — `probe.process_killed`, `probe.connection_blocked`,
`probe.command_killed`, `probe.kill_failed`, and `probe.rule_notified` (a
notify rule's match), with `probe.event` for an event kind the hub does not recognize — each carrying `agent: target: user: session:`; `probe.record`
 names the session's metadata artifact at disconnect (`file: bytes: sha256:
chain:`), while the metadata events themselves (`process_started`/`_ended`,
`foreground_window`) live only in that artifact
and the endpoint-declared `name:`/`path:`/`remote:` quoted through `auditfmt.Value`; the
administrator's own actions are `probe.kill`/`.kill_refused` and `probe.rule_create`/`.rule_delete`; `probe.error` is a probe link the proxy had to drop
(`agent:` `target:` `error:`). Agent-broker events are also
written to the separate tamper-evident `broker_audit_events` chain.

## 6. Security-relevant invariants (do not regress)

> The algorithms and per-protocol TLS posture these invariants rest on are
> catalogued in [PROTOCOLS-AND-CRYPTO.md](PROTOCOLS-AND-CRYPTO.md).

1. `Credential.SecretEnc` must never be serialized to any client (`json:"-"`).
2. All key/secret comparisons use `crypto/subtle.ConstantTimeCompare`.
3. Vault AAD on decrypt must equal AAD on encrypt (`store.CredentialAAD`; for a credential a door holds, `store.SecretAAD`, which is a shared account's `SharedAccountAAD` for its attachments).
2a. Per-target authorization: connect paths (proxy/WinRM/RDP) must pass
   `auth.CanConnectTarget(p, grants, needsGrant, …)` — a target with grants admits
   only matching users/roles (admins always). An **ungated** target is open to any
   connect-capable principal; one that **needs a grant** (it is in a safe, or
   `Target.RequireGrant` is set) is default-DENY when no grant matches. Pass
   `target.NeedsGrant()` at every call (`TestEveryDoorAsksNeedsGrant`).
2aa. PAMv2 never opens a target by itself. A store method that deletes what
   closes targets (an expired grant, a credential with scoped grants, a safe, an
   allow label rule) sets their `require_grant` in the same transaction; only
   `SetTargetRequireGrant` clears it, and `UpdateTarget` leaves it alone.
2b. A safe membership admits only the actions its `permissions` name. Every target door passes its `auth.Action` — use for a session or a
   brokered command, retrieve for a secret, reach for management — and reads it
   through `store.GrantPermits`; a new door must name its action too.
2c. A principal that comes from a typed name is named with `auth.CanonicalName`.
   A directory or RADIUS server decides which spellings are one account; what
   PAMv2 keeps per user (a second factor, grants, restrictions, session limits)
   is keyed by `Principal.Name` exactly. A new password source must call it, or
   take the name from what the identity provider itself asserts (a token claim),
   never from the request as typed. And a **refusal** binds a person whatever the
   spelling: a lock, a deactivation and the row's IP allowlist are found with
   `ListUsersNamed` (ignoring case, any refusing row refuses), and a deny rule's
   `user` subject is compared in canonical form (`denyNames`). Every four-eyes
   check ("the requester cannot be the approver", in all its forms) compares
   with `auth.SamePerson`, the one function for it: a new such check must too.
   An allow matches the stored, canonical name (Phase 9): every person's name is
   stored canonical and every principal is named so, and migration `0083` refused
   to start while two rows differed only in spelling.
3a. Envelope encryption: per-secret data keys are wrapped by the KEK and zeroed
   after use; the base64 `PAM_MASTER_KEY` (local KEK) is dev/test only —
   production uses a KMS-backed KEK.
4. Every code path that reveals or uses a secret appends an audit event, and the
   secret-delivery paths do so **fail-closed**: reveal / checkout / app-secret use
   `mustAudit`/`mustAuditAs` (HTTP 503 if the durable write fails), and both
   proxies audit `session.start` *before* decryption via `appendAuditErr` (session
   refused if it fails). Every path in `internal/api` that opens a vaulted
   secret to use it against a host itself calls `recordUse` first, which writes
   `credential.use` (credential, target, account, `op:`) durably and returns
   `errNotRecorded` when it cannot: a brokered WinRM command or Kubernetes
   operation, a desktop in the console, a rotation (before its pre-validation
   logs in to dependent hosts; `credential.rotate_started` still marks the change
   itself, durably), a group rotation's check of each member, a management
   credential on a dependent host, a reconcile, an account scan, a forensics
   pull. The answer is a 503 that says nothing was run (reconcile reports the
   credential `refused`). `TestVaultOpensAreRecordedFirst` lists every function
   in the package that calls `vault.Decrypt` with how its use is accounted for,
   and fails on a new one until it is classified. Since PAMv2's Phase 6 (step 3c)
   the same holds for what opens a session or a capability without opening a
   secret, and for each discrete command in a brokered session, as for an agent's
   call: an operator certificate (`ssh.cert_issued` before it leaves), a watch of
   a live session (`session.monitor`), a request under the break-glass key
   (`breakglass.access`, `noteBreakGlass` refuses with 503), an `ssh.exec` (not
   forwarded), each SQL statement (`db.query` through `listener.auditErr`; the
   session ends), each WinRM command through the proxy (`credential.use`,
   `op:winrm via:proxy`, before `winrm.Run`) and `-rotate-kek`
   (`vault.kek_rotation_started` before the first secret is opened, in the one
   trail). `intent_first_test.go` in `api` and in `proxy` holds each by failing
   exactly its row. Only non-secret events remain best-effort.
4a. TOTP secrets are stored vault-encrypted (AAD `mfa:<user>`), returned only
   once at enrollment, and compared in constant time (`crypto/subtle`). Recovery
   codes are stored only as SHA-256 hashes, shown once, and single-use.
4b. A session-MFA ticket is single-use and single-target: every gate
   that reads one spends it (`auth.CheckSessionMFA`, an atomic delete) BEFORE
   checking its binding, and no route accepts one as an API key. Every path that
   opens access to a target calls that one function — a new such path must too.
4c. A checkout ends only when the secret its holder saw is dead. Closing the
   lease (`CheckinCheckout`) is the claim to rotate, taken first so two rotations
   of one credential cannot interleave; a rotation that then fails gives the
   claim back (`ReopenCheckout`, through `keepLeaseOpen`), so the sweep retries
   and `checkoutCredential` keeps refusing. The only lease that closes without a
   rotation belongs to a credential nothing can rotate (`ErrUnsupported`). A
   checkout, a check-in and the sweep's invalidation run under the credential's
   lease lock (`withLease`: a mutex per replica plus the store's advisory lock),
   so none of them acts on a lease another is in the middle of deciding; a
   request that finds it held answers 503. A new path that closes a lease must
   do both.
5. Break-glass config holds only the SHA-256 hash, never the plaintext key.
6. Proxy plaintext secret is confined to `resolve`→`dialUpstream`; never logged. The one extension: a target whose startup scenario **types `${password}`** keeps the secret for the life of the connection — every shell opened on it reruns the scenario (the telnet login, or a scripted first step such as `sudo -i` or `enable`) — and never puts it in the operator's stream, the recording, an audit row or an error message. A scenario that does not type it never receives it. Because whoever writes such a scenario decides what is typed with the secret, setting or changing one needs `CapRevealSecret`.
7. User access tokens are stored only as `TokenHash` (`json:"-"`); the plaintext
   is returned once at creation and never persisted or re-derivable.
8. Every protected route/connection declares a capability; the role→capability
   matrix in `auth` is the single source of truth (don't inline role checks).
9. The evidence bucket (PAMv2's Phase 32) is written, never emptied: `worm.Bucket` has
   no call that removes or unlocks (`TestTheBucketCannotRemove` holds its method set),
   every write is once (`If-None-Match: *`) with its own compliance-mode lock, a reader
   lists versions so a delete marker hides nothing, and no route or agent tool reaches it.
   Its settings are environment only. Retention deletes a local artifact only after the
   bucket holds the same bytes.

**Known, accepted limitations (documented, not defects):**

- **Session-recording UTF-8 fidelity.** `proxy.Recording.Write` records each read
  as an asciicast v2 `"o"` frame (`string(p)`), so a multi-byte rune split across
  two reads lands on a frame boundary; Go's JSON encoder emits U+FFFD for the
  partial bytes. The recording stays valid JSON and the SHA-256 still covers what
  was written — only the split rune is cosmetically off in playback. Byte-exact
  capture of arbitrary binary is out of scope for the text-oriented asciicast
  format by design.
- **Local-KEK nonce ceiling.** `LocalKEK.Wrap` uses a random 96-bit AES-GCM nonce
  per DEK wrap. [NIST SP 800-38D §8.3](https://csrc.nist.gov/pubs/sp/800/38/d/final)
  bounds a single key to ~2³² random-nonce invocations; one wrap per secret (plus
  rotations) stays far below that here, and production uses an external KEK
  (Vault-Transit / KMS / PKCS#11) as invariant 3a already requires.
- **ICAP file-transfer scanning is detection, not prevention.**
  A whole-object scan needs a complete file, which only exists once
  `finalizeLocked` runs — by which point an upload has already reached the
  target and a download has already reached the operator through the
  existing per-packet relay. A flagged or unreachable-scanner verdict is
  audited (`sftp.icap_flagged`/`sftp.icap_scan_failed`) but never blocks the
  transfer that already happened; true pre-delivery blocking would need a
  store-and-forward redesign this proxy does not implement. Proven, not just
  claimed: `TestSFTPCaptureICAPScanFailedStillReachesTarget`.

## 7. Testing

- `vault`: envelope roundtrip, AAD binding, tamper detection, version rejection, distinct tokens; the agent broker's `v1:` tokens, golden ones from its own vault code, open only through `ReadsV1` and only under their own AAD and key; local KEK wrap/unwrap + tamper; KEK factory; **Transit KMS** wrap/unwrap and full envelope over a mock Vault Transit server; **PKCS#11 HSM** wrap/unwrap + full envelope against SoftHSM2 (tag `pkcs11`, CI).
- `auth`: role→capability matrix, role parsing, resolver (bootstrap/break-glass/token/**session**/unknown); **LDAP** authenticate against a fake `ldapConn`; **Entra** app-role/group login with an RS256-signed id_token (valid maps roles; a forged signature is rejected).
- `store` conformance: `storetest.RunStoreContract` exercises the whole `Store` interface — every one of its methods (256 today; `store.TestContractCallsEveryStoreMethod` fails on a method the suite never calls, which caught `UpdateUserManager` in the 2026-10-17 audit) closed the 2026-08-26 audit's M-6 (the share-invite and approval-invite roles, session listing and the per-user cut, agent-identity enrollment, app-key listing, vendor e-mail and per-grant revocation had been exercised only through handler tests); `Close` has its own `RunCloseContract`, run last. Run by **memstore** and, in CI, against a **live PostgreSQL** (`PAM_TEST_DATABASE_URL`). The assertions are written from the interface's doc comments, not from either implementation — which is how four divergences between the two stores were found.
- `mfa`: RFC 6238 test vector, validate roundtrip + skew + wrong/short code, otpauth URI, secret randomness, recovery-code generation.
- `api` (WinRM): JIT injection (fake runner receives the vaulted secret), non-Windows target rejected, `CapConnect` required, transcript recorded + audited.
- `winrm`: basic and NTLM client construction (NTLM must not mutate library defaults).
- `guacd`: instruction encode (byte vs code-point length), and handshake against a mock guacd asserting the **JIT credential injection** into `connect` (+ unknown args empty).
- `api` (RDP): tunnel disabled without guacd (404), no/invalid token 401, non-connect role 403, non-rdp target 422 (pre-WebSocket checks); `guacamolePrelude` wire-format; a full WebSocket round-trip against a fake guacd (`TestRDPTunnelEndToEnd`) asserting the prelude, the injected secret in guacd's `connect`, and both piping directions; `rdp-token` gating (`TestRDPTokenRequiresConnect`).
- `oidc`: Exchange with a real RSA-signed token (valid), and rejects bad signature / wrong issuer / wrong audience / nonce mismatch / expired; PKCE + auth URL.
- `api` (OIDC): full flow (start redirect → callback with a signed token → session → admin role enforced), bad-state error redirect, not-configured 404.
- `saml` + `saml/samltest`: a **real in-process SAML IdP** (`crewjam/saml`'s `IdentityProvider`, run through the same parse → validate → make-assertion → POST-binding steps its `ServeSSO` handler runs) issues genuinely signed — and, when the SP publishes an encryption certificate, encrypted — Responses. Happy path (NameID, default and explicit group attributes, `NameAttr`, session index), request-ID binding, SP metadata shape (one HTTP-POST ACS, no SLO, certificate only with a key pair), signed AuthnRequest, encrypted assertion (AES-256-GCM, the first cipher the SP metadata lists; RSA-OAEP key transport in both namespaces accepted and `rsa-1_5` refused, read off the wire); the assertion shapes `crewjam/saml` 0.6.3 decides, on validly signed assertions (`TestAssertionShape`: no `AuthnStatement`, no Subject identifier, SAML 1.1 and a future `IssueInstant` refused; one valid bearer confirmation enough; an omitted `Conditions` expiry accepted but bounded by the bearer confirmation's); refusals: tampered attribute value / subject, all signatures stripped, wrong audience, wrong issuer, expired conditions, an unsigned forged twin inserted beside the signed assertion (both with and without the Response-level signature — the classic signature-wrapping shape; the forged claims are never the ones returned), non-base64 and oversized input, config validation, metadata parsing (bare + `EntitiesDescriptor` aggregate, no-IdP, no-redirect-binding).
- `proxy` (endpoint agents): the flagship `TestEndpointAgentTunnelJITInjection` binds the target to a CLOSED loopback port (a direct dial cannot succeed), runs the REAL `internal/endpointagent` client against the proxy exposing the in-process upstream sshd, and proves an operator's session reaches an upstream that accepts only the vaulted password through the tunnel — `session.start … via:endpoint-agent:<name>`, `endpoint_agent.connected`, last-seen stamped — then revokes + kicks and shows the agent's reconnect refused as `reason:revoked` and the target no longer reachable. Also: offline agent → `session.error` naming it (fail-closed, no direct fallback); every auth refusal (unknown key, name mismatch, an OPERATOR key under the agent login, an agent key as an operator password, revoked, feature disabled) with its audited reason; an agent connection can open no session/`direct-tcpip` channel and no second forward, and an operator connection cannot register a forward. `session`: the registry contract (dial/offline, supersede-and-close on reconnect, stale release, Kick, nil no-op). `api`: create (key once, SSH-only, one live per target, name validation, missing target), list with live status from a registered link (never the hash), auditor may list but not create/revoke, revoke kicks + is idempotent, 404 with the feature off. `cmd/pam-agent`: env config fail-loud rules (host key required unless the insecure switch, bad key refused even then).
- `sessionforensics` + `proxy` + `api`: the parser against fixed ausearch text — all three argv encodings (quoted, hex, chunked `aN[i]`), window filtering (an out-of-window exec from another session must not bleed in), ordering, the visibly-truncating cap, the honest-UNAVAILABLE shapes (no output, the target's own "command not found"/"Permission denied"), a `tail -c`-cut leading record skipped rather than fatal, the fixed command staying read-only, and the flagship: an obfuscated command whose DECODED execve the reconstruction names in the clear. Proxy: the hook fires with the right target/credential/actor/window, does NOT fire for a connection that opened no channel, and drains on shutdown (a held-open collection keeps `Serve` from returning). API: the artifact's on-disk SHA-256 matches the audited one and holds no secret, unavailability is audited as a finding, the refusals (disabled, ZSP credential, command-blocked, non-SSH target) never touch the target, and both new artifact kinds are listed and servable by the playback route.
- `k8s` + `api` (Kubernetes): a fake TLS API server that accepts ONLY the vaulted service-account token backs both. Package level: every verb's method/path/query/content-type AND the canonical command string that must describe it (core group, a group version, a CRD, label selector, log tail, server-side apply carrying the manifest verbatim); a cluster 403 is a result, not an error; the size cap fails closed at over-cap and passes at exactly-cap; and the path-safety core — traversal in a name/namespace/resource/group/version, percent-encoded traversal, newlines, uppercase, consecutive dots and unknown verbs all refused before any request leaves. API level: the JIT-injection proof (the operator's key never reaches the cluster, the vaulted token does, the transcript's on-disk SHA-256 matches the audited one and holds no token), a cluster refusal surfaced as `status:403` and audited, command control blocking `kubectl delete` before decryption while `get` still runs, request validation refusing what would widen the blast radius (collection delete, logs of a non-pod, traversal), authorization (no `CapConnect`, wrong protocol, no `k8s_token` credential, protocol policy on a pre-existing target), and the target/credential rules — the 6443 port default, `k8s_token` only on `kubernetes`, and the protocol-change strand guard **in both directions** (postgres→mssql keeps `db_zsp` valid and is allowed; →ssh strands it and is refused). Exec sessions (PAMv2's Phase 31): the same fake binds tokens to Secrets (refused once the Secret is gone) and serves `pods/exec` over WebSocket to a small shell; `k8s/exec_test.go` drives the stream both ways (stdout and stderr apart, a terminal's size, stdin closed alone on v5, v4, exit codes, refusals); `proxy/k8sexec_test.go` runs a real SSH client through the gateway: one exec as the template's account on a token minted and bound for the session, dead once it ends, the minter and the standing bearer reaching nothing else, the record's order, a shell watched and resized, a kill that ends the token, and every refusal before the cluster hears of anything; `api/k8sexec_test.go` opens a pod through the portal's terminal.
- `api` (SAML): the full browser flow against that IdP (start 302 → IdP → ACS POST → session with the mapped admin role, audited `via:saml`), replay of the same Response refused (state consumed), tampered Response refused with no session and no login audit row and its state burnt, cross-browser POST (no state cookie) refused without burning the legitimate browser's login, unmapped groups → `no_role`, metadata endpoint + `saml_login` in the effective config, all three routes 404 without SAML.
- `auth` (Entra/chain): Entra app-role & group login, multi-group role **union** (`TestMatchedRoles`/`TestMultiGroupUnion`), bad password, no mapped role (mock token endpoint); chain resolves via a later source and rejects when none match.
- `shamir`: split/combine roundtrip (any M reconstruct), below-threshold and corrupted shares don't, validation.
- `alert`: webhook receives the event; no-op is safe.
- `api` (break-glass): quorum unseal issues a break-glass session that reads audit + fires unseal & access alerts; wrong shares 401; not-configured 404.
- `api`: full CRUD flow, auth required, secret-non-leak, cascade delete, break-glass audited, validation/conflict, **RBAC** (user/auditor/approver each allowed only their capabilities), **login session** (issue → use with role enforcement → logout revokes), login-not-configured 503, **MFA** (enroll → confirm → login requires OTP → wrong OTP rejected), **enforce-MFA** (enrollment-only session blocked from other routes → enroll → full session), **recovery codes** (login with a code, single-use).
- `proxy`: **end-to-end JIT injection** against an in-process upstream sshd that
  accepts only the vaulted password (proves the client never had it), plus wrong-key
  rejection, unknown-target denial, credential selector, recording hash match, and
  **auditor-denied connect** (RBAC gate).
- `probe` (session probes): the protocol is proven with the REAL agent-side `Serve` against the REAL `Hub.Serve` over `net.Pipe` and a scripted logon session — snapshot before enforcement, a process rule and a connection rule each ending the right PID and audited with their rule id, a kill command round-tripping and a refused one carrying the platform's own error, `RefreshPolicy` reaching a connected probe, `Kick`, fail-closed on an unreadable policy, the line bound. `proxy`: `TestSessionProbeEndToEnd` runs the real `endpointagent` library in probe mode over a real SSH connection to the real proxy — hello → channel → snapshot → a rule created after connect enforced → kill → `ForSession` match → the two kinds refusing each other's request → revoke + kick → reconnect refused. `api`: the routes, validation, live listing with snapshot, the session lookup by target + account, capability boundaries, and 404 with the feature off. `cmd/pam-agent`: the mode/interval switches. The Windows platform layer compiles under `GOOS=windows` in CI (`go build` + `go vet`) but is not exercised against a real Windows host here.
- `banner`/`proxy`/`api`/`config`: the set's language fallback (`es-MX` → `es` → default, a variant-only kind); `TestBannersOnTheProxy` — the login banner reaches a real SSH client's `BannerCallback` before authentication, the session notice is in the session output, in the `.cast`, and audited with its digest; the public route per language; a desktop token refused `428` with the notice until `consent:true`, then minted and audited; no gate when no notice is configured; `bannersFromEnv` with variants and `\n`.
- `report`/`proxy`/`api`/`alert`/`config`: `report` — connections read from each start action (`protocol:` and `via:mssql` honoured, denials and target-less rows skipped), the half-open window with every day present, unused users/targets with in-window objects counted as too new, CSV formula cells neutralised, the digest's one-line folding of trail values; `TestCriticalTargetNotifies` — through a real upstream sshd, an ordinary target raises nothing and a critical one is audited `target.critical_connect` and alerted without being refused; `TestTargetCriticalFlag` and the store contract round-trip the flag through create, list and update; `TestReports` — both routes over a seeded trail, CSV well-formed, `report.view` audited, `422` on bad windows, `403` for a plain user; `TestDigestPass`/`TestDigestRetry` — nothing before the hour, one mail a day read back from the trail, an hour's back-off after a failed send; `buildTextMessage` folds an injected header.
- `inventorycsv`/`csvcell`/`api`/`web`: the file format — round trip with formula cells neutralised and restored, a subset header and a BOM accepted, unknown/duplicate/missing columns, ragged rows and the row cap refused, booleans that refuse a guess; `TestInventoryExport` — every class names its references, no secret or ciphertext leaves, a personal safe is not exported, each export audited, the per-class capabilities; `TestInventoryRoundTrip` — a whole inventory exported from one server imports into an empty one and re-exports byte-identically, the imported credential REVEALS (encrypted under the AAD the decrypt side expects), a user's token comes back once, a re-import is all `exists`; `TestInventoryImportErrors` — a bad file imports nothing, bad rows fail alone with their line, an auditor may import nothing; the console-parity guard sees all ten routes.
- `telnet`/`expect`/`proxy`/`api`: the telnet client's negotiation replies byte for byte, no negotiation loop, IAC and CR NUL escaping, NAWS after DO NAWS (with an escaped 255); scenario parsing, the canonical round trip, refusals (unknown verb or placeholder, an expect of the password, too long, too many steps), a default login against a device over a pipe, a timeout that names the step and not the secret; `TestTelnetTarget` — through an in-process telnet device that accepts only the vaulted password, the operator lands at its prompt without seeing the dialogue, commands run, the `.cast` holds the session but not the dialogue or the secret; `TestTelnetScenarioFailsClosed` — a scenario that never sees its prompt ends the session `outcome:closed`, and telnet is denied when disabled; `TestSSHStartupScenario` — an sshd whose `sudo -i` accepts only the vaulted password, keystrokes typed before the scenario finishes are held, the operator starts at `root# `, an exec on the same target runs unscripted; `TestTelnetTargetsAndScenarios` — the API opt-in, port 23, canonical storage and the refusals.
- `guacd`/`api`/`config`: the transfer gate — an upload acked by the gate while held, released whole when clean with guacd's own acks swallowed and its end acked; an infected download, a scan error, an oversized upload and an infected paste never cross, an upload's refusal acked 0x0303; an instruction split across messages is reassembled before it is judged; images, listings and kinds not selected pass byte-for-byte; the verdict detail quotes client values; `TestDesktopTransfersScanned` — through the real tunnel with a fake guacd that drives downloads by acks and acks uploads, and a fake ICAP service: clean transfers cross whole, infected ones never do, the browser is told of a refused upload, both blocks audited and alerted; the config refusals.
- `restrict`/`proxy`/`api`/`store` (restriction rules): the engine (`Validate`, `Compile`/`Check` — kill wins over notify, role and user rules add up, an uncompilable rule is skipped —, `SizeLimit` tightest-wins, a nil set is a no-op); `TestRestrictionRulesExec` against the real upstream (notify records and runs, kill refuses and the connection dies); `TestRestrictionSFTPSizeLimit` (an upload past `$filesize:>10` refused under kill, passed and recorded once under notify, `sftp.size_limit … bytes:16 limit:10`); the REST path through a WinRM run (notify runs, kill is refused and never reaches the runner, validation, capability boundaries); the store contract.
- `api`/`store` (approval depth): `TestApprovalDepth` — a comment noted and audited, a granted duration that shortens the window and one that cannot extend it, the pre-274 no-body call, a negative duration refused, cancel (four-eyes, reason required, only an approved request) cutting the requester's registered session and alerting, the timeout sweep expiring exactly the pending rows and nothing twice; `TestApprovalCommentRequired`; the store contract for notes, shorten-never-extend, cancel CAS and the sweep.
- `proxy`/`api`/`store` (host-key pins): `TestHostKeyTOFU` runs the proxy against two real upstream sshds with different keys — first contact pins (audited, alerted), the same key passes, the other key on the same target is refused (audited with both fingerprints, alerted, `session.error`) and never re-learned, a reset lets the new key pin; `TestHostKeyStrictAndOff` (strict refuses unpinned and admits a seeded pin, off pins nothing, a known_hosts callback leaves the store untouched, an unknown mode is refused at New); the API routes (404 before a pin, auditor reads but cannot reset, reset audited with the dropped fingerprint); the store contract (first_seen kept on an unchanged key, restarted on a new one).
- `probe`/`recording`/`api` (probe metadata): `TestProbeMetadataAndNotify` runs the real agent loop against the real hub with an in-memory artifact — a notify rule is audited and written but kills nothing; a new process, a foreground change and an ended process reach the artifact and never the audit trail; the snapshot names the foreground window; disconnect closes the artifact and audits `probe.record`; every artifact line is JSON; an artifact that cannot be opened refuses the probe. `TestSearchLines` (matches, first-line snippet, honest truncation). The API test creates kill and notify rules (unknown action 422, `action:` on the audit row) and lists, plays and searches a `.probe.log`.
- `proxy`/`api`/`auth`/`store` (sub-protocol rights): `TestSubprotocolRights` runs the real proxy against the in-process upstream — a shell-only target refuses exec, the sftp subsystem and a forward, each `session.right_denied right:…`, an unset target admits them (the forward reaching the upstream dial proves the gate let it through), and a grant narrowing an open target to exec refuses the shell for its subject; `TestEffectiveRights` (union, intersection, unbounded-wins, deny/expired/other-subject ignored, `"none"`); `TestNormalizeRights`; the store contract round-trips both columns; `TestRDPRedirectionParams` (ceiling ∧ right, every switch explicit) and the REST validation/audit rows.
- `radius` / `auth` / `api`: the client is proven against `radiustest` — a real in-process RADIUS server that recovers the PAP password under the shared secret and signs its answer — for accept (with `Class`), reject, a challenge round trip with `State`, a forged state, an answer signed with the wrong secret (ignored, then `ErrTimeout`), a dropped request retransmitted; the adapter for role union, default role, `ChallengeError`/`Continue`, `SecondFactor` (challenge ≠ yes), a chain falling through a refusing directory, and a down server failing closed; the API for both modes end to end (`mfa_required` + `radius_state`, the code-only second leg, wrong code, bad state encoding, a RADIUS-only user refused in second-factor mode, `503` with the server down) with their audit rows. Interop with a real RADIUS server (FreeRADIUS, NPS) is not verified here.
- CI runs `gofmt -l`, `go vet`, `staticcheck`, `govulncheck` (failing on any reached advisory not listed, with its proof, in `.github/govulncheck-accepted.txt`), `gosec`, `go build` (plus a `GOOS=windows` build and vet of `cmd/pam-agent` and `internal/probe`), `go test -race`, and a Docker build.

## Change log

| Date | Change |
|---|---|
| 2026-12-26 | `PGStore.locks`: `WithLeaderLock` holds its lock on a connection of its own pool, never on one the work needs (finding GB). |
| 2026-12-26 | Phase 37: `store.KeepDeleted`, `Keep` and `DeletedStore` (10), migration `0108` (`deleted_items`, `deleted_secrets`, `restored_at`); `internal/api/deleted.go` (`/api/deleted…`, `RunDeletedSweeper`), menu 54, `PAM_DELETED_KEEP_DAYS`; the KEK rotation's eighth kind, `ListDeletedSecrets`. |
| 2026-12-26 | `api.Options.EndLogin`: the server's `DELETE` of a credential or a target ends an agent broker's OAuth login at its authorization server first (finding GA). |
| 2026-12-25 | `targets.require_grant` (migration 0107), `store.Target.NeedsGrant`, `SetTargetRequireGrant`, `TargetGrant.Gates`, `PUT /api/targets/{id}/require-grant`, `target.require_grant_set`; invariant 2aa: PAMv2 never opens a target by itself (finding FZ). |
| 2026-12-25 | `fips.SSHServer`: the SSH gateway's algorithms and host key, without SHA-1 in either build (finding FY). |
| 2026-12-24 | `gateEach`, `gateReach`, `gateApproval`, `changedByRotation`, `gateVaultedSecret`: what an action on several accounts asks, each target once (findings FV, FW, FX). |
| 2026-12-24 | `POST /api/credentials/{id}/secret` (finding FU): `setCredentialSecret`, `gateSetSecret`, `displaceSecret`; `rotateRecorded`, an administrator's rotation with the row that says how it ended; `store.RotationCauseSet`; a version's reason `set` (migration 0106). |
| 2026-12-24 | `rotate.ErrLoginRefused` and the reconcile status `unverified` (finding FT); `winrm.LoginRefused`; a deadline on the SSH connector's sign-in. `auditfwd`: a stream the collector closed is dialled again before a batch is written (FS). |
| 2026-12-24 | `vault.Opened`: what a brokered call opens is noted by `Decrypt` (finding FQ). `guardWinRM` (`api/credentials.go`): an agent's Windows command meets `cmdguard.WindowsEvasion` and `BlockedFold` before the deny list, and an agent's refused command is an alert, `command.blocked` (FR). |
| 2026-12-23 | Phase 36: `AgentDoor.Reach`; the console's *Their agents* (`openUserAgents`, Work with Users, option 10), read from the agent broker under this address; and a fix, the console's start calls `window.history` by name, which a screen's `history` had hidden since v0.3.0, so an OIDC or SAML sign-on reaches the menu again. |
| 2026-12-17 | Phase 35: `keyscan.ReadCommand`, `ParseRead`, `Lines`, `RemoveCommand`, `ParseRemove`; `store.SSHKeyRemoval` and `SSHKeyRemovalStore` (5), migration `0105` (`ssh_key_removals`); `PAM_SSH_KEY_REMOVAL`; the four routes and `ssh_key.removal_*`, `ssh_key.removing`, `ssh_key.removed`; console menu 52's removals. |
| 2026-12-17 | Phase 34, the review's findings: `mysql_accounts.addr` and `.tls` (the server an account was made on and how its door verified it; `store.TLSAny|TLSUpstream|TLSSystemRoots|TLSTargetCA`), the sweep signs in there under no weaker verification (`api.sweepTLS`) and says a moved target at once (`mysqlacct.ErrMoved`); MySQL accounts are made `PASSWORD REQUIRE CURRENT`; `mysqlacct.ChangesAccount` refused at the gateway and in `db_query` for an account PAMv2 made. |
| 2026-12-17 | Phase 34: `internal/mysqlacct` (`Name`, `ValidTemplate`, `ValidHost`, `CheckGrants`, `Admin` — `SeenAs`, `Create`, `Drop` — `Activate`, and `Maker` — `Make`, `Ready`, `Drop`, `Sweep` — over one record and the `db.account.*` vocabulary), `store.MySQLAccountStore` (5 methods; migration `0104`, `mysql_accounts`, no foreign key), `Credential.MakesAccounts`, `store.SecretTypeEphemeralRole`; `proxy.MySQLProxy` makes a `db_zsp` session's account through the provisioner (`makeAccount`, `dialUpstream` with no database until `Ready`) and refuses a session as an administrative login (`admitRequest.refuseCred`); `api.SweepMySQLAccounts` / `RunMySQLAccountSweep` (leader lock `pam_mya`, `openMySQLAdmin` records `credential.use` first) started by main; `db_zsp` fits `mysql`, and `template` on `POST /api/credentials`; `mysqlwire.Client.InitDB` and `MariaDB`; `rotate.MySQLConnector` on MariaDB (`SET PASSWORD = PASSWORD(…)`); the agent broker: `ephemeral_role` on a `mysql` target, `Options.MySQLAccounts` (the server's store in `pam-server`), `mysqlexec.Leg.Ready`, `Refused`, `Config.TLSFor`, and its inventory no longer lists a provisioner; `mysqltest` speaks accounts, roles and MariaDB, and `Live` runs on MariaDB; CI's `mysql` job runs MariaDB 11.4 too. |
| 2026-12-17 | Phase 33, its review: `store.DirectoryGroupStore.MarkDirectoryGroupAdding` (9 methods), `AccessRequest.GroupPersonRow`, `DirectoryGroupReconcile.Unseen` (in migration `0103`); `dirgroups.Account` (`Directory.Account` says whether the account is disabled) and `Hold.Now`; `api.personCut`, `endCutPeople`, `endUnmade`, a removal by both DNs verified afterwards, `directory.group_member_unseen`; `POST /api/access-requests/{id}/cancel` guarded by `read_inventory`, the approve capability checked in the handler, a requester ending their own request for a group; `GET /api/directory-groups` answers `mine`. |
| 2026-12-17 | Phase 33: `internal/dirgroups` (`Rules`, `Load`, `Parse`, `Directory`, `SameDN`, `Judge`, two checks); `auth.LDAPGroups` (`LDAPAuthenticator.Groups`: `Account`, `IsMember`, `Members` read range by range, `AddMember`, `RemoveMember`); `AccessRequest.DirectoryGroup` and its `Group*` fields, `GroupHeld`, `store.DirectoryGroupDue`, `store.DirectoryGroupStore` (8 methods; migration `0103`: `access_requests.target_id` nullable under `access_requests_one_subject`, the `group_*` columns, `directory_group_reconciles`); `api/directory_groups.go` (`admitGroupRequest`, `groupWindow`, `approvalTiersForRequest`, `approvalFloorForRequest`, `RunDirectoryGroupWorker`, `RunDirectoryGroupsOnce`, `ReconcileDirectoryGroupsOnce`, `endDirectoryGroups` from `cutUserAccess` and the identity reconcile, `GET /api/directory-groups`, `GET /api/directory-groups/memberships`, `POST /api/directory-groups/reconcile`), the findings in the hygiene report and `Insights.Findings`; the console's menu 53 (`PAMDIRGRP`) and a group in the request form; three settings; `directory-groups.sh` in CI's `real-software` job. |
| 2026-12-17 | Phase 32, the review's findings: `checkpointState` reads each place on its own (`CheckpointState.Unreadable`, `stage:read place:`), `NewestIn` passes over an object it cannot read, `worm.Bucket.ListAfter` and an incremental checkpoint listing with no page bound, `PAM_EVIDENCE_S3_ALLOW_HTTP`, deadlines on every call, a write believed only when the bucket holds it locked past now (renewed otherwise), `api.RunRecordingSweep` (`pam_rsw` leader lock, `recordedSHA256`), retention sends an aged recording only as its row's bytes, `writeArchive` writes the directory first, `PAM_EVIDENCE_S3_RETAIN_DAYS` at least `PAM_RECORDING_RETENTION_DAYS`. |
| 2026-12-17 | Phase 32: `internal/worm` (`Bucket`: `Check`, `Put`, `PutFile`, `Read`, `ReadAtMost`, `List` of versions, SigV4 by the SDK's signer, path-style; `Keeper`; `Checkpoints`/`CheckpointsAt`, a `checkpoint.Store`) and `worm/wormtest`; `checkpoint.Encode`, `Parse`, `Store`, `ListStore`, `NewestIn`, `CheckStore`; `recording.Keeper`, `proxy` configs' `Keeper` and `recordChain.append(path, sum)`; `api.Options.Evidence` and `RecordingKeeper`, `api/evidence.go` (`keepRecording`, `RecordingNotKept`), `writeArchive`, `CheckpointState.Source`; `evidence.FileArgs.Read`, `ParseHead`; `PAM_EVIDENCE_S3_*`; `-verify-checkpoints` and `-verify-export` read `s3://`; `recording.bucket_failed`, `audit.checkpoint_failed stage:bucket`; the retention worker sweeps at start; `.github/scripts/real-software/evidence-worm.sh`. |
| 2026-12-17 | The review of Phase 31: `auth.NamespaceGranted` reads only rows that permit use, and `api.runKubectl` asks it; `handleK8sExecSession` makes the token and dials under a context the connection's end cancels; `store.Credential.MintsTokens`, refused at reveal, checkout and the application-secrets API and left out by `escrow.Gather`; `k8s.ParsePodLogin` and the minter named in a pod login, the terminal passing `cred_user`. |
| 2026-12-17 | Phase 31: exec sessions in pods for people. `k8s/exec.go` (`ExecPod`, `ExecStream`, `PodRef`, `ExecCommand`), `k8s.RequestBoundToken`, `CreateBindingSecret`, `DeleteSecret`; `k8stest` binds, refuses a token whose Secret is gone and serves pods/exec over WebSocket; `proxy/k8sexec.go` (`serveK8sExec`, `mintSessionToken`, `k8sRefusal`), the pod login in `lookupTargetCred`, `admitRequest.namespace` and `gateNamespace`, `proxyable` given the credential; `auth.NamespaceGranted`; `store.SecretTypeK8sTokenRequest` on the server's credential API (`template`), namespaces on a person's grant to a `kubernetes` target; `POST /api/ssh-token` and the terminal take `pod`; `PAM_K8S_EXEC_SESSIONS`; the audit rows above; `deploy/k8s/k8s-exec-session-rbac.example.yaml`. No store method, no migration. |
| 2026-12-17 | Phase 30: `internal/webproxy` (`ParseLogin`, `FormLogin`, `RequestLine`, `StripResponse`; `webtest`, a console with a CSRF-guarded form), `proxy.WebProxy` (`PAM_WEB_ADDR`), `auth.SessionScopeWeb` / `Principal.WebOnly` / `ScopeWeb`, `POST /api/web-token`, `store.Target.WebLogin` (migration `0102`), `web` as a target protocol and a restriction kind, `web.session.*` in the session index, the analytics and the SIEM mapping; `.github/scripts/real-software/web-session.sh`. |
| 2026-12-16 | Phase 29: `internal/mysqlwire` (both sides of the MySQL protocol; `mysqltest`, a server in process that checks the scramble, and `RealServer` for CI), `proxy.MySQLProxy` (`PAM_MYSQL_ADDR`), `rotate.MySQLConnector` (rotator and verifier for `mysql`), `api.Options.DBUpstreamTLS` and `databaseUpstreamTLS` in main; `mysql` as a target protocol and in the session index; the agent broker's `mysql` kind and `internal/agents/mysqlexec`; CI's `mysql` job. |
| 2026-12-16 | Phase 28: `internal/keyscan` (`Command`, `Parse`, `Judge`, five checks), `store.SSHKeyStore` (3 methods; migration `0101`, `ssh_key_scans`, `discovered_ssh_keys`), `api/ssh_keys.go` (`POST /api/targets/{id}/scan-ssh-keys`, `GET /api/standing-ssh-keys`, `RunSSHKeyScanWorker`, `managedKeys`), the findings in the hygiene report and `Insights.Findings`; the console's menu 52 (`PAMSSHKEY`); `.github/scripts/real-software/ssh-key-discovery.sh`. |
| 2026-12-16 | Phase 27: `sshca.TransitSigner` and `sshca.PKCS11Signer` (build tag `pkcs11`, a stub otherwise), each an `ssh.Signer` with no method a key could leave by (`TestAProviderHasNoWayToReadAKeyOut`); `sshca/sshdtest` (a real, unprivileged OpenSSH server, `PAM_TEST_SSHD`) and `sshca/transittest`; `config.SSHCAEnabled`; `PAM_SSH_CA_PROVIDER` and its settings; `.github/scripts/real-software/vault-ssh-ca.sh`. |
| 2026-12-16 | Phase 26: `store.RotationNoticeStore` (8 methods), `RotationSubscription.Covers`, `store.WithRotationCause`; `RotateCredentialSecret` and `SwapCredentialSecret` write a rotation's notices in its transaction (`pgstore.inRotation`, `noteRotation`; migration `0100`, `rotation_subscriptions`, `rotation_notices`); `internal/rotationnotice` (`Body`, `CheckURL`, `Sender`, `Backoff`); `api/rotation_notices.go` (`/api/rotation-subscriptions`, `/api/rotation-notices`, `RunRotationNoticeWorker`, `sendRotationNotices`); the causes named at each rotation call site; the console's menu 51 (`PAMROTNTC`). |
| 2026-12-16 | Phase 25: `auditchain.Chain.Reaches` (`reach.go`: the row a signed head names against the row the chain holds, through a retention anchor when one is past it); `internal/checkpoint` (the file, `Write`, `List`, `Newest`, the offline `Check`); `api/checkpoint_worker.go` (`RunCheckpointWorker`, `exportCheckpoint`, `checkpointState`), `GET /api/audit/verify` answers `checkpoint` and 409 when unreached; `PAM_AUDIT_CHECKPOINT_DIR`, `_INTERVAL_MIN`; `pam-server -verify-checkpoints`; the metrics `pam_audit_checkpoints_total`, `pam_audit_checkpoint_unreached_total`, `pam_audit_checkpoint_last_id`; `audit.checkpoint_unreached` is an exact finding in `internal/ocsf`. |
| 2026-12-16 | Phase 24: `proxy/mssqlproxy.go`, `serverPreLogin` answers a client's PRELOGIN in a tabular-result packet (`0x04`, MS-TDS 2.2.4.1), not a PRELOGIN one, which a real driver refuses; `proxy/mssql_live_test.go` (`TestMSSQLGatewayLive`, `PAM_TEST_MSSQL_URL`) and `mssql_driver_test.go` (`TestARealDriverAtTheGateway`) put `go-mssqldb` in front of the gateway; `.github/scripts/real-software/extension-chromium.{sh,mjs}` and `external-secrets.sh`. |
| 2026-12-16 | Fix: `proxy/dbzsp.go`, `pgSimpleExec` waits for the sign-in's `ReadyForQuery` (`pgUntilReady`) before it sends its statement and reads that statement's own result, under the dial timeout; `dialUpstream` stops at `AuthenticationOk`, so the first `ReadyForQuery` was being read as the statement's. |
| 2026-12-15 | Phase 23: `api/scim_groups.go` (`/scim/v2/Groups`, `/scim/v2/ResourceTypes`, `scimGroupsAuth`, `scimManages`, a request read whole into a `scimGroupPlan` before anything is written) and `api/user_groups.go` (`PUT /api/users/{id}/groups`; `changeGroups`, the one way a row's groups change, which reads the person's reach before and after and ends the sessions out of it; `rowGroupName` refuses a role's or a profile's name); `store.ScimGroup`, `ScimKey.ManageGroups`, `UserStore.UpdateUserGroups` (a change under the row's lock, which also takes what it removed from `signin_groups` and from the person's `sessions.groups`) and `ListUsersInGroup`; migration `0099` (`scim_groups`, `scim_keys.manage_groups`, a GIN index on `users.groups`); the actions `user.groups_changed` and `scim.group_*`; the console's `PAMCHGGRP` (users, `9=Groups`) and the SCIM key screens' *Manage groups*. |
| 2026-12-14 | v0.3.1 fixes: the agents' door's TLS (`program.doorTLS`, a clone of the door's configuration per connection); `-rotate-kek` opens each kept version under the AAD it was sealed with; `PAM_CLIENT_CERT_PROXIES` and `clientcert.ParseProxies`, `FromRequest` reads a header only from those TCP peers; `PAM_CLIENT_CRL_FILE` holds one CRL per client CA, and a certificate is held to its issuer's; `issueSessionBound` carries the principal's `CertSHA256` into every token it makes, `createPersonalToken` refuses a certificate-bound principal, and both proxies admit one only as the in-portal terminal's token at the loopback door; `gateSharedAccountReach` before an attachment, and the home gated at creation; `users.signin_groups` (0097), `User.SignInGroups`, `SetUserSignInGroups`, recorded by `issueSessionWith` at a full sign-in and replaced by reconciliation, read by the resolver for a personal token, a row token and `PersonNamed`; `escrowExport` writes `escrow.export_started` (`recordEscrowIntent`) before `escrow.Gather`, which `TestVaultOpensAreRecordedFirst` now reads as an opening; `Gather` leaves DoubleLocked credentials out; `escrow.ParseExclude` and `Unmatched`; the tunnel's `captureGuard`: a capture write error is `session.record_failed`, once, and ends the tunnel under `PAM_REQUIRE_RECORDING`; `SessionChangeOf` counts `session.denied` (and `access.denied` with a protocol) naming a target as refused, the gateway's rows carry `protocol:`, and 0098 rebuilds the index. |
| 2026-12-13 | Phase 22: `internal/aesgcm` (every AES-GCM envelope through `cipher.NewGCMWithRandomNonce`, the same bytes), `internal/fips` (`Build`, `SSH`, `TLS`, `Groups`, `Refuse`, `HMACKeyTooShort`) and `fips/fipstest`; `cmd/pam-server/fips_enforced.go`; `acceptWebSocket`; TOTP, RADIUS, PostgreSQL MD5, WinRM NTLM and short HMAC secrets refused in the FIPS build; the cipher profile on every listener. See [FIPS](FIPS.md). |
| 2026-12-13 | Phase 21: the `tcp` protocol (`api/targets.go`; `secretTypeFitsProtocol` refuses every credential on it); `lookupTargetCred`'s placeholder for it, admitted through every gate and decrypting nothing; `proxy/tcptunnel.go` (`serveTCP`, `tunnel`: its own host and port only, a live session with its deadline and idle clock, `session.end sent: received:`), `proxy/pcap.go`; `PAM_TCP_CAPTURE`, `PAM_TCP_CAPTURE_MAX_MB`; the agents' inventory never maps a `tcp` target (`inventory.kindOf`). |
| 2026-12-13 | Phase 20: `internal/escrow` (`Gather` over the one inventory and shared accounts, `Seal`/`Open`: AES-256-GCM under a key wrapped by RSA-OAEP-SHA256, the header as AAD), `api/escrow_worker.go` (`RunEscrowWorker`, `escrowExport`, `escrow.export` before the file, `escrow.export_failed`, alerts), `pam-server -open-escrow FILE -key KEY`, `PAM_ESCROW_*`. |
| 2026-12-13 | Phase 19: `internal/clientcert` (a CA pool, a CRL re-read on change, the name mapping, `FromRequest`), `sessions.cert_sha256` (0096), `Session.CertSHA256`, `Principal.CertSHA256`; `api/cert_signin.go` (`POST /api/login/certificate`, `CertificateStill`, held at every request in `sourceGates`), both proxies refuse a certificate-bound token (`gateNarrowScope`); `PAM_CLIENT_*`; the agents' door takes X.509-SVIDs (`jwtid.VerifyX509SVID`, `agentid.JWTVerifier.VerifyX509`, `proof:mtls`). |
| 2026-12-13 | Phase 18: `shared_accounts` and `credentials.shared_account_id` (0095); `SharedAccount`, `SharedAccountStore` (seven methods), `Credential.SharedAccountID`; `SharedAccountAAD`, `SecretAAD` at every decrypt and seal of a held credential; the stores redirect an attachment's reads and writes (`UpdateCredentialSecretEnc`, `RotateCredentialSecret`, `SwapCredentialSecret`) to its account; `api/shared_accounts.go` (`/api/shared-accounts`, `/api/credential-groups/{id}/share`, `rotationAtHome`, `sharedAccountGate`); `maint.RotateVaultKEK`'s sixth kind; the `shared_account.*` actions; console menu 50. |
| 2026-12-13 | Phase 17: `session_index` + `session_index_state` (0093) kept by every append in its transaction (`store.SessionChangeOf`, one reader for both stores) and caught up at `Open`; `SearchSessions`, `QueryAudit`; `GET /api/history` (`history.search`), `GET /api/audit` filters; `audit_anchor` (0094), `ChainAnchor`, `LastChainBefore`, `CutTrail`, `auditchain.Anchored`, `ActionTrailCut`, `Chain.SignAt`; the retention worker's `cutTrail` and `sealPack`; console menu 49. |
| 2026-12-13 | Phase 16: groups as grant subjects — `store.GrantSubjectGroup` on grants, safe memberships, label and restriction rules (migration `0092`, which also gives `sessions` its `groups` and rows' approver groups one spelling); `auth.CanonicalGroup(s)`, groups in `GrantSubjects` and `SubjectMatches` (never an agent's); every sign-in source keeps its groups on the principal and `issueSession` on the session; `auth.DirectoryGroups` and `session.revoked … reason:directory-groups-changed`; `restrict.Subject.Groups`. |
| 2026-12-13 | Phase 14: `PAM_API_KEY_MODE` read by the server (a shared setting; `serverBootstrapGate`, `auth.bootstrap_refused` in the server's vocabulary); `-rotate-kek` runs the agent broker's walk (`program.RotationWalk`, `agents/store/pgstore.HasTables`); `auth.ReachEstate`/`LoadReachEstate` (the ranking reads the estate once); `Principal.KeyExpiresAt`, `ssh_login_keys.expires_at` (migration `0091`), `SSHLoginKey.Expired`, the proxy's `reason:key-expired`; `toolchain go1.27.5`, `golang.org/x/net` v0.64.0, both build images on Go 1.27.5. |
| 2026-12-12 | Phase 15's runs on the Mac mini: migration `0090` and `mfa_enrollments.sealed_as` (0083 keeps the spelling a TOTP secret was sealed under; `store.MFASecretAAD` opens it, `-rotate-kek` seals it under the one name); `keycustody.Ensure` names `pam-server -rewrap` for a `v1:` key (`vault.IsV1`). |
| 2026-12-12 | The audit of 2026-12-12 (SECURITY-GAPS, EC and ED): a rotation of a person's token and a revocation of their sign-ins remove their personal tokens and their SSH sign-in keys (`endStandingSignIns`, `forgetRememberedBrowsers`; `token.revoke` and `ssh_key.remove` carry `reason:`); `authenticateKey` counts every offered key against the proxy's limiter. |
| 2026-12-10 | The audit of Phases 8 to 13 (SECURITY-GAPS, DO to EA): migration `0089` (rescues and remembered browsers by name, managers and live requesters in one spelling), `0083` no longer needs `agent_keys`; `POST /api/mfa-rescues`, `GET /api/ssh-keys`, `DELETE /api/ssh-keys/{id}`; store: `ExportAuditActor`, `ForgetMFA`, `DeleteExpiredSignInState` (285 methods), `ListSSHLoginKeys("")`; no narrow session reaches `/api/me/tokens` or `/api/me/ssh-keys`; `session.revoked` gains `remembered:` and, on a revocation, `tokens:`; `token.revoke … reason:login-revoked`; `ssh_key.remove … by:administrator`; the key path at the proxy is throttled and takes no `ssh-rsa`; `analytics.VolumeSignals`, a call keyed with its actor; `AgentDoor.Admit` reads a stop; the ranking's `directory` and `every_agent` rows. |
| 2026-12-10 | Phase 13: one engine for people and agents (the agent broker's signals, a call counted once), findings filtered, `GET /api/access/ranking`, `Insights`; `access.ranking_query`. |
| 2026-12-10 | Phase 12: login lifetime and idle timeout, the second-factor window, rescues, SSH and FIDO2 keys at the proxy (migrations `0085`–`0088`, five settings, `PersonNamed`, `admitPrincipal`); the audit vocabulary's new actions. |
| 2026-12-10 | Phase 11: personal tokens (`PersonalTokenStore`, migration `0084`, `/api/me/tokens`, `/api/tokens`, `PAM_PERSONAL_TOKEN_MAX_DAYS`); the bearer prefixes (`auth/tokens.go`). Phase 10: the agent door refuses a stopped target (DK). |
| 2026-12-10 | Phase 9: one name per person. `CanonicalName` from every sign-in source and in every stored name (`personName`, `subjectName`); `SubjectMatches`/`GrantSubjects` canonical; migrations `0082`/`0083`; `-one-name`. |
| 2026-12-10 | Phase 8: one of each. `internal/auth/gate.go` (the door options), `ratelimit.ClientIP` and `NewWindow`/`Exceeded`, `alert`'s one signed webhook and `PAM_ALERT_WEBHOOK_SECRET`, `cmdguard.Load`/`Watch`/Windows checks, the one `k8s` client (`Client.Run`), `evidence/evidencetest`. |
| 2026-12-07 | Phase 7, step 3: `api.Options.AgentBroker` mounts the agent broker's console and API under `/agents/` (`agentsMount` in `pam-server`, 503 until it is built); archgen lists a pattern without a method as `ANY`. |
| 2026-12-07 | Phase 7, step 2: `config.SharedSettings` (16), `sharedSetting` (trimmed), `takeShared` in `pam-server`; the agent broker follows `ValidateBootstrapAPIKey`. |
| 2026-12-07 | Phase 6, step 4c: `internal/evidence` (moved; `Scope`, `CheckFile`), the server's pack export, `-verify-export`, `JoinFrozenChain`. |
| 2026-12-07 | Phase 6, step 4b: `pam-server`'s `oneStream` (either program's settings, `siem.cursor`, `takeOverCursor`); the agent broker's `Options.SIEM`. |
| 2026-12-07 | Phase 6, step 4a: `auditfwd` is the one SIEM engine (`Exporter`, `NewSyslog`, `NewHTTP`, `ServerSource`); `SwapSetting`. |
| 2026-12-07 | Phase 6, step 3c: invariant 4 covers sessions, capabilities and each brokered command (record first, refuse without it); `vault.kek_rotation_started`; `listener.auditErr`. |
| 2026-12-07 | Phase 6, step 3b: `TrailReadStore` (8), `ReserveAuditIDs`, `TrailJoinedAction`; `api.TrailSigners`, one for both programs in `pam-server`. |
| 2026-12-07 | Phase 6, step 3b: `trailSigners`, the trail signed under the signer lineage (`auditchain.Signers`); the head answers the lineage. |
| 2026-12-07 | Phase 6, step 3a: the one trail (`TrailStore`, `OpenTrail`, migration `0081`, `chain`); the head and verify handlers over it. |
| 2026-12-07 | Phase 6, step 2: `ocsf` is both programs' (`Map`, `MapAll`, `IsFinding`, `Record`, `Product`); schema 1.3.0. |
| 2026-12-07 | Phase 6, step 1: `auditchain` is the one library; the server's copy is `auditchain/legacy` (verify only, and the primary trail's checkpoint). |
| 2026-12-07 | Phase 5, step 5c: `AdmitIDs`, `UsableIDs`; `ListAgentGrants`, `DeleteAgentGrant`; migration `0080`. |
| 2026-12-07 | Phase 5, step 5b: grants of subject type `agent` match agents alone and gate no person; `AgentDoor.Admit`. |
| 2026-12-07 | Phase 5, step 5a: the server's store carries the agent broker's inventory columns and `AgentInventoryStore` (9 methods); grants of subject type `agent`. |
| 2026-12-07 | Phase 5, step 4: this server's own broker (`broker`, `policy`, `agentid`, `mcp`, its routes, settings, store methods and console screens) is deleted; `AgentDoor` and the read-only chain stay. |
| 2026-12-07 | Phase 5, step 3: `AgentDoor`, this server's agent door for the agent broker in this process. |
| 2026-12-07 | Phase 5, step 2: `main` runs the agent broker (`agentBrokerConfig`, `program.Run`) with `PAM_POLICY_FILE`; `PAM_AGENT_BROKER_LISTEN_ADDR`. |
| 2026-12-07 | Phase 4, step 4: `PAM_AGENT_BROKER_URL`; `/api/me`'s `agent_broker_url`; the portal's menu 43. |
| 2026-12-07 | Phase 4, step 3: `users.groups` (migration `0079`); `ApproverGroups` includes a person's groups; one table of people for both programs. |
| 2026-12-07 | Phase 4, step 2: `Principal` gains `Groups` and `Bootstrap`; the agent broker resolves people with this resolver. |
| 2026-12-07 | Phase 4, step 1: `internal/auth` is both programs' vocabulary; `CapManageAgents` is the agent broker's. |
| 2026-12-07 | Phase 3: the migration runner takes tracks; one history for both programs (`MigrateTracks`, `adoptHistory`). |
| 2026-12-07 | Phase 3, step 4: migration `0078`, the agent broker's columns on `targets`, `credentials` and `target_grants`. |
| 2026-12-07 | Phase 3, step 3: `pgstore.Migrate`; `key_material` holds the agent broker's keys too. |
| 2026-12-07 | Phase 2: `vault` serves both programs; `ReadsV1`, `IsCurrent`, `KEKOptionsFromEnv` and the test-only `vaulttest`. |
| 2026-12-07 | Where it meant the running server, "PAMv1's own" now says "the server's own". |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
