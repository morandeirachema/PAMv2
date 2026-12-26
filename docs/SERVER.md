# The server (`pam-server`)

> 🧭 **This is the server of [PAMv2](../README.md)**, the program `pam-server`: the half of
> PAMv2 that people use. The [agent broker](AGENT-BROKER.md) is the other half, and
> PAMv2's [roadmap](../ROADMAP.md) merges the two. The server was a project of its own,
> PAMv2, until 2026-12-04; its record is kept for reference in
> [docs/history/](history/PAMv1-ROADMAP.md).

> ⚠️ **Alpha · for learning purposes.** This is an educational project built to explore how a
> Privileged Access Management system works end to end. It has **not** been audited by
> anyone outside the project and is **not** production-ready — do not use it to guard real
> privileged credentials. Use it to learn, experiment and contribute.
>
> 🟢 **Living document** — updated in the same change as the code, without a
> separate ask (the policy is in the [documentation hub](README.md)).

[![CI](https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg)](https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.4.7-2c6d5c.svg)](../CHANGELOG.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](../LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white)](https://go.dev/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-hardened-336791.svg?logo=postgresql&logoColor=white)](https://www.postgresql.org/)

## TL;DR

- **What it is.** A Privileged Access Management system in Go and PostgreSQL, built to learn how one works end to end. Alpha, not production-ready.
- **The idea.** Credentials live in a vault. A broker sits between the person (or AI agent) and the machine, injects the secret into the connection just-in-time, and records the session. The requester never sees the password.
- **What it brokers.** SSH, PostgreSQL, SQL Server, MySQL, WinRM, telnet, Kubernetes operations and shells in pods, web consoles, and RDP/VNC and SSH in the browser, plus tool calls from AI agents under policy.
- **What surrounds it.** Roles and custom profiles, AD/Entra/OIDC/SAML login with MFA, approvals, safes, break-glass, a tamper-evident audit trail and session recordings.
- **Try it in a minute, no database:**

  ```bash
  go build ./cmd/pam-server
  export PAM_MASTER_KEY=$(./pam-server -genkey) PAM_API_KEY=demo-key PAM_DATABASE_URL=memory
  ./pam-server      # console and API on :8080, SSH proxy on :2222
  ```

- **Where next.** [Quickstart](#quickstart) for the full stack, the [documentation hub](README.md), PAMv2's [roadmap](../ROADMAP.md) and [changelog](../CHANGELOG.md).

Open-source **Privileged Access Management** (PAM) in Go. PAMv2 keeps privileged
credentials in a hardened vault and then puts a **broker** between the requester and the
machine: it authenticates the requester, decrypts the secret **just-in-time**, injects it
into the connection itself, and records everything. The password reaches the target — it
never reaches the person (or, now, the **AI agent**) who asked. On top sits an
unapologetically **AS/400 / IBM 5250 green-screen console**, because touching a PAM should
*feel* serious.

> **The one idea.** *Trust the chokepoint, not the requester.* Every privileged action —
> a human SSH session, a Windows command, an AI agent's tool call — flows through one
> audited control plane that holds the secret and hands back only the result. Take away the
> credential from the requester and most of the attack surface goes with it.

<p align="center">
  <img src="img/portal-main-menu.svg" alt="PAMv2 AS/400 / 5250 green-screen main menu" width="720">
  <br><em>The management console — an AS/400 / IBM 5250 green-screen, keyboard-first (the mouse is optional).</em>
</p>

Built phase by phase with a single rule: **every phase is functional end to end** — it
runs, passes tests, and deploys as Infrastructure-as-Code. The current release is PAMv2's
**[v0.4.7](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.7)** (2026-12-26), which
publishes this program with the agent broker in it. What the server does: **JIT session
brokering** for SSH, PostgreSQL, WinRM and in-portal RDP and SSH; **RBAC + custom profiles** with
AD/Entra/OIDC login and TOTP MFA; **break-glass** with M-of-N quorum unseal; **safes** and
dependent-account propagation; **Zero Standing Privilege** via ephemeral SSH certificates;
**supervised sessions** (live watch, command control, in-session step-up, a cluster-wide
kill switch); **AI agents** through the agent broker it runs in its own process (policy over the tool
*and its arguments*, JIT server-side execution, a verifiable audit chain, MCP transport,
SPIFFE identity);
**access governance** (certification campaigns, an ITSM gate, N-of-M approvals, vendor
contract grants); **privileged threat analytics** and an **identity blast-radius / CIEM
engine**; OT adaptation and NIS2 tooling; and the full **5250 console**, keyboard-first.
It is an **alpha, educational** codebase, self-audited but unaudited by outsiders: read it,
run it, learn from it, and don't trust it with real secrets.

🔎 **Live overview:** [interactive project page](https://claude.ai/code/artifact/a1b34e5b-cd84-4fc7-8389-ebb1897495f7) — what works, architecture and roadmap at a glance &nbsp;·&nbsp; 📖 **[Léelo en español →](SERVER.es.md)**

**On this page**

- [TL;DR](#tldr)
- [Documentation](#documentation)
- [Architecture](#architecture)
- [How just-in-time injection works](#how-just-in-time-injection-works)
- [What works today](#what-works-today)
- [Roles, users & profiles](#roles-users--profiles)
- [Connect through the proxy (JIT injection)](#connect-through-the-proxy-jit-injection)
- [Roadmap](#roadmap)
- [Coverage vs. commercial PAM (CyberArk, Wallix, …)](#coverage-vs-commercial-pam-cyberark-wallix-)
- [Quickstart](#quickstart)
- [Configuration](#configuration)
- [Verifying a release](#verifying-a-release)
- [Break-glass procedure](#break-glass-procedure)
- [Security model & hardening](#security-model--hardening)
- [OT / industrial environments](#ot--industrial-environments)
- [NIS2](#nis2)
- [Development](#development)
- [License](#license)

## Documentation

**[📚 Documentation hub](README.md)** — living docs with reading paths by
audience (new / operator / admin / developer / auditor / OT). Start there, or jump to:

- **[Sysadmin Guide — how it works](SYSADMIN-GUIDE.md)** — best first read: what PAMv2 does, how the pieces fit, and copy-paste `curl`/`ssh` recipes. The mental model + runbook.
- **[User Guide](USER-GUIDE.md)** — operators / auditors / approvers: signing in, connecting through the proxy, per-role abilities.
- **[Administrator Guide](ADMIN-GUIDE.md)** — the full reference: deploy, configure (every flag), manage targets / credentials / users / roles, break-glass, logging & audit.
- **Architecture & code** — **[high level](ARCHITECTURE-HIGH-LEVEL.md)**, **[low level](ARCHITECTURE-LOW-LEVEL.md)** (the fullest map), **[code-derived diagrams](ARCHITECTURE-DIAGRAMS.md)** (CI-enforced current), and the **[Code Guide](CODE-GUIDE.md)** (narrative walkthrough — for contributors).
- **Security & ops** — **[Security Gaps](SECURITY-GAPS.md)** (self-audit) · **[Protocols & Crypto](PROTOCOLS-AND-CRYPTO.md)** (every protocol and cipher, and where verification is opt-in) · **[Requirements](REQUIREMENTS.md)** · **[Ports & Flows](PORTS-AND-FLOWS.md)** · **[Backup & Restore](BACKUP-AND-RESTORE.md)** · **[External-Infra Gaps](EXTERNAL-INFRA-GAPS.md)**.
- **Compliance & landscape** — **[OT Deployment](OT-DEPLOYMENT.md)** · **[NIS2 Compliance](NIS2-COMPLIANCE.md)** · **[Related PAM projects](RELATED-PROJECTS.md)** (open-source & commercial landscape).
- **Project meta** — **[CHANGELOG.md](../CHANGELOG.md)** (releases) · **[CONTRIBUTING.md](../CONTRIBUTING.md)** · **[SECURITY.md](../SECURITY.md)** (private vulnerability reporting).

## Architecture

Requesters — human or machine — never touch the data zone or the targets directly. The
control plane brokers everything; the vault is the only thing that can turn ciphertext back
into a usable secret, and only for the length of a dial.

```mermaid
flowchart TB
    subgraph REQ[" Requesters · untrusted "]
        direction LR
        OPS["Operator / Admin<br/>portal · ssh · REST"]
        AGENT["AI agent<br/>key / SPIFFE SVID"]
        AUD["Auditor<br/>reads the trail"]
    end

    subgraph CP[" PAMv2 control plane · trusted "]
        direction LR
        API["Portal + REST API<br/>authn · RBAC · audit"]
        PROXY["Session proxy<br/>JIT injection · recording"]
        BROKER["Agent broker, in-process<br/>policy · JIT · MCP"]
        VAULT["Vault<br/>AES-256-GCM envelope"]
    end

    DB[("PostgreSQL<br/>hardened · encrypted")]

    subgraph TGT[" Targets · IT / OT "]
        direction LR
        LNX["Linux<br/>SSH"]
        WIN["Windows<br/>WinRM · RDP"]
    end

    OPS --> API
    OPS --> PROXY
    AGENT --> BROKER
    AUD --> API
    API --> VAULT
    PROXY --> VAULT
    BROKER --> VAULT
    VAULT --> DB
    API --> DB
    PROXY --> LNX
    PROXY --> WIN
    BROKER --> LNX
    BROKER --> WIN
```

## How just-in-time injection works

Four moves, one guarantee: the requester is authenticated but never learns the target's
credential. The secret exists in plaintext only inside the control plane, only after every
authorization gate has passed, and only for the upstream dial.

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant PX as PAMv2 proxy
    participant V as Vault
    participant T as Target (SSH)
    participant A as Audit

    Op->>PX: ssh root@web-01@pam-host<br/>(password = PAM key)
    PX->>PX: authenticate · RBAC · grants · approval
    PX->>V: fetch + decrypt credential (JIT)
    V-->>PX: plaintext secret (in memory only)
    PX->>T: dial + authenticate upstream
    PX->>A: session.start + recording hash
    T-->>Op: brokered, recorded I/O
    Note over Op,T: the operator never sees the secret
    PX->>A: session.end (on close)
```

The agent broker it runs makes the same move for a tool call: policy decides `allow / deny /
require-approval` on the tool **and its arguments**, an approved call runs server-side with a
JIT credential, and the agent receives only the result.

## What works today

What the server does, grouped by area. Every capability is exercised by tests and deploys as code.

### Identity & access

- **Role-based access control + custom profiles** — four built-in roles (`admin`, `user`, `auditor`, `approver`) plus **custom permission profiles**: name any capability set (`read_inventory`, `manage_credentials`, `connect`, `reveal_secret`, `read_audit`, `approve`, …) and assign it to a user like a role. A single role/profile→capability matrix is enforced by *both* the REST API and the SSH proxy; admins mint per-user access tokens (stored only as SHA-256); every denial is audited under the real username. An administrator can **lock** an identity (reason, optional `until`) — its token, sessions and new logins stop at once — and **rotate** its token; tokens can carry an expiry (`PAM_USER_TOKEN_TTL_HOURS`).
- **AD, Entra ID, OIDC & SAML single sign-on** — sign in with an AD username + password over **LDAPS**, with **Microsoft Entra ID**, via **OIDC Authorization Code + PKCE SSO** (the IdP does the login and its MFA; PAMv2 validates the ID token's RS256 signature against the IdP's [JWKS](https://datatracker.ietf.org/doc/html/rfc7517)), or — for IdPs with no OIDC endpoint, on-prem **AD FS** above all — via **SAML 2.0** with PAMv2 as the Service Provider (SP-initiated; the signed assertion's [XML-DSig](https://www.w3.org/TR/xmldsig-core1/) is verified through a well-audited library). Directory groups / app roles map to the roles, and login issues a short-lived session token that works in the portal and the proxy. Sources compose; local tokens and break-glass remain the emergency path.
- **TOTP multi-factor auth** — self-service enrollment ([RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238), any authenticator app); the secret is stored vault-encrypted and login requires the 6-digit code once enrolled. Single-use **recovery codes** and an optional **require-MFA-for-all** policy (with enrollment-only first sign-in). A deployment, a target or a safe can also demand a **fresh second factor for every session** — a one-time-code prompt at the SSH proxy, or a single-use ticket bound to one target for the database proxies, the RDP/VNC viewer, reveal and checkout (`PAM_SESSION_MFA`).
- **Safes (delegated-access containers)** — group targets into a named **safe** with its own members; a member may connect to **every target in the safe** (an authorization path alongside per-target grants), and a `can_manage` member is a **delegated safe administrator**. Placing a target in a safe restricts it to the safe's members. `POST /api/safes`, `/api/safes/{id}/members`, `PUT /api/targets/{id}/safe`. A grant or membership may carry an **expiry** and a **time frame** (`"Mon-Fri 08:00-18:00 Europe/Madrid"`): outside them it does not admit, and a session admitted under one ends at its edge. `PAM_SESSION_MAX_MIN` / `PAM_SESSION_IDLE_MIN` bound every session's length and idleness. A membership names what it confers: `use` (connect), `retrieve` (reveal / check out) and `approve` (decide the safe's access requests without the global approver role).

### Sessions & the JIT proxy

- **Session proxy with JIT injection** — operators connect through an SSH gateway; the proxy authenticates them, pulls the credential from the vault, **decrypts it only at connection time** (and only after every authorization gate passes), injects it into the upstream session and records everything. Proven end to end by an integration test where the upstream accepts *only* the vaulted password the client never possessed. Upstream host keys can be pinned (`PAM_SSH_KNOWN_HOSTS`); a jump-host/bastion path and read-only **observer** sessions are supported — and for a target PAMv2 cannot dial into at all (NAT, no inbound rule), an **outbound-only endpoint agent** (`pam-agent`) dials out to the SSH gateway and holds a reverse tunnel the proxy brokers the same JIT-injected, recorded session through.
- **Windows targets (WinRM + RDP)** — run commands on Windows hosts via `POST /api/targets/{id}/winrm` (basic or NTLM) or an interactive WinRM loop through the proxy, or broker a full **RDP** desktop through [Apache Guacamole](https://guacamole.apache.org/) (`GET /api/targets/{id}/rdp` WebSocket tunnel, cert-verified by default). The **in-portal viewer is built in** — open *Work with Targets* → option 7 and the desktop renders on a canvas (the portal vendors the Guacamole JS client; guacd itself ships in the deploys). Either way the credential is injected just-in-time (AD-joined accounts work), sessions are audited, and the operator never sees the secret. The **session clipboard is gated** by `PAM_RDP_CLIPBOARD` (`allow`/`readonly`/`deny`, tightenable **per target** — strictest wins) and drive redirection is always disabled — so an RDP session can't be used as an unaudited copy-out/paste-in or file channel — and `PAM_RDP_CLIPBOARD_AUDIT` **records what actually crossed it** (direction, type, size, SHA-256; content only under an explicit opt-in, since a privileged clipboard often holds a just-copied password).
- **Database session proxy (SQL Server)** — the TDS sibling of the PostgreSQL broker (`PAM_MSSQL_ADDR`, e.g. `:1433`): point `sqlcmd` at PAMv2 with `-U '<dbcred>@<target>'` and your PAM key as the password. Same authorization gates, the vaulted SQL login injected into the client's own LOGIN7 just-in-time, **every statement audited** — including the ones drivers send through `sp_executesql`, which a procedure-name-only parser would miss — plus recording, live monitoring, step-up and cluster-wide kill. The TDS codec is hand-rolled (no new dependency) and its tests are pinned to spec-derived byte literals; TLS is available on both legs but is **not** the default: the operator leg is encrypted only when `PAM_TLS_CERT`/`PAM_TLS_KEY` are set — until then the PAM key travels as the TDS password in cleartext — and `PAM_REQUIRE_DB_CLIENT_TLS` makes that fail closed. Proven end to end by a fake upstream that accepts *only* the vaulted secret — **interop against a real SQL Server is not yet verified**.
- **VNC desktops** — brokered through the same [Guacamole](https://guacamole.apache.org/) path as RDP and rendered in the portal (*Work with Targets* → option 7): the vaulted VNC password is injected server-side, the session is audited and recorded, and the clipboard obeys the same gate (`PAM_RDP_CLIPBOARD`, tightenable per target) while VNC's SFTP file channel is forced off. Worth knowing what VNC itself is: plaintext RFB, **no server authentication**, and a password DES-truncated to 8 characters — which is precisely the argument for brokering it rather than exposing it (see [PROTOCOLS-AND-CRYPTO §3.5](PROTOCOLS-AND-CRYPTO.md)).
- **Database session proxy (PostgreSQL)** — point `psql` at PAMv2 (`PAM_DB_ADDR`, e.g. `:5433`) with `user=<dbcred>@<target>` and your PAM key as the password; the proxy runs the same authorization gates as the SSH proxy, injects the vaulted DB credential just-in-time (upstream auth via cleartext / MD5 / **SCRAM-SHA-256**), and brokers the wire protocol — **auditing every SQL statement** (`db.query`) and recording the session. The operator never learns the database password. Proven end to end by a fake upstream that accepts *only* the vaulted secret.
- **Session recording** — every session (stdout **and** stderr, or each SQL statement) captured in [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/), hashed with SHA-256 into a tamper-evident chain, and the hash written to the audit trail. Recording failures are audited, and `PAM_REQUIRE_RECORDING` refuses an unrecordable session outright — on the SSH, WinRM and PostgreSQL proxies **and**,, on the in-portal RDP viewer and the REST WinRM endpoint, checked *before* anything reaches the target.
- **Supervised sessions (live monitoring + command control)** — a supervisor can **watch an SSH, PostgreSQL or WinRM session live** — and the agent broker's `ssh_exec`/`winrm_exec` runs — over `GET /api/sessions/{id}/stream` (Server-Sent Events, `CapReadAudit`); the stream **ends the moment the session does**, so a quiet pane means a quiet session, not a dead one. In an HA deployment both the session **listing and the watch are cluster-wide**: the request can land on any replica, and the hosting replica relays a watched session's output over the store — only while someone is actually watching. A regex denylist (`PAM_COMMAND_DENY_FILE`) **blocks a dangerous command before it reaches the target** on the exec, WinRM and SQL paths — refused and audited (`command.blocked`). A deny file that yields no usable patterns is **fatal at startup** rather than a silently disabled control, so an unmounted ConfigMap fails loudly. Interactive SSH shells use read-only observer mode instead.
- **In-session step-up** — where command control is a hard block, `PAM_DB_STEPUP_FILE` marks statements that **pause for a live supervisor decision** instead of killing the session: the statement waits (audited, visible on the live monitor), an approver allows or refuses it from the console, and the session survives either way.
- **Cluster-wide kill switch** — a kill issued on any replica terminates the session **wherever it is hosted** (published over Postgres LISTEN/NOTIFY), so the kill switch, the revoke cascade, the vendor sweeper and the analytics auto-response all work in HA. Every brokered execution — the REST WinRM endpoint and the agent broker's exec tools included — is a registered, killable, capped session, not just the interactive proxies.
- **SFTP file-transfer control** — SFTP rides an SSH subsystem carrying a binary protocol that command control never saw. The proxy now **parses that stream** to audit every file operation (`sftp.open`/`sftp.modify`), and `PAM_SSH_SFTP` sets the policy: `allow` (forward + audit), `readonly` (**refuse uploads, deletes and renames** with a synthesized permission-denied — the target is never contacted; downloads still work), or `deny` (refuse the subsystem entirely). `PAM_SSH_SFTP_DENY_FILE` adds the other dimension — a **regex denylist over paths** (the same engine as command control), refused in *every* mode including downloads and on both sides of a rename (the classic packet *and* the OpenSSH `SSH_FXP_EXTENDED` operations a modern client actually sends — `posix-rename`, `hardlink`, `lsetstat`), because a path you deny that can still be fetched is not denied at all. And with `PAM_SSH_SFTP_CAPTURE`, the **content itself is recorded**: every transferred file leaves a chunk-log artifact beside the session recordings — sealed under the vault KEK, SHA-256 hash-chained, attributed in the audit trail, and replayable from the console as the reconstructed bytes; a per-file cap refuses (not merely stops recording) anything larger, and an unparsable stream fails closed while capture is on. Closes an otherwise unaudited file-exfiltration path. Proven end to end by a real SFTP client + server exchanging genuine packets through the proxy.

### Vault & credential lifecycle

- **Hardened vault (envelope encryption)** — each secret is sealed with a per-secret [AES-256-GCM](https://pkg.go.dev/crypto/cipher) data key that is wrapped by a **pluggable Key Encryption Key (KEK)**: a `local` key for dev/test, or in production **[HashiCorp Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit)**, **[AWS KMS](https://aws.amazon.com/kms/)**, or an on-prem **HSM via [PKCS#11](https://en.wikipedia.org/wiki/PKCS_11)** (`pkcs11`-tagged build) — the root key never leaves the KMS/HSM. Additional Authenticated Data binds each ciphertext to its owning target (a copied token fails to decrypt); versioned `v2:` tokens enable online KEK rotation.
- **Target inventory & credentials API** — Linux/Windows machines with ssh/winrm/rdp endpoints; credentials are vaulted, listed (never returning secret material), revealed on demand (audited), and deleted. The JSON model *cannot* serialize the ciphertext (`json:"-"`).
- **Credential lifecycle (rotation · reconciliation · checkout · discovery)** — `POST /api/credentials/{id}/rotate` generates a strong secret, sets it **on the target** (SSH `chpasswd` / WinRM `net user` / fresh `ssh_key`), and re-vaults it — the new password is never shown. `/reconcile` verifies the vaulted secret still authenticates and flags **out-of-sync drift**, told apart from a host that did not answer; a password changed on the host is vaulted again in place, once the host has taken it (`/secret`). **Checkout/check-in** grants an exclusive time-boxed lease and rotates the secret on return. **Discovery** (`/api/discovery/scan`) probes hosts for SSH/WinRM/RDP ports and can auto-onboard targets. A background worker rotates aged secrets and reconciles on a schedule; secrets can be rotated the moment a proxied session ends. **Dependent accounts** — declare a credential's consumers (Windows Services / Scheduled Tasks / IIS App Pools) and rotation updates each over WinRM, so rotating a service account doesn't break production.

- **Zero Standing Privilege & operator certificates** — an `ssh_ca` credential stores **no secret at all**: the proxy mints a short-lived SSH certificate just-in-time per session. Operators can also prove possession of their own key and receive a short-lived certificate scoped to one principal and source address, revocable by serial through a published **KRL**. The host and CA keys are held in **shared custody** (vault-encrypted in the database, claimed atomically), so scaling past one replica no longer hands operators a different host key per pod.

### Audit, break-glass & alerting

- **Audit trail** — an append-only record of every sensitive action, with actor attribution, plus a tamper-evident export (`GET /api/audit/export`, JSON/CSV + SHA-256 digest) for incident reporting.
- **Operational logs** — structured [slog](https://pkg.go.dev/log/slog) to stdout, one line per HTTP request and per proxy session, tagged by service (`server`/`api`/`proxy`/`store`); JSON for a SIEM or text for humans (`PAM_LOG_LEVEL`, `PAM_LOG_FORMAT`). Separate from the audit trail; secrets are never logged.
- **Tamper-evident audit chain** — every audit event is HMAC-linked to the previous one, always (since PAMv2's Phase 6; the keys are in shared custody, sealed by the vault, and `PAM_AUDIT_HMAC_KEY` only seeds them), so an edit, a reorder or a deletion is detectable (`GET /api/audit/verify`); an ed25519-**signed head checkpoint** (`/api/audit/head`), archived out-of-band, also catches tail truncation, which a chain alone cannot.
- **Continuous audit→SIEM forwarding** — every event streamed to a collector as it is written (`PAM_AUDIT_FORWARD_ADDR`) in **RFC 5424 syslog, ArcSight CEF or IBM QRadar LEEF**, over UDP, TCP or **TLS with always-on certificate verification** — from a durable cursor with spool-and-retry, leader-locked so N replicas produce one stream. Plus a pull-based **[OCSF](https://schema.ocsf.io/) export** for schema-normalized SIEM ingest.
- **Retention with WORM archiving** — aged recordings and audit rows are swept on a schedule, and with `PAM_RETENTION_ARCHIVE_DIR` set the sweep becomes **archive-then-prune**: rows are exported as digest-stamped JSON Lines and recordings are *moved* into a write-once archive, and the delete runs **only if the archive succeeded** — a broken archive costs disk space, never evidence.
- **Recordings protected at rest** — `PAM_RECORDING_ENCRYPT` seals each recording as chunked AES-256-GCM under a per-recording key wrapped by the same KEK that protects credentials, and `PAM_RECORDING_OPAQUE_NAMES` strips target and actor from the *file name* too (the mapping moves into the audit trail, behind the same capability as replay).
- **Break-glass (v2)** — a sealed emergency key, or **M-of-N quorum unseal** ([Shamir shares](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing) split with `-split-key`; custodians POST shares to reconstruct it). Either way you get a **short-lived, auto-expiring** admin session, and every break-glass access/unseal is loudly audited and **alerted in real time** (webhook, syslog or email).

### Configuration & the management console

- **AS/400 management console** — a full role-aware console in green phosphor: Sign On, a numbered main menu, and menu-driven `Work with…` screens for targets & grants, credentials (reveal/check-out/rotate/reconcile), active sessions (live monitor + kill + a **live watch pane**), 4-eyes access requests (ticket, N-of-M approvals, scheduled windows), users & profiles, MFA, discovery, reconciliation, audit (filter + CSV export), break-glass, **permission profiles**, **system configuration**, **effective config + IaC export**, **application secrets**, **safes**, **certification campaigns**, **risk analytics**, **session-recording replay**, the two human decision points (**approve an agent's parked tool call** · **decide a paused statement**), **vendors & contract grants**, **operator SSH certificates**, **identity blast radius**, **login sessions**, **AI-agent keys** and **delegated agent tokens (RFC 8693)** — numeric options (`2=Change`, `4=Delete`, `5=Display`), F-keys, scanlines. Every shipped capability is operable from the console; nothing is curl-only. It is **keyboard-first** (the mouse is optional): focus lands on each screen's field, `Esc` goes back, `↑/↓` move between rows. The menu shows only what your role permits.

<p align="center">
  <img src="img/portal-app-secrets.svg" alt="Work with application secrets — the 5250 console screen" width="720">
  <br><em>Menu 15 — Work with application secrets</em>: mint app identities and grant them individual credentials (Tier-4).</em>
</p>

- **Hot-swappable configuration** — the identity, SSO and operational-policy settings become editable settings **persisted in the database** and **applied live without a restart** (secrets vault-encrypted at rest, a rejected change rolled back). A read-only effective-config + backend-health screen and an **IaC export** (`env` / Helm / Terraform) round-trip console changes back into code. Bootstrap and networking/TLS deliberately stay environment-only.

### AI agents

PAM for AI agents — the same chokepoint, extended to autonomous tools. Since PAMv2's Phase 5
the server has no broker of its own: it runs the [agent broker](AGENT-BROKER.md) in
its own process when the agent broker's policy file is set (`PAM_POLICY_FILE`), on a port of
its own (`PAM_AGENT_BROKER_LISTEN_ADDR`).

- **Policy over tool + arguments, approvals, a verifiable trail, MCP and workload identity** —
  the agent broker's; its [README](AGENT-BROKER.md) says what each does.
- **The server's targets, under the server's gates** — in this process the agent broker's
  targets, credentials and grants are the server's (one inventory): its `ssh_exec` and
  `winrm_exec` run through the server's agent door, and its other tools open only what that door
  admits. Only a grant to the agent
  reaches, and the target's safe, its protocol policy, access requests (a person's approval of
  the call stands in for one), credential-scoped grants, vendor contracts, the command deny
  list, live supervision and the recording all hold. An agent never receives a secret.
- **The old broker's chain** stays verifiable (`GET /v1/audit/verify`) as a record; since Phase 6
  the one trail names its head.

### OT / industrial & compliance

- **OT session approval (4-eyes)** — gate a target behind an **approved access request**: a user files it, a *different* approver approves (self-approval refused), and only then may the user connect — enforced on the SSH proxy, WinRM **and** RDP, with break-glass as the bypass. Per-target (`require_approval`) or global (`PAM_REQUIRE_APPROVAL`), time-boxed for maintenance windows. A request can also require a **change ticket**: format + webhook validation, re-checked at the moment access is used (`PAM_TICKET_REVALIDATE`), and validated **first-class against [ServiceNow](https://www.servicenow.com/) or [Jira](https://www.atlassian.com/software/jira)**: the ticket's state, its change window, and that it **names the operator**, none of which a 2xx webhook could express.
- **Third-party vendor access gate** — a vendor reaches a target only inside a **time-boxed contract grant** a *customer* approved (never the vendor), with live employment attestation; an offboard revokes every grant and cuts live sessions instantly, a sweeper ends sessions the moment the window closes, and per-vendor evidence exports carry a SHA-256 digest.
- **Access certification with real separation of duties** — periodic campaigns snapshot who has access to what; a dedicated `approver` certifies or revokes each item **without** holding any access-granting capability, and the principal who *created* a grant cannot certify it themselves (revoking your own grant stays allowed — it only reduces access). Campaigns can be **scoped** (by safe or subject) and **scheduled/recurring**, items carry a per-item **reviewer assignment**, and reviewers are **nudged before a campaign lapses**.
- **Identity blast radius (CIEM)** — a read-only AWS IAM effective-permission evaluator over a normalized identity graph: escalation-path traversal, toxic-combination findings, and remediation-as-code that names the earliest edge to cut.
- **Privileged threat analytics** — an explainable behavioral risk scorer over the audit trail (named signals, per-signal caps, re-alert cooldown), **history-aware**: a baseline built from the window preceding the scored one powers a **new-target novelty** signal that stays silent without history (a new joiner is not an anomaly) and a **peer-outlier** signal measured against the group median. The automated response acts only on the actor's own activity and has two rungs: **revoke logins** so the next action re-authenticates (`PAM_ANALYTICS_AUTO_STEPUP`) and **kill live sessions** (`PAM_ANALYTICS_AUTO_KILL`).
- **OT hardening** — per-zone **protocol allowlists** (`PAM_ALLOWED_PROTOCOLS`), read-only **observer** sessions, and an **air-gap mode** (`PAM_OT_AIRGAP`) that makes zero outbound calls. See the [OT Deployment Guide](OT-DEPLOYMENT.md) and the [NIS2 Compliance Pack](NIS2-COMPLIANCE.md).

### Storage & operations

- **PostgreSQL storage** via [pgx](https://github.com/jackc/pgx) with embedded, versioned migrations; an in-memory store for tests and demos; optional **[CloudNativePG](https://cloudnative-pg.io/) HA**.
- **Observability** — a dependency-free [Prometheus](https://prometheus.io/) `/metrics` endpoint (request counts by status, audit volume, break-glass use, rotations, active-sessions gauge), plus a health/readiness split (`/healthz` liveness, `/readyz` checks the database).
- **IaC deployment** — [Docker](https://docs.docker.com/) (distroless, non-root), [docker-compose](https://docs.docker.com/compose/) with hardened Postgres, [Kubernetes](https://kubernetes.io/) manifests under the restricted Pod Security Standard, a **[Helm chart](../deploy/helm/pamv2)**, and a [Terraform](https://developer.hashicorp.com/terraform) module. The release pipeline builds by digest with an **[SBOM](https://www.cisa.gov/sbom), [cosign](https://docs.sigstore.dev/) keyless signature and SLSA provenance** — see [Verifying a release](#verifying-a-release). *Current release: **[v0.1.0](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.0)** (2026-12-06) — the signed image is public at `ghcr.io/morandeirachema/pamv2:0.1.0`, which is what every manifest here pins, so the published-artifact paths below work.*
- **Encrypted secrets in git** — the Kubernetes secret manifest can be sealed with **[SOPS](https://github.com/getsops/sops) + [age](https://age-encryption.org/)**: values are encrypted while `kind`/`metadata` stay reviewable, decrypted at deploy time (`sops -d | kubectl apply -f -`, plaintext never on disk) or natively by Flux / Argo / helm-secrets — so secrets live in the **same IaC repo** without leaking. See **[deploy/k8s/sops/](../deploy/k8s/sops/)**.
- **Or source secrets from CyberArk Conjur** — as a runtime alternative to SOPS, set `PAM_CONJUR_URL` and PAMv2 fetches its own bootstrap secrets (master key, API key, DB URL, …) from **[Conjur](https://github.com/cyberark/conjur)** at startup, authenticating with a host API key or a **Kubernetes `authn-jwt`** projected token — so no bootstrap secret lives in Git at all. With `PAM_CONJUR_REFRESH_MIN`, the secrets that can honestly change on a running server (`PAM_API_KEY`, `PAM_BREAK_GLASS_KEY_HASH`) are **re-read periodically without a restart**; the KEK, database URL and audit-chain keys stay pinned to a restart by design. Both mechanisms ship; SOPS stays the zero-dependency default. See **[deploy/k8s/conjur/](../deploy/k8s/conjur/)**.

### WALLIX-parity pass

- **Session probe** — `pam-agent` in probe mode inside a brokered Windows desktop: process, window and connection events as a sealed, hash-chained artifact beside the recording, and block or notify rules enforced in the session.
- **RADIUS** — a login source behind the directory, or the second factor a directory user's code is checked against, with Access-Challenge answered from the sign-on screen.
- **Sub-protocol rights** — per target and per grant: shell, exec, SFTP, port forwarding, X11, and RDP drive, printer and audio, under deployment-wide ceilings.
- **Host keys pinned on first contact** — each SSH target's key stored on first use and checked after (`PAM_SSH_HOST_KEY_CHECK`).
- **Approval depth** — approver comments, a shorter granted duration, request timeouts, and cancelling an approved request mid-session.
- **Restriction rules** — per user or role, a regex over the command on each sub-protocol and SFTP size rules, to kill or notify.
- **Login banner and recording consent**, **reports** (277: unused users and targets, connection statistics, critical targets, a daily digest) and **bulk inventory CSV** import and export.
- **Telnet targets** with SEND/EXPECT startup scenarios, **ICAP scanning** of desktop transfers and the clipboard, and **portable recording archives**.

## Roles, users & profiles

Four built-in roles, enforced identically by the API and the proxy, plus custom profiles:

| Role | Can | Cannot |
|---|---|---|
| `admin` | manage targets/credentials/users, reveal secrets, connect, read audit, manage config/profiles | — |
| `user` | connect to targets through the proxy, read the inventory | manage, reveal, read audit |
| `auditor` | read the inventory and the audit trail | manage, reveal, connect |
| `approver` | read inventory + audit, approve access requests | manage, reveal, connect |

Need something in between? Define a **custom profile** — a named capability set — and assign
it like a role (menu 12, or `POST /api/profiles`). The four built-ins stay unchanged.

An admin creates a user and receives that user's access token **once**:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
  -d '{"username":"alice","role":"user"}'
# → {"id":1,"username":"alice","role":"user","token":"pamt_…"}   (store it now)
```

The user then presents that token as `X-API-Key` (portal Sign On) or as the SSH proxy
password. The bootstrap `PAM_API_KEY` is the `admin` identity; the break-glass key is also
`admin` (audited loudly). For directory-backed sign-in, AD/Entra/OIDC map directory groups to
these same roles.

## Connect through the proxy (JIT injection)

Once a target and its credential are vaulted, operators reach the target **through** PAMv2 —
the secret is decrypted only for the upstream dial and is never shown:

```bash
# username selects the target; SSH password is your PAM API key (or per-user token)
ssh -p 2222 web-01@pam-host                 # first credential of target "web-01"
ssh -p 2222 root@web-01@pam-host            # a specific credential (user "root")
```

The proxy authenticates you, pulls `root`'s password from the vault, injects it into the
upstream SSH connection, records the session (asciicast v2) with a SHA-256 in the audit trail,
and proxies your I/O. You never see the credential. Recordings go to `PAM_RECORDING_DIR`;
disable the proxy with `PAM_SSH_ADDR=off`.

## Roadmap

What comes next for the server is PAMv2's [roadmap](../ROADMAP.md): it merges this program
with the agent broker, one part at a time (vault, store, identity, the agent broker, the audit
trail, the program itself). The server's own 316 phases, from its first commit to its last
release as PAMv2, are kept for reference in [PAMv1's roadmap](history/PAMv1-ROADMAP.md) and
[changelog](history/PAMv1-CHANGELOG.md).

## Coverage vs. commercial PAM (CyberArk, Wallix, …)

PAMv2 is an **educational, alpha** project — not a drop-in replacement for
[CyberArk](https://www.cyberark.com/products/privileged-access-manager/),
[Wallix Bastion](https://www.wallix.com/privileged-access-management/),
[BeyondTrust](https://www.beyondtrust.com/),
[Delinea](https://delinea.com/products/secret-server),
[Teleport](https://goteleport.com/) or [StrongDM](https://www.strongdm.com/). On the
**core session/credential loop** it is already at parity — a JIT-injection proxy
(SSH/WinRM/RDP), tamper-evident hash-chained recordings, rotation + reconciliation +
checkout leases, M-of-N break-glass, RBAC + AD/Entra/OIDC + MFA, and a verifiable
audit chain — and the **agent broker** it runs (policy over the tool *and its
arguments*, MCP transport, SPIFFE identity) is ahead of most incumbents. (The tier tables below
are a record: their rows about AI agents were shipped by the server's own broker, and since
PAMv2's Phase 5 the agent broker answers for them.)

The gaps below are about **breadth and governance**. Each notes how it fits PAMv2's
existing chokepoint architecture, and they map to candidate future phases.

### Tier 1 — structural / connector gaps

| Gap | What the leaders do | PAMv2 today | Fit |
|---|---|---|---|
| ~~**Safe / vault containers** with delegated ownership~~ **✅ shipped** | CyberArk's whole authorization model is [Safes](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pasref/safes-and-safe-members.htm) — credential containers with their own members, workflows & delegated admin; Wallix uses target domains | **safes** group targets with delegated `can_manage` members; a member reaches every target in the safe (`EffectiveTargetGrants`) | done — per-safe approval workflows are a follow-on |
| ~~**Database session proxy** with query-level audit~~ **✅ shipped (PostgreSQL, SQL Server, MySQL)** | [Teleport](https://goteleport.com/docs/enroll-resources/database-access/), [StrongDM](https://www.strongdm.com/), CyberArk & Wallix broker native Postgres/MySQL/MSSQL/Oracle with per-query audit + JIT injection | **PostgreSQL and SQL Server brokered** (`PAM_DB_ADDR`, `PAM_MSSQL_ADDR`): JIT injection, `db.query` audit per statement, command control that sees through `sp_executesql`. MySQL/Oracle still to come | done for Postgres + SQL Server; the same listener pattern generalizes to the remaining wire protocols |
| ~~**Live monitoring + command control**~~ **✅ shipped** | [CyberArk PSM](https://www.cyberark.com/products/privileged-session-manager/) & Wallix let a supervisor watch a live session, block a dangerous command mid-stream (`rm -rf /`, `DROP TABLE`) and terminate it interactively | **live SSE stream** (`GET /api/sessions/{id}/stream`) + **command control** (regex denylist blocks exec/WinRM/SQL, `command.blocked`); interactive kill already existed. **SFTP file-transfer control** shipped: the proxy parses the SFTP subsystem to audit + optionally block file operations (`PAM_SSH_SFTP`) | done — interactive-shell (PTY) filtering is the remaining follow-on (SFTP and the in-portal RDP viewer have since shipped) |
| ~~**Dependent-account propagation** on rotation~~ **✅ shipped** | CyberArk CPM updates every [consumer](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pasimp/managing-service-accounts-service.htm) of a rotated service account (Windows Services, Scheduled Tasks, IIS App Pools, COM+) | rotation now updates declared **Windows Services / Scheduled Tasks / IIS App Pools** over WinRM with the new secret | done — COM+ and a per-consumer management credential are follow-ons |

### Tier 2 — access-governance depth

- ~~**Access certification / attestation campaigns**~~ **✅ shipped** — a campaign snapshots current access (target grants + safe members); a reviewer certifies or revokes each item, and a revoke deletes the underlying grant (`POST /api/campaigns`). The SOX / ISO 27001 / NIS2 access-review control.
- ~~**ITSM / ticketing gate**~~ **✅ shipped** — an access request can require a change/incident ticket, validated by a format regex and/or a webhook the ITSM answers `2xx` for a valid ticket (`PAM_REQUIRE_TICKET`), then stamped into the audit trail.
- ~~**Richer approval workflows**~~ **✅ shipped** — multi-tier **N-of-M** chains (`PAM_APPROVALS_REQUIRED`), **scheduled** access windows (`not_before`/`not_after`), and mandatory reason codes. *(One-time single-use access: a single-use approval is consumed by the first connection it admits, in every gate.)*

**All three Tier-2 access-governance gaps are now closed.**

### Tier 3 — where the market is moving

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Zero Standing Privilege**~~ **✅ shipped** — ephemeral short-lived SSH certificates instead of a stored standing secret | [CyberArk ZSP](https://www.cyberark.com/what-is/zero-standing-privileges/), Teleport | an `ssh_ca` credential stores **no secret**; the proxy mints a short-lived cert (`PAM_SSH_CA_KEY`) signed by the PAMv2 CA per session — the account has no standing credential |
| ~~**Privileged threat analytics**~~ **✅ shipped** — behavioural risk scoring + automated response | CyberArk PTA, Wallix | `internal/analytics` scores the audit trail into explainable per-actor risk (`GET /api/analytics/risk`); a worker alerts on and can auto-kill a critical actor's sessions |
| **Connector / plugin breadth** — network devices (Cisco/Juniper/F5/Palo Alto), database accounts, cloud IAM, VMware/SAP/mainframe | CyberArk's core moat | SSH (incl. network devices) / WinRM / PostgreSQL / ssh_key rotation — **needs real devices/DBs** to extend honestly |
| ~~**Cloud CIEM (identity blast-radius)**~~ **✅ engine shipped** — effective-permission analysis + escalation-path detection | CyberArk, Wallix, Sonrai/Wiz | `internal/blast` is a real **AWS IAM effective-permission evaluator** + blast-radius traversal, toxic-combination findings and remediation-as-code over a normalized identity graph (`POST /api/blast/analyze`). The **engine** is complete and tested; only **live cloud ingestion** (boto3/Okta/GitHub) needs an account and stays external. (Short-lived cloud-credential *brokering* — the CIEM-lite mint path — remains the cloud-account-bound part) |
| **Web / SaaS session proxying** — record + inject into web admin consoles — **self-hosted consoles ✅ shipped** (PAMv2's Phase 30: the login injected, every request recorded; SaaS consoles still need accounts) | CyberArk Secure Web Sessions, Wallix | SSH/WinRM/RDP only (the heaviest lift; **needs a browser + SaaS console**) |

Three of the five Tier-3 gaps are closed (Zero Standing Privilege, threat
analytics, and the cloud-CIEM blast-radius **engine**); connector breadth (of which MySQL
sessions shipped in PAMv2's Phase 29) and web/SaaS
proxying — plus **live** CIEM ingestion and short-lived cloud-credential brokering —
each still require external infrastructure or an account to build and verify honestly,
catalogued in **[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)**.

### Tier 4 — ecosystem

- ~~**Application-secrets API for non-agent apps**~~ **✅ shipped** — a
  [Conjur](https://github.com/cyberark/conjur)-style path (`PAM_APP_SECRETS_ENABLED`) where an
  application retrieves the specific secrets it was **explicitly granted** with a
  bearer key (`GET /v1/app-secrets/{credential_id}`); default-deny, granting needs
  `reveal_secret`, every retrieval audited.
- Remaining (external-infra/account-bound): a
  [Terraform **provider**](https://developer.hashicorp.com/terraform) for PAMv2 objects
  (a separate module + the Terraform Registry) ·
  [Secrets Hub](https://www.cyberark.com/products/secrets-hub/)-style sync-out to AWS
  Secrets Manager / Azure Key Vault (a cloud account) · SSH-key fleet discovery at
  scale (a real host fleet; finding the keys shipped in PAMv2's Phase 28, and the scale
  stays unproven) · thick-app connection components (auto-login into SSMS /
  Toad / vSphere via RDP RemoteApp — Windows RemoteApp hosts). See
  [docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).

### Tier 5 — audit & session depth (2026-08-12 gap research)

Two independent research passes against CyberArk PAM and Wallix Bastion — each
fact-checked against this repo before being reported, not taken from marketing
copy — converged separately on the same top finding. Buildable-without-infra
items only; each notes what closing it would take.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Searchable session recordings**~~ **✅ shipped** | CyberArk OCR/text-indexes PSM recordings; Wallix does the same for its DVR-style capture — neither leaves an auditor scrubbing a session to find something | `GET /api/recordings/search?q=` reconstructs an SSH recording's output stream (a query can span more than one recorded write, since a terminal echoes in whatever chunks arrive) and returns each hit's snippet **and the playback time to seek to**. RDP/VNC (no text layer) and WinRM (plain text, but deferred) are not yet covered |
| ~~**Real compliance reporting**~~ **✅ shipped (NIS2 only)** | Canned, control-mapped reports (PCI-DSS/ISO27001/NIS2/SOX-shaped), not just raw exports | `GET /api/compliance/nis2?since=&until=` maps window-scoped audit activity onto the existing Art. 21(2) matrix: status is architectural, controls with a natural signal (supply-chain, policy effectiveness, access control, MFA, incident handling) carry a live event count by action family. Same digest/audit conventions as the raw export. Only NIS2 — PCI-DSS/ISO27001/SOX would each need their own control taxonomy authored from scratch, not attempted here |
| ~~**Mandatory live-supervision gate**~~ **✅ shipped (SSH)** | A session can be required to have an **actively-connected** supervisor before it proceeds, not just after-the-fact watching | `PAM_REQUIRE_LIVE_SUPERVISION` holds an interactive channel — before the upstream channel opens — until a supervisor is watching (polled against the cross-replica hub) or `PAM_LIVE_SUPERVISION_TIMEOUT_SEC` refuses it. Observer sessions and break-glass are exempt. PostgreSQL/SQL Server use the different per-statement step-up mechanism for the same concern; extending this gate to them needs a structural change (session registration happens after the credential already dials the target), deferred |
| ~~**FIDO2/WebAuthn MFA**~~ **✅ shipped** | Passwordless hardware-key second factor alongside TOTP/push | A second, independent MFA factor to TOTP — either alone satisfies MFA. Verified by `github.com/go-webauthn/webauthn` rather than hand-rolled (a subtle CBOR/COSE/signature bug here is a real auth bypass, the same risk class as hand-rolling AES-GCM). A user with no confirmed TOTP gets a narrow, 5-minute `MFAPending` session on password success — good for nothing but the two-call WebAuthn ceremony — closing the naive "challenge for this username" enumeration trap. A user may register more than one key |
| ~~**Authenticated post-login discovery**~~ **✅ shipped** | Enumerate local/service accounts and flag credential exposure on hosts already reached (CyberArk DNA) | `POST /api/targets/{id}/discover-accounts` dials a target with its own vaulted credential and runs a fixed, read-only command (SSH `cat /etc/passwd`; WinRM `net user` + `net localgroup Administrators`), then cross-references every found account against every credential already vaulted for that target — `"managed":false` is the finding. New pure `internal/accountscan` package; SSH/WinRM only in v1 |
| ~~**CIDR/network-based connect authorization**~~ **✅ shipped** | Gate a connection by the operator's source network | A per-user, comma-separated CIDR allowlist (`store.User.IPAllowlist`) enforced at both the REST `authz` middleware and the session-proxy `admit()` gate (SSH/PostgreSQL/SQL Server), break-glass exempt. Empty is unrestricted; directory/OIDC principals are out of v1 scope (no backing `store.User` row) |
| ~~**Live session sharing**~~ **✅ shipped** | A host in a live session generates an expiring link letting a second party join, watch and optionally control it, fully audited (a genuine Wallix differentiator) | Four-eyes request→approve `SessionShareInvite`: an internal invite redeems over SSH as `join:<token>`; an external/vendor invite is emailed with a QR code, single-use, 15-minute TTL, redeemed through a new unauthenticated guest page — never the SSH path. Multi-parallel view-control joiners; a live joined-parties roster with kick |
| ~~**Suspend a live session**~~ **✅ shipped** | Freeze operator input without ending the session, as a rung below killing it | `POST /api/sessions/{id}/suspend`/`.../resume` gate the same input mux session sharing uses — no new plumbing. Idempotent, `approve`-gated, replica-local like sharing; the operator gets a clear on-screen notice on either transition, never a silent hang |
| ~~**Recurring / configurable-complexity policy**~~ **✅ shipped** | Repeating access windows (vs. one-shot date ranges); password history/reuse prevention (vs. a fixed generator) | An approved access request with `recur_days` set auto-files a fresh (still-approval-needed) successor every N days on its own worker, reusing the certification-campaign scheduler's anchor shape; `rotate.PasswordPolicy` makes generated-password length and per-class minimums configurable, and `PAM_PASSWORD_HISTORY_COUNT` refuses to reissue one of a credential's last N rotated secrets (SHA-256 tracked, never the secret). Also closed the noted checkout-lease-extension gap: `POST /api/credentials/{id}/checkout/extend`, capped at a configured total-duration ceiling |

A general-purpose X.509 certificate lifecycle manager (CyberArk's Venafi-driven
"machine identity" push) is a bigger question than a gap: PAMv2 already runs a
local CA for Zero Standing Privilege, and a full cert
issuance/renewal/expiry-alerting product is closer to a scope decision (PAM vs.
PKI) than a phase-sized item.

### Tier 6 — BeyondTrust / Delinea / Teleport / StrongDM gap research (2026-08-14)

Four independent research passes — one per vendor, each fact-checked against
this repo's own code before being reported — covering the vendors this doc
already names as comparison points but neither prior research round reached.
Two findings were confirmed independently by two vendors each: Kubernetes
target support (Teleport, StrongDM) and device-aware admission (Teleport's
hardware device identity, StrongDM's live EDR posture). Rows are added as
each phase ships, not pre-declared as a block.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Zero Standing Privilege beyond SSH**~~ **✅ shipped, PostgreSQL only** | Cert-based ZSP for RDP (StrongDM); ephemeral-user provisioning for databases (Teleport) | A `db_zsp` credential provisions a fresh, randomly-named PostgreSQL role via the target's separately vaulted provisioner credential and drops it when the session ends — proven against a real Postgres wire-protocol exchange. RDP is **not achievable**: Guacamole's own documentation confirms no certificate/smartcard RDP auth parameter exists, a permanent protocol limitation. SQL Server is deferred: `internal/tds` has no client-side response-token reader yet |
| ~~**Command allow-listing**~~ **✅ shipped** | Positive allow-listing of commands for human sessions ("Command Menus," Delinea) | `PAM_COMMAND_ALLOW_FILE`, once set, narrows every command-control path (SSH, WinRM, PostgreSQL/SQL Server, REST WinRM, broker exec tools) to ONLY the listed commands — deny still wins on overlap. `cmdguard.Guard` gains `Allowed(cmd)` reading the same pattern set `Blocked` already does; a second Guard value, zero changes to the existing deny-list engine. Optional and independent — unset, every path stays deny-only |
| ~~**Device-aware access control**~~ **✅ shipped** | Live EDR-posture gate (StrongDM) + device-identity binding (Teleport, rescoped) | `PAM_POSTURE_ATTEST_URL` webhook re-checked on every connect AND every authenticated call, break-glass exempt. `PAM_DEVICE_HEADER` trusts a reverse-proxy-injected client-certificate fingerprint against a per-user enrolled `device_fingerprint` — REST surface only, honestly scoped: the SSH/PostgreSQL/SQL Server proxies have no HTTP layer for a header to travel on. Neither reaches the AI-agent broker, which authenticates on a separate path |
| ~~**DoubleLock**~~ **✅ shipped** | Secret-specific encryption key independent of RBAC (Delinea DoubleLock/QuantumLock) | A named person's password, additionally required to reveal/checkout a credential — even a compromised admin can't read it, or disable the protection, alone. Kept outside the KEK on purpose: `DoubleLockEnc` is a second ciphertext keyed directly by PBKDF2(password), never `vault.Encrypt`, so `-rotate-kek`'s exhaustive re-wrap (which has no password to work with mid-rotation) needs zero changes — a build-time discovery, not the plan's original AAD-mixing mechanism. Rotating the secret clears DoubleLock |
| ~~**Magic-link approval + session watermarking**~~ **✅ shipped** | Out-of-band approval link (BeyondTrust) + session watermarking (BeyondTrust) | An `ApprovalInvite` mirrors the session-share invite almost exactly, but creating one already requires `CapApprove` — the invite IS the delegation. Redemption is a safe, non-consuming preview `GET` plus a single-use decision `POST`, fired only on an explicit button click, deliberately unlike `share.html`'s auto-redeem — approving a request is higher-stakes than joining a session. A second four-eyes check at invite *creation* (not just redemption) stops a requester self-approving through their own emailed link, a hole a synthetic-actor check alone would have missed. Watermarking: a DOM overlay for RDP/VNC, a one-time `Hub.Publish` banner for text/DB sessions |
| ~~**Personal/private secret folders**~~ **✅ shipped** | Secrets invisible even to admins by default, with a named override role (Delinea) | `Safe.Personal` replaces `CanConnectTarget`'s unconditional admin bypass with a check for a new, narrow `unlimited_vault_access` capability — deliberately absent from the built-in admin role, grantable only via a custom profile. A matching fix in `canManageSafe` closes a side door found while building: `manage_targets` alone, enough to manage any ordinary safe's roster, is not enough for a personal one, or a target manager could just add themselves as a member. Using the override is audited loudly, mirroring break-glass. Inventory listing and safe deletion are unaffected — only connect/reveal/checkout are gated |
| ~~**Raw TCP port-forwarding**~~ **✅ shipped, same-target only** | `ssh -L`-style forwarding (StrongDM) | A client-initiated `direct-tcpip` channel is admitted only to the connected target's own host — any port, since the target's own port is its SSH port, not the service the operator actually wants — closing what would otherwise be an SSRF pivot into the target's network; a different host is refused before the upstream is ever asked to dial it. Refused outright in an observer session or while live supervision/recording is required, since none of those mechanisms cover a raw, unrecordable byte stream. `PAM_SSH_PORT_FORWARD` (default true) |
| ~~**ICAP file-transfer scanning**~~ **✅ shipped, detection only** | ICAP/DLP-AV integration for in-session file transfers (BeyondTrust) | A finalized SFTP upload or download is submitted whole to an ICAP RESPMOD service (`PAM_ICAP_URL`); a flagged verdict is audited loudly (`sftp.icap_flagged`, naming the vendor's own reason) and a scanner failure is audited too (`sftp.icap_scan_failed`), fail-open by necessity — this is **detection, not prevention**: a whole-object scan cannot complete until after the file has already reached its destination through the existing per-packet relay, proven by a test where an unreachable ICAP server still lets the transfer through. A capped or broken capture is skipped rather than scanned incomplete |
| ~~**File-attachment secrets**~~ **✅ shipped** | File-upload secret fields for license keys, cert bundles, short documents (Delinea) | A new `file` secret type rides the exact same `vault.Encrypt`/`Decrypt` pathway and `POST /api/credentials` route every other secret type already uses, base64-encoded by the client, size-capped by `PAM_CREDENTIAL_FILE_MAX_KB` (default 1024 KB) before it is ever vaulted — refused outright over the cap, never truncated. Building the list-query cost fix the plan also called for surfaced a near-miss: naively stripping `secret_enc` from `ListCredentials` broke the PostgreSQL proxy's real JIT credential injection, because internal code deliberately lists first and decrypts later; fixed with a separate, narrowly-scoped `ListCredentialsMeta` instead of changing the shared method's contract |
| ~~**Browser-extension password autofill**~~ **✅ shipped** | Web Password Filler (Delinea) / Workforce Passwords (BeyondTrust) | A real Manifest V3 extension (`extension/`) calls the *existing*, already-audited reveal route — no new secrets-disclosure surface. Authenticates with a new narrow `ExtensionOnly` bearer token (`POST /api/extension-token`, `reveal_secret` required to mint, `PAM_EXTENSION_TOKEN_TTL_HOURS` default 24h) refused on every other route via a new `authzCore`/`authzExtOK` split, so a copy pulled from the extension's local storage is useless anywhere else against the API. V1 is autofill only — no vault browsing, one hostname mapped to one credential ID manually. Not interactively verified against a real browser in this environment; JS syntax-checked and manifest JSON-validated instead |
| ~~**AI-agent identity lifecycle &amp; stop button**~~ **✅ shipped** | Suspend, expire, quarantine and offboard an AI-agent identity — the lifecycle CyberArk, Microsoft Entra Agent ID, BeyondTrust and Teleport all ship for agents, and the "stop button" EU AI Act Art. 14(4)(e) requires | Found by the first gap-research pass aimed at the server's own agent broker, and it turned up a real defect: `AgentKey.Disabled` was honoured on read by both stores while **no code path could ever set it**, so an agent identity could only be *destroyed* — taking the row an investigation needs and silently invalidating its parked approvals — and `revalidateAgent` gated on `KeyID > 0`, which an SVID identity never is, so the intended SPIFFE posture had **no local containment at all**. Now: `POST /v1/agents/{id}/disable`/`enable` (reversible), and a subject-keyed **quarantine** whose insight is that an SVID agent's canonical name *is* its SPIFFE ID — so one list stops both authentication paths, enforced at the front door **and** again when a parked call comes up for approval, failing **closed** on a store error. Plus `expires_in_days` at creation (enforced in the verifier and carried on the identity, so the SVID-shaped expiry logic covers static keys too), `last_used_at` on every successful authentication so a dormant credential is reportable, and deleting a human **suspends** every agent key they owned. Suspend, never delete: the agent must stop, the record must not |
| ~~**AI-agent behaviour visible to detection, and a reconstructible run**~~ **✅ shipped** | Agent activity monitoring and run-level traceability — what CyberArk, Entra Agent ID and the EU AI Act's Art. 12 record-keeping duty all expect of a non-human identity | The second finding pair from the broker-aimed research, and it had compounded into total blindness: every tool call was written to the primary trail as one action, `broker.tool_call`, with the outcome buried in the detail text — so the SIEM export's Detection-Finding rule for `broker.tool_call.denied` had **never once fired** (that name reached only the hash chain, which the exporter does not read), and the behavioural risk engine had **no agent action in any signal map at all**: an agent could run privileged calls at any rate, at any hour, against hosts it had never touched, and score zero. Now the action carries the outcome, an executed call feeds velocity/peer-outlier/novelty scoring, and a denial, a refused approval or a quarantined agent still knocking all feed the signal class that may drive an automated response — with one deliberate exemption: an agent is **exempt from off-hours scoring**, because 03:00 says nothing about a machine and flagging every agent forever is how a signal gets ignored. Run correlation lands too: `session_id` — accepted by the API and written **nowhere** — plus declared client/model provenance and the resume token's `jti` now stitch a parked call, its approval and its eventual collection into one story, and the hash chain finally records the moment an agent **takes** a result (for `reveal_credential`, the moment a secret leaves PAMv2), which it never had. On the way it found a systemic classifier bug — the `_failed` suffix rule never matched dotted names, so `agent.disable.failed` exported as routine activity — now fixed and guarded by a test that walks the tree and fails on any classified action no code can emit |
| ~~**Agent policy that cannot be bypassed by omission**~~ **✅ shipped** | Argument-level authorization that means what it says — the guard shape every vendor's agent-policy documentation shows, and the one OWASP's excessive-agency guidance assumes works | The sharpest defect the broker-aimed research turned up, and it was in the operator-facing direction, which is worse because it produced rules that *read* correctly. A `not`/`not_in` condition was satisfied by an **absent** argument, and `list_credentials` lists **every** credential when its optional `target` is omitted — so the natural guard `when: { args.target: { not_in: [vault-prod] } }` admitted exactly the call it existed to stop. **The rule reads as a restriction and was defeated by sending less data**: no injection, no stolen credential, just a smaller JSON object. Every operator now requires the argument to be present, `present: true|false` expresses absence deliberately (it is how you write "the unscoped, list-everything form is not allowed"), and tool arguments are checked against the tool's own declared schema *before* policy sees them — an undeclared argument is refused rather than ignored, a missing required one no longer arrives as an empty string, a wrong type can no longer make a rule match one thing while the tool does another, and a supplied-but-empty string is refused because `""` is *present* to policy but means "no filter" to the tool. MCP clients are now told the truth too: `tools/list` advertises `required`, and a denial comes back `isError: true` instead of reading as a success |
| ~~**Bounded agent output + a transcript for every brokered command**~~ **✅ shipped** | Output limits on agent tool calls and a durable record of what each returned — resource control every vendor's agent gateway ships, and the evidence trail an auditor assumes exists | Arguments had been capped; results never were, which is the wrong way round when the caller is a language model. Building it found a third, larger hole nobody had named: the SSH exec primitive read remote output with **no bound at all** — and it backs the broker's `ssh_exec`, account discovery, rotation verification and the post-session forensics pull, so a policy-allowed `cat /var/log/huge` was a memory-exhaustion vector against the PAM host itself. Now bounded at 4 MiB (matching the WinRM path, which has had exactly that cap — the asymmetry was the tell), plus `PAM_BROKER_MAX_RESULT_BYTES` on what reaches the agent, where a megabyte of attacker-influenced log text is both a cost and a prompt-injection surface. Truncated, never refused: by the time a result exists the command has already run, so failing would hide the output and keep the side effect — and a **secret-bearing result is never truncated**, because a secret cut in half is not a smaller secret, it is a broken one. `ssh_exec` also finally writes a `.ssh.log` transcript, the last brokered path without one (WinRM since 13, Kubernetes since 155, forensics since 157, human SSH sessions), which is what makes capping the agent's copy honest rather than lossy. And a truncated read is now **reported, never inferred from silence**: a shortened `/etc/passwd` parses perfectly and simply lists fewer accounts, so account discovery marks the scan `partial` instead of filing a clean bill of health |
| ~~**Cumulative budgets for AI agents**~~ **✅ shipped** | A total cap on how much an agent may do, not just how fast — the spend/usage limit every AI-agent gateway ships, and the "resource ceiling" agentic-risk guidance assumes exists | The only volume control was an opt-in per-minute rate limit, which bounds a burst and nothing else: an agent capped at 60 calls a minute may still make **86,400 privileged tool calls a day**, and nobody chose that number — it is what falls out of the only knob that existed. `PAM_BROKER_BUDGET_PER_DAY` plus a per-agent override answers the question a rate limit cannot: *how much, in total?* Four decisions worth knowing: the window is a **rolling 24 hours**, not a calendar day, because a calendar reset hands every agent a predictable instant at which its quota refills — exactly when queued work would land — and forces a timezone choice about something unrelated to anyone's working day; usage is counted **from the audit trail itself**, so the number an operator reads and the number the gate enforces cannot drift, and only `executed` and `resumed` calls count, since letting refusals burn quota would mean a misconfigured agent exhausts itself and then a legitimate call is refused for the wrong reason; the check bounds **new work only**, so collecting the result of a call a human already approved is never withheld; and it **fails closed**, which sounds harsh for a resource control until you notice the count is read from the trail, so if it cannot be read the call could not have been audited either. An explicit per-agent `0` is a deliberate hard stop, kept distinct from "unset" — a distinction the first implementation got wrong and a test caught |
| ~~**Kernel-level session forensics**~~ **✅ shipped as post-session reconstruction** — *the planned eBPF mechanism is architecturally impossible for a proxy; see below* | Forensic reconstruction of what actually ran inside a PTY, defeating base64-obfuscated and disabled-echo evasion after the fact (Teleport's Enhanced Session Recording) | **The go/no-go killed the mechanism, not the outcome.** Teleport can attach eBPF probes because its SSH service *is* the sshd on the node; PAMv2 is a proxy, so an operator's shell runs in the TARGET's kernel and a probe on the PAMv2 host would observe **zero** events per session (verified: no `os/exec` anywhere in the production paths). That is a permanent limitation of brokering, documented in [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md), not a to-do. What ships delivers the same outcome by the only mechanism a proxy has: when an interactive SSH session ends, PAMv2 runs ONE fixed, read-only command over that target's own vaulted credential on a fresh connection, pulls the **target's own kernel audit records**, filters them to that session's window, and stores them beside the recording as a hash-chained, replayable artifact — so `echo …| base64 -d | sh` still leaves a record of the decoded `curl …` that actually ran, and `stty -echo` hides nothing. auditd's hex and chunked argv encodings are decoded (that is exactly where an obfuscated command line lives); "the target could not tell us" (no auditd, no permission) is an audited **finding**, never silence; a Zero Standing Privilege session is refused loudly rather than minting a second certificate after the approval was consumed; the server's own literal still obeys command control. Audit-only, interactive SSH only, off by default (`PAM_SESSION_FORENSICS`), and only as trustworthy as the target's own logs — which the artifact says out loud |
| ~~**Kubernetes as a target**~~ **✅ shipped, discrete operations** | Broker and audit access to Kubernetes clusters — the one finding Teleport and StrongDM reported independently, and absent from the server's own connector-breadth gap list | A `kubernetes` target is a cluster's **API server**, not a host, so there is no session to proxy: `POST /api/targets/{id}/kubectl` brokers ONE discrete operation at a time — `get`, `logs`, `apply` (server-side apply, `fieldManager=pamv1`) and `delete` — with a vaulted service-account token (`k8s_token`) injected just-in-time as the request's bearer header and never shown to the operator. Same gates as every other brokered command (protocol policy, grants/safes, four-eyes approval, vendor contract, session cap + live registry, IP allowlist and device posture), same command control (the canonical `kubectl …` line is what your deny/allow patterns match, so `^kubectl delete` can be forbidden fleet-wide), same `.k8s.log` transcript hashed into the audit trail, same withheld-result contract if the audit write fails. What the token may do inside the cluster is the **cluster's own RBAC** — a refusal there comes back as its own `403` in the envelope, an answer rather than a PAMv2 error. The client is hand-rolled (HTTPS + JSON, no `client-go`) and takes the API version explicitly instead of walking discovery, so one operation is one request and CRDs work immediately; every value that becomes a URL path segment is validated against Kubernetes' own naming rules first. Console: *Work with Targets* option 6. `exec`/`attach`/`port-forward` (multiplexed SPDY streams with no audit-parsing precedent here), client-certificate credentials and discovery are deliberate v1 exclusions; not verified against a real cluster in this environment |
| ~~**Windows session probe**~~ **✅ shipped** | Telemetry and blocking *inside* a brokered RDP session — which programs the operator runs and where they connect, with block rules for both (EDR-style sensors; the desktop counterpart of command control) | The same `pam-agent`, `PAM_AGENT_MODE=probe`, launched at log-on inside the operator's Windows session **with that user's own token**: it reports the session's processes and connections over one channel pam-server opens toward it and ends what the rules match — only what the user could end, no firewall rules, audited per enforcement, never a containment boundary. Menu 34; `/api/probes*`, `/api/probe-rules*` |
| ~~**Outbound-only endpoint agent**~~ **✅ shipped** | Jump Client-style reachability for endpoints PAMv2 can never dial into — NAT'd branch boxes, CGNAT'd contractor laptops, hosts with no inbound rule (BeyondTrust) | A third binary, `cmd/pam-agent` (static Release assets for linux amd64/arm64), dials OUT to the existing `:2222` SSH listener as `endpoint-agent:<name>` with its own bearer key (hash stored, `PAM_ENDPOINT_AGENTS_ENABLED`), holds an RFC 4254 reverse tunnel, and the proxy opens streams back through it as the target's "dial" — the ordinary upstream SSH handshake, JIT injection, recording, monitoring and every admission gate then run unchanged inside the tunnel. The client half was free (x/crypto already implements `ssh -R`'s mechanism); the server half was the real work: pam-server used to discard every SSH global request and now accepts exactly one `tcpip-forward` from an agent-class identity while refusing every channel that identity opens. Boundaries decided up front: the agent alone chooses the ONE local address it exposes (a compromised pam-server cannot aim it), pins pam-server's host key or refuses to run, carries nothing toward PAMv2; a bound target is tunnel-or-nothing, never a silent direct fallback; one live agent per target, revoke kicks the tunnel; per replica (list every replica); SSH targets only, no gateway/"Jumpoint" mode. Console menu 28. Proven with the real agent library against a real upstream sshd through the tunnel; not verified across a real NAT |
| ~~**SAML 2.0 SSO**~~ **✅ shipped** | SAML 2.0 as a Service Provider — Okta/OneLogin/Azure AD and specifically on-prem AD FS with no OIDC endpoint (Delinea) | PAMv2 as a SAML SP in the SP-initiated Web Browser SSO profile: `GET /api/auth/saml/start` (AuthnRequest, HTTP-Redirect), `POST /api/auth/saml/acs` (the IdP's signed Response, HTTP-POST), `GET /api/auth/saml/metadata` (the SP descriptor an IdP admin imports). Wired exactly like OIDC — `PAM_SAML_SP_URL` presence-enables, `PAM_SAML_ROLE_*` map a group/role attribute to roles, hot-swappable, same portal landing — with the AuthnRequest ID reusing the existing single-use OIDC-state table, so **no migration**. **The second deliberate crypto-verification library exception after WebAuthn**, reasoned through in ROADMAP.md: XML-DSig over canonicalized XML is exactly where the signature-wrapping vulnerability class lives, not "a JWT with more steps" — verification is delegated to `crewjam/saml`+`goxmldsig`, PAMv2 keeps only the policy (SP-initiated only, no IdP-initiated logins, no SLO). Optional SP key pair signs AuthnRequests and accepts encrypted assertions. Proven against a **real in-process SAML IdP**: signed and encrypted assertions accepted; tampered attribute/subject, stripped signatures, wrong audience/issuer, expired conditions and both signature-wrapping shapes refused, replay and cross-browser POSTs refused. Interop with a live AD FS/Okta tenant not verified in this environment |
| ~~**SCIM 2.0 user provisioning**~~ **✅ shipped** | Push-based IdP user lifecycle (StrongDM) | A new `/scim/v2/Users` (RFC 7643/7644), authenticated by a non-human `ScimKey` bearer identity mirroring `AgentKey`/`AppKey` — never a human principal, so every SCIM-provisioned user gets the fixed, least-privileged `user` role. Complements the existing pull-based `POST /api/identity/reconcile`. `store.User` gains `ExternalID` and `Active`; deactivating (`PATCH`/`DELETE`, a soft-delete) now actually blocks that user's local token from authenticating — `auth.Resolver.Resolve()` fails closed, proven end to end, not asserted at the store layer alone. `CreateUser` in both backends now always creates an active user regardless of the input struct, closing a bug class by construction — caught and fixed a real regression in `internal/auth`'s own pre-existing test fixtures along the way. `PATCH` honors both RFC 7644's path-based shape and Azure AD's documented no-path variant. Not interactively verified against a real IdP in this environment Since PAMv2's Phase 23 a key an administrator minted for them also manages groups and their members over `/scim/v2/Groups` ([Tier 16](#tier-16--beyondtrusts-maintenance-releases-december-2026-2026-12-15)). |

### Tier 7 — HashiCorp Boundary / Britive gap research (2026-08-31)

A fresh research pass once Tiers 1–6 closed out — two vendors this doc had
not yet compared itself against. Both findings are now shipped.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**On-call/schedule-aware access gating**~~ **✅ shipped** | [HashiCorp Boundary](https://developer.hashicorp.com/boundary/docs/overview/pam)'s context-based access control: permissions that follow an IdP-reported shift status, so standing access is usable only while an identity is actually on call | `internal/oncall.Attestor` mirrors `internal/posture`'s webhook shape exactly — a nil Attestor accepts everyone, a configured one is asked 2xx/non-2xx per user — checked on every connect and every authenticated call, break-glass exempt. `PAM_ONCALL_ATTEST_URL`. Human-only by design: never wired into the AI-agent broker's auth path, since "on call" is a shift concept, not something a non-human identity has |
| ~~**Chat-ops (Slack) interactive approval**~~ **✅ shipped** | [Britive](https://www.britive.com/resource/blog/secure-privileged-access-management-slack-integration): approve/deny access requests and check profiles in/out directly from Slack | A channel on top of the already-shipped approval workflow, not a new security control — new `internal/slack` package (v0 HMAC-SHA256 request-signature verification, a compact server-signed token per button rather than a database-backed invite, since `decideAccessRequest`'s existing compare-and-set already makes the DECISION single-use). `POST /api/access-requests/{id}/slack-notify` (`CapApprove`, same four-eyes-at-creation rule as the magic-link invite) posts an interactive Approve/Deny message; `POST /api/slack/interactivity` (Slack's own signature is the authentication) decides the request through the exact same `decideAccessRequest` an authenticated approve uses, and posts an async replacement message back. Console: `8=Notify Slack` on the requests screen |

### Tier 8 — CyberArk PAM / WALLIX Bastion / Teleport RBAC-and-feature research (2026-09-03)

A third pass over the three vendors this doc has compared itself against
longest, this time with the **RBAC model and the feature set** as the
question rather than a single differentiator. Every candidate was
fact-checked against the routes, env vars, `store` types and capability list
before being listed. Rows are added as each phase ships.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Session max duration and idle timeout**~~ **✅ shipped** | Teleport `max_session_ttl` / `client_idle_timeout`, CyberArk PSM session time-out, WALLIX inactivity timeout | `PAM_SESSION_MAX_MIN` / `PAM_SESSION_IDLE_MIN`, one lifetime monitor over every session type; idle counts **operator input** only; each end audited `session.killed` with its reason |
| ~~**Expiry on standing grants and safe memberships**~~ **✅ shipped** | CyberArk safe-membership expiration date, Teleport access-list member expiry | `expires_at` on a target grant or safe membership; an expired row does not admit, keeps the target gated, and is swept and audited (`grant.expired`, `safe.member.expired`); a session admitted under it ends **at** the expiry |
| ~~**Time frames on standing grants**~~ **✅ shipped** | WALLIX authorization time frames, CyberArk safe access hours | `time_frame` — `"Mon-Fri 08:00-18:00 Europe/Madrid"`, overnight windows included — on the same two rows; a session admitted inside a window ends at its edge |
| ~~**Expiring user tokens, with rotation**~~ **✅ shipped** | short-lived credentials everywhere (Teleport certificates, CyberArk session time-outs) | `PAM_USER_TOKEN_TTL_HOURS` and per-user `token_ttl_hours` at mint; an expired token is refused like an unknown one; `POST /api/users/{id}/token` rotates without delete + re-mint and cuts what the old token authenticated |
| ~~**Admin lock of a human identity**~~ **✅ shipped** | Teleport locks, CyberArk / WALLIX disable | `POST /api/users/{id}/lock` with a reason and optional `until`: token, login sessions, new logins and Slack clicks refused, live sessions cut, audited; lifts on unlock or by itself |
| ~~**Per-session MFA**~~ **✅ shipped** | Teleport `require_session_mfa`, CyberArk PSM re-authentication, WALLIX per-session MFA | `PAM_SESSION_MFA`, or `require_session_mfa` on a target or safe: the SSH proxy prompts for a one-time code after the token; every other path — the database proxies, the RDP/VNC viewer, reveal, checkout, operator certificates, WinRM and kubectl — takes a single-use, two-minute ticket bound to one target (`POST /api/session-mfa`, after a TOTP, recovery or WebAuthn factor); break-glass bypasses |
| ~~**Safe-scoped permission sets**~~ **✅ use / retrieve / approve shipped** — *view-audit-only in this safe still open* | CyberArk's ~25 per-Safe member permissions | a membership names what it confers on the safe's targets: `use` (sessions, brokered commands, operator certificates), `retrieve` (reveal, checkout), `approve` (decide the safe's access requests without the global capability); `can_manage` manages members; existing members keep use + retrieve. **Still open:** a safe-scoped audit read — audit details name their target inconsistently (by name or by id), so it needs a structural target reference first |
| ~~**Target labels with label-based grants and deny rules**~~ **✅ shipped** | Teleport allow/deny over resource labels | a target carries `key=value` labels; a **label rule** grants or **denies** a user or role every target whose labels match a selector (`env=prod,tier=db`, `key=*`), with the same permissions and lifetime a grant takes. Deny is decided first and binds administrators (break-glass excepted); a deny never gates a target on its own; relabelling is revocation |
| ~~**Credential-level grants for humans** (object-level access control)~~ **✅ shipped** | CyberArk OLAC | a target grant may name **one credential** on its target (`credential_id` on `POST /api/targets/{id}/grants`): the subject uses or retrieves that credential and no other, on every door — the three proxies, reveal/checkout, the viewer, WinRM, kubectl, the broker. A scoped grant still gates the target, so the other credentials are refused, not open |
| ~~**Browser SSH terminal in the portal**~~ **✅ shipped** | all three | *Work with Targets* → **11=Open terminal**: an xterm.js surface over a WebSocket, behind which the API server is an SSH client of the session proxy on the operator's behalf — so it is a proxy session in every respect (every gate, recording, registry, sharing, kill, session MFA). A 60-second, single-use, target-bound token the proxy accepts only over loopback; the session is recorded under the browser's address |
| ~~**Level-tiered and direct-manager approval**~~ **✅ shipped** | CyberArk multi-level confirmation | a target or safe carries an **ordered approval chain** — `manager; approver:2; admin` — and a user carries a direct manager. Each approval counts toward the first unsatisfied tier the approver qualifies for; an out-of-turn approver is refused with the tier named; the request is granted only when the chain is complete. Re-read at every decision, like the dual-control floor |
| ~~**RADIUS authentication**~~ **✅ shipped** | CyberArk/WALLIX RADIUS | a RADIUS server as a login source behind the directory (challenge for a code answered from the sign-on screen) or as the second factor verifying a directory user's code; replies verified under the shared secret, fail-closed when the server is down — see Tier 10 |
| ~~**FIPS build mode**~~ **✅ shipped** (PAMv2's Phase 22) · **multi-tenancy** | Teleport FIPS binaries · WALLIX multi-tenant | a second build of the same source with the Go Cryptographic Module v1.0.0 (CMVP #5247), enforcing, published as `<version>-fips` and `pam-server-fips`; the inventory and one cipher profile for both builds (NSA, CNSA) in [FIPS](FIPS.md). Multi-tenancy stays a scope decision |

### Tier 9 — WALLIX Bastion / Access Manager / One IDaaS research (2026-09-15)

A fourth pass, aimed at one vendor's whole line rather than one product:
WALLIX Bastion 12.3.2 ([administration guide](https://pam.wallix.one/documentation/admin-doc/bastion_en_administration_guide.pdf),
[sessions audit guide](https://pam.wallix.one/documentation/user-doc/bastion_en_auditor_guide.pdf),
[users and approvers guide](https://pam.wallix.one/documentation/user-doc/bastion_en_user_guide.pdf),
[release notes](https://pam.wallix.one/documentation/release-notes/bastion-rn-en.html)),
Access Manager 5.2.4.0 ([admin guide](https://pam.wallix.one/documentation/admin-doc/am-admin-guide_en.pdf),
[user guide](https://pam.wallix.one/documentation/user-doc/am-user-guide_en.pdf),
[release notes](https://pam.wallix.one/documentation/release-notes/am-rn-en.html)),
and [WALLIX One IDaaS](https://www.wallix.com/products/idaas/) — formerly
Trustelem, whose [documentation](https://trustelem-doc.wallix.com/) keeps the
old name. Every candidate was checked against the routes, env vars, store types
and console before being listed; what Tier 8 already names (RADIUS,
multi-tenancy, target labels, a browser SSH terminal) is not repeated, and the
IdaaS features that make a product an identity provider for other applications
(SaaS SSO, SCIM out, an app launcher) are out of scope for a PAM. Rows are
added as each phase ships.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Live watching and in-portal replay of RDP/VNC sessions**~~ **✅ shipped** | Bastion sessions audit guide §6–7; Access Manager replay | the portal records every desktop itself — the Guacamole instruction stream, sealed, hashed and audited (`rdp.record`/`vnc.record`) — and *Session Recordings* replays it in a desktop player; *Work with Active Sessions* → **5** joins a live desktop through guacd as a **read-only** user (current screen first, no input but keep-alive, no clipboard), behind a 60-second single-use watch token |
| ~~**Share a live RDP/VNC session** (view, or view and control)~~ **✅ shipped** | Access Manager *Session invite* | The four-eyes session-share invite shares a desktop too: an internal invitee redeems it in the portal (main menu **33**), an external guest from the emailed link, and both join the owner's guacd connection — read-only, or with keyboard and mouse only; the clipboard and files are never shared, a kick or the session ending closes the join |
| ~~**Group-based authorization** — directory groups as grant subjects~~ **✅ shipped** (PAMv2's Phase 16) | Bastion user groups ↔ target groups | a grant, a safe membership, a label rule (allow or deny) and a restriction rule name a group (`subject_type: group`); a person's groups are their row's and those their sign-in asserted (a directory's memberOf, an OIDC or SAML claim), kept with the session and read at every use, in one spelling; leaving a group ends what it gives at the next sign-in, or at `POST /api/identity/reconcile` for a directory; reach, the ranking and the review trace a target to the group; a group never matches an agent |
| ~~**Per-grant sub-protocol rights** (shell, exec, SFTP, port forwarding; clipboard, drive, printer)~~ **✅ shipped** — see Tier 10 | Bastion authorizations (admin guide §13.2) | `rights` on a target and on a grant (`ssh_shell`, `ssh_exec`, `ssh_sftp`, `ssh_forward`, `ssh_x11`, `rdp_drive`, `rdp_printer`, `rdp_audio`, `rdp_audio_in`), under the deployment switches; the clipboard stays a per-target policy |
| ~~**Approval workflow depth** — approver comment and shortened duration, cancel an approved request~~ **✅ shipped** — *notify every approver open* | Bastion users and approvers guide §7 | approve and deny take a comment (or require one) and a shorter granted duration; `POST /api/access-requests/{id}/cancel` ends an approved request and its live sessions; a pending request expires after `PAM_APPROVAL_TIMEOUT_MIN`. Approvers are still reached by Slack or magic link, not all notified |
| ~~**Admin-assisted MFA recovery** — a one-time rescue code after an identity check~~ **✅ shipped** (PAMv2's Phase 12) | IDaaS [loss of a second factor](https://trustelem-doc.wallix.com/books/trustelem-administration/page/loss-of-a-second-factor) | an administrator issues a single-use rescue code (`POST /api/users/{id}/mfa/rescue`, menu 46; never for themselves), approved by a second administrator with `PAM_MFA_RESCUE_FOUR_EYES`; typed at sign-in within the hour it removes the lost factors and opens an enrol-only session; issue, approval and use are recorded and alerted |
| ~~**Search past sessions by metadata** (user, target, protocol, window, outcome)~~ **✅ shipped** (PAMv2's Phase 17) | Access Manager / Bastion audit search | `GET /api/history` and menu 49: people's sessions and agents' runs in one index kept as the trail is written (migration 0093 builds it from the trail already there), by who, target, protocol, window, outcome and recording, in pages; an auditor's search covers everyone, a person's their own, and every search is a row of the trail; the audit list takes actor, action, window and `before_id`; retention cuts the chained trail behind a signed anchor it verifies from |
| ~~**SSH public-key and FIDO2 (`sk-`) login to the proxy**~~ **✅ shipped** (PAMv2's Phase 12) | Bastion 12.2 release notes (WAB-13752) | with `PAM_PROXY_PUBLICKEY_LOGIN` a person signs in with an OpenSSH or FIDO2 (`sk-`) key they registered (`/api/me/ssh-keys`, menu 47), read from their row at each login and admitted through the same gates as their token, which keeps working |
| ~~**X.509 client-certificate login**~~ **✅ shipped** (PAMv2's Phase 19) | Bastion, Access Manager, IDaaS | a person's certificate signs them in on the server's own TLS listener (`PAM_CLIENT_CA_FILE`, `POST /api/login/certificate`): a client CA, the subject or a SAN mapped to one person, a CRL re-read as it changes, expiry and revocation read at every request of the sign-in, the same lock, allowlist and device gates, the certificate as the second factor when the deployment says so; behind a TLS-terminating proxy, a forwarded header only from a trusted hop. An agent's X.509-SVID signs it in at the agents' door (`spiffe: {x509: true}`, `proof:mtls`) |
| ~~**Telnet**~~ and rlogin targets **✅ telnet shipped** — *rlogin open* | Bastion connection policies | telnet targets with scenario login, see Tier 10; rlogin none |
| ~~**One credential shared by many targets** (a global domain, rotated once)~~ **✅ shipped** (PAMv2's Phase 18) | Bastion admin guide §11.3 | a **shared account** (`/api/shared-accounts`, menu 50) is vaulted once under an AAD that names it and attached to many targets; each attachment is a credential on its target, opened just in time there under that target's grants alone at every door (the gateway, the database proxy, checkout, reveal, the application API, the agents' door), and rotated once, at the account's home, whichever attachment asks; a credential group of one account becomes one with the operator's consent, after a plan |
| ~~**Critical-target flag with notification**~~ · ~~**unused users/targets reports**~~ **✅ shipped** · **scheduled, directory-sourced discovery** | Bastion admin guide §8.2.2, §14; audit guide §11 | a `critical` target audits and alerts every connection; `GET /api/reports/unused` — see Tier 10. Scheduled, directory-sourced discovery is still open |
| ~~**Portal login lifetime and idle timeout**~~ **✅ shipped** (PAMv2's Phase 12) | IDaaS session settings | `PAM_LOGIN_TTL_HOURS` (default 12, as before) and `PAM_LOGIN_IDLE_MIN` (off by default): a portal login unused for it is refused |
| ~~**An MFA re-prompt window**~~ **✅ shipped** (PAMv2's Phase 12) | IDaaS [non-systematic MFA](https://trustelem-doc.wallix.com/books/trustelem-news/page/new-features) | `PAM_MFA_REMEMBER_MIN` (off by default): a browser that proved a person's factor is not asked for it again within the window; break-glass, approvals and per-session tickets always ask |

### Tier 10 — WALLIX Bastion 12 / Access Manager training-material pass (2026-09-22)

A fifth pass, this time over the **eWCP-P and eWCE-P (Bastion 12, Access
Manager 4/5) course material** rather than the public guides: what the product
is taught to do, feature by feature, compared against this repository's
routes, env vars, store types and console. What Tier 8 and Tier 9 already name
is not repeated; what needs infrastructure this repository cannot exercise
honestly (X.509 and Kerberos login, RemoteApp/AppDriver publishing and RDS
clusters, the twenty rotation plugins, external vault plugins, the WAAPM
client, OCR, SNMP, appliance replication, licensing) stays in
[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) or is a scope
decision. Two facts the pass established in PAMv2's favour: the material
describes no FIDO2/WebAuthn anywhere and two factors at most, and Bastion's
audit data is not replicated across nodes. Rows are struck as phases ship.

| Gap | WALLIX | PAMv2 today |
|---|---|---|
| ~~**RADIUS (and TACACS+) as a first or second factor**~~ **✅ RADIUS shipped** — *TACACS+ open* | PAP over RFC 2865, `State` for a challenge, `NAS-Identifier`, 5 s timeout; usable as the second step after LDAP | `PAM_RADIUS_MODE=login\|second_factor`; Access-Challenge answered from the sign-on screen; `Class` → role; every reply verified under the shared secret; a down server fails closed |
| ~~**Per-target and per-grant sub-protocol rights**~~ **✅ shipped** | per service: RDP clipboard up/down/file, drive, printer, smartcard, audio in/out; SSH shell, exec, SCP up/down, SFTP, X11, forwards, agent | `rights` on a target and on a grant over `ssh_shell`/`ssh_exec`/`ssh_sftp`/`ssh_forward`/`ssh_x11`/`rdp_drive`/`rdp_printer`/`rdp_audio`/`rdp_audio_in`; grants narrow the target, deployment switches stay ceilings (`PAM_RDP_DRIVE`/`_PRINTER`/`_AUDIO`/`_AUDIO_IN`); refusals audited `session.right_denied`. Not covered: smartcard and agent forwarding (the proxy supports neither), clipboard file transfer (guacd has no separate switch) |
| ~~**Probe metadata as a session artifact**~~ **✅ shipped** — *keystroke capture deliberately not* | the Session Probe emits process start/stop, foreground window title and masked keystrokes as searchable metadata beside the video; rules can `notify` as well as `kill` | a sealed, chained `.probe.log` per probe session with every process start (command line) and end, every foreground-window change and every rule match; listed as kind `probe`, searchable with the recordings; rules take `action: notify`. Keystrokes are not captured: a probe running as the user would be a keylogger the user can read, and the desktop recording already shows what was typed on screen |
| ~~**Trust-on-first-use host key and certificate store per target**~~ **✅ SSH shipped** — *RDP not possible here* | the target's SSH key or RDP certificate kept on first contact, a check mode (fail on mismatch / accept first seen), a Certificates tab, "new fingerprint saved" and "wrong fingerprint" notifications | each SSH target's key pinned on first contact and checked after (`PAM_SSH_HOST_KEY_CHECK=tofu\|strict\|off`), a mismatch refused, audited with both fingerprints and alerted, reset by an administrator (Targets → 12, `DELETE /api/targets/{id}/host-key`); a known_hosts file stays authoritative. RDP cannot be pinned by PAMv2: guacd terminates the TLS and the server certificate never reaches it |
| ~~**Approval depth**~~ **✅ shipped** — *"outside the time frame: require approval" open* | quorum as a number, the approver types a duration capped at the request, an approval timeout, comment/ticket mandatory per authorization, cancel an approved request mid-session, "outside the time frame: require approval instead of blocking" | approver comment (optional or `PAM_APPROVAL_COMMENT_REQUIRED`), `duration_min` capped at the request, `PAM_APPROVAL_TIMEOUT_MIN`, `POST /api/access-requests/{id}/cancel` ending the requester's sessions; quorum (N-of-M) and mandatory ticket were already there. Approval instead of a block outside a grant's time frame is a separate authorization semantic, still open |
| ~~**Per-group restriction sets with size rules**~~ **✅ shipped** | `notify`/`kill` on a regex per sub-protocol, `$filesize`/`$downsize` limits | `restriction_rules` per user or role: a regex over the command on `ssh_exec`/`winrm`/`sql`/`kubernetes` or `*`, `$filesize:>N`/`$downsize:>N` on `sftp`, `kill` (the session ends) or `notify`; loaded at admission, enforced on every path that sees a discrete command or transfer; menu 35 |
| ~~**Login banner and recording consent**~~ **✅ shipped** | two texts, five languages, acknowledged on RDP and printed on SSH | `PAM_BANNER_LOGIN`/`PAM_BANNER_SESSION` with per-language variants (`_ES`, `_FR`, …): the SSH pre-auth banner and the sign-on screen; the session notice printed into every SSH session and its recording, and acknowledged in a dialog before a desktop opens (a refusal mints no token); each showing audited `session.consent` with the text's digest |
| ~~**Reporting**~~ **✅ shipped** | unused users/targets over a window, connection statistics with CSV, critical-target notification on every connection, a daily digest mail | `GET /api/reports/unused?days=` and `GET /api/reports/connections` (JSON totals by user/target/protocol/day, or one CSV row per connection), both read back from the audit trail and audited `report.view`; a `critical` target writes `target.critical_connect` and alerts on every session it opens, never refusing one; `PAM_REPORT_DIGEST_TO`/`_HOUR` mails a daily digest of all three through the alert relay, once a day across replicas; console menu 36 |
| ~~**Bulk CSV import/export of inventory**~~ **✅ shipped** | 14 object classes, secrets exported hidden | five classes — safes, targets, credentials, users, grants — at `GET`/`POST /api/inventory/{class}.csv`, referenced by name; import replays every row through the normal create handler (same validation, guards, vault AAD and audit), creates only and reports per row; the credentials file has an always-empty `secret` column; personal safes are not exported; console menu 37. Safe membership, label and restriction rules stay on their own screens |
| ~~**Telnet targets and SEND/EXPECT startup scenarios**~~ **✅ shipped** — *rlogin not* | scenario login for telnet/rlogin and a scripted first step on SSH | `telnet` targets behind `PAM_TELNET_ENABLED` (cleartext, opt-in), brokered by the SSH gateway and logged in to by a per-target `expect`/`send` scenario with the vaulted password (default: the login/password prompts); the same scenario on an SSH target runs as a scripted first step in every shell (`sudo -i`, `enable`), operator input held until it has run; the dialogue and the secret never reach the operator or the recording; `session.scenario` audits each run. rlogin is not brokered: it authenticates by source host, which a proxy cannot honestly carry |
| ~~**ICAP scanning of desktop file transfers and clipboard**~~ **✅ shipped** | up/down file and clipboard-text verification on RDP through the same ICAP servers | `PAM_ICAP_DESKTOP=files|clipboard|all`: the portal holds each RDP/VNC file or clipboard stream, has `PAM_ICAP_URL` judge it whole, and releases it only when clean — infected, unscannable or over `PAM_ICAP_DESKTOP_MAX_MB` never crosses, audited `rdp.transfer_blocked` and alerted; Guacamole flow control kept alive by the gate; the portal viewer gained the clipboard (Ctrl+Alt+V) and files (Ctrl+Alt+U, downloads) it never had |
| ~~**Portable recording archives**~~ **✅ shipped** | export by user/target/window/protocol with a manifest and purge; re-import for replay | `GET /api/recordings/archive?actor=&target=&protocol=&since=&until=` returns a tar of the recordings as stored, with a manifest naming each file's stamping audit row and whether it still matches; `POST /api/recordings/archive` re-imports, verified, never overwriting, replayed as imported; `POST /api/recordings/purge` deletes what an archive exported here holds; all audited; console Session Recordings → F7 |
| ~~**Credential escrow export**~~ **✅ shipped** (PAMv2's Phase 20) | a periodic encrypted dump of every secret to a recipient key, mailed or stored, so credentials survive a dead PAM | `PAM_ESCROW_RECIPIENT_FILE`: on a schedule every current secret (the agents' credentials included, a shared account once) is sealed to a recipient's RSA key and written to a write-once directory, never mailed; recorded before it is written and alerted; opened offline by `pam-server -open-escrow FILE -key KEY` with nothing else; what never leaves is listed as left out |
| ~~**Raw TCP tunnel targets** with capture~~ **✅ shipped** (PAMv2's Phase 21) | Universal Tunneling for appliances, recorded as `.pcap` | a `tcp` target (a host and its port, no credential) reached by a forwarded port through the SSH gateway after the same admission as a session; listed, killed, expired and idled like one; recorded as start, end and two byte counts, and with `PAM_TCP_CAPTURE` as a `.pcap` sealed and chained like a recording, whose ceiling ends the session; no agent tool opens one |

### Tier 11 — Idira (Palo Alto Networks) and the 2026 Gartner Magic Quadrant Leaders (2026-12-01)

A sixth pass, and the first aimed at what the market leaders shipped **this
year** rather than at one product's manual. Two things changed the list of
names this document compares itself against. CyberArk is now part of Palo
Alto Networks, and its line was relaunched on 2026-05-12 as
**[Idira](https://www.paloaltonetworks.com/idira)** — the Privileged Access
Manager, Secrets Manager (Conjur), Endpoint Privilege Manager and the rest
keep their functions under the new name. And the
[2026 Gartner Magic Quadrant for Privileged Access Management](https://www.gartner.com/en/documents/8528809)
(21 October 2026) names three Leaders, each by its own announcement:
[Palo Alto Networks](https://www.paloaltonetworks.com/blog/2026/10/palo-alto-networks-named-a-leader-in-the-2026-gartner-magic-quadrant-for-privileged-access-management/),
[BeyondTrust](https://www.beyondtrust.com/press/2026-gartner-magic-quadrant-privileged-access-management-leader)
and [Delinea](https://delinea.com/resources/gartner-magic-quadrant-pam)
(which completed its acquisition of StrongDM in March 2026). The report is
paywalled and was **not read**: the placements are the vendors' own, and the
only statement taken from Gartner is its public abstract — that the market
is moving to privileged access for machines, AI agents included.

Sources actually read: the Idira product,
[PAM](https://www.paloaltonetworks.com/idira/human/privileged-access-management)
(the source of rows 2 and 3: "vault sweeping", and session summaries) and
[vendor-access](https://www.paloaltonetworks.com/idira/human/vendor-privileged-access) pages and
the [launch](https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-introduces-idira--the-next-generation-identity-security-platform-built-for-the-ai-enterprise)
and [dynamic-privilege](https://www.paloaltonetworks.com/blog/identity-security/dynamic-privilege-control-moment-of-action/)
posts; the Delinea Platform release notes for
[Winter](https://docs.delinea.com/online-help/delinea-platform/release-notes/winter-2026.htm),
[Spring](https://docs.delinea.com/online-help/delinea-platform/release-notes/spring-2026.htm),
[Summer](https://docs.delinea.com/online-help/delinea-platform/release-notes/summer-2026.htm) and
[Fall](https://docs.delinea.com/online-help/delinea-platform/release-notes/fall-2026.htm) 2026
and its [runtime-authorization announcement](https://delinea.com/news/delinea-delivers-runtime-authorization-for-ai-agents);
and BeyondTrust's [Pathfinder 26.1 changelog](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-26-1).
BeyondTrust's press pages refuse automated readers, so its AI Agent Security,
NHI Governance and Workload Credentials modules are known here by title only
and no row rests on them. Its documentation does load, and a second reading
on the same day added its 2026 release notes —
[Pathfinder 26.2](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-26-2),
[Privileged Remote Access 26.2.1](https://docs.beyondtrust.com/pra/changelog/privileged-remote-access-26-2-1-release-notes),
Password Safe [26.2](https://docs.beyondtrust.com/bips/changelog/beyondinsight-and-password-safe-26-2-release-notes)
and [26.3](https://docs.beyondtrust.com/bips/changelog/beyondinsight-and-password-safe-26-3-release-notes) —
which the last four rows below come from.
[Privileged Remote Access 26.3.1](https://docs.beyondtrust.com/pra/changelog/privileged-remote-access-26-3-1-release-notes)
was read too and adds no row: an Oracle database proxy and web-session
improvements are infra-bound, its AI session summaries are still in beta
(PAMv2's answer: a recording's summary, and a session id on every row of the trail), and Password Safe 26.4 is announced but
not published.

**How this tier is kept current.** A pass is a day's reading. A weekly
workflow, `.github/workflows/vendor-watch.yml`, checks whether
these vendors have published release notes since the date above and opens
an issue when they have, when the next Magic Quadrant is due, or when the
last pass is more than 90 days old. It reads nothing itself; what it finds
becomes the next tier — as it did, the same day, for Tier 12. See [CONTRIBUTING](../CONTRIBUTING.md#keeping-up-with-the-market). Idira's pages are product
marketing: they name capabilities and seldom mechanisms, so a row cites Idira
only where the mechanism is stated.

Every candidate was checked against the routes, env vars, store types and
analytics maps before being listed. What earlier tiers name is not repeated.
What needs infrastructure this repository cannot exercise honestly — just-in-time
cloud entitlements on AWS/Azure/GCP, external vaults governed in place
(HashiCorp Vault, the cloud secret managers), endpoint agents that remove
local administrator rights, discovery of AI agents across SaaS — stays in
[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) or under the
non-goal below. Delinea's AI approval agent (*IRIS Authorization*, private
preview) is a scope decision: an approval PAMv2 cannot explain rule by rule
is not one it will make.

Three facts the pass established in PAMv2's favour, because the leaders
announced them as new in 2026: SPIFFE/SVID identities for workloads and
agents (Idira "added" them; here), policy evaluated on each
agent tool call with a human hold before it runs (Delinea, July 2026; here), and an MCP surface that executes under policy
(BeyondTrust's 26.1 gateway is read-only by its own changelog). Rows are
struck as phases ship.

| Gap | Leaders | PAMv2 today |
|---|---|---|
| ~~**Rotation pre-validation**~~ **✅ shipped** | Delinea *Remote Password Pre-Validation* (Winter 2026): every dependent system is checked before a rotation, and one failure stops it with nothing changed | `PAM_ROTATE_PREVALIDATE`: each declared consumer is checked while the old secret is still valid — host and name usable, the update not refused by command control, the managing account resolvable, and a read-only query over WinRM as that account connects, logs on and finds it. One consumer not ready refuses the rotation with `424` and `credential.rotate_prevalidation_failed`; target, vault and consumers are untouched. Found on the way: propagation discarded the WinRM exit code, so an update the host refused was audited as done |
| ~~**Vault-sweep detection**~~ **✅ shipped** | Idira ITDR ends a session or raises authentication on "vault sweeping" | a `vault_sweep` risk signal: the **distinct** credentials one actor revealed, checked out or took a one-time code from in a window, past `PAM_ANALYTICS_SWEEP_LIMIT` (default 5), fifteen points each — the eleventh is critical — and it may drive `PAM_ANALYTICS_AUTO_STEPUP` and `PAM_ANALYTICS_AUTO_KILL`. Before it, revealing every secret in the vault scored zero: neither action was in any signal map. Application retrievals and JIT injection are deliberately not deliveries. Detection on the worker's schedule, not a rate limit |
| ~~**A structured summary of a session**~~ **✅ shipped** | Idira *Session Intelligence* (AI-generated summaries); Delinea *Iris Auditing* (structured, searchable session summaries) | `GET /api/recordings/{name}/summary` and console option 6: the hash verdict, duration, volume, the longest quiet gap, and the lines of recorded output that the command deny list matches, each with the time to seek to — the look back over the interactive PTY, which command control never parses while a session runs. Computed from the recording alone, with no model: it reports how many patterns were applied and where matching stopped, and a hit is a place to look, not a verdict. Every audit row of a session — proxied, or hosted by the API server (a portal desktop, a REST WinRM run, a brokered exec) — ends with the session's id, the one the live registry lists, and the summary lists the rest of that session's rows by it, never by actor, target and time |
| ~~**Collections of recordings** with their own access~~ **✅ shipped** — *one permission, replay; comment and delete deliberately not* | Delinea *Collections of Session Recordings* (Fall 2026, public preview): view, comment, download and delete per collection, so an auditor is given specific recordings | a **recording collection** names recordings and the usernames who may replay them, with an optional expiry (migration `0070`). Managing one needs `manage_users` **and** `read_audit` — nobody delegates what they cannot see; reading needs neither: a member replays exactly those recordings through the ordinary audited, hash-checked playback, preceded by `recording.collection.view`. Every refusal on the member route is one `404`, with the reason on the audit trail. Console menus **39** and **40** |
| ~~**Revoke one portal login**, and a user's view of their own~~ **✅ shipped** | Delinea *Manage Active User Sessions* (Summer 2026) | every login records the address and client it was made from (migration `0069`); `DELETE /api/login-sessions/{id}` ends one and leaves the user's others and their target sessions; `GET` / `DELETE /api/me/login-sessions` and console menu **38** give a signed-in person their own, the one in use marked. "Mine" rests on the login row presented, not on the caller's name, so an API token — even one of the same name — gets `409` and cannot list or end a person's logins; someone else's id answers exactly as a missing one |

| ~~**TOTP secrets on a credential**~~ **✅ shipped** | BeyondTrust Password Safe 26.3: a time-based one-time-password secret stored on a credential, its current code viewed or retrieved | `secret_type: "totp"` vaults the seed (or an `otpauth://` URI) and `POST /api/credentials/{id}/totp` returns the current code and until when it is good, behind the same gates as reveal. The seed is never revealed, checked out or delivered — break-glass included. Found on the way and fixed for every type: a data-only credential (a vaulted `file`) could be picked to open a session, and the SSH proxy offered it to the target as a password |
| ~~**A justification before connecting**~~ **✅ shipped** — *no safe-level flag yet* | BeyondTrust PRA 26.2.1: a per-asset policy that will not start a session without a typed reason, written to the audit log | `require_reason` on a target (migration `0071`) or `PAM_REQUIRE_CONNECT_REASON` everywhere: a session does not start without a typed reason of 8–500 characters, enforced in the shared admission gate and at every API door — the operator-certificate door — and recorded with the session. The SSH gateway asks in-band after the password; REST doors take `X-PAM-Reason`; the console prompts. A door that cannot ask refuses — database clients, and an AI agent's call unless a person approved it — so there is no way round. Break-glass is exempt |
| ~~**Secret history, with revert**~~ **✅ shipped** | BeyondTrust Secrets Safe 26.2: previous versions of a secret are kept and can be restored | `PAM_SECRET_VERSIONS` (off by default, at most 20): a rotation keeps the secret it replaces as the ciphertext it was (migration `0072`), listed without the secrets and restorable with `POST /api/credentials/{id}/versions/{vid}/restore` — which changes the vault, not the target, keeps what it displaces, and reports whether the restored secret logged in. `-rotate-kek` re-wraps versions, and a DoubleLocked secret is never kept, so neither earlier guarantee is weakened |
| ~~**Workload identity for the application-secrets API**~~ **✅ shipped** — *exact subjects; several issuers; verified against GitHub's live issuer and Entra's live discovery and keys, not with an Entra-signed token* | BeyondTrust Pathfinder 26.2: a service presents an OIDC token from a trusted issuer (GitHub Actions, Entra, Okta) instead of holding a platform credential | `PAM_APP_OIDC_ISSUER` + `PAM_APP_OIDC_AUDIENCE`: an application bound to an `oidc_subject` (migration `0073`) authenticates with a short-lived RS256 token from the one trusted issuer and **has no key**. The issuer's keys come from configuration or its discovery document, never from the token; `iss`, `aud`, expiry and an exact `sub` are all required; every bad token is the same throttled `401`. Grants and the retrieval audit are unchanged |

**Every row of Tier 11 has shipped**.

### Tier 12 — BeyondTrust Identity Security Insights, 2026 (2026-12-01)

A seventh pass, and the first one **started by the watch** rather than by a
person: the weekly vendor-watch workflow opened issue #508 (in the PAMv1 repository, before the move to PAMv2) for three
release notes nobody had read. Tier 11 read BeyondTrust's Pathfinder,
Privileged Remote Access and Password Safe notes and not its
threat-detection line, Identity Security Insights —
[26.04.1](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-04-1),
[26.08.1](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-08-1) and
[26.10.1](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-10-1),
all three read in full. The pages carry no release dates, and 26.10.1 names
only some of its "20 new recommendations and 3 new detections", so the rows
below rest on what it describes, not on a list of names.

Insights is a detection product over *other* systems — Okta, Entra ID, AWS —
and most of these three releases is graph coverage of those tenants: Okta
admin roles, API tokens and federation trust, Amazon Bedrock AgentCore
gateways and runtimes, cross-cloud escalation chains. That is
[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) territory: PAMv2's
blast-radius engine evaluates AWS IAM from a supplied graph and
holds no connector to anybody's tenant. *PathfinderAI* (early access, US
only), a natural-language assistant over the findings, is the same scope
decision as Tier 11's: PAMv2 ships no language model. Its *Entitlements
List* is what `GET /api/access/reach` and the access review already answer,
and its *Take Action* webhook and Forcepoint export are what the alert
webhook and the OCSF export already are.

What is left is what those releases say about the detection product
**itself**, turned on the server's own trail and its own accounts. Each was
checked against the analytics maps, the report package and the store.

| Gap | BeyondTrust Insights | PAMv2 today |
|---|---|---|
| ~~**Persistence: minting standing access**~~ **✅ shipped** — *detection after the fact; hand onboarding in bulk trips it* | 26.10.1 alerts when an admin creates an API token, links the org to another, or adds a hook that sends identity data out — the moves that keep access after the first compromise | an `access_minting` risk signal: the **distinct** identities an actor issued a credential to in a window — created users, rotated tokens, agent keys, workload identities, applications, SCIM keys, and endpoint agents and vendor logins — past `PAM_ANALYTICS_MINT_LIMIT` (default 3) score ten points each and may drive the automated response. SCIM provisioning, a caller's own short-lived tokens and grants to existing identities are excluded by design |
| ~~**A signal says what it is and what to do**~~ **✅ shipped** — *three of the six themes; one technique per signal; guidance, not automation* | 26.10.1 gives every detection one theme (Hygiene, Misconfiguration, Risky Behavior, Excessive Access, IoA, IoC), a MITRE ATT&CK technique, a NIST 800-53 control and numbered remediation steps ending in a verification | a catalog of the ten signals: theme, ATT&CK technique and tactic, NIST SP 800-53 controls, meaning, and numbered steps naming the console menu or setting, the last always a verification. On each finding (`theme`, `attack`), at `GET /api/analytics/signals`, in the console (Risk Analytics → F6) and as OCSF `finding_info.attacks` on exported risk findings. Tests hold it to the engine's own signal list and to menus and settings that exist |
| ~~**Hygiene of the privileged accounts themselves**~~ **✅ shipped** — *stored accounts only; a report, not an alert* | 26.10.1: Super Admins who are dormant, suspended or too many; an admin console that does not require MFA; 26.04.1's "stale accounts with privileged access" | `GET /api/reports/hygiene` (Reports → F6): eight findings about the accounts that can administer PAMv2 — dormant, disabled but still privileged, no second factor, a console that does not require one, too many, non-expiring tokens, the bootstrap key in daily use, and applications bound to a pull request's subject (Tier 13). Idle agent keys were a ninth until PAMv2's Phase 5 gave agents to the agent broker, whose access review (`GET /api/reviews`) reports them now. Each finding comes with its subjects and steps ending in a verification. It names every check it ran and counts what it left out. An administrator is whoever holds `manage_users`, by role or profile |
| ~~**A finding has a status**~~ **✅ shipped** — *a record only: it changes no score and stops no response* | 26.10.1's Status tab records who changed a finding's status, when and why | `POST /api/analytics/reviews` (Risk Analytics, option 7): who reviewed an actor's finding, as `expected`, `investigating` or `confirmed`, why, and until when (a day by default, a week at most). Shown on the finding, marked **stale** when the score has risen since; nobody reviews a finding about themselves. It is an `analytics.review` row in the hash-chained audit trail, not a table |

**Every row of Tier 12 has shipped**, and Tiers 11 and 12 were audited against these rows:
each new console screen was driven in a browser, every row was checked against the page it cites,
and what did not hold was fixed (PAMv1's [roadmap](history/PAMv1-ROADMAP.md) records each defect).

### Tier 13 — BeyondTrust's monthly changelogs, 2026 (2026-12-02)

An eighth pass, made because the watch was found to be **blind**: it probed
the next release each vendor was expected to publish, and BeyondTrust names
its releases irregularly. The changelog indexes listed thirteen published
entries no pass had read —
[Identity Security Insights](https://docs.beyondtrust.com/insights/changelog)
26.05, 26.06, 26.07, 26.08, 26.09, 26.10 and
[26.11](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-11)
(24 November), [Pathfinder 26.09](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-2609),
[Pathfinder Workload Credentials](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-workload-credentials)
(14 October), and Privileged Remote Access 26.2.2, 26.2.3, 26.2.4 and its
October security patch — all read in full. The watch now reads the indexes
themselves. Delinea's release-notes index lists nothing after
Fall 2026, and no Leader announcement is dated after the Tier 12 pass.

Most of it is coverage of other systems — Claude Enterprise, CrowdStrike
Next-Gen SIEM, Entra device-code phishing, Azure managed-identity paths,
Bedrock and Claude Platform API keys, per-team workspaces — which is
[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) territory, as in
Tier 12. Insights 26.06's AI explanations are the standing scope decision:
PAMv2 ships no language model. Pathfinder's directory sign-in is what the server's directory sign-in already does, its language selection does not apply to a 5250 console,
and its cross-region failover is infrastructure. The four PRA releases are
maintenance. Each row below was checked against the code.

| Gap | BeyondTrust | PAMv2 today |
|---|---|---|
| ~~**An application any pull request can authenticate as**~~ **✅ shipped** | Insights 26.05: a cloud OIDC trust that pins a repository but not a branch or tag | the hygiene report's `workload_binding_unpinned` names every application bound to GitHub's pull-request subject (`repo:…:pull_request`), and creating one says so. Allowed — a team may mean it — but never silent |
| ~~**More than one trusted workload issuer**~~ **✅ shipped** | Workload Credentials (Oct 2026): GitHub Actions, Kubernetes service accounts and any custom OIDC issuer, side by side | `PAM_APP_OIDC_ISSUER` takes a list; each issuer is verified with its own discovered keys, and an application is bound to an issuer **and** a subject (migration `0074`), so two clusters issuing the same service-account subject are two bindings. A token cannot pass as another trusted issuer. Entra's live discovery and keys checked |
| ~~**A source-network allowlist for the whole deployment**~~ **✅ shipped** | Pathfinder 26.09: the organisation's trusted address ranges, required on top of credentials and MFA | `PAM_SOURCE_ALLOWLIST`: refused before every API route — sign-in and the machine APIs too — and in every proxy's admission gate, on top of per-user lists; health probes and break-glass exempt; refusals audited, throttled per source |
| ~~**Findings as a spreadsheet, with what to do**~~ **✅ shipped** | Insights 26.11 *Findings Explorer*: every finding in one grid, exported as CSV with its concern, remediation, environment and scope | `GET /api/analytics/risk?format=csv` (Risk Analytics → F9): one row per finding and signal, with its technique, NIST controls, meaning, numbered remediation and standing review; formula-shaped cells neutralised; each export audited |
| ~~**Review many findings at once**~~ **✅ shipped** | Insights 26.11: one status and comment applied to every selected finding | `POST /api/analytics/reviews` takes `actors` (up to 100); 7 on several rows of Risk Analytics. One `analytics.review` row per actor at its own score; checked whole first, so a list naming the caller or an actor with no finding records nothing |

**Every row of Tier 13 has shipped**.

Found on the way, from GitHub rather than a Leader: since
[April 2026](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens)
GitHub puts immutable ids in the OIDC subject of new repositories
(`repo:OWNER@ID/REPO@ID:…`), because a name-based subject could be minted by
whoever holds the name after a rename or deletion. The workload sign-in was verified against GitHub's real issuer with such a subject, and the
ADMIN-GUIDE shows that form.

### Tier 14 — Idira's dated platform updates, 2026 (2026-12-03)

A ninth pass, correcting what the earlier ones said of Idira: that it
publishes no dated release notes and is known only from product pages. It
does — the CyberArk documentation it inherits carried versioned release
notes, and since August Palo Alto Networks summarises each month's in a
*Platform Updates* post:
[August 2026](https://www.paloaltonetworks.com/blog/identity-security/machine-agentic-identity-updates-august-2026/)
and [September–October 2026](https://www.paloaltonetworks.com/blog/identity-security/idira-machine-ai-agent-identity-updates-september-october-2026/),
both read in full, with the dated product posts beside them
([Prisma AIRS GA](https://www.paloaltonetworks.com/blog/identity-security/idira-agent-identity-security-now-ga-for-prisma-airs/), 22 October;
[ZSP for managed Kubernetes](https://www.paloaltonetworks.com/blog/identity-security/zero-standing-privilege-managed-kubernetes/), 15 September;
[continuous governance](https://www.paloaltonetworks.com/blog/identity-security/continuous-identity-governance-idira/), 21 October).
Two sources could not be read and nothing rests on them: the release notes
on docs.cyberark.com, which search engines still index but which answer 404
to a real browser since the rebrand, and a LIVEcommunity post on session
management behind a bot check. The watch now follows the *Platform Updates* series.

Most of it is machine and agent identity infrastructure PAMv2 does not run:
discovery of agents across clouds and SaaS (Origin-ID onboarding,
remediation from an inventory), issuing SPIFFE identities with their own
attestation (Gemini, EC2 instance identity, a per-trust-domain X.509 CA —
PAMv2 *verifies* SVIDs; it is not a SPIFFE server), Secrets Hub's
sync to cloud secret stores (already Tier 4's frontier), and moving a
self-hosted CPM to SaaS. What PAMv2 does already: rotating Linux accounts
needs no Windows host (its rotators speak SSH), a Kubernetes projected token
is verified by its issuer's keys, and an over-limit caller gets
`429` on sign-in and agent calls — a general limit on every REST call is the
reverse proxy's. Each row below was checked against the code.

| Gap | Idira | PAMv2 today |
|---|---|---|
| ~~**Accounts that share a secret, rotated together**~~ **✅ shipped** | Sep–Oct 2026: rotate shared secrets as account groups | a **credential group** (menu 41, `/api/credential-groups`, migration `0075`) rotates its members to one new password, all or nothing: every member is checked first, targets are changed in turn and put back if one refuses, and only then is each vaulted. Rotating any member rotates its group, from any path; an agent may not start one |

**Every row of Tier 14 has shipped**.

One thing those updates describe is not a row of the server's: Secure AI Agents' Identity
Broker sits in front of *other* MCP servers — a policy of user × agent × tool, OAuth apps
registered by DCR, every call audited (2 August and 2 September 2026). In PAMv2 that shape is
the agent broker's upstream mode ([AGENT-BROKER.md](AGENT-BROKER.md)), which
fronts other MCP servers with pinned tools and a credential injected per call.

### Tier 15 — BeyondTrust's December changelogs, 2026 (2026-12-08)

A tenth pass and the first since the merge, opened by the watch (issue #82) for
two entries the changelog indexes listed and no pass had read:
[Identity Security Insights 26.12](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-12)
and [Pathfinder MCP and PathfinderAI 26.12](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-mcp-and-pathfinderai-26-12),
both read in full. Neither page carries a date beyond its name, though the
Pathfinder notes name 3 December 2026 as the day PathfinderAI starts to need
the MCP gateway. Password Safe 26.4 is still a coming-soon page, and Delinea's
index and Idira's *Platform Updates* list nothing new since Tier 14.

Insights 26.12 opens its findings to other tools through a REST API and a
read-only MCP server. Pathfinder 26.12 takes its MCP gateway, the subject of
Tier 11's remark that BeyondTrust's gateway is read-only, out of early access,
and lets each person make their own tokens for it. Some of this is already here:
a finding's status set on up to 100 findings at once with a comment
(Tier 13), types that carry their ATT&CK technique and NIST controls (Tier 12),
a token that acts as the person who holds it, and a switch that stops every agent at once
(the agent broker's kill switch, `POST /api/killswitch`). Pathfinder warns that MCP clients keep
bearer tokens in plaintext configuration files. For agents, the agent broker's answer is a key bound to a
proof of possession (`POST /api/agents/{id}/dpop`, RFC 9449). Some is not a row. AI
explanations are the standing scope decision: PAMv2 ships no language
model, so a monthly allotment of chat queries has nothing to count.
ServiceNow privilege scoring, like the rest of Insights' graph coverage, is
[docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) territory. Regional availability is
infrastructure. Cursor pagination answers a list PAMv2 does not have: the risk
endpoint returns at most one finding per actor over a window of at most a week.
Each row below was checked against the code.

| Gap | BeyondTrust | PAMv2 today |
|---|---|---|
| ~~**Findings filtered by what they are**~~ **✅ shipped** (PAMv2's Phase 13) | Insights 26.12 API: list findings across the tenant or for one identity, filtered by status, severity, type, theme and category; the type lists filtered by ATT&CK tactic and technique and NIST family and control | `GET /api/analytics/risk` (and its CSV) takes `actor`, `signal`, `theme`, `technique`, `tactic`, `nist` and `review` (`expected`, `investigating`, `confirmed`, `none`) beside `min_level`; `GET /api/analytics/signals` takes the catalog's; people's and agents' findings are one list from one engine |
| ~~**Who holds the most privilege, ranked**~~ **✅ shipped** (PAMv2's Phase 13) | Insights 26.12: rank identities and accounts by privilege, then trace each one's paths to privilege | `GET /api/access/ranking` ranks every person with a local row and every granted agent together, from the one inventory and its grants: administrative capabilities, critical targets, secrets they could take out, targets, standing and just-in-time reach, each traced to the grant, membership or bypass behind it (menu 48) |
| ~~**Tokens a person makes for themselves**~~ **✅ shipped** (PAMv2's Phase 11) | Pathfinder 26.12: each user creates their own tokens with an expiry (30, 60 or 90 days, or a date up to a year), lists them filtered by status, and revokes one at once; a token has the user's permissions and no more | a person with a local row makes, lists and revokes their own tokens (`POST`, `GET /api/me/tokens`, `DELETE /api/me/tokens/{id}`; the server's menu 44, the agent broker's menu 17), each with an expiry of 1 to `PAM_PERSONAL_TOKEN_MAX_DAYS` days (default 90), acting as them with exactly their rights at both halves' doors and unable to make another; an administrator lists and revokes everyone's (`GET`, `DELETE /api/tokens`, menu 45); `token.create` and `token.revoke` are on record |
| ~~**An agent key a scanner can recognise, with a ceiling on its life**~~ **✅ shipped** (PAMv2's Phase 11) | Pathfinder 26.12: every token begins `MCP_` and lives a year at most | an agent key begins `pama_` (64 hex characters), beside `pamt_` and `pamd_`, and [deploy/secret-scanning/gitleaks.toml](../deploy/secret-scanning/gitleaks.toml) recognises all three (held to minted bearers by a test); keys issued before still work. `PAM_AGENT_KEY_MAX_DAYS` refuses a key asked for beyond it, or for ever, and a rotation brings an older key within it |
| ~~**The server's findings on the administration MCP**~~ **✅ shipped** (PAMv2's Phase 13) | Insights 26.12: an AI assistant looks up detections, recommendations, identities and paths to privilege over MCP, read-only, turned on by an administrator | the administration MCP (`PAM_ADMIN_MCP`) reads them read-only: `pam___findings` (the one engine's findings, filtered) and `pam___privilege_ranking` |

Each row that gets built becomes a phase of [ROADMAP.md](../ROADMAP.md), planned there first.
Phases 11 and 13 built all five (2026-12-10).

### Tier 16 — BeyondTrust's maintenance releases, December 2026 (2026-12-15)

An eleventh pass, opened by the watch (issue #97) for two entries the changelog indexes
listed and no pass had read:
[Privileged Remote Access 25.3.6](https://docs.beyondtrust.com/pra/changelog/privileged-remote-access-25-3-6-release-notes)
and [BeyondInsight and Password Safe 26.3.2](https://docs.beyondtrust.com/bips/changelog/beyondinsight-and-password-safe-26-3-2-release-notes),
both read in full. Neither page carries a date. Password Safe 26.4 is still a coming-soon
page.

Both are maintenance releases and say so: no new feature, no enhancement. Privileged Remote
Access 25.3.6 resolves one issue, a vulnerability in Remote Support that let a remote
attacker perform file operations on an appliance (BeyondTrust's advisory BT26-05), and exists
to carry a deployment to 26.3.1. Password Safe 26.3.2 resolves seventeen. A fix is not a
feature, but it says what the product does, and a defect one vendor shipped is a question to
put to this code. Those that have an equivalent here were checked against it:

- **A name that matches two directory entries.** Password Safe cleared the person's name and
  e-mail and took them out of their mapped groups. PAMv2 refuses the sign-in unless the
  search returns exactly one entry (`internal/auth/ldap.go`).
- **Two SCIM updates at once.** Password Safe lost one of two simultaneous updates to a
  group. PAMv2's SCIM changes a person one column per statement (the active flag, the
  external id, the manager), so two updates of different attributes do not overwrite each
  other. It had no groups to update when this was read, which was the row below; since
  PAMv2's Phase 23 it has, a row's groups change while the row is held, and
  `TestTwoUpdatesAtOnceBothHold` sends sixteen changes to one group together and finds them
  all.
- **Entra ID in a sovereign cloud.** Password Safe looked a US Government tenant's groups up in
  the commercial cloud. PAMv2's Entra ID sign-in takes its authority host from
  `PAM_ENTRA_AUTHORITY_HOST` and reads groups from the token it verified, not from a second
  service.

The rest is that product's own: propagation to Windows over RPC, a bundled SFTP library,
its session-monitoring utility for Windows, Smart Rules, grid filters.

| Gap | BeyondTrust | PAMv2 today |
|---|---|---|
| ~~**Groups the provider pushes**~~ **✅ shipped** (PAMv2's Phase 23) | Password Safe's SCIM takes groups and their members from the identity provider (26.3.2 fixes two updates to one group at once) | `/scim/v2/Groups`: a provider creates, reads, replaces, patches and deletes groups and their members in the requests Entra ID and Okta document, and a membership is a group on the person's row, which a grant, a safe membership, a rule and a policy's `approvers:` read at the next request. A key manages groups only when an administrator made it for that, cannot touch a privileged person, and a group gives no role and never holds an agent. An administrator changes a row's groups too (`PUT /api/users/{id}/groups`, both consoles). Leaving a group ends what it gave at every door, and ends an open session through a target no longer reached. Not run against a provider's real tenant ([open items](../ROADMAP.md#open-items-carried-over)) |

### Tier 17 — Palo Alto Networks buys Clutch Security (2026-12-18)

A twelfth pass, not opened by the watch: an acquisition, not a release. On 17 December 2026
Palo Alto Networks
[announced a definitive agreement](https://www.paloaltonetworks.com/blog/ai-security/prisma-airs-clutch-security/)
to buy [Clutch Security](https://www.clutch.security/), whose product secures non-human
identities and AI agents, and to put it into Prisma AIRS and Idira. Terms were not disclosed
(about $500 million is a press report, not a figure either company gave), and the close is
expected by the end of April 2027, [as reported](https://securityboulevard.com/2026/12/palo-alto-networks-to-acquire-clutch-security/);
until then nothing is shipped, and what Palo Alto says the combined product will do is a plan.

Read: Palo Alto's announcement, Security Boulevard's report, and Clutch's
[platform](https://www.clutch.security/platform),
[discovery](https://www.clutch.security/nhi/discovery) and
[zero-trust](https://www.clutch.security/platform/zero-trust-protection) pages. They are
product marketing and name few mechanisms. What they do state:

- **Out of the request path.** Clutch connects "API-based, agentless" to clouds, SaaS
  applications, code repositories, CI/CD, vaults (CyberArk and HashiCorp among them),
  password managers, endpoints and AI platforms, more than a hundred of them. It is not a
  proxy or a broker: it sees, ranks and hands work to other tools; its own pages do not say
  it rotates or revokes anything itself.
- **Identity lineage.** For each non-human identity, agent or secret: its origin, its owners
  and creators, where it is stored, what consumes it and what it can reach. For an agent, the
  person who deployed it, then its tools, its credentials and the resources behind them.
- **Risk by reach, and baselines.** Findings ranked "by what each one can access", such as
  "agents with production credentials" and "secrets stored outside your vault"; alerts on
  behaviour outside a baseline, such as "an agent reaching resources outside its scope".
- **Short-lived in place of static.** "The transition from static, long-lived NHIs to
  ephemeral, auto-expiring identities", without saying what issues them.
- **Its research.** On one laptop, four coding agents held 88 credentials across 12 services,
  and 73% of the agents' tool use it observed was outside the Model Context Protocol: `git`
  and cloud command-line tools with credentials on the machine.

What it means here. Idira already enforced in the path (its Agent Identity Security through
the Prisma AIRS AI Gateway); Clutch is the half outside it, the agents and credentials that
never reach a gateway. PAMv2 is an enforcement point: the agent broker, credentials opened at
the call, accounts and tokens made per session or call, one chained trail. It sees its own
estate and nothing beyond it. The 73% is aimed at every broker, PAMv2's included: a call
that does not come through the broker is not governed by it. PAMv2's answer is to leave an
agent nothing to go around it with, which is what per-call SSH certificates, per-call
Kubernetes tokens, accounts made per session on SQL Server and MySQL, and finding and
removing standing SSH keys (PAMv2's Phases 28 and 35) are for; it cannot find a credential
an agent already holds on a laptop or in a pipeline.

Much of what Clutch sells is here for the estate PAMv2 holds: every agent has an accountable
owner, and stops when the owner stops being accountable; a delegated person
(`caller.user`) and the actors nested in a token ride every row; agents are discovered as
Kubernetes service accounts, local accounts on targets by the account scan, and standing SSH
keys by the key scan; reach is ranked for people and agents (`GET /api/access/ranking`, the
AWS IAM blast-radius engine, `pam___findings`); and an agent's calls feed velocity,
peer-outlier and novelty scoring. Discovery beyond the estate (endpoints, SaaS, code
repositories, CI, other vaults), and revoking a leaked agent key on a secret-scanning report,
need systems and accounts PAMv2 does not run; they are in
[EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md), not rows here.

| Gap | Clutch Security (Idira, once it closes) | PAMv2 today |
|---|---|---|
| ~~**One agent's lineage, read in one place**~~ **✅ shipped** (PAMv2's [Phase 36](../ROADMAP.md#phase-36--an-agents-lineage-read-in-one-place)) | The Identity Lineage graph: an agent traced from the person who deployed it through its tools and credentials to what it can reach | One request joins what PAMv2 holds: how the agent signs in, who answers for it and who did before, the people it acted for and the delegations between, each target it may reach and why, the credentials it was admitted to there, what it did, and what it was given and did not use. On every door that reads agents (`GET /api/agents/{id}/lineage`, both consoles, the administration MCP's `pam___lineage`); a list, not a graph, for the identities PAMv2 holds and no others |

Each row that gets built becomes a phase of [ROADMAP.md](../ROADMAP.md), planned there first.

### Tier 18 — Password Safe 26.4 and BeyondTrust's December updates (2026-12-24)

A thirteenth pass, opened by the watch (issue #123) for three pages no pass had read, each read
in full:
[BeyondInsight and Password Safe 26.4](https://docs.beyondtrust.com/bips/changelog/beyondinsight-and-password-safe-26-4-release-notes),
[Identity Security Insights 26.12.1](https://docs.beyondtrust.com/insights/changelog/identity-security-insights-26-12-1)
and [Pathfinder 26.12.1](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-26-12-1-release-notes).
Each page's data gives 17 December 2026. The other indexes the watch follows list nothing new:
Delinea's Winter 2027 page does not exist yet, and Idira has published no *Platform Updates*
since September and October 2026. Its other December posts were not read: they are opinion and
event pages by their titles.

Password Safe 26.4 is a full release: rotation on a calendar, deleted secrets kept for 30
days, install keys that live 15 minutes, and 53 fixes. Insights gives each account
one risk score and maps who is an administrator on each scanned machine. Pathfinder starts
role-based access, with a role of its own for reading what was said in an AI session.

A defect one vendor fixed is a question to put to this code. Two had the wrong answer here, and
were fixed the same day ([the self-audit](SECURITY-GAPS.md#fixed-findings), FS and FT):

- **Events lost when the receiver had closed the connection.** Password Safe lost events sent
  over TCP and TLS. So did PAMv2's syslog stream: the first batch after a collector closed the
  connection counted as delivered and never arrived. It now connects again first.
- **A password check that timed out, taken for a wrong password.** Password Safe queued a
  needless reset. PAMv2 reported a host that did not answer as `out_of_sync`, and with
  `?remediate=true` reset a password that was right. It now says `unverified` and resets nothing.

These it already answers:

- **The directory's certificate must name the directory.** `ldaps://` checks the name against
  the address in `PAM_LDAP_URL`, unless `PAM_LDAP_INSECURE_SKIP_VERIFY` is on.
- **A ticket in an excluded state.** PAMv2 lists the states that allow access, not those that
  refuse it, so a state nobody thought of is refused (`internal/ticket`).
- **Events written a few seconds late.** On PostgreSQL the stream waits on a gap in the row
  ids until the row above it is ten seconds old.
- **Two SCIM updates to one group, and a name that matches two directory entries.** Both were
  read in Tier 16.
- **Scripts in the console.** The agents' console runs only scripts that carry the page's nonce;
  the server's runs those and the files it serves itself. No setting relaxes either.

Some of the new features are here too: secrets imported from a CSV file
(`POST /api/inventory/credentials.csv`), several roles held at once giving all of their rights,
and somebody who manages who is in one safe and no other (`can_manage`). Pathfinder warns that
its *All sites* role covers only the sites there are when it is saved; a label rule here covers
a target added later. Some are not rows. Passwords kept in a browser belong to a password
manager for a workforce, which PAMv2 is not. Privilege levels for Entra ID and Azure, and SAP's
encrypted connections, need accounts and systems PAMv2 does not run
([EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)). Smart Rules, faster reports and new menus
are that product's own. BeyondTrust is also retiring its on-premises multi-tenant feature,
which stays a scope decision here.

Each row below was checked against the code. One is shipped and one is planned.

| Gap | BeyondTrust | PAMv2 today |
|---|---|---|
| **A rotation at the hour its owner chose** (planned as PAMv2's [Phase 38](../ROADMAP.md#phase-38--a-password-changed-at-the-hour-its-owner-chose)) | Password Safe 26.4: each account's password changes daily, weekly or monthly (the second Tuesday, or the same date), with a time, a start date and a time zone | One age for every password (`PAM_ROTATE_MAX_AGE_HOURS`), looked at every `PAM_ROTATE_INTERVAL_MIN`. No account or target has a schedule of its own, so a password can change in the middle of its working day |
| ~~**A deleted credential that can come back**~~ **✅ shipped** (PAMv2's [Phase 37](../ROADMAP.md#phase-37--a-deleted-credential-that-can-come-back)) | Password Safe 26.4: deleted secrets, folders and safes are kept for 30 days, restored or purged by hand, on by default | `PAM_DELETED_KEEP_DAYS` (off by default, at most 365) keeps a deleted target, credential or shared account sealed until its date, out of every door's reach; it is restored without its grants, and removed early only by two administrators. Users, safes and grants are not kept |
| **Reading what a session said, apart from knowing it happened** | Pathfinder 26.12.1: only a session auditor or a product administrator reads prompts, replies and transcripts; everyone else sees the same events with the text removed | `read_audit` opens both: the trail, every recording, and an agent's arguments and results. Auditors and approvers hold it, and no custom profile can give one without the other |
| **An endpoint agent enrolled by a code that expires** | Password Safe 26.4: a Resource Broker installs with a code good for 15 minutes or 25 requests, revoked when the installation ends | `POST /api/endpoint-agents` answers with the key `pam-agent` uses from then on: whoever installs it handles the lasting key, which has no expiry and changes only by revoking the agent and making another |
| **Who is an administrator on a machine** | Insights 26.12.1: the members of each machine's privileged groups (on Linux `sudo` and those equal to root, such as `docker`), and the account each Windows service and scheduled task runs as | The account scan marks only uid 0 as privileged on Linux, and members of `Administrators` on Windows. Its answer is shown and not kept, and what runs as an account is declared by hand (`POST /api/credentials/{id}/dependencies`) |
| **One list ordered by privilege and by what is wrong** | Insights 26.12.1: a score from 0 to 100 for each account, half its privilege and half its open findings, to say which to fix first | Two lists: `GET /api/access/ranking` by privilege, and the risk findings by behaviour. An agent's lineage shows both for one agent; nothing orders everyone by the two together |
| **What a deployment depends on, tried before it is needed** | Insights 26.12.1: a validator tries each domain's DNS, ports, sign-in and permissions, and names the likely cause and the step that fixes it | Some are tried at the start (an evidence bucket that does not lock refuses it). Nothing tries the directory, the mail server or the alert webhook on request, or says what to fix: a wrong setting shows when something first uses it |

Each row that gets built becomes a phase of [ROADMAP.md](../ROADMAP.md), planned there first.

### Deliberate non-goal

[Endpoint Privilege Management](https://www.beyondtrust.com/privilege-management) —
removing local admin rights and elevating sudo/apps via an **endpoint agent**
(BeyondTrust / Delinea's core) — is a different product category that doesn't fit a
vault + proxy chokepoint, and is **out of scope** by design.

### Where it stands, and what's next

Phases 14 to 22 of PAMv2's [roadmap](../ROADMAP.md#after-phase-13) have shipped: Phase 14
closed the five open findings of the self-audit ([SECURITY-GAPS.md](SECURITY-GAPS.md): DM, DN, EB,
EE, EF), Phase 15 was a run on a real deployment, and Phases 16 to 22 took the seven unstruck
rows of Tiers 8–10 above, one each (Tier 15 is struck whole), and Phase 23 the row of Tier
16, Phase 24 ran three proofs on real software in CI, Phase 25 exports the trail's
signed head on a schedule, Phase 26 sends a signed notice when a secret rotates, and Phase 27
keeps the SSH authority's key in an HSM or in Vault, Phase 28 finds the SSH keys standing
on targets (Tier 4), [Phase 29](../ROADMAP.md#after-phase-22) brokers MySQL sessions
(Tier 3's connector breadth), and [Phase 30](../ROADMAP.md#after-phase-29) web sessions to
self-hosted consoles (Tier 3's web session proxying, without SaaS), Phase 31 shells in
Kubernetes pods with a token made for the session, Phase 32 the evidence in an S3 bucket
with Object Lock, Phase 33 directory groups held just in time, Phase 34 MySQL and
MariaDB accounts made per session, and Phase 35 removes a standing key a scan found (Tier 4),
with a second administrator's approval. Phase 36 reads an agent's
lineage in one place (Tier 17's one row), and Phase 37 keeps a deleted credential so
that it can come back (Tier 18). A rotation at a chosen hour is planned as
Phase 38, and the other five rows of Tier 18 are not planned yet.
Multi-tenancy stays a
scope decision. A workload sign-in has not been exercised against a real Entra ID tenant
([open items](../ROADMAP.md#open-items-carried-over)). Anything needing external infrastructure or a paid account is
catalogued in [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) rather than being faked.

**All four Tier-1 gaps and all three Tier-2 gaps are closed** (including one-time access), **three of the five Tier-3 gaps** (Zero Standing Privilege, privileged threat analytics, and the identity blast-radius / CIEM engine), and the **first Tier-4 gap** (the application-secrets API). The rest of Tier 3 (connector breadth, *live* cloud-CIEM ingestion, web proxying) and Tier 4 (Terraform provider, Secrets-Hub sync-out, SSH-key fleet discovery, thick-app components) are the next frontier — each gated on external infrastructure or accounts, catalogued in [docs/EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).

## Quickstart

> **Run specs** (ports, resource requests/limits, Docker/Kubernetes versions, PostgreSQL, storage, sizing) live in **[docs/REQUIREMENTS.md](REQUIREMENTS.md)**.

### Virtual appliance (VirtualBox / VMware)

The whole thing as one importable VM — Debian 13, PostgreSQL, the binary and the
full source tree. Built by [`deploy/ova/build.sh`](../deploy/ova/) with QEMU and no
root, VirtualBox or Packer required:

```bash
cd deploy/ova && ./build.sh          # ~15 min; → ~/.cache/pamv2-ova/*.ova
VBoxManage import ~/.cache/pamv2-ova/pamv2-appliance-13.7.0.ova
VBoxManage modifyvm pamv2-appliance --natpf1 "portal,tcp,127.0.0.1,8080,,8080"
VBoxManage startvm pamv2-appliance --type headless
# → http://127.0.0.1:8080 — the admin key is generated on first boot and
#   printed to the VM console (also /root/pamv2-credentials.txt)
```

No secret is baked into the image: the vault master key, admin key, database
password and SSH host keys are all generated on **first boot**, so two imports of
the same OVA never share a root of trust. See
[deploy/ova/README.md](../deploy/ova/README.md).

### Local demo (no database)

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=$(openssl rand -hex 24)
export PAM_DATABASE_URL=memory
./pam-server
# → portal at http://localhost:8080 (Sign On with your PAM_API_KEY)
#   SSH proxy on :2222
```

### docker-compose (with hardened PostgreSQL)

The Docker/compose files live under [`deploy/docker/`](../deploy/docker/):

```bash
cd deploy/docker
cp .env.example .env      # fill PAM_MASTER_KEY, PAM_API_KEY, POSTGRES_PASSWORD
docker compose up --build
# → http://localhost:8080
```

### Kubernetes

> ⚠️ **One thing to know before you run this:**
> `deploy/k8s/postgres-cnpg.yaml` declares a **CloudNativePG** `Cluster`, so
> `kubectl apply -k deploy/k8s/` fails on an unknown kind unless the
> [CloudNativePG operator](https://cloudnative-pg.io/) is installed first.
> Install it, or apply the individual manifests you want and bring your own
> PostgreSQL. Use **`-k`**, not `-f`: `-f` on the directory sweeps up
> `secret.example.yaml`, which declares `pam-secrets` with `CHANGE_ME` values and
> would overwrite the secret you just created. (The manifests pin
> `ghcr.io/morandeirachema/pamv2:0.4.7`, PAMv2's latest release. A deployment made
> under PAMv2's names moves as [deploy/UPGRADING.md](../deploy/UPGRADING.md) says.)

```bash
kubectl apply -f deploy/k8s/namespace.yaml
kubectl -n pamv2 create secret generic pam-secrets \
  --from-literal=PAM_MASTER_KEY=... \
  --from-literal=PAM_API_KEY=... \
  --from-literal=PAM_BREAK_GLASS_KEY_HASH=... \
  --from-literal=PAM_DATABASE_URL=postgres://...
kubectl apply -k deploy/k8s/
```

Or with Helm (readiness/metrics wired, configurable replicas, optional ServiceMonitor):

```bash
helm install pamv2 deploy/helm/pamv2 \
  --set secret.create=true \
  --set secret.data.PAM_MASTER_KEY=... \
  --set secret.data.PAM_API_KEY=... \
  --set secret.data.PAM_DATABASE_URL=postgres://... \
  --set image.digest=sha256:...   # pin the image: the release's digest, from CHANGELOG.md or its release notes
```

### Terraform (IaC)

```bash
cd deploy/terraform
terraform init
terraform apply \
  -var master_key=... -var api_key=... -var database_url=postgres://...
```

## Configuration

The essentials — the full set of `PAM_*` variables (KEK providers, AD/Entra/OIDC, WinRM/RDP,
OT, rotation, alerting, the agent broker) is tabulated in
**[docs/ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md#4-configuration-env-pam_)**.
Identity/SSO/policy keys are additionally editable at runtime from the console;
bootstrap and transport keys below stay environment-only.

| Variable | Required | Description |
|---|---|---|
| `PAM_MASTER_KEY` | yes | Vault master key (32 bytes urlsafe-base64). Generate: `pam-server -genkey` |
| `PAM_API_KEY` | yes | Admin API key (header `X-API-Key`, portal Sign On) |
| `PAM_DATABASE_URL` | yes | `postgres://…` or `memory` (ephemeral demo) |
| `PAM_BREAK_GLASS_KEY_HASH` | no | Hex SHA-256 of the sealed emergency key; empty disables break-glass |
| `PAM_LISTEN_ADDR` | no | HTTP listen address, default `:8080` |
| `PAM_SSH_ADDR` | no | SSH proxy address, default `:2222`; `off` disables it |
| `PAM_SSH_HOST_KEY` | no | Path to persist the proxy host key (PEM); empty = ephemeral |
| `PAM_SSH_KNOWN_HOSTS` | no | Pin upstream target host keys (known_hosts file), authoritative when set. Unset: sessions pin each target's key on first contact (`PAM_SSH_HOST_KEY_CHECK=tofu`; `strict` refuses an unpinned target, `off` trusts any); rotation and the jump host still trust any key without this file |
| `PAM_RECORDING_DIR` | no | Where session recordings are written, default `recordings` |
| `PAM_REQUIRE_RECORDING` | no | Refuse any session that cannot be recorded — the fail-closed knob; covers every path to a target |
| `PAM_DB_ADDR` | no | PostgreSQL session proxy listen address, default `off` |
| `PAM_MSSQL_ADDR` | no | SQL Server (TDS) session proxy listen address, default `off` |
| `PAM_POLICY_FILE` | no | The agent broker's policy file; set, the server runs the agent broker in its own process. Every `PAM_BROKER_*` setting but the old chain's keys refuses the start (PAMv2's Phase 5) |

### Utility flags

`pam-server` runs as a server by default; six flags make it do one job and exit.

| Flag | What it does |
|---|---|
| `-genkey` | Print a fresh vault master key for `PAM_MASTER_KEY` |
| `-hashkey` | Read an emergency key on stdin, print its SHA-256 for `PAM_BREAK_GLASS_KEY_HASH` |
| `-split-key` | Read an emergency key on stdin, print N Shamir shares |
| `-rotate-kek` | Re-encrypt every vaulted secret under a new KEK — credentials, MFA enrollments, secret settings **and** the shared SSH host/CA keys. Works across providers (local ⇄ Vault-Transit ⇄ KMS ⇄ HSM), so it is also how you migrate. Warns if sealed recordings still need the old key |
| `-healthcheck` | Probe the local `/healthz` and exit 0 if healthy (what the container HEALTHCHECK uses) |
| `-version` | Print the build version and commit (what [Verifying a release](#verifying-a-release) checks a running image against) |

## Verifying a release

Every release is verifiable, and these are the commands to do it, because a signature nobody
can check is decoration. The image is `ghcr.io/morandeirachema/pamv2`, the agent broker in it
since PAMv2's Phase 7; v0.1.0 also published the agent broker's own image,
`ghcr.io/morandeirachema/pamv2-broker`, the last release to do so.

```bash
TAG=v0.4.7
IMAGE=ghcr.io/morandeirachema/pamv2
DIGEST=sha256:80641f2cf36c4d459ee679ffdd1e03b0252fc31a5620d62e3243a355eb6732b4   # from CHANGELOG.md or the release notes
# (If your ~/.docker/config.json names a credential helper you do not have,
#  these read-only pulls fail before they start: DOCKER_CONFIG=$(mktemp -d).)

# 1. The image was built and signed by this repository's release workflow, for this tag.
cosign verify \
  --certificate-identity "https://github.com/morandeirachema/PAMv2/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE@$DIGEST"

# 2. The SBOM attached to it is the one that build produced.
cosign verify-attestation --type spdxjson \
  --certificate-identity "https://github.com/morandeirachema/PAMv2/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE@$DIGEST" > /dev/null

# 3. SLSA build provenance, read from the registry, where it sits beside the image.
gh attestation verify "oci://$IMAGE@$DIGEST" --repo morandeirachema/PAMv2

# 4. The binaries on the release page match their checksums.
gh release download "$TAG" --repo morandeirachema/PAMv2 --pattern 'pam-server_linux_amd64' --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

And to confirm what you are actually running:

```bash
kubectl -n pamv2 exec deploy/pam-server -- /pam-server -version   # → pam-server 0.4.7 (<full commit sha>)
curl -s http://pam-server.pamv2:8080/metrics | grep pam_build_info      # same, for monitoring
```

Every manifest here pins the tag `0.4.7`. A tag can be pushed again and a digest cannot, so
for production pin the digest instead: `image.digest` in the Helm chart, or
`ghcr.io/morandeirachema/pamv2@sha256:…` in a manifest. Each release's digests are in
[CHANGELOG.md](../CHANGELOG.md) and at the top of its release notes. The predecessor's
images, `ghcr.io/morandeirachema/pamv1` up to 0.0.82, were signed by PAMv1's own workflow;
[its changelog](history/PAMv1-CHANGELOG.md) records how to verify them.

## Break-glass procedure

1. Generate a strong emergency key and hash it — the plaintext is **never** configured or stored:
   ```bash
   openssl rand -base64 30                       # the emergency key
   echo -n "<that-key>" | ./pam-server -hashkey  # → PAM_BREAK_GLASS_KEY_HASH
   ```
2. Seal the plaintext key in an envelope / physical safe (dual control recommended). Configure only the hash.
3. **In an emergency** (normal auth path down): use the sealed key as `X-API-Key`. Access works immediately — and every request is audited as actor `break-glass` and logged loudly, blinking red in the portal's audit screen.
4. **After the incident**: rotate the emergency key (new hash), rotate any revealed credentials, review the audit trail.

For higher assurance, split the emergency key into **M-of-N [Shamir shares](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing)** (`pam-server -split-key`) held by separate custodians who POST their shares to `/api/breakglass/unseal`; the reconstructed session auto-expires and every unseal is alerted.

## Security model & hardening

- **Secrets never leave as data.** Ciphertext is decrypted **only after every authorization gate passes**, held transiently in memory for the upstream dial, and never serialized to a client or written to a log. `Credential.SecretEnc` is `json:"-"`; the deliberate reveal paths (human reveal endpoint, agent `reveal_credential`) are audited and shipped restricted.
- **Encrypted at the application layer**, so a DB dump alone is useless without `PAM_MASTER_KEY` — defense in depth on top of Postgres hardening (`scram-sha-256` auth, TLS, [pgAudit](https://www.pgaudit.org/)).
- **Trust the chokepoint.** Upstream SSH host keys can be pinned so the proxy won't inject a credential into a spoofed target; the agent broker fails **closed** (an unavailable audit chain refuses the call); graceful shutdown drains active sessions so recordings and audit events are flushed.
- **Tamper-evidence.** Session recordings and the broker audit are hash-chained; the audit export carries a SHA-256 digest and the broker chain an ed25519-signed head checkpoint.
- **Hardened by construction** — constant-time key comparison ([`crypto/subtle`](https://pkg.go.dev/crypto/subtle)), body-size limits, per-agent rate limits, a strict CSP on the portal, a distroless non-root container, read-only root FS and dropped capabilities in K8s.
- Found a vulnerability? Please open a private security advisory on GitHub rather than a public issue.

## OT / industrial environments

PAMv2 drops into [IEC 62443](https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards)-oriented architectures: the session proxy lives in the industrial DMZ (Purdue level 3.5) as the **only** IT→OT path, with air-gap-friendly operation, per-cell protocol allowlists, approval windows and recorded vendor access. Details in the [OT Deployment Guide](OT-DEPLOYMENT.md).

## NIS2

For entities under [Directive (EU) 2022/2555 (NIS2)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj), PAMv2 targets the Art. 21 risk-management measures — full mapping in the **[NIS2 Compliance Pack](NIS2-COMPLIANCE.md)**:

| NIS2 Art. 21(2) | PAMv2 |
|---|---|
| (i) access control & asset management | Target inventory, RBAC + custom profiles + per-target grants, 4-eyes approval |
| (h) cryptography & encryption policies | Envelope encryption (AES-256-GCM + pluggable KEK), TLS everywhere |
| (j) MFA & secured communications | TOTP/WebAuthn MFA + OIDC/Entra/SAML SSO, proxied recorded sessions |
| (b)(c) incident handling & business continuity | Audit trail, break-glass quorum, backup runbook |
| Art. 23 reporting | Tamper-evident audit export (`GET /api/audit/export`, JSON/CSV + SHA-256) for 24h/72h notifications |

## Development

```bash
go build ./...             # build everything
go test -race ./...        # unit + API + proxy tests (in-memory store) — what CI runs (both trees since PAMv2; CI splits them into two jobs)
go vet ./... && gofmt -l . # gofmt must print nothing
```

CI additionally runs **`staticcheck`, `govulncheck` and `gosec`**, a live-PostgreSQL
store contract, a `pkcs11`-tagged build against
[SoftHSM2](https://www.opendnssec.org/softhsm/), a Docker image build of the default and the PKCS#11 image,
Helm lint and chart renders with `kubeconform` over every manifest, Terraform
`fmt`/`validate` of both modules, a check that the committed SOPS examples really
are encrypted, and a check that the **code-derived architecture diagrams** are
current. The
[architecture low-level doc](ARCHITECTURE-LOW-LEVEL.md) is the fullest map of the
codebase — read it first.

Contributions are welcome — PAMv2's [ROADMAP](../ROADMAP.md) is the best place to pick something up.
Please keep PRs small and covered by tests.

## License

[Apache-2.0](../LICENSE)
