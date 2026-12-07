# PAMv2 server — High-Level Architecture

> **Living document.** Update this on every change that alters components,
> boundaries, data flows or trust zones. Keep it conceptual — implementation
> detail belongs in [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md).
>
> **Code-derived diagrams** (package graph, data model, REST surface) are
> generated from the source and CI-enforced current — see
> [ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md). This file holds the
> hand-authored conceptual diagrams below.
>
> Last updated: 2026-12-07 · Reflects: PAMv2 v0.1.0.

**On this page**

- [1. Purpose](#1-purpose)
- [2. Actors & trust zones](#2-actors--trust-zones)
- [3. Components (responsibility view)](#3-components-responsibility-view)
- [3a. Roles (RBAC)](#3a-roles-rbac)
- [4. Key flows](#4-key-flows)
- [5. Cross-cutting concerns](#5-cross-cutting-concerns)
- [6. Deployment topology (target state)](#6-deployment-topology-target-state)
- [7. Change log](#change-log)

## 1. Purpose

PAMv2 is an open-source Privileged Access Management system. It stores privileged
credentials in a hardened vault, brokers access to Linux/Windows targets through a
proxy that injects those credentials just-in-time, and records who did what. It is
designed to fit IT and OT (industrial) environments and to support NIS2 obligations.

> ⚠️ Educational project — see the note at the top of the [README](SERVER.md).

## 2. Actors & trust zones

```mermaid
flowchart TB
    subgraph Z0["Zone: operators (untrusted)"]
        ADMIN["  Admin  "]
        USER["  User  "]
        AUD["  Auditor / Approver  "]
    end

    subgraph Z1["Zone: PAMv2 control plane (trusted)"]
        PORTAL["  Portal  <br/>  (AS/400 UI)  "]
        API["  REST API  "]
        PROXY["  SSH Session Proxy  "]
        VAULT["  Vault  "]
    end

    subgraph Z2["Zone: data (restricted)"]
        DB[("  PostgreSQL  <br/>  hardened  ")]
    end

    subgraph Z3["Zone: targets (IT / OT)"]
        LNX["  Linux (SSH)  "]
        WIN["  Windows (WinRM/RDP)  "]
        PGT["  PostgreSQL DBs  "]
        K8S["  Kubernetes API  "]
    end

    subgraph Z4["Unreachable endpoint (NAT / no inbound)"]
        EPA["  pam-agent  +  local sshd  "]
    end

    IDP["  Active Directory*  "]

    ADMIN --> PORTAL --> API
    USER -->|"ssh"| PROXY
    AUD --> PORTAL
    API --> VAULT
    PROXY --> VAULT
    VAULT --> DB
    API --> DB
    API -.->|"authn/z"| IDP
    PROXY -->|"JIT credential"| LNX
    PROXY -->|"JIT credential"| WIN
    PROXY -->|"JIT credential"| PGT
    API -->|"JIT token (kubectl ops)"| K8S
    EPA -->|"outbound reverse tunnel"| PROXY
```

`*` Active Directory login is partial — LDAP/Entra/OIDC/SAML ship; Kerberos/GSSAPI is
deferred (one of [PAMv1's open items](history/PAMv1-ROADMAP.md#what-is-left-), carried over by PAMv2's [roadmap](../ROADMAP.md#open-items-carried-over)). Solid edges = implemented today. Windows
(WinRM/RDP) and the PostgreSQL session proxy ship, but need a real Windows host /
database to verify end-to-end (see [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)).

## 3. Components (responsibility view)

| Component | Responsibility | Status |
|---|---|---|
| **Portal** | AS/400-style operator UI; deliberately austere | ✅ |
| **REST API** | CRUD for targets/credentials, audit, authn | ✅ |
| **Vault** | Encrypt/decrypt secrets; key custody | ✅ |
| **Audit** | Append-only trail of every sensitive action | ✅ |
| **Break-glass** | Sealed key + M-of-N quorum unseal, auto-expiring, alerted | ✅ |
| **Session Proxy** | Broker SSH; **JIT credential injection**; record sessions | ✅ |
| **Database Proxy** | Broker PostgreSQL; JIT injection; **per-statement query audit** | ✅ |
| **Supervised sessions** | Live watch (SSE) + **command control** (block on exec/WinRM/SQL, the REST WinRM run, and an agent's exec tools through the agent door) | ✅ |
| **Safes & dependent accounts** | Delegated-access containers; rotation updates service/task/app-pool consumers | ✅ |
| **Access certification** | Periodic campaigns to recertify/revoke who has access to what — scoped to a safe or a subject so a review is finishable, recurring on a schedule, with per-item reviewers and reminders before the due date | ✅ |
| **ITSM ticket gate** | Require + validate a change ticket before an access request — first-class ServiceNow/Jira connectors check its state, its change window and that it names the operator; re-checked at the moment access is used | ✅ |
| **Approval workflows** | Multi-tier N-of-M chains, scheduled windows, mandatory reason | ✅ |
| **RBAC** | Four profiles (admin/user/auditor/approver), per-user tokens | ✅ |
| **AD / Entra / OIDC login** | LDAPS + Entra ID (ROPC) + OIDC auth-code SSO, groups/app-roles → roles, session tokens | ✅ |
| **Post-session forensics** | After an interactive SSH session, the TARGET's own kernel audit record of what actually executed is pulled over the same vaulted credential and stored as a hash-chained artifact — closing the "a PTY is never parsed" blind spot for obfuscated and unechoed commands, audit-only | ✅ |
| **Kubernetes clusters** | A `kubernetes` target brokered as discrete, audited `kubectl`-shaped operations (get/logs/apply/delete) with a JIT-injected service-account token; the cluster's own RBAC decides what it may do | ✅ |
| **Outbound-only endpoint agents** | `pam-agent` on a NAT'd/firewalled target dials OUT to the SSH listener and holds a reverse tunnel; the proxy reaches that target through it — same JIT injection, recording and gates; the endpoint needs no inbound rule | ✅ |
| **Host-key pinning on first contact** | Each SSH target's host key is pinned the first time the proxy reaches it and checked on every later connection; a different key refuses the session, is audited with both fingerprints and alerted, and is never re-learned — an administrator resets the pin. Strict mode refuses an unpinned target; a known_hosts file stays authoritative when set | ✅ |
| **Login banner and recording consent** | A login banner shown before authentication (the SSH pre-auth banner, the sign-on screen) and a session notice printed into every SSH session and its recording and acknowledged before a desktop opens — per language, each showing audited with the text's digest: the GDPR piece the NIS2 report could not evidence before | ✅ |
| **Reporting** | Unused users and targets over a window, connection statistics by user, target, protocol and day with a CSV export, a critical-target flag whose every connection is audited and alerted, and a daily digest mail of all three — every figure read back from the audit trail, so a report cannot disagree with it | ✅ |
| **Bulk inventory CSV import/export** | Safes, targets, credentials, users and grants as one CSV each, referenced by name; import replays every row through the normal create path (same validation, guards and audit), creates only, and reports per row; secrets and personal safes are never exported | ✅ |
| **Telnet targets and startup scenarios** | A telnet target (opt-in, `PAM_TELNET_ENABLED`, because telnet is cleartext) is reached through the SSH gateway and logged in to by a SEND/EXPECT scenario with the vaulted password; an SSH target can carry a scenario too, run as a scripted first step (`sudo -i`, `enable`) before the operator types. The dialogue and the secret never reach the operator or the recording | ✅ |
| **ICAP scanning of desktop transfers** | Files and clipboard text crossing an RDP/VNC session in the portal are held until an ICAP AV/DLP service passes them; infected, unscannable or oversized content never reaches the other side. Prevention, where SFTP scanning can only detect | ✅ |
| **Portable recording archives** | Recordings selected by user, target, protocol and window leave as a tar with a manifest that names each file's stamping audit row; an archive re-imports elsewhere for replay (shown as imported, never as audited) and can purge what it holds from the deployment that exported it | ✅ |
| **Per-user and per-role restriction rules** | What a subject may not do inside a session, per sub-protocol: a regex over the command (exec, WinRM, SQL, kubectl) or an SFTP size rule (`$filesize`, `$downsize`), with `kill` (the session ends) or `notify` (the match is recorded) — WALLIX's user-group Restrictions, beside the deployment-wide command guard | ✅ |
| **Per-target and per-grant sub-protocol rights** | What a session may do inside its protocol — shell, exec, SFTP, port forwarding, X11 on SSH; drive, printer, audio in/out on RDP — set on the target and narrowed per grant, the deployment switches remaining ceilings; every refusal audited with the right it lacked | ✅ |
| **Windows session probes** | `pam-agent` in probe mode runs INSIDE an operator's RDP logon session with that user's own token, reports the session's processes and network connections live, and ends what the block rules (image globs, remote CIDR/port) match — the desktop twin of command control: visibility plus a tripwire, not a containment boundary. Every process start and end, foreground-window change and rule match is also a sealed, chained, searchable **session metadata artifact** beside the desktop recording, and a rule may **notify** instead of kill | ✅ |
| **RADIUS authentication** | A RADIUS server (RFC 2865) as a login source behind the directory, with the server's one-time-code challenge answered from the sign-on screen, or as the second factor that verifies the code of a directory-authenticated user; every reply verified under the shared secret, a down server fails closed | ✅ |
| **SAML 2.0 SSO** | PAMv2 as a SAML Service Provider (SP-initiated; AD FS, Okta, OneLogin, Entra SAML apps), group/role attribute → roles, XML-DSig verified via a well-audited library | ✅ |
| **MFA** | TOTP (RFC 6238), recovery codes, enforce-MFA policy | ✅ |
| **Windows access** | WinRM (basic/NTLM) command exec + RDP via Guacamole with an in-portal canvas viewer, JIT credentials | ✅ |
| **Credential lifecycle** | Rotation (SSH/WinRM connectors), reconciliation + drift remediation, scheduled worker | ✅ |
| **OT session approval** | 4-eyes access-request workflow, per-target/global gate, air-gap mode | ✅ |
| **NIS2 incident export** | Tamper-evident audit export (JSON/CSV, SHA-256), Art. 21 control matrix; a live, window-scoped report against that matrix with audit-derived evidence per control | ✅ |
| **Observability & ops** | Prometheus `/metrics`, `/healthz`+`/readyz`, Helm chart, SBOM + cosign-signed releases | ✅ | |
| **Custom profiles & config subsystem** | Named capability sets beyond the four roles; DB-persisted, hot-swappable `PAM_*` overrides | ✅ |
| **AI agents** | The agent broker, run in this server's process (`PAM_POLICY_FILE`), reaches this server's targets through its agent door, under this server's gates; the server's own broker gave way to it in PAMv2's Phase 5 | ✅ |
| **Zero Standing Privilege** | `ssh_ca` credentials store no secret; a short-lived SSH certificate is minted per session | ✅ |
| **Privileged threat analytics** | Behavioral risk scoring over the audit trail — history-aware since 86 (baseline from the preceding window, new-target novelty, peer-outlier vs the group median); automated response on the actor's own actions: revoke logins (step-up) or kill sessions | ✅ |
| **Application-secrets API** | Conjur-style pull of explicitly-granted secrets by a non-agent app (bearer key) | ✅ |
| **Tamper-evident audit** | HMAC chain over the whole trail, always (PAMv2's Phase 6), + an ed25519-signed head | ✅ |

## 3a. Roles (RBAC)

Four profiles, enforced identically by the API and the proxy through a shared
capability matrix:

| Role | Can | Cannot |
|---|---|---|
| **admin** | everything: manage targets/credentials/users, reveal secrets, connect, read audit | — |
| **user** | connect to targets through the proxy, read the inventory | manage, reveal, read audit |
| **auditor** | read the inventory and the audit trail | manage, reveal, connect |
| **approver** | read inventory + audit, approve/deny access requests (`/api/access-requests`, 4-eyes) | manage, reveal, connect |

Beyond the four built-in roles, admins define **custom permission profiles** — named
capability sets assignable to users — and AI agents authenticate as a
non-human `agent` role that can only call the agent door's tools.

Identity is a per-user access token, the bootstrap admin key, the break-glass key,
or a directory login (AD/LDAP, Entra ID, OIDC or SAML). A directory user in
several mapped groups carries **all** the roles they map to and is granted the
**union** of those capabilities (not just the single highest role).

## 4. Key flows

### 4.1 Vault a credential (control plane)

```mermaid
sequenceDiagram
    actor Admin
    participant API
    participant Vault
    participant DB
    Admin->>API: POST /api/credentials (secret)
    API->>Vault: Encrypt(secret, AAD=target:ID)
    Vault-->>API: v2:ciphertext
    API->>DB: store ciphertext only
    API->>DB: append audit (credential.create)
    API-->>Admin: 201 (no secret echoed)
```

### 4.2 Access a target via the proxy with JIT injection

```mermaid
sequenceDiagram
    actor Operator
    participant Proxy
    participant Vault
    participant Target as Linux target
    Operator->>Proxy: ssh target@pam (auth: API key*)
    Proxy->>Vault: decrypt credential (just-in-time)
    Vault-->>Proxy: plaintext (in memory only)
    Proxy->>Target: SSH auth as target user (injected)
    Proxy->>Proxy: record session (asciicast + SHA-256)
    Target-->>Operator: proxied I/O (secret never shown)
    Proxy->>Proxy: append audit (session.start/record/end)
```

`*` The operator authenticates with a PAM token (a per-user token, the bootstrap
API key, or a directory/session token); MFA and SSO.

## 5. Cross-cutting concerns

- **Confidentiality**: secrets encrypted at the application layer (AES-256-GCM) on top of a hardened DB; plaintext exists only transiently inside the proxy during a dial.
- **Attribution**: every sensitive action is an append-only audit event with an actor.
- **Availability / emergency**: break-glass path → quorum + auto-expiry.
- **Deployability (IaC)**: Docker, docker-compose, Kubernetes manifests, Terraform module — no hand-applied infrastructure.
- **Compliance**: NIS2 Art. 21 mapping ([SERVER.md](SERVER.md), [NIS2-COMPLIANCE.md](NIS2-COMPLIANCE.md)); IEC 62443 / Purdue positioning for OT.

## 6. Deployment topology (target state)

```mermaid
flowchart LR
    subgraph K8S["Kubernetes namespace: PAMv2 (restricted PSS)"]
        POD["  pam-server  <br/>  API + Portal + Proxy  "]
        REC[("  recordings  <br/>  volume  ")]
    end
    PG[("  PostgreSQL  <br/>  (CloudNativePG*)  ")]
    POD --> PG
    POD --> REC
    OP["  Operators  "] -->|"HTTPS / SSH"| POD
```

`*` HA Postgres ships: `deploy/k8s/postgres-cnpg.yaml` is a CloudNativePG `Cluster` with three instances, and `pamv2-pg-rw` follows the primary across a failover.

## Change log

| Date | Change |
|---|---|
| 2026-12-07 | Phase 6, step 3a: the trail is chained always. |
| 2026-12-07 | Phase 5, step 4: the server's own broker gave way to the agent broker; the feature table says so. |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
