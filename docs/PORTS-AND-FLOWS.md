# PAMv2 server — Ports & Network Flow Matrix

> **Living document.** Update whenever a listener, an upstream protocol, or a
> deployment flow changes. This is the reference for firewall rules, security
> groups, NetworkPolicies and OT segmentation. The *what and why* of each
> protocol and cipher lives in [PROTOCOLS-AND-CRYPTO.md](PROTOCOLS-AND-CRYPTO.md).
>
> Last updated: 2026-12-06 · Reflects: PAMv2 v0.4.3.

Legend: ✅ implemented · 🔷 planned (roadmap phase noted). All ports are TCP
unless stated. `pam-server` is a single binary exposing the portal/API and the
SSH proxy; `db` is PostgreSQL.

## 1. Listening ports (what `pam-server` binds)

| Port | Proto | Service | Env var | Bind guidance | Status |
|-----:|-------|---------|---------|---------------|--------|
| 8080 | HTTP¹ | Portal + REST API | `PAM_LISTEN_ADDR` | Behind TLS in prod; expose to operators only | ✅ |
| 2222 | SSH | Session proxy (JIT injection) | `PAM_SSH_ADDR` (`off` disables) | Expose to operators/users only | ✅ |
| 5433 | PostgreSQL | Database session proxy (JIT injection) | `PAM_DB_ADDR` (`off` by default) | Expose to operators only; TLS via `PAM_TLS_CERT/KEY` (negotiated in-protocol — see ¹) | ✅ P15 |
| 1433 | TDS (SQL Server) | Database session proxy (JIT injection) | `PAM_MSSQL_ADDR` (`off` by default) | Expose to operators only; **set `PAM_TLS_CERT/KEY`** — modern TDS clients require encryption | ✅ P53 |
| 3306 | MySQL | Database session gateway (JIT injection, PAMv2's Phase 29) | `PAM_MYSQL_ADDR` (`off` by default) | Expose to operators only; **TLS only**: without `PAM_TLS_CERT/KEY` every sign-in is refused | ✅ |
| 8444 | HTTPS | Web session listener (PAMv2's Phase 30) | `PAM_WEB_ADDR` (`off` by default) | Expose to operators' browsers; **https only**: needs `PAM_TLS_CERT/KEY` and `PAM_WEB_PUBLIC_URL` | ✅ |

¹ **Secure protocols only.** Operators must reach the portal/API over **HTTPS** —
either native (`PAM_TLS_CERT`/`PAM_TLS_KEY`) or terminated at an
ingress/load balancer; the container otherwise listens on plain HTTP internally,
so never expose 8080 directly off-host. The **database proxies' operator legs**
(`:5433` PostgreSQL, `:1433` TDS, `:3306` MySQL) negotiate TLS **in-protocol** (Postgres
`SSLRequest`, the TDS PRELOGIN encryption handshake, MySQL's `SSLRequest`), so a generic ingress cannot
terminate them — set native `PAM_TLS_CERT/KEY`. Without it each proxy warns and
runs plaintext, and modern SQL Server clients (`Encrypt=Mandatory`, the default)
**refuse to connect**; TDS 8.0 "strict" (TLS-first) is not supported — have
clients use `Encrypt=Mandatory`. `PAM_REQUIRE_DB_CLIENT_TLS` refuses to start
either DB proxy without TLS. On the **credential-bearing upstream legs**, pin the
target's certificate with `PAM_DB_UPSTREAM_CA` or verify against system roots
with `PAM_DB_UPSTREAM_TLS_VERIFY` (shared by both DB proxies; unset =
trust-any-with-warning). Prefer **LDAPS (636)** over LDAP and **TLS** to
PostgreSQL and SQL Server. Plain-text variants are for isolated local dev only.

Kubernetes Service (`deploy/k8s/service.yaml`) maps `8080 → 8080` and `2222 → 2222` (Helm uses `service.httpPort` / `service.sshPort`, same defaults);
add `5433 → 5433` and/or `1433 → 1433` when the database proxies are enabled (neither is mapped by default).

## 2. Ingress — who connects **to** PAMv2

| # | Source (zone) | → Destination | Port | Proto | Purpose | Status |
|---|---------------|---------------|-----:|-------|---------|--------|
| I1 | Admin (operator zone) | pam-server | 8080/443 | HTTPS | Portal + management API (X-API-Key / token) | ✅ |
| I2 | User (operator zone) | pam-server | 2222 | SSH | Brokered session to a target (role `user`) | ✅ |
| I3 | Auditor / Approver | pam-server | 8080/443 | HTTPS | Read audit trail, live session stream (SSE), approve requests | ✅ |
| I4 | Prometheus (mgmt) | pam-server | 8080 | HTTP | Scrape `/metrics` | ✅ P10 |
| I5 | User (operator zone) | pam-server | 5433 | PostgreSQL | Brokered `psql` session to a `postgres` target | ✅ P15 |
| I6 | User (operator zone) | pam-server | 1433 | TDS | Brokered SQL Server session to a `mssql` target (`sqlcmd`, SSMS, drivers) | ✅ P53 |
| I6b | User (operator zone) | pam-server | 3306 | MySQL/TLS | Brokered MySQL session to a `mysql` target (`mysql` client, drivers) | ✅ |
| I6c | User's browser (operator zone) | pam-server | 8444 | HTTPS | A web session to a `web` target, opened from the portal | ✅ |
| I8 | **Endpoint agent** (`pam-agent`, on a NAT'd/firewalled target — target zone, or wherever the endpoint sits) | pam-server | 2222 | SSH | Outbound-only reverse tunnel: authenticates as `endpoint-agent:<name>` with its own bearer key, requests one `tcpip-forward`, then only carries streams pam-server opens toward it. Replaces E2 for that target. A probe-kind agent rides the same flow from inside an operator's Windows logon session, carrying telemetry and block-rule enforcement instead of a tunnel — no new port, listener or egress | ✅ P153, P266 |
| I7 | Session-share guest (**untrusted** — no zone; wherever the emailed link/QR reaches) | pam-server | 8080/443 | HTTPS | Redeem a session-share invite and stream/control the shared session it names — **unauthenticated** (`/share.html`, `POST /api/share/redeem/{token}`), then a minted guest key on every further call (`GET /api/share/stream`, `POST /api/share/input`), never `X-API-Key` | ✅ P116 |

## 3. Egress — what PAMv2 connects **to**

| # | Source | → Destination (zone) | Port | Proto | Purpose | Status |
|---|--------|----------------------|-----:|-------|---------|--------|
| E1 | pam-server | PostgreSQL (data zone) | 5432 | TCP/TLS | Inventory, vaulted secrets, audit, users; the cross-replica kill, live-monitor and step-up decision buses (LISTEN/NOTIFY) | ✅ |
| E2 | pam-server (proxy) | Linux target (target zone) | 22 | SSH | JIT-injected privileged session. **Not used** for a target bound to an endpoint agent — that session rides I8's tunnel instead | ✅ |
| E3 | pam-server | Windows target | 5985 / **5986** | WinRM / WinRM-TLS | JIT command execution (`/api/targets/{id}/winrm`) | ✅ |
| E4a | pam-server | guacd (control plane) | 4822 | Guacamole | RDP broker handshake (JIT credential) | ✅ |
| E4b | guacd | Windows target | 3389 | RDP | Rendered RDP session | ✅ |
| E4c | guacd | VNC target (any OS) | 5900 | RFB (VNC) | Rendered VNC session. **Plaintext with no server authentication** — the protocol offers neither; keep this hop inside a trusted segment (see [PROTOCOLS-AND-CRYPTO §3.5](PROTOCOLS-AND-CRYPTO.md)) | ✅ P54 |
| E5 | pam-server | Active Directory / Entra / OIDC / SAML IdP (identity zone) | **636** / 443 | **LDAPS** / HTTPS | Authn + group→role mapping (LDAPS, Entra ROPC, OIDC); the SAML IdP metadata fetch (the SAML login itself is browser-mediated, no server-side call) | ✅ |
| E6 | pam-server | Active Directory (identity zone) | 88 | Kerberos | Optional Kerberos auth | 🔷 P3b |
| E7 | pam-server | AD / target | 636 / 22 / 5986 | LDAPS / SSH / WinRM | Credential rotation (password change), reconciliation | ✅ P7 |
| E8 | pam-server | SIEM / syslog collector (mgmt zone) | 514 / 6514 | Syslog **UDP** (default) / TCP / **TLS** | **Continuous** audit→SIEM forwarding from a durable cursor — RFC 5424, CEF or LEEF (`PAM_AUDIT_FORWARD_ADDR`, `_PROTO` default `udp`, `_FORMAT`, `_CA` pins the collector for TLS) | ✅ P35/P47 |
| E8b | pam-server | syslog (mgmt zone) | 514 | Syslog | **Event-driven alerts** only (`PAM_ALERT_SYSLOG`) — a different feature from E8 | ✅ P9 |
| E9 | pam-server | SMTP / webhook (mgmt zone) | 587 / 443 | SMTP / HTTPS | Break-glass & approval alerts | ✅ P6 |
| E9b | pam-server | SMTP (mgmt zone) | 587 | SMTP | **Session-share invite email** (external/vendor invites only) — the QR-coded redemption link, to the invited **guest**, not an admin: a different recipient/purpose from E9. Same `PAM_ALERT_EMAIL_*` config and opportunistic-StartTLS posture; **not** covered by `PAM_OT_AIRGAP`'s alert no-op (§7) | ✅ P116 |
| E10 | pam-server (DB proxy) | PostgreSQL target (target zone) | 5432 | PostgreSQL/TLS | JIT-injected brokered database session (`:5433` ingress) | ✅ P15 |
| E13 | pam-server (mssql proxy) | SQL Server target (target zone) | 1433 | TDS/TLS | JIT-injected brokered database session (`:1433` ingress); upstream certificate verified via `PAM_DB_UPSTREAM_CA` / `_TLS_VERIFY` | ✅ P53 |
| E13b | pam-server (mysql gateway, rotation, the agents' `db_query`) | MySQL target (target zone) | 3306 | MySQL/TLS | JIT-injected brokered session (`:3306` ingress), rotation and agent statements; a server that offers no TLS is refused; certificate verified via `PAM_DB_UPSTREAM_CA` / `_TLS_VERIFY` (the gateway and rotation) or the target's CA (`db_query`) | ✅ |
| E13c | pam-server (web session listener) | Web console (target zone) | 443 (any) | HTTPS | The console's login made with the vaulted secret, and the session proxied; certificate verified via `PAM_WEB_UPSTREAM_CA` / `_TLS_VERIFY` | ✅ |
| E11 | pam-server | CyberArk Conjur (identity/secrets zone) | 443 | HTTPS | Source bootstrap secrets at startup, and — with `PAM_CONJUR_REFRESH_MIN` — re-read the refreshable ones every N minutes from **every replica** (optional) | ✅ P18, P78 |
| E12 | pam-server | KMS / HSM (Vault-Transit / AWS-KMS / PKCS#11) | 443 / — | HTTPS / PKCS#11 | Envelope-encryption KEK (wrap/unwrap), when not `local` | ✅ P5 |
| E14 | pam-server | ITSM (mgmt zone: ServiceNow / Jira / generic webhook) | 443 | HTTPS | Change-ticket validation on access requests — generic 2xx webhook (P20) or **first-class ServiceNow/Jira lookup** (P84: ticket state, change window, ticket **names the operator**); with `PAM_TICKET_REVALIDATE`, checked again at the moment access is used (P60) | ✅ P20/P60/P84 |
| E15 | pam-server | ICAP AV/DLP gateway (mgmt zone) | 1344 (default) | ICAP (RFC 3507) | Whole-object RESPMOD scan of a held RDP/VNC file or clipboard transfer **before** it crosses (`PAM_ICAP_DESKTOP`: blocked unless clean), and of a finalized SFTP transfer (`PAM_ICAP_URL`); for SFTP **detection only** — the file has already crossed E2 in either direction by the time a verdict exists. Plaintext, no TLS option in v1: keep the gateway inside a trusted segment | ✅ P143 |
| E17 | pam-server | RADIUS server (mgmt zone) | **1812** | RADIUS over **UDP** (RFC 2865) | Portal login as a source or as the second factor (`PAM_RADIUS_ADDR`): Access-Request with the PAP-hidden password, replies verified under the shared secret; bounded retransmits. No inbound port | ✅ P269 |
| E16 | pam-server | Kubernetes API server (target zone) | **6443** | HTTPS | Brokered kubectl-shaped operations (`get`/`logs`/`apply`/`delete`) with a JIT-injected service-account token; certificate verified against `PAM_K8S_CA_FILE` or the system roots | ✅ P155 |
| E18 | pam-server (proxy) | Telnet target (target zone) | **23** | TELNET (**cleartext**) | JIT-logged-in brokered telnet session, the operator's leg being SSH `:2222`. **The injected password and the whole session cross this hop unencrypted** — only with `PAM_TELNET_ENABLED=true`, and only inside a trusted segment | ✅ P279 |

## 4. Internal / data-plane

| # | Source | → Destination | Port | Proto | Purpose | Status |
|---|--------|---------------|-----:|-------|---------|--------|
| D1 | db | (local volume) | — | — | Encrypted-at-rest storage (`pgdata`) | ✅ |
| D2 | pam-server | (local/PVC volume) | — | — | SSH host key + session recordings (`/data`) | ✅ |

## 5. Flow diagram

```mermaid
flowchart LR
    subgraph OPS["Operator zone"]
        A["Admin"]
        U["User"]
        R["Auditor / Approver"]
    end
    subgraph PAM["PAMv2 control plane"]
        S["pam-server<br/>:8080 portal/API<br/>:2222 ssh proxy<br/>:5433 db proxy<br/>:1433 mssql proxy<br/>:3306 mysql gateway<br/>:8444 web sessions"]
    end
    subgraph DATA["Data zone"]
        DB[("PostgreSQL store<br/>:5432")]
    end
    subgraph TGT["Target zone (IT / OT)"]
        K8["Kubernetes API<br/>:6443"]
        L["Linux<br/>:22"]
        W["Windows<br/>:5986 winrm"]
        V["VNC desktop<br/>:5900"]
        PG[("PostgreSQL target<br/>:5432")]
        MS[("SQL Server target<br/>:1433")]
    end
    subgraph NAT["Unreachable endpoint (NAT / no inbound)"]
        EA["pam-agent + local sshd :22"]
    end
    ID["AD / Entra / OIDC<br/>:636 / :443 / :88"]
    CJ["CyberArk Conjur<br/>:443 (optional)"]
    TK["ITSM: ServiceNow / Jira / webhook<br/>:443 (optional)"]

    A -->|"I1 443"| S
    U -->|"I2 2222 ssh"| S
    U -->|"I5 5433 psql"| S
    U -->|"I6 1433 tds"| S
    R -->|"I3 443"| S
    S -->|"E1 5432"| DB
    S -->|"E2 22"| L
    S -->|"E3 5986 winrm"| W
    S -->|"E4a 4822 guacd"| G["guacd"]
    G -->|"E4b 3389 rdp"| W
    G -->|"E4c 5900 vnc"| V
    S -->|"E10 5432"| PG
    S -->|"E13 1433"| MS
    S -->|"E16 6443"| K8
    S -->|"E5 636/443"| ID
    S -->|"E11 443"| CJ
    S -->|"E14 443"| TK
    EA -->|"I8 2222 reverse tunnel"| S
```

Solid = implemented · dashed = planned.

## 6. Firewall / NetworkPolicy summary

Least-privilege intent (replace `<cidr>` with real ranges):

```
# Ingress to pam-server
allow  <operator-cidr>      -> pam-server:8080   (or :443 at ingress)   # portal/API
allow  <operator-cidr>      -> pam-server:2222   tcp                    # ssh proxy
allow  <operator-cidr>      -> pam-server:5433   tcp                    # db proxy (if enabled)
allow  <operator-cidr>      -> pam-server:1433   tcp                    # mssql proxy (if enabled)
allow  <endpoint-cidr>      -> pam-server:2222   tcp                    # outbound-only endpoint agents (if enabled) — the endpoint needs NO inbound rule
deny   any                  -> pam-server:*                             # default deny

# Egress from pam-server
allow  pam-server -> db:5432                   tcp   # own store
allow  pam-server -> <target-cidr>:22          tcp   # linux targets (SSH)
allow  pam-server -> <target-cidr>:5985,5986   tcp   # windows targets (WinRM)
allow  pam-server -> <target-cidr>:5432        tcp   # postgres targets (db proxy)
allow  pam-server -> <target-cidr>:1433        tcp   # sql server targets (mssql proxy)
allow  pam-server -> guacd:4822                tcp   # rdp/vnc broker

# Egress from guacd (it, not pam-server, reaches the graphical targets)
allow  guacd      -> <target-cidr>:3389        tcp   # rdp targets
allow  guacd      -> <target-cidr>:5900        tcp   # vnc targets
deny   guacd      -> any                              # default deny
allow  pam-server -> <idp-cidr>:636,443,88     tcp   # AD/Entra/OIDC (+ Conjur:443, if enabled)
allow  pam-server -> <siem>:514                 udp   # audit forwarding (DEFAULT proto)
allow  pam-server -> <siem>:514,6514           tcp   # audit forwarding over TCP/TLS; syslog alerts
allow  pam-server -> <smtp/webhook>:587,443    tcp   # alerts (if enabled)
allow  pam-server -> <itsm>:443                tcp   # change-ticket validation (if enabled)
allow  pam-server -> <icap-gateway>:1344       tcp   # ICAP AV/DLP scan of SFTP transfers (if enabled)
allow  pam-server -> <cluster-cidr>:6443       tcp   # kubernetes targets (brokered kubectl operations)
deny   pam-server -> any                              # default deny

# Database is never reachable from operator or target zones
deny   <operator-cidr>,<target-cidr> -> db:5432
```

**External session-share guests (I7) ride the same `:8080` allow-line as
everyone else.** If you scope ingress to `<operator-cidr>` only, a guest — by
definition outside it, wherever the emailed link reached — cannot open
`/share.html` to redeem their invite. Either carve out a narrower, path-scoped
allow at a reverse proxy or ingress controller (NetworkPolicy and
security-group rules match on port, not path), or keep sharing
**internal-only**: an internal invite redeems over the `:2222` SSH ingress
operators already reach (I2), with no additional exposure.

Kubernetes: PAMv2 ships the pod-level restrictions (restricted PSS, non-root,
read-only rootfs, dropped capabilities) **and** a default-deny `NetworkPolicy` —
`deploy/k8s/networkpolicy.yaml` (raw manifest, applied by `kubectl apply -f deploy/k8s/`)
and a gated Helm template (`networkPolicy.enabled`, default `false` in `values.yaml`).
Both mirror the allow-list above: ingress only on the app ports, egress only to DNS,
PostgreSQL, and your target networks. Tighten the ingress `from` CIDRs and the
RFC-1918 egress blocks for your topology and CNI before relying on it.

## 7. OT / industrial placement

In an [IEC 62443](https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards) / Purdue deployment, `pam-server` (the proxy)
sits in the **industrial DMZ, level 3.5**, and is the **only** node permitted to
open E2–E4, E10 and E13 into the OT cell (levels 2–3). Operators never reach targets directly through the brokered paths; those are
operator → proxy (`:2222` SSH/WinRM, `:5433`/`:1433` SQL, or `:8080` for the RDP viewer
and the REST WinRM endpoint) → target. Keep egress to the OT zone pinned to the
specific target hosts and protocols, and default-deny everything else across the
3.5 boundary.

> ⚠️ **Operator certificates create a direct operator→target path, by
> design.** When `PAM_SSH_CA_KEY` is set, `POST /api/ca/ssh/sign` issues a
> short-lived certificate that the operator uses with their **own** SSH client,
> straight to the target on `:22` — no proxy, and therefore no recording.
> Authorization is still enforced at *issuance* (grants plus the approval gate),
> and certificates are revocable by serial through the KRL
> (`GET /api/ca/ssh/krl`, installed as sshd's `RevokedKeys`), but the session
> itself is not brokered.
>
> **Do not permit this across the level-3.5 boundary.** Keep any
> operator→target:22 rule out of the OT firewall so `:2222` remains the only way
> in, and leave the feature off (`PAM_SSH_CA_KEY` unset) unless you want it.

> ⚠️ **External session-share invites reach the portal from
> outside the operator zone, by design (I7).** The whole point of an external
> invite is a guest with no PAMv2 account and no presence in your network — the
> emailed QR code has to be reachable from wherever they are, which for an OT
> site usually means outside the 3.5 DMZ entirely. Keep sharing
> **internal-only** at OT sites (`kind:"internal"` invites redeem over the
> existing `:2222` SSH ingress, no new exposure), or front `/share.html` with
> whatever perimeter already faces the outside world for this deployment — it
> grants no more than the one invite names (view, or type into, a session
> that was already legitimately opened), but it is unauthenticated by design,
> unlike everything else on this port. See [ADMIN-GUIDE.md
> §9.4c](ADMIN-GUIDE.md#94c-sharing-a-live-session) and
> [PROTOCOLS-AND-CRYPTO.md §4](PROTOCOLS-AND-CRYPTO.md#4-where-verification-is-opt-in-read-this-before-deploying)
> for the email egress this same feature adds (E9b) and why air-gap mode does
> not stop it.

## Change log

| Date | Change |
|---|---|
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
