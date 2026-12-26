# PAMv2 server — Administrator Guide

A complete, practical guide for **administrators**: deploy PAMv2, configure it,
onboard targets and credentials, manage users and roles, run the break-glass
procedure, and read the logs and audit trail.

> **Living document.** Kept in step with the product — update it whenever
> admin-facing behavior changes (config, deployment, management, logging). Add a
> row to the [change log](#change-log) with each update.
>
> Last updated: 2026-12-26 · Reflects: PAMv2 v0.4.7.

> ⚠️ **Alpha · educational / pre-production.** PAMv2 is a learning project and is
> currently intended for **pre-production** use. It has not been security-audited.
> Do not guard real production credentials with it yet.

New here? If you want the **how-it-works mental model and a script-oriented
runbook** before this reference, start with the
[Sysadmin Guide](SYSADMIN-GUIDE.md). Otherwise read the [concepts](#1-concepts)
first, then jump to [deployment](#3-deployment). Operators/users should read the
[User Guide](USER-GUIDE.md). For the big picture see the
[high-level architecture](ARCHITECTURE-HIGH-LEVEL.md); for firewall rules see the
[ports & flow matrix](PORTS-AND-FLOWS.md); for navigation across all docs see the
[docs hub](README.md).

### Contents

1. [Concepts](#1-concepts) · 2. [Prerequisites](#2-prerequisites) · 3. [Deployment](#3-deployment) · 4. [Configuration reference](#4-configuration-reference) · 5. [Managing targets](#5-managing-targets) · 6. [Managing credentials](#6-managing-credentials) · 7. [Managing users & roles](#7-managing-users--roles) · 8. [Break-glass procedure](#8-break-glass-procedure) · 9. [Logs & audit](#9-logs--audit) · 10. [Security & hardening notes](#10-security--hardening-notes) · 11. [Troubleshooting](#11-troubleshooting) · 12. [Change log](#change-log)

**Find it by what you are doing.** Sections 5 to 7 are grouped by subject;
section 9 is still in the order the product grew, so related tasks there are
often far apart. This table puts every subsection of the guide where you would
look for it, once.

| I want to… | Read |
|---|---|
| **Install it and keep it running** | [1. Concepts](#1-concepts) · [2. Prerequisites](#2-prerequisites) · [Generate the secrets first](#31-generate-the-secrets-first) · [Local demo (no database)](#32-local-demo-no-database) · [docker-compose (recommended for pre-production)](#33-docker-compose-recommended-for-pre-production) · [Kubernetes](#34-kubernetes) · [Terraform (IaC)](#35-terraform-iac) · [Put it behind TLS](#36-put-it-behind-tls) · [4. Configuration reference](#4-configuration-reference) · [Runtime configuration console](#41-runtime-configuration-console) · [Operational logs (stdout)](#91-operational-logs-stdout) · [Metrics & probes](#95-metrics--probes) |
| **Add what people connect to** | [5. Managing targets](#5-managing-targets) · [Bulk import and export as CSV](#51-bulk-import-and-export-as-csv) · [Windows targets (WinRM)](#windows-targets-winrm) · [RDP (via Apache Guacamole)](#rdp-via-apache-guacamole) · [Database targets (PostgreSQL)](#database-targets-postgresql) · [Database targets (SQL Server)](#database-targets-sql-server) · [Kubernetes clusters](#kubernetes-clusters) · [Telnet targets and startup scenarios](#telnet-targets-and-startup-scenarios) · [Outbound-only endpoint agents — reaching targets PAMv2 cannot dial](#outbound-only-endpoint-agents--reaching-targets-pamv2-cannot-dial) · [In-portal SSH terminal](#in-portal-ssh-terminal) · [Host keys pinned on first contact](#host-keys-pinned-on-first-contact) · [Target labels and label rules](#target-labels-and-label-rules) · [Windows session probes — telemetry and blocking inside an RDP session](#windows-session-probes--telemetry-and-blocking-inside-an-rdp-session) |
| **Store credentials and look after them** | [6. Managing credentials](#6-managing-credentials) · [File-attachment secrets](#file-attachment-secrets) · [One-time-code secrets](#one-time-code-secrets) · [Rotation & reconciliation (credential lifecycle)](#rotation--reconciliation-credential-lifecycle) · [Accounts that share a secret: credential groups](#accounts-that-share-a-secret-credential-groups) · [One account, many targets: shared accounts](#one-account-many-targets-shared-accounts) · [Dependent accounts: safe service-account rotation](#dependent-accounts-safe-service-account-rotation) · [Rotation notices](#rotation-notices-telling-what-else-depends-on-a-secret) · [DoubleLock: a second password held by someone else](#doublelock-a-second-password-held-by-someone-else) · [Zero Standing Privilege: ephemeral SSH certificates](#zero-standing-privilege-ephemeral-ssh-certificates) · [Zero Standing Privilege: ephemeral database roles](#zero-standing-privilege-ephemeral-database-roles) · [Browser-extension password autofill](#browser-extension-password-autofill) · [Application-secrets API](#application-secrets-api-tier-4) |
| **People: who they are and how they sign in** | [7. Managing users & roles](#7-managing-users--roles) · [Roles at a glance](#roles-at-a-glance) · [Custom permission profiles](#custom-permission-profiles) · [Locking an identity and rotating its token](#locking-an-identity-and-rotating-its-token) · [SCIM 2.0 user provisioning](#scim-20-user-provisioning) · [SCIM groups](#scim-groups) · [Changing a person's groups by hand](#changing-a-persons-groups-by-hand) · [Active Directory login](#active-directory-login-optional) · [Microsoft Entra ID (Azure AD) login](#microsoft-entra-id-azure-ad-login-optional) · [OIDC single sign-on (recommended for Entra)](#oidc-single-sign-on-recommended-for-entra) · [SAML 2.0 single sign-on](#saml-20-single-sign-on-adfs-okta-onelogin-entra-saml-apps) · [RADIUS login or second factor](#radius-login-or-second-factor-optional) · [Multi-factor authentication (TOTP)](#multi-factor-authentication-totp) · [Multi-factor authentication (WebAuthn)](#multi-factor-authentication-webauthn) · [Per-session MFA](#per-session-mfa) |
| **Decide who may reach what** | [Safes: delegated-access containers](#safes-delegated-access-containers) · [Safe permission sets](#safe-permission-sets) · [Personal/private safes](#personalprivate-safes) · [Credential-level grants](#credential-level-grants) · [Grant lifetime: expiry and time frames](#grant-lifetime-expiry-and-time-frames) · [Sub-protocol rights — what a session may do inside its protocol](#sub-protocol-rights--what-a-session-may-do-inside-its-protocol) · [Per-user and per-role restriction rules](#94a-per-user-and-per-role-restriction-rules) · [CIDR/network source-address allowlist](#cidrnetwork-source-address-allowlist) · [Device-aware access control](#device-aware-access-control) · [On-call / schedule-aware access gating](#on-call--schedule-aware-access-gating) · [Third-party vendor access](#third-party-vendor-access) |
| **Approvals and reasons** | [Level-tiered and direct-manager approval](#level-tiered-and-direct-manager-approval) · [Approver comment, granted duration, cancel and timeout](#approver-comment-granted-duration-cancel-and-timeout) · [Slack chat-ops access-request approval](#slack-chat-ops-access-request-approval) · [Magic-link approval](#96d-magic-link-approval) · [Recurring access requests](#96c-recurring-access-requests) · [A justification before connecting](#a-justification-before-connecting) · [Change tickets, checked when access is used](#95b-change-tickets-checked-when-access-is-used) |
| **AI agents** | [AI agents: the agent broker](#ai-agents-the-agent-broker) |
| **Watch a session while it happens** | [Supervising live sessions & command control](#94-supervising-live-sessions--command-control) · [Mandatory live supervision](#94b-mandatory-live-supervision) · [Sharing a live session](#94c-sharing-a-live-session) · [Suspending a live session](#94d-suspending-a-live-session) · [Session watermarking](#94e-session-watermarking) · [Login banner and recording consent](#91a-login-banner-and-recording-consent) |
| **Evidence afterwards: recordings, audit, reports** | [9. Logs & audit](#9-logs--audit) · [Audit trail (database)](#92-audit-trail-database) · [Evidence on write-once storage](#92a-evidence-on-write-once-storage) · [Session recordings](#93-session-recordings) · [What actually RAN: post-session forensic reconstruction](#93b-what-actually-ran-post-session-forensic-reconstruction) · [Recording and watching RDP/VNC desktops](#93c-recording-and-watching-rdpvnc-desktops) · [Recording collections: the evidence for one case](#93d-recording-collections-the-evidence-for-one-case) · [What is in a recording, without replaying it](#93e-what-is-in-a-recording-without-replaying-it) · [Reports, critical targets and the daily digest](#92c-reports-critical-targets-and-the-daily-digest) · [A live NIS2 compliance report](#92b-a-live-nis2-compliance-report) · [Access certification campaigns](#96-access-certification-campaigns) · [Privileged threat analytics](#97-privileged-threat-analytics) · [Identity blast radius / CIEM](#98-identity-blast-radius--ciem) · [What can this subject reach?](#99-what-can-this-subject-reach) |
| **Emergencies, keys and when something is wrong** | [8. Break-glass procedure](#8-break-glass-procedure) · [Break-glass v2: M-of-N quorum unseal](#break-glass-v2-m-of-n-quorum-unseal) · [Rotating the vault key](#rotating-the-vault-key) · [On-prem HSM (PKCS#11 KEK)](#on-prem-hsm-pkcs11-kek) · [10. Security & hardening notes](#10-security--hardening-notes) · [11. Troubleshooting](#11-troubleshooting) |

---

## 1. Concepts

| Term | Meaning |
|---|---|
| **Vault** | Where privileged secrets are stored, always encrypted ([AES-256-GCM](https://en.wikipedia.org/wiki/Galois/Counter_Mode)). The plaintext is never written to the database. |
| **Target** | A machine or database you grant privileged access to — Linux (SSH), Windows (WinRM/RDP), and PostgreSQL today. |
| **Credential** | A privileged account (username + secret) on a target, stored in the vault. |
| **Session proxy** | A gateway operators connect *through* — SSH (`:2222`) and PostgreSQL (`:5433`) — that injects the credential **just-in-time (JIT)** into the connection to the target, so the operator never sees the secret. |
| **Role** | One of `admin`, `user`, `auditor`, `approver`, or a custom permission profile — determines what an identity may do. |
| **PAM token** | A per-user secret (shown once) that a user presents as `X-API-Key` or the SSH/DB proxy password. (The bootstrap `PAM_API_KEY` is the initial admin equivalent.) |
| **Break-glass** | An emergency key for admin access when the normal path is unavailable; every use is loudly audited. |
| **Audit trail** | An append-only record (in the database) of every sensitive action. Distinct from operational **logs** (stdout). |

```mermaid
flowchart LR
    OP["Operator"] -->|"HTTPS / SSH"| PAM["pam-server<br/>portal · API · proxy"]
    PAM -->|"encrypt / decrypt"| DB[("PostgreSQL<br/>vault + audit")]
    PAM -->|"JIT credential"| T["Target (SSH / WinRM / RDP / PostgreSQL)"]
```

**How a session is admitted.** Every session through the gateway, whatever the
protocol, passes the same checks in the same order and stops at the first that
says no. Each refusal is written to the audit trail with the name of the check
that made it, and a check that cannot be made (a lookup fails) refuses too.

```mermaid
flowchart TB
    start(["An operator connects<br/>ssh · psql · sqlcmd"]) --> who
    subgraph who["1 · Who are you"]
        direction LR
        a1["A token made for something else<br/>is refused"] --> a2["Your role may connect"] --> a3["Source address"] --> a4["Device posture"] --> a5["On call,<br/>if required"]
    end
    who --> what
    subgraph what["2 · What are you reaching"]
        direction LR
        b1["Target and credential found<br/>(nothing decrypted yet)"] --> b2["The protocol is this gateway's,<br/>and allowed"]
    end
    what --> may
    subgraph may["3 · May you"]
        direction LR
        c1["Grants and safe membership;<br/>a deny rule wins"] --> c2["Per-session MFA,<br/>if required"] --> c3["A typed reason,<br/>if required"] --> c4["Somebody else's approval,<br/>if required"] --> c5["A vendor's contract"]
    end
    may --> d1["4 · Session limit"]
    d1 --> e1["5 · The session's start is written to the audit trail<br/>(or the session is refused)"]
    e1 --> f1["6 · The credential is decrypted and injected"]
    f1 --> done(["A session, recorded"])
```

The emergency key (§8) skips the source-address, device-posture and on-call
checks, per-session MFA, the typed reason and the approval, and is never named by
a deny rule; it still needs the session's start on the audit trail, and every use
of it is audited as break-glass. The sections
that configure each check: [source address](#cidrnetwork-source-address-allowlist),
[device posture](#device-aware-access-control),
[on call](#on-call--schedule-aware-access-gating),
[safes](#safes-delegated-access-containers) and
[grants](#credential-level-grants),
[per-session MFA](#per-session-mfa),
[a reason](#a-justification-before-connecting),
[approval](#level-tiered-and-direct-manager-approval),
[vendors](#third-party-vendor-access).

---

## 2. Prerequisites

- [Go 1.26+](https://go.dev/dl/) (to build from source; `go.mod` names toolchain go1.27.4: an older Go fetches it on first use, unless `GOTOOLCHAIN=local`), or [Docker](https://docs.docker.com/) / [Kubernetes](https://kubernetes.io/) to run the image.
- A PostgreSQL 14+ database (17/18 recommended; 18 bundled in docker-compose), or `memory` mode for a throwaway demo.
- `openssl` (to generate keys), an SSH client for operators.

Full run specs — ports, resource requests/limits, Docker/Kubernetes versions,
storage and sizing — are in **[REQUIREMENTS.md](REQUIREMENTS.md)**.

---

## 3. Deployment

### 3.1 Generate the secrets first

Every deployment needs a **master key** (encrypts the vault) and an **API key**
(the bootstrap admin identity). Optionally a **break-glass** hash.

```bash
go build ./cmd/pam-server

# Vault master key (32 bytes, url-safe base64) — losing this makes secrets unrecoverable
./pam-server -genkey                       # → PAM_MASTER_KEY

# Bootstrap admin API key (any strong random string)
openssl rand -hex 24                        # → PAM_API_KEY

# (optional) Break-glass: hash the sealed emergency key; store only the hash
echo -n "the-emergency-key" | ./pam-server -hashkey   # → PAM_BREAK_GLASS_KEY_HASH
```

### 3.2 Local demo (no database)

Fastest way to see it work; data is lost on restart.

```bash
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=$(openssl rand -hex 24)
export PAM_DATABASE_URL=memory
./pam-server
# Portal + API → http://localhost:8080   ·   SSH proxy → localhost:2222
```

### 3.3 docker-compose (recommended for pre-production)

Brings up a hardened PostgreSQL ([`scram-sha-256`](https://www.postgresql.org/docs/current/auth-password.html)) plus pam-server. The Docker/compose files live under `deploy/docker/`:

```bash
cd deploy/docker
cp .env.example .env
# edit .env: set PAM_MASTER_KEY, PAM_API_KEY, POSTGRES_PASSWORD (and optionally the break-glass hash)
docker compose up --build
docker compose logs -f pam        # follow pam-server logs
docker compose logs -f db         # PostgreSQL logs (connections are logged)
```

Host key and session recordings persist in the `pamdata` volume.

### 3.4 Kubernetes

```bash
kubectl apply -f deploy/k8s/namespace.yaml
kubectl -n pamv2 create secret generic pam-secrets \
  --from-literal=PAM_MASTER_KEY=... \
  --from-literal=PAM_API_KEY=... \
  --from-literal=PAM_BREAK_GLASS_KEY_HASH=... \
  --from-literal=PAM_DATABASE_URL='postgres://pam:...@postgres:5432/pam?sslmode=verify-full'
kubectl apply -f deploy/k8s/
kubectl -n pamv2 logs deploy/pam-server -f
```

The `create secret` above keeps the plaintext out of Git but only lives in the
cluster. For **GitOps**, seal the Secret manifest instead: PAMv2 ships a
[SOPS](https://github.com/getsops/sops)+[age](https://age-encryption.org/) flow
under [`deploy/k8s/sops/`](../deploy/k8s/sops/) — `apply.sh` streams
`sops --decrypt | kubectl apply -f -` (plaintext never touches disk) and only the
encrypted manifest is committed. See its [README](../deploy/k8s/sops/README.md)
for Flux/Argo/helm-secrets wiring.

Or, if you run **CyberArk Conjur**, PAMv2 can fetch its own bootstrap secrets
from it at startup instead — set `PAM_CONJUR_URL` and pam-server pulls
`PAM_MASTER_KEY`/`PAM_API_KEY`/`PAM_DATABASE_URL`/… from Conjur, with a
Kubernetes projected-token (`authn-jwt`) so **no secret lives in Git at all**.
SOPS and Conjur both ship; SOPS stays the zero-dependency default. See
[`deploy/k8s/conjur/`](../deploy/k8s/conjur/).

**Rotating a bootstrap secret without a restart.** Set
`PAM_CONJUR_REFRESH_MIN` (minutes; `0`, the default, is off) and every replica
re-reads the *refreshable* secrets on that interval and adopts a change
immediately — audited `config.secret_refreshed`, which names the keys and never
the values. **Only two can be refreshed**, and this is worth knowing before you
rotate rather than after:

| Secret | Rotating it |
| --- | --- |
| `PAM_API_KEY` | picked up on the next tick — **if Conjur manages it**; see below |
| `PAM_BREAK_GLASS_KEY_HASH` | picked up on the next tick — **if Conjur manages it**; see below |
| `PAM_MASTER_KEY` | **restart, and not just a restart** — it is the KEK, so changing it does not rotate the vault, it makes every stored secret undecryptable. Use `pam-server -rotate-kek` offline, which re-wraps everything |
| `PAM_DATABASE_URL` | restart (it is bound into a live connection pool) |
| `PAM_BROKER_AUDIT_KEY` | restart — it keys the HMAC chain, so swapping it invalidates the history rather than re-keying it |
| `PAM_BROKER_AUDIT_SIGN_SEED` | restart, via `PAM_BROKER_AUDIT_SIGN_PREV`, which keeps the retired public half trusted so old checkpoints still verify |

The pinned secrets are **not read** on the refresh tick at all — pulling the KEK
across the network every few minutes to notice a change nothing can act on is
exposure bought for nothing. The startup log names both lists.

**Two conditions decide whether a rotation actually lands**, and the startup log
tells you both rather than making you find out by watching nothing happen:

1. **Conjur must manage the variable.** At startup the server asks Conjur which
   of the refreshable secrets it holds, and refreshes only those. If
   `pamv1/api-key` does not exist, the log says nothing will be refreshed.
2. **Enabling refresh means Conjur wins.** If a secret is set in the environment
   *and* managed in Conjur, refresh will overwrite the environment value — you
   get a warning naming the variable at startup. (Without refresh enabled, the
   explicit environment value still wins, as it always has.)

**Deleting a variable in Conjur is not a revocation.** Removing or emptying it
keeps the value the server is running with — a policy edit must never disable
break-glass — and logs a warning. To retire a key, set a new one.

A refresh that stops working is not silent: every failed pass logs at `Error`,
increments `pam_secret_refresh_failures_total`, and fires a
`config.secret_refresh_failed` alert.

If your Conjur policy does not follow the `<prefix>/<name>` convention, map each
variable explicitly with
`PAM_CONJUR_VARS=PAM_API_KEY=prod/keys/api,PAM_DATABASE_URL=prod/db/url`. An
unknown name stops the server rather than being ignored, so a typo cannot look
like the feature not working.

The deployment runs non-root, read-only root filesystem, all capabilities
dropped, under the restricted [Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/). Recordings and the host key live on a writable `/data` volume. Readiness is gated on `/readyz` (DB reachable), liveness on `/healthz`.

**Network segmentation.** `deploy/k8s/networkpolicy.yaml` is a default-deny
`NetworkPolicy`: it allows ingress only on the app ports (8080/2222) and egress
only to DNS, the PostgreSQL backend, and your target networks — so no other pod
can reach the vault and the vault can't egress to the public internet. **Scope
the `from`/`ipBlock` rules to your environment before applying** (the defaults use
the RFC-1918 private ranges). In Helm it is a gated template — enable with
`--set networkPolicy.enabled=true` and set `networkPolicy.egressTargetCIDRs`.

Or with **Helm** (`deploy/helm/pamv2`) — configurable replicas, a PVC option, a
Prometheus `ServiceMonitor`, and the same hardened pod security context:

```bash
helm install pamv2 deploy/helm/pamv2 \
  --set secret.create=true \
  --set secret.data.PAM_MASTER_KEY=... \
  --set secret.data.PAM_API_KEY=... \
  --set secret.data.PAM_DATABASE_URL='postgres://pam:...@postgres:5432/pam?sslmode=verify-full' \
  --set metrics.serviceMonitor.enabled=true
```

For production, set `secret.existingSecret` and manage PAM_* with an external
secret manager (Vault / External Secrets Operator) rather than chart values.

**Pin the image by digest.** The chart defaults to the tag
`.Chart.AppVersion`, and a tag can be pushed again. Set `image.digest` to the
bare digest and the pod runs `ghcr.io/morandeirachema/pamv2@sha256:…`, which
nothing can move (anything but `sha256:…` is refused at render time):

```bash
helm upgrade pamv2 deploy/helm/pamv2 --reuse-values \
  --set image.digest=sha256:80641f2cf36c4d459ee679ffdd1e03b0252fc31a5620d62e3243a355eb6732b4   # v0.4.7
```

Each release's digest is recorded in [CHANGELOG.md](../CHANGELOG.md) against
its release page, and at the top of the release notes themselves, with the exact
`cosign verify` command for that image.

**Highly-available PostgreSQL.** For an in-cluster HA database, install the
[CloudNativePG](https://cloudnative-pg.io/) operator and apply
`deploy/k8s/postgres-cnpg.yaml` (a 3-instance cluster with automatic failover);
point `PAM_DATABASE_URL` at the `pamv2-pg-rw` service. For a cloud-managed
database, `deploy/terraform/cloud-postgres/` is an AWS RDS example (multi-AZ,
encrypted, TLS-forced) to adapt.

### 3.5 Terraform (IaC)

```bash
cd deploy/terraform
terraform init
terraform apply -var master_key=... -var api_key=... -var database_url=postgres://...
```

The module needs Terraform 1.8+ and `hashicorp/kubernetes` 3.x, and uses the
provider's `_v1` resource types. **State created by an earlier version** names
the old types: the namespace moves itself (a `moved` block), and the Secret,
Deployment and Service are re-adopted once, without touching the live objects,
with the `terraform state rm` + `terraform import` commands in the header of
`deploy/terraform/main.tf`. Run them before the first plan on this version, or
the plan will destroy and recreate those three.

### 3.6 Put it behind TLS

Operators must reach the portal/API over **HTTPS** and the proxy over SSH only.
Terminate TLS at an ingress/load balancer in front of `:8080`, or set
`PAM_TLS_CERT`/`PAM_TLS_KEY` for native TLS; never expose the plain-HTTP port
off-host. To make plaintext a startup error rather than a footgun, set
`PAM_REQUIRE_HTTPS=true` (refuses to start without native TLS). When TLS is
terminated by a trusted reverse proxy, leave `PAM_REQUIRE_HTTPS` off and set
`PAM_TRUSTED_PROXY_HOPS` so per-IP auth throttling reads the real client IP from
`X-Forwarded-For`. Use `sslmode=verify-full` and, later, LDAPS for AD.

**What PAMv2 serves over TLS and SSH** follows one cipher profile in every build (PAMv2's Phase
22):
- TLS 1.2 or later.
- In TLS 1.2, ECDHE with an AEAD cipher only: no RSA key transport and no CBC, after NSA's
  guidance on obsolete TLS.
- The hybrid post-quantum key exchanges, ML-KEM-1024 with P-384 among them.

A deployment that must run a FIPS 140-3 validated module runs **the FIPS build** instead:
- the image `ghcr.io/morandeirachema/pamv2:<version>-fips`, or the binary `pam-server-fips`;
- the Go Cryptographic Module v1.0.0, enforcing;
- `pam-server -version` says so.

It refuses what that module does not approve, by name: TOTP (enrol a security key), RADIUS,
PostgreSQL MD5 password authentication, WinRM NTLM, and an HMAC secret under 14 bytes. It reads
and writes the same database as the standard build. [FIPS](FIPS.md) lists every algorithm and
what each build does with it.

---

## 4. Configuration reference

All configuration is environment variables (12-factor). Full descriptions in
[.env.example](../deploy/docker/.env.example) and the [low-level architecture doc](ARCHITECTURE-LOW-LEVEL.md#4-configuration-env-pam_).

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PAM_KEK_PROVIDER` | | `local` | Vault key backend: `local` (dev/test), `vault-transit`, `aws-kms`, or `pkcs11` (HSM). |
| `PAM_CONJUR_URL` (+ `PAM_CONJUR_*`) | | (off) | Source bootstrap `PAM_*` secrets from CyberArk Conjur at startup; see [deploy/k8s/conjur](../deploy/k8s/conjur/). |
| `PAM_SECRETS_PROVIDER` | | "" (env/SOPS) | Selects the bootstrap-secret source explicitly. `conjur` makes `PAM_CONJUR_URL` required, so a misconfigured deployment fails at startup instead of quietly falling back to the environment. |
| `PAM_MASTER_KEY` | local only | — | Local KEK key (`-genkey`). **Back it up securely.** Dev/test only. |
| `PAM_KEK_TRANSIT_ADDR` / `_TOKEN` / `_KEY` | transit only | — | HashiCorp Vault Transit KEK (production). |
| `PAM_KEK_AWS_KEY_ID` / `_AWS_REGION` | aws-kms only | — | AWS KMS KEK (production). |
| `PAM_KEK_PKCS11_MODULE` / `_PIN` / `_KEY_LABEL` / `_TOKEN_LABEL` | pkcs11 only | — | On-prem HSM KEK — needs the `pkcs11`-tagged build (`deploy/docker/Dockerfile.pkcs11`). |
| `PAM_API_KEY` | ✅ | — | Bootstrap admin key (X-API-Key / SSH password). **Must be ≥16 chars** on a real database (rejected at startup otherwise). |
| `PAM_ALLOW_WEAK_API_KEY` | | `false` | Override the 16-char `PAM_API_KEY` floor (demos only; the `memory` store is already exempt). |
| `PAM_API_KEY_MODE` | | `bootstrap` | When `PAM_API_KEY` is accepted, at the server's doors and the agent broker's alike: `bootstrap` mints the first administrator, then the key is refused (`auth.bootstrap_refused`) once a person with the admin role exists; `always` keeps it a permanent administrator. Before Phase 14 the server read only the latter. |
| `PAM_DATABASE_URL` | ✅ | — | `postgres://…` (use `sslmode=verify-full`) or `memory` for demo. |
| `PAM_BREAK_GLASS_KEY_HASH` | | (off) | Hex SHA-256 of the sealed emergency key. |
| `PAM_LISTEN_ADDR` | | `:8080` | HTTP portal/API bind. |
| `PAM_PORTAL_URL` | | `/` | Where the OIDC callback redirects the browser after a successful login (the session token rides the URL fragment), and the base URL an **external** session-share invite's emailed link and QR code are built from. Must be an absolute `http://`/`https://` URL for external invites to be creatable at all (the default `/` does not qualify); set it whenever the portal is served from another origin than the callback. |
| `PAM_REQUIRE_HTTPS` | | `false` | Refuse to start over plaintext HTTP unless native TLS (`PAM_TLS_CERT/KEY`) is set. Leave off only behind a trusted TLS-terminating proxy. |
| `PAM_SOURCE_ALLOWLIST` | | (empty: any network) | Comma-separated CIDRs every API request and every proxied session must come from, on top of per-user allowlists. Health probes and break-glass exempt. See §7. |
| `PAM_TRUSTED_PROXY_HOPS` | | `0` | Number of trusted reverse-proxy hops; makes the auth rate limiter and the per-user IP allowlist read the real client IP from `X-Forwarded-For` (0 = key on RemoteAddr, spoof-proof). Every `X-Forwarded-For` line is read, in order, so a proxy that adds its own line and one that appends to the client's are both counted from the right. Set it to exactly the number of proxies you run: too high trusts an entry the client wrote. |
| `PAM_SSH_ADDR` | | `:2222` | SSH proxy bind; `off` disables the proxy. |
| `PAM_PROXY_WINRM` | | `false` | Let `ssh <cred>@<winrm-target>@pam` open an interactive **command loop** against a Windows target — each line runs as one WinRM command with a JIT credential, recorded like an SSH session. It is a command loop, not a stateful PowerShell (no working directory or variables across lines). See §5. |
| `PAM_PROXY_AUTH_RATE_LIMIT` | | `10` | Failed-auth attempts per source IP per minute on the SSH (:2222) and DB (:5433) proxies (0 disables). Throttles guessing of `PAM_API_KEY`. |
| `PAM_AUTH_RATE_LIMIT` | | `20` | Attempts per client IP per minute on the login endpoints, and — on its own window — **failed** bearer credentials (`X-API-Key`, agent key, application key) on the REST, broker and application-secrets surfaces (0 disables). Each admitted failure is audited `api.auth_failed`; once throttled the caller gets 429 and nothing further is written to the trail. |
| `PAM_SESSION_MAX_MIN` / `PAM_SESSION_IDLE_MIN` | | `0` (off) | End every brokered session this many minutes after it started / after this many minutes without **operator input**. Every session type; audited `session.killed` with `reason:max-duration` or `idle-timeout`. Output alone (a `tail -f`) counts as idle. |
| `PAM_REQUIRE_CONNECT_REASON` | | `false` | Every session must begin with a **typed justification** (8–500 characters), recorded with it; a target's `require_reason` does the same for one target. Database proxies cannot ask and refuse. See *A justification before connecting*. |
| `PAM_SESSION_MFA` | | `false` | Require a **fresh second factor for every session** a human opens — through any proxy, the RDP/VNC viewer, the WinRM and kubectl endpoints — and for every reveal, checkout and operator certificate. A target or safe can also require it (`require_session_mfa`), strictest wins. See §7 *Per-session MFA*. |
| `PAM_MAX_SESSIONS_PER_USER` / `PAM_MAX_SESSIONS_TOTAL` | | `0` (∞) | Cap concurrent live proxied sessions per user and overall, checked before any secret is decrypted — bounds resource use from one (or a compromised) identity. Per-replica in HA. |
| `PAM_MAX_RECORDING_MB` | | `0` (∞) | Cap a single session recording's output (MB); a session that exceeds it is terminated (`session.record_limit`) rather than run unrecorded, so one runaway session can't fill the recording disk. |
| `PAM_DB_ADDR` | | `off` | PostgreSQL session-proxy bind, e.g. `:5433`; `off` disables it. |
| `PAM_MSSQL_ADDR` | | `off` | **SQL Server (TDS) session-proxy bind**, e.g. `:1433`; `off` disables it. Shares every database knob below — `PAM_REQUIRE_DB_CLIENT_TLS`, `PAM_DB_UPSTREAM_CA`/`_TLS_VERIFY`, command control, step-up, recording. |
| `PAM_MYSQL_ADDR` | | `off` | **MySQL session-gateway bind** (PAMv2's Phase 29), e.g. `:3306`; `off` disables it. TLS only: needs `PAM_TLS_CERT/KEY`. Shares every database knob with the other two. See [MySQL](#database-targets-mysql) |
| `PAM_WEB_ADDR` | | `off` | **Web session listener** (PAMv2's Phase 30), e.g. `:8444`; https only, needs `PAM_TLS_CERT/KEY` and `PAM_WEB_PUBLIC_URL`. See [Web targets](#web-targets-self-hosted-consoles) |
| `PAM_WEB_PUBLIC_URL` | | (none) | The https address browsers reach the web session listener at (`https://host:port`); the links the portal opens point there |
| `PAM_WEB_UPSTREAM_CA` / `PAM_WEB_UPSTREAM_TLS_VERIFY` | | (trust any, warned) | Verify the consoles' certificates against a CA bundle, or the system's roots |
| `PAM_DB_UPSTREAM_CA` | | (trust-any + warn) | PEM CA bundle to VERIFY the upstream PostgreSQL server certificate (fail-closed upstream TLS on the credential-bearing leg). |
| `PAM_DB_UPSTREAM_TLS_VERIFY` | | `false` | Verify the upstream PostgreSQL certificate against the system roots (alternative to `PAM_DB_UPSTREAM_CA`). |
| `PAM_REQUIRE_DB_CLIENT_TLS` | | `false` | Refuse to start the DB proxy without operator-leg TLS (so the PAM key is never sent to it in cleartext). |
| `PAM_COMMAND_DENY_FILE` | | (off) | Regex denylist file for command control. One policy blocks matching commands on **every** path where a discrete command is visible: SSH `exec`, the WinRM command loop, PostgreSQL statements, `POST /api/targets/{id}/winrm`, and the agent broker's `ssh_exec`/`winrm_exec` tools. See §9.4. |
| `PAM_COMMAND_ALLOW_FILE` | | (off) | Regex **allow-list** file, same format as `PAM_COMMAND_DENY_FILE` — once set, narrows every command-control path above to ONLY the listed commands; a deny-pattern match still wins even if the allow-list would also match. See §9.4. |
| `PAM_SSH_SFTP` | | `allow` | SFTP file-transfer policy: `allow` (forward + audit every op), `readonly` (refuse writes/deletes/renames), `deny` (refuse the subsystem). See §9.4. |
| `PAM_SSH_SFTP_DENY_FILE` | | (off) | **Path denylist for SFTP**: regexes, one per line (same format as `PAM_COMMAND_DENY_FILE`). A matching path is refused in **every** mode — downloads too — and on both sides of a rename; audited `sftp.blocked reason:path-denied` with the matched pattern. See §9.4. |
| `PAM_SSH_SFTP_CAPTURE` | | `off` | **Record the content of SFTP transfers**: `uploads`, `downloads`, or `all`. Every transferred file leaves a `.sftp` chunk-log artifact beside the session recordings — sealed under `PAM_RECORDING_ENCRYPT`, hash-chained, audited `sftp.file_recorded`, replayable from menu 19. While on, an SFTP stream the proxy cannot parse is **refused** (fail closed). See §9.4. |
| `PAM_SSH_SFTP_CAPTURE_MAX_MB` | | `0` (unlimited) | Per-file cap on captured bytes. Past the cap the transfer is **refused** (permission-denied, audited `sftp.blocked reason:capture-limit`), not merely left unrecorded — so with capture on this doubles as a per-file transfer size limit. |
| `PAM_ICAP_URL` | | (off) | **ICAP AV/DLP scanning of SFTP transfers**: `icap://host[:port]/service`. Requires `PAM_SSH_SFTP_CAPTURE` enabled and `PAM_SSH_SFTP_CAPTURE_MAX_MB` set (> 0). Detection only — the file has already reached its destination by the time a whole-object scan can complete. A flagged file audits `sftp.icap_flagged`; a scan failure audits `sftp.icap_scan_failed` and the transfer still proceeds. Joins the `PAM_OT_AIRGAP` conflict list. See §9.4. |
| `PAM_ICAP_DESKTOP` / `PAM_ICAP_DESKTOP_MAX_MB` | | `off` / `25` | **ICAP scanning of desktop transfers**: `files`, `clipboard` or `all` holds those transfers in the RDP/VNC viewer until `PAM_ICAP_URL` passes them. See §9.3c. |
| `PAM_SSH_PORT_FORWARD` | | `true` | **`ssh -L` port forwarding**: a client-initiated forward is admitted only to the connected target's own host (any port). `false` disables the feature deployment-wide. Always refused in an observer session or while `PAM_REQUIRE_LIVE_SUPERVISION`/`PAM_REQUIRE_RECORDING` are set. See §9.4. |
| `PAM_TCP_CAPTURE` | | `false` | Keep a `tcp` target's tunnel bytes as a `.pcap`, sealed and chained like a recording (PAMv2's Phase 21); without it a tunnel is recorded as its start, end and two byte counts |
| `PAM_TCP_CAPTURE_MAX_MB` | | `100` | A tunnel capture's ceiling, 1 to 100000: past it the session ends |
| `PAM_BANNER_LOGIN` / `PAM_BANNER_SESSION` | | | The **login banner** (shown before authentication: SSH pre-auth banner, sign-on screen) and the **session notice** (recording consent: printed into every SSH session and its recording; acknowledged before a desktop opens). `\n` is a line break. Add `_ES`, `_FR`, … for per-language variants (`PAM_BANNER_LOGIN_ES`); a language without one gets the default. See §9.1a. |
| `PAM_REPORT_DIGEST_TO` / `PAM_REPORT_DIGEST_HOUR` | | `6` | Recipients (comma-separated) of the **daily report digest**, and the UTC hour it goes out. Sent through the `PAM_ALERT_EMAIL_*` relay, which must be configured. Empty disables it. See §9.2c. |
| `PAM_TELNET_ENABLED` | | `false` | Allows **telnet** targets. Telnet carries the injected credential and the session in cleartext between PAMv2 and the target, so it is off until you accept that. See *Telnet targets and startup scenarios*. |
| `PAM_RDP_DRIVE` / `PAM_RDP_PRINTER` / `PAM_RDP_AUDIO` / `PAM_RDP_AUDIO_IN` | | `false` / `false` / `true` / `false` | Deployment ceilings for the RDP redirections a target's or grant's **rights** may enable; see "Sub-protocol rights" under §7.3. |
| `PAM_RDP_CLIPBOARD` | | `allow` | RDP clipboard policy: `allow`, `readonly` (block paste into the target), `deny` (clipboard off both ways); drive redirection always off. A target's `rdp_clipboard` field can tighten this per target — the **stricter** of the two wins. |
| `PAM_RDP_CLIPBOARD_AUDIT` | | `off` | **Audit clipboard transfers**: `meta` records direction, mimetype, size and SHA-256; `full` also records the content (truncated). Content is opt-in because a privileged desktop's clipboard often holds a password the operator just copied. Emits `rdp.clipboard`. A target's `rdp_clipboard_audit` field can raise this per target (whichever records more wins). See §9.4. |
| `PAM_DB_STEPUP_FILE` | | (off) | Regex file marking PostgreSQL statements that **pause for a supervisor's live approval** — in-session step-up. See §9.4. |
| `PAM_DB_STEPUP_TTL_SEC` | | `120` | How long a paused statement waits for a decision before it is denied. |
| `PAM_SESSION_SHARE_INVITE_TTL_SEC` | | `900` | **Session sharing**: how long an approved share invite stays redeemable, **once**, before it expires unused — internal (`join:<token>` over SSH) or external (emailed QR). See §9.4c. |
| `PAM_SESSION_SHARE_GUEST_TTL_MIN` | | `240` | How long an **external** guest's minted viewing key keeps working *after* they redeem it — a separate window from the invite TTL above. See §9.4c. |
| `PAM_ANALYTICS_INTERVAL_MIN` | | `0` (off) | Threat-analytics worker interval; `0` leaves the read-only `GET /api/analytics/risk` endpoint on. See §9.7. |
| `PAM_ANALYTICS_MINT_LIMIT` | | `3` (`0` off, max `10000`) | Distinct identities one actor may issue a credential to per scoring window before each further one scores as `access_minting`. See §9.7. |
| `PAM_ANALYTICS_SWEEP_LIMIT` | | `5` (`0` off, max `10000`) | Distinct credentials one actor may reveal, check out or take a one-time code of per scoring window before each further one scores as `vault_sweep`. See §9.7. |
| `PAM_ANALYTICS_BASELINE_DAYS` | | `30` (`0` off, max `366`) | History read for the `new_target` novelty signal, from before the scored window. An actor with no history raises nothing, so a new joiner is not an anomaly. |
| `PAM_ANALYTICS_AUTO_STEPUP` | | `false` | Revoke a **high**-risk actor's portal logins so their next action re-authenticates (with a second factor where enrolled); the step below `PAM_ANALYTICS_AUTO_KILL`. |
| `PAM_ANALYTICS_WINDOW_MIN` / `_AUTO_KILL` / `_BUSINESS_START` / `_BUSINESS_END` | | `60` / `false` / `7` / `20` | Risk-scoring window (also the re-alert cooldown), auto-kill of critical actors' sessions, and business hours for the off-hours signal. |
| `PAM_ANALYTICS_TIMEZONE` | | (UTC) | IANA timezone the business hours are interpreted in (audit timestamps are UTC). |
| `PAM_APP_OIDC_ISSUER` | | *(empty)* | The OIDC issuers whose short-lived tokens an application may present instead of a key (a comma-separated list, the first being the default for a binding); `https://` only, needs `PAM_APP_SECRETS_ENABLED`. With it: `PAM_APP_OIDC_AUDIENCE` (**required**) and `PAM_APP_OIDC_JWKS_URL` (optional, single issuer only). See *Workload identity instead of a key*. |
| `PAM_APP_SECRETS_ENABLED` | | `false` | Enable the application-secrets API: Conjur-style secret delivery to non-agent apps. Front it with TLS. See §7. |
| `PAM_SSH_HOST_KEY` | | (ephemeral) | Path to persist the proxy SSH host key. The **store** is the authority in a multi-replica deployment: a key already at this path seeds shared custody, otherwise the replica adopts the cluster's key and mirrors it here. |
| `PAM_SSH_CA_KEY` | | (ZSP off) | Path to the Zero Standing Privilege SSH CA key; presence enables `ssh_ca` credentials (mint short-lived certs). Shared across replicas — every pod publishes and signs with the same CA. See §6. |
| `PAM_SSH_CERT_TTL_MIN` | | `2` | Validity (minutes) of a minted ZSP certificate. |
| `PAM_SSH_OPERATOR_CERT_TTL_MIN` | | `10` | Cap (minutes) on an operator-issued SSH certificate (`POST /api/ca/ssh/sign`). See §6. |
| `PAM_SSH_KNOWN_HOSTS` | | | OpenSSH known_hosts file pinning **upstream target** host keys; authoritative when set. |
| `PAM_SSH_HOST_KEY_CHECK` | | `tofu` | Without a known_hosts file: `tofu` pins each target's SSH host key on **first contact** and refuses a later mismatch until an administrator resets the pin (*Work with Targets* → 12, F6); `strict` also refuses a target that has no pin yet; `off` trusts any key (logged loudly — the pre-272 behaviour). |
| `PAM_SESSION_FORENSICS` | | `false` | After an interactive SSH session ends, pull the TARGET's own kernel audit record of what actually executed during it and store it beside the recording. Off by default: it runs one extra read-only command on the target after every session. See §9.3b. |
| `PAM_SESSION_FORENSICS_MAX_EVENTS` / `PAM_SESSION_FORENSICS_TIMEOUT_SEC` | | `500` / `30` | How many execs one artifact may carry (a cap that bites is reported as truncation, never silently) and how long the whole collection may take. |
| `PAM_K8S_CA_FILE` | | (system roots) | PEM CA bundle verifying a Kubernetes API server's certificate. Most on-prem clusters use a private CA, so most deployments set this; several clusters' CAs may be concatenated into one file. |
| `PAM_K8S_INSECURE_SKIP_VERIFY` | | `false` | Disable that verification entirely (kind/minikube demos only). The vaulted bearer token would then be handed to whoever answers for the API server; the server logs a warning at startup when it is on. |
| `PAM_K8S_TIMEOUT_SEC` / `PAM_K8S_MAX_RESPONSE_KB` | | `30` / `1024` | Bounds on one brokered Kubernetes operation: how long it may take, and how large a response may be before it fails closed (a truncated object or log is worse than none). |
| `PAM_K8S_EXEC_SESSIONS` | | `false` | A person's shell, or one command, in a pod of a `kubernetes` target, through the SSH gateway (`ssh <namespace>/<pod>[/<container>]@<target>@pam-host`) and the portal's terminal, on a token made for the session by the target's `k8s_token_request` credential and bound to a Secret deleted when the session ends (PAMv2's Phase 31). Off: no pod login is brokered and the cluster sees no `pods/exec`. See *Kubernetes exec sessions*. |
| `PAM_ENDPOINT_AGENTS_ENABLED` | | `false` | Accept **outbound-only endpoint agents** on the SSH listener (`endpoint-agent:<name>` login with the agent's own bearer key) and register the `/api/endpoint-agents` routes; a target bound to an agent is then reached only through its reverse tunnel, never dialed. Off = the login is refused and the routes are absent. See "Outbound-only endpoint agents" under §5. Also enables **session probes** (`PAM_AGENT_MODE=probe` on the agent): the `/api/probes*` and `/api/probe-rules*` routes. |
| `PAM_SSH_JUMP_HOST` / `_USER` / `_KEY` | | (direct) | Reach SSH targets only routable through a **bastion**: the proxy opens a `direct-tcpip` channel through the jump host, authenticating to it with the private key at `_KEY` (public-key only). Set all three; leave unset for a direct dial. |
| `PAM_GUACD_ADDR` | | (RDP off) | `host:port` of the `guacd` daemon that brokers RDP (the Docker/K8s/Helm deploys ship one). See §5 → *RDP*. |
| `PAM_GUACD_RECORDING_PATH` | | (off) | Directory where **guacd** writes its own server-side RDP session recordings; the recording's name lands in the `rdp.connect` audit event. Separate from `PAM_RECORDING_DIR`, which holds the SSH/WinRM/PostgreSQL asciicasts. |
| `PAM_RECORDING_DIR` | | `recordings` | Where session recordings are written. |
| `PAM_RECORDING_OPAQUE_NAMES` | | `false` | Name recording files `<timestamp>_<random hex>` instead of `<timestamp>_<target>_<actor>`, so a backup or snapshot of the recording volume reveals no access metadata. Target and actor then live only in the audit trail — the console's recordings screen (menu 19) still shows both, resolved from it. Pair with `PAM_RECORDING_ENCRYPT` to cover content *and* metadata. See §9.3. |
| `PAM_RECORDING_ENCRYPT` | | `false` | **Seal recordings and WinRM transcripts at rest**: chunked AES-256-GCM under a per-recording data key wrapped by your KEK, so they inherit the same root of trust as credentials. Replay through the portal is unaffected — playback decrypts, and detects the format per file so recordings written before you enabled it still work. The trade: a `.cast` can no longer be fed straight to `asciinema`. See §9.3. |
| `PAM_LOG_LEVEL` | | `info` | `debug` \| `info` \| `warn` \| `error`. |
| `PAM_LOG_FORMAT` | | `json` | `json` (for SIEM) \| `text` (for humans). |
| `PAM_ROTATE_INTERVAL_MIN` | | `0` (off) | Credential-lifecycle worker interval (minutes). |
| `PAM_ROTATE_MAX_AGE_HOURS` | | `0` (report) | Auto-rotate password credentials older than this. |
| `PAM_SECRET_VERSIONS` | | `0` (off, max `20`) | Keep the last N secrets a rotation replaces, encrypted, so a rotation can be undone from the vault (see *Undoing a rotation*). |
| `PAM_DELETED_KEEP_DAYS` | | `0` (off, max `365`) | Keep a deleted target, credential or shared account, sealed and out of reach, for this many days, so it can be restored (PAMv2's Phase 37; see *Undoing a deletion*). `0`: a deletion is final. |
| `PAM_ROTATE_PREVALIDATE` | | `false` | Before a rotation changes anything, check every declared dependent of the credential and refuse the rotation — `424`, nothing changed — if one is not ready (see *Dependent accounts*). |
| `PAM_ROTATE_AFTER_SESSION` | | `false` | Rotate a credential **as soon as the proxied session that used it ends**, so a secret can never be reused in a second session (this is also what forces rotation after a break-glass session). Zero-standing-privilege `ssh_ca` credentials are skipped — there is no stored secret. See §6. |
| `PAM_REQUIRE_APPROVAL` | | `false` | OT: gate every target behind an approved access request (4-eyes). |
| `PAM_APPROVAL_WINDOW_MIN` | | `60` | How long an approved access request stays valid. |
| `PAM_APPROVAL_TIMEOUT_MIN` | | `0` | Expire a **pending** request nobody decided within this many minutes (`0` = never). |
| `PAM_APPROVAL_COMMENT_REQUIRED` | | `false` | Require the approver's comment on every approve, deny and cancel. |
| `PAM_REQUIRE_TICKET` | | `false` | Require an ITSM change/incident ticket on access requests. |
| `PAM_TICKET_PATTERN` / `PAM_TICKET_VALIDATE_URL` | | | Ticket format regex / generic ITSM webhook (`POST {"ticket":…,"actor":…}` → 2xx = valid). |
| `PAM_TICKET_PROVIDER` | | webhook | **First-class ITSM connector**: `webhook`, `servicenow` or `jira`. The connectors check the ticket's **state**, its **change window**, and **whether it names the operator** — none of which a 2xx webhook can express, so before this a valid change number admitted anyone who knew one. Configure with `PAM_TICKET_URL` / `_USER` / `_TOKEN`; tune with `PAM_TICKET_STATES`, `PAM_TICKET_ACTOR_FIELDS`, `PAM_TICKET_REQUIRE_WINDOW` (default on) and `PAM_TICKET_BIND_ACTOR` (default on — turning it off makes a ticket number a shared password). |
| `PAM_TICKET_REVALIDATE` | | `false` | **Re-check the ticket when access is used**, not only when the request was filed — so a change cancelled mid-window stops admitting sessions. Puts your ITSM on the connect path (bounded at 5s) and refuses when it cannot confirm the ticket, including when it is unreachable. See §9.5b. |
| `PAM_APPROVALS_REQUIRED` | | `1` | Default distinct approvers per access request — N-of-M chains. |
| `PAM_REQUIRE_REASON` | | `false` | Reject an access request that carries no reason. |
| `PAM_ACCESS_ONE_TIME` | | `false` | Make **every** access request single-use: the first privileged use its approval admits consumes it. Requests can also opt in individually (`one_time`). |
| `PAM_CHECKOUT_TTL_MIN` | | `30` | Credential checkout lease lifetime (minutes). |
| `PAM_USER_TOKEN_TTL_HOURS` | | `0` (never) | Default lifetime of a per-user access token minted by `POST /api/users` or rotated by `POST /api/users/{id}/token`; `token_ttl_hours` in the request overrides it. Existing tokens are untouched. |
| `PAM_PERSONAL_TOKEN_MAX_DAYS` | | `90` | Longest life, 1 to 3650 days, of a token a person makes for themselves (menu 44, `POST /api/me/tokens`). Each such token acts as its owner with exactly their rights, stops with their row, and always expires. |
| `PAM_AGENT_KEY_MAX_DAYS` | | `0` (none) | Ceiling, up to 3650 days, on the life of an agent key (`pama_`): a key asked for beyond it, or with no end, is cut to it when it is made or rotated. |
| `PAM_LOGIN_TTL_HOURS` | | `12` | How long a portal login lasts, 1 to 720 hours. |
| `PAM_LOGIN_IDLE_MIN` | | `0` (no limit) | How long a portal login may go unused, 5 to 1440 minutes, before it is refused; held at the agent broker's console (`/agents/`) too. |
| `PAM_MFA_REMEMBER_MIN` | | `0` (always asked) | For this long, up to 43200 minutes, a browser that proved a person's second factor is not asked for it again. Forgotten when the factor is removed, rescued, or the person's sign-ins are revoked. |
| `PAM_MFA_RESCUE_FOUR_EYES` | | `false` | A rescue code for a lost second factor (menu 46) needs a second administrator's approval before it exists. |
| `PAM_PROXY_PUBLICKEY_LOGIN` | | `false` | The SSH proxy takes a person's registered SSH or FIDO2 (`sk-`) key (menu 47) beside the token as a password. Throttled as passwords are; an `ssh-rsa` (SHA-1) signature is refused. |
| `PAM_VENDOR_ATTEST_URL` | | (off) | Employment-attestation webhook consulted when a vendor contract grant is approved: PAMv2 `POST`s `{"vendor":…,"org":…}` and the vendor-management system answers `2xx` for a currently-employed technician, so access is refused the moment their own employer offboards them. See §7. |
| `PAM_POSTURE_ATTEST_URL` | | (off) | Live device-posture webhook, checked on every connect and every authenticated call, not just once at approval. See §7. |
| `PAM_ONCALL_ATTEST_URL` | | (off) | On-call scheduler webhook, checked on every connect and every authenticated call, the same shape as `PAM_POSTURE_ATTEST_URL` above. Human operators only. See §7. |
| `PAM_SLACK_WEBHOOK_URL` | | (off) | Incoming webhook a `slack-notify` call posts an interactive Approve/Deny access-request message to. Must be set together with `PAM_SLACK_SIGNING_SECRET`. See §7. |
| `PAM_SLACK_SIGNING_SECRET` | | (off) | Verifies a Slack interactivity callback really came from Slack (v0 request signing) — the only authentication `POST /api/slack/interactivity` has. See §7. |
| `PAM_DEVICE_HEADER` | | (off) | Name of an HTTP header a trusted reverse proxy injects with a terminated client certificate's fingerprint; once set, a user with an enrolled `device_fingerprint` must present a matching value. See §7. |
| `PAM_CLIENT_CA_FILE` | | (off) | PEM bundle of the CAs that issue people's client certificates (PAMv2's Phase 19). Set, the TLS listener asks a client for a certificate (never requires one) and `POST /api/login/certificate` signs its person in; unset, no client is asked. Needs `PAM_TLS_CERT`/`PAM_TLS_KEY`, or `PAM_CLIENT_CERT_HEADER` behind a trusted proxy |
| `PAM_CLIENT_CRL_FILE` | | (off) | The CRLs of the client CAs, one per CA that issues certificates (PEM blocks one after another, or one DER CRL), re-read whenever the file changes: a certificate its own issuer's CRL revokes is refused at its next request. A CRL that cannot be read or is past its `NextUpdate`, or a certificate whose issuer has no CRL in the file, is refused |
| `PAM_CLIENT_CERT_NAME` | | `cn` | What names the person: `cn` (the subject's common name), `email` (the first rfc822Name SAN) or `dns` (the first dNSName SAN), in the one spelling |
| `PAM_CLIENT_CERT_MFA` | | `false` | The certificate is also the second factor: a person with a confirmed TOTP is not asked for a code when signing in with it |
| `PAM_CLIENT_CERT_HEADER` | | (off) | Header a TLS-terminating proxy forwards the client certificate in, as URL-escaped PEM (nginx's `$ssl_client_escaped_cert`); read only from a TCP peer in `PAM_CLIENT_CERT_PROXIES`, with `PAM_TRUSTED_PROXY_HOPS` above 0, at the server's API and the agents' door, and the certificate is verified either way |
| `PAM_CLIENT_CERT_PROXIES` | | (off) | The addresses of the proxies that may set `PAM_CLIENT_CERT_HEADER`: a comma-separated list of IP addresses and CIDR prefixes, matched against the request's TCP peer. A header proves no key, only the proxy's handshake does, so a header from any other peer is ignored. Required with the header |
| `PAM_VENDOR_SWEEP_INTERVAL_MIN` | | `0` (off) | How often the sweeper cuts a vendor's **live** session once its contract grant's window closes (`vendor.session_expired`), so access ends with the contract rather than at the next connect. |
| `PAM_OT_AIRGAP` | | `false` | Air-gapped sites. Forces the no-op alerter **and refuses to start** alongside anything that would call out of the enclave — the ITSM webhook (`PAM_TICKET_VALIDATE_URL`) and the ServiceNow/Jira connector (`PAM_TICKET_URL`), vendor, posture and on-call attestation, the Slack webhook, the ICAP scanner, the SIEM forwarder, `PAM_OIDC_ISSUER`, `PAM_SAML_IDP_METADATA_URL`, Conjur, the alert webhook, the report digest and the evidence bucket's `PAM_EVIDENCE_S3_ENDPOINT` (for SAML, use `PAM_SAML_IDP_METADATA_FILE` inside the enclave), each unless named in `PAM_OT_AIRGAP_ALLOW` — and rejects `PAM_KEK_PROVIDER=aws-kms`, `PAM_ENTRA_TENANT_ID` and an evidence bucket with no endpoint (AWS S3) outright. It is a fail-closed startup gate, not a mute switch. |
| `PAM_OT_AIRGAP_ALLOW` | | — | Comma-separated variable names you certify resolve **inside** the enclave, re-permitting them under air-gap. Without this the gate has no escape hatch, which is why an air-gapped site with an internal SIEM could not start. |
| `PAM_ALERT_WEBHOOK` | | (off) | HTTP endpoint POSTed a JSON alert on break-glass access/unseal and newly flagged risk (Slack/PagerDuty/…). Use HTTPS — a plaintext or non-loopback `http://` URL is warned about at startup. Deliveries queue (256) for one worker, so a slow endpoint never holds up a request; an event that finds the queue full is dropped and logged. |
| `PAM_ALERT_WEBHOOK_SECRET` | | (off) | Signs each webhook delivery: `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`, so your receiver can refuse a POST that is not PAMv2's. The agent broker's deliveries (`PAM_ALERT_WEBHOOK_URL`) are signed with the same secret. |
| `PAM_ALERT_SYSLOG` | | (off) | Syslog collector for the same alerts — `udp://host:port` or `tcp://host:port` (a bare `host:port` is treated as UDP). This is per-*alert*; to stream the whole trail use `PAM_AUDIT_FORWARD_ADDR`. |
| `PAM_ALERT_EMAIL_SMTP` / `_FROM` / `_TO` | | (off) | SMTP server (`host:port`), envelope sender, and comma-separated recipients for email alerts — **all three or none** (validated fail-loud). `PAM_ALERT_EMAIL_USER` / `_PASS` add SMTP auth. |
| `PAM_REVEAL_DISABLED` | | `false` | Make `reveal` break-glass-only . |
| `PAM_REQUIRE_TARGET_GRANT` | | `false` | Refuse a connection to a target with **no grants at all** (no direct grant, and not in a safe with members). Off, such a target is reachable by every principal with the connect capability, which is the historical behaviour, unless the target itself requires a grant (`require_grant`, §7.3 *Grant lifetime*). |
| `PAM_AUDIT_HMAC_KEY` | | (custody) | base64 32-byte key: seeds the audit trail's chain key in shared custody (`audit_hmac_key`) when it holds none, and verifies the keyed chain written before PAMv2's Phase 6. The trail is chained whether or not it is set (`GET /api/audit/verify`). |
| `PAM_AUDIT_SIGN_SEED` | | (custody) | base64 32-byte ed25519 seed: seeds the trail's head signer in shared custody (`audit_sign_seed`) when it holds none. The signed head is `GET /api/audit/head`. |
| `PAM_AUDIT_FORWARD_ADDR` | | (off) | host:port of a SIEM collector; **continuously forwards** every audit event. `PAM_AUDIT_FORWARD_PROTO` (`udp`/`tcp`/`tls` — tls verifies the collector's certificate, always), `PAM_AUDIT_FORWARD_FORMAT` (`rfc5424`/`cef`/`leef`), `PAM_AUDIT_FORWARD_CA` (PEM bundle pinning the collector's CA, tls only), `PAM_AUDIT_FORWARD_INTERVAL_SEC` (`10`) tune it. See §9.2. |
| `PAM_RECORDING_RETENTION_DAYS` / `PAM_AUDIT_RETENTION_DAYS` | | `0` (∞) | **Prune** recordings / audit rows older than N days. The chained trail is cut only behind an archive (`PAM_RETENTION_ARCHIVE_DIR`, or an evidence bucket that keeps the archive, PAMv2's Phase 32): its aged rows are sealed as a signed evidence pack beside the head they end at, the cut is recorded (`audit.trail_cut`) and they go, and `GET /api/audit/verify` verifies from that anchor (PAMv2's Phase 17). Without an archive no row is deleted. `PAM_RETENTION_INTERVAL_HOURS` (`24`) is the sweep cadence; the first sweep is at start (since Phase 32). See §9.2. |
| `PAM_RETENTION_ARCHIVE_DIR` | | (delete on expiry) | **Archive before pruning**: aged audit rows are exported as digest-stamped JSON Lines and aged recordings are moved here (write-once, `0400`), and the delete runs **only if the archive succeeded**. Point it at WORM storage. See §9.2. |
| `PAM_ESCROW_RECIPIENT_FILE` | | (off) | PEM public key (RSA, 3072 bits or more) every escrow export is sealed to (PAMv2's Phase 20); set, every current secret is exported on a schedule; unset, nothing is written. See [BACKUP-AND-RESTORE](BACKUP-AND-RESTORE.md#secrets-that-survive-the-pam-the-escrow-export) |
| `PAM_ESCROW_DIR` | | (off) | Where exports are written (its own volume, write-once); needed with the recipient |
| `PAM_ESCROW_INTERVAL_HOURS` | | `24` | How often an export is written (1 to 744); the first at start |
| `PAM_SSH_KEY_SCAN_INTERVAL_HOURS` | | `0` (off) | Scan every ssh target's `authorized_keys` this often, on one replica (PAMv2's Phase 28; 0–744). With 0 no target is contacted for it; a scan on demand still works. See [Standing SSH keys](#standing-ssh-keys-what-authorized_keys-holds) |
| `PAM_SSH_KEY_REMOVAL` | | `false` | Let an administrator ask to remove a standing key a scan found, which a second one approves; PAMv2 then removes exactly that key's lines from that file (PAMv2's Phase 35). See [Removing a standing key](#removing-a-standing-key-four-eyes) |
| `PAM_DIRECTORY_GROUPS_FILE` | | (off) | The directory groups a person may ask to be put in for a window (PAMv2's Phase 33): a YAML file naming each group, its DN, who approves and the longest window. Needs `PAM_LDAP_URL`. Unset, a request for a group is refused and no group is ever changed. See [Just-in-time directory groups](#just-in-time-directory-groups) |
| `PAM_DIRECTORY_GROUP_BIND_DN` / `_PASSWORD` | | (the sign-in's service account) | The account PAMv2 binds as to read and change those groups: give it the right to write `member` on them and nothing else. Set together, and only with the file |
| `PAM_DIRECTORY_GROUP_RECONCILE_MIN` | | `15` | How often every group is read back (1–1440): a member PAMv2 did not put there is a finding |
| `PAM_SSH_CA_PROVIDER` | | `local` | Where the SSH authority's key lives (PAMv2's Phase 27): `local` (`PAM_SSH_CA_KEY`), `pkcs11` (made inside a token, never leaving it) or `vault-transit` (Vault signs); either of the last two turns the authority on. See [Zero Standing Privilege](#zero-standing-privilege-ephemeral-ssh-certificates) |
| `PAM_SSH_CA_PKCS11_KEY_LABEL` | | `pamv2-ssh-ca` | The token's key; `PAM_SSH_CA_PKCS11_MODULE`, `_PIN` and `_TOKEN_LABEL` default to the vault's `PAM_KEK_PKCS11_*` |
| `PAM_SSH_CA_TRANSIT_KEY` | | (none) | The Transit key (ecdsa-p256 or ed25519); `PAM_SSH_CA_TRANSIT_ADDR` and `_TOKEN` default to the vault's `PAM_KEK_TRANSIT_*` |
| `PAM_ROTATION_NOTICE_HOSTS` | | (off) | Hosts (`host`, or `host:port`) a rotation notice may be sent to (PAMv2's Phase 26); set, an administrator may subscribe an https address on one of them to the rotations of a target or of a label. See [Rotation notices](#rotation-notices-telling-what-else-depends-on-a-secret) |
| `PAM_ROTATION_NOTICE_CA` | | (system roots) | PEM bundle a receiver's certificate must chain to; needs the hosts |
| `PAM_AUDIT_CHECKPOINT_DIR` | | (off) | Where the trail's signed head is written on a schedule (PAMv2's Phase 25), its own volume, out of reach of the database's administrators; set, the trail is also checked against the newest one at start, before each export and at `GET /api/audit/verify`. An evidence bucket that keeps checkpoints (below) does the same without it. See [Audit trail](#92-audit-trail-database) |
| `PAM_AUDIT_CHECKPOINT_INTERVAL_MIN` | | `60` | How often a checkpoint is written (1 to 1440), the first at start; nothing is written while nothing has happened in the trail |
| `PAM_EVIDENCE_S3_BUCKET` | | (off) | An S3 bucket **with Object Lock** the server's evidence is written to (PAMv2's Phase 32): each object once, locked in compliance mode until its retention date, so nobody, the bucket's administrators included, removes it before then. Set, the server does not start against a bucket that does not say Object Lock is on. Environment only, never a stored setting. See [Evidence on write-once storage](#92a-evidence-on-write-once-storage) |
| `PAM_EVIDENCE_S3_RETAIN_DAYS` | with the bucket | (none) | How long each object is locked from its write (1 to 36500). No default: nobody can shorten a compliance-mode lock afterwards, so how long is yours to say |
| `PAM_EVIDENCE_S3_STORE` | | `checkpoints,archive,recordings` | Which evidence goes to the bucket, comma-separated: the trail's checkpoints, the archive retention writes before it cuts, the session recordings. Each beside any directory set for it |
| `PAM_EVIDENCE_S3_ENDPOINT` | | `https://s3.<region>.amazonaws.com` | The S3 service, addressed by path (`<endpoint>/<bucket>/<key>`), so MinIO and other S3-compatible stores work: `https://minio.corp:9000`. Plain `http://` is refused unless `PAM_EVIDENCE_S3_ALLOW_HTTP` |
| `PAM_EVIDENCE_S3_ALLOW_HTTP` | | `false` | Accept an `http://` endpoint: a store on loopback or a test's. Off, it is refused: the server removes local evidence on the bucket's answer, and over plain http anyone on the path could give that answer |
| `PAM_EVIDENCE_S3_REGION` | | `us-east-1` | The region requests are signed for (SigV4) |
| `PAM_EVIDENCE_S3_PREFIX` | | (none) | Put before every key (`pam/prod/` gives `pam/prod/checkpoints/…`), so one bucket can hold more than one deployment's evidence |
| `PAM_EVIDENCE_S3_ACCESS_KEY` / `_SECRET_KEY` | | (the AWS default chain) | The keys requests are signed with, both or neither; neither is the AWS SDK's default chain (environment, web identity, an instance's role). Never logged. Give them no permission to delete: see the policy in §9.2a |
| `PAM_ESCROW_EXCLUDE` | | (none) | Targets whose secrets never leave, comma-separated, in any capitals; the export lists what it left out, and a name that matches no target is logged and recorded. DoubleLocked credentials are always left out |
| `PAM_BROKER_AUDIT_KEY` | the old broker's chain | (shared custody) | base64 32-byte HMAC key of the chain this server's own broker wrote until PAMv2's Phase 5. Read, never written: the chain stays listable and verifiable as a record (`GET /v1/audit`, `/verify`, `/head`, `/jwks`), and the one trail names its head since Phase 6. Loaded only when that chain holds a row. |
| `PAM_BROKER_AUDIT_SIGN_SEED` | the old broker's chain | (shared custody) | base64 32-byte ed25519 seed that signs that chain's head (`GET /v1/audit/head`). |
| `PAM_POLICY_FILE` | | *(unset)* | The agent broker's policy file. Set, this server also runs the agent broker in its own process (PAMv2's Phase 5), reading the agent broker's other settings from the same environment; see the agent broker's [manual](AGENT-BROKER-MANUAL.md). Not together with `PAM_BROKER_POLICY_FILE`: one broker at a time. |
| `PAM_AGENT_BROKER_LISTEN_ADDR` | | `:8081` | Where the agent broker listens when this server runs it: its MCP front door, `/mcp`, alone since PAMv2's Phase 7; its API and console are this server's `/agents/`. Its own listener, because its API and this server's share paths. Its `ssh_exec` and `winrm_exec` then reach this server's targets too, through this server's own agent gates: grant a target to the agent (subject `user` and the agent's name) or to the `agent` role; a target with no grant is not reached by an agent, whatever `PAM_REQUIRE_TARGET_GRANT` says. |
| `PAM_AGENT_BROKER_URL` | | *(unset)* | The agent broker's console (PAMv2's Phase 4), e.g. `https://agents.example.com/`. With it, main menu **43 — Agent broker console** opens that console in a new tab signed on as you: your key travels in the address's fragment, which no server sees, and the agent broker's console wipes it at once. Offered only to a person, never to the bootstrap or break-glass key. Configuration only, never from the console: an absolute https address (http only to this machine), no query or fragment. |
| `PAM_BROKER_AUDIT_SIGN_PREV` | the old broker's chain | — | Comma-separated base64 ed25519 public keys that signed it before a rotation, still trusted to verify its checkpoints. A malformed value refuses the start. Every other `PAM_BROKER_*` setting refuses the start since PAMv2's Phase 5: this server's own broker gave way to the agent broker ([upgrade note](../deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way)). |

The examples below use `-H "X-API-Key: $PAM_API_KEY"`; in production call the
HTTPS endpoint of your ingress instead of `http://localhost:8080`.

### 4.1 Runtime configuration console

The **identity, SSO, and operational-policy** settings (the `PAM_LDAP_*`,
`PAM_ENTRA_*`, `PAM_OIDC_*`, `PAM_SAML_*` (except the three `_FILE` paths), `PAM_MFA_REQUIRED`, `PAM_REQUIRE_APPROVAL`,
`PAM_REVEAL_DISABLED`, `PAM_ALLOWED_PROTOCOLS`, … keys) can also be set from the
console at runtime and are persisted in the database, overriding the environment.
Secret values (bind password, client secrets) are **vault-encrypted at rest** and
never returned in plaintext. **Bootstrap and transport settings** — database URL,
master key/KEK, listen addresses, TLS, the SSH proxy — stay environment-only and
require a restart; they are deliberately *not* overridable.

- **Menu 13 — System configuration**: list every overridable key, set an override
  (`PUT /api/config`), or clear one back to the env default (`DELETE /api/config/{key}`).
  Changes **hot-swap without a restart**: the identity backends and policy are
  rebuilt atomically on save. A rejected change (e.g. an unreachable directory) is
  rolled back so it can't also break the next restart.
- **Menu 14 — Effective config & backend health**: a read-only view of which
  backends are wired (`GET /api/config/effective`), plus a one-key **IaC export**
  (`GET /api/config/iac?format=env|helm|terraform`, function keys F6/F7/F8) that
  renders your console-set overrides back into env / Helm values / Terraform locals
  so they can be committed to the IaC that owns the deployment. Secrets export as
  secret-store placeholders, never plaintext. Only overridable `PAM_*` keys are exported: in a
  database shared with the agent broker, the same table holds its runtime state, which no
  deployment carries.

These endpoints require the `manage_users` capability (admin, or a custom profile
that includes it).

---

## 5. Managing targets

A **target** is one system PAMv2 brokers access to: a host, a database, a
desktop or a cluster. It has a name, an address and one of eight protocols, and
the protocol decides which door an operator comes in through:

```mermaid
flowchart LR
    op(["Operator"])
    op -- "ssh" --> sp["SSH proxy<br/>PAM_SSH_ADDR, :2222"]
    op -- "psql" --> pg["PostgreSQL proxy<br/>PAM_DB_ADDR"]
    op -- "sqlcmd" --> ms["SQL Server proxy<br/>PAM_MSSQL_ADDR"]
    op -- "mysql" --> my["MySQL gateway<br/>PAM_MYSQL_ADDR"]
    op -- "browser" --> web["Portal and API<br/>PAM_LISTEN_ADDR, :8080"]
    web -- "in-portal terminal" --> sp
    sp --> t1["ssh · telnet · winrm"]
    pg --> t2["postgres"]
    ms --> t3["mssql"]
    my --> t6["mysql"]
    op -- "browser" --> wb["Web session listener<br/>PAM_WEB_ADDR"]
    wb --> t7["web"]
    web -- "desktop viewer,<br/>through guacd" --> t4["rdp · vnc"]
    web -- "one operation at a time,<br/>never a session" --> t5["kubernetes"]
```

| Protocol | Reached through | Has to be switched on | Read |
|---|---|---|---|
| `ssh` | the SSH proxy, or the in-portal terminal | on by default | this section; [in-portal terminal](#in-portal-ssh-terminal) · [host keys](#host-keys-pinned-on-first-contact) |
| `winrm` | `POST /api/targets/{id}/winrm`, or the SSH proxy as a command loop | `PAM_PROXY_WINRM=true` for the loop | [Windows targets](#windows-targets-winrm) |
| `rdp`, `vnc` | the portal's desktop viewer | `PAM_GUACD_ADDR` | [RDP](#rdp-via-apache-guacamole) (VNC uses the same viewer) · [session probes](#windows-session-probes--telemetry-and-blocking-inside-an-rdp-session) |
| `postgres` | the PostgreSQL proxy | `PAM_DB_ADDR` | [PostgreSQL](#database-targets-postgresql) |
| `mssql` | the SQL Server proxy | `PAM_MSSQL_ADDR` | [SQL Server](#database-targets-sql-server) |
| `mysql` | the MySQL gateway | `PAM_MYSQL_ADDR`, and `PAM_TLS_CERT/KEY` | [MySQL](#database-targets-mysql) |
| `web` | the web session listener, from the portal's option 7 | `PAM_WEB_ADDR`, `PAM_WEB_PUBLIC_URL`, and `PAM_TLS_CERT/KEY` | [Web targets](#web-targets-self-hosted-consoles) |
| `telnet` | the SSH proxy | `PAM_TELNET_ENABLED=true` | [Telnet](#telnet-targets-and-startup-scenarios) |
| `kubernetes` | the API, one operation at a time | nothing; the credential is a service-account token | [Kubernetes](#kubernetes-clusters) |

A target PAMv2 cannot dial is reached the other way round, through an
[endpoint agent](#outbound-only-endpoint-agents--reaching-targets-pamv2-cannot-dial)
that dials in. What a target is reached *with* is a credential (§6); *who* may
reach it, for how long and with whose agreement is §7.3 and §7.4; what is kept
afterwards is §9.

> **Naming rule.** Every name the API accepts — targets, users, safes,
> campaigns, profiles, agent keys, vendors, credential usernames, and the
> `subject` of a grant or safe membership — must not contain a **colon** or a
> **control character**, and must be at most **128 bytes**. Anything else is
> allowed: `Prod DB 01`, `sûreté`, `データベース`, `svc@corp` and `a/b` are all
> fine. The reason is that audit details are space-separated `key:value` text, so
> a target named `prod-db action:approved reason:emergency` would put forged
> fields into the record of *every* operator's session on that target — not only
> its creator's. A rejected name comes back as `422` naming the field. **Hosts are
> exempt** (an IPv6 literal legitimately contains colons) and are quoted in the
> audit trail instead. Names created before this rule are **not** rejected
> retroactively; only a create or an update is checked.
>
> **A person's name has one more rule, and it holds for sign-ins too.** Nobody
> can be called what PAMv2 itself acts under in the audit trail:
> `bootstrap-admin`, `break-glass`, `system`, anything beginning `system-`,
> `kek-rotation`, `relay` or `unknown`, in any capitals. A row by `break-glass`
> has to mean the emergency key. Creating such a user is a `422` (`400` over
> SCIM). And the name a directory, a RADIUS server or an identity provider signs
> somebody in under is held to the whole rule: a name with a colon, a control
> character or one of those names is refused with `403` (single sign-on returns
> to the portal with `SSO FAILED: INVALID_NAME`) and audited
> `login.failed reason:invalid-name`. Fix the attribute at the provider. To find
> rows made before this rule:
> `SELECT username FROM users WHERE lower(username) IN ('bootstrap-admin','break-glass','system','kek-rotation','relay','unknown') OR lower(username) LIKE 'system-%';`

```bash
# Create a target
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets \
  -d '{"name":"web-01","host":"10.0.0.5","port":22,"os_type":"linux","protocol":"ssh"}'

# List / inspect / edit / delete
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/targets
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/targets/1
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/targets/1 \
  -d '{"name":"web-01","host":"10.0.0.50","port":2222,"os_type":"linux","protocol":"ssh"}'
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/targets/1   # cascades to its credentials
```

`os_type` ∈ `linux|windows`; `protocol` ∈ `ssh|winrm|rdp|vnc|postgres|mssql|kubernetes|telnet`; optional `rdp_clipboard` ∈ `allow|readonly|deny` and `rdp_clipboard_audit` ∈ `off|meta|full` tighten the global RDP clipboard policy for this target (strictest wins; empty inherits) — they apply to **VNC targets too**, the field names predate it.

**Edit, don't recreate**. `PUT /api/targets/{id}` changes a target in
place with the same validation as create — its credentials, grants, dependencies
and safe assignment survive, where delete + recreate cascades them away. The
safe assignment is deliberately not part of the body (`PUT
/api/targets/{id}/safe` owns it), and neither is `require_grant` (`PUT
/api/targets/{id}/require-grant` owns it: a body that names another value is
refused with `422`). PUT replaces **every editable field**: a body
that omits `rdp_clipboard`/`rdp_clipboard_audit` **resets those overrides to
inherit** — include the current values when editing something else (the console
change screen always sends them), and note the overrides now ride the
`target.create`/`target.update` audit details (`clipboard:… clip_audit:…`,
`-` = inherit), so setting or clearing one is visible in the trail. Safes (`PUT /api/safes/{id}`), users (`PUT
/api/users/{id}`, role/profile only — the token survives, so a promotion does
not re-mint it, and you cannot assign capabilities you do not hold) and vendors
(`PUT /api/vendors/{id}`, which edits the org label **and** the
on-file contact address — the one magic-link invites are sent to, previously
fixed at creation; omit `email` to leave it as it is, send `""` to clear it) edit
the same way. In the console,
type **2=Change** next to a row. Grants and safe members are not editable by
design: delete + recreate them (two audited events are a clearer trail).

**Bounded lists.** Every inventory list (`/api/targets`, `/api/credentials`,
`/api/users`, `/api/safes`, `/api/checkouts`, `/api/access-requests`,
`/api/vendors`) serves at most 500 rows per request: `?limit=` (default 100,
clamped 1..500) and `?after=<last id>` page through in ascending id order —
request the next page starting after the last id you received until a short
page comes back. The console does this automatically.

**Per-target access grants** restrict who may connect. A target with no grants is
open to any connect-capable user, unless `PAM_REQUIRE_TARGET_GRANT` is on or the
target requires a grant (`require_grant`); add grants to lock it down (admins always have
access):

```bash
# Only members of the "user" role, plus alice specifically, may connect to target 1
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/1/grants -d '{"subject_type":"role","subject":"user"}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/1/grants -d '{"subject_type":"user","subject":"alice"}'
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/targets/1/grants          # list
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/targets/1/grants/2
```

Grants are enforced by the SSH proxy, WinRM and RDP alike. To force every access
through the recorded proxy, set `PAM_REVEAL_DISABLED=true` so credential reveal
becomes break-glass-only.

### 5.1 Bulk import and export as CSV

Five object classes move in and out as one CSV file each: **safes**,
**targets**, **credentials**, **users** and **grants**. Objects refer to
each other by name, never by database id, so a file exported from one
deployment imports into another. Import the classes in that order, since
each one can name objects from the ones before it.

| Class | Export (`GET`) | Import (`POST`) | References |
|---|---|---|---|
| safes | `CapReadInventory` | `CapManageTargets` | none |
| targets | `CapReadInventory` | `CapManageTargets` | `safe` by name |
| credentials | `CapReadInventory` | `CapManageCredentials` | `target` by name |
| users | `CapManageUsers` | `CapManageUsers` | `manager` by username |
| grants | `CapManageTargets` | `CapManageTargets` | `target`, and `credential_user` on that target |

```bash
curl -H "X-API-Key: $PAM_API_KEY" -o targets.csv http://localhost:8080/api/inventory/targets.csv
curl -H "X-API-Key: $PAM_API_KEY" -H "Content-Type: text/csv" \
  --data-binary @targets.csv http://localhost:8080/api/inventory/targets.csv
```

How import behaves:

- **It only creates.** A row whose object already exists is reported
  `exists` and left untouched. Re-importing a file changes nothing, and an
  import can never quietly rewrite the policy of an existing object.
- **Every row goes through the normal create path**, under your identity.
  It gets the same validation, the same checks and its own audit row
  (`target.create`, `credential.create`, and so on), as if you had created
  it by hand. The result lists each row's line, its status, and the reason
  when it failed. A bad row fails on its own; the others still import.
- **A file that does not parse imports nothing.** An unknown or repeated
  column, a missing required column, or a ragged row is refused with `422`.
  A file holds at most 5000 rows and 16 MiB.
- **Booleans** read `true`/`false`, `yes`/`no` or `1`/`0`, and anything else
  fails the row. **Labels** are `key=value` pairs separated by commas, and a
  term without `=` fails the row rather than being dropped.
- **A new user's API token** is returned in the import result, once, just
  as `POST /api/users` returns it.

What is deliberately left out:

- **Secrets are never exported.** The credentials file has a `secret`
  column so it doubles as an import template, and that column is always
  empty on export. Fill it in, import the file, and delete it. A CSV export
  is therefore not a backup; see [BACKUP-AND-RESTORE](BACKUP-AND-RESTORE.md).
- **Personal safes are not exported**, and a target in one exports with no
  safe. Without its personal flag such a safe would import back as a shared
  one.
- Safe membership, label rules, restriction rules and the configuration
  overrides have their own screens and the IaC export (§4.1); they are not
  CSV classes.

Each export is audited `inventory.export` and each import `inventory.import`,
with the class and the row counts. Console: main menu **37**.

**Since the review of 274–280:**

- A target in a personal safe is not exported at all, nor its credentials and
  grants. Exported without its safe it would have imported as a target in no
  safe, open to everyone who may connect.
- If a target is created but cannot be placed in its safe, it is deleted again
  (audited) and the row is reported failed.
- The `secret` column is read exactly as written: no trimming, no formula
  quote removed.
- A label key that appears twice in one cell fails the row.

### Windows targets (WinRM)

Create a Windows target (`os_type=windows`, `protocol=winrm`, port `5986` for
HTTPS) with a credential (an AD-joined domain account like `CONTOSO\\svc-admin`
works). Users with the connect capability run commands through PAMv2 — the
credential is injected just-in-time and never shown:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/1/winrm \
  -d '{"command":"whoami; hostname"}'
# → {"target":"win-01","exit_code":0,"stdout":"contoso\\svc-admin\r\n...","stderr":""}
```

Every run is recorded (a `.winrm.log` transcript with its SHA-256 in the audit as
`winrm.run`). WinRM uses HTTPS by default (`PAM_WINRM_HTTPS`); only set
`PAM_WINRM_INSECURE_SKIP_VERIFY=true` in isolated dev. Most AD-joined hosts
disable basic auth — set `PAM_WINRM_AUTH=ntlm` for NTLMv2.

### RDP (via Apache Guacamole)

PAMv2 brokers RDP through [Apache Guacamole](https://guacamole.apache.org/)'s
`guacd` daemon so the operator sees the desktop but never the password — PAMv2 is
a **client** of guacd, not a Guacamole server.

**guacd now ships with the deploys.** The Docker compose (`deploy/docker/`) runs a
hardened `guacd` service and wires `PAM_GUACD_ADDR=guacd:4822` for you; the raw
Kubernetes manifests include `deploy/k8s/guacd.yaml` (`kubectl apply -f deploy/k8s/`
picks it up); and the Helm chart adds it when you set `guacd.enabled=true`. In all
cases guacd is **internal-only** (no external port) and reached on `:4822`. To use
your own daemon instead, point `PAM_GUACD_ADDR` at it:

```bash
PAM_GUACD_ADDR=guacd:4822       # bundled; or host:port of your own guacd
```

By default guacd **verifies the RDP server certificate** and negotiates the
security mode. For self-signed or legacy hosts, opt out or pin the mode:

```bash
PAM_GUACD_RDP_SECURITY=nla     # force a mode (nla|tls|rdp); empty = negotiate
PAM_GUACD_IGNORE_CERT=true     # dev only — skip RDP server-cert verification
```

**Clipboard control.** Guacamole leaves the RDP clipboard on in both
directions by default — an operator can copy data out of, or paste into, a
recorded session with no gate. `PAM_RDP_CLIPBOARD` restricts it (drive
redirection is *always* disabled, so no file can be exfiltrated via a mounted
client drive):

```bash
PAM_RDP_CLIPBOARD=allow        # copy + paste both on (default)
PAM_RDP_CLIPBOARD=readonly     # block paste INTO the target (no clipboard injection); copy-out stays on
PAM_RDP_CLIPBOARD=deny         # clipboard off in both directions
```

**Per-target tightening**: a target's `rdp_clipboard`
field (portal *Change Target*, or the create/update API) overrides the global
for that one target, and the **stricter** policy always wins
(`allow < readonly < deny`) — a high-sensitivity target can deny what the fleet
allows, but no target row can loosen a global `deny`. The same shape applies to
`rdp_clipboard_audit` (whichever records more wins; remember `full` records
clipboard *content*, which is an exposure to choose deliberately).

The active — effective — mode is recorded in the `rdp.connect` audit event
(`clipboard:<mode>`).

**Clipboard auditing.** Gating says what *may* cross; auditing says
what *did*. `PAM_RDP_CLIPBOARD_AUDIT` records each transfer as an
`rdp.clipboard` event:

```bash
PAM_RDP_CLIPBOARD_AUDIT=off    # no clipboard auditing (default)
PAM_RDP_CLIPBOARD_AUDIT=meta   # direction, mimetype, byte count, SHA-256
PAM_RDP_CLIPBOARD_AUDIT=full   # the above plus the content (truncated)
```

`direction:out` is data copied **from** the target to the operator;
`direction:in` is data pasted **into** the target. The SHA-256 lets you match
two transfers (the same secret copied twice, or leaving one host and arriving
on another) without recording either.

**Think before choosing `full`.** A privileged desktop's clipboard routinely
holds a password the operator just copied out of the vault, and the audit trail
is readable by every auditor — recording content can create exactly the exposure
this system exists to prevent. Use `meta` unless a specific regulatory
requirement demands the content, and if you do use `full`, treat the audit trail
as secret material (it is capped at 4 KiB per transfer, and 1 MiB is buffered
for the digest, flagged `truncated:true` past that).

Auditing never blocks or alters a transfer — that is the `PAM_RDP_CLIPBOARD`
gate's job. It observes the same stream the viewer sees.

Create the target with `protocol=rdp`, port `3389`, and a credential. The
WebSocket endpoint `GET /api/targets/{id}/rdp?token=<token>` decrypts the
credential just-in-time, injects it into the guacd handshake, and tunnels the
Guacamole protocol to the browser (`rdp.connect` / `rdp.end` in the audit).

**The in-portal viewer is built in.** The portal vendors the Apache Guacamole
JavaScript client ([guacamole-common-js](https://guacamole.apache.org/), served
same-origin from `/static/guacamole-common.min.js`; see the repo `NOTICE`) and
renders the desktop on a canvas:

- An operator opens *Work with Targets*, types option **7** on an RDP target, and
  the viewer fills the screen; `Ctrl+Alt+Q` disconnects.
- The browser first `POST`s `/api/rdp-token` (requires **connect**) for a
  **60-second** token — browsers can't set headers on a WebSocket handshake, so
  this keeps the operator's long-lived key out of the URL. Minting is audited as
  `rdp.token`.
- The credential still only ever reaches guacd; the browser receives pixels.

The tunnel remains usable by any Guacamole-compatible client too. For the full
verification procedure (automated tests + a manual runbook) see
[RDP-TESTING.md](RDP-TESTING.md).

### Database targets (PostgreSQL)

The database session proxy extends the same JIT chokepoint to
**PostgreSQL**: an operator connects with `psql` and their PAM token, the proxy
injects the vaulted database credential, and **every SQL statement is audited**
(`db.query`) and recorded. The operator never sees the database password. Enable
the listener:

```bash
PAM_DB_ADDR=:5433     # off by default
```

Create a `postgres` target and a credential for the database login:

```bash
curl -sX POST https://pam.example/api/targets -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"appdb","host":"10.0.0.20","port":5432,"os_type":"linux","protocol":"postgres"}'
# then POST /api/credentials with its target_id and the DB username + password
```

Operators then connect through the proxy — the username selects the credential
and target, the password is their PAM token (or per-user token):

```bash
psql "host=pam.example port=5433 user=dbuser@appdb dbname=orders"
# Password: <your PAM token>
```

The proxy runs the same authorization gates as the SSH proxy (role capability,
per-target grants, protocol allowlist, the 4-eyes/approval gate, **and the MFA
enrollment gate** — an enroll-only session can't open a DB session either), then
authenticates upstream with the vaulted secret — supporting **SCRAM-SHA-256**
(PostgreSQL 14+ default, with the server signature verified), MD5, and cleartext.

**Harden both legs of the proxy:**

- *Upstream (target) leg* — set `PAM_DB_UPSTREAM_CA` (a pinned CA bundle) or
  `PAM_DB_UPSTREAM_TLS_VERIFY=true` to **verify the database's TLS certificate**,
  so the JIT-injected credential can't be harvested by a MITM. Left unset, the
  upstream connection is trust-any (logged loudly at startup).
- *Operator-facing leg* — set `PAM_TLS_CERT`/`PAM_TLS_KEY` to encrypt it (or
  terminate TLS at the ingress); the PAM key would otherwise travel in cleartext.
  Set `PAM_REQUIRE_DB_CLIENT_TLS=true` to refuse to start without it.

Sessions appear in *Work with active sessions* (protocol `postgres`) and can be
killed like any other. MySQL/MSSQL/Oracle are follow-on connectors on the same
pattern.

### Database targets (SQL Server)

The SQL Server proxy is the TDS sibling of the PostgreSQL proxy. Same gates, same guards,
same recording and live monitoring — a different wire protocol.

```bash
PAM_MSSQL_ADDR=:1433   # off by default
PAM_TLS_CERT=/etc/pamv1/tls.crt   # strongly recommended: modern TDS clients
PAM_TLS_KEY=/etc/pamv1/tls.key    # REQUIRE encryption and refuse a plaintext proxy
```

Create the target with `protocol: "mssql"` (port 1433) and a password credential
holding the SQL login. Operators then connect:

```bash
sqlcmd -S pam.example,1433 -U 'sql_svc@sql-01' -P "$PAM_TOKEN" -d orders -N -C
# URL-style clients must percent-encode the '@':
#   sqlserver://sql_svc%40sql-01:$PAM_TOKEN@pam.example:1433?database=orders
```

- **Every statement is audited** as `db.query … via:mssql`, including statements
  drivers send through `sp_executesql` — command control and step-up see through
  that wrapper, so a denylist is not bypassed by using a parameterised client.
- **Both legs are encrypted** when TLS is configured; `PAM_DB_UPSTREAM_CA` /
  `PAM_DB_UPSTREAM_TLS_VERIFY` make the target leg fail-closed, which matters
  more here than anywhere: TDS password "obfuscation" is a keyless nibble swap.
- **A statement the proxy cannot read is refused** when `PAM_COMMAND_DENY_FILE`
  is set (audited `command.blocked … pattern:unreadable-parameters`). Command
  control that cannot see a statement is not command control, so it fails
  closed; without a deny file configured the call is audited and forwarded.
- **SQL authentication only.** Integrated/Windows auth is refused with a clear
  message — brokering means swapping the operator's PAM key for a vaulted SQL
  login, which SSPI cannot express; federated-auth tokens in the login's feature
  extension are stripped for the same reason. TDS 8.0 *strict* encryption is
  also refused (use `Encrypt=Mandatory`).
- **The target leg must be encrypted.** If the SQL Server declines encryption the
  session is refused rather than sending the vaulted credential under TDS's
  keyless "obfuscation". Every supported SQL Server offers encryption.
- **What it has been run against.** Since PAMv2's Phase 24 CI runs the gateway
  between a real client driver (`go-mssqldb`) and a real SQL Server 2022 on
  Linux, on every push: a sign-in with the vaulted password alone, batches,
  parameterised calls, a transaction, a large result, each statement in the
  trail, and a refused statement that never arrives. That first run found that
  **no real client could sign in before it** (the gateway's first reply was in
  the wrong kind of packet; fixed). Other drivers (ODBC, JDBC, SqlClient, SSMS),
  SQL Server on Windows and Azure SQL have not been run: treat the first
  deployment with one of them as a pilot.

### Database targets (MySQL)

(PAMv2's Phase 29.) The MySQL gateway is the third sibling: the same admission, guards,
recording and live monitoring as the PostgreSQL and SQL Server ones.

```bash
PAM_MYSQL_ADDR=:3306              # off by default
PAM_TLS_CERT=/etc/pam/tls.crt     # required: the gateway takes TLS only
PAM_TLS_KEY=/etc/pam/tls.key
```

Create the target with `protocol: "mysql"` (port 3306) and a password credential holding the
MySQL account. Operators then connect:

```bash
mysql --protocol=TCP -h pam.example -P 3306 -u 'app@my-01' --password="$PAM_TOKEN" --ssl-mode=REQUIRED -D shop
```

- **TLS on both legs, or no session.** The PAM key reaches the gateway as
  `caching_sha2_password`'s full authentication, the password itself, which a client sends only
  over TLS: without `PAM_TLS_CERT/KEY` every sign-in is refused, with a message that says so.
  The target leg is TLS too (a server that does not offer it is refused); `PAM_DB_UPSTREAM_CA`
  or `_TLS_VERIFY` makes it verify the server's certificate, as for the other gateways.
- **Every statement is on record before it runs**, `db.query … via:mysql`: a query, a
  prepared statement with its text (`PREPARE …`) and each execution of it with the same text
  (`EXECUTE <id>: …`), and a change of database (`USE …`, and the database named at sign-in).
  The command rules and step-up apply to each; a refused statement is answered with error
  1227 and the session goes on.
- **Only listed commands pass.** Besides statements, a session may ping, ask for statistics,
  and send, close, reset and fetch from prepared statements, set an option and reset its
  connection; every other command is refused by name. Among them: signing in again as
  somebody else in the same connection (`COM_CHANGE_USER`), replication (`COM_BINLOG_DUMP`,
  `COM_REGISTER_SLAVE`), cloning, flushing privileges and logs (`COM_REFRESH`), shutting the
  server down, and killing a session by id, as a command or as SQL `KILL` (an id names the
  target's threads, not yours). `LOAD DATA LOCAL INFILE` is never offered, so the server can
  never ask the operator's machine for a file through PAMv2.
- **The target signs in with either plugin**: `caching_sha2_password` (MySQL 8's default,
  scramble or full authentication over the TLS leg) or `mysql_native_password`, which is SHA-1
  and **refused by name in the FIPS build**.
- **Rotation and verification.** A `mysql` credential rotates like an SSH password: PAMv2 signs
  in as the account and runs `ALTER USER CURRENT_USER() IDENTIFIED BY … REPLACE …` (without
  `REPLACE` on a server that has none: MySQL before 8.0.13), quoting by the session's
  `sql_mode`; on MariaDB (PAMv2's Phase 34), whose `ALTER USER` needs `CREATE USER` even of
  oneself, `SET PASSWORD = PASSWORD(…)`, which any account may; no administrator account is
  needed. Once the server has taken the change the new
  password is vaulted; whether it signs in is reconciliation's check. A refusal is reported by
  its error code alone, never the server's text, which quotes the statement. It verifies by
  signing in.
- **Agents** reach a `mysql` target through `db_query` (the agent broker's manual): one
  statement. `read_only`, unless a rule allows `read_write`, runs only a statement that reads
  (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `WITH`, `TABLE`, `VALUES`) in a session whose own
  access mode is read only, inside a read-only transaction: DDL commits a transaction before
  it runs, which a read-only transaction alone does not survive. `PAM_DB_SSLMODE=verify-full`
  makes that leg verify a target with no CA of its own against the system's roots.
- **What it has been run against**: CI's `mysql` job runs MySQL 8.4 behind the gateway with
  the real `mysql` client in front, and `db_query`, the rotation and the accounts made per
  session and per call on it, in the standard and the FIPS build; and all of it again on
  MariaDB 11.4 (LTS) in the standard build. MariaDB signs in with `mysql_native_password`,
  which the FIPS build refuses by name, so a FIPS deployment does not reach MariaDB. Percona,
  MySQL 5.7 and managed services (RDS, Cloud SQL, Azure) have not been run: treat the first
  deployment with one of them as a pilot.

#### An account per session (zero standing privilege for MySQL)

(PAMv2's Phase 34.) A `mysql` target can hold no standing account for people at all: each
session gets an account of its own, made when it starts and dropped when it ends. Off unless a
target holds a `db_zsp` credential. It needs, on the target:

```sql
-- the template: a role, with what a session may do, on the databases it may do it on
CREATE ROLE `app_reader`;
GRANT SELECT ON shop.* TO `app_reader`;
-- the provisioner: makes and drops the accounts, and may grant the template
CREATE USER 'pam_provisioner'@'%' IDENTIFIED BY '…';
GRANT CREATE USER ON *.* TO 'pam_provisioner'@'%';
GRANT `app_reader` TO 'pam_provisioner'@'%' WITH ADMIN OPTION;
```

and in PAMv2, the provisioner as a password credential flagged `provisioner` (one per target),
and a `db_zsp` credential, which stores nothing, naming the template:

```bash
curl -sX POST https://pam.example/api/credentials -H "X-API-Key: $PAM_API_KEY" \
  -d '{"target_id":7,"username":"pam_provisioner","secret":"…","provisioner":true}'
curl -sX POST https://pam.example/api/credentials -H "X-API-Key: $PAM_API_KEY" \
  -d '{"target_id":7,"username":"reader","secret_type":"db_zsp","template":"app_reader"}'
mysql … -u 'reader@my-01' …   # the session runs as pam_<session id>, holding app_reader
```

- **The account** is `'pam_<session id>'@'<host>'`: a fixed prefix and the session's own hex
  id, nothing a person types. The host is the address the target saw the provisioner's
  connection come from (`USER()`), so the account signs in only from the replica that made it,
  by the same route; a gateway behind a NAT pool whose source address changes from one
  connection to the next is not supported (the session is refused, not opened wider). The
  password is 24 random bytes, never logged, never shown, and the account is made `REQUIRE SSL
  WITH MAX_USER_CONNECTIONS 1` (on MySQL `IDENTIFIED WITH caching_sha2_password` and `PASSWORD
  REQUIRE CURRENT`). The session cannot change the account: a statement that would (`SET
  PASSWORD`, `ALTER USER`, `RENAME USER`, anything `IDENTIFIED`) is refused at the gateway and
  in `db_query` (`command.blocked … pattern:account_change`), so no account outlives a failed
  drop with a password somebody knows.
- **On record before it is made**: a row in the store (`mysql_accounts`, migration 0104) and
  `db.account.create` in the trail; if either cannot be written, nothing is made and the
  session is refused. A making the server refuses part way (the grant) drops what it made
  (`db.account.create_failed`, a finding).
- **The template is checked each time**: the session signs in as the account, sets the role
  (`SET ROLE`), reads what it now holds (MySQL: `SHOW GRANTS FOR CURRENT_USER() USING …`;
  MariaDB: `SHOW GRANTS FOR` the role it set, which needs no privilege), and only then opens the
  client's database. A template is refused (`db.account.refused`, a finding and an alert; the
  session is refused and the account dropped) when it holds: any global privilege but `USAGE`
  (every one either administers the server: `SUPER`, `FILE`, `PROCESS`, `RELOAD`, `SHUTDOWN`,
  `CREATE USER`, replication, every dynamic `…_ADMIN`, MariaDB's fine-grained ones, or reaches
  the grant tables: a global `SELECT` reads every password hash, a global `UPDATE` rewrites
  grants); anything on `mysql`, `performance_schema`, `sys` or `information_schema`, by name or
  by a pattern that matches one (`%`, `m_sql`); `WITH GRANT OPTION`, `WITH ADMIN OPTION` or
  `PROXY`; or a role of its own, whose grants are not read. Name the template's databases.
  The template's name is a plain identifier of at most 32 characters, never beginning `pam_`.
- **Dropped at the end, whatever happened** (`db.account.drop`), after the session's own
  connection closes. A drop the server refuses is `db.account.drop_failed`, a finding and an
  alert, and its record stays.
- **The sweep**: every minute, one replica (a leader lock) drops each recorded account nobody
  holds. A live session beats its row every minute, on whichever replica it runs; a row unbeaten
  for five minutes belongs to nobody alive (a crash, a failed drop), and is dropped as the
  credential that made it (`credential.use` first, then `db.account.drop … via:sweep`), at most
  once every five minutes, on the server it was made on (the row keeps its address) and under
  verification no weaker than the door's that made it (the row keeps that too: the target's CA,
  the system's roots, `PAM_DB_UPSTREAM_CA`/`_TLS_VERIFY`, or none). A row whose target now names
  another server is said at once (`db.account.drop_failed`, a finding and an alert) and dropped
  nowhere; drop the account by hand where it was made. Its third failure is said again (`db.account.drop_failed`, actor
  `system`). Only the record is swept, never the server's own list of accounts: the record is
  written before an account is made, so it holds every one PAMv2 made, and reading the server's
  list would need the provisioner to read `mysql.user`. A record whose target or credential is
  gone says so and asks for the account to be dropped by hand.
- **Every door**: the provisioner opens no session of its own through the gateway, nor does an
  agent's `ephemeral_role` login (refused at admission, before anything is opened); the agents'
  inventory never lists a provisioner; a template names a role on a `db_zsp` credential of a
  `mysql` target only. Agents get the same accounts per `db_query` call from an
  `ephemeral_role` credential (the agent broker's manual), recorded in the same table and swept
  by the same sweep.
- **What it does not do**: a client that resets its connection (`COM_RESET_CONNECTION`) resets
  the role too, and has only what the account holds without it, which is nothing (`SET ROLE
  ALL` gives it back). The console makes no `db_zsp` credential; the API does.

### Web targets (self-hosted consoles)

(PAMv2's Phase 30.) A self-hosted web admin console (Gitea, Grafana, a router's or a
hypervisor's management page) is reached through PAMv2 instead of by revealing its
password: PAMv2 makes the console's login with the vaulted secret and proxies the session
under its own origin, and the person never sees the password.

```bash
PAM_WEB_ADDR=:8444                               # the web session listener; off by default
PAM_WEB_PUBLIC_URL=https://pam.example:8444      # where browsers reach it
PAM_TLS_CERT=/etc/pam/tls.crt                    # required: it serves https only
PAM_TLS_KEY=/etc/pam/tls.key
PAM_WEB_UPSTREAM_CA=/etc/pam/consoles-ca.pem     # verifies the consoles (or _TLS_VERIFY=true for system roots)
```

Create the target with `protocol: "web"`, the console's host and https port, and
`web_login`, how its login is made:

| `web_login` | The login |
|---|---|
| `form:<path>:<user field>:<password field>` | A form, read server-side once per session: the page at `<path>` is fetched, the form holding the password field is filled with its hidden fields (a CSRF token among them) and sent to the console, never elsewhere. Gitea: `form:/user/login:user_name:password` |
| `basic` | HTTP basic authentication, added to every request |
| `header:<name>` | The secret as one header's value on every request (an API token) |

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets \
  -d '{"name":"gitea","host":"gitea.corp.example","port":443,"os_type":"linux","protocol":"web","web_login":"form:/user/login:user_name:password"}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials -d '{"target_id":7,"username":"admin","secret":"…"}'
```

A person opens it from the portal (*Work with Targets*, option **7**), which asks
`POST /api/web-token` for a link and opens it in a new tab:

- **The link** is for that one target, lives sixty seconds and opens one session. The API
  and every other door refuse its token; the web session listener spends it.
- **The same admission as any session**: grants, groups, approvals, restrictions, time
  frames, a typed justification where the target asks for one, a second factor where the
  session needs one.
- **The browser holds PAMv2's cookie and nothing else.** The console's cookies stay in the
  session, on PAMv2's side; a redirect that names the console is made relative, so the browser
  stays on PAMv2's origin.
- **Every request is in the session's recording** (method, path, status, bytes), and a
  request that changes something, or opens a page, is `web.request` in the trail before it is
  passed on. The command rules (`PAM_COMMAND_DENY_FILE`, `PAM_COMMAND_ALLOW_FILE`) and the
  restriction rules (kind `web`) read each request as `METHOD /path?query`: `^DELETE ` or
  `^POST /admin/` refuse those; a refused request never reaches the console.
- **Watched and ended** as every session: it is in the live list, a supervisor ends it, the
  idle clock and its deadline end it, and its recording is sealed and chained.
- **What it does not do**: WebSockets are not passed on (a console's live view that needs one
  will not update); SaaS consoles are not in this phase (they need accounts this repository
  does not have); what a page shows is not recorded as video, the record is the requests.
- **Agents** have no web session: they keep `http_call`, one request under a target's allow
  list.
- **What it has been run against**: CI runs Gitea over https in front of the image and drives
  a session with a real Chrome. Other consoles have not been run: try yours on a non-production
  PAMv2 first, a login form that needs script to submit it in particular.

### Telnet targets and startup scenarios

Some devices only offer telnet: switches, routers, serial-console servers,
older appliances. PAMv2 brokers them through the same SSH gateway as an SSH
target, and logs in for the operator with the vaulted password, so the
operator never learns it.

**Telnet is cleartext.** The operator's leg to PAMv2 is SSH, but the leg from
PAMv2 to the device carries the password and the whole session unencrypted.
Telnet targets are therefore refused until you set `PAM_TELNET_ENABLED=true`.
Keep that hop inside a segment you trust, as with VNC.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets -d '{
  "name": "core-sw-01", "host": "10.20.0.2", "os_type": "linux", "protocol": "telnet",
  "scenario": "expect Username:\nsend ${login}\nexpect Password:\nsend ${password}\nexpect #"
}'
```

The port defaults to 23. Add a **password** credential as for any target.
The operator connects exactly as to an SSH target, with a terminal:

```bash
ssh -p 2222 core-sw-01@pam-host
```

**The startup scenario** is a short script, one step per line:

- `expect TEXT` waits for TEXT in the device's output, up to ten seconds.
- `send TEXT` types TEXT and presses Enter.
- `${login}` and `${password}` are the credential's username and secret, and
  only a `send` may use them.
- Quote a text (`expect "Password: "`) to keep leading or trailing spaces.
- At most 32 steps. Lines starting with `#` are comments.

A telnet target without a scenario runs the usual dialogue: wait for
`login:`, send the username, wait for `Password:`, send the password.

**On an SSH target**, a scenario is a scripted first step. It runs in every
shell opened to the target, before the operator's first keystroke reaches
it. A typical use is to become root, or to enter a device's privileged mode:

```text
expect $
send sudo -i
expect password for
send ${password}
expect #
```

An `ssh target command` (exec) or SFTP is not a shell, so it runs unscripted.

What the operator and the auditor see:

- The scenario's dialogue never reaches the operator or the recording,
  because a device may echo what was typed. The operator starts at whatever
  the device printed after the last expected prompt. The recording notes that
  the scenario ran.
- Each run is audited `session.scenario` with the number of steps and the
  outcome: `ok`, `timeout`, `closed` or `failed`. A failed scenario ends the
  session, and the operator is told which step failed and what it was
  waiting for. What was sent is never shown or logged.
- Setting or clearing a scenario is on the target's audit row, by its digest.

The vaulted password normally exists in memory only while PAMv2 dials the
target. A scenario that types `${password}` keeps it for as long as the
scenario runs, and no longer. A scenario that needs the password on a
credential without one, such as an SSH certificate credential, is refused
when the session opens.

**Since the review of 274–280:**

- A scenario that types `${password}` can be set or changed only by someone
  with the reveal capability. Whoever writes it decides what is typed with
  the secret, and `send echo ${password}` would print it.
- A telnet session is a shell: it needs the `ssh_shell` right where a
  target's or grant's sub-protocol set is narrowed, and it waits for a
  supervisor under `PAM_REQUIRE_LIVE_SUPERVISION`.
- `outcome:ok` means every step of the scenario ran. The default login ends
  with sending the password, so a wrong password still shows `ok`; end a
  scenario with an `expect` for the device's prompt to make a failed login
  fail the scenario.

### Kubernetes clusters

A `kubernetes` target is a cluster's **API server**, not a host: there is no
session to proxy, so PAMv2 brokers **discrete, audited kubectl-shaped
operations** over `POST /api/targets/{id}/kubectl` — the same shape as the WinRM
REST endpoint, and gated the same way. The vaulted credential is a **service-account
bearer token** (`k8s_token`), injected just-in-time as the `Authorization` header
of ONE API call and never handed to the operator.

```bash
# 1. The cluster as a target (port defaults to 6443 for this protocol).
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d '{"name":"prod-cluster","host":"api.k8s.example","port":6443,"os_type":"linux","protocol":"kubernetes"}'

# 2. Its service-account token, vaulted. `username` is the account the token
#    belongs to — it is what the audit trail and the vendor gate record.
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/credentials \
  -d '{"target_id":42,"username":"pam-server","secret_type":"k8s_token","secret":"eyJhbGci..."}'

# 3. One brokered operation.
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/42/kubectl \
  -d '{"verb":"get","resource":"pods","namespace":"prod"}'
# → {"target":"prod-cluster","command":"kubectl get pods -n prod","status":200,
#    "method":"GET","path":"/api/v1/namespaces/prod/pods","body":"{\"kind\":\"PodList\",…}"}
```

**The request is a vocabulary, not a passthrough** — every operation has to be
nameable in a command string that command control can match and the audit trail
can carry:

| Field | Verbs | Meaning |
|---|---|---|
| `verb` | — | `get`, `logs`, `apply`, `delete` |
| `api_version` | all | `v1` (default, the core group) or `group/version` — e.g. `apps/v1`, `example.com/v1alpha1` for a CRD |
| `resource` | get/apply/delete | the lowercase plural (`pods`, `deployments`); implied `pods` for `logs` |
| `name` | logs/delete required | the object; blank on `get` lists the collection |
| `namespace` | all | blank means the cluster-scoped path — for a namespaced resource that is Kubernetes' own across-all-namespaces collection |
| `selector` | get | label selector (`app=web,tier!=db`) |
| `container` / `tail_lines` | logs | one container of many; how many lines (default 200, max 10000) |
| `manifest` | apply | the YAML or JSON, sent verbatim as a **server-side apply** patch with `fieldManager=pamv1` |

**The namespaces a grant names** hold this door as they hold an exec session
(PAMv2's Phase 31): a person whose grants on the target name namespaces reaches
only those, and a request naming none (cluster-wide) not at all
(`k8s.denied … namespace:… reason:namespace-not-granted`). A grant that names
none, an administrator admitted without a grant and a target no grant gates are
not narrowed.

**What the cluster decides, and what PAMv2 decides.** PAMv2 does not
re-implement Kubernetes RBAC: what the token may do is the cluster's business,
and a cluster-side refusal comes back as its own `403` inside the envelope (with
`status:403` on the audit row) — an answer, not a PAMv2 error, exactly as a
non-zero exit code is on the WinRM endpoint. PAMv2 decides everything else: the
protocol policy (`PAM_ALLOWED_PROTOCOLS`), per-target grants and safes, the
four-eyes approval gate, the vendor contract gate, the concurrent-session cap,
the source-IP allowlist and device/posture checks (they ride the ordinary `authz`
middleware), **command control**, recording and the audit trail.

**Command control covers it.** The canonical `kubectl …` line is what your deny
patterns (`PAM_COMMAND_DENY_FILE`) and, if set, your allow-list
(`PAM_COMMAND_ALLOW_FILE`) match — so `^kubectl delete` can be forbidden
fleet-wide, or a read-only site can permit only `^kubectl (get|logs)`, with the
same file that governs SSH and WinRM. A blocked operation never reaches the
cluster, is audited as `command.blocked … path:kubernetes`, and still leaves a
transcript: the attempt is evidence.

**Recording, monitoring and limits** work as they do for WinRM: every operation
is registered in the live-session registry (listed by `GET /api/sessions`,
killable, watchable — a supervisor sees `kubectl> …` and then the result), the
transcript lands in `PAM_RECORDING_DIR` as a `.k8s.log` whose SHA-256 is on the
audit row, and `PAM_REQUIRE_RECORDING` refuses the operation *before* it runs if
no transcript can be written. If the audit write fails after the call reached the
cluster, the result is **withheld** (503) rather than returned unaccounted for.

**TLS.** The API server's certificate is verified against `PAM_K8S_CA_FILE`, or
the system roots when it is unset — there is no trust-any fallback, because every
request carries a bearer token. `PAM_K8S_INSECURE_SKIP_VERIFY=true` exists for
demos and is logged loudly at startup.

**Console:** *Work with Targets* → option **6** (`Run kubectl`) opens the
operation form and shows the cluster's answer.

**Deliberate boundaries (v1):**

- **`exec`, `attach` and `port-forward` are not operations.** A shell in a pod
  is a *session* instead, through the SSH gateway and the portal's terminal, on
  a token made for it (*Kubernetes exec sessions*, next). `attach` and
  `port-forward` are not brokered.
- **Bearer tokens only.** Client-certificate credentials are a keypair, not a
  string, and a cluster cannot revoke one — which conflicts with PAMv2's
  revoke-and-rotate model. Use a service-account token (ideally short-lived and
  re-issued by your own automation into the vault).
- **No discovery.** The API version is explicit (defaulting to `v1`) rather than
  resolved from the cluster's discovery endpoints, so one operation is one
  request, nothing caches staleness, and CRDs work immediately.
- **One `k8s_token` per target** is what the broker uses; a target may still hold
  `file` credentials (a kubeconfig kept for humans, a CA bundle) — they are never
  sent as a bearer token.
- **Not verified against a real cluster** in this environment — the mechanism is
  proven end to end against an in-process API server that accepts only the
  vaulted token; see [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).

Audit: `k8s.run` (target, service account, the command, the cluster's status,
the transcript + its hash), `k8s.denied` (target policy / vendor contract),
`k8s.refused` (recording required), `k8s.error` (the call never got an answer),
plus `command.blocked` and the usual `access.denied` from the shared gates.

### Kubernetes exec sessions — a shell in a pod

With **`PAM_K8S_EXEC_SESSIONS=true`** (PAMv2's Phase 31) a person opens a shell,
or runs one command, in a pod of a `kubernetes` target through the SSH gateway,
or the portal's terminal, instead of taking a token and running `kubectl exec`
outside PAMv2. The login names the pod, `<namespace>/<pod>[/<container>]`,
where an SSH login names an account:

```bash
ssh -t -p 2222 -l 'payments/web-0@prod-cluster' pam-host          # a shell
ssh -p 2222 -l 'payments/web-0/app@prod-cluster' pam-host 'ls /'  # one command, in container app
ssh -t -p 2222 -l 'payments/web-0@pamv2-exec-minter@prod-cluster' pam-host   # naming the minter
```

A target may hold more than one `k8s_token_request` credential, its exec
sessions' and the agent broker's own (for its `k8s_*` tools). Then the login
names the one a session's token is minted with, by its username, after the pod
(`@<minter>`), as an SSH login names an account; with one, the name can be left
out, and with several and none named the session is refused and told how. A
credential-scoped grant (`credential_id`) keeps a person to the one meant for
them.

**No standing token.** The target holds a **`k8s_token_request`** credential:
the token of a *minting* service account whose only rights are to ask
TokenRequest for tokens of one account (the credential's `template`,
`namespace/name`) and to make and delete Secrets in that account's namespace.
Per session PAMv2, as the minter, makes an empty Secret
`pamv2-session-<session id>`, asks for a token of the template's account
**bound to that Secret**, for ten minutes (the least the API takes), uses it
once to open `pods/exec`, and deletes the Secret when the session ends. The API
server refuses a bound token whose object is gone, so the token ends with the
session; if the deletion fails, at its ten minutes. Nobody is shown it, and a
standing `k8s_token` on the same target is never used for a session. A session
that ends while its token is being made (a kill, the idle clock, the deadline,
the person leaving) stops there: no exec is opened, and the Secret is deleted.

**The minting token is never handed out**, as a TOTP seed is not: reveal (the
browser extension's door too), checkout and the application-secrets API answer
`422` (`credential.reveal_denied reason:minting-token-is-never-revealed`,
`app.secret_denied reason:minting-token-is-never-delivered`), and an escrow
export leaves it out and says why. In anyone's hands it would mint tokens of
its account outside every gate; nothing outside PAMv2 needs it, and the
cluster's administrator makes another. Apply
[`deploy/k8s/k8s-exec-session-rbac.example.yaml`](../deploy/k8s/k8s-exec-session-rbac.example.yaml)
to the cluster (the two accounts, an exec role in each namespace you grant, and
two admission policies that hold the minter to empty, labelled Secrets and to
tokens bound to a Secret for ten minutes at most), then:

```bash
kubectl -n pamv2-exec create token pamv2-exec-minter --duration=720h
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/credentials \
  -d '{"target_id":42,"username":"pamv2-exec-minter","secret_type":"k8s_token_request","template":"pamv2-exec/pamv2-exec","secret":"eyJhbGci..."}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/42/grants \
  -d '{"subject_type":"group","subject":"sre","namespaces":["payments"]}'
```

**Every gate of an SSH session**, in its order: the role, the source lists,
posture and on-call, the target's grants and safe, per-session MFA, a typed
reason, approvals (a single-use one is spent), the vendor contract, the session
cap, and `session.start` on record before the credential is opened. On top of
them, **the namespaces a grant names**: a person's grant on a `kubernetes`
target may name namespaces, and the pod's namespace must be one that a grant
admitting the person to a session names, or any when one of them names none.
Only the rows that admit a session count: a safe membership that may only
approve or retrieve, or nothing, names no namespace and widens nothing (an
administrator admitted without a grant, and a target no grant gates, are not
narrowed). A pod outside them is refused before anything is spent:
`session.denied … namespace:<ns> reason:namespace-not-granted`. The brokered
kubectl door is held to the same namespaces (*Kubernetes clusters*, above).
The cluster's RBAC for the template's account is the outer boundary.

**Inside the session.** The canonical line, `kubectl exec -it web-0 -c app -n
payments -- /bin/sh` for a shell or `kubectl exec -i web-0 -n payments -- ls /`
for a command, is what the deny and allow lists and the person's restriction
rules (subprotocol `kubernetes`) match before the cluster hears of it: `^kubectl
exec ` in `PAM_COMMAND_DENY_FILE` forbids exec sessions outright. The target's
rights apply (`ssh_shell` for a shell, `ssh_exec` for a command); SFTP, X11 and
forwards are refused. The session is recorded (the canonical line first),
watched live, listed by `GET /api/sessions` as protocol `kubernetes`, ended by a
kill, the idle clock or the grant's deadline, and held to mandatory supervision.
One shell or command per connection, so one token per session. An observer
login (`+observe`) gets a shell it cannot type into, and no command.

**The portal's terminal.** *Work with Targets* → **11** on a `kubernetes`
target asks for the pod; `POST /api/ssh-token` with `"pod":"payments/web-0"`
mints the terminal token (and, on a target with several minters, takes
`credential_id` to name one, which the terminal then names to the gateway), and
the gateway decides as above.

**For agents: none.** An agent's key opens no session at the gateway (the agent
role may not connect), the agents' door has no tool that reaches a pod's exec,
and the agent broker's threat model keeps it so.

Audit: `session.start … protocol:kubernetes pod:<namespace>/<pod>`, `k8s.exec`
(the canonical line, written before it runs), `k8s.token_issued` (the account,
the minter, the expiry, the bound Secret and the token's `jti`, which the
cluster's own audit log records as `authentication.kubernetes.io/credential-id:
JTI=…`), `k8s.token_ended` (`outcome:deleted`, or `delete-failed`),
`session.record`, `session.end … protocol:kubernetes`; the refusals
`session.denied reason:namespace-not-granted`, `session.denied
reason:protocol-not-proxyable why:k8s-exec-off|no-pod|no-minting-credential`,
`session.error reason:token-failed|exec-failed|ended-before-exec|bad-template`,
`command.blocked`, `restriction.killed`. CI runs it on a real cluster
(`k8s-exec-session.sh`): a kind cluster with the example manifests as written,
a real OpenSSH client, and the cluster's audit log read back.

### Outbound-only endpoint agents — reaching targets PAMv2 cannot dial

Every session path above has PAMv2 **dialing out** to the target. For a target
that has no reachable listening port at all — a NAT'd branch box, a CGNAT'd
contractor laptop, an unattended host behind a firewall that admits nothing
inbound, a machine on a network where "open 22 from the PAM" is not an option
— that model cannot work, and a jump host (`PAM_SSH_JUMP_*`) does not help
either: the bastion still has to be able to reach the target. An endpoint agent
inverts the direction for exactly that endpoint (BeyondTrust "Jump
Client"-style): a small **`pam-agent`** binary on the endpoint dials **out** to
PAMv2's existing SSH listener (`:2222`), authenticates as
`endpoint-agent:<name>` with its own bearer key, requests a **reverse tunnel**
(RFC 4254 `tcpip-forward`, the mechanism behind `ssh -R`), and holds it open.
From then on, when an operator connects to that target, the proxy opens a
stream **back through the agent's connection** instead of dialing the target,
and runs its ordinary upstream SSH handshake over it — JIT credential
injection, recording, live monitoring, command control and every admission
gate are exactly as for a directly dialed target. The operator's experience
is unchanged (`ssh -p 2222 root@branch-box@pam-host`).

**Turn it on** with `PAM_ENDPOINT_AGENTS_ENABLED=true` (default off, the same
posture as `PAM_SCIM_ENABLED`: a new bearer-key identity on a public listener
is not accepted by default). Then, per endpoint:

1. Create the target as usual (menu 1 / `POST /api/targets`, protocol `ssh`)
   with the host:port **as seen from the endpoint itself** — normally
   `127.0.0.1:22`, since the agent delivers each tunneled stream to its own
   local sshd. That address is what PAMv2 pins in `PAM_SSH_KNOWN_HOSTS` and
   writes in the audit trail; it is never dialed by PAMv2.
2. Register the agent — menu **28** (*Work with endpoint agents*), F6, or:

   ```bash
   curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/endpoint-agents \
     -d '{"name":"branch-agent","target_id":42}'
   # → {"id":7,"name":"branch-agent","target_id":42,"key":"<shown once>","login":"endpoint-agent:branch-agent",...}
   ```

   The key is shown **once**; only its SHA-256 hash is stored. **One live agent
   per target**: a second registration is refused (409) until the first is
   revoked, and while an unrevoked agent exists the target is reached **only**
   through it — an offline agent means "target unreachable" (`session.error
   … endpoint agent "branch-agent": endpoint agent is not connected`), never a
   silent fallback to a direct dial. SSH targets only in v1.
3. On the endpoint, run `pam-agent` (a static binary from the GitHub Release
   assets — `pam-agent_linux_amd64` / `_arm64` with `SHA256SUMS` — or `go
   build ./cmd/pam-agent`), configured by environment:

   ```bash
   PAM_AGENT_SERVERS=pam.example.com:2222        # comma-separated; HA: list EVERY replica (one tunnel each)
   PAM_AGENT_NAME=branch-agent
   PAM_AGENT_KEY=<the key shown once>
   PAM_AGENT_LOCAL_ADDR=127.0.0.1:22             # the ONE address tunneled streams are delivered to (default)
   PAM_AGENT_SERVER_HOST_KEY="$(ssh-keyscan -p 2222 pam.example.com 2>/dev/null | cut -d' ' -f2-)"
   ./pam-agent
   ```

   `PAM_AGENT_SERVER_HOST_KEY` is **required**: the agent verifies PAMv2's SSH
   host key (one key cluster-wide, under shared custody, so a single value
   covers every replica) and refuses to run without it — a network attacker
   who could impersonate pam-server would otherwise harvest the agent key.
   `PAM_AGENT_INSECURE_SKIP_HOST_KEY=true` exists for demos only and is
   logged loudly. The agent reconnects with exponential backoff (1 s → 60 s)
   after any failure, sends `keepalive@openssh.com` every 30 s so a silently
   dropped NAT mapping is noticed, and logs to stdout
   (`PAM_AGENT_LOG_LEVEL`/`_FORMAT`, like pam-server).

Menu 28 lists every agent with **this replica's** live view — `connected`
(with remote address and since-when), `offline`, or `revoked` — plus last-seen.
`GET /api/endpoint-agents` returns the same (never a key hash). **Revoke** with
option 4 / `DELETE /api/endpoint-agents/{id}`: the key stops authenticating,
the live tunnel on this replica is dropped at once (not left to linger until
the next reconnect), and the target is free to bind a fresh agent — or, once
no unrevoked agent remains, is dialed directly again. Revocation is a
soft-delete (history is kept); deleting the target cascades to its agents.

What the design guarantees, and what it does not:

- **The agent is the authority on what it exposes.** pam-server never tells it
  where to dial; it can only open a stream that lands on the agent's own
  `PAM_AGENT_LOCAL_ADDR`. A compromised pam-server therefore cannot use an
  agent as a pivot into the endpoint's network.
- **The agent's connection carries nothing toward PAMv2.** It may open no
  channels (a session or `direct-tcpip` attempt is refused), may request only
  one `tcpip-forward` (a second is refused), `cancel-tcpip-forward` and
  keepalives; it holds no capability set and is never an `auth.Principal`.
  Conversely an operator's connection cannot register a forward — its global
  requests are discarded as before.
- **The credential never reaches the agent.** The tunnel carries the proxy's
  own encrypted SSH handshake to the local sshd; the vaulted secret is inside
  it. `PAM_SSH_KNOWN_HOSTS` still pins the target's host key by the address on
  the target row.
- **Per replica.** An agent's TCP connection terminates on one process, so a
  replica the agent is not connected to reports it offline and cannot reach
  it — which is why `PAM_AGENT_SERVERS` takes a list. Point every agent at
  every replica.
- Not an "endpoint privilege management" agent (PAMv2's documented non-goal):
  it elevates nothing, installs nothing, and does nothing on the endpoint but
  pipe bytes to one local port. Not to be confused with the agent broker's
  agent keys either.
- Not verified against a real NAT/CGNAT path in this environment — the whole
  mechanism is proven in-process against a real upstream sshd (see
  [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)).

Audit: `endpoint_agent.create` / `endpoint_agent.revoke` (admin actions),
`endpoint_agent.connected` / `endpoint_agent.disconnected` /
`endpoint_agent.auth_failed` (the agent's own connection, actor
`endpoint-agent:<name>`, with `reason:` unknown-key / name-mismatch / revoked /
disabled on a refusal), and the operator's `session.start` row gains
`via:endpoint-agent:<name>` when the session rode a tunnel.

### Windows session probes — telemetry and blocking inside an RDP session

A brokered RDP desktop is recorded and watchable, but nothing on the PAMv2
side knows which programs the operator started on the server or where those
programs connected. The **session probe** closes that from the only vantage
point that can see it — the server itself — using the same `pam-agent`
binary as above in a second mode. It is launched **inside the operator's
logon session, as that user**, and from there it:

- reports the session's **processes** (PID, image, path, command line) and
  **network connections** (per owning process) to pam-server every few
  seconds — menu **34** (*Work with session probes*), or from *Work with
  Active Sessions* option **8** on the RDP session itself;
- **ends what the block rules match**: a *process* rule is an image name or
  path glob (`psexec*`, `*\mimikatz.exe`); a *connection* rule is a remote
  IP/CIDR and/or port (and optionally `tcp`/`udp`) — the session process
  holding such a connection is ended. Rules are global or per target, take
  effect on every connected probe's next scan, and every termination is
  audited (`probe.process_killed`, `probe.connection_blocked`) against the
  agent, target, account and Windows session;
- accepts an administrator's **End process** (option 4 on the probe's detail
  screen, `POST /api/probes/{key}/kill`), audited as `probe.kill`.

**Same permissions as the user, deliberately.** The probe runs with the
session user's token and nothing more: it can end only what that user could
end (Windows refuses the rest, and the refusal is what the audit row says),
it installs no firewall rules (those need an administrator, which a brokered
operator is not), and the operator can end the probe. It is the desktop twin
of the command denylist — visibility and a tripwire — and, like it, **not a
containment boundary**. pam-server, for its part, can tell a probe nothing
but the rule set and a PID: the command vocabulary is closed, so a
compromised pam-server cannot run anything on the server through it.

Setup:

1. Register a **probe**-kind agent for the RDP target — menu 28, F6, kind
   `probe` (or `POST /api/endpoint-agents` with `"kind":"probe"`). The key is
   shown once. A target may carry a tunnel agent and a probe agent at once
   (one live agent per kind); a probe never changes how the target is
   reached.
2. Install `pam-agent_windows_amd64.exe` (a Release asset, or
   `GOOS=windows go build ./cmd/pam-agent`) on the server and launch it **at
   log on of any user, running as the logged-on user** — a scheduled task
   with the "At log on" trigger and "Run only when user is logged on", or a
   `Run` key — with:

   ```
   PAM_AGENT_MODE=probe
   PAM_AGENT_SERVERS=pam.example.com:2222     # HA: list every replica
   PAM_AGENT_NAME=win-probe
   PAM_AGENT_KEY=<the key shown once>
   PAM_AGENT_SERVER_HOST_KEY=<pam-server's host key line>   # required, as for a tunnel
   PAM_AGENT_PROBE_INTERVAL=5                 # seconds between scans (optional)
   ```

   Every operator session on the server then runs its own probe under its
   own account; menu 28 shows the agent as connected with the number of
   sessions probing.
3. Add block rules — menu 34, F10, F6 (`POST /api/probe-rules`). A rule's
   **action** is `kill` (end the process — the default) or `notify` (report the match as `probe.rule_notified` and leave the process
   running — the tripwire without the trip, for tools you want to see used
   rather than stop).

**What the session did, on record.** Beside the desktop
recording, every probe session writes a **metadata artifact**
(`<timestamp>_<target>_<account>.probe.log` in the recording directory):
one JSON line per event — each process that started (with its command
line) or ended, each change of the foreground window (title and owning
process), and each rule match. It is sealed under the recording key when
recordings are, hashed and appended to the recording hash chain, and
audited `probe.record file:… sha256:… chain:…` when the probe leaves.
*Session recordings* (menu 19) lists it as kind `probe`, option 5 shows it
as text, and the content search (F4) finds it — "which session ran
`psexec`" is one query across desktops and terminals alike. A probe whose
artifact cannot be opened is refused: telemetry that leaves no record is
what this exists to prevent. The metadata events are not audit rows (a
busy desktop starts hundreds of processes); only enforcements and notify
matches are.

The probe matches a brokered session by target and by the account the
session was opened as (`cred_user`), ignoring a `DOMAIN\` prefix; two
simultaneous sessions of one account on one server share the answer. The
enumeration uses PowerShell (`Get-CimInstance Win32_Process`,
`Get-NetTCPConnection`/`Get-NetUDPEndpoint`), present on every supported
Windows Server; telemetry is held in memory on the replica the probe is
connected to and is not persisted — the audit trail carries the
enforcements. Reading telemetry takes `read_audit`; rules and kills take
`manage_targets`.

### Signing in to the SSH proxy with a key

(PAMv2's Phase 12.) With `PAM_PROXY_PUBLICKEY_LOGIN=true` a person signs in to the proxy with an
SSH key they registered, instead of typing their token as the password (which keeps working).
Register the `.pub` line in menu 47, or with `POST /api/me/ssh-keys`
`{"name":"laptop","public_key":"ssh-ed25519 AAAA… me@laptop"}`. A FIDO2 security key works too:
`ssh-keygen -t ed25519-sk` (or `-t ecdsa-sk`) makes one, and the proxy then needs its touch.
Accepted: ed25519, ECDSA, RSA of 3072 bits or more, and the two `sk-` types.

```bash
ssh -i ~/.ssh/id_ed25519_sk -p 2222 root@web-01@pam-host
```

The key's owner is read from their row at every login: a lock, a deactivation or a deletion
stops their keys at once, and an administrator who revokes their sign-ins or rotates their token
removes them. A key registered while its owner was signed in with a token that expires carries
that expiry, and after it the proxy refuses the key (`proxy.auth_failed … reason:key-expired`);
one registered with a token that does not expire, through a directory or single sign-on, or
before PAMv2's Phase 14, has no expiry (`expires_at` in the lists). Past sign-in, a key login
is a token login: the same gates, the same per-session MFA, the same recording. A key nobody
registered is not recorded (a client offers every key it holds); a registered key whose owner is
refused is `proxy.auth_failed` with `method:publickey`. `ssh_key.add` and `ssh_key.remove`
record each change.

Every key a client offers counts against `PAM_PROXY_AUTH_RATE_LIMIT`, as every password does,
whether or not it is registered: a public key is not a secret, and the proxy is asked about a
key before the client signs with it. A client that holds many keys should name the right one
(`ssh -i … -o IdentitiesOnly=yes`), or the ones it offers first use up the window.

### In-portal SSH terminal

*Work with Targets* → **11=Open terminal** opens an SSH session to the
target in the browser — the third in-portal session type after RDP and VNC.
It is **the same session an operator gets from `ssh -p 2222
creduser@target pam-host`**: the API server is an SSH client of the session
proxy on the operator's behalf, so every gate (grants, safes, labels,
credential scope, approval, vendor contract, on-call, posture, per-session
MFA), the recording, the live-session list, sharing, suspend, kill and the
idle clock all apply unchanged. Nothing about the browser decides access.

What is new is the door, and its three rules:

- **A terminal token is minted for one target and one use.** `POST
  /api/ssh-token` (`connect`) names the target — and, optionally, the
  `credential_id` to log in as; the target's first credential otherwise —
  and refuses here what the proxy would refuse, so the browser gets a
  reason rather than a closed socket. The token lives **60 seconds**, opens
  **that target only**, is **spent** by the session it opens, and is refused
  as an API key on every route (`reason:terminal-only-token`), exactly as a
  viewer token is: it travels in a WebSocket URL.
- **The proxy accepts it only over loopback.** The only party that can
  present a terminal token to the SSH proxy is the API server on the same
  machine, which has already run the source gates (IP allowlist, device,
  posture) against the browser's real address — at mint and again when the
  WebSocket opened. From anywhere else the token is refused
  (`session.denied reason:terminal-token-off-loopback`). The proxy must be
  reachable on loopback: with `PAM_SSH_ADDR` bound to one non-loopback
  address the terminal is disabled and the log says so.
- **The session is recorded under the operator's address.** The API server
  puts the browser's address in its SSH client-version string, and the
  proxy — only for a terminal token, only over loopback — records it as the
  session's remote, so *Work with active sessions* and the audit trail show
  the operator's machine, not `127.0.0.1`.

If the target requires per-session MFA, the console asks for
the code itself and sends the ticket beside the token as the SSH password —
the proxy spends it at its own gate, as it would from `ssh`. Audited
`ssh.terminal_token`, `terminal.open`, `terminal.end` and, when the proxy
refuses the dial, `terminal.refused`, all carrying the browser's address;
the proxy's own `session.*` rows for the same session carry it too.
**Ctrl+Alt+Q** disconnects. SSH targets only; the terminal renderer is
xterm.js, vendored (see `NOTICE`) and served from the portal itself.

### Host keys pinned on first contact

Unless `PAM_SSH_KNOWN_HOSTS` pins them from a file, PAMv2 now remembers the
SSH host key each target presents the **first** time the proxy reaches it
and checks every later connection against it — WALLIX's "server pubkey
store" with its check modes, and OpenSSH's own trust-on-first-use, applied
per target row:

- **The first contact pins.** `target.hostkey_saved` records the key type
  and SHA256 fingerprint, and the alerter (webhook/syslog/email) receives
  `hostkey.saved`. Compare it with the host's own
  `ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub` if you want the first contact
  verified by hand.
- **A different key refuses the session.** The operator's connection fails
  with `host key mismatch for <target>: presented …, pinned …`, the trail
  records `target.hostkey_mismatch` with both fingerprints under the
  operator's actor, and the alerter receives `hostkey.mismatch`. The pin is
  **never re-learned** from a mismatch: that is the whole point.
- **A re-keyed host is reset on purpose.** *Work with Targets* → **12**
  shows the pin (type, fingerprint, first and last seen, the public key
  line); **F6** resets it, or `DELETE /api/targets/{id}/host-key`. The reset
  is audited with the fingerprint it dropped (`target.hostkey_reset`), and
  the next connection pins the key it sees.
- **`PAM_SSH_HOST_KEY_CHECK=strict`** refuses a target with no pin at all
  (`target.hostkey_unknown`) — seed pins by connecting once under `tofu`,
  or through the API, then switch.
- **`off`** restores the pre-272 trust-any behaviour, with a loud warning.

Scope: the proxied SSH sessions (including those through an endpoint
agent's tunnel — the pin is the endpoint's own sshd key). The management
connections PAMv2 makes itself — password rotation, account discovery,
post-session forensics — keep the known_hosts-or-trust-any rule. RDP cannot
be pinned this way: the Guacamole daemon terminates the RDP TLS and PAMv2
never sees the server certificate (`PAM_GUACD_IGNORE_CERT` governs guacd's
own verification).

## 6. Managing credentials

A **credential** belongs to one target and is what PAMv2 presents there in the
operator's place. What it holds depends on its `secret_type`:

| `secret_type` | What is vaulted | What happens to it |
|---|---|---|
| `password` (the default) | a password | injected into a session; can be revealed, checked out and [rotated](#rotation--reconciliation-credential-lifecycle) |
| `ssh_key` | a PEM private key | injected into an SSH session |
| `ssh_ca` | nothing | a short-lived certificate is signed for each session ([zero standing privilege](#zero-standing-privilege-ephemeral-ssh-certificates)) |
| `db_zsp` | nothing | a database role is created for the session and dropped after it ([zero standing privilege](#zero-standing-privilege-ephemeral-database-roles)) |
| `k8s_token` | a service-account token | sent as the bearer of one brokered call ([Kubernetes](#kubernetes-clusters)) |
| `file` | a file's content | revealed like a secret, up to a size cap ([files](#file-attachment-secrets)) |
| `totp` | a one-time-code seed | never leaves; only the current code does ([codes](#one-time-code-secrets)) |

A stored secret is encrypted under a data key of its own, and that key under
the vault key (§3.1, §8). From there it can go four ways, and each of them is on
the audit trail before the secret is opened, or it does not happen:

```mermaid
flowchart LR
    v[("Vaulted")]
    v -- "a session starts" --> s["Injected just in time<br/>the operator never sees it<br/>audit: session.start"]
    v -- "reveal" --> r["Shown to a person who may see it<br/>audit: credential.reveal"]
    v -- "checkout" --> c["Leased until check-in or expiry<br/>audit: credential.checkout"]
    v -- "schedule, or on demand" --> rot["Rotated on the target,<br/>then vaulted again<br/>audit: credential.rotate"]
    c -- "check-in" --> rot
    s -. "PAM_ROTATE_AFTER_SESSION" .-> rot
    rot --> v
```

Anything else PAMv2 does with a credential against a host (account discovery,
reconciliation, a WinRM command, a Kubernetes operation, a desktop) writes
`credential.use` first, with `op:` saying what for.

```bash
# Vault a credential for a target (secret is encrypted before storage)
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials \
  -d '{"target_id":1,"username":"root","secret":"S3cret-P@ss","secret_type":"password"}'

# List (never returns the secret) · reveal (admin only, audited) · delete
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/credentials?target_id=1"
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/reveal
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/credentials/1
```

`secret_type` is `password`, `ssh_key` (paste the PEM private key as `secret`),
`ssh_ca`/`db_zsp` (Zero Standing Privilege — no stored secret; see the ZSP
subsections below), or `file` (a license key, cert bundle or short document —
see "File-attachment secrets" below). Once the proxy is your normal path,
**`reveal` should be the exception** — prefer brokered sessions so the secret
is never shown.

### File-attachment secrets

`secret_type: "file"` vaults arbitrary file content — a license key, a
certificate bundle, a short document — through the exact same encrypt/reveal
pathway as a password, base64-encoded by the client before it is sent:

```bash
b64=$(base64 -w0 license.key)
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials \
  -d "{\"target_id\":1,\"username\":\"license\",\"secret_type\":\"file\",\"secret\":\"$b64\"}"

curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/reveal \
  | jq -r .secret | base64 -d > license.key
```

- **`PAM_CREDENTIAL_FILE_MAX_KB`** (default `1024`, range 1–10240) caps the
  content at creation — a file over the cap is **refused outright**, never
  truncated, before it is ever encrypted or a row is ever inserted. Unlike
  the SFTP capture cap, there is no "0 = unlimited" here: a credential is
  not general object storage, so this starts bounded by default rather than
  opening unbounded and needing to be dialed back later.
- **No new REST surface.** This is a new *value* for the existing
  `secret_type` field on the existing `POST /api/credentials` — the same
  route every other secret type already uses, listed, revealed and deleted
  the same way.
- **No way to replace a file's content in place yet.** There is no
  update-secret route for any secret type (only `rotate`, which generates a
  fresh random value — meaningless for an uploaded file); replacing a file
  attachment means deleting the credential and creating a new one.

### One-time-code secrets

The password of a cloud root account, a registrar or a vendor portal can live
in the vault; its second factor usually lives on one person's phone. A
`totp` credential holds that second factor's **seed** instead, and hands out
the current code to whoever is authorized — audited, behind the same grants
and approvals as the password.

```bash
# Enrol: paste the seed the site shows under its QR code (spaces and case do
# not matter), or the whole otpauth:// URI the QR code contains
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials \
  -d '{"target_id":4,"username":"root-mfa","secret_type":"totp","secret":"JBSW Y3DP EHPK 3PXP JBSW Y3DP"}'

# Use: the current code, and how long it is good for
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/9/totp
# → {"id":9,"target_id":4,"username":"root-mfa","code":"492039",
#    "valid_until":"2026-12-01T10:15:30Z","seconds_left":17}
```

- **The seed never comes back out.** Reveal, checkout and the application-secrets
  API all refuse a `totp` credential (and no tool an AI agent has hands a secret over) —
  for an administrator and for break-glass alike. Whoever holds a seed can
  mint codes forever; the point of putting it here is that nobody does. Keep
  the site's own recovery codes somewhere else (a `file` credential under
  DoubleLock is a reasonable place), because PAMv2 will not give the seed
  back to re-enrol a phone.
- **Who may ask for a code**: `reveal_secret`, then everything reveal passes —
  a grant on the credential's target, an approved request if the target needs
  one, an in-contract grant for a vendor, a fresh second factor under
  `PAM_SESSION_MFA`. Each code is audited as `credential.totp` (never the
  code itself); a refusal as `credential.totp_denied`.
- **`PAM_REVEAL_DISABLED` does not turn this off.** That setting keeps stored
  secrets from leaving as data, and a code is not the seed. If nobody should
  get codes, do not grant the target.
- **Only the common kind**: SHA-1, six digits, thirty seconds — what nearly
  every site issues. An `otpauth://` URI asking for anything else, or for
  HOTP, is refused when you enrol it, rather than stored to produce codes the
  site will reject.
- **`seconds_left`** is there so a script can wait for the next code instead
  of submitting one with two seconds to live.
- A `totp` credential is attached to a target like any other — that is what
  its grants and approvals hang on — but it is **never used to connect**. The
  same holds for `file` credentials: a session uses only a credential of a kind it
  can log in with.

Console: *Work with Vaulted Credentials* — choose `totp` when adding, and
option **11** shows the code.

### Browser-extension password autofill

A real Manifest V3 extension — `extension/` in the repo root, outside
`internal/`, with its own [setup README](../extension/README.md) — fills a
login form from a credential vaulted in PAMv2. It closes Delinea's Web
Password Filler / BeyondTrust's Workforce Passwords gap by calling the
*existing*, already-audited `POST /api/credentials/{id}/reveal` — the same
route the portal itself uses — rather than opening any new way to get a
secret out of the vault.

**Minting a token.** Anyone holding `reveal_secret` can mint one for
themselves:

```bash
# console menu 30 does this without the curl; the API is here for scripts
curl -H "X-API-Key: $PAM_API_KEY_OR_USER_TOKEN" -X POST http://localhost:8080/api/extension-token
# → {"token":"...", "expires_at":"..."}
```

The token is pasted into the extension's own settings page (toolbar icon →
Settings). It is **not** a general-purpose API key:

- **Refused on every route except reveal.** The token resolves to an
  `ExtensionOnly` principal — structurally similar to an RDP/VNC viewer
  token's `TunnelOnly`, but narrower: where a viewer token is refused
  *everywhere*, an extension token is refused everywhere *except*
  `POST /api/credentials/{id}/reveal`. A copy pulled from the extension's
  local storage cannot list credentials, list targets, connect to
  anything, or mint another token.
- **Inherits the minting user's own access — nothing more.** The token
  carries the same role/capabilities as whoever minted it, so
  `reveal_secret` plus every existing grant, safe membership and approval
  requirement (`gateCredentialAccess`) still applies exactly as it does to
  a normal reveal. Minting one for a user who could never reveal a secret
  is refused up front, not just discovered on first use.
- **`PAM_EXTENSION_TOKEN_TTL_HOURS`** (default `24`, range 1–720) bounds
  how long it stays valid. Unlike an RDP/VNC token (60 seconds, since it
  travels in a WebSocket URL), this one lives in the extension's own
  browser storage across many page loads, so it needs to survive longer —
  but it is still a bearer credential sitting on an endpoint, so it is not
  unbounded either. Once it expires, reveal returns 401 and the user mints
  a new one; there is no renew-in-place.
- **Every reveal is still audited** (`credential.reveal`), with a
  `via:extension` detail marker distinguishing it from a portal/API
  reveal — nothing about the audit trail changes except that one marker.

**What the extension cannot do (v1 scope).** It only reads a vaulted
secret and fills a form — no credential capture, no write-back to PAMv2.
It also has **no way to browse your vault**: there is no route that lists
credentials for an extension-scoped token, so a user manually maps one
hostname to one credential ID in the extension's own settings (which
credential IDs to use come from the portal or `GET /api/credentials`, a
normal admin/reveal-capable action, not something the extension itself
can discover).

**When it fills.** Four things must hold, and the first three are decided by
the extension's background script from what the browser reports about the page,
never by the page: the page's site is one the user mapped; the page was loaded
over **https** (a cleartext site fills only when it was mapped as `http://…` on
purpose); it is the page itself and not a frame inside it; and the button was
clicked by a person (a click the page's own script makes is ignored). Until the
2026-12 review the page-side script named the credential and any click was
answered, so a script on a mapped site could take the password with nobody at
the keyboard (self-audit finding DG). A mapping for an http site made before
that must be entered again with `http://` in front.

> ⚠️ **Not interactively verified against a real browser in this
> environment** — no GUI browser was available to load the unpacked
> extension. Every JS file is syntax-checked, the decisions above are
> tested under node with a stand-in browser
> (`go test ./internal/web -run TestExtension`), `manifest.json` is
> JSON-validated, and the code follows well-established Manifest V3
> password-manager patterns, but treat this the same way as any
> unverified-infrastructure finding elsewhere in this project (see
> [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)): test it against your
> own browser before relying on it.

### Rotation & reconciliation (credential lifecycle)

PAMv2 can change the password **on the target** and re-vault it, so the account's
secret is one only PAMv2 knows — and can prove is current. Rotation and
reconciliation run over the same secure protocols as the proxy: SSH (`chpasswd`,
fed on stdin so the new password never hits a shell command line) and WinRM
(`net user`). The rotating account must be able to set its own password (root /
a sudoer on Linux; a suitably privileged account on Windows).

```bash
# Rotate now: generate a strong secret, set it on the target, re-vault it.
# The new secret is NEVER returned — the proxy injects it just-in-time.
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/rotate
# → {"id":1,"target":"web-01","username":"root","rotated":true,"rotated_at":"..."}

# Reconcile one credential: does the vaulted secret still authenticate?
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/reconcile
# → {"credential_id":1,...,"status":"in_sync"}

# Reconcile and, if the target refused the password, try to reset it (see below)
curl -H "X-API-Key: $PAM_API_KEY" -X POST "http://localhost:8080/api/credentials/1/reconcile?remediate=true"

# Read-only drift scan across every credential (safe to run on a schedule)
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/reconcile
# → {"checked":12,"out_of_sync":1,"unverified":2,"results":[...]}
```

| `status` | What the check found |
|---|---|
| `in_sync` | The target took the vaulted secret |
| `out_of_sync` | The target answered and refused it, or the vault could not open it |
| `unverified` | The check could not be made: the target is off, did not answer in time, is not the host it should be, or does not take this kind of login. Its password may well be right, and `remediate=true` leaves it alone |
| `unsupported` | There is nothing to check, or no way to check it |
| `refused` | PAMv2 did not use the credential, because it could not record that first |

<a id="a-password-changed-on-the-host"></a>
**A password changed on the host: vault the one it has now.** When somebody changed the
password there and not through PAMv2, a reset cannot help. It signs in with the vaulted
password, the one the target has just refused, so `remediate=true` answers `out_of_sync` with
`remediation failed`, and so does a rotation. (The exception is a shared account, which is
reset at its home target if the password still works there.) Give PAMv2 the password the
target has:

```bash
# Try it on the target, vault it, and replace it at once with one only PAMv2 knows
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/secret \
  -d '{"secret":"the password the host has now","rotate":true}'
# → {"id":1,"target":"web-01","username":"root","verified":"yes","rotated":true,"rotated_at":"..."}
```

The credential stays the same one, with its grants, dependents, versions and group. Console:
*Work with Vaulted Credentials* → **13=Set secret**, where the rotation is already chosen for
a target PAMv2 can rotate.

| The target | What happens |
|---|---|
| takes it | It is vaulted: `verified:yes` |
| refuses it | `422`, nothing changes. Nothing overrides this |
| does not answer (`502`), or is one whose logins PAMv2 cannot check: PostgreSQL, SQL Server, RDP, VNC, web (`422`) | Nothing changes, unless you send `"accept_unverified":true`: then it is vaulted as `verified:untested` |

- **Somebody has to know the password.** If nobody does, reset it on the host first.
- **For a `password` or an `ssh_key`**, and not while the credential is DoubleLocked (`409`).
- **Needs `manage_credentials` and everything a rotation needs.** A shared account's password is
  used at every target that holds it, so you must be allowed to reach them all; it is checked at
  its home, or, if it has none, at the target you name.
- **Without `rotate`, a person knows the password** until its next rotation. If the rotation
  fails, what you gave stays vaulted and the answer says why (`rotate_error`).
- **Dependent services** (9=Dependents) get the new password only from a rotation; otherwise the
  answer counts them, `dependents_not_updated`.
- **It can be undone**: the secret it replaced is kept as a version (`"reason":"set"`), even with
  `PAM_SECRET_VERSIONS` off. A rotation that ends meanwhile is not overwritten (`409`).
- **Audited**: `credential.use … op:set-secret` before the target sees a login, then
  `credential.set_secret … verified:yes|untested`, or `credential.set_secret_refused` with the
  reason, which goes to the SIEM as a finding: repeated, it is somebody guessing. The secret is
  in none of them, nor in the answer.

**Recorded first, or not done.** Whenever PAMv2 itself uses a vaulted credential
against a host, it first writes a `credential.use` row that names the
credential, the target, the account and the purpose (`op:rotate`,
`op:reconcile`, `op:winrm` and so on). When that row cannot be written, the
secret is not opened and nothing reaches the target:

| Call | Answer when the audit trail cannot be written |
|---|---|
| `POST /api/credentials/{id}/rotate`, `POST /api/credential-groups/{id}/rotate` | `503`; no target's password is changed, and no dependent host is logged in to |
| `POST /api/credentials/{id}/reconcile`, `GET /api/reconcile` | `200` with `"status":"refused"` for that credential (not counted as `out_of_sync`); the target was not contacted |
| `POST /api/targets/{id}/discover-accounts` | `503`; the credential was not used |
| `POST /api/targets/{id}/winrm`, `POST /api/targets/{id}/kubectl` | `503` "the command was not run" |
| A desktop in the console (RDP, VNC) | `503` "the desktop was not opened" |

`credential.use` is the one row to search for every use of a credential outside
an interactive session: `GET /api/audit` filtered on it and on `credential:<id>`.
A session through the SSH or database gateway is recorded by its own
`session.start`, written before the secret is opened in the same way.

To automate it, enable the background lifecycle worker: it reconciles every
credential on each pass and rotates password credentials older than a max age.

```bash
PAM_ROTATE_INTERVAL_MIN=60       # run hourly
PAM_ROTATE_MAX_AGE_HOURS=168     # rotate secrets older than 7 days (0 = report only)
```

Every action is audited (`credential.rotate`, `credential.reconcile`,
`credential.remediate`; the worker acts as `system-scheduler`). **Password**
credentials rotate over SSH (`chpasswd`) / WinRM (`net user`); **`ssh_key`**
credentials rotate over SSH by generating a fresh keypair and replacing the
account's `authorized_keys` (the old key stops working). AD/LDAPS account
password-change (`unicodePwd`) and identity reconciliation (revoking users the
directory reports as disabled).

**Generated-password policy and reuse history.** A generated
password defaults to 24 characters with at least one lowercase, uppercase,
digit and symbol — configurable, and reuse-prevention is opt-in:

```bash
PAM_PASSWORD_MIN_LENGTH=32       # default 24
PAM_PASSWORD_MIN_LOWER=2         # default 1 (each of the four must be >= 1)
PAM_PASSWORD_MIN_UPPER=2
PAM_PASSWORD_MIN_DIGIT=2
PAM_PASSWORD_MIN_SYMBOL=2
PAM_PASSWORD_HISTORY_COUNT=5     # default 0 (off); refuses to reissue one of
                                  # the last 5 rotated secrets per credential
```

History is tracked as SHA-256 hashes only — never the secrets themselves —
and restart-only, like the length/class minimums above (a domain-wide
complexity policy is an infrequent, deliberate change).

**Undoing a rotation.** A rotation overwrites. That is right when
it worked, and the worst moment for it when it did not: the target was
restored from last night's snapshot, a directory replicated the change to only
some controllers, a device accepted the command and kept its old password. The
vault then holds a secret the account does not have, and the one that still
works is gone. Keep the last few:

```bash
PAM_SECRET_VERSIONS=3            # default 0 (off), at most 20
```

With it, each rotation keeps the secret it replaced — still encrypted,
exactly as it sat in the vault — and prunes to the newest three. Then:

```bash
# What is kept (never the secrets): newest first
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/credentials/3/versions
# → [{"id":41,"replaced_at":"2026-12-01T09:14:02Z","replaced_by":"rotation-worker","reason":"rotate"}, …]

# Put one back
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/3/versions/41/restore
# → {"id":3,"target":"db-01","username":"svc-app","restored_version":41,"verified":"yes"}
```

- **Restore changes the vault, not the target.** It is for when the two
  disagree and the *target* is right. If the target should have the new
  password, rotate again instead.
- **`verified`** is PAMv2 trying the restored secret against the target:
  `yes` it logged in, `no` it did not (the restore is done all the same — you
  may know something the check cannot see), `untested` the target did not
  answer, or there is no verifier for that protocol.
- **A restore can be undone.** What it displaces is kept as a version in turn
  (`"reason":"restore"`), even if the setting has since been turned off.
- **A version is never shown.** Restore it, then reveal the credential in the
  ordinary way, with the grants, approval and audit that carries.
- **A shared account's version** is what every target holding the account injects
  next, so you must be allowed to reach them all.
- Needs `manage_credentials` and everything a rotation of that credential
  needs (its target's grants, an approved request where required). Audited as
  `credential.version_restore … verified:yes|no|untested`.
- **DoubleLock is respected**: a DoubleLocked secret is never kept as a
  version, and nothing is restored onto a DoubleLocked credential (`409`).
- **`-rotate-kek` re-wraps versions** along with everything else.
- **The cost**: each kept version is a secret that once worked, and may still
  work wherever it was reused. Keep a handful — an undo, not an archive.

Console: *Work with Vaulted Credentials* → **12=Previous secrets**.

**Undoing a deletion.** (PAMv2's Phase 37.) If PAMv2 rotated a password, nobody else knows it:
deleting that credential by mistake, or on purpose, locks everybody out of the machine. Keep what
is deleted for a time:

```bash
PAM_DELETED_KEEP_DAYS=30         # default 0 (off: a deletion is final), at most 365
```

With it, a target, credential or shared account an administrator deletes is kept, still sealed,
until a date fixed at that moment. Changing the setting later moves no date already given.

```bash
# What can come back, the latest first (never a secret)
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/deleted
# Bring one back; "name" only for a target or shared account whose own name was taken meanwhile
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/deleted/4/restore -d '{}'
# Remove one for good before its date: one administrator asks, another approves (or refuses)
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/deleted/5/removal \
  -d '{"reason":"the machine was scrapped"}'
curl -H "X-API-Key: $BOB" -X POST http://localhost:8080/api/deleted/5/removal/approve
```

- **Nothing can use it meanwhile.** It is no longer among the targets and credentials, so to every
  door, and to an agent, it does not exist.
- **What comes back**: the same ids and secret; a credential's versions, dependents and double
  lock; a target's settings, labels, pinned host key and credentials, and its safe if there still
  is one.
- **What does not**: grants, access requests, checkouts, an application's or a vendor's grants, a
  credential's place in a credential group, rotation subscriptions and an endpoint agent's key.
  The answer lists the access that was lost (`lost`): give again what is still wanted.
- **A restored target requires a grant**, whatever `PAM_REQUIRE_TARGET_GRANT` says.
- **The secret may be an old one.** The console shows a restored credential as `UNCHECKED` until a
  rotation, or a reconciliation that finds it in sync. If the list says somebody had it checked
  out when it was deleted, rotate it. If the password was changed on the host, vault the one it
  has now.
- **A credential needs its target.** Restore the target first, and a shared account before a
  credential attached to it.
- **Who.** Whoever may delete a thing may restore it. The second administrator of a removal cannot
  be the one who asked, nor the bootstrap or emergency key.
- **Past its date** it is removed within a minute, on record (`deleted.expired`). Turning the
  setting off keeps the dates already given.
- **Never kept**: an OAuth login, which ends at its authorization server, and a create that failed
  half way.
- **The cost**: a deleted secret stays in the database, sealed, until its date. It is not in the
  escrow export.

Console: menu 54, *Work with Deleted Items*.

**Checkout / check-in (exclusive lease).** For accounts a person or app must use
the password directly, check it out: you get the secret exclusively for a lease
(`PAM_CHECKOUT_TTL_MIN`, default 30 min), and on check-in the credential is
**rotated** so the password you saw is dead. Only one holder at a time.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/checkout \
  -d '{"reason":"deploy hotfix"}'
# → {"checkout_id":7,"username":"root","secret":"...","expires_at":"..."}
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/checkin
# → {"returned":true,"rotated":true}          # the seen secret is now invalid
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/checkouts?active=true"
```

**A lease ends when its secret is dead, not before.** If the rotation at check-in
fails for a reason that can pass (the target is unreachable, a dependent service
could not be checked, the audit trail could not be written), the check-in is
refused with `502`, `424` or `503` and **the lease stays open**: nobody else is
handed a password its holder still knows. Check in again once the cause is
fixed. A lease that expires without a check-in is treated the same way: the
background sweep (and any new checkout of that credential) rotates first, and
keeps trying on every pass until a rotation succeeds; until then a checkout of
that credential answers `503`. Each failed attempt is a
`credential.checkin_rotate_failed` row whose `lease:kept-open` says it will be
retried, so repeated rows for one credential are worth an alert: fix what their
`error:` names. Brokered sessions and an audited reveal are not affected.

While a credential's secret is being rotated for a lease (at check-in, or for a
lease that expired), a checkout or check-in of the same credential answers `503`
with `Retry-After`: it would otherwise be handed a secret that is about to
change. Ask again a moment later. The same answer is given when two other
checkouts or check-ins are already running on that replica: each holds a
database connection while it rotates, and the limit keeps them from taking
them all.

```mermaid
stateDiagram-v2
    [*] --> Leased: checkout, audited before the secret is handed over
    Leased --> Leased: extend, up to the ceiling
    Leased --> Rotating: check-in, or the lease expires
    Rotating --> Returned: the secret is rotated
    Rotating --> Leased: rotation failed, so the lease stays open and is retried
    Returned --> [*]
```

The one lease that closes without a rotation belongs to a credential nothing can
rotate (no rotator for its protocol, or a kind of secret rotation does not
cover). Retrying could never succeed, so the check-in returns `200` with
`"rotated":false` and a warning, and the row says `lease:closed`.

**Extending a lease.** Still working when the TTL is about to run
out? Only the holder (or an admin) may extend, and only up to a configured
ceiling on the lease's *total* duration from check-out
(`PAM_CHECKOUT_MAX_EXTEND_MIN`, default 240 minutes) — extension prolongs a
lease already granted, it does not re-grant one, and it cannot turn "leased"
into "standing":

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/1/checkout/extend \
  -d '{"minutes":30}'
# → {"checkout_id":7,"credential_id":1,"expires_at":"..."}
```

**Discovery.** Probe hosts for reachable management ports and optionally onboard
them (reachability only — no credentials are tried):

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/discovery/scan \
  -d '{"hosts":["10.0.0.5","10.0.0.6"],"ports":[22,3389,5986],"create":true}'
# → {"candidates":[{"host":"10.0.0.5","port":22,"protocol":"ssh",...}],"created":[...]}
```

**Authenticated post-login account discovery.** Discovery above only
probes reachability — it never authenticates. This is the authenticated
counterpart: dials an `ssh` or `winrm` target with its *own* first vaulted
credential and runs a fixed, read-only enumeration command (`cat /etc/passwd`
on SSH; `net user` + `net localgroup Administrators` on WinRM), then
cross-references every discovered account name against **every** credential
already vaulted for that target. An account with no matching credential comes
back `"managed":false` — CyberArk DNA-style: a login-capable local or service
account the host has, that PAMv2 is not tracking, rotating or auditing access
to. `manage_targets`, not `connect` — this is a management action, not a
brokered session, so it does not touch the live-session registry or recording
requirements. The command itself still goes through the command-deny policy
(`PAM_COMMAND_DENY_FILE`) like every other discrete command PAMv2 runs:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/1/discover-accounts
# → {"target":"web-01","protocol":"ssh","scanned_at":"...",
#    "accounts":[{"username":"root","privileged":true},{"username":"deploy","privileged":false}],
#    "managed":{"deploy":true},"unmanaged_count":1,"privileged_unmanaged_count":1}
```

The scan logs in with a vaulted credential, so it is recorded
(`credential.use op:discovery`) before the credential is opened and answers
`503` without touching the target when that row cannot be written. A listing cut
short at the output cap comes back with `"partial":true`: treat its account list
as incomplete.

Console: menu 1 (*Work with Targets*), option **9=Discover accounts**
(ssh/winrm targets only) opens a results screen listing every account found,
whether it is privileged, and whether PAMv2 manages it. Scope: SSH and WinRM
only (RDP/VNC/PostgreSQL/SQL Server have no equivalent shell command surface);
Unix privilege detection is UID-based only (root, or a group-membership-aware
follow-on is not attempted in v1); a target needs at least one already-vaulted
credential to authenticate the scan itself.

### Standing SSH keys: what authorized_keys holds

(PAMv2's Phase 28.) PAMv2 rotates the keys it vaults. A line somebody added to an
account's `authorized_keys` by hand is standing access the vault never held. A **key scan**
reads every account's `~/.ssh/authorized_keys` and `authorized_keys2` on an ssh target,
through the target's vaulted login, with one fixed command that only reads, and keeps each
key's fingerprint, type and size, options, comment, account, and whether PAMv2 manages it:

- **managed** `credential:<id>`: the public half of an `ssh_key` credential vaulted on that
  target, **on the account it is vaulted for** (each one opened on record,
  `credential.use op:keyscan-managed`, to read it); the same key on another account is
  unmanaged there;
- **managed** `ssh-ca`: a `cert-authority` line trusting PAMv2's own certificate authority;
- anything else is **unmanaged**, a `cert-authority` line trusting another authority
  included: it lets in whatever that authority signs.

The scan signs in with a password or key credential of the target (an `ssh_ca` credential
holds no secret and is passed over). Each line of a file is read as content only, so a line
in a file cannot pass for the scan's own markers. DSA keys, which OpenSSH no longer accepts
and Go no longer parses, are still read and reported as weak.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/1/scan-ssh-keys   # manage_targets
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/standing-ssh-keys"                # read_audit; ?target_id=1 for one
# → {"scans":[{"target":"db-01","scanned_at":"…","unreadable":["alice /home/alice/.ssh/authorized_keys"],…}],
#    "keys":[{"account":"root","privileged":true,"fingerprint":"SHA256:…","key_type":"ssh-ed25519","bits":256,
#             "from":false,"command":false,"comment":"someone@laptop"}, …],
#    "findings":[{"id":"ssh_key_unmanaged_privileged","severity":"high","subjects":["root@db-01 SHA256:…"],…}]}
export PAM_SSH_KEY_SCAN_INTERVAL_HOURS=24   # optional: scan every ssh target daily, on one replica
```

The findings (console: menu **52**; also in `GET /api/reports/hygiene`, theme `ssh_keys`, and
in the administration MCP's `pam___findings` as `ssh_key_findings`):

| Finding | Severity | What it is |
|---|---|---|
| `ssh_key_unmanaged_privileged` | high | a key PAMv2 does not manage opens a root (uid 0) account |
| `ssh_key_on_many_targets` | medium | one unmanaged key opens more than one target |
| `ssh_key_weak` | high | a DSA key, or RSA under 2048 bits |
| `ssh_key_unrestricted` | medium | an unmanaged key with neither `from=` nor `command=` (for a foreign authority's line, nor `principals=`) |
| `ssh_key_scan_incomplete` | medium | a file or a home the scanning login could not read or enter, or an answer cut short |

What it does not do:

- **It removes nothing by itself.** Taking a key out is your act on the target, or, with
  `PAM_SSH_KEY_REMOVAL`, a removal a second administrator approves (below); the next scan
  records the result. The trail has each scan (`target.ssh_keys_scanned`, with counts) and each
  failure (`target.ssh_keys_scan_failed`). A scan replaces the one before: the keys standing
  now are what it keeps.
- **It reads what the login can read.** Scanning as an unprivileged account leaves other
  accounts' files and closed homes (a `/root` of mode 0700) unknown, and says so: scan with
  root or an account that can read every `~/.ssh`.
- **It follows a link in a home only where it lands safely.** An `authorized_keys` reached
  through a link (the file, its `.ssh` or the home) is resolved first (`readlink -f`), and
  nothing in `/proc`, `/sys` or `/dev` is read: such a file is an unreadable entry that says
  where it points, as is a link the target cannot resolve.
- **It reads the default files only.** An sshd that takes keys from elsewhere
  (`AuthorizedKeysFile`, an `AuthorizedKeysCommand`) is not read there.
- **A fleet's scale is unproven.** It is proven against real OpenSSH targets in CI, not
  against thousands of hosts.
- **No agent scans.** An agent's reach is its grants, and a key on a target is not one.

#### Removing a standing key (four eyes)

(PAMv2's Phase 35.) With `PAM_SSH_KEY_REMOVAL=true`, a key a scan found can be removed from
its file by PAMv2, on one administrator's request and a second one's approval:

```bash
export PAM_SSH_KEY_REMOVAL=true      # off by default: nothing is asked for, approved or changed
# 1. one administrator asks, naming a key of the latest scan and why (manage_targets)
curl -H "X-API-Key: $ALICE" -X POST http://localhost:8080/api/standing-ssh-keys/42/removal \
  -d '{"reason":"a contractor key on root, left behind in March"}'      # → {"id":7,"state":"pending",…}
# 2. another administrator approves, which removes it now and answers what came of it
curl -H "X-API-Key: $BOB" -X POST http://localhost:8080/api/ssh-key-removals/7/approve
# → {"state":"removed","result":"removed 1 line(s) (3) from /root/.ssh/authorized_keys; the scan after finds it gone",…}
curl -H "X-API-Key: $BOB" -X POST http://localhost:8080/api/ssh-key-removals/8/refuse   # or refuse it (the asker withdraws the same way)
curl -H "X-API-Key: $BOB" http://localhost:8080/api/ssh-key-removals                    # every removal, newest first
```

At the console, menu **52**: option `4=Remove` on an unmanaged key asks, with a reason; the
removals asked for are listed below the keys, with `1=Approve` and `4=Refuse`.

- **Four eyes always.** The one who asked never approves, and neither does the bootstrap or the
  emergency key; anyone else with `manage_targets` may, or refuse it. One removal of a key from a file is open at a time.
- **A key PAMv2 manages is not removed here**: a vaulted key on that account, or the line
  trusting PAMv2's own authority, is rotated instead. Whether PAMv2 manages the key is asked of
  the vault again when the removal runs, so a key vaulted after the scan is not removed.
- **Exactly that key, in exactly that file.** The approval reads the file through the target's
  vaulted login (resolving a link as the scan does, never into `/proc`, `/sys` or `/dev`),
  finds every line whose key has the fingerprint, and removes those line numbers only if the
  file is still the one it read: it opens the file once, read-only, and from then on reads and
  writes it only through that open file (`/proc/self/fd`), after checking it is a regular file,
  at the path read, with one link and the same SHA-256. An account that owns its `.ssh` can
  swap the path for a link or a FIFO, but cannot make the removal write anywhere else: a file
  changed or swapped in between is left alone and the removal fails, saying so. The file is
  rewritten in place, so its owner, mode and every other byte stay as they were; a write that
  fails part way keeps the new content in a temporary file on the target and names it. A target
  without `/proc` (not Linux) removes nothing. The same key in another account's file, or on another target, is a
  removal of its own.
- **On record before the file changes.** `ssh_key.removal_requested` (with the reason),
  `ssh_key.removal_approved`, then `ssh_key.removing` naming the path, the line numbers and the
  file's SHA-256 before anything is written (if it cannot be written, nothing is), then
  `ssh_key.removed` or `ssh_key.removal_failed`; a refusal is `ssh_key.removal_refused`. Each
  is alerted. The approval scans the target again, and the result says whether the key is
  gone.
- **The login must be able to write the file**: removing from another account's file needs a
  root login, as reading it does. A removal that went ten minutes without a result (a replica
  stopped mid-way) can be closed as failed by refusing it; scan the target to see the file.
- **No agent removes a key**: no route or tool of the agents' does.

### DoubleLock: a second password held by someone else

Any non-ZSP credential can carry an **additional** password, held by a
named person, required — on top of your normal `reveal_secret` capability —
to reveal or check it out. This is the answer to "what stops one admin
account, alone, from reading every secret in the vault": nothing stops
RBAC from being compromised, but a DoubleLocked secret still needs a
*second, different* person's password even then.

```bash
# credential option 10 on console menu 2 toggles this
# Enable — requires you can already reveal this credential; you supply the
# new password once, here.
curl -H "X-API-Key: $PAM_API_KEY" -X POST \
  http://localhost:8080/api/credentials/7/doublelock \
  -d '{"holder":"alice (break-glass custodian)","password":"a-second-secret"}'

# Reveal/checkout now additionally require the password, as a header:
curl -H "X-API-Key: $PAM_API_KEY" -H "X-DoubleLock-Password: a-second-secret" \
  -X POST http://localhost:8080/api/credentials/7/reveal

# Without it (or with the wrong one), reveal/checkout are refused with a
# distinct "double-locked" error, not the generic decryption-failed one.

# Disable — ALSO requires the password. An admin who does not know it
# cannot turn DoubleLock off any more than they can read the secret through
# it; that is the whole point.
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE \
  http://localhost:8080/api/credentials/7/doublelock -d '{"password":"a-second-secret"}'
```

**Every path that hands the secret out asks.** The one-time code of
a DoubleLocked **TOTP** credential needs the same `X-DoubleLock-Password`
header as reveal. And a DoubleLocked secret is **never delivered to a
program** — not to an application through the application-secrets API, and
no tool an AI agent has hands one over — because a program has no second
password to give, and without that rule an administrator could mint an
application, grant it the credential, and read the secret alone.
Each refusal is `credential.doublelock_denied` with `op:totp`,
`op:agent-reveal` or `op:app-secret`. Use through PAMv2 — a proxied session, an
agent's `ssh_exec` — is unaffected: the secret never leaves the server. If a
program genuinely needs the secret, clear the DoubleLock; that takes the
password, which is the point.

In the console (menu 2), options **5**, **6**, **10** and **11** on a
DoubleLocked credential first ask for the second password on a screen of their
own, with the field masked. Before it the console could not send
the password at all, so none of the four worked on such a credential there.

**The password must be at least 16 characters** (v0.58.1, the 2026-08-26
audit's H-3), and `PAM_DOUBLELOCK_MIN_LENGTH` can raise that floor — never
lower it. A shorter one is refused with `422` and the reason, which is worth
understanding: this password is the *only* key in front of `DoubleLockEnc`, a
copy of the secret that deliberately lives outside the vault KEK, so a
database-only compromise leaves an attacker an offline guess at it, and
length — entropy — is what defeats that, not iteration count. The derivation
is PBKDF2-HMAC-SHA-256 at **600 000 iterations** (the OWASP figure; it was
100 000), with the count stored per record, so a lock set before v0.58.1
still opens at the count it was sealed with; disable and re-enable it to
reseal at the new count. Locks already in place are otherwise untouched —
only *enabling* is gated.

`holder` is a display label (a name, or a comma-separated set) — never the
password itself, and not tied to a real `store.User` row in v1. Connecting
through the proxy is **completely unaffected**: DoubleLock only gates the
two paths that hand plaintext back to a caller (reveal, checkout), never
the JIT-injection a live session uses, so a DoubleLocked credential still
opens sessions normally. **Rotating the credential's secret clears
DoubleLock** — the password to reseal the new secret isn't available to
the rotation worker, so the holder re-enables it afterward if still wanted.
API/curl-only in v1, not yet on the console screens — matching
`ssh_ca`/`db_zsp`'s own precedent of not adding every new credential
concept to the 5250 UI immediately. See
"Rotating the vault key" in §8 for why a KEK rotation (`-rotate-kek`) never
touches a DoubleLocked credential either way.

### Zero Standing Privilege: ephemeral SSH certificates

Instead of storing a password or key for an account, PAMv2 can sign a
**short-lived SSH certificate just-in-time** for each session. The account then
has **no standing secret at all** — the target trusts only the PAMv2 CA, and each
certificate is minted fresh and expires in minutes (the Teleport / CyberArk ZSP
model). Enable it by giving PAMv2 a persistent CA key path:

```bash
PAM_SSH_CA_KEY=/data/pamv1_ssh_ca      # created on first use (0600); keep it persistent
PAM_SSH_CERT_TTL_MIN=2                 # minted certificate validity (default 2 minutes)
```

**1. Install the CA on each target.** Fetch the CA public key and trust it:

```bash
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/ca/ssh
# → {"type":"ssh_ca","public_key":"ssh-ed25519 AAAA... pamv1-ca","fingerprint":"SHA256:...","install_hint":"..."}
```

On the target: write `public_key` to `/etc/ssh/pamv1_ca.pub`, add
`TrustedUserCAKeys /etc/ssh/pamv1_ca.pub` to `sshd_config`, and reload sshd.

**2. Create a Zero Standing Privilege credential** — no secret is stored:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials \
  -d '{"target_id":1,"username":"root","secret_type":"ssh_ca"}'
# note: an ssh_ca credential must NOT carry a secret, and is only valid on ssh targets
```

That also holds the other direction: `PUT /api/targets/{id}` refuses to change a
target's protocol away from `ssh` while it still holds an `ssh_ca` credential
 — delete the credential first if the target is being repurposed.

**3. Connect as usual** — `ssh root@web-01@pam-host`. The proxy mints a
certificate for `root`, valid for a couple of minutes, and authenticates with it;
nothing is ever stored for the account. Each issuance is audited
`session.cert_issued` (serial, principal, validity, key-id — never the key).
Because there is no stored secret, an `ssh_ca` credential is never rotated or
reconciled (reconcile reports it as `unsupported`).

**Where the authority's key lives** (PAMv2's Phase 27). With `PAM_SSH_CA_KEY` the
key is sealed by the vault and opened into the process, where it signs: strong, and
the key still exists in memory. Two providers keep it out of the process altogether:

```bash
# A key made inside a PKCS#11 token (an HSM; SoftHSM for a lab), which never leaves it.
# Needs the pkcs11 build (deploy/docker/Dockerfile.pkcs11).
PAM_SSH_CA_PROVIDER=pkcs11
PAM_SSH_CA_PKCS11_KEY_LABEL=pamv2-ssh-ca      # made at the first start if the token has none
# module, PIN and token: PAM_SSH_CA_PKCS11_MODULE / _PIN / _TOKEN_LABEL,
# or the vault's PAM_KEK_PKCS11_* when those are unset

# Vault's Transit engine signs; the process holds a token and no key.
PAM_SSH_CA_PROVIDER=vault-transit
PAM_SSH_CA_TRANSIT_KEY=pam-ssh-ca              # a Transit key of type ecdsa-p256 or ed25519
# address and token: PAM_SSH_CA_TRANSIT_ADDR / _TOKEN, or the vault's PAM_KEK_TRANSIT_*
```

- **Every signature moves with it**: a session's certificate at the gateway, an
  operator's certificate (`POST /api/ca/ssh/sign`), and the revocation list, which
  names the authority. `GET /api/ca/ssh` publishes the provider's public key.
- **`pkcs11`**: an ECDSA P-256 key, made in the token at the first start (sensitive,
  not extractable, able only to sign), found by its label after that. Replicas that start
  together make one key between them (it is found or made under the store's leader lock), and
  a session the token drops (a restart, a timeout) is opened again at the next signature,
  held to the same key. A key under
  that label the token would let out is refused at start. The token signs; the
  process holds a session and a handle.
- **`vault-transit`**: the key's newest version is read at start and **pinned**: every
  signature is asked of that version and checked against its public key before it is
  used. Rotating the key in Vault therefore does not change, behind the targets' back,
  what they trust; move the authority as below. Vault's token needs `read` on
  `transit/keys/<key>` and `update` on `transit/sign/<key>`, nothing else. A key that is
  `exportable`, allows a plaintext backup, or was imported is refused at start: none never
  left Vault. *Why Transit
  and not Vault's SSH engine:* the SSH engine builds the certificate itself, from its
  own role, serials and extensions; PAMv2's certificates carry its key id (who, and
  where), its serials (the revocation list names them) and the scope a grant gives, so
  Transit signs the certificate PAMv2 builds and it is the same certificate whichever
  provider signs it.
- **Proof-of-possession challenges** for operator certificates are keyed from a
  signature of the authority. An ECDSA key signs differently each time, so with
  `pkcs11`, or `vault-transit` on an ecdsa-p256 key, each replica keys its own
  challenges: use a sticky session for the challenge and the signing request, or an
  ed25519 Transit key, which signs the same way everywhere.
- **The FIPS build** takes both providers: ECDSA P-256 and Ed25519 are approved. An RSA
  key in Transit is refused at start, in every build.
- **The agent broker** does not use this authority: in `pam-server` an agent's
  `ssh_exec` refuses an `ssh_ca` credential at the server's door, as it did.

**Moving an existing authority** to a provider is a rotation of the authority, not an
import: a key that was in a file cannot become a key that never left a token.

1. Start a second deployment (or a one-off run with the new provider set) to make the new
   key, and read its public key from `GET /api/ca/ssh`.
2. Add it to each target's `TrustedUserCAKeys` **beside** the old one (the file takes one
   key per line), and reload sshd.
3. Switch the deployment to the provider: unset `PAM_SSH_CA_KEY`, set
   `PAM_SSH_CA_PROVIDER`, restart.
4. After the longest certificate lifetime you allow (`PAM_SSH_CERT_TTL_MIN`, and the TTL
   you give operators), remove the old key from the targets. Certificates the old
   authority signed are not on the new authority's revocation list: revoke anything you
   need revoked before step 4, or remove the old key sooner.

**Operator certificates for direct access.** The same CA can also sign
an operator's **own** SSH key so they connect **directly** to a target (bypassing
the proxy) with a short-lived, revocable certificate — the Teleport `tsh login`
model. The operator proves they hold the key, then gets a cert scoped to one
principal (capped at `PAM_SSH_OPERATOR_CERT_TTL_MIN`, default 10m):

```bash
# 1. get a proof-of-possession challenge, sign it with your private key
CH=$(curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/ca/ssh/challenge | jq -r .challenge)
SIG=$(printf %s "$CH" | ssh-keygen -Y sign -n pamv2 -f ~/.ssh/id_ed25519 /dev/stdin ...)  # (client tooling)
# 2. exchange it for a certificate scoped to the "svc" account on web-01
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/ca/ssh/sign \
  -d '{"public_key":"ssh-ed25519 AAAA... me","challenge":"'"$CH"'","signature":"<base64>",
       "target":"web-01","principal":"svc","source_address":"10.0.0.0/8","ttl_minutes":10}'
# → {"certificate":"ssh-ed25519-cert-v01@openssh.com AAAA...","serial":"...","valid_before":"..."}
```

The principal must be a **managed account** on the target, and the same connect
authorization as the proxy applies (per-target grants + approval, consuming a
one-time approval). A target that requires a justification issues
a certificate only with one in `X-PAM-Reason`: the certificate is
used off-proxy, where nothing else will ask. Revoke a cert before it expires by serial, and publish the
KRL for your targets' `RevokedKeys`:

```bash
curl -s -H "X-API-Key: $KEY" $PAM/api/ca/ssh/certs                  # issued certs, newest first — the serials to revoke
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/ca/ssh/revoke -d '{"serial":"<serial>"}'
curl -s -H "X-API-Key: $KEY" $PAM/api/ca/ssh/krl -o pamv1-ssh.krl   # install as sshd RevokedKeys
```

Audit: `ssh.cert_issued` / `ssh.cert_denied` (bad proof of possession) /
`ssh.cert_revoked`.

### Zero Standing Privilege: ephemeral database roles

(For **MySQL and MariaDB**, PAMv2's Phase 34, see
[An account per session](#an-account-per-session-zero-standing-privilege-for-mysql): the same
two credentials, and a `template` role the session's account is made with.)

Extends Zero Standing Privilege from SSH to **PostgreSQL**: instead of a stored,
standing database credential, PAMv2 mints a fresh, randomly-named role with a
random password at connect time, connects the operator's session as that
role, and drops it the instant the session ends — no vaulted secret exists
for the connecting identity at all. This needs two credentials on the
target: one real, vaulted **provisioner** credential with enough privilege to
`CREATE ROLE`/`DROP ROLE` (never itself ZSP), and one `db_zsp` credential —
the connect-time slot operators actually use — which stores nothing:

```bash
# 1. The provisioner: a real password credential, flagged as this target's
#    role-provisioning identity. Exactly one per target — a second is
#    refused at connect time, not silently picked.
curl -sX POST https://pam.example/api/credentials -H "X-API-Key: $PAM_API_KEY" \
  -d '{"target_id":1,"username":"pamv1_provisioner","secret":"...","provisioner":true}'

# 2. The db_zsp credential operators actually connect as — no "secret" field.
curl -sX POST https://pam.example/api/credentials -H "X-API-Key: $PAM_API_KEY" \
  -d '{"target_id":1,"username":"zsp","secret_type":"db_zsp"}'
```

```bash
psql "host=pam.example port=5433 user=zsp@appdb dbname=orders"
# Password: <your PAM token>
# → connects as a freshly minted pamv1_zsp_<random> role, dropped on disconnect
```

Provisioning (`CREATE ROLE ... WITH LOGIN PASSWORD ... VALID UNTIL ...`, a
30-minute hard ceiling independent of teardown succeeding) and teardown
(`DROP ROLE`) both run over their own short-lived connection as the
provisioner — the operator's real session dials the target only as the
ephemeral role, never as the provisioner. New audit actions
`db.zsp_provisioned`/`db.zsp_provision_failed`/`db.zsp_teardown`/
`db.zsp_teardown_failed`. Each is what the database answered: the session
starts only after the database has confirmed the role, a `CREATE ROLE` it
refuses (a provisioner without `CREATEROLE`) refuses the session with its
reason in `db.zsp_provision_failed`, and a `DROP ROLE` it refuses (the role
came to own objects) is `db.zsp_teardown_failed`, with the role then living
until its `VALID UNTIL`. Alert on `db.zsp_teardown_failed`. (Before
2026-12-16 a refused statement was recorded as done; see the
[changelog](../CHANGELOG.md).) **SQL Server is not supported** — `internal/tds`
has no client-side response-token reader yet (it only ever parses what a
*client* sends), a genuine follow-on listed among
[PAMv1's open items](history/PAMv1-ROADMAP.md#what-is-left-), which PAMv2's [roadmap](../ROADMAP.md#open-items-carried-over) carries over. **RDP has no ZSP path at all**:
Guacamole's RDP implementation has no certificate/smartcard authentication
parameter for the RDP protocol itself (confirmed against its own
documentation) — a permanent limitation of guacd/FreeRDP, not an
infrastructure gap more hardware would resolve.

### Accounts that share a secret: credential groups

Some accounts hold **one password by design** — the same local administrator on
every node of a cluster, a service account replicated across hosts. Rotated one
at a time they disagree in between, and for good when one rotation fails. Put
them in a group and they rotate together (console: menu **41**):

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credential-groups -d '{"name":"cluster-local-admin"}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credential-groups/1/members -d '{"credential_id":7}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credential-groups/1/rotate
```

- **All or nothing.** Before anything changes: every member is a password
  credential PAMv2 can rotate, none is checked out, each passes
  `PAM_ROTATE_PREVALIDATE` if it is on, and each one's vaulted password still
  logs in (`424` when a target refuses it, to put right first, or does not
  answer). Then the targets change in turn; if one refuses, the ones already
  changed are put back (`502`, `credential.group_rotate_failed rolled_back:N`).
  Only when every target has the new password is it vaulted for each.
- **Any path rotates the group.** Rotating one member — from its own screen,
  at check-in, on the max-age schedule, by reconcile — rotates every member,
  so you must be allowed to reach every member. Each target that requires
  approval is asked for one, once, whichever way you start it and however many
  of the group's accounts it holds, and only after your grants on all of them
  have passed.
- **What stays per member**: each keeps its replaced secret as a version, its
  own reuse history (the new password is outside every member's), and its
  consumers, updated as usual.
- A credential belongs to one group; deleting it removes it from the group,
  and deleting a group leaves its credentials, which rotate alone afterwards.

### One account, many targets: shared accounts

A group keeps many copies of one secret equal. Some accounts are one account:
a **domain account** that signs in to two hundred member servers, whose
password lives at the domain controller. PAMv2's Phase 18 models it once
(console: menu **50**):

```bash
# vaulted once; it lives at target 3, the domain controller
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/shared-accounts \
  -d '{"name":"corp-svc","username":"CORP\\svc","secret":"...","home_target_id":3}'
# attached to each target that accepts it: each attachment is a credential there
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/shared-accounts/1/targets -d '{"target_id":3}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/shared-accounts/1/targets -d '{"target_id":7}'
# rotated once, at its home; every target holding it then injects the new password
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/shared-accounts/1/rotate
```

- **Every door decides it per target.** An attachment is a credential on its
  target, so the gateway, the database proxy, checkout, reveal, the
  application API and the agents' door open it under that target's grants,
  approvals and gates, and record it as that target's. **Holding the account
  at one target opens it at no other**: a grant still names a target.
- **Attaching asks what reaching it asks.** Attaching the account to a target
  opens its secret under that target's grants, so you must be allowed to
  reach it wherever it already is, at every target holding it and at its
  home, as well as to write to the new target; naming a home asks the same of
  that target (`403` otherwise).
- **Rotated once, where it lives.** Rotating an attachment, by any path (its
  own screen, check-in, the max-age schedule, reconcile), runs at the
  account's home and changes the one vaulted password every attachment reads;
  you must be allowed to reach the target you named and the home, and
  `reconcile` asks for the home only with `remediate=true`. An account
  with no home is not rotated by PAMv2 (`422`). The agent broker's own
  rotation refuses an attachment and names this route.
- **What an attachment cannot take**: a DoubleLock of its own (`409`: the
  account changes under it) and a credential group (`409`: the account already
  is one secret). An account is deleted only when no target holds it.
- `password` and `ssh_key` accounts only: the secrets that mean the same on
  many hosts.

**A credential group that is really one account** becomes a shared account
with your consent, and a plan first, as `pam-server -merge-people` merges
people:

```bash
# the plan: changes nothing, says who would be adopted and what stops it
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credential-groups/1/share -d '{"name":"cluster-admin","home_target_id":3}'
# with consent
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credential-groups/1/share -d '{"name":"cluster-admin","home_target_id":3,"confirm":true}'
```

The members must have one username, none may be double-locked, and the home
must be a member's target; confirmed, every member is opened (each recorded
first) and their secrets must agree (`409` otherwise: rotate the group, then
share it). The account is sealed once, each member's row is **adopted**, so it
keeps its id and with it its grants, consumers and versions, and the group is
deleted (`shared_account.share`).

### Dependent accounts: safe service-account rotation

When a service account's password rotates, the **Windows Services, Scheduled
Tasks and IIS App Pools** that log on with it must be updated too — otherwise
rotation breaks production. Declare those consumers and PAMv2 updates each over
WinRM after the rotation:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/3/dependencies \
  -d '{"kind":"windows_service","host":"app-01","name":"MyAppSvc","management_credential_id":7}'
# kinds: windows_service | scheduled_task | iis_apppool ; port defaults to 5985 (WinRM)
```

`GET /api/credentials/3/dependencies` lists a credential's dependents (read
inventory), and `DELETE /api/credentials/3/dependencies/{did}` removes one
(manage credentials).

On the next rotation of credential 3, PAMv2 sets the new password on the target,
re-vaults it, then runs the appropriate WinRM command on each consumer's host
(`sc.exe config` / `schtasks /Change /RP` / `appcmd …processModel.password`) with
the new secret. A propagation failure is audited (`credential.dependency_failed`)
but does **not** fail the rotation — the new secret is already vaulted, so the
fix is to update the stale consumer, not to roll back. "Failure" includes a
command the host ran and refused: `sc.exe config` answering 1060 for a service
that no longer exists is `credential.dependency_failed reason:command-exit
exit:1060`.

**Check the consumers first.** Finding out after the rotation is
finding out too late: the consumer is already holding a dead password, and its
next restart is an outage. Set

```bash
PAM_ROTATE_PREVALIDATE=true      # default false
```

and every rotation — manual, scheduled, after a session, at check-in, from
reconciliation or from an AI agent — first checks each declared consumer while
the **old** secret is still the valid one:

1. the host and the name are usable;
2. command control would not refuse the update (a dry run — it writes no
   `command.blocked` row);
3. the account that will make the change resolves (the management credential,
   if you declared one);
4. a **read-only query** run over WinRM as that account connects, logs on and
   finds the consumer: `sc.exe qc`, `schtasks /Query /TN`, or
   `appcmd list apppool`.

If any consumer fails any step, the rotation is refused with **`424 Failed
Dependency`** and nothing has changed — not the target, not the vault, not the
healthy consumers:

```json
{"error":"rotation pre-validation failed: 1 of 2 dependent(s) not ready, nothing was changed: scheduled_task:\"Nightly\"@\"app-02\" reason:unreachable-or-login-refused"}
```

| Reason | What to fix |
|---|---|
| `unreachable-or-login-refused` | the host is down, WinRM is not listening, or the managing account cannot log on (the transport error is in the server log, not the audit trail) |
| `consumer-not-found exit:<n>` | the service, task or app pool was renamed or removed — correct or delete the dependency |
| `update-blocked-by-command-control` | `PAM_COMMAND_DENY_FILE` matches the update command, or `PAM_COMMAND_ALLOW_FILE` omits it |
| `probe-blocked-by-command-control` | the same, for the read-only query (this one is a real attempt and is audited as `command.blocked`) |
| `management-credential-…` | the declared management credential is missing, holds no password, or cannot be decrypted |
| `winrm-not-configured` · `invalid-host` · `unusable-kind-or-name` | configuration |
| `dependency-list-unavailable` | the store could not be read; the rotation is refused rather than run unchecked |

The refusal is audited once as `credential.rotate_prevalidation_failed`
(`checked:2 failed:1 …`), and a pass as `credential.rotate_prevalidated`. A
refused rotation writes no `credential.rotate_started` and no
`credential.rotate_failed`, because nothing was attempted — alert on the
pre-validation action, not only on the failure one. A scheduled rotation that
keeps being refused leaves the password ageing: that is the cost of the
setting, and the reason to fix or delete a stale dependency rather than leave
it.

Two things it does not promise. It is a check, not a lock — a host can fail
between the query and the update, which is why each consumer is still audited
on its own afterwards. And a consumer **without** a management credential is
queried with the account's *current* password (the new one does not exist yet):
that proves the account can manage the host, not that the host will accept the
next password. Leave it off until `credential.dependency_failed` is quiet; one
stale dependency row would otherwise stop that credential's rotations.

**Which account does the updating.** `management_credential_id` names
the credential PAMv2 **logs into that host as** to make the change. Set it.
Without it, PAMv2 connects as the service account it is rotating, which means
that account needs remote-management and local-administrator rights on the
consumer's host — the opposite of what a service account should hold, and
hardened ones usually cannot log on remotely at all, so propagation fails
exactly where you need it. It also leaves nothing to stand on when you are
rotating *because* the account is broken.

- The credential is decrypted just-in-time, like every other use, and the audit
  records which one was used (`managed_via:credential:7`) — never its secret.
- An id that names no credential is refused **when you declare the dependency**
  (422), not silently at 3am during an unattended rotation.
- **Naming a credential here is a use of it.** PAMv2 will present
  that password to the `host` you give on the same request, so declaring the
  dependency requires the same authorization as revealing the credential:
  the `reveal_secret` capability, a grant on **that credential's own target**,
  an approved access request if that target requires one, and an in-contract
  vendor grant if you are a vendor. A refusal is audited as
  `dependency.create_denied` with the reason. Without this the reference was an
  exfiltration route: `manage_credentials` alone could point any credential in
  the vault at any host.
- The credential must **hold a password** (422 otherwise). An SSH key sent as a
  WinRM password authenticates nothing and hands the whole private key to the
  consumer's host; a zero-standing-privilege (`ssh_ca`) credential holds no
  secret at all. Both are also refused at use time, so a row written straight
  into the database cannot leak one either.
- If you later delete that credential, the update **fails closed**
  (`credential.dependency_failed reason:management-credential-missing`) rather
  than quietly reverting to logging in as the rotated account.
- *Work with Dependent Accounts* in the console shows a **Managed via** column;
  anything reading `this account` in amber is still on the old path.

### Rotation notices: telling what else depends on a secret

(PAMv2's Phase 26.) When a secret rotates PAMv2 updates the consumers you
[declared](#dependent-accounts-safe-service-account-rotation), itself. Anything else that
holds a copy, a pipeline, a configuration system, a job on another team's machine, learns
at its next read, or at its next failure. A **rotation notice** tells it at once: a signed
message to an address you subscribed, saying which credential rotated, when, and what
started it. **Never the secret**, and never any sealed form of it: the receiver comes and
fetches what it is allowed to, by the door it already uses (the
[application-secrets API](#application-secrets-api-tier-4), a checkout).

**Turn it on** by naming the hosts a notice may be sent to. With the list unset the feature
is off: its routes are absent, and nothing is written or sent.

```bash
export PAM_ROTATION_NOTICE_HOSTS=hooks.corp.example,ci.corp.example:8443   # "host" is any port; "host:port" is that port
export PAM_ROTATION_NOTICE_CA=/etc/pam/notice-ca.pem                       # optional: receivers under a private authority
```

**Subscribe an address**, as an administrator (console: menu **51**), to one target or to
every target a [label selector](#target-labels-and-label-rules) matches:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/rotation-subscriptions \
  -d '{"name":"deploy-pipeline","url":"https://hooks.corp.example/pam/rotated","selector":"env=prod"}'
# → {"id":1,"name":"deploy-pipeline","url":"…","selector":"env=prod","secret":"<64 hex, shown once>"}
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/rotation-subscriptions \
  -d '{"name":"db-config","url":"https://hooks.corp.example/pam/db","target_id":7}'
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/rotation-subscriptions      # never the secret
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/rotation-subscriptions/1
```

**What the receiver gets.** A `POST` with a JSON body:

```json
{"type":"credential.rotated","notice_id":41,"credential_id":7,"target_id":3,"target":"db-01",
 "account":"svc-db","rotated_at":"2026-12-16T11:02:07Z","cause":"schedule","attempt":1}
```

and the header `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`, the same
scheme an alert webhook carries (`PAM_ALERT_WEBHOOK_SECRET`). **Verify it**, over the body exactly as
received, with the secret the subscription answered once: a receiver that does not can be
told anything by anyone who can reach it. Answer `2xx` when you have the notice. `notice_id`
is the same on every attempt of one notice, so an attempt you answered and PAMv2 did not
hear is recognised when it comes again. A shared account's notice also names it
(`"shared_account":"cluster-admin"`), and there is one for each target that holds the
account and that a subscription covers.

`cause` is what started the rotation:

| `cause` | The rotation was started by |
|---|---|
| `schedule` | the lifecycle worker: the secret was older than `PAM_ROTATE_MAX_AGE_HOURS` |
| `check-in` | a checkout returned, or its lease expired |
| `session-end` | the end of a session, with `PAM_ROTATE_AFTER_SESSION` |
| `administrator` | `POST /api/credentials/{id}/rotate`, or a shared account's rotation |
| `set-by-hand` | nobody through PAMv2: the password had been changed on the target, and [the one it has was vaulted](#a-password-changed-on-the-host) |
| `reconcile` | a reconciliation that found the target out of step and put it right |
| `credential-group` | its [credential group](#accounts-that-share-a-secret-credential-groups) rotating, whoever asked: every member tells |
| `agent-broker` | the agent broker (its own `POST /agents/api/credentials/{id}/rotate`) |

**What an address must pass before PAMv2 will call it.** The host is one of
`PAM_ROTATION_NOTICE_HOSTS`; the scheme is `https`; the address holds no credentials and no
query string (a token there would stand in the trail: the notice is signed, and the receiver
checks the signature); the
receiver's certificate verifies (the system's authorities, or `PAM_ROTATION_NOTICE_CA`;
there is no switch that turns verification off); and a redirect is not followed. It is
asked when the subscription is made and again before every notice, so taking a host off
the list stops notices to it. An administrator who can subscribe therefore cannot make
PAMv2 call anything you did not name, and a name you listed cannot be answered by a
server that does not hold its certificate.

**Delivery.**

- **A notice is written with the rotation**, in the same database transaction as the new
  secret. If the vault holds the new secret, the notice exists and will be sent, whatever
  happens to the process in between; a restart loses none.
- **One replica sends**, every fifteen seconds, what is due.
- **A receiver that is down delays its notices and never the rotation**, nor another
  receiver's notices: it is tried once a pass, and its other notices due then wait with it.
  A failed attempt is tried again after one minute, then two, four, doubling to an hour at
  most, for a day.
- **In the trail**: `rotation.notice_delivered` (which subscription, notice, credential,
  target, and how many attempts it took) and, a day after the rotation with no delivery,
  `rotation.notice_gave_up`, with an alert of the same name. The attempts in between are
  the notice's own record, not rows: `GET /api/rotation-notices` (and menu 51) lists each
  notice with its attempts, its next attempt, its last error and what became of it.
- Removing a subscription removes the notices still owed to it.

**What it does not do.** It does not tell of a secret put back from a kept version
(`POST /api/credentials/{id}/versions/{vid}/restore`): the account's password did not
change then, the vault's copy did. It does not tell of an OAuth login's refresh token,
which changes at every use. And an agent cannot subscribe, and is told nothing: these are
a person's routes, and no tool of the agent broker reads them.

## 7. Managing users & roles

Everybody who uses PAMv2 arrives as a **principal**: a name, one or more roles,
and the capabilities those roles add up to. This section has five parts: who
exists (7.1), how they sign in (7.2), what they may reach (7.3), when somebody
else has to agree (7.4), and the identities that are not a person at a keyboard
(7.5).

```mermaid
flowchart LR
    subgraph prove["Proving who you are"]
        k["A key<br/>a user's token · the bootstrap key ·<br/>the emergency key"]
        p["A password<br/>the directory, then Entra ID,<br/>then RADIUS"]
        s["Single sign-on<br/>OIDC · SAML 2.0"]
    end
    p --> f["Second factor, when enrolled or required<br/>TOTP · WebAuthn · RADIUS"]
    f --> t["A session token"]
    s -- "the provider owns the second factor" --> t
    k --> pr
    t --> pr["Principal<br/>a name and its roles"]
    pr --> caps["Capabilities<br/>the union of the roles,<br/>or a custom profile"]
    caps --> q["Every API route and every session door asks:<br/>may this principal do this?"]
```

The name is the person: grants, four-eyes, locks and the audit trail are keyed
by it, so read [what a name may be](#5-managing-targets) and, for single
sign-on, [who names the user](#oidc-single-sign-on-recommended-for-entra).

Only `admin` may manage users. Creating a user returns the access token **once** —
store it immediately; it cannot be retrieved again (only its hash is kept).

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
  -d '{"username":"alice","role":"user"}'
# → {"id":1,"username":"alice","role":"user","token":"pamt_…"}

curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/users          # list (no tokens)
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/users/1
```

**Revoking active logins.** Deleting a user removes their local token, but
directory (AD/SSO/OIDC) logins create short-lived *login sessions*, not user
rows — so disabling someone upstream leaves their session valid until it expires.
List and force-revoke those (admin / `CapManageUsers`):

```bash
# See who is currently logged in (never shows token hashes)
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/login-sessions

# Force-invalidate every active login session for a user (e.g. a compromised or
# deprovisioned account) — takes effect immediately, not at TTL expiry
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/login-sessions/revoke \
  -d '{"username":"bob"}'
# → {"username":"bob","revoked":2,"killed":0,"remembered_forgotten":1,"tokens_revoked":1,"ssh_keys_removed":1}
```

It cuts the person off entirely: their live sessions through the gateway are ended, the browsers
remembered for their second factor are forgotten, and the credentials they made for themselves
are removed, each on record (`token.revoke`, `ssh_key.remove`, with `reason:login-revoked`):
their personal tokens and the keys they registered for the SSH proxy. They register a key again
after they sign in again.

**One login, not all of them.** The list shows where each login was
made from — `remote`, the client address as PAMv2 resolved it, and `user_agent`,
what the client called itself — and one login can be ended by its `id`:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/login-sessions/17
# → {"id":17,"username":"bob","revoked":1}        (404 if it is gone or expired)
```

A delegated user-admin — a permission profile with `manage_users` — can end
only the logins of identities whose capabilities it holds itself, on both
routes, as it can lock or delete only those accounts.
Ending an administrator's logins is refused with `403` and
`authz.denied reason:revoke-beyond-caps`. So is ending the sessions of a
username PAMv2 has nothing to judge by — no login and no local account, as for
a directory user who connected straight through the SSH proxy — because the
bulk route also cuts that username's live sessions; a built-in
administrator may.

Use this for the stolen laptop, the browser-extension token or the login from
an address nobody recognises; it is audited `session.revoked user:bob login:17
scope:full`. Unlike the username route it leaves bob's other logins **and his
live target sessions** alone — if the person is the problem rather than the
login, use the username route. Console: *Work with Login Sessions* (menu 25),
option **5**.

People can do this for themselves. Anyone signed in with a portal login sees
their own logins and can end one (`GET` / `DELETE /api/me/login-sessions`,
console menu **38**), which is how a login they did not make gets noticed by
the one person who can tell. It is audited the same way with `by:self`. Two
things to know before relying on the columns: `remote` is only as good as
`PAM_TRUSTED_PROXY_HOPS` (behind an unconfigured reverse proxy every login
shows the proxy's address), and `user_agent` is the client's own claim —
stored as printable ASCII, at most 200 bytes, and proof of nothing. Logins
made before the upgrade show neither.

`POST /api/identity/reconcile` also revokes the login sessions of any directory
user it finds disabled/absent, so a scheduled reconcile deprovisions logins too.

Revocation now also **terminates in-flight target sessions**, not just login
tokens: revoking a user's login (or disabling them in the directory) kills their
live SSH/DB/RDP sessions, and deleting a *user* grant to a target kills that
user's session to that target (sessions to still-authorized targets keep running).
Deleting a *role* grant only affects new connections. In a multi-replica
deployment the kill is broadcast over the store's kill bus, so it cuts
the session on whichever replica hosts it (see the HA notes in
[SECURITY-GAPS.md](SECURITY-GAPS.md)).

### 7.1 People and roles

Who exists, what their role lets them do, and the conditions an account can carry: where it may connect from, on which device, and when.

#### Roles at a glance

| Role | Manage targets/creds/users | Reveal secret | Connect via proxy | Read audit | Approve requests* |
|---|:--:|:--:|:--:|:--:|:--:|
| `admin` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `user` | — | — | ✅ | — | — |
| `auditor` | — | — | — | ✅ | — |
| `approver` | — | — | — | ✅ | ✅ |

`*` the `approver` role wields the 4-eyes access-request approval workflow.

Give the user their token; they use it in the portal Sign On or as the SSH proxy
password (see the [User Guide](USER-GUIDE.md)).

#### Custom permission profiles

Beyond the four built-in roles you can define **named capability sets** and assign
them to users exactly like a role. Manage them under **menu 12 — Work with
permission profiles** (or `POST/GET /api/profiles`, `DELETE /api/profiles/{id}`;
`manage_users`). A profile is a name plus any subset of the capability vocabulary
— `read_inventory`, `manage_targets`, `manage_credentials`, `reveal_secret`,
`connect`, `read_audit`, `manage_users`, `approve`, `call_tool`, and through the API
`unlimited_vault_access` ([personal safes](#personalprivate-safes)) and `manage_agents` (the agent broker's,
which nothing in the server checks; Phase 4 makes it reach the agent broker). A profile name may
not collide with a built-in role. When adding a user, the role/profile picker lists
the built-in roles followed by your custom profiles; the built-in roles are
unchanged, so existing users are unaffected.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/profiles \
  -d '{"name":"ops-readonly","capabilities":["read_inventory","read_audit"]}'
# then assign it:
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
  -d '{"username":"dana","role":"ops-readonly"}'
```

#### Locking an identity and rotating its token

An administrator can stop an identity **now**, and make its token stop **by
itself**:

```bash
# lock: the token and every login session stop resolving at once, live
# sessions are cut, no new login is issued (SSO included), Slack clicks are
# refused. reason is mandatory; until (RFC 3339) lifts the lock by itself.
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/users/7/lock \
  -d '{"reason":"suspected credential theft","until":"2026-09-05T09:00:00Z"}'
curl -X DELETE -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/users/7/lock   # unlock

# rotate: a fresh token, shown once; the old one dies at that instant and
# everything it authenticated is cut, and so is what it could make: the
# person's personal tokens and their keys for the SSH proxy. token_ttl_hours
# is optional.
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/users/7/token \
  -d '{"token_ttl_hours":168}'
```

`POST /api/users` also takes `token_ttl_hours`; without it the deployment's
`PAM_USER_TOKEN_TTL_HOURS` applies (0 = never, which is what every token
minted by a release older than token expiry has). An expired token is refused like an unknown
one, and the user row — role, grants, Slack link, history — is untouched:
rotate it rather than delete and re-create. You cannot lock the identity you
are calling with, and **you cannot rotate the token of an identity whose
capabilities you do not hold**: rotation returns a working token
for that identity, so it takes the same escalation guard as creating or
promoting a user — without it a delegated user-admin, a custom profile
carrying `manage_users`, could mint itself an administrator's token. Refused
403, audited `authz.denied reason:rotate-beyond-caps`, and the target
identity's existing token keeps working. The same rule covers every other
write on an existing identity: updating it, locking it,
unlocking it and deleting it each need the caller to hold every capability
that identity holds, refused 403 and audited `authz.denied
reason:update-beyond-caps` (or `lock-`, `unlock-`, `delete-`). A built-in
administrator is never refused. Audited `user.lock` / `user.unlock` / `user.token_rotate`,
with the `session.revoked` cascade (`reason:locked` / `token-rotated`); a
locked identity's login attempt is `login.failed reason:locked`. In the
console: *Work with Users* → **6=Lock**, **7=Unlock**, **8=Rotate token**,
with *Lock* and *Token* columns.

#### Tokens a person makes for themselves

(PAMv2's Phase 11.) A person with a local user row makes, lists and revokes their own API
tokens: menu 44 of the console (menu 17 of the agent broker's), or the API:

```bash
curl -s -H "X-API-Key: $MY_KEY" -X POST https://pam.example/api/me/tokens \
  -d '{"name":"ci-runner","expires_in_days":30}'     # → {"token":"pamt_…", …}, shown once
curl -s -H "X-API-Key: $MY_KEY" https://pam.example/api/me/tokens
curl -s -H "X-API-Key: $MY_KEY" -X DELETE https://pam.example/api/me/tokens/7
```

A personal token acts as its owner, with exactly their rights, IP allowlist and device binding,
at the server's doors and the agent broker's. It always expires, at most
`PAM_PERSONAL_TOKEN_MAX_DAYS` days after it was made (default 90), and it stops at once when
its owner is deleted, deactivated or locked. An administrator who revokes its owner's sign-ins or
rotates their token removes it. Made with a token that expires, it ends no later than that token
(`token.create … capped_by:token`, PAMv2's Phase 14): a person whose own token stops in a day
cannot make one that lasts longer. A person signed in through a directory or single sign-on is
not held to the expiry of a row's token they never used. It cannot make or manage another token, so a leaked
one cannot outlive itself; nor can the bootstrap or break-glass key make one. An administrator
(`manage_users`) sees everyone's and revokes any: menu 45, `GET /api/tokens`,
`DELETE /api/tokens/{id}`. `token.create` is written before the token is handed over and
`token.revoke` after a revocation.

**Recognising a leaked token.** Every bearer PAMv2 mints says what it is: a person's token or an
application key begins `pamt_`, an agent key `pama_`, a delegation `pamd_`.
[deploy/secret-scanning/gitleaks.toml](../deploy/secret-scanning/gitleaks.toml) holds a rule for
each, for gitleaks or any scanner that takes a regular expression.

#### SCIM 2.0 user provisioning

`POST /api/identity/reconcile` is **pull**: PAMv2 asks your directory who's
still enabled, on your schedule. SCIM is the **push** complement — your IdP
tells PAMv2 the moment a user is created, renamed, or deprovisioned, without
waiting for the next reconcile. Both mechanisms can run side by side.

**Turn it on.** Set `PAM_SCIM_ENABLED=true` (default off — this is a new
bearer-key surface most deployments have no IdP to speak it, so it stays
opt-in like `PAM_APP_SECRETS_ENABLED`). Then mint a SCIM client key
(`manage_users`, the token is shown once):

```bash
# console menu 29 mints, lists and revokes these
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/v1/scim-keys \
  -d '{"name":"okta","owner":"identity-team"}'
# → {"id":1,"name":"okta","owner":"identity-team","token":"pamt_…"}
```

Give the token to your IdP's SCIM connector as an **OAuth Bearer Token**
(the auth scheme `GET /scim/v2/ServiceProviderConfig` advertises), and point
it at `https://your-pamv1-host/scim/v2` as the base URL — most IdPs append
`/Users` themselves. Revoke with `DELETE /v1/scim-keys/{id}`, the same as
revoking an app key.

**What a SCIM key can and cannot do.** It authenticates outside PAMv2's
normal RBAC entirely — it is not an `admin`/`user`/`auditor`/`approver`
principal and holds none of their capabilities, only the ability to
create/read/update/deactivate the user roster over `/scim/v2/Users` (and,
when it was made for them, groups: see [SCIM groups](#scim-groups) below). Every
user it provisions gets the fixed, least-privileged built-in `user` role;
there is no way for a SCIM payload to request `admin` or any other role —
promote a SCIM-provisioned user the normal way afterward
(`PUT /api/users/{id}`) if they need more.

**Deactivation actually cuts access.** `PATCH .../active:false` (or
`DELETE`, which does the same thing — see below) immediately blocks that
user's own local PAMv2 token: their next authenticated call gets a plain
401, exactly like an unknown token, not just a cosmetic flag flip — **and,
since v0.58.2, every session that user already held** (a browser-extension
token, a viewer token) is revoked and their live proxied sessions killed,
audited as `session.revoked reason:deactivated`. Until then those sessions
ran on until they expired. `DELETE /api/users/{id}` and a role change do the
same (`reason:user-deleted` / `reason:role-changed`). Directory
(AD/SSO/OIDC) logins are unaffected by this switch — govern those the way
you already do, with `POST /api/identity/reconcile` or upstream directory
disablement. Reactivating (`active:true`) restores access on the **same**
token — nothing is ever re-minted, so there's nothing new to hand back to
the user.

`DELETE /scim/v2/Users/{id}` is a **soft** delete — it sets `active:false`
exactly like a PATCH, never removing the row. This is deliberately
different from `DELETE /api/users/{id}`, which still hard-deletes: SCIM's
whole provisioning model expects a deprovisioned identity to be
reactivatable later, which a hard delete would foreclose.

**A SCIM-provisioned user's local PAMv2 token is never handed back over
SCIM.** One is minted internally (every user row needs one), but SCIM's
schema has no field for a bearer secret, and the realistic expectation is
that this user signs in through the same IdP doing the provisioning
(AD/Entra/OIDC), not a standalone PAMv2 credential. If you specifically need
one, mint it the normal way instead: delete and re-create the user via
`POST /api/users`.

**Idempotent provisioning.** Before creating a user, a well-behaved IdP
checks whether one already exists — `GET /scim/v2/Users?filter=userName eq
"alice"` (or `externalId`) — and PAMv2 answers with an empty result set
(`totalResults:0`), not an error, when there's no match. This is the one
filter shape this server understands; it does not implement SCIM's full
filter grammar.

> ⚠️ **Not interactively verified against a real IdP in this environment**
> (no Okta/Azure AD/OneLogin account available). The wire behavior — both
> RFC 7644's standard `PATCH` shape and Azure AD's documented "no path,
> attributes directly in `value`" variant — is implemented and tested
> against a hand-rolled fake, per [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).
> Test your own IdP's connector against a non-production PAMv2 instance
> before relying on it.

#### SCIM groups

(PAMv2's Phase 23.) Your provider can also push **groups and their members**. A membership it
pushes is a group on the person's row, the same list a grant, a safe membership or a rule to a
[group](#groups-as-grant-subjects) reads, and the one a policy rule's `approvers:` admits. So
"the DBAs reach the databases" is one grant to `dbas`, and the provider says who the DBAs are:
somebody it adds reaches those targets at their next request, with the token or the sign-in
they already hold and no grant written for them, and somebody it removes loses them at their
next request.

**A key manages groups only when it was made for that.** Mint one as an administrator:

```bash
# console menu 29: "Manage groups . . : Y"
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/v1/scim-keys \
  -d '{"name":"entra-groups","owner":"identity-team","manage_groups":true}'
```

Every key minted before, and every key minted without `manage_groups`, manages the roster as
it did and is answered `403` at `/scim/v2/Groups` (recorded as `authz.denied
reason:scim-key-not-for-groups`). `GET /scim/v2/ResourceTypes` tells each key what it
provisions: `User`, and `Group` only for a key made for groups. A deployment whose keys manage
no groups decides every connection as before.

Think about what this key is before you mint one. It decides who is in **any** group, for
every unprivileged person: who reaches what a grant to that group gives, and who may approve
an agent's call under a rule whose `approvers:` names it. That is why only an administrator
mints it; somebody who holds `manage_users` without being an administrator can mint a roster
key and not this one.

**What the provider sends.** `/scim/v2/Groups` takes the requests Entra ID and Okta document:

| Request | What it does |
|---|---|
| `GET /scim/v2/Groups?filter=displayName eq "DBAs"` | finds a group by name (in any capitals) or by `externalId`; an empty list when there is none. `excludedAttributes=members` leaves the members out |
| `POST /scim/v2/Groups` | creates a group, with members if the request lists them. `409` when a group of that name exists |
| `GET /scim/v2/Groups/{id}` | the group and the members the key manages |
| `PATCH /scim/v2/Groups/{id}` | adds and removes members: `{"op":"add","path":"members","value":[{"value":"12"}]}`, `{"op":"remove","path":"members[value eq \"12\"]"}`, Entra ID's removal by value under `members`, and `{"op":"remove","path":"members"}` for all of them. Answers `204` |
| `PUT /scim/v2/Groups/{id}` | replaces the members with the ones listed |
| `DELETE /scim/v2/Groups/{id}` | takes the group from its members' rows and removes it. A grant that names it stays, and gives nothing until somebody is in a group of that name again |

A member's `value` is the `id` PAMv2 gave that person on `/scim/v2/Users`.

**What it holds to.**

- **The group is its name.** The name is the `displayName` lower-cased, as every group is
  since Phase 16, and it is what a grant names, so it does not change: a request that renames
  a group is refused (`400`, `mutability`). Delete the group and create the new one, and move
  the grants. Changing only its capitals is accepted. A name already on people's rows is that
  group: those people are its members from the start.
- **A group gives no role.** A group named as a role (`admin`, `user`, `auditor`, `approver`,
  `agent`) or as a custom profile is refused, and nothing here reads the role maps
  (`PAM_OIDC_ROLE_*` and the others) or changes a person's role. Roles stay with the role map
  and with `PUT /api/users/{id}`.
- **It cannot touch a privileged person.** As on `/scim/v2/Users`, a person whose role or
  profile is an administrator's, or carries `manage_users` or `unlimited_vault_access`, is not
  the key's, and here neither is a person a live sign-in of theirs makes one (a directory's role
  map gives it at sign-in, and the row does not record it); a person whose role changes while a
  request is made is refused with `409`, to be judged again: it cannot add or remove one, and does not list one. A request that names one is
  refused whole (`400`, `invalidValue`) and changes nobody. Their groups are an
  administrator's to set (below). If your provider's group holds one of your PAMv2
  administrators, exclude them from what the provider pushes: an administrator already
  reaches every target and may decide every approval.
- **A group never holds an agent.** A member is a person. An agent is granted by name or by
  the agent role, as before.
- **A request is all or nothing.** It is read whole before anything is written, so one member
  the key may not touch means no member was added.
- **Two updates at once both hold.** A person's groups change while their row is held, so
  changes sent together are all there afterwards.

**A path it does not read is refused.** A PATCH operation whose path is not `members`,
`members[value eq "<id>"]`, `displayName` or `externalId` (an unquoted id, a filter with
`or`, `members[display eq …]`) is answered `400`, `invalidPath`, and changes nothing: a
removal skipped in silence would leave the person in the group while the provider believes
them out.

**What is on record.** `scim.group_create`, `scim.group_update` and `scim.group_delete` for the
group, and one `user.groups_changed` for each person a request added or removed, with the key
as its actor (`scim:<name>`): `user:dana added:"dbas" groups:"dbas;staff"`.

> ⚠️ **Not run against a real provider's tenant.** The requests above are the ones Entra ID's
> and Okta's SCIM references document, tested here as written. Try your own connector against
> a non-production PAMv2 before relying on it ([EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)).

#### Changing a person's groups by hand

(PAMv2's Phase 23.) An administrator sets the groups on a person's row, whether or not a
provider pushes any:

```bash
# console: menu 11, option 9=Groups; the agents' console: Users, 9=Groups
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/users/7/groups \
  -d '{"groups":["dbas","night shift"]}'
```

The list **replaces** the row's (`[]` takes every group away; leaving `groups` out is refused,
so a client that does not know the field cannot clear it). Names follow the rules of a grant's
group (512 bytes at most, no colon, stored lower-case) and may not be a role's or a profile's.
Somebody who holds `manage_users` without being an administrator may give and take only the
groups they are in themselves, and only for a person whose capabilities they hold, as when
they create one, and never on their own row: a group the directory gives them only at
sign-in, written there, would outlive the directory's word. A row in the non-human role
holds no group. Every change is
`user.groups_changed`, with what was added, what was removed and what is left.

The agents' console has the same route for the people it provisions (administrators,
approvers and auditors): `PUT /agents/api/users/{id}/groups`. In `pam-server` it goes through
the server's own change, so it is recorded once and ends what it takes out of reach (an
administrator's reach depends on groups too: a deny rule, a personal safe). Somebody who
connects to targets is changed in the server's console, because there a group is reach.

**When somebody leaves a group**, by a provider's request or an administrator's:

- The group leaves their row, **what their last sign-in asserted, and the sign-ins they have
  open** (the tokens made from them too: the browser extension's, a desktop viewer's). So it
  ends at their next request at every door: the console and the API, the SSH gateway and the
  database proxies, checkout and reveal, a signed certificate, an approval. If their provider
  still asserts the group in its claim, it counts again at their **next sign-in**: take them
  out at the provider, which is what SCIM does.
- **A session already open** through a target they no longer reach is ended, on every replica
  (`session.killed user:… targets:N killed_here:N reason:groups-changed`). A session through a
  target they still reach some other way stays. The same holds the other way round: joining a
  group that a deny rule names ends the sessions that rule now closes.
- **What had already left is not recalled.** A secret they checked out stays out until its
  check-in or its expiry, when it rotates; a secret they revealed was seen; a certificate
  already signed lives to its own expiry unless you revoke it.

#### The agents a person answers for

(PAMv2's Phase 36, with the agent broker on.) Before a person leaves, or when one of their keys
is in doubt: which AI agents do they answer for, and which acted in their name?

```bash
# console: Work with Users, option 10=Their agents (whoever may read the audit trail)
curl -H "X-API-Key: $KEY" "http://localhost:8080/agents/api/users/7/agents?since=2026-12-01T00:00:00Z"
```

It answers the agents they own, with each one's state, calls and expiry, and the agents that
acted for them in the period, with the delegations those calls went through. It says whether the
person can act now: an agent whose owner cannot is refused at the door. The read is recorded as
`agent.lineage_read`. One agent's whole lineage is in the agent broker's
[manual, §6.19](AGENT-BROKER-MANUAL.md#619-one-agent-read-whole-its-lineage).

#### CIDR/network source-address allowlist

Restrict a local user (bearer-token) principal to connecting only from chosen
networks — set at creation or update time as a comma-separated list of CIDR
blocks. Empty (the default) means unrestricted. It's enforced everywhere that
principal authenticates: every REST call — including the authenticated-only
routes (`/api/me`, MFA enrollment) and the RDP/VNC viewer tunnel, which ran
no source check until v0.58.2 — every session-proxy connect
(SSH/PostgreSQL/SQL Server), and every **session token** minted for the user
(a browser-extension or viewer token inherits the list; before v0.58.2 it
carried none) — a refusal there fails the *session*, not just the login,
matching the enforcement point CyberArk/Wallix call "network
areas"/`ip_source`.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
  -d '{"username":"alice","role":"user","ip_allowlist":"10.0.0.0/8, 192.168.1.0/24"}'

# Update later — omit ip_allowlist to leave it untouched (e.g. a role-only
# change); send it explicitly, even as "", to change or clear it:
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/users/1 \
  -d '{"role":"user","ip_allowlist":""}'   # clears the restriction
```

Break-glass access is exempt, like every other admission gate — an emergency
login is already loudly audited on its own. Directory (AD/SSO/OIDC) logins
have no backing local-user row to hold a list, so they are unaffected in v1.
If you sit behind a reverse proxy, `PAM_TRUSTED_PROXY_HOPS` must already be
set correctly (§3.6) or the resolved source address will be the proxy's, not
the operator's.

**For the whole deployment.** `PAM_SOURCE_ALLOWLIST` bounds every
caller, not one account: a request or session from outside it is refused
whoever makes it — the bootstrap key included — and on every route, sign-in and
the `/v1` machine APIs too, so a network that may not reach PAMv2 cannot even
try a password. Both lists apply: an account's own allowlist and the
deployment's must each admit the address.

```bash
export PAM_SOURCE_ALLOWLIST=10.0.0.0/8,192.0.2.0/24   # restart to change
```

- **Exempt**: `/healthz` and `/readyz` (a load balancer or kubelet probes from
  wherever it runs), and the break-glass key, which may come from anywhere and
  is audited loudly on its own.
- **Refusals**: `403 this network may not reach PAMv2` on the API, audited
  `access.source_denied` at most once a minute per source address so a scan
  cannot fill the trail; on the proxies, `session.denied` /
  `db.session.denied reason:source-network-not-allowed`.
- **Mind the guests.** People outside your networks reach PAMv2 through
  approval links, session-share QR links and vendor logins. Under this setting
  they cannot, by design; list their networks, or leave it unset and use
  per-user lists.
- A malformed entry stops the server at startup rather than being skipped.
- A self-hosted install can do the same with a firewall; this is for when the
  rule should live with PAMv2 and be audited by it.

#### Device-aware access control

Two independent, opt-in checks close StrongDM's live EDR-posture gate and a
rescoped Teleport device-identity binding — both re-checked on **every**
connect and every authenticated call, not just at login, since either can
change mid-session.

**Live device posture.** Set `PAM_POSTURE_ATTEST_URL` to your EDR/posture
system's webhook (CrowdStrike, Defender, SentinelOne, or anything that
answers HTTP). PAMv2 `POST`s `{"user":"<username>"}` and requires a `2xx` for
the device to be considered healthy; anything else refuses the request. Unset
(the default), no check ever runs. Because this is a live outbound endpoint,
it also joins the `PAM_OT_AIRGAP` conflict list — an air-gapped deployment
that sets it without adding it to `PAM_OT_AIRGAP_ALLOW` is refused at
startup, the same as every other webhook this guide documents.

**Device-identity binding.** Set `PAM_DEVICE_HEADER` to the name of a header
your TLS-terminating reverse proxy injects with the client certificate's
fingerprint (nginx's `$ssl_client_fingerprint`, or your ingress's equivalent)
— **only if that proxy performs real mTLS and strips any client-supplied
copy of the header first**; PAMv2 trusts the value verbatim. Enroll a user's
fingerprint the same way you set their IP allowlist:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
  -d '{"username":"alice","role":"user","device_fingerprint":"AA:BB:CC:..."}'

# Update later — omit device_fingerprint to leave it untouched; send it
# explicitly, even as "", to change or clear it:
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/users/1 \
  -d '{"role":"user","device_fingerprint":""}'   # clears the binding
```

A user with no enrolled fingerprint is unaffected even when
`PAM_DEVICE_HEADER` is set deployment-wide. This check reaches every REST
call (RDP/VNC token minting, WinRM exec, account discovery, and every
`authz`-gated route) but **not** a raw `ssh`/`psql`/`sqlcmd` connection —
the session proxies are wire-protocol listeners with no HTTP layer for a
reverse proxy to inject a header into, a permanent limitation of the
approach, not a missing feature. Posture has no such gap: it covers the
session proxies too.

**Signing in with a client certificate** (PAMv2's Phase 19). A person with a
smart card or a certificate from your CA signs in with it: name the CAs in
`PAM_CLIENT_CA_FILE` (and a CRL in `PAM_CLIENT_CRL_FILE`), and the server's own
TLS listener asks each client for a certificate; it never requires one, and
with no CA named it asks nobody. `POST /api/login/certificate` (no body, or
`{"otp"}`) then signs in the person the certificate names
(`PAM_CLIENT_CERT_NAME`: the common name, the e-mail or the DNS SAN, in the
one spelling). The person must have a row: the certificate confers no role.
It is one more sign-in source, with the same second half: a locked or
deactivated person gets no session, and their IP allowlist and device
binding hold at every request. A person with a confirmed second factor is
asked for it too, unless `PAM_CLIENT_CERT_MFA` says the certificate is the
second factor. The session lasts no longer than the certificate, and is bound
to it: **every request of it presents that certificate again**, checked
against the CA, its expiry and the CRL as the file stands, so a revocation
ends it at the next request (`authz.denied reason:certificate-revoked`). What
such a session makes is bound to the same certificate: an extension, viewer
or watch token, a terminal token, a session-MFA ticket; and it makes no
personal token, which nothing would hold to it (409). The SSH and database
proxies cannot see a certificate and refuse such a session's token, except
the in-portal terminal's own at the SSH proxy's loopback door; sign in with a password or SSO for a brokered session, or use the
in-portal terminal and viewer, which are HTTP and see it. Behind a proxy that
terminates TLS, `PAM_CLIENT_CERT_HEADER` names the header it forwards the
certificate in, read only from a TCP peer that `PAM_CLIENT_CERT_PROXIES` names
(with `PAM_TRUSTED_PROXY_HOPS` above 0); strip any client-supplied copy at that
proxy. A header carries a public certificate and no proof of its key, so from
any other address it would let whoever holds a copy sign in.

Break-glass is exempt from both, like every other admission gate. Neither
check ever applies to an AI agent's tool calls (§7's "AI agents: the agent
broker" below), which reach this server through the agent broker's door.

#### On-call / schedule-aware access gating

An identity's standing access can be gated on whether it is currently on
call — [HashiCorp Boundary's](https://developer.hashicorp.com/boundary/docs/overview/pam)
context-based access control, adapted to PAMv2's webhook-attestation shape.

Set `PAM_ONCALL_ATTEST_URL` to your on-call scheduler's webhook (PagerDuty,
Opsgenie, or an internal roster endpoint — anything that answers HTTP).
PAMv2 `POST`s `{"user":"<username>"}` and requires a `2xx` for the user to
be considered on call; anything else refuses the request. Unset (the
default), no check ever runs. Checked on every connect and every
authenticated call, not just at login, since shift status can change
mid-session — the same shape and same reasoning as live device posture
above. Because this is a live outbound endpoint, it also joins the
`PAM_OT_AIRGAP` conflict list.

**Human operators only.** "On call" describes a person's shift, not something
a non-human identity has, so this check is never put to an AI agent's tool
call. Break-glass is exempt, like every other admission gate.

### 7.2 Signing in

The sources a person can sign in through, and the second factor. A password sign-in tries the directory, then Entra ID, then RADIUS; single sign-on goes to the provider and comes back.

#### Active Directory login (optional)

Instead of (or alongside) local tokens, users can sign in with their **AD
username + password**. Set `PAM_LDAP_URL` (use **LDAPS**) and map AD groups to
the four roles:

```bash
PAM_LDAP_URL=ldaps://dc.example.com:636
PAM_LDAP_BIND_DN=CN=svc-pam,OU=Service,DC=example,DC=com
PAM_LDAP_BIND_PASSWORD=…            # service account for user search
PAM_LDAP_BASE_DN=DC=example,DC=com
PAM_LDAP_USER_FILTER=(sAMAccountName=%s)
PAM_LDAP_GROUP_ADMIN=CN=PAM-Admins,OU=Groups,DC=example,DC=com
PAM_LDAP_GROUP_USER=CN=PAM-Users,OU=Groups,DC=example,DC=com
PAM_LDAP_GROUP_AUDITOR=CN=PAM-Auditors,OU=Groups,DC=example,DC=com
PAM_LDAP_GROUP_APPROVER=CN=PAM-Approvers,OU=Groups,DC=example,DC=com
```

`PAM_LDAP_INSECURE_SKIP_VERIFY=true` disables LDAPS certificate verification.
It exists for a lab with a self-signed DC certificate and **must never be set in
production** — it would let anything that can answer on port 636 harvest the
credentials PAMv2 binds with. It is deliberately *not* overridable from the
runtime configuration console (§4.1): turning it on requires a restart with a
changed environment, which is auditable at the deployment layer.

How it works: pam-server binds the service account, finds the user, verifies the
password by binding as them, and derives roles from group membership. A user in
several mapped groups keeps **all** of them and is granted the **union** of their
capabilities (not just the single highest role) — e.g. someone in both PAM-Users
and PAM-Auditors can connect *and* read the audit trail. `POST /api/login` then
returns a **session token** (12h) that works in the portal and the SSH proxy
exactly like a per-user token. A user in no mapped group is rejected. Keep the bootstrap `PAM_API_KEY` and break-glass key as
the local emergency path if AD is unreachable.

**Identity reconciliation.** With LDAP configured, revoke PAMv2 access for users
the directory has **disabled** (AD `userAccountControl`), and surface local-only
accounts:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST "http://localhost:8080/api/identity/reconcile?dry_run=true"
# → {"checked":12,"disabled":1,"dry_run":true,"results":[{"username":"bob","status":"disabled"},…]}
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/identity/reconcile   # actually revoke
```

Disabled directory users are deleted (`user.revoked`); users absent from the
directory are reported `not_in_directory` but **never auto-revoked** (they may be
local service accounts). A directory error never revokes.

#### Microsoft Entra ID (Azure AD) login (optional)

For cloud identities, enable Entra ID login alongside or instead of on-prem AD.
PAMv2 uses the OAuth2 **resource-owner-password** grant against your tenant and
reads the user's **app roles** (or group ids) from the token to derive roles —
several matched app-roles/groups grant the **union** of their capabilities, the
same as on-prem AD.

```bash
PAM_ENTRA_TENANT_ID=<tenant-guid>
PAM_ENTRA_CLIENT_ID=<app-registration-client-id>
PAM_ENTRA_CLIENT_SECRET=<client-secret>
# PAM_ENTRA_SCOPE defaults to "<client-id>/.default"
# PAM_ENTRA_AUTHORITY_HOST=login.microsoftonline.com   # sovereign clouds differ
PAM_ENTRA_ROLE_ADMIN=pam.admin      # app role value (or a group object id)
PAM_ENTRA_ROLE_USER=pam.user
PAM_ENTRA_ROLE_AUDITOR=pam.auditor
PAM_ENTRA_ROLE_APPROVER=pam.approver
```

Setup in Azure: create an **app registration**, define **app roles** (e.g.
`pam.admin`) and assign users/groups to them, add a **client secret**, and enable
the ROPC (password) grant for the app. If both LDAP and Entra are configured,
PAMv2 tries each (chain). **Caveats:** ROPC does not trigger Entra Conditional
Access or IdP-side MFA — layer the server's own TOTP MFA on top; the OIDC auth-code
flow is the production-recommended upgrade (roadmap). Always use HTTPS.

#### OIDC single sign-on (recommended for Entra)

The **Authorization Code + PKCE** flow is the production-grade alternative to
ROPC: the user authenticates *at the IdP* (so its MFA and Conditional Access
apply) and PAMv2 validates the returned ID token's **RS256 signature** against
the IdP's JWKS. Enable it:

```bash
PAM_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0
PAM_OIDC_CLIENT_ID=<app-client-id>
PAM_OIDC_CLIENT_SECRET=<client-secret>
PAM_OIDC_REDIRECT_URL=https://pam.example.com/api/auth/oidc/callback
PAM_OIDC_ROLE_ADMIN=pam.admin   # app role value / group id -> role
PAM_OIDC_ROLE_USER=pam.user
PAM_OIDC_ROLE_AUDITOR=pam.auditor     # optional, same mapping for the other two roles
PAM_OIDC_ROLE_APPROVER=pam.approver
```

Register `PAM_OIDC_REDIRECT_URL` as a redirect URI in the app registration. The
authorize/token/JWKS endpoints are auto-discovered from the issuer — override
them with `PAM_OIDC_AUTH_URL` / `PAM_OIDC_TOKEN_URL` / `PAM_OIDC_JWKS_URL` only
for an IdP without a discovery document. `PAM_OIDC_SCOPES` replaces the requested
scopes (default `openid profile`) when your IdP needs an extra one to emit the
role or group claim. Users click
**Single sign-on** on the portal (or hit `/api/auth/oidc/start`); after the IdP,
the callback issues a PAMv2 session and returns to the portal. Note: the server's own
TOTP is not layered on OIDC (the IdP owns MFA there). The OIDC login state is
held in a shared store, so the callback can land on any replica in HA.

**Who a single sign-on user is.** PAMv2 names an OIDC user by the ID token's
`preferred_username`, and by its `sub` only when that claim is absent; a SAML
user by `PAM_SAML_NAME_ATTR` when set, else the assertion's NameID. That name
*is* the person here: grants and safe memberships to a user, four-eyes, locks
and the actor on every audit row are keyed by it, and a local user of the same
name is the same person. So require two things of the provider before you turn
this on:

- **People cannot choose or change that attribute**, at sign-up or later, and a
  departed account's name is not handed to somebody new. OpenID Connect itself
  warns that `preferred_username` need not be unique. Entra's UPN and a
  directory's account name are assigned by an administrator; some providers
  can be set to let users edit their own username, so check that yours is not.
- **Its names cannot collide with your local users' names.** Keep local accounts
  for break-glass-style service use and name them so no directory person could
  share the name.

**An OIDC name belongs to whoever signed in under it first.** PAMv2 remembers
which provider subject (`iss` and `sub`) first signed in under each name, and
refuses anybody else who presents it: the portal shows `SSO FAILED: NAME_TAKEN`
and the trail records `login.failed reason:name-held-by-another-subject`. A
rename at the provider gives the same person a second name; the first stays
theirs. Names are compared ignoring case.

```bash
# Who holds which name (needs manage_users)
curl -s -H "X-API-Key: $PAM_API_KEY" https://pam.example.com/api/sso-subjects
# → [{"id":3,"username":"alice@contoso.com","source":"oidc","issuer":"https://…","subject":"…","first_seen":"…","last_seen":"…"}]

# Release a name: the next subject to sign in under it takes it
curl -s -X DELETE -H "X-API-Key: $PAM_API_KEY" https://pam.example.com/api/sso-subjects/3
```

Release a name when an account was deleted and made again at the provider: to
PAMv2 that is a new subject, and only a person can say it is the same human.
The release is audited (`sso.subject_released`) before it happens. In the
console: main menu **42 — Work with single sign-on names**, option **4** to
release one.

What this does not do: it starts from the first sign-in after you update, so
look at the list once people have signed in; a SAML user has no such pin (a
NameID may be transient by design), so for SAML the two requirements above are
all there is; and the roles a person gets always come from the provider's
groups, whatever their name. Finding DF in the [self-audit](SECURITY-GAPS.md).

#### SAML 2.0 single sign-on (ADFS, Okta, OneLogin, Entra SAML apps)

For an IdP that speaks **SAML 2.0 but not OIDC** — on-prem **AD FS** being the
canonical case — PAMv2 can act as a SAML **Service Provider** (Web Browser SSO
profile, **SP-initiated** flow). The user authenticates *at the IdP*; the IdP
posts a signed `<Response>` back to PAMv2's Assertion Consumer Service (ACS),
PAMv2 verifies the **XML-DSig signature** against the certificate in the IdP's
metadata, checks the audience, destination, issuer, timing and request binding,
maps the group/role attribute to a PAMv2 role and issues a session — the same
landing the OIDC callback uses, so the console needs nothing SAML-specific.
Enable it:

```bash
PAM_SAML_SP_URL=https://pam.example.com                 # the server's PUBLIC base URL (presence enables SAML)
PAM_SAML_IDP_METADATA_URL=https://adfs.corp.example/FederationMetadata/2007-06/FederationMetadata.xml
#   …or, air-gapped / metadata endpoint unreachable from the server:
# PAM_SAML_IDP_METADATA_FILE=/etc/pamv1/idp-metadata.xml
PAM_SAML_ROLE_ADMIN=PAM-Admins                          # group / role attribute VALUE -> role
PAM_SAML_ROLE_USER=PAM-Users
PAM_SAML_ROLE_AUDITOR=PAM-Auditors                      # optional, same mapping for the other two roles
PAM_SAML_ROLE_APPROVER=PAM-Approvers
```

Then register PAMv2 at the IdP by importing its SP metadata from
**`https://pam.example.com/api/auth/saml/metadata`** (ADFS: *Add Relying Party
Trust → Import data about the relying party published online*; Okta/Entra:
upload the metadata file, or enter the values by hand — entity ID
`https://pam.example.com/api/auth/saml/metadata`, ACS URL
`https://pam.example.com/api/auth/saml/acs`, HTTP-POST binding). Configure the
IdP to emit a **group or role claim**: PAMv2 reads, by default, any attribute
named `groups`, `memberOf`, `role`, ADFS's Token-Groups
(`http://schemas.xmlsoap.org/claims/Group`) or Role
(`http://schemas.microsoft.com/ws/2008/06/identity/claims/role`) claim types,
or Entra's SAML `…/claims/groups`; set `PAM_SAML_GROUP_ATTR` (comma-separated
attribute names, matched by `Name` or `FriendlyName`) to be explicit. The
username defaults to the assertion's **NameID**; `PAM_SAML_NAME_ATTR` names an
attribute to use instead (e.g. ADFS's UPN claim
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn`). Users open
**Single sign-on (SAML)** on the sign-on screen (or hit `/api/auth/saml/start`).

Options and boundaries:

- **`PAM_SAML_SP_ENTITY_ID`** overrides the SP entity ID (default: the metadata
  URL, the SAML convention). **`PAM_SAML_SP_KEY_FILE` + `PAM_SAML_SP_CERT_FILE`**
  (an RSA key pair, PEM, set together) make PAMv2 **sign its AuthnRequests**
  (RSA-SHA256, for an IdP configured to require signed requests) and **publish
  the certificate for encryption**, so an IdP that encrypts assertions to the SP
  works; without them the SP still verifies every IdP signature — the pair only
  adds those two SP-side operations.
- The IdP metadata is fetched **once** at startup (and again on every hot-swap
  of a `PAM_SAML_*` setting); that fetch is the SP's **only outbound call** —
  the login itself is browser-mediated (HTTP-Redirect out, HTTP-POST back).
  `PAM_OT_AIRGAP` therefore refuses `PAM_SAML_IDP_METADATA_URL` and expects the
  `_FILE` form. Metadata is not auto-refreshed: when the IdP rotates its signing
  certificate, restart (or re-save the SAML config in the console).
- **SP-initiated only.** An unsolicited (IdP-initiated) `<Response>` is refused:
  it carries no `InResponseTo` to bind to the browser that started the login,
  which is exactly the login-CSRF hole the state cookie closes. Single Logout,
  the artifact binding and IdP-initiated SSO are not implemented.
- The ACS is a **cross-site POST** from the IdP's page, so the state cookie is
  `SameSite=None; Secure` — which browsers only honour over **HTTPS**. Over
  plain HTTP (dev only) the attribute is left unset and the browser's default
  handling applies; every real deployment terminates TLS anyway.
- Like OIDC, a SAML identity has **no local user row**: no per-user IP
  allowlist, no local TOTP/WebAuthn (the IdP owns MFA), and a login whose
  attributes map to **no role is refused** (`no_role`) — there is no default.
- The three `_FILE` settings are **env/IaC-only** (not hot-swappable): a stored
  console override must never be able to point the server at a file on its host.
- **Encrypted assertions** (with an SP key pair): the SP metadata offers
  AES-GCM ahead of AES-CBC, so re-import it at the IdP to get
  authenticated encryption. Key transport must be **RSA-OAEP**; an IdP set to
  RSA-1.5 (`rsa-1_5`) is refused.
- **What an assertion must carry**: an `AuthnStatement`, a
  Subject identifier, and a bearer `SubjectConfirmation` addressed to the ACS
  URL. Every mainstream IdP's login assertion does; an attribute-only
  assertion is not a login and is refused.
- Verification: the SP is proven against a **real in-process SAML IdP** in the
  test suite (signed and encrypted assertions accepted; tampered attributes,
  swapped subjects, stripped signatures, wrong audience/issuer, expired
  conditions and signature-wrapping decoys refused; replay and cross-browser
  posts refused). **Interop with a live ADFS/Okta/Entra tenant is not
  verified in this environment** — see [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).

#### RADIUS login or second factor (optional)

A **RADIUS** server (RFC 2865: FreeRADIUS, Microsoft NPS, a token vendor's
gateway) can be an identity source in one of two ways, chosen by
`PAM_RADIUS_MODE`:

- **`login`** — RADIUS authenticates a username and password itself, behind
  the directory: if LDAP/Entra refuse (or are not configured), the request
  goes to RADIUS. An *Access-Accept* signs the user in with the roles its
  `Class` attributes map to (`PAM_RADIUS_CLASS_ADMIN=…` etc.; several matched
  values grant the union), or `PAM_RADIUS_ROLE` (default `user`) when none
  matches. If the server answers *Access-Challenge* (it wants a one-time
  code), the Sign On screen prompts for it and answers the challenge with the
  server's own state; the password is not sent twice.
- **`second_factor`** — the directory vouches for the password, RADIUS
  vouches for the code: the login needs a one-time code, verified by the
  server. This is how a hardware-token or push-MFA gateway becomes PAMv2's
  second factor. In this mode RADIUS is the one second-factor authority for
  password logins (a local TOTP or security-key enrolment is not consulted
  for them), and a server that cannot be reached **fails closed** — the login
  is refused with 503, never admitted without the factor.

```bash
PAM_RADIUS_ADDR=radius.example.com:1812
PAM_RADIUS_SECRET=<shared secret>
PAM_RADIUS_MODE=login                 # or second_factor
PAM_RADIUS_ROLE=user                  # login mode: role when no Class matches
PAM_RADIUS_CLASS_ADMIN=pam-admins     # login mode: Class attribute value → role
PAM_RADIUS_NAS_ID=pamv1               # NAS-Identifier sent to the server
# PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false   # only for a server that cannot send it; see below
```

**The server must answer with a Message-Authenticator.** A RADIUS answer is
protected by two checks. The Response Authenticator is a plain MD5 with the
shared secret at the end, and since 2024 it is known to be forgeable by anyone
on the network path between PAMv2 and the server (CVE-2024-3596, "Blast-RADIUS"):
a rejected login can be turned into an accepted one, with whatever `Class` the
attacker likes. The Message-Authenticator is an HMAC under the shared secret and
cannot be forged that way. PAMv2 therefore signs every request with one,
verifies the one in every answer, and **refuses an answer that has none**: the
login fails with an error that names this setting, never with a sign-in.

Servers have had the fix since the advisory: FreeRADIUS from 3.2.5
(`require_message_authenticator`), and Windows NPS with the updates of
9 July 2024 or later (Microsoft's KB5040268 describes its settings, which are
off until you turn them on). Whether **your** server puts the attribute in its
answers is something to check before relying on RADIUS sign-in, because this
repository proves the client against an in-process server only. A login that
fails with the error above means the server answered without it. If it cannot
be made to, `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false` accepts unprotected
answers and logs a warning at every start: use it only with the server on a
segment nobody else can reach, and plan to remove it.

**One person, one name** (since Phase 9). Every sign-in source names a person
in one spelling, lower case and without surrounding spaces: a directory, RADIUS
or Entra password, OIDC and SAML single sign-on, and the proxy (which resolves
the person's token to their row). `Rae`, `RAE` and `rae␠` are all the user
`rae`. Everything kept per person is stored in that spelling and found by it: a
user row (whether created by `POST /api/users`, SCIM or the vendor route), a
second factor and its recovery codes, a session, a grant or safe membership
naming a user, a label or restriction rule, a recording collection's member, an
agent's owner. A name typed in capitals anywhere is stored in lower case, so a
person who signs in through a directory and through single sign-on is one
person with one factor and one set of grants.

| | Matched |
|---|---|
| A lock, a deactivation (SCIM `active:false`), a deny rule, a restriction rule | as one name |
| Four-eyes: the requester cannot be the approver, the owner of an agent cannot approve its call, nobody reviews a finding about themselves | as one name |
| A grant or a safe membership (an allow) | as one name: a grant written for `Alice` is stored, and admits, `alice` |

What records who did something keeps the name it was written with: the audit
trail's actors, a request's requester and approver.

No two people can be created whose names differ only in case or surrounding
spaces (`409`), and no name may begin or end with a space (`422`). A database
written before Phase 9 is renamed by migration 0083 when the server starts; if
two rows would become one (two users `Bob` and `bob`, two grants on one target
for them), the server does not start until you choose which spelling's rows
survive, with `pam-server -one-name` (it lists them) and
`pam-server -one-name -keep Bob` ([UPGRADING](../deploy/UPGRADING.md#phase-9-one-name-per-person)).

Every reply is verified under the shared secret (a datagram that fails the
Response Authenticator or carries a wrong Message-Authenticator is ignored, as
if it never arrived), one request is
retransmitted a bounded number of times under the same identifier, and the
client speaks PAP only — the server (or the policy in front of it) must accept
PAP. The SSH proxy is unaffected: it takes tokens, so a RADIUS user obtains one
by logging in first, as with the directory. Audit: `login.challenge` when the
server asks for a code; `login.failed reason:mfa source:radius` for a refused
code; `login.failed reason:radius-unavailable` when the server is down in
second-factor mode. Interop with a real RADIUS server is not verified in this
repository's CI — the client is proven against an in-process server.

#### Multi-factor authentication (TOTP)

PAMv2 offers two independent second-factor types, TOTP and
WebAuthn — either one alone satisfies MFA at login; a user is never required
to have both. This section covers TOTP; WebAuthn follows immediately after.

Users can add a second factor ([TOTP](https://en.wikipedia.org/wiki/Time-based_one-time_password),
RFC 6238) that works with Google Authenticator, Microsoft Authenticator, 1Password,
etc. It is **self-service and per-user opt-in**, and applies to the password-login
path. Once enrolled, `POST /api/login` requires the 6-digit code.

```bash
# 1. Enroll (as the signed-in user): returns the secret + otpauth URI, once
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/mfa/enroll
# → {"secret":"…","otpauth_uri":"otpauth://totp/pamv1:alice?…"}
#    add the otpauth URI / secret to your authenticator app

# 2. Confirm with a code from the app
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/mfa/verify -d '{"otp":"123456"}'

# status / disable
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/mfa
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/mfa
```

The TOTP secret is stored **vault-encrypted** and returned only once at enrollment.
The portal Sign On has an *MFA code* field for enrolled users. MFA covers NIS2
Art. 21(2)(j).

**Recovery codes:** `POST /api/mfa/recovery-codes` (as an MFA-enrolled user) issues
10 single-use backup codes, shown once. Enter one in place of your MFA code at
login if you lose your authenticator; each works exactly once.

`GET /api/mfa` also reports `recovery_codes_remaining`, and
console `PAMMFA` shows it — none left in red, one or two in amber. Codes are
single-use and the set is only replaced deliberately, so the count is what tells
somebody to generate a new set before the last one is spent. A value of `-1`
means the count could not be read, which is deliberately not `0`.

**Require MFA for everyone:** set `PAM_MFA_REQUIRED=true`. Then a password login by
a user without confirmed MFA returns an **enrollment-only** session — it can *only*
call the `/api/mfa/*` **and** `/api/webauthn/register/*` endpoints (everything
else, including the SSH proxy, is refused) until the user enrolls and
confirms **either** factor, then logs in again.

#### How long a login lasts, and when the factor is asked again

(PAMv2's Phase 12.) Each is off, or as before, unless set.

| Setting | Default | What it does |
|---|---|---|
| `PAM_LOGIN_TTL_HOURS` | `12` | A portal login's lifetime, 1 to 720 hours |
| `PAM_LOGIN_IDLE_MIN` | `0` (none) | A portal login unused this long (5 to 1440 minutes) is refused; a login in use is never taken for an idle one |
| `PAM_MFA_REMEMBER_MIN` | `0` (ask every time) | Within this window (at most thirty days), a browser that proved a person's second factor is not asked for it again at sign-in. The browser keeps a token the server hands it after a factor; the `login` row says `mfa:remembered`. Break-glass, approvals and per-session tickets always ask |

#### A person who lost their second factor

An administrator (`manage_users`) checks who the person is out of band, then issues a rescue
code: menu 46, or `POST /api/users/{id}/mfa/rescue`. Nobody rescues themselves. The person
types the code at sign-in in place of the factor, within the hour, once: their old TOTP and
WebAuthn factors are removed and the session can only enroll a new one. With
`PAM_MFA_RESCUE_FOUR_EYES=true` the code is not made when it is asked for: a second
administrator, who neither asked nor is rescued, approves it (menu 46, option 5, or
`POST /api/mfa-rescues/{id}/approve`) and is the one shown the code. Every step is recorded and
alerted: `mfa.rescue_issued`, `mfa.rescue_approved`, `mfa.rescue_used`. RADIUS as the second
factor is its own server's to recover.

#### Multi-factor authentication (WebAuthn)

FIDO2/WebAuthn is the second second-factor type: a hardware security key
(YubiKey, etc.) or a platform authenticator (Touch ID, Windows Hello). Like
TOTP it is **self-service and per-user opt-in**. It needs one thing TOTP
doesn't — a Relying Party identity — configured once at startup:

```bash
export PAM_WEBAUTHN_RP_ID=pam.example.com        # the effective domain, no scheme/port
export PAM_WEBAUTHN_RP_ORIGIN=https://pam.example.com  # the fully-qualified origin browsers see
```

Presence enables the feature — the same idiom `PAM_OIDC_ISSUER` uses, no
separate boolean flag — and, unlike OIDC's hot-reloadable config, it is
**restart-only**: re-pointing an RP ID at a different domain is a migration
event, not a routine change `PUT /api/config` should ever touch live. Leave
both unset and every `/api/webauthn/*` route refuses with 503.

```bash
# Register a new authenticator (as the signed-in user) — a two-call ceremony:
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/webauthn/register/begin
# → PublicKeyCredentialCreationOptions JSON — the browser's own
#   navigator.credentials.create() consumes this directly; the console does
#   this step for you (menu 9 → WebAuthn: manage keys → F6)
curl -H "X-API-Key: $PAM_API_KEY" -X POST "http://localhost:8080/api/webauthn/register/finish?name=YubiKey" \
  -d '<the browser's PublicKeyCredential response, verbatim>'

# List / delete your own keys:
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/webauthn/credentials
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE http://localhost:8080/api/webauthn/credentials/3
```

**Login is a different shape than TOTP's, necessarily.** A 6-digit TOTP code
types inline, so `POST /api/login {username, password, otp}` is one request.
WebAuthn cannot work that way — the server has to know *which user* before it
can build a challenge scoped to their credentials, which is an unavoidable
second round trip. So a password-only login for a WebAuthn-enrolled user (with
no confirmed TOTP) returns `{"webauthn_required": true, "token": "..."}`
instead of a full session — that `token` is narrowly scoped
(`MFAPending`, 5-minute TTL) and works for nothing except the two calls below;
using it anywhere else, including `/api/me`, is refused:

```bash
curl -H "X-API-Key: $PENDING_TOKEN" -X POST http://localhost:8080/api/webauthn/login/begin
# → PublicKeyCredentialRequestOptions JSON for navigator.credentials.get()
curl -H "X-API-Key: $PENDING_TOKEN" -X POST http://localhost:8080/api/webauthn/login/finish \
  -d '<the browser's assertion response, verbatim>'
# → {"token": "...", "username": "...", "role": "...", "expires_at": "..."} — a
#   real, full session, same shape POST /api/login's success response has
```

The console drives this automatically: enter your username + password and
leave the MFA code blank, and the browser prompts for your key on its own.

A few things worth knowing:

- **A user with confirmed TOTP is checked first, unaffected by any of this**
  — the WebAuthn branch only applies when there is no confirmed TOTP. A user
  is not expected to juggle both; pick one.
- **Credential public keys are not secret** and are stored in the clear —
  knowing one lets nobody forge an assertion, only the authenticator's own
  private key (which never leaves the device) can.
- **A user may register more than one key** (a YubiKey and a phone, say) —
  unlike TOTP, which is one secret per account.
- **Attestation is accepted but not verified against a trust anchor** in v1
  (no FIDO Metadata Service integration) — any WebAuthn-conformant
  authenticator is accepted, same posture as accepting any TOTP app.
- Recovery codes (above) work identically regardless of which factor type
  they're backing up.

#### Per-session MFA

Login MFA proves a factor **once**; after that a token or a login session opens
every session its role allows until it expires. To demand a **fresh second
factor for every session** instead, require it for the whole deployment, for one
target, or for every target in a safe — strictest wins, so neither a target nor a
safe can switch off what the deployment requires:

```bash
export PAM_SESSION_MFA=true    # every target; restart to change
```

Per target or safe it is the **Session MFA** checkbox on *Add/Change Target* and
*Add/Change Safe* (API: `require_session_mfa` on `POST`/`PUT /api/targets` and
`/api/safes` — a `PUT` replaces every editable field, so send the whole object).

**What it covers:** sessions through the SSH proxy (WinRM included), the
PostgreSQL and SQL Server proxies and the RDP/VNC viewer; the WinRM and kubectl
REST endpoints; and the paths that hand over access itself — reveal, checkout and
operator SSH certificates. Break-glass bypasses it, as it bypasses every gate. The
bootstrap `PAM_API_KEY` has no second factor and is refused. An AI agent's
tool calls, the application-secrets API and external share guests are not human
sessions and are unaffected; a share-join attaches to a session that already
passed. The browser extension cannot carry a ticket — its token reaches exactly one
route, so it can never call `POST /api/session-mfa` — so its reveal is refused
on a target that requires one, with reason
`session-mfa-extension-unsupported` and an instruction to reveal in the portal
instead.

**How an operator proves it:**

- **SSH** — the proxy prompts `One-time code:` right after the token (an SSH
  keyboard-interactive step) and accepts a current TOTP code or a recovery code,
  each once. Every answer counts against `PAM_PROXY_AUTH_RATE_LIMIT`, exactly
  like a password guess.
- **Everything else** — a **session-MFA ticket**: `POST /api/session-mfa` with
  `{"target","otp"}`, or `POST /api/session-mfa/webauthn/begin` then
  `/finish?target=` for a security key. A ticket is single-use, lives two
  minutes and is bound to one target; it is the password for `psql` or `sqlcmd`,
  the viewer's token, or the `X-PAM-Session-MFA` header beside the caller's own
  `X-API-Key`. It is spent the moment a gate reads it, burned if shown to another
  target, and refused as an API key everywhere. The console does all of this
  itself, and *Work with Targets* option **10** shows a ticket for a client that
  cannot be prompted.

A user with no confirmed factor cannot open these sessions at all — pair it with
`PAM_MFA_REQUIRED=true` so everyone enrolls. There is no re-prompt window here: every
session that asks for one proves a factor (the sign-in window below never applies to it).

**Audit:** `session.mfa_ticket` (a ticket minted — target, factor, TTL),
`session.mfa_verified` (a gate satisfied — target, factor `totp` / `recovery` /
`ticket`, path), `session.mfa_failed` (a wrong code or ceremony). A refusal is
written under the path's own action — `session.denied`, `db.session.denied`,
`rdp.refused`, `credential.reveal_denied`, `winrm.denied`, … — with
`reason:session-mfa-required`, `session-mfa-ticket-target`,
`session-mfa-ticket-used` or, on the REST paths, `session-mfa-ticket-invalid`.

### 7.3 Who may reach what

A role says what kind of thing a person may do. These say which targets and credentials, for how long, and what they may do once inside.

#### Groups as grant subjects

(PAMv2's Phase 16.) A grant, a safe membership, a label rule (allow or deny) and a restriction rule
can name a **group** of people instead of one person or a role: `"subject_type": "group"`. "The
DBAs reach the databases" is then one grant, and who the DBAs are is the directory's to say.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets/7/grants \
  -d '{"subject_type":"group","subject":"CN=DBAs,OU=Groups,DC=corp,DC=example"}'
```

- **Who is in a group.** A person's groups are the ones on their row and the ones their
  sign-in asserted. The row's are given when the agents' console creates the person
  (`POST /agents/api/users`), pushed by a provider over [SCIM](#scim-groups), or set by an
  administrator ([by hand](#changing-a-persons-groups-by-hand)), since PAMv2's Phase 23. The
  sign-in's are a directory's `memberOf`
  (LDAP and Active Directory), the groups claim of Entra ID, of an OIDC provider or of a SAML
  assertion. A sign-in's groups are kept with its session and read at every use, at every door:
  the console, the API, the SSH and database proxies, the reach and review reports. Each full
  sign-in also records them on the person's row (`signin_groups`, since v0.3.1), so a personal
  token, the row's own token and a registered SSH key, which prove who the person is without a
  sign-in, carry them too: a rule that denies a directory group holds there as well. They are
  replaced at every full sign-in and by `POST /api/identity/reconcile`.
- **One spelling.** A group is stored and compared lower-case without surrounding spaces, as a
  person's name is since Phase 9: `CN=DBAs,OU=Groups,…` and `cn=dbas,ou=groups,…` are one group.
  Name the group as the source asserts it (a full distinguished name for a directory, the name
  or id a provider puts in its claim). A group's name is 512 bytes at most and holds no colon.
- **Leaving a group.** Taken out by a provider's SCIM request or by an administrator, a person
  loses what the group gave at their next request, and an open session through a target they
  no longer reach is ended ([what happens](#changing-a-persons-groups-by-hand)). A group that
  only a sign-in asserts, with no SCIM, ends at the person's next sign-in. A directory's
  people can be held to it sooner: `POST /api/identity/reconcile` revokes the sign-ins that
  still assert a group the directory no longer reports
  (`session.revoked … reason:directory-groups-changed`). For a single sign-on provider that
  pushes no groups, revoke the person's sign-ins (`POST /api/login-sessions/revoke`).
- **Deny wins.** A label rule with `"effect":"deny"` that names a group closes its targets to the
  group's members, whatever grant would admit them.
- **Agents.** A group never matches an agent: an agent is granted by name or by the agent role,
  as before. The groups a policy rule's `approvers:` admits are the same groups, in the same one
  spelling.
- A deployment with no grant to a group decides every connection as before.

#### Safes: delegated-access containers

A **safe** groups targets and delegates who may reach them — the container model
CyberArk builds its authorization around. A member of a safe may connect to
**every target in the safe**, an authorization path alongside per-target grants;
a `can_manage` member is a **delegated safe administrator** who can add/remove
members of that safe without being a global target manager.

```bash
# create a safe, add a role member, and place a target in it
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/safes \
  -d '{"name":"prod-linux","description":"production Linux estate"}'      # → {"id":1,...}
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/safes/1/members \
  -d '{"subject_type":"role","subject":"user","can_manage":false}'
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/targets/7/safe \
  -d '{"safe_id":1}'      # target 7 is now reachable only by safe members
```

All of this is also operable from the console: **Work with Safes** (menu 16)
lists/creates/deletes safes and manages members, and **Work with Targets**
option **8** assigns a target to (or clears it from) a safe.

Placing a target in a safe **restricts** it to the safe's members (plus any
direct grants) — an empty safe leaves its targets closed. Clear a target's safe
with `{"safe_id":null}`, which leaves it as open as its own grants say. Deleting
the safe leaves its targets closed (`require_grant`). Delegate ownership by adding a `can_manage` member; they
can then manage that safe's membership (`POST`/`DELETE /api/safes/{id}/members`)
even as a non-admin.

**Safe-scoped approval policy.** A safe also carries its own access
policy, binding **every target in it** — so "everything in the production safe
needs two approvers" is one setting rather than a flag on each target that the
next onboarding forgets:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/safes/1 \
  -d '{"name":"prod-linux","require_approval":true,"min_approvers":2}'
```

- `require_approval` — every target in the safe needs an approved access
  request, whatever the target's own flag says.
- `min_approvers` — **dual control**: that many *distinct* approvers must sign
  a request before it is granted (0 = no safe floor; the maximum is 10).
  Setting a floor implies `require_approval`.

Two properties worth knowing:

- **Strictest wins.** A safe can only *tighten* the global `PAM_REQUIRE_APPROVAL`
  and the per-target flag. There is deliberately no way for a safe to exempt a
  target the global policy gates.
- **The floor is re-read as each approval is cast**, not fixed when the request
  was filed. Raising a safe's floor therefore binds requests that are already
  waiting — otherwise anyone could file early and collect the old number of
  approvals afterwards. The floor also applies at request time, so a requester
  cannot ask for fewer approvers than the safe demands.

Both fields are on the console's **Work with Safes** add and change screens, and
the list shows an **Approval** column. Changing them is audited (`safe.update`
records the policy), because it changes who may reach everything inside.

#### Safe permission sets

A membership names what it confers on every target in the safe:

| Permission | What it lets the member do |
|---|---|
| `use` | open sessions through any proxy and the RDP/VNC viewer, run the WinRM and kubectl endpoints, get an operator SSH certificate |
| `retrieve` | reveal or check out the secret itself, set or clear its DoubleLock, grant it to an application |
| `approve` | list, approve and deny access requests for the safe's targets — without the global approver role |

`can_manage` stays separate: the right to add and remove members. Rotate,
reconcile and dependencies need either `use` or `retrieve` (with the global
capability they always needed).

```bash
# a DBA who may connect but never see the password
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/safes/3/members \
  -d '{"subject_type":"user","subject":"dana","permissions":["use"]}'
# a team lead who approves this safe's requests and touches nothing
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/safes/3/members \
  -d '{"subject_type":"user","subject":"lee","permissions":["approve"]}'
```

Omit `permissions` and the member gets `use` + `retrieve` — which is also what a membership made before per-member
permissions existed keeps. An empty list is accepted only for a member who manages the
safe. Membership never widens a global capability: `use` needs `connect`,
`retrieve` needs `reveal_secret`. A direct target grant still confers use and
retrieve. A target whose only members may approve stays **gated**, not open.

A scoped approver sees the *Work with Access Requests* screen with approve /
deny for the safe's targets only; four-eyes and the safe's dual-control floor
bind them like any approver. Invites, Slack notification, stopping a
recurrence, step-up decisions, broker approvals and certification campaigns
still need the global approve capability. A refused decision outside the safe is
audited `access.decision_denied reason:not-an-approver`; `safe.member.add`
records `permissions:`. There is no safe-scoped audit reading yet.

**Delegated management is bounded twice.** `can_manage` is the
right to edit the safe's roster, and the roster is the one thing that can
rewrite its own limits, so two rules apply to a member who holds it — never to
a global target manager, who is unconstrained:

- A membership **manages only while it is live**. An expired `expires_at` or a
  moment outside the membership's `time_frame` stops it managing, exactly as it
  stops it opening a session. (A `time_frame` row is never deleted — only its
  effect is periodic — so without this a nine-to-five delegate could rewrite
  the roster at 03:00 on a Sunday.)
- A delegate **grants only what it holds**. Adding a member with `retrieve`
  requires the caller's own live membership to carry `retrieve`; the same for
  `approve`, and for a `role:` membership, which can cover the caller
  themselves. Refused 403, audited `authz.denied reason:grant-beyond-own-membership`.
  This is the safe-level form of the rule that already stops a delegated
  user-admin minting a user more capable than itself.

So "manages the member list but may not read the passwords" is now a state the
system enforces, not merely one the API can express.

#### Personal/private safes

A safe can be marked **personal** — private even from admins by default,
Delinea's personal-folders model. This changes a real invariant: every
*other* safe still admits any admin unconditionally, exactly as before;
a personal one does not.

```bash
# Creating a personal safe REQUIRES an owner — they are seeded as its
# first can_manage member in the same call, so the safe is never created
# in an unmanageable, memberless state.
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/safes \
  -d '{"name":"alice-personal","personal":true,"owner":"alice"}'

# alice now owns it and manages her own roster like any can_manage member
# — no different capability needed for that part.
curl -H "X-API-Key: $ALICE_TOKEN" -X POST http://localhost:8080/api/safes/9/members \
  -d '{"subject_type":"user","subject":"bob"}'

# A plain admin key, with no membership and no override, is refused —
# both to CONNECT to a target in the safe and to REVEAL/checkout a
# credential in it:
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/credentials/42/reveal
# → 403 not authorized for this target
```

- **Writes are bounded too** (v0.58.2): a plain `manage_targets` /
  `manage_credentials` profile can neither add a credential to, delete a
  credential of, nor delete a target that sits in someone else's personal
  safe — the owner, a `can_manage` member, the override, or a built-in admin
  (who provisions personal safes in the first place) can. A write reveals
  nothing, which is why the admin is admitted here and refused at reveal.
- **`personal` is set only at creation and cannot be changed afterward** —
  `PUT /api/safes/{id}` never touches it, at the store layer, regardless
  of what the request body says. A rename or approval-policy edit can
  never accidentally un-personalize a safe.
- **The override is a named, narrow capability, not a role.**
  `unlimited_vault_access` lets its holder reach a personal safe as if
  they were a member — but it is deliberately **not** part of the built-in
  `admin` role. Grant it through a [custom permission
  profile](#custom-permission-profiles) to a specific person (a
  security lead, an incident responder), the same way you would grant any
  other narrow capability:
  ```bash
  curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/profiles \
    -d '{"name":"vault-override","capabilities":["read_inventory","connect","reveal_secret","unlimited_vault_access"]}'
  curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/users \
    -d '{"username":"security-lead","role":"vault-override"}'
  ```
  Using it is **audited loudly** — `safe.personal_override_used`, naming
  the target — mirroring how break-glass access is always loudly audited.
  In v1 that extra audit line covers the REST paths (reveal, checkout, the
  RDP/VNC token mint); the raw SSH/PostgreSQL/SQL Server proxy connect
  path enforces the identical denial/admission but does not yet add the
  same audit line; [PAMv1's roadmap](history/PAMv1-ROADMAP.md) records why.
- **Managing a personal safe's own roster also needs the override** (or
  being an existing `can_manage` member) — `manage_targets` alone, enough
  for any *ordinary* safe, is deliberately not enough here. Otherwise a
  target manager could simply add themselves as a member and connect
  normally, defeating the protection through a side door.
- **What stays unaffected.** Inventory listing (`GET /api/targets`,
  `GET /api/credentials`) is unchanged — a personal safe's target and
  credential *metadata* (name, username, that it exists) is visible to
  any `read_inventory` holder exactly like any other safe's; only the
  paths that actually hand back or use the secret are gated. Deleting or
  renaming the safe itself (`DELETE`/`PUT /api/safes/{id}`) stays a plain
  `manage_targets` action, unchanged from before — a lifecycle action, not
  a confidentiality one.
- API/curl-only in v1, not yet on the **Work with Safes** console screens
  — matching `ssh_ca`/`db_zsp`/DoubleLock's own precedent of not adding
  every new concept to the 5250 UI immediately.

#### Credential-level grants

A target grant may name **one credential** on its target — CyberArk's
object-level access control. The subject may then use or retrieve that
credential and no other: the DBA who may log in as `deploy` does not thereby
get `root`.

```bash
# alice may use and retrieve ONLY the deploy credential (id 41) on target 12
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/targets/12/grants \
  -d '{"subject_type":"user","subject":"alice","credential_id":41}'
```

`credential_id` must name a credential on **this** target (422 otherwise).
Omit it and the grant covers every credential on the target, which is also what a grant made before credential scoping existed does. A whole-target grant and a scoped one
for the same subject are different rows; the same scope twice is a 409.
`expires_at`, `time_frame` and the rest of a grant's shape are unchanged, and
a scoped grant's edge is the deadline only of a session on *its* credential.

Three things to know:

- **Deleting the credential deletes the grants scoped to it**, and the target
  stays closed (`require_grant`, *Grant lifetime* below).
- **A scoped grant still gates the target.** Alice, granted `deploy`, finds
  `root` **refused** — not open, as it would be if her grant were simply
  ignored for it. And bob, named by nothing, is refused both.
- **Every door reads it.** The SSH, PostgreSQL and SQL Server proxies decide
  for the credential the operator names (`deploy@target`); reveal, checkout,
  DoubleLock and application grants for the credential in the URL; the
  in-portal RDP/VNC viewer, the WinRM and kubectl endpoints and the AI-agent
  broker for the credential they pick. A refusal past the target gate is
  audited `reason:credential-scope`. Rotation and reconciliation take the
  same scope, and so — since the review of 250–262 — do operator
  SSH certificates (for the credential the requested principal names) and a
  dependency's management credential. A refusal for the credential is
  decided before a session-MFA ticket or a one-time approval is spent.

`grant.create` records `cred:<id> cred_user:<name>` on a scoped grant, and
*What can this subject reach?* lists `credential_ids` when every grant
admitting a target is scoped. Deleting the credential deletes the grants
scoped to it. Console: *Work with Target Grants* → **F6=Add grant** offers
the target's credentials as the scope, and the list shows it.

#### Target labels and label rules

A grant names a target, a safe membership names a safe. A **label rule**
names neither: it applies to every target whose labels match its selector,
so "the DBAs may reach anything labelled `tier=db`" and "contractors may
reach nothing labelled `env=prod`" are one row each, and a target joins or
leaves the policy by being labelled — Teleport's allow/deny over resource
labels.

**Labels** are `key=value` pairs on a target (`POST`/`PUT /api/targets`,
or the *Labels* field on *Work with Targets*). They are stored in canonical
form — sorted by key, one value per key — and they are an **authorization
input**, so a PUT that omits `labels` clears the set and is audited
`labels:-`: dropping the label a deny rule matched on widens access, and
that must never be invisible.

```bash
curl -X PUT -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/targets/12 \
  -d '{"name":"db-01","host":"10.0.0.9","port":22,"os_type":"linux","protocol":"ssh",
       "labels":{"env":"prod","tier":"db"}}'
```

**A selector** is a comma-separated conjunction — every term must match —
of `key=value`, or `key=*` for "carries the key, any value". There is no OR,
no negation and no empty selector: a rule that matches everything by
accident is the failure that matters here, because these rules can deny.

```bash
# the DBAs (a role) may use and retrieve anything labelled tier=db
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/label-rules \
  -d '{"selector":"tier=db","subject_type":"role","subject":"dba","effect":"allow"}'
# nobody holding the contractor profile reaches prod, whatever else grants it
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/label-rules \
  -d '{"selector":"env=prod","subject_type":"role","subject":"contractor","effect":"deny"}'
# review the policy (auditors can read it; only target managers write it)
curl -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/label-rules
```

An allow rule takes `permissions` (`use`, `retrieve` — default both, as a
direct grant), `expires_at` and `time_frame`, exactly as a grant does, and
its bound becomes the session deadline. A deny rule takes the lifetime but
no permissions: it refuses every action.

**Three rules to know before writing a deny.**

1. **Deny wins, and binds administrators.** A live deny rule naming the
   caller — by username or by any role they hold — refuses the target ahead
   of every other reading, including the built-in admin bypass. A "no" an
   administrator can step around is not one. The single exemption is
   **break-glass**, the deployment's declared emergency path, which is
   already loudly audited and already exempt from the CIDR allowlist for the
   same reason: a policy nobody can override in an incident turns the
   incident into an outage.
2. **Deny never gates.** A deny rule subtracts one subject's access; it does
   not turn an open target into a gated one. So "exclude the contractors
   from prod" leaves prod exactly as reachable as before for everyone else —
   it cannot quietly close prod to the whole estate. An **allow** rule does
   gate, as a direct grant does.
3. **Relabelling is revocation.** The rule follows the label, not the
   target: remove `tier=db` from a target and the deny stops applying to it,
   with the rule itself untouched. Watch `target.update … labels:` in the
   trail for exactly that.

Routes are `POST /api/label-rules` and `DELETE /api/label-rules/{id}`
(`manage_targets`) and `GET /api/label-rules` (`read_inventory`). Audited
`labelrule.create` / `labelrule.delete` with the selector, subject and effect
— deleting a deny rule is what widens access, so the detail says what it
matched. Console: menu **32**, *Work with Label Rules*. The reach view
(menu 31) reports a target admitted this way as `via: label` and omits any a
deny rule refuses, so the entitlement review and the connect gate cannot
disagree.

#### Sub-protocol rights — what a session may do inside its protocol

A grant says *who* may reach a target; **rights** say *what they may do once
there*, the way WALLIX's per-service proxy options and per-authorization
sub-protocol lists do. Nine names:

| Right | Protocol | Allows |
|---|---|---|
| `ssh_shell` | SSH | an interactive shell |
| `ssh_exec` | SSH | a remote command (`ssh host cmd`; SCP rides on it) |
| `ssh_sftp` | SSH | the SFTP subsystem |
| `ssh_forward` | SSH | client-initiated port forwarding (`ssh -L`, to the target's own host) |
| `ssh_x11` | SSH | X11 forwarding |
| `rdp_drive` | RDP | drive redirection (files through the desktop) |
| `rdp_printer` | RDP | printer redirection |
| `rdp_audio` | RDP | audio output |
| `rdp_audio_in` | RDP | audio input (microphone) |

- **On a target** (`rights` on *Work with Targets* → F6/2, or `POST/PUT
  /api/targets`): a comma list; blank means everything the deployment allows,
  which is what every existing target has. `ssh_shell,ssh_sftp` on a
  file server means nobody runs commands there, whatever their grant says.
- **On a grant** (`rights` on *Work with grants* → F6, or `POST
  /api/targets/{id}/grants`): narrows the target's set for that subject.
  Several admitting grants add up; a matching grant with no set leaves the
  target's set as it is. A grant that narrows to nothing the target allows
  admits the session to nothing (an explicit refusal, never "everything").
- **The deployment's switches are ceilings.** `PAM_SSH_PORT_FORWARD=false`,
  `PAM_SSH_SFTP=deny` and the four new desktop ceilings —
  `PAM_RDP_DRIVE`, `PAM_RDP_PRINTER` (both default `false`, as drive
  redirection always was: a file through a redirected drive leaves no
  record, SFTP is the audited path), `PAM_RDP_AUDIO` (`true`),
  `PAM_RDP_AUDIO_IN` (`false`) — cannot be turned on by a row. A right only
  narrows.

A refused request answers the client with failure, writes `PAMv2: <right> is
not granted for this target` into the recording, and audits
`session.right_denied target:… cred_user:… right:…`. The desktop viewer
sends every guacd redirection switch explicitly from the same decision.
Clipboard keeps its own per-target policy (`rdp_clipboard`); the command
denylist still applies to an admitted exec.

#### Grant lifetime: expiry and time frames

A standing target grant or safe membership can carry an **expiry** and/or a
**time frame**. Both are optional; a row with neither is unbounded.

```bash
# a two-week grant, usable on weekdays during Madrid office hours
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/targets/7/grants \
  -d '{"subject_type":"user","subject":"alice",
       "expires_at":"2026-09-17T18:00:00Z",
       "time_frame":"Mon-Fri 08:00-18:00 Europe/Madrid"}'
# the same two fields on a safe membership
curl -X POST -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/safes/3/members \
  -d '{"subject_type":"role","subject":"user","time_frame":"Sat,Sun 00:00-24:00"}'
```

`expires_at` must be in the future (RFC 3339). `time_frame` is
`<days> <HH:MM-HH:MM> [zone]`: day names or ranges (`Mon-Fri`, `Sat,Sun`,
`Fri-Mon` wraps the week, `*` is every day), a clock window whose end is
exclusive (`00:00-24:00` is a whole day), an **overnight** window when the end
is at or before the start (`Mon-Fri 22:00-06:00` runs each listed evening into
the next morning), and an IANA zone, UTC by default. Both are refused with
422 when malformed. The console's *Add grant* and *Add member* screens carry
the same two fields, and the lists show them.

What they do:

- **Outside its bounds a grant does not admit** — the connect gate, the RDP/VNC
  viewer, the agent broker and the reachability report all read it the same
  way. It still *counts* as a grant: a target whose last grant has expired
  stays closed to everyone but administrators rather than falling open.
- **A session cannot outlive its grant.** A session admitted under a bounded
  grant is given the grant's edge — the expiry, or the end of the current
  time-frame window — as its deadline (visible as `deadline` in *Work with
  Active Sessions*), and is ended there, audited `session.killed` with
  `reason:grant-expiry` or `reason:time-frame`. A subject two grants admit
  keeps access while either still does.
- **Expired rows are swept** once a minute and audited `grant.expired` /
  `safe.member.expired`; a time-framed row persists, only its effect is
  periodic.
- **The target stays closed after the sweep.** It is left *requiring a grant*
  (`require_grant`), recorded as `target.require_grant_set` with its reason.
  The same happens when a grant goes with its deleted credential, when a safe or
  an allow label rule is deleted, and when a certification campaign revokes a
  grant.

**A target that requires a grant** is closed to everyone but administrators
until a grant names them, whatever `PAM_REQUIRE_TARGET_GRANT` says. Set it
yourself on a target that must never be open, and clear it to open one PAMv2
kept closed:

```bash
curl -X PUT -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/targets/12/require-grant \
  -d '{"require_grant":true}'      # false opens it
```

It is *Require grant* on the console's *Add* and *Change Target*, and the
*Grant* column of *Work with Targets*. What you do to the target itself is taken
as meant: on a target that does not require a grant, deleting the last one by
hand, changing its labels or taking it out of its safe can open it.

Together with `PAM_SESSION_MAX_MIN` / `PAM_SESSION_IDLE_MIN` (§4) this is the
"session ends when the authorization ends" control CyberArk, WALLIX and
Teleport each ship under their own names.

### 7.4 Approvals and reasons

When access needs somebody else to agree, or the person asking to say why. The access-request workflow itself is in §9.6.

#### Level-tiered and direct-manager approval

Until now an access request needed *N distinct approvers* — any N. A target
or a safe can now carry an **ordered approval chain** that says *who* must
approve, and in what order — CyberArk's multi-level confirmation:

```bash
# level 1: the requester's direct manager; level 2: any two approvers; level 3: an admin
curl -X PUT -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/targets/12 \
  -d '{"name":"prod-db","host":"10.0.0.7","port":22,"os_type":"linux","protocol":"ssh",
       "approval_tiers":"manager; approver:2; admin"}'
# the same on a safe binds every target in it that sets no chain of its own
curl -X PUT -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/safes/3 \
  -d '{"name":"prod","approval_tiers":"manager; approver"}'
# the direct manager an identity's "manager" tier accepts
curl -X PUT -H "X-API-Key: $PAM_API_KEY" localhost:8080/api/users/7 \
  -d '{"role":"user","manager":"mia"}'
```

A chain is tiers separated by `;`, each `subject[:count]`: `manager` (the
requester's direct manager — `users.manager`, set on `POST`/`PUT
/api/users` or by SCIM's enterprise `manager` attribute), `user=<name>`
(one named identity), or a role / custom-profile name (anyone holding it),
with a count of distinct approvers (default 1). A bad chain is refused on
write with the parser's reason. A target's own chain wins over its safe's;
a chain implies `require_approval`. The `min_approvers` floor and the
request's own ask still apply on top, as a total.

**How it decides.** Each approval counts only toward the **first
unsatisfied tier** the approver qualifies for. An approver who does not
satisfy the current tier is refused (`access.decision_denied
reason:not-in-current-tier tier:N`) and nothing is recorded — a level-2
approver cannot pre-approve past level 1. The request is granted only when
every tier is satisfied, in order, and the distinct-approver count is met.
The chain is re-read from the policy in force at every decision, exactly
as the dual-control floor is, so raising it binds requests
already waiting. A request against a chain with a `manager` tier is refused
at creation, answerably, when the requester has no manager — rather than
left waiting for an approval nobody can give. Four-eyes and scoped
approvers are unchanged: a scoped approver must still hold the
safe's `approve`, *and* satisfy the tier.

The request list and every decision response carry `tiers` — each level's
kind, count, who has approved it, whether it is satisfied and which one is
current — and *Work with Access Requests* shows the chain (✓ satisfied, ◀
current). The target and safe forms gain *Approval tiers*; the user forms
gain *Manager*. No new route or env var.

#### Approver comment, granted duration, cancel and timeout

What an approver can say and do beyond yes/no — WALLIX's approval tab,
minus nothing that a proxy can honour:

- **A comment.** `POST /api/access-requests/{id}/approve` and `/deny` take
  an optional body `{"comment": "…"}`; the console prompts for it on options
  5 and 6. It is kept on the request (`notes`, one line per approver) and
  written to the audit row. `PAM_APPROVAL_COMMENT_REQUIRED=true` makes it
  mandatory everywhere.
- **A shorter grant.** `{"duration_min": 15}` on the approve that completes
  the chain grants fifteen minutes from now — **capped at what was
  requested**: an approver can shorten a window, never extend it. The audit
  row carries `granted_until:`.
- **Cancel an approved request.** `POST /api/access-requests/{id}/cancel`
  (`approve` capability; console option **9**) with a mandatory reason: the
  request becomes `cancelled`, admits nothing further, and **every live
  session the requester holds on that target is ended** (the trail says how
  many, `access.cancel … sessions_killed:`; the alerter is told). Four-eyes
  applies: the requester cannot cancel their own approval. The one exception
  is a request for a directory group, which its requester may end early
  themselves, without the capability or a reason (see
  [Just-in-time directory groups](#just-in-time-directory-groups)).
- **A timeout.** `PAM_APPROVAL_TIMEOUT_MIN=120` expires any request still
  pending two hours after it was filed (`access.expired`, actor `system`,
  alerted), so an unanswered request does not sit open for days. Approved
  requests are unaffected — their own window governs.

**Since the review of 274–280:**

- A granted duration counts from the start of the requested window when that
  is later than the approval, so approving tomorrow's window today grants the
  first part of tomorrow's window.
- Every approver's duration narrows the window, partial approvers' too; the
  shortest wins.
- With `PAM_APPROVAL_COMMENT_REQUIRED`, Slack buttons and magic links are
  refused too (`access.decision_denied reason:comment-required`); decide in
  the portal, where a comment can be typed.

A magic link is the approval of the approver who
created it, given by someone else. It does not add an approver. Where two
approvals are required, the link's creator cannot also approve directly, in
either order, and a second link from the same creator is refused
(`access.decision_denied reason:delegated-double-approval`). Two approvers
may each send a link.

#### Slack chat-ops access-request approval

An approver can decide a pending access request from Slack — approve or
deny with a button click, no PAMv2 login needed — Britive's chat-ops
finding, built on the exact same delegation shape as the magic-link
approval invite (§9.6d): posting the notification already requires
`CapApprove`, so it IS the delegation.

**Setup** (once, at [api.slack.com/apps](https://api.slack.com/apps)):

1. Create an app "from scratch" in your workspace.
2. **Incoming Webhooks** — turn it on, "Add New Webhook to Workspace",
   choose the channel approvers watch. Copy the webhook URL into
   `PAM_SLACK_WEBHOOK_URL`.
3. **Interactivity & Shortcuts** — turn it on, set the Request URL to
   `https://<your-portal-host>/api/slack/interactivity`.
4. **Basic Information → App Credentials** — copy the **Signing Secret**
   into `PAM_SLACK_SIGNING_SECRET`. This is what proves a button click
   really came from Slack; there is no PAMv2 credential on that route at
   all.

5. **Link each approver to their Slack account**. A button
   click is honoured only from a Slack member whose id is linked to an
   **active PAMv2 user holding `CapApprove`**; anyone else in the channel
   gets an ephemeral "not linked" note and nothing is decided. The id is
   the stable workspace member id (`U…` — Slack profile → **⋯** → *Copy
   member ID*), never the display handle, which a member can change at
   will. Set it on the user (`manage_users`), or in the console's **Add
   User** / **Change User Role** screens:

   ```bash
   curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/users/7 \
     -d '{"role":"approver","slack_user_id":"U0123456789"}'
   # omit slack_user_id to leave it untouched; "" clears the link
   ```

   One member id links to at most one user (409 otherwise).

Both env vars are required together — set one without the other and
PAMv2 refuses to start.

**Use it**: `POST /api/access-requests/{id}/slack-notify` (`CapApprove`,
the same requester-cannot-notify-about-their-own-request check the
magic-link invite enforces) — or console menu **Work with Access
Requests**, option **8=Notify Slack**. The message posts with Approve and
Deny buttons; clicking either decides the request **as the linked PAMv2
user**, through the same path an authenticated approve/deny call uses — so
the requester cannot approve their own request from the channel, and a
two-person floor needs two distinct linked approvers, exactly as it would
from the API. A recorded decision replaces the message for everyone; a
refusal (expired buttons, already decided, not linked, wrong role,
four-eyes) is an ephemeral note only the clicker sees, and the buttons
stay for the others. Every Slack decision is audited as
`access.slack_decision`, naming both the PAMv2 user and the member id, and
the decision's own rows (`access.approve`, `access.deny`,
`access.approve_partial`) carry the linked PAMv2 user as actor, exactly as
an API decision's do. A click passes the **user-keyed** gates
an API call passes — device posture and on-call attestation, refused with
the same `authz.denied` reason — but **not** the two bound to the caller's
origin: the request reaches PAMv2 from Slack's servers, so the approver's
**IP allowlist and enrolled device cannot apply** to a Slack decision. If
either of those is what protects an approver's account, do not link that
account to Slack. Buttons posted by a PAMv2 older than 0.65.0 no longer
verify (the token MAC is domain-separated since then): re-run
`slack-notify` for any request still pending across that upgrade.

There is no per-request Slack channel routing in v1 — every notification
goes to the one channel the incoming webhook was created for.

#### A justification before connecting

The audit trail says who connected to what, and when. For a target that needs
no approval it has never said **why** — and that is the one thing nobody can
reconstruct a month later. A target can require a typed reason before any
session to it starts:

```bash
# On one target (console: Change Target → Require reason)
curl -H "X-API-Key: $PAM_API_KEY" -X PUT http://localhost:8080/api/targets/3 \
  -d '{"name":"db-admin-01","host":"10.0.0.12","port":22,"os_type":"linux","protocol":"ssh","require_reason":true}'

# Or on every target
export PAM_REQUIRE_CONNECT_REASON=true    # restart to change
```

A reason is 8 to 500 characters once control characters are dropped and
whitespace is collapsed. PAMv2 does not judge whether it is a *good* reason —
nothing can. It makes the operator say something, and makes it legible.

How each way in gives one:

| Door | How the reason is given | Where it is recorded |
|---|---|---|
| `ssh` through the proxy (also telnet and WinRM-shell targets) | the proxy **asks**: after the password, and any one-time code, the client shows `Reason for access:` | on `session.start`, as `reason:"…"` |
| Browser terminal, desktop viewer (console) | the console prompts before opening | `session.start` (terminal) · `session.reason` (desktop) |
| `POST /api/targets/{id}/winrm`, `…/kubectl` | the `X-PAM-Reason` header | `session.reason` |
| `POST /api/ca/ssh/sign` — an operator certificate, which logs in to the target **directly**, off-proxy | the `X-PAM-Reason` header, when the certificate is issued | `ssh.cert_issued`, as `reason:"…"` |
| `psql` / SQL Server clients through the database proxies | **cannot** — a database client has no channel to be asked through | refused |
| An AI agent's tool call | **cannot** — nobody is there to type | refused, unless a person approved that call |

```bash
ssh -p 2222 root@db-admin-01@pam.example
# root@db-admin-01@pam.example's password:
# PAMv2: this target requires a justification, which is recorded with the session.
# Reason for access: CHG-4411 rotate the replication certificate

curl -H "X-API-Key: $TOKEN" -H "X-PAM-Reason: INC-2207 restart the spooler" \
  -X POST https://pam.example/api/targets/7/winrm -d '{"command":"Restart-Service Spooler"}'
```

Things to know before you turn it on:

- **Non-interactive SSH stops working against such a target.** `scp`, `ansible`
  and anything run with `BatchMode=yes` cannot answer a prompt, and is
  refused (`session.denied reason:justification-required`). That is the
  control doing its job; set the flag on the targets where a person should be
  present, not on the ones your automation needs.
- **`PAM_REQUIRE_CONNECT_REASON` makes database targets unreachable** through
  the PostgreSQL and SQL Server proxies, because they cannot be asked. If you
  broker databases, use the per-target flag — which the API refuses to set on
  a database target for the same reason.
- **A refusal is the door's own denial**: `session.denied`, `winrm.denied`,
  `k8s.denied`, `rdp.refused`, `terminal.denied`, `db.session.denied`, each
  with `reason:justification-required`. A session that got as far as being
  asked has already passed authorization and per-session MFA, and has not yet
  spent a single-use approval.
- **Break-glass is not asked.** The emergency key is audited loudly on its own
  account and must work when nothing else does.
- **It is about sessions.** Revealing or checking out a credential is not
  covered: a checkout takes a reason of its own, and a reveal is governed by
  grants, approval and `PAM_REVEAL_DISABLED`.
- A reason given where none is required is still recorded.
- With session ids on the trail the reason is one of the
  rows a recording's summary lists for its session.

#### Just-in-time directory groups

(PAMv2's Phase 33.) A grant can be just in time; a directory group cannot. Membership of a
domain's administrators is standing until somebody takes it away, and every Kerberos ticket,
every RDP sign-in and every tool that reads group membership honours it whether PAMv2 is in
the path or not. With **just-in-time directory groups** a person asks, through an access
request, to be put in a group for a window; once approved, PAMv2 adds **their own directory
account** to the group, and takes it out at the window's end, on a cancel, and when their
access is cut.

Name the groups in a file, and point PAMv2 at it. The directory is the one people sign in with
(`PAM_LDAP_URL`, `PAM_LDAP_BASE_DN`, `PAM_LDAP_USER_FILTER`):

```yaml
# /etc/pam/directory-groups.yaml
groups:
  - name: tier0-admins                       # what a request names
    dn: CN=Tier0 Admins,OU=PAM,DC=corp,DC=example
    approvers: "approver:2"                  # an approval chain, a target's syntax (manager; user=carol; ...)
    min_approvers: 2                         # a floor of distinct approvers, as a safe's
    max_minutes: 120                         # the longest window (default 60, at most a week)
  - name: dmz-operators
    dn: CN=DMZ Operators,OU=PAM,DC=corp,DC=example
```

```bash
export PAM_DIRECTORY_GROUPS_FILE=/etc/pam/directory-groups.yaml
export PAM_DIRECTORY_GROUP_BIND_DN='CN=pam-groups,OU=Service,DC=corp,DC=example'   # optional; else PAM_LDAP_BIND_DN
export PAM_DIRECTORY_GROUP_BIND_PASSWORD=...                                         # set together
# A person asks (console: menu 53, F6; or menu 5, F6):
curl -H "X-API-Key: $ALICE_TOKEN" -X POST http://localhost:8080/api/access-requests \
  -d '{"directory_group":"tier0-admins","reason":"CHG0012345 patch the DCs","not_after":"2026-12-17T18:00:00Z"}'
# Approvers decide it as any access request (menu 5): /api/access-requests/{id}/approve, deny, cancel.
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/directory-groups                 # read_inventory: what may be asked for
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/directory-groups/memberships?open=true"   # read_audit
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/directory-groups/reconcile         # manage_users: read every group back now
```

**Make the group one PAMv2 owns.** Every member of a group named here should be somebody an
approved request put there: a member anybody else added is a finding. A group such as Domain
Admins always holds its built-in Administrator, so name a group of your own (*Tier0 Admins*)
and nest it in the privileged group; a person in it for the window holds what the privileged
group holds, and nothing outside PAMv2 should add to it. Give the account PAMv2 binds as the
right to write `member` on those groups and nothing else.

How a request for a group is decided and carried out:

- **Approved as any access request**: four eyes always, the reason and ticket rules
  (`PAM_REQUIRE_REASON`, the ITSM gate), `PAM_APPROVALS_REQUIRED`, comments, a granted duration
  shorter than asked, the approval timeout, Slack and magic links. Its approvers are the group's
  rule's: `approvers` is an ordered chain (an approver the chain does not name is refused, a
  person it names by `user=` decides at their tier whatever their role), and `min_approvers` a
  floor. With neither, any approver decides it. A group the file no longer names can only be
  denied.
- **The person's own account, only.** The account is the one the directory's sign-in finds for
  the requester's name, never one a request names; a person with no account there, with two, or
  with a disabled one, is refused when they ask. Only a person signed in as themselves may ask: not the bootstrap
  key, not break-glass, not an agent (an agent holds no directory account; no tool of the agent
  broker's reaches this). One open request per person and group at a time. A request names a
  target or a group, never both; it is neither single-use nor recurring.
- **The window** runs from `not_before` (or now) to `not_after`, by default the approval window
  (`PAM_APPROVAL_WINDOW_MIN`) and never longer than the rule's `max_minutes`. As for a target, it
  is fixed when the request is filed: an approval that arrives late grants what is left.
- **Carried out by one replica**, every second: once approved and the window has begun the
  account is added; at the window's end, when the request is cancelled (menu 5, option 9, by an
  approver), when the requester ends it themselves (menu 53, option 4; it needs no approver and
  no comment, and a request to connect to a target stays four eyes), and when the person's access
  is cut, it is taken out at once. A window that ends while the directory is down is retried
  until the directory answers, and the first failed removal is an alert.
- **A cut is found by the worker, whichever door made it.** On every pass it checks the person
  behind every membership it holds or may yet make: a row deleted (when they had one when they
  asked), deactivated (an administrator, SCIM's `active:false` or its DELETE) or locked, or a
  vendor offboarded, ends their memberships; and at every reading of the groups it finds each
  person's account again, and one the directory no longer has, or has disabled, ends them too. A
  lock, a deletion, a deactivation, a revoked sign-in or the identity reconciliation only make
  it sooner.
- **An addition is never lost.** What is about to be added (the group and the account's DN) is
  written on the request before the directory is asked, so a reply that never came back (the
  directory made the change and the answer was lost) or a row that could not record the
  addition still ends through a removal; inside the window the addition is simply tried again.
- **A removal finds the account again.** The account is looked up by the requester's name at
  the removal, and the removal is sent for the DN it was added as and for its DN now: a
  directory rewrites the members of every group when an account is renamed or moved. The group
  is asked afterwards, and only an answer that neither DN is a member ends the hold; a removal
  the directory answered with an error but made counts as made, one it did not make is tried
  again.
- **On record before the directory is changed**: `directory.group_add` before the account is
  added, `directory.group_remove` before it is taken out (with why), each failure
  `directory.group_add_failed` / `_remove_failed`, and an approved request that put nobody in
  `directory.group_add_refused`. If the trail cannot take the row, the directory is not changed.
- **What the directory holds is read back** every `PAM_DIRECTORY_GROUP_RECONCILE_MIN` minutes
  and on demand. A member PAMv2 did not put there is `directory.group_member_outside`, an alert,
  and the hygiene report's `directory_group_member_outside` (theme `directory_groups`, also
  `directory_group_findings` in the administration MCP's `pam___findings`); a group that cannot
  be read is `directory_group_unread`. An account renamed or moved is matched by its DN now. One
  PAMv2 holds that the group does not list is said once (`directory.group_member_unseen`) and
  stays held: a reading is not a removal (it may come from a replica that has not caught up),
  so the removal still runs at the window's end, and one that finds neither DN a member says
  `directory.group_removed_outside`. PAMv2 does not put a member taken out by hand back.
- Each request shows what PAMv2 did (`group_added_at`, `group_removed_at`, `group_end_reason`,
  `group_member_dn`) in the request list and on menu **53**.

What it does not do:

- **It changes direct membership only**, and reads a group's direct members: a member that
  reaches the group through another group is that other group's business.
- **It does not end a sign-in made while the person was in the group.** A Kerberos ticket or a
  Windows logon session issued during the window keeps the groups it was issued with until it
  expires or the session ends (as it does on any domain): keep the ticket lifetime of the
  accounts that use such groups short, or end their sessions with the window.
- **It does not create groups or accounts**, and with the file unset it changes nothing. Before
  you take a group out of the file, let its windows end or cancel them: PAMv2 takes out only
  the groups it manages, and says at start when it still holds somebody in one it no longer
  does.

### 7.5 Vendors, AI agents and applications

Identities that are not employees at a keyboard: a third party under contract, an AI agent calling brokered tools, and an application fetching a secret.

#### Third-party vendor access

A **vendor** is an external technician who needs narrow, time-boxed access to
specific targets, revocable in one action. They log in like any `user` (local
token or directory), but a vendor's connection is additionally gated by a
**contract grant**: which target, as which account, and for how long. A grant
starts **pending** and grants nothing until the *customer* approves it.

```bash
# 1. Register the vendor (manage_users). This also mints their `user`-role login —
#    the token is returned ONCE, like POST /api/users.
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/vendors \
  -d '{"username":"acme-tech1","org":"ACME Robotics"}'

# 2. File a contract grant: target NAME, the account they may log in as, and the
#    window (manage_targets). not_after is required; not_before defaults to now.
#    $VID is the id returned in step 1.
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/vendors/$VID/grants \
  -d '{"target":"plc-gateway","principal":"svc-maint","not_before":"2026-08-01T08:00:00Z","not_after":"2026-08-01T18:00:00Z"}'

# 3. The customer approves it — $GID is the grant id from step 2 (approve
#    capability; four-eyes, so a vendor can never approve their own grant).
curl -H "X-API-Key: $APPROVER" -X POST http://localhost:8080/api/vendor-grants/$GID/approve
```

Approval runs the **employment attestation** webhook when `PAM_VENDOR_ATTEST_URL`
is set: the vendor-management system answers `2xx` only for a currently-employed
technician, so access is refused the moment their own employer offboards them
(`vendor.attestation_failed`).

The gate is enforced on **every** connect path — SSH proxy, PostgreSQL proxy,
RDP, WinRM runs, and reveal/checkout — so a vendor reaches nothing outside their
contract, and non-vendor users are unaffected. A grant's `principal` binds it to
one login account on the target; omit it for any account.

Ending access:

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/vendor-grants/$GID/revoke
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/vendors/$VID/offboard   # everything, at once
```

**Offboard** disables the vendor, revokes every grant atomically, and kills all
their live sessions — persisted, so a revoked technician can't return after a
restart. Set `PAM_VENDOR_SWEEP_INTERVAL_MIN` so a session is also cut *mid-flight*
when its window closes (`vendor.session_expired`) rather than merely refused at
the next connect.

For an auditor, `GET /api/vendors/{id}/evidence` (`read_audit`) bundles the
vendor's grants with the audit slice attributable to them plus a SHA-256 digest —
a per-vendor SOC 2 / DORA record. Audit vocabulary: `vendor.create` ·
`vendor.grant_created` · `vendor.grant_approved` · `vendor.grant_revoked` ·
`vendor.grant_decision_denied` · `vendor.attestation_failed` · `vendor.offboard` ·
`vendor.session_expired` · `vendor.evidence_export`.

*(The API is complete; a dedicated 5250 console screen is a documented
follow-on — drive it from the REST API for now.)*

#### AI agents: the agent broker

Since PAMv2's Phase 5 this server has no broker of its own: it gave way to the agent broker,
which brokers every tool call an AI agent makes (policy, approvals, a hash-chained trail). Run it
in this server's process by giving its policy file and settings here (`PAM_POLICY_FILE`; see the
agent broker's [manual](AGENT-BROKER-MANUAL.md)): it listens on
`PAM_AGENT_BROKER_LISTEN_ADDR` (`:8081`), a port of its own, because its API and this server's
share paths. Its console opens signed on as you from main menu **43**.

**Reaching this server's targets.** The agent broker's `ssh_exec` and `winrm_exec` reach a target
of this server through this server's own agent door, with every gate this server applies to an
agent: the target's grants and its safe, the protocol policy, an access request or a required
reason (which only a person approving the agent's call stands in for), credential-scoped grants,
vendor contracts, the command deny list, live supervision and the recording. Only a grant
reaches: grant the target to the agent by name (subject type `agent`, subject the agent's
name, with an optional `justification` and, on a kubernetes target, `namespaces`) or to the
`agent` role, optionally scoped to one credential. A target with no grant at all is not reached
by an agent, whatever `PAM_REQUIRE_TARGET_GRANT` says; a grant only an agent can hold does not
close a target to the people who reach it openly; and a person's grant (`user`) never names an
agent. `list_targets` names the targets
an agent is granted here, marked as the server's.

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/42/grants \
    -d '{"subject_type":"agent","subject":"deploy-bot","justification":"nightly deploys"}'
```

**One inventory.** In this server's process the agent broker's targets, credentials and grants
are this server's rows: a target either console makes is one target, and every tool of the agent
broker asks this server's door before it opens a credential. At the agent broker's first start
here on PostgreSQL, the inventory it kept moves into these tables
([upgrade note](../deploy/UPGRADING.md#phase-5-step-5c-one-inventory)).

**The old broker's chain.** What this server's own broker recorded stays readable, never written:
`GET /v1/audit` lists it, `/v1/audit/verify` walks it, `/v1/audit/head` signs its head and
`/v1/audit/jwks` publishes the keys (`read_audit`). Since PAMv2's Phase 6 the one trail names its
head (`server_broker_chain_before:`), so its tail cannot be cut unseen; it stays a record.
Its agent keys moved into the agent broker's on its first start; what an operator had to do for
that, and for the old policy file and SPIFFE identities, is in the
[upgrade note](../deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way).

#### Application-secrets API (Tier-4)

For a **non-agent application** (a CI job, a legacy service) that just needs to
fetch a secret at startup — not an operator through the proxy, not the AI-agent
tool broker — PAMv2 offers a **Conjur-style** delivery path. It is **opt-in** and
**default-deny**: an app retrieves only the specific credentials it has been
explicitly granted.

```bash
PAM_APP_SECRETS_ENABLED=true          # off by default; front it with TLS
```

```bash
# 1. Mint an application identity (CapManageUsers); the token is shown once.
curl -sX POST https://pam.example/v1/apps -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"orders-svc","owner":"payments-team"}'   # → {"id":3,"token":"pamt_…"}

# 2. Grant it one credential (needs CapRevealSecret — you can only hand out a
#    secret you could reveal yourself).
curl -sX POST https://pam.example/v1/apps/3/grants -H "X-API-Key: $PAM_API_KEY" \
  -d '{"credential_id":42}'

# 3. The application fetches exactly that secret with its bearer key.
curl -s https://pam.example/v1/app-secrets/42 -H "Authorization: Bearer pamt_…"
# → {"credential_id":42,"target":"appdb","username":"svc","secret_type":"password","secret":"…"}
```

A credential the app was **not** granted returns 403 (`app.secret_denied`); a
disabled/unknown app returns 401; every successful retrieval is audited
`app.secret_retrieved` (never the secret). Revoke an app (`DELETE /v1/apps/{id}`)
or a single grant (`DELETE /v1/apps/{id}/grants/{gid}`); both cascade. This path
delivers **plaintext** to machines, so run it only over HTTPS and grant narrowly. Making a grant, revoking one and
changing its alias each need the caller to be allowed to retrieve that credential
themselves, not only to hold `reveal_secret`: somebody whose reach stops at their
own safe cannot touch another team's grant.

In the **portal**, this is menu **15** (*Work with application secrets*): mint or
revoke applications (the bearer token is shown once), and option **5** on an app
opens *Work with secret grants* to grant or revoke individual credentials.

**Workload identity instead of a key.** The bearer token above is a
long-lived secret that has to live in the pipeline's settings — a credential
whose only job is to fetch credentials. If the application runs somewhere that
already vouches for it with a short-lived OIDC token (a GitHub Actions job, an
Entra or Okta workload), bind the application to that identity instead and it
holds no key at all:

```bash
PAM_APP_OIDC_ISSUER=https://token.actions.githubusercontent.com   # the issuer(s) trusted
PAM_APP_OIDC_AUDIENCE=pamv1                                       # required: the aud its tokens must carry
# PAM_APP_OIDC_JWKS_URL=...                                       # optional, one issuer only; discovered otherwise
```

**Several issuers.** List them, comma-separated —
`PAM_APP_OIDC_ISSUER=https://token.actions.githubusercontent.com,https://k8s.example.internal`
trusts a GitHub pipeline and a cluster's service accounts at once. Each is
verified with its own keys from its own discovery document. A binding names
its issuer as `oidc_issuer` (console: *OIDC issuer*); leave it out for the
first. Bindings are unique per issuer **and** subject, because two clusters
can both issue `system:serviceaccount:ci:deploy`. A token's issuer only
picks which configured verifier to try: a token signed by one trusted issuer
claiming to be another is refused, and an issuer not in the list reaches
nothing. A binding made before issuer lists existed names no issuer and belongs to the first, so add new issuers **after** the existing one.

**Copy the subject from a real token; do not write it from the repository's
name.** Since April 2026 GitHub puts immutable ids in the subject of every
new repository — `repo:acme@1234567/billing@89012345:ref:refs/heads/main` —
and existing repositories keep the name-based form
(`repo:acme/billing:ref:refs/heads/main`) until they opt in. A binding in the
wrong form refuses every token, because the match is exact. Prefer the
id-bearing form where you can: a name-based subject can be minted by whoever
holds that name after a rename or deletion. In a job, decode the token's
middle segment and read `sub`.

```bash
# Bind an application to the exact subject its tokens carry — no token comes back
curl -sX POST https://pam.example/v1/apps -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"ci-deploy","owner":"platform","oidc_subject":"repo:acme@1234567/billing@89012345:ref:refs/heads/main"}'
# → {"id":4,"name":"ci-deploy","owner":"platform","oidc_subject":"repo:acme@1234567/billing@89012345:ref:refs/heads/main","note":"…"}

# Grant it credentials exactly as for a keyed application, then in the job:
#   (GitHub Actions: permissions: id-token: write, and request the token with audience=pamv1)
curl -s https://pam.example/v1/app-secrets/7 -H "Authorization: Bearer $OIDC_TOKEN"
```

- **What is checked**: an RS256 signature by one of the issuer's published
  keys; `iss` exactly the configured issuer; `aud` containing the configured
  audience; an expiry; and a `sub` that is **exactly** one application's
  `oidc_subject`. Bound to GitHub's pull-request subject
  (`repo:…:pull_request`), the response carries a `warning` and the hygiene
  report names the application: every pull-request workflow in
  the repository presents that subject. There are no patterns — a branch, an environment or a
  service account is one application; a second gets a second.
- **The keys come from your configuration**, or from the configured issuer's
  discovery document — never from the token. They are cached for five
  minutes, and a key rotation at the issuer is picked up on the first token
  signed by the new key.
- **Everything after that is the same**: default-deny grants, and the
  retrieval audit, which says `auth:oidc`.
- **A refused token is `401`** with no reason, throttled like a guessed key
  (`api.auth_failed surface:app`); the reason is in the server log
  (`application workload token refused`).
- **Choose the audience deliberately.** It is what stops a token the same
  issuer minted for some *other* service from working here; do not reuse one
  your pipelines already send elsewhere.
- **One issuer and one audience per deployment**, RS256 only. A token is
  usable until it expires — minutes, for the issuers this is for — so keep
  job logs from printing it.
- Not verified against a live GitHub or Entra tenant in this repository's
  tests, which run their own issuer.

Console: *Work with Application Secrets* (menu 15) → F6, **OIDC subject**.

---

## 8. Break-glass procedure

For emergencies when the normal admin path is unavailable.

1. **Prepare** (before you need it):
   ```bash
   openssl rand -base64 30                      # the emergency key
   echo -n "<that-key>" | ./pam-server -hashkey  # → PAM_BREAK_GLASS_KEY_HASH
   ```
   Configure only the hash. Seal the plaintext key in an envelope / physical safe
   (dual control recommended).
2. **Use** in an emergency: present the sealed key as `X-API-Key` (or SSH proxy
   password). It grants `admin` immediately.
3. **It is loud:** every break-glass request is logged (`WARN BREAK-GLASS access`)
   and written to the audit trail as actor `break-glass` (blinking red in the
   portal's audit screen).
4. **After the incident:** rotate the emergency key (new hash), rotate any
   revealed credentials, and review the audit trail.

### Break-glass v2: M-of-N quorum unseal

Instead of a single sealed key, split it among **custodians** so no one person
can invoke break-glass alone. Split the key offline (the server never sees the
shares):

```bash
echo -n "<emergency-key>" | PAM_BREAK_GLASS_SHARES=5 PAM_BREAK_GLASS_THRESHOLD=3 ./pam-server -split-key
# → 5 hex shares; any 3 reconstruct the key. Give one to each custodian.
```

Configure the server with the key's hash and the threshold:
`PAM_BREAK_GLASS_KEY_HASH=<hash>`, `PAM_BREAK_GLASS_THRESHOLD=3`. In an emergency,
custodians each POST their share:

```bash
curl -X POST https://PAM_HOST/api/breakglass/unseal -d '{"share":"<hex-share>"}'
# → {"collected":1,"needed":3} … until the 3rd:
# → {"token":"pamt_…","role":"admin","expires_at":"…"}
```

```mermaid
sequenceDiagram
    participant C1 as Custodian 1
    participant C2 as Custodian 2
    participant C3 as Custodian 3
    participant P as pam-server
    Note over P: holds only the SHA-256 of the key
    C1->>P: POST /api/breakglass/unseal with a share
    P-->>C1: collected 1, needed 3
    C2->>P: a share
    P-->>C2: collected 2, needed 3
    C3->>P: a share
    P->>P: rebuild the key and compare its hash
    P-->>C3: an administrator session that expires by itself
    Note over P: every unseal and every request after it is audited, and alerted
```

The reconstructed key is verified against the configured hash; a valid quorum
yields a **short-lived admin session** (`PAM_BREAK_GLASS_TTL_MIN`, default 15 min)
that auto-expires. Every unseal and every subsequent break-glass request is
audited (`breakglass.unseal` / `breakglass.access`) and, if `PAM_ALERT_WEBHOOK`
is set, **alerted in real time**. Keep custodians and their shares under dual
control, and run periodic drills.

### Rotating the vault key

To rotate the local master key (re-encrypt every secret under a new key), run the
maintenance command **offline** (nothing else writing secrets):

```bash
export PAM_MASTER_KEY=<current-key>
export PAM_NEW_MASTER_KEY=$(./pam-server -genkey)
export PAM_DATABASE_URL=postgres://…
./pam-server -rotate-kek   # → "rotated N secrets; set PAM_MASTER_KEY to the new key and restart"
```

Then set `PAM_MASTER_KEY` to the new key and restart. The rotation is recorded in the
audit trail before it opens a secret (`vault.kek_rotation_started`) and again when it is
done (`vault.kek_rotated`, with the old/new KEK ids and the secret count); it does not start
if the first cannot be written, and exits non-zero if the second cannot.

`-rotate-kek` also **migrates between KEK providers** — the current KEK is read
from the usual `PAM_KEK_*` / `PAM_MASTER_KEY`, and the target from the parallel
`PAM_NEW_KEK_*` / `PAM_NEW_MASTER_KEY` set (provider defaults to `local`). For
example, to migrate a local master key to AWS KMS:

```bash
export PAM_MASTER_KEY=<current-local-key>          # current KEK (local)
export PAM_NEW_KEK_PROVIDER=aws-kms                 # target KEK (KMS)
export PAM_NEW_KEK_AWS_KEY_ID=… PAM_NEW_KEK_AWS_REGION=…
export PAM_DATABASE_URL=postgres://…
./pam-server -rotate-kek
# then run the server with PAM_KEK_PROVIDER=aws-kms + PAM_KEK_AWS_* and restart
```

Within a single Vault-Transit / KMS key, day-to-day rotation is handled by the
KMS itself; use `-rotate-kek` to change the *version envelope* or migrate providers.

#### What a rotation covers — and the one thing it cannot

`-rotate-kek` re-wraps **all four** kinds of vaulted secret, and the list is
exhaustive on purpose: anything missed is a secret the server can no longer
decrypt after you switch keys.

| Secret | Bound by | Symptom if it were missed |
|---|---|---|
| Credentials | `CredentialAAD` | Sessions fail at JIT decryption |
| Shared accounts | `SharedAccountAAD` | Every target holding the account fails at JIT decryption |
| TOTP enrollments | `MFAAAD` | Enrolled users cannot complete MFA |
| Secret config values (LDAP bind password, SSO client secrets) | `ConfigAAD` | Directory login breaks |
| **Key custody** — SSH proxy host key, Zero Standing Privilege CA key, and the broker audit-chain HMAC key + signing seed when custody-held | `KeyMaterialAAD` | **The server refuses to start** (host/CA keys), or the broker's audit chain can no longer be verified |

If the server refuses to start after a rotation, do **not** delete the `key_material` rows
to get past it: that regenerates the SSH host key and the CA, which is indistinguishable from
a machine-in-the-middle to every operator and every issued certificate. Roll back to the old key
instead.

The rotation is **resumable**: a secret that already decrypts under the new key
is skipped, so an interrupted run can simply be run again rather than leaving a
half-rotated store.

> ⚠️ **Keep the old KEK for as long as you keep sealed recordings.** A sealed
> session recording (`PAM_RECORDING_ENCRYPT*`) carries its own data key wrapped
> **inside the file** by whichever KEK was current when it was written, so a KEK
> rotation does not re-wrap it — and `-rotate-kek` deliberately does not try.
> Rewriting a recording would change its bytes, and the SHA-256 of those exact
> bytes is what the audit trail and the recording hash chain hold; re-wrapping
> would make every archived recording read as *never audited*, destroying the
> tamper evidence the sealing exists to provide, in order to save a key. The
> command counts sealed recordings and warns you by name of the KEK they still
> need. Discard that key and those recordings become permanently unreadable.

**DoubleLocked credentials need none of this.** A credential's
DoubleLock protection (§6, "DoubleLock") is deliberately never wrapped by
the KEK at all — it is a second, independent encryption keyed directly by
the DoubleLock password, not by anything `-rotate-kek` touches. Run
`-rotate-kek` freely; every DoubleLocked credential comes through unaffected
and you do not need to retain the old key on their account.

### On-prem HSM (PKCS#11 KEK)

For a hardware security module, the AES wrapping key lives *inside* the HSM and
data keys are wrapped/unwrapped there — the KEK never leaves the token. This
provider needs cgo and the vendor PKCS#11 module, so it is **not** in the default
static image; build with the tag (`go build -tags pkcs11`) or use
`deploy/docker/Dockerfile.pkcs11`. There is no published PKCS#11 image — you
build it, so pass the same build arguments the release pipeline passes the
default one, or the container reports `pam-server dev (none)` from `-version`,
from its startup log and from `pam_build_info`, and you lose the ability to tell
which build an HSM-backed deployment is running:

```bash
docker build -f deploy/docker/Dockerfile.pkcs11 \
  --build-arg VERSION="$(git describe --tags --always)" \
  --build-arg COMMIT="$(git rev-parse HEAD)" \
  -t pamv1:pkcs11 .            # from the repo root
```

Example with [SoftHSM2](https://www.opendnssec.org/softhsm/)
(swap in your vendor module for a real HSM):

```bash
softhsm2-util --init-token --free --label pamv1 --pin 1234 --so-pin 5678
# create an AES-256 wrapping key labelled pamv1-kek (pkcs11-tool, or your HSM's tooling)

export PAM_KEK_PROVIDER=pkcs11
export PAM_KEK_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
export PAM_KEK_PKCS11_PIN=1234
export PAM_KEK_PKCS11_KEY_LABEL=pamv1-kek
export PAM_KEK_PKCS11_TOKEN_LABEL=pamv1
```

Mount the vendor module read-only into the container. Integrity of the vault token
is still provided by the inner AES-256-GCM layer, so the HSM only handles the
confidentiality of the data keys.

---

## 9. Logs & audit

PAMv2 produces **two** independent streams — keep them both:

Around those two streams, this is everything that ends up as evidence and where
it lives:

```mermaid
flowchart LR
    s["A session<br/>SSH · database · desktop"] --> rec["Recording<br/>a file in PAM_RECORDING_DIR"]
    c["A brokered command<br/>WinRM · Kubernetes"] --> tr["Transcript<br/>same directory"]
    s --> au
    c --> au
    m["Anything an administrator<br/>or the system changes"] --> au[("Audit trail<br/>in the database")]
    rec -. "its SHA-256" .-> au
    tr -. "its SHA-256" .-> au
    au --> chain["Hash chain and signed head<br/>always (PAMv2's Phase 6)"]
    au --> siem["Your SIEM<br/>syslog, or OCSF export"]
    au --> rep["Reports · the NIS2 report ·<br/>certification campaigns"]
    p["The process itself"] --> log["Operational log<br/>stdout"]
```

### 9.1a Login banner and recording consent

Two texts a privacy regime expects a PAM to show, WALLIX's *Connection
messages*, per language:

- **The login banner** (`PAM_BANNER_LOGIN`) is shown **before**
  authentication: SSH clients print it before the password prompt (the
  RFC 4252 pre-auth banner), and the portal shows it on the Sign On
  screen (`GET /api/banner` is public for exactly that reason; it exposes
  the two texts and nothing else).
- **The session notice** (`PAM_BANNER_SESSION`) is the recording
  acknowledgement. On an SSH session it is printed to the operator before
  anything from the target and written into the recording, so the `.cast`
  opens with it; audited `session.consent … mode:printed`. On an RDP/VNC
  desktop there is no stream to print into, so the portal asks first: the
  token request is answered `428` with the text until the operator clicks
  OK, and only then is a token minted — audited `session.consent …
  mode:acknowledged`. A refusal mints nothing. Both rows carry
  `banner_sha256:`, so the trail names WHICH text was shown.

Per-language variants: `PAM_BANNER_LOGIN_ES`, `PAM_BANNER_SESSION_FR`, and
so on (the portal sends the browser's language; `es-MX` falls back to `es`,
then to the default; the SSH proxy always uses the default). `\n` in a value
is a line break. Database sessions and WinRM have no banner mechanism of
their own and show none.

**Since the review of 274–280:**

- The SSH session notice is printed on **stderr**. On stdout it corrupted SFTP,
  scp and the output of `ssh target command > file`.
- With a session notice configured, a desktop opens only with a token from
  `/api/rdp-token` or `/api/vnc-token`, which is where the notice is
  acknowledged. An API key or a session-MFA ticket in the tunnel URL is refused
  (`authz.denied reason:consent-required`).
- If only language variants are set (`PAM_BANNER_SESSION_ES` with no default),
  the first variant is shown for every other language rather than nothing.

### 9.1 Operational logs (stdout)

Structured [slog](https://pkg.go.dev/log/slog) lines, one per event, tagged with
`service=` so you can filter per component. Set `PAM_LOG_FORMAT=json` (default)
for a SIEM, or `text` for humans; set verbosity with `PAM_LOG_LEVEL`.

| `service` | Emits |
|---|---|
| `server` | Startup, listening addresses, shutdown |
| `api` | One line per HTTP request (method, path, status, actor, duration), auth failures, `authz` denials, audit mirror |
| `proxy` | Connection authenticated, session started/ended, denials, upstream errors |
| `store` | Postgres connect; per-query trace at `debug` (SQL + duration + rows, **never** arguments) |

Example (JSON):

```json
{"time":"…","level":"WARN","service":"api","msg":"authorization denied","actor":"bob","role":"auditor","method":"POST","path":"/api/targets"}
{"time":"…","level":"INFO","service":"proxy","msg":"session started","actor":"alice","target":"web-01","cred_user":"root"}
```

Collect them where the platform puts stdout: `docker compose logs pam`,
`kubectl -n pamv2 logs deploy/pam-server`, or your log shipper. **PostgreSQL** logs
connections/disconnections in its own container (`docker compose logs db`).

Secrets are never logged: the vault does not log secret operations, and the store
query tracer logs SQL text only, never argument values.

### 9.2 Audit trail (database)

The security record of *who did what*. Read it via the API or the portal's
**Display Audit Trail** screen. Every row written by a
session — through a proxy (SSH, telnet, proxied WinRM, PostgreSQL, SQL Server)
or hosted by the API server (a portal desktop, a REST WinRM run, a brokered
exec, a Kubernetes operation) — ends with
`session:<id>`, the same id *Work with active sessions* lists, so filtering the
trail for that one field gives you everything a session did and nothing a
concurrent one did. If your SIEM has rules anchored on the **end** of a
detail, update them; rows from before the upgrade carry no id.

```bash
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/audit?limit=100"
```

Actions include: `target.create/delete`, `credential.create/reveal/delete/rotate/reconcile`,
`user.create/delete`, `access.request/approve/deny/denied`, `authz.denied`,
`breakglass.access/unseal`, `session.start/record/end/denied/error`. The actor is
the real username (or `bootstrap-admin` / `break-glass` / `system-scheduler`).

**Incident-report export (NIS2 Art. 23).** Produce a scoped, tamper-evident slice
of the audit trail for a regulator. The response carries a SHA-256 over the exact
event list (JSON `sha256` field + `X-PAM-Export-SHA256` header) so the file's
integrity can be re-verified later.

```bash
# JSON, a time window, with the integrity digest
curl -H "X-API-Key: $PAM_API_KEY" \
  "http://localhost:8080/api/audit/export?since=2026-07-19T00:00:00Z&until=2026-07-19T06:00:00Z"
# Scope to an actor/action; CSV for a spreadsheet
curl -H "X-API-Key: $PAM_API_KEY" \
  "http://localhost:8080/api/audit/export?actor=break-glass&format=csv" -o breakglass.csv
```

See the [NIS2 Compliance Pack](NIS2-COMPLIANCE.md) for the full Art. 21 control
matrix and the Art. 23 reporting workflow, and §9.2b below for a live report
against that same matrix rather than a raw event slice.

**One export, a signed pack.** `GET /api/audit/export?format=pack` (with `since`, `until`,
`actor`, `action`) answers the one trail's period as an evidence pack signed by the trail's
signer; check it anywhere with `pam-server -verify-export pack.json -trust <kid>` (a scoped pack
is a selection: its rows are checked, its completeness is the signer's word).

**Tamper-evident audit trail.** Since PAMv2's Phase 6 every audit event is chained: each
is HMAC-linked to the one before it, so any edit, reorder or mid-history deletion is detectable.
The chain is the agent broker's (`internal/auditchain`), and its keys are in shared custody,
sealed by the KEK (`audit_hmac_key`, `audit_sign_seed`); `PAM_AUDIT_HMAC_KEY` and
`PAM_AUDIT_SIGN_SEED`, when set, seed them the first time:

```bash
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/audit/verify
# → {"ok":true,"broke_at_id":0,"trail":{"ok":true,"count":…},"before":{…}}
```

The trail's first row (`audit.trail_opened`) names the head of the keyed chain written before
it, which `PAM_AUDIT_HMAC_KEY` keeps verifying (`"before"`); rows written unchained before
either stay as they are.

The HMAC chain catches edits, reorders, and mid-history deletions, but **not tail
truncation** (deleting the newest events leaves a shorter, still-valid chain). To
catch that, periodically fetch and archive the **signed head**:

```bash
curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/audit/head > head-$(date +%F).json
# → {"head":{"last_id":12345,"head":"…","kid":"…","sig":"…","ts":"…"},"public_key":"…","lineage":[…]}
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/audit/verify?min_last_id=12345"
# → 409 when the trail no longer reaches the archived head's last_id
```

The head is signed by the signer in force: the root seed in key custody until the agent broker
rotates it (`POST /api/audit/signer/rotate` on its listener), then the key the lineage names.
`lineage` lists them root first, each handed over to by the one before, so a head archived
before a rotation still checks against the key it was signed with.

Store each checkpoint out-of-band (a WORM bucket, a ticket, a signed email). Later,
if the current chain no longer reproduces a stored checkpoint's signed
`(last_id, head)` — verified against the published `public_key` — the tail was
truncated. This is the same signed-head mechanism the broker chain exposes at
`GET /v1/audit/head`.

**Checkpoints, written for you** (PAMv2's Phase 25). The `curl` above is a schedule
you have to remember to write, and a deployment that never wrote one finds out when
it is too late to have. Give the server a directory and it keeps the heads itself:

```bash
export PAM_AUDIT_CHECKPOINT_DIR=/checkpoints     # its own volume; see below
export PAM_AUDIT_CHECKPOINT_INTERVAL_MIN=60      # 1 to 1440; the first at start
```

- **What is written.** One file per checkpoint, `checkpoint-<UTC>-<row>.json`: the body
  of `GET /api/audit/head` (the signed head, the signer's public key and lineage) and what
  the trail said of the checkpoint before it. One replica writes at a time. While nothing
  has happened in the trail, nothing is written. Each checkpoint is first a row of the
  trail, `audit.checkpoint`, carrying the signed head itself: if you stream the trail to a
  SIEM, every head lands there too, a second place outside the database.
- **Where to put it.** The directory is worth exactly as much as it is out of reach of
  whoever could delete rows: a volume the database's administrators cannot write to, and
  write-once storage at best. A directory beside the database's own files protects
  against nobody.
- **What reads it back.** Before each new checkpoint, which makes the first pass the
  check at start, and at every `GET /api/audit/verify`, the trail is asked whether it
  still holds the row the newest checkpoint names, with the HMAC it names. The newest is
  the one of the **highest row** its signed head names, not of the latest file name (a
  name's time is in no signature). Only checkpoints this server's own signers signed are
  believed; a file whose name names another row than its head, anything that is not a
  regular file, and any other file with a checkpoint's name are listed as `passed_over`
  and ignored. A file is written once, created where it stays (it works on append-only
  storage), and never over another.

  ```bash
  curl -H "X-API-Key: $PAM_API_KEY" http://localhost:8080/api/audit/verify
  # → {"ok":true,…,"checkpoint":{"file":"checkpoint-20261216T100000Z-12345.json","last_id":12345,"reach":"reached",…}}
  # → 409 {"ok":false,…,"checkpoint":{…,"reach":"unreached","detail":"row 12345 is gone: the chain ends before it"}}
  ```

  `reach` is `reached`, `cut` (the row was removed by retention behind a signed anchor,
  which is not a loss) or `unreached`. A `cut` is believed only when the chain verifies
  from the anchor, which needs the retention's own row naming it: an anchor somebody set
  in the database is not a cut.
- **When the trail does not reach its checkpoint**: a row, `audit.checkpoint_unreached`
  (a detection finding in the SIEM stream), an alert of the same name, the counter
  `pam_audit_checkpoint_unreached_total`, an error in the log, `409` from the
  verification, and a next checkpoint that records that its predecessor was not reached.
  **The server still starts.** That is decided on purpose: after a restore from a backup
  the trail is rightly shorter than the newest checkpoint, and a server that refused to
  start would turn a restore into an outage, and would give whoever can delete rows a way
  to take the PAM down. It cannot tell a restore from a deletion, and says what it found;
  you know which you did. Alert on the counter. It goes on saying so, at every pass and
  every verification, until the checkpoints the trail no longer reaches are moved out of
  the directory: after a restore you meant, move them to an archive of their own.
- **Checked without the server.** With the files and a key you trust (the `public_key` of
  `GET /api/audit/head`, or its `kid`, archived when the deployment was made):

  ```bash
  pam-server -verify-checkpoints /checkpoints -trust <public key or kid>
  #   ok    checkpoint-…-12345.json: row 12345, head 9c1f…, signed by kid a281…, anchored by kid a281…
  #   FAIL  checkpoint-…-12890.json: …; ROWS WERE LOST BEFORE IT: the trail did not reach checkpoint-…-12345.json …
  # exit status 1 unless every file verifies
  ```

  It also fails when a file was altered, when nothing you trust signed it (a key you trust
  anchors the keys it endorsed after it, never one above it in a file's lineage), and when
  a file was taken out of the middle. A checkpoint is an archived head too: pass one to
  `pam-server -verify-export PACK -head checkpoint-….json`.
- **Retention still cuts.** A checkpoint that names a row retention has since removed
  behind its anchor (`PAM_AUDIT_RETENTION_DAYS` with `PAM_RETENTION_ARCHIVE_DIR`) reads as
  `cut`, not as a loss.
- **What it does not do.** It does not protect the files: somebody who can delete rows
  *and* files in the directory leaves nothing to compare. And a checkpoint vouches for
  the trail up to its row only: rows written and deleted between two checkpoints are
  not seen, which is what the interval is for.

**Streaming to a SIEM.** To feed a SIEM (Splunk, QRadar, Sentinel, …)
continuously rather than exporting on demand, point PAMv2 at a syslog/CEF
collector:

```bash
export PAM_AUDIT_FORWARD_ADDR=siem.internal:514
export PAM_AUDIT_FORWARD_PROTO=udp          # or tcp, or tls (syslog over TLS, RFC 5425)
export PAM_AUDIT_FORWARD_FORMAT=rfc5424      # or cef (ArcSight), or leef (IBM QRadar)
# For tls: verification is ALWAYS on (there is no insecure switch — this stream
# is your evidence). Optionally pin the collector's CA; empty = system roots.
export PAM_AUDIT_FORWARD_CA=/etc/pam/siem-ca.pem
```

Every audit event is then streamed as it is written, in order. Over `tls` the
syslog format uses the octet-counted framing RFC 5425 requires (rsyslog's
`imtcp` with TLS and syslog-ng accept it natively); `cef` and `leef` records
stay newline-delimited on every transport, which is what ArcSight and QRadar
collectors expect. The forwarder
tracks a **durable cursor** (the last event it delivered, persisted in the
settings table), so a restart of PAMv2 resumes where it left off, and a collector
outage means the backlog is delivered once it comes back (the cursor only advances
after a successful send). **Syslog has no acknowledgement, so a send can succeed and
the records still not arrive.** Over `udp` nothing says whether they did. Over `tcp`
and `tls`, PAMv2 sees a collector that closed the connection, as it does when it
restarts, and connects again before it sends; a batch that is on its way at that moment
can still be lost. PAMv2's own trail keeps every row: compare against it, or send to an
HTTPS collector (`PAM_SIEM_URL`, with the agent broker on), which answers each batch. In
a multi-replica
deployment one replica streams, under a **lease** in the settings table that the others
take over when it lapses (the agent broker's engine since PAMv2's Phase 6), so you get one
stream, not one per pod. Enabling it starts from the current head (it does not flood the
SIEM with all prior history). A collector that keeps failing is recorded in the trail
(`siem.export_failed`, `siem.export_recovered`) and alerted, with a backoff of up to five
minutes between attempts. When `pam-server` runs the agent broker, the stream is one for both
programs: set these settings or the agent broker's `PAM_SIEM_URL` / `PAM_SIEM_SYSLOG` (OCSF to an
HTTPS collector or over syslog on TLS), not both; `GET /api/siem/status` on the agent broker's
listener reports it.

**What a SIEM rule matches on.** Every record names its source as `PAMv1`, the
predecessor's name, which the event formats kept: the CEF header is
`CEF:0|PAMv1|PAMv1|1|<action>|…`, the LEEF header `LEEF:2.0|PAMv1|PAMv1|1|<action>|…`,
the syslog APP-NAME is `PAMv1`, and an OCSF event's `metadata.product` is
`{"name": "PAMv1", "vendor_name": "PAMv1"}`. Match on these, and on the action
(the CEF signature, the LEEF event id, the OCSF `activity_name`).

**Searching what happened** (PAMv2's Phase 17). People's sessions and AI agents' runs
are kept in one index as the trail is written: who, target, protocol, when it started and
ended, its outcome (`open`, `ended`, `refused` for a person; `executed`, `denied`, `failed`
for a run) and whether a recording exists. A refusal is every door's: the SSH gateway's for
an `ssh`, `tcp`, `winrm` or `telnet` target, the database proxies', the viewer's (since
v0.3.1 the gateway's are counted too). Search it in the console (menu **49**, *Work with
what happened*) or the API, newest first, in pages:

```bash
curl -H "X-API-Key: $KEY" "http://localhost:8080/api/history?target=db-01&recorded=true&from=2027-01-01T00:00:00Z"
curl -H "X-API-Key: $KEY" "http://localhost:8080/api/history?kind=agent&outcome=denied"
curl -H "X-API-Key: $KEY" "http://localhost:8080/api/audit?actor=bob&action=session.*&before_id=4812"
```

An auditor (`read_audit`) searches everyone's; anyone else finds only their own sessions,
and is refused a search of someone else's. Every search is a row of the trail
(`history.search`). The first start after the upgrade builds the index from the trail
already there. The audit list takes the same kind of filters: `actor`, `action` (a prefix
ends in `*`), `since`, `until`, and `before_id` to page.

**Retention.** Recordings and audit rows grow without bound unless you
prune them. A leader-locked worker (one replica per tick) sweeps when the server
starts and then on a schedule (the sweep at start since PAMv2's Phase 32: until then a
server restarted more often than the interval never swept at all):

```bash
export PAM_RECORDING_RETENTION_DAYS=90    # delete recordings older than 90 days
export PAM_AUDIT_RETENTION_DAYS=365       # delete audit rows older than a year
export PAM_RETENTION_INTERVAL_HOURS=24    # sweep daily (default)
```

Recording pruning preserves the `.chain` head (and any non-recording file), so it
never corrupts the recordings' hash chain. **The audit trail is cut behind a signed
anchor** (PAMv2's Phase 17), and only with an archive directory (below): each sweep seals
the aged rows (at most 50,000 a sweep) as an evidence pack signed by the trail's signer,
writes it beside the head it ends at (`audit-cut-<id>-<time>.pack.json` and
`.head.json`), records the cut as a row of the trail (`audit.trail_cut`, naming the
anchor, the pack and its SHA-256), and only then deletes the rows. From then on
`GET /api/audit/verify` verifies the trail from that anchor: the first row kept links to
the archived head, and the anchor is believed only because a verified row names it. An
archive verifies offline against its head:

```bash
pam-server -verify-export audit-cut-1234-20270101T000000Z.pack.json \
  -head audit-cut-1234-20270101T000000Z.head.json -trust <signer kid>
```

Without an archive, a directory or an evidence bucket that keeps the archive
([§9.2a](#92a-evidence-on-write-once-storage)), the worker deletes nothing and logs why.
Both windows default to `0` (keep forever).

**Archive to WORM before pruning.** Deleting evidence is only
acceptable once it is safely somewhere else. Point the worker at an archive
directory — an S3 Object Lock mount, a WORM appliance, any write-once volume —
and pruning becomes archive-then-prune:

```bash
export PAM_RETENTION_ARCHIVE_DIR=/mnt/worm/pamv1
```

- Aged audit rows are exported as **JSON Lines** (one complete event per line, so
  a truncated file still parses up to the break) and aged recordings are **moved**
  there instead of destroyed — the artifact and its hash-chain membership survive.
- **The prune runs only if the archive succeeded.** A full or unwritable archive
  costs you disk space, never the trail: the worker logs an error and deletes
  nothing.
- Each export appends `audit.archived` / `recording.archived` naming the file and
  stamping the **SHA-256 of the bytes on disk**, so an auditor re-hashes the
  archive and proves it is what was removed.
- Files are written once (`O_EXCL`, mode `0400`) and never overwritten. PAMv2
  can't make your storage immutable — that's the mount — but it will not replace
  an archived artifact.
- **With the HMAC chain on you now still get the scheduled export**; only the
  delete stays manual (re-anchor the chain, then reclaim the space).

### 9.2a Evidence on write-once storage

PAMv2's Phase 32. The advice above, *a WORM bucket*, is now something the server follows
itself. Checkpoints, the archive retention writes and sealed recordings went to a
directory, and a directory is as safe as whoever can delete in it. Name an **S3 bucket
with Object Lock** and the server writes each of them there too, once, locked in
**compliance mode** until a retention date: nobody removes it before that date, not the
bucket's administrators, not the account's root, not this server's own credentials.

```bash
export PAM_EVIDENCE_S3_BUCKET=pam-evidence
export PAM_EVIDENCE_S3_RETAIN_DAYS=2555            # seven years; required, and final for each object
export PAM_EVIDENCE_S3_STORE=checkpoints,archive,recordings   # the default: all three
export PAM_EVIDENCE_S3_ENDPOINT=https://s3.eu-west-1.amazonaws.com   # or https://minio.corp:9000
export PAM_EVIDENCE_S3_REGION=eu-west-1
export PAM_EVIDENCE_S3_PREFIX=pam/prod             # optional
export PAM_EVIDENCE_S3_ACCESS_KEY=…  PAM_EVIDENCE_S3_SECRET_KEY=…   # or neither: the AWS default chain
```

**What goes there, and what stays on disk.** Each kind is a choice (`PAM_EVIDENCE_S3_STORE`),
and the bucket is added beside the directories, never instead of a local write:

| Kind | Key | When | The local copy |
|---|---|---|---|
| `checkpoints` | `<prefix>checkpoints/checkpoint-<UTC>-<row>.json` | every checkpoint (Phase 25), the same bytes as the file | `PAM_AUDIT_CHECKPOINT_DIR` is optional with the bucket. Set both and both are written, and the trail is held to the newest checkpoint of the two |
| `archive` | `<prefix>archive/audit-before-….jsonl`, `audit-cut-<id>-<UTC>.pack.json`, `.head.json` | each retention sweep, before anything is deleted | `PAM_RETENTION_ARCHIVE_DIR` is optional with the bucket: the trail is cut behind the bucket's archive alone. Set both and both are written; either failing deletes nothing |
| `recordings` | `<prefix>recordings/<file name>` | as each recording is closed, sent off the session's path | Always written: a session streams to disk and is played back from there. The bucket gets the finished file, as it is on disk (sealed when `PAM_RECORDING_ENCRYPT` is on). Retention removes a local recording only once the bucket holds the same bytes |

With `archive` but not `recordings`, an aged recording still goes to
`recordings/<name>` before retention removes it from disk.

**What the server does, and refuses.**

- **It does not start** against a bucket that does not say Object Lock is on
  (`GetObjectLockConfiguration`), that is not there, or that does not answer: what it
  wrote there could be removed. This is unlike a trail that no longer reaches its
  checkpoint, which does not stop the start (Phase 25): that is evidence the server
  reports, this is a setting that is wrong.
- **Each object is written once**: `If-None-Match: *`, with the retention date and mode on
  the write itself (not the bucket's default), a SHA-256 checksum the bucket checks
  (and `Content-MD5`, except in the [FIPS build](FIPS.md), which sends the
  checksum alone). A name the bucket already holds with the same bytes is left as it is; with
  other bytes it is refused and said. A recording is sent only while its bytes are those
  its row in the trail names.
- **Reading back lists every version** (`ListObjectVersions`): a delete marker, which S3
  lets anyone with `s3:DeleteObject` place even on a locked bucket, hides no checkpoint
  from the server. Only checkpoints this server's signers signed are believed, as from a
  directory. `GET /api/audit/verify` says where the newest came from:
  `"checkpoint":{"file":"…","source":"bucket","reach":"reached",…}`.
- **When the bucket fails a write**: a checkpoint is `audit.checkpoint_failed`
  (`stage:bucket`) and an alert; the archive is an error in the log and nothing is
  pruned; a recording is tried again with a growing wait, and one that still cannot be
  sent (or that the bucket refuses for what it is) is `recording.bucket_failed` and an
  alert, and its local file stays.
- **Each place is read and written on its own.** A bucket that does not answer, or a
  directory that is gone, is `audit.checkpoint_failed` (`stage:read place:…`) and an
  alert at every pass, and named under `checkpoint.unreadable` at the verification;
  the trail is held to the newest checkpoint of the places that could be read. A
  checkpoint object that cannot be read is passed over and named, never a refusal of
  the check.
- **A sweep sends what the keeper did not**, at start and every ten minutes on one
  replica, retention on or off: every recording on disk the bucket does not hold, as
  the bytes its row in the trail names. One that is not those bytes is refused and said
  (`recording.bucket_failed`, once); one no row names yet is left for a later sweep.
  Retention sends an aged recording the same way, and keeps on disk one no row names.
- **Nothing else reaches the bucket.** No route lists, reads or removes what is there; the
  client the server holds has no call that removes (`TestTheBucketCannotRemove`); the
  settings are environment only, never a stored setting a console could change. AI agents
  get nothing: no tool, no route.

**Making the bucket.** Object Lock is chosen when a bucket is made:

```bash
aws s3api create-bucket --bucket pam-evidence --object-lock-enabled-for-bucket \
  --create-bucket-configuration LocationConstraint=eu-west-1
mc mb --with-lock local/pam-evidence          # MinIO
```

Give the server's credentials what it uses and nothing that removes:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
   "s3:GetBucketObjectLockConfiguration", "s3:ListBucket", "s3:ListBucketVersions",
   "s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:GetObjectVersion"],
 "Resource": ["arn:aws:s3:::pam-evidence", "arn:aws:s3:::pam-evidence/*"]}]}
```

Not `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention` or
`s3:PutBucketObjectLockConfiguration`. A compliance-mode lock refuses a delete of a
locked version whatever the policy says; the policy keeps the delete markers away too.

**Checked without the server.** The offline checks read the bucket by an `s3://` address,
with the endpoint, region, prefix and keys of `PAM_EVIDENCE_S3_*` in the environment (keys
that can only read are enough):

```bash
pam-server -verify-checkpoints s3://pam-evidence -trust <public key or kid>
#   (the prefix's checkpoints/, every version of each; or s3://pam-evidence/<key> for one)
pam-server -verify-export s3://pam-evidence/pam/prod/archive/audit-cut-1234-20270101T000000Z.pack.json \
  -head s3://pam-evidence/pam/prod/archive/audit-cut-1234-20270101T000000Z.head.json -trust <kid>
#   an object's version by ?versionId=…
```

**Worth knowing.**

- The retention date is fixed at the write: a compliance-mode lock can be extended, never
  shortened, by anyone. Recordings are the large kind; leave them out of
  `PAM_EVIDENCE_S3_STORE` if a locked copy of each costs more than it is worth to you.
- The bucket does not encrypt what the server sends: turn on `PAM_RECORDING_ENCRYPT`
  (the start warns without it when recordings go there) and the bucket's own encryption.
- `http://` endpoints are refused unless `PAM_EVIDENCE_S3_ALLOW_HTTP=true` (a store on
  loopback or a test's): the server deletes local evidence and cuts the trail on the
  bucket's word, and over plain http anyone on the path could give it. A private CA for an
  https endpoint is the system's trust store (`SSL_CERT_FILE`).
- `PAM_EVIDENCE_S3_RETAIN_DAYS` shorter than `PAM_RECORDING_RETENTION_DAYS` stops the
  start when recordings go to the bucket: their lock must outlast the copy on disk. A
  name the bucket holds with no lock running past now (put without one, or run out) is
  written again as a new, locked version before anything local is removed, and a
  bucket that answers a write without keeping its lock is not believed.
- Every call to the bucket has a deadline (a minute; ten for a recording's upload), so
  a bucket that never answers holds no pass and no verification.
- In the FIPS build the secret key must be 10 characters at least: SigV4's first key is
  `AWS4` and it, and the module refuses an HMAC key under 112 bits.
- Proven on a real MinIO with Object Lock in CI (`real-software`,
  `evidence-worm.sh`): a checkpoint, an archive and a recording each land locked, a
  delete before the date is refused by MinIO itself, and the trail is checked against the
  checkpoint read back from it.

### 9.2b A live NIS2 compliance report

The exports above hand over a raw slice of the audit trail; a regulator or
auditor usually wants it **mapped to the controls it's supposed to evidence**.
`GET /api/compliance/nis2` produces a canned report against the same Art.
21(2) matrix as the [NIS2 Compliance Pack](NIS2-COMPLIANCE.md) §1, scoped to a
time window:

```bash
curl -H "X-API-Key: $PAM_API_KEY" \
  "http://localhost:8080/api/compliance/nis2?since=2026-07-01T00:00:00Z&until=2026-08-01T00:00:00Z"
```

Each control comes back with its **status** — `implemented` or `partial`,
architectural, the same as the doc: whether the capability exists, not
whether it happened to fire in this particular window — and, for controls
with a natural audit signal, an `evidence.families` count of matching events
in the window, bucketed by the action's family prefix (`vendor.*` for (d)
supply-chain security, `certification.*` for (f)/(i), `mfa.*`/`login.*` for
(j), and so on). Control (b) — incident handling — additionally carries the
current `GET /api/audit/verify` result, labeled honestly
`"whole-chain (bounded-range verification is not supported)"`: this report
does not claim to prove the chain was intact *only* during the requested
window, just that it is intact now, end to end. A quiet window on a
window-scoped control is not a finding — it means nothing of that kind
happened, not that the control is broken.

Same conventions as every other evidence export here: `X-PAM-Export-SHA256`
over the exact delivered bytes, deterministic over a fixed window (so
re-running it later for the same dates reproduces the same digest), and the
act of generating it is itself audited (`compliance.nis2_report`). Requires
`CapReadAudit` — the same gate as the raw export and playback. Console:
**F8** from *Display Audit Trail* opens the report screen (since/until
inputs default to the last 90 days; **F9** downloads the JSON).

**Scope, honestly bounded.** Only NIS2 is mapped. PCI-DSS, ISO 27001 and SOX
would each need their own control taxonomy authored by someone who actually
knows that framework — this does not attempt to guess at one, unlike
treating "compliance reporting" as interchangeable across frameworks would
imply. If you need one of those, the building blocks (`ExportAudit`, the
family-prefix bucketing, the digest/audit conventions) are the same ones this
report is built from.

### 9.2c Reports, critical targets and the daily digest

Three questions an operations review asks of a bastion, answered from the
audit trail rather than from a separate counter, so a report can never
disagree with what the auditors see:

- **Who and what went unused?** `GET /api/reports/unused?days=30` lists the
  stored users with no portal sign-in and no connection in the last N days
  (1–366, default 30), and the targets nobody connected to. A user or target
  created inside the window has not had the time to be used, so it is counted
  (`too_new_users`, `too_new_targets`) rather than listed.
- **How much privileged access happened?** `GET /api/reports/connections`
  totals the connections opened over a window (`since`/`until`, RFC 3339,
  default the last seven days, at most 366) by user, target, protocol and UTC
  day. `format=csv` returns one row per connection instead, for a
  spreadsheet; a cell a spreadsheet would run as a formula is prefixed with a
  quote. A connection is a session that opened (`session.start`,
  `db.session.start`, `rdp.connect`, `vnc.connect`); a refused attempt is not
  one.
- **Was a critical system touched?** Mark a target **critical** (`"critical":
  true` on `POST`/`PUT /api/targets`, or the checkbox on the target screens).
  Every session opened to it is then audited `target.critical_connect` and
  alerted through every configured channel — webhook, syslog, email. The flag
  is notification only: it never refuses a session. Clearing it is visible on
  the `target.update` row (`critical:false`).

```bash
curl -H "X-API-Key: $PAM_API_KEY" "http://localhost:8080/api/reports/unused?days=90"
curl -H "X-API-Key: $PAM_API_KEY" -o connections.csv \
  "http://localhost:8080/api/reports/connections?since=2026-09-01T00:00:00Z&format=csv"
```

Both routes need `CapReadAudit`, the gate of the audit trail itself, and each
run is audited `report.view`. Console: main menu **36** (F9 downloads the
CSV).

**Hygiene of the privileged accounts.** The reports above are about
what PAMv2 guards. This one is about PAMv2: who can administer it, and what is
wrong with how those accounts are kept. *Reports* (menu 36) → **F6**, or:

```bash
curl -s "https://pam.example/api/reports/hygiene?days=30&max_admins=5" -H "X-API-Key: $KEY" \
  | jq '{administrators, findings: [.findings[] | {id, severity, subjects}], not_judged}'
```

| Finding | Theme | Severity | Raised when |
|---|---|---|---|
| `dormant_administrator` | hygiene | high | an active administrator left no audit row of their own in the window |
| `disabled_administrator` | hygiene | medium | a deactivated account still holds an administrator role or profile |
| `administrator_without_second_factor` | misconfiguration | high | an active administrator has no confirmed TOTP and no security key |
| `second_factor_not_required` | misconfiguration | medium | `PAM_MFA_REQUIRED` is off |
| `too_many_administrators` | excessive access | medium | active administrators exceed `max_admins` (default 5) |
| `administrator_token_never_expires` | hygiene | medium | an active administrator's token has no expiry |
| `shared_administrator_key_in_use` | hygiene | medium | the bootstrap `PAM_API_KEY` wrote audit rows in the window |
| `dormant_agent_key` | hygiene | medium | an enabled AI-agent key has not authenticated in the window, or ever |
| `workload_binding_unpinned` | misconfiguration | high | an enabled application is bound to GitHub's pull-request subject, so any pull request in that repository can authenticate as it |

- **An administrator** is a stored account whose role *or permission profile*
  holds `manage_users`. `administrators` lists them all, so the number is
  visible even when it is under the limit.
- **Every finding says who it is about and what to do**, in numbered steps
  that name the console menu or the setting; the last step is how to check.
- **`checks` names every check that ran**, and `not_judged` counts what was
  left out on purpose: accounts and keys created inside the window, and
  directory-provisioned administrators, whose second factor is your identity
  provider's and cannot be seen from here.
- **In use means any audit row of the account's own** — a change, an audited
  read, a session, a completed sign-in. Failed logins under the name do not
  count: that is somebody else trying it.
- Reading the report with the bootstrap key is itself a use of the bootstrap
  key. Check `shared_administrator_key_in_use` signed in as yourself.
- It judges stored accounts. A directory user who is an administrator through
  a group mapping has no row until they sign in, and is not counted.
- It is a report: nothing alerts on a finding and nothing fixes one. Each run
  is audited `report.view report:hygiene`.

**The daily digest.** Set `PAM_REPORT_DIGEST_TO` to one or more addresses and
PAMv2 mails a plain-text digest once a day at `PAM_REPORT_DIGEST_HOUR` (UTC,
default 6): the last 24 hours' connections by protocol, user and target,
every connection to a critical target, and the users and targets unused over
the last 30 days. It goes through the alert relay (`PAM_ALERT_EMAIL_SMTP` and
`_FROM` are required). Only one replica sends it, and whether today's has gone
out is read back from the last `report.digest_sent` row, so a restart or a
failover neither repeats nor skips a day. A failed send is audited
`report.digest_failed` and retried an hour later. Under `PAM_OT_AIRGAP` the
digest is refused unless `PAM_OT_AIRGAP_ALLOW` names `PAM_REPORT_DIGEST_TO`,
certifying the relay is inside the enclave.

**Since the review of 274–280:**

- Brokered kubectl operations and REST WinRM commands count as connections,
  and to a critical target they raise the same alert. A kubernetes target never
  opens a session, so before this it always read as unused.
- A sign-in counts as use only once completed: a password accepted while a
  second factor is pending does not.
- Reports read only the audit actions they count, not the whole window.
- Reports match targets by **name**: a target renamed during the window reads
  as unused under its new name, and a name reused for a new target inherits
  the old one's use.
- "Unused" means no completed portal sign-in and no connection. A stored user
  who signs on to the console with their **token** writes no sign-in row, so
  an account that only manages — and never opens a session — is listed here
  although it is in use. The hygiene report (above) counts any
  activity of the account's own instead.

### 9.3 Session recordings

**Encryption at rest.** By default a recording is protected only by its
file permissions — which is a real gap, because the recording holds whatever the
operator typed and saw. Set `PAM_RECORDING_ENCRYPT=true` and each recording is
sealed with its own AES-256-GCM data key, wrapped by the same KEK that protects
your credentials (local, Vault Transit, AWS KMS or a PKCS#11 HSM). Practical notes:

- **Replay is unchanged.** The console player and `GET /api/recordings/{name}`
  decrypt on the way out, and the SHA-256 tamper-evidence check still works because
  the audited hash covers the bytes as stored.
- **Nothing is orphaned.** The format is detected per file, so recordings written
  before you enabled it keep replaying.
- **You lose direct `asciinema` playback** of the raw `.cast`; replay through PAMv2
  (which is the audited path anyway).
- **A KEK outage fails closed** — the session is refused rather than recorded in
  the clear.

**Opaque file names.** Encryption seals the *content*; the file
**name** was still `<timestamp>_<target>_<actor>`, so a backup, a snapshot or
read access to the recording volume told you who reached which system and when
without opening a single file. Set `PAM_RECORDING_OPAQUE_NAMES=true` and
recordings are named `<timestamp>_<random hex>` instead. The mapping does not
disappear — it moves into the audited `session.record` / `winrm.run` event,
where reading it needs `read_audit`, exactly like replaying the recording. The
console's recordings screen (menu 19) resolves it back, so it still lists
Target and Actor per row; `GET /api/recordings` returns the same two fields.
Set both flags together to cover content and metadata. Recordings written under
the old naming keep their names and keep replaying; nothing is migrated. Leave
the flag off and the file name still carries target and actor, so treat the
directory listing itself as metadata worth protecting.

Each proxied session is recorded in [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/)
under `PAM_RECORDING_DIR`, and its SHA-256 is written to the audit trail (tamper
evidence). Replay with [asciinema](https://asciinema.org/): `asciinema play <file>.cast` —
or straight from the console: **Session recordings**, menu **19**,
lists what's on disk and replays a recording in a keyboard-first player (Space
pause, F5 restart, F6 speed). At replay time the server **recomputes the file's
SHA-256 and checks it against the audit trail** (`session.record` / `winrm.run`):
the response carries `X-PAM-Recording-Audited: true|false`, the player shows the
verdict, and the replay itself is audited `session.playback`. The API twin:

```bash
curl -s https://pam.example/api/recordings -H "X-API-Key: $PAM_API_KEY"          # list
curl -sD- https://pam.example/api/recordings/<name>.cast -H "X-API-Key: $PAM_API_KEY" -o session.cast
```

Both need `read_audit` (auditor+). A recording flagged `false` was tampered with,
truncated, or written outside the audited path — treat it as evidence of a
problem, not as evidence of the session.

**Content search.** `GET /api/recordings/search?q=<text>` finds a
string anywhere in the newest 500 SSH recordings' output, case-insensitively —
even text a slow terminal echoed a few bytes at a time, which grepping the raw
`.cast` file would miss, since the search reconstructs the concatenated output
before matching. Each hit reports a sanitized snippet and the playback time
the match starts at; the console's search screen (**F4** from *Session
Recordings*, menu 19) jumps a replay straight there instead of making you
scrub for it. Works over encrypted-at-rest recordings transparently. Same
`read_audit` gate as playback — search discloses nothing a holder could not
already reach by opening each recording in turn — and is itself audited
(`session.search`) with the query, fail-closed: the query is the sensitive
fact here, independent of whether it matched anything. RDP/VNC recordings
(guacd's binary protocol has no text layer) and WinRM transcripts (plain
text, but out of scope for this pass) are not covered.

```bash
curl -s "https://pam.example/api/recordings/search?q=aws_secret_access_key" -H "X-API-Key: $PAM_API_KEY"
```

**Portable recording archives.** Recordings can leave the
deployment as one archive, for long-term storage, a legal hold or a hand-over,
and come back for replay.

```bash
# Export: everything alice recorded on RDP in September
curl -H "X-API-Key: $PAM_API_KEY" -o sept.tar \
  "http://localhost:8080/api/recordings/archive?actor=alice&protocol=rdp&since=2026-09-01T00:00:00Z&until=2026-10-01T00:00:00Z"
# Import it here or on another deployment
curl -H "X-API-Key: $PAM_API_KEY" -H "Content-Type: application/x-tar" \
  --data-binary @sept.tar http://localhost:8080/api/recordings/archive
# Purge, from the deployment that exported it, what the archive now holds
curl -H "X-API-Key: $PAM_API_KEY" -H "Content-Type: application/x-tar" \
  --data-binary @sept.tar http://localhost:8080/api/recordings/purge
```

- **What is selected.** Every recording is stamped by one audit row when it
  is written, naming its file, target, user and SHA-256. The export filters
  those rows by `actor`, `target`, `protocol` and the window (`since`/`until`,
  default the last 30 days, at most 366), and takes the matching files still
  on disk.
- **What is in it.** A tar with `MANIFEST.json` first, then each recording
  exactly as stored. A sealed recording stays sealed and replays only where
  its key-encryption key is. The manifest lists, per file, its stamping row
  and whether the stored bytes still matched it when exported, so an archive
  made after tampering says so.
- **Who may do what.** Exporting needs `CapReadAudit`, as playback does.
  Importing and purging change the evidence store, so they need
  `CapManageUsers`.
- **Import** verifies every file against the manifest before writing
  anything. A file already stored with the same bytes is skipped. One stored
  with different bytes is never overwritten and is reported as a conflict.
  An imported recording replays as **imported**, never as audited: no row on
  this deployment vouches for when it was recorded.
- **Purge** works only with an archive this deployment exported, proven by
  the `recording.archive` row that carries its manifest digest. It deletes
  only files whose bytes still match the archive, and audits each deletion
  first. Keep the archive: after a purge it is the only copy. The **whole** archive is read and verified, so a download that was cut
  short purges nothing, and neither does an export the trail records as
  `recording.archive_failed`: export again and purge with that archive.
  Both refusals are audited `recording.purge_refused`
  (`reason:archive-unverified`, `reason:export-failed`).
- **Size and time.** Export, import, purge and playback each run under
  their own two-hour deadline rather than the API's 30-second one. A reverse proxy in front needs timeouts and a body-size limit to
  match.
- Everything is audited: `recording.archive`, `recording.import` and
  `recording.imported`, `recording.purge` and `recording.purged`.

Console: *Session Recordings* → **F7** opens *Archive Recordings*. Enter
downloads an archive for the filter shown, F9 imports one, F10 purges.

### 9.3b What actually RAN: post-session forensic reconstruction

A session recording shows what was **typed**. That is not the same as what
**ran**: `echo Y3VybCAtcyBodHRwOi8vZXZpbA== | base64 -d | sh` records one
innocuous-looking line, and `stty -echo` records nothing at all. §9.4's command
control has the same blind spot by design — PAMv2 never parses an interactive
PTY, and its own documentation says so.

**Why PAMv2 cannot solve this with a kernel probe.** Teleport closes this gap
with eBPF because its SSH service runs *on the node*: a session's processes are
its own children, in its own kernel. PAMv2 is a **proxy** — your shell runs on
the target, under the target's sshd, in the target's kernel — so an eBPF exec
tracer on the PAMv2 host would see exactly nothing of a brokered session.
Kernel-level in-session tracing would mean putting PAMv2 inside the target,
which is a different product shape. That limitation is permanent and documented
([EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md)), not a to-do.

**What PAMv2 does instead.** The target's own kernel already keeps the record —
the Linux audit subsystem, fed by the same syscall hooks an eBPF probe taps.
When an interactive SSH session ends, PAMv2 runs ONE fixed, read-only command
over that target's own vaulted credential, on a fresh connection (never the live
session), filters the records to the session's window, and stores the result as
a hash-chained artifact beside the recording:

```bash
PAM_SESSION_FORENSICS=true                # off by default
PAM_SESSION_FORENSICS_MAX_EVENTS=500      # per artifact; a cap that bites says so
PAM_SESSION_FORENSICS_TIMEOUT_SEC=30
```

The command is **fixed and not configurable** (a settable remote command run
with a privileged credential is a policy hole):
`ausearch -m EXECVE -ts today | tail -c 1048576`.

**What the target needs.** `auditd` running with exec auditing enabled — most
hardened Linux baselines (CIS, STIG) already have it; if yours does not, the
usual rule is:

```bash
# /etc/audit/rules.d/pamv1.rules
-a always,exit -F arch=b64 -S execve -k pamv1-exec
-a always,exit -F arch=b32 -S execve -k pamv1-exec
```

and the vaulted credential must be able to read the audit log (root, or an
account your `sudo`/file policy permits). If it cannot, PAMv2 says so —
`session.forensics_unavailable` with the reason, and an artifact that reads
`UNAVAILABLE: …`. **"The target could not tell us" never renders as "nothing
ran."** A target whose sessions cannot be reconstructed is itself a finding
worth alerting on.

**Reading the result.** The artifact is a `.forensics.log` beside the
recordings, listed in the console's *Work with Recordings* (menu 19) with kind
`forensics` and replayable there like any transcript; its SHA-256 is on the
`session.forensics` audit row, so playback flags a file tampered on disk exactly
as it does for a recording. Each line names the time, pid/ppid, the login uid
(`auid`, which survives `su`/`sudo` — the field that ties an exec back to a
person on a shared account), the binary, and the command **as executed**, with
auditd's hex and chunked encodings decoded.

**Boundaries, stated plainly:**

- **Audit-only.** It reports after the fact and blocks nothing; it makes no
  containment claim (§9.4's disclaimer is unchanged).
- **Interactive SSH only.** WinRM, Kubernetes and the database proxies already
  audit every discrete command they broker, so they have no equivalent blind
  spot.
- **As trustworthy as the target's own logs.** A root operator on the target can
  tamper with them — exactly as they could unload an eBPF probe. Forward the
  target's audit log to your SIEM if that matters to you.
- **Zero Standing Privilege sessions are not reconstructed**: the session's
  certificate was minted for that session and is gone, and minting another after
  the approval was consumed would be a fresh privileged access. That refusal is
  audited.
- **It runs one extra command per session** — hence off by default.

Audit: `session.forensics` (events, window, artifact + hash),
`session.forensics_unavailable` (the finding above), `session.forensics_failed`
(PAMv2 could not ask: dial/exec/decrypt failure, or a deny pattern that matched
its own literal — also audited as `command.blocked … path:forensics`).

### 9.3c Recording and watching RDP/VNC desktops

A desktop opened in the portal (*Work with Targets* → RDP or VNC) is recorded
**by PAMv2 itself** whenever `PAM_RECORDING_DIR` is set — the same directory,
the same encryption (`PAM_RECORDING_ENCRYPT`), the same opaque names and the
same tamper evidence as an SSH recording. The file is the
[Guacamole protocol](https://guacamole.apache.org/doc/gug/guacamole-protocol.html)
stream guacd drew on the operator's screen, saved as `<name>.guac`, and its
SHA-256 is audited as `rdp.record` / `vnc.record`. `PAM_MAX_RECORDING_MB`
applies: a desktop that reaches the cap is disconnected
(`session.record_limit … protocol:rdp`) rather than continuing unrecorded.
guacd's own recording (`PAM_GUACD_RECORDING_PATH`) is unaffected and either one
satisfies `PAM_REQUIRE_RECORDING`.

**Replay.** *Session Recordings* (menu 19) lists `.guac` files as kind
`guacamole`; option **5** opens a full-screen desktop player (Space
play/pause, ←/→ 10 s, Esc closes) that shows whether the file's hash is in
the audit trail. The download is the same audited `GET /api/recordings/{name}`
as any recording.

**Watching live.** *Work with Active Sessions* → **5** on an RDP/VNC session
opens the desktop **view-only**. PAMv2 joins the operator's guacd connection
as a second, read-only user, so you see the current screen at once. You
cannot type, click or paste into it — guacd is told the user is read-only
(PAMv2 refuses to join through a guacd that cannot do that), and PAMv2 itself
forwards nothing from your browser but keep-alive. The operator's clipboard
is not sent to you. The watch ends when the session does, and it is audited
`session.monitor … mode:read-only`. From the API:

```bash
tok=$(curl -s -X POST https://pam.example/api/sessions/<id>/view-token \
  -H "X-API-Key: $PAM_API_KEY" | jq -r .token)
# then open a WebSocket (subprotocol "guacamole") to
#   wss://pam.example/api/sessions/<id>/view?token=$tok
```

The token needs `read_audit`, lives 60 seconds, opens one watch and nothing
else — every other endpoint refuses it. Watching is **replica-local**: the
request must reach the replica hosting the session (a 404 says so).

**Scanning desktop transfers.** Files and clipboard text that
cross an RDP or VNC session in the portal can be checked by the same ICAP
service as SFTP, and here the check **prevents** rather than detects. A
desktop transfer is a stream of Guacamole instructions passing through the
portal, so PAMv2 can hold the whole stream back, have it scanned, and only
then let it through:

```bash
export PAM_ICAP_URL=icap://av-gateway.example:1344/respmod
export PAM_ICAP_DESKTOP=all          # files, clipboard or all
export PAM_ICAP_DESKTOP_MAX_MB=25    # largest transfer held in memory
```

- **Clean** content crosses whole, audited `rdp.transfer_scanned` (or
  `vnc.`), with the file name, direction, size and SHA-256.
- **Infected**, **unscannable** (the ICAP service failed or was unreachable)
  and **too large** content is blocked. Nothing of it reaches the other
  side. Each block is audited `rdp.transfer_blocked` with the outcome and the
  scanner's reason, and alerted through every configured channel.
- A refused upload is reported back to the operator's viewer as failed.
- The session itself keeps running. While a transfer is being scanned,
  that direction of the session pauses until the verdict.
- What may cross at all is still decided first by `PAM_RDP_CLIPBOARD` and
  the target's drive right; scanning only judges what policy allows.
- Images, sound and directory listings are never held.
- A message the portal cannot read as Guacamole instructions ends the session
  (`rdp.refused reason:unframeable-instruction`) rather than being passed on
  unscanned. At most four transfers are held at once per session; a fifth is
  refused (`outcome:too-many-transfers`). An upload's final acknowledgement
  comes from guacd, so a write the target refuses shows as refused.
- With `PAM_ICAP_DESKTOP` on, `PAM_ICAP_URL` no longer needs SFTP capture.

Operators copy and paste in the viewer with **Ctrl+Alt+V** (paste the
browser clipboard into the target; text copied in the target lands in the
browser clipboard) and upload a file with **Ctrl+Alt+U**. A file the target
places in the drive's Download folder is saved by the browser.

### 9.3d Recording collections: the evidence for one case

`read_audit` is all or nothing: its holder can replay every session ever
recorded. That is right for your auditors and wrong for an incident
investigator, an external assessor or a system owner who should see the three
sessions that matter and no others. A **recording collection** names those
recordings and the people who may replay them.

```bash
# Create one (optionally with an end date — members lose access when it passes)
curl -H "X-API-Key: $PAM_API_KEY" -X POST https://pam.example/api/recording-collections \
  -d '{"name":"case-2026-041","description":"the db-01 incident","expires_at":"2027-01-15T00:00:00Z"}'
# → {"id":7,"name":"case-2026-041",…,"recordings":[],"members":[],"expired":false}

# Name the recordings (file names, as GET /api/recordings lists them) and the readers
curl -H "X-API-Key: $PAM_API_KEY" -X POST https://pam.example/api/recording-collections/7/recordings \
  -d '{"recording":"1764583200_db-01_alice.cast"}'
curl -H "X-API-Key: $PAM_API_KEY" -X POST https://pam.example/api/recording-collections/7/members \
  -d '{"username":"vera"}'

# Take either out again, or end the whole thing
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE https://pam.example/api/recording-collections/7/members/vera
curl -H "X-API-Key: $PAM_API_KEY" -X DELETE https://pam.example/api/recording-collections/7
```

**Who may manage one.** Every changing call needs `manage_users` **and**
`read_audit` — the built-in `admin` role has both. It is an access grant, and
nobody may hand out recordings they cannot themselves see; a custom profile
with `manage_users` alone is refused (`authz.denied reason:needs-read-audit`).
`GET /api/recording-collections` needs only `read_audit`, so an auditor can see
how recording access was handed out and change none of it.

**What a member gets.** Nothing but replay of the named recordings:

```bash
# As vera, who holds the plain `user` role
curl -H "X-API-Key: $VERA_TOKEN" https://pam.example/api/me/recording-collections
# → [{"id":7,"name":"case-2026-041","expires_at":"2027-01-15T00:00:00Z",
#     "recordings":[{"name":"1764583200_db-01_alice.cast","kind":"asciicast","available":true,…}]}]
curl -H "X-API-Key: $VERA_TOKEN" \
  https://pam.example/api/me/recording-collections/7/recordings/1764583200_db-01_alice.cast
```

The replay is the ordinary one — hash-checked against the audit trail,
decrypted if sealed, and audited fail-closed as `session.playback` — preceded
by `recording.collection.view collection:7 name:case-2026-041 file:…`, which is
how you tell a member's replay from an auditor's. The estate-wide listing,
`GET /api/recordings/{name}`, recording search and the audit trail all stay
closed to a member. In the console a member uses **My recording collections**
(menu 40); you manage them under menu **39**.

Things to know:

- **Every refusal on the member route is the same `404 no such recording`** —
  no such collection, not a member, expired, not in the collection, or since
  pruned. A non-member learns nothing by probing. The reason is in the audit
  trail as `recording.collection.denied reason:…`, exported to the SIEM as a
  finding; a run of them under one name is somebody looking for evidence they
  were not given.
- **An expired collection is kept**, listed as `"expired":true`, and admits
  nobody. Delete it when the record of who could read what is no longer
  needed.
- **A recording must exist when you add it**, and may disappear later:
  retention pruning (`PAM_RECORDING_RETENTION_DAYS`) and an archive purge do
  not consult collections. The member then sees it as *no longer stored*. If a
  case must outlive retention, export its recordings (§9.3) before they age
  out.
- **Members are usernames.** A name need not exist yet — a directory user has
  no local row before their first login — and membership is inert until
  somebody proves they are that name.
- There is one permission, replay; a replay hands over what was recorded, so
  treat membership as you would a download.

### 9.3e What is in a recording, without replaying it

An hour-long session is an hour to review. The summary answers the first
questions in one call:

```bash
curl -s -H "X-API-Key: $PAM_API_KEY" \
  https://pam.example/api/recordings/1764583200_db-01_alice.cast/summary
```

```json
{"name":"1764583200_db-01_alice.cast","kind":"asciicast","size":18234,
 "sha256":"a77a…","audited":true,"target":"db-01","actor":"alice","patterns":12,
 "content":{"width":132,"height":43,"duration_seconds":3611.4,"events":4120,
   "output_bytes":17012,"lines":388,
   "longest_idle_seconds":1260.2,"longest_idle_at_seconds":904.0,
   "notable":[{"pattern":"rm\\s+-rf","at_seconds":2210.7,"line":"$ rm -rf /var/lib/app/cache"}],
   "notable_truncated":false,"truncated":false}}
```

- **`audited`** is playback's verdict: an audit row stamped this file with
  this hash. `false` means look harder, exactly as it does on replay.
- **`longest_idle_…`** is the longest stretch with no *output*. A recording
  holds no keystrokes, so it means nothing appeared — a session left open,
  or a long silent command.
- **`notable`** is the reason to use this. Your command deny list
  (`PAM_COMMAND_DENY_FILE`, §9.4) refuses a discrete command on the exec,
  WinRM and SQL paths and is **never applied inside an interactive shell** —
  a PTY is not parsed. A recording is where the same patterns can be run
  afterwards, because a terminal echoes what is typed. Each hit carries the
  time the line began; in the console (*Session Recordings* → **6**, then
  **5** on a line) the player opens there.

Read the result for what it is:

- **`patterns: 0` means nothing was looked for.** With no deny list an empty
  `notable` says nothing about the session. The console states this rather
  than showing a clean result.
- **A hit is a place to look, not a verdict.** The same text appears when a
  script is printed with `cat` or scrolls past in a log. A line is matched
  as it stood when Enter was pressed — a command typed and erased is not
  matched — but an operator who turns echo off, or pastes something
  encoded, leaves nothing to match. An anchored pattern (`^shutdown`) does
  not match behind a shell prompt; a pattern written for the exec path may
  need the anchor relaxed to be useful here.
- **`truncated: true`** means matching stopped after 8 MiB of output (the
  counts still cover the whole recording); `notable_truncated` that more
  than fifty lines matched.
- **The rest of the session is listed too**, in a `session`
  block: its id, and every audit row that carries it, oldest first — the
  start, each exec command and file transfer, a supervisor watching,
  suspending or killing it, the recording stamp, the end — with a count per
  action. The rows are joined on the session id and on nothing else, so a
  second session by the same person on the same target at the same time is
  not mixed in. The block is absent for a recording made before the upgrade;
  it is `"truncated":true` if the session ran longer than 24 hours or wrote
  more than 500 rows. Desktop recordings and WinRM transcripts carry it too.
- Only text has a content summary: SSH and telnet recordings, and WinRM,
  exec and Kubernetes transcripts. A desktop recording or a captured file
  returns the facts and no `content`.

Reading a summary discloses session content, so it needs `read_audit` and is
audited as `session.summary` (with the file, its hash and how many lines were
notable) before anything is returned.

### 9.4 Supervising live sessions & command control

Beyond after-the-fact recordings, a supervisor can **watch a session as it
happens** and policy can **block a dangerous command mid-stream**.

**Live monitoring.** In the console, **Work with Active Sessions** option **5**
opens a view-only watch pane on a session. The underlying endpoint is
`GET /api/sessions/{id}/stream`, which streams a live session's
output as [Server-Sent Events](https://developer.mozilla.org/docs/Web/API/Server-sent_events)
(requires `CapReadAudit`; the watch is audited `session.monitor`). List the live
sessions first to get an id, then follow one:

```bash
curl -s https://pam.example/api/sessions -H "X-API-Key: $PAM_API_KEY"
curl -N https://pam.example/api/sessions/<id>/stream -H "X-API-Key: $PAM_API_KEY"
```

The stream **ends when the session does** — completed or killed — so the portal
pane reports "session ended" rather than sitting silent; and watching an id
that is not live is refused with 404 instead of subscribing you to a stream
that will never speak. In a multi-replica deployment both calls are
**cluster-wide**: the listing merges a shared inventory in which each
session names its hosting replica (`"replica"` in the JSON), and a watch request
landing on the "wrong" replica still streams — the hosting pod relays the
session's output over the store bus, only while someone is watching, and the
watch is audited with a `via:relay` marker. If the hosting replica crashes
mid-watch, the stream closes within ~45 seconds (its inventory rows age out)
rather than hanging. A session unknown anywhere is refused 404 (with the bus
down, the refusal wording falls back to "not live on this replica"); refused
watches are audited (`session.monitor` with a `refused:` detail), so probing
session ids leaves a trace. Deciding a **paused step-up** crosses replicas too:
`GET /api/sessions/stepups` lists every replica's pauses (each row
naming its hosting `replica`), and a decision posted to the "wrong" replica is
dispatched — sealed, like everything on the bus — to the one whose memory holds
the pause. That path answers **202 Accepted** (dispatched, in the kill-switch's
mold) rather than claiming the statement moved; refresh the pending list to
verify. Nobody may decide their own session's step-up from any replica.

It works for SSH, PostgreSQL and WinRM sessions — the proxy's interactive WinRM
shell streams the same bytes its recording sees, and a REST or agent-broker
WinRM run streams a `winrm>` command echo plus the output — and delivery is
non-blocking (a slow watcher drops frames and never stalls the session being
observed). RDP sessions are not streamed to the watch pane; supervise those
through the clipboard audit and the recording.

**Killing a session (HA).** `DELETE /api/sessions/{id}` terminates a live session.
In a multi-replica deployment the session may be pinned to a different pod than
the one that receives your request: the kill is **broadcast across
replicas** (Postgres `LISTEN`/`NOTIFY`), so it terminates the session wherever it
is hosted — and the same cluster-wide broadcast backs the revoke cascade, vendor
offboarding and the analytics auto-kill. The response is **204** when the session
was on the replica you hit and **202 Accepted** when the kill was dispatched to
the cluster. (Live *monitoring* and session *listing* cross
replicas too, over an interest-gated, sealed relay — and so does
deciding a paused step-up, over a sealed decision bus in the same mold.)

**Command control.** Point `PAM_COMMAND_DENY_FILE` at a file of regular
expressions (one per line, `#` comments). A command matching any pattern is
**refused before it reaches the target** and audited `command.blocked`:

```
# /data/command-deny.txt — deny destructive commands
rm\s+-rf\s+/
(?i)drop\s+(table|database)
(?i)truncate\s+table
:\s*\(\s*\)\s*\{         # shell fork bomb
```

Enforcement covers every path where a discrete command is visible:

| Path | Behavior when a pattern matches |
|---|---|
| SSH `exec` (`ssh target "cmd"`) | The request is refused, never forwarded. |
| Interactive **WinRM** command-loop line | The line is refused; the loop stays usable. |
| **PostgreSQL** statement | A simple query is refused but the session stays usable; an extended/prepared statement fails closed. |
| `POST /api/targets/{id}/winrm` | HTTP **403**; the command never reaches the host and the credential is never decrypted. |
| Agent broker `ssh_exec` / `winrm_exec` | The tool call fails with the policy refusal, before any dial or decrypt, and raises a `command.blocked` alert. An agent's Windows command is also matched in lower case, and refused when it is written to run as something else (`sh^utdown`, `powershell -enc`; the [manual](AGENT-BROKER-MANUAL.md), §6.16). |

The last two matter because the guard is one shared policy: an AI agent calling a
brokered tool is held to at least the patterns you wrote for your operators. Every
refusal — whichever path — is audited `command.blocked` with the matched pattern.

**Allow-listing.** Point `PAM_COMMAND_ALLOW_FILE` at a second file,
same format, to narrow every path above to ONLY the listed commands —
Delinea's "Command Menus" is the closest commercial-PAM analogue. A deny-file
match still wins even if the allow-file would also match the same command;
anything matching neither file is refused once an allow-list exists at all:

```
# /data/command-allow.txt — the only commands operators may run
^service\s+nginx\s+(status|restart)$
^df\s+-h$
^systemctl\s+status\s+\w+$
```

Setting `PAM_COMMAND_ALLOW_FILE` is optional and independent of
`PAM_COMMAND_DENY_FILE` — leave it unset and every path stays exactly
deny-only, as it always has been. A refusal from the allow-list is audited
`command.blocked` with `pattern:not-allowed`, distinguishing it from a
deny-pattern match in the same audit query.

Interactive SSH **shells** stream a raw terminal and are *not* parsed, so this is
**not a containment boundary**: use read-only observer sessions
(`ssh <cred>@<target>+observe@pam`) or restrict shell access where you need that
guarantee. An observer session is held to the target's rights like any other:
where `ssh_shell` is not granted there is no shell to watch either.

**The discrete-command paths above (SSH `exec`, WinRM, both database proxies) are
best-effort too, not a hard boundary.** The guard matches your regexes against
the raw statement text with no normalization, so a determined operator can evade
a pattern by obfuscating the statement: SQL comments (`DROP/**/TABLE users`) and
odd whitespace defeat `(?i)drop\s+table`, and on the simple-query path a pattern
anchored to the start (`^drop`) misses a statement smuggled after a benign one
(`SELECT 1; DROP TABLE users`). Write patterns **unanchored and case-insensitive
(`(?i)`)**, and treat the guard as defense-in-depth plus an audit trail — **the
same caveat applies to the step-up (four-eyes) gate**, so a hard guarantee that a
sensitive statement cannot run without supervisor approval must come from
**database-side roles and permissions**, not from `PAM_DB_STEPUP_FILE` alone. The
proxy deliberately embeds no SQL parser — that is a fixed design decision, and it
is why the gate is regex-over-text rather than statement-aware.

**SFTP file-transfer control.** SFTP is not caught by the command
denylist — it rides its own SSH *subsystem* channel carrying a binary protocol.
`PAM_SSH_SFTP` governs it independently:

| Value | Behavior |
|---|---|
| `allow` (default) | File transfer is forwarded, and **every operation is audited** — `sftp.session` (subsystem opened), `sftp.open` (with `mode:read`/`mode:write`), `sftp.modify` (remove/rename/mkdir/rmdir/setstat/symlink). |
| `readonly` | Downloads work; any **upload, delete, rename, mkdir, chmod, or symlink is refused** with an SFTP permission-denied (`sftp.blocked`) — the target is never contacted for the write. |
| `deny` | The SFTP subsystem is **refused outright** (`sftp.denied`); the operator keeps a shell but cannot transfer files. |

This closes an otherwise **unaudited** file path: without it, an SFTP stream
passes through opaque. Note it governs SFTP specifically — `scp` run *inside* an
interactive shell rides the unparsed PTY (as above); pair `readonly` with shell
restriction for full containment.

**Path policy.** The three modes govern the *operation*; they say
nothing about *which file*. `readonly` still lets an operator download
`/etc/shadow` or a private key — often the transfer that actually matters. Point
`PAM_SSH_SFTP_DENY_FILE` at a regex file (same format as the command deny file)
to gate by path:

```bash
# /etc/pam/sftp-deny.txt
^/etc/shadow$
^/etc/ssh/ssh_host_.*_key$
\.pem$
```

- A matching path is refused in **every** mode, **downloads included** — a path
  you deny that can still be fetched is not denied at all.
- **Both sides of a rename** are checked, so a denied file cannot be moved to an
  innocuous name (nor an allowed file onto a denied one).
- The operator gets a proper permission-denied error (not a hang), the path is
  never sent to the target, and the audit records
  `sftp.blocked … reason:path-denied pattern:<the rule that matched>` — so you
  can tell *which* rule fired.
- A bad pattern fails startup, like the command deny file.

Patterns are regular expressions, not shell globs: write `\.pem$`, not `*.pem`.

**Content capture.** Operation audit tells you a file moved; capture
keeps **what** moved. With `PAM_SSH_SFTP_CAPTURE` set to `uploads`, `downloads`
or `all`, every file transferred through the SFTP subsystem produces a `.sftp`
artifact in the recording directory — a chunk log of the actual bytes with
their offsets — that behaves exactly like a session recording: sealed at rest
under `PAM_RECORDING_ENCRYPT`, SHA-256 linked into the recording hash chain,
named opaquely under `PAM_RECORDING_OPAQUE_NAMES`, swept by retention, archived
to WORM, and replayable from **menu 19** (a `file` entry downloads the
reconstructed content, hash-verified) or
`GET /api/recordings/<name>` (`?raw=1` for the raw chunk log). The closing
audit event `sftp.file_recorded` ties path, artifact, byte counts, hash and
chain position together.

Three behaviors to know before enabling it:

- **Capture is containment.** While it is on, an SFTP stream the proxy cannot
  parse is **refused** (`sftp.parse_error … fails closed`) instead of passing
  through opaque — otherwise any client could evade capture by being
  unparsable. The same stance covers requests it cannot *account for*: an
  artifact that cannot be written, a request id reused while another is still
  in flight, `copy-data@openssh.com` (which copies inside the server, where no
  bytes cross the proxy), and any `SSH_FXP_EXTENDED` operation PAMv2 does not
  recognize. Each refusal is audited `sftp.blocked` with its reason.
- **The cap refuses, it does not truncate.** `PAM_SSH_SFTP_CAPTURE_MAX_MB`
  (0 = unlimited) refuses data past the cap with a permission-denied — the
  operator's transfer fails there — so it doubles as a per-file size limit. It
  binds downloads as well as uploads: a read claims the bytes it asks for when
  it is admitted, so a client's pipelined reads cannot outrun the limit. **Size
  it above your largest legitimate transfer**, and note that a file of exactly
  the cap size fails on its final end-of-file read.
- **Disk.** Captured content is roughly ⅓ larger than the files themselves
  (base64 + framing, plus the seal). Budget the recording volume and set
  `PAM_RECORDING_RETENTION_DAYS`/`PAM_RETENTION_ARCHIVE_DIR` accordingly.

**ICAP file-transfer scanning.** Content capture (above) keeps
what moved; ICAP scanning **inspects** it. `PAM_ICAP_URL` points at an ICAP
RESPMOD service (`icap://host[:port]/service`) — a real AV/DLP gateway
(c-icap, Symantec, McAfee, Forcepoint/Websense and similar all speak this
protocol) — and every finalized upload or download's captured bytes are
submitted to it whole:

```bash
export PAM_SSH_SFTP_CAPTURE=all
export PAM_SSH_SFTP_CAPTURE_MAX_MB=100   # required: also bounds the in-memory scan buffer
export PAM_ICAP_URL=icap://av-gateway.example:1344/respmod
```

- **Detection, not prevention — read this before relying on it.** A
  whole-object scan needs a *complete* file, which only exists once a
  transfer has finished — by which point an upload has already reached the
  target and a download has already reached the operator. An unreachable or
  malfunctioning ICAP server does not block the transfer; it audits
  `sftp.icap_scan_failed` and the file still moves. True pre-delivery
  blocking would mean buffering and delaying every transfer, a design this
  proxy does not implement. Treat this as a forensic/DLP-visibility control,
  not a gate.
- **A flagged file is audited loudly.** `sftp.icap_flagged` names the
  vendor's own reason (read from whichever threat header the gateway sent —
  `X-Infection-Found`, `X-Virus-ID`, and similar). A clean verdict is **not**
  separately audited — `sftp.file_recorded` already proves the transfer
  happened, and auditing "clean" on every single file would drown the rest
  of the session's trail for no operational gain.
- **Requires capture, and a bounded size.** `PAM_ICAP_URL` refuses to start
  without `PAM_SSH_SFTP_CAPTURE` enabled and `PAM_SSH_SFTP_CAPTURE_MAX_MB`
  set above zero — the same byte cap that bounds the disk artifact also
  bounds how much of the file is held in memory for scanning.
- **A capped or broken capture is skipped, not scanned incomplete** —
  `sftp.icap_skipped … reason:over-capture-limit` or
  `reason:incomplete-capture`. Reporting a partial file as scanned-clean
  would be a false negative wearing a real result's audit trail.
- **Air-gapped deployments**: because this is a live outbound endpoint, it
  also joins the `PAM_OT_AIRGAP` conflict list — an air-gapped deployment
  that sets `PAM_ICAP_URL` without adding it to `PAM_OT_AIRGAP_ALLOW` is
  refused at startup, the same as every other webhook this guide documents
  (see [OT-DEPLOYMENT.md](OT-DEPLOYMENT.md)). An ICAP appliance reachable
  only inside the enclave is the expected shape here, not a cloud service.
- **On SFTP this is detection.** Desktop transfers can be *blocked* before they cross; see *Scanning desktop transfers* in §9.3c.

**Port forwarding.** An operator's `ssh -L` request is admitted
as a normal SSH proxy feature, scoped tightly: **only to the connected
target's own host**, StrongDM's forwarding closed without the open-ended
version real `ssh -L` gives a direct connection.

```bash
# psql through a forward to a Postgres bound only to loopback on the target
ssh -L 5432:localhost:5432 root@web-01@pam.example
# → in another terminal: psql -h localhost -p 5432 ...
```

- **Same host, any port.** The target's own configured port is its *SSH*
  port — pinning a forward to it would defeat the point, since the whole
  reason to forward is reaching a *different* service (a database, an
  internal admin UI) on the same box. `localhost`/`127.0.0.1`/`::1` count
  as "the target" too: the forward dials out through the already-connected
  upstream, so loopback resolved there **is** the target — the
  `ssh -L X:localhost:Y` form above is the common case, not an edge case.
- **Any other host is refused before it is ever dialed** — `forward.refused
  reason:not-same-host` — closing what would otherwise be an SSRF pivot
  into the target's own network using PAMv2 as the launch point.
- **Three sessions never get it, regardless of `PAM_SSH_PORT_FORWARD`**: an
  **observer** session (`+observe`) — forwarding would be a full read-write
  data path wearing a read-only label; a session while
  **`PAM_REQUIRE_LIVE_SUPERVISION`** is set — a forward has no
  supervisor-wait mechanism to honor; and a session while
  **`PAM_REQUIRE_RECORDING`** is set — forwarded bytes are opaque and were
  never going to be recorded, so "required" means refused, not silently
  unrecorded.
- **`PAM_SSH_PORT_FORWARD`** (default `true`) turns the whole feature off
  deployment-wide if set to `false` — every forward is refused regardless
  of destination.
- **Audit is connection-level, not content**: `forward.start`/`forward.end`
  (destination, byte counts each direction, duration) and `forward.refused`
  (destination rejected, or a policy gate declined). No parser exists for
  arbitrary forwarded application data the way there is for exec/SQL, the
  same honest limit interactive shells already have.

**Tunnels to what speaks no protocol PAMv2 knows: `tcp` targets** (PAMv2's
Phase 21). An appliance that speaks its own protocol on its own port (a
PLC's Modbus, a licence server, a storage array's management port) is a
`tcp` target: a host and the port it listens on, with no credential, since
PAMv2 does not speak its protocol and injects nothing.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/targets \
  -d '{"name":"plc-1","host":"10.0.7.7","port":502,"os_type":"linux","protocol":"tcp"}'
# a person granted it opens the port through the gateway, and points their tool at localhost:502
ssh -N -L 502:10.0.7.7:502 -p 2222 me@plc-1@pam.example
```

- **The same sign-in and the same admission as a session**: grant, approval,
  time window, a reason where the target requires one, per-session MFA,
  the concurrent cap, `session.start` before anything is dialed. A person
  with no grant on the target cannot open the port.
- **Its own host and port only**: a forward to anything else, and a shell,
  are refused (`forward.refused reason:not-the-target`). The `user@` part of
  the login names nothing; a `tcp` target holds no credential and no shared
  account, and a target that holds one cannot become `tcp`.
- **Supervised like a session**: it is listed while it is open, killed by the
  same route, ended by its grant's expiry and the idle timeout (which bytes
  from the person reset). It cannot be observed, and it is refused while
  `PAM_REQUIRE_LIVE_SUPERVISION` is set: nobody can watch a stream nobody
  can read.
- **Recorded as what it is**: `session.start`, and `session.end` with
  `sent:` and `received:` byte counts. With **`PAM_TCP_CAPTURE=true`** the
  bytes themselves are kept as a `.pcap` in the recording directory (each
  read a synthesized IPv4/TCP segment between 192.0.2.1, the person, and
  192.0.2.2 on the target's real port, so Wireshark follows each
  connection as a stream), sealed like a recording under
  `PAM_RECORDING_ENCRYPT` and chained with the recordings
  (`session.record proto:tcp`). **`PAM_TCP_CAPTURE_MAX_MB`** (default 100)
  is its ceiling: past it the session ends (`session.record_limit`), never
  carries on uncaptured. With `PAM_REQUIRE_RECORDING`, a `tcp` target needs
  `PAM_TCP_CAPTURE`, and a capture that can no longer be written (a full
  disk, a sealing failure) ends the session too; without it the tunnel goes
  on uncaptured. Either way the failure is `session.record_failed proto:tcp`,
  once.
- **Not for agents**: no agent broker tool opens a raw tunnel, and its
  inventory never holds a `tcp` target (see the agent threat model).

**In-session step-up.** Where command control is a hard block, step-up
is a **pause for a live human decision** — the session stays open. Point
`PAM_DB_STEPUP_FILE` at a regex file (same format as the deny file); a matching
**PostgreSQL** statement pauses (audited `db.stepup_required`, shown on the live
monitor) and waits up to `PAM_DB_STEPUP_TTL_SEC` (default 120) for a supervisor:

From the console: **In-session step-up decisions** (menu 21) lists what is paused
and decides it with option 5 (allow) or 6 (refuse) — the screen a supervisor
should keep open, since these expire. Or over the API:

```bash
curl -s "$PAM/api/sessions/stepups" -H "X-API-Key: $KEY"          # what's paused
curl -s -XPOST "$PAM/api/sessions/<session-id>/stepup" -H "X-API-Key: $KEY" -d '{"approve":true}'
```

An **approval** runs the statement (`db.stepup_approved`); a **denial or timeout**
refuses it (`db.stepup_denied`) but leaves the session usable. **Listing** what is
paused needs `read_audit` — the same gate as the live stream, so anyone who can
watch can see it — but **deciding** needs `approve`: releasing a statement the
policy flagged is an authorization, not an observation, so a read-only `auditor`
is refused. For the agent broker, policy rules can
also gate on an **amount** with the numeric comparators `gte`/`gt`/`lte`/`lt`
(e.g. `when: { args.amount: { gte: 5000 } }` → `require_approval`).

### 9.4a Per-user and per-role restriction rules

Command control (`PAM_COMMAND_DENY_FILE` / `_ALLOW_FILE`) is one policy for
everyone. A **restriction rule** belongs to a subject — a user, or a role
everyone holding it — and says what *they* may not do inside a session, the
way WALLIX's user-group Restrictions tab does. Menu **35** (*Work with
restriction rules*), or `POST /api/restriction-rules` (manage users;
`GET /api/restriction-rules` lists them for anyone who can read the audit, and
`DELETE /api/restriction-rules/{id}` removes one):

| Field | Values |
|---|---|
| `subject_type` / `subject` | `user` + a username, or `role` + `admin`/`user`/`auditor`/`approver`/`agent` |
| `subprotocol` | `ssh_exec`, `winrm`, `sql`, `kubernetes`, `sftp`, or `*` (any command path) |
| `pattern` | a regular expression over the command; on `sftp`, a size rule — `$filesize:>10m` (an upload larger than 10 MiB), `$downsize:>100m` (a download) |
| `action` | `kill` — end the session (or refuse the call where there is no session); `notify` — record the match and let it through |

A user's own rules and the rules of every role they hold add up; when a
kill rule and a notify rule both match, kill wins. The set is loaded **when
the session is admitted**, so a running session keeps the rules it started
under and a new rule takes effect on the next one. Every match is audited —
`restriction.notified` / `restriction.killed` with the rule and the quoted
pattern, `sftp.size_limit` with the bytes and the limit — and a kill
refusal reaches the operator as `PAMv2: session ended by a restriction
rule`. Size rules count bytes per file handle: the first write or read that
crosses the limit is the one refused. Like command control, this is not a
containment boundary: an interactive shell is never parsed, so a
restriction covers the paths where a discrete command or transfer is
visible — exec, WinRM, SQL, kubectl and SFTP.

**Since the review of 274–280:**

- Every size rule in a direction applies. A `$filesize:>10m` notify rule and a
  `$filesize:>100m` kill rule both fire on a large upload; before, the smaller
  rule hid the larger.
- Sizes are counted per open file handle and start again when the file is
  closed. A file written across several opens is judged per open.
- A kill rule on `sql` ends the database session, as it does on SSH and WinRM.
- An `sftp` rule must be a size rule; a regex there never ran and is refused.
- Listing the rules needs `CapReadAudit` (auditors and admins), so the users
  a rule watches cannot read it.

### 9.4b Mandatory live supervision

Live monitoring (9.4) is opt-in: a supervisor *may* watch. `PAM_REQUIRE_LIVE_SUPERVISION`
makes watching **mandatory** — an interactive SSH session will not proceed until
someone is actually attached to `GET /api/sessions/{id}/stream`, not just
reviewable afterward from the recording.

```bash
export PAM_REQUIRE_LIVE_SUPERVISION=true
export PAM_LIVE_SUPERVISION_TIMEOUT_SEC=120   # default; how long a session waits
```

When set, the proxy holds the channel open — **before it dials the target**, so
nothing is relayed anywhere in the meantime — polling `session.Hub.HasSubscribers`
for up to the timeout. A supervisor attaching the live-monitor stream at any
point during the wait (on any replica, per the cross-replica relay in 9.4)
releases the session immediately; most sessions never notice the check, since a
supervisor who is already watching the queue satisfies it before the channel
even opens. A session that times out unwatched is refused
(`PAMv2: no supervisor attached to watch this session; refused`) and audited
`session.unsupervised` with the target, credential username and configured
timeout — nothing reaches the target.

Two exemptions, both because the requirement would be meaningless against them:

- **Observer sessions** (`ssh <cred>@<target>+observe@pam`) — an observer *is*
  the watching role, not a session that needs one.
- **Break-glass** — the emergency key exists precisely for when no supervisor
  is reachable; gating it on supervision would defeat its purpose.

Scope today is **SSH only** — the PostgreSQL and WinRM proxies register their
live session *after* dialing the target (see `internal/proxy`), so gating
before dial would need a larger rework; they are left for a future phase. There
is no per-target override: the flag is global, like `PAM_REQUIRE_RECORDING`.

### 9.4c Sharing a live session

Live monitoring (9.4) lets a supervisor watch; **session sharing** lets the
operator **in** the session bring a second party into it — view-only, or
view-**control** where the joiner can type too — through the same four-eyes
shape as an access request: one principal **requests**, a **different**
principal **decides**.

```bash
# 1. Request a share on a live session (needs `connect` — the operator
#    running it). mode: view_only | view_control. kind: internal (a named
#    PAMv2 user, by username) or external (an email address — no account
#    needed). The email must be one bare address (422 otherwise): it is the
#    name the guest's audit rows carry, guest:<address>.
curl -sX POST https://pam.example/api/sessions/<id>/share -H "X-API-Key: $OPERATOR" \
  -d '{"mode":"view_control","kind":"internal","invitee":"carol"}'
# → {"id":9,"status":"pending",...}

# 2. A DIFFERENT principal decides it (needs `approve`; deciding your own
#    request is refused and audited, same four-eyes as certification).
curl -sX POST https://pam.example/api/share-invites/9/approve -H "X-API-Key: $APPROVER"
# → {"id":9,"status":"approved","token":"..."}   # internal: the token, shown ONCE, right here

# List a session's invites, or see who has actually joined:
curl -s https://pam.example/api/sessions/<id>/share        -H "X-API-Key: $KEY"  # read_audit
curl -s https://pam.example/api/sessions/<id>/share/roster -H "X-API-Key: $KEY"  # read_audit
```

**Internal invite — redeemed over SSH, never the token alone.** Carol connects
with the token as her **entire SSH username**, `join:<token>`, and her **own**
PAM password exactly as any other connection:

```bash
ssh -p 2222 join:7f3a9c...@pam.example
# Password: <Carol's own PAM token — not the invite token>
```

PAMv2 authenticates that password first — the same resolution an ordinary
connection goes through — and a join needs a **full sign-in from an address
Carol may connect from**: a session that has not given its second factor, an
unfinished MFA enrolment and every single-purpose token are refused
(`session.share_join_denied reason:mfa-pending`, `enrollment-incomplete`, …), and
so is a join from outside her own `ip_allowlist` or the deployment's
`PAM_SOURCE_ALLOWLIST` (`reason:source-ip-not-allowed`,
`source-network-not-allowed`). Those refusals come before the invite is read,
so they do not spend it. Only then does PAMv2 check the invite: `invitee` must equal Carol
(case-insensitive), and `kind` must be `internal` (an external invite redeemed
this way is refused: *"PAMv2: this invite must be redeemed via its emailed
link"*). `view_control` additionally needs Carol to hold `connect` herself. A
join skips the ordinary connect-admission gates that are about the target
(safe membership, grants, ticket, approval, device posture, on-call) by design — it "creates no new access," in the code's own
words, only a seat on a session the primary operator already opened
legitimately.

**External invite — a QR code, redeemed on the web, never SSH.** With
`kind:"external"` and an `email`, approval sends the guest a link **and an
embedded QR code** pointing at `<PAM_PORTAL_URL>/share.html?token=...` — a
page that needs no PAMv2 account at all. It calls
`POST /api/share/redeem/{token}` once, consuming the token, to mint a random
256-bit **guest key**; from then on it authenticates with that key as a query
parameter — `GET /api/share/stream?key=...` for the live output (SSE) and,
for `view_control`, `POST /api/share/input?key=...` for keystrokes. Two
windows govern this, deliberately different:

| Window | Governs | Env var | Default |
|---|---|---|---|
| Invite redemption | How long the emailed link/QR works, **once**, before it expires unused | `PAM_SESSION_SHARE_INVITE_TTL_SEC` | `900` (15 min) |
| Guest viewing session | How long the *minted guest key* keeps working after redemption | `PAM_SESSION_SHARE_GUEST_TTL_MIN` | `240` (4 h) |

An external invite needs real infrastructure to reach the guest at all:
`PAM_ALERT_EMAIL_SMTP`/`_FROM` (§4 — the same SMTP config your alert emails
already use) **and** an absolute `PAM_PORTAL_URL` (`http://` or `https://` —
the default `/` does not qualify). Missing either **refuses invite creation
outright**, loudly (503: *"external session-share invites need
PAM_ALERT_EMAIL_\* and an absolute PAM_PORTAL_URL configured"*) — never a
silently broken link. Internal invites need neither.

**Removing someone.** Revoking an invite
(`POST /api/share-invites/{id}/revoke`, `manage_targets`) stops it being
redeemed again; it does not reach into a session someone has already joined —
that is what **kick** is for:

```bash
curl -sX POST https://pam.example/api/sessions/<id>/share/kick -H "X-API-Key: $ADMIN" \
  -d '{"actor":"carol"}'   # manage_targets
```

In the console: **F6** on a live watch pane opens *Create share invite*; **F7**
opens the invite-decision list for an approver.

**Sharing a desktop.** The same invite shares a live RDP or VNC
session. File it from *Work with Active Sessions* → **6** (F6 on the invite
list); approval and the token are unchanged. Where it is spent differs:

- **Internal invitee:** main menu **33 — Join a shared desktop**, with their
  own login, or `POST /api/share/desktop/redeem {"token": "…"}`. The checks are
  the SSH join's: the token burns on first use, even a wrong one; it must be
  theirs; `view_control` needs `connect`. `join:<token>` over SSH is refused
  for a desktop (`reason:graphical-session`).
- **External guest:** the emailed link, as before — `/share.html` now opens
  the desktop in the browser.

Both join the owner's guacd connection over `GET /api/share/desktop`. A
`view_only` sharer is joined read-only (PAMv2 refuses a guacd that cannot do
that). A `view_control` sharer's keyboard and mouse reach the desktop; the
owner and the sharer drive the same pointer, and nobody arbitrates. **The
clipboard and file transfer are never shared** — in either direction, whatever
the target's own clipboard policy — so a share cannot be used to carry data
into or out of the desktop. The join shows on the roster (`GET
/api/sessions/{id}/share/roster`), a kick ends it at once, and it ends with
the session. Like every share, it is replica-local.

Three things worth knowing before you rely on this:

- **`/share.html` is deliberately unauthenticated** — no `X-API-Key`, the same
  posture as the RDP/VNC viewer's tunnel routes. What defends it is the
  invite's single use and short default window, the guest key's 256 bits of
  entropy, and `noindex, nofollow` on the page itself — not a login. Every
  failure on it is still throttled per source IP (`PAM_AUTH_RATE_LIMIT`,
  surface `share-guest`).
- **The guest key lives in memory, not the database, and is per-replica.** In
  a multi-replica deployment a join — internal **or** external — must land on
  whichever replica actually hosts the session; unlike the live-monitor relay, sharing does not (yet) route across replicas. Behind a
  non-sticky load balancer, a join that lands on the wrong pod should simply
  be retried.
- **Audit vocabulary:** `session.share_requested` · `session.share_approved`
  (fail-closed) · `session.share_denied` (a real decision, or a refused
  self-approval — `reason:self-approval` tells the two apart) ·
  `session.share_revoked` · `session.share_joined` (fail-closed) ·
  `session.share_join_denied` · `session.share_ended` ·
  `session.share_kicked`.

### 9.4d Suspending a live session

Kill (9.4a) ends a session outright. **Suspend** freezes it instead — the
operator's keystrokes stop reaching the target, the session stays open, and a
later **resume** picks up exactly where it left off. It rides the same input
mux session sharing uses, so it needs no new session-side
plumbing — only a gate on the path from mux to target.

```bash
# Needs `approve` — the same capability that decides a share invite or a
# step-up prompt; freezing someone's live input is that class of decision.
curl -sX POST https://pam.example/api/sessions/<id>/suspend -H "X-API-Key: $APPROVER"
# → {"session":"<id>","suspended":true}

curl -sX POST https://pam.example/api/sessions/<id>/resume  -H "X-API-Key: $APPROVER"
# → {"session":"<id>","suspended":false}

# Check status without changing it — needs only `read_audit`:
curl -s https://pam.example/api/sessions/<id>/suspend -H "X-API-Key: $KEY"
# → {"session":"<id>","suspended":true}   # 404 if the session isn't live here
```

- **The operator is told, not left to think the terminal hung.** The instant
  a session is suspended, its operator gets the same `Stderr`-banner notice
  session sharing uses for join announcements — and another on resume. Freezing
  input silently would look indistinguishable from a stuck connection.
- **Idempotent.** Suspending an already-suspended session (or resuming an
  already-live one) is a no-op that still returns `true` — safe to retry, and
  the console's F8 toggle never needs to track state precisely to be correct.
- **Replica-local, like sharing.** The registry behind this has no
  cross-replica bus (unlike the cluster-wide session list or `StepUp`'s
  sealed mirroring); behind a non-sticky load balancer, suspend/resume/status
  must land on whichever replica actually hosts the session. The status
  endpoint 404s rather than guessing when the session isn't live *here* —
  the same honest "not live on this replica" posture `GET /sessions/{id}/stream`
  already uses.
- **Console:** the live-watch pane (**F5**, §9.4) shows an amber *SUSPENDED*
  banner while frozen; **F8** toggles suspend/resume for anyone holding
  `approve`.
- **Audit vocabulary:** `session.suspended` · `session.resumed`.

### 9.4e Session watermarking

Every session now carries a visible reminder of who is watching it, in the
form the protocol actually supports:

- **RDP/VNC** shows a small overlay in the viewer itself — operator name,
  target, and the time the session started — rendered client-side over the
  Guacamole canvas, `pointer-events: none` so it never intercepts a click
  or keystroke.
- **SSH/PostgreSQL/SQL Server** sessions instead get the same identity as
  a **one-time banner** written into the stream the moment the session
  starts, the same `Hub.Publish` mechanism a WinRM run's own live notices
  already use — so a supervisor watching live (§9.4) or replaying the
  recording later (§9.3) sees exactly who was connected, without PAMv2
  needing to parse or reformat protocol-specific frames to show it.

There is nothing to configure and nothing to enable — every new session
gets its watermark. The text is static identity, not a per-frame dynamic
tracking pattern, and it emits no audit event of its own: it is a display
aid, not a decision.

### 9.5 Metrics & probes

- `GET /metrics` — a Prometheus exposition: `pam_http_requests_total{status}`,
  `pam_audit_events_total`, `pam_breakglass_access_total`,
  `pam_auth_failures_total`, `pam_credential_rotations_total`, and the
  `pam_active_sessions` gauge. It is **unauthenticated** (like `/healthz`) and
  exposes only low-sensitivity counts — restrict it at the ingress/network. The
  Helm chart can render a `ServiceMonitor` (`metrics.serviceMonitor.enabled`).
- `GET /healthz` — liveness (process up). `GET /readyz` — readiness (returns 503
  until the database is reachable); point your load balancer at `/readyz`.
- `pam-server -healthcheck` probes `/healthz` on `PAM_LISTEN_ADDR` and exits
  non-zero when unhealthy. The container images use it as their `HEALTHCHECK`
  because the distroless base has no shell or curl.

### 9.5b Change tickets, checked when access is used

The ITSM gate requires a change ticket on an access request and
validates it — by regex format (`PAM_TICKET_PATTERN`) and/or by asking your ITSM
(`PAM_TICKET_VALIDATE_URL`). By default that check happens **once, when the
request is filed**. An approval is then good for `PAM_APPROVAL_WINDOW_MIN`, and
a scheduled request can wait days for its maintenance window, so a change that
is cancelled in the meantime goes on admitting sessions.

Set **`PAM_TICKET_REVALIDATE=true`** and the ticket on the admitting request is
re-checked at the moment access is used — on every path: the SSH, PostgreSQL and
SQL Server proxies, the in-portal RDP/VNC viewer, credential reveal and
check-out, the WinRM run endpoint, and the agent broker's tools.

| What the ITSM says | What happens |
|---|---|
| The ticket is still valid | The use proceeds exactly as before. |
| The ticket is rejected (non-2xx) | The use is **refused** — `access.ticket_revoked` names the ticket and the ITSM's reason, and the denial reads `reason:ticket-not-valid` rather than `reason:approval-required`, so an operator is sent to the right place. |
| The ITSM cannot be reached | Also **refused**. A gate that opens when it cannot do its job is not a gate. |

Three operational points before enabling it:

- **Your ITSM is now on the connect path.** The call is bounded at 5 seconds so a
  slow ITSM cannot hold an SSH handshake open, but an ITSM outage becomes an
  access outage for ticketed requests. That is the trade the control asks for;
  leaving the variable unset keeps the pre-Phase-60 behaviour exactly.
- **A refusal costs the operator nothing but the attempt.** The re-check runs
  *before* the approval is consumed, so a single-use approval is not spent by a
  use the ITSM refused — no going back through four-eyes because your ticketing
  system had a bad minute.
- **One cancelled change does not lock you out.** If you hold
  several live approvals for the same target, each is checked in turn and the
  one that is admitted is the one whose ticket passed. A cancelled change
  refuses only the approval it belongs to; it neither hides a valid approval
  behind it nor lets a concurrent connection slip in on an unchecked ticket.
  Up to 8 approvals are considered, and the whole walk shares the same
  5-second ITSM budget.
- **Only tickets are re-checked.** An approved request with no ticket is
  unaffected, so turning this on does not silently start requiring tickets; that
  is still `PAM_REQUIRE_TICKET`.

### 9.6 Access certification campaigns

A **certification campaign** is the periodic "recertify or revoke who has access
to what" review that SOX / ISO 27001 / NIS2 Art. 21(2) expect. Creating a
campaign **snapshots the current access grants** — every target grant, every
safe member, and every **AI-agent identity** — into reviewable
items; you then certify (keep) or revoke each, and a **revoke actually removes
the underlying grant**.

**What revoke does depends on the item.** A target grant or safe membership is
deleted, and the holder's live sessions to those targets are cut. An agent
identity is **stopped, not deleted**: a static agent key is suspended, and a
SPIFFE identity is quarantined. Both are reversible and audited under
`reason:certification-revoked`, and both keep the row an investigation would
need — the same stance every other agent control takes.

```bash
# create a campaign (CapManageUsers) — snapshots current access
curl -sX POST https://pam.example/api/campaigns -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"Q3 access review"}'      # → {"campaign":{"id":1,...},"items":N}

# review the items, then decide each one
curl -s https://pam.example/api/campaigns/1 -H "X-API-Key: $PAM_API_KEY"
curl -sX POST https://pam.example/api/campaigns/1/items/7/decision \
  -H "X-API-Key: $PAM_API_KEY" -d '{"decision":"revoke"}'   # deletes that grant
curl -sX POST https://pam.example/api/campaigns/1/items/8/decision \
  -H "X-API-Key: $PAM_API_KEY" -d '{"decision":"certify"}'  # attests, keeps it

# close the campaign — the attestation record; further decisions are refused
curl -sX POST https://pam.example/api/campaigns/1/close -H "X-API-Key: $PAM_API_KEY"
```

#### Non-human identities

AI agents are the agent broker's since PAMv2's Phase 5, which reviews them in its own access
reviews (its console, main menu **43**). A campaign here covers people's grants and safe
membership. A campaign item an earlier campaign took for an agent key or identity cannot be
revoked here any more: the refusal names the agent, to be suspended in the agent broker.

#### Scope it, or nobody finishes it

An unscoped campaign snapshots **every** grant and safe member in the estate. On
anything past a demo that is a list of thousands nobody completes, and a review
nobody completes attests to nothing. Two scopes narrow it to a review somebody
actually runs:

```bash
# one safe: its members AND the grants on every target assigned to it —
# covering only the members would leave a target in the safe reachable by a
# direct grant the review never showed
curl -sX POST https://pam.example/api/campaigns -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"PCI safe, Q3","scope_kind":"safe","scope_safe_id":4}'

# one subject: everything a person or role holds, anywhere — the leaver review
curl -sX POST https://pam.example/api/campaigns -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"leaver: alice","scope_kind":"subject","scope_subject":"alice"}'
```

An unknown `scope_kind`, a `scope_safe_id` that names no safe, or a scope with
its value missing are all **422** — never a silent widening to "everything",
because a typo that quietly reviews the whole estate produces exactly the
unreviewable campaign the scope exists to prevent.

#### Repeat it, so it does not depend on remembering

`recur_days` makes a campaign the **anchor** of a recurring series: every N days
PAMv2 opens a fresh campaign with the same name and scope, snapshotting access as
it stands then. Recertification is a calendar obligation, and a control that
needs somebody to remember a button lapses the first busy quarter.

```bash
curl -sX POST https://pam.example/api/campaigns -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"PCI safe","scope_kind":"safe","scope_safe_id":4,"recur_days":90}'
```

- The schedule lives on the anchor and never moves. Successors are ordinary
  campaigns carrying no schedule, so a series cannot fork.
- **Closing the anchor stops the series.** That is the only stop button, and it
  is the one an operator would reach for first.
- It runs under the HA leader lock, so N replicas open one campaign, not N. The
  worker is always on — there is no interval to configure and nothing to forget.
- `recur_days` is capped at 366.

#### Give each item an owner

Work that is everyone's is nobody's. A campaign can name a **default reviewer**,
stamped onto every item it snapshots, and any single item can be reassigned:

```bash
curl -sX POST https://pam.example/api/campaigns -H "X-API-Key: $PAM_API_KEY" \
  -d '{"name":"PCI safe, Q3","scope_kind":"safe","scope_safe_id":4,"reviewer":"carol"}'

# reassign one item (CapManageUsers); "" unassigns it
curl -sX PUT https://pam.example/api/campaigns/1/items/7/reviewer \
  -H "X-API-Key: $PAM_API_KEY" -d '{"reviewer":"dave"}'

# a reviewer's own queue: pending items across every OPEN campaign (CapApprove)
curl -s https://pam.example/api/campaigns/mine -H "X-API-Key: $REVIEWER_TOKEN"
```

> **Assignment is advisory, not a gate.** It routes work and makes a queue
> visible. Anyone holding `approve` can still decide any item, and the audit
> trail records who actually decided (`decided_by`) — so accountability comes
> from the trail, not the assignment. Binding it would mean a campaign could not
> be closed once its assigned reviewer left, without adding any evidence, since
> any approver could reassign the item anyway. The **four-eyes** rule is the real
> control here and is unchanged: you may not certify access you granted yourself.

#### Nudge before it lapses

Recertification lapses quietly: the campaign stays open, the items stay pending,
and nothing happens until an auditor asks. Set a **due date** and PAMv2 nudges.

- The first reminder fires **`PAM_CERT_REMIND_DAYS`** (default `7`, `0` disables, maximum `366` — outside that range the server refuses to start rather than reminding on every campaign at once)
  before the due date, then **daily** while items are pending.
- A campaign created with a due date already inside that window — or past it —
  reminds on the next tick rather than being skipped.
- It goes to the **alert channel** (`PAM_ALERT_WEBHOOK` / `PAM_ALERT_EMAIL_*`,
  §4) and is audited as `certification.reminder`.
- It carries the pending count, how overdue it is, and **which reviewer is
  holding it up** — which is what assignment above is for.
- It **stops** when the campaign is closed, or when nothing is left pending. The
  second cancels the reminder rather than repeating it: nagging about finished
  work is how an alert channel gets muted, and a muted channel is where the next
  lapse hides. Closing the campaign is still a human's call.

A recurring campaign's successors get their own due date and their own reminder,
so a quarterly series nudges every quarter without further setup.

The whole flow is also in the console: **Certification campaigns** (menu 17) —
F6 snapshots a new campaign (due date, scope, reviewer and repeat interval),
**F7** is your own review queue, option **7** on an item reassigns it, option **5**
on a campaign opens the item review (certify / revoke per item), option **8**
closes it. The list names each campaign's scope and marks a repeating one in
amber, since that is the row you must not close by accident — and must close on
purpose to end the series.

Three capabilities, deliberately split:

| Action | Capability | Who |
|---|---|---|
| Create / close a campaign | `manage_users` | admin |
| **Certify or revoke an item** | `approve` | admin, **approver** |
| Read a campaign and its items | `read_audit` | admin, approver, **auditor** |

The middle row is the point: a recertification is a *review*, so a dedicated
**approver** can run it without holding any capability that grants access, and an
**auditor** can read the evidence without being able to change anything. Every
decision is audited (`certification.item_certified` / `certification.item_revoked`),
and the campaign itself is the point-in-time record for your evidence file.

**Per-item four-eyes.** Every access grant records who created it,
the campaign snapshot carries that creator (each item reads *"…, granted by
X"*), and **certifying an item you granted yourself is refused** (403, audited
`certification.decision_denied reason:four-eyes`) — the reviewer and the
grantor cannot be the same person. Revoking your own grant stays allowed (it
only reduces access). Grants created before the upgrade have no recorded
creator and are not blocked retroactively — the guarantee is complete once
every reviewed grant post-dates migration `0023`. Practical consequence: the
bootstrap admin key is one actor (`bootstrap-admin`), so grants it created
cannot be certified with it — mint a dedicated approver user for reviews (you
should anyway).

### 9.6c Recurring access requests

`recur_days` on an access request works the same way it does on a
certification campaign (§9.6, "Repeat it, so it does not depend on
remembering") — but a request's anchor must first clear the ordinary
four-eyes approval before recurrence ever starts, since a request grants
access rather than merely reviewing it:

```bash
curl -sX POST https://pam.example/api/access-requests -H "X-API-Key: $PAM_API_KEY" \
  -d '{"target_id":1,"reason":"weekly patch window","recur_days":7}'
# → {"id":42,"status":"pending","recur_days":7,...}   # not due yet — still pending

curl -sX POST https://pam.example/api/access-requests/42/approve -H "X-API-Key: $PAM_APPROVER_TOKEN"
# → {"id":42,"status":"approved","next_run_at":"...",...}   # the clock starts NOW, not at filing
```

- Every 7 days a **fresh, still-pending** request is auto-filed with the same
  requester/target/reason — recurrence automates the paperwork, never the
  approval decision, so a periodic access need can never quietly turn into
  standing access nobody re-reviews.
- **Stopping recurrence is the anchor's stop button**, the one an operator
  reaches for first when the periodic need ends:
  ```bash
  curl -sX POST https://pam.example/api/access-requests/42/stop-recurrence -H "X-API-Key: $PAM_APPROVER_TOKEN"
  ```
  It is idempotent (safe to call on an already-stopped or never-recurring
  request) and needs the same `approve`/`deny` capability.
- Runs under its own HA leader lock (`recur_days` is capped at 366, same as
  campaigns), on its own hourly worker — always on, nothing to configure.

### 9.6d Magic-link approval

An approver can delegate one specific decision — not their whole `approve`
capability — to someone by email, the buildable half of BeyondTrust's
out-of-band approval (no native mobile app in v1). Minting the link needs
no separate approval step of its own: creating it already requires
`approve`, so the invite itself **is** the delegation.

```bash
# Needs `approve` on the request being decided, and you cannot be its own
# requester — see the four-eyes note below.
curl -sX POST https://pam.example/api/access-requests/42/invite -H "X-API-Key: $APPROVER" \
  -d '{"email":"oncall-lead@example.com"}'
# → 201, and an email goes out with a link to /approve.html?token=...
# The email must be one bare address (422 otherwise): the decision is
# recorded as made by magiclink:<address>.

curl -s https://pam.example/api/access-requests/42/invites -H "X-API-Key: $APPROVER"
# → lists every invite for this request: outstanding, consumed, revoked

curl -sX POST https://pam.example/api/approval-invites/7/revoke -H "X-API-Key: $APPROVER"
# → the link stops working even though its TTL hasn't expired
```

- **The recipient never needs a PAMv2 account.** `approve.html` is
  unauthenticated — reached only by knowing the single-use token in the
  link — and shows the requester, target and reason before asking for a
  decision.
- **Loading the link decides nothing.** The page's first call is a safe,
  non-consuming preview; the decision itself only fires when the recipient
  clicks Approve or Deny, deliberately unlike the session-share guest page
  (§9.4c), which redeems automatically on load — approving or denying
  access is a materially higher-stakes action than joining an
  already-approved session, so it needs an explicit act, not just an
  opened email.
- **Four-eyes applies twice, not once.** The obvious defense —
  redemption uses a synthetic `magiclink:<email>` actor that can never
  equal a real requester's own actor string — does not by itself stop a
  requester from addressing an invite to their **own** inbox and
  redeeming it themselves. So the same check also runs at **creation**
  time: you cannot mint an invite for a request you filed yourself,
  regardless of whose email address you name.
- **Single-use, TTL-bound.** `PAM_APPROVAL_INVITE_TTL_MIN` (default 1440 —
  24 hours, deliberately longer than a session-share invite's 15 minutes:
  this is a decision an approver may not open for hours, closer in profile
  to a password-reset link). Revoking works even inside the TTL.
- **Audit vocabulary:** `access.invite_created` · `access.invite_revoked` ·
  the existing `access.decision_denied`, for both the self-approval refusal
  above and an ordinary decision made through the link.

### 9.7 Privileged threat analytics

PAMv2 scores the audit trail into **behavioral risk** per actor, so a supervisor
can see who is behaving abnormally — and optionally respond automatically. The
scoring is deliberately **explainable**: every point traces to a named signal
(break-glass use, blocked commands, authentication-failure bursts, off-hours
activity, credential-decryption failures, session velocity, new targets, peer
outliers and vault sweeps), not an opaque model.

```bash
# Highest-risk actors over the last hour (CapReadAudit — an auditor may read it)
curl -s https://pam.example/api/analytics/risk -H "X-API-Key: $PAM_API_KEY"
# → {"window_minutes":60,"scored_events":420,"findings":[
#      {"actor":"mallory","score":100,"level":"critical",
#       "signals":[{"name":"break_glass","count":2,"points":100}],"events":5,...}]}

# Only high-and-above, over a 24h window
curl -s "https://pam.example/api/analytics/risk?min_level=high&window_min=1440" \
  -H "X-API-Key: $PAM_API_KEY"
```

The same view is in the console as **Risk analytics** (menu 18), with the
minimum-level and window filters on-screen.

**AI agents are scored too,** — before it they were not, at all.
An executed brokered tool call counts as *activity*, so an agent shows up under
session velocity, peer-outlier comparison and new-target novelty exactly as a
human does; a denied tool call, a refused approval and a quarantined agent that
keeps knocking (`agent.quarantine_refused`) count as *blocked command*, the
signal class that is allowed to drive the automated response, so an agent going
off the rails can be cut off like anyone else.

The peer comparison stays meaningful because it is computed **per class** —
agents are compared against other agents and people against other people. Pooling
them would let a crowd of busy agents raise the bar so far that a person working
ten times their normal volume no longer stands out. A class needs at
least five actors before it is compared at all, so if you run fewer than five
agents (or fewer than five people) that class simply gets no peer comparison,
which is the safer failure: a comparison you did not make can be made
later, while a confident comparison against the wrong population produces a
finding nobody can tell from a real one.

One exemption is deliberate and worth knowing about before you go looking for it:
**an agent is never scored for off-hours activity**. An AI agent working at 03:00
is normal operation. Scoring it would put every agent you run permanently near the
per-signal cap, and a detector that fires on every member of a class every day is
one your team learns to scroll past. Off-hours remains a human signal.

**A vault sweep.** Every other signal is about what an actor did
*through* PAMv2. `vault_sweep` is about what left it: the number of **distinct
credentials** whose secret was handed to the actor as data in the window — a reveal (from the API, the console or the browser extension), a checkout, or the one-time code of
a TOTP credential, which is the second factor of the account it protects. Past the limit, each further credential
scores fifteen points:

```bash
PAM_ANALYTICS_SWEEP_LIMIT=5       # default; 0 turns the signal off
```

| Distinct secrets in the window | Score | Level |
|---|---|---|
| up to 5 | 0 | — |
| 6 | 15 | low |
| 7–8 | 30–45 | medium |
| 9–10 | 60–75 | high |
| 11 or more | 90–100 | critical |

Reading the same password repeatedly counts once. An application retrieving
the secrets it was granted (`/v1/app-secrets`) does not count — that is what an
application does at every start — and neither does a session through the proxy,
where the secret goes to the target and never to the person. Unlike a failed
login, a reveal cannot be pinned on someone else's name, so this signal **does**
drive `PAM_ANALYTICS_AUTO_STEPUP` and `PAM_ANALYTICS_AUTO_KILL`. If bulk reveals
are routine for some team — an onboarding or a migration — raise the limit
before turning either response on. It is detection, not a rate limit: the
secrets revealed before the next pass have already left, so keep
`PAM_REVEAL_DISABLED`, approvals and DoubleLock as the controls that stop one.

**Minting standing access.** A stolen administrator session is
revoked within the hour; the agent keys and the spare account it created in
its first ten minutes still work. `access_minting` counts the **distinct
identities** an actor issued a credential to in the window — a created user,
a rotated user token, an AI-agent key, a registered workload identity, an
application, a SCIM key, an endpoint agent's key or a vendor login (the last
two). Past the limit, each further identity scores ten
points:

```bash
PAM_ANALYTICS_MINT_LIMIT=3        # default; 0 turns the signal off
```

| Identities keyed in the window | Score | Level |
|---|---|---|
| up to 3 | 0 | — |
| 4–5 | 10–20 | low |
| 6–7 | 30–40 | medium |
| 8–10 | 50–70 | high |
| 11 or more | 80–100 | critical |

Creating an account and then rotating its token is one identity. Three things
do not count: people provisioned through SCIM (that is the directory working;
minting the SCIM key itself does count), a caller's own short-lived tokens
(the browser extension's, a delegated token exchange), and grants or role
changes to identities that already exist — the access review is where those
are judged. Like a vault sweep, this cannot be pinned on someone else's name,
so it **does** drive `PAM_ANALYTICS_AUTO_STEPUP` and `PAM_ANALYTICS_AUTO_KILL`.
An onboarding morning done by hand will trip it: raise the limit, or provision
through SCIM, before turning either response on. When it fires, the finding is
a list to check — the audit trail (menu 10) filtered to that actor shows each
`user.create`, `agent.create`, `app.create` and `scim.key_create` row, and
anything not expected is revoked from menus 8 (users), 26 (AI-agent keys),
15 (applications) and 29 (SCIM keys).

**What a signal means, and what to do.** Each signal in a finding
carries a `theme` and an `attack` — the MITRE ATT&CK technique it is evidence
of. The full reference is one request, or *Risk Analytics* → **F6** in the
console (option 5 displays one signal):

```bash
curl -s https://pam.example/api/analytics/signals -H "X-API-Key: $KEY" | jq '.signals[] | {name, theme, attack: .attack.id}'
```

| Signal | Theme | ATT&CK | NIST 800-53 | Drives a response |
|---|---|---|---|---|
| `break_glass` | risky behavior | T1078 Valid Accounts | AC-2, AC-6, AU-6 | yes |
| `command_blocked` | risky behavior | T1059 Command and Scripting Interpreter | AC-6, CM-7, SI-4 | yes |
| `auth_failure` | indicator of attack | T1110 Brute Force | AC-7, IA-5, SI-4 | **no** |
| `off_hours` | risky behavior | T1078 Valid Accounts | AC-2(12), AU-6 | yes |
| `decrypt_failure` | indicator of compromise | T1565 Data Manipulation | SC-28, SI-7, SC-12 | yes |
| `high_velocity` | risky behavior | T1021 Remote Services | AC-2(12), SI-4 | yes |
| `new_target` | risky behavior | T1021 Remote Services | AC-2(12), AC-6 | yes |
| `peer_outlier` | risky behavior | T1078 Valid Accounts | AC-2(12), AU-6 | yes |
| `vault_sweep` | indicator of attack | T1555 Credentials from Password Stores | AC-6, IA-5, AU-6 | yes |
| `access_minting` | indicator of attack | T1136 Create Account | AC-2, IA-4, IA-5 | yes |

Each entry also has a *meaning* — including the innocent explanation, where
there is a common one — and numbered *remediation* steps that name the console
menu or the setting to use; the last step is always how to check the others
worked. A technique here is what the signal is **evidence of**, not a claim
that it happened: `off_hours` maps to Valid Accounts because a stolen account
used at night looks like this, and so does an on-call engineer. The mappings
were written against ATT&CK v17. In the OCSF export (`GET /api/audit/ocsf`), an
`analytics.risk_flagged` finding carries the same techniques as
`finding_info.attacks`, so a SIEM can group risk findings by technique.

**Reviewing a finding.** A finding is recomputed on every read, so
without a record the same expected spike is re-investigated by everyone who
opens the screen. Anyone who can read findings can record their judgment of
one — *Risk Analytics*, option **7**, or:

```bash
curl -sX POST https://pam.example/api/analytics/reviews -H "X-API-Key: $KEY" \
  -d '{"actor":"mallory","status":"expected","hours":8,"reason":"DR drill, CHG-4411"}'
```

| Status | Means |
|---|---|
| `expected` | looked at; it is known, legitimate work |
| `investigating` | somebody is on it |
| `confirmed` | it is real, and being handled |
| `open` | withdraws the standing review |

- The finding then carries a `review`: status, reason, by whom, when, until
  when, and the score it was made at. The console shows it in the **Reviewed**
  column.
- **A review changes nothing else.** The score, the level, the alert and
  `PAM_ANALYTICS_AUTO_STEPUP` / `PAM_ANALYTICS_AUTO_KILL` are exactly as they
  would be without it. To stop a response for planned work, raise the limit or
  turn the response off, on purpose — not by marking a finding.
- **It goes stale.** If the actor's score rises after the review, the review is
  still shown and is marked `stale` (*STALE (was 50)* in the console): the
  judgment was of less than is there now.
- **It expires**: 24 hours by default, 168 at most (`hours`).
- **Nobody reviews a finding about themselves**; the attempt is audited
  `analytics.review_denied`.
- A reason of 8–500 characters is required, and there must be a finding for
  that actor in the current window.
- Each review is an `analytics.review` row in the audit trail — that row is the
  record; there is no separate table to back up or to edit.
- **Several at once.** Type 7 on several rows, or send `actors`
  (up to 100) instead of `actor`: one status and reason, recorded once per
  finding at its own score. The list is checked whole first — if it names you,
  repeats an actor, or names one with no finding now, nothing is recorded.

**Filtering findings** (PAMv2's Phase 13). `GET /api/analytics/risk` (and its CSV) takes
`actor`, `signal`, `theme`, `technique` (an ATT&CK technique; a sub-technique matches its parent),
`tactic`, `nist` (a NIST SP 800-53 control) and `review` (`expected`, `investigating`,
`confirmed`, `none`) beside `min_level`; `GET /api/analytics/signals` takes the catalog's. A
playbook asks for its own: `?technique=T1078&review=none`. People's and AI agents' findings are one
list, from one engine, and the administration MCP (`PAM_ADMIN_MCP`) reads them read-only as
`pam___findings`.

**Who holds the most privilege** (PAMv2's Phase 13): menu 48, or `GET /api/access/ranking`
(`read_audit`, `?limit=` up to 500). People with a local row and AI agents in one list, ranked by
administrative capabilities, critical targets, secrets they could take out as data, targets, and
standing reach; each entry traced, target by target, to the grant, membership or bypass behind it
(option 5 opens the reach review). The administration MCP reads it as `pam___privilege_ranking`.

**Exporting findings.** Risk Analytics → **F9**, or
`GET /api/analytics/risk?format=csv` (same `window_min` / `min_level`), gives
one row per finding and signal: score and levels, the signal's count and
points, theme, ATT&CK technique, NIST 800-53 controls, meaning, the numbered
remediation steps, the review standing on the finding, and first/last seen —
what a remediation team needs without opening the console. Cells a spreadsheet
would run as a formula are neutralised, and each export is audited
(`report.view report:risk format:csv`).

To run it continuously, enable the background worker. Each pass scores the window
and, for a **newly elevated** high/critical actor, appends an
`analytics.risk_flagged` audit event and fires your alert channel
(`PAM_ALERT_WEBHOOK` / syslog / email). With auto-kill on, a **critical** actor's
live sessions are terminated (`analytics.auto_response`):

```bash
PAM_ANALYTICS_INTERVAL_MIN=5      # score every 5 minutes (0 = worker off, endpoint stays on)
PAM_ANALYTICS_WINDOW_MIN=60       # how far back each pass looks
PAM_ANALYTICS_AUTO_KILL=true      # cut off a critical-risk actor's live sessions
PAM_ANALYTICS_BUSINESS_START=7    # business hours for the off-hours signal…
PAM_ANALYTICS_BUSINESS_END=20     # …outside 07:00–20:00 or on a weekend counts as off-hours
PAM_ANALYTICS_TIMEZONE=America/New_York   # interpret business hours in this zone (empty = UTC)
```

Audit timestamps are stored in **UTC**, so set `PAM_ANALYTICS_TIMEZONE` (an IANA
name) if your business hours are local — otherwise the off-hours window is
evaluated in UTC. A high-risk actor is not re-alerted every pass, but a sustained
or recurring incident **is** re-alerted (and, if critical, re-killed) once per
`PAM_ANALYTICS_WINDOW_MIN`, so a repeat incident is never silently suppressed. The
read endpoint's `?window_min=` is capped (at 7 days) so a single request can't be
made to score the entire audit history. Leave auto-kill off until you trust the
scores in your environment.

### 9.8 Identity blast radius / CIEM

Where §9.7 scores *behavior*, this answers a **structural** question: if this
identity were compromised, what could it actually reach? `POST /api/blast/analyze`
(`read_audit`) runs a read-only analysis over a **normalized identity graph** you
submit — no cloud credentials are involved and nothing is persisted. Producing
the graph (from AWS `GetAccountAuthorizationDetails`, Okta, GitHub, Workspace…)
is an **external ingester's** job; PAMv2 ships the engine, not the collector.

```bash
curl -H "X-API-Key: $PAM_API_KEY" -X POST http://localhost:8080/api/blast/analyze -d '{
  "graph": {
    "principals": [
      {"id":"github:deploy-bot","kind":"service","provider":"github"},
      {"id":"aws:role/deploy","kind":"role","provider":"aws"},
      {"id":"aws:role/admin","kind":"role","provider":"aws","admin":true}
    ],
    "edges": [
      {"from":"github:deploy-bot","to":"aws:role/deploy","kind":"can_assume","via":"oidc-trust"},
      {"from":"aws:role/deploy","to":"aws:role/admin","kind":"can_escalate_to","via":"iam:PassRole"}
    ]
  },
  "source": "github:deploy-bot"
}'
```

The response carries **findings** (a non-admin that can pivot to an effective
admin = privilege escalation; a pivot across providers = lateral movement;
severity derived, critical when both), each with a **remediation** naming the
earliest pivot edge to cut — the least-disruptive break — plus the `source`
principal's blast radius. Pass `target` instead to ask *who can reach* it.

**Limits.** One request takes a graph of up to 20,000 principals and 100,000
edges (4 MiB). A path is followed for at most **64 hops**: anything further from
its source is not reported as reachable. At most **10,000 findings** come back;
when there were more, the response carries `"findings_truncated": true`. A graph
in which nearly everything reaches nearly everything is refused with `422`
("too densely connected to analyse in one request") rather than worked on:
send one account or one provider at a time.

Two properties worth knowing when you read the output: an edge exists only where
the permission **really holds** (the AWS evaluator applies the real order —
explicit `Deny` wins, then SCP and permission-boundary ceilings, then an identity
`Allow`), and a condition the engine cannot evaluate is reported as **uncertain**
rather than guessed, which also marks the path's remediation *needs-review*. A
graph whose edge references an unknown principal is rejected fail-loud; requests
are capped at 4 MiB. Every analysis is audited `blast.analyze`.

### 9.9 What can this subject reach?

§9.8 asks the structural question about a graph you submit; this asks it about
**the server's own grants**, and it is the question an investigator actually starts
with. Every grant lookup inside PAMv2 is target-indexed — "who may reach this
target" — which is what the connect gate needs and the reverse of what a review
needs. Answering the review's question used to mean opening every target in turn
and working it out by hand.

`GET /api/access/reach?subject=<name>&kind=user|agent` (`read_audit`) answers it
directly, and says **why** each target is reachable:

```bash
curl -H "X-API-Key: $PAM_API_KEY" \
  "http://localhost:8080/api/access/reach?subject=alice"

# an AI agent: a key name, or the full SPIFFE ID of an attested workload
curl -H "X-API-Key: $PAM_API_KEY" \
  "http://localhost:8080/api/access/reach?subject=spiffe://example.org/ns/prod/sa/planner&kind=agent"
```

```json
{
  "subject": "alice", "kind": "user", "known": true, "roles": ["user"],
  "blocked": [],
  "total": 3, "counts": {"grant": 1, "safe": 1, "open": 1},
  "targets": [
    {"target": "prod-db-01", "via": "grant", "subject_type": "user", "subject": "alice"},
    {"target": "prod-web-01", "via": "safe", "safe": "prod", "subject_type": "role", "subject": "user"},
    {"target": "lab-01", "via": "open"}
  ]
}
```

The `via` values are the five ways access happens: `grant` (a direct target grant
naming the subject or a role it holds), `safe` (membership of the safe the target
sits in), `admin` (the built-in admin bypass), `unlimited_vault_access` (the
named override for a personal safe) and **`open`** — the target has no
grants at all, so any connect-capable principal reaches it. Read the `counts`
first: "reaches 40 targets, 37 of them open" is a very different finding from 40
grants somebody decided on, and a flat total hides it.

**`blocked` is the other half of the answer**, and on a screen whose
red `open` rows are meant to be read as a finding it is the half that keeps the
total honest. It lists every reason the subject cannot exercise this reach *right
now* — facts about the subject, never about a target, so each applies to the
whole answer at once:

| reason | means |
|---|---|
| `no_usable_capability` | holds none of `connect` / `reveal_secret` / `call_tool`, so no grant it holds can be acted on — an **auditor** is the ordinary case |
| `deactivated` | a local user with `active=false` (SCIM deprovisioning); its token no longer resolves |

The targets and the total do not change when `blocked` is non-empty. That is
deliberate: a suspended account's grants are still grants and come back the
moment somebody flips it on, which is exactly why they are worth reviewing. But
"reaches 40 targets" and "would reach 40 targets if it could log in" are
different findings, and an empty `blocked` is what tells them apart.

From the console: menu **31**, or option `5` on a row in the user list (menu 8).
For an agent (`kind=agent`) it answers what this server's grants let the agent reach
through the agent broker's door to this server, where only a grant reaches, never a
target nothing gates; the agent's key, owner and whether it is stopped are the agent
broker's. Each query is audited `access.reach_query`, with the blocked reasons in the
detail.

Two things it deliberately does **not** do:

- **A directory-authenticated identity (AD/LDAP/Entra/OIDC/SAML) returns 404.**
  Its roles are decided by group mapping at login, so PAMv2 has nothing to
  evaluate between logins; answering with the built-in defaults would be
  inventing an identity. Local users and agents are reviewable this way.

What you get is **standing** reachability: what the grant model admits. A connect
attempt still passes the gates that can only narrow it — an access request's
approval and its window, a vendor contract, a checkout, step-up, posture,
maintenance windows, quarantine — so the list is an upper bound on what the
subject can reach right now, and the complete list of what it stands to reach at
all. That is the right shape for a review: an entitlement nobody uses is still an
entitlement.

---

## 10. Security & hardening notes

- **Secure protocols only.** Front the portal/API with **HTTPS**; use `sslmode=verify-full`
  to Postgres; prefer **LDAPS** for AD. Plain HTTP/LDAP only in isolated dev.
- **Vault key management (envelope encryption).** Secrets are sealed with per-secret
  data keys that are wrapped by a Key Encryption Key (KEK). In **production use a
  KMS-backed KEK** (`PAM_KEK_PROVIDER=vault-transit`, [HashiCorp Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit))
  so the root key never leaves the KMS. The `local` KEK (`PAM_MASTER_KEY`, base64
  in an env var) is **for development and tests only**.
- **Protect `PAM_MASTER_KEY`** (local KEK). It wraps the entire vault. Back it up out-of-band; a DB dump without it is useless (that's the point). With a KMS KEK there is no local key to protect.
- **Rotate** the bootstrap `PAM_API_KEY` and any per-user tokens periodically; delete users who no longer need access.
- **Least privilege on the network:** see the [ports & flow matrix](PORTS-AND-FLOWS.md) for the firewall/NetworkPolicy baseline. The database must be unreachable from operator and target zones.
- **Upgrades that cross the vault format are breaking (pre-1.0).** The current token format is `v2:` with a per-credential AAD; there is no in-place migration from earlier ciphertext (older AAD, or the pre-GCM PKCS#11 wrap). A deployment that carries vaulted secrets across such a change must re-enter its credentials. Fresh installs are unaffected.
- Transport/data hardening — native HTTPS, security headers, per-IP rate limiting, versioned migrations, and vault key rotation — is built in; enforce `sslmode=verify-full` to Postgres at deploy time.
- **Fail-closed controls to enable in production** (each off by default so the demo stays turnkey):
  - `PAM_REQUIRE_HTTPS` / `PAM_REQUIRE_DB_CLIENT_TLS` — refuse to start without TLS on the API and DB-proxy operator legs.
  - `PAM_DB_UPSTREAM_CA` (or `PAM_DB_UPSTREAM_TLS_VERIFY`) — verify the upstream PostgreSQL certificate so the injected DB credential can't be MITM'd; `PAM_SSH_KNOWN_HOSTS` does the same for SSH targets.
  - `PAM_REQUIRE_RECORDING` — refuse a session that cannot be recorded. It
    covers **every** path to a target, not only the proxies: the
    SSH proxy, the WinRM proxy, the PostgreSQL proxy, the in-portal RDP viewer
    (needs `PAM_GUACD_RECORDING_PATH`) and the REST WinRM endpoint (needs
    `PAM_RECORDING_DIR`). The check runs *before* anything happens on the target,
    and each refusal is audited (`rdp.refused`, `winrm.refused`). Before that fix
    the flag silently did not cover the two HTTP paths, so an operator who set it
    believed rather more than was true.
  - `PAM_PROXY_AUTH_RATE_LIMIT` (default on, 10/min) — throttles guessing of `PAM_API_KEY` on the SSH/DB proxies; `PAM_AUTH_RATE_LIMIT` (default on, 20/min) does the same for failed `X-API-Key`, agent-key and application-key attempts over HTTP; `PAM_TRUSTED_PROXY_HOPS` keeps both API limiters accurate behind a reverse proxy.
- **A strong `PAM_API_KEY` is enforced** (≥16 chars) on any real database; the bootstrap key is presented as the proxy password, so treat it like a root credential and rotate it.
- **Secret delivery is fail-closed on the audit trail** — a reveal/checkout/app-secret is refused (503) and a proxied session is denied if the action can't be durably audited, so a secret is never handed out unrecorded.
- **Directory deprovisioning** — disabling a user upstream doesn't end their live login until you revoke it; run `POST /api/identity/reconcile` on a schedule (it revokes disabled directory sessions) or `POST /api/login-sessions/revoke` on demand. See §7.
- For the full self-audit — what was hardened, what's a documented trade-off, and what remains a future phase — see **[SECURITY-GAPS.md](SECURITY-GAPS.md)**.

## 11. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `401 invalid or missing API key` | Wrong/expired key or token; check `X-API-Key`. Each failure is audited `api.auth_failed` — check the trail if you didn't expect them. |
| `429 too many failed attempts; try again shortly` | `PAM_AUTH_RATE_LIMIT` throttled repeated bad bearer credentials from one IP (API key, agent key or app key). Fix the credential and wait a minute; a burst you didn't cause is worth investigating in the audit trail. |
| `403 your role does not permit this action` | The identity's role lacks the capability — expected for non-admins. |
| Proxy: `your role may not open sessions` | The token belongs to an `auditor`/`approver`; only `admin`/`user` can connect. |
| Proxy: `upstream connection failed` | Target host/port wrong or unreachable, or the vaulted credential is invalid. |
| Proxy: `too many attempts; try again shortly` | `PAM_PROXY_AUTH_RATE_LIMIT` throttled repeated bad auth from one IP — wait a minute, or raise the limit for a busy bastion IP. |
| `503 audit log unavailable; secret access denied` | The audit store is down; secret delivery fails closed by design. Restore the database, then retry. |
| `PAM_API_KEY must be at least 16 characters` at startup | Strengthen the key (or set `PAM_ALLOW_WEAK_API_KEY=true` for a demo). |
| `PAM_MASTER_KEY is required` at startup | Env var unset — generate with `-genkey`. |
| Portal shows empty panels for a non-admin | Expected: panels the role can't read stay empty (403s are tolerated). |
| `SSO FAILED: NAME_TAKEN` | Another OIDC subject already signed in under this name (`login.failed reason:name-held-by-another-subject`). If it is the same person with a new account at the provider, release the name: `GET` then `DELETE /api/sso-subjects/{id}` (§7.2). If it is not, somebody gave themselves another person's name. |
| `SSO FAILED: INVALID_NAME`, or `403 this account's name cannot be used with PAMv2` at sign-in | The name the directory or the provider signs this person in under has a colon or a control character, or is one PAMv2 acts under itself (`system`, `break-glass`, …). The audit row is `login.failed reason:invalid-name`. Change the attribute at the provider (§5, the naming rule). |

## Change log

| Date | Change |
|---|---|
| 2026-12-26 | PAMv2's Phase 37: *Undoing a deletion*, `PAM_DELETED_KEEP_DAYS`, menu 54. |
| 2026-12-25 | §7.3: a target that requires a grant (`require_grant`), and what leaves one closed (finding FZ). An empty safe leaves its targets closed, which this page had the wrong way round. |
| 2026-12-24 | What a rotation asks: one approval per target (FV), a shared account's home when a remediation may reset it (FW), and every target holding it when a version is restored (FX). |
| 2026-12-24 | A password changed on the host: vault the one it has now (`POST /api/credentials/{id}/secret`, option 13; finding FU, fixed). The notice cause `set-by-hand`. |
| 2026-12-24 | Reconciliation: `unverified`, a target that did not answer (finding FT), and what puts a wrong password right (FU, open). §9: a syslog stream connects again when the collector closed the connection (FS). |
| 2026-12-24 | §9: what a syslog stream to a SIEM can lose, which the page said was nothing (finding FS). |
| 2026-12-24 | *Command control*: an agent's Windows command is matched whatever its capitals and refused when it hides what runs, and an agent's refused command is an alert (finding FR). |
| 2026-12-23 | PAMv2's Phase 36: *The agents a person answers for*, option 10 on *Work with Users*. |
| 2026-12-17 | PAMv2's Phase 35: *Removing a standing key (four eyes)*, under *Standing SSH keys*: with `PAM_SSH_KEY_REMOVAL`, one administrator asks, a second approves, and PAMv2 removes exactly that key's lines from the file the scan read, on record first; a key PAMv2 manages is rotated, not removed; console menu 52. |
| 2026-12-17 | PAMv2's Phase 34: *An account per session* under *Database targets (MySQL)*: a `db_zsp` credential with a `template` on a `mysql` target, the provisioner, the template rule, the record (`mysql_accounts`), the sweep, and the `db.account.*` rows; the rotation on MariaDB; MariaDB 11.4 in CI. |
| 2026-12-17 | PAMv2's Phase 33, its review: the worker checks the person behind every membership on every pass and the account at every reading, whichever door cut them off; an addition is written on its request before the directory is asked, so a lost reply still ends through a removal; a removal finds the account again and takes out both DNs; a held account the group does not list is said and stays held; a requester may end their own request for a group early. |
| 2026-12-17 | PAMv2's Phase 33: *Just-in-time directory groups*, a request for a directory group decided as any access request and carried out in the directory for its window (`PAM_DIRECTORY_GROUPS_FILE`, `PAM_DIRECTORY_GROUP_BIND_DN`/`_PASSWORD`, `PAM_DIRECTORY_GROUP_RECONCILE_MIN`, `/api/directory-groups`, menu 53): what it changes and when, what it records first, what reading the groups back finds, and what it does not do. |
| 2026-12-17 | PAMv2's Phase 32: *Evidence on write-once storage* (§9.2a), an S3 bucket with Object Lock (`PAM_EVIDENCE_S3_*`) for checkpoints, the archive and recordings, read back by the checks and the offline tools (`s3://`); retention sweeps at start. |
| 2026-12-17 | The review of Phase 31: only the grants that admit a session widen an exec session's namespaces, and the brokered kubectl door is held to them too; a session that ends while its token is made opens no exec; a minting token is never revealed, checked out, delivered to an application or exported; a pod login may name its minter (`<pod>@<minter>@<target>`); the example's admission policy holds the minter's tokens to a bound Secret and ten minutes. |
| 2026-12-17 | PAMv2's Phase 31: *Kubernetes exec sessions*, a person's shell in a pod through the SSH gateway and the portal's terminal (`PAM_K8S_EXEC_SESSIONS`), on a token made for the session from a `k8s_token_request` credential and bound to a Secret deleted at its end; a person's grant names namespaces on a `kubernetes` target. |
| 2026-12-17 | PAMv2's Phase 30: *Web targets (self-hosted consoles)*, the web session listener (`PAM_WEB_ADDR`, `PAM_WEB_PUBLIC_URL`, `PAM_WEB_UPSTREAM_CA`), `web_login`, what a session records and refuses; `web` in the table of protocols. |
| 2026-12-17 | The four findings the review left open, fixed: a key file reached through a link into `/proc`, `/sys` or `/dev` is not read; a notice address holds no query string; a SCIM key for groups leaves a person a live sign-in makes privileged; PKCS#11 replicas make one key and reopen a dropped session. |
| 2026-12-16 | The review of Phases 23 to 29: checkpoints (the newest is the highest row, a cut needs a verified anchor, the restore procedure, the trust anchor), the key scan (a vaulted key is managed on its own account, a foreign authority's line is reported, closed homes), MySQL (the commands that pass, `KILL`, the rotation's quoting and errors, the agents' read-only), SCIM PATCH paths, a delegate's own groups, the agents' console in `pam-server`, a Transit key that can leave Vault, a dead receiver. |
| 2026-12-16 | PAMv2's Phase 29: *Database targets (MySQL)*, the gateway (`PAM_MYSQL_ADDR`), what it records and refuses, rotation and verification of a MySQL account, and what it has been run against; `mysql` in the table of protocols. |
| 2026-12-16 | PAMv2's Phase 28: *Standing SSH keys*, a scan of each target's `authorized_keys` (`POST /api/targets/{id}/scan-ssh-keys`, `GET /api/standing-ssh-keys`, menu 52, `PAM_SSH_KEY_SCAN_INTERVAL_HOURS`) and its five findings. |
| 2026-12-16 | PAMv2's Phase 27: *Zero Standing Privilege: ephemeral SSH certificates*, where the authority's key lives (`PAM_SSH_CA_PROVIDER`: a PKCS#11 token, or Vault Transit), and how to move an existing authority. |
| 2026-12-16 | PAMv2's Phase 26: *Rotation notices*, a signed message to a subscribed address when a credential rotates (`PAM_ROTATION_NOTICE_HOSTS`, `/api/rotation-subscriptions`, menu 51): what it says, what an address must pass, and how delivery is retried and recorded. |
| 2026-12-16 | PAMv2's Phase 25: *Audit trail*, checkpoints written on a schedule (`PAM_AUDIT_CHECKPOINT_DIR`), read back at start and at every verification, and checked offline with `pam-server -verify-checkpoints`; the start does not refuse. |
| 2026-12-16 | PAMv2's Phase 24: *Database targets (SQL Server)* says what the gateway has been run against, a real driver and a real SQL Server in CI, and what that found. |
| 2026-12-16 | *Zero Standing Privilege: ephemeral database roles*: the four audit actions are what the database answered; a refused `CREATE ROLE` or `DROP ROLE` is recorded as failed (fixed that day). |
| 2026-12-15 | *Groups as grant subjects*: a row's groups are given at creation and nothing changes them after; the guide said SCIM sets them, and it does not (the roadmap's Phase 23). |
| 2026-12-15 | PAMv2's Phase 23: *SCIM groups* (a provider pushes groups and their members; a key for groups, minted by an administrator) and *Changing a person's groups by hand* (`PUT /api/users/{id}/groups`, both consoles, and what happens when somebody leaves a group); *Groups as grant subjects* says who is in a group as it now is. |
| 2026-12-14 | v0.3.1 fixes: `PAM_CLIENT_CERT_PROXIES`, the proxies a forwarded certificate is believed from; `PAM_CLIENT_CRL_FILE` holds one CRL per client CA, and a certificate is held to its issuer's; what a sign-in by certificate makes is bound to the certificate, and it makes no personal token; attaching a shared account asks for its reach where it already is; a token and an SSH key carry the groups of their owner's latest sign-in; the escrow export leaves DoubleLocked credentials out and matches `PAM_ESCROW_EXCLUDE` in any capitals; a `tcp` tunnel whose capture fails ends when recording is required; the history search counts the SSH gateway's refusals. |
| 2026-12-13 | Phase 22: §3.6, the cipher profile and the FIPS build ([FIPS](FIPS.md)). |
| 2026-12-13 | Phase 21: *Tunnels to what speaks no protocol PAMv2 knows: `tcp` targets* (`PAM_TCP_CAPTURE`, `PAM_TCP_CAPTURE_MAX_MB`). |
| 2026-12-13 | Phase 20: the `PAM_ESCROW_*` settings; the escrow export is in BACKUP-AND-RESTORE. |
| 2026-12-13 | Phase 19: *Signing in with a client certificate* (`PAM_CLIENT_CA_FILE`, `PAM_CLIENT_CRL_FILE`, `PAM_CLIENT_CERT_NAME`, `PAM_CLIENT_CERT_MFA`, `PAM_CLIENT_CERT_HEADER`, `POST /api/login/certificate`). |
| 2026-12-13 | Phases 16 to 18: groups as grant subjects (§7.3); searching what happened, and retention behind a signed anchor; one account, many targets (*One account, many targets: shared accounts*, `/api/shared-accounts`, `/api/credential-groups/{id}/share`, menu 50). |
| 2026-12-12 | The audit of 2026-12-12: revoking a person's sign-ins and rotating their token both remove their personal tokens and their SSH sign-in keys; every key offered to the proxy counts against its rate limit; a personal token and a key do not read their owner's token expiry (EE, open). |
| 2026-12-10 | Phase 13: findings filtered by what they are; who holds the most privilege (menu 48, `/api/access/ranking`); one engine for people and agents. |
| 2026-12-10 | Phase 12: how long a login lasts and when the factor is asked again (`PAM_LOGIN_TTL_HOURS`, `PAM_LOGIN_IDLE_MIN`, `PAM_MFA_REMEMBER_MIN`); a person who lost their factor (rescues, `PAM_MFA_RESCUE_FOUR_EYES`); signing in to the proxy with a key (`PAM_PROXY_PUBLICKEY_LOGIN`). |
| 2026-12-10 | The audit of Phases 8 to 13: §4 lists the six settings of Phases 11 and 12 it lacked; a rescue is issued by name for a directory's person; revoking sign-ins ends personal tokens and remembered browsers; an administrator sees and removes anyone's SSH sign-in key (menu 45). |
| 2026-12-10 | Phase 11: tokens a person makes for themselves (menus 44, 45; `/api/me/tokens`, `/api/tokens`; `PAM_PERSONAL_TOKEN_MAX_DAYS`); the bearer prefixes and the gitleaks rules. |
| 2026-12-10 | Phase 9: one person, one name. Every sign-in source and every stored name in one spelling; the advice to type names in lower case is gone; `-one-name`. |
| 2026-12-10 | Phase 8: `PAM_ALERT_WEBHOOK_SECRET` signs the alert webhook, whose deliveries queue for one worker. |
| 2026-12-07 | Phase 7, step 3: the agent broker's console and API at `/agents/` on this listener; its own listener the agents' door. |
| 2026-12-07 | Phase 6, step 4c: the export as a signed pack (`format=pack`), `pam-server -verify-export`; the old broker chain's head in the trail. |
| 2026-12-07 | Phase 6, step 4b: one SIEM stream in `pam-server`, from either program's settings. |
| 2026-12-07 | Phase 6, step 4a: the SIEM stream runs on the one engine (a lease, a kept connection, failure rows and alerts). |
| 2026-12-07 | Phase 6, step 3c: `-rotate-kek` records its intent first. |
| 2026-12-07 | Phase 6, step 3b: the trail's head follows the agent broker's signer lineage and answers it. |
| 2026-12-07 | Phase 6, step 3a: the audit trail is chained always; the head and verify answers; retention archives only. |
| 2026-12-07 | Phase 5, step 5b: agents are granted with subject type `agent`; an agent's grant closes nothing to people. |
| 2026-12-07 | Phase 5, step 4: this server's own broker gave way to the agent broker; §7.5's agent section, the settings, campaigns and the access review say so. |
| 2026-12-07 | Phase 5, step 3: the agent broker reaches this server's targets through its agent gates. |
| 2026-12-07 | Phase 5, step 2: `PAM_POLICY_FILE` runs the agent broker in this server; `PAM_AGENT_BROKER_LISTEN_ADDR`. |
| 2026-12-07 | Phase 4, step 4: `PAM_AGENT_BROKER_URL` and main menu 43. |
| 2026-12-07 | Phase 4, step 1: the profile vocabulary lists `unlimited_vault_access` and `manage_agents`. |
| 2026-12-07 | Menu 14: the IaC export carries only overridable `PAM_*` keys, not the agent broker's state in a shared `settings` table. |
| 2026-12-07 | The messages and names it quotes say PAMv2, as the programs now do. The SIEM source fields keep `PAMv1` (§9). |
| 2026-12-07 | Audit: sentences that told how something behaved before a PAMv1 phase are gone, and features are named for what they are rather than the phase that built them. Two notes stay on purpose: tokens minted by a release older than token expiry have none (they can still be in a migrated database), and a known gap points at the record that explains it. |
| 2026-12-07 | **What a SIEM rule matches on.** §9: the source every forwarded record and OCSF event names (`PAMv1`, in the CEF and LEEF headers, the syslog APP-NAME and `metadata.product`), and the fields to match an action on. |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
