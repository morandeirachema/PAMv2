# PAMv2 agent broker — Manual

> 🟢 **Living document** — updated in the same change as the code (see the [docs hub](README.md)).
>
> Last updated: 2026-12-26 · Reflects: PAMv2 v0.4.7.

This is the administrator's and operator's manual: how to install the agent broker, configure it, put
targets and credentials in it, give an AI agent an identity and a grant, write the policy that
decides what the agent may do, point an MCP client at it, approve what needs a human, and read
the audit trail. For *why* it is built this way read the
[High-Level Architecture](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md); for the engineer's map read the
[Low-Level Architecture](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md).

## The whole manual on one screen

Thirteen sections; the long ones are listed by what is in them. In order, they are also the
order to do things in the first time: install, configure, sign in, add people, add what agents
may reach, write policy, connect a client.

| Section | In it |
|---|---|
| [1. The mental model in one minute](#1-the-mental-model-in-one-minute) | (one section) |
| [2. Install and run](#2-install-and-run) | (one section) |
| [3. Configuration](#3-configuration) | (one section) |
| [4. Authenticating as a human](#4-authenticating-as-a-human) | [The console](#41-the-console) |
| [5. Humans: users, roles, approver groups](#5-humans-users-roles-approver-groups) | [The subjects a human signs in with](#51-the-subjects-a-human-signs-in-with) · [Proving a binding by signing in](#52-proving-a-binding-by-signing-in) |
| [6. Inventory: targets, credentials, agents, grants](#6-inventory-targets-credentials-agents-grants) | [Targets](#61-targets) · [Credentials](#62-credentials) · [Agents](#63-agents) · [Workload identity: agents without a key](#631-workload-identity-agents-without-a-key) · [OAuth 2.1 for MCP clients](#632-oauth-21-for-mcp-clients) · [Discovering agents on Kubernetes](#633-discovering-agents-on-kubernetes) · [The human behind a session: `delegation: user`](#634-the-human-behind-a-session-delegation-user) · [Signals from the identity provider: OpenID Shared Signals](#635-signals-from-the-identity-provider-openid-shared-signals) · [Credentials that are not bearers: DPoP](#636-credentials-that-are-not-bearers-dpop) · [Grants](#64-grants) · [Running a command: `ssh_exec`](#65-running-a-command-ssh_exec) · [Hosts without passwords: SSH certificates](#651-hosts-without-passwords-ssh-certificates) · [Querying a database: `db_query`](#66-querying-a-database-db_query) · [What comes back is scrubbed: result redaction](#67-what-comes-back-is-scrubbed-result-redaction) · [Just-in-time access: `request_access` and `release_access`](#68-just-in-time-access-request_access-and-release_access) · [Risk signals and automatic suspension](#69-risk-signals-and-automatic-suspension) · [Access reviews](#610-access-reviews) · [Delegation chains: `delegate`](#611-delegation-chains-delegate) · [Calling an HTTP API: `http_call`](#612-calling-an-http-api-http_call) · [Ephemeral database roles: no standing login](#613-ephemeral-database-roles-no-standing-login) · [Rotating a password on the target](#614-rotating-a-password-on-the-target) · [Kubernetes: `k8s_get`, `k8s_logs`, `k8s_rollout_restart`](#615-kubernetes-k8s_get-k8s_logs-k8s_rollout_restart) · [Windows: `winrm_exec`](#616-windows-winrm_exec) · [SQL Server: `db_query` on an `mssql` target](#617-sql-server-db_query-on-an-mssql-target) · [What each agent uses: activity, least privilege, idle agents](#618-what-each-agent-uses-activity-least-privilege-idle-agents) |
| [7. Policy](#7-policy) | [Rehearsing a policy change](#71-rehearsing-a-policy-change) · [Policy across calls](#72-policy-across-calls) · [An external decision point](#73-an-external-decision-point) |
| [8. Audit](#8-audit) | [Session recording: what the agent was shown](#81-session-recording-what-the-agent-was-shown) · [Streaming the trail to a SIEM](#82-streaming-the-trail-to-a-siem) · [Evidence packs and posture](#83-evidence-packs-and-posture) |
| [9. Connecting an MCP client](#9-connecting-an-mcp-client) | [Your assistant on the agent broker: the read-only administration MCP](#91-your-assistant-on-the-agent-broker-the-read-only-administration-mcp) · [What a standard client can and cannot do](#92-what-a-standard-client-can-and-cannot-do) · [A client that speaks Tasks, and one that can open a URL](#93-a-client-that-speaks-tasks-and-one-that-can-open-a-url) |
| [10. Approving a parked call](#10-approving-a-parked-call) | [Stopping everything: the kill switch](#101-stopping-everything-the-kill-switch) · [Deciding from chat: cards and decision links](#102-deciding-from-chat-cards-and-decision-links) · [Stopping one target](#103-stopping-one-target) · [Stopping one run](#104-stopping-one-run) · [Approving a plan, not each call](#105-approving-a-plan-not-each-call) · [Asking an approver on their authenticator](#106-asking-an-approver-on-their-authenticator) |
| [11. Fronting an upstream MCP server](#11-fronting-an-upstream-mcp-server) | [An upstream that needs a login: `oauth_login`](#111-an-upstream-that-needs-a-login-oauth_login) |
| [12. Operations](#12-operations) | (one section) |
| [13. Troubleshooting](#13-troubleshooting) | (one section) |

## 1. The mental model in one minute

- **Agents are the only requesters.** An agent is an MCP client. It authenticates to the agent broker
  with its own bearer key and sees a list of tools. It never sees a credential.
- **Humans administer, approve and audit.** Three roles: `admin`, `approver`, `auditor`.
  Nobody connects *through* the agent broker.
- **A target** is something privileged: a machine (SSH), a PostgreSQL database
 or a SQL Server one, an upstream MCP server, an HTTP API reached only inside an allow
  list, a Kubernetes API server reached only in the namespaces a grant names
 or a Windows host over WinRM/HTTPS. **A credential** is a vaulted secret for a target. **A grant** lets one named agent
  reach one target. No grant, no access.
- **Policy** decides every call: first matching rule wins, no match is a deny. A rule may
  `allow`, `deny` or `require_approval` (a human decides; the agent collects the result later).
- **Everything is audited**, with an actor, and the broker's events are hash-chained.

One call, start to finish:

```mermaid
flowchart LR
    ag["Agent<br/>any MCP client"] --> o["Origin allowed"] --> au["Agent verified<br/>from its own key"] --> sc["Arguments match<br/>the tool's schema"] --> po{"Policy"}
    po -- "deny, or no rule matches" --> x["Refused, and recorded"]
    po -- "require approval" --> pk["Parked<br/>a human decides"]
    po -- "allow" --> ch["Intent written to the hash chain<br/>(or the call does not run)"]
    pk -- "approved" --> ch
    ch --> ex["Executed by the agent broker<br/>credential opened just in time"]
    ex --> rs["Result bounded and recorded,<br/>returned to the agent"]
```

## 2. Install and run

**The agent broker runs in `pam-server`**, which starts it when its policy file is set
(`PAM_POLICY_FILE`). It deploys with the server, from the repository's
[`deploy/`](../deploy/README.md): Docker Compose, the Kubernetes manifests, the Helm chart or
the Terraform module, each with the agent broker on. Until PAMv2's Phase 7 it was a program of
its own, `pam-broker`, with its own image and manifests; a deployment of it moves as
[the upgrade note](../deploy/UPGRADING.md#phase-7-step-4-one-binary) says.

**Docker Compose** (`pam-server` and a hardened PostgreSQL), from the repository root:

```bash
cd deploy/docker
cp .env.example .env            # set the keys; PAM_MASTER_KEY from `pam-server -genkey`
cp ../agent-broker/policy.example.yaml agent-policy.yaml && $EDITOR agent-policy.yaml
$EDITOR docker-compose.yml      # uncomment the agent broker's port and policy mount, set PAM_POLICY_FILE
docker compose up --build       # the server on :8080, this console at /agents/, the MCP front door on :8081
```

**Kubernetes**: the server's manifests ([`deploy/k8s/`](../deploy/k8s/README.md)), with the
agent broker's policy mounted and port `8081` exposed (the commented lines there say where); or
the Helm chart with `agentBroker.enabled` and `agentBroker.policy`; or the Terraform module with
`agent_broker_policy`.

**For development only**, build and run `pam-server` with the in-memory store:

```bash
export PATH=$HOME/.local/go/bin:$PATH      # wherever your Go lives
git clone https://github.com/morandeirachema/PAMv2 && cd PAMv2
go build ./cmd/pam-server

export PAM_MASTER_KEY=$(./pam-server -genkey)   # keep this: it is the vault's root key
export PAM_API_KEY=change-me-to-16-plus-chars # the bootstrap administrator key
export PAM_DATABASE_URL=memory               # demo store; nothing survives a restart
export PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml
./pam-server
```

Check it is alive and ready:

```bash
./pam-server -healthcheck && echo healthy     # the server's liveness, works under native TLS too
curl -s localhost:8080/agents/readyz       # the agent broker's: liveness plus a database ping; 503 when the store is gone
```

`pam-server`'s flags for the agent broker: `-rewrap` converts the `v1:` tokens sealed before
PAMv2's Phase 2, or moves every vault token to a new KEK (§12); `-checkpolicy FILE` loads a
policy file with the server's loader and exits 0 only when it loads (§7.1; for CI, needs no
other configuration); `-merge-people` (§5) and `-verify-export` (§8.3); `-carry-chain-key`, run
before this program's own database moves beside a server's (`deploy/UPGRADING.md`, Phase 7,
step 4), so its chain from before the move verifies there. `-genkey`, `-healthcheck`
and `-version` are the server's own.

Operational logs go to stdout as JSON (`PAM_LOG_FORMAT=text` for humans). They never carry a
secret or a header value. The **audit trail** is a different thing: it lives in the store and
is read through the API (§8).

## 3. Configuration

Everything is a `PAM_*` environment variable, in `pam-server`'s environment: the agent broker runs
there when `PAM_POLICY_FILE` is set. Sixteen of them are the server's too, and mean one thing
since PAMv2's Phase 7 (`PAM_DATABASE_URL`, `PAM_MASTER_KEY`, `PAM_API_KEY`, the TLS pair, the
deny list and the rest of `config.SharedSettings`): the server reads them, and the agent broker
takes its values. Parsing is strict: a boolean must be `true|false|1|0`, a half-set TLS pair or
a missing required variable stops the server with a message naming the variable.

| Variable | Default | Meaning |
|---|---|---|
| `PAM_LISTEN_ADDR` | `:8080` | The server's listener, where this program's REST API and console are, under `/agents/` |
| `PAM_MCP_ADDR` | *(empty)* | A second listener for the agent front door `/mcp`, beside `PAM_AGENT_BROKER_LISTEN_ADDR`; `off` turns the front door off |
| `PAM_DATABASE_URL` | — | `postgres://…` (migrated at start), or `memory` for demos and tests |
| `PAM_DATABASE_SCHEMA` | `broker` | The PostgreSQL schema every table lives in, created if it is missing, so the agent broker can share the server's database (§12). Never `public`, where the tables both programs will share go |
| `PAM_MASTER_KEY` | — | The local KEK's key, from `-genkey`; required while `PAM_KEK_PROVIDER` is `local`. With another provider it only opens the `v1:` tokens sealed before PAMv2's Phase 2, until `-rewrap` converts them. Back it up separately from the database |
| `PAM_KEK_PROVIDER` | `local` | Where the vault's root key lives: `local` (`PAM_MASTER_KEY`), `vault-transit`, `aws-kms`, or `pkcs11` (a build tagged `pkcs11`, which the published image is not). The server's setting, with the same `PAM_KEK_*` options |
| `PAM_KEK_TRANSIT_ADDR`, `PAM_KEK_TRANSIT_TOKEN`, `PAM_KEK_TRANSIT_KEY` | — | HashiCorp Vault Transit: its address, a token allowed to encrypt and decrypt with the key, and the key's name |
| `PAM_KEK_AWS_KEY_ID`, `PAM_KEK_AWS_REGION` | — | AWS KMS: the key and its region; the credentials are the AWS SDK's default chain |
| `PAM_KEK_PKCS11_MODULE`, `PAM_KEK_PKCS11_PIN`, `PAM_KEK_PKCS11_KEY_LABEL`, `PAM_KEK_PKCS11_TOKEN_LABEL` | — | A PKCS#11 HSM, in a build tagged `pkcs11` |
| `PAM_API_KEY` | — | Bootstrap admin key, ≥16 chars. Use it to mint real users, then keep it sealed |
| `PAM_API_KEY_MODE` | `bootstrap` | `bootstrap`: the key works only while no `admin` user exists (then `401`, audited); `always`: a permanent administrator, set on purpose. Since PAMv2's Phase 14 the server reads the same setting and holds its own doors to it |
| `PAM_NEW_KEK_PROVIDER`, `PAM_NEW_MASTER_KEY`, `PAM_NEW_KEK_*` | — | Read only by `pam-server -rewrap`: the KEK every token moves to, with the same options as the KEK in use (§12). `PAM_MASTER_KEY_OLD` is no longer read, and a run with it set is refused |
| `PAM_POLICY_FILE` | — | Policy YAML; required unless `PAM_MCP_ADDR=off` |
| `PAM_COMMAND_DENY_FILE` | *(empty)* | Regex deny list for commands; start from `deploy/command-deny.example.txt`, which since v0.1.62 also refuses reading private keys and cloud and tool credential files. A file with no patterns is a startup error |
| `PAM_REDACT_FILE` | *(empty)* | Extra result-redaction patterns (§6.7), one Go regexp per line, optional `name=` prefix, `#` comments; reloaded like the deny list. The built-in patterns always apply; a file with no patterns is a startup error |
| `PAM_AGENT_ISSUERS_FILE` | *(empty)* | Trusted token issuers for bound agents (§6.3.1): YAML `issuers: [{issuer, jwks_url \| jwks_file, audience, ca_file}]`; reloaded like the policy. With it set, an agent may be bound to an issuer and subject and authenticate with that issuer's tokens instead of a key |
| `PAM_OAUTH_RESOURCE` | *(empty)* | OAuth 2.1 resource identifier of the agent listener (§6.3.2); needs `PAM_AGENT_ISSUERS_FILE`, https under `PAM_REQUIRE_HTTPS` |
| `PAM_MCP_URL` | *(empty)* | The MCP endpoint as agents reach it (`https://pam.example.com/mcp`; plain `http://` only on a loopback host): the address a proof of possession is held to (§6.3.6) when `PAM_OAUTH_RESOURCE` is not set. Needed as soon as an agent is bound to a key and the agent broker is reached by a name |
| `PAM_OAUTH_AUTHORIZATION_SERVERS` | *(issuers)* | Comma-separated authorization servers to advertise instead of every configured issuer |
| `PAM_K8S_DISCOVERY` | `off` | Kubernetes discovery (§6.3.3): `in-cluster` (the pod's own service account), or an API server `https://host:port` with the two files below; needs `PAM_AGENT_ISSUERS_FILE` and the MCP front door |
| `PAM_K8S_ISSUER` | — | The cluster's service-account token issuer; required with discovery and must be one of `PAM_AGENT_ISSUERS_FILE`'s (checked at start) |
| `PAM_K8S_NAMESPACES` | *(all)* | Comma-separated namespaces discovery scans and judges |
| `PAM_K8S_CA_FILE` / `PAM_K8S_TOKEN_FILE` | — | With an explicit API server only: its CA bundle, and a token file re-read on every request |
| `PAM_LOG_LEVEL` / `PAM_LOG_FORMAT` | `info` / `json` | Operational logs |
| `PAM_TLS_CERT` / `PAM_TLS_KEY` | *(empty)* | Native HTTPS; set both |
| `PAM_REQUIRE_HTTPS` | `false` | Refuse to start over plaintext |
| `PAM_AUDIT_HMAC_KEY` | *(custody)* | base64 of 32 bytes; else generated once and sealed in the store |
| `PAM_APPROVAL_TTL_MIN` | `15` | How long a parked call waits for a human |
| `PAM_MAX_ARG_BYTES` | `16384` | Cap on a tool call's arguments |
| `PAM_MAX_RESULT_BYTES` | `65536` | Cap on a result returned to an agent |
| `PAM_AGENT_RATE_PER_MIN` | `120` | Per-agent calls per minute, counted from the audit chain so it holds across replicas; 0 = off. Bounds a burst |
| `PAM_AUTH_RATE_PER_MIN` | `30` | Failed sign-ins per client address per minute, on both surfaces; after that the address gets 429 until the minute passes. 0 = off |
| `PAM_TRUSTED_PROXY_HOPS` | `0` | Behind N reverse proxies you control, the client address is the Nth-from-last `X-Forwarded-For` entry |
| `PAM_AGENT_BROKER_LISTEN_ADDR` (with the server) | `:8081` | Read by `pam-server`, not here (since PAMv2's Phase 7 it serves `/mcp` alone; this program's console and API are `pam-server`'s `/agents/`): with this program's settings (and `PAM_POLICY_FILE`) in the server's environment, the server runs this program in its own process and it listens there instead of `PAM_LISTEN_ADDR`, which is the server's. There the inventory is the server's (PAMv2's Phase 5): this program's targets, credentials and grants are the server's rows, moved there at its first start on PostgreSQL; who reaches a target is the server's answer (a grant to the agent, subject type `agent`, or to the `agent` role); `ssh_exec` and `winrm_exec` run through the server's own agent tools; every other tool opens only what the server's gates admit, inside this program's policy and approvals. The server's own broker gave way to this program: its agents' keys join this program's. `pam-broker` alone refuses a database whose inventory moved (`deploy/UPGRADING.md` at the repository's root) |
| `PAM_USER_TOKEN_TTL_HOURS` | `0` | How long a person's token works from when it is issued or rotated, as in the server; 0 = never expires |
| `PAM_DEVICE_HEADER` | unset | The header your reverse proxy sets to the client certificate's fingerprint, as in the server: a person whose record binds a device is refused from any other. A person's IP allowlist is always checked |
| `PAM_CLIENT_CERT_HEADER` | unset | The header a TLS-terminating proxy forwards an agent's X.509-SVID in (URL-escaped PEM, PAMv2's Phase 19), read only from a TCP peer in `PAM_CLIENT_CERT_PROXIES` (the proxies' addresses and CIDR prefixes, a setting of the server's). A person's console sign-in by certificate is the server's (`PAM_CLIENT_CA_FILE`), and holds here at every request as it does there. |
| `PAM_APPROVAL_GRACE_MIN` | `5` | After a human decides, how long the agent may still collect the result even if the approval window has lapsed |
| `PAM_CONFIG_RELOAD_SEC` | `30` | How often the policy file and deny list are checked and reloaded; 0 = restart to change them |
| `PAM_AGENT_BUDGET_PER_DAY` | `0` | Per-agent executed + collected calls per rolling 24 hours, 0 = off. Bounds a total; denials and failures do not count |
| `PAM_AGENT_KEY_MAX_DAYS` | `0` | The longest an agent key may live (PAMv2's Phase 11): a key asked for beyond it, or for ever, is refused; a key issued before keeps its expiry until rotated, and a rotation brings it within the ceiling. 0 sets no ceiling |
| `PAM_RISK_WINDOW_H` | `24` | Rolling window, in hours (1–720), the per-agent risk score is counted over (§6.9) |
| `PAM_RISK_SUSPEND_AT` | `0` | Score at or above which an agent is suspended automatically right after a denial, failure, refusal or redaction; 0 = report only (§6.9) |
| `PAM_REVIEW_IDLE_DAYS` | `30` | Access-review period (1–3650): an agent or grant unused for longer is a finding, and a certified finding stays hidden this long (§6.10) |
| `PAM_REVIEW_CRED_DAYS` | `90` | Age past which a credential is a `credential_old` finding (1–3650), counted from its last rotation (§6.10) |
| `PAM_AGENT_IDLE_NOTICE_DAYS` | `60` | An agent unused this long is recorded `agent.idle` and alerted, once per stretch of idleness (0 = off, 1–3650; §6.18) |
| `PAM_AGENT_IDLE_DISABLE_DAYS` | `0` | An agent unused this long is disabled (`agent.disable reason:idle`); 0 = off, 90 is the usual choice, and it must come after the notice (§6.18) |
| `PAM_ROTATE_AFTER_DAYS` | `0` | Rotation period for passwords the agent broker can rotate on their targets (ssh, postgres): an older one is the finding `credential_unrotated`, and revoking it rotates (0 = off, up to 3650) (§6.14) |
| `PAM_ROTATE_SSH_COMMAND` | `chpasswd` | The command that changes an ssh account's password; it reads `user:password` on standard input (e.g. `sudo -n chpasswd`) (§6.14) |
| `PAM_ADMIN_MCP` | `false` | Serve `/admin/mcp`, the read-only MCP surface for humans' own assistants, on the administration listener (§9.1). Needs the MCP front door |
| `PAM_MCP_ALLOWED_ORIGINS` | *(empty)* | Comma-separated browser origins (`scheme://host[:port]`) whose pages may speak to `/mcp` and `/admin/mcp`; a request whose `Origin` header is present and not listed is `403`, before authentication, in either protocol era (§9). Agents send no `Origin`. A value that is not an origin refuses to start |
| `PAM_OAUTH_PRIVATE_HOSTS` | *(empty)* | Comma-separated hosts on a private network (DNS names or IP addresses; no scheme, port, path or wildcard) that an upstream or its authorization server may name for an OAuth login's fetches: its metadata, registration, token and revocation endpoints (§11.1). Not listed, such a URL reaches a private address only on the target's own network, and never a loopback or link-local one the target does not share. A bad entry refuses to start |
| `PAM_RESULT_RETENTION_DAYS` | `0` | Session recording (§8.1): keep every executed call's result, as the agent received it, vault-sealed for auditors this many days (0 = off, up to 3650). Needs the MCP front door |
| `PAM_ALERT_WEBHOOK_URL` | *(empty)* | Receives a JSON POST per security event (parked call, denial, blocked command, drifted tool, rate/budget refusal) |
| `PAM_ALERT_WEBHOOK_SECRET` | *(empty)* | Signs each delivery: `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`. Set it, or anyone can POST a fake alert to your receiver. A setting both halves read: the server's `PAM_ALERT_WEBHOOK` deliveries are signed with it too |
| `PAM_ALERT_FORMAT` | `json` | Shape of each delivery: `json` (the event, unchanged), `slack` (a Block Kit message) or `teams` (an Adaptive Card for a Teams Workflows webhook) (§10.2) |
| `PAM_APPROVAL_LINKS` | `false` | Put one signed, single-use decision link per approver on a parked call's alert (§10.2). Needs the front door, `PAM_ALERT_WEBHOOK_URL` and `PAM_PUBLIC_URL` |
| `PAM_SIEM_URL` | *(empty)* | Stream the trail as OCSF to an HTTPS collector, one NDJSON `POST` per batch (§8.2). `https://…` (plain `http` only on a loopback host, never with `PAM_REQUIRE_HTTPS`), no user information. Exclusive with `PAM_SIEM_SYSLOG` |
| `PAM_SIEM_SYSLOG` | *(empty)* | Stream the trail as RFC 5424 over TLS instead: `tls://host:port` (§8.2). Plaintext syslog is not offered |
| `PAM_SIEM_TOKEN_FILE` | *(empty)* | File holding the collector's bearer, read for every batch (a rotated token applies to the next one); never logged. `PAM_SIEM_URL` only |
| `PAM_SIEM_SECRET` | *(empty)* | Signs each batch body: `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`. `PAM_SIEM_URL` only |
| `PAM_SIEM_CA` | *(empty)* | PEM bundle that replaces the system roots for the collector or the syslog receiver |
| `PAM_SIEM_BATCH` | `500` | Rows per batch (1–5000) |
| `PAM_SIEM_INTERVAL_SEC` | `10` | Wait between polls once caught up, and the first backoff after a failure (1–3600) |
| `PAM_SIEM_TIMEOUT_SEC` | `30` | One batch's delivery, connect to acknowledgement (1–300) |
| `PAM_SIEM_LAG_ALERT` | `10000` | Rows waiting past which `siem.lagging` is alerted, at most every five minutes (0 = off; up to 1000000) |
| `PAM_AUTHZEN_URL` | *(empty)* | An external decision point (§7.3): every call policy does not deny is also evaluated there (AuthZEN 1.0), and both must permit. `https://…` (plain `http://` only on a loopback host), no query or fragment. No answer refuses the call |
| `PAM_AUTHZEN_TOKEN_FILE` | *(empty)* | File holding the bearer the agent broker presents to the decision point, read for every question |
| `PAM_AUTHZEN_CA` | *(empty)* | PEM bundle that replaces the system roots for the decision point |
| `PAM_AUTHZEN_TIMEOUT_MS` | `2000` | One question's bound (100–30000): what a call may wait for the decision point |
| `PAM_AUTHZEN_SEND_ARGS` | `false` | Put the call's arguments in the question (`context.arguments`) |
| `PAM_PUBLIC_URL` | *(empty)* | The administration listener's address as humans' browsers reach it: `https://…` (plain `http://` only on a loopback host). It may carry a path when a reverse proxy serves the agent broker under one (`https://tools.example.com/pam`, the proxy stripping `/pam`): the console, the decision links, and the sign-in and login callbacks and their cookies all follow it. Decision links are built on it (§10.2), and it is where an upstream's authorization server sends a browser back after an OAuth login (§11.1), so it may be set with `PAM_APPROVAL_LINKS` off. Unset, a login cannot be started |
| `PAM_SSH_KNOWN_HOSTS` | *(empty)* | OpenSSH `known_hosts` file pinning target host keys. Empty trusts any key and is logged loudly at startup |
| `PAM_SSH_TIMEOUT_SEC` | `15` | One brokered SSH dial + command |
| `PAM_SSH_CERT_TTL_SEC` | `120` | Validity of a per-call SSH user certificate, 30–3600 (§6.5.1) |
| `PAM_SSH_CERT_SOURCE` | *(empty)* | Comma-separated addresses or CIDRs written into every certificate as `source-address`: the address hosts see the agent broker connect from. Empty omits the option (§6.5.1) |
| `PAM_DB_TIMEOUT_SEC` | `15` | One brokered database connect + statement |
| `PAM_DB_MAX_ROWS` | `500` | Rows one `db_query` returns before `truncated` |
| `PAM_JIT_MAX_MIN` | `480` | Longest window one `request_access` may ask for, in minutes (1–43200) |
| `PAM_DELEGATION_MAX_MIN` | `60` | Longest life of one `delegate` bearer, in minutes (1–1440); it never outlives the delegating agent either (§6.11) |
| `PAM_DB_SSLMODE` | `require` | TLS toward postgres targets: `require`, `verify-full`, `verify-ca`, or `disable` (lab only) |
| `PAM_MSSQL_TLS` | `verify` | TLS toward mssql targets: `verify` (the certificate against the target's `ca` or the system roots), `strict` (TDS 8.0) or `require` (encrypted, not verified; warned at startup). No plaintext mode (§6.17) |
| `PAM_UPSTREAM_TIMEOUT_SEC` | `30` | One brokered upstream MCP call |
| `PAM_UPSTREAM_CA` | *(empty)* | PEM bundle that replaces the system roots for upstream MCP TLS, token endpoints and http targets |
| `PAM_UPSTREAM_ALLOW_HTTP` | `false` | Permit plaintext `http://` upstreams and http targets. The injected credential would travel in the clear; keep it off outside a lab |
| `PAM_HTTP_TIMEOUT_SEC` | `30` | One `http_call` request, connect to last byte (1–600) (§6.12) |
| `PAM_HTTP_MAX_BYTES` | `1048576` | Response bytes one `http_call` reads before `truncated` (1 KiB–64 MiB); `PAM_MAX_RESULT_BYTES` still bounds what the agent receives (§6.12) |
| `PAM_K8S_TOOL_TIMEOUT_SEC` | `15` | One request of a `k8s_*` tool to a k8s target's API server (1–120) (§6.15) |
| `PAM_K8S_TOOL_MAX_BYTES` | `1048576` | Bytes one `k8s_*` answer is read to (64 KiB–16 MiB): an object or listing over it is an error, a log tail is cut at it (§6.15) |
| `PAM_WINRM_TIMEOUT_SEC` | `30` | One `winrm_exec` call: the shell, the command and its output (1–600) (§6.16) |

**The two surfaces are apart.** The agent front door has a listener of its own,
`PAM_AGENT_BROKER_LISTEN_ADDR`, which serves `/mcp` alone; administration is on the server's
listener, under `/agents/`. Firewall them apart in production: agents then never reach the
admin API.

## 4. Authenticating as a human

Every `/api/*` call carries either `X-API-Key: <key>` or `Authorization: Bearer <key>`. The key
is the bootstrap `PAM_API_KEY` (→ `admin`), a user token minted in §5, or, on PostgreSQL, a
person's token or sign-in session from the server: people are PAMv2's (§5). The server's console
opens this one signed on as you (its menu 43): the key travels in the address's fragment, and
the console wipes it from the address at once. This console and its API are under `/agents/` on
the server's listener (PAMv2's Phase 7). Find out who you are:

```bash
export PAM=http://localhost:8080/agents
export KEY=$PAM_API_KEY
curl -s -H "X-API-Key: $KEY" $PAM/api/me
# {"name":"admin","role":"admin","groups":null,"capabilities":["read_inventory",...]}
```

A wrong key is `401` with no detail. A valid key without the capability is `403`, and the
denial is audited under your name.

### 4.1 The console

Open `http://<admin listener>/` in a browser. It is an AS/400 / IBM 5250 green screen on
purpose: touching a PAM should feel serious. Sign on with your key; the main menu shows only
what your role permits:

| Option | Screen | Who |
|---|---|---|
| 1 | Work with Targets (ssh, postgres, mssql, mcp, http, k8s, winrm; an http target's allow list typed one entry per line on F6, a k8s, winrm or mssql target's CA pasted as PEM) → 2=Credentials (→ 4=Delete, 5=Display, 7=Rotate a password on the target, §6.14), 3=Grants (a k8s target's grants show and take their namespaces), 4=Delete, 5=Display, 7=Upstream tools, 8=Pin, 9=Disable/Enable with a reason (§10.3); the State column reads `DISABLED` while a target is stopped | everyone reads; admins change; approvers and admins disable and enable |
| 2 | Work with Agents → 2=Change owner, 3=Kill (with a reason), 4=Delete, 5=Display, 6=Rotate key, 7=Retire, 8=Disable, 9=Enable, 10=Lineage (§6.19); F6=Create (the key is shown once; purpose, kind and environment typed here) | admins |
| 3 | Work with Users → 4=Delete, 5=Display, 6=Rotate token, 7=Bind subject, 8=Unbind subject, 9=Groups (§5; §5.1; the list shows what each human *signs in as*); F6=Create (the token is shown once) | admins |
| 4 | Approve Agent Tool Calls → 1=Approve, 2=Deny (with a reason), 5=Display; the *For user* column names the person a call was made for (§6.3.4) | approvers, admins |
| 5 | Display Audit Trail (filter box) | auditors, approvers, admins |
| 6 | Display Agent Runs → 5=Display one conversation, event by event → 5 on an `executed` row = the result the agent received, when session recording kept it (§8.1) | auditors, approvers, admins |
| 7 | Evaluate Policy: agent, tool, arguments → the live verdict, rule, scope and reason; nothing runs (§7.1) | auditors, approvers, admins |
| 8 | Emergency Stop: the cluster-wide kill switch, STOP or RELEASE with a reason, confirmed (§10.1); while it holds every screen carries a red `*** KILL SWITCH ENGAGED ***` line | approvers, admins |
| 9 | Display Agent Risk: every agent's score and level over the window, highest first → 5=Display the signals (§6.9) | auditors, approvers, admins |
| 10 | Access Reviews: the findings computed from the inventory right now → 1=Certify with a note, 4=Revoke (confirmed), 5=Display (§6.10) | auditors and approvers read; administrators decide |
| 11 | Discover Agents (Kubernetes): the labelled workloads by service account and class (registered, unregistered, mismatch, stale) → 1=Register an unregistered one (name, owner, purpose, environment), 5=Display (§6.3.3) | admins |
| 12 | Display SIEM Export: the sink, the leader, the cursor against the head, the rows behind, this replica's last success and last error (§8.2) | auditors, approvers, admins |
| 13 | Posture and Evidence Packs: agents by status, standing against time-bound grants, review coverage, targets by kind; Enter exports and saves an evidence pack for the period typed (§8.3) | auditors, approvers, admins |
| 14 | Prove Sign-in: sign in at an issuer that declares `signin:` in this browser, and the subject you sign in as is bound to you as proven (§5.2) | every human with a user row, when an issuer declares sign-in |
| 15 | Work with My Logins: the targets that take each user's own login, with yours on each → 1=Connect (in this browser, for the account you proved), 4=Disconnect (§11.1) | every human with a proven account |
| 16 | Display Agent Activity: every agent's calls in the review period, its privilege class, the users it served and the tools it may call and did not → 5=Display its uses, 10=Lineage: the agent read whole (§6.19); F6=Least policy, proposed and rehearsed (§6.18) | auditors, approvers, admins |
| 90 | Sign off | |

Keyboard first: type an option number in the `Opt` column and press **Enter**; **↑/↓** move
between rows; **Esc** or **F12** go back; **F3** returns to the main menu; **F5** refreshes;
**F6** creates. The mouse is optional. Your key lives in the browser session only and leaves
with the tab. Secrets are typed into fields and never displayed again.

The console is served on the administration listener alone. If you split listeners (§3), an
agent's network path never carries it.

## 5. Humans: users, roles, approver groups

Create a user; the token is returned **once** and stored only as a hash.

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/users \
  -d '{"username":"alice","role":"approver","groups":["sre-oncall"]}'
# {"user":{"id":1,"username":"alice","role":"approver","groups":["sre-oncall"],...},"token":"<once>"}
```

| Role | Can | Cannot |
|---|---|---|
| `admin` | everything: targets, credentials, agents, grants, users, audit, approve | — |
| `approver` | read inventory and audit; decide parked calls | manage anything |
| `auditor` | read inventory and audit | manage, approve |

`groups` are the names a policy rule's `approvers:` list may use (§7). A person's approver set
is the roles (or profile) they hold and their groups. Since PAMv2's Phase 4 it no longer holds
their username, as the server's never did: a name lives where whoever manages people can
create it, so a rule names a role or a group. Since PAMv2's Phase 16 a person's groups also
include those their sign-in asserted (a directory's or a provider's), and every group, on a row,
in a sign-in or in `approvers:`, is read in one spelling (lower-case, no surrounding spaces): a
rule's `DBAs` admits the `dbas` a directory asserts. The same groups can be the subject of a
grant to a target (the server's admin guide, §7.3).

**Changing a person's groups** (PAMv2's Phase 23). Until then they were written once, when the
person was created. Now:

```bash
# console: Users, 9=Groups
curl -s -XPUT -H "X-API-Key: $KEY" $PAM/api/users/1/groups -d '{"groups":["sre-oncall","dba-oncall"]}'
# {"user":{"id":1,"username":"alice","role":"approver","groups":["sre-oncall","dba-oncall"],...},"changed":"+1 -0"}
```

The list replaces the row's (`[]` takes every group away; leaving `groups` out is `400`). A
group that is added follows the naming rule of a target (`^[a-z0-9][a-z0-9-]{0,62}$`) and may
not be a role's name (`admin`, `approver`, `auditor`, `user`, `agent`), at creation too: a
rule's `approvers:` reads roles and groups in one list, and a group gives no role. Someone who
manages people without being an administrator gives and takes only groups they are in. This
route changes the people this console provisions (administrators, approvers, auditors);
somebody who connects to targets is changed in the server's console, where a group is reach.
The change is `user.groups_changed` (`user:alice added:"dba-oncall" groups:"sre-oncall;dba-oncall"`).
An approver taken out of a rule's group is refused at their next request, whatever they are
signed in with, and a decision link already sent to them answers `403`.

**A provider can say who approves.** On PostgreSQL the people are the server's, and the
server's SCIM takes groups from an identity provider (its admin guide, *SCIM groups*): a
membership the provider pushes is a group on the person's row, so `approvers: [dba-oncall]`
admits whoever the provider puts in `dba-oncall`. Four-eyes is unchanged: an agent's owner, and
the human a call was made for, cannot approve it whatever group they are in. A group never
holds an agent.

**People are PAMv2's.** On PostgreSQL the agent broker reads and writes the server's table of
people (PAMv2's Phase 4): a person created here is a person of the server with the same role,
and the server's people are people here, with their roles, custom profiles, locks, expiry, IP
allowlists and sign-in sessions (a directory, Entra ID, OIDC or SAML, with MFA). The server's
`user` role, someone who connects to targets, reads the inventory here and nothing else.
Someone who manages people through a custom profile, not as an administrator, creates, rotates
and deletes only people whose capabilities they hold, and gives only groups they are in. A token
expires after `PAM_USER_TOKEN_TTL_HOURS` when that is set, as in the server, and rotating it or
deleting the person ends their sign-in sessions. A database from before keeps its own people
until an operator merges them with `pam-server -merge-people`, which first prints who gains what
([upgrade note](../deploy/UPGRADING.md#phase-4-step-3-one-table-of-people)); until then the agent broker does not start on it.

List, rotate and delete: `GET /api/users`, `POST /api/users/{id}/rotate` (new token, shown once;
the old one stops at once), `DELETE /api/users/{id}`. Deleting a user **suspends every agent they own** (the accountable human is gone, so the
agents stop; the rows stay for the record) and the response says how many. An owner the server
deletes, deactivates or locks takes their agents with them too, at the agent's next call
(`agent.disable` with `reason:owner-not-accountable`). `admin`, `approver`, `auditor`, `agent`, `system`,
`bootstrap` and `anonymous` are reserved and cannot be usernames, and neither can a name an
agent has (§6.3): a row of the trail names its actor and nothing else, so one name is one
thing.

### 5.1 The subjects a human signs in with

When people work through a shared agent (§6.3.4), the session carries who they are as the
`sub` of their token, and **that person may not approve the call they asked for**. The agent broker
recognises them in two ways:

- their username equals the `sub` (case-insensitively), which only happens when your
  identity provider issues usernames as subjects;
- an administrator (only an administrator, since PAMv2's Phase 4) has **bound** them to that subject;
- or, when nobody is bound to it, they **signed in to the server** with that subject through
  that provider (PAMv2's Phase 4): the server keeps who holds which single sign-on subject, and
  it verified the provider's ID token. That also covers a person of a directory, who has no
  record here to bind. Such a sign-in also counts as proven for `approvers: proven`. Most identity providers issue an opaque
  id (`00u7f3a9…`, `auth0|6a1f…`), so this is the one you will need.

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/users/4/subjects \
  -d '{"issuer":"https://login.example.com","subject":"00u7f3a9-dana"}'
# 201 {"id":15,"user_id":4,"issuer":"https://login.example.com","subject":"00u7f3a9-dana","created_by":"admin","created_at":"…"}

curl -s -H "X-API-Key: $KEY" $PAM/api/users          # each human with their "subjects"
curl -s -XDELETE -H "X-API-Key: $KEY" $PAM/api/users/4/subjects/15
# 200 {"unbound":{…},"user":"dana"}
```

| Field | Rule |
|---|---|
| `issuer` | exactly the `issuer` of an entry declared `delegation: user` in `PAM_AGENT_ISSUERS_FILE`; any other is `409`, because no session carries a user from it |
| `subject` | the token's `sub`, **byte for byte**: no case folding, no trimming (leading or trailing white space is `400`, so a pasted space cannot make a binding that never matches); at most 255 bytes, no control character |

One (issuer, subject) names **one** human: a second binding of it is `409` and says who holds
it. A human may be bound to several subjects (two identity providers, or two accounts at one).
The same subject under another issuer is another identity and is bound separately.

What a binding changes, and what it does not:

- **It changes who may approve.** From then on the bound human is refused the calls made in a
  session for that subject, gets no decision link for them, and is named beside the id
  wherever an approver decides: `user_account` in the queue, *For user: 00u7f3a9-dana (the agent broker
  user dana)* on the card and on a decision link's page (§10). It is read **when the decision
  is taken**: a call already waiting is covered, and so is a decision link already delivered.
- **It does not change policy or the record.** `caller.user` and every `user:` are still the
  verified `sub`. A rule that names users names subjects, and a row written before a binding
  existed reads as it did. (Which provider's subject is `caller.user_issuer`, §6.3.4.)
- **It is your statement.** Nothing proves that the subject is theirs: read it off the
  provider, not off a chat message. Each binding and each removal is in the trail under your
  name (`user.subject_bound`, `user.subject_unbound`); neither stands if it cannot be recorded
  (`503`). Where the issuer declares sign-in, the human can prove it instead (§5.2), and an
  issuer can require that proof of whoever decides its users' calls.
- **Removing one widens who may approve**: that human is again a stranger to the sessions the
  subject opens. Deleting a user removes their bindings, and the `user.delete` row says how
  many (`subjects_unbound:`); a username created again later inherits none.
- If the issuer is later removed from the issuers file, its bindings stay listed and can be
  removed; they match nothing, since no token from that issuer is accepted.

### 5.2 Proving a binding by signing in

An administrator's binding is a statement. A human can prove theirs. Signed on to the console
with their own key, they sign in at the identity provider in the same browser, and the subject
of the ID token the provider answers is bound to them as **proven**. The agent broker is then an OpenID
Connect relying party of that provider. Signing in there does not sign anyone on to the agent broker:
the human is already signed on, with their own key, and stays so.

**Set it up.** Register a client for the agent broker at the provider, with one redirect URI,
`<PAM_PUBLIC_URL>/api/signin/callback`, and the `openid` scope. A confidential client is best;
a public one works if the provider offers PKCE S256. Declare it on the issuer in
`PAM_AGENT_ISSUERS_FILE` (§6.3.4):

```yaml
issuers:
  - issuer: https://login.example.com
    jwks_url: https://login.example.com/.well-known/jwks.json
    audience: pamvmcp
    delegation: user
    signin:
      client_id: pamvmcp-console          # the client you registered
      client_secret_file: /run/secrets/pamvmcp-signin   # leave out for a public client
      approvers: proven                   # optional: see below
      backchannel: {}                     # optional: ask approvers on their authenticator (§10.6)
```

`signin:` is for an issuer declared `delegation: user` whose `issuer` is an https URL (http only
on loopback): the provider's endpoints are read from
`<issuer>/.well-known/openid-configuration` when a sign-in starts. A server whose issuers
declare sign-in does not start without `PAM_PUBLIC_URL`, and a reload that would leave it so is
refused and the previous issuers stay in force (`issuers.reload_failed`).

**Prove it.** Console: main menu option 14, *Prove Sign-in*, then sign in at the provider in the
tab it opens to. Or by hand:

```bash
curl -s -c jar -XPOST -H "X-API-Key: $MYKEY" $PAM/api/me/subjects/prove -d '{"issuer":"https://login.example.com"}'
# 200 {"authorization_url":"https://login.example.com/authorize?…","issuer":"…","expires_at":"…","redirect_uri":"…/api/signin/callback",…}
```

The answer also sets a cookie, `pamvmcp_signin_…` (one per sign-in, named after its state), on the browser that asked: `HttpOnly`,
`SameSite=Lax`, scoped to the callback's path, `Secure` when `PAM_PUBLIC_URL` is https, for ten
minutes. The provider sends the browser back to the callback with a code and the state, and the
sign-in completes **only in the browser that holds that cookie**. A curl jar is not a browser:
start the sign-in from the console, in the browser you sign in with, at the `PAM_PUBLIC_URL`
address. `issuer` may be left out while only one issuer declares sign-in.

The callback checks, in order:
1. the state: signed by the agent broker, never used, and inside its ten minutes;
2. which provider answered (RFC 9207): an `iss` in the response must be the issuer
   exactly, and one is required where the provider's discovery document promises it
   (`authorization_response_iss_parameter_supported`), before the response's code or `error`
   is read;
3. the cookie of the browser that started it;
4. the code, exchanged at the provider's token endpoint with the PKCE verifier and the client;
5. the ID token: the issuer's signature, by the keys the agent broker already holds for it; `iss`; `aud`
   naming the client; `azp` when present; `exp` and `iat`; and the nonce of this sign-in.

Then the binding:

| Before | After | `outcome:` |
|---|---|---|
| nobody bound to the subject | bound to you, proven | `created` |
| bound to you by an administrator | proven | `upgraded` |
| proven by you before | proven, at the new time | `again` |
| bound to **another** human by an administrator | bound to you, proven; the row names who lost it (`replaced_user:`) | `replaced` |
| proven by **another** human | refused (`409`); nothing changes | — |

Each proof is recorded (`user.subject_proven` under you, `via:signin`) or it does not stand. A
sign-in that proves nothing is recorded as `signin.refused`, with a reason, and binds nothing. That
covers:
- a link opened in another browser;
- a state that was forged, spent or expired;
- a provider that refused, or a code it never issued;
- an ID token for another client, with another nonce, from another issuer, or signed by another
  key.

`GET /api/users` shows how each binding was made: `"made": "stated"` or `"proven"`, and
`proven_at`. Work with Users shows it beside the subject, and `GET /api/me` shows you your own.

**Require the proof.** With `approvers: proven` on the issuer, a call made for one of its users
is decided only by a human who has proven a subject **at that issuer**. Everyone else is refused
(`403`, `reason:approver-unproven`) and is sent no decision link, an administrator included; the
bootstrap key, which is nobody, can never decide such a call. That is what turns the proof into
a check. Without the requirement, a person nobody bound, whose `sub` is an opaque id, could
approve the call they asked for. With it, they must prove who they are before they can approve
anything for that issuer's users, and once they have, four-eyes refuses them their own calls. If
the agent broker cannot read whether an approver has proven a subject, nobody decides (`503`,
`four-eyes-unchecked`) and a decision link stays usable.

**What a proof is not.** The agent broker sees subjects, not people: someone with two accounts at the
provider can prove one and act through the other. A proof is only as good as the browser that
holds the agent broker's key. And a proof binds an account at the provider to a human; it does
not make that human's sessions anyone else's business.

## 6. Inventory: targets, credentials, agents, grants

Four kinds of thing, and how they hang together. An agent reaches a target only
through a grant, never sees its credential, and always has a human who answers
for it:

```mermaid
flowchart LR
    h["Human<br/>admin · approver · auditor"] -- "owns, and answers for" --> a["Agent"]
    a -- "grant<br/>(no grant: the target is invisible)" --> t["Target<br/>ssh · postgres · mssql · http<br/>k8s · winrm · mcp"]
    t -- "has" --> c["Credential<br/>vaulted, never returned"]
    p["Policy rule"] -. "decides every call<br/>the agent makes" .-> a
    h -. "approves what a rule<br/>sends to a human<br/>(never the owner)" .-> p
```

### 6.1 Targets

A target name is lowercase letters, digits and hyphens (it is also the value policy matches on
and, for upstream servers, half of a tool name). An `ssh` target needs a host; the port
defaults to 22.

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d '{"name":"web-01","kind":"ssh","host":"10.0.0.5","port":22}'
curl -s -H "X-API-Key: $KEY" $PAM/api/targets
curl -s -XDELETE -H "X-API-Key: $KEY" $PAM/api/targets/1   # cascades credentials + grants
```

Deleting is for a target that is gone. To take one away from every agent for a while and keep
its credentials, grants and pinned tools, **disable** it (§10.3); a listing shows a disabled
target with `disabled_at`, `disabled_by` and `disabled_reason`.

A `postgres` target names the database too:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d '{"name":"billing-db","kind":"postgres","host":"10.0.0.20","port":5432,"database":"billing"}'
```

Upstream MCP targets are `kind: mcp` with a `url` (§11). An HTTP API is `kind: http` with a base
`url` and an `allow` list, the only requests `http_call` may make to it (§6.12):

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d '{"name":"crm","kind":"http","url":"https://crm.internal/api",
       "allow":["GET /v1/customers/*","GET /v1/reports/**","POST /v1/tickets"]}'
```

A Kubernetes cluster is `kind: k8s` with its API server's `url` (`https://host[:port]`, nothing
else; https whatever `PAM_UPSTREAM_ALLOW_HTTP` says) and `ca`, the cluster CA's PEM certificate
(empty trusts the system roots). The `k8s_*` tools (§6.15) reach it:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d "{\"name\":\"prod-cluster\",\"kind\":\"k8s\",\"url\":\"https://10.0.0.1:6443\",\"ca\":$(jq -Rs . < cluster-ca.crt)}"
```

A Windows host is `kind: winrm` with its WinRM HTTPS endpoint as `url` (`https://host:5986/wsman`;
the path defaults to `/wsman`; https only, always) and `ca`, the PEM of the CA that issued the
listener's certificate (empty trusts the system roots). `winrm_exec` (§6.16) reaches it:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d "{\"name\":\"win-app-01\",\"kind\":\"winrm\",\"url\":\"https://10.0.0.40:5986/wsman\",\"ca\":$(jq -Rs . < winrm-ca.crt)}"
```

A SQL Server database is `kind: mssql` with `host` (an IP or a DNS name; a named instance is
given by its `port`), `port` (default 1433), `database`, and `ca`, the PEM of the CA that issued
the server's certificate (empty trusts the system roots). `db_query` (§6.17) reaches it:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d "{\"name\":\"erp-sql\",\"kind\":\"mssql\",\"host\":\"sql01.corp.example\",\"database\":\"erp\",\"ca\":$(jq -Rs . < sql-ca.crt)}"
```

### 6.2 Credentials

> An upstream that takes no secret you could paste, only a user's OAuth login, is connected
> with a login instead of a credential you create: §11.1.

The secret is sealed in the vault on write, bound to the target and the credential row, and
**never returned by any endpoint**. Listings carry metadata only.

```bash
# password
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials \
  -d '{"username":"root","kind":"password","secret":"…"}'
# ssh key (OpenSSH PEM)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials \
  -d "{\"username\":\"deploy\",\"kind\":\"ssh_key\",\"secret\":$(jq -Rs . < id_ed25519)}"
# SSH certificate authority (§6.5.1): the response's public_key is what hosts trust
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials \
  -d "{\"username\":\"deploy\",\"kind\":\"ssh_ca\",\"secret\":$(jq -Rs . < pamvmcp_ca)}"
# OAuth client-credentials registration toward an upstream MCP server (§11): the MCP
# server then only ever sees a short-lived token the agent broker mints; the secret goes to token_url
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/3/credentials \
  -d '{"kind":"oauth_client","token_url":"https://idp.internal/oauth/token","client_id":"pamvmcp-gw","scope":"mcp:tools","secret":"<client secret>"}'
# an http target (§6.12) takes the same three kinds as an mcp target, one per target:
# bearer (Authorization: Bearer …), header (any other header name) or oauth_client
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/4/credentials \
  -d '{"kind":"header","header_name":"X-Api-Key","secret":"…"}'
# a k8s target (§6.15) takes bearer credentials, service-account tokens named by their
# service account; it may hold several (a reader, a restarter), picked with `username`
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/5/credentials \
  -d "{\"username\":\"pamv2-agent-tools\",\"secret\":\"$(kubectl -n pamv2-agent-tools create token pamv2-agent-tools --duration=720h)\"}"
# or a k8s_token_request: a minting service account's token, and the service
# account each call's own token is minted for, namespace/name
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/5/credentials \
  -d '{"kind":"k8s_token_request","username":"pamv2-agent-minter","template":"pamv2-agent-tools/pamv2-agent-tools","secret":"…"}'
# a winrm target (§6.16) takes password credentials of local Windows accounts
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/6/credentials \
  -d '{"username":"pamsvc","secret":"…"}'
# an mssql target (§6.17) takes password credentials of SQL logins, each naming the
# read-only database user its read_only statements run as; or an ephemeral_role,
# an administrative login that mints a login per call in the template role
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/7/credentials \
  -d '{"username":"pam_broker","template":"pam_reader","secret":"…"}'
# a mysql target (§6.6) takes password credentials, or an ephemeral_role that makes an
# account per call holding the template role (PAMv2's Phase 34)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/8/credentials \
  -d '{"kind":"ephemeral_role","username":"pam_provisioner","template":"shop_reader","secret":"…"}'
# an administrative login that mints a role per db_query call (§6.13): no standing login
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/2/credentials \
  -d '{"kind":"ephemeral_role","username":"pamvmcp_minter","template":"reporting_ro","secret":"…"}'
curl -s -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials
curl -s -XDELETE -H "X-API-Key: $KEY" $PAM/api/credentials/2
```

If the audit row for a new credential cannot be written the credential is rolled back and the
call fails: a secret nobody can account for must not exist.

A `password` on an ssh or postgres target can be **rotated on the target** without anyone seeing
the new one: `POST /api/credentials/{id}/rotate` (§6.14). Listings show `rotated_at` once it has.

### 6.3 Agents

An agent key is the agent's identity. It needs a **name** (same shape as a target name; not a
reserved name of §5, and not a user's, since an agent's rows and a person's share the actor
column of the trail) and an
**owner**, an existing user who is held accountable and who may not approve this agent's own
calls; it is stored as that user's username whatever case you type, and policy's
`caller.on_behalf_of` and `not_agents` read a person's name in that one spelling whatever
capitals the rule was written in. The key is returned once. Since PAMv2's Phase 11 a
key begins `pama_` (64 hex characters), so a secret scanner recognises one
([deploy/secret-scanning/gitleaks.toml](../deploy/secret-scanning/gitleaks.toml)); a key issued
before keeps working, and a rotation gives it the prefix. With `PAM_AGENT_KEY_MAX_DAYS` set, a key
must expire within it (`expires_in_days` 1 to the ceiling), and a rotation brings a longer-lived
key within it.

The registry records three more things about an agent, all optional: a **purpose**
(free text, at most 256 characters, shown in listings), a **kind** (the client family that runs
it: `claude-code`, `cursor`, `custom`, …) and an **environment** (`prod`, `staging`, …). Kind
and environment have the shape of a name because they are policy values: a rule can read them
as `caller.agent_kind` and `caller.environment` (§7), so "production agents only" or "no
`custom` client against prod" is one condition. Every agent has a **status**: `active`,
`suspended` (disabled or past its expiry; reversible) or `retired` (decommissioned; final).

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents \
  -d '{"name":"sre-copilot","owner":"alice","expires_in_days":90,
       "purpose":"restarts services on the web tier","kind":"claude-code","environment":"prod"}'
# {"agent":{"id":3,"name":"sre-copilot","owner":"alice","status":"active","kind":"claude-code",…},"key":"<once>"}

curl -s -H "X-API-Key: $KEY" $PAM/api/agents
curl -s -XPATCH -H "X-API-Key: $KEY" $PAM/api/agents/3 \
  -d '{"purpose":"reads logs only","kind":"claude-code","environment":"staging"}'   # context; live on the next call
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/3/owner -d '{"owner":"bob"}'   # accountability moves; four-eyes follows
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/3/disable    # reversible stop
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/3/enable
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/3/rotate      # new key, shown once; grants and owner kept
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/3/retire      # final: key dead everywhere, grants and parked calls gone
# {"agent":{…,"status":"retired","retired_at":"…"},"grants_removed":2,"parked_withdrawn":1}
curl -s -XDELETE -H "X-API-Key: $KEY" $PAM/api/agents/3           # also drops its grants
```

**Retire, delete or disable?** Disable is the reversible stop for an investigation. Retire is
decommissioning: in one transaction the key stops authenticating on every replica, its grants
are deleted and every parked call is withdrawn (the agent collects `failed: agent retired`); the
row stays so the audit trail keeps its subject and the name can never be reused; nothing can
enable, edit or retire it again (409). Delete removes the row and frees the name; prefer retire
for anything that ever ran in production.

Transferring the owner needs the new owner to be an existing user; the trail row
`agent.owner_changed` names both (`from:` `to:`). From that moment the new owner may not approve
the agent's calls and the old owner may.

Disable, don't delete, while investigating: the row is the evidence. `last_used_at` tells you
whether an identity is dormant.

### 6.3.1 Workload identity: agents without a key

A static key is a secret the workload has to hold, and anything it holds can be copied. An agent can instead be **bound to a workload identity**: a token minted by an issuer
you trust, whose subject names the workload. Kubernetes projected service-account tokens,
SPIFFE JWT-SVIDs and plain OIDC tokens all fit; nothing is stored for the agent but the pair.

First tell the agent broker whom to trust, in the file `PAM_AGENT_ISSUERS_FILE` names (reloaded within
`PAM_CONFIG_RELOAD_SEC`; a bad edit is audited as `issuers.reload_failed` and the previous set
stays in force):

```yaml
issuers:
  # A Kubernetes cluster: projected service-account tokens carry iss, sub and
  # the audience you ask for in the pod spec. The keys are on the API server.
  - issuer: https://kubernetes.default.svc
    jwks_url: https://kubernetes.default.svc/openid/v1/jwks
    ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
    audience: pamvmcp
  # A SPIFFE trust domain: JWT-SVIDs from the workload API, verified by the
  # JWT-SVID authorities of the trust domain's bundle (below).
  - issuer: https://spire.example.internal
    jwks_url: https://spire.example.internal/bundle
    audience: pamvmcp
    scopes: ignore
    spiffe: { trust_domain: prod.example.org }
```

Each issuer needs `issuer` (what the token's `iss` must equal), exactly one of `jwks_url`
(`https://`, or `http://` on loopback only) or `jwks_file`, and `audience`: a token is accepted
only for the audience you configured, never for anything else that issuer signs. `ca_file`
pins the roots used to fetch the keys. Signatures may be RS256, ES256 or EdDSA; `alg: none`
and everything else is refused; `exp` is required and `nbf`/`iat` are honoured with a minute of
skew. A key the JWKS does not name triggers one refresh (at most once a minute), which is how
an issuer's key rotation is picked up; an issuer whose keys have not loaded yet is retried at
most every ten seconds, and a slow or unreachable JWKS delays only that issuer's tokens. Keys
are also fetched again once they are five minutes old, so a key the issuer withdraws stops
verifying within five minutes, and an issuer that publishes no key at all is refused. While an
issuer's JWKS cannot be read, the keys it published last stay in force.

**Only an access token is a bearer**. An issuer signs many things with the same
keys, and each says what it is in its header. The front door takes a token that is untyped, or
typed `JWT`, `JOSE` or `at+jwt` (RFC 9068), in any case and with or without `application/`.
Everything else is refused whatever its signature and its claims: a Security Event Token
(`secevent+jwt`), a workload identity token or its proof (`wit+jwt`, `wpt+jwt`), a transaction
token (`txntoken+jwt`), an identity assertion grant (`oauth-id-jag+jwt`), a client assertion
(`client-authentication+jwt`), a logout token, a DPoP proof, and any type not on the list. A
token whose header says its reader must understand an extension (`crit`) is refused too, as an
access token, an ID token or a SET. And a token of an issuer **not** declared `delegation: user`
(§6.3.4) that names an actor (`act`) is refused: it says somebody other than its subject is
presenting it, and such an issuer binds by the subject. If an agent of yours gets a 401 after
upgrading to v0.1.63, look at its token's `typ` and for an `act` claim first; the server log
says which.

**A SPIFFE trust domain by its bundle**. `spiffe: {trust_domain: …}` makes the
issuer a trust domain: `jwks_url` is then its bundle endpoint (or `jwks_file` a bundle on
disk), and you need no OIDC discovery provider in front of SPIRE. A bundle holds the domain's
X.509 authorities beside its JWT ones; for tokens the agent broker takes only the keys whose `use` is `jwt-svid`
and that carry a key id, and a bundle file with no authority at all is refused at load. Its tokens are held to
what a JWT-SVID is: signed RS256 or ES256 (EdDSA is not a JWT-SVID algorithm), a key id in the
header, and a `sub` that is a SPIFFE ID **of that trust domain**
(`spiffe://prod.example.org/<path>`). A JWT-SVID need not carry `iss`: one without it is
matched by its subject's trust domain, and must be signed by that domain's bundle; `issuer`
is then only the name the binding and the record use (with `iss` present, it must equal it).
The bundle's `spiffe_refresh_hint` says how often to read it again, honoured between one and
five minutes. One trust domain is declared by one issuer, `spiffe:` cannot be combined with
`delegation: user`, and an agent of such an issuer is bound to a SPIFFE ID of the domain or
refused (`identity.subject`). A `jwt-svid` key in the key set of an issuer **not** declared
`spiffe:` verifies nothing.

**An X.509-SVID at the door** (PAMv2's Phase 19). `spiffe: {trust_domain: …, x509: true}`
has the agents' door take the workload's X.509-SVID as its TLS client certificate, beside its
JWT-SVIDs: a request with no `Authorization` header that presents one is verified by the
bundle's `x509-svid` authorities (each key's `x5c`), held to what an X.509-SVID is (one SPIFFE
ID of the domain as the one URI SAN, a leaf that is no CA, for client authentication), and
bound to the agent bound to that SPIFFE ID, exactly as a JWT-SVID with it as `sub` would be;
the bundle's revocations and the issuer's signals hold the same. The handshake proved the
key, so every row of the call says `proof:mtls`, and policy reads `caller.proof` as `mtls`
(`caller.identity_kind` is `x509`): a rule can keep a tool for workloads that hold their key.
The door asks a client for a certificate only while some issuer is declared `x509`, read at
each handshake; it needs `PAM_TLS_CERT`/`PAM_TLS_KEY`, or, behind a proxy that terminates
TLS, `PAM_CLIENT_CERT_HEADER`, read only from the proxies `PAM_CLIENT_CERT_PROXIES` names.

Then bind the agent. It gets no key; the response carries none:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents \
  -d '{"name":"deployer","owner":"alice","kind":"custom","environment":"prod",
       "identity":{"issuer":"https://kubernetes.default.svc",
                   "subject":"system:serviceaccount:agents:deployer"}}'
# {"agent":{"id":4,"name":"deployer","owner":"alice","status":"active",
#           "issuer":"https://kubernetes.default.svc","subject":"system:serviceaccount:agents:deployer",…}}
```

The workload sends its token where a key would go, `Authorization: Bearer <token>` (§9); for a
Kubernetes pod that is the projected token file, requested with `audience: pamvmcp`. The agent broker
verifies the signature against the issuer's keys, the audience, the validity window, resolves
(issuer, subject) to the agent, and from there everything is the agent's: owner, grants,
policy, the trail. A wrong audience, an expired token, an unknown key, an unknown issuer, an
unbound subject or a disabled agent are the same opaque 401 a bad key gets.

What changes for policy: `caller.identity_kind` is `jwt` for a bound agent and `key` for the
rest, so production can insist on an attested identity (§7). What does not change: the owner is
still mandatory and four-eyes still rests on it; disable, retire and the kill switch work as for
a key. A bound agent has no key to rotate (`/rotate` is 409): rotate at the issuer, and the next
token's key id is picked up. One live binding per (issuer, subject); retiring the agent keeps
its row and releases the pair for a successor. The console's agents screen shows `jwt` or `key`
in the Identity column, and the create screen takes the issuer and subject.

### 6.3.2 OAuth 2.1 for MCP clients

Set `PAM_OAUTH_RESOURCE` (for example `https://pam.example.com/mcp`) and the agent broker becomes an
OAuth 2.1 protected resource on the agent listener. It issues no tokens; the issuers of §6.3.1
do. A client that is refused reads `resource_metadata="…"` in the 401's `WWW-Authenticate`,
fetches `/.well-known/oauth-protected-resource/mcp` (RFC 9728: `resource`,
`authorization_servers`, `scopes_supported`), asks an authorization server for a token whose
`aud` names the resource (RFC 8707), and presents it as the bearer. Every token must then name
the resource *and* its issuer's `audience`; a token for another MCP server is a 401.

Two scopes: `pam:inventory` admits `tools/list`, `list_targets` and `list_credentials`;
`pam:tools` admits every other `tools/call` (`collect_result` and `withdraw_call` among them),
`broker/resume` and `broker/withdraw`; either opens a session. A request outside the token's scopes is a 403 with `error="insufficient_scope",
scope="…"` and JSON-RPC error `-32001`; nothing is chained or counted, and
`auth.insufficient_scope` is recorded under the agent at most once a minute. A token with no
scope may do nothing. Mark an issuer `scopes: ignore` for attested workload tokens that carry
no scope (Kubernetes service accounts, SPIFFE JWT-SVIDs); static keys are never gated.
`PAM_OAUTH_AUTHORIZATION_SERVERS` overrides the advertised issuers.

### 6.3.3 Discovering agents on Kubernetes

An agent someone deployed and nobody registered is a shadow agent: it either holds a credential
it should not, or it is about to ask for one. On Kubernetes, the agent broker can look for them. Label the
pod template of every agent workload with the name it should have:

```yaml
spec:
  template:
    metadata:
      labels:
        pamvmcp.io/agent: deployer          # the agent name: lowercase, digits, hyphens
    spec:
      serviceAccountName: deployer          # one service account per agent
      volumes:                               # the token it will present (§6.3.1)
        - name: pam-token
          projected:
            sources:
              - serviceAccountToken: { path: token, audience: pamvmcp, expirationSeconds: 3600 }
```

Then switch discovery on. In the cluster, apply the server's
[`deploy/k8s/agent-broker-discovery-rbac.example.yaml`](../deploy/k8s/agent-broker-discovery-rbac.example.yaml)
(a `pam-server` service account allowed to `get`/`list` pods; replace its ClusterRoleBinding with
RoleBindings when you scan only some namespaces), set `serviceAccountName: pam-server` and
`automountServiceAccountToken: true` on the Deployment, allow egress to the API server in the
NetworkPolicy, and set:

| Variable | Meaning |
|---|---|
| `PAM_K8S_DISCOVERY=in-cluster` | read the API server with the pod's own service account (the mounted token is re-read on every request, so its rotation is followed) |
| `PAM_K8S_ISSUER` | the cluster's service-account issuer: `kubectl get --raw /.well-known/openid-configuration` shows it. It must be an issuer in `PAM_AGENT_ISSUERS_FILE` (§6.3.1), or the process refuses to start: a workload bound under an issuer the agent broker does not trust could never authenticate |
| `PAM_K8S_NAMESPACES` | optional, comma-separated: scan only these (and judge only these) |

Outside the cluster, `PAM_K8S_DISCOVERY=https://api.example:6443` with `PAM_K8S_CA_FILE` and
`PAM_K8S_TOKEN_FILE` does the same. Discovery binds workloads to agents, so it needs the issuers
file and the MCP front door. The issuer entry for the cluster needs the cluster's keys: the API
server's `/openid/v1/jwks` normally requires authentication, so either bind
`system:service-account-issuer-discovery` to `system:unauthenticated` or export the keys into a
`jwks_file` (re-export after the cluster rotates its signing key).

```bash
curl -s -H "X-API-Key: $KEY" $PAM/api/discovery/k8s                      # manage_agents
# {"issuer":"https://kubernetes.default.svc","namespaces":[],"label":"pamvmcp.io/agent",
#  "counts":{"registered":1,"mismatch":0,"unregistered":1,"stale":1},
#  "items":[{"class":"registered","namespace":"agents","service_account":"deployer",
#            "subject":"system:serviceaccount:agents:deployer","label":"deployer",
#            "workloads":["Deployment/deployer"],"pods":2,"agent":{"name":"deployer",…}},
#           {"class":"unregistered","namespace":"agents","service_account":"reporter",
#            "label":"reporter","workloads":["StatefulSet/reporter"],"pods":1, …},
#           {"class":"stale","namespace":"agents","service_account":"old-bot","pods":0,
#            "problem":"no workload labelled pamvmcp.io/agent runs under this service account", …}]}
```

One item per **service account**, because that is what the workload's token names: every pod
under one service account is the same agent. The classes:

| Class | Meaning | What to do |
|---|---|---|
| `registered` | a live agent is bound to `system:serviceaccount:<ns>:<sa>` under the cluster's issuer, named as the label says | nothing |
| `unregistered` | labelled and running, nothing bound: a shadow agent | register it (below), or find out who deployed it |
| `mismatch` | bound, but the agent is named otherwise, or the label is not a valid agent name, or pods under the service account disagree on it (`problem` says which) | fix the label or the registration |
| `stale` | a live agent bound to a service account in a scanned namespace that runs nothing labelled any more | retire it (§6.3) once you know it is gone; access reviews (§6.10) will also find it idle |

Register an unregistered workload in one call. The agent broker looks again, in that namespace, and binds
the service account only if a labelled workload runs under it **now**; a request naming a
service account the cluster does not run is a 409. The name defaults to the label:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/discovery/k8s/register \
  -d '{"namespace":"agents","service_account":"reporter","owner":"alice","environment":"prod"}'
# {"agent":{"name":"reporter","issuer":"https://kubernetes.default.svc",
#           "subject":"system:serviceaccount:agents:reporter","status":"active",…},
#  "workload":{"class":"registered",…}}
```

It is the same registration as `POST /api/agents` with an `identity` (§6.3.1): the owner must be
a user, the name free, one live binding per subject, no key minted. The trail's `agent.create`
row ends with `via:discovery namespace:agents service_account:reporter
workloads:"StatefulSet/reporter"`. Grants and policy come next, as for any agent. A failure to
read the cluster is a 502 carrying the API server's answer (for example a 403 when the RBAC is
missing), never the token. Console: menu 11, *Discover Agents (Kubernetes)*, option 1 registers.

### 6.3.4 The human behind a session: `delegation: user`

An agent's owner is the human accountable for it, fixed when it is registered. That is enough
while an agent is one person's. When one agent serves several people (a team's coding
assistant, a chat front end to operations), the owner says nothing about who asked for a given call.

They can when the agent arrives with **the person's token**: an MCP client that signed its user
in with your identity provider (the OAuth authorization-code flow the MCP authorization
specification describes, §6.3.2), or a service that exchanged the user's token for one naming
itself as the actor (RFC 8693). Declare that issuer `delegation: user`:

```yaml
issuers:
  - issuer: https://login.example.com
    jwks_url: https://login.example.com/.well-known/jwks.json
    audience: pamvmcp
    delegation: user        # these tokens are a person's, obtained for an agent
    # signin: { client_id: …, client_secret_file: …, approvers: proven }   # §5.2
```

`signin:` makes the agent broker a client of that provider as well, so that a human can prove which of its
subjects is theirs (§5.2).

In such a token **`sub` is the human**, and the agent is **the client the token was issued
to**: `act.sub` when the token carries an actor (a token exchange), otherwise `client_id`, or
`azp`; a token carrying `client_id` and `azp` that disagree, or naming no client at all, is
refused. So the agent is bound by issuer and client, not by issuer and subject:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents \
  -d '{"name":"sre-copilot","owner":"olivia","kind":"claude-code","environment":"prod",
       "identity":{"issuer":"https://login.example.com","client":"sre-copilot-client"}}'
```

Under a `delegation: user` issuer `identity.subject` is refused (a subject there is a person,
and a person is never what authenticates an agent); under any other issuer `identity.client` is
refused. The two bindings never cross: a user issuer's token is matched by its client and
never by its `sub`, whatever that `sub` spells, and any other issuer's token by its `sub` and
never by a client claim. A listing shows the client in the agent's `subject` field, the one
column a binding is compared with; the `agent.create` row says `client:` or `subject:`.
**Changing `delegation` on an issuer that already has bound agents changes what their binding
is compared with**: re-register them.

**An agent named at another issuer**. Identity providers that register AI agents
as identities of their own mint the person's token with the agent as its actor *and* say where
that agent is named: `act: {sub: "wlp1agent", iss: "https://agents.example.com", sub_profile:
"ai_agent"}` (the OAuth actor profile). The same name at the token's own issuer is somebody
else, so the agent is bound by the three together:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents \
  -d '{"name":"sre-agent","owner":"olivia",
       "identity":{"issuer":"https://login.example.com","client":"wlp1agent",
                   "actor_issuer":"https://agents.example.com"}}'
```

A token whose `act.iss` is that issuer reaches this agent; a token whose actor has no `iss`, or
the token's own, reaches the agent bound without `actor_issuer`; neither binding ever answers
for the other, and one live binding is per (issuer, actor issuer, client). `actor_issuer`
applies only under a `delegation: user` issuer, must not be the token's issuer itself (leave it
out), and need not be an issuer in your file: The agent broker never reads a token of its, the token's
issuer vouches for the claim. With an actor issuer, a `sub` that spells the agent's name is a
person all the same: the two names are in different namespaces. The `agent.create` row adds
`actor_issuer:`, and a listing shows it.

**The actors before the agent.** A token exchanged more than once nests its earlier actors
inside `act` (`act.act`, and so on). The agent broker decides on the outermost actor alone, which is the
agent, and records the rest: every chain row of the call, and every trail row written under
the agent, says `actors:"[…]"` after `user:`, a JSON list of `{sub, iss, sub_profile}`, most
recent first. A parked call keeps them for the rows of its decision and a delegation hands
them to the child. They are a record and never a decision: no rule can read them
(`caller.actors` is refused at load), `sub_profile` is a label, and `may_act` is not read at
all. A token nesting more than eight actors, or whose earlier actors do not fit 1024 bytes, or
naming an actor with a control character, is refused: the record holds the whole chain or the
call is not made.

What the session then carries:

- **Policy reads `caller.user`** (§7): the verified `sub`. It is absent for an agent acting on
  its own, so a rule that names users is never satisfied by having none. Beside it,
  `caller.user_issuer` is the issuer that vouched for that `sub`: with two user issuers, the
  same `sub` at each is two people, and a rule that names users should say whose
  (`caller.user_issuer: https://idp.example.com`), or name its agents, each of which is bound
  to one issuer. A rule that names only `caller.user` matches that `sub` from every user issuer.
- **Every row of the call says `user:"…"`**: each chain row, each trail row written under the
  agent while the call is served (the broker's and a tool's own, such as `grant.jit_issued`),
  and the approver's `broker.approval.*` row. A run shows the user beside the agent and the
  owner (`GET /api/runs/{session}`, `user`).
- **A parked call keeps its user.** The queue and the approval card show for whom the call was
  made, and **that person may not approve it**, as the owner may not (§10).
- **A delegation carries it.** A child handed authority in a session for alice is, for policy
  and for the record, acting for alice (§6.11); the child's own key carries nobody.
- **One person's session is not another's.** The session id and the resume tokens are bound to
  the agent *and* the user: under another person's token (or the agent's own) the session is
  `404` and the token collects nothing. The cap of 32 parked calls counts each person apart.

Nothing the agent says becomes a user. There is no header, no argument and no client name that
sets it: only the signature of an issuer you declared. A token in which `sub` *is* the client
(the client's own credentials, no person signed in) authenticates the agent with **no** user:
it acts on its own, and `caller.user` is absent. A `sub` longer than 255 bytes, or holding a
control character, is refused.

What this does not do, so that you plan for it:

- **Four-eyes has to be told who an id is.** A human is excluded from approving when their username equals the token's `sub` (case-insensitively), or when an administrator has
  bound them to that subject (§5.1). If your identity provider's `sub` is an opaque id, which
  is usual, **bind each person who both works through the agent and may approve**: until you
  do, four-eyes covers the owner and does not recognise the user.
- **Rate, budget and risk stay the agent's.** They count the agent's calls, whoever asked.
- **`agents:` and `not_agents:` name agents**, not users: use `caller.user`.

### 6.3.5 Signals from the identity provider: OpenID Shared Signals

When your identity provider ends a session, changes a credential or disables an account, it can
tell the agent broker at once. The agent broker is then a receiver of the **OpenID Shared Signals
Framework**: the provider pushes Security Event Tokens (RFC 8417) to
`<PAM_PUBLIC_URL>/api/signals` (RFC 8935 push). Declare the issuer a transmitter in the issuers
file:

```yaml
issuers:
  - issuer: https://login.example.com
    jwks_url: https://login.example.com/.well-known/jwks.json
    audience: pamvmcp
    delegation: user
    signals: {}                       # or {audience: …}; left out, PAM_PUBLIC_URL
```

and configure a push stream at the provider to that URL, with the agent broker's public address (or the
`audience` you declared) as the stream's audience.

Each SET is the credential. It is verified with the issuer's own keys, must be typed
`secevent+jwt`, must name the agent broker's audience, must have been issued within the last 24 hours,
and is acted on once (its `jti`). A transmitter's retry is answered `202` and changes nothing.
Anything else is answered `400` with an RFC 8935 error code (`invalid_key`, `invalid_issuer`,
`invalid_audience`, `invalid_request`), changes nothing, counts like a failed sign-in, and is
recorded at most once a minute per address (`signal.refused`). The subject is an `iss_sub`
identifier naming that issuer, or an `opaque` one (RFC 9493). It may be a person behind
sessions, from a `delegation: user` issuer, or an agent bound to that issuer and subject.
An agent bound with an `actor_issuer` (§6.3.4) is that issuer's subject, not the token
issuer's: it is the actor's issuer that revokes or disables it, so list that issuer in the file
with `signals:` if it transmits, and a signal from the token's issuer about the same name
reaches only the agent bound without one.

| Event | What the agent broker does |
|---|---|
| CAEP `session-revoked`, `credential-change` | The subject's tokens issued before the event are refused from now on, so every run they carried stops at its next request; a token issued after it works. A person's parked calls are withdrawn and the delegations minted for them revoked; an agent's too |
| RISC `account-disabled` | The subject is refused whatever its tokens, until `account-enabled`; runs stop as above; an agent is also **suspended** (§6.9), which a human undoes |
| RISC `account-enabled` | The subject is accepted again (tokens refused by an earlier revocation stay refused) |
| RISC `account-purged` | The subject is refused for good; an agent is suspended |

Each SET acted on is `signal.received` under `system`, naming the issuer, its `jti`, the
events, the subject and what was done, and is alerted when it did something. A SET is never
accepted as an access token.

### 6.3.6 Credentials that are not bearers: DPoP

An agent key, and a workload token, are bearers: whoever copies one out of a config file, a
log or a compromised laptop *is* the agent, from anywhere, until somebody notices. An agent can be bound to a key it never sends. Every request then carries a **DPoP proof**
(RFC 9449): a small JWT signed with that private key, made for this one request. The copied
credential without the key is refused.

**A key agent.** Register the public key, as a JWK or as its RFC 7638 thumbprint:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents \
  -d '{"name":"sre-copilot","owner":"alice",
       "dpop":{"required":true,"jwk":{"kty":"EC","crv":"P-256","x":"…","y":"…"}}}'
# or bind an agent that exists, change its key, or make it a bearer again:
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/<id>/dpop -d '{"required":true,"jkt":"<thumbprint>"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents/<id>/dpop -d '{"required":false}'
```

**An agent bound to an issuer** (§6.3.1) registers no key of its own: `{"dpop":{"required":true}}`,
and the key is the one its token names in `cnf.jkt`, which your identity provider puts there
when the client asks for a DPoP-bound token. Whatever the agent was registered as, **a token
that carries `cnf.jkt` is accepted only with a proof of that key**: the issuer bound it. And
an agent registered `required` is refused a token that names no key. A token bound by
something the agent broker cannot check (a certificate thumbprint, `x5t#S256`) is refused: it is not a
bearer token.

**What the agent sends**, on every request, in either protocol era:

```
Authorization: DPoP <the agent key, or the token>
DPoP: <the proof>
```

The proof is a JWS typed `dpop+jwt`, signed ES256, EdDSA or RS256 by the key whose public JWK
is in its header, with the claims `htm` (`POST`), `htu` (the MCP endpoint's URL, query and
fragment aside), `iat` (within the last 60 seconds; 30 seconds of clock skew), `jti` (unique)
and `ath` (the base64url SHA-256 of the credential it accompanies). The agent broker checks, in order:
the signature by the key in the header; the method and URL; the window; that it was made for
this credential; that its key is the one the credential is bound to; and that this `jti` was
never seen from this key, on any replica. **`htu` is the URL your clients use, and the agent broker
must be told it**: `PAM_OAUTH_RESOURCE` (§6.3.2) when it is an OAuth resource, else
`PAM_MCP_URL` (for example `https://pam.example.com/mcp`). It is never read from the request:
the `Host` header is the sender's word, and a proof an agent was lured into making for another
server would otherwise be good here for whoever relayed it. With neither set, a proof is taken
only on a loopback address, as when you run the agent broker on your own machine; anywhere else a bound
credential is refused and the trail says to set `PAM_MCP_URL`.

What is refused, each as the same opaque `401` a bad key gets: the credential alone; the
credential as `Bearer`, with a proof or without; no proof or two; another key's proof; a proof
for another method, URL or credential; a stale one; the same proof twice. A credential that is
bound to no key and arrives as `DPoP` is refused too. The trail says what the caller is not
told: `auth.dpop_refused` under the agent, with the reason and the address, at most one row
and one alert a minute per agent. A valid credential arriving without its key is what a stolen
one looks like.

What follows from a proof:
- **Policy can insist on one**: `caller.proof` is `dpop`, `mtls` (an X.509-SVID, PAMv2's
  Phase 19) or `none`, always present.
  `when: { caller.proof: { not: dpop } }` with `effect: deny` keeps production for callers
  that hold their key.
- **The record says it**: every row of a proven call carries `proof:dpop`. A parked call keeps
  it, so policy asked again at the approval judges it as it was asked; a what-if takes
  `"proof": "dpop"`.
- **A delegated bearer** (§6.11) for a child registered with a key is the child's to prove: the
  child presents it as `DPoP` with a proof by its own key. A child bound to an issuer has no
  registered key, so it cannot use a delegated bearer while it is `required`.

What this does not do: The agent broker issues no server nonce (`DPoP-Nonce`), so a proof is bounded by
its 60-second window and its single use; and the binding protects the credential, not the
machine that holds both it and the key.

### 6.4 Grants

A grant lets one named, existing agent reach one target. Without it the target is invisible to
the agent and every tool refuses it. A grant is **standing** (no expiry) or **time-bound**
(`expires_in_minutes`, up to 30 days when an administrator makes it): past its expiry it is
absent for every tool and listing on every replica at once, and the minute sweep removes the
row and audits `grant.expired`. Every grant records who issued it (`granted_by`: your username,
an approver's, or `policy:<rule>` for one issued by a rule, §6.7), an optional `justification`,
and when the agent last used it (`last_used_at`, stamped at most once a minute).

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/grants -d '{"agent":"sre-copilot"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/grants \
  -d '{"agent":"sre-copilot","expires_in_minutes":120,"justification":"change CHG-4411"}'
curl -s -H "X-API-Key: $KEY" $PAM/api/targets/1/grants
# [{"id":4,"target_id":1,"agent":"sre-copilot","expires_at":"2026-10-22T12:00:00Z","granted_by":"admin","justification":"change CHG-4411","created_at":"…"}]
curl -s -XDELETE -H "X-API-Key: $KEY" $PAM/api/grants/4
```

A grant on a `k8s` target also names its **namespaces**, the only ones the `k8s_*` tools may
reach through it (§6.15): one to 32 namespace names, required there and refused on every other
kind. There is no wildcard; a grant on every namespace is cluster-wide access, and that is the
token's RBAC to give, not a grant's.

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/5/grants \
  -d '{"agent":"sre-copilot","namespaces":["payments","web"]}'
```

Grants say **where**; policy (§7) says **what**. The console's grants screen shows expiry,
issuer and last use (and, for a k8s target, the namespaces), and F6 takes the minutes
(0 = standing), a justification and, for a k8s target, the namespaces.

### 6.5 Running a command: `ssh_exec`

With a grant and an `allow` (or `require_approval`) rule for `ssh_exec`, the agent can run one
non-interactive command on an ssh target. It names the target and the command; if the target
holds several credentials it names the account with `username`.

```json
{"name":"ssh_exec","arguments":{"target":"web-01","command":"systemctl status nginx","username":"root"}}
→ {"status":"executed","result":{"target":"web-01","username":"root","output":"…","exit_code":0,"truncated":false}}
```

What happens inside, in order: the grant is checked; the command is matched against
`PAM_COMMAND_DENY_FILE` (a hit is refused and audited as `command.blocked`, and no credential
is touched); the credential is chosen; it is decrypted; the host is dialled with it (host key
checked against `PAM_SSH_KNOWN_HOSTS` when set); the command runs; output is capped at 4 MiB
and the agent's copy at `PAM_MAX_RESULT_BYTES`. A non-zero exit is a normal result with
`exit_code` set. The credential appears nowhere: not in the result, the logs, the audit trail
or an error message. If the host prints it anyway (a careless script, an `env` dump), the
broker removes it from the output before the agent sees it (§6.7).

Pin host keys in production. Without `PAM_SSH_KNOWN_HOSTS`, a machine-in-the-middle could
collect the credential the agent broker injects.

### 6.5.1 Hosts without passwords: SSH certificates

A password or a key the host accepts is standing privilege: it works for whoever holds it, for as
long as nobody rotates it. With an `ssh_ca` credential the host holds neither. It trusts a
certificate authority whose private key only the vault holds, and every `ssh_exec` call presents
a user certificate signed for that call alone.

**Create the authority** (once; keep no copy outside the agent broker once it is stored):

```bash
ssh-keygen -t ed25519 -N '' -C pamvmcp-ca -f pamvmcp_ca     # ECDSA or RSA ≥ 2048 work too; no passphrase
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials \
  -d "{\"username\":\"deploy\",\"kind\":\"ssh_ca\",\"secret\":$(jq -Rs . < pamvmcp_ca)}" | jq -r .public_key \
  > pamvmcp_ca.pub
shred -u pamvmcp_ca
```

`username` is the principal: the one account every certificate from this credential can log in
as. A passphrase-protected key (nothing could unlock it at call time), a public key, DSA and RSA
under 2048 bits are refused. The response, the credential listing and the console (`5=Display`
on Work with Credentials) show `public_key`; the private half is never shown again.
`credential.create` records the authority's fingerprint (`ca:SHA256:…`).

**Trust it on each host** (`/etc/ssh/sshd_config`):

```
TrustedUserCAKeys /etc/ssh/pamvmcp_ca.pub
# optional: name the principals each account accepts instead of the default (the account name)
AuthorizedPrincipalsFile /etc/ssh/principals/%u
```

Remove the account's password and authorized keys if the agent broker was the only reason they existed.

**What each call presents:** a fresh ed25519 key pair generated in memory, a certificate naming
the principal, a random serial, valid from 30 seconds before signing (clock skew) until
`PAM_SSH_CERT_TTL_SEC` after (default two minutes), with the key id `pamvmcp:<agent>:<call>`,
`source-address` set to `PAM_SSH_CERT_SOURCE` when you configure it (the address hosts see
the agent broker connect from: the pod network or its NAT egress), and no extensions (no pty, no port,
agent or X11 forwarding, no `~/.ssh/rc`). Before it is presented, the trail records
`ssh.cert_issued` under the agent with the target, call, principal, serial, key id, expiry and the
authority's fingerprint; if that row cannot be written the certificate is not used. The private
key is zeroed when the command is over. The host's own log names the same key id and serial:

```
sshd: Accepted publickey for deploy from 10.1.0.5 port 50122 ssh2: ED25519-CERT SHA256:… ID pamvmcp:bot:c-1729… (serial 8137…) CA ED25519 SHA256:…
```

so a line in a host's auth log leads to the call in the chain. The agent's result carries
`certificate: {serial, key_id, valid_before}` beside the output.

**Revocation is the short validity.** A certificate copied out of a session is useless minutes
later, so no KRL is needed for them. To stop an agent now, the usual levers apply (delete the
grant, kill the agent, engage the kill switch); to stop trusting the authority, remove its line
from `TrustedUserCAKeys`. To replace the authority, install the new public key beside the old one
(the file takes several lines), delete the old credential, create the new one, then remove the
old line.

If a credential's recorded public key no longer matches the private key it holds (a row changed
underneath the agent broker), the call is refused before anything reaches the host.

### 6.6 Querying a database: `db_query`

A `postgres` target takes a `password` credential whose `username` is the database role, or an
`ephemeral_role` credential that creates a role for each call and drops it after (§6.13). The
agent runs **one statement per call**:

```json
{"name":"db_query","arguments":{"target":"billing-db","sql":"SELECT id, total FROM invoices WHERE due < now()"}}
→ {"status":"executed","result":{"mode":"read_only","columns":["id","total"],"rows":[[1,99.5],…],"row_count":120,"truncated":false}}
```

`mode` is `read_only` by default and the **server** enforces it: the statement runs inside a
`READ ONLY` transaction, so an UPDATE in read-only mode fails at the database, whatever the
SQL looked like. `mode: read_write` is what a policy rule parks for a DBA (see the shipped
example: reads allowed, writes `require_approval`). Because `mode` is optional, a rule for the
default form uses `args.mode: { present: false }`; a `not:` cannot match an absent argument.

**The role is the control.** READ ONLY stops writes to tables; it does not stop what a privileged
role can do on the server. Vault a role that is **not** a superuser, has no `CREATEROLE`,
`BYPASSRLS` or `REPLICATION`, and is not a member of `pg_read_server_files`,
`pg_write_server_files`, `pg_execute_server_program` or `pg_signal_backend`; grant it only the
schemas and tables the agent needs. The agent broker adds a tripwire: statements reaching for `COPY …
PROGRAM`, `pg_read_file`/`pg_ls_dir`, `dblink`, `pg_terminate_backend`, `pg_reload_conf`,
`lo_import`/`lo_export`, `SET ROLE`, `ALTER SYSTEM` or `CREATE EXTENSION` are refused before
any connection, whatever the role could do. It also sets `statement_timeout` on the server, so a
statement cannot outlive the connector's timeout.

The deny list applies to SQL exactly as to shell commands (the shipped example refuses `DROP`,
`TRUNCATE`, privilege grants and role changes before any connection); a body with several
statements is refused; rows are capped
at `PAM_DB_MAX_ROWS` and the result at `PAM_MAX_RESULT_BYTES`; a SQL error is a `failed`
outcome with the server's message. `PAM_DB_SSLMODE` is `require` by default; use `verify-full`
with a CA in production and `disable` only in a lab, since the injected password would travel
in the clear.

Every connection names itself to the server: `application_name` is `pamvmcp:<agent>:<call id>`
(the agent clipped so the id always fits PostgreSQL's 63 bytes), so `pg_stat_activity` and a
server log with `%a` in `log_line_prefix` join the audit chain by the call's id.

On a SQL Server (`mssql`) target the tool is the same and two rules differ, because T-SQL needs
no separator between statements and has no read-only transaction: §6.17.

On a MySQL or MariaDB (`mysql`) target (PAMv2's Phase 29) a `password` credential's account runs
the statement: `read_only` runs only a statement that reads, in a read-only session and
transaction, rolled back. Or (PAMv2's Phase 34) an `ephemeral_role` credential vaults an
administrative login that makes **an account per call**, as §6.17 does on SQL Server:

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/targets/8/credentials" -d '{"kind":"ephemeral_role",
  "username":"pam_provisioner","template":"shop_reader","secret":"<its password>"}'
```

`template` is a role (`CREATE ROLE`) each call's account is made with: a plain identifier of at
most 32 characters, never beginning with `pam_`. A statement refused without a connection
(read_only's rule, a second statement, the server's files) makes no account, and neither does a
statement that would change the account (`SET PASSWORD`, `ALTER USER`, `RENAME USER`, anything
`IDENTIFIED`), refused even in `read_write`. The sweep drops a left-behind account on the
server it was made on, under verification no weaker than this leg's (`PAM_DB_SSLMODE`, the
target's CA). Per call:
1. As the administrative login, the agent broker reads where the server sees it from (`USER()`),
   records `'pam_<call id>'@'<that host>'` in the server's record of accounts made
   (`mysql_accounts`) and the trail (`db.account.create`, `via:db_query`), and only then makes
   it, with a random password, `REQUIRE SSL WITH MAX_USER_CONNECTIONS 1`, and grants it the
   template.
2. The statement's connection signs in as that account, sets the role, reads the grants it now
   holds and refuses a template that administers the server (`db.account.refused`, a finding
   and an alert): any global privilege but `USAGE`, anything on `mysql`, `performance_schema`,
   `sys` or `information_schema`, `GRANT OPTION`, `ADMIN OPTION`, `PROXY`, or a role of its own.
   Then it opens the target's database and runs the statement as always.
3. The account is dropped (`db.account.drop`) whatever the statement did, and its record
   deleted. The result names the account (`"username":"pam_…"`) and the template.

A drop that fails is `db.account.drop_failed`, a finding and an alert, and `pam-server`'s sweep
drops it again, as the same login, every five minutes, the same sweep that drops what people's
sessions leave (the server's administrator guide, *An account per session*). The administrative
login needs `CREATE USER` and the template granted `WITH ADMIN OPTION`; on MySQL, `ROLE_ADMIN`
instead of the second also serves. A provisioner the server's administrator flagged for
people's sessions is never an agent's credential: the agents' inventory does not list it.
Without `pam-server`'s record of the accounts made, such a call is refused.

### 6.7 What comes back is scrubbed: result redaction

Policy decides what runs; the redactor refuses to carry a secret back whatever ran. Before
any result reaches the agent, native or upstream, the broker removes:

- **the credential it opened for that call**, by exact match: the ssh password or key, the
  database role's password, the upstream bearer or header value. It becomes
  `[REDACTED:credential]`. A host that echoes its own password, a query that selects the role's
  password, an upstream that reflects its request: the agent sees the token, never the value;
- **anything shaped like a secret**, by pattern: PEM private keys, AWS access keys and secrets,
  GitHub and Slack tokens, JWTs, `password=` / `secret:` / `api_key=`-style assignments (the
  value only), and the password inside `scheme://user:pass@host` URLs. Each becomes
  `[REDACTED:<pattern>]`.

```json
{"name":"ssh_exec","arguments":{"target":"web-01","command":"cat /etc/app.env"}}
→ {"status":"executed","redactions":2,"result":{"output":"DB_PASSWORD=[REDACTED:assignment]\nAWS_ACCESS_KEY_ID=[REDACTED:aws_access_key]\n",…}}
```

The outcome says how many values were removed (`redactions`), never what they were. The
executed chain row carries `redactions:N` (zero included, so "nothing removed" and "nobody
counted" read differently), the primary trail gets `broker.result.redacted` under the agent
with the call, the tool and the count, and the alert webhook gets an event of the same type:
a tool that hands credentials back is something to fix, not just something that was caught.

The built-in patterns always apply and cannot be switched off. `PAM_REDACT_FILE` adds your
own: one Go regular expression per line, an optional `name=` prefix that becomes the token
(`corp_id=CORP-[0-9]{6}` → `[REDACTED:corp_id]`; the default is `custom`), blank lines and `#`
comments ignored. It is reloaded within `PAM_CONFIG_RELOAD_SEC` like the deny list; a file
that yields no pattern is a startup error, and a bad edit keeps the previous set in force and
audits `redact.reload_failed`. Values shorter than eight bytes are never scrubbed by exact
match (the replacement would shred ordinary text); a credential that short is a
misconfiguration.

Redaction is a guardrail, not a classifier: it catches the credential the agent broker itself opened,
and the common shapes. A secret with no recognisable shape passes. Keep the deny list and
least-privilege accounts as the first line, and the chain's count as the signal that a target
is printing things it should not.
### 6.8 Just-in-time access: `request_access` and `release_access`

Zero standing privilege for real: an agent that holds no grant on a target can **ask** for one,
bounded in time, and hand it back when the task is done. Both are ordinary brokered tools, so
policy decides who may ask for what and for how long, and `require_approval` puts a human in
the loop who sizes the window by approving or not.

| Tool | Arguments | What it does |
|---|---|---|
| `request_access` | `target`, `minutes` (1 … `PAM_JIT_MAX_MIN`, default 480), `justification` (required, ≤ 256 characters), `namespace` (a k8s target only, and required there) | Writes a grant that expires in `minutes`; on a k8s target it names exactly the requested namespace, and a live grant that does not name it is refused (release it first) rather than widened. `granted_by` is the approver who allowed the call, or `policy:<rule id>` when a rule allowed it directly. A live grant already present is returned unchanged (`existing: true`), so a retry never extends a window a human sized. |
| `release_access` | `target` | Deletes the agent's own grant on the target; it becomes invisible and unreachable again. Handing back is always safe, so a plain `allow` rule is the norm. A target that does not exist and one the agent holds no grant on get the same answer, `no grant to release on that target`. |

The window and the justification are checked **before policy**: an impossible request is
`failed`, never parked, so nobody is asked to approve a call that cannot run. The result of a
granted request is `{target, expires_at, granted_by, existing}`; the trail records
`grant.jit_issued` and `grant.released` under the agent, `grant.expired` under `system`.

```yaml
# Staging for an hour without a human; production parks for the on-call.
- id: staging-jit
  tool: request_access
  when: { args.target: { in: [stg-web-01] }, args.minutes: { lte: 60 } }
  effect: allow
- id: prod-jit-approval
  tool: request_access
  when: { args.target: { in: [prd-web-01] } }
  effect: require_approval
  approvers: [sre-oncall]
  reason: "time-bound production access — human sign-off"
- id: release
  tool: release_access
  effect: allow
```

A worked flow: the agent calls `request_access {target: prd-web-01, minutes: 30, justification:
"incident 7"}` → `pending_approval` with a resume token; the on-call approves (§10); the agent
collects `executed` with `granted_by: bob` and an `expires_at` thirty minutes out; `list_targets`
now shows `prd-web-01` and `ssh_exec` runs under policy as usual; `release_access` ends it early,
or the expiry does. Rules on `ssh_exec` and `db_query` still apply inside the window: the grant
says *where*, policy says *what*.

### 6.9 Risk signals and automatic suspension

Since PAMv2's Phase 13 an agent is scored by the one engine, the server's, which scores people
alike: over a rolling window (`PAM_RISK_WINDOW_H`, default 24 hours), from what the record (in
`pam-server` the one trail) attributes to the agent, by actor and action, never from text. Each
signal is in the engine's catalog, with its theme, ATT&CK technique and NIST controls. What an
agent most often raises:

| Signal | From | Points |
|---|---|---|
| `command_blocked` | `broker.tool_call.denied` (policy, or a human denying a parked call), `command.blocked`, `http.blocked`, `k8s.blocked` | 25 each |
| `agent_limits` | `agent.rate_limited`, `agent.budget_exhausted` | 15 each |
| `result_redacted` | `broker.result.redacted` | 20 each |
| `first_use` | `agent.first_use` (a tool used on a target for the first time, past the agent's learning period, §6.18) | 6 each |
| `tool_failed` | `broker.tool_call.failed` | 5 each |

Each signal is capped at 100 points; a call counts once, though its outcome is written to the
chain and to the trail. Level: `low` under 25, `medium` from 25, `high` from 50, `critical` from
80. The engine's signals of volume (`high_velocity`, `peer_outlier`, `off_hours`, `new_target`)
are left out of an agent's score here: an agent works at any hour and as fast as its rate and
budget allow (`agent_limits` says when it met them), and counted, a day's ordinary work read as
`critical`. The server's findings (`GET /api/analytics/risk`) still show them.

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/risk"              # every agent, highest score first
curl -s -H "X-API-Key: $KEY" "$PAM/api/agents/3/risk"     # one agent: score, level, signals
```

Both need `read_audit`. The console has the same under menu 9, *Display Agent Risk*, with
5=Display for the signals behind a number.

**Automatic suspension.** With `PAM_RISK_SUSPEND_AT=N` (default 0, report only; on the one
engine's scale since PAMv2's Phase 13, where two denials are 50), an agent whose response score
(the score without what a stranger can pin on a name) reaches N right after a denial, a failure, a rate or budget refusal, a redaction or a first use is
suspended on the spot: its key stops authenticating on every replica, its parked calls are
withdrawn (the agent would collect `failed: suspended: risk`), the trail records
`agent.suspended` under `system` with the score and level, and the alert webhook fires. The
check runs only where a signal is written, never on an ordinary executed call, so a well-behaved agent
costs nothing extra. A suspension is a `disable`: `POST /api/agents/{id}/enable` (console option
9 on the agent) lifts it, and the agent's window restarts at that moment: the signals that
suspended it no longer count, and only what it does next can suspend it again (read them
before you enable). Choose N from your own record: watch `/api/risk` for a week
before enforcing.

### 6.10 Access reviews

Nothing in an inventory stays correct on its own: agents stop being used, grants outlive the
task, owners leave, keys never expire, credentials age. The agent broker computes the review from the
inventory as it is **every time you ask**, so there is no campaign to schedule and nothing to
go stale; the only thing it stores is your decision to keep a finding.

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/reviews" | jq .
```

```json
{"findings":[
  {"kind":"agent_idle","subject":"sre-copilot","id":5,"evidence":"last used 41d ago","suggest":"retire the agent"},
  {"kind":"grant_standing","subject":"ci-runner@stg-web-01","id":13,"evidence":"no expiry; granted by admin 120d ago","suggest":"delete the grant and let the agent request a time-bound one"},
  {"kind":"target_unreachable","subject":"prd-db-01","id":2,"evidence":"no agent holds a live grant to it; created 90d ago","suggest":"grant an agent or delete the target (not a revoke action)"}
 ],"certified":1,"idle_days":30,"cred_days":90,"rotate_days":0}
```

The ten rules, each one line (`internal/agents/review`; the last two read the record, §6.18):

| Kind | Fires when | Revoke does |
|---|---|---|
| `agent_idle` | an active agent was never used (or last used) longer than `PAM_REVIEW_IDLE_DAYS` ago | retires the agent (§6.3) |
| `agent_orphaned` | the agent's owner is no longer a user (offboarding leaves exactly this; the agent is already suspended) | retires the agent; or transfer the owner instead (§6.3) |
| `key_no_expiry` | an active agent key has no expiry | nothing (409): rotate it with an expiry |
| `grant_unused` | a live grant was never used (or last used) longer than the period ago | deletes the grant |
| `grant_standing` | a live grant has no expiry (standing privilege) | deletes the grant; the agent can `request_access` a time-bound one (§6.8) |
| `credential_old` | a credential's secret is older than `PAM_REVIEW_CRED_DAYS`, counted from its last rotation (or its creation) | deletes the credential; vault a rotated one |
| `credential_unrotated` | with `PAM_ROTATE_AFTER_DAYS` set: a password on an ssh or postgres target whose secret is older than that period (such a password is judged by this rule, not by `credential_old`) | rotates it on the target (§6.14) |
| `target_unreachable` | no agent holds a live grant to the target | nothing (409): grant an agent or delete the target |
| `rule_unmatched` | a rule of the policy in force no call matched in the period (its id is a number derived from the rule's name, stable while the name is) | nothing (409): remove or narrow the rule in the file; `GET /api/activity/policy` proposes |
| `tool_unused` | an agent may call tools (policy could allow them) that it did not call in the period | nothing (409): narrow the policy for that agent |

Retired agents are never reviewed; an expired, not-yet-swept grant counts as absent. The idle
boundary is strict: exactly the period is not yet idle.

**Deciding** needs `manage_agents`. Certify keeps the finding as it is and hides it for one
period; the row (`reviews` table) names you, the time, the note, and is replaced by your next
decision on the same finding. Revoke applies the suggestion through the same paths the
inventory uses, so the trail reads the same whether you clicked the grant or the review:

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/reviews/grant_standing/13/certify" \
  -d '{"note":"ci-runner needs stg-web-01 for the nightly job"}'
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/reviews/agent_idle/5/revoke"
# → {"finding":{…},"action":"agent_retired"}
```

Both are audited under your name: `review.certified` (`kind:`, `id:`, `subject:`, `until:`,
`note:`) and `review.revoked` (`kind:`, `id:`, `subject:`, `action:`), beside the `grant.delete`,
`agent.retired` or `credential.delete` row the action itself writes. A decision on a finding that
no longer exists is 404 (the screen was stale); a kind that is not one of the ten is 404.
Revoking `credential_unrotated` runs the rotation of §6.14, which writes its own rows; when it
fails the answer is the rotation's (with `stage` and `state`) and no `review.revoked` is written.

Console: menu 10, *Access Reviews*: Opt / Kind / Subject / Evidence / Suggest, `1=Certify`
(a note is asked), `4=Revoke` (confirmed), `5=Display`.

### 6.11 Delegation chains: `delegate`

An orchestrating agent that spawns sub-agents should not hand them its own key. Instead it
calls `delegate`, and the agent broker mints a **short-lived bearer for a registered child agent**,
narrowed to tools the orchestrator may call itself. The child is an ordinary agent (§6.3) with
its own owner; the bearer lets it act *for the orchestrator*, and every record says so.

| Argument | Meaning |
|---|---|
| `agent` | the registered child (must be active, and not already in the chain) |
| `minutes` | 1 … `PAM_DELEGATION_MAX_MIN` (default 60); the bearer also ends when the delegator's own key, delegation or workload token does |
| `tools` | up to 32 tool names, each one the delegator may call (it exists, policy could allow the delegator, it is in the delegator's own subset when the delegator is itself delegated; an upstream `<target>__<tool>` also needs its target granted along the chain) |

`delegate` is a brokered tool, so **policy decides who may delegate, to whom and for how
long**, and `require_approval` works as for any tool:

```yaml
- id: orchestrator-delegates
  tool: delegate
  agents: [sre-copilot]
  when:
    args.agent: { in: [sre-worker-1, sre-worker-2] }
    args.minutes: { lte: 30 }
  effect: allow
- id: delegated-reads-only
  tool: list_targets
  when: { caller.delegator: sre-copilot }   # absent for any agent using its own credential
  effect: allow
```

The result is `{delegation, agent, token, tools, actor_chain, expires_at}`. The `token`
(`pamd_` followed by 64 hex characters) is returned **once** and stored only as its SHA-256; the
result is marked sensitive, so it is never shortened or cached, and a parked `delegate` keeps its
outcome sealed by the vault until the orchestrator collects it. The orchestrator passes the token
to the sub-agent, which uses it as its bearer on its own MCP session (§9):

```bash
# the orchestrator, on its own session
{"name":"delegate","arguments":{"agent":"sre-worker-1","minutes":15,"tools":["list_targets","ssh_exec"]}}
# → {"delegation":7,"agent":"sre-worker-1","token":"pamd_3f…","tools":["list_targets","ssh_exec"],
#    "actor_chain":"sre-copilot>sre-worker-1","expires_at":"…"}
# the sub-agent: Authorization: Bearer pamd_3f…
```

What the sub-agent gets, and does not:

- It is **itself**, with the chain attached: the trail's actor is `sre-worker-1`, every chain and
  trail row of its calls carries `actor_chain:sre-copilot>sre-worker-1`, `on_behalf_of` is the
  owner of the root agent (`sre-copilot`'s owner), and policy sees `caller.identity_kind:
  delegated`, `caller.delegator` and `caller.actor_chain`. A delegation minted in a session
  for a person carries that person (§6.3.4): the child's `caller.user` and the `user:` of its
  rows are the root session's, a link minted under one user does not continue a chain minted
  under another, and `GET /api/delegations` shows `session_user`.
- Only the delegated tools: `tools/list` shows the subset (narrowed again by policy); any other
  tool is `denied` with `tool not delegated to this agent` before policy.
- Only targets **every agent in the chain** is granted: a target granted to the worker but not to
  the orchestrator stays invisible and unreachable through the delegation (the worker's own key
  still reaches it). Delegation never widens access.
- Four-eyes covers the chain: neither the root owner nor the owner of any agent in the chain may
  approve the sub-agent's parked call (§10); the queue shows `actor_chain`.
- It may hand on what it holds if `delegate` is in its subset, up to three hops
  (`a>b>c>d`); delegating back up the chain is refused.

Stopping it, from above:

| You do | The sub-agent |
|---|---|
| disable the delegator (§6.3) | refused at its next request on every replica; works again when the delegator is enabled (the chain is checked per request) |
| kill (§10.1), retire (§6.3) or a risk suspension (§6.9) of any agent in the chain | refused at once; the delegations whose chain names that agent are **revoked for good** (re-enabling does not bring them back) and their parked calls withdrawn; the agent's row counts them (`delegations:N`) |
| revoke the delegation | refused at once, with everything nested under it; parked calls withdrawn |
| nothing | the bearer expires; the minute sweep deletes the row and audits `delegation.expired` |

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/delegations?agent=sre-worker-1"      # read_audit
# [{"id":7,"parent":"sre-copilot","child":"sre-worker-1","tools":[…],"actor_chain":"sre-copilot>sre-worker-1",
#   "root_owner":"alice","expires_at":"…","status":"live",…}]
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/delegations/7/revoke" -d '{"reason":"task done"}'   # approve
# {"delegation":{…,"status":"revoked","revoked_by":"bob"},"below":0,"parked":1}
```

The trail: `delegation.issued` under the orchestrator (the id, parent, child, chain, tools,
minutes, expiry, root owner, the call and who allowed it, never the token; refused outright if the
trail cannot record it), `delegation.revoked` under the human, `delegation.expired` under
`system`. A what-if for a delegated call: `POST /api/policy/evaluate {"delegation": 7, "tool": …}`
(§7.1).

### 6.12 Calling an HTTP API: `http_call`

Plenty of privilege lives behind a REST API and a token: a CRM, a ticketing system, an internal
admin service. An `http` target (§6.1) lets an agent use one without ever holding the token, and
only inside the boundary you wrote down. The **allow list** is that boundary: one
`METHOD /path/pattern` per entry, methods `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; a
pattern segment is a literal, `*` (exactly one segment, any value) or, last, `**` (everything
below, and the path itself). Paths are relative to the base URL: with base
`https://crm.internal/api`, `GET /v1/customers/*` permits `GET https://crm.internal/api/v1/customers/42`
and nothing deeper.

```json
{"name":"http_call","arguments":{"target":"crm","method":"GET","path":"/v1/customers/42","query":"fields=name%2Ctier"}}
→ {"status":"executed","result":{"target":"crm","method":"GET","path":"/api/v1/customers/42","query":"fields=name%2Ctier",
   "status":200,"headers":{"content-type":"application/json"},"body":{"id":42,"name":"Acme","tier":"gold"},
   "bytes":41,"truncated":false}}
```

What the agent broker does, in order:

1. **Shape, before policy.** The method must be one of the six; the path must be a plain absolute
   path: no `.` or `..` segment in any encoding (`%2e%2e` included), no empty segment (so no
   `//other-host`), no encoded slash or backslash, no `@`, no `%` left after decoding (double
   encoding), no `?` or `#` (the query has its own argument), no whitespace or control
   character, raw non-ASCII percent-encoded. The path and the query must be written in their
   **canonical form**: each segment as Go's `url.PathEscape` writes it (`%2C` for a comma,
   upper-case hex, nothing escaped that need not be) and the query as `url.Values.Encode`
   writes it (keys sorted, `+` for a space), because that is what is sent and what policy
   matches: a rule denying `/v1/admin/reset` cannot be stepped around as `/v1/admin/res%65t`.
   The refusal names the canonical form, so the agent can resend it. A `GET`/`HEAD` carries no
   body; `content_type` must be a media type (default `application/json` when there is a
   body). A request that fails here is `failed` before any rule is consulted, so no human is
   asked to approve it.
2. **Policy**, which sees `args.method`, `args.path` and `args.query` like any argument: allow
   reads, park writes for a human (the shipped example does), deny a path outright.
3. **Grant**, then the **allow list**. A request policy allows but the list does not name is
   refused before anything is sent and recorded as `http.blocked` under the agent (`target:`,
   `method:`, `path:`, `reason:`), alerted, and counted in the agent's risk score like a blocked
   command (worth 5, §6.9). The list is read when the call runs, so an approved call is held
   to the list in force at that moment.
4. **Credential.** The target's `bearer`, `header` or `oauth_client` credential is opened into
   one header for this one request. The agent sets no header at all.
5. **One request.** The URL is the base with the decoded path segments re-encoded onto it (the
   agent's text is never parsed as a URL, and the result must still name the base's scheme, host
   and port) and the query as given. TLS 1.2+ against the system roots or
   `PAM_UPSTREAM_CA`; `HTTPS_PROXY` and friends are ignored, so the token cannot be routed through
   anything you did not register; **redirects are returned, never followed** (a `302` comes back
   with its `location` header, and the token never reaches the other origin).
6. **The answer.** `status` (a `404` or `500` is an executed call: the request happened),
   `headers` (only `content-type`, `content-length`, `location`, `etag`, `last-modified`,
   `retry-after`; never `set-cookie`), `body` (JSON decoded when the server says JSON, text
   otherwise; a body that is not UTF-8 is withheld as `body_omitted: "binary"`, so nothing can
   reach the agent in an encoding the redactor cannot read), `bytes` and `truncated` past
   `PAM_HTTP_MAX_BYTES`. The redactor (§6.7) then removes the token and any secret-shaped value,
   and `PAM_MAX_RESULT_BYTES` bounds the whole.

With an `oauth_client` credential the API sees only short-lived tokens the agent broker mints (§11);
when it answers `401` the token is forgotten and the request repeated once with a fresh one
(`upstream.token_refreshed … tool:http_call`). That replays the request: keep non-idempotent
operations behind an approval if a replay would matter.

`list_targets` shows the agent an http target's URL and allow list, so it can tell what it may
ask for. Console: menu 1 creates http targets (one allow entry per line) and lists each with its
allow list.

### 6.13 Ephemeral database roles: no standing login

A `password` credential is a login that exists all the time, waiting to be used. An
`ephemeral_role` credential vaults something else: a login whose only power is to **create a
role for one call**. For each `db_query` call the agent broker creates `pam_<call id>`, a member of a
template role and of nothing else, runs the statement as it, and drops it. Before and after the
call no login can do what the call did.

Set it up once per database (PostgreSQL 16 or later for the grant options below):

```sql
-- what the agent's statements may do: grant it to a NOLOGIN template, as narrowly as for any role
CREATE ROLE reporting_ro NOLOGIN;
GRANT USAGE ON SCHEMA sales TO reporting_ro;
GRANT SELECT ON sales.invoices, sales.customers TO reporting_ro;
-- the vaulted login: it can create roles and add them to the template, and nothing else
CREATE ROLE pamvmcp_minter LOGIN CREATEROLE PASSWORD '…';
GRANT reporting_ro TO pamvmcp_minter WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
```

Never make the administrative login a superuser, and keep `CREATEDB`, `REPLICATION` and
`BYPASSRLS` off it. `INHERIT FALSE, SET FALSE` means it can hand the template's privileges to the
roles it mints without holding them itself. Then vault it on the target (§6.2) with
`"kind":"ephemeral_role","username":"pamvmcp_minter","template":"reporting_ro"`. The template is a
plain identifier, matched exactly, and is never one of PostgreSQL's predefined `pg_` roles.

Per call, in this order:

1. The connection-free refusals (the deny list, one statement, the tripwire) run first; a refused
   statement creates nothing.
2. The administrative login, in one transaction: `CREATE ROLE pam_<call id> LOGIN INHERIT
   IN ROLE reporting_ro VALID UNTIL <server time + PAM_DB_TIMEOUT_SEC + 30 s> CONNECTION LIMIT 1`.
   The password is 32 fresh random bytes and reaches the server only as a SCRAM-SHA-256
   verifier, so not even a `log_statement = 'ddl'` log holds it. In the same transaction it grants
   itself the new role, which is what lets it clean up afterwards.
3. The statement runs as `pam_<call id>` exactly as with a password credential: `READ ONLY`
   unless `mode: read_write`, the timeout set on the server, rows bounded.
4. Whatever happened (success, SQL error, timeout), the administrative login ends the role's
   sessions, `REASSIGN OWNED BY pam_<call id> TO reporting_ro` (a table a `read_write` call
   created stays, owned by the template), `DROP OWNED`, `DROP ROLE`.

The agent chooses the credential by the template: `{"username":"reporting_ro"}` in `db_query`'s
arguments when a target holds several, and `list_credentials` shows it that way. The result says
which role ran the statement:

```json
→ {"status":"executed","result":{"username":"pam_3f9c…","template":"reporting_ro","valid_until":"2026-10-22T15:30:45Z","mode":"read_only","rows":[…],…}}
```

**Attribution.** The minted role is named by the call id the chain records, and the connection's
`application_name` is `pamvmcp:<agent>:<call id>`. A row in `pg_stat_activity`, a line in the
server log, an object's owner before the drop: each leads straight to the `broker.tool_call.*`
rows of that call.

**When the drop fails** (the administrative login was disabled mid-call, the server went away),
the call's result still stands (the statement ran) and the agent broker writes `db.role_drop_failed` under
`system` (`target:`, `role:`, `template:`, `call:`, `agent:`, `valid_until:`, `reason:`), an OCSF
Detection Finding, and raises the same alert. `VALID UNTIL` is the backstop: the leftover role
cannot log in after the call's window. There is no sweep; list and remove leftovers with:

```sql
SELECT rolname, rolvaliduntil FROM pg_roles
 WHERE rolname ~ '^pam_[0-9a-f]{24}$' AND rolvaliduntil < now();
-- for each: REASSIGN OWNED BY … TO reporting_ro; DROP OWNED BY …; DROP ROLE …;
```

### 6.14 Rotating a password on the target

A vaulted password that never changes is a standing secret. The agent broker changes it **where it is
used**, on the host or the database, and in the vault, together or not at all, and nobody sees the
new one:

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/credentials/7/rotate"     # manage_credentials
# → {"credential":{"id":7,"target_id":1,"username":"deploy","kind":"password",
#     "created_at":"…","rotated_at":"2026-10-22T16:24:04Z"},"verified":true}
```

It applies to `password` credentials on `ssh` and `postgres` targets; every other kind answers
409: a key or a certificate authority you replace by creating a new credential; an
`ephemeral_role`'s administrative password, an upstream's bearer, header or client secret are
changed where they are issued and then vaulted again.

What happens, in order:

1. The vaulted password is opened and a new one generated (40 random letters and digits) and
   sealed under the same binding. Nothing has touched the target yet.
2. `credential.rotation_started` is written under you. If the trail cannot take it, the answer
   is 503 and nothing changes.
3. The agent broker logs in **with the current password** and keeps that session open for the rest.
4. It changes the password over that session. ssh: it runs `PAM_ROTATE_SSH_COMMAND` (default
   `chpasswd`) with `user:password` on **standard input**, never on the command line, where a
   process listing or an audit daemon would see it. postgres: `ALTER ROLE CURRENT_USER PASSWORD`
   with a SCRAM-SHA-256 verifier the agent broker computes, so the server's statement log never holds the
   password; a role may always change its own password, so no extra privilege is needed.
5. It **logs in again, fresh, with the new password**. Only a password that has logged in goes on.
6. It swaps the vault row, on condition that the row still holds the password it opened (a
   re-wrap, a second rotation or a recreated credential in between makes the swap fail).
7. `credential.rotated … verified:true`. The next `ssh_exec` or `db_query` uses the new password.

If anything fails after step 4 changed the target, the agent broker sets the old password back over the
session it held and proves it with a fresh login. The answer and the `credential.rotation_failed`
row (alerted; an OCSF Detection Finding) name the **stage** and the **state** it left:

| `state` | Meaning | You do |
|---|---|---|
| `unchanged` | The target never took the new password; the vault keeps the old one, which logs in | Read the reason (a refused `chpasswd`, a wrong vaulted password, the host unreachable) |
| `rolled_back` | The target took the new password, was put back, and the old one logs in again | Read the reason: the new password did not log in (`verify`), or the vault could not take it (`vault`) |
| `unknown` | The old password no longer logs in and the new one is not in the vault | Reset the account by hand and vault the result (delete and recreate the credential, or rotate after fixing it) |

**The ssh account** must be able to run the command without a terminal or a password prompt:
root, or a sudoers rule such as `deploy ALL=(root) NOPASSWD: /usr/sbin/chpasswd` with
`PAM_ROTATE_SSH_COMMAND="sudo -n chpasswd"`. Mind that such a rule lets the account set any
account's password; scope it with a wrapper if that matters. `passwd` is not suitable (it wants a
terminal).

**The postgres role** needs two sessions at once (the held one and the proof): a role with
`CONNECTION LIMIT 1` cannot be rotated and is always put back (`stage:verify`,
`state:rolled_back`).

One rotation per credential at a time, on every replica: a second request meanwhile is 409, and
a rotation whose replica died releases the credential when its lease lapses (ten connector
timeouts plus a minute). A rotation keeps going if your client hangs up, so the target and the
vault are never left apart by a dropped connection.

**On a schedule.** `PAM_ROTATE_AFTER_DAYS=90` makes every rotatable password whose secret is older
than 90 days the review finding `credential_unrotated` (§6.10); revoking that finding (menu 10,
`4=Revoke`) rotates it. Console: menu 1 → 2=Credentials → `7=Rotate`, confirmed; the screen shows
when each credential last rotated.

### 6.15 Kubernetes: `k8s_get`, `k8s_logs`, `k8s_rollout_restart`

The operations an SRE agent needs on a cluster, read the state, read the logs, roll a
deployment, without a kubeconfig on the agent and without `exec`. A `k8s` target (§6.1) is one
API server; its credentials are service-account tokens (§6.2); a grant names the namespaces
(§6.4). Three tools reach it:

| Tool | Arguments | What it does |
|---|---|---|
| `k8s_get` | `target`, `namespace`, `kind`; `name`, or `label_selector` and `limit` (1–500, default 100); `username` | One object, or one page of a kind. `kind` is one of `pods`, `services`, `configmaps`, `events`, `endpoints`, `persistentvolumeclaims`, `serviceaccounts`, `resourcequotas`, `deployments`, `statefulsets`, `daemonsets`, `replicasets`, `jobs`, `cronjobs`, `ingresses`, `networkpolicies`, `horizontalpodautoscalers`, `poddisruptionbudgets`. **Never `secrets`.** The selector takes `key`, `!key`, `key=value`, `key==value`, `key!=value` terms, comma-separated, no spaces (not `in`/`notin`). Objects come back without `metadata.managedFields` and kubectl's last-applied annotation; a listing says `count` and `more` (items past the page) |
| `k8s_logs` | `target`, `namespace`, `pod`; `container`, `tail_lines` (1–5000, default 200), `since_seconds` (up to 7 days), `previous`; `username` | The tail of one container's log, cut at `PAM_K8S_TOOL_MAX_BYTES` (`truncated` says so). No follow |
| `k8s_rollout_restart` | `target`, `namespace`, `kind` (`deployments`, `statefulsets`, `daemonsets`), `name`; `username` | What `kubectl rollout restart` does: a strategic-merge patch of the pod template's annotations, `kubectl.kubernetes.io/restartedAt` plus `pamvmcp.io/call` (the call id) and `pamvmcp.io/agent`, with `fieldManager=pamvmcp`. The cluster's own record names the call that rolled it |

```json
{"name":"k8s_get","arguments":{"target":"prod-cluster","namespace":"payments","kind":"pods","label_selector":"app=api"}}
→ {"status":"executed","result":{"target":"prod-cluster","namespace":"payments","kind":"pods",
   "label_selector":"app=api","count":1,"more":false,"items":[{"metadata":{"name":"api-7d9-abc",…},…}]}}
```

What the agent broker does, in order:

1. **Shape, before policy.** The namespace must be a namespace name, `name`/`pod` an object name
   (an RFC 1123 subdomain: no `/`, no `..`), `container` a container name, `kind` in the tool's
   table, the selector in its grammar, the numbers in range. A request that fails here is
   `failed` before any rule is consulted (`secrets are never readable through k8s_get`), so
   nobody is asked to approve it.
2. **Policy**, which sees `args.target`, `args.namespace`, `args.kind`, `args.name` like any
   argument: allow reads, park restarts (the shipped example does), scope a rule to one namespace.
3. **Grant**, then its **namespaces**. A call policy allows into a namespace the grant does not
   name is refused before the token is opened and recorded as `k8s.blocked` under the agent
   (`target:`, `tool:`, `namespace:`, `granted:`), alerted, and counted in the risk score like a
   blocked command (worth 5, §6.9). For a delegated call (§6.11) the namespaces are those every
   agent in the chain holds. The grant is read when the call runs, so an approved call is held
   to the grant in force at that moment.
4. **Credential.** The target's only token, or the one whose service account `username` names
   (several and none named is a refusal: which RBAC a call runs under is a policy matter). A
   `k8s_token_request` credential is named by the service account each call runs as,
   `namespace/name`, and mints that account's token for this call (below).
5. **One request**, to that API server alone: TLS 1.2+ against the target's CA, no proxy from
   the environment, redirects never followed, `PAM_K8S_TOOL_TIMEOUT_SEC`. The path is built by
   the agent broker from the table and the validated names, every segment escaped; no argument is ever
   a path, a verb or a subresource. There is no path to `secrets`, `pods/exec`, `pods/attach`,
   `pods/portforward` or any `proxy`, and the only verbs are `GET` and the one restart `PATCH`.
6. **The answer**, bounded by `PAM_K8S_TOOL_MAX_BYTES` (an object or listing over it is an error,
   never half an object), then the redactor (§6.7): a log line that prints the token, or
   anything secret-shaped in a configmap, is scrubbed. An API server that refuses is a `failed`
   call naming its status and reason (`401 Unauthorized`, `403 Forbidden: …`), never the token.

**The token's RBAC is the outer boundary; the tools' table is the inner one.** Give the service
account exactly what the tools can use, per namespace you grant:
[`deploy/k8s/agent-broker-target-rbac.example.yaml`](../deploy/k8s/agent-broker-target-rbac.example.yaml) (get/list on the
table's kinds, `get` on `pods/log`, `patch` on the three workloads; nothing on secrets, exec,
attach, port-forward or proxy). Split reader and restarter into two service accounts, two
credentials, if only some agents may restart, and let policy match `args.username`. Mint the token
with a bounded life (`kubectl create token … --duration=720h`) and replace the credential before it
expires; `credential_old` (§6.10) counts its age.

**No standing token**. A `k8s_token_request` credential vaults instead the token of a
**minting** service account, whose only right is to create tokens for the one service account
the calls run as:

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/targets/7/credentials" -d '{"kind":"k8s_token_request",
  "username":"pamv2-agent-minter","template":"pamv2-agent-tools/pamv2-agent-tools","secret":"<the minter's token>"}'
```

`username` names the minter; `template` is the service account each call runs as,
`namespace/name`, and the name the tools' `username` argument takes. Per call:
1. The agent broker opens the minter's token and asks the API server's TokenRequest for a token of
   `template`, for ten minutes, the shortest life the API allows.
2. It records `k8s.token_issued` under the agent: `target:`, `call:`, `tool:`,
   `service_account:`, `minted_by:`, `expires_at:`, and `jti:` when the token names one (the
   credential id the cluster's own audit log records, so the two records join). A token the trail
   cannot record is not presented.
3. The call runs on that token, which is scrubbed from what comes back like any opened secret
   and kept nowhere.

The minter's token never reaches a call, and the cluster refuses it for anything but minting. The
RBAC for both halves is at the end of the
[example](../deploy/k8s/agent-broker-target-rbac.example.yaml): a Role allowing `create` on
`serviceaccounts/token` for `pamv2-agent-tools` alone.

```yaml
- id: cluster-reads
  tool: k8s_get
  agents: [sre-copilot]
  when: { args.target: prod-cluster }
  effect: allow
  scope: "k8s:{target}/{namespace}"
- id: cluster-restarts
  tool: k8s_rollout_restart
  when: { args.target: prod-cluster, args.kind: { in: [deployments, statefulsets] } }
  effect: require_approval
  approvers: [sre-oncall]
  reason: "a production rollout — human sign-off"
```

`list_targets` shows the agent a k8s target's URL and the namespaces its grant names. A
just-in-time grant on a k8s target names one namespace (§6.8): `request_access` with
`namespace`. Egress from the agent broker to the API servers goes in the server's NetworkPolicy
(`deploy/k8s/networkpolicy.yaml` at the repository root: its target rule allows the private
ranges; scope it to yours).

### 6.16 Windows: `winrm_exec`

One non-interactive command on a Windows host, run by `cmd.exe` through the Windows remote
shell over WinRM/HTTPS, with the vaulted password of a local account. The agent gets the
command's `stdout`, `stderr`, `exit_code` and `truncated`; a non-zero exit is a result, not an
error.

```json
{"name":"winrm_exec","arguments":{"target":"win-app-01","command":"sc query spooler"}}
→ {"status":"executed","result":{"target":"win-app-01","username":"pamsvc",
   "stdout":"SERVICE_NAME: spooler\r\n        STATE              : 4  RUNNING\r\n…","stderr":"","exit_code":0,"truncated":false}}
```

What the agent broker does, in order (`ssh_exec`'s order, §6.5):

1. **Policy**, which sees `args.command` and `args.username`. On Windows, where a deny list is
   easy to step around, policy is the boundary that matters: name the commands an agent may send
   (`args.command: { in: [...] }`) and park anything that changes the host (the shipped example
   does).
2. **Grant**, then the **guard**, before any credential is opened and before the host hears
   anything. First the agent broker refuses what makes the command that runs differ from the command
   written, which no pattern and no human reading a parked call could see through: `cmd.exe`'s
   escape `^` outside double quotes (`sh^utdown` runs `shutdown`; a `^` between quotes is an
   ordinary character and passes), `%VAR:...%` substring or substitution, delayed expansion
   (`cmd /v`), PowerShell's `-EncodedCommand` (and its prefixes `-e`, `-enc`, `-ec`, …), a
   PowerShell backtick escape, and any control character (a line break included). Then the deny
   list (`PAM_COMMAND_DENY_FILE`, the same one `ssh_exec` and `db_query` use) is matched against
   the command **and its lower-cased form**, because Windows commands are case-insensitive; the
   shipped [`deploy/command-deny.example.txt`](../deploy/command-deny.example.txt) has a Windows
   section. Either refusal is `command.blocked` under the agent (`tool:winrm_exec`, a built-in
   refusal's pattern is `builtin:<construct>`), alerted, and worth 5 in the risk score (§6.9).
3. **Credential.** The target's only password, or the one whose account `username` names.
4. **One shell.** Create, Command, Receive until the command is done, Signal terminate,
   Delete, each request carrying the password as HTTP Basic authentication inside TLS 1.2+
   against the target's CA, to the registered endpoint alone: no proxy from the environment, no
   redirect followed. The shell is **deleted whatever happens**, after a timeout too, so nothing
   lingers under the account. `PAM_WINRM_TIMEOUT_SEC` (30) bounds the call; stdout and stderr
   together are kept up to 4 MiB (`truncated` past it); every answer from the host is bounded
   (1 MiB) and parsed strictly (an XML entity is an error, never fetched or expanded).
5. **The answer**, then the redactor (§6.7): a host that prints the password cannot hand it to
   the agent.

**On the Windows host.** The WinRM HTTPS listener (5986) with a certificate whose CA you give
the target, and Basic authentication enabled for the service:

```powershell
winrm quickconfig -transport:https            # or New-Item WSMan:\localhost\Listener with your certificate
Set-Item WSMan:\localhost\Service\Auth\Basic $true
Set-Item WSMan:\localhost\Service\AllowUnencrypted $false   # the default: Basic only inside TLS
```

Basic authentication works with **local accounts only**; Kerberos and NTLM (domain accounts) are
not implemented yet, and plaintext WinRM (5985) never will be: Basic sends the password with
every request. Give the account only what the agent's commands need; it is the account's rights,
not the guard, that bound what PowerShell can do. A WinRM password is not rotatable on the target
yet (`POST /api/credentials/{id}/rotate` answers 409); `credential_old` (§6.10) counts its age.
Egress to 5986 goes in the server's NetworkPolicy (`deploy/k8s/networkpolicy.yaml` at the
repository root: its target rule allows the private ranges; scope it to yours).

### 6.17 SQL Server: `db_query` on an `mssql` target

The same tool as §6.6, the same arguments, the same result; the target is a SQL Server database:

```json
{"name":"db_query","arguments":{"target":"erp-sql","sql":"SELECT TOP 20 id, customer, amount FROM dbo.invoices ORDER BY id DESC"}}
→ {"status":"executed","result":{"target":"erp-sql","database":"erp","username":"pam_broker","run_as":"pam_reader",
   "mode":"read_only","columns":["id","customer","amount"],"rows":[[812,"acme","1250.50"],…],"row_count":20,"truncated":false}}
```

Two things work differently from PostgreSQL, and both are SQL Server's doing.

**One statement, by the server's count.** T-SQL needs nothing between two statements
(`SELECT 1 DELETE FROM invoices` is two), so no reading of the text can tell. The agent broker asks the
server: on the call's own connection it compiles the batch under `SET SHOWPLAN_XML ON`, which
executes nothing, and runs it only if the plan names **exactly one** statement of a type the mode
allows: `SELECT` for `read_only` (including one that reads no table, such as `SELECT USER_NAME()`,
which the server calls `SELECT WITHOUT QUERY`); that, `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE` or
`MERGE` for `read_write`. Procedures (`EXEC`), control of flow (`IF`, `WHILE`), declarations,
transactions, `USE` and DDL are refused with the type the server named. A write reports its row
count (`"command":"UPDATE 3"`); rows from an `OUTPUT` clause are not returned.

**read_only is a person, not a flag.** SQL Server has no read-only transaction. A `read_only`
call (the default) runs as the credential's **read-only user**: the session executes `EXECUTE AS
USER = N'<user>' WITH NO REVERT` before the plan is even asked for, so nothing on that connection
can step back to the login's privileges. The login also asks `ApplicationIntent=ReadOnly`, which
an availability group's listener routes to a readable secondary (which refuses every write), and
the transaction is rolled back whatever the statement did. `read_write` runs as the login's own
database user and commits; park it for a DBA, as the shipped example does.

**A login per call**. An `ephemeral_role` credential on an `mssql` target vaults an
administrative login instead of the statement's own, as §6.13 does on PostgreSQL:

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/targets/9/credentials" -d '{"kind":"ephemeral_role",
  "username":"pam_minter","template":"erp_reader","secret":"<the minter's password>"}'
```

`template` is the database role each call's login joins: a plain identifier, never `dbo`,
`guest`, `sys`, `db_owner`, `db_securityadmin`, `db_accessadmin` or `db_ddladmin`. Per call:
1. The agent broker records the login it is about to make (`pam_<call id>`) as a pending drop.
2. As the administrative login, it creates that login with a random password, its database
   user, and its membership in the template role, and nothing else.
3. The statement runs as that login. `read_only` runs with the login's own rights, the
   template's, so there is no `EXECUTE AS`; the plan check, `ApplicationIntent=ReadOnly` and the
   rollback hold as always.
4. The agent broker drops the user and the login, and deletes the record. The result names the login
   (`"username":"pam_…"`) and the template.

SQL Server logins have no expiry, so nothing is left to chance. A drop that fails is recorded as
`db.role_drop_failed` under `system` (with `login:`) and alerted. A sweep then drops it again,
every five minutes, as the credential's administrative login, until it is gone
(`db.login_dropped`, with `attempts:`). When the sweep cannot drop it either (its credential
deleted, its target gone), its third failed attempt is recorded and alerted once more, with the
reason, for a human to drop the login by hand. A login whose call never came back, a crash
between its creation and its drop, is swept once its call is presumed over (15 minutes). The administrative
login needs `ALTER ANY LOGIN` (granted in `master`), and in the database `ALTER ANY USER` and
`ALTER` on the template role; the template needs `SHOWPLAN` and the rights the calls may use.

Before anything is opened, the deny list (§6.6) and a tripwire refuse what can hide inside a
`SELECT` and reach past the database: `OPENROWSET`, `OPENDATASOURCE`, `OPENQUERY` (other servers,
and files on the host with `BULK`), `BULK INSERT`, the functions that read trace, audit and
extended-event files, `xp_cmdshell` and the file and registry `xp_` procedures, `sp_OA*`,
`sp_configure`/`RECONFIGURE`, `sp_execute_external_script`, linked-server procedures,
`EXECUTE AS`, `SETUSER`, `REVERT` and `CREATE ASSEMBLY`.

The session: `XACT_ABORT ON` (an error rolls the statement's work back), `LOCK_TIMEOUT` and the
connector's timeout from `PAM_DB_TIMEOUT_SEC` (SQL Server has no server-side statement timeout:
at the deadline the agent broker sends an attention, which tells the server to stop), `DEADLOCK_PRIORITY
LOW` (in a deadlock the agent's statement loses, never the application's), rows capped at
`PAM_DB_MAX_ROWS`. `DECIMAL`, `NUMERIC` and `MONEY` come back as exact decimal text, a
`uniqueidentifier` in its canonical form. The application name is `pamvmcp:<agent>:<call id>`,
so `sys.dm_exec_sessions.program_name`, Extended Events and SQL Server Audit join the chain by the
call's id.

**Transport.** One connection per call, SQL authentication only (a `DOMAIN\user` login is
refused: Windows authentication is not brokered), and the whole session, login included, inside
TLS: `PAM_MSSQL_TLS=verify` (default) verifies the server's certificate and name against the
target's `ca` (empty: the system roots); `strict` is TDS 8.0, TLS before the first byte (SQL
Server 2022 and later); `require` encrypts without verifying, for a server still on its
self-signed fallback certificate, and the binary warns at startup. There is no plaintext mode. A
named instance is reached by its TCP port; the SQL Server Browser is never asked.

**On the server**, once per database (the names are yours; `template` on the credential is the
read-only user):

```sql
CREATE LOGIN pam_broker WITH PASSWORD = N'<a long random password>';   -- the vaulted secret
USE erp;
CREATE USER pam_broker FOR LOGIN pam_broker;
CREATE USER pam_reader WITHOUT LOGIN;                 -- read_only runs as this user
ALTER ROLE db_datareader ADD MEMBER pam_reader;       -- or GRANT SELECT on the schemas it may read
GRANT SHOWPLAN TO pam_reader;                         -- every statement is compiled under SHOWPLAN_XML first
GRANT SHOWPLAN TO pam_broker;
GRANT IMPERSONATE ON USER::pam_reader TO pam_broker;  -- what EXECUTE AS USER needs
-- read_write: whatever the parked writes need, and no more, e.g.
ALTER ROLE db_datawriter ADD MEMBER pam_broker;
```

The reader is the control: give it reads and nothing else (no `db_owner`, no `CONTROL`, no
`EXECUTE` on procedures with side effects, no `TRUSTWORTHY` database to escape through). The login
needs no server role at all. An mssql password is not rotatable on the target yet (`POST
/api/credentials/{id}/rotate` answers 409); `credential_old` (§6.10) counts its age. Egress to
1433 goes in the server's NetworkPolicy (`deploy/k8s/networkpolicy.yaml` at the repository root:
its target rule allows the private ranges; scope it to yours).

### 6.18 What each agent uses: activity, least privilege, idle agents

**The activity map** is computed from the chain on every read, so it never disagrees with it:

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/activity"                                  # the review period up to now
curl -s -H "X-API-Key: $KEY" "$PAM/api/activity?since=2026-11-01T00:00:00Z&until=2026-12-01T00:00:00Z"
```

For each agent (idle ones included) it shows:
- each line of what it did: the person behind its session (`user`), the `target`, the `tool`,
  the `rule`, the `outcome` (`executed`, `denied`, `failed`, `stopped`, `withdrawn`, `expired`,
  `pending`), with `calls`, `approved` (ran under a human's approval), `plan_steps`, and `last`;
- `may_call`: every tool policy could ever allow it; `unused_tools`: those it did not call;
- `privilege`, from what it may call and reach:
  - `highest`: it runs commands, restarts workloads, hands on authority or asks for grants;
  - `high`: it reads or changes data through a bounded tool (`db_query`, `http_call`, `k8s_get`,
    `k8s_logs`);
  - `undetermined`: it calls an upstream MCP tool, whose effect the agent broker cannot know;
  - `low`: the inventory only.

  A tool that acts on a target counts only when the agent may reach one: by a grant that names
  it, by a grant to the role `agent`, through a safe or by a label rule, as the server decides
  it. (Until PAMv2's Phase 36 only a grant that names the agent counted, so an agent admitted
  another way was shown a class too low.)

Each call is counted once, by the last outcome its rows in the period give it. A period is at
most 366 days and 500,000 chain rows (`413` beyond: ask for a shorter one). It needs
`read_audit`. The console has it under menu 16, and the administration MCP door as
`pam___activity`.

**Least privilege, proposed.** `GET /api/activity/policy` (same period) answers the narrowest
policy that would have allowed what the period recorded, rehearsed on the same record:

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/activity/policy" | jq -r .policy > least.yaml
```

It is your policy, in its order, with:
- every deny rule kept;
- every rule that let calls run narrowed, tool by tool, to the agents that ran them and the
  targets they ran on, keeping its conditions, decision and approvers;
- what that rule matched beyond the record refused right after it, where a later rule could
  otherwise take it;
- every rule that let nothing run refused.

So it never allows what your policy would not, keeps every recorded decision (`rehearsal.changed`
is 0 on the record it came from), and refuses what was never done. It narrows by agent, tool and
target, not by other arguments or by person. The agent broker never applies it: read it, rehearse it
against a longer period (`POST /api/policy/simulate`), and adopt what you want by editing your
policy file.

**Findings.** The access review (§6.10) gains `rule_unmatched` and `tool_unused`, computed from
the review period's activity. Both are fixed in the policy file, so revoking them is `409`;
certifying hides them for a period.

**First use.** The agent broker keeps what each agent has used, once per (agent, tool, target). An
agent's first call of a tool on a target is recorded `agent.first_use` and counted by the risk
score (6 points, §6.9), but only after a learning period of seven days. The period runs from the
agent's creation, or from when the agent broker began keeping usage (the first call after an upgrade to
v0.1.60), whichever is later. A first use is drift, not wrongdoing: a few are a new task, many in
a short time are worth a look.

**Idle agents.** An active agent unused for `PAM_AGENT_IDLE_NOTICE_DAYS` (default 60) is
recorded `agent.idle` under `system` and alerted. With `PAM_AGENT_IDLE_DISABLE_DAYS` (off by
default; 90 is the usual choice) it is disabled after that long (`agent.disable reason:idle`,
alerted). Idleness runs from the last use, or from creation when there was none. Each stretch of
idleness is acted on once, by one replica. If you enable an agent the sweep disabled, it is not
disabled again until it has been used and gone idle anew. The sweep runs hourly.

**Upstream calls** name the credentials that served them: each `upstream.call` row ends in
`credentials:<id>[,<id>…]`, the vaulted credential ids injected into it.

**Detection rules.** [`deploy/agent-broker/detections/`](../deploy/agent-broker/detections/README.md) holds Sigma rules
for the OCSF stream (§8.2). They key on `api.operation`, the agent broker's action name, and cover:
- the chain failing verification;
- upstream tool drift;
- the kill switch;
- a risk suspension;
- a burst of denials (a correlation);
- an owner trying to approve their own agent's call;
- refused decision links;
- a stopped run;
- first use;
- idle agents;
- identity provider signals.

### 6.19 One agent, read whole: its lineage

(PAMv2's Phase 36.) What is this agent, who answers for it, for whom did it act, what can it
touch, what did it do, and what of that does it not need? One request answers all of it:

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/agents/4/lineage"                                  # the review period up to now
curl -s -H "X-API-Key: $KEY" "$PAM/api/agents/4/lineage?since=2026-12-01T00:00:00Z&until=2026-12-23T00:00:00Z"
```

It needs `read_audit`, as the activity map and the risk report do. The console has it as option
10 on *Display Agent Activity* (menu 16) and on *Work with Agents* (menu 2), and your assistant
as `pam___lineage` (§9.1).

| Part | What it says | The screen it agrees with |
|---|---|---|
| `agent` | purpose, kind, environment, state; how it signs in (`key`, and since when; or `token`, with the issuer and subject), DPoP, expiry, last use; the Kubernetes service account its subject names, and whether discovery registered it (§6.3.3) | Work with Agents |
| `owner` | who answers for it and whether they are accountable now; who created it, for whom, and each change of owner | the audit trail |
| `on_behalf_of` | the people its calls ran for, with the PAMv2 accounts that are theirs (§5.1); each delegation it received, gave or passed through, and its state | Delegations (§6.11) |
| `reach` | each target it may reach and why (a grant, a safe, a label rule; to the agent or to its role), until when, in which namespaces; the credentials it is admitted to there, by id, account and kind, with when each was made and last rotated; an upstream's pinned tools; its calls there, and the calls of agents it delegated to | grants (§6.4), the reach review |
| `grants_not_admitting` | grants that name it and admit it to nothing now, and why | grants |
| `activity` | its calls, privilege class, what policy could let it call | the activity map (§6.18) |
| `unused` | the grants, reach and credentials the record shows it did not use: candidates for removal | |
| `risk`, `findings` | its score and signals, and the open findings that name it | risk (§6.9), reviews (§6.10) |
| `not_on_record` | what the record cannot say, named rather than left out | |

Who it is and what it may reach are as of now; what it did, for whom and what it left unused are
the period's. Four things to know when you read it:

- **It removes nothing.** `unused` is evidence for a decision you make: delete the grant (§6.4)
  or the credential (§6.2) yourself.
- **Unused is said only when it is certain.** A credential's `use` is `used`, `unused` or
  `not_said`: the last when the agent used the target and the record does not tell which
  credential was opened, or when the target was renamed since and its calls are on record under
  another name (`not_on_record` says so). A call still running counts as a use. A grant that a
  delegated call needed is used, and so is one last used since the period began.
- **A delegation's state is what its bearer would get.** `live` is accepted now, `held` is
  refused because an agent of its chain is disabled, expired or retired, `revoked` and `expired`
  have ended, its own or one above it.
- **No secret is in it**, and each read is recorded as `agent.lineage_read` under you. If the
  trail cannot be written, the lineage is not shown (`503`).

A period is held to the activity map's limits (366 days, 500,000 chain rows, `413` beyond).

**A person's side.** `GET /api/users/{id}/agents` (`read_audit`, the same period) answers the
agents a person answers for, and those that acted for them with the delegations they went
through. The server's console has it as option 10, *Their agents*, on *Work with Users*.

## 7. Policy

`PAM_POLICY_FILE` is YAML. Rules are evaluated top to bottom; the first match wins; **no match
is a deny**. The shipped [`deploy/agent-broker/policy.example.yaml`](../deploy/agent-broker/policy.example.yaml) is a
complete, commented example.

How one call is decided. Everything in the picture is explained below it: `after` and
`monitor` in §7.2, budgets and taint with them, and the external decision point, which can
only turn an answer that is not a deny into a refusal, in §7.3.

```mermaid
flowchart TB
    c(["A call: the verified caller, the tool, its arguments"]) --> r{"The next rule,<br/>top to bottom"}
    r -- "no rule is left" --> d1["Deny"]
    r --> m{"Do its tool, its caller and<br/>every condition match?"}
    m -- "no" --> r
    m -- "yes" --> a{"Does it say after: …?"}
    a -- "yes, and the record<br/>cannot be read" --> d2["Deny"]
    a -- "yes, and that did<br/>not happen" --> r
    a -- "no, or it happened" --> mo{"monitor: true?"}
    mo -- "yes: noted on the call,<br/>decides nothing" --> r
    mo -- "no" --> e{"effect"}
    e -- "deny" --> d3["Deny"]
    e -- "require_approval" --> p1["Parked for the rule's approvers"]
    e -- "allow" --> t{"A tainted run calling<br/>a privileged tool?"}
    t -- "yes" --> p2["Parked for the taint section's approvers"]
    t -- "no" --> ok["Allowed; a budget on the rule<br/>is spent before the call runs"]
```

```yaml
rules:
  - id: staging-readonly
    tool: ssh_exec
    agents: [sre-copilot]                 # who (the presenting agent); omit = every agent
    when:                                 # what (all conditions must hold)
      args.target: { in: [stg-web-01] }
      args.command: { in: ["uptime", "df -h"] }
    effect: allow
    scope: "ssh:{target}"                 # a label rendered into the audit record

  - id: prod-needs-a-human
    tool: ssh_exec
    when: { args.target: { in: [prd-db-01] } }
    effect: require_approval
        approvers: [sre-oncall, admin]        # groups and roles that may decide (not usernames)
    ttl_seconds: 300                      # narrows PAM_APPROVAL_TTL_MIN; only valid here
    reason: "production change"
```

Operators on a condition: a bare value (equals), `not`, `in`, `not_in`, `present`, `gte`,
`gt`, `lte`, `lt`. **Every value operator requires the argument to be present** — a block list
cannot be satisfied by leaving the argument out. Use `{ present: false }` to say "this argument
must not be supplied". Conditions may also read the verified caller: `caller.agent`,
`caller.on_behalf_of`, `caller.identity_kind` (`key` for a static key, `jwt` for an agent bound to a
workload identity, §6.3.1, `delegated` for a delegated bearer, §6.11), the registry context
`caller.agent_kind` and `caller.environment` (§6.3), and for a delegated caller
`caller.delegator` and `caller.actor_chain` (`orch>worker`; both absent otherwise), and
`caller.user`, the human behind the session (§6.3.4; absent for an agent acting on its own, so
`{ in: [alice, dana] }` admits those two and nobody-at-all never, and `{ present: false }` is
how a rule says "no person is behind this"), and `caller.user_issuer`, the issuer that vouched
for that user (absent with no user, and for a call parked before v0.1.52 kept it), and
`caller.purpose`, the purpose an administrator registered for the agent (§6.3; absent when none
was, and never what the agent says, so `{ present: false }` is how a rule singles out agents
registered without one). `not_agents`
excludes an agent wherever it sits in a chain, so it cannot be escaped by delegating. The two context attributes are **absent** for an agent whose
administrator set none, so a value operator on them never admits an agent without context:

```yaml
  - id: prod-restarts-need-a-prod-agent
    tool: ssh_exec
    when:
      caller.environment: prod             # absent on an agent with no environment → no match
      caller.agent_kind: { in: [claude-code, cursor] }
      args.target: { in: [prd-web-01] }
    effect: allow
```

Writing good policy:

- Prefer `in:` allow-lists over `not_in:` block-lists; an allow-list bounds what it admits.
- Put `deny` rules for the dangerous shape first, then narrow `allow`s, then
  `require_approval` as the fallback for anything else you want possible at all.
- Name `agents:` on every `allow`. An `allow` with no agents applies to everyone who can
  authenticate.
- A rule with `require_approval` must list `approvers`; `ttl_seconds` on an `allow` or `deny`
  is a load error, not a no-op.
- `collect_result` and `withdraw_call` are **reserved**: no rule may name them, and a policy that
  does is a load error. An agent collects or withdraws a call it parked without a rule (§9.2); a
  rule that names no tool is simply never consulted for them.

A bad policy file stops the server at startup with the rule id and the problem. While running,
the policy file and the deny list are re-read every `PAM_CONFIG_RELOAD_SEC` (30 s): a good edit
takes effect at the next call and is audited (`policy.reloaded`); an edit that does not load is
refused, the previous file stays in force, and `policy.reload_failed` is audited and alerted —
so a ConfigMap change never silently allows or denies anything.
Replace the file whole (write a new one and rename it over the old, as a ConfigMap update
does): a re-read that lands while an editor is still writing the file in place can read it
half-written, refuse it and alert, before the next re-read loads the finished file.

### 7.1 Rehearsing a policy change

A policy edit re-decides every future call, so rehearse it before it lands. Both calls need
`read_audit` (auditors, approvers, administrators); neither runs a tool, writes a chain row or
counts against an agent's rate or budget; each is audited under your name (`policy.evaluated`,
`policy.simulated`). Both judge the caller from the registry, never from the request: the owner,
and the agent's `kind` and `environment` (§6.3), and whether it is bound to a workload identity
(`caller.identity_kind`); the replay applies the agent's *current* values, because the chain
records none of them.

**One would-be call** under the live policy, judged exactly as the broker would judge it (the
caller projected from the agent's record, the same argument cap, the schema gate before policy):

```bash
curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/policy/evaluate" \
  -d '{"agent":"sre-copilot","tool":"ssh_exec","args":{"target":"prd-db-01","command":"uptime"}}'
# {"effect":"require_approval","rule_id":"prod-ssh-approval","scope":"ssh:prd-db-01","reason":"production change — human sign-off"}
```

`effect` is `allow`, `deny` or `require_approval`; `refused` means the arguments would never
reach policy (a schema or size refusal, which a real call records as `failed`). An unknown agent
is 404. Add `"user":"alice"` to judge the call as made in a session for that person
(`caller.user`, §6.3.4): it is a what-if you supply, recorded as `as_user:` on the
`policy.evaluated` row; `caller.user_issuer` is then the issuer the agent is bound to, the one
that would vouch for its users. A replay needs no such hint: each recorded row says for whom its
call was made, and the replay judges that user, of the issuer the agent at the root of the call
is bound to now. The console offers the same under menu 7, *Evaluate Policy*.

**A candidate file against the record.** Send the YAML as a string. The candidate is loaded with
the server's loader (a bad file is a 400 carrying the message the server would have logged, and
the policy in force is untouched); then every recorded verdict (the `requested` row of an
allowed call, a `denied` row, a `pending_approval` row, with the full arguments fetched from the
store, §8) is replayed through the live engine and the candidate:

```bash
jq -Rs '{policy: ., since: "2026-10-01T00:00:00Z", limit: 5000}' deploy/policy.example.yaml \
  | curl -s -H "X-API-Key: $KEY" -X POST "$PAM/api/policy/simulate" -d @-
# {"rows":812,"skipped":0,"changed":3,
#  "changes":[{"call_id":"…","ts":"…","agent":"ci-runner","tool":"ssh_exec",
#              "from":{"effect":"allow","rule_id":"staging-readonly"},"to":{"effect":"deny","rule_id":""}}, …],
#  "unmatched_rules":["billing-writes"]}
```

`rows` is how many verdicts were replayed: the first `limit` (default 1000, at most 10000) on or
after `since` (RFC 3339, optional), oldest first. `skipped` counts rows whose arguments are no
longer stored. `changes` itemises each call whose **effect** would differ (at most 500;
`changed` is the full count). `unmatched_rules` names the candidate rules no replayed call
reached, which is how a dead or mistyped rule shows itself. The replay judges every recorded
call as a key-authenticated agent, which every agent is today.

**In CI**, `pam-server -checkpolicy deploy/policy.yaml` (`pam-broker -checkpolicy` until PAMv2's
Phase 7) loads a file with the same loader, prints `ok: N rules`, and
otherwise exits 1 with the rule id and the problem.

### 7.2 Policy across calls

A rule judges one call. Four things it can say about more than one; none of them
widens a rule.

**An earlier call that must not have happened: `after`.** Separation of duties: whoever created
a purchase order does not approve one; what a run approved it does not pay on its own.

```yaml
  - id: no-self-approval
    tool: erp__approve_po
    after: { tool: erp__create_po, same: user, within_minutes: 1440 }
    effect: deny
    reason: "whoever created an order does not approve one"
  - id: second-look
    tool: erp__pay_po
    after: { tool: erp__approve_po, same: run, within_minutes: 60 }
    effect: require_approval
    approvers: [finance]
```

The rule matches only when a call of `after.tool` **ran, or was committed to run**, within the
window: in the same run (`same: run`: the MCP session, or a modern client's run), or for the
same person (`same: user`: the human behind the session, in any run and through any agent; for
an agent acting on its own, the agent itself, whatever it ran for anyone). A call that was
denied, or parked and never approved, did not run and counts for nothing. When nothing of the
kind happened the rule does not match and the call goes on to the rules after it, so put the
`after` rule **before** the rule that allows the tool. `after` is for `deny` and
`require_approval` only: an earlier call may refuse or park a call, never allow one. The record
is the audit chain; if it cannot be read the call is **denied**, under that rule, with
`a rule reads the record of earlier calls, and it could not be read`. `within_minutes` is 1 to
43200 (thirty days).

**A rule on trial: `monitor: true`.** The rule is matched as written and decides nothing: the
call meets the verdict of the rules after it. Each match is recorded under the agent as
`policy.monitor_matched` (`rule:`, `would:` the effect it would have had, the tool, the call
and the run) and alerted. Write the rule you are thinking of enforcing, leave it on `monitor`
for a week, read what it would have stopped, then remove the word. A monitor rule hides no tool
from `tools/list` and, with nothing after it, lets nothing through.

**A budget for a rule or a tool: `budget`.** Beside the per-agent limits (§3), an `allow` rule
may bound how many calls it lets one agent make in a window:

```yaml
  - id: restarts
    tool: k8s_rollout_restart
    effect: allow
    budget: { calls: 5, per_minutes: 60 }             # of: rule (the default)
  - id: prod-queries
    tool: db_query
    when: { args.target: prd-db-01 }
    effect: allow
    budget: { calls: 200, per_minutes: 1440, of: tool }
```

`of: rule` counts the calls that ran under this rule; `of: tool` counts the calls of the tool
under every rule that carries the same budget, so put it on each rule that allows the tool.
The count is per agent. The call past the budget is `denied` with
`the budget of rule restarts is spent: 5 calls per 60 minutes, until …`, recorded as
`policy.budget_exhausted` and alerted. Windows are fixed: they start on a multiple of
`per_minutes`, the same on every replica, and the count and the bound are one step in the
database, so twenty calls racing for five let five through. A budget is spent when the rule
lets the call run, whether or not the target then answers; a denied or parked call spends
nothing, and neither does a what-if.

**A run that has read untrusted content: `taint`.** A tool's output can carry instructions
(a web page, a ticket, another server's answer). After a run has executed such a tool, its
privileged calls should not rest on a rule alone:

```yaml
taint:
  approvers: [sre-oncall]                 # who decides a privileged call of a tainted run
  untrusted: [http_call, k8s_logs]        # beside every upstream tool (<target>__<tool>)
  trusted: [wiki__search]                 # upstream tools whose output you vouch for
  privileged: [ssh_exec, db_query, k8s_rollout_restart]
```

A run becomes tainted when it is about to execute an untrusted tool (before the tool runs, so
a taint that cannot be recorded is a call that is not made). From then on, for the rest of
that run, a call to a `privileged` tool that a rule would **allow** is parked for the taint
section's approvers instead, with the reason `the run has read untrusted content: a privileged
call needs a human`; a deny stays a deny and a rule that already asks for a human keeps its own
approvers. `delegate` is always privileged: a tainted run does not hand its authority to
another agent, and another run, without a human. Another run of the same agent is clean. The
first tainting call is recorded as `run.tainted`, and `GET /api/runs/{session}` shows
`tainted: {tool, call_id, tainted_at}`. A rule can read it too: `caller.run_tainted` is
`"true"` or `"false"`, always present. Without a `taint:` section nothing taints a run and
nothing is privileged.

What to know:
- A what-if (`POST /api/policy/evaluate`) takes `session` to judge a call in a run: its taint
  and what ran in it. Its answer names `monitored` rules, `tainted`, and the rule's `budget`.
- The rehearsal (§7.1) judges each recorded call against the record **as it stood when the call
  was made**, so adding an `after` rule shows exactly the calls it would have refused.
- The proposed least policy (§6.18) carries all of this unchanged: dropping any of it would
  widen.
- A plan's steps (§10.5) are judged with the record as it is when the plan is asked for, and
  again when each step is called; the later verdict governs.
- A taint is kept ninety days, far longer than a run lives.

### 7.3 An external decision point

An organisation that already decides access in one place (a policy decision point: Cedar, OPA,
Cerbos, a vendor's) can have the agent broker ask it too. Set `PAM_AUTHZEN_URL` and every call that
the agent broker's own policy does not deny is also put to that decision point, as an access evaluation
of the OpenID **AuthZEN Authorization API 1.0**. **Both must permit.**

```bash
PAM_AUTHZEN_URL=https://pdp.example.com          # the decision point's identifier
PAM_AUTHZEN_TOKEN_FILE=/run/secrets/pdp-token    # the bearer the agent broker presents, re-read per question
PAM_AUTHZEN_CA=/etc/pamvmcp/pdp-ca.pem           # optional: instead of the system roots
PAM_AUTHZEN_TIMEOUT_MS=2000                      # one question's bound (100–30000)
PAM_AUTHZEN_SEND_ARGS=false                      # true: the call's arguments ride in the question
```

**What it is asked.** One `POST` per call, shaped as the AuthZEN MCP binding (Draft 1) shapes
a `tools/call`:

```json
{ "subject":  { "type": "identity", "id": "dana", "properties": { "kind": "user", "issuer": "https://login.example.com" } },
  "action":   { "name": "tools/call" },
  "resource": { "type": "tool", "id": "ssh_exec" },
  "context":  { "agent": "copilot",
                "pamvmcp": { "owner": "olivia", "rule": "named-users-read", "effect": "allow", "run": "…" } } }
```

The subject is the person the session is for, or the agent when it acts on its own (`"kind":
"agent"`). `context.pamvmcp` says which rule would let the call through and with what effect
(`allow` or `require_approval`), the agent's owner, kind and environment, the run, and
`"proof": "dpop"` for a request that proved its key. The arguments are **not** sent unless
`PAM_AUTHZEN_SEND_ARGS=true`, which adds `context.arguments`. The request carries
`X-Request-ID`, which the record keeps.

**What its answer does.**

| The decision point | The call |
|---|---|
| `{"decision": true}` | Goes on as the agent broker's policy had it: it runs, or it still waits for its human. A permit never replaces an approval |
| `{"decision": false}` | Denied: `denied by the external decision point`. Its `context.reason_admin` goes to the trail (`policy.pdp_denied`), never to the agent |
| No answer to act on: unreachable, slower than the bound, any status but 200, a body with no boolean `decision`, an answer naming another request, a bearer that cannot be read | **Refused** (`failed`: `the external decision point could not be asked; call refused`), `policy.pdp_unreachable`, alerted once a minute. The record says `broker.tool_call.stopped`: an outage of the decision point is not the agent's doing, and no risk score counts it |

What to know:
- **It can only refuse.** It is never asked about a call policy denies, so nothing it says can
  allow one. Leaving `PAM_AUTHZEN_URL` unset is the only way to run without it: there is no
  fail-open setting.
- **Where it is asked.** At the first judgement of a call; for a plan and each of its steps
  (§10.5); and again when an approved call is about to run, where its denial then wins over
  the approval. A what-if and the rehearsal (§7.1) judge by the agent broker's own policy and ask
  nobody.
- **On the record.** The call's chain rows carry `pdp:permit` or `pdp:deny` and
  `pdp_request:"<id>"`, written before anything runs.
- **Where it lives.** If the decision point publishes metadata
  (`/.well-known/authzen-configuration`, read hourly) the agent broker posts to the
  `access_evaluation_endpoint` it names, which must be on the decision point's own host and
  whose `policy_decision_point` must be exactly `PAM_AUTHZEN_URL`. If it publishes none (a
  `404`), to `<PAM_AUTHZEN_URL>/access/v1/evaluation`. A redirect is not followed.
- **It is now in the path of every call.** Each call waits for it, up to the bound, and none
  runs while it is down. Run it as you run the agent broker.
- The URL is `https` (plain `http` only on a loopback host, for a sidecar).

## 8. Audit

Every sensitive action — creating or deleting a target, credential, agent, grant or user;
disabling an agent; a refused request; every brokered tool call — is a row with an actor.

```bash
curl -s -H "X-API-Key: $KEY" "$PAM/api/audit?limit=50"
# [{"id":9,"ts":"…","actor":"admin","action":"grant.create","detail":"target:web-01 agent:sre-copilot id:8"}, …]
```

`limit` defaults to 100 and is capped at 5000; newest first. Auditors and approvers can read
it; nobody can write or delete through the API. The vocabulary of `action` names is in the
[Low-Level Architecture §5](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md#5-audit-action-vocabulary).
The broker's events are additionally **hash-chained** and the head is **signed**. Prove the
record was not edited or shortened:

```bash
curl -s -H "X-API-Key: $KEY" $PAM/api/audit/verify              # {"ok":true,"count":…}; 409 if not ok
curl -s -H "X-API-Key: $KEY" $PAM/api/audit/head                # {"head":{last_id, head, kid, sig, ts}, "public_key": …, "lineage": [{kid, public_key, from_id, …}]}
curl -s -H "X-API-Key: $KEY" "$PAM/api/audit/verify?min_last_id=<last_id from an archived head>"   # truncation check
curl -s -H "X-API-Key: $KEY" "$PAM/api/audit/chain?limit=100"   # the chain rows, oldest first; page with ?after=<last id>
curl -s -H "X-API-Key: $KEY" "$PAM/api/audit/ocsf?limit=500"    # OCSF for your SIEM
```

**Reading one agent run.** A run is an MCP session, for a client of the earlier revisions, or,
for a client of MCP 2026-07-28, which holds no session, the calls made with one credential: one
token for as long as it lives, one delegation, or one static key under one declared client
until it goes 30 minutes without a call (§9). `GET /api/runs` lists recent runs with the
agent, its owner, the client it declared, its `era` (`legacy` or `modern`), and counts of
executed, denied and pending calls;
`GET /api/runs/<session>` returns that conversation's chain events oldest-first (a run a human
stopped, §10.4, is listed with its `stopped`): each request,
each decision, each execution with the result's digest, each human approval or denial, each
collection. Console menu 6 shows the same. Each row's `args:` is a bounded prefix for
reading; its `args_sha256:` is the full digest, and `GET /api/runs/args/<hash>` returns the
complete arguments with the digest re-checked, so a long command cannot hide its tail from a
reviewer. That holds for refused calls too (a denial, an undeclared argument, a tool outside a
delegated subset); only three rows carry a digest with nothing stored behind it: a malformed tool
name, a call stopped by the kill switch, and arguments over `PAM_MAX_ARG_BYTES`. The run id is
the `Mcp-Session-Id` the agent broker minted, or for a modern run `run.` and a MAC of the credential under
the agent broker's session key, so an agent cannot pick it; the client name is what the agent declared
and is never trusted for a decision.

Archive the signed head somewhere the agent broker cannot reach (a ticket, a WORM bucket) on a
schedule; a later `verify?min_last_id=` against it catches a trail that was cut short, which a
chain alone cannot. The OCSF export emits API Activity (class 6003) for routine rows and a
Detection Finding (class 2004) for every refusal-shaped one (denials, blocked commands, drift,
rate and budget refusals, calls the kill switch stopped, scope and bootstrap-key refusals, risk
suspensions), so detection rules key on the class.

**Rotating the head signer.** `POST /api/audit/signer/rotate` (administrators) seals a fresh
signer seed, appends a chain row `audit.signer_rotated` that names the new public key and
carries the old signer's endorsement of it (`handover_sig`), and extends the lineage every
replica reads before it signs a head. `GET /api/audit/head` returns that `lineage`, oldest
first, each entry saying from which chain row (`from_id`) its key signs; an archived head is
checked against the entry whose `from_id` is the highest at or below its `last_id`, and each
entry's `handover_sig` verifies under the entry before it. The chain's HMAC key is not the
signer, so `verify` does not change across a rotation. Two rotations started at once from the
same lineage cannot both take effect: one answers `200`, the other `409` (retry), and the losing
key never signs a head; its hand-over row stays in the chain as the record of an attempt.

### 8.1 Session recording: what the agent was shown

The chain proves *that* a call ran and carries a digest of what came back; with
`PAM_RESULT_RETENTION_DAYS` set it also keeps *what* came back, so an investigator can read what
an agent was shown before it acted on it. Off by default: nothing is retained while it is 0.

- **What is kept** is every executed call's result exactly as the agent received it: after
  redaction (§6.7) and the result cap (`PAM_MAX_RESULT_BYTES`), never before, so a credential the
  host printed is kept as `[REDACTED:credential]` and the size of each record is bounded by the
  cap. Calls a human approved are kept when they execute. A result a tool marks sensitive is
  never kept (one shipped tool does: `delegate`, whose result is the bearer it minted).
- **How** it rests: sealed by the vault under the call *and* its run, so a record moved to
  another call or another run does not open. `-rewrap` re-seals these records with everything
  else, and the start-up vault check counts them.
- **For how long:** until the retention runs out. A record past it is gone for every reader at
  once; the minute sweep deletes it on any replica and writes one `run.results_expired count:N`
  row per sweep. Lowering the setting does not shorten records already kept; setting it to 0
  stops new records and lets the old ones expire on time.

```bash
curl -s -H "X-API-Key: $AUDITOR" $PAM/api/runs/$SESSION                       # find the call: an executed row's call:<id>
curl -s -H "X-API-Key: $AUDITOR" $PAM/api/runs/$SESSION/results/$CALL
# {"call":"…","session":"…","agent":"sre-copilot","tool":"ssh_exec",
#  "recorded_at":"…","expires_at":"…",
#  "result":{"exit_code":0,"output":"password=[REDACTED:credential]\n","target":"web-01","truncated":false,"username":"root"},
#  "result_sha256":"9f2c…","result_bytes":113,"chain_id":412,"chain_result_sha256":"9f2c…","verified":true}
```

`verified` is true only when the digest of the bytes served equals the `result_sha256` on the
call's executed chain row (`chain_id`): the record is checked against the chain, not trusted on
its own. The call must belong to the run you ask under; anything else, an unknown call, and a
record past its retention are `404` (the message says when recording is off). A record that
does not open under its call and run, because a database write altered or moved it, is `409`
and is not served. **Every read is recorded** as `run.result_read` under you (`served:`,
`verified:`), and if that row cannot be written the result is not served (`503`): recorded
output may hold production data, and nobody reads it unaccounted. Console menu 6, then option 5
on a run, then option 5 on an `executed` row shows the record in a scrolling pane with
`VERIFIED`, or `NOT RECORDED`; your assistant reads the same through `pam___get_result` (§9.1).

If a record cannot be written (the database refuses it), the call has still run and the agent
still has its result: The agent broker writes `run.result_unrecorded` under `system` with the call and
the reason and raises an alert of that type. Watch for it; a gap in the recording is otherwise
silent.

### 8.2 Streaming the trail to a SIEM

`GET /api/audit/ocsf` lets a SIEM pull; with a sink set, the agent broker pushes instead. Every row of the
primary trail (the brokered calls' rows, every human action, every refusal) leaves as one OCSF
object, mapped exactly as that route maps it: API Activity (class 6003) for routine rows, a
Detection Finding (class 2004) for refusal-shaped ones. `metadata.uid` is the trail row id. Sigma rules for this stream are in
[`deploy/agent-broker/detections/`](../deploy/agent-broker/detections/README.md) (§6.18).

```bash
# an HTTPS collector (Cortex XSIAM HTTP collector, Splunk HEC raw endpoint, Elastic, Vector, Fluent Bit…)
PAM_SIEM_URL=https://collector.example/ingest
PAM_SIEM_TOKEN_FILE=/var/run/secrets/siem/token     # optional bearer, read for every batch
PAM_SIEM_SECRET=$(openssl rand -hex 32)             # optional HMAC over each body

# or a syslog receiver over TLS (rsyslog, syslog-ng, a SIEM's syslog listener)
PAM_SIEM_SYSLOG=tls://syslog.example:6514
PAM_SIEM_CA=/etc/pamvmcp/siem-ca.pem                # either sink; the system roots otherwise
```

**What arrives.** Over HTTPS, one `POST` per batch (`PAM_SIEM_BATCH` rows, default 500) with
`Content-Type: application/x-ndjson`: one OCSF object per line, oldest first, and the headers
`X-PAMvMCP-Batch: <first id>-<last id>` and `X-PAMvMCP-Records: <n>`. Answer any 2xx to take the
batch; anything else (a redirect included, which is never followed) refuses it. Over syslog, one
RFC 5424 message per row, framed by octet counting (RFC 5425):

```
<84>1 2026-10-22T09:14:03.412907Z pam-0 pamvmcp 1 ocsf-2004 [origin software="pamvmcp" swVersion="v0.1.39 (…)"] {"class_uid":2004,…,"metadata":{"uid":4711,…}}
```

The facility is authpriv; the severity is warning (PRI 84) for a Detection Finding and
informational (PRI 86) otherwise; the timestamp is the row's, in UTC; MSGID is `ocsf-<class>`;
the MSG is a UTF-8 byte-order mark followed by the OCSF object (RFC 5424 §6.4 asks for the BOM; tell
your parser to strip it).

**Delivery is at-least-once.** The export keeps a cursor, the id of the last row the sink took,
in the database (`siem.cursor`), and moves it only after the sink took the batch. A batch whose
acknowledgement was lost, or one a replica was sending when it stopped, is sent again: deduplicate
on `metadata.uid` (or on `X-PAMvMCP-Batch`). A replica that restarts resumes after the cursor.
One reservation for syslog: it has no acknowledgement. A connection the receiver closed since the
last batch is seen and dialled again before anything is sent, but a batch that is on its way when
the connection ends can be lost. Use the HTTPS sink where every row must land.

**One replica exports at a time.** The replicas share a lease in the database (`siem.lease`); the
leader renews it every turn, the others wait and take over when it lapses (a crash) or at once
when the leader stops cleanly. The cursor is moved with a compare-and-swap, so two replicas never
both advance it and it never moves backwards. On PostgreSQL the export waits on a gap in the row
ids until the row above it is ten seconds old, so it never passes a row that is still being
committed.

**A SIEM that is down stops the cursor, never a call.** The export runs on its own; nothing an
agent or a human does waits on it. Each delivery is bounded by `PAM_SIEM_TIMEOUT_SEC`; failures
back off from `PAM_SIEM_INTERVAL_SEC`, doubling to five minutes. While it keeps failing the trail
gets `siem.export_failed` (under `system`, a Detection Finding, alerted) at most once a minute,
and `siem.export_recovered` when it ends, so the outage itself reaches the SIEM once it is back.
A turn the replica's own shutdown cuts short (a rolling restart mid-delivery) is not a failure:
nothing is recorded or alerted, the cursor stays, and the next leader sends the batch again.
`PAM_SIEM_LAG_ALERT` (10000 rows) alerts `siem.lagging` at most every five minutes. The first
start exports the trail from its first row.

```bash
curl -s -H "X-API-Key: $KEY" $PAM/api/siem/status          # read_audit
# {"enabled":true,"sink":"https","target":"https://collector.example/ingest","cursor":4711,"head":4711,"lag":0,
#  "leader":"pam-0-3f9a1c","replica":"pam-0-3f9a1c","leading":true,"shipped":4711,"failures":0,"last_success":"…"}
```

`cursor`, `head`, `lag` and `leader` are the cluster's; `shipped`, `failures`, `last_success` and
`last_error` are the replica that answered. Console menu 12 shows the same. On Kubernetes, if
the NetworkPolicy restricts egress, allow the collector's address (the server's
`deploy/k8s/networkpolicy.yaml`).

### 8.3 Evidence packs and posture

An **evidence pack** is one file that takes a period of the record away from the agent broker and can be
checked anywhere, by anyone, with nothing but a key they archived earlier. It answers the
auditor's question "show me every privilege decision, assignment, revocation and exception
between these two dates, and prove nothing was edited or left out".

```bash
curl -s -H "X-API-Key: $KEY" -OJ "$PAM/api/audit/export?from=2026-10-01T00:00:00Z&to=2026-11-01T00:00:00Z"
# saves pamvmcp-evidence-20261001T000000Z-20261101T000000Z.json; the X-Evidence-SHA256 header is its body's digest
```

`from` is required, `to` defaults to now and never passes it (RFC 3339 both). Auditors,
approvers and administrators may export (`read_audit`). The pack holds:

- **the chain rows of the period**, each with its HMAC and the HMAC of the row before it, so a
  row missing from the middle shows as a broken link; and the server's own walk of every HMAC of
  the whole chain at the moment of export (`verified`);
- **the full arguments** of every call those rows name, keyed by the `args_sha256` the chain
  carries (a digest the store cannot resolve, as on rows older than gap G1's fix, is listed as
  missing and reported as a warning);
- **the primary trail of the period**: grants and their removal, agent changes, credential
  changes, approvals, review decisions, kill switches, refusals;
- **the chain's signed head** and **the signer lineage**, root first;
- **a posture snapshot** (below);
- and a **signature** over all of it by the head signer in force.

A period runs from the first row stamped at or after `from` to the last row before the first
stamped at or after `to`, by id, so it is contiguous even when replicas' clocks disagree, and
two packs whose periods meet (`to` of one is `from` of the next) split the chain exactly: export
monthly and every row is in exactly one pack. A period of more than 50 000 chain or trail rows
is refused (`413`): export it in shorter periods. Every export is recorded as `audit.export`
under the human, with the period, the row counts, the signer's kid and the body's SHA-256, so a
file can be matched to the export that produced it. No secret is ever in a pack: credentials
never reach the trail or the chain, and the arguments are what agents sent.

**Checking a pack** needs no server, no configuration and no network, only the binary (or the
image):

```bash
pam-server -verify-export pack.json -trust <public key or kid you archived>
docker run --rm -v "$PWD:/w:ro" ghcr.io/morandeirachema/pamv2:<version> -verify-export /w/pack.json -trust 9f8e…   # the same, from the image
#   ok    lineage          2 signer(s) from root kid 7752a3713f6496a1 to kid 70983939215e17c1, each endorsed by the one before it
#   ok    signature        the body is signed by kid 70983939215e17c1, the lineage's signer in force
#   ok    trust            anchored by trusted key 7752a3713f6496a1; every later signer was endorsed by the one before it
#   ok    chain-verified   the server recomputed 5512 HMACs at export: ok=true broke_at_id=0
#   ok    chain            1204 rows, ids 4311–5515, each linked to the one before it
#   ok    head             signed by kid 70983939215e17c1; the chain had reached row 5531 at export
#   ok    arguments        312 digest(s) named by the rows; 312 carried, each hashing to its digest; 0 the server could not resolve
#   ok    trail            2210 primary-trail rows inside the period, in order …
# VERIFIED: 1204 chain rows (ids 4311 to 5515), 312 arguments, 2210 trail rows; signed by kid 70983939215e17c1
```

Exit status 0 means every check passed. What anchors trust is **`-trust`**: the hex public key
(or the kid) of a signer you archived out of band, typically the `public_key` of `GET
/api/audit/head` when the instance was installed. The lineage proves every later signer was
endorsed by the one before it, so trusting the root covers every rotation since. A head you
archived (`-head head.json`, the body of `GET /api/audit/head`, repeatable) anchors too, and if
its row falls inside the period the pack's row must carry the same HMAC, which proves history
was not rewritten after you archived it. `-previous last-month.json` proves the two packs meet
with no row between them. Without an anchor the verifier refuses (a pack anyone can forge with a
key of their own would otherwise pass); `-allow-unanchored` checks self-consistency only, with
a warning.

What the verifier cannot do: recompute an HMAC (the chain key never leaves the server; the
server's own walk at export is what the pack carries, signed), or vouch for the trail beyond the
signature (the trail is not hash-chained). A pack is evidence against everything except the
signer's key itself: keep the signer's seed in custody (§12), rotate it if exposed, and archive
heads on a schedule. Whitespace may change (a pack pretty-printed to be read still verifies);
any other change to the body, a value re-spelled included, breaks the signature.

**Posture** is the inventory's standing right now, the numbers a review board asks for:

```bash
curl -s -H "X-API-Key: $KEY" $PAM/api/posture
# {"at":"…","agents":{"total":14,"active":11,"suspended":2,"retired":1,"workload_bound":6,"keys_without_expiry":3},
#  "grants":{"live":40,"standing":12,"time_bound":28,"lapsed":1,"standing_share":0.3,"standing_by_environment":{"prod":4,"staging":8}},
#  "reviews":{"open":5,"certified":9,"coverage":0.64,"by_kind":{"grant_standing":{"open":3,"certified":9},…}},
#  "targets_by_kind":{"ssh":9,"postgres":3,"mssql":1,"k8s":1},"targets_disabled":1}
```

`standing` grants have no expiry, `time_bound` ones do; `lapsed` are past their expiry
and reach nothing until the sweep removes them. Review coverage is the certified share of the
access-review findings (§6.10); 1 when there is nothing to review. `targets_disabled` counts the
targets a human has stopped (§10.3); they are counted by kind as well. Every pack carries the
posture at its export, so a pack cut by v0.1.47 or later holds `targets_disabled` and is verified
with a verifier (`pamvmcp`, then `pam-broker`, now `pam-server`) of PAMvMCP's v0.1.47 or later: an older verifier refuses a pack with a field it does not
know, rather than skip it. Console menu 13 shows it and exports a pack for a period; administration
MCP clients read it with `pam___posture` (§9.1).

## 9. Connecting an MCP client

The front door is Streamable HTTP at `/mcp`. The agent authenticates with
`Authorization: Bearer <agent key>`. A Claude Code configuration, for example:

```json
{
  "mcpServers": {
    "pam": {
      "type": "http",
      "url": "https://pam.example.internal:8443/mcp",
      "headers": { "Authorization": "Bearer <agent key>" }
    }
  }
}
```

Or by hand, the way the integration test does it:

```bash
AGENT=<agent key>
# 1. initialize: the response headers carry Mcp-Session-Id
curl -si -XPOST $PAM/mcp -H "Authorization: Bearer $AGENT" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"curl","version":"1"}}}'
SID=<Mcp-Session-Id from the headers>
# 2. list the tools this agent could ever be allowed
curl -s -XPOST $PAM/mcp -H "Authorization: Bearer $AGENT" -H "Mcp-Session-Id: $SID" -H "MCP-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
# 3. call one
curl -s -XPOST $PAM/mcp -H "Authorization: Bearer $AGENT" -H "Mcp-Session-Id: $SID" -H "MCP-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_credentials","arguments":{"target":"web-01"}}}'
```

That is the earlier era, which every revision up to 2025-11-25 speaks. A client of **MCP
2026-07-28** sends no `initialize` and holds no session: every request stands on its own, with
its version and its capabilities in `params._meta` and headers that say what the body says.
The agent broker serves both at the same address, and tells them apart by the request:

```bash
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"curl","version":"1"}}'
H=(-H "Authorization: Bearer $AGENT" -H "MCP-Protocol-Version: 2026-07-28")
# what this server speaks and who it is (no initialize, no session)
curl -s -XPOST $PAM/mcp "${H[@]}" -H "Mcp-Method: server/discover" \
  -d '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{'"$META"'}}'
# call one: Mcp-Name mirrors the tool's name
curl -s -XPOST $PAM/mcp "${H[@]}" -H "Mcp-Method: tools/call" -H "Mcp-Name: list_credentials" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_credentials","arguments":{"target":"web-01"},'"$META"'}}'
```

- **Refusals.** A header that disagrees with the body, or is missing, is `400` with `-32020`.
  That covers `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and an `Mcp-Param-…` that an
  upstream tool's schema asks for with `x-mcp-header`. A version the agent broker does not speak is
  `400` with `-32022`, which lists the versions it does. `_meta` without the version or the
  capabilities is `400` with `-32602`.
- **Methods.** `ping` and the initialized notice are gone from this revision, and like any
  method the agent broker does not serve they are `404` with `-32601`. Every result carries
  `resultType: "complete"` and the server's name and version in
  `_meta.io.modelcontextprotocol/serverInfo`.
- **Runs.** The calls are recorded under a run named from your credential (§8): a token's run
  lasts as long as the token, and a static key's as long as it is used under one client name.
  Policy, the limits, approvals and `collect_result` are the same in both eras.

`tools/list` shows the agent only the tools policy could ever allow it, and the inventory tools
answer only for granted targets. In the earlier era a request without a session is `400`; one
with a session another agent opened, forged or expired is `404` (re-initialize); an unknown
protocol revision is `400`. In either, a disabled or expired key is `401` on the next request,
and an `Origin` header that `PAM_MCP_ALLOWED_ORIGINS` does not list is `403`: agents send none,
and a browser-based client must have its page's origin listed. Session ids are signed, not
stored: any replica accepts a session another replica minted, so no load-balancer affinity is
needed, and a client `DELETE` simply lets the id expire. A `tools/call` returns `{status: executed|denied|
pending_approval|failed, result, reason, rule_id, call_id, resume_token?, next?}`; `denied` and
`failed` set `isError`, `pending_approval` does not, and it carries `next`, a sentence naming
the tool that collects it (§9.2).

A bound agent (§6.3.1) sends its workload token in the same header, `Authorization: Bearer
<token>`, and nothing else differs: the session, the tools, the limits and the trail are the
agent's. For a Kubernetes pod the token is the projected file, re-read before each session so a
rotated token is the one presented.
### 9.1 Your assistant on the agent broker: the read-only administration MCP

Humans have assistants too. With `PAM_ADMIN_MCP=true` the **administration** listener also
serves `POST /admin/mcp`: a Streamable HTTP MCP endpoint for *your* Claude Desktop, Claude Code
or any MCP client, of either era (§9), authenticated with *your* token (the same `X-API-Key` or
`Authorization: Bearer` a REST call uses, behind the same failed-sign-in throttle). It is a
window, not a door: every tool reads what you may read through REST and nothing writes.
There is no approve, no create, no kill, no decision of any kind on this surface; those stay
in the console and the REST API, where a human types them. Off by default; it needs the MCP
front door (`PAM_MCP_ADDR` not `off`); it is never served on the agent listener, however the
two are split, and the Kubernetes NetworkPolicy and the two-listener layout need no change.

```json
{
  "mcpServers": {
    "pamvmcp-admin": {
      "type": "http",
      "url": "https://pam.example.internal:8080/admin/mcp",
      "headers": { "Authorization": "Bearer <your user token>" }
    }
  }
}
```

The token in that configuration **is you acting**: whatever the assistant asks is recorded
under your name (`admin_mcp.tool_call` with the tool, the client the assistant declared and
`executed`, `refused` or `failed`), and it is revoked the way any user token is, by rotating it
(`POST /api/users/{id}/rotate`). The tools you see are the ones your role can use; one outside
it is refused and that refusal is recorded too.

| Tool | Needs | Same as |
|---|---|---|
| `pam___list_targets` | `read_inventory` | `GET /api/targets` |
| `pam___list_grants {target?}` | `read_inventory` | `GET /api/targets/{id}/grants` (all targets when omitted) |
| `pam___killswitch` | `read_inventory` | `GET /api/killswitch` |
| `pam___list_agents` | `manage_agents` | `GET /api/agents` |
| `pam___list_approvals` | `approve` | `GET /api/approvals`: the parked calls *you* may decide |
| `pam___list_runs {limit?}` | `read_audit` | `GET /api/runs` |
| `pam___get_run {session}` | `read_audit` | `GET /api/runs/{session}` |
| `pam___get_result {session, call}` | `read_audit` | `GET /api/runs/{session}/results/{call}` (§8.1; recorded as `run.result_read`, like REST) |
| `pam___audit_tail {limit?}` | `read_audit` | `GET /api/audit` |
| `pam___verify_chain` | `read_audit` | `GET /api/audit/verify` (recorded as `audit.verify`, like REST) |
| `pam___posture` | `read_audit` | `GET /api/posture` (§8.3) |
| `pam___risk {agent?}` | `read_audit` | `GET /api/risk`, `GET /api/agents/{id}/risk` |
| `pam___activity {since?, until?}` | `read_audit` | `GET /api/activity` |
| `pam___lineage {agent, since?, until?}` | `read_audit` | `GET /api/agents/{id}/lineage`, the agent by name (§6.19; recorded as `agent.lineage_read`, like REST) |
| `pam___reviews` | `read_audit` | `GET /api/reviews` |

The agents' `PAM_AGENT_RATE_PER_MIN` applies to you here as well, counted from your own
`admin_mcp.tool_call` rows across every replica; past it a call is refused and
`admin_mcp.rate_limited` is written once a minute. A result over 256 KiB is an error asking you
to narrow the request (`limit`, `target`, `agent`). Sessions work as for agents (§9): the id is
signed and bound to you, so it is `404` in anyone else's hands, and `DELETE /admin/mcp` ends
the run. Nothing on this surface is brokered: no policy is consulted, no chain row is written,
no call is parked. By hand:

```bash
curl -si -XPOST $PAM/admin/mcp -H "X-API-Key: $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"curl","version":"1"}}}'
curl -s -XPOST $PAM/admin/mcp -H "X-API-Key: $TOKEN" -H "Mcp-Session-Id: $SID" -H "MCP-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pam___list_approvals","arguments":{}}}'
```

### 9.2 What a standard client can and cannot do

A standard MCP client (Claude Code, Claude Desktop, an IDE agent) gives its model two things
from a server: the tools it lists and the `instructions` it answers `initialize` with. It sends
`initialize`, `tools/list` and `tools/call`, and has no way to send any other method. So
everything an agent does on the agent broker is a tool, the end of an approval included:

| Tool | Argument | What it does |
|---|---|---|
| `collect_result` | `resume_token` | The outcome of a call of yours that answered `pending_approval`. Until a human has decided it answers `pending_approval` again and the token stays alive; once decided it answers the call's own outcome (`executed` with its result, `denied`, `failed`) **once**, and the token is spent |
| `withdraw_call` | `resume_token` | Cancels a call of yours that is still parked: nothing runs, nobody can approve it any more, and `collect_result` then answers `failed`, withdrawn. The resume token of an approved `request_plan` ends that plan instead, before or after its outcome is collected (§10.5) |

```bash
# the parked call answered {"status":"pending_approval","resume_token":"…","next":"…call collect_result…"}
curl -s -XPOST $PAM/mcp -H "Authorization: Bearer $AGENT" -H "Mcp-Session-Id: $SID" -H "MCP-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"collect_result","arguments":{"resume_token":"<resume_token>"}}}'
```

They are not brokered calls, and that is deliberate:

- **Every agent is listed them**, whatever the policy says, a delegated agent too (§6.11: they
  are nobody's to delegate, and a child collects what it parked whatever subset it was handed).
  No rule can name them (§7), and `POST /api/policy/evaluate` answers `400` for one instead of
  an implicit deny that is not what happens. The authorization is the token: it is bound to
  the agent that parked the call (to the delegation, for a delegated one), so anyone else's
  `collect_result` is refused and spends nothing.
- **The token is recorded nowhere.** A brokered call's arguments go to the chain row and the
  argument store (§8); a resume token is a bearer, so these two never enter that path. What the
  record shows is what it always showed: `broker.tool_call.resumed` when an outcome is delivered
  (with the first 16 hex of the token's hash, `resume_jti:`), `broker.tool_call.withdrawn` when a
  call is cancelled, each under the agent. A poll that finds the call still pending, and a
  refusal, write nothing.
- **Waiting is not a call.** The rate limit and the risk signals count calls, so an agent at
  its limit can still poll for its answer. A delivered outcome counts against the daily budget,
  as it did through the method.
- A refusal (no such token, one already used, another agent's, a wrong argument) is a tool
  result with `isError: true`, `status: failed` and the reason, not a JSON-RPC error, because a
  result is what a client shows its model. `collect_result` sets `isError` as the collected call
  would have: for `denied` and `failed`. `withdraw_call` answers the withdrawn call's outcome
  (`failed`, "withdrawn by the requesting agent") **without** `isError`: the tool did what it
  was asked.
- With `PAM_OAUTH_RESOURCE` set they need `pam:tools` (§6.3.2). While the kill switch is engaged
  they answer `failed` and the token is not spent (§10.1).

What a standard client **cannot** do:

- **Be told.** The agent broker opens no server-initiated stream (`GET /mcp` is `405`), so nothing is
  pushed when a human decides. The model has to call `collect_result` again; the `next` of
  every `pending_approval` answer and the server's instructions say so, and whether it does is
  up to the client.
- **Recover a lost token.** The token exists in the answer to the parked call and nowhere on the
  server, which keeps only its hash. A model that loses that answer (a conversation closed or
  compacted) cannot collect: an approved call still ran and the record shows it, and the sealed
  outcome expires uncollected (§10). The token belongs to the agent, not to the session, so a
  new session of the same agent that still holds it can collect.
- **Send `broker/resume` or `broker/withdraw`.** The two JSON-RPC methods remain, for a client
  written against the agent broker that can send them; they do exactly what the tools do.

### 9.3 A client that speaks Tasks, and one that can open a URL

Two things a client of MCP 2026-07-28 can declare, on each request, that change what the agent broker
answers. A client that declares neither is answered exactly as before.

**A parked call as a task.** A client that declares the Tasks extension
(`io.modelcontextprotocol/tasks`, SEP-2663) in its capabilities:

```json
"_meta": { "io.modelcontextprotocol/clientCapabilities": { "extensions": { "io.modelcontextprotocol/tasks": {} } } }
```

gets a call a rule sends to a human (or a plan, §10.5) as a **task** instead of
`pending_approval`: `resultType: "task"` with a `taskId`, `status: "working"`, `createdAt`,
`lastUpdatedAt`, `ttlMs` (the approval window) and `pollIntervalMs` (5000). Its SDK then polls,
and the model has no tool to learn:

| The client sends | The agent broker answers |
|---|---|
| `tasks/get {taskId}` while the call waits | the task, `working` |
| `tasks/get` once a human approved and the call ran | `completed`, with `result`: what the call would have answered (`content`, `structuredContent`, `isError: false`) |
| `tasks/get` once a human denied it, or the call failed | `completed`, with a `result` whose `isError` is `true` |
| `tasks/cancel {taskId}` | `{}`; the call is withdrawn and nobody can approve it; the task then reads `cancelled` |
| `tasks/update` | `{}`: The agent broker asks nothing through a task, so there is nothing to answer |

What to know:
- **A task is the parked call, and nothing new is kept.** The approvers' queue, the cards, the
  decision links, four-eyes, the window and the record are the ones of §10. The `taskId` is the
  call's resume token (with the two moments a task states): the bearer `collect_result` takes,
  bound to the subject that parked the call. To anyone else it is `-32602 Task not found`.
- **The result is delivered once.** The answer that carries it says `ttlMs: 0`; the next
  `tasks/get` is `Task not found`. The outcome is sealed until then and is not kept after.
- **The decision never travels through the task.** The agent broker never answers `input_required` on a
  task: that would put the question to the requester's own client, whom four-eyes excludes.
- A request that did not declare the extension and calls a task method is told what it needs
  (`400`, `-32021`, naming the extension). A session of an earlier revision has no task
  methods. `collect_result` and `withdraw_call` stay for every client.
- The kill switch, and a stop on the run, hold a task as they hold a collection: `tasks/get`
  answers `working` with the reason, and nothing is delivered or spent.
- Over HTTP the task methods mirror the task's id in `Mcp-Name`, as the extension has it; a
  request that does not is `400` (`-32020`). `server/discover` advertises the extension.

**A missing login as a URL.** On a target that takes each user's own login (§11.1), a call made
for a human who has connected none fails with `no login on <target> for this user`. A client
that declared URL-mode elicitation (`"elicitation": {"url": {}}`) is answered instead with an
input request:

```json
{ "resultType": "input_required",
  "inputRequests": { "connect_login": { "method": "elicitation/create",
    "params": { "mode": "url", "url": "https://pam.example.com/?connect=notes",
                "message": "The agent broker holds no login of yours on notes. …" } } } }
```

The URL is the agent broker's own console (`PAM_PUBLIC_URL`, which must be https) and nothing else: it
names no user, carries no state and opens nothing by itself. There the human signs on as
themselves and connects a login only for an account they have proven by signing in (§5.2,
§11.1), so whoever opens the link connects *their own* account and never somebody else's. When
the client retries the call it is made again from the start: it runs if the login is there,
and asks again if it is not; a human who declines gets the plain failure. The first attempt is
on the record as the failure it was, and the request as `oauth.login_elicited`. Nothing else is
ever elicited, and never an approval.

## 10. Approving a parked call

```mermaid
sequenceDiagram
    participant A as Agent
    participant P as the agent broker
    participant H as Approver (not the agent's owner)
    A->>P: tools/call, and a rule says require_approval
    P->>P: the pending call goes into the hash chain
    P-->>A: pending_approval, a call id and a resume token
    H->>P: approve or deny, from the console, the API or a signed link
    P->>P: policy is asked again, then the decision is recorded
    alt approved
        P->>P: intent to the chain, then the call runs
        A->>P: collect_result with the resume token
        P-->>A: the result
    else denied or expired
        A->>P: collect_result
        P-->>A: refused, with the reason
    end
```

```bash
curl -s -H "X-API-Key: $ALICE" $PAM/api/approvals
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/approvals/<call_id>/approve
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/approvals/<call_id>/deny -d '{"reason":"not now"}'
```

When a rule says `require_approval`, the agent's call is **parked**: nothing runs, the agent
gets `{status: pending_approval, call_id, resume_token, expires_at, next}`, and the call appears in
the queue above for the humans who may decide it (the rule's `approvers`, and administrators). Who may decide:

- someone in one of the rule's `approvers` (matched against the roles and groups they hold,
  not their username), or an `admin`, who may decide any rule;
- **never the agent's owner**, whatever their role. The accountable human and the approving
  human are two people, always.
- **never the person the call was made for**, when the session has one (§6.3.4): the queue
  shows them as `user`, the approval card and the page a decision link opens as *For user*, no
  decision link is minted for them,
  and their approve or deny is `403`, recorded `reason:four-eyes` like an owner's. That person
  is whoever has the `sub` as their username or is bound to it (§5.1); when someone is bound,
  the queue adds `user_account` and the card and the page read *For user: <sub> (the agent broker user
  <name>)*, so an approver looking at an opaque id sees whose call it is.

At decision time the agent is checked again: a key disabled, expired or deleted since the call
parked is refused with `409` and the call is dropped. Then **policy is asked again**, of the
agent as the registry now describes it (its kind, environment and purpose, how it authenticates):
a rule changed while the call waited to deny it, or to want approvers you are not one of, wins
over your approval. The call is then `denied` (recorded after your `approval.granted`), nothing
runs, and the agent collects the reason. So is a call to an upstream tool that was re-pinned
while it waited (`the tool changed since this call was asked`): your approval was for the tool
as it was, and the call never reaches the upstream. On approve, the agent broker runs the call itself,
right then, with the just-in-time credential; the approver's response carries the status and
the agent's name, never the result. On deny, the `reason` you give is what the agent reads.

The agent may cancel what it asked for with the `withdraw_call` tool (`{"resume_token": …}`; no
approver needed; the call leaves the queue and its outcome reads "withdrawn"), and collects
with the `collect_result` tool (`{"resume_token": …}`, §9.2). A client that can send its own
JSON-RPC methods may use `broker/withdraw {"token": …}` and `broker/resume {"token": …}`
instead: the same two operations. Either way:

- while the call is parked it answers `pending_approval` and the token stays alive, so the
  agent may poll; in the moment between a human's decision and the result being stored it still
  answers `pending_approval` with "decided; executing";
- once decided, the first spend returns the outcome and kills the token; a second spend, or a
  spend by any other agent, is an error;
- after `expires_at` (the deployment's `PAM_APPROVAL_TTL_MIN`, narrowed by the rule's
  `ttl_seconds`) an undecided call is swept and the token dies; a call decided late still leaves
  `PAM_APPROVAL_GRACE_MIN` to collect. One agent may hold at most 32 parked calls.

Every decision lands in the audit trail under the human's name, with `reason:` on refusals
(`not-an-approver`, `four-eyes`, `agent-invalid`, `four-eyes-unchecked`). The last one is a
decision the agent broker would not take because it could not read who the call was made for (the
database did not answer): it is `503`, **nothing is decided and the call is still waiting**;
try again. While that lasts the queue answers `500` and a card goes out without decision
links, for the same reason: nobody is offered a call that may be their own.

Parked calls and decided outcomes live in the database, not in one server's memory: with several
replicas the agent may park on one, a human may decide from another, and the agent may collect
from a third. If two humans decide the same call at once, exactly one wins; the other sees "no
such pending approval". A stored outcome is sealed by the vault until it is collected.

### 10.1 Stopping everything: the kill switch

```bash
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/killswitch -d '{"engaged":true,"reason":"incident 42"}'
curl -s -H "X-API-Key: $ALICE" $PAM/api/killswitch
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/killswitch -d '{"engaged":false,"reason":"contained"}'
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/agents/<id>/kill -d '{"reason":"exfil attempt"}'
```

When an incident is under way there are three stops, all for approvers and administrators (never
auditors), all demanding a reason that goes on the record: everything (the kill switch), one
agent (a kill), both below, and one target (§10.3).

- **The kill switch** is one cluster-wide stop. While it is engaged, every agent `tools/call` on
  every replica is answered `denied: kill switch engaged: <reason>` before its arguments are
  stored or policy consulted (the chain records each as `broker.tool_call.stopped`, so the record
  shows every call that hit it, and an operator stop never counts as the agent's risk, rate or
  denials); `collect_result` and `withdraw_call` (and the methods `broker/resume` and
  `broker/withdraw`) answer `failed` **without spending the token**;
  approvals answer `409` and the call stays parked; `initialize` and `tools/list` keep working, so
  agents fail legibly rather than mysteriously. The state is one row in the database that each
  replica re-reads at most once a second, so a stop thrown anywhere holds everywhere within a
  second; a replica that cannot read it refuses calls. Releasing is a second, audited act
  (`killswitch.released`), and nothing parked was lost: the agent collects where it left off.
  Engaging twice, or releasing what is not engaged, is `409`. The console shows the state on
  menu 8 and on every screen while it holds.
- **Killing one agent** (`POST /api/agents/{id}/kill`) suspends its key at once on every replica
  (its next request is `401`), withdraws its parked calls so no human can approve work for it,
  and audits `agent.killed` with the reason and how many calls were withdrawn. It is the same
  suspension `disable` applies, so an administrator may `enable` the agent again once the
  incident is understood; it then collects its withdrawn calls as `failed: killed`. A retired
  agent cannot be killed (`409`): there is nothing left to stop.

Both raise an alert (`killswitch.engaged`, `killswitch.released`, `agent.killed`). If the audit
trail is down, the kill switch is not changed (`503`), because a stop nobody can later account for
is as bad as one that silently failed. If the store is lost too, so that the old state cannot be
put back either, the `503` says that the switch may now stand as asked with no record of it: read
`GET /api/killswitch`.

The same holds wherever a change is undone because the trail cannot record it (a target's stop,
a binding, an unbinding): an undo that fails is said, with where to look, and never answered as
"not changed".

### 10.2 Deciding from chat: cards and decision links

Approvers live in Slack and Teams, not in a green screen. Two settings bring the queue to them.

**Cards.** `PAM_ALERT_FORMAT=slack` turns every alert into a Block Kit message for a Slack
incoming webhook; `teams` into an Adaptive Card for a Teams *Workflows* webhook ("post to a
channel when a webhook request is received"). A parked call's card shows the agent, its owner and
actor chain, the tool, the rule and its reason, the expiry and the arguments (compact, scrubbed by
the redaction patterns, at most 300 characters). Arguments come from the agent, so they are never
markup: Slack receives them as plain text and Teams with every markdown character escaped, so an
argument cannot become a link, a mention or a heading. `json` (the default) keeps the payload you
already parse. The `X-PAMvMCP-Signature` header signs whatever body is sent.

**Decision links.** With `PAM_APPROVAL_LINKS=true` the card carries one button per human who may
decide: someone the rule's `approvers` names by role or group, who holds `approve` and
owns no agent in the call. The owner never gets one (four-eyes), nor does an administrator the rule
does not name (they keep the console), nor an auditor. At most 25 per call; the rest use the
console. Each button is a link built on `PAM_PUBLIC_URL`:

```
https://pam.example.com/api/approvals/<call>/decide?t=pal1.<nonce>.<signature>
```

Opening it shows the call and a form, and **decides nothing**, so a chat client's link preview
cannot approve anything. The human types a reason (required to deny: it is what the agent reads)
and presses Approve or Deny. Then the agent broker checks, at that moment, everything the console checks:

| Check | When it fails |
|---|---|
| the link verifies against this call, was minted here, is unused and unexpired | `404` "this decision link is not valid" (the same answer whatever the reason) |
| the call is still waiting | `404`, same page |
| the kill switch is released | `409`; the link is **not** spent, use it again once the stop is lifted |
| The agent broker can say who the call was made for (§5.1) | `503`; the link is **not** spent and the call stays parked, use it again in a moment. If the store fails only after the link was spent, the `503` says so: decide in the console |
| the link's human still exists and their role may approve | `403`; the link is spent |
| that human is still in one of the rule's groups and owns no agent in the call | `403`; the link is spent, the call stays parked for someone else |
| the agent is still valid | `409`; the call is dropped, as in the console |

A link works **once**: the first POST spends it, whatever the answer, on whichever replica takes
it, and the call's other links die with the decision. The decision is recorded exactly as a
console decision under the human's name (`broker.approval.granted` / `.denied`, the chain row
naming the decider and the reason) with `via:link reason:"…"` added. Minting is recorded as
`approval.links_issued` (under `system`, naming the humans, never a link); a link the trail cannot
record is deleted before the card goes out. A bad link is recorded as `approval.link_refused`
(at most once a minute per address) and counts against the address like a wrong key.

A relay or a script can drive the same link with JSON: `GET` with `Accept: application/json`
returns the call, and

```bash
curl -s -XPOST "$LINK" -H 'Content-Type: application/json' -d '{"decision":"deny","reason":"not in the freeze"}'
```

decides.

**The trust boundary, plainly.** A decision link is a credential: whoever holds bob's link decides
as bob, once, until the call's window (`PAM_APPROVAL_TTL_MIN`, narrowed by the rule) closes. So:

- Post cards to a **private channel whose members are the approvers the rule names**, or, better,
  keep `PAM_ALERT_FORMAT=json` and let a small relay send each entry of `approval.approvers`
  (`{user, url}`) to that human as a direct message. Anyone who can read the card can press any
  button on it.
- `PAM_PUBLIC_URL` must be `https` (plain `http` is accepted only for `localhost`); the token is
  in the query string, so keep it out of proxy access logs.
- Keep `PAM_APPROVAL_TTL_MIN` short: a forwarded link dies with the call.
- Links never carry anyone's API key, never reach the agent, and are stored only as a SHA-256.

### 10.3 Stopping one target

```bash
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/targets/<id>/disable -d '{"reason":"upstream compromised"}'
curl -s -H "X-API-Key: $ALICE" $PAM/api/targets          # disabled_at, disabled_by, disabled_reason
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/targets/<id>/enable -d '{"reason":"rotated and re-checked"}'
```

The kill switch stops every agent and a kill stops one. When the trouble is one system (an
upstream MCP server that changed hands, a database mid-incident, a host being rebuilt) you want
that one target gone for every agent and everything else running. Deleting it would do that and
lose its credentials, its grants and its pinned tools. **Disabling keeps all of them and makes
the target absent.** Approvers and administrators may; a reason is required to disable (at most
256 characters) and recorded on enable too; disabling a disabled target, or enabling one that is
not, is `409`.

While a target is disabled:

- **It is in no agent's listing.** `list_targets` omits it, and the tools of a disabled `mcp`
  target leave `tools/list`.
- **Every tool that names it answers what an agent with no grant on it is answered**:
  `failed: agent not authorized for target`, for `ssh_exec`, `db_query`, `http_call`, the
  `k8s_*` tools, `winrm_exec`, `list_credentials` and the upstream's own tools alike.
  `request_access` cannot open it (`target not available`, as for a name that does not exist),
  `release_access` cannot hand a grant on it back, and `delegate` cannot hand on its upstream
  tools. An agent is not told the target was stopped, and an agent that never held a grant
  learns nothing it did not know.
- **A call parked for it is refused when it would run.** Approving it is still a decision
  (`200`): the call is claimed, does not execute, and you read why in the answer
  (`failed: target <name> is disabled: <reason>`); the agent collects the same refusal every
  other call gets. Enable the target first if the call should run.
- **It holds on every replica at its next call.** The state is on the target's row and every
  call reads it; there is nothing to wait for and nothing cached.
- **Nothing else changes.** Credentials, grants and pins stay; a time-bound grant still expires
  on its own; an administrator can still rotate its password (§6.14) and re-pin an upstream
  (§11), which is often what the stop is for. A call already executing when the stop lands
  finishes: the stop is for the next one.

The record tells the truth the agent is not told. A call the stop refused is
`broker.tool_call.stopped` in the chain and the trail, under the agent, with
`reason:"target <name> is disabled: <reason>"`; a call by an agent that held no grant stays the
`failed` it always was. So a stop is **nobody's risk signal**: `stopped` rows are not counted by
the risk score (§6.9), as the kill switch's are not. The two acts are `target.disabled` and
`target.enabled` under the human (the second names who had disabled it and when), each raises
an alert, and as with the kill switch a stop or a release the trail cannot record is undone and
answered `503` (or, if the undo fails too, answered that the target may stand as asked, with no
record of it).

Enabling puts the target back exactly as it was: the same grants reach it with the same
credentials, and an upstream's tools are listed again with no re-pin. Console: menu 1 shows the
state of every target and `9=Disable/Enable` asks for the reason; the posture report counts
disabled targets (§8.3).

### 10.4 Stopping one run

```bash
curl -s -XPOST -H "X-API-Key: $ALICE" $PAM/api/runs/<run>/stop -d '{"reason":"reading the shadow file"}'
# {"run":"…","agent":"bot","stopped_by":"alice","reason":"…","parked_withdrawn":1,"delegations_revoked":1}
```

The kill switch stops everything, a kill one agent, a target stop one target. When it is one
conversation an agent is having that goes wrong, **stop that run**. `<run>` is what
`GET /api/runs` lists (§8): a session id, or a modern run's `run.…`. Approvers and
administrators may; a reason is required (at most 500 characters); a run that never made a call
is `404`, a run stopped already `409`. From then on:

- **Its calls are refused**, before anything else is done: `denied: run stopped: stopped by
  <human>: <reason>`. The record says `broker.tool_call.stopped`, and like every operator's stop
  it is **nobody's risk signal**.
- **Its parked calls are withdrawn**, and what it was owed collects nothing: `collect_result`
  answers `failed: run stopped: …` and the resume token is left unspent, so an auditor can still
  see what was decided.
- **The delegations minted in it are revoked**, with every delegation below them, and their
  parked calls withdrawn: a sub-agent the run started stops with it.
- It holds on every replica at its next call; a call already executing finishes.

A session ends with the stop and the agent may open another, as after any session; to stop the
agent, kill it (§10.1). A modern run (§9) is its credential's: a token's run stays stopped as
long as the token lives, and a static key's until it goes 30 minutes without a call. The same
key under another client name is another run. The stop is `run.stopped` under the human, and is
alerted. `GET /api/runs` lists each stopped run with its `stopped` (who, why, when). A stop the
trail cannot record is taken back (`503`).

### 10.5 Approving a plan, not each call

A task of ten changes is ten approvals, and a human approving the tenth is not reading it. The
agent can instead state its plan, the exact calls and why, and a human approves it once:

```json
{"name": "request_plan", "arguments": {
  "purpose": "rolling restart of the web tier after the nginx patch",
  "minutes": 30,
  "steps": [
    {"tool": "ssh_exec", "args": {"target": "prd-web-01", "command": "systemctl restart nginx"}},
    {"tool": "ssh_exec", "args": {"target": "prd-web-02", "command": "systemctl restart nginx"}},
    {"tool": "list_targets", "args": {}}]}}
```

A rule must name `request_plan` (implicit deny, as for any tool); `effect: allow` lets every
agent ask and leaves the steps to decide:

```yaml
  - id: plans
    tool: request_plan
    effect: allow
```

**Judged at once.** Each step is judged as its call would be: a reserved tool, another plan, an
unknown tool, a tool outside a delegated subset, arguments its tool refuses, or a step policy
denies refuses the whole plan (`denied`, naming the step). A step policy allows needs nobody; a
plan of only such steps keeps nothing and answers that each call may be made as it is. At most
20 steps and 120 minutes.

**One approval.** The steps that need a human are parked as one call, decided by a group every
one of their rules accepts. With no group in common the plan is refused; ask for two plans. The
queue (`plan`: `purpose`, `minutes`, every step with `needs_approval`), the card and the page a
decision link opens show every step and which of them your approval covers. Four-eyes holds as
for a call: not the agent's owner, not the person the plan is made for. Beside every parked call,
plan or not, the queue shows `agent_purpose`, the purpose an administrator registered for the
agent. The plan's `purpose` is the agent's own words, and the card quotes it as such: judge the
steps, not the story.

**Running it.** Once approved, the plan is open for its `minutes`. A call policy would park runs
at once, under your name, if all of these hold:
- the same agent makes it, in the same run (session, or modern run);
- its tool and canonical arguments equal a step your approval covered;
- the rule that matches it is the one that did, naming the same approvers;
- the step is unspent.

Each step runs once. Its rows say `plan:"<plan call>#<step>"` beside `approver:`. Anything else
(a changed argument, a second time, another run, another agent) waits for a human as always: a
plan never widens what policy allows. Policy is asked again for each step, so a rule changed
since to deny it or to name other approvers stops it, and a step whose upstream tool was
re-pinned since waits for a human again. An agent waiting for your decision keeps its run alive
by polling `collect_result`, so a plan approved late is still its run's.

**Ending it.** A plan ends:
- with its window;
- with its run (§10.4);
- when the agent hands `withdraw_call` the plan's resume token: while the plan waits, that
  withdraws it like any call; once approved, before or after `collect_result`, it closes the
  window. That is `broker.plan.ended` on the chain and the trail, with the count of steps not
  run.

Plans never approved, or past their window, are swept a day after they were asked for.

### 10.6 Asking an approver on their authenticator

An identity provider that offers **OpenID Client-Initiated Backchannel Authentication** (CIBA)
can ask a named human to authenticate on their own device, without that human starting
anything. Declare it on the issuer and a parked call is also put to the humans who may decide
it, each on their phone:

```yaml
issuers:
  - issuer: https://login.example.com
    jwks_url: https://login.example.com/.well-known/jwks.json
    audience: pamvmcp
    delegation: user
    signin:
      client_id: pamvmcp-console
      client_secret_file: /run/secrets/pamvmcp-signin   # required: a provider asks nobody for a client it cannot authenticate
      backchannel:
        hint: sub              # or iss_sub: {"format":"iss_sub","iss":…,"sub":…} as login_hint
        expiry_seconds: 300    # the longest one question is asked to stay open (default 300)
```

At the provider, the sign-in client must be allowed the CIBA grant in the **poll** delivery
mode. Nothing else is configured: there is no environment variable and no inbound endpoint.

**Who is asked.** Exactly who a decision link would go to (§10.2): a human the rule names, who
may approve, who owns no agent in the call and is not the person it was made for. Of those,
only one who has **proven** a subject at that issuer by signing in (§5.2). The subject they
proved is the hint the provider is given, never anything the session carried; an
administrator's statement of a subject is not enough. At most five humans are asked about one
call. `GET /api/approvals` shows them as `asked`.

**What the human sees.** Their authenticator shows the provider's prompt with the binding
message `PAMv2:<first 8 of the call id>:<agent>:<tool>`. It does not show the arguments: read
them on the card or in the queue, where the same call id is. Authenticating **is the approval**:
the call runs at once, under their name, as from the console.

**What decides, and what does not.**

| On the device | The agent broker |
|---|---|
| The human authenticates | The ID token must be the provider's, for this client and this request, and name the subject that human proved. Then every gate of §10 is asked again and the call is decided through the same path as the console: `broker.approval.granted … via:backchannel issuer:"…"` under their name |
| Somebody else's account answers, or the token does not verify | Nothing is decided: `approval.backchannel_refused`, alerted; the call still waits |
| The human refuses, or lets it lapse | That question ends (`approval.backchannel_ended reason:"declined"`); the **call is not denied** and still waits in the queue. Providers do not tell a refusal from a lapse, and a denial needs a reason the agent can read: deny in the console |
| The provider will not ask (`unknown_user_id`, `invalid_binding_message`, …) | `approval.backchannel_ended reason:"provider:<code>"` |
| The call was decided, withdrawn or expired meanwhile | Its questions are dropped; an authentication completed after that is never read |

What to know:
- **One question at a time.** An approver's authenticator holds one question from the agent broker,
  whatever an agent parks; the next call's is asked when that one is over. An agent cannot
  flood a phone until somebody taps yes.
- A question is never asked to outlive its call, and is polled no oftener than the provider
  allows (its `interval`, five seconds by default, more after a `slow_down`).
- While the **kill switch** is engaged nobody is asked and no answer is redeemed; an answer
  given meanwhile is read once it is released.
- A **plan** (§10.5) is never asked this way: its steps are read in the queue.
- If the approver stops being eligible while the question waits (removed from the group, became
  the person the call is for, the binding removed or no longer proven, the user deleted, the
  issuer no longer declares `backchannel`), the question ends and its answer is not redeemed.
- Every question is on the trail (`approval.backchannel_asked`, with the approver, the issuer
  and when it expires) before its answer can count: one the trail cannot record is withdrawn.
- The provider learns the call id's first characters, the agent's name and the tool's name,
  from the binding message. It learns no argument.

## 11. Fronting an upstream MCP server

Many privileged capabilities already arrive as MCP servers: a database server, a cloud
provider's server, an internal tools server. Each wants a credential your agent should not
hold. Register it as a target and let the agent broker hold the credential:

```bash
# 1. the upstream, by URL (https:// unless PAM_UPSTREAM_ALLOW_HTTP=true)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets \
  -d '{"name":"billing-db","kind":"mcp","url":"https://billing-mcp.internal/mcp"}'
# 2. its credential: a bearer, or any other header (one per upstream)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/credentials -d '{"kind":"bearer","secret":"…"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/credentials -d '{"kind":"header","header_name":"X-Api-Key","secret":"…"}'
#    …or an OAuth client-credentials registration (secretless: the MCP server only ever sees
#    a short-lived token the agent broker mints per call; the client secret goes to token_url alone)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/credentials -d '{"kind":"oauth_client","token_url":"https://idp.internal/oauth/token","client_id":"pamvmcp-gw","scope":"mcp:tools","secret":"…"}'
#    …or, for a server that takes none of these and wants a user's login: §11.1
# 3. PIN its tools: the agent broker connects, lists them, stores name + description + schema + hash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/pin
curl -s -H "X-API-Key: $KEY" $PAM/api/targets/<id>/tools
# 4. grant the agent, and write policy per tool
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/grants -d '{"agent":"finance-analyst"}'
```

Each pinned tool becomes `<target>__<tool>` (`billing-db__query`). Granted agents whose policy
could allow it see it in `tools/list` with the upstream's own description and input schema;
the agent broker enforces that schema before policy runs (an undeclared, missing or mistyped argument is
refused), then forwards the arguments to the upstream with the credential injected. The agent
gets the upstream's answer, including the upstream's own `is_error`, and never the credential.

What happens on every such call, after the checks any call passes (§1):

```mermaid
sequenceDiagram
    participant A as Agent
    participant P as the agent broker
    participant U as Upstream MCP server
    A->>P: tools/call billing-db__query
    P->>P: open the vaulted credential, or mint a token from it
    P->>U: tools/list, with the credential
    U-->>P: its tools as they are now
    alt the tool no longer matches what was pinned
        P->>P: hide the tool, alert, record upstream.tools_drifted
        P-->>A: refused: an administrator must re-pin
    else it matches
        P->>U: tools/call query
        U-->>P: the result
        P->>P: scrub the credential from the result, record upstream.call
        P-->>A: the result
    end
```

**Secretless upstreams (`oauth_client`).** With an `oauth_client` credential the static secret
never reaches the MCP server. Inside each call the agent broker presents it to `token_url` (HTTP Basic
client authentication, `grant_type=client_credentials`, plus `scope` when set) and injects the
access token it gets back as the bearer. The token is cached on the replica until `expires_in`
minus 30 seconds (five minutes when the endpoint sends no `expires_in`; not at all when the
token lives less than that skew), so a run of calls costs one mint; it is forgotten when the
credential or its target is deleted; and when the upstream answers 401 the call is retried once
with a fresh token (`upstream.token_refreshed` in the trail). A token the endpoint will not
issue fails the call before the upstream is reached (`failed: upstream token could not be
minted …`, audited `upstream.token_failed` under the agent); the reason names the endpoint's
`error` code, never the secret. `token_url` follows the upstream URL's rule: `https://`, or
`http://` only under `PAM_UPSTREAM_ALLOW_HTTP`, verified against `PAM_UPSTREAM_CA` when set;
`client_id` is required, `scope` optional, and both are listed as metadata; the secret never is.
The token endpoint must issue a `bearer` token type; anything else is refused and not cached.

**An `oauth_client` with a key, not a secret**. Where the authorization server takes
`private_key_jwt`, the client can hold no secret at all: The agent broker signs a one-minute, single-use
assertion with the client key it keeps in custody (§11.1) and presents that. Register a client
at the server with the key set the agent broker publishes, `<PAM_PUBLIC_URL>/oauth/jwks.json`, as its
`jwks_uri` (ES256), then:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/credentials \
  -d '{"kind":"oauth_client","token_url":"https://idp.internal/oauth/token","client_id":"pamvmcp-gw",
       "auth":"private_key_jwt","issuer":"https://idp.internal","scope":"mcp:tools"}'
```

`issuer` is the authorization server's issuer identifier, which every assertion is addressed
to; the agent broker does not guess it from the token URL. No `secret` is given (one is refused), the
vault holds none for the row, and a listing shows `client_auth: private_key_jwt`. Everything
else is as above: the cache, the retry on 401, the trail. Rotating the client key
(`POST /api/oauth/client-key/rotate`) needs nothing at the server, which reads the key set.

**Pinning is the rug-pull defence.** A tool description is text your model reads and obeys.
Before every forwarded call the agent broker re-reads the upstream's tool list and compares the tool to
its pin; if the name, description or schema changed, the call is refused, the tool vanishes
from listings, and `upstream.tools_drifted` lands in the audit trail. Read what changed, and if
you accept it, re-pin (step 3). Nothing is brokered through a tool you have not approved.

Pins live in the database and every replica follows them: a pin, a re-pin or a drift on one
replica is what all of them serve at their next request, and a deleted target's tools disappear
everywhere with it.

**Either era of the protocol.** An upstream may speak MCP 2026-07-28, with no
`initialize` and no session, or an earlier revision. You register it the same way.
- **Finding out.** The first time the agent broker reaches an upstream it asks `server/discover` in the
  modern revision. An earlier server answers with a plain 400 or a method it does not know, and
  the agent broker falls back to `initialize`. The answer is remembered per upstream address (path
  included), and an upstream that changes era is followed on its next call.
- **What a modern upstream gets.** The mirrored headers it requires, `Mcp-Param-…` included for
  the arguments its schema marks with `x-mcp-header`. Your agents must send those headers too
  when they speak the modern revision to the agent broker.
- **What is left out.** A modern upstream's tool whose `x-mcp-header` annotations break the
  revision's rules is left out of its list, so it cannot be pinned (or, already pinned, it
  drifts).
- **What fails.** A result that asks the agent for input fails the call: The agent broker gives none.
- Long tool lists are read page by page, up to 64 pages.

Upstream tools whose names do not fit `^[A-Za-z0-9_-]{1,64}$` (or whose composite name would
exceed 64 characters), and tools whose input schema uses constructs the agent broker cannot check
(`$ref`, `oneOf`, `anyOf`, `allOf`, `not`, `if`, `patternProperties`, `items` written as an array), are skipped at pin time,
counted in the response and audited as `upstream.tool_skipped`: an argument that nothing
validated never reaches an upstream.

### 11.1 An upstream that needs a login: `oauth_login`

Most hosted MCP servers, and many APIs, issue no bearer you could vault: they want an OAuth
login, a human consenting in a browser. The agent broker then becomes **the server's OAuth client**.
It needs `PAM_PUBLIC_URL` (§3), because the authorization server has to send the browser back
somewhere: `<PAM_PUBLIC_URL>/api/oauth/callback`, on the administration listener.

```bash
# 1. the target, as in §11 (an http target works the same, with http_call; §6.12)
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets -d '{"name":"notes","kind":"mcp","url":"https://notes.example.com/mcp"}'
# 2. start a login from the console, in the browser you will consent in: menu 1, 6=OAuth login.
#    By hand it is this call, but its answer sets a cookie the consent needs (below):
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/oauth/start
# {"authorization_url":"https://auth.example.com/authorize?…","expires_at":"…","credential_id":7,
#  "authorization_server":"https://auth.example.com","token_endpoint":"https://auth.example.com/token",
#  "client_id":"https://pam.example.com/oauth/client.json","registration":"metadata","registered":false,
#  "redirect_uri":"https://pam.example.com/api/oauth/callback"}
# 3. in that same browser, sign in to the upstream and consent.
#    The browser lands on the agent broker: "Connected: notes".
# 4. pin and grant as in §11.
```

**The consent completes only in the browser that started the login**. The start's
answer sets a cookie, `pamvmcp_login_…` (one per login, named after its state, so several logins started in one browser each complete), on the browser that asked: `HttpOnly`, `SameSite=Lax`,
scoped to `/api/oauth/callback`, `Secure` when `PAM_PUBLIC_URL` is https, ten minutes. The
callback needs it as well as the `state`. A consent URL passed to someone else connects nothing,
whoever's account they consent with; the attempt spends the login and is recorded
(`oauth.login_failed stage:browser`). So start a login from the console, in the browser you will
consent in, reached at the `PAM_PUBLIC_URL` address: a start made with curl cannot be completed
in a browser.

What the agent broker does at step 2, in order: it asks the target without a credential and reads, from
its `401`, where the resource's metadata is (RFC 9728; or tries the well-known path); checks
that the document is about *this* target; reads the authorization server's own metadata (RFC
8414, or OpenID Connect discovery) and checks it is that server's; refuses a server that does
not offer PKCE `S256`; becomes its client in the order MCP 2026-07-28 prescribes (below); and
builds an authorization-code request with PKCE, naming the target as the `resource` (RFC 8707).

**None of those fetches goes inside your network on the upstream's word**. The
metadata URL the `401` names, the authorization server the resource names, and the token,
registration and revocation endpoints that server names are all places the agent broker is *told* to
fetch, from inside your network, by a server that may be hostile or compromised. Each host is
resolved first, and an address that is not public is refused before a connection is attempted:
loopback, a private range, the link-local range where cloud metadata lives (`169.254.169.254`),
unique-local, carrier-grade NAT, the reserved ranges (the IPv6 ones too: site-local, local-use
NAT64, IPv4-compatible, Teredo), and an IPv4 address dressed as IPv6. A
name that resolves to a public address *and* a private one is refused whole. The connection is
then made to the address that was checked, so a name that answers differently a moment later
changes nothing. What you vouch for is reached:
- the target's own host, which you registered;
- an address on the same private network as the target (the same RFC 1918 block, the same
  unique-local /48, loopback with loopback): an upstream that lives inside usually has its
  authorization server beside it. Link-local and reserved addresses are never reached this way;
- a host you list in `PAM_OAUTH_PRIVATE_HOSTS` (§3).

A refused start is `502` and says which host, what it resolved to, and how to allow it; nothing
was sent there. The token endpoint is checked when the login starts and again, pinned, at every
exchange, refresh and revocation. Through an egress proxy (`HTTPS_PROXY`) the host is still
resolved and checked, but the proxy makes the connection and resolves the name itself. This
guard is for URLs a server named: a target's own URL, an `oauth_client`'s `token_url` and an
issuer's `jwks_url` are yours and are not held to it.

**The consent is asked over https.** The authorization endpoint is where your browser is sent:
it must be `https`, whatever `PAM_UPSTREAM_ALLOW_HTTP` says (plain `http` only on a loopback
host, for a development server). **Read `authorization_server` in the answer before you consent**: the
upstream chose it, and it is who you are about to sign in to. If the resource lists several,
the start is `502` naming them, and you choose with `{"authorization_server": …}`. `scope`
defaults to what the resource says it wants.

**How the agent broker becomes the server's client**, in this order; the start's answer and
the `oauth.login_started` row say which (`registration`, `registered:<how>`):

1. **A client you name** (`manual`): `{"client_id": …, "client_secret": …}` for one you
   registered by hand (no secret = a public client).
2. **The client a start made again keeps** (`kept`): the one the login it replaces had, but only
   when the server is the same issuer at the same token endpoint. A client is never presented to
   another server: a resource that moves to another authorization server, even one sharing a
   host and endpoints, gets a new client.
3. **The agent broker's Client ID Metadata Document** (`metadata`), where the server says
   `client_id_metadata_document_supported` and takes `private_key_jwt` with ES256. Then:
   - the agent broker's `client_id` is the URL of a document it publishes at
     `<PAM_PUBLIC_URL>/oauth/client.json`: its name, its one redirect URI (the login callback),
     and the key set at `<PAM_PUBLIC_URL>/oauth/jwks.json`.
   - At the token endpoint the agent broker authenticates with a JWT it signs for that server alone
     (RFC 10070: the server's issuer as the audience, typed `client-authentication+jwt`, good for
     a minute, used once).
   - **The login holds no client secret at all.** The server must be able to fetch the document,
     so `PAM_PUBLIC_URL` must be https and reachable from it.
4. **Dynamic registration** (`dcr`), which MCP 2026-07-28 deprecates and keeps as the fallback:
   The agent broker registers as a web application (RFC 7591).

A server that cannot reach your public address would refuse the document: ask for registration
with `{"registration": "dcr"}`. `{"registration": "metadata"}` insists on the document and is
`409` where the server or the address cannot have it.

**The signing key** is the agent broker's own (ES256), made on first use and kept under custody: sealed
by the vault into key material, like the audit chain's keys, the same on every replica. An
administrator rotates it with `POST /api/oauth/client-key/rotate`, which answers the new key's
`kid` and the one it replaces. The new key signs from then on; the one before stays published
beside it, so a server that cached the key set a moment earlier is not left behind. The next
rotation drops it. Recorded as `oauth.client_key_rotated from:<kid> to:<kid>`.

**Which server answered** (RFC 9207). The callback compares the response's `iss` with
the authorization server the login was started with, exactly, character for character, before
it reads anything else the response says, its `error` included:
- an `iss` that is another server's is refused;
- a missing one is refused where the server said in its metadata that it always sends one
  (`authorization_response_iss_parameter_supported`);
- otherwise a missing one is accepted.

A mix-up (one server's code sent to a login started with another) therefore connects nothing.
Its code reaches no token endpoint, and an `error` it carries is neither shown nor acted on
(`oauth.login_failed stage:issuer`). A login pending across the upgrade has no server recorded
and cannot complete: start it again.

**When the upstream says the login lacks a scope**. An upstream may refuse a call
because the token has too few scopes: 403 with a `Bearer error="insufficient_scope"` challenge
naming the scopes it needs. The agent broker cannot ask the human for more, because they are not in the
call. So:
- the scopes are recorded on the login (`scope_challenge`);
- the call fails, telling the agent who must connect again (an administrator, or the user for
  a per-user login);
- `oauth.scope_challenged` is recorded and alerted (an `http_call` gets the 403 as the API sent
  it, with `scope_challenge` and a `note`, never the challenge itself).

The next start of that login is a **step-up**. It asks for the union of what the login had and
what it lacked, and replaces the old login, which is revoked at its server
(`credential.delete … via:step-up`); the `oauth.login_started` row says `step_up_of:<id>`, and which scopes the login
had and which this start adds (`scope_had:`, `scope_added:`); the `oauth.login_completed` row
then says what the consent actually granted beyond the old login (`scope_added:`), by the
server's own word. Until
the new consent completes, calls made for that login have none. A login with no challenge is
still not started over while it is connected (`409`).

What rests where:

- The **refresh token** in the vault, under the credential's own binding, like every other
  secret; a registered client's secret beside it. Nothing of the login is stored unsealed.
- The **access token** in memory, per replica, until just before it expires. Each call gets one
  minted from the refresh token, naming the resource; when the upstream stops honouring it the
  call is retried once with a fresh one (`upstream.token_refreshed`).
- A server that **rotates refresh tokens** has the next one swapped into the vault at once
  (`oauth.token_rotated`, the credential's `rotated_at`). One refresh runs at a time for a
  login, across all replicas, each reading what the last left: two replicas never present the
  same refresh token, which a strict server answers by ending the consent.
- The **agent sees neither token**. Both are scrubbed from whatever the upstream sends back,
  an upstream that echoes its request included, and from every error.

Until the consent completes the credential is listed without `connected_at` and opens nothing
(a call or a pin answers that the login has not been completed). Starting again replaces a
pending login, and keeps the client that login was registered with (one registration at the
server however many times a login is started again); a pending login nobody completes is removed a couple of minutes after its ten
(`oauth.login_expired`). The link in step 2 works **once**: the `state` it carries is signed,
kept only as a hash, and spent by the first callback; a second, a forged or an expired one is
the same `404` and counts like a failed sign-in. A code obtained for one login cannot complete
another. If the consent is refused, or the server issues no refresh token (ask for a scope
that grants offline access), nothing is connected and `oauth.login_failed` says why.

**Ending it.** `DELETE /api/credentials/<id>` revokes the refresh token at the authorization
server (RFC 7009, where it has a revocation endpoint) and then deletes it here; the row records
`revoked_at_server:true`, `false` or `none`, and the deletion never waits on the server.
Deleting the target does the same for every login it holds, and so do a revoked `credential_old`
finding (§6.10) and the server's own console and API. If the account's owner ends the
consent at the upstream instead, the next refresh fails, the agent is told the login is no
longer valid, and `upstream.token_failed` is recorded: delete the credential and start again.

**Each user's own login.** Create the target with `"user_login": true` and it takes no shared
connection: each person behind a session (§6.3.4) connects their own. That is the
person's own act. An administrator starts none for them: `oauth/start` on such a target is `409`,
and its `user` and `issuer` fields are retired (`400`). The person first proves which account at
the identity provider is theirs (§5.2). Then, signed on to the console with their own key, they
connect: menu 15, *Work with My Logins*, `1=Connect`, which is this call:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets -d '{"name":"notes","kind":"mcp","url":"https://notes.example.com/mcp","user_login":true}'   # the administrator
curl -s -XPOST -H "X-API-Key: $MYKEY" $PAM/api/me/logins -d '{"target":"notes"}'    # the person, from their browser
curl -s -XDELETE -H "X-API-Key: $MYKEY" $PAM/api/me/logins/<id>                     # the person ends their own
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/<id>/pin -d '{"user":"00u7f3a9-dana"}'   # whose connection lists the tools
```

The login is for the account the person proved: its `sub` and issuer, never one they type. With
several proven accounts they choose one (`"issuer"`, `"subject"`), and an account they have not
proven, or one only stated by an administrator, is `409`. It completes only in their browser, and
only if that account is still proven theirs when the consent comes back
(`oauth.login_failed stage:proof` otherwise). A connected login is listed in their `GET /api/me`
(`logins`). They end it with `DELETE /api/me/logins/<id>`, which revokes it at its server as an
administrator's deletion does (`credential.delete … via:me`); another person's login, or none,
is the same `404`. The client is registered as for a shared login (dynamic registration, or the
`client_id` and `client_secret` the person passes for an upstream that registers no clients
itself). The other optional fields are `scope` and `authorization_server`.

A person is that `sub` *at one issuer*: the same `sub` at another provider is someone else and
never rides this connection. A call is served with the connection of the human it is made for,
and with nobody else's: a delegated child acts through its root session's user's. A call made
for someone who has no login is `failed: no login on notes for this user …`, naming where they
connect one; a call made for nobody (a key agent, or the agent's own token) is refused outright.
Such a target holds nothing but logins, and a session's `list_credentials` shows its own and no
one else's. The pin still names whose connection lists the tools (`"user"`, and `"issuer"` while
several issuers are declared `delegation: user`).

A login connected before the agent broker kept the issuer (before v0.1.52) names none. It keeps serving
while exactly one issuer is declared `delegation: user`; once a second is declared it serves
nobody, since it cannot be told whose it was. Delete it and have that person connect again.

A login pending when the agent broker was upgraded to v0.1.54 holds no browser and cannot complete:
start it again.

Console: menu 1, `6=OAuth login` starts the shared login of a target (asking for an optional
client) and sends this browser to the consent; on a per-user target it points to menu 15. Menu
15, *Work with My Logins*, lists the per-user targets with your login on each (`connected`,
`PENDING`, or none) and the account it is for: `1=Connect`, `4=Disconnect`. The credentials
screen shows each login as `PENDING` or `connected`, and for whom.

## 12. Operations

- **Its own schema, and sharing the server's database.** Every agent broker table lives in the
  schema `broker` (or the one `PAM_DATABASE_SCHEMA` names). A database written before PAMv2's
  Phase 3 has them in the default schema until the first start moves them, rows and migration
  history with them, in one transaction; the database role needs the right to create a schema,
  which a database's owner has. Pointed at the server's database, both programs run against one
  database, one backup and one connection string, and keep separate tables, keys and migration
  histories until Phase 3 merges them. Key material and settings are the first tables they share: the agent broker's keys under
  custody live in the server's `key_material`, so the two use one KEK and either program's
  rotation re-seals both programs' keys, and its runtime state (the kill switch, idle and risk
  stamps) in the server's `settings`, which the server does not read as configuration. Moving an existing database in is one `pg_dump
  --schema=broker` into `pg_restore` (`deploy/UPGRADING.md` in the repository). A query that
  reads these tables directly names the schema (`broker.audit_events`).
- **Backups.** The database and `PAM_MASTER_KEY` are backed up **separately**; a dump without
  the key yields ciphertext only. Losing the key loses every credential.
- **The bootstrap key is bootstrap only.** With `PAM_API_KEY_MODE=bootstrap` (the default
  since v0.1.28) `PAM_API_KEY` works only until the first `admin` user exists; within five
  seconds of that it is an opaque `401` on every replica and `auth.bootstrap_refused` lands in
  the trail (once a minute at most). Mint an `admin` user first thing, switch your tooling to
  its token, and treat `PAM_API_KEY` as the one-time bootstrap it is. Upgrading from an earlier
  version: if anything still drives the API with the bootstrap key after an administrator was
  created, it stops working at the upgrade; the one-line escape is `PAM_API_KEY_MODE=always`,
  the right fix is a user token.
- **The vault's key: converting and rotating.** `pam-server -rewrap` runs in the server's
  environment while the server is stopped (Kubernetes: a one-off Job, or `kubectl exec` into a
  replica with the extra variables). It does two jobs:

  ```bash
  # Once, after upgrading past PAMv2's Phase 2: the v1: tokens sealed before it become v2:,
  # under the KEK in use.
  pam-server -rewrap
  # converted: 17 rewrapped: 0 kept: 0

  # A rotation: every token moves to the new KEK, any provider to any provider.
  PAM_NEW_MASTER_KEY=$(pam-server -genkey) pam-server -rewrap
  # converted: 0 rewrapped: 17 kept: 0
  ```

  Every credential, the keys under custody and every stored outcome are re-sealed in one
  transaction; a token that opens under neither KEK aborts the run with nothing changed, and a
  `v2:` token already under the new KEK is kept, so an interrupted run is simply run again.
  After a rotation, point `PAM_KEK_*` and `PAM_MASTER_KEY` at the new KEK and start the server:
  it checks at start that every token opens and refuses with `vault: N tokens do not open under
  the configured KEK` otherwise. Back up the new key before you drop the old one. Moving the
  root key to Vault Transit or AWS KMS is the same rotation, with `PAM_NEW_KEK_PROVIDER` and its
  `PAM_NEW_KEK_*` settings. Until PAMv2's Phase 2 the variables were the other way round
  (`PAM_MASTER_KEY` the new key, `PAM_MASTER_KEY_OLD` the current one); a run with
  `PAM_MASTER_KEY_OLD` set is refused now.
- **Rotating the head signer.** `POST /api/audit/signer/rotate` (§8); nothing restarts and the
  other replicas follow within a second.
- **Containing an agent.** `POST /api/agents/{id}/kill {reason}` (approvers and administrators)
  stops it at once on every replica and withdraws its parked calls (§10.1);
  `POST /api/agents/{id}/disable` suspends it without touching its queue (its next call is 401);
  `POST /api/killswitch` stops every agent at once. Delete its grants to narrow it instead. Offboarding a human: delete their user and
  disable the agents they own. Decommissioning an agent for good: `POST /api/agents/{id}/retire`
  (§6.3) kills the key everywhere, drops its grants, withdraws its parked calls and keeps the
  name taken; hand an agent to a new accountable human with `POST /api/agents/{id}/owner`.
- **Reading logs.** One `request` line per HTTP call with method, path, status and latency; no
  bodies, no headers.
- **Bounding an agent.** `PAM_AGENT_RATE_PER_MIN` (on by default) stops a runaway loop within a minute;
  `PAM_AGENT_BUDGET_PER_DAY` answers the question an operator actually asks, "how much may this
  agent do in total today". Both refuse with a reason the agent reads and audit under the
  agent's name.
- **Hearing about it.** Set `PAM_ALERT_WEBHOOK_URL` to a chat or paging webhook. You get a JSON
  `{type, actor, detail, time}` for every parked call, denial, blocked command, drifted upstream
  tool, rate/budget refusal and result that had secrets removed (§6.7), delivered in the
  background and never blocking the action. `PAM_ALERT_FORMAT=slack|teams` sends cards instead,
  and `PAM_APPROVAL_LINKS` lets approvers decide from them (§10.2).

## 13. Troubleshooting

| Symptom | Cause |
|---|---|
| Startup error naming `PAM_POLICY_FILE` | The MCP front door is on and no policy is set. Set it, or `PAM_MCP_ADDR=off` |
| `401` on every call | Wrong key, or the user was deleted |
| `siem.export_failed` in the trail, `lag` growing in `/api/siem/status` | The SIEM refused or did not answer: `last_error` says which (`answered 401`: the token file holds a token the collector does not accept; `answered 3xx`: the URL redirects, which is never followed, so point it at the final address; a TLS error: set `PAM_SIEM_CA`). Rows are kept and sent once it recovers |
| `leader` empty in `/api/siem/status` with the export on | No replica holds the lease right now (one just stopped, or every replica fails to reach the database); it is taken on the next turn. `last_error` on the replica that answered names a database problem |
| Duplicate records in the SIEM | Expected after a lost acknowledgement or a leader change: delivery is at-least-once. Deduplicate on `metadata.uid` (the trail row id) |
| `401` with the bootstrap `PAM_API_KEY` after it worked | An `admin` user exists and `PAM_API_KEY_MODE` is `bootstrap` (the default): use that user's token, or set `PAM_API_KEY_MODE=always` on purpose (§12) |
| Startup error `vault: N tokens do not open under the configured KEK` | The store holds envelopes sealed under another KEK, or `v1:` tokens whose `PAM_MASTER_KEY` is not set: configure the KEK they are sealed under, then finish the rotation or the conversion with `pam-broker -rewrap` (§12) |
| `403 forbidden: requires manage_targets` | Your role lacks it; the denial is in the audit trail |
| `400 owner must be an existing user` | Create the human first (§5); agents must have an accountable owner |
| `400 unknown agent` on a grant | Grants name existing agents only |
| Startup error `kubernetes discovery: PAM_K8S_ISSUER … is not an issuer in PAM_AGENT_ISSUERS_FILE` | Add the cluster's service-account issuer to the issuers file (§6.3.1), or fix the spelling: it must equal the tokens' `iss` exactly |
| Startup error `kubernetes discovery: in-cluster CA (is automountServiceAccountToken off?)` | The Deployment does not mount a service-account token: set `serviceAccountName: pam-server` and `automountServiceAccountToken: true` (§6.3.3) |
| `GET /api/discovery/k8s` → `502 kubernetes API: … 403 Forbidden` | The service account may not list pods: apply `deploy/k8s/agent-broker-discovery-rbac.example.yaml`, or a RoleBinding in each scanned namespace |
| `register` → `409 no workload labelled pamvmcp.io/agent runs under service account …` | Discovery registers only a service account a labelled pod runs under right now: check the label on the pod template and that the pod is scheduled |
| `ssh_exec` → `failed: command blocked by the deny list` | A pattern in `PAM_COMMAND_DENY_FILE` matched; see `command.blocked` in the audit trail |
| `ssh_exec` → `failed: ssh auth failed` | The vaulted credential is wrong for that host, or the host key did not match the pin |
| `db_query` → `failed: ephemeral role not created: … permission denied to grant role` | The administrative login lacks `ADMIN OPTION` on the template, or `CREATEROLE` (§6.13) |
| `db.role_drop_failed` in the trail | A role minted for a call could not be dropped; it expires with its `VALID UNTIL`, remove it by hand (§6.13) |
| `409 a … credential does not rotate on the target` | Only `password` credentials on ssh and postgres targets rotate (§6.14) |
| `409 a rotation of this credential is already in progress` | Another rotation holds it (on any replica); retry when it has finished, or after its lease lapses |
| rotate → `502 … chpasswd exited 1` (`stage:change`, `state:unchanged`) | The account cannot run the command non-interactively: run it as root or set `PAM_ROTATE_SSH_COMMAND` (e.g. `sudo -n chpasswd`) with a sudoers rule (§6.14) |
| rotate → `502 the new password did not log in` (`stage:verify`) | The target took the change but refuses the new password (PAM policy, a `CONNECTION LIMIT 1` role); the old one was put back unless `state` says `unknown` |
| rotate → `state:unknown` | Neither password logs in through the agent broker: reset the account by hand and vault the result (§6.14) |
| `ssh_exec` → `failed: target has several credentials` | Pass `username` to pick the account |
| `http_call` → `failed: request blocked: not in the target's allow list` | The method and path are well formed but no allow entry names them; see `http.blocked` in the audit trail. Widen the list on purpose (recreate the target) or have the agent ask for what is listed (§6.12) |
| `http_call` → `failed: http request refused: path …` | The path is not a plain absolute path (`..`, `//`, an encoded slash, `@`, a `?` in the path, …); refused before policy (§6.12) |
| `http_call` → `failed: … must be written in canonical form: …` | The path or query is spelled differently from what would be sent (lower-case hex, an escape that is not needed, unsorted keys); resend the form the message names (§6.12) |
| `400 an http target needs at least one allow entry` | Create the target with `allow`; an http target that allows nothing is refused |
| `k8s_get` / `k8s_logs` / `k8s_rollout_restart` → `failed: namespace … is outside this agent's grant` | The grant on that k8s target does not name the namespace (see `k8s.blocked` in the trail); add it to a new grant on purpose, or have the agent use `request_access` with `namespace` (§6.15) |
| `GET /api/audit/export` → `413 the period holds more than 50000 … rows` | Export the period in shorter pieces whose `to` and `from` meet; the verifier's `-previous` proves the pieces join (§8.3) |
| `GET /api/audit/export` → `409 the signer changed while exporting; retry` | Another administrator rotated the head signer during the export; ask again |
| `-verify-export` → `FAIL  trust  nothing anchors this pack` | Pass `-trust` with the public key (or kid) you archived from `GET /api/audit/head`, or `-head` with an archived head; `-allow-unanchored` checks self-consistency only (§8.3) |
| `-verify-export` → `FAIL  signature  … the pack was altered` | The body changed after it was signed: a value edited or re-spelled (a tool that rewrites `\u003c` as `<`, or numbers, changes the bytes). Verify the file as it was downloaded; whitespace alone does not matter |
| `-verify-export` → `FAIL  chain  row N does not link to row M` | A row between them is missing from the pack: the pack is not the period's whole record |
| `db_query` on mssql → `failed: db plan: … SHOWPLAN permission denied … GRANT SHOWPLAN …` | The read-only user (for `read_only`) or the login's user (for `read_write`) lacks `SHOWPLAN` in the target database: `GRANT SHOWPLAN TO <user>` (§6.17) |
| `db_query` on mssql → `failed: db plan: … The UPDATE permission was denied …` (or `… permission denied in database …`) | SQL Server compiles a statement only for a user who may run it. In `read_only` that user is the read-only user, so a write is refused here, before anything runs; in `read_write` the login's user lacks the permission. Nothing ran (§6.17) |
| `db_query` on mssql → `failed: db setup: … Cannot execute as the database principal …` | The credential's `template` names no user in the target's database, or the login lacks `GRANT IMPERSONATE ON USER::<reader>` (§6.17) |
| `db_query` on mssql → `failed: db auth failed: … server does not support encryption` | The server offers no TLS. Give it a certificate (or let it use its self-signed fallback with `PAM_MSSQL_TLS=require`); the agent broker never sends a login in the clear |
| `db_query` on mssql → `failed: db auth failed: … x509: …` | The server's certificate does not chain to the target's `ca` or does not name `host`; give the issuing CA's PEM and the name the certificate carries, or, for a self-signed fallback, `PAM_MSSQL_TLS=require` |
| `db_query` on mssql → `failed: db_query runs exactly one statement; the server's parse found 2` | The batch holds two statements, separated or not; send one per call |
| `POST /api/approvals/<id>/approve` → 503 `…its outcome could not be stored…` | The decision was recorded and the call ran (or was denied), but the store refused the sealed copy the agent collects, three times. The trail row carries `outcome:unstored`. Read what happened in `GET /api/runs/<session>` and tell the agent's owner: the agent's token answers `decided; executing` until it expires |
| `winrm_exec` → `failed: command blocked: … makes what runs differ from what is written` | The command uses a construct the agent broker refuses on Windows (`^` outside quotes, `%VAR:...%`, `cmd /v`, `-EncodedCommand`, a backtick, a control character); write it plainly, quoting where cmd needs quotes (§6.16) |
| `winrm_exec` → `failed: target …: winrm: the host refused the credential (401)` | The vaulted password no longer logs in, Basic authentication is off on the host (`Set-Item WSMan:\localhost\Service\Auth\Basic $true`), or the account is a domain account (Basic takes local accounts only) |
| `winrm_exec` → `failed: target …: winrm: Create: x509: …` | The listener's certificate does not chain to the target's `ca` or does not name the host in `url`; give the issuing CA's PEM, or use the name the certificate carries |
| A `k8s_*` call → `failed: target …: k8s: API server answered 403 Forbidden: …` | The service account's RBAC does not allow it in that namespace; give it the role from `deploy/k8s/agent-broker-target-rbac.example.yaml` there. `401 Unauthorized` is a token the cluster no longer honours (expired or deleted): mint a new one and replace the credential |
| `k8s_get` → `failed: … response body over the bound` | The object or page is larger than `PAM_K8S_TOOL_MAX_BYTES`: narrow it (`label_selector`, a smaller `limit`, one `name`) or raise the bound |
| `ssh_exec` → `failed: ssh auth failed` with an `ssh_ca` credential | The host does not trust the authority (`TrustedUserCAKeys`), the principal is not accepted for that account (`AuthorizedPrincipalsFile`), the host's clock is more than 30 s behind or past the validity, or the agent broker connects from outside `PAM_SSH_CERT_SOURCE` (§6.5.1) |
| `ssh_exec` → `failed: credential inconsistent` | The `ssh_ca` row's `public_key` no longer matches the authority it holds; delete it and create it again |
| `400 an ssh_ca credential must be …` | The secret is not an unencrypted ed25519, ECDSA or RSA (2048+) private key: drop the passphrase (`ssh-keygen -p -N ''`) or generate a new one |
| A result contains `[REDACTED:…]` and `redactions` > 0 | The target or upstream printed the opened credential or a secret-shaped value and the broker removed it (§6.7); `broker.result.redacted` in the audit trail names the call. Fix what prints the secret |
| Startup error naming `PAM_REDACT_FILE` | The file is missing, has an invalid pattern, or adds no pattern at all |
| `409` on create | Duplicate name (targets, agents, users) or duplicate grant |
| `503 audit unavailable` | The store refused the audit row; the create was rolled back |
| `403 the agent's owner may not approve its own call, nor may the user it was made for` | Four-eyes: you own the agent, or the call was made in a session for you (§6.3.4): your username is the token's `sub`, or you are bound to it (§5.1); ask another approver |
| An approver can approve the call they asked for through a shared agent | Their token's `sub` is an id, not their username, and nobody bound them to it: `POST /api/users/{id}/subjects` (§5.1), or have them prove it and require the proof (`signin: {approvers: proven}`, §5.2) |
| `403 this call was made for a user of an issuer whose calls are decided only by a human who has proven who they are there` | The issuer declares `approvers: proven` and you have proven no subject at it: console menu 14, *Prove Sign-in* (§5.2). An administrator's binding is not a proof |
| *This login was started in another browser, so nothing was connected* | The consent completes only in the browser that started the login (§11.1): start it from the console in the browser you consent in, at the `PAM_PUBLIC_URL` address; a start made with curl cannot be completed in a browser |
| `409 this target takes each user's own login` on `oauth/start` | Since v0.1.54 each person connects their own (§11.1): menu 15, or `POST /api/me/logins` with their own key, after proving their account (§5.2) |
| `409 you have proven no account …` / `… no account with that issuer and subject` on `/api/me/logins` | Prove your sign-in first (§5.2); an administrator's binding is not a proof. With several proven accounts, name the issuer and subject of the one the login is for |
| *The account this login was for is no longer proven as yours* | Your proof was removed while you consented: prove your sign-in again and start the login again |
| *This sign-in was started in another browser* | The sign-in completes only in the browser that started it: start it from the console in the browser you sign in with, reached at the `PAM_PUBLIC_URL` address (a cookie set for `localhost` is not sent to `pam.example.com`) |
| *That account at the identity provider is already proven by user …* | Another human has proven that subject; a proof does not take a proven binding. If it is wrong, an administrator removes that binding (§5.1) and you prove yours |
| `502 the identity provider could not be used` on *Prove Sign-in* | The issuer's `/.well-known/openid-configuration` could not be read, is for another issuer, names no usable endpoints (https, or http on loopback), or offers neither the code flow nor PKCE S256 where it lists them; a public client needs S256 listed. The message says which |
| The server does not start: `issuer … declares signin, which needs PAM_PUBLIC_URL` | Set `PAM_PUBLIC_URL` to the administration listener's address (§5.2) |
| `409 issuer is not one declared delegation: user` on `/api/users/{id}/subjects` | The `issuer` must equal, character for character, an entry of `PAM_AGENT_ISSUERS_FILE` that says `delegation: user` (a trailing `/` is a different issuer); with `PAM_MCP_ADDR=off` there is none |
| `409 that subject of that issuer is already bound to user …` | One subject names one human: unbind it there first, or check which person the id really is |
| `503 the user this call was made for could not be resolved` on approve or deny | The database did not answer the lookup of who the session's user is. Nothing was decided; the call is still in the queue. Try again |
| A token from a `delegation: user` issuer is `401` | It names no client (`client_id`, `azp` or `act.sub`), its `client_id` and `azp` disagree, no agent is bound to that client, its `sub` is over 255 bytes or holds a control character, or the usual: audience, expiry, signature (§6.3.4). The server log says which |
| `400 … bind the agent with identity.client` / `identity needs a subject` | The issuer's `delegation` decides what an agent is bound by: a client under `delegation: user`, a subject otherwise (§6.3.4) |
| A rule on `caller.user` never matches | The agent authenticated with a key, a workload token or its client's own token, so nobody is behind the session; or the token's `sub` is not the string the rule names: the row's `user:` shows what it was |
| `404 unknown session` after signing in as someone else | A session belongs to the agent and the person together (§6.3.4): initialize again |
| `403 Origin not allowed` on `/mcp` or `/admin/mcp` | The request carried an `Origin` header that `PAM_MCP_ALLOWED_ORIGINS` does not list: a browser-based MCP client. List its page's origin (`https://host[:port]`), or use a client that is not a browser (§9) |
| `502` starting a login: `netguard: … a private (or loopback, link-local) address and a server named it: refused` | The upstream, its resource metadata or its authorization server named a URL inside your network (§11.1). If that host is yours, an authorization server on a private network for instance, list it in `PAM_OAUTH_PRIVATE_HOSTS` and restart. If it is not, the upstream is misconfigured or hostile: nothing was sent to the address, and the refusal is in the trail (`oauth.login_failed stage:discovery`) |
| An agent registered with `dpop`, or presenting a token with `cnf.jkt`, gets `401` | Proof of possession (§6.3.6). The trail says which check failed (`auth.dpop_refused`, one row a minute per agent) and so does the server log. The usual causes: the credential sent as `Bearer` and not `DPoP`; `htu` is not the URL the agent broker knows itself by (set `PAM_OAUTH_RESOURCE` behind a proxy); the client's clock is more than 30 seconds ahead or the proof older than 60; `ath` computed over something other than the exact credential; a proof reused for a second request |
| A call is `denied` with `the budget of rule … is spent`, or parked with `the run has read untrusted content`, or denied with `a rule reads the record of earlier calls, and it could not be read` | Policy across calls (§7.2). A budget: wait for the window to end (the reason says when), or raise it in the policy file. A tainted run: a human of the `taint:` section decides, or the agent starts a new run. An unreadable record: the audit chain could not be read, which refuses the call a rule with `after` would have judged; check the database |
| `400` with `-32020` (`Header mismatch`) | A client of MCP 2026-07-28 sent a `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` or `Mcp-Param-…` header that is missing or says something else than the body (§9) |
| `404` with `-32601` for `ping` | A client of MCP 2026-07-28 sent a method that revision removed; it is served only inside an `initialize` session |
| `denied: run stopped: stopped by <human>: <reason>` | A human stopped this run (§10.4). Open another session; the agent itself is not stopped |
| A person's or a workload's token is refused right after an identity provider event | A Shared Signal revoked the subject's sessions or disabled its account (§6.3.5). A token issued after a revocation works; a disabled account works again after `account-enabled` |
| The provider's push to `/api/signals` gets `400` | Read the `err`: `invalid_key` (signed by a key the issuer does not publish, not typed `secevent+jwt`, or issued more than 24 hours ago), `invalid_issuer` (the issuer declares no `signals:`), `invalid_audience` (the stream's audience is not `PAM_PUBLIC_URL` or the declared one) |
| A login's consent page says "This answer did not come from the authorization server the login was started with" | The callback named another issuer than the server the login was started with, or none where that server promised one (RFC 9207): a mix-up, or a proxy that dropped `iss`. Nothing was connected; start again (§11.1) |
| The authorization server refuses the agent broker's client at consent (`invalid_client`, an unknown client) with `registration: metadata` | It could not fetch `<PAM_PUBLIC_URL>/oauth/client.json`: the address is not https or not reachable from it. Start with `{"registration": "dcr"}` (§11.1) |
| A call fails with `needs scope "…", which its login was not granted` | The upstream answered `insufficient_scope`. Start the login again: it is a step-up asking for the missing scopes (§11.1) |
| An upstream call fails with `upstream asked for input` | A modern upstream answered `input_required`; the gateway gives no input, so the call fails (§11) |
| `409` on approve | The agent was disabled or expired after it parked; the call was dropped |
| `denied: kill switch engaged: …` on every call | An approver or administrator engaged the emergency stop (§10.1); release it from menu 8 or `POST /api/killswitch {"engaged": false, "reason": …}` |
| `409 kill switch engaged` on approve | Decisions are refused while the stop holds; the call stays parked and can be decided after the release |
| A decision link says "this decision link is not valid" | It was used (by you or another click), the call was decided, withdrawn or expired, or the link was altered; decide in the console (§10.2) |
| A decision link answers `403` | The human it was minted for was deleted, lost the approve role, or left the rule's groups since it was sent; the link is spent and the call waits for someone else (§10.2) |
| Startup error naming `PAM_PUBLIC_URL` | `PAM_APPROVAL_LINKS` is on without it, it is not `https://` (plain `http` only on `localhost`), or it carries a user, query or fragment. It may be set with links off: OAuth logins use it too (§11.1) |
| `409 PAM_PUBLIC_URL is not set` on `/oauth/start` | A login needs the address the authorization server sends the browser back to (§11.1) |
| `409 the MCP front door is off` on `/oauth/start` | `PAM_MCP_ADDR=off`: there is no agent to reach an upstream, so no login is started |
| `502 the target's authorization server could not be found` | The target did not answer `401` with `resource_metadata`, and has no `/.well-known/oauth-protected-resource`; or the document is about another resource, lists several servers (choose one), names a server without metadata or without PKCE `S256`, or one of the URLs is plaintext `http://` without `PAM_UPSTREAM_ALLOW_HTTP`. The message says which |
| `502 registration at the authorization server failed` | The server has no dynamic registration, or refused it: register the agent broker there by hand with the `redirect_uri` the start answers, and pass `client_id` (and `client_secret`) |
| The browser lands on "this login link is not valid" | The link was used already, its ten minutes passed, the login was started again, or the credential was deleted meanwhile: start the login again (§11.1) |
| The browser lands on "issued no refresh token" | The server granted an access token only; ask for a scope that grants offline access (`scope` on the start) |
| `failed: … the login on <target> is no longer valid at its authorization server` | The consent was revoked at the upstream, or the refresh token expired there: delete the credential and connect again |
| `failed: no login on <target> for this user …` / `… made for no user` | The target was created with `user_login`: that person has no login (they connect their own: menu 15, `POST /api/me/logins`), their login is under another issuer with the same `sub`, a login from before v0.1.52 no longer serves because several user issuers are declared, or the session has no person behind it (§6.3.4) |
| `400 several issuers are declared delegation: user` on `/pin` | Name the issuer the user signs in at: `{"user": …, "issuer": …}` |
| `collect_result` → `failed: invalid, expired or already-used resume_token` (`broker/resume` → invalid token) | Spent already (an outcome is delivered once), expired, or you are not the agent that parked it |
| `withdraw_call` → `failed: no parked call or open plan of yours matches that resume_token` | The call was decided, withdrawn or swept before you cancelled, the plan already ended or expired, or it is another agent's; `collect_result` fetches a decided call's outcome |
| The model never fetches an approved call's result | A standard client is not told when a human decides (§9.2): the model must call `collect_result` again with the `resume_token` it was given; if it lost the token, the call ran and the record has it, and the result is gone |
| Startup or reload error `tool "collect_result" is reserved` | A rule names `collect_result` or `withdraw_call`; no rule decides them (§7): delete it |
| `502 upstream discovery failed` on pin | The upstream refused or is unreachable: check the URL, the credential, TLS (`PAM_UPSTREAM_CA`) |
| `<target>__<tool>` → `failed: … changed since it was pinned` | The upstream altered the tool; review and re-pin |
| An agent that had a grant gets `failed: agent not authorized for target`, or an upstream's tools are gone from its `tools/list` | The grant expired or was revoked, **or the target is disabled** (§10.3): `GET /api/targets` shows `disabled_at`, and the call's row is `broker.tool_call.stopped` with the reason |
| An approved call answers `failed: target … is disabled: …` | The target was disabled while the call was parked (§10.3); the call is spent. Enable the target and have the agent ask again |
| `409 target is already disabled` / `target is not disabled` | Someone got there first, or the target is already in the state you asked for |
| `-verify-export` refuses a pack with `unknown field "targets_disabled"` | The pack was cut by PAMvMCP's v0.1.47 or later; verify it with `pam-server` (§8.3) |
| `400 plaintext http:// upstream refused` | Use `https://`, or `PAM_UPSTREAM_ALLOW_HTTP=true` in a lab |

## Change log

| Date | Change |
|---|---|
| 2026-12-26 | PAMv2's Phase 37: with `PAM_DELETED_KEEP_DAYS`, a target or credential deleted here (§6.2) is kept and restored on the server's console, menu 54. |
| 2026-12-26 | *Ending it*: an OAuth login deleted by an access review, or by the server's own console or API, ends at its authorization server too (finding GA). |
| 2026-12-24 | §8.2: the syslog stream dials again when the receiver closed the connection between batches (finding FS). |
| 2026-12-23 | PAMv2's Phase 36: §6.19, an agent's lineage read in one place, and a person's agents; `pam___lineage` (§9.1); option 10 on menus 2 and 16 (§4.1); the privilege class of §6.18 counts every way the server admits an agent. |
| 2026-12-14 | v0.3.1 fixes: the door completes a TLS handshake again, and `PAM_MCP_ADDR` has the same TLS; an X.509-SVID in `PAM_CLIENT_CERT_HEADER` is taken only from the proxies `PAM_CLIENT_CERT_PROXIES` names. |
| 2026-12-13 | PAMv2's Phase 20: the credentials the agents' door opens are in the server's escrow export; this program's own sealed state is not. |
| 2026-12-13 | PAMv2's Phase 19: an X.509-SVID at the door (`spiffe: {x509: true}`, `proof:mtls`, `caller.proof: mtls`, `caller.identity_kind: x509`), `PAM_CLIENT_CERT_HEADER`; a person's certificate sign-in holds at this console at every request. |
| 2026-12-17 | PAMv2's Phase 34: `db_query` on a `mysql` target with an `ephemeral_role` credential makes an account per call with its template, records it in the server's `mysql_accounts` and the trail first, checks the template's grants, and drops it (`db.account.*`); the agents' inventory never lists a provisioner; MariaDB 11.4 run in CI. |
| 2026-12-16 | The review of 2026-12-16: `db_query`'s MySQL `read_only` runs only a statement that reads, in a read-only session (DDL had committed past a read-only transaction); `PAM_DB_SSLMODE` verify modes hold for MySQL; in `pam-server` a change of a person's groups goes through the server's way. |
| 2026-12-16 | PAMv2's Phase 29: `db_query` on a `mysql` target: one statement, read only inside the server's read-only transaction unless a rule allows `read_write`, the server's files (`INTO OUTFILE`, `LOAD DATA`, `LOAD_FILE`) refused; a `mysql` target (host, port 3306, database, optional CA) takes a password credential. |
| 2026-12-16 | PAMv2's Phase 28: `pam___findings` also answers `ssh_key_findings`, the standing SSH keys the server's latest scans found; no tool scans a target (the server's admin guide, *Standing SSH keys*). |
| 2026-12-16 | PAMv2's Phase 26: a rotation the agent broker makes is told to the server's rotation subscribers, as `agent-broker`; an agent cannot subscribe and is told nothing (the server's admin guide, *Rotation notices*). |
| 2026-12-15 | PAMv2's Phase 23: §5, a person's groups change after they are created (`PUT /api/users/{id}/groups`, `9=Groups`); a role's name is refused as a group, at creation too; a provider's SCIM groups can say who approves. |
| 2026-12-13 | PAMv2's Phase 16: a rule's `approvers:` is read in one spelling (lower-case, no surrounding spaces), as a person's groups are. |
| 2026-12-13 | PAMv2's Phase 15: `-carry-chain-key`, before a database moves beside a server's. |
| 2026-12-13 | PAMv2's Phase 14: `PAM_API_KEY_MODE` is read by the server too, one setting for both halves' doors. |
| 2026-12-10 | The audit of Phases 8 to 13: §6.9, an agent's score leaves volume out; §6.3, a person named in policy is read in one spelling; `agent.first_use` is 6 points. |
| 2026-12-10 | PAMv2's Phase 13: §6.9, an agent is scored by the one engine; `PAM_RISK_SUSPEND_AT` on its scale. |
| 2026-12-10 | PAMv2's Phase 11: agent keys begin `pama_`; `PAM_AGENT_KEY_MAX_DAYS`; menu 17, my API tokens. |
| 2026-12-10 | PAMv2's Phase 8: `PAM_ALERT_WEBHOOK_SECRET` signs the server's alert webhook too. |
| 2026-12-07 | PAMv2's Phase 7, step 4: one binary. The agent broker runs in `pam-server` alone: §2 installs and runs it there, its flags are `pam-server`'s, its console and API are under `/agents/`, and its Kubernetes examples are the server's. |
| 2026-12-07 | PAMv2's Phase 7, step 1: `pam-server` runs `-checkpolicy`, `-merge-people` and `-rewrap` too. |
| 2026-12-07 | PAMv2 Phase 5, step 5c: in pam-server the inventory is the server's; pam-broker alone refuses a moved database. |
| 2026-12-07 | PAMv2 Phase 5, step 4: in pam-server, `list_targets` names the server's granted targets; the server's own broker's agent keys join this program's. |
| 2026-12-07 | PAMv2 Phase 5, step 3: in pam-server, `ssh_exec` and `winrm_exec` reach the server's granted targets. |
| 2026-12-07 | PAMv2 Phase 5, step 2: `pam-server` runs this program in its own process. |
| 2026-12-07 | PAMv2 Phase 5, step 1: this program's packages are `internal/agents/` (the paths in this document follow). |
| 2026-12-07 | PAMv2 Phase 4, step 5: a sign-in to the server names who is behind a subject, and counts as proven. |
| 2026-12-07 | PAMv2 Phase 4, step 4: the server's console opens this one signed on as you. |
| 2026-12-07 | PAMv2 Phase 4, step 3: people are the server's table; `-merge-people`; `approvers:` admits roles and groups; `PAM_USER_TOKEN_TTL_HOURS`; an agent stops with its owner. |
| 2026-12-07 | PAMv2 Phase 4, step 2: `PAM_DEVICE_HEADER`; a person's IP allowlist and device hold here as in the server. |
| 2026-12-07 | Phase 3, step 4: the runtime state lives in the server's `settings`. |
| 2026-12-07 | The SIEM export: a turn a replica's own shutdown cuts short is no longer recorded or alerted as `siem.export_failed`. |
| 2026-12-07 | Phase 3, step 3: the keys under custody live in the server's `key_material`; one KEK in a shared database. |
| 2026-12-07 | Phase 3, step 2: every table in the schema `broker`; a database written before moves there on the first start. |
| 2026-12-07 | Phase 3, step 1: `PAM_DATABASE_SCHEMA`, and sharing the server's database (§12). |
| 2026-12-07 | Phase 2: the vault is the server's. The `PAM_KEK_*` settings, `-rewrap` converting `v1:` tokens and rotating from `PAM_NEW_KEK_*`, and the start-up error's new words. |
| 2026-12-07 | The messages and names it quotes say PAMv2, as the programs now do. §7: replace a watched file whole, or a re-read can catch it half-written. |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
