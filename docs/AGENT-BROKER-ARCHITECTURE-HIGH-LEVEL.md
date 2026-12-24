# PAMv2 agent broker — High-Level Architecture

> **Living document.** Update this on every change that alters components, boundaries, data
> flows or trust zones. Keep it conceptual — implementation detail belongs in
> [AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md).
>
> Last updated: 2026-12-23 · Reflects: PAMv2 v0.4.4.

> ⚠️ Educational project — see the note at the top of [AGENT-BROKER.md](AGENT-BROKER.md).

**On this page**

- [1. Purpose and the one idea](#1-purpose-and-the-one-idea)
- [2. Actors and trust zones](#2-actors-and-trust-zones)
- [3. Components (responsibility view)](#3-components-responsibility-view)
- [4. Identities and roles](#4-identities-and-roles)
- [5. The two brokering modes](#5-the-two-brokering-modes)
- [6. Data flows](#6-data-flows)
- [7. Policy model](#7-policy-model)
- [8. Deployment shapes](#8-deployment-shapes)
- [9. Change log](#change-log)

## 1. Purpose and the one idea

The agent broker is a Privileged Access Management system whose **only requesters are AI agents**. An
agent reaches privileged things — a machine, a database, a cloud account held behind another
MCP server — exclusively through the agent broker, which speaks the
[Model Context Protocol](https://modelcontextprotocol.io) to the agent and holds every
credential itself.

> **Trust the chokepoint, not the agent.**

An agent is assumed fallible or actively subverted (prompt injection, a poisoned tool
description, a compromised upstream model, a malicious operator of the agent). The agent broker never
relies on the agent behaving well. Every privileged action is funnelled through one
server-side broker that

1. holds **only an identity key** for the agent — never a target credential;
2. decides `allow / deny / require_approval` from **policy over the verified caller, the tool
   and its arguments**, first match wins, default deny;
3. executes an approved action **server-side**, injecting the credential just-in-time, and
   returns **only the result**; and
4. writes every step to a **keyed-HMAC hash-chained, signed** audit log.

The agent's compromise is therefore bounded by *what policy allows*, not by what the agent
decides to attempt.

### How this differs from PAMv2

PAMv2, now [the server of PAMv2](SERVER.md), is a general PAM: a human's SSH, RDP, WinRM or
database **session** is brokered through a proxy, with an AI-agent broker added alongside (which
gave way to this one in PAMv2's Phase 5).
The agent broker inverts the proportions: the agent broker **is** the product, and there is no human
session path at all. Consequences:

- **No session proxy, no recordings of a terminal.** The unit of privilege is a *tool call*,
  typed and bounded, never an interactive stream a human types into. What a human recording
  gives PAMv2, the per-call audit chain gives the agent broker, and session recording keeps
  each call's result as the agent received it, sealed and checked against that chain.
- **Humans have three roles — administrator, approver, auditor — and no "user".** Nobody
  connects through the agent broker except an agent.
- **Two brokering modes** (§5): The agent broker can *be* the tool (execute a command on a machine
  with a JIT credential) or *front* another MCP server that holds the privilege.
- **Zero standing access by default.** A target with no grant is reachable by no agent. There
  is no "ungated target is open to everyone" convenience.

## 2. Actors and trust zones

```mermaid
flowchart TB
    subgraph Z0["Zone 0: agents (untrusted)"]
        AG["AI agent · MCP client<br/>Claude Code, IDE agents, orchestrators"]
        SUB["Sub-agent<br/>(delegated bearer)"]
    end

    subgraph ZH["Zone H: humans (semi-trusted, authenticated)"]
        ADM["Administrator"]
        APR["Approver"]
        AUD["Auditor"]
        AST["A human's own assistant<br/>(MCP client holding that human's token)"]
    end

    subgraph Z1["Zone 1: The agent broker control plane (trusted)"]
        FD["MCP front door<br/>Streamable HTTP"]
        PE["Policy engine"]
        BR["Broker"]
        VT["Vault"]
        AC["Audit chain"]
        API["Admin REST API + 5250 console"]
    end

    subgraph Z2["Zone 2: data (restricted)"]
        DB[("PostgreSQL")]
    end

    subgraph Z3["Zone 3: targets (privileged)"]
        LNX["Machines (SSH)"]
        PG["PostgreSQL databases"]
        MS["SQL Server databases"]
        UP["Upstream MCP servers<br/>DB · cloud · SaaS · internal tools"]
        API3["HTTP APIs<br/>allow-listed method + path"]
        K8S["Kubernetes API servers<br/>granted namespaces, fixed kinds"]
        WIN["Windows hosts (WinRM/HTTPS)"]
    end

    AG -->|"Bearer agent key"| FD
    SUB -->|"Bearer agent key"| FD
    ADM -->|"X-API-Key / token"| API
    APR --> API
    AUD --> API
    AST -->|"token · /admin/mcp, read-only"| API
    FD --> PE --> BR
    BR --> VT
    BR --> AC
    API --> VT
    API --> AC
    VT --> DB
    AC --> DB
    API --> DB
    BR -->|"JIT credential"| LNX
    BR -->|"JIT role password"| PG
    BR -->|"JIT login password, TLS"| MS
    BR -->|"JIT bearer / header"| UP
    BR -->|"JIT bearer / header"| API3
    BR -->|"JIT service-account token"| K8S
    BR -->|"JIT password, Basic inside TLS"| WIN
```

| Zone | Trust | What crosses the boundary |
|---|---|---|
| **0 · agents** | none | MCP over HTTPS with an agent bearer key; receives results only, never a credential |
| **H · humans** | authenticated, role-bound | REST/console with an admin key or per-user token; approvers decide parked calls; auditors read; a human's own assistant reads through `/admin/mcp` with the same token and can write nothing |
| **1 · control plane** | trusted; the only place a plaintext secret ever exists, transiently | — |
| **2 · data** | restricted; holds ciphertext and the audit trail | the vault KEK is **not** here — a database dump alone yields nothing |
| **3 · targets** | privileged; reached only by the broker with a JIT credential | SSH; MCP over HTTPS with an injected header; one HTTPS request per call to an API, only to the registered origin and only for the method + path patterns its allow list names; one request per call to a Kubernetes API server under its CA, only in a namespace the grant names, only for the kinds in the tools' table, never secrets or exec; WinRM over HTTPS to a Windows host, one shell per call, deleted after it; TDS under TLS to a SQL Server database, one connection and one statement per call |

The two listeners are **separate** since PAMv2's Phase 7: Zone H is the server's listener
(`PAM_LISTEN_ADDR`, under `/agents/`) and Zone 0 is `PAM_AGENT_BROKER_LISTEN_ADDR`, which serves
`/mcp` alone, so Zone 0 traffic can land on a different network interface and agents never see
the administration surface.

One flow leaves the control plane outward without being a target: the **SIEM export**
carries the primary trail, as OCSF, from Zone 2 through Zone 1 to the operator's SIEM, over HTTPS
or syslog over TLS. It carries what the trail carries and no more (never a secret), from one
replica at a time, at-least-once, and nothing in Zones 0 or H waits on it.

## 3. Components (responsibility view)

| Component | Responsibility | Status |
|---|---|---|
| **Vault** | Envelope encryption of every secret, by the server's vault since PAMv2's Phase 2; a KEK held locally, in Vault Transit, AWS KMS or an HSM; AAD bound to the owning record | ✅ |
| **Redactor** | The guardrail on the way out: the credential a tool opened and anything shaped like a secret are removed from every result before the agent sees it, counted in the chain, alerted | ✅ |
| **Configuration** | Strict `PAM_*` parsing, fail-loud, cross-field validation | ✅ |
| **Inventory + Admin API** | Targets, credentials (vaulted on write), agent keys, grants, human users; `authz` by capability; audit on every sensitive action | ✅ |
| **Audit trail** | Append-only, actor on every row; readable by auditors | ✅ |
| **Agent identity** | Static bearer keys with a mandatory accountable human owner, expiry, disable | ✅ |
| **Policy engine** | YAML rules over caller + tool + arguments; first match wins; implicit deny; `require_approval` with approver groups | ✅ |
| **Broker** | The one decision loop: validate → policy → capability backstop → chain → execute → chain; parks approvals; caps results | ✅ |
| **Audit chain** | Keyed-HMAC chain over broker events + signed head; key custody sealed by the vault | ✅ |
| **MCP front door** | Streamable HTTP server transport; `initialize`, `tools/list` (narrowed per agent), `tools/call`, `broker/resume` | ✅ |
| **Both eras of MCP** | A client of MCP 2026-07-28, which sends no `initialize` and holds no session, is served request by request at the same address as one of an earlier revision, held to its `_meta` and to the headers that mirror its body; its run is keyed by the credential it was made with. `server/discover`. An `Origin` that is not listed is refused at both MCP doors. The gateway speaks each upstream's era, found out once per upstream | ✅ |
| **A stop for one run** | An approver or administrator stops one run, a session or a modern run: its calls are refused (an operator's stop, no risk), its parked calls withdrawn, what it was owed not collected, the delegations it minted revoked | ✅ |
| **Plans** | An agent states its exact calls and why (`request_plan`); each step is judged as its call would be, at once; the steps that need a human are approved together, once, by a group all their rules accept; each then runs once, by that agent, in that run, inside the plan's window, and every row names its step. Ended by its window, a stop of its run, or its agent's resume token | ✅ |
| **Policy asked again at the approval** | Before an approved call (or a plan) runs, policy is evaluated again, of the agent as the registry now describes it: a rule changed to deny it, or to want other approvers, wins over the approval. The agent's registered purpose is a policy input (`caller.purpose`) and is shown to the approver beside every call | ✅ |
| **Shared Signals receiver** | An identity provider that declares `signals:` pushes Security Event Tokens (RFC 8417/8935) to `/api/signals`: a revoked session or changed credential refuses the subject's earlier tokens, a disabled or purged account refuses the subject and suspends an agent; each SET verified by that issuer's keys, for the agent broker's audience, recent, acted on once | ✅ |
| **Approvals from a standard client** | `collect_result` and `withdraw_call`: the end of an approval as tools, for clients that can call tools and nothing else. Listed for every agent, answered by the front door outside the broker's loop (no rule, and the resume token recorded nowhere), writing the rows `broker/resume` and `broker/withdraw` write | ✅ |
| **Native tool: `ssh_exec`** | One-shot command on a machine with the JIT-injected credential; command guard; host-key pinning | ✅ |
| **SSH certificates** | An `ssh_ca` credential: hosts trust a certificate authority only the vault holds and have no password; each call presents a certificate signed for it alone (one principal, minutes of validity, the call in its key id, optionally one network), recorded before it is presented | ✅ |
| **Native tool: `db_query`** | One SQL statement on a PostgreSQL database with the JIT-injected role password; read-only enforced by the server; writes park | ✅ |
| **`db_query` on SQL Server** | The same tool on an `mssql` target: one connection per call under TLS with the JIT-opened password of a SQL login; the server's own parse (a plan compiled, nothing run) admits exactly one data statement; read_only runs as a dedicated read-only user, asks ApplicationIntent=ReadOnly and is rolled back; writes park | ✅ |
| **Native tool: `http_call`** | One request to a registered HTTP API with the JIT-injected bearer or header, only for the method + path patterns the target's allow list names; the path checked segment by segment and re-encoded onto the base, redirects returned never followed, the response bounded and redacted; a miss is `http.blocked` and agent risk | ✅ |
| **Native tools: `k8s_get`, `k8s_logs`, `k8s_rollout_restart`** | Read objects and logs and restart a workload on a Kubernetes cluster with the JIT-opened service-account token, only in the namespaces the grant names (a delegated call: those every agent in its chain holds), only for the kinds in a fixed table; every API path built by the agent broker, so secrets, exec, attach, port-forward and proxy have none; a restart annotates the pod template with the call; a namespace outside the grant is `k8s.blocked` and agent risk | ✅ |
| **Native tool: `winrm_exec`** | One command on a Windows host through cmd.exe over WinRM/HTTPS with the JIT-opened password of a local account; the guard first refuses the Windows constructs that make what runs differ from what is written (cmd's caret, variable editing, delayed expansion, PowerShell's encoded commands and escapes), then the deny list in any case; one shell per call, deleted whatever happens; https only, the host's answers bounded and parsed strictly | ✅ |
| **Ephemeral database roles** | An `ephemeral_role` credential: the vaulted login only mints `pam_<call id>` in a template role for one call, the statement runs as it, it is dropped after; no standing login; the server names agent and call | ✅ |
| **No standing credential for Kubernetes or SQL Server** | A `k8s_token_request` credential: the vaulted token only mints, and each call runs on a service-account token TokenRequest issues for it, for ten minutes, recorded before use. On SQL Server, `ephemeral_role` mints a login per call in a template role, recorded before it is made, dropped after, and swept until gone if its drop fails | ✅ |
| **Rotation on the target** | A vaulted password on an ssh or postgres target changed where it is used: over a session the old password opened, proven by a fresh login before the vault follows on condition, put back and proven otherwise; one rotation per credential across replicas; old passwords become review findings | ✅ |
| **Human in the loop** | Parked calls, four-eyes (no administrator exception), approver groups, single-use resume tokens, re-validation at decision time, expiry sweep | ✅ |
| **Approval channels** | Off by default. A parked call's alert as a Slack or Teams card (agent-supplied text never markup), and with links on, one signed single-use decision link per human the rule names (never an owner): opening it decides nothing, the POST decides through the same gates as the console, under that human, recorded `via:link` | ✅ |
| **Upstream MCP gateway** | Front another MCP server: tools discovered and pinned, namespaced `<target>__<tool>`, their schemas enforced, drift refused per call, credential injected per call | ✅ |
| **Secretless upstreams** | An `oauth_client` credential: the vaulted client secret goes to the token endpoint only, a short-lived token minted per call is what the MCP server sees, replaced once on a 401 and forgotten with its credential | ✅ |
| **Upstreams that need a login** | An `oauth_login` credential: The agent broker is the OAuth client of an MCP server or an API that accepts only a user's consent. It finds the authorization server from the upstream's 401, registers itself, and one authorization-code + PKCE consent in a browser leaves a refresh token in the vault; each call gets an access token minted from it, rotated as the server rotates and never shown to the agent; deleting it revokes it at the server. A target may take each session user's own login. A consent completes only in the browser that started the login, and a per-user login is started and ended by its human, for an account they proved. It follows the rules of MCP 2026-07-28: the agent broker's own Client ID Metadata Document and a signed assertion where the server takes them (no client secret), registration as the fallback, a client never presented to another server, the issuer of every authorization response checked (RFC 9207), and a step-up when an upstream says a login lacks a scope. | ✅ |
| **5250 console** | Keyboard-first AS/400 green screen for administrators, approvers and auditors; administration listener only | ✅ |
| **PostgreSQL store + deploy** | pgstore with migrations; Docker and Kubernetes manifests (the only supported deployments) | ✅ |
| **Hardening** | Per-agent rate limit and daily budget, chain verification endpoints, OCSF export, alert webhook | ✅ |
| **SIEM streaming** | Off by default. The trail pushed as OCSF to one sink (an HTTPS collector, NDJSON, bearer and signature; or syslog over TLS, RFC 5424/5425) after a durable cursor that moves only once the batch was taken: at-least-once, de-duplicated by row id, never past a row still committing, one replica at a time under a lease; a SIEM that is down stops the cursor and is itself recorded, never a call | ✅ |
| **Agent runs** | One MCP session (or,, one credential's modern run) reassembled from the chain: REST and a console screen showing what the agent asked, what policy said, what ran, what a human decided | ✅ |
| **Session recording** | Off by default; with a retention set, every executed result is kept exactly as the agent received it (redacted, capped), sealed by the vault to its call and run, readable by auditors per run and re-verified against the executed chain row, every read recorded under the reader, expired by the minute sweep | ✅ |
| **HA parked calls** | Parked calls and sealed outcomes in the store; the row delete is the decision claim; any replica lists, decides, collects, sweeps | ✅ |
| **Agent registry** | What an agent is for, which client family runs it and where it lives (policy reads the last two); accountability transferable; a terminal retire step that kills the key, drops the grants and withdraws parked calls on every replica | ✅ |
| **Just-in-time access** | A grant may carry an expiry; `request_access` lets an agent ask for a bounded window with a justification, under policy, and a human sizes it by approving; `release_access` hands it back; a grant past its expiry is absent everywhere at once and the sweep audits it | ✅ |
| **Policy rehearsal** | Judge one would-be call under the live policy; replay the recorded calls through a candidate policy and list the verdicts that would change; `-checkpolicy` for CI. Nothing runs, nothing is chained | ✅ |
| **Kill switch** | One cluster-wide stop and a per-agent kill, thrown by approvers or administrators with a reason: calls denied before policy, collections and decisions refused, sessions and listings still answering; one store row every replica reads within a second; nothing parked is lost | ✅ |
| **A stop for one target** | An approver or an administrator disables one target with a reason: it is absent for every agent on every replica exactly as an ungranted target is (no listing, every tool refused, no `request_access`, its upstream tools gone from `tools/list`), and its credentials, grants and pinned tools stay. A refused call is recorded as stopped, not failed, so it is nobody's risk signal; enabling restores the target as it was | ✅ |
| **The human behind a session** | An issuer declared `delegation: user` mints a person's token for an agent, which is bound by the client the token was issued to. The session carries that person: policy reads `caller.user`, every row of the call says for whom, a parked call and a delegation keep the user, that person cannot approve the call, and the session and its resume tokens are bound to agent and person together. The owner stays the accountable human | ✅ |
| **Who that person is** | An administrator binds a human to the (issuer, subject) pairs they sign in with. Four-eyes resolves the binding when a decision is taken: that human is refused the calls made for them and gets no decision link, whatever id the token carries, and the queue and the card name them. If the binding cannot be read, nothing is decided. Policy and the record keep the `sub` | ✅ |
| **A proof of who that person is** | A human signed on to the console signs in at the identity provider in the same browser; the agent broker, as that provider's OpenID Connect client, binds the ID token's subject to them as proven. The callback needs the state it minted and the cookie of the browser that started; the code is exchanged with PKCE and the client; the ID token is the issuer's, for the client, with the request's nonce. An issuer can require that only proven humans decide its users' calls. Signing in there signs nobody on to the agent broker | ✅ |
| **Risk signals** | A score per agent from the record over a rolling window (denials, failures, blocked commands, refusals, redactions), readable by auditors; at an operator's threshold the agent is suspended on the spot, its parked calls withdrawn, the trail and the operator told | ✅ |
| **What each agent uses** | From the chain, on every read: each agent's calls by person, target, tool, rule and outcome, what it may call and did not, and a privilege class by reach; the narrowest policy that would have allowed what was done, written from the policy in force and never wider, rehearsed and never applied; a risk signal on an agent's first use of a tool on a target past a learning period; idle agents noticed and disabled; Sigma rules for the SIEM stream | ✅ |
| **Access reviews** | The review is computed from the inventory on every read, never scheduled: idle agents, orphans, keys that never expire, unused and standing grants, old credentials, unreachable targets, each with evidence and a suggestion; a reviewer certifies (hidden for one period) or revokes (the inventory's own delete or retire path) | ✅ |
| **Kubernetes discovery** | Off by default. With the agent broker's own service account, the cluster's workloads labelled `pamvmcp.io/agent` are listed and set against the registry by service account (the subject their token carries): registered, mismatch, unregistered (a shadow agent), stale. An administrator binds a running one to a new agent in one call, only while it runs, through the ordinary registration | ✅ |
| **Workload identity** | Trusted issuers (`PAM_AGENT_ISSUERS_FILE`, hot-reloaded); an agent bound to an issuer and subject authenticates with that issuer's token instead of a key: signature against the issuer's JWKS, audience, validity window, then the binding; `alg: none` never | ✅ |
| **Custody rotation** | Every long-lived key has a rotation path with no mixed state: the master key by an all-or-nothing re-wrap checked at start, the head signer by a signed hand-over every replica follows, and the bootstrap key by stopping to work once an administrator exists | ✅ |
| **An agent's lineage** | One agent read whole (PAMv2's Phase 36): who it is, who answers for it, for whom it acted, what it may reach and why, what it did, what it was given and did not use, and what is wrong with it. Computed on each read from the store and the record, never stored; it removes nothing, holds no secret, and each read is on the trail |
| **Evidence packs and posture** | A period of the record leaves as one file: the chain rows with their links, the arguments behind every call, the trail, the signed head and the signer lineage, signed by the head signer and recorded with its digest before it leaves; a verifier outside the agent broker, holding only a key it archived, checks it with no server; periods that meet split the record exactly. The posture report counts agents by status, standing against time-bound grants and review coverage | ✅ |
| **Delegation chains** | An orchestrator mints a short-lived bearer for a registered sub-agent, narrowed to tools it may call itself; the sub-agent's calls are its own, carry the actor chain and the root owner, reach only targets the whole chain holds, need an approver outside the chain, and stop when anything above them stops | ✅ |
| **Administration MCP** | A read-only MCP endpoint on the administration listener for humans' own assistants, under the human's own token: `pam___*` tools gated like their REST twins (twelve of them), every call in the trail under the human, the agents' rate per human, nothing that writes; not the broker, so no policy, chain row or parked call | ✅ |

## 4. Identities and roles

| Identity | Kind | Authenticates with | May |
|---|---|---|---|
| **agent** | non-human | `Authorization: Bearer <agent key>`, or `Bearer <workload token>` for an agent bound to an issuer, on `/mcp` | call brokered tools; list the targets it is granted |
| **admin** | human | `X-API-Key` (bootstrap, accepted only until the first administrator exists) or a per-user token | manage targets, credentials, agents, grants, users; read audit; approve (superuser) |
| **approver** | human | per-user token | read inventory and audit; decide parked calls |
| **auditor** | human | per-user token | read inventory and audit |

An **agent key carries an accountable human owner**, mandatory at creation. Separation of
duties rests on it: the owner may not approve their own agent's call. Accountability can be
transferred to another human, and four-eyes follows it. An agent
may instead be **bound to a workload identity**: a token from an issuer the operator trusts (a
Kubernetes service account, a SPIFFE JWT-SVID, an OIDC provider) whose subject is the binding
authenticates it, no key exists to copy, and policy sees `caller.identity_kind: jwt`. With a
resource configured the agent broker is an OAuth 2.1 protected resource: such tokens must
name it as their audience, and their scopes (`pam:inventory`, `pam:tools`) bound what they may ask.

A credential need not be a bearer. An agent registered with a public key, or a
token its issuer bound to one, is accepted only with a **proof of possession** (DPoP, RFC
9449): a short JWT the client signs for each request with a private key it never sends, used
once. A copy of the key or the token without that private key is refused, policy can require
the proof (`caller.proof`), and the record says which calls carried one.

Such a token is **read exactly**. The front door takes an access token by its
declared type and nothing else an issuer signs with the same keys. A token minted for a person
may name the agent acting for them at another issuer (`act.iss`): the agent is then bound by
that issuer and its subject together, the same name elsewhere is another agent, and each is
revoked by its own issuer. The actors a token passed through before the agent are recorded on
every row and never decided on. A SPIFFE trust domain can be trusted by its bundle directly,
whose JWT-SVID authorities, and only those, verify that domain's JWT-SVIDs.

An orchestrating agent can **delegate**: the `delegate` tool, under policy, mints
a short-lived bearer for a registered sub-agent, narrowed to tools the orchestrator may call
itself. The sub-agent authenticates as itself with the chain attached (RFC 8693 `act`, written
flat as `orch>worker`): it reaches only targets every agent in the chain holds, every record of
its calls names the chain and the root owner, policy sees `caller.delegator`, and no owner of an
agent in the chain may approve its call. The chain is re-checked on every request, so stopping
any agent above the sub-agent stops the sub-agent too; nothing is cached.

An agent on Kubernetes can also be **found**: The agent broker lists the workloads
labelled `pamvmcp.io/agent` through the API server with its own service account and sets each
service account against the registry. A labelled workload nothing is bound to is a shadow agent;
a binding whose service account runs nothing any more is stale. An administrator registers a
running one in one call, and from then on its own projected token is its identity: discovery
never mints a key, and it binds only what the cluster is running at that moment.

An agent also carries **context** an administrator records, never anything it declares about
itself: a purpose, a *kind* (the client family: `claude-code`, `cursor`, …) and an
*environment* (`prod`, `staging`, …). Policy reads the last two as `caller.agent_kind` and
`caller.environment`, so a rule can bind a privileged action to the kind of client and the
environment that should hold it. Its **lifecycle** has three states: `active`, `suspended`
(reversible: disabled or expired) and `retired` (final: the key is dead on every replica, the
grants are gone, parked calls are withdrawn, the row stays and the name is never reused). This
is what the vendor platforms call agent context, ownership and lifecycle management.

**Grants** bind an agent to a target. A target with no grant for the calling agent is invisible
to it (inventory tools answer for granted targets only) and unreachable by every acting tool.
Policy decides *what* may be done; grants decide *where*.

A grant may be **time-bound**. An administrator makes one with an expiry, or an
agent asks for one: `request_access {target, minutes, justification}` is an ordinary brokered
call, so policy says who may ask for what and for how long, `require_approval` puts a human in
the loop who sizes the window by approving, and the grant records who issued it (the approver,
or `policy:<rule>`) and why. `release_access` hands it back when the task is done; otherwise the
expiry ends it, and from that instant the target is invisible and unreachable on every replica,
before any sweep runs. This is zero standing privilege as the vendor platforms describe it:
privilege that exists only for the duration of a task.

## 5. The two brokering modes

### 5.1 Native tools — The agent broker is the tool

The broker itself performs the privileged action with the vaulted credential. `db_query` runs
one SQL statement with the vaulted role password, in a READ ONLY transaction unless policy let
the agent ask for `read_write`. With an `ephemeral_role` credential the vaulted login
is not the one the statement runs as: it creates a role for the call, a member of a template
role, valid for minutes, and drops it after, so on the database there is no standing login that
can do what the agent did, and the role's name is the call's id. `ssh_exec` was the first: the agent asks for `{target, command}`; the agent broker checks the grant, runs the command
guard, writes the chain event, decrypts the credential, dials the machine, runs exactly that
command, and returns `{output, exit_code, truncated}`. The credential exists in memory for the
length of the dial and appears in no result, log or audit row. With an `ssh_ca` credential
 nothing the host accepts is stored at all: the vaulted authority signs a certificate
for that one call, valid for minutes, and the host's own log names the call that used it.

Where a password must stay, it need not stay the same. An administrator, or a review
finding past `PAM_ROTATE_AFTER_DAYS`, rotates it **on the target**: The agent broker logs in with the
vaulted password, keeps that session, sets a new password nobody sees over it (on a host through
`chpasswd` on standard input, on a database as a SCRAM verifier), proves the new one with a fresh
login and only then swaps the vault row, on condition that it still holds what the rotation
opened. A failure after the change puts the old password back over the held session; the record
names what state the target was left in, and the one state a human must repair (`unknown`) is
alerted.

`http_call` brings the same shape to the APIs an agent would otherwise be handed a
token for. The administrator registers the base URL and an **allow list** of method + path
patterns: the boundary BeyondTrust describes as "which services … an agent may connect to",
written down per target. The agent names a method and a path; nothing it sends is ever parsed as
a URL. The path is decoded and checked segment by segment (no `..`, no empty segment, no encoded
separator, no `@`), matched against the list, and re-encoded onto the base, so the request can
only go to the registered origin, and a redirect is handed back rather than followed, so the
injected token cannot be carried elsewhere either. A miss on the list is a security event with
the same weight as a blocked command.

The Kubernetes tools take the shape to a cluster, the environment an SRE agent most
often wants a kubeconfig for. The target is an API server and its CA; the credential a
service-account token; and the grant, besides naming the agent, names the **namespaces** it opens.
Three tools read objects, read logs and restart a workload; none takes a path, a verb or a
subresource: The agent broker builds every request from a fixed table of diagnostic kinds and names that
passed their rule, so a secret, an `exec`, an `attach`, a port-forward or a proxy cannot be asked
for at all. The token's own RBAC stays the outer boundary; the table and the grant's namespaces are
the inner one the agent broker enforces and records, a call outside the namespaces weighing what a blocked
command weighs. A restart writes the call's id into the pod template, so the cluster's own record
names the agent broker's call that rolled it.

`winrm_exec` brings `ssh_exec`'s shape to Windows hosts, over WinRM/HTTPS with a local
account's password. Windows adds one twist to the guard: on cmd.exe and PowerShell the text of a
command is not always what runs (`sh^utdown` runs `shutdown`; `-EncodedCommand` hides a script in
base64), so a pattern, and a human approving a parked call, would read one thing while another
executes. The agent broker refuses those constructs outright before the deny list, and matches the list
without regard to case. Basic authentication sends the password in every request, so there is no
plaintext WinRM at all; each call is one shell, deleted even after a timeout.

`db_query` reaches SQL Server too, with a twist of its own: T-SQL needs nothing between
two statements, so no reading of the text can say there is only one. The agent broker asks the server: it
compiles the statement under `SHOWPLAN_XML`, which runs nothing, and runs it only if the server's
own parse found exactly one data statement of a type the mode allows. SQL Server has no read-only
transaction either, so read_only is a person on the database, not a flag: the credential names a
read-only user, the session becomes that user before the statement is even compiled and cannot
step back, the login asks for a read-only replica, and the transaction is rolled back whatever
happens. The whole session, login included, is under TLS; there is no plaintext mode.

### 5.2 Upstream MCP gateway — The agent broker fronts the tool

Many privileged capabilities already come as MCP servers (a database server, a cloud
provider's server, an internal tools server) and each wants a credential the agent should not
hold. An administrator registers such a server as a **target of kind `mcp`** with its
credential vaulted. The agent broker connects to it as an MCP client, discovers its tools and **pins**
them (a hash of names, descriptions and input schemas). Each upstream tool becomes a brokered
tool named `<target>__<tool>`, listed to agents that are granted the target and that policy
could ever allow, and governed by the same rule engine as a native tool. On an allowed call the
broker forwards the arguments to the upstream with the vaulted credential injected as a header
and returns the upstream's result. With an `oauth_client` credential the vaulted
secret is a client-credentials registration: inside each call the agent broker mints a short-lived token
from it at the token endpoint and injects that, so the MCP server never holds a static secret;
a token the upstream stops honouring is replaced once, and a deleted credential takes its
token with it.

Pinning matters: a tool description is an instruction the agent's model reads. An upstream
that changes a description or schema after onboarding (the "rug pull") has its changed tool
hidden and the drift audited until an administrator re-pins. Namespacing matters: two upstreams
cannot shadow each other's tool names.

## 6. Data flows

### 6.1 An allowed tool call

```mermaid
sequenceDiagram
    autonumber
    actor Ag as Agent (MCP client)
    participant FD as MCP front door
    participant ID as agentid
    participant PE as policy
    participant BR as broker
    participant AC as audit chain
    participant VT as vault
    participant T as Target

    Ag->>FD: POST /mcp tools/call {name, arguments}
    FD->>ID: verify bearer → Identity{agent, owner}
    FD->>BR: ProcessCall(identity, call)
    BR->>BR: validate arguments against the tool's declared schema
    BR->>PE: Evaluate(caller, tool, args)
    PE-->>BR: allow (rule id)
    BR->>BR: capability backstop (agent role holds call_tool)
    BR->>AC: tool_call.requested — refused if the chain cannot be written
    BR->>VT: decrypt credential (AAD = target/credential)
    BR->>T: act with the credential
    T-->>BR: result
    BR->>BR: scrub the opened credential and secret-shaped values
    BR->>AC: tool_call.executed (result hash, bytes, redactions)
    opt session recording on
        BR->>VT: seal the same result bytes (AAD = call/run) → call_results
    end
    BR-->>Ag: result only, secrets replaced by tokens
```

### 6.2 A call that needs a human

```mermaid
sequenceDiagram
    autonumber
    actor Ag as Agent
    participant BR as broker
    actor Ap as Approver (console)
    participant AC as audit chain

    Ag->>BR: tools/call → policy says require_approval
    BR->>AC: tool_call.pending_approval
    BR-->>Ag: {status: pending_approval, call_id, resume_token, expires_at}
    Ap->>BR: GET /api/approvals · POST /api/approvals/{id}/approve
    BR->>BR: approver ∈ rule's groups · approver ≠ agent owner, ≠ the person the call is for · agent still valid
    BR->>AC: approval.granted
    BR->>BR: execute (JIT) and remember the outcome
    Ag->>BR: tools/call collect_result {resume_token} (single use, bound to this agent)
    BR->>AC: tool_call.resumed
    BR-->>Ag: result
```

While the **kill switch** is engaged, step 1 is answered `denied` before policy, step
4 is refused with 409 and the call stays parked, and step 8 answers `failed` without spending the
token. A stop loses nothing in this flow; releasing it lets the flow continue where it was. Killing
one agent instead withdraws its parked calls outright and suspends its key on every replica.

When the session is **for a person**, every row above carries `user:`, the queue and
the card at step 4 show for whom the call was made, and step 5 refuses that person as it refuses
the owner: the one who asked through the agent is not the second pair of eyes.

If the call's **target is disabled** when step 4 comes, the decision is taken and
recorded, step 7 refuses instead of executing, the approver reads why, and the agent collects the
refusal an agent without the target gets.

Step 8 is a tool, because a standard MCP client can call tools and send no other
method; `broker/resume` is the same step for a client that can. The front door answers it without
the broker's loop: the token is a bearer and is recorded nowhere, and no rule decides who may
collect, since the token is bound to the agent that parked the call. Before step 4 the same call
answers `pending_approval` and the token stays alive, so the agent polls; nothing is pushed to
it. `withdraw_call` cancels the call instead, any time before step 4.

With **decision links** step 4 can come from chat: the alert carries one link per human the rule names, signed for this call and stored only as a hash; the human's POST is spent once and then runs exactly the console's checks under that human's name. The link is a credential for one decision: who holds it decides as its human until the call's window closes, which is why the manual asks for per-human delivery.

### 6.3 An upstream MCP call

```mermaid
sequenceDiagram
    autonumber
    actor Ag as Agent
    participant BR as broker
    participant VT as vault
    participant UP as Upstream MCP server

    Ag->>BR: tools/call billing-db__query {sql}
    BR->>BR: grant · policy · pin check (tool unchanged since onboarding)
    BR->>VT: decrypt the upstream's bearer
    BR->>UP: POST /mcp tools/call query {sql} · Authorization: Bearer ‹vaulted›
    UP-->>BR: result
    BR-->>Ag: result (the bearer never leaves the broker)
```

## 7. Policy model

A rule names **who** (`agents`, `not_agents`), **what** (`tool`, `when` conditions over
`args.*` and `caller.*`) and the **effect** (`allow`, `deny`, `require_approval` with
`approvers`). Rules are ordered; the first match wins; no match is a deny. Every value operator
requires the argument to be present — a guard can never be defeated by sending less — and
`present: false` is the one way to speak about absence. Arguments are validated against the
tool's declared schema *before* policy sees them, so an undeclared, missing or mistyped
argument is refused rather than silently unmatched. `ttl_seconds` narrows the deployment's
approval window and is refused on an `allow` or `deny`, where it would mean nothing.

A policy change can be rehearsed before it lands: a human judges one would-be call
under the live rules, or replays the recorded calls through a candidate file and reads exactly
which verdicts would change and which candidate rules nothing ever reached. The rehearsal uses
the same loader, the same caller projection and the same gates as a real call, and it runs
nothing, chains nothing and counts against no agent.

A rule can speak about more than one call, and only ever to narrow. `after`
names an earlier call that must not have happened, in the same run or for the same person,
within a window: the audit chain is read to decide, and a chain that cannot be read denies.
`monitor: true` records what a rule would have done and lets the call meet the rules after it.
`budget` bounds the calls an allow rule lets one agent make in a window, counted and bounded in
one step across replicas. And a `taint:` section names the tools whose output nobody vouches
for and the tools that are privileged: once a run has executed one of the first, its calls to
the second wait for a human, whatever rule allowed them.

## 8. Deployment shapes

- **N containers, one database.** `pam-server` with the agent broker on + PostgreSQL, run under
  **Docker or Kubernetes** (`pam-broker`, its own binary, until PAMv2's Phase 7). Replicas share nothing but the
  database: chain keys under custody, parked calls and sealed outcomes in the store, the chain
  append advisory-locked, upstream pins read through the store at every request, and MCP
  session ids signed under a shared key so no replica needs affinity. The in-memory store is for demos and tests only.
- **Split listeners.** The console and API are the server's, under `/agents/` on its
  `PAM_LISTEN_ADDR`; agents reach `PAM_AGENT_BROKER_LISTEN_ADDR`, which serves `/mcp` alone.
  `PAM_MCP_ADDR=off` runs an administration-only instance.
- **TLS** natively (`PAM_TLS_CERT/KEY`) or terminated in front; `PAM_REQUIRE_HTTPS` refuses
  plaintext. Upstream MCP servers must be `https://` unless explicitly allowed.
- **KEK outside the database.** `PAM_MASTER_KEY` for development; in production
  `PAM_KEK_PROVIDER` puts the root key in Vault Transit or AWS KMS, so it never sits on the host.

## Change log

| Date | Change |
|---|---|
| 2026-12-23 | PAMv2's Phase 36: an agent's lineage. |
| 2026-12-12 | The audit of 2026-12-12: the two listeners are separate since Phase 7, not separable by `PAM_MCP_ADDR`. |
| 2026-12-07 | PAMv2's Phase 7, step 4: one binary. The deployment shapes are the server's, with the agent broker on. |
| 2026-12-07 | Phase 2: the vault is the server's, with its KEK providers. |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
