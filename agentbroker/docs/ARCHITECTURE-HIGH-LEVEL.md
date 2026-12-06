# PAMvMCP — High-Level Architecture

> 🧭 Since PAMv2 this tree is `agentbroker/` in the [PAMv2](../../README.md) repository: paths and commands here are relative to `agentbroker/` unless they say otherwise, `go.mod` and the CI workflow are at the repository root, and this tree's CI jobs are named `broker-…`.

> **Living document.** Update this on every change that alters components, boundaries, data
> flows or trust zones. Keep it conceptual — implementation detail belongs in
> [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md).
>
> Last updated: 2026-12-04 · Reflects: Phases 0–69 shipped (v0.1.70) (status column below), and PAMv2's Phase 0, which changed nothing here.

> ⚠️ Educational project — see the note at the top of the [README](../README.md).

**On this page**

- [1. Purpose and the one idea](#1-purpose-and-the-one-idea)
- [2. Actors and trust zones](#2-actors-and-trust-zones)
- [3. Components (responsibility view)](#3-components-responsibility-view)
- [4. Identities and roles](#4-identities-and-roles)
- [5. The two brokering modes](#5-the-two-brokering-modes)
- [6. Data flows](#6-data-flows)
- [7. Policy model](#7-policy-model)
- [8. Deployment shapes](#8-deployment-shapes)
- [9. Change log](#9-change-log)

## 1. Purpose and the one idea

PAMvMCP is a Privileged Access Management system whose **only requesters are AI agents**. An
agent reaches privileged things — a machine, a database, a cloud account held behind another
MCP server — exclusively through PAMvMCP, which speaks the
[Model Context Protocol](https://modelcontextprotocol.io) to the agent and holds every
credential itself.

> **Trust the chokepoint, not the agent.**

An agent is assumed fallible or actively subverted (prompt injection, a poisoned tool
description, a compromised upstream model, a malicious operator of the agent). PAMvMCP never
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

### How this differs from PAMv1

PAMv1, now [the server of PAMv2](../../docs/SERVER.md), is a general PAM: a human's SSH, RDP, WinRM or
database **session** is brokered through a proxy, with an AI-agent broker added alongside.
PAMvMCP inverts the proportions: the agent broker **is** the product, and there is no human
session path at all. Consequences:

- **No session proxy, no recordings of a terminal.** The unit of privilege is a *tool call*,
  typed and bounded, never an interactive stream a human types into. What a human recording
  gives PAMv1, the per-call audit chain gives PAMvMCP, and since Phase 32 session recording keeps
  each call's result as the agent received it, sealed and checked against that chain.
- **Humans have three roles — administrator, approver, auditor — and no "user".** Nobody
  connects through PAMvMCP except an agent.
- **Two brokering modes** (§5): PAMvMCP can *be* the tool (execute a command on a machine
  with a JIT credential) or *front* another MCP server that holds the privilege.
- **Zero standing access by default.** A target with no grant is reachable by no agent. There
  is no "ungated target is open to everyone" convenience.

## 2. Actors and trust zones

```mermaid
flowchart TB
    subgraph Z0["Zone 0: agents (untrusted)"]
        AG["AI agent · MCP client<br/>Claude Code, IDE agents, orchestrators"]
        SUB["Sub-agent<br/>(delegated bearer, Phase 31)"]
    end

    subgraph ZH["Zone H: humans (semi-trusted, authenticated)"]
        ADM["Administrator"]
        APR["Approver"]
        AUD["Auditor"]
        AST["A human's own assistant<br/>(MCP client holding that human's token)"]
    end

    subgraph Z1["Zone 1: PAMvMCP control plane (trusted)"]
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
| **H · humans** | authenticated, role-bound | REST/console with an admin key or per-user token; approvers decide parked calls; auditors read; a human's own assistant reads through `/admin/mcp` with the same token and can write nothing (30) |
| **1 · control plane** | trusted; the only place a plaintext secret ever exists, transiently | — |
| **2 · data** | restricted; holds ciphertext and the audit trail | the vault KEK is **not** here — a database dump alone yields nothing |
| **3 · targets** | privileged; reached only by the broker with a JIT credential | SSH; MCP over HTTPS with an injected header; one HTTPS request per call to an API, only to the registered origin and only for the method + path patterns its allow list names (33); one request per call to a Kubernetes API server under its CA, only in a namespace the grant names, only for the kinds in the tools' table, never secrets or exec (40); WinRM over HTTPS to a Windows host, one shell per call, deleted after it (41); TDS under TLS to a SQL Server database, one connection and one statement per call (42) |

The two listeners can be **separated** (`PAM_MCP_ADDR`) so Zone 0 traffic lands on a different
network interface than Zone H traffic: agents never see the administration surface.

One flow leaves the control plane outward without being a target: the **SIEM export** (Phase 39)
carries the primary trail, as OCSF, from Zone 2 through Zone 1 to the operator's SIEM, over HTTPS
or syslog over TLS. It carries what the trail carries and no more (never a secret), from one
replica at a time, at-least-once, and nothing in Zones 0 or H waits on it.

## 3. Components (responsibility view)

| Component | Responsibility | Status |
|---|---|---|
| **Vault** | Envelope encryption of every secret; pluggable KEK; AAD bound to the owning record | ✅ Phase 0 |
| **Redactor** | The guardrail on the way out: the credential a tool opened and anything shaped like a secret are removed from every result before the agent sees it, counted in the chain, alerted | ✅ Phase 21 |
| **Configuration** | Strict `PAM_*` parsing, fail-loud, cross-field validation | ✅ Phase 0 |
| **Inventory + Admin API** | Targets, credentials (vaulted on write), agent keys, grants, human users; `authz` by capability; audit on every sensitive action | ✅ Phase 1 |
| **Audit trail** | Append-only, actor on every row; readable by auditors | ✅ Phase 1 |
| **Agent identity** | Static bearer keys with a mandatory accountable human owner, expiry, disable | ✅ Phase 2 |
| **Policy engine** | YAML rules over caller + tool + arguments; first match wins; implicit deny; `require_approval` with approver groups | ✅ Phase 2 |
| **Broker** | The one decision loop: validate → policy → capability backstop → chain → execute → chain; parks approvals; caps results | ✅ Phase 2 |
| **Audit chain** | Keyed-HMAC chain over broker events + signed head; key custody sealed by the vault | ✅ Phase 2 |
| **MCP front door** | Streamable HTTP server transport; `initialize`, `tools/list` (narrowed per agent), `tools/call`, `broker/resume` | ✅ Phase 2 |
| **Both eras of MCP** | A client of MCP 2026-07-28, which sends no `initialize` and holds no session, is served request by request at the same address as one of an earlier revision, held to its `_meta` and to the headers that mirror its body; its run is keyed by the credential it was made with. `server/discover`. An `Origin` that is not listed is refused at both MCP doors. The gateway speaks each upstream's era, found out once per upstream | ✅ Phase 55 |
| **A stop for one run** | An approver or administrator stops one run, a session or a modern run: its calls are refused (an operator's stop, no risk), its parked calls withdrawn, what it was owed not collected, the delegations it minted revoked | ✅ Phase 57 |
| **Plans** | An agent states its exact calls and why (`request_plan`); each step is judged as its call would be, at once; the steps that need a human are approved together, once, by a group all their rules accept; each then runs once, by that agent, in that run, inside the plan's window, and every row names its step. Ended by its window, a stop of its run, or its agent's resume token | ✅ Phase 58 |
| **Policy asked again at the approval** | Before an approved call (or a plan) runs, policy is evaluated again, of the agent as the registry now describes it: a rule changed to deny it, or to want other approvers, wins over the approval. The agent's registered purpose is a policy input (`caller.purpose`) and is shown to the approver beside every call | ✅ Phase 58 |
| **Shared Signals receiver** | An identity provider that declares `signals:` pushes Security Event Tokens (RFC 8417/8935) to `/api/signals`: a revoked session or changed credential refuses the subject's earlier tokens, a disabled or purged account refuses the subject and suspends an agent; each SET verified by that issuer's keys, for PAMvMCP's audience, recent, acted on once | ✅ Phase 57 |
| **Approvals from a standard client** | `collect_result` and `withdraw_call`: the end of an approval as tools, for clients that can call tools and nothing else. Listed for every agent, answered by the front door outside the broker's loop (no rule, and the resume token recorded nowhere), writing the rows `broker/resume` and `broker/withdraw` write | ✅ Phase 45 |
| **Native tool: `ssh_exec`** | One-shot command on a machine with the JIT-injected credential; command guard; host-key pinning | ✅ Phase 3 |
| **SSH certificates** | An `ssh_ca` credential: hosts trust a certificate authority only the vault holds and have no password; each call presents a certificate signed for it alone (one principal, minutes of validity, the call in its key id, optionally one network), recorded before it is presented | ✅ Phase 34 |
| **Native tool: `db_query`** | One SQL statement on a PostgreSQL database with the JIT-injected role password; read-only enforced by the server; writes park | ✅ Phase 10 |
| **`db_query` on SQL Server** | The same tool on an `mssql` target: one connection per call under TLS with the JIT-opened password of a SQL login; the server's own parse (a plan compiled, nothing run) admits exactly one data statement; read_only runs as a dedicated read-only user, asks ApplicationIntent=ReadOnly and is rolled back; writes park | ✅ Phase 42 |
| **Native tool: `http_call`** | One request to a registered HTTP API with the JIT-injected bearer or header, only for the method + path patterns the target's allow list names; the path checked segment by segment and re-encoded onto the base, redirects returned never followed, the response bounded and redacted; a miss is `http.blocked` and agent risk | ✅ Phase 33 |
| **Native tools: `k8s_get`, `k8s_logs`, `k8s_rollout_restart`** | Read objects and logs and restart a workload on a Kubernetes cluster with the JIT-opened service-account token, only in the namespaces the grant names (a delegated call: those every agent in its chain holds), only for the kinds in a fixed table; every API path built by PAMvMCP, so secrets, exec, attach, port-forward and proxy have none; a restart annotates the pod template with the call; a namespace outside the grant is `k8s.blocked` and agent risk | ✅ Phase 40 |
| **Native tool: `winrm_exec`** | One command on a Windows host through cmd.exe over WinRM/HTTPS with the JIT-opened password of a local account; the guard first refuses the Windows constructs that make what runs differ from what is written (cmd's caret, variable editing, delayed expansion, PowerShell's encoded commands and escapes), then the deny list in any case; one shell per call, deleted whatever happens; https only, the host's answers bounded and parsed strictly | ✅ Phase 41 |
| **Ephemeral database roles** | An `ephemeral_role` credential: the vaulted login only mints `pam_<call id>` in a template role for one call, the statement runs as it, it is dropped after; no standing login; the server names agent and call | ✅ Phase 35 |
| **No standing credential for Kubernetes or SQL Server** | A `k8s_token_request` credential: the vaulted token only mints, and each call runs on a service-account token TokenRequest issues for it, for ten minutes, recorded before use. On SQL Server, `ephemeral_role` mints a login per call in a template role, recorded before it is made, dropped after, and swept until gone if its drop fails | ✅ Phase 60 |
| **Rotation on the target** | A vaulted password on an ssh or postgres target changed where it is used: over a session the old password opened, proven by a fresh login before the vault follows on condition, put back and proven otherwise; one rotation per credential across replicas; old passwords become review findings | ✅ Phase 36 |
| **Human in the loop** | Parked calls, four-eyes (no administrator exception), approver groups, single-use resume tokens, re-validation at decision time, expiry sweep | ✅ Phase 4 |
| **Approval channels** | Off by default. A parked call's alert as a Slack or Teams card (agent-supplied text never markup), and with links on, one signed single-use decision link per human the rule names (never an owner): opening it decides nothing, the POST decides through the same gates as the console, under that human, recorded `via:link` | ✅ Phase 38 |
| **Upstream MCP gateway** | Front another MCP server: tools discovered and pinned, namespaced `<target>__<tool>`, their schemas enforced, drift refused per call, credential injected per call | ✅ Phase 5 |
| **Secretless upstreams** | An `oauth_client` credential: the vaulted client secret goes to the token endpoint only, a short-lived token minted per call is what the MCP server sees, replaced once on a 401 and forgotten with its credential | ✅ Phase 27 |
| **Upstreams that need a login** | An `oauth_login` credential: PAMvMCP is the OAuth client of an MCP server or an API that accepts only a user's consent. It finds the authorization server from the upstream's 401, registers itself, and one authorization-code + PKCE consent in a browser leaves a refresh token in the vault; each call gets an access token minted from it, rotated as the server rotates and never shown to the agent; deleting it revokes it at the server. A target may take each session user's own login. Since Phase 53 a consent completes only in the browser that started the login, and a per-user login is started and ended by its human, for an account they proved Since Phase 56 by the rules of MCP 2026-07-28: PAMvMCP's own Client ID Metadata Document and a signed assertion where the server takes them (no client secret), registration as the fallback, a client never presented to another server, the issuer of every authorization response checked (RFC 9207), and a step-up when an upstream says a login lacks a scope. | ✅ Phase 48, 53 |
| **5250 console** | Keyboard-first AS/400 green screen for administrators, approvers and auditors; administration listener only | ✅ Phase 6 |
| **PostgreSQL store + deploy** | pgstore with migrations; Docker and Kubernetes manifests (the only supported deployments) | ✅ Phase 7 |
| **Hardening** | Per-agent rate limit and daily budget, chain verification endpoints, OCSF export, alert webhook | ✅ Phase 8 |
| **SIEM streaming** | Off by default. The trail pushed as OCSF to one sink (an HTTPS collector, NDJSON, bearer and signature; or syslog over TLS, RFC 5424/5425) after a durable cursor that moves only once the batch was taken: at-least-once, de-duplicated by row id, never past a row still committing, one replica at a time under a lease; a SIEM that is down stops the cursor and is itself recorded, never a call | ✅ Phase 39 |
| **Agent runs** | One MCP session (or, since Phase 55, one credential's modern run) reassembled from the chain: REST and a console screen showing what the agent asked, what policy said, what ran, what a human decided | ✅ Phase 11 |
| **Session recording** | Off by default; with a retention set, every executed result is kept exactly as the agent received it (redacted, capped), sealed by the vault to its call and run, readable by auditors per run and re-verified against the executed chain row, every read recorded under the reader, expired by the minute sweep | ✅ Phase 32 |
| **HA parked calls** | Parked calls and sealed outcomes in the store; the row delete is the decision claim; any replica lists, decides, collects, sweeps | ✅ Phase 9 |
| **Agent registry** | What an agent is for, which client family runs it and where it lives (policy reads the last two); accountability transferable; a terminal retire step that kills the key, drops the grants and withdraws parked calls on every replica | ✅ Phase 19 |
| **Just-in-time access** | A grant may carry an expiry; `request_access` lets an agent ask for a bounded window with a justification, under policy, and a human sizes it by approving; `release_access` hands it back; a grant past its expiry is absent everywhere at once and the sweep audits it | ✅ Phase 23 |
| **Policy rehearsal** | Judge one would-be call under the live policy; replay the recorded calls through a candidate policy and list the verdicts that would change; `-checkpolicy` for CI. Nothing runs, nothing is chained | ✅ Phase 20 |
| **Kill switch** | One cluster-wide stop and a per-agent kill, thrown by approvers or administrators with a reason: calls denied before policy, collections and decisions refused, sessions and listings still answering; one store row every replica reads within a second; nothing parked is lost | ✅ Phase 22 |
| **A stop for one target** | An approver or an administrator disables one target with a reason: it is absent for every agent on every replica exactly as an ungranted target is (no listing, every tool refused, no `request_access`, its upstream tools gone from `tools/list`), and its credentials, grants and pinned tools stay. A refused call is recorded as stopped, not failed, so it is nobody's risk signal; enabling restores the target as it was | ✅ Phase 46 |
| **The human behind a session** | An issuer declared `delegation: user` mints a person's token for an agent, which is bound by the client the token was issued to. The session carries that person: policy reads `caller.user`, every row of the call says for whom, a parked call and a delegation keep the user, that person cannot approve the call, and the session and its resume tokens are bound to agent and person together. The owner stays the accountable human | ✅ Phase 47 |
| **Who that person is** | An administrator binds a PAMvMCP human to the (issuer, subject) pairs they sign in with. Four-eyes resolves the binding when a decision is taken: that human is refused the calls made for them and gets no decision link, whatever id the token carries, and the queue and the card name them. If the binding cannot be read, nothing is decided. Policy and the record keep the `sub` | ✅ Phase 50 |
| **A proof of who that person is** | A human signed on to the console signs in at the identity provider in the same browser; PAMvMCP, as that provider's OpenID Connect client, binds the ID token's subject to them as proven. The callback needs the state it minted and the cookie of the browser that started; the code is exchanged with PKCE and the client; the ID token is the issuer's, for the client, with the request's nonce. An issuer can require that only proven humans decide its users' calls. Signing in there signs nobody on to PAMvMCP | ✅ Phase 52 |
| **Risk signals** | A score per agent from the record over a rolling window (denials, failures, blocked commands, refusals, redactions), readable by auditors; at an operator's threshold the agent is suspended on the spot, its parked calls withdrawn, the trail and the operator told | ✅ Phase 24 |
| **What each agent uses** | From the chain, on every read: each agent's calls by person, target, tool, rule and outcome, what it may call and did not, and a privilege class by reach; the narrowest policy that would have allowed what was done, written from the policy in force and never wider, rehearsed and never applied; a risk signal on an agent's first use of a tool on a target past a learning period; idle agents noticed and disabled; Sigma rules for the SIEM stream | ✅ Phase 59 |
| **Access reviews** | The review is computed from the inventory on every read, never scheduled: idle agents, orphans, keys that never expire, unused and standing grants, old credentials, unreachable targets, each with evidence and a suggestion; a reviewer certifies (hidden for one period) or revokes (the inventory's own delete or retire path) | ✅ Phase 25 |
| **Kubernetes discovery** | Off by default. With PAMvMCP's own service account, the cluster's workloads labelled `pamvmcp.io/agent` are listed and set against the registry by service account (the subject their token carries): registered, mismatch, unregistered (a shadow agent), stale. An administrator binds a running one to a new agent in one call, only while it runs, through the ordinary registration | ✅ Phase 37 |
| **Workload identity** | Trusted issuers (`PAM_AGENT_ISSUERS_FILE`, hot-reloaded); an agent bound to an issuer and subject authenticates with that issuer's token instead of a key: signature against the issuer's JWKS, audience, validity window, then the binding; `alg: none` never | ✅ Phase 26 |
| **Custody rotation** | Every long-lived key has a rotation path with no mixed state: the master key by an all-or-nothing re-wrap checked at start, the head signer by a signed hand-over every replica follows, and the bootstrap key by stopping to work once an administrator exists | ✅ Phase 29 |
| **Evidence packs and posture** | A period of the record leaves as one file: the chain rows with their links, the arguments behind every call, the trail, the signed head and the signer lineage, signed by the head signer and recorded with its digest before it leaves; a verifier outside PAMvMCP, holding only a key it archived, checks it with no server; periods that meet split the record exactly. The posture report counts agents by status, standing against time-bound grants and review coverage | ✅ Phase 43 |
| **Delegation chains** | An orchestrator mints a short-lived bearer for a registered sub-agent, narrowed to tools it may call itself; the sub-agent's calls are its own, carry the actor chain and the root owner, reach only targets the whole chain holds, need an approver outside the chain, and stop when anything above them stops | ✅ Phase 31 |
| **Administration MCP** | A read-only MCP endpoint on the administration listener for humans' own assistants, under the human's own token: `pam___*` tools gated like their REST twins (eleven in Phase 30, `pam___get_result` in Phase 32), every call in the trail under the human, the agents' rate per human, nothing that writes; not the broker, so no policy, chain row or parked call | ✅ Phase 30 |

## 4. Identities and roles

| Identity | Kind | Authenticates with | May |
|---|---|---|---|
| **agent** | non-human | `Authorization: Bearer <agent key>`, or `Bearer <workload token>` for an agent bound to an issuer (Phase 26), on `/mcp` | call brokered tools; list the targets it is granted |
| **admin** | human | `X-API-Key` (bootstrap, accepted only until the first administrator exists: Phase 29) or a per-user token | manage targets, credentials, agents, grants, users; read audit; approve (superuser) |
| **approver** | human | per-user token | read inventory and audit; decide parked calls |
| **auditor** | human | per-user token | read inventory and audit |

An **agent key carries an accountable human owner**, mandatory at creation. Separation of
duties rests on it: the owner may not approve their own agent's call. Accountability can be
transferred to another human, and four-eyes follows it (Phase 19). Since Phase 26 an agent
may instead be **bound to a workload identity**: a token from an issuer the operator trusts (a
Kubernetes service account, a SPIFFE JWT-SVID, an OIDC provider) whose subject is the binding
authenticates it, no key exists to copy, and policy sees `caller.identity_kind: jwt`. With a
resource configured (Phase 28) PAMvMCP is an OAuth 2.1 protected resource: such tokens must
name it as their audience, and their scopes (`pam:inventory`, `pam:tools`) bound what they may ask.

Since Phase 65 a credential need not be a bearer. An agent registered with a public key, or a
token its issuer bound to one, is accepted only with a **proof of possession** (DPoP, RFC
9449): a short JWT the client signs for each request with a private key it never sends, used
once. A copy of the key or the token without that private key is refused, policy can require
the proof (`caller.proof`), and the record says which calls carried one.

Since Phase 62 such a token is **read exactly**. The front door takes an access token by its
declared type and nothing else an issuer signs with the same keys. A token minted for a person
may name the agent acting for them at another issuer (`act.iss`): the agent is then bound by
that issuer and its subject together, the same name elsewhere is another agent, and each is
revoked by its own issuer. The actors a token passed through before the agent are recorded on
every row and never decided on. A SPIFFE trust domain can be trusted by its bundle directly,
whose JWT-SVID authorities, and only those, verify that domain's JWT-SVIDs.

Since Phase 31 an orchestrating agent can **delegate**: the `delegate` tool, under policy, mints
a short-lived bearer for a registered sub-agent, narrowed to tools the orchestrator may call
itself. The sub-agent authenticates as itself with the chain attached (RFC 8693 `act`, written
flat as `orch>worker`): it reaches only targets every agent in the chain holds, every record of
its calls names the chain and the root owner, policy sees `caller.delegator`, and no owner of an
agent in the chain may approve its call. The chain is re-checked on every request, so stopping
any agent above the sub-agent stops the sub-agent too; nothing is cached.

Since Phase 37 an agent on Kubernetes can also be **found**: PAMvMCP lists the workloads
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

Since Phase 23 a grant may be **time-bound**. An administrator makes one with an expiry, or an
agent asks for one: `request_access {target, minutes, justification}` is an ordinary brokered
call, so policy says who may ask for what and for how long, `require_approval` puts a human in
the loop who sizes the window by approving, and the grant records who issued it (the approver,
or `policy:<rule>`) and why. `release_access` hands it back when the task is done; otherwise the
expiry ends it, and from that instant the target is invisible and unreachable on every replica,
before any sweep runs. This is zero standing privilege as the vendor platforms describe it:
privilege that exists only for the duration of a task.

## 5. The two brokering modes

### 5.1 Native tools — PAMvMCP is the tool

The broker itself performs the privileged action with the vaulted credential. `db_query` runs
one SQL statement with the vaulted role password, in a READ ONLY transaction unless policy let
the agent ask for `read_write`. With an `ephemeral_role` credential (Phase 35) the vaulted login
is not the one the statement runs as: it creates a role for the call, a member of a template
role, valid for minutes, and drops it after, so on the database there is no standing login that
can do what the agent did, and the role's name is the call's id. `ssh_exec` was the first: the agent asks for `{target, command}`; PAMvMCP checks the grant, runs the command
guard, writes the chain event, decrypts the credential, dials the machine, runs exactly that
command, and returns `{output, exit_code, truncated}`. The credential exists in memory for the
length of the dial and appears in no result, log or audit row. With an `ssh_ca` credential
(Phase 34) nothing the host accepts is stored at all: the vaulted authority signs a certificate
for that one call, valid for minutes, and the host's own log names the call that used it.

Where a password must stay, it need not stay the same (Phase 36). An administrator, or a review
finding past `PAM_ROTATE_AFTER_DAYS`, rotates it **on the target**: PAMvMCP logs in with the
vaulted password, keeps that session, sets a new password nobody sees over it (on a host through
`chpasswd` on standard input, on a database as a SCRAM verifier), proves the new one with a fresh
login and only then swaps the vault row, on condition that it still holds what the rotation
opened. A failure after the change puts the old password back over the held session; the record
names what state the target was left in, and the one state a human must repair (`unknown`) is
alerted.

`http_call` (Phase 33) brings the same shape to the APIs an agent would otherwise be handed a
token for. The administrator registers the base URL and an **allow list** of method + path
patterns: the boundary BeyondTrust describes as "which services … an agent may connect to",
written down per target. The agent names a method and a path; nothing it sends is ever parsed as
a URL. The path is decoded and checked segment by segment (no `..`, no empty segment, no encoded
separator, no `@`), matched against the list, and re-encoded onto the base, so the request can
only go to the registered origin, and a redirect is handed back rather than followed, so the
injected token cannot be carried elsewhere either. A miss on the list is a security event with
the same weight as a blocked command.

The Kubernetes tools (Phase 40) take the shape to a cluster, the environment an SRE agent most
often wants a kubeconfig for. The target is an API server and its CA; the credential a
service-account token; and the grant, besides naming the agent, names the **namespaces** it opens.
Three tools read objects, read logs and restart a workload; none takes a path, a verb or a
subresource: PAMvMCP builds every request from a fixed table of diagnostic kinds and names that
passed their rule, so a secret, an `exec`, an `attach`, a port-forward or a proxy cannot be asked
for at all. The token's own RBAC stays the outer boundary; the table and the grant's namespaces are
the inner one PAMvMCP enforces and records, a call outside the namespaces weighing what a blocked
command weighs. A restart writes the call's id into the pod template, so the cluster's own record
names the PAMvMCP call that rolled it.

`winrm_exec` (Phase 41) brings `ssh_exec`'s shape to Windows hosts, over WinRM/HTTPS with a local
account's password. Windows adds one twist to the guard: on cmd.exe and PowerShell the text of a
command is not always what runs (`sh^utdown` runs `shutdown`; `-EncodedCommand` hides a script in
base64), so a pattern, and a human approving a parked call, would read one thing while another
executes. PAMvMCP refuses those constructs outright before the deny list, and matches the list
without regard to case. Basic authentication sends the password in every request, so there is no
plaintext WinRM at all; each call is one shell, deleted even after a timeout.

`db_query` reaches SQL Server too (Phase 42), with a twist of its own: T-SQL needs nothing between
two statements, so no reading of the text can say there is only one. PAMvMCP asks the server: it
compiles the statement under `SHOWPLAN_XML`, which runs nothing, and runs it only if the server's
own parse found exactly one data statement of a type the mode allows. SQL Server has no read-only
transaction either, so read_only is a person on the database, not a flag: the credential names a
read-only user, the session becomes that user before the statement is even compiled and cannot
step back, the login asks for a read-only replica, and the transaction is rolled back whatever
happens. The whole session, login included, is under TLS; there is no plaintext mode.

### 5.2 Upstream MCP gateway — PAMvMCP fronts the tool

Many privileged capabilities already come as MCP servers (a database server, a cloud
provider's server, an internal tools server) and each wants a credential the agent should not
hold. An administrator registers such a server as a **target of kind `mcp`** with its
credential vaulted. PAMvMCP connects to it as an MCP client, discovers its tools and **pins**
them (a hash of names, descriptions and input schemas). Each upstream tool becomes a brokered
tool named `<target>__<tool>`, listed to agents that are granted the target and that policy
could ever allow, and governed by the same rule engine as a native tool. On an allowed call the
broker forwards the arguments to the upstream with the vaulted credential injected as a header
and returns the upstream's result. With an `oauth_client` credential (Phase 27) the vaulted
secret is a client-credentials registration: inside each call PAMvMCP mints a short-lived token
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
    opt session recording on (Phase 32)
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

While the **kill switch** (Phase 22) is engaged, step 1 is answered `denied` before policy, step
4 is refused with 409 and the call stays parked, and step 8 answers `failed` without spending the
token. A stop loses nothing in this flow; releasing it lets the flow continue where it was. Killing
one agent instead withdraws its parked calls outright and suspends its key on every replica.

When the session is **for a person** (Phase 47), every row above carries `user:`, the queue and
the card at step 4 show for whom the call was made, and step 5 refuses that person as it refuses
the owner: the one who asked through the agent is not the second pair of eyes.

If the call's **target is disabled** (Phase 46) when step 4 comes, the decision is taken and
recorded, step 7 refuses instead of executing, the approver reads why, and the agent collects the
refusal an agent without the target gets.

Step 8 is a tool (Phase 45), because a standard MCP client can call tools and send no other
method; `broker/resume` is the same step for a client that can. The front door answers it without
the broker's loop: the token is a bearer and is recorded nowhere, and no rule decides who may
collect, since the token is bound to the agent that parked the call. Before step 4 the same call
answers `pending_approval` and the token stays alive, so the agent polls; nothing is pushed to
it. `withdraw_call` cancels the call instead, any time before step 4.

With **decision links** (Phase 38) step 4 can come from chat: the alert carries one link per human the rule names, signed for this call and stored only as a hash; the human's POST is spent once and then runs exactly the console's checks under that human's name. The link is a credential for one decision: who holds it decides as its human until the call's window closes, which is why the manual asks for per-human delivery.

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

A policy change can be rehearsed before it lands (Phase 20): a human judges one would-be call
under the live rules, or replays the recorded calls through a candidate file and reads exactly
which verdicts would change and which candidate rules nothing ever reached. The rehearsal uses
the same loader, the same caller projection and the same gates as a real call, and it runs
nothing, chains nothing and counts against no agent.

Since Phase 64 a rule can speak about more than one call, and only ever to narrow. `after`
names an earlier call that must not have happened, in the same run or for the same person,
within a window: the audit chain is read to decide, and a chain that cannot be read denies.
`monitor: true` records what a rule would have done and lets the call meet the rules after it.
`budget` bounds the calls an allow rule lets one agent make in a window, counted and bounded in
one step across replicas. And a `taint:` section names the tools whose output nobody vouches
for and the tools that are privileged: once a run has executed one of the first, its calls to
the second wait for a human, whatever rule allowed them.

## 8. Deployment shapes

- **N containers, one database.** `pam-broker` + PostgreSQL, run under **Docker or Kubernetes**;
  no virtual appliance and no host installation are offered. Replicas share nothing but the
  database: chain keys under custody, parked calls and sealed outcomes in the store, the chain
  append advisory-locked, upstream pins read through the store at every request, and MCP
  session ids signed under a shared key so no replica needs affinity. The in-memory store is for demos and tests only.
- **Split listeners.** `PAM_LISTEN_ADDR` (admin + console) and `PAM_MCP_ADDR` (agents) can
  sit on different interfaces; `PAM_MCP_ADDR=off` runs an administration-only instance.
- **TLS** natively (`PAM_TLS_CERT/KEY`) or terminated in front; `PAM_REQUIRE_HTTPS` refuses
  plaintext. Upstream MCP servers must be `https://` unless explicitly allowed.
- **KEK outside the database.** `PAM_MASTER_KEY` for development; a KMS/HSM KEK is the
  intended production shape.

## 9. Change log

| Date | Change |
| --- | --- |
| 2026-12-04 | **PAMv2, Phase 0.** Nothing in the picture changes. PAMvMCP is now the agent broker of PAMv2, in one repository and one Go module with PAMv1, which is its server; §1 "How this differs from PAMv1" links to that server's page. |
| 2026-12-01 | **Phase 69 (v0.1.70).** The review of Phases 62–68 (gaps G75–G78). Nothing in the picture changes; one rule is restated across it: what PAMvMCP holds a check to is something PAMvMCP knows, not something the other side says (an address in a `Host` header, a sentence in an upstream's error), and a failure on the operator's side is never an agent's. |
| 2026-12-01 | **Phase 68 (v0.1.69).** An external decision point. An optional new dependency in the path of every call: with `PAM_AUTHZEN_URL` set, each call PAMvMCP's own policy does not deny is also evaluated by an AuthZEN policy decision point, and both must permit. It can only refuse, and its silence refuses; so its availability becomes the front door's. Nothing about the trust zones changes: it receives who, which tool and under which rule, and the arguments only if the operator says so. |
| 2026-12-01 | **Phase 67 (v0.1.68).** Approvals on the approver's phone. One more outbound flow from the control plane to an identity provider it is already a client of: a parked call is put to the humans who may decide it on their own authenticator (CIBA, poll mode), by the subject each proved, and a completed authentication is taken as their approval through the same decision path as the console (§6.2). The requester's side is untouched: the question never travels toward the agent or its client. |
| 2026-12-01 | **Phase 66 (v0.1.67).** Parked calls as MCP tasks. No new zone or flow: a client that declares the Tasks extension is given the same parked call under the protocol's own name for waiting, polls and cancels it with the protocol's methods, and collects the same outcome once; the human's decision stays out of band (§6.2). A client that can open a URL is sent to the console when the session's user has no login on a per-user upstream. |
| 2026-12-01 | **Phase 65 (v0.1.66).** Credentials that are not bearers (§4). No new zone or flow: the front door checks a proof of possession beside the credential it already verified, and remembers each proof, across replicas, for the minute it could be replayed in. |
| 2026-12-01 | **Phase 64 (v0.1.65).** Policy across calls (§7). No new zone or flow: the broker asks the same engine, now with the record of earlier calls and the run's taint in hand, spends a rule's budget before the call it lets through, and marks a run before an untrusted tool runs. |
| 2026-12-01 | **Phase 63 (v0.1.64).** Fetches that cannot be turned inward. No new zone, and one flow narrowed: the requests an OAuth login makes on an upstream's word (its metadata, its authorization server, that server's endpoints) no longer reach an address inside the operator's network that the operator did not vouch for, and connect only to the address they checked. An upstream's client-credentials client may sign with PAMvMCP's client key instead of holding a secret. |
| 2026-12-01 | **Phase 62 (v0.1.63).** Tokens read exactly (§4). No new zone or flow: the same verifier now holds a bearer to an access token's type, binds an actor by its own issuer, records the actors before it, and reads a SPIFFE trust domain's bundle where it read a key set. |
| 2026-12-01 | **Phase 61 (v0.1.62).** The seventh review (G69–G73). No new zone or flow: an approval is now held to the version of the tool it was asked against, a poll renews its run, and the sweep of per-call logins says what it cannot drop. |
| 2026-12-01 | **Phase 60 (v0.1.61).** No standing credential for Kubernetes or SQL Server. No new zone or flow: per call, PAMvMCP asks the cluster's API server for a token (TokenRequest) before the call it already makes there, and creates and drops a login on the SQL Server it already reaches; a minute sweep retries drops that failed. |
| 2026-12-01 | **Phase 59 (v0.1.60).** What each agent uses. No new zone or flow: the map and the least policy are read from the chain the broker already writes; an hourly sweep acts on idle agents; detection rules ship beside the deployment for the SIEM the stream already reaches. |
| 2026-12-01 | **Phase 58 (v0.1.59).** Approve the plan, not each call. No new zone or flow: a plan is a tool call through the same front door and broker, parked through the same approval; its approved steps run as calls do, each named on the record. Policy is asked again at every approval, so a policy reload takes effect on calls already waiting. |
| 2026-11-30 | **Phase 57 (v0.1.58).** Ending a session from outside. One new inbound flow: an identity provider pushes Security Event Tokens to the administration listener's public address (`/api/signals`), unauthenticated but each verified by the issuer's keys. A stop for one run is a new incident act beside the kill switch and the target stop. |
| 2026-11-30 | **Phase 56 (v0.1.57).** PAMvMCP as an OAuth client by the rules of MCP 2026-07-28. One new flow: an authorization server fetches PAMvMCP's client metadata document and key set from the administration listener's public address (`/oauth/client.json`, `/oauth/jwks.json`), so that address must be reachable from it for that kind of login. |
| 2026-11-30 | **Phase 55 (v0.1.56).** The front door speaks MCP 2026-07-28 beside the earlier revisions, at the same address, and so do `/admin/mcp` and the gateway's client. No new zone or flow: a modern request crosses the same boundary, authenticated on its own; the `Origin` check now guards both MCP doors; a run is a session or a credential's modern run. |
| 2026-11-30 | **Phase 54 (v0.1.55).** The review of Phases 52–53 (G64–G68). No change to zones or flows: each start's cookie is its own and is scoped under the public address's path, the console reaches the API relative to the page, and a human's restarts reuse the OAuth client they registered. |
| 2026-11-30 | **Phase 53 (v0.1.54).** A login only its human can complete: the login component row. No change to zones or flows; the login callback now needs the cookie of the browser that started it. |
| 2026-11-30 | **Phase 52 (v0.1.53).** A proof of who the person behind a session is: one component row. The administration listener gains an unauthenticated callback that the provider sends the human's browser to (`/api/signin/callback`); PAMvMCP becomes an OpenID Connect client of the issuers that declare sign-in, reached over the issuer's own TLS roots. No other change to zones or flows. |
| 2026-11-30 | **Phase 51 (v0.1.52).** The review of Phase 50 (G60–G63). No change to zones or flows: a per-user upstream connection is chosen by the person's `sub` and issuer, and policy can read that issuer (`caller.user_issuer`). |
| 2026-11-28 | **Phase 50 (v0.1.51).** Who the person behind a session is: one component row; §6.2 the decision excludes the person the call is for, by the binding of who they are and not only by the name in the token. No change to zones or flows. |
| 2026-11-28 | **Phase 49 (v0.1.50).** The review of Phases 45–48 (G56–G59). No change to zones, components or flows: a lease and a sweep were sized to what they cover, and a page and a message say what they should. |
| 2026-11-28 | **Phase 48 (v0.1.49).** Upstreams that need a login: one component row. Zone 3 gains a party PAMvMCP talks to on its own behalf, the upstream's authorization server, named by the upstream; the administration listener gains one route a browser reaches without a key (the callback), whose only credential is a signed single-use state. Zone 1 still never holds a token of zone 3. |
| 2026-11-28 | **Phase 47 (v0.1.48).** The human behind a session: one component row; §6.2 four-eyes covers the person a call was made for. No change to zones. The actor is still the agent and the accountable human still its owner; what is new is a third party the record names, taken from a token the operator's identity provider signed and from nothing the agent says. |
| 2026-11-28 | **Phase 46 (v0.1.47).** A stop for one target, the third incident stop beside the kill switch and the per-agent kill: one component row; §6.2 says what happens to a call parked for a target that is then disabled. No change to zones. The authorization a call needs is unchanged; what a target's row can now also say is that nobody reaches it. |
| 2026-11-28 | **Phase 45 (v0.1.46).** Approvals from a standard MCP client: collecting and withdrawing a parked call are tools (`collect_result`, `withdraw_call`) as well as methods. No change to zones; one component row; §6.2 step 8 is a tool call, answered outside the broker's loop. |
| 2026-11-28 | **Phase 44 (v0.1.45).** The review of Phases 31–43 (G50–G55). No change to zones or components. One property is added to every flow in §6: what is recorded after an execution or a decision no longer depends on the agent or the approver staying connected. |
| 2026-11-22 | **Follow-ups (v0.1.44).** The toolchain past GO-2026-6859 and what the first live SQL Server runs found in `db_query` (a SELECT that reads no table, a write refused at plan time). No change to zones or flows. |
| 2026-10-23 | **Phase 43 (v0.1.43).** Evidence packs and posture (§3): the record crosses out of Zone 1 to an auditor as a signed file checked offline, the trust anchored in a key archived out of band and carried forward by the signer lineage; a posture report over the inventory. No new zone and no new inbound flow; one outward artefact named. |
| 2026-10-23 | **Phase 42 (v0.1.42). SQL Server databases join Zone 3 as native targets of `db_query`: one connection per call under TLS with the login's password opened per call, the server's own parse admitting one statement, read_only held by a read-only user the session becomes; §2, §3 and §5.1 extended. No new zone. |
| 2026-10-23 | **Phase 41 (v0.1.41). Windows hosts join Zone 3 as native targets (`winrm_exec`): one command per call over WinRM/HTTPS with the password opened per call, the guard refusing Windows evasions before the deny list, one shell per call; §2, §3 and §5.1 extended. No new zone. |
| 2026-10-23 | **Phase 40 (v0.1.40).** Kubernetes API servers join Zone 3 as native targets (`k8s_get`, `k8s_logs`, `k8s_rollout_restart`): the service-account token opened per call, a grant scoped to namespaces, a fixed table of kinds and no path an agent can shape; §2, §3 and §5.1 extended. No new zone. |
| 2026-10-22 | **Phase 39 (v0.1.39).** SIEM streaming (§2, §3): the trail leaves the control plane as OCSF to the operator's SIEM, pushed rather than pulled, at-least-once from one replica at a time, with nothing in a request waiting on it. No new zone; one outward flow named. |
| 2026-10-22 | **Phase 38 (v0.1.38).** Approval channels (§3, §6.2): the human in the loop can decide from Slack, Teams or a relay's message through a signed single-use link that carries no key and passes the console's gates at the click; cards render agent text as plain text. A new store table; no new zone: the link endpoint is on the administration listener. |
| 2026-10-22 | **Phase 37 (v0.1.37).** Kubernetes discovery (§3, §4): the shadow agents of the one environment PAMvMCP runs in, found through the API server with its own service account and bound to agents by their service-account subject on an administrator's request. A new outbound flow from PAMvMCP to the API server (read-only: list pods); no new zone. |
| 2026-10-22 | **Phase 36 (v0.1.36).** Rotation on the target (§3, §5.1): a vaulted password on an ssh or postgres target is changed where it is used and in the vault together, proven by a fresh login before the vault moves, put back otherwise; the reviews turn old passwords into findings that revoke by rotating. No new zone; the ssh and database connectors now serve an administration-only instance too. |
| 2026-10-22 | **Phase 35 (v0.1.35).** Ephemeral database roles (§3, §5.1): a database target can hold a login that only mints a per-call role in a template, so no standing database login exists; connections name the agent and call to the server. No change to zones; the database leg of §5.1 gains a create and a drop around the statement. |
| 2026-10-22 | **Phase 34 (v0.1.34).** SSH certificates (§3, §5.1): a host can trust PAMvMCP's vaulted authority instead of holding a password; every call signs its own short-lived certificate, recorded before it is presented. No change to zones; the credential leg of §6.1 signs instead of injecting. |
| 2026-10-22 | **Phase 33 (v0.1.33).** HTTP APIs join Zone 3 as native targets (`http_call`): one request per call to the registered origin, inside the target's allow list, the token injected per call; §2, §3 and §5.1 extended. No new zone. |
| 2026-10-22 | **Phase 32 (v0.1.32).** Session recording (§1, §3, §6.1): with a retention set, the result the agent received is sealed beside the chain row that digests it, readable by auditors per run, every read recorded. A new store table; no change to zones. |
| 2026-10-22 | **Phase 31 (v0.1.31).** The sub-agent of Zone 0 is real (§2, §3): a delegated bearer an orchestrator mints under policy, narrowed to its own tools and the chain's targets, the chain on every record, stopped with anything above it. No new zone or flow: the same front door, the same broker loop. |
| 2026-10-22 | **Phase 29 (v0.1.28).** Custody rotation (§3, §4): the master key re-wraps all-or-nothing and is checked at start, the head signer rotates with an endorsed lineage every replica follows, the bootstrap key is bootstrap only. No change to zones or flows. |
| 2026-10-22 | **Review fixes (v0.1.30).** G40–G49 closed: database results are redacted, an operator stop is not agent risk, workload login cannot be stalled by one issuer, signer rotation is a compare-and-swap. No change to zones or flows. |
| 2026-10-22 | **Phase 30 (v0.1.29).** A human's own assistant joins Zone H as an MCP client of the administration path (§2): it reads with the human's token and writes nothing. §3 extended. Zone boundaries unchanged: the agent listener never carries the surface. |
| 2026-10-22 | **Phase 22 (v0.1.21).** The kill switch (§3, §6.2): one cluster-wide stop and a per-agent kill, persisted in the store and honoured by every replica within a second; a stop refuses, it never loses a parked call. No change to zones. |
| 2026-10-22 | **Phase 19 (v0.1.18).** The agent registry (§3, §4): context an administrator records reaches policy as two caller attributes; accountability moves with four-eyes; retirement is a terminal, replica-wide decommissioning step. No change to zones or flows. |
| 2026-10-22 | **Phase 23 (v0.1.22).** Just-in-time access (§3, §4): grants can expire, an agent can ask for a window and hand it back, a human sizes it by approving, and nothing standing is left behind. No change to zones; the grant flow is the approval flow of §6 with a grant as the side effect. |
| 2026-10-22 | **Phase 20 (v0.1.19).** Policy rehearsal: a human can judge one would-be call under the live rules and replay the recorded calls through a candidate file before it lands; §3 and §7 extended. No change to zones or flows. |
| 2026-10-22 | **Phase 21 (v0.1.20).** A guardrail on the way out: the credential PAMvMCP opened for a call, and anything shaped like a secret, is removed from the result before the agent sees it, whatever the host or upstream printed; the count is in the chain and the operator hears about it. One new component (the redactor) inside the control plane; no change to zones. |
| 2026-10-22 | **Phase 26 (v0.1.25).** Workload identity (§3, §4): an agent may be bound to a trusted issuer and subject instead of holding a key; the token is verified against the issuer's published keys and the configured audience, then resolved to the agent, and policy can insist on it. No change to zones or flows: the same front door, the same bearer header. |
| 2026-10-22 | **Phase 24 (v0.1.23).** Risk signals: the record scores the agent and, at a threshold the operator sets, the broker's own containment step (disable, withdraw, audit, alert) runs without a human; §3 extended. No change to zones or flows. |
| 2026-10-22 | **Phase 25 (v0.1.24).** Access reviews: governance as a live read of the inventory rather than a campaign; a human's only persistent mark is the decision to keep a finding; §3 extended. No change to zones or flows. |
| 2026-10-22 | **Phase 27 (v0.1.26).** Secretless upstreams: the gateway's injected bearer can be a token minted per call from a vaulted client-credentials registration, so zone 3 never holds a static secret of PAMvMCP's; §3 and §5.2 extended. No change to zones. |
| 2026-10-22 | **Phase 28 (v0.1.27).** OAuth 2.1 protected resource on the agent zone: discovery metadata, resource-bound tokens, scopes gated before dispatch (§4). No new zone or flow. |
| 2026-10-21 | **Phase 18 (v0.1.17).** A second self-audit closed one commit at a time: what an agent declares about itself is bounded before it is kept, the two forms of re-initialize are refused alike, a parked call the chain cannot show is not parked, and the toolchain is pinned past an advisory. No change to zones or flows. |
| 2026-10-19 | **Phase 17 (v0.1.15).** The Low findings close one by one; policy and deny-list changes now reach a running fleet without a restart, refused when broken. |
| 2026-10-19 | **Phase 16 (v0.1.14).** The database leg gets its tripwire and server-side bound; verification and listing page; readiness means the store answers; CI proves the HA claim where it is enforced. Every High and Medium audit finding is closed. |
| 2026-10-19 | **Phase 15 (v0.1.13).** Bounding: every door throttles failures, every result is bounded for real, one agent cannot fill the shared queue, and an execution is recorded as what the target did regardless of who stayed connected. |
| 2026-10-19 | **Phase 14 (v0.1.12).** The HA claim holds for the two things that still lived in one process: the upstream tool registry and MCP sessions. Owner offboarding reaches the agents. |
| 2026-10-19 | **Phase 13 (v0.1.11).** Chain fidelity: the authoritative record now binds the complete arguments and result of every call, and no approved execution can appear without its decision row. |
| 2026-10-19 | **Phase 12 (v0.1.10).** Review pass; no change to zones or flows. Run provenance is now inside the tamper-evident chain. |
| 2026-10-19 | **Phase 11 (v0.1.9).** Runs: what a human session recording gives PAMv1, the per-session chain view gives PAMvMCP (§1 "How this differs"). |
| 2026-10-19 | **Phase 10 (v0.1.8).** PostgreSQL databases join Zone 3 as native targets (`db_query`); §5.1 extended. |
| 2026-10-19 | **Phase 9 (v0.1.7).** The control plane is replica-safe: parked calls and sealed outcomes move into Zone 2; §8 deployment shape updated. |
| 2026-10-19 | **Phase 8 (v0.1.6).** Containment and verification ship; every planned phase is now live. |
| 2026-10-19 | **Phase 7 (v0.1.5).** Zone 2 is real: PostgreSQL behind one contract suite; the deployment shapes in §8 ship as Compose and Kubernetes manifests. |
| 2026-10-19 | **Phase 6 (v0.1.4).** The console ships on the administration listener; Zone H now has its intended front end. |
| 2026-10-19 | **Phase 5 (v0.1.3).** The upstream MCP gateway ships; §5.2 and §6.3 are live. Drift is checked per call against the live tool list. |
| 2026-10-19 | **Phase 4 (v0.1.2).** The human in the loop ships; §6.2 is live. Four-eyes binds administrators too. |
| 2026-10-19 | **Phase 3 (v0.1.1).** The first native tool ships: `ssh_exec` with just-in-time injection and the command guard; §5.1 is live. Deployment shape fixed to Docker/Kubernetes only (§8). |
| 2026-10-19 | **Phase 2 (v0.1.0).** The agent front door ships: identity, policy, broker, chain, Streamable HTTP. Zones unchanged; §6.1 is now the live flow. |
| 2026-10-19 | **Phase 1.** Inventory, vaulted credentials, agent keys with a mandatory human owner, grants, three human roles and the admin API ship. No change to zones or flows. |
| 2026-10-19 | **Phase 0.** Initial design: agent-only PAM, two brokering modes (native tools, upstream MCP gateway), three human roles, zero standing access by default, split listeners. Vault, config, logging and the binary ship; Phases 1–8 documented as the build plan. |
