<h1 align="center">PAMvMCP</h1>

<p align="center"><strong>Privileged Access Management for AI agents.</strong><br>
An MCP server that stands between your agents and everything privileged they want to touch,
and never hands them a credential.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="../docs/history/PAMvMCP-CHANGELOG.md"><img alt="Release" src="https://img.shields.io/badge/release-v0.1.70-2c6d5c.svg"></a>
<a href="../LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://modelcontextprotocol.io"><img alt="MCP" src="https://img.shields.io/badge/MCP-2026--07--28%20%2B%20earlier-7c3aed.svg"></a>
</p>

> ⚠️ **Alpha · for learning purposes.** PAMvMCP is an educational project. It has not been
> audited by anyone outside the project and is **not** production-ready. Read it, run it,
> learn from it, contribute to it. Do not trust it with real privileged credentials yet.
>
> 🟢 **Living document**, updated in the same change as the code ([docs hub](docs/README.md)).
>
> 🧭 **This is the agent broker of [PAMv2](../README.md).** PAMvMCP was a repository of its own
> until 2026-12-04; it is now the `agentbroker/` tree of PAMv2, in one Go module with the
> [server](../docs/SERVER.md). The name PAMvMCP stays on this tree's documents until the
> [roadmap](../ROADMAP.md) merges the two programs. Paths and commands on this page are
> relative to `agentbroker/`; `go.mod` and the CI workflow are at the repository root.

---

## TL;DR

- **What it is**: an MCP server, in Go, that brokers every privileged tool call an AI agent
  makes. It holds the credentials in a vault; the agent gets the result and never the secret.
- **How one call goes**: a verified agent → the tool's argument schema → policy over caller,
  tool and arguments (first match wins, no match is a deny) → a row in a hash-chained audit trail
  **before** anything runs → the call executed server-side with the credential opened just in
  time → the result redacted and bounded. A rule can park the call until a human approves it;
  the agent then fetches the outcome with a tool, from any standard MCP client.
- **What an agent can reach**: `ssh_exec`, `db_query` (PostgreSQL and SQL Server), `http_call`,
  `k8s_get` / `k8s_logs` / `k8s_rollout_restart`, `winrm_exec`, and the tools of any upstream
  MCP server, pinned and re-checked on every call. Nothing without a grant.
- **Who does what**: agents call tools; humans administer, approve and audit, from a REST API
  and a green-screen console. There is no human session proxy.
- **Which MCP**: the stateless 2026-07-28 revision, request by request, and the earlier ones
  (2025-11-25 down to 2024-11-05) through `initialize` and a session, at the same address. The
  gateway speaks each upstream's era.
- **Status**: **v0.1.70** · Phases 0–69 shipped · no phase planned · 15 native tools ·
  7 kinds of target. Alpha and educational: not audited, not production-ready.
- **Run it**: Docker Compose or Kubernetes, on PostgreSQL ([Quick start](#quick-start)).
- **Read next**: [How it works](docs/HOW-IT-WORKS.md) → [Manual](docs/MANUAL.md) →
  [Roadmap](../docs/history/PAMvMCP-ROADMAP.md).

The status line is held to `CHANGELOG.md`, `ROADMAP.md`, the tool registry and the target kinds
by `go test ./internal/repodocs`.

## The problem

You gave an agent a shell on a production box, a database password, or a token for the cloud
account, because that is how it gets work done. Now the agent is one prompt injection, one
poisoned tool description, one bad model update away from using that credential for something
you never asked for. And when it does, the record of what happened is whatever the agent felt
like telling you.

## The idea

> **Trust the chokepoint, not the agent.**

PAMvMCP is the chokepoint. It is an [MCP](https://modelcontextprotocol.io) server. Your agent
connects to it like any other MCP server and sees a list of tools. Behind each tool is a
privileged thing: a command on a machine, a query against a database, a request to an HTTP API,
a read or a restart on a Kubernetes cluster, a command on a Windows host, a call into another MCP server that holds a cloud
account. PAMvMCP holds every credential itself, in a vault.

For every single tool call, PAMvMCP:

1. **verifies who is calling**, from the agent's own key, never from anything the agent claims;
2. **checks the arguments against the tool's declared schema**, so nothing undeclared, missing,
   mistyped or empty slips past a rule;
3. **decides from policy** over the caller, the tool and its arguments. First match wins. No
   match is a deny. A rule can say *allow*, *deny*, or *a human has to approve this one*;
4. **writes the intent to a hash chain before anything runs**, and refuses to run if it cannot;
5. **executes server-side with the credential opened just in time**, and hands back only the
   result.

The agent never sees a secret. Its compromise is bounded by what policy allows, not by what it
decides to attempt.

## What it looks like

An administrator onboards a machine and an agent, and grants one to the other:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets     -d '{"name":"web-01","host":"10.0.0.5"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials -d '{"username":"root","secret":"…"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/users       -d '{"username":"alice","role":"approver"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents      -d '{"name":"sre-copilot","owner":"alice"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/grants -d '{"agent":"sre-copilot"}'
```

The agent speaks plain MCP:

```json
→ {"jsonrpc":"2.0","id":1,"method":"tools/call",
   "params":{"name":"list_credentials","arguments":{"target":"web-01"}}}

← {"jsonrpc":"2.0","id":1,"result":{
     "isError":false,
     "structuredContent":{
       "call_id":"5f1e…","tool":"list_credentials","status":"executed","rule_id":"creds",
       "result":{"target":"web-01","credentials":[{"id":2,"username":"root","kind":"password"}]}
     }}}
```

And the policy that decided it is a few lines of YAML:

```yaml
rules:
  - id: creds
    tool: list_credentials
    agents: [sre-copilot]
    effect: allow

  - id: prod-ssh-needs-a-human
    tool: ssh_exec
    when: { args.target: { in: [prd-db-01] } }
    effect: require_approval
    approvers: [sre-oncall]
    ttl_seconds: 300
```

Everything above landed in a hash-chained audit trail with the agent, its accountable human
owner, the rule that matched, the declared client, and a digest of the result. With session
recording on (`PAM_RESULT_RETENTION_DAYS`), the result itself is kept vault-sealed for auditors,
exactly as the agent received it, and checked against that digest on every read.

## Architecture

```mermaid
flowchart TB
    subgraph REQ[" Requesters · untrusted "]
        direction LR
        AGENT["AI agent · MCP client<br/>Claude Code · IDE agents · orchestrators"]
    end

    subgraph HUM[" Humans · administer, approve, audit "]
        direction LR
        ADM["Administrator"]
        APR["Approver"]
        AUD["Auditor"]
    end

    subgraph CP[" PAMvMCP control plane · trusted "]
        direction LR
        MCP["MCP front door<br/>Streamable HTTP · agent keys"]
        POL["Policy engine<br/>caller · tool · args"]
        BRK["Broker<br/>JIT execution · approvals"]
        VAULT["Vault<br/>AES-256-GCM envelope"]
        AUDIT["Audit chain<br/>HMAC · signed head"]
        API["Admin REST + 5250 console"]
    end

    DB[("PostgreSQL")]

    subgraph TGT[" Targets "]
        direction LR
        LNX["Machines<br/>SSH"]
        PG["PostgreSQL<br/>databases"]
        UP["Upstream MCP servers<br/>clouds · SaaS · internal tools"]
        HTTP["HTTP APIs<br/>allow-listed method + path"]
    end

    AGENT --> MCP --> POL --> BRK
    ADM & APR & AUD --> API
    BRK --> VAULT & AUDIT
    API --> VAULT & AUDIT & DB
    VAULT & AUDIT --> DB
    BRK -->|"JIT credential"| LNX
    BRK -->|"JIT role password"| PG
    BRK -->|"JIT bearer / header"| UP
    BRK -->|"JIT bearer / header"| HTTP
```

Two ways to broker a privilege:

- **Native tools.** PAMvMCP *is* the tool: `ssh_exec` dials the machine with the vaulted
  credential (or, with an `ssh_ca` credential, a user certificate signed for that one call by a
  vaulted SSH certificate authority, so the host holds no password at all) and runs exactly the
  command the policy allowed; `db_query` runs one SQL statement
  on a PostgreSQL database with the vaulted role, read-only unless policy let the agent ask
  otherwise, or as a role created for that one call and dropped after it (no standing login);
  on SQL Server it runs exactly one statement by the server's own parse, a read as a dedicated
  read-only user, under TLS from the first byte of the login.
  A vaulted password that must remain is **rotated on its target**: changed on the host or
  database and in the vault together, proven by a fresh login first, put back otherwise.
- **Upstream MCP gateway.** PAMvMCP *fronts* another MCP server that holds a privilege: its
  tools are discovered, **pinned** (so a changed description cannot quietly re-instruct your
  model), namespaced `<target>__<tool>`, and brokered one call at a time with the upstream's
  credential injected and never returned.

Agents are registered by an administrator or **discovered**: on Kubernetes, PAMvMCP lists the
workloads labelled `pamvmcp.io/agent` with its own service account, shows which run unregistered
(shadow agents) and which registrations no longer run anything, and binds a running one to a new
agent in one call; from then on the workload authenticates with its own projected token.

Humans never connect *through* PAMvMCP. They have three roles, administrator, approver and
auditor, and a deliberately austere **AS/400 green-screen console** to use them from.

Everything the trail records also **streams to your SIEM** as OCSF: an HTTPS collector or syslog
over TLS, after a durable cursor that moves only once the SIEM took the batch, from one replica at
a time. A SIEM that is down stops the export, never a brokered call.

## Status

Built phase by phase, every phase functional end to end. Phases 0–54 have shipped; Phases 44,
49, 51 and 54 are the code reviews of Phases 31–43, 45–48, 50 and 52–53, recorded and closed in
[Security Gaps](docs/SECURITY-GAPS.md),
Phase 45 lets a standard MCP client finish an approval (`collect_result` and `withdraw_call`
are tools), Phase 46 stops one target without deleting it, Phase 47 puts the person behind a
session in policy and in the record, and Phase 48 fronts upstreams that take only an OAuth
login, and Phase 50 lets four-eyes recognise the person behind a session by who they are: an
administrator binds a human to the subjects they sign in with, and that human cannot approve
the calls made for them whatever id their token carries. Phase 51's review made a per-user
upstream connection one person's by `sub` and issuer, and gave policy `caller.user_issuer`.
Phase 52 lets a human prove that binding by signing in at the identity provider in the same
browser as their console, and an issuer require that only proven humans decide its users' calls.
Phase 53 makes an OAuth consent complete only in the browser that started the login, and a
per-user login the act of the human it is for. Phase 55 makes the front door and the gateway
speak the stateless MCP 2026-07-28 beside the earlier revisions: a request of that revision is
served on its own, its run keyed by the credential it was made with. Phase 56 makes PAMvMCP an
OAuth client by that revision's rules: its own Client ID Metadata Document and a signed
assertion instead of a client secret, the issuer of every authorization response checked, and a
step-up when an upstream says a login lacks a scope. Phase 57 ends a session from outside: an
approver stops one run, and an identity provider's Shared Signals (a revoked session, a disabled
account) take effect here at once. Phase 58 approves a plan rather than each call: an agent
states its exact calls and why (`request_plan`), a human approves the steps that need one
together, once, and each then runs once, in that run, inside the plan's window; policy is asked
again whenever an approved call runs, and the agent's registered purpose is a policy input and
is shown beside every call an approver decides. Phase 59 shows what each agent uses, from the
record: an activity map with each agent's privilege class, the narrowest policy that would have
allowed what was done (proposed and rehearsed, never applied), a signal on an agent's first use
of a tool on a target, idle agents noticed and disabled, and Sigma rules for the SIEM stream.
Phase 60 leaves no standing credential on Kubernetes or SQL Server: a service-account token
minted per call through TokenRequest, and a SQL Server login made for each call and dropped
after. Phase 61 reviewed Phases 55–60 and closed what it found one commit each (G69–G73),
replayed this year's incidents as tests, and remapped the threat model to the 2026 OWASP and
ATLAS lists. Phase 62 reads tokens exactly: only an access token is a bearer, by its declared
type; an agent a person's token names at another issuer is bound by that issuer too, and the
actors before it are on every row; a SPIFFE trust domain is trusted by its bundle. Phase 63
keeps the fetches an upstream's OAuth login makes PAMvMCP do out of the operator's network:
no loopback, private or cloud-metadata address on a server's word, and the connection pinned
to the address checked. Phase 64 lets policy speak across calls, only ever to narrow: an
earlier call that must not have happened (separation of duties), a rule on trial that records
and decides nothing, a budget per rule or tool, and a run that has read untrusted content
making its privileged calls only with a human. Phase 65 makes an agent's credential more than
a bearer where the agent can prove a key: a DPoP proof on every request, so a key or a token
copied out of a config file is refused without the private key it is bound to. Phase 66 gives
a client that speaks the MCP Tasks extension its parked call as a task to poll and cancel,
with the decision still a human's, out of band. Phase 67 puts a parked call to the humans who
may decide it on their own authenticator (CIBA), by the subject each has proven, and takes a
completed authentication as their approval. Phase 68 lets an organisation's own policy
decision point (AuthZEN) be asked about every call PAMvMCP's policy does not deny: both must
permit, and its silence refuses. Phase 69 reviewed that run and closed what it found (four
gaps, [recorded](docs/SECURITY-GAPS.md)). The run came from a deeper reading
([research](docs/RESEARCH-GATEWAYS-STANDARDS-2026-11.md)) and is complete; the
[roadmap](../docs/history/PAMvMCP-ROADMAP.md) plans nothing after it.
**Phases 19–43** are the agentic-PAM plan in the **[roadmap](../docs/history/PAMvMCP-ROADMAP.md)**, benchmarked on
2026-10-22 against Idira (Palo Alto Networks, the CyberArk estate) and BeyondTrust Pathfinder;
one tag each.

| Phase | What | Status |
|---|---|---|
| 0 | Vault, strict configuration, logging, the binary | ✅ |
| 1 | Inventory, vaulted credentials, agent keys with an accountable owner, grants, three human roles, admin API, audit | ✅ |
| 2 | Agent identity, policy engine, broker, audit chain, **MCP front door** | ✅ v0.1.0 |
| 3 | `ssh_exec`: just-in-time SSH execution, command guard, host-key pinning, proven against an in-process sshd that accepts only the vaulted password | ✅ v0.1.1 |
| 4 | Human in the loop: parked calls, approver groups, four-eyes with no admin exception, single-use resume tokens, stale-approval refusal | ✅ v0.1.2 |
| 5 | Upstream MCP gateway: pinned tools, `<target>__<tool>`, upstream schemas enforced, drift refused per call, credential injected and never returned | ✅ v0.1.3 |
| 6 | The 5250 console: keyboard-first green screen for administrators, approvers and auditors | ✅ v0.1.4 |
| 7 | PostgreSQL store behind one conformance suite; Docker Compose and Kubernetes manifests (the only supported deployments) | ✅ v0.1.5 |
| 8 | Hardening: per-agent rate limit and daily budget, chain verification and signed head, OCSF export, alert webhook | ✅ v0.1.6 |
| 9 | HA: parked calls and vault-sealed outcomes in the store, decision claim by row delete, any replica decides or collects | ✅ v0.1.7 |
| 10 | `db_query`: one SQL statement on a PostgreSQL target with the role password injected just in time; read-only enforced by the server, writes park for a DBA | ✅ v0.1.8 |
| 11 | Agent runs: one MCP session reassembled from the hash chain, as REST and a console screen | ✅ v0.1.9 |
| 12 | Review of 9–11: settled run counts, run provenance inside the HMAC, one home for action names | ✅ v0.1.10 |
| 13 | Chain fidelity: full argument and result digests, complete arguments stored by digest before policy, fail-closed approval rows | ✅ v0.1.11 |
| 14 | HA and lifecycle: upstream tools follow the store on every replica, stateless signed sessions, owner offboarding suspends agents, reserved usernames | ✅ v0.1.12 |
| 15 | Bounding and throttling: failed-auth throttling, chain-counted rate on by default, batch and per-agent parked caps, byte-bounded results, collection grace, detached execution | ✅ v0.1.13 |
| 16 | Database leg tripwire and server-side timeout, paged chain, readiness pings the store, CI proves the HA claim on Postgres and boots the image | ✅ v0.1.14 |
| 17 | The Low audit findings, one commit each: redaction, scoped approvals queue, withdraw, sweeps, hot reload, signed alerts, stricter schema gate, in-place key rotation | ✅ v0.1.15 |
| 18 | Second self-audit, one commit each: bounded client string and tool name, batched re-initialize refused, canonical owner, fail-closed pending row, approval rows name the agent, tuple `items` refused, toolchain pinned, listener timeouts | ✅ v0.1.17 |
| 19 | Agent registry: purpose, kind, environment, lifecycle with retirement, owner transfer; policy on `caller.agent_kind` and `caller.environment` | ✅ v0.1.18 |
| 20 | Policy simulation: evaluate one would-be call under the live policy, replay the recorded calls through a candidate policy and list the verdicts that would change, `-checkpolicy` for CI | ✅ v0.1.19 |
| 21 | Result guardrails: the credential the broker opened and secret-shaped values redacted from results, counted in the chain | ✅ v0.1.20 |
| 22 | Kill switch: per agent and global, persisted in the store, effective on every replica within a second; calls denied before policy, collections and decisions refused, nothing parked is lost | ✅ v0.1.21 |
| 23 | Time-bound grants and just-in-time access: `request_access` / `release_access` under policy, grants that expire and are absent everywhere at once, who granted and why | ✅ v0.1.22 |
| 24 | Risk signals: a per-agent score and level from the record, automatic suspension at a threshold | ✅ v0.1.23 |
| 25 | Access reviews: idle agents, unused and standing grants, orphans, old credentials; certify or revoke | ✅ v0.1.24 |
| 26 | Workload identity: JWT-bearing agents (OIDC, Kubernetes, SPIFFE) bound to issuer + subject | ✅ v0.1.25 |
| 27 | Secretless upstreams: `oauth_client` credentials minted per call, the static secret never reaches the MCP server | ✅ v0.1.26 |
| 28 | OAuth 2.1 protected resource: RFC 9728 metadata, the resource required in every token's audience (RFC 8707), `pam:inventory` / `pam:tools` scopes gated before dispatch | ✅ v0.1.27 |
| 29 | Custody rotation: `-rewrap` re-seals every vault token under a new master key in one transaction and the server refuses to start while one does not open; the head signer rotates with a signed hand-over and a lineage every replica follows; the bootstrap key is bootstrap only (`PAM_API_KEY_MODE`) | ✅ v0.1.28 |
| 30 | Read-only MCP for humans' own assistants: `/admin/mcp` on the administration listener, the human's own token, eleven `pam___*` tools gated like their REST twins, every call in the trail, opt-in | ✅ v0.1.29 |
| 31 | Delegation chains: `delegate` mints a short-lived bearer for a registered sub-agent, narrowed to tools the delegator may call and to targets the whole chain holds; `actor_chain` on every row, `caller.delegator` in policy, four-eyes over every owner in the chain, stopping the delegator stops the child | ✅ v0.1.31 |
| 32 | Session recording: every executed result kept vault-sealed, exactly as the agent received it, for `PAM_RESULT_RETENTION_DAYS`; auditors read it per run, re-verified against the chain, every read recorded; off by default | ✅ v0.1.32 |
| 33 | `http_call`: one request to a registered HTTP API, only the method + path patterns its allow list names, the vaulted token injected, redirects never followed, the response bounded and redacted | ✅ v0.1.33 |
| 34 | SSH certificates: an `ssh_ca` credential signs a user certificate per call (one principal, minutes of validity, optional `source-address`, the call in its key id); hosts trust the authority and hold no password | ✅ v0.1.34 |
| 35 | Ephemeral database roles: an `ephemeral_role` credential mints `pam_<call id>` in a template role for each `db_query` call and drops it after; no standing login; `pg_stat_activity` names the agent and the call | ✅ v0.1.35 |
| 36 | Rotation on the target: a vaulted password on an ssh or postgres target changed where it is used, over a session the old one opened, proven by a fresh login before the vault follows, put back otherwise; `PAM_ROTATE_AFTER_DAYS` turns old passwords into review findings | ✅ v0.1.36 |
| 37 | Kubernetes discovery: the workloads labelled `pamvmcp.io/agent`, listed through the API server with PAMvMCP's own service account, classified registered / unregistered / mismatch / stale against the registry; a running one bound to a new agent by its service-account subject in one call | ✅ v0.1.37 |
| 38 | Approval channels: a parked call's alert as a Slack or Teams card, with one signed, single-use decision link per human the rule names (never an owner); opening a link decides nothing, the POST decides through the same gates as the console, under that human's name | ✅ v0.1.38 |
| 39 | SIEM streaming: the trail as OCSF to an HTTPS collector (NDJSON, bearer from a file, signed) or syslog over TLS (RFC 5424/5425), after a durable cursor that moves only once the batch was taken (at-least-once, de-duplicated by row id), one replica at a time under a lease; a SIEM that is down stops the cursor, never a call | ✅ v0.1.39 |
| 40 | Kubernetes tools: `k8s_get`, `k8s_logs`, `k8s_rollout_restart` against a cluster's API server with a vaulted service-account token, only in the namespaces the grant names, only for a fixed table of kinds; every request built by PAMvMCP, so secrets, exec, attach, port-forward and proxy have no path; a restart names the call in the pod template | ✅ v0.1.40 |
| 41 | `winrm_exec`: one command on a Windows host through cmd.exe over WinRM/HTTPS with the vaulted password; the guard refuses the Windows constructs that make what runs differ from what is written (cmd's caret, variable editing, delayed expansion, PowerShell's encoded commands and escapes) before the deny list, matched in any case; one shell per call, deleted whatever happens | ✅ v0.1.41 |
| 42 | `db_query` on SQL Server: one connection per call under TLS with the vaulted SQL login; the statement compiled under SHOWPLAN_XML first and run only if the server's own parse found exactly one data statement of an allowed type; read_only runs as a dedicated read-only user (`EXECUTE AS USER … WITH NO REVERT`), asks ApplicationIntent=ReadOnly and is rolled back | ✅ v0.1.42 |
| 43 | Evidence packs and posture: a period of the record (chain rows with their links, the arguments behind them, the trail, the signed head, the signer lineage, a posture snapshot) as one file signed by the head signer, recorded with its digest; `pam-broker -verify-export` checks it offline against a key you archived; `GET /api/posture` counts agents by status, standing against time-bound grants and review coverage | ✅ v0.1.43 |
| 44 | Third review, one commit each (G50–G55): what is recorded after an execution or a claim no longer rides the requester's connection, a bounded argument summary, refused calls keep their arguments, an outcome that cannot be stored is told to the approver | ✅ v0.1.45 |
| 45 | Approvals from a standard MCP client: `collect_result` and `withdraw_call` are tools, listed for every agent and answered without a rule or a trace of the token, so Claude Code, Claude Desktop or an IDE agent can finish a `require_approval` call | ✅ v0.1.46 |
| 46 | A stop for one target: an approver or an administrator disables it with a reason and it is absent for every agent, on every replica, exactly as an ungranted target is, while its credentials, grants and pinned tools stay; a refused call is recorded as stopped and is no agent's risk signal; enabling restores it as it was | ✅ v0.1.47 |
| 47 | The human behind a session: an issuer declared `delegation: user` mints a person's token for an agent, bound by the client it was issued to; policy reads `caller.user`, every chain and trail row of the call says for whom, a parked call and a delegation keep the user, that person cannot approve the call, and one person's session and resume tokens are useless under another's token | ✅ v0.1.48 |
| 48 | Upstreams that need a login: PAMvMCP becomes the OAuth client of an MCP server or an API that accepts only a user's consent. It finds the authorization server from the upstream's 401 (RFC 9728, RFC 8414), registers itself (RFC 7591), and one consent in a browser (authorization code + PKCE) leaves a refresh token in the vault; each call gets an access token minted from it, rotated as the server rotates, never shown to the agent; a target can require each session user's own login | ✅ v0.1.49 |
| 49 | Fourth review, one commit each (G56–G59): the lease that serialises an OAuth login's refreshes lasts as long as a refresh can take, the expiry sweep leaves a login that is being completed, the decision link's page says for whom a call was made, a login start says why it is refused | ✅ v0.1.50 |
| 50 | The person behind a session, by who they are: a human bound to the (issuer, subject) pairs they sign in with cannot approve the calls made for them, gets no decision link, and is named in the queue and on the card; policy and the record keep the `sub` | ✅ v0.1.51 |
| 51 | Fifth review, one commit each (G60–G63): a per-user upstream connection is one person's by `sub` and issuer, a decision link is not spent on a refusal that leaves the call waiting, an undo that fails is said, and policy can name the issuer of `caller.user` | ✅ v0.1.52 |
| 52 | A binding proven by signing in: a human signed on to the console signs in at the identity provider in the same browser and the ID token's subject is bound to them as proven (OpenID Connect, PKCE, a nonce, a cookie that ties the callback to that browser); an issuer can require that only proven humans decide its users' calls | ✅ v0.1.53 |
| 53 | A login only its human can complete: a consent completes only in the browser that started the login (a cookie whose hash the login keeps), so a consent URL handed to anyone else connects nothing; a per-user login is started and ended by its human, for an account they proved, and an administrator's start for someone else is retired | ✅ v0.1.54 |
| 54 | Sixth review, one commit each (G64–G68): each sign-in and login start has a cookie of its own, a public address with a path works (the console included), a key file's unused `ca_file` no longer stops an upgrade, an unreadable proof is said as such, and a human's restarts register one OAuth client | ✅ v0.1.55 |
| 55 | The front door speaks MCP 2026-07-28: a request of that revision (no `initialize`, no session) is served on its own, held to its headers and its `_meta`, its run keyed by the credential it was made with; `server/discover`; the `Origin` check; the gateway speaks each upstream's era and mirrors arguments into headers; `initialize` works as before | ✅ v0.1.56 |
| 56 | An OAuth client by the rules of MCP 2026-07-28: its Client ID Metadata Document with an ES256 assertion signed per server (no client secret) before dynamic registration; RFC 9207 on every login and sign-in callback; a client never presented to another server; a step-up when an upstream answers `insufficient_scope`; the signing key under custody and rotatable | ✅ v0.1.57 |
| 57 | Ending a session from outside: a stop for one run (its calls refused, its parked calls withdrawn, what it was owed not collected, its delegations revoked) and an OpenID Shared Signals receiver (a revoked session or a disabled account at the identity provider takes effect here at once) | ✅ v0.1.58 |
| 58 | Approve the plan, not each call: `request_plan` states exact calls and why, judged step by step at once; the steps that need a human are approved together and each then runs once in its run inside the window; ended by its agent's token, its window or a stop of its run; policy asked again whenever an approved call runs; the agent's registered purpose in policy (`caller.purpose`) and beside every call to decide | ✅ v0.1.59 |
| 59 | What each agent uses: an activity map from the chain (each call once; what each agent may call and did not; a privilege class by reach), the narrowest policy that would have allowed it (never wider than the policy in force, rehearsed, never applied), `rule_unmatched` and `tool_unused` findings, a first-use risk signal past a learning period, idle agents noticed and disabled, the credentials on `upstream.call`, Sigma detection rules | ✅ v0.1.60 |
| 60 | No standing credential for Kubernetes or SQL Server: `k8s_token_request` (a minting service account's token; each call's own token minted through TokenRequest for ten minutes, recorded before use, never stored) and `ephemeral_role` on `mssql` (a login per call in the template role, recorded before it is made, dropped after, a failed drop swept until gone) | ✅ v0.1.61 |
| 61 | Seventh review (G69–G73): a poll renews its run; a half-made SQL Server login keeps its record; a call is held to the tool it was asked against, so a re-pin inherits no approval; a left-behind login is said again; a collection's row names its call's arguments. The 2026 incidents replayed as tests; the threat model on the 2026 OWASP and ATLAS lists | ✅ v0.1.62 |
| 62 | Tokens read exactly: a bearer is an access token by its `typ` (a SET, a workload identity token, a transaction token, an ID-JAG, a client assertion and any unlisted type are refused, as is `crit`); an actor bound by `act.iss` and `act.sub` together, revoked by its own issuer's signals; the earlier actors on every row (`actors:`), never a decision; a SPIFFE trust domain by its bundle's `jwt-svid` keys; a withdrawn signing key stops verifying within five minutes (G74) | ✅ v0.1.63 |
| 63 | Fetches that cannot be turned inward: every URL an upstream or its authorization server names for a login (metadata, registration, token, revocation) is resolved, refused at a loopback, private, link-local or reserved address nobody vouched for (`PAM_OAUTH_PRIVATE_HOSTS`, the target's own host and private network), and connected to by the address checked; a consent over https only; the scopes a step-up adds on its rows; an `oauth_client` that signs with PAMvMCP's key and holds no secret | ✅ v0.1.64 |
| 64 | Policy across calls, each addition only narrowing: `after` (an earlier call that must not have happened in the same run or for the same person, read from the audit chain, denied when it cannot be read); `monitor: true` (a rule on trial: recorded, alerted, decides nothing); `budget` per rule or tool, counted and bounded in one step; a `taint:` section (a run that executed an untrusted tool makes its privileged calls, and delegates, only with a human; `caller.run_tainted`) | ✅ v0.1.65 |
| 65 | Credentials that are not bearers: an agent bound to a private key it never sends (a registered public key, or a token's `cnf.jkt`) presents a DPoP proof with every request, for this method, URL and credential, within a minute, once on any replica; the copied key or token alone is the opaque 401, recorded and alerted; `caller.proof` in policy and `proof:dpop` on the record; opt-in per agent | ✅ v0.1.66 |
| 66 | Parked calls as MCP Tasks: a client of 2026-07-28 that declares the Tasks extension gets a call (or a plan) that waits for a human as a task, polls it with `tasks/get`, withdraws it with `tasks/cancel` and receives the call's own result once; the task is the parked call, its id the subject-bound resume token, and the decision never travels through it. A missing per-user login is answered, to a client that can open a URL, with the console's address | ✅ v0.1.67 |
| 67 | Approvals on the approver's phone: an issuer that declares `signin.backchannel` is asked, by OpenID CIBA in poll mode, to have each human who may decide a parked call authenticate on their own device; who is asked is who a decision link would go to and has proven a subject there, the answer counts only if the provider's ID token names that subject, and it decides through the console's own path. A refusal or a lapse decides nothing; one question at a time per approver | ✅ v0.1.68 |
| 68 | An external decision point: with `PAM_AUTHZEN_URL` set, every call PAMvMCP's own policy does not deny is also evaluated by an OpenID AuthZEN 1.0 policy decision point, shaped by the AuthZEN MCP binding, and both must permit. It can only refuse: it is never asked about what policy denies, a permit never replaces an approval, and anything but a `200` with a boolean decision refuses the call. Its answer is on the call's chain rows | ✅ v0.1.69 |
| 69 | Eighth review, of Phases 62–68, one commit each (gaps G75–G78): an outage on the operator's side is not counted against agents; a missing login is PAMvMCP's own finding, not a sentence in an upstream's error; five IPv6 ranges the fetch guard read as public; a proof of possession held to an address PAMvMCP knows (`PAM_MCP_URL`), never the `Host` header | ✅ v0.1.70 |

## Quick start

PAMvMCP ships as a container for **Docker or Kubernetes**:

```bash
cd deploy/docker && cp .env.example .env     # fill PAM_DB_PASSWORD, PAM_API_KEY, PAM_MASTER_KEY
docker compose up --build                    # console + REST :8080, MCP front door :8443
# or: kubectl apply -k deploy/k8s            # see deploy/k8s/README.md
```

For development, build and run it directly with the in-memory store:

```bash
export PATH=$HOME/.local/go/bin:$PATH          # wherever your Go toolchain lives
go build ./cmd/pam-broker
export PAM_MASTER_KEY=$(./pam-broker -genkey)
export PAM_API_KEY=change-me-to-16-plus-chars
export PAM_DATABASE_URL=memory
export PAM_POLICY_FILE=deploy/policy.example.yaml
./pam-broker                                      # admin API + MCP front door on :8080
```

Open `http://localhost:8080/` for the console (sign on with `PAM_API_KEY`), or follow the
**[Manual](docs/MANUAL.md)** with `curl`: create a human, mint an agent, grant it a target,
point an MCP client at `http://localhost:8080/mcp` with `Authorization: Bearer <agent key>`.

```json
{ "mcpServers": { "pam": { "type": "http", "url": "http://localhost:8080/mcp",
                           "headers": { "Authorization": "Bearer <agent key>" } } } }
```

## Deployment

| Option | For | Where |
|---|---|---|
| **In-memory demo** | Trying it in a minute, no database | The development block above |
| **Docker Compose** | One host, hardened PostgreSQL 19, the admin listener on `:8080` and the MCP front door on `:8443` | [`deploy/docker/`](deploy/docker/README.md) |
| **Kubernetes** | A cluster: namespace, deployment, service, network policy and disruption budget, validated with `kubeconform` in CI | [`deploy/k8s/`](deploy/k8s/README.md) |
| **Optional stores** | PostgreSQL for the primary store; SQL Server targets for `db_query` | [Manual](docs/MANUAL.md) |

How to choose, what every deployment needs and a checklist before agents use it:
[`deploy/`](deploy/README.md). Sigma rules for the audit stream:
[`deploy/detections/`](deploy/detections/README.md).

Every manifest is code and is checked in CI: the `broker-image`, `broker-manifests`,
`broker-pgstore` and `broker-mssql` jobs. A deployment that predates PostgreSQL 19 must move its
data by dump and restore; the server's
[upgrade note](../deploy/docker/README.md#upgrading-from-postgresql-17-or-18) describes the
procedure and applies to this stack's volume too (it mounts at `/var/lib/postgresql`).

## Documentation

**[📚 Documentation hub](docs/README.md)**

- **[Manual](docs/MANUAL.md)**: install, configure, onboard, write policy, connect, approve, audit.
- **[How it works](docs/HOW-IT-WORKS.md)**: the mechanism end to end, written from the code: one tool call gate by gate, identity, authorization, the vault, each tool, approval, the record, what fails closed.
- **[High-Level Architecture](docs/ARCHITECTURE-HIGH-LEVEL.md)**: actors, trust zones, components, the two brokering modes, data flows.
- **[Low-Level Architecture](docs/ARCHITECTURE-LOW-LEVEL.md)**: packages and contracts, wire formats, every `PAM_*` variable, the audit vocabulary, the invariants.
- **[Security Gaps](docs/SECURITY-GAPS.md)**: the self-audit, every known gap ranked with its status. Read it before trusting anything above.
- **[Agent Threat Model](docs/AGENT-THREAT-MODEL.md)**: OWASP LLM Top 10, MITRE ATLAS and the MCP-specific threats (tool poisoning, shadowing, confused deputy, session hijack, argument smuggling), each mapped to a control.
- **[ROADMAP.md](../docs/history/PAMvMCP-ROADMAP.md)** · **[CHANGELOG.md](../docs/history/PAMvMCP-CHANGELOG.md)** (PAMvMCP's record, Phases 0–69) · **[CONTRIBUTING.md](../CONTRIBUTING.md)** · **[SECURITY.md](../SECURITY.md)** (PAMv2's, at the repository root)

## Community and support

PAMvMCP is maintained by one person, as part of PAMv2, and has no commercial support.

- **Questions, ideas, bugs:** open an issue on [PAMv2](https://github.com/morandeirachema/PAMv2/issues).
- **Contributing:** [CONTRIBUTING.md](../CONTRIBUTING.md): the workflow, the checks CI runs and the house style.
- **Vulnerabilities:** privately, as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue for one.

## Relationship to PAMv1

PAMv1, now [the server of PAMv2](../docs/SERVER.md), is a general Privileged Access Management
system: it brokers a human's SSH, RDP, WinRM or database *session*, with an AI-agent broker
alongside. PAMvMCP inverts the proportions. The agent broker is the whole product, and there is
no human session path at all. Same language, same high- and low-level architecture, same
conventions, one kind of requester. If you want to understand how a PAM thinks about agents,
this is the smaller codebase to read.

Since 2026-12-04 the two live in one repository, [PAMv2](../README.md), whose
[roadmap](../ROADMAP.md) merges them into one program.

## License

Apache-2.0. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE), at the repository root.
