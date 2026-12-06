# PAMvMCP — How it works

> 🧭 Since PAMv2 this tree is `agentbroker/` in the [PAMv2](../../README.md) repository: paths and commands here are relative to `agentbroker/` unless they say otherwise, `go.mod` and the CI workflow are at the repository root, and this tree's CI jobs are named `broker-…`.

> 🟢 **Living document.** The mechanism of PAMvMCP end to end, written from the code: what
> happens, in what order, and where it lives. The other documents are references (the
> [manual](MANUAL.md) for operators, the [high-level](ARCHITECTURE-HIGH-LEVEL.md) and
> [low-level](ARCHITECTURE-LOW-LEVEL.md) architecture for structure and contracts, the
> [threat model](AGENT-THREAT-MODEL.md) for the attacks); this one is the walk-through.
>
> Last updated: 2026-12-01 · Reflects: Phases 0–69 shipped (v0.1.70). Every statement was read
> out of the source at that release and names the file and symbol it comes from, so it can be
> checked. Defaults are the ones `internal/config/config.go` sets.

> ⚠️ **Alpha · for learning purposes.** Not audited by anyone outside the project, not
> production-ready. §19 lists the limits the code itself states.

## Contents

1. [The one idea](#1-the-one-idea)
2. [The parts](#2-the-parts)
3. [Start-up: what happens before it listens](#3-start-up-what-happens-before-it-listens)
4. [The life of one tool call](#4-the-life-of-one-tool-call)
5. [Identity: who is calling](#5-identity-who-is-calling)
6. [Authorization: three layers, all required](#6-authorization-three-layers-all-required)
7. [The policy engine](#7-the-policy-engine)
8. [The vault: how a secret is held](#8-the-vault-how-a-secret-is-held)
9. [The tools, one by one](#9-the-tools-one-by-one)
10. [The guardrails around an execution](#10-the-guardrails-around-an-execution)
11. [A human in the loop: park, decide, collect](#11-a-human-in-the-loop-park-decide-collect)
12. [The record: two trails](#12-the-record-two-trails)
13. [Containment: limits, the three stops, risk](#13-containment-limits-the-three-stops-risk)
14. [Lifecycle and governance](#14-lifecycle-and-governance)
15. [Several replicas, one system](#15-several-replicas-one-system)
16. [Fail closed: what is refused, and when](#16-fail-closed-what-is-refused-and-when)
17. [Storage](#17-storage)
18. [Deployment and how it is tested](#18-deployment-and-how-it-is-tested)
19. [Limits the code states about itself](#19-limits-the-code-states-about-itself)
20. [Where to read the code](#20-where-to-read-the-code)

---

## 1. The one idea

An AI agent that holds a credential can use it for anything, and the only record of what it did
is what it chooses to say. PAMvMCP removes the credential from the agent.

It is an MCP server. An agent connects to it like to any MCP server and sees tools. Behind each
tool is something privileged: a command on a machine, a SQL statement, an HTTP request, a
Kubernetes read or restart, a command on a Windows host, a tool of another MCP server. When the
agent calls a tool, PAMvMCP:

1. establishes **who** is calling from a credential it verifies (never from the call's arguments);
2. decides whether **this caller** may make **this call with these arguments**;
3. if so, opens the target's credential from its vault, performs the action itself, and closes it;
4. hands back **only the result**, with anything secret-shaped removed;
5. writes each step to a hash-chained record **before** the action runs.

The agent never receives a credential, and nothing runs that cannot be recorded. Humans do not
connect *through* PAMvMCP to anything: they administer it, approve calls and read the record.

Everything else in this document is how those five steps are made to hold: across replicas,
under failure, against an agent that is trying to get around them.

## 2. The parts

One binary, `cmd/pam-broker`. Everything else is `internal/`. About 31,000 lines of Go and 19,400
lines of tests; four direct dependencies (`pgx`, `go-mssqldb`, `yaml.v3`, `x/crypto`). The MCP
protocol layer, the Kubernetes client, the WinRM client, the JWT verifier and the OAuth minter
are written on the standard library.

| Package | What it is |
|---|---|
| `cmd/pam-broker` | `main.go` wires everything in order; `custody.go` keeps the chain keys; `rewrap.go`, `verifyexport.go`, `checkpolicy.go` are the offline commands |
| `config` | every `PAM_*` variable, parsed strictly, cross-checked before anything listens |
| `vault` | envelope encryption of every secret at rest |
| `store` | the persistence contract; `memstore` (tests, demo) and `pgstore` (PostgreSQL) implement it; `storetest` is the suite both must pass |
| `auth` | humans: roles, the capability matrix, the key resolver |
| `agentid` | agents: static keys, workload tokens, delegated bearers, all into one `Identity` |
| `jwtid` | verifies workload JWTs against trusted issuers' JWKS |
| `policy` | the decision engine: ordered rules over caller + tool + arguments |
| `broker` | the one loop every call goes through; parking and approval |
| `auditchain` | the HMAC hash chain and its ed25519-signed head |
| `mcp` | JSON-RPC 2.0, protocol negotiation, self-authenticating sessions, the upstream client |
| `api` | the HTTP surface: the MCP front door, the administration REST API, every tool |
| `sshexec`, `dbexec`, `mssqlexec`, `httpexec`, `k8s`, `winrmexec` | the connectors: one privileged operation each, bounded |
| `cmdguard`, `redact` | the deny list on the way in, the scrubber on the way out |
| `oauthcc` | mints short-lived tokens from a vaulted OAuth client secret, or from a vaulted refresh token |
| `oauthlogin` | finds an upstream's authorization server and registers PAMvMCP with it as an OAuth client |
| `signin` | PAMvMCP as an OpenID Connect relying party: a provider's discovery document, the authorization request, the code exchange (Phase 52) |
| `risk`, `review`, `evidence`, `ocsf`, `siem`, `alert`, `ratelimit` | scoring, access reviews, evidence packs, SIEM mapping and streaming, webhooks, throttling |
| `web` | the console: one embedded page in the AS/400 green-screen idiom |
| `repodocs` | no server code: the test that holds the root README's TL;DR status line to the changelog, the roadmap and the code |

Two HTTP listeners:

- **Administration** (`PAM_LISTEN_ADDR`, default `:8080`): the REST API under `/api`, the console
  at `/`, health at `/healthz` and `/readyz`.
- **MCP front door** (`PAM_MCP_ADDR`): `/mcp`, what agents speak to. Unset, it shares the
  administration listener; set, it gets its own (so agents can sit on another network); `off`
  makes an administration-only instance with no broker at all.

The routes are registered on two separate `http.ServeMux` values (`api.Server.mux` and
`mcpMux`), so with split listeners the agent port has no route to the console or to `/api`
(`api/server.go`, `New` and `routes`).

## 3. Start-up: what happens before it listens

`run()` in `cmd/pam-broker/main.go`. The order is the design: each step refuses to continue rather
than start degraded.

1. **Configuration.** `config.Load` reads the environment. A boolean must be `true|false|1|0`; an
   integer must parse; every error is collected and returned together. Cross-field rules are
   checked here (TLS certificate and key together, a policy file whenever the front door is on,
   decision links only with a webhook and a public URL, one SIEM sink, and so on).
2. **Vault.** `vault.New` parses `PAM_MASTER_KEY` (32 bytes, base64url). A bad key stops here.
3. **Store.** `memory` or PostgreSQL. `pgstore.Open` pings and applies the embedded migrations
   under an advisory lock, so two replicas booting together cannot both apply one.
4. **Vault check.** `startupVaultCheck` walks every vault token the store holds (credentials,
   keys in custody, sealed outcomes, retained results) and opens each under the master key. One
   that does not open refuses the start: a credential that would fail the moment an agent needs
   it fails now instead (`cmd/pam-broker/rewrap.go`).
5. **Humans.** `auth.NewResolver` over the bootstrap key and the user table.
6. **Policy.** `policy.LoadFile`. A file that does not load, or holds no rule, refuses the start.
7. **Chain keys.** `loadChainKeys` (`custody.go`) reads the chain's HMAC key and the head signer's
   seed from the store, where they rest sealed by the vault. If absent they are generated and
   inserted with insert-if-absent; a replica that loses that race reads the winner's. An explicit
   `PAM_AUDIT_HMAC_KEY` that disagrees with the key in custody refuses the start, because a
   second key would make honest history read as tampering.
8. **Derived keys.** Two more keys are derived from the chain key by HMAC with a fixed label:
   one signs MCP session ids (`pamvmcp-mcp-session`), one signs approval links
   (`pamvmcp-approval-link`). Every replica derives the same ones.
9. **Broker.** `broker.New(engine, registry, chain)` with the argument cap, the result cap and
   the approval store.
10. **Agent verifiers, deny list, redaction set, connectors.** A configured deny file or
    redaction file that yields no pattern is fatal: an unmounted ConfigMap must not silently
    disable a control.
11. **API.** `api.New` registers every route and every tool, hands the broker its hooks
    (argument store, re-validation, redaction event, kill switch, recording), and loads the
    pinned upstream tools. If the pins cannot be read it fails: a replica with a narrowed
    toolset would answer "unknown tool".
12. **Background work.** A one-minute ticker sweeps expired parked calls, grants, delegations,
    retained results and approval links. With `PAM_CONFIG_RELOAD_SEC` (default 30) a watcher per
    configured file re-reads the policy, the deny list, the redaction file and the issuers file: a good file
    swaps in atomically and is audited, a bad one is refused and audited and the previous one
    stays in force. The SIEM exporter, if configured, starts on its own goroutine.
13. **Listen.** Each server reads headers within 10 s and the whole request within 30 s, and has
    no write timeout, because a brokered call may run for minutes before its response is written.

## 4. The life of one tool call

This is the path that matters. Everything an agent can make happen goes through it.

```mermaid
flowchart TD
    A["POST /mcp with a bearer"] --> B{"agentAuth: bearer to Identity"}
    B -- "unknown, disabled, expired" --> X1["401, one opaque answer"]
    B --> C{"session bound to this identity"}
    C -- "missing or someone else's" --> X2["400 or 404"]
    C --> D["dispatcher: tools/call"]
    D --> E{"rate and daily budget, counted from the chain"}
    E -- "over" --> F1["failed"]
    E --> G["broker.ProcessCall"]
    G --> H{"name shape, kill switch, delegated subset, size, schema, argument bounds"}
    H -- "refused" --> F2["failed or denied, chained"]
    H --> I["full arguments stored by digest"]
    I --> J{"policy.Evaluate"}
    J -- "deny or no rule" --> F3["denied, chained"]
    J -- "require_approval" --> P["parked: single-use token to the agent, a human decides"]
    J -- "allow" --> K{"capability backstop"}
    K --> L["chain: requested, or refuse"]
    L --> M["Tool.Execute: grant, guard, decrypt, act"]
    M --> N["scrub secrets, cap size"]
    N --> O["chain: executed. Result to the agent"]
```

### 4.1 The front door (`api/mcp_handlers.go`)

`POST /mcp` carries JSON-RPC 2.0 over the MCP Streamable HTTP transport, in either of the
protocol's two eras (`mcp/version.go`). In the earlier one, revisions `2025-11-25`,
`2025-06-18`, `2025-03-26` and `2024-11-05` are negotiated by `initialize` and a session holds
the run; the steps below are that era's. A request of **2026-07-28**, the stateless revision,
takes the path of §4.1.1 instead at step 3.

0. **Origin** (`api/mcp_modern.go`, `originGuard`). A request that carries an `Origin` header
   (a browser's page) is answered 403 unless `PAM_MCP_ALLOWED_ORIGINS` lists that origin. This
   comes before anything else, in both eras and at both MCP doors. An agent sends none.
1. **Throttle.** If this client address has used up its failed-authentication allowance
   (default 30 a minute), the request is answered 429 before anything is verified.
2. **Authenticate** (`agentAuth`). The bearer is verified into an `agentid.Identity` (§5). Any
   failure is the same 401 with the same body: unknown, disabled, expired and retired keys are
   indistinguishable. The failure is counted against the address.
3. **Bound the body** at 1 MiB and check the `MCP-Protocol-Version` header.
4. **Scopes.** If OAuth is configured and the identity carries scopes, a request it is not
   scoped for is refused 403 here, before a session exists and before anything is chained or
   counted (`api/oauth.go`, `scopeRefusal`).
5. **Session.** `initialize` opens a session and returns `Mcp-Session-Id`. Every other request
   must present the id of a session **this identity** opened. The id is not a table row: it is
   16 random bytes, an expiry, a protocol-version byte and a 16-byte HMAC over those and the
   identity's subject (`mcp/session.go`). Any replica verifies it; an id presented by another
   identity fails the HMAC and reads as "unknown session". A session carries no authorization:
   the bearer is verified on every request.
6. **Sync the tool registry** with the store's pinned upstream tools (§9.7), so every replica
   offers the same tools.
7. **Dispatch.** One request or a batch of at most 32 (`mcp/jsonrpc.go`). The methods are
   `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, and two
   PAMvMCP extensions, `broker/resume` and `broker/withdraw` (§11).

#### 4.1.1 A request of MCP 2026-07-28 (`api/mcp_modern.go`, `mcp/modern.go`)

A client of the stateless revision sends no `initialize` and holds no session. Every request
says what it is in `params._meta` (the protocol version, the client's capabilities, the
client), and repeats its version, its method and, for `tools/call`, the tool's name in headers.
`modernRequest` sends a request here when it is one message, is not `initialize`, and its
`_meta` names a version other than the earlier ones, or its version header names 2026-07-28.

1. **Hold it to the revision** (`mcp.CheckModern`). `_meta` without the version or the
   capabilities is 400 `-32602`. Another version is 400 `-32022`, listing the versions spoken.
   A header that is missing or says something else than the body is 400 `-32020`. A
   notification is accepted (202) and changes nothing.
2. **Scopes and the tool registry**, as steps 4 and 6 above.
3. **Dispatch.** The methods are `server/discover` (the versions, the capabilities, the
   instructions), `tools/list`, `tools/call` and the two extensions; `ping` and the
   initialized notice are gone from the revision, and any method not served is 404 `-32601`.
   Every result says `resultType: "complete"` and carries the server's name and version in
   `_meta`.
4. **Mirrored arguments.** A `tools/call` for a tool whose schema marks arguments with
   `x-mcp-header` must carry them as `Mcp-Param-…` headers, equal to the arguments
   (`mcp.CheckParamHeaders`). Only a tool this caller is listed is looked at, so the check says
   nothing about any other tool.
5. **The run** (`modernRunOf`). There is no session, so the call is recorded under a run named
   from the credential: a MAC, under the key sessions are signed with, of the token (its issuer
   and `jti`, or its digest), the delegation, or the static key with the client it declares.
   The last kind is kept in `modern_runs` and ends after 30 minutes without a call. A call
   whose run cannot be named is refused. From here on a call is exactly what it is in the
   earlier era: §4.2 and the broker.

`tools/list` does not return the registry. It returns the tools policy could ever allow this
caller (`broker.ToolsFor`, `policy.MayEverAllow`): an agent is not handed a map of tools it can
never use. That narrows the listing only; a call is always evaluated in full. Two tools are
added for every caller, `collect_result` and `withdraw_call` (`api.listedTools`): they end an
approval and no rule governs them (§11). The tools of an upstream a human has disabled are
left out (§13).

A `tools/call` for one of those two leaves this path here. The dispatcher answers it
(`api/tool_parked.go`, `answerParked`) and neither §4.2 nor §4.3 applies: their one argument is
a resume token, and everything below records a call's arguments.

### 4.2 Volume, before the broker (`api/hardening.go`, `volumeRefusal`)

- **Rate** (`PAM_AGENT_RATE_PER_MIN`, default 120): the agent's `requested`, `denied`, `failed`
  and `pending_approval` chain rows of the last minute are counted. Every call writes at least
  one of them, so this counts calls.
- **Budget** (`PAM_AGENT_BUDGET_PER_DAY`, default off): `executed` and `resumed` rows of the last
  24 hours. Denials and failures do not consume it.

Both counts come from the chain, so N replicas enforce one limit, and the number an operator
reads is the number the gate enforces. If the count cannot be read the call is refused: the
same store could not have recorded it.

### 4.3 The broker loop (`broker/broker.go`, `ProcessCall`)

Each gate ends the call. Every outcome is written to the chain by `finish`.

| # | Gate | Outcome if it fails |
|---|---|---|
| 1 | The tool name matches `^[A-Za-z0-9_-]{1,64}$` | `failed` |
| 2 | The kill switch is not engaged (§13) | `denied` to the agent, chained as `stopped` |
| 3 | The serialized arguments fit `PAM_MAX_ARG_BYTES` (16 KiB) | `failed` |
| 4 | The full arguments are stored under the SHA-256 of their canonical JSON | `failed`: "audit log unavailable; call refused" |
| 5 | A delegated identity names only tools it was handed | `denied` |
| 6 | For a registered tool: the arguments match its declared schema, then its own bounds (`ArgChecker`) | `failed` |
| 7 | `policy.Decide(caller, tool, args, facts)`: the rules, with the record of earlier calls and the run's taint in hand (Phase 64) | `deny` → `denied`; `require_approval` → parked (§11); `allow` → continue; state that cannot be read → `failed` |
| 7a | The deciding rule's `budget`, counted and bounded in one step | `denied`: the budget is spent |
| 7b | A tool whose output is untrusted marks its run tainted, before it runs | `failed` when the mark cannot be written |

Gate 4 comes as early as it can: a refused call is the one a reviewer most wants in full, so the
arguments are stored before every gate that can refuse it for what it asked. Only gates 1 to 3
refuse before anything is stored.

Gate 6 runs before policy on purpose: a rule must be evaluated against the same typed values the
tool will act on. A tool that is not registered skips gate 6 and falls through to policy, so
that calling a tool that does not exist is a *denial* (no rule names it), not a validation error.

Then `execute`, for an allowed call (and for an approved one, later):

| # | Step | If it fails |
|---|---|---|
| 8 | The tool exists | `failed` |
| 9 | **Capability backstop**: the agent role holds the tool's capability | `denied` |
| 10 | **`broker.tool_call.requested` is appended to the chain** | the call is refused; nothing runs |
| 11 | `Tool.Execute` runs under a context detached from the request, with a ten-minute ceiling | an error becomes `failed`, its text scrubbed of anything the tool opened |
| 12 | The result is scrubbed (§10.3) and capped (§10.4) | — |
| 13 | `broker.tool_call.executed` is appended, carrying the result's SHA-256 and size and the number of redactions | — |

Step 10 is the central invariant: intent reaches the tamper-evident record **before** a side
effect, so an executed action can never be missing from it.

From step 11 on, nothing rides the requester's connection. `net/http` cancels a request's context
when its client hangs up, and PostgreSQL's driver refuses a call whose context is done, so an
agent that left mid-call would otherwise choose which rows its call leaves behind. The execution
runs detached under its own ceiling, and steps 12 and 13 run under `broker.Settled`: the caller's
values, none of its cancellation, thirty seconds. At the door, `api.uninterrupted` applies the
same rule to every POST, PATCH and DELETE, so the trail row, the alert and the risk check that
follow a call are written too. A request that only reads stays cancellable.

The context a tool executes under carries three things the broker put there, none of them from
the arguments: a holder for the plaintexts the tool opens (`broker.MarkOpened`), the id of the
rule that allowed the call (`broker.RuleOf`), and the verified identity with the call id
(`broker.IdentityOf`, `broker.CallIDOf`).

### 4.4 What the agent gets back

A `tools/call` result whose text and `structuredContent` are the `broker.Outcome`: `call_id`,
`status`, and then `result`, or `reason` and `rule_id`, or `approval_id`, `resume_token`,
`expires_at` and `next` (which tool collects the call, §11). The status is one of `executed`,
`denied`, `failed`, `pending_approval`. `isError` is true for `failed` and `denied` (a client
that trusts the flag must not read a refusal as a success) and false for `pending_approval`.

The dispatcher then writes one row to the primary trail (`broker.tool_call.<status> … via:mcp`),
raises an alert for a parked or denied call, and re-scores the agent's risk if the outcome was a
denial or failure (§13).

## 5. Identity: who is calling

Everything the policy engine and the record know about the caller comes from `agentid`. Nothing
comes from what the agent says about itself. The session id and the client name an MCP client
declares are recorded as provenance and never consulted for a decision.

### 5.1 Three ways to be an agent, one `Identity`

| Kind | Credential | How it is verified |
|---|---|---|
| `key` | An opaque bearer: 32 random bytes, returned once at creation | Looked up by its SHA-256; only the hash is stored (`agentid.StaticVerifier`) |
| `jwt` | A token from a trusted issuer (a Kubernetes service-account token, a SPIFFE JWT-SVID, an OIDC provider) | `jwtid.Verifier`, then the `(issuer, subject)` pair is resolved to the agent bound to it |
| `delegated` | A bearer another agent minted through the `delegate` tool (`pamd_` + 64 hex) | The delegation row and its whole ancestry are re-walked on every request (§14.3) |

The verifiers are chained by the bearer's shape: a `pamd_` prefix goes to the delegation verifier
first, a compact JWS (exactly two dots) to the JWT verifier first, anything else to the key
verifier first. The others are tried after, so a refusal is the refusal of all of them.

All three apply one rule, `store.AgentKey.Active`: not retired, not disabled, not past expiry.
The resulting `Identity` carries the agent's name, **the human who owns it** (`OnBehalfOf`), the
registry context an administrator recorded (`AgentKind`, `Environment`), the kind, and for a
delegated identity the delegator, the chain of agents the authority passed through, the tool
subset and every owner along the chain.

`Identity.Subject()` is `agent-key:<id>` or `delegation:<id>`. Sessions, parked calls and resume
tokens are bound to it, so they die with the key or the delegation. When a human is behind the
session (§5.4) the subject is `agent-key:<id>;user=<user>`: the agent's and that person's
together.

### 5.2 Workload tokens (`jwtid/jwtid.go`)

- Only `RS256`, `ES256` and `EdDSA`. `alg: none` and everything else is refused. RSA keys under
  2048 bits are refused.
- The issuer must be one in `PAM_AGENT_ISSUERS_FILE`. Its keys come from a JWKS file or URL; a
  URL is fetched without following redirects, bounded at 1 MiB, and refreshed on an unknown key
  id at most once a minute, outside the verifier lock. Keys from a URL are fetched again once
  they are five minutes old (gap G74), so a key the issuer withdrew stops verifying. One token
  pays for that fetch while the others use the keys held. A key set the issuer publishes replaces
  them whole, even an empty one, and one that cannot be read leaves them in force.
- The signature is checked first. Then: a subject, the issuer's configured audience in `aud`
  (and, with `PAM_OAUTH_RESOURCE`, the resource itself, RFC 8707), an expiry, `nbf` and `iat`,
  with 60 seconds of skew.
- A bound agent has no key at all: its token-hash column holds the sentinel `bound:<id>`, which
  no SHA-256 can equal.
- A credential may be bound to a key (Phase 65, `internal/dpop`, `api/dpop.go`): an agent
  registered `dpop: required` with a public key, or a token carrying `cnf.jkt`. It then arrives
  as `Authorization: DPoP <credential>` with one `DPoP` header: a JWS typed `dpop+jwt`, signed
  by the key in its own header, naming the method, the URL (`PAM_OAUTH_RESOURCE`, else the
  request's own), an `iat` within a minute, a `jti` and the hash of the credential. The front
  door checks the credential as before, then the proof, then that the proof's key is the one
  the credential is bound to, then spends the `jti` in the store so no replica accepts it
  twice. Anything else is the opaque 401, recorded as `auth.dpop_refused`. A bound credential
  presented as a bearer is refused even with a proof. The identity is then `Proven`, which
  policy reads as `caller.proof: dpop` and every row of the call records.
- A bearer is an access token and nothing else its issuer signs (Phase 62, `jwtid/types.go`):
  its `typ`, when it states one, must be `JWT`, `JOSE` or `at+jwt`. A Security Event Token, a
  workload identity token or proof, a transaction token, an ID-JAG, a client assertion, a
  logout token and any type not on the list are refused whatever their signature; so is any
  token whose header carries `crit`. A token of an issuer that mints agents' own tokens and
  names an actor (`act`) is refused: its subject would not be who presents it.
- An issuer declared `spiffe: {trust_domain}` is a SPIFFE trust domain (`jwtid/spiffe.go`): its
  key set is the domain's bundle, of which only the `jwt-svid` keys with a key id are taken,
  re-read as often as the bundle asks (one to five minutes). Its tokens are JWT-SVIDs: RS256
  or ES256, a named key, a `sub` that is a SPIFFE ID of that domain. One with no `iss` is
  matched by its subject's trust domain, at the front door only. The identity's issuer is the
  configured one, never the claim.

### 5.3 Humans (`auth/auth.go`)

Humans present `X-API-Key` or a bearer. Each user's token is stored as its SHA-256. Three roles,
and a fourth that only `agentid` assigns:

| Role | Capabilities |
|---|---|
| `admin` | read inventory; manage targets, credentials, agents, users; read audit; approve |
| `approver` | read inventory; read audit; approve |
| `auditor` | read inventory; read audit |
| `agent` | read inventory (its own granted targets); call tools |

Every REST route is wrapped by `authz(capability, handler)` in one route table. A known human
lacking the capability gets 403 and an `auth.denied` row under their name.

The bootstrap key `PAM_API_KEY` is compared in constant time and resolves to an administrator
named `admin`. By default (`PAM_API_KEY_MODE=bootstrap`) it works only while no user with the
admin role exists: it mints the first administrator and then stops, and presenting it afterwards
is an opaque refusal recorded at most once a minute.

### 5.4 The human behind a session (`jwtid`, `agentid/jwt.go`)

The owner is the human accountable for an agent, fixed when it is registered. When one agent
serves several people the owner does not say who asked. An issuer declared `delegation: user`
in `PAM_AGENT_ISSUERS_FILE` mints **a person's token for an agent**: an MCP client that signed
its user in, or a service that exchanged the user's token for one naming itself as the actor.

- In such a token `sub` is the human. The agent is the client the token was issued to:
  `act.sub` if the token has an actor, else `client_id`, else `azp` (`jwtid.clientOf`). A token
  naming no client, or two that disagree, is refused.
- The agent is therefore bound by `(issuer, client)`, where every other agent is bound by
  `(issuer, subject)`. The two never cross: a user issuer's token is never looked up by its
  `sub`, and any other issuer's never by a client claim.
- `Identity.User` is that `sub`, bounded at 255 bytes. When `sub` is the client itself (the
  client's own credentials, nobody signed in) there is no user and the agent acts on its own.
- `act` is read whole (Phase 62, `jwtid/actors.go`). Where it names the issuer the actor is
  known at (`act.iss`) and that is not the token's own, the agent is bound by `(issuer, actor
  issuer, client)`: the same name at the token's issuer is another agent, and its Shared
  Signals are read at the actor's issuer. The actors nested inside, up to eight in all and
  1024 bytes rendered, become `Identity.Actors`, written as `actors:` after `user:` on every
  row; a token with more is refused. Nothing is decided on them, and `may_act` is not read.

Everything else follows from the identity carrying it. Policy reads `caller.user` (§7). The
subject above binds the session id and the resume tokens to the person. Every chain row gets
`user:"…"` in the broker (`userField`), and every trail row written under the agent while its
request is served gets it in one place (`api.sessionUserField`, inside `audit`), so no tool can
forget it. A parked call stores it (`parked_calls.for_user`) and the person it names cannot
approve the call (§11). A delegation stores it too, so the child acts for the same person
(§14.3). Nothing an agent sends can set it: the only source is a token signed by an issuer the
operator declared.

**Who that person is.** A `sub` is whatever the identity provider issues, usually an id that
is nobody's PAMvMCP username, so comparing it with the approver's name would recognise almost
no one. Two things close that. The identity also carries **which issuer named the user**
(`Identity.UserIssuer`), and it travels wherever the user does: to the parked call
(`parked_calls.for_user_issuer`), to a delegation and down its chain, and back onto the
identity an approved call runs under. And an administrator **binds** a PAMvMCP human to the
(issuer, subject) pairs they sign in with (`user_subjects`, `POST /api/users/{id}/subjects`):
the issuer must be one declared `delegation: user`, the subject is matched byte for byte, and
one pair names one human. The decision resolves that binding (§11). Policy and the record do
not: `caller.user` and `user:` stay the `sub`, so nothing already written changes meaning.
Which issuer vouched for it is `caller.user_issuer`, for a rule that must tell two providers'
users with the same `sub` apart (gap G63).

A binding an administrator states is their word. Where the issuer declares `signin:` (Phase 52),
the human **proves** one instead: signed on to the console with their own key, they start a
sign-in (`POST /api/me/subjects/prove`), which answers the provider's authorization URL and sets
a cookie on that browser. They sign in at the provider, and it sends the same browser back to
`/api/signin/callback` with a code and the state. The callback completes only with both: the state
PAMvMCP signed, spent once inside ten minutes, and the cookie of the browser that started it. It
exchanges the code (PKCE S256; the verifier and the OpenID nonce are derived from the state under
a key only the servers hold, and stored nowhere), and checks the ID token: signed with the keys
`jwtid` already holds for the issuer, for PAMvMCP's client, carrying that nonce. Its subject is
then bound to the human as proven (`user_subjects.proven_at`). This is done in one step that also
upgrades their own statement, or takes the subject from another human's statement, but never
from another human's proof. It is recorded (`user.subject_proven`) or undone. With
`signin: {approvers: proven}` the issuer's users' calls are decided only by humans who have
proven a subject there (§11, gate 4). The provider's endpoints come from its discovery document,
read when a sign-in starts and not at startup, so PAMvMCP starts whether or not the provider
answers.

## 6. Authorization: three layers, all required

A call reaches a target only if all three hold. They are checked in different places on purpose.

1. **Policy** (in the broker, before execution): is this caller allowed this tool with these
   arguments? First match wins; no match is a deny (§7).
2. **Capability** (in the broker, before execution): does the `agent` role hold the tool's
   capability? This keeps authorization from resting on a YAML file alone.
3. **Grant** (inside the tool's `Execute`): does a live `store.TargetGrant` name this agent on
   this target? Without one the target is invisible (`list_targets` omits it) and unreachable
   (`api/tools.go`, `grantedTarget`). A grant past its expiry is absent whether or not the sweep
   has deleted the row yet.

For a delegated call, the grant check requires a live grant for **every agent in the chain**
(`grantHolders`), so a delegation never reaches a target an agent above the child could not.

The grant is checked at execution time, not at request time. A call approved by a human twenty
minutes later is held to the grants, the deny list, the allow list and the namespaces in force
when it runs.

The same resolution holds a fourth thing that is not an agent's standing at all: whether a human
has **disabled the target** (§13). `grantedTarget` checks the grants first and the stop second,
and answers both with the one refusal.

## 7. The policy engine

`internal/policy/policy.go`. A YAML file of ordered rules (`deploy/policy.example.yaml`):

```yaml
rules:
  - id: staging-readonly
    tool: ssh_exec
    agents: [ci-runner, sre-copilot]
    when:
      args.target:  { in: [stg-web-01, stg-web-02] }
      args.command: { in: ["uptime", "df -h"] }
    effect: allow
    scope: "ssh:{target}"
  - id: prod-ssh-approval
    tool: ssh_exec
    when: { args.target: { in: [prd-db-01] } }
    effect: require_approval
    approvers: [sre-oncall, admin]
    ttl_seconds: 300
```

**Evaluation** (`Engine.Evaluate`): walk the rules in order; the first whose tool, caller and
conditions all match decides. No match is `deny` with the reason `no matching policy rule`.

- `tool`: exact name; omitted, the rule matches every tool.
- `agents`: the presenting agent must be listed. `not_agents`: excludes the presenter, the
  accountable owner, **or any agent in a delegation chain**, because an exclusion that only
  looked at the presenter would be escaped by delegating.
- `when`: every condition must hold (AND). There is no OR, no nesting and no regular expression.
  A key is `args.<name>` or one of `caller.agent`, `caller.on_behalf_of`,
  `caller.identity_kind`, `caller.agent_kind`, `caller.environment`, `caller.delegator`,
  `caller.actor_chain`, `caller.user` (the human behind the session, §5.4; absent for an agent
  acting on its own, so no value operator matches one), `caller.user_issuer` (the issuer that
  vouched for that user, gap G63; absent with no user).
- Operators: a bare value (equals), `not`, `in`, `not_in`, `present`, `gte`, `gt`, `lte`, `lt`.

**The presence rule.** Every value operator requires the argument to be *present*, including the
negative ones. `{ not: read_write }` does not match a call that omits the argument. Otherwise a
block list could be defeated by sending less data. `present: false` is the one way to speak
about absence, which is why the example policy has two rules for database reads: one for
`mode: read_only`, one for `mode` omitted.

**What the loader refuses** (`Load`): unknown keys, no rules, a missing or duplicate id, an
invalid tool name, an invalid effect, `require_approval` without approvers (or approvers on any
other effect), `ttl_seconds` on a rule that parks nothing, an unknown `caller.` attribute, an
unknown operator, a condition with more than one operator. A typo must not load as "no
condition".

**Scope** is a label rendered into the record (`"ssh:{target}"`), not an execution constraint.
It does assert presence: a template naming an argument the call did not carry turns the decision
into a deny.

`pam-broker -checkpolicy FILE` runs the same loader offline. `POST /api/policy/evaluate` answers
what the live policy would say to one would-be call, and `POST /api/policy/simulate` replays the
recorded calls through a candidate file and reports which verdicts would change. Neither runs a
tool or writes a chain row (`api/simulate.go`).

**Across calls** (Phase 64, `policy/across.go`, `broker/across.go`). Four things a rule says
about more than one call, each of which can only narrow:

- `after: {tool, same: run|user, within_minutes}` on a `deny` or `require_approval` rule: the
  rule matches only if a call of that tool was committed to run in the same run, or for the same
  person, within the window. The broker answers from the chain's `requested` rows
  (`store.FindChain`, then each row parsed field by field). No record, or one that cannot be
  read: the call is denied under that rule.
- `monitor: true`: a match is reported (`policy.monitor_matched`, alerted) and the loop goes on
  to the next rule.
- `budget: {calls, per_minutes, of: rule|tool}` on an `allow` rule: spent before the call runs
  by one statement that counts and bounds (`store.SpendBudget`), per agent, in fixed windows.
- The file's `taint:` section: `untrusted` tools (and every upstream tool not listed as
  `trusted`) taint the run that executes them; an `allow` of a `privileged` tool (and of
  `delegate`) in a tainted run becomes an approval by the section's `approvers`.
  `caller.run_tainted` is a condition like any other.

A what-if and the rehearsal use `Broker.DecideAt`, which judges against the record and the
taint as they stood at a moment.

**A second opinion, outside** (Phase 68, `broker/external.go` over `internal/authzen`). With
`PAM_AUTHZEN_URL` set, `decide` puts every call the engine did not deny to an AuthZEN policy
decision point as well: one `POST` of `{subject, action: tools/call, resource: tool, context}`
with the bearer from its token file and an `X-Request-ID`. A `true` leaves the engine's verdict
as it was, an approval still to be had included; a `false` turns it into a denial; and anything
that is not a `200` with a boolean decision for that request is an error, which every
evaluation site answers by refusing the call, recorded as stopped and not as the agent's
failure (`broker.unjudged`, gap G75), as a call whose policy state cannot be read is. The answer and the request's id go on the call's
chain rows (`pdp:permit pdp_request:"…"`). `DecideAt` asks nobody.

## 8. The vault: how a secret is held

`internal/vault`. Envelope encryption:

```
plaintext ──AES-256-GCM(DEK, random nonce, AAD)──▶ ciphertext
DEK (32 random bytes, one per secret) ──wrapped by the KEK──▶ wrappedDEK

token = "v1:" + base64url( uint16(len(wrappedDEK)) ‖ wrappedDEK ‖ nonce(12) ‖ ciphertext )
```

The KEK is an interface (`vault.KEK`: `Wrap`, `Unwrap`). The one provider in the code is
`LocalKEK`: AES-256-GCM under `PAM_MASTER_KEY`. Every decryption failure is the same
`ErrInvalidToken`, whatever the cause.

**The AAD binds each envelope to its record.** A ciphertext copied onto another row fails to
authenticate instead of revealing a secret that does not belong there. Each AAD is built by one
function in `store/store.go`, called on both the sealing and the opening side:

| Envelope | AAD |
|---|---|
| A credential's secret | `target:<target id>/cred:<credential id>` |
| A key in custody (chain HMAC key, signer seeds) | `keymaterial:<name>` |
| A decided call's outcome, waiting to be collected | `call-outcome:<call id>` |
| A retained result (session recording) | `call-result:<call id>/session:<session id>` |

**Creating a credential** (`api/handlers.go`, `createCredential`): reserve the row id, seal the
secret under the AAD that names it, insert the row already sealed, then write `credential.create`
to the trail or delete the row again. A crash can leave an unused id, never a credential with
an empty secret, and never a credential nobody can account for.

**Secrets do not leave as data.** `store.Credential.SecretEnc` is tagged `json:"-"`: no listing
can carry even the ciphertext. Agent keys, user tokens, resume tokens, delegated bearers and
approval links are stored only as SHA-256 hashes and returned once.

**Rotating the master key.** `pam-broker -rewrap` re-seals every token under the new
`PAM_MASTER_KEY`, opening each with `PAM_MASTER_KEY_OLD`. It is one transaction on PostgreSQL: a
token that opens under neither key aborts the walk and nothing changes. Tokens that already open
under the new key are kept, so an interrupted run converges when repeated.

## 9. The tools, one by one

Twelve native tools are registered in `api/tools.go`; pinned upstream tools are added beside
them. Two more, `collect_result` and `withdraw_call`, are native and not registered: the
dispatcher answers them (§11). Every tool implements `broker.Tool`: a name, a description, a declared argument schema, a
capability, and `Execute`.

Inside every target tool's `Execute` the order is the security argument:

> **grant → the boundary that needs no secret → pick the credential → `vault.Decrypt` → act**

Nothing is decrypted until every refusal that needs no secret has had its chance. The plaintext
is marked (`broker.MarkOpened`) so the broker scrubs it from whatever comes back, and it goes out
of scope when the call returns.

| Tool | Target | Credential | Boundary checked before the secret opens |
|---|---|---|---|
| `list_targets`, `list_credentials` | any | none (metadata only) | the grant |
| `ssh_exec` | `ssh` | `password`, `ssh_key`, `ssh_ca` | grant, then the command deny list |
| `db_query` | `postgres` | `password`, `ephemeral_role` | grant, deny list, one statement, escape-hatch tripwire |
| `db_query` | `mssql` | `password` plus a read-only user | grant, deny list, tripwire; then the server's own plan |
| `http_call` | `http` | `bearer`, `header`, `oauth_client`, `oauth_login` | request shape (before policy); grant; the target's allow list |
| `k8s_get`, `k8s_logs`, `k8s_rollout_restart` | `k8s` | `bearer` (a service-account token) | shapes and kinds (before policy); grant; the grant's namespaces |
| `winrm_exec` | `winrm` | `password` | grant, Windows evasion constructs, the deny list (case-insensitive) |
| `<target>__<tool>` | `mcp` | `bearer`, `header`, `oauth_client`, `oauth_login` | grant; the pinned target; the pinned tool unchanged |
| `request_access`, `release_access` | any | none | policy alone (that is the point) |
| `delegate` | none | none | the delegator's own authority, re-read from the store |

When a target holds several credentials and the call names no `username`, the tool refuses
rather than guesses: which account a command runs as is a policy matter.

### 9.1 `ssh_exec` (`api/tool_ssh.go`, `sshexec`)

One non-interactive command per call: no PTY, no shell session, no forwarding, no subsystem. The
dial and the command share one timeout (15 s); combined output is kept up to 4 MiB and marked
`truncated` beyond. A non-zero exit code is a result, not an error. Host keys are pinned with
`PAM_SSH_KNOWN_HOSTS`; without it any host key is accepted and the server says so at start.

**SSH certificates** (`ssh_ca`, `sshexec/cert.go`). The vaulted secret is a certificate
authority's private key, and no password or key the host accepts exists anywhere. Per call:
generate an ed25519 key pair, sign a user certificate for it (one principal, the key id
`pamvmcp:<agent>:<call id>`, a random serial, valid from 30 s ago for `PAM_SSH_CERT_TTL_SEC`
(120 s), no extensions at all, an optional `source-address`), write `ssh.cert_issued` to the
trail **before the certificate is presented** (if that row cannot be written, the login does not
happen), log in, wipe the private key. The host's own auth log then carries a key id that names
the call.

### 9.2 `db_query` on PostgreSQL (`api/tool_db.go`, `dbexec`)

One statement, one connection, no pool. The statement runs inside a transaction whose access
mode is `READ ONLY` unless the call asked for `mode: read_write`, so a write is refused **by the
server**, not by a parser's opinion of the SQL. That is what lets policy allow reads and park
writes for a human without parsing SQL. `statement_timeout` and `lock_timeout` are set on the
server too. Rows are bounded by count (500) and by encoded size (1 MiB). The connection's
`application_name` is `pamvmcp:<agent>:<call id>`, so `pg_stat_activity` names the call.

Before any connection, `dbexec.Precheck` refuses more than one statement and a list of
server-side escape hatches a read-only transaction does not stop (`COPY … PROGRAM`,
`pg_read_file`, `dblink`, `pg_terminate_backend`, `SET ROLE`, `ALTER SYSTEM`, `CREATE EXTENSION`).

**Ephemeral roles** (`ephemeral_role`, `dbexec/ephemeral.go`). The vaulted login holds only
`CREATEROLE`. Per call it creates the role `pam_<call id>` (`LOGIN`, a random password sent as a
SCRAM-SHA-256 verifier so no statement log holds it, `IN ROLE <template>`, `CONNECTION LIMIT 1`,
`VALID UNTIL` the server's own clock plus the timeout plus 30 s), runs the statement as that
role, and drops it whatever happened (sessions terminated, owned objects reassigned to the
template). A drop that fails is recorded as `db.role_drop_failed` and alerted; `VALID UNTIL`
still ends the role's logins.

### 9.3 `db_query` on SQL Server (`mssqlexec`)

T-SQL needs no separator between statements, so counting semicolons proves nothing. The server's
parser decides instead: the batch is compiled under `SET SHOWPLAN_XML ON`, which executes
nothing, and it runs only if the plan names **exactly one** top-level statement of an allowed
type (`SELECT` for `read_only`; `SELECT`, `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`
for `read_write`).

SQL Server has no read-only transaction, so `read_only` is held three other ways: the session
impersonates a dedicated read-only database user (`EXECUTE AS USER … WITH NO REVERT`) *before
the plan is even requested*; the login asks `ApplicationIntent=ReadOnly`; and the transaction is
rolled back whatever the statement did. TLS on every byte: `verify` (default), `strict` (TDS
8.0) or `require`; there is no plaintext mode. SQL authentication only: a login containing a
backslash, which would make the driver attempt NTLM, is refused.

With an `ephemeral_role` credential (Phase 60) no standing login runs the statement. The
vaulted administrative login creates `pam_<call id>` with a random password in the template
role, the statement runs as it (`read_only` with its own rights, so no impersonation), and the
login is dropped. SQL Server logins never expire, so each is written down as a pending drop
before it is created and crossed off after it is dropped; a sweep drops whatever a failed drop
or a crash left, one replica at a time, until it is gone.

### 9.4 `http_call` (`api/tool_http.go`, `httpexec`)

The administrator registers a base URL and an allow list of `METHOD /path/pattern` entries
(`*` is one segment, a final `**` is any remainder). The agent names a method, a path, optionally
a query and a body.

Nothing the agent sends is parsed as a URL. The path is split, each segment decoded and checked
(no `..`, no empty segment, no encoded slash, no double encoding, no `@`), matched against the
allow list, and re-encoded onto the base, so the request can only go to the registered scheme,
host and port. The path and query must arrive **in canonical form**, so that the string a policy
rule matched is the string that is sent: a rule denying `/v1/admin/reset` cannot be stepped
around as `/v1/admin/res%65t`. That check (`httpexec.CheckShape`) runs before policy, so nobody
is asked to approve a request that cannot be sent.

Redirects are never followed and environment proxies are never used, so the injected credential
cannot travel anywhere else. A non-2xx status is a result. A request outside the allow list is
`http.blocked`: audited, alerted, and a risk signal.

### 9.5 The Kubernetes tools (`api/tool_k8s.go`, `k8s/tools.go`)

Three operations with a vaulted service-account token, or, with a `k8s_token_request` credential
(Phase 60), a token minted for each call: the vaulted token belongs to a service account that
may only create tokens for the one the calls run as, and TokenRequest gives each call that
account's token for ten minutes, recorded (`k8s.token_issued`) before it is used and kept
nowhere:

- `k8s_get`: one object, or one page (at most 500) of a kind from a fixed table of 18 namespaced
  kinds. **Secrets are not in the table.**
- `k8s_logs`: the tail of one pod's log (at most 5,000 lines, at most 7 days back, no follow).
- `k8s_rollout_restart`: a deployment, statefulset or daemonset, restarted the way `kubectl`
  does it (a strategic-merge patch of the pod template's annotations), annotated with
  `pamvmcp.io/call` and `pamvmcp.io/agent` so the cluster names the call that rolled it.

No argument becomes a path: every API path is built from the table and from names that passed
their validation rule, each segment escaped. There is no path to `exec`, `attach`,
`port-forward` or `proxy`. The namespace must be one the agent's grant names (a k8s grant names
1 to 32 namespaces; there is no wildcard); otherwise the call is `k8s.blocked` before the token
is opened.

### 9.6 `winrm_exec` (`api/tool_winrm.go`, `winrmexec`, `cmdguard/windows.go`)

One command through `cmd.exe` over WS-Management, HTTPS only (Basic authentication carries the
password in every request, so there is no plaintext switch). One shell per call: Create,
Command, Receive until done, Signal, Delete; the Delete runs under its own context so a command
that timed out never leaves a shell open on the host.

A deny list matches a command *as written*, and on Windows that is not always the command that
runs. So before the deny list, `cmdguard.WindowsEvasion` refuses the constructs that make them
differ: `cmd`'s `^` escape outside quotes, `%VAR:…%` substring editing, `cmd /v` delayed
expansion, PowerShell `-EncodedCommand` (in any abbreviation), backtick escapes, control
characters. Then the deny list is matched against the command and its lower-cased form.

### 9.7 The upstream MCP gateway (`api/upstream.go`, `mcp/client.go`)

An `mcp` target is another MCP server. PAMvMCP fronts it tool by tool.

**Pinning.** An administrator calls `POST /api/targets/{id}/pin`. PAMvMCP connects as a client
with the vaulted credential, lists the upstream's tools, and stores each one's name, description
and input schema with a SHA-256 over the three. A tool whose schema uses a JSON Schema keyword
the argument gate cannot evaluate (`$ref`, `oneOf`, `anyOf`, `not`, `patternProperties` and so
on) is not pinned: a gate that silently skipped a keyword would be a gate an upstream could
write around. Each pinned tool is registered as `<target>__<tool>` and governed by policy like a
native tool.

**Calling.** On an allowed call the gateway connects, **re-lists the upstream's tools**, and
compares the tool with its pin. If the name, description or schema changed, the tool is not what
the administrator approved. A tool description is an instruction a model reads, so a change after
onboarding (the "rug pull") deletes the pin (which hides the tool on every replica at its next
request), audits `upstream.tools_drifted`, alerts, and refuses the call until a human pins again.
Otherwise the
arguments are forwarded with the credential injected as a header, and everything the upstream
says back passes through a redactor that removes the injected value.

**Either era** (`mcp/client.go`, Phase 55). The first time PAMvMCP reaches an upstream, it asks
`server/discover` in MCP 2026-07-28.
- **Falling back.** A plain 400, 404 or 405, or a JSON-RPC error outside the range the revision
  reserves, is how an earlier server answers. The client then falls back to `initialize`, as
  that revision prescribes. A modern error means the upstream is modern and refused what was
  sent: no fallback.
- **Remembering.** The era is remembered per upstream address (`mcp.Eras`), so later calls skip
  the probe. An upstream that changes era is followed: its first answer in the other era sends
  the client to the other handshake, and the refused request is sent again, since it was not
  run.
- **What a modern upstream gets.** `_meta` and the mirrored headers on every request,
  `Mcp-Param-…` included, built from the schema just listed. It is never sent a session.

**Secretless upstreams** (`oauth_client`, `oauthcc`). The vaulted secret is an OAuth client
secret. It travels only to the token endpoint; the upstream sees a short-lived access token,
cached until shortly before it expires. If the upstream answers 401, the token is forgotten and
the call is tried once more with a fresh one.

**Upstreams that need a login** (`oauth_login`, `oauthlogin`, `api/oauth_login.go`). A server
that takes only a user's OAuth login has no secret to vault until somebody consents. PAMvMCP
becomes its OAuth client:

1. *Start* (`POST /api/targets/{id}/oauth/start`). The target is asked without a credential;
   its 401 names its metadata (RFC 9728), which names its authorization server, whose own
   metadata (RFC 8414) names the endpoints. Each document is held to what was asked: the
   resource, the issuer, PKCE `S256`. Every one of those URLs is one PAMvMCP was told, so
   each is fetched behind `netguard` (Phase 63): the host is resolved, an address that is not
   public is refused unless it is the target's own host, on the target's own private network,
   or listed in `PAM_OAUTH_PRIVATE_HOSTS`, and the connection is made to the address checked.
   The endpoints the server names for later (token, registration, revocation) are asked about
   now, and the authorization endpoint must be https. PAMvMCP becomes the server's client in the order MCP
   2026-07-28 prescribes (Phase 56):
   - a client the administrator supplies;
   - the client of the login a start replaces, kept only for that same server (issuer and token
     endpoint);
   - its own Client ID Metadata Document, where the server takes one. The `client_id` is the URL
     of `<PAM_PUBLIC_URL>/oauth/client.json`, and every token request carries a JWT PAMvMCP signs
     for that server with a key under custody (`private_key_jwt`, RFC 10070), so the login holds
     no client secret;
   - dynamic registration (RFC 7591) as a web application, the deprecated fallback.

   It then answers the URL a human consents at. It also sets a cookie
   on the browser that asked, whose hash the login row keeps (Phase 53). A shared login is
   started by an administrator. A per-user one is started only by the human it is for, signed
   on with their own key (`POST /api/me/logins`), for an account they proved (§5.4).
2. *Callback* (`GET /api/oauth/callback`, administration listener). The authorization server
   sends the browser back with a code and the `state`: a signed bearer for this one completion,
   stored as a hash and spent by one conditional `UPDATE`. Before anything else in the answer is
   read, its `error` included, the `iss` it names must be the server the login was started with,
   exactly, and must be there if that server promised it (RFC 9207, Phase 56): one server's code
   never reaches another's token endpoint. The login completes only if the
   browser also brings the cookie of the start, so a consent URL handed to someone else connects
   nothing; and a per-user login only if its human still holds that account proven. The PKCE verifier is not stored at
   all: it is an HMAC of the state's nonce under a key only the servers hold. The code is
   exchanged and the refresh token sealed into the vault under the credential's AAD.
3. *Each call* (`loginToken`). An access token is minted from the refresh token and cached per
   replica. A server that rotates refresh tokens ends the one presented, so one refresh runs at
   a time for a login, on this replica (a lock) and on every other (a lease), and it reads the
   row again first; the next refresh token is swapped into the vault on the envelope read.
4. *End*. Deleting the credential revokes it at the server (RFC 7009), then here; a human ends
   their own the same way (`DELETE /api/me/logins/{id}`).
5. *A scope it lacks* (Phase 56, `api/scope_challenge.go`). An upstream may answer that the token
   lacks a scope: 403, `insufficient_scope`, naming the scopes it needs. The scopes are recorded
   on the login, and the agent is told who must connect again. The next start of that login is a
   step-up: it asks for what the login had and what it lacked, and replaces it.

The pending login is itself a credential row, not yet connected: its client secret is sealed
like any other, so nothing about a login rests outside the vault. A target created with
`user_login` holds one login per session user (§5.4) and serves a call with the connection of
the human it is made for, or refuses it; no one else's is a fallback. A session user is a `sub`
*and* the issuer that vouched for it, so the same `sub` from another user issuer is someone else
and never rides the connection (gap G61). A login kept from before the issuer was recorded is
read as the one user issuer while exactly one is declared, and serves nobody while several are.

**Signals from the identity provider** (`api/signals.go`, `jwtid/set.go`, Phase 57). An issuer
that declares `signals:` pushes Security Event Tokens to `/api/signals` when it ends a session,
sees a credential change, or disables or purges an account. The SET is verified like the
issuer's other tokens and must be typed `secevent+jwt`, for PAMvMCP's audience, at most a day
old; its `jti` is spent once. What it says is kept per (issuer, subject): a revoked session
refuses the tokens issued before it; a disabled account refuses every token until it is
enabled; a purged one for good. `agentid` reads that state on every token it verifies, so a run
carried by an earlier token stops at its next request. The person's or agent's parked calls are
withdrawn and its delegations revoked, and a disabled workload's agent is suspended.

**A stop for one run** (`api/run_stop.go`, Phase 57). An approver names a run and a reason. The
broker refuses that run's calls first thing (after the kill switch), and refuses to deliver what
it was owed. The run's parked calls are withdrawn, and the delegations its `delegate` calls
minted are revoked with everything below them. It is an operator's stop: no risk score counts
it.

**A plan approved once** (`broker/plan.go`, `api/tool_plan.go`, Phase 58). `request_plan` names
exact calls and why. The broker judges every step as it would judge the call, so one refused
step refuses the plan, and parks the steps that need a human as one approval, for a group all
their rules accept. The approver sees every step. Once approved, a call that policy would park
spends a step instead, when it is the same agent's, in the same run, with the same tool,
canonical arguments, rule and approvers, inside the window. It then runs once under the
approver's name, and its rows say which step. The plan keeps its resume token's digest, so the
agent can end it with `withdraw_call`; a stop of its run ends it too.

**Asked again at the approval** (`Broker.refusedNow`, Phase 58). After a human approves and
before the call runs, policy is evaluated again. The revalidator has refreshed the agent from
the registry, because the parked row keeps no kind, environment or purpose. A deny, or a rule
that now wants approvers the decider is not one of, wins: the call is `denied`, and nothing runs.

### 9.8 `request_access` and `release_access` (`api/tool_jit.go`)

A grant is the only path to a target. `request_access` lets an agent *ask* for one bounded in
time, stating why. It needs no grant (that is the point), so policy alone decides; the expected
rule for production is `require_approval`. The grant it writes records who issued it (the
approver's name, or `policy:<rule id>`), the justification and the expiry. Asking again while a
grant is live returns the existing one unchanged, so a retried request cannot extend a window a
human sized. `release_access` hands a grant back. The minute sweep deletes what expires and
audits each as `grant.expired`.

## 10. The guardrails around an execution

### 10.1 The argument gate (`broker/schema.go`)

A native tool declares each argument as `string`, `int` or `bool`, optional with `?`. This is a
contract, enforced before policy:

- an **undeclared** argument is refused (policy only inspects fields a rule names, so an
  undeclared one would pass every guard);
- a **missing required** argument is refused;
- a **wrong type** is refused (policy compares a stringified value while the tool reads the raw
  one; a value they disagree about is a value a rule can be made to match while the tool does
  something else);
- an **empty string** is refused (present for policy, "no filter" for the tool).

Upstream tools are validated against their pinned JSON Schema, more strictly than JSON Schema in
one way: a property the schema does not declare is refused unless it says
`additionalProperties: true`.

### 10.2 The command deny list (`cmdguard`)

One regular expression per line (`PAM_COMMAND_DENY_FILE`), matched against every `ssh_exec`,
`db_query` and `winrm_exec` command before a credential is opened. A match is `command.blocked`:
audited, alerted, a risk signal. The package's own comment is exact about what this is: a
tripwire for the obviously dangerous shape, not a containment boundary. Policy decides who may
run what; the guard refuses what nobody should.

### 10.3 Result redaction (`redact`, `broker/opened.go`)

Two passes over every string in a result, before the agent sees it:

1. **Exact values.** Every plaintext the tool opened during this call (a password, a key, an
   injected header, a minted token, an ephemeral role's password) is replaced with
   `[REDACTED:credential]`, whatever the target printed.
2. **Patterns.** Private keys, AWS access keys and secrets, GitHub and Slack tokens, JWTs,
   `password=`-style assignments, credentials in URLs. An operator file can add patterns; the
   built-ins cannot be turned off.

The agent is told how many values were removed (`redactions`), never what. A redaction is
written to the trail under the agent, alerted, and counts toward its risk: a tool that hands
credentials back is seen, not just scrubbed.

### 10.4 The result cap (`broker.capResult`)

By the time a result exists the action has already run, so failing the call would hide the
output while keeping the side effect. An oversized result (`PAM_MAX_RESULT_BYTES`, 64 KiB) is
truncated instead: the longest strings are shortened first; if it is still over, non-scalar
fields are dropped and named under `dropped`; `truncated: true` is set.

## 11. A human in the loop: park, decide, collect

`broker/park.go`. A `require_approval` decision does not run the call and does not block the
request.

```mermaid
sequenceDiagram
    participant A as Agent
    participant P as PAMvMCP
    participant H as Approver
    participant T as Target
    A->>P: tools/call (the rule says require_approval)
    P-->>A: pending_approval, approval_id, resume_token
    P-->>H: alert: a call is waiting
    A->>P: tools/call collect_result (may poll)
    P-->>A: pending_approval (the token is not spent)
    H->>P: POST /api/approvals/{id}/approve
    P->>T: execute now, with the vaulted credential
    T-->>P: result
    P-->>H: the outcome, without the result
    A->>P: tools/call collect_result
    P-->>A: executed, with the result (the token is spent)
```

**Parking** (`park`). The arguments and the verified identity are held in the store as a
`ParkedCall`. The agent receives a single-use resume token (32 random bytes; only its hash is
stored, bound to the agent's subject). The window is the deployment's (`PAM_APPROVAL_TTL_MIN`,
15 minutes), which a rule's `ttl_seconds` may only narrow. At most 1,024 calls may be parked
deployment-wide and 32 per agent, so one agent cannot fill the queue. The `pending_approval`
chain row is fail-closed: a call the chain cannot show as parked is un-parked again.

**Deciding** (`Decide`). The gates, in order:

1. the call exists and is inside its window;
2. the kill switch is not engaged;
3. the decider is an administrator, or belongs to one of the rule's `approvers` (matched against
   the human's name, role and groups);
4. **four eyes**: the decider is not the agent's owner, nor the owner of any agent in a
   delegation chain, nor the human the call was made for (the session's user, §5.4): someone
   whose username is the `sub`, or the human bound to that (issuer, subject). The binding is
   read now, by `Broker.SessionAccount`, so one made while the call waited counts; the same
   function and the same `Excluded` decide who gets a decision link and what the queue and the
   card show. If the binding cannot be read the gate does not open for anyone: the decision
   is refused (`four-eyes-unchecked`, `503`) and the call stays parked. There is no
   administrator exception. Where the user's issuer declares `signin: {approvers: proven}`
   (Phase 52), the decider must also have proven a subject at that issuer (`Broker.Unproven`,
   which the minting of links asks too): anyone else is refused (`approver-unproven`, `403`),
   and a proof that cannot be read refuses everyone (`four-eyes-unchecked`);
5. **the claim**: deleting the parked row. On any number of replicas exactly one decider's
   delete succeeds, so two humans cannot both execute;
6. the agent still authenticates (its key is still active, or its delegation still resolves);
7. the decision is appended to the chain. If that fails, the call is not executed;
8. the tool is still the one the call was asked against (gap G71): a parked call keeps its
   tool's version, an upstream tool's pin, and a tool re-pinned since refuses the call, which
   never reaches the upstream;
9. policy, asked again of the agent as it now stands (Phase 58), does not deny the call or want
   another approver. A refusal at 8 or 9 is recorded as `denied` after the decision.

On approval the call executes now, on the replica that took the decision, through the same
`execute` as an allowed call. The `requested` row names the approver. The outcome is **sealed by
the vault** into the store. The approver is answered with the outcome *without its result*:
results belong to the agent that asked. If the sealed outcome cannot be stored after three
attempts, the approver is told so (503, and `outcome:unstored` on the trail row): the call ran
and the chain says so, but the agent will not be able to collect it.

**Collecting** (`Resume`). The `collect_result` tool with the token. While the call is still
parked the token is not spent and the answer is `pending_approval`, so the agent may poll. Once
decided, one conditional `UPDATE` spends the token (the first caller wins), the sealed outcome is
opened, deleted and delivered once. A decision taken late in the window leaves a grace period
(`PAM_APPROVAL_GRACE_MIN`, 5 minutes) to collect. The sealed outcome keeps the call's argument
digest, so the collection's chain row names the same digest as the call's other rows (gap G73).
A poll is a call of its run: it renews a modern run, which would otherwise end after 30 idle
minutes and strand a plan waiting in it (gap G69).

The `withdraw_call` tool lets the agent cancel its own parked call (`WithdrawByToken`). A call
nobody decides is swept at its expiry and recorded as `broker.approval.expired`.

**Two tools that are not brokered calls** (`api/tool_parked.go`, `policy/reserved.go`). The
same two operations exist as JSON-RPC methods, `broker/resume` and `broker/withdraw`, and for a
long time only as those. A standard MCP client gives its model the tools a server lists and
cannot send another method, so the tools are what such a client uses; both doors lead to the
same two functions (`collectParked`, `withdrawParked`) and write the same rows. Neither door
goes through `ProcessCall`, and for the tools that takes a decision in the dispatcher:

- The token is a bearer. A brokered call's arguments go into the chain row and the argument
  store; a token that rested there would outlive the call it opens. `answerParked` reads the one
  argument itself, as a declared schema would be read, and a refusal echoes no value.
- No rule is consulted. The token is bound to the subject that parked the call
  (`PeekResumeToken(hash, subject)`), which is all the authorization collecting ever had. So the
  two names are reserved (`policy.ReservedTool`): a policy with a rule on one does not load,
  the registry takes nothing under one, and an upstream tool, brokered as `<target>__<tool>`,
  cannot spell one.
- Waiting is not a call. Nothing here is counted by the rate limit or the risk signals, and a
  poll or a refusal writes no row. A delivered outcome writes `resumed`, which the daily budget
  counts (§4.2).

Because a model reads the result it is given and not this document, a `pending_approval`
outcome carries `next`, a sentence naming the tool to call, and the `initialize` instructions
name both. A refusal is a tool result with `isError` rather than a JSON-RPC error, for the same
reason. What a standard client still cannot do: be told when a human decides (no
server-initiated stream is opened, so the model must ask again), or recover a token it lost.

**Decision links** (`PAM_APPROVAL_LINKS`, `api/approval_links.go`). The parked call's alert can
carry one signed, single-use link per eligible approver (never an owner of the call), so a human
decides from Slack or Teams. The token's HMAC binds it to the call; its hash is a store row that
binds it to one human and one window. A `GET` only shows the call and a form, so a chat client's
link preview can never decide. The `POST` goes through the same `Decide`, with every gate above
applied at the moment of the click. A forged, spent or expired link is the same 404, counted
like a failed authentication.

**As a task** (Phase 66, `api/tasks.go`). A request of MCP 2026-07-28 that declares the Tasks
extension gets the parked call as `resultType: "task"`: the `taskId` is the resume token with
the two moments a task states, so `tasks/get` is the collection above and `tasks/cancel` the
withdrawal, through the same functions and the same rows. While the call waits the task is
`working`; decided, it is `completed` with the call's own result (a denial as `isError`), once,
or `cancelled`. Nothing is asked through the task: the decision stays with the humans of the
rule. The same phase answers a call that failed for a missing per-user login, to a client that
can open a URL, with `input_required` and the console's address (`api/elicit.go`).

**On the approver's phone** (Phase 67, `api/backchannel.go` over `internal/ciba`). When an
issuer declares `signin: {backchannel: …}`, parking a call also queues one row per human a
decision link would go to who has proven a subject at that issuer. A two-second tick claims
the rows that are due, one replica each: it asks the provider to have that subject authenticate
(CIBA, with the call's id, agent and tool as the binding message), then polls the token
endpoint no oftener than the provider allows. An answer decides only if its ID token is the
provider's for that request and names the proven subject; then the row is taken and the
decision goes through the same `Decide` as a click in the console. A refusal or a lapse ends
the question and leaves the call waiting; a call that left the queue takes its questions with
it; an approver's authenticator holds one question at a time.

## 12. The record: two trails

| | Primary trail | Audit chain |
|---|---|---|
| Table | `audit_events` | `chain_events` |
| Holds | everything: administration, lifecycle, refusals, one row per brokered call | the broker's call lifecycle and human decisions |
| Tamper evidence | none of its own; an evidence pack's signature holds a period of it | every row HMAC-linked to the one before; the head signed |
| Written | `Server.audit` (best effort, logged on failure) or `Server.mustAudit` (the action is undone or refused if it fails) | `auditchain.Chain.Append` |
| Leaves by | `GET /api/audit`, OCSF export, SIEM streaming, evidence packs | `GET /api/audit/chain`, `/api/runs`, evidence packs |

### 12.1 The chain (`auditchain/auditchain.go`)

```
hmac(row) = HMAC-SHA256( key, hmac(previous row) ‖ JSON[actor, on_behalf_of, action, detail, scope
                                                      (, session_id, client)] )
```

Each row's HMAC covers the previous row's HMAC and this row's content, so an edit, a reorder or
a deletion in the middle breaks the chain from that row on. The timestamp is recorded but
deliberately not covered, so a database's timestamp precision cannot make honest history read as
tampering.

**No forks.** The link is computed from the head the store reads back *inside the append*,
never from a cached value. In PostgreSQL the append takes a transaction-scoped advisory lock,
reads the last row, computes the link and inserts (`pgstore.AppendChainLinked`), so two replicas
cannot both extend the same head.

**What a row says.** The detail is `key:value` pairs. Every untrusted string goes through
`broker.Field`, which quotes it as a JSON string and bounds its length, so a value containing a
space and a colon cannot forge a field:

```
call:9f2c… tool:"ssh_exec" args_sha256:4b1e… args:{"command"="\"uptime\"","target"="\"stg-web-01\""}
rule:"staging-readonly" session:"…" client:"claude-code/2.1"
```

`args:` is a bounded summary for a human reading the row (at most 32 arguments, then `…+N`). `args_sha256` is the digest of the
full canonical arguments, which were stored at gate 4 and can be fetched and re-verified at
`GET /api/runs/args/{hash}`. An `executed` row carries `result_sha256`, `result_bytes` and
`redactions`. (Three rows carry a digest with nothing stored behind it, by design: a malformed
tool name, a kill-switch stop, and arguments over the cap. An evidence pack lists such digests
as `arguments_missing`.)

**Verifying.** `GET /api/audit/verify` recomputes every HMAC, a page of 1,000 rows at a time,
and names the first row that does not reproduce. A broken chain answers 409.

**Truncation.** A chain alone cannot detect that its *tail* was cut off. `GET /api/audit/head`
returns the head signed with ed25519 (over a domain-separated message of the last row's id and
HMAC). Archived out of band, a signed head later proves a chain is shorter than it was
(`?min_last_id=`) or that history before it was rewritten.

**Rotating the signer** (`api/signer.go`). A new seed is sealed into custody; a chain row hands
over to the new public key and carries the old signer's signature endorsing it; the lineage is
stored with a compare-and-swap so that of two rotations racing, exactly one takes effect. A
verifier holding only the first key can follow every later key back to it. The HMAC key is
untouched, so verification of the rows does not change.

### 12.2 Runs

Every chain row carries the MCP session id, so one agent run can be reassembled:
`GET /api/runs` lists runs with counts, `GET /api/runs/{session}` returns one run's events oldest
first: what the agent asked, what policy said, what ran, what a human decided, what was collected.

### 12.3 Session recording (`PAM_RESULT_RETENTION_DAYS`, `api/recording.go`)

Off by default. On, every executed result, **exactly as the agent received it** (after redaction
and the cap), is sealed by the vault under an AAD naming its call and its run, and kept for the
retention period. Reading one re-hashes the bytes and compares them with the `result_sha256` on
the chain's `executed` row: `verified: true` means what is served is what the chain digested.
The read itself is written to the trail first; if that row cannot be written, the result is not
served.

### 12.4 Evidence packs (`internal/evidence`, `GET /api/audit/export`)

One signed file for a period: the chain rows with their links, the server's own verification of
the whole chain at export time, the full arguments behind every digest, the primary trail, the
signed head, the signer lineage, and a posture snapshot (agents by status, standing against
time-bound grants, review coverage).

`pam-broker -verify-export FILE -trust <key or kid>` checks it offline, with no server and no
environment. The chain's HMAC key never leaves the server, so the verifier cannot recompute a
row's HMAC. What it does check: the signature over the pack's exact bytes; the lineage from a key
the verifier already trusts to the signer; that every row links to the one before it (no row was
left out); that the head, and any head archived earlier, agree with the rows; that each call's
arguments hash to the digest the chain carries; and, with `-previous`, that this pack continues
the one before it with no row between them.

### 12.5 Streaming to a SIEM (`internal/siem`)

The primary trail, mapped to OCSF (`internal/ocsf`: an API Activity, or a Detection Finding for
refusal-shaped events), shipped in batches to one sink: an HTTPS collector (NDJSON) or syslog
over TLS. It never sits in a request's path: it runs on its own goroutine, and a SIEM that is
down stops the cursor, not the broker.

- **A durable cursor** in the store moves only after the sink took the batch: delivery is
  at-least-once, and each record carries the row id a SIEM de-duplicates on.
- **One replica at a time** holds a lease (a compare-and-swap row with an expiry); the others
  idle and take over when it lapses.
- **Failure** backs off (doubling, capped at five minutes, with jitter), writes
  `siem.export_failed` at most once a minute, and alerts when the backlog passes a threshold.

Sigma rules for the stream live in `deploy/detections/` (Phase 59), keyed on `api.operation`,
PAMvMCP's action name; a test holds every name they use to the audit vocabulary.

Separately, `internal/alert` posts security events to a webhook (JSON, Slack or Teams), signed
with HMAC-SHA256 when a secret is set. Alerts are best effort: a bounded queue, one worker, and
an event that cannot be queued is counted and dropped rather than allowed to block an action.

## 13. Containment: limits, the three stops, risk

**Bounds on everything an agent sends or receives.** Request body 1 MiB; a batch 32 items;
arguments 16 KiB; a result 64 KiB; the declared client name 128 characters; each connector its
own output and time bounds.

**Failed authentication** is throttled per client address on both listeners (30 a minute).
Successful requests are never throttled by it. This counter is per replica, in memory.

**The kill switch** (`api/killswitch.go`). One cluster-wide stop, behind the `approve`
capability: `POST /api/killswitch {"engaged": true, "reason": "…"}`. The state is one row in the
store; each replica caches it for at most a second. While engaged, every call is refused before
policy, no parked call is decided, collected or withdrawn, and no decision link is spent. If the
state **cannot be read, calls are refused**: a stop button that stops working when the database
hiccups is not a stop button. A stopped call is chained as `broker.tool_call.stopped`, not
`denied`, so an operator's stop never counts against an agent's rate or risk.

`POST /api/agents/{id}/kill` stops one agent: its key is suspended, its parked calls withdrawn,
every delegation through it revoked.

**A stop for one target** (`api/target_stop.go`). `POST /api/targets/{id}/disable {"reason": "…"}`
and `/enable`, behind `approve` like the other two stops. The state is three columns on the
target's row (`disabled_at`, `disabled_by`, `disabled_reason`), set by one conditional `UPDATE`,
so of several humans on several replicas exactly one disables; nothing caches it, because every
call that resolves a target already reads its row. Nothing is deleted: credentials, grants and
pinned tools stay, and enabling restores the target as it was.

While it holds, the target is **absent exactly as an ungranted target is**. `list_targets` omits
it and a disabled upstream's tools leave `tools/list` (`listedTools`). Every tool that names it
gets the refusal of `grantedTarget`, `agent not authorized for target`; `request_access` cannot
open it, `release_access` cannot change it, `delegate` cannot hand on its tools. A call parked
before the stop is refused when a human approves it, because it executes then. The agent is not
told there is a stop, and one that never held a grant learns nothing.

The record is told. A tool that refuses because of the stop wraps its refusal in
`broker.Stopped(err, why)`. The broker gives the agent `err` and chains the call as
`broker.tool_call.stopped` with `why` (`target web is disabled: incident 46`) as its reason, the
action the kill switch's refusals carry. Since the risk score counts `denied` and `failed`, a
stop is nobody's risk signal; and since the grants are checked first, a call by an agent that
held none is still `failed`, its own. The human who approves a parked call the stop refuses
reads the record's reason, not the agent's.

**Risk** (`internal/risk`). Not a model: a weighted count of what the record already attributes
to the agent over a rolling window (24 hours), so every point traces to rows.

| Signal | Counted from | Weight |
|---|---|---|
| `broker.tool_call.denied` | chain | 2 |
| `broker.tool_call.failed` | chain | 1 |
| `command.blocked`, `http.blocked`, `k8s.blocked` | trail | 5 each |
| `agent.rate_limited` | trail | 3 |
| `agent.budget_exhausted` | trail | 5 |
| `broker.result.redacted` | trail | 4 |
| `agent.first_use` | trail | 2 |

A score of 10 is `elevated`, 30 is `high`. The score is always readable (`GET /api/risk`).
Acting on it is the operator's choice: with `PAM_RISK_SUSPEND_AT` set, an agent whose score
reaches the threshold is suspended automatically, its parked calls withdrawn, its delegations
revoked, recorded under the actor `system`. When an administrator re-enables it, the window
restarts from that moment, so it is judged on what it does next.

## 14. Lifecycle and governance

### 14.1 The agent registry (`api/registry.go`)

Every agent is created through one function, `api.addAgent`. It requires an **owner who is an
existing user**: the human held accountable, and the one person who may not approve the agent's
calls. An agent may also record a purpose, a client family and an environment, which policy
reads as `caller.agent_kind` and `caller.environment`.

Three ways to stop an agent, of increasing finality: **disable** (reversible), **kill** (disable,
plus withdraw its parked calls and revoke its delegations), **retire** (terminal: the key can
never authenticate again, its grants are deleted, the row stays for the record and the name is
never reused). Deleting a user suspends every agent that user owned.

### 14.2 Zero standing privilege

Each of these replaces a standing secret or a standing permission with something minted for the
call or bounded in time:

| Instead of | PAMvMCP can use | Where |
|---|---|---|
| a standing grant | a grant with an expiry, requested by the agent with a reason | `request_access` |
| an SSH password on the host | a certificate signed per call, valid for minutes | `ssh_ca` |
| a standing database login | a role created for the call and dropped after | `ephemeral_role` |
| an API secret at the upstream | a short-lived token minted from a client secret | `oauth_client` |
| a token a user pasted from a hosted service | the service's own login, held as a refresh token PAMvMCP alone presents | `oauth_login` |
| a static agent key | the workload's own attested token | workload identity |
| a password that never changes | rotation on the target | below |

### 14.3 Delegation chains (`api/delegation.go`, `agentid/delegation.go`)

An orchestrating agent calls `delegate` to mint a short-lived bearer for a **registered** child
agent, narrowed to tools it may call itself. The rules:

- **Never wider than the delegator.** Each tool must exist, be within the delegator's own
  subset, and be one policy could ever allow the delegator.
- **Bounded.** At most three hops (`a>b>c>d`), at most 32 tools, at most
  `PAM_DELEGATION_MAX_MIN` (60) minutes, and never past the delegator's own expiry.
- **Nothing is cached.** Every request by the child walks the delegation's ancestry and requires
  every link live and every agent in the chain active. Revoking a delegation, or disabling,
  killing, suspending or retiring any agent above the child, ends the child's authority on every
  replica at its next request.
- **Accountable.** The child is the actor; the root agent's owner is the accountable human;
  every chain row carries `actor_chain:`; four eyes excludes every owner along the chain; every
  target needs a grant for every agent in the chain.
- **For the same person.** A delegation minted in a session for a human stores that human
  (`delegations.for_user`). The child's `caller.user` and the `user:` of its rows come from the
  row, and a link minted under one user does not continue a chain minted under another (§5.4).

### 14.4 Access reviews (`internal/review`)

Ten rules computed on every read, so nothing is scheduled and nothing goes stale. Eight read the
inventory: an idle agent, an orphaned agent (its owner is gone), a key with no expiry, an unused
grant, a standing grant, an old credential, an unrotated password, a target no agent can reach.
Two read the record (Phase 59): a policy rule no call matched, and an agent with tools it may
call and did not; both are fixed in the policy file.
A reviewer **certifies** a finding (it is hidden for one period, then returns) or **revokes** it,
which applies the suggestion through the same code path the inventory uses, so the trail reads
the same either way.

### 14.4.1 What each agent uses (`internal/activity`, `api/activity.go`, `api/idle.go`)

**The activity map** groups the period's chain rows by call, so each call counts once, by the
last outcome its rows give it, under its person, target, tool and rule. It lists every live
agent, with what policy could ever let it call, what it did not call, and a privilege class
from what it can reach: commands and delegation are `highest`, a bounded tool on a granted
target `high`, an upstream tool `undetermined`, the inventory `low`.

**The least policy** is written from the policy in force, never beside it. Deny rules stay. A
rule that let calls run is narrowed to the agents and targets it served, and followed by a
refusal of what it matched beyond them, so no call can fall from it to a wider rule below. A
rule that let nothing run is refused. Every call is then decided as the policy in force decides
it, or refused. PAMvMCP rehearses the proposal on the same record and stops there: adopting it
is editing the file.

**First use.** Every executed call notes its (agent, tool, target) in `agent_usage`, through a
broker hook that sees every executed call, approved and plan steps included. The first ever,
past a seven-day learning period, is `agent.first_use`: a risk signal of weight 2 and an OCSF
finding.

**Idle agents** are swept hourly: past the notice threshold an agent is recorded and alerted,
past the disable threshold disabled. A setting per agent, swapped compare-and-swap, makes each
stretch of idleness act once across replicas, and keeps a human's enable from being overruled.

### 14.5 Credential rotation on the target (`api/rotate.go`)

For a password on an `ssh` or `postgres` target. The order is the argument:

1. open the current password and seal the new one, before anything is touched;
2. record `credential.rotation_started` (or change nothing);
3. log in with the current password and **keep that session**;
4. set the new password over it (`chpasswd` reading standard input; `ALTER ROLE CURRENT_USER`
   with a SCRAM verifier);
5. prove the new password with a fresh login;
6. swap the vault row, on condition that it still holds the envelope that was opened.

Anything that fails after step 4 puts the old password back over the held session and proves it.
A failure records exactly what state the target was left in: `unchanged`, `rolled_back`, or
`unknown` (a human must reset the account). A lease in the store keeps two rotations of one
credential from overlapping on any replica. The new password is never returned, logged or
written to a record.

### 14.6 Other surfaces

- **Kubernetes discovery** (`api/discovery.go`): lists pods labelled `pamvmcp.io/agent`, groups
  them by service account, and classifies each against the registry (registered, mismatch,
  unregistered, stale). Registering binds a service account that runs a labelled workload *right
  now* to a new agent under the cluster's token issuer. Discovery never mints a key.
- **OAuth 2.1 protected resource** (`api/oauth.go`): with `PAM_OAUTH_RESOURCE`, the front door
  publishes RFC 9728 metadata and gates scoped tokens: `pam:inventory` for listings,
  `pam:tools` for everything else.
- **Administration MCP** (`PAM_ADMIN_MCP`, `api/admin_mcp.go`): `/admin/mcp` on the
  administration listener only, for a human's own assistant under that human's token. Thirteen
  read-only tools that run what their REST twins run, behind the same capabilities. Nothing
  there approves, creates, changes or stops anything.
- **The console** (`internal/web`): one embedded page, served with a strict Content-Security-
  Policy and a per-request nonce, calling the REST API with the human's key.

## 15. Several replicas, one system

The Kubernetes manifests run two replicas with no session affinity. Replicas share only the
database; the design question for every piece of state was where it lives.

| State | Where it lives | What keeps replicas consistent |
|---|---|---|
| Chain HMAC key, signer seeds | the store, vault-sealed | insert-if-absent; the loser reads the winner's |
| Chain appends | `chain_events` | an advisory lock; the head is read inside the append |
| MCP sessions | nowhere | the id authenticates itself under a key all replicas derive |
| Parked calls, outcomes | the store | deleting the parked row is the claim |
| Resume tokens, approval links | the store, hashed | one conditional `UPDATE` spends each |
| Upstream tool registry | pins in the store; a registry per replica | a fingerprint of the pin set, compared before every request |
| Kill switch, signer lineage | a settings row | read through a cache of at most one second |
| Rate limit, daily budget, risk | counted from the chain and the trail | the record is the counter |
| SIEM export, rotation of one credential | a lease in a settings row | compare-and-swap with an expiry |
| Migrations | the database | an advisory lock |
| Sweeps | every replica runs them | single-statement deletes; nothing is claimed twice |
| Policy, deny list, redaction, issuers | a file each replica mounts | each replica's watcher reloads it |
| Failed-auth throttle, minted OAuth tokens, declared client names | per replica, in memory | nothing: they are a throttle and two caches |

## 16. Fail closed: what is refused, and when

The rule is in `CLAUDE.md`: *never execute what cannot be audited.* Where it is applied:

| If this cannot be done | Then |
|---|---|
| Load the configuration, the policy, the deny list, the redaction file | the server does not start |
| Open every vault token under the master key | the server does not start |
| Reconcile an explicit chain key with the one in custody | the server does not start |
| Read the pinned upstream tools | the server does not start; later, the request is answered 503 |
| Store the call's full arguments | the call is refused |
| Append `requested` to the chain | the call is refused; nothing runs |
| Read the record a rule's `after` asks about (Phase 64) | the call is denied under that rule |
| Count a rule's budget, or read or write a run's taint (Phase 64) | the call is refused: `policy state unavailable` |
| Record a proof of possession as used (Phase 65) | the request is answered 503: a proof that cannot be checked for replay is not accepted |
| Append `pending_approval` | the call is un-parked |
| Append the human's decision | the approved call is not executed |
| Record a verdict (a denial) | the agent is told the record is unavailable, not "denied" |
| Count the agent's rate or budget | the call is refused |
| Read the kill switch | calls are refused |
| Write `target.disabled` or `target.enabled` | the target is put back as it was; the human gets 503 |
| Read which targets are disabled, for `tools/list` | the listing fails |
| Write `oauth.login_started` | the pending login is deleted; nothing was started |
| Write `oauth.login_completed` | the token is revoked at the server and the credential deleted |
| Take the refresh lease of a login, or read its row under it | the call fails; no token is presented |
| Re-validate the agent at decision time | the call is dropped |
| Write `ssh.cert_issued` | the certificate is not presented |
| Write `credential.create`, `agent.create` | the row is deleted again |
| Write `delegation.issued` | the delegation is revoked again |
| Write `credential.rotation_started` | nothing is changed on the target |
| Write `approval.links_issued` | the links are deleted; the card goes out without them |
| Write `run.result_read`, `audit.export` | the result or the pack is not served |

Two deliberate exceptions go the other way, because re-opening access to keep a log tidy would
be the wrong trade: a **revocation** (a delegation, a kill, a retirement) and a **risk
suspension** stand even when the trail cannot record them, and the caller is told so.

One thing cannot be undone: an `executed` call whose final row fails to write. It already has
its fail-closed `requested` row and a result that is true, so nothing is changed.

A related rule covers the requester rather than the store. Once something cannot be undone (a
side effect was requested, a parked call was claimed, a token was spent), the record-keeping
that follows does not depend on the requester staying connected (`broker.Settled`,
`api.uninterrupted`, §4.3). An agent or an approver that hangs up changes nothing about what is
written.

## 17. Storage

`store.Store` (`store/store.go`) is composed of small per-area interfaces. Two implementations
must pass the same conformance suite (`store/storetest`): `memstore`, in memory, and `pgstore`,
over `pgx`. Adding a store method means adding it to the suite.

Eighteen tables, created by numbered SQL files embedded in the binary and applied at `Open`
(`pgstore/migrations`). A migration is never edited after it ships; a change is a new file.

| Area | Tables |
|---|---|
| Inventory | `targets`, `credentials`, `target_grants`, `upstream_pins` |
| Identities | `agent_keys`, `users`, `user_subjects`, `signin_states`, `delegations` |
| The record | `audit_events`, `chain_events`, `call_args`, `call_results` |
| Approvals | `parked_calls`, `resume_tokens`, `call_outcomes`, `approval_links` |
| Keys and state | `key_material`, `settings`, `reviews` |

What the database holds of a secret is only ever a vault envelope or a SHA-256. The master key
is not in it: a database dump alone opens nothing.

## 18. Deployment and how it is tested

**Deployment is Docker or Kubernetes only.** The image is a static binary on a distroless,
non-root base with no shell; its health check is the binary's own `-healthcheck` flag. The
Compose file runs it beside a PostgreSQL that accepts only SCRAM authentication, both with a
read-only root filesystem, PAMvMCP itself with every capability dropped. The Kubernetes manifests
(`deploy/k8s`) run two replicas spread across nodes, non-root with a read-only filesystem, two
Services (one per listener), a default-deny NetworkPolicy that admits agents to `:8443` and
administrators to `:8080` by namespace label, and a PodDisruptionBudget. The Secret is created
out of band, deliberately not listed in the kustomization.

**Test style: prove the property end to end, not with mocks.** Each connector has an in-process
server that accepts only the right credential: `sshtest` is an sshd that accepts only the
vaulted password (or only certificates from the vaulted authority), `mcptest` an upstream MCP
server that accepts only the vaulted bearer and can rewrite its tools, and likewise `mssqltest`,
`winrmtest`, `k8stest`, `jwtidtest`. The `api` tests build the whole stack over `memstore` and
drive it through HTTP: `TestSSHExecJIT` runs a command on a host whose sshd accepts only the
vaulted password, through an agent that never possessed it.

CI runs five jobs: the Go job (`gofmt`, `vet`, `staticcheck`, `govulncheck`, `gosec`, build,
`go test -race` with coverage); the store suite and the multi-replica tests against a live
PostgreSQL; the SQL Server suites against SQL Server 2022; an image build that must boot and
pass its own health check; and manifest validation.

## 19. Limits the code states about itself

These are in the source, usually as a comment beside the code that has the limit.

- **Alpha, educational.** Not audited externally.
- **The master key is local.** The only KEK provider is `LocalKEK`, which holds
  `PAM_MASTER_KEY` in process memory. The `KEK` interface is where a KMS or HSM would go.
- **The deny list and the SQL escape-hatch lists are tripwires**, not boundaries. The controls
  are policy (name the commands an agent may send) and a least-privilege account on the target.
  The PostgreSQL one-statement check counts `;` anywhere in the text, so a statement with one
  inside a literal is refused.
- **SSH host keys are not verified unless `PAM_SSH_KNOWN_HOSTS` is set**; the server warns at
  start. `PAM_DB_SSLMODE=require` (the default) and `PAM_MSSQL_TLS=require` encrypt without
  verifying the server.
- **The primary trail is not hash-chained.** Only the broker's chain is. An evidence pack's
  signature is what holds a period of the trail.
- **The chain's timestamps are not covered by the HMAC**, by design.
- **An offline verifier cannot recompute row HMACs**: the key never leaves the server. It checks
  linkage, signatures and digests, and carries the server's own verification, signed.
- **Session ids and client names are declared, not verified.** They reassemble a run; they
  decide nothing.
- **An upstream names its own authorization server.** PAMvMCP checks that each document is
  about what was asked, fetches only https URLs without following redirects, and since Phase
  63 reaches nothing inside the operator's network on the upstream's word; but who holds the
  consent is the upstream's choice; the start answers the server's name so a human reads it
  before signing in. Through an egress proxy an address is checked and not pinned.
- **A login link is a bearer for one consent.** Whoever opens it connects *their* upstream
  account. On a `user_login` target the administrator hands each person their own.
- **Nothing is pushed to an agent.** `GET /mcp` is 405: a parked call's outcome waits to be
  collected (`collect_result`), and an agent that never asks, or that lost its resume token,
  never gets it.
- **A scope is a label in the record**, not a constraint on what executes.
- **Exact-value redaction skips secrets shorter than 8 bytes**: replacing them would shred
  ordinary text, and a credential that short is a misconfiguration.
- **Alerts are best effort**; the record is the trail, not the webhook.
- **The failed-authentication throttle is per replica.**
- **`memstore` keeps nothing across a restart** and exists for tests and demos.

## 20. Where to read the code

In this order, about a dozen files carry the whole mechanism:

| To understand | Read |
|---|---|
| How it is wired | `cmd/pam-broker/main.go` (`run`), `cmd/pam-broker/custody.go` |
| The front door | `internal/api/mcp_handlers.go`, `internal/mcp/session.go` |
| The decision loop | `internal/broker/broker.go` (`ProcessCall`, `execute`, `finish`) |
| Approval | `internal/broker/park.go` (`park`, `Decide`, `Resume`), `internal/api/tool_parked.go` |
| The stops | `internal/api/killswitch.go`, `internal/api/target_stop.go` |
| Policy | `internal/policy/policy.go` (`Load`, `Evaluate`, `Condition.match`) |
| Identity | `internal/agentid/agentid.go`, `delegation.go`, `jwt.go`; `internal/auth/auth.go`; a proof by sign-in: `internal/api/signin.go`, `internal/signin/signin.go` |
| The vault | `internal/vault/vault.go`, `internal/store/store.go` (the AAD functions) |
| The record | `internal/auditchain/auditchain.go`, `internal/store/actions.go` |
| One tool, start to finish | `internal/api/tool_ssh.go`, then `internal/sshexec/sshexec.go` |
| The gateway | `internal/api/upstream.go`, `internal/api/oauth_login.go` |
| Every route and its capability | `internal/api/server.go` (`routes`) |
| The persistence contract | `internal/store/store.go`, `internal/store/pgstore/migrations/` |

Then the references: [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md) §4 for every
`PAM_*` variable, §5 for the full audit vocabulary, §6 for the invariants;
[MANUAL.md](MANUAL.md) for the `curl` recipes; [SECURITY-GAPS.md](SECURITY-GAPS.md) for what the
self-audits found.

## Change log

| Date | Change |
| --- | --- |
| 2026-11-30 | Phase 51 (v0.1.52): §9.7 a per-user connection is chosen by `sub` and issuer (G61); §7 `caller.user_issuer` (G63); §5.4 the issuer for policy. |
| 2026-12-01 | Phase 69 (v0.1.70), gaps G75–G78: §7 a call nobody could judge is an operator's stop. |
| 2026-12-01 | Phase 68 (v0.1.69): §7 the external decision point (AuthZEN). |
| 2026-12-01 | Phase 67 (v0.1.68): §11 a parked call put to an approver's authenticator (CIBA). |
| 2026-12-01 | Phase 66 (v0.1.67): §11 a parked call as an MCP task; a missing login as a URL elicitation. |
| 2026-12-01 | Phase 65 (v0.1.66): §5.2 a credential bound to a key and its proof of possession; §16 a proof that cannot be checked for replay. |
| 2026-12-01 | Phase 64 (v0.1.65): §4.3 gate 7 reads the record and the run's taint, gates 7a (budget) and 7b (taint); §7 policy across calls; §16 what it refuses when it cannot read. |
| 2026-12-01 | Phase 63 (v0.1.64): §9.7 a login's server-named fetches behind `netguard`, the consent over https, an `oauth_client` that signs instead of holding a secret; §19 the limit restated. |
| 2026-12-01 | Phase 62 (v0.1.63): §5.2 a bearer is an access token by its type, `crit` refused, `act` refused from an agents' issuer, a SPIFFE trust domain by its bundle; §5.4 an actor bound by its own issuer, and the earlier actors on every row. |
| 2026-12-01 | Phase 61 (v0.1.62): §11 the decision's gates 8 (the tool asked against, G71) and 9 (policy asked again, Phase 58); collecting names the call's digest (G73) and renews a modern run (G69). |
| 2026-12-01 | Phase 60 (v0.1.61): §9.3 a login per call on SQL Server; §9.5 a token per call on Kubernetes. |
| 2026-12-01 | Phase 59 (v0.1.60): §14.4.1 what each agent uses (the activity map, the least policy, first use, idle agents); §14.4 two findings from the record; §13 the first-use weight; §12.5 the detection rules. |
| 2026-12-01 | Phase 58 (v0.1.59): §9.7 a plan approved once, and policy asked again at the approval. |
| 2026-11-30 | Phase 57 (v0.1.58): §9.7 signals from the identity provider and a stop for one run. |
| 2026-11-30 | Phase 56 (v0.1.57): §9.7 how PAMvMCP becomes a server's client (its metadata document, a signed assertion), which server answered (RFC 9207), scope challenges and the step-up. |
| 2026-11-30 | Phase 55 (v0.1.56): §4.1 both eras, step 0 the `Origin` check, §4.1.1 a request of MCP 2026-07-28 (the checks, the methods, the mirrored arguments, the run); §9.7 an upstream of either era. |
| 2026-11-30 | Phase 54 (v0.1.55): no change to the mechanism described; the cookies of §5.4 and §9.7 are one per start (G64). |
| 2026-11-30 | Phase 53 (v0.1.54): §9.7 a login completes only in the browser that started it; a per-user login is started, and ended, by its human, for an account they proved. |
| 2026-11-30 | Phase 52 (v0.1.53): §5.4 a binding proven by signing in (the start, the cookie, the callback, the ID token, the outcomes); §11 gate 4 the proof an issuer can require; §2 `signin`; the table list gains `signin_states`; §20 the files. |
| 2026-11-28 | Phase 50 (v0.1.51): §5.4 who the person behind a session is (the issuer beside the `sub`, the binding of a human to the subjects they sign in with); §11 gate 4 resolves it and fails closed; the table list gains `user_subjects`. |
| 2026-11-28 | Phase 49 (v0.1.50): the review of Phases 45–48; no statement here changed (the lease of §9.7 is now sized from the token request's bound). |
| 2026-11-28 | Phase 48 (v0.1.49): §9.7 upstreams that need a login (start, callback, the per-call mint with rotation, the end; the pending login as a credential; `user_login`); §2 `oauthlogin`; §9 the credential kinds; §14.2 the table of what replaces what; §16 three rows; §19 two limits; §20 `api/oauth_login.go`. |
| 2026-11-28 | Phase 47 (v0.1.48): §5.4 the human behind a session (the token of a `delegation: user` issuer, the agent bound by client, the subject, where the user is written); §5.1 the subject with a user; §7 `caller.user`; §11 four eyes over the session's user; §14.3 a delegation carries it. |
| 2026-11-28 | Phase 46 (v0.1.47): §13 a stop for one target (the state, absence as an ungranted target, `broker.Stopped` and what the record says), retitled for the three stops; §4.1 a disabled upstream's tools leave the listing; §6 the stop is held where the grant is; §16 two rows; §20 `api/target_stop.go`. |
| 2026-11-28 | Phase 45 (v0.1.46): §4.1 the two tools every caller is listed and where a call for one leaves the path; §9 they are native and not registered; §11 collecting and withdrawing by tool, why neither is a brokered call, what a standard client still cannot do; §19 nothing is pushed to an agent; §20 `api/tool_parked.go`. |
| 2026-11-28 | After v0.1.45 (released with v0.1.46): §2 names `repodocs`, the test-only package behind the root README's TL;DR. |
| 2026-11-28 | Phase 44 (v0.1.45): §4.3 the gates in their new order (arguments stored before the delegated subset and the schema) and what happens after an execution when the requester hangs up; §11 an outcome that cannot be stored; §12.1 the bounded summary and the three rows with nothing behind their digest; §16 the rule about the requester. |
| 2026-11-27 | First version, written from the code at v0.1.44 (`f2a9048`): the start-up order, the life of a tool call gate by gate, identity, the three authorization layers, the policy engine, the vault, each tool, the guardrails, approval, the two trails, containment, lifecycle, the replica model, the fail-closed table, storage, deployment and tests, stated limits, a reading order. |
