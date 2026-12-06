# PAMvMCP Roadmap

> 🧭 **A record, kept as it was written.** PAMvMCP became the agent broker of
> [PAMv2](../README.md) on 2026-12-04. This file is PAMvMCP's roadmap up to that day, Phases
> 0–69, and it is where this tree's documents point for the history of the code they describe.
> It was "the source of truth for phase order" while PAMvMCP was a project of its own; new work
> is planned in [PAMv2's roadmap](../../ROADMAP.md). The status line of this tree's README is
> still held to this file by `go test ./internal/repodocs`.

Guiding principle: **fully functional at every step**. Each phase ships something that runs end
to end, passes tests, and (from Phase 7) deploys as code. Phases build on each other but stay
independently releasable. This file is the source of truth for phase order and status; it is a
hard project constraint, not a wishlist.

Status: ✅ done · 🚧 in progress · ⬜ planned

## Phases

### Phase 0 — Foundations ✅ (2026-10-19)

- **Deployment constraint (fixed 2026-10-19): PAMvMCP ships as a container only, run under Docker or Kubernetes.** No OVA, no bare-metal installer.
- Go module, layout (`cmd/`, `internal/`), CI gates (gofmt, vet, staticcheck, govulncheck, gosec, race tests).
- `internal/vault`: envelope encryption (per-secret AES-256-GCM data key wrapped by a pluggable KEK; local KEK; `v1:` versioned tokens; AAD binding).
- `internal/config`: strict `PAM_*` parsing, cross-field validation, fail-loud.
- `internal/logging`: slog, per-service tagging.
- `cmd/pamvmcp`: `-genkey`, `-version`, `-healthcheck`, and a server that starts and answers `/healthz`.
- The living docs: README, this roadmap, [high-level](../../agentbroker/docs/ARCHITECTURE-HIGH-LEVEL.md) and [low-level](../../agentbroker/docs/ARCHITECTURE-LOW-LEVEL.md) architecture, the [agent threat model](../../agentbroker/docs/AGENT-THREAT-MODEL.md).

### Phase 1 — Inventory, vault, administration API, audit trail ✅ (2026-10-19)

- `internal/store`: `Store` interface + domain types (`Target`, `Credential`, `AgentKey`, `TargetGrant`, `User`, `AuditEvent`, `KeyMaterial`); `memstore`.
- Zero standing access: a grant names an existing agent; an agent key names an existing human owner (four-eyes rests on it).
- `internal/auth`: three human roles (`admin`, `approver`, `auditor`) and the non-human `agent` role; capability matrix; `Principal`; `Resolver` over the bootstrap key and per-user tokens (SHA-256 stored).
- `internal/api`: REST for targets, credentials (vaulted on write, never serialized), users, agent keys, grants, audit; `authz(cap, handler)` middleware; every sensitive action audited with an actor.
- Audit trail with an actor on every row; `GET /api/audit`. Credential and agent creation are audit-or-rollback.
- Proven by an integration test over the real handlers: the secret never appears in a listing, an audit row or the stored model beyond its vault token; denials audit under the real user; deletes cascade.

### Phase 2 — Agent identity, policy, broker, audit chain, MCP front door ✅ (2026-10-19, v0.1.0)

- `internal/agentid`: static agent keys (owner mandatory, expiry, disable), `Verifier`.
- `internal/policy`: YAML rules, first match wins, default deny; conditions over `args.*` and `caller.*`; `present`; `agents`/`not_agents`; `require_approval` with approver groups; `ttl_seconds` only where it means something.
- `internal/auditchain`: keyed-HMAC chain + ed25519 signed head; key custody in the store sealed by the vault.
- `internal/broker`: registry, schema validation before policy, capability backstop, chain-before-execute, result cap, outcome cache.
- `internal/mcp`: JSON-RPC 2.0 core + **Streamable HTTP** server transport (`POST /mcp`, `Mcp-Session-Id`, `MCP-Protocol-Version`, batches), `initialize`/`ping`/`tools/list`/`tools/call`.
- Tools: `list_targets`, `list_credentials` — answering only for the targets the calling agent is granted.
- `tools/list` narrowed to what policy could ever allow this agent.
- Chain keys under **custody**: the HMAC key and the head-signer seed are generated once, sealed by the vault into the store, and converge across restarts and replicas; an explicit `PAM_AUDIT_HMAC_KEY` that disagrees with custody refuses to start.
- `require_approval` parks and chains the call as `pending_approval`; the human decision and resume arrive in Phase 4.
- Proven by an integration test over the live front door: opaque 401s, session ownership, version refusal, listing narrowed per agent, inventory answering for granted targets only, schema refusal before policy, unknown tool = denial, batch + notification, DELETE, a disabled agent refused at once, the primary trail carrying owner, client and transport.

### Phase 3 — Just-in-time SSH execution ✅ (2026-10-19, v0.1.1)

- `internal/sshexec`: one-shot `Exec` over `golang.org/x/crypto/ssh`, password or key credential, host-key pinning via known_hosts, bounded output, context-cancellable.
- `ssh_exec` tool: grant check → command guard → chain → decrypt → dial → result; the credential exists only inside `Execute`.
- `internal/cmdguard`: regex deny list (`PAM_COMMAND_DENY_FILE`), fatal if it yields no patterns.
- `username?` selects the account when a target holds several credentials; several and none named is a refusal, not a guess.
- Proven by an **in-process sshd that accepts only the vaulted password** the agent never possessed: the host saw exactly the allowed commands, the blocked one never reached it, and the secret appears in no result, audit row or chain event.
- `deploy/command-deny.example.txt` ships as the starting deny list.

### Phase 4 — Human in the loop ✅ (2026-10-19, v0.1.2)

- Parked calls, single-use resume tokens (hash stored, bound to the parking agent), `GET /api/approvals`, `POST /api/approvals/{id}/approve|deny`.
- Four-eyes: the agent's owner may not approve; approver-group separation of duties; re-validation of the agent at decision time; expiry sweep.
- `broker/resume` over MCP; `pending_approval` is not an error, `denied` is. Polling before the decision returns `pending_approval` without spending the token; once decided, the first spend wins and an executed result leaves the cache with it.
- Four-eyes has **no administrator exception**: the accountable owner of an agent never approves its call, whatever their role. Administrators do bypass the approver-group check.
- The approver sees the outcome's status, never the result; results belong to the agent that asked.
- A stale approval (agent disabled after parking) is `409` and nothing runs; a minute-ticker sweeps expired parked calls.
- Proven end to end: the agent parks over MCP, humans decide over REST (auditor 403, owner 403, group member 200), the host ran the command exactly once, the agent collected once, the token died, a stranger could not spend a fresh one, deny carries the reason, and the trail names the humans.

### Phase 5 — Upstream MCP gateway ✅ (2026-10-19, v0.1.3)

- Target kind `mcp`: an upstream MCP server (Streamable HTTP) with a vaulted bearer/header credential.
- `internal/mcp` client; tools discovered at onboarding and **pinned** (hash of names + schemas + descriptions); drift hides the changed tool and audits `upstream.tools_drifted` until an admin re-pins.
- Dynamic tools `<target>__<tool>` registered per upstream; policy applies per tool; the upstream credential is injected as a header inside `Execute` and never returned.
- Upstream tools carry real JSON Schemas: the broker validates arguments against them (stricter than JSON Schema on undeclared properties) and advertises them verbatim.
- One injected credential per upstream (`bearer` or `header`); `https://` required unless `PAM_UPSTREAM_ALLOW_HTTP`; redirects never followed; upstream bodies bounded at 8 MiB; the SSE response form is understood.
- Drift is checked **per call** against the live tool list (one extra round trip, the honest price of a rug-pull defence that cannot go stale).
- Proven against an in-process upstream MCP server that accepts only the vaulted bearer: the upstream saw the bearer and never the agent's key; a rewritten description was refused, hidden and audited; re-pinning restored it.

### Phase 6 — The 5250 console ✅ (2026-10-19, v0.1.4)

- `internal/web`: one embedded page, AS/400 / IBM 5250 green phosphor, keyboard-first (Enter, Esc/F12, F3, F5, F6, ↑/↓, numeric options); Sign On, a role-aware main menu, Work with Targets (credentials, grants, upstream tools, pin), Agents (create with the once-shown key, disable/enable, delete), Users (create with the once-shown token), Approve Agent Tool Calls (approve/deny with a reason), Display Audit Trail (filter).
- Served at `/` and `/console` on the administration listener only, behind a per-request CSP nonce (`default-src 'none'`); the key lives in `sessionStorage` and travels as `X-API-Key`; secrets are typed into password fields and never displayed back.
- A Go test extracts the inline script and has `node --check` parse it, so a syntax error cannot ship inside `go:embed`.

### Phase 7 — PostgreSQL store, Docker and Kubernetes ✅ (2026-10-19, v0.1.5)

- `internal/store/pgstore` with embedded versioned migrations; `storetest` contract suite run against memstore and (gated) live Postgres.
- `deploy/docker`: Dockerfile (distroless, non-root, `-healthcheck`), compose with hardened Postgres.
- `deploy/k8s`: Deployment (two listeners as two Services so agents and administrators land on different network paths), ConfigMap for the policy and deny list, Secret example, NetworkPolicy, probes.
- **Docker and Kubernetes are the only supported deployments.** No virtual appliance, no host installation; `go build` is for development.
- `storetest` exercises every `Store` method (targets, credentials, agent keys with pointer isolation, grants with both cascades, users with group isolation, audit paging, linked chain append, resume tokens peek/consume/spent/foreign/expired, pins replace/list/cascade, key material put-if-absent); memstore passes it in the unit suite, pgstore passes it against a live PostgreSQL in CI and was run against PostgreSQL 18 locally.
- pgstore: chain appends under `pg_advisory_xact_lock`, resume tokens spent by one conditional `UPDATE … RETURNING`, migrations under a session advisory lock, case-insensitive unique names via `lower()` indexes, cascades through foreign keys.
- CI gains three jobs: the pgstore suite against a Postgres service, `docker build` + an image smoke, `kustomize build | kubeconform -strict` + `docker compose config`.

### Phase 8 — Hardening ✅ (2026-10-19, v0.1.6)

- `PAM_AGENT_RATE_PER_MIN` (fixed window per agent, bounds a burst) and `PAM_AGENT_BUDGET_PER_DAY` (rolling 24h, counted from the chain's `executed` + `resumed` rows so the number read is the number enforced; denials and failures do not consume it; an unreadable count refuses the call). Refusals audit `agent.rate_limited` / `agent.budget_exhausted` under the agent.
- `GET /api/audit/verify[?min_last_id=N]` (HMAC walk, 409 when the chain says history changed or is truncated), `GET /api/audit/head` (signed head + signer public key, for out-of-band archiving), `GET /api/audit/chain`, `GET /api/audit/ocsf` (API Activity 6003 / Detection Finding 2004).
- `PAM_ALERT_WEBHOOK_URL`: best-effort JSON POSTs for a parked call, a denial, a blocked command, a drifted upstream tool, a rate or budget refusal; never blocks the action.
- pgstore migration 0002 indexes the budget count. Proven end to end: budget then rate limit refuse in order and alert; verify/head/ocsf answer; auditors may verify, agents cannot reach the admin surface.

### Phase 9 — Parked calls in the store (HA) ✅ (2026-10-19, v0.1.7)

- `store.ParkedCall` + `ParkedCallStore` and `CallOutcomeStore`: a `require_approval` call is parked in the store, not in one replica's memory; the decided outcome is **vault-sealed** (`CallOutcomeAAD`) and stored until the agent collects it or it expires.
- Deleting the parked row is the **claim**: of two humans (or replicas) deciding at once, exactly one executes; the other gets "no such approval".
- Any replica can list, decide, withdraw, sweep or hand back a call; the sweeper also expires stored outcomes.
- pgstore migration 0003; the conformance suite covers both stores; `deploy/k8s` runs two replicas.
- Proven by a three-broker test over one store: park on A, see and decide on B, collect on C, lose the claim on A, token dead everywhere.

### Phase 10 — `db_query`: just-in-time PostgreSQL access ✅ (2026-10-19, v0.1.8)

- Target kind `postgres` (host, port, database) with a `password` credential for the role; `internal/dbexec` runs **one statement per connection** with the vaulted role password opened only between decrypt and connect.
- `mode: read_only` (default) runs inside a `READ ONLY` transaction the **server** enforces; `read_write` is what a policy parks for a DBA. Policy never parses SQL.
- The same deny list guards SQL (`command.blocked`); multi-statement bodies are refused; rows capped (`PAM_DB_MAX_ROWS`), bytes capped by the broker; `PAM_DB_SSLMODE` defaults to `require`.
- Proven against a live PostgreSQL (CI service; PostgreSQL 18 locally with scram): the role accepts only the vaulted password the agent never had; a write under read-only is refused by the server; a `read_write` call parks; blocked and multi-statement SQL never reach the database.

### Phase 11 — Agent runs ✅ (2026-10-19, v0.1.9)

- A run is one MCP session. Chain rows now carry `session_id` and `client` as indexed columns (migration 0005), not covered by the HMAC but duplicated, quoted, inside the covered detail — a column that disagrees with its detail is an edit.
- `GET /api/runs` (summaries: agent, owner, client, first/last activity, events, executed, denied, pending) and `GET /api/runs/{session}` (every chain event of one conversation, oldest first), both `read_audit`.
- Console menu 6, *Display Agent Runs* → 5=Display shows the conversation: what the agent asked, what policy said, what ran, what a human decided, what was collected.

### Phase 12 — The review of Phases 9–11 ✅ (2026-10-19, v0.1.10)

A read-only code review of the last three phases, every finding verified before it was fixed:

- **Run counts never settled.** `Pending` counted every parked call and never came down; a run whose call was approved and collected showed pending forever. Pending is now parked minus decided (granted, denied, expired, withdrawn), floored at zero, in both stores; a human denial counts as denied.
- **Run columns were outside the HMAC.** `session_id` and `client` indexed a run but nothing verified them; a database write could move or blank a row's run with `verify` still `ok`. They are now covered by the chain HMAC whenever set (rows written before Phase 11 keep their five-field form and still verify); blanking, moving or forging either is detected (`TestRunColumnsCovered`).
- **The resumed row lost the client.** The sealed outcome now carries the run's client, so the collection step is attributed like every other event.
- **Literals re-typed.** The lifecycle action names moved to `store/actions.go`; `broker` re-exports them and the SQL aggregation binds them as parameters, so a rename cannot silently zero a count.
- **The conformance suite did not cover the new methods** — it does now, including the settle rule and the limit; both stores pass against a live PostgreSQL.
- **Ordering and limits.** Runs order by last activity then session id in both stores; `limit` is clamped once in the handler and honoured literally by the stores; the dead limit argument on `ListChainBySession` is gone; pgstore's three chain listings share one `queryChain`.

### Phase 13 — Chain fidelity (gaps G1, G7) ✅ (2026-10-19, v0.1.11)

- Every chain row carries the full SHA-256 of the canonical arguments; executed rows carry the full result digest. The complete arguments are persisted in `call_args` by that digest **before policy runs** and a call whose arguments cannot be stored is refused (migration 0006; `GET /api/runs/args/{hash}` re-verifies the digest).
- A human decision that cannot be written to the chain does not execute: the approver gets 503, the agent a stored `failed` outcome; the execution's `requested` row names the approver.

### Phase 14 — HA and lifecycle (gaps G2, G3, G4, G11, G12, G15, G19) ✅ (2026-10-19, v0.1.12)

- The upstream tool registry **follows the store**: a pin-set fingerprint (`PinsVersion`) is compared before every listing and call and the registry rebuilt on change; drift deletes the pin row so the tool vanishes on every replica; a deleted target's tools go with it; `Execute` refuses a tool whose target id no longer matches its pin.
- MCP session ids are **self-authenticating** (random + expiry + HMAC under a key derived from the chain key, bound to the identity): any replica accepts any other's session, no shared table, nothing to exhaust. No session affinity needed.
- Deleting a user **suspends the agents they own** (audited `reason:owner-offboarded`); delete audit rows name what was deleted; `admin`, role names, `agent`, `system`, `bootstrap` are reserved usernames.
- A replica that cannot load its pinned tools does not start; a failed sync refuses the request.
- Proven by `TestTwoReplicas`: two servers over one store — a session minted on A used on B, a pin on A served by B, drift seen on B hidden on A, a delete on A gone from B, a same-named recreation answered by no stale tool, offboarding suspending agents everywhere at once.

### Phase 15 — Bounding and throttling (gaps G5, G8, G9, G10, G16, G17) ✅ (2026-10-19, v0.1.13)

- Failed authentications are throttled per client address on both surfaces (`PAM_AUTH_RATE_PER_MIN`, default 30; `PAM_TRUSTED_PROXY_HOPS` behind your proxies), 429 once the window is spent.
- The per-agent rate is counted from the chain (one limit across replicas) and defaults to 120/min; a batch over 32 items is refused whole; 32 parked calls per agent beside the global cap; `last_used_at` written at most once a minute.
- Results are bounded for real: `db_query` stops at `PAM_DB_MAX_BYTES`-shaped `MaxBytes` (1 MiB) as well as rows; the per-agent cap drops array/object fields it cannot shorten and says which; the outcome cache never holds a result.
- `broker/resume` answers "decided; executing" instead of "dead token" mid-decision; outcomes and tokens get `PAM_APPROVAL_GRACE_MIN` (5) after a decision.
- Executions run detached from the requester's connection under a 10-minute ceiling, so a disconnect never records `failed` for an action that ran.

### Phase 16 — The database leg, paging, probes, CI proof (gaps G6, G13, G14, G18) ✅ (2026-10-19, v0.1.14)

- `db_query` refuses server-side escape hatches before any connection (programs, files, `dblink`, backend signals, role changes, `ALTER SYSTEM`, `CREATE EXTENSION`) as a built-in tripwire, sets `statement_timeout`/`lock_timeout` on the server, and the manual requires a least-privilege role; the example deny list carries SQL patterns.
- The chain is read in pages: `GET /api/audit/chain?after=&limit=` and a paged `Verify`.
- `-healthcheck` works under native TLS; `/readyz` pings the store; probes documented.
- CI proves the decision claim on PostgreSQL with two racing deciders, boots the image and health-checks it, and serialises the live-database packages.

### Phase 17 — The Low findings, one commit each (gaps G20–G31) ✅ (2026-10-19, v0.1.15)

- G21 upstream credentials redacted from upstream errors and content · G22 approvers see only what they may decide · G23 `broker/withdraw` · G24 expired resume tokens swept · G25 one `pending` definition and chain `ts` after the lock · G26 console postgres targets · G27 policy and deny list reloaded on change, bad files refused · G28 `expires_in_days` capped · G29 store errors stay in the log · G30 signed, bounded alert webhook · G20 the JSON-Schema gate validates what it understands and refuses the rest · G31 agent keys and user tokens rotate in place.
- Hardening commits after the v0.1.15 tag (v0.1.16): pinned CI tools, TLS warnings on both database legs, unrecorded verdicts named, scope sanitised, sealed credential insert, k8s egress/PDB/spread, no re-initialize on a live session, constant-time custody compare, coverage for custody and the untested handlers.
- Still open from the audit: the bootstrap key as a permanent superuser, chain-signer rotation and a KEK re-wrap tool (G31 remainder); trust-any host keys without `PAM_SSH_KNOWN_HOSTS` (warned, not refused); nested arguments in policy; `pattern` in upstream schemas.

### Phase 18 — Second audit, one commit each (gaps G32–G39) ✅ (2026-10-21, v0.1.17)

- A second read-only self-audit of v0.1.16 (every source, the manifests, CI and the docs against each other, the toolchain run for real, each finding probed) is recorded in [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md): one Medium (G32, caller-controlled strings retained with no byte bound), five Low (G33–G37), two Hardening (G38, G39) and the documentation drift.
- Closed one commit each, in order: G32 the declared client string is clipped to 128 runes before it is cached or chained, and a tool name outside the MCP shape is refused before any work · G33 an `initialize` inside a batch on a live session is refused like the single form · G34 the agent owner is stored as the user's canonical username · G35 the `pending_approval` row is fail-closed · G36 approval rows and responses name the agent · G37 the schema gate refuses `items` in its array form · G38 the Go toolchain is pinned past GO-2026-6809 · G39 both listeners bound request and idle time · the documentation drift the audit found (stamps, a stale hardening bullet, the migration comment, postgres targets in the manual's first paragraph).
- Noted, not changed: a parked call is executed on approval under the policy in force when it was parked (only the agent key is re-validated); grants are re-checked inside `Execute`.

## The agentic-PAM plan: Phases 19–43

> Written 2026-10-22 against what Palo Alto Networks' **Idira** (the CyberArk estate, introduced
> 2026-05-12 after the acquisition closed in February 2026) and **BeyondTrust Pathfinder** shipped
> or announced for AI agents during 2026. The sources are listed at the foot of this file; every
> capability attributed to a vendor is taken from them, and each phase names the capability it
> mirrors. PAMvMCP is one broker for one requester kind, so the plan takes what those platforms do
> **at the point of action** (identity, JIT privilege, policy, guardrails, audit, revocation) and
> leaves out what needs an estate PAMvMCP does not have (SaaS discovery connectors, endpoint
> agents, browsers). Order is a hard constraint. Phases 19–30 are the committed next run; 31–43
> follow. One tag per phase: Phases 19–30 shipped as `v0.1.(N−1)`; the review fixes after Phase 30
> took `v0.1.30`, so from Phase 31 on Phase N ships as `v0.1.N`. The follow-ups after Phase 43
> took `v0.1.44`, so a phase after 43 ships as `v0.1.(N+1)`.

### Capability map

| What the vendors ship or announced (2026) | Who | Phase |
|---|---|---|
| *Agent Context and Ownership*, *Agent Lifecycle Management*; "establish ownership", "decommission NHIs" | Idira; BeyondTrust NHI Governance | 19 |
| *Agent Kill Switch*; a risky agent's access revoked at once | Idira; BeyondTrust + Forcepoint | 22 |
| JIT, least-privilege access "for the duration of a task", automatic revocation when it completes; time-bound entitlements | Idira Agent Identity Broker; BeyondTrust Entitle, Password Safe | 23 |
| Policies "tested against existing session logs to simulate their impact" | BeyondTrust AI Agent Security | 20 |
| "Restricting credential access", stopping "credential exfiltration" before it leaves | BeyondTrust AI Agent Security; Prisma AIRS | 21 |
| Detections and recommendations for AI agents; identity signals driving response | BeyondTrust Identity Security Insights; Idira → Cortex | 24 |
| Access reviews, "stale, orphaned and abandoned" identities; continuous evaluation instead of quarterly reviews | BeyondTrust NHI Governance; Idira | 25 |
| "A workload authenticates with an OIDC identity token"; workload identity tied to attestation | BeyondTrust Workload Credentials; Idira | 26 |
| OAuth 2.1 between agents and MCP servers; the broker as authorization server proxy | Idira Agent Identity Broker; MCP authorization specification | 28 |
| "Short-lived, auto-expiring credentials" instead of static secrets toward upstreams | BeyondTrust Workload Credentials; Idira zero standing privilege | 27 |
| Secrets rotate; key and signer lifecycle | BeyondTrust Password Safe; Idira certificate lifecycle | 29 |
| A read-only MCP server for humans' own assistants, under the user's identity, opt-in | BeyondTrust Pathfinder MCP Server, PathfinderAI | 30 |
| Audits carrying "agent, client ID and user identity for every tool interaction"; sub-agents attributed to their source | Idira; BeyondTrust AI Agent Security | 31 |
| "Action and communication audit logging"; session monitoring | Idira; BeyondTrust | 32 |
| Boundaries on "which services, plugins and MCP servers an agent may connect to" | BeyondTrust AI Agent Security | 33 |
| Zero standing privilege on hosts and data: credentials that exist only during use | Idira; BeyondTrust Workload Credentials | 34, 35 |
| Credential rotation on the target | BeyondTrust Password Safe | 36 |
| *Agent Discovery and Registry*; shadow agents | Idira; BeyondTrust | 37 |
| Approvals where humans work | BeyondTrust Entitle | 38 |
| Identity signals streamed to detection | Idira → Cortex; BeyondTrust ISI | 39 |
| More brokered actions: Kubernetes, Windows, SQL Server | (backlog) | 40–42 |
| "Recording and reviewing every privilege decision, assignment, revocation and exception" | Idira *Govern* | 43 |

### Phase 19 — Agent registry: context, ownership, lifecycle ✅ (2026-10-22, v0.1.18)

Mirrors Idira's *Agent Context and Ownership* and *Agent Lifecycle Management*, and NHI
Governance's *establish ownership* and *decommission*.

- `AgentKey` gains `purpose` (free text, ≤ 256 runes), `kind` (the client family: `claude-code`, `cursor`, `custom`, …; name-shaped), `environment` (`prod`, `staging`, …; name-shaped) and a computed lifecycle `status`: `active` → `suspended` (disabled or expired; reversible) → `retired` (terminal). Retiring is decommissioning, in one store transaction: `retired_at` set, the key hash replaced by a sentinel nothing can present, the grants deleted; the agent's parked calls are withdrawn (collected as `failed: agent retired`); the row stays for the trail and the name is never reused; enable, disable, edit and a second retire are 409. Migration `0008_agent_registry`.
- `PATCH /api/agents/{id}` (purpose, kind, environment), `POST /api/agents/{id}/owner` (transfer of accountability to another existing user, stored canonical, audited `from:` `to:`), `POST /api/agents/{id}/retire` (answers `grants_removed`, `parked_withdrawn`); `POST /api/agents` accepts the three context fields.
- Policy reads `caller.agent_kind` and `caller.environment` (absent when unset, so a value operator never admits an agent without context): "production agents only" or "no `custom` client against prod" is one condition. `deploy/policy.example.yaml` shows it.
- Console: the agents screen shows kind, environment and status; `2=Change owner`, `7=Retire`; the create screen takes the three fields.
- Audit vocabulary: `agent.updated`, `agent.owner_changed`, `agent.retired` (the last two fail loud through `mustAudit`); `agent.create` now carries `kind:` and `environment:`.
- Proof (`api.TestRetireAgentAcrossReplicas`, `TestPolicyReadsAgentContext`, `TestOwnerTransferMovesFourEyes`, `TestAgentContextValidated`; storetest `agentRegistry` on both stores): retired on one replica, the key is an opaque 401 and the session dead on the other, the grants are gone, the queue is empty and the host never ran the withdrawn command; a rule on `caller.environment: prod` admits the production agent and denies the staging one and the one with no context; a `PATCH` is live on the agent's next call; an owner transfer moves four-eyes with it (the new owner's approval is 403, the old owner's executes).

### Phase 20 — Policy simulation ✅ (2026-10-22, v0.1.19)

BeyondTrust AI Agent Security lets policies be "tested against existing session logs to simulate
their impact".

- `POST /api/policy/evaluate {agent, tool, args}` → `{effect, rule_id, scope, reason}` under the live policy, judged as the broker judges a real call (the caller projected from the agent's record, the argument cap, the schema gate before policy; `refused` when the call would never reach policy). For anyone with `read_audit`: nothing runs, nothing is chained, no rate or budget is consumed; the trail records `policy.evaluated`. Console menu 7, *Evaluate Policy*.
- `POST /api/policy/simulate {policy, since, limit}` loads a candidate with the live loader (a bad file is 400 with the loader's message and the engine in force is untouched) and replays the recorded verdict rows (an allowed call's `requested` row, `denied`, `pending_approval`; the full arguments come from `call_args`, stored by digest since Phase 13) through the live and the candidate engine, returning every verdict whose effect would change (`allow→deny`, `allow→require_approval`, …) with call, agent, tool, from and to, the totals, and the candidate rules that matched nothing. Audited `policy.simulated`.
- `broker.ParseFields` reads a chain detail back (the inverse of `broker.Field`), so the replay and the record share one quoting.
- `pamvmcp -checkpolicy FILE` validates a file offline with the same loader, for CI.
- Proof (`api.TestPolicySimulation`): a candidate that tightens a rule reports exactly the recorded calls it would newly deny and one that loosens reports the newly allowed denial; `since` and `limit` bound the replay; an invalid candidate is refused and the live engine still answers; evaluate writes no chain row and changes no counted call; an auditor may rehearse, an agent key cannot.

### Phase 21 — Result guardrails: secrets never come back ✅ (2026-10-22, v0.1.20)

BeyondTrust AI Agent Security "restricts credential access" and stops "credential exfiltration"
before it happens; Prisma AIRS screens what crosses the agent boundary.

- `internal/redact`: the credential the broker opened for this call (tools mark it with `broker.MarkOpened` as they decrypt) is scrubbed from the result by exact match (`[REDACTED:credential]`), and a built-in pattern set (PEM private keys, AWS access keys and secrets, GitHub and Slack tokens, JWTs, `password=`-style assignments, passwords in URLs) redacts by shape as `[REDACTED:<name>]`; one secret counts once. `PAM_REDACT_FILE` adds patterns, hot-reloaded like the deny list; a file that yields nothing is fatal; the built-ins cannot be switched off.
- Applied to native and upstream results before the result cap, in place on the decoded value so JSON stays valid and a benign result is untouched; the holder of opened values is emptied as the tool returns. The outcome carries `redactions` (omitted when zero); every executed chain row carries `redactions:N`, zero included; a count above zero writes `broker.result.redacted` to the primary trail under the agent and alerts under the same type.
- Proof: `api.TestResultRedaction`: `ssh_exec` of a command that prints the account's password returns with the secret gone and `redactions:1` on the chain, an upstream tool returning a private key comes back scrubbed twice, a benign result is untouched with `redactions:0`, the trail and the alert name the agent, no secret anywhere; `broker.TestOpenedSecretsScrubbedAndForgotten`; the `redact` unit suite.

### Phase 22 — Kill switch ✅ (2026-10-22, v0.1.21)

Idira ships an *Agent Kill Switch*; BeyondTrust's Forcepoint integration revokes a risky agent's
access at once.

- Per agent: `POST /api/agents/{id}/kill {reason}` (approvers and administrators) suspends the key, withdraws every parked call (the agent collects `failed: killed` once an administrator re-enables it), and the next request on any replica is 401; audited `agent.killed` with the reason and the parked count; alerted; a retired agent is 409.
- Global: `POST /api/killswitch {engaged, reason}` persisted in the store (a `settings` table, migration 0009) and read by every replica within a second: `tools/call` is `denied: kill switch engaged: <reason>` before arguments are stored or policy consulted (chained, fail-closed like every verdict), `broker/resume` and `broker/withdraw` answer `failed` without spending the token, approvals answer 409 (chained as a refusal), `initialize` and `tools/list` keep working so clients fail legibly. `GET /api/killswitch` feeds the console banner; release is a second, audited call; a replica that cannot read the switch refuses.
- Console: menu 8 *Emergency Stop* (STOP / RELEASE with a reason, confirmed); option 3=Kill on the agents screen; `*** KILL SWITCH ENGAGED ***` on every screen while it holds.
- Proof (`api.TestKillSwitchAcrossReplicas`, `broker.TestKillSwitchGate`, storetest `settings`): two replicas, engage on A, a call on B is denied at once and the denial is in the chain; the parked call can be neither collected nor withdrawn and its token is not spent; the decision is 409; sessions and listings still answer; release on B restores A within a second with the parked call intact; killing one agent on A is 401 on B, its parked call is withdrawn, the other agent is untouched; an auditor may read the state and may not throw it; the trail names the human for every step and the alerts fire.

### Phase 23 — Time-bound grants and just-in-time access ✅ (2026-10-22, v0.1.22)

Idira's *Agent Identity Broker* grants "just-in-time, least-privilege access for the duration of
a task" and revokes it when the task completes; Entitle and Password Safe do the same for
entitlements and secrets.

- `TargetGrant` gains `expires_at`, `granted_by`, `justification`, `last_used_at` (migration 0010). An expired grant is absent for every tool and for `tools/list`; the minute sweep deletes it and audits `grant.expired`.
- Two native tools: `request_access {target, minutes, justification}` and `release_access {target}`. Policy governs them like any tool (`require_approval` is the expected effect for production); when the call executes, by policy or by a human, the grant is written with its expiry, capped by `PAM_JIT_MAX_MIN` (default 480) and attributed to the approver or to `policy:<rule id>`; a live grant already present is returned unchanged. The window and the justification are refused before policy (`broker.ArgChecker`), so an impossible request is never parked. `release_access` is the agent handing the privilege back when the task is done.
- `POST /api/targets/{id}/grants` accepts `expires_in_minutes` (≤ 30 days) and `justification`; listings and the console show expiry, issuer and last use.
- Proven (`api.TestJustInTimeAccess`, storetest `grantLifecycle`): an agent with no grant requests access, the call parks, the owner cannot approve it, the approver grants, the agent collects `granted_by: bob`, sees the target and runs `uptime` on the in-process sshd, releases, and the target is invisible again; a rule issues a staging grant as `policy:jit-stg` and a repeat request changes nothing; an over-cap window or a missing justification is `failed` before policy; an expired grant is absent before the sweep and audited by it; the grant row names who granted it and why.

### Phase 24 — Risk signals ✅ (2026-10-22, v0.1.23)

BeyondTrust Identity Security Insights ships detections and recommendations for AI agents; Idira
feeds identity signals to Cortex for response.

- `internal/risk`: a per-agent score over a rolling window (`PAM_RISK_WINDOW_H`, 24) from rows attributed to the agent by actor, in the chain (`denied` ×2, which includes a human's denial of a parked call; `failed` ×1) and the trail (`command.blocked` ×5, `agent.rate_limited` ×3, `agent.budget_exhausted` ×5, `broker.result.redacted` ×4); the weight table lives in one place and is the contract; levels `low` (< 10), `elevated` (10–29), `high` (≥ 30). Upstream drift is audited under `system`, not the agent, so it is deliberately not a signal: nothing is counted that is not attributed by actor.
- `GET /api/risk` (every agent, highest first) and `GET /api/agents/{id}/risk` (the signals behind the number), both `read_audit`; console menu 9, *Display Agent Risk*. The store gains `CountAuditActions`, the trail twin of `CountChainActions` (migration 0011, an index).
- `PAM_RISK_SUSPEND_AT` (0 = off): right after a denied or failed outcome, a rate or budget refusal or a redaction, an agent whose score has reached the threshold is suspended on the spot with the Phase 19 primitives (key disabled, parked calls withdrawn as `failed: suspended: risk`), `agent.suspended` is written under `system` with the score and level, and the operator is alerted: the Forcepoint-style automatic response, inside the broker. Reversible with `enable`.
- Proof: a clean agent is `low`; five denials make it `elevated`, three blocked commands take it to 28 and it still runs; the sixth denial reaches 30 and suspends it: 401 at once, the trail row, the alert, the parked call withdrawn; the other agent is untouched; with the threshold off the score is reported and nothing is enforced.

### Phase 25 — Access reviews ✅ (2026-10-22, v0.1.24)

NHI Governance moves from discovery to ownership, least privilege and decommissioning "stale,
orphaned and abandoned" identities; Idira replaces periodic reviews with continuous evaluation.

- `GET /api/reviews`: findings computed live from the inventory on every read, never stored (`internal/review`), seven rules each a line long: `agent_idle` (an active agent unused for `PAM_REVIEW_IDLE_DAYS`, 30), `agent_orphaned` (an agent whose owner is no longer a user; offboarding leaves exactly this), `key_no_expiry`, `grant_unused` (a live grant unused as long), `grant_standing` (a live grant with no expiry), `credential_old` (older than `PAM_REVIEW_CRED_DAYS`, 90), `target_unreachable` (no agent holds a live grant). Each finding carries kind, subject, the row id, the evidence in days and the suggested action; sorted by kind then id.
- Decisions, `manage_agents`: `POST /api/reviews/{kind}/{id}/certify {note}` keeps the finding as it is and hides it for one period (a `reviews` row, migration 0012, replaced by the next decision); `…/revoke` applies the suggestion through the inventory's own paths (a grant deleted as `DELETE /api/grants/{id}` does it, an agent retired as the registry does it, an old credential deleted), so the trail reads the same either way; findings only a human can act on (`key_no_expiry`, `target_unreachable`) answer 409. Both audited under the reviewer (`review.certified`, `review.revoked`).
- Console menu 10, *Access Reviews*: one screen, 1=Certify (with a note) 4=Revoke (confirmed) 5=Display; auditors and approvers read it, administrators decide.
- Proof (`api.TestAccessReviews`, `review` unit tests, storetest `reviews`): an idle agent and a never-used standing grant surface with their evidence; certifying hides the finding for the period and leaves a row; revoking deletes the grant (and the target becomes unreachable) or retires the agent (key 401, `agent.retired` and `review.revoked` in the trail); an offboarded owner's agent is an orphan until re-owned; the two non-actions are 409; an auditor lists and cannot decide; an agent key is 401.

### Phase 26 — Workload identity: JWT-bearing agents ✅ (2026-10-22, v0.1.25)

BeyondTrust Workload Credentials: "a workload authenticates with an OIDC identity token, a policy
engine evaluates the request, and a scoped credential is issued"; Idira ties workload identity to
attestation. Kubernetes service-account tokens and SPIFFE JWT-SVIDs are both OIDC-shaped JWTs.

- `PAM_AGENT_ISSUERS_FILE`: trusted issuers (`issuer`, `jwks_url` or `jwks_file`, `audience`, `ca_file`), hot-reloaded (`issuers.reloaded` / `issuers.reload_failed`; a bad edit keeps the last good set). An agent may be bound to `{issuer, subject}` instead of holding a static key (`POST /api/agents` with `identity`; no key is returned; `rotate` is 409); `agentAuth` verifies RS256 / ES256 / EdDSA signatures against the issuer's JWKS (cached, refreshed on an unknown `kid` at most once a minute, 1 MiB bound, no redirects), `exp` (required), `nbf`, `iat`, `aud` (string or array) with 60 s of skew, and resolves the agent by its binding (`GetAgentKeyByBinding`, migration `0013_agent_identity`, one live binding per pair; retirement releases it). `caller.identity_kind` is `jwt` for a bound agent and `key` otherwise, so a rule can insist on an attested identity for production.
- The bound row's `token_hash` is the sentinel `bound:<id>`, filled by the store from the sequence in the insert itself, so nothing an agent presents resolves through the key path; `agentid.Chain` orders the two verifiers by the bearer's shape and tries both. No new dependency: JWS verification over the standard library (`internal/jwtid`).
- Proof: an in-process issuer (`jwtid/jwtidtest`, RSA, P-256 and Ed25519 keys served as a JWKS); a token for the bound subject authenticates and its call is attributed like a key agent's; a wrong audience, an expired or not-yet-valid token, `alg: none`, a tampered signature, an unknown key, an unknown issuer, an unbound subject, a dotted key and a disabled binding are the same opaque 401; policy tells a static-key agent from a JWT agent; `evaluate` judges the bound agent as `jwt`; the issuer's key rotation is picked up on the next unknown `kid` once the refresh window passes, and a flood of unknown kids is one fetch.

### Phase 27 — Secretless upstreams ✅ (2026-10-22, v0.1.26)

BeyondTrust Workload Credentials replace static secrets with "short-lived, auto-expiring
credentials"; Idira's default is zero standing privilege.

- Credential kind `oauth_client` for `mcp` targets: `token_url`, `client_id`, `scope` and the vaulted client secret. `Execute` mints an access token by client credentials (RFC 6749 §4.4, HTTP Basic client authentication), keeps it in memory until `expires_in` minus a 30 s skew (five minutes when the endpoint sends none; not at all when shorter than the skew), and injects it as the bearer; the static secret travels only to the token endpoint, never to the MCP server. The cache is per replica, dropped when the credential or its target is deleted and when the upstream answers 401 (the call is then retried once with a fresh token, `upstream.token_refreshed`); a token that cannot be minted fails the call before the upstream is reached (`upstream.token_failed`, the reason scrubbed of the secret).
- `internal/oauthcc` is the minter (standard library, TLS 1.2+, `PAM_UPSTREAM_CA`, redirects never followed, bearer `token_type` required, errors scrubbed); `mcptest` grows a token endpoint that accepts only the vaulted client secret and an MCP server that accepts only its own live tokens.
- Proof: `api.TestSecretlessUpstream`: the upstream saw only minted bearers and never the client secret; a cached token is reused; a revoked token is replaced once; a one-second token is re-minted after expiry; a deleted credential forgets its token; two replicas each mint their own; a wrong secret fails loudly and audits with nothing leaked in the outcome, the chain or the trail.

### Phase 28 — OAuth 2.1 protected resource ✅ (2026-10-22, v0.1.27)

The MCP authorization specification prescribes OAuth 2.1 for HTTP transports; Idira's Agent
Identity Broker is an OAuth 2.1 proxy in front of MCP servers. PAMvMCP is the protected resource
and issues nothing: the tokens come from the issuers of Phase 26.

- `PAM_OAUTH_RESOURCE` (an absolute URL, https under `PAM_REQUIRE_HTTPS`, requires `PAM_AGENT_ISSUERS_FILE`) turns it on; `PAM_OAUTH_AUTHORIZATION_SERVERS` overrides the advertised issuers. Unset, nothing changes.
- The agent listener publishes RFC 9728 metadata at `/.well-known/oauth-protected-resource` and at the path-suffixed form (§3.1) (`resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`, `resource_name`; cacheable, unauthenticated); every 401 on the front door carries `WWW-Authenticate: Bearer … resource_metadata="…"`.
- RFC 8707: every token must name the resource in `aud` beside its issuer's configured audience (`jwtid.Verifier.RequireAudience`), so a token minted for another MCP server is refused even from a trusted issuer.
- Scopes, read from `scope` (or an `scp` array): `pam:inventory` admits `tools/list`, `list_targets` and `list_credentials`; `pam:tools` admits every other `tools/call`, `broker/resume` and `broker/withdraw`; either opens a session. A refused item is HTTP 403 with `error="insufficient_scope", scope="…"` and JSON-RPC error `-32001`, gated before dispatch so nothing is minted, chained or counted; `auth.insufficient_scope` is recorded under the agent at most once a minute. A token with no scope from an enforcing issuer may do nothing. An issuer marked `scopes: ignore` (attested workload tokens: Kubernetes service accounts, SPIFFE JWT-SVIDs) and static keys are not gated.
- Proof: `api.TestOAuthProtectedResource` (metadata at both paths and 404 without a resource; the challenge on every 401; a token for another resource or with only the issuer audience is 401; `pam:inventory` opens, lists and runs the listings while `ssh_exec` and `broker/resume` are 403 with nothing chained and one throttled trail row; a mixed batch refused whole; both scopes reach policy; a scope-less token from an enforcing issuer cannot initialise; an ignoring issuer and a static key are untouched), `jwtid.TestResourceAudienceAndScopes`, `jwtid.TestIssuersFileScopesFlag`, `config.TestOAuthResource`.

### Phase 29 — Custody rotation: the G31 remainder ✅ (2026-10-22, v0.1.28)

Password Safe "vaults, rotates and enforces just-in-time access" for workload secrets; the same
lifecycle must hold for PAMvMCP's own keys.

- **KEK re-wrap**: `pamvmcp -rewrap` with `PAM_MASTER_KEY` (new) and `PAM_MASTER_KEY_OLD` re-seals every vault token (credentials, key material, stored outcomes) under the new key through `store.RewrapStore`: one transaction on PostgreSQL, nothing applied on failure in memory, so no mixed state can exist; a token already under the new key is kept (a repeated run converges), one that opens under neither aborts the run. The server checks at start that every token opens under `PAM_MASTER_KEY` and refuses otherwise, naming the fix.
- **Chain-signer rotation**: `POST /api/audit/signer/rotate` (administrators) seals a fresh seed into key material, appends the hand-over row `audit.signer_rotated` whose detail names the new public key and carries the old signer's endorsement of it (`handover_sig`), and extends the lineage (`signer_lineage` setting: which key signs from which row); every replica follows the lineage within a second before signing a head; `GET /api/audit/head` returns `lineage` so an archived head is checked against the key current at its id. The chain HMAC key is untouched, so verification of the rows does not change.
- **The bootstrap key is bootstrap only**: `PAM_API_KEY_MODE=bootstrap` (default) accepts `PAM_API_KEY` only while no administrator user exists; afterwards it is an opaque 401 and `auth.bootstrap_refused` is written at most once a minute per replica; `always` keeps the permanent administrator on purpose.
- Proof: `main.TestRewrap` (five tokens under A open only under B after the re-wrap, a second run keeps all five, a stray token under a third key aborts with nothing changed, the start-up check refuses and counts it), `api.TestSignerRotation` (head before and after, the chain row, the endorsed lineage, verify `ok` across the hand-over, a second replica signs with the new key, an approver is 403), `api.TestBootstrapKeyIsBootstrapOnly` (mints the first admin, refused six seconds later, one trail row per minute, `always` keeps working), `auditchain.TestSignerHandover`, storetest `rewrap` on both stores (the walk, the no-op, the rollback).

### Phase 30 — Read-only MCP for human assistants ✅ (2026-10-22, v0.1.29)

BeyondTrust's Pathfinder MCP Server is one endpoint, a bearer from the user's profile, read-only
tools namespaced per product, the user's identity enforced on every call, opt-in per site;
PathfinderAI answers questions about identity risk in plain language.

- `PAM_ADMIN_MCP=true` serves `POST /admin/mcp` on the **administration** listener only (never the agent listener, however the two are split) for human tokens, resolved exactly as `/api/*` resolves them: `pam___list_targets`, `pam___list_grants`, `pam___killswitch` (`read_inventory`), `pam___list_agents` (`manage_agents`), `pam___list_approvals` (`approve`, scoped as `GET /api/approvals` is), `pam___list_runs`, `pam___get_run`, `pam___audit_tail`, `pam___verify_chain`, `pam___risk`, `pam___reviews` (`read_audit`): read-only by construction (no approve, no create, no kill; the table has no writing entry), each gated by the capability of its REST twin, so an auditor's assistant sees what the auditor sees and no more. It is not the broker: no policy, no chain row, no parked call.
- Sessions are the agent surface's signed ids bound to `user:<username>`; every `tools/call` is recorded in the primary trail as `admin_mcp.tool_call` under the human with the declared client and `executed | refused | failed`; the agents' per-minute rate applies per human, counted from those rows (`admin_mcp.rate_limited` once a minute when it bites). Results are bounded (256 KiB: an oversize listing is an error that says to narrow the request).
- Proof (`api.TestAdminMCP`, `TestAdminMCPOffByDefault`, `TestAdminMCPNotOnAgentListener`): off by default (404, and refused outright without the front door); an approver's assistant lists exactly the parked calls that approver may decide, two approvers in different groups each see their own, and no method or tool decides anything; a tool outside the role is refused and recorded; an auditor's assistant reads runs, one run, the trail, the chain verification (recorded as `audit.verify` like REST), risk and reviews; an agent key and a wrong token are opaque 401s; one human's session is 404 for another; nothing wrote to the chain; the 31st call in a minute is refused and recorded once, the 32nd refused and not recorded again, another human unaffected; with a split listener `/admin/mcp` is 404 on the agent side and the bootstrap administrator sees all eleven tools on the administration side.

- Review fixes after the v0.1.29 tag (v0.1.30): a code review of Phases 19–30 recorded G40–G49 in [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md) and closed them one commit each: database rows reach the redactor (G40) · a kill-switch stop is chained as `broker.tool_call.stopped` and is never agent risk (G41) · no JWKS fetch under the verifier lock, every attempt throttled (G42) · signer rotation swaps the lineage it read (G43) · policy replay judges bound agents as `jwt` (G44) · retire first, withdraw after (G45) · `release_access` is no existence oracle (G46) · a re-enable restarts the risk window (G47) · the start-up vault check reads without locking (G48) · every Phase 19–30 action name in `store/actions.go` (G49).

### Phase 31 — Delegation chains ✅ (2026-10-22, v0.1.31)

Idira audits "agent, client ID and user identity for every tool interaction"; BeyondTrust
attributes each action to its source, "human or agent", and discovers sub-agents. A native
`delegate {agent, minutes, tools}` tool lets an orchestrator mint a short-lived delegated bearer
for a registered child agent, narrowed to a subset of the tools the parent itself may call; the
child's chain rows carry `actor_chain: parent>child` (RFC 8693 `act` semantics), four-eyes
resolves to the root owner, `caller.delegator` is a policy attribute, revoking the parent kills
the children.

- `delegate {agent, minutes, tools}` is a native tool under policy like any other (`args.agent`, `args.minutes` are rule-able; `require_approval` works). It mints `pamd_` + 64 hex for a registered, active child, stored as SHA-256 only (`delegations` table, migration `0015`) and returned once in a `Sensitive` result (never cut short, never cached; a parked one rests sealed until collected). `minutes` is 1 … `PAM_DELEGATION_MAX_MIN` (default 60) and the bearer never outlives the delegator's own key, delegation or workload token. Each tool must exist, be in the delegator's own subset and be one policy could allow the delegator; a `<target>__<tool>` needs its target granted along the chain.
- The child presents the bearer on its own session and authenticates **as itself with the chain attached**: `caller.identity_kind: delegated`, `caller.delegator`, `caller.actor_chain`, `on_behalf_of` = the root agent's current owner. It sees and calls only the delegated tools (anything else is `denied: tool not delegated to this agent` before policy) and reaches only targets **every agent in the chain** holds, so delegation never widens access. `not_agents` reaches every agent in the chain.
- Nesting: a delegated agent may hand on what it holds if `delegate` is in its subset, up to three hops (`a>b>c>d`); a cycle back up the chain is refused.
- Every request walks the ancestry: the row and every ancestor live, every agent in the chain active. Disabling the delegator pauses the child; killing, retiring or risk-suspending any agent in a chain also revokes its delegations for good (`delegations:N` on that row) and withdraws the parked calls made under them. `POST /api/delegations/{id}/revoke` (approvers, administrators) ends a delegation and everything nested under it; `GET /api/delegations` lists them for auditors; the minute sweep deletes expired rows.
- Records: `delegation.issued` (under the delegator, fail-closed), `delegation.revoked` (the human), `delegation.expired` (`system`); every chain and trail row of a delegated call carries `actor_chain:` beside the child as actor and the root owner as `on_behalf_of`. Four-eyes refuses every owner along the chain. `evaluate` takes a `delegation` id and `simulate` replays delegated rows as delegated.
- **Proof** (`api.TestDelegateMintsANarrowedBearer`, `TestDelegationFourEyes`, `TestStoppingTheParentStopsTheChild`, `TestDelegationExpiryAndRevoke`, `TestNestedDelegation`, `TestDelegationWhatIf`, live `TestDelegationAcrossReplicasPostgres`; `agentid.TestDelegationVerifier`, `TestWithDelegations`, `TestDelegationTokenShape`; `policy.TestDelegatedCaller`; storetest `delegations` on both stores): the parent mints and nine malformed, wider, self, unknown or over-long requests mint nothing; the bearer survives the redactor and authenticates; the child's listing is the subset narrowed by policy; a target the parent lacks is unreachable for the child though granted to it; `caller.delegator` admits the delegated call and not the child's own; chain rows carry the chain under the child on behalf of the root owner and verify; the root owner's and the child's owner's approvals are 403 and a third approver executes; a kill on one replica is a 401 on the other, withdraws the parked call and stays revoked after re-enable; retire; expiry before and after the sweep; REST revoke cascades to the nested delegation; three hops and no fourth; a removed middle grant hides the target.

### Phase 32 — Session recording ✅ (2026-10-22, v0.1.32)

Idira's "Action and communication audit logging"; PAM session monitoring. The chain has always
carried a digest of every executed result; an auditor could prove what an agent was shown but
not read it.

- `PAM_RESULT_RETENTION_DAYS` (0 = off, the default; up to 3650) keeps every executed call's result **exactly as the agent received it** (after redaction and the result cap, never before), sealed by the vault under `store.CallResultAAD(call, session)`, so an envelope moved to another call or another run does not open. The bytes kept are the bytes the executed chain row's `result_sha256` digests (`broker.WithOnExecuted`, one `resultBytes` for both), for direct executions and for calls executed at a human's decision alike; a result a tool marks `Sensitive` is never kept. Table `call_results` (migration `0016`), `store.CallResultStore` on both stores; `-rewrap` and the start-up vault check cover the new envelopes.
- `GET /api/runs/{session}/results/{call}` (`read_audit`): the call must belong to that run; the result comes back with `verified: true` only when its digest equals the executed chain row's; a row that does not open (altered, or moved to another run) is 409 and never served; past its retention it is 404 whether or not the sweep has run. Every read is written **fail-closed** as `run.result_read` under the reader (`served:`, `verified:`), so recorded output is never read unaccounted. The run screen of the console selects an executed call (option 5) and shows the result in a scrolling pane with `VERIFIED` or `NOT RECORDED`; `pam___get_result` gives a human's assistant the same read through `/admin/mcp`.
- A recording that fails cannot un-run the call: the agent's outcome is untouched, `run.result_unrecorded` is written under `system` and alerted. The minute sweep deletes expired rows on any replica (one `DELETE`) and writes one `run.results_expired count:N` row per sweep that removed something.
- **Proof** (`api.TestSessionRecording`, `TestSessionRecordingOffAndUnrecorded`, `TestSessionRecordingPostgres`, `broker.TestOnExecutedSeesWhatTheAgentSees`, `TestOnExecutedAtDecision`, storetest `callResults` and `rewrap` on both stores, `main.TestRewrap`, `config.TestResultRetention`): an `ssh_exec` against the in-process sshd and an approved-then-collected call are both retrievable, `verified: true` and equal to what the agent got; the host printing the vaulted password is retained as `[REDACTED:credential]` and the plaintext is in no stored field and not in the opened envelope; the call under another run, an unknown call, an agent key and a wrong key are refused; a row moved to another run (on PostgreSQL by SQL) and a row carrying another call's envelope are 409 and recorded as `served:false`; the assistant's read is recorded like the REST one; the sweep removes all three and the reads then 404; with retention off nothing is written and the endpoint says so; a store that refuses the row leaves the call executed and writes and alerts `run.result_unrecorded`; the hook gets the capped, redacted bytes the chain digested and never a denied, failed or `Sensitive` result.

### Phase 33 — `http_call` native tool ✅ (2026-10-22, v0.1.33)

BeyondTrust bounds "which services, plugins and MCP servers an agent may connect to". Target kind
`http`: base URL, an allow list of method + path patterns, a vaulted header credential injected
inside `Execute`, response bounded and redacted, redirects never followed.

- Target kind `http` (migration `0017_target_allow`: `allow TEXT[]` on `targets`): a base URL under the gateway's scheme rule (https, or plain http only with `PAM_UPSTREAM_ALLOW_HTTP`; no user info, query or fragment) and an allow list of `METHOD /path/pattern` entries (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; a pattern segment is a literal, `*` for one segment, or a final `**` for the subtree), parsed at creation exactly as the tool parses it, so an http target with no entry, a bad method or a `..` in a pattern cannot be created. One `bearer`, `header` or `oauth_client` credential per target, as for `mcp` (the Phase 27 token leg works unchanged: a 401 forgets the minted token and retries once).
- `http_call {target, method, path, query?, body?, content_type?}` (`internal/httpexec`, `api/tool_http.go`): the request's shape is checked before policy (`broker.ArgChecker`), so a path carrying `..` or `.` in any encoding, `//host`, an encoded slash or backslash, `@`, a double encoding, a query or fragment, whitespace or a control character, a body on a `GET` or a header-injecting content type is `failed` before anyone is asked to approve it, and so is a path or query not written in its canonical form (`url.PathEscape` per segment, `url.Values.Encode`; the refusal names the form to send), so the string policy matches is the string that is sent and a rule on `/v1/admin/reset` cannot be stepped around as `/v1/admin/res%65t`. Then grant → allow list (`http.blocked` under the agent, alerted, a risk signal worth 5 like `command.blocked`, a Detection Finding in OCSF; nothing is sent) → credential → decrypt (`broker.MarkOpened`) → one request. The URL is built by joining the decoded, re-encoded segments onto the base, never by parsing agent input as a URL, and must still name the registered scheme, host and port. The agent sets no header; environment proxies are ignored; TLS 1.2+ under `PAM_UPSTREAM_CA`; redirects are returned with their `Location`, never followed; `PAM_HTTP_TIMEOUT_SEC` (30) and `PAM_HTTP_MAX_BYTES` (1 MiB, then `truncated`) bound it. The result is `{status, headers (content-type, content-length, location, etag, last-modified, retry-after), body (JSON decoded, else text; a non-UTF-8 body is never returned), bytes, truncated}`; a 4xx/5xx is an executed result. The broker's redactor and result cap apply as for every tool. `list_targets` shows an http target's URL and allow list, so the agent knows what it may ask for.
- Policy sees `args.method`, `args.path` and `args.query` like any argument, so a rule can allow reads and park writes for a human; an approved call is held to the allow list in force when it runs.
- Proof (`api.TestHTTPCall`, `TestHTTPCallOAuthClient`, `httpexec` unit tests, `config.TestHTTPCallBounds`, storetest `httpTarget` on both stores): against an in-process TLS API that accepts only the vaulted bearer and records every request, an allowed GET returns the body and the API saw the bearer on the joined path; an encoded spelling of an allowed path and an unsorted query are refused naming the canonical form; four requests policy allows but the list does not, and ten paths shaped to escape the base (`..`, `%2e%2e`, `%2F`, `//evil.example`, `@evil.example`, `?`, `#`, a relative path, a double encoding) reached nothing, the first four audited as `http.blocked` and counted in the agent's risk; a redirect to another origin was returned and that origin saw nothing; a 10 000-byte body came back as 4 096 and `truncated`; an API echoing the bearer had it redacted; a POST parked, reached the API only after an approver's decision and arrived with its body; an ungranted http target is invisible and unreachable; the credential is in no result, trail row or chain row; with an `oauth_client` credential the API saw only minted tokens, a revoked one was replaced once (`upstream.token_refreshed … tool:http_call`) and the client secret reached the token endpoint alone.

### Phase 34 — SSH certificates: secretless hosts ✅ (2026-10-22, v0.1.34)

Zero standing privilege on hosts (Idira; BeyondTrust Workload Credentials: credentials that exist
only during use): PAMvMCP holds a vaulted SSH CA key (`ssh_ca` credential) and signs a user
certificate per call (principal, a validity of minutes, `source-address`); the host trusts the
CA; there is no password to rotate or leak; `sshtest` learns to trust a CA.

- Credential kind `ssh_ca` on an `ssh` target: the secret is the authority's private key (OpenSSH or PEM; ed25519, ECDSA, or RSA of 2048 bits and more; a passphrase-protected key, a public key, DSA and short RSA are refused before anything is sealed), `username` is the one principal every certificate names. Creation derives the public half and keeps it on the row (`public_key`, migration `0018_credential_public_key`): the `TrustedUserCAKeys` line operators install, shown by the create response, the credential listing and the console's display option. `credential.create` carries the authority's fingerprint (`ca:SHA256:…`).
- Per call, inside `ssh_exec`'s `Execute` (grant → guard → credential → decrypt, as before): a fresh ed25519 key pair in memory, a certificate with that one principal, a random serial, valid from 30 s before signing until `PAM_SSH_CERT_TTL_SEC` after (default 120, 30–3600), the key id `pamvmcp:<agent>:<call>` (the broker now hands tools the call id, `broker.CallIDOf`), the `source-address` critical option from `PAM_SSH_CERT_SOURCE` when set, and no extensions (no pty, no forwarding, no user rc). `ssh.cert_issued` is written under the agent (target, call, principal, serial, key id, expiry, the authority's fingerprint) **before** the certificate is presented, fail-closed: a host login the trail cannot trace never happens. The authority leaves scope once it has signed; the ephemeral private key is zeroed when the command is over. A row whose recorded public key no longer matches its authority is refused before anything reaches the host.
- The host refuses everything else on its own: another principal, an expired certificate, another authority, the wrong network. Revocation is the short validity; the manual covers `TrustedUserCAKeys`, `AuthorizedPrincipalsFile` and why no KRL is needed for certificates that live two minutes.
- `sshtest.StartCA` is an sshd that trusts one authority for one user, checks the window and `source-address` the way OpenSSH does, records every certificate it accepted and why it refused the others.
- Proof (`api.TestSSHCertificates`, `TestSSHCertificatesRefusedByHost`, `TestSSHCertificateNotPresentedUnaudited`, `sshexec.TestExecCert`, `TestCAPublicKey`, `TestRSAAndECDSAAuthorities`, `config.TestSSHCertKnobs`, storetest `credentialSSHCA` on both stores): a command runs on a host that has no password and no authorized key; the certificate it saw names `deploy`, the call's key id and a window within the TTL, with no extensions; the serial and key id in `ssh.cert_issued` match it; another principal, another authority, an expired certificate and one restricted to `10.0.0.0/8` are refused by the host and run nothing, while `127.0.0.1/32` works; each call has its own key pair and serial; a wiped certificate cannot authenticate; a mismatched row never reaches the host; with the trail refusing the issuance row the certificate is not presented; the authority's private key appears in no response, trail row, chain row or result; the password path (`TestSSHExecJIT`) is unchanged.

### Phase 35 — Ephemeral database roles ✅ (2026-10-22, v0.1.35)

Zero standing privilege on data: a vaulted admin role creates `pam_<call>` `IN ROLE <template>
VALID UNTIL` per call, the statement runs as it, `DROP ROLE` after; attribution visible in
`pg_stat_activity`; gated by `PAM_TEST_DATABASE_URL` in CI.

- Credential kind `ephemeral_role` on a postgres target (migration `0019_credential_template`): `username` is an administrative login holding `CREATEROLE` and `ADMIN` on a `template` role, the vaulted secret is its password, `template` is a plain identifier and never a predefined `pg_` role. The agent picks it with `db_query`'s `username` set to the template (`list_credentials` shows the template, never the administrative login).
- Per call, inside `Execute`: the administrative login creates `pam_<call id>` `LOGIN INHERIT IN ROLE <template> VALID UNTIL <server clock + PAM_DB_TIMEOUT_SEC + 30 s> CONNECTION LIMIT 1` with a fresh 32-byte password sent only as a SCRAM-SHA-256 verifier (no statement log ever holds it) and grants the role to itself, in one transaction; the statement runs as the minted role exactly as before (one statement, the tripwire, `READ ONLY` unless `read_write`); then, under a context detached from the call, its sessions are terminated, what it created is `REASSIGN`ed to the template, `DROP OWNED`, `DROP ROLE`. The one-statement rule and the escape-hatch tripwire refuse before anything is created.
- Every `db_query` connection, password or ephemeral, now carries `application_name = pamvmcp:<agent>:<call id>`, so `pg_stat_activity` and the server's logs join the chain by the call's id; the minted role's name is the same id.
- A drop that cannot run is `db.role_drop_failed` under `system` (an OCSF Detection Finding) and alerted; the call's result stands, and VALID UNTIL ends the role's logins with the call's window. No sweep: the leftover is listed by its name and validity (manual §6.13).
- Proof (`dbexec.TestQueryJITEphemeral`, `TestEphemeralNames`, `api.TestDBQueryEphemeral`, `TestEphemeralCredential`, `broker.TestCallIDOf`, storetest `credentialTemplate`): on a live server the minted role is a LOGIN member of the template and nothing else, one connection, a VALID UNTIL inside the window and a SCRAM verifier (never the password) on record; it reads what the template reads and is refused the rest; `pg_stat_activity` names agent and call during a `pg_sleep`; the drop ends a lingering session, hands a created table to the template and leaves no role; a creation that fails (unknown template, no ADMIN on it, a wrong administrative password) leaves none either; through `/mcp`, every call (read, refused read, SQL error, write, slow read) runs as `pam_<call id>` and is gone after; switching the administrative login off mid-statement records and alerts the failed drop while the call stays executed; neither password, administrative or any of the six minted, is in a result, the trail, the chain, an alert or the API.

### Phase 36 — Credential rotation on the target ✅ (2026-10-22, v0.1.36)

Password Safe rotation: `POST /api/credentials/{id}/rotate` for postgres (`ALTER ROLE … PASSWORD`)
and ssh passwords (`chpasswd` over the current session), verified by a fresh login before the
vault is updated and rolled back otherwise; `PAM_ROTATE_AFTER_DAYS` feeds the reviews.

- `POST /api/credentials/{id}/rotate` (`manage_credentials`) for `password` credentials on `ssh` and `postgres` targets; every other kind (keys, certificate authorities, ephemeral roles, upstream bearers, headers, OAuth clients) is 409 with the reason. The new password is 40 random letters and digits, generated server-side, sealed under the same `CredentialAAD` before the target is touched, and never returned, logged or recorded.
- The order is the argument: open the vaulted password → seal the new one → `credential.rotation_started` written fail-closed (no record, no change) → log in with the current password and **hold that session** → change the password over it (ssh: the operator's `PAM_ROTATE_SSH_COMMAND`, default `chpasswd`, with `user:password` on standard input, never on a command line; postgres: `ALTER ROLE CURRENT_USER PASSWORD` with a SCRAM-SHA-256 verifier computed here, so no statement log holds it) → **prove the new one with a fresh login** → swap the vault row with `RotateCredentialSecret`, a compare-and-swap on the envelope the rotation opened (migration `0020_credential_rotation`: `rotated_at` on `credentials`) → `credential.rotated … verified:true`.
- Anything that fails after the target changed puts the old password back over the held session and proves it with a fresh login. `credential.rotation_failed` (an OCSF Detection Finding, alerted) names the stage (`open`, `seal`, `login`, `change`, `verify`, `vault`) and the state left behind: `unchanged`, `rolled_back`, or `unknown` (the old password no longer logs in and the new one is not in the vault: a human resets the account; the answer says so). A rotation is detached from the request, so a client hanging up cannot leave the target and the vault apart.
- One rotation per credential at a time on every replica: a lease in the `credential_rotation.<id>` setting (compare-and-swap; a holder that died lapses at the lease's expiry). A second request meanwhile is 409.
- Reviews: `PAM_ROTATE_AFTER_DAYS` (0 = off, up to 3650) makes a rotatable password whose secret is older the finding `credential_unrotated`, judged by that period alone; revoking it rotates the password through the same path. A secret's age now counts from its last rotation (`Credential.SecretSince`) for `credential_old` too. The console's credential screen rotates with option 7 and shows when each credential last rotated. The ssh and postgres connector settings now apply on an administration-only instance as well, since rotation is an administrator's action.
- **Proof** (`api.TestRotateSSHPassword`, `TestRotateSSHFailures`, `TestRotateVaultFailureRollsBack`, `TestRotateRefusals`, `TestRotationReview`, `TestRotationPasswordShape`, live `TestRotationPostgres`; `review.TestRotationRule`; `config.TestRotationSettings`; storetest `credentialRotation` on both stores): against `sshtest`, which learnt `chpasswd`, the host and the vault both move to a password the host saw only on standard input, the old one stops logging in, the agent's next `ssh_exec` works, and a second rotation starts from the first; a change the host refuses leaves both sides (`unchanged`), one it takes but will not authenticate is put back (`rolled_back`), one it will not take back is `unknown` and says to reset by hand; a vault update that fails, or loses its compare-and-swap, puts the host back; keys and bearers are 409, approvers and auditors 403, an agent key 401; a held change makes a second request 409 and a lapsed lease is taken over; with a one-second period the finding appears, revoking it rotates the host and the finding is gone. On live PostgreSQL the role changes its own password as a SCRAM verifier, the old one stops logging in, `db_query` runs with the new one, and a `CONNECTION LIMIT 1` role, which cannot hold its session and prove the new password beside it, is put back. No generated or original password is in a response, the trail, the chain or a log line. A probe that skips the fresh-login proof fails `TestRotateSSHFailures` and `TestRotationPostgres`.

### Phase 37 — Kubernetes discovery connector ✅ (2026-10-22, v0.1.37)

Idira's *Agent Discovery and Registry* and BeyondTrust's discovery of shadow agents, for the one
environment PAMvMCP lives in: `GET /api/discovery/k8s` lists workloads labelled `pamvmcp.io/agent`
through the API server with the pod's own service account, classifies them registered /
unregistered / stale, and registers one by its service-account `{issuer, subject}` binding
(Phase 26) in one call.

- `internal/k8s`: a small Kubernetes API client, standard library only, built for this phase and for the Kubernetes tools of Phase 40. One API server per client, TLS 1.2+ against the cluster CA, no proxy from the environment, redirects never followed, a timeout per request, bodies bounded (8 MiB: a JSON listing over it is an error, never half-read), `limit` + `continue` paging (at most 200 pages), every segment of an API path escaped. The bearer comes from a `TokenSource` asked on every request: `FileToken` re-reads the mounted, projected token, which the kubelet rotates under a running pod; `StaticToken` is for a vaulted one. `InCluster()` reads `KUBERNETES_SERVICE_HOST`/`PORT` and the service-account mount; `FromFiles` takes an explicit API server, CA file and token file for an instance outside the cluster. `k8stest` is an in-process API server (TLS, one bearer, pods with label selection and paging, a record of every request).
- `PAM_K8S_DISCOVERY` (`off` by default, `in-cluster`, or an API server `https://…` with `PAM_K8S_CA_FILE` and `PAM_K8S_TOKEN_FILE`), `PAM_K8S_ISSUER` (the cluster's service-account token issuer, which must be one of `PAM_AGENT_ISSUERS_FILE`'s, checked at start), `PAM_K8S_NAMESPACES` (empty = every namespace). Discovery binds workloads for the agent front door, so it needs the issuers file and the front door; anything missing or unreadable stops the process at start.
- `GET /api/discovery/k8s` (`manage_agents`: it embeds registry rows, which only administrators list) lists the pods carrying the label and groups them by **service account**, because the service account is the subject the workload's token carries: one service account is one agent. Each item has the namespace, service account, issuer, subject `system:serviceaccount:<ns>:<sa>`, the label, its workloads (`Deployment/x` from a ReplicaSet and its `pod-template-hash`, else the controller, else the pod), the pod count, a problem when there is one, the agent row when bound, and a class: `registered` (a live agent bound under the cluster's issuer, named as the label says), `mismatch` (bound, but named otherwise, or the label is not a valid agent name, or pods under one service account disagree), `unregistered` (labelled, running, nothing bound: a shadow agent), `stale` (a live agent bound to a service account in a scanned namespace that runs no labelled workload any more). Subjects outside the scanned namespaces, and bindings that are not service accounts, are never judged. Counts by class come with the list.
- `POST /api/discovery/k8s/register {namespace, service_account, name?, owner, purpose?, kind?, environment?, expires_in_days?}` (`manage_agents`) re-reads that namespace and binds the service account only when a labelled workload runs under it **now** (409 otherwise: a subject is registered because the cluster runs it, never because a request names it), inside the configured namespaces, through the same function `POST /api/agents` runs for a bound agent (`addAgent`: owner a real user, name free, issuer trusted, one live binding per subject). The name defaults to the label and must be given when the label is unusable. Discovery never mints a key. The record is the usual `agent.create … identity:jwt issuer:… subject:…` with ` via:discovery namespace: service_account: workloads:` appended; no new action. A failed read of the cluster is a 502 that carries the API server's status and reason, never the token.
- Console: menu 11 *Discover Agents (Kubernetes)* lists the classes with option 1 to register an unregistered workload. Deploy: `deploy/k8s/discovery-rbac.yaml` (a `pamvmcp` ServiceAccount, a ClusterRole `get,list` on pods, a ClusterRoleBinding), optional and not in the kustomization by default; the Deployment and NetworkPolicy carry the lines to switch it on, commented.
- **Proof** (`api.TestKubernetesDiscovery`, `TestKubernetesDiscoveryOffByDefault`; `k8s.TestListPodsPagingAndTokenRotation`, `TestClientBounds`, `TestConfigValidation`, `TestServiceAccountSubject`; `config.TestK8sDiscovery`; `main.TestK8sDiscoveryStartup`): against `k8stest` serving pods two to a page, discovery reads the whole cluster with PAMvMCP's bearer and the label selector, and classifies a bound deployment (two pods, one `Deployment/deployer`) `registered`, a labelled statefulset `unregistered`, a bad label `unregistered` with its problem, an agent bound under another name `mismatch`, a bound service account with no pods `stale`, and leaves a SPIFFE-bound agent and an unlabelled pod out; an auditor is 403; registering the shadow agent re-reads its namespace, binds it, records `via:discovery` with its workload, and the workload then initializes and calls a tool with a token for its own subject; an undiscovered service account, an unlabelled one, a second binding, a bad namespace, an unusable label without a name and an unknown owner are refused and create nothing; an explicitly named agent over a bad label is `mismatch`; removing the pods turns an agent stale; a namespace list scopes the listing and the registration; a token rotated on disk is used on the next listing; the API server refusing the token is a 502 naming the 401 and not the token; the client never follows a redirect (the other origin sees nothing), refuses a body over its bound, an untrusted certificate and a path-changing namespace, and times out on a hung server; off by default both routes are 404. A probe that skips the live re-read before binding fails `TestKubernetesDiscovery`.

### Phase 38 — Approval channels ✅ (2026-10-22, v0.1.38)

Entitle-style approvals where humans work: the alert webhook grows Slack- and Teams-shaped cards
with signed, single-use decision links (`POST /api/approvals/{id}/decide?t=…`), the same four-eyes
and groups, the reason captured.

- Cards: `PAM_ALERT_FORMAT` = `json` (default: the event exactly as before), `slack` (a Block Kit message: header, fields, the arguments, a context line, one button per approver) or `teams` (an Adaptive Card 1.4 in the Workflows webhook envelope, one `Action.OpenUrl` per approver). Every string an agent supplied is untrusted: Slack gets it only as `plain_text` (no `mrkdwn` block at all) and the fallback text with `&`, `<`, `>` escaped, so `<url|label>` and `<!channel>` stay literal; Teams gets it with every markdown character backslash-escaped; all of it is clipped and folded to one line. The arguments a card shows are compact JSON scrubbed by the redaction set in force, at most 300 characters. `X-PAMvMCP-Signature` covers whatever body is sent.
- Links: with `PAM_APPROVAL_LINKS=true` (needs the front door, `PAM_ALERT_WEBHOOK_URL` and `PAM_PUBLIC_URL`, https or plain http only on a loopback host) a parked call's alert carries one link per human the rule names by name, role or group who holds `approve` and owns no agent in the call (at most 25; the rest decide in the console), `<PAM_PUBLIC_URL>/api/approvals/<call>/decide?t=pal1.<nonce>.<mac>`. The MAC is HMAC-SHA256 under a key derived from the chain key under custody (label `pamvmcp-approval-link`, as the session key has its own) over the call id and the nonce; the store keeps the link's SHA-256 with the human it was minted for and the call's expiry (`approval_links`, migration `0022`); `approval.links_issued` (under `system`, never the token) is written fail-closed, and links the trail cannot account for are deleted and the card goes without them. In `json` the links ride under `approval.approvers` for a relay that sends each to its own human.
- `GET` on a link shows the call and a form (a standalone page: no script, a nonce'd style, `form-action 'self'`, `no-store`, `no-referrer`; JSON on `Accept: application/json`) and decides nothing, so a chat client's link preview never approves. `POST {decision: approve|deny, reason}` (form or JSON; a denial needs a reason, at most 500 characters) checks the kill switch first (a stop leaves the link usable), spends the link with one conditional `UPDATE`, re-reads the human (a deleted user or one whose role no longer approves is 403) and decides through the broker's own `Decide`, so the rule's groups, four-eyes over every owner and the agent's revalidation apply at the click. The decision is recorded as the console's (`broker.approval.granted`/`.denied` under the human, the chain row naming the decider and the reason) plus `via:link reason:"…"`; the call's other links are deleted with the decision. A forged, unknown, spent or expired link, or one for a call no longer waiting, is one 404 page, counts against the address like a failed authentication and is `approval.link_refused` (an OCSF Detection Finding) at most once a minute per address. The minute sweep deletes expired links.
- **Proof** (`api.TestApprovalLinks`, `TestApprovalLinkDenyAndRevokedApprovers`, `TestApprovalLinkAcrossReplicas`, `TestApprovalLinksOff`, live `TestApprovalLinksAcrossReplicasPostgres`; `alert.TestRenderJSONUnchanged`, `TestRenderSlack`, `TestRenderTeams`, `TestWebhookSlackSigned`; `config.TestApprovalLinksConfig`; `ocsf`; storetest `approvalLinks` on both stores): the card for a call parked by alice's agent carries links for bob and dave only (not alice, named by the rule but the owner; not an auditor in the group; not an approver of another group) and one `approval.links_issued` row; a GET as HTML and as JSON decides nothing; a forged MAC, another call's path, a token never minted, no token and a signed but expired row are one 404, recorded once; a denial without a reason is 400 and the kill switch 409, both leaving the link usable; bob's POST runs the command once on a host that accepts only the vaulted password, the agent collects `executed`, the trail and the chain name bob and the reason; bob's and dave's links are dead afterwards and none is left in the store; dave's JSON denial reaches the agent with its reason; a deleted approver's link is 403 and one moved out of the group is 403 (`not-an-approver`), the call still parked; with dave back in the group his spent link is still 404; four simultaneous clicks on two replicas decide once (five calls in memory, one on PostgreSQL, the agent collecting on the other replica); with links off the alert has no approval and the route does not exist. A probe that skips the spend fails `TestApprovalLinkDenyAndRevokedApprovers` (the reinstated human's spent link decides).

### Phase 39 — SIEM streaming ✅ (2026-10-22, v0.1.39)

Identity signals to detection (Idira → Cortex, Identity Security Insights): `PAM_SIEM_URL` batch
export of OCSF rows with a durable cursor (at-least-once) and an RFC 5424 syslog-over-TLS option;
back-pressure never blocks the broker.

- What leaves: the **primary trail** (every sensitive action, the brokered calls' rows included), mapped by `internal/ocsf` exactly as `GET /api/audit/ocsf` maps it; each record's `metadata.uid` is its row id, which a SIEM de-duplicates on. The chain stays in the store as the tamper evidence it is (verified by `GET /api/audit/verify`, and bundled by Phase 43).
- `internal/siem`: an exporter on its own goroutine reads the rows after a **durable cursor** (the setting `siem.cursor`, the id of the last row a sink took), ships a batch (`PAM_SIEM_BATCH`, default 500, at most 5000) and moves the cursor only after the sink took it, with a compare-and-swap from the value it read: **at-least-once**, never backwards, and a batch whose acknowledgement was lost is sent again. One replica exports at a time: the leader holds the lease `siem.lease` (`<expiry> <replica> <nonce>`, renewed every step, longer than two sends and two intervals), the others idle and take over when it lapses or is released at a clean stop. The trail is read forward by a new `store.AuditStreamStore` (`ListAuditAfter`, `AuditBacklog`, both stores, storetest `auditStream`): ids are drawn before a row commits, so PostgreSQL's reader stops at a gap in the ids until the row above it is `store.AuditSettle` (10 s) old, and a cursor never passes a row that is still committing.
- Sinks, one at a time: `PAM_SIEM_URL` (https; plain http only on a loopback host and never with `PAM_REQUIRE_HTTPS`) receives each batch as one `POST` of NDJSON (`application/x-ndjson`, one OCSF object per line, `X-PAMvMCP-Batch: <first>-<last>`, `X-PAMvMCP-Records`), with an optional bearer read from `PAM_SIEM_TOKEN_FILE` for every batch (so a rotated token applies to the next one; never logged, never in an error) and an optional `X-PAMvMCP-Signature` under `PAM_SIEM_SECRET`; TLS 1.2+ against the system roots or `PAM_SIEM_CA`, no environment proxy, redirects refused, never followed; only a 2xx takes the batch. `PAM_SIEM_SYSLOG=tls://host:port` writes one RFC 5424 message per record over TLS with octet-counting framing (RFC 5425 / RFC 6587): authpriv at warning for a Detection Finding and informational otherwise, the row's time in UTC with microseconds, the host, `pamvmcp`, the pid, MSGID `ocsf-<class>`, `[origin software="pamvmcp" swVersion="…"]`, then a BOM and the OCSF object; a broken connection is dialled again for the next batch.
- Back-pressure: nothing in a request waits on the export. A down or slow SIEM stops the cursor: each `Send` is bounded by `PAM_SIEM_TIMEOUT_SEC` (30), retries back off from `PAM_SIEM_INTERVAL_SEC` (10) doubling to five minutes with ±20 % jitter. A persisting failure is `siem.export_failed` under `system` (an OCSF Detection Finding, alerted) at most once a minute, its end `siem.export_recovered`, so the trail it exports is never flooded and still shows the outage; `PAM_SIEM_LAG_ALERT` (10000 rows, 0 = off) alerts `siem.lagging` at most once every five minutes. `GET /api/siem/status` (`read_audit`) and console option 12 show the cursor, the head, the rows behind, the leader, and this replica's last success and last error. A stop is a shutdown, not a failure.
- **Proof** (`siem.TestExportShipsTheTrailAsOCSF`, `TestFailureThenRecovery`, `TestRestartResumesFromTheCursor`, `TestTwoExportersOneLeader`, `TestTokenRotatesAndNeverLeaks`, `TestRedirectRefusedAndBodySigned`, `TestCorruptCursorRefuses`, `TestLagAlert`, `TestSyslogOverTLS`, `TestSyslogReconnects`, `TestSyslogFields`; `api.TestSIEMStatus`, `TestSIEMExportsBrokerRows`, `TestSIEMHungSinkDoesNotSlowCalls`, live `TestSIEMExportPostgres`; pgstore live `TestAuditStreamInFlight`; `config.TestSIEMConfig`; `ocsf`; storetest `auditStream` on both stores): the trail reaches an in-process HTTPS collector as OCSF in id order in bounded batches, a denial as a Detection Finding; a collector that refuses three times receives every row at least once, the cursor never moving past a refused batch, two failure rows a minute apart and one recovery row, the wait doubling; a restarted replica resumes after the stored cursor with no gap and no repeat, a crashed leader's lease is taken once it lapses; two exporters on one store never have two batches in flight and the cursor only moves forward, the survivor reaching the head; the bearer rotates with its file and appears in no log line, trail row or status; a 307 is refused and its target sees nothing; a signed body verifies; a cursor that is not a row id stops the export loudly; an in-process TLS syslog receiver parses every frame and header field and the export survives a dropped connection; with the collector hung, five brokered calls take their usual milliseconds. A probe that lets the cursor move past a refused batch fails `TestFailureThenRecovery`, `TestRedirectRefusedAndBodySigned` and `TestLagAlert`.

### Phase 40 — Kubernetes tools ✅ (2026-10-23, v0.1.40)

`k8s_get`, `k8s_logs`, `k8s_rollout_restart` through the API server with a vaulted
service-account token, namespace-scoped grants, no `exec`.

- Target kind `k8s` (migration `0024_k8s_targets`): `url` is the API server, `https://host[:port]` and nothing else (the client's own rule, `k8s.ValidateURL`, whatever `PAM_UPSTREAM_ALLOW_HTTP` says), `ca` its PEM bundle (empty = system roots), audited as `ca:sha256:…`. Credentials are `bearer` service-account tokens, `username` the service account (several per target, picked with the tools' `username`; none or several unnamed is a refusal). A grant on a k8s target names its `namespaces`: 1 to 32 valid names, trimmed, de-duplicated, sorted, required there and refused on every other kind; no wildcard (cluster-wide is the token's RBAC to give). `TargetGrant.Covers`.
- `k8s_get {target, namespace, kind, name? | label_selector? limit?, username?}` reads one object, or one page (1–500, default 100; `more` when the server has more) from a fixed table of eighteen namespaced diagnostic kinds in core, `apps`, `batch`, `networking.k8s.io`, `autoscaling` and `policy`; **secrets are not in it**. Objects lose `metadata.managedFields` and kubectl's last-applied annotation. `k8s_logs {target, namespace, pod, container?, tail_lines?, since_seconds?, previous?, username?}` reads one container's tail (1–5000 lines, default 200; up to 7 days), `limitBytes` = the bound, no follow. `k8s_rollout_restart {target, namespace, kind, name, username?}` restarts a deployment, statefulset or daemonset with kubectl's strategic-merge patch of the pod template's annotations (`kubectl.kubernetes.io/restartedAt`, plus `pamvmcp.io/call` and `pamvmcp.io/agent`) under `fieldManager=pamvmcp`, so the cluster names the call that rolled it.
- No argument is a path, a verb or a subresource: `internal/k8s` builds every request from its table and names that passed their rule (RFC 1123 subdomain for objects and pods, label for namespaces and containers, an equality-only selector grammar), each segment escaped. Secrets, `exec`, `attach`, port-forward and proxy have no path; the verbs are GET and the one restart PATCH; the one subresource is `pods/log`. Shapes are refused before policy (`secrets are never readable through k8s_get`), so nobody approves what cannot run.
- Order inside `Execute`: grant → kind → the namespace against every holder's live grant (`grantedNamespaces`; a delegated call gets the intersection along its chain) → credential → `vault.Decrypt` → a client for this call alone (TLS 1.2+ under the target's CA, no environment proxy, no redirect, `PAM_K8S_TOOL_TIMEOUT_SEC` 15 and `PAM_K8S_TOOL_MAX_BYTES` 1 MiB). A namespace outside the grant is `k8s.blocked` under the agent (`target:`, `tool:`, `namespace:`, `granted:`), alerted, an OCSF Detection Finding and a risk signal worth 5, with nothing opened. The token is `MarkOpened`, so a log line that prints it is scrubbed; an API server's refusal names its status and reason, never the token.
- `request_access` takes `namespace`: required on a k8s target (and seen by policy), refused elsewhere; the grant names exactly it, and a live grant that does not cover it is refused, never widened. `list_targets` shows a k8s target's `url` and the namespaces its grant names. Console: kind `k8s` with a CA textarea, bearer-only credentials, a Namespaces column and field on the grants screen. Deploy: `deploy/k8s/target-rbac.example.yaml` (the least-privilege Role for the vaulted service account, per namespace: get/list on the table, get on `pods/log`, patch on the three workloads, nothing on secrets, exec, attach, port-forward or proxy), a commented NetworkPolicy egress, example rules `cluster-reads`/`cluster-logs`/`cluster-restarts`/`staging-cluster-jit`. `k8stest` serves generic namespaced objects, pod logs and the restart PATCH, and 404/405 to everything else.
- **Proof** (`api.TestKubernetesTools`, `TestKubernetesToolsDelegated`; `k8s.TestToolValidators`, `TestToolOperations`, `TestToolRefusals`; `config.TestK8sToolBounds`; `risk`; `ocsf`; storetest `k8sTarget` on both stores, the PostgreSQL run written but not run locally): against `k8stest`, six bad targets, three bad credentials and six bad grants are refused; the agent lists the cluster with its two namespaces and not the ungranted one; pods, a selection, a trimmed deployment and a configmap are read with the vaulted bearer on exactly the paths expected; an answer over the bound is an error; nineteen shapes (secrets by kind and by name, `pods/exec` and `pods/log` as kinds, names and namespaces bent into paths, set-based selectors, an undeclared `verb`) are refused before policy and reach nothing; four calls into `kube-system` and `batch` are `k8s.blocked` and reach nothing; a log tail is cut at the bound and a token-printing line comes back redacted; a restart parks, runs once after the approver, and the pod template names the call and the agent; two tokens need a `username`, and a token the cluster refuses is a 401 naming no token; `request_access` grants exactly the namespace asked and refuses to widen; across the whole run no request touched secrets, exec, attach, port-forward, proxy or an ungranted namespace, and the verbs were GET and one PATCH; the token is in no result, trail row or chain row; a delegated sub-agent reaches only the namespace both grants name. A probe that skips the namespace check fails both api tests.

### Phase 41 — `winrm_exec` ✅ (2026-10-23, v0.1.41)

WinRM over HTTPS, the same guard → grant → chain → open → run path, proven against an in-process
WS-Man stub.

- Target kind `winrm`: `url` is the WS-Management endpoint (`https://host:5986/wsman`; an empty path becomes `/wsman`; https only, with no plaintext switch, because WinRM's Basic authentication sends the password in every request), `ca` the PEM of the listener's issuing CA (the column Phase 40 added; no migration). Credentials are `password`s of local Windows accounts (`username` without a colon, which would split Basic's `user:password`). A WinRM password is not rotatable on the target (409) and not a rotation finding.
- New package `internal/winrmexec`, standard library only: one shell per call, Create → Command (`cmd.exe` runs the whole command line) → Receive until `CommandState` Done (base64 streams reassembled, stdout and stderr together bounded at 4 MiB with `truncated`, the exit code as the host gives it, an NTSTATUS included; a Receive that waited out its `OperationTimeout` asked again) → Signal terminate → Delete. The Delete is deferred from the moment the shell exists and runs under a context of its own, so a timeout, a fault or garbage from the host still deletes it. TLS 1.2+ against the target's CA, no proxy from the environment, redirects never followed, `PAM_WINRM_TIMEOUT_SEC` (30) per call, every answer bounded at 1 MiB and parsed strictly (`encoding/xml` never resolves an entity), ids from the host checked before they are echoed back. `winrmtest` is an HTTPS WS-Man server accepting one user and password, with a script table and misbehaviour on demand.
- The guard, Windows-aware (`cmdguard.WindowsEvasion`, `Guard.BlockedFold`): before the deny list, PAMvMCP refuses what makes the command that runs differ from the command written: cmd's `^` escape outside double quotes, `%VAR:...%` substring or substitution, `cmd /v` delayed expansion, PowerShell's `-EncodedCommand` and every prefix of it, a PowerShell backtick escape, and any control character. Then the deny list is matched against the command and its lower-cased form. Either refusal is `command.blocked` under the agent (`tool:winrm_exec`; a built-in one names `builtin:<construct>`), alerted and worth 5 in the risk score, before any credential is opened or the host hears anything. `deploy/command-deny.example.txt` gains a Windows section; the example policy allow-lists diagnostics and parks service changes.
- `winrm_exec {target, command, username?}`: grant → kind → guard → credential (by `username`, or the only one) → `vault.Decrypt` (`MarkOpened`, so a host that prints the password is scrubbed) → one shell. Result `{target, username, stdout, stderr, exit_code, truncated}`; a non-zero exit is a result. `list_targets` shows the endpoint. Console: kind `winrm`, password-only credentials. NetworkPolicy: a commented egress to 5986. Kerberos and NTLM (domain accounts) are not in this phase.
- **Proof** (`api.TestWinRMExec`; `winrmexec.TestExec`, `TestExecWrongPassword`, `TestExecFailuresDeleteTheShell`, `TestExecOutputBound`, `TestExecTransport`; `cmdguard.TestWindowsEvasion`, `TestBlockedFold`; `config.TestWinRMTimeout`): against `winrmtest`, a command runs only with the vaulted password, its output reassembled from chunks with its exit code, the command line (XML-special characters and all) arriving exactly, each call on one shell that is gone afterwards; a wrong password is refused on Create and runs nothing; a hung Receive and a command that never finishes end at the deadline, and a fault, a malformed, an entity-laden and an oversized answer are errors, each leaving no shell; a redirect is not followed and the other origin sees nothing; an untrusted certificate is refused; `HTTPS_PROXY` is ignored; through `/mcp`, six bad targets and five bad credentials are refused, six evasions and three deny-list matches in other cases are `command.blocked` with nothing sent to the host, a parked change runs once after the approver, a password the host no longer takes is a 401 naming neither password, a one-second timeout leaves no shell, an echoed password comes back redacted, and the password is in no response, trail row or chain row. A probe that skips the built-in refusals fails `TestWinRMExec`.

### Phase 42 — SQL Server `db_query` ✅ (2026-10-23, v0.1.42)

Target kind `mssql`, one statement, read-only through a dedicated role and
`ApplicationIntent=ReadOnly`, gated by `PAM_TEST_MSSQL_URL` in CI.

- Target kind `mssql`: `host` (an IP or a DNS name: no `\instance`, port or path; a named instance is its TCP port, the SQL Server Browser is never asked), `port` (default 1433), `database` (1–128 characters), `ca` (the PEM the server's certificate chains to; the column Phase 40 added, audited as `ca:sha256:…`). Credentials are `password`s of **SQL logins** (no backslash: the driver would take `DOMAIN\user` as NTLM), each naming in `template` the **read-only database user** its read_only statements run as (a plain identifier, not `dbo`, `guest`, `sys` or `INFORMATION_SCHEMA`, not the login; `read_as:` in the trail). No migration. An mssql password is not rotatable on the target (409) and not a rotation finding.
- New package `internal/mssqlexec` over `microsoft/go-mssqldb` v1.11.2 (the root package only: no Azure, no Kerberos compiled in; `NewConnectorConfig`, so the statement's text is never rewritten). Every driver setting comes from the leg, nothing from a connection string or the environment: the whole session under TLS (`PAM_MSSQL_TLS=verify` by default, the certificate and name against the target's `ca` or the system roots; `strict` for TDS 8.0; `require`, encrypted and unverified, warned at startup; no plaintext mode, and a server that offers no encryption is refused before the login is sent), SQL authentication, TCP only, no retry, one connection per call.
- **One statement, by the server's count.** T-SQL needs no separator, so the batch is compiled first on the call's own connection under `SET SHOWPLAN_XML ON`, which runs nothing; the plan is parsed strictly (`ShowPlanXML/BatchSequence/Batch/Statements/*`, the showplan namespace, no DOCTYPE) and the statement runs only if the plan names exactly one `StmtSimple` of an allowed type: `SELECT` (and `SELECT WITHOUT QUERY`, the server's name for a SELECT that reads no table, found by the first live run) for read_only; those and `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` for read_write. Procedures, `IF`/`WHILE`, declarations, transactions, `USE` and DDL are refused with the type the server named. The text goes as one SQL batch after a line break, so the driver never turns a bare name into a procedure call.
- **read_only is held by the server three ways:** the session runs `EXECUTE AS USER = N'<reader>' WITH NO REVERT` before the plan is asked for (nothing on the connection can step back to the login), the login asks `ApplicationIntent=ReadOnly` (an availability group routes it to a readable secondary; the routed host's certificate is verified under the same roots), and the transaction is rolled back whatever happened. read_write runs as the login and commits. The session: `XACT_ABORT ON`, `LOCK_TIMEOUT` = the call's timeout, `DEADLOCK_PRIORITY LOW`; at the deadline the driver sends an attention (each network read waits the timeout + 5 s, so the attention path runs first).
- Before anything is opened: the deny list (the same file, `command.blocked`) and a tripwire for what can hide inside a SELECT: `OPENROWSET`/`OPENDATASOURCE`/`OPENQUERY`, `BULK INSERT`, the trace/audit/XE file readers, the shell, file and registry `xp_` procedures, `sp_OA*`, `sp_configure`/`RECONFIGURE`, `sp_execute_external_script`, linked-server procedures, `EXECUTE AS`, `SETUSER`, `REVERT`, `CREATE ASSEMBLY`. Values: `DECIMAL`/`NUMERIC`/`MONEY` as exact text, `uniqueidentifier` canonical, times RFC 3339, bytes base64; a write's `command` is `"<TYPE> <rows>"`. The application name is `pamvmcp:<agent>:<call id>`. A read's result names `run_as`.
- `db_query` takes postgres and mssql targets; `list_targets` shows host, port and database. Console: kind `mssql` with its CA, password-only credentials with the read-only user. Deploy: NetworkPolicy comment (1433), compose `PAM_MSSQL_TLS`, example rules `erp-reads-*`/`erp-writes`. CI: an `mssql` job on `mcr.microsoft.com/mssql/server:2022-latest`. `mssqltest` is an in-process TDS 7.4/8.0 server (TLS inside prelogin packets, LOGIN7, scripted batches and plans, attentions), and `mssqltest.NewLive` the live fixture.
- **Proof** (`mssqlexec.TestPrecheck`, `TestParsePlan`, `TestCheckPlan`, `TestValidators`, `TestQuery`, `TestQueryBounds`, `TestQueryTransport`; `config.TestMSSQLTLS`; `api.TestMSSQLDBQuery`; live `mssqlexec.TestMSSQLLiveQuery` and `api.TestMSSQLLiveDBQuery`, **written, not run locally**: they run in the `mssql` CI job and on the Mac mini, see [MAC-MINI.md](../../agentbroker/MAC-MINI.md)): against `mssqltest`, eight bad targets and nine bad credentials are refused; a read runs over TLS as the vaulted login with the database, the call's application name and the read-only intent, the seven batches in order with the `EXECUTE AS` first and the rollback last; a write parks, runs once after the approver as the login and commits (`UPDATE 1`); two statements, a read_only write, `SELECT INTO`, `EXEC`, an `IF`, DDL and plan errors are refused after the plan with the statement never run and no transaction begun; the deny list and the escape hatches never connect; a server offering no encryption, another CA and the system roots never receive a login, `require` trusts any certificate, strict is TDS 8.0; a wrong or stale password names neither; a hung statement ends at the deadline with an attention; an echoed password comes back redacted, and the password is in no response, trail row or chain row. Probes that drop the `EXECUTE AS` or skip the plan check fail `TestQuery` and `TestMSSQLDBQuery`.

### Phase 43 — Evidence packs and posture ✅ (2026-10-23, v0.1.43)

Idira's *Govern*: "recording and reviewing every privilege decision, assignment, revocation and
exception". `GET /api/audit/export?from=&to=` produces a signed bundle (rows, arguments, head,
signer lineage), `pamvmcp -verify-export FILE` checks it offline, and a posture report counts
standing against time-bound grants, agents by status and review coverage.

- **The pack** (`internal/evidence`, format `pamvmcp-evidence/1`): the period's chain rows with their HMACs and the HMAC of the row before each, the server's own walk of every HMAC of the chain at export, the full arguments behind every `args_sha256` the rows name (canonical JSON; a digest the store cannot resolve listed as missing), the primary trail of the period, the chain's signed head, the signer lineage root first, and a posture snapshot, all signed (ed25519, a domain of its own: `pamvmcp-evidence-pack`) by the head signer in force over the compact body. A period is cut by id, from the first row stamped at or after `from` to the last before the first stamped at or after `to`: contiguous when replicas' clocks disagree, and two packs whose periods meet split the record exactly. At most 50 000 chain and 50 000 trail rows per pack (413 past it). No secret is in a pack.
- **The export**: `GET /api/audit/export?from=&to=` (`read_audit`; `to` defaults to and is clamped at now) follows the lineage first, as a head does, refuses a pack whose signer changed under it (409), and records `audit.export` (period, counts, signer kid, the body's SHA-256, also sent as `X-Evidence-SHA256`) before a byte leaves; the file comes as an attachment. Console menu 13 exports a period and saves the file.
- **The verifier**: `pamvmcp -verify-export FILE` needs no server, configuration or network. It checks the lineage (every later key endorsed by the one before it), the signature by its last key, the anchor (`-trust` a public key or kid archived out of band, or `-head` an archived head; without one the pack is refused, `-allow-unanchored` checks self-consistency with a warning), the server's HMAC walk, every row linking to the one before it inside the period, each in-period signer rotation against its hand-over row, the head, every argument against its digest, the trail's order and bounds, each archived head inside the period against its row, and with `-previous` that two packs meet with no row between them. Whitespace may change; any other byte may not. It cannot recompute an HMAC (the key stays on the server) or vouch for the trail beyond the signature, and says so.
- **Posture** (`GET /api/posture`, every instance; `pam___posture`; menu 13; in every pack): agents by status (active, suspended, retired; workload-bound; keys that never expire), live grants standing against time-bound (and their share, and standing grants by the holder's environment; lapsed ones not yet swept), access-review coverage (certified / all findings, by kind), targets by kind.
- `auditchain.LineageEntry` and `VerifyLineage` (the Phase 29 lineage, now verifiable outside the api), `Chain.SignEvidence`/`VerifyEvidence`. No migration (`0027` unused), one action (`audit.export`, OCSF API Activity Read), no env var.
- **Proof** (`auditchain.TestVerifyLineage`, `TestSignEvidence`; `evidence.TestVerifyPack`, `TestVerifyPackTampered`, `TestVerifyArchivedHead`, `TestVerifyPrevious`; `api.TestEvidenceExport`; `cmd.TestVerifyExport`; `ocsf`): a pack through a signer rotation verifies against the root key archived at set-up, by kid and by an archived head, and is refused unanchored or under a stranger's key; every alteration after signing fails the signature (a pretty-printed pack still verifies, a re-spelled value does not); a signer that lies is caught where it cannot hide: a row left out breaks a link, altered or dropped arguments fail their digests, a head behind the rows, a broken hand-over, a renamed hand-over row, a broken HMAC walk each fail their check; an archived head disagrees with rewritten history; adjacent packs link and a row removed at the boundary shows; end to end, the export holds every chain row since `from` with its arguments, the period's trail, the two-key lineage and a posture that matches `GET /api/posture`, carries no secret, and is recorded with the digest of the file; two exports that meet partition the rows and link. A probe that drops the period's denial from the export fails `TestEvidenceExport` on the chain link.
- Follow-ups after the v0.1.43 tag (v0.1.44, 2026-11-22), no new phase: the toolchain pinned at go1.27.4 past GO-2026-6859 (`net/http`, reachable through both listeners) · GitHub Actions running again, and with it the first live SQL Server runs of Phase 42, which found that a SELECT reading no table is typed `SELECT WITHOUT QUERY` (now admitted) and that a read_only write is refused at plan time by the reader's own permissions (`db plan: …`, error 229) · the live suite sends a `MERGE`, so every admitted statement type has now been named by a real server · `gosec` pinned at v2.30.0 in CI. Still unproven against a real SQL Server: `PAM_MSSQL_TLS=verify` and `strict` ([MAC-MINI.md](../../agentbroker/MAC-MINI.md)).

### Phase 44 — Third review, one commit each (gaps G50–G55) ✅ (2026-11-28, v0.1.45)

- A code review of Phases 31–43 (`v0.1.30..v0.1.44`), which no audit had covered, is recorded in [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md): every non-test source those phases added and the request path under them, the toolchain run for real, the living documents compared with the code by script, and the behavioural findings confirmed by throwaway probes. One High (G50), one Medium (G51), three Low (G52–G54), one Hardening (G55) and the documentation drift.
- Closed one commit each, in order: G50 everything recorded after a point of no return runs under `broker.Settled` (the outcome row and the hooks after an execution; the decision, the execution and the sealed outcome after a claim; the collection after a spend), and `api.uninterrupted` detaches every mutating request from its client, so an agent or an approver that hangs up no longer decides which rows are written · G51 a chain row summarises at most 32 arguments · G52 arguments are stored before the delegated-subset, schema and bounds gates · G53 an outcome that cannot be stored is retried, then told to the approver (503) and the trail (`outcome:unstored`) · G54 a scope refusal's row names the refused method · G55 `golang.org/x/crypto` v0.59.0 · the drift (`Result.Sensitive`, the migration numbers that name no file).
- **Proof**: `broker.TestExecutedRowSurvivesTheRequester`, `TestDecisionSurvivesTheApprover`, `TestClaimIsSettledWhenTheRequesterLeaves`, `TestArgsSummaryBounded`, `TestRefusedCallsKeepTheirArguments`, `TestOutcomeThatCannotBeStored`; `api.TestRequesterHangsUp` (the whole stack over HTTP, a client that hangs up on a running call and on a running approval) and `TestRequesterHangsUpPostgres` (the same on `pgx`, in CI), `TestApproverIsToldWhenTheOutcomeIsLost`, `TestScopeRefusalNamesTheRefusedRequest`; `pgstore.TestMigrationFiles`.
- No migration (`0028` unused), no new action, no env var, no route. `docs/HOW-IT-WORKS.md` joins the living documents: the mechanism end to end, written from the code.

## The next run: Phases 45–48

> Written 2026-11-28. Two things prompted it. Connecting a standard MCP client to the front door
> showed that the approval flow cannot be finished from one: collecting a parked call is a JSON-RPC
> method of PAMvMCP's own, and a client hands its model the tools a server lists, not its methods.
> And Idira kept shipping after the plan above was written (its sources were read on 2026-10-22):
> [docs/RESEARCH-IDIRA-2026-11.md](../../agentbroker/docs/RESEARCH-IDIRA-2026-11.md) records what it released between
> May and November 2026, with the sources and how far each could be verified, and sets every item
> against what PAMvMCP does. Four gaps came out of the two. Order is a hard constraint: 47 gives 48
> the human a per-user connection belongs to. Phase N ships as `v0.1.(N+1)` and keeps migration
> `00(N−16)` whether or not it uses it. Left out, as before, is what needs an estate PAMvMCP does
> not have (cloud discovery scanners and origin IDs, protection of developer tokens on endpoints,
> inspection of agent-to-agent traffic); left for later, an activity map over the chain and
> ephemeral logins on SQL Server.
>
> All four shipped on 2026-11-28 (v0.1.46 to v0.1.49).

| What prompted it | Where it comes from | Phase |
|---|---|---|
| A standard client calls tools, not `broker/resume`: from Claude Code, Claude Desktop or an IDE agent an approved call runs and its result cannot be collected | connecting one, 2026-11-28 | 45 |
| Disabling one MCP server cuts every agent off from it at once, and enabling restores it; reserved to administrators | Idira Secure AI agents (docs release notes, 2026-05-07) | 46 |
| A policy that "ties together the users who can start a session, the agents they operate through, and the specific tools on a particular MCP server"; audits that carry agent and user identity | Idira *Access Policies for MCP Tool Execution* (2026-08-02) | 47 |
| The broker as the OAuth client of an MCP server: it keeps the server's OAuth app, and *Automatic OAuth App Registration* registers it by DCR | Idira (2026-07-13, 2026-10-22) | 48 |

### Phase 45 — Approvals from a standard MCP client ✅ (2026-11-28, v0.1.46)

A parked call is collected with `broker/resume` and cancelled with `broker/withdraw`, two JSON-RPC
methods of PAMvMCP's own (Phase 4, gap G23). A standard MCP client gives its model the tools the
server lists and has no way to send another method, so from one a `require_approval` call was
approved, ran, and its result could never be fetched: only `allow` rules were usable. Two native
tools, `collect_result {resume_token}` and `withdraw_call {resume_token}`, do what the methods do,
through the same `Broker.Resume` and `Broker.WithdrawByToken`.

- They are answered by the dispatcher (`api.answerParked`), not by `ProcessCall`: the token is a
  bearer, so it reaches neither the chain's `args:` summary nor the argument store, and
  collecting what you parked needs no rule, as before. The `resumed` and `withdrawn` rows are
  the ones the methods write, by the same code (`api.collectParked`, `api.withdrawParked`).
  Waiting is not a call: nothing here counts against the rate limit or the risk signals.
- Listed for every agent, a delegated one included; the two names are reserved
  (`policy.ReservedTool`): a policy with a rule on one does not load, the registry takes nothing
  under one, an upstream tool (`<target>__<tool>`) cannot spell one, `policy/evaluate` answers
  400 for one and `delegate` refuses to hand one out. Under `PAM_OAUTH_RESOURCE` they need
  `pam:tools`; the kill switch holds them as it holds the methods, without spending the token.
  The methods stay.
- A `pending_approval` outcome carries `next`, a sentence naming the tool to call, and the
  server's `instructions` name both. A refusal is a tool result with `isError` (what a client
  shows its model), never a JSON-RPC error; `withdraw_call` answers the withdrawn call's outcome
  without `isError`. The manual §9.2 says what a standard client can and cannot do: it is not
  told when a human decides, and a token it loses is gone.
- **Proof** (`api.TestCollectFromAStandardClient`, `TestWithdrawFromAStandardClient`,
  `TestParkedToolsRefuseBadArguments`, `TestParkedToolsUnderTheKillSwitch`,
  `TestParkedToolsNeedNoRule`, `TestDelegatedAgentCollects`, `TestOAuthProtectedResource`;
  `policy.TestReservedTools`, `TestLoadRejects`; `broker.TestRegistryRefusesReservedNames`): with
  nothing but `initialize`, `tools/list` and `tools/call`, an agent no rule matches is listed
  both tools; a call parks, polls as pending without spending its token, is approved, and its
  result is collected once, from a session opened since; another agent's collection, a second
  one and every malformed argument are `failed` results that echo no token and leave no row;
  the chain holds `pending`, `approval.granted`, `requested`, `executed`, `resumed` and the
  argument store holds the parked call's arguments and not the token's; a withdrawal is the
  owner's alone and its call can no longer be approved; the kill switch refuses both and the
  call and its token survive it; a rate-limited agent still collects; a delegated child handed
  one tool collects what it parked and its delegator cannot. Probes: with the dispatcher's branch
  removed every one of those `api` tests fails; recording the collection's arguments fails the
  first on the trail.
- No migration (`0029` unused), no env var, no new action, no route.

### Phase 46 — A stop for one target ✅ (2026-11-28, v0.1.47)

PAMvMCP could stop everything (the kill switch) or one agent (kill). Stopping one target meant
deleting it, which loses its credentials, its grants and its pinned tools. Idira disables one MCP
server and enables it again. `POST /api/targets/{id}/disable {reason}` and `/enable`, behind the
`approve` capability like the other incident stops.

- A disabled target is absent for every tool, listing and delegation exactly as an ungranted one
  is: `grantedTarget`, the one resolution every target tool shares, checks the grants first and
  the stop second and gives both the same refusal; `list_targets` omits it; its upstream tools
  leave `tools/list` on every replica at the next request (the state is read from the store, the
  registry keeps the tools so a call is still refused as the stop it is); a call parked for it
  is refused when it would execute, and the approver reads why; `request_access` cannot open it,
  `release_access` cannot change it, `delegate` cannot hand on its tools. Nothing is deleted,
  and enabling restores it as it was.
- The state is three columns on the target's row, switched by one conditional update, so of
  several humans on several replicas exactly one disables and exactly one enables.
  `target.disabled` and `target.enabled` are in the trail under the human, written fail-closed
  as the kill switch's rows are (a switch the trail cannot record is undone, 503), and alerted.
- A call refused because its target is disabled is no agent's risk signal: a tool wraps that
  refusal in `broker.Stopped`, the agent is told what an ungranted agent is told, and the chain
  and the trail record `broker.tool_call.stopped` with the target and the reason, the action
  the risk score does not count. A call by an agent that held no grant stays `failed`, its own.
- The console shows the state on menu 1 and disables and enables with option 9; the posture
  report counts disabled targets (`targets_disabled`, also in every evidence pack, which
  therefore needs a verifier of this release or later).
- **Proof** (`api.TestDisableTarget`, `TestDisabledUpstreamTarget`,
  `TestEveryTargetToolHonoursTheStop`, `TestTargetStopFailsClosed`, `TestTargetStopRace` and, on
  PostgreSQL in CI, `TestTargetStopAcrossReplicasPostgres`; `broker.TestStoppedIsNotTheAgentsFailure`;
  storetest `targetDisabled`): over two replicas, after a stop on one the other lists the
  target nowhere and answers every tool as it answers an agent with no grant, the host runs
  nothing, another target works; the record tells the stopped call (`requested`, `stopped`,
  the reason) from the ungranted probe (`requested`, `failed`) and only the probe moves a risk
  score; a call parked before the stop is approved and does not run; credentials, grants and
  pins are intact and after the release the same grant reaches the host with the same
  credential; one target of every kind, with nothing behind it, is refused by every native tool
  the same way; a disabled upstream's tools leave the listing, are not delegated, never reach
  the upstream, and come back with no re-pin; with the trail down neither a stop nor a release
  takes, and a stop survives a failed release whole; eight disables at once take once.
  Probes, each failing those tests: the resolution ignoring the stop; the stop returned as a
  plain refusal; the stop checked before the grants; the listing keeping the tools; no undo;
  `request_access` opening the target (it issues a grant); the approver told the agent's reason.
- Migration `0030` (`targets.disabled_at`, `disabled_by`, `disabled_reason`); two routes, two
  actions, no env var.

### Phase 47 — The human behind a session ✅ (2026-11-28, v0.1.48)

`on_behalf_of` is the agent's owner, fixed when the agent is registered. When one agent serves
several people, neither policy nor the record could tell them apart. Idira's policies name the
users who may start a session and its audits carry the user beside the agent. An issuer in
`PAM_AGENT_ISSUERS_FILE` may be declared `delegation: user`: its tokens are a human's, obtained
for an agent (the OAuth 2.1 authorization-code flow the MCP authorization specification gives a
client acting for a user, or an RFC 8693 token exchange).

- In such a token `sub` is the human and the agent is the client it was issued to (`act.sub`
  after a token exchange, else `client_id`, else `azp`; none, or two that disagree, is a
  refusal); the agent is bound by issuer and client (`identity.client`) instead of issuer and
  subject, and the two bindings never cross. A token whose `sub` is the client itself has
  nobody behind it. Nothing the agent declares is trusted: the user comes from the verified
  token alone, bounded at 255 bytes.
- The identity carries the session's user. Policy reads `caller.user`, absent for an agent acting
  on its own, so a value operator on it never matches one. Every chain row of the call carries
  `user:`, and so does every trail row written under the agent while it is served, appended in
  one place so a tool cannot forget it; a parked call keeps it and the queue and the card show
  it; four-eyes excludes that user as it excludes the owner, and no decision link is minted
  for them; a delegation carries the root session's user and a chain keeps one; a run shows
  it; an evaluation takes one and a replay reads each row's.
- Beyond the entry as planned: the session id and the resume tokens are bound to the agent and
  the user together (`Identity.Subject`), so one person's are useless under another's token.
- Known boundary: four-eyes compares the approver's PAMvMCP username with the token's `sub`,
  so it recognises the user only where the identity provider issues that name as `sub`. Rate,
  budget and risk stay the agent's.
- **Proof** (`jwtid.TestUserDelegation`, `TestDelegationInTheIssuersFile`;
  `agentid.TestSubjectCarriesTheUser`, `TestDelegationChainKeepsOneUser`; `policy.TestCallerUser`;
  storetest `sessionUser`; `api.TestAgentBoundByClient`, `TestTheHumanBehindASession`,
  `TestAnAgentCannotDeclareAUser`): eighteen token shapes accepted or refused for the stated
  reason, and the same claims inert under an ordinary issuer; an agent registered by client
  only under a user issuer and by subject only under any other, and twelve bearers each
  reaching the agent, or a 401, through the claim its issuer's kind names; three people behind
  one agent: one allowed by name, one parked, the agent alone denied; every row of each session
  naming its user and the agent's own none; a session and a resume token refused under another
  person's token; the owner and the user refused as approvers and a third human deciding, with
  the user on every row of the call; a delegated child acting, and recorded, for the root's
  user; a replay under a policy that stops naming a user changing exactly her calls; and a
  client name spelling `user:"alice"` staying a quoted client name. Ten probes, each failing
  those tests.
- Migration `0031` (`parked_calls.for_user`, `delegations.for_user`; not `session_user`, a
  reserved word in PostgreSQL); no route, no action, no env var.

### Phase 48 — Upstreams that need a login ✅ (2026-11-28, v0.1.49)

The gateway injected a bearer, a header, or a token minted from client credentials (Phase 27). An
MCP server or an API that accepts only a user's OAuth login, as most hosted ones do, could not be
fronted. Idira makes the broker the server's OAuth client. A credential kind `oauth_login` on an
`mcp` or `http` target does the same.

- PAMvMCP finds the server's authorization server (`internal/oauthlogin`: RFC 9728
  protected-resource metadata from its 401 or the well-known path, RFC 8414 server metadata or
  OpenID Connect discovery), holding each document to what was asked (the resource, the issuer,
  PKCE `S256`); registers itself by dynamic client registration (RFC 7591) or takes a client id
  the administrator supplies; and an administrator completes one authorization-code + PKCE
  consent in a browser: `POST /api/targets/{id}/oauth/start` answers the URL, and the callback
  lands on the administration listener (`GET /api/oauth/callback` under `PAM_PUBLIC_URL`, which
  no longer needs approval links), bound to that start by a signed, single-use state kept as a
  hash. The PKCE verifier is derived from the state under a key only the servers hold.
- The refresh token rests in the vault under the credential's AAD, and so does a registered
  client's secret: a pending login is a credential row not yet connected, so nothing of a login
  is outside the vault, its re-wrap and its start-up check. Each call gets an access token
  minted from it (the minter of Phase 27; the request names the target as its RFC 8707
  `resource`), refreshed on the upstream's 401 and rotated as the server rotates it, one refresh
  at a time across replicas, each reading what the last left; never handed to the agent and
  scrubbed from results like any opened secret. Deleting the credential, or its target, revokes
  it at the server's revocation endpoint where it has one, then here.
- With Phase 47 a target may require each session user's own consent (`user_login`): that
  user's connection is used for that user's calls only, a delegate's included, and a call by a
  user with none is refused with where to make one; a call made for nobody is refused.
- **Proof** (`oauthlogin.TestDiscover`, `TestRegisterAndTokens`; `api.TestOAuthLogin`,
  `TestOAuthLoginFailures`, `TestOAuthLoginFailsClosed`, `TestOAuthLoginOnAnHTTPTarget`,
  `TestPerUserLogin`; storetest `oauthLogin`), against an in-process authorization server that
  holds a code to its verifier, client, redirect URI and resource, rotates refresh tokens and
  ends a consent when a spent one is shown again: an upstream that admits only that server's
  live tokens is connected by one consent, completed on the replica that did not start it by
  exactly one of eight simultaneous callbacks; the upstream sees the consenting account's
  token and an upstream that echoes its request hands the agent nothing; a token that ends is
  refreshed on the upstream's 401 and the rotated refresh token is the one in the vault; twelve
  calls at once over two replicas with every token expired all execute and leave one live
  refresh token; no token, secret or code is in the chain, the trail or a page; a consent
  revoked at the server fails the call legibly; deletion revokes at the server; a refused
  consent, a server without a refresh token, another login's code, an expired login and a
  trail that is down each connect nothing; on a `user_login` target alice's, erin's and a
  delegate's calls ride their own connections and a user without one, or nobody, is refused.
  Nine probes, each failing those tests.
- Migration `0032` (`credentials.revoke_url`, `oauth_resource`, `for_user`, `connected_at`, the
  unique index per target and user; `targets.user_login`; table `oauth_logins`). Two routes, six
  actions, no env var.

## The closing run: Phases 49–50

> Written 2026-11-28, when the maintainer asked for the build to go on to Phase 50. The run of
> Phases 45–48 left two things on record as open, and they are the two phases. Every earlier
> run ended with a code review (Phases 12, 18, the review tagged v0.1.30, and 44) and each
> found something, so the review comes first and anything it finds is closed before new code
> lands on top. Then the boundary Phase 47 stated about itself. Phase N ships as `v0.1.(N+1)`
> and keeps migration `00(N−16)` whether or not it uses it.

### Phase 49 — Fourth review, one commit each (gaps G56–G59) ✅ (2026-11-28, v0.1.50)

- A code review of Phases 45–48 (`v0.1.45..v0.1.49`), which no audit had covered, is recorded in
  [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md): every non-test source those phases added or
  changed (54 files, about 3,700 lines) and the path a call takes to reach it, the toolchain run
  for real (`gosec` at every confidence over the new code as well as CI's), the living documents
  compared with the code by script (72 variables, 74 routes, 87 actions, the migrations, the
  tests this roadmap names), and the behavioural findings reproduced by throwaway probes before
  they were recorded. One Medium (G56), three Low (G57–G59), one scanner note; no High.
- Closed one commit each, in order: G56 the lease that serialises an OAuth login's refreshes
  lasts as long as a refresh can take (the token request's own bound plus the swap), where a
  fixed 45 seconds let two replicas present one refresh token and lose the consent · G57 the
  expiry sweep leaves a login for two minutes past its window, so a consent given in its last
  moment is not deleted from under the callback completing it · G58 the page a decision link
  opens says for whom the call was made · G59 a login start with the front door off says that,
  not that `PAM_PUBLIC_URL` is unset · the one marshal of a login's secret carries its
  `#nosec G117`.
- **Proof**: `api.TestRefreshLeaseOutlastsARefresh`, `TestSlowTokenEndpoint`,
  `TestSweepLeavesALoginBeingCompleted`, `TestTheHumanBehindASession` (the link's page),
  `TestLoginStartSaysWhyWithoutAFrontDoor`; each code fix's test fails on the code before it.
- No migration (`0033` unused), no new action, no env var, no route.

### Phase 50 — The person behind a session, by who they are ✅ (2026-11-28, v0.1.51)

Phase 47 recognises the human behind a session by the token's `sub`, and four-eyes compared
that string with a PAMvMCP username. An identity provider whose `sub` is an opaque id (most of
them) therefore named the user in the record and in policy, and did not stop that person from
approving their own call. A PAMvMCP human is now bound to the subjects they sign in with.

- `POST /api/users/{id}/subjects {issuer, subject}` and `DELETE /api/users/{id}/subjects/{sid}`,
  for administrators. The issuer must be one declared `delegation: user`; the subject is held
  to what a token's `sub` is held to and matched byte for byte; one (issuer, subject) names one
  human and a human may hold several. `GET /api/users` shows each human's `subjects`. A
  binding and its removal are recorded (`user.subject_bound`, `user.subject_unbound`) or
  undone; a deleted user's bindings go with them and the deletion's row says how many.
- The identity carries the issuer of the session's user beside the `sub`
  (`Identity.UserIssuer`); a parked call and a delegation keep it (`for_user_issuer`), and a
  delegation chain holds one issuer as it holds one user.
- Four-eyes resolves the binding when the decision is taken (`broker.SessionAccount`,
  `broker.Excluded`): the PAMvMCP human bound to that (issuer, subject) is refused, as is a
  username that equals the `sub`, and no decision link is minted for them. A binding made
  while a call waits counts, on a link already issued too. The queue (`user_account`), the
  card and the link's page name that human. If the binding cannot be read the decision is
  refused (`503`, `reason:four-eyes-unchecked`), no link is minted and the queue is not
  listed: the call stays parked and nobody is waved through.
- Policy and the record are unchanged: `caller.user` and `user:` stay the verified `sub`, so a
  rule and a row written before a binding existed mean what they meant.
- Known boundary: a binding is an administrator's statement. PAMvMCP does not see the person
  sign in at the identity provider, so nothing checks that the subject is theirs; and removing
  a binding lets that person approve calls made for that subject again, which is why both are
  recorded. A call parked before the upgrade carries no issuer and is judged by the name
  alone until it is decided or expires.
- **Proof** (storetest `userSubject` on both stores; `agentid.TestDelegationChainKeepsOneIssuer`;
  `broker.TestExcluded`, `TestFourEyesByWhoTheUserIs`, `TestParkedIdentityKeepsTheIssuer`;
  `alert.TestCardNamesWhoTheUserIs`; `api.TestThePersonBehindASessionByWhoTheyAre`,
  `TestWhatABindingMayBe`, `TestBindingIsRecordedOrItIsNot`,
  `TestNobodyIsWavedThroughUnresolved`): an identity provider names dana `00u7f3a9-dana`;
  unbound, she is offered a decision link to her own call and her approval stands; bound, the
  same token and the same request get a card with links for the two other approvers only, a
  queue row and a link page that say who the id is, and a `403` for her, while every chain row
  of the call still says `user:"00u7f3a9-dana"` and the rule that names `dana` still does not
  match. A binding made while a call waits refuses a link already in the person's hands;
  removing it lets them decide again. A delegated child's call is refused to her as well.
  Fifteen bindings that must not stand (malformed, under an issuer that is not a user issuer,
  for a user that does not exist, by an approver, of a subject already bound) and nine
  unbindings are refused and change nothing.
  With the trail down a binding does not stand and an unbinding is put back. With the store
  unable to say who a user is, both approvers get `503`, the queue answers `500`, no link is
  minted and the call is still parked; afterwards four-eyes holds. Sixteen mutation probes
  (the account ignored; the issuer dropped where a token, a parked call, a delegation or an
  approved call's identity carries it; a failed lookup read as nobody; an unrecorded binding
  kept; …) each fail at least one of these tests.
  The same flow was driven by hand against the built binary over the in-memory store.
- Migration `0034` (`user_subjects`; `for_user_issuer` on `parked_calls` and `delegations`);
  `0033` stays unused (Phase 49). Two routes, two actions, no env var.

## What is left (after Phase 50)

The closing run is shipped. What the record said was open, and where it went:

- ~~No code review has covered Phases 45–48~~: done, Phase 49 (G56–G59, closed).
- ~~Four-eyes by name~~ (Phase 47): done, Phase 50.
- **No code review has covered Phase 50** (`v0.1.50..v0.1.51`). It was built with mutation
  probes and a run against the binary, which is not a review: done, Phase 51 (G60–G63, closed).
- ~~A binding is a statement, not a proof~~ (Phase 50): done, Phase 52, where the issuer declares
  sign-in; an issuer can require the proof of whoever decides its users' calls.
- ~~A login link is a bearer for one consent~~ (Phase 48): done, Phase 53.
- Left out, as before: what needs an estate PAMvMCP does not have (cloud discovery scanners and
  origin IDs, protection of developer tokens on endpoints, inspection of agent-to-agent
  traffic); an activity map over the chain; ephemeral logins on SQL Server.
- Still unproven against a real SQL Server: `PAM_MSSQL_TLS=verify` and `strict`
  ([MAC-MINI.md](../../agentbroker/MAC-MINI.md)).

## The sign-in run: Phases 51–53

> Written 2026-11-30, when the maintainer chose the next run. After Phase 50 the record held a
> review that was owed and two boundaries marked "not planned", and both boundaries came down to
> one missing piece: a human who signs in to PAMvMCP, in a browser, through the identity
> provider their sessions come from. The review comes first, as at the end of every run, so
> anything it finds is closed before new code lands on top. Then that piece, and then its second
> use. Order is a hard constraint: Phase 53 completes a consent only in a browser that Phase 52's
> mechanism has bound to a human, and only for a subject that human has proven. Phase N ships as
> `v0.1.(N+1)` and keeps migration `00(N−16)` whether or not it uses it.
>
> Phase 51 shipped on 2026-11-30 (v0.1.52): four findings, all closed. One of them (G61) took over
> the issuer that Phase 53 was to put on a per-user connection. Phases 52 and 53 shipped the
> same day (v0.1.53, v0.1.54).
>
> What does not change: humans still sign on to the console and the API with their own key, as
> they do today. Signing in at the identity provider proves who a human is there. It does not
> replace that key and it opens no session of its own. There is still no human session proxy.

| What prompted it | Where it is on record | Phase |
|---|---|---|
| No code review has covered Phase 50 | What is left (after Phase 50) | 51 |
| A binding is an administrator's statement: nothing checks that the subject is that human's, and a human nobody bound can approve the calls made for them | Phase 50, known boundary | 52 |
| A login link is a bearer for one consent: whoever opens it connects their own upstream account, as the user it was started for | Phase 48; What is left (after Phase 50) | 53 |

### Phase 51 — Fifth review, one commit each (gaps G60–G63) ✅ (2026-11-30, v0.1.52)

- A code review of Phase 50 (`v0.1.50..v0.1.51`), which no audit had covered, is recorded in
  [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md). It read every non-test source the phase added
  or changed (26 files, about 730 added lines) and the paths a call and a decision take to reach
  them, and it read again every place that keys a person on the `sub` alone, since the phase made
  a person an (issuer, subject). The toolchain was run for real (`gosec` at every confidence over
  the whole tree as well as CI's). The living documents were compared with the code by script
  (73 variables, 76 routes, 89 actions, the migrations, the tests this roadmap names). The
  behavioural findings were reproduced by throwaway probes before they were recorded. One Medium
  (G61), two Low (G60, G62), one Hardening (G63); no High.
- Closed one commit each, most severe first:
  - G61: a per-user upstream connection is one person's, by `sub` and issuer
    (`for_user_issuer`, migration `0035`). The same `sub` from another user issuer rode it
    before. A start or a pin names the issuer while several are declared, and a login kept from
    before serves the one user issuer while exactly one is declared.
  - G60: a decision link is not spent on a refusal that leaves the call waiting (a binding that
    cannot be read), and says it still works.
  - G62: an undo that fails is said, not answered as "not changed". This covers the kill switch,
    a target's stop, a binding and an unbinding.
  - G63: `caller.user_issuer`, the issuer that vouched for `caller.user`, read by the rehearsal
    and the replay as well.
- Also: CI's `actions/checkout` and `actions/setup-go` moved to their Node 24 releases (v7), and
  every job is pinned to `ubuntu-24.04`. A test of the runs order no longer races the clock.
- **Proof**: storetest `loginIssuer`; `policy.TestCallerUserIssuer`; `api.TestALoginIsOnePersons`,
  `TestALinkOutlivesAnUncheckedRefusal`, `TestAnUndoThatFailsIsSaid`, `TestPolicyKnowsWhoseUser`.
  Each code fix's test fails on the code before it, and 16 mutation probes each fail at least one.
- Migration `0035_credential_user_issuer`; no new action, no env var, no route. A login's trail
  rows gain `for_user_issuer:`; the start and the pin take `issuer`.

### Phase 52 — A binding proven by signing in ✅ (2026-11-30, v0.1.53)

Phase 50 binds a human to the subjects they sign in with on an administrator's word. Now a human
proves a binding themselves. Signed on to the console with their own key, they sign in at the
identity provider in the same browser, and the subject the provider's ID token names is bound to
them as proven. An issuer can then require that whoever decides a call made for one of its users
has proven who they are there. That is what makes the proof a check: four-eyes excludes a human
who has proven their subject from the calls made for that subject, whatever an administrator
stated or left out, and nobody unproven decides at all.

- An issuer declared `delegation: user` may declare `signin:` (`jwtid.SignIn`). Its `client_id`,
  plus `client_secret_file` for a confidential client (read when the issuers load), name a client
  registered by hand at that provider with the redirect URI `<PAM_PUBLIC_URL>/api/signin/callback`.
  The issuer must be an https URL (http only on loopback). A server whose issuers declare
  sign-in does not start without `PAM_PUBLIC_URL`, and a reload that would leave it so is refused.
- The provider's endpoints come from `<issuer>/.well-known/openid-configuration`
  (`internal/signin`). The document is read when a sign-in starts and again at its callback, not
  at startup as planned, so that PAMvMCP's availability does not hang on the provider's. A
  document for another issuer, without usable endpoints, or without the code flow or PKCE S256
  where it lists them, is refused there (502); a public client needs S256 listed.
- `POST /api/me/subjects/prove {issuer?}` is open to any human with a user row, never the
  bootstrap key. It answers the authorization URL (code flow, PKCE S256, a nonce, scope
  `openid`). It also sets the `pamvmcp_signin` cookie on the browser that asked: `HttpOnly`,
  `SameSite=Lax`, the callback's path, `Secure` when the public address is https, ten minutes.
  The state is signed under a label of its own and kept as a hash in `signin_states`, beside the
  cookie's hash and the human; the PKCE verifier and the nonce are derived from it, stored
  nowhere.
- `GET /api/signin/callback` has no authz: the state and the cookie together are the credential.
  It spends the state, then needs the cookie, then exchanges the code. It verifies the ID token
  with the keys the front door holds for the issuer (`jwtid.Verifier.VerifyIDToken`): `iss`, `aud`
  naming the client, `azp` (required with several audiences), `exp`, `iat` and the nonce, with the
  `sub` held to a session user's rules. The binding is then made in one step
  (`store.ProveUserSubject`):
  - no binding yet: created, proven;
  - the same human's stated binding: upgraded to proven;
  - the same human's proof: renewed;
  - another human's stated binding: replaced, and the row names who lost it;
  - another human's proven binding: refused.

  Each outcome is recorded (`user.subject_proven`) or undone exactly (`RestoreUserSubject`).
- These bind nothing, say why on a plain page, and are recorded as `signin.refused` (throttled
  per address before the state is spent):
  - the link opened in another browser, or a cookie of another sign-in;
  - a state that was forged, spent or expired;
  - a refused consent, or a code the provider never issued;
  - an ID token for another client, with another nonce, from another issuer, or signed by
    another key.
- `signin: {approvers: proven}` makes four-eyes require the proof (`broker.Unproven`, shared by
  `Decide`, the minting of decision links and the link's check before the spend). A call made for
  one of the issuer's users is decided only by a human with a proven binding there. Anyone else,
  an administrator included, is refused (`403`, `reason:approver-unproven`) and gets no decision
  link. A proof that cannot be read decides nothing and spends no link.
- `GET /api/users` shows how each binding was made (`made`: `stated` or `proven`, and
  `proven_at`); `GET /api/me` shows a human the issuers they can prove at and their own bindings.
  Console: main menu 14, *Prove Sign-in*; Work with Users shows *(proven)* or *(stated)*.
- Known boundary: PAMvMCP sees subjects, not people. A person with two accounts at the provider
  can prove one and act through the other. A proof is only as good as the browser that holds the
  PAMvMCP key. A call parked with no issuer (before Phase 50) is not subject to the requirement.
- **Proof**: `jwtidtest` grows an OpenID provider (discovery, a scripted sign-in, a token endpoint
  that checks the client and PKCE and answers ID tokens), in place of `oauthtest` as planned,
  because the issuer that mints the people's session tokens must be the provider they sign in
  at. The tests:
  - storetest `subjectProof` and `signInState`;
  - `signin.TestSignInRoundTrip`, `TestIDTokenRefusals`, `TestDiscoveryRefusals`,
    `TestExchangeRefusals` and `TestSignInDeclaration`;
  - `broker.TestApproversMustBeProven`;
  - `api.TestAProofIsTheHumansOwn`: dana proves `00u7f3a9-dana` in her own browser, and four-eyes
    refuses her approval of her own call, by the queue and by the link she already held, though
    no administrator bound her. Her link opened in erin's browser, or in a browser with no
    sign-in, binds nothing. A replacement is on record, a proven binding is not taken by a later
    proof, and a second proof renews;
  - `api.TestWhatAProofIsNot`: every refused case above binds nothing and is on record, and no
    secret is;
  - `api.TestOnlyTheProvenDecide`: with `approvers: proven`, nobody unproven (the bootstrap key
    and an administrator's statement included) is sent a link or may decide; bob, once proven,
    decides; dana, proven, is refused her own;
  - `api.TestAProofTheTrailCannotRecord`: with the trail down, a creation, an upgrade and a
    replacement are each undone;
  - `api.TestALinkOutlivesAnUnreadableProof` and `main.TestSignInNeedsAPublicAddress`.

  Fifteen mutation probes each fail at least one of them.
- Migration `0036_signin` (`proven_at` on `user_subjects`; table `signin_states`). Two routes, two
  actions (`user.subject_proven`, `signin.refused`), one refusal reason (`approver-unproven`), no
  env var.

### Phase 53 — A login only its human can complete ✅ (2026-11-30, v0.1.54)

In Phase 48 an administrator starts a login and hands over a consent URL, and whoever opens that
URL connects their own upstream account to it. On a per-user target, that is the account of the
user it was started for. Now every consent completes only in the browser that started it, and a
per-user login is the act of the human it is for.

- Every login start sets a cookie on the browser that asked (`pamvmcp_login`, made as Phase 52's
  is, scoped to `/api/oauth/callback`), and the login row keeps its hash
  (`oauth_logins.browser_hash`). The callback completes a login only in that browser, so a
  consent URL passed to anyone else connects nothing (`oauth.login_failed stage:browser`). A
  login pending across the upgrade holds no browser and cannot complete; it is started again.
  - Shared logins: still started by an administrator, who now consents in their own browser.
    The console sends that browser to the consent.
  - Per-user logins: on a `user_login` target, a human starts their own with
    `POST /api/me/logins {target}`, from the console (menu 15, *Work with My Logins*), for an
    account they have proven (Phase 52). The connection is for that (issuer, subject), chosen
    among their proofs (`issuer`, `subject` when they hold several) and never typed; a statement
    is not a proof. It completes only if the account is still proven theirs when the consent
    returns (`stage:proof`).
- Retired: an administrator's start of a per-user login for someone else. `oauth/start` on a
  `user_login` target is refused (409, pointing to the human's own start), and its `user` and
  `issuer` fields are refused (400). A human ends their own login with
  `DELETE /api/me/logins/{id}`, which revokes it at the server as an administrator's delete does
  (`credential.delete … via:me`; `removeCredential` is shared); someone else's is the same 404 as
  none. `GET /api/me` lists the human's own logins.
- A per-user connection is already one person's, by `sub` and issuer (Phase 51, gap G61); the
  human's own start takes both from the account they proved.
- An agent refused for want of a connection is told where one is made: on the human's own
  console, or `POST /api/me/logins`.
- Known boundary: the consent is given at the upstream's authorization server, which PAMvMCP
  does not control. What this phase binds is the browser that completes the consent to a
  PAMvMCP human, not the upstream account to that human.
- **Proof**: `api.TestALoginOnlyItsHumanCompletes`:
  - a consent URL completed in another browser, or in one that holds another login's cookie,
    connects nothing, for a shared login and for a per-user one, and is spent;
  - the cookie's attributes;
  - an administrator's start for someone, or one that names a user, is refused;
  - a login for an account only stated, for someone else's account, by the bootstrap key, or
    on a shared target, is refused;
  - dana connects her own login, her agent's calls ride it, and `/api/me` lists it;
  - erin, the bootstrap key, and erin stated to be dana's account cannot end it; dana ends it,
    and it is revoked at the server;
  - a proof that lapses before the consent returns connects nothing.

  `TestPerUserLogin` and `TestALoginIsOnePersons` were rewritten over human starts, the login
  rig's browser keeps the cookie of each start, and storetest `oauthLogin` round-trips the
  browser's hash. Eight mutation probes each fail at least one of these.
- Migration `0037_login_browser` (the browser's hash; the starting human is `started_by`, which
  was already there). Two routes. No new action and no env var.

## What is left (after Phase 53)

The sign-in run is shipped. What the record says is open:

- ~~No code review has covered Phases 52–53~~: done, Phase 54 (G64–G68, closed).
- **Subjects, not people** (Phase 52): someone with two accounts at the provider can prove one
  and act through the other. Not planned: PAMvMCP sees what the provider says.
- **The consent binds a browser, not an account** (Phase 53): what is proven is that the human
  who started the login completed it; which upstream account they consented with is the
  upstream's business. Not planned.
- Left out, as before: what needs an estate PAMvMCP does not have (cloud discovery scanners and
  origin IDs, protection of developer tokens on endpoints, inspection of agent-to-agent
  traffic); an activity map over the chain; ephemeral logins on SQL Server.
- Still unproven against a real SQL Server: `PAM_MSSQL_TLS=verify` and `strict`
  ([MAC-MINI.md](../../agentbroker/MAC-MINI.md)).

## The review of the sign-in run: Phase 54

> Written 2026-11-30, when the maintainer answered "ok" to the review that Phase 53 left as the
> next step. Every run so far has ended with a review (Phases 12, 18, the review tagged v0.1.30,
> 44, 49 and 51), and each found something. Phases 52 and 53 add an OpenID Connect relying party,
> two unauthenticated callbacks that a browser cookie binds, and a requirement on who may decide.
> Phase N ships as `v0.1.(N+1)` and keeps migration `00(N−16)` whether or not it uses it.

### Phase 54 — Sixth review, one commit each (gaps G64–G68) ✅ (2026-11-30, v0.1.55)

- A code review of Phases 52–53 (`v0.1.52..v0.1.54`), which no audit had covered, is recorded in
  [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md). It read the 27 non-test Go files the two phases
  added or changed (about 2,060 lines), migrations `0036` and `0037`, the console's two new
  screens, and the paths a sign-in, a login and a decision take, with the configuration they
  read. The toolchain was run for real (`gosec` at every confidence). The documents were
  compared with the code by script (73 variables, 80 routes, 91 actions, the migrations, the
  tests this roadmap names). Each finding was reproduced by a throwaway probe. Four Low and one
  Hardening; no High, no Medium.
- Closed one commit each, in order:
  - G64: each start has a cookie of its own, named after its state. A second start in one
    browser replaced the first's, which was then refused as another browser's.
  - G65: a public address with a path works. The cookies are scoped under it, the console calls
    the API relative to the page, and the sign-in page leads back relatively.
  - G66: a `ca_file` is read only for an issuer PAMvMCP fetches from. An unused one beside a
    `jwks_file` stopped an upgrade from starting.
  - G67: a proof that cannot be read is said as such (`broker.ErrProofUnchecked`).
  - G68: a start made again keeps the client it registered, so a human's restarts register once
    at the upstream.
- **Proof**: `api.TestTwoStartsInOneBrowser` and `TestBehindAPathPrefix` (each over a real cookie
  jar); `web.TestConsoleCallsTheAPIRelatively`; `jwtid.TestACAOnlyWhereSomethingIsFetched`;
  `api.TestALinkOutlivesAnUnreadableProof` (the answers); `TestARestartRegistersNothing`. Each
  fails on the code before it.
- No migration (`0038` unused), no new action, no env var, no route.

## What is left (after Phase 54)

The sign-in run and its review are shipped. The next run, below, comes from a new reading of the
leaders and of the standards. What the record says is open:

- **Subjects, not people** (Phase 52): someone with two accounts at the provider can prove one
  and act through the other. Not planned: PAMvMCP sees what the provider says.
- **The consent binds a browser, not an account** (Phase 53): what is proven is that the human
  who started the login completed it; which upstream account they consented with is the
  upstream's business. Not planned.
- Left out, as before: what needs an estate PAMvMCP does not have (cloud discovery scanners and
  origin IDs, protection of developer tokens on endpoints, inspection of agent-to-agent
  traffic); an activity map over the chain; ephemeral logins on SQL Server.
- Still unproven against a real SQL Server: `PAM_MSSQL_TLS=verify` and `strict`
  ([MAC-MINI.md](../../agentbroker/MAC-MINI.md)).

## The next run: Phases 55–61

> Written 2026-11-30, when the maintainer asked for the roadmap to be planned from the latest
> features of Idira and the other Gartner leaders. The reading is
> [docs/RESEARCH-LEADERS-MCP-2026-11.md](../../agentbroker/docs/RESEARCH-LEADERS-MCP-2026-11.md), which picks up
> where the notes behind Phases 45–53 stopped.
>
> No vendor released anything for AI agents in the two days since those notes. The largest
> change is in the protocol PAMvMCP speaks. MCP 2026-07-28 makes MCP stateless (no sessions, no
> `initialize`), and a client of that revision fails against a server of an earlier one. It also
> deprecates the client registration Phase 48 relies on. So that comes first.
>
> Then four things the leaders claim and PAMvMCP lacks:
> - ending a session from outside, as Idira revokes one, by the Shared Signals standard;
> - access scoped to a task, which Idira and Delinea state and Saviynt's intent-aware
>   authorization reaches for;
> - an activity map and least privilege from the record (Idira, BeyondTrust, Saviynt);
> - credentials that exist only for the call on Kubernetes and SQL Server (Idira, Delinea).
>
> The run ends with its review, as every run has. Order is a hard constraint: 57 ends a run, a
> notion 55 redefines, and 59 maps what 58's plans add. Phase N ships as `v0.1.(N+1)` and keeps
> migration `00(N−16)` whether or not it uses it.
>
> Left out, as before: what needs an estate PAMvMCP does not have (agents on endpoints, which
> both BeyondTrust and Palo Alto's Koi address; discovery across cloud and SaaS agent platforms;
> inspection of LLM and agent-to-agent traffic). Also left out: Enterprise-Managed Authorization
> for upstream logins, which needs the user's identity assertion that PAMvMCP does not hold.

| What prompted it | Where it comes from | Phase |
|---|---|---|
| A client of MCP 2026-07-28 sends no `initialize` and no session, and fails against PAMvMCP | MCP 2026-07-28 (changelog, Streamable HTTP, versioning) | 55 |
| Dynamic Client Registration is deprecated; a client must check `iss` (RFC 9207) and keep credentials to the server that issued them | MCP 2026-07-28 (authorization, client registration) | 56 |
| A session revoked from outside, at once, when something is wrong | Idira (2026-11-19); OpenID SSF, CAEP and RISC (Final, 2025) | 57 |
| Access scoped to the task and gone when it ends; actions judged against what was meant | Idira, Delinea; Saviynt IARA (2026-06-15) | 58 |
| What each agent actually uses, and the least privilege that would do | Idira's activity map; BeyondTrust NHI Governance; Saviynt posture | 59 |
| No standing credential for Kubernetes or SQL Server | Idira (zero standing privilege for databases, SQL Server included); Delinea (ephemeral credentials for databases and Kubernetes) | 60 |
| Every run ends with a review | Phases 12, 18, 44, 49, 51, 54 | 61 |

### Phase 55 — The front door speaks MCP 2026-07-28 ✅ (2026-11-30, v0.1.56)

PAMvMCP's front door was a server of the 2025 revisions: `initialize` opened a session, every
later request presented its `Mcp-Session-Id`, and a run was a session. A client of 2026-07-28
sends neither, and failed. The front door is now **dual-era**, as the revision allows, and so
are `/admin/mcp` and the gateway's client:
- A request whose `params._meta` names 2026-07-28 (or a version PAMvMCP does not know), or whose
  `MCP-Protocol-Version` header names it, is served on its own, by the rules of that revision
  (`api/mcp_modern.go` over `mcp/modern.go`).
- An `initialize`, a batch, and a request whose `_meta` names an earlier revision keep the
  session rules, unchanged. 2025-11-25 joins the revisions `initialize` negotiates.

What was built:
- **Modern requests.** `_meta` must carry the version and the client's capabilities (400,
  `-32602`). The version must be this revision (400 `UnsupportedProtocolVersionError`, `-32022`,
  listing every version spoken). The headers that mirror the body must equal it once decoded:
  `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` for `tools/call` (400 `HeaderMismatch`,
  `-32020`). So must every `Mcp-Param-{Name}` header the called tool's schema asks for through
  `x-mcp-header`, checked only for a tool the caller is shown.
  - A method the revision does not have (`ping`, `notifications/initialized`, anything unknown)
    is a 404 with `-32601`. A notification in the revision's form is accepted (202).
  - `Mcp-Session-Id` is ignored. A request is refused before anything is dispatched, chained or
    counted, and scoped tokens are held to their scopes as before (`server/discover` needs none).
- **Discovery.** `server/discover` answers the versions, the capabilities, the instructions and
  the caching hints. Every result carries `resultType: "complete"` and the server's identity in
  `_meta.io.modelcontextprotocol/serverInfo`. `tools/list` is `cacheScope: private`,
  `ttlMs: 0`: it depends on the caller's grants.
- **Origin.** Every request to `/mcp` and `/admin/mcp`, in either era, passes the `Origin` check
  before authentication. None (an agent) or one listed in the new `PAM_MCP_ALLOWED_ORIGINS`
  passes; any other is a 403.
- **A run without a session.** A modern request's run is keyed by the credential it was made
  with, and named by a MAC under the session key (`run.` + 22 characters), so every replica
  names it alike:
  - a token: its issuer and `jti`, or else a digest of the token (`Identity.Token`), so the run
    lasts as long as the token;
  - a delegated bearer: its delegation;
  - a static key: the key and the declared `clientInfo`, kept in `modern_runs` (migration `0039`)
    and cut after 30 minutes without a call; the minute ticker forgets idle ones.

  A call whose run cannot be named is not made. Rows keep their `session_id` column, filled with
  the run. `GET /api/runs` (and the assistant's `list_runs`) says each run's `era`.
- **The gateway.** An upstream not yet known is asked `server/discover` in the modern revision.
  By the revision's rule, the client falls back to `initialize` when the answer is a 400 whose
  body is no modern error, or a JSON-RPC error outside the modern range. A modern error is the
  upstream refusing what was sent: no fallback.
  - The answer is remembered per upstream endpoint (its URL without the query), not per origin:
    two servers at two paths behind one host may be of two eras. An upstream that changes era is
    followed: a remembered modern one is spoken to at once, and its first answer confirms it or
    sends the client back to `initialize` (a refused request was not run, so it is sent again).
  - Modern requests carry the gateway's `_meta` and the mirrored headers, `Mcp-Param-*`
    included, from the schemas of the listing just read. A tool whose annotations break the
    revision's rules is left out of a modern upstream's list. A result asking for input is an
    error, and so is one of an unknown kind.
  - Lists are read page by page (64 at most), in both eras. Pinning and drift work unchanged.
- **Proof**:
  - `api.TestModernFrontDoor`: a client that never sends `initialize` discovers, lists its
    tools, makes an allowed call, has one parked, collects it with `collect_result`, and
    withdraws another. It is one run in the record and in `GET /api/runs` (`era: modern`).
    Another client on the same key is another run, and an idle run ends. The same agent's
    legacy session works as before, as a run of its own.
  - `TestModernRefusals`: header and body that disagree, missing headers, an unsupported
    version, missing capabilities, removed methods and an `Origin` from elsewhere (both eras,
    both doors) are refused, and nothing is chained.
  - `TestModernRunPerToken` (one run per token, whatever the client, alike on another replica)
    and `TestModernRunPerDelegation`.
  - `TestModernGateway`: an upstream that speaks only 2026-07-28 and one that speaks only
    2025-11-25 are both fronted, to clients of both eras. The `Region` header is required at the
    door and mirrored on to the upstream, and drift is refused.
  - `TestModernScopes`, `TestModernAdminSurface`, `TestModernEdges`.
  - `mcp.TestClientEras`, `TestClientEraChanges`, `TestClientErasPerEndpoint`,
    `TestClientModernRefusals`, `TestClientPages`, `TestClientDropsBadAnnotations`,
    `TestModernWire`; storetest `modernRun`.

  Thirty-eight mutation probes each fail at least one of these.
- Migration `0039_modern_runs`. One env var (`PAM_MCP_ALLOWED_ORIGINS`). No new action, no route.

### Phase 56 — An OAuth client by the rules of 2026-07-28 ✅ (2026-11-30, v0.1.57)

Phase 48 registered PAMvMCP at an upstream's authorization server by Dynamic Client
Registration, which 2026-07-28 deprecates. Phase 52 and Phase 48 also redeemed a code without
checking which server answered, which the revision makes a MUST (RFC 9207). Both now follow the
revision's client rules.

- **The client, in the revision's order** (`beginLogin`):
  1. a client named by hand;
  2. the client a start made again keeps, at the same server only;
  3. PAMvMCP's Client ID Metadata Document, where the server says
     `client_id_metadata_document_supported` and takes `private_key_jwt` with ES256;
  4. dynamic registration, with `application_type: web`.

  The start's answer and `oauth.login_started` say which: `registration`, `registered:manual`,
  `kept`, `metadata` or `dcr`. `{"registration": "dcr"}` asks for registration (a server that
  cannot reach PAMvMCP's public address), and `{"registration": "metadata"}` insists on the
  document (409 where it is impossible).
- **Client ID Metadata Documents** (`internal/clientkey`, `api/client_key.go`).
  - PAMvMCP publishes `<PAM_PUBLIC_URL>/oauth/client.json`: `client_id` equal to that URL,
    `client_name`, the login callback as its one redirect URI, the grant types,
    `token_endpoint_auth_method: private_key_jwt` and a `jwks_uri` at `/oauth/jwks.json`.
  - Every token and revocation request carries an assertion PAMvMCP signs for that server alone
    (RFC 10070, published in November 2026): `aud` the issuer as a lone string, typed
    `client-authentication+jwt`, one minute, a fresh `jti`. A login made this way holds no
    client secret at all.
  - The ES256 key is key material under custody, made on first use. The setting
    `oauth_client_keys` names the keys in force. `POST /api/oauth/client-key/rotate` (an
    administrator's) makes a new one sign and keeps the one before it published beside it
    (`oauth.client_key_rotated`).
- **`iss` (RFC 9207)** (`issAccepted`). A login records its server's issuer from the validated
  metadata (`credentials.auth_issuer`), and a login or sign-in records whether the server
  promised to name it (`iss_required`). Each callback applies the revision's table right after
  spending the state, before the browser check, the `error` or the code:
  - a present `iss` is compared byte for byte, with no normalization;
  - a missing one is refused where it was promised;
  - on a refusal nothing else in the response is read (`oauth.login_failed stage:issuer`,
    `signin.refused reason:"issuer: …"`).

  A login pending across the upgrade has no issuer and completes nothing.
- **Credentials bound to their server.** Gap G68's kept client is held to the issuer as well as
  the token endpoint: a resource that moves to another authorization server, even one sharing a
  host and endpoints, gets a new client.
- **Scope challenges and the step-up** (`api/scope_challenge.go`).
  - An upstream's 403 `insufficient_scope` (`mcp.ScopeError` at the gateway; a 403's challenge
    read by `http_call` and never shown) is recorded on the login (`scope_challenge`) and in
    `oauth.scope_challenged`, which is alerted and an OCSF finding.
  - The agent is told who must connect again.
  - The next start of that login is a step-up. It asks for the union of what the login had and
    what it lacked, and replaces the old login, revoked at its server
    (`credential.delete … via:step-up`; `step_up_of:` on the start).
- **Proof**:
  - `api.TestLoginByMetadataDocument`, `TestClientKeyRotation` (the key that signs is the new
    one) and `TestLoginFallsBackToRegistration` (including a server that takes documents only
    from public clients).
  - `TestLoginMixUpRefused`: another issuer, a trailing slash or none where promised connects
    nothing and redeems no code; a mixed-up refusal is not shown.
  - `TestIssAccepted`, `TestSignInMixUpRefused`, and `TestAClientIsNeverPresentedToAnotherServer`
    (two issuers sharing a token endpoint).
  - `TestScopeStepUp` and `TestScopeChallengeOnAnHTTPTarget`.
  - `clientkey.TestKeyAndAssertion`, `mcp.TestInsufficientScope`, and storetest `oauthClient`.
  - `oauthtest` now fetches and checks the document and verifies the assertion;
    `jwtidtest.NameIssuerInResponses`; `mcptest.ChallengeScope`.

  Twenty-five mutation probes each fail at least one of them.
- Migration `0040_oauth_client`. Three routes (the two public documents and the rotation), two
  actions, no env var.

### Phase 57 — Ending a session from outside ✅ (2026-11-30, v0.1.58)

Idira revokes a session when its sensors see something wrong, and the OpenID Shared Signals
Framework is the standard way an identity provider tells others that a session or an account has
ended. PAMvMCP could stop everything (the kill switch), an agent or a target, but not one run, and
it heard nothing from the identity provider. It now does both.

- **A stop for one run** (`api/run_stop.go`). `POST /api/runs/{run}/stop {reason}`, for approvers
  and administrators, as the other stops:
  - the run's calls are refused first thing, after the kill switch (`denied: run stopped: …`,
    chained `stopped`, no agent's risk);
  - its parked calls are withdrawn;
  - what it was owed collects nothing, and the resume tokens are left unspent;
  - the delegations its `delegate` calls minted are revoked, with everything below them.

  A state that cannot be read refuses the call, and a stop the trail cannot record is taken back
  (503). A modern run is its credential's: a token's run stays stopped as long as the token
  lives, a static key's until it idles out; another client name is another run. `GET /api/runs`
  lists each stop (`run.stopped`, alerted).
- **A Shared Signals receiver** (`api/signals.go`, `jwtid/set.go`). An issuer declares
  `signals:` (optionally its `audience`) and pushes SETs to `<PAM_PUBLIC_URL>/api/signals`. Each
  is checked:
  - verified by that issuer's keys;
  - typed `secevent+jwt`;
  - held to the audience;
  - issued within 24 hours;
  - spent once by its `jti`. A retry is 202 and changes nothing.

  Refusals are 400 with the RFC 8935 codes, and are recorded, throttled (`signal.refused`).
  Subjects are `iss_sub` at that issuer, or `opaque`. What each event does:
  - CAEP `session-revoked` and `credential-change` refuse the subject's tokens issued before the
    event (the person behind sessions, or an agent's workload), withdraw their parked calls and
    revoke their delegations;
  - RISC `account-disabled` refuses the subject until `account-enabled`, and `account-purged`
    for good; both suspend an agent.

  `agentid` reads the state on every token it verifies, so every run an earlier token carried
  stops at its next request. A SET is never accepted as an access token. Each SET acted on is
  `signal.received`, alerted when it did something.
- **Proof**:
  - `api.TestRunStop`, `TestModernRunStop`, `TestRunStopFailsClosed` and `TestRunStopStillParked`.
  - `TestSharedSignals`, which `jwtidtest` drives as a transmitter (`SET`, `SignalAbout`):
    - forged, misaddressed, stale, mistyped or wrongly sent SETs, and one from a silent issuer
      or a stranger, change nothing;
    - a SET is refused as an access token;
    - a revoked session stops dana's runs on two copilots and her parked call, and no one
      else's, and a later token works;
    - a replay is recorded once;
    - disabled, enabled, purged;
    - a disabled workload suspends its agent.
  - `jwtid.TestSET`; storetest `runStop` and `signals`.

  Twenty-three mutation probes each fail at least one of them.
- Migration `0041_run_stop_signals` (stopped runs, subject signals, spent SET jtis). Two routes,
  three actions, no env var.
- Planned and not done here: whether Okta or Entra actually transmit these events when an agent
  is deactivated is for a deployment to check; the receiver follows the standard.

### Phase 58 — Approve the plan, not each call ✅ (2026-12-01, v0.1.59)

Every parked call is decided alone, so a task of ten changes is ten approvals, and approval
fatigue is how a human ends up approving what they did not read. Idira and Delinea scope access
to a task and end it with the task. Saviynt judges actions against what was meant, without saying
how that is known. PAMvMCP makes it explicit: the agent states the plan, a human approves it once,
and the plan's calls run.

- **The plan** (`broker/plan.go`, `api/tool_plan.go`). `request_plan {purpose, minutes, steps:
  [{tool, args}]}` is a native tool, the fifteenth: at most 20 steps, a window of at most 120
  minutes. It goes through `ProcessCall` like any call, so a rule names it (none: denied), and
  then each step is judged as its call would be, at once:
  - a reserved tool, a plan, an unknown tool, a tool outside a delegated subset, or arguments the
    tool's schema or its own checks refuse, refuse the whole plan;
  - so does a step policy denies;
  - a step policy allows needs nothing (a plan of only those keeps nothing, and answers that each
    call may be made as it is).

  The steps that need a human are parked as **one** approval. Its approver groups are those every
  such step's rule accepts, and those of the plan's own rule if it asks for a human too; with none
  in common the plan is refused ("two plans"). The wait is the shortest any of those rules allows.
  Four-eyes, decision links, the card and the queue are a call's. The queue's `plan`, the card and
  the link's page show every step in full, and say which of them this approval covers.
- **Running it.** Approved, the plan opens for its minutes (`ActivatePlan`). A call that policy
  sends to a human spends a step instead of parking, once (`SpendPlanStep`, one statement with
  `SKIP LOCKED`), when:
  - it is made by the same agent, in the same run;
  - its tool, the digest of its canonical arguments, its rule, and that rule's approver groups
    equal an unspent step that needed a human;
  - it falls inside the window.

  It then runs under the approver's name. Every row names the step (`plan:"<plan>#<n>"`, chain and
  trail) beside `approver:`. Anything else is judged by policy as always: a plan never widens what
  policy allows, and a rule changed since to name other approvers is a new question for a human.
- **Ending it.** A plan ends:
  - with its window;
  - when its run is stopped (Phase 57), because every call of the run is refused first;
  - when its agent hands `withdraw_call` the plan's resume token. While the plan waits, that
    withdraws it as any call. Once approved, before or after `collect_result`, it closes the
    window (`broker.plan.ended`, on the chain and the trail). The plan keeps the token's digest
    for this; another agent's call with the token ends nothing.
- **Policy is asked again when an approved call runs** (the AuthZEN approval profile's rule;
  `Broker.refusedNow`). After the human's decision is chained and before the call runs, policy
  is evaluated again. A rule now denying the call, or now wanting approvers the decider is not
  one of, wins over the approval: the call is `denied`, recorded after `approval.granted`, and
  collected as such. A plan is judged again whole.

  The agent is judged as the registry now describes it. The decision-time revalidator refreshes
  what the parked row does not keep: kind, environment, purpose, how the agent authenticates
  (`KindOf`, as the rehearsal reads it), and a delegated bearer's tools. An agent moved to
  quarantine while its call waited is judged as quarantined.
- **The agent's purpose reaches policy and the approver.** The purpose an administrator
  registered for the agent (Phase 19) is `caller.purpose`, in rules and in the rehearsal. The
  queue (`agent_purpose`), the card and the link's page show it beside every call. A plan's own
  purpose is shown quoted and labelled as the agent's words (the Agentic Top 10's ASI09,
  human-trust exploitation).
- **Proof**:
  - `api.TestPlanApprovedOnce`:
    - a plan of four restarts and an inventory is shown whole and approved once;
    - its four restarts then run, each once, with every row naming its step;
    - a spent step, an argument changed, another run and another agent each wait for a human;
    - the host ran exactly the four.
  - `TestPlanRefusedAtRequest` (ten refusals, none parked or kept; a plan nobody need approve;
    a policy without a plan rule).
  - `TestPlanFourEyes` (the owner may not approve); `TestPlanForAUser` (nor the person it is made
    for; the card shows the plan; and the identity kind, asked again at the approval, is still a
    token's).
  - `TestApprovalAsksPolicyAgain`:
    - a freeze and a rule naming other approvers each win over an approval;
    - an agent moved to quarantine is judged as such;
    - a plan with a step now denied never opens;
    - a step whose rule names other approvers since waits for a human.
  - `TestPlanEnds` (withdrawn while it waits; ended by its token, by its agent only, before and
    after collection; its window; its run stopped).
  - `policy.TestCallerPurpose`; storetest `plans` (each step once, by its subject in its run,
    under its rule and approvers, inside its window; racing calls; ending; the sweep).

  Twenty-one mutation probes each fail at least one of them.
- Migration `0042_plans` (plans with their token's digest, and their steps). One native tool, one
  action (`broker.plan.ended`), one row field (`plan:`), no env var. `request_plan` is not a
  reserved name: it is answered by the broker, under a rule.

### Phase 59 — What each agent uses, and the least that would do ✅ (2026-12-01, v0.1.60)

Idira maps agent activity over ninety days; BeyondTrust and Saviynt govern towards least privilege
and surface over-privileged access. PAMvMCP records every call and reviews unused grants, but
nobody could see at a glance what an agent actually touches, nor what it holds and never uses.

- **The activity map** (`internal/activity`, `api/activity.go`). `GET /api/activity?since=&until=`
  (`read_audit`; the review period by default, at most 366 days) is computed from the chain on
  every read.
  - Each call is counted once, by the last outcome its rows give it, per person behind its
    session, target, tool, rule and outcome, with `approved`, `plan_steps` and the last use.
  - Every live agent is listed, idle ones included, with `may_call` (what policy could ever
    allow it), `unused_tools`, and a **privilege class** from what it can reach:
    - `highest`: commands, restarts, delegation, asking for grants;
    - `high`: a bounded tool on a granted target;
    - `undetermined`: an upstream tool;
    - `low`: the inventory.

  There is a console screen (menu 16) and an admin MCP tool (`pam___activity`).
- **Least privilege, proposed.** `GET /api/activity/policy` writes the narrowest policy that
  would have allowed what the period recorded, and rehearses it on the same record. It is the
  live policy, in order:
  - deny rules kept;
  - each rule that let calls run narrowed, tool by tool, to the agents and targets it served,
    with a refusal after it of what it matched beyond them;
  - each rule that let nothing run refused.

  It never allows what the policy in force would not, and is never applied by PAMvMCP. The
  access review gains `rule_unmatched` and `tool_unused`, fixed in the file (revoke is 409).
- **Signals and lifecycle** (from the second reading of 2026-11-30):
  - an agent's first call of a tool on a target, past a seven-day learning period, is
    `agent.first_use`, a risk signal (weight 2) and an OCSF finding (Saviynt's drift; ATLAS
    M0038). What each agent ever used is kept in `agent_usage`;
  - idle agents as Entra's lifecycle has them: `agent.idle` past
    `PAM_AGENT_IDLE_NOTICE_DAYS` (60), disabled past `PAM_AGENT_IDLE_DISABLE_DAYS` (off; 90 is
    usual). Each stretch is acted on once across replicas, never against a human's enable;
  - the credentials that served each upstream call, named on `upstream.call` (`credentials:`);
  - Sigma detection rules for the OCSF stream in `deploy/detections/`, held to the audit
    vocabulary by `repodocs.TestDetectionRules`, as Delinea ships rules for Sentinel.

  Not done: several owners per agent, a read-only admin MCP under the human's role, and other
  items of that reading, which belong to later phases.
- **Proof**:
  - `api.TestActivityMap`: the map counts exactly what the chain holds, by target, tool, rule and
    outcome; privilege by reach; `pam___activity`.
  - `TestLeastPolicy`: rehearsed on its own record nothing changes; what was never asked is
    denied; the policy in force is untouched.
  - `TestUsageFindings`, `TestFirstUse`, `TestIdleAgents` (four sweepers reading together act
    once), `TestUpstreamGateway`.
  - `activity.TestBuild` and `activity.TestPropose`: a grid of calls, none allowed beyond the
    policy in force, the recorded ones as they were.
  - storetest `activity` and `usage`.

  Seventeen mutation probes each fail at least one of them.
- Migration `0043_activity` (an index on the chain by time, and `agent_usage`).

### Phase 60 — No standing credential for Kubernetes or SQL Server ✅ (2026-12-01, v0.1.61)

Phase 35 mints a database role per call on PostgreSQL, and Phase 34 an SSH certificate per call.
Kubernetes still used a vaulted, long-lived service-account token, and SQL Server a vaulted
login. Idira states zero standing privilege for databases, SQL Server included, and Delinea
ephemeral credentials for databases and Kubernetes.

- **Kubernetes** (`k8s/tokenrequest.go`, `api/tool_k8s.go`). A credential kind
  `k8s_token_request`: the vault holds the token of a minting service account (`username`) whose
  only right is to create tokens for the service account the calls run as (`template`,
  `namespace/name`, which the tools' `username` argument names). Per call:
  - PAMvMCP asks the API server's TokenRequest for that account's token, for ten minutes, the
    API's minimum;
  - it records the token (`k8s.token_issued`, with the `jti` the cluster's audit log keys on)
    before it is used, and a token the trail cannot record is not presented;
  - the call runs on it; it is scrubbed from what comes back and stored nowhere.

  The minting token never reaches a call. `deploy/k8s/target-rbac.example.yaml` gains the
  minter's Role (`create` on `serviceaccounts/token` for one account).
- **SQL Server** (`mssqlexec/ephemeral.go`, `api/tool_db.go`, `api/pending_drops.go`).
  `ephemeral_role` on an `mssql` target, as Phase 35 on PostgreSQL: an administrative login
  mints, per call, a login and a user with a random password in the credential's template role,
  the statement runs as it, and both are dropped. `read_only` on a minted login runs with its own
  rights, without `EXECUTE AS`.

  SQL Server logins never expire, so each is recorded as a pending drop **before** it is made
  and forgotten once dropped. A drop that fails is recorded (`db.role_drop_failed`) and alerted,
  and a sweep drops what is left (a failed drop, a call that never came back) every five minutes,
  one replica at a time, until it is gone (`db.login_dropped`).
- **Proof**:
  - Kubernetes, against the in-process API server, which now mints (`k8stest.AllowMinting`,
    `SetNow`): `api.TestKubernetesTokenPerCall` (the minting token only mints and reads
    nothing; each call runs on its own ten-minute token, recorded with its call, scrubbed from a
    log that echoes it, refused after its life) and `TestKubernetesTokenUnrecordedNotUsed`.
  - SQL Server, in `mssqltest`, which now keeps logins: `TestMSSQLLoginPerCall` (created in the
    template and nothing else, used, dropped; it cannot log in afterwards) and
    `TestMSSQLLoginDropRetried` (a failed drop recorded and swept; a crashed call's login left
    alone while it may run, then swept once by two racing replicas). In CI's `mssql` job,
    `mssqlexec.TestMSSQLLiveEphemeral` against a real SQL Server: the minted login reads what its
    template reads, cannot write, and cannot log in once dropped.
  - Storetest `pendingDrops`.

  Fourteen mutation probes each fail at least one of them.
- Migration `0044_pending_drops`. A live cluster check is in [MAC-MINI.md](../../agentbroker/MAC-MINI.md) §4; CI
  has no cluster.

### Phase 61 — Seventh review, one commit each (gaps G69–G73) ✅ (2026-12-01, v0.1.62)

- A code review of Phases 55–60 (`v0.1.55..v0.1.61`) by the method of Phases 49, 51 and 54,
  recorded in [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md):
  - it read the 86 non-test sources the phases added or changed (about 6,700 lines), migrations
    `0039` to `0044`, and the paths a call, a decision, a poll and a sweep take;
  - it ran the toolchain for real;
  - it compared the documents with the code by script: 76 variables, 82 routes, 102 actions,
    six migrations, and the 53 tests the roadmap names;
  - each finding was reproduced by a probe; four Low and one Hardening.
- Closed one commit each:
  - G69: a poll renews the run it is made in, so a modern client's plan is not stranded while it
    waits for its approver.
  - G70: a half-made SQL Server login keeps its record until it is dropped.
  - G71: a call is held to the tool it was asked against. A parked call and a plan's step keep
    their tool's version (an upstream tool's pin), and a re-pin inherits no approval (migration
    `0045_tool_version`).
  - G72: a left-behind login the sweep cannot drop is said again, at the third attempt.
  - G73 (found replaying the incidents): a collection's row names its call's digest, not that of
    no arguments.
- **The 2026 incidents replayed** as end-to-end probes:
  - a delayed rug pull;
  - a poisoned result that tells the agent to read an SSH key, against which the shipped deny
    lists gain a section refusing credential harvesting (ATLAS AML.T0083, AML.T0098);
  - an approval bound to its contents (G71, G73);
  - a kill that cascades through delegations, and a child held to its subset, both proven
    before.

  A static agent key replayed from elsewhere is still accepted until the agent is stopped:
  Phase 65's to close, recorded as an open gap.
- **The threat model remapped** to the OWASP LLM Top 10 for 2026, with tables for the Agentic
  Top 10 and the MCP Top 10, and MITRE ATLAS's agent techniques and mitigations (v2026.11).
- **Proof**:
  - `api.TestPlanSurvivesWaitingInAModernRun`, `TestMSSQLLoginHalfMadeIsRecorded`,
    `TestApprovalHeldToItsTool`, `TestMSSQLLoginTheSweepCannotDropIsSaid`,
    `TestIncidentApprovalBoundToItsArguments`, each failing on the code before;
  - `TestIncidentDelayedRugPull` and `TestIncidentPoisonedResult`;
  - storetest `parkedCalls` and `plans` for the tool version.
- Migration `0045_tool_version`. No new action, route or variable.

## The research run: Phases 62–69

> Written 2026-11-30, after the deep reading the maintainer asked for ("check the new features of
> idira and gartner leaders on pam and deep research of all new features for mcp and ai agents
> and implement in this project"). The reading is
> [docs/RESEARCH-GATEWAYS-STANDARDS-2026-11.md](../../agentbroker/docs/RESEARCH-GATEWAYS-STANDARDS-2026-11.md); its
> ranked plan is followed here, after the run already planned (58–61), which it confirmed and
> amended.
>
> Every Leader and identity provider now ships a per-call MCP gateway. What none documents is
> what PAMvMCP is built on: pinned upstream tools refused on drift, an offline-verifiable record,
> and native privileged tools with per-call credentials. The run keeps those ahead, and closes
> what the reading found:
> - tokens read too loosely: `typ` never checked, `act` read in part;
> - fetches an upstream can point inward;
> - no policy across calls;
> - credentials that are bearers;
> - hosts that cannot wait on an approval natively;
> - approvals that do not reach a phone;
> - no external policy decision point.
>
> Phase N ships as `v0.1.(N+1)` and keeps migration `00(N−16)` whether or not it uses it. Order
> is a hard constraint: 64 builds on 63's typed tokens, and 66's tasks carry what 58 parks.
>
> Declined, with the reasons in the note:
> - an A2A front door: free-text tasks would put a parser inside authorization;
> - registries, server cards and tool annotations as trust inputs: they describe, pinning
>   constrains.
>
> Waiting on others: Enterprise-Managed Authorization in the client role, which needs an IdP
> refresh token at sign-in; and Microsoft's claim names for Entra agent user accounts (still
> undocumented when Phase 62 shipped, 2026-12-01).

| What prompted it | Where it comes from | Phase |
|---|---|---|
| `typ` decoded and never checked; `act` read as `act.sub` alone; SPIFFE bundles refused | RFC 8725, the OAuth actor profile, SPIFFE's `use` rule, Okta and Ping agent tokens | 62 |
| An upstream's metadata can point PAMvMCP's server-side fetches at internal addresses | MCP 2026-07-28 security best practices (SSRF) | 63 |
| Separation of duties, monitor-only rules and taint across calls | Saviynt Zuma for Apps, ATLAS M0030, Prisma AIRS budgets | 64 |
| Agent keys and tokens are bearers, replayed from harvested configs | CoSAI MCP v2.0 Level 3, WIMSE AIMS, 2026 incidents | 65 |
| A host cannot wait on an approval natively | MCP Tasks (SEP-2663), URL elicitation | 66 |
| Approvers are not reached on their phones | CIBA in Okta/Auth0 and Ping | 67 |
| Some deployments decide authorization in one engine for everything | OpenID AuthZEN 1.0 (Final), its MCP binding | 68 |
| Every run ends with a review | Phases 12, 18, 44, 49, 51, 54, 61 | 69 |

### Phase 62 — Tokens read exactly ✅ (2026-12-01, v0.1.63)

- **Typed tokens.** A bearer at the front door is untyped, `JWT`, `JOSE` or `at+jwt`, compared
  without case and with `application/` optional (`jwtid.bearerType`). Every other type is
  refused whatever its signature, by an allow-list: a SET, a workload identity token or proof
  (`wit+jwt`, `wpt+jwt`), a transaction token (`txntoken+jwt`), an ID-JAG
  (`oauth-id-jag+jwt`), a client assertion (`client-authentication+jwt`), a logout token, a
  DPoP proof, and a type nobody has registered yet. A token whose header carries `crit` is
  refused in every role (RFC 7515 §4.1.11). ID tokens and SETs are otherwise judged as before.
- **Actors read whole** (`jwtid/actors.go`, the OAuth actor profile):
  - under an issuer declared `delegation: user`, where the token names its actor's issuer
    (`act.iss`) and that is not the token's own, the agent is bound by issuer, actor issuer
    and client together: `identity.actor_issuer` on `POST /api/agents`, `agent_keys.actor_issuer`
    and the binding index over three columns. The two bindings never answer for each other;
  - a subject that spells the client is nobody only in one namespace: at another issuer it is
    a person;
  - Shared Signals are read, and acted on, at the issuer the agent is a subject of;
  - the actors nested inside (at most eight in all, 1024 bytes rendered, or the token is
    refused) are `Identity.Actors`, written as `actors:` after `user:` on every chain row and
    every trail row under the agent, kept by a parked call and handed down a delegation. Never
    a decision: policy has no `caller.actors`, `sub_profile` is a label, `may_act` is not read;
  - **a behaviour change**: a token of an issuer *not* declared `delegation: user` that names
    an actor is refused. Its subject would not be who presents it.
- **SPIFFE bundles** (`jwtid/spiffe.go`): an issuer declared `spiffe: {trust_domain}` reads its
  keys from the trust domain's bundle, a URL or a file. Only `jwt-svid` keys with a key id are
  taken; `spiffe_refresh_hint` is honoured between one and five minutes. Its tokens are
  JWT-SVIDs: RS256 or ES256, a named key, a `sub` that is a SPIFFE ID of that domain; one with
  no `iss` is matched by its subject's trust domain, at the front door only. Not with
  `delegation: user`; one issuer per trust domain; an agent is bound to a SPIFFE ID of the
  domain or refused. A `jwt-svid` key verifies nothing for an issuer not declared `spiffe:`.
- **Gap G74**, found reading the key loader for the bundles and closed before the phase: keys
  from a URL are fetched again once five minutes old, so a key its issuer withdrew stops
  verifying ([SECURITY-GAPS](../../agentbroker/docs/SECURITY-GAPS.md)).
- **Entra agent users: not built, still waiting.** Microsoft's page on agent identities (read
  again 2026-12-01, last updated 2026-11-17) names no claim that tells an agent's own user
  account from a person's. Until it does, such an account under a `delegation: user` issuer is
  a `caller.user` like any other `sub`; an operator who has them should bind those subjects to
  no human and name them in policy. It stays under "waiting on others" above.
- **Proof**:
  - `jwtid.TestOnlyAccessTokensAreBearers`, `TestCritIsRefused`, `TestActorsReadWhole` (tokens
    shaped as two vendors' agent tokens bind by actor), `TestSPIFFEBundle`,
    `TestSPIFFEBundleRefresh`, `TestSPIFFEInTheIssuersFile`;
  - `agentid.TestDelegationChainKeepsItsActors`;
  - `api.TestOnlyAnAccessTokenOpensTheFrontDoor` (every refused type, signed by a trusted key,
    is a 401 in both eras), `TestAgentBoundByItsActorIssuer`, `TestEarlierActorsOnEveryRow`,
    `TestJWTSVIDFromABundle` (a JWT-SVID runs a command on a host),
    `TestSignalAboutAnAgentAtItsActorIssuer`;
  - storetest `agentBinding` and `actors`, on both stores;
  - forty-one mutation probes, each failing a named test.
- Migration `0046_actors`.

### Phase 63 — Fetches that cannot be turned inward ✅ (2026-12-01, v0.1.64)

- **SSRF.** New package `internal/netguard`. Every URL PAMvMCP fetches because an upstream or
  its authorization server named it (the resource metadata, the server metadata, the
  registration, token and revocation endpoints) is resolved first. Then:
  - an address that is not public is refused before any connection: loopback, RFC 1918,
    link-local (the cloud metadata range), unique-local, shared (RFC 6598), unspecified,
    multicast and reserved ranges, and an IPv4 address written as IPv6 (mapped, NAT64, 6to4);
  - a name with one such answer among several is refused whole;
  - unless the operator vouched for it: a host in `PAM_OAUTH_PRIVATE_HOSTS`, the target's own
    host, or an address on the target's own private network (the same RFC 1918 block, the same
    unique-local /48, loopback with loopback; never link-local or reserved);
  - the connection is made to the address checked, by a transport that lives for one request.
- The endpoints a server names for later are asked about when the login starts, and checked
  again, pinned, at every exchange, refresh and revocation. A start that is refused is a `502`
  naming the host, what it resolved to and how to allow it.
- **No server-named JWKS exists to guard**: PAMvMCP fetches key sets only from an issuer's
  `jwks_url`, which the operator configures. That URL, a target's own and an `oauth_client`'s
  `token_url` are the operator's and are not held to the guard. Through an egress proxy an
  address is checked and not pinned; both are stated in the manual.
- **The rest of the 2026 checklist:**
  - consent URLs are https only (http on a loopback host), whatever `PAM_UPSTREAM_ALLOW_HTTP`
    permits for PAMvMCP's own fetches;
  - a scope that grows on a step-up is recorded as such: `scope_had:` and `scope_added:` on
    the start, and what the consent granted beyond the old login on the completion;
  - `oauth_client` upstreams may authenticate with `private_key_jwt`, by the key of Phase 56,
    instead of a secret (`auth`, `issuer`; `credentials.client_auth`), and the vault then holds
    no client secret for them.
- **Two behaviour changes**, both in the changelog: an authorization server on another private
  network than its target needs listing, and a plaintext consent URL is refused.
- **Proof**:
  - `netguard.TestClass`, `TestCheck`, `TestNormalizeHost`, `TestNothingIsSentWhenRefused`,
    `TestTheConnectionIsPinned`;
  - `oauthcc.TestNamedEndpointsAreGuarded`, `TestTokenAsAKeyedClient`;
    `oauthlogin.TestConsentGoesToHTTPSOnly`; `config.TestOAuthPrivateHosts`;
  - `api.TestServerNamedFetchesStayOutside` (metadata naming 127.0.0.1, a link-local address,
    a private one, or a name that resolves to one, is refused before anything is dialed; a
    listed host passes), `TestOAuthClientWithAKeyHoldsNoSecret` (mints with an assertion and
    holds no secret), `TestScopeStepUp`;
  - forty-two mutation probes, each failing a named test.
- Migration `0047_client_auth`.

### Phase 64 — Policy across calls ✅ (2026-12-01, v0.1.65)

Four things a rule can say about more than one call. Each narrows; none widens.

- **Separation of duties.** `after: {tool, same: run|user, within_minutes}` on a `deny` or
  `require_approval` rule: the rule matches only when a call of that tool was committed to run
  in the same run, or for the same person, within the window (at most thirty days). "The same
  person" is the human behind the session, in any run and through any agent; for an agent on
  its own, the agent. The broker reads the chain's `requested` rows; a call that was refused
  counts for nothing; a record that cannot be read denies the call under that rule. Refused on
  an `allow`: an earlier call never allows one.
- **Monitor.** `monitor: true`: the rule is matched as written, recorded
  (`policy.monitor_matched`) and alerted with what it would have done, and decides nothing.
- **Budgets per rule and tool.** `budget: {calls, per_minutes, of: rule|tool}` on an `allow`
  rule, per agent, in fixed windows, spent before the call runs by one statement that counts
  and bounds (`rule_budgets`); the call past it is denied (`policy.budget_exhausted`).
- **Taint.** The policy file's `taint:` section names `untrusted` tools (every upstream tool is
  one unless listed as `trusted`), `privileged` tools and `approvers`. A run is tainted before
  an untrusted tool runs (`tainted_runs`, `run.tainted`); from then on an `allow` of a
  privileged tool in that run is an approval by those approvers, and `delegate` always is
  privileged. `caller.run_tainted` is in policy.
- **Everywhere policy is asked**: a call, a plan's steps when asked for and when called, the
  second asking at an approval, a what-if (`session`), and the rehearsal, which judges each
  recorded call against the record as it stood then. The proposed least policy carries it all.
- **Not built, and said**: a plan does not judge a later step against an earlier step of the
  same plan before either runs (the verdict when the step is called governs); taint does not
  follow a delegation minted before the run was tainted; and the same person at two identity
  providers is two people.
- **Proof**:
  - `policy.TestSeparationOfDuties`, `TestMonitorRules`, `TestBudgetAndTaintOnTheDecision`,
    `TestAcrossCallsRefusedAtLoad`;
  - `broker.TestAcrossCallsFailClosed`, `TestAcrossCallsInTheLoop`;
  - `api.TestSeparationOfDutiesAcrossCalls` (the pair refused for one person and allowed across
    two), `TestMonitorRuleRecordsAndLetsThrough`, `TestRuleBudgets` and `TestBudgetUnderARace`
    (the n+1st refused; five of twenty racing), `TestTaintedRunNeedsAHuman` (a tainted run
    parks its next privileged call);
  - `activity.TestProposeCarriesPolicyAcrossCalls`; storetest `across`;
  - forty-seven mutation probes, each failing a named test.
- Migration `0048_across_calls`.

### Phase 65 — Credentials that are not bearers ✅ (2026-12-01, v0.1.66)

- **DPoP** (RFC 9449) for agents, new package `internal/dpop`. An agent bound with
  `dpop: required` presents `Authorization: DPoP <credential>` and one `DPoP` proof with every
  request, in either protocol era:
  - for a token, a proof by the key its `cnf.jkt` names. A token that carries `cnf.jkt` needs
    its proof whatever the agent was registered as, and one bound by anything else is refused;
  - for a static key, a proof by the public key registered beside it (`dpop.jwk` or
    `dpop.jkt` on `POST /api/agents`, and `POST /api/agents/{id}/dpop`);
  - for a delegated bearer, a proof by the child's registered key.
- A proof is a JWS typed `dpop+jwt`, signed by the key in its own header, for this method and
  this URL (`PAM_OAUTH_RESOURCE`, else the request's own), made within 60 seconds, carrying the
  hash of the credential. It is single-use: its `jti` is spent per key in `dpop_proofs`, by a
  primary key every replica shares, and swept when it could no longer be presented.
- A copied key or token without the private key is the opaque 401 of a bad credential:
  alone, as a bearer with or without a proof, with another key's proof. Each attempt is
  `auth.dpop_refused` under the agent, alerted, at most once a minute.
- `caller.proof` in policy; `proof:dpop` on the record; a parked call is judged as proven when
  it is decided; the what-if and the rehearsal read it.
- **Opt-in, and why.** The research note asked which agents can produce DPoP proofs before
  building this, and that was not measured. So nothing is required of an agent that is not
  bound: a deployment turns it on agent by agent, and a rule on `caller.proof` holds the
  privileged tools to the agents that are.
- **Not built, and said**: no server nonce (`DPoP-Nonce`); HTTP Message Signatures (WIMSE)
  once published; a proof for the human administration API.
- **Proof**:
  - `dpop.TestVerify`; `jwtid.TestThumbprintAndPublicJWK`, `TestTokenConfirmation`;
  - `api.TestKeyAgentBoundToAProofKey` (a replayed proof, a proof for another method or URL,
    the key presented without its proof or with another key's, each refused; a bound agent
    works), `TestTokenBoundToAKey`, `TestProofTravelsWithTheCall`;
  - storetest `proofs`; forty-seven mutation probes, each failing a named test.
- Migration `0049_dpop`.

### Phase 66 — Parked calls as MCP Tasks ✅ (2026-12-01, v0.1.67)

- **Tasks** (`io.modelcontextprotocol/tasks`, SEP-2663; the specification and the extension's
  page were read on 2026-12-01, and the extension states no revision string to track). A
  request of 2026-07-28 that declares the extension gets a parked call, and a plan, as a task:
  `resultType: "task"`, then `tasks/get` and `tasks/cancel` (the withdrawal). A denial ends
  `completed` with `isError`; a withdrawal ends `cancelled`.
  - A task is the parked call. Nothing new is stored: its id is the call's resume token with
    the two moments a task must state, `tasks/get` is the collection and `tasks/cancel` the
    withdrawal, with the same rows, under the same stops. A task id is useless to another
    subject (`-32602`), and the result is delivered once.
  - The approval itself never travels through the task or through `input_required`: it would
    reach the requester's own client, whom four-eyes excludes. `tasks/update` is acknowledged
    and ignored.
  - `collect_result` stays for every other client; a request that did not declare the
    extension gets `-32021` from a task method; the earlier era has no task methods.
- **URL elicitation** for a per-user upstream with no login: a request that declared
  `elicitation.url` is answered `input_required` with the address of PAMvMCP's own console,
  where the human signs on as themselves and connects a login for an account they proved
  (Phases 52 and 53). The URL names no user and carries no state; the retry is the call again.
- **Not built, and said**: push notifications of a task's status (`notifications/tasks`,
  optional in the extension); a task for a session of an earlier revision; a console deep link
  that opens the login screen directly. The research note asked to wait for a major host to
  confirm Tasks support: this was built from the specification alone and has not been run
  against a host that implements it.
- **Proof**:
  - `mcp.TestTasksExtensionOnTheWire`, `TestElicitsURL`;
  - `api.TestParkedCallAsATask` (a modern client with Tasks parks, polls, is decided and
    completes; one without gets `pending_approval` as before; a task id is useless to another
    subject), `TestTasksAndTheEarlierEra`, `TestMissingLoginIsElicited`;
  - twenty-eight mutation probes, each failing a named test.
- Migration `0050` is unused: a task needs no row.

### Phase 67 — Approvals on the approver's phone ✅ (2026-12-01, v0.1.68)

- **CIBA** (OpenID Client-Initiated Backchannel Authentication Core 1.0, Final; read on
  2026-12-01, with one provider's documentation of it). An issuer that declares
  `signin: {backchannel: {hint, expiry_seconds}}` is asked, in poll mode, to have each human
  who may decide a parked call authenticate on their own device. A completed authentication is
  that human's decision, taken through `Broker.Decide` and recorded as from the console, with
  `via:backchannel`.
  - **Who is asked** is who a decision link would go to: a human the rule names, who may
    approve, never an owner of the call and never the session's user. Of those, only one who
    has *proven* a subject at the issuer by signing in (Phase 52). That subject is the hint.
    The roadmap said "bound"; an administrator's statement is not enough here, because the
    answer speaks for whoever holds the subject.
  - **What decides** is the provider's ID token for that request, verified by the issuer's
    keys, issued after the question, naming that same subject. Every gate of a decision is
    asked again when it arrives, and the question's row is taken once across replicas.
  - **What does not**: a refusal on the device, a lapse, a provider that fails or will not
    ask. Each ends that one question, on the record, and the call waits on for the console.
    A refusal is not a denial: a provider read does not tell it from a lapse, and a denial
    needs a reason the agent can read.
  - **Out of time**: a call decided, withdrawn or expired takes its questions with it, and an
    authentication completed after that is never fetched. A question is never asked to
    outlive its call. The kill switch holds the channel.
  - **One question at a time** per approver, decided in the store between replicas, so an
    agent cannot make a phone ask until somebody taps yes. A plan is never asked this way.
- **Not built, and said**: the ping and push delivery modes (they need an inbound endpoint);
  signed authentication requests and `user_code`; anything richer than the binding message on
  the device (the arguments are read on the card or in the queue); a denial from the device;
  marking a binding proven by an answer. The research note asked first for an identity
  provider that lets a third-party client push to an arbitrary approver's authenticator: this
  was built from the specification and proven against an in-process provider, and has not
  been run against a real one. No test covers main's two-second ticker.
- **Proof**:
  - `ciba` tests over an in-process CIBA provider (`jwtidtest`): the round trip, the hint
    forms, a provider's refusals, discovery, the ID token's refusals, the binding message;
  - `storetest.testBackchannel` on both stores (the claim, the lease, one question per
    approver under a race, the take);
  - `api.TestApprovalOnThePhone` (the owner, the session's user and an unproven human are
    never asked; the answer runs the call under the approver's name),
    `TestAPhoneAnswerThatIsNotTheirs`, `TestAPhoneQuestionEndsWithoutDeciding`,
    `TestAPhoneAnswerOutOfTime` (an approval completed out of time decides nothing),
    `TestOneQuestionAtATime`, `TestTheStopHoldsThePhone`, `TestAQuestionTheTrailCannotRecord`,
    `TestAnIssuerThatNoLongerOffersIt`, `TestPhoneAcrossReplicas`, `TestWhoIsNeverAsked`;
  - seventy-four mutation probes, each failing a named test.
- Migration `0051_backchannel` (`backchannel_requests`).

### Phase 68 — An external decision point ✅ (2026-12-01, v0.1.69)

- **AuthZEN 1.0** (OpenID Authorization API 1.0, Final, 2026-01-11, and the MCP binding,
  Draft 1, 2026-02-13; both read on 2026-12-01). `PAM_AUTHZEN_URL` names a policy decision
  point. Each call is evaluated there as well, after PAMvMCP's own policy does not deny it:
  subject `identity` (the session's user, or the agent on its own), action `tools/call`,
  resource `tool:<name>`, `context.agent`, and what PAMvMCP knows beyond the binding under
  `context.pamvmcp`. Both must permit.
  - **It can only refuse.** It is never asked about a call policy denies. Its permit leaves
    the verdict as it was, an approval still to be had included. Its denial denies.
  - **No answer refuses**: unreachable, slower than the bound, any status but `200`, a body
    with no boolean `decision`, an answer naming another request, a redirect, a bearer that
    cannot be read. The call ends `failed`, as a call whose policy state cannot be read does,
    and a human is alerted once a minute. There is no fail-open setting.
  - **Where it is asked**: the first judgement; a plan and each of its steps; and again when
    an approved call is about to run. A what-if and the rehearsal ask nobody.
  - **On the record**: `pdp:permit` or `pdp:deny` and the question's `X-Request-ID` on the
    call's chain rows, before anything runs; `policy.pdp_denied` with the decision point's
    reason for an administrator, which the agent never reads; `policy.pdp_unreachable`.
  - **What it is told**: no argument unless `PAM_AUTHZEN_SEND_ARGS=true`.
  - Metadata (`/.well-known/authzen-configuration`) is used when published and held to the
    specification's rule and to the decision point's own host; else the default path.
- **Not built, and said**: the batch and search APIs; the binding's per-tool CEL mappings
  (`x-authzen-mapping`), so a decision point sees the tool and, if asked, the raw arguments,
  not a resource derived from them; the Access Request and Approval Profile; mutual TLS or
  OAuth client credentials toward the decision point (a bearer file only); caching of
  decisions. Not run against a real decision point: proven against an in-process one. No test
  covers the lines of main that build the client.
- **Proof**:
  - `authzen` tests over an in-process decision point (`authzentest`);
  - `config.TestAuthZENConfig`;
  - `api.TestTheDecisionPointIsAskedToo` (its deny refuses a call policy allows; it can never
    allow what policy denies), `TestTheDecisionPointAndApprovals`, `TestNoAnswerRefuses` (an
    unreachable decision point refuses), `TestArgumentsToTheDecisionPoint`;
  - fifty-eight mutation probes, each failing a named test.
- Migration `0052` is unused.

### Phase 69 — Eighth review, one commit each (gaps G75–G78) ✅ (2026-12-01, v0.1.70)

- A code review of Phases 62–68 (`v0.1.62..v0.1.69`) by the method of Phases 49, 51, 54 and 61,
  recorded in [docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md):
  - it read again, each against its own claims, the proof-of-possession verifier and its half
    of the front door, the fetch guard, the token type and actor rules, the task and
    elicitation wrappers, the backchannel worker, and the decision point's client and the
    broker's use of it; and, from there, the paths between phases: what a refused call does to
    a risk score, which text reaches a call's reason, which address a check is held to. All of
    it had been written in the sessions that reviewed it;
  - it ran the toolchain for real;
  - it compared the documents with the code by script: 85 variables, 99 routes, 90 actions,
    five migrations, and the 62 tests the roadmap names;
  - each finding was reproduced by a probe; one Medium, one Low and two Hardening.
- Closed one commit each:
  - G75: a call nobody could judge is an operator's stop, not the agent's failure, so an outage
    of the decision point, or of the state policy reads, suspends nobody.
  - G76: a missing per-user login is PAMvMCP's own finding (`broker.NeedsLogin`), never a
    sentence read out of a call's reason, which an upstream could word itself.
  - G77: the fetch guard classes site-local, local-use NAT64, IPv4-compatible, Teredo and
    discard-only IPv6 addresses as reserved.
  - G78: a proof of possession is held to an address PAMvMCP knows (`PAM_OAUTH_RESOURCE`, or
    the new `PAM_MCP_URL`), never to the request's `Host` header.
- **Not done, and said**: the review was by the author of the code, in the same sessions; an
  independent reader has not been through Phases 62–68. Phases 66–68 were built from
  specifications and proven against in-process servers, and none has been run against a real
  MCP host that implements Tasks, a real CIBA provider or a real AuthZEN decision point.
- **Proof**:
  - `api.TestAnOutageIsNotTheAgentsRisk`, the forged-failure part of
    `api.TestMissingLoginIsElicited`, `netguard.TestIPv6RangesThatAreNobodysInternet`,
    `api.TestAProofIsHeldToTheServersOwnAddress`, each failing on the code before;
  - `config.TestMCPURL`; `broker.TestAcrossCallsFailClosed` for the stops.
- Migration `0053` is unused. One new variable, `PAM_MCP_URL`; no new action or route.

The research run (Phases 62–69) is complete. Nothing is planned after it.

## Sources for the plan (read 2026-10-22)

Idira / CyberArk:

- [Idira](https://www.paloaltonetworks.com/idira) and [Agentic Identity Security](https://www.paloaltonetworks.com/idira/agentic), Palo Alto Networks.
- [Idira: our journey to democratize privilege controls](https://www.paloaltonetworks.com/blog/2026/05/idira-journey-democratize-privilege-controls/), 2026-05-12, and [What is democratized privilege management?](https://www.paloaltonetworks.com/blog/identity-security/democratized-privilege-management-idira/), 2026-07-01.
- [Palo Alto Networks bets on identity security for autonomous AI with Idira launch](https://www.csoonline.com/article/4170761/palo-alto-bets-on-identity-security-for-autonomous-ai-with-idira-launch.html), CSO Online, 2026-05-13.
- [Idira PAM + agentic AI security solutions](https://accutivesecurity.com/idira-solutions/) (module list: Agent Discovery and Registry, Agent Context and Ownership, Agent Identity Broker, Agent Kill Switch, Agent Lifecycle Management, Agent Audit and Governance).
- [CyberArk docs: Secure AI agents](https://docs.cyberark.com/manage/latest/en/content/secureai/introduction.htm) and [architecture](https://docs.cyberark.com/manage/latest/en/content/secureai/architecture.htm) (Identity Broker as OAuth 2.1 authorization-server proxy; audits with agent, client ID and user; per-agent, per-tool access policies).
- [idira-disco-mcp](https://github.com/infamousjoeg/idira-disco-mcp), a community OAuth 2.1 protected resource for the Idira Agent Identity Broker (RFC 9728 metadata, RFC 8707 audience).

BeyondTrust Pathfinder:

- [Unified privileged identity solution for AI agent coworkers and workloads](https://www.beyondtrust.com/press/industry-first-unified-privileged-identity-solution-for-ai-agent-coworkers), 2026-03-23 (Password Safe for agentic workloads; discovery connectors; Phantom Labs: 466.7% growth in enterprise AI agents).
- [PathfinderAI and the Pathfinder MCP Server](https://www.beyondtrust.com/press/pathfinderai-powers-native-ai-identity-security-operations), 2026-04-27, and the [Pathfinder MCP gateway docs](https://docs.beyondtrust.com/bt-docs/docs/welcome-to-pathfinder-mcp-gateway) (one endpoint, bearer from the user's profile, read-only, namespaced tools, opt-in per site).
- [AI Agent Security](https://www.beyondtrust.com/press/ai-agent-security), 2026-06-30 (private beta, GA Fall 2026 as an Endpoint Privilege Management add-on), with [Introducing AI Agent Security](https://beekeepers.beyondtrust.com/general-101/introducing-ai-agent-security-from-beyondtrust-8583) (discovery and attribution, policy simulation against session logs, runtime control, approval for high-risk actions).
- [NHI Governance for every non-human and AI identity](https://www.beyondtrust.com/press/nhi-governance-for-non-human-and-ai-identities), 2026-07-09 (ownership, least privilege, decommissioning; GA Fall 2026).
- [Native Pathfinder capabilities at Black Hat USA 2026](https://itwire.com/business-it-news/security/beyondtrust-showcases-the-first-wave-of-native-pathfinder-capabilities-for-every-identity-at-black-hat-usa-2026), 2026-08-05 (Workload Credentials: OIDC token → policy → short-lived credential).
- [Identity Security Insights Q1 2026](https://www.beyondtrust.com/blog/entry/identity-security-insights-q1-2026-recap) (detections and recommendations for AI agents and platforms).

Landscape: [Ranking the top 10 AI agent identity security vendors for 2026](https://aembit.io/blog/ranking-the-top-10-ai-agent-identity-security-vendors-for-2026/) (evaluation questions: which identity is verified, whose authority the agent carries, which credential reaches the destination, what evidence remains).
