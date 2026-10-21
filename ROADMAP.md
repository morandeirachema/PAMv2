# PAMvMCP Roadmap

Guiding principle: **fully functional at every step**. Each phase ships something that runs end
to end, passes tests, and (from Phase 7) deploys as code. Phases build on each other but stay
independently releasable. This file is the source of truth for phase order and status; it is a
hard project constraint, not a wishlist.

Status: ✅ done · 🚧 in progress · ⬜ planned

> 🟢 **Living document** — updated in the same change as the code (see the [docs hub](docs/README.md)).

## Phases

### Phase 0 — Foundations ✅ (2026-10-19)

- **Deployment constraint (fixed 2026-10-19): PAMvMCP ships as a container only, run under Docker or Kubernetes.** No OVA, no bare-metal installer.
- Go module, layout (`cmd/`, `internal/`), CI gates (gofmt, vet, staticcheck, govulncheck, gosec, race tests).
- `internal/vault`: envelope encryption (per-secret AES-256-GCM data key wrapped by a pluggable KEK; local KEK; `v1:` versioned tokens; AAD binding).
- `internal/config`: strict `PAM_*` parsing, cross-field validation, fail-loud.
- `internal/logging`: slog, per-service tagging.
- `cmd/pamvmcp`: `-genkey`, `-version`, `-healthcheck`, and a server that starts and answers `/healthz`.
- The living docs: README, this roadmap, [high-level](docs/ARCHITECTURE-HIGH-LEVEL.md) and [low-level](docs/ARCHITECTURE-LOW-LEVEL.md) architecture, the [agent threat model](docs/AGENT-THREAT-MODEL.md).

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

- A second read-only self-audit of v0.1.16 (every source, the manifests, CI and the docs against each other, the toolchain run for real, each finding probed) is recorded in [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md): one Medium (G32, caller-controlled strings retained with no byte bound), five Low (G33–G37), two Hardening (G38, G39) and the documentation drift.
- Closed one commit each, in order: G32 the declared client string is clipped to 128 runes before it is cached or chained, and a tool name outside the MCP shape is refused before any work · G33 an `initialize` inside a batch on a live session is refused like the single form · G34 the agent owner is stored as the user's canonical username · G35 the `pending_approval` row is fail-closed · G36 approval rows and responses name the agent · G37 the schema gate refuses `items` in its array form · G38 the Go toolchain is pinned past GO-2026-6809 · G39 both listeners bound request and idle time · the documentation drift the audit found (stamps, a stale hardening bullet, the migration comment, postgres targets in the manual's first paragraph).
- Noted, not changed: a parked call is executed on approval under the policy in force when it was parked (only the agent key is re-validated); grants are re-checked inside `Execute`.

## What is left (after Phase 18)

Every planned phase has shipped (v0.1.17). **Every finding of both self-audits in
[SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is closed** except the G31 remainder; the hardening
items remain, then the backlog below, in rough priority:

- **SPIFFE JWT-SVID** agent identity and RFC 8693 delegation chains (sub-agents).
- **OAuth 2.1** as the MCP-prescribed authorization for HTTP transports (PAMvMCP as resource server).
- **More native tools**: `winrm_exec`, `k8s_*`, SQL Server.
- **Secretless upstreams**: short-lived upstream tokens minted per call where the upstream supports it (Zero Standing Privilege for MCP).
