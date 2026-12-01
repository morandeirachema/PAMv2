# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

PAMvMCP is a Privileged Access Management system in Go **for AI agents only**: an MCP server that brokers every privileged tool call an agent makes. Policy decides over the verified caller + tool + arguments; an allowed call executes server-side with the credential opened just-in-time; the agent gets only the result; every step lands in a hash-chained audit trail. It mirrors the language, architecture and conventions of [PAMv1](https://github.com/morandeirachema/PAMv1), narrowed to one requester. There is **no human session proxy**: humans administer, approve and audit.

Built **phase by phase, every phase functional end to end**. `ROADMAP.md` fixes phase order and status and is a hard constraint. Releases are tagged `v0.1.x`, one patch per phase (v0.1.5 = Phase 7). Educational, alpha, not production-hardened.

Fixed decisions: **Go + PostgreSQL** (no SQLite); the console is a deliberately austere **AS/400 / IBM 5250 green screen**, do not modernize it; **deployment is Docker or Kubernetes only** (no OVA, no host install; `go build` is for development).

## Commands

`go` lives under `~/.local/go/bin` here; `staticcheck`, `gosec`, `govulncheck` under `~/go/bin`. No Makefile.

```bash
export PATH=$HOME/.local/go/bin:$HOME/go/bin:$PATH
go build ./...
go test -race ./...                                  # what CI runs (plus -coverpkg=./...)
go test ./internal/api -run TestSSHExecJIT -v        # one test
gofmt -l .                                           # must print nothing
go vet ./... && staticcheck ./...
gosec -quiet -confidence high -exclude=G104,G115 ./...   # deliberate hits carry `#nosec Gxxx -- reason`
govulncheck ./...
go mod tidy                                          # after changing imports
```

The pgstore conformance suite needs a live database and is skipped otherwise:

```bash
PAM_TEST_DATABASE_URL='postgres://user:pw@127.0.0.1:5432/pamvmcp_test?sslmode=disable' \
  go test -count=1 -p 1 -v ./internal/store/pgstore ./internal/dbexec ./internal/api ./internal/broker \
  -run 'TestContract|TestQueryJIT|TestDBQuery|TestApprovalAcrossReplicasPostgres|TestDelegationAcrossReplicasPostgres|TestSessionRecordingPostgres|TestRotationPostgres|TestApprovalLinksAcrossReplicasPostgres|TestSIEMExportPostgres|TestAuditStreamInFlight|TestRequesterHangsUpPostgres|TestTargetStopAcrossReplicasPostgres'
# -p 1: the packages share the database and Reset() it; the database must use password auth
# (scram), not trust, or the wrong-password proofs cannot fail
```

The SQL Server live suites (Phase 42) need a SQL Server 2022 (the `mssql` CI job, or a container):

```bash
PAM_TEST_MSSQL_URL='sqlserver://sa:<pw>@127.0.0.1:1433?database=master&encrypt=true&TrustServerCertificate=true' PAM_TEST_MSSQL_TLS=require \
  go test -count=1 -p 1 -v ./internal/mssqlexec ./internal/api -run 'TestMSSQLLive'
```

Anything that needs Docker, PostgreSQL, SQL Server or Kubernetes is run on the maintainer's Mac mini, never on the MacBook; **`MAC-MINI.md` lists what is pending there and how to run it** (GitHub Actions runs again since 2026-11-16; the Mac mini covers what CI does not). A session on the Mac mini starts with that file.

The console script is parsed by `node --check` inside `go test ./internal/web` (skips without node; CI has it). Validate manifests with `kustomize build deploy/k8s | kubeconform -strict`.

Run locally with the in-memory store:

```bash
go build ./cmd/pamvmcp
export PAM_MASTER_KEY=$(./pamvmcp -genkey) PAM_API_KEY=change-me-to-16-plus-chars PAM_DATABASE_URL=memory PAM_POLICY_FILE=deploy/policy.example.yaml
./pamvmcp        # admin REST + console on :8080; /mcp on the same port unless PAM_MCP_ADDR is set
```

## Architecture

Single binary `cmd/pamvmcp` (`main.go` wires config → logging → vault → store → chain-key custody → policy → broker → api → one or two listeners; `custody.go` seals the chain HMAC key and signer seed into the store). Everything else is `internal/`. Read `docs/ARCHITECTURE-LOW-LEVEL.md` first; it is the fullest map and its §6 lists the security invariants.

**The one request path.** An agent POSTs JSON-RPC to `/mcp` → `api.originGuard` (an `Origin` not in `PAM_MCP_ALLOWED_ORIGINS` is 403, both eras, both doors, Phase 55) → `api.agentAuth` (bearer → `agentid.Identity`, opaque 401; a token is read exactly since Phase 62, `jwtid/types.go`, `actors.go`, `spiffe.go`: only an access token's `typ` is a bearer and `crit` is refused, an issuer declared `spiffe:` verifies JWT-SVIDs by its bundle's `jwt-svid` keys, an agent whose token names it at another issuer is bound by `(issuer, act.iss, act.sub)`, and the actors nested in `act` ride as `Identity.Actors` to `actors:` on every row beside `user:`, never to a decision; a token from an issuer declared `delegation: user`, Phase 47, is a person's: the agent is bound by the client claim, `Identity.User` is the `sub`, policy reads it as `caller.user` (and its issuer as `caller.user_issuer`, Phase 51), and `user:` reaches every chain row through `broker.userField` and every trail row through `api.sessionUserField` inside `audit`, never from a call site and never from anything the agent sends; `Identity.UserIssuer`, Phase 50, rides beside it to parked calls and delegations so that four-eyes can resolve who the `sub` is) → session check (`mcp.Sessions`, bound to `Identity.Subject()`) → `api.mcpDispatcher`, or, for a request of MCP 2026-07-28, which has no `initialize` and no session (Phase 55, `api/mcp_modern.go` over `mcp/modern.go`), the revision's checks of `_meta` and of the headers that mirror the body → `modernDispatcher`, the run named from the credential (`modernRunOf`: a token's `jti` or digest, a delegation, or a static key and its client in `modern_runs`, cut after 30 idle minutes) → `tools/call` → `broker.ProcessCall`: arg-size cap → `ValidateArgs` against the tool's declared schema (or its raw JSON Schema for upstream tools) → `policy.Engine.Evaluate(caller, tool, args)` → capability backstop → `tool_call.requested` written to `auditchain` **before** execution (refused if the chain cannot be written) → `Tool.Execute` → result cap → `tool_call.<status>`. The primary trail gets a row too (`api.audit`); with `PAM_SIEM_URL` or `PAM_SIEM_SYSLOG` set, `internal/siem` streams that trail as OCSF after a durable cursor from one replica at a time, on its own goroutine, never in the request path (Phase 39). `GET /api/audit/export` (Phase 43, `internal/evidence`) cuts a period into a pack signed by the head signer (`Chain.SignEvidence`, the lineage in `auditchain.LineageEntry`), which `pamvmcp -verify-export` checks offline against a `-trust`ed key. `require_approval` parks the call (`broker/park.go`); humans decide via `/api/approvals` or, with `PAM_APPROVAL_LINKS`, a signed single-use link from the alert card (`api/approval_links.go`, through the same `Decide`); four-eyes excludes every owner in the call and the human behind the session, by a username equal to the `sub` or by an administrator's binding of a human to that (issuer, subject) (Phase 50, `api/user_subjects.go`), resolved at decision time through `broker.SessionAccount` and `broker.Excluded`, which the queue, the card and the links also use, and a lookup that fails decides nothing; a human can prove a binding by signing in at an issuer that declares `signin:` (Phase 52, `api/signin.go` over `internal/signin`: a signed single-use state plus a cookie on the browser that started, the ID token verified by `jwtid.VerifyIDToken`), and `signin: {approvers: proven}` has that issuer's users' calls decided only by proven humans (`broker.Unproven`); the agent collects with the `collect_result` tool and a single-use token, or cancels with `withdraw_call` (Phase 45, `api/tool_parked.go`; `broker/resume` and `broker/withdraw` are the same two operations as methods). Those two tools are answered by the dispatcher and **never enter `ProcessCall`**: the token is a bearer and must reach neither the chain's `args:` nor the argument store, and no rule governs them; their names are reserved in `policy/reserved.go`.

**Two brokering modes, one Tool interface** (`broker.Tool`, registered in `api/tools.go`):
- Native: `ssh_exec` (`api/tool_ssh.go` → `sshexec`) and `db_query` (`api/tool_db.go` → `dbexec`, one statement, READ ONLY unless `mode: read_write`): grant → `cmdguard` → pick credential → `vault.Decrypt` → dial. The plaintext lives between those last two lines. `http_call` (`api/tool_http.go` → `httpexec`) is the same shape with the target's allow list in place of `cmdguard`; its path checks (`CheckShape`) run before policy as a `broker.ArgChecker`, and it opens its credential through `injectedHeader`, shared with the gateway. `k8s_get`, `k8s_logs` and `k8s_rollout_restart` (`api/tool_k8s.go` → `internal/k8s/tools.go`, Phase 40) are the same shape on a `k8s` target: grant → the namespace against the grant's `namespaces` (`k8s.blocked`) → a service-account token → a client for that API server alone; every API path is built from a fixed table, never from an argument. `winrm_exec` (`api/tool_winrm.go` → `winrmexec`, Phase 41) is `ssh_exec` over WinRM/HTTPS with one shell per call; its guard runs `cmdguard.WindowsEvasion` before the deny list (`BlockedFold`, case-insensitive). `db_query` on an `mssql` target (`mssqlexec`, Phase 42, over `go-mssqldb`) compiles the batch under `SHOWPLAN_XML` and runs it only if the server's plan names exactly one allowed statement; read_only is `EXECUTE AS USER <template> WITH NO REVERT` + `ApplicationIntent=ReadOnly` + rollback, because SQL Server has no read-only transaction; `mssqltest` is the in-process TDS server. An `ssh_ca` credential (Phase 34) signs a per-call certificate instead (`sshexec.IssueUserCert`), recorded as `ssh.cert_issued` before it is presented.
- Upstream gateway (`api/upstream.go`): the client (`mcp.Client`) is dual-era since Phase 55: `server/discover` first, `initialize` by the revision's fallback rule, the era remembered per upstream endpoint (`mcp.Eras`), `Mcp-Param-*` mirrored from the listed schema. An `mcp` target's tools are discovered and **pinned** (hash of name+description+schema, `store.UpstreamPin`), registered as `<target>__<tool>`; `Execute` re-lists the upstream and refuses + unregisters on drift, then forwards with the vaulted bearer/header injected via `mcp.Client`. An upstream that takes only a user's OAuth login is an `oauth_login` credential (Phase 48, `api/oauth_login.go` over `internal/oauthlogin` and `oauthcc`): `POST /api/targets/{id}/oauth/start` discovers the authorization server and answers the consent URL, `GET /api/oauth/callback` (no authz; a signed single-use state) seals the refresh token, and `loginToken` mints an access token per call under a per-credential lock and a cross-replica lease, re-reading the row so a rotated refresh token is never presented twice. A pending login is a credential row with `ConnectedAt` nil. On a `Target.UserLogin` target the connection is the session user's, by `sub` and issuer (`for_user_issuer`, `pickLogin`, Phase 51), or the call is refused. Every login start sets a cookie whose hash `oauth_logins.browser_hash` keeps, and the callback completes only in that browser; a per-user login is started (`POST /api/me/logins`) and ended (`DELETE /api/me/logins/{id}`) only by its human, for an account they proved (Phase 53). Since Phase 56 that client follows MCP 2026-07-28: it uses a client named by hand, then one kept for the same server only, then PAMvMCP's own Client ID Metadata Document (`<PAM_PUBLIC_URL>/oauth/client.json`, `api/client_key.go` over `internal/clientkey`) with a `private_key_jwt` assertion signed per server by a key under custody (`POST /api/oauth/client-key/rotate`), then dynamic registration. Every login and sign-in callback checks `iss` (RFC 9207, `issAccepted`) before anything else, and an upstream's `insufficient_scope` is recorded on the login for a step-up (`api/scope_challenge.go`). Since Phase 57 a human can stop one run (`POST /api/runs/{run}/stop`, `api/run_stop.go`; the broker's `WithRunStop` refuses its calls and collections), and an issuer that declares `signals:` pushes OpenID Shared Signals SETs to `/api/signals` (`api/signals.go` over `jwtid.VerifySET`), whose revocations and disabled accounts `agentid.JWTVerifier` enforces on every token through `GetSubjectSignal`. `oauthlogin/oauthtest` is the in-process authorization server.

**Authorization has three layers, all required:** a grant (`store.TargetGrant`, agent → target; no grant = invisible and unreachable; a target a human disabled, Phase 46, `api/target_stop.go`, answers exactly as an ungranted one, through the same `grantedTarget`, which every tool that reaches a target must use; that refusal is wrapped in `broker.Stopped`, so the record says `broker.tool_call.stopped` and no risk score counts it), policy (`deploy/policy.example.yaml` shape; first match wins, implicit deny, every value operator requires presence), and the role capability matrix (`auth.roleCaps`). Humans are `admin`/`approver`/`auditor`; `agent` is non-human and assigned only by `agentid`. Every agent is created through `api.addAgent`: `POST /api/agents`, and the Kubernetes discovery's register (`api/discovery.go` over `internal/k8s`, Phase 37), which binds only a service account a labelled pod runs under at that moment.

**Store.** `store.Store` is composed of per-area interfaces; `memstore` (tests/demo) and `pgstore` (pgx, embedded `migrations/NNNN_*.sql` applied at `Open`) must both pass `store/storetest`. Add a method → add it to the suite. IDs in memstore are shared across tables (audit rows consume ids), so tests must read ids from responses.

Load-bearing couplings:
1. **Vault AAD parity.** `store.CredentialAAD(targetID, credentialID)` on encrypt (api) and decrypt (tools). The api reserves the id (`ReserveCredentialID`), seals under it, and inserts the row already sealed; a rotation on the target (`api/rotate.go`, Phase 36) seals the new password under the same AAD and swaps it in with `RotateCredentialSecret`, a compare-and-swap on the envelope it opened. Never inline the string.
2. **Secrets never leave as data.** `Credential.SecretEnc` is `json:"-"`; plaintext exists only inside `Execute`. Untrusted strings reach audit details only through `broker.Field` (quoted, bounded).
3. **Action names are constants** in `store/actions.go` (re-exported by `broker` as `ActionToolCall*`, `ActionApproval*`); both stores aggregate runs by them and `ocsf` classifies on the literal. Never re-type one.

Test style: prove the property end to end, not with mocks. `sshexec/sshtest` is an in-process sshd that accepts only the vaulted password (or, `StartCA`, only certificates from the vaulted authority); `mcp/mcptest` is an upstream MCP server that accepts only the vaulted bearer and can rewrite its tools. `api` tests build the whole stack over memstore (`newMCPHarnessWith` in `mcp_test.go`).

## Conventions

- **Living docs, same change.** `README.md`, `ROADMAP.md`, `CHANGELOG.md`, `docs/MANUAL.md`, `docs/ARCHITECTURE-HIGH-LEVEL.md`, `docs/ARCHITECTURE-LOW-LEVEL.md`, `docs/AGENT-THREAT-MODEL.md` are updated with any change to structure, schema, wire formats, env vars or the audit vocabulary; each architecture doc ends with a change-log table and a `Reflects: Phases …` stamp.
- **The README's TL;DR.** The root `README.md` opens with a `## TL;DR`. Its `- **Status**` line (release, phases shipped and planned, native tools, kinds of target) is held to `CHANGELOG.md`, `ROADMAP.md`, `internal/api/tools.go` (plus the two reserved tools of `internal/policy/reserved.go`) and `internal/store/store.go` by `go test ./internal/repodocs`: update it in the change that releases, plans a phase or adds a tool, and the other bullets when what they say stops being true. Only the root README carries one. `docs/RESEARCH-*.md` are dated snapshots, not living docs.
- **Sole authorship.** The maintainer, `Chema Morandeira <121612040+morandeirachema@users.noreply.github.com>`, is the only author: no `Co-authored-by` trailers, no AI or bot attribution in commits, PRs or files.
- **Naming.** **PAMvMCP** in prose; lowercase `pamvmcp` only as an identifier. Target and agent names are `^[a-z0-9][a-z0-9-]{0,62}$` (no `_`, because `<target>__<tool>`).
- **Fail closed, fail loud.** Bad config, an unloadable policy, an empty deny list, an unavailable chain: refuse at startup or refuse the call. Never execute what cannot be audited.
- **Audit everything sensitive**, with an actor; keep the vocabulary in the low-level doc §5.
- **Phase discipline.** New work is the next roadmap phase; commit and push when the phase is green, tag `v0.1.(n)`, and record it in `CHANGELOG.md`.
