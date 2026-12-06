# PAMvMCP — Low-Level Architecture

> 🧭 Since PAMv2 this tree is `agentbroker/` in the [PAMv2](../../README.md) repository: paths and commands here are relative to `agentbroker/` unless they say otherwise, `go.mod` and the CI workflow are at the repository root, and this tree's CI jobs are named `broker-…`.

> **Living document.** Update this whenever code structure, packages, schemas, wire formats,
> env vars or algorithms change. This is the engineer's map of the codebase; the conceptual
> view lives in [ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md).
>
> Last updated: 2026-12-06 · Reflects: Phases 0–69 shipped (v0.1.70), PAMv2's Phase 1 (the binary is `pam-broker`), and PAMv2's Phase 0, which moved this tree and changed nothing it describes. Items marked
> *(planned)* describe the contract the build will follow and are revised when the code lands.

**On this page**

- [1. Language, layout, dependencies](#1-language-layout-dependencies)
- [2. Package contracts](#2-package-contracts)
- [3. Front-door wire flow (per tool call)](#3-front-door-wire-flow-per-tool-call)
- [4. Configuration (env `PAM_*`)](#4-configuration-env-pam_)
- [5. Audit action vocabulary](#5-audit-action-vocabulary)
- [6. Security-relevant invariants (do not regress)](#6-security-relevant-invariants-do-not-regress)
- [7. Testing](#7-testing)
- [8. Change log](#8-change-log)

## 1. Language, layout, dependencies

- **Go** (module `github.com/morandeirachema/pamv2`, shared with the server since PAMv2, so this tree's packages are `github.com/morandeirachema/pamv2/agentbroker/...` and `go.mod` is at the repository root; `go 1.26`; `toolchain go1.27.4` pins the compiler every build uses, bumped as standard-library advisories land, G38).
- Standard layout: `cmd/` entrypoints, `internal/` non-exported packages.
- Direct dependencies, each where a hand-rolled client would be the wrong trade:
  [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) (the `ssh_exec` tool, Phase 3),
  [`gopkg.in/yaml.v3`](https://github.com/go-yaml/yaml) (policy, Phase 2),
  [`jackc/pgx/v5`](https://github.com/jackc/pgx) (pgstore),
  [`microsoft/go-mssqldb`](https://github.com/microsoft/go-mssqldb) (`db_query` on SQL Server, Phase 42; TDS is no protocol to hand-roll). Standard library otherwise —
  including the MCP/JSON-RPC implementation, which is hand-rolled and small on purpose.

```
cmd/pam-broker/main.go       # wiring, flags (-genkey, -healthcheck, -version), lifecycle
cmd/pam-broker/custody.go    # chain HMAC key + signer seed under vault-sealed custody in the store
cmd/pam-broker/discovery.go  # the Kubernetes discovery connector from PAM_K8S_* (Phase 37)
cmd/pam-broker/siem.go       # the SIEM exporter and its sink from PAM_SIEM_* (Phase 39)
internal/
  config/      # env (PAM_*) -> Config, strict, fail-loud                          ✅
  logging/     # slog setup + per-service loggers                                   ✅
  vault/       # envelope encryption, KEK interface, local KEK                      ✅
  store/       # Store interface + domain types + CredentialAAD                     ✅
    memstore/  # in-memory impl (tests, demo)                                       ✅
    pgstore/   # PostgreSQL impl + embedded versioned migrations                    ✅
    storetest/ # shared conformance suite run against both                          ✅
  auth/        # roles, capabilities, Principal, Resolver (humans)                  ✅
  api/         # admin REST handlers, authz middleware, MCP wiring, tools           ✅ (admin REST; MCP in 2–5)
  agentid/     # agent identity: static keys -> Identity                            ✅
  policy/      # decision engine over caller + tool + args                          ✅
  auditchain/  # keyed-HMAC chain + ed25519 signed head                             ✅
  broker/      # the shared decision loop, registry, parking, decide, resume        ✅
  mcp/         # JSON-RPC 2.0 core, versions, sessions, Streamable HTTP client     ✅
    mcptest/   # in-process upstream MCP server accepting one bearer (tests only)  ✅
  cmdguard/    # regex command deny list; Windows evasions and the case-folded match ✅
  sshexec/     # one-shot SSH exec: injected credential or a per-call certificate  ✅
  dbexec/      # one-statement PostgreSQL query with injected role password          ✅
  httpexec/    # allow-listed HTTP request to a registered base with injected header ✅
  winrmexec/   # one command on a Windows host over WinRM/HTTPS, one shell per call  ✅
  mssqlexec/   # one statement on SQL Server: TLS, the server's plan counts it, read_only as a reader ✅
    mssqltest/ # in-process TDS server: one login, scripted batches and plans; the live fixture (tests) ✅
  evidence/    # evidence packs: the signed bundle of a period and its offline verification ✅
    evidencetest/ # packs over memstore and a real chain, with signer rotations (tests) ✅
    winrmtest/ # in-process WS-Man server: one user/password, scripted commands, misbehaviour (tests) ✅
    sshtest/   # in-process sshd: one user/password, or certificates of one CA (tests) ✅
  web/         # embedded 5250 console (static/index.html), CSP nonce handler       ✅
  ratelimit/   # fixed-window per-key limiter (agent burst control)                 ✅
  alert/       # webhook notifier: JSON, Slack and Teams cards (best-effort, detached) ✅
  ocsf/        # audit trail → OCSF (API Activity 6003 / Detection Finding 2004)    ✅
  siem/        # trail → SIEM: cursor, lease, HTTPS NDJSON and syslog-over-TLS sinks ✅
  k8s/         # Kubernetes API client: one server, CA, rotating token, paged lists; the k8s_* tools' table and operations ✅
    k8stest/   # in-process API server: one bearer, namespaced objects, paging, pod logs, the restart PATCH (tests) ✅
  repodocs/    # no server code: the test that holds the root README's TL;DR status line to the changelog, the roadmap and the code ✅
deploy/
  policy.example.yaml   # the shipped example policy
  command-deny.example.txt  # the starting deny list
  docker/               # Dockerfile (distroless, nonroot), compose, .env.example, README
  k8s/                  # namespace, configmap, deployment, two services, networkpolicy, kustomization, README; discovery-rbac.yaml (optional); target-rbac.example.yaml (for a cluster registered as a k8s target)
```

## 2. Package contracts

### 2.1 `vault` ✅

- `Encrypt(ctx, plaintext, aad string) (token string, error)` →
  `"v1:" + base64url( uint16(len(wrappedDEK)) || wrappedDEK || nonce(12) || ciphertext )`.
  A fresh 32-byte data key per call, AES-256-GCM with a random nonce, the AAD authenticated;
  the DEK wrapped by the `KEK` and zeroed after use.
- `Decrypt(ctx, token, aad) (string, error)` — any failure is `ErrInvalidToken`; the cause is
  not distinguished.
- `KEK` interface: `ID()`, `Wrap(ctx, dek)`, `Unwrap(ctx, wrapped)`. `LocalKEK` (PAM_MASTER_KEY,
  32 bytes raw-urlsafe-base64) is dev/test; KMS/HSM providers are the production shape.
- AAD strings are produced by `store` helpers (§2.2) — never inlined.

### 2.2 `store` ✅

Domain types (JSON tags are the API contract; `json:"-"` fields never leave the process):

| Type | Fields (abridged) | Notes |
|---|---|---|
| `Target` | `ID, Name (unique), Kind (ssh\|postgres\|mcp\|http\|k8s\|winrm), Host, Port, Database, URL, Allow, CA, CreatedAt, DisabledAt, DisabledBy, DisabledReason, UserLogin` (the three before the last set while a human has it disabled, Phase 46, §2.30; `UserLogin` on an mcp or http target that takes each session user's own OAuth login, Phase 48, §2.32) | `ssh`: Host/Port; `postgres`: Host/Port/Database; `mcp`: URL; `http`: URL (the base) and `Allow` (`METHOD /path/pattern` entries, Phase 33; nil for every other kind, memstore clones it); `k8s`: URL (the API server) and `CA` (its PEM bundle, empty = system roots; Phase 40); `winrm`: URL (the WS-Management endpoint) and `CA` (Phase 41, no migration: the column is Phase 40's) |
| `Credential` | `ID, TargetID, Username, Kind (password\|ssh_key\|ssh_ca\|bearer\|header\|oauth_client\|oauth_login\|ephemeral_role), HeaderName, TokenURL, ClientID, Scope, PublicKey, Template, SecretEnc json:"-", CreatedAt, RotatedAt, RevokeURL, Resource, ForUser, ConnectedAt, ForUserIssuer` (for `oauth_login`: the four Phase 48 added, §2.32, and the issuer of `ForUser`, gap G61) | `SecretEnc` is the vault token; `PublicKey` is an `ssh_ca` authority's `TrustedUserCAKeys` line, derived at creation (Phase 34); `Template` is the role an `ephemeral_role` login mints into (Phase 35); `RotatedAt` is the last rotation on the target (Phase 36, nil when never) and `SecretSince()` the time the current secret came into force (`RotatedAt`, else `CreatedAt`), the age reviews judge |
| `AgentKey` | `ID, Name (unique), Owner (human, required), TokenHash json:"-", Disabled, Purpose, Kind, Environment, RetiredAt, ExpiresAt, LastUsedAt, CreatedAt` + computed `status` | the plaintext key is returned once; `Status(now)` = `retired` \| `suspended` \| `active` is the one lifecycle view (`Active()` = status active), serialized by `MarshalJSON` (Phase 19); a retired row keeps `token_hash = RetiredTokenHash(id)` (`retired:<id>`, unique, never a SHA-256) |
| `TargetGrant` | `ID, TargetID, Agent (name), ExpiresAt?, GrantedBy, Justification, Namespaces, LastUsedAt?` | the only path from an agent to a target; `Live(now)` (no expiry, or expiry in the future) is the one rule every consultation applies (Phase 23); `Namespaces` (a grant on a k8s target, Phase 40; nil otherwise, memstore clones it) and `Covers(ns)`, membership with no wildcard |
| `User` | `ID, Username, Role, TokenHash json:"-", Groups, CreatedAt` | humans: admin/approver/auditor |
| `AuditEvent` | `ID, TS, Actor, Action, Detail` | the primary trail |
| `ChainEvent` | `ID, TS, Actor, OnBehalfOf, Action, Detail, Scope, SessionID, Client, PrevHash json:"-", HMAC` | the broker chain (§2.6); `SessionID`/`Client` index a run and are HMAC-covered whenever set (Phase 12) |
| `RunSummary` | `SessionID, Agent, Owner, Client, FirstAt, LastAt, Events, Executed, Denied, Pending` | Phase 11; `ListRuns`, `ListChainBySession` |
| `ResumeToken` | `JTI (sha256 of token), CallID, Subject, ExpiresAt, UsedAt` | single-use, bound to the parking agent |
| `KeyMaterial` | `Name, Value json:"-"` | vault envelopes of long-lived keys (chain HMAC key, signer seed) |
| `ParkedCall` | `CallID, Agent, Owner, KeyID, Subject, SessionID, Client, Tool, Args (JSON), RuleID, Reason, Scope, Approvers, JTI json:"-", RequestedAt, ExpiresAt, ActorChain, Owners, SessionUser` (the last the human behind the session, Phase 47, column `for_user`, §2.31) | Phase 9; `DeleteParkedCall` is the decision claim; `ActorChain`/`Owners` set when a delegated identity parked it (Phase 31): the chain and every owner along it, none of whom may decide |
| `Delegation` | `ID, TokenHash json:"-", Parent, ParentDelegation, Child, Tools, ActorChain, RootOwner, CallID, ExpiresAt, RevokedAt, RevokedBy, CreatedAt, SessionUser` (the root session's user, Phase 47, column `for_user`) + computed `status` | Phase 31; a delegated bearer stored as SHA-256 only; `ParentDelegation` links a nested delegation to the one its parent held (0 at the root); `Live(now)` = not revoked and not expired; `Status` = `revoked` \| `expired` \| `live` |
| call outcome | `CallID, sealed (vault envelope under CallOutcomeAAD), ExpiresAt` | Phase 9; `PutCallOutcome` upserts, `SweepCallOutcomes` expires |
| call args | `hash (sha256 of canonical JSON), args (JSONB)` | Phase 13; `PutCallArgs` is insert-if-absent, written right after the size cap and before the delegated-subset, schema, bounds and policy gates (gap G52), fail-closed |
| `CallResult` | `CallID, SessionID, Agent, Tool, SHA256, Bytes, Sealed json:"-", CreatedAt (recorded_at), ExpiresAt` | Phase 32; the result as the agent received it, a vault envelope under `CallResultAAD(call, session)`; `Live(now)` = expiry ahead; `PutCallResult` is insert-once (`ErrConflict`), `SweepCallResults` one `DELETE` |
| `UpstreamPin` | `TargetID, ToolName, Hash, Description, Schema (raw JSON), PinnedAt, PinnedBy` | `ReplacePins` is atomic per target; `DeletePin` (drift); `PinsVersion` fingerprints the set (count, latest, content hash) so a replica can tell its registry is stale; `Hash = sha256(name \0 description \0 canonical(schema))` |
| `ApprovalLink` | `JTI json:"-", CallID, Approver, ExpiresAt, UsedAt, CreatedAt` | Phase 38; a decision link minted for one human and one parked call, kept as the SHA-256 of the token only; `ExpiresAt` is the call's; `UsedAt` set by the one spend that wins |

Helpers: `CredentialAAD(targetID, credentialID) = "target:%d/cred:%d"` (the API reserves the id with `ReserveCredentialID`, seals, then inserts the row already sealed),
`KeyMaterialAAD(name) = "keymaterial:"+name`, `CallResultAAD(call, session) = "call-result:<call>/session:<session>"` (Phase 32). Sentinels `ErrNotFound`, `ErrConflict`.
`AppendChainLinked(ctx, link func(head *ChainEvent) ChainEvent)` reads the head and inserts
under one serialization so two writers cannot fork the chain.

**pgstore** (`internal/store/pgstore`): `Open(ctx, url)` parses, pings and migrates;
migrations are `migrations/NNNN_name.sql`, embedded, recorded in `schema_migrations`, applied in
file order each in its own transaction under `pg_advisory_lock(7431002)`. The numbers are unique
and increasing but not contiguous: from Phase 37 on a phase keeps a number whether or not it
changes the schema, so `0021` and `0023` (Phases 37 and 39) and `0025`–`0028` (Phases 41–44)
name no file and never did; a shipped file is never edited or renumbered
(`pgstore.TestMigrationFiles`). Tables: `targets`,
`credentials`, `agent_keys`, `target_grants`, `users` (`groups TEXT[]`), `audit_events`,
`chain_events`, `resume_tokens`, `upstream_pins` (`input_schema JSONB`), `key_material`, `settings` (Phase 22), `call_results` (Phase 32), `approval_links` (Phase 38).
Unique names case-insensitively via `lower()` indexes. `AppendChainLinked` runs in a
transaction under `pg_advisory_xact_lock(7431001)` (`ts` defaults to `clock_timestamp()`, taken after the lock, so it orders with `id`); `ConsumeResumeToken` is one conditional
`UPDATE … WHERE used_at IS NULL RETURNING`; `PutKeyMaterial` is `ON CONFLICT DO NOTHING` →
`ErrConflict` on zero rows; `DeleteAgentKey` drops the key and its grants in one transaction;
`AgentRegistryStore` (Phase 19, migration `0008_agent_registry`: `purpose`, `kind`,
`environment`, `retired_at` on `agent_keys`): `UpdateAgentKeyContext`, `SetAgentKeyOwner`,
`RetireAgentKey` (one transaction: `retired_at`, `disabled`, the sentinel hash, the grants
deleted; `ErrConflict` when already retired, `ErrNotFound` when unknown; both stores refuse an
empty hash in `GetAgentKeyByTokenHash`); `SettingStore` (Phase 22, migration `0009_settings`:
`settings(key, value, updated_at)`): `GetSetting` (`ErrNotFound` when unset) and `PutSetting`
(`ON CONFLICT DO UPDATE`, the last writer wins, which is what a cluster-wide switch needs) and
`SwapSetting(key, old, value)` (one conditional statement, `ErrConflict` unless the key holds
`old`, absent for `""`), which the signer lineage uses (gap G43);
`GrantLifecycleStore` (Phase 23, migration `0010_grant_expiry`: `expires_at`, `granted_by`,
`justification`, `last_used_at` on `target_grants`, a partial index on `expires_at`):
`TouchGrant`, `SweepExpiredGrants` (one `DELETE … WHERE expires_at <= now RETURNING`, so two
replicas sweeping at once never both claim a row), `DeleteGrantFor(targetID, agent)`;
`CreateGrant` persists the new fields and `ListGrants` returns them (memstore clones the time
pointers, as for keys);
`AuditCountStore` (Phase 24, migration
`0011_audit_count_index`: `audit_events (actor, action, ts)`): `CountAuditActions`, the
primary-trail twin of `CountChainActions`, by actor and action set over a window;
`ReviewStore` (Phase 25, migration `0012_reviews`: `reviews(kind, subject_id, certified_by,
certified_at, until, note)`, primary key `(kind, subject_id)`): `PutCertification` (upsert: the
latest decision holds) and `ListCertifications(now)` (rows whose `until` is still ahead, by kind
then id); findings are never stored;
`AgentBindingStore` (Phase 26, migration `0013_agent_identity`: `issuer`, `subject` on
`agent_keys`, one live binding per pair by a unique partial index on `retired_at IS NULL`):
`GetAgentKeyByBinding(issuer, actorIssuer, subject)` (since Phase 62 and migration `0046_actors`
the binding is a triple: `actor_issuer` is '' for a subject of the issuer's own, and the index
is over all three, §2.40); `CreateAgentKey` fills the `bound:<id>` sentinel into `token_hash` from
the sequence in the insert itself (`store.BoundTokenHash`, `AgentKey.Bound`), so a bound row
never resolves through the key path and no placeholder ever sits in the UNIQUE column;
`RewrapStore` (Phase 29, no migration): `Rewrap(fn)` visits every vault envelope the store holds
(`credentials.secret_enc`, `key_material.value`, `call_outcomes.sealed`, and since Phase 32 `call_results.sealed`, paged by call id inside the same transaction, `RewrapItem.SessionID` carrying the run) as a `RewrapItem` carrying the
identifiers its AAD derives from, writes back what `fn` returns and nothing for an unchanged token;
pgstore runs the walk in one transaction (`FOR UPDATE`, each table read in full before it is written),
memstore applies the replacements only after every call succeeded, so an error leaves every token as it was; `VaultTokens(fn)` walks the same envelopes read-only (no transaction, no `FOR UPDATE`, paged by key), which the start-up check uses so a restarting replica never blocks a live one (gap G48);
`DelegationStore` (Phase 31, migration `0015_delegations`: the `delegations` table with a unique
`token_hash` and an index on `expires_at`, plus `actor_chain` and `owners` on `parked_calls`):
`CreateDelegation` (`ErrConflict` on a duplicate hash), `GetDelegation`, `GetDelegationByTokenHash`
(an empty hash is `ErrNotFound`), `ListDelegations` (oldest first), `RevokeDelegation` (one
conditional `UPDATE … WHERE revoked_at IS NULL`; `ErrConflict` when already revoked, `ErrNotFound`
when unknown) and `SweepExpiredDelegations` (one `DELETE … RETURNING`); no vault envelope, so
`Rewrap` is unchanged;
`CallResultStore` (Phase 32, migration `0016_call_results`: `call_results(call_id PK, session_id, agent, tool, result_sha256, result_bytes, sealed, created_at, expires_at)`, an index on `expires_at`): `PutCallResult` (a plain insert returning `created_at`; a second row for a call is `23505` → `ErrConflict`), `GetCallResult` (whatever the expiry; readers apply `Live`), `SweepCallResults(now)` (one `DELETE … WHERE expires_at <= now`, the count from the command tag, so two sweeping replicas never both count a row);
migration `0017_target_allow` (Phase 33): `allow TEXT[] NOT NULL DEFAULT '{}'` on `targets`, read
back as nil when empty so both stores answer alike (storetest `httpTarget`);
migration `0024_k8s_targets` (Phase 40): `ca TEXT NOT NULL DEFAULT ''` on `targets` (`targetCols`)
and `namespaces TEXT[] NOT NULL DEFAULT '{}'` on `target_grants` (`grantCols`, so the expiry sweep
returns them too), the empty array read back as nil (storetest `k8sTarget`); no new method;
migration `0032_oauth_login` (Phase 48): on `credentials`, `revoke_url`, `oauth_resource` and
`for_user` (`TEXT NOT NULL DEFAULT ''`) and `connected_at TIMESTAMPTZ` (`credCols`, `scanCred`),
with the partial unique index `credentials_oauth_login (target_id, for_user) WHERE kind =
'oauth_login'` (one login per target and user, whichever replica is asked; memstore refuses the
same in `CreateCredential`); on `targets`, `user_login BOOLEAN NOT NULL DEFAULT false`; and the
table `oauth_logins(state_hash PK, credential_id REFERENCES credentials ON DELETE CASCADE,
started_by, expires_at, used_at, created_at)` with an index on `expires_at`.
`OAuthLoginStore`: `CreateOAuthLogin` (`ErrNotFound` for a missing credential, `ErrConflict` for
a duplicate hash), `ConsumeOAuthLogin(stateHash, now)` (one conditional `UPDATE … SET used_at
WHERE … expires_at > now AND used_at IS NULL RETURNING`: exactly one caller gets the row;
unknown, expired and spent are one `ErrNotFound`), `ConnectCredential(id, oldEnc, newEnc, scope,
at)` (one conditional `UPDATE` on the envelope read and on `connected_at IS NULL`), and
`SweepOAuthLogins(now)` (one `DELETE … RETURNING`). The pending row holds no secret; memstore
clones `ConnectedAt` on every read; storetest `oauthLogin` (§2.32);
migration `0034_user_subjects` (Phase 50): the table `user_subjects(id BIGSERIAL PK, user_id
REFERENCES users ON DELETE CASCADE, issuer, subject, created_by, created_at, UNIQUE (issuer,
subject))` with an index on `user_id`, and `for_user_issuer TEXT NOT NULL DEFAULT ''` on
`parked_calls` (`parkedCols`) and `delegations` (`delegationCols`), read and written as
`SessionUserIssuer`. `UserSubjectStore`: `BindUserSubject` (the foreign key answers
`ErrNotFound` for a missing user, the unique pair `ErrConflict` for a subject already bound, to
anyone), `UnbindUserSubject(userID, id)` (one `DELETE … WHERE id AND user_id`: another user's
binding is `ErrNotFound`), `UserBySubject(issuer, subject)` (a join; both halves compared
exactly) and `ListUserSubjects` (by id). memstore deletes a user's bindings in `DeleteUser`, as
the cascade does; `Reset` truncates the table; storetest `userSubject` (§2.33). `0033` names no
file (Phase 49 changed no schema);
migration `0035_credential_user_issuer` (Phase 51, gap G61): `for_user_issuer TEXT NOT NULL
DEFAULT ''` on `credentials` (`credCols`, `scanCred`, both `CreateCredential` inserts), read and
written as `Credential.ForUserIssuer`, and `credentials_oauth_login` rebuilt on `(target_id,
for_user_issuer, for_user) WHERE kind = 'oauth_login'`: one login per target and person, the same
`sub` under two issuers being two people (memstore's `CreateCredential` compares the pair). A
login connected before it carries `''`; storetest `loginIssuer`;
migration `0036_signin` (Phase 52): `proven_at TIMESTAMPTZ` on `user_subjects` (`userSubjectCols`,
`scanSubject`; `UserSubject.ProvenAt`, `Made()` = `stated` | `proven`) and the table
`signin_states(state_hash PK, browser_hash, user_id REFERENCES users ON DELETE CASCADE, issuer,
expires_at, used_at, created_at)` with an index on `expires_at`. `UserSubjectStore` gains
`ProveUserSubject(userID, issuer, subject, by, at)` (one transaction holding the pair's row `FOR
UPDATE`: no row → insert, `created`; the same user's → `proven_at` set, `upgraded` or `again`;
another user's statement → deleted and the new row inserted, `replaced`; another user's proof →
`ErrConflict`; a missing user → `ErrNotFound`; the answer, `store.Proof`, carries the row that
stood before), `RestoreUserSubject(proof)` (delete the proof's row and re-insert the one before
under its own id, in one transaction) and `ProvenAt(username, issuer)` (the latest `proven_at`,
`ErrNotFound` for none). `SignInStateStore`: `CreateSignInState` (`ErrNotFound` for a missing user,
`ErrConflict` for a duplicate hash), `ConsumeSignInState(stateHash, now)` (one conditional `UPDATE
… SET used_at WHERE … expires_at > now AND used_at IS NULL RETURNING`), `SweepSignInStates(now)`.
memstore deletes a user's sign-ins in `DeleteUser`; `Reset` truncates the table; storetest
`subjectProof` and `signInState` (§2.34);
migration `0037_login_browser` (Phase 53): `browser_hash TEXT NOT NULL DEFAULT ''` on
`oauth_logins` (`loginCols`, `scanLogin`, `CreateOAuthLogin`), read and written as
`OAuthLogin.BrowserHash`; a login pending across the upgrade keeps `''` and cannot complete;
storetest `oauthLogin` round-trips it;
migration `0039_modern_runs` (Phase 55): `modern_runs (run_key PK, run_id, last_at)`, indexed
on `last_at`. `ModernRunStore`: `TouchModernRun(key, fresh, now, idle)` is one `INSERT … ON
CONFLICT DO UPDATE` that keeps the row's run while `last_at > now-idle`, takes `fresh` otherwise,
and moves `last_at` only forward (`GREATEST`), so racing touches agree on one run;
`SweepModernRuns(before)` deletes the idle ones. storetest `modernRun`;
migration `0031_session_user` (Phase 47): `for_user TEXT NOT NULL DEFAULT ''` on `parked_calls`
(`parkedCols`) and on `delegations` (`delegationCols`, so the sweep returns it), read and written
as `SessionUser`; the column is not named `session_user` because `SESSION_USER` is a reserved
word in PostgreSQL and, unquoted in a select list, is the database login; no new method;
storetest `sessionUser` (§2.31);
migration `0030_target_disabled` (Phase 46): `disabled_at TIMESTAMPTZ`, `disabled_by` and
`disabled_reason TEXT NOT NULL DEFAULT ''` on `targets` (`targetCols`); `Target.DisabledAt`,
`DisabledBy`, `DisabledReason` (omitted from JSON when unset) and `Target.Disabled()`;
`TargetStore.DisableTarget(id, at, by, reason)` and `EnableTarget(id)`, each one conditional
`UPDATE` on the state it leaves (`… WHERE id AND disabled_at IS NULL` / `IS NOT NULL`):
`ErrConflict` when the target is already there, `ErrNotFound` when it is gone
(`pgstore.targetSwitched`); memstore clones the time pointer on every read; storetest
`targetDisabled` (§2.30);
migration `0019_credential_template` (Phase 35, `template` on `credentials`, `credCols` in pgstore; storetest `credentialTemplate`) carries an `ephemeral_role` credential's template, no new method;
`CredentialRotationStore` (Phase 36, migration `0020_credential_rotation`: `rotated_at TIMESTAMPTZ` on `credentials`, `credCols` in pgstore): `RotateCredentialSecret(id, oldEnc, newEnc, at)`, one conditional `UPDATE … SET secret_enc, rotated_at WHERE id AND secret_enc = oldEnc` (`ErrConflict` when the row holds another envelope, `ErrNotFound` when it is gone); memstore clones the time pointer on every read; storetest `credentialRotation`. The rotation lease lives in the settings table (`credential_rotation.<id>`), no new table;
`ApprovalLinkStore` (Phase 38, migration `0022_approval_links`: `approval_links(jti PK, call_id, approver, expires_at, used_at, created_at)`, indexes on `call_id` and `expires_at`): `CreateApprovalLink` (`ErrConflict` on a duplicate JTI), `PeekApprovalLink` (known, unexpired and unused, else `ErrNotFound` whatever the reason), `ConsumeApprovalLink` (one conditional `UPDATE … SET used_at WHERE jti AND expires_at > now AND used_at IS NULL RETURNING`: one winner across replicas), `DeleteApprovalLinks(call)`, `SweepApprovalLinks(now)` (one `DELETE … WHERE expires_at <= now`); no vault envelope, so `Rewrap` is unchanged; storetest `approvalLinks` (twenty concurrent spends, one winner);
`AuditStreamStore` (Phase 39, no migration): `ListAuditAfter(after, limit)` reads the trail forward, oldest first, clamped as `ListAudit`, and never past a row still committing: memstore appends under its lock, so every id is visible when it exists; pgstore draws ids from `audit_events_id_seq` before the row commits, so it walks the rows in id order and stops at the first gap whose next row is younger than `store.AuditSettle` (10 s, measured on the database clock against the row's `ts`), passing an older gap as an id no row will use (a rolled-back insert); `AuditBacklog(after, max)` counts the rows above a cursor (capped) and returns the head id; storetest `auditStream`, pgstore live `TestAuditStreamInFlight`;
`23505` → `ErrConflict`, `23503`/`ErrNoRows` → `ErrNotFound`. `Reset` truncates everything (the
suite only). **storetest** (`storetest.Run(t, open)`) is the contract both implementations pass.

### 2.3 `auth` ✅

Roles `admin`, `approver`, `auditor` (humans; `ParseRole`) and `agent` (non-human; assigned only by
`agentid`). Capabilities: `read_inventory`, `manage_targets`, `manage_credentials`,
`manage_agents`, `manage_users`, `read_audit`, `approve`, `call_tool`. The matrix:

| Role | Capabilities |
|---|---|
| admin | all human capabilities |
| approver | read_inventory, read_audit, approve |
| auditor | read_inventory, read_audit |
| agent | read_inventory, call_tool |

`Principal{Name, Role, Groups, Bootstrap}`; `Can(cap)`; `ApproverGroups()` = name + role + groups. `Resolver.Resolve(ctx, key)` accepts the bootstrap
`PAM_API_KEY` (constant-time compare → admin) or a per-user token looked up by SHA-256.
`TokenHash(s)` is the one hashing function for every bearer PAMvMCP stores.

### 2.4 `api` ✅ (admin REST; agent surface from Phase 2)

`http.ServeMux` method patterns. `authz(cap, handler)` resolves `X-API-Key` (or
`Authorization: Bearer` for human tokens), checks `principal.Can(cap)`, and sets the actor for
audit. Routes (final set grows per phase):

| Route | Capability | Phase |
|---|---|---|
| `GET /healthz` (liveness), `GET /readyz` (liveness + store ping; 503 when unreachable) | — | 0/1, 16 |
| `GET /`, `GET /console` (the 5250 console; admin listener only) | — (the page; its API calls carry the key) | 6 |
| `GET/POST /api/targets`, `GET/DELETE /api/targets/{id}` | read_inventory / manage_targets | 1 |
| `GET/POST /api/targets/{id}/credentials`, `DELETE /api/credentials/{id}` | read_inventory / manage_credentials | 1 |
| `POST /api/credentials/{id}/rotate` (a `password` on an ssh or postgres target changed on the target and in the vault; 409 another kind or a rotation in flight, 502 the target refused or the proof failed, with `stage` and `state`; 503 when the start cannot be recorded) | manage_credentials | 36 |
| `GET/POST /api/targets/{id}/grants`, `DELETE /api/grants/{id}` | read_inventory / manage_agents | 1 |
| `GET/POST /api/agents`, `POST /api/agents/{id}/disable\|enable\|rotate`, `DELETE /api/agents/{id}` | manage_agents | 1, 17 |
| `GET /api/targets/{id}` | read_inventory | 1 |
| `GET/POST /api/users`, `POST /api/users/{id}/rotate`, `DELETE /api/users/{id}` | manage_users | 1, 17 |
| `POST /api/users/{id}/subjects` (`{issuer, subject}` → 201 the binding; 400 a malformed pair, 404 no such user, 409 an issuer not declared `delegation: user` or a subject already bound, 503 the trail is down and nothing was bound), `DELETE /api/users/{id}/subjects/{sid}` (200; 404 no such binding of that user; 503 the trail is down and the binding was kept). When the undo fails as well, the 503 says that the binding may stand (or may be gone) with no record of it (gap G62). `GET /api/users` lists each human's `subjects` | manage_users | 50 |
| `GET /api/audit` | read_audit | 1 |
| `GET /api/me` (since Phase 52 also `signin_issuers`, the issuers a human may prove a subject at, and `subjects`, their own bindings with `made`; neither for the bootstrap key) | any | 1 |
| `POST /api/me/logins` (`{target, issuer?, subject?, client_id?, client_secret?, scope?, authorization_server?}` → 200 the start's answer and the `pamvmcp_login` cookie; 403 the bootstrap key or no user row, 409 a shared target or no proven account that fits, 400 several) and `DELETE /api/me/logins/{id}` (204 revoked at the server and deleted; 404 not a login of the caller's own). `POST /api/targets/{id}/oauth/start` is 409 on a `user_login` target and its `user` and `issuer` are retired (400) | read_inventory | 53 |
| `POST /api/me/subjects/prove` (`{issuer?}` → 200 `{authorization_url, issuer, expires_at, redirect_uri}` and the `pamvmcp_signin` cookie; 403 the bootstrap key or a human with no row, 409 no issuers, no `PAM_PUBLIC_URL`, or an issuer that declares no `signin:`, 400 several sign-in issuers and none named, 502 the provider's discovery document refused) and `GET /api/signin/callback` (no authz: the state and the cookie; 200 proven, 403 another browser, 404 a state forged, spent or expired, 409 a subject another human proved, 502 a refused consent, code or ID token, 503 the trail down and the proof undone) | read_inventory / none | 52 |
| `POST /mcp`, `GET /mcp` (405), `DELETE /mcp` | agent bearer (`agentAuth`) | 2 |
| `GET /api/approvals`, `POST /api/approvals/{id}/approve\|deny` (`{"reason"}` optional; 404 unknown or expired, 403 not an approver or four-eyes, 409 the agent is no longer valid or the kill switch holds, 503 the decision could not be chained (nothing ran) or its outcome could not be stored (it ran; G53)) | approve | 4 |
| `GET /api/approvals/{id}/decide?t=` (the call and a form, HTML or JSON; decides nothing), `POST /api/approvals/{id}/decide?t=` (`{decision: approve\|deny, reason}`, form or JSON; a denial needs a reason); served only with `PAM_APPROVAL_LINKS`; a bad link is one `404` | the link itself (a signed, single-use token minted for one human) | 38 |
| `POST /api/targets/{id}/pin` (discover + pin; 502 when the upstream refuses), `GET /api/targets/{id}/tools` | manage_targets / read_inventory | 5 |
| `GET /api/audit/verify[?min_last_id=]` (409 when not OK; paged walk), `GET /api/audit/head`, `GET /api/audit/chain?after=<id>&limit=` (clamped, oldest-first), `GET /api/audit/ocsf` | read_audit | 8, 16 |
| `GET /api/runs[?limit=]`, `GET /api/runs/{session}` | read_audit | 11 |
| `GET /api/siem/status` (the export's cursor, head, rows behind and leader from the store, this replica's last success and last error; `{"enabled":false}` when off; 503 when the store cannot be read) | read_audit | 39 |
| `GET /api/runs/args/{hash}` (full arguments behind a chain row's `args_sha256`, digest re-verified) | read_audit | 13 |
| `GET /api/runs/{session}/results/{call}` (a retained result, re-verified against the executed chain row; 404 not in that run / unknown / past retention, 409 does not open, 503 when the read cannot be audited) | read_audit | 32 |
| `POST /api/killswitch` (`{engaged, reason}`; 400 without a reason to engage, 409 when already in that state, 503 with the state put back when the trail is down, or saying that it may stand unrecorded when it could not be put back, gap G62), `GET /api/killswitch` (the stored state, for the banner), `POST /api/agents/{id}/kill` (`{reason}`; suspends the key, withdraws the parked calls, 409 when retired) | approve / read_inventory / approve | 22 |
| `POST /api/policy/evaluate` (`{agent, tool, args}` → the live verdict; `refused` = stopped before policy; 404 unknown agent), `POST /api/policy/simulate` (`{policy, since, limit}` → a candidate replayed over the recorded verdict rows; 400 on a bad candidate, the live engine untouched) | read_audit | 20 |
| `GET /api/risk` (every agent's score, highest first), `GET /api/agents/{id}/risk` (one agent's signals; 404 unknown) | read_audit | 24 |
| `GET /api/discovery/k8s` (the labelled workloads by service account, classed against the registry; 404 when off, 502 when the API server refuses), `POST /api/discovery/k8s/register` (`{namespace, service_account, name?, owner, …}`; binds a service account a labelled pod runs under now; 409 when none does, 400 outside `PAM_K8S_NAMESPACES` or an unusable label without a name) | manage_agents | 37 |
| `GET /api/delegations[?agent=]` (every row not yet swept, with `status`; the bearer never), `POST /api/delegations/{id}/revoke` (`{reason}`; 404 unknown, 409 already revoked; withdraws the parked calls of it and of everything nested under it; 503 when the trail is down, the revocation standing) | read_audit / approve | 31 |

### 2.5 `agentid` ✅

`Identity{AgentName, OnBehalfOf, KeyID, ExpiresAt, AgentKind, Environment, Kind}` (`AgentKind` and `Environment` are the registry context read from the key row, Phase 19; `Kind` is `key` or `jwt`, Phase 26; never from the call); `Subject()` = `agent-key:<id>` (what sessions and resume tokens bind to), with `;user=<user>` appended when a human is behind the session (`Identity.User`, Phase 47, §2.31); `Verifier.Verify(ctx, bearer)`.
`StaticVerifier` hashes the bearer and looks it up; disabled, expired and unknown keys all
return the same `ErrUnauthenticated` (no oracle). `last_used_at` is stamped best-effort.
`JWTVerifier` (Phase 26) hands the bearer to `jwtid` (§2.15) and resolves the verified
`(issuer, subject)` with `GetAgentKeyByBinding` under the same `Active()` and dormancy rules;
`Chain(static, jwt)` tries the JWT verifier first for a bearer with exactly two dots and the
static one first otherwise, then the other, so a refusal is the refusal of both and nothing
about the shape is trusted beyond the order. `KindOf(row)` is the kind a key row would carry
(used by `evaluate`). A JWT identity's `ExpiresAt` is the earlier of the key's and the token's
(Phase 31), so nothing derived from it outlives the token.

**Delegated identities (Phase 31, `delegation.go`).** `NewDelegationToken` = `pamd_` + 64
lowercase hex (no built-in redaction pattern can match it). `DelegationVerifier.Verify` hashes a
`pamd_` bearer, loads the row and calls `ResolveDelegation`: every link from the row up through
`ParentDelegation` live, at most `MaxDelegationDepth` (3) links, each ancestor's `Child` equal to
the link below's `Parent`, the chain as long as the ancestry plus one, and every agent named in
`ActorChain` active (`AgentKey.Active`) — so disabling, killing, suspending or retiring any agent
above the child, or revoking or expiring any link, refuses the bearer on every replica at its next
request; nothing is cached. `DelegatedIdentity` builds `Identity{AgentName: child, KeyID: child's
key, AgentKind/Environment: the child's, Kind: "delegated", Delegation, Delegator, ActorChain,
Tools, Owners (every agent's owner, deduplicated case-insensitively), OnBehalfOf: the root agent's
current owner, ExpiresAt: the earlier of the row and the child's key}`; `Subject()` is
`delegation:<id>` (`DelegationOf` reads it back), so sessions, parked calls and resume tokens bind
to the one delegation. `MayUse(tool)` (nil `Tools` = every tool), `Delegated()`, `Chain()`
(`a>b`). `CheckDelegation(id)` is the decision-time re-check. `WithDelegations(next, d)` sends a
`pamd_` bearer to `d` first and then to `next`, and anything else to `next` alone; `api.New`
wraps `Options.Agents` with it whenever the front door is on.

### 2.6 `auditchain` ✅

`HMAC-SHA256(key, prevHMAC || canonical(actor, on_behalf_of, action, detail, scope[, session_id, client]))` — the two run fields are appended whenever either is set, so rows written before Phase 11 keep their five-field form and a seven-field array never collides with a five-field one (the comment in migration `0005_chain_runs.sql` saying the columns are not covered predates Phase 12 and is left as written, since migrations are never edited). The timestamp is recorded but not covered, so a database precision round-trip cannot break the
chain. `Head()` returns the latest HMAC signed with ed25519 (`/api/audit/head`, Phase 8);
`Verify` walks oldest-first in pages of 1000 (`ListChainAfter`) and reports the first broken id. The HMAC key and the signer seed
come from custody (`cmd/pam-broker/custody.go`): `KeyMaterial` rows `audit_hmac_key` and `audit_sign_seed`, vault-sealed under `KeyMaterialAAD`, created insert-if-absent so racing replicas converge. `PAM_AUDIT_HMAC_KEY` seeds custody on first start and must agree with it afterwards.
**Signer rotation (Phase 29).** `SetSignKey` switches the head signer under the chain's lock (rows and the HMAC key are untouched);
`SignHandover(next)` is the current signer's ed25519 signature over `"pamvmcp-signer-handover\x00" || next`, checked by `VerifyHandover(prev, next, sig)`.
`api/signer.go` drives it: `POST /api/audit/signer/rotate` seals a fresh seed as `KeyMaterial` `audit_sign_seed.<kid>`, appends the chain row
`audit.signer_rotated` (`kid:`, `public_key:`, `previous_kid:`, `name:`, `handover_sig:`), and writes the lineage to the setting `signer_lineage`
(`[{name, kid, public_key, from_id, at, by, handover_sig}]`, oldest first; the root is the custody seed from row 0). `syncSigner` runs before every
head signature: at most once a second it re-reads the lineage and, when the current entry is not the seed this replica signs with, opens it from
key material, checks its public key against the lineage and switches. A concurrent rotation loses on the key-material insert (409). `GET /api/audit/head`
returns the lineage beside the head, so an archived head is checked against the key current at its `last_id`.

### 2.7 `policy` ✅

```yaml
rules:
  - id: <string, required>
    tool: <name | omitted = every tool>
    agents: [<presenting identity>...]     # optional narrowing
    not_agents: [<identity>...]            # optional exclusion
    when:
      args.<field>: <value> | {not|in|not_in|present|gte|gt|lte|lt}
      caller.<agent|on_behalf_of|identity_kind|agent_kind|environment|delegator|actor_chain>: <same operators>   # agent_kind/environment absent when unset (Phase 19); delegator/actor_chain absent unless delegated (Phase 31)
    effect: allow | deny | require_approval
    approvers: [<group>...]                # required on require_approval
    ttl_seconds: <int>                     # require_approval only; narrows PAM_APPROVAL_TTL_MIN
    scope: "<template with {arg}>"         # rendered into the audit record; a missing arg denies
    reason: <string>
```

`Load` rejects unknown keys and operators, a `require_approval` with no approvers, a
`ttl_seconds` on any other effect, a `when` naming an unknown `caller.*` attribute, and a rule
whose `tool` is reserved (`ReservedTool`: `ToolCollectResult`, `ToolWithdrawCall`; Phase 45, §2.29).
`Evaluate(caller, tool, args) Decision`. `MayEverAllow(caller, tool)` drives `tools/list`.
`Caller.Delegator`/`Chain` (Phase 31): `caller.delegator` is the agent that delegated,
`caller.actor_chain` the chain as `a>b>c`, both absent for a caller with its own credential;
`caller.identity_kind` is `delegated` for such a caller; `not_agents` excludes the presenter, the
accountable owner and **every agent in the chain**, so an exclusion cannot be escaped by delegating.

### 2.8 `broker` ✅

`Tool` interface: `Name()`, `Description()`, `InputSchema() map[string]string` (`"string"`,
`"int"`, `"bool"`, trailing `?` = optional), `Capability()`, `Execute(ctx, principal, args)`.
`ProcessCall` order: tool-name shape (`^[A-Za-z0-9_-]{1,64}$`, else `failed` before any work, the name clipped to 64 runes wherever it is kept; a well-formed unknown name is still a policy denial) → kill switch (Phase 22: while the getter installed by `WithKillSwitch` reports engaged, `denied` with `kill switch engaged: <reason>`, chained and fail-closed like every verdict; `Resume` and `WithdrawByToken` answer `failed` without spending the token and the front door records nothing for them, `IsKillSwitchRefusal`; `Decide` chains `approval.refused reason:kill-switch` and returns `ErrKillSwitch`) → arg-size cap → full arguments stored by digest (fail closed; before every gate below, so a call refused by one of them still has its arguments behind its `args_sha256`; a malformed tool name, a kill-switch stop and arguments over the cap are chained with a digest and nothing stored, by design, gap G52) → delegated subset (Phase 31: a delegated identity naming a tool outside its `Tools` is `denied` with `tool not delegated to this agent`, chained, before policy is consulted; `ToolsFor` hides the same tools; since gap G52 this gate comes after the next two, so the refused call's arguments are stored) → `ValidateArgs` (undeclared / missing / mistyped / empty
string refused) and the tool's `ArgChecker` → `policy.Evaluate` → capability
backstop → `tool_call.requested` to the chain (fail closed) → `Execute` under
`context.WithoutCancel` + `WithExecTimeout` (10m; everything recorded after the tool returns runs under `broker.Settled`, 30 s and detached too, gap G50), with an `opened` holder in the context that tools fill through `MarkOpened` as they decrypt → **redaction** (Phase 21: `redact.Exact` on an error message; `redact.Set.ScrubValue` on the result, the opened values first and then the patterns; the holder is emptied as the tool returns; the count lands in `Outcome.Redactions`, on the executed row as `redactions:N`, and in the `WithOnRedacted` hook when N > 0; the set comes from `WithRedactor`, a getter so a reloaded file is seen on the next call, and is `redact.Builtin()` when none is installed) → `capResult` (strings shortened, then
array/object fields dropped and listed under `dropped`) → `tool_call.<status>`. The outcome cache
keeps status only, never results. Status vocabulary: `executed`,
`denied`, `pending_approval`, `failed`, plus `withdrawn`/`resumed` as actions. Parked calls live
in the store (`broker.ApprovalStore` = resume tokens + parked calls + outcomes; `maxParked` 1024
via `CountParkedCalls`; `SweepExpiredParked` on every replica); resume tokens are stored by hash
(`store.ResumeToken{JTI, CallID, Subject, ExpiresAt, UsedAt}`), bound to `Identity.Subject()`,
peeked while the call is parked and consumed atomically once decided. A decided outcome is
sealed by the `Sealer` (the vault) under `CallOutcomeAAD` and stored until collected; `Resume`
opens it, consumes the token, deletes the row (delivered once). Between the claim and the stored
outcome `Resume` answers `pending_approval` ("decided; executing"); `storeOutcome` extends both
the outcome and the token (`ExtendResumeToken`, never earlier) to at least now + grace
(`WithApprovalGrace`, 5m). `maxParkedPerAgent` (32) beside `maxParked` via
`CountParkedCalls(subject)`. The `pending_approval` row is fail-closed like `requested` (G35): if it cannot be written the call is un-parked and refused (`audit log unavailable; call refused`) with no token; `withdrawn` and `resumed` are best-effort because the claim and the spend they record have already happened and the sealed outcome settles the call. `Decide(callID, Approver,
approve, note)` returns the outcome with `Agent` set (the REST response and the primary-trail row name it; the sealed copy the agent collects does not, G36) and gates in order: live → `approverPermitted` (admin, or a group of the rule's) →
four-eyes (`EqualFold(approver, owner)`, no admin exception) → **claim** (`DeleteParkedCall`;
`ErrNotFound` = another decider won) → `revalidate` → execute via the same `execute` path an
allow takes, with `WithApproved(ctx, approver)` → `storeOutcome`. Errors:
`ErrNoSuchApproval` 404, `ErrNotApprover` / `ErrFourEyes` 403, `ErrAgentInvalid` 409, `ErrKillSwitch` 409 (Phase 22; the call stays parked).
`effectiveTTL` = `PAM_APPROVAL_TTL_MIN` narrowed by the rule's `ttl_seconds`.

`ParseFields(detail)` (Phase 20, `fields.go`) is the inverse of `Field`: it reads a
`key:value key:"quoted" args:{…}` detail back into a map, unquoting exactly what `Field` quoted
and keeping the braced args summary raw, so a reviewer tool and the policy replay share one
quoting; a malformed tail ends the parse without a panic. `CallerOf`, `ArgCap` and
`ValidToolName` expose the caller projection, the argument cap and the name shape `ProcessCall`
applies, so `api/simulate.go` judges a would-be call the way a real one is judged.
`api/simulate.go`: `evaluatePolicy` rebuilds the identity from the stored key row (never from the
request), applies the cap and the schema gate, then `Engine.Evaluate`; `simulatePolicy` loads the
candidate with `policy.Load`, walks `ListChainAfter` in pages of 500 over the `verdictActions`
rows (`requested` without `approver:`, `denied`, `pending_approval`), fetches the arguments by
`args_sha256`, and compares effects; both audit under the human and never touch the chain.

**Delegation in the broker (Phase 31).** `execute` hands `Execute` a context carrying the
identity and the call id (`withCaller`; read with `IdentityOf(ctx)` and `CallIDOf(ctx)`), so
target tools intersect the grants of the whole chain and `delegate` reads the authority it hands
on. `chainEvent` and `chainApproval` append `actor_chain:a>b` (bare: built from validated names) to
every row of a delegated call, HMAC-covered with the detail. `park` stores `ActorChain` and
`Owners`; `identityOf` rebuilds `Delegation` (from the subject), `Kind`, `ActorChain`, `Delegator`
and `Owners`, so the decision-time revalidator re-walks the delegation and the approved execution
intersects the same grants. Four-eyes refuses `p.Owner` (the root owner) and every name in
`p.Owners`. `WithdrawAllOf(agent)` now withdraws every parked call whose chain names the agent;
`WithdrawSubjects(subjects)` and the general `WithdrawWhere(match)` serve revocation. A `delegate`
result is `Sensitive` (never cut short, never cached; a parked one rests sealed in the outcome
store until collected). `PendingApproval.ActorChain` shows the chain to the approver.

`WithOnExecuted(fn)` (Phase 32) installs the recording hook: `finish` calls it for every `executed` outcome with a non-nil result that the tool did not mark `Sensitive`, after the chain row, with `Executed{CallID, SessionID, Agent, Tool, Result, SHA256}` where `Result` is `resultBytes(out.Result)`, the same canonical bytes `chainEvent` digests into `result_sha256`/`result_bytes`, so a retained copy hashes to the chain row; direct executions and executions at decision time (`Decide` → `execute` → `finish`) both reach it, and it cannot change the outcome.

`ArgChecker` (Phase 23) is an optional `Tool` extension, `CheckArgs(args) error`, that
`ProcessCall` applies right after `ValidateArgs` and before the digest store and policy: bounds
the type schema cannot express (a window of minutes, a justification's length) refuse the call
as `failed` before anyone is asked to approve it. `withRule(ctx, ruleID)` / `RuleOf(ctx)`
(`rulectx.go`) carry the allowing rule's id into `Execute` the way `WithApproved`/`ApprovedBy`
carry the approver, so a tool that writes a record of its own can attribute it; `withCallID` /
`CallIDOf(ctx)` (Phase 35) carry the call's id, on a direct allow and at decision time alike, so
what a tool creates on a target (an ephemeral role, an `application_name`) joins the chain by it.
`api/tool_jit.go`: `request_access` (needs no grant; the target must exist, `target not
available` otherwise; a live grant already held is returned with `existing: true`; an expired
one not yet swept is replaced; `granted_by` = `ApprovedBy` or `policy:` + `RuleOf`; audits
`grant.jit_issued`) and `release_access` (`DeleteGrantFor`; `no grant to release`; audits
`grant.released`); `api.SweepExpiredGrants(ctx, st, now)` is what main's minute ticker calls
beside `SweepExpiredParked`, auditing `grant.expired` per row under `system`. `grantedTarget`
and `agentTargets` apply `Live(now)`; `grantedTarget` stamps `last_used_at` at most once a
minute. `api.Options.JITMaxMinutes` ← `PAM_JIT_MAX_MIN`.

### 2.9 `mcp` ✅

**Server, the earlier era (Streamable HTTP, revisions 2025-11-25 / 2025-06-18 / 2025-03-26 / 2024-11-05 negotiated by `initialize`):**
`POST /mcp` with a JSON-RPC request or batch; `Accept` may name `application/json` and/or
`text/event-stream` — the server answers `application/json` (a server MAY). `initialize` returns
a `Mcp-Session-Id`; later requests carry it and `MCP-Protocol-Version`; an unknown version is
refused at the transport. `GET /mcp` is 405 (no server-initiated streams yet); `DELETE /mcp`
forgets the replica's cached client provenance. An `initialize` that carries a live session id, alone or inside a batch (`mcp.ContainsMethod`), is 400 (a new run drops the header); a non-`initialize` request without a session is 400; one naming a session another identity opened, forged, or expired is 404 (re-initialize), so a leaked id is useless. **Session ids are stateless (Phase 14):** `random(16) || expiry || revision || HMAC-SHA256(key, …, subject)[:16]`, base64url, under `Options.SessionKey` (main derives it from the chain HMAC key under custody with the label `pamvmcp-mcp-session`), valid 24h from mint, verified by any replica with no shared table; only the declared client name is cached per replica (4096 entries, each clipped to `mcp.MaxClientLen` = 128 runes before it is cached, so every chain and parked-call column that carries it is bounded too; gap G32). Methods: `initialize`, `ping`, `tools/list`, `tools/call`,
`broker/resume {token}` (a PAMvMCP extension: pending while parked, the outcome once decided, then dead), `broker/withdraw {token}` (cancel one's own parked call; the token is peeked, not spent), and the `notifications/initialized` notification. A standard client cannot send the two extensions: the tools `collect_result` and `withdraw_call` are the same operations, answered by the dispatcher inside `tools/call` (Phase 45, §2.29). A batch is at most `mcp.MaxBatch` (32) items, refused whole beyond that. A `tools/call` result is
`{content:[{type:text,text:<json>}], structuredContent:<outcome>, isError}`, where `isError`
is true for `failed` **and `denied`**, and false for `pending_approval`, whose outcome carries
`next`, a sentence naming the tool that collects it (`api.pendingNext`, set by `toolResult`; Phase 45).

**Server, the modern era (MCP 2026-07-28, Phase 55; `mcp/modern.go`, `api/mcp_modern.go`).**
- **Which era.** `modernRequest` sends a request down the modern path when it is one message,
  not `initialize`, and either its `params._meta` names a version other than the earlier ones
  (`mcp.ParseModern`), or its `MCP-Protocol-Version` header names `mcp.Modern`. Everything else
  takes the earlier path above, unchanged.
- **The checks** (`serveModern`):
  - an invalid body is 400 `-32700`;
  - a notification is 202 if its header names the revision, else 400;
  - `mcp.CheckModern` wants `jsonrpc`/`method`, `_meta`'s `protocolVersion` and
    `clientCapabilities` (400 `-32602`), the version equal to `mcp.Modern` (400 `-32022`,
    `mcp.UnsupportedVersion`, whose `data.supported` is `mcp.AllVersions()`), and
    `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `prompts/get` and
    `resources/read`, `Mcp-Name` each present once and equal to the body after `=?base64?…?=`
    decoding (400 `-32020`);
  - then the door's own `before` (the agent door: `scopeRefusal`, `syncUpstreamTools`).
- **Dispatch.** `Handle` on `modernDispatcher`: `agentMethods` (shared with the earlier era,
  under an `mcpRun`) plus `server/discover`, without `initialize`, `notifications/initialized`
  and `ping`.
  - A JSON-RPC error `-32601` is 404, a modern code (`mcp.IsModernCode`), `-32700` or `-32600`
    is 400, any other is 200. A result becomes `mcp.ModernResult` (`resultType: complete`,
    `_meta.io.modelcontextprotocol/serverInfo`).
  - `server/discover` and `tools/list` carry `cacheHints` (`cacheScope: private`; `ttlMs`
    300000 and 0).
  - `tools/call` holds a modern request's `Mcp-Param-*` headers to its arguments under the
    schema of the tool as `listedTools` shows it to this caller (`paramHeaderRefusal` →
    `mcp.CheckParamHeaders`). The headers are mirrored by `x-mcp-header` on a string, integer
    or boolean property reached through `properties` alone (`headerParams`); integers compare
    numerically; a header for a value the body lacks is refused. A tool the caller is not shown
    is not looked at.
- **The run.** `mcpRun{id, client, header}`: `legacyRun` is the session; `modernAgentRun`
  resolves `modernRunOf` only when a call needs it, after the volume check, and a call whose
  run cannot be named is a JSON-RPC internal error, not made.
  - A delegated bearer: `Sessions.RunName("delegation\n"+id)`.
  - A token (`Identity.Token`: `jti:`+issuer+`\n`+jti, else `sha256:` of the bearer; a
    non-string `jti` is read as none, `jwtid.jtiOf`): `RunName("token\n"+subject+"\n"+token)`.
  - A static key: `TouchModernRun(RunKey("key\n"+subject+"\n"+client), NewRunName(), now, 30m)`.

  `RunName` is `run.` + base64url(HMAC-SHA256(session key, "modern-run\0"+material)[:16]),
  `RunKey` the same MAC under another label. A session id never contains `.`, so
  `mcp.IsModernRun` tells the eras apart, and `runViews` marks each listed run `era`.
  `api.SweepModernRuns` (minute ticker) forgets runs idle past 30 minutes.
- **Origin** (both eras, both doors). `originGuard` wraps `/mcp` and `/admin/mcp` (POST, GET,
  DELETE) outside authentication. No `Origin`, or exactly one equal after
  `mcp.NormalizeOrigin` (scheme and host lowered, default port dropped) to an entry of
  `Options.AllowedOrigins` (`PAM_MCP_ALLOWED_ORIGINS`, normalized by `config`), passes. Anything
  else is 403 with a JSON-RPC `-32600` and a `Warn` log.

**Client:** `NewClient(ClientConfig{Timeout, CA, AllowHTTP, Eras}, url, header)`, `Initialize`, `ListTools`, `CallTool`, `Close`; TLS 1.2+ verified against the system roots or `PAM_UPSTREAM_CA`; `http://` refused unless `PAM_UPSTREAM_ALLOW_HTTP`; redirects never followed (a 3xx could move the injected credential); `Accept: application/json, text/event-stream` and both response forms parsed; bodies bounded at 8 MiB; the upstream's `Mcp-Session-Id` kept per client in the earlier era.

**The client is dual-era** (Phase 55). `api.New` gives `Options.Upstream` one shared `mcp.Eras`
(remembered per endpoint, the URL without its query; at most 4096). `Initialize`:
- **Remembered modern:** speak it at once (`assumed`). The first answer confirms it; or, when
  it says the upstream is of the earlier era (`fromEarlierEra`), `call` runs
  `initializeLegacy` and sends the refused request once more.
- **Remembered legacy:** `initializeLegacy`. A JSON-RPC refusal of it means the upstream moved
  on: discover again.
- **Otherwise:** `discover` (`server/discover`; `errEarlierEra` when only earlier versions are
  listed). `fromEarlierEra` is true for:
  - a `-32022` whose `supported` lists a revision spoken (`RPCError.speaksLegacy`);
  - a JSON-RPC error outside the modern range;
  - an `HTTPError` 400, 404 or 405.

  A modern error is returned as is. Then `initializeLegacy` with `Latest` (2025-11-25),
  accepting any of `Supported`.

`post` returns 400, 404 and 405 with their bodies, `send` decodes them into `RPCError{Status,
Code, Message, Data}` or `HTTPError{Status}`. Modern requests carry
`mcp.RequestMetaFor("pamvmcp-gateway", "1")` in `_meta`, the version, `Mcp-Method`, and for
`tools/call` `Mcp-Name` and `ParamHeaders` from the schema `ListTools` kept for that name; no
session. A modern result's `resultType` must be absent or `complete` (`input_required` and
unknown kinds are errors). `ListTools` follows `nextCursor` (at most `maxPages` = 64, in both
eras) and, in the modern era, drops a tool `ValidHeaderAnnotations` refuses.

Tool names are `^[A-Za-z0-9_-]{1,64}$`; upstream tools are `<target>__<tool>` (the composite must fit 64 chars, else the tool is skipped and counted), so a target name may not contain `_`. `broker.RawSchemaTool` lets a tool carry a real JSON Schema: `ValidateArgs` enforces `required`, `type`, `enum`, nested objects, array `items`/`maxItems`, `minimum`/`maximum`, `minLength`/`maxLength`, validates undeclared properties against an `additionalProperties` sub-schema (refused unless `true` or a sub-schema); `broker.UnsupportedSchema` names any keyword the gate cannot evaluate (including `items` in its array form, reported as `items[]`, G37) and `discoverPins` skips such tools (`upstream.tool_skipped`); `JSONSchema` advertises the schema verbatim. `api.upstreamTool.Execute`: grant → `forward`: `upstreamClient` (`injectedHeader`, shared with `http_call` since Phase 33: decrypt bearer/header into a header, or for an `oauth_client` credential mint the bearer through `oauthcc` (§2.16) with the secret and the token both marked opened and both added to the redactor; one credential per mcp target) → live `tools/list` → hash compare with the pin (mismatch: unregister, `upstream.tools_drifted`, refuse) → `CallTool` → result `{upstream, tool, is_error, content, structured_content}`. When the bearer was minted and the upstream answers `mcp.ErrUnauthorized`, `Execute` forgets the token (`upstream.token_refreshed`) and repeats `forward` once; a minting failure is `errTokenMint` (`upstream.token_failed` under the agent, reason scrubbed) and the upstream is never reached. `deleteCredential` and `deleteTarget` forget the affected mint keys (Phase 27). `syncUpstreamTools` (startup, and before every `tools/list` and `tools/call`) compares `PinsVersion` with the fingerprint the registry was built from and rebuilds every `<target>__*` tool from the rows on change — so a pin, re-pin, drift deletion or target deletion on one replica reaches all of them at the next request; a failed sync refuses the request (503) and a failed startup load refuses to start. `Execute` requires the granted target's id to equal the pinned one.

### 2.10 `sshexec`, `dbexec`, `httpexec`, `cmdguard` ✅

`dbexec.Config{Timeout, MaxRows, MaxBytes (1 MiB), SSLMode}.Query(ctx, host, port, db, user, secret, sql, readOnly) (Result{Columns, Rows, RowCount, Truncated, Command}, error)`: pgx simple protocol, one connection per call; before any connection a `;`-separated body is refused and `RefusedByTripwire` refuses the built-in escape hatches (`COPY … PROGRAM`, `pg_read_file`/`pg_ls_dir`/…, `dblink*`, `pg_terminate_backend`/`pg_cancel_backend`, `pg_reload_conf`, `lo_import`/`lo_export`, `SET ROLE`/`SESSION AUTHORIZATION`, `ALTER SYSTEM`, `CREATE EXTENSION`) with `ErrEscapeHatch`; then `SET LOCAL statement_timeout`/`lock_timeout` = the connector timeout, the statement inside a `READ ONLY` or `READ WRITE` transaction, rows capped, a SQL error returned as an error (nothing to read a result from), the secret scrubbed from any driver message. `api.dbQueryTool` (`db_query {target, sql, mode?, username?}`) orders grant → deny list (`command.blocked tool:db_query`) → credential (`username` matches a `password` row's role or an `ephemeral_role` row's template) → `Precheck` → decrypt (`broker.MarkOpened`) → `QueryLeg`.

Since Phase 35 the connection is a `dbexec.Leg{Host, Port, Database, User, Secret, App}`: `Query` is `QueryLeg` with the default application name, `Precheck(sql)` is the connection-free refusal (one statement, the tripwire) on its own, and every `db_query` leg carries `App = AppName(agent, call)` = `pamvmcp:<agent>:<call id>`, the agent clipped so the whole fits the server's 63 bytes and the id survives. **Ephemeral roles** (`dbexec/ephemeral.go`): `Ephemeral{Admin Leg, Template, Role, Password}`; `RoleName(call)` = `pam_<call id>` (random hex when the id is absent or not hex); `NewRolePassword` (32 random bytes, hex); `ScramVerifier(pw)` (SCRAM-SHA-256, 4096 iterations, 16-byte salt, `crypto/pbkdf2`), the only form the password reaches the server in; `ValidRoleName` (`^[A-Za-z_][A-Za-z0-9_]{0,62}$`) and `ValidTemplate` (that, and not `pg_*`). `CreateRole(ctx, e)` opens the administrative leg (extended protocol), reads `clock_timestamp()`, and in one transaction runs `CREATE ROLE "<role>" LOGIN INHERIT PASSWORD '<verifier>' IN ROLE "<template>" VALID UNTIL '<server now + timeout + RoleSlack (30 s)>' CONNECTION LIMIT 1` and `GRANT "<role>" TO CURRENT_USER` (the membership that lets the administrative login terminate the role's sessions and reassign what it owns); it returns the recorded VALID UNTIL; every error is scrubbed of the verifier and both passwords. `DropRole(ctx, e)` runs under `context.WithoutCancel(ctx)` plus the connector timeout: `pg_terminate_backend(pid, 5000)` for the role's sessions, then in one transaction `REASSIGN OWNED BY role TO template`, `DROP OWNED BY role`, `DROP ROLE role`. Both refuse a template or role name of the wrong shape before connecting. `api.dbQueryTool.runEphemeral`: `RoleName(CallIDOf(ctx))`, a fresh password marked opened, `CreateRole`, a deferred `DropRole` whose failure is `db.role_drop_failed` under `system` + an alert of the same type (the result stands), then `QueryLeg` as the minted role; the result names `username` (the minted role), `template` and `valid_until`. `list_credentials` shows an ephemeral row by its template, never the administrative login. `createCredential`: `ephemeral_role` on postgres only, `template` required, `ValidTemplate`, distinct from `username`; `credential.create` carries `template:`.

`sshexec.Config{Timeout, HostKeyCallback, MaxOutput}.Exec(ctx, host, port, user, secret, command) (Result{Output, ExitCode, Truncated}, error)`:
`httpexec` (Phase 33) is the http leg, standard library only. `ParseRule`/`ParseAllow`: `METHOD /path/pattern` with the method in `Methods` (`GET HEAD POST PUT PATCH DELETE`), each pattern segment a literal (`[A-Za-z0-9._~!$&'()+,;=:-]+`, never `.`/`..`), `*` (one segment) or a final `**` (zero or more); at most 64 entries of 256 bytes; an empty list is an error. `ValidateBase(raw, allowHTTP)`: absolute https (http only when allowed), a host, no user info, query or fragment, a clean path; the trailing slash dropped. `SplitPath` refuses, wrapping `ErrShape`: no leading `/`, more than 2048 bytes, a raw byte outside printable ASCII or one of `? # @ \`, an empty segment (so `//host`), a bad escape, and after decoding `.`/`..`, `/`, `\`, `%` (double encoding), `@`, a control character or invalid UTF-8; one trailing slash is kept. `CanonicalQuery` parses (`;` refused by the standard library) and re-encodes sorted, refusing `#`, a leading `?` and decoded control characters. `CheckShape(Request)` is every check without a target (also a body on `GET`/`HEAD`, a `content_type` without a body or that `mime.ParseMediaType` refuses or that carries CR/LF) and requires the path to equal `canonicalPath` (each decoded segment through `url.PathEscape`) and the query to equal `CanonicalQuery`, naming the canonical form in the refusal, so the `args.path`/`args.query` policy matched are the strings sent; `Prepare(base, rules, req)` adds `Allowed` (`ErrNotAllowed`) and builds `url.URL{Scheme, Host}` from the base with `RawPath` = the base's escaped path + the canonical path, then re-parses `String()` and refuses unless scheme and host are the base's; `content_type` defaults to `application/json` with a body. `Config{Timeout (30s), MaxBytes (1 MiB), CA, AllowHTTP}.Do(ctx, prepared, header)`: a cloned transport with `Proxy = nil`, TLS 1.2+ under `CA`, `CheckRedirect` → `ErrUseLastResponse`, the header copied in, fixed `Accept`/`User-Agent`, the body read through `LimitReader(MaxBytes+1)` (`Truncated`, a split UTF-8 tail of at most three bytes dropped); `Result{Status, Headers (content-type, content-length, location, etag, last-modified, retry-after, lower-cased), Body, Bytes, Truncated, BodyOmitted}`: JSON (`UseNumber`, one value) when the media type is `application/json` or `+json` and the body is whole, else UTF-8 text, else `BodyOmitted: "binary"`; a transport error names method and URL, never a header. `api.httpCallTool` (`http_call {target, method, path, query?, body?, content_type?}`, `api/tool_http.go`) is a `broker.ArgChecker` (`CheckShape` before policy) and orders `Execute` grant → kind → `ValidateBase` + `ParseAllow` of the stored row → `Prepare` (a refusal is `http.blocked` under the agent, `target:` `tool:http_call` `method:` `path:` `reason:`, and an alert; nothing sent) → `send`: `injectedHeader` (bearer, header or a minted `oauth_client` token, all `MarkOpened`; no credential is a refusal) → `Options.HTTP.Do`, the error passed through the `redactor`; a 401 on a minted token forgets it and sends once more (`upstream.token_refreshed … tool:http_call`), a mint failure audits `upstream.token_failed`. Result `{target, method, path (escaped), query?, status, headers, body, bytes, truncated, body_omitted?}`. `createTarget` validates an http target with `ValidateBase` (under `Options.Upstream.AllowHTTP`) and `ParseAllow` after collapsing whitespace, stores the canonical base, refuses `allow` on any other kind and audits `allow:`; `createCredential` treats `http` as `mcp` (one bearer, header or oauth_client credential). `list_targets` shows an http target's `url` and `allow`.

password or OpenSSH-PEM key auth chosen from the secret, host key via a known_hosts callback
(`InsecureIgnoreHostKey` when none, logged loudly), output bounded at 4 MiB (the writer reports the full length so a capped result is never a short-write error), cancelled by context or the timeout (both close the session). `api.sshExecTool` orders its work grant → guard → credential (`username?`, or the only one) → decrypt → Exec, and the plaintext is scoped to those two lines, marked with `broker.MarkOpened` in between so the broker scrubs it from the output whatever the host prints. `cmdguard.Load(path)`; `Blocked(cmd) (pattern, bool)`; a file yielding zero usable
patterns is fatal at startup.

**SSH certificates (Phase 34).** `sshexec.CAPublicKey(pem) (line, fingerprint, error)` validates an authority (OpenSSH or PEM private key; ed25519, ECDSA, RSA ≥ 2048; a passphrase-protected key, a public key, DSA and short RSA are `ErrCAKey`) and returns its `authorized_keys` line and SHA256 fingerprint; `createCredential` calls it for `kind: ssh_ca` on an ssh target (400 otherwise), stores the line as `PublicKey` and puts `ca:<fingerprint>` on `credential.create`. `Config{CertTTL (DefaultCertTTL 2m), CertSourceAddress, Now}.IssueUserCert(caPEM, principal, keyID) (*UserCert, error)`: a fresh ed25519 key pair, `ssh.Certificate{CertType: UserCert, ValidPrincipals: [principal], KeyId, Serial: random uint64, ValidAfter: now − 30 s, ValidBefore: now + CertTTL}`, `source-address` when configured, no extensions, signed by the authority (`SignCert`: rsa-sha2-512 for RSA), wrapped with `ssh.NewCertSigner`; an ed25519 authority's raw key is zeroed after signing. `UserCert{Info CertInfo{Serial, KeyID, Principal, ValidAfter, ValidBefore, CAPublicKey, CAFingerprint}}`, `Wipe()` zeroes the ephemeral private key. `ExecCert(ctx, host, port, uc, command)` authenticates with the certificate alone as `Info.Principal`, through the same `run` path `Exec` uses. `api.sshExecTool` picks password, `ssh_key` and `ssh_ca` rows alike; for `ssh_ca`, after decrypt and `MarkOpened`: `IssueUserCert(pem, cred.Username, "pamvmcp:<agent>:<CallIDOf>")`, refuse when `Info.CAPublicKey` ≠ the row's `PublicKey` (`credential inconsistent`), `mustAudit` `ssh.cert_issued` (refused `audit log unavailable; certificate not presented` when it cannot be written), `ExecCert`, `defer Wipe`; the result adds `certificate: {serial (decimal string), key_id, valid_before}`. `sshtest.StartCA(t, user, ca)` accepts only certificates of `ca` naming `user` through `ssh.CertChecker`, checks `source-address` against the peer, and keeps `Certs()` (accepted) and `Refusals()` (why).

### 2.11 `web` ✅

One `//go:embed`ed page. `Handler()` rewrites `__CSP_NONCE__` per request and sets
`Content-Security-Policy: default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. The page is a screen machine (`screens[name].{load,render,enter,create}`); keys: Enter runs the screen's action, Esc/F12 back, F3 main menu, F5 refresh, F6 create, ↑/↓ select a row. The human key is kept in `sessionStorage` and sent as `X-API-Key`; the menu is built from `/api/me` capabilities. A once-returned token or agent key is rendered once in an amber box and never stored.

### 2.12 `redact` ✅

The guardrail on the way out (Phase 21). `Set` is an ordered list of named patterns; `Builtin()` is shared and immutable: `private_key` (a PEM block from `-----BEGIN … PRIVATE KEY-----` to its END line), `aws_access_key` (`AKIA`/`ASIA` + 16), `aws_secret` (the value after `aws_secret_access_key`), `github_token` (`gh[pousr]_…`, `github_pat_…`), `slack_token` (`xox[baprs]-…`), `jwt` (three base64url segments starting `eyJ`), `assignment` (the value after `password|passwd|pwd|secret|token|api[_-]?key` and `=`/`:`), `url_userinfo` (the password in `scheme://user:pass@`). `Load(path)` / `Parse(r)` add operator patterns (one Go regexp per line, optional `name=` prefix, `#` comments) on top of the built-ins; zero extra patterns is an error, as for the deny list; the built-ins cannot be removed. `Exact(s, opened)` replaces the opened values longest first with `[REDACTED:credential]` (values under 8 bytes are skipped, as the upstream redactor does); `ScrubString` runs `Exact` then every pattern, replacing a whole match or its value group with `[REDACTED:<name>]` and never re-redacting a token, so one secret counts once; `ScrubValue(v, opened)` walks a decoded JSON value in place (`string`, `map[string]any`, `[]any`, `[]map[string]any`, `[]string`; keys and non-string scalars untouched) so a result with nothing to redact is the same value; `Scrub([]byte)` decodes with `UseNumber`, walks and re-encodes, so a replacement never straddles an escape. `Watch` mirrors `cmdguard.Watch` (`PAM_REDACT_FILE`, `PAM_CONFIG_RELOAD_SEC`; a bad reload keeps the previous set and audits `redact.reload_failed`). The broker side is in §2.8: `broker.MarkOpened(ctx, plaintext)` from `ssh_exec`, `db_query` and `upstreamClient`, `WithRedactor`, `WithOnRedacted`; the api side writes `broker.result.redacted` to the primary trail and alerts under the same type (`api.onRedacted`).

The walk covers every shape a tool can return: the generic JSON forms, `[][]any` (database rows), and anything else through a JSON round trip that keeps the original value when nothing matched (gap G40).

### 2.13 `risk` ✅

The score from the record (Phase 24). `Counter` is the two count methods (`CountChainActions`, `CountAuditActions`); `weights` is the contract, one row per action: chain `broker.tool_call.denied` ×2 (a human's denial of a parked call lands there too), chain `broker.tool_call.failed` ×1, trail `command.blocked` ×5, `http.blocked` ×5 (Phase 33), `agent.rate_limited` ×3, `agent.budget_exhausted` ×5, `broker.result.redacted` ×4; `Weights()` exposes a copy. `Score(ctx, st, agent, since)` counts each action by actor (never from detail text) and returns a `Report` (`Agent`, `Level`, `Score`, `Since`, `Signals`: only the actions that occurred, highest points first); a count error is returned, never read as zero. `LevelOf`: `low` below 10, `elevated` from 10, `high` from 30. The api side (`api/risk.go`): `riskRoutes` (`GET /api/risk`, `GET /api/agents/{id}/risk`, `read_audit`); `riskAfter`, the dispatcher's hook after `volumeRefusal` and after `ProcessCall`, acting on `denied` and `failed` only, and `onRedacted`, both calling `riskCheck`: with `Options.RiskSuspendAt > 0`, a score at or above it on a still-active key → `SetAgentKeyDisabled(true)`, `broker.WithdrawAllOf(agent, "suspended: risk")`, `agent.suspended` under `system` (`score:`, `level:`, `threshold:`, `parked:`) through `mustAudit` (a trail failure is logged and the suspension stands), an alert of the same type. An executed call runs no check and a human never does. `Options.RiskWindow` (0 → 24h) comes from `PAM_RISK_WINDOW_H`. Upstream drift is audited under `system`, not the agent, so it is not a signal: nothing is counted that is not attributed by actor.

The window starts at the later of now minus `PAM_RISK_WINDOW_H` and the agent's last enable, which `POST /api/agents/{id}/enable` writes as the setting `risk_floor.<agent>` (every replica reads it), so a re-enabled agent is judged on what it does next (gap G47).

### 2.14 `review` ✅

Access-review findings from the inventory as it is (Phase 25). `Source` is the five list
methods; `FindingsWith(ctx, st, now, Periods{Idle, CredAge, RotateAfter})` applies eight rules,
one per `Kind` (`agent_idle`, `agent_orphaned`, `key_no_expiry`, `grant_unused`,
`grant_standing`, `credential_old`, `credential_unrotated` (Phase 36), `target_unreachable`);
`Findings(ctx, st, now, idle, credAge)` is the same with no rotation period. A secret's age is
`Credential.SecretSince()`; with `RotateAfter > 0` a password on an ssh or postgres target
(`RotatableKind`) is judged by it alone (`credential_unrotated`) and skipped by `credential_old`.
The findings are sorted by kind (listing order) then
row id, so replicas and refreshes agree. A `Finding` carries the row id the decision acts on,
a human subject (`agent`, `agent@target`, `target/username`), evidence in whole days and the
suggestion. Rules: retired agents are skipped; an expired-unswept grant is absent; the idle
boundary is strict (`>`); orphan means the owner is no longer a user, case-insensitively. A
source error is an error, never an empty review. `api/reviews.go` wraps it: `reviewFindings`
splits off the certified ones (`ListCertifications`), `certifyReview` writes the row for one
`ReviewIdle`, `revokeReview` dispatches by kind to the inventory's own paths (grant delete,
`retireAgent`, credential delete, and for `credential_unrotated` the rotation of §2.21 under its
lease, whose failure answers as the rotation does and writes no `review.revoked`) and answers
409 for the two kinds only a human can act on. `GET /api/reviews` adds `rotate_days`.
### 2.15 `jwtid` ✅

Workload tokens (Phase 26), standard library only. `Issuer{Issuer, JWKSURL, JWKSFile, Audience, CAFile, Scopes, Delegation}` (`Delegation: user`, Phase 47: the tokens are a human's, obtained for an agent, §2.31); `LoadIssuers`/`ParseIssuers` (strict YAML: unknown keys, an empty list, a missing audience, two or no key sources, plain `http://` off loopback and a duplicate issuer are refused); `New` (a `jwks_file` is read now and must hold a usable signing key; a `jwks_url` is fetched on first use: 10 s timeout, TLS 1.2+, optional CA pool, no redirects, 1 MiB bound); `Verifier.Verify(ctx, token) (Claims, error)`: compact JWS, `alg` ∈ {RS256 (PKCS#1 v1.5, ≥ 2048-bit), ES256 (P-256, raw R‖S), EdDSA}, anything else including `none` refused; the key by `kid` (a token with no `kid` matches only a one-key set); an unknown `kid` refreshes the JWKS at most once a minute; then, and only after the signature, `sub` present, `aud` (string or array) contains the configured audience, `exp` required and `nbf`/`iat` honoured with 60 s of skew. Every failure wraps `ErrInvalid`; `Known(issuer)` is what the registry asks before binding. `Watch` mirrors `policy.Watch` and hands over a fresh `Verifier`. `jwtidtest.Issuer` is an in-process issuer for tests (three key types, a JWKS endpoint, rotation, an outage switch). Since Phase 62 the token's type, its actor and a SPIFFE bundle's keys are read as §2.40 says: `typ` and `crit` are held, `act` binds, and `Issuer.SPIFFE` makes the issuer a trust domain.
`keyFor` never holds the verifier lock across the network: one fetch per issuer runs under that issuer's `fetchMu`, every attempt (failed and first ones included) opens a window (`refreshEvery`, or `retryEmpty` = 10 s while no keys have loaded) in which an unknown kid is refused without a fetch, so the unauthenticated key lookup stays cheap (gap G42). Keys from a URL also age (gap G74): past `keyMaxAge` (5 min after `fetchedAt`, the last fetch that succeeded) a known kid triggers a refresh by whichever token wins `fetchMu.TryLock`, and every other token is served the held key meanwhile. A fetched set replaces the keys whole, even when it holds none (`parseJWKS` returns it empty; `unknownKey` then says the issuer publishes no usable key, and `New` still refuses an empty `jwks_file`). A failed fetch keeps the held keys for a kid they hold.

### 2.16 `oauthcc` ✅


The token leg of a secretless upstream (Phase 27). `Config{Timeout (10s), CA, AllowHTTP}` mirrors `mcp.ClientConfig` and `New` builds the client the same way (TLS 1.2+, the configured CA, redirects never followed, so a 3xx cannot move the client secret). `Minter.Token(ctx, key, tokenURL, clientID, clientSecret, scope)`: `ValidateTokenURL` (https, or http only under `AllowHTTP`; the api applies the same check when the credential is created), then `POST grant_type=client_credentials[&scope]` with HTTP Basic client authentication (RFC 6749 §2.3.1, both halves form-encoded first), `Accept: application/json`, body bounded at 64 KiB; the answer must be 200 with an `access_token` and a `token_type` of `bearer` (any case; anything else is refused and never cached); `expires_in` (a number or a quoted one) sets the cache lifetime minus a 30 s skew, five minutes when absent, and a token shorter than the skew is not cached at all. The cache is per `key` (the credential row id, `api.mintKey`) and per process; `Forget(key)`, `ForgetAll()`. Every error text is scrubbed of the client secret and the endpoint's `error`/`error_description` are bounded to 120 characters, so a failure can be audited verbatim. `store.CredOAuthClient` and `store.Credential{TokenURL, ClientID, Scope}` (migration `0014_credential_oauth`; `credCols` in pgstore; storetest `credentialOAuth`) carry the registration; the gateway path is in §2.9.

**A login's token requests (Phase 48, `login.go`).** `Client{ID, Secret, Method}` with `AuthBasic`,
`AuthPost` and `AuthNone` (a public client, held to PKCE, names itself in the form).
`Minter.Exchange(ctx, key, tokenURL, client, code, verifier, redirectURI, resource)` and
`Minter.Refresh(ctx, key, tokenURL, client, refreshToken, scope, resource)` post one grant
through `grant`, cache the access token under `key` (`Put`: `expires_in` less the skew) and
return `Tokens{Access, Refresh, Scope, TTL}`; on a refresh, `Refresh` is the next refresh token
when the server rotates and `""` when it does not. `ErrInvalidGrant` wraps an RFC 6749
`invalid_grant`. `Minter.Revoke` is RFC 7009 (anything but 200 is a failure). `Minter.Cached`
answers the held token; `NewHTTPClient(cfg)` is the client both this package and `oauthlogin`
use. Every error is scrubbed of the code, the verifier, the refresh token and the secret.

### 2.17 OAuth protected resource (`api/oauth.go`) ✅

Phase 28, inert without `PAM_OAUTH_RESOURCE`. `oauthRoutes` serves RFC 9728 metadata on the front door's mux at the root and path-suffixed well-known paths; `bearerChallenge` adds `resource_metadata` to every 401; `jwtid.Verifier.RequireAudience` makes every token name the resource in `aud` (RFC 8707); `Claims.Scopes`/`ScopesEnforced` and `Issuer.Scopes` (`enforce` default, `ignore`) feed `agentid.Identity.Scopes` (nil = not gated). `scopeRefusal` runs in `serveMCP` before the session and dispatch: `requiredScope` maps each request of a body or batch (`mcp.Requests`) to `pam:inventory`, `pam:tools` or either; a miss is 403 `insufficient_scope` + JSON-RPC `-32001`, nothing chained, `auth.insufficient_scope` throttled per agent per minute.

### 2.18 The administration MCP surface (`api/admin_mcp.go`) ✅

A read-only MCP endpoint for humans' own assistants (Phase 30), on the administration mux
only: `adminMCPRoutes(s.mux)` registers `POST|DELETE|GET /admin/mcp` when `Options.AdminMCP`
is set (`New` refuses the option without the front door, which supplies the sessions and the
broker's read paths), and `MCPHandler()` never carries it. `humanAuth` resolves the human
exactly as `authz` does (`X-API-Key` or bearer through `auth.Resolver`, the failed-auth
throttle) without a capability: the table gates per tool. `serveAdminMCP` applies the agent
transport's rules (body cap, `MCP-Protocol-Version`, `initialize` opens a session, every other
request needs a session this human opened, no re-initialize on a live session, batches) with
the owner `user:<username>` (`user:bootstrap` for the bootstrap administrator), and since
Phase 55 the modern era's (`serveModern` over `adminModernDispatcher`: `adminMethods` with the
client from `_meta`, plus `server/discover`; no run is needed, the trail row names the client),
behind the same `originGuard`. `adminDispatcher` is `adminMethods` plus `initialize`,
`notifications/initialized` and `ping`, not the broker's: no policy, no chain row, no parked call. `adminTools` is the
whole table, each `adminTool{name, description, schema, cap, run}` namespaced `pam___` and
gated by the capability of its REST twin; `run` calls the same store or broker function the
REST handler calls (`approverOf`, `riskReports`/`riskReport`, `reviewFindings`, `readKillState`
are shared). `tools/list` shows only what `p.Can`; `tools/call` orders its refusals: the
per-human rate (`CountAuditActions` over `admin_mcp.tool_call` for the last minute against
`Options.RatePerMin`; a count error refuses; `admin_mcp.rate_limited` written at most once a
minute per replica through `adminRateMemo`), unknown tool, capability, `checkAdminArgs` (every
argument declared, the declared type), then `run`; a result over `adminMCPResultCap` (256 KiB)
is an error, never a cut. Every call writes `admin_mcp.tool_call` under the human with
`tool:`, `client:` (the declared client, clipped as for agents), `status:` and `reason:`.
Phase 32 adds a twelfth entry, `pam___get_result {session, call}` (`read_audit`), which calls
`readCallResult` (§2.20) like the REST route, so it writes the same `run.result_read` row.

### 2.19 Delegation chains (`api/delegation.go`) ✅

Phase 31. `delegateTool` (`delegate {agent, minutes, tools}`, a `RawSchemaTool`: `tools` is a real
array of at most 32 names, `minutes` 1 … `PAM_DELEGATION_MAX_MIN`; `CheckArgs` refuses an empty
subset and a malformed name before policy). `Execute`: the delegator is re-read from the store
(`delegator`: through `CheckDelegation` for a delegated caller, else its active key row), so an
approval landing later sees the authority as it is then; the chain may not exceed three hops and
`delegate` cannot be handed on at the third; the child must be an active registered agent not
already in the chain (unknown, suspended and retired read alike); each tool must exist, be in the
delegator's own subset, be one `MayEverAllow` admits for the delegator, and a `<target>__<tool>`
needs its target granted to every agent in the chain (`heldByAll`); the expiry is the earlier of
now + `minutes`, the delegator's own expiry and the presented identity's (a workload token's `exp`
when the call runs at once). The row is written, `delegation.issued` goes through `mustAudit`
(failure revokes the row as `system` and refuses), and the result `{delegation, agent, token,
tools, actor_chain, expires_at}` is `Sensitive`. `grantHolders(ctx, agent)` is the presenter, or
the whole chain for a delegated execution: `grantedTarget` needs a live grant for each (and
touches each), `agentTargets` lists only targets every holder holds. `revalidateAgent` checks a
delegated parked call with `CheckDelegation`. `revokeDelegationsOf(agent, by)` revokes every live
delegation whose chain names the agent, called by kill (by the human), retire (by the human) and
risk suspension (by `system`), whose trail rows gain `delegations:N`; a plain disable revokes
nothing (the chain check pauses the children until enable). `listDelegations`,
`revokeDelegation` (+ `descendants`), `SweepExpiredDelegations(ctx, st, now)` (main's minute
ticker; `delegation.expired` per row under `system`). `evaluatePolicy` accepts `delegation` (the
row's child, judged with `DelegatedIdentity`, a tool outside the subset answering `deny` with the
not-delegated reason); `simulatePolicy` replays a row carrying `actor_chain:` as delegated and
skips not-delegated refusals (no policy verdict). `callDetail` adds `actor_chain:` to the trail.
`Options.DelegationMaxMinutes` ← `PAM_DELEGATION_MAX_MIN`; `Server.agents` is the wrapped verifier.

### 2.20 Session recording (`api/recording.go`) ✅

Phase 32, inert unless `Options.ResultRetention > 0` (`PAM_RESULT_RETENTION_DAYS` days). `New`
installs `recordResult` as the broker's `WithOnExecuted` hook. `recordResult` runs detached from
the request (`context.WithoutCancel`, 10 s): it seals `Executed.Result` with the vault under
`store.CallResultAAD(call, session)` and inserts a `CallResult` expiring at now + retention; a
call with no session, a sealing error or a store error is a `run.result_unrecorded` row under
`system` (`call:`, `session:`, `agent:`, `tool:`, `reason:`), a log line and an alert of the same
type; the outcome is untouched. `readCallResult(ctx, principal, session, call)`, shared by
`getCallResult` and `pam___get_result`: the row must exist, carry that session and be `Live`
(else 404, the message naming recording off when it is); the envelope must open under
`CallResultAAD(call, session)` and be valid JSON (else `run.result_read … served:false
reason:unopenable` through `mustAudit` and 409, never the bytes); `executedDigest` finds the
call's executed row in `ListChainBySession` with `broker.ParseFields`; `verified` = the chain
row's `result_sha256` equals the SHA-256 of the bytes opened and the stored digest;
`run.result_read … served:true verified:` goes through `mustAudit` first (503 and nothing served
when it cannot be written). The response is `{call, session, agent, tool, recorded_at,
expires_at, result (raw JSON), result_sha256, result_bytes, chain_id, chain_result_sha256,
verified}`. `SweepCallResults(ctx, st, now)` is what main's minute ticker calls beside the grant
sweep, with recording on or off, writing one `run.results_expired count:N before:` row under
`system` when it removed something. Console: the `run` screen lists its events with an `Opt`
column; option 5 on a `broker.tool_call.executed` row opens the `result` screen (a scrolling pane,
`VERIFIED` / `NOT VERIFIED`, or `NOT RECORDED` / `RECORDING REFUSED` with the server's message).

### 2.21 Credential rotation on the target (`api/rotate.go`) ✅

Phase 36. `POST /api/credentials/{id}/rotate` (`manage_credentials`): `rotatable(t, c)` admits
`password` on `ssh`/`postgres` only (409 with the reason otherwise). `rotateWithLease` detaches
from the request (`context.WithoutCancel`, a budget of ten connector timeouts), takes the lease
(`acquireRotationLease`: `SwapSetting(credential_rotation.<id>, "", "<expiry nanos> <nonce>")`;
on conflict a value that is `free` or past its expiry is swapped over, anything else is
`ErrConflict` → 409; released by swapping its own value to `free`), re-reads the row under it and
runs `rotateCredential`: decrypt under `CredentialAAD` → `newRotationPassword()` (40 characters
from `[A-Za-z0-9]`, rejection-sampled from `crypto/rand`) sealed under the same AAD →
`credential.rotation_started` through `mustAudit` (503, nothing touched) → `openRotation`, a
`rotationLeg` holding a session the current password opened (`sshexec.OpenPasswordSession`;
`dbexec.OpenRoleSession`, application name `pamvmcp rotation`) → `set(next)` over it
(`PasswordSession.SetPassword`: `PAM_ROTATE_SSH_COMMAND` with `user:password` and a newline on
stdin, exit 0 required, the password scrubbed from its bounded output; `RoleSession.SetPassword`:
`ALTER ROLE CURRENT_USER PASSWORD '<ScramVerifier>'`) → `check(next)`, a fresh login that runs
nothing (`sshexec.CheckPassword`, `dbexec.CheckLogin`) → `RotateCredentialSecret(id, opened
envelope, new envelope, now)` → `credential.rotated … verified:true rotated_at:`. A `set` that
errs is re-judged by `check(next)`: the rotation goes on when the new password logs in. After the
target may have changed, a failure runs `putBack`: `set(old)` over the held session, the
session ended (a role with `CONNECTION LIMIT 1` needs its slot back), `proveOld` (three fresh
logins, 0 / 250 / 500 ms apart) → `rolled_back`, else `unknown`. `failed(stage, state, …)` writes
`credential.rotation_failed … stage: state: reason:` (the target's words with both passwords
replaced by `[redacted]`, bounded), alerts, and answers `{error, stage, state}` (stages `open`,
`seal`, `login`, `change`, `verify`, `vault`; `unknown` adds the instruction to reset by hand).
`Options.RotateSSHCommand` ← `PAM_ROTATE_SSH_COMMAND`, `Options.RotateAfter` ←
`PAM_ROTATE_AFTER_DAYS`; main now sets `Options.SSH` and `Options.DB` on every instance, the
front door or not. Console: the credentials screen's `7=Rotate` and its Rotated column.
`sshtest` gained the password command (`SetPasswordCommand`, `SetPasswordMode` with
`PasswordChange`/`PasswordFail`/`PasswordUnusable`/`PasswordStuck`, `HoldPasswordChanges`,
`Password`, `PasswordChanges`).

### 2.22 Kubernetes discovery (`internal/k8s`, `api/discovery.go`) ✅

Phase 37. `k8s.Client` talks to one API server: `New(Config{URL, CA, Token, Timeout, MaxBytes})`
refuses a URL that is not `https://host[:port]` with nothing else, and builds a transport with
`Proxy: nil`, TLS 1.2+ against `CA` (system roots when empty) and `CheckRedirect` returning
`http.ErrUseLastResponse` (a 3xx is `ErrRedirect`). `Do(ctx, method, path, query, body,
contentType)` takes a path built by `Path(segments...)` (each segment `url.PathEscape`d; a path
with `//`, `?` or `#` is refused), asks the `TokenSource` for the bearer on every request
(`FileToken(path)` re-reads a token file, bounded at 64 KiB, one token; `StaticToken`), bounds the
body at `MaxBytes` (default 8 MiB; `Response.Truncated`), and turns a non-2xx into `*StatusError{Code,
Reason, Message}` read from a `metav1.Status` (bounded, control characters removed); a transport
error drops the `url.Error` wrapper so the query never reaches a log line. `GetJSON` refuses a
truncated body (`ErrTooLarge`); `List` pages with `limit=500` and `continue`, at most 200 pages;
`ListPods(ctx, namespace, selector)` returns `Pod{Namespace, Name, Labels, ServiceAccount (default
when unset), Workload, Phase}`, `Workload` being `Deployment/<rs minus -pod-template-hash>`, the
controller's `Kind/name`, or `Pod/<name>`. `InCluster()`/`InClusterAt(dir)` read
`KUBERNETES_SERVICE_HOST`/`PORT` and the mount's `ca.crt` and `token`; `FromFiles(url, ca,
token)` is the explicit form. `ServiceAccountSubject`, `ParseServiceAccountSubject`,
`ValidNamespace` (RFC 1123 label), `ValidServiceAccount` (RFC 1123 subdomain).

`api.Discovery{Client, Issuer, Namespaces}` is `Options.K8sDiscovery` (nil → both routes 404 with
the variable's name), built by `cmd/pam-broker/discovery.go` (`k8sDiscovery`: the client from
`PAM_K8S_*`, and the issuer checked against the loaded issuers, else the process stops).
`discoveryRoutes` registers both routes under `manage_agents`. `listDiscovery` runs `discover`
(`ListPods` per scanned namespace, or once cluster-wide, with the selector `pamvmcp.io/agent`;
then `ListAgentKeys`) and the pure `classify(d, pods, agents)`: pods grouped by (namespace,
service account) in first-seen order; the label values of a group (more than one, or one that is
not `nameRE`-shaped, is a `problem`); live agents with `Issuer == d.Issuer` by subject;
`registered` when bound and named as the label, `mismatch` when bound otherwise or with a problem,
`unregistered` when not bound; the bound subjects left over that `ParseServiceAccountSubject`
accepts and whose namespace `inScope` are `stale`; sorted by namespace then service account.
`registerDiscovered` validates the names and the scope, re-reads that namespace with the selector,
keeps the pods of that service account (none → 409), classifies them alone, takes `name` or the
label (a problem without a name → 400), and calls `addAgent(ctx, p, agentRequest{…, Identity:
{d.Issuer, subject}}, " via:discovery namespace: service_account: workloads:")`. `addAgent`
(`handlers.go`) is the agent-creation core `createAgent` now calls too: name, context, owner,
expiry, the binding's issuer known, `CreateAgentKey`, `agent.create` through `mustAudit` with the
extra detail appended (the row deleted and 503 when the trail is down). `clusterError` maps a
store error to 500 and anything from the API server to 502 with `broker.Field(err, 240)`.
`k8stest.Server` (`New(t, token)`, `CA`, `PEM`, `Config`, `SetToken`, `SetPageSize`, `AddPod`,
`RemovePods`, `Requests`) serves `/api/v1/pods` and `/api/v1/namespaces/<ns>/pods` with `key` and
`key=value` selectors and offset `continue` tokens, and a `Status` 401 for any other bearer.

### 2.23 Approval channels (`internal/alert/cards.go`, `api/approval_links.go`) ✅

Phase 38. **Cards.** `alert.Event` gains `Approval *Approval` (`call_id, agent, owner,
actor_chain, tool, args, rule, reason, expires_at, approvers: [{user, url}], more_approvers`),
omitted when nil, so the JSON payload of every event without one is byte-for-byte the four fields
it was. `alert.Format` (`json` | `slack` | `teams`, `ParseFormat`) and `Render(f, ev)`: `json` is
`json.Marshal(ev)`; `slack` is `{text, blocks}` with the fallback `text` escaped (`&`, `<`, `>`)
and every block text `plain_text` (header, a fields section, the arguments section, a context line,
an `actions` block of `button`s with `url`), never `mrkdwn`; `teams` is `{type: message,
attachments: [{contentType: application/vnd.microsoft.card.adaptive, content: AdaptiveCard 1.4}]}`
with `TextBlock`s and a `FactSet` whose agent-supplied strings are backslash-escaped for every
markdown character (`teamsEscape`) and an `Action.OpenUrl` per approver. `clip` folds control
characters to spaces and bounds each string to the format's limits; `MaxLinks` = 25.
`NewWebhookFormat(url, timeout, secret, f)` (`NewWebhook` = json); the HMAC signature covers the
rendered body.

**Links.** `api.Options{ApprovalLinks, PublicURL, ApprovalLinkKey, AlertCards}`: `New` refuses
`ApprovalLinks` without the front door, a `PublicURL` or a key of 16 bytes; main derives the key as
HMAC-SHA256(chain HMAC key, `pamvmcp-approval-link`) beside the session key, and sets `AlertCards`
for a non-json format. `alertOutcome` sends `pendingEvent` for a parked call: the old detail line,
and when links or cards are on the `Approval` built from the parked row (`argsSummary`: the
arguments re-marshalled compact, `Broker.RedactSet().ScrubString`, 300 runes). `mintLinks` lists
users, keeps `eligibleApprovers` (role parses, `CapApprove`, `ApproverGroups()` meets the rule's
`approvers`, not `EqualFold` the owner or any of `Owners`; no administrator exception; sorted; the
first 25 kept, the rest counted in `more`), and for each stores `ApprovalLink{JTI: TokenHash(tok),
CallID, Approver, ExpiresAt: parked.ExpiresAt}` with `tok = "pal1." + b64url(32 random bytes) + "."
+ b64url(HMAC-SHA256(key, "pamvmcp-approval-link\0" + call + "\0" + nonce))`; then
`approval.links_issued` through `mustAudit`; a store or trail failure deletes the call's links and
the card goes without them. URL: `PublicURL` (trailing `/` trimmed) + `/api/approvals/` +
`PathEscape(call)` + `/decide?t=` + token.

`approvalLinkRoutes` (links on only; administration mux; no `authz`): `GET` and `POST
/api/approvals/{id}/decide`. `openLink`: the failed-auth throttle (`429`), then `linkSigned`
(three parts, prefix `pal1`, 43-character nonce and MAC, `hmac.Equal` over the path's call id),
`PeekApprovalLink` (row live and unused, same call), `GetParkedCall` (still before its expiry);
any failure counts a failed authentication, writes `approval.link_refused` under `anonymous`
(`call:`, `ip:`, `reason:bad-signature|unknown-expired-or-spent|call-not-pending|spent-concurrently`)
at most once a minute per address (`linkRefusalMemo`, pruned past 4096 entries), and answers one
`404` text; a call no longer waiting also has its links deleted. `linkPage` renders `linkView`
(HTML, or JSON on `Accept: application/json`). `linkDecide` reads `{decision, reason}` (JSON when
the request is JSON, else the form, 16 KiB; `approve|deny`; a denial needs a reason; 500 runes),
then: `killSwitchEngaged` → `409`, link untouched, trail `broker.approval.refused …
reason:kill-switch via:link`; `Broker.SessionAccount` (a store that cannot say who the call was
made for → `503`, link untouched, trail `reason:four-eyes-unchecked via:link`, gap G60);
`ConsumeApprovalLink` (lost → `404`); `linkPrincipal` (the user by
name now, role parses and approves; else `403` and `reason:approver-invalid via:link`);
`Broker.Decide(call, approverOf(p), approve, reason)`; `decisionAnswer` (shared with `POST
/api/approvals/{id}/approve|deny`: the same statuses and trail rows, `via` appended, the call's
links deleted whenever the parked row was claimed). The page is `html/template`, no script, CSP
`default-src 'none'; style-src 'nonce-…'; form-action 'self'; base-uri 'none'; frame-ancestors
'none'`, `no-store`, `no-referrer`, `X-Frame-Options: DENY`; the form posts to the relative
`decide?t=…`. `SweepApprovalLinks` runs on main's minute ticker; nothing is audited (the call's own
expiry is).

### 2.24 SIEM streaming (`internal/siem`, `api/siem.go`) ✅

Phase 39. What leaves is the primary trail, through `ocsf.Map` (the mapping `GET
/api/audit/ocsf` serves; `metadata.uid` = the row id); the chain stays in the store.
`siem.Store` = `AuditStreamStore` + `SettingStore` + `AppendAudit`. `siem.New(st, Config{Sink,
Product, Batch (500, ≤ MaxAuditPage), Interval (10 s), Timeout (30 s), LagAlert, Alerts, Replica,
Log, Now})` and `Run(ctx)` (main's goroutine; at the end it releases the lease and closes the
sink). One `step`: `holdLease` → the cursor (`siem.cursor`; unset = 0; a value that is not a row id
is a failure, never a guess) → `ListAuditAfter(cursor, Batch)` → `Sink.Send` under `Timeout` →
`SwapSetting(siem.cursor, read value, last id)` (a conflict means another replica moved it: this
one drops the lead and its batch is a duplicate) → `0` when the batch was full, else `Interval`.
The lease `siem.lease` = `"<expiry unix nanos> <replica> <nonce>"`, TTL = max(2·Timeout +
2·Interval, 30 s), so a leader is never still sending when it lapses; renewed by
`SwapSetting(held, new)` every step, taken from `""`, `free` or a lapsed value, released to
`free` at a clean stop. A failed turn (`failed`): consecutive count, `lastError` (control
characters folded, 300 bytes), `siem.export_failed` (`sink:`, `target:`, `failures:`, `since:`,
`cursor:`, `reason:` through `broker.Field`) under `system` and alerted at most once a minute
(`failAuditEvery`), the backoff `Interval·2^(n−1)` capped at five minutes with ±20 % jitter; the
first success after failures writes `siem.export_recovered`. A send cut short by the context
ending is a shutdown, not a failure. `checkLag` alerts `siem.lagging` (`behind:N+`, `cursor:`,
`head:`) at most every five minutes (`lagAlertEvery`) when `AuditBacklog(cursor, LagAlert)` reaches
`LagAlert`. `Status(ctx)` → `{enabled, sink, target, cursor, head, lag (capped at 10⁶,
lag_capped), leader (the live lease's replica), replica, leading, shipped, failures,
last_success, last_error, last_error_at}`.

**Sinks** (`Sink{Kind, Target, Send, Close}`; `Send` returns nil only for a batch taken).
`NewHTTP(HTTPConfig{URL, TokenFile, Secret, CA, Timeout, AllowHTTP})`: absolute https (http only
when allowed), no user information or fragment; the transport has no proxy, TLS 1.2+ against `CA`
or the system roots, `CheckRedirect` = `ErrUseLastResponse`; one `POST` per batch of NDJSON
(`application/x-ndjson`), `X-PAMvMCP-Batch: <first>-<last>`, `X-PAMvMCP-Records`,
`X-PAMvMCP-Signature` (`alert.Sign`) when a secret is set, `Authorization: Bearer` from `TokenFile`
read for every batch (16 KiB, one token, no spaces or control characters; its errors never carry
the content); the response body is drained (64 KiB) and only a 2xx takes the batch; an error names
the target (scheme, host, path; never the query) and the inner cause, never the URL error's full
text. `NewSyslog(SyslogConfig{Addr, CA, Timeout, Hostname, Version})`: one TLS connection, dialled
on the first batch and again after a failed write; the batch's frames (`<len> <msg>`, RFC 5425
§4.3) in one write under a deadline; `Message(rec, host, version, pid)` = `<PRI>1 TIMESTAMP
HOSTNAME pamvmcp PROCID ocsf-<class> [origin software="pamvmcp" swVersion="…"] BOM json` with PRI
= authpriv (10)·8 + 4 (warning) for a Detection Finding or 6 (informational), TIMESTAMP the row's
`ts` in UTC with microseconds, HOSTNAME and the other header fields clipped to PRINTUSASCII,
PARAM-VALUE escaped (`"`, `\`, `]`).

**Wiring.** `config` (`validateSIEM`): one of `PAM_SIEM_URL` / `PAM_SIEM_SYSLOG`; the URL https
(http only on a loopback host and never with `PAM_REQUIRE_HTTPS`); syslog exactly `tls://host:port`;
`PAM_SIEM_TOKEN_FILE` and `PAM_SIEM_SECRET` only with the URL; `PAM_SIEM_CA` only with a sink;
bounds on batch, interval, timeout and lag. `cmd/pam-broker/siem.go` (`siemExporter`) reads the CA
bundle and checks the token file at start (fail loud), builds the sink and the exporter;
`main` sets `Options.SIEM` and runs it after `api.New`, on administration-only instances too.
`api/siem.go`: `GET /api/siem/status` (`read_audit`; off → `{"enabled": false}`; 503 when the store
cannot be read). Console option 12, *Display SIEM Export*.

### 2.25 Kubernetes tools (`internal/k8s/tools.go`, `api/tool_k8s.go`) ✅

Phase 40. **The table** (`k8s/tools.go`): `readable` maps each kind `k8s_get` may read to its
`Resource{Group, Version}` (core `v1`: pods, services, configmaps, events, endpoints,
persistentvolumeclaims, serviceaccounts, resourcequotas; `apps/v1`: deployments, statefulsets,
daemonsets, replicasets; `batch/v1`: jobs, cronjobs; `networking.k8s.io/v1`: ingresses,
networkpolicies; `autoscaling/v2`: horizontalpodautoscalers; `policy/v1`: poddisruptionbudgets);
`restartable` is deployments, statefulsets, daemonsets. Secrets are in neither. `Resource.path(ns,
kind, rest...)` = `Path("api", v, "namespaces", ns, kind, …)` or `Path("apis", g, v, …)`: every path
the tools send is built here from the table and validated names, each segment escaped, so no
argument is ever a path, a verb or a subresource; the only subresource reachable is `pods/log`.
Validators: `ValidName` (RFC 1123 subdomain ≤ 253, = `ValidServiceAccount`), `ValidContainer`
(label ≤ 63), `ValidSelector` (≤ 1024 bytes, ≤ `MaxSelectorTerms` 20 comma-separated terms `key`,
`!key`, `key=value`, `key==value`, `key!=value`; keys an optional DNS-subdomain prefix and a
63-character name, values that name rule or empty; no spaces, no set-based terms), `ValidateURL`
(the `New` URL rule, now shared with target creation; returns the URL without a trailing slash),
`ValidateCA` (empty, or at least one PEM certificate). Operations on `*Client`, each refusing a
kind off its table or an invalid name before any request: `GetObject(kind, ns, name)` (`GetJSON`,
so a body over `MaxBytes` is `ErrTooLarge`), `ListObjects(kind, ns, selector, limit)` (one page,
`limit` 1–`MaxListLimit` 500, `labelSelector`; `more` from `continue` or `remainingItemCount`; a
server that overfills the page is cut to `limit`), `PodLogs(ns, pod, LogOptions{Container,
TailLines 1–5000, SinceSeconds 0–7 days, Previous})` (`GET …/pods/<pod>/log` with `tailLines`,
`limitBytes` = the client's `MaxBytes`, never `follow`; `Accept: */*` through `do`, the internal
form of `Do` that names the Accept header; `Truncated` when cut), `RolloutRestart(kind, ns, name,
now, extra)` (one `PATCH` with `Content-Type: application/strategic-merge-patch+json` and
`fieldManager=pamvmcp`, body `{"spec":{"template":{"metadata":{"annotations":{…}}}}}` holding
`RestartedAtAnnotation` = now in RFC 3339 and the extra annotations; returns `Restart{RestartedAt,
Generation}`). `Trim(obj)` drops `metadata.managedFields` and the
`kubectl.kubernetes.io/last-applied-configuration` annotation. `ToolConfig{Timeout, MaxBytes}`.

**The tools** (`api/tool_k8s.go`, all `CapCallTool` and `broker.ArgChecker`s): `k8s_get {target,
namespace, kind, name?, label_selector?, limit?, username?}`, `k8s_logs {target, namespace, pod,
container?, tail_lines?, since_seconds?, previous?, username?}`, `k8s_rollout_restart {target,
namespace, kind, name, username?}`. `CheckArgs` (before policy) refuses a namespace or
service-account name that is not one (`checkK8sCommon`), a kind off the table (`secrets` with its
own message), a name, pod, container or selector off its rule, `name` together with
`label_selector` or `limit`, and numbers out of range; `Execute` runs it again, then `k8sOpen`:
`grantedTarget` → kind `k8s` → `grantedNamespaces(agent, target)` (the namespaces every holder's
live grant names, holders being `grantHolders`, so a delegated call gets the intersection along
its chain) must contain the namespace, else `k8s.blocked` under the agent (`target:`, `tool:`,
`namespace:`, `granted:`) and an alert, nothing opened → `k8sCredential` (the target's `bearer`
credentials, filtered by `username`; none or several without a name is a refusal) →
`vault.Decrypt` under `CredentialAAD` → `MarkOpened` → `k8s.New(Config{URL, CA, StaticToken,
Options.K8sTools})`, a client for this call whose token source holds the plaintext until Execute
returns. Results: `{target, namespace, kind, name, object}` or `{…, items, count, more,
label_selector?}`; `{target, namespace, pod, container?, log, bytes, truncated}`; `{target,
namespace, kind, name, restarted_at, generation, call}`, the restart annotating the pod template
with `CallAnnotation` (`pamvmcp.io/call` = `broker.CallIDOf`) and `AgentAnnotation`
(`pamvmcp.io/agent`). An API server's refusal is the call's error through `*StatusError` (status,
reason, clipped message; never a header).

**Around them.** `createTarget` takes `kind: k8s` with `url` (`k8s.ValidateURL`, https whatever
`PAM_UPSTREAM_ALLOW_HTTP` says) and `ca` (`ValidateCA`), refuses `ca` on any other kind, and audits
`ca:sha256:<first 8 bytes of the bundle's SHA-256>` or `ca:system-roots` (`caOf`);
`createCredential` takes only `bearer` on a k8s target (the default), `username` a service-account
name, several allowed; `createGrant` takes `namespaces` (`grantNamespaces`: required on k8s, 1 to
`maxGrantNamespaces` 32 valid names, trimmed, de-duplicated, sorted; refused on any other kind)
and audits `namespaces:a,b`; `request_access` takes an optional `namespace` (checked before
policy), required on a k8s target and refused elsewhere; the grant names exactly it, a live grant
that does not cover it is refused rather than widened, and `grant.jit_issued` gains
`namespace:`; `grantView` shows `namespaces`. `list_targets` shows a k8s target's `url` and its
`grantedNamespaces`. `k8stest` grew from pods to generic namespaced objects (`AddObject`,
`Object`), pod logs (`SetLog`, honouring `tailLines` and `limitBytes`), the restart `PATCH`
(apps workloads only, strategic-merge content type only, bumping `metadata.generation`), `!key`
and `!=` selectors, and `Request.ContentType`/`Body`; everything else, exec and proxy included, is
404 or 405. `config.K8sToolTimeout`/`K8sToolMaxBytes` (`PAM_K8S_TOOL_TIMEOUT_SEC`,
`PAM_K8S_TOOL_MAX_BYTES`) → `Options.K8sTools` (set with the front door). Risk weight
`k8s.blocked` ×5; OCSF Detection Finding.

### 2.26 Windows hosts (`internal/winrmexec`, `api/tool_winrm.go`, `cmdguard/windows.go`) ✅

Phase 41. **`winrmexec`**, standard library only. `ValidateEndpoint(raw)`: https only (no
plaintext switch: WinRM Basic sends the password in every request), a host, no user info, query,
fragment or opaque part; an empty path becomes `/wsman`; the path must be clean (`path.Clean`
unchanged, no escapes, `\`, `@` or `%`). `ValidateCA` (empty, or at least one PEM certificate).
`Config{Timeout (30 s), MaxOutput (4 MiB, stdout and stderr together)}.Exec(ctx, endpoint, ca,
user, password, command) (Result{Stdout, Stderr, ExitCode int64, Truncated}, error)`: a context
under `Timeout`; a client whose transport has `Proxy: nil`, TLS 1.2+ against `ca` (system roots
when empty) and `CheckRedirect` → `ErrUseLastResponse`; each request a SOAP 1.2 envelope POSTed
with `Content-Type: application/soap+xml;charset=UTF-8` and `SetBasicAuth(user, password)`
(headers: `To`, `ReplyTo` anonymous, `MaxEnvelopeSize` 153600, a random `MessageID`, `Locale`,
`OperationTimeout` = half the timeout within 1–20 s, `ResourceURI` …/windows/shell/cmd, `Action`,
the `ShellId` selector), every non-constant value through `xml.EscapeText`. The sequence: Create
(`WINRS_NOPROFILE`, `WINRS_CODEPAGE` 65001; the id read from `ResourceCreated`'s `ShellId`
selector, else `rsp:Shell/rsp:ShellId`) → Command (`rsp:CommandLine/rsp:Command` = the whole
command line, `WINRS_SKIP_CMD_SHELL` FALSE, so cmd.exe runs it) → Receive (`DesiredStream`
stdout stderr, `WSMAN_CMDSHELL_OPTION_KEEPALIVE`) until a `CommandState` of `StateDone` for the
command, base64 streams appended under the shared output bound (`Truncated`), the exit code read
as int64 (an NTSTATUS such as 3221225477 kept), a WSManFault 2150858793 (`OperationTimeout`
waited out) asked again, an empty answer asked again after 200 ms → Signal terminate → Delete. The
Signal and the Delete run under `context.WithoutCancel` and `cleanupTimeout` (10 s), the Delete
deferred from the moment the shell exists, so a timeout, a fault or garbage still deletes it.
`call` maps a 3xx to `ErrRedirect`, a 401 to `ErrUnauthorized`, a body over `maxResponseBytes`
(1 MiB) to `ErrTooLarge`, a SOAP fault to its WSManFault message or reason (clipped, control
characters removed), anything not a SOAP envelope to an error (`xml.Unmarshal` is strict; an
undeclared entity such as an external one is an error, never resolved); an id from the host must
match `^[A-Za-z0-9-]{1,64}$`; a transport error drops the `url.Error` wrapper. `winrmtest` is an
HTTPS WS-Man server accepting one Basic user and password: Create/Command/Receive/Signal/Delete
over a script table (`Script{Stdout, Stderr, ExitCode, Chunks}`; an unknown command answers
cmd's "is not recognized", exit 1), the requests it saw (`Action`, `ShellID`, `Command`, `User`,
`ContentType`), `OpenShells`, `SetPassword`, and `Misbehave(HangReceive | NeverDone |
MalformedReply | EntityReply | OversizedReply | FaultOnCommand | RedirectAll | TimedOutFirst)`.

**The guard on Windows** (`cmdguard/windows.go`). `WindowsEvasion(cmd) (construct, found)`:
cmd.exe's `^` outside double quotes (`caretOutsideQuotes`, cmd's own rule), a control character
other than tab, `%VAR:...%` substring or substitution, `cmd /v` (delayed expansion; only as a
switch of cmd itself, so `cmd /c findstr /v` passes), PowerShell `-EncodedCommand` or any of its
prefixes (`-e`, `-ec`, `-en` … with `-` or `/`, `:` or a space after) and a backtick on a
`powershell`/`pwsh` command line. `Guard.BlockedFold(cmd)`: `Blocked(cmd)` or
`Blocked(strings.ToLower(cmd))`, so a lower-case pattern catches `SHUTDOWN`.

**The tool** (`api/tool_winrm.go`): `winrm_exec {target, command, username?}`, `CapCallTool`.
`Execute`: `grantedTarget` → kind `winrm` → `WindowsEvasion` (pattern `builtin:<construct>`),
else `Guard().BlockedFold` → on a refusal `command.blocked` under the agent (`tool:winrm_exec`)
and an alert, nothing opened → `pickCredential` (the target's `password` credentials, by
`username`; none or several unnamed is a refusal) → `vault.Decrypt` under `CredentialAAD` →
`MarkOpened` → `Options.WinRM.Exec(target.URL, target.CA, …)`; the error wrapped with the target's
name. Result `{target, username, stdout, stderr, exit_code, truncated}`. `createTarget` takes
`kind: winrm` (`ValidateEndpoint`, `ValidateCA`, `ca:` in the trail as for k8s); `ca` is accepted
on k8s and winrm only; `createCredential` takes only `password` there (the default), `username`
without a colon (it would split Basic's `user:password`) or a control character, at most 104
bytes. A WinRM password is not `rotatable` (409) and not `RotatableKind` for the reviews.
`list_targets` shows the endpoint. `config.WinRMTimeout` (`PAM_WINRM_TIMEOUT_SEC`) →
`Options.WinRM` (set with the front door). No migration (`0025` stays unused), no new action.

### 2.27 SQL Server (`internal/mssqlexec`, `api/tool_db.go`) ✅

Phase 42. **`mssqlexec`** over [`microsoft/go-mssqldb`](https://github.com/microsoft/go-mssqldb)
(`NewConnectorConfig`: no query-text rewriting; the root package only, so neither Azure nor
Kerberos is compiled in). `Config{Timeout (15 s), MaxRows (500), MaxBytes (1 MiB), TLS}` — the
bounds are db_query's own (`PAM_DB_TIMEOUT_SEC`, `PAM_DB_MAX_ROWS`), `TLS` is `TLSVerify`
(default), `TLSStrict` or `TLSRequire` (`ValidTLSMode`). `Leg{Host, Port, Database, User, Secret,
ReadAs, CA, App}`. `Config.Query(ctx, leg, sql, readOnly) (dbexec.Result, error)`:

1. `Precheck`: empty, a control character other than tab and line breaks, and `escapeHatches`
   (`OPENROWSET`/`OPENDATASOURCE`/`OPENQUERY(`, `BULK INSERT`, `fn_xe_file_target_read_file`,
   `fn_get_audit_file`, `fn_trace_gettable`, `fn_dblog`, `fn_dump_dblog`, the file-, registry- and
   shell-touching `xp_` procedures, `sp_OA*`, `sp_configure`, `sp_execute_external_script`,
   `sp_addlinkedserver`, `sp_addlinkedsrvlogin`, `sp_setapprole`, `sp_addsrvrolemember`,
   `RECONFIGURE`, `EXEC[UTE] AS`, `SETUSER`, `REVERT`, `CREATE ASSEMBLY`) → `ErrEscapeHatch`;
   read_only with no valid `ReadAs` is refused. Nothing is dialled.
2. `dsn`: every `msdsn.Config` field from the leg, nothing parsed or read from the environment:
   `Encryption` `EncryptionRequired` (the whole session under TLS; a server that answers
   ENCRYPT_OFF or NOT_SUP is refused before the LOGIN7) or `EncryptionStrict` (TDS 8.0, TLS before
   the prelogin, ALPN `tds/8.0`); `TLSConfig` with `ServerName` = the host, `RootCAs` = the
   target's CA (nil = system roots), TLS 1.2+, `DynamicRecordSizingDisabled`, and
   `InsecureSkipVerify` only under `TLSRequire`; `ReadOnlyIntent` = readOnly; `AppName` =
   `dbexec.AppName(agent, call)`; `Workstation` `pamvmcp`; `Protocols` `[tcp]` (no SQL Server
   Browser); `DialTimeout` = the timeout; `ConnTimeout` (each network read) = the timeout + 5 s
   (`attentionGrace`), so at the call's deadline the driver's attention path, which tells the
   server to stop, runs first; `DisableRetry`. `ValidLogin` refuses a backslash: the driver's
   NTLM provider would take `DOMAIN\user` as Windows authentication. A routing ENVCHANGE (an
   availability group sending a read-only login to a secondary) is followed by the driver with
   `ServerName` set to the routed host, verified under the same roots.
3. One `sql.Conn` from a `sql.OpenDB` of its own (`SetMaxOpenConns(1)`), closed with the call.
   Batches, in order: `SET XACT_ABORT ON; SET NOCOUNT OFF; SET IMPLICIT_TRANSACTIONS OFF; SET
   DEADLOCK_PRIORITY LOW; SET LOCK_TIMEOUT <ms>;` + (read_only) `EXECUTE AS USER = N'<ReadAs>'
   WITH NO REVERT;` → `SET SHOWPLAN_XML ON` → `"\n" + sql` (the plan; nothing executes) → `SET
   SHOWPLAN_XML OFF` → `CheckPlan` → `BEGIN TRANSACTION` → `"\n" + sql` → (read_only) `IF
   @@TRANCOUNT > 0 ROLLBACK TRANSACTION` | (read_write) `COMMIT TRANSACTION`. The leading line
   break keeps the driver from sending a text that is one bare name as an RPC to that procedure
   (its `isProc`); T-SQL ignores it. An error at any step returns, and the connection closes with
   any transaction open, which the server rolls back.
4. `ParsePlan(doc)`: `encoding/xml`, strict, a `CharsetReader` that accepts a `utf-16`
   declaration (the driver has already decoded it) and nothing else, a DOCTYPE an error, the root
   `ShowPlanXML` exactly once, every element on the path in the showplan namespace; the statements
   are the children of `ShowPlanXML/BatchSequence/Batch/Statements` (element and upper-cased
   `StatementType`); nested ones (an IF's branches, a procedure's body) are not returned; a
   document over 8 MiB is refused. `CheckPlan`: exactly one, a `StmtSimple`, of `readTypes`
   (`SELECT`, `SELECT WITHOUT QUERY`) or `writeTypes` (those and `SELECT INTO`, `INSERT`, `UPDATE`,
   `DELETE`, `MERGE`); `SELECT WITHOUT QUERY` is the server's type for a SELECT that reads no table;
   the error names what the server parsed. A plan error 262 gains the `GRANT SHOWPLAN` hint.
5. A `SELECT` of either type (`returnsRows`) is read through `QueryContext` (`readRows`: bounded by rows and encoded bytes;
   past a bound read_only stops and the driver cancels with an attention, read_write reads to the
   end unkept so the statement completes before the commit; `jsonSafe` gives DECIMAL/NUMERIC/MONEY
   their exact text, a UNIQUEIDENTIFIER its canonical form, times RFC 3339 UTC, other bytes
   base64); every other type through `ExecContext`, `Command` = `"<TYPE> <rows affected>"` (an
   `OUTPUT` clause's rows are not returned). SQL errors are `db query failed: …`, an error while
   compiling the plan `db plan: …` (the server compiles only what the user may run, so a read_only
   write is refused there by the reader's permissions, before anything runs), a refused login
   `db auth failed: …`, the secret scrubbed from either.

`ValidHost` (an IP or a DNS name: no `\instance`, port, path or space), `ValidReadAs` (a plain
identifier, not `dbo`, `guest`, `sys`, `INFORMATION_SCHEMA`), `ValidateCA`. `mssqltest` is an
in-process server: TDS 7.4 with TLS 1.2 inside prelogin packets (`handshakeConn`) or, `SetStrict`,
TDS 8.0; `RefuseEncryption`; a LOGIN7 parser (user, de-obfuscated password, database, app name,
the read-only intent bit, TDS version); SQL batches against a script table
(`Script{Plan, Columns, Rows, RowCount, Err, PlanErr, Hang}`, columns int, nvarchar,
nvarchar(max) as PLP, decimal, uniqueidentifier, varbinary), `SET SHOWPLAN_XML` answered with a
generated plan, `EXECUTE AS USER` against `AddUser`'s names (else error 15517), attentions
answered with DONE_ATTN; `Conns()` records each connection. `mssqltest.NewLive` builds the live
fixture on `PAM_TEST_MSSQL_URL` (sysadmin): database `pamvmcp_test`, login `pam_mssql_login` with
a user in `db_datareader` + `db_datawriter`, user `pam_mssql_reader` WITHOUT LOGIN in
`db_datareader`, `SHOWPLAN` for both, `IMPERSONATE ON USER::pam_mssql_reader` for the login, table
`dbo.pam_invoices`; `PAM_TEST_MSSQL_TLS` (default `require`) and `PAM_TEST_MSSQL_CA`.

**The tool** (`api/tool_db.go`): `db_query` takes `postgres` and `mssql` targets; same order
(grant → kind → deny list `Guard().Blocked`, `command.blocked` + alert → `pickCredential` →
`mssqlexec.Precheck` → `vault.Decrypt` → `MarkOpened`) → `Options.MSSQL.Query` with
`ReadAs` = the credential's `Template`. Result as on postgres plus `run_as` (the read-only user)
for a read_only call. `createTarget` takes `kind: mssql` (`ValidHost`, `database` 1–128
characters with no control character, `port` default 1433, `ca` through `ValidateCA`, `ca:` in the
trail); `ca` is accepted on k8s, winrm and mssql; `createCredential` takes only `password` there
(the default), `username` through `ValidLogin`, `template` through `ValidReadAs` and different
from the login (case-insensitive), `read_as:<user>` in the trail. An mssql password is not
`rotatable` (409) and not `RotatableKind`. `list_targets` shows host, port and database.
`config.MSSQLTLS` (`PAM_MSSQL_TLS`) → `Options.MSSQL` (with `PAM_DB_TIMEOUT_SEC`,
`PAM_DB_MAX_ROWS`; set on every instance, as `Options.DB` is); `require` is warned about at
startup. No migration (`0026` stays unused), no new action, no route change.

### 2.28 Evidence packs and posture (`internal/evidence`, `api/evidence.go`) ✅

Phase 43. **`auditchain`** gains `LineageEntry` (the Phase 29 lineage link, moved here from the
api so packs can carry it; `api.signerEntry` is an alias), `VerifyLineage(entries)
(map[kid]PublicKey, error)` (a root without `handover_sig`; each later key's `VerifyHandover`
under the one before; each `kid` = `KeyID(public_key)`; `from_id` strictly increasing; no kid
twice), and `Chain.SignEvidence(body) (kid, sig)` / `VerifyEvidence(pub, body, sig)`: ed25519
over `"pamvmcp-evidence-pack\x00" || SHA-256(body)`, a domain no head or hand-over shares.

**`evidence`**: `File{format: "pamvmcp-evidence/1", body, signature{alg, kid, sig}}`; `Body{generated_at,
generated_by, version, from, to, chain{rows []ChainRow, verified VerifyResult}, arguments
map[digest]canonical JSON, arguments_missing, trail{rows}, head SignedHead, lineage, posture}`;
`ChainRow` is `store.ChainEvent` with `prev_hash` exposed (`RowOf`). `Seal(body, sign)` encodes
compact JSON without HTML escaping (`encode`), signs those bytes, wraps them, and returns the file
and the body's SHA-256. `Verify(file, Options{Trust, Heads, Previous, AllowUnanchored})
(*Report, error)`: decoding is strict (`DisallowUnknownFields`); the body is `json.Compact`ed
before the signature check, so whitespace is not evidence and every other byte is. Checks, each a
`Check{name, ok, detail}`: `lineage`; `signature` (kid = the lineage's last entry, then
`VerifyEvidence`); `trust` (a `Trust` value equal to a lineage entry's kid or public key, or a
`Heads` entry whose `VerifyHead` holds under a lineage key; else a failure unless
`AllowUnanchored`, then a warning); `chain-verified` (`verified.ok` and its count covers the rows);
`chain` (ids increasing, each row's `prev_hash` = the row before's HMAC, the first row at or after
`from`, the last before `to`); `signer-rotation` (each lineage entry whose `from_id` falls inside
the rows is an `audit.signer_rotated` row starting `kid:<kid> ` with its `handover_sig`); `head`
(signed by a lineage key, not behind the last row, and naming its HMAC when it is that row);
`arguments` (every `args_sha256` a row names is carried and its canonical JSON hashes to it, or is
in `arguments_missing`, a warning); `trail` (rows increasing, the first and the last inside the
period); `archived-head` (per `Heads` entry: valid, and inside the rows the row's HMAC equals
it); `previous` (the previous pack's signature and lineage, its lineage a prefix of this one, its
`to` not after this `from`; adjacent periods must link, the first row's `prev_hash` = its last
row's HMAC, or overlap on identical rows). `evidencetest` builds packs over memstore and a real
chain (calls with stored arguments, `Rotate` with the hand-over row, `Seal(from, to, edit)`).

**The export** (`api/evidence.go`, with the broker): `GET /api/audit/export?from=&to=`
(`read_audit`; RFC 3339, `to` defaults to and is clamped at now, `from` must precede it):
`syncSigner` → `Chain().Verify(0)` → `chainPeriod` and `trailPeriod` (`ListChainAfter` /
`ListAuditAfter` from the start, skipping rows stamped before `from`, stopping at the first row
stamped at or after `to`: contiguous by id, and adjacent periods partition the record;
`maxExportRows` 50 000 each, else 413) → `periodArguments` (`GetCallArgs` per digest,
re-canonicalised; `ErrNotFound` → missing) → `Chain().Head` → `posture` → `evidence.Seal` with
`SignEvidence`; the signing kid and the head's kid must be the lineage's last (else 409) →
`mustAudit` `audit.export` (else 503, nothing sent) → `200 application/json`, `Content-Disposition:
attachment; filename="pamvmcp-evidence-<from>-<to>.json"`, `X-Evidence-SHA256`. **Posture**
(`GET /api/posture`, `read_audit`, every instance; `pam___posture` on the administration MCP):
`evidence.Posture{at, agents{total, active, suspended, retired, workload_bound, keys_without_expiry},
grants{live, standing, time_bound, lapsed, standing_share, standing_by_environment},
reviews{open, certified, coverage, by_kind}, targets_by_kind}` from `ListAgentKeys`
(`AgentKey.Status`), `ListGrants` (`TargetGrant.Live`), `reviewFindings` (coverage = certified /
all, 1 when none) and `ListTargets`. **`pam-broker -verify-export FILE`** (`cmd/pam-broker/verifyexport.go`)
with `-trust` (repeatable, comma-separated), `-head` (the body of `GET /api/audit/head` or a bare
signed head; repeatable), `-previous`, `-allow-unanchored`: prints every check, the warnings and
the posture, exits 0 only when every check passed. Console menu 13. No migration (`0027` stays
unused), one new action (`audit.export`), two routes.

### 2.29 Approvals from a standard MCP client (`api/tool_parked.go`) ✅

A standard MCP client hands its model the tools a server lists and its `instructions`, and sends
no method but `initialize`, `tools/list` and `tools/call`; `broker/resume` and `broker/withdraw`
(§2.9) are out of its reach, so from one an approved call ran and its result could not be
fetched. Phase 45 adds the two operations as tools, `collect_result {resume_token}` and
`withdraw_call {resume_token}`.

**Reserved names.** `policy.ToolCollectResult` and `policy.ToolWithdrawCall`, with
`policy.ReservedTool(name)`. `policy.Load` refuses a rule whose `tool` is one (so does every
caller of it: startup, the reload watcher, `POST /api/policy/simulate`); `broker.Registry.Register`
does not register a tool under one; an upstream tool is brokered as `<target>__<tool>` and a
reserved name holds no `__`. `POST /api/policy/evaluate` answers 400 for one (an evaluation
would answer the implicit deny, which is not what the front door does), and `delegate` refuses
one in its `tools` (there is nothing to hand out).

**Answered by the dispatcher.** In `mcpDispatcher`'s `tools/call`, a reserved name goes to
`api.answerParked` before `volumeRefusal` and before `broker.ProcessCall`, and nothing of the
broker's loop applies: no argument store, no `requested`/`denied`/`failed` row, no rule, no
`MayUse`, no rate count, no alert, no risk check. Two reasons. The argument is a bearer:
`ProcessCall` writes a call's arguments to the chain row's `args:` and to `call_args`, where a
resume token would outlive the call it opens. And the authorization is the token itself, bound
to the subject that parked the call (`PeekResumeToken(jti, subject)`), exactly as for the
methods. `parkedToken` reads the one argument as `ValidateArgs` would (nothing undeclared,
present, a non-empty string; an argument's name is echoed bounded by `broker.Field`, a value
never). Then `api.collectParked` → `Broker.Resume` and `api.withdrawParked` →
`Broker.WithdrawByToken`, the two helpers the methods now call too, so the chain rows
(`resumed` with `resume_jti:`, `withdrawn`) and the trail rows (`via:mcp`) are the same rows
whichever way the agent asked. The kill switch is held inside those two broker calls, before
the token is spent.

**Results.** A refusal (no such token, a spent one, another subject's, a bad argument) is
`parkedRefusal`: `toolResult(Outcome{Tool: <the tool>, Status: failed, Reason})`, `isError` true,
no call id, never a JSON-RPC error (a client shows its model a result). `collect_result`
answers the collected call's own outcome through `toolResult`, so `isError` is what the call
earned. `withdraw_call` answers the withdrawn call's outcome (`failed`, "withdrawn by the
requesting agent") with `isError` false, true only for a kill-switch refusal.

**Listing and guidance.** `api.listedTools` is `tools/list`: `Broker.ToolsFor(id)` plus the two
(`parkedTools`, schema `{resume_token: string}`, `required`, `additionalProperties: false`),
sorted by name, for every identity, delegated ones included. `Outcome.Next` (`next`, omitted
when empty) is set by `toolResult` on every `pending_approval` outcome to `pendingNext`; the
`initialize` `instructions` name both tools. Under `PAM_OAUTH_RESOURCE`, `requiredScope` maps
them to `pam:tools` like any tool that is not a listing (§2.17). No migration (`0029` stays
unused), no env var, no action, no route.

### 2.30 A stop for one target (`api/target_stop.go`) ✅

The kill switch stops everything and a kill stops one agent (Phase 22); taking one target away
from every agent meant deleting it, and its credentials, grants and pins with it. Phase 46 adds
`POST /api/targets/{id}/disable {reason}` and `/enable {reason?}` (`targetStopRoutes`,
`switchTarget`), behind `approve` like the other incident stops.

**The state** is the three columns of §2.2 on the target's row. `switchTarget` answers 409 when
the target is already in the state asked for, then makes the store's conditional update (the
claim: of N humans on M replicas exactly one disables), then writes `target.disabled` or
`target.enabled` through `mustAudit`; if the trail is down `undoTargetSwitch` puts the row back
(for a release, with the stop's own `at`, `by` and `reason`) and the answer is 503; if that fails
too, the 503 says the target may now stand as asked with no record of it (gap G62). Then the
alert. A reason is required to disable and bounded at `maxStopReasonRunes` (256). No cache:
every call that resolves the target reads its row, so a stop holds on every replica at its next
call.

**Absent, as an ungranted target is.** `Server.grantedTarget`, the one resolution every target
tool shares (`ssh_exec`, `db_query`, `http_call`, `k8s_*` through `k8sOpen`, `winrm_exec`,
`list_credentials`, `upstreamTool.Execute`), checks the grants of every holder first and the
stop second, and answers `errNotAuthorized` either way; a stopped call is not stamped on the
grant. `agentTargets` (`list_targets`) leaves a disabled target out. `request_access` answers
its unknown-target refusal (`target not available`) before it looks at grants, `release_access`
its no-grant refusal, and `delegate` its cannot-be-delegated refusal for an upstream tool of a
disabled target (after `heldByAll`). `api.listedTools` leaves a disabled upstream's tools out
of `tools/list`: it reads `disabledTargets` from the store when, and only when, the caller is
listed an `upstreamTool`, and a store that cannot answer fails the listing. The registry keeps
those tools, so a call to one still reaches `Execute` and is refused there.

**Stopped, not failed.** The refusals above are `targetStopped(err, t)`, that is
`broker.Stopped(err, why)` with `why` = `target <name> is disabled: <reason>`, when the stop and
not the agent's standing is what refused: the agent held the grant (or, for `request_access`,
asked for one). `broker.execute` finds the wrapper with `errors.As`, marks the outcome
(`stopped`, `stopReason`; unexported, so nothing serialised carries them) and `finish` chains it
as `broker.tool_call.stopped` with `RecordReason(out)`, while `Outcome.Reason`, what the agent
reads, stays `err`'s text. `broker.IsOperatorStop(out)` is true for it and for a kill-switch
outcome; `ActionOf` names both `stopped`. In `api`: the dispatcher's trail row uses
`RecordReason` (`callDetail`) and skips `riskAfter`; `decisionAnswer` gives the approver of a
parked call the record's reason, in the answer and on the `approval.granted` row, after the
agent's copy was sealed. The risk score counts chain `denied` and `failed` (§2.13) and so does
not count a stop. An agent with no grant on the target gets a plain `errNotAuthorized`:
`failed`, its own.

**What does not change.** Credentials, grants and pins (storetest holds `PinsVersion` still);
the expiry sweep; rotation (§2.21) and pinning (§2.9), which are administrative acts on the
target; a call already inside `Execute`. `evidence.Posture.TargetsDisabled`
(`targets_disabled`, always present) counts disabled targets in `GET /api/posture`,
`pam___posture`, console menu 13 and every pack; a pack that carries it needs a verifier that
knows the field, because `evidence.open` decodes with `DisallowUnknownFields`. Console menu 1
shows a State column and `9=Disable/Enable`. Migration `0030`, two actions, two routes, no env
var.

### 2.31 The human behind a session (`jwtid`, `agentid`, `broker`, `api`) ✅

`on_behalf_of` is the agent's owner, fixed at registration. When one agent serves several
people, Phase 47 lets the session carry the person: an issuer in `PAM_AGENT_ISSUERS_FILE`
declared `delegation: user` mints a human's tokens for an agent (the OAuth authorization-code
flow of an MCP client acting for a user, or an RFC 8693 token exchange).

**The token** (`jwtid`). `Issuer.Delegation` (`""` or `DelegationUser`; anything else is a load
error), `Issuer.UserDelegation()`, `Verifier.UserDelegation(issuer)`. After the signature and
the standard claims, `Verify` reads, for such an issuer only, `clientOf(rawPayload)`: `act.sub`
when the token carries an `act` (the outermost actor; an `act` that is not an object or names
no `sub` is refused), otherwise `client_id` or `azp` (refused when both are present and
differ), and a token naming none is refused. `Claims.UserDelegation`, `Claims.Client`, and
`Claims.User` = `sub` unless `sub` is the client itself (the client's own credentials: nobody
is behind it), after `validUser` (at most `MaxUserLen` = 255 bytes, valid UTF-8, no control
character). The three claims are decoded apart from the rest of the payload, so a token from
any other issuer is judged exactly as before whatever it holds under those names.

**The identity** (`agentid`). `JWTVerifier` resolves the agent with
`GetAgentKeyByBinding(issuer, claims.Client)` for a user issuer and `(issuer, claims.Subject)`
otherwise: the two bindings never cross. `Identity.User`; `Identity.Subject()` is
`agent-key:<id>;user=<user>` when there is one (the key id is digits, so a user's name cannot
forge the separator, and such a subject never reads as a delegation's), which binds the MCP
session id and every resume token to the agent and the person together and makes the per-subject
cap on parked calls per person. `api.addAgent` takes `identity.client` under a user issuer and
refuses `identity.subject` there, and the reverse under any other; the value rests in the
binding's `subject` column; the `agent.create` row says `client:` or `subject:`.

**Policy.** `policy.Caller.User`, `caller.user` in `callerFields`: absent when empty, so every
value operator fails for an agent acting on its own. `broker.callerOf` projects it. Since gap G63,
`Caller.UserIssuer` and `caller.user_issuer` beside it (`Identity.UserIssuer`, Phase 50): absent
when there is no user or no issuer was kept. The rehearsal (`evaluatePolicy` with `user`) and
the replay derive it from the binding of the agent whose session carried the user, the root of a
delegated call's chain (`userIssuerOf`: `AgentKey.Issuer` when that issuer is declared
`delegation: user`), since a person's token reaches PAMvMCP only through such an agent; the
record itself is unchanged.

**The record.** `broker.userField(id)` appends ` user:"…"` (`Field`, `MaxUserRunes` = 255, so a
verified user is never cut) to every chain row in `chainEvent` and `chainApproval`. In `api`,
`agentAuth` puts the identity in the request context (`withAgent`) and `Server.audit` and
`mustAudit` append `sessionUserField(ctx, actor)`: the user of the request's identity, or of the
identity whose call is executing (`broker.IdentityOf`; `execute` now derives the context its
hooks run under from the one that carries the caller), when and only when the row's actor is
that agent. So the dispatcher's rows, a tool's own rows and the hooks' rows carry it without
any call site naming it. `decisionAnswer` adds `user:` to the approver's row from
`Outcome.User`, which `decidedBy` sets beside `Agent`. `getRun` answers `user` from the
session's rows (`broker.ParseFields`).

**Parked calls and four-eyes.** `park` stores `SessionUser`; `identityOf` restores it, so an
approved execution runs for that human and the rows a decision writes say so;
`PendingApproval.User`; `Decide` refuses an approver whose name equals it (`EqualFold`,
`ErrFourEyes`, `reason:four-eyes`), as an owner's; `eligibleApprovers` mints no decision link
for them; `alert.Approval.ForUser` is on the card and `linkView.User` on the page a decision
link opens (gap G58).

**Delegation.** `delegate` writes `Delegation.SessionUser` from the delegating identity
(`Server.delegator` carries the executing identity's user onto the rebuilt one);
`DelegatedIdentity` reads it into `Identity.User`; `ResolveDelegation` refuses a chain whose
links do not all name the leaf's user.

**What-ifs.** `POST /api/policy/evaluate` takes `user` (bounded; with a `delegation` it must be
the row's own or omitted; recorded as `as_user:`); `simulatePolicy` sets `Identity.User` from
each replayed row's `user:`.

**Limits, stated.** Four-eyes compares the approver's PAMvMCP username with the token's `sub`
(and, since Phase 50, with the human bound to it, §2.33);
rate, budget and risk stay per agent; `agents:`/`not_agents:` name agents. Migration `0031`, no
route, no action, no env var; one issuer key (`delegation`), one identity input (`client`), one
caller attribute (`caller.user`), one evaluate input (`user`).

### 2.32 Upstreams that need a login (`internal/oauthlogin`, `api/oauth_login.go`) ✅

The gateway injected a bearer, a header, or a token minted from client credentials (Phase 27).
An MCP server or an API that accepts only a user's OAuth login could not be fronted. A
credential of kind `oauth_login` on an `mcp` or `http` target makes PAMvMCP that server's OAuth
client.

**Discovery and registration** (`oauthlogin`, standard library only). `Finder.Discover(ctx,
resourceURL, mcp, want)`: an unauthenticated request to the target (an `initialize` for an MCP
endpoint, a `GET` otherwise) and the `resource_metadata` of the Bearer challenge on its 401
(RFC 9728 §5.1; a relative reference is the resource's own), then the well-known path with the
resource's path inserted, then the root form; the document's `resource` must be the target's
origin and its path or a parent of it on a segment boundary (`sameResource`); one authorization
server, or the one `want` names among those listed (`ErrSeveralServers` otherwise); that
server's metadata from RFC 8414's path, then the two OpenID Connect forms, with `issuer` equal
to what was asked; `code_challenge_methods_supported` must hold `S256`; each endpoint a usable
URL. `Server{Resource, Issuer, AuthorizeURL, TokenURL, RegisterURL, RevokeURL, AuthMethods,
Scopes}`. `Finder.Register` is RFC 7591 (`PreferredMethod`: basic, else post, else none).
`NewVerifier`, `Challenge` (S256), `AuthorizationURL` (the code request with `state`,
`code_challenge` and `resource`). `checkURL` holds every URL a server named to https (http only
under `PAM_UPSTREAM_ALLOW_HTTP`), a host, no user, no fragment; redirects are never followed;
bodies are bounded at 256 KiB; nothing a server answered is returned but the fields read.

**Starting.** Two doors to one core, `beginLogin(t, whose, startedBy, loginInput)`. The shared
login: `POST /api/targets/{id}/oauth/start` (`manage_targets`; `startLogin`), body `client_id?`,
`client_secret?`, `scope?`, `authorization_server?` (`loginInput`). On a `UserLogin` target it is
409, pointing at the human's own start, and `user` and `issuer` are retired (400) (Phase 53). A
human's own login: `POST /api/me/logins` (`read_inventory`, every human with a row, never the
bootstrap principal; `startMyLogin`), body `target` (a name), `issuer?`, `subject?` and the same
`loginInput`. The target must be `UserLogin` (409 otherwise). The login is for one of the
human's **proven** bindings (Phase 52) at an issuer still declared `delegation: user`, narrowed
by `issuer` and `subject`: none is 409, several 400, so the (issuer, subject) is chosen among
their proofs and never typed (gap G61's `userRef`). `beginLogin` needs `Options.PublicURL` and
`Options.OAuthStateKey` (409 otherwise). Any other credential on the target is 409; a connected
login of the same person (`isLoginOf`) is 409; a pending one is replaced, and when the start names
no client and discovery finds the same token endpoint, its client is kept rather than a new one
registered (gap G68). After
discovery and registration: a state `pol1.<nonce>.<mac>` (`stateMAC(oauthStateLabel, nonce)`
under `OAuthStateKey`), the PKCE verifier `loginVerifier(nonce)` = the MAC of the nonce under a
second label, so it is stored nowhere and only a key holder can compute it from a state that
travelled through a browser; a pending credential (reserved id, `loginSecret{refresh_token,
client_secret, auth}` sealed under `CredentialAAD`, `ConnectedAt` nil); the `oauth_logins` row
(`TokenHash(state)`, the starter in `started_by`, and the hash of 32 random bytes in
`browser_hash`, which go to the browser as the cookie `cookieFor("pamvmcp_login", state)`, the base and 16 hex digits of the state's hash, so each start has its own (gap G64), `browserCookie` with
`Path=/api/oauth/callback`, as Phase 52's sign-in cookie is set; ten minutes);
`oauth.login_started` through `mustAudit`, under the starter, the credential deleted if that
fails. The answer carries the authorization URL, the server, the client, the redirect URI and
whom it is for (`for_user`, `for_user_issuer`).

**The callback** (`GET /api/oauth/callback`, no authz: the state is the credential, on the
administration mux; `loginCallback`). The MAC first, then `ConsumeOAuthLogin` (the spend); a
failure of either is one 404 page, counted by `AuthFailures`, recorded as `oauth.login_refused`
once a minute per address. From the spend on the cookie is cleared and the context is detached
from the browser. Then the browser (Phase 53): the hash of the cookie the state names (`cookieFor`) must be the
row's `browser_hash`, in constant time, and a row without one (pending across the upgrade) never
completes; otherwise 403, the pending credential deleted, `oauth.login_failed stage:browser`,
counted by `AuthFailures`. For a per-user login, the starter must still hold a proven binding
to exactly (`for_user_issuer`, `for_user`) (`stillProven`); otherwise 409 and
`stage:proof`. An `error` parameter, a missing code, a refused exchange or an answer with no refresh token delete
the pending credential and write `oauth.login_failed`. Otherwise `Minter.Exchange` with the
derived verifier, the sealed secret rewritten with the refresh token, `ConnectCredential` on the
envelope read, and `oauth.login_completed` under the administrator who started, through
`mustAudit`: if the trail is down the token is revoked at the server, the credential deleted
and the page says so (503). The page is standalone (CSP `default-src 'none'`, no script).

**Per call** (`injectedHeaderFor`, `pickLogin`, `loginToken`). The login considered is the one
whose `ForUser` is `""`, or on a `UserLogin` target the session user's (`sessionUserOf`: the
executing identity's `User` and `UserIssuer`, a `userRef`; `errLoginNoUser` for none,
`errNoLogin(t)` naming the start route when that person has no login; another person's is never a
fallback); a pending one is `errLoginPending`. A person is the pair (gap G61): `pickLogin` takes
the login whose `ForUser` and `ForUserIssuer` are the session's, else one whose issuer `''`
`sameIssuer` reads as the session's, which it does only while exactly one issuer is declared
`delegation: user` (`soleUserIssuer`, `jwtid.Verifier.UserIssuers`); with several, a login that
does not say whose it is serves nobody. The same `sub` from another issuer never rides it. `loginToken`:
the minter's cached token, else under `loginLocks` (one refresh per credential on this replica)
and `waitLease(oauth_refresh.<id>)` (one across replicas; the lease is `acquireSettingLease`,
shared with Phase 36's rotation, and lasts `refreshLeaseFor`: the token request's own bound plus
`broker.SettleTimeout` for the swap plus a margin, so nothing done under it outlasts it, gap
G56; a call waits `refreshWaitFor`, as long as another replica's request may take) the row is read again, opened,
`Minter.Refresh`ed with its `Resource`, and a refresh token that changed is re-sealed and swapped
with `RotateCredentialSecret` under `broker.Settled` (`oauth.token_rotated`; a swap that fails is
`upstream.token_failed` and logged). The access token, the refresh token and the client secret
are each `broker.MarkOpened` and in the redactor. A mint failure is `errTokenMint` as for
Phase 27, so the callers' 401 retry and `upstream.token_failed` apply unchanged.
`list_credentials` leaves out other people's logins (`isLoginOf`). `pinUpstream` takes `{user,
issuer?}` on a `UserLogin` target, the issuer resolved as for a start (`upstreamClientFor`).

**Ending** (`revokeLogin`, `revokeAtServer`). `deleteCredential` and `deleteTarget` call the
server's revocation endpoint before the row goes and record `revoked_at_server:true|false|none`
(`logins_revoked:N` on a target); the deletion never waits on the answer. `SweepOAuthLogins`
(the minute ticker) deletes login rows `loginSweepGrace` (two minutes) past their expiry and the
credentials they never connected (`oauth.login_expired` under `system`); the grace is twice
`loginCompletionBudget`, the callback's own bound after the spend, so a consent given in the
window's last moment is not deleted from under its completion (gap G57).

`Options.OAuthStateKey` (main: the chain key under custody with the label
`pamvmcp-oauth-login`); `PAM_PUBLIC_URL` no longer requires `PAM_APPROVAL_LINKS`. Test doubles:
`oauthlogin/oauthtest` (an authorization server with rotation and reuse detection) and
`mcptest.Server.Protect`. Migration `0032`, two routes, six actions, no env var.

### 2.33 The person behind a session, by who they are (`api/user_subjects.go`, `broker/park.go`) ✅

Phase 47 (§2.31) names the human behind a session by the token's `sub` and four-eyes compared
that string with a PAMvMCP username. An identity provider whose subjects are opaque ids never
issues a `sub` that equals a username, so the person was in the record and in policy and could
still approve the call they asked for. Phase 50 lets an administrator say who a subject is.

**The binding** (`store.UserSubject`, §2.2). `POST /api/users/{id}/subjects` (`bindUserSubject`,
`manage_users`): `issuer` must satisfy `opts.Issuers().UserDelegation` (a binding under any
other issuer would name a subject no session can carry; with the front door off there is no
issuer set and every binding is `409`); `subject` must satisfy `jwtid.ValidUser` (what
`validUser` holds a token's `sub` to: non-empty, at most `MaxUserLen` bytes, UTF-8, no control
character) and equal its own `TrimSpace`, because the lookup is exact and a pasted space would
make a binding that never matches. `BindUserSubject`, then `user.subject_bound` through
`mustAudit`; when the trail is down the row is deleted again and the answer is `503`.
`DELETE …/subjects/{sid}` (`unbindUserSubject`) reads the row (it must be that user's),
deletes it, writes `user.subject_unbound` through `mustAudit`, and binds it again when the
trail is down: an unbinding widens who may approve, so it does not happen off the record
either. `listUsers` answers `userView` (the user plus `subjects`); `deleteUser` counts the
bindings the cascade is about to remove and puts `subjects_unbound:` on its row.

**The issuer rides with the user.** `agentid.Identity.UserIssuer`, set by `JWTVerifier.Verify`
from `claims.Issuer` when (and only when) the token named a user. `park` stores it as
`ParkedCall.SessionUserIssuer` and `identityOf` restores it, so an approved `delegate` mints
its child from an identity that still has it. `delegateTool` writes
`Delegation.SessionUserIssuer` from the delegating identity, `Server.delegator` carries it onto
the rebuilt one, `DelegatedIdentity` reads it back, and `ResolveDelegation` refuses a chain
whose links do not all name the leaf's issuer, as it refuses one whose links name another user:
the same `sub` at another identity provider is another person. `Identity.Subject()` does not
include it (an agent is bound to one issuer, so the key id already implies it, and a subject
that changed would orphan the calls parked across an upgrade); policy does not read it.

**The resolution** is one function, `Broker.SessionAccount(ctx, parkedCall)`: `""` when the
call has no user or the row carries no issuer (one parked before migration `0034`; the store is
not asked), else `ApprovalStore.UserBySubject(issuer, sub)` → the username, `""` on
`ErrNotFound`, and the error otherwise. `UserBySubject` is part of `ApprovalStore` and not an
option of its own, so an approval flow cannot be wired without it. `broker.Excluded(p, account,
name)` is the one predicate of who may not be the second pair of eyes: the root owner, every
owner along a delegation chain, a username equal to the `sub`, and `account`; all
`EqualFold`, and an empty name never matches.

**Where it is asked.**

| Caller | On an account | On an error |
|---|---|---|
| `Decide` | `Excluded` → `ErrFourEyes`, chain row `reason:four-eyes`, `403` | `ErrFourEyesUnchecked`: chain row `reason:four-eyes-unchecked`, nothing claimed, the call stays parked; `decisionAnswer` → `503` and the same reason on the trail row |
| `linkDecide`, before the spend (gap G60) | nothing; `Decide` asks again | `503` and `reason:four-eyes-unchecked via:link` on the trail; the link is not spent. A failure only in `Decide`'s read, after the spend, says the link is spent |
| `mintLinks` → `eligibleApprovers(users, p, account)` | no link for that human (the same `Excluded`) | no link at all; the card goes out without them |
| `PendingApprovals` | `PendingApproval.UserAccount` (`user_account`) | the listing fails (`500`): a queue is not shown as if it were whole |
| `pendingEvent`, `viewOf` (`Server.sessionAccount`) | `alert.Approval.ForUserAccount` (`forWhom`: *sub (PAMvMCP user name)*), `linkView.UserAccount` | shown without the account, logged; nothing is decided there |

Because `Decide` resolves at decision time, a binding made while a call waits counts, and a
decision link minted before it is refused when it is used (the link is spent first, as for any
refusal after the spend, §2.23). An unbinding counts the same way.

**Unchanged on purpose.** `caller.user`, `userField` and `sessionUserField` still carry the
`sub`: no rule and no row reads the binding. (Since gap G63 a rule can read the issuer,
`caller.user_issuer`; still not the binding.) Rate, budget and risk stay per agent.

**Limits, stated.** A binding is an administrator's statement; PAMvMCP never sees the person
authenticate at the identity provider. A call parked before the upgrade is judged by the name
alone. Bindings of an issuer later removed from the issuers file stay listed and match
nothing. Migration `0034`, two routes, two actions, no env var. (Phase 52 lets the human prove a
binding, §2.34.)

### 2.34 A binding proven by signing in (`api/signin.go`, `internal/signin`) ✅

Phase 50's binding is an administrator's statement. A human proves one by signing in at the
identity provider in the browser they are signed on to the console with; the subject of the ID
token is bound to them as proven. An issuer can then require the proof of whoever decides its
users' calls.

**The declaration** (`jwtid.Issuer.SignIn`, `jwtid.SignIn{ClientID, ClientSecretFile,
Approvers}`). Only under `delegation: user`, with a `client_id`, `approvers` empty or `proven`
(`ApproversProven`), and an `issuer` that is a `WebURL` (https, or http on loopback). The secret
file is read when the verifier is built (empty or unreadable refuses). `jwtid.New` gives each
issuer it fetches from (a `jwks_url`, or `signin:`) one `webClient` (TLS 1.2, the `ca_file` roots,
a bounded request, no redirect), used for the JWKS and for sign-in; an issuer whose keys are a
file fetches nothing and its `ca_file` is not read (gap G66); `SignInClient{Issuer, ClientID, ClientSecret, ApproversProven, HTTP}`
is what `Verifier.SignIn(issuer)` hands out; `SignInIssuers()` lists them, `ApproversProven(issuer)`
answers the broker. main refuses to start, and a reload is refused, when an issuer declares
sign-in and `PAM_PUBLIC_URL` is unset (`signinNeedsPublicURL`).

**The provider** (`internal/signin`). `Discover` reads `<issuer>/.well-known/openid-configuration`
when a sign-in starts and again at the callback, not at startup, so PAMvMCP's availability does
not hang on the provider's: the document must name exactly that `issuer`, an authorization and a
token endpoint that are `WebURL`s, the code flow and PKCE S256 when it lists them, and S256 for a
public client. `AuthorizationURL` asks `response_type=code`, `scope=openid`, the state, the nonce
and the S256 challenge. `Exchange` posts the code with the verifier and the client
(`oauthlogin.PreferredMethod`: Basic or the form with a secret, the id alone without) and returns
the `id_token`; no error carries the code, the verifier or the secret.

**The start** (`POST /api/me/subjects/prove`, `startProof`). A human with a row, never the
bootstrap principal. A state `psi1.<nonce>.<mac>` (`stateMAC(signinStateLabel, nonce)` under
`Options.OAuthStateKey`, the key of Phase 48 under a label of its own); the PKCE verifier and the
OpenID nonce are MACs of the nonce under two more labels, stored nowhere. 32 random bytes are the
browser's half, set as the cookie `cookieFor("pamvmcp_signin", state)` (`signinCookieFor`; one per sign-in, gap G64: `HttpOnly`,
`SameSite=Lax`, `Path=/api/signin/callback`, `Secure` when the public address is https, ten
minutes); the `signin_states` row holds both hashes, the human and the issuer. Nothing is
recorded: nothing has changed.

**The callback** (`GET /api/signin/callback`, `signinCallback`, administration mux, no authz).
The MAC, then `ConsumeSignInState` (the spend); a failure of either is one 404 page, counted by
`AuthFailures`, recorded as `signin.refused` under `anonymous` once a minute per address. After
the spend the cookie is cleared, the context is detached from the browser for
`signinCompletionBudget`, and every refusal is a `signin.refused` row under the human with its
`reason:`: the cookie (`another-browser`, compared in constant time, also counted by
`AuthFailures`), the provider's `error`, a missing code, the issuer no longer declaring sign-in,
discovery, the exchange, `Verifier.VerifyIDToken` (the issuer's own keys through `signed`, the
half of `Verify` that checks the signature; then `iss` the issuer asked, `aud` the client, `azp`
when present and required with several audiences, `exp`, `iat`, `nbf`, the nonce in constant
time, the `sub` held to `validUser`; the resource indicator does not apply). Then
`ProveUserSubject` (`ErrConflict` → 409, naming who proved it) and `user.subject_proven` through
`mustAudit`, or `RestoreUserSubject`; a restore that fails is said (gap G62). The page is
standalone, `default-src 'none'`, no script, and links back to the console.

**Requiring the proof** (`broker.WithProvenApprovers`, installed by `api.New` from
`approversMustBeProven`; `Broker.Unproven(ctx, p, name)`; `ApprovalStore.ProvenAt`). For a parked
call with a user and an issuer that requires it, a human with no proven binding at that issuer is
refused in `Decide` after four-eyes (`ErrApproverUnproven`, chain row `reason:approver-unproven`,
`decisionAnswer` → 403), with no administrator exception; a proof that cannot be read is
`ErrProofUnchecked`, an `ErrFourEyesUnchecked` whose answer says it was the proof (gap G67); `mintLinks` mints links only for the
others; `linkDecide` asks before the spend, so a lookup that fails leaves the link usable (gap
G60). A lookup that fails is `ErrFourEyesUnchecked`. The requirement is read at each decision, so
a reload applies at once. A call parked with no issuer is not asked about.

**Shown.** `GET /api/users` lists each binding with `made` and `proven_at` (`subjectView`);
`GET /api/me` adds `signin_issuers` and the human's own `subjects`. Console: main menu 14, *Prove
Sign-in* (`prove()`: the POST, then `location.assign` to the provider), and *(proven)* or
*(stated)* beside each subject on Work with Users.

**Limits, stated.** PAMvMCP sees subjects, not people: two accounts at one provider are two
subjects. A proof is as good as the browser that holds the PAMvMCP key. A call parked with no
issuer, before Phase 50, is not subject to the requirement. Migration `0036`, two routes, two
actions, no env var.

### 2.35 An OAuth client by the rules of MCP 2026-07-28 (`internal/clientkey`, `api/client_key.go`, `api/scope_challenge.go`) ✅

Phase 56 holds the logins of §2.32 and the sign-ins of §2.34 to the client rules of
MCP 2026-07-28.

**The client, in order** (`beginLogin`). `loginInput.Registration` is `""`, `metadata` or `dcr`
(`clean`: anything else, or a registration beside a named client, is 400). The kinds are
`regManual`, `regKept`, `regMetadata` and `regDCR`:
1. a named `client_id` (`manual`);
2. `keptClient` from the pending or stepped-up login being replaced, only when its `issuer` and
   `tokenURL` equal the server's (`kept`, the credential keeping its original `Registration`);
3. `srv.TakesClientKey()` (`client_id_metadata_document_supported`, `private_key_jwt` listed,
   ES256 among the signing algorithms if any are listed) with `clientDocumentURL() != ""`
   (`PAM_PUBLIC_URL` set and https, or http while plaintext upstreams are allowed). The client
   is `{ID: <PAM_PUBLIC_URL>/oauth/client.json, Method: private_key_jwt}`, kind `metadata`.
   `registration: metadata` where that is impossible is 409;
4. `finder.Register`, `dcr`, now with `application_type: web`.

The credential records `AuthIssuer` (the server's own `issuer` from its validated metadata; `Discover`
now keeps `md.Issuer`) and `Registration`. The login row records `IssRequired`
(`authorization_response_iss_parameter_supported`). The start's answer carries `registration`
beside `registered` (true only for `dcr`), and `oauth.login_started` writes `registered:<how>`,
`iss_required:` and, for a step-up, `step_up_of:<id>`.

**The key** (`clientkey`). ES256 on P-256:
- `Generate`: PKCS#8, base64. `Parse`: P-256 only. `ID`: the RFC 7638 thumbprint.
- `JWK`: the public half only. `KeySet`; `Document`; `ClientID`.
- `Assertion(clientID, audience, now)`: `iss` = `sub` = the client, `aud` = the server's issuer
  as a lone string, `iat`, `exp` one minute on, a random `jti`, header `typ`
  `client-authentication+jwt` (RFC 10070).

The api keeps it under custody:
- the first key is the key material `oauth_client_key`, made on first use (`custodyKey`,
  insert-if-absent, a race reads the winner's);
- the setting `oauth_client_keys` lists the keys in force, oldest first; the last signs.
  `clientKeys` caches the list for five seconds.

`POST /api/oauth/client-key/rotate` (`manage_users`, `rotateClientKey`):
- seals a new key as `oauth_client_key.<kid[:16]>`;
- `SwapSetting`s the list to [the key in force, the new one], dropping older ones; a conflict
  is 409;
- audits `oauth.client_key_rotated from:<kid> to:<kid>` through `mustAudit`, swapping the list
  back when the trail is down.

`GET /oauth/client.json` and `GET /oauth/jwks.json` are public on the administration mux (404
without a document URL). The document is cacheable five minutes, the key set one.
`oauthcc.Client` gains `Assert` and `Issuer`. `post` sends `client_id`, `client_assertion_type`
and a fresh `client_assertion` for `private_key_jwt`, at the token and the revocation endpoints
alike. `api.loginClient` (now a method) wires them for such a credential.

**Which server answered** (`issAccepted`, RFC 9207 §2.4 as MCP 2026-07-28 tabulates it):
- a present `iss` must equal, byte for byte, the credential's `AuthIssuer` or the sign-in's
  `Issuer`; a repeated one is refused;
- an absent one is refused when `IssRequired`, and accepted otherwise;
- a login with no `AuthIssuer` (pending across the upgrade) completes nothing.

`loginCallback` applies it right after loading the credential, and `signinCallback` right after
spending the state. Both come before the browser check and before `error` or `code` is read. A
refusal is `oauth.login_failed stage:issuer`, or `signin.refused reason:"issuer: …"`. `signin.Discover`
reads `IssParameter`, and `startProof` records it on `SignInState.IssRequired`.

**Scope challenges.**
- `mcp.InsufficientScope` parses Bearer challenges (RFC 9110 auth-params, quoted values, scope
  tokens per RFC 6749 §3.3, at most 512 characters).
- `mcp.Client.post` turns a 403 with one into `*mcp.ScopeError`. `httpexec.Result.Challenges`
  keeps a 401's or 403's `WWW-Authenticate` values out of the agent's view.
- `redactor.loginID` names the oauth_login a header came from.
- `upstreamTool.forward` passes every failure through `challenged`. `http_call` checks a 403
  itself and adds `scope_challenge` and `note` to the result.
- `scopeChallenged` unions the scopes into `Credential.ScopeChallenge` (`SetScopeChallenge`,
  only on oauth_login rows), audits and alerts `oauth.scope_challenged`, and tells the agent who
  connects again.
- In `beginLogin` a connected login with a challenge is no longer a 409 but `stepUp`:
  - its client is kept for its server;
  - the scope is `unionScopes(had, challenged, asked)`, at most 512, else 400;
  - after discovery and the client, the old login is `removeCredential(… " via:step-up")`, so
    the unique index on (target, user) holds.

Migration `0040_oauth_client`: `credentials.auth_issuer`, `registration`, `scope_challenge`;
`oauth_logins.iss_required`; `signin_states.iss_required`. Storetest `oauthClient`. Three routes,
two actions (`oauth.client_key_rotated`, `oauth.scope_challenged`, a finding), no env var. Test
doubles:
- `oauthtest`: `MetadataDocuments`, `DocumentsWithoutKeys`, `IssParameter`, `Tenant`, `Reach`,
  `DocumentFetches`, `LastRegistration`, `ScopeOf`, and `TokenRequest.Kid`. It fetches the
  document, holds it to its URL, its redirect URIs and no secret, and verifies assertions
  (signature, `typ`, `iss`/`sub`, `aud` = issuer, `exp`, single-use `jti`);
- `jwtidtest.NameIssuerInResponses`;
- `mcptest.ChallengeScope`.

### 2.36 Ending a session from outside (`api/run_stop.go`, `api/signals.go`, `jwtid/set.go`) ✅

Phase 57.

**A stop for one run.** `POST /api/runs/{session}/stop {reason}` (`approve`, `stopRun`):
- refuses an empty reason or one over 500 runes (400);
- refuses a run with no chain rows (404);
- `StopRun`s the row (ErrConflict 409), with the reason `stopped by <human>: <reason>`;
- `mustAudit`s `run.stopped` (`run:`, `agent:`, `by:`, `reason:`), `UnstopRun`ning and answering
  503 when the trail is down;
- then, under `broker.Settled`:
  - `WithdrawWhere` the run's parked calls;
  - `revokeDelegationsMintedIn`: the `delegate` calls executed in the run, by the chain rows'
    `tool:` and `call:`, matched to `Delegation.CallID`, with their `descendants` revoked and
    their parked calls withdrawn;
- alerts.

The broker's `WithRunStop(s.runStopped)`:
- `runStopped` reads `GetStoppedRun` and fails closed when it cannot.
- `ProcessCall` checks it right after the kill switch, as `killed`: `denied: run stopped: …`,
  chained `stopped`, no risk.
- `Resume` checks it on a still-parked call's run, and on a decided outcome's run after opening
  it and before spending the token: such a collection is refused, as `killed`, and the token is
  left as it was.

`runViews` takes the stopped runs (`ListStoppedRuns`) and lists each one's `stopped`.

**The Shared Signals receiver.** `jwtid.Issuer.Signals` (`audience`, optional, no spaces, ≤ 2048)
declares a transmitter; `Verifier.Signals(issuer)` reads it. `Verifier.VerifySET(token,
defaultAudience)` → `jwtid.SET`:
- `signedTyped`: `signed` with the header; `signed` itself now refuses `typ` `secevent+jwt`, so a
  SET is never an access token or an ID token;
- `typ` `secevent+jwt` (or `application/…`), and an issuer that declares `signals:`;
- `aud` naming the declared audience, else `PAM_PUBLIC_URL`;
- `iat` present, not in the future past the skew, at most `SETMaxAge` (24h) old;
- a `jti` ≤ 256, and 1–8 events.

`subjectOf` reads `sub_id` (or an event's `subject`, as earlier CAEP drafts put it): an `iss_sub`
identifier naming that issuer, or an `opaque` one; anything else names no subject.
`EventTime` is the event's `event_timestamp`, else `toe`, else `iat`. `jwtid.Claims.IssuedAt` is
new; `jtiOf` and `unixOrZero` read the claims.

`POST /api/signals` (no authz, `receiveSignal`):
- the failed-auth throttle;
- `Content-Type: application/secevent+jwt`; a body ≤ 64 KiB;
- `VerifySET`. A refusal is 400 with an RFC 8935 `err` (`invalid_request`, `invalid_key`,
  `invalid_issuer`, `invalid_audience`), counted, and `signal.refused` at most once a minute per
  address (`signalMemo`).
- `SpendSET(issuer, jti)`: one already spent is 202, and nothing else happens.
- `actOnSignal`, on a person (the issuer is in `UserIssuers`) and/or the agent bound to (issuer,
  subject):
  - session-revoked and credential-change: `RevokeSubjectBefore(event time)`;
  - account-disabled: `SetSubjectDisabled(true)`, and the agent suspended
    (`SetAgentKeyDisabled`, `agent.suspended reason:signal`);
  - account-enabled: `SetSubjectDisabled(false)`;
  - account-purged: `PurgeSubject`, and the agent suspended.

  Each of the three that stop runs also withdraws the parked calls (by `SessionUser` and its
  issuer for a person, `WithdrawAllOf` for an agent) and revokes the delegations (by session
  user, `revokeDelegationsOfUser`; or `revokeDelegationsOf`).
- `mustAudit`s `signal.received` (`issuer:`, `jti:`, `events:`, `subject:`, `format:`,
  `effects:`). When the trail is down it `ForgetSET`s the jti and answers 503, so the
  transmitter's retry acts again, harmlessly, and is recorded.
- alerts when anything was done; 202.

`SweepSpentSETs` runs on the minute ticker, past `SETMaxAge` and an hour.

`agentid.JWTVerifier.Verify` reads `GetSubjectSignal` for the agent's bound subject and for the
person behind the token, and refuses a token `SubjectSignal.Refuses` (disabled, purged, or
issued before `NotBefore`; a token with no `iat` counts as before). A signal that cannot be read
refuses the token.

Migration `0041_run_stop_signals`: `stopped_runs`, `subject_signals` and `spent_sets`.
`RunStopStore` (`StopRun`, `GetStoppedRun`, `ListStoppedRuns`, `UnstopRun`) and `SignalStore`
(`SpendSET`, `ForgetSET`, `SweepSpentSETs`, `RevokeSubjectBefore`, which only moves forward,
`SetSubjectDisabled`, `PurgeSubject`, which nothing undoes, and `GetSubjectSignal`). Storetest
`runStop` and `signals`; pgstore `Reset` now also truncates `modern_runs` (Phase 55's, missed
then) and the three new tables. `jwtidtest`: `SET`, `SETClaims` (`Iss`, `Typ`, `Extra`) and
`SignalAbout`. Two routes, three actions, no env var.

### 2.37 Plans, and policy asked again at the approval (`broker/plan.go`, `api/tool_plan.go`) ✅

Phase 58.

**Asking.** `request_plan {purpose, minutes, steps: [{tool, args}]}` is registered like any
native tool (`planTool`, a `RawSchemaTool`) and reaches `ProcessCall`. After the schema and
`CheckArgs` gates, `ProcessCall` hands it to `processPlan` when `WithPlans` is set:
- the plan's own rule is evaluated: deny refuses it;
- `parsePlan`: a trimmed `purpose` of 1–500 runes, a whole `minutes` of 1–`MaxPlanMinutes`
  (120), 1–`MaxPlanSteps` (20) steps, each an object naming a `tool` (`failed` otherwise);
- `judgePlan`, step by step, as `ProcessCall` would judge the call:
  - neither `request_plan` nor a reserved name;
  - `MayUse` (a delegated subset);
  - a registered tool;
  - `ValidateArgs` and `CheckArgs`;
  - `Evaluate`, where deny refuses the plan, naming the step (`denied`);
- `planGroups`: the approver groups every `require_approval` step's rule names, intersected,
  narrowed by the plan's own rule when it asks for a human too, sorted (`sortedSet`), with the
  shortest TTL. Nothing needing a human executes the tool, which keeps nothing and answers
  `needs_approval: false`. Groups that do not meet refuse the plan.

Otherwise a resume token is minted first, so that `CreatePlan` keeps its digest
(`Plan.TokenHash`), with every step's canonical arguments, digest, rule and sorted approvers.
Then `parkWith` parks the call under a synthesized `require_approval` decision: the intersected
groups, the TTL, and the reason `a plan of N step(s), M for a human: "<purpose>"`.

**Approving.** `Decide` is a call's. When the decision executes `request_plan`, `planTool.Execute`
reads `ApprovedBy` and `CallIDOf` from the context and `ActivatePlan`s the plan once: approver,
`approved_at`, and `expires_at` = now + minutes. It answers the plan, its approver, its end and
its steps.

**Spending.** In `ProcessCall`'s `require_approval` branch, `spendPlanStep` first tries
`SpendPlanStep` with a `StepMatch`: `Subject()`, the run (`SessionID`), the tool, the arguments'
digest, the rule, and the rule's approvers, sorted. The store's match:
- the plan is approved, of that subject and run, and `expires_at > now`;
- the step is unused, `needs_approval`, with that tool, digest and rule;
- its approvers are the same set (pgstore: `@>` and `<@`);
- one CTE, `FOR UPDATE OF st SKIP LOCKED` then `UPDATE … WHERE used_at IS NULL`, so racing calls
  take a step once.

A hit sets `Outcome.Plan` (`<plan>#<idx>`) and `execute`s under `WithApproved(plan.ApprovedBy)`.
`chainEvent` and the trail's `callDetail` add `plan:`. A miss, or a store error (logged), parks
as before.

**Ending.** `withdrawParked` tries `WithdrawByToken` (a waiting plan is withdrawn as any call),
then `EndPlanByToken`: `EndPlan(TokenHash(token), subject, now)` closes the window of an approved
plan still open. The token is not spent. That chains `broker.plan.ended` (`plan:`, `purpose:`,
`unspent:`, the actor chain, user and session), standing even if the row cannot be written. The
api adds the trail row. A stopped run refuses before any spend. `SweepPlans` (main's minute
ticker, `api.SweepPlans`) drops plans asked for over a day ago and not open.

**Asked again.** `Decide`, after the revalidator and the chained decision and before `execute`,
calls `refusedNow(id, call, approver)`:
- `Evaluate` again: deny refuses;
- a plan: `parsePlan`, `judgePlan`, and `planGroups` again, refused when a step is now denied or
  the approver is not `approverPermitted` by the new groups;
- a call: `require_approval` whose approvers the decider is not one of refuses.

A refusal `finish`es `denied` with the reason and stores the outcome; nothing runs.
`revalidateAgent` (api) now also refreshes the identity it is handed from the registry:
- `AgentKind`, `Environment` and `Purpose`;
- `Kind` = `agentid.KindOf(k)` for a key;
- for a delegation, the resolved bearer's context and `Tools`.

`identityOf` keeps none of them from the parked row.

**Purpose and display.** `policy.Caller.Purpose` (`caller.purpose`) is filled from
`AgentKey.Purpose` by both verifiers, delegation resolution, `simulate` and the replay.
`PendingApproval` gains:
- `Plan` (`PlanView`: purpose, minutes, steps with `needs_approval`), filled by
  `PendingApprovals` through `PlanOf`; a plan that cannot be read fails the listing;
- `AgentPurpose`, filled by the api's `withPurposes` (`GET /api/approvals`,
  `pamvmcp_list_approvals`).

`alert.Approval` gains `AgentPurpose` and `Plan` (`alert.Plan`, each step's arguments scrubbed
and bounded to 200 runes, `planCard`). Slack and Teams render the plan in place of the
arguments, one block per step. The link's page lists the steps and words its warning for a plan.

Migration `0042_plans`: `plans` (`token_hash`, indexed when set) and `plan_steps` (`approvers
TEXT[]`, a partial index on open steps). `PlanStore` (`CreatePlan`, `GetPlan`, `ActivatePlan`,
`SpendPlanStep`, `EndPlan`, `DeletePlan`, `SweepPlans`); storetest `plans`; pgstore `Reset`
truncates both. One native tool, one action, one row field, no env var.

### 2.38 What each agent uses (`internal/activity`, `api/activity.go`, `api/idle.go`) ✅

Phase 59.

**The map.** `activity.Build(evs, since, until)` groups the chain rows of the call actions
(requested, executed, denied, failed, stopped, withdrawn, pending, resumed, and the approval
rows) by their `call:`:
- the call's outcome is the last its rows in the period give; a refusal at the gate and a
  collection give none;
- its user, tool, rule and target are the first its rows name; the target is read from the
  `args:` summary by `broker.SummaryArgs`, the inverse of `argsSummary`;
- `approved` and `plan` are set by an `approver:` or `plan:` field on any row;
- its use is dated by the rows that settle it.

Calls are counted per (agent, user, target, tool, rule, outcome).
`ListChainBetween(since, until, afterID, limit)` reads the period by id, a page of 1000 at a
time, under a cap of 500,000 rows (`errActivityTooLarge`, 413). Migration `0043_activity`
indexes `chain_events (ts, id)`.

**The view.** `activityView` adds every live agent (idle ones on the map with nothing), and for
each:
- `MayCall`: `Broker.ToolsFor` of an identity built from the key, with its registry context and
  `KindOf`;
- `Unused`: those not called in the period;
- `Privilege`, from `reachOf`, the live grants by agent and target name:
  - `highest`: `delegate`, `request_access`, or with a grant `ssh_exec`, `winrm_exec`,
    `k8s_rollout_restart`;
  - `high`: with a grant, `db_query`, `http_call`, `k8s_get`, `k8s_logs`;
  - `undetermined`: an upstream tool whose upstream it holds a grant on;
  - `low`: the rest.

`GET /api/activity` (`read_audit`) and `pam___activity`; `?since`/`?until` RFC 3339, the review
period up to now by default, at most 366 days.

**The proposal.** `activity.Propose(m, live.Rules())` walks the live rules in order:
- deny rules are kept;
- a rule that let calls execute is written once per tool it let run (`<id>-least-<tool>`), its
  `agents` the ones that ran and, when every such call named a target, `args.target in` those
  targets, its own conditions (rendered back by `conditionYAML`), effect and approvers kept;
- then `<id>-else`, a deny with the rule's own conditions, kept only while a later rule that
  lets calls through could match the same tool;
- a rule that let nothing run becomes `<id>-unused`, a deny.

Every call's proposed decision is the live one or a deny (`activity.TestPropose` checks a grid).
`GET /api/activity/policy` renders it with a header, loads it with `policy.Load`, and replays the
period through it with `rehearse`. `rehearse` is the loop of `POST /api/policy/simulate`, now a
function bounded by `until` too.

**Findings.** `usageFindings` adds `review.KindRuleUnmatched` and `review.KindToolUnused` to
`reviewFindings`, from the review period's map; both are revoked by hand (409). A rule's finding
id is `RuleFindingID(name)`, the first 63 bits of its SHA-256. A period too large to read leaves
those two out and logs; any other error fails the review.

**First use.** The broker's new `WithOnUsed` hook runs after every executed call (in `finish`,
sensitive results included, unlike `WithOnExecuted`'s recording). The api's `onUsed`:
- `NoteUse(agent, tool, target, now)` on `agent_usage` (one `INSERT … ON CONFLICT DO UPDATE
  RETURNING (xmax = 0)`), which says whether it was the first;
- on a first, outside the learning period, it writes `agent.first_use` and runs `riskCheck`.

The learning period is `Options.UsageLearning` (7 days), counted from the later of the key's
`CreatedAt` and `activity.usage_since`, a setting the first executed call writes once. The
weight table gains `agent.first_use` (trail, 2), and OCSF counts it a finding.

**Idle agents.** `SweepIdleAgents(st, notifier, notice, disable, now)` runs hourly, from a
goroutine started after `api.New`, so it reads a settled alert sink. For each active key, idle
from `LastUsedAt` (or `CreatedAt`):
- `disable` or `notice` by the thresholds;
- the stamp `<action> <last use>` is swapped into `agent.idle.<id>`, and the swap's winner acts:
  `agent.disable reason:idle` with `SetAgentKeyDisabled`, or `agent.idle`;
- a stamp equal to the stored one is skipped, so a human's enable stands until the agent is used
  again.

`config`: `PAM_AGENT_IDLE_NOTICE_DAYS` (60) and `PAM_AGENT_IDLE_DISABLE_DAYS` (0); 0 is off, and
disable must come after notice.

**Upstream credentials.** `redactor.used` collects each injected credential's id;
`upstream.call` ends in `credentials:` (`credentialsField`).

**Detection rules.** `deploy/detections/*.yml`, Sigma over the OCSF stream (`logsource:
pamvmcp/ocsf`, keyed on `api.operation`). `repodocs.TestDetectionRules` holds each rule to an
id, a level, the log source and a condition, every action named to §5 below, and a correlation
to a named rule.

Migration `0043_activity`: the index and `agent_usage`. `ActivityStore` (`ListChainBetween`),
`UsageStore` (`NoteUse`, `ListUsage`); storetest `activity` and `usage`; pgstore `Reset`
truncates `agent_usage`. Two routes, one admin tool, one console screen, two actions, two env
vars.

### 2.39 No standing credential for Kubernetes or SQL Server (`k8s/tokenrequest.go`, `mssqlexec/ephemeral.go`, `api/pending_drops.go`) ✅

Phase 60.

**Kubernetes.** `store.CredK8sTokenRequest`: `Username` the minting service account, the vaulted
secret its token, `Template` the service account each call runs as, `namespace/name`
(`validServiceAccountRef`). `k8sCredential` picks it by `Template`, as `db_query` picks an
ephemeral role, and `checkK8sCommon` takes `username` as a name or `namespace/name`. In
`k8sOpen`, after the grant's namespaces, `mintK8sToken`:
- builds a client on the minting token for the target's API server alone;
- calls `Client.RequestToken(ns, sa, MinTokenSeconds)`, which POSTs an
  `authentication.k8s.io/v1` TokenRequest to `/api/v1/namespaces/<ns>/serviceaccounts/<sa>/token`
  and reads `status.token`, `status.expirationTimestamp`, and the JWT's `jti` unverified, as a
  label;
- `MarkOpened`s the token;
- `mustAudit`s `k8s.token_issued`, refusing to present a token it cannot record.

The tools' client then runs on the minted token. `k8stest` mints: `AllowMinting(bearer,
"ns/name"…)` gives a bearer `create` on those tokens and nothing else (403), issued tokens are
accepted until they expire by `SetNow`'s clock, `Minted()` lists them, and a log may echo the
bearer that read it (`{{bearer}}`).

**SQL Server.** `ephemeral_role` is admitted on `mssql` targets, with `Template` validated by
`mssqlexec.ValidTemplate` (an identifier, never `dbo`, `guest`, `sys` or an administering fixed
role) and different from the login. `db_query`'s `runMSSQLEphemeral`:
- `AddPendingDrop` first, refusing the call when the login cannot be recorded;
- `Config.CreateLogin` runs `Ephemeral.CreateBatch` on the administrative login (`CREATE LOGIN …
  CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF; CREATE USER … FOR LOGIN …; ALTER ROLE [template]
  ADD MEMBER …`, undone on failure);
- the statement runs as the minted login with `Leg.Minted`, so `read_only` skips `EXECUTE AS`;
- deferred, `Config.DropLogin` runs `DropBatch` (each half only if present, so a retry finishes a
  half-done drop); on success `forgetPending`, on failure `db.role_drop_failed`, an alert and
  `NotePendingDropFailed`.

`SweepPendingDrops` runs every minute from a goroutine started after `api.New`. It skips rows
with no failure younger than `pendingDropGrace` (15 minutes), `ClaimPendingDrop`s each other row
(at most once per `pendingDropRetry`, 5 minutes, one replica), opens the credential, drops, then
forgets and writes `db.login_dropped`, or notes the failure. `mssqltest` keeps logins:
- the administrative login's create batch makes a login it accepts, in that role
  (`Logins`, `Created`);
- the drop batch removes it (`Dropped`), or fails `FailDrops(n)` times;
- `parseLogin` checks each user's own password.

The live fixture gains a minting login and a template role.

Migration `0044_pending_drops`; `PendingDropStore` (`AddPendingDrop`, `ListPendingDrops`,
`ClaimPendingDrop`, `NotePendingDropFailed`, `DeletePendingDrop`); storetest `pendingDrops`;
pgstore `Reset` truncates it. Two actions, no route, no env var.

### 2.40 Tokens read exactly (`jwtid/types.go`, `jwtid/actors.go`, `jwtid/spiffe.go`, `agentid/jwt.go`) ✅

Phase 62. Three things `jwtid` decoded and did not read, or read in part.

**The type.** `header` keeps `typ` and `crit`. `signedRaw(ctx, token, frontDoor)` is the one
parser (`signed` and `VerifySET` call it with `frontDoor` false, `Verify` with true), and
refuses any token that carries `crit` at all (RFC 7515 §4.1.11), before the issuer is looked
up. `Verify` then holds the token to `bearerType`: `mediaType(typ)` (lower-cased, `application/`
dropped, nothing trimmed) must be `""`, `jwt`, `jose` or `at+jwt`. An allow-list, so a type
registered after this was written is refused with the rest. `isSETType` compares through the
same `mediaType`. ID tokens are judged as before (`signed` refuses a SET and nothing else by
type). `Printable` bounds what an unverified token said before it reaches a refusal's message.

**The actor.** `payload.Act` is read for every issuer. Under an issuer not declared
`delegation: user`, `present(p.Act)` refuses the token: `sub` would not be who presents it.
Under one that is, `clientOf` returns the client and the actors, and `actorsOf` reads `act`
whole: each level an object with a non-empty `sub`, an `iss` and a `sub_profile` that are
strings when present, each a `label` (bounded, UTF-8, no control character), at most
`MaxActors` (8) deep; anything else refuses the token rather than ending the list. Then:
- `Claims.ActorIssuer` is `act.iss` when it is there and is not the configured issuer, else
  `""`;
- `Claims.Actors` is `renderActors(actors[1:])`, the earlier actors as a JSON list of
  `{sub, iss, sub_profile}`, most recent first, at most `MaxActorsBytes` (1024) or the token is
  refused;
- `Claims.User` is `sub` unless `sub` is the client **and** there is no actor issuer: the same
  name in another namespace is another party;
- `Claims.Issuer` is the configured issuer, never the claim;
- `may_act` is in no struct and is not read.

`agentid.JWTVerifier` binds by `GetAgentKeyByBinding(claims.Issuer, claims.ActorIssuer, bound)`
and reads the agent's Shared Signals at the issuer the agent is a subject of (`agentAt`: the
actor's issuer when there is one), the person's at the token's. `Identity.Actors` carries the
list; `broker.userField` appends ` actors:"…"` (`Field`, `MaxActorsRunes` = 1024, so never cut)
after ` user:`, which puts it on every chain row and, through `api.sessionUserField`, on every
trail row under the agent, with no call site naming it. `ParkedCall.Actors` and
`Delegation.Actors` keep it (`park`, `identityOf`, the `delegate` tool, `DelegatedIdentity`),
and `ResolveDelegation` refuses a chain whose links do not all carry the leaf's list. Policy
has no `caller.actors`: `policy.Load` refuses a rule that names it.

`POST /api/agents` takes `identity.actor_issuer` (`agentBinding.ActorIssuer`): only under a
`delegation: user` issuer, never equal to the issuer (the verifier reads that as none, so the
binding could not match), `jwtid.ValidActorIssuer`, and not required to be a configured issuer.
`store.AgentKey.ActorIssuer` (`actor_issuer`); the `agent.create` row adds `actor_issuer:`.
`actOnSignal` acts on `agentsNamedAt(issuer, subject)`: the agent bound to (issuer, "",
subject) and every live agent whose `ActorIssuer` and subject are the SET's, the same agents
the verifier refuses by that signal.

**SPIFFE.** `Issuer.SPIFFE{TrustDomain}` (`spiffe: {trust_domain}`), refused with `delegation:
user`, with a name outside `validTrustDomain`, and when two issuers declare one domain (`New`
and `ParseIssuers`). `Verifier.spiffe` indexes those issuers by trust domain. `parseJWKS(raw,
bundle)`: for a bundle, only keys with `use: jwt-svid` and a `kid`, and the second result is
`refreshHint` (`spiffe_refresh_hint` in seconds, held to `minBundleAge`..`maxBundleAge`, one
to five minutes; zero for none), kept as `issuerState.maxAge` and read by `keyAge()` where
`keyFor` used `keyMaxAge`; without `bundle`, a `jwt-svid` key is skipped like `enc`. In
`signedRaw` a token with no `iss` at the front door is matched by `trustDomainOf(sub)`; a
SPIFFE issuer's token must be RS256 or ES256 and name a `kid`. In `Verify` its `sub` must be
`spiffeIDIn(sub, domain)`: the domain exactly and a path of clean segments. `Verifier.SPIFFE`
and `jwtid.SPIFFEID` let `addAgent` refuse a subject that is not one.

`jwtidtest`: `Claims.NoIss` and `Claims.Header` (merged into the JOSE header, nil removes),
`Bundle`/`BundleURL` (the three keys as `jwt-svid`, the RSA key again as `x509-svid` under
`X509Kid`, as `sig` under `SigKid`, and as `jwt-svid` with no kid), `SetRefreshHint`.

Migration `0046_actors` (`agent_keys.actor_issuer` and the binding index over three columns;
`parked_calls.actors`, `delegations.actors`); storetest `agentBinding` extended and `actors`.
No action, no route, no env var; one issuers-file key (`spiffe`), one request field
(`identity.actor_issuer`), one row field (`actors:`).

### 2.41 Fetches that cannot be turned inward (`internal/netguard`, `oauthcc`, `oauthlogin`) ✅

Phase 63. An OAuth login makes PAMvMCP fetch URLs it was told: the resource metadata the
upstream's 401 names, the authorization server the resource names, the token, registration and
revocation endpoints that server names. `netguard` keeps those fetches out of the operator's
network unless the operator vouched for the host.

`netguard.Class(addr)` names an address that is not public: `loopback`, `private` (RFC 1918),
`shared` (RFC 6598), `link-local` (both families, and the link-local multicast ranges),
`unique-local`, `unspecified`, `multicast`, `reserved` (`0.0.0.0/8`, `192.0.0.0/24`,
`198.18.0.0/15`, `240.0.0.0/4`, and, since gap G77, the IPv6 ranges that are no public host:
site-local `fec0::/10`, local-use NAT64 `64:ff9b:1::/48`, IPv4-compatible `::/96`, Teredo
`2001::/32`, discard-only `100::/64`). An IPv4 address written as IPv6 is the IPv4 address: mapped
(`Unmap`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) by `embedded`.

`Guard.Check(ctx, host)` resolves the host (itself when it is an address; else `Guard.Lookup`,
by default `net.DefaultResolver.LookupNetIP`) and returns its addresses, or `*Refused{Host,
Addr, Class}`. Every address must pass; a name with one public and one private answer is
refused whole. An address passes when it is public, when the host is listed
(`netguard.New(hosts)`, each entry through `NormalizeHost`: a name or an address, no scheme,
port, path or wildcard), when the host is the home (`WithHome(ctx, targetURL)`: the target's
own host), or when it is `sameNetwork` as an address the home resolves to: both loopback, both
in one RFC 1918 block, both shared, both in one unique-local /48. Never by neighbourhood for
link-local, unspecified, multicast or reserved. A fetch with no home reaches nothing private
that is not listed.

`Guard.Transport(base)` is the `http.RoundTripper`: per request it runs `Check` on the URL's
host, clones `base` with `DisableKeepAlives`, and replaces `DialContext` with one that connects
to the checked addresses (with the port the transport asked for) and to nothing else, so the
name is resolved once and the connection is pinned to that answer. A refused request dials
nothing. The clone lives for one request (`body.Close` drops it), so no connection made under
one target's leave is reused under another's. When `base.Proxy` routes the request through a
proxy the check still runs, and the dial is the proxy's (checked, not pinned).

Wiring. `oauthcc.Config.Guard`; `oauthcc.NewNamedHTTPClient` is `NewHTTPClient` behind it. The
`Minter` holds both clients: `Exchange`, `Refresh` and `Revoke` post through the guarded one
(`post(ctx, hc, …)`), `Token`/`TokenAs` through the plain one, because an `oauth_client`'s
`token_url` is the operator's. `oauthlogin.Finder` uses the guarded client for everything, and
in `serverMetadata` asks `guard.Check` about the token, registration and revocation endpoints
before returning, so a login whose later endpoints point inward is not started. `Discover`
stops at a metadata URL the guard refuses rather than trying the next candidate, and `getJSON`
returns the `*Refused` itself, so the start's 502 says which host and why. `api`:
`Options.NetGuard` (main: `netguard.New(cfg.OAuthPrivateHosts)`), and `netguard.WithHome(ctx,
t.URL)` in `beginLogin`, at the callback's `Exchange`, in `loginToken`'s `Refresh` and in
`revokeAtServer` (which loads the target for it). A call site that forgets the home fails
closed: every test's authorization server is on loopback beside its target, and is refused
without it.

**The consent URL.** `oauthlogin.consentURL`: the authorization endpoint is `https`, or `http`
on a loopback host, whatever `AllowHTTP` permits for PAMvMCP's own fetches.

**Scope growth.** `loginSecret` carries `StepUpOf` and `Had` while a step-up is pending.
`oauth.login_started` adds `scope_had:` and `scope_added:` (`scopesBeyond`) to `step_up_of:`;
`oauth.login_completed` adds `step_up_of:` and `scope_added:` computed from the scope the
server granted, and the connected login's sealed half drops both fields.

**A keyed `oauth_client`.** `store.Credential.ClientAuth` (`client_auth`, migration
`0047_client_auth`): `""` or `private_key_jwt`. `createCredential` takes `auth` and `issuer`:
with `private_key_jwt` a `secret` is refused, `issuer` (the assertion's audience) is required,
the client key is opened or made (`clientKeys`), and the row seals the empty string.
`injectedHeader` builds `oauthcc.Client{Method: AuthPrivateKeyJWT, Assert: clientAsserter,
Issuer: c.AuthIssuer}` for `Minter.TokenAs`, which `Token` now calls with a Basic client.
`oauthtest`: `AddKeyClient`, the `client_credentials` grant, a service grant admitted by
`Guard`.

`PAM_OAUTH_PRIVATE_HOSTS` (`config.OAuthPrivateHosts`, normalized, a bad entry refuses to
start). No route and no action; two request fields (`auth`, `issuer`), one response field
(`client_auth`), three row fields.

### 2.42 Policy across calls (`policy/across.go`, `broker/across.go`, `api/across.go`) ✅

Phase 64. The engine judged one call; four things reach past it, and none widens a rule.

**The language** (`policy`). `Rule.After{Tool, Same, WithinMinutes}`, `Rule.Monitor`,
`Rule.Budget{Calls, PerMinutes, Of}`, and the file's `taint:` section
(`Taint{Approvers, Untrusted, Trusted, Privileged}`). `Load` refuses: `after` on an `allow`, a
tool that is not a tool or is reserved, a scope other than `run`/`user`, a window outside
1..`MaxAfterMinutes`; a budget on anything but an `allow`, on a monitor rule, out of bounds, or
`of: tool` on a rule naming none; a taint section with no approvers, a name that is not a
tool, one listed both trusted and untrusted, a native tool under `trusted`. `caller.run_tainted`
joins `callerFields` (always present, `"true"`/`"false"`).

`Engine.Decide(caller, tool, args, Facts)` replaces the body of `Evaluate`, which is `Decide`
with no facts. Per rule, after the caller and argument match:
- `After`: with no `Facts.Happened`, or an error from it, the decision is a **deny under that
  rule** (`ReasonRecordUnread`); when the earlier call did not happen the rule is passed over;
- `Monitor`: the match is appended to `Decision.Monitored` and the loop goes on;
- the deciding rule: an `allow` carries its `Budget` (and `BudgetTool` for `of: tool`), and when
  `caller.RunTainted && Privileged(tool)` becomes `require_approval` with the taint section's
  approvers, `ReasonTainted` and `Decision.Tainted`.

`MayEverAllow` passes over monitor rules and treats a rule with `After` as conditional.
`UntrustedOutput(tool)` is a listed tool or an upstream one (`__`) not listed as trusted;
`Privileged(tool)` is `delegate` or a listed tool; both false without a taint section.

**The broker.** `WithAcross(AcrossStore)` and `WithOnPolicyEvent`. `decide(ctx, id, run, tool,
args)` is `DecideAt` at now: it reads the run's taint (`GetRunTaint`, only when the policy has a
taint section; an unreadable state is `ErrPolicyState`) and gives the engine `Happened`, which
is `happened`: `FindChain` over `broker.tool_call.requested` rows since the window's start,
narrowed by `tool:"…"` and by the run (`SessionID`), the person (` user:"…"`) or, for an agent
on its own, the actor; each row is then parsed (`ParseFields`) and held to the tool and the
user exactly. `ProcessCall`, `processPlan`, `judgePlan` and `refusedNow` all decide through it.
In `ProcessCall`: an error is `failed` (`policy state unavailable; call refused`);
`reportMonitored` hands each match on; an `allow` runs `spendBudget` first (`SpendBudget` with
the key `rule|tool` NUL agent NUL id and the window `now.Truncate(window)`; exhausted is
`denied`, an error `failed`). `execute` calls `taint` before the `requested` row: an untrusted
tool marks its run (`TaintRun`), and a mark that cannot be written refuses the call.
`DecideAt(…, at)` judges as of a moment: rows before `at`, and a taint no later than it.

**The api.** `onPolicyEvent` writes `policy.monitor_matched` (alerted),
`policy.budget_exhausted` (alerted) and `run.tainted` (not alerted) under the agent.
`evaluatePolicy` takes `session` and answers `monitored`, `tainted`, `budget`; `rehearse`
judges each row with `DecideAt(…, ev.TS)` in the row's own run, and an unreadable state ends
the replay. `getRun` adds `tainted`. `SweepAcross` forgets budget windows past the longest
window plus a day and taints past ninety days. `activity.Propose` keeps a monitor rule as it
is, carries `after` and `budget`, never splits a budget over every tool, and the proposal's
YAML carries the taint section (`Proposal.Taint`).

**The store.** `AcrossStore`: `FindChain(ChainQuery)` (newest first; `strpos` on the detail in
pgstore, so a fragment is never a pattern), `SpendBudget` (one `INSERT … ON CONFLICT DO UPDATE
… WHERE used < limit RETURNING`), `SweepBudgets`, `TaintRun` (insert-if-absent), `GetRunTaint`,
`SweepRunTaints`. Migration `0048_across_calls` (`rule_budgets`, `tainted_runs`); storetest
`across`; `Reset` truncates both.

Three actions, no route, no env var.

### 2.43 Credentials that are not bearers (`internal/dpop`, `jwtid/jwk.go`, `api/dpop.go`) ✅

Phase 65. A key or a token bound to a key is accepted only with a DPoP proof (RFC 9449) of it.

**`dpop`.** `Verify(proof, method, url, credential, now) (*Proof, error)`: a compact JWS under
8 KiB, `typ` `dpop+jwt`, no `crit`, a `jwk` header read by `jwtid.PublicJWK` (RSA of 2048 bits
or more, P-256, Ed25519; any private member refuses it), the signature by that key through
`jwtid.CheckSignature` before a claim is read; then `jti` (1 to 128 bytes), `htm` equal to the
method, `htu` equal to the URL by `sameURL` (query and fragment aside, scheme and host
case-folded, a default port as none), `iat` no older than `Window` (60 s) and no further ahead
than `Skew` (30 s), and `ath` equal to `Hash(credential)`. `Proof{JKT, JTI, IssuedAt}`; `JKT`
is `jwtid.Thumbprint` of the header's JWK (RFC 7638: the required members in order).
`Proof.Expiry` is how long a spent proof is kept. No server nonce. `dpoptest.Key` makes proofs
and bends them (`Options`: `At`, `JTI`, `Typ`, `NoATH`, `Header`, `Claims`, `SignWith`).

**`jwtid`.** `payload.Cnf` and `confirmation`: no `cnf` is a bearer token; `cnf.jkt` shaped as
a thumbprint is `Claims.JKT`; any other `cnf` refuses the token.

**`agentid`.** `Identity.ProofRequired`, `ProofJKT`, `Proven`. `StaticVerifier`: the row's
`DPoPRequired` and `DPoPJKT`. `JWTVerifier`: required when the row says so **or** the token
names a key, and the key is the token's. `DelegatedIdentity`: the child's row. No verifier sets
`Proven`.

**`api`.** `agentAuth` splits the header with `credentialOf` (`Bearer` or `DPoP`), verifies the
credential as before, then `proven(r, id, scheme, credential)`: a credential bound to no key
must be a bearer; a bound one must be `DPoP`, with exactly one `DPoP` header, a proof `Verify`
accepts for `r.Method` and `doorURL(r)` (`PAM_OAUTH_RESOURCE`, else `PAM_MCP_URL`, else the
request's own URL only when its host is a loopback one, else nothing and the credential is
refused: the `Host` header is never what a proof is held to, gap G78), by
`ProofJKT`, and not spent (`store.SpendDPoPProof`, keyed by thumbprint and `jti`). A spend that
fails for any reason but a replay is `503`; every refusal is the opaque `401`, counted by the
failure limiter, logged with its reason, and recorded by `proofRefused` (`auth.dpop_refused`,
alerted, one a minute per agent through `proofMemo`). `agentRequest.DPoP` and
`POST /api/agents/{id}/dpop` (`setAgentDPoP`, `manage_agents`, through `mustAudit` and undone
when the trail is down) share `agentDPoP.resolve`: a key agent that is `required` names a key
(`jwk` or `jkt`), an agent bound to an issuer names none. `SweepProofs`.

**Policy and the record.** `policy.Caller.Proven` → `caller.proof` (`dpop`/`none`);
`broker.userField` appends ` proof:dpop`; `ParkedCall.Proven` carries it to `identityOf`, so
`refusedNow` judges the caller as it asked; `evaluatePolicy` takes `proof`; `rehearse` reads
`proof:` from each row.

Migration `0049_dpop` (`agent_keys.dpop_required`/`dpop_jkt`, `parked_calls.proven`,
`dpop_proofs`); `ProofStore` (`SetAgentKeyDPoP`, `SpendDPoPProof`, `SweepDPoPProofs`);
storetest `proofs`. One route, one action, no env var.

### 2.44 Parked calls as tasks, a missing login as a URL (`mcp/tasks.go`, `api/tasks.go`, `api/elicit.go`) ✅

Phase 66. Two answers a modern request can ask for by what it declares in
`_meta`'s client capabilities, each a wrapper around the dispatcher's `tools/call`
(`modernDispatcher(id, run, tasks, elicitsURL)`); a request that declares neither is served as
before, and the earlier era has neither.

**`mcp`.** `ExtensionTasks`, `ResultTask`, `ResultInputRequired`, the five task statuses and
the three methods. `RequestMeta.DeclaresExtension(id)` (`extensions[id]` present and an object)
and `ElicitsURL()` (`elicitation.url` present and an object). `MissingExtension(id)` is `-32021`
with `data.requiredCapabilities.extensions[id] = {}`. `mirroredName` gives the task methods
`params.taskId`, so `CheckModern` holds `Mcp-Name` to it.

**Tasks** (SEP-2663, as read on 2026-12-01; the extension states no revision string).
`taskMethods`: when the request declared the extension, a `tools/call` whose outcome is
`pending_approval` with a resume token is answered by `asTask`: a flat `CreateTaskResult`
(`resultType: "task"`, `taskId`, `status: "working"`, `statusMessage`, `createdAt`,
`lastUpdatedAt`, `ttlMs`, `pollIntervalMs`) and nothing of the outcome. The id is
`taskID(token, created, expires)`: the resume token, a dot, and the two moments in
milliseconds, base 36; `parseTaskID` reads it back, and the moments are only echoed. No row is
added: `tasks/get` is `collectParked` (so `Broker.Resume`: the token's subject, the kill
switch, the run's stop, the single use, the `resumed` row), answering `working` while the call
waits or a stop holds it, and once decided `completed` with `result: toolResult(out)` or
`cancelled` for `broker.ReasonWithdrawn`, with `ttlMs: 0`; `tasks/cancel` is `withdrawParked`;
`tasks/update` peeks the token and acknowledges. Every miss is `errTaskNotFound` (`-32602`).
A request that did not declare the extension gets `MissingExtension` from the three methods.
`server/discover` adds `capabilities.extensions`. `requiredScope` holds the methods to
`pam:tools`. `input_required` is never a task's status.

**URL elicitation.** `elicitMethods`, only for a request whose client `ElicitsURL()`: a
`tools/call` made for a user whose outcome is `failed` and marked by PAMvMCP itself as wanting
that user's login (`broker.LoginNeeded(out)`, set when the tool's error is
`broker.NeedsLogin`: `errNoLogin` is; the reason's text is never read for it, gap G76) is
answered `resultType: "input_required"` with one input request,
`inputRequests.connect_login = {method: "elicitation/create", params: {mode: "url", url,
message}}`, unless the retry carries `inputResponses.connect_login.action` `decline` or
`cancel`, or `consoleURL` is empty (`PAM_PUBLIC_URL` not https). The URL is
`<PAM_PUBLIC_URL>/?connect=<target>`. No `requestState` is sent: the retry is the call again,
judged and recorded whole. `oauth.login_elicited` is written under the agent.

No migration (`0050` unused), no route, no env var; one action.

### 2.45 Approvals on the approver's phone (`internal/ciba`, `api/backchannel.go`) ✅

Phase 67. OpenID Client-Initiated Backchannel Authentication (CIBA Core 1.0, Final), poll mode
only, with the sign-in client of an issuer that declares `signin: {backchannel: {hint,
expiry_seconds}}` (`jwtid.Backchannel`; a confidential client is required at load;
`SignInClient.Backchannel/BackchannelHint/BackchannelExpiry`, `Verifier.BackchannelIssuers`).

**`ciba`.** `Discover` reads `<issuer>/.well-known/openid-configuration` over the issuer's own
web client and refuses a document for another issuer, without a usable
`backchannel_authentication_endpoint` and `token_endpoint`, or whose
`backchannel_token_delivery_modes_supported` lacks `poll`. `Ask` posts `scope=openid`, one
`login_hint` (`Hint`: the subject, or the `iss_sub` object), `binding_message`
(`BindingMessage`: letters, digits and `+-_.,:#`, at most 64, the narrowest alphabet a provider
read documents) and `requested_expiry`, the client authenticated as the provider lists; the
acknowledgement must carry an `auth_req_id` of the specification's alphabet and a positive
`expires_in`; `interval` defaults to 5 s and is held to `[1 s, 5 min]` (`Bound`). `Poll` posts
the grant `urn:openid:params:grant-type:ciba` and answers a `Status`: `Pending`, `SlowDown`
(with the interval it states, if any), `Answered` (the ID token), `Declined` (`access_denied`)
or `Over` (everything else the provider says of the request, and a 200 with no ID token). A
provider's own refusal of a request is `*Refused{Code, Status}`; the transport, a 5xx and an
answer that is no JSON are plain errors and may mend.

**`jwtid.VerifyBackchannelIDToken(token, issuer, clientID, authReqID, since)`** shares
`idToken` with `VerifyIDToken` (signature by the issuer's keys, `iss`, `aud`/`azp`, `exp`,
`iat`, `nbf`, a subject) and replaces the nonce, of which CIBA has none, by two checks: `iat`
not before `since`, and the `urn:openid:params:jwt:claim:auth_req_id` claim, when present,
equal to `authReqID`.

**Store.** `backchannel_requests` (migration `0051_backchannel`): one row per (call, approver)
with the issuer, the proven subject, `auth_req_enc` (the `auth_req_id` sealed under
`store.BackchannelAAD(call, approver)`, `''` until acknowledged), `asking`, `interval_secs`,
`next_at`, `asked_at`, `expires_at`. `BackchannelStore`: `Create`, `Claim` (due and unexpired
rows, `FOR UPDATE SKIP LOCKED`, `next_at` pushed by the lease, so a row goes to one replica),
`BeginBackchannelAsk` (a partial unique index over `(approver) WHERE asking`: one question per
approver, whichever replica races), `Save`, `Take` (`DELETE … RETURNING`, one winner),
`DeleteBackchannelRequests(call)`, `List`, `Sweep`. `storetest/backchannel.go`.

**`api`.**
- `queueQuestions`, called from `alertOutcome` when a call parks, whether or not anything is
  alerted: `eligibleNow` (the one definition decision links also use: `eligibleApprovers` over
  the users, `SessionAccount`, `Unproven`), then for each name the first backchannel issuer at
  which that user holds a **proven** binding (`provenSubject`); at most `maxQuestions` (5) rows,
  due at once. A plan (`broker.PlanTool`) queues none. Nothing is asked in the request path.
- `TickBackchannel(now)` (main, every 2 s while `BackchannelDeclared`): claims up to 16 due
  rows for a 60 s lease and runs `backchannelStep` on each, concurrently. A step, in order:
  the call no longer parked or past its window drops the call's rows and stops; the kill
  switch engaged reschedules; the issuer no longer declaring it ends the question
  (`issuer-gone`); `mayBeAsked` (a live user who may approve, in the rule's groups, not
  excluded, not unproven, still holding that subject as proven) ends it with its reason, or
  reschedules when the store cannot say; then `ask` or one `Poll`.
- `ask`: `BeginBackchannelAsk` (a conflict reschedules), `requested_expiry =
  min(BackchannelExpiry, time left of the call)`, `ciba.Ask`; a `Refused` ends the question
  (`provider:<code>`), a transport error retries in 15 s. The row then holds the sealed id, the
  interval, `asked_at` (a second before the request) and `expires_at = min(call, now +
  expires_in)`, and `approval.backchannel_asked` is written through `mustAudit`: a question the
  trail cannot record is taken out again.
- `Poll`: `Pending` reschedules by the interval; `SlowDown` adds at least 5 s for good;
  `Declined` and `Over` end the question; `Answered` goes to `answered`:
  `VerifyBackchannelIDToken`, the subject equal to the row's, then `TakeBackchannelRequest`
  (the claim), `linkPrincipal`, and `Broker.Decide(call, approver, true, noteBackchannel)`
  followed by `decisionAnswer(… " via:backchannel issuer:…")`. A token that fails either check
  is `approval.backchannel_refused`, alerted.
- `forgetLinks` also drops a call's questions; `withPurposes` fills `PendingApproval.Asked`;
  `SweepBackchannel` on the minute ticker.

No route, no env var; three actions; `ocsf` classifies them (`asked` Create, `ended` Delete,
`refused` a finding).

### 2.46 An external decision point (`internal/authzen`, `broker/external.go`) ✅

Phase 68. With `PAM_AUTHZEN_URL` set, PAMvMCP is a policy enforcement point of the OpenID
AuthZEN Authorization API 1.0 (Final, 2026-01-11) as well as its own decision point.

**`authzen`.** `New(Config{URL, TokenFile, CAFile, Timeout, Clock})`; `ValidURL` (https, or
http on a loopback host; no user, query or fragment). `Evaluate(ctx, Request) (Decision,
error)` posts `{subject, action, resource, context}` with `Content-Type: application/json`,
`X-Request-ID` (16 random bytes, hex) and the bearer read from the token file for that
request. The endpoint is `evaluationURL`: the metadata document at the well-known string
inserted between host and path (§9.2), kept an hour; its `policy_decision_point` must equal the
configured URL and its `access_evaluation_endpoint` must be on the same scheme and host
(`sameOrigin`), or the metadata is not used and that is an error; a `404` means none is
published and the default path `/access/v1/evaluation` is appended; any other status is an
error. A redirect is never followed. The answer must be a `200` whose body, at most 64 KiB,
has a boolean `decision`; an `X-Request-ID` that is present must be this request's. Everything
else is an error. `Decision{Permit, RequestID, Reason}`: `Reason` is `context.reason_admin`
as text or compact JSON, at most 512 runes. `authzentest` is the in-process decision point.

**`broker`.** `WithDecisionPoint(DecisionPoint, sendArgs)`. `decide` (and only `decide`:
`DecideAt`, used by the what-if and the replay, asks nobody) calls `external` after the engine:
nothing when no decision point is set or the engine denied; else `question` (the binding's
default mapping of `tools/call`: subject `identity` = the session's user or the agent, action
`tools/call`, resource `tool:<name>`, `context.agent`, `context.pamvmcp` = owner, rule, effect,
run, agent kind, environment, actor chain, proof, and `context.arguments` when `sendArgs`) and
`Evaluate`. A permit returns the engine's `Decision` with `External = "pdp:permit
pdp_request:…"`. A denial returns a `Decision` of effect deny, the same rule id, reason
`ReasonDecisionPoint`, `External = "pdp:deny …"`, and a `PolicyPDPDenied` event. An error
returns `ErrDecisionPoint` and a `PolicyPDPFailed` event; every evaluation site turns that
into a refusal through `unjudged`, as it does state policy cannot read (`ErrPolicyState`): the
agent is told `failed` and `refusalOf(err)`, and the outcome is marked stopped, so it is chained
as `broker.tool_call.stopped` and no risk score counts it (gap G75). `policy.Decision.External` is copied to `Outcome.external`
at the first judgement and at the approval's second asking (`refusedNow` returns it), and
`chainEvent` appends it to every row of the call. `withJudgedCall` names the call for the
events.

**`api`.** `onPolicyEvent` writes `policy.pdp_denied` (with `request:` and the decision
point's `reason:`) and `policy.pdp_unreachable` (with `error:`), the latter alerted at most
once a minute (`pdpMemo`). `config.validateAuthZEN`; main builds the client and logs a warning
when no token file is set.

No migration (`0052` unused), no route.

## 3. Front-door wire flow (per tool call)

0. `originGuard` (Phase 55): an `Origin` header not in `PAM_MCP_ALLOWED_ORIGINS` is 403 before anything else.
1. `agentAuth`: `api.clientIP` (peer, or the `PAM_TRUSTED_PROXY_HOPS`-th `X-Forwarded-For` entry from the end) → 429 if the address has spent its failed-auth window → `Authorization: Bearer` → `agentid.Verify` → `Identity` (a static key by its hash, or a workload token by `jwtid` and the binding, Phase 26; the chain orders the two by the bearer's shape and tries both; a `pamd_` bearer is a delegation resolved with its whole ancestry, Phase 31); a failure counts against the address and is 401 with no detail. `authz` does the same for human keys.
1a. `api.volumeRefusal` (inside `tools/call`, before the broker): `CountChainActions(agent, {requested, denied, failed, pending}, now-1m) >= PAM_AGENT_RATE_PER_MIN`, then `store.CountChainActions(agent, {executed, resumed}, now-24h) >= PAM_AGENT_BUDGET_PER_DAY`; a refusal is a `failed` outcome audited `agent.rate_limited` / `agent.budget_exhausted` and alerted; an unreadable count refuses.
2. Transport checks: body ≤ 1 MiB. A modern request (Phase 55, §2.9): `_meta`, the version and
   the mirrored headers, then the scopes; its run is resolved inside `tools/call`. The earlier
   era: `MCP-Protocol-Version` supported, then the scopes (§2.17, Phase 28), then
   `Mcp-Session-Id` owned by this identity.
3. JSON-RPC dispatch → `tools/call` → `broker.ProcessCall` (§2.8). A reserved name
   (`collect_result`, `withdraw_call`) goes to `api.answerParked` instead, and steps 1a, 3a, 4
   and 4a do not apply to it: it writes the `resumed` or `withdrawn` rows of §2.29 and no others.
3a. Recording (Phase 32): with `PAM_RESULT_RETENTION_DAYS` set, an executed result is sealed into `call_results` inside the broker's `finish`, after its chain row (§2.20); a failure is trailed under `system` and the outcome stands.
4. Primary trail: `broker.tool_call.<status>` with `tool:`, `call:`, `agent:`, `owner:`,
   `rule:`, `via:mcp`; `broker.result.redacted` under the agent first when the result lost values (Phase 21).
4a. Risk (Phase 24; not for an operator's stop, `broker.IsOperatorStop`, Phases 22 and 46): after a `denied` or `failed` outcome, a volume refusal or a redaction, `api.riskCheck` reads the agent's score (§2.13); at or above `PAM_RISK_SUSPEND_AT` the key is disabled, parked calls withdrawn, `agent.suspended` written under `system` and alerted. An executed call runs no check.
5. Response rendered per §2.9.

Both listeners run with `ReadHeaderTimeout` 10s, `ReadTimeout` 30s and `IdleTimeout` 2m, and no `WriteTimeout` because an execution may take minutes before its response is written (G39).

## 4. Configuration (env `PAM_*`)

| Variable | Default | Meaning |
|---|---|---|
| `PAM_LISTEN_ADDR` | `:8080` | Admin REST + console (+ MCP when `PAM_MCP_ADDR` is empty) |
| `PAM_MCP_ADDR` | *(empty)* | Separate listener for `/mcp`; `off` disables the front door |
| `PAM_MCP_ALLOWED_ORIGINS` | *(empty)* | Browser origins allowed to speak to `/mcp` and `/admin/mcp`; any other `Origin` is 403 (Phase 55; `mcp.NormalizeOrigin`, a bad entry refuses to start) |
| `PAM_OAUTH_PRIVATE_HOSTS` | *(empty)* | Hosts on a private network that a URL named by an upstream or its authorization server may reach (Phase 63, §2.41; `netguard.NormalizeHost`, a bad entry refuses to start) |
| `PAM_DATABASE_URL` | — (required) | `postgres://…` or `memory` |
| `PAM_MASTER_KEY` | — (required) | Local KEK, from `pam-broker -genkey` |
| `PAM_API_KEY` | — (required, ≥16 chars) | Bootstrap administrator key |
| `PAM_POLICY_FILE` | — (required unless MCP off) | Broker policy YAML |
| `PAM_COMMAND_DENY_FILE` | *(empty)* | Regex deny list for commands |
| `PAM_REDACT_FILE` | *(empty)* | Extra result-redaction patterns on top of the built-ins (§2.12); reloaded with the deny list; zero patterns is fatal |
| `PAM_AGENT_ISSUERS_FILE` | *(empty)* | Trusted token issuers for bound agents (§2.15); reloaded with the policy; a file that does not load refuses to start |
| `PAM_LOG_LEVEL` / `PAM_LOG_FORMAT` | `info` / `json` | Operational logs |
| `PAM_TLS_CERT` / `PAM_TLS_KEY` | *(empty)* | Native HTTPS, set together |
| `PAM_REQUIRE_HTTPS` | `false` | Refuse to start over plaintext |
| `PAM_AUDIT_HMAC_KEY` | *(custody)* | base64 of 32 bytes; else generated and sealed in the store |
| `PAM_API_KEY_MODE` | `bootstrap` | `bootstrap`: the key is refused once an `admin` user exists; `always`: permanent (Phase 29) |
| `PAM_MASTER_KEY_OLD` | — | read only by `-rewrap`: the key the tokens are sealed under today |
| `PAM_APPROVAL_TTL_MIN` | `15` | Parked-call / resume-token window; rules may narrow it |
| `PAM_MAX_ARG_BYTES` | `16384` | Tool-call argument cap (0 = none) |
| `PAM_MAX_RESULT_BYTES` | `65536` | Result bytes returned to the agent (0 = none) |
| `PAM_AGENT_RATE_PER_MIN` | `120` | Per-agent calls per minute, counted from the chain (one limit across replicas; 0 = off) |
| `PAM_AUTH_RATE_PER_MIN` | `30` | Failed authentications per client address per minute on both surfaces; the window then refuses everything from that address with 429 (0 = off; per replica) |
| `PAM_TRUSTED_PROXY_HOPS` | `0` | Reverse-proxy hops you control; the client address is that entry from the end of `X-Forwarded-For` |
| `PAM_APPROVAL_GRACE_MIN` | `5` | How long after a decision the agent may still collect its outcome |
| `PAM_CONFIG_RELOAD_SEC` | `30` | Policy file and deny list re-read interval (`policy.Watch`, `cmdguard.Watch`; 0 = off) |
| `PAM_AGENT_BUDGET_PER_DAY` | `0` | Per-agent executed + collected calls per rolling 24h, from the chain (0 = off) |
| `PAM_RISK_WINDOW_H` | `24` | Rolling window, in hours (1–720), the per-agent risk score is counted over (§2.13) |
| `PAM_RISK_SUSPEND_AT` | `0` | Score at or above which an agent is suspended automatically after a denial, refusal or redaction (0 = off) |
| `PAM_REVIEW_IDLE_DAYS` | `30` | Access-review period in days (1–3650): idle agents and unused grants, and how long a certification hides a finding (§2.14) |
| `PAM_REVIEW_CRED_DAYS` | `90` | Age in days past which a credential is a finding (1–3650), counted from its last rotation (§2.14) |
| `PAM_ROTATE_AFTER_DAYS` | `0` | Rotation period in days for passwords on ssh and postgres targets: an older one is `credential_unrotated` (0 = off, up to 3650) (§2.14, §2.21) |
| `PAM_ROTATE_SSH_COMMAND` | `chpasswd` | The command that changes an ssh account's password, reading `user:password` on stdin; one line, 1–256 characters (§2.21) |
| `PAM_RESULT_RETENTION_DAYS` | `0` | Session recording (§2.20): days an executed result is retained vault-sealed (0 = off, up to 3650); needs the MCP front door |
| `PAM_ALERT_WEBHOOK_URL` | *(empty)* | http(s) endpoint receiving JSON security events; 5s timeout, best-effort, 256-event queue, one worker |
| `PAM_ALERT_WEBHOOK_SECRET` | *(empty)* | HMAC-SHA256 key for `X-PAMvMCP-Signature` on each delivery |
| `PAM_ALERT_FORMAT` | `json` | Delivery shape (Phase 38, §2.23): `json` (the event, unchanged), `slack` (Block Kit), `teams` (an Adaptive Card in the Workflows envelope) |
| `PAM_APPROVAL_LINKS` | `false` | One signed, single-use decision link per approver on a parked call's alert, and the `/api/approvals/{id}/decide` routes (Phase 38); needs the front door, `PAM_ALERT_WEBHOOK_URL` and `PAM_PUBLIC_URL` |
| `PAM_PUBLIC_URL` | *(empty)* | The administration listener as humans' browsers reach it: the base of every decision link (Phase 38) and of the OAuth login callback `…/api/oauth/callback` (Phase 48). A path in it (a proxy that serves PAMvMCP below one) scopes the sign-in and login cookies (`publicPath`, gap G65); the console calls the API relative to the page. `https://` (plain `http://` only on a loopback host, never with `PAM_REQUIRE_HTTPS`), no user, query or fragment. May be set with links off; unset, `/oauth/start` answers 409 |
| `PAM_SSH_KNOWN_HOSTS` | *(empty)* | Pin target host keys; empty trusts any (logged) |
| `PAM_SSH_TIMEOUT_SEC` | `15` | One brokered SSH dial + command |
| `PAM_SSH_CERT_TTL_SEC` | `120` | Validity of a per-call SSH user certificate, 30–3600 (§2.10) |
| `PAM_SSH_CERT_SOURCE` | *(empty)* | Comma-separated addresses or CIDRs written as every certificate's `source-address`; each entry must parse; empty omits the option |
| `PAM_DB_TIMEOUT_SEC` | `15` | One brokered database connect + statement |
| `PAM_DB_MAX_ROWS` | `500` | Rows one `db_query` returns before `truncated` |
| `PAM_JIT_MAX_MIN` | `480` | Longest `request_access` window in minutes (1–43200) |
| `PAM_DELEGATION_MAX_MIN` | `60` | Longest `delegate` bearer in minutes (1–1440); never past the delegator's own expiry |
| `PAM_DB_SSLMODE` | `require` | `require` \| `verify-full` \| `verify-ca` \| `disable` toward postgres targets |
| `PAM_MSSQL_TLS` | `verify` | `verify` \| `strict` (TDS 8.0) \| `require` (unverified, warned) toward mssql targets; no plaintext value (Phase 42). `PAM_DB_TIMEOUT_SEC` and `PAM_DB_MAX_ROWS` bound both legs |
| `PAM_UPSTREAM_TIMEOUT_SEC` | `30` | One brokered upstream MCP call |
| `PAM_UPSTREAM_CA` | *(empty)* | PEM bundle to verify upstream MCP, token-endpoint and http-target TLS |
| `PAM_UPSTREAM_ALLOW_HTTP` | `false` | Permit plaintext upstream MCP servers, token endpoints and http targets |
| `PAM_HTTP_TIMEOUT_SEC` | `30` | One `http_call` request, connect to last byte (1–600; bounded before the multiplication) |
| `PAM_HTTP_MAX_BYTES` | `1048576` | Response body bytes one `http_call` reads before `truncated` (1024–67108864) |
| `PAM_K8S_TOOL_TIMEOUT_SEC` | `15` | One `k8s_*` request to a k8s target's API server (1–120) |
| `PAM_K8S_TOOL_MAX_BYTES` | `1048576` | Bytes one `k8s_*` answer is read to: a JSON document over it is `ErrTooLarge`, a log is cut (65536–16777216) |
| `PAM_WINRM_TIMEOUT_SEC` | `30` | One `winrm_exec` call, shell to output (1–600; bounded before the multiplication) |
| `PAM_K8S_DISCOVERY` | `off` | Kubernetes discovery (§2.22): `in-cluster`, or an API server `https://host[:port]` read with the two files below; needs `PAM_AGENT_ISSUERS_FILE` and the front door |
| `PAM_K8S_ISSUER` | — | The cluster's service-account token issuer; required with discovery; must be a loaded issuer at start |
| `PAM_K8S_NAMESPACES` | *(all)* | Comma-separated namespaces (RFC 1123 labels) discovery scans and judges |
| `PAM_K8S_CA_FILE` / `PAM_K8S_TOKEN_FILE` | — | With an explicit API server only (refused otherwise): its CA bundle; a token file re-read on every request |
| `PAM_SIEM_URL` | *(empty)* | SIEM streaming (§2.24) to an HTTPS collector, NDJSON OCSF per batch: absolute `https://` (plain `http://` only on a loopback host, never with `PAM_REQUIRE_HTTPS`), no user information or fragment; exclusive with the next |
| `PAM_SIEM_SYSLOG` | *(empty)* | SIEM streaming as RFC 5424 over TLS: exactly `tls://host:port` |
| `PAM_AUTHZEN_URL` | *(empty)* | An external decision point (§2.46): `https://` (plain `http://` only on a loopback host), no user, query or fragment |
| `PAM_AUTHZEN_TOKEN_FILE` | *(empty)* | Its bearer, read for every question; needs the URL |
| `PAM_AUTHZEN_CA` | *(empty)* | PEM bundle verifying it; needs the URL; must hold a certificate |
| `PAM_AUTHZEN_TIMEOUT_MS` | `2000` | One question's bound (100–30000) |
| `PAM_AUTHZEN_SEND_ARGS` | `false` | Strict boolean: the arguments ride in `context.arguments`; needs the URL |
| `PAM_MCP_URL` | *(empty)* | The MCP endpoint as agents reach it: what a DPoP proof's `htu` is held to without `PAM_OAUTH_RESOURCE` (§2.43, gap G78); `https://` (plain `http://` only on a loopback host), no user, query or fragment |
| `PAM_SIEM_TOKEN_FILE` | *(empty)* | The collector's bearer, read for every batch; URL sink only; checked at start |
| `PAM_SIEM_SECRET` | *(empty)* | HMAC-SHA256 key for `X-PAMvMCP-Signature` on each batch; URL sink only |
| `PAM_SIEM_CA` | *(empty)* | PEM bundle verifying either sink; needs a sink; must hold a certificate |
| `PAM_SIEM_BATCH` | `500` | Rows per batch (1–5000) |
| `PAM_SIEM_INTERVAL_SEC` | `10` | Poll interval once caught up and the first backoff (1–3600) |
| `PAM_SIEM_TIMEOUT_SEC` | `30` | One batch's delivery (1–300); the export lease outlives two of them |
| `PAM_SIEM_LAG_ALERT` | `10000` | Rows behind the head that alert `siem.lagging`, at most every five minutes (0 = off, up to 10⁶) |

Booleans accept only `true|false|1|0`; anything else is a startup error.

## 5. Audit action vocabulary

Every action name below is a constant in `store/actions.go` (the broker re-exports the call and approval names, `api` and `auth` the few they declare), so a counter, a store aggregation or the OCSF classifier names it without importing `api` or re-typing the literal (gap G49). OCSF classifies `auth.insufficient_scope`, `auth.bootstrap_refused`, `agent.suspended`, `broker.tool_call.stopped` and `http.blocked` (Phase 33) as Detection Findings beside the earlier refusals.

| Action | Phase | Meaning |
|---|---|---|
| `target.create` / `target.delete` | 1 | inventory; `target.create` of an http target adds `allow:` (the list, quoted and bounded, Phase 33) |
| `credential.create` / `credential.delete` | 1 | never carries the secret; an `oauth_client` that authenticates with a key says `auth:private_key_jwt issuer:` (Phase 63); a human ending their own login (Phase 53) is the actor of its `credential.delete`, which ends `via:me`; an `ssh_ca` row's create adds `ca:` (the authority's SHA256 fingerprint, Phase 34); an mssql target's adds `read_as:` (the read-only user, Phase 42) |
| `agent.create` / `agent.disable` / `agent.enable` / `agent.rotate` / `agent.delete` | 1, 17 | agent key lifecycle; an agent registered to prove possession says `dpop:required jkt:<thumbprint>`, or `dpop:required key:token` when the key is its token's (Phase 65); a bound agent's `agent.create` says `identity:jwt issuer:` and `subject:` or `client:` (Phase 47), and `actor_issuer:` when the agent is named at another issuer (Phase 62); `agent.disable … reason:owner-offboarded owner:` when the owner was deleted (Phase 14), and under `system` with `agent:`, `id:`, `owner:`, `idle_days:`, `last_used:`, `reason:idle` when the idle sweep disabled it (Phase 59, alerted); `agent.create` carries `kind:` `environment:` (`-` when unset) since Phase 19, and ` via:discovery namespace: service_account: workloads:` (quoted, bounded) when the Kubernetes discovery registered it (Phase 37) |
| `agent.updated` / `agent.owner_changed` / `agent.retired` | 19 | the registry: context edit (`kind:`, `environment:`, `purpose:` quoted and bounded), or since Phase 65 a change of the agent's proof binding (`dpop:required jkt:`, `dpop:required key:token`, `dpop:off`), written through `mustAudit`; accountability transfer (`from:` `to:`); decommissioning (`owner:`, `grants:` removed, `parked:` withdrawn), the last two written through `mustAudit` (503 when the trail is down) |
| `grant.create` / `grant.delete` | 1 | agent ↔ target; both carry `target:` `agent:` (Phase 14); `grant.create` adds `expires_at:` (`standing` or RFC 3339) and `justification:"…"` (Phase 23) |
| `grant.jit_issued` / `grant.released` | 23 | under the agent: `target:` `agent:` `id:` `minutes:` `expires_at:` `granted_by:"…"` `justification:"…"` / `target:` `agent:` |
| `grant.expired` | 23 | actor `system`, written by the minute sweep: `target:` `agent:` `id:` `granted_by:"…"` `expires_at:` |
| `user.create` / `user.rotate` / `user.delete` | 1, 17 | humans; `user.delete` carries `user:` `role:` (Phase 14) and, when the human was bound to subjects, `subjects_unbound:` (Phase 50) |
| `user.subject_bound` / `user.subject_unbound` | 50 | actor is the administrator; `user:` (the PAMvMCP username), `id:`, `binding:`, `issuer:` and `subject:` (both quoted, bounded), and on `unbound` `bound_by:`. Written through `mustAudit` after the store's change, which is undone when the trail is down (503). OCSF API Activity, Create and Delete |
| `user.subject_proven` | 52 | actor is the human who proved; `user:`, `id:`, `binding:`, `issuer:`, `subject:` (quoted, bounded), `outcome:created|upgraded|again|replaced`, `via:signin`, and for a replacement `replaced_user:` and `replaced_binding_by:`. Written through `mustAudit` after the store's change, which `RestoreUserSubject` undoes when the trail is down. OCSF API Activity, Update |
| `signin.refused` | 52 | a sign-in that proved nothing. Before the spend (a forged, spent or expired state) under `anonymous`, `ip:` and `reason:`, at most once a minute per address; after it under the human, `user:`, `issuer:`, `ip:` and `reason:` (`another-browser`, `consent: …`, `exchange: …`, `id-token: …`, `proven-by-another: …`, `issuer-gone`, `discovery: …`, `store: …`, and since Phase 56 `issuer: …`, quoted, bounded, never the code or a token). An OCSF finding |
| `auth.denied` | 1 | a request refused for a missing capability |
| `broker.tool_call.requested` | 2 | every row of a call made with a proof of possession ends its caller fields with `proof:dpop` (Phase 65); every `broker.*` row of a call made for a human carries `user:` (Phase 47), followed since Phase 62 by `actors:` (the token's earlier actors, a quoted JSON list, most recent first) when the token named any; so does every trail row written under the agent. This row is chained BEFORE a side-effecting execution; carries `call:`, `tool:`, `args_sha256:` (full digest, Phase 13), `args:` (quoted, bounded prefix: each key to 32 runes, each value to 160, at most 32 arguments in key order and then `…+N`, gap G51), `approver:` when a human approved it, `session:` (the run: an MCP session id, or since Phase 55 a modern request's `run.…`), `client:` |
| `broker.tool_call.executed` / `.denied` / `.pending_approval` / `.failed` | 2 | the outcome, spelled once in `broker`; the primary trail adds `owner:`, `rule:`, `reason:`, `via:mcp`; `executed` on the chain adds the full `result_sha256:` + `result_bytes:` and, since Phase 21, `redactions:N` (always, zero included); every row carries `args_sha256:` |
| `broker.result.redacted` | 21 | secret-shaped values were removed from a result before the agent saw it; actor is the agent; `call:`, `tool:`, `redactions:`; alerted under the same type. The scrubbed value is never recorded |
| `broker.plan.ended` | 58 | chain and trail, actor is the agent: an approved plan its agent ended with its resume token (`withdraw_call`); `plan:`, `purpose:` (quoted, bounded), `unspent:` (steps that needed a human and did not run), the actor chain, `user:`, `session:`. Every row of a call that spent a step carries `plan:"<plan>#<step>"` beside `approver:` |
| `broker.tool_call.withdrawn` / `.resumed` | 4 | the agent cancelled / collected; `.pending_approval` and `.resumed` carry `resume_jti:` (a prefix of the token's hash, never the token) Since Phase 61 (G73) a `.resumed` row names the call's own `args_sha256`, kept in its sealed outcome, and no `args:` summary. |
| `broker.tool_call.stopped` | 22, 46 | chain and trail, actor is the agent; a call an operator's stop refused. The engaged kill switch (Phase 22): the agent is told `denied`, the row is no policy verdict, and the risk score, the per-minute rate, run denial counts and policy replay do not count it, and no denial alert fires (gap G41). A disabled target (Phase 46): the row follows the call's `requested`, the agent is told `failed: agent not authorized for target` (or the tool's own absent-target refusal) and the row's `reason:` is `target <name> is disabled: <reason>`; the risk score does not count it (§2.30) |
| `broker.approval.granted` / `.refused` / `.denied` / `.expired` | 4 | human decisions; primary trail actor is the human (`call:`, `approve:`; on a decision `tool:`, `agent:`, `status:`; on a refusal `reason:not-an-approver\|four-eyes\|agent-invalid\|kill-switch\|four-eyes-unchecked\|approver-unproven`; `four-eyes-unchecked` since Phase 50: who the call was made for, or since Phase 52 whether the approver has proven a subject, could not be read, nothing was decided; `approver-unproven` since Phase 52: the issuer requires a proven approver and this one is not); chain actor is the agent with `decider:` and `args_sha256:`. Since Phase 13 the granted/denied append is fail-closed: unwritable → 503, nothing runs. Since gap G53 a decision whose sealed outcome could not be stored (three attempts) carries `outcome:unstored`, is alerted and answers 503: the decision stands and an approved call ran, but the agent cannot collect it (`broker.ErrOutcomeUnstored`) |
| `command.blocked` | 3 | the command guard refused; `target:`, `tool:`, `pattern:`, `command:` (quoted, bounded); actor is the agent. For `tool:winrm_exec` (Phase 41) `pattern:` is the deny-list pattern that matched the command or its lower-cased form, or `builtin:<construct>` for a Windows evasion PAMvMCP refuses itself |
| `http.blocked` | 33 | `http_call` refused a request the target's allow list does not name, before any connection; `target:`, `tool:http_call`, `method:`, `path:` (quoted, bounded), `reason:`; actor is the agent; alerted; a risk signal (×5) and an OCSF Detection Finding. A malformed path never gets here: it is `failed` before policy |
| `k8s.blocked` | 40 | a `k8s_*` call into a namespace the agent's grant on the k8s target does not name (for a delegated call: one some agent in its chain lacks), refused before the token is opened; `target:`, `tool:`, `namespace:` (quoted, bounded), `granted:` (the namespaces it may reach); actor is the agent; alerted; a risk signal (×5) and an OCSF Detection Finding. A bad kind or name never gets here: it is `failed` before policy |
| `k8s.token_issued` | 60 | actor is the agent; written through `mustAudit` before a token minted through TokenRequest for a `k8s_token_request` credential is presented (none is presented if it cannot be): `target:`, `call:`, `tool:`, `service_account:` (`namespace/name`), `minted_by:` (the minting service account), `expires_at:`, and `jti:` (quoted, bounded) when the token is a JWT naming one, the credential id the cluster's audit log records. Never the token |
| `db.login_dropped` | 60 | actor `system`; the sweep dropped a per-call SQL Server login a call left behind (its drop failed, or the call never came back): `target:`, `login:`, `call:`, `attempts:` |
| `ssh.cert_issued` | 34 | actor is the agent; written through `mustAudit` before an SSH user certificate is presented (none is presented if it cannot be): `target:`, `call:`, `principal:` (quoted), `serial:`, `key_id:` (quoted; `pamvmcp:<agent>:<call>`, what the host logs), `valid_before:`, `ca:` (fingerprint) |
| `upstream.tool_skipped` | 17 | a discovered tool not pinned: bad name, or `reason:unsupported-schema-keyword keyword:` |
| `upstream.pinned` / `upstream.pin_failed` / `upstream.tools_drifted` / `upstream.call` | 5 | gateway: pins (`tools:`, `skipped:`, `names:`), a failed discovery, a hash mismatch (`pinned:` prefix), each forwarded call (`is_error:`, and since Phase 59 `credentials:` the ids of the vaulted credentials injected into it, comma-separated) |
| `upstream.token_refreshed` / `upstream.token_failed` | 27 | actor is the agent: a minted token the upstream refused was replaced once (`target:`), or the token endpoint would not issue one (`target:`, `reason:` scrubbed of the secret, the call never reached the upstream); `credential.create` carries `token_url:` and `client_id:` for an `oauth_client` row; for an http target both add `tool:http_call` (Phase 33) |
| `agent.rate_limited`, `agent.budget_exhausted` | 8 | containment refusals under the agent (`tool:`, `owner:`, `budget:`, `used:`) |
| `audit.verify` | 8 | a human ran the chain verification (`ok:`, `count:`, `broke_at:`, `truncated:`) |
| `audit.export` | 43 | a human took an evidence pack: `from:`, `to:`, `chain_rows:`, `first_id:`, `last_id:`, `trail_rows:`, `arguments:`, `arguments_missing:`, `kid:` (the signer), `sha256:` (the body's digest, matching the file); OCSF API Activity, Read |
| `policy.reloaded` / `policy.reload_failed` / `denylist.reloaded` / `denylist.reload_failed` / `redact.reloaded` / `redact.reload_failed` / `issuers.reloaded` / `issuers.reload_failed` | 17, 21, 26 | actor `system`; a changed file swapped in, or refused with the previous one kept |
| `auth.insufficient_scope` | 28 | actor is the agent; `method:`, `scope:`, `owner:`, `tool:`, all three of the first *refused* request (in a batch, not necessarily the first sent, gap G54); a valid token not scoped for the request, at most once a minute per agent |
| `auth.dpop_refused` | 65 | actor is the agent whose credential it is: a credential bound to a key arrived without a good proof of possession of it (the wrong scheme, no proof or several, another key's, one for another method, URL or credential, a stale one, one used before); `owner:`, `ip:`, `reason:` (quoted, bounded); alerted; at most one row a minute per agent. An OCSF finding |
| `killswitch.engaged` / `killswitch.released` | 22 | actor is the human; `reason:` (quoted, bounded); written through `mustAudit` and the state put back when the trail is down, so a stop nobody can account for is not thrown. A call refused by it is a `broker.tool_call.denied` row whose reason starts `kill switch engaged`; a refused decision is `broker.approval.refused … reason:kill-switch` (trail and chain) |
| `oauth.login_started` | 48 | actor is the administrator, or since Phase 53 the human who starts their own login; `target:`, `cred:`, `for:shared` or `for_user:` and `for_user_issuer:` (gap G61; every `oauth.*` and `credential.delete` row of a login names whom it is for the same way, and one connected before the issuer was kept has no `for_user_issuer:`), `issuer:`, `token_url:`, `client_id:`, `registered:` (since Phase 56 how the client was obtained: `manual`, `kept`, `metadata` or `dcr`), `scope:`, `iss_required:` (Phase 56), `step_up_of:` for a step-up (Phase 56) with, since Phase 63, `scope_had:` and `scope_added:` (what the login it replaces was granted, and what this start asks for besides), `expires_at:`; through `mustAudit`, the pending credential deleted when the trail is down. The row names the authorization server the upstream chose |
| `oauth.login_completed` | 48 | actor is whoever started: the administrator for a shared login, the human for their own since Phase 53; `target:`, `cred:`, whom it is for, `client_id:`, `scope:`, `via:callback`, and for a step-up `step_up_of:` and `scope_added:` (what the consent granted beyond the old login, Phase 63); through `mustAudit`, and a connection the trail cannot record is revoked at the server and deleted |
| `oauth.login_failed` | 48 | actor is whoever started; `stage:` `discovery`, `registration`, `consent`, `exchange`, `store`, and since Phase 53 `browser` (the consent came back to another browser) and `proof` (the account is no longer proven by the human who started), and since Phase 56 `issuer` (the response named another authorization server, or none where one was promised: RFC 9207), `reason:` (quoted, bounded, scrubbed); nothing is connected. An OCSF finding |
| `oauth.login_refused` | 48 | actor `anonymous`; `ip:`, `reason:` `bad-signature`, `unknown-expired-or-spent` or `login-gone`; at most once a minute per address and replica; the address is counted as for a failed sign-in. An OCSF finding |
| `oauth.login_expired` | 48 | actor `system`; a login nobody completed in ten minutes and the pending credential it would have connected; `started_by:` |
| `oauth.client_key_rotated` | 56 | actor is the administrator; `from:` and `to:` name the keys (their RFC 7638 thumbprints) PAMvMCP signs its client assertions with; through `mustAudit`, the key list put back when the trail is down |
| `oauth.scope_challenged` | 56 | actor is the agent; an upstream reached through an oauth_login answered `insufficient_scope`: `target:`, `cred:`, whom the login is for, `scope:` (what the challenge named, quoted, bounded). Alerted. An OCSF finding |
| `oauth.login_elicited` | 66 | actor is the agent: a call that failed because the session's user has no login on a per-user target was answered, to a client that declared URL-mode elicitation, with the URL of PAMvMCP's console; `target:`, `call:` (the failed call), `tool:`, and `user:` as on every row under the agent |
| `run.stopped` | 57 | actor is the approver or administrator; `run:`, `agent:`, `by:`, `reason:` (quoted, bounded); through `mustAudit`, the stop taken back when the trail is down; alerted |
| `policy.monitor_matched` / `policy.budget_exhausted` / `run.tainted` | 64 | actor is the agent. A rule marked `monitor` matched and decided nothing: `rule:`, `would:` (the effect it would have had), `tool:`, `call:`, `session:`, `owner:`, `reason:`; alerted. A rule's budget refused a call: `rule:`, `of:` (`rule` or `tool`), `tool:`, `call:`, `session:`, `owner:`, `calls:`, `per_minutes:`, `used:`, `until:`; alerted, and the call's own row is `broker.tool_call.denied`. A run executed a tool whose output is untrusted, once per run: `tool:`, `call:`, `session:`, `owner:`; not alerted. The first two are OCSF findings |
| `policy.pdp_denied` | 68 | actor is the agent; the external decision point denied a call PAMvMCP's own policy did not: `rule:` (the rule that would have let it through), `would:` (`allow` or `require_approval`), `tool:`, `call:`, `session:`, `owner:`, `request:` (the question's `X-Request-ID`, also on the call's chain rows as `pdp_request:`), `reason:` (its `context.reason_admin`, bounded). Not alerted |
| `policy.pdp_unreachable` | 68 | actor is the agent, alerted at most once a minute; the external decision point gave no answer to act on and the call was refused: the same fields, with `error:` in place of `reason:` |
| `signal.received` | 57 | actor `system`; an identity provider's Security Event Token acted on: `issuer:`, `jti:`, `events:` (e.g. `caep:session-revoked`), `subject:`, `format:`, `effects:` (what was done: tokens refused before a time, a subject refused or accepted again, parked calls withdrawn, delegations revoked, an agent suspended); through `mustAudit`, the jti given back when the trail is down; alerted when anything was done |
| `signal.refused` | 57 | actor `anonymous`; a SET that was not accepted (`ip:`, `reason:`), at most once a minute per address. An OCSF finding |
| `oauth.token_rotated` | 48 | actor `system`; the authorization server rotated the refresh token and the vault was updated to match (`target:`, `cred:`, whom it is for). A swap that failed is `upstream.token_failed`, which is also what a refresh the server refuses writes, under the agent |
| `target.disabled` / `target.enabled` | 46 | actor is the human; `target:`, `kind:`, `id:`, `reason:` (quoted, bounded), and on `enabled` the stop it ends: `disabled_by:`, `disabled_at:`. Written through `mustAudit` after the store's conditional update and the row put back when the trail is down (503); each alerted. A call the stop refused is `broker.tool_call.stopped`; an approved call it refused carries `reason:` on the `broker.approval.granted` trail row (§2.30) |
| `agent.killed` | 22 | actor is the human; `agent:`, `id:`, `reason:` (quoted, bounded), `parked:` withdrawn; the key is suspended and the parked calls withdrawn (`broker.tool_call.withdrawn`, reason `killed`) before the row |
| `policy.evaluated` / `policy.simulated` | 20 | actor is the human; a what-if verdict (`agent:`, `tool:`, `effect:`, `rule:`) or a candidate replayed over the record (`rows:`, `skipped:`, `changed:`, `candidate_rules:`, `unmatched:`); neither writes a chain row |
| `agent.first_use` | 59 | trail, actor is the agent: its first executed call of a tool on a target, past its learning period; `call:`, `agent:`, `tool:`, `target:` (quoted, when the call named one), `user:`. A risk signal (weight 2); an OCSF Detection Finding |
| `agent.idle` | 59 | trail, actor `system`: an active agent unused past `PAM_AGENT_IDLE_NOTICE_DAYS`, once per stretch of idleness; `agent:`, `id:`, `owner:`, `idle_days:`, `last_used:`, and `disable_in_days:` when the disable threshold is set; alerted |
| `agent.suspended` | 24 | actor `system`; the risk score reached `PAM_RISK_SUSPEND_AT` right after a signal: `agent:`, `id:`, `owner:`, `reason:risk`, `score:`, `level:`, `threshold:`, `parked:` withdrawn; alerted under the same type; reversed by `agent.enable` |
| `review.certified` / `review.revoked` | 25 | actor is the reviewer; `kind:`, `id:`, `subject:` (quoted, bounded) and `until:` + `note:` (certify) or `action:` (`grant_deleted` / `agent_retired` / `credential_deleted`); the action's own row (`grant.delete`, `agent.retired`, `credential.delete`) sits beside it |
| `audit.signer_rotated` | 29 | chain row AND trail row, actor is the administrator; the chain row carries `kid:`, `public_key:`, `previous_kid:`, `name:`, `handover_sig:` (the old signer's endorsement) and its id is the new signer's `from_id`; the trail row `kid:`, `previous_kid:`, `from_id:` |
| `auth.bootstrap_refused` | 29 | actor `bootstrap`; `PAM_API_KEY` presented after an administrator exists under `PAM_API_KEY_MODE=bootstrap`; written at most once a minute per replica |
| `admin_mcp.tool_call` | 30 | actor is the human whose token the assistant holds; `tool:` (quoted, bounded), `client:` (declared, bounded), `status:executed|refused|failed`, `reason:` on a refusal or failure; the rate is counted from these rows |
| `admin_mcp.rate_limited` | 30 | actor is the human; `tool:`, `client:`, `rate:`, `used:`; written at most once a minute per replica while the assistant is over `PAM_AGENT_RATE_PER_MIN` |
| `delegation.issued` | 31 | actor is the delegating agent; `id:`, `parent:`, `child:`, `actor_chain:`, `tools:` (quoted), `minutes:`, `expires_at:`, `root_owner:`, `call:`, `granted_by:` (an approver, or `policy:<rule>`); written through `mustAudit` (unwritable → the row is revoked, nothing handed out); never the bearer. OCSF API Activity *Create* |
| `delegation.revoked` | 31 | actor is the human; `id:`, `parent:`, `child:`, `actor_chain:`, `below:` (nested delegations ended with it), `parked:` withdrawn, `reason:` (quoted). Kill, retire and risk suspension revoke silently and count them as `delegations:N` on their own row. OCSF *Delete* |
| `delegation.expired` | 31 | actor `system`, written by the minute sweep: `id:`, `parent:`, `child:`, `actor_chain:`, `expires_at:`. OCSF *Delete* |
| `actor_chain:` on broker rows | 31 | every chain and trail row of a call a delegated identity made (`requested`, the outcome, `pending_approval`, approval rows, `withdrawn`, `resumed`) carries `actor_chain:a>b`; the actor is the presenting child and `on_behalf_of` the root agent's owner; a call outside the delegated subset is `broker.tool_call.denied` with `reason:"tool not delegated to this agent"` |
| `run.result_read` | 32 | actor is the human who read a retained result (REST or `pam___get_result`); `call:`, `session:`, `agent:`, `tool:` (quoted, bounded), then `served:true verified:<bool>` or `served:false reason:unopenable`; written fail-closed before anything is served; OCSF API Activity *Read* |
| `run.result_unrecorded` | 32 | actor `system`; an executed result could not be retained (`call:`, `session:`, `agent:`, `tool:`, `reason:` quoted and bounded); the call had already run and its outcome is untouched; alerted under the same type |
| `run.results_expired` | 32 | actor `system`; one row per minute sweep that removed retained results: `count:`, `before:` (RFC 3339) |
| `credential.rotation_started` / `credential.rotated` / `credential.rotation_failed` | 36 | actor is the human; `target:`, `cred:`, `user:` (quoted), `kind:` (the target's); `started` is written through `mustAudit` before the target is touched; `rotated` adds `verified:true rotated_at:`; `rotation_failed` adds `stage:` (`open`/`seal`/`login`/`change`/`verify`/`vault`), `state:` (`unchanged`/`rolled_back`/`unknown`) and `reason:` (quoted, bounded, both passwords redacted), is alerted and is an OCSF Detection Finding. No row ever carries a password |
| `db.role_drop_failed` | 35 | actor `system`; a role minted for one `db_query` call could not be dropped after it: `target:`, `role:` (`pam_<call id>`), `template:`, `call:`, `agent:`, `valid_until:`, `reason:` (bounded); alerted under the same type; an OCSF Detection Finding. The call's outcome is unchanged. `credential.create` carries `template:` for an `ephemeral_role` row, and `service_account:` for a `k8s_token_request` one. Since Phase 60 also a SQL Server login minted for a call: `login:` in place of `role:` and `valid_until:`, retried by a sweep until `db.login_dropped`. The sweep writes one more under `system`, at a login's third failed attempt (`target:`, `login:`, `call:`, `attempts:3`, `reason:`), alerted (G72). |
| `approval.links_issued` | 38 | actor `system`; decision links were minted for a parked call: `call:`, `approvers:` (quoted, the humans who hold one), `more:` (eligible humans past the 25 on the card), `expires_at:`; written fail-closed before the card goes out (the links are deleted when it cannot be); never a link or its hash. OCSF API Activity *Create* |
| `siem.export_failed` / `siem.export_recovered` | 39 | actor `system`; the SIEM export failed (`sink:`, `target:`, `failures:` consecutive, `since:`, `cursor:`, `reason:` bounded, never the token), written and alerted at most once a minute while it keeps failing, an OCSF Detection Finding; it recovered (`sink:`, `failures:`, `since:`, `cursor:`). A clean stop is neither. `siem.lagging` is an alert type only (`behind:N+`, `cursor:`, `head:`), at most every five minutes |
| `approval.link_refused` | 38 | actor `anonymous`; a decision link was refused before any decision: `call:` (from the path, quoted), `ip:`, `reason:bad-signature\|unknown-expired-or-spent\|call-not-pending\|spent-concurrently`; at most once a minute per address; an OCSF Detection Finding. A decision taken through a link is the usual `broker.approval.granted`/`.denied`/`.refused` under the human with `via:link` and `reason:` appended (`reason:approver-invalid` when the link's human no longer exists or may not approve) |
| `approval.backchannel_asked` | 67 | actor `system`; a provider acknowledged a question put to one approver's authenticator about one parked call: `call:`, `approver:`, `issuer:`, `expires_at:`. Written before the answer can count; a question it cannot record is withdrawn |
| `approval.backchannel_ended` | 67 | actor `system`; a question ended without an answer and decided nothing: `call:`, `approver:`, `issuer:`, `reason:` (`declined`; `provider:<code>`; `issuer-gone`; `approver-gone`, `approver-not-eligible`, `approver-unproven`, `binding-gone`; `no-time-left`; `request-unreadable`, `request-unsealed`) |
| `approval.backchannel_refused` | 67 | actor `system`, alerted; an answer came and was not taken as the approver's: `call:`, `approver:`, `issuer:`, `reason:` (`id-token: …`, `answered-by-another-subject`, `never-asked`). A decision taken from an answer is the approver's own `broker.approval.granted` row with `via:backchannel issuer:` |

## 6. Security-relevant invariants (do not regress)

1. `Credential.SecretEnc` must never be serialized to any client (`json:"-"`).
2. All key/secret comparisons use `crypto/subtle.ConstantTimeCompare`.
3. Vault AAD on decrypt equals AAD on encrypt (`store.CredentialAAD`); never inline it.
4. A plaintext secret exists only inside a tool's `Execute`, between decrypt and use; it is never
   returned, logged, written to the trail or embedded in an error.
5. The broker writes `tool_call.requested` to the chain **before** executing a side-effecting tool
   and refuses to execute if the chain cannot be written.
6. Policy is default-deny; an unknown tool with no matching rule is a denial, not a validation
   failure; arguments are schema-validated before policy.
7. An agent reaches only targets it is granted; inventory tools answer for granted targets only.
8. A resume token is single-use, bound to the parking agent, stored only as a hash, and spent
   atomically before its outcome is released.
9. The agent's owner may not approve the agent's parked call (four-eyes); an approver must belong
   to one of the rule's groups; the agent is re-validated at decision time.
10. Upstream MCP tools are pinned at onboarding; a changed description or schema hides the tool
    and audits the drift until an administrator re-pins.
11. Every bearer PAMvMCP stores (user tokens, agent keys, resume tokens) is stored as SHA-256
    only and returned once.
12. Configuration fails loud: a garbage boolean, a half-set TLS pair or a missing policy file is a
    startup error.
13. The credential a tool opened for a call never leaves in that call's result or error message:
    the tool marks it (`broker.MarkOpened`), the broker scrubs it and every secret-shaped value
    before the result cap, the executed row counts what was removed (`redactions:`), and the
    built-in patterns cannot be switched off (Phase 21).
14. While the kill switch is engaged no brokered call runs, no parked call is collected or
    withdrawn and no decision is taken, on any replica; its state is one store row read at most
    a second ago, and a replica that cannot read it refuses (Phase 22).
15. A grant past its expiry is absent for every tool and listing on every replica
    (`store.TargetGrant.Live`) before any sweep runs; the sweep only removes the row and audits
    it. A `request_access` whose window or justification is out of bounds is refused before
    policy, so no human is ever asked to approve a call that cannot run.
16. A workload token authenticates only when its signature verifies against the JWKS of a
    configured issuer, its `aud` names that issuer's configured audience, it is inside its
    validity window, and its (issuer, subject) is bound to a live agent; `alg: none` is never
    accepted; a bound agent holds no key (`bound:<id>`) and nothing an agent presents resolves
    a bound row through the key path (Phase 26).

17. A static upstream secret never reaches the MCP server when a token endpoint exists: for an `oauth_client` credential the client secret is presented to `token_url` only, the bearer the upstream sees is a token that expires on its own, both are marked opened and redacted from whatever comes back, no error text carries either, and a token the endpoint will not issue stops the call before the upstream is reached (Phase 27).
18. With `PAM_OAUTH_RESOURCE` set, a token minted for another resource is refused, and a scoped token reaches no tool, session or chain row its scopes do not cover (Phase 28).
19. Every vault token the store holds opens under the configured `PAM_MASTER_KEY`, checked at
    start (`startupVaultCheck`) and never discovered at the moment an agent needs the credential;
    a re-wrap is all-or-nothing (`RewrapStore`), so no store is ever half under one key (Phase 29).
20. A head is signed by the key the lineage names for its `last_id`, each key endorsed by its
    predecessor (`handover_sig`), and the chain HMAC key never rotates with the signer; the
    bootstrap key is refused once an administrator exists unless `always` was chosen on purpose (Phase 29).
21. The administration MCP surface can read what the human can read and write nothing: every
    tool is gated by the capability of its REST twin, the table has no writing entry, nothing
    on it reaches policy, the chain or a parked call, and every call is recorded under the
    human with the client the assistant declared (Phase 30).
22. A delegation never widens access: the child reaches only the delegated tools, each one the
    delegator could be allowed, and only targets every agent in the chain holds; it never
    outlives the delegator's own expiry; it authenticates only while the row, every ancestor
    and every agent in the chain are live (checked per request, nothing cached); every row of
    a delegated call names the chain and the root owner; and no owner of an agent in the chain
    may approve the call (Phase 31).
23. A retained result is exactly what the agent received (redacted and capped, never before),
    rests only as a vault envelope bound to its call and its run, is served only under that run,
    only while its retention lasts, only when it opens, and only after the read is recorded
    under the reader; `verified` is computed against the executed chain row, never taken from
    the stored row (Phase 32).
24. An `http_call` request goes only to its target's registered scheme, host and port, and only
    for a method and decoded path the target's allow list names: agent input is never parsed as
    a URL, a path that could be re-read as another (`..`, `//`, an encoded separator, `@`, a
    double encoding) is refused before policy, the path and query policy matched are the
    canonical strings that are sent, the credential is opened only after the allow
    list passed, no proxy from the environment is used and no redirect is followed, so the
    injected header reaches no other origin (Phase 33).
25. An `ssh_ca` credential's private key is never presented to a host: it signs one user
    certificate per call, for the credential's one principal, valid for at most
    `PAM_SSH_CERT_TTL_SEC` after signing, with the call in its key id and no extensions; the
    certificate is presented only after `ssh.cert_issued` is in the trail, its ephemeral key is
    zeroed when the command ends, and a row whose recorded public key does not match its
    authority signs nothing (Phase 34).
26. With an `ephemeral_role` credential no login the statement could run as exists outside the
    call: `pam_<call id>` is created for it (a member of the template only, one connection,
    VALID UNTIL the server's clock plus the call's window), its password exists only inside
    `Execute` and reaches the server only as a SCRAM verifier, and it is dropped after the call
    whatever the statement did; a refusal that needs no connection creates nothing, and a drop
    that cannot run is recorded and alerted, never silent (Phase 35).
27. A rotated password reaches the vault only after a fresh login with it succeeded, and only
    over the envelope the rotation opened; it is generated and sealed before the target is
    touched, set over a session the old password opened, travels to a host on standard input
    and to a database as a SCRAM verifier, and is never returned, logged or recorded; any failure
    after the target changed puts the old password back and proves it, and a rotation that
    could not is recorded as `unknown`, alerted, never silent; one rotation per credential runs
    at a time across replicas (Phase 36).
28. Kubernetes discovery binds only what the cluster runs: a service account is registered only
    when a pod labelled `pamvmcp.io/agent` runs under it at the moment of the request (re-read,
    never taken from the request), only under the cluster's issuer, which must be a trusted
    issuer at start, and only through the registration path every agent takes (owner, name,
    one live binding, `agent.create`); discovery never mints a key, and its bearer goes to the
    configured API server alone: no environment proxy, no redirect, re-read from disk per
    request (Phase 37).
29. A decision link decides at most once and only as the human it was minted for, under the
    same gates as the console: it is minted only for someone the rule names who may approve and
    owns no agent in the call, is stored only as a SHA-256, verifies only against its own call
    under a key derived from custody, dies with the call's window and with the decision, is spent
    by one conditional update whatever the answer (except a kill-switch refusal, which spends
    nothing), and its GET decides nothing; every link in existence has an
    `approval.links_issued` row, and agent-supplied text on a card is never markup (Phase 38).
30. The SIEM export never moves its cursor past a row the sink did not take, never backwards,
    and never past a row still committing; one replica exports at a time, under a lease that
    outlives its longest send; nothing in a request waits on it, so a SIEM that is down stops
    the cursor and never a call; the bearer it presents is read from its file per batch and
    never logged, trailed or returned, and a redirect never moves a batch (Phase 39).
31. A `k8s_*` call reaches only its target's API server, under the target's CA, with no
    environment proxy and no redirect followed; only a namespace every holder's live grant on
    the target names, checked before the service-account token is opened; only through a path
    PAMvMCP builds from its fixed table and names that passed their rule, so no argument is a
    path, a verb or a subresource: the verbs are GET and the one restart PATCH, the one
    subresource is `pods/log`, and secrets, exec, attach, port-forward and proxy have no path;
    the token is in no result, trail row, chain row or error (Phase 40).
32. A `winrm_exec` call sends its password only as Basic authentication inside TLS, to the
    target's registered https endpoint under its CA, with no environment proxy and no redirect
    followed; nothing reaches the host, and no credential is opened, before the command has
    passed the built-in Windows refusals (cmd's caret outside quotes, variable editing, `cmd /v`,
    PowerShell encoded commands and backtick escapes, control characters) and the deny list
    matched as written and lower-cased; every shell it creates is deleted, after a failure or a
    timeout too; the host's answers are bounded and never resolve an entity; the password is in
    no result, trail row, chain row or error (Phase 41).
33. A `db_query` call on an mssql target sends its login only inside TLS (the whole session,
    or TDS 8.0's TLS-first), to a server whose certificate chains to the target's CA unless
    `PAM_MSSQL_TLS=require`, and only as SQL authentication; nothing is dialled before the
    deny list and the escape hatches have passed; the statement executes only after the server
    compiled it under SHOWPLAN_XML and its plan named exactly one simple statement of a type the
    mode allows; a read_only call runs as the credential's read-only user, entered WITH NO REVERT
    before the plan, with ApplicationIntent=ReadOnly, and is rolled back; the password is in no
    result, trail row, chain row or error (Phase 42).
34. An evidence pack leaves only after its export is in the trail with the digest of its body;
    it is signed by the lineage's signer in force over its exact compact body, holds every chain
    row of its period contiguous by id (each with the HMAC of the row before), and carries no
    secret; the offline verifier passes a pack only when a key or an archived head the operator
    supplied anchors its lineage, and never recomputes an HMAC it cannot (Phase 43).
35. What is recorded after a point of no return does not depend on the requester staying
    connected (gap G50, completing G17). Once `requested` is chained, the outcome row, the
    redaction event and the recording run under `broker.Settled` (the caller's values, none of
    its cancellation, 30 s); so does everything `Decide`, `Withdraw` and the sweeps do after the
    parked row is deleted (the claim), everything `Resume` does after the token is spent, and
    `park`'s own un-parking. At the door, `api.uninterrupted` detaches every POST, PATCH and
    DELETE from its client's connection (bounded by `requestCeiling`, 15 min), so the trail row,
    the alert and the risk check of a call, and the steps of every administrative change, are
    not cut short by a client that hangs up; GETs stay cancellable. `net/http` cancels a
    request's context when the client goes away and `pgx` refuses a call whose context is done:
    without this an agent chose which rows its call left behind.

36. A resume token is recorded nowhere, by whichever door it comes in (Phase 45). The server
    keeps its hash; the chain shows the first 16 hex of that hash (`resume_jti:`) and nothing
    else of it. `collect_result` and `withdraw_call` therefore never enter `ProcessCall`, whose
    rows and argument store hold a call's arguments: the dispatcher answers them, no rule can
    name them (`policy.Load` refuses it), nothing can be registered under them, and their
    refusals echo no value. They add no authority: the token is bound to the subject that
    parked the call, as it is for `broker/resume`, and the rows written are that method's.

37. A disabled target is absent for every agent and nothing of it is lost (Phase 46). Every
    tool that reaches a target resolves it through `grantedTarget`, which refuses a disabled
    one with the refusal an ungranted agent gets; the listings leave it out; `request_access`
    cannot open it and a parked call for it is refused at execution. The agent is never told
    of the stop; the record always is: such a refusal is `broker.tool_call.stopped` with the
    target and the reason, never `failed`, so it is no agent's risk signal, while the probe of
    an agent that held no grant stays its own. The switch itself is one conditional update,
    recorded under the human or undone. A new tool that reaches a target must resolve it
    through `grantedTarget`.

38. The user of a session comes from a verified token and from nowhere else (Phase 47). Only an
    issuer declared `delegation: user` yields one; its tokens are matched to an agent by the
    client claim and never by `sub`, and every other issuer's by `sub` and never by a client
    claim. Nothing an agent sends (an argument, a header, its client name) can set, change or
    drop it: a session's user is part of what the session id and the resume tokens are bound
    to. Where there is one, policy sees it (`caller.user`, absent otherwise, so no value
    operator matches an agent acting alone), every chain and trail row of the call carries it,
    a parked call and a delegation keep it, and that human cannot approve the call.

39. An OAuth login's tokens are PAMvMCP's and never an agent's (Phase 48). The refresh token and
    a registered client's secret rest only in the vault, under the credential's AAD, a pending
    login included; an access token rests only in a replica's memory. All three are marked
    opened and scrubbed from results and errors. The `state` of a login is signed, kept as a
    hash and spent once, and the PKCE verifier is derived from it under a key only the servers
    hold, so a callback PAMvMCP did not start, a second one, or another login's code completes
    nothing. One refresh runs at a time for a login on every replica and reads the row afresh,
    so a rotated refresh token is never presented twice. On a `user_login` target a call is
    served with the session user's own connection or refused: another user's is never a
    fallback, and a user is the (issuer, subject) pair, so the same `sub` from another user
    issuer is another user (gap G61). A consent completes only in the browser that started the
    login, which holds the cookie whose hash the login row keeps; and a per-user login is
    started only by the human it is for, for an account they proved and still hold proven when
    the consent returns (Phase 53). Deleting a login revokes it at its server before it is forgotten here.
40. Four-eyes knows the person behind a session by who they are, and fails closed when it
    cannot (Phase 50). The human bound to the (issuer, subject) a session carried is refused
    the decision, resolved when it is taken and through the one `SessionAccount` and the one
    `Excluded` that the decision links, the queue and the card also use; there is no
    administrator exception. A lookup that fails decides nothing, mints no link and lists no
    queue: it is never read as "nobody". The issuer comes from the verified token and travels
    with the user to a parked call, a delegation and the identity an approved call runs under.
    A binding names an issuer declared `delegation: user`, is matched byte for byte, names one
    human, and is made and removed on the record or not at all. Policy and the record keep the
    `sub`.
41. A proof is the human's own, from their own browser, at that provider, for that request
    (Phase 52). A sign-in completes only with the state PAMvMCP minted, once, inside its window,
    and the cookie set on the browser that started it; the code is exchanged with its PKCE
    verifier and the client, and the ID token is the issuer's, for the client, with the nonce of
    the request. A proven binding is never taken by another proof, and a proof is recorded or
    undone. Where an issuer requires proven approvers, nobody unproven decides its users' calls
    or is sent a link for them, administrators included, and a lookup that fails decides nothing
    and spends no link.
42. Both eras are held to the same rules (Phase 55). A request of MCP 2026-07-28 is
    authenticated on its own, as every request is, and is dispatched only when its `_meta` and
    every header that mirrors its body agree with the body. That includes the `Mcp-Param-*`
    headers of a tool the caller is shown, and only of such a tool, so a header never reveals a
    tool. The scopes, policy, the limits and the chain apply as in the earlier era. A call whose
    run cannot be named is not made.
43. A modern request's run is the credential's, never the client's choice (Phase 55). It is a
    MAC under the session key of the token, the delegation, or the static key and its declared
    client. A client can split its own runs by the name it declares, but never join another
    credential's run.
44. A page a browser loaded from elsewhere cannot drive either MCP door (Phase 55). An `Origin`
    header that is not listed is refused before authentication, in both eras, on `/mcp` and
    `/admin/mcp`.
45. An authorization code goes only to the server that issued it (Phase 56, RFC 9207). A login's
    or a sign-in's callback compares the response's issuer, exactly, with the server it was
    started with before anything else in the response is read, and refuses a missing one where
    that server promised one. A refused response's `error` is neither shown nor acted on.
46. A client is presented only to its own server (Phase 56). A client kept from an earlier start
    is used only at the issuer and token endpoint it was registered with. A client of PAMvMCP's
    metadata document carries no secret: its assertion is signed for one server, for one minute,
    once. The key that signs is under custody, and only an administrator rotates it.
47. A run a human stopped runs nothing more (Phase 57). Its calls are refused before anything
    is stored or decided, a state that cannot be read refuses too, and what it was owed is not
    collected. A stop the trail cannot record is taken back.
48. An identity provider's word is taken only from that provider, once (Phase 57). A Security
    Event Token acts only when it is signed by the issuer's own keys, typed as one, for
    PAMvMCP's audience, recent, and not spent; and a SET is never taken for an access token. A
    revocation refuses the tokens from before it and never the ones after; a purged subject
    never comes back.
49. A plan never widens what policy allows (Phase 58). A step runs without a human only when
    policy, asked at that call, sends it to a human under the rule and approvers a human
    approved it under. It must be the same agent's call, in the same run, with the same tool and
    canonical arguments, inside the window, once. Every row of it names the step and the
    approver. A plan is refused whole at request when any step is.
50. An approval answers the question policy asks when the call runs, not only when it parked
    (Phase 58). Policy is evaluated again, of the agent as the registry now describes it, before
    an approved call or plan runs. A deny, or approvers the decider is not one of, wins over the
    approval, and nothing runs. So does a tool changed since the call was asked (Phase 61, G71):
    a parked call and a plan's step keep their tool's version, an upstream tool's pin, and a
    re-pin inherits no approval.
51. A proposal never widens the policy in force (Phase 59). The least policy PAMvMCP writes
    decides every call as the policy in force does, or refuses it; it is shown and rehearsed,
    never applied, and adopted only by a human editing the file.
52. A signal from use counts once, and never a baseline (Phase 59). An agent's first use of a
    tool on a target is recorded once, even when racing, and only past its learning period; a
    stretch of idleness is acted on once across replicas, and never against a human's enable.
53. A per-call credential is the call's alone, and no login outlives the record of it (Phase 60).
    A minted service-account token is recorded before it is presented, lives the API's
    shortest life and is stored nowhere; the minting token reaches no call. A per-call SQL
    Server login is recorded before it is created and its record is forgotten only once it is
    dropped, so a failed drop or a crash leaves a row a sweep drops it by.
54. A token is what it says it is, and an agent is who its issuer says (Phase 62). The front
    door takes an access token by its type and refuses everything else an issuer signs, and
    any token that requires an extension. An agents' issuer's token that names an actor is
    refused. An actor is bound by its own issuer and subject together, so the same name at two
    issuers is two agents, each revoked by its own issuer's signals. Earlier actors are
    recorded whole or the token is refused, and nothing is decided on them. A SPIFFE bundle's
    keys verify JWT-SVIDs of that trust domain and nothing else, and only its JWT-SVID
    authorities do.
55. A fetch PAMvMCP was told to make does not reach inside (Phase 63). A URL named by an
    upstream or by its authorization server is resolved, refused when any address it resolves
    to is not public and nobody vouched for it (the list, the target's own host, the target's
    own private network), and connected to by the address that was checked. Nothing is sent
    for a refused fetch. A consent is asked over https. A scope that grows is on the record
    as growing. A client that can sign holds no secret.
56. What policy reads across calls is never guessed, and never widens (Phase 64). A rule that
    reads the record denies the call when the record cannot be read; a budget that cannot be
    counted, and a run whose taint cannot be read or written, refuse the call. An earlier call
    may refuse or park a call and never allow one; a monitor rule lets through only what the
    rules after it do; a budget is counted and bounded in one step on every replica; a run is
    tainted before the untrusted tool runs, once, and its privileged calls then wait for a
    human whatever rule allowed them.
57. A credential bound to a key is worth nothing without the key (Phase 65). An agent
    registered to prove possession, and any token its issuer bound to a key, is accepted only
    as DPoP with one proof, signed by that key, made for this method, this URL and this
    credential, within a minute, and never seen before on any replica. The URL is one PAMvMCP
    knows, never the request's own word for it off a loopback host (gap G78). A bound credential as
    a bearer is refused with a proof or without. A proof that cannot be checked for replay is
    not accepted. What is refused is told nothing and recorded under the agent.
58. A task is a parked call and nothing more (Phase 66). It is given only to a request that
    declared the extension; its id is the call's resume token, useless to another subject; its
    result is the call's own outcome, delivered once; cancelling it is withdrawing the call.
    The decision never travels through it: PAMvMCP asks nothing of the requester's client
    about an approval. An elicitation is sent only in a mode the client declared, only for a
    missing login of the session's own user, and only to PAMvMCP's own console, in a URL
    that names no user and carries no state.
59. A question put to an authenticator can only add an approval a human could have given in
    the console (Phase 67). It goes only to a human a decision link would go to, by the subject
    that human proved at the issuer, never by anything the session carried. Only the
    provider's ID token for that request, naming that subject, decides; it decides through
    `Broker.Decide`, with every gate asked again, at most once. A refusal, a lapse or a
    failure ends the question and decides nothing; a call that left the queue takes its
    questions with it. An approver's authenticator holds one question at a time. No question
    stands that the trail does not record.
60. The external decision point can only refuse (Phase 68). It is asked after the engine and
    never about a call the engine denies; its permit leaves the engine's verdict as it was, an
    approval still to be had included; its denial denies; and anything that is not a `200`
    carrying a boolean decision for that request refuses the call. There is no setting that
    lets a call through unasked. What it said, and the question's id, are on the call's chain
    rows before anything runs; what it says for an administrator never reaches the agent.

## 7. Testing

- `vault`: round trip, AAD binding, tamper and version rejection, distinct tokens, bad master keys. ✅
- `config`: defaults, required variables, strict booleans, TLS all-or-nothing, MCP-off needs no policy. ✅
- `auth`: the matrix, agent not provisionable as a human, resolver over bootstrap + user tokens. ✅
- `api`: integration over the real handlers — 401/403/409/400 paths, vaulted credential never serialized or audited, owner/agent existence checks, RBAC per role, audit actors, cascade delete, bearer header for humans. ✅
- `agentid`, `policy` (omission bypass, presence, caller attributes, MayEverAllow, 16 load rejections, `caller.user`), `auditchain` (edit, truncation, stranger key), `mcp` (dispatch, batch, negotiation, session eviction/expiry), `broker` (ordering, fail-closed chain, schema, capability backstop, caps), and the `/mcp` integration test in `api`. ✅
- `cmdguard` (parse, nil guard, empty file fatal); `sshexec` under `-race -count=10` (exec, exit status, wrong secret refused, output cap, host-key pin right/wrong, garbage key, cancelled context); `api.TestSSHExecJIT` end to end through `/mcp`. ✅
- `broker.TestApprovalFlow` (gates, four-eyes incl. admin owner, poll, single spend, foreign agent, deny, withdraw, revalidate, sweep, chain actions) and `api.TestHumanInTheLoop` through both transports. ✅
- `mcp.TestClient` (plaintext refused, bad scheme, initialize/list/call, upstream isError, SSE form, bad bearer 401, close); `broker.TestRawSchemaValidation`; `api.TestUpstreamGateway` end to end (kinds, one credential, 502 before credential, pin + skip, listing narrowed, bearer seen upstream, schema before policy, deny, rug pull refused/hidden/audited, re-pin). ✅
- `web.TestHandlerNonce` (placeholder rewritten, nonce in header = nonce in body, fresh per request, `default-src 'none'`), `web.TestConsoleScriptParses` (node), `api.TestConsoleServedOnAdminOnly`. ✅
- `storetest` (10 cases at Phase 7; one more per store-touching phase since) via `memstore.TestContract` always and `pgstore.TestContract` when
  `PAM_TEST_DATABASE_URL` is set (CI's Postgres service; locally a throwaway PostgreSQL 18). ✅
- `ratelimit`, `alert` (delivery, non-blocking on a dead endpoint), `ocsf` (classification), `api.TestVolumeControlsAndAlerts`, `api.TestChainVerificationEndpoints`; `storetest` gains the budget count case. ✅
- Phase 18: `api.TestCallerStringsBounded`, `TestBatchInitializeOnLiveSessionRefused`, `TestOwnerStoredCanonically`, `TestApprovalRowsNameTheAgent`; `broker.TestToolNameShapeRefused`, `TestPendingRowFailsClosed`, the tuple-`items` case in `TestRawSchemaValidation`; `mcp.TestClientBounded`, `TestContainsMethod`; `main.TestHTTPServerTimeouts`. ✅
- Phase 19: `storetest` gains `agentRegistry` (context round trip, owner transfer, atomic retirement with the grant count, sentinel hash, terminal and name-reserving, clone isolation); `api.TestPolicyReadsAgentContext` (`caller.environment` and `caller.agent_kind` over `/mcp`, absent when unset, a `PATCH` live on the next call), `TestAgentContextValidated` (400s, 403s, no audit row for a refused create), `TestRetireAgentAcrossReplicas` (retired on B: opaque 401 and dead session on A, grants gone, queue empty, parked call withdrawn before the host ran it, 409 on a second retire / enable / edit, name taken, `agent.retired` row), `TestOwnerTransferMovesFourEyes`. ✅
- Phase 20: `api.TestPolicySimulation` (recorded allow and deny rows replayed; evaluate writes no chain row and changes no counted call, `refused` before policy, 404/400 paths; a tightened candidate reports exactly the newly denied calls and a loosened one the newly allowed denial; `since`, `limit`; a bad candidate is 400 with the loader's message and the live engine still answers; an auditor may, an agent key is 401); `broker.TestParseFieldsRoundTrip`, `TestParseFieldsMalformed`, `TestValidToolName`; `main.TestCheckPolicy`. ✅
- Phase 21: `redact` (every built-in on a positive and a negative sample, exact longest-first and counted once, JSON validity across escapes and numbers, an extra-pattern file, zero patterns refused, `Watch` reload and keep-previous); `broker.TestOpenedSecretsScrubbedAndForgotten` (opened values scrubbed, forgotten before `ProcessCall` returns, counted in the outcome, the cache, the chain and the hook); `api.TestResultRedaction` end to end (the host prints its own password and the agent gets the token once, an upstream private key comes back scrubbed twice, a benign result is untouched with `redactions:0`, trail and alert under the agent, no secret anywhere). ✅
- Phase 22: `api.TestKillSwitchAcrossReplicas` (two servers over one store: engage on A, a call on B denied with the reason and chained, resume and withdraw refused without spending the token, decision 409, initialize and tools/list still answering, the state visible from B; release on B, A executes within a second and the parked call is still pending; kill one agent on A: 401 on B, parked call withdrawn and collected as `failed: killed` after re-enable, the other agent untouched, 409 on a retired agent; auditor 403, reason required, double engage/release 409; the trail names the human and the alerts fire), `broker.TestKillSwitchGate` (denied before policy with the reason, chained; bare reason; released executes; chain down → `failed … verdict not recorded`), storetest `settings`. ✅
- Phase 23: `storetest` gains `grantLifecycle` (fields round trip, `Live`, clone isolation, `TouchGrant`, a sweep that deletes and returns exactly the expired rows and nothing on a second pass, release by pair); `api.TestJustInTimeAccess` (no grant → invisible and refused; `request_access` parks; the owner is 403 and the group approver 200; collected `granted_by: bob` with a ~30-minute expiry; the target lists and `uptime` runs on the in-process sshd; the row carries issuer, justification and last use; release → invisible, refused, nothing to release twice; a rule issues `policy:jit-stg` and a repeat returns `existing: true`; over the rule's bound is `denied`, over the cap or without a justification `failed` before policy; an expired grant lists nothing before the sweep, the sweep removes it and audits `grant.expired` under `system`; a REST grant with `expires_in_minutes` carries the expiry and `admin`, out-of-range is 400). ✅
- Phase 24: `risk` (level boundaries 9/10/29/30, weights and signal order over a fake counter, a count error returned, not zeroed); `storetest` gains `auditCount`; `api.TestRiskSignalsAndSuspension` (clean = `low`; five denials = `elevated` at 10; three blocked commands = 28 and the agent still runs; the sixth denial = 30 suspends it: 401 at once, `agent.suspended` under `system` with `score:30 level:high parked:1`, alert; the other agent `low` and alive; after `enable` the withdrawn parked call collects `failed: suspended: risk`; an agent key is 401 on the endpoints, an auditor reads the list highest first, an unknown id is 404), `TestRiskThresholdOff` (40 points reported, nothing enforced). ✅
- Phase 25: `review` (every rule on its own row over a fake source, listing order and ids, evidence in days, the strict idle boundary, a source error is an error); `storetest` gains `reviews` (absent until written, replaced by a second decision, kinds kept apart, hidden after the period, ordered); `api.TestAccessReviews` (idle agent and unused grant from touched timestamps, a standing grant and an unreachable target from the inventory, certify hides and records with the note bound, revoke deletes the grant then retires the agent through the registry's path with the key 401 and both trail rows, an offboarded owner's agent is an orphan until re-owned, the two non-actions 409, unknown kind and id 404, auditor reads but cannot decide, agent key 401); `api.TestAccessReviewPeriods`.
- Phase 26: `jwtid` (RS256, ES256 and EdDSA against a live JWKS; every refusal wraps `ErrInvalid`: audience, array audience, expired, not yet valid, issued in the future, no expiry, no subject, `alg: none`, unknown issuer, unknown kid, not a JWS, tampered payload, tampered signature; a token inside the skew accepted; refresh on an unknown kid rate-limited, a rotated key picked up after the window and the retired one refused, an unreachable JWKS refused; `jwks_file`; the loader's ten refusals; a nil verifier refuses; `Watch` swaps a good file and reports a bad one); `storetest` gains `agentBinding` (sentinel, round trip, one live binding per pair, a key agent untouched, disabled reported, retirement releases the pair); `api.TestWorkloadIdentity` (binding needs a configured issuer and both halves; no key returned; a second binding 409; rotate 409; the token authenticates and its call is attributed; the key agent is denied by `caller.identity_kind: jwt`; a session is bound to the row; eight opaque 401s; a disabled binding; the trail names the binding; `evaluate` says `jwt`; the rotated issuer key refused before the window; binding refused without an issuers file).
- Phase 29: `main.TestRewrap` (five tokens under A open only under B, a second run keeps all, a stray token aborts with nothing changed, the start-up check refuses and counts), `api.TestSignerRotation` (head before/after, the chain row, the endorsed lineage, verify `ok` across the hand-over, replica B signs with the new key, approver 403), `api.TestBootstrapKeyIsBootstrapOnly` (first admin minted, refused six seconds later, one trail row per minute, `always` keeps working), `auditchain.TestSignerHandover`; `storetest` gains `rewrap` (every kind visited with its ids, replacement, no-op, rollback on error).
- Phase 30: `api.TestAdminMCP` (two parked calls under two approver groups; an agent key and a wrong token 401; an approver's `tools/list` shows its tools and not `list_agents`, which is refused and recorded; each approver's assistant sees exactly its own parked call; no method or tool decides and the parked call is unchanged; one human's session 404 for another; an auditor's runs, one run, an unknown run, the trail, the verification recorded as `audit.verify`, risk for all and for one, reviews, grants for a target, an unknown target, an undeclared argument, the kill switch; executed rows name the human and the client; the chain holds only the agent's two rows; the per-human rate refuses the 31st call, records once, leaves another human alone; `DELETE` by a stranger 404, by the owner 204), `TestAdminMCPOffByDefault` (404; `Options.AdminMCP` without the front door refused by `New`), `TestAdminMCPNotOnAgentListener` (split listener: 404 on the agent side; the bootstrap administrator sees all eleven tools and `list_agents` answers on the administration side). ✅
- Phase 31: `api.TestDelegateMintsANarrowedBearer` (seven refusals before minting and two policy denials; a `pamd_` + hex bearer returned intact; the listing without the bearer; the child's `tools/list` is the subset narrowed by policy; its session refuses the child's own key; targets are the grant intersection, `stg` unreachable through the delegation and reachable with the child's own key; `delegate` and `request_access` outside the subset denied; `caller.delegator` admits the delegated call and not the child's own; chain rows under the child on behalf of the root owner with `actor_chain:`, the chain verifies; `delegation.issued` and the child's trail rows), `TestDelegationFourEyes` (root owner and child owner 403, a third approver executes, every row of the call carries the chain), `TestStoppingTheParentStopsTheChild` (two replicas: disable pauses, kill on A is 401 on B, withdraws the child's parked call and revokes for good, `delegations:1` on `agent.killed`; retire; the child's own key untouched), `TestDelegationExpiryAndRevoke` (expired refused before the sweep, the sweep audits two; revoke by an approver: 401 for it and the nested one, the parked call withdrawn, auditor 403, 404, 409), `TestNestedDelegation` (wider and cyclic refused, three hops allowed, `delegate` not handed on at the limit, a fourth hop denied, a middle grant removed hides the target), `TestDelegationWhatIf` (evaluate by delegation, outside the subset, 400/404; a candidate changes the replayed delegated row), live `TestDelegationAcrossReplicasPostgres`; `agentid.TestDelegationVerifier` (every rule, owner transfer followed, owners deduplicated), `TestWithDelegations`, `TestDelegationTokenShape` (2000 tokens untouched by the built-in redactor); `policy.TestDelegatedCaller`; `config.TestDelegationMaxMin`; `ocsf.TestDelegationActivities`; storetest `delegations`. ✅
- Phase 32: `api.TestSessionRecording` (an `ssh_exec` and an approved-then-collected call retained, `verified`, equal to what the agent got; the host-printed vaulted password retained redacted and absent from every stored field and from the opened envelope; another run's id, an unknown call, an agent key and a wrong key refused; every served read recorded; the auditor's assistant reads the same through `pam___get_result`; a row read as moved to another run and a row carrying another call's envelope are 409 and recorded `served:false`; the sweep removes all three, reads then 404, one `run.results_expired count:3` row), `TestSessionRecordingOffAndUnrecorded` (nothing written with retention off and the 404 says so; a store refusing the row leaves the call `executed` and writes and alerts `run.result_unrecorded`), `TestSessionRecordingPostgres` (live: no plaintext in `call_results`, a row moved to another run by SQL 409 there and 404 at home, another call's envelope 409, the sweep); `broker.TestOnExecutedSeesWhatTheAgentSees` (redacted and capped bytes equal to the agent's result and to the chain row's digest and size; denied, failed and `Sensitive` never reach the hook), `TestOnExecutedAtDecision`; storetest `callResults` and the fourth kind in `rewrap`; `main.TestRewrap` (six tokens); `config.TestResultRetention`; `ocsf` reads `run.result_read` as *Read*. ✅
- Phase 37: `api.TestKubernetesDiscovery` (against `k8stest` paging two to a page: the four classes and their counts, the unlabelled pod and the SPIFFE binding left out, the bearer and the selector on every request, an auditor 403; registering the shadow agent re-reads its namespace, records `via:discovery` with the workload, and the workload initializes and calls a tool with a token for its own subject; six refusals create nothing; an explicit name over a bad label is `mismatch`; removed pods turn an agent stale; the namespace scope narrows listing and registration; the rotated token file is used; a refused token is a 502 naming the 401 and not the token), `TestKubernetesDiscoveryOffByDefault`; `k8s.TestListPodsPagingAndTokenRotation`, `TestClientBounds` (no redirect followed, the other origin untouched; a body over the bound; a hung server; an untrusted certificate), `TestConfigValidation` (URL shapes, CA, token files, in-cluster from env and mount, IPv6), `TestServiceAccountSubject`; `config.TestK8sDiscovery`; `main.TestK8sDiscoveryStartup` (an untrusted issuer, a missing token file and in-cluster outside a pod stop the start). A probe that skips the live re-read before binding fails `TestKubernetesDiscovery`.
- Phase 43: `auditchain.TestVerifyLineage` (a three-key lineage; eight broken ones refused), `TestSignEvidence` (body-bound, key-bound, domain-separated from heads both ways); `evidence.TestVerifyPack` (through a rotation inside the period, anchored by key, kid or archived head; refused unanchored or with an unknown key; accepted unanchored only on request, with a warning), `TestVerifyPackTampered` (a detail, a trail row and the posture changed after signing; a re-spelled value; a pack another key produced, with or without a head; a row left out, arguments altered or dropped, a broken `verified`, a period that does not hold its rows, a head behind them, a broken hand-over, a truncated lineage, a hand-over row renamed: each fails the check named; missing arguments are warnings; non-packs are errors; a pretty-printed pack verifies), `TestVerifyArchivedHead` (agrees with its row; a rewritten row fails; a broken head fails), `TestVerifyPrevious` (adjacent packs link; a row removed at the boundary, an overlapping earlier period and an altered previous pack fail; non-adjacent periods pass); `api.TestEvidenceExport` (a period of three calls, a denial, a time-bound grant, a suspension, a retirement, a certification and a signer rotation: every chain row since `from`, the actions as written, the two argument sets, the trail rows, the two-key lineage, the posture and `GET /api/posture` agreeing; no secret in the file; `audit.export` with the digest of the header; two packs meeting at a mark partition the rows and link; the earlier one anchored by the head archived at set-up; an auditor exports, an agent key is 401, five bad periods 400, an empty period verifies); `cmd.TestVerifyExport` (anchored by key, by `GET /api/audit/head`'s body and by a bare head; unanchored fails; `-allow-unanchored` warns; `-previous`; an altered file fails the signature; three error paths); `ocsf` (`audit.export` is Read). A probe that drops the period's denial from the export fails `TestEvidenceExport` on the chain link.
- Phase 42: `mssqlexec.TestPrecheck` (nineteen escape hatches, empty and control-character statements refused; ordinary ones pass), `TestParsePlan` (one statement, a utf-16 declaration, two, an IF counted once; seven documents that are not plans refused), `TestCheckPlan` (types per mode, StmtCond, none, two), `TestValidators`, `TestQuery` (against `mssqltest`: decimal, uniqueidentifier, bytes and NULLs as an agent reads them; one connection over TLS as the vaulted login with the database, the application name and the read-only intent, the seven batches in order with `EXECUTE AS USER … WITH NO REVERT` first and the rollback last; read_write as the login, committed, `UPDATE 1`; nine refusals after the plan, none run and no transaction begun; an unknown reader stops at setup, a missing one before dialling; a run-time error not committed; an escape hatch never connects), `TestQueryBounds` (rows and bytes; read_write read to its end and committed), `TestQueryTransport` (no encryption offered → no login; another CA and the system roots → no login; `require` trusts it; strict is TDS 8.0 and verifies; a wrong password names neither; a backslash login never dials; a hung statement ends at the deadline with an attention); `config.TestMSSQLTLS`; `api.TestMSSQLDBQuery` (eight bad targets, nine bad credentials, the 1433 default, the rotation 409; `list_targets` and `list_credentials`; a read as the reader with read-only intent, `pamvmcp:bot:` and the rollback; an echoed password redacted; the deny list and three escape hatches never connect; two statements and a read_only write refused after the plan; a write parks and runs once, committed, as the login; a stale password is `db auth failed` naming neither; two `command.blocked` rows, the CA and the reader in the trail, the password in no trail or chain row); live `mssqlexec.TestMSSQLLiveQuery` and `api.TestMSSQLLiveDBQuery` (`PAM_TEST_MSSQL_URL`; written, run by the `mssql` CI job and on the Mac mini). Probes that drop the `EXECUTE AS` or skip `CheckPlan` fail `TestQuery` and `TestMSSQLDBQuery`.
- Phase 41: `winrmexec.TestExec` (against `winrmtest`: three Receives reassembled, stderr and exit code 3, the seven requests in order on one shell as the vaulted user with the SOAP content type, an XML-special command line arriving exactly, no shell left; an NTSTATUS exit code kept; a timed-out Receive asked again), `TestExecWrongPassword` (401 on Create, no command, neither password in the error), `TestExecFailuresDeleteTheShell` (a hung Receive and a never-done command end at the deadline, a fault, a malformed, an entity-laden and an oversized answer are errors, never a crash or an expansion; the shell deleted after each), `TestExecOutputBound` (5 500 bytes kept to 1 024, truncated), `TestExecTransport` (eight bad endpoints, the `/wsman` default, the CA rule, a redirect not followed with the other origin untouched, an untrusted certificate refused, `HTTPS_PROXY` ignored); `cmdguard.TestWindowsEvasion` (sixteen evasions named, nine ordinary commands pass, quoted carets and `-ExecutionPolicy` included), `TestBlockedFold`; `api.TestWinRMExec` (six bad targets, five bad credentials and a namespaced grant refused, the rotation 409; `list_targets` shows the endpoint; a command with the vaulted password, a non-zero exit, an unknown command, a quoted caret, an echoed password redacted, no shell left; nine commands, six built-in evasions and three deny-list matches in other cases, refused with nothing sent to the host; a parked command runs once after the approver; a password the host no longer takes is a 401 that names neither password and runs nothing; a hung host ends at a one-second timeout with the shell deleted; an ssh target refused; nine `command.blocked` rows, six `builtin:`, the CA in the trail, the password in no trail or chain row); `config.TestWinRMTimeout`. A probe that skips the built-in refusals fails `TestWinRMExec`.
- Phase 40: `k8s.TestToolValidators` (selector grammar: nine accepted, fifteen refused; names, containers, the two tables without secrets or subresources, URL and CA rules), `TestToolOperations` (against `k8stest`: an object trimmed of managedFields and the last-applied copy, a selected page, a paged one with `more`, a log tail, a restart's annotations and generation; the five requests exactly: method, path, query, bearer, the PATCH's content type and body), `TestToolRefusals` (fourteen bad kinds, names, windows and selectors send nothing; a configmap over the bound is `ErrTooLarge`, a log is cut at it; a rotated token is a 401 `StatusError` without the token); `api.TestKubernetesTools` (six bad targets, three bad credentials, five bad grants and a namespace grant on an ssh target refused; `list_targets` shows the namespaces and hides the ungranted cluster; pods, a selection, a trimmed deployment, a configmap; an answer over the bound; nineteen shapes (secrets, `pods/exec`, `pods/log` as a kind, names and namespaces bent into paths, set-based selectors, unknown arguments) refused before policy with nothing sent; four calls outside the grant's namespaces are `k8s.blocked` with nothing sent; logs tailed, a sidecar, cut at 8 192 bytes, a token-printing line redacted; seven bad log windows; a restart parks, runs once after the approver, the PATCH and the pod-template annotations name the call and the agent; two tokens need a `username`, an unknown one is refused, a token the cluster does not honour is a 401 naming no token; an ssh target and the ungranted cluster reach nothing; `request_access` needs a namespace on k8s, refuses one elsewhere, grants exactly it, refuses widening; no request touched secrets, exec, attach, port-forward, proxy or a namespace outside the grants, only GET and PATCH; five `k8s.blocked` rows and the risk signal, the CA and the namespaces trailed, the token in no trail or chain row), `TestKubernetesToolsDelegated` (a delegated sub-agent sees and reaches only the namespace both grants name); storetest `k8sTarget` (the CA and a grant's namespaces round-trip, copies cannot edit the row, the sweep returns them); `config.TestK8sToolBounds`; `risk`, `ocsf`. A probe that skips the namespace check fails both api tests.
- Phase 39: `siem.TestExportShipsTheTrailAsOCSF` (oldest first in batches of three, the batch header, NDJSON, a denial as a Detection Finding, the cursor and the status at the head), `TestFailureThenRecovery` (three refusals: the cursor stays, two failure rows a minute apart, an alert, the backoff doubling within its jitter, one recovery row, every row behind the cursor delivered), `TestRestartResumesFromTheCursor` (a clean stop hands over at once with no repeat and no gap; a crashed leader's lease is taken only after it lapses), `TestTwoExportersOneLeader` (two exporters for real on one store: never two batches in flight, the cursor strictly forward, every row delivered, the survivor reaching the head, no failure row for a stop), `TestTokenRotatesAndNeverLeaks` (the file re-read per batch; the token in no log line, trail row or status; malformed files refused without their content), `TestRedirectRefusedAndBodySigned`, `TestCorruptCursorRefuses`, `TestLagAlert`, `TestSyslogOverTLS` (an in-process TLS receiver parses every frame: PRI 86/84, the UTC timestamp, the clipped host, MSGID, escaped structured data, BOM, the uid), `TestSyslogReconnects`, `TestSyslogFields`; `api.TestSIEMStatus` (off, before and after the export, auditor reads, 401s), `TestSIEMExportsBrokerRows` (real calls' rows in uid order with their classes), `TestSIEMHungSinkDoesNotSlowCalls` (five calls in their usual milliseconds with the collector hung), live `TestSIEMExportPostgres` (two pools as two replicas; one batch in flight, the cursor forward, every row, the survivor, the status from the database); pgstore live `TestAuditStreamInFlight` (an uncommitted id holds the reader back until it commits; a rolled-back id is passed once the row above is older than the settle window); `config.TestSIEMConfig`; storetest `auditStream`. A probe that moves the cursor past a refused batch fails three of them. ✅
- Phase 38: `api.TestApprovalLinks` (the card names bob and dave only, not the owner named by the rule, an auditor in the group or another group's approver; one `approval.links_issued`; GET as HTML and JSON decides nothing; a forged MAC, another call's path, a token never minted, no token and a signed expired row are one 404, recorded once; a denial without a reason 400 and the kill switch 409 leave the link usable; bob's POST runs the command once on `sshtest`, the agent collects it, trail and chain name bob and the reason; both links dead afterwards, none left in the store), `TestApprovalLinkDenyAndRevokedApprovers` (a JSON denial reaches the agent with its reason; a deleted approver 403, one moved out of the group 403 `not-an-approver`, the call still parked; the reinstated human's spent link 404), `TestApprovalLinkAcrossReplicas` (four simultaneous clicks on two replicas, five calls: one decision each), `TestApprovalLinksOff`, live `TestApprovalLinksAcrossReplicasPostgres`; `alert.TestRenderJSONUnchanged` (the four-field payload byte for byte), `TestRenderSlack` (block order, no `mrkdwn`, escaped fallback, one button per approver), `TestRenderTeams` (envelope, escaped markdown, `Action.OpenUrl`s), `TestParseFormatAndClip`, `TestWebhookSlackSigned`; `config.TestApprovalLinksConfig`; storetest `approvalLinks`. A probe that skips the spend fails `TestApprovalLinkDenyAndRevokedApprovers`.
- Phase 36: `api.TestRotateSSHPassword` (host and vault move together, the old password stops logging in, only the password command ran, the agent's next `ssh_exec` works, a second rotation; nothing in responses, trail, chain or logs), `TestRotateSSHFailures` (refused change `unchanged`, unusable change `rolled_back` over the held session, stuck change `unknown`), `TestRotateVaultFailureRollsBack` (a failing and a conflicting vault swap put the host back), `TestRotateRefusals` (kinds 409, approver/auditor 403, agent key 401, a held rotation makes the second 409, a foreign live lease 409, a lapsed one taken over and freed), `TestRotationReview`, `TestRotationPasswordShape`, live `TestRotationPostgres` (SCRAM on record, `db_query` after, `CONNECTION LIMIT 1` put back); `review.TestRotationRule`; `config.TestRotationSettings`; `ocsf`; storetest `credentialRotation`. A probe that skips the fresh-login proof fails `TestRotateSSHFailures` and `TestRotationPostgres`.
- Phase 35: `dbexec.TestEphemeralNames` (role names from call ids and random otherwise, the application name keeps the id within 63 bytes, template shapes and the `pg_` refusal, passwords and the SCRAM verifier's form and salt, bad names refused before connecting), `dbexec.TestQueryJITEphemeral` (live: a LOGIN INHERIT member of the template only, connection limit 1, VALID UNTIL inside the window, a SCRAM verifier and not the password in `pg_authid`; template-bounded reads; the wrong password refused; `pg_stat_activity` names agent and call during a sleep; the drop ends a lingering session, hands a created table to the template and leaves no role, which cannot log in again; an unknown template, a template without ADMIN and a wrong administrative password each leave no role), `api.TestEphemeralCredential` (the create rules, the template listed and audited and never the secret, the agent sees the template, picks by it, cannot pick the administrative login; connection-free refusals mint nothing), `api.TestDBQueryEphemeral` (live through `/mcp`: read, refused read, SQL error, write and slow read each run as `pam_<call id>` with `pamvmcp:bot:<call id>` and are gone after; the created table belongs to the template; the administrative login switched off mid-statement → `db.role_drop_failed` under `system` + alert, the call executed, the leftover's VALID UNTIL inside the window; neither password in a response, the trail, the chain, an alert or the API), `broker.TestCallIDOf`, storetest `credentialTemplate`. ✅
- Phase 69 (the review of Phases 62–68, gaps G75–G78):
  - `api.TestAnOutageIsNotTheAgentsRisk` (G75), the forged-failure part of
    `TestMissingLoginIsElicited` (G76), `netguard.TestIPv6RangesThatAreNobodysInternet` (G77),
    `api.TestAProofIsHeldToTheServersOwnAddress` and `config.TestMCPURL` (G78). Each fails on
    the code before its fix.
- Phase 68:
  - `authzen.TestEvaluate`, `TestWithoutMetadata`, `TestAnswersThatAreNoDecision`,
    `TestMetadataRefusals`, `TestDecisionPointURL`, over `authzentest`.
  - `config.TestAuthZENConfig`.
  - `api.TestTheDecisionPointIsAskedToo` (the question's shape; a denial refuses what policy
    allows; it is not asked about what policy denies; a what-if asks nobody),
    `TestTheDecisionPointAndApprovals` (a permit leaves the approval; asked again at the
    approval; a plan and its steps), `TestNoAnswerRefuses`, `TestArgumentsToTheDecisionPoint`.
  - Fifty-eight mutation probes, each failing a named test.
  - Not covered by a test: the lines of main that build the client from the configuration.
- Phase 67:
  - `ciba.TestBackchannelRoundTrip`, `TestHintForms`, `TestAskRefusals`,
    `TestDiscoveryRefusals`, `TestBackchannelIDTokenRefusals`, `TestBackchannelDeclaration`,
    `TestBindingMessage`, over `jwtidtest`'s provider (`Backchannel`, `Answer`, `AnswerAs`,
    `Decline`, `Lapse`, `SlowDown`, `RefuseNextQuestion`).
  - `storetest.testBackchannel` (a claim won by one of twenty, the lease, one question per
    approver under a race, a take won by one of twenty).
  - `api.TestApprovalOnThePhone` (only the proven, never the owner or the session's user;
    polled by the interval; the answer runs the call under the approver's name),
    `TestAPhoneAnswerThatIsNotTheirs`, `TestAPhoneQuestionEndsWithoutDeciding`,
    `TestAPhoneAnswerOutOfTime`, `TestOneQuestionAtATime`, `TestTheStopHoldsThePhone`,
    `TestAQuestionTheTrailCannotRecord`, `TestAnIssuerThatNoLongerOffersIt`,
    `TestPhoneAcrossReplicas`, `TestWhoIsNeverAsked`.
  - Seventy-four mutation probes, each failing a named test. One more was equivalent (the
    row's take before `Decide`, behind `Decide`'s own claim) and was dropped.
  - Not covered by a test: main's two-second ticker.
- Phase 66:
  - `mcp.TestTasksExtensionOnTheWire`, `TestElicitsURL`.
  - `api.TestParkedCallAsATask` (parks, polls, is decided and completes; the result once; a
    client without the extension gets `pending_approval` and `-32021`; a task id is useless to
    another subject; a denial, a cancellation, the kill switch), `TestTasksAndTheEarlierEra`
    (no task methods in a session; a plan as a task), `TestMissingLoginIsElicited`.
  - Twenty-eight mutation probes, each failing a named test; four more were equivalent, each
    behind a second guard, and were dropped.
- Phase 65:
  - `dpop.TestVerify` (twenty-five ways a proof is off); `jwtid.TestThumbprintAndPublicJWK`,
    `TestTokenConfirmation`.
  - `api.TestKeyAgentBoundToAProofKey` (the copied key alone, as a bearer, with another key's
    proof, a forged one, one for another method, path, server or credential, a stale one, the
    same one twice: each the opaque 401; both protocol eras; binding and unbinding),
    `TestTokenBoundToAKey` (`cnf.jkt`, a strict agent, a certificate-bound token),
    `TestProofTravelsWithTheCall` (a named resource, a parked call judged as proven, a
    delegated bearer, the what-if and the rehearsal).
  - storetest `proofs` (fifty presentations of one proof, one accepted). Forty-seven mutation
    probes, each failing a named test.
- Phase 64:
  - `policy.TestSeparationOfDuties`, `TestMonitorRules`, `TestBudgetAndTaintOnTheDecision`,
    `TestAcrossCallsRefusedAtLoad`.
  - `broker.TestAcrossCallsFailClosed` (the record, the budget, the taint and the run's state
    each unreadable; a broker given no state), `TestAcrossCallsInTheLoop`.
  - `api.TestSeparationOfDutiesAcrossCalls` (refused for the person who created and allowed
    for another; a refused creation counts for nothing; a rule about the run; the approval
    asked again of the same record; the rehearsal as of each row; the what-if),
    `TestMonitorRuleRecordsAndLetsThrough`, `TestRuleBudgets`, `TestBudgetUnderARace`,
    `TestTaintedRunNeedsAHuman` (both protocol eras).
  - `activity.TestProposeCarriesPolicyAcrossCalls`; storetest `across` (a hundred racing uses
    of ten). Forty-seven mutation probes, each failing a named test.
- Phase 63:
  - `netguard.TestClass`, `TestCheck` (what each kind of target may be told to reach),
    `TestNormalizeHost`, `TestNothingIsSentWhenRefused` (a live server sees no connection),
    `TestTheConnectionIsPinned` (a name that answers differently later is asked once).
  - `oauthcc.TestNamedEndpointsAreGuarded` (exchange, refresh, revocation; the operator's
    token URL is not), `TestTokenAsAKeyedClient`; `oauthlogin.TestConsentGoesToHTTPSOnly`;
    `config.TestOAuthPrivateHosts`.
  - `api.TestServerNamedFetchesStayOutside` (a hostile upstream in a simulated network:
    thirteen ways to point inward, each a 502 that says why, with nothing dialed; a listed
    host reached by its checked address), `TestOAuthClientWithAKeyHoldsNoSecret`,
    `TestScopeStepUp` (the growth rows). storetest `credentialOAuth`. Forty-two mutation
    probes, each failing a named test.
- Phase 62:
  - `jwtid.TestOnlyAccessTokensAreBearers`, `TestCritIsRefused`, `TestActorsReadWhole` (two
    vendors' token shapes, the depth and size bounds, `may_act` unread), `TestSPIFFEBundle`
    (the X.509 authority and the plain signing key of the same bundle verify nothing; no `iss`
    off the front door), `TestSPIFFEBundleRefresh`, `TestSPIFFEInTheIssuersFile`;
    `TestUserDelegation` now refuses `act` under an agents' issuer.
  - `agentid.TestDelegationChainKeepsItsActors`.
  - `api.TestOnlyAnAccessTokenOpensTheFrontDoor` (both eras), `TestAgentBoundByItsActorIssuer`,
    `TestEarlierActorsOnEveryRow` (chain, trail, a parked call's decision, a delegated child;
    a name that tries to forge a field), `TestJWTSVIDFromABundle`,
    `TestSignalAboutAnAgentAtItsActorIssuer`.
  - storetest `agentBinding` (the triple) and `actors`. Forty-one mutation probes, each failing
    a named test.
- Phase 61: `api.TestPlanSurvivesWaitingInAModernRun` (G69), `TestMSSQLLoginHalfMadeIsRecorded`
  (G70), `TestApprovalHeldToItsTool` (G71), `TestMSSQLLoginTheSweepCannotDropIsSaid` (G72),
  `TestIncidentApprovalBoundToItsArguments` (G73), each failing on the code before;
  `TestIncidentDelayedRugPull`, `TestIncidentPoisonedResult`; storetest `parkedCalls` and `plans`.
- Phase 60:
  - `api.TestKubernetesTokenPerCall` (the minting token only mints and reads nothing; a token
    per call, ten minutes, recorded with its call, scrubbed from a log that echoes it, refused
    after its life) and `TestKubernetesTokenUnrecordedNotUsed`.
  - `TestMSSQLLoginPerCall` (created in the template and nothing else, used, dropped, cannot
    log in after) and `TestMSSQLLoginDropRetried` (a failed drop swept; a crashed call's login
    left alone, then swept once by two racing replicas).
  - `mssqlexec.TestMSSQLLiveEphemeral` (CI `broker-mssql` job, a real SQL Server); storetest
    `pendingDrops`.

  Fourteen mutation probes.
- Phase 59:
  - `api.TestActivityMap`: each call once, by target, tool, rule and outcome, as the chain
    holds them; privilege by reach; unused tools; `pam___activity`; bad periods.
  - `TestLeastPolicy`: rehearsed on its own record, nothing changes; never-done calls refused;
    the recorded change still needs sre-oncall; nothing applied.
  - `TestUsageFindings`, `TestFirstUse` (once, scored, not within the learning period),
    `TestIdleAgents` (once across four sweepers reading together; disable; a human's enable
    stands; a new stretch).
  - `TestUpstreamGateway` (`credentials:`).
  - `activity.TestBuild`, `activity.TestPropose`; `broker.TestSummaryArgs`;
    `siem.TestLeaseReleasedAfterARenewalCutShort`; storetest `activity` and `usage`;
    `repodocs.TestDetectionRules`.

  Seventeen mutation probes.
- Phase 58: `api.TestPlanApprovedOnce` (shown whole, approved once, four steps run once each and are named on every row; a spent step, a changed argument, another run and another agent wait; the host ran exactly the four), `TestPlanRefusedAtRequest`, `TestPlanFourEyes`, `TestPlanForAUser` (the person it is for and the owner may not approve; the card; the identity kind asked again), `TestApprovalAsksPolicyAgain` (a freeze, other approvers, quarantine, a plan with a step now denied, a step whose rule names other approvers), `TestPlanEnds`; `policy.TestCallerPurpose`; storetest `plans`. Twenty-one mutation probes.
- Phase 57: `api.TestRunStop` (who may stop and how; the stopped run's call denied and chained `stopped`; its withdrawn and its decided calls collect nothing, tokens unspent; the delegated bearer revoked; the other run goes on; listed, recorded, no risk), `TestModernRunStop`, `TestRunStopFailsClosed` (an unreadable state refuses; an unrecordable stop is taken back), `TestRunStopStillParked`, `TestSharedSignals` (seven kinds of refused SET change nothing; a SET as an access token; a revocation stops dana's runs on two copilots and her parked call, not erin's or the partner's dana, and a later token works; a replay recorded once; disabled, enabled, purged; a disabled workload suspends its agent); `jwtid.TestSET` (subject formats, shapes, the event's time, the issuer's audience); storetest `runStop`, `signals`. Twenty-three mutation probes.
- Phase 56: `api.TestLoginByMetadataDocument` (the public document and key set, no private part; the client is the document's URL, no registration, no secret in the vault; the exchange, a refresh and the revocation each signed for the server), `TestClientKeyRotation` (an approver cannot; the new key signs the next refresh, the old stays published, a second rotation drops it), `TestLoginFallsBackToRegistration` (`dcr` as a web application; `registration` both ways; a server that takes documents only from public clients), `TestLoginMixUpRefused` (another issuer, a trailing slash, none where promised: nothing connected, no code redeemed; a mixed-up refusal not shown; the right one connects; an unpromised wrong one refused), `TestIssAccepted` (the four rows and no normalization), `TestSignInMixUpRefused`, `TestAClientIsNeverPresentedToAnotherServer` (two issuers sharing a token endpoint), `TestScopeStepUp`, `TestScopeChallengeOnAnHTTPTarget`; `clientkey.TestKeyAndAssertion`; `mcp.TestInsufficientScope`; storetest `oauthClient`. Twenty-five mutation probes.
- Phase 55: `api.TestModernFrontDoor` (a client that never initializes discovers, lists, calls, has a call parked, decided, collected, and another withdrawn, all one run under its key and client; another client is another run; the legacy session beside it, and a legacy request with an earlier revision in `_meta`, are the session's; `GET /api/runs` says each era; an idle run ends), `TestModernRefusals` (eleven refusals with their status and code, the version refusal's `supported`, a modern header on a body without `_meta`, nothing chained, 401 first; `Origin` allowed, default port, `null`, other scheme, and a legacy `initialize` from elsewhere at both doors; a notification is 202), `TestModernRunPerToken` (three calls on one token, two clients, one run; another token another; no `jti` keyed by digest; another replica names it alike), `TestModernRunPerDelegation`, `TestModernGateway` (an upstream of only 2026-07-28 and one of only 2025-11-25 fronted to clients of both eras; `Mcp-Param-Region` required and checked at the door, mirrored on; each upstream in its own era; drift refused), `TestModernScopes`, `TestModernAdminSurface`, `TestModernEdges` (`initialize` with a modern `_meta` is legacy; the modern header on `initialize`; a numeric `jti`); `mcp.TestClientEras` (four upstream kinds, one probe per endpoint, headers and `_meta` in form), `TestClientEraChanges`, `TestClientErasPerEndpoint`, `TestClientModernRefusals` (modern errors are not an era; a `-32022` naming an earlier revision, an empty 400 and a 405 are; `input_required` and an unknown kind fail), `TestClientPages`, `TestClientDropsBadAnnotations` (six broken annotations), `TestModernWire`; storetest `modernRun` (idle from the last touch, late touches, races, the sweep). Thirty-eight mutation probes.
- Phase 53: `api.TestALoginOnlyItsHumanCompletes` (a shared consent completed in another browser, or one holding another login's cookie, connects nothing and is spent; the cookie's attributes; an administrator's start on a per-user target 409 and `user` retired; a statement is not a proof; erin cannot start for dana's account, nor the bootstrap key, nor dana on a shared target; dana's consent in erin's browser connects nothing, in her own it does and her agent rides it; `/api/me` lists it; erin, the bootstrap key and erin stated to be dana's account cannot end it; dana ends it, revoked at the server, `via:me`; a proof that lapses before the consent returns connects nothing), `TestPerUserLogin` and `TestALoginIsOnePersons` rewritten over human starts; storetest `oauthLogin` round-trips `browser_hash`. Eight mutation probes (the browser unchecked, the proof unchecked, an administrator's per-user start, a statement enough to start, the issuer and subject named ignored, a login ended by another, no cookie set, a statement making a login one's own) each fail at least one.
- Phase 52: storetest `subjectProof` (created, upgraded, again and replaced, each undone exactly; another's proof refused and unchanged; a statement over a proof refused; another issuer's subject another's; a missing user; a deleted user's proofs gone; `ProvenAt` per human and issuer, never for a statement) and `signInState` (spent once, never at its expiry, the sweep, the cascade); `signin.TestSignInRoundTrip` (a confidential and a public client), `TestIDTokenRefusals` (twelve claims and keys, and a trusted provider's token for another trusted provider), `TestDiscoveryRefusals` (six documents), `TestExchangeRefusals` (a wrong verifier, a spent code, a wrong secret, another redirect; no error carries a secret), `TestSignInDeclaration`; `broker.TestApproversMustBeProven`; `api.TestAProofIsTheHumansOwn` (dana proves in her own browser and is refused her own call, her link included; the link in erin's browser or a bare one binds nothing; a replacement on record; a proof not taken by a later one; a proof renewed), `TestWhatAProofIsNot` (four forged states, seven spent sign-ins that bind nothing, the bootstrap key, an issuer without sign-in, another provider's document, no public address), `TestOnlyTheProvenDecide` (no link and 403 for the unproven, the bootstrap key and a statement included; bob proven decides; dana proven refused her own), `TestAProofTheTrailCannotRecord` (created, upgraded and replaced, each undone), `TestALinkOutlivesAnUnreadableProof`; `main.TestSignInNeedsAPublicAddress`. Fifteen mutation probes (six on the ID token's claims; the browser check, the undo, the bootstrap refusal, the cookie's attributes, links and decisions for the unproven, the link spent before the proof is read, a proof over another's, the requirement for every issuer) each fail at least one.
- Phase 50: storetest `userSubject` (five subject shapes bound and resolved; one human per pair whoever asks; the same subject at another issuer is another's; eight near-misses of the pair resolve nobody; removed only as its own user's; a deleted user's bindings gone and a recreated username inheriting none; the issuer round-trips on a parked call and a delegation, and a row without one has none). `agentid.TestDelegationChainKeepsOneIssuer` (a link under another issuer or under none does not continue a chain; a chain that predates the issuer resolves; `Subject()` unchanged). `broker.TestExcluded`, `TestFourEyesByWhoTheUserIs` (unbound decides; a binding made after the park refuses, in any case of the name; another issuer and a row with no issuer resolve nobody and the store is not asked; a store that cannot answer refuses three approvers, lists no queue and claims nothing; afterwards four-eyes holds; the chain's refusal rows by reason), `TestParkedIdentityKeepsTheIssuer`. `alert.TestCardNamesWhoTheUserIs` (both renderings, read as a human reads them). `api.TestThePersonBehindASessionByWhoTheyAre` (the whole flow over a real token issuer: before and after a binding, the card's links, the queue, the link's page, the refusal, the record keeping the `sub`, policy unchanged, a binding made meanwhile against a link already issued, an unbinding, a delegated child's call, a deleted human), `TestWhatABindingMayBe` (fifteen bindings and nine unbindings refused), `TestBindingIsRecordedOrItIsNot` (trail down), `TestNobodyIsWavedThroughUnresolved` (lookup down: 503, 500, no links, still parked). Sixteen mutation probes each fail at least one.
- Phase 49: `api.TestRefreshLeaseOutlastsARefresh` (the lease exceeds request plus swap for six timeouts; fails against the fixed 45 s from the default up), `TestSlowTokenEndpoint` (a delayed token endpoint, six calls over two replicas, none failing and no token request refused), `TestSweepLeavesALoginBeingCompleted` (a state spent a second before the expiry survives three sweeps inside the grace, is connected and stays; an abandoned login goes past it), `TestTheHumanBehindASession` (the decision link's page and JSON name the user), `TestLoginStartSaysWhyWithoutAFrontDoor`.
- Phase 48: `oauthlogin.TestDiscover` (three challenge spellings and an MCP or a GET probe; the path-inserted and root well-known forms; eight refusals: a document for another origin, a sibling or a longer path, no server, several without a choice, a server not listed, a non-http scheme, not JSON; another issuer's metadata; no PKCE; plaintext without leave and five malformed target URLs), `TestRegisterAndTokens` (basic, post and public registrations, none without an endpoint; the authorization request's parameters; an exchange refused for another verifier, a spent code, another resource and a wrong secret, with no secret in any error; refresh rotation, a spent token ending the consent, a server that does not rotate, revocation twice); `api.TestOAuthLogin` (seven refused starts; discovery from the upstream's 401, registration, the URL; a pending credential that pins nothing; a restart replacing it; eight callbacks at once over two replicas completing once and leaving the connection whole; a forged and a missing state; the upstream seeing the consenting account's token and an echo redacted; a refresh on the upstream's 401 with the rotated token stored; each replica minting from what the other left; twelve calls at once with every token expired, all executed, one live refresh token and no refused token request; the record holding no token, secret or code; the consent revoked at the server; deletion revoking it there; reconnecting; a target's deletion revoking), `TestOAuthLoginFailures` (no public address; a refused consent; no refresh token; another login's code; expiry and the sweep; three discovery refusals; a public client supplied by hand), `TestOAuthLoginFailsClosed`, `TestOAuthLoginOnAnHTTPTarget`, `TestPerUserLogin` (each call on the connection of the human it is made for, a delegate's too; no fallback for a user without one or for nobody; each session shown its own login; one user's deletion ending one user's); storetest `oauthLogin`; `ocsf`; `config.TestApprovalLinksConfig` (the public address with links off). Probes, each failing the named tests: a refresh with no lease and no fresh read (a concurrent call fails); any login serving any user; the access token not marked opened; deletion without revocation; an unrecorded connection kept; the rotated token not stored; a document not held to its resource; an agent shown every login; the state not spent (a duplicate callback reaches the exchange).
- Phase 47: `jwtid.TestUserDelegation` (ten accepted shapes: `client_id`, `azp`, both agreeing, an actor over a client, a chain of actors, a null `act`, the client's own token with no user, an e-mail, a quoted provider-prefixed subject, 255 bytes; eight refused: no client, an empty one, `client_id` and `azp` disagreeing, an `act` with no actor or not an object, a client that is not a string, 256 bytes, a control character; the same claims under an ordinary issuer change nothing, odd shapes included), `TestDelegationInTheIssuersFile`; `agentid.TestSubjectCarriesTheUser` (two people behind one agent are two subjects, no user's name spells another subject or a delegation's), `TestDelegationChainKeepsOneUser`; `policy.TestCallerUser`; storetest `sessionUser` (five awkward users through every read path of a parked call and a delegation, the per-subject count, the sweeps); `api.TestAgentBoundByClient` (eight refused registrations, a second agent on one client 409, the row's `client:`; twelve bearers: a human's token through `client_id`, `azp` and an actor, the client's own, a workload's 200; a client nobody is bound to, a subject that spells the client or a workload, no client, an unbound actor, a workload token claiming the client 401), `TestTheHumanBehindASession` (a named user allowed, another parked, the agent alone denied; every chain row of a session and every trail row under the agent, a tool's own included, carries its user and the agent's own session none; the run shows it; another person's token gets 404 on the session and collects and withdraws nothing with the resume token; the card and the queue name the user and the only decision link is the third human's; the owner and the user are 403, the third human approves, every row of the call including both refusals carries the user, the approver's row too; the delegated child is allowed as the user's, its row carries user and chain, the listing shows `session_user`, the child's own key and a child of the agent alone are denied; an evaluation as three users and with a delegation; a replay under a policy that stops naming the user changes exactly her call and her delegate's), `TestAnAgentCannotDeclareAUser` (a client name spelling `user:"alice"` is a quoted client and no user, in the row, the run and the trail). Probes, each failing the named tests: matching a user issuer's token by subject; the subject without the user; four-eyes without the user; rows without it (chain, then trail); a delegation forgetting it; a replay ignoring it; a decision link for the user; a chain link under another user; `client_id` over the actor.
- Phase 46: `api.TestDisableTarget` (two replicas: the routes' refusals; after a stop on A, on B the target is in no listing, `ssh_exec` and `list_credentials` answer the reason an ungranted agent's call gets, `request_access` the reason an unknown target gets, `release_access` its no-grant refusal, the host runs nothing more and the other target works; the stopped calls' rows are `requested`, `stopped` with the target and the reason, the ungranted agent's `requested`, `failed`; three `stopped` trail rows and no `failed` one under the agent; its risk score does not move while the prober's does; a call parked before the stop is approved, does not run, the approver reads why in the answer and on the row, the agent collects the ungranted refusal, rows `pending`, `approval.granted`, `requested`, `stopped`, `resumed`; credentials and grants still listed; `targets_disabled` 1 then 0; after the release the listing, the same credential and the ungranted refusal are as before; one `target.disabled` and one `target.enabled` row under the human and one alert each), `TestDisabledUpstreamTarget` (the upstream's tools leave `tools/list` on the replica that did not take the stop, a call to one is `stopped` and the upstream is not called, delegating one is refused as for a delegator without the target and `stopped`, no delegation minted, the pin still there, and after the release the tools are listed and called with no re-pin), `TestEveryTargetToolHonoursTheStop` (one target per kind, nothing behind any: enabled, each of the eight calls fails for want of a credential as the agent's own `failed`; disabled, each is refused as ungranted and `stopped` with its target named; `list_credentials` and `list_targets` likewise), `TestTargetStopFailsClosed` (a trail that refuses the two rows: the disable is 503 and the target is not disabled; the enable is 503 and the stop is whole, `at`, `by` and `reason`), `TestTargetStopRace` and, in CI on `pgx`, `TestTargetStopAcrossReplicasPostgres` (eight disables at once over two replicas: one 200 and seven 409, one row whose reason is the one on the target, the next call on each replica `stopped` for it; eight enables: one; two alerts in all); `broker.TestStoppedIsNotTheAgentsFailure`; storetest `targetDisabled`; `pgstore.TestMigrationFiles` (`0029` on record as unused). Probes, each failing the named tests: `grantedTarget` ignoring the stop; the stop returned as a plain refusal (rows read `failed`); the stop checked before the grants (the ungranted probe reads `stopped`); the listing keeping the tools; no undo when the trail is down; `request_access` not checking (a grant is issued); the approver told the agent's reason.
- Phase 45: `api.TestCollectFromAStandardClient` (with `initialize`, `tools/list` and `tools/call` alone: the instructions and the pending outcome's `next` name the tools; an agent no rule matches is listed both, with their schema; a poll is `pending_approval`, not an error, token unspent; another agent's collection is a `failed` result that echoes no token; after the approval the outcome and its result are collected once, from a session opened since, and a second collection is refused; the call's chain rows are `pending`, `approval.granted`, `requested`, `executed`, `resumed` and the last carries `resume_jti:`; no chain or trail row holds the token or the tool's name; one `resumed` trail row; the parked call's arguments are in the argument store and the token's are not), `TestWithdrawFromAStandardClient` (a stranger cannot, the queue keeps the call; the owner's withdrawal is the call's `failed` outcome without `isError`, the approval is then 404, nothing ran, the cancellation is collected once; rows `pending`, `withdrawn`, `resumed`), `TestParkedToolsRefuseBadArguments` (no argument, the method's `token`, an extra argument, a non-string, an empty string and omitted arguments, for both tools: a `failed` result naming the tool, no token echoed, no chain or trail row, the call still parked), `TestParkedToolsUnderTheKillSwitch` (both answer `failed` with the reason, nothing chained or trailed; after the release the call is in the queue, the token polls, and the approved outcome is collected), `TestParkedToolsNeedNoRule` (at a rate limit of one a second call is refused and three polls and the collection are not; `policy/evaluate` 400 and a candidate policy naming one refused by `policy/simulate`), `TestDelegatedAgentCollects` (delegating one is refused; a child handed `ssh_exec` alone is listed both, its delegator cannot collect its call, it can, and the `resumed` row carries the chain), `TestOAuthProtectedResource` (both are 403 under `pam:inventory` and answered under `pam:tools`); `policy.TestReservedTools` and two rows of `TestLoadRejects`; `broker.TestRegistryRefusesReservedNames`. Probes: with the dispatcher's branch removed every one of the `api` tests above fails (an implicit deny, a rate refusal, `tool not delegated`); recording the collection's arguments fails `TestCollectFromAStandardClient` on the trail; the method's `isError` on a withdrawal fails `TestWithdrawFromAStandardClient`.
- CI (the repository's root workflow since PAMv2; the gates run module-wide in its `test` job): `broker-test` (race + coverage), `broker-pgstore`, `broker-mssql`, `broker-image` (docker build + `-version` smoke),
  `broker-manifests` (kustomize + kubeconform, compose config).

- Phase 27: `oauthcc` (Basic auth and form fields over an `httptest` endpoint, cache until expiry minus the skew, another key mints its own, `Forget`/`ForgetAll`, a short-lived token never cached, the five-minute default, a quoted `expires_in`, a wrong secret's 401 with the secret absent from the error, an echoing error body scrubbed, a non-bearer type refused, a redirect not followed, plaintext and bad schemes refused, invalid JSON and a missing token refused); `storetest` gains `credentialOAuth`; `api.TestSecretlessUpstream` (validation of `client_id` and `token_url`; a wrong secret makes pinning 502 with no MCP request made; the listing shows the registration and never the secret; pin + call cost one mint and the call reuses it; every Authorization the upstream saw is a minted bearer; the result carries neither secret nor token; a revocation is replaced once with `upstream.token_refreshed`; a one-second token re-minted after expiry; a deleted and recreated credential mints again; a second replica mints its own; a wrong secret at run time is `failed: upstream token could not be minted … HTTP 401` with no MCP request and `upstream.token_failed` under the agent; no secret or token in the trail or the chain). ✅
- Phase 34: `sshexec.TestCAPublicKey` (the three key types and their lines; a password, a public key, garbage, an encrypted key and RSA 1024 refused, no key material in the errors), `TestExecCert` (a host trusting only the authority runs the command; the certificate it saw: principal, key id, serial, window within TTL + skew, no extensions, no options; a fresh key and serial per call; a wiped certificate cannot authenticate; another principal, an expired certificate, another authority and `source-address 10.0.0.0/8` refused by the host for the stated reason, loopback admitted and the option present), `TestRSAAndECDSAAuthorities`; `config.TestSSHCertKnobs`; storetest `credentialSSHCA`; `api.TestSSHCertificates` (create returns and lists the public line, refusals before sealing, not on a postgres target; executed on a host with no password; the host's certificate names the call and matches `ssh.cert_issued`; another principal and authority refused by the host; a mismatched row never reaches it; no authority key in any response, trail row, chain row or result), `TestSSHCertificatesRefusedByHost` (expired, outside `source-address`; inside works), `TestSSHCertificateNotPresentedUnaudited` (a trail that refuses the issuance row: no certificate presented). ✅
- Phase 28: `api.TestOAuthProtectedResource` (metadata at both paths, 404 without a resource, the challenge on every 401, resource audience required, inventory vs tools scopes with nothing chained and one throttled row, a mixed batch refused, ignore issuers and static keys untouched), `jwtid.TestResourceAudienceAndScopes`, `jwtid.TestIssuersFileScopesFlag`, `config.TestOAuthResource`.
- Phase 33: `httpexec` (`TestParseAllow`: good entries and eighteen bad ones, the entry cap; `TestSplitPathRefusesEscapes`: thirty-three escape shapes refused, spaces, UTF-8 and a trailing slash kept; `TestMatchAndPrepare`: the joined URL, `*`/`**`/root, misses as `ErrNotAllowed`, escapes, smuggled delimiters and non-canonical spellings (an encoded `42`, lower-case hex, a raw comma, unsorted keys, a raw space) as `ErrShape` with the canonical form named, a body on GET, a CR/LF content type, the JSON default; `TestValidateBase`; `TestDoBoundedNoRedirectNoProxy`: a 302 returned with its `Location` and the other origin and a configured `HTTPS_PROXY` untouched, JSON with big numbers, `set-cookie` dropped, a cut inside a UTF-8 character, a binary body withheld, an untrusted certificate refused); `storetest` gains `httpTarget` (the list round-trips in order on every read path, returned copies cannot edit the row, other kinds have none); `api.TestHTTPCall` (seven bad creates, the credential kinds and the one-credential rule; `list_targets` shows the list and hides the ungranted target; an allowed GET seen by the TLS stub with the vaulted bearer on the joined path; an encoded path and an unsorted query refused naming the canonical form; four allow-list misses and ten escape-shaped paths reach nothing, the misses are four `http.blocked` rows and in the agent's risk; a cross-origin redirect returned and not followed; 10 000 bytes cut at 4 096; an echoed bearer redacted; a POST parks and reaches the API only after the approver; a GET body refused; the ungranted target unreachable; the credential in no result, trail or chain row); `api.TestHTTPCallOAuthClient` (minted tokens only, a revoked one replaced once and audited, the client secret never at the API); `config.TestHTTPCallBounds`.

## 8. Change log

| Date | Change |
| --- | --- |
| 2026-12-06 | **PAMv2, Phase 1 — the binary is `pam-broker`.** `cmd/pamvmcp` moves to `cmd/pam-broker`; `-version` and fatal errors print `pam-broker`. The image is `ghcr.io/morandeirachema/pamv2-broker` (entrypoint `/pam-broker`, bases pinned by digest, distroless debian13) and the Kubernetes objects live in `pamv2-broker` as `pam-broker`. No package, schema, wire format or setting changed: every `pamvmcp` string written into data or onto the wire stays, and so does the image's `/etc/pamvmcp`. |
| 2026-12-05 | **One name is one actor (G80).** `api.addAgent` refuses a name in `reservedNames` and a name `GetUserByName` finds; `createUser` refuses a name `GetAgentKeyByName` finds (a retired agent's included); `reservedNames` gains `anonymous`, the actor of an unidentified caller's rows. No schema or store change: the check is the API's, against the rows that exist. |
| 2026-12-05 | **The bootstrap key is held and compared as a digest (G79).** `auth.Resolver` kept `PAM_API_KEY` and compared a presented key to it byte for byte, which returns at once on a different length. It now keeps the key's SHA-256 and compares digests, as the server's resolver does. No setting, schema, wire format or audit action changed. |
| 2026-12-04 | **PAMv2, Phase 0 — this tree joins PAMv2.** No package, schema, wire format, setting or audit action changed. PAMvMCP is now the `agentbroker/` tree of PAMv2: its packages are `github.com/morandeirachema/pamv2/agentbroker/internal/…` in one module with the server, `go.mod` is at the repository root (§1), the image builds with the repository root as context, and its CI jobs are `broker-test`, `broker-pgstore`, `broker-mssql`, `broker-image` and `broker-manifests` in the root workflow. `internal/repodocs` finds this tree's documents under `agentbroker/`. |
| 2026-12-01 | **Phase 69 (v0.1.70).** The review of Phases 62–68, gaps G75–G78, one commit each. `broker.unjudged` records a call nobody could judge as stopped (§2.42, §2.46); `broker.NeedsLogin`/`LoginNeeded` replace the reading of a reason's text (§2.44); `netguard.Class` classes five IPv6 ranges as reserved (§2.41); `doorURL` is `PAM_OAUTH_RESOURCE`, `PAM_MCP_URL` or a loopback request's own address, and one new variable, `PAM_MCP_URL` (§2.43, invariant 57). No migration (`0053` unused), no route, no action. |
| 2026-12-01 | **Phase 68 (v0.1.69).** An external decision point (§2.46, §5 `policy.pdp_denied`/`policy.pdp_unreachable`, `pdp:` and `pdp_request:` on chain rows, §6 invariant 60, five `PAM_AUTHZEN_*` variables). New `internal/authzen` (`Client.Evaluate`, `ValidURL`, metadata), `broker/external.go` (`WithDecisionPoint`, `external`, `question`, `ErrDecisionPoint`, `refusalOf`), `policy.Decision.External`, `refusedNow` returns the second answer. No migration. |
| 2026-12-01 | **Phase 67 (v0.1.68).** Approvals on the approver's phone (§2.45, §5 `approval.backchannel_asked`/`_ended`/`_refused`, `via:backchannel`, §6 invariant 59). New `internal/ciba` (`Discover`, `Ask`, `Poll`, `Hint`, `BindingMessage`, `Refused`); `jwtid.Backchannel`, `VerifyBackchannelIDToken`, `BackchannelIssuers`; `api/backchannel.go` (`queueQuestions`, `TickBackchannel`, `backchannelStep`, `mayBeAsked`, `ask`, `answered`), `eligibleNow` shared with the links; `store.BackchannelStore`, migration `0051_backchannel`; `PendingApproval.Asked`. |
| 2026-12-01 | **Phase 66 (v0.1.67).** Parked calls as tasks, a missing login as a URL (§2.44, §5 `oauth.login_elicited`, §6 invariant 58). `mcp/tasks.go` (`ExtensionTasks`, `ResultTask`, `ResultInputRequired`, `DeclaresExtension`, `ElicitsURL`, `MissingExtension`), `mirroredName` for the task methods; `api/tasks.go` (`taskMethods`, `asTask`, `taskID`, `parseTaskID`), `api/elicit.go` (`elicitMethods`, `consoleURL`, `loginTargetOf`); `modernDispatcher` takes what the request declared; `broker.ReasonWithdrawn`. No migration. |
| 2026-12-01 | **Phase 65 (v0.1.66).** Credentials that are not bearers (§2.43, §5 `auth.dpop_refused`, `proof:dpop`, `dpop:` on `agent.create`/`agent.updated`, §6 invariant 57). New package `dpop` (`Verify`, `Proof`, `Hash`, `Window`, `Skew`) and `dpoptest`; `jwtid/jwk.go` (`PublicJWK`, `Thumbprint`, `ValidThumbprint`, `CheckSignature`, `confirmation`), `Claims.JKT`; `agentid.Identity.ProofRequired`/`ProofJKT`/`Proven`; `api/dpop.go` (`credentialOf`, `doorURL`, `proven`, `proofRefused`, `agentDPoP`, `setAgentDPoP`, `SweepProofs`); `policy.Caller.Proven`; `store.AgentKey.DPoPRequired`/`DPoPJKT`, `ParkedCall.Proven`, `ProofStore` (migration `0049_dpop`). |
| 2026-12-01 | **Phase 64 (v0.1.65).** Policy across calls (§2.42, §5 `policy.monitor_matched`, `policy.budget_exhausted`, `run.tainted`, §6 invariant 56). `policy`: `After`, `Budget`, `Taint`, `Monitored`, `Facts`, `Engine.Decide`, `Taint()`, `UntrustedOutput`, `Privileged`, `Caller.RunTainted`, `Decision.Monitored`/`Budget`/`BudgetTool`/`Tainted`. `broker`: `AcrossStore`, `WithAcross`, `WithOnPolicyEvent`, `PolicyEvent`, `DecideAt`, `decide`, `happened`, `spendBudget`, `taint`, `ErrPolicyState`. `api/across.go` (`onPolicyEvent`, `SweepAcross`); `verdict.Monitored`/`Tainted`/`Budget`. `store.AcrossStore`, `ChainQuery`, `RunTaint` (migration `0048_across_calls`). `activity.ProposedRule.After`/`Monitor`/`Budget`, `Proposal.Taint`. |
| 2026-12-01 | **Phase 63 (v0.1.64).** Fetches that cannot be turned inward (§2.41, §4 `PAM_OAUTH_PRIVATE_HOSTS`, §5 `scope_had:`/`scope_added:` and `auth:`/`issuer:`, §6 invariant 55). New package `netguard` (`Class`, `Guard`, `Check`, `Transport`, `WithHome`, `NormalizeHost`, `Refused`); `oauthcc.Config.Guard`, `NewNamedHTTPClient`, `Minter.named`, `TokenAs`; `oauthlogin.Finder.guard`, `consentURL`, the early endpoint check; `api.Options.NetGuard`, `scopesBeyond`, `loginSecret.StepUpOf`/`Had`; `store.Credential.ClientAuth` (migration `0047_client_auth`); `config.OAuthPrivateHosts`. |
| 2026-12-01 | **Phase 62 (v0.1.63).** Tokens read exactly (§2.40, §2.2, §5 `actors:` and `actor_issuer:`, §6 invariant 54). `jwtid`: `types.go` (`mediaType`, `bearerType`, `present`, `Printable`), `actors.go` (`Actor`, `actorsOf`, `renderActors`, `MaxActors`, `MaxActorsBytes`, `ValidActorIssuer`), `spiffe.go` (`SPIFFE`, `refreshHint`, `validTrustDomain`, `trustDomainOf`, `spiffeIDIn`, `Verifier.SPIFFE`, `SPIFFEID`); `header.Crit`, `payload.Act`, `signedRaw(…, frontDoor)` (`signedTyped` gone), `Claims.ActorIssuer`/`Actors`, `Claims.Issuer` from the configuration, `parseJWKS(raw, bundle)`, `issuerState.maxAge`/`keyAge`. `agentid.Identity.Actors`, binding and signals by actor issuer, `ResolveDelegation`'s one-list check. `broker.userField` writes `actors:` (`MaxActorsRunes`). `store.AgentKey.ActorIssuer`, `ParkedCall.Actors`, `Delegation.Actors`, `GetAgentKeyByBinding(issuer, actorIssuer, subject)`, migration `0046_actors`. `api`: `agentBinding.ActorIssuer`, `agentsNamedAt`. Before it, gap G74 (§2.15): keys from a URL age out after five minutes. |
| 2026-12-01 | **Phase 61 (v0.1.62).** The seventh review, G69–G73 (§6 invariant 50 extended; §5 `.resumed` and `db.role_drop_failed`). `broker.VersionedTool`, `toolVersion`, `ReasonToolChanged`, `ParkedCall.ToolVersion`, `PlanStep.ToolVersion`, `StepMatch.ToolVersion` (migration `0045_tool_version`); `upstreamTool.ToolVersion`; `sealedOutcome.ArgsHash` and `Call.argsHash`; reserved tools name their run first; `dropMinted`, `pendingDropSay`. |
| 2026-12-01 | **Phase 60 (v0.1.61).** No standing credential for Kubernetes or SQL Server (§2.39, §5 `k8s.token_issued`, `db.login_dropped`, `db.role_drop_failed` for logins, §6 invariant 53). `k8s.Client.RequestToken`, `store.CredK8sTokenRequest`, `mintK8sToken`; `mssqlexec.Ephemeral` (`CreateLogin`, `DropLogin`, `Leg.Minted`), `runMSSQLEphemeral`, `SweepPendingDrops`; `k8stest` mints, `mssqltest` keeps logins; migration `0044_pending_drops`. |
| 2026-12-01 | **Phase 59 (v0.1.60).** What each agent uses (§2.38, §5 `agent.first_use`, `agent.idle`, `agent.disable reason:idle`, `upstream.call credentials:`, §6 invariants 51–52). New package `activity` (`Build`, `Propose`); `broker.SummaryArgs`, `WithOnUsed`; `api/activity.go` (`activityMap`, `activityView`, `reachOf`, `getLeastPolicy`, `onUsed`, `usageFindings`), `api/idle.go`; `rehearse` out of `simulatePolicy`; `review.KindRuleUnmatched`/`KindToolUnused`; risk weight `agent.first_use`; OCSF finding; migration `0043_activity`; `deploy/detections/`. Also, in v0.1.59's release: the SIEM exporter frees a lease its cancelled renewal wrote. |
| 2026-12-01 | **Phase 58 (v0.1.59).** Approve the plan, not each call (§2.37, §5 `broker.plan.ended` and `plan:`, §6 invariants 49–50). `broker/plan.go` (`processPlan`, `judgePlan`, `planGroups`, `spendPlanStep`, `refusedNow`, `EndPlanByToken`, `PlanOf`), `park.go` (`parkWith`, `PendingApproval.Plan`/`AgentPurpose`, `refusedNow` in `Decide`), `api/tool_plan.go`, `revalidateAgent` refreshes the registry context, `withPurposes`, `planCard`, the link page and the cards; `policy.Caller.Purpose`; `store/plan.go` (`StepMatch`), migration `0042_plans`. |
| 2026-11-30 | **Phase 57 (v0.1.58).** Ending a session from outside (§2.36, §6 invariants 47–48). `api/run_stop.go` (`stopRun`, `runStopped`, `revokeDelegationsMintedIn`, `stoppedRuns`); `broker.WithRunStop`, `RunStopReason`, the run check in `ProcessCall` and `Resume`; `runViews` lists stops. `api/signals.go` (`receiveSignal`, `actOnSignal`, `revokeDelegationsOfUser`, `SweepSpentSETs`, the five event types). `jwtid`: `Issuer.Signals`, `Verifier.Signals`, `VerifySET`, `SET`, `SETType`, `SETMaxAge`, `Claims.IssuedAt`, `signedTyped`, and `signed` refusing a SET. `agentid.JWTVerifier` checks `GetSubjectSignal`. `store`: `RunStopStore`, `SignalStore`, `SubjectSignal.Refuses`, migration `0041`; three actions; two routes; no env var. Also a test-only fix: `siem.TestTwoExportersOneLeader` counts batches at the exporters' sinks. |
| 2026-11-30 | **Phase 56 (v0.1.57).** An OAuth client by the rules of MCP 2026-07-28 (§2.35, §6 invariants 45–46). New package `clientkey`; `oauthcc.AuthPrivateKeyJWT`, `Client.Assert`/`Issuer`; `oauthlogin.Server.MetadataDocuments`/`IssParameter`/`SigningAlgs`/`TakesClientKey`, `Issuer` from the metadata, `application_type: web`; `signin.Provider.IssParameter`; `mcp.ScopeError`, `InsufficientScope`; `httpexec.Result.Challenges`; `api/client_key.go` (custody, cache, rotation, the two documents, `loginClient`), `issAccepted`, the client order and `keptClient` in `beginLogin`, the step-up, `api/scope_challenge.go`; `store.Credential.AuthIssuer`/`Registration`/`ScopeChallenge`, `OAuthLogin.IssRequired`, `SignInState.IssRequired`, `SetScopeChallenge`, migration `0040_oauth_client`; two actions; three routes; no env var. |
| 2026-11-30 | **Phase 55 (v0.1.56).** The front door speaks MCP 2026-07-28 (§2.9, §2.18, §3, §6 invariants 42–44). `mcp`: `Modern`, `IsModern`, `AllVersions`, 2025-11-25 in `Supported` and `Latest`; `modern.go` (`ParseModern`, `RequestMeta`, `IsBatch`, `CheckModern`, `UnsupportedVersion`, `IsModernCode`, the three codes, header encoding, `headerParams`, `ValidHeaderAnnotations`, `ParamHeaders`, `CheckParamHeaders`, `ModernResult`, `RequestMetaFor`); `origin.go` (`NormalizeOrigin`); `Sessions.RunName`/`RunKey`, `NewRunName`, `RunPrefix`, `IsModernRun`; `Request.IsNotification`; the client's eras (`Eras`, `ClientConfig.Eras`, `discover`, `fromEarlierEra`, `assumed`, `RPCError`, `HTTPError`, pages); `mcptest.OnlyModern`, `OnlyLegacy`, `Seen`. `jwtid.Claims.ID`, `agentid.Identity.Token`. `api/mcp_modern.go` (`originGuard`, `modernRequest`, `serveModern`, `cacheHints`, `mcpRun`, `modernRunOf`, `paramHeaderRefusal`, `SweepModernRuns`, `runViews`); `agentMethods`/`modernDispatcher`, `adminMethods`/`adminModernDispatcher`; `Options.AllowedOrigins`; `requiredScope` knows `server/discover`. `store.ModernRunStore`, migration `0039_modern_runs`. `config.MCPAllowedOrigins` (`PAM_MCP_ALLOWED_ORIGINS`). No action, no route. |
| 2026-11-30 | **Phase 54 (v0.1.55).** The review of Phases 52–53 (G64–G68). `cookieFor` (a cookie per start); `publicPath` (cookies under the public address's path); the console's `api()` and export fetch relative to the page; `jwtid.New` builds a web client only for an issuer it fetches from; `broker.ErrProofUnchecked`; `beginLogin` keeps a replaced login's client. No migration (`0038` unused), action, env var or route. |
| 2026-11-30 | **Phase 53 (v0.1.54).** A login only its human can complete (§2.32, §6 invariant 39). Migration `0037_login_browser` (`OAuthLogin.BrowserHash`). `api/oauth_login.go`: `loginInput`, `startLogin` (shared only; `user`/`issuer` retired), `startMyLogin`, `beginLogin`, the callback's browser and `stillProven` checks, `myLogins`, `deleteMyLogin`; `browserCookie` shared with Phase 52; `removeCredential` shared with `deleteCredential`; `errNoLogin` points at the human's own start; `/api/me` lists `logins`. Two routes. Console: option 6 sends the browser to the consent; menu 15 *Work with My Logins*. No action, no env var. |
| 2026-11-30 | **Phase 52 (v0.1.53).** A binding proven by signing in (§2.34, §6 invariant 41). `jwtid`: `Issuer.SignIn`, `SignIn`, `ApproversProven`, `SignInClient`, `webClient`, `WebURL`, `signed` (the signature half of `Verify`), `Verifier.SignIn`, `SignInIssuers`, `ApproversProven`, `VerifyIDToken`. New package `internal/signin` (`Provider`, `Discover`, `AuthorizationURL`, `Exchange`); `jwtidtest` is an OpenID provider as well (`OpenID`, `SignIn`, `Refuse`, `TamperIDToken`, `SignIDTokensWith`, `TamperDiscovery`). `store`: `UserSubject.ProvenAt`, `Made`, `Proof`, `ProveUserSubject`, `RestoreUserSubject`, `ProvenAt`, `SignInState`, `SignInStateStore`, migration `0036_signin`, two action constants. `broker`: `ApprovalStore.ProvenAt`, `WithProvenApprovers`, `Unproven`, `ErrApproverUnproven`. `api/signin.go` (two routes, the page, `SweepSignIns`), `subjectView`, `/api/me`'s `signin_issuers` and `subjects`, `mintLinks` and `linkDecide` ask `Unproven`, `decisionAnswer`'s `approver-unproven`. main: `signinNeedsPublicURL` at start and on reload, the sweep. Console: main menu 14 and *(proven)*/*(stated)*. No env var. |
| 2026-11-30 | **Phase 51 (v0.1.52).** The review of Phase 50 (G60–G63). Migration `0035_credential_user_issuer` (`Credential.ForUserIssuer`, the one-login index per issuer and subject, storetest `loginIssuer`); `jwtid.Verifier.UserIssuers`; `api`: `userRef`, `sessionUserOf` with the issuer, `soleUserIssuer`, `sameIssuer`, `isLoginOf`, `pickLogin`, `loginIssuer`, `loginFor(issuer, user)`, `issuer` on the start and the pin (§2.32); `linkDecide` resolves who the call was made for before the spend (§2.23, §2.33); the kill switch, a target's stop and a binding say when their undo fails; `policy.Caller.UserIssuer`, `caller.user_issuer`, `userIssuerOf` in the rehearsal and the replay (§2.31). Trail rows of a login gain `for_user_issuer:`. No action, no env var, no route. |
| 2026-11-28 | **Phase 50 (v0.1.51).** The person behind a session, by who they are (§2.33, §6 invariant 40). Migration `0034_user_subjects` (`0033` unused); `store.UserSubject`, `UserSubjectStore` (memstore/pgstore `user_subjects.go`, storetest `userSubject`); `ParkedCall.SessionUserIssuer`, `Delegation.SessionUserIssuer`. `agentid.Identity.UserIssuer`; `ResolveDelegation` holds a chain to one issuer. `jwtid.ValidUser`. `broker`: `ApprovalStore.UserBySubject`, `SessionAccount`, `Excluded`, `ErrFourEyesUnchecked`, `PendingApproval.UserAccount`. `api/user_subjects.go` (two routes, `userView`), `eligibleApprovers(users, p, account)`, `Server.sessionAccount`, `linkView.UserAccount`, `alert.Approval.ForUserAccount`. Actions `user.subject_bound`, `user.subject_unbound`; `user.delete` gains `subjects_unbound:`; refusal reason `four-eyes-unchecked`. Console: users screen options 5, 7, 8. No env var. |
| 2026-11-28 | **Phase 49 (v0.1.50).** The review of Phases 45–48 (G56–G59). `refreshLeaseFor`, `refreshWaitFor`, `tokenTimeout` and `broker.SettleTimeout`: the refresh lease and the wait derive from the token request's bound (§2.32). `loginCompletionBudget` and `loginSweepGrace`: the callback's named bound and the sweep's grace (§2.32). `linkView.User` (§2.31). `startLogin` answers for a front door that is off before it looks at the public address. `oauthtest.Server.SetTokenDelay`. No migration (`0033` stays unused), no action, no env var, no route. |
| 2026-11-28 | **Phase 48 (v0.1.49).** Upstreams that need a login (§2.32, §6 invariant 39). New package `internal/oauthlogin` (`Finder`, `Discover`, `Register`, `PreferredMethod`, `NewVerifier`, `Challenge`, `AuthorizationURL`, `Server`, `ErrSeveralServers`) and its double `oauthtest`; `oauthcc/login.go` (`Client`, `Exchange`, `Refresh`, `Revoke`, `Put`, `Cached`, `Tokens`, `ErrInvalidGrant`, `NewHTTPClient`; §2.16). `store`: `CredOAuthLogin`, `Credential.RevokeURL/Resource/ForUser/ConnectedAt` and `Connected()`, `Target.UserLogin`, `OAuthLogin`, `OAuthLoginStore`, six action constants, migration `0032_oauth_login` (§2.2, §5). `api/oauth_login.go`: `oauthLoginRoutes`, `startLogin`, `loginCallback`, `loginToken`, `waitLease`, `revokeLogin`, `revokeAtServer`, `SweepOAuthLogins`, the page; `injectedHeaderFor`, `upstreamClientFor`, `sessionUserOf`; `acquireSettingLease`; `createTarget`'s `user_login`; `createCredential`'s two refusals; revocation in `deleteCredential` and `deleteTarget`; `pinUpstream`'s `user`; `list_credentials` by user; `Options.OAuthStateKey`. `config`: `PAM_PUBLIC_URL` without links (§4). `mcptest.Server.Protect`. Console: `6=OAuth login` on menu 1, the login column on credentials. Two routes, six actions, no env var. |
| 2026-11-28 | **Phase 47 (v0.1.48).** The human behind a session (§2.31, §6 invariant 38). `jwtid`: `Issuer.Delegation`, `DelegationUser`, `MaxUserLen`, `UserDelegation` (issuer and verifier), `Claims.UserDelegation/Client/User`, `clientOf`, `validUser`. `agentid`: `Identity.User`, `Subject()` with the user, `JWTVerifier` binding by client, `ResolveDelegation`'s one-user check, `DelegatedIdentity` reading the row. `policy`: `Caller.User`, `caller.user`. `store`: `ParkedCall.SessionUser`, `Delegation.SessionUser`, migration `0031_session_user` (`for_user` on both tables; §2.2). `broker`: `userField`/`UserField`, `MaxUserRunes`, `Outcome.User`, `PendingApproval.User`, four-eyes over the session user, `execute`'s hook context carrying the caller. `api`: `withAgent`, `sessionUserField` in `audit`/`mustAudit`, `agentBinding.Client`, `delegate` and `delegator` carrying the user, `eligibleApprovers`, `alert.Approval.ForUser`, `evaluatePolicy`'s `user`, the replay's user, `getRun`'s `user`. Console: *For user* on menu 4 and on a run, Client on the create-agent screen. No route, no action, no env var. |
| 2026-11-28 | **Phase 46 (v0.1.47).** A stop for one target (§2.30, §6 invariant 37). Migration `0030_target_disabled`; `store.Target.DisabledAt/DisabledBy/DisabledReason` and `Disabled()`; `TargetStore.DisableTarget`, `EnableTarget` (§2.2); `store.ActionTargetDisabled`, `ActionTargetEnabled` (§5). `broker.Stopped`, `IsOperatorStop`, `RecordReason`; `Outcome.stopped`/`stopReason`; `ActionOf` names a target stop `stopped`; `finish` chains the record's reason (§5). `api/target_stop.go`: `targetStopRoutes`, `switchTarget`, `undoTargetSwitch`, `targetStopped`, `targetStopReason`, `disabledTargets`, `maxStopReasonRunes`; `grantedTarget`, `agentTargets`, `request_access`, `release_access` and `delegate` honour the stop; `listedTools` takes a context and returns an error; `callDetail` and `decisionAnswer` use the record's reason; the dispatcher skips the risk check for any operator stop (§3 step 4a). `evidence.Posture.TargetsDisabled`; `-verify-export` prints it. Console menu 1: State, option 9; menu 13: disabled. The `pgstore` CI job runs `TestTargetStopAcrossReplicasPostgres`. Two routes, two actions, no env var. |
| 2026-11-28 | **Phase 45 (v0.1.46).** Approvals from a standard MCP client (§2.29, §6 invariant 36). `policy/reserved.go` (`ToolCollectResult`, `ToolWithdrawCall`, `ReservedTool`) and the load refusal (§2.7); `broker.Registry.Register` skips a reserved name; `broker.Outcome.Next` (`next`). `api/tool_parked.go`: `listedTools`, `answerParked`, `parkedToken`, `parkedRefusal`, `collectParked`, `withdrawParked` (the last two now behind `broker/resume` and `broker/withdraw` as well), `pendingNext`; `toolResult` sets `next` on a pending outcome; the `initialize` instructions name the tools (§2.9, §3 step 3). `evaluatePolicy` answers 400 for a reserved tool and `delegate` refuses one. `repodocs` counts the two among the native tools. No migration (`0029` stays unused), no env var, no action, no route. |
| 2026-11-28 | **After v0.1.45 (released with v0.1.46).** `internal/repodocs`, a test-only package: `TestRootStatusLine` holds the `- **Status**` line of the root README's `## TL;DR` to `CHANGELOG.md` (the newest release), `ROADMAP.md` (phases shipped and planned), `internal/api/tools.go` (native tools registered) and `internal/store/store.go` (target kinds). No server code changed. |
| 2026-11-28 | **Phase 44 (v0.1.45).** The review of Phases 31–43 (G50–G55). `broker.Settled` and `settleTimeout`; `execute` records under it after the tool returns; `Decide`, `Withdraw`, `WithdrawWhere` (`settleWithdrawn`), `SweepExpiredParked`, `Resume` and `park` (`unpark`) settle after the claim or the spend; `api.uninterrupted` and `requestCeiling` on both handlers (§6 invariant 35). `maxSummaryPairs` bounds `argsSummary` (§5). `ProcessCall` order: size cap and argument store before the delegated subset and the schema (§2.8, §2.2). `storeOutcome` retries (`outcomeRetry`) and returns its error; `broker.ErrOutcomeUnstored`; `decisionAnswer` answers 503 with `outcome:unstored` on the row (§2.4, §5). `scopeRefusal` records the refused request's method (§5). `golang.org/x/crypto` v0.59.0. `pgstore.TestMigrationFiles` and the numbering rule (§2.2). No migration (`0028` stays unused), no action, no env var, no route. Tests: `broker/settled_test.go`, `broker/args_test.go`, `api/hangup_test.go`, `pgstore/migrate_test.go`. |
| 2026-11-22 | **Follow-ups (v0.1.44).** `go.mod` pins `toolchain go1.27.4`. `mssqlexec.TestMSSQLLiveQuery` sends a `MERGE`: every type in `writeTypes` has now been named by a real server's plan. No change to structure, schema or wire formats. |
| 2026-11-18 | **Phase 42 follow-up (v0.1.44).** `mssqlexec`: `readTypes` and `writeTypes` admit `SELECT WITHOUT QUERY` (SQL Server 2022's type for a table-less SELECT, seen in the first live CI run), read through `readRows` (`returnsRows`); `mssqltest` names a SELECT without FROM that way. Errors while compiling the plan are `db plan: …`, as the manual documented (they read `db query failed`); the `GRANT SHOWPLAN` hint only on a 262 that names SHOWPLAN. CI pins `gosec` v2.30.0; its five new findings carry `#nosec` with a reason. |
| 2026-10-23 | **Phase 43 (v0.1.43).** Evidence packs and posture: new package `evidence` (§2.28: `File`, `Body`, `Chain`, `ChainRow`, `RowOf`, `Trail`, `Posture` and its parts, `Seal`, `Options`, `Verify`, `Report`, `Check`) and `evidence/evidencetest`; `auditchain.LineageEntry`, `VerifyLineage`, `Chain.SignEvidence`, `VerifyEvidence` (`api.signerEntry` is now an alias); `api/evidence.go` (`GET /api/audit/export`, `GET /api/posture`, `chainPeriod`, `trailPeriod`, `periodArguments`, `posture`); `pam___posture`; `cmd/pamvmcp/verifyexport.go` (`-verify-export`, `-trust`, `-head`, `-previous`, `-allow-unanchored`); `store.ActionAuditExport`, OCSF Read; console menu 13. §5 (`audit.export`), §6 invariant 34, §7. No migration, no new store method, no env var. |
| 2026-10-23 | **Phase 42 (v0.1.42).** SQL Server: new package `mssqlexec` (§2.27: `Config.Query`, `Leg`, `Precheck`, `ErrEscapeHatch`, `ParsePlan`, `CheckPlan`, `PlanStatement`, `ValidHost`, `ValidLogin`, `ValidReadAs`, `ValidateCA`, `ValidTLSMode`, the TLS constants) over `microsoft/go-mssqldb` v1.11.2, and `mssqlexec/mssqltest` (the TDS stub, `NewLive`); `db_query` takes `mssql` targets (`run_as` in a read's result); `createTarget`/`createCredential` take `mssql` (`ca` on k8s, winrm and mssql; `template` is an mssql credential's read-only user, `read_as:` in the trail); `list_targets` shows host, port and database; `store.TargetKindMSSQL`; `Options.MSSQL`; `config.MSSQLTLS` (`PAM_MSSQL_TLS`); console kind `mssql`; `deploy/policy.example.yaml` `erp-reads-*`/`erp-writes`; NetworkPolicy comment (1433); CI job `mssql`. §4, §5 (`credential.create`), §6 invariant 33, §7. No migration, no new action, no route change. |
| 2026-10-23 | **Phase 41 (v0.1.41).** Windows hosts: new package `winrmexec` (§2.26: `Config.Exec`, `Result`, `ValidateEndpoint`, `ValidateCA`, `ErrRedirect`, `ErrTooLarge`, `ErrUnauthorized`, the action and state constants, the SOAP envelope and its strict reader) and `winrmexec/winrmtest`; `cmdguard.WindowsEvasion`, `Guard.BlockedFold`; `api/tool_winrm.go` (`winrmExecTool`, `cutBuiltin`); `createTarget`/`createCredential` take `winrm`, `ca` on k8s and winrm; `list_targets` shows the endpoint; `store.TargetKindWinRM`; `Options.WinRM`; `config.WinRMTimeout` (`PAM_WINRM_TIMEOUT_SEC`); console kind `winrm`, password-only credentials; `deploy/command-deny.example.txt` Windows section; `deploy/policy.example.yaml` `win-diagnostics`/`win-service-restarts`; NetworkPolicy comment (5986). §6 invariant 32. No migration, no new action, no route change. |
| 2026-10-23 | **Phase 40 (v0.1.40).** Kubernetes tools: `k8s/tools.go` (§2.25: `Resource`, the `readable`/`restartable` tables, `ReadableKinds`, `RestartableKinds`, `Readable`, `Restartable`, `ValidName`, `ValidContainer`, `ValidSelector`, `MaxSelectorTerms`, `ToolConfig`, `Trim`, `GetObject`, `ListObjects`, `MaxListLimit`, `LogOptions`, `MaxTailLines`, `MaxSinceSeconds`, `LogResult`, `PodLogs`, `Restart`, `RestartedAtAnnotation`, `RolloutRestart`); `k8s.ValidateURL`, `ValidateCA`, `caPool`, `Client.do` (Accept named); `k8stest` generic objects, logs, PATCH, `Request.ContentType`/`Body`; `api/tool_k8s.go` (`k8sGetTool`, `k8sLogsTool`, `k8sRolloutRestartTool`, `grantedNamespaces`, `k8sOpen`, `k8sCredential`, `checkK8sCommon`, `optInt`, `CallAnnotation`, `AgentAnnotation`); `createTarget`/`createCredential`/`createGrant` take k8s (`grantNamespaces`, `caOf`, `maxGrantNamespaces`); `request_access` `namespace`; `list_targets` namespaces; `store.TargetKindK8s`, `Target.CA`, `TargetGrant.Namespaces`/`Covers` (migration `0024_k8s_targets`, both stores, storetest `k8sTarget`), `store.ActionK8sBlocked`; `Options.K8sTools`; `config.K8sToolTimeout`/`K8sToolMaxBytes`; risk weight ×5; OCSF finding; console kind `k8s` (CA), bearer-only credentials, grant namespaces; `deploy/policy.example.yaml` `cluster-reads`/`cluster-logs`/`cluster-restarts`/`staging-cluster-jit`; `deploy/k8s/target-rbac.example.yaml`; NetworkPolicy comment. §6 invariant 31. No route change. |
| 2026-10-22 | **Phase 39 (v0.1.39).** SIEM streaming: `internal/siem` (§2.24: `Exporter`, `New`, `Run`, `Status`, `Config`, `Record`, `Sink`, `CursorKey`/`LeaseKey`, the lease, the backoff, `HTTPSink`/`NewHTTP` with `HeaderBatch`/`HeaderRecords`, `SyslogSink`/`NewSyslog`/`Message`); `store.AuditStreamStore` (`ListAuditAfter`, `AuditBacklog`, `AuditSettle`; memstore and pgstore `audit_stream.go`, storetest `auditStream`, pgstore `SetAuditSettle` for tests); `store.ActionSIEMExportFailed`/`ActionSIEMExportRecovered`/`ActionSIEMLagging`, `ocsf` classifies the failure as a finding; `config` `PAM_SIEM_*` (`validateSIEM`, `loopbackHost`); `cmd/pamvmcp/siem.go`; `api/siem.go` (`Options.SIEM`, `GET /api/siem/status`); console option 12; §1 layout, §2.2, §2.4, §4, §5, §6 invariant 30, §7. No migration. |
| 2026-10-22 | **Phase 38 (v0.1.38).** Approval channels: `alert/cards.go` (§2.23: `Format`, `ParseFormat`, `Render`, `Approval`, `ApproverLink`, `MaxLinks`, Slack Block Kit and Teams Adaptive Card renderers, `slackEscape`, `teamsEscape`, `clip`), `Event.Approval`, `NewWebhookFormat`; `api/approval_links.go` (`approvalLinkRoutes`, `newLinkToken`, `linkSigned`, `eligibleApprovers`, `argsSummary`, `pendingEvent`, `mintLinks`, `forgetLinks`, `SweepApprovalLinks`, `openLink`, `linkPage`, `linkDecide`, `linkPrincipal`, the page template), `api.decisionAnswer` shared with the REST decision, routes `GET`/`POST /api/approvals/{id}/decide`; `store.ApprovalLink` + `ApprovalLinkStore` (memstore/pgstore `approval_links.go`, migration `0022_approval_links`, `Reset` truncates it, storetest `approvalLinks`), `store.ActionApprovalLinksIssued`/`ActionApprovalLinkRefused`, OCSF finding and Create; `broker.RedactSet`; `config.AlertFormat`/`ApprovalLinks`/`PublicURL` (`PAM_ALERT_FORMAT`, `PAM_APPROVAL_LINKS`, `PAM_PUBLIC_URL`); `Options.ApprovalLinks`/`PublicURL`/`ApprovalLinkKey`/`AlertCards`; main derives the link key, picks the format, sweeps links; §6 invariant 29. Routes +2. |
| 2026-10-22 | **Phase 37 (v0.1.37).** Kubernetes discovery: new packages `k8s` (`Client`, `Config`, `TokenSource`/`FileToken`/`StaticToken`, `InCluster`/`InClusterAt`/`FromFiles`, `Do`/`GetJSON`/`List`/`ListPods`, `Pod`, `StatusError`, `ErrRedirect`/`ErrTooLarge`, `Path`, `ServiceAccountSubject`/`ParseServiceAccountSubject`, `ValidNamespace`/`ValidServiceAccount`) and `k8s/k8stest` (§1, §2.22); `api/discovery.go` (`Discovery`, `AgentLabel`, `classify`, `listDiscovery`, `registerDiscovered`), `addAgent` + `agentRequest`/`agentBinding` factored out of `createAgent`, `Options.K8sDiscovery`; `cmd/pamvmcp/discovery.go`; `config.K8sDiscovery`/`K8sIssuer`/`K8sNamespaces`/`K8sCAFile`/`K8sTokenFile` + `validateK8s`; routes +2; `agent.create … via:discovery`; console menu 11; `deploy/k8s/discovery-rbac.yaml`; §6 invariant 28. No schema change, no new action. |
| 2026-10-22 | **Phase 36 (v0.1.36).** Credential rotation on the target: `api/rotate.go` (§2.21: `rotateCredentialHandler`, `rotateWithLease`, `acquireRotationLease`, `rotateCredential`, `putBack`, `proveOld`, `rotatable`, `randomPassword`), route `POST /api/credentials/{id}/rotate`; `store.CredentialRotationStore` (`RotateCredentialSecret`, memstore/pgstore `rotation.go`, migration `0020_credential_rotation`, storetest `credentialRotation`), `Credential.RotatedAt` + `SecretSince`; `sshexec/passwd.go` (`PasswordSession`, `OpenPasswordSession`, `SetPassword`, `CheckPassword`, `DefaultPasswordCommand`; `dial` factored from `run`); `dbexec/rotate.go` (`RoleSession`, `OpenRoleSession`, `SetPassword`, `CheckLogin`, `RotationApp`); `review.FindingsWith`/`Periods`/`RotatableKind`, `credential_unrotated`, `credential_old` by `SecretSince`; `store.ActionCredentialRotation{Started,Failed}`/`ActionCredentialRotated`, OCSF finding; `config.RotateAfterDays`/`RotateSSHCommand`; `Options.RotateAfter`/`RotateSSHCommand`; main sets the ssh and postgres connectors on every instance; `sshtest` password command; console option 7; §6 invariant 27. Routes +1. |
| 2026-10-22 | **Phase 35 (v0.1.35).** Ephemeral database roles: `dbexec/ephemeral.go` (`Ephemeral`, `CreateRole`, `DropRole`, `RoleName`, `NewRolePassword`, `ScramVerifier`, `ValidRoleName`, `ValidTemplate`, `RoleSlack`), `dbexec.Leg`/`QueryLeg`/`Precheck`/`AppName` (every `db_query` leg names agent and call); `broker.withCallID`/`CallIDOf`; `store.CredEphemeralRole`, `Credential.Template` (migration `0019_credential_template`, storetest `credentialTemplate`), `store.ActionDBRoleDropFailed` (OCSF finding); `api.dbQueryTool.runEphemeral`, `pickCredential` by template, `list_credentials` shows the template, `createCredential` validates it; console credential screens take a template. §2.10, §5 one row, §6 invariant 26. No route or env change. |
| 2026-10-22 | **Phase 34 (v0.1.34).** SSH certificates: `store.CredSSHCA`, `Credential.PublicKey` (migration `0018_credential_public_key`, `credCols`, storetest `credentialSSHCA`); `sshexec/cert.go` (`CAPublicKey`, `IssueUserCert`, `UserCert`/`CertInfo`/`Wipe`, `ExecCert`, `ErrCAKey`, `DefaultCertTTL`), `Config.{CertTTL,CertSourceAddress,Now}`, `Exec` factored onto `run`; `sshtest.StartCA`, `Certs`, `Refusals`; `broker.withCall`/`CallIDOf`; `api.sshExecTool.execCert`, `createCredential` accepts `ssh_ca`; `store.ActionSSHCertIssued`; `config.SSHCertTTL`/`SSHCertSource` (`PAM_SSH_CERT_TTL_SEC`, `PAM_SSH_CERT_SOURCE`); console `ssh_ca` kind, `5=Display` on credentials, the public key shown after create; §6 invariant 25. No route change. |
| 2026-10-22 | **Phase 33 (v0.1.33).** New package `httpexec` (§2.10): `ParseRule`/`ParseAllow`/`Allowed`, `ValidateBase`, `SplitPath`, `CanonicalQuery`, `CheckShape`, `Prepare`, `Config.Do`, `ErrShape`/`ErrNotAllowed`. `store.TargetKindHTTP`, `Target.Allow` (migration `0017_target_allow`, both stores, storetest `httpTarget`), `store.ActionHTTPBlocked`; `api/tool_http.go` (`httpCallTool`, an `ArgChecker`), `api.injectedHeader` factored out of `upstreamClient`, `createTarget`/`createCredential` take `http`, `list_targets` shows `url`/`allow`; `Options.HTTP`; `config.HTTPTimeout`/`HTTPMaxBytes` (`PAM_HTTP_TIMEOUT_SEC`, `PAM_HTTP_MAX_BYTES`); risk weight `http.blocked` ×5; OCSF finding; console target kind `http` with an allow textarea; `deploy/policy.example.yaml` `crm-reads`/`crm-writes`. §6 invariant 24. No route change. |
| 2026-10-22 | **Phase 32 (v0.1.32).** Session recording: `store.CallResult` + `Live`, `CallResultStore` (memstore/pgstore `results.go`, migration `0016_call_results`, `Reset` truncates it, storetest `callResults`), `CallResultAAD`, `RewrapCallResult` + `RewrapItem.SessionID` (both rewrap walks, `cmd/pamvmcp/rewrap.go`); `broker.Executed`, `WithOnExecuted`, `resultBytes` (shared with `chainEvent`), `Result.Sensitive` now means "never retained"; `api/recording.go` (§2.20: `recordResult`, `readCallResult`, `executedDigest`, `getCallResult`, `SweepCallResults`), route `GET /api/runs/{session}/results/{call}`, `pam___get_result`; `Options.ResultRetention` ← `config.ResultRetentionDays` (`PAM_RESULT_RETENTION_DAYS`); main's ticker sweeps; `store.ActionRunResultRead`/`ActionRunResultUnrecorded`/`ActionRunResultsExpired`; `ocsf` maps `*_read` to activity 2; console `run` screen options + `result` screen; §6 invariant 23. |
| 2026-10-22 | **Phase 31 (v0.1.31).** Delegation chains: `store.Delegation` + `DelegationStore` (memstore/pgstore `delegations.go`, migration `0015_delegations`, storetest `delegations`), `ParkedCall.{ActorChain,Owners}`, `store.ActionDelegation{Issued,Revoked,Expired}`; `agentid/delegation.go` (`DelegationVerifier`, `ResolveDelegation`, `DelegatedIdentity`, `CheckDelegation`, `WithDelegations`, `NewDelegationToken`, `DelegationOf`, `SplitChain`, `MaxDelegationDepth`), `Identity.{Delegation,Delegator,ActorChain,Tools,Owners}` + `Delegated`/`Chain`/`MayUse`, `KindDelegated`, a JWT identity expires with its token; `policy.Caller.{Delegator,Chain}`, `caller.delegator`/`caller.actor_chain`, chain-wide `not_agents`; `broker`: the subset gate, `withCaller`/`IdentityOf`/`CallIDOf`, `actor_chain:` on chain rows, four-eyes over `Owners`, `WithdrawWhere`/`WithdrawSubjects`, `ReasonNotDelegated`; `api/delegation.go` (§2.19), `grantHolders`, `Server.agents`, `Options.DelegationMaxMinutes`, `revalidateAgent` for delegations, `evaluate` by `delegation`, kill/retire/risk revoke; `ocsf.activityExact`; `config.DelegationMaxMin` (`PAM_DELEGATION_MAX_MIN`); main sweeps delegations. Routes +2. |
| 2026-10-22 | **Phase 29 (v0.1.28).** `store.RewrapStore` + `RewrapItem` (memstore/pgstore `rewrap.go`, storetest `rewrap`), `store.ActionSignerRotated`; `cmd/pamvmcp/rewrap.go` (`rewrap`, `checkVault`, `startupVaultCheck`, `runRewrap`, flag `-rewrap`, `PAM_MASTER_KEY_OLD`); `auditchain.{SetSignKey,SignHandover,VerifyHandover}`; `api/signer.go` (`signerRoutes`, `signerEntry`, `signerCache`, `readLineage`, `syncSigner`, `rotateSigner`), `chainHead` returns `lineage`; `auth.Resolver.{BootstrapOnly,WithClock}`, `auth.ActionBootstrapRefused`, `config.APIKeyMode` / `PAM_API_KEY_MODE`. Closes the G31 remainder. |
| 2026-10-22 | **Review fixes (v0.1.30).** G40–G49: `redact.walkOther` and `[][]any`; `store.ActionToolCallStopped`, `broker.ActionOf`; `jwtid` `fetchMu`/`retryEmpty`; `store.SettingStore.SwapSetting`; replay `KindOf`; retire-then-withdraw; one `release_access` answer; `risk_floor.<agent>` and `riskSince`; `store.RewrapStore.VaultTokens`; the Phase 19–30 action constants in `store/actions.go`. No migration. |
| 2026-10-22 | **Phase 30 (v0.1.29).** `api/admin_mcp.go` (§2.18): `adminMCPRoutes`, `humanAuth`, `adminSubject`, `serveAdminMCP`/`closeAdminMCP`, `adminDispatcher`, `adminTools` (eleven `pam___*` entries), `checkAdminArgs`, `adminRateMemo`, `approverOf` (now used by `approvals.go` too); `risk.go` factored into `riskReport`/`riskReports`; `Options.AdminMCP`, `Server.adminRate`; `store.ActionAdminMCPToolCall`/`ActionAdminMCPRateLimited`; `config.AdminMCP` (`PAM_ADMIN_MCP`, refused without the front door); §5 two rows; §6 invariant 16. No schema change. |
| 2026-10-22 | **Phase 22 (v0.1.21).** The kill switch: `store.SettingStore` (memstore/pgstore `settings.go`, migration `0009_settings`, storetest `settings`), `broker.WithKillSwitch`/`engaged`/`KillSwitchReason`/`ErrKillSwitch`/`IsKillSwitchRefusal` (the gate right after the name shape in `ProcessCall`; `Resume`/`WithdrawByToken` refuse without spending; `Decide` refuses and chains `approval.refused reason:kill-switch`), `api/killswitch.go` (`killRoutes`, `killState`, `killCache` with a one-second TTL, `killSwitchEngaged` fail-closed, `setKillSwitch` put-then-audit-else-put-back, `killAgent`), `approvals.go` maps `ErrKillSwitch` to 409, `mcp_handlers.go` records nothing for a refused resume or withdraw, console menu 8 `killswitch` screen + option 3 + the header banner. Routes 39 → 42. |
| 2026-10-22 | **Phase 19 (v0.1.18).** The agent registry: `store.AgentKey.{Purpose,Kind,Environment,RetiredAt}` + `Status`/`MarshalJSON`/`RetiredTokenHash`, `store.AgentRegistryStore` (memstore/pgstore `registry.go`, migration `0008_agent_registry`, storetest `agentRegistry`), `agentid.Identity.{AgentKind,Environment}`, `policy.Caller.{AgentKind,Environment}` + `caller.agent_kind`/`caller.environment`, `broker.WithdrawAllOf`, `api/registry.go` (`agentContext.validate`, `PATCH /api/agents/{id}`, `POST …/owner`, `POST …/retire`; `enable`/`disable`/`PATCH` are 409 on a retired key), console options 2 and 7 + `agentowner` screen + create fields. Routes 36 → 39. |
| 2026-10-22 | **Phase 23 (v0.1.22).** `store.TargetGrant.{ExpiresAt,GrantedBy,Justification,LastUsedAt}` + `Live`, `store.GrantLifecycleStore` (memstore/pgstore `grants_jit.go`, migration `0010_grant_expiry`, storetest `grantLifecycle`), `broker.ArgChecker` + `withRule`/`RuleOf` (`rulectx.go`), `api/tool_jit.go` (`request_access`, `release_access`, `SweepExpiredGrants`), `grantedTarget`/`agentTargets` apply `Live` and touch, `createGrant` takes `expires_in_minutes`/`justification`, `api.Options.JITMaxMinutes` ← `PAM_JIT_MAX_MIN`, main's ticker sweeps grants, console grants columns + F6 fields, `deploy/policy.example.yaml` JIT rules. No route change. |
| 2026-10-22 | **Phase 20 (v0.1.19).** `api/simulate.go` (`policyRoutes`, `evaluatePolicy`, `simulatePolicy`, `verdictActions`, `liveEngine`, `ActionPolicyEvaluated`/`ActionPolicySimulated`), `broker/fields.go` (`ParseFields`, `CallerOf`, `ArgCap`, `ValidToolName`), `cmd/pamvmcp/checkpolicy.go` (`-checkpolicy`), console `evalpolicy` screen (menu 7). Routes 36 → 38. No schema or env change. |
| 2026-10-22 | **Phase 21 (v0.1.20).** New package `redact` (§2.12): `Set`, `Builtin`, `Load`/`Parse`, `Exact`, `ScrubString`/`ScrubValue`/`Scrub`, `Watch`. `broker`: `opened` holder + `MarkOpened`, `WithRedactor`, `WithOnRedacted`, `Outcome.Redactions`, `redactions:N` on every executed chain row, `ActionResultRedacted` (`store/actions.go`). `api`: `MarkOpened` in `ssh_exec`, `db_query`, `upstreamClient`; `onRedacted` → trail + alert. `config.RedactFile` / `PAM_REDACT_FILE`; main wiring + watcher. `sshtest` `showpw`, `mcptest` `pem`. Wire change: an outcome may carry `redactions`. No route or schema change. |
| 2026-10-22 | **Phase 26 (v0.1.25).** New package `jwtid` (§2.15) + `jwtid/jwtidtest`; `store.AgentKey.{Issuer,Subject}`, `Bound`, `BoundTokenHash`, `AgentBindingStore.GetAgentKeyByBinding` (memstore/pgstore `binding.go`, migration `0013_agent_identity`), `CreateAgentKey` fills the sentinel from the sequence; `agentid.Identity.Kind`, `KindKey`/`KindJWT`, `KindOf`, `JWTVerifier`, `Chain`; `broker.callerOf` passes the real kind; `api.Options.Issuers`, `createAgent` with `identity` (`agent.create … identity:jwt issuer: subject:`), `rotateAgent` 409 on a bound agent, `evaluate` judges a bound agent as `jwt`; `config.AgentIssuersFile` / `PAM_AGENT_ISSUERS_FILE`; `main.go` builds `Chain(static, jwt)` and watches the file (`issuers.reloaded` / `issuers.reload_failed`); console Identity column and issuer/subject on create. |
| 2026-10-22 | **Phase 28 (v0.1.27).** `api/oauth.go` (§2.17): RFC 9728 metadata, `bearerChallenge`, `scopeRefusal`, `requiredScope`, `ActionInsufficientScope`, `CodeInsufficientScope`; `jwtid.Verifier.RequireAudience`/`Resource`, `Issuer.Scopes`, `Claims.Scopes`/`ScopesEnforced`; `agentid.Identity.Scopes`; `mcp.Requests`; `api.Options.OAuthResource`/`OAuthAuthorizationServers`; `config` `PAM_OAUTH_RESOURCE`, `PAM_OAUTH_AUTHORIZATION_SERVERS`. No migration. |
| 2026-10-22 | **Phase 24 (v0.1.23).** New package `risk` (§2.13): `Counter`, `Weight`/`Weights`, `Signal`, `Report`, `Score`, `LevelOf`. `store`: `AuditCountStore.CountAuditActions` (memstore/pgstore `audit_count.go`, migration `0011_audit_count_index`, storetest `auditCount`); `ActionCommandBlocked`, `ActionRateLimited`, `ActionBudgetExhausted` now live in `store/actions.go` (api re-exports the two containment names; `ssh_exec`/`db_query` use the constant). `api/risk.go`: `riskRoutes`, `listRisk`, `agentRisk`, `riskAfter`, `riskCheck`, `ActionAgentSuspended`; hooks after `volumeRefusal`, after `ProcessCall`, in `onRedacted`. `Options.RiskWindow`/`RiskSuspendAt` from `config.RiskWindowH`/`RiskSuspendAt` (`PAM_RISK_WINDOW_H`, `PAM_RISK_SUSPEND_AT`). Console `risk` screen (menu 9). Two routes added. |
| 2026-10-22 | **Phase 25 (v0.1.24).** New package `review` (§2.14): `Kinds`, `Known`, `Finding`, `Source`, `Findings`. `store`: `Certification`, `ReviewStore.{PutCertification,ListCertifications}` (memstore/pgstore `reviews.go`, migration `0012_reviews`, `Reset` truncates it). `api/reviews.go`: `reviewRoutes` (`GET /api/reviews`, `POST /api/reviews/{kind}/{id}/certify`, `…/revoke`), `ActionReviewCertified`/`ActionReviewRevoked`, `reviewFindings`, `reviewTarget`; `registry.go`: `retireAgentHandler` + the shared `retireAgent(ctx, k, actor)` and `errAuditUnavailable`; `Options.ReviewIdle`/`ReviewCredAge`; `config.ReviewIdleDays`/`ReviewCredDays`. Console menu 10 `reviews`. |
| 2026-10-22 | **Phase 27 (v0.1.26).** New package `oauthcc` (§2.16): `Config`, `New`, `ValidateTokenURL`, `Minter.Token`/`Forget`/`ForgetAll`. `store`: `CredOAuthClient`, `Credential.{TokenURL, ClientID, Scope}` (migration `0014_credential_oauth`, `credCols`, storetest `credentialOAuth`). `mcp`: `ErrUnauthorized` on a 401. `mcptest`: `WithClientCredentials`, `RevokeTokens`, `Auths`, `TokenRequests`, `TokenURL`. `api`: `Server.minter`, `mintKey`, `errTokenMint`, `upstreamClient` mints for `oauth_client` (redactor carries `mintKey`), `upstreamTool.forward` + the one retry in `Execute`, `createCredential` validates the kind (`client_id`, `scope`, `token_url` scheme) and audits `token_url:`/`client_id:`, `deleteCredential`/`deleteTarget` forget. No route or env change. |
| 2026-10-21 | **Phase 18 (v0.1.17).** Second audit, one commit per finding: `mcp.MaxClientLen` and `Sessions.SetClient` clipping, `broker.toolNameRE` shape refusal in `ProcessCall`, `mcp.ContainsMethod` in `serveMCP`, canonical owner in `createAgent`, fail-closed `pending_approval` in `park`, `Outcome.Agent` via `decidedBy` in `Decide`, `UnsupportedSchema` reports `items[]`, `toolchain go1.27.3`, `main.newHTTPServer` timeouts. No route, schema or env change. |
| 2026-10-19 | **v0.1.16 hardening.** Pinned CI tools, TLS warnings on both database legs, unrecorded verdicts named in `finish`, `policy.scopeValue`, `ReserveCredentialID` + sealed insert, k8s egress/PDB/spread, no re-initialize on a live session, constant-time `custody` compare, tests for custody and the admin handlers. |
| 2026-10-19 | **Phase 17 (v0.1.15).** One commit per Low finding: `api.redactor`, `broker.PendingApprovalsFor`, `WithdrawByToken` + `broker/withdraw`, `SweepResumeTokens`, `summarizeRuns` total floor + migration `0007_chain_clock`, console postgres, `policy.Watch`/`cmdguard.Watch` + `broker.SetEngine`/`api.SetGuard` + `PAM_CONFIG_RELOAD_SEC`, `maxAgentKeyDays`, `storeErrorMessage`, `alert.Webhook` queue + `Sign`/`Verify` + `PAM_ALERT_WEBHOOK_SECRET`, `broker.UnsupportedSchema` + bounds/items/additionalProperties, `SetAgentKeyToken`/`SetUserToken` + rotate routes. Routes 34 → 36. |
| 2026-10-19 | **Phase 16 (v0.1.14).** `store.Store.Ping`, `ChainStore.ListChainAfter` (both stores, suite), `auditchain.Verify` paged (`verifyPage`), `dbexec.escapeHatches`/`RefusedByTripwire`/`ErrEscapeHatch` + `SET LOCAL` timeouts, `api.readyz`, `listChain` cursor, `-healthcheck` TLS loopback, `broker/park_pg_test.go`, CI `-p 1` + image boot, deny-list SQL patterns, k8s probe note, image tag v0.1.14. No schema change. |
| 2026-10-19 | **Phase 15 (v0.1.13).** `ratelimit.Exceeded`, `api.Options{RatePerMin, AuthFailures, TrustedProxyHops}` (replacing `Limiter`), `api.clientIP`, throttling in `authz` and `agentAuth`, `rateActions`; `mcp.MaxBatch`; `store.CountParkedCalls(subject)`, `ExtendResumeToken`; `broker.maxParkedPerAgent`, `WithApprovalGrace`, `WithExecTimeout`, `rememberJTI/jtiFor`, array-aware `capResult`, no cached results, detached `Execute`; `dbexec.MaxBytes`; `agentid` touches once a minute; config `PAM_AUTH_RATE_PER_MIN`, `PAM_TRUSTED_PROXY_HOPS`, `PAM_APPROVAL_GRACE_MIN`, `PAM_AGENT_RATE_PER_MIN` default 120. No route or schema change. |
| 2026-10-19 | **Phase 14 (v0.1.12).** `store.UpstreamPinStore.DeletePin/PinsVersion` (memstore `pinsGen`, pgstore aggregate), `mcp.Sessions` rewritten stateless (`Open`, `Get(id, subject)`, `SetClient`, `Close`), `api.Options.SessionKey`, `api.New` returns `error`, `api.syncUpstreamTools` + `pinsVersion`, drift calls `DeletePin`, `Execute` id check, `deleteTarget` drops tools, `deleteUser` suspends owned agents, `reservedNames`, `grant.delete` detail, `api/ha_test.go`. `deploy/k8s` image tag v0.1.12. No route or schema change. |
| 2026-10-19 | **Phase 13 (v0.1.11).** `store.CallArgsStore` (memstore, pgstore + migration `0006_call_args`, storetest), `broker.canonicalArgs`, `WithArgsStore`, args stored in `ProcessCall` before policy (fail closed), full digests in `chainEvent`, `approver:` from `ApprovedBy(ctx)`, `chainApproval` returns its error and `Decide` fails closed with `ErrAuditUnavailable` (api → 503), `GET /api/runs/args/{hash}`. Routes 33 → 34. |
| 2026-10-19 | **Phase 12 (v0.1.10).** Review of 9–11: `store/actions.go` (lifecycle action constants + `RunDecidedActions`; `broker` aliases them), `auditchain.mac` covers `SessionID`/`Client` when set, `broker.sealedOutcome` carries the client to the resumed row, `summarizeRuns`/`pgstore.ListRuns` settle Pending and tiebreak on session id, `pgstore.queryChain`, `ListChainBySession(ctx, session)` (no limit), `/api/runs` clamps `limit` via `ClampAuditLimit`. No route, schema or env change. |
| 2026-10-19 | **Phase 11 (v0.1.9).** `store.ChainEvent.SessionID/Client`, `store.RunSummary`, `ChainStore.ListChainBySession/ListRuns` (memstore `summarizeRuns`, pgstore `GROUP BY` + migration `0005_chain_runs`), `broker.chainEvent`/`chainApproval` stamp both, `api` runs routes, console screens `runs` and `run`. Routes 31 → 33. |
| 2026-10-19 | **Phase 10 (v0.1.8).** `store.TargetKindPostgres`, `Target.Database` (migration `0004_targets_database`), `internal/dbexec`, `api/tool_db.go` (`db_query`), `api.Options.DB`, target/credential validation for `postgres`, config `PAM_DB_*`; CI's Postgres job also runs `dbexec.TestQueryJIT` and `api.TestDBQueryJIT`. |
| 2026-10-19 | **Phase 9 (v0.1.7).** `store.ParkedCall`, `ParkedCallStore`, `CallOutcomeStore`, `CallOutcomeAAD` (memstore, pgstore + migration `0003_parked_calls`, storetest ×2); `broker/park.go` rewritten over `ApprovalStore` + `Sealer` (`WithApproval(st, sealer, ttl)`, `PendingApprovals(ctx)` now reads the store, `identityOf`/`callOf`/`outcomeOf`, `storeOutcome`); `TestApprovalAcrossReplicas`. `deploy/k8s` replicas 1 → 2. |
| 2026-10-19 | **Phase 8 (v0.1.6).** `store.ChainStore.CountChainActions` (memstore, pgstore + migration `0002_chain_budget_index`), `ratelimit`, `alert` (`Notifier`, `Noop`, `Webhook`, `Recorder`), `ocsf` (`Map`, `IsFinding`), `api/hardening.go` (`volumeRefusal`, `alert`, `alertOutcome`, `auditRoutes`), `api.Options{Limiter, BudgetPerDay, Alerts}`, `broker.Chain()`, alerts on pending/denied/blocked/drifted, config `PAM_AGENT_BUDGET_PER_DAY` / `PAM_ALERT_WEBHOOK_URL`. Routes 27 → 31. |
| 2026-10-19 | **Phase 7 (v0.1.5).** `store/pgstore` (`Open`, `migrate`, `Reset`, every method), `migrations/0001_init.sql`, `store/storetest`, `memstore/contract_test.go`, `pgstore/integration_test.go`; `cmd/pamvmcp.openStore` picks pgstore for `postgres://`. `deploy/docker` and `deploy/k8s` (§1 tree). Dependency added: `github.com/jackc/pgx/v5`. CI +3 jobs. |
| 2026-10-19 | **Phase 6 (v0.1.4).** `internal/web` (`Handler`, `Index`, `noncePlaceholder`), `static/index.html` (screens: signon, menu, targets, createtarget, credentials, createcred, grants, upstreamtools, agents, createagent, users, createuser, approvals, audit, display), routes `GET /{$}` and `GET /console` on the admin mux. Routes 25 → 27. |
| 2026-10-19 | **Phase 5 (v0.1.3).** `mcp/client.go`, `mcp/mcptest`, `store.UpstreamPin` + `UpstreamPinStore` (memstore), `broker.RawSchemaTool` + `validateRaw`, `api/upstream.go` (`upstreamRoutes`, `upstreamClient`, `pinHash`, `discoverPins`, `registerUpstreamTools`, `loadUpstreamTools`, `upstreamTool`), target kind `mcp` (`url`) and credential kinds `bearer`/`header` (`header_name`, not `Authorization`, one per target), `api.Options.Upstream`, main wires `PAM_UPSTREAM_*`. Routes 23 → 25. |
| 2026-10-19 | **Phase 4 (v0.1.2).** `store.ResumeToken` + `ResumeTokenStore` (`Create`, `Peek`, `Consume`; `ErrTokenSpent`), `broker/park.go` (`WithApproval`, `WithRevalidator`, `PendingApprovals`, `Decide`, `Withdraw`, `Resume`, `SweepExpiredParked`, `WithApproved`/`ApprovedBy`), `api/approvals.go` (routes, `revalidateAgent`), `broker/resume` in the MCP dispatcher, main wires `WithApproval(st, PAM_APPROVAL_TTL_MIN)` and the sweeper. Routes 20 → 23. |
| 2026-10-19 | **Phase 3 (v0.1.1).** `cmdguard` (`Load`, `Parse`, `Blocked`, nil-safe), `sshexec` (`Config.Exec`, `limitedBuffer`), `sshexec/sshtest`, `api/tool_ssh.go` (`ssh_exec`), `api.Options{Guard, SSH}`, main wires the deny file (fatal when empty), `knownhosts` or a logged trust-any callback. Dependency added: `golang.org/x/crypto`. Deployment fixed to Docker and Kubernetes only (§1 tree). |
| 2026-10-19 | **Phase 2 (v0.1.0).** `agentid`, `policy`, `auditchain`, `broker` (`broker.Field` is the audit-detail sanitiser), `mcp` (`Dispatcher`, `MethodOf`, `Negotiate`, `Sessions`), `store.ChainEvent` + `ChainStore` (memstore), `api` gains `Options{Agents, Broker, SplitMCP}`, `agentAuth`, `/mcp` POST/GET/DELETE, `MCPHandler()`, `tools.go` (`list_targets`, `list_credentials`), `cmd/pamvmcp/custody.go`. Dependency added: `gopkg.in/yaml.v3`. |
| 2026-10-19 | **Phase 1.** `store` (contract, types, `CredentialAAD`, `KeyMaterialAAD`, audit paging), `memstore`, `auth` (matrix, `Principal`, `Resolver`, `TokenHash`), `api` (route table in `server.go`, `authz`, request log, bounded strict JSON decoding, handlers for targets / credentials / grants / agents / users / audit / me). `cmd/pamvmcp` opens the store and serves the API. Names: targets and agents `^[a-z0-9][a-z0-9-]{0,62}$` (no `_`, see §2.9), usernames `^[a-z0-9][a-z0-9._-]{0,62}$`. Agent owner must be an existing user; a grant must name an existing agent. |
| 2026-10-19 | **Phase 0.** Initial map: `vault`, `config`, `logging`, `cmd/pamvmcp` shipped; §2–§6 lay down the contracts Phases 1–8 build to. |
