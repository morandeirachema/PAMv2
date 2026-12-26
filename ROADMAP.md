# PAMv2 roadmap

**Phases 0–37 are shipped. Phase 38 is planned.**

PAMv2 merges two projects, PAMv1 (a PAM for people) and PAMvMCP (a PAM for AI agents), into
one product. This file is the source of truth for the order of that work and its status. It is
a constraint, not a wish list: new work is the next phase here, and a phase is done only when
it runs, passes its tests and deploys as code.

The two projects' own roadmaps record everything built before the merge and are kept as they
were written: [PAMv1, Phases 0–316](docs/history/PAMv1-ROADMAP.md) and
[PAMvMCP, Phases 0–69](docs/history/PAMvMCP-ROADMAP.md).

## Where it starts

Phase 0 put two codebases in one repository and one Go module, and the phases below made them
one program. What it is at the end of Phase 7, measured on 2026-12-07 (the two columns measured
on 2026-12-04, before the merge, are in the change log):

| | PAMv2 (`pam-server`) |
|---|---|
| Came from | PAMv1 v0.0.82, the server, and PAMvMCP v0.1.70, the agent broker |
| Lives in | the repository root: `cmd/`, `internal/` (the agent broker's packages in `internal/agents/`), `deploy/`, `docs/` |
| Go, without tests | about 136,000 lines |
| Vault token format | `v2:` (a data key per secret, wrapped by a pluggable key); the agent broker's old `v1:` tokens are read, and `-rewrap` converts them |
| Database | one PostgreSQL database and one migration history: 81 migrations of the server's and 46 of the agent broker's, its tables in a schema of their own |
| Console | one 5250 green screen; the agent broker's screens under `/agents/`, from main menu 43 |
| Published image | `ghcr.io/morandeirachema/pamv2`, signed and attested (v0.1.0 also published the agent broker's own, the last to) |

What the two duplicated on 2026-12-04, and the phases removed:

- **17 packages have the same name in both trees** (`vault`, `store`, `auth`, `policy`,
    `broker`, `mcp`, `auditchain`, `ocsf`, `api`, `web`, and seven more). No file is identical.
  (Phase 6's first step made `auditchain` one.)
- **8 tables have the same name and different columns**: `targets`, `credentials`, `users`,
  `target_grants`, `agent_keys`, `audit_events`, `settings`, `key_material`.
- **14 settings have the same name**, among them `PAM_MASTER_KEY`, `PAM_API_KEY`,
  `PAM_DATABASE_URL` and `PAM_LISTEN_ADDR`.
- **Two agent brokers.** The server has a smaller one of its own, built before PAMvMCP existed.

**PAMv2 is alpha.** PAMv1 called itself beta once its own roadmap was complete and
self-audited, and PAMvMCP alpha throughout. The merge reopens the server's store, sign-in and
audit trail and puts a second program beside it, so the product as a whole is alpha, and every
document says so. Phase 7 finished the merge; when PAMv2 leaves alpha is the maintainer's
decision, made on its own and not by a phase.

Each is stronger where the other is weaker. The server has the better vault, sign-in, roles and
everything about a person's session. The agent broker has the better policy engine, MCP
support, approval flow and audit chain. Most of the merge is each side dropping its weaker
copy.

## Rules of the merge

1. **Both programs work after every phase.** No phase leaves `main` in a state where one of
   them cannot be built, tested and deployed.
2. **The stronger copy wins and the weaker one is deleted.** It is not kept behind a flag.
3. **Shared code lives in the root `internal/`.** The agent broker's packages only shrink, each
   merging into the server's of the same purpose; when none is left, the merge is over. Until
   Phase 5 they were `agentbroker/internal/`, which Go's `internal` rule kept the server from
   importing; since Phase 5's first step they are `internal/agents/`.
4. **A change of data format ships with its migration**, and with a test that reads the old
   format.
5. **What was fixed stays fixed.** The stack is Go and PostgreSQL. The console is an IBM 5250
   green screen and is not modernised. Infrastructure is code. The maintainer is the only
   author.

---

## Phase 0 — One repository ✅

Both projects in one place, building and testing together, with nothing about how either
program behaves changed.

- [x] **Both histories, whole.** `main` continues PAMv1's (854 commits) and merges PAMvMCP's
  (179 commits) under `agentbroker/`. Every commit keeps its hash. The 159 release tags are
  carried under a prefix, `pamv1/…` and `pamvmcp/…`, so none of them can start a release here.
- [x] **One Go module**, `github.com/morandeirachema/pamv2`. `go build ./...` builds both
  programs and `go test ./...` runs both suites: 64 packages for the server, 39 for the agent
  broker. The module keeps every dependency version PAMv1 required and gains what only the
  agent broker needed.
- [x] **One CI**, twelve jobs. The server's seven are as they were. The agent broker's five
  run beside them: its tests, its store against a live PostgreSQL, its SQL Server leg against a
  live SQL Server, its image, its manifests. Each tree keeps the `gosec` gate it had.
- [x] **Both images build from the repository root.** Dependabot now watches the agent
  broker's Dockerfile and compose file, which nothing watched before.
- [x] **Product documents.** This roadmap, the [README](README.md) in English and
  [Spanish](README.es.md), the [changelog](CHANGELOG.md), one
  [documentation hub](docs/README.md) for both programs, and the
  [wiki](https://github.com/morandeirachema/PAMv2/wiki), published from [`wiki/`](wiki) by a
  workflow.
- [x] **Links follow the code.** Every link that pointed at the PAMv1 or PAMvMCP repository
  points here. Two tests keep it that way: one follows every link in every Markdown file, the
  other holds the README's status line to this roadmap and to both changelogs.
- [x] **One name, one maturity, one set of rules.** The project is PAMv2 and it is alpha, in
  every banner, held by a test. One `CONTRIBUTING.md`, one `SECURITY.md`, one `CLAUDE.md` for
  the repository, with the agent broker's own beside its tree.
- [x] **Nothing left saying what is no longer true.** A sweep of both trees for statements
  the merge made false: paths and commands that only worked when a tree was its own
  repository, CI job names, where a document now lives. The ones a program reads were fixed
  first: the vendor watch's instructions, the appliance's version stamp, the build context's
  ignore file.

What Phase 0 deliberately does **not** do:

- **No release.** Nothing is published under the PAMv2 name. The server's image is still
  `ghcr.io/morandeirachema/pamv1:0.0.82`, and the deploy manifests still pin it. The release
  workflow fails a version tag in its first step, so one cannot be made by accident. PAMv1's
  last release, 0.0.82, is carried over as a GitHub release on the tag `pamv1/v0.0.82`, with
  the files it published, so they stay available once its repository is private.
- **No renaming of what is deployed.** The Helm chart and Kubernetes objects are still named
  `pamv1`, and the agent broker's binary is still `pamvmcp`. Phase 1 renames them, with the
  first release.
- **No shared code.** The two trees import nothing from each other yet.

## Phase 1 — One name, first release ✅

The first artefacts published as PAMv2, so that nothing a user deploys depends on the two
predecessor repositories.

**Shipped on 2026-12-06 as [v0.1.0](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.0)**,
a pre-release. Both images pull anonymously and carry build provenance that verifies against
this repository's release workflow.

- [x] The release pipeline builds, signs and attests **both** images, and attaches both
  programs' binaries, an SBOM per image and checksums to one GitHub release. The agent
  broker's image gets what the server's already has: bases pinned by digest, a keyless
  signature, build provenance. A tag whose version the manifests do not pin is refused
  before anything is built.
- [x] Images, Helm chart, Kubernetes objects and the appliance are named for PAMv2: the images
  `ghcr.io/morandeirachema/pamv2` and `ghcr.io/morandeirachema/pamv2-broker`, the chart and
  namespace `pamv2`, the agent broker's namespace `pamv2-broker`. The agent broker's binary
  is `pam-broker`, beside `pam-server` and `pam-agent`. What a program writes into data or
  onto the wire keeps its old name: renaming it is a format change, not a rename.
- [x] The deploy manifests pin the new release, `0.1.0`. An
  [upgrade note](deploy/UPGRADING.md) says what an existing PAMv1 or PAMvMCP deployment has
  to rename, what keeps its name, and how to keep the old names instead.
- [x] The tag `v0.1.0` is pushed, and both images and the release are published:
  `ghcr.io/morandeirachema/pamv2:0.1.0` (`sha256:09b30e508dc604bfb7d48127f8c257aeebe587574560e4caa8baf7f975d41ffd`) and
  `ghcr.io/morandeirachema/pamv2-broker:0.1.0` (`sha256:9e8546a9785c15e28dd9e37d8861d80f3cc39848753d66923e1a10953a03e819`). The manifests pin the tag; pinning the
  digest is the operator's choice, and the release notes give the value.
- **Done when** a fresh clone deploys both programs from published, verifiable PAMv2 images,
  and the README says so.

The version number of that release is the maintainer's decision. It is not `v2.0.0` by
default: the 2 is already in the name, and the code is alpha. The maintainer chose `v0.1.0`.

## Phase 2 — One vault ✅

The agent broker stops keeping its own vault and uses the server's.

**Shipped on 2026-12-07**, on `main`; it reaches a release with the next tag, which is the
maintainer's to push.

- [x] `internal/vault` (envelope encryption: a data key per secret, wrapped by a key held
  locally, in HashiCorp Vault Transit, in AWS KMS or in a PKCS#11 HSM) is the first package of
  the shared core, and both programs use it. `agentbroker/internal/vault` is deleted. The agent
  broker takes the server's KEK settings, `PAM_KEK_PROVIDER` and `PAM_KEK_*`.
- [x] The agent broker reads its existing `v1:` tokens, with the `PAM_MASTER_KEY` they were
  sealed under, and writes `v2:`. Its `-rewrap` command converts a whole database in one
  transaction, and moves every token to another KEK from the server's `PAM_NEW_KEK_*`
  settings, as `-rotate-kek` does. `PAM_MASTER_KEY_OLD`, which meant the other side of a
  rotation, is refused with what replaced it.
- [x] The binding between a secret and the row it belongs to is kept on both sides
  (`store.CredentialAAD`): a token moved to another row still fails to open, `v1:` or `v2:`.
- **Done when** an agent broker database written before this phase starts, serves a tool call
  and rewraps, and a test proves each of the three: `TestADatabaseFromBeforePhase2` (in memory,
  and on PostgreSQL in CI) and `TestACredentialSealedBeforePhase2ServesACall`. Golden tokens
  printed by the agent broker's own vault code, before it was deleted, pin the `v1:` format.

## Phase 3 — One store ✅

One PostgreSQL database and one migration history.

**Shipped on 2026-12-07**, on `main`; it reaches a release with the next tag, which is the
maintainer's to push.

- [x] Both programs run against one database: the server in the default schema, the agent
  broker in a schema of its own (`broker`), and a database of either predecessor moves there
  with no row lost.
- [x] One migration history: one runner applies both programs' migrations as two tracks and
  records them in one `schema_migrations`, the agent broker's under `broker/`; the history the
  agent broker kept in its own schema is adopted.
- [x] The tables whose meaning both programs share are one: `key_material`, under one KEK, and
  `settings`. The server's inventory tables carry the agent broker's columns.
- The inventory (`targets`, `credentials`, `target_grants`) becomes one with Phase 5, and
  `users`, `agent_keys` and `audit_events` with Phases 4, 5 and 6: the phases that decide what
  they mean (step 4 below says why). The Go store packages merge with the tables they serve,
  so one `store.Store` arrives with them, not here.
- **Done when** both programs run against the same database, and a database from either
  predecessor migrates to it with no row lost.

**How it goes, step by step** (planned 2026-12-07, from the two schemas as they are). Each step
is its own pull request, and both programs work after every one.

| | The server's | The agent broker's | In common |
|---|---|---|---|
| Tables, migrations | 48, 77 | 33, 41 | 8 tables by name |
| `targets` columns | 18 | 14 | 5 (`id`, `name`, `host`, `port`, `created_at`) |
| `credentials` columns | 11 | 22 | 6, and the same AAD, `target:<id>/cred:<id>` |
| `target_grants` | a person or a group, with rights and a time frame | an agent, with namespaces | 3 columns |
| Store interface | 256 methods, 247 files use it | 156 methods, 213 files use it | — |

What already lines up: both programs seal with one vault since Phase 2 and build the credential
AAD the same way; their advisory locks do not collide (`0x70616d5f…` against `7_431_00x`) and
only the server uses `LISTEN`/`NOTIFY`. What does not: both keep their history in a table named
`schema_migrations`, with version names that overlap (`0001_init` in both).

1. **One database, two schemas** (done, 2026-12-07). `PAM_DATABASE_SCHEMA` puts the agent
   broker in its own PostgreSQL schema of the server's database, created if it is missing and
   migrated inside, so both programs run against one database, one backup and one connection
   string before any table is merged. An agent broker database moves in with `pg_dump` and
   `pg_restore` ([upgrade note](deploy/UPGRADING.md#phase-3-step-1-one-database)); CI's `broker-pgstore` job runs both programs
   against one database (`TestBothProgramsInOneDatabase`).
2. **The agent broker's tables leave the default schema** (done, 2026-12-07). The shared
   tables will live where the server's do, in the default schema, and a database with only the
   agent broker in it would collide there on `targets` and the six other names both define. So
   the agent broker's own tables live in a schema of their own, `broker` unless
   `PAM_DATABASE_SCHEMA` names another (never `public`): a database that still has them in the
   default schema moves them on the first start, rows and history with them, in one transaction,
   before anything else runs ([upgrade note](deploy/UPGRADING.md#phase-3-step-2-the-agent-brokers-own-schema)). A server's tables never move.
   `TestTablesLeaveTheDefaultSchema` moves such a database and then migrates the server beside
   it; `TestBrokerTablesAreTheMigrations` holds the list of tables moved to the migrations.
3. **One KEK, and the first shared table: `key_material`** (done, 2026-12-07). From here a
   table holds rows both programs sealed. Both build the AAD the same way (`keymaterial:<name>`,
   `target:<id>/cred:<id>`), so with one KEK each can open the other's rows, and each refuses to
   start on a token it cannot open. The agent broker applies the server's migrations before its
   own, moves to the server's KEK with `-rewrap` and `PAM_NEW_*` (Phase 2), and its migration
   `0052` moves its key material into the server's table (the names do not collide);
   `TestKeyMaterialIsShared` shows the server's rotation re-sealing the agent broker's keys
   ([upgrade note](deploy/UPGRADING.md#phase-3-step-3-shared-key-material-one-kek)).
4. **The shared tables, as their meaning allows.** `settings` first (done, 2026-12-07: the
   agent broker's runtime state, which the server ignores as configuration and leaves out of
   its exports; [upgrade note](deploy/UPGRADING.md#phase-3-step-4-shared-settings)), then the
   inventory: `targets`, `credentials` and `target_grants`, as one unit, because the agent
   broker's credentials and grants reference its targets. The server's three tables carry the
   agent broker's columns first (done, 2026-12-07, migration `0078`: empty on every row the
   server writes, untouched by its updates).

   **The inventory, decided from the two schemas (2026-12-07).** One `targets` table, the
   server's, holds what both programs reach. Its `protocol` names what a target is, in the
   server's words: the agent broker's `k8s` is `kubernetes`, and `mcp` and `http` join the list.
   Each program offers only what it can serve: a person gets no session to an `mcp` or `http`
   target, and an agent no tool on an `rdp`, `vnc` or `telnet` one. The agent broker's own
   columns (`url`, `allow`, `ca`, `database`, `user_login`, the stop) join the table, empty on the
   server's rows. A row moved from the agent broker keeps its id where the shared table has none
   by that number, which is every row of a database with only the agent broker in it; where it
   collides, the row gets a new id, and its credentials are re-sealed under the new ids, which
   their AAD binds. That needs the vault, so the move runs at start in Go, in the store's one
   transaction, as `-rewrap` does; a SQL migration only adds the columns. `credentials` and
   `target_grants` move with `targets`, in the same transaction, because they reference it: a
   credential's type keeps the server's name where both have one (`password`, `ssh_key`, `ssh_ca`)
   and the agent broker's types join, each program using only the types it knows; a grant names
   a person or a group (the server's) or an agent (the agent broker's), with the namespaces an
   agent's grant can carry.

      **Decided 2026-12-07: the inventory moves with Phase 5.** Reading both programs' code showed
   that sharing it sooner opens a hole: each program would see the other's targets and
   credentials and use them under its own rules, not the other's. The agent broker would open,
   for an agent's call, a credential the server keeps under double lock or in a safe, and an
   administrator of the agent broker could stop or delete a target people connect to. In Phase 5
   the agent broker's calls come under the server's governance (safes, double lock, approvals), so
   one inventory is safe from the moment it exists; the merge above is how it happens then. The
   alternative, moving it now with each row owned by one program and every statement of both
   programs filtered by owner, is work Phase 5 would undo.

   Three of the eight names move with the phase that decides what they mean, because sharing
   them sooner would mean deciding it twice: `users` with Phase 4, one identity; `agent_keys`
   with Phase 5, whose agents they are until the server's own agent broker gives way; and
   `audit_events` with Phase 6. The server can chain every row of its trail under a key, across
   every process sharing the database, and a row the agent broker wrote without that key would
   break the chain until there is one trail.

5. **One migration history** (done, 2026-12-07). One runner, the server's (`MigrateTracks`),
   applies both programs' migrations as two tracks under one advisory lock and records them in
   one `schema_migrations`: the server's by number, as always, the agent broker's under
   `broker/` and its file's name, applied in its schema. The history the agent broker kept in its
   own schema is adopted on its next start, every version and when it was applied, and its table
   dropped, in one transaction; its own runner is gone
   ([upgrade note](deploy/UPGRADING.md#phase-3-last-step-one-migration-history)). `TestOneMigrationHistory` adopts one, and
   `TestOneMigrationHistoryFromScratch` starts empty. The agent broker's other tables stay in its
   schema, recorded in the one history, until the phase that merges what they belong to.
6. **Either predecessor's database reaches the one schema with no row lost** (done): each step's
   test starts from a database as the agent broker left it (`TestADatabaseFromBeforePhase2`,
   `TestTablesLeaveTheDefaultSchema`, `TestKeyMaterialIsShared`, `TestSettingsAreShared`,
   `TestOneMigrationHistory`), and the server's own migrations carry its database as before.

## Phase 4 — One identity ✅

One set of people, roles and ways to sign in.

**Shipped on 2026-12-07**, on `main`; it reaches a release with the next tag, which is the
maintainer's to push.

- [x] The server's `auth` serves both programs: one vocabulary of roles and capabilities (the
  agent broker's three human roles are the server's roles of the same names), one resolver,
  custom profiles and a directory user's union of roles; a lock, deactivation, token expiry,
  IP allowlist or device binding placed on a person holds in both.
- [x] One table of people, `users`, merged with the operator's consent: nobody's rights widen
  until someone has read who gains what (`pam-broker -merge-people`,
  [upgrade note](deploy/UPGRADING.md#phase-4-step-3-one-table-of-people)).
- [x] One sign-in: the server's console opens the agent broker's signed on as the same person,
  and the server's sign-ins through a provider are proofs in the agent broker's four-eyes.
- [x] Agents keep the agent broker's identity model (keys with an accountable owner, workload
  identity, delegation chains), and an agent acts only while the people it acts for can.
- **Done when** a person signs in once and is the same person, with the same rights, in both
  consoles and both APIs.

**How it goes, step by step** (planned 2026-12-07, from both programs' code). Both name their
roles and most capabilities alike (`admin`, `approver`, `auditor`, `agent`; `ReadInventory`,
`ManageTargets`, `ManageCredentials`, `ManageUsers`, `ReadAudit`, `Approve`, `CallTool`), and
both hash a person's token the same way. The server adds `user`, `RevealSecret`, `Connect`,
custom profiles, sign-in through a directory or a provider, MFA and sessions; the agent broker
adds only `ManageAgents`, an approver's groups, and its proof of a provider subject.

1. **One vocabulary** (done, 2026-12-07). The agent broker's `Role` and `Capability` are the
   server's (`internal/auth`), which gains `CapManageAgents` (`manage_agents`), held by `admin`;
   the agent broker's own role matrix and names are deleted, and its `auth` keeps only what is
   its own until step 3: provisioning its three human roles (`ParseRole` refuses the server's
   `user`), its principals and its resolver. No row changes, and no right in either program:
   `TestOneVocabularyChangesNoRight` holds every role the agent broker uses to the capabilities
   its matrix gave, and an admin's `/api/me` in either program now lists the same nine. The
   server's own broker kept its agent keys under `manage_users` until Phase 5 deleted it.
2. **Resolved one way** (done, 2026-12-07). The agent broker resolves a human key with the
   server's resolver (`auth.Resolver`), whose `Principal` it takes (that gains the agent broker's
   approver `Groups` and a `Bootstrap` mark), over a directory that is still its own people in
   this step (`OwnPeople`, in the three roles it provisions, as before). So custom profiles, a
   directory user's union of roles, a row's lock, deactivation and token expiry, and the refusal
   of a token minted for one ceremony (MFA pending or enrolment, a tunnel, a terminal, a watch,
   a ticket, the extension), or of the break-glass key's, are the server's code in both
   programs. Both of the agent broker's human doors, the REST API and the administrators' MCP,
   hold a person to their IP allowlist and, with `PAM_DEVICE_HEADER`, their device, as the
   server's API does. Its bootstrap key and bootstrap-only mode stay its own deployment's. The
   agent broker keeps matching a rule's `approvers:` against a person's name too
   (`ApproverNames`); the server's own broker leaves names out, and step 3 decides for both.
   `TestResolverIsTheServers` and `TestAPersonsNetworkAndDeviceHoldHere` hold it.
3. **One table of people, merged with the operator's consent** (done, 2026-12-07). Reading
   both programs' code
   showed that merging people silently would widen rights: an administrator of the agent broker
   would become one of the server, able to reveal its secrets, and the server's administrators
   would start deciding agents' calls, without anyone having chosen it. So the agent broker's
   people move into the server's `users` (which gains `groups`) only after an operator has seen
   who gains what: `pam-broker -merge-people` prints it (each of the agent broker's people takes
   their role into the server; each of the server's people takes theirs into the agent broker;
   a name both hold stops the merge unless `-same` says it is one person, who keeps the server's
   row and role and gains the agent broker's groups and proofs), and `-confirm <digest>` applies
   exactly that plan, in one transaction. Until then the agent broker refuses to start and says
   why. From then on it resolves through the server's tables: a person's token, or a session
   the server's sign-in issued (a directory, Entra ID, OIDC or SAML, with MFA), so a lock,
   deactivation, token expiry or IP allowlist placed on a person holds in both programs; and managing a person from the agent broker follows the server's rule that no one grants or
   manages more than they hold. Shipped as planned, with what one table of people also needed:
   a person's token lives as long as the server's `PAM_USER_TOKEN_TTL_HOURS` says, and rotating
   it or deleting the person ends their sign-in sessions; an agent acts only while the people it
   acts for can (an owner the server deletes, deactivates or locks takes the agent with them, as a
   deletion in the agent broker always did); binding a person to a provider subject is an
   administrator's act; and a rule's `approvers:` admits roles and groups, no longer a person's
   name, in both programs (the server's rule: a name lives where whoever manages people can
   create it). The plan also stops on a person of the server under a name the agent broker keeps
   for itself or under an agent's name. `TestPeopleMergeWithConsent`,
   `TestAPersonInBothStopsTheMerge`, `TestPeopleFromScratch`, `TestNoOneGrantsMoreThanTheyHold`,
   `TestTokensLiveAsLongAsTheServerSays` and `TestAnAgentStopsWithItsOwner` hold it
   ([upgrade note](deploy/UPGRADING.md#phase-4-step-3-one-table-of-people)).
4. **Sign in once** (done, 2026-12-07). With `PAM_AGENT_BROKER_URL` set (configuration only,
   never the console: it says where people's keys go; https, or http to this machine), the
   server's `/api/me` names the agent broker's console to a person signed in in full, never to a
   bootstrap or break-glass key, and the portal's menu 43 opens it in a tab of its own with the
   person's key in the address's fragment, which no server sees, as its single sign-on hands a key
   back to itself. The agent broker's console takes the key, wipes it from the address, and signs
   on with it; the agent broker resolves it through the server's tables (step 3).
   `TestAgentBrokerURL`, `TestMeNamesTheAgentBrokerToAPerson` and `TestConsoleTakesAHandedKey`
   (the console's script, run under node) hold it.
5. **The server's sign-ins are proofs here** (done, 2026-12-07). Re-planned from the code: the
   two records cannot
   be one table without weakening the server's. The server's `sso_subjects` holds one
   single-sign-on subject per name, whatever the provider, so that a second provider cannot claim
   a name; the agent broker's `user_subjects` lets a person prove several subjects, one per
   provider. What they share is what they mean: the server verified the ID token in which a
   provider said that subject is that person. So the agent broker reads the server's record too
   when it asks who is behind a session's subject, and when an issuer's calls may be decided only
   by someone who proved a subject there (`signin: {approvers: proven}`): a person who signed in
   to the server through that provider has proven it, without signing in again here. A binding
   made here still comes first. This also closes what step 3 opened: a person of a directory,
   who has no row to bind a subject to, can decide calls here since then, and four-eyes now
   knows the calls made for them (`SignedInAs`, `TestTheServersSignInsNameWhoIsBehindASession`,
   `TestTheServersSignInsAreProofsHere`).

## Phase 5 — One agent broker ✅

The server's own agent broker gives way to the agent broker's.

- `agentbroker`'s `broker`, `policy`, `agentid` and `mcp` packages move to the shared core,
  and the server's packages of the same names are deleted, with the routes and tools built on
  them.
- `pam-server` serves the MCP front door and the upstream gateway. What only the server's
  broker did is either carried across as a tool or recorded here as dropped, with the reason.
- `agent_keys` becomes one table here, not in Phase 3: until the server's broker is gone, its
  agents and the agent broker's are not the same kind of key.
- The inventory becomes one here: `targets`, `credentials` and `target_grants` (Phase 3's step
  4 says how the vocabularies and ids meet), once the agent broker's calls come under the
  server's governance. The Go store packages merge with the tables they serve.
- **Done when** an agent that worked against either predecessor works against `pam-server`,
  and the server has one policy file.

**How it goes, step by step** (planned 2026-12-07, from both programs' code). The server's broker
brokers six tools (`ssh_exec`, `winrm_exec`, `list_targets`, `list_credentials`,
`rotate_credential`, `reveal_credential`) over the server's own inventory and governance (the
command guard, live supervision), through a REST door (`/v1/tool-calls`) and MCP (`/mcp`), with
its own policy file (`PAM_BROKER_POLICY_FILE`), agent keys (`/v1/agents`, quarantine, SPIFFE
identities), approvals (`/v1/approvals`) and token exchange: about 7,700 lines. The agent broker
does the same things and more over an inventory of its own. The two policy formats share their
core (`id`, `tool`, `when`, `effect`, `approvers`, `ttl_seconds`); the two programs read sixteen
settings of the same name, which mean the same thing in one process (the database, the vault,
the bootstrap key, the listener, TLS, the deny list), and the agent broker's other seventy-one
name nothing of the server's.

1. **The agent broker's code joins the shared core** (done, 2026-12-07). Its 37 packages moved
   from `agentbroker/internal/` to `internal/agents/`, unchanged but for their import paths and
   four test paths to `agentbroker/deploy/`, so that `pam-server` can import them, which Go's
   `internal` rule forbade. `pam-broker` builds from them as before; `agentbroker/` keeps the
   program, its deployment and its documents. CI keeps each tree's gates, now by path (the
   server's `test` job and its `gosec` leave `internal/agents/` to the agent broker's jobs), and
      the server's source scans (`archgen`, the reserved actors, the OCSF refusal classes, which read
   both trees since Phase 6's second step) leave it
   to the agent broker's own until Phase 6.
2. **`pam-server` serves the agent broker** (done, 2026-12-07). The agent broker's wiring moved
   out of its `main` into `internal/agents/program` (`Run`: the vault, the store, the chain's
   keys, policy, the broker, the API and its listeners), which `pam-broker` and `pam-server`
   both call. With the agent broker's settings in its environment (`PAM_POLICY_FILE` turns it
   on, as in `pam-broker`; a name both programs read means the same thing in one process),
   `pam-server` runs it in its own process over the same database, vault and people, on a
   listener of its own (`PAM_AGENT_BROKER_LISTEN_ADDR`, `:8081`), because its API and the
   server's share paths: its MCP front door, the administrators' MCP, its API and its console
   are there. It writes to the server's log and leaves the process's logging alone; if it
   stops, the server stops with it, and it drains with the server's other listeners. Until
   step 3 the two brokers do not both run: setting both policy files refuses to start
   (`TestTheServerRunsTheAgentBroker`).
3. **The agent broker reaches the server's inventory through the server's door** (re-planned
   from the code, then done, 2026-12-07). The server's broker brokers its tools against the server's
   targets, so it cannot give way before the agent broker reaches them; and the server already
   decides, on its own agent door, every control it puts on a target or a credential (grants
   and safes, protocol policy, an access request a person's approval of the call stands in for,
   a reason, credential-scoped grants, vendor contracts, the command guard, live supervision,
   recordings). So in `pam-server` a target the agent broker's own inventory does not hold is
   handed to the server's own tool for agents, gates and all, and the agent broker's policy,
   approvals and chain wrap the call; a name both inventories hold is refused as ambiguous.
   `pam-broker` alone reaches its own inventory only. As built: the server's `AgentDoor`
   (`Reaches`, `Exec`) runs its own `ssh_exec` and `winrm_exec` for an agent, and the agent
   broker's tools of those names hand it a target they do not hold (`ServerDoor`, plain types,
   so neither program imports the other's API). Two things are stricter than on the server's own
   agent door: a target with no grant at all is not reached, whatever `PAM_REQUIRE_TARGET_GRANT`
   says, because in the agent broker no grant means invisible; and in a delegated call every
   agent the authority passed through must be granted, as there. A person's approval of the call
   in the agent broker reaches the door, where it stands in for an access request or a reason.
   `TestTheAgentDoorKeepsTheServersGates` and `TestToolsReachTheServersTargetsThroughItsDoor`
   hold it.
4. **The server's broker gives way** (done, 2026-12-07). Its front is deleted: its policy
   engine, MCP and REST doors (`/mcp`, `/v1/tool-calls`), approvals, agent keys and SPIFFE
   identities (`/v1/agents`), quarantine, budgets and token exchange (`/v1/token`), the packages
   `broker`, `policy`, `agentid` and `mcp`, its store methods and console menus 20, 26 and 27;
   its tools' gates stay, as the server's door of step 3. What only it did is carried across or
   dropped, with the reason. Carried: `list_targets` (the agent broker's, in `pam-server`, names
   the server's targets granted to the agent, marked as the server's); its agent keys, which
   join the agent broker's on that program's first start (`broker/0055`, so an agent keeps its
   token; a key stopped by quarantine or a zero budget moves disabled; a key the agent broker
   would not have made stops the move, naming it); and the chain it wrote, readable and
   verifiable until Phase 6. Dropped: `reveal_credential` (an agent never sees a secret),
   `rotate_credential` (rotation is an administrator's act) and `list_credentials` over the
   server's inventory; the REST door (MCP is the door); token exchange (the agent broker's
   delegation does it); SPIFFE identities, quarantine and per-key budgets (the agent broker's
   issuers, disabling and per-rule budgets do it, and an operator re-registers each identity).
   Its policy file does not load as it was planned to: three of its words are not the agent
   broker's (`not_agents`, `caller.delegation_depth`, `caller.spiffe_id`) and three of its tools
   are gone, so its setting refuses the start, like every `PAM_BROKER_*` setting but the old
   chain's keys, and `deploy/UPGRADING.md` translates it (`pam-broker -checkpolicy` names what
   does not load). The server's analytics and OCSF mapping read its action names from older
   rows; Phase 6 brings the agent broker's into the one trail.
   `TestTheServersAgentKeysJoinTheAgentBroker` and `TestRetiredBrokerSettingsRefuseTheStart`
   hold it.
5. **One inventory** (re-planned from the code, 2026-12-07). What the code says:
   the agent broker's inventory is 20 store methods (targets 7, credentials 7, grants 6) behind
   about 100 call sites, in its own `pgstore` and `memstore`; the server's three tables carry its
   columns since migration `0078`, but the server's store neither reads nor writes them; its
   kinds are the server's protocols but `k8s` (the server's `kubernetes`), `mcp` and `http`;
   three of its credential types are the server's (`password`, `ssh_key`, `ssh_ca`). After step
   4 the server's door decides, for an agent, every gate the server puts on a target or a
   credential (grants and safes, protocol policy, an access request or a reason that a person's
   approval of the call stands in for, credential-scoped grants, vendor contracts), but only
   `ssh_exec` and `winrm_exec` ask it, only in `pam-server`, and `pam-broker` alone has no
   door. One table read by a program that does not ask the server's gates would be the hole
   Phase 3's decision describes, so the gates come first and go everywhere the table goes:

   a. **The server's store learns the agent broker's inventory** (done, 2026-12-07): its `Target`, `Credential`
      and `TargetGrant` read and write the columns of `0078`, grants gain a subject type
      `agent` (with namespaces, an expiry and a reason), and it gains the methods only the
      agent broker has (stop and start a target, reserve a credential id, rotate a secret by
      compare-and-swap, touch, sweep and delete an agent's grant), both stores and `storetest`.
      Nothing reads them yet.
   b. **The door admits, and grants name agents** (done, 2026-12-07). `AgentDoor.Admit(agent,
      target, approvedBy)` answers the target and the credentials the agent may use there by the
      server's gates (grants and safes, protocol policy, an access request or a reason a
      person's approval stands in for, credential scopes, vendor contracts); `ssh_exec` and
      `winrm_exec` keep the door's own tools (supervision, recordings). A grant to an agent has
      a subject type of its own, `agent`, and a person's (`user`) no longer names one, so the
      two vocabularies are disjoint (`broker/0056` makes a person's grant that named an agent
      the agent's, unless a person holds the name); a grant only an agent can hold (to an agent,
      or to the role `agent`) never closes a target to people, and an agent reaches only what a
      grant names, whatever the deployment's default. The server's grant API and console grant
      agents. Re-planned from the code: a door outside `pam-server` would need the dozen parts
      of its handler the door's tools use (the command guards, restriction rules, the session
      registry and live hub, recordings, the WinRM client, approvals, the protocol policy) built
      by a second copy of its wiring; Phase 7 makes the two programs one, so `pam-broker` alone
      keeps an inventory of its own until then, as it keeps its own people in memory.
   c. **One table, in `pam-server`** (done, 2026-12-07). In `pam-server` the agent broker's targets, credentials
      and grants move into the server's tables at its first start: in Go, under the migration
      lock, in one transaction, with the vault (an id kept where the server's table has none by
      that number, else a new one and its credentials re-sealed, as their AAD binds the ids; a
      name both hold stops the move, naming it); its other tables' references follow, its three
      tables go, and a test moves a database of the old format. Its inventory there is the
      server's store, through one adapter in both stores' vocabularies, in memory too, and every
      tool asks `Admit` before it opens a credential. `pam-broker` alone refuses a database
      whose inventory moved, naming the way to run it (in `pam-server`). As built: the agent
      broker's store over the server's is `internal/agents/store/inventory` (the agent broker's
      whole store contract holds over it), the move is `pgstore.MoveInventory`, which also seals a
      token still in its old `v1:` format as `v2:`, and the server's store takes the agent
      broker's rule of one OAuth login per target and person (migration `0080`). In `pam-server`
      who reaches a target is the server's answer (`Reaches`, a grant to the agent or to the role
      `agent`), a target a person stopped stays stopped, `ssh_exec` and `winrm_exec` run through
      the server's tools, every other tool opens only what `AdmitIDs` admits, and
      `list_credentials` names only what the agent's grants cover (`UsableIDs`).
      `TestTheAgentBrokersInventoryMovesIntoTheServers`,
      `TestInPamServerTheInventoryIsOneAndTheServerDecides` and
      `TestTheAgentBrokersContractOverTheServersInventory` hold it.

## Phase 6 — One audit trail ✅

One record of everything, for people and agents alike.

- One hash-chained trail. The agent broker's rule holds everywhere it can: the intent is
  written before the action runs, and the action does not run if it cannot be written.
- One vocabulary of action names, one OCSF mapping, one stream to a SIEM, one evidence export.
- `audit_events` becomes one table here, not in Phase 3: the server's trail can be chained under
  a key, and only one trail can hold both programs' rows without breaking it.
- **Done when** one query answers "what did this identity do", whether it was a person in a
  session or an agent calling tools, and the chain verifies end to end.

**How it goes, step by step** (planned 2026-12-07, from both programs' code). Each program keeps
a primary trail in an `audit_events` table of its own (`id`, `ts`, `actor`, `action`, `detail`):
the server's in `public`, chained when `PAM_AUDIT_HMAC_KEY` is set (the store's `AppendAudit`,
`store.AuditMAC`, under the `pam_audc` lock); the agent broker's in its schema, beside a second,
always-on chain (`chain_events`, with `on_behalf_of` and `scope`, written before each call runs),
which `internal/agents/auditchain` keeps. The server's `internal/auditchain` is a third copy of the
same scheme, which now only reads the chain the server's own broker wrote. The two `auditchain`
packages each have what the other lacks: the server's, signer rotation, in-chain checkpoints and a
truncation floor; the agent broker's, a signed signer handover and lineage, and signed evidence.
Each program has its OCSF mapping (`internal/ocsf`, `internal/agents/ocsf`), its stream to a SIEM
after a durable cursor (the server's `internal/auditfwd`: syslog in JSON, CEF or LEEF, over UDP,
TCP or TLS; the agent broker's `internal/agents/siem`: OCSF over HTTP or syslog, from one replica),
and its export (the server's `GET /api/audit/export`: a scoped slice in JSON or CSV with a SHA-256
of its bytes; the agent broker's `internal/agents/evidence` (the root's `internal/evidence` since step 4c): packs signed by the chain's head
signer, which `pam-broker -verify-export` checks offline). A chain cannot take another's rows
without being rewritten, which would forge the record it exists to protect; so the trails that
exist stay as they are, readable and verifiable, and the one trail starts after them.

1. **One chain library** (done, 2026-12-07). `internal/auditchain` is the agent broker's
   library (a keyed-HMAC chain, signed heads, a signed signer handover and its lineage, signed
   evidence), over an event and a store interface of its own; the agent broker's `ChainEvent` is
   its `Event`, and its package is deleted. The server's copy, whose writer nothing used since
   Phase 5, is `internal/auditchain/legacy`: it verifies the chain the server's own broker wrote
   (its in-chain checkpoints and rotated-out signers included) and signs the primary trail's
   checkpoint, until step 3. A test pins each format on disk, with HMACs computed by the code
   before the move (`TestTheChainFormatHolds`, `TestTheOldBrokerChainFormatHolds`). As built:
   the in-chain checkpoints and the primary trail's chain join the library with the one trail
   (step 3), where something writes them; until then nothing would.
2. **One vocabulary and one mapping** (done, 2026-12-07). The two vocabularies share twelve
   names (`audit.export`, `command.blocked`, `grant.expired`, `ssh.cert_issued` and the brokered
   tool calls' and approvals' outcomes), and each means the same in both: no name collides. One
   OCSF mapping (`internal/ocsf`: `Map`, `MapAll`, `IsFinding` over a `Record` and a `Product`)
   classifies both with the union of their rules, the agent broker's exact findings and
   activities and its `.refused` and `.blocked` suffixes included; the agent broker's mapping is
   deleted, and its stream and export render through the one (`siem.OCSF`). Each program keeps
   the product and vendor names it sent; the shape is the server's, with `logged_time` and a
   finding's `desc`, at schema 1.3.0. One decision the two disagreed on: a call waiting on a
   person is routine activity, as the server wrote it down, not a finding. The source scans that
   hold the mapping to the code (`TestFindingExactActionsAreEmittable`,
   `TestRefusalShapedActionsAreClassified`) read both trees.
3. **One trail** (re-planned from the code, 2026-12-07; done, 2026-12-07). The server's primary trail is chained
   only when `PAM_AUDIT_HMAC_KEY` is set, under its own encoding (length-prefixed actor, action
   and detail, `store.AuditMAC`), and its head is a `legacy` checkpoint; the agent broker's rows
   are in two tables (`audit_events`, unchained, and `chain_events`, chained), which eleven of its
   store's methods read and write (the chain's walk, runs, counts, its stream's cursor). So:

   a. **The server's trail is chained always, with the library** (done, 2026-12-07). `public.audit_events` takes the
      library's columns (`on_behalf_of`, `scope`, `session_id`, `client`) and says which chain a
      row is in (none, the server's keyed chain from before, or the one trail). From the first
      start of this step every row the server writes is chained with `internal/auditchain` under
      the one trail's keys: `PAM_AUDIT_HMAC_KEY` and `PAM_AUDIT_SIGN_SEED` when set, else
      generated once into shared custody under the names the agent broker's chain uses, so that
      both programs, in one process or two, chain with one key. Its first row opens the trail and
      carries the head of the chain before it; `GET /api/audit/verify` verifies both, and
      `GET /api/audit/head` signs the one trail's head, with the signer's lineage. As built:
      migration `0081` (the columns and `chain`: 0 none, 1 keyed before, 2 the one trail),
      `store.TrailStore` (the library's store side), `store.OpenTrail` (the opening row, named
      `audit.trail_opened`, with `chain_before:<id>:<hmac>`), and `pam-server`'s `openTrail`.
      The trail's keys are the ones in custody (`audit_hmac_key`, `audit_sign_seed`); the
      settings only seed custody when it holds none, so an explicit key that differs from the
      agent broker's refuses nothing, and `PAM_AUDIT_HMAC_KEY` keeps verifying the keyed chain
      before (`"before"` in the answer). The signer's lineage came with b's first part;
      retention archives and never prunes, as it did with the chain on.
      `RunTrailContract` holds both stores to it.
   b. **The agent broker writes the one trail in `pam-server`** (done, 2026-12-07). Its primary rows and its chain's
      are rows of `public.audit_events` there: its trail's store methods over the server's, as
      its inventory is, and every reader with them (the chain's walk, runs, counts, its stream).
      Its own two tables stay as they are, verifiable, and the one trail carries its chain's
      signed head where it joins. `pam-broker` alone keeps its own trail until Phase 7.
      First part done (2026-12-07), **one signer**: the lineage that rotates the agent broker's
      head signer (the `signer_lineage` setting, a rotated seed in key custody) is
      `auditchain.Signers`, which both programs keep their chains signing under, so the server's
      `GET /api/audit/head` is signed by the signer in force and answers the lineage, as the
      agent broker's does. Second part, **the rows**: `internal/agents/store/trail` (`Open`,
      `Over`, as `inventory` for the inventory). At the agent broker's first start in `pam-server`
      the server's audit ids are lifted above both of its own tables' (`ReserveAuditIDs`, under the
      trail's lock), then one joining row (`audit.trail_joined`) names its last primary row and its
      chain's head, signed by the trail's signer; from then on its rows are the trail's, its broker
      chains with the server's chain, and every reader reads its own tables up to the join, then
      the trail from the joining row on, so a cursor walks one rising sequence. Counts (the rate,
      the budget, the risk windows), finds and runs read across the join, a run that spans it
      counted whole. `GET /api/audit/verify` answers `before`, the chain kept until the join;
      an evidence pack across the join verifies, the joining row naming the last row before it
      (`auditchain.Joins`), and so does the pack after one that ends before it. The server's store
      gained the agent broker's reads (`TrailReadStore`: the chain's walk, runs, counts, a window,
      the backlog). Until step 4 both programs' SIEM exports read the one trail.
   c. **The intent before the action** (done, 2026-12-07). Every path of the server's that opens a secret or a
      session writes its record first and does not act if it cannot, as the agent broker's calls
      do; the paths that do not yet are listed and changed, each with a test. Already so: every
      proxy's session start (before a secret is opened or a certificate minted), every vault open
      in the API (`TestVaultOpensAreRecordedFirst`), every delivery, a shared session's join, a
      graphical watch, a recording's playback. Changed, each with a test in an
      `intent_first_test.go`, the record now first and the action refused without it: an operator
      certificate (`ssh.cert_issued`, before it leaves), a watch of a text session
      (`session.monitor`, before a frame leaves), a request under the break-glass key
      (`breakglass.access`, 503 without it), an SSH `exec` through the proxy (`ssh.exec`, not
      forwarded without it), each SQL statement in both database proxies (`db.query`; without it
      the statement is not forwarded and the session ends), each WinRM command through the proxy
      (`credential.use`, `op:winrm`, as the REST endpoint writes it; before, the command ran and
      only its output was withheld), and `-rotate-kek` (`vault.kek_rotation_started` before any
      secret is opened; its rows are the one trail's, where until now they were unchained).
4. **One stream and one export** (re-planned from the code, 2026-12-07; done, 2026-12-07). The server streams its
   trail with `internal/auditfwd`. It renders each row as RFC 5424, CEF or LEEF and sends it over
   UDP, TCP or TLS. Its cursor is a setting, advanced after each write under a leader lock.

   The agent broker streams with `internal/agents/siem`. It sends OCSF batches to an HTTPS
   collector or over syslog on TLS, at least once with the row id to de-duplicate on. A lease and
   a compare-and-swap cursor in the settings make one replica the exporter. It backs off on
   failures, alerts on lag, answers `GET /api/siem/status` and records its own rows.

   The server's export (`GET /api/audit/export`) is a scoped slice (period, actor, action), as
   JSON or CSV with its digest. The agent broker's (`GET /api/audit/export?from=&to=` on its
   listener) is an evidence pack: the period's chain rows and trail rows, the arguments behind
   every call, the signed head and the lineage, signed and checked offline
   (`pam-broker -verify-export`). Of each pair the stronger wins, and the other's reach joins it:
   a. **One engine** (done, 2026-12-07). The agent broker's engine wins and moves into `internal/auditfwd`, the
      server's package of the same purpose, over a source of its own. The server's store gains
      `SwapSetting`, the compare-and-swap the lease and cursor need. The server's renderings
      (RFC 5424, CEF, LEEF) and transports (UDP, TCP, TLS) become one syslog sink with the
      agent broker's (OCSF over TLS), beside its HTTPS sink. Both programs stream with it, each
      as before: the server from `PAM_AUDIT_FORWARD_*`, the agent broker from `PAM_SIEM_*`, and
      `internal/agents/siem` keeps only what binds the engine to the agent broker's store. As
      built: `auditfwd.Exporter` (`exporter.go`), `NewSyslog` (network `tls`, `tcp` or `udp`,
      format `ocsf`, `rfc5424`, `cef` or `leef`; one connection kept between batches) and
      `NewHTTP`, `ServerSource` over the server's store, and `store.SwapSetting`. The server's
      stream keeps its own cursor (`_audit_forward_cursor`, the forwarder's) and lease
      (`_audit_forward_lease`, in place of the advisory lock) and starts at the head, as it did;
      it now also backs off, records `siem.export_failed` and `siem.export_recovered`, and alerts
      on them. The agent broker's tests run over the root engine through its binding.
   b. **One stream** (done, 2026-12-07). In `pam-server` one exporter streams the one trail, set by either
      program's settings (both at once refuse the start). Its one cursor is the agent broker's
      key, taken over from the server forwarder's when it had one. `GET /api/siem/status`
      answers from it, and the agent broker there runs no exporter of its own. `pam-broker`
      alone keeps its own until Phase 7. As built: `pam-server`'s `oneStream` builds it, after the
      agent broker's settings are read, from `PAM_AUDIT_FORWARD_*` (the server's syslog sink and
      product) or from `PAM_SIEM_*` (`program.SIEMSink`, the agent broker's product and bounds),
      starting at the trail's head when no cursor exists. `takeOverCursor` moves the forwarder's
      cursor to `siem.cursor` when that is unset and drops the forwarder's two settings. The agent
      broker takes it as `program.Options.SIEM`.
   c. **One export** (done, 2026-12-07). The evidence pack wins. It becomes the export of the one trail, scoped as
      the server's export is (period, actor, action), signed by the trail's signer. JSON and CSV
      are renderings of the same rows. The offline verifier moves to the root
      (`internal/evidence`), and `pam-server -verify-export` checks a pack as
      `pam-broker -verify-export` does. As built: `GET /api/audit/export?format=pack` on the
      server is the one trail's period (`ListChainBetween`), scoped by `actor` and `action` as the
      export always was, sealed by the trail's signer. A scoped pack is a selection
      (`Body.Scope`): the verifier checks each row's form, order, period and scope, not links
      between rows a selection left out, and the signature vouches for it. The offline check is
      `evidence.CheckFile`, which both programs' `-verify-export` run. The arguments behind an
      agent's calls stay in the agent broker's store, and the server's pack lists their digests as
      not resolved there. The one trail also names, once, the head of the chain the server's own
      broker wrote until Phase 5 (`store.JoinFrozenChain`), which stays readable as a record.

## Phase 7 — One program ✅

- One 5250 console with every screen of both.
- One configuration: the 14 settings both programs name mean one thing, and the rest keep
  their meaning.
- One binary, `pam-server`. The agent broker's binary is retired, and `agentbroker/` no longer
  exists.
- **Done when** the repository has one `cmd` for the server, one `deploy/`, one set of
  reference documents, and this roadmap's "Where it starts" table has one column.

Planned from the code on 2026-12-07, in five steps. Each leaves both programs working until the
fourth retires `pam-broker`.

1. **`pam-server` does what `pam-broker`'s flags do** (done, 2026-12-07). `-checkpolicy` (validate a policy file),
   `-merge-people` (Phase 4's consented merge of people) and `-rewrap` (convert the agent
   broker's `v1:` tokens) move into `cmd/pam-server`. `-verify-export` is both programs' since
   Phase 6, and `-genkey`, `-healthcheck` and `-version` have twins there. As built: the two
   commands' code moves into the agent broker's `program` package (`CheckPolicy`,
   `RunMergePeople`, which names the binary to run next), beside `RunRewrap`, and both binaries
   call it until `pam-broker` retires.
2. **One configuration** (done, 2026-12-07). Both programs read 16 settings: `PAM_API_KEY`, `PAM_AUDIT_HMAC_KEY`,
   `PAM_COMMAND_DENY_FILE`, `PAM_DATABASE_URL`, `PAM_DEVICE_HEADER`, `PAM_K8S_CA_FILE`,
   `PAM_LISTEN_ADDR`, `PAM_LOG_FORMAT`, `PAM_LOG_LEVEL`, `PAM_MASTER_KEY`, `PAM_REQUIRE_HTTPS`,
   `PAM_SSH_KNOWN_HOSTS`, `PAM_TLS_CERT`, `PAM_TLS_KEY`, `PAM_TRUSTED_PROXY_HOPS` and
   `PAM_USER_TOKEN_TTL_HOURS`. In `pam-server` the server's configuration reads them once, and
   the agent broker takes their values from it. Where the two meant different things, the
   server's meaning wins, and the upgrade note names each such setting. A test holds the list to the code; the agent broker's other settings keep their meaning. As
   built: `config.SharedSettings`; `pam-server`'s `takeShared`; the server reads the 16 trimmed
   of surrounding whitespace (and its booleans and integers), as the agent broker always did; the
   one difference in meaning was the bootstrap key's length, and the agent broker now follows
   the server's rule (`config.ValidateBootstrapAPIKey`: a short key on the in-memory store or
   with `PAM_ALLOW_WEAK_API_KEY`). `TestTheSharedSettingsMeanOneThing`.
3. **One console** (done, 2026-12-07). `pam-server` serves the agent broker's console and API on its own listener,
   under one path. The person is signed in once, as since Phase 4, and the 5250 main menu offers
   every screen of both programs. The agent broker's own listener serves only `/mcp`, the
   agents' door, when it is set. As built: `program.Options.Mount` hands its administration
   handler to `pam-server`, which serves it under `/agents/` behind its own access log and
   source allowlist (`api.Options.AgentBroker`). Until then `/agents/` answers 503. `/api/me`
   names `/agents/` as the console, so menu 43 opens it on the same origin, signed on as you.
   The agent broker's own listener serves `MCPHandler` alone, and archgen lists the mount as
   `ANY /agents/`.
4. **One binary** (done, 2026-12-07). `pam-broker` is retired, and with it:
   - its command and image (`ghcr.io/morandeirachema/pamv2-broker`) and its manifests;
   - the paths only it took: its own inventory, its own trail, its own stream.

   The agent broker runs in `pam-server` alone, and CI's `broker-*` jobs fold into the module's.
   As built: `program.Run` refuses to start without `pam-server`'s door, inventory, trail and
   listener (`TestRunNeedsPamServer`), and has no other path; the agent broker's `api` package
   keeps its defaults (no server door, signers of its own) for its own tests alone. The server
   refuses to migrate a database whose default schema holds the agent broker's tables, as one
   written before Phase 3 does, since `pam-broker`'s start no longer moves them:
   `pam-server -merge-people` does (`TestTheAgentBrokersOldTablesStopTheServer`). CI has eight
   jobs: the agent broker's tests run in `test`, its Postgres suites in `pgstore`, in a
   database of their own, and its image's boot check in `docker`, on the one image with the
   agent broker on; `broker-mssql` is `mssql`. The release publishes one image and the
   `pam-server` and `pam-agent` binaries: v0.1.0 is the last with `pam-broker`. The two RBAC
   examples of its manifests are `deploy/k8s/agent-broker-*.example.yaml`, naming the server's
   namespace and service account; its policy, issuers and detections stay in
   `agentbroker/deploy/` for step 5. Its exporter's tests still drive the one engine through
   `siem.New`, the engine bound to the agent broker's store, which no program runs; moving them
   to `internal/auditfwd` lets it go.
5. **`agentbroker/` is gone** (done, 2026-12-07). Its reference documents join the root's `docs/` as one set, its
   deployment examples (the policy, the issuers, the detections) join `deploy/`, and its
   `CLAUDE.md` joins the root's. This roadmap's "Where it starts" table describes the one program
   it ends as, in one column; its two-column measurements of 2026-12-04 stay in its change log.
   As built: the documents are `docs/AGENT-BROKER.md` (its README), `AGENT-BROKER-MANUAL.md`,
   `AGENT-BROKER-HOW-IT-WORKS.md`, `AGENT-BROKER-ARCHITECTURE-*.md`, `AGENT-BROKER-SECURITY-GAPS.md`
   and `MAC-MINI.md`; the two agent threat models are one, the server's agent door a section of
   it, and the two hubs are one. The examples are `deploy/agent-broker/` and
   `deploy/command-deny.example.txt`, one deny list for both halves. Every link to a moved file
   was rewritten from where it resolved, the records' link targets with them, as 0efd2f0f did;
   `CLAUDE.md` has the agent broker's map as its last section.

## After the merge

Phase 7 made one program, and on 2026-12-09 eleven packages still have the same name in
`internal/` and `internal/agents/`: `alert`, `api`, `auth`, `cmdguard`, `config`, `evidence`,
`k8s`, `logging`, `ratelimit`, `store` and `web`. Rule 3 says the merge is over when none is
left, so Phase 8 finishes it. The phases after it take, in order: the one finding the server's
self-audit keeps open (CX), a review of the merged whole once its seams stop moving, and then
the rows of the [comparison with commercial PAM](docs/SERVER.md#coverage-vs-commercial-pam-cyberark-wallix-)
that touch what the merge made one (the keys people and agents hold, sign-in, risk).

Each is planned here by what it delivers and when it is done. As Phases 3 to 7 were, each is
planned in steps from the code when it begins, and re-planned from the code when the code says
otherwise. The rules of the merge still hold: a format change ships with its migration and a
test that reads the old format, and the weaker of two copies is deleted.

## Phase 8 — One of each ✅

- **No two packages do one job.** Of each pair, the stronger wins and the weaker is deleted:
  - `cmdguard`: one deny list and one matcher for every door, the agent broker's Windows
    evasion fold (`WindowsEvasion`, `BlockedFold`) and its whole-file reload kept;
  - `k8s`: one hand-rolled Kubernetes client, serving the server's discrete operations and the
    agent broker's tools, discovery and per-call tokens (TokenRequest);
  - `alert`: one delivery of security events to a webhook, signed, bounded, never in the
    request path, carrying both halves' events;
  - `ratelimit`, `logging`: one each;
  - `auth`: the agent broker's resolver shim gives way to the server's `auth.Resolver`, whose
    types it already names;
  - `evidence`: its test helper joins the root's package.
- **The four that stay are layers, not copies.** `api`, `store`, `config` and `web` under
  `internal/agents/` are the agent broker's half of one program: its HTTP surface, its schema,
  its own settings and its console screens. Each is checked for code that duplicates the
  server's (a helper, a middleware, a parser) and that code goes; what is left does nothing the
  server's package of the same name does. `docs/ARCHITECTURE.md` says why each stays.
- **Done when** every package name both trees share is one of those four, a test holds the list
  to the tree (a fifth shared name fails it), and each merged behaviour is proven by the tests
  of both halves that proved it before.

**As built (2026-12-10), in nine steps.** (1) `evidence`: the test builder is
`internal/evidence/evidencetest`, over a record of its own, so the root imports nothing of
`internal/agents/`; the signer's hand-over action is one constant, `auditchain.ActionSignerRotated`.
(2) `ratelimit`: the server's limiter, which sweeps once per window, with the agent broker's
window of any length and `Exceeded`. (3) `logging`: the two were the same line for line. (4)
`auth`: the shim is deleted; what it added to the server's resolver are the server's options
(`internal/auth/gate.go`: `BootstrapOnly`, `NamedBootstrap`, `WholeIdentitiesOnly`, `Over`,
`Accountable`, `CapsOf`), which the server's own resolver sets none of. (5) `alert`: the agent
broker's webhook (one worker, a bounded queue, signed, JSON or cards) carries the server's alerts
too, signed with `PAM_ALERT_WEBHOOK_SECRET`, now a setting both halves read. (6) `cmdguard`: the
server's parser and matcher (no line limit, a typed empty-file error, the allow-list) with the
agent broker's `Load`, `Watch`, `WindowsEvasion` and `BlockedFold`. (7) `k8s`: the agent broker's
client (no proxy from the environment, no redirect followed, `https://host[:port]` only, a token
source per request) runs the server's get/logs/apply/delete as `Client.Run`. (8) The layers: one
rule for a client's address behind trusted proxies (`ratelimit.ClientIP`; a chain shorter than
the trusted hops reads the TCP peer, as the agent broker did), and the credential AAD, the
key-material AAD and the audit page defined once, in the server's store;
`TestOnlyTheLayersShareAName` holds the four names, and `docs/ARCHITECTURE.md` says why each
stays. (9) These documents. Left for Phase 10's review: the server's `PAM_API_KEY` stays a
permanent administrator while the agent broker's doors refuse it once an administrator exists
(`PAM_API_KEY_MODE`), and the agent broker reads no `PAM_COMMAND_ALLOW_FILE` (its `ssh_exec` and
`winrm_exec` pass the server's door, which does).

## Phase 9 — One name per person ✅

Closes CX, the server's one open finding ([self-audit](docs/SECURITY-GAPS.md#open-findings)).

- Every sign-in source (local, directory, OIDC, SAML, the proxy) names its principal in one
  canonical form, and everything kept per person (a grant, a safe membership, a second factor,
  a session limit, a proven subject in the agent broker) is found by it.
- A migration renames the people whose stored names are not canonical. Two rows that become one
  name are not merged silently: the server refuses to start until the operator chooses, as
  `-merge-people` made them choose in Phase 4, and a test reads a database written before.
- The match on the allow side and the two store queries behind "what can this subject reach"
  change together, held in step by the test that holds them now.
- **Done when** a person who signs in through a directory and through single sign-on is one
  person with one factor and one set of grants, CX is struck in the self-audit, and the admin
  guide's advice to type names in lower case is gone.

**As built (2026-12-10), in two steps.** (1) `auth.CanonicalName` (lower-case, no surrounding
spaces) is the name every sign-in source gives its principal: OIDC, SAML and an Entra token's own
name join the directory, RADIUS and a typed Entra name, which had it; the proxy resolves a token
to its row. Every API route that stores a person's name stores it so (users from the API, SCIM,
vendor onboarding and the agent broker; grants, safe memberships, label and restriction rules
naming a user; recording collection members; an agent's owner), and an audit row names what was
stored. `SubjectMatches` compares a user subject with the principal's canonical name, and
`GrantSubjects` gives the reach query that name, held in step by the test that held them before.
Migration 0082 adds `pam_name_clashes()`; 0083 renames every row that names a person and refuses
while two would become one; the agent broker's 0057 renames its agents' owners; history keeps the
names it was written with. `pam-server -one-name` lists the clashes and `-keep <spelling>`
resolves them, in one transaction. `TestOneNamePerPersonFromBefore` reads a database written at
0081. (2) These documents; CX is struck.

## Phase 10 — The merge reviewed ✅

PAMv1 called itself beta only after its roadmap was complete and self-audited. The merge
reopened the server's store, sign-in and audit trail, and no review has read the seams it made.

- A dated review of what the merge built, in the manner of the server's two: the server's agent
  door (`internal/api/agent_door.go`) and the gates it puts on every tool; the one inventory
  (`inventory.Over`, `MoveInventory`) and who can reach what through it; the one trail
  (`trail.Open`, the joining row, the intent before the action on every path); the one sign-in
  and the `/agents/` mount behind the server's listener; the shared settings; `-merge-people`
  and `-rewrap`.
- Every finding is fixed in this phase or recorded open, with what closing it takes; both
  self-audits' coverage tables gain the seams, and the agent threat model the paths that
  changed.
- **Done when** the review is in `docs/SECURITY-GAPS.md` and `docs/AGENT-BROKER-SECURITY-GAPS.md`,
  dated, and every finding has a status. Leaving alpha stays the maintainer's decision; this
  phase gives it something to stand on.

**As built (2026-12-10).** The review read nine seams (the server's agent door, the command guard
across the halves, the one sign-in, `/agents/` behind the server's listener, the shared settings,
key rotation, the one inventory, the one trail, `-merge-people`) and found four things. Two are
fixed with tests: a person's stop of a target now holds at the server's door itself (DK), and the
agent broker's `db_query` holds a statement to the server's command allow-list (DL). Two are open,
each with what closing it takes: the bootstrap key's mode differs between the two doors (DM, the
maintainer's decision, since it changes what a deployment's key does), and a KEK rotation takes
`-rotate-kek` and `-rewrap` both (DN, failing closed). The review is in
[the server's self-audit](docs/SECURITY-GAPS.md#the-merge-reviewed-2026-12-10-pamv2s-phase-10),
pointed to from the agent broker's; the agent threat model gains the two door paths.

## Phase 11 — Keys that say what they are ✅

From Tier 15 of the comparison (BeyondTrust's December changelogs, 2026-12-08).

- **An agent key a scanner can recognise.** New agent keys carry a prefix, as people's tokens
  (`pamt_`) and delegations (`pamd_`) do; the keys issued before still work (a test presents
  one), and the secret-scanning patterns PAMv2 documents cover all three.
- **A ceiling on a key's life.** A deployment sets the longest life an agent key may have; a
  key asked for beyond it is refused, and keys issued before keep theirs until rotated.
- **Tokens a person makes for themselves.** A person creates, lists and revokes their own API
  tokens, each with an expiry and never more rights than their own; an administrator sees and
  revokes them, and every step is in the trail.
- **Done when** the two rows are struck in Tier 15 (the prefix and the ceiling are one row), on
  both consoles' screens and in the API.

**As built (2026-12-10), in three steps.** (1) Every bearer is minted by one function per kind
(`auth.NewPersonToken`, `pamt_`; `auth.NewAgentKey`, `pama_`; delegations, `pamd_`), and
[deploy/secret-scanning/gitleaks.toml](deploy/secret-scanning/gitleaks.toml) recognises each, held
to minted bearers by a test; a key issued before still works. `PAM_AGENT_KEY_MAX_DAYS` refuses a key
beyond it or for ever, and a rotation sets the older key's expiry within it before the new key
exists (`store.SetAgentKeyExpiry`). (2) Personal tokens: `/api/me/tokens` for a person with a local
row, `/api/tokens` for an administrator, the server's menus 44 and 45 and the agent broker's menu 17;
each token acts as its owner with exactly their rights at both halves' doors, always expires
(`PAM_PERSONAL_TOKEN_MAX_DAYS`, default 90), stops with its owner's row, and cannot make another;
migration 0084. (3) These documents.

## Phase 12 — Sign-in depth ✅

From Tier 9 of the comparison (WALLIX, 2026-09-15). Since Phase 4 one sign-in serves both
halves, so each is done once.

- **Portal login lifetime and idle timeout**, set by the deployment, in place of a fixed 12 h.
- **A window in which a second factor is not asked again**, off by default, never for
  break-glass or an approval.
- **Admin-assisted second-factor recovery**: a single-use rescue code an administrator issues,
  audited loudly, with four-eyes where the deployment asks for it.
- **SSH public-key and FIDO2 (`sk-`) login to the proxy**, keys registered per person and
  matched before the same post-handshake gates the token passes.
- **Done when** the four rows are struck in Tier 9, each with a test that proves the old way
  still works where the deployment does not opt in.

**As built (2026-12-10), in five steps.** (1) `PAM_LOGIN_TTL_HOURS` (default 12) and
`PAM_LOGIN_IDLE_MIN` (off): the resolver refuses a full portal login unused for the timeout and
stamps one in use (`WithLoginIdle`, `TouchSession`, migration 0085). (2) Rescue codes: issued by an
administrator, never for themselves; with `PAM_MFA_RESCUE_FOUR_EYES` made only on a second
administrator's approval; used once within the hour, removing the lost factors and opening an
enrol-only session; recorded and alerted (migration 0086). (3) `PAM_MFA_REMEMBER_MIN` (off): a
browser that proved the factor is handed a token that skips it within the window, recorded as
`mfa:remembered`; break-glass, approvals and tickets always ask (migration 0087). (4)
`PAM_PROXY_PUBLICKEY_LOGIN` (off): a person's registered OpenSSH or FIDO2 (`sk-`) key signs them in
to the proxy, their row read at each login (`PersonNamed`), admitted through the same second half
of authentication as a token (`admitPrincipal`); `/api/me/ssh-keys`, menu 47 (migration 0088). (5)
These documents. Each part has a test of the deployment that sets nothing working as before.

## Phase 13 — One view of risk ✅

The server scores people's behaviour (`internal/analytics`) and the agent broker scores agents'
(`internal/agents/risk`): two engines, and nobody can see both. From Tier 15 of the comparison.

- One ranking of who holds the most privilege, people and agents together, from the one
  inventory and its grants: targets, critical ones, secrets they can open, standing or just in
  time; each entry traced to the grants and memberships that give it.
- Findings filtered by what they are: actor, signal, severity, review status, and the ATT&CK
  technique and NIST control each signal maps to.
- The administration MCP reads them, read-only, turned on by an administrator.
- Of the two scoring engines the stronger wins, and the weaker is deleted.
- **Done when** the three rows are struck in Tier 15, one console screen shows people and agents
  in one list, and one engine scores both.

**As built (2026-12-10), in five steps.** (1) One engine: the server's analytics scores agents too,
with the agent broker's signals (`http.blocked` and `k8s.blocked` as `command_blocked`;
`agent_limits`, `result_redacted`, `first_use`, `tool_failed`, each in the catalog), and the agent
broker's scorer is deleted; its risk endpoints, console, administration MCP and suspension read
the one engine over the one trail, suspension on the response score. On the way, a brokered call's
outcome, written to the chain and to the trail, was found counted twice; it counts once. (2)
Findings filtered by actor, signal, theme, technique, tactic, NIST control and review standing. (3)
`GET /api/access/ranking` and the portal's menu 48: people and agents in one list, ranked by reach
and traced to its grants. (4) The administration MCP's `pam___findings` and
`pam___privilege_ranking`. (5) These documents.

## After Phase 13

Phases 8 to 13 finished the merge and took the first rows of the comparison. On 2026-12-12 the
repository was audited again ([self-audit](docs/SECURITY-GAPS.md#the-repository-audited-2026-12-12)),
and what is open is three things: five findings no phase has closed, a list of checks that only
a real deployment settles, and the seven rows of the
[comparison with commercial PAM](docs/SERVER.md#coverage-vs-commercial-pam-cyberark-wallix-)
that had no phase. The phases below take them in that order: first what is known to be wrong,
then proof that what is built runs where it will run, then what is missing.

Each is planned here by what it delivers and when it is done, and is planned in steps from the
code when it begins. Three rules hold for all of them, beside the rules of the merge:

- **Every door.** PAMv2 has several ways to a target or a secret: the gateway and its database
  proxies, checkout and reveal, the application API, a signed certificate, and the agents' door
  with every tool behind it. A phase that adds a control, or a new kind of thing to control,
  decides it at each of them and says so in its tests.
- **People and agents.** Where a row of the comparison is about people, the phase says what it
  means for agents too, even when the answer is "nothing, and here is why".
- **Off unless set.** A deployment that sets nothing new behaves as before, and a test proves
  it, as Phase 12 did for each of its parts.

## Phase 14 — What the audits left open ✅

The five open findings of the [self-audit](docs/SECURITY-GAPS.md#open-findings), each closed
with a test that fails without its fix.

- **The bootstrap key means one thing (DM).** `PAM_API_KEY_MODE` is read by the server too, so
  under `bootstrap` the key stops at both halves' doors once an administrator exists, and under
  `always` it works at both. Which of the two an existing deployment gets when it sets nothing
  is the maintainer's decision, taken when the phase begins; whichever it is,
  `deploy/UPGRADING.md` says what a deployment's key does after the upgrade, and the start logs
  it.
- **One command rotates the KEK (DN).** `pam-server -rotate-kek` runs the agent broker's walk
  (`-rewrap`) in the same run, in one transaction per half, and refuses to finish while either
  half holds a token under the old key. `-rewrap` stays for the tokens sealed before Phase 2.
- **The ranking reads the estate once (EB).** `GET /api/access/ranking` resolves everyone's
  reach in one pass over the grants and the memberships, in place of one pass per subject; a
  test with a thousand subjects holds the number of store reads.
- **A time-boxed token boxes what it makes (EE).** A credential a person makes while signed in
  with a token that expires carries that expiry: a personal token is capped by it, and a key for
  the SSH proxy gains an expiry of its own (a column, its migration, and a test that reads a key
  registered before). A person who signs in through a directory or single sign-on is not held
  to the expiry of a row's token they never used.
- **The gate checks the Go the image is built with (EF).** `toolchain go1.27.5` and
  `golang.org/x/net` v0.64.0, both build images re-pinned, and a test that holds the Go inside
  each Dockerfile's build image to the module's toolchain line, so a green vulnerability gate
  is a statement about the binary a release ships.
- **Done when** `docs/SECURITY-GAPS.md` lists no open finding, each of the five is in its index
  of fixed ones with the test that holds it, and the release that carries them names all five
  in its notes.
- **Shipped (2026-12-13).** The maintainer chose `bootstrap` for an existing deployment: the
  bootstrap key stops at both halves' doors once a person with the admin role exists, and
  `PAM_API_KEY_MODE=always` keeps it at both (`TestTheBootstrapKeyMeansOneThing`). `-rotate-kek`
  runs the agent broker's walk and finishes only when no token of either half is under the old
  KEK (`TestOneRotationMovesBothHalves`). The ranking reads the estate once
  (`TestTheRankingReadsTheEstateOnce`). A personal token and an SSH key made with an expiring
  token end with it, migration 0091 (`TestATimeBoxedTokenBoxesWhatItMakes`,
  `TestAnExpiredKeySignsNobodyIn`, `TestAKeyRegisteredBeforeExpiries`). Go 1.27.5 and
  `golang.org/x/net` v0.64.0 in the module and both build images
  (`TestTheBuildImagesAreTheToolchain`). `CHANGELOG.md` names all five under `[Unreleased]`, for
  the release that will carry them.

## Phase 15 — Run where it will run ✅

Two audits ended with the same sentence: not run on a real deployment. One of them had found a
migration that stopped every existing deployment from starting, which CI had passed. This
phase runs what [docs/MAC-MINI.md](docs/MAC-MINI.md) lists, on real software, and builds
nothing new unless a run finds a defect.

- **The upgrade.** A populated v0.1.1 `pam-server` with the agent broker on (people in
  capitals, an agent whose owner is in capitals, grants, a second factor) upgrades to `main`:
  every migration applies, every person signs in under the one spelling, the agent still acts
  for its owner, and two accounts that differ only in capitals stop the start until
  `-one-name` resolves them.
- **The databases of before.** An agent broker's database written before Phase 3 becomes the
  one (`-merge-people`, then `pam-server` with `PAM_POLICY_FILE`), and the dump and restore of
  `deploy/UPGRADING.md` moves a populated one into the server's.
- **Real clients and servers.** An OpenSSH client signs in to the proxy with a registered key
  and is refused with `ssh-rsa`; SCIM from a real provider updates and deactivates a person
  created in capitals; `PAM_MSSQL_TLS=verify` and `strict` run against a SQL Server with a
  certificate of its own; a `k8s_token_request` credential mints a token per call on a real
  cluster and the cluster's audit log names it.
- **What CI can learn from it.** Each run that can be a CI job becomes one (the upgrade from the
  last release's image first, since that is the defect CI missed), and
  [docs/MAC-MINI.md](docs/MAC-MINI.md) shrinks to what still needs a machine of its own.
- Not in this phase, because it needs what the maintainer does not have: a FIDO2 key at the
  proxy, and a workload sign-in with a token from a real Entra ID tenant. Both stay listed.
- **Run on 2026-12-12** ([record](docs/TEST-RUN-2026-12-12-MACOS.md)): the upgrade from the
  v0.1.1 image, both databases of before, OpenSSH at the proxy, `PAM_MSSQL_TLS=verify` and the
  per-call tokens on a real cluster pass. They found three defects, each fixed with a test: a
  second factor enrolled under capitals stopped opening after the upgrade, `pam-server` could not
  keep a `k8s_token_request` credential, and a v0.1.0 database's `v1:` keys stopped the start
  without naming `-rewrap`; the upgrade guide's procedure for a database beside a server is
  rewritten. Left: `strict` (SQL Server on Linux refuses TDS 8.0 connections), SCIM from a real
  provider, the agent broker's chain from before such a move (its keys share the server's names,
  a decision), the CI jobs, and the release.
- **CI since 2026-12-13.** Every run a runner can do is a job (`real-software`, and a step of
  `mssql`; `.github/scripts/real-software/`), and the decision is taken: `pam-server
  -carry-chain-key` carries the agent broker's chain key across a move, and its chain from before
  verifies there.
- **Shipped (2026-12-13).** Two checks need what no runner and no machine here has, and moved to
  the open items below by the maintainer's decision, beside the FIDO2 key and the Entra ID
  token: `PAM_MSSQL_TLS=strict` against SQL Server on Windows, and SCIM from a real provider's
  tenant. The release that carries Phases 8 to 15 is v0.2.0, tagged on 2026-12-13 on the commit
  that pins every manifest.
- **Done when** every box of [docs/MAC-MINI.md](docs/MAC-MINI.md) is ticked with its date or
  has become a CI job, every defect a run found is fixed with a test, and a release carries
  Phases 8 to 15. Tagging it is the maintainer's call.

## Phase 16 — Groups as grant subjects ✅

From Tier 9 of the comparison (WALLIX Bastion's user groups and target groups). A grant
names a person, a role or an agent; a directory's groups map onto the four roles and nothing
else, so "the DBAs reach the databases" is one grant per DBA.

- A grant and a safe membership take a **group** as their subject. A person's groups are the
  ones on their row (the approver groups of Phase 4) and the ones their
  sign-in asserted (a directory's, an OIDC or SAML claim), kept with the session and read at
  every use, so leaving a group at the directory ends the reach at the next sign-in, and
  `POST /api/identity/reconcile` ends it sooner.
- One spelling per group, as Phase 9 gave people, and one vocabulary: the groups a policy
  rule's `approvers:` admits are the same groups.
- Every question about reach answers for groups too: the connect gates and the two store
  queries behind "what can this subject reach" (held in step by the test that holds them), the
  access review, the certification campaigns, the privilege ranking, which traces a person's
  reach to the group that gives it, and deny rules, which can name a group.
- For agents: an agent is still granted by name or by the agent role. A group of people never
  matches an agent, as a person's grant never does (Phase 5).
- **Done when** the row is struck in Tier 9, a person who joins a group at the directory
  reaches its targets at their next sign-in and loses them when they leave it, with no grant
  written for them, and a deployment with no group grant decides every connection as before.
- **Shipped (2026-12-13).** `subject_type: group` on grants, safe memberships, label and
  restriction rules; `sessions.groups` (migration 0092) from every sign-in source;
  `auth.CanonicalGroup`; reconciliation revokes a sign-in that asserts a group left
  (`auth.DirectoryGroups`). Held by `TestAGroupGrantFollowsTheDirectory` (the API, the ranking,
  reconciliation), `TestAGroupOpensASession` (the SSH proxy, a deny rule, no group grant as
  before), `TestARuleNamesAGroup`, `TestApproversInOneSpelling` and `TestGroupsFromBefore`.

## Phase 17 — The record, searched and kept ✅

From Tier 9 of the comparison (search of past sessions by metadata), and from what Phase 6 left
behind: the trail is chained always, so `PAM_AUDIT_RETENTION_DAYS` archives aged rows and
deletes none, and the table only grows.

- **One search of what happened.** Past sessions are found by who, target, protocol, window,
  outcome and whether a recording exists; people's sessions and agents' runs answer the same
  query and show in one list, as Phase 13 did for risk. The audit list takes the same filters
  and pages, in place of a limit alone.
- **Indexed, not scanned.** The search reads session rows the store keeps (a migration builds
  them for the sessions already in the trail, with a test that reads a trail written before),
  not the trail from its start.
- **Retention the chain allows.** The worker cuts the trail behind a signed anchor: a row that
  names the head of what was archived, as the trail's first row names the chain written before
  it. `GET /api/audit/verify` verifies from the anchor, `pam-server -verify-export` verifies an
  archive against it, and the cut runs only after the archive succeeded, as today.
- An auditor's read: `read_audit`, every search a row of the trail, and a person without it
  finds only their own sessions.
- **Done when** the row is struck in Tier 9, one console screen lists people's sessions and
  agents' runs under one filter, and a trail cut by retention verifies from its anchor while a
  deployment that sets no retention keeps every row.
- **Shipped (2026-12-13).** `GET /api/history` and menu 49 over `session_index` (migration 0093,
  built from the trail at the first start, kept in the append's transaction); `GET /api/audit`
  filtered and paged; the cut behind a signed anchor (`audit.trail_cut`, `audit_anchor`,
  migration 0094, `auditchain.Anchored`, `Chain.SignAt`). Held by `TestOneSearchOfWhatHappened`,
  the store contract's `sessionIndexContract` and `auditQueryContract`,
  `TestTheIndexIsBuiltFromATrailWrittenBefore`, `TestTheTrailIsCutBehindItsAnchor` (the archive
  verifies offline against its head, a forged anchor does not, no retention keeps every row) and
  `TestTheTrailIsCutOnPostgres`.

## Phase 18 — One account, many targets ✅

From Tier 9 of the comparison (WALLIX Bastion's global domains). A credential belongs to one
target. A domain account that signs in to two hundred servers is two hundred credentials, kept
equal by a credential group; the account itself is not modelled.

- A **shared account**: vaulted once, attached to many targets, opened just in time at each,
  and rotated once, where it lives (the directory, or the one host that owns it).
- The vault's AAD binds a secret to its target and credential row
  (`store.CredentialAAD`). A shared account is sealed under an AAD that names the account, by
  the same one function on both sides; the format change ships with its migration and a test
  that opens a credential sealed before.
- Every door decides it: the gateway and both database proxies, checkout and reveal, the
  application API, the agents' door (`AdmitIDs`, `usableCredentials`), rotation, reconcile and
  discovery, credential dependencies. A grant still names a target: holding the account at one
  target opens it at no other.
- A credential group whose members are one account on many targets can be made a shared
  account, with the operator's consent and a plan shown first, as `-merge-people` did.
- **Done when** the row is struck in Tier 9, one rotation changes what two targets inject, a
  person granted one of them cannot use the account at the other, and an agent's call through
  the door opens it under the same rule.
- **Shipped (2026-12-13).** `SharedAccount` and `SharedAccountStore` (migration 0095:
  `shared_accounts`, `credentials.shared_account_id`), each attachment a credential on its target
  whose secret is the account's; `store.SharedAccountAAD` and `store.SecretAAD`, the one function
  every door (the gateway and the database proxy's `jitDecrypt`, checkout and reveal, the
  application API, the agents' door and every agent broker tool, rotation, reconcile, account
  scans, versions, forensics) opens a credential under; `/api/shared-accounts`, menu 50; a
  rotation through any attachment runs at the account's home (`rotationAtHome`), and the agent
  broker's `rotatable` refuses one; `-rotate-kek` walks accounts as a sixth kind;
  `POST /api/credential-groups/{id}/share`, plan first, then `AdoptCredential`. Held by
  `TestOneAccountManyTargets` (one rotation, asked through one target, runs at the home and
  changes what an agent's calls inject at two targets; the agent cannot use it at a third),
  `TestASharedAccountAtTheGateway` (two real sshds that accept only the account's password; a
  person granted one cannot use it at the other; one rotation changes what both inject),
  `TestAGroupBecomesASharedAccount`, the store contract's `sharedAccountContract`,
  `TestRotateVaultKEKSharedAccounts` and `TestACredentialSealedBeforeSharedAccounts`.

## Phase 19 — Certificates at the door ✅

From Tier 9 of the comparison (X.509 client-certificate login). `PAM_DEVICE_HEADER` binds a
device and authenticates nobody; a person with a smart card has nowhere to present it.

- **A person's certificate signs them in** to the console and the API on the server's own TLS
  listener: a client CA the deployment names, the certificate's subject or SAN mapped to one
  person in the one spelling, revocation by a CRL file re-read as it changes, and expiry read
  at every request. It is a sign-in source beside the others: the same second half (lock,
  deactivation, IP allowlist, device binding), and a deployment chooses whether it also
  satisfies the second factor.
- **An agent's certificate signs it in** at the agents' door: an X.509-SVID from an issuer the
  policy file declares `spiffe:`, beside the JWT-SVIDs it verifies today, bound to an agent as
  those are, and recorded on every row as `proof:mtls`.
- Behind a proxy that terminates TLS, a certificate is taken from a header only from a trusted
  hop (`PAM_TRUSTED_PROXY_HOPS`) and only when the deployment says so; otherwise the header is
  ignored, and a test presents one.
- **Done when** the row is struck in Tier 9, a revoked certificate is refused at its next
  request, and a deployment that names no client CA asks no client for a certificate.
- **Shipped (2026-12-13).** `internal/clientcert` (the CA pool, a CRL re-read when its file
  changes and refusing everything when it cannot be read or is stale, `cn`/`email`/`dns` names,
  `FromRequest`); `PAM_CLIENT_CA_FILE`, `PAM_CLIENT_CRL_FILE`, `PAM_CLIENT_CERT_NAME`,
  `PAM_CLIENT_CERT_MFA`, `PAM_CLIENT_CERT_HEADER`; `POST /api/login/certificate`;
  `sessions.cert_sha256` (migration 0096) held at every request by `sourceGates` and, at the
  agent broker's console, by `Options.CertificateStill`; both proxies refuse such a token. For
  agents: `spiffe: {x509: true}`, `jwtid.VerifyX509SVID`, `agentid.JWTVerifier.VerifyX509`,
  `proof:mtls`, `caller.proof: mtls`, `parked_calls.proof` (the agent broker's migration 0058).
  Held by `TestACertificateSignsAPersonIn` (no client CA asks nobody; a revoked certificate is
  refused at its next request), `TestACertificateHeaderOnlyFromATrustedHop`,
  `TestACertificateIsBelievedUntilItIsNot`, `TestAHeaderIsReadOnlyWhenTheDeploymentSaysSo`,
  `TestACertificateSignInOpensNoSession` and `TestAnX509SVIDAtTheAgentsDoor`.

## Phase 20 — Secrets that survive the PAM ✅

From Tier 10 of the comparison (credential escrow export). A database backup carries the vault,
and opening it needs the KEK and a running PAMv2: the day both are gone, so is every password.

- **An escrow export**: on a schedule, every current secret sealed to a recipient's public key
  the deployment names, written to a directory (a WORM mount, as the retention archive), never
  mailed. The private half is not PAMv2's to hold: PAMv2 can write an export and cannot read one.
- Opened offline by a command that needs only the file and the private key, and that says which
  secret is which without a database.
- Each export is a row of the trail before it is written (how many secrets, for which key, the
  file's digest) and an alert; a failed export is an alert too. Secrets a deployment marks as
  never leaving (an SSH CA's key, a credential with no stored secret) are not in it, and the
  export says which it left out.
- For agents: the credentials the agents' door opens are the one inventory's, so they are in
  the same export; the agent broker's own sealed state (call outcomes, retained results) is
  history, not a secret to recover, and is not.
- **Done when** the row is struck in Tier 10, a test restores every secret of an export with
  nothing but the file and the key, and a deployment that names no recipient writes nothing.
- **Shipped (2026-12-13).** `internal/escrow` (`Gather` over the one inventory and the shared
  accounts, `Seal` and `Open`: AES-256-GCM under a key wrapped by RSA-OAEP-SHA256, the header
  authenticated with it, standard library only); `api.RunEscrowWorker` (`pam_esc` leader lock,
  `escrow.export` before the file, `escrow.export_failed`, alerts); `pam-server -open-escrow`;
  `PAM_ESCROW_RECIPIENT_FILE`, `PAM_ESCROW_DIR`, `PAM_ESCROW_INTERVAL_HOURS`,
  `PAM_ESCROW_EXCLUDE`. Held by `TestAnExportRestoresEverySecret` (every secret back from the
  file and the key, a shared account once, the left-out listed, the digest recorded, no
  recipient no file), `TestAnExportOpensOnlyWithItsKey` and
  `TestOpenEscrowNeedsOnlyTheFileAndTheKey`.

## Phase 21 — Tunnels to what speaks no protocol PAMv2 knows ✅

From Tier 10 of the comparison (WALLIX's Universal Tunneling). The gateway forwards a port only
to the host of the SSH target a person is connected to (`ssh -L`), and an appliance that
speaks its own protocol on its own port is not a target at all.

- A **`tcp` target**: a host and a port, reached through the gateway by a forwarded port after
  the same sign-in and the same gates as a session (grant, approval, time window, reason,
  per-session MFA), with no credential injected, because PAMv2 does not speak the protocol.
- Recorded as what it is: the connection's start and end, its two byte counts, and, when the
  deployment asks, the bytes themselves as a `.pcap` sealed and chained like a recording, with
  a size ceiling that ends the session rather than drop silently.
- Supervised like a session: listed while it is open, killed by the same route, ended by the
  grant's expiry and the idle timeout.
- For agents: no tool opens a raw tunnel. A call is a discrete operation with a result the
  agent broker can bound and redact, and a byte stream is neither; the agent threat model says so.
- **Done when** the row is struck in Tier 10, a test reaches an in-process server that speaks a
  made-up protocol through the gateway and reads its capture back, and a person with no grant
  on the target cannot open the port.
- **Shipped (2026-12-13).** The `tcp` protocol (`api/targets.go`, no credential or shared
  account on one, `secretTypeFitsProtocol`); `lookupTargetCred`'s placeholder, admitted by every
  gate and decrypting nothing; `proxy/tcptunnel.go` (`serveTCP`: the target's own host and port
  only, no shell, a registered session with its deadline and idle clock, `session.end sent:
  received:`); `proxy/pcap.go` (LINKTYPE_RAW, synthesized IPv4/TCP, the recording sealer and
  chain, `errCaptureFull`); `PAM_TCP_CAPTURE`, `PAM_TCP_CAPTURE_MAX_MB`. Held by
  `TestATunnelToWhatSpeaksNoProtocol` (an in-process server of a made-up protocol, reached and
  its capture read back; no grant, no port; the ceiling ends the session),
  `TestATCPTargetHoldsNoCredential` and `TestNoToolOpensATunnel`.

## Phase 22 — A FIPS build ✅

From Tier 8 of the comparison (Teleport's FIPS binaries). The Go toolchain carries a FIPS 140-3
cryptographic module of its own, and nothing in PAMv2 says which of its algorithms stay
outside it.

- **A second build of the same source**, made with the toolchain's FIPS module and run in its
  enforcing mode: an image tag and a binary of their own from the same release, signed and
  attested as the others are.
- **An inventory first.** Every algorithm PAMv2 uses, by where it is used
  ([protocols and cryptography](docs/PROTOCOLS-AND-CRYPTO.md)), marked approved or not, and for
  each that is not, what the FIPS build does: an SSH key exchange or cipher it does not offer, a
  TOTP it verifies only if the module allows HMAC-SHA-1 there, an NTLM or RADIUS exchange
  (MD4, MD5) it refuses with a message that names the reason. What is stored must read the
  same in both builds (the vault's AES-256-GCM, the trail's HMAC-SHA-256 and Ed25519), so a
  database moves between them, and a test moves one.
- CI runs the whole suite under the FIPS build; a test that needs a refused algorithm says so
  and is skipped there by name, not by failing.
- This is a build with a validated module, not a validated product: the documents say which
  module, which certificate, and that PAMv2 itself holds none.
- **Done when** the row is struck in Tier 8, `pam-server -version` says which build it is, and
  the FIPS image starts, signs a person in, opens a session and verifies its trail in CI.
- **Shipped (2026-12-13).** `GOFIPS140=v1.0.0` (the Go Cryptographic Module v1.0.0, CMVP #5247),
  enforcing by itself (`cmd/pam-server/fips_enforced.go`); `internal/fips` (`Build`, `SSH` in
  RFC 9212's CNSA order, `TLS` and `Groups`, `Refuse`, `HMACKeyTooShort`) and `fipstest`;
  `internal/aesgcm` for every AES-GCM envelope, in the same bytes; TOTP, RADIUS, PostgreSQL MD5,
  WinRM NTLM and short HMAC secrets refused by name; the WebSocket handshake outside
  enforcement; the inventory in [docs/FIPS.md](docs/FIPS.md), with the cipher profile both
  builds serve (NSA's guidance on obsolete TLS, RFC 9151, RFC 9212, the hybrid post-quantum
  groups); CI's `test` job runs the suite again in enforcing mode, and `real-software` runs
  `fips-image.sh`; the release publishes `<version>-fips` and `pam-server-fips`. Held by
  `TestATokenMovesBetweenBuilds`, `TestBothFormsReadEachOther`, `TestTheTLSProfile`,
  `TestSSHInTheFIPSBuild`, `TestBuildInfo` and the FIPS image's run.

## After Phase 22

Every phase planned on 2026-12-12 has shipped, and v0.3.1 carries the fixes of a review of the
last six. On 2026-12-15 the comparison was read again
([Tier 16](docs/SERVER.md#tier-16--beyondtrusts-maintenance-releases-december-2026-2026-12-15)),
and what is open is three things: one row of the comparison, three proofs that
[docs/EXTERNAL-INFRA-GAPS.md](docs/EXTERNAL-INFRA-GAPS.md) holds for want of real software a
runner can now start, and five of the capabilities the self-audit lists as
[deferred](docs/SECURITY-GAPS.md#deferred-capabilities) that can be built and proven with no
account this repository does not have. The phases below take them in the order of
[After Phase 13](#after-phase-13): what is known to be untrue, then proof, then what is
missing, the smallest first.

The three rules of After Phase 13 hold for all of them: every door, people and agents, off
unless set. A fourth is the rule of the external-infrastructure list, made a rule of the plan:

- **Proven on the real thing.** A phase that speaks a protocol to software PAMv2 did not write
  is done when CI runs it against that software, as Phase 15 made the runs on real software a
  job. A stand-in written here proves the code agrees with its author's reading of the
  protocol, and no more.

## Phase 23 — Groups from the provider ✅

From Tier 16 of the comparison (Password Safe's SCIM takes groups and their members). Since
Phase 16 a group is a grant's subject, and a person's groups are what their sign-in asserts
and what is on their row. The row's are written once, when the agents' console creates the
person. No API changes them after, and SCIM does not set them: a person who signs in with a
token, or whose provider puts no groups in its claim, has only groups nobody can correct, and
one who leaves a group keeps it for as long as their row lives.

- **SCIM `/scim/v2/Groups`.** A provider creates, reads, changes and deletes groups and their
  members (RFC 7643 and 7644, in the shapes Entra ID and Okta send), and the service provider
  configuration says so. A membership it pushes is a group of the person's row, in the one
  spelling of Phase 16 (`auth.CanonicalGroup`).
- **An administrator can change a row's groups too**, through the API and both consoles, and
  each change is on record with who made it and what it was.
- **Two updates at once both hold**, the defect Password Safe 26.3.2 fixed: a test sends two
  changes to one group together and finds both.
- **What a SCIM key may do grows**, from who exists to who is in a group a grant names. So a
  key manages groups only when it was made for that, it still cannot touch a privileged
  person (`scimInScope`), and a group gives no role: roles stay with the role map.
- **Leaving a group ends what it gave at the next request**, at every door a group is read
  (the console and API, the SSH gateway and the database proxies, checkout and reveal, a
  signed certificate). The phase decides what happens to a session already open, and says it.
- For agents: a group never holds an agent, and SCIM refuses one as a member. The groups a
  policy rule's `approvers:` admits are the same groups, so a provider's group can say who
  approves an agent's call. Four-eyes is unchanged.
- A change to how a row's groups are stored ships with its migration and a test that reads a
  row from before.
- **Done when** the row is struck in Tier 16, a person the provider puts in a group reaches
  its targets with no new sign-in and no grant written for them and loses them when taken
  out, the admin guide's account of who is in a group is true, and a deployment whose SCIM
  keys manage no groups decides every connection as before.
- **Shipped (2026-12-15).** `/scim/v2/Groups` (create, read, replace, patch, delete, in the
  requests Entra ID and Okta document) and `GET /scim/v2/ResourceTypes`; `scim_groups` and
  `scim_keys.manage_groups` (migration 0099; how a row's groups are stored did not change, and
  `TestProviderGroupsFromBefore` reads a database from before it);
  `PUT /api/users/{id}/groups`, and `9=Groups` on the users screen of both consoles (the
  agents' console changes the people it provisions, `PUT /agents/api/users/{id}/groups`);
  `store.UpdateUserGroups`, which changes a row while it holds it; `user.groups_changed`,
  `scim.group_create`, `scim.group_update`, `scim.group_delete`. Decided here:
  - **A key for groups is an administrator's to mint.** It gives any group to anybody it
    manages, and whoever holds `manage_users` without being an administrator gives only the
    groups they are in.
  - **A group's name does not change**, as a person's does not: it is what a grant names, so a
    rename is a delete and a create. A group named as a role or a profile is refused, at SCIM
    and at both consoles, because a rule's `approvers:` admits roles and groups in one list.
  - **A request is read whole before anything is written.** One member the key may not touch
    (a privileged person, an agent, nobody) changes nobody.
  - **Leaving a group takes it from the row, from what the last sign-in asserted and from the
    sign-ins still open**, the tokens made from them included, so it ends at the next request
    at every door. The provider's word counts again at the person's next sign-in.
  - **A session already open** through a target the person no longer reaches is ended
    (`session.killed … reason:groups-changed`), on every replica, and one through a target
    they still reach stays. The reach is read before and after the change, so joining a group
    a deny rule names ends a session too. What had already left is not recalled: a secret
    checked out ends at its check-in or its expiry, and a certificate already signed at its
    own.
  - **The requests are the ones the two providers document.** A real tenant is still an
    [open item](#open-items-carried-over), as Phase 24 says.

  Held by `TestAProviderPutsAPersonInAGroup`, `TestAScimKeyManagesGroupsOnlyWhenMadeForIt`,
  `TestScimGroupsCannotTouchAPrivilegedPerson`, `TestAGroupNeverHoldsAnAgent`,
  `TestAGroupGivesNoRole`, `TestTwoUpdatesAtOnceBothHold`,
  `TestAnAdministratorChangesARowsGroups`, `TestLeavingAGroupEndsWhatTheSignInAsserted`,
  `TestADelegateGivesOnlyGroupsTheyHold`, `TestASessionOpenWhenAGroupIsLeft`,
  `TestLeavingAGroupClosesEveryDoorOfTheAPI`, `TestLeavingAGroupClosesTheGateways` (SSH,
  PostgreSQL, SQL Server), `TestAGroupGivenLaterApproves` and both stores' contract suites.

## Phase 24 — Proof on real software, second round ✅

Phase 15 made every run a runner could do a CI job. Three rows of
[docs/EXTERNAL-INFRA-GAPS.md](docs/EXTERNAL-INFRA-GAPS.md) were not among them, and the
software each needs is already in CI or one step from it.

- **The server's SQL Server gateway against a real SQL Server.** `internal/tds` is proven
  against a stand-in written here, its codec pinned to bytes taken from the specification. CI's
  `mssql` job already starts SQL Server 2022 for the agent broker's `db_query`. The gateway
  joins it: a person's session that logs in with the vaulted password alone, a batch, its
  statement in the trail, a statement the command rules refuse.
- **The browser extension in a real Chromium.** Its decisions are tested under node with a
  stand-in browser. In a real one: a click made by the page's own script fills nothing, an
  unmapped site and an `http` page of a mapped one show no button, a frame inside a mapped page
  is not filled, and a real click fills.
- **External Secrets Operator on a real cluster**, the one `real-software` already starts for
  the per-call Kubernetes tokens: an `ExternalSecret` reaches `SecretSynced`, the value lands
  in a `Secret`, a rotation arrives after the refresh interval, and revoking the grant leaves
  the `Secret` in place.
- A defect a run finds is fixed in this phase with a test that fails without the fix, as
  Phase 15's three were.
- For agents: nothing new. The agent broker's tools already run against real software in the
  `mssql`, `pgstore` and `real-software` jobs.
- **Done when** the three rows are struck in the external-infrastructure list and each run is
  a step of CI on every push. What no runner has (SQL Server on Windows, a SCIM provider's
  tenant, a token from a real Entra ID tenant) stays in the open items.
- **Shipped (2026-12-16).** Three runs, each a step of CI, and what each found:
  - **The SQL Server gateway** (`TestMSSQLGatewayLive`, CI's `mssql` job): `go-mssqldb` signs
    in at the gateway with a PAM key and the gateway logs in to SQL Server 2022 with a password
    only the vault holds. Batches, parameterised calls, a transaction, a result of many
    packets, the server's own error, each statement in the trail, and a refused statement, as
    a batch and inside a parameterised call, that never arrives. **Found: no real client had
    ever signed in at the gateway.** It answered a client's PRELOGIN in a PRELOGIN packet; a
    server answers it in a tabular-result one (MS-TDS 2.2.4.1) and a real driver refuses
    anything else. The client written beside the gateway for its tests never looked.
    `TestARealDriverAtTheGateway` holds it on every machine, with the real driver and the
    package's stand-in server.
  - **The browser extension** (`extension-chromium.sh`, CI's `real-software` job): loaded
    unpacked into the runner's Chrome over the DevTools pipe, configured through its own
    settings page, in front of login forms served over https and http with a `pam-server`
    behind it. The four checks of the plan hold, and a site mapped as `http://` on purpose is
    filled. Found nothing wrong; a copy of the extension without its `isTrusted` check fails
    the three checks it should.
  - **External Secrets Operator** (`external-secrets.sh`, the same job): the operator
    installed from its own chart on a kind cluster, `deploy/k8s/eso` applied as written, a
    `pam-server` serving TLS from a CA the cluster is given, and a rotation on a real OpenSSH
    target. **Found: the manifests as documented never synced.** The operator's webhook
    provider reads a Secret only when it carries `external-secrets.io/type: webhook`, which
    neither the manifest nor the README's commands gave the application key's Secret, and the
    manifest's placeholder Secret overwrote the real key. **Corrected: what a revoked grant
    does.** This entry said it leaves the Secret in place and the directory's README said the
    operator removes it. Both are true of one setting each: the operator keeps the Secret by
    default (`deletionPolicy: Retain`) and removes it with `deletionPolicy: Delete`. The run
    checks both, and the README says which is which.

  For agents nothing changed, as planned. Not a control at a door: nothing to decide there.

## Phase 25 — Checkpoints that leave the building ✅

From the self-audit's deferred capabilities. The chain catches an edit, a reorder and a
deletion in the middle. A deleted tail leaves a shorter chain that still verifies, and what
catches it is a signed head someone kept outside the database. Today that someone is a
scheduled `curl` the operator writes; a deployment that never wrote one finds out when it is
too late to have.

- **On a schedule, `pam-server` writes the signed head and its lineage outside the
  database**: to a directory, as the escrow export of Phase 20 does, from one replica at a
  time, and onto the SIEM stream when there is one.
- **The exported heads are read back.** `GET /api/audit/verify` and the start check the trail
  against the newest head they can read, and a trail that no longer reaches it is said in the
  answer, in an alert and in a metric. Whether the start refuses is decided when the phase
  begins, and written in the upgrade guide.
- **Retention still cuts.** A head exported before an anchor (Phase 17) verifies against the
  anchor, and a test cuts a trail and checks an older head.
- An exported head is checked offline, as an evidence pack is (`pam-server -verify-export`):
  with the file and a trusted key, and without the server.
- For agents: nothing separate. Since Phase 6 the agent broker's rows are the trail's rows,
  and one export covers both.
- This is not a control at a door, so the every-door rule has nothing to decide here, and the
  phase says so in its record.
- **Done when** a test deletes the newest rows of a trail and the loss is found from the
  exported file alone, the item is struck from the deferred list, and a deployment that sets
  no export directory behaves as before.
- **Shipped (2026-12-16).** `PAM_AUDIT_CHECKPOINT_DIR` and `PAM_AUDIT_CHECKPOINT_INTERVAL_MIN`
  (60); `internal/checkpoint` (the file, written once, and the offline check);
  `auditchain.Chain.Reaches`; `api.RunCheckpointWorker`, under a leader lock;
  `audit.checkpoint`, `audit.checkpoint_unreached`, `audit.checkpoint_failed`;
  `pam_audit_checkpoints_total`, `pam_audit_checkpoint_unreached_total`,
  `pam_audit_checkpoint_last_id`; `pam-server -verify-checkpoints FILE|DIR -trust KEY`.
  Decided here:
  - **The start does not refuse.** A trail that does not reach its newest checkpoint is
    reported at start and at every verification (`409`), and the server runs: a restore
    from a backup leaves the trail rightly behind the directory, and refusing would give
    whoever can delete rows a way to take the PAM down. In the
    [upgrade guide](deploy/UPGRADING.md).
  - **The row is compared, not its id.** The floor `GET /api/audit/verify?min_last_id=`
    already took passes again once rows written after a deletion reach the lost ids;
    `Reaches` asks for the row the head names, with the HMAC it names.
  - **The SIEM stream carries the head because the trail does**: each checkpoint is first
    a row, `audit.checkpoint`, with the signed head in it.
  - **An idle trail writes nothing.** The one row since a checkpoint is the row that
    recorded it.
  - **A head from before a retention anchor reads `cut`**, not lost; one at the anchor
    must name the anchor's HMAC.
  - **Only this server's signers are believed** when a file is read back, by the lineage
    the server holds and not the file's own.

  Not a control at a door, so nothing was decided at one; for agents nothing separate, the
  agent broker's rows being the trail's. Held by `TestADeletedTailIsFoundFromTheCheckpoint`
  (the done-when: the chain still verifies, and the loss is found by the verification, by
  the next pass and offline), `TestRetentionStillCuts`,
  `TestACheckpointThatCannotBeWritten`, `TestTheCheckpointWorkerRuns`,
  `TestReachesAHeadKeptOutside` and `TestCheckpointsAreCheckedOffline`.

## Phase 26 — A rotation tells who depends on it ✅

From the self-audit's deferred capabilities. When a secret rotates PAMv2 updates the
dependents it was told about, itself. Anything else that holds a copy, a pipeline or a
configuration system, learns at its next read, or at its next failure.

- **A signed notice to each subscribed address when a credential rotates**: which credential
  (its id, its target, its account), when, and what started it. Never the secret, and never its
  sealed form.
- **Every rotation, whatever started it**: the schedule, a check-in, an administrator, a
  credential group, a shared account at its home (Phase 18), and the agent broker's
  rotations. A test names each path and waits for its notice.
- **Delivery that survives a restart.** The notice is written with the rotation, sent by one
  replica, tried again with a growing wait, and its delivery or its giving up is in the trail.
  A subscriber that is down delays its notice and never the rotation.
- **Who subscribes.** An administrator, by target or label. The phase decides what an address
  must pass before PAMv2 will call it, and the signature is one a receiver verifies with a
  secret it shares with PAMv2, as it verifies an alert.
- For agents: an agent cannot subscribe, and learns nothing new. It never held the secret.
- **Done when** an in-process receiver gets one verified notice for each path a rotation can
  take, a receiver that is down gets its notice after it returns, the item is struck from the
  deferred list, and a deployment with no subscription sends nothing.
- **Shipped (2026-12-16).** `rotation_subscriptions` and `rotation_notices` (migration 0100);
  `store.RotationNoticeStore` and `store.WithRotationCause`; `internal/rotationnotice`;
  `POST`/`GET`/`DELETE /api/rotation-subscriptions`, `GET /api/rotation-notices`, menu 51;
  `api.RunRotationNoticeWorker`; `rotation.subscription_create`,
  `rotation.subscription_delete`, `rotation.notice_delivered`, `rotation.notice_gave_up`.
  Decided here:
  - **What an address must pass** is the operator's word: the host is one of
    `PAM_ROTATION_NOTICE_HOSTS`, the scheme is https, the address holds no credentials, the
    certificate verifies (`PAM_ROTATION_NOTICE_CA` for a private authority, and no switch to
    turn verification off), and a redirect is not followed. Asked at the subscription and
    again before every notice. With the list unset the feature is off.
  - **Who subscribes** is an administrator, not whoever manages credentials: an address is
    told which accounts exist on which targets and when they change.
  - **The notice is written by the store, in the rotation's transaction**, at the two
    methods every rotation's write goes through. That is also why every path is covered:
    there is no path that does not write there.
  - **A credential group's members say `credential-group`** whoever asked, and a shared
    account's rotation tells of each target that holds it.
  - **Tried again** after one minute, doubling to an hour, **for a day**; then given up on,
    on record and with an alert. The attempts in between are the notice's own record and
    not rows of the trail, which a receiver that is down could otherwise fill.
  - **Not told**: a secret put back from a kept version (the account's password did not
    change) and an OAuth login's refresh token (it changes at every use).

  For agents: no route and no tool reaches a subscription or a notice, and the agent
  broker's store has no method for either (held by the test below); its own rotations are
  told, as `agent-broker`. Held by `TestEveryRotationTellsWhoDependsOnIt` (an in-process
  receiver, one verified notice for each of an administrator, the schedule, a check-in, the
  end of a session, a reconciliation, a credential group and a shared account),
  `TestTheAgentBrokersRotationIsToldToo`, `TestAReceiverThatIsDown` (the rotation is not
  held up; the notice waits, survives a restart and arrives; a day later it is given up
  on), `TestWhoSubscribesAndWhatAnAddressMustPass` (and a deployment with no subscription),
  `TestANoticeIsSignedAndSent`, `TestWhatAnAddressMustPass` and both stores' contract.

## Phase 27 — An SSH CA key that never leaves its HSM ✅

From the self-audit's deferred capabilities and the external-infrastructure list (Vault's SSH
secrets engine). The vault's wrapping key can live in an HSM or a KMS. The SSH certificate
authority's key cannot: it is sealed by the vault and opened into the process, where it signs.

- **`PAM_SSH_CA_PROVIDER`**: `local`, as today and by default; `pkcs11`, a key made inside the
  token that never leaves it, on the provider the vault's wrapping key already uses; and
  `vault-ssh`, which signs through Vault's API, so the process holds no CA key at all.
- **Every signature the authority makes** moves with it: a session's certificate for an
  `ssh_ca` credential, an operator's certificate (`POST /api/ca/ssh/sign`), and the revocation
  list. For the agent broker's per-call certificates (`sshexec.IssueUserCert`), whose
  authority is a credential of its own, the phase decides whether that credential can name a
  provider, and says it.
- **Moving an existing authority** is a rotation, not an import: a key that was in a file
  cannot become a key that never left a token. Targets trust both for a window, and the
  upgrade guide gives the procedure.
- **The FIPS build** (Phase 22) gets its row: which key types a token offers, and what the
  build refuses.
- **Proven on real software.** CI's `pkcs11` job signs a certificate with a key in SoftHSM
  that a real OpenSSH server accepts. `real-software` starts a Vault server and does the same
  through its SSH engine.
- **Done when** both runs pass, the provider's interface has no way to read a key out, the two
  items are struck (the deferred list's and the external-infrastructure list's), and a
  deployment that names no provider signs as before.
- **Shipped (2026-12-16).** `PAM_SSH_CA_PROVIDER` (`local`, `pkcs11`, `vault-transit`) and its
  settings; `sshca.PKCS11Signer` (the pkcs11 build) and `sshca.TransitSigner`, each an
  `ssh.Signer` the `CertAuthority` signs every certificate and names in every revocation list
  through; `sshca/sshdtest`, a real OpenSSH server run unprivileged; `vault-ssh-ca.sh`.
  Decided here:
  - **Vault's Transit engine, not its SSH engine.** The SSH engine builds the certificate
    from its own role, serials and extensions, and PAMv2's carry its key id, its serials
    (the revocation list names them) and a grant's scope. Transit signs the certificate
    PAMv2 builds. The provider is called `vault-transit`, not `vault-ssh` as planned.
  - **Pinned.** The Transit key's version is read at start, every signature is asked of it
    and checked against its public key: a rotation in Vault does not change what targets
    trust behind their back.
  - **The token makes the key**, at the first start under a label that holds none: P-256,
    sensitive, not extractable, sign only. A key under the label that could leave the token
    is refused.
  - **For the agent broker's per-call certificates**: nothing to move. In `pam-server` an
    agent's `ssh_exec` refuses an `ssh_ca` credential at the server's door, as it did, and
    the agent broker's own authority (a vaulted `ssh_ca` key of its inventory) went with its
    inventory in Phase 5.
  - **Moving an existing authority** is a rotation: four steps in the admin guide and the
    upgrade guide.
  - **The FIPS build** takes both: ECDSA P-256 and Ed25519. RSA in Transit is refused.

  Held by `TestTheCAKeyNeverLeavesItsToken` (SoftHSM in CI's `pkcs11` job: made in the token,
  its value refused, a certificate a real sshd accepts, found again at the next start, an
  extractable key refused), `TestTheCAKeyInARealVault` (a Vault dev server in
  `real-software`, both key types, a real sshd), `TestTheCAKeyInVaultTransit` (pinning and a
  lying Vault), `TestASessionCertificateFromVault` (the gateway), 
  `TestTheOperatorsCertificateFromVault` (the API and the revocation list),
  `TestAProviderHasNoWayToReadAKeyOut`, `TestARealOpenSSHAcceptsTheCertificate` (the control:
  a deployment with no provider) and the configuration's tests. All of them pass in the FIPS
  build's enforcing mode too.

## Phase 28 — Standing SSH keys, found ✅

From Tier 4 of the comparison (SSH-key discovery). PAMv2 finds the accounts on a target
(`internal/accountscan`) and rotates the keys it manages. A line somebody added to an
`authorized_keys` file is standing access the vault never held, and nothing here sees it.

- **A scan reads each account's authorized keys** through the vaulted credential, the way
  account discovery reads the accounts, and keeps for each key its fingerprint, its type and
  size, its options (`from=`, `command=`), the account, and whether PAMv2 manages it: a vaulted
  key, or its certificate authority.
- **What it finds are findings of the one engine** (Phase 13): a key PAMv2 does not manage on
  a privileged account, one key on many targets, a weak key, a key with no restriction. They
  are in the hygiene report and on the administration MCP's `pam___findings`.
- **It reports and removes nothing.** Taking a key out is an administrator's action on a
  finding, recorded, and never the scan's own. It reads public keys only, and only what the
  scanning credential can read; the report says which accounts it could not.
- For agents: no agent tool scans. An agent's reach is its grants, and a key on a target is
  not one.
- **Proven on real software**: a real OpenSSH server in `real-software`, with keys placed by
  hand. A fleet's scale stays unproven, and the documents say so.
- **Done when** a key added by hand to a target appears as a finding after the next scan and a
  key PAMv2 rotated does not, the row is named as shipped in Tier 4, and a deployment that
  schedules no scan connects to no target for it.
- **Shipped (2026-12-16).** `internal/keyscan`; `ssh_key_scans` and `discovered_ssh_keys`
  (migration 0101), `store.SSHKeyStore`; `POST /api/targets/{id}/scan-ssh-keys`,
  `GET /api/standing-ssh-keys`, menu 52; `PAM_SSH_KEY_SCAN_INTERVAL_HOURS` and
  `api.RunSSHKeyScanWorker`; `target.ssh_keys_scanned`, `target.ssh_keys_scan_failed`.
  Decided here:
  - **One fixed command** reads both default files of every account in `/etc/passwd`, under
    a header naming the account, its uid and the file, or saying the file is there and could
    not be read. Nothing a person or an agent types reaches it, and it writes nothing.
  - **Managed** is a key a vaulted `ssh_key` credential of that target holds, each opened on
    record to read its public half, or a `cert-authority` line trusting PAMv2's own
    authority. A key PAMv2 rotated is the vault's current one, so it reads as managed.
  - **Privileged** is uid 0, whatever the account is called.
  - **Five findings**, in the hygiene report (theme `ssh_keys`) and in `pam___findings`, the
    one place findings are read by people and by an administrator's agent; they are not
    signals of the risk engine, which scores what someone did, not how a host is set up
    (the hygiene report's own rule).
  - **A scan replaces the one before**: what stands now is what is kept; the trail keeps each
    scan's counts.
  - **The listing's route** is `/api/standing-ssh-keys`: `/api/ssh-keys` was already the
    proxy sign-in keys' (Phase 12).

  Held by `TestStandingKeysAreFound` (a key added by hand to root is a finding, the vaulted
  key and the authority line are managed, one key on two targets, a weak key, an unreadable
  file, the hygiene report, who may), `TestNoScheduleScansNothing`,
  `TestTheAdministrationMCPReadsTheKeyFindings`, `TestTheCommandInARealShell` (the command in
  `/bin/sh` over accounts of the test's own), `TestParseWhatTheCommandPrints`,
  `TestJudgeTheEstate`, both stores' contract, and `ssh-key-discovery.sh` in
  `real-software` (two real OpenSSH targets, every file the same after the scans).

## Phase 29 — MySQL sessions ✅

From Tier 3 of the comparison (connector breadth) and the self-audit's deferred capabilities.
PostgreSQL and SQL Server sessions are brokered. MySQL, which is as common as either, is not.

- **A MySQL gateway on its own port**, on the PostgreSQL proxy's pattern: a person
  authenticates to PAMv2, PAMv2 logs in with the vaulted password, every statement is in the
  trail (prepared statements with their text), the command rules apply to each, and a session
  is watched, recorded and ended as the others are.
- **Every door**: the same admission as any session (grants, groups, approvals, restrictions,
  time frames), checkout and reveal as for any credential, a rotation connector for a MySQL
  account, and its verification. Whether a per-session account is made and dropped, as
  PostgreSQL's can be, is decided when the phase begins.
- For agents: `db_query` on a `mysql` target, one statement, read only unless the rule says
  `read_write`, behind the same three layers. A new kind of target is a change to the agent
  broker's status line.
- **The FIPS build** gets its row: `caching_sha2_password` over TLS is offered, and
  `mysql_native_password`, which is SHA-1, is refused there by name.
- **Proven on real software**: a MySQL server in CI, as SQL Server has its job. A server the
  phase does not run (MariaDB, a managed service) is said to be untested.
- **Done when** a person and an agent each run a statement on a real MySQL with a password
  neither held, a refused statement never reaches it, the row of Tier 3 names MySQL as shipped,
  and a deployment that sets no MySQL port listens on none.
- **Shipped (2026-12-16).** `internal/mysqlwire` (both sides of the protocol, and `mysqltest`, a
  server in process that checks the password by scramble); `proxy.MySQLProxy` and
  `PAM_MYSQL_ADDR`; `rotate.MySQLConnector`; `internal/agents/mysqlexec` and the agent broker's
  `mysql` kind; CI's `mysql` job. Decided here:
  - **TLS only, both legs.** The PAM key reaches the gateway as `caching_sha2_password`'s full
    authentication, the password itself, which a client sends only over TLS; a gateway
    without a certificate refuses every sign-in, and a target that offers no TLS is refused.
  - **No per-session account.** The vaulted account signs in, as for SQL Server; making and
    dropping an account per session, as PostgreSQL's zero standing privilege does, is not
    offered for MySQL.
  - **What the gateway reads**: `COM_QUERY`, `COM_STMT_PREPARE` (its text, and each
    `COM_STMT_EXECUTE` recorded with the text it runs) and `COM_INIT_DB`. What it refuses
    outright: `COM_CHANGE_USER`, replication, cloning and killing by id. What it never offers:
    LOCAL INFILE, compression and query attributes, which would put a statement where it does
    not read it.
  - **Rotation without an administrator**: the account changes its own password
    (`ALTER USER CURRENT_USER() … REPLACE …`), verified by signing in.
  - **For agents**: read only is the server's own read-only transaction, one statement is the
    server's own refusal of a second (multi-statements never asked for), and the server's
    files (`INTO OUTFILE`, `LOAD DATA`, `LOAD_FILE`) are refused before a connection.
  - **FIPS**: `mysql_native_password` is SHA-1 and refused by name.

  Held by `TestMySQLGatewayJITInjection` (both caching_sha2 paths, the statement on record
  first), `TestMySQLGatewayRefusesBeforeTheTarget`, `TestMySQLGatewayCommandControl` (a refused
  statement never arrives; `COM_CHANGE_USER`; prepared statements), `TestMySQLDBQuery` and
  `TestOneStatementReadOnly` (agents), `TestMySQLRotation` and
  `TestAMySQLAccountRotatesThroughTheAPI`, `TestNativePasswordAndFIPS`, and on the real thing,
  in CI's `mysql` job in both builds: `TestMySQLGatewayLive` (the real `mysql` client through
  the gateway to MySQL 8.4) and `TestMySQLLive` (`db_query` and the rotation). MariaDB and
  managed services are not run.

## After Phase 29

Every phase planned on 2026-12-15 has shipped, and v0.4.1 carries the fixes of their review:
no finding of [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is open. The comparison was read
two days before (Tier 16) and the weekly watch has found nothing since, so what is left comes
from three places, read on 2026-12-17: the two rows of the comparison that are not struck, the
[deferred capabilities](docs/SECURITY-GAPS.md#deferred-capabilities), and what the shipped
phases left half done. Six can be built and proven on free software a runner starts; the rest
stay where they are (below, *Not a phase*).

The four rules of [After Phase 22](#after-phase-22) hold: every door, people and agents; off
unless set; proven on the real thing, in CI. The order is the one of After Phase 13: what is
missing, the largest first, because the two sessions (30 and 31) change the gateway and the
rest do not.

## Phase 30 — Web sessions to self-hosted consoles ✅

From Tier 3 of the comparison (web and SaaS session proxying). A web admin console is reached
today by revealing its password, which is the thing a PAM exists to avoid; SSH, databases,
WinRM, RDP and VNC are brokered, and a browser is not.

- **A `web` target**: an https console, its vaulted login, and how the login is made (a form,
  basic authentication, a header). A person opens it from the portal; PAMv2 proxies the
  session under its own origin, makes the login with the vaulted secret, and the person never
  sees it. Cookies stay on PAMv2's side of the proxy.
- **The same admission as any session**: grants, groups, approvals, restrictions, time frames.
  Every request is on record (method, path, status, bytes), a session is watched live and
  ended as the others are, and the restriction rules and command control reach requests by
  method and path. What a page shows is not recorded as video: the record is the requests.
- **What it does not do**: SaaS consoles (they need accounts this repository does not have,
  and stay in the external-infrastructure list), browser isolation, or rewriting what a page's
  own script asks for beyond the proxied origin.
- For agents: none. An agent has `http_call`, one request under a target's allow list; a
  session for a person is not a tool.
- **Proven on real software**: a self-hosted console (Gitea or Grafana) in Docker, driven by the
  runner's Chrome: the login made with the vaulted password, a request refused by a rule, the
  session ended by a supervisor.
- **Done when** a person signs in to a real console through PAMv2 without the password, every
  request is in the trail, and a deployment that names no `web` target serves none.
- **Shipped (2026-12-17).** `protocol: web` and `targets.web_login` (migration 0102);
  `internal/webproxy`; `proxy.WebProxy` (`PAM_WEB_ADDR`, `PAM_WEB_PUBLIC_URL`,
  `PAM_WEB_UPSTREAM_CA`, `_TLS_VERIFY`); `POST /api/web-token` and `auth.SessionScopeWeb`;
  `web.token`, `web.session.start`, `web.request`, `web.session.end`, `web.session.denied`,
  `web.session.error`; the portal's option 7. Decided here:
  - **A listener of its own, on a port of its own**, so the console has an origin of its own:
    its absolute paths work unrewritten, and the browser's one cookie names the session.
  - **The door is the terminal's**: a token for one target, sixty seconds, single use, a scope
    the API and every other door refuse; the admission is `gates.admit`, protocol `web`.
  - **The console's cookies stay in PAMv2**, in the session's jar: what the console would take
    as a login never reaches the browser. A `Location` naming the console is made relative.
  - **Three logins**: a form read server-side with its hidden fields (CSRF token included),
    which posts to the console or nowhere; basic; a header.
  - **The record**: every request in the session's recording; in the trail, before it is passed
    on, each request that changes something and each page opened (`Sec-Fetch-Dest: document`),
    not every image a page loads. "Every request is in the trail" became this.
  - **The rules read `METHOD /path?query`**: the command deny and allow lists, and the
    restriction rules under a new kind, `web`.
  - **https only, both sides**; WebSockets are not passed on; SaaS consoles stay out.

  For agents: none (they keep `http_call`); the agent broker's inventory does not serve a `web`
  target. Held by `TestAWebSessionWithTheVaultedLogin` (the form login with its CSRF token, the
  browser holding only PAMv2's cookie, the token spent, a refused request never arriving, a
  supervisor's kill), `TestBasicAndTheDoorsWebTokensKeep`, `TestAWebTargetAndItsLink`,
  `TestAFormLoginIsMadeWithTheCSRFTokenTheConsoleGave` (and a form that posts elsewhere is not
  filled), `TestParseLogin`, `TestAWebSessionsRefusalsAreFindings`, the store's contract, and in
  CI's `real-software`, `web-session.sh`: Gitea over https and a real Chrome.

## Phase 31 — Kubernetes exec sessions for people ✅

A `kubernetes` target is brokered one operation at a time. An operator who needs a shell in a
pod takes a token and runs `kubectl exec` outside PAMv2, which is the standing access the
target exists to remove.

- **A shell in a pod** through the SSH gateway and the portal's terminal: the person names the
  cluster, the namespace and the pod; PAMv2 opens `pods/exec` with a token made for this
  session alone (TokenRequest, bounded to the session's end), and the session is recorded,
  watched and ended as an SSH session is.
- **Every door**: the same admission, the namespaces a grant names, the restriction rules; the
  token is on record when it is made and is never shown.
- For agents: none, as the agent broker's threat model decides: no tool opens `pods/exec`.
- **Proven on real software**: a kind cluster in CI, a pod's shell reached with no standing
  token, the token expired when the session ends.
- **Done when** a person runs a command in a pod through PAMv2 and the cluster's own audit log
  names the session's token, and a deployment that grants no exec opens none.
- **Shipped (2026-12-17).** `PAM_K8S_EXEC_SESSIONS`; the login
  `<namespace>/<pod>[/<container>][@<minter>]@<cluster-target>` at the SSH gateway and the
  portal's terminal (`POST /api/ssh-token` takes `pod`); `internal/k8s/exec.go` (`pods/exec` over
  WebSocket, v5 and v4); `internal/proxy/k8sexec.go`; `k8s.token_issued`, `k8s.exec`,
  `k8s.token_ended`. Decided here:
  - **The pod is named where an SSH login names the account**, so the gateway's parsing and the
    portal's `user@target` dial work unchanged; the part before the target is read as a pod only
    on a `kubernetes` target.
  - **The session's token is bound to a Secret made for it**: PAMv2, as the minter
    (`k8s_token_request` credential, `template` naming the account sessions run as), makes an
    empty Secret `pamv2-session-<id>` and a TokenRequest bound to it, for the API's minimum of
    ten minutes; deleting the Secret at the end makes the cluster refuse the token at once, and
    a delete that fails leaves ten minutes at most. A standing `k8s_token` never opens a session,
    and a minting credential is never handed out (reveal, checkout, the extension, the app
    secrets API, the escrow export). A target with several minters (the agent broker's among
    them) is served by naming the session's in the login, `@<minter>`.
  - **The namespace gate** comes after the grants and before an approval, a ticket or a reason
    is spent: the pod's namespace must be one an admitting grant names, or any if one names
    none, counting only grants that permit use; a person's grant may now name namespaces on a
    `kubernetes` target, and the brokered `kubectl` door is held to the same namespaces.
  - **One exec per connection**, so one token per session; the command rules and restriction
    rules read a canonical `kubectl exec …` line, on record (`k8s.exec`) before anything runs;
    the rights `ssh_shell` and `ssh_exec` apply; recorded, watched, listed, killed and held to
    supervision as a telnet session is. What is typed inside the shell is not parsed. A kill
    while the token is being made stops the exec before it is opened.

  For agents: none (`TestNoAgentToolOpensPodsExec` fails if any of the agent broker's files or
  the server's agent door names the exec path). Held by `TestK8sExecSession`,
  `TestK8sExecShell`, `TestK8sExecKilled`, `TestK8sExecKilledWhileItsTokenIsMade`,
  `TestK8sExecRefusals` (twelve refusals that reach nothing in the cluster),
  `TestK8sExecNamesItsMinter`, `TestBrowserTerminalNamesItsMinter`,
  `TestKubectlHeldToTheGrantsNamespaces`, `TestAMintingTokenIsNeverHandedOut`,
  `TestAnExportLeavesAMintingTokenOut`, `TestParsePodRef`, `TestABoundTokenEndsWithItsSecret`,
  `TestExecStream`, `TestExecEndsAndRefusals`, `TestMintingCredentialAndNamespacedGrants`,
  `TestBrowserTerminalOpensAPod`, `TestNamespaceGranted`, and in CI's `real-software`,
  `k8s-exec-session.sh`: a kind cluster with its audit log on, a real OpenSSH client, and each
  session's token found in the cluster's log, and an unbound or long TokenRequest by the minter
  refused by the example's admission policy.

## Phase 32 — Evidence on write-once storage ✅

From the admin guide's advice (*a WORM bucket*), which PAMv2 does not follow itself: checkpoints
(Phase 25), the archive retention writes before it cuts (Phase 17) and sealed recordings are
written to a directory, and a directory is as safe as whoever can delete in it.

- **An S3 bucket with Object Lock** as the destination of each: written with a retention date in
  compliance mode, so nobody, an administrator of the bucket included, removes it before then.
  Read back from the bucket by the checks that read the directory today (the trail against its
  newest checkpoint, `-verify-checkpoints`, `-verify-export`).
- **Every door**: nothing reaches the bucket but the server's own writers; no route lists or
  removes what is there.
- For agents: none.
- **Proven on real software**: MinIO with Object Lock in CI: a write, a refused delete, a read
  back that verifies.
- **Done when** a checkpoint, an archive and a recording each land in a locked bucket, and
  removing one before its date is refused by the bucket itself.
- **Shipped (2026-12-18).** `PAM_EVIDENCE_S3_BUCKET`, `_ENDPOINT`, `_REGION`, `_PREFIX`,
  `_ACCESS_KEY`, `_SECRET_KEY`, `_RETAIN_DAYS`, `_STORE`, `_ALLOW_HTTP`; `internal/worm` (the few
  S3 calls PAMv2 makes, signed SigV4, path-style, with no call that removes; `Keeper`;
  `worm/wormtest`, a bucket in process); `recording.bucket_failed`,
  `audit.checkpoint_failed stage:bucket`. No migration. Decided here:
  - **The start refuses a bucket that does not lock**: one whose Object Lock configuration is
    not `Enabled`, that is not there, or that does not answer in 30 seconds.
    `PAM_EVIDENCE_S3_RETAIN_DAYS` has no default, and may not be shorter than
    `PAM_RECORDING_RETENTION_DAYS` when recordings go to the bucket.
  - **Each object is written once** (`If-None-Match`), in compliance mode until now plus the
    retention, with a SHA-256 the bucket checks; a write is believed only when the bucket then
    holds it locked past now. Plain http is refused unless `PAM_EVIDENCE_S3_ALLOW_HTTP=true`.
  - **The directories stay**: the bucket is written beside them, and the trail is held to the
    newest checkpoint of both places, each read on its own, so one that cannot be read silences
    neither the other nor the check. Retention cuts the trail behind the bucket's archive alone
    and removes a local recording only once the bucket holds the same bytes; a sweep, leader-held,
    sends what the keeper did not, and retention now sweeps at start.
  - **Read back by the checks that read a directory**: the trail's check at start and at
    `GET /api/audit/verify`, `-verify-checkpoints` and `-verify-export`, which take `s3://`
    addresses and read a bucket's versions, which a delete marker cannot hide.
  - Under `PAM_OT_AIRGAP` the endpoint must be allowed, and AWS S3 itself is refused.

  For agents: none; no route lists or removes what is in the bucket. Held by
  `TestEvidenceLandsInALockedBucket`, `TestASessionRecordingLandsInTheBucket`,
  `TestTheStartRefusesABucketThatDoesNotLock`, `TestTheBucketCannotRemove`,
  `TestOnlyALockedObjectIsKept`, `TestABucketThatCannotKeepPrunesNothing`,
  `TestAPlaceThatCannotBeReadSilencesNoOther`, `TestTheSweepSendsWhatTheKeeperDidNot`,
  `TestTheOfflineChecksReadTheBucket`, `TestAnUnsignedOrWronglySignedRequestIsRefused`, and in
  CI's `real-software`, `evidence-worm.sh`: a real MinIO with Object Lock, which refuses the
  delete itself.

## Phase 33 — Just-in-time directory groups ✅

A grant can be just in time; a directory group cannot. Membership in a domain's administrators
is standing until somebody takes it away.

- **A request for a group**: approved as any access request, it puts the person's directory
  account in an LDAP or Active Directory group for a window, and takes them out at its end, on
  revocation, and when their access is cut. What the directory holds is reconciled: a member
  added outside PAMv2 is a finding, one taken out is said.
- **Every door**: the approvers of the group's rule, the person's own account only, on record
  before the directory is changed.
- For agents: none. An agent holds no directory account.
- **Proven on real software**: a Samba Active Directory domain controller in CI: a member added
  and removed on time, and a member added by hand found.
- **Done when** a person is in a domain group for the window they were approved for and not a
  second after, and a deployment that names no directory group changes none.
- **Shipped (2026-12-18).** `PAM_DIRECTORY_GROUPS_FILE` (it needs `PAM_LDAP_URL`),
  `PAM_DIRECTORY_GROUP_BIND_DN` and `_BIND_PASSWORD`, `PAM_DIRECTORY_GROUP_RECONCILE_MIN`;
  `internal/dirgroups`, `auth.LDAPGroups`; migration 0103 (`access_requests.target_id` may be
  empty, the `group_*` columns, `directory_group_reconciles`); `GET /api/directory-groups`,
  `GET /api/directory-groups/memberships`, `POST /api/directory-groups/reconcile`; menu 53 and a
  group in the request form. Decided here:
  - **A request names a group in place of a target**, and is decided as any access request is,
    by the approvers of the group's rule (an approval chain in a target's syntax and a floor of
    distinct approvers), four eyes always.
  - **The account is the requester's own**, the one the sign-in finds for their name, never one
    a request names; only a person signed in as themselves may ask, never an agent, the
    bootstrap key or the emergency key.
  - **Every change is on record before the directory is changed**, and a row the trail does not
    take is a change not made. The member is taken out at the window's end, on a cancel, and
    when the person is locked, deactivated, deleted or reported disabled; a change the directory
    did not take is tried again with a backoff, and a failed removal is an alert.
  - **Each group is read back** on a schedule and on demand: a member PAMv2 did not put there is
    `directory.group_member_outside`, an alert and a finding (`directory_group_member_outside`,
    in the hygiene report and `pam___findings`); one somebody took out is said and no longer held.

  For agents: none, an agent holds no directory account (`TestNoAgentAsksForADirectoryGroup`).
  Held by `TestADirectoryGroupIsHeldForItsWindowAndNotASecondAfter`,
  `TestARevocationTakesTheMemberOutAtOnce`, `TestAPersonCutOffAtAnyDoorLeavesTheGroup`,
  `TestARequestForAGroupIsAPersonsOwn`, `TestWhatTheDirectoryHoldsIsReadBack`,
  `TestADeploymentThatNamesNoGroupChangesNone`,
  `TestAChangeTheDirectoryOrTheTrailDidNotTakeIsTriedAgain`,
  `TestARequesterMayEndTheirOwnGroupEarlyAndNoOneElses`, `TestLDAPGroupsAddAndTakeOutTheMember`,
  `TestJudgeFindsWhatPAMv2DidNotPutThere`, and in CI's `real-software`, `directory-groups.sh`: a
  Samba Active Directory domain controller.

## Phase 34 — MySQL accounts made per session ✅

Phase 29 brokers MySQL with the vaulted account. PostgreSQL's zero standing privilege makes a
role for the session and drops it after; MySQL has nothing of the kind, and MariaDB is untested.

- **An account per session**: an administrative login makes `pam_<session>` with a template's
  grants, the session runs as it, and it is dropped at the end, whatever happened, with a sweep
  for any a crash left behind. The same for an agent's `db_query` on a `mysql` target that asks
  for it, as SQL Server's per-call logins do.
- **Every door**: the template is an administrator's choice, and never one with `GRANT OPTION`
  or `SUPER`.
- **Proven on real software**: MySQL 8.4 and MariaDB in CI, for people and for agents.
- **Done when** a session leaves no account behind on either server, and MariaDB runs the
  gateway, the rotation and `db_query` as MySQL does.
- **Shipped (2026-12-18).** A `db_zsp` credential on a `mysql` target with a `template` role;
  `internal/mysqlacct`; `store.MySQLAccountStore` and migration 0104 (`mysql_accounts`);
  `ephemeral_role` for `db_query` on a `mysql` target; `api.RunMySQLAccountSweep`; the
  `db.account.*` vocabulary. Decided here:
  - **The account is made by the target's provisioner**, a password credential, as
    `'pam_<session|call>'@'<host>'` with the template role, `PASSWORD REQUIRE CURRENT`, and is
    refused before the session runs if what it holds can administer the server (`GRANT OPTION`,
    `SUPER` and the like, `mysqlacct.CheckGrants`); a template is a plain identifier an
    administrator names, never `pam_…`.
  - **On record before it is made**: a row in `mysql_accounts`, beaten while the session or call
    holds it, dropped at the end whatever happened; a sweep on one replica drops what nobody
    alive beats, signing in to the server it was made on under no weaker verification than made
    it, and says a target that moved.
  - **A session never runs as the administrative login**, and a statement that would change an
    account PAMv2 made (`mysqlacct.ChangesAccount`) is refused at the gateway and in `db_query`.
  - **MariaDB** 11.4 runs the gateway, the rotation and `db_query` as MySQL 8.4 does.

  For agents: `db_query` with `ephemeral_role` gets an account per call, as SQL Server's
  per-call logins; no agent holds a provisioner (`TestNoAgentHoldsAProvisioner`). Held by
  `TestAnAccountForOneSession`, `TestATemplateThatAdministersIsRefused`,
  `TestAMakingRefusedPartWay`, `TestTheSweep`, `TestTheSweepNeverVerifiesLess`,
  `TestMySQLGatewayAccountPerSession`, `TestMySQLGatewayAccountRefusals`,
  `TestMySQLDBQueryAccountPerCall`, `TestACallsAccountIsNotChanged`, and in CI's `mysql` job
  against MySQL 8.4 and MariaDB 11.4, `TestMySQLLiveAccountPerSession`,
  `TestMySQLLiveAccountPerCall` and `TestMariaDBRotation`.

## Phase 35 — A standing key removed on a finding ✅

Phase 28 finds the keys that stand on targets and removes none: taking one out is an
administrator's act on the target, outside PAMv2.

- **Removing a key from a finding**: an administrator asks to remove one key, by fingerprint,
  from one account's file; a second person approves; PAMv2 removes exactly that line through
  the target's vaulted login, on record before it does, and scans the target again to show it
  gone. Nothing else in the file changes.
- **Every door**: four eyes always; a key PAMv2 manages is removed by rotating it, not here.
- For agents: none. An agent's reach is its grants, and the keys on a target are not one.
- **Proven on real software**: OpenSSH in `real-software`: a key placed by hand removed, the
  others in the file untouched.
- **Done when** a key found on a target is gone after an approved removal and the next scan
  says so, and a deployment that removes nothing changes no file.
- **Shipped (2026-12-18).** `PAM_SSH_KEY_REMOVAL`; `POST /api/standing-ssh-keys/{id}/removal`,
  `GET /api/ssh-key-removals`, `POST /api/ssh-key-removals/{id}/approve` and `/refuse`
  (`manage_targets`); `keyscan.ReadCommand`, `RemoveCommand` and their parsers;
  `store.SSHKeyRemovalStore` and migration 0105 (`ssh_key_removals`); menu 52's Remove, Approve
  and Refuse. Decided here:
  - **The second person is another administrator**, never the one who asked, and never the
    bootstrap or the emergency key, which name nobody.
  - **What is removed is what was read**: the approval reads the file again, and the removal is
    one fixed command that holds the file open (`/proc/$$/fd/3`), refuses it if it is no longer a
    regular file with one link at the path read or its SHA-256 changed, and writes back the file
    less exactly the key's lines; the lines are on record before the file changes. A target
    without `/proc` removes nothing.
  - **A key PAMv2 manages is rotated, not removed**: the approval refuses a vaulted key, one
    vaulted after the scan included, and the SSH authority's line.
  - **The scan runs again** after the removal and shows the key gone.

  For agents: none. Held by `TestAStandingKeyIsRemovedOnASecondPersonsApproval`,
  `TestAManagedKeyIsRotatedNotRemoved`, `TestAKeyVaultedAfterTheScanIsNotRemoved`,
  `TestARemovalTakesOutTheKeyAndNothingElse`, `TestARemovalWritesOnlyTheFileItRead` (a link or
  a hard link swapped in after the read is refused), `TestATargetWithoutProcRemovesNothing`,
  `TestAReadIsParsedStrictly`, and in CI's `real-software`, `ssh-key-discovery.sh`: a real
  OpenSSH target, the requester refused as approver, and the next scan finding the key gone.

**Not a phase.** Multi-tenancy stays a scope decision: one deployment serves one organisation.
Endpoint privilege management stays a non-goal. What needs infrastructure this repository
cannot exercise honestly stays in [docs/EXTERNAL-INFRA-GAPS.md](docs/EXTERNAL-INFRA-GAPS.md):
SaaS session proxying (self-hosted consoles are Phase 30), live cloud CIEM and cloud credentials made per call (accounts),
the rest of connector breadth (network devices, Oracle, SAP, mainframes), a Terraform provider
(a module and a registry of its own), a sync out to a cloud's secret store (accounts, and a
decision to send secrets out), and thick-client components (Windows RemoteApp hosts).
Kerberos sign-in and serial consoles stay on the deferred list: Kerberos can be proven against
a KDC in a container, and needs a decision first (a library this module does not have, or one
written here); serial consoles need a device. Oracle sessions stay deferred: a protocol of its
own to write, against an image of several gigabytes. The comparison itself is kept current by the
weekly watch (CONTRIBUTING, *Keeping up with the market*): a new row is checked against the
code and planned here before it is built.

## After Phase 35

Every phase planned on 2026-12-17 has shipped, and v0.4.2 carries them; no finding of
[docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is open. The comparison was read again on
2026-12-18 for an acquisition, not a release: Palo Alto Networks buying Clutch Security, whose
product sees non-human identities and AI agents from outside the request path (Tier 17 of
[docs/SERVER.md](docs/SERVER.md#tier-17--palo-alto-networks-buys-clutch-security-2026-12-18)).
It left one row that can be built from what PAMv2 already holds, and two that need accounts and
stay in [docs/EXTERNAL-INFRA-GAPS.md](docs/EXTERNAL-INFRA-GAPS.md): discovering agents and
credentials beyond the estate, and revoking a leaked agent key on a secret-scanning report.

The four rules of [After Phase 22](#after-phase-22) hold: every door, people and agents; off
unless set; proven on the real thing, in CI. A view that only reads changes nothing, so it
needs no switch, as the ranking of Phase 13 and the activity map have none.

## Phase 36 — An agent's lineage, read in one place ✅

From Tier 17 (Clutch's Identity Lineage graph, which traces an agent from the person who
deployed it through its tools and credentials to what it can reach). PAMv2 holds every piece of
that for the agents it brokers, and nothing joins them: how an agent signs in and who owns it
are on its row; who created it and each change of owner, on the trail; the people who delegated
to it, in the delegations and on its calls' rows; what it may reach, in its grants and the
credentials they admit; what it did, in the activity map; its score, in the risk report. An
administrator who asks what an agent is, who answers for it and what it can touch reads six
screens and joins them by hand.

- **One lineage per agent**, computed from the store and the record on each read and never
  stored, so it cannot disagree with them:
  - *who it is*: purpose, kind and environment; how it signs in (a `pama_` key with its age and
    expiry, or the issuer and subject it is bound to, the actor's issuer, DPoP); disabled,
    retired, expiring.
  - *who answers for it*: the owner, and whether the owner is accountable now; who created it
    and when, and each change of owner, from the trail; the Kubernetes service account
    discovery registered it under, if it did.
  - *on whose behalf*: its delegations, live and ended, and the people its calls ran for in the
    period (`user:` on its rows).
  - *what it may reach*: each grant, with its target, namespaces and credential scope; each
    credential the grant admits, by id, account and kind, with when it was made and last
    rotated, never a secret; an upstream MCP target's pinned tools; and what the policy lets it
    call, from the least-privilege map the activity report already builds.
  - *what it did*: the activity map for the period, and each grant and credential it was
    admitted to and did not use, said as a candidate for removal and never removed.
  - *what is wrong*: its risk score and signals, and the findings that name it.
- **Every door that reads agents**: `GET /api/agents/{id}/lineage` for whoever reads the trail
  (`CapReadAudit`, as the activity map and the risk report do), a lineage screen from the agent
  broker console's Work with Agents, and the administration MCP's `pam___lineage`.
- **For people**: a person's side of it is the agents they answer for and those they delegated
  to, on the same read (`GET /api/users/{id}/agents`) and on the person's display in the
  server's console. What a person may reach is already the ranking's, and what they did the
  record's.
- **What it does not do**: find agents or credentials PAMv2 does not hold (that stays in the
  external-infrastructure list), remove or change anything, or draw a graph: it is a structured
  answer, and the console's screen a list.
- For agents: none. An agent reads no other agent's record; the administration MCP is a human's
  door.
- **Proven on real software**: in CI's `real-software` job, an agent that signs in with a token a
  real Kubernetes cluster (kind) issued for its service account, granted a real OpenSSH target
  and acting for a person who delegated to it, calls `ssh_exec`; its lineage names the service
  account, the owner, the person, the grant, the credential, the call and its outcome, and a
  second grant it never used as unused. On PostgreSQL in the `pgstore` job, the same lineage read
  back from a database.
- **Done when** one request answers who an agent is, who answers for it, for whom it acted, what
  it may reach and what it did, each part agreeing with the screen it comes from, and no secret
  is in it.
- **Shipped (2026-12-23).** `internal/agents/api/lineage.go`: `GET /api/agents/{id}/lineage`,
  `GET /api/users/{id}/agents` (`read_audit`) and `pam___lineage`; *Display Agent Lineage*,
  option 10 on Work with Agents and on Display Agent Activity, and *Their agents*, option 10 on
  the server console's Work with Users; `ServerDoor.Reach`, what many agents reach from one read
  of the estate; `AuditStore.FindAudit`. No migration and no switch. Decided here:
  - **What it may reach is the server's answer**, not the grants that name it: an agent is
    admitted by a grant to its role, a safe or a label rule too, and the lineage says which. The
    activity map's privilege class now reads the same, so an agent admitted that way is no
    longer shown a class too low.
  - **Unused is said only when it is certain.** The server's own rows say which account each call
    opened; a credential no row settles is `not_said`, and a grant a delegated call needed is
    used.
  - **A delegation's state is what its bearer would get**, so one under a revoked delegation is
    not live, and one whose chain holds an agent that cannot act is `held`.
  - **Reading a lineage is on record** (`agent.lineage_read`), first: it is a map of what an
    agent can touch.
  - An auditor opens it from the activity screen, because Work with Agents is an administrator's.

  For agents: none. Held by `TestAnAgentsLineage` (and `…Postgres`, in the `pgstore` job), which
  compares each part with the screen it comes from; `TestLineageOfDelegationsThatEnded`,
  `TestLineageSaysWhatIsNotOnRecord`, `TestWhatTheRecordSaysOfACredential`,
  `TestTheDoorsReachIsItsAnswer`, `TestTheLineageIsTextOnThePage`, and in CI's `real-software`,
  `agent-lineage.sh`: a workload the discovery registers on a kind cluster, signed in with the
  token that cluster issued, on a real OpenSSH host.

## After Phase 36

v0.4.7 is the latest release. Tier 18 of the comparison
([docs/SERVER.md](docs/SERVER.md#tier-18--password-safe-264-and-beyondtrusts-december-updates-2026-12-24))
left seven rows. Phase 37 took the one where a single mistake loses something for good; the
other six were left unplanned.

The four rules of [After Phase 22](#after-phase-22) hold: every door, people and agents; off
unless set; proven on the real thing, in CI.

## Phase 37 — A deleted credential that can come back ✅

From Tier 18 (Password Safe 26.4 keeps what is deleted for 30 days). Deleting a credential or a
target here destroys its sealed secret and every version kept of it at once. If PAMv2 rotated
that password, nobody else ever knew it: one wrong delete locks everybody out of the machine, and
only a database backup or an escrow export still has it. The same delete is what somebody who
wants to do harm would use.

- **Kept for a time, then gone.** `PAM_DELETED_KEEP_DAYS` (0, off, by default: a delete is final,
  as today). With it set, a deleted credential, target or shared account is kept until a date
  fixed when it was deleted, and then removed with its envelopes, on record. Changing the setting
  moves no date already given.
- **What is deleted is out of reach of every door, by construction.** Its rows leave `targets`,
  `credentials` and `shared_accounts` for a table of their own, in the same transaction. They are
  not marked deleted where they are: each query that forgot the mark would be a way in. No
  session, reveal, checkout, rotation, application or agent's tool finds it, and nothing opens
  its secret while it is there.
- **The secret stays sealed as it was.** The envelope is bound to the row's ids
  (`store.SecretAAD`), so what comes back has the same ids, and they are never given to another
  row. `-rotate-kek` re-encrypts what is kept too, in its walk and in its check after: otherwise
  what came back after a rotation could not be opened.
- **What describes it comes back; what lets somebody in does not.**
  - *Comes back*: the target's settings, labels and pinned host key; its credentials, their
    versions, their dependents and their double lock; its safe, if there still is one; a shared
    account's attachment, if the account still exists.
  - *Does not*: grants, access requests, checkouts, an application's or a vendor's grants, an
    endpoint agent's key, an upstream MCP server's pinned tools. The restore lists the grants
    there were, and an administrator gives again those still wanted, each one a new grant on
    record. A name on an old grant may be another person by now.
  - **A restored target requires a grant** (`require_grant`, finding FZ) whatever the
    deployment's setting, so that it does not come back open to everyone.
- **A restored password may be an old one.** The credential is shown as not checked since it came
  back until a verification says otherwise, and the restore says whether somebody had it checked
  out when it was deleted, which is a reason to rotate it. `POST /api/credentials/{id}/secret`
  puts right one that was changed on the host.
- **Who.** Whoever may delete a thing may restore it, under the same guards, and a target whose
  name was taken meanwhile comes back under another. Removing one for good before its date takes
  two administrators, as removing a standing key does (Phase 35): if one could do both, keeping
  it would protect against a mistake and not against a person.
- **What is never kept**: a credential that was never finished (a create rolled back, a login
  nobody completed), and an OAuth login, which ends at its authorization server when it is
  deleted, so that there is nothing left to bring back.
- **Doors**: the API, a screen on the server's console, and the agent broker's own deletes of the
  targets and credentials it manages, its access review's included, which go through the same
  store. What is on the list: the name, the kind, who deleted it, when, and until when; never a
  secret. Every restore and removal is on record first.
- For agents: none. No agent deletes, restores or reads the list; to an agent a deleted target
  answers as one it was never granted, and so does a restored one until it is granted again.
- **What it does not do**: keep safes, users, grants or policies (none of them holds a secret that
  would be lost), change what is in a backup, or put what is deleted in the escrow export.
- **Proven on real software**: in CI's `real-software` job, a real OpenSSH host whose password only
  PAMv2 knows, because it rotated it. The credential is deleted and the gateway refuses it; the
  key-encryption key is rotated; the credential is restored, still nobody but an administrator gets
  in, a grant is given, and a real `ssh` client opens a session. A second one passes its date and is
  gone from the database. In the `pgstore` job, both stores held to one contract, and a delete
  that fails half way leaves everything where it was.
- **Done when** a deleted credential comes back with a secret that signs in, nothing could use it
  in between, nobody has access through it who was not granted it again, and what passes its date
  leaves no envelope in the database.

**Shipped 2026-12-26.** `deleted_items` and `deleted_secrets` (migration 0108), `store.KeepDeleted`,
`GET /api/deleted`, `POST /api/deleted/{id}/restore`, `/removal`, `/removal/approve` and
`/removal/refuse`, and console menu 54. What building it settled:

- **The place in a credential group does not come back either.** The group shares one secret and
  may have rotated it meanwhile. Rotation subscriptions do not come back, for the same reason as
  grants. The restore lists both kinds of loss.
- **A deletion is kept only when its caller asks the store to** (`store.KeepDeleted`), so a create
  that is rolled back stays final without a rule about what was finished.
- **An envelope lives in `deleted_secrets` alone**, never in the row that describes what was
  deleted, so that `-rotate-kek` has one place to walk.

Held by `TestADeletedCredentialComesBack`, `TestADeletedCredentialIsGoneForGoodByTwo`,
`TestEveryDeletionSaysWhetherItIsKept` (both programs' API), `TestWhatIsDeletedHereComesBackThere`
(the agent broker), `TestRotateVaultKEKCoversWhatWasDeleted`, the store contract over both stores,
`TestWhatIsDeletedMovesWholeOrNotAtAll` (`pgstore`), and `deleted-credential.sh` (`real-software`).

## After Phase 37

Phase 38 takes a second row of Tier 18: the hour at which a password changes, which today nobody
can choose. The other five stay unplanned. The four rules of [After Phase 22](#after-phase-22)
hold: every door, people and agents; off unless set; proven on the real thing, in CI.

## Phase 38 — A password changed at the hour its owner chose ⬜

From Tier 18 (Password Safe 26.4 changes each account's password daily, weekly or monthly, at a
time and in a time zone). Here one age holds for every password (`PAM_ROTATE_MAX_AGE_HOURS`), and
the worker that applies it starts counting when the server does. So a password changes whenever a
pass finds it old, in the middle of a working day or of a nightly batch, and its owner can neither
choose the hour nor know it beforehand.

- **First, what the worker gets wrong today.** Three defects, reproduced on 2026-12-26 while this
  was planned. A schedule would make each happen at a fixed hour, so they are fixed before it, each
  with a test that fails without the fix:
  - It changes a password somebody has checked out, and leaves them with a dead one. A credential
    group already refuses that.
  - It changes a shared account's password once for each target that holds it, in one pass, and
    reports the targets it has not reached yet as `out_of_sync`. Kept versions are used up the
    same way.
  - It changes a credential group's password once for each member.
- **What a schedule says**: the days, an hour, a time zone, and how late it may still run.
  `daily 03:00 Europe/Madrid`, `Mon,Thu 03:00 Europe/Madrid`, `monthly 15 03:00 Europe/Madrid`,
  `monthly 2nd-Tue 03:00 Europe/Madrid for 4h`, with a first date if wanted. The zone must be
  named. Setting one answers with its next five dates, so that a mistake is seen before it acts.
- **The calendar's odd days are decided here.** An hour that the clock skips runs at the first
  minute after it; one that comes twice runs once; the 31st is the last day of a shorter month.
- **One secret, one schedule.** It is set on a credential, a shared account or a credential group,
  or on a target for those of its credentials that have none. A group's member and a shared
  account's attachment cannot have their own: the answer names the group or the account.
- **The hour is kept or the change waits for the next one.** A schedule has a window, two hours
  unless it says otherwise. A server that was off, or a host that did not answer, is tried again
  inside the window and never after it: a change at noon is what the owner asked to avoid. What was
  missed is on record, an alert and a finding in the hygiene report.
- **A checkout is waited for** inside the window. If it outlasts the window, the change is missed
  with that reason, and the check-in changes the password anyway, as it does today. An open session
  is not cut: it signed in before the change.
- **The age is still the limit.** A schedule that would let a password grow older than
  `PAM_ROTATE_MAX_AGE_HOURS` is refused when it is set. If the setting is lowered later, the
  schedule is a finding and the age applies again. A password with a schedule that keeps the limit
  changes at its hour and at no other.
- **Never twice for one date.** One replica acts, and each date is claimed in the database before
  the host is touched. After a crash half way the change is not repeated: the record shows one that
  began and did not end. A password that was changed and could not be vaulted is never tried again
  by itself.
- **Many at the same hour** are spread over their windows: a few at once, and never two on one
  target.
- **Who.** Setting, changing or removing a schedule asks for what a rotation by hand asks, at every
  target it will change: `manage_credentials`, the grants, the approval where one is required. What
  a rotation refuses (a kind of secret or a protocol PAMv2 cannot change) is refused when the
  schedule is set. It then runs as the system, and the record says who set it.
- **It is seen.** The next date is on *Work with Credentials*, *Shared Accounts* and *Credential
  Groups*; the schedule is a column of the inventory's CSV, in both directions. A rotation's row and
  its notice (Phase 26) say it was scheduled. A deleted credential that comes back (Phase 37) has
  its schedule, counted from that day.
- **For agents**: none. No agent sets or reads a schedule. The agent broker's
  `PAM_ROTATE_AFTER_DAYS` changes nothing by itself: it makes an old password a finding. One with a
  schedule is that finding only when it missed its date.
- **Off unless set**: a credential with no schedule is treated as today, and there is no new
  setting. Schedules run whether or not `PAM_ROTATE_INTERVAL_MIN` is on.
- **What it does not do**: cron expressions, holidays, an approval at each change, or a schedule for
  tokens, certificates and the vault's own key.
- **Proven on real software**: in CI's `real-software` job, a real OpenSSH host whose password
  changes at the minute its schedule names, in a zone that is not UTC: the old password is refused,
  and a session through the gateway opens. A second date finds the credential checked out, and the
  password still works for its holder until the check-in. The server is off during a third, and
  started after the window it changes nothing and says so. In the `pgstore` job, two servers on one
  database make one change.
- **Done when** a password changes inside its window or not at all, once for each date and each
  secret, never under somebody who has it checked out, and what was missed is on record.

---

## Open items carried over

Work the two predecessors left open. None of it blocks a phase above; each is picked up when
its part of the code is next touched, or as a phase of its own.

**From the server (PAMv1)**

- **A workload sign-in with an Entra-signed token has not been exercised.** It was verified up to Entra's live discovery document and signing keys, and against a forged
  token. The last step needs a token from a real tenant.
- **Done, 2026-12-04: PostgreSQL 19 in both compose files and in CI.** An existing 17 or 18 data
  volume cannot start under the new major version and moves by dump and restore
  ([procedure](deploy/docker/README.md#upgrading-from-postgresql-17-or-18)); the agent broker's
  compose also mounts its volume at `/var/lib/postgresql`, as the 18+ images require.
- **Done, 2026-12-10: no finding of the 2026-12 review is open.** CX, one person as two names in
  two places, was closed by Phase 9. Its neighbour DF is closed for OIDC (a name is pinned to the
  provider subject that first signed in under it); for SAML it stays a requirement on the
  provider, stated in the admin guide: people must not be able to choose or change the attribute
  they are named by.
- **Its own list of what is left**: test gaps, the feature rows not yet struck in Tiers 8–10,
  the agent broker batch, and one flaky test
  ([PAMv1 roadmap, "What is left"](docs/history/PAMv1-ROADMAP.md#what-is-left-)).
  **Done, 2026-12-16: the flaky test's cause is found and fixed.** It was a defect, not the
  test's: the PostgreSQL zero-standing-privilege path took the sign-in's `ReadyForQuery` for
  its statement's, so a session could log in as a role the database had not made yet, and a
  refused `CREATE ROLE` or `DROP ROLE` was recorded as done ([changelog](CHANGELOG.md)).
- **Done, 2026-12-07: the server says PAMv2 in text a person reads**, and so does the agent
  broker: messages to an operator, API errors, both consoles, e-mails, Slack text, the IaC
  export's header, the browser extension, the tool descriptions an agent reads, the detection
  rules' titles. What another system stores or matches on keeps the old name: the AWS KMS
  encryption context `{"app": "PAMv1"}` (bound into every data key it wraps; it changes only
  with a re-wrap of every secret), the source SIEM records and syslog alerts name, the SQL
  Server proxy's server name, the User-Agent of the server's Kubernetes requests, the agent
  broker's `X-PAMvMCP-*` headers and OCSF vendor, and every lowercase identifier.
  [deploy/UPGRADING.md](deploy/UPGRADING.md) lists them, and what a filter or script that
  matched the old words has to change.

**From the agent broker (PAMvMCP)**

- **Done, 2026-12-07: `policy.TestWatch` no longer fails on a slow runner.** It failed once, on
  2026-12-06, with "bad file reported 1 more times": the test wrote its file with
  `os.WriteFile`, which truncates before it writes, and a 20 ms poll between the two saw an
  empty file, a version of its own. The test now writes each version whole and renames it into
  place, and so does `cmdguard.TestWatch`, which could pass on the wrong refusal for the same
  reason (300 runs of each under `-race`). In a deployment the same in-place edit can cost
  one transient refusal while the previous policy stays in force; the manual says to replace
  the file whole.

- **`PAM_MSSQL_TLS=strict` against a real SQL Server.** `verify` runs against SQL Server with a
  certificate of its own in CI's `mssql` job since PAMv2's Phase 15; `strict` (TDS 8.0) cannot run
  there, because SQL Server on Linux closes every strict connection (error 17821), and needs a
  SQL Server on Windows ([`docs/MAC-MINI.md`](docs/MAC-MINI.md)). Moved here from Phase 15.
- **SCIM from a real provider.** An update and a deactivation of a person created in capitals,
  from Entra ID or Okta (finding DQ is held by a test of the server's own SCIM endpoint), and
  since Phase 23 a group pushed with its members, a member added and one taken out. It
  needs a provider's tenant ([`docs/MAC-MINI.md`](docs/MAC-MINI.md)). Moved here from Phase 15.

**A scope decision the merge supersedes**

PAMv1 ruled a gateway to third-party MCP servers out of scope: PAMv1 was an MCP server, and a
gateway is a different product. That product was PAMvMCP, and it is in PAMv2 now, as the agent
broker's upstream mode. The decision stands in PAMv1's record and no longer describes PAMv2.

## Change log

| Date | Change |
|---|---|
| 2026-12-15 | **Phases 23–29 planned**, after a pass over the comparison (Tier 16, one row): groups from the provider (SCIM groups; Phase 16's account of a row's groups said SCIM can set them, and it cannot), three proofs on real software that CI can now run, and five deferred capabilities that need no outside account (checkpoints exported on a schedule, a notice when a secret rotates, an SSH CA key in an HSM, SSH keys found on targets, MySQL sessions). A fourth rule: proven on the real thing. |
| 2026-12-14 | **Release v0.3.1**: the twelve fixes of a review of Phases 17 to 22. |
| 2026-12-13 | **Release v0.3.0**: Phases 16 to 22, from groups as grant subjects to the FIPS build, whose image it is the first to publish. |
| 2026-12-13 | **Release v0.2.0**: Phases 8 to 15, from one of each to the runs on real software as CI. |
| 2026-12-13 | **Phase 22 shipped**: a FIPS build of the same source, enforcing, its inventory, and one cipher profile for both builds (NSA, CNSA). Every phase of the roadmap has shipped. |
| 2026-12-13 | **Phase 21 shipped**: `tcp` targets reached by a forwarded port after the same admission as a session, recorded and captured as `.pcap`; no agent tool opens one. |
| 2026-12-13 | **Phase 20 shipped**: an escrow export, sealed to a recipient's public key on a schedule, opened offline with the file and the key alone. |
| 2026-12-13 | **Phase 19 shipped**: a person's client certificate signs them in and holds at every request; an agent's X.509-SVID at the agents' door, `proof:mtls`. |
| 2026-12-13 | **Phase 18 shipped**: one account, vaulted once, attached to many targets, opened at each under its grants and rotated once at its home. |
| 2026-12-13 | **Phase 17 shipped**: one search of people's sessions and agents' runs, the audit list filtered, retention behind a signed anchor. |
| 2026-12-13 | **Phase 16 shipped**: groups as grant subjects, at every door, from every sign-in source. |
| 2026-12-13 | **Phase 15 shipped**: every run a runner can do is CI; `strict` and SCIM from a real tenant moved to the open items; v0.2.0, carrying Phases 8 to 15, pinned for the maintainer to tag. |
| 2026-12-13 | Phase 15: the runs on real software are CI's `real-software` job; `-carry-chain-key`. Left: `strict` on Windows, SCIM from a real tenant, the release. |
| 2026-12-13 | **Phase 14 shipped**: DM, DN, EB, EE and EF fixed, each with a test; `docs/SECURITY-GAPS.md` lists no open finding. |
| 2026-12-12 | **Phase 15 run on the Mac mini**: the boxes this machine can run pass, three defects found and fixed with tests; Phase 15 stays open for `strict`, SCIM, a chain decision, the CI jobs and the release. |
| 2026-12-12 | **Phases 14–22 planned**, after an audit of the whole repository (EC and ED fixed, EE and EF open): what the audits left open, a run on a real deployment, and the seven rows of the comparison that had no phase (groups as grant subjects, the record searched and kept, one account for many targets, certificates at the door, secrets that survive the PAM, raw TCP tunnels, a FIPS build). |
| 2026-12-10 | Phase 13 shipped: one view of risk; the last rows of Tier 15 struck. All thirteen phases are shipped. |
| 2026-12-10 | Phase 12 shipped: sign-in depth; four rows of Tier 9 struck. |
| 2026-12-10 | Phase 11 shipped: keys that say what they are; two rows of Tier 15 struck. |
| 2026-12-10 | Phase 10 shipped: the merge reviewed; DK and DL fixed, DM and DN open. |
| 2026-12-10 | Phase 9 shipped: one name per person; CX closed, no finding of the server's self-audit open. |
| 2026-12-10 | Phase 8 shipped: one of each. Nine steps, as built under the phase; two seams left for Phase 10. |
| 2026-12-09 | **Phases 8–13 planned**: one of each package (the end of rule 3), one name per person (CX), the merge reviewed, keys that say what they are, sign-in depth, one view of risk. |
| 2026-12-07 | **Release v0.1.1**: Phases 2 to 7, the one program. |
| 2026-12-07 | **Phase 7 shipped.** Step 5: `agentbroker/` is gone; its documents are in `docs/`, its examples in `deploy/`, its map in `CLAUDE.md`. "Where it starts" is one column. On 2026-12-04 it measured two: the server (`pam-server`) came from PAMv1 v0.0.82, lived at the repository root, had about 86,000 lines of Go without tests, `v2:` vault tokens, 47 tables and 75 migrations, a 5250 console and the image `ghcr.io/morandeirachema/pamv1:0.0.82`, signed; the agent broker (`pamvmcp`) came from PAMvMCP v0.1.70, lived in `agentbroker/`, had about 52,000 lines, `v1:` tokens (one master key), 33 tables and 41 migrations, a different 5250 console and no published image. |
| 2026-12-07 | Phase 7, step 4: one binary (`pam-broker`, its image and its manifests retired; `program.Run` only in `pam-server`; CI's `broker-*` jobs folded into the module's; the server refuses the agent broker's tables in its default schema). |
| 2026-12-07 | Phase 7, step 3: one console (`/agents/` on `pam-server`'s listener, `program.Options.Mount`, the agent broker's listener the agents' door alone). |
| 2026-12-07 | Phase 7, step 2: one configuration (`config.SharedSettings`, `takeShared`, the server's bootstrap-key rule). |
| 2026-12-07 | Phase 7, step 1: `pam-server -checkpolicy`, `-merge-people` and `-rewrap`, from the agent broker's `program` package. |
| 2026-12-07 | Phase 7 planned from the code: five steps (the flags, one configuration, one console, one binary, `agentbroker/` gone). |
| 2026-12-07 | **Phase 6 shipped.** Step 4c: one export, the evidence pack (`internal/evidence`) over the one trail, scoped; `pam-server -verify-export`; the old broker chain's head in the trail. |
| 2026-12-07 | Phase 6, step 4b: one SIEM stream in `pam-server` (`oneStream`, `takeOverCursor`, `program.Options.SIEM`). |
| 2026-12-07 | Phase 6, step 4a: one engine for both SIEM streams (`internal/auditfwd`), each program's stream as before. |
| 2026-12-07 | Phase 6's fourth step re-planned from the code: one engine, one stream, one export (a, b, c). |
| 2026-12-07 | Phase 6, step 3c: the intent before the action on the server's paths; step 3, one trail, done. |
| 2026-12-07 | Phase 6, step 3b done: the agent broker's rows are the one trail's in `pam-server` (`trail.Open`, `trail.Over`, the joining row); its readers read its own tables, then the trail. |
| 2026-12-07 | Phase 6, step 3b, first part: one signer. `auditchain.Signers` keeps both programs' chains signing under the agent broker's lineage; the server's head answers it. |
| 2026-12-07 | Phase 6, step 3a: the server's trail is chained always with the library (migration `0081`, `TrailStore`, `OpenTrail`), under keys both programs share. |
| 2026-12-07 | **Phase 6's third step re-planned from the code:** the server's trail chained always with the library, the agent broker writing it in `pam-server` (eleven store methods over the server's), and the intent before the action on the server's paths. |
| 2026-12-07 | Phase 6, step 2: one OCSF mapping for both programs (`internal/ocsf`); the agent broker's is deleted; the vocabularies share twelve names and no collision. |
| 2026-12-07 | Phase 6, step 1: one chain library (`internal/auditchain`, the agent broker's), the server's old copy a verifier (`auditchain/legacy`), each format pinned. |
| 2026-12-07 | **Phase 6 planned in steps** from both programs' code: one chain library, one vocabulary and mapping, one trail (the trails written before stay as they are, verifiable, and the one trail starts from their signed heads), one stream and one export. |
| 2026-12-07 | **Phase 5 shipped.** Step 5c: in `pam-server` the inventory is one (`inventory.Over`, `MoveInventory`), under the server's gates; `pam-broker` alone keeps its own until Phase 7. |
| 2026-12-07 | Phase 5, step 5b: the door admits (`Admit`), grants name agents (subject type `agent`, `broker/0056`), and agent-only grants close nothing to people; `pam-broker` alone keeps its own inventory until Phase 7, re-planned from the code. |
| 2026-12-07 | Phase 5, step 5a: the server's store learns the agent broker's inventory (`AgentInventoryStore`, the columns of `0078`, grants to agents). |
| 2026-12-07 | **Phase 5's last step re-planned from the code:** one table read by a program that does not ask the server's gates would be Phase 3's hole, so the server's store learns the agent broker's inventory, the server's door admits every tool in both programs (`pam-broker` alone builds one), and then the table becomes one. |
| 2026-12-07 | Phase 5, step 4: the server's broker gives way; what it alone did is carried across (`list_targets`, its agent keys, its chain read-only) or dropped, with the reason. |
| 2026-12-07 | Phase 5, step 3: the agent broker's `ssh_exec` and `winrm_exec` reach the server's targets through the server's own agent door. |
| 2026-12-07 | **Phase 5 re-planned from the code:** before the server's broker gives way, the agent broker reaches the server's targets through the server's own agent door, whose gates already decide every control the server puts on a target or a credential; one inventory comes last. |
| 2026-12-07 | Phase 5, step 2: `pam-server` runs the agent broker in its own process (`internal/agents/program`, `PAM_AGENT_BROKER_LISTEN_ADDR`). |
| 2026-12-07 | Phase 5, step 1: the agent broker's packages are `internal/agents/`. |
| 2026-12-07 | **Phase 5, planned in steps** from both programs' code: the agent broker's code joins the shared core; `pam-server` serves it; the server's broker gives way; one inventory. |
| 2026-12-07 | **Phase 4 shipped: one identity.** Step 5: the server's sign-ins through a provider are proofs in the agent broker, and four-eyes knows the calls made for a person of a directory. |
| 2026-12-07 | Phase 4, step 4: sign in once (`PAM_AGENT_BROKER_URL`, the portal's menu 43). Step 5 re-planned from the code: the server's sign-ins count as proofs in the agent broker, since one table would weaken the server's rule of one subject per name. |
| 2026-12-07 | Phase 4, step 3: one table of people, merged with the operator's consent (`pam-broker -merge-people`). |
| 2026-12-07 | Phase 4, step 2: the agent broker resolves people with the server's resolver, and holds them to their networks and device. |
| 2026-12-07 | **Phase 4 re-planned from the code:** people merge only with the operator's consent, because a silent merge would make each program's administrators administrators of the other; the agent broker first resolves people with the server's resolver, then the tables merge, then the consoles share a sign-in. |
| 2026-12-07 | Phase 4, step 1: one vocabulary. The agent broker's roles and capabilities are the server's, which gains `manage_agents`. |
| 2026-12-07 | **Phase 4, planned in steps** from both programs' code: one vocabulary, one table of people (a name both hold stops the move), sign in once through the shared tables and the server's session, one record of who proved which subject. |
| 2026-12-07 | **Phase 3 shipped: one database, one migration history.** The inventory moves with Phase 5, where the agent broker's calls come under the server's governance (decided from the code: sharing it sooner would let each program use the other's credentials under its own rules). |
| 2026-12-07 | **Phase 3, step 4: the server's inventory tables carry the agent broker's columns** (migration `0078`), ready for its rows. |
| 2026-12-17 | **Release v0.4.0**: Phases 23 to 29 and the thirty fixes of their review. |
| 2026-12-17 | **Release v0.4.1**: the four findings the review left open, fixed, and a session id with one spelling. |
| 2026-12-17 | Phases 30 to 35 planned: web sessions to self-hosted consoles, Kubernetes exec sessions for people, evidence on write-once storage, just-in-time directory groups, MySQL accounts made per session, a standing key removed on a finding. |
| 2026-12-17 | Phase 30 shipped: web sessions to self-hosted consoles. |
| 2026-12-17 | Phase 31 shipped: Kubernetes exec sessions for people. |
| 2026-12-18 | Phase 32 shipped: evidence on write-once storage. |
| 2026-12-18 | Phase 33 shipped: just-in-time directory groups. |
| 2026-12-18 | Phase 34 shipped: MySQL accounts made per session. |
| 2026-12-18 | Phase 35 shipped: a standing key removed on a finding. Every planned phase has shipped. |
| 2026-12-18 | **Release v0.4.2**: Phases 30 to 35. |
| 2026-12-18 | Phase 36 planned: an agent's lineage, read in one place (Tier 17 of the comparison, Palo Alto Networks buying Clutch Security). |
| 2026-12-23 | Phase 36 shipped: an agent's lineage, read in one place. Every planned phase has shipped. |
| 2026-12-24 | **Release v0.4.3**: Phase 36, and the fixes of findings FP, FQ and FR and of single sign-on. |
| 2026-12-24 | **Release v0.4.4**: the fixes of findings FS and FT. |
| 2026-12-25 | **Release v0.4.5**: the fixes of findings FU, FV, FW and FX. |
| 2026-12-25 | **Release v0.4.6**: the fixes of findings FY and FZ. |
| 2026-12-26 | Phase 37 planned: a deleted credential that can come back (Tier 18 of the comparison, Password Safe 26.4). |
| 2026-12-26 | Phase 37 shipped: a deleted credential that can come back. Every planned phase has shipped. |
| 2026-12-26 | **Release v0.4.7**: Phase 37, and the fixes of findings GA and GB. |
| 2026-12-26 | Phase 38 planned: a password changed at the hour its owner chose (Tier 18 of the comparison, Password Safe 26.4). |

| 2026-12-07 | **Phase 3, re-planned from the code.** The inventory (`targets`, `credentials`, `target_grants`) moves as one unit, with how the two programs' vocabularies and ids meet; `users`, `agent_keys` and `audit_events` move with Phases 4, 5 and 6, which decide what they mean. |

| 2026-12-07 | **Phase 3, step 4 begins: `settings` shared.** The agent broker's runtime state lives in the server's table; the server's configuration export carries only configuration. |
| 2026-12-07 | **Phase 3, step 3: shared key material, one KEK.** The agent broker's keys live in the server's `key_material`; it applies the server's migrations first. |
| 2026-12-07 | **Phase 3, step 2: the agent broker's tables leave the default schema.** They live in `broker`; a database written before moves them on the first start. |
| 2026-12-07 | **Phase 3's plan, refined after step 1.** The agent broker's tables leave the default schema before any table is shared (a database with only them would collide with the server's on seven names), and the first shared table, `key_material`, comes with one KEK: both programs build the same AADs. |
| 2026-12-07 | **Phase 3, step 1: one database, two schemas.** `PAM_DATABASE_SCHEMA` puts the agent broker in a schema of the server's database; CI runs both programs against one. |
| 2026-12-07 | **Phase 3, planned in steps.** One database with two schemas first, then one KEK, then the eight shared tables one at a time, the rest of the agent broker's tables, and the two old databases' migrations; measured from both schemas as they are. |
| 2026-12-07 | **Phase 2 shipped.** The agent broker seals with the server's vault and its KEK providers; its `v1:` tokens still open and `-rewrap` converts them; KEK rotation reads the same variables in both programs. |
| 2026-12-07 | **Both open items from the documentation audit done.** Both programs say PAMv2 in what a person reads, and what other systems match on keeps the old name; the two watch tests write each version whole. |
| 2026-12-07 | **Two open items from the documentation audit.** The server still calls itself PAMv1 in text a person reads (about 200 strings), of which three are formats that keep the name; and the agent broker's `policy.TestWatch` can fail on a slow runner, with its cause. |
| 2026-12-06 | **Phase 1 shipped as v0.1.0.** Both images published, signed and attested; the README, the changelog and the wiki say so. |
| 2026-12-06 | **Phase 1, under way.** Both programs' images, the chart, the Kubernetes objects, the appliance and the agent broker's binary carry PAMv2's names; the release pipeline publishes both programs; the maintainer chose `v0.1.0`. It ships with that tag. |
| 2026-12-04 | **Phase 0.** The roadmap is written: where the merge starts, its rules, Phases 0–7, and the open items both predecessors carried. |
