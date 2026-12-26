# Upgrading to PAMv2's names

PAMv2's first release, v0.1.0, is the first to publish both programs, and it renamed what a
deployment is made of. Until then the server's objects were named `pamv1` and the agent
broker's `pamvmcp`. This page says what an existing PAMv1 or PAMvMCP deployment has to
rename, what keeps its old name, and how to move. No database migration is involved. The
programs read the same data, keys and settings as before.

## The server (`pam-server`, the code that was PAMv1)

| What | Before | From v0.1.0 |
|---|---|---|
| Image | `ghcr.io/morandeirachema/pamv1` | `ghcr.io/morandeirachema/pamv2` |
| Helm chart | `deploy/helm/pamv1`, chart `pamv1` | `deploy/helm/pamv2`, chart `pamv2` |
| Namespace | `pamv1` | `pamv2` |
| Label `app.kubernetes.io/name` | `pamv1` | `pamv2` |
| CloudNativePG cluster | `pamv1-pg` (`pamv1-pg-rw`, secret `pamv1-pg-app`) | `pamv2-pg` (`pamv2-pg-rw`, `pamv2-pg-app`) |
| Flux objects | `GitRepository` and `Kustomization` `pamv1`, `pamv1-secrets`; tag `pamv1/v0.0.82` | `pamv2`, `pamv2-secrets`; tag `v0.1.0` |
| Terraform defaults | `namespace = "pamv1"`; RDS `name = "pamv1-pg"` | `pamv2`; `pamv2-pg` |
| Helm values the console exports | `secretKeyRef` named `pamv1-secrets` | `pamv2-secrets` |
| Appliance | VM `pamv1-appliance`, user and service `pamv1`, `/etc/pamv1`, `/var/lib/pamv1`, `/opt/pamv1` | the same with `pamv2` |

The binary is still `pam-server`, the workload and its Service are still `pam-server`, and the
compose file's services and volumes were never named `pamv1`, so a compose deployment only
needs the new image or a rebuild.

**Two ways to move a cluster.** The image does not care what its namespace is called, so the
least work is to keep the old names:

- **Raw manifests or Terraform, keeping the old names.** Change only the image:
  `kubectl -n pamv1 set image deployment/pam-server pam-server=ghcr.io/morandeirachema/pamv2:0.1.0`,
  or pass `-var namespace=pamv1` to Terraform. Do not apply the new manifests wholesale over
  the old namespace: the Deployment's selector label changed, which Kubernetes refuses to
  update, the NetworkPolicy would let the server reach only `pamv2-pg`, and a new, empty
  `pamv2-pg` database cluster would be created beside yours.
- **Helm, keeping the old names.** `helm upgrade pamv1 deploy/helm/pamv2 -n pamv1 --set nameOverride=pamv1`
  keeps every object's name and selector. Two defaults also changed, so set them if you use
  them: `ingress.tls.secretName` (was `pamv1-tls`) and
  `networkPolicy.postgresPodLabels.cnpg\.io/cluster` (was `pamv1-pg`).
- **Moving to the new names.** Back up the database and keep the keys apart from it, as the
  [backup runbook](../docs/BACKUP-AND-RESTORE.md) says; deploy into `pamv2` with the **same**
  `PAM_MASTER_KEY` (or KEK settings), `PAM_API_KEY` and break-glass hash; restore the dump into
  `pamv2-pg`; then remove the old namespace. Without the same key the restored credentials do
  not open.

**Flux.** Both Kustomizations have `prune: true`. Deleting the old `pamv1` Kustomization
deletes everything it applied. Set `prune: false` on it and let it reconcile once before
removing it, or keep its name and only move its `GitRepository` to the tag `v0.1.0`.

**Terraform's managed database.** The `cloud-postgres` module's resources were renamed, and its
`moved` blocks carry an existing state to the new addresses. The instance's identifier is
`var.name`, whose default changed: set `name = "pamv1-pg"` to keep your instance. Its
`deletion_protection` refuses the replacement a changed identifier would otherwise plan.

**The appliance.** An `.ova` is a new machine, not an upgrade. An existing PAMv1 appliance keeps
its names; rebuild its binary from `/opt/pamv1/src`, or move to a new appliance with the same
backup-and-restore procedure.

**What keeps PAMv1's name.** Strings the server writes into data, onto the wire or into other
systems keep `pamv1`, because changing one is a format change with a migration, not a rename:
the Conjur variable prefix (`PAM_CONJUR_POLICY_PREFIX`, default `pamv1`), the RADIUS
NAS-Identifier default, the key-wrapping and live-session AAD strings, SSH certificate key IDs
(`pamv1:<actor>@<target>`), the probe's SSH request and channel types (`probe@pamv1`), the web
terminal's subprotocol, the prefix of a just-in-time database role (`pamv1_zsp_`), the Kubernetes field manager, Slack action IDs, and the names of exported files. These keep
the capitalised `PAMv1`, because another system stores or matches on them:

- **The AWS KMS encryption context**, `{"app": "PAMv1"}`. KMS binds it into every data key it
  wraps, so a key wrapped under one context does not unwrap under another: it can only change
  together with a re-wrap of every secret (`pam-server -rotate-kek`).
- **The SIEM records' source**: the vendor and product of the CEF and LEEF headers, the syslog
  APP-NAME of forwarded records and of syslog alerts, and an OCSF event's `metadata.product`.
  SIEM rules match on them.
- **The SQL Server proxy's server name** in the error messages it sends a client.
- **The User-Agent of the server's Kubernetes API requests**, which a cluster's audit log
  records.
- **The comment of the key revocation list** the SSH certificate authority serves, a file the
  targets hold.

## The agent broker (`pam-broker`, the code that was PAMvMCP)

This is how v0.1.0 renamed PAMvMCP's deployment. Since Phase 7 `pam-broker` is retired, and the
agent broker runs in `pam-server`: after these renames, move as
[Phase 7, step 4](#phase-7-step-4-one-binary) says.

| What | Before | From v0.1.0 |
|---|---|---|
| Binary | `pamvmcp` (`agentbroker/cmd/pamvmcp`) | `pam-broker` (`agentbroker/cmd/pam-broker`) |
| Image | none published; the manifests named `ghcr.io/morandeirachema/pamvmcp` | `ghcr.io/morandeirachema/pamv2-broker`, signed and attested |
| Image entrypoint | `/pamvmcp` | `/pam-broker` |
| Namespace | `pamvmcp` | `pamv2-broker` |
| Deployment, ServiceAccount, NetworkPolicy, PodDisruptionBudget | `pamvmcp` | `pam-broker` |
| Services | `pamvmcp-admin`, `pamvmcp-mcp` | `pam-broker-admin`, `pam-broker-mcp` |
| Secret, ConfigMap | `pamvmcp-secrets`, `pamvmcp-policy` | `pam-broker-secrets`, `pam-broker-policy` |
| Label `app` | `pamvmcp` | `pam-broker` |
| Discovery RBAC; the target-cluster example | `pamvmcp-discovery`; `pamvmcp-tools`, `pamvmcp-minter` | `pam-broker-discovery`; `pam-broker-tools`, `pam-broker-minter` |
| Compose service | `pamvmcp` | `pam-broker` |

**Scripts and jobs** that run `pamvmcp -rewrap`, `-verify-export`, `-checkpolicy` or `-genkey`
run `pam-broker` with the same flags. A pod spec that overrides the command with `/pamvmcp`
must say `/pam-broker`.

**Kubernetes.** The agent broker keeps no state in its namespace: its database is the one
`PAM_DATABASE_URL` names. To move, create `pam-broker-secrets` in `pamv2-broker` with the same
values as `pamvmcp-secrets` (the same `PAM_MASTER_KEY` above all), apply `agentbroker/deploy/k8s`,
check that the new pods are ready, point agents and administrators at the new Services, then
delete the `pamvmcp` namespace. If you enabled discovery, apply the new `discovery-rbac.yaml`
too. Service accounts you created in target clusters from the example keep working under the
names your stored credentials give them.

**Docker Compose.** The database, its user and its volume keep the name `pamvmcp`, so
`docker compose up --build --remove-orphans` starts `pam-broker` on the same data and removes
the old `pamvmcp` container.

**What keeps PAMvMCP's name.** As on the server's side, what the agent broker writes into data,
onto the wire or into other systems keeps `pamvmcp`: the key-derivation and audit-chain labels,
the evidence pack's format, cookie and OAuth state names, the label and annotation keys
`pamvmcp.io/agent`, `pamvmcp.io/agents` and `pamvmcp.io/admin` (your namespaces and workloads
carry them), SQL application names, the SIEM product field and the Sigma rules that match it, the MCP
`serverInfo` names, and the configuration directory `/etc/pamvmcp` in the image, where
deployments mount their policy. The capitalised `PAMvMCP` stays where a receiver matches on
it: the `X-PAMvMCP-Signature`, `X-PAMvMCP-Batch` and `X-PAMvMCP-Records` headers of alert
and SIEM deliveries, and an OCSF event's `metadata.product.vendor_name`.

## After v0.1.0: what the programs say

v0.1.0 renamed what a deployment is made of. The release after it renames what the two
programs say to people. Nothing is migrated and no setting changes, but a mail filter, an
`expect` script or a search that matched the old words needs the new ones:

| What | Until v0.1.0 | After |
|---|---|---|
| The server's messages to an operator (SSH, PostgreSQL, SQL Server, Telnet, WinRM) and the notes it writes into recordings | `PAMv1: …` | `PAMv2: …` |
| The WinRM command loop's prompt | `PAMv1 <target>> ` | `PAMv2 <target>> ` |
| Subjects of alert and daily-report e-mails | `[PAMv1] …` | `[PAMv2] …` |
| The truncation marker on output cut at 4 MiB | `[PAMv1: output truncated at 4 MiB]` | `[PAMv2: output truncated at 4 MiB]` |
| The issuer a new TOTP enrolment shows in an authenticator app | `PAMv1` | `PAMv2`; an existing enrolment keeps its label and keeps working |
| The browser extension | **PAMv1 Autofill** | **PAMv2 Autofill**; reload it from `extension/` |
| The agent broker's CIBA binding message, shown on a phone | `PAMvMCP:<call>:<agent>:<tool>` | `PAMv2:<call>:<agent>:<tool>` |
| The name the agent broker's OAuth client and protected resource give themselves | `PAMvMCP` | `PAMv2 agent broker`, which an authorization server shows on its consent screen; a dynamic registration made before keeps the name it registered |
| The agent broker's detection rules | titled `PAMvMCP …` | titled `PAMv2 …`; ids and what they match are unchanged |

A recording made before keeps its own notes, so a search over recordings should match both
prefixes. The tool descriptions an agent reads name PAMv2 now: an MCP client that pins the
descriptions it was first shown sees them change once. Every name listed under "What keeps"
above stays as it is.

## Phase 2: one vault

The agent broker seals its secrets with the server's vault. **Nothing has to change at the
upgrade**: with the same `PAM_MASTER_KEY` it starts on the same database, and every secret it
sealed before (a `v1:` token) still opens. Afterwards:

1. **Convert, once**, with the broker stopped and in the server's environment: `pam-broker
   -rewrap` prints `converted: N rewrapped: 0 kept: M`. It is one transaction, and a second run
   keeps everything. Until it has run, keep `PAM_MASTER_KEY` set even if the root key moves
   elsewhere: a `v1:` token opens only under it.
2. **Rotation reads the server's variables.** The KEK in use is `PAM_KEK_*` and
   `PAM_MASTER_KEY`; the one every token moves to is `PAM_NEW_KEK_PROVIDER`,
   `PAM_NEW_MASTER_KEY` and `PAM_NEW_KEK_*`, as for `pam-server -rotate-kek`. A runbook that set
   `PAM_MASTER_KEY` to the new key and `PAM_MASTER_KEY_OLD` to the current one is refused with
   that message: run `PAM_NEW_MASTER_KEY=<new key> pam-broker -rewrap` instead, then point
   `PAM_MASTER_KEY` at the new key and restart.
3. **The root key can leave the host.** `PAM_KEK_PROVIDER=vault-transit` or `aws-kms`, with the
   server's `PAM_KEK_*` settings (the agent broker's `deploy/k8s/deployment.yaml` lists them),
   puts it in Vault Transit or AWS KMS. Get there with a rotation to that provider.

## Phase 3, step 1: one database

Both programs can run against one PostgreSQL database: the server in its default schema, the
agent broker in a schema of its own (step 2). To move an agent broker database into the server's:

1. Start the agent broker once on this release, on its own database: its tables move into its
   schema (step 2) and its key material into the shared table (step 3).
2. Stop it and put it on the server's KEK (step 3): `PAM_NEW_KEK_*` or `PAM_NEW_MASTER_KEY` set
   to the server's, then `pam-broker -rewrap`.
3. Copy its schema and its key material across, as the role it will connect as:

   ```bash
   pg_dump --format=custom --no-owner --schema=broker --dbname="$BROKER_DATABASE_URL" \
     | pg_restore --no-owner --role="$BROKER_ROLE" --dbname="$SERVER_DATABASE_URL"
   pg_dump --format=custom --no-owner --data-only --table=public.key_material --table=public.settings --dbname="$BROKER_DATABASE_URL" \
     | pg_restore --no-owner --data-only --dbname="$SERVER_DATABASE_URL"
   ```

4. Point the agent broker at the server's database (`PAM_DATABASE_URL`) and the server's KEK,
   and start it.

The agent broker checks at start that every secret it holds opens, so a copy that lost a row's
envelope does not start quietly. Its own database can be dropped once it runs from the shared one.
Both programs still keep separate tables, keys and migration histories: the next steps of
Phase 3 merge them.

## Phase 3, step 2: the agent broker's own schema

The agent broker's tables now live in a schema of their own, `broker` unless
`PAM_DATABASE_SCHEMA` names another (never `public`: the tables both programs will share go
there). A database written before keeps them in the default schema until the agent broker's
first start on this release moves them, with their rows and the migration history, in one
transaction and before anything else runs; a second start moves nothing.

- **Back the database up first**, as before any upgrade.
- **The agent broker's database role needs the right to create a schema**, which a database's
  owner has: the compose file's role and a CloudNativePG application user own their databases. A
  role without it fails the first start with the error PostgreSQL gives, and nothing moves;
  `GRANT CREATE ON DATABASE <name> TO <role>` gives it.
- A script or query that reads the agent broker's tables directly names the schema
  (`broker.audit_events`) or sets `search_path` to it.

## Phase 3, step 3: shared key material, one KEK

The agent broker's keys under custody (the audit chain's HMAC key and head signer, its OAuth
client key) now live in the table the server keeps for its own, `key_material` in the default
schema. On its first start the agent broker applies the server's migrations there, which in a
database of its own creates the server's tables, empty, and needs the right to create in that
schema (a database's owner has it); then it moves its keys across, in one transaction. The names
never collide: a name both programs hold stops the move, and nothing moves.

**In a database both programs use, they use one KEK.** Both seal key material under the same AAD
(`keymaterial:<name>`), so either opens the other's, and each refuses to start on a token it
cannot open. Put the agent broker on the server's KEK before it joins the server's database
(step 1 says when); the server's `-rotate-kek` and the agent broker's `-rewrap` then each re-seal
both programs' keys, and both programs move to the new KEK together.

## Phase 3, step 4: shared settings

The agent broker's settings now live in the server's `settings` table: runtime state such as
the kill switch, the idle and risk stamps, the OAuth client keys' list and the usage clock. The
first start moves them in one transaction; a key both programs hold stops the move, and nothing
moves. Nothing has to change. The server reads only the keys it knows as configuration, and its
IaC export (menu 14) carries only those. A query that read the agent broker's state reads
`public.settings` now.

## Phase 3, last step: one migration history

Both programs' migrations are now recorded in one `schema_migrations`, in the default schema:
the server's by number, as before, the agent broker's under `broker/` and its file's name. On its
first start on this release the agent broker adopts the history it kept in its own schema, every
version and when it was applied, and drops that table, in one transaction. Nothing has to
change; a script that read `broker.schema_migrations` reads
`public.schema_migrations WHERE version LIKE 'broker/%'` instead.

## Phase 4, step 3: one table of people

On PostgreSQL the agent broker's people now live in the server's table of people. They do
not move by themselves: merging them widens what people may do, since each of the agent
broker's people takes their role into the server and each of the server's people takes theirs
into the agent broker. Until an operator has merged them, an agent broker whose database still
holds people of its own refuses to start and names the command. A database with none, a new one
included, needs nothing.

1. Stop every replica of the agent broker.
2. In its environment (the same `PAM_DATABASE_URL` and settings), run
   `pam-broker -merge-people`. It changes nothing: it prints, person by person, who moves and
   what they gain, what stops the merge, and the plan's digest.
3. Settle what stops it. A name both programs hold is one person only if you say so: add
   `-same <name>` and they keep the server's row, role and token, and gain the agent broker's
   groups and proofs (their agent broker token stops working); if they are two people, rename
   one first. A person of the server under a name the agent broker keeps for itself (`admin`,
   `approver`, `auditor`, `agent`, `system`, `bootstrap`, `anonymous`) or under an agent's name
   must be renamed in the server first.
4. Run it again with `-confirm <digest>`, the same `-same` names included. Exactly the plan you
   read is applied, in one transaction, and recorded as `people.merged`; if anyone changed in the
   meantime the digest no longer matches and nothing moves.
5. Start the agent broker.

With Docker Compose: `docker compose run --rm pam-broker -merge-people` (the service's entry
point is `pam-broker`). On Kubernetes, scale the agent broker to zero and run the same image once
with the same environment and the arguments, for example as a Job.

What else changes, for the agent broker's operators:

- A policy rule's `approvers:` admits roles and groups, not a person's name, as in the server:
  name a group the person is in.
- A token the agent broker issues or rotates expires after `PAM_USER_TOKEN_TTL_HOURS` when it is
  set; rotating a token or deleting a person ends their sign-in sessions.
- An agent whose owner the server deletes, deactivates or locks is suspended at its next call.
- Someone who manages people through a custom profile creates, rotates and deletes only people
  whose capabilities they hold, gives only groups they are in, and binds no one to a provider
  subject; an administrator does.
- A test database the agent broker's suites ran on before this step holds people of its own:
  drop it, or merge it as above.

## Phase 5, step 4: the server's own broker gives way

`pam-server` has no broker of its own any more. The agent broker serves AI agents, in the
server's process when its policy file is set (`PAM_POLICY_FILE`, on
`PAM_AGENT_BROKER_LISTEN_ADDR`, `:8081`), or as `pam-broker`. What to do:

- **Settings.** Every `PAM_BROKER_*` setting of the server's broker refuses the start, naming
  itself, so that nothing reads as a control it no longer is. Remove them. Only
  `PAM_BROKER_AUDIT_KEY`, `PAM_BROKER_AUDIT_SIGN_SEED` and `PAM_BROKER_AUDIT_SIGN_PREV` stay:
  they read the chain that broker wrote, which stays listable and verifiable
  (`GET /v1/audit…`) until Phase 6.
- **The policy file** is the agent broker's from now on (`PAM_POLICY_FILE`).
  `pam-broker -checkpolicy FILE` names whatever in the old one does not load. Most rules carry
  over as they are (`id`, `tool`, `when`, `effect`, `approvers`, `ttl_seconds`, `agents`,
  `scope`); the rest translate:

  | The server's broker | The agent broker |
  |---|---|
  | `not_agents: [a, b]` | `when: { caller.agent: { not_in: [a, b] } }` |
  | `caller.delegation_depth` | a delegated call carries `caller.delegator` and `caller.actor_chain` |
  | `caller.spiffe_id` | declare the trust domain as a `spiffe:` issuer; the agent is then named by `caller.agent` |
  | `approvers:` naming a person | a role or a group the person is in (Phase 4) |
  | `reveal_credential` | dropped: an agent never sees a secret |
  | `rotate_credential`, `list_credentials` | dropped: rotation is an administrator's act, and a credential's metadata is the agent broker's `list_credentials` for its own targets |

- **Agent keys** move into the agent broker's table on its first start, so an agent keeps its
  token. The move stops, naming the keys, on any the agent broker would not have made: a name an
  agent or a person already holds, a name its rules refuse or keep for themselves, a name held
  twice (a revoked key and its successor), no owner, or a token another key has. A key that was
  stopped there, quarantined or with a budget of zero calls a day, moves disabled, and its
  purpose says why. Rename, give an
  owner, or delete the one not wanted, in the server's `agent_keys`, then start again. Budgets per
  key are dropped: the agent broker's budgets are per rule.
- **SPIFFE identities** do not move: declare the trust domain as a `spiffe:` issuer in the agent
  broker's issuers file and register each agent (`POST /api/agents`, its subject). Quarantine
  becomes disabling the agent or stopping its run.
- **The REST door** (`POST /v1/tool-calls`) is gone: an agent that used it speaks MCP to the
  agent broker's `/mcp`, with the same tools and the same policy. **Token exchange**
  (`POST /v1/token`) is gone: the agent broker's delegation (`delegate`) replaces it.
- **Reaching the server's targets.** Grant each to the agent by name (subject type `agent`,
  since step 5b) or to the `agent` role. Only a grant reaches: a target with no grant is not
  reached by an agent, whatever `PAM_REQUIRE_TARGET_GRANT` says.
- **The console.** Main menus 20, 26 and 27 are gone; the agent broker's console (menu 43, with
  `PAM_AGENT_BROKER_URL`) has agents, approvals and the trail.

## Phase 5, step 5b: grants name agents

- **A grant to an agent has subject type `agent`.** A person's grant (`user`) no longer names an
  agent. On the agent broker's next start, each person's grant that named one of its agents
  becomes the agent's, with its scope, bounds and rights (`broker/0056`). A name that a person of
  the server also holds stays the person's: grant the agent again, as an agent.
- **An agent's grant no longer closes a target to people.** Before, granting an agent a target
  that people reached openly made the target gated, and they lost it. A grant only an agent can
  hold (to an agent, or to the role `agent`) now leaves it open to them. Read the reachability
  review (console menu 31) if you relied on that to close a target, and grant people instead.

## Phase 5, step 5c: one inventory

- **In `pam-server`, the agent broker's inventory is the server's.** At the agent broker's first
  start in `pam-server` on PostgreSQL, its targets, credentials and grants move into the server's
  tables, in one transaction. A target or credential keeps its id where the server's table has
  none by that number, else takes a new one; a credential whose ids changed is sealed again, and
  so is a token still in the agent broker's old `v1:` format. A name both inventories hold,
  whatever its case, stops the start, naming it: rename one, then start again. Stop any
  `pam-broker` on the same database first.
- **`pam-broker` alone refuses a database whose inventory moved.** It keeps an inventory of its
  own until Phase 7. On a database the server also uses, run the agent broker in `pam-server`
  (its policy file, `PAM_POLICY_FILE`, in the server's environment).
- **Who reaches what is the server's answer** in `pam-server`: a grant to the agent (subject type
  `agent`) or to the role `agent`, its safe, label rules, and every gate the server puts on a
  credential. A target or credential either console makes is one row, which the other sees.

## Phase 6, step 2: one OCSF mapping

Both programs' OCSF output now comes from one mapping. Each keeps the product and vendor names it
sent (`PAMv1` for the server, `PAMvMCP` for the agent broker). Rules in a SIEM that read these
fields may need a look:

- **The agent broker's events** (its SIEM stream and `GET /api/audit/ocsf`):
  - `message` is the event's detail; the action is `metadata.labels[0]`, and `api.operation` or
    `finding_info.title`. `api.request.data` and `unmapped.detail` are gone: the detail is in
    `message`, and in `finding_info.desc` for a finding.
  - Severity is graded as the server grades it, and `status_id` and `actor.user.type_id` are new.
  - An action whose verb says nothing is activity 99 (Other), not 3 (Update).
  - `broker.tool_call.pending_approval` is routine API Activity, not a Detection Finding.
- **The server's events** (its stream, `GET /api/audit/ocsf`):
  - `metadata.version` is `1.3.0`, and `metadata.logged_time` and `finding_info.desc` are new.
  - An action ending in `.refused` or `.blocked` is a Detection Finding.

## Phase 6, step 3a: the audit trail is chained always

- **Every new audit row is chained**, with or without `PAM_AUDIT_HMAC_KEY`. The first one opens
  the trail and names the head of the keyed chain before it (`audit.trail_opened`,
  `chain_before:<id>:<hmac>`). The rows before stay as they are, and `PAM_AUDIT_HMAC_KEY`, when
  set, still verifies the keyed ones.
- **The keys are in shared custody**: `audit_hmac_key` and `audit_sign_seed`, sealed by the KEK,
  the names the agent broker's chain uses, so that both programs chain with one key.
  `PAM_AUDIT_HMAC_KEY` and `PAM_AUDIT_SIGN_SEED` seed them only when custody has none. Back up the
  database and the KEK: custody is in them.
- **`GET /api/audit/head`** answers `{"head": {"last_id", "head", "kid", "sig", "ts"}, "public_key"}`
  (the chain library's signed head, as the agent broker serves it) instead of the old checkpoint,
  and always, not only with `PAM_AUDIT_SIGN_SEED`. Archive it as before.
- **`GET /api/audit/verify`** answers `ok` and `broke_at_id` over both chains, with `trail` and
  `before`; `?min_last_id=` set to an archived head's `last_id` answers 409 when the tail is gone.
- **Audit retention archives and no longer prunes**, as it already did with the chain on: set
  `PAM_RETENTION_ARCHIVE_DIR` to keep exporting old rows.

## Phase 6, step 3b: one signer for the trail

- **`GET /api/audit/head`** answers `lineage` beside `head` and `public_key`: the signer lineage,
  root first, as the agent broker's head does. Check an archived head against the key the
  lineage names at its `last_id`.
- **The trail is signed by the signer in force.** When the agent broker has rotated its head
  signer (`POST /api/audit/signer/rotate` on its listener), the server's heads are signed by the
  rotated key too, read from the same `signer_lineage` setting and key custody within a second.
  A lineage that cannot be read refuses the head (503) instead of signing with a stale key.

## Phase 6, step 3b: the agent broker's rows in the one trail

This concerns `pam-server` running the agent broker (`PAM_POLICY_FILE` set); `pam-broker` alone
keeps its own trail until Phase 7.

- **At the first start** the agent broker's trail joins the server's: the server's audit ids jump
  above the agent broker's own (a gap in `audit_events.id` is expected), and one row,
  `audit.trail_joined`, records where the agent broker's own `audit_events` and `chain_events`
  end. Those two tables in its schema get no more rows and stay as they are: back them up with
  the database, as before.
- **Stop every replica of the earlier release before starting this one.** A replica still
  running the earlier release would keep writing to the agent broker's own tables after the
  join, where no reader looks.
- **Its readers read across the join**: the console's audit and chain views, runs, the evidence
  export, rates, budgets and risk windows read its own rows up to the join, then the one trail.
  From the join on that includes the server's rows: the trail is one.
- **Its SIEM stream** (`siem.cursor`) carries the one trail from the join on, the server's rows
  and the tool calls included, as the server's forwarder does. If both are configured, keep one;
  step 4 makes them one stream.
- **`GET /api/audit/verify`** on the agent broker's listener answers `before` beside the
  trail's verification: the chain it kept until the join (409 if either breaks).

## Phase 6, step 3c: the intent before the action

When the audit trail cannot be written, these paths now refuse instead of acting unrecorded.
An operator sees the refusal, and the audit store's health is what to check:

- `POST /api/ca/ssh/sign`, `GET /api/sessions/{id}/stream` and any request under the
  break-glass key answer 503.
- Through the SSH proxy, an `exec` is not run and a WinRM command says
  `audit log unavailable; command not run`.
- In the database proxies, a statement ends the session with `audit log unavailable`.
- `-rotate-kek` writes `vault.kek_rotation_started` before it opens a secret, and refuses to
  start without it. It also opens the one trail with the current KEK (`PAM_AUDIT_HMAC_KEY` and
  `PAM_AUDIT_SIGN_SEED` only seed custody, as at start). If the completion row cannot be
  written it exits non-zero, after saying how many secrets it rotated: they are under the new
  KEK either way.
- A WinRM command through the SSH proxy writes `credential.use` (`op:winrm`, `via:proxy`)
  before it runs, as the REST endpoint does, beside the `winrm.run` written after it.

## Phase 6, step 4a: one engine for the SIEM streams

- **The server's stream** (`PAM_AUDIT_FORWARD_*`) runs on the agent broker's engine. Its records
  and its cursor (`_audit_forward_cursor`) are unchanged, and it still starts at the head.
- **One replica streams** under a lease kept in the settings (`_audit_forward_lease`) in place of
  the advisory lock, as the agent broker's stream does. The lease lapses on its own after at
  least 30 seconds if its replica dies.
- **Over TCP and TLS** one connection is kept between batches and dialled again after a failed
  write; it used to be opened and closed on every pass.
- **A failing collector** is now recorded in the trail (`siem.export_failed` at most once a
  minute, `siem.export_recovered` after) and alerted through `PAM_ALERT_*`, with a backoff of up
  to five minutes between attempts.

## Phase 6, step 4b: one SIEM stream in `pam-server`

- **Set one of the two settings families.** In `pam-server` the stream is one: set either the
  server's `PAM_AUDIT_FORWARD_*` or, when the agent broker runs there, its `PAM_SIEM_URL` or
  `PAM_SIEM_SYSLOG`. Both at once refuse the start, naming both.
- **The cursor and the lease are `siem.cursor` and `siem.lease`.** At the first start the server
  forwarder's cursor (`_audit_forward_cursor`) becomes `siem.cursor`, unless that is already set,
  and the forwarder's two settings are dropped. A stream enabled for the first time starts at the
  trail's head.
- **The agent broker in `pam-server` runs no exporter of its own.** `GET /api/siem/status` on its
  listener answers for the one stream.
- **A cursor from before the join stays where it was.** If the agent broker's stream had not yet
  reached the join (step 3b), the one stream reads the server's trail from that cursor. The agent
  broker's own rows after it stay in its own table, where an evidence export still finds them.

## Phase 6, step 4c: one export

- **A signed pack of the trail**: `GET /api/audit/export?format=pack&since=&until=` (with
  `actor` and `action` as before) on the server answers an evidence pack. Check it offline with
  `pam-server -verify-export pack.json -trust <kid or public key>`, as
  `pam-broker -verify-export` checks the agent broker's. `format=json` and `format=csv` answer
  as before.
- **A scoped pack is a selection.** The check proves each row is inside the period and the
  scope and is signed with the rest, but not that no matching row was left out, which the
  signer vouches for. Export the whole period for that.
- **The old broker's chain** (`GET /v1/audit…`) stays readable and verifiable as a record. At
  the first start of this release the one trail names its head once (`audit.trail_joined`,
  `server_broker_chain_before:`), so its tail cannot be cut unseen.
- **The report** of `-verify-export` names the version as `(version …)` where it said
  `(pamvmcp …)`.

## Phase 7, step 1: `pam-server` takes the agent broker's flags

- **Run the agent broker's one-shot commands with `pam-server`**: `-checkpolicy FILE`,
  `-merge-people` (`-same`, `-confirm`), `-rewrap` and `-verify-export` work there as they do with
  `pam-broker`, in the same environment. `pam-broker`'s own flags keep working until it retires
  (step 4); scripts can move now.

## Phase 7, step 2: one configuration

- **Sixteen settings are read once.** `PAM_API_KEY`, `PAM_AUDIT_HMAC_KEY`,
  `PAM_COMMAND_DENY_FILE`, `PAM_DATABASE_URL`, `PAM_DEVICE_HEADER`, `PAM_K8S_CA_FILE`,
  `PAM_LISTEN_ADDR`, `PAM_LOG_FORMAT`, `PAM_LOG_LEVEL`, `PAM_MASTER_KEY`, `PAM_REQUIRE_HTTPS`,
  `PAM_SSH_KNOWN_HOSTS`, `PAM_TLS_CERT`, `PAM_TLS_KEY`, `PAM_TRUSTED_PROXY_HOPS` and
  `PAM_USER_TOKEN_TTL_HOURS` mean one thing in `pam-server`: the server reads them, and the agent
  broker takes its values. `PAM_LISTEN_ADDR` is the server's listener; the agent broker's stays
  `PAM_AGENT_BROKER_LISTEN_ADDR`.
- **Surrounding whitespace is ignored** in those 16, and in every boolean and integer setting
  of the server's. A value that ends in a newline, as a mounted secret often does, no longer
  refuses the start or misses a match.
- **The bootstrap key's rule is the server's** for both programs: at least 16 characters, unless
  the store is in memory or `PAM_ALLOW_WEAK_API_KEY=true`.

## Phase 7, step 3: one console

This concerns `pam-server` running the agent broker (`PAM_POLICY_FILE` set).

- **The agent broker's console and API are at `<pam-server>/agents/`.** Point people, scripts and
  bookmarks there: `GET /agents/api/targets` where it was `GET <agent broker>/api/targets`. Main
  menu 43 opens `/agents/` signed on as you; `PAM_AGENT_BROKER_URL` is needed only for a console
  that runs somewhere else.
- **`PAM_AGENT_BROKER_LISTEN_ADDR` is the agents' door alone**: `/mcp` answers there, and
  nothing else does. Keep agents pointed at it.
- **Set the agent broker's `PAM_PUBLIC_URL` to `<pam-server>/agents`**: the addresses it gives
  out are built on it. That covers decision links, the OAuth and sign-in callbacks, and its
  client metadata document.

## Phase 7, step 4: one binary

`pam-broker` is retired, and so is its image, `ghcr.io/morandeirachema/pamv2-broker`; v0.1.0 is
the last release with them. The agent broker runs in `pam-server`, which starts it when its
policy file is set (`PAM_POLICY_FILE`).

- **Scripts and jobs** run `pam-server` with the flags they gave `pam-broker`: `-checkpolicy`,
  `-merge-people` (`-same`, `-confirm`), `-rewrap`, `-verify-export`, `-genkey`, `-healthcheck`
  and `-version` (step 1).
- **A `pam-broker` on the server's database** (moved as Phase 3, step 1 says): stop it, add its
  settings to `pam-server`'s environment, `PAM_POLICY_FILE` and the policy it names among them,
  and restart `pam-server`.
  - Its inventory and its trail join the server's at that start (Phase 5, step 5c, and Phase 6,
    step 3b).
  - Agents reach its MCP front door on `PAM_AGENT_BROKER_LISTEN_ADDR` (`:8081`), not on
    `PAM_LISTEN_ADDR`, which is the server's. People reach its console and API under
    `<pam-server>/agents/` (step 3).
  - Where both programs read a setting, the server's value is the one (step 2).
- **A `pam-broker` on a database of its own, with no server**: that database can be the one.
  1. In the agent broker's environment, run `pam-server -merge-people`. It moves the agent
     broker's tables out of the default schema, as its start used to, and shows who would join
     the server's table of people.
  2. Confirm with `-confirm`.
  3. Run `pam-server -rewrap` in the same environment, keeping `PAM_MASTER_KEY`: a database a
     release before Phase 2 wrote (v0.1.0's `pam-broker` among them) holds `v1:` tokens, its
     chain's keys included, and `pam-server` refuses to start on them, naming this command. It
     prints `converted: N`; a second run keeps everything.
  4. Start `pam-server` in that environment, with `PAM_POLICY_FILE`.

  `pam-server` refuses to open a database whose default schema still holds the agent broker's
  tables, as one written before Phase 3 does, and its error names that command. Four of those
  tables have the server's names, and it would take them for its own.
- **A `pam-broker` on a database of its own, beside a server on another**: move its database into
  the server's with `pam-server` alone. (This replaces Phase 3, step 1's procedure, which needs a
  `pam-broker`: the last one, built from the commit before this step, refuses to start or to
  `-rewrap` on a database that holds people until they merge, and its dump left out the agent
  broker's migration history. Found on a real move, PAMv2's Phase 15.)
  1. **Before anything, export and keep the agent broker's evidence**
     (`GET /api/audit/export` on its listener, and `GET /api/audit/head`), as before any move.
  2. Stop it. In its environment, run `pam-server -merge-people` and do **not** confirm: it moves
     its tables into the `broker` schema and shows a plan; its people stay in `broker.users`.
     Then, in the same environment, `pam-server -carry-chain-key`: its chain key has the name the
     server's trail keeps its own under (`audit_hmac_key`, Phase 6), so it is sealed a second time
     as `audit_hmac_key_before`, which the server's database does not hold. It reads and writes
     the key table alone and migrates nothing; a second run changes nothing.
  3. Copy its schema, its settings, its migration history and the carried key into the server's
     database:

     ```bash
     pg_dump --format=custom --no-owner --schema=broker --dbname="$BROKER_DATABASE_URL" \
       | pg_restore --no-owner --dbname="$SERVER_DATABASE_URL"
     pg_dump --format=custom --no-owner --data-only --table=public.settings --dbname="$BROKER_DATABASE_URL" \
       | pg_restore --no-owner --data-only --dbname="$SERVER_DATABASE_URL"
     psql "$BROKER_DATABASE_URL" -c "\copy (SELECT version, applied_at FROM schema_migrations WHERE version LIKE 'broker/%') TO STDOUT" \
       | psql "$SERVER_DATABASE_URL" -c "\copy schema_migrations (version, applied_at) FROM STDIN"
     psql "$BROKER_DATABASE_URL" -c "\copy (SELECT name, value FROM key_material WHERE name = 'audit_hmac_key_before') TO STDOUT" \
       | psql "$SERVER_DATABASE_URL" -c "\copy key_material (name, value) FROM STDIN"
     ```

  4. In the server's environment, with `PAM_POLICY_FILE`: `pam-server -merge-people`, then
     `-confirm` with the digest it prints. Its people join the server's.
  5. Convert the agent broker's secrets to the server's KEK: `pam-server -rewrap` with
     `PAM_MASTER_KEY` set to the agent broker's old key (it opens the `v1:` tokens) and
     `PAM_NEW_MASTER_KEY` (or `PAM_NEW_KEK_*`) set to the server's.
  6. Start `pam-server` in the server's environment with `PAM_POLICY_FILE`: its inventory and its
     trail join the server's, as for a `pam-broker` on the server's database.

  The agent broker verifies its chain from before the move under the carried key (its
  `GET /api/audit/verify` answers `before` with `ok: true`), and the server's trail under its own.
  CI runs this procedure end to end on every push (`databases-of-before.sh`, PAMv2's Phase 15).
- **Docker Compose.** `agentbroker/deploy/docker` is gone, and with it the agent broker's own
  PostgreSQL service: its database moves as the cases above say. In
  `deploy/docker/docker-compose.yml`, uncomment the agent broker's port (`8081`) and its policy
  mount, and set `PAM_POLICY_FILE`. The image no longer carries an example policy at
  `/etc/pamvmcp/policy.yaml`: mount your own.
- **Kubernetes.** `agentbroker/deploy/k8s` and its namespace, `pamv2-broker`, are gone.
  1. Add the agent broker's settings to `pamv2`'s ConfigMap and Secret.
  2. Mount its policy: the commented `agent-policy` volume in `deploy/k8s/deployment.yaml`.
  3. Expose `8081`: the commented lines in `service.yaml` and `networkpolicy.yaml`.
  4. Point agents at it, then delete the `pamv2-broker` namespace.

  With Helm, set `agentBroker.enabled` and `agentBroker.policy`; with Terraform, set
  `agent_broker_policy`.
- **Discovery.**
  1. Apply `deploy/k8s/agent-broker-discovery-rbac.example.yaml`, which binds the service
     account `pam-server` in `pamv2`.
  2. Set `serviceAccountName: pam-server` and `automountServiceAccountToken: true` in the
     Deployment.
  3. Delete the ClusterRole and the ClusterRoleBinding `pam-broker-discovery`.
- **The target-cluster example** (`deploy/k8s/agent-broker-target-rbac.example.yaml`) now names
  its namespace and service accounts `pamv2-agent-tools` and `pamv2-agent-minter`. The ones you
  created from the old example keep working under the names your stored credentials give them.

## Phase 8: one of each

No setting is renamed and no data moves. What a deployment may notice:

- **The server's alert webhook is signed when `PAM_ALERT_WEBHOOK_SECRET` is set.** It was the
  agent broker's setting; both halves read it now, and a `PAM_ALERT_WEBHOOK` delivery carries
  `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>` as `PAM_ALERT_WEBHOOK_URL`'s did.
  A receiver that refused an unexpected header need not change; one that checks it can now
  check both halves' deliveries. Deliveries queue (256) for one worker: under a burst an alert
  that finds the queue full is dropped and logged, where it used to start a goroutine.
- **Kubernetes operations follow no redirect.** A cluster that answers with a redirect is an
  error, as it always was for the agent broker's tools. (An earlier edition of this note said
  `HTTPS_PROXY` stopped being used; the server's client never used it.)
- **`X-Forwarded-For` shorter than `PAM_TRUSTED_PROXY_HOPS`** now reads the TCP peer on the
  server's listener too (it read the chain's leftmost entry). Set the hop count to the proxies
  every request crosses; a request that crosses fewer is keyed, and held to an IP allowlist, by
  the address of the proxy it came from.

## Phase 9: one name per person

Every person's name is kept in one spelling, lower case without surrounding spaces, whichever
sign-in source they come through. When `pam-server` starts on a database written before, migration
0083 renames every row that names a person: users, their sessions, second factors, recovery codes
and WebAuthn credentials, vendors, single-sign-on subjects, grants, safe memberships, label and
restriction rules and review items naming a user, recording collection members, and agents'
owners (the agent broker's migration 0057 too). The audit trail and other history keep the names
they were written with.

- **Two rows that would become one stop the start.** Two users `Bob` and `bob`, two grants on one
  target for them, two second factors: the server refuses with
  `one name per person (PAMv2 Phase 9): these rows would become one …` and names them. Nothing is
  renamed until you choose. List them, offline, against the same database:

  ```bash
  PAM_DATABASE_URL=postgres://… pam-server -one-name
  ```

  then keep one spelling's rows for each (repeat `-keep`, or separate with commas); the other
  spellings' rows in each clash are deleted, in one transaction, and the start goes through:

  ```bash
  PAM_DATABASE_URL=postgres://… pam-server -one-name -keep Bob
  ```

  Choose with care: the rows of the spelling you do not keep (that user's token, factor or grant)
  are gone. A spelling that begins or ends with a space cannot be named with `-keep`; rename that
  row in SQL first.
- **Single sign-on users with capitals are renamed.** A person signed in by OIDC or SAML as
  `Alice@Corp.Example` is `alice@corp.example` from now on, so a grant written for one is the
  other's. Scripts and SIEM filters that matched the capitals on new rows should match the lower
  case; the rows written before keep theirs.
- **Grants and safe memberships typed in capitals** are stored in lower case. The advice to type
  them so is gone.

## Phase 10: the merge reviewed

- **`PAM_COMMAND_ALLOW_FILE` now binds the agent broker's `db_query`** in `pam-server`, as it binds
  the server's database proxies: a statement it does not hold is refused and recorded as
  `command.blocked` with `pattern:"not-allowed"`. A deployment with an allow-list made for its
  people's SQL should check that it holds what its agents run.
- **A target stopped for agents** is refused by the server's door at the moment it runs, not only
  when the agent broker first looks.

## Phase 11: keys that say what they are

- **New agent keys begin `pama_`**, and the agent broker's people's tokens `pamt_`, as the
  server's do. Keys and tokens issued before still work; rotate them to get the prefix.
  `deploy/secret-scanning/gitleaks.toml` recognises all three kinds.
- **`PAM_AGENT_KEY_MAX_DAYS`** (unset: no ceiling). Once set, creating an agent key needs an
  `expires_in_days` within it; a key issued before keeps working until it is rotated, and its
  rotation sets its expiry within the ceiling.
- **Personal tokens** need nothing from a deployment: migration 0084 adds their table.
  `PAM_PERSONAL_TOKEN_MAX_DAYS` (default 90) bounds their life.

## Phase 12: sign-in depth

Nothing changes until a setting is set: a login still lasts 12 hours with no idle timeout, the
second factor is asked at every sign-in, and the proxy takes the token as a password only.
Migrations 0085 to 0088 add a session's last use and three tables (rescue codes, remembered
browsers, people's SSH keys). To turn each on: `PAM_LOGIN_TTL_HOURS`, `PAM_LOGIN_IDLE_MIN`,
`PAM_MFA_REMEMBER_MIN`, `PAM_MFA_RESCUE_FOUR_EYES` (rescues themselves need no setting) and
`PAM_PROXY_PUBLICKEY_LOGIN`; docs/ADMIN-GUIDE.md §7.2 says what each does.

## Phase 13: one view of risk

- **The agent broker's risk score is the one engine's.** Its scale changed: a denied call is 25
  points (it was 2), a blocked command 25 (5), a failed call 5 (1), a rate or budget refusal 15, a
  redaction 20, a first use 6; each signal is capped at 100; the levels are `low`, `medium` (25),
  `high` (50) and `critical` (80) where they were `low`, `elevated` (10) and `high` (30). A
  `PAM_RISK_SUSPEND_AT` chosen on the old scale must be set again: multiply by about five (two
  denials, 4 before, are 50 now). Suspension reads the response score, which leaves out failed
  sign-ins anyone can put on a name. `GET /api/risk`'s signals are the engine's
  (`name`, `count`, `points`, `theme`, `attack`), not `action` and `weight`.
- **The server's findings of agents roughly halve.** A brokered call's outcome was counted twice,
  once from the chain and once from the trail; it is counted once. A finding about an agent that
  sat at `high` may now read `medium`.
- **Nothing else changes**: the new filters and the ranking only read.

## After Phase 13: the audit's fixes (2026-12-10)

Phases 8 to 13 were audited the day they merged (`docs/SECURITY-GAPS.md`, DO to EA). Nothing of
them was in a release; a deployment that ran `main` in between should read this.

- **An upgrade from v0.1.1 with the agent broker now starts.** Migration 0083 updated a table
  the agent broker's migration 0055 had dropped, and such a database refused to start with
  `relation "agent_keys" does not exist`. Nothing was changed by the failed start (each
  migration is one transaction): start the fixed build.
- **Migration 0089** unties rescue codes and remembered browsers from a local row, so both work
  for a directory's people, and gives a person's manager and the requester of a request still
  waiting or approved their one spelling.
- **`pam-server -one-name -keep` deletes more.** Where it deletes an account (a `users` row), it
  deletes that account's sign-ins, second factors, SSO subjects, collection memberships, grants,
  safe memberships and rules too, and reports each count. Before, they became the kept
  person's. A name spelled two ways with one account behind it is still made one name.
- **Revoking a person's sign-ins** (`POST /api/login-sessions/revoke`) now also revokes the
  personal tokens they made and forgets the browsers remembered for their second factor; the
  answer counts both (`tokens_revoked`, `remembered_forgotten`). Locking, deactivating or
  deleting a person forgets the browsers too. Since the audit of 2026-12-12 it also removes the
  keys they registered for the SSH proxy (`ssh_keys_removed`), and **rotating a person's token**
  (`POST /api/users/{id}/token`) removes their personal tokens and those keys as well: a script
  that rotates tokens on a schedule now ends them each time.
- **Every key offered to the SSH proxy counts against `PAM_PROXY_AUTH_RATE_LIMIT`**
  (`PAM_PROXY_PUBLICKEY_LOGIN`), registered or not. An OpenSSH client that offers several keys
  before the right one spends one attempt on each: name the key with `-i` and
  `-o IdentitiesOnly=yes`, or raise the limit for an address many people share.
- **An agent's risk score no longer counts volume.** `high_velocity`, `peer_outlier`,
  `off_hours` and `new_target` are left out of an agent's score at the agent broker (they stay in
  the server's findings). A busy agent that read `critical` for its work reads what was refused
  it. A `PAM_RISK_SUSPEND_AT` set to keep such an agent from being suspended can come down.
- **Policy reads a person's name in one spelling.** `not_agents` entries that name an owner, and
  `caller.on_behalf_of` conditions, match whatever capitals they were written in. A rule that
  had stopped matching since Phase 9 matches again: read `pam-server -checkpolicy` and the
  what-if before the upgrade if a policy names people.
- **The SSH proxy's key sign-in** (`PAM_PROXY_PUBLICKEY_LOGIN`) refuses an `ssh-rsa` (SHA-1)
  signature; an RSA key signs in with `rsa-sha2-256` or `rsa-sha2-512`, which every OpenSSH
  since 7.2 offers. Unknown keys count against `PAM_AUTH_RATE_PER_MIN`: a client that offers
  many keys before the right one should name it (`ssh -i`, `IdentitiesOnly yes`).
- **An enrolment-only session makes no credential.** `POST /api/me/tokens` and
  `POST /api/me/ssh-keys` answer 403 until the second factor is enrolled and the person has
  signed in with it.
- **`PAM_LOGIN_IDLE_MIN` is held at `/agents/`.**
- **New for administrators**: `POST /api/mfa-rescues` (`{"username": …}`) issues a rescue by
  name; `GET /api/ssh-keys` and `DELETE /api/ssh-keys/{id}` list and remove anyone's SSH sign-in
  key (menu 45). The privilege ranking lists the people of a directory who are signed in
  (`directory: true`) and what the agent role gives every agent (`every_agent: true`).

## Phase 14: what the audits left open

The five open findings of the self-audit, closed. Three change what a deployment sees.

- **The bootstrap key stops at the server's doors once an administrator exists (DM).** The server
  reads `PAM_API_KEY_MODE` now, as the agent broker always did, and both take one value. Under
  `bootstrap`, the default, `PAM_API_KEY` is accepted until a person with the admin role exists,
  then refused at every door, the server's API, its SSH and database proxies and the agent
  broker's alike, each refusal recorded as `auth.bootstrap_refused` (at most once a minute per
  door). Before, the server accepted it for ever. **Check before you upgrade**: a script, a
  health probe or a person that still calls the server with `PAM_API_KEY` while an administrator
  exists stops working. Give it a person's token (`POST /api/users`, or a personal token,
  `POST /api/me/tokens`), or keep the old behaviour with `PAM_API_KEY_MODE=always`, which the
  start logs as a warning. On the in-memory demo store the two halves keep their own people, so
  each counts its own administrators; on PostgreSQL they read the one table of people.
- **One command rotates the KEK (DN).** `pam-server -rotate-kek` now also re-seals the agent
  broker's tokens (its call outcomes and retained results, any `v1:` token it sealed before
  Phase 2, read under `PAM_MASTER_KEY`), in the same run, and reports the rotation finished only
  when every token of both halves opens under the new KEK; its record,
  `vault.kek_rotated`, counts the agent broker's (`agent_broker:converted=…,rewrapped=…,kept=…`).
  A runbook that ran `-rewrap` after `-rotate-kek` can drop the second command (running it finds
  everything kept). A database where the agent broker never ran is left without its schema.
- **What a person makes with an expiring token ends with it (EE).** A person whose token expires
  (`token_ttl_hours`, `PAM_USER_TOKEN_TTL_HOURS`) and who makes a personal token with it gets one
  that ends no later than their token (`token.create … capped_by:token`); a key they register for
  the SSH proxy carries that expiry (migration 0091, `ssh_login_keys.expires_at`, shown in
  `GET /api/me/ssh-keys` and `GET /api/ssh-keys`), and after it the proxy refuses the key
  (`proxy.auth_failed … reason:key-expired`). Keys registered before have no expiry and sign in as
  before; a person who signs in through a directory or single sign-on is not held to the expiry
  of a row's token they never used.
- **The images are built with Go 1.27.5 (EF).** Nothing to change; rebuild your own images from
  the Dockerfiles, which name Go's patch release and the module's toolchain together.
- **The privilege ranking (EB)** reads the estate once: nothing to change.

## Phase 15: what the runs on real software fixed (2026-12-12)

`docs/MAC-MINI.md` was run on the Mac mini (`docs/TEST-RUN-2026-12-12-MACOS.md`). Nothing of it
was in a release; a deployment that ran `main` in between should read this.

- **A second factor enrolled under capitals works after the upgrade.** Migration 0083 renamed
  `Alice`'s enrolment to `alice`, but her TOTP secret is sealed under the name it was enrolled
  with: every code was refused (`decryption failed`), at the console, at the proxy's per-session
  MFA and at `POST /api/mfa/verify`, and `pam-server -rotate-kek` stopped at the first such row.
  0083 now keeps that spelling (`mfa_enrollments.sealed_as`) and the server opens the secret with
  it; the next enrolment or KEK rotation seals it under the one name and clears it. **If you ran
  `main` between 2026-12-10 and this fix**, 0083 already renamed your enrolments without the
  spelling (migration 0090 adds the column, empty): each person who enrolled under capitals
  enrols again, or is rescued (`POST /api/mfa-rescues`), and a KEK rotation fails at their row
  until then. `SELECT username FROM mfa_enrollments WHERE sealed_as = ''` lists the rows; the
  audit trail's `mfa.enroll` rows say which spellings they were enrolled under.
- **A `k8s_token_request` credential can be kept.** `pam-server` refused one with
  `cannot create credential`: per-call Kubernetes tokens work now.
- **A database v0.1.0's `pam-broker` wrote** needs `pam-server -rewrap` before its first start,
  and the start says so (Phase 7, step 4, above).
- **Moving an agent broker database beside a server** has a new procedure (Phase 7, step 4,
  above). Since the same day's `pam-server -carry-chain-key` its chain from before the move
  verifies there too: a database moved by the first edition of the procedure, without it,
  answers 409 on `before`, and its record is the evidence export taken before the move.

## Phase 16: groups as grant subjects

- **Nothing changes until a grant names a group.** A grant, a safe membership, a label rule and a
  restriction rule take `"subject_type": "group"`; a deployment that writes none decides every
  connection as before.
- **Migration 0092** adds the groups a sign-in asserted to its session (`sessions.groups`), lets
  label and restriction rules name a group, and writes the approver groups already on people's
  rows in one spelling (lower-case, no surrounding spaces, duplicates dropped). A policy rule's
  `approvers:` is read in the same spelling, so a rule written `DBAs` admits the approver
  group `dbas`: check `pam-server -checkpolicy` and the what-if if a policy relied on two groups
  that differ only in capitals.
- **A sign-in's groups ride with it from now on**: the LDAP and Active Directory `memberOf`, the
  groups claim of Entra ID, OIDC and SAML. A sign-in made before the upgrade carries none until
  the person signs in again.
- **Identity reconciliation** (`POST /api/identity/reconcile`) also revokes a directory sign-in
  that still asserts a group the person has left (`reason:directory-groups-changed`).

## After v0.4.6: background jobs and database connections

- **A replica may open a few more connections to PostgreSQL**, one for each background job while it
  runs (finding GB). If `max_connections` or a pooler in front is set tight, leave room for ten more
  per replica.
- **If the server stopped answering until a restart**, on a machine of four cores or fewer, this
  was a likely cause. `pool_max_conns=20` in `PAM_DATABASE_URL` avoids it on an older version.

## After v0.4.6: Phase 37, a deleted credential that can come back

- **Nothing changes until you set `PAM_DELETED_KEEP_DAYS`** (1 to 365): a deletion stays final.
- **What was deleted before is gone.** Only what is deleted with the setting on can come back.
- **Replace every replica before setting it.** One on the old version deletes for good, and its
  `-rotate-kek` does not re-wrap what is kept: run the rotation with the new version only.
- **Going back to v0.4.6** leaves what is kept in the database, where nothing restores or removes
  it. Restore what you want, and let the rest pass its date, first.
- **A SIEM** sees nine new actions, `deleted.*`, and `deleted:<id> keep_until:<date>` on the rows
  of a kept deletion. Migration 0108 adds two tables and two columns.

## After v0.4.6: OAuth logins that were deleted and not ended

**Only if the agent broker holds OAuth logins** (credentials of kind `oauth_login`). Until v0.4.6,
one deleted by a revoke in the agents' access review, or by the server's own console or API, was not
ended at its authorization server (finding GA). The new version cannot end those: the token went
with the row.

1. **Find them** in the audit trail: each `oauth.login_completed` row names a `target:` and a
   `cred:`. The ones to look at are those whose credential no longer exists and has no
   `credential.delete` row with `revoked_at_server:true`. A `target.delete` row with
   `logins_revoked:` accounts for that many of its target's.
2. **End the consent at the provider**, in the account's list of connected applications.

- **Whatever parses `credential.delete` or `target.delete`** from the server should expect words
  after the id: `kind:oauth_login revoked_at_server:`, `logins_revoked:`, `logins_not_revoked:`.
- No migration and no new setting.

## After v0.4.5: targets that may have opened by themselves

**Do this if `PAM_REQUIRE_TARGET_GRANT` is not `true`.** Until v0.4.5, a target whose last grant
expired, or went with a deleted credential, safe or label rule, opened to everyone who may connect
(finding FZ). The new version stops that from happening again. It cannot tell which targets without
a grant you meant to leave open, so it leaves those as they are.

1. **List the candidates**, once the new version has started: targets that were given a grant at
   some time, have none now, and are open.

   ```sql
   SELECT t.id, t.name, t.host, t.labels
     FROM targets t
    WHERE t.safe_id IS NULL AND NOT t.require_grant
      AND NOT EXISTS (SELECT 1 FROM target_grants g WHERE g.target_id = t.id
                         AND NOT (g.subject_type = 'agent' OR (g.subject_type = 'role' AND g.subject = 'agent')))
      AND EXISTS (SELECT 1 FROM audit_events a WHERE a.action IN ('grant.create', 'grant.expired')
                     AND a.detail LIKE 'target:' || t.id || ' %')
    ORDER BY t.id;
   ```

   It reads the audit trail, so a grant made before the trail was last cut is missed. It does not
   see a target that only a safe or a label rule closed, and it lists one that an allow label rule
   still closes. The console's *What Can This Subject Reach?* (menu 31) shows every target open to
   a person, marked `open`.
2. **Close the ones that should be closed**: *Require grant* on the console's *Change Target*, or
   `PUT /api/targets/{id}/require-grant` with `{"require_grant":true}`.
3. **Look at who used them** while they were open: `GET /api/audit?action=session.start`.

- **A temporary grant no longer ends in an open target.** If you relied on that, open the target on
  purpose with `{"require_grant":false}`.
- **Replace every replica.** One still on the old version does not know the column: it admits
  people to a target the new version keeps closed. Going back to v0.4.5 does the same, so set
  `PAM_REQUIRE_TARGET_GRANT=true` first.
- **`-one-name -keep`**, for a database that comes from before v0.2.0, deletes the grants of an
  account you drop, before this migration runs. Run the query after it too.
- **An inventory CSV** of targets has one more column, `require_grant`. A file exported before
  still imports, and an older server refuses a file with the new column.
- **A SIEM** sees a new action, `target.require_grant_set`. Migration 0107 adds the column.

## After v0.4.5: the SSH gateway takes no SHA-1

- **A very old SSH client is refused**, with `no matching key exchange method found`, `no matching
  MAC found` or `no matching host key type found`. The gateway needs SHA-2 for each, which OpenSSH
  has had since 5.9 (2011). `ssh -Q kex` and `ssh -Q mac` list what a client has. Scripts and
  appliances that open sessions through the gateway are the ones to check.
- **Targets are not affected**: PAMv2 still reaches one that speaks only SHA-1.
- No migration and no new setting.

## After v0.4.4: a password changed on the host

- **Nothing to run or set.** Migration 0106 lets a kept secret version say it was replaced by
  hand (`"reason":"set"`): whatever reads `GET /api/credentials/{id}/versions` should expect it.
- **A receiver of rotation notices** may see a new `cause`, `set-by-hand`.
- **A SIEM** receives `credential.set_secret_refused` as a finding: a password given for an account
  was refused by its host, or was not vaulted.
- **Credentials that `GET /api/reconcile` reports `out_of_sync`** can now be put right without
  deleting them: the admin guide's *A password changed on the host*.
- **Whoever remediates or restores a shared account may need more grants.** A reconcile with
  `remediate=true` now also asks for the account's home, and restoring a kept version for every
  target holding the account (`403` otherwise). A plain reconcile asks what it did.

## After v0.4.3: a host that does not answer is not a wrong password

- **A new reconcile status, `unverified`.** Whatever reads `POST /api/credentials/{id}/reconcile`,
  `GET /api/reconcile` or the `credential.reconcile` rows should expect it: a target that was off
  or did not answer used to be `out_of_sync`. An alert on `out_of_sync` now fires only when the
  target refused the password, or the vault could not open it. `credential.reconcile_scan` ends
  with `unverified:N`.
- **Compare your SIEM with the trail if it receives syslog over `tcp` or `tls`.** Until now the
  first batch after the collector closed the connection (a restart, an idle timeout) was lost
  without an error. The rows are in PAMv2's trail: `GET /api/audit`.
- No migration and no new setting.

## After v0.4.2: Phase 36 and single sign-on

- **Nothing to run or set for Phase 36**: no migration and no new setting. An agent's lineage is
  for whoever holds `read_audit`, and each read of one is on the trail (`agent.lineage_read`).
- **The activity map may class an agent's privilege higher than before**: it now counts a grant to
  the agent's role, a safe and a label rule, not only the grants that name it.
- **Single sign-on reaches the server's console again.** From v0.3.0 to v0.4.2 an OIDC or SAML
  sign-in ended on a blank page with the session's token left in that browser's address bar and
  history. It never went to a server that way, and it ends with the login
  (`PAM_LOGIN_TTL_HOURS`, 12 by default); on a shared computer, clear the history.

## After v0.4.2: what the server's agent tools left out

- **Rotate a password an agent may have been shown.** Until now a host that printed the vaulted
  password on its own, in answer to an agent's `ssh_exec` or `winrm_exec`, handed it to the agent.
  With `PAM_RECORDING_DIR` set, the transcripts (`.ssh.log`, `.winrm.log`) hold the full
  output: a password found in an agent's may have been shown to it.
- **Some of an agent's Windows commands are now refused**: those the deny list names in other
  capitals, and those with cmd's `^` outside quotes, `%VAR:...%`, `cmd /v`, PowerShell's
  `-EncodedCommand` or backtick, or a line break. The manual's §6.16 lists them; an agent sends the
  command as it is meant to run.
- **Refused commands of agents reach the alert webhook** (`PAM_ALERT_WEBHOOK`) as `command.blocked`.

## After v0.4.2: an agent's command runs as the account it names

- **`ssh_exec` and `winrm_exec` run as the account in `username`, or refuse the call.** Until now
  they ran as the target's first account the agent's grants cover, whatever the call named. An
  agent that named another account starts running as that one.
- **An agent that names none, on a target where its grants cover several accounts, is refused**
  (`target has several credentials; name one with the username argument`). Before upgrading, look
  for targets with several credentials that agents reach, and either have the agent send
  `username` (`list_credentials` names them) or scope its grant to one credential.
- **Commands that ran before are on record as what they were**: the trail's `ssh.exec` (`user:`)
  and `winrm.run` (`cred_user:`) name the account that was really used, so compare them with the
  `username` in the call's `args:` to find any that ran as another.

## Phase 35: a standing key removed on a finding

- **Nothing is removed until you set `PAM_SSH_KEY_REMOVAL=true`**, and then only a key one
  administrator asks to remove and a second approves. Migration 0105 adds `ssh_key_removals`.
- **A deployment with one administrator cannot remove a key**: the one who asks never
  approves. Make a second one, or leave it off.
- **A SIEM rule** on `ssh_key.removing` or `ssh_key.removed` sees each removal; a refusal,
  `ssh_key.removal_refused`, is an administrative decision and not exported as a finding.
## Phase 34: MySQL accounts made per session

- **Nothing changes until a `mysql` target holds a `db_zsp` credential** (people) or an
  `ephemeral_role` one (agents). Migration 0104 adds `mysql_accounts`, the record of the
  accounts made; the sweep that reads it runs every minute on one replica and, with no row,
  connects to nothing.
- **A provisioner is no longer an agent's credential**: the agents' inventory does not list a
  credential flagged `provisioner` (on any target). An agent that ran `db_query` as one needs a
  credential of its own (an `ephemeral_role`, or a password).
- **Nobody signs in as an administrative login at the MySQL gateway**: a provisioner or an
  agent's `ephemeral_role` on a `mysql` target is refused there as a session's login. A person
  who did needs a password credential of their own, or a `db_zsp` one.
- **A MariaDB account rotates with `SET PASSWORD = PASSWORD(…)`**, which any account may; it
  needed `CREATE USER` before, through `ALTER USER`.
- **`POST /api/credentials` takes `template`**, on a `db_zsp` credential of a `mysql` target
  only; a request that sends it elsewhere is refused (422).
## Phase 33: just-in-time directory groups

- **Nothing changes in the directory until you name a group** (`PAM_DIRECTORY_GROUPS_FILE`,
  which needs `PAM_LDAP_URL`). Unset, a request that names a group is refused, the
  `/api/directory-groups` routes are absent and no group is read or changed.
- **Migration 0103 changes `access_requests`**: `target_id` may now be NULL (a request for a
  group names none), held by the check `access_requests_one_subject` (a target or a group,
  never both); new `group_*` columns, and a table `directory_group_reconciles`. Every request
  from before reads as it did. A query of your own that joins `access_requests` to `targets`
  on `target_id` leaves the requests for a group out; one that reads `target_id` as never NULL
  should read `COALESCE(target_id, 0)`, as PAMv2 does.
- **Audit details**: the `access.*` rows of a request for a group name `group:<name>` where a
  target's name `target:<id>`. A SIEM rule that parses `target:` from every `access.request`
  sees no target on those.
- **Give PAMv2 an account for groups** (`PAM_DIRECTORY_GROUP_BIND_DN`/`_PASSWORD`) allowed to
  write `member` on the groups you name and nothing else; without one PAMv2 binds as the
  sign-in's service account, which then needs that right.
- **Name groups PAMv2 owns**: a member it did not put there is a finding at the first reading.
  Nest a group of your own in the privileged one rather than naming Domain Admins itself.
- **Before you take a group out of the file, or unset it**, let the windows end or cancel
  them: PAMv2 takes people out only of the groups it manages, and warns at start when it
  still holds somebody in a group it no longer does.
## Phase 32: evidence on write-once storage

- **Nothing reaches a bucket until you name one.** With `PAM_EVIDENCE_S3_BUCKET` unset no
  request leaves for S3 and every directory works as before. No migration.
- **Set, the bucket must have Object Lock, and say so**: the server does not start against a
  bucket whose `GetObjectLockConfiguration` is not `Enabled`, that is not there, or that does
  not answer within 30 seconds. Object Lock is chosen when a bucket is made; make a new one
  (`aws s3api create-bucket … --object-lock-enabled-for-bucket`, `mc mb --with-lock`).
- **`PAM_EVIDENCE_S3_RETAIN_DAYS` has no default** and is final for every object written:
  a compliance-mode lock is not shortened by anyone, the bucket's administrators included.
  Choose it before the first start, and give the server's keys no permission to delete
  (the policy is in the [admin guide](../docs/ADMIN-GUIDE.md#92a-evidence-on-write-once-storage)).
- **The directories stay as they are.** The bucket is written beside
  `PAM_AUDIT_CHECKPOINT_DIR` and `PAM_RETENTION_ARCHIVE_DIR`, and either may be unset once it
  is there: the trail is held to the newest checkpoint of both places, and retention cuts the
  trail behind the bucket's archive alone. Recordings are still written to
  `PAM_RECORDING_DIR` first; retention removes one only after the bucket holds it.
- **The retention worker now sweeps at start**, and then every
  `PAM_RETENTION_INTERVAL_HOURS`. Before, the first sweep came one interval after the start,
  so a server restarted daily with the default interval never swept. If you set retention
  windows and restart often, expect the first start after the upgrade to archive and prune
  what had been waiting.
- **`GET /api/audit/verify`'s `checkpoint`** says where the newest came from, `source:
  directory` or `bucket`, and its unreadable case says `the checkpoints could not be read`.
- **An `http://` endpoint is refused** unless `PAM_EVIDENCE_S3_ALLOW_HTTP=true` (a store on
  loopback or a test's), and **`PAM_EVIDENCE_S3_RETAIN_DAYS` may not be shorter than
  `PAM_RECORDING_RETENTION_DAYS`** when recordings go to the bucket.
- **A sweep** sends, at start and every ten minutes, every recording on disk the bucket does
  not hold, as the bytes its row names; expect the first start to send what was waiting.
- **`-verify-checkpoints` and `-verify-export` read `s3://` addresses**, with
  `PAM_EVIDENCE_S3_*` from the environment.
- **Leave recordings out** of `PAM_EVIDENCE_S3_STORE` if a locked copy of each costs more
  than it is worth to you, and turn on `PAM_RECORDING_ENCRYPT` if you keep them there.

## Phase 31: Kubernetes exec sessions for people

- **Nothing changes until you set `PAM_K8S_EXEC_SESSIONS=true`.** Off, a login that names a pod
  is refused (`session.denied … why:k8s-exec-off`) and no cluster sees a `pods/exec` from
  PAMv2. No migration.
- **A session needs a `k8s_token_request` credential on the target**, which the server's
  credential API now takes (`"template":"namespace/name"`, the account the tokens are minted
  for). A standing `k8s_token` is never used for one, and `POST /api/targets/{id}/kubectl` goes
  on using it as before. The cluster needs what
  `deploy/k8s/k8s-exec-session-rbac.example.yaml` grants: the minter may make and delete
  Secrets in its account's namespace, because each session's token is bound to one.
- **A person's grant on a `kubernetes` target may name namespaces**, where only an agent's
  could; a grant that names none reaches every namespace, as an existing grant does. Such a
  grant holds the brokered kubectl door too (`POST /api/targets/{id}/kubectl`): no grant made
  before this phase names a namespace for a person, so no existing access narrows.
- **A `k8s_token_request` credential is never handed out**: reveal, checkout, the browser
  extension and the application-secrets API refuse it, and an escrow export leaves it out. One
  the agent broker made before was revealable to an administrator; it no longer is.
- **A target with several `k8s_token_request` credentials** (its exec sessions' and the agent
  broker's) serves an exec session only when the login names one: `<pod>@<minter>@<target>`.
- **The portal's terminal** now closes with the gateway's own reason (a refused grant, a
  namespace) where it said "could not open a session".

## Phase 30: web sessions to self-hosted consoles

- **Nothing listens until you set `PAM_WEB_ADDR`**, and then only with `PAM_TLS_CERT/KEY` and
  `PAM_WEB_PUBLIC_URL`. Migration 0102 adds `targets.web_login`.
- **The images expose 8444**; the Kubernetes network policy and the Helm values carry it
  commented out, as they do the database gateways.
- **A target's protocol may be `web`** now: an inventory export lists it, and a consumer that
  reads protocols from it should expect it.
- **Restriction rules** take a new kind, `web`.

## The four open findings, fixed (2026-12-17)

- **A rotation notice address with a query string is refused**, at subscription and before
  every notice: a subscription made with one stops being sent to, and is given up on with an
  alert. Remove it and make it again without the query; the receiver checks the signature.
- **A SCIM key for groups** no longer adds or removes a person whom a live sign-in makes an
  administrator, and answers `409` for a person whose role changed while the request was made.
- **The key scan** reports a key file that links into `/proc`, `/sys` or `/dev` as unreadable,
  where it read it before.

## The review of 2026-12-16

What it changes that a deployment sees:

- **Checkpoints**: the newest is the one of the highest row. After a restore you meant, move
  the checkpoints the restored trail does not reach out of the directory, or the server goes
  on saying rows were lost. A retention anchor is believed only when the chain verifies from it.
- **An agent's MySQL `read_only`** runs only a statement that reads; anything else needs a rule
  that allows `read_write`. `PAM_DB_SSLMODE=verify-full` now makes that leg verify certificates.
- **The MySQL gateway** refuses every command it does not list, and SQL `KILL`.
- **A Transit key** that is exportable, backed up in plaintext or imported is refused at start:
  make the SSH authority's key in Vault, not exportable.
- **A delegate** (manage_users, not an administrator) can no longer change their own groups.
- **SCIM PATCH** answers `400 invalidPath` to a path it does not read, where it answered 204.
- **The key scan** reports foreign certificate authorities and DSA keys it did not see before,
  and a vaulted key only on its own account: expect new findings after the first scan.

## Phase 29: MySQL sessions

- **Nothing listens until you set `PAM_MYSQL_ADDR`**, and then only with `PAM_TLS_CERT/KEY`:
  the gateway takes TLS only. No migration.
- **The images expose 3306** beside 5433 and 1433; the Kubernetes network policy and the Helm
  values carry it commented out, as they do the other two.
- `PAM_DB_UPSTREAM_CA` and `PAM_DB_UPSTREAM_TLS_VERIFY` are now read at start even with no
  database gateway on: the MySQL rotation uses them. A path that does not exist now stops the
  start where it used to be ignored.
- A `mysql` target's account must use `caching_sha2_password` to be reached by the FIPS build.

## Phase 28: standing SSH keys, found

- **Nothing is scanned until you ask.** Migration 0101 adds two tables. With
  `PAM_SSH_KEY_SCAN_INTERVAL_HOURS` unset no target is contacted; a scan on demand
  (`POST /api/targets/{id}/scan-ssh-keys`, menu 52) reads one.
- The hygiene report lists the five key checks once a scan has been made, and not before: a
  check that did not run is not listed, so "no finding" never means "not looked at".
- The name `/api/ssh-keys` stays the proxy sign-in keys' (Phase 12); the scan's listing is
  `/api/standing-ssh-keys`.

## Phase 27: an SSH CA key that never leaves its HSM

- **Nothing changes until you set a provider.** `PAM_SSH_CA_PROVIDER` defaults to `local`,
  which is `PAM_SSH_CA_KEY` as before. No migration.
- **Moving to `pkcs11` or `vault-transit` is a rotation of the authority**: the targets must
  trust the new key before you switch, beside the old one, for as long as the old one's
  certificates live. The admin guide gives the four steps
  (*Zero Standing Privilege*, *Moving an existing authority*).
- `PAM_SSH_CA_KEY` beside another provider is refused at start: two authorities nobody meant.
- With an ECDSA key (any `pkcs11` key, a Transit `ecdsa-p256` key), operators' proof-of-
  possession challenges are each replica's own: keep the challenge and the signing request on
  one replica, or use an ed25519 Transit key.

## Phase 26: a rotation tells who depends on it

- **Nothing changes until you name a host.** Migration 0100 adds two tables. With
  `PAM_ROTATION_NOTICE_HOSTS` unset the subscription routes are absent, no notice is written
  and nobody is called.
- **A rotation's write is now one transaction** with the notices it owes. With no
  subscription that is one read of an empty table more than before.
- **Receivers must verify the signature** (`X-PAMvMCP-Signature`, as on an alert) with the
  secret the subscription answered once. Lose the secret and you remove the subscription and
  make it again.
- If you built your own "tell the pipeline" step on a post-rotation script, a notice replaces
  the polling half of it: the pipeline is told, and fetches the secret itself.

## Phase 25: checkpoints that leave the building

- **Nothing changes until you set a directory.** With `PAM_AUDIT_CHECKPOINT_DIR` unset
  nothing is written, nothing is read, and `GET /api/audit/verify` answers as before. No
  migration.
- **Decided: the start does not refuse.** A trail that no longer reaches its newest
  checkpoint is reported at start (a row, an alert, a metric, the log) and at every
  verification (`409`), and the server runs. A restore from a backup leaves the trail
  rightly behind the checkpoint directory, and a server that refused to start would make
  every restore an outage. Alert on `pam_audit_checkpoint_unreached_total`.
- **`GET /api/audit/verify` can now answer `409` for a second reason**: `reach: unreached`
  under `checkpoint`, beside the existing `min_last_id` floor. A script that read `409` as
  "the floor I passed is past the head" should read the body.
- **If you already archive heads with a scheduled `curl`**, keep the archive: the files this
  writes have the same first three fields, and both work as `-head` for `-verify-export`.
- Put the directory on storage the database's administrators cannot write to.

## Phase 24: proof on real software, second round

- **The SQL Server gateway now works with real clients.** Before it, a real driver refused
  the gateway's first reply. Nothing to change; if you had given up on `PAM_MSSQL_ADDR` with
  SSMS, ODBC or a Go, .NET or Java driver, try again.
- **External Secrets Operator**: the application key's Secret needs the label
  `external-secrets.io/type: webhook` (`kubectl -n pamv2 label secret pamv2-app-key
  external-secrets.io/type=webhook`), and `deploy/k8s/eso/secretstore.yaml` no longer holds a
  placeholder Secret: create the Secret with the command its README gives. If your
  `ExternalSecret` never synced, this is why.
- **Revoking a grant does not remove the Kubernetes Secret** unless the `ExternalSecret` says
  `deletionPolicy: Delete`. The README said it always did. If you rely on a revocation taking
  the secret out of the cluster, add that line.

## Phase 23: groups from the provider

- **Nothing changes until you ask for it.** Migration 0099 adds a table for the groups a
  provider pushes and a column to the SCIM keys. Every existing SCIM key manages the roster
  as it did and is answered `403` at `/scim/v2/Groups`; mint a new key with
  `"manage_groups": true`, as an administrator, to let a provider push groups. How a person's
  groups are stored is the same, and a row from before reads as it did.
- **A person's groups can now be changed**: `PUT /api/users/{id}/groups`, and `9=Groups` on the
  users screen of both consoles. If you worked around the lack of it by deleting and
  re-creating people, you no longer need to.
- **Leaving a group now ends at the next request**, and ends an open session through a target
  the person no longer reaches, when the group is taken by SCIM or by an administrator. A
  group that only a sign-in asserts still ends at the next sign-in or at
  `POST /api/identity/reconcile`, as before.
- **The agents' console refuses a role's name as a group** (`admin`, `approver`, `auditor`,
  `user`, `agent`) when it creates a person; it accepted one before. A person who already
  holds such a group keeps it, and an administrator can take it away. If a policy's
  `approvers:` names a role, it still admits the people who hold that role.
- A SCIM connector's group push has not been run against a real tenant: try yours against a
  non-production deployment first.

## Phase 22: a FIPS build

- **The standard build tightens its TLS.** PAMv2's own listeners (the API and console, the
  agents' door, the database proxies' operator leg) now accept, in TLS 1.2, ECDHE with an AEAD
  cipher only. A client that offers nothing but CBC suites or RSA key transport is refused;
  every current browser, `curl` and database driver offers more. TLS 1.3 is unchanged. No
  migration.
- **A Slack signing secret under 14 bytes verifies nothing**, in every build; Slack's own are
  32 characters.
- **The FIPS build is a separate image and binary** (`<version>-fips`, `pam-server-fips`), not
  a setting. Moving a deployment to it keeps its database: the stored formats are the same.
  Before you move, enrol people's security keys (TOTP is refused there), move off RADIUS, WinRM
  NTLM and PostgreSQL MD5 password authentication on targets, and make operator HMAC secrets
  14 bytes or longer; the FIPS build refuses to start with RADIUS, NTLM or a short secret
  configured, and names which.

## Phase 21: tunnels to what speaks no protocol PAMv2 knows

- **A new protocol, `tcp`.** Nothing changes for existing targets. A `tcp` target is reached
  through the SSH gateway's port, so a firewall that already lets people reach `:2222` lets
  them reach these too; the gateway dials the target, so PAMv2 must be able to reach its host
  and port. No migration.
- `PAM_TCP_CAPTURE` is off by default; with `PAM_REQUIRE_RECORDING`, a `tcp` target is refused
  until it is on.

## Phase 20: secrets that survive the PAM

- **Nothing is written until you name a recipient.** With `PAM_ESCROW_RECIPIENT_FILE` and
  `PAM_ESCROW_DIR` set, the first export is written at start and one every
  `PAM_ESCROW_INTERVAL_HOURS` after. Give the export directory a volume of its own, write-once,
  and keep the recipient's private key away from PAMv2: whoever holds both holds every
  password. No migration.

## Phase 19: certificates at the door

- **Nothing changes until you name a client CA.** With `PAM_CLIENT_CA_FILE` set, the TLS listener
  asks each client for a certificate; a browser may then offer one it holds, and declining is
  always possible. A deployment that terminates TLS at a proxy sets `PAM_CLIENT_CERT_HEADER` and
  must strip any client-supplied copy there; the server reads it only from a TCP peer named in
  `PAM_CLIENT_CERT_PROXIES` (since v0.3.1), with `PAM_TRUSTED_PROXY_HOPS` above 0, and refuses to
  start otherwise.
- **Migration 0096** adds `sessions.cert_sha256`; the agent broker's **migration 0058** adds
  `parked_calls.proof`. Sessions and parked calls from before read as they did.
- A policy that names `caller.proof` may now see `mtls`, from an issuer you declare
  `spiffe: {x509: true}`; a rule written as `caller.proof: dpop` does not match it.

## Phase 18: one account, many targets

- **Migration 0095** adds `shared_accounts` and a `shared_account_id` column to `credentials`.
  Every credential stored before keeps its own envelope and opens as it did; nothing is
  converted unless you ask.
- **New routes**: `/api/shared-accounts` (menu 50) and `POST /api/credential-groups/{id}/share`,
  which answers a plan and changes nothing without `"confirm": true`. A credential group that is
  one account on many targets can be made a shared account that way, once its members agree.
- **A rotation of an attachment runs at its account's home**, by every path: an account with no
  home is not rotated by PAMv2 (`422`), and the agent broker's console refuses to rotate one.
- **`-rotate-kek`** re-wraps each shared account once, beside the credentials.

## Phase 17: the record, searched and kept

- **Retention now cuts the chained trail.** A deployment that sets `PAM_AUDIT_RETENTION_DAYS`
  **and** `PAM_RETENTION_ARCHIVE_DIR` had its aged audit rows archived and kept, because the trail
  is chained. From this release each sweep seals them as a signed evidence pack beside the head
  they end at, records the cut (`audit.trail_cut`), and **deletes them** (at most 50,000 a sweep);
  `GET /api/audit/verify` verifies from that anchor. Check that the archive directory is the
  write-once storage you mean to keep, and keep its `.pack.json` and `.head.json` files: they are
  the record of what was cut. Without an archive directory nothing is deleted, as before.
- **Migration 0093** creates the index of sessions and runs, and the first start builds it from
  the whole trail already there: on a long trail that start takes longer. **Migration 0094**
  creates the anchor's table.
- **New routes**: `GET /api/history` (menu 49), for everyone signed in, each person's own without
  `read_audit`; `GET /api/audit` takes `actor`, `action`, `since`, `until` and `before_id`, and
  without any of them answers as before.

## v0.3.1: the review of Phases 17 to 22

- **`PAM_CLIENT_CERT_HEADER` now needs `PAM_CLIENT_CERT_PROXIES`**: the addresses (IPs, CIDR
  prefixes) of the proxies that may set it. A deployment that forwards a certificate in a header
  must add it, or the server refuses to start; the header is read from no other TCP peer.
- **`PAM_CLIENT_CRL_FILE` holds one CRL per client CA.** With several CAs in
  `PAM_CLIENT_CA_FILE`, put each CA's CRL in the file, one PEM block after another: a certificate
  whose issuer has no CRL there is now refused.
- **A sign-in by certificate makes no personal token** (`409`), and what it makes (an extension
  token, say) ends with the certificate.
- **Migration 0097** adds `users.signin_groups`: the groups a person's latest full sign-in
  asserted, which their personal tokens, row token and SSH keys now carry. It is empty until each
  person signs in again, so until then a token carries the row's groups alone, as before.
- **Migration 0098** empties the index of sessions and runs, and the first start after it builds
  it again from the whole trail, so that the SSH gateway's refusals, which it never counted, are
  in `GET /api/history?outcome=refused`. On a long trail that start takes longer, as the first
  start after 0093 did. `session.denied` rows that name a target now carry `protocol:` too.
