# PAMv2 — Architecture

> **The product as a whole.** The other architecture documents in this directory describe one
> half each: `ARCHITECTURE-*` the server, `AGENT-BROKER-ARCHITECTURE-*` the agent broker.
> This page says how the two fit together and sends you to the right one for detail.
>
> Last updated: 2026-12-26 · Reflects: PAMv2 v0.4.7.

> ⚠️ **Alpha · for learning purposes.** PAMv2 merges two projects that were each complete on
> their own terms. Neither has been audited by anyone outside the project, and neither is
> production-ready.

## At a glance

| | |
|---|---|
| **What it is** | A Privileged Access Management system for two kinds of requester: **people**, who open sessions, and **AI agents**, which call tools |
| **The one rule** | No requester ever holds a target's secret. It is opened just in time, server-side, used, and recorded |
| **Today** | One binary, `pam-server`, in two halves: the **server**, and the **agent broker** (`internal/agents/`), which it runs in its process when the agent broker's policy file is set |
| **They share** | A repository, a module, a CI pipeline and a release; one vault (Phase 2), one database (Phase 3), one identity (Phase 4), one inventory (Phase 5), one audit trail (Phase 6), one configuration, one console and one binary (Phase 7) |
| **Where it is going** | One program, one store, one identity, one audit trail, one console, in seven phases ([§8](#8-where-it-is-going)) |
| **Detail** | [§9](#9-where-to-read-more) maps every question to the document that answers it |

## 1. The idea

A privileged credential is the thing an attacker wants, so PAMv2 keeps it where no requester
can reach it and makes every use of it pass through one place that decides, acts and records.

- **A person** asks for a **session**: an SSH shell, a database connection, an RDP desktop, a
  Kubernetes operation. The server's gateway authenticates them, checks they may connect, opens
  the vaulted secret, connects to the target as that account, records the session, and relays
  it. The person never sees the secret.
- **An AI agent** asks for a **tool call** over [MCP](https://modelcontextprotocol.io): run this
  command, this query, this request. The agent broker verifies the agent, decides with policy
  over the caller, the tool and its arguments (or asks a human), writes the intent to a hash
  chain, runs the call server-side with the secret opened for it, and returns only the result.
  The agent never sees the secret either.

The difference is in what is brokered. A session is a stream a human types into, so the server
records it and watches it. A tool call is typed and bounded, so the agent broker can judge each
one before it runs. The agent is assumed fallible or subverted, so it is trusted with nothing
but its own identity.

## 2. Context

```mermaid
flowchart LR
    subgraph req["Requesters"]
        op["People<br/>operators · administrators<br/>approvers · auditors"]
        ag["AI agents<br/>MCP clients"]
    end

    subgraph pam["PAMv2"]
        srv["The server<br/>pam-server"]
        brk["The agent broker<br/>internal/agents/"]
    end

    subgraph tgt["Targets"]
        t1["Linux and network devices<br/>SSH, telnet"]
        t2["Windows<br/>RDP, WinRM"]
        t3["Databases<br/>PostgreSQL, SQL Server"]
        t4["Kubernetes, HTTP APIs"]
        t5["Other MCP servers"]
    end

    idp["Identity providers<br/>AD · Entra · OIDC · SAML · RADIUS"]
    kms["Key custody<br/>local · Vault Transit · AWS KMS · HSM"]
    siem["SIEM<br/>OCSF"]
    itsm["ITSM · chat<br/>ServiceNow · Jira · Slack · Teams"]

    op --> srv
    op --> brk
    ag --> brk
    srv --> t1
    srv --> t2
    srv --> t3
    srv --> t4
    brk --> t1
    brk --> t2
    brk --> t3
    brk --> t4
    brk --> t5
    srv -.-> idp
    brk -.-> idp
    srv -.-> kms
    srv -.-> siem
    brk -.-> siem
    srv -.-> itsm
    brk -.-> itsm
```

Solid lines carry requests and the sessions or calls they become; dashed lines are integrations.
Each program connects to the systems it supports today: the server's key custody has four
providers, the agent broker's one (a local key) until Phase 2 gives it the server's.

## 3. Trust zones

Both programs draw the same boundaries. A plaintext secret exists only in the control plane,
only while it is being used.

| Zone | Trust | Who or what | What crosses into PAMv2 | What comes back |
|---|---|---|---|---|
| **Requesters: people** | authenticated, role-bound | operators, administrators, approvers, auditors | a session request (SSH, a database protocol, a browser) or a console and API call, with a key, a token or a sign-in | the session, or what their role may read. Never a secret, except the audited reveal an administrator can be granted |
| **Requesters: agents** | none | MCP clients, sub-agents | a tool call with the agent's own credential: a key, a token from a trusted issuer, or a proof of possession | the call's result, redacted and bounded, or a refusal |
| **Control plane** | trusted | both programs | — | — |
| **Data** | restricted | PostgreSQL | ciphertext, inventory, the audit trail | the key that unwraps secrets is **not** here: a database dump alone opens nothing |
| **Targets** | privileged | machines, databases, clusters, APIs, other MCP servers | reached only by PAMv2, with a credential opened for one session or one call | output, which PAMv2 records |

The per-program diagrams draw the zones in more detail: the
[server's](ARCHITECTURE-HIGH-LEVEL.md#2-actors--trust-zones) and the
[agent broker's](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md#2-actors-and-trust-zones).
[PORTS-AND-FLOWS.md](PORTS-AND-FLOWS.md) lists every connection the server makes or accepts.

## 4. The two programs

```mermaid
flowchart TB
    subgraph server["The server · pam-server · repository root"]
        direction TB
        s_in["Listeners<br/>:8080 console and API · :2222 SSH gateway<br/>database proxies when enabled"]
        s_gate["Admission<br/>roles · grants · safes · approvals · MFA<br/>time windows · tickets · step-up"]
        s_sess["Sessions<br/>SSH · telnet · PostgreSQL · SQL Server<br/>WinRM · RDP and VNC through guacd<br/>Kubernetes operations"]
        s_rec["Recording · live monitoring<br/>command control"]
        s_vault["Vault<br/>v2: a data key per secret, wrapped by a pluggable key"]
        s_audit["Audit trail<br/>HMAC chain, always · OCSF export"]
        s_in --> s_gate --> s_sess
        s_sess --> s_rec
        s_sess --> s_vault
        s_gate --> s_audit
        s_sess --> s_audit
    end

    subgraph broker["The agent broker · internal/agents/, in pam-server"]
        direction TB
        b_in["Listeners<br/>console and API under the server's /agents/<br/>/mcp alone on :8081"]
        b_id["Agent identity<br/>keys with an owner · workload tokens<br/>delegation · proof of possession"]
        b_pol["Decision<br/>schema · policy · budgets · approvals<br/>external decision point"]
        b_tools["Tools<br/>ssh_exec · db_query · http_call · k8s_* · winrm_exec<br/>upstream MCP tools, pinned"]
        b_vault["Vault, the server's since Phase 2<br/>v2: a data key per secret, wrapped by a pluggable key"]
        b_chain["Hash-chained audit<br/>intent before action · signed head<br/>evidence packs · SIEM stream"]
        b_in --> b_id --> b_pol --> b_tools
        b_pol --> b_chain
        b_tools --> b_chain
        b_tools --> b_vault
    end

    s_db[("PostgreSQL<br/>the server's schema")]
    b_db[("PostgreSQL<br/>the agent broker's schema")]
    server --- s_db
    broker --- b_db
```

| | The server | The agent broker |
|---|---|---|
| **Came from** | PAMv1 (316 phases, [record](history/PAMv1-ROADMAP.md)) | PAMvMCP (69 phases, [record](history/PAMvMCP-ROADMAP.md)) |
| **Binary** | `pam-server` (and `pam-agent`, which runs on endpoints) | `pam-server`, with `PAM_POLICY_FILE` set (`pam-broker` until Phase 7) |
| **Code** | `cmd/`, `internal/` (58 packages) | `internal/agents/` (28 packages) |
| **Unit of privilege** | a session | a tool call |
| **Requesters** | people; agents reach its targets through the agent broker it runs, by its agent door ([§8](#8-where-it-is-going)) | agents; people administer, approve and audit, and connect to nothing |
| **Listens on** | `:8080` portal and API, `:2222` SSH gateway, database proxies when `PAM_DB_ADDR` / `PAM_MSSQL_ADDR` / `PAM_MYSQL_ADDR` are set, the web session listener when `PAM_WEB_ADDR` is | its console and API under the server's `/agents/` (Phase 7), and `/mcp` alone on `PAM_AGENT_BROKER_LISTEN_ADDR` (`:8081`) |
| **Vault** | `v2:` envelope: a data key per secret, wrapped by a local key, Vault Transit, AWS KMS or a PKCS#11 HSM | the server's, since Phase 2: the same `v2:` envelope and key providers; it still opens the `v1:` tokens it sealed before, until `-rewrap` converts them |
| **Audit** | an append-only trail with an actor on every row, chained always since Phase 6, with a signed head | a primary trail, plus a keyed-HMAC hash chain written **before** each call runs, with a signed head; in `pam-server` both are the server's one trail since Phase 6 |
| **Console** | IBM 5250 green screen | IBM 5250 green screen, a different one |
| **Deploys as** | Docker, Kubernetes (manifests, Helm, Terraform, Flux), a virtual appliance | Docker, Kubernetes (manifests) |

The two programs do not call each other. Since Phase 2 they share the vault, since Phase 3 one
PostgreSQL database (each its own schema, and the tables both use) and since Phase 4 one table
of people and one sign-in. Since Phase 5's second step `pam-server` can run the agent broker in
its own process, on a listener of its own, when the agent broker's policy file is set: one process, still two programs' code. Since its
third step that agent broker's `ssh_exec` and `winrm_exec` reach the server's targets through
the server's own agent door, every gate the server applies to an agent included, and since its
fourth the server has no broker of its own: the agent broker is the only one. Since its fifth, in
`pam-server` the inventory is one: the agent broker's targets, credentials and grants are the
server's rows, and every tool asks the server's door before it opens a credential. Since Phase 6
the server's audit trail is chained always, and in `pam-server` the agent broker's rows are its
rows, under one key and one signer: the agent broker's own two tables end at one joining row.

## 5. Two requests, side by side

**A person's session** through the server:

```mermaid
sequenceDiagram
    participant O as Operator
    participant G as pam-server
    participant V as Vault
    participant T as Target
    O->>G: ssh root@web-01@gateway, password = own key
    G->>G: who is this, and may they connect to web-01?
    Note over G: roles, grants, safes, approval, MFA, time window
    G->>G: audit the session's start, or refuse
    G->>V: open the credential for root on web-01
    V-->>G: secret, in memory only
    G->>T: connect as root, with the secret
    T-->>G: shell
    G-->>O: shell, recorded, and the secret never crosses this line
    G->>G: audit the session's end, with the recording's hash
```

**An agent's tool call** through the agent broker:

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as Agent broker
    participant H as Approver
    participant T as Target
    A->>B: tools/call ssh_exec {target, command}
    B->>B: verify the agent, check the arguments against the schema
    B->>B: policy over caller, tool and arguments
    opt the rule requires approval
        B-->>A: parked, with a handle
        H->>B: approve, and policy is asked again
    end
    B->>B: write the intent to the hash chain, or refuse
    B->>T: run the command with the vaulted credential
    T-->>B: output
    B->>B: redact, bound, record the result
    B-->>A: output only
```

What the two paths have in common is what PAMv2 is:

| Property | The server | The agent broker |
|---|---|---|
| **The secret is opened just in time, server-side** | between resolving the target and dialling it (`proxy`) | inside the tool's `Execute` |
| **The secret is bound to its row** | `store.CredentialAAD(target, credential)` on both sides of the vault | the same function, in its own `store` |
| **Nothing runs that is not recorded** | a session that cannot be audited is refused before the secret is opened | a call whose intent cannot be chained is refused |
| **Who may reach a target** | a connect needs the connect capability and passes every gate; a target in a safe is reachable only by the safe's members, and a target with grants only by its grantees | no grant is an invisible target; no matching rule is a deny |
| **People decide what is risky** | access requests, multi-step approvals, four-eyes, live supervision | parked calls, approver groups, four-eyes over everyone behind the call |
| **One vocabulary of rights** | `internal/auth`: the roles `admin`, `user`, `auditor`, `approver`, `agent`, their capabilities and custom profiles | the same roles and capabilities since Phase 4, less `user`: nobody connects through it; its people resolve with the server's resolver, held to their networks and device; one table of people since Phase 4, and one sign-in for both consoles |

Each program states these as invariants that tests hold: the
[server's §6](ARCHITECTURE-LOW-LEVEL.md#6-security-relevant-invariants-do-not-regress) and the
[agent broker's §6](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md#6-security-relevant-invariants-do-not-regress).

## 6. Code: one module, one direction

```mermaid
flowchart LR
    subgraph module["Go module github.com/morandeirachema/pamv2"]
                subgraph root["Repository root"]
            rc["cmd/pam-server · cmd/pam-agent · cmd/archgen"]
            ri["internal/ · 58 packages<br/>the shared core: one of each since Phase 8"]
            ai["internal/agents/ · the agent broker's 28 packages<br/>its own, and four layers"]
        end
    end
    rc --> ri
    rc --> ai
    ai -. "may import, as phases move code" .-> ri
```

- **One module, one `go.mod`** at the root. `go build ./...` builds both programs, and
  `go test ./...` runs both suites.
- **The direction is the merge's.** Until Phase 5 the agent broker's packages were
  `agentbroker/internal/`, which Go's `internal` rule let only the agent broker import. Since
  Phase 5's first step they are `internal/agents/`, so `pam-server` can import them, which is
  how it comes to serve the agent broker; the shared core still grows in the server's packages,
  and the agent broker's only shrink as each merges with the server's of the same purpose. The
  agent broker imports the server's `internal/vault` (Phase 2), `internal/store/pgstore`'s
  migration runner (Phase 3), `internal/auth` (Phase 4, directly since Phase 8) and, since
  Phase 8, `internal/alert`, `internal/cmdguard`, `internal/k8s`, `internal/logging` and
  `internal/ratelimit`. Nothing under `internal/` outside `internal/agents/` imports the agent
  broker's packages; only `cmd/pam-server` does.
- **Four package names are in both trees, and they are layers, not copies** (Phase 8;
  `TestOnlyTheLayersShareAName` in `internal/releasedocs` fails on a fifth). Every other pair was
  merged, the stronger kept and the weaker deleted: `vault` (Phase 2, the server's),
  `auditchain` and `ocsf` (Phase 6), the server's own broker's `agentid`, `broker`, `mcp` and
  `policy` (Phase 5, the agent broker's), and in Phase 8 `alert`, `cmdguard` and `k8s` (the
  agent broker's webhook and client, the server's matcher), `auth`, `evidence`, `logging` and
  `ratelimit`; and in Phase 13 the two risk engines, where the server's `analytics` scores agents
  too and `internal/agents/risk` is gone. The four that stay:
  - `internal/agents/api` is the agent broker's HTTP surface: the MCP door, its tools, approvals
    and its console's API under `/agents/`. It uses the server's resolver (`internal/auth`), its
    limiter and its rule for a client's address (`internal/ratelimit`), and the server's door for
    `ssh_exec` and `winrm_exec`; none of its routes is the server's.
  - `internal/agents/store` is the agent broker's schema: agents, grants to agents, parked calls,
    the chain, runs, budgets and the rest of its tables, in a schema of their own in the one
    database (Phase 3). Its credential and key-material AAD formats and its audit page are the
    server's (`internal/store`), defined once.
  - `internal/agents/config` is the agent broker's own settings (`PAM_POLICY_FILE`, the MCP
    door, approvals, SIEM, OAuth, …); the settings both halves read are read once by the server's
    and handed over (`config.SharedSettings`, Phase 7).
  - `internal/agents/web` is the agent broker's console screens, served by `pam-server` under
    `/agents/` behind the one sign-in (Phase 7).
- **One CI**, ten jobs: eight since Phase 7 folded the agent broker's five into the module's,
  `real-software` since Phase 15 (the upgrade from v0.1.1 and the other runs on real
  software, `.github/scripts/real-software/`), and `mysql` since Phase 29, with the
  module-wide gates (`gofmt`, `go vet`, `staticcheck`, `govulncheck`, `gosec`) run once over both.

The server's packages are mapped in its
[low-level architecture](ARCHITECTURE-LOW-LEVEL.md#2-package-contracts) and drawn, from the code,
in [ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md); the agent broker's in
[its own](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md#2-package-contracts) and in
[AGENT-BROKER-HOW-IT-WORKS.md](AGENT-BROKER-HOW-IT-WORKS.md).

## 7. Data and keys

| | The server | The agent broker |
|---|---|---|
| **Database** | PostgreSQL, 66 tables, 108 migrations, applied at start; `targets`, `credentials` and `target_grants` carry the agent broker's columns too | PostgreSQL, 30 tables and 48 migrations, applied at start, in a schema of their own (`broker`), which can be in the server's database; its people, keys and settings in the server's tables |
| **For demos and tests** | an in-memory store behind the same interface and conformance suite | the same |
| **Tables both define, differently** | `targets`, `credentials`, `target_grants`, `agent_keys`, `audit_events` | |
| **Tables both use, the server's** | `key_material` and `settings`, since Phase 3, and `users`, since Phase 4 (merged with the operator's consent); the agent broker reads and writes them in the default schema | |
| **Migration history** | one `schema_migrations` for both programs since Phase 3: the server's versions by number, the agent broker's under `broker/` | |
| **The key that opens secrets** | outside the database: `PAM_MASTER_KEY`, or a key in Vault Transit, AWS KMS or an HSM | the same choice, from the same settings, since Phase 2 |
| **Keys kept in the database** | sealed by the vault: the SSH host key, the certificate authority, live-session keys | sealed by the vault: the chain's HMAC key and the head signer's seed, in the server's `key_material` table since Phase 3, under one KEK |
| **Rotating the outer key** | `pam-server -rotate-kek`, offline | `pam-server -rewrap` (`pam-broker`'s until Phase 7), offline, from the same `PAM_NEW_KEK_*` settings, in one transaction; it also converts the `v1:` tokens |

Back up the database and the key **apart**: the
[backup runbook](BACKUP-AND-RESTORE.md) says why and how. The cryptography itself is in
[PROTOCOLS-AND-CRYPTO.md](PROTOCOLS-AND-CRYPTO.md).

## 8. Where it is going

The [roadmap](../ROADMAP.md) turned the two programs into one, a phase at a time, and each phase
left both programs working; Phase 7 shipped on 2026-12-07. Of two copies of anything, the stronger is kept and the weaker
deleted:

| Phase | What becomes one | Kept from |
|---|---|---|
| 1 | The name: images, chart and binaries, and a signed release of both programs | — |
| 2 | The vault | the server: envelope encryption and its four key providers |
| 3 | The store: one PostgreSQL schema and one migration history | both, reconciled table by table |
| 4 | Identity: people, roles, sign-in, MFA | the server; agents keep the agent broker's identity model |
| 5 | The agent broker | the agent broker; the server's smaller broker is deleted |
| 6 | The audit trail: one hash chain, one vocabulary, one OCSF mapping | the agent broker's rule: the intent is written before the action |
| 7 | The program: one console, one configuration, one binary | — |

```mermaid
flowchart TB
    subgraph target["After Phase 7 · one program, pam-server"]
        direction TB
        doors["Front doors<br/>console and API · SSH gateway · database proxies · MCP"]
        idn["Identity<br/>people: roles, sign-in, MFA · agents: keys, workload identity, delegation"]
        dec["Decision<br/>grants and approvals for sessions · policy for tool calls"]
        act["Sessions and tools"]
        core["Shared core<br/>vault · store · one hash-chained audit trail"]
        doors --> idn --> dec --> act --> core
    end
    db[("One PostgreSQL")]
    core --- db
```

Since Phase 7 `agentbroker/` no longer exists: the agent broker's documents are in this
directory and its deployment examples in `deploy/agent-broker/`.

## 9. Where to read more

| To know | Read |
|---|---|
| What the server does, feature by feature | [SERVER.md](SERVER.md) |
| The server's components, roles and flows | [ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md) |
| The server's packages, configuration, audit vocabulary and invariants | [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md) |
| The server's routes, store and schema, drawn from the code | [ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md), regenerated by `go run ./cmd/archgen` |
| Every port and connection | [PORTS-AND-FLOWS.md](PORTS-AND-FLOWS.md) |
| Every protocol and cryptographic choice | [PROTOCOLS-AND-CRYPTO.md](PROTOCOLS-AND-CRYPTO.md) |
| How the agent broker works, end to end | [AGENT-BROKER-HOW-IT-WORKS.md](AGENT-BROKER-HOW-IT-WORKS.md) |
| The agent broker's components, identities and policy model | [AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md) |
| The agent broker's packages, configuration, audit vocabulary and invariants | [AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md) |
| What an agent might do wrong, and what stops it | [AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md) |
| What each program found wrong in itself | the [server's](SECURITY-GAPS.md) and the [agent broker's](AGENT-BROKER-SECURITY-GAPS.md) self-audits |
| A guided tour | the [wiki's Architecture page](../wiki/Architecture.md) |

## Change log

| Date | Change |
|---|---|
| 2026-12-26 | Phase 37: 66 tables and 108 migrations of the server's (`deleted_items` and `deleted_secrets`, 0108: what was deleted, sealed, until its date). The agent broker's deletes go through the same store. |
| 2026-12-25 | 107 migrations of the server's (0107: a target that requires a grant, finding FZ). |
| 2026-12-24 | 106 migrations of the server's (0106: a kept secret's version says it was set by hand, finding FU). |
| 2026-12-18 | Phase 35: 64 tables and 105 migrations of the server's (`ssh_key_removals`, 0105, a request to remove a standing key, its second person's decision and what the removal did). |
| 2026-12-18 | Phase 34: 63 tables and 104 migrations of the server's (`mysql_accounts`, 0104, each account made on a mysql target recorded before it is made). |
| 2026-12-18 | Phase 33: 62 tables and 103 migrations of the server's (`directory_group_reconciles` and the group columns of `access_requests`, whose `target_id` may be empty, 0103). Phases 31 and 32 changed no schema. |
| 2026-12-17 | Phase 30: 102 migrations (`targets.web_login`, 0102); the web session listener among the listeners. |
| 2026-12-16 | Phase 29: ten CI jobs (`mysql`); the MySQL gateway among the listeners. No schema change. |
| 2026-12-16 | Phase 28: 61 tables and 101 migrations of the server's (`ssh_key_scans` and `discovered_ssh_keys`, 0101). Phase 27 changed no schema. |
| 2026-12-16 | Phase 26: 59 tables and 100 migrations of the server's (`rotation_subscriptions` and `rotation_notices`, 0100). A rotation the agent broker makes is written through the server's store, which writes its notices with it. Phases 24 and 25 changed no schema. |
| 2026-12-15 | Phase 23: 57 tables and 99 migrations of the server's (`scim_groups` and `scim_keys.manage_groups`, 0099: the groups a provider pushes over SCIM). Who is in a group stays in `users.groups`, which both halves read: a grant to a group in the server, a policy rule's `approvers:` in the agent broker. |
| 2026-12-14 | v0.3.1: 98 migrations of the server's (`users.signin_groups`, 0097, the groups a person's latest sign-in asserted, which a token and an SSH key carry; 0098 rebuilds the session index, which now counts the gateway's refusals). |
| 2026-12-10 | Phase 13: one risk engine; 28 of the agent broker's packages. |
| 2026-12-13 | Phase 22: one source, two builds: the standard one and the FIPS one (the Go Cryptographic Module v1.0.0, enforcing), one stored format and one cipher profile for both ([FIPS](FIPS.md)). |
| 2026-12-13 | Phase 19: 96 migrations of the server's (`sessions.cert_sha256`, 0096) and 48 of the agent broker's (`parked_calls.proof`, 0058). |
| 2026-12-13 | Phase 18: 56 tables and 95 migrations of the server's (`shared_accounts`, 0095); a credential's secret may be its shared account's, sealed under the account (`store.SecretAAD`). |
| 2026-12-13 | Phase 17: 55 tables and 94 migrations of the server's (`session_index` and `session_index_state`, 0093; `audit_anchor`, 0094). |
| 2026-12-13 | Phase 16: 92 migrations of the server's (`0092`, groups as grant subjects: `sessions.groups`, a group in label and restriction rules). |
| 2026-12-13 | Phases 14 and 15: 91 migrations of the server's (`0090`, the spelling a second factor was sealed under; `0091`, a key's expiry); the bootstrap key means one thing at both halves' doors (`PAM_API_KEY_MODE`, shared). |
| 2026-12-12 | The audit of 2026-12-12: the tables and migrations are counted again (52 and 89 of the server's since Phases 9, 11 and 12; 47 migrations of the agent broker's since Phases 5 and 9). |
| 2026-12-10 | Phase 8, step 8: four package names are shared, each a layer and said why; the import rule names what the agent broker now imports; 29 of its packages; eight CI jobs. |
| 2026-12-07 | Phase 7 shipped, step 5: `agentbroker/` is gone; the agent broker's documents are `AGENT-BROKER-*` here and its examples `deploy/agent-broker/`. |
| 2026-12-07 | Phase 7, step 4: one binary. `pam-broker` is retired; the at-a-glance table says what the two halves share, the code map has no `agentbroker/cmd/`. |
| 2026-12-07 | Phase 6 shipped: one audit trail; `evidence` moves to the root (58 packages of the server's, 35 of the agent broker's). |
| 2026-12-07 | Phase 6, step 3b: in `pam-server` the agent broker's rows are the one trail's. |
| 2026-12-07 | Phase 6, step 2: `ocsf` is one; fourteen packages share a name; 36 of the agent broker's. |
| 2026-12-07 | Phase 6, step 1: `auditchain` is one (the agent broker's); fifteen packages share a name; 37 of the agent broker's. |
| 2026-12-07 | Phase 5 shipped: in `pam-server` the inventory is one. |
| 2026-12-07 | Phase 5, step 4: the server's own broker is deleted; the requesters row and the package counts (57 and 38) move. |
| 2026-12-07 | Phase 5, step 3: the agent broker reaches the server's targets through the server's door. |
| 2026-12-07 | Phase 5, step 2: `pam-server` can run the agent broker in its own process. |
| 2026-12-07 | Phase 5, step 1: the agent broker's packages are `internal/agents/`; the import direction is the merge's, no longer Go's. |
| 2026-12-07 | Phase 4 shipped: one identity. |
| 2026-12-07 | Phase 4, step 4: one sign-in for both consoles. |
| 2026-12-07 | Phase 4, step 3: one table of people (the server's `users`); 79 and 44 migrations, 30 tables of the agent broker. |
| 2026-12-07 | Phase 4, step 2: the agent broker resolves people with the server's resolver. |
| 2026-12-07 | Phase 4, step 1: both programs name rights from one vocabulary. |
| 2026-12-07 | Phase 3 shipped: one migration history; the inventory moves with Phase 5. |
| 2026-12-07 | Phase 3, step 4: the server's inventory tables carry the agent broker's columns (78 migrations). |
| 2026-12-07 | The agent broker's table and migration counts after Phase 3's steps 3 and 4: 31 and 43. |
| 2026-12-07 | Phase 3, step 4: `settings` is the second shared table. |
| 2026-12-07 | Phase 3, step 3: key material is the first shared table. |
| 2026-12-07 | Phase 3, step 2: the agent broker's tables live in the schema `broker`. |
| 2026-12-07 | Phase 3, step 1: the agent broker can live in a schema of the server's database. "Do not import each other's code" was left over from before Phase 2. |
| 2026-12-07 | Phase 2: one vault. The agent broker uses `internal/vault` and its KEK providers; package counts, the shared names and the import rule's "today" say so. |
| 2026-12-07 | **Audited with the rest of the documentation.** The agent broker is `pam-broker`, both programs ship in v0.1.0, and the predecessors appear only as the origin of each program. |
| 2026-12-06 | **Written.** PAMv2's first architecture document for the product as a whole: the idea, the context, the trust zones both programs share, the two programs side by side, two requests side by side and the properties they share, the module and its import rule, data and keys, the roadmap's target shape, and a map of the per-program documents. Those documents are unchanged and remain the reference for each program. |
