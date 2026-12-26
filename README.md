<h1 align="center">PAMv2</h1>

<p align="center"><strong>Privileged access without privileged secrets.</strong><br>
Open-source Privileged Access Management for people and for AI agents: the credential reaches the
target and never the requester, and every action leaves a record the requester cannot edit.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://modelcontextprotocol.io"><img alt="MCP" src="https://img.shields.io/badge/MCP-2026--07--28%20%2B%20earlier-7c3aed.svg"></a>
<a href="https://github.com/morandeirachema/PAMv2/wiki"><img alt="Wiki" src="https://img.shields.io/badge/docs-wiki-2c6d5c.svg"></a>
</p>

<p align="center">
<a href="#quick-start">Quick start</a> ·
<a href="https://github.com/morandeirachema/PAMv2/wiki">Documentation</a> ·
<a href="#capabilities">Capabilities</a> ·
<a href="#deployment">Deployment</a> ·
<a href="ROADMAP.md">Roadmap</a> ·
<a href="SECURITY.md">Security</a>
</p>

> ⚠️ **Alpha · for learning purposes.** PAMv2 is an educational project. It has not been
> audited by anyone outside the project and is **not** production-ready. Read it, run it, learn
> from it, contribute to it. Do not trust it with real privileged credentials.
>
> 📖 **[Léelo en español →](README.es.md)** · 📚 **[Wiki](https://github.com/morandeirachema/PAMv2/wiki)** · 🗺️ **[Roadmap](ROADMAP.md)**

<p align="center"><img alt="The PAMv2 console: an IBM 5250 green-screen main menu" src="docs/img/portal-main-menu.svg" width="640"></p>

---

## TL;DR

- **What it is.** An open-source Privileged Access Management system in Go and PostgreSQL. It
  keeps privileged credentials in a vault and stands between whoever asks for access and the
  machine: it authenticates the requester, opens the credential just in time, uses it itself,
  and records what happened.
- **Two kinds of requester.** A **person** opens a session (SSH, RDP, a database, Kubernetes)
  through the **server**. An **AI agent** calls a tool over [MCP](https://modelcontextprotocol.io)
  through the **agent broker**. Neither ever holds the secret.
- **Where it comes from.** PAMv2 is the merge of two projects by the same maintainer: PAMv1,
  a general PAM for people, and PAMvMCP, a PAM for AI agents only. Both histories are in this
  repository, whole.
- **Status.** Phase 37 of 38 has shipped ([roadmap](ROADMAP.md)): one repository, one Go module,
  one CI, one name, one vault, one database, one identity, one agent broker, one audit trail, one
  program, one package for each job, one name per person, a review of the merged whole, keys that
  say what they are, sign-in depth, one view of risk, what the audits left open, closed, and the
  runs on real software as CI (an upgrade from v0.1.1 on every push), groups as grant
  subjects, the record searched and kept, one account for many targets, certificates at the door,
  an escrow export, tunnels to what speaks no protocol PAMv2 knows, a FIPS build with one
  cipher profile for both builds, groups pushed by the identity provider over SCIM, three
  more proofs on real software in CI, the trail's signed head exported on a schedule, and a
  signed notice when a secret rotates, an SSH CA key that stays in an HSM or in Vault, and the
  SSH keys standing on targets found, MySQL sessions, web sessions to self-hosted consoles,
  shells in Kubernetes pods, evidence on write-once storage, directory groups held just in time,
  MySQL accounts made per session (and MariaDB), a standing key removed on a finding, with a
  second administrator's approval, an agent's lineage, read in one place, and a deleted
  credential that can come back. Phase 38 is planned: a password changed at the hour its owner
  chose. The
  latest release is v0.4.7, signed and attested ([changelog](CHANGELOG.md)): what is
  deleted can be kept and restored, and background jobs no longer stop the server.
  `pam-server` is the one binary, and it runs the agent broker in its process when
  the agent broker's policy file is set.
- **Try it.** It runs in a minute with no database: see [Quick start](#quick-start).
- **Read next.** The [wiki](https://github.com/morandeirachema/PAMv2/wiki) for a guided tour,
  the [documentation hub](docs/README.md) for the reference documents.

The status line is held to `ROADMAP.md` and to the two programs' changelogs by
`go test ./internal/releasedocs`.

## Why PAMv2

A privileged credential that a person can read can be copied, kept, phished or reused. One that
an AI agent can read is one prompt injection away from being used for something nobody asked
for. Vaults that hand the secret to whoever is allowed to ask only move the problem. PAMv2
takes the credential away from both kinds of requester:

> **Trust the chokepoint, not the requester.**

Every privileged action goes through a control point that holds the secret, decides whether the
action is allowed, performs it, and hands back only the result, with a record the requester
cannot edit.

| | |
|---|---|
| 🔐 **The requester never holds the secret** | Credentials are opened just in time, inside the gateway, and injected into the connection to the target. Tests prove it against an upstream that accepts *only* the vaulted password. |
| 🧾 **Everything leaves evidence** | Sessions are recorded and hashed into the audit trail. Every agent call is written to a hash chain *before* it runs, and refused if it cannot be. Every use of a vaulted secret against a target, a whole session or a single command, is recorded before the secret is opened. |
| 🤖 **Built for agents as much as for people** | An MCP front door with per-call policy over caller, tool and arguments; a rule can park a call until a human approves it. |
| 🧩 **One stack, no sprawl** | One language, one database (PostgreSQL), one repository, one CI. Deploys as code: Docker Compose, Kubernetes, Helm, Terraform, or a virtual appliance. |
| 🔍 **Readable end to end** | The whole system, its design documents, its self-audits and its 385 phases of history are in this repository. It is meant to be studied. |

## Two doors, one chokepoint

| | People | AI agents |
|---|---|---|
| **Program** | `pam-server`: the server | `pam-server`: the agent broker, on when its policy file is set (`PAM_POLICY_FILE`) |
| **Unit of privilege** | A session: an interactive stream a person types into | A tool call: typed, bounded, decided one at a time |
| **How the requester connects** | `ssh`, a browser, `psql`, `kubectl`-shaped operations, RDP and VNC in the console | Any MCP client, over HTTP |
| **Who decides** | Roles, custom profiles, safes, approvals, time windows, MFA | Policy over caller, tool and arguments; a rule can require a human |
| **What is recorded** | The session itself (a terminal recording, a database's statements), hashed into the audit trail | Every call, written to a hash chain before it runs |
| **Where it lives** | The repository root: [`cmd/`](cmd), [`internal/`](internal), [`deploy/`](deploy), [`docs/`](docs) | [`internal/agents/`](internal/agents), and its documents in [`docs/`](docs/AGENT-BROKER.md) |
| **Its own page** | [The server](docs/SERVER.md) | [The agent broker](docs/AGENT-BROKER.md) |

```mermaid
flowchart LR
    person["Person<br/>ssh · browser · psql"]
    agent["AI agent<br/>any MCP client"]

    subgraph pamv2["PAMv2 · pam-server"]
        direction TB
        server["<b>The server</b><br/>session gateway · vault · rotation<br/>approvals · 5250 console · REST API"]
        broker["<b>The agent broker</b><br/>MCP front door · policy · approvals<br/>upstream gateway"]
        db[("PostgreSQL<br/>one database, one audit trail")]
        server --- db
        broker --- db
    end

    targets["Targets<br/>Linux · Windows · databases<br/>Kubernetes · HTTP APIs · MCP servers"]

    person -- "session, no credential" --> server
    agent -- "tool call, no credential" --> broker
    server -- "credential injected just in time" --> targets
    broker -- "credential injected just in time" --> targets
```

One binary runs both. The agent broker starts in `pam-server`'s process when its policy file is
set, on one vault, one database, one sign-in, one inventory and one audit trail; its console is
under `/agents/` on the server's listener, and its MCP front door has a listener of its own.
The [roadmap](ROADMAP.md) took the duplication out one phase at a time, and every phase left
both halves working. The agent broker's documents are in [`docs/`](docs/AGENT-BROKER.md), beside
the server's, and its examples in [`deploy/agent-broker/`](deploy/agent-broker/README.md).

## Capabilities

### For people: `pam-server`

| Area | What it does |
|---|---|
| **Session gateway** | Brokers SSH, PostgreSQL, SQL Server, WinRM, telnet and Kubernetes operations, and RDP, VNC and SSH in the browser. The operator authenticates to PAMv2; the target's credential is injected, never shown. |
| **Identity and access** | Four built-in roles and custom permission profiles; Active Directory, Entra ID, OIDC and SAML 2.0 sign-in with group mapping and MFA; safes, time windows and per-target grants. |
| **Approvals and break-glass** | Access requests with approvers; break-glass with an M-of-N quorum; third-party vendor access behind time-boxed, customer-approved grants. |
| **Vault and rotation** | Envelope encryption (a per-secret key wrapped by a KEK from a local key, Vault Transit, AWS KMS or PKCS#11); credential rotation, discovery and reconciliation; check-out and check-in. |
| **Recording and supervision** | Session recording, live monitoring, and a command denylist applied wherever a discrete command is visible. |
| **Audit and integrations** | A tamper-evident audit trail, OCSF export for a SIEM, metrics, alerting, NIS2 mapping, OT guidance. |
| **Operator experience** | A keyboard-first IBM 5250 green-screen console and a REST API. |

Details: **[the server](docs/SERVER.md)**.

### For AI agents: the agent broker

| Area | What it does |
|---|---|
| **MCP front door** | The stateless 2026-07-28 revision request by request, and earlier revisions through `initialize` and a session, at the same address. |
| **Per-call decision** | Caller verified from the agent's own key; arguments checked against the tool's schema; policy over caller, tool and arguments; first match wins, no match is a deny. |
| **Native tools** | `ssh_exec`, `db_query` (PostgreSQL and SQL Server), `http_call`, `k8s_get`, `k8s_logs`, `k8s_rollout_restart`, `winrm_exec`, plus the tools of any upstream MCP server, pinned and re-checked on every call. |
| **Humans in the loop** | A rule can park a call until an approver decides, from the console, an API or a signed link; four-eyes excludes everyone behind the call. |
| **Evidence** | A hash-chained audit trail written *before* execution, signed evidence packs verifiable offline, OCSF streaming to a SIEM. |

Details: **[the agent broker](docs/AGENT-BROKER.md)**.

### What is not true yet

So nobody assumes it:

- v0.4.7 is a pre-release, and PAMv2 is alpha: the merge is done, and leaving alpha is the
  maintainer's decision. v0.1.0 was the last release with
  `pam-broker` and its image; a deployment that runs them, or one made under the predecessors'
  names, moves as [deploy/UPGRADING.md](deploy/UPGRADING.md) says.
- The server's own, smaller agent broker, from before the merge, is gone: `pam-server` runs the
  agent broker in its own process instead, and [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way) says what a
  deployment that used it changes.
- No outside party has audited PAMv2. The [self-audits](docs/SECURITY-GAPS.md) record what the
  project found in itself, including what it got wrong. No finding is open.
- CI upgrades a populated v0.1.1 on every push, and runs a real OpenSSH
  client, a real Kubernetes cluster and SQL Server with a certificate of its own against what it
  built (Phase 15), and since Phase 24 a real SQL Server driver through the server's gateway,
  the browser extension in a real Chrome, and External Secrets Operator on a real cluster.
  Not run anywhere: SCIM from a real provider, SQL Server's `strict` TLS mode
  (it needs SQL Server on Windows), a FIDO2 key at the proxy.

## Supported targets

| Target | Server (people) | Agent broker (agents) |
|---|:---:|:---:|
| Linux / Unix over SSH | ✅ sessions, SFTP | ✅ `ssh_exec` |
| PostgreSQL | ✅ statements audited | ✅ `db_query` |
| SQL Server | ✅ | ✅ `db_query` |
| Windows over WinRM | ✅ | ✅ `winrm_exec` |
| Kubernetes | ✅ discrete operations | ✅ `k8s_get`, `k8s_logs`, `k8s_rollout_restart` |
| RDP and VNC | ✅ in the browser | — |
| Network equipment over telnet | ✅ off by default: telnet is unencrypted | — |
| HTTP APIs | — | ✅ `http_call` |
| Upstream MCP servers | — | ✅ pinned tools |

## Deployment

Everything is infrastructure as code: nothing is hand-applied.

| Option | For | Where |
|---|---|---|
| **In-memory demo** | Trying it, in a minute, with no database | [Quick start](#quick-start) |
| **Docker Compose** | A single host with a hardened PostgreSQL | [`deploy/docker/`](deploy/docker/README.md) |
| **Kubernetes** | A cluster, with manifests validated in CI | [`deploy/k8s/`](deploy/k8s/README.md) |
| **Helm** | `pam-server` as a chart | [`deploy/helm/pamv2/`](deploy/helm/pamv2/README.md) |
| **Terraform** | `pam-server` on Kubernetes, as a module, and an example module for a managed PostgreSQL | [`deploy/terraform/`](deploy/terraform/README.md) |
| **Virtual appliance** | A VM to import, built unattended with no secrets baked in | [`deploy/ova/`](deploy/ova/README.md) |

Compose, the manifests, the chart and the Terraform module each turn the agent broker on with
its policy file. How to choose between them, and what every deployment needs:
[`deploy/`](deploy/README.md); the agent broker's policy, issuers and detection examples are in
[`deploy/agent-broker/`](deploy/agent-broker/README.md).
Step by step: **[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)** in the
wiki. Upgrading a deployment that predates PostgreSQL 19:
[`deploy/docker/README.md`](deploy/docker/README.md#upgrading-from-postgresql-17-or-18).

## Security by design

| Principle | In practice |
|---|---|
| **Secrets never leave as data** | A stored secret is never serialized to a client; plaintext exists only inside the gateway between the last gate and the dial. |
| **Fail closed** | Bad configuration or an unloadable policy stops the program. Anything that would use a vaulted secret against a target and cannot be recorded first does not happen. |
| **Authorize on every door** | One capability matrix decides for every route and connection; a new way to reach a target must name its action. |
| **Constant-time everywhere it matters** | Key and secret comparisons use constant-time compare; the emergency key is configured only as a hash. |
| **Verified by tests, not by assertion** | The security-critical paths are proven end to end against in-process upstreams, and CI runs `staticcheck`, `govulncheck`, `gosec` and the race detector on every change. |

The invariants are listed in the [low-level architecture](docs/ARCHITECTURE-LOW-LEVEL.md#6-security-relevant-invariants-do-not-regress)
and the findings in the [self-audits](docs/SECURITY-GAPS.md). Report a vulnerability privately:
**[SECURITY.md](SECURITY.md)**.

## Quick start

It needs only a Go toolchain (1.26 or newer) to try, and no database: it uses its in-memory
store when `PAM_DATABASE_URL=memory`.

**The server**, for people:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey) PAM_API_KEY=demo-key PAM_DATABASE_URL=memory
./pam-server        # console and REST API on :8080, SSH gateway on :2222
```

`curl http://localhost:8080/healthz` says whether it is up. Open `http://localhost:8080/`, sign
on with `demo-key`, onboard a target and a credential, then connect through the gateway with
the API key as the SSH password:

```bash
ssh -p 2222 root@web-01@localhost
```

**The agent broker**, for AI agents, is the same program, started with its policy file:

```bash
PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml ./pam-server
# the server as above, and the agent broker: its console at http://localhost:8080/agents/
# (main menu 43), and the MCP front door on :8081
```

Mint an agent and grant it a target (the [manual](docs/AGENT-BROKER-MANUAL.md) walks through
it), then point any MCP client at `http://localhost:8081/mcp` with
`Authorization: Bearer <agent key>`.

For a real deployment with PostgreSQL, see **[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)**
in the wiki.

## Documentation

| If you want to… | Read |
|---|---|
| Get a guided tour | The **[wiki](https://github.com/morandeirachema/PAMv2/wiki)**: [Getting Started](https://github.com/morandeirachema/PAMv2/wiki/Getting-Started), [Concepts](https://github.com/morandeirachema/PAMv2/wiki/Concepts), [Architecture](https://github.com/morandeirachema/PAMv2/wiki/Architecture), [Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment), [Security Model](https://github.com/morandeirachema/PAMv2/wiki/Security-Model), [FAQ](https://github.com/morandeirachema/PAMv2/wiki/FAQ) |
| Find a reference document | The **[documentation hub](docs/README.md)** |
| Operate the server | [Administrator guide](docs/ADMIN-GUIDE.md) · [System administrator guide](docs/SYSADMIN-GUIDE.md) · [User guide](docs/USER-GUIDE.md) |
| Operate the agent broker | [Manual](docs/AGENT-BROKER-MANUAL.md) · [How it works](docs/AGENT-BROKER-HOW-IT-WORKS.md) |
| Understand the design | Server: [high level](docs/ARCHITECTURE-HIGH-LEVEL.md), [low level](docs/ARCHITECTURE-LOW-LEVEL.md) · Agent broker: [high level](docs/AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md), [low level](docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md) |
| Judge the security | [Security policy](SECURITY.md) · self-audits: [server](docs/SECURITY-GAPS.md), [agent broker](docs/AGENT-BROKER-SECURITY-GAPS.md) · [agent threat model](docs/AGENT-THREAT-MODEL.md) |
| Compare with the market | [Coverage vs. commercial PAM](docs/SERVER.md#coverage-vs-commercial-pam-cyberark-wallix-) |
| See what is planned | [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

## Roadmap

Every phase is functional end to end: it runs, passes its tests, and deploys as code.

| Phase | What | Status |
|---|---|---|
| 0 | **One repository.** Both histories, one Go module, one CI, one set of product documents | ✅ |
| 1 | **One name, first release.** Images, chart and binaries named for PAMv2; a signed release of both programs, v0.1.0 | ✅ |
| 2 | **One vault.** The agent broker adopts the server's envelope encryption and its key providers | ✅ |
| 3 | **One store.** One PostgreSQL database and one migration history | ✅ |
| 4 | **One identity.** One set of users, roles and sign-in for both programs | ✅ |
| 5 | **One agent broker.** The server's smaller broker gives way to the agent broker's | ✅ |
| 6 | **One audit trail.** One hash-chained record, one OCSF mapping, one stream to a SIEM | ✅ |
| 7 | **One program.** One console, one configuration, one binary; `agentbroker/` is gone | ✅ |
| 8 | **One of each.** No two packages do one job; the agent broker's `api`, `store`, `config` and `web` stay as its half | ✅ |
| 9 | **One name per person.** Every sign-in source names people one way; grants and second factors follow (closes CX) | ✅ |
| 10 | **The merge reviewed.** A dated self-audit of the seams the merge made | ✅ |
| 11 | **Keys that say what they are.** Prefixed agent keys, a ceiling on their life, tokens people make for themselves | ✅ |
| 12 | **Sign-in depth.** Login lifetime and idle timeout, a second-factor window, factor recovery, SSH keys at the proxy | ✅ |
| 13 | **One view of risk.** People and agents ranked together by privilege, findings filtered, one scoring engine | ✅ |
| 14 | **What the audits left open.** The five open findings of the self-audit, each closed with a test | ✅ |
| 15 | **Run where it will run.** The upgrade, the old databases and real clients, on a real deployment; then a release | ✅ |
| 16 | **Groups as grant subjects.** A grant and a safe membership name a directory group | ✅ |
| 17 | **The record, searched and kept.** Past sessions and agents' runs found by who, target and when; retention the chain allows | ✅ |
| 18 | **One account, many targets.** A shared account vaulted once and rotated once | ✅ |
| 19 | **Certificates at the door.** A person's X.509 certificate at the console, an agent's X.509-SVID at `/mcp` | ✅ |
| 20 | **Secrets that survive the PAM.** A scheduled escrow export sealed to a key PAMv2 does not hold | ✅ |
| 21 | **Tunnels to what speaks no protocol PAMv2 knows.** A `tcp` target behind the same gates, captured | ✅ |
| 22 | **A FIPS build.** The same source built with the toolchain's FIPS 140-3 module | ✅ |
| 23 | **Groups from the provider.** SCIM groups and their members become a person's groups; an administrator can change them | ✅ |
| 24 | **Proof on real software, second round.** The SQL Server gateway, the browser extension and External Secrets Operator, each against the real thing in CI | ✅ |
| 25 | **Checkpoints that leave the building.** The trail's signed head exported on a schedule, and the trail checked against it | ✅ |
| 26 | **A rotation tells who depends on it.** A signed notice when a secret rotates, never the secret | ✅ |
| 27 | **An SSH CA key that never leaves its HSM.** The certificate authority signs through PKCS#11 or Vault | ✅ |
| 28 | **Standing SSH keys, found.** The keys on targets that the vault does not manage, as findings | ✅ |
| 29 | **MySQL sessions.** A MySQL gateway for people and `db_query` for agents | ✅ |
| 30 | **Web sessions to self-hosted consoles.** A web admin console through PAMv2, its login injected, every request on record | ✅ |
| 31 | **Kubernetes exec sessions for people.** A shell in a pod with a token made for the session | ✅ |
| 32 | **Evidence on write-once storage.** Checkpoints, archives and recordings in a bucket with Object Lock | ✅ |
| 33 | **Just-in-time directory groups.** A person in a directory group for an approved window | ✅ |
| 34 | **MySQL accounts made per session.** An account per session, dropped after; MariaDB proven | ✅ |
| 35 | **A standing key removed on a finding.** An approved removal of one key the scan found | ✅ |
| 36 | **An agent's lineage, read in one place.** Who an agent is, who answers for it, for whom it acted, what it may reach and what it did | ✅ |
| 37 | **A deleted credential that can come back.** What is deleted is kept sealed for a time, out of reach of every door, and restored without its old access | ✅ |
| 38 | **A password changed at the hour its owner chose.** A schedule in a named time zone, kept inside its window or left for the next date | Planned |

The full plan, and what each predecessor left open, is in **[ROADMAP.md](ROADMAP.md)**.

## History

PAMv2 did not start from an empty repository. Its `main` branch continues PAMv1's (854
commits, 316 phases, last release v0.0.82) and merges PAMvMCP's (179 commits, 69 phases, last
release v0.1.70) under `agentbroker/`. Every commit keeps its hash, and every release tag of
both projects is here under a prefix: `pamv1/v0.0.82`, `pamvmcp/v0.1.70`, and the ones before
them.

```bash
git log --follow -- internal/agents/broker/broker.go    # the agent broker's history
git tag -l 'pamv1/*' 'pamvmcp/*'                             # 159 release tags
```

The two records of that work are kept as they were written:
[PAMv1's roadmap](docs/history/PAMv1-ROADMAP.md) and [changelog](docs/history/PAMv1-CHANGELOG.md),
and [PAMvMCP's roadmap](docs/history/PAMvMCP-ROADMAP.md) and [changelog](docs/history/PAMvMCP-CHANGELOG.md).

## Community and support

PAMv2 is maintained by one person and has no commercial support. What it has instead:

- **Questions and ideas:** open an issue; the [FAQ](https://github.com/morandeirachema/PAMv2/wiki/FAQ) answers the common ones.
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) explains the workflow, the checks CI runs and the house style.
- **Vulnerabilities:** privately, as [SECURITY.md](SECURITY.md) describes. Do not open a public issue for one.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
