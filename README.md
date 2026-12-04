<h1 align="center">PAMv2</h1>

<p align="center"><strong>Privileged Access Management for people and for AI agents.</strong><br>
One vault, one chokepoint, one record: the secret reaches the target and never the requester,
whether the requester is an engineer at a terminal or an agent calling a tool.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://github.com/morandeirachema/PAMv2/wiki"><img alt="Wiki" src="https://img.shields.io/badge/docs-wiki-2c6d5c.svg"></a>
</p>

> ⚠️ **Alpha · for learning purposes.** PAMv2 is an educational project. It has not been
> audited by anyone outside the project and is **not** production-ready. Read it, run it, learn
> from it, contribute to it. Do not trust it with real privileged credentials.
>
> 📖 **[Léelo en español →](README.es.md)** · 📚 **[Wiki](https://github.com/morandeirachema/PAMv2/wiki)** · 🗺️ **[Roadmap](ROADMAP.md)**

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
- **Status.** Phase 0 of 7 has shipped ([roadmap](ROADMAP.md)): one repository, one Go module,
  one CI. The two programs still run separately, the server at v0.0.82 and the agent broker at
  v0.1.70; the phases that follow merge them into one. Nothing has been released under the
  PAMv2 name yet.
- **Try it.** Each program runs in a minute with no database: see [Quick start](#quick-start).
- **Read next.** The [wiki](https://github.com/morandeirachema/PAMv2/wiki) for a guided tour,
  the [documentation hub](docs/README.md) for the reference documents.

The status line is held to `ROADMAP.md` and to the two programs' changelogs by
`go test ./internal/releasedocs`.

## The idea

> **Trust the chokepoint, not the requester.**

A privileged credential that a person can read can be copied, kept, phished or reused. One that
an AI agent can read is one prompt injection away from being used for something nobody asked
for. PAMv2 takes the credential away from both. Every privileged action goes through a control
point that holds the secret, decides whether the action is allowed, performs it, and hands back
only the result, with a record that the requester cannot edit.

| | People | AI agents |
|---|---|---|
| **Program** | `pam-server` | `pamvmcp` |
| **Unit of privilege** | A session: an interactive stream a person types into | A tool call: typed, bounded, decided one at a time |
| **How the requester connects** | `ssh`, a browser, `psql`, `kubectl`-shaped operations, RDP and VNC in the console | Any MCP client, over HTTP |
| **Who decides** | Roles, custom profiles, safes, approvals, time windows, MFA | Policy over caller, tool and arguments; a rule can require a human |
| **What is recorded** | The session itself (a terminal recording, a database's statements), hashed into the audit trail | Every call, written to a hash chain before it runs |
| **Where it lives** | The repository root: [`cmd/`](cmd), [`internal/`](internal), [`deploy/`](deploy), [`docs/`](docs) | [`agentbroker/`](agentbroker) |
| **Its own page** | [The server](docs/SERVER.md) | [The agent broker](agentbroker/README.md) |

## How it fits together

```mermaid
flowchart LR
    person["Person<br/>ssh · browser · psql"]
    agent["AI agent<br/>any MCP client"]

    subgraph pamv2["PAMv2"]
        direction TB
        server["<b>pam-server</b><br/>session gateway · vault · rotation<br/>approvals · 5250 console · REST API"]
        broker["<b>pamvmcp</b><br/>MCP front door · policy · approvals<br/>hash-chained audit · upstream gateway"]
        db[("PostgreSQL<br/>one database each, today")]
        server --- db
        broker --- db
    end

    targets["Targets<br/>Linux · Windows · databases<br/>Kubernetes · HTTP APIs · MCP servers"]

    person -- "session, no credential" --> server
    agent -- "tool call, no credential" --> broker
    server -- "credential injected just in time" --> targets
    broker -- "credential injected just in time" --> targets
```

Today the two programs share a repository, a Go module and a CI pipeline, and nothing else:
each has its own vault format, database schema, console and settings. The
[roadmap](ROADMAP.md) removes that duplication one phase at a time, and every phase leaves both
programs working.

## What works today

**The server** (`pam-server`, the code that was PAMv1) brokers SSH, PostgreSQL, SQL Server,
WinRM, telnet and Kubernetes operations, and RDP, VNC and SSH in the browser. Around that sit
roles and custom profiles; Active Directory, Entra ID, OIDC and SAML sign-in with MFA;
approvals and safes; break-glass with an M-of-N quorum; credential rotation and discovery;
session recording and live supervision; a tamper-evident audit trail with OCSF export; and a
keyboard-first IBM 5250 green-screen console. It deploys with Docker Compose, Kubernetes, Helm,
Terraform, or as a virtual appliance. Details: **[the server](docs/SERVER.md)**.

**The agent broker** (`pamvmcp`, the code that was PAMvMCP) is an MCP server. For every tool
call it verifies the caller, checks the arguments against the tool's schema, decides from
policy, writes the intent to a hash chain before anything runs, and executes server-side. Its
tools reach SSH, PostgreSQL and SQL Server, HTTP APIs, Kubernetes and WinRM, and the tools of
any upstream MCP server, pinned and re-checked on every call. It deploys with Docker Compose or
Kubernetes. Details: **[the agent broker](agentbroker/README.md)**.

What is **not** true yet, so nobody assumes it:

- The two programs do not share a vault, a database, users, or an audit trail.
- The server's published image is still `ghcr.io/morandeirachema/pamv1:0.0.82`. The agent
  broker has no published image: build it from this repository.
- The server also contains a smaller agent broker of its own, from before the merge. The
  roadmap replaces it with the agent broker's.

## Quick start

Both need only a Go toolchain (1.26 or newer) to try, and no database: each uses its
in-memory store when `PAM_DATABASE_URL=memory`. Both listen on `:8080` by default, so run one
at a time, or give the second another address with `PAM_LISTEN_ADDR`.

**The server**, for people:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey) PAM_API_KEY=demo-key PAM_DATABASE_URL=memory
./pam-server        # console and REST API on :8080, SSH gateway on :2222
```

Open `http://localhost:8080/`, sign on with `demo-key`, onboard a target and a credential, then
connect through the gateway with the API key as the SSH password:

```bash
ssh -p 2222 root@web-01@localhost
```

**The agent broker**, for AI agents:

```bash
cd agentbroker
go build ./cmd/pamvmcp
export PAM_MASTER_KEY=$(./pamvmcp -genkey) PAM_API_KEY=change-me-to-16-plus-chars \
       PAM_DATABASE_URL=memory PAM_POLICY_FILE=deploy/policy.example.yaml
./pamvmcp           # console, REST API and the MCP front door on :8080
```

Mint an agent and grant it a target (the [manual](agentbroker/docs/MANUAL.md) walks through
it), then point any MCP client at `http://localhost:8080/mcp` with
`Authorization: Bearer <agent key>`.

For a real deployment with PostgreSQL, see **[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)**
in the wiki.

## Documentation

| If you want to… | Read |
|---|---|
| Get a guided tour | The **[wiki](https://github.com/morandeirachema/PAMv2/wiki)**: [Getting Started](https://github.com/morandeirachema/PAMv2/wiki/Getting-Started), [Concepts](https://github.com/morandeirachema/PAMv2/wiki/Concepts), [Architecture](https://github.com/morandeirachema/PAMv2/wiki/Architecture), [Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment), [Security Model](https://github.com/morandeirachema/PAMv2/wiki/Security-Model), [FAQ](https://github.com/morandeirachema/PAMv2/wiki/FAQ) |
| Find a reference document | The **[documentation hub](docs/README.md)** |
| Operate the server | [Administrator guide](docs/ADMIN-GUIDE.md) · [System administrator guide](docs/SYSADMIN-GUIDE.md) · [User guide](docs/USER-GUIDE.md) |
| Operate the agent broker | [Manual](agentbroker/docs/MANUAL.md) · [How it works](agentbroker/docs/HOW-IT-WORKS.md) |
| Understand the design | Server: [high level](docs/ARCHITECTURE-HIGH-LEVEL.md), [low level](docs/ARCHITECTURE-LOW-LEVEL.md) · Agent broker: [high level](agentbroker/docs/ARCHITECTURE-HIGH-LEVEL.md), [low level](agentbroker/docs/ARCHITECTURE-LOW-LEVEL.md) |
| Judge the security | [Security policy](SECURITY.md) · self-audits: [server](docs/SECURITY-GAPS.md), [agent broker](agentbroker/docs/SECURITY-GAPS.md) · [agent threat model](agentbroker/docs/AGENT-THREAT-MODEL.md) |
| See what is planned | [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

## Roadmap

Every phase is functional end to end: it runs, passes its tests, and deploys as code.

| Phase | What | Status |
|---|---|---|
| 0 | **One repository.** Both histories, one Go module, one CI, one set of product documents | ✅ |
| 1 | **One name, first release.** Images, chart and binaries named for PAMv2; a signed release of both programs | Planned |
| 2 | **One vault.** The agent broker adopts the server's envelope encryption and its key providers | Planned |
| 3 | **One store.** One PostgreSQL schema and one migration history | Planned |
| 4 | **One identity.** One set of users, roles and sign-in for both programs | Planned |
| 5 | **One agent broker.** The server's smaller broker gives way to the agent broker's | Planned |
| 6 | **One audit trail.** One hash-chained record, one OCSF mapping, one stream to a SIEM | Planned |
| 7 | **One program.** One console, one configuration, one binary; `agentbroker/` is gone | Planned |

The full plan, and what each predecessor left open, is in **[ROADMAP.md](ROADMAP.md)**.

## History

PAMv2 did not start from an empty repository. Its `main` branch continues PAMv1's (854
commits, 316 phases, last release v0.0.82) and merges PAMvMCP's (179 commits, 69 phases, last
release v0.1.70) under `agentbroker/`. Every commit keeps its hash, and every release tag of
both projects is here under a prefix: `pamv1/v0.0.82`, `pamvmcp/v0.1.70`, and the ones before
them.

```bash
git log --follow -- agentbroker/internal/broker/broker.go    # the agent broker's history
git tag -l 'pamv1/*' 'pamvmcp/*'                             # 159 release tags
```

The two records of that work are kept as they were written:
[PAMv1's roadmap](docs/history/PAMv1-ROADMAP.md) and [changelog](docs/history/PAMv1-CHANGELOG.md),
and [PAMvMCP's roadmap](agentbroker/ROADMAP.md) and [changelog](agentbroker/CHANGELOG.md).

## Security

PAMv2 is alpha software with no outside audit. Report a vulnerability privately, as
**[SECURITY.md](SECURITY.md)** describes; do not open a public issue for it.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
