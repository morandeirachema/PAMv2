<h1 align="center">PAMv2 agent broker</h1>

<p align="center"><strong>Privileged Access Management for AI agents.</strong><br>
An MCP server that stands between your agents and everything privileged they want to touch,
and never hands them a credential.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="../CHANGELOG.md"><img alt="Release" src="https://img.shields.io/badge/release-v0.1.1-2c6d5c.svg"></a>
<a href="../LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://modelcontextprotocol.io"><img alt="MCP" src="https://img.shields.io/badge/MCP-2026--07--28%20%2B%20earlier-7c3aed.svg"></a>
</p>

> ⚠️ **Alpha · for learning purposes.** PAMv2 is an educational project. It has not been
> audited by anyone outside the project and is **not** production-ready. Read it, run it,
> learn from it, contribute to it. Do not trust it with real privileged credentials yet.
>
> 🟢 **Living document**, updated in the same change as the code ([docs hub](README.md)).
>
> 🧭 **This is the agent broker of [PAMv2](../README.md)**, which `pam-server` runs when its
> policy file is set (`pam-broker`, its own binary, until PAMv2's Phase 7): the half of PAMv2
> that AI agents use. The [server](SERVER.md) is the other half, and PAMv2's
> [roadmap](../ROADMAP.md) merges the two. The agent broker was a project of its own, the agent broker,
> until 2026-12-04; its record is kept for reference in
> [docs/history/](history/PAMvMCP-ROADMAP.md). Until PAMv2's Phase 7 this page was
> `agentbroker/README.md`; paths and commands on it are the repository root's.

---

## TL;DR

- **What it is**: an MCP server, in Go, that brokers every privileged tool call an AI agent
  makes. It holds the credentials in a vault; the agent gets the result and never the secret.
- **How one call goes**: a verified agent → the tool's argument schema → policy over caller,
  tool and arguments (first match wins, no match is a deny) → a row in a hash-chained audit trail
  **before** anything runs → the call executed server-side with the credential opened just in
  time → the result redacted and bounded. A rule can park the call until a human approves it;
  the agent then fetches the outcome with a tool, from any standard MCP client.
- **What an agent can reach**: `ssh_exec`, `db_query` (PostgreSQL and SQL Server), `http_call`,
  `k8s_get` / `k8s_logs` / `k8s_rollout_restart`, `winrm_exec`, and the tools of any upstream
  MCP server, pinned and re-checked on every call. Nothing without a grant.
- **Who does what**: agents call tools; humans administer, approve and audit, from a REST API
  and a green-screen console. There is no human session proxy.
- **Which MCP**: the stateless 2026-07-28 revision, request by request, and the earlier ones
  (2025-11-25 down to 2024-11-05) through `initialize` and a session, at the same address. The
  gateway speaks each upstream's era.
- **Status**: **v0.1.1** · Phases 0–11 shipped · Phases 12–13 planned · 15 native tools ·
  7 kinds of target. Alpha and educational: not audited, not production-ready.
- **Run it**: Docker Compose or Kubernetes, on PostgreSQL ([Quick start](#quick-start)).
- **Read next**: [How it works](AGENT-BROKER-HOW-IT-WORKS.md) → [Manual](AGENT-BROKER-MANUAL.md) →
  PAMv2's [roadmap](../ROADMAP.md).

The status line is held to PAMv2's `CHANGELOG.md` and `ROADMAP.md`, the tool registry and the
target kinds by `go test ./internal/agents/repodocs`.

## The problem

You gave an agent a shell on a production box, a database password, or a token for the cloud
account, because that is how it gets work done. Now the agent is one prompt injection, one
poisoned tool description, one bad model update away from using that credential for something
you never asked for. And when it does, the record of what happened is whatever the agent felt
like telling you.

## The idea

> **Trust the chokepoint, not the agent.**

The agent broker is the chokepoint. It is an [MCP](https://modelcontextprotocol.io) server. Your agent
connects to it like any other MCP server and sees a list of tools. Behind each tool is a
privileged thing: a command on a machine, a query against a database, a request to an HTTP API,
a read or a restart on a Kubernetes cluster, a command on a Windows host, a call into another MCP server that holds a cloud
account. The agent broker holds every credential itself, in a vault.

For every single tool call, the agent broker:

1. **verifies who is calling**, from the agent's own key, never from anything the agent claims;
2. **checks the arguments against the tool's declared schema**, so nothing undeclared, missing,
   mistyped or empty slips past a rule;
3. **decides from policy** over the caller, the tool and its arguments. First match wins. No
   match is a deny. A rule can say *allow*, *deny*, or *a human has to approve this one*;
4. **writes the intent to a hash chain before anything runs**, and refuses to run if it cannot;
5. **executes server-side with the credential opened just in time**, and hands back only the
   result.

The agent never sees a secret. Its compromise is bounded by what policy allows, not by what it
decides to attempt.

## What it looks like

An administrator onboards a machine and an agent, and grants one to the other:

```bash
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets     -d '{"name":"web-01","host":"10.0.0.5"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials -d '{"username":"root","secret":"…"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/users       -d '{"username":"alice","role":"approver"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents      -d '{"name":"sre-copilot","owner":"alice"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/grants -d '{"agent":"sre-copilot"}'
```

The agent speaks plain MCP:

```json
→ {"jsonrpc":"2.0","id":1,"method":"tools/call",
   "params":{"name":"list_credentials","arguments":{"target":"web-01"}}}

← {"jsonrpc":"2.0","id":1,"result":{
     "isError":false,
     "structuredContent":{
       "call_id":"5f1e…","tool":"list_credentials","status":"executed","rule_id":"creds",
       "result":{"target":"web-01","credentials":[{"id":2,"username":"root","kind":"password"}]}
     }}}
```

And the policy that decided it is a few lines of YAML:

```yaml
rules:
  - id: creds
    tool: list_credentials
    agents: [sre-copilot]
    effect: allow

  - id: prod-ssh-needs-a-human
    tool: ssh_exec
    when: { args.target: { in: [prd-db-01] } }
    effect: require_approval
    approvers: [sre-oncall]
    ttl_seconds: 300
```

Everything above landed in a hash-chained audit trail with the agent, its accountable human
owner, the rule that matched, the declared client, and a digest of the result. With session
recording on (`PAM_RESULT_RETENTION_DAYS`), the result itself is kept vault-sealed for auditors,
exactly as the agent received it, and checked against that digest on every read.

## Architecture

```mermaid
flowchart TB
    subgraph REQ[" Requesters · untrusted "]
        direction LR
        AGENT["AI agent · MCP client<br/>Claude Code · IDE agents · orchestrators"]
    end

    subgraph HUM[" Humans · administer, approve, audit "]
        direction LR
        ADM["Administrator"]
        APR["Approver"]
        AUD["Auditor"]
    end

    subgraph CP[" the agent broker control plane · trusted "]
        direction LR
        MCP["MCP front door<br/>Streamable HTTP · agent keys"]
        POL["Policy engine<br/>caller · tool · args"]
        BRK["Broker<br/>JIT execution · approvals"]
        VAULT["Vault<br/>AES-256-GCM envelope"]
        AUDIT["Audit chain<br/>HMAC · signed head"]
        API["Admin REST + 5250 console"]
    end

    DB[("PostgreSQL")]

    subgraph TGT[" Targets "]
        direction LR
        LNX["Machines<br/>SSH"]
        PG["PostgreSQL<br/>databases"]
        UP["Upstream MCP servers<br/>clouds · SaaS · internal tools"]
        HTTP["HTTP APIs<br/>allow-listed method + path"]
    end

    AGENT --> MCP --> POL --> BRK
    ADM & APR & AUD --> API
    BRK --> VAULT & AUDIT
    API --> VAULT & AUDIT & DB
    VAULT & AUDIT --> DB
    BRK -->|"JIT credential"| LNX
    BRK -->|"JIT role password"| PG
    BRK -->|"JIT bearer / header"| UP
    BRK -->|"JIT bearer / header"| HTTP
```

Two ways to broker a privilege:

- **Native tools.** The agent broker *is* the tool: `ssh_exec` dials the machine with the vaulted
  credential (or, with an `ssh_ca` credential, a user certificate signed for that one call by a
  vaulted SSH certificate authority, so the host holds no password at all) and runs exactly the
  command the policy allowed; `db_query` runs one SQL statement
  on a PostgreSQL database with the vaulted role, read-only unless policy let the agent ask
  otherwise, or as a role created for that one call and dropped after it (no standing login);
  on SQL Server it runs exactly one statement by the server's own parse, a read as a dedicated
  read-only user, under TLS from the first byte of the login.
  A vaulted password that must remain is **rotated on its target**: changed on the host or
  database and in the vault together, proven by a fresh login first, put back otherwise.
- **Upstream MCP gateway.** The agent broker *fronts* another MCP server that holds a privilege: its
  tools are discovered, **pinned** (so a changed description cannot quietly re-instruct your
  model), namespaced `<target>__<tool>`, and brokered one call at a time with the upstream's
  credential injected and never returned.

Agents are registered by an administrator or **discovered**: on Kubernetes, the agent broker lists the
workloads labelled `pamvmcp.io/agent` with its own service account, shows which run unregistered
(shadow agents) and which registrations no longer run anything, and binds a running one to a new
agent in one call; from then on the workload authenticates with its own projected token.

Humans never connect *through* the agent broker. They have three roles, administrator, approver and
auditor, and a deliberately austere **AS/400 green-screen console** to use them from.

Everything the trail records also **streams to your SIEM** as OCSF: an HTTPS collector or syslog
over TLS, after a durable cursor that moves only once the SIEM took the batch, from one replica at
a time. A SIEM that is down stops the export, never a brokered call.

## Status

The agent broker ships with PAMv2. The latest release is
[v0.1.1](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.1): since PAMv2's Phase 7 the
agent broker is part of `pam-server` and of its image, `ghcr.io/morandeirachema/pamv2`.
[v0.1.0](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.0) was the last release with
its own binary and image, `ghcr.io/morandeirachema/pamv2-broker`. Along
PAMv2's [roadmap](../ROADMAP.md) it took:
- the server's vault (Phase 2), its database (Phase 3), and its people and sign-in (Phase 4);
- one inventory, when the server's smaller broker gave way to this one (Phase 5);
- one audit trail (Phase 6);
- one configuration, one console and one binary, and its documents and examples in the
  repository's own `docs/` and `deploy/` (Phase 7).

What it does today is above and in the [manual](AGENT-BROKER-MANUAL.md). How it got here, phase by
phase, is PAMvMCP's record: [roadmap](history/PAMvMCP-ROADMAP.md) and
[changelog](history/PAMvMCP-CHANGELOG.md). What its reviews found, and what is still
open, is in its [self-audit](AGENT-BROKER-SECURITY-GAPS.md).

## Quick start

The agent broker runs in `pam-server`, which starts it when its policy file is set. To try it
with the in-memory store, from the repository root:

```bash
export PATH=$HOME/.local/go/bin:$PATH          # wherever your Go toolchain lives
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=change-me-to-16-plus-chars
export PAM_DATABASE_URL=memory
export PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml
./pam-server        # the server on :8080; the agent broker's console at /agents/, its MCP front door on :8081
```

Open `http://localhost:8080/agents/` for the console (sign on with `PAM_API_KEY`; main menu 43
of the server's console opens it too), or follow the **[Manual](AGENT-BROKER-MANUAL.md)** with `curl`:
create a human, mint an agent, grant it a target, point an MCP client at
`http://localhost:8081/mcp` with `Authorization: Bearer <agent key>`.

```json
{ "mcpServers": { "pam": { "type": "http", "url": "http://localhost:8081/mcp",
                           "headers": { "Authorization": "Bearer <agent key>" } } } }
```

For PostgreSQL, Docker Compose or Kubernetes, deploy `pam-server` from the repository's
[`deploy/`](../deploy/README.md) with the agent broker on.

## Deployment

| Option | For | Where |
|---|---|---|
| **In-memory demo** | Trying it in a minute, no database | The quick start above |
| **Docker Compose** | One host, hardened PostgreSQL 19: `pam-server` with the agent broker's policy mounted, its MCP front door on `:8081` | [`deploy/docker/`](../deploy/docker/README.md) |
| **Kubernetes** | A cluster: the server's manifests, Helm chart or Terraform module, with the agent broker on | [`deploy/k8s/`](../deploy/k8s/README.md) |
| **Optional stores** | PostgreSQL for the primary store; SQL Server targets for `db_query` | [Manual](AGENT-BROKER-MANUAL.md) |

What the agent broker adds to a deployment, its example files and a checklist before agents use
it: [`deploy/`](../deploy/agent-broker/README.md). Sigma rules for the audit stream:
[`deploy/agent-broker/detections/`](../deploy/agent-broker/detections/README.md).

Every manifest is code and is checked in CI: the module's `docker` job boots the one image with
the agent broker on, `manifests` validates the server's manifests, and `pgstore` and `mssql`
run its live suites. Its own image and manifests, and their jobs, went with `pam-broker` in
PAMv2's Phase 7 ([upgrading](../deploy/UPGRADING.md#phase-7-step-4-one-binary)).

## Documentation

**[📚 Documentation hub](README.md)**

- **[Manual](AGENT-BROKER-MANUAL.md)**: install, configure, onboard, write policy, connect, approve, audit.
- **[How it works](AGENT-BROKER-HOW-IT-WORKS.md)**: the mechanism end to end, written from the code: one tool call gate by gate, identity, authorization, the vault, each tool, approval, the record, what fails closed.
- **[High-Level Architecture](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md)**: actors, trust zones, components, the two brokering modes, data flows.
- **[Low-Level Architecture](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md)**: packages and contracts, wire formats, every `PAM_*` variable, the audit vocabulary, the invariants.
- **[Security Gaps](AGENT-BROKER-SECURITY-GAPS.md)**: the self-audit, every known gap ranked with its status. Read it before trusting anything above.
- **[Agent Threat Model](AGENT-THREAT-MODEL.md)**: OWASP LLM Top 10, MITRE ATLAS and the MCP-specific threats (tool poisoning, shadowing, confused deputy, session hijack, argument smuggling), each mapped to a control.
- **[ROADMAP.md](history/PAMvMCP-ROADMAP.md)** · **[CHANGELOG.md](history/PAMvMCP-CHANGELOG.md)** (the agent broker's record) · **[CONTRIBUTING.md](../CONTRIBUTING.md)** · **[SECURITY.md](../SECURITY.md)** (PAMv2's, at the repository root)

## Community and support

The agent broker is maintained by one person, as part of PAMv2, and has no commercial support.

- **Questions, ideas, bugs:** open an issue on [PAMv2](https://github.com/morandeirachema/PAMv2/issues).
- **Contributing:** [CONTRIBUTING.md](../CONTRIBUTING.md): the workflow, the checks CI runs and the house style.
- **Vulnerabilities:** privately, as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue for one.

## Relationship to the server

The [server](SERVER.md) is the other half of PAMv2: it brokers a human's SSH, RDP,
WinRM or database *session*, and since PAMv2's Phase 5 runs this one in its own process (its
own, smaller AI-agent broker gave way to it), where this program's targets, credentials and
grants are the server's, under the server's gates. The agent broker
inverts the proportions: agents are the only requesters, and there is no human session path at
all. Same language, same high- and low-level architecture, same conventions, one kind of
requester. If you want to understand how a PAM thinks about agents, this is the smaller codebase
to read. PAMv2's [roadmap](../ROADMAP.md) merges the two into one program, and its Phase 5
replaces the server's smaller broker with this one.

## License

Apache-2.0. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE), at the repository root.
