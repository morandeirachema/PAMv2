# PAMvMCP

> ⚠️ **Alpha · for learning purposes.** PAMvMCP is an educational project that explores what a
> Privileged Access Management system looks like when the **only requester is an AI agent**.
> It has not been audited by anyone outside the project and is **not** production-ready — do not
> use it to guard real privileged credentials. Read it, run it, learn from it, contribute.
>
> 🟢 **Living document** — updated in the same change as the code (see the [docs hub](docs/README.md)).

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white)](https://go.dev/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-planned-336791.svg?logo=postgresql&logoColor=white)](https://www.postgresql.org/)

Open-source **Privileged Access Management for AI agents**, in Go. PAMvMCP is an
[MCP](https://modelcontextprotocol.io) server that sits between an agent and everything
privileged the agent wants to reach — a root shell on a machine, a production database, an
upstream MCP server that holds a cloud account. It keeps the credentials in a hardened vault,
decides every tool call against a **policy over the tool, its arguments and the verified
caller**, executes an approved call **server-side with the credential injected just-in-time**,
and hands back **only the result**. The agent never holds a secret. Every step lands in a
hash-chained audit trail a human can verify.

It is the sibling of [PAMv1](https://github.com/morandeirachema/PAMv1): same language, same
high- and low-level architecture, same conventions — narrowed to one kind of requester.
Where PAMv1 brokers a human's SSH session, PAMvMCP brokers an agent's tool call. There is no
human session proxy here at all: humans appear only as **administrators**, **approvers** and
**auditors**.

> **The one idea.** *Trust the chokepoint, not the agent.* An agent is assumed fallible or
> actively subverted — by prompt injection, a poisoned tool description, a compromised model.
> PAMvMCP never relies on the agent behaving well; it relies on what policy allows.

## Documentation

**[📚 Documentation hub](docs/README.md)** — reading paths by audience. Or jump to:

- **[Manual](docs/MANUAL.md)** — install, configure, onboard targets, mint agents, write policy, connect an MCP client, approve, audit.
- **[High-Level Architecture](docs/ARCHITECTURE-HIGH-LEVEL.md)** — actors, trust zones, components, the two brokering modes, data flows.
- **[Low-Level Architecture](docs/ARCHITECTURE-LOW-LEVEL.md)** — the engineer's map: packages, schema, wire formats, every `PAM_*` variable, the audit vocabulary, invariants.
- **[Agent Threat Model](docs/AGENT-THREAT-MODEL.md)** — OWASP LLM Top 10, MITRE ATLAS and the MCP-specific threats, mapped to controls.
- **[ROADMAP.md](ROADMAP.md)** — phase order and status; the source of truth for what ships when.
- **[CHANGELOG.md](CHANGELOG.md)** · **[CONTRIBUTING.md](CONTRIBUTING.md)** · **[SECURITY.md](SECURITY.md)**

## Architecture

```mermaid
flowchart TB
    subgraph REQ[" Requesters · untrusted "]
        direction LR
        AGENT["AI agent (MCP client)<br/>Claude Code · IDE agent · orchestrator"]
        SUB["Sub-agent<br/>delegated identity"]
    end

    subgraph HUM[" Humans · administer, approve, audit "]
        direction LR
        ADM["Administrator"]
        APR["Approver"]
        AUD["Auditor"]
    end

    subgraph CP[" PAMvMCP control plane · trusted "]
        direction LR
        MCP["MCP front door<br/>Streamable HTTP · agent authn"]
        POL["Policy engine<br/>caller · tool · args"]
        BRK["Broker<br/>JIT execution · approvals"]
        VAULT["Vault<br/>AES-256-GCM envelope"]
        API["Admin REST + 5250 console"]
        AUDIT["Audit chain<br/>HMAC · signed head"]
    end

    DB[("PostgreSQL")]

    subgraph TGT[" Targets "]
        direction LR
        LNX["Machines<br/>SSH"]
        UP["Upstream MCP servers<br/>databases · clouds · SaaS"]
    end

    AGENT --> MCP
    SUB --> MCP
    ADM --> API
    APR --> API
    AUD --> API
    MCP --> POL --> BRK
    BRK --> VAULT
    BRK --> AUDIT
    API --> VAULT
    VAULT --> DB
    AUDIT --> DB
    API --> DB
    BRK -->|"JIT credential"| LNX
    BRK -->|"JIT bearer / header"| UP
```

## How a brokered tool call works

```mermaid
sequenceDiagram
    autonumber
    actor Ag as AI agent
    participant FD as MCP front door
    participant PE as Policy
    participant BR as Broker
    participant V as Vault
    participant T as Target
    participant A as Audit chain

    Ag->>FD: tools/call ssh_exec {target, command}<br/>(Authorization: Bearer agent-key)
    FD->>FD: verify agent key · schema-check arguments
    FD->>PE: evaluate(caller, tool, args)
    PE-->>FD: allow | deny | require_approval
    FD->>BR: execute
    BR->>A: tool_call.requested (chained, before any side effect)
    BR->>V: decrypt credential (JIT, in memory only)
    BR->>T: dial + run with the injected credential
    T-->>BR: output
    BR->>A: tool_call.executed + result hash
    BR-->>Ag: only the result
    Note over Ag,T: the agent never sees the credential
```

A `require_approval` decision **parks** the call; an approver who is not the agent's owner
decides it from the console; the agent collects the result once with a single-use resume
token. An upstream MCP server is brokered the same way, tool by tool: the agent sees
`billing-db__query`, PAMvMCP calls `query` on the upstream with the vaulted bearer injected,
and the agent gets the upstream's answer.

## What works today

See the **[roadmap](ROADMAP.md)** for status.

- **Phase 0 — foundations**: the envelope vault, strict configuration, structured logging, the
  `pamvmcp` binary.
- **Phase 1 — inventory and administration**: targets, vaulted credentials (never serialized),
  agent keys with a mandatory accountable human owner, agent→target grants (zero standing
  access), three human roles, and an admin REST API where every sensitive action is audited.

Everything above the roadmap's current phase is design, documented in full so the build can
follow it.

## Running it

```bash
export PATH=$HOME/.local/go/bin:$PATH   # wherever your Go toolchain lives
go build ./cmd/pamvmcp
export PAM_MASTER_KEY=$(./pamvmcp -genkey)
export PAM_API_KEY=change-me-to-16-plus-chars
export PAM_DATABASE_URL=memory
export PAM_POLICY_FILE=deploy/policy.example.yaml
./pamvmcp            # admin API + console + MCP front door on :8080
```

Point an MCP client at `http://localhost:8080/mcp` with `Authorization: Bearer <agent key>`
once an administrator has minted one (Phase 2).

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
