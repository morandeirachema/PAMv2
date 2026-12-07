# Architecture

PAMv2 is one program, `pam-server`, in two halves: the server, and the agent broker, which it
runs when its policy file is set (a program of its own until Phase 7). This page shows what each
half is made of, the path a request takes through it, and where the code is. The repository's
[architecture document](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE.md)
says the same at more depth: the trust zones both programs share, the properties every request
keeps, data and keys, and where each question is answered in detail.

## The two programs

```mermaid
flowchart TB
    subgraph people["People"]
        op["Operator<br/>ssh · browser · psql"]
        adm["Administrator · approver · auditor"]
    end
    subgraph agents["AI agents"]
        ag["Agent<br/>MCP client"]
    end

    subgraph server["pam-server"]
        gw["Session gateway<br/>SSH :2222 · database proxies · RDP and VNC"]
        sapi["REST API and 5250 console :8080"]
        svault["Vault"]
        saudit["Audit trail"]
    end

    subgraph broker["The agent broker, in pam-server"]
        mcp["MCP front door /mcp"]
        pol["Policy · approvals"]
        tools["Tools<br/>ssh_exec · db_query · http_call · k8s_* · winrm_exec"]
        up["Upstream MCP gateway"]
        bvault["Vault, the server's"]
        chain["Hash-chained audit"]
    end

    spg[("PostgreSQL<br/>one database, a schema each")]
    targets["Targets"]
    upstream["Other MCP servers"]

    op --> gw
    adm --> sapi
    adm --> broker
    ag --> mcp
    mcp --> pol --> tools
    pol --> up
    gw --> targets
    tools --> targets
    up --> upstream
    server --- spg
    broker --- spg
```

| | The server | The agent broker |
|---|---|---|
| Binary | `pam-server` | `pam-server`, with `PAM_POLICY_FILE` (`pam-broker` until Phase 7) |
| Code | `cmd/`, `internal/` at the repository root | `internal/agents/` |
| Listens on | `:8080` console and API, `:2222` SSH gateway; database proxies when enabled | its console and API under the server's `/agents/`; `/mcp` alone on `:8081` |
| Store | PostgreSQL, or in memory for a demo | PostgreSQL, or in memory for a demo |
| Came from | PAMv1 | PAMvMCP |

They do not talk to each other yet. Since Phase 3's first step they can share one PostgreSQL
database, each in its own schema, but not its tables.

## Where the code is

One Go module, `github.com/morandeirachema/pamv2`, with one `go.mod` at the root:

| | The server | The agent broker |
|---|---|---|
| Programs | `cmd/pam-server`, `cmd/pam-agent` | none of its own since Phase 7: `cmd/pam-server` runs it |
| Packages | `internal/`, 61 of them | `internal/agents/`, 37 of them |
| Database | 48 tables, 79 migrations | 30 tables, 44 migrations, in its own schema; its people, keys and settings in the server's tables |

Fourteen packages have the same name in both trees (`store`, `auth`, `policy`, `broker`, `mcp`,
`api` and eight more), and no file is identical. `vault`, `auditchain` and `ocsf` were the other
three: since Phase 2 there is one vault, since Phase 6 one chain library and one OCSF mapping. Until Phase 5, Go's `internal` rule set the direction of the merge: the agent broker's packages
were `agentbroker/internal/`, which the server could not import. Since Phase 5's first step they
are `internal/agents/`, which it can, and that is how `pam-server` comes to serve the agent
broker; the shared core still grows in the server's packages, and the agent broker's only shrink
as each merges with the server's of the same purpose.

## A person's session, step by step

```mermaid
sequenceDiagram
    participant O as Operator
    participant G as pam-server (gateway)
    participant V as Vault
    participant T as Target
    O->>G: ssh root@web-01@gateway, password = own PAMv2 key
    G->>G: who is this? may they connect to web-01?
    Note over G: roles, grants, approval, MFA, time window
    G->>G: audit the session's start (or refuse)
    G->>V: open the credential for root on web-01
    V-->>G: secret (in memory only)
    G->>T: connect as root, with the secret
    T-->>G: shell
    G-->>O: shell (recorded, and the secret never crosses this line)
    G->>G: audit the session's end, with the recording's hash
```

## An agent's tool call, step by step

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as Agent broker
    participant H as Human approver
    participant T as Target
    A->>B: tools/call ssh_exec {target, command}
    B->>B: verify the agent's key
    B->>B: check arguments against the tool's schema
    B->>B: policy: allow, deny, or ask a human
    opt the rule requires approval
        B->>B: record the pending call in the hash chain
        B-->>A: parked, here is a handle
        H->>B: approve (recorded, and policy is asked again)
    end
    B->>B: write the intent to the hash chain (or refuse)
    B->>T: run the command with the vaulted credential
    T-->>B: output
    B->>B: redact secrets, bound the size, record the result
    B-->>A: output only
```

A call that ran straight through returns its output on the same request. A call that was parked
returns it when the agent asks for it with `collect_result` and its handle.

## What they will share

The [roadmap](Roadmap-and-Status) moves the duplicated parts into a shared core, one phase at a
time. The stronger copy of each wins:

| Part | Kept from | Phase |
|---|---|---|
| Vault (a data key per secret, wrapped by a local key, Vault Transit, AWS KMS or an HSM) | the server | 2 |
| Store and migrations | both, reconciled | 3 |
| Sign-in, roles, MFA | the server | 4 |
| Agent identity, policy, MCP, the upstream gateway | the agent broker | 5 |
| Audit chain, OCSF, SIEM stream | both, reconciled | 6 |
| Console, configuration, the binary | one of each | 7 |

Shared code lives in the root `internal/`; the agent broker's packages, `internal/agents/` since
Phase 5, shrink until none is left.

## Where to read more

- Both programs together: the [architecture document](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE.md).
- The server: [high-level](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE-HIGH-LEVEL.md)
  and [low-level](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE-LOW-LEVEL.md)
  architecture, [generated diagrams](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE-DIAGRAMS.md),
  [ports and flows](https://github.com/morandeirachema/PAMv2/blob/main/docs/PORTS-AND-FLOWS.md),
  [protocols and cryptography](https://github.com/morandeirachema/PAMv2/blob/main/docs/PROTOCOLS-AND-CRYPTO.md).
- The agent broker: [how it works](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-HOW-IT-WORKS.md),
  [high-level](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md)
  and [low-level](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md)
  architecture.
