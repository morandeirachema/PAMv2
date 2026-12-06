# PAMv2 agent broker — documentation

> 🧭 Since PAMv2 this tree is `agentbroker/` in the [PAMv2](../../README.md) repository: paths and commands here are relative to `agentbroker/` unless they say otherwise, `go.mod` and the CI workflow are at the repository root, and this tree's CI jobs are named `broker-…`.

> Last updated: 2026-12-06 · Reflects: PAMv2 v0.1.0.

> **Living docs, kept in step with the code.** Every doc here carries a `Last updated ·
> Reflects: PAMv2 vX.Y.Z` line and, where it tracks change, a change-log table at the foot.
> Whenever a change touches structure, packages, schema, wire formats, env vars, the audit
> vocabulary or user-visible behavior, the affected documents are updated in the **same**
> change — no separate ask.

> ⚠️ **Alpha · for learning purposes.** Not audited, not production-ready.

## Pick your path

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [README](../README.md) → [How it works](HOW-IT-WORKS.md) → [High-Level Architecture](ARCHITECTURE-HIGH-LEVEL.md) → [Agent Threat Model](AGENT-THREAT-MODEL.md) |
| **Operating agents** (onboard a target, write policy, approve) | [Manual](MANUAL.md) → [High-Level Architecture §5–§7](ARCHITECTURE-HIGH-LEVEL.md) → `deploy/policy.example.yaml` |
| **Developer / contributor** | [How it works](HOW-IT-WORKS.md) → [Low-Level Architecture](ARCHITECTURE-LOW-LEVEL.md) → PAMv2's [ROADMAP](../../ROADMAP.md) → [CLAUDE.md](../CLAUDE.md) |
| **Auditor / security reviewer** | [Security Gaps](SECURITY-GAPS.md) → [Agent Threat Model](AGENT-THREAT-MODEL.md) → [Low-Level §5 audit vocabulary, §6 invariants](ARCHITECTURE-LOW-LEVEL.md) |

## The map

```mermaid
flowchart LR
    start(["Start here"]) --> readme["README<br/>what it is"]
    readme --> how["HOW-IT-WORKS<br/>one call, gate by gate"]
    how --> manual["MANUAL<br/>run it, write policy"]
    how --> hl["ARCHITECTURE-HIGH-LEVEL<br/>actors, trust zones"]
    hl --> ll["ARCHITECTURE-LOW-LEVEL<br/>packages, wire formats,<br/>settings, invariants"]
    hl --> tm["AGENT-THREAT-MODEL<br/>threats to controls"]
    tm --> gaps["SECURITY-GAPS<br/>the self-audit"]
```

## Every document

| Document | What it is | Read it when |
|---|---|---|
| [MANUAL.md](MANUAL.md) | The administrator and operator manual: install, configure every `PAM_*` variable, onboard targets, mint agents, grant, write policy, connect an MCP client, approve, audit. Copy-paste `curl` recipes | You are running it |
| [HOW-IT-WORKS.md](HOW-IT-WORKS.md) | The walk-through, written from the code: start-up order, one tool call gate by gate, identity, the three authorization layers, the vault, each tool, approval, the two trails, the replica model, what fails closed, a reading order for the source | You want to understand it |
| [ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md) | The conceptual view: actors, trust zones, components, the two brokering modes, data flows, deployment shapes | You are evaluating it |
| [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md) | The engineer's map: packages and contracts, schema, wire formats, the full `PAM_*` table, audit vocabulary, invariants, testing | You are changing it |
| [SECURITY-GAPS.md](SECURITY-GAPS.md) | The self-audit: every known gap, ranked, with its status | You are judging it |
| [AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md) | The threats an agent-only PAM must hold against (OWASP LLM Top 10, MITRE ATLAS, MCP-specific) and the control behind each | You are reviewing its security |
| [PAMvMCP's roadmap](../../docs/history/PAMvMCP-ROADMAP.md) · [changelog](../../docs/history/PAMvMCP-CHANGELOG.md) | The agent broker's record as PAMvMCP, phase by phase and release by release; kept as written, for reference. New work is PAMv2's [roadmap](../../ROADMAP.md) | You want to know why something is the way it is |
| [../MAC-MINI.md](../MAC-MINI.md) | The hand-off to the machine that runs Docker: the live suites (SQL Server, PostgreSQL), the container jobs CI also runs, and the one run CI does not make (SQL Server over `verify` or `strict` TLS) | You are verifying what CI cannot |

## Research notes

Dated snapshots of what other products do, each set against the agent broker as it was then.
They are records, kept in [docs/history/](../../docs/history/PAMvMCP-ROADMAP.md) for reference:
a note says when it was read and is not revised afterwards.

- **[RESEARCH-IDIRA-2026-11.md](../../docs/history/PAMvMCP-RESEARCH-IDIRA-2026-11.md)** — Idira (Palo Alto Networks, the CyberArk estate): what shipped for AI agents from May to November 2026, what is announced, and the gaps that became PAMvMCP Phases 45–48.
- **[RESEARCH-PAM-AI-2026-11.md](../../docs/history/PAMvMCP-RESEARCH-PAM-AI-2026-11.md)** — the AI features of the five leading PAM products (Idira, BeyondTrust, Delinea, Saviynt, One Identity), shipped and announced, side by side with the agent broker.
- **[RESEARCH-LEADERS-MCP-2026-11.md](../../docs/history/PAMvMCP-RESEARCH-LEADERS-MCP-2026-11.md)** — read 2026-11-30: what the PAM leaders released or had that the two notes above missed (Saviynt's intent-aware authorization, Palo Alto's Koi), and the standards: MCP 2026-07-28 (stateless, Client ID Metadata Documents, RFC 9207) and the OpenID Shared Signals Framework. A dated snapshot; it led to PAMvMCP Phases 55–61.
- **[RESEARCH-GATEWAYS-STANDARDS-2026-11.md](../../docs/history/PAMvMCP-RESEARCH-GATEWAYS-STANDARDS-2026-11.md)** — read 2026-11-30 in a deep pass: the Leaders and the identity providers now all ship per-call MCP gateways (Okta, Ping, Palo Alto), MCP's 2026 extensions (Tasks, URL elicitation, Enterprise-Managed Authorization), and the agent standards (WIMSE, AuthZEN 1.0, RFC 10070, OWASP 2026, ATLAS), with two gaps found in the agent broker's code. A dated snapshot; it amended PAMvMCP Phases 58–61 and led to PAMvMCP Phases 62–69.
