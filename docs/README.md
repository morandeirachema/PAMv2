# PAMvMCP — documentation

> Last updated: 2026-11-27 · Reflects: Phases 0–43 and the follow-ups (v0.1.44).

> **Living docs, kept in step with the code.** Every doc here carries a `Last updated ·
> Reflects Phase N` line and, where it tracks change, a change-log table at the foot.
> Whenever a change touches structure, packages, schema, wire formats, env vars, the audit
> vocabulary or user-visible behavior, the affected documents are updated in the **same**
> change — no separate ask.

> ⚠️ **Alpha · for learning purposes.** Not audited, not production-ready.

## Pick your path

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [README](../README.md) → [How it works](HOW-IT-WORKS.md) → [High-Level Architecture](ARCHITECTURE-HIGH-LEVEL.md) → [Agent Threat Model](AGENT-THREAT-MODEL.md) |
| **Operating agents** (onboard a target, write policy, approve) | [Manual](MANUAL.md) → [High-Level Architecture §5–§7](ARCHITECTURE-HIGH-LEVEL.md) → `deploy/policy.example.yaml` |
| **Developer / contributor** | [How it works](HOW-IT-WORKS.md) → [Low-Level Architecture](ARCHITECTURE-LOW-LEVEL.md) → [ROADMAP](../ROADMAP.md) → [CLAUDE.md](../CLAUDE.md) |
| **Auditor / security reviewer** | [Security Gaps](SECURITY-GAPS.md) → [Agent Threat Model](AGENT-THREAT-MODEL.md) → [Low-Level §5 audit vocabulary, §6 invariants](ARCHITECTURE-LOW-LEVEL.md) |

## Every document

- **[MANUAL.md](MANUAL.md)** — the administrator and operator manual: install, configure every `PAM_*` variable, onboard targets, mint agents, grant, write policy, connect an MCP client, approve, audit. Copy-paste `curl` recipes.
- **[HOW-IT-WORKS.md](HOW-IT-WORKS.md)** — the walk-through, written from the code: the start-up order, the life of one tool call gate by gate, identity, the three authorization layers, the vault, each tool, approval, the two trails, the replica model, what fails closed, and a reading order for the source.

- **[ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md)** — conceptual view: actors, trust zones, components, the two brokering modes, data flows, deployment shapes.
- **[ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md)** — the engineer's map: packages and contracts, schema, wire formats, the full `PAM_*` table, audit vocabulary, invariants, testing.
- **[SECURITY-GAPS.md](SECURITY-GAPS.md)** — the self-audit: every known gap, ranked, with its status; the backlog the next phases work from.
- **[AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md)** — the threats an agent-only PAM must hold against (OWASP LLM Top 10, MITRE ATLAS, MCP-specific) and the control behind each.
- **[../ROADMAP.md](../ROADMAP.md)** — phases, status, what is left.
- **[../CHANGELOG.md](../CHANGELOG.md)** — releases.
- **[../MAC-MINI.md](../MAC-MINI.md)** — the hand-off to the machine that runs Docker: how to run the live suites (SQL Server, PostgreSQL) and the container jobs CI also runs, and the one run CI does not make (SQL Server over `verify` or `strict` TLS).
