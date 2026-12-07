# History

PAMv2 was not started from an empty repository. It continues two projects by the same
maintainer, and both histories are in it, whole.

```mermaid
flowchart LR
    v1["<b>PAMv1</b><br/>2025–2026<br/>316 phases · 854 commits<br/>a PAM for people"] --> merge(("2026-12-04<br/>merge"))
    mcp["<b>PAMvMCP</b><br/>2026<br/>69 phases · 179 commits<br/>a PAM for AI agents"] --> merge
    merge --> v2["<b>PAMv2</b><br/>Phase 0 shipped<br/>two programs, one repository"]
    v2 --> goal["Phase 7<br/>one program"]
```

## The two predecessors

**PAMv1** (2025 to 2026) was a general Privileged Access Management system: a vault and a
session gateway for people, built to learn how a PAM works end to end. It grew through 316
phases and 88 releases, from v0.10.0 to v0.0.82, measuring itself against commercial products
one tier of features at a time. It is now PAMv2's **server**.

**PAMvMCP** (2026) took one corner of PAMv1, the broker for AI agents, and made it the whole
product: an MCP server with no human session path at all. It grew through 69 phases and 71
releases, v0.1.0 to v0.1.70, most of them hardening against a threat model of its own. It
shared PAMv1's architecture and conventions and none of its source. It is now PAMv2's
**agent broker**.

On 2026-12-04 the two were merged, because each had become strong exactly where the other was
weak, and keeping two vaults, two schemas and two consoles in step by hand was the wrong job.

## How the histories were kept

- PAMv2's `main` continues PAMv1's `main`. Every one of its 854 commits keeps its hash.
- PAMvMCP's 179 commits were merged in, unrewritten, after one commit that moved its files
  under `agentbroker/`.
- All 159 release tags are in the repository under a prefix: `pamv1/v0.0.82`,
  `pamvmcp/v0.1.70`, and the ones before them. Prefixed so that none can be mistaken for a
  PAMv2 release, and none can start one.

```bash
git log --oneline --follow -- internal/agents/broker/broker.go   # the agent broker, back to its first commit
git log --oneline --follow -- docs/SERVER.md                          # PAMv1's README, across its move
git tag -l 'pamv1/*' | wc -l                                          # 88
git show pamvmcp/v0.1.70                                              # PAMvMCP's last release
```

## The written record

| | Roadmap | Changelog |
|---|---|---|
| PAMv1 | [Phases 0–316](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-ROADMAP.md) | [v0.10.0 to v0.0.82](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-CHANGELOG.md) |
| PAMvMCP | [Phases 0–69](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-ROADMAP.md) | [v0.1.0 to v0.1.70](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-CHANGELOG.md) |

Both are kept as they were written. They explain why the code is the way it is: nearly every
phase records the problem that prompted it.

## What did not move

- **Issues and pull requests.** Their numbers appear in old commit messages and in the two
  roadmaps; the discussions themselves stayed in the predecessor repositories, which are
  archived.
- **Published images.** The server's, up to 0.0.82, are under `ghcr.io/morandeirachema/pamv1`,
  signed by PAMv1's release workflow, and still verify. From v0.1.0, PAMv2's first release, both
  programs publish under its own names, `pamv2` and `pamv2-broker`; since Phase 7 the agent
  broker is in `pamv2`, and v0.1.0 is the last `pamv2-broker`.
