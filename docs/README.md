# PAMv2 — documentation

> Last updated: 2026-12-07 · Reflects: PAMv2 v0.1.0.

> ⚠️ **Alpha · for learning purposes.** PAMv2 is alpha: its [roadmap](../ROADMAP.md) is still
> merging the server and the agent broker, nobody outside the project has audited either, and
> it is not production-ready.

**New here?** Read the [README](../README.md), then take the [wiki's guided tour](https://github.com/morandeirachema/PAMv2/wiki).
Come back to this page when you need a reference document.

## The map

PAMv2 is one program in two halves, the server and the agent broker, and its documentation is
in four places:

```mermaid
flowchart TB
    you(["You"])
    you --> product["<b>The product</b><br/>README · ROADMAP · CHANGELOG<br/>SECURITY · CONTRIBUTING"]
    you --> wiki["<b>The wiki</b><br/>a guided tour:<br/>start, concepts, architecture"]
    you --> arch["<b>PAMv2's architecture</b><br/>both programs together<br/>ARCHITECTURE.md"]
    you --> server["<b>The server's reference</b><br/>this directory<br/>(pam-server)"]
    you --> broker["<b>The agent broker's reference</b><br/>this directory, AGENT-BROKER-*<br/>(in pam-server)"]

    server --> sg["Guides<br/>sysadmin · user · admin"]
    server --> sa["Architecture<br/>high level · low level · code guide"]
    server --> sd["Deploy and operate<br/>requirements · ports · backup"]
    server --> ss["Security and compliance<br/>gaps · crypto · NIS2 · OT"]
    broker --> bm["Manual · How it works"]
    broker --> ba["Architecture · threat model"]
```

| What | Where | For |
|---|---|---|
| **The product** | [README](../README.md) ([español](../README.es.md)) · [ROADMAP](../ROADMAP.md) · [CHANGELOG](../CHANGELOG.md) · [SECURITY](../SECURITY.md) · [CONTRIBUTING](../CONTRIBUTING.md) | What PAMv2 is, where the merge stands, what changed |
| **Both programs together** | [ARCHITECTURE.md](ARCHITECTURE.md) | How the server and the agent broker fit: shared trust zones, the properties every request keeps, the module and its import rule, data and keys, the merge's target shape, and which document answers what. PAMv2's own, the one document here not written as PAMv2 |
| **The guided tour** | The [wiki](https://github.com/morandeirachema/PAMv2/wiki), written in [`wiki/`](../wiki) | A newcomer: getting started, concepts, architecture, deployment, operations |
| **The server** (`pam-server`) | This directory, starting at [SERVER.md](SERVER.md) | Reference documents for the half people use |
| **The agent broker** (in `pam-server`) | This directory too, starting at [AGENT-BROKER.md](AGENT-BROKER.md) | Reference documents for the half AI agents use: `AGENT-BROKER-*` and the agent threat model |

> **Reading these documents.** They describe the code as it is. A phase number without a
> project is one of PAMv2's [roadmap](../ROADMAP.md); one of a predecessor says so ("PAMv1 Phase
> 153"), and its record is under [history/](history/PAMv1-ROADMAP.md):
> [PAMv1's roadmap](history/PAMv1-ROADMAP.md) and [changelog](history/PAMv1-CHANGELOG.md),
> [PAMvMCP's roadmap](history/PAMvMCP-ROADMAP.md) and [changelog](history/PAMvMCP-CHANGELOG.md).

## Pick your path

**For the server (people):**

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [Sysadmin Guide](SYSADMIN-GUIDE.md) → [High-Level Architecture](ARCHITECTURE-HIGH-LEVEL.md) → [Requirements](REQUIREMENTS.md) |
| **Day-to-day operator** (connect, approve, audit) | [User Guide](USER-GUIDE.md) → [Sysadmin Guide (runbook)](SYSADMIN-GUIDE.md#6-day-to-day-operations-the-runbook) |
| **Administrator / deployer** | [Admin Guide](ADMIN-GUIDE.md) → [Requirements](REQUIREMENTS.md) → [Ports & Flows](PORTS-AND-FLOWS.md) → [Backup & Restore](BACKUP-AND-RESTORE.md) → [External-Infra Gaps](EXTERNAL-INFRA-GAPS.md) |
| **Developer / contributor** | [Low-Level Architecture](ARCHITECTURE-LOW-LEVEL.md) → [Code Guide](CODE-GUIDE.md) → [Architecture Diagrams](ARCHITECTURE-DIAGRAMS.md) → [ROADMAP](../ROADMAP.md) → [Security Gaps](SECURITY-GAPS.md) |
| **Auditor / compliance** | [NIS2 Compliance](NIS2-COMPLIANCE.md) → [Protocols & Crypto](PROTOCOLS-AND-CRYPTO.md) → [Security Gaps](SECURITY-GAPS.md) → [User Guide (auditor)](USER-GUIDE.md) → [Admin Guide (audit)](ADMIN-GUIDE.md#92-audit-trail-database) |
| **OT / industrial operator** | [OT Deployment](OT-DEPLOYMENT.md) → [NIS2 Compliance](NIS2-COMPLIANCE.md) → [Ports & Flows](PORTS-AND-FLOWS.md) → [Admin Guide](ADMIN-GUIDE.md) |

**For the agent broker (AI agents):**

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [The agent broker](AGENT-BROKER.md) → [How it works](AGENT-BROKER-HOW-IT-WORKS.md) → [High-level architecture](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md) → [Agent threat model](AGENT-THREAT-MODEL.md) |
| **Operating agents** (onboard a target, write policy, approve) | [Manual](AGENT-BROKER-MANUAL.md) → [High-level architecture §5–§7](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md) → [`deploy/agent-broker/policy.example.yaml`](../deploy/agent-broker/policy.example.yaml) |
| **Developer / contributor** | [How it works](AGENT-BROKER-HOW-IT-WORKS.md) → [Low-level architecture](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md) → [ROADMAP](../ROADMAP.md) → [CLAUDE.md](../CLAUDE.md) |
| **Auditor / security reviewer** | [Security gaps](AGENT-BROKER-SECURITY-GAPS.md) → [Agent threat model](AGENT-THREAT-MODEL.md) → [Low-level §5 audit vocabulary, §6 invariants](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md) |

## Every document

### Guides: do a task

| Document | What it is |
|---|---|
| [SYSADMIN-GUIDE.md](SYSADMIN-GUIDE.md) | The mental model and a `curl`/`ssh` runbook; the best first read for a shell-native admin |
| [USER-GUIDE.md](USER-GUIDE.md) | For operators, auditors and approvers: sign in, connect through the proxy, what each role can do |
| [ADMIN-GUIDE.md](ADMIN-GUIDE.md) | The full reference: deploy, every `PAM_*` flag, targets, credentials, users, roles, break-glass, logging and audit |

### Architecture and code: understand it

| Document | What it is |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | PAMv2 as a whole: both programs side by side and where each question is answered. Start here, then go to one program's documents |
| [ARCHITECTURE-HIGH-LEVEL.md](ARCHITECTURE-HIGH-LEVEL.md) | The conceptual view: components, trust zones, data flows |
| [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md) | The engineer's map: packages, schema, wire formats, the full `PAM_*` table, the audit vocabulary, the invariants. Read it first as a contributor |
| [ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md) | The package graph, data model and REST surface, generated from the code and checked by CI (never hand-edited) |
| [CODE-GUIDE.md](CODE-GUIDE.md) | A narrative walkthrough of how the code runs, package by package. Opens with *Reading Go when you write Python* (§0.1), so you can follow it without writing Go |

### Deploy and operate: run it

| Document | What it is |
|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | Run specs: ports, resource requests and limits, versions, rough sizing |
| [PORTS-AND-FLOWS.md](PORTS-AND-FLOWS.md) | The listener and egress matrix for firewalls, security groups, NetworkPolicies and OT segmentation |
| [BACKUP-AND-RESTORE.md](BACKUP-AND-RESTORE.md) | Backing up the database and the vault KEK *separately*, and restoring them |
| [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) | What needs a real host or account to verify honestly before you rely on it |
| [RDP-TESTING.md](RDP-TESTING.md) · [VNC-TESTING.md](VNC-TESTING.md) | Verify the in-portal RDP and VNC viewers end to end against a real desktop |

### Security, compliance and OT: judge it

| Document | What it is |
|---|---|
| [PROTOCOLS-AND-CRYPTO.md](PROTOCOLS-AND-CRYPTO.md) | Every protocol brokered and every cryptographic mechanism relied on: the vault envelope and its KEK providers, the audit chains, key custody, per-protocol TLS posture, and where verification is opt-in |
| [SECURITY-GAPS.md](SECURITY-GAPS.md) | The security self-audit: every gap found, and whether it was fixed, mitigated or deferred |
| [SECURITY-AUDIT-2026-08-26.md](history/PAMv1-SECURITY-AUDIT-2026-08-26.md) · [SECURITY-AUDIT-2026-08-27.md](history/PAMv1-SECURITY-AUDIT-2026-08-27.md) | Two dated, redacted audit reports (five read-only passes each, every finding re-verified by hand) |
| [AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md) | The threats an agent-only PAM must hold against (OWASP LLM Top 10, MITRE ATLAS, MCP-specific) and the control behind each, the server's agent door among them |
| [NIS2-COMPLIANCE.md](NIS2-COMPLIANCE.md) | Maps features to Directive (EU) 2022/2555 (NIS2) Art. 21 and 23 |
| [OT-DEPLOYMENT.md](OT-DEPLOYMENT.md) | The IEC 62443 / Purdue-model deployment pattern and the OT-specific controls |

### The agent broker: run it, understand it, judge it

| Document | What it is | Read it when |
|---|---|---|
| [AGENT-BROKER.md](AGENT-BROKER.md) | Its page: what it is, one call gate by gate, what an agent can reach, status | You are new to it |
| [AGENT-BROKER-MANUAL.md](AGENT-BROKER-MANUAL.md) | The administrator and operator manual: run it, configure every `PAM_*` variable, onboard targets, mint agents, grant, write policy, connect an MCP client, approve, audit. Copy-paste `curl` recipes | You are running it |
| [AGENT-BROKER-HOW-IT-WORKS.md](AGENT-BROKER-HOW-IT-WORKS.md) | The walk-through, written from the code: start-up order, one tool call gate by gate, identity, the three authorization layers, the vault, each tool, approval, the trail, the replica model, what fails closed, a reading order for the source | You want to understand it |
| [AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md](AGENT-BROKER-ARCHITECTURE-HIGH-LEVEL.md) | The conceptual view: actors, trust zones, components, the two brokering modes, data flows, deployment shapes | You are evaluating it |
| [AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md) | The engineer's map: packages and contracts, schema, wire formats, the full `PAM_*` table, audit vocabulary, invariants, testing | You are changing it |
| [AGENT-BROKER-SECURITY-GAPS.md](AGENT-BROKER-SECURITY-GAPS.md) | Its self-audit: every known gap, ranked, with its status | You are judging it |
| [MAC-MINI.md](MAC-MINI.md) | The hand-off to the machine that runs Docker: the live suites (SQL Server, PostgreSQL), the container checks CI also runs, and the runs CI does not make | You are verifying what CI cannot |
| [PAMvMCP's roadmap](history/PAMvMCP-ROADMAP.md) · [changelog](history/PAMvMCP-CHANGELOG.md) | The agent broker's record as PAMvMCP, phase by phase and release by release; kept as written, for reference | You want to know why something is the way it is |

### Landscape

| Document | What it is |
|---|---|
| [RELATED-PROJECTS.md](RELATED-PROJECTS.md) | Where the server sits among open-source projects and commercial PAM vendors |

Dated snapshots of what other products do for AI agents, each set against the agent broker as it
was then, are records in [history/](history/PAMv1-ROADMAP.md): a note says when it was read and is
not revised afterwards.

- **[Idira, 2026-11](history/PAMvMCP-RESEARCH-IDIRA-2026-11.md)**: Idira (Palo Alto Networks, the CyberArk estate), what shipped for AI agents from May to November 2026, what is announced, and the gaps the agent broker then closed.
- **[PAM and AI, 2026-11](history/PAMvMCP-RESEARCH-PAM-AI-2026-11.md)**: the AI features of the five leading PAM products (Idira, BeyondTrust, Delinea, Saviynt, One Identity), shipped and announced, side by side with the agent broker.
- **[The Leaders and MCP, 2026-11](history/PAMvMCP-RESEARCH-LEADERS-MCP-2026-11.md)**: what the PAM leaders released or had that the two notes above missed, and the standards: MCP 2026-07-28, Client ID Metadata Documents, RFC 9207 and the OpenID Shared Signals Framework.
- **[Gateways and standards, 2026-11](history/PAMvMCP-RESEARCH-GATEWAYS-STANDARDS-2026-11.md)**: the per-call MCP gateways of the Leaders and the identity providers, MCP's 2026 extensions, and the agent standards (WIMSE, AuthZEN 1.0, RFC 10070, OWASP 2026, ATLAS).

### Deploy directories

Each carries its own README:

| Directory | What it is |
|---|---|
| [`deploy/`](../deploy/README.md) | **Start here:** every way to run the server, how to choose, and what each one needs |
| [`deploy/docker/`](../deploy/docker/README.md) | The local full stack (hardened PostgreSQL 19, guacd, pam-server) and the throwaway RDP and VNC demos |
| [`deploy/ova/`](../deploy/ova/README.md) | The virtual appliance: one importable VM, built with QEMU and no root, generating its own keys on first boot |
| [`deploy/k8s/`](../deploy/k8s/README.md) | The raw Kubernetes manifests, and the ConfigMap and Secret pair that is the twin of `.env.example` |
| [`deploy/k8s/sops/`](../deploy/k8s/sops/README.md) | SOPS and age encrypted secrets, and the CI check that proves the committed example is encrypted |
| [`deploy/k8s/conjur/`](../deploy/k8s/conjur/README.md) | Sourcing bootstrap secrets from CyberArk Conjur instead of environment variables |
| [`deploy/k8s/eso/`](../deploy/k8s/eso/README.md) | The other direction: PAMv2 as the source of a workload's secret, through External Secrets Operator |
| [`deploy/helm/pamv2/`](../deploy/helm/pamv2/README.md) | The Helm chart: install, the values most installs touch, and a checklist |
| [`deploy/terraform/`](../deploy/terraform/README.md) | The two Terraform modules: the server's Kubernetes objects, and an example managed database |
| [`deploy/agent-broker/`](../deploy/agent-broker/README.md) | The agent broker's examples: its policy and issuers, and the Sigma rules for its audit stream ([`detections/`](../deploy/agent-broker/detections/README.md)) |
| [`extension/`](../extension/README.md) | The browser extension that fills a login form from the vault |

## Keeping these documents current

> 🟢 **Living documents, updated in the same change as the code.** Nearly every document here
> carries a `Last updated · Reflects: PAMv2 vX.Y.Z` line and, where it tracks change, a change-log
> table at the foot. Whenever a change touches structure, packages, schema, wire formats, env
> vars, the audit vocabulary, deploy manifests, ports and flows, or user-visible behavior, the
> affected documents are updated in the **same** change, with no separate approval step.

The set covers every file listed under [Every document](#every-document), plus
[SERVER.md](SERVER.md) / [SERVER.es.md](SERVER.es.md) (the server's page), and the
product's own documents: the root `README.md` / `README.es.md`, `ROADMAP.md`, `CHANGELOG.md` and
the wiki pages under `wiki/`. Two are exempt by nature:
[ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md) is generated (`go run ./cmd/archgen`,
CI-enforced, never hand-edited) and [RELATED-PROJECTS.md](RELATED-PROJECTS.md) tracks the outside
world rather than this repository. The predecessors' records in [history/](history/PAMv1-ROADMAP.md)
(PAMv2's and PAMvMCP's roadmaps and changelogs, and PAMv2's two dated security audits) are kept as
they were written, for reference, and are not part of the living set.

## House style (for doc authors)

Keep the set reading as one product:

1. **H1** is `# PAMv2 — <Title>`, or `# PAMv2 server — <Title>` / `# PAMv2 agent broker — <Title>` for one half's documents (em-dash separator, one per file).
2. **Status header**, a blockquote right under the H1: `> Last updated: YYYY-MM-DD · Reflects: PAMv2 vX.Y.Z.`, the newest release in [CHANGELOG.md](../CHANGELOG.md) (ISO dates; `go test ./internal/releasedocs` holds it).
3. **Living-document note** (a blockquote) for any doc that tracks code — either `> **Living document.** Update when <trigger> changes.` or the newer `> 🟢 **Living document** — updated in the same change as the code`. Generated docs say `> **Do not edit by hand.**` instead.
4. **Maturity banner** (`> ⚠️ **Alpha · for learning purposes.** …`; PAMv2 is alpha until its roadmap has merged the two programs) on any doc a newcomer might land on first — the guides, the compliance and deployment docs, this hub. Reference docs read in context (the architecture pair, CODE-GUIDE, SECURITY-GAPS) do not repeat it. Keep the wording in step with the [README](SERVER.md); the two disagreeing is worse than neither carrying it.
5. **Change-log table** at the foot of any doc that evolves — `| Date | Change |`, newest first, ISO dates. Bump the `Last updated` line to the newest change-log date.
6. **Diagrams are [Mermaid](https://mermaid.js.org/), never ASCII** (repo hard rule); wrap wide diagrams so they scroll, not the page.
7. **Cross-links are relative paths**: bare `FILE.md` for siblings here, `history/…` for the predecessors' records, `../ROADMAP.md` / `../README.md` for PAMv2's own, `../deploy/…` for code; deep-link a section with `#anchor`. No absolute GitHub URLs for in-repo files, with one exception: a wiki page (`wiki/*.md`) is served from another address, so it links into the repository by full address and to another page by its bare name. `TestMarkdownLinksResolve` follows all of them.
8. **Fixed vocabulary**: *target* (an onboarded machine/database), *credential* (the vaulted object) vs *secret* (its plaintext), *operator* (a human using the proxy) vs *user* (the RBAC role), *portal* (the web app) vs *console* (its 5250 UI), **PAM token** (a per-user/session token) vs **bootstrap API key** (`PAM_API_KEY`), and **PAMv2** (the project, in prose and in GitHub links; **PAMv1** and **PAMvMCP** are its two predecessors, named only for their records and as the origin of each program) vs `pamv2` / `pamv1` / `pamvmcp` (identifiers that must stay lowercase — the Go module path `github.com/morandeirachema/pamv2`, the images `ghcr.io/morandeirachema/pamv2` and `…/pamv2-broker`, Kubernetes and Helm names, file paths, and the strings a program writes into data or onto the wire, which keep `pamv1` and `pamvmcp`). `TestProjectNameCasing` in `internal/releasedocs` enforces the casing of `pamv2` and `pamv1` across every tracked file; when it fails, write the name as prose does, or put the identifier in backticks.
9. **No doc is a dead end** — every reader-facing doc links onward, back to this hub or the [README](SERVER.md), or to the next doc in its path. Reference docs that are always reached *from* somewhere may rely on their inbound links instead.
10. **Update the doc in the same commit as the code it describes** — that is what keeps this set trustworthy.

## Change log

| Date | Change |
|---|---|
| 2026-12-07 | Phase 7, step 5: one hub. The agent broker's documents are in this directory (`AGENT-BROKER-*`, its page `AGENT-BROKER.md`, the agent threat model, `MAC-MINI.md`), and its own hub is merged here. |
| 2026-12-07 | House style §8 names the predecessors PAMv1 and PAMvMCP, and lists the identifiers as they are since v0.1.0. |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
