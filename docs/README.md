# PAMv2 — documentation

> Last updated: 2026-12-06 · Reflects: Phases 0–227 and 229–316, and release v0.0.82 (see [PAMv1's changelog](history/PAMv1-CHANGELOG.md)). Those are the server's phases and release, as PAMv1; PAMv2's Phase 0 moved documents and changed nothing they describe.

> ⚠️ **Alpha · for learning purposes.** PAMv2 is alpha. The server is feature-complete
> against PAMv1's [roadmap](history/PAMv1-ROADMAP.md) and has closed every finding of its own
> security self-audit, and the agent broker has done the same against PAMvMCP's; but
> [PAMv2](../ROADMAP.md) is still merging the two, nobody outside the project has audited
> either, and it is not production-ready.

**New here?** Read the [README](../README.md), then take the [wiki's guided tour](https://github.com/morandeirachema/PAMv2/wiki).
Come back to this page when you need a reference document.

## The map

PAMv2 is two programs in one repository, so its documentation is in four places:

```mermaid
flowchart TB
    you(["You"])
    you --> product["<b>The product</b><br/>README · ROADMAP · CHANGELOG<br/>SECURITY · CONTRIBUTING"]
    you --> wiki["<b>The wiki</b><br/>a guided tour:<br/>start, concepts, architecture"]
    you --> arch["<b>PAMv2's architecture</b><br/>both programs together<br/>ARCHITECTURE.md"]
    you --> server["<b>The server's reference</b><br/>this directory<br/>(pam-server, written as PAMv1)"]
    you --> broker["<b>The agent broker's reference</b><br/>agentbroker/docs/<br/>(pamvmcp, written as PAMvMCP)"]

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
| **Both programs together** | [ARCHITECTURE.md](ARCHITECTURE.md) | How the server and the agent broker fit: shared trust zones, the properties every request keeps, the module and its import rule, data and keys, the merge's target shape, and which document answers what. PAMv2's own, the one document here not written as PAMv1 |
| **The guided tour** | The [wiki](https://github.com/morandeirachema/PAMv2/wiki), written in [`wiki/`](../wiki) | A newcomer: getting started, concepts, architecture, deployment, operations |
| **The server** (`pam-server`) | This directory, starting at [SERVER.md](SERVER.md) | Reference documents for the half people use. Written while it was PAMv1, and still under that name |
| **The agent broker** (`pam-broker`) | [`agentbroker/docs/`](../agentbroker/docs/README.md), starting at [its README](../agentbroker/README.md) | Reference documents for the half AI agents use. Written while it was PAMvMCP, and still under that name |

> **Reading the server's documents.** In this directory, and in the change-log tables at the
> foot of each document, **README**, **ROADMAP** and **CHANGELOG** without a path mean PAMv1's:
> [SERVER.md](SERVER.md), [history/PAMv1-ROADMAP.md](history/PAMv1-ROADMAP.md) and
> [history/PAMv1-CHANGELOG.md](history/PAMv1-CHANGELOG.md). A phase number without a project is a
> PAMv1 phase.

## Pick your path

**For the server (people):**

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [Sysadmin Guide](SYSADMIN-GUIDE.md) → [High-Level Architecture](ARCHITECTURE-HIGH-LEVEL.md) → [Requirements](REQUIREMENTS.md) |
| **Day-to-day operator** (connect, approve, audit) | [User Guide](USER-GUIDE.md) → [Sysadmin Guide (runbook)](SYSADMIN-GUIDE.md#6-day-to-day-operations-the-runbook) |
| **Administrator / deployer** | [Admin Guide](ADMIN-GUIDE.md) → [Requirements](REQUIREMENTS.md) → [Ports & Flows](PORTS-AND-FLOWS.md) → [Backup & Restore](BACKUP-AND-RESTORE.md) → [External-Infra Gaps](EXTERNAL-INFRA-GAPS.md) |
| **Developer / contributor** | [Low-Level Architecture](ARCHITECTURE-LOW-LEVEL.md) → [Code Guide](CODE-GUIDE.md) → [Architecture Diagrams](ARCHITECTURE-DIAGRAMS.md) → [ROADMAP](history/PAMv1-ROADMAP.md) → [Security Gaps](SECURITY-GAPS.md) |
| **Auditor / compliance** | [NIS2 Compliance](NIS2-COMPLIANCE.md) → [Protocols & Crypto](PROTOCOLS-AND-CRYPTO.md) → [Security Gaps](SECURITY-GAPS.md) → [User Guide (auditor)](USER-GUIDE.md) → [Admin Guide (audit)](ADMIN-GUIDE.md#92-audit-trail-database) |
| **OT / industrial operator** | [OT Deployment](OT-DEPLOYMENT.md) → [NIS2 Compliance](NIS2-COMPLIANCE.md) → [Ports & Flows](PORTS-AND-FLOWS.md) → [Admin Guide](ADMIN-GUIDE.md) |

**For the agent broker (AI agents):**

| You are… | Read, in order |
|---|---|
| **New / evaluating** | [Its README](../agentbroker/README.md) → [How it works](../agentbroker/docs/HOW-IT-WORKS.md) |
| **Operator / administrator** | [Manual](../agentbroker/docs/MANUAL.md) |
| **Developer / contributor** | [Low-level architecture](../agentbroker/docs/ARCHITECTURE-LOW-LEVEL.md) → [High-level architecture](../agentbroker/docs/ARCHITECTURE-HIGH-LEVEL.md) |
| **Security reviewer** | [Agent threat model](../agentbroker/docs/AGENT-THREAT-MODEL.md) → [Security gaps](../agentbroker/docs/SECURITY-GAPS.md) |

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
| [SECURITY-AUDIT-2026-08-26.md](SECURITY-AUDIT-2026-08-26.md) · [SECURITY-AUDIT-2026-08-27.md](SECURITY-AUDIT-2026-08-27.md) | Two dated, redacted audit reports (five read-only passes each, every finding re-verified by hand) |
| [AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md) | The server's smaller AI-agent broker: OWASP LLM Top 10 and MITRE ATLAS mapped to controls |
| [NIS2-COMPLIANCE.md](NIS2-COMPLIANCE.md) | Maps features to Directive (EU) 2022/2555 (NIS2) Art. 21 and 23 |
| [OT-DEPLOYMENT.md](OT-DEPLOYMENT.md) | The IEC 62443 / Purdue-model deployment pattern and the OT-specific controls |

### Landscape

| Document | What it is |
|---|---|
| [RELATED-PROJECTS.md](RELATED-PROJECTS.md) | Where the server sits among open-source projects and commercial PAM vendors |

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
| [`deploy/k8s/eso/`](../deploy/k8s/eso/README.md) | The other direction: PAMv1 as the source of a workload's secret, through External Secrets Operator |
| [`deploy/helm/pamv2/`](../deploy/helm/pamv2/README.md) | The Helm chart: install, the values most installs touch, and a checklist |
| [`deploy/terraform/`](../deploy/terraform/README.md) | The two Terraform modules: the server's Kubernetes objects, and an example managed database |
| [`extension/`](../extension/README.md) | The browser extension that fills a login form from the vault |

## Keeping these documents current

> 🟢 **Living documents, updated in the same change as the code.** Nearly every document here
> carries a `Last updated · Reflects Phases 0–N` line and, where it tracks change, a change-log
> table at the foot. Whenever a change touches structure, packages, schema, wire formats, env
> vars, the audit vocabulary, deploy manifests, ports and flows, or user-visible behavior, the
> affected documents are updated in the **same** change, with no separate approval step.

The set covers every file listed under [Every document](#every-document), plus
[SERVER.md](SERVER.md) / [SERVER.es.md](SERVER.es.md) (PAMv1's README, until PAMv2), and the
product's own documents: the root `README.md` / `README.es.md`, `ROADMAP.md`, `CHANGELOG.md` and
the wiki pages under `wiki/`. Two are exempt by nature:
[ARCHITECTURE-DIAGRAMS.md](ARCHITECTURE-DIAGRAMS.md) is generated (`go run ./cmd/archgen`,
CI-enforced, never hand-edited) and [RELATED-PROJECTS.md](RELATED-PROJECTS.md) tracks the outside
world rather than this repository. The two shareable overview artifacts
([English](https://claude.ai/code/artifact/a1b34e5b-cd84-4fc7-8389-ebb1897495f7) ·
[Español](https://claude.ai/code/artifact/b9f19443-5ad1-42d2-955f-e43ca17ac542)) describe PAMv1 as
of its last release, v0.0.82, and are not part of the living set since PAMv2.

## House style (for doc authors)

Keep the set reading as one product:

1. **H1** is `# <Project> — <Title>` (project name first, em-dash separator, one per file). The documents in this directory were written as PAMv1 and keep that name in their H1 until the roadmap merges the two programs; a new document is `# PAMv2 — <Title>`.
2. **Status header**, a blockquote right under the H1: `> Last updated: YYYY-MM-DD · Reflects: Phases 0–N …` (use `Last updated`, ISO dates).
3. **Living-document note** (a blockquote) for any doc that tracks code — either `> **Living document.** Update when <trigger> changes.` or the newer `> 🟢 **Living document** — updated in the same change as the code`. Generated docs say `> **Do not edit by hand.**` instead.
4. **Maturity banner** (`> ⚠️ **Alpha · for learning purposes.** …`; PAMv2 is alpha until its roadmap has merged the two programs, whatever PAMv1 called itself) on any doc a newcomer might land on first — the guides, the compliance and deployment docs, this hub. Reference docs read in context (the architecture pair, CODE-GUIDE, SECURITY-GAPS) do not repeat it. Keep the wording in step with the [README](SERVER.md); the two disagreeing is worse than neither carrying it.
5. **Change-log table** at the foot of any doc that evolves — `| Date | Change |`, newest first, ISO dates. Bump the `Last updated` line to the newest change-log date.
6. **Diagrams are [Mermaid](https://mermaid.js.org/), never ASCII** (repo hard rule); wrap wide diagrams so they scroll, not the page.
7. **Cross-links are relative paths**: bare `FILE.md` for siblings here, `history/PAMv1-ROADMAP.md` for the phases these documents cite, `../ROADMAP.md` / `../README.md` for PAMv2's own, `../deploy/…` for code; deep-link a section with `#anchor`. No absolute GitHub URLs for in-repo files, with one exception: a wiki page (`wiki/*.md`) is served from another address, so it links into the repository by full address and to another page by its bare name. `TestMarkdownLinksResolve` follows all of them.
8. **Fixed vocabulary**: *target* (an onboarded machine/database), *credential* (the vaulted object) vs *secret* (its plaintext), *operator* (a human using the proxy) vs *user* (the RBAC role), *portal* (the web app) vs *console* (its 5250 UI), **PAM token** (a per-user/session token) vs **bootstrap API key** (`PAM_API_KEY`), and **PAMv2** (the project, in prose and in GitHub links; **PAMv1** and **PAMvMCP** are its two predecessors, and the names their own documents still use) vs `pamv2` / `pamv1` / `pamvmcp` (identifiers that must stay lowercase — the Go module path `github.com/morandeirachema/pamv2`, the image `ghcr.io/morandeirachema/pamv1`, Kubernetes and Helm names, the `pamvmcp` binary, file paths). `TestProjectNameCasing` in `internal/releasedocs` enforces the casing of `pamv2` and `pamv1` across every tracked file; when it fails, write the name as prose does, or put the identifier in backticks.
9. **No doc is a dead end** — every reader-facing doc links onward, back to this hub or the [README](SERVER.md), or to the next doc in its path. Reference docs that are always reached *from* somewhere may rely on their inbound links instead.
10. **Update the doc in the same commit as the code it describes** — that is what keeps this set trustworthy.

## Change log

| Date | Change |
|---|---|
| 2026-12-06 | **PAMv2's architecture document.** [ARCHITECTURE.md](ARCHITECTURE.md), the first architecture document about both programs together, joins the map, the "where" table and the architecture table. The per-program documents are unchanged. |
| 2026-12-05 | **Every diagram was looked at as GitHub renders it, and the pages start with their subject.** All 84 Mermaid diagrams were loaded in a browser on github.com and asked whether they rendered: 78 did, and 6 showed an error box (a semicolon inside a sequence diagram's text, four of them since they were written). They are fixed and `TestSequenceDiagramsHaveNoBareSemicolon` holds the rule. Fourteen documents opened with a header that had grown into one paragraph of up to 33,000 characters; each now opens with its subject and keeps that account whole under *History of this document*. |
| 2026-12-05 | **Every README is held to one standard, by a test.** `TestEveryREADMEIsAProductPage` (`internal/releasedocs`): at a glance, a diagram, the status said plainly, a way to check or a checklist; and the sixteen directories people start from each have one. Four were missing and are written (`deploy/`, the Helm chart, the Terraform modules, the agent broker's `deploy/`); the deploy table above lists them. |
| 2026-12-04 | **Hub restructured to be read, not studied.** A map of the four places the documentation lives (Mermaid), the path picker first and now for both programs, every document in a table, the deploy directories folded into "Every document", and the living-documents rules moved under "Keeping these documents current" ahead of the house style. No rule changed and the house-style numbering is the same. |
| 2026-12-04 | **PAMv2, Phase 0.** This hub now covers the repository PAMv1 became: a "Where everything is" section (the product's documents at the root, the wiki, the server's documents here, the agent broker's under `agentbroker/docs/`). PAMv1's README, roadmap and changelog moved to `SERVER.md` / `SERVER.es.md` and `history/`; every link was rewritten and `TestMarkdownLinksResolve` now follows them all. House style: rule 1 (a new document is `# PAMv2 — …`), rule 7 (where the roadmaps are; the wiki's links), rule 8 (the name is PAMv2; `TestProjectNameCasing` gates `pamv2` and `pamv1`). The two overview artifacts describe PAMv1 at v0.0.82 and left the living set. Maturity: PAMv2 is **alpha**, so this hub's banner and rule 4 say Alpha (they said Beta since 2026-07-28); `TestMaturityIsAlpha` holds every banner to it. A note under "Where everything is" says what a bare README, ROADMAP, CHANGELOG or phase number means in these documents. |
| 2026-12-04 | Phase 316 (v0.0.82): every `Reflects:` header, both READMEs' ranges and the banner through 316; the release token above; both READMEs' "what is left" restated and the Spanish tier summary brought through Tier 14; README Tier 14 corrected (the MCP gateway is a standing scope decision, not a row). |
| 2026-12-03 | Phase 315 (Idira, shared secrets) documented: README Tier 14, ADMIN-GUIDE §7, ARCHITECTURE-LOW-LEVEL (§5, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE, BACKUP-AND-RESTORE (`0075`), CONTRIBUTING, CHANGELOG. |
| 2026-12-02 | Phase 314 (Workload Credentials) documented: README Tier 11 row 9 and Tier 13 row 2, ADMIN-GUIDE §4 and §7, ARCHITECTURE-LOW-LEVEL (§4, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE, BACKUP-AND-RESTORE (`0074`), deploy examples, CHANGELOG. |
| 2026-12-02 | Phase 313 (Pathfinder 26.09) documented: README Tier 13 row 3, ADMIN-GUIDE §4 and §7, ARCHITECTURE-LOW-LEVEL (§4, §5, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE, deploy examples, CHANGELOG. |
| 2026-12-02 | Phase 312 (Insights 26.11) documented: README Tier 13 rows 4–5, ADMIN-GUIDE §9.7, ARCHITECTURE-LOW-LEVEL (§5, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE, CHANGELOG. |
| 2026-12-02 | Phase 311 (Tier 13) documented: README Tier 13 and the Tier 11/12 rows it touches, ADMIN-GUIDE §7 and §9.2c, CONTRIBUTING (the watch's indexes), ARCHITECTURE-LOW-LEVEL, ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE, CHANGELOG. |
| 2026-12-02 | Phase 310 (the audit, completed) documented: ARCHITECTURE-LOW-LEVEL (change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §7, CODE-GUIDE, README Tier 11 sources and the note under Tier 12, CHANGELOG. |
| 2026-12-02 | Phase 309 (the audit, continued) documented: ARCHITECTURE-LOW-LEVEL (analytics, env, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4, §7 and §9.7, CODE-GUIDE, README Tier 11 row 2, CHANGELOG. |
| 2026-12-02 | Phase 308 (an audit of Tiers 11 and 12) documented: ARCHITECTURE-LOW-LEVEL (§5, gates, analytics, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §7 and §9.7, CODE-GUIDE, README Tier 11 row 7 and Tier 12 row 1, CHANGELOG. |
| 2026-12-01 | Phase 307 (a risk finding has a status) documented: ARCHITECTURE-LOW-LEVEL (§5, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.7, CODE-GUIDE, README Tier 12 row 4 — the tier's last. |
| 2026-12-01 | Phase 306 (hygiene of the privileged accounts) documented: ARCHITECTURE-LOW-LEVEL (store surface, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.2c, CODE-GUIDE, README Tier 12 row 3. |
| 2026-12-01 | Phase 305 (a risk signal says what it is and what to do) documented: ARCHITECTURE-LOW-LEVEL (§3, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.7, CODE-GUIDE, README Tier 12 row 2. |
| 2026-12-01 | Phase 304 (minting standing access is a risk signal) documented: ARCHITECTURE-LOW-LEVEL (§3, §4, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4 and §9.7, CODE-GUIDE, deploy examples, README Tier 12 row 1. |
| 2026-12-01 | Phase 303 (workload identity for applications) documented: ARCHITECTURE-LOW-LEVEL (§4, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4 and §7, CODE-GUIDE, BACKUP-AND-RESTORE (`0073`), deploy examples, README Tier 11 row 9 — the tier's last. |
| 2026-12-01 | Phase 302 (secret history, with revert) documented: ARCHITECTURE-LOW-LEVEL (§4, §5, change log, store count), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4 and §7, CODE-GUIDE, BACKUP-AND-RESTORE (`0072`), deploy examples, README Tier 11 row 8. |
| 2026-12-01 | Phase 301 (a justification before connecting) documented: ARCHITECTURE-LOW-LEVEL (§4, §5, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4 and §7, USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (`0071`), deploy examples, README Tier 11 row 7. |
| 2026-12-01 | Phase 300 (session ids for API-hosted sessions) documented: ARCHITECTURE-LOW-LEVEL (§5, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.2 and §9.3e, CODE-GUIDE, README Tier 11 row 3. |
| 2026-12-01 | Phase 299 (the standing watch): a weekly workflow reports vendor release notes published since the last research pass; documented in CONTRIBUTING (*Keeping up with the market*) and README Tier 11. No product change, so the guides are untouched beyond their headers. |
| 2026-12-01 | Phase 298 (TOTP credentials) documented: ARCHITECTURE-LOW-LEVEL (§5, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE (*One-time-code secrets*), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE, README Tier 11 (BeyondTrust's release notes read; four rows added, one shipped). |
| 2026-12-01 | Phase 297 (a session id on the trail) documented: ARCHITECTURE-LOW-LEVEL (§5 the session field, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.2 and §9.3e, CODE-GUIDE, README Tier 11 row 3. |
| 2026-12-01 | Phase 296 (the summary of a recording) documented: ARCHITECTURE-LOW-LEVEL (audit vocabulary, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.3e, USER-GUIDE, CODE-GUIDE, README Tier 11 row 3. |
| 2026-12-01 | Phase 295 (recording collections) documented: ARCHITECTURE-LOW-LEVEL (audit vocabulary, change log, store count), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.3d, USER-GUIDE (menus 39–40), CODE-GUIDE, BACKUP-AND-RESTORE (`0070`), README Tier 11 row 4. |
| 2026-12-01 | Phase 294 (one login at a time) documented: ARCHITECTURE-LOW-LEVEL (change log, store count), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §7, SYSADMIN-GUIDE §6.7, USER-GUIDE (menu 38), CODE-GUIDE, BACKUP-AND-RESTORE (`0069`), README Tier 11 row 5. |
| 2026-12-01 | Phase 293 (vault-sweep detection) documented: ARCHITECTURE-LOW-LEVEL (§2.5b, env table, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §4 and §9.7, CODE-GUIDE, README Tier 11 row 2. |
| 2026-12-01 | Phase 292 (rotation pre-validation) documented: ARCHITECTURE-LOW-LEVEL (env table, audit vocabulary, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE (dependent accounts), SYSADMIN-GUIDE §6.5, CODE-GUIDE, RELATED-PROJECTS, README Tier 11 (new: the Idira / 2026 Magic Quadrant Leaders pass). |
| 2026-11-22 | Phase 291 (v0.0.81): every `Reflects:` header, both READMEs' ranges and the banner through 291; the release token above; README gains a TL;DR. |
| 2026-11-22 | Phase 290 (the repository audit) documented: ADMIN-GUIDE (magic links, `PAM_TRUSTED_PROXY_HOPS`, the identity guard, purge), ARCHITECTURE-LOW-LEVEL, ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE; every `Reflects:` header and both READMEs' ranges to 290. |
| 2026-11-21 | Phase 289 (v0.0.80): every `Reflects:` header, both READMEs' ranges and the banner through 289; the release token above. |
| 2026-11-21 | Phase 288 (`crewjam/saml` 0.6.3) documented: PROTOCOLS-AND-CRYPTO (§2.8 and the primitives table, with the RSA-1.5 claim corrected), ADMIN-GUIDE (SAML notes), ARCHITECTURE-LOW-LEVEL; every `Reflects:` header and both READMEs' ranges to 288. |
| 2026-11-16 | Phase 287 (GO-2026-6909, govulncheck's accepted list) documented: CODE-GUIDE CI gates, ARCHITECTURE-LOW-LEVEL, CONTRIBUTING, SECURITY; every `Reflects:` header and both READMEs' ranges to 287. |
| 2026-10-18 | Phase 286 (pgstore helpers) documented: CODE-GUIDE §3.3, ARCHITECTURE-LOW-LEVEL change log; every `Reflects:` header and both READMEs' ranges to 286. |
| 2026-10-18 | Phase 285 (SQL refusal contract) documented: ARCHITECTURE-LOW-LEVEL §5 and change log, ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE §5.4; every `Reflects:` header and both READMEs' ranges to 285. |
| 2026-10-18 | Phase 284 (refactor pass) documented: ARCHITECTURE-LOW-LEVEL (package tree, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE §4.5, §5.2 and §5.5; every `Reflects:` header and both READMEs' ranges to 284. |
| 2026-10-17 | **Name casing, enforced.** House style §8 names its gate: `TestProjectNameCasing` (`internal/releasedocs`) fails on a prose use of lowercase `pamv1` in any tracked file, so the rule no longer depends on the next hand sweep. |
| 2026-10-14 | **Name casing.** House style §8 gains **PAMv1** vs `pamv1`: the project's name in prose and GitHub links, lowercase only where it is an identifier. Applied across the repo's docs in the same change. |
| 2026-10-08 | Phase 283 (recording archives) documented: ARCHITECTURE-LOW-LEVEL (package tree, audit vocabulary, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE §9.3, USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE, README Tier 10 row 12. |
| 2026-10-08 | Phase 282 (v0.0.79): every `Reflects:` header, both READMEs' ranges and the banner through 282; the release token above. |
| 2026-10-08 | Phase 281 (review of 274–280) documented: ARCHITECTURE-LOW-LEVEL (invariant 6 reworded, audit reasons, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE (a "since the review" note in each affected section), USER-GUIDE, CODE-GUIDE. |
| 2026-10-07 | Phase 280 (desktop ICAP) documented: ARCHITECTURE-LOW-LEVEL (package tree, env row, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE (§9.3c + env row), USER-GUIDE, CODE-GUIDE, PORTS-AND-FLOWS (E15), PROTOCOLS-AND-CRYPTO (ICAP), README Tier 10 row 11. |
| 2026-10-07 | Phase 279 (telnet and scenarios) documented: ARCHITECTURE-LOW-LEVEL (package tree, env row, audit vocabulary, invariant 6, tests, change log), ARCHITECTURE-HIGH-LEVEL, ADMIN-GUIDE (telnet and scenarios + env row), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (`0068`), PORTS-AND-FLOWS (E18, telnet 23), PROTOCOLS-AND-CRYPTO (telnet outbound), README Tier 9 and Tier 10 rows. |
| 2026-10-07 | Phase 278 (inventory CSV) documented: ARCHITECTURE-LOW-LEVEL (package tree, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§5.1), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (a CSV export is not a backup), README Tier 10 row 9, ARCHITECTURE-DIAGRAMS (routes 237). |
| 2026-10-07 | Phase 277 (reporting) documented: ARCHITECTURE-LOW-LEVEL (package tree, env row, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§9.2c + env row), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (`0067`), README Tier 10 row 8, ARCHITECTURE-DIAGRAMS (routes 227). |
| 2026-09-22 | Phase 276 (banners) documented: ARCHITECTURE-LOW-LEVEL (package tree, env row, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§9.1a + env row), USER-GUIDE, CODE-GUIDE, README Tier 10 row 7, ARCHITECTURE-DIAGRAMS (routes 225). |
| 2026-09-22 | Phase 275 (restriction rules) documented: ARCHITECTURE-LOW-LEVEL (package tree, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§9.4a), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (mark `0066`), README Tier 10 row 6, ARCHITECTURE-DIAGRAMS (routes 224). |
| 2026-09-22 | Phase 274 (approval depth) documented: ARCHITECTURE-LOW-LEVEL (env rows, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (change log), ADMIN-GUIDE (§9 subsection + env rows), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (mark `0065`), README Tier 10 row 5, ARCHITECTURE-DIAGRAMS (routes 221). |
| 2026-09-22 | Phase 273 (v0.0.78): every `Reflects:` header, both READMEs' ranges and the banner through 273; the release token above. |
| 2026-09-22 | Phase 272 (host-key pins) documented: ARCHITECTURE-LOW-LEVEL (§2.5 dial bullet, env rows, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§6 subsection + env rows), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (mark `0064`), SECURITY-GAPS row 4, README Tier 10 row 4, ARCHITECTURE-DIAGRAMS (routes 220). |
| 2026-09-22 | Phase 271 (probe metadata) documented: ARCHITECTURE-LOW-LEVEL (§2.5 probe bullet, audit vocabulary, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§6 rule actions + the metadata artifact), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (mark `0063`), README Tier 10 row 3 closed. |
| 2026-09-22 | Phase 270 (sub-protocol rights) documented: ARCHITECTURE-LOW-LEVEL (§2.2 bullet, env rows, audit action, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§6 subsection + env rows), USER-GUIDE, CODE-GUIDE, BACKUP-AND-RESTORE (mark `0062`), README Tier 10 row 2 closed, ARCHITECTURE-DIAGRAMS regenerated. |
| 2026-09-22 | Phase 269 (RADIUS) documented: ARCHITECTURE-LOW-LEVEL (package tree, §2.3 bullet, env rows, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§6 subsection), USER-GUIDE (§3), CODE-GUIDE (package map), PORTS-AND-FLOWS (E17), EXTERNAL-INFRA-GAPS (§1 row), README (Tier 8 row closed, **Tier 10** table opened). |
| 2026-09-22 | Phase 268 (v0.0.77): every `Reflects:` header, both READMEs' ranges and the banner through 268; the release token above; the version numbering moves to **0.0.x** (see CHANGELOG). |
| 2026-09-22 | **Phase 267 — documentation currency pass.** Every `Reflects:` header now names the newest phase AND carries the date it was actually swept (the two halves contradicted each other on thirteen docs); this header's release token (`v0.69.0`, nine releases stale) restated; SECURITY.md's *Supported versions* rewritten (it still said no release existed); BACKUP-AND-RESTORE's migration high-water mark `0051` → `0061` with 0052–0061 attributed; CHANGELOG `[0.76.0]`'s upgrade guidance names every fix; ROADMAP's Phase 265 intro records the `SetApprovalState` signature change. **Enforced from now on** by `internal/releasedocs` `TestDocHeadersAgree`: every header, both READMEs' ranges and this file's release token must agree with the ROADMAP banner and CHANGELOG — the sweep is no longer a hand ritual. |
| 2026-09-22 | Phase 266 (Windows session probes) documented: ARCHITECTURE-LOW-LEVEL (package tree, §2.5 probe bullet, env row, audit family, tests, change log), ARCHITECTURE-HIGH-LEVEL (table row, change log), ADMIN-GUIDE (§6 setup subsection), PORTS-AND-FLOWS (I8 carries the probe), CODE-GUIDE (package map, §5.3 bullet, change log), USER-GUIDE (menus 32–34, RDP note, change log), EXTERNAL-INFRA-GAPS (§3 row: the Windows platform layer is unverified here), both READMEs' coverage tables, ARCHITECTURE-DIAGRAMS (routes 218). |
| 2026-09-17 | Phase 264 (the review of 250–262) documented: ARCHITECTURE-LOW-LEVEL (credential-scope paragraph, migration mark `0060`, change log), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE (§3.3 mark, change log), ADMIN-GUIDE (credential-level grants paragraph, change log), USER-GUIDE change log. |
| 2026-09-17 | Phase 262 (image digests) documented: ARCHITECTURE-LOW-LEVEL (package tree, change log), ADMIN-GUIDE (Helm digest pinning), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE change logs; README status paragraph and Helm example; CHANGELOG digest records. |
| 2026-09-17 | Phase 260 (desktop share) documented: ARCHITECTURE-LOW-LEVEL (the sharing bullet, the share audit reasons, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and USER-GUIDE change logs, ADMIN-GUIDE (§9.4c desktop subsection), README Tier 9 row, ARCHITECTURE-DIAGRAMS (routes 211). |
| 2026-09-17 | Phase 258 (RDP/VNC watch + replay) documented: ARCHITECTURE-LOW-LEVEL (the bullet in the session section, three env-var rows, the audit actions, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and USER-GUIDE change logs, ADMIN-GUIDE (new §9.3c), README Tier 9 row, ARCHITECTURE-DIAGRAMS (routes 209). |
| 2026-09-17 | Phase 256 (tiered approval) documented: ARCHITECTURE-LOW-LEVEL (the tier bullet in the authorization section, migration mark `0059`, the new refusal reason, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE (§3.3 mark) and USER-GUIDE change logs, ADMIN-GUIDE (new §9 subsection), README Tier 8 row. |
| 2026-09-16 | Phase 254 (in-portal SSH terminal) documented: ARCHITECTURE-LOW-LEVEL (the terminal bullet in the session section, the five audit actions and the proxy/middleware reasons, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and USER-GUIDE change logs, ADMIN-GUIDE (new §9 subsection), README Tier 8 row and the brokering sentence in both READMEs, NOTICE (xterm.js 5.5.0). |
| 2026-09-16 | Phase 252 (credential-level grants) documented: ARCHITECTURE-LOW-LEVEL (table list gains `target_grants.credential_id`, migration mark `0058`, the credential-level-grants bullet in the authorization section, the `grant.create` detail and `reason:credential-scope` in the audit vocabulary, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE (§3.3 mark) and USER-GUIDE change logs, ADMIN-GUIDE (new §7 subsection), README Tier 8 row. |
| 2026-09-16 | Phase 250 (target labels and label rules) documented: ARCHITECTURE-LOW-LEVEL (table list gains `label_rules` + `targets.labels`, migration mark `0057`, the label-rules bullet in the authorization section, audit vocabulary `labelrule.create` / `labelrule.delete` and the `labels:` detail, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE (§3.3 mark) and USER-GUIDE change logs, ADMIN-GUIDE (new §7 subsection), README Tier 8 row. |
| 2026-09-16 | Phase 248 (the review of 240–247) documented: ARCHITECTURE-LOW-LEVEL (the safe-permission bullet gains the delegation ceiling and membership liveness, the `PAM_SESSION_IDLE_MIN` row says what counts as input on a graphical session, change log), ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and ADMIN-GUIDE change logs, and both READMEs' *What works today* phase range, which had said 0–151 since Phase 151 while listing capabilities through 246 — the one phase-range string no release checklist named. |
| 2026-09-15 | Phase 246 (safe permission sets) documented: ARCHITECTURE-LOW-LEVEL (migration mark `0056`, the `safe_members` column, the safe-permission bullet, audit vocabulary `permissions:` on `safe.member.add` and `access.decision_denied reason:not-an-approver`, invariant 2b, change log), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE change logs, ADMIN-GUIDE (new §7 subsection), USER-GUIDE (§6 scoped approvers), README Tier 8 row and the safes bullet in both READMEs. |
| 2026-09-15 | Phase 244 (per-session MFA) documented: ARCHITECTURE-LOW-LEVEL (env row, migration mark `0055`, the `targets` / `safes` / `sessions` columns, the per-session MFA bullet, audit vocabulary `session.mfa_ticket` / `session.mfa_verified` / `session.mfa_failed` and the four `reason:` values, invariant 4b, change log), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE change logs, ADMIN-GUIDE (env row + new §7 subsection), USER-GUIDE (new §5 subsection), README Tier 8 row, the new Tier 9 (WALLIX) table, and the MFA bullet in both READMEs. |
| 2026-09-03 | Phase 242 (identity lock and token expiry) documented: ARCHITECTURE-LOW-LEVEL (env row, migration mark `0054`, the `users` columns, audit vocabulary `user.lock`/`user.unlock`/`user.token_rotate` and the new `reason:` values, change log), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE change logs, ADMIN-GUIDE (env row + new §7 subsection), README Tier 8 rows and the RBAC bullet in both READMEs. |
| 2026-09-03 | Phase 240 (session lifetime, grant expiry and time frames) documented: ARCHITECTURE-LOW-LEVEL (two env rows, migration mark `0053`, the `target_grants`/`safe_members` columns, audit vocabulary `grant.expired`/`safe.member.expired` and the four `session.killed` reasons, change log), ARCHITECTURE-HIGH-LEVEL and CODE-GUIDE change logs (new leaf `internal/timeframe`), ADMIN-GUIDE (env rows + new §7 subsection with the frame grammar), README Tier 8 table and the safes bullet in both READMEs. |
| 2026-09-03 | Phase 238 (the review of 236/237) documented: ARCHITECTURE-LOW-LEVEL, ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and ADMIN-GUIDE change logs (the ack is now complete on the wire, Slack decisions are audited as the linked user, a `PUT /api/users` conflict no longer half-applies); v0.65.0's digest — owed by Phase 237 and never recorded — written into ROADMAP, README and CHANGELOG. No table, vocabulary or env change. |
| 2026-09-02 | Phase 236 (the review of 232–235) documented: ARCHITECTURE-LOW-LEVEL's table list (`users.slack_user_id`), migration mark (`0052`), user-administration bullet, audit vocabulary (`access.slack_decision`) and change log; ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE (§3.3 migration mark) and ADMIN-GUIDE (the Slack section's new *link each approver* step) change logs. |
| 2026-08-27 | Phase 226 (the MCP revision negotiated, not pinned) documented: ARCHITECTURE-LOW-LEVEL's change log, CODE-GUIDE's MCP bullet and change log, ADMIN-GUIDE's broker section (revisions, batches, the header, the transport that stays HTTP+SSE), both READMEs' MCP line. |
| 2026-08-27 | Phase 224 (the trust bundle follows the file) documented: ARCHITECTURE-LOW-LEVEL's `PAM_BROKER_TRUST_DOMAIN_JWKS` row and change log, ADMIN-GUIDE's SPIFFE paragraph, EXTERNAL-INFRA-GAPS's SVID row, AGENT-THREAT-MODEL's evidence table, CODE-GUIDE's change log. |
| 2026-08-27 | Phase 222 (a resume token bound to its collector — the 2026-08-26 audit's F-7, its last finding) documented: ARCHITECTURE-LOW-LEVEL's table list, migration mark (`0051`) and change log; CODE-GUIDE §3.3's atomic-spend statement and §3.5's park/mint sentence; AGENT-THREAT-MODEL's `jti:` paragraph and evidence table; ADMIN-GUIDE's approval walkthrough; PROTOCOLS-AND-CRYPTO's credential table; BACKUP-AND-RESTORE, REQUIREMENTS and SYSADMIN-GUIDE headers; the audit report's F-7 row and §3 (every finding of that audit now closed) and SECURITY-GAPS's register. |
| 2026-08-27 | Phase 221 (documentation resync after 217–220): two stale "latest migration" marks corrected (`0025` → `0050` in ARCHITECTURE-LOW-LEVEL §2.2, `0018` → `0050` in CODE-GUIDE §3.3), CODE-GUIDE's atomic-operation and advisory-lock bullets taught the reservation, the 2026-08-26 audit report's M-3/M-6 rows marked closed, change-log rows for 217/219 added to ADMIN-GUIDE, ARCHITECTURE-HIGH-LEVEL, CODE-GUIDE and BACKUP-AND-RESTORE (whose high-water narrative now reaches `0050`), REQUIREMENTS and SYSADMIN-GUIDE headers state that 217–220 add no requirement and no worker, and SECURITY-GAPS's register records the two closures with F-7 as the one finding still open. |
| 2026-08-27 | Phase 219 (the budget becomes a compare-and-spend — the 2026-08-26 audit's M-3, reservation half) documented: ARCHITECTURE-LOW-LEVEL's table list gains `agent_call_reservations` (`0050`) and its change log the design; AGENT-THREAT-MODEL's budget section states that the trail count is now the reported number and the reservation the enforced one, why the two never disagree in the permissive direction, and that a parked call holds its slot — with the burst test in its evidence table; ADMIN-GUIDE's `PAM_BROKER_BUDGET_PER_DAY` and `PAM_BROKER_MAX_CALLS_PER_TOKEN` rows say the limit holds under a burst. |
| 2026-08-27 | Phase 217 (the twenty store methods the contract suite never called — the 2026-08-26 audit's M-6) documented: ARCHITECTURE-LOW-LEVEL's test-strategy bullet now states that `storetest` covers every `Store` method and that its assertions are written from the interface's doc comments, and its change log records the four backend divergences that writing them exposed. The `store.Store` interface comments gain the constraints the suite now pins (`CreateApprovalInvite`'s sentinels, the invite listings' tie-break, a denial's empty token). |
| 2026-08-27 | **Phase 215 — the 2026-08-27 audit.** New [SECURITY-AUDIT-2026-08-27.md](SECURITY-AUDIT-2026-08-27.md) (six findings, all fixed) and the 2026-08-26 report moved under `docs/` (the repo root keeps its fixed file set), both indexed above and linked from `SECURITY.md`. Three claims corrected where they were false: ADMIN-GUIDE's allowlist "enforced everywhere that principal authenticates" (it was not, for sessions) and "deactivation actually cuts access" (not the sessions the user already held), and ARCHITECTURE-LOW-LEVEL's "`join_id` and guest key are the same string" (they are not any more, and must not be). §5 gains `session.revoke_failed`; PROTOCOLS §2.5's guest-key row says hashed, as it has been since Phase 212 |
| 2026-08-26 | **Release v0.58.1** (Phase 214 — v0.58.0's pipeline failed *after* the image push because the repository's new mixed-case name reached an OCI reference, so that tag stays as an unsigned-image-only release the CHANGELOG says not to deploy, and v0.58.1 is the same source plus the pipeline fix): every `Reflects:` header states 0–214, both READMEs restated, `NIS2-COMPLIANCE.md`'s evidence row and every `deploy/` pin at 0.58.0. The pre-release currency check found that **Phase 212 had bumped every header without documenting itself** — the mirror image of the drift Phase 208 found: there, headers stalled behind the code; here they moved while the content did not. `PAM_DOUBLELOCK_MIN_LENGTH` was in no document; migration `0049` was attributed to Phase 197 in BACKUP-AND-RESTORE and absent from REQUIREMENTS; DoubleLock's new iteration count and minimum length were in neither the ADMIN-GUIDE nor PROTOCOLS-AND-CRYPTO §2.5 — which had never carried the DoubleLock row its own Phase 135 change-log entry says it did; and neither architecture doc nor CODE-GUIDE had a change-log row for 212 or 213. All closed here, and Phase 213's rename recorded across the set |
| 2026-08-26 | Phase 209 (a ceiling on one token) documented: ARCHITECTURE-LOW-LEVEL §4 gains `PAM_BROKER_MAX_CALLS_PER_TOKEN` and §5 gains `agent.token_budget_exhausted`/`_check_failed`; AGENT-THREAT-MODEL gains the control row; ADMIN-GUIDE gains the knob with the two identity kinds it does not cover. The roadmap's own wording for this item was **wrong and is corrected in place**: it described a ceiling keyed on `session:`, which the party being limited chooses for itself |
| 2026-08-26 | Phase 208 (doc-currency audit against v0.56.0). Eight documents had **stalled at `Phases 0–205`** — 206 and 207 each bumped only the headers that were already current, so a sweep keyed on "0–206" could not see a document that never reached 206; all eighteen now state 0–208 **with what the new phases do or do not change for each**. Both READMEs claimed the wrong roadmap range and still defined beta as "every phase through 52g has shipped", true when beta was declared and wrong for 150 phases since. And §5 was missing three refusal actions, two of which **appear as a literal nowhere in the source**: `gateCredentialAccess` audits its argument plus `_denied`, so the emitted name is assembled at runtime and every literal-grep audit was blind to it. `api.TestGateDenialNamesAreDocumented` now reconstructs the names the way the helper does and requires each inside §5, not merely somewhere in the file |
| 2026-08-26 | Release-currency check alongside v0.56.0 found a **four-release drift**: `NIS2-COMPLIANCE.md`'s Art. 21(2)(e) evidence row still named v0.51.0 as the current release, stale since v0.52.0 — in a row whose entire purpose is to be what an auditor reads. It is named in the release checklist by name and was missed anyway, which is the same lesson the `deploy/` pin sweep already encodes: a list of places is only as good as its last update, so the durable check is a grep that enumerates every version string rather than a checklist that remembers them |
| 2026-08-25 | Documentation currency audit alongside v0.55.0. Verified rather than assumed, in both directions: **zero** documented env vars the code never reads (the Phase 182 defect class), **zero** server env vars absent from every operator-facing doc, and **zero** audit actions the code emits that §5 omits. One real defect found and fixed — BACKUP-AND-RESTORE, SYSADMIN-GUIDE and REQUIREMENTS all stated the migration high-water as `0047` while carrying `Reflects:` headers claiming currency through 205, when Phase 197 moved it to `0048`. A header asserting currency over a body that stopped being true is the same shape as the stale release digest Phase 190 closed |
| 2026-08-26 | Phase 206 (proof of possession) documented across the set: PROTOCOLS-AND-CRYPTO §2.8 gains a **fifth** JWT verification path and corrects the sentence that said a minted delegated token is a bearer token — it need not be any more; ARCHITECTURE-LOW-LEVEL adds `PAM_BROKER_REQUIRE_POP` and `PAM_BROKER_PUBLIC_URL` to §4 and `agent.pop_denied` to the §5 vocabulary; AGENT-THREAT-MODEL gains the control row and states its limit (the delegator names the key, so this bounds token THEFT, not workload attestation); ADMIN-GUIDE §on agent identity gains a how-to with the exchange call, the three behaviours to know before enabling, and the reason codes |
| 2026-08-25 | Phase 195 (fail-closed route map): SECURITY-GAPS records that the generated API-surface table had labelled sixteen authenticated routes `public` — the whole AI-agent tool-call surface and the whole SCIM surface among them — because `archgen`'s classifier defaulted to "public" for schemes added after it was written; ARCHITECTURE-LOW-LEVEL and CODE-GUIDE record the fail-closed classifier that replaces it |
| 2026-08-25 | Phase 193 (the flags that were wrong) documented across the set: ADMIN-GUIDE §9.9's reason table gains `budget_zero` and `quarantine_unknown` and marks `not_enrolled` as conditional on `PAM_BROKER_REQUIRE_ENROLLED_SVID`, both architecture docs and CODE-GUIDE record `ReachGrantSnapshot` and why ordering two grant reads cannot be made correct, and SECURITY-GAPS carries the finding that a review flag pointing the wrong way is a control failure of its own kind. Phase 192 (Go 1.27 toolchain parity) is in the same sweep |
| 2026-08-25 | Phase 191 (the subject's own state) documented across the set: ADMIN-GUIDE §9.9 gains the `blocked` reason table and the note that the total deliberately does not change when it is non-empty, both architecture docs and CODE-GUIDE record the capability half `CanConnectTarget` cannot give and the fail-closed read reorder, USER-GUIDE describes the new red line on menu 31, and every `Reflects:` header moved to 0–191. Phase 190 (v0.52.0) is in the same sweep: its own entry records that the README's Status block had quoted v0.42.0's image digest for nine releases, and that the digest-recording pass now covers the README as well as ROADMAP.md |
| 2026-08-23 | Phase 189 (subject-indexed reachability) documented across the set: a new ADMIN-GUIDE §9.9 (the route, the five `via` reasons, why an unenrolled agent is answered and a directory identity is not, and the standing-vs-effective distinction), console menu 31 in USER-GUIDE's menu table, `access.reach_query` in the audit vocabulary, the new store reads and `auth.ReachableTargets` in both architecture docs, and BACKUP-AND-RESTORE's migration high-water mark moved to `0047` — an index-only migration, so a restore has nothing extra to carry |
| 2026-08-21 | **Phase 184 — documentation sync across the set.** Every doc's `Reflects:` header was current while five bodies still said "161–173": PORTS-AND-FLOWS, OT-DEPLOYMENT, RDP/VNC-TESTING, REQUIREMENTS and SYSADMIN-GUIDE now read through 183, with the knob count corrected from three to five and the migration count from two to three. Both READMEs said the roadmap runs 0–178. SECURITY-GAPS gained the **2026-08-19/21 self-sweeps** (findings CN–CP, one of them a defect a single phase old) and says what that implies about per-phase review; NIS2's control-mapping note absorbed 179–183; CODE-GUIDE gained the agent-admission order and what a verified `Identity` now carries. |
| 2026-08-21 | Phase 182 (inert knobs): the three broker refusals that could never fire now fail startup, and all three reached `deploy/docker/.env.example` and `deploy/k8s/configmap.example.yaml`, which had never mentioned them. |
| 2026-08-21 | Phase 183 (the approver's view): ADMIN-GUIDE's approval section gains the HOPS column and what it means, the threat model gains both controls and their test, and the low-level doc records why the new audit field is `svid_jti` and not `jti`. |
| 2026-08-21 | Phase 181 (`may_act` issued): the delegation section of ADMIN-GUIDE gains the extension parameter and its narrowing rules, PROTOCOLS-AND-CRYPTO's honest note that the claim was enforced but never issued is replaced by what now happens, and the threat model gains the control and its round-trip test. |
| 2026-08-21 | Phase 180 (posture on the agent path): a new env var in both configuration tables, `agent.posture_denied` in the audit vocabulary, the webhook's additive `kind` field in the admin guide, and the honest limit — a webhook attests a NAME, not the process — stated in the posture package doc, ADMIN-GUIDE and EXTERNAL-INFRA-GAPS alike. |
| 2026-08-19 | Phase 175 (recertifying non-human identities): the campaign section of ADMIN-GUIDE gains what a review now covers and what revoking an agent actually does, the threat model gains the two controls and their tests, and USER-GUIDE tells a reviewer why agent rows appear in their queue. |
| 2026-08-18 | Phase 174 (SVID enrollment and inventory) documented across the set: a new env var in both configuration tables, the audit vocabulary's three new actions, the migration high-water mark at `0046`, and the threat model's "still open" note on SVID inventory closed rather than left standing. |
| 2026-08-18 | Documentation currency pass over the AI-agent-broker batch (159–173). `ARCHITECTURE-HIGH-LEVEL.md`'s change log had stopped at Phase 157 and gained the nine missing rows; `SECURITY-GAPS.md` gained the **2026-08-17/18 research** section (five findings, all closed by 169–173, with the two live authorization defects called out as the shape Phase 159 had already found once); `PROTOCOLS-AND-CRYPTO.md` records that the verified `act` chain is now load-bearing for containment, plus the two honest edges (`may_act` enforced but never issued, no proof-of-possession); `PORTS-AND-FLOWS.md`'s "adds no flow" note extends to 173; `USER-GUIDE.md` gains the approver-visible DECIDE BY deadline. Every `Reflects:` header is at 0–173 / v0.48.0 |
| 2026-08-09 | Phase 95 — documentation currency pass across the whole set: every `Reflects:` header brought to 0–94 / v0.18.1 (they ranged from 0–70 to 0–93; this entry point still said v0.13.0), the READMEs' phase story extended past 61 (both languages), PORTS-AND-FLOWS gained the omitted ITSM egress (E14), EXTERNAL-INFRA-GAPS' ITSM row caught up with the Phase 84 connectors, and the CODE-GUIDE package map gained its ten missing packages |
| 2026-07-28 | Maturity banner corrected to **Beta** (it still said Alpha while the README said Beta — the entry point contradicting the doc that links to it). Added this file's own status header and change log, which house rules 2 and 5 require of every other doc. Rules 3, 4 and 9 rewritten to describe what the doc set actually does rather than a state it never reached. Linked the three deploy READMEs, which nothing in the repo referenced. Noted CODE-GUIDE §0.1 for readers who do not write Go |
