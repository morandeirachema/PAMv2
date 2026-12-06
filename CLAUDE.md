# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

PAMv2 is an open-source Privileged Access Management (PAM) system in Go, **for people and for AI agents**. It is the merge, begun on 2026-12-04, of two projects by the same maintainer, and both git histories are in this repository:

- **The server** — `pam-server`, the code that was **PAMv1**: a vault, a session gateway (SSH, PostgreSQL, SQL Server, WinRM, RDP/VNC, Kubernetes operations), rotation, approvals, a 5250 console. It is the trunk: `cmd/`, `internal/`, `deploy/`, `docs/` at the repository root.
- **The agent broker** — `pam-broker` (until PAMv2's Phase 1 the binary was `pamvmcp`), the code that was **PAMvMCP**: an MCP server that brokers every privileged tool call an AI agent makes. Its whole tree is under `agentbroker/`, which has **its own `CLAUDE.md`: read it before working there**.

They are **one Go module** (`github.com/morandeirachema/pamv2`, one `go.mod` at the root) and **one CI**, and still **two programs** with separate vault formats, schemas, consoles and settings. `ROADMAP.md` is the source of truth for the merge: PAMv2's own phases, numbered from 0, each **fully functional end to end** (it runs, passes tests, and deploys as IaC). It is a hard project constraint, not a wishlist. Phases 0 (one repository) and 1 (one name; release v0.1.0, both programs from one tag) are shipped; Phases 2–7 remove the duplication. The repo is educational ("for learning purposes"), alpha, not production-hardened.

**Rules of the merge** (`ROADMAP.md`): both programs work after every phase; of two copies the stronger wins and the weaker is deleted, not flagged off (vault, sign-in, roles and sessions come from the server; policy, MCP, approvals for agents and the audit chain from the agent broker); shared code lives in the root `internal/` and `agentbroker/internal/` only shrinks (Go's `internal` rule enforces the direction: the broker may import the root's packages, never the reverse); a data-format change ships with its migration and a test that reads the old format.

The predecessors' records are kept as written, for reference, under `docs/history/`, and are **not** edited: `PAMv1-ROADMAP.md` + `PAMv1-CHANGELOG.md` (PAMv1's 316 phases) with its two dated security audits, and `PAMvMCP-ROADMAP.md` + `PAMvMCP-CHANGELOG.md` (PAMvMCP's 69). The living documents describe the code as it is: a predecessor's phase is written as "PAMv1 Phase N" or "PAMvMCP Phase N", and a bare phase number in a document is PAMv2's. In code comments a bare phase number is still the predecessor's (PAMv1's at the root, PAMvMCP's under `agentbroker/`).

Stack is fixed by project decision: **Go + PostgreSQL** (no SQLite). Both management consoles are deliberately austere **AS/400 / IBM 5250 green-terminal** UIs — do not "modernize" them.

## Commands

The `go` toolchain must be on `PATH` (this environment installs it under `~/.local/go/bin`; export it if `go` is not found). There is no Makefile — use raw Go tooling.

```bash
go build ./...                                   # build everything: both programs
go test ./...                                    # all tests: 64 packages of the server, 39 of the agent broker
go test -race ./...                              # what CI runs (the server's in `test`, ./agentbroker/... in `broker-test`)
go test ./internal/proxy -run TestJITInjection -v   # a single test
gofmt -l .                                       # must print nothing (CI fails otherwise)
go vet ./...
staticcheck ./...                                # CI gate (go install honnef.co/go/tools/cmd/staticcheck@latest)
govulncheck ./...                                # CI gate (go install golang.org/x/vuln/cmd/govulncheck@latest)
gosec -confidence high -exclude=G104,G115,G306 -exclude-dir=agentbroker ./...   # CI gate, the server's; deliberate findings carry `#nosec Gxxx -- reason` (G304 file reads + G101 are enforced, annotated per-site)
gosec -confidence high -exclude=G104,G115 ./agentbroker/...     # CI gate, the agent broker's (CI pins gosec v2.30.0 for it)
go run ./cmd/archgen                             # regenerates docs/ARCHITECTURE-DIAGRAMS.md; CI diffs it — run after route/store/schema changes
go mod tidy                                      # after changing imports
```

Run locally with no database (in-memory demo store):

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=demo-key
export PAM_DATABASE_URL=memory
./pam-server      # portal+API on :8080, SSH proxy on :2222
```

`pam-server` utility flags (each does one job and exits): `-genkey` prints a new `PAM_MASTER_KEY`; `-hashkey` reads an emergency key on stdin and prints its SHA-256 for `PAM_BREAK_GLASS_KEY_HASH`; `-split-key` reads an emergency key on stdin and prints N Shamir shares; `-rotate-kek` re-encrypts every vaulted secret under a new KEK (any provider via `PAM_KEK_*`/`PAM_NEW_KEK_*`, so it is also the migration path) — run it offline; `-healthcheck` probes the local `/healthz` and exits 0 if healthy, which is what the container HEALTHCHECK uses.

Full stack (hardened Postgres + server): from `deploy/docker/`, `cp .env.example .env` (fill the keys), then `docker compose up --build`. The Docker/compose files live in `deploy/docker/` (`Dockerfile`, `Dockerfile.pkcs11`, `docker-compose.yml`, `.env.example`, plus `docker-compose.rdp-demo.yml` + `rdp-target/` — a throwaway xrdp desktop to demo the in-portal RDP viewer end to end); other deploy manifests live in `deploy/k8s/`, `deploy/helm/` and `deploy/terraform/` (all infra is IaC — do not hand-apply). `deploy/ova/` builds a **virtual appliance** (`build.sh`: an unattended Debian 13 install under QEMU, provisioned from `provision/`, packaged as an importable `.ova`) — it needs no root, VirtualBox or Packer, and bakes in **no secrets**: the vault key, admin key, DB password and SSH host keys are generated on first boot. The SOPS config is `deploy/.sops.yaml` (pass `--config deploy/.sops.yaml` when encrypting; decryption needs no config). The repo root keeps only `go.mod`/`go.sum`, the product's `README.md` + `README.es.md`, `ROADMAP.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `NOTICE`, `CLAUDE.md` and the two position-sensitive dotfiles `.dockerignore` and `.gitignore` (both Docker images build with the root as context, so `.dockerignore` covers both trees); the directories `cmd/`, `internal/`, `deploy/`, `docs/`, `extension/` (the server), `agentbroker/` (the agent broker) and `wiki/` (the GitHub wiki's sources, published by `.github/workflows/wiki.yml`); community/CI plumbing (CODEOWNERS, issue/PR templates, `dependabot.yml`, workflows) lives under `.github/`. What was PAMv1's README is `docs/SERVER.md` (+ `docs/SERVER.es.md`).

A separate weekly workflow, `.github/workflows/vendor-watch.yml`, is not a gate: it checks whether the vendors `docs/SERVER.md` compares the server against have published new release notes and opens an issue (see CONTRIBUTING, *Keeping up with the market*).

CI (`.github/workflows/ci.yml`) is one workflow with twelve jobs. Module-wide in `test`: `gofmt -l`, `go vet`, `staticcheck`, `govulncheck`, `gosec` (run once per tree, so each keeps the gate it had: the agent broker's pinned to v2.30.0 and without the G306 exclusion), `go build`, the `archgen` diagram drift check, and `go test -race` over the **server's** packages — plus the server's parallel jobs: the live-Postgres store suite (which also runs `cmd/pam-server`'s Postgres-gated tests), SoftHSM PKCS#11, a Docker image build, Helm lint + kubeconform manifest validation, Terraform `fmt`/`validate` of both modules, and SOPS round-trip verification — plus the agent broker's five: `broker-test`, `broker-pgstore`, `broker-mssql`, `broker-image` (built with the repository root as context: `docker build -f agentbroker/deploy/docker/Dockerfile .`) and `broker-manifests`. `.github/workflows/release.yml` (Phase 1) publishes **both** programs from one `v*` tag: the images `ghcr.io/morandeirachema/pamv2` (server) and `ghcr.io/morandeirachema/pamv2-broker` (agent broker), each SBOM-scanned, cosign-signed (keyless) and attested, and one GitHub release (a pre-release while PAMv2 is alpha) with `pam-server`/`pam-broker`/`pam-agent` binaries, the SBOMs and `SHA256SUMS`. Its `test` job first refuses a tag whose version the chart, the raw manifests of both programs, Terraform and Flux do not already pin, so **bump every pin in the release commit before tagging**; the manual rehearsal (`workflow_dispatch`) builds everything and publishes nothing. Pushing a tag is the maintainer's call. The predecessors' tags are carried as `pamv1/…` and `pamvmcp/…` precisely so that none of them matches. `deploy/UPGRADING.md` says what a deployment made under the old names renames.

## Architecture of the server

This section and the access model below describe `pam-server`. The agent broker's map is `agentbroker/CLAUDE.md` and `agentbroker/docs/ARCHITECTURE-LOW-LEVEL.md`.

Single binary `cmd/pam-server` wires everything (a second, tiny deployable `cmd/pam-agent` — the outbound-only endpoint agent, Phase 153 — runs *on* unreachable targets and only dials in to the SSH proxy; `cmd/archgen` is a doc generator); packages under `internal/`:

- **`vault`** — at-rest secret crypto. `Encrypt(ctx, plaintext, aad)` → `"v2:"+base64(...)` envelope: a per-secret AES-256-GCM data key (random nonce per call) wrapped by a pluggable KEK (`local`/Vault-Transit/AWS-KMS/PKCS#11). The `"v2:"` prefix is a **versioned token format** for key rotation — preserve it.
- **`store`** — `Store` interface + domain types (`Target`, `Credential`, `AuditEvent`, …). Two implementations: `memstore` (tests/demo) and `pgstore` (Postgres via pgx, with embedded versioned migrations in `pgstore/migrations/` applied on startup). Sentinel errors `ErrNotFound`/`ErrConflict` map to HTTP/SSH errors upstream.
- **`api`** — REST (`http.ServeMux` method patterns) + the `auth` middleware, which accepts the `X-API-Key` **or** the break-glass key and sets an actor for audit.
- **`proxy`** — the session gateway and the heart of the system (Phase 2). Operator runs `ssh -p 2222 <creduser>@<target>@pam-host` with the PAM API key as the SSH password. The proxy authenticates, resolves the target's credential, **decrypts the secret just-in-time**, dials the real target injecting that secret, records the session (asciicast v2, SHA-256 into audit), and brokers I/O. The operator never sees the credential. The same package also brokers **PostgreSQL** (`dbproxy.go`, `:5433`, JIT injection + per-statement query audit, Phase 15), enforces **live monitoring** (Phase 16), and — when `PAM_ENDPOINT_AGENTS_ENABLED` — accepts **outbound-only endpoint agents** (`endpointagent.go`, Phase 153: an `endpoint-agent:<name>` login holding an RFC 4254 reverse tunnel that becomes a bound target's "dial"; the agent library is `internal/endpointagent`).
- **`cmdguard`** — the command denylist (`PAM_COMMAND_DENY_FILE`), compiled once in `main` and shared by both proxies *and* the API server, so the same policy covers every path where a discrete command is visible: SSH `exec`, the WinRM command loop, PostgreSQL statements, `POST /api/targets/{id}/winrm`, and the broker's `ssh_exec`/`winrm_exec` tools (Phases 16, 38). It is not a containment boundary — an interactive PTY is never parsed.
- **`web`** — the 5250-style portal, a single `//go:embed`ed `static/index.html` calling the REST API.
- **`config`** — all runtime config comes from `PAM_*` env vars (table in `docs/ARCHITECTURE-LOW-LEVEL.md`).
- **Later subsystems** (full map in the low-level doc): `broker`/`policy`/`agentid`/`auditchain`/`mcp` are the server's own, smaller, opt-in **AI-agent access broker** (not `agentbroker/`, which has packages of the same names; the roadmap replaces these with those) (Phase 13 — policy over tool + args, JIT server-side execution, keyed-HMAC verifiable audit, MCP transport, SPIFFE SVID); `conjur` optionally **sources bootstrap secrets** from CyberArk Conjur at startup (Phase 18, alongside SOPS); `session` holds the live-session registry + monitoring hub; `ocsf` maps the audit trail to the Open Cybersecurity Schema Framework for SIEM export (Phase 27); `vendor` gates third-party access behind time-boxed, customer-approved contract grants with employment attestation (Phase 29); `blast` is a read-only identity blast-radius / CIEM engine — an AWS IAM effective-permission evaluator + escalation-path traversal over a normalized identity graph (Phase 31); `rotate`/`discovery`/`maint`, `winrm`/`guacd`, `oidc`/`saml`/`mfa`/`shamir`, `k8s` (a hand-rolled Kubernetes API client — Phase 155 brokers discrete `kubectl`-shaped operations against a `kubernetes` target, never a session), `sessionforensics` (Phase 157 — pure parsing of the TARGET's own kernel audit records, pulled after a session ends, because a proxy's kernel never sees what a brokered PTY ran), `alert`, `metrics`/`logging` round out the rest (`saml` is the server as a SAML 2.0 Service Provider, Phase 151 — the second place, after WebAuthn, where cryptographic verification is deliberately delegated to a library rather than hand-rolled).

The two most load-bearing cross-package couplings:

1. **Vault AAD parity.** `store.CredentialAAD(targetID, credentialID)` produces the AAD used to encrypt a secret in `api` and to decrypt it in `proxy`. Both sides must call it — if they diverge, decryption silently fails. Because it binds the credential's row ID, a new credential is inserted first (to assign the ID) and its secret encrypted + stored in a second step. Never inline the AAD string.
2. **Secrets never leave as data.** `Credential.SecretEnc` is `json:"-"` and must never be serialized to any client. Plaintext exists only transiently inside `proxy.resolve → dialUpstream` and the audited `api` reveal path; never log it.

## Conventions specific to this repo

- **PAMv2's own documents are held to each other by tests** (`go test ./internal/releasedocs`): `TestProductStatusLine` (the root README's and `README.es.md`'s status line and roadmap table, `ROADMAP.md`'s banner and phase headings, the newest version in each program's changelog, an entry in `CHANGELOG.md` for every shipped phase), `TestMarkdownLinksResolve` (every relative link in every tracked Markdown file, every full address into this repository, every link between wiki pages; and nothing may link to the PAMv1 or PAMvMCP repositories, which are archived and private) `TestEveryREADMEIsAProductPage` (every `README.md` has an at-a-glance block, a diagram, its status said plainly, and a way to check or a checklist; and the sixteen directories people start from each have one) and `TestSequenceDiagramsHaveNoBareSemicolon` (in a Mermaid sequence diagram a semicolon ends the statement, and GitHub then shows an error box instead of the diagram: write a comma). When a phase ships, plans or renames something, update `README.md`, `README.es.md`, `ROADMAP.md`, `CHANGELOG.md` and the wiki pages that state it (`wiki/Home.md`, `wiki/Roadmap-and-Status.md`) **in the same change**.
- **The wiki is edited in `wiki/`**, never in the browser: a page link is the page's name (`[Deployment](Deployment)`), a link into the repository is a full `https://github.com/morandeirachema/PAMv2/blob/main/…` address.

- **Living architecture docs.** `docs/ARCHITECTURE.md` is PAMv2's own, about both programs together (trust zones, the shared properties, the module's import rule, data and keys, the merge's target shape, a reading map); update it when a phase changes how the two fit, and its counts when they move. `docs/ARCHITECTURE-HIGH-LEVEL.md` and `docs/ARCHITECTURE-LOW-LEVEL.md` are the server's, kept in step with the code; each ends with a change-log table. When you change structure, packages, schema, wire formats, env vars, or the audit vocabulary, update the relevant doc **in the same change**. Read the low-level doc first — it is the fullest map of the codebase.
- **Security invariants (do not regress)** are listed in the low-level doc §6: constant-time comparisons (`crypto/subtle`), every secret use appends an audit event, break-glass config holds only the SHA-256 hash. Treat them as tests-in-prose.
- **Naming.** The project is **PAMv2** in prose and in GitHub links; **PAMv1** and **PAMvMCP** are the names of the two predecessors and stay on their own trees' documents (every living document, the server's under `docs/` and the agent broker's under `agentbroker/`, is written as PAMv2 since 2026-12-06; the predecessors' names appear only for their records and their phases) until the roadmap merges the programs. Lowercase only where it is an identifier that must stay lowercase: the Go module path `github.com/morandeirachema/pamv2`, the images `ghcr.io/morandeirachema/pamv2` and `…/pamv2-broker` (PAMv1's releases stay under `…/pamv1`), Kubernetes and Helm names, file paths, the `pam-broker` binary, and the strings a program writes into data or onto the wire, which keep `pamv1`/`pamvmcp` because changing one is a format change (docs hub house style §8). `TestProjectNameCasing` (`internal/releasedocs`) enforces it for `pamv2` and `pamv1` in every tracked file; when it fails, write the name as prose does, or put the identifier in backticks.
- **Sole authorship.** The maintainer, `Chema Morandeira <121612040+morandeirachema@users.noreply.github.com>`, is the only author: commits and PR descriptions carry no `Co-authored-by` trailers and no AI or bot attribution lines. Merging a Dependabot PR would credit the bot, so land its change as the maintainer's own commit instead (`gh pr diff <n> | git apply`, commit with the PR's title), then close the PR.
- **Audit everything sensitive.** Adding an action that touches a target, credential, or session means adding an audit event with an actor; keep the action-name vocabulary (low-level doc §5) consistent.
- **Tests exercise real behavior.** The proxy test proves JIT injection end-to-end against an in-process upstream sshd that accepts *only* the vaulted password (so a pass proves the client never had it). Prefer this style over mocking the security-critical path.

## Access model (RBAC — Phase 3a)

`internal/auth` is the single source of truth for authorization. **Four roles** — `admin`, `user`, `auditor`, `approver` — map to a `Capability` set via the `roleCaps` matrix; check with `Role.Can(cap)`, never inline a role name. Identity is resolved by `auth.Resolver` from a presented key (`X-API-Key` header / SSH proxy password): the bootstrap `PAM_API_KEY` (→ admin), the break-glass key (→ admin, loudly audited), or a per-user token (looked up by SHA-256).

- **admin** — full management + reveal + connect + audit + users.
- **user** — connect through the proxy, read inventory.
- **auditor** — read inventory + audit.
- **approver** — read inventory + audit + `CapApprove` (access-request approval, shipped Phase 8).

Beyond the four built-in roles: **custom permission profiles** (Phase 12) are named capability sets assignable to users (`Principal.Caps`); a non-human **`RoleAgent`** (Phase 13) can only call broker tools; and a directory user in several mapped groups carries **all** of them (`Principal.Roles`) and gets the **union** of their capabilities — so check `principal.Can(cap)`, never a role string.

The API `authz(cap, handler)` middleware and the proxy's post-handshake `CapConnect` check both go through `auth`. **Safe membership** (Phase 17) is an additional connect-authorization path — the connect gates call `store.EffectiveTargetGrants` (direct grants ∪ safe members). Admins mint user tokens via `POST /api/users` (token returned once; only its hash is stored). AD/LDAP + Entra + OIDC login (group→role mapping, MFA) shipped in Phase 3b, SAML 2.0 SSO in Phase 151 — see `docs/history/PAMv1-ROADMAP.md`.
