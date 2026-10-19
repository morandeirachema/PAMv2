# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

PAMvMCP is an open-source Privileged Access Management (PAM) system in Go **for AI agents only**: an MCP server that brokers every privileged tool call an agent makes, with policy over the tool + arguments + verified caller, just-in-time credential injection, and a hash-chained audit trail. It follows the language, architecture and conventions of [PAMv1](https://github.com/morandeirachema/PAMv1), narrowed to one kind of requester. There is **no human session proxy** — humans administer, approve and audit, never connect.

Built **phase by phase with the rule that every phase is fully functional end to end**. `ROADMAP.md` is the source of truth for phase order and status; it is a hard project constraint. The repo is educational, not production-hardened.

Stack is fixed by project decision: **Go + PostgreSQL** (no SQLite). The management console is a deliberately austere **AS/400 / IBM 5250 green-terminal** UI — do not "modernize" it.

## Commands

The `go` toolchain must be on `PATH` (this environment installs it under `~/.local/go/bin`; export it if `go` is not found). No Makefile — raw Go tooling.

```bash
go build ./...                      # build everything
go test ./...                       # all tests
go test -race ./...                 # what CI runs
gofmt -l .                          # must print nothing
go vet ./...
staticcheck ./...                   # CI gate
govulncheck ./...                   # CI gate
gosec -confidence high -exclude=G104,G115 ./...   # CI gate; deliberate findings carry `#nosec Gxxx -- reason`
go mod tidy                         # after changing imports
```

Run locally with the in-memory store:

```bash
go build ./cmd/pamvmcp
export PAM_MASTER_KEY=$(./pamvmcp -genkey)
export PAM_API_KEY=change-me-to-16-plus-chars
export PAM_DATABASE_URL=memory
export PAM_POLICY_FILE=deploy/policy.example.yaml
./pamvmcp
```

## Architecture

Single binary `cmd/pamvmcp`; packages under `internal/`. Read `docs/ARCHITECTURE-LOW-LEVEL.md` first — it is the fullest map. In short:

- **`vault`** — envelope encryption; `Encrypt(ctx, plaintext, aad)` → `"v1:"+base64(...)`. Preserve the versioned prefix.
- **`store`** — `Store` interface + domain types; `memstore` and (Phase 7) `pgstore`. `ErrNotFound`/`ErrConflict` sentinels.
- **`auth`** — roles `admin`/`approver`/`auditor` (humans) and `agent` (non-human); capability matrix; check `principal.Can(cap)`, never a role string.
- **`agentid`** — verifies an agent's bearer key into an `Identity` (name, accountable owner, key id, expiry).
- **`policy`** — the decision engine: YAML rules, first match wins, implicit deny; conditions on `args.*` and `caller.*`.
- **`auditchain`** — keyed-HMAC chain + ed25519 signed head over the broker trail.
- **`broker`** — the one decision loop every transport shares: validate args → policy → capability backstop → chain → execute → chain. Parks `require_approval`, mints single-use resume tokens.
- **`mcp`** — JSON-RPC 2.0 + Streamable HTTP server transport, and the client used to broker upstream MCP servers.
- **`sshexec`**, **`cmdguard`** — the native SSH tool's primitives.
- **`api`** — admin REST, `authz` middleware, the MCP endpoint wiring, tool registration.
- **`web`** — the embedded 5250 console.

Load-bearing couplings:

1. **Vault AAD parity.** `store.CredentialAAD(targetID, credentialID)` is the AAD on encrypt (api) and decrypt (tools). Never inline the string.
2. **Secrets never leave as data.** `Credential.SecretEnc` is `json:"-"`. Plaintext exists only inside a tool's `Execute`, between decrypt and dial; never in a result, a log, an audit row or an error.

## Conventions

- **Living docs.** `docs/ARCHITECTURE-HIGH-LEVEL.md`, `docs/ARCHITECTURE-LOW-LEVEL.md`, `docs/AGENT-THREAT-MODEL.md`, `ROADMAP.md` and `README.md` are updated **in the same change** as code that alters structure, schema, wire formats, env vars or the audit vocabulary. Each architecture doc ends with a change-log table.
- **Security invariants** are listed in the low-level doc §6. Treat them as tests-in-prose.
- **Sole authorship.** The maintainer, `Chema Morandeira <121612040+morandeirachema@users.noreply.github.com>`, is the only author: commits, PR descriptions and repository files carry no `Co-authored-by` trailers and no AI or bot attribution lines.
- **Naming.** The project is **PAMvMCP** in prose; lowercase `pamvmcp` only as an identifier (module path, binary, image, paths).
- **Audit everything sensitive.** Every action touching a target, credential, agent or approval appends an audit event with an actor; keep the vocabulary (low-level doc §5) consistent.
- **Fail closed.** An unreadable policy, an unavailable audit chain or a store error refuses the call. Never execute what cannot be audited.
- **Tests exercise real behavior.** The SSH tool is proven against an in-process sshd that accepts only the vaulted password; the upstream gateway against an in-process MCP server that accepts only the vaulted bearer. Prefer this over mocking the security-critical path.
