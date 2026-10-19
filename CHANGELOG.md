# Changelog

All notable changes to PAMvMCP. The per-phase history lives in [ROADMAP.md](ROADMAP.md).

## Unreleased

_Nothing yet._

## v0.1.0 — 2026-10-19

The first release that brokers an agent: an MCP server that authenticates an agent, decides
every tool call against policy, and audits it into a hash chain.

- Phase 2 — the agent front door: `agentid` (static keys → verified identity with an accountable
  owner), `policy` (YAML rules over caller + tool + args, first match wins, implicit deny,
  presence-safe operators, `scope`, `ttl_seconds` only where it means something), `auditchain`
  (keyed-HMAC chain + ed25519 signed head, keys under vault-sealed custody), `broker` (schema
  validation before policy, capability backstop, chain-before-execute, result cap, outcome
  cache), `mcp` (JSON-RPC 2.0, revision negotiation, bounded sessions) and the Streamable HTTP
  transport at `/mcp` with `list_targets` / `list_credentials` answering for granted targets
  only. Optional split listener (`PAM_MCP_ADDR`).

- Phase 1 — inventory and administration: `store` contract + `memstore`, `auth` (admin /
  approver / auditor humans, non-human agent role, capability matrix, bootstrap-key and
  user-token resolver), the admin REST API (targets, vaulted credentials, agent keys with a
  mandatory human owner, agent→target grants, users, audit) with `authz` by capability and an
  audit event on every sensitive action. The binary now serves the API.

- Phase 0 — foundations: vault (envelope encryption, local KEK), strict configuration,
  structured logging, the `pamvmcp` binary (`-genkey`, `-version`, `-healthcheck`, `/healthz`),
  CI gates, and the living architecture and threat-model documents.
