# Changelog

All notable changes to PAMvMCP. The per-phase history lives in [ROADMAP.md](ROADMAP.md).

## Unreleased

- Phase 1 — inventory and administration: `store` contract + `memstore`, `auth` (admin /
  approver / auditor humans, non-human agent role, capability matrix, bootstrap-key and
  user-token resolver), the admin REST API (targets, vaulted credentials, agent keys with a
  mandatory human owner, agent→target grants, users, audit) with `authz` by capability and an
  audit event on every sensitive action. The binary now serves the API.

- Phase 0 — foundations: vault (envelope encryption, local KEK), strict configuration,
  structured logging, the `pamvmcp` binary (`-genkey`, `-version`, `-healthcheck`, `/healthz`),
  CI gates, and the living architecture and threat-model documents.
