# Detection rules for PAMvMCP's SIEM stream

> 🧭 Since PAMv2 this tree is `agentbroker/` in the PAMv2 repository: paths and commands here are relative to `agentbroker/`.

Sigma rules (Phase 59) for the OCSF records PAMvMCP streams when `PAM_SIEM_URL` or
`PAM_SIEM_SYSLOG` is set (§8 of the [manual](../../docs/MANUAL.md)). Each keys on the
record's `api.operation`, which is PAMvMCP's action name as the
[audit vocabulary](../../docs/ARCHITECTURE-LOW-LEVEL.md#5-audit-action-vocabulary) spells it,
and where needed on `unmapped.detail`, the row's `key:value` detail; the actor is
`actor.user.name`. Refusal-shaped actions arrive as OCSF Detection Findings (class 2004),
everything else as API Activity (class 6003).

| Rule | Level | What it catches |
|---|---|---|
| `pamvmcp_audit_chain_broken` | critical | the hash-chained trail failed verification |
| `pamvmcp_upstream_tool_drift` | high | an upstream changed a pinned tool (a poisoned description) |
| `pamvmcp_kill_switch_engaged` | high | every agent call stopped |
| `pamvmcp_agent_suspended_for_risk` | high | an agent's risk score suspended it |
| `pamvmcp_burst_of_denials` | high | ten denials of one agent in five minutes (a correlation) |
| `pamvmcp_approval_by_the_owner` | medium | a human tried to approve their own agent's call |
| `pamvmcp_decision_link_refused` | medium | a forged, spent or stale decision link |
| `pamvmcp_run_stopped` | medium | a human stopped one run |
| `pamvmcp_agent_first_use` | low | an agent's first use of a tool on a target |
| `pamvmcp_agent_idle` | low | an agent unused past the notice threshold |
| `pamvmcp_signal_from_identity_provider` | low | the identity provider revoked or disabled someone |

Convert them for your SIEM with the Sigma tooling it uses (`sigma convert -t <backend>`),
mapping `pamvmcp`/`ocsf` to the index or table the stream lands in. `go test
./internal/repodocs` (from `agentbroker/`) holds every action a rule names to the audit vocabulary, so a rule
cannot key on a name PAMvMCP does not write.
