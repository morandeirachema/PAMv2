# Detection rules for the agent broker's SIEM stream

> 🧭 Until PAMv2's Phase 7 this directory was `agentbroker/deploy/detections/`. Paths and commands here are the repository root's.

Eleven [Sigma](https://sigmahq.io/) rules for the things about AI agents a
security team wants to be told: a broken audit chain, an upstream that changed a
tool, a burst of denials, a human approving their own agent's call.

## At a glance

| | |
|---|---|
| **Format** | Sigma, one rule per file; `pamvmcp_burst_of_denials` is a correlation over a base rule |
| **Reads** | The OCSF records the agent broker streams when `PAM_SIEM_URL` or `PAM_SIEM_SYSLOG` is set ([manual, §8](../../../docs/AGENT-BROKER-MANUAL.md#8-audit)) |
| **Log source** | `product: pamvmcp`, `service: ocsf`: map it to the index or table the stream lands in |
| **Status** | Every rule is `experimental`. Tune thresholds to your own traffic |
| **Kept honest by** | `go test ./internal/agents/repodocs`: every action a rule names is one the agent broker writes |

```mermaid
flowchart LR
    p["the agent broker<br/>audit trail"] -- "OCSF over HTTPS<br/>or syslog over TLS" --> s["Your SIEM"]
    r["These rules"] -- "sigma convert -t your-backend" --> q["Queries and alerts<br/>in your SIEM"]
    q -.-> s
```

## The rules

| Rule | Level | What it catches | What to do |
|---|---|---|---|
| `pamvmcp_audit_chain_broken` | critical | The hash-chained trail failed verification | Treat the record as tampered with until shown otherwise; verify the chain and its signed head ([manual, §8](../../../docs/AGENT-BROKER-MANUAL.md#8-audit)) |
| `pamvmcp_upstream_tool_drift` | high | An upstream MCP server changed a pinned tool: its name, description or schema | Read what changed before re-pinning. A changed description is how a tool is poisoned |
| `pamvmcp_kill_switch_engaged` | high | Somebody stopped every agent call | Find out who and why; nothing runs until it is released |
| `pamvmcp_agent_suspended_for_risk` | high | An agent's risk score suspended it | Review the agent's recent calls before enabling it again |
| `pamvmcp_burst_of_denials` | high | Ten denials of one agent in five minutes | An agent probing its limits, or a policy that broke a legitimate job |
| `pamvmcp_approval_by_the_owner` | medium | A human tried to approve their own agent's call | Refused already; this tells you it was tried |
| `pamvmcp_decision_link_refused` | medium | A forged, spent or stale approval link was presented | Check where the link went |
| `pamvmcp_run_stopped` | medium | A human stopped one run | Usually deliberate; correlate with what the run was doing |
| `pamvmcp_agent_first_use` | low | An agent's first use of a tool on a target | New behaviour worth one look |
| `pamvmcp_agent_idle` | low | An agent unused past the notice threshold | A candidate for retiring |
| `pamvmcp_signal_from_identity_provider` | low | The identity provider revoked or disabled someone | Their sessions and parked calls were withdrawn; confirm |

## How a rule reads a record

Each rule keys on `api.operation`, which is the agent broker's action name exactly as the
[audit vocabulary](../../../docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md#5-audit-action-vocabulary)
spells it, and where it needs more on `unmapped.detail`, the row's `key:value`
detail. The actor is `actor.user.name`. Actions shaped like a refusal arrive as
OCSF Detection Findings (class 2004), everything else as API Activity
(class 6003).

## Use them

```bash
# with the Sigma command line and the backend your SIEM uses
sigma convert -t <backend> deploy/detections/
```

Map `pamvmcp` / `ocsf` to where the stream lands, load the output, and send a
test event: stop a run from the console and `pamvmcp_run_stopped` should fire.

## Limits

CI holds the rules to the audit vocabulary, so a rule cannot key on an action
the agent broker does not write. It does not convert them or load them into a SIEM:
do that once against your own backend before relying on an alert.
