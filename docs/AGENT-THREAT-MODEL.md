# PAMv2 server — AI agents: threat model of the agent door

> 🟢 **Living document** — updated in the same change as the door's code (see the [docs hub](README.md)).
>
> Last updated: 2026-12-07 · Reflects: PAMv2 v0.1.0.
>
> Scope: what this server still decides for an AI agent since PAMv2's Phase 5, when its own,
> smaller broker gave way to the agent broker. The agent broker's threat model (policy,
> approvals, the hash-chained trail, its front door) is
> [its own](../agentbroker/docs/AGENT-THREAT-MODEL.md). Until Phase 5 this page was the
> threat model of the server's own broker; it is in the repository's history
> (`git log -- docs/AGENT-THREAT-MODEL.md`).

## The door

An agent reaches this server's targets only through the agent broker, which this server runs
in its own process (`PAM_POLICY_FILE`). The agent broker's `ssh_exec` and `winrm_exec` hand a
target they do not hold to this server's `AgentDoor` (`internal/api/agent_door.go`), which runs
this server's own tools for an agent with every gate it applies to one:

| Threat | Control on the door |
|---|---|
| An agent reaches a target nobody gave it | Only a grant reaches: one naming the agent (subject type `agent`) or the `agent` role; a person's grant never names an agent. A target with no grant at all is not reached, whatever `PAM_REQUIRE_TARGET_GRANT` says (`Reaches` decides with `auth.UngatedDeny`), and `Exec` asks again before it runs |
| An agent learns what exists | A target it may not reach is not told apart from one that does not exist; `Targets` (for `list_targets`) lists only granted ones |
| An agent skips an access request or a typed reason | Refused unless a person approved that very call in the agent broker, which arrives as the approval mark (`withApprovedByAPerson`) |
| An agent uses a credential it was not scoped to | Credential-scoped grants hold: a grant to one credential never logs in as another |
| An agent runs a forbidden command | The command deny list (`cmdguard`) refuses it before anything is dialled, audited as `command.blocked` |
| An agent's session goes unwatched | The session is supervised live and recorded, as an operator's |
| An agent obtains a secret | The door has no tool that returns one: it runs a command and returns its output. A double-locked secret is used server-side, never delivered |
| An agent's grant takes a target from people | A grant only an agent can hold gates no person (`TargetGrant.ForAgents`): granting an agent a target people reach openly leaves it open to them |
| A delegated call borrows a grant | The agent broker asks the door for every agent the authority passed through |
| A tool other than the door's opens a credential | In `pam-server` every tool of the agent broker asks `AdmitIDs` first and opens only what it admits; `list_credentials` names only what the agent's grants cover (`UsableIDs`) |
| Two programs, two answers | One inventory: the agent broker's targets, credentials and grants are the server's rows, and who reaches what is the server's `Reaches` |

## Known boundaries

- The deployment-wide gates that ask outside systems about a person (device posture, on-call)
  are not put to an agent's call.
- The chain this server's own broker wrote is read, never written: it stays verifiable
  (`GET /v1/audit/verify`) as a record, whose head the one trail names since PAMv2's Phase 6.

## Change log

| Date | Change |
|---|---|
| 2026-12-07 | Phase 5, step 5c: one inventory; every tool asks the door. |
| 2026-12-07 | Phase 5, step 5b: grants to agents have their own subject type; `Admit`. |
| 2026-12-07 | Phase 5, step 4: rewritten as the threat model of the agent door; the server's own broker gave way to the agent broker. |
| 2026-12-07 | Where it meant the running server, "PAMv1's own" now says "the server's own". |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
