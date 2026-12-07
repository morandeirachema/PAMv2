# The Agent Broker

The agent broker is the half of PAMv2 that AI agents use, run by `pam-server` when its policy
file is set (until PAMv2's Phase 7 it was a binary of its own, `pam-broker`). It is a
[Model Context Protocol](https://modelcontextprotocol.io) server: an agent connects to it like
to any other MCP server and sees a list of tools. Behind each tool is something privileged, and
the broker holds every credential itself. It is the code that was PAMvMCP.

```mermaid
flowchart LR
    a["Tool call"] --> b{"1 · Who?"}
    b -- "unknown" --> x1["Refused"]
    b --> c{"2 · Arguments<br/>match the schema?"}
    c -- "no" --> x2["Refused"]
    c --> d{"3 · Policy"}
    d -- "deny or no match" --> x3["Refused"]
    d -- "require approval" --> h["Parked: a human decides"]
    d -- "allow" --> e["4 · Write the intent<br/>to the hash chain"]
    h -- "approved" --> e
    e -- "cannot be written" --> x4["Refused"]
    e --> f["5 · Execute server-side<br/>credential opened just in time"]
    f --> g["Redact, bound,<br/>return the result"]
```

## One path for every call

For every tool call that reaches something privileged, in this order:

1. **Who is calling?** The agent is identified by its own key or workload identity, never by
   anything it claims about itself.
2. **Are the arguments well-formed?** They are checked against the tool's declared schema, so
   nothing undeclared, missing or mistyped reaches a rule.
3. **What does policy say?** Rules match on the caller, the tool and the arguments. The first
   match wins. No match is a deny. A rule can allow, deny, or require a human.
4. **Write it down first.** The intent goes into a hash-chained audit trail before anything
   runs. If it cannot be written, the call does not run.
5. **Execute server-side.** The broker opens the credential, performs the action, redacts
   anything secret-shaped from the result, bounds its size, and returns only that.

Two tools sit outside this path because they reach nothing: `collect_result` and
`withdraw_call` only let an agent fetch or cancel its own parked call.

## Tools

| Tool | Does |
|---|---|
| `ssh_exec` | Runs one command on a Linux host. Password, key, or a certificate signed per call |
| `db_query` | Runs one SQL statement on PostgreSQL or SQL Server. Read-only unless the call asks for `read_write`, which policy can send to a DBA |
| `http_call` | Makes one request to a registered HTTP API, only to the methods and paths its allow list names |
| `k8s_get`, `k8s_logs`, `k8s_rollout_restart` | Reads or restarts workloads, only in the namespaces the grant names |
| `winrm_exec` | Runs one command on a Windows host |
| `<target>__<tool>` | A tool of another MCP server, reached through the upstream gateway |
| `list_targets`, `list_credentials` | What this agent has been granted |
| `request_access`, `release_access` | Ask for, and give back, a time-bound grant |
| `request_plan` | State several calls up front, so a human approves them together |
| `delegate` | Mint a short-lived, narrower identity for a sub-agent |
| `collect_result`, `withdraw_call` | Fetch the outcome of a parked call once it is decided, or cancel it |

Seven kinds of target: `ssh`, `postgres`, `mssql`, `http`, `k8s`, `winrm` and `mcp`.

## The upstream gateway

An `mcp` target is another MCP server that holds privilege, for example a cloud provider's. The
broker discovers its tools and an administrator **pins** them: a hash of each tool's name,
description and schema. A tool that changes after it was pinned is refused and hidden, which is the defence against a server that
rewrites a tool's description to mislead the agent. The upstream's credential is injected by
the broker and never returned.

## Three layers of authorization

All three are required:

- **A grant** from the agent to the target. Without one the target is invisible and
  unreachable. A grant can expire.
- **Policy** over the call, as above.
- **The role's capability.** Only an identity with the `agent` role may call tools, so
  authorization never rests on the policy file alone.

Each tool then applies limits of its own: the command deny list for `ssh_exec`, `winrm_exec`
and `db_query` when one is configured, read-only by default for `db_query`, the allow list for
`http_call`, the grant's namespaces for the Kubernetes tools.

## Humans in the loop

People do not connect *through* the broker; they run it. Three roles: **administrator**,
**approver** and **auditor**.

When a rule says `require_approval`, the call is parked and the agent gets a handle. An approver
decides it in the console or through the API; with approval links switched on, also from a
signed, single-use link in Slack or Teams. The agent's owner cannot approve its calls, and there
is no exception for administrators. The agent then fetches the outcome with `collect_result`,
which any standard MCP client can call.

## Keeping agents in check

- **Kill switch**, per agent and global, effective on every replica within a second.
- **A rate limit** per agent, counted from the chain and on by default; a daily budget when you
  set one.
- **Risk score** per agent from its own record, with automatic suspension at a threshold when
  you set one.
- **Access reviews**: idle agents, unused grants, orphans, old credentials.
- **Policy simulation**: replay recorded calls through a candidate policy and see which verdicts
  would change, before deploying it.

## The record

Every call is one or more rows in a keyed hash chain: who, which tool, digests of the arguments
and the result, the verdict, the approver. The chain's head is signed. An auditor can reassemble
one agent run from it, export an evidence pack that verifies offline, and stream everything to a
SIEM as OCSF. With `PAM_RESULT_RETENTION_DAYS` set, each result is also kept, sealed, exactly as
the agent received it, for auditors to read.

## MCP versions

The stateless 2026-07-28 revision, request by request, and the earlier revisions through
`initialize` and a session, at the same address. Towards upstream servers the gateway speaks
whichever revision each one does.

## Reference documents

| Document | For |
|---|---|
| [The agent broker's own page](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/README.md) | The problem, the idea, the status of every phase |
| [Manual](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/MANUAL.md) | Install, configure, onboard, write policy, connect, approve, audit |
| [How it works](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/HOW-IT-WORKS.md) | The mechanism end to end, written from the code |
| [Agent threat model](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/AGENT-THREAT-MODEL.md) | OWASP LLM Top 10, MITRE ATLAS and MCP-specific threats, each mapped to a control |
| [Security gaps](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/SECURITY-GAPS.md) | The self-audit: every known gap and its status |
| [Detection rules](https://github.com/morandeirachema/PAMv2/tree/main/agentbroker/deploy/detections) | Sigma-style rules over the audit vocabulary |
