# The agent broker's deployment examples

> 🧭 Until PAMv2's Phase 7 this directory was `agentbroker/deploy/`. Paths here are the repository root's, unless they say otherwise.

The agent broker runs in `pam-server`, which starts it when its policy file is set
(`PAM_POLICY_FILE`). It deploys with the server, from the repository's own
[`deploy/`](../README.md): Docker Compose, the Kubernetes manifests, the Helm chart or
the Terraform module. Since PAMv2's Phase 7 there is no `pam-broker` to deploy on its own. What
this directory keeps are the examples the agent broker reads: its policy, its token issuers and
its detection rules; the command deny list, which both halves read since Phase 7, is
[`deploy/command-deny.example.txt`](../command-deny.example.txt).

## At a glance

| Option | Choose it when | You get | Start here |
|---|---|---|---|
| **In-memory demo** | You want to see it in a minute | `pam-server` with the example policy, nothing kept | [The root README's quick start](../../README.md#quick-start) |
| **Docker Compose** | One host | `pam-server` and a hardened PostgreSQL 19; the agent broker's MCP front door on `8081` once its policy is mounted | [`deploy/docker/`](../docker/README.md) |
| **Kubernetes** | A cluster | The server's manifests, chart or Terraform module, with the agent broker on | [`deploy/k8s/`](../k8s/README.md) · [`deploy/helm/pamv2/`](../helm/pamv2/README.md) · [`deploy/terraform/`](../terraform/README.md) |

```mermaid
flowchart LR
    ag["AI agents"] -- "MCP, :8081" --> p["pam-server<br/>the agent broker in it"]
    hu["Administrators, approvers,<br/>auditors"] -- "console and API, :8080/agents/" --> p
    p --> db[("PostgreSQL")]
    p --> t["Targets<br/>ssh · databases · http · Kubernetes ·<br/>WinRM · upstream MCP servers"]
    pol["Policy file, issuers and<br/>command deny list"] -.-> p
    p -. "OCSF, if configured" .-> siem["Your SIEM"]
```

## What the agent broker adds to a deployment

Everything a deployment of the server needs, its vault key, bootstrap key and database among
them, is in [`deploy/`](../README.md#what-every-deployment-needs). The agent broker
adds:

| Value | What it is | How to make it |
|---|---|---|
| `PAM_POLICY_FILE` | The rules that decide every call. Set, `pam-server` runs the agent broker; with no rule that matches, a call is denied | Start from [`policy.example.yaml`](policy.example.yaml), and check it with `pam-server -checkpolicy FILE` |
| `PAM_AGENT_BROKER_LISTEN_ADDR` | Where agents reach the MCP front door, `:8081` unless set | The port your agents can reach, and people cannot |
| `PAM_PUBLIC_URL` | `<pam-server>/agents`: the address its decision links and its sign-in and OAuth callbacks are built on | Your server's public address, with `/agents` |
| `PAM_AGENT_ISSUERS_FILE` | Optional: the token issuers it trusts, for agents that authenticate with a workload identity instead of a key | Start from [`issuers.example.yaml`](issuers.example.yaml) |

## The files here

| File | What it is |
|---|---|
| [`policy.example.yaml`](policy.example.yaml) | A complete, commented policy: allow, deny and require-approval rules. The [manual, §7](../../docs/AGENT-BROKER-MANUAL.md#7-policy) explains every key |
| [`issuers.example.yaml`](issuers.example.yaml) | Trusted token issuers (`PAM_AGENT_ISSUERS_FILE`), for agents that authenticate with a workload identity instead of a key |
| [`../command-deny.example.txt`](../command-deny.example.txt) | Beside this directory, in `deploy/`: a command deny list (`PAM_COMMAND_DENY_FILE`, one for both halves since Phase 7): one regular expression per line, refused before any credential is opened |
| [`detections/`](detections/README.md) | Eleven Sigma rules for the audit stream, ready to convert for your SIEM |

Its Kubernetes examples are the server's since Phase 7:
[`agent-broker-discovery-rbac.example.yaml`](../k8s/agent-broker-discovery-rbac.example.yaml)
lets `pam-server` list the pods it may bind to agents, and
[`agent-broker-target-rbac.example.yaml`](../k8s/agent-broker-target-rbac.example.yaml)
is what a target cluster grants its `k8s_*` tools.

## Before agents use it

- [ ] TLS on both listeners (`PAM_TLS_CERT` and `PAM_TLS_KEY`, which serve both) or in front of them, and `PAM_REQUIRE_HTTPS=true`.
- [ ] The ports firewalled apart: agents reach `:8081` only, people reach `:8080` only.
- [ ] The policy is yours, not the example, and you have rehearsed it ([manual, §7.1](../../docs/AGENT-BROKER-MANUAL.md#71-rehearsing-a-policy-change)).
- [ ] The master key is backed up somewhere that is not the database's backup.
- [ ] The audit stream goes somewhere: `PAM_SIEM_URL` or `PAM_SIEM_SYSLOG` (the one stream `pam-server` runs), and the [detections](detections/README.md) are loaded there.

## Status

Alpha, for learning: not production-hardened and not audited by an outside party. CI boots the
one image with the agent broker on, checks the example policy loads, and validates the server's
manifests on every change; it does not run them in a cluster. What still has to be run on real
infrastructure, and how, is in [MAC-MINI.md](../../docs/MAC-MINI.md).
