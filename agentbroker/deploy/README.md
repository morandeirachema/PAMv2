# Deploying the agent broker

> 🧭 Since PAMv2 this tree is `agentbroker/` in the PAMv2 repository. Paths and commands here are relative to `agentbroker/`, unless they say otherwise.

The agent broker runs as a container: with Compose on one host, or on Kubernetes. There
is no host install and no appliance; `go build` is for development. The server
(`pam-server`) is a separate program and deploys from the repository's own
[`deploy/`](../../deploy/README.md).

## At a glance

| Option | Choose it when | You get | Start here |
|---|---|---|---|
| **In-memory demo** | You want to see it in a minute | One process, nothing kept | [The README's quick start](../README.md#quick-start) |
| **Docker Compose** | One host | `pam-broker` and a hardened PostgreSQL 19, the administration listener and the MCP front door on two ports | [`docker/`](docker/README.md) |
| **Kubernetes** | A cluster | Two replicas behind two Services, a default-deny NetworkPolicy and a disruption budget, applied with `kubectl apply -k` | [`k8s/`](k8s/README.md) |

```mermaid
flowchart LR
    ag["AI agents"] -- "MCP, :8443" --> p["pam-broker"]
    hu["Administrators, approvers,<br/>auditors"] -- "REST and console, :8080" --> p
    p --> db[("PostgreSQL")]
    p --> t["Targets<br/>ssh · databases · http · Kubernetes ·<br/>WinRM · upstream MCP servers"]
    pol["Policy file and<br/>command deny list"] -.-> p
    p -. "OCSF, if configured" .-> siem["Your SIEM"]
```

## What every deployment needs

| Value | What it is | How to make it |
|---|---|---|
| `PAM_MASTER_KEY` | The vault's root key, unless `PAM_KEK_PROVIDER` puts it in Vault Transit or AWS KMS. It is not in the database: back it up apart from it, because losing it loses every credential | `pam-broker -genkey` |
| `PAM_API_KEY` | The bootstrap administrator's key, 16 characters or more | `openssl rand -base64 24` |
| `PAM_DATABASE_URL` | A PostgreSQL database the agent broker owns; it migrates its schema at start | Compose brings one; on Kubernetes it is yours to provide |
| `PAM_POLICY_FILE` | The rules that decide every call. Required while the MCP front door is on; with no rule that matches, a call is denied | Start from [`policy.example.yaml`](policy.example.yaml) |

The image is `ghcr.io/morandeirachema/pamv2-broker`, published with each PAMv2 release
(v0.1.0 is the first) and pinned by the Kubernetes manifests. Compose builds it from the
repository instead; to build it yourself, use the repository root as the context:
`docker build -f agentbroker/deploy/docker/Dockerfile .`.

## The files here

| File | What it is |
|---|---|
| [`policy.example.yaml`](policy.example.yaml) | A complete, commented policy: allow, deny and require-approval rules. The [manual, §7](../docs/MANUAL.md#7-policy) explains every key |
| [`command-deny.example.txt`](command-deny.example.txt) | The command deny list (`PAM_COMMAND_DENY_FILE`): one regular expression per line, refused before any credential is opened |
| [`issuers.example.yaml`](issuers.example.yaml) | Trusted token issuers (`PAM_AGENT_ISSUERS_FILE`), for agents that authenticate with a workload identity instead of a key |
| [`docker/`](docker/README.md) | The Compose stack and the Dockerfile |
| [`k8s/`](k8s/README.md) | The Kubernetes manifests, as a kustomization |
| [`detections/`](detections/README.md) | Eleven Sigma rules for the audit stream, ready to convert for your SIEM |

## Before agents use it

- [ ] TLS in front of both listeners, or `PAM_TLS_CERT` and `PAM_TLS_KEY` on the agent broker itself, and `PAM_REQUIRE_HTTPS=true`.
- [ ] The two ports firewalled apart: agents reach `:8443` only, people reach `:8080` only.
- [ ] The policy is yours, not the example, and you have rehearsed it ([manual, §7.1](../docs/MANUAL.md#71-rehearsing-a-policy-change)).
- [ ] The master key is backed up somewhere that is not the database's backup.
- [ ] The audit stream goes somewhere: `PAM_SIEM_URL` or `PAM_SIEM_SYSLOG`, and the [detections](detections/README.md) are loaded there.

## Status

Alpha, for learning: not production-hardened and not audited by an outside
party. CI builds the image and validates the manifests on every change; it does
not run them in a cluster. What still has to be run on real infrastructure, and
how, is in [MAC-MINI.md](../MAC-MINI.md).
