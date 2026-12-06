# The agent broker on Kubernetes

> 🧭 Since PAMv2 this tree is `agentbroker/` in the PAMv2 repository. Paths and commands here are relative to `agentbroker/`, unless they say otherwise.

## At a glance

```mermaid
flowchart LR
    ag["AI agents<br/>namespaces labelled<br/>pamvmcp.io/agents=true"] --> mcp["Service pam-broker-mcp :8443<br/>the MCP front door"]
    adm["Administrators<br/>namespaces labelled<br/>pamvmcp.io/admin=true"] --> adm_s["Service pam-broker-admin :8080<br/>REST and console"]
    mcp --> dep["pam-broker<br/>Deployment, 2 replicas"]
    adm_s --> dep
    dep --> pg[("PostgreSQL<br/>yours to provide")]
    dep --> t["Targets<br/>ssh · postgres · upstream MCP"]
    pol["ConfigMap<br/>policy and deny list"] -.-> dep
    sec["Secret<br/>keys and database URL"] -.-> dep
```

| | |
|---|---|
| **Applies with** | `kubectl apply -k deploy/k8s`: namespace, policy ConfigMap, Deployment, two Services, NetworkPolicy, PodDisruptionBudget |
| **You provide** | The image, PostgreSQL, and the Secret (the example one is deliberately not applied) |
| **Validated in CI** | `kustomize build deploy/k8s \| kubeconform -strict`, the `broker-manifests` job |

`deployment.yaml` pins `ghcr.io/morandeirachema/pamv2-broker:0.1.0`, published with PAMv2's
release v0.1.0, signed and attested; pin its digest from the
[changelog](../../../CHANGELOG.md) in production. To run your own build instead, build it from
the repository root with `docker build -f agentbroker/deploy/docker/Dockerfile .`, push it to a
registry of yours, and set it in `deployment.yaml`.

```bash
kubectl apply -k deploy/k8s                       # namespace, policy ConfigMap, Deployment, two Services, NetworkPolicy
kubectl -n pamv2-broker create secret generic pam-broker-secrets \
  --from-literal=PAM_MASTER_KEY="$(pam-broker -genkey)" \
  --from-literal=PAM_API_KEY='change-me-to-16-plus-chars' \
  --from-literal=PAM_DATABASE_URL='postgres://pamvmcp:PASSWORD@postgres.pamv2-broker.svc:5432/pamvmcp?sslmode=require'
kubectl -n pamv2-broker rollout status deploy/pam-broker
```

- **Two Services.** `pam-broker-admin:8080` (REST + console) and `pam-broker-mcp:8443` (the agent
  front door). Expose them through different ingresses; the NetworkPolicy admits agents from
  namespaces labelled `pamvmcp.io/agents=true` and administrators from `pamvmcp.io/admin=true`.
- **PostgreSQL** is yours to provide (an operator such as CloudNativePG, or a managed
  instance); point `PAM_DATABASE_URL` at it with `sslmode=require`. The agent broker migrates at start.
- **Policy and deny list** live in the `pam-broker-policy` ConfigMap. A bad policy stops the pod
  with the rule id in the log; an empty deny list is fatal too.
- **Network.** The NetworkPolicy is default-deny with explicit egress: edit its two CIDR blocks
  for your control-plane database (when managed outside the cluster) and your targets (ssh 22,
  postgres 5432, upstream MCP 443). A PodDisruptionBudget keeps one replica through drains and
  the two replicas spread across nodes.
- **Probes.** `/healthz` is liveness; `/readyz` also pings the database, so a pod whose store is gone leaves the Service. With native TLS set `scheme: HTTPS` on both probes.
- **Scale freely.** Replicas share nothing but the database: the chain keys are under custody there, parked calls and sealed outcomes are rows, the chain append is advisory-locked, MCP session ids are signed under a shared key so any pod accepts any other pod's session, and the upstream tool registry follows the store's pin set at every request. No session affinity is needed.
- The pod runs as `nonroot`, read-only root filesystem, no capabilities, `restricted`
  Pod Security.
- **Agent discovery (optional).** `discovery-rbac.yaml` gives the agent broker a service account that
  may `get`/`list` pods, so it can find the workloads labelled `pamvmcp.io/agent` and bind them
  to agents (MANUAL §6.3.3). It is not in the kustomization by default: uncomment it there, set
  `serviceAccountName: pam-broker` and `automountServiceAccountToken: true` in the Deployment, set
  `PAM_K8S_DISCOVERY=in-cluster` and `PAM_K8S_ISSUER`, and allow egress to the API server.
- **Kubernetes tools (optional).** `target-rbac.example.yaml` is for a cluster you register as
  a `k8s` target (MANUAL §6.15), not for this one: a service account with get/list on the kinds
  `k8s_get` reads, `get` on `pods/log` and `patch` on the workloads `k8s_rollout_restart`
  restarts, one RoleBinding per namespace you grant, and no right to secrets, exec, attach,
  port-forward or proxy. Its token is vaulted as the target's credential, never mounted. Allow
  egress to those API servers in `networkpolicy.yaml`.

**Before this is anything but a lab:**

- [ ] The image is built from a tag you trust and pushed to your registry
- [ ] `PAM_DATABASE_URL` uses `sslmode=require` or stricter (CI tests against PostgreSQL 19)
- [ ] The NetworkPolicy's two CIDR blocks name your real database and targets
- [ ] The two ingresses are different, and only the MCP one is reachable by agents
- [ ] The policy ConfigMap is reviewed: no rule you did not write

Validate the manifests offline: `kustomize build deploy/k8s | kubeconform -strict`.

## Status and limits

Alpha, for learning: not production-hardened and not audited by an outside
party. CI builds the kustomization and validates it against the Kubernetes
schemas; it does not apply it to a cluster. Running it in one is among the
things listed in [MAC-MINI.md](../../MAC-MINI.md). Other ways to run the agent broker,
and a checklist before agents use it: [`deploy/`](../README.md).
