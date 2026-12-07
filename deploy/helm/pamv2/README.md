# Helm chart

Installs `pam-server` on Kubernetes from one `values.yaml`. It renders the same
objects as the [raw manifests](../../k8s/README.md), with the optional parts
behind switches.

## At a glance

| | |
|---|---|
| **Installs** | A Deployment (non-root, read-only root filesystem, all capabilities dropped) and a ClusterIP Service for the portal and API (`8080`) and the SSH gateway (`2222`) |
| **Optional, off by default** | Ingress with TLS, the desktop gateway (`guacd`), a default-deny NetworkPolicy, a volume for the host key and recordings, a Prometheus ServiceMonitor |
| **You provide** | A PostgreSQL database, and a Secret with the three required values |
| **Does not install** | PostgreSQL. Use [CloudNativePG](../../k8s/postgres-cnpg.yaml) or a managed database |
| **Chart and app version** | `0.1.1`, image `ghcr.io/morandeirachema/pamv2` |
| **Checked in CI** | `helm lint`, a render with defaults and one with everything on, `kubeconform` on both |

```mermaid
flowchart LR
    u["Operators"] --> ing["Ingress, TLS<br/>ingress.enabled"]
    ing --> svc["Service<br/>:8080 portal and API · :2222 SSH gateway"]
    u -. "or a port-forward" .-> svc
    svc --> dep["pam-server<br/>Deployment"]
    sec["Your Secret<br/>secret.existingSecret"] -.-> dep
    dep --> pg[("PostgreSQL<br/>yours to provide")]
    dep -. "guacd.enabled" .-> g["guacd<br/>RDP and VNC"]
    dep -. "persistence.enabled" .-> pvc["Volume claim<br/>host key and recordings"]
    np["NetworkPolicy<br/>networkPolicy.enabled"] -.- dep
    sm["ServiceMonitor<br/>metrics.serviceMonitor.enabled"] -.-> svc
```

Solid lines are always there; dashed ones are behind the value named on them.

## Install

The chart refuses to render without a source of credentials. That is on
purpose: a value passed to Helm is kept in the release's history, and the vault
key must not be.

```bash
# 1. The secret, made outside Helm
kubectl create namespace pamv2
kubectl -n pamv2 create secret generic pam-secrets \
  --from-literal=PAM_MASTER_KEY="$(go run ./cmd/pam-server -genkey)" \
  --from-literal=PAM_API_KEY="$(openssl rand -base64 24)" \
  --from-literal=PAM_DATABASE_URL='postgres://pam:…@pamv2-pg-rw:5432/pam?sslmode=verify-full'

# 2. The chart
helm install pamv2 deploy/helm/pamv2 -n pamv2 --set secret.existingSecret=pam-secrets

# 3. Look at it
kubectl -n pamv2 port-forward svc/pamv2 8080:8080
# open http://localhost:8080 and sign on with PAM_API_KEY
```

`/healthz` answers when the process is up, `/readyz` when it can reach its
database, and `/metrics` is the Prometheus exposition.

## The values most installs touch

| Value | Default | What it does |
|---|---|---|
| `secret.existingSecret` | `""` | The Secret holding `PAM_MASTER_KEY`, `PAM_API_KEY` and `PAM_DATABASE_URL`. **Set this** |
| `secret.create` | `false` | Renders the Secret from `secret.data` instead. For a throwaway demo only: the values stay in `helm get values` |
| `image.digest` | `""` | Pins the image by digest, replacing the tag. A bare `sha256:…`; anything else fails the render. A tag can be pushed again, a digest cannot |
| `config` | logging, host key and recording paths | Non-secret `PAM_*` settings, rendered as they are. Quote every value, numbers and booleans too |
| `persistence.enabled` | `false` | A PersistentVolumeClaim for `/data`. **Off means an `emptyDir`:** the SSH host key and every recording are gone when the pod is replaced |
| `ingress.enabled` | `false` | An Ingress for the portal, with TLS from `ingress.tls.secretName`. Set `PAM_TRUSTED_PROXY_HOPS` in `config` behind one |
| `agentBroker.enabled` | `false` | The agent broker in pam-server's process: AI agents' MCP front door on `agentBroker.port` (`8081`), its console and API under pam-server's `/agents/`, reaching this server's targets through its agent door. Needs `agentBroker.policy`, the agent broker's policy (YAML); its other settings go in `config` |
| `guacd.enabled` | `false` | The desktop gateway for RDP and VNC targets, internal to the cluster, wired in as `PAM_GUACD_ADDR` |
| `networkPolicy.enabled` | `false` | Default deny, with egress to DNS, PostgreSQL and `egressTargetCIDRs`. Narrow those to your target networks first |
| `metrics.serviceMonitor.enabled` | `false` | A ServiceMonitor for the Prometheus Operator |
| `replicaCount` | `1` | More than one needs a database every replica reaches; session limits and recording caps are per replica |

Every setting the server reads is listed, grouped and commented, in
[`configmap.example.yaml`](../../k8s/configmap.example.yaml) and
[`secret.example.yaml`](../../k8s/secret.example.yaml); copy the keys you need
into `config` or your Secret.

## Secrets in git

[`secrets.example.sops.yaml`](secrets.example.sops.yaml) is a values file whose
`PAM_*` entries are really encrypted, for the
[helm-secrets](https://github.com/jkroepke/helm-secrets) plugin. Its header has
the commands; [`k8s/sops/`](../../k8s/sops/README.md) explains the keys.

## Before you rely on it

- [ ] `secret.existingSecret` is set, and the vault key is backed up somewhere that is not the cluster.
- [ ] `image.digest` is set.
- [ ] `persistence.enabled` is `true`, or you accept losing recordings and the host key with the pod.
- [ ] `networkPolicy.enabled` is `true`, with `egressTargetCIDRs` cut down to your targets.
- [ ] TLS is terminated: an Ingress, or `PAM_TLS_CERT` and `PAM_TLS_KEY` on the server itself.

## Limits

Alpha. The chart is linted, rendered and schema-checked on every change; it is
not installed into a cluster by CI. A release made before PAMv2's first (v0.1.0) was named
`pamv1`; [UPGRADING.md](../../UPGRADING.md) says how a release of that chart moves, or keeps its
names.
