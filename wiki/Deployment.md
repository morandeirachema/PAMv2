# Deployment

PAMv2 deploys as one program, `pam-server`, which also runs the agent broker when its policy
file is set. Everything below is in the repository as code; none of it asks you to click
through a console.

> Pick strong values for every key, and keep `PAM_MASTER_KEY` somewhere safe and separate from
> the database backup. Without it the vault cannot be opened, by you or by anyone.

## Which way?

```mermaid
flowchart TD
    q1{"Just trying it?"}
    q1 -- "yes" --> mem["In-memory demo<br/>Getting Started"]
    q1 -- "no" --> q2{"Do you run Kubernetes?"}
    q2 -- "yes" --> q3{"Prefer values files<br/>or plain manifests?"}
    q3 -- "values" --> helm["Helm chart"]
    q3 -- "manifests" --> k8s["Kustomize manifests"]
    q2 -- "no" --> q4{"Containers on one host?"}
    q4 -- "yes" --> dc["Docker Compose"]
    q4 -- "no, a VM" --> ova["Virtual appliance"]
```

Terraform drives the same Kubernetes deployment as code. Every way but the appliance can turn
the agent broker on: see [the agent broker](#the-agent-broker) below.

## The server

| Way | Where | Use it for |
|---|---|---|
| Docker Compose | [`deploy/docker/`](https://github.com/morandeirachema/PAMv2/tree/main/deploy/docker) | One host, with a hardened PostgreSQL |
| Kubernetes manifests | [`deploy/k8s/`](https://github.com/morandeirachema/PAMv2/tree/main/deploy/k8s) | A cluster, with plain manifests and Kustomize |
| Helm chart | [`deploy/helm/pamv2/`](https://github.com/morandeirachema/PAMv2/tree/main/deploy/helm/pamv2) | A cluster, with values |
| Terraform | [`deploy/terraform/`](https://github.com/morandeirachema/PAMv2/tree/main/deploy/terraform) | The same, driven from Terraform |
| Virtual appliance | [`deploy/ova/`](https://github.com/morandeirachema/PAMv2/tree/main/deploy/ova) | A lab without containers: one importable VM |

Each directory has a README with the details; [`deploy/README.md`](https://github.com/morandeirachema/PAMv2/blob/main/deploy/README.md) says how
to choose between them and what every one of them needs.

**Docker Compose**

```bash
cd deploy/docker
cp .env.example .env      # fill PAM_MASTER_KEY, PAM_API_KEY, POSTGRES_PASSWORD
docker compose up --build
```

**Kubernetes.** The manifests declare a CloudNativePG `Cluster`, so install that operator
first. To bring your own PostgreSQL instead, apply the individual manifests you want rather
than the whole directory. Apply the directory with `-k`, not `-f`: `-f` would also apply the
example secret with its placeholder values.

```bash
kubectl apply -f deploy/k8s/namespace.yaml
kubectl -n pamv2 create secret generic pam-secrets \
  --from-literal=PAM_MASTER_KEY=... --from-literal=PAM_API_KEY=... \
  --from-literal=PAM_BREAK_GLASS_KEY_HASH=... --from-literal=PAM_DATABASE_URL=postgres://...
kubectl apply -k deploy/k8s/
```

**Helm**

```bash
helm install pamv2 deploy/helm/pamv2 -n pamv2 \
  --set secret.existingSecret=pam-secrets \
  --set image.digest=sha256:...        # pin the image by digest
```

The chart expects the secret to exist in that namespace, and installs no PostgreSQL.

**Virtual appliance.** `deploy/ova/build.sh` builds a Debian VM with PostgreSQL and the server,
with QEMU and no root. No secret is baked in: the vault key, the administrator key, the
database password and the SSH host keys are generated on first boot.

Secrets can also come from [SOPS](https://github.com/morandeirachema/PAMv2/tree/main/deploy/k8s/sops),
the External Secrets Operator, or CyberArk Conjur. Before PAMv2's first
release these names were `pamv1`; [deploy/UPGRADING.md](https://github.com/morandeirachema/PAMv2/blob/main/deploy/UPGRADING.md)
says how an existing deployment moves, or keeps them.

### The image and how to verify it

The manifests pin `ghcr.io/morandeirachema/pamv2:0.4.2`. It is signed without a long-lived key
and carries an SBOM and build provenance, and anyone can check both:

```bash
cosign verify \
  --certificate-identity https://github.com/morandeirachema/PAMv2/.github/workflows/release.yml@refs/tags/v0.4.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/morandeirachema/pamv2@sha256:10720c4ac7ad77e98d39754a83b4eea011a825a8009facc72a521c271fab5db3
gh attestation verify oci://ghcr.io/morandeirachema/pamv2@sha256:10720c4ac7ad77e98d39754a83b4eea011a825a8009facc72a521c271fab5db3 \
  --repo morandeirachema/PAMv2
```

A tag can be pushed again and a digest cannot, so pin the digest. Each release's is in the
[changelog](https://github.com/morandeirachema/PAMv2/blob/main/CHANGELOG.md) and on its release
page. The predecessors' images (`ghcr.io/morandeirachema/pamv1`, up to 0.0.82) are signed by
PAMv1's own workflow and are kept only for reference.

## The agent broker

The agent broker runs in `pam-server`, which starts it when its policy file is set
(`PAM_POLICY_FILE`): every way above but the appliance can turn it on. Its MCP front door
listens on `:8081` (`PAM_AGENT_BROKER_LISTEN_ADDR`), apart from its console and API, which are
the server's, under `/agents/`.

| Way | How |
|---|---|
| Docker Compose | In `deploy/docker/docker-compose.yml`, uncomment its port and its policy mount, and set `PAM_POLICY_FILE` |
| Kubernetes manifests | Mount its policy and expose `8081`: the commented lines in `deploy/k8s/deployment.yaml`, `service.yaml` and `networkpolicy.yaml` |
| Helm | `--set agentBroker.enabled=true --set-file agentBroker.policy=policy.yaml` |
| Terraform | `agent_broker_policy` |

[`deploy/agent-broker/README.md`](https://github.com/morandeirachema/PAMv2/blob/main/deploy/agent-broker/README.md)
has what it adds to a deployment, a checklist before agents use it, its example policy and
issuers, and the Sigma rules for its audit stream.

Until PAMv2's Phase 7 it was a program of its own, `pam-broker`, with its own image
(`ghcr.io/morandeirachema/pamv2-broker`, last published with v0.1.0) and its own manifests. A
deployment of it moves as
[UPGRADING.md](https://github.com/morandeirachema/PAMv2/blob/main/deploy/UPGRADING.md) says,
under "Phase 7, step 4".

## Before you call it deployed

- [ ] **TLS.** Give the program a certificate (`PAM_TLS_CERT`, `PAM_TLS_KEY`) and set
  `PAM_REQUIRE_HTTPS=true` so it refuses to start without one; or put it behind a proxy that
  terminates TLS, and leave that setting off, because it demands the program's own certificate.
- [ ] **Pin target host keys.** `PAM_SSH_KNOWN_HOSTS` makes the gateway refuse a target whose SSH
  host key it does not know.
- [ ] **Archive the audit chain's signed head.** The trail is chained always; fetch
  `GET /api/audit/head` on a schedule and keep it somewhere else, because only an archived head
  catches a trail whose newest rows were deleted.
- [ ] **Use PostgreSQL 19.** The compose file does. A data volume left by 17 or 18 is refused
  by the 19 image and moves by dump and restore, described in the
  [Docker notes](https://github.com/morandeirachema/PAMv2/blob/main/deploy/docker/README.md#upgrading-from-postgresql-17-or-18).
- [ ] **Back up both the database and the key**, separately. See [Operations](Operations).
- [ ] **Read the self-audits** linked from [Security Model](Security-Model) before trusting it with
  anything.

Next: [Configuration](Configuration).
