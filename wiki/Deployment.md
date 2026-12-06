# Deployment

The two programs deploy separately today. Everything below is in the repository as code; none
of it asks you to click through a console.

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

Terraform drives the same Kubernetes deployment as code. The agent broker offers Docker Compose
and Kubernetes manifests.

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

The manifests pin `ghcr.io/morandeirachema/pamv2:0.1.0`. It is signed without a long-lived key
and carries an SBOM and build provenance, and anyone can check both:

```bash
cosign verify \
  --certificate-identity https://github.com/morandeirachema/PAMv2/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/morandeirachema/pamv2@sha256:09b30e508dc604bfb7d48127f8c257aeebe587574560e4caa8baf7f975d41ffd
gh attestation verify oci://ghcr.io/morandeirachema/pamv2@sha256:09b30e508dc604bfb7d48127f8c257aeebe587574560e4caa8baf7f975d41ffd \
  --repo morandeirachema/PAMv2
```

A tag can be pushed again and a digest cannot, so pin the digest. Each release's is in the
[changelog](https://github.com/morandeirachema/PAMv2/blob/main/CHANGELOG.md) and on its release
page. The predecessors' images (`ghcr.io/morandeirachema/pamv1`, up to 0.0.82) are signed by
PAMv1's own workflow and are kept only for reference.

## The agent broker

| Way | Where |
|---|---|
| Docker Compose | [`agentbroker/deploy/docker/`](https://github.com/morandeirachema/PAMv2/tree/main/agentbroker/deploy/docker) |
| Kubernetes manifests | [`agentbroker/deploy/k8s/`](https://github.com/morandeirachema/PAMv2/tree/main/agentbroker/deploy/k8s) |

[`agentbroker/deploy/README.md`](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/deploy/README.md) has what both need, a checklist
before agents use it, and the Sigma rules for its audit stream.

The manifests pin `ghcr.io/morandeirachema/pamv2-broker:0.1.0`, signed and attested like the
server's image (verify it the same way, with its own digest from the changelog). Compose builds
the image from source instead; to run your own build on Kubernetes, push it to your registry
and set the image in the manifests. The build context is the repository root:

```bash
docker build -f agentbroker/deploy/docker/Dockerfile -t <your-registry>/pamv2-broker:dev .
```

**Docker Compose**

```bash
cd agentbroker/deploy/docker
cp .env.example .env      # fill PAM_DB_PASSWORD, PAM_API_KEY, PAM_MASTER_KEY
docker compose up --build # console and API on :8080, the MCP front door on :8443
```

**Kubernetes**

```bash
kubectl apply -k agentbroker/deploy/k8s
kubectl -n pamv2-broker create secret generic pam-broker-secrets \
  --from-literal=PAM_MASTER_KEY=... --from-literal=PAM_API_KEY=... \
  --from-literal=PAM_DATABASE_URL=postgres://...
```

The example secret in that directory is not applied, on purpose, and the manifests do not
include PostgreSQL: bring your own. See the directory's
[README](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/deploy/k8s/README.md).

The image is distroless and runs as a non-root user with no shell. Its health check is the
binary's own `-healthcheck` flag.

## Before you call it deployed

- [ ] **TLS.** Give each program a certificate (`PAM_TLS_CERT`, `PAM_TLS_KEY`) and set
  `PAM_REQUIRE_HTTPS=true` so it refuses to start without one; or put it behind a proxy that
  terminates TLS, and leave that setting off, because it demands the program's own certificate.
- [ ] **Pin target host keys.** `PAM_SSH_KNOWN_HOSTS` makes the gateway refuse a target whose SSH
  host key it does not know.
- [ ] **Turn on the audit chain.** For the server, set `PAM_AUDIT_HMAC_KEY`. The agent broker chains
  its tool-call trail whenever the MCP front door is on.
- [ ] **Use PostgreSQL 19.** Both compose files do. A data volume left by 17 or 18 is refused
  by the 19 image and moves by dump and restore, described in the
  [Docker notes](https://github.com/morandeirachema/PAMv2/blob/main/deploy/docker/README.md#upgrading-from-postgresql-17-or-18).
- [ ] **Back up both the database and the key**, separately. See [Operations](Operations).
- [ ] **Read the self-audits** linked from [Security Model](Security-Model) before trusting it with
  anything.

Next: [Configuration](Configuration).
