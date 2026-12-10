# Deploying the server

Every supported way to run `pam-server`, and how to choose between them. All of
it is infrastructure as code: nothing here asks you to click through a console
or apply something by hand that is not in a file.

The agent broker runs in `pam-server`, turned on by its policy file (`PAM_POLICY_FILE`): the
Docker Compose file, the Kubernetes manifests, the Helm chart and the Terraform module each say
how. Its policy, issuers and detection examples are in
[`deploy/agent-broker/`](agent-broker/README.md); `pam-broker`, which deployed it alone,
is retired since PAMv2's Phase 7 ([upgrading](UPGRADING.md#phase-7-step-4-one-binary)).

## At a glance

| Option | Choose it when | You get | Start here |
|---|---|---|---|
| **Local demo** | You want to see it in a minute | One process, an in-memory store, nothing kept | [The root README](../README.md) |
| **Docker Compose** | One host, or a first real look | `pam-server`, a hardened PostgreSQL 19 and the desktop gateway | [`docker/`](docker/README.md) |
| **Virtual appliance** | You want a VM to import, with no container runtime | A Debian image with everything inside; its secrets are made on first boot | [`ova/`](ova/README.md) |
| **Helm chart** | A cluster, and you want parameters | The same shapes as the raw manifests, from `values.yaml` | [`helm/pamv2/`](helm/pamv2/README.md) |
| **Kubernetes manifests** | A cluster, and you want to read every line you apply | Plain YAML: namespace, deployment, service, network policy, PostgreSQL | [`k8s/`](k8s/README.md) |
| **Terraform** | The cluster's objects must live in state | The namespace, secret, deployment and service as resources, and an example managed database | [`terraform/`](terraform/README.md) |

```mermaid
flowchart TB
    q1{"Just looking?"} -- "yes" --> demo["Local demo<br/>no database"]
    q1 -- "no" --> q2{"A Kubernetes cluster?"}
    q2 -- "no, one machine" --> q3{"Containers on it?"}
    q3 -- "yes" --> compose["Docker Compose"]
    q3 -- "no, a VM" --> ova["Virtual appliance"]
    q2 -- "yes" --> q4{"How do you manage it?"}
    q4 -- "Helm releases" --> helm["Helm chart"]
    q4 -- "GitOps over plain YAML" --> k8s["Kubernetes manifests<br/>with SOPS and Flux"]
    q4 -- "Terraform state" --> tf["Terraform"]
```

## What every deployment needs

Three values, whichever option you pick. Two of them are generated, not invented.

| Value | What it is | How to make it |
|---|---|---|
| `PAM_MASTER_KEY` | The vault's root key. It is never in the database: back it up apart from it, because without it every stored secret is unreadable | `pam-server -genkey` |
| `PAM_API_KEY` | The bootstrap administrator's key, 16 characters or more | `openssl rand -base64 24` |
| `PAM_DATABASE_URL` | A PostgreSQL database the server owns. It creates and migrates its own schema at start | Compose and the appliance bring one; a cluster uses [CloudNativePG](k8s/postgres-cnpg.yaml) or a [managed database](terraform/cloud-postgres/) |

Everything else has a default. The full list of settings, grouped and commented,
is [`docker/.env.example`](docker/.env.example) and its Kubernetes twin
[`k8s/configmap.example.yaml`](k8s/configmap.example.yaml); the
[administrator guide](../docs/ADMIN-GUIDE.md#4-configuration-reference) explains
each one.

## Where the secrets come from

| Source | For | Read |
|---|---|---|
| A `.env` file | Compose on one host | [`docker/`](docker/README.md) |
| A Kubernetes Secret, encrypted in the repository with SOPS | GitOps: the secret lives in git as ciphertext and Flux decrypts it | [`k8s/sops/`](k8s/sops/README.md) |
| CyberArk Conjur, read at start | Sites that already keep bootstrap secrets in Conjur | [`k8s/conjur/`](k8s/conjur/README.md) |
| An external key-encryption key (Vault Transit, AWS KMS, an HSM over PKCS#11) | Keeping the key that wraps the vault's data keys outside the server | [Administrator guide, §8](../docs/ADMIN-GUIDE.md#8-break-glass-procedure) |

The other direction, PAMv2 as the *source* of a workload's secret, is
[`k8s/eso/`](k8s/eso/README.md).

A key that leaks is found by its shape: [`secret-scanning/gitleaks.toml`](secret-scanning/gitleaks.toml)
holds rules for PAMv2's bearer prefixes (`pamt_` a person's token, `pama_` an agent's key,
`pamd_` a delegation), to add to the scanner your repositories and pipelines already run.

## What is checked on every change

CI runs these against the files in this directory, so a broken manifest fails
there and not at apply time:

- the Docker image builds;
- `helm lint`, and the chart rendered with defaults and with everything switched on;
- `kubeconform` over the raw manifests and both renders;
- `terraform fmt` and `terraform validate` on both modules;
- the SOPS example really is encrypted and decrypts with its demo key.

What CI cannot check is a real cluster, a real cloud account or a real
hypervisor. Each README says what was and was not run for real, and
[EXTERNAL-INFRA-GAPS](../docs/EXTERNAL-INFRA-GAPS.md) lists all of it in one place.

## Status

Alpha, for learning: not production-hardened and not audited by an outside
party. The manifests here pin `ghcr.io/morandeirachema/pamv2:0.1.1`, PAMv2's latest release;
the [deployment page of the wiki](../wiki/Deployment.md) shows how to verify its signature. A
deployment made from these files before that release used PAMv1's names (namespace, chart,
image, appliance): [UPGRADING.md](UPGRADING.md) says what to rename and what keeps its name.

The server's own, smaller agent broker and its example policy are gone since PAMv2's
Phase 5: the server runs the agent broker, whose example policy is
[`deploy/agent-broker/policy.example.yaml`](agent-broker/policy.example.yaml).
