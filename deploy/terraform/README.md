# Terraform

Two modules for sites that keep their infrastructure in Terraform (or OpenTofu)
state. They are independent: use either, or both.

## At a glance

| Module | Provider | Creates | Use it when |
|---|---|---|---|
| [This directory](main.tf) | `hashicorp/kubernetes` 3.x | The namespace, the Secret, the `pam-server` Deployment and its Service: the topology of the [raw manifests](../k8s/README.md), parameterised | The cluster's objects must be in state |
| [`cloud-postgres/`](cloud-postgres/main.tf) | `hashicorp/aws` 6.x | An RDS PostgreSQL instance with its parameter group, the master password kept by AWS Secrets Manager | You want a managed database, on AWS or as a model for another cloud |

```mermaid
flowchart LR
    subgraph m1["This directory · kubernetes provider"]
        ns["Namespace"] --- s["Secret<br/>the three required values"]
        s -.-> d["pam-server Deployment"]
        d --- svc["Service"]
    end
    subgraph m2["cloud-postgres/ · aws provider"]
        rds[("RDS PostgreSQL")] --- sm["Secrets Manager<br/>the generated password"]
    end
    d -- "database_url, which you pass in" --> rds
```

The Kubernetes module requires Terraform 1.8 or later. CI runs `terraform fmt -check` and
`terraform validate` on both; neither is applied to a real cluster or a real
AWS account by this project.

## The Kubernetes module

```bash
cd deploy/terraform
terraform init
terraform apply \
  -var master_key="$(go run ../../cmd/pam-server -genkey)" \
  -var api_key="$(openssl rand -base64 24)" \
  -var database_url='postgres://pam:…@host:5432/pam?sslmode=verify-full'
```

| Variable | Default | |
|---|---|---|
| `master_key` | required | `PAM_MASTER_KEY`, from `pam-server -genkey` |
| `api_key` | required | `PAM_API_KEY`, the bootstrap administrator's key |
| `database_url` | required | `PAM_DATABASE_URL` |
| `break_glass_key_hash` | `""` | SHA-256 of the sealed emergency key; empty leaves break-glass off |
| `image` | `ghcr.io/morandeirachema/pamv2:0.1.0` | Pin a tag or, better, a digest |
| `namespace` | `pamv2` | |
| `replicas` | `1` | |
| `kubeconfig`, `kube_context` | `~/.kube/config`, the current context | |
| `agent_broker_policy` | `""` | The agent broker's policy (YAML). Set, pam-server runs the agent broker in its process, on `agent_broker_port` (`8081`), which the Service exposes |

Outputs: `namespace`, and `service`, the in-cluster host of the portal and API.

> **The state file holds the vault key and the administrator key in clear.**
> Configure an encrypted remote backend with access control before the first
> apply; `main.tf` has an S3 example in a comment. Never use the default local
> `terraform.tfstate` for this module.

Upgrading state made before the move to the provider's `_v1` resource types
takes three `state rm` and three `import` commands, once. They are at the top of
[`main.tf`](main.tf).

## The managed-database module

```bash
terraform -chdir=deploy/terraform/cloud-postgres init
terraform -chdir=deploy/terraform/cloud-postgres apply \
  -var subnet_group_name=… -var 'security_group_ids=["sg-…"]'
```

It is an example to adapt, not something the first module calls. What the
server needs from any database is small: PostgreSQL reachable over TLS, and a
`PAM_DATABASE_URL` with `sslmode=verify-full`.

| Variable | Default | |
|---|---|---|
| `subnet_group_name` | required | Private subnets for the instance |
| `security_group_ids` | required | Allow `5432` from the server's workloads only |
| `name` | `pamv2-pg` | The instance identifier |
| `instance_class` | `db.t3.small` | |
| `allocated_storage` | `20` | GiB |

Outputs: `endpoint`, `database_url` (a template: the password is not in it) and
`master_user_secret_arn`, where RDS keeps the password it generated. Nothing
secret is passed on the command line.

## Limits

Alpha. The Kubernetes module covers the server only: no desktop gateway, no
network policy, no PostgreSQL in the cluster. For those, apply the
[raw manifests](../k8s/README.md) or use the [Helm chart](../helm/pamv2/README.md).
