# The agent broker on Docker

> 🧭 Since PAMv2 this tree is `agentbroker/` in the PAMv2 repository, and the image builds with the repository root as its context.

One host, two containers: The agent broker and a hardened PostgreSQL. For a cluster, use
the [Kubernetes manifests](../k8s/README.md).

## At a glance

| | |
|---|---|
| **Starts** | `pam-broker` (distroless, non-root) and PostgreSQL 19 |
| **Listens on** | `:8080` administration: REST and the console. `:8443` the MCP front door for agents |
| **You provide** | Three values in `.env`, a policy and a command deny list |
| **Image** | Built here, from the repository root. The published one is `ghcr.io/morandeirachema/pamv2-broker` |
| **Keeps** | The database in the `pamvmcp-db` volume. The vault key is in `.env` and nowhere else |

```mermaid
flowchart LR
    ag["AI agents"] -- ":8443 /mcp" --> p["pam-broker<br/>read-only, no capabilities"]
    hu["People"] -- ":8080" --> p
    p --> db[("PostgreSQL 19<br/>scram-sha-256 only")]
    f["policy.yaml<br/>command-deny.txt"] -. "mounted read-only" .-> p
    db --- v["volume pamvmcp-db"]
```

## Run it

From the root of a PAMv2 clone:

```bash
cd agentbroker/deploy/docker
cp .env.example .env
(cd ../.. && go run ./cmd/pam-broker -genkey)   # or, once the image is built: docker compose run --rm pam-broker -genkey
# paste the key into .env as PAM_MASTER_KEY; set PAM_API_KEY (16 characters or more) and PAM_DB_PASSWORD
$EDITOR policy.yaml command-deny.txt         # your policy and deny list
docker compose up --build
```

| Then | |
|---|---|
| Sign on to the console | `http://localhost:8080/`, with `PAM_API_KEY` |
| Point an agent at it | `http://localhost:8443/mcp` ([manual, §9](../../docs/MANUAL.md#9-connecting-an-mcp-client)) |
| Check it is healthy | `docker compose ps`, or `curl localhost:8080/healthz` |

## The files

| File | What it is |
|---|---|
| `docker-compose.yml` | The two services and their hardening |
| `Dockerfile` | The image: a static binary on a distroless base, built with the repository root as context |
| `.env.example` | The three values you must set. Copy it to `.env`, which is never committed |
| `policy.yaml` | The policy the stack mounts. Edit it; the [manual, §7](../../docs/MANUAL.md#7-policy) explains every key |
| `command-deny.txt` | The command deny list the stack mounts |

## What the stack does on purpose

- **PostgreSQL** accepts `scram-sha-256` only, logs every connection, runs with a
  read-only root filesystem and keeps only the capabilities it needs.
- **`pam-broker`** runs as `nonroot` on an image with no shell, with a read-only
  filesystem, no new privileges and no capabilities. It migrates the database
  when it starts.
- **Two published ports**, so that you can firewall agents and people apart.
- **`PAM_MASTER_KEY` is not in the database.** Back it up separately: losing it
  loses every credential, and a database backup alone restores nothing readable.

## Before agents use it

- [ ] TLS: terminate it in front, or set `PAM_TLS_CERT` and `PAM_TLS_KEY` and mount the pair; then `PAM_REQUIRE_HTTPS=true`.
- [ ] `:8080` is not reachable from where agents run.
- [ ] `policy.yaml` is yours, not the one shipped.
- [ ] `.env` is readable by you alone, and the master key is backed up elsewhere.

## Upgrading the database image

A data volume written by PostgreSQL 17 or 18 does not start under 19: move it by
dump and restore, as for the server
([procedure](../../../deploy/docker/README.md#upgrading-from-postgresql-17-or-18)).
The volume is mounted at `/var/lib/postgresql`, which the 18 and later images
require.

## Limits

Alpha. CI builds this image on every change (`broker-image`); it does not start
the stack. Starting it for real is one of the things listed in
[MAC-MINI.md](../../MAC-MINI.md).
