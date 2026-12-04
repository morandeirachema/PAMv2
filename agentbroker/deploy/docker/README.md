# PAMvMCP on Docker

The supported way to run PAMvMCP is as a container, here with Compose and a hardened
PostgreSQL, or on [Kubernetes](../k8s/README.md).

```bash
cd deploy/docker
cp .env.example .env
docker run --rm ghcr.io/morandeirachema/pamvmcp:dev -genkey   # or: go run ./cmd/pamvmcp -genkey
# paste the key into .env as PAM_MASTER_KEY; set PAM_API_KEY and PAM_DB_PASSWORD
$EDITOR policy.yaml command-deny.txt                            # your policy and deny list
docker compose up --build
```

- Console and REST: `http://localhost:8080/` (sign on with `PAM_API_KEY`).
- MCP front door for agents: `http://localhost:8443/mcp`.
- Health: `docker compose ps` shows the HEALTHCHECK; `curl localhost:8080/healthz`.

What the compose file does on purpose:

- PostgreSQL accepts `scram-sha-256` only, logs connections, runs read-only with a tmpfs,
  drops every capability it does not need.
- `pamvmcp` runs as `nonroot` on a distroless image with no shell, read-only filesystem, no
  new privileges, no capabilities. It migrates the database at start.
- The two listeners are two published ports so you can firewall them apart. In production,
  terminate TLS in front (or set `PAM_TLS_CERT`/`PAM_TLS_KEY` and mount the pair) and set
  `PAM_REQUIRE_HTTPS=true`.
- `PAM_MASTER_KEY` is the vault's root key and is **not** in the database. Back it up
  separately; losing it loses every credential.
