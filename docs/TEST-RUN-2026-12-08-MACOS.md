# Local test run — 2026-12-08, macOS (Apple M4, arm64)

Every job of `.github/workflows/ci.yml` was run on a developer Mac against commit
`854466db` ("Tier 15: BeyondTrust's December changelogs read, five rows"), to check
that the whole CI passes outside GitHub's runners. **Result: all eight jobs pass.**
Nothing was changed in the code. This file is the record of the run. It is dated and is
not a living document.

Machine: macOS 27.2.1, Apple M4 (10 cores, 16 GB), Go 1.27.4 (the toolchain `go.mod`
names), node v26.14.0, Docker 29.8.2 through OrbStack (already on the machine).

## 1. Results, job by job

| CI job | Step | Result |
|---|---|---|
| `test` | `gofmt -l .` | pass, nothing listed |
| `test` | `go vet ./...` | pass |
| `test` | `staticcheck ./...` (latest) | pass |
| `test` | `govulncheck` (latest), the CI's reached-vs-accepted check | pass: no advisory reached |
| `test` | `gosec` latest, the server's tree (`-exclude=G104,G115,G306 -exclude-dir=agents`) | pass |
| `test` | `gosec` v2.30.0, `internal/agents/...` (`-exclude=G104,G115`) | pass |
| `test` | `go build ./...` | pass |
| `test` | `pam-agent` for windows/amd64, plus `go vet` of the probe packages | pass |
| `test` | console: `go test ./internal/web/ -run TestConsole` with node | pass |
| `test` | `go run ./cmd/archgen`, then a diff of `docs/ARCHITECTURE-DIAGRAMS.md` | pass, no drift |
| `test` | fuzz smoke: `FuzzParsePreLogin`, `FuzzParseSQLBatch`, `FuzzParseRPC`, `FuzzSFTPInspector`, 3000 execs each | pass |
| `test` | `go test -race -coverpkg=<whole module> ./...` | **pass: 99 packages ok, 0 failed** |
| `pkcs11` | `go test -tags pkcs11 ./internal/vault/ -run PKCS11` against SoftHSM2 | pass (`TestPKCS11RoundTrip`) |
| `pgstore` | `./internal/store/pgstore/ ./cmd/pam-server/` against PostgreSQL 19, `-race -p 1` | **pass: 135 tests, 0 failed, 0 skipped** |
| `pgstore` | the agent broker's Postgres suites (database `pam_agents`, the CI's `-run` list) | **pass: 78 tests, 0 failed, 0 skipped** |
| `docker` | `docker build` of `deploy/docker/Dockerfile` | pass |
| `docker` | `docker build` of `deploy/docker/Dockerfile.pkcs11` | pass |
| `docker` | boot check: `-healthcheck`, `/agents/healthz`, MCP door `POST /mcp` = 401, `/api/targets` on 8081 = 404, `mcp listening` logged | pass |
| `manifests` | `helm lint deploy/helm/pamv2` | pass (one INFO: an icon is recommended) |
| `manifests` | `helm template`: defaults, everything on, image digest; a malformed digest is refused | pass |
| `manifests` | `kubeconform` over `deploy/k8s` and the three renders | pass: 44 resources, 36 valid, 0 invalid, 8 skipped (CRDs) |
| `manifests` | `kustomize build` of both bases; no placeholder in the workload base, sealed values in the secrets base | pass: 4 resources, 3 valid, 1 skipped |
| `terraform` | `terraform fmt -check -recursive deploy/terraform` | pass |
| `terraform` | `init -backend=false` + `validate` of `deploy/terraform` and `deploy/terraform/cloud-postgres` | pass, both valid |
| `sops` | `deploy/k8s/sops/verify.sh` | pass: the example seals and round-trips |
| `mssql` | `TestMSSQLLive` in `internal/agents/mssqlexec` and `internal/agents/api`, SQL Server 2022 | **pass: 3 tests, 0 failed** |

Coverage, as the CI's `coverage summary` step prints it:

| Scope | Coverage |
|---|---|
| total, as measured by the `test` job | 77.6% |
| excluding the pgstore packages | 82.2% |
| the pgstore packages alone (no database in that job) | 0.6% |
| `internal/agents/` alone | 79.7% |
| `internal/store/pgstore`, measured by the `pgstore` job | 83.3% |

## 2. How this run differed from CI

The commands are the CI's. Only where they run changed:

- **Ports.** The databases were published on loopback ports that cannot collide with
  anything on the Mac: PostgreSQL on `127.0.0.1:55432`, SQL Server on `127.0.0.1:51433`,
  the booted image on `127.0.0.1:58080`/`58081`. The connection strings in the tests'
  environment variables were changed to match.
- **SQL Server** ran as a `linux/amd64` container under emulation, since there is no arm64
  image of SQL Server 2022.
- **PKCS#11.** SoftHSM2 was installed inside a throwaway `golang:1.27-trixie` container (the
  PKCS#11 image's pinned base) with the repository mounted read-only, not on the Mac. The
  module was `/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so`.
- **helm and terraform** ran from their official images (`alpine/helm:3`,
  `hashicorp/terraform:1.16.6`), not installed on the Mac. `terraform init` ran on a copy of
  `deploy/` inside the container, so no `.terraform/` or lock file was written to the
  repository.
- **Docker client configuration.** `~/.docker/config.json` names the Docker Desktop
  credential helper, which is not installed, so pulls failed with it. The run used a
  temporary `DOCKER_CONFIG` with no credential helper and OrbStack's `buildx` plugin, and
  selected OrbStack per command (`DOCKER_CONTEXT=orbstack`).

Problems on the way, none of them in the repository:

1. The first `docker build` timed out loading Docker Hub metadata, and the next attempt hit a
   macOS Keychain error from `docker-credential-osxkeychain`. Exposing only the `docker`
   binary on `PATH`, so that no credential helper was found, fixed both.
2. The first manifests and Terraform pass failed because of mistakes in the local script
   (zsh does not split a command held in a variable; the Terraform image's entrypoint is
   `terraform`, not a shell; `-lockfile=readonly` is not in CI and there is no committed lock
   file). Once the script was fixed they passed, as recorded above.

## 3. What was installed, and how it was removed

The rule for the run: anything installed is listed here and removed after the tests.
Homebrew was not used. Its formula and cask lists are identical before and after the run.

| Installed | Where | Why | Removed by |
|---|---|---|---|
| `staticcheck`, `govulncheck`, `gosec` (latest and v2.30.0), `kubeconform` v0.8.0, `kustomize` v5.8.3, `sops` v3.13.3, `age` v1.3.2 | session scratch folder, with their own `GOMODCACHE`/`GOCACHE` (the older copies in `~/go/bin` were not used or touched) | the CI's gates | deleting the scratch folders |
| Go toolchain go1.27.4 | `~/go/pkg/mod/golang.org/toolchain@…` (auto-downloaded because `go.mod` names it) | build and test | `rm -rf` of that directory |
| 19 Go modules (aws-sdk-go-v2 and its parts, smithy-go, go-mssqldb, civil, sqlexp, decimal) | `~/go/pkg/mod` and `~/go/pkg/mod/cache/download` | the module's dependencies | `rm -rf` of each directory created on 2026-12-08, and the download-cache files dated that day |
| Go build cache entries | `~/Library/Caches/go-build` | compiling | files dated 2026-12-08 deleted (see the note below) |
| Docker images: `postgres:19`, `mcr.microsoft.com/mssql/server:2022-latest`, `golang:1.27-alpine` and `golang:1.27-trixie` (pinned digests), `alpine/helm:3`, `hashicorp/terraform:1.16.6`, and the built `pamv2:ci` and `pamv2:ci-pkcs11` | OrbStack | the databases, image builds, helm, terraform | `docker rm -f -v` of the containers, `docker rmi` of every image, `docker builder prune -af` |
| softhsm2 (apt) | inside a `--rm` container only | the `pkcs11` job | gone with the container |

State restored afterwards:

- **Docker (OrbStack):** 0 images, 0 containers, 0 volumes, 0 build cache, as before the run.
- **OrbStack** was stopped before the run. It was started for the run and stopped again.
- **Docker CLI context.** Starting OrbStack switched `currentContext` in `~/.docker/config.json`
  from `desktop-linux` to `orbstack`. It was set back to `desktop-linux`.
- **Note on the Go build cache.** Go refreshes the modification time of every build-cache entry
  it uses, so "files dated today" also matched entries that existed before the run. As a result
  the whole build cache was emptied (about 2.2 GB). Nothing is lost: it is a cache, and Go
  rebuilds it on the next build.
