# Test run — 2026-12-12, the Mac mini (Apple M4, arm64)

Two things were run on the Mac mini against `main` at `239d9945` ("Docs: every CI job run on a
Mac, all pass"): every job of `.github/workflows/ci.yml`, which proves the shipped Phases 0 to
13, and then what [MAC-MINI.md](MAC-MINI.md) lists for Phase 15, on real software. **Result:
every CI job passes; the Phase 15 runs found three defects**, each fixed on the branch that
carries this file, with a test that fails without the fix, and the fixed build was run through
the same scenarios again. This file is the record of the run. It is dated and is not a living
document.

Machine: macOS 27.2, Apple M4, Go 1.27.5 (what CI's `setup-go` with `check-latest` installs;
`go.mod` names 1.27.4), node v26.14.0, Docker 29.8.2 through OrbStack (already on the machine).

## 1. The CI jobs, on `main`

| CI job | Step | Result |
|---|---|---|
| `test` | `gofmt`, `go vet`, `staticcheck`, both `gosec` gates, `go build`, the windows build, the console, `archgen` drift, the fuzz smoke | pass |
| `test` | `govulncheck` with the reached-vs-accepted check | pass under Go 1.27.5, with the warning that `GO-2026-6909` is accepted but no longer reported; **under Go 1.27.4, the `go.mod` toolchain and the build images', six standard-library advisories are reached** (finding EF, Phase 14) |
| `test` | `go test -race -coverpkg=<whole module> ./...` | pass: 93 packages, 0 failed |
| `pkcs11` | `TestPKCS11RoundTrip` against SoftHSM2, in the PKCS#11 image's pinned base | pass |
| `pgstore` | the server's store and `cmd/pam-server` on PostgreSQL 19 | pass: 137 tests and subtests, none skipped |
| `pgstore` | the agent broker's suites (the CI's `-run` list) | pass: 79 tests and subtests, none skipped |
| `docker` | both images, and the boot check with the agent broker on | pass |
| `manifests` | `helm lint`, the three renders, the malformed digest refused, `kubeconform`, both `kustomize` bases | pass: 44 resources, 36 valid, 8 skipped (CRDs) |
| `terraform` | `fmt -check`, `init -backend=false` + `validate` of both modules | pass |
| `sops` | `deploy/k8s/sops/verify.sh` | pass |
| `mssql` | `TestMSSQLLive` (`require`) on SQL Server 2022 | pass: 3 tests |

Coverage as the `test` job prints it: 77.4% in all, 82.2% without the pgstore packages, 79.5%
for `internal/agents/`; the `pgstore` job measures 83.6% of `internal/store/pgstore`.

## 2. Phase 15, on real software

| Box ([MAC-MINI.md](MAC-MINI.md)) | What was run | Result |
|---|---|---|
| §6 the upgrade | the release image `ghcr.io/morandeirachema/pamv2:0.1.1` (amd64, emulated) with the agent broker, populated through its API: `Alice` (admin, TOTP), `Bob`, `Carol`, a second account `bob` written into `users` as an older deployment could hold it, an SSH target with a vaulted password, grants for `Alice`, `Bob`, `bob` and an agent, the agent `deploy-bot` owned by `Alice`; then `main` on the same database | the clash refuses the start (`users: Bob, bob; target_grants`), `-one-name` lists it, `-keep Bob` deletes the other account and its grant, `main` starts with 0082–0089 and `broker/0057`; tokens sign in as `alice`, `bob`, `carol` (the dropped one's: 401); the agent's `ssh_exec` runs under a rule naming `Alice`. **Defect 1**: Alice's codes refused with `decryption failed` |
| §6 OpenSSH | OpenSSH 10.5p1, `PAM_PROXY_PUBLICKEY_LOGIN=true`, keys registered through `POST /api/me/ssh-keys` | `ed25519` and RSA 3072 sign in and run `id` on the target (sessions recorded); `PubkeyAcceptedAlgorithms=ssh-rsa`: the proxy does not offer the algorithm, refused; an unregistered key: refused, unrecorded |
| §6 SCIM | — | not run: needs an Entra ID or Okta tenant |
| §1 `verify` | SQL Server 2022 CU28 with a certificate of its own (a test CA) | the three live tests pass; with another CA, `certificate signed by unknown authority` |
| §1 `strict` | the same, with the certificate issued for the container's host name | not proven: SQL Server on Linux closes every TDS 8.0 connection with error 17821, a known issue of the server; allowing TLS 1.3 crashed it under emulation |
| §4 per-call tokens | kind v0.33.0 (Kubernetes v1.37.0, audit log at `Metadata`), the target RBAC example, the cluster registered as a `k8s` target of `pam-server` | steps 1, 2 pass (the second with the command corrected); **defect 2** at step 3: `cannot create credential`; on the fixed build, steps 3–5 pass: `k8s.token_issued` names the call and the `jti`, the cluster's log shows the `list` as `pamv2-agent-tools` with that `jti`, a token of the same request is `Unauthorized` after ten minutes |
| §5 a v0.1.0 database becomes the one | `ghcr.io/morandeirachema/pamv2-broker:0.1.0` populated (a person, an agent, a target, calls), then `pam-server -merge-people`, `-confirm` | **defect 3**: the start fails with `wrong master key?` on its `v1:` keys; after `pam-server -rewrap` it starts, inventory and trail joined, both trails verify |
| §5 a database beside a server | the procedure as written (the last `pam-broker`, built from `6aceef39`), then the procedure rewritten with `pam-server` alone, on a fresh v0.1.0 database and a server database of `main` | as written, it cannot be followed (the people check stops `pam-broker` at start and at `-rewrap`; the dump misses `broker/` history); rewritten, it runs end to end. Open: the agent broker's chain from before the move answers 409 on `before` (its keys share the server's names) |

## 3. The defects, and their fixes

1. **A second factor enrolled under capitals stopped opening after the upgrade.** The TOTP secret
   is sealed with AAD `mfa:<name>`, and migration 0083 renamed `Alice`'s row to `alice`. Every
   code was refused, at the console, the proxy's per-session MFA and `POST /api/mfa/verify`, and
   `-rotate-kek` stopped at the row. Fixed: 0083 keeps the spelling (`mfa_enrollments.sealed_as`,
   and 0090 adds the column to a database that ran the earlier 0083), `store.MFASecretAAD`
   opens with it only when it is a spelling of the same person, and an enrolment or a KEK
   rotation seals under the one name and clears it. Tests: `auth.TestVerifySecondFactorSealedAs`
   (a real vault), `maint.TestRotateVaultKEKReseal`, `pgstore.TestOneNamePerPersonFromBefore`
   (extended), `pgstore.TestSealedAsAfterAnEarlier0083`, and the store contract.
2. **`pam-server` could not keep a `k8s_token_request` credential**: the one inventory's own list
   of the agent broker's kinds lacked it, and `TestKubernetesTokenPerCall` runs over the agent
   broker's memory store. Fixed: the list is `store.CredKinds`; the store contract's
   `credentialKinds` creates one of each over every store, the server's inventory included.
3. **A v0.1.0 database's `v1:` keys stopped the start with "wrong master key?"**: fixed in
   `keycustody.Ensure`, which names `pam-server -rewrap` (`keycustody.TestAV1KeyNamesRewrap`), and
   the upgrade guide gains the step.

And one test fixed: the PostgreSQL contract suite truncated a list of tables kept by hand, which
missed the newer ones, so it failed on a second run on one database (CI's is new every time). It
now truncates every table of the server's schema but its migration history.

## 4. How this run differed from CI

- **Ports**: PostgreSQL on `127.0.0.1:55432`, SQL Server on `127.0.0.1:51433`, the deployments on
  `127.0.0.1:580xx`/`581xx`, the proxy on `127.0.0.1:52222`.
- **Go 1.27.5** put first on `PATH` for the gates and the tests, as CI's `setup-go` does; the tools
  were built with it (built with the system's Go 1.26.8, `govulncheck` cannot load the module).
- **amd64 images under emulation**: SQL Server, and the v0.1.1 and v0.1.0 release images.
- **helm, terraform and SoftHSM2** ran in containers; the Docker client used a scratch
  `DOCKER_CONFIG` with no credential helper.

## 5. What was installed, and how it was removed

The rule for the run: anything installed is removed after it. Homebrew was not used.

| Installed | Where | Removed by |
|---|---|---|
| `staticcheck`, `govulncheck`, `gosec` (latest and v2.30.0), `kubeconform` v0.8.0, `kustomize` v5.8.3, `sops` v3.13.3, `age` v1.3.2, `kind` v0.33.0, a small TOTP generator | the session's scratch folder, with its own `GOMODCACHE`, `GOCACHE` and `GOBIN` | deleting the scratch folder |
| Go toolchains 1.27.4 and 1.27.5, the module's dependencies, the pre-retirement commit's source | the same scratch folder | the same |
| Go toolchain 1.27.4 and 15 module files fetched by a first `go test` before the scratch cache was set up | `~/go/pkg/mod` | `rm -rf` of those paths |
| Docker images (PostgreSQL 19, SQL Server 2022, the v0.1.1 and v0.1.0 release images, OpenSSH server, kind's node, alpine/helm, terraform, golang trixie, the images built here), containers, networks, the kind cluster | OrbStack | `kind delete cluster`, `docker rm -f -v`, `docker network rm`, `docker rmi`, `docker builder prune -af` |
| A kubeconfig, test certificates and keys, SSH keys, logs | the scratch folder | deleting it |

State restored: OrbStack stopped again, as it was; `~/.docker/config.json`'s `currentContext` set
back to `desktop-linux` (starting OrbStack switches it); Docker with no image, container, volume
or build cache, as before.
