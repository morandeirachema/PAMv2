# MAC-MINI.md — work that runs on the Mac mini

> 🧭 Since PAMv2 this tree is `agentbroker/` in the PAMv2 repository. Paths and commands here
> are relative to `agentbroker/`, unless they say otherwise; the CI workflow is the
> repository's, `../.github/workflows/ci.yml`, where this tree's jobs are named `broker-…`.

The maintainer builds the agent broker on two machines. The **MacBook** runs Go and node only: no
Docker, no PostgreSQL, no Kubernetes, no SQL Server, by the maintainer's rule. The **Mac mini**
is where everything that needs that software is run. This file is the hand-off between them.
Read `CLAUDE.md` first; this file only lists what is pending here and how to run it.

**State (2026-11-30).** PAMvMCP Phases 0–54 shipped on `main` (v0.1.55; PAMvMCP Phase 54, a review, changes no store; PAMvMCP Phase 53 adds migration `0037_login_browser`, covered by the contract suite's `oauthLogin` case; PAMvMCP Phase 52 adds `0036_signin`, covered by `subjectProof` and `signInState`; PAMvMCP Phase 49 is the review of PAMvMCP Phases 45–48 and changes no store; PAMvMCP Phase 50 adds migration `0034_user_subjects`, covered by the contract suite's `userSubject` case, and `0033` names no file; PAMvMCP Phase 51, the review of PAMvMCP Phase 50, adds `0035_credential_user_issuer`, covered by the `loginIssuer` case); PAMvMCP Phase 44 is the review of
PAMvMCP Phases 31–43 and adds `TestRequesterHangsUpPostgres` to the `broker-pgstore` job (the list in §2),
PAMvMCP Phase 45 changes no store, PAMvMCP Phase 46 adds migration `0030_target_disabled` and
`TestTargetStopAcrossReplicasPostgres` to the same job, PAMvMCP Phase 47 adds migration
`0031_session_user` (the contract suite's `sessionUser` case covers it), and PAMvMCP Phase 48 migration
`0032_oauth_login` (the `oauthLogin` case).
GitHub Actions did not start a job from v0.1.30 (billing) until **2026-11-16**; since 2026-11-18
every CI job is green, the PostgreSQL and SQL Server live suites included. **One item is open
here**, the last box of §1: `PAM_MSSQL_TLS=verify` and `strict` against a real SQL Server, which
CI does not run. CI runs the live suites on every push; the Mac mini is for what CI cannot
settle, and for any tool newer than what the MacBook has (nothing is installed there). CI pins
`gosec` to v2.30.0 for this tree (`../.github/workflows/ci.yml`): a newer one adds rules, so findings from a newer
`gosec` here are new rules to read, not a regression.

When an item below passes, tick it here and note the date. When it fails, fix it in a
follow-up commit (`Phase 42 follow-up: …`) and record it in the repository's root
`CHANGELOG.md`, under the current PAMv2 phase; the `pamvmcp/v0.1.x` tags are not moved.

## 1. PAMvMCP Phase 42 — SQL Server `db_query` (the reason this file exists)

- [x] `api.TestMSSQLLiveDBQuery` passes against a real SQL Server (CI `broker-mssql` job, 2026-11-16).
- [x] `mssqlexec.TestMSSQLLiveQuery` passes against a real SQL Server (CI `broker-mssql` job,
  2026-11-18, after two follow-ups). The live runs found two things the stub could not know: a
  SELECT that reads no table is typed `SELECT WITHOUT QUERY` (now admitted, read as rows), and the
  server compiles a showplan only for what the user may run, so a read_only `UPDATE` is refused at
  plan time by the reader's permissions (229, `db plan: …`) before the type check. Every other
  refused case was refused by type: `SELECT INTO` (read_only), `EXECUTE PROC`, `StmtCond`,
  `CREATE TABLE`, `ASSIGN` (`DECLARE`), `WAITFOR`, `BEGIN TRANSACTION`. Items 1–8 below all ran,
  but for one spelling in item 1: no live test sent a `MERGE` until 2026-11-22, when
  `TestMSSQLLiveQuery` gained one and the `broker-mssql` job passed with it: in read_write the server's
  plan types it `MERGE` and it commits (`MERGE 2`); in read_only it is refused at plan time by the
  reader's permissions (229), like the `UPDATE`.
- [ ] `PAM_MSSQL_TLS=verify` and `strict` against a real SQL Server. CI's `broker-mssql` job runs with
  `require` only, because the container's certificate is its self-signed fallback; `verify` (the
  default) and `strict` (TDS 8.0) are proven only against `mssqltest`. It needs a container with a
  certificate of its own: the last paragraph of this section says how.

The connector was built and proven on the MacBook against `mssqltest`, an in-process TDS server
that proves what the agent broker sends and in what order, but not SQL Server's own behaviour. The live
run is what checks these, none of which the stub can:

1. The `SHOWPLAN_XML` document's shape: root `ShowPlanXML` in the showplan namespace,
   `BatchSequence/Batch/Statements/StmtSimple`, and the `StatementType` strings
   (`SELECT`, `SELECT WITHOUT QUERY`, `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`). If
   a type comes back spelled otherwise, adjust `readTypes`/`writeTypes` in
   `internal/mssqlexec/mssqlexec.go`.
2. `EXECUTE AS USER = N'…' WITH NO REVERT;` in the setup batch, then `SET SHOWPLAN_XML ON` alone
   in its batch, are both accepted, and the plan is compiled with the reader's permissions.
3. `BEGIN TRANSACTION` / `IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION` / `COMMIT TRANSACTION` sent as
   SQL batches work with the driver's transaction descriptor.
4. `RowsAffected` from `ExecContext` gives `UPDATE 1`, `INSERT 1`, `DELETE 1`.
5. The deadline: a long `CROSS JOIN` count stops within about the timeout (the driver's
   attention), and the call returns.
6. The reader cannot write when asked directly (`EXECUTE AS USER … ; UPDATE …` → permission denied).
7. `APP_NAME()` is `pamvmcp:<agent>:<call id>` and `USER_NAME()` is the reader in read_only.
8. Two statements (with and without `;`) are refused by count; `EXEC`, `IF`, `DECLARE`,
   `WAITFOR`, `BEGIN TRANSACTION`, `CREATE TABLE` and `SELECT … INTO` (read_only) are refused by type.

Run it (Docker on the Mac mini; the SQL Server images are amd64 only, so on Apple silicon turn
on Docker Desktop's "Use Rosetta for x86_64/amd64 emulation"):

```bash
docker run -d --name pamvmcp-mssql --platform linux/amd64 \
  -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Pam-Test-Pa55-2022' \
  -p 1433:1433 mcr.microsoft.com/mssql/server:2022-latest
until docker exec pamvmcp-mssql /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa \
  -P 'Pam-Test-Pa55-2022' -Q 'SELECT 1' -b -o /dev/null; do sleep 2; done

export PAM_TEST_MSSQL_URL='sqlserver://sa:Pam-Test-Pa55-2022@127.0.0.1:1433?database=master&encrypt=true&TrustServerCertificate=true'
export PAM_TEST_MSSQL_TLS=require   # the container's certificate is its self-signed fallback
go test -race -count=1 -p 1 -v ./internal/mssqlexec ./internal/api -run 'TestMSSQLLive'

docker rm -f pamvmcp-mssql
```

The fixture (`mssqltest.NewLive`) creates database `pamvmcp_test`, login `pam_mssql_login`, users
`pam_mssql_login` and `pam_mssql_reader`, and table `dbo.pam_invoices`, and removes all but the
database afterwards. To prove `PAM_MSSQL_TLS=verify` or `strict` (the open box above), give the
container a certificate for `127.0.0.1` (`mssql-conf set network.tlscert/tlskey`), and set
`PAM_TEST_MSSQL_TLS=verify` (or `strict`) and `PAM_TEST_MSSQL_CA=/path/to/ca.pem`.

## 2. The PostgreSQL live suites (unrun from v0.1.30 to 2026-11-16)

- [x] The pgstore conformance suite and every PostgreSQL live test pass (CI `broker-pgstore` job, as it is named since PAMv2; 2026-11-16).

These cover the store contract for every migration and the live tests of Phases
31–41 (delegation, recording, rotation, approval links, SIEM). The database must use password
authentication (SCRAM), not `trust`, or the wrong-password proofs cannot fail:

```bash
docker run -d --name pamvmcp-pg -e POSTGRES_USER=pamtest -e POSTGRES_PASSWORD=pamtest \
  -e POSTGRES_DB=pamvmcp_test -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -p 5432:5432 postgres:19-alpine

PAM_TEST_DATABASE_URL='postgres://pamtest:pamtest@127.0.0.1:5432/pamvmcp_test?sslmode=disable' \
  go test -race -count=1 -p 1 -v ./internal/store/pgstore ./internal/dbexec ./internal/api ./internal/broker \
  -run 'TestContract|TestQueryJIT|TestDBQuery|TestApprovalAcrossReplicasPostgres|TestDelegationAcrossReplicasPostgres|TestSessionRecordingPostgres|TestRotationPostgres|TestApprovalLinksAcrossReplicasPostgres|TestSIEMExportPostgres|TestAuditStreamInFlight|TestRequesterHangsUpPostgres|TestTargetStopAcrossReplicasPostgres'

docker rm -f pamvmcp-pg
```

## 3. The CI jobs that need Docker (unrun from v0.1.30 to 2026-11-16)

- [x] The image builds, answers `-version`, boots on the memory store, and checks an evidence pack from inside the image (CI `broker-image` job, 2026-11-16).
- [x] The Kubernetes manifests validate (CI `broker-manifests` job, 2026-11-16).

```bash
(cd .. && docker build -f agentbroker/deploy/docker/Dockerfile --build-arg VERSION=v0.1.45 --build-arg COMMIT=$(git rev-parse --short HEAD) -t pam-broker:local .)   # the build context is the repository root
docker run --rm pam-broker:local -version
KEY=$(docker run --rm pam-broker:local -genkey)
CID=$(docker run -d -e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY=local-admin-key-0123456789 -e PAM_DATABASE_URL=memory pam-broker:local)
sleep 3; docker exec "$CID" /pam-broker -healthcheck && docker logs "$CID" | grep "mcp listening"
docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" "http://127.0.0.1:8080/api/audit/export?from=2020-01-01T00:00:00Z" > pack.json
ROOT=$(docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" http://127.0.0.1:8080/api/audit/head | sed -E 's/.*"public_key":"([0-9a-f]+)".*/\1/')
docker run --rm -v "$PWD:/w:ro" pam-broker:local -verify-export /w/pack.json -trust "$ROOT"   # VERIFIED
docker rm -f "$CID"; rm -f pack.json

kustomize build deploy/k8s | kubeconform -strict -summary
(cd deploy/docker && cp .env.example .env && docker compose config -q && rm .env)
```

## 4. PAMvMCP Phase 60 — per-call tokens on a real cluster (pending, added 2026-12-01)

A `k8s_token_request` credential mints a token per call through the API server's TokenRequest.
`api.TestKubernetesTokenPerCall` proves it against the in-process API server; CI has no
cluster, so this runs here, on a kind or k3d cluster:

1. Apply the minting half of `deploy/k8s/target-rbac.example.yaml` (`pam-broker-minter`, its Role
   allowing `create` on `serviceaccounts/token` for `pam-broker-tools` alone, and the RoleBinding).
2. `kubectl auth can-i list pods --as=system:serviceaccount:pam-broker-tools:pam-broker-minter -n payments`
   answers **no**, and `kubectl auth can-i create serviceaccounts/token --subresource=token
   --as=system:serviceaccount:pam-broker-tools:pam-broker-minter -n pam-broker-tools` answers **yes**
   (for `pam-broker-tools` only).
3. Register the cluster as a `k8s` target; vault the minter's token as `{"kind":
   "k8s_token_request", "username": "pam-broker-minter", "template": "pam-broker-tools/pam-broker-tools"}`;
   grant an agent `payments`.
4. A `k8s_get` runs; the trail has `k8s.token_issued` with the `jti` the API server put in the
   token, and the cluster's audit log shows the request as
   `system:serviceaccount:pam-broker-tools:pam-broker-tools` with that credential id.
5. Ten minutes later the token is refused (`kubectl --token=<it> get pods` → 401, if you copied
   it from a debug session; the agent broker never shows it).

- [ ] Steps 1–5 pass.

## 5. What comes after

PAMvMCP Phases 0–69 have shipped (v0.1.70); what comes next is PAMv2's roadmap, `../ROADMAP.md`. The SQL Server half
of PAMvMCP Phase 60 (a login per call) runs in CI's `broker-mssql` job (`mssqlexec.TestMSSQLLiveEphemeral`). Every migration is covered by
the contract suite in CI's `broker-pgstore` job. With GitHub Actions back, the `broker-pgstore` and `broker-mssql` jobs carry sections 1 and 2 on every push, and sections
2 and 3 are kept as run instructions only. Once the last box of §1 is ticked this file can shrink
to whatever still needs a machine of its own. CI moved to `actions/checkout@v7` and
`actions/setup-go@v7` (Node 24) on 2026-11-30, and every job runs on `ubuntu-24.04` rather than
`ubuntu-latest`, so the move to Ubuntu 26 is a change made on purpose and not one the runner
makes for us.
