# MAC-MINI.md — work that runs on the Mac mini

The maintainer builds PAMvMCP on two machines. The **MacBook** runs Go and node only: no
Docker, no PostgreSQL, no Kubernetes, no SQL Server, by the maintainer's rule. The **Mac mini**
is where everything that needs that software is run. This file is the hand-off between them.
Read `CLAUDE.md` first; this file only lists what is pending here and how to run it.

**State (2026-11-18).** Phases 0–43 shipped on `main` (v0.1.43), the whole plan in `ROADMAP.md`.
GitHub Actions did not start a job from v0.1.30 (billing) until **2026-11-16**, when the toolchain
follow-up ran in full: the `pgstore`, `image` and `manifests` jobs passed (§2 and §3 below are
done); `mssql` found one real defect and `test` stopped at a newer `gosec`, both fixed in the
2026-11-18 follow-up (§1). CI now runs the live suites on every push; the Mac mini is for what CI
cannot settle, and for any tool newer than what the MacBook has (nothing is installed there).

When an item below passes, tick it here and note the date. When it fails, fix it in a
follow-up commit on `main` (`Phase 42 follow-up: …`), record it under `## Unreleased` in
`CHANGELOG.md`, and leave the phase's tag where it is.

## 1. Phase 42 — SQL Server `db_query` (the reason this file exists)

- [x] `api.TestMSSQLLiveDBQuery` passes against a real SQL Server (CI `mssql` job, 2026-11-16).
- [ ] `mssqlexec.TestMSSQLLiveQuery` passes. On 2026-11-16 it stopped at `live_test.go:42`: the
  server types `SELECT USER_NAME(), APP_NAME()` as `SELECT WITHOUT QUERY`, which was refused. The
  2026-11-18 follow-up admits that type in both modes (item 1 below is now settled for every type
  the test reaches). Everything after line 42 (items 2–8) has **not yet run** against a server;
  the next CI `mssql` run (or the commands below) settles them. The second run (2026-11-18) passed
  everything up to the refused-types loop, where a read_only `UPDATE` was refused by the server's
  own permission check at plan time (229) rather than by the type check: still before it ran.
  The test now accepts either refusal and logs which one (`go test -v`); read the log to see it.
- [x] The `test` job passes with `gosec` v2.30.0, pinned in CI (2026-11-18).

The connector was built and proven on the MacBook against `mssqltest`, an in-process TDS server
that proves what PAMvMCP sends and in what order, but not SQL Server's own behaviour. The live
run is what checks these, none of which the stub can:

1. The `SHOWPLAN_XML` document's shape: root `ShowPlanXML` in the showplan namespace,
   `BatchSequence/Batch/Statements/StmtSimple`, and the `StatementType` strings
   (`SELECT`, `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`). If a type comes back
   spelled otherwise, adjust `readTypes`/`writeTypes` in `internal/mssqlexec/mssqlexec.go`.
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
database afterwards. To also prove `PAM_MSSQL_TLS=verify` or `strict`, give the container a
certificate for `127.0.0.1` (`mssql-conf set network.tlscert/tlskey`), and set
`PAM_TEST_MSSQL_TLS=verify` (or `strict`) and `PAM_TEST_MSSQL_CA=/path/to/ca.pem`.

## 2. The PostgreSQL live suites (unrun from v0.1.30 to 2026-11-16)

- [x] The pgstore conformance suite and every PostgreSQL live test pass (CI `pgstore` job, 2026-11-16).

These cover the store contract for every migration since Phase 30 and the live tests of Phases
31–41 (delegation, recording, rotation, approval links, SIEM). The database must use password
authentication (SCRAM), not `trust`, or the wrong-password proofs cannot fail:

```bash
docker run -d --name pamvmcp-pg -e POSTGRES_USER=pamtest -e POSTGRES_PASSWORD=pamtest \
  -e POSTGRES_DB=pamvmcp_test -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -p 5432:5432 postgres:17-alpine

PAM_TEST_DATABASE_URL='postgres://pamtest:pamtest@127.0.0.1:5432/pamvmcp_test?sslmode=disable' \
  go test -race -count=1 -p 1 -v ./internal/store/pgstore ./internal/dbexec ./internal/api ./internal/broker \
  -run 'TestContract|TestQueryJIT|TestDBQuery|TestApprovalAcrossReplicasPostgres|TestDelegationAcrossReplicasPostgres|TestSessionRecordingPostgres|TestRotationPostgres|TestApprovalLinksAcrossReplicasPostgres|TestSIEMExportPostgres|TestAuditStreamInFlight'

docker rm -f pamvmcp-pg
```

## 3. The CI jobs that need Docker (unrun from v0.1.30 to 2026-11-16)

- [x] The image builds, answers `-version`, boots on the memory store, and checks an evidence pack (Phase 43) from inside the image (CI `image` job, 2026-11-16).
- [x] The Kubernetes manifests validate (CI `manifests` job, 2026-11-16).

```bash
docker build -f deploy/docker/Dockerfile --build-arg VERSION=v0.1.43 --build-arg COMMIT=$(git rev-parse --short HEAD) -t pamvmcp:local .
docker run --rm pamvmcp:local -version
KEY=$(docker run --rm pamvmcp:local -genkey)
CID=$(docker run -d -e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY=local-admin-key-0123456789 -e PAM_DATABASE_URL=memory pamvmcp:local)
sleep 3; docker exec "$CID" /pamvmcp -healthcheck && docker logs "$CID" | grep "mcp listening"
docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" "http://127.0.0.1:8080/api/audit/export?from=2020-01-01T00:00:00Z" > pack.json
ROOT=$(docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" http://127.0.0.1:8080/api/audit/head | sed -E 's/.*"public_key":"([0-9a-f]+)".*/\1/')
docker run --rm -v "$PWD:/w:ro" pamvmcp:local -verify-export /w/pack.json -trust "$ROOT"   # VERIFIED
docker rm -f "$CID"; rm -f pack.json

kustomize build deploy/k8s | kubeconform -strict -summary
(cd deploy/docker && cp .env.example .env && docker compose config -q && rm .env)
```

## 4. What comes after

Every phase of the roadmap has shipped; whatever comes next is not planned yet. With GitHub
Actions back, the `pgstore` and `mssql` jobs carry sections 1 and 2 on every push; once §1 is
ticked this file can shrink to whatever still needs a machine of its own. Still open for later:
the CI annotations say `actions/checkout@v4` and `actions/setup-go@v5` target the deprecated
Node 20, and `ubuntu-latest` moves to Ubuntu 26.
