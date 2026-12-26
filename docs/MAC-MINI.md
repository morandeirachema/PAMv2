# MAC-MINI.md — work that runs on the Mac mini

> 🧭 Until PAMv2's Phase 7 this file was `agentbroker/MAC-MINI.md`, the agent broker's. Paths
> and commands here are the repository root's; the CI workflow is `.github/workflows/ci.yml`.
> The agent broker's jobs were named `broker-…` until Phase 7 folded them into the module's
> (`test`, `pgstore`, `docker`, `mssql`).

The maintainer builds the agent broker on two machines. The **MacBook** runs Go and node only: no
Docker, no PostgreSQL, no Kubernetes, no SQL Server, by the maintainer's rule. The **Mac mini**
is where everything that needs that software is run. This file is the hand-off between them.
Read `CLAUDE.md` first; this file only lists what is pending here and how to run it.

**State (2026-12-16).** The agent broker ships with PAMv2, release v0.4.7. CI runs every live
suite on every push, PostgreSQL and SQL Server included, and since PAMv2's Phase 15 the runs this
file used to hold too: the upgrade from v0.1.1, the databases of before, a real
OpenSSH client, per-call tokens on a real cluster (CI's `real-software` job) and
`PAM_MSSQL_TLS=verify` against a SQL Server with a certificate of its own (a step of the `mssql`
job), each a script in `.github/scripts/real-software/` that runs the same here
([the record of their first runs](TEST-RUN-2026-12-12-MACOS.md)). Phase 24 added three: the
server's SQL Server gateway with a real driver in front (`go test ./internal/proxy -run
TestMSSQLGatewayLive`, with `PAM_TEST_MSSQL_URL`), the browser extension in a real Chrome
(`extension-chromium.sh`, the one run that needs no Docker and so also runs on the MacBook),
and External Secrets Operator on a kind cluster (`external-secrets.sh`, which needs `helm`
besides `kind` and `kubectl`). Phase 36 added `agent-lineage.sh` (`kind`, `kubectl` and
`openssl`), and Phase 37 `deleted-credential.sh` (the `ssh` client and `ssh-keygen`). **Open here**, because each needs
something no runner has: `PAM_MSSQL_TLS=strict` (§1, a SQL Server on Windows), SCIM from a real
provider (§6, a tenant), and a FIDO2 key at the proxy (§6, the hardware). The Mac mini is for what CI cannot settle, and for any
tool newer than what the MacBook has (nothing is installed there). CI pins `gosec` to v2.30.0 for
the agent broker's packages (`.github/workflows/ci.yml`): a newer one adds rules, so findings from a newer
`gosec` here are new rules to read, not a regression.

When an item below passes, tick it here and note the date. When it fails, fix it in a
follow-up commit and record it in the repository's root `CHANGELOG.md`, under `[Unreleased]`.

## 1. SQL Server `db_query` (the reason this file exists)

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
- [x] `PAM_MSSQL_TLS=verify` against a real SQL Server (2026-12-12): the three live tests pass
  with SQL Server 2022 (CU28) presenting a certificate of its own, and fail with
  `x509: certificate signed by unknown authority` when `PAM_TEST_MSSQL_CA` names another CA.
  A step of CI's `mssql` job since 2026-12-13 (`.github/scripts/real-software/mssql-verify.sh`).
- [ ] `PAM_MSSQL_TLS=strict` (TDS 8.0) against a real SQL Server. CI's `mssql` job runs with
  `require` only. On 2026-12-12 SQL Server 2022 on Linux closed every strict connection with
  error 17821 (`A valid TLS certificate is not configured to accept strict (TDS 8.0 and above)
  connections`) though it had loaded a certificate for its host name, a known issue of the
  server on Linux ([mssql-docker #878](https://github.com/microsoft/mssql-docker/issues/878)),
  and Linux allows TLS 1.2 only. It needs a SQL Server on Windows.

The connector was built and proven on the MacBook against `mssqltest`, an in-process TDS server
that proves what the agent broker sends and in what order, but not SQL Server's own behaviour. The live
run is what checks these, none of which the stub can:

1. The `SHOWPLAN_XML` document's shape: root `ShowPlanXML` in the showplan namespace,
   `BatchSequence/Batch/Statements/StmtSimple`, and the `StatementType` strings
   (`SELECT`, `SELECT WITHOUT QUERY`, `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`). If
   a type comes back spelled otherwise, adjust `readTypes`/`writeTypes` in
   `internal/agents/mssqlexec/mssqlexec.go`.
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
go test -race -count=1 -p 1 -v ./internal/agents/mssqlexec ./internal/agents/api -run 'TestMSSQLLive'

docker rm -f pamvmcp-mssql
```

The fixture (`mssqltest.NewLive`) creates database `pamvmcp_test`, login `pam_mssql_login`, users
`pam_mssql_login` and `pam_mssql_reader`, and table `dbo.pam_invoices`, and removes all but the
database afterwards. To prove `PAM_MSSQL_TLS=verify` or `strict`, give the container a host
name (`--hostname mssql-test`) and a certificate for it and for `127.0.0.1` (subject `CN=mssql-test`,
SANs `DNS:mssql-test` and `IP:127.0.0.1`, `extendedKeyUsage=serverAuth`), mounted with an
`mssql.conf` naming it (`[network]` `tlscert`, `tlskey`, `tlsprotocols = 1.2`), and set
`PAM_TEST_MSSQL_TLS=verify` (or `strict`) and `PAM_TEST_MSSQL_CA=/path/to/ca.pem`.

## 2. The PostgreSQL live suites

- [x] The pgstore conformance suite and every PostgreSQL live test pass (CI `broker-pgstore` job, as it is named since PAMv2; 2026-11-16).

These cover the store contract for every migration and the live tests of delegation,
recording, rotation, approval links and the SIEM stream. The database must use password
authentication (SCRAM), not `trust`, or the wrong-password proofs cannot fail:

```bash
docker run -d --name pamvmcp-pg -e POSTGRES_USER=pamtest -e POSTGRES_PASSWORD=pamtest \
  -e POSTGRES_DB=pamvmcp_test -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -p 5432:5432 postgres:19-alpine

PAM_TEST_DATABASE_URL='postgres://pamtest:pamtest@127.0.0.1:5432/pamvmcp_test?sslmode=disable' \
  go test -race -count=1 -p 1 -v ./internal/agents/store/pgstore ./internal/agents/dbexec ./internal/agents/api ./internal/agents/broker \
  -run 'TestContract|TestADatabaseFromBeforePhase2Postgres|TestBothProgramsInOneDatabase|TestTheTrailJoinsOnPostgres|TestTablesLeaveTheDefaultSchema|TestKeyMaterialIsShared|TestSettingsAreShared|TestASharedNameStopsTheMove|TestOneMigrationHistory|TestPeopleMergeWithConsent|TestAPersonInBothStopsTheMerge|TestPeopleFromScratch|TestTheServersSignInsAreProofsHere|TestTheServersAgentKeysJoinTheAgentBroker|TestAPersonsGrantNamingAnAgentBecomesTheAgents|TestTheAgentBrokersInventoryMovesIntoTheServers|TestQueryJIT|TestDBQuery|TestApprovalAcrossReplicasPostgres|TestDelegationAcrossReplicasPostgres|TestSessionRecordingPostgres|TestRotationPostgres|TestApprovalLinksAcrossReplicasPostgres|TestSIEMExportPostgres|TestAuditStreamInFlight|TestRequesterHangsUpPostgres|TestTargetStopAcrossReplicasPostgres'

docker rm -f pamvmcp-pg
```

## 3. The CI jobs that need Docker

- [x] The image builds, answers `-version`, boots on the memory store, and checks an evidence pack from inside the image (CI `broker-image` job, 2026-11-16).
- [x] The Kubernetes manifests validate (CI `broker-manifests` job, 2026-11-16).

Since PAMv2's Phase 7 the image is the server's, which runs the agent broker when its policy is
mounted; CI's `docker` job boots it so. From the repository root:

```bash
docker build -f deploy/docker/Dockerfile --build-arg VERSION=dev --build-arg COMMIT=$(git rev-parse --short HEAD) -t pamv2:local .
docker run --rm pamv2:local -version
KEY=$(docker run --rm pamv2:local -genkey)
CID=$(docker run -d -e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY=local-admin-key-0123456789 -e PAM_DATABASE_URL=memory \
  -e PAM_POLICY_FILE=/etc/pamv2/agent-policy.yaml -v "$PWD/deploy/agent-broker/policy.example.yaml:/etc/pamv2/agent-policy.yaml:ro" pamv2:local)
sleep 3; docker exec "$CID" /pam-server -healthcheck && docker logs "$CID" | grep "mcp listening"
docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" "http://127.0.0.1:8080/agents/api/audit/export?from=2020-01-01T00:00:00Z" > pack.json
ROOT=$(docker run --rm --network container:"$CID" curlimages/curl -s -H "X-API-Key: local-admin-key-0123456789" http://127.0.0.1:8080/agents/api/audit/head | sed -E 's/.*"public_key":"([0-9a-f]+)".*/\1/')
docker run --rm -v "$PWD:/w:ro" pamv2:local -verify-export /w/pack.json -trust "$ROOT"   # VERIFIED
docker rm -f "$CID"; rm -f pack.json

kustomize build deploy/k8s | kubeconform -strict -summary
(cd deploy/docker && cp .env.example .env && docker compose config -q && rm .env)
```

## 4. Per-call tokens on a real cluster

A `k8s_token_request` credential mints a token per call through the API server's TokenRequest.
`api.TestKubernetesTokenPerCall` proves it against the in-process API server; CI has no
cluster, so this runs here, on a kind or k3d cluster:

1. Apply the minting half of `deploy/k8s/agent-broker-target-rbac.example.yaml`
   (`pamv2-agent-minter`, its Role allowing `create` on `serviceaccounts/token` for
   `pamv2-agent-tools` alone, and the RoleBinding).
2. `kubectl auth can-i list pods --as=system:serviceaccount:pamv2-agent-tools:pamv2-agent-minter -n payments`
   answers **no**, and `kubectl auth can-i create serviceaccounts/pamv2-agent-tools --subresource=token
   --as=system:serviceaccount:pamv2-agent-tools:pamv2-agent-minter -n pamv2-agent-tools` answers **yes**,
   and **no** for any other service account (the Role names `pamv2-agent-tools` in
   `resourceNames`, so the name goes after the slash: `serviceaccounts/token` asks about an
   account called `token`, and answers no).
3. Register the cluster as a `k8s` target; vault the minter's token as `{"kind":
   "k8s_token_request", "username": "pamv2-agent-minter", "template": "pamv2-agent-tools/pamv2-agent-tools"}`;
   grant an agent `payments`.
4. A `k8s_get` runs; the trail has `k8s.token_issued` with the `jti` the API server put in the
   token, and the cluster's audit log shows the request as
   `system:serviceaccount:pamv2-agent-tools:pamv2-agent-tools` with that credential id.
5. Ten minutes later the token is refused (`kubectl --token=<it> get pods` → 401, if you copied
   it from a debug session; the agent broker never shows it).

- [x] Steps 1–5 pass (2026-12-12, kind v0.33.0, Kubernetes v1.37.0, the API server's audit log at
  `Metadata`). Step 3 found that `pam-server` refused a `k8s_token_request` credential (the one
  inventory lacked the kind); fixed, and the store contract now creates every kind over the
  server's inventory. Step 4: the trail's `jti` is the credential ID of the cluster's `list`, run
  as `pamv2-agent-tools`. Step 5, since the agent broker never shows its token: a token of the
  same request (the minter's, ten minutes) answered `Unauthorized` after its life. Steps 1 to 4 are
  CI's `real-software` job since 2026-12-13 (`k8s-token-request.sh`), which checks the token's ten
  minutes on the trail rather than wait them out.

## 5. Moving a database into the server's (PAMv2's Phase 3)

- [x] (2026-12-12) Run as written, the procedure could not be followed: the `pam-broker` it builds
  refuses to start or to `-rewrap` on a database with people, and its dump left out the agent
  broker's migration history. `deploy/UPGRADING.md` (Phase 7, step 4) now moves the database with
  `pam-server` alone, and that procedure was run end to end: a v0.1.0 database with a person, an
  agent, a target and a call joins a server's, and the agent's call runs there. CI's
  `real-software` job runs it since 2026-12-13 (`databases-of-before.sh`).
  What the box asked: The procedure in `deploy/UPGRADING.md` ("Phase 3, step 1: one database") moves a
  populated agent broker database, started once on this release so that its tables are in
  `broker`, into a server's database, and the agent broker starts there with every row. CI proves the two programs share a database
  (`TestBothProgramsInOneDatabase`), not the dump and restore, which needs PostgreSQL 19's own
  client tools: run it here, in the `postgres:19-alpine` container of §2. Since PAMv2's Phase 7
  its first two steps need the `pam-broker` of the commit before the one that retired it
  (`deploy/UPGRADING.md`, "Phase 7, step 4").
- [x] (2026-12-12) A v0.1.0 database becomes the one: `-merge-people`, `-confirm`, then
  `pam-server -rewrap` (its keys are `v1:` tokens; the start refused them as a wrong master key,
  and now names the command), and `pam-server` starts with its inventory and trail joined; both
  trails verify, and a rule written as `Dana` matches the owner stored as `dana`. CI's
  `real-software` job runs it since 2026-12-13 (`databases-of-before.sh`).
  What the box asked: A database the agent broker wrote alone, before Phase 3 (v0.1.0's `pam-broker`), becomes the
  one: `pam-server -merge-people` in its environment moves its tables into `broker` and shows the
  plan, `-confirm` moves its people, and `pam-server` with `PAM_POLICY_FILE` then starts on it,
  with its inventory and trail joined. Before the first step, `pam-server` refuses the database
  (`TestTheAgentBrokersOldTablesStopTheServer` proves the refusal in CI, not the path through).
- [x] (2026-12-13) The agent broker's chain from before a move into a server's database verifies
  there (`GET /api/audit/verify` on `/agents/`, `before`): `pam-server -carry-chain-key` seals its
  chain key a second time as `audit_hmac_key_before`, which the move copies and the agent broker
  verifies that chain under (`TestTheChainKeyIsCarried`, and `databases-of-before.sh` in CI).

## 6. Phases 8 to 13 on a real deployment

The audit of 2026-12-10 (`docs/SECURITY-GAPS.md`, "Phases 8 to 13, audited") found a migration
that stopped every existing deployment with the agent broker from starting (DO), which CI had
passed: a fresh database applies the migrations in another order than an upgraded one. The fix
is held by a test that builds the old shape by hand. What only a real deployment settles:

- [x] (2026-12-12) The upgrade below, run with the release image `ghcr.io/morandeirachema/pamv2:0.1.1`:
  the clash (`Bob` and `bob`, two accounts and two grants) refuses the start, `-one-name` lists
  both, `-keep Bob` deletes the other's account and grant, and `main` starts with 0082 to 0089 and
  the agent broker's 0056 and 0057 applied; everyone signs in under the one spelling, and the agent
  acts for its owner through a rule written as `Alice`. **It found a defect**: a second factor
  enrolled under capitals stopped opening (its secret is sealed under the name), and
  `-rotate-kek` stopped at it. Fixed (`mfa_enrollments.sealed_as`), and replayed on the fixed
  build: a code verifies after the upgrade and after a KEK rotation. CI's `real-software` job runs
  it since 2026-12-13 against the release image (`upgrade-from-release.sh`).
  What the box asked: A v0.1.1 `pam-server` with `PAM_POLICY_FILE`, populated (people in capitals, an agent with
  an owner in capitals, grants, a second factor), upgraded to `main`: it starts, migrations 0082
  to 0089 and the agent broker's 0056 and 0057 apply, every person signs in under the one
  spelling, and the agent still acts for its owner. With two accounts that differ only in
  capitals: the start refuses, `pam-server -one-name` lists them, `-keep` resolves them, and
  the kept person holds nothing of the dropped one's.
- [x] (2026-12-12, OpenSSH 10.5p1) An `ed25519` key and an RSA 3072 key sign in through the proxy and
  run on the target, recorded; with `-o PubkeyAcceptedAlgorithms=ssh-rsa` the client finds the
  algorithm `not supported by server` and is refused; an unregistered key is refused, unrecorded.
  CI's `real-software` job runs it since 2026-12-13 (`openssh-keys.sh`).
  What the box asked: `PAM_PROXY_PUBLICKEY_LOGIN=true` from a real OpenSSH client, with ordinary keys: an
  `ed25519` key registered (menu 47) signs in with `ssh -p 2222`; an RSA key of 3072 bits or more signs in
  (rsa-sha2), and `-o PubkeyAcceptedAlgorithms=ssh-rsa` is refused.
- A FIDO2 (`sk-`) key at the proxy has **not been exercised with hardware**, and is not a box
  here: the maintainer has no such key. What holds it is the SSH library, which refuses an
  `sk-` signature without user presence, and the tests' registration of an `sk-` public key;
  no test signs with one. Whoever has a key: `ssh-keygen -t ed25519-sk`, register it,
  `ssh -p 2222` should ask for the touch.
- [ ] SCIM from a real provider (Entra ID or Okta) against a person created before Phase 9 in
  capitals: an update and a deactivation go through (DQ).
- [ ] SCIM groups from the same provider (PAMv2's Phase 23), with a key minted with
  `"manage_groups": true`: the provider creates a group, a member it adds reaches a target
  granted to that group without signing in again, and one it removes loses it. Note what the
  connector sends that the tests do not (`internal/api/scim_groups_test.go` has the documented
  requests), and whether it accepts `204` on `PATCH`.

## 7. What comes after

What comes next is PAMv2's roadmap (`ROADMAP.md`). Every run this file held that a runner can do
is a CI job (PAMv2's Phase 15): the per-call SQL Server logins (`mssqlexec.TestMSSQLLiveEphemeral`)
and every migration (the contract suite in `pgstore`) since earlier, and since 2026-12-13 the five
scripts of `.github/scripts/real-software/`. Sections 2 and 3 are run instructions only. What is
left here needs a machine of its own: SQL Server on Windows for `strict`, a SCIM provider's
tenant, a FIDO2 key, and a token from a real Entra ID tenant (ROADMAP, open items). CI runs on
`ubuntu-24.04` rather than `ubuntu-latest`, so the move to the next Ubuntu is a change made on
purpose, not one the runner makes for us.
