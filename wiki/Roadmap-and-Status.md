# Roadmap and Status

PAMv2 was assembled from two working programs, and the merge is done. This page says where it
stands and what is planned next. The
authoritative version, with each phase's scope and its "done when", is
[ROADMAP.md](https://github.com/morandeirachema/PAMv2/blob/main/ROADMAP.md).

## Today

**Phase 37 of 38 has shipped.** Phase 1 shipped as release v0.1.0, Phases 2 to 7 as release
v0.1.1, Phases 8 to 15 as release v0.2.0, Phases 16 to 22 as release v0.3.0, fixed in
v0.3.1, and Phases 23 to 29, with the fixes of their review, as release v0.4.0, fixed in
v0.4.1, Phases 30 to 35 as release v0.4.2, and Phase 36, with three security fixes, as release
v0.4.3, fixed in v0.4.4, v0.4.5 and v0.4.6, and Phase 37 as release v0.4.7. Phase 14 closed what the audits left open, Phase 15 made the runs on real software CI
jobs, Phase 16 made groups grant subjects, Phase 17 made the record searchable and retention
safe for the chain, Phase 18 made one account serve many targets, Phase 19 let certificates sign
people and agents in, Phase 20 made the secrets survive the PAM, Phase 21 tunnels to what speaks
no protocol PAMv2 knows, and Phase 22 made a FIPS build and one cipher profile for both builds
(2026-12-13). Phase 23 takes groups and their members from the identity provider over SCIM, and
lets an administrator change a person's groups (2026-12-15), and Phase 24 runs three more
proofs on real software in CI, two of which found a defect, Phase 25 exports the
trail's signed head on a schedule and checks the trail against it, Phase 26 sends a signed
notice when a secret rotates, Phase 27 keeps the SSH certificate authority's key in an HSM
or in Vault, Phase 28 finds the SSH keys standing on targets, and Phase 29 brokers MySQL
sessions (2026-12-16), Phase 30 web sessions to self-hosted consoles and Phase 31 shells in
Kubernetes pods (2026-12-17), Phase 32 evidence on write-once storage, Phase 33 just-in-time
directory groups, Phase 34 MySQL accounts made per session and Phase 35 a standing key removed
on a finding (2026-12-18), Phase 36 an agent's lineage, read in one place (2026-12-23), and
Phase 37 a deleted credential that can come back (2026-12-26). Phase 38 is planned (2026-12-26):
a password changed at the hour its owner chose.

| What you can rely on | What is not there yet |
|---|---|
| One binary, `pam-server`, which runs the agent broker in its process, with one configuration and one console | |
| One CI runs every test suite, boots the one image with the agent broker on, and checks one set of manifests | |
| Both programs seal their secrets with one vault and the same key providers | |
| Both programs can run against one PostgreSQL database, each in its own schema, with one table of people and one sign-in | |
| One tag releases PAMv2, signed and attested: v0.4.7, and its FIPS build | A release that is not a pre-release: PAMv2 is alpha, and leaving alpha is the maintainer's decision |
| Two self-audits in December 2026, each fixed with tests; no finding open | SCIM from a real provider and SQL Server's strict TLS not run anywhere (open items) |
| CI upgrades a populated v0.1.1 and runs real clients against what it built (Phase 15), and a real SQL Server driver through the gateway, the browser extension in a real Chrome and External Secrets Operator on a real cluster (Phase 24) | |
| Sessions over SSH, RDP, VNC, PostgreSQL, SQL Server, MySQL, web consoles, WinRM, Kubernetes operations and shells in pods; groups as grant subjects; one account for many targets; client certificates; an escrow export; raw TCP tunnels; a FIPS build; groups pushed by the identity provider over SCIM; the trail's signed head exported on a schedule; a signed notice when a secret rotates; the SSH authority's key in an HSM or in Vault; SSH keys found on targets; evidence in a bucket with Object Lock; directory groups held just in time; MySQL and MariaDB accounts made per session; a standing key removed on a finding, four eyes | No planned phase is left |
| Each program does everything it did before the merge | |
| One package for each job: only the agent broker's four layers share a name with the server's | |
| One name per person, whichever door they sign in through: one second factor, one set of grants | |
| Tokens people make for themselves; agent keys a secret scanner recognises, with a ceiling on their life | |
| Login lifetime and idle timeout, a second-factor window, factor rescue, SSH and FIDO2 keys at the proxy, each off unless set | |
| One risk engine for people and agents; findings filtered; who holds the most privilege, people and agents in one list | |
| In `pam-server`, one inventory: the agent broker's targets, credentials and grants are the server's | |
| One audit trail, chained always: in `pam-server` both programs' rows, one SIEM stream, one signed export | |
| Both git histories and all 159 predecessor release tags are preserved | |

PAMv2 is at **v0.4.7**: the image `ghcr.io/morandeirachema/pamv2`, with the agent broker in it,
and the chart and the Kubernetes objects named for PAMv2. v0.1.0 was the last release with the
agent broker's binary, `pam-broker`, and its image, `ghcr.io/morandeirachema/pamv2-broker`. The
[changelog](https://github.com/morandeirachema/PAMv2/blob/main/CHANGELOG.md) records the digests.

## The phases

Every phase leaves the whole program working, and ships with its tests and its deployment code.

| Phase | What | Status |
|---|---|---|
| 0 | **One repository.** Both histories, one Go module, one CI, one set of product documents | ✅ Shipped |
| 1 | **One name, first release.** Images, chart and binaries named for PAMv2; a signed release of both programs, v0.1.0 | ✅ Shipped |
| 2 | **One vault.** The agent broker adopts the server's envelope encryption and its key providers | ✅ Shipped |
| 3 | **One store.** One PostgreSQL database and one migration history | ✅ Shipped |
| 4 | **One identity.** One set of users, roles and sign-in for both programs | ✅ Shipped |
| 5 | **One agent broker.** The server's smaller broker gives way to the agent broker's | ✅ Shipped |
| 6 | **One audit trail.** One hash-chained record, one OCSF mapping, one stream to a SIEM | ✅ Shipped |
| 7 | **One program.** One console, one configuration, one binary | ✅ Shipped |
| 8 | **One of each.** No two packages do one job; the agent broker's `api`, `store`, `config` and `web` stay as its half | ✅ Shipped |
| 9 | **One name per person.** Every sign-in source names people one way; grants and second factors follow | ✅ Shipped |
| 10 | **The merge reviewed.** A dated self-audit of the seams the merge made | ✅ Shipped |
| 11 | **Keys that say what they are.** Prefixed agent keys, a ceiling on their life, tokens people make for themselves | ✅ Shipped |
| 12 | **Sign-in depth.** Login lifetime and idle timeout, a second-factor window, factor recovery, SSH keys at the proxy | ✅ Shipped |
| 13 | **One view of risk.** People and agents ranked together by privilege, findings filtered, one scoring engine | ✅ Shipped |
| 14 | **What the audits left open.** The five open findings of the self-audit, each closed with a test | ✅ Shipped |
| 15 | **Run where it will run.** The upgrade, the old databases and real clients, on a real deployment; then a release | ✅ Shipped |
| 16 | **Groups as grant subjects.** A grant and a safe membership name a directory group | ✅ Shipped |
| 17 | **The record, searched and kept.** Past sessions and agents' runs found by who, target and when; retention the chain allows | ✅ Shipped |
| 18 | **One account, many targets.** A shared account vaulted once and rotated once | ✅ Shipped |
| 19 | **Certificates at the door.** A person's X.509 certificate at the console, an agent's X.509-SVID at `/mcp` | ✅ Shipped |
| 20 | **Secrets that survive the PAM.** A scheduled escrow export sealed to a key PAMv2 does not hold | ✅ Shipped |
| 21 | **Tunnels to what speaks no protocol PAMv2 knows.** A `tcp` target behind the same gates, captured | ✅ Shipped |
| 22 | **A FIPS build.** The same source built with the toolchain's FIPS 140-3 module | ✅ Shipped |
| 23 | **Groups from the provider.** SCIM groups and their members become a person's groups; an administrator can change them | ✅ Shipped |
| 24 | **Proof on real software, second round.** The SQL Server gateway, the browser extension and External Secrets Operator, each against the real thing in CI | ✅ Shipped |
| 25 | **Checkpoints that leave the building.** The trail's signed head exported on a schedule, and the trail checked against it | ✅ Shipped |
| 26 | **A rotation tells who depends on it.** A signed notice when a secret rotates, never the secret | ✅ Shipped |
| 27 | **An SSH CA key that never leaves its HSM.** The certificate authority signs through PKCS#11 or Vault | ✅ Shipped |
| 28 | **Standing SSH keys, found.** The keys on targets that the vault does not manage, as findings | ✅ Shipped |
| 29 | **MySQL sessions.** A MySQL gateway for people and `db_query` for agents | ✅ Shipped |
| 30 | **Web sessions to self-hosted consoles.** A web admin console through PAMv2, its login injected, every request on record | ✅ Shipped |
| 31 | **Kubernetes exec sessions for people.** A shell in a pod with a token made for the session | ✅ Shipped |
| 32 | **Evidence on write-once storage.** Checkpoints, archives and recordings in a bucket with Object Lock | ✅ Shipped |
| 33 | **Just-in-time directory groups.** A person in a directory group for an approved window | ✅ Shipped |
| 34 | **MySQL accounts made per session.** An account per session, dropped after; MariaDB proven | ✅ Shipped |
| 35 | **A standing key removed on a finding.** An approved removal of one key the scan found | ✅ Shipped |
| 36 | **An agent's lineage, read in one place.** Who an agent is, who answers for it, for whom it acted, what it may reach and what it did | ✅ Shipped |
| 37 | **A deleted credential that can come back.** What is deleted is kept sealed for a time, out of reach of every door, and restored without its old access | ✅ Shipped |
| 38 | **A password changed at the hour its owner chose.** A schedule in a named time zone, kept inside its window or left for the next date | Planned |

```mermaid
flowchart LR
    p0["0 · One repository<br/>✅ shipped"]:::done --> p1["1 · One name,<br/>first release<br/>✅ v0.1.0"]:::done
    p1 --> p2["2 · One vault<br/>✅ shipped"]:::done
    p2 --> p3["3 · One store<br/>✅ shipped"]:::done
    p3 --> p4["4 · One identity<br/>✅ shipped"]:::done
    p4 --> p5["5 · One agent broker<br/>✅ shipped"]:::done
    p5 --> p6["6 · One audit trail<br/>✅ shipped"]:::done
    p6 --> p7["7 · One program<br/>✅ v0.1.1"]:::done
    p7 --> p8["8 · One of each<br/>✅ shipped"]:::done
    p8 --> p9["9 · One name<br/>per person<br/>✅ shipped"]:::done
    p9 --> p10["10 · The merge<br/>reviewed<br/>✅ shipped"]:::done
    p10 --> p11["11 · Keys that say<br/>what they are<br/>✅ shipped"]:::done
    p11 --> p12["12 · Sign-in depth<br/>✅ shipped"]:::done
    p12 --> p13["13 · One view of risk<br/>✅ shipped"]:::done
    p13 --> p14["14 · What the audits<br/>left open<br/>✅ shipped"]:::done
    p14 --> p15["15 · Run where<br/>it will run<br/>✅ v0.2.0"]:::done
    p15 --> p16["16 to 22 · Seven rows<br/>of the comparison<br/>✅ v0.3.0"]:::done
    p16 --> p23["23 · Groups from<br/>the provider<br/>planned"]:::planned
    p23 --> p24["24 · Proof on real<br/>software, again<br/>planned"]:::planned
    p24 --> p25["25 to 29 · Five deferred<br/>capabilities<br/>planned"]:::planned
    classDef done fill:#1f6f43,color:#fff,stroke:#1f6f43
    classDef planned fill:#fff,color:#333,stroke:#888,stroke-dasharray: 4 3
```

## Why this order

The vault comes before the store because every other table refers to what the vault protects.
The store comes before identity because users and roles are rows. Identity comes before the
agent broker moves in, so that the humans who own and approve agents are already the same
people. The audit trail is merged once everything that writes to it is in one place. The console
and the binary are last because they are the surface over all of it.

After the merge, Phase 8 removes the last packages that do one job twice, which is when the
rules say the merge is over. Phase 9 closes the one finding the server's self-audit keeps open
before anything new is built on sign-in. Phase 10 reviews the merged whole once its seams stop
moving. Phases 11 to 13 then take the rows of the comparison with commercial products that touch
what the merge made one: the keys people and agents hold, sign-in, and risk.

Phases 14 to 22 follow one rule of order: what is known to be wrong, then proof, then what is
missing. Phase 14 closes the five findings the self-audit holds open. Phase 15 runs what was
built on a real deployment, because an audit found a migration that stopped every existing
deployment from starting and CI had passed it. Only then do Phases 16 to 22 take the seven rows
of the comparison that had no phase, each decided at every door and for agents as well as
people.

Phases 23 to 29 keep that order. Phase 23 came first because a document said something the
code did not do: a person's groups, which grants have named since Phase 16, could not be changed
once their row existed, and SCIM did not set them. Now a provider pushes them and an
administrator can change them. Phase 24 was proof: three checks that waited
for real software a CI runner can now start, and two of them found a defect no stand-in had:
no real client could sign in at the SQL Server gateway, and the External Secrets Operator
manifests never synced as documented. Phases 25 to 29 are what is missing, the smallest
first, and each that speaks to software PAMv2 did not write is done only when CI runs it
against that software.

## The rules

1. Both programs work after every phase.
2. Of two copies of the same thing, the stronger one wins and the weaker one is deleted.
3. Shared code lives in the root `internal/`; the agent broker's packages (`internal/agents/`
   since Phase 5) only shrink.
4. A change of data format ships with its migration and a test that reads the old format.
5. Go and PostgreSQL; a 5250 green-screen console; infrastructure as code.

## Open items inherited from the two projects

- A workload sign-in with a token signed by a real Entra ID tenant has not been exercised end
  to end.
- Both compose files and CI are on PostgreSQL 19. A deployment with a 17 or 18 data volume
  moves by dump and restore; the procedure is in the
  [Docker deployment notes](https://github.com/morandeirachema/PAMv2/blob/main/deploy/docker/README.md#upgrading-from-postgresql-17-or-18).
- No finding of the December 2026 review of the server is open: Phase 9 closed CX, the last.
  The review of the merge (Phase 10) left two open across the halves: the bootstrap key's mode
  differs between the two doors (DM), and a KEK rotation takes two commands (DN, failing closed).
  Phases 8 to 13 were audited the day they merged: thirteen defects fixed (DO to EA), and one
  left open, the cost of the privilege ranking on a large estate (EB). The audit of 2026-12-12
  fixed two more (EC, ED) and left two open: what a person makes with a time-boxed token
  outlives it (EE), and the image is built with a Go that the vulnerability gate does not check
  (EF). Phase 14 closed all five on 2026-12-13.
  For SAML, people must still not be able to choose or change the attribute they are named by
  (a requirement on the provider, in the admin guide).
- The server's own backlog: the feature rows not yet built in its comparison with commercial
  products were Phases 16 to 22, and two more are Phases 28 and 29 (SSH keys found on targets,
  MySQL sessions). Its one flaky test was a defect in the PostgreSQL zero-standing-privilege
  path, found and fixed on 2026-12-16.
- The agent broker's strictest SQL Server TLS mode, `strict`, has not been run against a real
  server: SQL Server on Linux refuses TDS 8.0 connections, and it needs one on Windows (Phase 15;
  `verify` passed on 2026-12-12).

Each is described in the roadmap.

## What happened before

The 316 phases of PAMv1 and the 69 of PAMvMCP are on record:
[PAMv1's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-ROADMAP.md),
[PAMvMCP's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-ROADMAP.md).
See also [History](History).
