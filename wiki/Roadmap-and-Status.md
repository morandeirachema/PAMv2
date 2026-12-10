# Roadmap and Status

PAMv2 is being assembled from two working programs. This page says where that stands. The
authoritative version, with each phase's scope and its "done when", is
[ROADMAP.md](https://github.com/morandeirachema/PAMv2/blob/main/ROADMAP.md).

## Today

**Phase 13 of 13 has shipped.** Phase 1 shipped as release v0.1.0, and Phases 2 to 7 as
release v0.1.1; Phases 8 to 13 are on `main`, not yet released. No phase is planned.

| What you can rely on | What is not there yet |
|---|---|
| One binary, `pam-server`, which runs the agent broker in its process, with one configuration and one console | |
| One CI runs every test suite, boots the one image with the agent broker on, and checks one set of manifests | |
| Both programs seal their secrets with one vault and the same key providers | |
| Both programs can run against one PostgreSQL database, each in its own schema, with one table of people and one sign-in | |
| One tag releases PAMv2, signed and attested: v0.1.1 | A release that is not a pre-release: PAMv2 is alpha, and leaving alpha is the maintainer's decision |
| Each program does everything it did before the merge | |
| One package for each job: only the agent broker's four layers share a name with the server's | |
| One name per person, whichever door they sign in through: one second factor, one set of grants | |
| Tokens people make for themselves; agent keys a secret scanner recognises, with a ceiling on their life | |
| Login lifetime and idle timeout, a second-factor window, factor rescue, SSH and FIDO2 keys at the proxy, each off unless set | |
| One risk engine for people and agents; findings filtered; who holds the most privilege, people and agents in one list | |
| In `pam-server`, one inventory: the agent broker's targets, credentials and grants are the server's | |
| One audit trail, chained always: in `pam-server` both programs' rows, one SIEM stream, one signed export | |
| Both git histories and all 159 predecessor release tags are preserved | |

PAMv2 is at **v0.1.1**: the image `ghcr.io/morandeirachema/pamv2`, with the agent broker in it,
and the chart and the Kubernetes objects named for PAMv2. v0.1.0 was the last release with the
agent broker's binary, `pam-broker`, and its image, `ghcr.io/morandeirachema/pamv2-broker`. The
[changelog](https://github.com/morandeirachema/PAMv2/blob/main/CHANGELOG.md) records the digests.

## The phases

Every phase leaves both programs working, and ships with its tests and its deployment code.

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
    classDef done fill:#1f6f43,color:#fff,stroke:#1f6f43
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
  left open, the cost of the privilege ranking on a large estate (EB).
  For SAML, people must still not be able to choose or change the attribute they are named by
  (a requirement on the provider, in the admin guide).
- The server's own backlog: feature rows not yet built in its comparison with commercial
  products, and one flaky test under investigation.
- The agent broker's strictest SQL Server TLS modes have not been run against a real server.

Each is described in the roadmap.

## What happened before

The 316 phases of PAMv1 and the 69 of PAMvMCP are on record:
[PAMv1's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-ROADMAP.md),
[PAMvMCP's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-ROADMAP.md).
See also [History](History).
