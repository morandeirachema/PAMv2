# Roadmap and Status

PAMv2 is being assembled from two working programs. This page says where that stands. The
authoritative version, with each phase's scope and its "done when", is
[ROADMAP.md](https://github.com/morandeirachema/PAMv2/blob/main/ROADMAP.md).

## Today

**Phase 0 of 7 has shipped.**

| What you can rely on | What is not there yet |
|---|---|
| Both programs build from one repository and one Go module | One program: they are still two |
| One CI runs both test suites, both images and both sets of manifests | A release under the PAMv2 name |
| Each program does everything it did before the merge | A shared vault, database, sign-in or audit trail |
| Both git histories and all 159 release tags are preserved | A published image for the agent broker |

The server is at **v0.0.82**, the agent broker at **v0.1.70**: their last releases as PAMv1 and
PAMvMCP. **Phase 1 is under way:** the images, the chart, the Kubernetes objects and the agent
broker's binary (`pam-broker`) carry PAMv2's names, the release pipeline publishes both
programs, and the phase ships with the tag `v0.1.0`.

## The phases

Every phase leaves both programs working, and ships with its tests and its deployment code.

| Phase | What | Status |
|---|---|---|
| 0 | **One repository.** Both histories, one Go module, one CI, one set of product documents | ✅ Shipped |
| 1 | **One name, first release.** Images, chart and binaries named for PAMv2; a signed release of both programs. Under way: ships with the tag v0.1.0 | Planned |
| 2 | **One vault.** The agent broker adopts the server's envelope encryption and its key providers | Planned |
| 3 | **One store.** One PostgreSQL schema and one migration history | Planned |
| 4 | **One identity.** One set of users, roles and sign-in for both programs | Planned |
| 5 | **One agent broker.** The server's smaller broker gives way to the agent broker's | Planned |
| 6 | **One audit trail.** One hash-chained record, one OCSF mapping, one stream to a SIEM | Planned |
| 7 | **One program.** One console, one configuration, one binary | Planned |

```mermaid
flowchart LR
    p0["0 · One repository<br/>✅ shipped"]:::done --> p1["1 · One name,<br/>first release"]
    p1 --> p2["2 · One vault"]
    p2 --> p3["3 · One store"]
    p3 --> p4["4 · One identity"]
    p4 --> p5["5 · One agent broker"]
    p5 --> p6["6 · One audit trail"]
    p6 --> p7["7 · One program"]
    classDef done fill:#1f6f43,color:#fff,stroke:#1f6f43
```

## Why this order

The vault comes before the store because every other table refers to what the vault protects.
The store comes before identity because users and roles are rows. Identity comes before the
agent broker moves in, so that the humans who own and approve agents are already the same
people. The audit trail is merged once everything that writes to it is in one place. The console
and the binary are last because they are the surface over all of it.

## The rules

1. Both programs work after every phase.
2. Of two copies of the same thing, the stronger one wins and the weaker one is deleted.
3. Shared code lives in the root `internal/`; `agentbroker/internal/` only shrinks.
4. A change of data format ships with its migration and a test that reads the old format.
5. Go and PostgreSQL; a 5250 green-screen console; infrastructure as code.

## Open items inherited from the two projects

- A workload sign-in with a token signed by a real Entra ID tenant has not been exercised end
  to end.
- Both compose files and CI are on PostgreSQL 19. A deployment with a 17 or 18 data volume
  moves by dump and restore; the procedure is in the
  [Docker deployment notes](https://github.com/morandeirachema/PAMv2/blob/main/deploy/docker/README.md#upgrading-from-postgresql-17-or-18).
- One finding of the December 2026 review of the server is open (CX in its
  [self-audit](https://github.com/morandeirachema/PAMv2/blob/main/docs/SECURITY-GAPS.md)).
  A neighbour, DF, is closed for OIDC: a name belongs to the provider subject that first signed
  in under it. For SAML it is still a requirement on the provider: people must not be able to
  choose or change the attribute they are named by. CX:
  a grant, and what is kept per user such as a second factor, is matched by the exact spelling
  of a name, and a directory sign-in is always lower-case. Locks, deactivations, deny rules
  and four-eyes ignore the spelling already. Until every sign-in source names people in one
  canonical form (a migration), type names in lower case in grants and safe memberships.
- The server's own backlog: feature rows not yet built in its comparison with commercial
  products, and one flaky test under investigation.
- The agent broker's strictest SQL Server TLS modes have not been run against a real server.

Each is described in the roadmap.

## What happened before

The 316 phases of PAMv1 and the 69 of PAMvMCP are on record:
[PAMv1's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-ROADMAP.md),
[PAMvMCP's roadmap](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-ROADMAP.md).
See also [History](History).
