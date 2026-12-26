# PAMv2

**Privileged Access Management for people and for AI agents.** PAMv2 keeps privileged
credentials in a vault and stands between whoever asks for access and the machine. It
authenticates the requester, opens the credential just in time, uses it itself, and records what
happened. The secret reaches the target and never the requester.

> ⚠️ **Alpha · for learning purposes.** PAMv2 is an educational project. Nobody outside it has audited
> it, and it is not production-ready. Do not trust it with real privileged credentials.

## What you get

- **Sessions without secrets.** SSH, databases, Windows, Kubernetes and desktops, with the
  credential injected by the gateway and never shown to the operator.
- **A control point for AI agents.** An MCP front door that decides every tool call from policy,
  writes the intent to a hash chain before it runs, and can hold a call for a human.
- **Evidence by default.** Recorded sessions, a tamper-evident audit trail, OCSF export to a SIEM.
- **One stack.** Go and PostgreSQL, deployed as code: Docker Compose, Kubernetes, Helm,
  Terraform or a virtual appliance.

## Start here

| I want to… | Page |
|---|---|
| Run it in a few minutes | [Getting Started](Getting-Started) |
| Understand the vocabulary | [Concepts](Concepts) |
| See how the pieces fit | [Architecture](Architecture) |
| Give people access to machines | [The Server](The-Server) |
| Give AI agents access to tools | [The Agent Broker](The-Agent-Broker) |
| Deploy it properly | [Deployment](Deployment) |
| Find a setting | [Configuration](Configuration) |
| Judge how safe it is | [Security Model](Security-Model) |
| Run it day to day | [Operations](Operations) |
| Know what is finished and what is not | [Roadmap and Status](Roadmap-and-Status) |
| Change the code | [Development](Development) |
| Ask a quick question | [FAQ](FAQ) |

## The idea in one picture

```mermaid
flowchart LR
    person["Person"] -- "session" --> server["The server"]
    agent["AI agent"] -- "tool call" --> broker["The agent broker"]
    server -- "credential, just in time" --> targets["Targets"]
    broker -- "credential, just in time" --> targets
    server -. "records" .-> audit[("One audit trail")]
    broker -. "records" .-> audit
```

A **person** opens a session (SSH, RDP, a database, Kubernetes) through the **server**. An
**AI agent** calls a tool over the Model Context Protocol through the **agent broker**. Neither
ever holds the credential, so a stolen laptop or a hijacked agent has nothing to steal.

## Where PAMv2 stands

PAMv2 is the merge of two projects, PAMv1 and PAMvMCP. **Phase 37 of 38 has shipped**: both live in one repository, one Go module and one CI, under one
name; one tag releases both, both seal their secrets with one vault, both can run on one
database with one migration history, and both know the same people, signed in once; `pam-server`
runs the agent broker in its process, where the agent broker's targets, credentials and grants are
the server's and its audit rows are the server's one trail. Phase 7 made them **one program**:
`pam-server` is the one binary, with one configuration and one console, and runs the agent
broker when its policy file is set; the agent broker's documents are the repository's own. Phase 8 left one package for each job, Phase 9 one name for each person, Phase 10 reviewed the
merged whole, Phase 11 made keys say what they are, Phase 12 deepened sign-in, Phase 13 gave
people and agents one view of risk, Phase 14 closed what the audits left open, Phase 15 made
the runs on real software CI, Phase 16 made groups grant subjects, Phase 17 made the record
searchable and retention safe for the chain, Phase 18 made one account serve many targets, and
Phase 19 let certificates sign people and agents in, Phase 20 made the secrets survive the PAM
in an escrow export, Phase 21 tunnels to what speaks no protocol PAMv2 knows, Phase 22 made
a FIPS build and one cipher profile for both builds, Phase 23 takes groups and their
members from the identity provider over SCIM, Phase 24 runs the SQL Server gateway, the
browser extension and External Secrets Operator against the real software in CI, Phase 25
exports the trail's signed head on a schedule and checks the trail against it, and Phase 26
sends a signed notice when a secret rotates, Phase 27 keeps the SSH certificate authority's
key in an HSM or in Vault, Phase 28 finds the SSH keys standing on targets, Phase 29
brokers MySQL sessions, Phase 30 web sessions to self-hosted consoles, Phase 31 shells in
Kubernetes pods, Phase 32 keeps the evidence in a bucket nobody can delete from early, Phase
33 puts a person in a directory group for an approved window only, Phase 34 makes a MySQL or
MariaDB account for each session and drops it after, Phase 35 removes a standing key a scan
found once a second administrator approves, Phase 36 reads an agent's lineage in one place:
who it is, who answers for it, for whom it acted, what it may reach and what it did, and
Phase 37 keeps what is deleted, sealed, so that it can come back. The
[roadmap](Roadmap-and-Status) says how it got here, and what is planned next: Phase 38, a password changed at the hour its owner chose.

| | Version | Published image |
|---|---|---|
| PAMv2, `pam-server` | v0.4.7 | `ghcr.io/morandeirachema/pamv2:0.4.7`, signed and attested |
| PAMv2, `pam-server`, its FIPS build | v0.4.7 | `ghcr.io/morandeirachema/pamv2:0.4.7-fips`, signed and attested |
| The agent broker, `pam-broker` (in `pam-server` since Phase 7) | v0.1.0, the last of its own | `ghcr.io/morandeirachema/pamv2-broker:0.1.0`, signed and attested |

## About this wiki

The wiki is the guided tour. The reference documents, which go further and are kept in step
with the code, live in the repository: start at the
[documentation hub](https://github.com/morandeirachema/PAMv2/blob/main/docs/README.md).

These pages are published from the
[`wiki/`](https://github.com/morandeirachema/PAMv2/tree/main/wiki) directory of the
repository. To change one, edit it there and open a pull request; an edit made here is
overwritten by the next publish.
