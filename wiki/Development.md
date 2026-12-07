# Development

How the repository is laid out, how to build and test it, and the conventions a change has to
follow.

## Layout

```
PAMv2/
├── go.mod, go.sum          one Go module for everything
├── cmd/
│   ├── pam-server/         the server
│   ├── pam-agent/          the outbound-only agent that runs on unreachable targets
│   └── archgen/            regenerates the architecture diagrams from the code
├── internal/               the server's packages (and, phase by phase, the shared core)
├── deploy/                 the server: Docker, Kubernetes, Helm, Terraform, appliance
├── docs/                   the server's reference documents, and docs/history/
├── agentbroker/            the agent broker: its own cmd/, internal/, deploy/, docs/
├── wiki/                   the source of this wiki
└── .github/                one CI workflow, the release workflow, Dependabot
```

Until Phase 5, Go's `internal` rule kept the agent broker's packages (`agentbroker/internal/`)
importable only from `agentbroker/`. Since Phase 5's first step they are `internal/agents/`,
which both programs can import; merging one of them into the server's package of the same
purpose is how a part of the merge gets done.

## Build and test

```bash
go build ./...             # both programs
go test ./...              # both suites
go test -race ./...        # what CI runs
gofmt -l .                 # must print nothing
go vet ./...
staticcheck ./...
go run ./cmd/archgen       # after changing routes, stores or the schema
```

To work on one program, name its tree: `go test ./agentbroker/...`, or
`go test ./internal/proxy -run TestJITInjection -v` for one test.

The suites that need a real PostgreSQL or SQL Server skip themselves unless
`PAM_TEST_DATABASE_URL` or `PAM_TEST_MSSQL_URL` is set. CI sets them.

## Continuous integration

One workflow, twelve jobs, on every push to `main` and every pull request.

```mermaid
flowchart LR
    push["Push or pull request"] --> ci{"CI: 12 jobs in parallel"}
    ci --> s["<b>Server</b><br/>test · pgstore · pkcs11<br/>docker · manifests<br/>terraform · sops"]
    ci --> b["<b>Agent broker</b><br/>broker-test · broker-pgstore<br/>broker-mssql · broker-image<br/>broker-manifests"]
    s --> ok{"All green?"}
    b --> ok
    ok -- "yes" --> merge["Mergeable"]
    ok -- "no" --> fix["Fix and push again"]
```

| Job | Checks |
|---|---|
| `test` | Formatting, `go vet`, `staticcheck`, `govulncheck`, `gosec` (for both trees), the build, the Windows cross-build of the agent, the console's JavaScript, the diagrams, fuzzing of the wire parsers, and the server's tests under the race detector |
| `pkcs11` | The HSM key provider against SoftHSM |
| `pgstore` | The server's store against a live PostgreSQL |
| `docker` | Both of the server's images |
| `manifests` | The Helm chart and the Kubernetes manifests |
| `terraform` | Formatting and validation of both modules |
| `sops` | That the committed example secret really is encrypted |
| `broker-test` | The agent broker's tests under the race detector |
| `broker-pgstore` | The agent broker's store against a live PostgreSQL |
| `broker-mssql` | The agent broker's SQL Server leg against a live SQL Server |
| `broker-image` | The agent broker's image: builds, answers `-version`, boots |
| `broker-manifests` | The agent broker's Kubernetes manifests and compose file |

A version tag releases both programs: the release workflow builds, signs and attests the
server's and the agent broker's images and publishes one GitHub release with their binaries.
It refuses a tag whose version the chart and the manifests do not already pin, so bump every
pin in the release commit first. Pushing a tag is the maintainer's call.

## Conventions

- **Phases.** New work is the next phase in
  [ROADMAP.md](https://github.com/morandeirachema/PAMv2/blob/main/ROADMAP.md). A phase is done
  when it runs end to end, passes its tests and deploys as code.
- **Living documents.** A change to structure, schema, wire formats, settings or the audit
  vocabulary updates the documents that describe it in the same change. Tests hold the
  documents to the code where they can: the status lines, every relative link, the diagrams.
- **Tests exercise the real thing.** The security-critical path is tested end to end against a
  real counterpart (an in-process SSH server that accepts only the vaulted password, a live
  PostgreSQL), not against a mock.
- **Audit everything sensitive.** An action that touches a target, a credential or a session
  writes an audit entry with an actor.
- **Never inline the vault's binding.** A secret is encrypted and decrypted with the same
  helper (`store.CredentialAAD`), so the two sides cannot drift apart.
- **Names.** PAMv2 in prose; lowercase `pamv2` only where it is an identifier.
- **One author.** Commits carry no co-author or bot attribution. A Dependabot change is landed
  as the maintainer's own commit and its pull request closed.
- **Nothing by hand.** Infrastructure is code under `deploy/`.

## Contributing

Read [CONTRIBUTING.md](https://github.com/morandeirachema/PAMv2/blob/main/CONTRIBUTING.md), and
the [code guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/CODE-GUIDE.md) for a
walk through the server's code. Report security problems privately, as
[Security Model](Security-Model) explains.

## Editing this wiki

The pages are Markdown files in
[`wiki/`](https://github.com/morandeirachema/PAMv2/tree/main/wiki). A link to another page is
its name (`[Deployment](Deployment)`); a link into the repository is a full address on `main`.
`go test ./internal/releasedocs` follows both kinds and fails on one that leads nowhere. A
workflow publishes the directory to the wiki when a change to it reaches `main`.
