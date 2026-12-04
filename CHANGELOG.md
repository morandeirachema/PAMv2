# Changelog

All notable changes to PAMv2. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the plan and the status of each
phase are in [ROADMAP.md](ROADMAP.md).

PAMv2 continues two projects. What each released before the merge is in its own changelog,
kept as it was written:

- **The server**: [PAMv1, v0.10.0 to v0.0.82](docs/history/PAMv1-CHANGELOG.md).
- **The agent broker**: [PAMvMCP, v0.1.0 to v0.1.70](agentbroker/CHANGELOG.md).

## [Unreleased]

### Phase 0: one repository (2026-12-04)

PAMv1 and PAMvMCP become one repository and one Go module. Neither program's behaviour
changes: this phase moves code and documents, and changes how they are built and tested.

**Added**

- The agent broker, under `agentbroker/`, with PAMvMCP's whole history. PAMv1's history is the
  trunk. Every commit keeps its hash; the 159 release tags of both projects are carried as
  `pamv1/…` and `pamvmcp/…`.
- Five CI jobs for the agent broker (`broker-test`, `broker-pgstore`, `broker-mssql`,
  `broker-image`, `broker-manifests`) beside the server's seven.
- Dependabot coverage of the agent broker's Dockerfile and compose file.
- PAMv2's own README (English and Spanish), roadmap and changelog, and a wiki published from
  `wiki/`.
- Three documentation tests: every link in every Markdown file leads somewhere (relative
  links, full addresses into this repository, links between wiki pages), the README's status
  line agrees with the roadmap and with both programs' changelogs, and every maturity banner
  says the same word. The name-casing test now also holds `pamv2`.
- One `CONTRIBUTING.md` and one `SECURITY.md` for both programs. Private vulnerability
  reporting, which both policies pointed to, is switched on for this repository.

**Changed**

- **PAMv2 is alpha.** PAMv1 called itself beta; PAMvMCP, alpha. The product they become is
  alpha until its roadmap has merged the two programs, and every maturity banner in the
  server's documents, and its Helm chart's description, now says so. A test holds the banners
  to one word.
- **The Go module is `github.com/morandeirachema/pamv2`.** The server's packages moved from
  `…/pamv1/internal/…` to `…/pamv2/internal/…`, the agent broker's from `…/pamvmcp/internal/…`
  to `…/pamv2/agentbroker/internal/…`. All of them are `internal`, so nothing outside this
  repository imports them.
- **One `go.mod`, at the repository root.** It keeps every version PAMv1 required, adds
  `github.com/microsoft/go-mssqldb` for the agent broker, and carries the agent broker's
  `toolchain go1.27.4` line.
- **The agent broker's image builds from the repository root**:
  `docker build -f agentbroker/deploy/docker/Dockerfile .` Its compose file does this already;
  a build command run from `agentbroker/` no longer works.
- **The server's top-level documents moved** to make room for the product's:
  `README.md` to [`docs/SERVER.md`](docs/SERVER.md), `README.es.md` to
  [`docs/SERVER.es.md`](docs/SERVER.es.md), `ROADMAP.md` and `CHANGELOG.md` to
  [`docs/history/`](docs/history). Every link to them was rewritten.
- Links to the PAMv1 and PAMvMCP repositories point to this one. A link to a release of either
  goes to the same tag under its prefix.
- **A version tag does not release anything yet.** The release workflow is PAMv1's, and here
  it would publish the server alone under a name no manifest pins, so it fails a `v*` tag in
  its first step until Phase 1 makes it release both programs. Its manual rehearsal still runs.
- **Verifying build provenance** of the published image reads the attestation from the
  registry: `gh attestation verify … --repo morandeirachema/PAMv1 --bundle-from-oci`. The
  two `cosign` commands are unchanged; all three still name PAMv1's release workflow, which
  built and signed every image so far.
- `.dockerignore` keeps `.env`, key and certificate files out of the build context at any
  depth, not only at the root, now that the context holds two trees.
- The virtual appliance stamps the server's version from the server's own tags, and the source
  tree it carries is PAMv2's.

**Not changed**

- No release. The server's published image is still `ghcr.io/morandeirachema/pamv1:0.0.82`,
  and the deploy manifests pin it. The agent broker has no published image.
- What is deployed keeps its names: the Helm chart and Kubernetes objects are `pamv1`, the
  agent broker's binary is `pamvmcp`. Phase 1 renames them.
- No database migration, no setting, no route and no audit action was added, removed or
  renamed in either program.

[Unreleased]: https://github.com/morandeirachema/PAMv2/commits/main
