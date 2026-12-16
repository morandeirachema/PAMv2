# Contributing to PAMv2

PAMv2 is an **educational, alpha** PAM — built to be read, run and learned from.
Contributions are welcome under that framing: clarity beats cleverness, and a
change that makes the system easier to understand is as valuable as a feature.

## Your first contribution

```mermaid
flowchart LR
    a["Pick a topic<br/>one per PR"] --> b["Branch from main"]
    b --> c["Change the code<br/>and its docs together"]
    c --> d["Run the checks<br/>locally"]
    d --> e["Open a PR"]
    e --> f{"CI green?<br/>all 9 jobs"}
    f -- "no" --> c
    f -- "yes" --> g["Review and merge"]
```

**Before you open a PR:**

- [ ] The change leaves both programs working, with its tests
- [ ] The docs that describe it moved in the same change, with their change-log rows
- [ ] `gofmt -l .` prints nothing; `go vet`, `staticcheck` and `go test -race ./...` pass
- [ ] `go test ./internal/releasedocs` passes if you touched a Markdown file
- [ ] No real credential, hostname or key anywhere in the diff

**Where does my change go?**

| If you are changing… | Look in | Its docs |
|---|---|---|
| How people reach machines (SSH, databases, RDP, Kubernetes) | [`internal/`](internal) at the root | [`docs/`](docs) |
| How AI agents call tools | [`internal/agents/`](internal/agents) | [`docs/AGENT-BROKER*`](docs/AGENT-BROKER.md) |
| A deployment | `deploy/` (the agent broker's examples in `deploy/agent-broker/`) | The directory's README and the wiki's *Deployment* |
| What a newcomer reads first | [`wiki/`](wiki), the root README | Held by `internal/releasedocs` |

## Two trees, one module

PAMv2 is the merge of two projects, and for now two programs:

- **The server** (`pam-server`, the code that was PAMv1) is the trunk: `cmd/`,
  `internal/`, `deploy/` and `docs/` at the repository root.
- **The agent broker** (the code that was PAMvMCP) runs in `pam-server` when
  its policy file is set. Its packages are [`internal/agents/`](internal/agents);
  its documents are [`docs/AGENT-BROKER*`](docs/AGENT-BROKER.md) and its deployment
  examples [`deploy/agent-broker/`](deploy/agent-broker/README.md).

They share one Go module, one CI and these rules. [ROADMAP.md](ROADMAP.md)
merges them phase by phase; a change that moves the merge forward follows its
rules: both programs work afterwards, the stronger of two copies wins and the
weaker is deleted, and shared code goes to the root `internal/`.

## Ground rules

1. **Every change leaves the system functional end to end.** The project is
   built phase by phase ([ROADMAP.md](ROADMAP.md) fixes the order) with one
   rule: both programs run, pass tests, and deploy as code after every merge.
   Do not land half of something.
2. **Docs move in the same change as the code.** The architecture docs, guides
   and READMEs are living documents (see [docs/README.md](docs/README.md)):
   if you change structure, packages, schema, wire formats, env vars or the
   audit vocabulary, update the relevant doc — and its change-log table — in
   the same PR. Both halves' are in [`docs/`](docs) (the agent broker's are
   `AGENT-BROKER*`), and what a newcomer reads first is
   the wiki, edited in [`wiki/`](wiki).
3. **Security invariants are non-negotiable.** They are listed in each tree's
   low-level architecture, §6
   ([server](docs/ARCHITECTURE-LOW-LEVEL.md),
   [agent broker](docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md)) —
   constant-time comparisons, secrets never serialized or logged, every secret
   use audited, AAD built only via the `store.*AAD` helpers. Treat them as
   tests written in prose.
4. **Tests exercise real behavior.** The house style avoids mocks on
   security-critical paths: the proxy tests dial a real in-process sshd that
   accepts only the vaulted password; `cmd/pam-server` tests boot the real
   server and shut it down with a real SIGTERM. Prefer that style.
5. **Report vulnerabilities privately** per [SECURITY.md](SECURITY.md), not in
   public issues.

## Building and testing

Go ≥ 1.26 (`go.mod` names toolchain go1.27.4: an older Go fetches it on first use, unless `GOTOOLCHAIN=local`) and no Makefile — raw Go tooling, from the repository root:

```bash
go build ./...                # build everything: pam-server, pam-agent, archgen
go test -race ./...           # what CI runs, over the whole module
go test -race ./internal/agents/...   # the agent broker's packages only
gofmt -l .                    # must print nothing
go vet ./...
staticcheck ./...             # go install honnef.co/go/tools/cmd/staticcheck@latest
govulncheck ./...             # go install golang.org/x/vuln/cmd/govulncheck@latest; CI accepts
                              #   the advisories in .github/govulncheck-accepted.txt
# gosec, once per tree: each keeps the gate it had before the merge
gosec -confidence high -exclude=G104,G115,G306 -exclude-dir=agents ./...
gosec -confidence high -exclude=G104,G115 ./internal/agents/...    # CI pins v2.30.0 for this one
go run ./cmd/archgen          # regenerates docs/ARCHITECTURE-DIAGRAMS.md; CI diffs it
go test ./internal/releasedocs   # the documents: status lines, every Markdown link, name casing
```

Run it locally with no database:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=$(openssl rand -hex 24)
export PAM_DATABASE_URL=memory
./pam-server                  # portal on :8080, SSH proxy on :2222
```

And with the agent broker, in the same process:

```bash
export PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml
./pam-server                  # and the agent broker: its console under /agents/, /mcp on :8081
```

## Keeping up with the market

The *Coverage vs. commercial PAM* section of [docs/SERVER.md](docs/SERVER.md)
(PAMv1's README, until PAMv2) is a series of dated
research passes ("tiers") against the products the server measures itself by —
since Tier 11, Idira (Palo Alto Networks, formerly CyberArk), BeyondTrust and
Delinea, the Leaders of the Gartner Magic Quadrant for PAM. Idira's dated
changes come in its monthly *Platform Updates* posts on the Identity Security
blog (Tier 14); its old documentation release notes on docs.cyberark.com no
longer load.

A pass goes stale the day after it is written, so a weekly workflow
(`.github/workflows/vendor-watch.yml`) checks whether those vendors have
published release notes since the last one and opens an issue titled *Vendor
watch: there is something new to read* when they have, when a dated reminder
comes due, or when the last pass is more than 90 days old. Run it by hand
with:

```bash
.github/scripts/vendor-watch.sh .github/vendor-watch.json   # needs curl and jq
```

Two kinds of check. `sources` are single pages a vendor is expected to
publish next, each asked "does it exist yet?". `indexes`
are changelog index pages with the entries already read: any other entry an
index links to is reported, whatever it is called. The second exists because
the first missed thirteen BeyondTrust releases whose names nobody could have
guessed (Insights `2608`, `2609`, `26-10`, `26-11`; Pathfinder `2609`). After
a pass, add every entry you read to its index's `known`.

A pull request that changes the baseline, the script or the workflow runs the
check too (without opening an issue), so a mistake in any of them shows up in
that pull request.

The workflow reads nothing; a pass is a person's work:

1. Read each release, feature by feature. Prefer release notes and
   documentation to press pages: a row needs a mechanism, not a slogan.
2. **Check every candidate against the code** — routes, env vars, store
   types — before listing it. Most "gaps" a first reading finds are already
   shipped under another name.
3. Record the pass as the next tier in `docs/SERVER.md`: what was read, what was
   not, one row per real gap. A row that gets built is a phase of
   [ROADMAP.md](ROADMAP.md), PAMv2's, planned there first; strike the row as it lands.
   What needs infrastructure this repository cannot exercise honestly goes
   in `docs/EXTERNAL-INFRA-GAPS.md`, not in a row.
4. Update `.github/vendor-watch.json`: remove the pages you read, add the
   next ones each vendor will publish (a `placeholder` phrase if the vendor
   posts coming-soon pages early), and set `last_pass`. Close the issue.

## Style

- Every Go function carries a doc comment. Write it for a developer who knows
  programming but not Go — say what the function is *for*, not what each line
  does.
- Code comments state constraints the code cannot show; they do not narrate.
- Diagrams in docs are Mermaid, not ASCII art.
- The portal is deliberately an AS/400 / IBM 5250 green-screen and
  keyboard-first. Do not modernize it.

## Pull requests

- Branch from `main`; keep one topic per PR.
- CI must be green: gofmt, vet, staticcheck, govulncheck, gosec, build, the
  architecture-diagram drift gate, `go test -race` over the whole module (with
  the live-Postgres, live-SQL-Server, SoftHSM, image, manifest-validation,
  Terraform, SOPS and MySQL jobs alongside, and the real-software job, which upgrades the last
  release's image and runs real clients against the one built: ten jobs in all).
- PRs are squash-merged; write the PR title as the commit subject you want in
  history.
- Never include a real credential, hostname or key in code, tests, issues or
  fixtures — including "temporarily".
