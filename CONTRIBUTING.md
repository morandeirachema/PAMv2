# Contributing to PAMv1

PAMv1 is an **educational, beta** PAM — built to be read, run and learned from.
Contributions are welcome under that framing: clarity beats cleverness, and a
change that makes the system easier to understand is as valuable as a feature.

## Ground rules

1. **Every change leaves the system functional end to end.** The project is
   built phase by phase with one rule: it runs, passes tests, and deploys as
   code after every merge. Do not land half of something.
2. **Docs move in the same change as the code.** The architecture docs, guides
   and READMEs are living documents (see [docs/README.md](docs/README.md)):
   if you change structure, packages, schema, wire formats, env vars or the
   audit vocabulary, update the relevant doc — and its change-log table — in
   the same PR.
3. **Security invariants are non-negotiable.** They are listed in
   [docs/ARCHITECTURE-LOW-LEVEL.md](docs/ARCHITECTURE-LOW-LEVEL.md) §6 —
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

Go ≥ 1.26 and no Makefile — raw Go tooling:

```bash
go build ./...                # build everything
go test -race ./...           # what CI runs
gofmt -l .                    # must print nothing
go vet ./...
staticcheck ./...             # go install honnef.co/go/tools/cmd/staticcheck@latest
govulncheck ./...             # go install golang.org/x/vuln/cmd/govulncheck@latest; CI accepts
                              #   the advisories in .github/govulncheck-accepted.txt
gosec -confidence high -exclude=G104,G115,G304,G306,G101 ./...
go run ./cmd/archgen          # regenerates docs/ARCHITECTURE-DIAGRAMS.md; CI diffs it
```

Run it locally with no database:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=$(openssl rand -hex 24)
export PAM_DATABASE_URL=memory
./pam-server                  # portal on :8080, SSH proxy on :2222
```

## Keeping up with the market

The README's *Coverage vs. commercial PAM* section is a series of dated
research passes ("tiers") against the products PAMv1 measures itself by —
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
publish next, each asked "does it exist yet?". `indexes` (since Phase 311)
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
3. Record the pass as the next tier in `README.md`: what was read, what was
   not, one row per real gap. Ship rows as phases, striking each as it lands.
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
  architecture-diagram drift gate, `go test -race` (with live-Postgres, SoftHSM
  and manifest-validation jobs alongside).
- PRs are squash-merged; write the PR title as the commit subject you want in
  history.
- Never include a real credential, hostname or key in code, tests, issues or
  fixtures — including "temporarily".
