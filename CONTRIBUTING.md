# Contributing to PAMvMCP

Thanks for your interest. PAMvMCP is an educational project; contributions that keep it
honest, small and well-tested are welcome.

- **Follow the roadmap.** `ROADMAP.md` fixes phase order. Work on the current phase, or open an
  issue to propose a change to the plan first.
- **Every change is functional end to end.** It builds, `go test -race ./...` passes, `gofmt -l .`
  prints nothing, and `staticcheck`, `govulncheck` and `gosec` are clean.
- **Update the living docs in the same change** — see `CLAUDE.md` → Conventions.
- **Audit everything sensitive**; never log, return or serialize a secret.
- **Prove, don't mock, the security path.** If your change touches credential injection, policy
  or the audit chain, add a test that demonstrates the property end to end.

Open a pull request against `main` with a clear description of what changed and why.
