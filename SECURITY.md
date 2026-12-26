# Security Policy

## What this project is, and what that means for you

PAMv2 is an **educational, alpha** Privileged Access Management system, in two
halves of one program, `pam-server`: the **server** (the code that was PAMv1) for
people, and the **agent broker** (the code that was PAMvMCP, in
[`internal/agents/`](internal/agents), on when its policy file is set) for AI
agents. This policy covers both.

Each has swept itself: the server closed every finding of its own
[security self-audit](docs/SECURITY-GAPS.md) and of its two dated audit passes
([2026-08-26](docs/history/PAMv1-SECURITY-AUDIT-2026-08-26.md),
[2026-08-27](docs/history/PAMv1-SECURITY-AUDIT-2026-08-27.md)); the agent broker keeps
[its own](docs/AGENT-BROKER-SECURITY-GAPS.md), eight reviews deep. Neither **has
been audited by anyone outside the project**, and PAMv2 is **not
production-ready**.

Please do not use it to guard real privileged credentials. If you have, treat
that as the finding and rotate them.

## In short

```mermaid
flowchart LR
    f["You find<br/>a flaw"] --> r["Report it privately<br/>Security tab → Report a vulnerability"]
    r --> a["Acknowledgement"]
    a --> t["Triage and a fix<br/>best effort, single maintainer"]
    t --> rel["A new signed release<br/>and an advisory"]
```

| | |
|---|---|
| **Report it here** | The repository's **Security** tab → **Report a vulnerability**. Never a public issue |
| **In scope** | Anything that breaks an invariant: a requester receiving a vaulted credential, a secret used without a record, authorization decided by the client, a tamper-evident trail that can be edited unnoticed, an agent call that escapes policy |
| **Out of scope** | The lack of an outside audit, documented deferrals, demo material, configurations the documentation warns against |
| **What you get** | An acknowledgement and a best-effort timeline. There is no commercial SLA |
| **Fixes ship as** | A new tagged, signed release, never a silent change on `main` |

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting on this repository — the
**Security** tab → **Report a vulnerability**. That opens a channel visible only
to the maintainer, and it is the preferred route because it keeps the report,
the discussion and the eventual advisory in one place.

Please include, as far as you can:

- what the flaw is, and which component it lives in (a file path or package name
  is ideal);
- how to reproduce it — a failing test, a `curl`, or a sequence of console
  actions is worth more than a description;
- what an attacker gains, and what they need to start with (an operator token? a
  database backup? network access to `:2222`?);
- the version or commit you were looking at.

You will get an acknowledgement. Because this is a single-maintainer educational
project, please expect **best-effort** timelines rather than a commercial SLA —
if that does not suit your disclosure needs, say so in the report and we will
agree something workable rather than leave you guessing.

## What is in scope

Anything that breaks one of the invariants this project is built around:

- **The requester never receives the vaulted credential**, whether a person at
  a terminal or an AI agent calling a tool. The secret is decrypted just-in-time
  inside PAMv2 and injected into the upstream connection.
- **Every use of a secret is audited**, and the security-critical paths fail
  closed when the audit trail is unavailable.
- **Authorization is enforced at the chokepoint**, not delegated to the client.
- **Secrets at rest are useless without the KEK**, and `SecretEnc` never
  serialises to any client.
- **The audit trail is tamper-evident**: in the server when the HMAC chain is
  enabled, in the agent broker always.
- **In the agent broker, nothing runs that was not decided and recorded first.**
  A call that matches no policy rule is denied; the intent is written to the
  chain before the call executes, and the call does not execute if it cannot
  be written.

Also in scope: privilege escalation between roles, authentication bypass on any
of the bearer surfaces, injection into a brokered session, and anything that lets
an agent's call escape the policy or approval gates described in the agent
threat models ([the agent broker's](docs/AGENT-THREAT-MODEL.md),
and [the server's](docs/AGENT-THREAT-MODEL.md) for its agent door):
tool poisoning, a pinned upstream tool that changes unnoticed, a confused
deputy, argument smuggling past a rule.

## What is out of scope

- **The absence of an external audit.** This is stated plainly above and in the
  README; it is a known limitation, not a vulnerability.
- **Deliberate, documented deferrals.** Items in
  [EXTERNAL-INFRA-GAPS.md](docs/EXTERNAL-INFRA-GAPS.md) need infrastructure or a
  paid account to build honestly and are recorded rather than faked.
- **Demo material.** `deploy/docker/docker-compose.rdp-demo.yml`, its throwaway
  xrdp target and the committed SOPS example key are all deliberately weak and
  labelled as such. The SOPS demo key is public on purpose.
- **Configuration choices the documentation warns against**, such as running
  without `PAM_SSH_KNOWN_HOSTS` — where the server logs a warning at startup. If you
  think a warning should be a refusal, that is a good issue, but file it as one.

## How this project already looks for its own problems

Reports are welcome regardless, but you may find it useful to know what has
already been swept:

- [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) — the server's living
  self-audit: every gap found, whether it was fixed, mitigated or deferred, and
  the reasoning. It includes a post-beta sweep of 30 findings and the six more
  that reviewing those fixes uncovered.
- [docs/AGENT-BROKER-SECURITY-GAPS.md](docs/AGENT-BROKER-SECURITY-GAPS.md) — the
  agent broker's, with every gap ranked and its status.
- CI gates every change on `gofmt`, `go vet`, `staticcheck`, `govulncheck`,
  `gosec`, `go test -race`, a live-PostgreSQL store contract for each program,
  the agent broker's SQL Server leg against a live SQL Server, a PKCS#11 build
  against SoftHSM2, and a check that the committed SOPS example really is
  encrypted. A reachable advisory that does not apply is accepted only in
  [.github/govulncheck-accepted.txt](.github/govulncheck-accepted.txt),
  each entry with its proof.
- The agent threat model maps agent access against the OWASP LLM Top 10, MITRE
  ATLAS and the MCP-specific threats, the server's agent door among the
  controls, and records which test proves each:
  [docs/AGENT-THREAT-MODEL.md](docs/AGENT-THREAT-MODEL.md).

## Supported versions

Fixes ship as **a new tagged, cosign-signed release** — never as an unreleased
change banked on `main`. The supported line is the **newest release**; a fix to
an older release is a new release on top of the newest, not a backport. `main`
between releases is pre-release: it holds every fix, but pin a tag or digest
for anything you run.

The newest release is **v0.4.7**, the fixes of findings GA and GB
([docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md)), which releases up to v0.4.6 have, on top of
v0.4.6's fixes of FY and FZ, which releases up to v0.4.5 have, v0.4.5's of FU to FX, which
releases up to v0.4.4 have, v0.4.4's of FS and FT, which releases up to v0.4.3 have, and v0.4.3's
of FP, FQ and FR, which v0.1.1 to v0.4.2 have, with its FIPS build; v0.1.0 also published the agent broker's own image, its last:

| Program | Image | Where |
|---|---|---|
| PAMv2, `pam-server` with the agent broker in it | `ghcr.io/morandeirachema/pamv2:0.4.7` | signed and attested; tag `v0.4.7`; its digest is in the [changelog](CHANGELOG.md) and on the [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.7) |
| Its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `ghcr.io/morandeirachema/pamv2:0.4.7-fips` | the same tag, signed and attested the same way; its digest beside the other |
| The agent broker, alone (v0.1.0) | `ghcr.io/morandeirachema/pamv2-broker:0.1.0` | its last release, not supported: the agent broker runs in `pam-server` |

The predecessors' releases (`pamv1/v…`, `pamvmcp/v…`) are not supported: their fixes ship in
PAMv2's.
