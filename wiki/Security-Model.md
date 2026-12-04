# Security Model

What PAMv2 promises, what it does not, and how to check.

> PAMv2 is alpha software for learning. Its only audits are its own. Treat every claim on this
> page as a design goal backed by tests, not as an assurance.

## The invariants

These are the properties the code is built around. A change that breaks one is a bug, whatever
else it does.

1. **A session or a tool call never hands the credential to the requester.** The secret is
   opened inside PAMv2 and put into the upstream connection, and the stored ciphertext is
   excluded from every API response. The server's reveal and check-out are separate paths for a
   person with that right: each is audited, refuses if the audit record cannot be written, and
   `PAM_REVEAL_DISABLED` restricts reveal to break-glass.
2. **Every use of a secret is recorded**, with who used it. A session, an agent's tool call, a
   rotation, a reconcile and an account scan are recorded *before* the secret is opened, and do
   not happen when that record cannot be written. A single command brokered over the REST API
   (WinRM, a Kubernetes operation) and a desktop opened in the console are recorded as they
   complete or connect: if that record cannot be written the result is withheld and the
   desktop is closed, but the target has been reached. Moving those three to "recorded first"
   is an open item in the server's self-audit.
3. **Authorization is enforced at the chokepoint**, never delegated to the client.
4. **Secrets at rest are useless without the key.** Each is encrypted with AES-256-GCM, bound to
   the row it belongs to: a ciphertext copied to another row does not open.
5. **The audit trail can be made tamper-evident.** Entries are chained with a keyed hash, so
   an edit is detectable; a signed head is what catches entries cut from the end. The agent
   broker always chains its tool-call trail (every call's lifecycle and every human decision)
   and signs the head; its administrative events are a plain table, covered by the signature on
   an exported evidence pack. The server chains its audit trail when `PAM_AUDIT_HMAC_KEY` is
   set, and signs the head when `PAM_AUDIT_SIGN_SEED` is set too. Without the first, the
   server's trail is an ordinary table.
6. **Comparisons of secrets take constant time**, and the emergency key is stored only as a
   hash.
7. **Fail closed.** Bad configuration or an unloadable policy stops the program at startup, and
   an unavailable audit trail refuses the request. A policy edit that does not load later
   leaves the previous policy in force and raises an alert.

## The layers a request crosses

```mermaid
flowchart TB
    subgraph outside["Outside the boundary: nothing here ever holds a target credential"]
        req["Person or AI agent"]
    end
    subgraph pam["PAMv2"]
        direction TB
        a["1. Authenticate<br/>key, SSO, MFA, signed agent identity"]
        b["2. Authorize<br/>roles, grants, safes, policy over tool and arguments"]
        c["3. Approve<br/>a second human, when a rule says so"]
        d["4. Record first<br/>audit event or chain row, before anything runs"]
        e["5. Open the secret just in time<br/>AES-256-GCM, bound to its row"]
        a --> b --> c --> d --> e
    end
    subgraph inside["The target"]
        t["Host · database · cluster · API"]
    end
    req --> a
    e -- "secret injected into the connection" --> t
    t -- "result only" --> req
```

Each layer fails closed: a request that cannot pass one stops there, and a layer that cannot
do its job (an unwritable audit trail, a policy that does not load) refuses instead of
continuing without it.

## What it protects against

| Threat | Control |
|---|---|
| A stolen laptop, a phished engineer | There is no target password on the laptop or in the engineer's head |
| An insider reusing access later | Credentials rotate; access can be limited by grants and safes, and can need approval and a reason each time |
| A prompt-injected or compromised agent | It can only call tools policy allows, with arguments policy allows; risky calls wait for a human |
| A tool whose description is rewritten to mislead an agent | Upstream tools are pinned by hash; a changed tool is refused |
| A database backup in the wrong hands | Ciphertext without the key; the key is kept elsewhere, optionally in an HSM or a cloud KMS |
| Someone editing the record | With the chain on, it breaks, and verification says where |
| A tampered release | Images are signed keylessly and carry an SBOM and build provenance |

## What it does not protect against

- **An administrator of PAMv2 itself.** Someone who holds the master key and the database holds
  everything. Splitting the emergency key and keeping the wrapping key in an HSM raise the cost;
  they do not remove the trust.
- **What a person types into an interactive shell.** A session is recorded and can be watched
  and ended, but an interactive terminal is not parsed. The command deny list is a guard rail.
- **A target that is compromised already.** PAMv2 controls the way in, not what runs there.
- **Its own undiscovered bugs.** No outside audit has looked for them.

## How it checks itself

- **Self-audits**, kept current: [the server's](https://github.com/morandeirachema/PAMv2/blob/main/docs/SECURITY-GAPS.md)
  and [the agent broker's](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/SECURITY-GAPS.md).
  Each lists every gap found, whether it was fixed, mitigated or deferred, and why.
- **Threat models**: the [agent threat model](https://github.com/morandeirachema/PAMv2/blob/main/agentbroker/docs/AGENT-THREAT-MODEL.md)
  maps the OWASP LLM Top 10, MITRE ATLAS and MCP-specific threats to controls, each with the
  phase that built it. The server has [its own](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-THREAT-MODEL.md)
  for its built-in broker, which names the test that proves each control.
- **Tests that exercise the real path.** The SSH tests run against an in-process SSH server
  that accepts only the vaulted password, so a passing test proves the client never had it.
- **CI on every change**: formatting, `go vet`, `staticcheck`, `govulncheck`, `gosec`, the race
  detector, both stores against a live PostgreSQL, SQL Server, an HSM in software, image builds
  and manifest validation.

## Reporting a vulnerability

Privately, through the repository's **Security** tab, **Report a vulnerability**. Please do not
open a public issue. The full policy, including what is in and out of scope, is in
[SECURITY.md](https://github.com/morandeirachema/PAMv2/blob/main/SECURITY.md).
