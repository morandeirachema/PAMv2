# Concepts

The words PAMv2 uses, and the few ideas everything else follows from.

## The one idea

**Trust the chokepoint, not the requester.** A credential that a requester can read can be
copied, kept or misused. PAMv2 never gives it out. The requester asks; PAMv2 decides, acts with
the credential itself, and returns the result. What a compromised requester can do is bounded
by what the rules allow, not by what it knows.

## Vocabulary

| Term | Meaning |
|---|---|
| **Target** | Something privileged that PAMv2 can reach: a Linux or Windows host, a database, a Kubernetes cluster, an HTTP API, another MCP server. |
| **Credential** | The vaulted object that opens a target: a user name with a password, a key, a token, or a certificate authority that signs short-lived certificates. |
| **Secret** | The plaintext inside a credential. It exists in memory only for the moment it is used, and a session or a tool call never returns it. The server's one deliberate exception is an audited reveal or check-out, for a person with that right. |
| **Vault** | Where credentials are kept, encrypted. Not a separate product: it is part of each program. |
| **Requester** | Whoever asks for access. A **person** (PAMv2 calls a person using the gateway an *operator*) or an **AI agent**. |
| **Session** | What a person gets: an interactive connection to a target, brokered and recorded by the server. |
| **Tool call** | What an agent gets: one typed, bounded action (run this command, run this query), decided and executed by the agent broker. |
| **Just-in-time injection** | PAMv2 opens the credential at the moment of use and puts it into the connection itself. The requester's side of the connection never carries it. |
| **Grant** | The statement that a requester may reach a target. In the agent broker, no grant means the target is invisible. In the server, a target nobody has restricted is open to every user who may connect, unless it is in a safe or `PAM_REQUIRE_TARGET_GRANT` is on. |
| **Policy** | For agents: rules over who is calling, which tool, and with which arguments. The first rule that matches decides; if none matches, the call is denied. |
| **Approval** | A decision by a second human before a session or a call proceeds. The person who asked cannot approve their own request. |
| **Audit trail** | The record of every sensitive action, with who did it. It can be made tamper-evident: entries are chained with a keyed hash, so an edit is detectable. The agent broker always chains its tool calls; the server does when you give it a key. |
| **Break-glass** | The emergency way in when normal sign-in is unavailable. It is loudly audited, and PAMv2 stores only a hash of the emergency key. |
| **Console** | The management interface: a keyboard-first IBM 5250 green screen, on purpose. |

## The decision every request goes through

Whoever the requester is, the same questions are asked in the same order, and the answer to
each one that fails is *no*:

```mermaid
flowchart LR
    r["Request"] --> id{"Who is asking?<br/>verified, not claimed"}
    id -- "unknown" --> deny1["Refused"]
    id -- "known" --> grant{"May they reach<br/>this target?"}
    grant -- "no" --> deny2["Refused"]
    grant -- "yes" --> rule{"Do the rules<br/>allow this action?"}
    rule -- "no match" --> deny3["Refused"]
    rule -- "needs a human" --> appr["Parked until<br/>a second person approves"]
    rule -- "allow" --> rec["Record the intent<br/>(refuse if it cannot be written)"]
    appr --> rec
    rec --> act["Open the credential,<br/>act on the target"]
    act --> out["Return the result,<br/>never the secret"]
```

## A session and a tool call are different units

This is the main difference between the two halves of PAMv2.

A **session** is a stream. Once a person has a shell, they can type anything, so the server's
controls are about *who may open it* (roles, approvals, time windows, MFA) and about *watching
it* (recording, live supervision, a kill switch). Where a discrete command is visible, such as
an SSH `exec` or a SQL statement, a deny list applies to it.

A **tool call** is one action with typed arguments. The agent broker can decide each one before
it happens, against the exact command or query, and can stop and ask a human. Nothing runs that
was not decided first.

## What "just in time" buys you

- **Nothing to steal from the requester.** A phished engineer or a prompt-injected agent has no
  password to hand over.
- **Rotation without coordination.** PAMv2 can change a password on the target and in the vault,
  and nobody has to be told.
- **A record that means something.** Because every use goes through one place, the audit trail
  is complete by construction rather than by everyone remembering to log.

## Fail closed

When PAMv2 cannot be sure, it refuses. A policy file that does not load, an audit trail that
cannot be written, a setting that makes no sense: the program stops or the request is denied,
rather than proceeding without the control.

Next: [Architecture](Architecture).
