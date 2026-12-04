# The Server

`pam-server` is the half of PAMv2 that people use. It holds the vault, brokers sessions to
machines and databases, records them, and gives administrators, approvers and auditors a
console and a REST API. It is the code that was PAMv1.

```mermaid
flowchart LR
    op["Operator<br/>own key or SSO + MFA"] --> gw["Gateway<br/>SSH · PostgreSQL · SQL Server<br/>RDP · VNC · WinRM · Kubernetes"]
    gw --> ctl["Controls<br/>roles · grants · safes<br/>approval · time window · reason"]
    ctl --> vault["Vault<br/>credential opened just in time"]
    vault --> t["Target"]
    gw -. "recorded, hashed into" .-> audit[("Audit trail")]
    sup["Auditor · approver"] -. "watch live" .-> gw
```

## What a person can reach through it

| Protocol | How the operator connects | What PAMv2 does |
|---|---|---|
| **SSH** | `ssh -p 2222 <user>@<target>@<gateway>` | Injects the password, key or a short-lived certificate; records the terminal |
| **SSH in the browser** | The console | The same gateway, rendered in a terminal in the page |
| **PostgreSQL** | `psql` pointed at the database proxy | Injects the role's password; audits each statement |
| **SQL Server** | `sqlcmd` pointed at the TDS proxy | Injects the login; audits each batch |
| **RDP and VNC** | The console | Brokers the desktop through a Guacamole daemon; the password never reaches the browser |
| **WinRM** | An API call, or the gateway when `PAM_PROXY_WINRM` is on | Runs commands on Windows hosts with the vaulted credential |
| **Kubernetes** | The console or the API | Discrete `kubectl`-shaped operations with a vaulted service-account token, never a raw session |
| **telnet** | The gateway, when `PAM_TELNET_ENABLED` is on | For equipment that speaks nothing else. Off by default: telnet reaches the target in clear text |

The operator authenticates to PAMv2 with their own key or sign-in. The target's credential is
opened inside the server and put into the upstream connection.

## Who may do what

Four built-in roles, checked as capabilities rather than names:

| Role | Can |
|---|---|
| **admin** | Manage targets, credentials and users; reveal a secret (audited); connect; read the audit trail; decide access requests |
| **user** | Connect through the gateway, read the inventory |
| **auditor** | Read the inventory and the audit trail |
| **approver** | Read the inventory and the audit trail, decide access requests |

On top of these: **custom profiles** (a named set of capabilities), **safes** (a group of
targets with its own members and approval rules), and **directory sign-in** with Active
Directory, Entra ID, OIDC or SAML, where a person's groups map to roles and a person in several
groups gets the union. MFA is TOTP, WebAuthn or RADIUS.

## Controls around a session

- **Approval.** A target or safe can require one or several approvers. Nobody approves their
  own request.
- **Justification, time windows, ticket checks.** A connection can require a reason, be limited
  to hours, or need an open ticket in an ITSM system.
- **Recording.** Terminal sessions are recorded and the recording's hash goes into the audit
  trail, so a recording cannot be swapped afterwards.
- **Live supervision.** An auditor or an approver can watch a session as it happens, an
  approver can suspend it, and an administrator can end it, on whichever replica hosts it.
  Revoking or locking a user ends all of that user's sessions.
- **Command deny list.** Where a discrete command is visible (an SSH `exec`, a WinRM command, a
  SQL statement) it is checked against a deny list. An interactive shell is not parsed: the
  deny list is a guard rail, not a containment boundary.
- **Zero standing privilege.** With an SSH certificate authority, the server signs a certificate
  valid for minutes and the target holds no long-lived key for anyone.

## Credential lifecycle

Rotation on a schedule or on demand; discovery of accounts that exist on targets and are not
yet managed; TOTP credentials, where the server holds the seed and hands out only the current
code; secret versions; and an audited reveal for the rare case a human must read a secret. A
DoubleLocked credential needs a second password on top of the right to read it.

## Break-glass

When the identity provider or normal sign-in is unavailable, an emergency key gives
administrator access. The server stores only its SHA-256 hash, every use is loudly audited, and the key can be
split into shares so that a quorum of people is needed to use it.

## The console

A deliberately austere IBM 5250 green screen: numbered menus, function keys, no mouse needed.
Every operator-facing route of the API is reachable from it, or is on a short list of
exceptions with a written reason; a test fails otherwise.

## Reference documents

| Document | For |
|---|---|
| [The server's own page](https://github.com/morandeirachema/PAMv2/blob/main/docs/SERVER.md) | Everything it does, with the feature tiers against commercial products |
| [Administrator guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/ADMIN-GUIDE.md) | Every administrative task, with the API calls |
| [User guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/USER-GUIDE.md) | Connecting through the gateway |
| [System administrator guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/SYSADMIN-GUIDE.md) | Running the service |
| [Code guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/CODE-GUIDE.md) | Reading the code |
| [OT deployment](https://github.com/morandeirachema/PAMv2/blob/main/docs/OT-DEPLOYMENT.md) · [NIS2](https://github.com/morandeirachema/PAMv2/blob/main/docs/NIS2-COMPLIANCE.md) | Industrial environments and compliance mapping |

The server also has a small agent broker of its own, from before the merge. Use
[the agent broker](The-Agent-Broker) instead: the roadmap replaces the server's with it.
