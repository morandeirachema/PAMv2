# PAMv2 server — User Guide

For **operators, auditors and approvers** who use PAMv2 to reach systems or to
review activity. If you deploy or administer PAMv2, see the
[Administrator Guide](ADMIN-GUIDE.md) instead.

> **Living document.** Kept in step with the product — update it whenever
> user-facing behavior changes (portal, connecting, roles). Add a row to the
> [change log](#change-log) with each update.
>
> Last updated: 2026-12-07 · Reflects: PAMv2 v0.4.6.

> ⚠️ **Alpha · educational / pre-production project** — see the [server's page](SERVER.md).

---

**On this page**

- [1. What PAMv2 does for you](#1-what-pamv2-does-for-you)
- [2. Your role decides what you can do](#2-your-role-decides-what-you-can-do)
- [3. How you sign in](#3-how-you-sign-in)
- [4. Using the portal](#4-using-the-portal)
- [5. Connecting to a target (the main event)](#5-connecting-to-a-target-the-main-event)
- [6. Reviewing activity (auditor / approver)](#6-reviewing-activity-auditor--approver)
- [7. Troubleshooting](#7-troubleshooting)
- [8. Change log](#change-log)

## 1. What PAMv2 does for you

PAMv2 lets you connect to a server **without ever holding its password**. You
authenticate to PAMv2 with your own access token; PAMv2 fetches the target's
credential from its encrypted vault and injects it into the connection for you.
Your session is recorded and logged. This is *just-in-time (JIT)* credential
injection.

```mermaid
flowchart LR
    YOU["You<br/>(your token)"] -->|"ssh"| PAM["PAMv2 proxy"]
    PAM -->|"injects the vaulted password"| TARGET["Target server"]
```

You never see the target's password — and that's by design.

## 2. Your role decides what you can do

An administrator assigns you one of four built-in roles (or a **custom permission
profile** — a named set of the same capabilities, tailored by your admin):

| Your role | You can | You cannot |
|---|---|---|
| **user** | Connect to targets through the proxy; see the list of targets | Manage anything, reveal secrets, read the audit trail |
| **auditor** | Read the inventory and the full audit trail | Connect to targets, change anything |
| **approver** | Read inventory + audit, approve/deny access requests¹ | Connect to targets, change anything |
| **admin** | Everything (see the Admin Guide) | — |

¹ The 4-eyes access-request approval workflow; approvers review requests in the portal's "Work with access requests" screen.

## 3. How you sign in

There are a few ways, depending on how your organization set things up:

- **Single sign-on (SSO)** — click **Single sign-on** on the Sign On screen (or
  open `/api/auth/oidc/start`). You authenticate with your identity provider
  (Entra ID, Okta, etc., including its MFA), then land back in the portal already
  signed in. This is the smoothest option when your org enabled it. If your
  organization uses **AD FS or another SAML identity provider** instead, the
  Sign On screen shows a second link, **Single sign-on (SAML)**
  (`/api/auth/saml/start`) — same experience, same landing.


- **Active Directory (AD) login** — you sign in with your **AD username and
  password**. On the portal Sign On screen, fill *User* and *Password*. PAMv2
  gives you a **session token** valid for 12 hours; the portal keeps it for you.
  For the SSH proxy, first get a token from the login endpoint (your admin can
  script this) and use it as the SSH password. Your role comes from your AD groups.
- **RADIUS login** — if your organization routes sign-in through a RADIUS
  server (a token gateway, say), fill *User* and *Password* as for AD; the
  portal may then ask for a **one-time code** from your token — type it and
  you are in. Where RADIUS is the **second factor**, put the code from your
  token in the *MFA code* field alongside your directory password.
- **Access token** — your administrator creates your user and gives you a
  **token** like `pamt_1a2b3c…`, shown only once (store it in your password
  manager). Use it as the *access token* on the Sign On screen (leave Password
  blank), or as the **SSH password** when connecting through the proxy.

If your session expires, just sign in again. If you lose a token, an admin issues
a new one.

### Adding a second factor (MFA)

You can protect your sign-in with a 6-digit code from an authenticator app
(Google Authenticator, Microsoft Authenticator, 1Password…). Once signed in:

1. **Enroll:** `POST /api/mfa/enroll` returns a `secret` and an `otpauth://` URI
   — add either to your authenticator app (scan the URI as a QR or type the secret).
2. **Confirm:** `POST /api/mfa/verify` with `{"otp":"123456"}` from the app.

From then on, when you sign in with User + Password the portal also asks for your
**MFA code** — enter the current 6-digit code. (Bearer access tokens aren't
protected by MFA; MFA covers the username/password login.)

**Recovery codes:** `POST /api/mfa/recovery-codes` gives you 10 single-use backup
codes, each shaped like `abcdef-ghijkl-mnopqr-stuvwx`. Save them somewhere safe —
this is the only time they are shown. If you lose your phone, enter one in the
MFA code field to sign in; each works only once, and generating a new set
replaces the old one.

Treat a recovery code exactly as you would your password: it bypasses your second
factor completely and stays valid until it is used. The hyphens are only there to
make the code readable when you copy it onto paper; type it however your client
accepts it.

**Or use a hardware key or your device's authenticator instead.**
If your organization has WebAuthn turned on, from the portal's MFA menu choose
*WebAuthn: manage keys*, then **F6** to register — your browser will prompt
you to touch your security key or unlock with Touch ID / Windows Hello /
similar. From then on, at sign-in, enter your username and password and
**leave the MFA code field blank**: your browser prompts you for your key on
its own, no code to type. You can register more than one key (say, a YubiKey
and your phone). You only ever need ONE second factor — TOTP or WebAuthn, not
both — so pick whichever fits how you work.

If your organization **requires MFA**, your first sign-in gives you a limited
session that can *only* set up a second factor — enroll and confirm **either**
TOTP or WebAuthn, then sign in again normally. That limited session can't open
any target session (SSH, WinRM, RDP **or** database) until you've completed
enrollment.

## 4. Using the portal

The portal is an intentionally old-school [IBM 5250 / AS-400](https://en.wikipedia.org/wiki/IBM_5250)
green-screen terminal — the austerity is deliberate, to remind you that you're
touching privileged systems.

1. Open the portal URL your admin gave you (over **HTTPS**).
2. On the **Sign On** screen, either fill *User* + *Password* (AD login) or put your
   token in *access token* (leave Password blank), then press **Enter**.
3. Use the numbered menu to move around; the function keys work like a real 5250:

| Key | Action |
|---|---|
| **Enter** | Confirm / submit the screen |
| **Esc** | Cancel / go back (the twin of F12) |
| **↑ / ↓** | Move between the option cells in a list |
| **Tab** | Move to the next field |
| **F2** | Cycle color theme (green / amber / slate) |
| **F3** | Exit to the main menu / sign off |
| **F5** | Refresh |
| **F6** | Add (target, credential, grant, user, access request, safe, member, campaign) |
| **F9** | Context action (export the audit CSV; reconcile the directory) |
| **F12** | Cancel / go back |

The portal is **keyboard-first**: the mouse is **optional**. The cursor lands on
each screen's main field automatically, so you can just start typing — no clicking
required.

The **main menu** is your whole management surface. This is the complete menu;
**the portal hides the rows your role may not use**, so you may see fewer:

| # | Screen | |
|---|---|---|
| 1 | Work with targets (+ access grants, require-approval) | any inventory-reading role sees it; changing needs `manage_targets`, option 7 (RDP) needs `connect` |
| 2 | Work with vaulted credentials (reveal, check-out, rotate, reconcile) | any inventory-reading role sees it; `5=Display secret` / `6=Check-out` need `reveal_secret`, the rest need `manage_credentials` |
| 3 | Credential check-out / check-in (exclusive leases) | admin |
| 4 | Work with active sessions (live monitor + kill; option 5 watches one live) | `read_audit` — a plain `user` does not see it; `4=End session` needs `manage_targets` |
| 5 | Work with access requests (4-eyes approve / deny / file) | |
| 6 | Rotation & reconciliation report | admin |
| 7 | Discovery scan (find and onboard hosts) | admin |
| 8 | Work with users & profiles (mint tokens, directory reconcile) | admin |
| 9 | Multi-factor authentication (enroll / recovery / disable — yourself) | |
| 10 | Display audit trail (filter + CSV export) | |
| 11 | Break-glass unseal (M-of-N quorum) | |
| 12 | Work with permission profiles | admin |
| 13 | System configuration | admin |
| 14 | Effective config & IaC export | admin |
| 15 | Work with application secrets | admin |
| 16 | Work with safes (members, delegated administration) | |
| 17 | Certification campaigns (review access, certify / revoke) | |
| 18 | Risk analytics (behavioral risk per actor) | |
| 19 | Session recordings (replay stored sessions, hash-verified) | |
| 20 | Approve AI-agent tool calls (parked calls, with the arguments policy matched on, and the **DECIDE BY** deadline each one lapses at) | approver |
| 21 | In-session step-up decisions (paused SQL statements — these expire) | |
| 22 | Work with vendors & contract grants (register, approve, offboard, evidence) | |
| 23 | Work with operator SSH certificates (issued certs, revoke, KRL download) | |
| 24 | Identity blast radius (paste a graph, see escalation paths + remediation) | |
| 25 | Work with login sessions (see and revoke active password/SSO logins) | admin |
| 26 | Work with AI-agent keys (mint / revoke broker identities) | admin |
| 27 | Delegated agent tokens (RFC 8693) | read_audit |
| 28 | Work with endpoint agents (outbound-only) | read_inventory |
| 29 | Work with SCIM client keys (the token an IdP provisions users with, and groups when it was minted for them) | admin |
| 30 | Browser-extension token (mint one for your own autofill extension) | reveal_secret |
| 31 | What can this subject reach? — every target a user or an AI agent stands to reach, and **why** each one (a grant, a role, a safe, an admin bypass, or nothing gating it at all) | read_audit |
| 32 | Work with label rules — allow / deny access by target label | read_inventory (changing needs `manage_targets`) |
| 33 | Join a shared desktop — redeem a session invite for an RDP/VNC session in the portal | any |
| 34 | Work with session probes — what an operator's Windows RDP session is running and connecting to, and the block rules a probe enforces inside it | read_audit (rules and *End process* need `manage_targets`) |
| 35 | Work with restriction rules — per-user and per-role limits on commands and transfers | read_audit |
| 36 | Reports — unused users and targets, connection statistics | read_audit |
| 37 | Inventory import/export (CSV) | read_inventory |
| 38 | **My logins** — every place you are signed on right now, where each login was made from, and which one you are using; end one you do not recognise (ending the one you are using signs you off) | any (needs a portal login) |
| 39 | Work with recording collections — the recordings of one case and the people who may replay them | read_audit (changing needs `manage_users` too) |
| 40 | **My recording collections** — recordings shared with you for a case; replay them here | any |
| 90 | Sign off | |

The audit screen (10) also carries the tamper-evidence controls: **F6** verifies
the HMAC chain, **F7** shows the signed head checkpoint, **F9** exports CSV and
**F10** exports OCSF for a SIEM. On a credential row, option **9** opens its
dependent accounts (the services updated on rotation).

On list screens you type an **option number** next to a row (e.g. `5` to display,
`4` to delete, and on targets, safes and users `2` to **change** — edit in
place; the object keeps its credentials, grants and memberships) and press
Enter. Long lists load completely: the portal pages through the API's bounded
result windows for you.

Options your role can't use simply don't appear on the menu — that's normal for
your role, not an error.

## 5. Connecting to a target (the main event)

You connect with a normal SSH client. The **SSH username selects the target**, and
your **PAM token is the SSH password**.

```bash
# Connect to target "web-01" (uses that target's first credential)
ssh -p 2222 web-01@PAM_HOST

# Choose a specific credential (account "root") on that target
ssh -p 2222 root@web-01@PAM_HOST

# Read-only / observer session: watch the output but cannot type or run commands
ssh -p 2222 root@web-01+observe@PAM_HOST

# Join a session someone shared with you (an invite naming you, already
# approved) — the token IS your whole username; your own PAM token is still
# the password
ssh -p 2222 join:<token>@PAM_HOST

# Windows target (if the admin enabled it): an interactive WinRM command loop —
# each line you type runs as a separate command (not a stateful PowerShell)
ssh -p 2222 Administrator@win-01@PAM_HOST
```

- `PAM_HOST` is the PAMv2 proxy host; `2222` is the proxy port (ask your admin).
- When prompted for a password, paste your **PAM token**.
- You'll land on the target as the vaulted account. You never typed — and never
  learn — that account's real password.

What happens behind the scenes: PAMv2 checks your token and role, pulls the
credential from the vault, decrypts it just for this connection, logs you in to
the target, and records the session. For some targets there is **no stored
password at all** — PAMv2 signs a short-lived certificate just for your session
(Zero Standing Privilege). You connect exactly the same way; nothing changes for
you.

> **Your session is recorded.** Everything on screen is captured (asciicast) and a
> tamper-evident hash is stored. Connect only for authorized work. A supervisor
> may also **watch your session live**, and a dangerous command can be **blocked
> by policy** — if you see `command blocked by policy`, that command was refused
> before it reached the target (the rest of your session continues).

> **File transfers (SFTP) are audited too.** You can use `sftp`/`scp` over the
> proxy as normal, but each file operation is logged. Depending on policy your
> access may be **read-only** (uploads, deletes and renames are refused with
> "permission denied" — downloads still work) or SFTP may be **disabled** (the
> subsystem is refused; you still get a shell). Your site may also **record the
> content** of transferred files — the bytes you move are kept as
> evidence, encrypted, exactly like your session recording — and may enforce a
> **per-file size limit**: a transfer that hits it fails mid-file with
> "permission denied". Ask your admin if you need to upload and can't, or if a
> large transfer keeps failing at the same point. If your site also enables
> **ICAP AV/DLP scanning**, a completed transfer is separately
> submitted to an antivirus/DLP system — this never delays or blocks the
> transfer itself (the file is already where it's going by the time a verdict
> exists), it only adds to the audit trail if something is flagged.

> **A live session can be shared with someone else.** Request it from your
> session — view-only, or view-**control** if you want them typing too — and
> a *different* person has to approve it before it goes live, the same
> two-person shape as an access request. Another PAMv2 user joins over SSH
> with a one-time token as their username (above); someone outside your
> organization is invited by email instead, with a QR code good for a short
> window and no account of their own needed.

### When a target asks for a second factor every session

Your administrator can require a **fresh second factor for every session** to
some targets, or to all of them — not only when you sign in:

- **SSH:** after your PAM token, the proxy asks `One-time code:`. Type the
  current code from your authenticator app, or one of your recovery codes. A
  code works once — if you have just used it to sign in to the portal, wait for
  the next one.
- **psql, sqlcmd, a scripted ssh — or a security key instead of an app:** these
  cannot answer a prompt, so get a **session-MFA ticket** first and use it **as
  the password**. In the portal: *Work with Targets*, option **`10`** next to the
  target (leave the code empty to touch your security key). From a shell:

  ```bash
  curl -s -H "X-API-Key: $PAM_TOKEN" -X POST https://PAM_HOST/api/session-mfa \
    -d '{"target":"appdb","otp":"123456"}'        # → {"ticket":"…","expires_at":"…"}
  psql "host=PAM_HOST port=5433 user=dbuser@appdb dbname=orders"   # Password: <the ticket>
  ```

  A ticket opens **one** session, to the target it names, within two minutes.
- **In the portal**, revealing or checking out a secret, running kubectl or
  opening a remote desktop on such a target asks you for the code (empty = your
  security key) and then carries on.

With no second factor enrolled you cannot open these sessions — add one first
(§3).

### Connecting to a database (PostgreSQL)

If your admin enabled the database proxy, you reach `postgres` targets with
**`psql`** the same way: the **username selects the credential and target**, and
your **PAM token is the password**.

```bash
# user "dbuser" on target "appdb", connecting to database "orders"
psql "host=PAM_HOST port=5433 user=dbuser@appdb dbname=orders"
# Password: <your PAM token>
```

You run SQL as the vaulted database account without ever learning its password;
**every statement you run is audited**. `5433` is the database-proxy port (ask
your admin; it's off unless enabled).

### Connecting to a database (SQL Server)

`mssql` targets work the same way with **`sqlcmd`** (or any TDS client): the
username selects the credential and target, and your PAM token is the password.

```bash
# credential "sql_svc" on target "sql-01", database "orders"
sqlcmd -S PAM_HOST,1433 -U 'sql_svc@sql-01' -P "$PAM_TOKEN" -d orders -N -C
```

`-N` asks for an encrypted connection and `-C` trusts the proxy's certificate
(drop `-C` when it is signed by a CA your machine trusts). If your admin has
not configured TLS on the proxy, modern clients refuse to connect at all — that
is the client protecting your token, not a PAMv2 fault; ask them to set it up.

A URL-style client needs the `@` percent-encoded as `%40`:

```
sqlserver://sql_svc%40sql-01:$PAM_TOKEN@PAM_HOST:1433?database=orders
```

Every statement is audited, including the ones your driver sends through
`sp_executesql`. **Windows/integrated authentication is not brokered** — use
SQL authentication.

### Connecting to a remote desktop (RDP or VNC)

For a target with the **RDP** or **VNC** protocol you don't need any client — the
desktop opens **inside the portal**. In *Work with Targets*, type option **`7`**
next to the target and press Enter. The green title bar shows which host you're
on; the Windows desktop renders in the browser. Press **`Ctrl+Alt+Q`** to
disconnect and return to the list.

As everywhere in PAMv2, the password is injected for you — it reaches the RDP
broker, never your browser — and the session is audited (and may be watched live
by a supervisor). This needs your admin to have enabled RDP (a `guacd` broker);
if option 7 does nothing, the target isn't RDP or RDP isn't enabled.

On some Windows servers your administrator runs a **session probe** inside
your RDP session. It runs as you, with your permissions and no
more: it reports which programs your session runs and where they connect,
and it ends a program that a block rule names — a blocked tool simply
closes, and the audit trail says which rule closed it. It cannot do anything
you could not do yourself, and it never sees your password.

Copy and paste through the session clipboard follow policy, and the policy can
be **stricter on some targets than others** — if paste (or the clipboard
entirely) doesn't work on one machine while it works elsewhere, that target is
deliberately locked down, not broken. What crosses the clipboard may also be
audited.

To paste text from your computer into the desktop, press **`Ctrl+Alt+V`**.
Text you copy inside the desktop is placed on your computer's clipboard. To
upload a file, press **`Ctrl+Alt+U`** and choose it; a file the desktop puts
in its Download folder is saved by your browser. The bar at the top says what
happened. Your organization may scan these transfers for malware or data
leaks first: a transfer the scan refuses never arrives, and the bar says it
was refused.

### Automating the password prompt

For scripts, an SSH client can read the password non-interactively (e.g. with
`sshpass -e` and `SSHPASS=$PAM_TOKEN`, or an `SSH_ASKPASS` helper). Prefer your
platform's secret store over hard-coding the token.

## 6. Reviewing activity (auditor / approver)

Auditors and approvers can read the audit trail — in the portal's
**Display Audit Trail** screen, or via the API:

```bash
curl -H "X-API-Key: $YOUR_TOKEN" "https://PAM_HOST/api/audit?limit=100"
```

Each entry shows the timestamp, the **actor** (a real username, or `break-glass`),
the **action**, and details. Break-glass entries are highlighted — they mark
emergency access and always deserve a look.

You can also **watch an in-progress session live**: on **Work with Active
Sessions**, type option **5** next to a session and its output streams into a
view-only pane as it happens (F12 stops watching). When the session ends —
finished or killed — the pane says **SESSION ENDED**; a quiet pane means a
quiet session, not a dead one. In a multi-replica deployment the list shows
**every** replica's sessions and the watch works wherever the session is
hosted (the hosting server relays the output through the database), so a 404 now honestly means the session is unknown or already
over. The same stream is available via the API —
`GET /api/sessions/{id}/stream` (Server-Sent Events). The watch — and a
refused watch — is audited (`session.monitor`; a cross-replica watch is
marked `via:relay`).

From that same live-watch pane, **F6** requests to share the session you're
watching — view-only or view-control — with someone else, and **F7** opens
the list of pending share requests for you to approve or deny (you can't
decide one you filed yourself — the same four-eyes rule as everywhere else).
Once approved, the pane's roster shows who has actually joined, with an
option to kick anyone who shouldn't be there anymore.

Two more review screens (both need audit-read):

- **Certification campaigns** (menu 17) — the periodic access review: each item
  is one grant; you (or an admin) certify it (keep) or revoke it (**the grant is
  deleted**). Auditors can read every campaign and its decisions as evidence;
  deciding an item needs the **approver** capability (`approve`) — creating and closing a campaign is what needs a user-management role. You cannot certify a grant **you** created (four-eyes; revoking your own is still allowed), and a revoke now also terminates that user's live sessions to the affected targets.

  Three things you are likely to notice. A campaign is usually
  **scoped** — to one safe, or to everything one person holds — so what you are
  asked to review is finishable rather than the whole estate. Items may be
  **assigned to you**: press **F7** on menu 17 for *My Review Queue*, your
  pending items across every open campaign. And if the campaign has a due date
  you will be **reminded** through whatever alert channel your deployment uses,
  with the nudge naming who is still holding it up. Assignment routes the work; it
  is not a permission — anyone with `approve` can decide any item, and the trail
  records who actually did.
- **Risk analytics** (menu 18) — per-actor behavioral risk over the recent audit
  window. Every score is explainable: the screen lists the named signals
  (break-glass, blocked commands, auth-failure bursts, off-hours, velocity) and
  the points each contributed. Filter by minimum level or widen the window and
  press Enter to rescore.
- **Session recordings** (menu 19) — replay any stored recording:
  option `5` on a row opens a player in the same pane as the live viewer.
  **Space** pauses/resumes, **F5** restarts, **F6** cycles the speed
  (1x→2x→4x→8x→MAX; long silences are compressed to 2s). The header shows
  whether the recording's SHA-256 **matches the value in the audit trail** — a
  file tampered on disk is flagged in amber. Every replay is itself audited
  (`session.playback`). A row of kind **`file`** is captured SFTP content:
  option `5` **downloads the transferred bytes** instead of
  replaying — reconstructed from the capture, with the same hash verdict.

When you **file an access request** (menu 5, F6) you can now also provide a
change **ticket** (if your organization gates access on ITSM tickets), ask for a
stricter **N-of-M approval chain**, set an **active window** (`Active from` /
`Active until`) to pre-approve a future maintenance slot, and mark it
**one-time**: a single-use approval is consumed by the first
connection (or reveal/checkout/WinRM run) it admits and grants nothing further —
file a new request for the next session. Approvers see the ticket, the approval
progress (e.g. `1/2`), the window, and a `1x`/`used` marker for single-use
requests on their list.

### Approving for one safe

You do not need the approver role to decide requests for a team's systems: an
administrator can make you a member of their safe with the **approve**
permission. You then see *Work with Access Requests* (menu 5) with
**5=Approve / 6=Deny** for that safe's targets only. The usual rules still
apply — you cannot approve your own request, and a safe that needs two
approvers still needs two. Approving gives you no access to the targets
themselves.

## 7. Troubleshooting

| What you see | What it means / what to do |
|---|---|
| `invalid or missing API key` (401) | Your token is wrong or was deleted. Check it, or ask an admin for a new one. |
| `your role does not permit this action` (403) | Your role can't do that — expected. Ask an admin if you need more access. |
| SSH: `your role may not open sessions` | You're an auditor/approver; only `user`/`admin` can connect. |
| SSH: `unknown target "x"` | The target name in your SSH username doesn't exist — check spelling with your admin. |
| SSH: `PAMv2: this invite was not issued to you` / `PAMv2: this invite must be redeemed via its emailed link` | The `join:<token>` you used names someone else, or is an **external** invite — those redeem only through the emailed web link, never SSH. |
| SSH: `upstream connection failed` | PAMv2 reached your token fine, but couldn't reach the target (down, or bad vaulted credential). Tell your admin. |
| `too many attempts; try again shortly` | Repeated failed sign-ins from your address were rate-limited. Wait a minute and retry with the correct token. |
| `command blocked by policy` (SSH exec / WinRM / SQL) | That specific command matched a command-control deny rule and was refused before reaching the target. The session continues; run something else or ask your admin. |
| SSH/psql: `connection requires an approved access request` right after a session that worked | Your approval was **one-time** and the previous connection consumed it. File a new access request. |
| The same message on a request that is still approved and in-window, at a site that uses change tickets | The **change ticket** on your request is no longer accepted by the ITSM — usually the change was closed or cancelled, drifted outside its change window, or (with a ServiceNow/Jira connector) **does not name you**. Get it fixed or re-opened, or file a new request with a current ticket. Your approval was not spent by the refusal. |
| `psql`: `PAMv2: authentication failed` | Your PAM token (the psql password) is wrong or deleted — check it, or ask for a new one. |
| Portal panels are empty | Normal — your role can't read those panels. |
| Your session ended abruptly / `connection closed` mid-session | An admin may have revoked your login or your grant to that target — revocation now ends live sessions. Confirm your access. |

---

### Things that are not your fault

Four refusals landed in recent phases that look like breakage but are policy
working as configured. If you hit one, quote it to your administrator.

| What you see | What it means |
|---|---|
| `PAMv2: session recording is unavailable; session refused` (SSH), `PAMv2: session recording unavailable` (psql), or **503 recording is required but not configured** in the portal | Your site requires every session to be recorded and recording is not configured for that path. Nothing to do at your end |
| `PAMv2: statement requires supervisor approval (denied or timed out)` | Your statement matched the step-up policy and paused for a second person. Nobody decided in time, or they refused. **A simple query leaves the session open**; one sent over the extended protocol ends it |
| An SFTP transfer fails with "permission denied" **partway through a large file** | Your site records transfer content with a per-file size cap, and the file crossed it. The bytes up to the cap moved; the rest were refused. Split the file or ask your admin about the limit |
| `session limit reached` (or HTTP 429) | You are at your concurrent-session cap. Close one and retry |
| `vendor access requires an approved, in-window contract grant for this account` | You are a third-party user and your contract grant has not been approved, or its window has closed |

Also: leaving the SSH or `psql` password prompt idle now drops the connection
after **120 seconds** with no message. Reconnect and type promptly — it is a
guard against connections that open and never authenticate, not a fault.

## Change log

| Date | Change |
|---|---|
| 2026-12-07 | The messages and names it quotes say PAMv2, as the programs now do. |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
