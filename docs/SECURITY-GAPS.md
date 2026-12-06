# PAMv2 server — Security self-audit

> 🟢 **Living document** — updated in the same change as the code, without a separate ask (see the [docs hub](README.md)).

> **Purpose.** A self-audit of the server against the security posture expected of a
> Privileged Access Management system: what is open, what is accepted by design, what is
> deferred, what the last review read, and an index of everything already fixed. PAMv2 is
> educational, and this document is part of that: it shows the reasoning, not just the result.
> The agent broker keeps [its own](../agentbroker/docs/SECURITY-GAPS.md).
>
> Last updated: 2026-12-06 · Reflects: PAMv2 v0.1.0.

**On this page**

- [Open findings](#open-findings)
- [Accepted trade-offs](#accepted-trade-offs)
- [Deferred capabilities](#deferred-capabilities)
- [What the last review read](#what-the-last-review-read)
- [Fixed findings](#fixed-findings)

## Status legend

- **Open** — found, not fixed; what is left and what closing it takes.
- **Fixed** — code changed and a test proves it; the gap is closed.
- **Mitigated** — a fail-closed option was added; the insecure behaviour is no longer the only one.
- **Documented** — kept on purpose, with the reason and the operator's way around it.
- **Deferred** — a missing capability that is a roadmap phase, not a bug.

## Open findings

| # | Finding | Why it matters | Status |
|---|---|---|---|
| CX | **One person can still be two names in two places.** What is left after CW, CZ and DA. (1) An **allow** (a grant, a safe membership) is matched by the exact spelling: a grant for `Alice` does not admit the directory user `alice`. (2) What PAMv2 keeps **per user** is looked up by the exact spelling too: a second factor enrolled under one name, the per-user session limit. A person who signs in through two sources that spell them differently (a directory password sign-in is lower-case, single sign-on keeps the provider's capitals) has two of each. (3) Rows created before DA may still differ only in case. | (1) fails closed: access meant to be given is not, and somebody notices. (2) is the one that matters: where both a password sign-in and single sign-on are enabled for the same people, a factor enrolled through one is not asked for through the other. Single sign-on delegates the second factor to the provider by design, so this bites only a deployment that relies on PAMv1's own factor *and* offers a second door. (3) is why (1) is read exactly for now. | **Open** — everything that *refuses* a person now ignores the spelling, and no new ambiguity can be created. What remains is the other half of one decision: every sign-in source names its principal in canonical form, and per-user state is found ignoring case. That renames single-sign-on users with capitals, so it ships with a migration and a test that reads the old format: a roadmap phase. Whether a given directory matches names more loosely than case and spaces is no longer a finding here but a check to run against that directory: EXTERNAL-INFRA-GAPS §1. |

PAMv2's [roadmap](../ROADMAP.md#open-items-carried-over) tracks it.

## Accepted trade-offs

- **Command control (`cmdguard`) is exec-path only** and best-effort — interactive
  PTY shells stream unparsed, and the exec path is regex over the command string.
  This is inherent (real containment needs a parsing shell/PTY layer) and already
  documented; it must not be read as an enforcement boundary. Use observer sessions
  or restrict shell access for true containment. **SFTP is the exception:** as of
  PAMv1 Phase 32 the proxy parses the SFTP subsystem stream (a distinct binary protocol,
  not raw PTY keystrokes) to audit every file operation and, under
  `PAM_SSH_SFTP=readonly`/`deny`, refuse writes or the subsystem outright — so file
  *transfer* is now audited and gatable even though interactive shell *content* is
  not. **PAMv1 Phase 51** added the missing dimension: `PAM_SSH_SFTP_DENY_FILE` gates by
  **path** (the same regex-denylist engine as command control), refused in every
  mode including reads and on both sides of a rename, since a path an operator can
  still download is not denied at all. (File transfer initiated as `scp` over an interactive shell, or shell
  redirection, still rides the unparsed PTY and is out of scope — use `readonly`
  plus shell restriction for containment.) The **RDP** viewer got the same treatment in PAMv1 Phase 33: `PAM_RDP_CLIPBOARD` gates the Guacamole clipboard bridge (copy-out / paste-in) and drive redirection is always disabled, so the graphical session's side-channels are audited/gatable too. **PAMv1 Phase 50** added the observation half: `PAM_RDP_CLIPBOARD_AUDIT` records each transfer's direction, mimetype, size and SHA-256 as `rdp.clipboard` (content only under an explicit `full` opt-in — a privileged clipboard routinely carries a just-copied password, and the trail is auditor-readable).
- **SFTP inspection is fail-open; TDS statement inspection is fail-closed** — a
  deliberate asymmetry, recorded here because the two now sit side by side. The
  SFTP inspector (`internal/proxy/sftpguard.go`) parses the subsystem stream to
  audit and gate file operations, but a stream it cannot frame is audited once
  (`sftp.parse_error`) and then forwarded **un-inspected** for the rest of the
  session — after that neither the audit, the path denylist nor the `readonly`
  refusals apply. The SQL Server proxy took the opposite choice in PAMv1 Phase 53: a
  statement it cannot parse is **refused** when a command guard is configured,
  because forwarding an unfilterable statement is the bypass the guard exists to
  prevent. For fail-closed file transfer today, use `PAM_SSH_SFTP=deny`. Making
  the SFTP path refuse-on-unparseable (under the same "only when a policy is
  configured" rule) is the obvious follow-on.
- **Session recording is fail-open unless `PAM_REQUIRE_RECORDING`** — the opt-in
  fail-closed control exists **for the SSH, WinRM-over-proxy and PostgreSQL
  paths**; the default is kept permissive for demos. The 2026-07-27 sweep found
  it does **not** reach the in-portal RDP viewer or the REST WinRM endpoint
  (finding Z above), so on those two the flag is currently a no-op — that is a
  gap to close, not a trade-off.
- **Decrypted plaintext lives in Go `string`s** (only the data key is zeroed) —
  inherent to idiomatic Go; strings are immutable and can't be wiped.
- **Inventory listing is not scoped by per-target grants** — `CapReadInventory`
  exposes target/credential *metadata* (never secrets); connect/reveal/checkout are
  grant-scoped. This is the documented access model, not a leak.
- **Credential create is two store calls** (insert row → encrypt secret under its
  row id), so a crash between them can orphan an empty-secret row. Inherent to the
  AAD-binds-row-id design; a client cancel already rolls back.
- **Audit retention is refused while the HMAC chain is on**. Deleting
  the oldest audit rows breaks `VerifyAuditChain` (it requires the first row's
  `prev_hash` to be nil), so the retention worker prunes audit rows only for the
  *unchained* table and skips (loudly) when the chain is enabled. This is a
  deliberate integrity-over-convenience choice: tamper-evidence is never silently
  traded for disk space. Since **PAMv1 Phase 49** `PAM_RETENTION_ARCHIVE_DIR` makes the
  scheduled **WORM export** happen automatically even with the chain on (JSON
  Lines, digest-stamped into `audit.archived`) — only the delete stays a manual
  re-anchor — and for the unchained table the prune runs **only if that archive
  succeeded**. Recording-file pruning always runs (it preserves the `.chain` head),
  and with an archive configured aged recordings are moved there rather than deleted.

## Deferred capabilities

Whole subsystems a commercial PAM has and the server does not. Each would be a roadmap phase,
not a fix. [EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md) lists what needs a real account or
host to build and verify honestly; where an item overlaps, that list owns the detail.

- **Kerberos / GSSAPI** sign-in. LDAP, Entra ID, OIDC, SAML and RADIUS are supported.
- **Serial-console connectors.**
- **Workload attestation by PAMv2 itself.** The server verifies the SPIFFE SVIDs a SPIRE
  deployment issues; it does not attest workloads.
- **Automatic export of audit-chain checkpoints.** Checkpoints can be read and verified; nothing
  ships them out on a schedule.
- **MySQL and Oracle sessions.** PostgreSQL and SQL Server are brokered.
- **An SSH certificate authority whose key lives in an HSM or a KMS.** The vault's wrapping key
  can; the SSH CA's key is sealed by the vault instead.
- **Rotation webhooks** that tell a third party a secret changed. Dependent accounts are updated
  directly.
- **Cloud IAM brokering.** The blast-radius engine analyses AWS IAM; it does not issue cloud
  credentials.

## What the last review read

The latest review (2026-12-04 to 2026-12-06) was driven by questions, not by a walk through
every file, and the next reviewer should know where it stopped.

| Read in full | Sampled | Not read |
|---|---|---|
| Every `vault.Decrypt` in `internal/api` and the path around it (17 functions, now listed in `TestVaultOpensAreRecordedFirst`) | The database proxies' bounds on what each reads from a client and from the upstream | The SFTP guard's and the content capture's packet handling beyond the dispatch |
| Sign-in: the LDAP, RADIUS and Entra sources, the chain, the login handler, OIDC verification and its handlers, the SAML provider's settings, the key resolver, per-session MFA; and what each source names a person by (DE, DF) | SFTP: how capture files are named and where the guard normalises paths | SFTP content capture and the guard's packet handling beyond that |
| The gateway's admission function (`gates.admit`, eighteen checks), its SSH authentication callback and connection handler, the whole of an interactive session (`handleSession`: supervision, recording, rights, the exec guard, subsystems, the pumps), port forwarding, the session-share join, the WinRM-over-SSH session, and both database proxies' statement loops (every way to send SQL is guarded and audited; an unreadable request is refused when a guard is set). Three findings below (DB, DC, DD) came from the doors that do not go through `admit()` or do not use its hooks | Telnet: the session entry and its right checks. SFTP: how capture files are named, where the guard normalises paths, and its per-packet dispatch. The portal's script, for one property: every value it writes into the page goes through its escape helper, nothing is evaluated, and the page's content security policy admits no inline script without the nonce. The four CSV exports: each cell passes the formula defuser | How the analytics engine weighs its signals, and the report arithmetic. (The reports were read for what they load: a window of at most 366 days, and only the connect and sign-in actions in it. The blast-radius engine was then read and measured: DJ. The analytics engine's automatic response was read: it acts only on signals the actor themselves caused. The SFTP content capture was then read through: its bounds on pending requests, open files and files per session, how a read is tied to its data, how an artifact is created, sealed, hashed and chained, and that the buffer kept for virus scanning is bounded by a cap the configuration requires. The browser extension's three scripts were read in full: DG) |
| Checkout, check-in, the lease sweep; rotation, group rotation, reconcile, account discovery, the forensics pull. Every route registered without a key-checking wrapper (thirty-four of 265: probes, static files, sign-in, the token doors, the invite links, the Slack callback, the guest share), each read for what it accepts instead (DH) | The endpoint-agent login | Most API handlers that neither open a secret nor sign anybody in |
| Every comparison of two user names that decides something (ten four-eyes checks, grants, deny rules, locks). The capability each of the 201 guarded routes asks for: seven that change something ask only for a read capability, and each of those authorises inside its handler. The sixty-three routes a non-administrator can call, each one that names an object read for what ties that object to the caller (DI). All 156 routes that change something, checked by script for an audit call within three calls of the handler: every one has it, except the two that only issue a short-lived challenge (`POST /api/webauthn/register/begin`, `POST /api/ca/ssh/challenge`), whose completing steps are audited. Every read of a request body, checked for a size limit: all have one | | Most API handlers' own logic, beyond their authorisation and the secret, sign-in and naming paths above. Deployment manifests were read to document them (the chart's values and helpers, both Terraform modules, the compose files), not audited |

The agent broker was read with the same three questions (where is a secret
opened before anything durable says so, how are keys compared, what names a
person): all seventeen of its `vault.Decrypt` sites, its call-processing function,
the policy engine's decision and loader, the verification of an agent's token
(algorithm, key, issuer, audience and lifetime checks), the proof-of-possession
check and how a call is held to it, the four-eyes rule and the decision of a
parked call, the collection of its result, the upstream gateway's credential
injection and pin check, the outbound network guard, rotation, the reading of a
sealed result, and its key resolver. One finding, small and closed (its G80,
the counterpart of DE: an agent could be given a human's name or the system's);
its usernames are lower-case by rule and unique ignoring case, so it does not
have the server's two-spellings defect. Its MCP request dispatch, OAuth login and sign-in
flows were not re-read; its own self-audit covers them
through its PAMv1 Phase 69. Later in the same review three more of its pieces were
read and found sound: the MCP session token (a keyed hash over a nonce, an
expiry and the subject, compared in constant time); the signed approval links
(bound to the call, stored hashed, single-use, a decision only on POST, and the
human's standing resolved again before the same decision path runs); and the
OAuth login callback (a signed state spent once, the issuer checked before
anything else, the consent tied to the browser that started it, the PKCE
verifier derived on the server, and the login undone when the audit trail
cannot be written). Its human sign-in callback was read last and is built the
same way, down to undoing the proof when it cannot be recorded. Its
back-channel approval flow (an answer is taken only when its ID token names
the subject that was asked, once, and then goes through the same decision
path), the token refresh behind a completed login and the deletion of a
person's own login were read afterwards and are sound. What this review has
not read in the agent broker is its MCP request dispatch.

The same review then read the sign-in sources it had skipped the day before.
LDAP held: an empty password is refused before any bind, the user filter is
escaped, `ldaps://` is enforced. RADIUS did not:

## Fixed findings

149 findings, one line each, grouped by the review that found them. Each was closed with a
test that fails without the fix. The full account of a finding (what it was, why it mattered,
how it was fixed and proven) is in this file's git history, and the phase named here is in
[PAMv1's roadmap](history/PAMv1-ROADMAP.md) or PAMv2's [changelog](../CHANGELOG.md).

<a id="tier-1--authorization--audit-integrity-fixed"></a>
**Tier 1**

| # | Finding | Outcome | Where |
|---|---|---|---|
| 1 | Empty-safe default-allow | fixed | PAMv1, July 2026 |
| 2 | DB proxy skipped the MFA enroll-only gate | fixed | PAMv1, July 2026 |
| 3 | Fail-open auditing | fixed | PAMv1, July 2026 |
| 4 | Upstream SSH host key / DB TLS unverified by default | fixed | PAMv1 Phase 272 |
| 5 | No brute-force throttling on the proxy auth paths | fixed | PAMv1, July 2026 |
| 6 | Rate limiter blind to `X-Forwarded-For` | fixed | PAMv1, July 2026 |

<a id="second-pass-2026-07-26"></a>
**Second pass (2026-07-26)**

| # | Finding | Outcome | Where |
|---|---|---|---|
| 24 | Cross-safe member deletion | fixed | PAMv1, 2026-07-26 |
| 25 | Dependency delete ignored its parent | fixed | PAMv1, 2026-07-26 |
| 26 | Bearer auth failures neither throttled nor audited | fixed | PAMv1, 2026-07-26 |

<a id="tier-2--consistency--hardening-fixed--mitigated"></a>
**Tier 2**

| # | Finding | Outcome | Where |
|---|---|---|---|
| 7 | Break-glass not audited on `authenticated`-only endpoints (`/me`, `/logout`, `/mfa/*`) | fixed | PAMv1, July 2026 |
| 8 | Directory (AD/SSO) login sessions never revoked on disable; no admin session-kill | fixed | PAMv1, July 2026 |
| 9 | `exportAudit` and `listBrokerAudit` were unbounded (auditor-gated memory exhaustion) | fixed | PAMv1, July 2026 |
| 10 | App-secret fetch bypassed the reveal-disabled kill switch | fixed | PAMv1, July 2026 |
| 11 | SCRAM server-signature not verified on the DB upstream (forfeits SCRAM mutual auth) | fixed | PAMv1, July 2026 |
| 12 | PostgreSQL fast-path (`FunctionCall`) evaded per-statement audit | fixed | PAMv1, July 2026 |
| 13 | No strength floor on `PAM_API_KEY` (a 1-char admin key started) | mitigated | PAMv1, July 2026 |
| 14 | `-rotate-kek` only handled local→local master-key rotation; KMS/HSM KEKs had no re-wrap path, and no audit event | fixed | PAMv1, July 2026 |
| 15 | Plaintext HTTP by default; TLS opt-in | mitigated | PAMv1, July 2026 |
| 16 | DB proxy operator leg cleartext by default | mitigated | PAMv1, July 2026 |
| 17 | No K8s NetworkPolicy in any deploy flavor | fixed | PAMv1, July 2026 |
| 18 | `:latest` image tags in the terraform and conjur manifests | fixed | PAMv1, July 2026 |
| 19 | Container healthcheck hard-coded `http://`, breaking under native TLS | fixed | PAMv1, July 2026 |
| 20 | SSH-proxy grant check used a stripped principal (dropped multi-group/custom-profile — fail-closed but denied valid users) | fixed | PAMv1, July 2026 |
| 21 | Alert webhook accepted `http://` with no warning | mitigated | PAMv1, July 2026 |
| 22 | Revoking access left in-flight proxied sessions running (grants/users checked only at connect time) | fixed | PAMv1, July 2026 |
| 23 | No cap on concurrent sessions or recording size (resource-exhaustion DoS; a runaway session could fill the recording disk) | fixed | PAMv1, July 2026 |

<a id="open-findings-from-the-2026-07-26-sweep"></a>
**Open findings from the 2026-07-26 sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| A | Session recordings are stored unencrypted | fixed | PAMv1 Phase 41 |
| B | Per-pod SSH host key and ZSP CA key | fixed | PAMv1 Phase 42 |
| C | Command control does not cover every path with a discrete command | fixed | PAMv1 Phase 38 |
| D | The REST WinRM endpoint runs outside the live-session registry | fixed | PAMv1 Phase 40 |
| E | Step-up decisions are gated on `CapReadAudit` | fixed | PAMv1 Phase 39 |
| F | Certification decisions have no separation of duties | fixed | PAMv1 Phases 39 |
| G | Console parity has drifted | fixed | PAMv1 Phases 43 |
| H | No update endpoints and no pagination | fixed | PAMv1 Phase 44 |

<a id="the-2026-12-0405-review--a-secret-used-or-left-alive-with-nothing-to-show-for-it"></a>
**The 2026-12-04/05 review**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CQ | Account discovery used a vaulted credential and recorded it afterwards, best-effort | fixed | PAMv2, December 2026 |
| CR | Rotation changed a privileged password behind a best-effort start record | fixed | PAMv2, December 2026 |
| CS | Reconcile logged in with the vaulted secret and audited only the outcome | fixed | PAMv2, December 2026 |
| CT | A checked-out secret that could not be rotated was leased to the next holder | fixed | PAMv2, December 2026 |
| CU | A checkout that arrived while another request was rotating the same credential | fixed | PAMv2, December 2026 |
| CV | A RADIUS answer was believed on its Response Authenticator alone | fixed | PAMv2, December 2026 |
| CW | One account, as many PAMv2 users as ways to spell its name | fixed | PAMv2, December 2026 |
| CZ | A lock, a deactivation and a deny rule were looked up by the exact spelling of a name | fixed | PAMv2, December 2026 |
| DA | Four-eyes compared two names as text | fixed | PAMv2, December 2026 |
| DB | A join took a sign-in that was only half done | fixed | PAMv2, December 2026 |
| DC | A join was held to neither source-address list | fixed | PAMv2, December 2026 |
| DD | A read-only session ignored the target's rights | fixed | PAMv2, December 2026 |
| DE | A name that arrives by signing in was held to no rule | fixed | PAMv2, December 2026 |
| DF | A single sign-on user is whoever the provider's claim says | fixed | PAMv2, December 2026 |
| DG | The browser extension answered any click, and revealed whatever credential a page named | fixed | PAMv2, December 2026 |
| DH | An invite's address was taken as typed, and it becomes an actor | fixed | PAMv2, December 2026 |
| DI | An application's grant could be undone by somebody who could not have made it | fixed | PAMv2, December 2026 |
| DJ | The cost of a blast-radius analysis was the graph's to choose | fixed | PAMv2, December 2026 |
| CY | Six more paths reached a host before their record was written | fixed | PAMv2, December 2026 |

<a id="the-2026-08-1921-self-sweeps--auditing-the-batchs-own-output"></a>
**The 2026-08-19/21 self-sweeps**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CN | A reachability flag claimed a reachability the control does not have | fixed | PAMv1 Phase 176 |
| CO | Four-eyes could not be verified and did not say so | fixed | PAMv1 Phase 176 |
| CP | Three refusals that could never fire | fixed | PAMv1 Phase 182 |

<a id="the-2026-08-1718-ai-agent-broker-research--five-passes-five-findings"></a>
**The 2026-08-17/18 AI-agent-broker research**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CI | Four-eyes self-approval prevention was inert on the SPIFFE path | fixed | PAMv1 Phase 170 |
| CJ | Quarantine was not chain-aware | fixed | PAMv1 Phase 169 |
| CK | `list_targets` leaked the whole estate | fixed | PAMv1 Phase 169 |
| CL | `ttl_seconds` and `scope` were advertised controls that constrained nothing | fixed | PAMv1 Phase 171 |
| CM | Policy was identity-blind, and had no principal side | fixed | PAMv1 Phase 173 |

<a id="the-2026-08-12-audit-sweep"></a>
**The 2026-08-12 audit sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CG | The PostgreSQL and SQL Server proxies wrote two contradictory `db.session.denied` rows for one refused connection | fixed | PAMv1 Phase 108 |
| CH | An `ssh_ca` (Zero Standing Privilege) credential could be stranded on a target retargeted away from `ssh` | fixed | PAMv1 Phase 108 |

<a id="the-2026-08-10-refactor-hardening-pass"></a>
**The 2026-08-10 refactor-hardening pass**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CF | The proxy-family unification introduced a per-connection `sync.Map` that could leak | fixed | PAMv1 Phase 102 |

<a id="the-2026-08-09-refactor-review--the-same-control-enforced-the-same-way-on-every-path"></a>
**The 2026-08-09 refactor review**

| # | Finding | Outcome | Where |
|---|---|---|---|
| CA | The AI-agent broker's exec/credential tools skipped the vendor-contract gate | fixed | PAMv1 Phase 96 |
| CB | A vendor-contract refusal on the SSH proxy was audited as `session.denied`, not `access.denied` | fixed | PAMv1 Phase 96 |
| CC | The PostgreSQL and SSH deny/log paths interpolated the operator-supplied login raw into audit details | fixed | PAMv1 Phase 96 |
| CD | The proxy's WinRM command loop audited `winrm.run` best-effort, after streaming output | fixed | PAMv1 Phase 96 |
| CE | `pam-server -split-key` silently fell back to a default on an unparsable share/threshold | fixed | PAMv1 Phase 96 |

<a id="the-2026-08-09-review--the-sftp-read-only-containment-gap"></a>
**The 2026-08-09 review**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BZ | The command and step-up gates are regex over un-normalized statement text, but the docs disclaimed only the interactive shell | fixed | PAMv1 Phase 93 |

<a id="the-2026-08-09-review--the-sftp-read-only-containment-gap"></a>
**The 2026-08-09 review**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BY | Read-only SFTP forwarded a native mutating op as if it were a read | fixed | PAMv1 Phase 92 |

<a id="the-2026-08-09-review-of-pamv1-phase-86--the-response-that-could-be-turned-on-a-victim"></a>
**The 2026-08-09 review of PAMv1 Phase 86**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BX | An automated response could be aimed at any account by an unauthenticated attacker | fixed | PAMv1 Phase 87 |

<a id="a-control-that-proved-the-wrong-thing-closed-in-pamv1-phase-84"></a>
**A control that proved the wrong thing (closed in PAMv1 Phase 84)**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BW | The ITSM ticket gate could prove a ticket was valid, never that it was yours | fixed | PAMv1 Phase 84 |

<a id="the-2026-08-08-review-of-pamv1-phases-7981--a-fix-that-reintroduced-its-own-finding"></a>
**The 2026-08-08 review of PAMv1 Phases 79–81**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BT | A secret pinned in the environment and managed in Conjur was never refreshed | fixed | PAMv1 Phase 82 |
| BU | Two comments in `config.Load`'s validation had drifted from the statements they document | fixed | PAMv1 Phase 82 |
| BV | An applier keyed on a name that is not a sourceable secret was a silent no-op | fixed | PAMv1 Phase 82 |

<a id="the-2026-08-08-review-of-pamv1-phase-78--a-feature-that-did-not-work-where-it-was-aimed"></a>
**The 2026-08-08 review of PAMv1 Phase 78**

| # | Finding | Outcome | Where |
|---|---|---|---|
| BE | Rotating the break-glass hash inverted the quorum-unseal path | fixed | PAMv1 Phase 80 |
| BF | On Kubernetes the refresh could never succeed | fixed | PAMv1 Phase 80 |
| BG | A refreshed `PAM_API_KEY` bypassed the strength check `config.Load` enforces | fixed | PAMv1 Phase 80 |
| BH | A failed environment write silently reinstated the retired key | fixed | PAMv1 Phase 80 |
| BI | One malformed value blocked every rotation | fixed | PAMv1 Phase 80 |
| BJ | The test guarding the phase's headline safety claim could not fail | fixed | PAMv1 Phase 80 |
| BK | A secret with no consumer could be audited as refreshed | fixed | PAMv1 Phase 80 |
| BL | The refresh audit was fail-open and written after the fact | fixed | PAMv1 Phase 80 |
| BM | The startup log promised rotations that every tick then skipped | fixed | PAMv1 Phase 80 |
| BN | Deleting a variable in Conjur was a silent no-op | fixed | PAMv1 Phase 80 |
| BO | A permanently failing refresh had no signal beyond a log line | fixed | PAMv1 Phase 80 |
| BP | `PAM_CONJUR_VARS` validated only the left-hand side | fixed | PAMv1 Phase 80 |
| BQ | `PAM_CONJUR_REFRESH_MIN` was silently ignored when Conjur was disabled | fixed | PAMv1 Phase 80 |
| BR | `Actor: "system"` was outside the documented actor vocabulary | fixed | PAMv1 Phase 80 |
| BS | The Kubernetes Conjur docs and IaC were not updated with the phase | fixed | PAMv1 Phase 80 |

<a id="the-2026-08-08-sweep--phases-6675-and-one-class-found-three-times"></a>
**The 2026-08-08 sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| AY | A hostile agent identity forged the actor in the delegation record | fixed | PAMv1 Phase 76 |
| AZ | A clipboard mimetype off the wire went raw into the record evidencing a copy | fixed | PAMv1 Phase 76 |
| BA | A reviewer name forged fields into a certification reminder | fixed | PAMv1 Phase 76 |
| BB | A failing store opened a new campaign every hour, forever | fixed | PAMv1 Phase 76 |
| BC | `PAM_CERT_REMIND_DAYS` was the one numeric knob with no range check | fixed | PAMv1 Phase 76 |
| BD | Repo-wide, the same class remains open at roughly 145 sites, one layer up | fixed | PAMv1 Phase 77 |

<a id="the-2026-08-07-review-of-6265--reading-the-fixes"></a>
**The 2026-08-07 review of 62–65**

| # | Finding | Outcome | Where |
|---|---|---|---|
| AV | The SFTP handle-table bound was nine times what its own comment claimed | fixed | PAMv1 Phase 66 |
| AW | `release.yml`'s `dry_run` input had become dead | fixed | PAMv1 Phase 66 |
| AX | The path-derived session id reached three audit details raw | fixed | PAMv1 Phase 66 |

<a id="the-2026-08-07-sweep--the-six-phases-nobody-had-read-as-a-whole"></a>
**The 2026-08-07 sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| AM | A sealed cross-replica step-up decision could be replayed onto the session's NEXT pause | fixed | PAMv1 Phase 62a |
| AN | Every documented deployment path pinned an image that predated ten security fixes | fixed | PAMv1 Phase 62b |
| AO | `session.stepup_decided` is written before the outcome is known | fixed | PAMv1 Phase 63 |
| AP | `session.playback` is best-effort audited | fixed | PAMv1 Phase 63 |
| AQ | `sftpCapture.required` is dead state | fixed | PAMv1 Phase 63 |
| AR | The per-session SFTP artifact bound stops counting exactly when a client misbehaves | fixed | PAMv1 Phase 63 |
| AS | Audit-vocabulary drift, in both directions | fixed | PAMv1 Phase 63 |
| AT | This document was six phases stale and self-contradictory | fixed | PAMv1 Phase 59a |
| AU | Deployment reference drift | fixed | PAMv1 Phase 63 |

<a id="the-2026-07-30-sweep--six-parallel-dimensions"></a>
**The 2026-07-30 sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| AD | A tunnel-scoped viewer token authenticated at all three session proxies | fixed | PAMv1, 2026-07-30 |
| AE | Break-glass through a session proxy raised no signal | fixed | PAMv1, 2026-07-30 |
| AG | The kill bus was unauthenticated and bus-applied kills were unaudited | fixed | PAMv1, 2026-07-30 |
| AF | The cross-replica live bus was unauthenticated | fixed | PAMv1, 2026-07-30 |

<a id="the-2026-07-27-post-beta-sweep--all-30-findings-now-closed"></a>
**The 2026-07-27 post-beta sweep**

| # | Finding | Outcome | Where |
|---|---|---|---|
| I | `-rotate-kek` does not re-wrap the Phase-42 key-custody envelopes, so the documented rotation procedure leaves the server unable to start | fixed | PAMv1 Phase 52a |
| J | `-rotate-kek` also strands every sealed recording and WinRM transcript | documented | PAMv1 Phase 52a |
| K | The RDP tunnel is the one HTTP handler that authenticates itself, and it reproduces none of the middleware's failure handling | fixed | PAMv1 Phase 52c |
| L | In-session step-up is the only decision point with no separation-of-duties check | fixed | PAMv1 Phase 52c |
| M | The agent broker's `reveal_credential` and `rotate_credential` skip the four-eyes/maintenance-window gate that every other credential path enforces | fixed | PAMv1 Phase 52c |
| N | No pre-authentication deadline on either proxy listener | fixed | PAMv1 Phase 52d |
| O | A killed `ssh_exec` keeps running on the target | fixed | PAMv1 Phase 52d |
| P | A global 30-second `WriteTimeout` caps every server-sent-events stream | fixed | PAMv1 Phase 52d |
| Q | Expired login sessions are never collected | fixed | PAMv1 Phase 52d |
| R | A certification revoke does not cut the revoked user's live sessions | fixed | PAMv1 Phase 52e |
| S | MFA recovery codes are offline-crackable from a database backup | fixed | PAMv1 Phase 52e |
| T | `createVendor` bypasses the privilege-escalation guard its siblings enforce | fixed | PAMv1 Phase 52c |
| U | CI ran one of the three live-PostgreSQL tests | fixed | PAMv1, 2026-07-27 |
| V | The deployment reference env file is five phases stale | fixed | PAMv1, 2026-07-27 |
| W | Command injection through credential dependencies, on an operator-chosen host, bypassing every session control | fixed | PAMv1 Phase 52 |
| X | The WinRM rotation username blocklist is incomplete | fixed | PAMv1 Phase 52 |
| Y | The two newest execution paths run with best-effort auditing only | fixed | PAMv1 Phase 52c |
| Z | `PAM_REQUIRE_RECORDING` covers two of the four session paths, and this document said otherwise | fixed | PAMv1 Phase 52c |
| AA | The cluster kill-switch reports success when the broadcast failed | fixed | PAMv1 Phase 52d |
| AB | A policy file that yields zero usable patterns disables the control and logs that it is enabled | fixed | PAMv1 Phase 52d |
| AC | The audit trail accepts unauthenticated, unbounded, attacker-shaped input | fixed | PAMv1 Phase 52e |
| AD | The OIDC JWKS and discovery documents are read unbounded | fixed | PAMv1 Phase 52e |
| AE | SSE framing escapes LF but not CR | fixed | PAMv1 Phase 52e |
| AF | PAMv1 Phase 48's metadata lookup is broken on PostgreSQL and works only on the demo store | fixed | PAMv1 Phase 52b |
| AG | PAMv1 Phase 45 reintroduced a precision hazard the codebase had already identified and fixed elsewhere | fixed | PAMv1 Phase 52b |
| AH | PAMv1 Phase 49 re-archives the entire aged trail on every tick when the audit chain is enabled | fixed | PAMv1 Phase 52e |
| AI | A failed source-remove wedges recording archiving permanently | fixed | PAMv1 Phase 52e |
| AJ | PAMv1 Phase 51 turned a latent SSH-channel write race into one that fires in the default mode | fixed | PAMv1 Phase 52e |
| AK | Batched Guacamole instructions evade PAMv1 Phase 50's clipboard audit | fixed | PAMv1 Phase 52e |
| AL | The store-contract suite does not cover limit semantics, which is what let AF ship | fixed | PAMv1 Phase 52b |

<a id="what-an-adversarial-review-of-the-fixes-then-found-2026-07-28"></a>
**What an adversarial review of the fixes then found (2026-07-28)**

| # | Finding | Outcome | Where |
|---|---|---|---|
| 1 | The dependency allowlist rejected `$`, which Windows requires | fixed | PAMv1, 2026-07-28 |
| 2 | The new handshake deadline cut off human password entry | fixed | PAMv1, 2026-07-28 |
| 3 | The clipboard batching fix was incomplete | fixed | PAMv1, 2026-07-28 |
| 4 | A new test could not fail | fixed | PAMv1, 2026-07-28 |
| 5 | `auditField` was applied to the log line but not to the actor on the branch that still appends, leaving an unauthenticated, attacker-chosen login going raw into a… | fixed | PAMv1, 2026-07-28 |
| 6 | `recordingOwners` asked for `MaxAuditPage` (5000) on every console refresh; the early exit only fires when *every* listed name resolves, so one unattributable… | fixed | PAMv1, 2026-07-28 |

## Change log

| Date | Change |
|---|---|
| 2026-12-06 | Rewritten for PAMv2: open findings, accepted trade-offs, deferred capabilities and the last review's coverage in full; every fixed finding as one line of an index. The full text of each fixed finding is in git history. |
