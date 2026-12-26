# PAMv2 server — Security self-audit

> 🟢 **Living document** — updated in the same change as the code, without a separate ask (see the [docs hub](README.md)).

> **Purpose.** A self-audit of the server against the security posture expected of a
> Privileged Access Management system: what is open, what is accepted by design, what is
> deferred, what the last review read, and an index of everything already fixed. PAMv2 is
> educational, and this document is part of that: it shows the reasoning, not just the result.
> The agent broker keeps [its own](AGENT-BROKER-SECURITY-GAPS.md).
>
> Last updated: 2026-12-26 · Reflects: PAMv2 v0.4.7.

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

None. FZ, GA and GB, found on 2026-12-25 and 2026-12-26 while the restoring of deleted credentials was
being planned and built, are closed with tests that fail without the fix; they are in the [index of fixed findings](#fixed-findings) below. FN is a
choice, written up with the review of 2026-12-16.

## Accepted trade-offs

- **Command control (`cmdguard`) is exec-path only** and best-effort — interactive
  PTY shells stream unparsed, and the exec path is regex over the command string.
  This is inherent (real containment needs a parsing shell/PTY layer) and already
  documented; it must not be read as an enforcement boundary. Use observer sessions
  or restrict shell access for true containment. **SFTP is the exception:** the proxy parses the SFTP subsystem stream (a distinct binary protocol,
  not raw PTY keystrokes) to audit every file operation and, under
  `PAM_SSH_SFTP=readonly`/`deny`, refuse writes or the subsystem outright — so file
  *transfer* is now audited and gatable even though interactive shell *content* is
  not. `PAM_SSH_SFTP_DENY_FILE` adds the missing dimension: it gates by
  **path** (the same regex-denylist engine as command control), refused in every
  mode including reads and on both sides of a rename, since a path an operator can
  still download is not denied at all. (File transfer initiated as `scp` over an interactive shell, or shell
  redirection, still rides the unparsed PTY and is out of scope — use `readonly`
  plus shell restriction for containment.) The **RDP** viewer gets the same treatment: `PAM_RDP_CLIPBOARD` gates the Guacamole clipboard bridge (copy-out / paste-in) and drive redirection is always disabled, so the graphical session's side-channels are audited/gatable too. `PAM_RDP_CLIPBOARD_AUDIT` adds the observation half: it records each transfer's direction, mimetype, size and SHA-256 as `rdp.clipboard` (content only under an explicit `full` opt-in — a privileged clipboard routinely carries a just-copied password, and the trail is auditor-readable).
- **SFTP inspection is fail-open; TDS statement inspection is fail-closed** — a
  deliberate asymmetry, recorded here because the two now sit side by side. The
  SFTP inspector (`internal/proxy/sftpguard.go`) parses the subsystem stream to
  audit and gate file operations, but a stream it cannot frame is audited once
  (`sftp.parse_error`) and then forwarded **un-inspected** for the rest of the
  session — after that neither the audit, the path denylist nor the `readonly`
  refusals apply. The SQL Server proxy takes the opposite choice: a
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
  traded for disk space. `PAM_RETENTION_ARCHIVE_DIR` makes the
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
- ~~**Automatic export of audit-chain checkpoints.**~~ **Shipped** (PAMv2's Phase 25): with
  `PAM_AUDIT_CHECKPOINT_DIR` the trail's signed head is written on a schedule, the trail is
  checked against the newest one at start and at every verification, and the files are checked
  offline with `pam-server -verify-checkpoints`. The directory has to be out of reach of
  whoever could delete rows: that part is the deployment's.
- **Oracle sessions.** PostgreSQL, SQL Server and, since PAMv2's Phase 29, MySQL are brokered.
  Oracle is not, and is not planned.
- ~~**An SSH certificate authority whose key lives in an HSM or a KMS.**~~ **Shipped** (PAMv2's
  Phase 27): `PAM_SSH_CA_PROVIDER=pkcs11` (a key made in the token, never leaving it) or
  `vault-transit` (Vault signs). `local`, the default, still opens the key into the process.
- ~~**Rotation webhooks** that tell a third party a secret changed.~~ **Shipped** (PAMv2's
  Phase 26): a signed notice, never the secret, to each address an administrator subscribed,
  on a host the operator named (`PAM_ROTATION_NOTICE_HOSTS`), for every way a rotation
  starts; written with the rotation and retried for a day. Dependent accounts are still
  updated directly.
- **Cloud IAM brokering.** The blast-radius engine analyses AWS IAM; it does not issue cloud
  credentials.

## What the last review read

### The review of Phases 23 to 29 (2026-12-16)

After Phase 29, before a release: the code of Phases 23 to 29, read by four reviewers, one per
area, each told the area and the invariants it claims and not what to expect, each proving what
it could with a test run beside the repository. Every finding was read again against the code
before it was fixed, and every fix is held by a test that fails on the code before it. Thirty
fixed (EG to FJ below); the four it left open (FK, FL, FM, FO) were fixed the next day; FN is a
choice, below.

| Read | How | Found |
|---|---|---|
| Phase 25: `auditchain.Reaches`, `internal/checkpoint`, the worker and the verification | In full, with tests that forged a lineage, an anchor and a file name, and planted a FIFO | EG to EK |
| Phase 29: `internal/mysqlwire`, the gateway, the rotation, `db_query`'s MySQL leg | In full; the read-only escape from MySQL's documented implicit commit, the rest by test | EL to ES |
| Phase 28: `internal/keyscan`, the scan and its findings | In full, with a hostile target's output, a real shell and a closed home | ET to FA, FK |
| Phase 27: the Transit and PKCS#11 signers, the challenge key | In full, against a real sshd | FB to FD, FL |
| Phases 23 and 26: SCIM groups, a person's groups by hand, both consoles; rotation notices, their sender, the KEK rotation | In full, with tests for a KEK rotation, a delegate, PATCH paths and a dead receiver | FE to FJ, FM, FO |
| Phase 24: the SQL Server gateway's PRELOGIN reply, the External Secrets manifests | In full | Nothing |

FN is a choice, not a defect: with `PAM_ROTATION_NOTICE_HOSTS` unset while subscriptions
remain, a rotation still writes their notices, each of which fails its address check, and is
given up on after a day with an alert. Unsetting the list is how a deployment stops sending;
the alerts say the subscriptions are still there.

### The merge, reviewed (2026-12-10, PAMv2's Phase 10)

A review of what the merge built, once its seams stopped moving: the places where one half
now relies on the other. Four findings, two fixed and two open (DK to DN above).

| Seam | Read | Found |
|---|---|---|
| The server's agent door (`internal/api/agent_door.go`): `Reaches`, `Admit`, `AdmitIDs`, `UsableIDs`, `Exec` and the gates behind them | In full | DK, fixed: a stop placed between the agent broker's check and the door's run was not held |
| The command guard across the two halves: the agent broker's `ssh_exec`, `winrm_exec` and `db_query` | In full | DL, fixed: `db_query` read the deny list only. `ssh_exec` and `winrm_exec` pass the server's door, which applies both lists |
| The one sign-in: the agent broker's resolver (`api.NewResolver`, the door options of `internal/auth/gate.go`) beside the server's | In full | DM, open: the bootstrap key's mode differs between the two doors |
| `/agents/` behind the server's listener | In full | Nothing: the mount sits under the server's whole chain (access log, source allowlist, security headers) and the agent broker's own authorisation |
| The shared settings (`config.SharedSettings`, `takeShared`) | In full | Nothing: each is read once by the server and handed over, held by `TestTheSharedSettingsMeanOneThing` |
| Key rotation: `-rotate-kek` and `-rewrap` over one database | In full | DN, open: one rotation, two commands (fails closed) |
| The one inventory (`inventory.Over`, `MoveInventory`): who reaches what through it | Sampled: reach goes through the server's door when `pam-server` runs the agent broker, the only way it now runs | Nothing new |
| The one trail (`trail.Open`, the joining row, the intent before the action) | Sampled: the joining row's verification (`auditchain.Joins`) and its tests | Nothing new |
| `-merge-people` | Sampled: the consent digest and the refusal on a shared name | Nothing new |

Since Phase 9 every person's name is stored in one spelling, so CX does not return through any of
these seams.

### Phases 8 to 13, audited (2026-12-10)

The six phases that followed the merge were built and merged in one day, and audited the same
day, after they were on `main` and before any release carried them. The audit read what the
phases added against three questions: does a deployment that already exists still start, does
each new way in hold every gate the old ways hold, and does each claim the documents make match
the code. It found thirteen defects, all fixed (DO to EA below, each with a test that fails
without its fix), and left one open (EB above). The review of Phase 10 had sampled three of its
nine seams; two of these (DO, DU) lay in what it sampled or closed too early.

| Read | How | Found |
|---|---|---|
| Migrations 0082 to 0088 and the agent broker's 0055 to 0057, in the order an existing database applies them | In full | DO, fixed: 0083 updated a table 0055 had dropped |
| Every route Phases 11 and 12 added, against the scopes a session can carry | In full, and by a probe test | DP, fixed: an enrolment-only session minted a credential |
| Every place a person's name is taken in, stored or compared since Phase 9 | By search, then read | DQ, DV, DW, DY, fixed |
| The one risk engine as the agent broker uses it: window, signals, the once-per-call rule, what a score reads | In full, and by a probe test | DR, fixed |
| Sign-in depth: rescue, remembered browser, idle limit, key at the proxy, at each door | In full | DS, DT, DX, EA, fixed |
| The server's agent door again, every method | In full | DU, fixed: DK had closed `Exec` alone |
| The privilege ranking: who is listed, what is counted, what it costs | In full | DZ, fixed; EB, open |
| The deployment files and reference tables, against the settings the phases added | By search | Eight settings were in no deployment file and six in no reference table: added |

Not read by this audit, and still owed: an upgrade of a real v0.1.1 database with data (the
test that now holds DO builds one by hand), SCIM and OIDC against a real provider (both listed in [MAC-MINI.md](MAC-MINI.md)), and a
FIDO2 key at the proxy, which no hardware has exercised: the maintainer has none, and it rests
on the SSH library's refusal of an `sk-` signature without user presence.

The server's command allow-list is not asked of the agent broker's Kubernetes tools (a question
the Phase 10 review left open): they take no command, each is one fixed operation on a path built
from a table, and the grant's `namespaces` bound them.

### The repository, audited (2026-12-12)

Two days after the audit above, with nothing built in between, the whole repository was read
again before the next phases were planned: the gates, the code Phases 11 and 12 added with the
fixes of 2026-12-10 on it, and every living document against the code. It found four things in
the code, two fixed with tests (EC, ED below) and two open (EE, EF above), and a list of places
where a document still described the two programs of before Phase 7.

| Read | How | Found |
|---|---|---|
| Every gate CI runs, run locally on `main` at `5b4f4e73` under Go 1.27.4: `gofmt`, `go vet`, `staticcheck`, `gosec` over both trees, `go build`, the `archgen` drift check, `go test` over the 93 packages that have tests | Run | All green but `govulncheck`: EF, open |
| The Go version inside the build image each Dockerfile pins, read from the registry | By its digest | EF: Go 1.27.4 |
| What ends each credential a person can make for themselves (a personal token, a key for the SSH proxy) at every act that takes a person's access away: lock, deactivation, deletion, a change of role, revocation of sign-ins, rotation of their token, the token's own expiry | In full | EC, fixed: a rotation ended neither, a revocation left the keys. EE, open: the token's expiry |
| The SSH proxy's public-key callback, against when the SSH library calls it | In full, and by a probe test | ED, fixed: a key offered and never signed for was not counted |
| The fixes of 2026-12-10 themselves (DO to EA), for what each changed beside what it meant to | Sampled: the diffs to policy, the agents' risk report, people and their sign-ins, the agent door, the scheduler and the wiring in `main`; not the store's, nor the ranking's | Nothing reachable: `endStandingSignIns` would have read an empty name as everyone in a store list, which no route can send it; it now returns first |
| Rescue codes: who may issue and approve one, what a rescue removes, the order of its checks | In full | Nothing new |
| Every `PAM_*` setting the code reads against every one a living document names, both ways | By script | Nothing: the 29 the documents do not spell out are named by their prefix (`PAM_RADIUS_CLASS_*`, `PAM_BROKER_*`, which refuse the start) |
| The counts and statements of fact the living documents make about the code (packages, tables, migrations, CI jobs, listeners, when the trail is chained) | By search, then read | Drift, corrected in the same change: the wiki's architecture, configuration, deployment and operations pages; the tables, migrations and jobs counted in `docs/ARCHITECTURE.md` and `CONTRIBUTING.md`; the audit chain called opt-in in three documents; the agent broker's listeners in three of its documents |

Not read by this audit: the agent broker's request path beyond its human door, the database
proxies, and the deployment manifests beyond the settings they name. What the audit of
2026-12-10 still owed is still owed (a real v0.1.1 database, SCIM and OIDC against a real
provider, a FIDO2 key at the proxy), and is [Phase 15](../ROADMAP.md) of the roadmap.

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
flows were not re-read; its own self-audit covers them. Later in the same review three more of its pieces were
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

214 findings, one line each, grouped by the review that found them. Each was closed with a
test that fails without the fix. The full account of a finding (what it was, why it mattered,
how it was fixed and proven) is in this file's git history, and the predecessor's record is
[PAMv1's roadmap](history/PAMv1-ROADMAP.md).

**Found while Phase 37 was being planned and built (2026-12-25 and 2026-12-26)**

| # | Finding | Outcome |
|---|---|---|
| FZ | With `PAM_REQUIRE_TARGET_GRANT` off, the default, a target with no grants is open to everyone who may connect, and PAMv2 took the last grant away by itself. An expired grant closed its target until the sweep, which runs every minute, deleted the row: then the target opened. Deleting a credential did the same with the grants scoped to it, deleting a safe with the targets in it, deleting an allow label rule with the targets it matched, and a reviewer's revoke in a certification campaign with the target of the grant it revoked. **High**: a person nobody granted got a session with the vaulted credential, `root` in the reproduction, and the first case needs nobody's mistake. The admin guide promised the opposite of it. Not affected: AI agents, which always need a grant; a target in a safe, while the safe exists; a deployment with `PAM_REQUIRE_TARGET_GRANT=true`. v0.1.0 to v0.4.5 | fixed (`targets.require_grant`, migration 0107; `store.Target.NeedsGrant`, which every door asks; the store sets it in the transaction that deletes; `TestATargetAGrantClosedStaysClosed`, `TestWhatClosedATargetGoesAndItStaysClosed`, `keptClosedContract` on both stores, `TestEveryDoorAsksNeedsGrant`). An act on the target itself still opens it: its last grant deleted by hand, its labels changed, or taken out of its safe |
| GA | An OAuth login deleted outside its usual route stayed alive at its authorization server. `DELETE` of the credential or its target through the agent broker's API revokes the refresh token there; revoking a `credential_old` finding in the agents' access review did not, nor did the server's own `DELETE /api/credentials/{id}` and `DELETE /api/targets/{id}`, which act on the same rows. **Low**: PAMv2 forgets the token with the row, so using it takes a copy, from a backup of the database and the key; but whoever deleted it was promised the consent had ended. The review since v0.1.0, the server's routes since v0.1.1, to v0.4.6 | fixed (`removeCredential` in the review; `api.Options.EndLogin`, which `pam-server` gives the server's deletes; `TestAReviewEndsTheLoginItDeletes`, `TestTheServersDeletesEndALogin`, `TestADeletedLoginSaysWhetherItEnded`). A login the authorization server does not take back is still deleted, and the row says so |
| GB | The server could stop answering, at its start or later, until it was restarted. A background job that runs on one replica at a time held its lock on one of the database pool's connections and needed another for its work. As many such jobs at once as the pool had connections, four by default on a machine of four cores or fewer, each waited for one that none gave back, and every request waited with them. Checkouts were bounded for this very reason; the background jobs were not. **Medium**, availability only: it took no attacker, and enough of these jobs set to run at the start (evidence bucket, checkpoints, retention, rotation notices) made it likely. v0.1.0 to v0.4.6 | fixed (the locks have connections of their own, `PGStore.locks`; `TestJobsUnderTheirLocksNeverWaitForEachOther`, in CI's `pgstore` job). Found by CI: Phase 37's sweep was the fourth such job at the start in `evidence-worm.sh`. Until the fix, a larger pool avoids it: `pool_max_conns=20` in `PAM_DATABASE_URL` |

**Found while a dependency update was read (2026-12-25)**

| # | Finding | Outcome |
|---|---|---|
| FY | The SSH gateway of the standard build took SHA-1 from a client that offered nothing better: the key exchange `diffie-hellman-group14-sha1`, the MACs `hmac-sha1` and `hmac-sha1-96`, and an `ssh-rsa` signature from an RSA host key (`PAM_SSH_HOST_KEY`; the key PAMv2 makes is Ed25519). They are the library's defaults, last in its lists, and [FIPS.md](FIPS.md#the-cipher-profile) said the standard build carried none. Low: a current client negotiates the post-quantum hybrid and SHA-2, so only one with nothing better used them. The FIPS build never took them. v0.1.0 to v0.4.5 | fixed (`fips.SSHServer`; `TestTheGatewayTakesNoSHA1`). PAMv2 still speaks SHA-1 to a target that has nothing newer, on purpose (`TestATargetWithOnlySHA1IsStillReached`) |

**Found by putting BeyondTrust's fixes to this code (2026-12-24)**

From [Tier 18](SERVER.md#tier-18--password-safe-264-and-beyondtrusts-december-updates-2026-12-24)
of the comparison: defects Password Safe 26.4 fixed, looked for here.

| # | Finding | Outcome |
|---|---|---|
| FS | The syslog stream lost a batch, silently, when the collector closed the connection (a restart, an idle timeout): TCP took the first write after the close, so the batch (up to 500 rows) counted as delivered and the cursor passed it. Over TCP and TLS, on the server's stream and the agent broker's, up to v0.4.3. The rows stay in PAMv2's own trail | fixed (each stream connection is watched for the collector's close and dialled again before a batch is written; `TestABatchAfterTheReceiverClosedArrives`). A batch on its way when the connection ends can still be lost: syslog has no acknowledgement |
| FT | A reconcile reported any failed check as `out_of_sync`, a host that was off or a check that timed out included, and with `?remediate=true` one timed-out check reset a password that was right. A credential group and a restored version read a failed check the same way, and a host that accepted an SSH connection and said nothing held the check, and the scheduled pass with it, for ever. Up to v0.4.3 | fixed (`rotate.ErrLoginRefused`: only the target's own refusal is drift, anything else is `unverified` and never reset; a deadline on the SSH sign-in; `TestAHostThatDoesNotAnswerIsNotDrift`, `TestAnSSHCheckTellsARefusalFromNoAnswer`, `TestLoginRefused`, `TestASilentHostEndsTheSSHCheck`) |

**Found while FU and FV were fixed (2026-12-24)**

What a rotation, a remediation and a restore ask of whoever starts one, where the change reaches
more than the target named.

| # | Finding | Outcome |
|---|---|---|
| FV | Where approvals are single-use, a rotation asked one target twice, spent its approvals and was refused: a credential group rotated through a member, a shared account rotated through its home, and a target holding two of a group's accounts. It failed closed, no password changed. v0.1.0 to v0.4.4 | fixed (`changedByRotation` lists what changes, once; `gateEach` checks every grant and vendor contract, then asks each target once for its approval, so a refused rotation spends none; `TestAGroupRotatesOnOneApprovalPerTarget`, `TestASharedAccountRotatesOnOneApprovalPerTarget`, `TestARotationOutOfReachSpendsNoApproval`) |
| FW | `POST /api/credentials/{id}/reconcile?remediate=true` on a shared account's credential asked only for the target named, and the reset runs at the account's home: who held `manage_credentials` and reached one target holding the account could have its password replaced at a home they may not reach, with no approval there, if the target they reach refuses the vaulted one. They never learned the password, and every target got the new one. v0.3.0 to v0.4.4 | fixed (it asks what a rotation asks; `TestARemediationAsksWhatARotationAsks`) |
| FX | Restoring a kept version of a shared account asked only for the target named, and every target holding the account injects what is restored: an older password could be put back for targets out of reach, whose sessions then fail. It discloses nothing. v0.3.0 to v0.4.4 | fixed (it asks at every target holding the account, as setting its secret does; `TestARestoreAsksWhereTheSecretIsUsed`) |

**Found while FT was fixed (2026-12-24)**

| # | Finding | Outcome |
|---|---|---|
| FU | `POST /api/credentials/{id}/reconcile?remediate=true` was documented as healing a password changed behind the vault, and could not: every connector resets a password by signing in with the vaulted one, which is the one the target refused. Rotating the credential, or the group it is in, failed the same way, and a shared account with no home could not be told its new password at all. What was left was to delete the credential, and its grants, dependents and versions with it. v0.1.0 to v0.4.4 | fixed (`POST /api/credentials/{id}/secret`, option 13 of *Work with Vaulted Credentials*: the password the target has now is tried there, and only then vaulted on the same credential; `TestAPasswordChangedOnTheHostIsPutRight` through the whole program, `TestMySQLLiveSecretChangedOnTheServer` on real MySQL and MariaDB). Somebody has to know that password: an account nobody can sign in to is reset on its host first |

**Found while Phase 36 was written (2026-12-23)**

| # | Finding | Outcome |
|---|---|---|
| FP | In `pam-server`, `ssh_exec` and `winrm_exec` ignored the `username` a call named and ran as the target's first account the agent's grants cover: a policy rule on `args.username`, or a person approving the call, agreed to one account and the command ran as another. From v0.1.1 to v0.4.2 | fixed (`agentAccount`: the account named or a refusal, and a refusal where several are there and none is named; `TestAnAgentsCommandRunsAsTheAccountItNames`, `TestAnAgentsSSHCommandRunsAsTheAccountItNames`) |
| FQ | In `pam-server`, a host that printed the vaulted password handed it to the agent through `ssh_exec` and `winrm_exec`, unless it was printed in a shape the redactor's patterns know (`password=…`): the server's tools never told the broker what they had opened. From v0.1.1 to v0.4.2 | fixed (`vault.Decrypt` notes what it opens on the call's context, so no tool can forget; `TestAnAgentsCommandThroughTheWholeServer`, `TestDecryptNotesWhatItOpens`) |
| FR | In `pam-server`, an agent's `winrm_exec` met neither check the manual promises: a command written to run as another (`sh^utdown`, `powershell -enc`) reached the host, and the deny list was matched with its capitals (`SHUTDOWN` passed `shutdown`); a refusal of either exec tool was on record and raised no alert. From v0.1.1 to v0.4.2 | fixed (`guardWinRM`, an alert on every refusal of an agent's command; `TestAnAgentsWindowsCommandIsReadAsWindowsReadsIt`, `TestAnAgentsRefusedSSHCommandIsAnAlert`) |

**The review of Phases 23 to 29 (2026-12-16)**

| # | Finding | Outcome |
|---|---|---|
| EG | The offline checkpoint check anchored a file on the trusted key wherever it stood in the file's own lineage: anybody's root key, endorsing the trusted key beneath it, signed a head that verified | fixed (`checkpoint.Trusted` anchors only the head's signer at or after the trusted entry; `TestAForgedLineageAnchorsNothing`) |
| EH | `Reaches` answered "cut" on the retention anchor's word, which nothing checked: deleting the tail and setting the anchor past it hid the deletion from the worker, the files and the offline check | fixed (a cut is believed when the chain verifies from the anchor; `TestReachesAHeadKeptOutside`) |
| EI | The newest checkpoint was the latest file name, whose time no signature covers: a genuine old checkpoint copied under a later name became the head the trail was checked against | fixed (ordered by the signed row; a name naming another row is passed over; `TestTheNewestIsTheHighestRow`) |
| EJ | A FIFO or a link to a device under a checkpoint's name hung the listing, inside the worker's leader lock and in every verification | fixed (regular files of at most 1 MiB; `TestAFIFOHangsNothing`) |
| EK | A checkpoint went through a temporary file and a rename, which fail on append-only storage, and a file could appear between the check and the rename | fixed (`O_EXCL` where it stays, the directory synced) |
| EL | An agent's MySQL `read_only` ran DDL: MySQL commits the open transaction before `DROP`, `TRUNCATE`, `GRANT`, and the statement ran read-write | fixed (only a statement that reads, in a read-only session as well as transaction; `TestOneStatementReadOnly`) |
| EM | The guard against the MySQL server's files read the raw text: `LOAD_FILE/**/(` passed | fixed (comments made spaces, executable comments refused) |
| EN | The MySQL gateway passed on every command it did not read, `COM_REFRESH` and `COM_SHUTDOWN` among them; SQL `KILL` reached the target's threads; the database named at sign-in skipped the rules | fixed (an allow list of commands, `KILL` refused, the sign-in's database guarded; `TestMySQLGatewayCommandControl`) |
| EO | A failed MySQL rotation returned the server's message, which echoes the statement and both passwords, into the trail, the log and the answer; quoting was wrong under `NO_BACKSLASH_ESCAPES`; a server without `REPLACE` refused every rotation | fixed (the error's code alone, quoting by `sql_mode`, a retry without `REPLACE`; `TestAMySQLRotationSaysNoPassword`) |
| EP | A MySQL rotation reported failure when the check after the change failed, so the new password was never vaulted and the account was locked out | fixed (success once the server took the change) |
| EQ | An empty packet during a MySQL sign-in panicked, and the post-session rotation ran in a goroutine with no recover | fixed (`TestAnEmptyPacketIsNoAnswer`; a recover on the session-end rotation) |
| ER | `db_query`'s MySQL leg ignored `PAM_DB_SSLMODE` and trusted any certificate unless the target named a CA, with no warning | fixed (verify-full and verify-ca verify against the system's roots; a warning otherwise) |
| ES | A MySQL execution could be recorded with another prepared statement's text | fixed (prepares matched in order, by the answer's shape) |
| ET | A line of a scanned `authorized_keys` could forge the scan's headers: move a root key to an unprivileged account, or hide every key after it | fixed (every line of a file printed behind `=`; `TestParseWhatTheCommandPrints`, `TestTheCommandInARealShell`) |
| EU | A `cert-authority` line trusting a foreign authority was never a finding | fixed (reported as a key; `TestWhatTheReviewFound`) |
| EV | A vaulted key counted as managed on every account, so deploy's key on root hid the privileged finding | fixed (managed on its own account; `TestStandingKeysAreFound`) |
| EW | DSA keys were never seen: Go no longer parses them, and they counted as unreadable lines | fixed (read and judged weak) |
| EX | A home the scanning login could not enter was skipped in silence | fixed (an unreadable entry) |
| EY | A line past the parser's limit cut the rest of the output in silence | fixed (the scan is partial) |
| EZ | A NUL or broken UTF-8 in a key's comment would make PostgreSQL refuse the scan, freezing the target's last record | fixed (stored text cleaned) |
| FA | An `ssh_ca` credential, which holds no secret, was chosen as the scan's login when it came first | fixed (a login that holds one) |
| FB | A Transit key that is exportable, backed up in plaintext or imported was accepted as the SSH authority's | fixed (refused at start; `TestAKeyThatCanLeaveVaultIsRefused`) |
| FC | The PKCS#11 provider did not require `CKA_ALWAYS_SENSITIVE` | fixed |
| FD | One failed signature fixed a random challenge key for the life of the process, after which no replica accepted another's challenges | fixed (`TestABlipDoesNotFixTheChallengeKey`) |
| FE | `-rotate-kek` did not re-wrap rotation subscriptions' secrets, and its own check said it was complete | fixed (the seventh kind; `TestRotateVaultKEKRotationSubscriptions`) |
| FF | A delegate could write onto their own row a group the directory gives only at sign-in, which then outlived the directory | fixed (a delegate does not change their own groups) |
| FG | SCIM PATCH skipped a path it did not read and answered 204: a member stayed in while the provider believed them out | fixed (`400 invalidPath`; `TestAPatchPathNotReadIsRefused`) |
| FH | The agent broker's console changed an administrator's groups without the server's change, leaving open what it took out of reach | fixed (`Options.ServerGroups` in `pam-server`; `TestInPamServerTheServerChangesTheGroups`) |
| FI | A change of groups recorded itself and ended sessions on the request's context, which a caller hanging up cancelled | fixed (`context.WithoutCancel` after the commit) |
| FJ | A dead notice receiver cost a timeout for each of its due notices, ahead of every other subscriber's | fixed (tried once a pass; `TestADeadReceiverCostsOneTry`) |
| FK | The key scan read an `authorized_keys` that is a link wherever it pointed: a link into `/proc` (which reports itself as a regular file; `/proc/kmsg` would hold the scan and, read as root, be emptied) | fixed (2026-12-17: a link is resolved first and nothing in `/proc`, `/sys` or `/dev` is read, said as unreadable with where it points; `TestTheCommandInARealShell`) |
| FL | Two replicas starting together against one PKCS#11 token each made a key, after which every start refused the label; a session the token dropped was never opened again | fixed (2026-12-17: found or made under the store's leader lock; a dropped session reopened once and held to the same key; `TestTwoReplicasMakeOneKey`, `TestADroppedSessionIsOpenedAgain`) |
| FM | A SCIM key for groups judged a person by the row's stored role only, and before the row was held: a person the directory signs in as an administrator, or one promoted meanwhile, was still the key's | fixed (2026-12-17: the roles of the person's live sign-ins count too, on the groups path only, and each change is held to the role it was judged by, `store.WithGroupsRoleGuard`; `TestAKeyForGroupsLeavesWhoSignsInPrivileged`, both stores' contract) |
| FO | A notice receiver's address could carry a token in its query, which then stood in the trail and in a notice's last error | fixed (2026-12-17: an address with a query is refused; `TestWhatAnAddressMustPass`) |

<a id="tier-1--authorization--audit-integrity-fixed"></a>
**Tier 1**

| # | Finding | Outcome |
|---|---|---|
| 1 | Empty-safe default-allow | fixed |
| 2 | DB proxy skipped the MFA enroll-only gate | fixed |
| 3 | Fail-open auditing | fixed |
| 4 | Upstream SSH host key / DB TLS unverified by default | fixed |
| 5 | No brute-force throttling on the proxy auth paths | fixed |
| 6 | Rate limiter blind to `X-Forwarded-For` | fixed |

<a id="second-pass-2026-07-26"></a>
**Second pass (2026-07-26)**

| # | Finding | Outcome |
|---|---|---|
| 24 | Cross-safe member deletion | fixed |
| 25 | Dependency delete ignored its parent | fixed |
| 26 | Bearer auth failures neither throttled nor audited | fixed |

<a id="tier-2--consistency--hardening-fixed--mitigated"></a>
**Tier 2**

| # | Finding | Outcome |
|---|---|---|
| 7 | Break-glass not audited on `authenticated`-only endpoints (`/me`, `/logout`, `/mfa/*`) | fixed |
| 8 | Directory (AD/SSO) login sessions never revoked on disable; no admin session-kill | fixed |
| 9 | `exportAudit` and `listBrokerAudit` were unbounded (auditor-gated memory exhaustion) | fixed |
| 10 | App-secret fetch bypassed the reveal-disabled kill switch | fixed |
| 11 | SCRAM server-signature not verified on the DB upstream (forfeits SCRAM mutual auth) | fixed |
| 12 | PostgreSQL fast-path (`FunctionCall`) evaded per-statement audit | fixed |
| 13 | No strength floor on `PAM_API_KEY` (a 1-char admin key started) | mitigated |
| 14 | `-rotate-kek` only handled local→local master-key rotation; KMS/HSM KEKs had no re-wrap path, and no audit event | fixed |
| 15 | Plaintext HTTP by default; TLS opt-in | mitigated |
| 16 | DB proxy operator leg cleartext by default | mitigated |
| 17 | No K8s NetworkPolicy in any deploy flavor | fixed |
| 18 | `:latest` image tags in the terraform and conjur manifests | fixed |
| 19 | Container healthcheck hard-coded `http://`, breaking under native TLS | fixed |
| 20 | SSH-proxy grant check used a stripped principal (dropped multi-group/custom-profile — fail-closed but denied valid users) | fixed |
| 21 | Alert webhook accepted `http://` with no warning | mitigated |
| 22 | Revoking access left in-flight proxied sessions running (grants/users checked only at connect time) | fixed |
| 23 | No cap on concurrent sessions or recording size (resource-exhaustion DoS; a runaway session could fill the recording disk) | fixed |

<a id="open-findings-from-the-2026-07-26-sweep"></a>
**Open findings from the 2026-07-26 sweep**

| # | Finding | Outcome |
|---|---|---|
| A | Session recordings are stored unencrypted | fixed |
| B | Per-pod SSH host key and ZSP CA key | fixed |
| C | Command control does not cover every path with a discrete command | fixed |
| D | The REST WinRM endpoint runs outside the live-session registry | fixed |
| E | Step-up decisions are gated on `CapReadAudit` | fixed |
| F | Certification decisions have no separation of duties | fixed |
| G | Console parity has drifted | fixed |
| H | No update endpoints and no pagination | fixed |

<a id="the-2026-12-0405-review--a-secret-used-or-left-alive-with-nothing-to-show-for-it"></a>
**The 2026-12-04/05 review**

| # | Finding | Outcome |
|---|---|---|
| CQ | Account discovery used a vaulted credential and recorded it afterwards, best-effort | fixed |
| CR | Rotation changed a privileged password behind a best-effort start record | fixed |
| CS | Reconcile logged in with the vaulted secret and audited only the outcome | fixed |
| CT | A checked-out secret that could not be rotated was leased to the next holder | fixed |
| CU | A checkout that arrived while another request was rotating the same credential | fixed |
| CV | A RADIUS answer was believed on its Response Authenticator alone | fixed |
| CW | One account, as many PAMv2 users as ways to spell its name | fixed |
| CZ | A lock, a deactivation and a deny rule were looked up by the exact spelling of a name | fixed |
| DA | Four-eyes compared two names as text | fixed |
| DK | A person's stop of a target for agents was read before the server's agent door was asked, and not again by the door: a stop placed in between did not hold for that call | fixed (PAMv2's Phase 10: `AgentDoor.Exec` refuses a stopped target; `TestTheAgentDoorKeepsTheServersGates`) |
| DL | The server's command allow-list (`PAM_COMMAND_ALLOW_FILE`) did not bind the agent broker's `db_query` in `pam-server`, as it binds the server's database proxies | fixed (PAMv2's Phase 10: `cmdguard.Check` with the server's allow-list; `TestDBQueryHoldsTheServersAllowList`) |
| DO | Migration 0083 updated `agent_keys`, which the agent broker's migration 0055 had moved away and dropped: a deployment that had run the agent broker could not start | fixed (the update runs where the table is; `TestOneNamePerPersonFromBefore` drops the table first) |
| DP | A session that had not finished signing in (enrolment only: a password where a second factor is required, or a rescue) could mint a personal token or register an SSH key, each a whole identity without the factor | fixed (`tokenOwner` refuses every narrow session; `TestAnUnfinishedSignInMakesNoCredential`) |
| DQ | A SCIM replace compared the provider's `userName` letter by letter with the row, which keeps one spelling since Phase 9: every update of a person spelled in capitals, a deactivation included, was refused as a rename | fixed (`TestScimUpdatesAPersonTheProviderSpellsInCapitals`) |
| DR | The one risk engine scored an agent critical for a day's ordinary work (its velocity limit was set for the server's short window), so one refusal could suspend it; each score read the whole window; and the once-per-call rule dropped a second person refused on the same call | fixed (an agent's score leaves out `analytics.VolumeSignals`, reads its own rows through `ExportAuditActor`, and a call is keyed with its actor; `TestABusyAgentIsNotARisk`, `TestACallCountsOncePerActor`) |
| DS | A rescue code and a remembered browser needed a local row, which a directory's people do not have; and a rescue sign-in spent the code and removed the factors before it read the lock | fixed (migration 0089, `POST /api/mfa-rescues` by name, the lock read first; `TestSignInDepthForAPersonOfTheDirectory`, `TestALockedPersonKeepsTheirRescue`) |
| DT | `PAM_LOGIN_IDLE_MIN` was not held at the agent broker's human door: a login the server refused as idle still approved calls under `/agents/` | fixed (`program.Options.LoginIdle`) |
| DU | DK closed `Exec` alone: `Admit` did not read a person's stop again, so a stop placed while a call was on its way did not hold for `db_query`, `http_call`, the Kubernetes tools or an upstream's | fixed (`AgentDoor.Admit`; `TestTheAgentDoorKeepsTheServersGates`) |
| DV | Policy compared an agent's owner letter by letter, and Phase 9 renamed every owner: a `not_agents` exclusion or a `caller.on_behalf_of` condition written in capitals matched nobody, which for an exclusion is to open | fixed (a person named in policy is read in the one spelling; `TestARuleNamesAPersonInAnySpelling`) |
| DW | `pam-server -one-name -keep` deleted the other account's row and left its live sign-ins, factors and grants to become the kept person's on the rename | fixed (what a dropped account held goes with it; `TestOneNamePerPersonFromBefore`) |
| DX | Nothing ended a remembered browser or a personal token but deleting the person, and no sweep removed the expired rows | fixed (revoking sign-ins ends both, a removed factor forgets the browsers, `DeleteExpiredSignInState`; `TestRevokingSignInsEndsWhatStands`) |
| DY | One name per person had not reached a reach query's subject, a manager, a session invite's invitee, a campaign's subject scope, or the holder of a checkout | fixed (each takes or compares the one spelling; migration 0089 renames managers and the requesters of live requests) |
| DZ | The privilege ranking listed no person of a directory and no agent that only a grant to the agent role reaches, and counted a secret where the grant confers use alone | fixed (`TestTheRankingListsWhoWasMissing`) |
| EA | A key at the SSH proxy had no throttle, was accepted with an `ssh-rsa` (SHA-1) signature, and could be seen and ended by its owner alone | fixed (`TestKeySignInIsThrottledAndTakesNoSHA1`, `TestAnAdministratorSeesAndEndsAPersonsKey`) |
| EC | A rotation of a person's token (`POST /api/users/{id}/token`), which is for a token that may be in the wrong hands, ended neither the personal tokens nor the keys for the SSH proxy that the token could have made; and revoking a person's sign-ins ended their personal tokens and left their keys | fixed (both end both, each on record with its reason; `TestARotationEndsWhatTheOldTokenMade`, `TestRevokingSignInsEndsAPersonsKeys`) |
| DM | The bootstrap key meant two things in `pam-server`: a permanent administrator at the server's doors, refused at the agent broker's once an administrator existed (`PAM_API_KEY_MODE=bootstrap`, its default) | fixed (PAMv2's Phase 14: the server reads `PAM_API_KEY_MODE` too, one shared setting, and under `bootstrap`, the default, refuses the key at every door once a person with the admin role exists; `always` keeps it everywhere; the start logs which; `TestTheBootstrapKeyMeansOneThing`, `TestTheSharedSettingsMeanOneThing`) |
| DN | A KEK rotation in `pam-server` took two commands: `-rotate-kek` re-sealed the server's tables and only `-rewrap` the agent broker's call outcomes and retained results | fixed (PAMv2's Phase 14: `-rotate-kek` runs the agent broker's walk in the same run, one transaction, and reports the rotation finished only when every token of both halves opens under the new KEK; a database where the agent broker never ran gains no schema; `TestOneRotationMovesBothHalves`) |
| EB | The privilege ranking read the whole estate (targets, safes, grants) once for every subject | fixed (PAMv2's Phase 14: `auth.ReachEstate`, one read for everyone, each subject's reach computed from it exactly as `ReachableTargets` computes it; `TestTheRankingReadsTheEstateOnce`: 57 store reads for ten people and 4,017 for a thousand before, the same number for both after) |
| EE | What a person made with a time-boxed token outlived it: a personal token good for 90 days, a key for the SSH proxy with no expiry | fixed (PAMv2's Phase 14: a credential made while signed in with a row's expiring token ends with it, the personal token capped, the key given an expiry of its own, migration 0091, which the proxy enforces; a person signed in through a directory or single sign-on is not held to it; `TestATimeBoxedTokenBoxesWhatItMakes`, `TestAnExpiredKeySignsNobodyIn`, `TestAKeyRegisteredBeforeExpiries`) |
| EF | The images were built with Go 1.27.4 while the vulnerability gate passed under 1.27.5: six standard-library advisories the code reaches were in the binary a release ships | fixed (PAMv2's Phase 14: `toolchain go1.27.5`, `golang.org/x/net` v0.64.0, both build images pinned to Go 1.27.5 by tag and digest, and `TestTheBuildImagesAreTheToolchain` holds the build images' Go to the toolchain line) |
| ED | The SSH proxy's throttle counted only the keys nobody had registered, and the library asks about a key when it is offered, before anything is signed: whoever knew one registered public key, which is not a secret, could have the store read and a principal stashed without end and without being counted | fixed (every offered key is an attempt, as every password is; `TestAnOfferedKeyCountsBeforeItSigns`) |
| CX | One person could still be two names in two places: an allow matched by the exact spelling, a second factor and a session limit per spelling | fixed (PAMv2's Phase 9: every sign-in source and every stored name in one spelling, migration 0083, `-one-name`) |
| DB | A join took a sign-in that was only half done | fixed |
| DC | A join was held to neither source-address list | fixed |
| DD | A read-only session ignored the target's rights | fixed |
| DE | A name that arrives by signing in was held to no rule | fixed |
| DF | A single sign-on user is whoever the provider's claim says | fixed |
| DG | The browser extension answered any click, and revealed whatever credential a page named | fixed |
| DH | An invite's address was taken as typed, and it becomes an actor | fixed |
| DI | An application's grant could be undone by somebody who could not have made it | fixed |
| DJ | The cost of a blast-radius analysis was the graph's to choose | fixed |
| CY | Six more paths reached a host before their record was written | fixed |

<a id="the-2026-08-1921-self-sweeps--auditing-the-batchs-own-output"></a>
**The 2026-08-19/21 self-sweeps**

| # | Finding | Outcome |
|---|---|---|
| CN | A reachability flag claimed a reachability the control does not have | fixed |
| CO | Four-eyes could not be verified and did not say so | fixed |
| CP | Three refusals that could never fire | fixed |

<a id="the-2026-08-1718-ai-agent-broker-research--five-passes-five-findings"></a>
**The 2026-08-17/18 AI-agent-broker research**

| # | Finding | Outcome |
|---|---|---|
| CI | Four-eyes self-approval prevention was inert on the SPIFFE path | fixed |
| CJ | Quarantine was not chain-aware | fixed |
| CK | `list_targets` leaked the whole estate | fixed |
| CL | `ttl_seconds` and `scope` were advertised controls that constrained nothing | fixed |
| CM | Policy was identity-blind, and had no principal side | fixed |

<a id="the-2026-08-12-audit-sweep"></a>
**The 2026-08-12 audit sweep**

| # | Finding | Outcome |
|---|---|---|
| CG | The PostgreSQL and SQL Server proxies wrote two contradictory `db.session.denied` rows for one refused connection | fixed |
| CH | An `ssh_ca` (Zero Standing Privilege) credential could be stranded on a target retargeted away from `ssh` | fixed |

<a id="the-2026-08-10-refactor-hardening-pass"></a>
**The 2026-08-10 refactor-hardening pass**

| # | Finding | Outcome |
|---|---|---|
| CF | The proxy-family unification introduced a per-connection `sync.Map` that could leak | fixed |

<a id="the-2026-08-09-refactor-review--the-same-control-enforced-the-same-way-on-every-path"></a>
**The 2026-08-09 refactor review**

| # | Finding | Outcome |
|---|---|---|
| CA | The AI-agent broker's exec/credential tools skipped the vendor-contract gate | fixed |
| CB | A vendor-contract refusal on the SSH proxy was audited as `session.denied`, not `access.denied` | fixed |
| CC | The PostgreSQL and SSH deny/log paths interpolated the operator-supplied login raw into audit details | fixed |
| CD | The proxy's WinRM command loop audited `winrm.run` best-effort, after streaming output | fixed |
| CE | `pam-server -split-key` silently fell back to a default on an unparsable share/threshold | fixed |

<a id="the-2026-08-09-review--the-sftp-read-only-containment-gap"></a>
**The 2026-08-09 review**

| # | Finding | Outcome |
|---|---|---|
| BZ | The command and step-up gates are regex over un-normalized statement text, but the docs disclaimed only the interactive shell | fixed |

<a id="the-2026-08-09-review--the-sftp-read-only-containment-gap"></a>
**The 2026-08-09 review**

| # | Finding | Outcome |
|---|---|---|
| BY | Read-only SFTP forwarded a native mutating op as if it were a read | fixed |

<a id="the-2026-08-09-review-of-pamv1-phase-86--the-response-that-could-be-turned-on-a-victim"></a>
**The 2026-08-09 review: the response that could be turned on a victim**

| # | Finding | Outcome |
|---|---|---|
| BX | An automated response could be aimed at any account by an unauthenticated attacker | fixed |

<a id="a-control-that-proved-the-wrong-thing-closed-in-pamv1-phase-84"></a>
**A control that proved the wrong thing**

| # | Finding | Outcome |
|---|---|---|
| BW | The ITSM ticket gate could prove a ticket was valid, never that it was yours | fixed |

<a id="the-2026-08-08-review-of-pamv1-phases-7981--a-fix-that-reintroduced-its-own-finding"></a>
**The 2026-08-08 review: a fix that reintroduced its own finding**

| # | Finding | Outcome |
|---|---|---|
| BT | A secret pinned in the environment and managed in Conjur was never refreshed | fixed |
| BU | Two comments in `config.Load`'s validation had drifted from the statements they document | fixed |
| BV | An applier keyed on a name that is not a sourceable secret was a silent no-op | fixed |

<a id="the-2026-08-08-review-of-pamv1-phase-78--a-feature-that-did-not-work-where-it-was-aimed"></a>
**The 2026-08-08 review: a feature that did not work where it was aimed**

| # | Finding | Outcome |
|---|---|---|
| BE | Rotating the break-glass hash inverted the quorum-unseal path | fixed |
| BF | On Kubernetes the refresh could never succeed | fixed |
| BG | A refreshed `PAM_API_KEY` bypassed the strength check `config.Load` enforces | fixed |
| BH | A failed environment write silently reinstated the retired key | fixed |
| BI | One malformed value blocked every rotation | fixed |
| BJ | The test guarding the phase's headline safety claim could not fail | fixed |
| BK | A secret with no consumer could be audited as refreshed | fixed |
| BL | The refresh audit was fail-open and written after the fact | fixed |
| BM | The startup log promised rotations that every tick then skipped | fixed |
| BN | Deleting a variable in Conjur was a silent no-op | fixed |
| BO | A permanently failing refresh had no signal beyond a log line | fixed |
| BP | `PAM_CONJUR_VARS` validated only the left-hand side | fixed |
| BQ | `PAM_CONJUR_REFRESH_MIN` was silently ignored when Conjur was disabled | fixed |
| BR | `Actor: "system"` was outside the documented actor vocabulary | fixed |
| BS | The Kubernetes Conjur docs and IaC were not updated with the phase | fixed |

<a id="the-2026-08-08-sweep--phases-6675-and-one-class-found-three-times"></a>
**The 2026-08-08 sweep**

| # | Finding | Outcome |
|---|---|---|
| AY | A hostile agent identity forged the actor in the delegation record | fixed |
| AZ | A clipboard mimetype off the wire went raw into the record evidencing a copy | fixed |
| BA | A reviewer name forged fields into a certification reminder | fixed |
| BB | A failing store opened a new campaign every hour, forever | fixed |
| BC | `PAM_CERT_REMIND_DAYS` was the one numeric knob with no range check | fixed |
| BD | Repo-wide, the same class remains open at roughly 145 sites, one layer up | fixed |

<a id="the-2026-08-07-review-of-6265--reading-the-fixes"></a>
**The 2026-08-07 review of 62–65**

| # | Finding | Outcome |
|---|---|---|
| AV | The SFTP handle-table bound was nine times what its own comment claimed | fixed |
| AW | `release.yml`'s `dry_run` input had become dead | fixed |
| AX | The path-derived session id reached three audit details raw | fixed |

<a id="the-2026-08-07-sweep--the-six-phases-nobody-had-read-as-a-whole"></a>
**The 2026-08-07 sweep**

| # | Finding | Outcome |
|---|---|---|
| AM | A sealed cross-replica step-up decision could be replayed onto the session's NEXT pause | fixed |
| AN | Every documented deployment path pinned an image that predated ten security fixes | fixed |
| AO | `session.stepup_decided` is written before the outcome is known | fixed |
| AP | `session.playback` is best-effort audited | fixed |
| AQ | `sftpCapture.required` is dead state | fixed |
| AR | The per-session SFTP artifact bound stops counting exactly when a client misbehaves | fixed |
| AS | Audit-vocabulary drift, in both directions | fixed |
| AT | This document was six phases stale and self-contradictory | fixed |
| AU | Deployment reference drift | fixed |

<a id="the-2026-07-30-sweep--six-parallel-dimensions"></a>
**The 2026-07-30 sweep**

| # | Finding | Outcome |
|---|---|---|
| AD | A tunnel-scoped viewer token authenticated at all three session proxies | fixed |
| AE | Break-glass through a session proxy raised no signal | fixed |
| AG | The kill bus was unauthenticated and bus-applied kills were unaudited | fixed |
| AF | The cross-replica live bus was unauthenticated | fixed |

<a id="the-2026-07-27-post-beta-sweep--all-30-findings-now-closed"></a>
**The 2026-07-27 post-beta sweep**

| # | Finding | Outcome |
|---|---|---|
| I | `-rotate-kek` does not re-wrap the Phase-42 key-custody envelopes, so the documented rotation procedure leaves the server unable to start | fixed |
| J | `-rotate-kek` also strands every sealed recording and WinRM transcript | documented |
| K | The RDP tunnel is the one HTTP handler that authenticates itself, and it reproduces none of the middleware's failure handling | fixed |
| L | In-session step-up is the only decision point with no separation-of-duties check | fixed |
| M | The agent broker's `reveal_credential` and `rotate_credential` skip the four-eyes/maintenance-window gate that every other credential path enforces | fixed |
| N | No pre-authentication deadline on either proxy listener | fixed |
| O | A killed `ssh_exec` keeps running on the target | fixed |
| P | A global 30-second `WriteTimeout` caps every server-sent-events stream | fixed |
| Q | Expired login sessions are never collected | fixed |
| R | A certification revoke does not cut the revoked user's live sessions | fixed |
| S | MFA recovery codes are offline-crackable from a database backup | fixed |
| T | `createVendor` bypasses the privilege-escalation guard its siblings enforce | fixed |
| U | CI ran one of the three live-PostgreSQL tests | fixed |
| V | The deployment reference env file is five phases stale | fixed |
| W | Command injection through credential dependencies, on an operator-chosen host, bypassing every session control | fixed |
| X | The WinRM rotation username blocklist is incomplete | fixed |
| Y | The two newest execution paths run with best-effort auditing only | fixed |
| Z | `PAM_REQUIRE_RECORDING` covers two of the four session paths, and this document said otherwise | fixed |
| AA | The cluster kill-switch reports success when the broadcast failed | fixed |
| AB | A policy file that yields zero usable patterns disables the control and logs that it is enabled | fixed |
| AC | The audit trail accepts unauthenticated, unbounded, attacker-shaped input | fixed |
| AD | The OIDC JWKS and discovery documents are read unbounded | fixed |
| AE | SSE framing escapes LF but not CR | fixed |
| AF | The recording metadata lookup for opaque file names was broken on PostgreSQL and worked only on the demo store | fixed |
| AG | A change reintroduced a precision hazard the codebase had already fixed elsewhere | fixed |
| AH | The retention archive re-archived the entire aged trail on every tick when the audit chain was enabled | fixed |
| AI | A failed source-remove wedges recording archiving permanently | fixed |
| AJ | A latent SSH-channel write race came to fire in the default mode | fixed |
| AK | Batched Guacamole instructions evaded the clipboard audit | fixed |
| AL | The store-contract suite does not cover limit semantics, which is what let AF ship | fixed |

<a id="what-an-adversarial-review-of-the-fixes-then-found-2026-07-28"></a>
**What an adversarial review of the fixes then found (2026-07-28)**

| # | Finding | Outcome |
|---|---|---|
| 1 | The dependency allowlist rejected `$`, which Windows requires | fixed |
| 2 | The new handshake deadline cut off human password entry | fixed |
| 3 | The clipboard batching fix was incomplete | fixed |
| 4 | A new test could not fail | fixed |
| 5 | `auditField` was applied to the log line but not to the actor on the branch that still appends, leaving an unauthenticated, attacker-chosen login going raw into a… | fixed |
| 6 | `recordingOwners` asked for `MaxAuditPage` (5000) on every console refresh; the early exit only fires when *every* listed name resolves, so one unattributable… | fixed |

## Change log

| Date | Change |
|---|---|
| 2026-12-26 | GB found and fixed: background jobs under their locks could take every database connection and wait for each other. No finding is open. |
| 2026-12-26 | GA found and fixed: an OAuth login deleted by a review, or by the server's own routes, was not ended at its authorization server. No finding is open. |
| 2026-12-25 | FZ found and fixed: a target could open when PAMv2 itself removed the grant that closed it. No finding is open. |
| 2026-12-25 | FY found and fixed: the SSH gateway took SHA-1 from a client with nothing better. No finding is open. |
| 2026-12-24 | FV fixed, and FW and FX, found while it was: what a rotation, a remediation and a restore ask. No finding is open. |
| 2026-12-24 | FU fixed: a target's own password can be vaulted in place. FV, found while it was: open. |
| 2026-12-24 | FS and FT fixed. FU, found while FT was fixed: open. |
| 2026-12-24 | FS and FT, found by putting BeyondTrust's fixes to this code (Tier 18 of the comparison): open. |
| 2026-12-24 | FQ and FR, found while Phase 36 was written, fixed: a password a host prints never reaches the agent, and an agent's Windows command is held to the checks the manual promises. |
| 2026-12-23 | FP, found while Phase 36 was written, fixed: an agent's command runs as the account it names. |
| 2026-12-17 | The four findings the review left open, fixed: FK, FL, FM, FO. No finding is open. |
| 2026-12-16 | The review of Phases 23 to 29: thirty findings fixed (EG to FJ), four open and low (FK, FL, FM, FO), one a choice (FN). |
| 2026-12-16 | Deferred capabilities: MySQL sessions shipped (PAMv2's Phase 29); Oracle stays deferred. No finding opened. |
| 2026-12-16 | Deferred capabilities: an SSH certificate authority whose key stays in an HSM or in Vault shipped (PAMv2's Phase 27). No finding opened. |
| 2026-12-16 | Deferred capabilities: rotation notices shipped (PAMv2's Phase 26). No finding opened. |
| 2026-12-16 | Deferred capabilities: the automatic export of audit checkpoints shipped (PAMv2's Phase 25). No finding opened. |
| 2026-12-15 | Deferred capabilities: four are planned in the roadmap (checkpoints exported on a schedule, Phase 25; rotation webhooks, Phase 26; an SSH CA key in an HSM, Phase 27; MySQL sessions, Phase 29). No finding opened. |
| 2026-12-13 | PAMv2's Phase 17: retention of the chained trail leaves the deferred capabilities (it is cut behind a signed anchor). |
| 2026-12-13 | PAMv2's Phase 14: DM, DN, EB, EE and EF fixed; no finding is open. |
| 2026-12-12 | The repository audited before Phases 14 to 22 were planned: EC and ED fixed, EE and EF open. |
| 2026-12-10 | Phases 8 to 13 audited the day they merged: DO to EA fixed, EB open. |
| 2026-12-10 | PAMv2's Phase 10: the merge reviewed. DK and DL fixed, DM and DN open. |
| 2026-12-10 | CX fixed by PAMv2's Phase 9: no finding is open. |
| 2026-12-07 | Where it meant the running server, "PAMv1's own" now says "the server's own". |
| 2026-12-06 | Rewritten for PAMv2: open findings, accepted trade-offs, deferred capabilities and the last review's coverage in full; every fixed finding as one line of an index. The full text of each fixed finding is in git history. |
