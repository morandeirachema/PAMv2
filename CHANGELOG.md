# Changelog

All notable changes to PAMv2. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the plan and the status of each
phase are in [ROADMAP.md](ROADMAP.md).

PAMv2 continues two projects. What each released before the merge is in its own changelog,
kept as it was written:

- **The server**: [PAMv1, v0.10.0 to v0.0.82](docs/history/PAMv1-CHANGELOG.md).
- **The agent broker**: [PAMvMCP, v0.1.0 to v0.1.70](docs/history/PAMvMCP-CHANGELOG.md).

## [Unreleased]

### Planned: Phase 38 (2026-12-26)

`ROADMAP.md` plans a password changed at the hour its owner chose: a schedule in a named time zone,
kept inside its window or left for the next date. It begins with three defects of today's age
rotation, which can change a password somebody has checked out, and changes a shared one several
times in one pass. From Tier 18 of the comparison (Password Safe 26.4), to be proven in CI on a
real OpenSSH host.

## [0.4.7] - 2026-12-26

PAMv2's thirteenth release: Phase 37, a deleted credential that can come back, and a server that no
longer stops answering when background jobs coincide. **Upgrade if a replica runs on four cores or
fewer** with an evidence bucket, checkpoints, retention or rotation notices on: from v0.1.0 to
v0.4.6 enough of these at once stopped the server until a restart (finding GB, availability only).
It also ends a deleted OAuth login at its authorization server, whoever deletes it (GA). No finding
of [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is open. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.7`, `pam-server` with the agent broker in it | `sha256:80641f2cf36c4d459ee679ffdd1e03b0252fc31a5620d62e3243a355eb6732b4` |
| `ghcr.io/morandeirachema/pamv2:0.4.7-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:08d5f291dc86123035d96ac88fa6b0d60c156044d4e5859ec4693cffad730dba` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.7) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.6 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its three sections *After v0.4.6*: migration
0108, applied at the start, one new setting, off by default, and room for a few more database
connections.

### Fixed: background jobs no longer wait for each other's database connections (2026-12-26)

- **The server could stop answering** until it was restarted (finding GB, medium, availability
  only). Four background jobs at once, on a machine of four cores or fewer, could each hold one
  database connection for its lock and wait for another.
- **The locks have connections of their own now**, opened when needed and closed when idle, so a
  replica may show a few more connections in PostgreSQL.
- **Not upgrading yet?** Add `pool_max_conns=20` to `PAM_DATABASE_URL`.

### Fixed: a deleted OAuth login ends at its authorization server, whoever deletes it (2026-12-26)

- **Three ways of deleting one left its refresh token valid** (finding GA, low): revoking a
  `credential_old` finding in the agents' access review, and the server's own
  `DELETE /api/credentials/{id}` and `DELETE /api/targets/{id}`. Each now revokes it first, as the
  agent broker's own deletes did.
- **The trail says what came of it**: the server's `credential.delete` row of such a login adds
  `kind:oauth_login revoked_at_server:true|false|none`, and `target.delete`, in both halves, counts
  `logins_revoked:` and, new, `logins_not_revoked:`.
- **Logins deleted before stay as they are**: [UPGRADING.md](deploy/UPGRADING.md) says how to find
  them.

### Phase 37: a deleted credential that can come back (2026-12-26)

From Tier 18 of the comparison (Password Safe 26.4). If PAMv2 rotated a password, nobody else ever
knew it, and deleting its credential locked everybody out of the machine.

- **Off unless set.** With `PAM_DELETED_KEEP_DAYS` (1 to 365), a target, credential or shared
  account an administrator deletes is kept, sealed, until a date fixed when it was deleted. At 0,
  the default, a deletion is final, as before.
- **Out of reach meanwhile.** What is deleted leaves its table for one of its own, so no session,
  reveal, checkout, rotation, application or agent's tool can find it. `-rotate-kek` re-wraps it.
- **It comes back without its access.** `POST /api/deleted/{id}/restore` brings back the secret
  under the ids it had, with its versions, dependents and double lock. Its grants stay gone and the
  answer lists them; a restored target requires a grant.
- **Shown as unchecked** until a rotation or a reconciliation says the restored secret works.
- **Removing one early takes two administrators**, never the bootstrap or emergency key as the
  second. Past its date it is removed on record, envelopes included.
- **Never kept**: a create that was rolled back, and an OAuth login, which ends at its
  authorization server.
- **Console**: menu 54, *Work with Deleted Items*. The agent broker's own deletes are kept too. No
  agent deletes, restores or reads the list.
- **Trail**: `deleted.restoring`, `.restored`, `.restore_failed`, `.removal_requested`,
  `.removal_refused`, `.removal_approved`, `.removal_failed`, `.removed` and `.expired`; the rows of
  a kept deletion add `deleted:<id> keep_until:<date>`. Migration 0108.
- **Proven in CI on a real OpenSSH host** whose password only PAMv2 knew, across a KEK rotation
  (`deleted-credential.sh`).

## [0.4.6] - 2026-12-25

PAMv2's twelfth release: a target no longer opens by itself, and the SSH gateway takes no SHA-1.
**Upgrade unless you set `PAM_REQUIRE_TARGET_GRANT=true`**: with it off, the default, from v0.1.0
to v0.4.5, a target whose last grant expired, or went with a deleted credential, safe or label
rule, or was revoked in a certification campaign, opened to everyone who may connect. **Then check
your targets**: one that opened before stays open, and [UPGRADING.md](deploy/UPGRADING.md) has the
query that lists the candidates (findings FY and FZ of
[docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md), where none is open). A pre-release, because PAMv2
is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.6`, `pam-server` with the agent broker in it | `sha256:6c65eea54e51b897c00988e3250aa465960ac7d35c47bd04e1cd0a00ccfb928a` |
| `ghcr.io/morandeirachema/pamv2:0.4.6-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:cf29ff36cf1fcb218411bd7f3d1de87d498daa120823e69efc852251032237bf` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.6) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.5 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its two sections *After v0.4.5*: migration
0107, applied at the start, no new setting, targets to check, and every replica replaced. An SSH
client that offers only SHA-1 is refused.

### Security: a target stays closed when its last grant goes by itself (2026-12-25)

- **A target could open to everyone who may connect** (finding FZ, high, v0.1.0 to v0.4.5). With
  `PAM_REQUIRE_TARGET_GRANT` off, which is the default, a target with no grants is open, and PAMv2
  removed the last grant by itself: when it expired, and when the credential it was scoped to was
  deleted. Deleting a safe or an allow label rule, and a certification revoke, did the same. The
  target now stays closed, and the trail says why (`target.require_grant_set`).
- **A target can require a grant** whatever the deployment's setting: `require_grant` when it is
  created, `PUT /api/targets/{id}/require-grant` afterwards, *Require grant* on the console's
  target screens, and a column in the inventory's CSV. Clearing it is how an administrator opens a
  target PAMv2 kept closed. An edit of the target cannot clear it.
- **What an administrator does to the target itself is as before**: deleting its last grant by
  hand opens it, unless it requires one.
- **Check your targets after upgrading.** One that opened before stays open until you close it:
  [UPGRADING.md](deploy/UPGRADING.md) has the query that lists the candidates. Migration 0107.

### Fixed: the SSH gateway takes no SHA-1 (2026-12-25)

- **An SSH client that offers only SHA-1 is refused** (finding FY): the key exchange
  `diffie-hellman-group14-sha1`, the MACs `hmac-sha1` and `hmac-sha1-96`, and an `ssh-rsa`
  signature from an RSA host key. The documentation already said so, and the standard build took
  them from a client with nothing better. The FIPS build never did.
- **Targets are reached as before.** PAMv2 still speaks SHA-1 to an SSH target that has nothing
  newer, as the last choice.

### Changed: dependencies, and CI's schema downloads (2026-12-25)

- **Dependencies.** The AWS SDK for Go 1.51.1, `coder/websocket` 1.8.17, `golang.org/x/crypto`
  0.62.0, rebuilt base images for the same Go 1.27.5, and `softprops/action-gh-release` 3.1.0,
  which checks each uploaded file before a release goes live. With the new `x/crypto`, the
  standard build asks an SSH target that has no post-quantum key exchange for P-384 before X25519.
  The hybrid still comes first, and the FIPS build is unchanged.
- **CI asks again for a schema it could not download.** The `manifests` job failed twice on
  2026-12-25 with no manifest wrong. A manifest that is wrong still fails at once.

## [0.4.5] - 2026-12-25

PAMv2's eleventh release: a password changed on the host is put right in place, and three fixes
to what a rotation, a remediation and a restore ask of whoever starts one. **Upgrade if you use
shared accounts**: from v0.3.0 to v0.4.4, whoever held `manage_credentials` and reached one target
holding a shared account could have its password reset at a home they may not reach, or an older
version of it put back for every target that holds it. Neither showed them the password (findings
FU to FX of [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md), where none is open). A pre-release,
because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.5`, `pam-server` with the agent broker in it | `sha256:46732bc5770c97f274c84f32a78076a0fca1ee59c6b016ecc69ac72e068fd5a4` |
| `ghcr.io/morandeirachema/pamv2:0.4.5-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:cd4b06a4edc4deb16aa4beacf6cfd1e0e4564621928a1427d3b40a2d9c4878e7` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.5) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.4 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its section *After v0.4.4*: migration 0106,
applied at the start, no new setting, and more grants to ask of whoever remediates or restores a
shared account.

### Added: the vault is told the password a host has now (2026-12-24)

- **A password changed on the host, and not through PAMv2, is put right in place** (finding FU).
  No reset could do it, because every reset signs in with the old password. Give PAMv2 the one
  the host has, `POST /api/credentials/{id}/secret` or option 13 on *Work with Vaulted
  Credentials*: it is tried on the host and only then vaulted, on the same credential, so its
  grants, dependents, versions and group stay. With `rotate` it is replaced at once by one only
  PAMv2 knows.
- **A secret the host refuses is never vaulted.** One that could not be checked is only when asked
  (`accept_unverified`), and is recorded as untested.
- **A credential group** stopped by one member's stale password is put right through that member,
  and **a shared account with no home** can be told its new password, neither of which had a way.
- Whoever subscribed to the account's rotations is told, with the cause `set-by-hand`.
- Migration 0106. No new setting, and no route or tool for an agent.

### Fixed: what a rotation asks of whoever starts it (2026-12-24)

- **A remediation asks for a shared account's home** (finding FW). `reconcile?remediate=true` resets
  a shared account at its home, and asked only for the target named: who reached one target holding
  the account could have its password replaced at a home they may not reach.
- **Restoring a shared account's version asks at every target holding it** (finding FX), because
  every one of them injects what is restored.
- **One approval per target** (finding FV). Rotating a credential group through a member, or a
  shared account through its home, asked one target for two approvals: where they are single-use, it
  spent them and was refused.
- **A rotation that is refused spends no approval** when a grant or a vendor contract is what
  refused it: all of those are checked first.

## [0.4.4] - 2026-12-24

PAMv2's tenth release: two fixes, found by looking here for the defects a competitor's release
fixed. **Upgrade if a SIEM receives syslog over `tcp` or `tls`, or if you reconcile with
`?remediate=true`**: up to v0.4.3 a batch of audit rows could be lost when the collector closed the
connection, and one timed-out check could reset a password that was right (findings FS and FT of
[docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md), where FU is open: a password changed behind the
vault is put right by hand). A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.4`, `pam-server` with the agent broker in it | `sha256:c9fa5afa6eea012bc7f714a68bd79feed8d9e81331a64859bc078173c0f04511` |
| `ghcr.io/morandeirachema/pamv2:0.4.4-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:e12c1179b8b11149b8c242c00707aca4d2659c9400544357b70afc6b39e74e05` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.4) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.3 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its section *After v0.4.3*: no migration and
no new setting, a new reconcile status to expect, and a SIEM to compare with the trail.

### Fixed: two defects a competitor's release notes led to (2026-12-24)

Tier 18 of the comparison put the defects Password Safe 26.4 fixed to this code. Two were here.

- **A syslog collector that restarts misses nothing for it** (finding FS). The first batch after a
  collector closed the connection was counted as delivered and never arrived, over TCP and TLS.
  PAMv2 now sees the close and connects again before it sends. A batch on its way when the
  connection ends can still be lost: syslog has no acknowledgement.
- **A host that does not answer is not a wrong password** (finding FT). A reconcile reports it as
  `unverified`, a status of its own, and `?remediate=true` resets nothing for it; one timed-out
  check used to reset a password that was right. `GET /api/reconcile`, the scheduled pass and the
  console count it apart, a credential group says its member did not answer, and a version restored
  meanwhile is `untested`.
- **A host that accepts an SSH connection and says nothing** ends the check at its time limit. It
  used to hold the check, and the scheduled pass, for ever.
- **Documented: what puts a wrong password right** (finding FU, open). `?remediate=true` was said to
  heal a password changed behind the vault. It cannot, because a reset signs in with the password
  the host refused; the admin guide says what to do instead.

## [0.4.3] - 2026-12-24

PAMv2's ninth release: Phase 36, an agent's lineage read in one place, and three security fixes
in what `pam-server` runs for an agent. **Upgrade if agents use `ssh_exec` or `winrm_exec`**:
from v0.1.1 to v0.4.2 a command could run as another account than the one named and approved, a
password a host printed could reach the agent, and the Windows checks the manual promises were
not made (findings FP, FQ and FR of [docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md), where none is
open). It also brings single sign-on back to the server's console, blank after an OIDC or SAML
sign-in since v0.3.0. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.3`, `pam-server` with the agent broker in it | `sha256:fb0d270ae11bc105cfb4189ad7f74f555dfc2eacab8f970c583b5600938dee12` |
| `ghcr.io/morandeirachema/pamv2:0.4.3-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:8d02bf76d2c882ed2bf4b29c3ab1fac4f44976840a155e1e0876568b3b61248b` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.3) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.2 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its three sections *After v0.4.2*: no
migration and no new setting, a password to rotate if an agent may have been shown it, and some
calls of agents that are now refused.

### Phase 36: an agent's lineage, read in one place (2026-12-23)

- **One request says what an agent is**: how it signs in, who answers for it and who did before,
  the people it acted for and the delegations between, each target it may reach and why, the
  credentials it is admitted to there, what it did, its risk and the findings that name it.
  `GET /api/agents/{id}/lineage`, option 10 on the agent broker console's *Work with Agents* and
  *Display Agent Activity*, and `pam___lineage` for an assistant.
- **What it was given and did not use** is named as a candidate for removal, only when the
  record settles it, and never removed.
- **A person's side**: the agents they answer for and those that acted for them,
  `GET /api/users/{id}/agents` and option 10 on the server console's *Work with Users*.
- Computed on each read and never stored; no secret is in it; each read is on the trail as
  `agent.lineage_read`. For whoever may read the trail; no agent reads one.
- **Proven on real software** in CI: an agent signed in with a token a Kubernetes cluster issued,
  on a real OpenSSH host.

### Changed

- **The activity map's privilege class** counts every way the server admits an agent to a target
  (a grant to its role, a safe, a label rule), not only the grants that name it. An agent
  admitted another way may show a higher class than before.
- **A credential a shared account attaches** says when that account was rotated, so an access
  review no longer calls it old by the day it was attached.

### Fixed

- **A single sign-on reaches the server's console again.** From v0.3.0 to v0.4.2 the page stopped
  at its first lines when OIDC or SAML sent a person back to it: it stayed blank, with the
  session's token left in the address. Signing in with a password, a key or a certificate, and
  the agent broker's console, were not affected.

### Fixed: an agent's command runs as the account it names (2026-12-23)

- **`ssh_exec` and `winrm_exec` honour `username`** (finding FP). From v0.1.1 to v0.4.2 both ran
  as the target's first account the agent's grants cover, whatever the call named, so a policy
  rule on `args.username`, or a person approving the call, could agree to one account and the
  command ran as another. A name that is not there, or that the agent's grants do not cover, is
  now refused.
- **Changed: a call that names no account is refused where the agent may use several**, as the
  manual says. [deploy/UPGRADING.md](deploy/UPGRADING.md) says how to find the agents this
  touches.
- Both results now say the account they ran as (`username`), as the manual shows them.

### Fixed: what the server's agent tools left out (2026-12-24)

- **A password a host prints never reaches the agent** (finding FQ). From v0.1.1 to v0.4.2, a
  host that printed the vaulted password handed it back through `ssh_exec` and `winrm_exec`,
  unless it was printed in a shape the redactor knows (`password=…`). The vault now notes every
  secret a call opens, and the broker removes it from the answer by exact value.
- **An agent's Windows command is read as Windows reads it** (finding FR): the deny list matches
  whatever the capitals, and a command written to run as something else (`sh^utdown`,
  `powershell -enc`) is refused, deny list or none, as the manual says.
- **An agent's refused command is an alert** (`command.blocked`), for both tools.
- What people run is held to the deny list as before.

## [0.4.2] - 2026-12-18

PAMv2's eighth release: Phases 30 to 35, the last planned, so every phase of the roadmap has
shipped. Web sessions to self-hosted consoles, Kubernetes exec sessions for people, evidence on
write-once storage (S3 Object Lock), just-in-time directory groups, MySQL accounts made per
session (and MariaDB), and a standing SSH key removed on a finding, with a second
administrator's approval; and three dependency updates (curl 8.24.0 in the compose file,
`softprops/action-gh-release` 3.0.6, the Go dependency group). No finding of
[docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is open. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.2`, `pam-server` with the agent broker in it | `sha256:10720c4ac7ad77e98d39754a83b4eea011a825a8009facc72a521c271fab5db3` |
| `ghcr.io/morandeirachema/pamv2:0.4.2-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:074b460f0ca749925e4e5d535593482ade5a919ac1c6dcc309e4eada92a2d28b` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.2) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.1 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, one section for each of Phases 30 to 35:
migrations 0102 to 0105 run at the first start, and every new control is off unless set.

### Phase 35: a standing key removed on a finding (2026-12-18)

- **A standing SSH key a scan found, removed** with `PAM_SSH_KEY_REMOVAL=true`: one
  administrator asks, a second approves, and PAMv2 removes exactly that key's lines from the
  file the scan read, through the target's vaulted login; the lines are on record first, and the
  scan runs again to show the key gone.
- **Nothing else changes**: a file swapped, linked or edited since the read is left alone, and
  a key PAMv2 manages is rotated, not removed.
- Console menu 52. No agent removes a key.
- **Proven on a real OpenSSH target** in CI's `real-software` job.

### Phase 34: MySQL accounts made per session (2026-12-18)

- **An account per session** on a `mysql` target with a `db_zsp` credential: made by the
  target's provisioner with an administrator's template role, on record before it is made,
  dropped at the end, and swept when nobody alive holds it.
- **A template that can administer the server is refused**, and a session never runs as the
  administrative login.
- **The same for an agent's `db_query`** with `ephemeral_role`, one account per call.
- **MariaDB** runs the gateway, the rotation and `db_query` as MySQL does.
- **Proven on MySQL 8.4 and MariaDB 11.4** in CI's `mysql` job.

### Phase 33: just-in-time directory groups (2026-12-18)

- **A request for a directory group**, named in `PAM_DIRECTORY_GROUPS_FILE`, in place of a
  target: approved as any access request, by the group's rule, four eyes always.
- **The person's own directory account is in the group for the window and not a second
  after**: taken out at its end, on a cancel, and when their access is cut; every change on
  record before the directory is changed.
- **What the directory holds is read back**: a member PAMv2 did not put there is a finding
  and an alert.
- The request form and console menu 53. No agent asks for a group.
- **Proven on a Samba Active Directory domain controller** in CI's `real-software` job.

### Phase 32: evidence on write-once storage (2026-12-18)

- **An S3 bucket with Object Lock** for the trail's checkpoints, the archive retention writes
  before it cuts, and session recordings, with `PAM_EVIDENCE_S3_BUCKET`: each object written once
  and locked in compliance mode for `PAM_EVIDENCE_S3_RETAIN_DAYS`, so nobody, the bucket's
  administrators included, removes it before then.
- **The start refuses a bucket that does not lock.** Off unless the bucket is named; the
  directories go on being written as before.
- **Read back from the bucket** by the trail's check, `-verify-checkpoints` and `-verify-export`
  (`s3://` addresses). Retention removes a local recording only once the bucket holds it.
- No agent reaches the bucket, and nothing in PAMv2 can remove from it.
- **Proven on a real MinIO** with Object Lock in CI's `real-software` job, which refuses the
  delete itself.

### Phase 31: Kubernetes exec sessions for people (2026-12-17)

- **A shell, or one command, in a pod** through the SSH gateway and the portal's terminal, with
  `PAM_K8S_EXEC_SESSIONS=true`: `ssh -l '<namespace>/<pod>[/<container>]@<cluster>' pam-host`.
- **A token made for the session alone**: bound to a Secret PAMv2 makes for it and deletes at
  the end, so the cluster refuses it from then on; on record when made, never shown. A standing
  token never opens a session.
- **The same admission as any session**, plus the namespaces a grant names; the command and
  restriction rules read the exec as a `kubectl exec` line; recorded, watched and ended as an
  SSH session is.
- No agent opens `pods/exec`.
- **Proven on a kind cluster** in CI's `real-software` job, against the cluster's own audit log.

### Phase 30: web sessions to self-hosted consoles (2026-12-17)

- **A `web` target**, a self-hosted web admin console, opened from the portal through PAMv2's
  web session listener (`PAM_WEB_ADDR`, https only, `PAM_WEB_PUBLIC_URL`): PAMv2 makes the
  console's login with the vaulted secret (a form with its CSRF token, basic, or a header) and
  the person never sees it.
- **The browser holds only PAMv2's cookie**; the console's stay in the session.
- **Every request recorded**, and each that changes something or opens a page in the trail
  before it is passed on; the command and restriction rules read it as `METHOD /path`.
- The same admission, live list, supervisor's kill, idle clock and chained recording as every
  session. WebSockets are not passed on; SaaS consoles are not covered. Agents have no web
  session.
- **Proven on Gitea** over https with a real Chrome in CI's `real-software` job.

### Planned: Phases 30 to 35 (2026-12-17)

`ROADMAP.md` plans six phases, each to be proven in CI on free software a runner starts: web
sessions to self-hosted consoles (Gitea or Grafana, through a real Chrome), Kubernetes exec
sessions for people (kind), evidence on write-once storage (MinIO with Object Lock),
just-in-time directory groups (a Samba AD domain controller), MySQL accounts made per session
(MySQL 8.4 and MariaDB), and a standing key removed on a finding (OpenSSH). Kerberos sign-in and
Oracle sessions stay deferred, each with its reason.

## [0.4.1] - 2026-12-17

PAMv2's seventh release: the fixes of the four findings the review of Phases 23 to 29 left open
(FK, FL, FM, FO), and a session id with one spelling. No finding of
[docs/SECURITY-GAPS.md](docs/SECURITY-GAPS.md) is open. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.1`, `pam-server` with the agent broker in it | `sha256:8bebbd435ad5ce0f012d58031da3cebb92e767840ebd3f1cf5b6a1b9c8c1e245` |
| `ghcr.io/morandeirachema/pamv2:0.4.1-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:f300a5ac20893fabaf78785721dc6cb0015990eaf6069c110cd82f9964759f89` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.1) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.4.0 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, under "The four open findings, fixed": a rotation
notice address with a query string must be made again without it. No migration.

### Fixed: the four findings the review left open (2026-12-17)

- **FK**: the key scan resolves a key file reached through a link and reads nothing in `/proc`,
  `/sys` or `/dev`, which could hold it (`/proc/kmsg`) and, as root, empty the kernel's log.
- **FL**: replicas starting together against one PKCS#11 token make one key between them, under
  the store's leader lock; a session the token drops is opened again, held to the same key.
- **FM**: a SCIM key for groups also leaves a person whom a live sign-in makes an administrator,
  and each change is held to the role it was judged by (`store.WithGroupsRoleGuard`).
- **FO**: a rotation notice address may hold no query string, where a token would stand in the
  trail.

No finding of `docs/SECURITY-GAPS.md` is open.

### Fixed: a session id has one spelling (2026-12-17)

- The agent broker's MCP session ids are decoded strictly: the unused low bits of the last
  character were ignored, so another spelling decoded to the same id, and what is keyed by the
  string (the client provenance a `DELETE` forgets) could be missed by it. Found by the release
  rehearsal of v0.4.1, through a test that failed about once in a few hundred runs.

## [0.4.0] - 2026-12-17

PAMv2's sixth release: Phases 23 to 29, and the thirty fixes of their review, each with a test
that fails without it. Every planned phase has shipped. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.4.0`, `pam-server` with the agent broker in it | `sha256:224911e65d119a59e5ebd9f843bfb44cfd3211fdd8b592f94e6ba1bfcd6589c3` |
| `ghcr.io/morandeirachema/pamv2:0.4.0-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:d1b4fb837f0ebcaa920e20a3ee09500b9df8a66656478a9d01769b14d5197813` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.4.0) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.3.1 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, phase by phase from Phase 23 and then under "The
review of 2026-12-16": migrations 0099, 0100 and 0101 apply at the first start, and nothing new
is on until it is set.

### Fixed: the review of Phases 23 to 29 (2026-12-16)

Four reviewers read the code of Phases 23 to 29 before a release; thirty findings are fixed,
each held by a test that fails without its fix (`docs/SECURITY-GAPS.md`, EG to FJ), and four
low ones stay open (FK, FL, FM, FO). The ones that matter most:

- **Checkpoints** could be forged by a lineage rooted in another key, replayed under a later
  file name, hidden behind a retention anchor nobody checked, and hung by a FIFO. Each is closed.
- **An agent's MySQL `read_only` ran DDL**, which commits the read-only transaction before it
  runs; the gateway passed on commands it did not read, `COM_REFRESH` among them; a failed MySQL
  rotation put the old password into the trail. Each is closed.
- **The key scan** could be fooled by a line of the file it read, never reported a foreign
  certificate authority or a DSA key, and counted a vaulted key as managed on any account.
- **`-rotate-kek`** left the rotation subscriptions' secrets under the old key.
- **A delegate** could make a sign-in-only group permanent on their own row; **SCIM PATCH**
  answered 204 to removals it did not read.

### Phase 29: MySQL sessions (2026-12-16)

- **A MySQL gateway** (`PAM_MYSQL_ADDR`, off by default): sign in as `<account>@<target>` with
  the PAM key, TLS only; the same admission, recording and live monitoring as every session;
  PAMv2 signs in to the target over TLS with the vaulted password.
- **Every statement on record before it runs**, prepared statements with their text and each
  execution with it; the command rules and step-up apply to each. `COM_CHANGE_USER`,
  replication, cloning and killing by id are refused; LOCAL INFILE is never offered.
- **Rotation and verification** of a MySQL account, without an administrator account.
- **For agents**: `db_query` on a `mysql` target, read only inside the server's read-only
  transaction, one statement, the server's files refused. Eight kinds of target.
- **FIPS**: `mysql_native_password` (SHA-1) is refused by name.
- **Proven on MySQL 8.4** with the real `mysql` client in CI's new `mysql` job, in both builds.
  CI has ten jobs.

### Phase 28: standing SSH keys, found (2026-12-16)

- **A scan of a target's `authorized_keys`**, every account's, through its vaulted login with one
  fixed read-only command: `POST /api/targets/{id}/scan-ssh-keys`, `GET /api/standing-ssh-keys`,
  console menu 52, and `PAM_SSH_KEY_SCAN_INTERVAL_HOURS` for a scheduled pass (off by default).
- **Each key** with its fingerprint, type and size, options, comment and account, and whether
  PAMv2 manages it: a key it vaults on that target, or a line trusting its own authority.
- **Five findings**: an unmanaged key on root, one key on several targets, a weak key, a key
  restricted by nothing, and a scan that could not read everything. In the hygiene report and in
  the administration MCP's `pam___findings`.
- **It removes nothing**, and says which files it could not read. No agent scans.
- **Proven on real OpenSSH** in CI's `real-software` job.

### Phase 27: an SSH CA key that never leaves its HSM (2026-12-16)

- **`PAM_SSH_CA_PROVIDER`**: `local` (the default: `PAM_SSH_CA_KEY`, as before), `pkcs11` (an
  ECDSA P-256 key made inside a PKCS#11 token, sensitive and not extractable, that signs
  there; the pkcs11 build) or `vault-transit` (Vault's Transit engine signs; the process holds a
  token and no key).
- **Every signature moves with it**: a session's certificate at the gateway, an operator's
  certificate, and the revocation list.
- **Pinned**: a Transit key's version is read at start and every signature is checked against
  it, so rotating the key in Vault does not change what the targets trust.
- **Refused at start**: a key in the token that could leave it, an RSA Transit key, and
  `PAM_SSH_CA_KEY` beside another provider.
- **Proven on the real thing**: a SoftHSM token in CI's `pkcs11` job and a Vault dev server in
  `real-software`, each signing certificates a real OpenSSH server accepts; in the FIPS build too.
- Moving an existing authority is a rotation; the admin guide and the upgrade guide give the steps.

### Phase 26: a rotation tells who depends on it (2026-12-16)

- **A signed notice when a credential rotates**, to each address an administrator
  subscribed, by target or by label selector: which credential, on which target, which
  account, when and what started it. Never the secret. `POST`/`GET`/`DELETE
  /api/rotation-subscriptions`, `GET /api/rotation-notices`, console menu 51.
- **Every rotation, whatever started it**: the schedule, a check-in, an administrator, the
  end of a session, a reconciliation, a credential group (each member), a shared account
  (each target that holds it) and the agent broker's rotations. The notice is written in the
  same transaction as the rotation, so none is lost to a restart.
- **What an address must pass**: a host the operator named (`PAM_ROTATION_NOTICE_HOSTS`),
  https, a certificate that verifies (`PAM_ROTATION_NOTICE_CA` for a private authority), no
  redirect. With no host named the feature is off.
- **Delivery**: one replica sends; a receiver that is down is tried again after one minute,
  doubling to an hour, for a day, and never delays the rotation.
  `rotation.notice_delivered` and `rotation.notice_gave_up` (with an alert) are in the trail.
- Signed as an alert is: `X-PAMvMCP-Signature: sha256=<hex HMAC-SHA256(secret, body)>`, with a
  secret made for the subscription and shown once.
- An agent cannot subscribe and is told nothing.

### Phase 25: checkpoints that leave the building (2026-12-16)

- **The trail's signed head, exported on a schedule**: with `PAM_AUDIT_CHECKPOINT_DIR`, one
  replica at a time writes `checkpoint-<UTC>-<row>.json` every
  `PAM_AUDIT_CHECKPOINT_INTERVAL_MIN` (60): the signed head, the signer's key and lineage, and
  the link to the checkpoint before. Each is first a row of the trail (`audit.checkpoint`), so
  a SIEM stream carries every head too. An idle trail writes nothing.
- **The checkpoints are read back.** At start, before each export, and at
  `GET /api/audit/verify`, the trail is asked whether it still holds the row the newest
  checkpoint names. A deleted tail, which the hash chain alone does not show, is
  `audit.checkpoint_unreached` (a detection finding), an alert,
  `pam_audit_checkpoint_unreached_total`, and `409` from the verification.
- **The server still starts** when the trail does not reach its checkpoint: a restore from a
  backup looks the same, and is not an outage.
- **Checked offline**: `pam-server -verify-checkpoints FILE|DIR -trust KEY`, with the files
  and a trusted key and no server. A checkpoint is also an archived head for
  `-verify-export -head`.
- **Retention still cuts**: a checkpoint from before a retention anchor reads `cut`.
- A deployment that sets no directory writes nothing, reads nothing and answers as before.

### Phase 24: proof on real software, second round (2026-12-16)

- **The SQL Server gateway, between a real driver and a real SQL Server**: CI's `mssql` job
  now runs `TestMSSQLGatewayLive`. `go-mssqldb` signs in at the gateway with a PAM key; the
  gateway logs in to SQL Server 2022 with the vaulted password; batches, parameterised calls,
  a transaction and a result of many packets cross it; each statement is in the trail; a
  refused statement never arrives.
- **Fixed: no real client could sign in at the SQL Server gateway.** It answered a client's
  PRELOGIN in a PRELOGIN packet (`0x12`). A server answers in a tabular-result packet
  (`0x04`), and a real driver refuses anything else, before it sends its login. Only the test
  client written beside the gateway had ever connected. `TestARealDriverAtTheGateway` holds it.
- **The browser extension in a real browser**: `extension-chromium.sh` loads `extension/` into
  the runner's Chrome, configures it through its settings page, and checks that a script's
  click fills nothing, that an unmapped site and an http page of a mapped one show no button,
  that a frame is offered none, and that a person's click fills.
- **External Secrets Operator on a real cluster**: `external-secrets.sh` installs the operator
  on a kind cluster and applies `deploy/k8s/eso` as written: the ExternalSecret syncs, a
  rotation arrives after the refresh interval, a refusal leaves the Secret alone.
- **Fixed: the `deploy/k8s/eso` manifests never synced as documented.** The application key's
  Secret needs the label `external-secrets.io/type: webhook`, now a command of the README; and
  the manifest no longer holds a placeholder Secret, which an apply wrote over the real key.
- **Corrected: what revoking a grant does to the Kubernetes Secret.** The operator keeps it by
  default and reports the ExternalSecret as failed; it removes it only with
  `deletionPolicy: Delete`. The README said it was always removed, and the roadmap said it
  always stayed.

### Phase 23: groups from the provider (2026-12-15)

- **`/scim/v2/Groups`**: an identity provider creates, reads, replaces, patches and deletes
  groups and their members, in the requests Entra ID and Okta document, and
  `GET /scim/v2/ResourceTypes` tells a key what it provisions. A membership the provider
  pushes is a group on the person's row, in the one spelling of Phase 16, so a grant, a safe
  membership or a rule to that group, and a policy rule's `approvers:`, hold for them at their
  next request, with no new sign-in.
- **A SCIM key manages groups only when it was made for that** (`"manage_groups": true` on
  `POST /v1/scim-keys`, an administrator's to mint; migration 0099). Every key from before
  manages the roster as it did and is answered `403` at the group routes. A key for groups
  still cannot touch a privileged person, a group never holds an agent, and a group named as a
  role or a profile is refused: a group gives no role.
- **An administrator changes a row's groups**: `PUT /api/users/{id}/groups` and `9=Groups` on
  the users screen of both consoles (`PUT /agents/api/users/{id}/groups` for the people the
  agents' console provisions). Until now they were written once, at creation. Each change is
  `user.groups_changed`, with what was added, what was removed and what is left.
- **Leaving a group ends what it gave at the next request, at every door.** The group leaves
  the row, what the person's last sign-in asserted and their open sign-ins. A session already
  open through a target they no longer reach is ended (`session.killed … reason:groups-changed`).
- **Two updates at once both hold**: a row's groups change while the row is held
  (`store.UpdateUserGroups`), in both stores.
- **Changed: the agents' console refuses a role's name as a group** when it creates a person
  (`admin`, `approver`, `auditor`, `user`, `agent`). It accepted one before; a policy rule's
  `approvers:` reads roles and groups in one list.
- The requests are the ones the two providers document. A provider's real tenant is still an
  open item in `ROADMAP.md`.

### Fixed

- **Zero standing privilege for PostgreSQL read the sign-in's answer as the statement's**
  (2026-12-16). To make a session's role, the proxy signs in as the provisioner and sends
  `CREATE ROLE`; it took the first `ReadyForQuery` it read as that statement's end, and that
  one is the sign-in's own, which a server sends before it has read anything. So:
  - the session could log in as its role before the database had made it, and be refused
    (`password authentication failed`). This is the flaky
    `TestDBProxyZSPProvisionsAndTearsDownRole`, open since PAMv1, which failed in CI on
    2026-12-14 and again on 2026-12-15, when the diagnostics added after the first said what
    the fake had seen: a login for a role it had never been asked to create;
  - a `CREATE ROLE` the database refused was recorded as `db.zsp_provisioned`, and the session
    then failed as an upstream error instead of `db.zsp_provision_failed` with the reason;
  - **a `DROP ROLE` the database refused was recorded as `db.zsp_teardown`**, so the trail
    said a role was gone that stayed until its `VALID UNTIL` (30 minutes at most).

  The proxy now waits for the sign-in to finish, sends the statement, and reads its result,
  within the dial timeout. `TestDBZSPWaitsForTheRoleToExist` and
  `TestDBZSPReadsWhatTheDatabaseAnswered` each failed before the change.

### Tier 16 of the comparison, and Phases 23 to 29 planned

- **Tier 16** in `docs/SERVER.md` (2026-12-15, the watch's issue #97): BeyondTrust's Privileged
  Remote Access 25.3.6 and Password Safe 26.3.2, both maintenance releases with no new
  feature. Their fixes were put to this code as questions. One row came of it: a provider
  cannot push groups, because SCIM here manages people alone.
- **Corrected: who sets a person's groups.** The admin guide said an administrator or SCIM
  sets the groups on a person's row. They are written once, when the agents' console creates
  the person, and nothing changes them after. The guide now says so, and the roadmap's account
  of Phase 16 no longer says SCIM can set them.
- **Planned: Phases 23 to 29** in `ROADMAP.md`. Groups from the provider (SCIM groups, and an
  administrator's change); three proofs on real software that CI can now run (the server's SQL
  Server gateway, the browser extension, External Secrets Operator); and five deferred
  capabilities that need no outside account: checkpoints exported on a schedule, a notice when
  a secret rotates, an SSH CA key in an HSM, SSH keys found on targets, MySQL sessions. A
  fourth rule joins every door, people and agents, and off unless set: a phase that speaks to
  software PAMv2 did not write is done when CI runs it against that software.

### Changed

- **Dependencies.** `aws-sdk-go-v2/config` v1.33.30, `aws-sdk-go-v2/service/kms` v1.64.1 and
  `masterzen/winrm` at its commit of 2026-12-03, each a patch.
- **A test that says why it failed.** `TestDBProxyZSPProvisionsAndTearsDownRole` failed once in
  CI's FIPS step on 2026-12-14 (the fake database refused the password of the role it had just
  created) and passed on the rerun and in 400 runs after it. Its fake now prints, when the test
  fails, every login it refused with what it was sent and what it held. (It failed again the
  next day and the print named the cause: see *Fixed*, above.)

## [0.3.1] - 2026-12-14

PAMv2's fifth release: the twelve fixes of a review of what v0.3.0 shipped, Phases 17 to 22,
each with a test that fails without it. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.3.1`, `pam-server` with the agent broker in it | `sha256:2d5eea68436f1a012cd3704a7a30528c7f305ec17f6754c70094599a2be6fae0` |
| `ghcr.io/morandeirachema/pamv2:0.3.1-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:59c4df7b46ff99436930c2cbd33d3bdddb3bb7c8e606d12078e1466982135cd3` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.3.1) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.3.0 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, under "v0.3.1": a deployment that forwards a
client certificate in a header must name its proxies in `PAM_CLIENT_CERT_PROXIES`, and
migrations 0097 and 0098 apply at the first start.

### Fixes after v0.3.0: the review of Phases 17 to 22 (2026-12-14)

A review of what v0.3.0 shipped found these; each is fixed with a test that fails without it.

- **The agents' door completes a TLS handshake again.** Phase 19's per-connection TLS
  configuration had no certificate, so with `PAM_TLS_CERT` set every handshake on `/mcp` failed.
  It is now a clone of the door's, the certificate and HTTP/2 included; the second listener,
  `PAM_MCP_ADDR`, has the same TLS and cipher profile.
- **`-rotate-kek` re-wraps a shared account's kept versions.** A shared account rotated with
  `PAM_SECRET_VERSIONS` set keeps its old envelope under the account's AAD; the walk opened it
  under the credential's and aborted. Each version is opened under the AAD it was sealed with.
- **A forwarded certificate is believed only from the proxy.** `PAM_CLIENT_CERT_HEADER` was read
  whenever `PAM_TRUSTED_PROXY_HOPS` was above 0, so anyone holding a copy of a person's public
  certificate, or of an agent's X.509-SVID, could present it in the header. It is now read only
  from a TCP peer in **`PAM_CLIENT_CERT_PROXIES`** (addresses and CIDR prefixes), which the
  header requires.
- **Each client CA is held to its own CRL.** `PAM_CLIENT_CRL_FILE` was one CRL, any client CA's,
  and a serial was looked up in it whoever issued the certificate: with two CAs, the other's
  revocations went unenforced. The file now holds one CRL per issuing CA, a certificate is looked
  up in its own issuer's, and one whose issuer has no CRL there is refused.
- **What a sign-in by certificate makes ends with the certificate.** An extension, terminal,
  viewer or watch token, or a session-MFA ticket, made from such a sign-in was not bound to the
  certificate, and an extension token kept revealing secrets after a revocation. Each is now
  held to it as the sign-in is, and the sign-in makes no personal token (409). The in-portal
  terminal's own token still opens at the SSH proxy's loopback door.
- **Attaching a shared account asks for its reach.** Attaching checked only that the caller could
  write to the new target, so `manage_credentials` and a grant on a target of one's own carried a
  production account onto it, opened there under one's own grants. The caller must now reach the
  account at every target holding it and at its home; naming a home asks the same.
- **A token carries its owner's directory groups.** A personal token, a row's own token and a
  registered SSH key carried only the groups on the person's row, so a rule naming a group a
  directory or a provider asserts at sign-in did not hold for them: a deny could be escaped by
  making a token. Each full sign-in now records the groups it asserted on the row
  (`users.signin_groups`, **migration 0097**), which those carry; directory reconciliation
  replaces them with what the directory reports.
- **The escrow export is recorded before it opens anything.** It opened every secret and recorded
  the export only after, so an unwritable trail left openings with no intent on record.
  `escrow.export_started` is now written first, and an export that cannot write it opens nothing.
- **The escrow export leaves DoubleLocked credentials out.** It carried their plaintext, which
  their holder's second password guards from any one administrator.
- **`PAM_ESCROW_EXCLUDE` matches in any capitals.** A target named `Prod-HSM` was not kept back by
  `prod-hsm`; names are now matched without regard to case, and one that matches no target (a
  misspelling, a rename) is logged and named on the intent row.
- **A tunnel whose capture fails stops when recording is required.** Only the capture's ceiling
  ended a `tcp` tunnel; any other write error (a full disk, a sealing failure) was ignored and the
  bytes carried with nothing captured, even with `PAM_REQUIRE_RECORDING`. Such a failure is now
  `session.record_failed proto:tcp`, once, and ends the session when recording is required.
- **The history search lists refused gateway connections.** The index of sessions counted the
  database proxies' and the viewer's refusals but not the SSH gateway's (`session.denied`), so
  `GET /api/history?outcome=refused` never showed a refused `ssh`, `tcp`, `winrm` or `telnet`
  target. They are counted now, with the target's protocol, which those rows carry; **migration
  0098** rebuilds the index from the trail at the next start.

## [0.3.0] - 2026-12-13

PAMv2's fourth release: Phases 16 to 22, the seven rows of the comparison that had no phase.
Groups as grant subjects, the record searched and kept, one account for many targets,
certificates at the door, an escrow export, tunnels to what speaks no protocol PAMv2 knows, and a
FIPS build with one cipher profile for both builds. The first release that publishes the FIPS
build, as an image of its own and as binaries. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.3.0`, `pam-server` with the agent broker in it | `sha256:a290adfd8406fc33ccecf40a1ceb2b4db9c725e5612a50ea4f5f17ed90c75439` |
| `ghcr.io/morandeirachema/pamv2:0.3.0-fips`, the same, its FIPS build ([docs/FIPS.md](docs/FIPS.md)) | `sha256:2385637ddb5c66e6e2a51c21353a26fa7bef2ad2ae4729959f18e1f756f2bd44` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.3.0) carries the
`pam-server`, `pam-server-fips` and `pam-agent` binaries, the images' SBOMs, `SHA256SUMS`, and
the commands that verify the images' signatures. A deployment of v0.2.0 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, in its sections for Phases 16 to 22. It
holds everything below, back to v0.2.0.

### Phase 22: a FIPS build (2026-12-13)

- **A second build of the same source**: `GOFIPS140=v1.0.0` builds `pam-server` with the Go
  toolchain's FIPS 140-3 module (the Go Cryptographic Module v1.0.0, CMVP certificate #5247),
  which that build runs in its enforcing mode by itself (`cmd/pam-server/fips_enforced.go`).
  `pam-server -version` says which build it is; the release publishes the image as
  `<version>-fips` and the binary as `pam-server-fips`, signed and attested as the others are.
  A build with a validated module, not a validated product.
- **An inventory first** (`docs/FIPS.md`): every algorithm, where it is used, approved or not,
  and what the FIPS build does. Every AES-GCM envelope is sealed through `internal/aesgcm`, the
  random-nonce form the module allows, in the same bytes as before, so a database moves
  between the builds (`TestATokenMovesBetweenBuilds`, and the FIPS image takes over a database
  the standard image wrote in CI).
- **What the module does not approve is refused, by name**: TOTP (HMAC-SHA-1; a security key is
  that build's second factor), RADIUS and PostgreSQL MD5 password authentication (MD5), WinRM
  NTLM (MD4, MD5), an operator HMAC secret under 112 bits, legacy SAML key transport. SSH is
  narrowed to the approved algorithms in RFC 9212's CNSA order; the WebSocket handshake's SHA-1
  runs outside enforcement, as framing.
- **One cipher profile for both builds**, after NSA's guidance on obsolete TLS and the CNSA
  profiles (RFC 9151, RFC 9212): TLS 1.2 or later everywhere; on PAMv2's listeners, ECDHE with
  AEAD only in TLS 1.2 (no RSA key transport, no CBC) and the hybrid post-quantum groups,
  ML-KEM-1024 with P-384 among them.
- **CI runs the whole suite again under the FIPS build's enforcing mode**; a test that needs a
  refused algorithm skips itself by name (`internal/fips/fipstest`). The `real-software` job
  runs the FIPS image: it signs a person in, opens a session through the proxy with a real
  OpenSSH client, and verifies its trail.
- An empty or short Slack signing secret verifies nothing, in both builds.

### Phase 21: tunnels to what speaks no protocol PAMv2 knows (2026-12-13)

- **A `tcp` target**: a host and the port its own protocol listens on, with no credential,
  reached through the SSH gateway by a forwarded port (`ssh -N -L`) after the same sign-in and
  the same admission as a session (grant, approval, time window, reason, per-session MFA).
  Nothing is injected; a shell and any other host or port are refused.
- **Supervised like a session**: listed while it is open, killed by the same route, ended by
  its grant's expiry and the idle timeout; it cannot be observed, and it is refused while live
  supervision is required.
- **Recorded as what it is**: its start, its end and its two byte counts; with
  `PAM_TCP_CAPTURE`, its bytes as a `.pcap` (synthesized IPv4/TCP, so an analyser follows each
  connection), sealed and chained like a recording, with `PAM_TCP_CAPTURE_MAX_MB` as a ceiling
  that ends the session.
- **Not for agents**: no tool opens a raw tunnel, and the agents' inventory never holds a
  `tcp` target. A `tcp` target holds no credential or shared account.

### Phase 20: secrets that survive the PAM (2026-12-13)

- **An escrow export**: with `PAM_ESCROW_RECIPIENT_FILE` (an RSA public key of 3072 bits or
  more), every current secret is sealed to it and written to `PAM_ESCROW_DIR` every
  `PAM_ESCROW_INTERVAL_HOURS` (24 by default), one replica at a time, never over a file and
  never mailed. Every credential is in it, the agents' included, and each shared account once,
  each named by its target, host and account. PAMv2 can write an export and cannot read one.
- **Opened offline** by `pam-server -open-escrow FILE -key KEY`, which needs nothing else: no
  environment, no database, no KEK.
- **Recorded before it is written**: `escrow.export` (the recipient's fingerprint, how many,
  what was left out, the file's digest) and an alert; an export the trail could not record is
  not written; a failure is `escrow.export_failed` and an alert.
- **What never leaves is said**: a credential with no stored secret, a login nobody
  completed, and every credential of a target in `PAM_ESCROW_EXCLUDE` are listed as left out;
  key custody is never in it. A deployment that names no recipient writes nothing.

### Phase 19: certificates at the door (2026-12-13)

- **A person's certificate signs them in** on the server's own TLS listener:
  `PAM_CLIENT_CA_FILE` names the client CAs, and the listener then asks each client for a
  certificate (never requires one; with no CA named it asks nobody).
  `POST /api/login/certificate` signs in the person it names (`PAM_CLIENT_CERT_NAME`: cn, email
  or dns, in the one spelling), who must have a row, through the same second half as every
  source: lock, deactivation, IP allowlist, device binding, and the second factor unless
  `PAM_CLIENT_CERT_MFA` says the certificate is one.
- **Held at every request**: the session lasts no longer than the certificate and is bound to
  its SHA-256 (migration 0096). Each request presents it again, checked against the CA, its
  expiry and `PAM_CLIENT_CRL_FILE` as the file stands, so a revocation refuses the next
  request. The agent broker's console holds it the same way. The SSH and database proxies,
  which cannot see a certificate, refuse such a session's token.
- **Behind a proxy that terminates TLS**, `PAM_CLIENT_CERT_HEADER` is read only with
  `PAM_TRUSTED_PROXY_HOPS` above 0, and the certificate in it is verified either way.
- **An agent's X.509-SVID** at the agents' door: an issuer declared
  `spiffe: {trust_domain: …, x509: true}` takes it as the TLS client certificate, verifies it by
  the bundle's X.509 authorities, and binds it as a JWT-SVID with that SPIFFE ID is bound.
  Every row says `proof:mtls`, policy reads `caller.proof: mtls`, a parked call keeps it (the
  agent broker's migration 0058), and the door asks for a certificate only while some issuer is
  declared `x509`.

### Phase 18: one account, many targets (2026-12-13)

- **A shared account**: `/api/shared-accounts` and menu 50 vault an account once (a domain
  account, say) and attach it to many targets. Each attachment is a credential on its target, so
  every door (the gateway, the database proxy, checkout, reveal, the application API, the
  agents' door) opens it just in time there under that target's grants alone: holding the
  account at one target opens it at no other.
- **Sealed under its own AAD**: `store.SharedAccountAAD`, and `store.SecretAAD(cred)` is the one
  function every door opens a credential under; a credential sealed before opens as it did
  (migration 0095, `shared_accounts` and `credentials.shared_account_id`).
- **Rotated once, where it lives**: a rotation through any attachment, by any path, runs at the
  account's home (`home_target_id`) and changes what every attached target injects; the agent
  broker's own rotation refuses an attachment. `-rotate-kek` re-wraps each account once.
- **A credential group of one account becomes one**: `POST /api/credential-groups/{id}/share`
  answers a plan and changes nothing; with `confirm` and members whose secrets agree, it seals
  the account, adopts each member's row (same id, grants, consumers and versions) and deletes the
  group (`shared_account.share`).
- An attachment takes no DoubleLock and joins no credential group (`409`).
- The store contract's trail-cut check of Phase 17 now runs: it had been placed where it never
  ran.

### Phase 17: the record, searched and kept (2026-12-13)

- **One search of what happened**: `GET /api/history` and menu 49 find people's sessions and
  agents' runs in one index, by who, target, protocol, window, outcome and recording, newest
  first, in pages. An auditor searches everyone's; anyone else only their own; every search is
  a row of the trail (`history.search`).
- **Indexed, not scanned**: the index (`session_index`, migration 0093) is kept as the trail is
  written, in the same transaction, and built from the trail already there at the first start.
- **The audit list filters and pages**: `actor`, `action` (a prefix ends in `*`), `since`,
  `until`, `before_id`.
- **Retention the chain allows**: with an archive directory, the chained trail's aged rows are
  sealed as a signed evidence pack beside the head they end at, the cut is recorded
  (`audit.trail_cut`), and they go; `GET /api/audit/verify` verifies from the anchor
  (`audit_anchor`, migration 0094), which is believed only when a verified row names it, and
  `pam-server -verify-export PACK -head HEAD` checks an archive offline. Without an archive
  directory nothing is deleted.

### Phase 16: groups as grant subjects (2026-12-13)

- **A grant, a safe membership, a label rule (allow or deny) and a restriction rule name a
  group** (`subject_type: group`). A person's groups are their row's and those their sign-in
  asserted (LDAP and AD `memberOf`, the groups claim of Entra ID, OIDC and SAML), kept with the
  session (`sessions.groups`, migration 0092) and read at every use, at every door.
- **One spelling per group**, as Phase 9 gave people: lower-case, no surrounding spaces, for
  grants, rows, sign-ins and a policy rule's `approvers:` alike.
- **Leaving a group** ends its reach at the next sign-in; `POST /api/identity/reconcile` revokes
  a directory sign-in that still asserts a group the person has left.
- **Every question about reach answers for groups**: the connect gates, `GET /api/access/reach`,
  the privilege ranking (a target traced to the group that gives it), the review and campaigns.
- **A group never matches an agent.** A deployment with no group grant decides as before.

## [0.2.0] - 2026-12-13

PAMv2's third release: Phases 8 to 15, from one of each to the runs on real software as CI. One
package for each job, one name per person, the merge reviewed, keys that say what they are,
sign-in depth, one view of risk, what the audits left open closed, and every run a runner can do
made a CI job. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.2.0`, `pam-server` with the agent broker in it | `sha256:6aa00da9dce4cbb04c8ce727938ddc6938e21bf9d805daf79625eb00c8905cac` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.2.0) carries the
`pam-server` and `pam-agent` binaries, the image's SBOM, `SHA256SUMS`, and the command that
verifies the image's signature. A deployment of v0.1.1 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, from "Phase 8: one of each" on. It holds
everything below, back to v0.1.1.

### Phase 15: the runs on real software become CI (2026-12-13)

- **A CI job, `real-software`**, runs on every push what the Mac mini ran by hand: the upgrade
  from the last release's image (v0.1.1, populated, through `-one-name` and a KEK rotation), a
  v0.1.0 agent broker database made the one and moved beside a server's, a real OpenSSH client at
  the proxy, and per-call tokens on a real kind cluster with its audit log; and the `mssql` job
  runs `PAM_MSSQL_TLS=verify` against a SQL Server with a certificate of its own. Each is a
  script in `.github/scripts/real-software/` that starts what it needs in Docker and removes it,
  and runs the same on a Mac. CI has nine jobs.
- **The agent broker's chain from before a move verifies there.** `pam-server -carry-chain-key`,
  in the agent broker's environment before its database moves beside a server's, seals its chain
  key a second time as `audit_hmac_key_before`; the move copies it, and the agent broker verifies
  the chain it kept until the join under it. `deploy/UPGRADING.md` (Phase 7, step 4) has the step.
- **`docs/MAC-MINI.md` holds only what no runner has**: SQL Server on Windows for `strict`, a SCIM
  provider's tenant, a FIDO2 key and an Entra ID tenant. A release carrying Phases 8 to 15 is the
  maintainer's to tag.

### Phase 14: what the audits left open (2026-12-13)

The five open findings of the self-audit, each closed with a test that fails without its fix;
`docs/SECURITY-GAPS.md` lists no open finding. What an operator sees is in
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-14-what-the-audits-left-open).

- **DM: the bootstrap key means one thing.** The server reads `PAM_API_KEY_MODE` too, one
  setting for both halves. Under `bootstrap`, the default, the key stops at every door of
  `pam-server` once a person with the admin role exists, as it already did at the agent broker's;
  `always` keeps it at all of them. The start logs which. **An existing deployment that uses
  `PAM_API_KEY` with an administrator present loses it at the server's doors**: create a person to
  act with, or set `PAM_API_KEY_MODE=always`.
- **DN: one command rotates the KEK.** `pam-server -rotate-kek` runs the agent broker's walk in the
  same run and reports the rotation finished only when no token of either half is under the old
  KEK. `-rewrap` stays, for the tokens sealed before Phase 2.
- **EB: the privilege ranking reads the estate once**, however many people and agents there are
  (`auth.ReachEstate`).
- **EE: a time-boxed token boxes what it makes.** A personal token made with a row's expiring
  token is capped by it, and a key for the SSH proxy registered with one carries its expiry
  (`ssh_login_keys.expires_at`, migration 0091), which the proxy enforces (`proxy.auth_failed …
  reason:key-expired`). A person signed in through a directory or single sign-on is not held to
  it; keys registered before have no expiry.
- **EF: the gate checks the Go the image is built with.** `toolchain go1.27.5`,
  `golang.org/x/net` v0.64.0 (and `golang.org/x/crypto` v0.60.0 with it), both build images on
  Go 1.27.5 pinned by tag and digest, and a test that holds them to the toolchain line.

### Phase 15 on the Mac mini (2026-12-12)

Every CI job was run on the Mac mini against `main`, all green, and then what
`docs/MAC-MINI.md` lists was run on real software: a populated v0.1.1 upgraded to `main`, a real
OpenSSH client at the proxy, SQL Server with a certificate of its own, a real Kubernetes cluster,
and two databases v0.1.0's `pam-broker` wrote. The record is
`docs/TEST-RUN-2026-12-12-MACOS.md`. Three defects were found, each fixed with a test that fails
without the fix; what an operator sees is in `deploy/UPGRADING.md`.

- **Fixed: a second factor enrolled under capitals stopped opening after the upgrade.** A TOTP
  secret is sealed under its owner's name, and migration 0083 renamed the row without it: every
  code was refused (`decryption failed`), and `pam-server -rotate-kek` stopped at the first such
  row. 0083 now keeps the spelling it was sealed under (`mfa_enrollments.sealed_as`, migration
  0090 for a database that ran the earlier 0083), the server opens the secret with it, and the
  next enrolment or KEK rotation seals it under the one name.
- **Fixed: `pam-server` could not keep a `k8s_token_request` credential.** The one inventory's
  list of the agent broker's credential kinds lacked it, so per-call Kubernetes tokens worked in
  the agent broker's tests and in no deployment. The list is now the agent broker's own
  (`store.CredKinds`), and the store contract creates one of every kind over the server's
  inventory too.
- **Fixed: a database v0.1.0's `pam-broker` wrote did not start after `-merge-people`**, with
  `wrong master key?`: its keys are `v1:` tokens. The start now names `pam-server -rewrap`, and
  the upgrade guide has the step.
- **The upgrade guide's procedure for an agent broker database beside a server is rewritten**:
  the `pam-broker` it said to build refuses a database with people, and the dump left out the
  agent broker's migration history. Open: the agent broker's chain keys share their names with
  the server's, so its chain from before the move no longer verifies there (409 on `before`).
- **Proven on real software**: the v0.1.1 upgrade (with `-one-name`), OpenSSH key sign-in with
  `ssh-rsa` refused, `PAM_MSSQL_TLS=verify` against SQL Server's own certificate, and per-call
  tokens on a real cluster, named in its audit log. Not proven: `strict` (SQL Server on Linux
  closes TDS 8.0 connections, a known issue of the server), and SCIM from a real provider.
- **A test fixed**: the PostgreSQL contract suite could not run twice on one database.

### The audit of 2026-12-12, and Phases 14 to 22 planned

The whole repository was read again before the next phases were planned: every gate, the
sign-in code of Phases 11 and 12 with the fixes of 2026-12-10 on it, and every living document
against the code. The record is `docs/SECURITY-GAPS.md` (EC and ED fixed, EE and EF open), and
what an operator sees is in `deploy/UPGRADING.md`.

- **Fixed: a rotation left what the old token made.** Rotating a person's token
  (`POST /api/users/{id}/token`) now removes their personal tokens and their keys for the SSH
  proxy, and revoking their sign-ins removes the keys too (`ssh_keys_removed`); each is on
  record with its reason.
- **Fixed: a key offered to the SSH proxy was not counted.** Every key a client offers counts
  against `PAM_PROXY_AUTH_RATE_LIMIT`, registered or not, as every password does.
- **Open: what a person makes with a time-boxed token outlives it** (EE), and **the image is
  built with a Go that the vulnerability gate does not check** (EF: Go 1.27.4, six advisories
  fixed in 1.27.5). Both are Phase 14.
- **Documents brought back to the code**: the wiki's architecture, configuration, deployment
  and operations pages described two programs; the audit trail was still called opt-in in
  three documents; the agent broker's listeners, the tables, migrations and CI jobs counted.
- **Planned: Phases 14 to 22** in `ROADMAP.md`. What the audits left open; a run on a real
  deployment; then the seven rows of the comparison with commercial PAM that had no phase:
  groups as grant subjects, a search of what happened, one account for many targets,
  certificates at the door, secrets that survive the PAM, raw TCP tunnels, a FIPS build.

### The audit of Phases 8 to 13 (2026-12-10)

The six phases below were audited the day they merged, before any release. Thirteen defects,
each fixed with a test that fails without the fix; the record is `docs/SECURITY-GAPS.md`
(DO to EA, and EB left open), and what an operator sees is in `deploy/UPGRADING.md`.

- **Fixed: an existing deployment with the agent broker could not start.** Migration 0083
  updated `agent_keys`, which the agent broker's migration 0055 had dropped.
- **Fixed: a way around the second factor.** A session that had only given a password, where a
  factor is required, could mint a personal token or register an SSH key. No unfinished or
  single-purpose session makes a credential.
- **Fixed: SCIM could not update or deactivate a person spelled in capitals** at the provider.
- **Fixed: a busy agent read as a critical risk**, and could be suspended at its first refusal.
  An agent's score leaves volume out, reads its own rows only, and two people refused on one
  call are two findings.
- **Sign-in depth reaches a directory's people**: a rescue code by name
  (`POST /api/mfa-rescues`) and a remembered browser without a local row (migration 0089); a
  rescue reads the lock before it spends the code; `PAM_LOGIN_IDLE_MIN` holds at `/agents/`;
  revoking sign-ins ends personal tokens and remembered browsers, and expired rows are swept.
- **A person's stop of a target for agents holds at every tool**, not at `ssh_exec` and
  `winrm_exec` alone (DK, completed).
- **Policy reads a person's name in one spelling** (`not_agents`, `caller.on_behalf_of`).
- **`pam-server -one-name -keep`** deletes what a dropped account held with it, where the kept
  person used to inherit it.
- **One name per person** reaches a manager, an invitee, a campaign's subject scope, a
  checkout's holder and a reach query.
- **The privilege ranking** lists a directory's people who are signed in and what the agent
  role gives every agent, and counts a secret only where the reach confers `retrieve`.
- **A key at the SSH proxy** is throttled as a password is, signs with no SHA-1, and an
  administrator sees and removes anyone's (`GET /api/ssh-keys`, `DELETE /api/ssh-keys/{id}`).
- **Deployment files**: `.env.example` and the example ConfigMap list the eight settings of
  Phases 8, 11 and 12; the administrator guide's reference lists the six it lacked.

### Phase 13: one view of risk (2026-12-10)

- **One engine scores people and agents.** The server's analytics takes the agent broker's
  signals (`agent_limits`, `result_redacted`, `first_use`, `tool_failed`; `http.blocked` and
  `k8s.blocked` as `command_blocked`), and the agent broker's scorer is gone. The agent broker's
  `PAM_RISK_SUSPEND_AT` is on the engine's scale now (a denial is 25); see
  [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-13-one-view-of-risk).
- **Fixed:** a brokered call's outcome is written to the agent broker's chain and its trail, both in
  the one trail, and the engine counted every agent's denials, failures and executed calls twice
  since Phase 6. It counts a call once.
- **Findings filtered** by actor, signal, theme, ATT&CK technique or tactic, NIST control and review
  standing (`GET /api/analytics/risk`, `GET /api/analytics/signals`).
- **Who holds the most privilege**, people and agents ranked together and traced to their grants:
  `GET /api/access/ranking`, menu 48.
- **The administration MCP reads both**, read-only: `pam___findings`, `pam___privilege_ranking`.

### Phase 12: sign-in depth (2026-12-10)

Each is off, or as before, unless a deployment sets it.

- **A portal login's lifetime and idle timeout**: `PAM_LOGIN_TTL_HOURS` (default 12) and
  `PAM_LOGIN_IDLE_MIN`.
- **A window in which a second factor is not asked again**: `PAM_MFA_REMEMBER_MIN`, per browser
  and person; never for break-glass, an approval or a per-session ticket.
- **A rescue for a lost second factor**: an administrator issues a single-use code (menu 46), with
  a second administrator's approval under `PAM_MFA_RESCUE_FOUR_EYES`; recorded and alerted.
- **SSH public-key and FIDO2 (`sk-`) login to the proxy**: `PAM_PROXY_PUBLICKEY_LOGIN`, with keys
  a person registers (menu 47, `/api/me/ssh-keys`); the token keeps working.

### Phase 11: keys that say what they are (2026-12-10)

- **Agent keys a scanner recognises.** A new agent key begins `pama_`, beside people's `pamt_`
  and delegations' `pamd_`; [deploy/secret-scanning/gitleaks.toml](deploy/secret-scanning/gitleaks.toml)
  has a rule for each. Keys issued before still work; a rotation gives them the prefix.
- **A ceiling on an agent key's life**, `PAM_AGENT_KEY_MAX_DAYS`: a key beyond it, or for ever,
  is refused, and a rotation brings an older key within it.
- **Tokens a person makes for themselves**: `/api/me/tokens` and the consoles' menus 44 (the
  server's) and 17 (the agent broker's); each acts as its owner with exactly their rights, always
  expires (`PAM_PERSONAL_TOKEN_MAX_DAYS`, default 90) and cannot make another. An administrator
  lists and revokes everyone's (`/api/tokens`, menu 45).

### Phase 10: the merge reviewed (2026-12-10)

A dated review of the seams the merge made, in
[the server's self-audit](docs/SECURITY-GAPS.md#the-merge-reviewed-2026-12-10-pamv2s-phase-10).

- **Fixed: a stop holds at the server's door.** A person's stop of a target for agents, placed
  while a call was on its way to the server's door, now holds there too (DK).
- **Fixed: the allow-list binds `db_query`.** In `pam-server` the server's
  `PAM_COMMAND_ALLOW_FILE` binds the agent broker's `db_query` as it binds the server's database
  proxies (DL).
- **Open: the bootstrap key's mode** differs between the server's doors and the agent broker's
  (DM), and **a KEK rotation takes two commands** (DN, failing closed); each says what closing
  it takes.

### Phase 9: one name per person (2026-12-10)

One person is one name, whichever door they sign in through, and the server's self-audit has no
open finding. A deployment changes as
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-9-one-name-per-person) says.

- **Every sign-in source names a person in one spelling**, lower case without surrounding
  spaces: OIDC, SAML and an Entra token's own name now do, as the directory and RADIUS did.
- **Everything kept per person is stored and found in it**: users, second factors, sessions,
  grants and safe memberships naming a user, rules, collection members, an agent's owner. A
  grant written for `Alice` admits the directory user `alice`, and a factor enrolled through
  one door is asked for through the other.
- **Migration 0083 renames what was stored before**, and refuses to start while two rows would
  become one; `pam-server -one-name` lists them and `-keep <spelling>` chooses. History keeps
  the names it was written with.
- **CX is closed** ([self-audit](docs/SECURITY-GAPS.md)).

### Phase 8: one of each (2026-12-10)

No two packages do one job. Of each pair the two trees shared, the stronger was kept and the
weaker deleted; the four that stay, the agent broker's `api`, `store`, `config` and `web`, are
its half of one program, and a test fails on a fifth shared name. A deployment changes as
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-8-one-of-each) says.

- **One webhook for both halves' alerts.** The server's alerts are delivered by the agent
  broker's webhook: one worker and a bounded queue, never a goroutine per alert, and signed
  with `PAM_ALERT_WEBHOOK_SECRET` (`X-PAMvMCP-Signature`), a setting both halves now read.
- **One Kubernetes client.** The server's brokered get, logs, apply and delete run on the agent
  broker's client: it never follows a redirect (neither client ever used a proxy from the
  environment).
- **One command guard.** The agent broker's deny list is read whole, with no line-length limit,
  and Windows evasions and case-folded matching are the root package's.
- **One rule for a client's address.** Behind `PAM_TRUSTED_PROXY_HOPS`, an `X-Forwarded-For`
  chain shorter than the trusted hops now reads the TCP peer in the server too, as it did in
  the agent broker, for rate limits and IP allowlists.
- **One resolver.** The agent broker's shim over the server's resolver is gone; its doors set
  options of the server's (`internal/auth/gate.go`), which the server's own sets none of.
- `evidence`, `logging` and `ratelimit` are one package each; the credential and key-material
  AAD formats and the audit page are defined once.

## [0.1.1] - 2026-12-07

PAMv2's second release, and the first of the one program: Phases 2 to 7, from one vault to one
binary. `pam-server` runs the agent broker in its process when its policy file is set, and its
image, `ghcr.io/morandeirachema/pamv2`, is the only one; `pam-broker` and its image were last
published with v0.1.0. A pre-release, because PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.1.1`, `pam-server` with the agent broker in it | `sha256:dbed3b77dc200f17c102a2da33d653a6a668ec2d0f076e1e3c293f71a2fd3d2f` |

The same code was first tagged v0.1.2 by mistake, and published. That release and its tag are
deleted, and an image tagged `0.1.2` stays in the registry. It is not a release: pin `0.1.1`, or
the digest above.

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.1) carries the
`pam-server` and `pam-agent` binaries, the image's SBOM, `SHA256SUMS`, and the command that
verifies the image's signature. A deployment of v0.1.0 moves as
[deploy/UPGRADING.md](deploy/UPGRADING.md) says, from "Phase 2: one vault" on. It holds
everything below, back to v0.1.0.

### Phase 7: one program (2026-12-07)

The two programs are one: `pam-server`, which runs the agent broker in its process when its
policy file is set. Both read one configuration, its console is the server's under `/agents/`,
`pam-broker` and its image are retired, and `agentbroker/` is gone: the agent broker's documents
are in `docs/`, its examples in `deploy/agent-broker/`. The steps below record how. A deployment
changes as [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-7-step-1-pam-server-takes-the-agent-brokers-flags)
and the notes after it say.

### Phase 7, step 5: `agentbroker/` is gone (2026-12-07)

**Changed**

- The agent broker's documents are in `docs/`: `AGENT-BROKER.md` (its README),
  `AGENT-BROKER-MANUAL.md`, `AGENT-BROKER-HOW-IT-WORKS.md`, `AGENT-BROKER-ARCHITECTURE-*.md`,
  `AGENT-BROKER-SECURITY-GAPS.md` and `MAC-MINI.md`. There is one agent threat model, with the
  server's agent door as a section of it, and one documentation hub.
- Its examples are in `deploy/agent-broker/` (the policy, the issuers, the detections), and the
  command deny list is `deploy/command-deny.example.txt`, one for both halves.
- `CLAUDE.md` holds the agent broker's map as its last section.

### Phase 7, step 4: one binary (2026-12-07)

**Removed**

- `pam-broker`, its image `ghcr.io/morandeirachema/pamv2-broker`, and its manifests
  (`agentbroker/deploy/docker`, `agentbroker/deploy/k8s`). The agent broker runs in `pam-server`,
  which starts it when its policy file is set (`PAM_POLICY_FILE`). v0.1.0 is the last release
  with them.
- The paths only `pam-broker` took: its own inventory, trail, chain, SIEM stream and
  administration listener.

**Changed**

- The agent broker refuses to start outside `pam-server`, and its error names `PAM_POLICY_FILE`.
- `pam-server` refuses to open a database whose default schema holds the agent broker's tables,
  as one written before Phase 3 does: four of them have the server's names.
  `pam-server -merge-people` moves them out first.
- The two RBAC examples are in the server's manifests:
  - `deploy/k8s/agent-broker-discovery-rbac.example.yaml` binds the service account
    `pam-server` in `pamv2`;
  - `deploy/k8s/agent-broker-target-rbac.example.yaml` names its namespace and service accounts
    `pamv2-agent-tools` and `pamv2-agent-minter`.
- CI has eight jobs. The agent broker's tests run in the module's `test` job, its Postgres
  suites in `pgstore`, and its image check in `docker`. `broker-mssql` is renamed `mssql`.
- A release publishes one image, and the `pam-server` and `pam-agent` binaries.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-7-step-4-one-binary).

### Phase 7, step 3: one console (2026-12-07)

**Changed**

- `pam-server` serves the agent broker's console and API on its own listener, under
  `/agents/`, behind the same access log and source allowlist.
- Main menu 43 opens it on the same origin, signed on as you, with no `PAM_AGENT_BROKER_URL`
  to set.
- The agent broker's own listener (`PAM_AGENT_BROKER_LISTEN_ADDR`) is the agents' door alone:
  `/mcp`.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-7-step-3-one-console).

### Phase 7, step 2: one configuration (2026-12-07)

**Changed**

- Both programs read 16 settings (`config.SharedSettings`), and each now means one thing. In
  `pam-server` the server's configuration reads them once and the agent broker takes their
  values from it.
- The server reads them trimmed of surrounding whitespace, as the agent broker did; its
  booleans and integers are trimmed too.
- The agent broker accepts the bootstrap keys the server accepts: a key under 16 characters on
  the in-memory store, or with `PAM_ALLOW_WEAK_API_KEY=true`.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-7-step-2-one-configuration).

### Phase 7, step 1: `pam-server` takes the agent broker's flags (2026-12-07)

**Added**

- `pam-server -checkpolicy FILE` validates an agent broker policy file.
- `pam-server -merge-people` (with `-same` and `-confirm`) is the consented merge of people.
- `pam-server -rewrap` converts the agent broker's `v1:` vault tokens.
- `pam-server -verify-export` was already there since Phase 6.

All three run the same code as `pam-broker`'s flags, which stay until `pam-broker` retires.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-7-step-1-pam-server-takes-the-agent-brokers-flags).

### Phase 6: one audit trail (2026-12-07)

Both programs keep one record. There is one chain library and one OCSF mapping. The server's
trail is chained always, and in `pam-server` the agent broker's rows are that trail's, under one
key and one signer. Every path that opens a secret or a session writes its record first. One
engine streams the trail to a SIEM, and in `pam-server` the stream is one. The export is one
signed pack. The steps below record how. A deployment changes as
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-3a-the-audit-trail-is-chained-always)
and the notes after it say.

### Phase 6, step 4c: one export (2026-12-07)

**Changed**

- `GET /api/audit/export?format=pack` answers the one trail's period as an evidence pack,
  signed by the trail's signer. It is the agent broker's format, scoped by `actor` and `action`
  as the export always was.
- A scoped pack is a selection: the verifier checks its rows' form, order, period and scope.
- `pam-server -verify-export` checks a pack offline, as `pam-broker -verify-export` does
  (`-trust`, `-head`, `-previous`, `-allow-unanchored`). Both run one check,
  `evidence.CheckFile`.
- The evidence package is the root's (`internal/evidence`). The agent broker's packs are
  unchanged and verify as before.
- The one trail names the head of the chain the server's own broker wrote until Phase 5. That
  chain stays readable and verifiable as a record.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-4c-one-export).

### Phase 6, step 4b: one SIEM stream in `pam-server` (2026-12-07)

**Changed**

- In `pam-server` one exporter streams the one trail to a SIEM.
- It is set by the server's settings (`PAM_AUDIT_FORWARD_*`) or by the agent broker's
  (`PAM_SIEM_URL` / `PAM_SIEM_SYSLOG`, when it runs there). Setting both refuses the start.
- Its cursor and lease are `siem.cursor` and `siem.lease`, taking over the server forwarder's
  cursor when it had one.
- The agent broker running in `pam-server` starts no exporter of its own, and its
  `GET /api/siem/status` answers for the one stream.
- `pam-broker` alone keeps its own stream until Phase 7.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-4b-one-siem-stream-in-pam-server).

### Phase 6, step 4a: one engine for the SIEM streams (2026-12-07)

**Changed**

- Both programs stream their trail to a SIEM with one engine: the agent broker's, moved into
  `internal/auditfwd`. It ships batches at least once, under a lease in the settings, with
  backoff, a lag alert, a status and its own trail rows.
- The server's RFC 5424, CEF and LEEF over UDP, TCP or TLS are now a syslog sink of that
  engine, beside the agent broker's OCSF over TLS and its HTTPS collector.
- The server's stream (`PAM_AUDIT_FORWARD_*`) keeps its cursor and starts at the head as
  before. It now keeps one connection open between batches, and records `siem.export_failed`
  and `siem.export_recovered`, alerting when it fails.
- The agent broker's stream (`PAM_SIEM_*`) is unchanged.
- The server's store gains `SwapSetting`, a compare-and-swap on a setting.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-4a-one-engine-for-the-siem-streams).

### Phase 6, step 3c: the intent before the action (2026-12-07)

**Changed**

These paths of the server now write their record first, and do not act if they cannot, as
the agent broker's calls do:

- An operator SSH certificate leaves only once `ssh.cert_issued` is written.
- Watching a live text session starts only once `session.monitor` is written, as the
  graphical watch already did.
- A request under the break-glass key is served only once `breakglass.access` is written;
  otherwise it is refused (503) after the alert.
- Through the SSH proxy, an `exec` is forwarded only once `ssh.exec` is written. Each WinRM
  command runs only once `credential.use` (`op:winrm`, `via:proxy`) is written, as the REST
  WinRM endpoint writes it; before, the command ran and only its output was withheld.
- In both database proxies, a statement is forwarded only once `db.query` is written;
  otherwise the operator is told and the session ends.
- `-rotate-kek` writes `vault.kek_rotation_started` before it opens any secret, and its rows
  are chained in the one trail. Until now they were written unchained. It also exits non-zero
  when its completion cannot be recorded.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-3c-the-intent-before-the-action).

### Phase 6, step 3b: the agent broker's rows in the one trail (2026-12-07)

**Changed**

- In `pam-server`, the agent broker's audit rows (the primary rows and the chain's) are rows of
  the server's one trail. They are chained by its chain under one key and one signer.
- The agent broker's own two tables stay as they were at the join, verifiable. One joining row
  (`audit.trail_joined`), written at its first start, names where they end, with its chain's
  head signed by the trail's signer.
- The server's audit ids are lifted above the agent broker's own first, so every reader walks
  one rising sequence: the SIEM stream, the evidence export, runs, rates, budgets and risk
  windows. A run that spans the join is counted whole.
- The agent broker's `GET /api/audit/verify` also answers `before`, the verification of the
  chain it kept until the join.
- An evidence pack across the join verifies offline: the joining row is the link from the last
  row before it.
- `pam-broker` alone keeps its own trail until Phase 7.

**Fixed**

- In memory, an approver's denial of a parked call counted as a denial but left the run with
  one call pending; it now settles the call, as on PostgreSQL.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-3b-the-agent-brokers-rows-in-the-one-trail).

### Phase 6, step 3b, first part: one signer for the trail (2026-12-07)

**Changed**

- The server's audit trail is signed by the signer the agent broker's lineage names (the
  `signer_lineage` setting and the seeds in key custody), so a rotation made in the agent
  broker's console moves both programs' signed heads. `GET /api/audit/head` answers the lineage
  beside the head, as the agent broker's does, and refuses (503) while it cannot read it.
- The lineage is one implementation, `auditchain.Signers`, in place of the agent broker's own.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-3b-one-signer-for-the-trail).

### Phase 6, step 3a: the audit trail is chained always (2026-12-07)

**Changed**

- Every row the server writes to its audit trail is chained with the chain library, whether or
  not `PAM_AUDIT_HMAC_KEY` is set. The keys are in shared custody (`audit_hmac_key`,
  `audit_sign_seed`, the agent broker's names), seeded by the settings when set and generated
  once when not.
- The first such row opens the trail and names the head of the keyed chain before it, which
  stays verifiable (migration `0081`).
- `GET /api/audit/verify` checks both chains; a `min_last_id` past the head answers 409.
- `GET /api/audit/head` answers the trail's signed head, with its public key, always.
- Audit retention archives and no longer prunes.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-3a-the-audit-trail-is-chained-always).

### Phase 6, step 2: one OCSF mapping (2026-12-07)

**Changed**

- One OCSF mapping classifies both programs' audit trails (`internal/ocsf`), with the union of
  their rules. `internal/agents/ocsf` is gone.
- What a SIEM sees changes, for both programs' streams and OCSF exports. Each program keeps its
  product and vendor names. The upgrade note lists every change.
- A call waiting on a person's approval is routine activity in both programs, not a finding.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-6-step-2-one-ocsf-mapping).

### Phase 6, step 1: one chain library (2026-12-07)

**Changed**

- `internal/auditchain` is the one chain library: the agent broker's (keyed-HMAC chain, signed
  heads, signer handover and lineage, signed evidence), with an event and a store interface of
  its own. `internal/agents/auditchain` is gone.
- The server's earlier copy is `internal/auditchain/legacy`: it verifies the chain the server's
  own broker wrote, which nothing writes any more, and signs the primary trail's checkpoint.
  Its writer is gone.
- Both chain formats are pinned by tests, with HMACs computed before the move. Nothing on disk
  changes.

### Phase 5: one agent broker (2026-12-07)

The agent broker's code is part of the shared core. `pam-server` runs it in its own process, and
its own smaller broker is gone. In `pam-server` the agent broker's targets, credentials and
grants are the server's, under the server's gates. The steps below record how. A deployment
that used the server's own broker, or that runs the agent broker in `pam-server`, changes as
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way) says.

### Phase 5, step 5c: one inventory (2026-12-07)

**Changed**

- In `pam-server` the agent broker's targets, credentials and grants are the server's rows. On
  PostgreSQL they move into the server's tables at its first start (`MoveInventory`): an id is
  kept where it is free, else renewed, and the credential is sealed again under its new ids. A
  name both inventories hold stops the move, naming it.
- In `pam-server` who reaches a target is the server's answer. `ssh_exec` and `winrm_exec` run
  through the server's tools. Every other tool opens only the credentials the server's gates
  admit, and `list_credentials` names only those the agent's grants cover.
- `pam-broker` alone keeps an inventory of its own until Phase 7, and refuses a database whose
  inventory moved.
- `pam-server -rotate-kek` passes over a credential with no secret yet (an OAuth login nobody
  completed).

**Added**

- Server migration `0080`: one OAuth login per target and person, the agent broker's rule, in
  the server's table.

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-5-step-5c-one-inventory).

### Phase 5, step 5b: the door admits, and grants name agents (2026-12-07)

**Added**

- `AgentDoor.Admit`: for an agent and a target of the server, the credentials the server's gates
  let it use there (grants and safes, protocol policy, an access request or a reason that a
  person's approval of the call stands in for, credential scopes, vendor contracts).
- Grants to an AI agent: subject type `agent`, with a reason and Kubernetes namespaces, in the
  server's grant API and console.

**Changed**

- A person's grant (`user`) no longer names an agent, and an agent's never a person: the agent
  broker's next start (`broker/0056`) makes each person's grant that named one of its agents the
  agent's, unless a person holds that name.
- A grant only an agent can hold (to an agent, or to the role `agent`) no longer closes a target
  to the people who reach it openly; an agent reaches only what a grant names.

### Phase 5, step 5a: the server's store learns the agent broker's inventory (2026-12-07)

**Added**

- The server's store reads and writes the agent broker's inventory columns (migration `0078`)
  on targets, credentials and grants, takes grants to an AI agent (subject type `agent`, with a
  reason and Kubernetes namespaces), and gains the nine methods only the agent broker had: a
  target found by name and stopped for agents, a credential id reserved before its secret is
  sealed, a secret swapped or an OAuth login completed only from the envelope its caller opened,
  a scope challenge, and an agent's grants touched and removed. Both stores are held to them by
  the store contract. Nothing reads them yet.

### Phase 5, step 4: the server's own broker gives way (2026-12-07)

**Removed**

- The server's own, smaller AI-agent broker: its policy engine, its MCP and REST doors (`/mcp`,
  `/v1/tool-calls`), approvals (`/v1/approvals`), agent keys and SPIFFE identities
  (`/v1/agents`), quarantine, budgets and token exchange (`/v1/token`), console menus 20, 26
  and 27, and the packages `internal/broker`, `internal/policy`, `internal/agentid` and
  `internal/mcp`. The agent broker serves AI agents, in `pam-server`'s process when
  `PAM_POLICY_FILE` is set.
- The tools only it had: `reveal_credential` (an agent never sees a secret),
  `rotate_credential` (rotation is an administrator's act) and `list_credentials` over the
  server's inventory.
- Every `PAM_BROKER_*` setting but the old chain's three keys: set, it refuses the start,
  naming itself.

**Changed**

- Its agent keys join the agent broker's on that program's first start (migration
  `broker/0055`), so an agent keeps its token. A key stopped there (quarantined, or with a
  budget of zero) moves disabled; a key the agent broker would not have made stops the move,
  naming it.
- In `pam-server` the agent broker's `list_targets` also names the server's targets granted to
  the agent, marked `inventory: server`.
- The chain the server's own broker wrote stays readable and verifiable (`GET /v1/audit`,
  `/verify`, `/head`, `/jwks`) until Phase 6.
- The risk catalog's remediations for an agent point at the agent broker's console (menu 43).

Upgrading: [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way).

### Phase 5, step 3: the agent broker reaches the server's targets through its door (2026-12-07)

**Added**

- In `pam-server`, the agent broker's `ssh_exec` and `winrm_exec` reach the server's targets:
  a target the agent broker does not hold, and the server does for that agent, is handed to the
  server's own agent tool (`AgentDoor`), with every gate the server applies to an agent (grants
  and safes, protocol policy, access requests, required reasons, credential-scoped grants,
  vendor contracts, the command guard, live supervision, recordings), inside the agent broker's
  policy, approvals and chain. A person's approval of the call stands in for an access request.
  Only a grant that names the agent or the agent role reaches a server target; a name both
  inventories hold is refused.

### Phase 5, step 2: `pam-server` serves the agent broker (2026-12-07)

**Added**

- `pam-server` runs the agent broker in its own process when the agent broker's policy file is
  set (`PAM_POLICY_FILE`, as in `pam-broker`), from the same environment, over the same
  database, vault and people, on a listener of its own: `PAM_AGENT_BROKER_LISTEN_ADDR`
  (default `:8081`), where its MCP front door, administrators' MCP, API and console answer.
  If it stops, the server stops with it. Setting the server's own broker too
  (`PAM_BROKER_POLICY_FILE`) refuses to start: one broker at a time until the server's gives
  way.

**Changed**

- The agent broker's wiring moved out of `pam-broker`'s `main` into `internal/agents/program`
  (`Run`, `RunRewrap`), which both programs call; `pam-broker` itself is its flags.



### Phase 5, step 1: the agent broker's code joins the shared core (2026-12-07)

**Changed**

- The agent broker's 37 packages moved from `agentbroker/internal/` to `internal/agents/`,
  unchanged but for their import paths, so that `pam-server` can import them (Go's `internal`
  rule forbade it). `agentbroker/` keeps the program (`agentbroker/cmd/pam-broker`), its
  deployment and its documents; commands for its packages now run from the repository root
  (`go test ./internal/agents/...`). CI keeps each tree's gates by path.



### Phase 4: one identity (2026-12-07)

One set of people, roles and ways to sign in for both programs; the steps below record how. An
existing deployment of the agent broker merges its people once, with consent:
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-4-step-3-one-table-of-people).

### Phase 4, step 5: the server's sign-ins are proofs here (2026-12-07)

**Changed**

- The agent broker reads the server's record of single sign-on subjects: when nobody is bound
  here to the subject a call was made for, the person who signed in to the server with it is the
  one behind the call, and four-eyes refuses them the decision. A person of a directory, who has
  no row to bind a subject to and can decide calls here since step 3, is covered by it. A
  binding made here still comes first.
- An issuer whose calls only a proven approver may decide (`signin: {approvers: proven}`) counts
  a sign-in to the server through that provider as the proof.



### Phase 4, step 4: sign in once (2026-12-07)

**Added**

- `PAM_AGENT_BROKER_URL`: the agent broker's console. With it, the portal's menu 43 opens that
  console in a tab of its own, signed on as you: your key travels in the address's fragment,
  which no server sees, and the agent broker's console wipes it from the address at once. It is
  offered only to a person signed in in full, never to a bootstrap or break-glass key, and set
  only as configuration (https, or http to this machine), never from the console.



### Phase 4, step 3: one table of people (2026-12-07)

An existing deployment of the agent broker must merge its people before it starts again:
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-4-step-3-one-table-of-people).

**Changed**

- **One table of people.** On PostgreSQL the agent broker's people live in the server's `users`
  table, which gains `groups`, the approver groups; the agent broker's own table is gone
  (its migration `0054`, the server's `0079`). Both programs resolve a key from it with the
  server's resolver: a person's token or a sign-in session the server issued, so a lock, a
  deactivation, a token's expiry or an IP allowlist placed on a person holds in both.
- **A rule's `approvers:` admits roles and groups, not a person's name**, in both programs:
  a name lives where whoever manages people can create it. A policy that names a person in
  `approvers:` should name a group they are in.
- In the agent broker, someone who manages people through a custom profile creates, rotates and
  deletes only people whose capabilities they hold, and gives only groups they are in; binding
  a person to a provider subject is an administrator's act.
- An agent acts only while the people it acts for can: an owner the server deletes, deactivates
  or locks takes the agent with them at its next call (its key is suspended, on record as
  `agent.disable reason:owner-not-accountable`).
- The agent broker's tokens for people expire after `PAM_USER_TOKEN_TTL_HOURS` when it is set,
  as the server's do; rotating a token or deleting a person ends their sign-in sessions.

**Added**

- `pam-broker -merge-people`: prints who gains what when the agent broker's people join the
  server's (each takes their role into the other program), and what stops the merge (a name
  both hold, unless `-same` says it is one person; a person of the server under a name the agent
  broker keeps for itself or under an agent's name); `-confirm <digest>` applies exactly that
  plan in one transaction, on record as `people.merged`. Until it has run, the agent broker
  refuses to start on a database whose own people have not moved.



### Phase 4, step 2: people resolved one way (2026-12-07)

**Changed**

- **The agent broker resolves people with the server's resolver.** Every human key that is not
  its own bootstrap key resolves through `internal/auth`'s `Resolver`, and the principal is the
  server's, which gains a person's approver `Groups` and a `Bootstrap` mark. In this step it
  still reads the agent broker's own people, in the three roles it provisions, so no one's
  rights change; the server's code now decides what a person's token or session means in both
  programs, including locks, deactivation, token expiry, custom profiles and tokens minted for
  one ceremony (refused here, as the break-glass key is: both are the server's to honour).
- The server's `Principal.Can` and `IsAdmin` answer false for a nil principal, as the agent
  broker's did.

**Added**

- Both of the agent broker's human doors (the REST API and the administrators' MCP) hold a
  person to the IP allowlist and, with `PAM_DEVICE_HEADER` (the server's setting), the device
  their row allows; a refusal is 403 and audited as `auth.denied`.



### Phase 4, step 1: one vocabulary (2026-12-07)

**Changed**

- **One vocabulary of roles and capabilities.** The agent broker's `Role` and `Capability` are
  the server's (`internal/auth`); its own role matrix and capability names are deleted. No
  right moves in either program: every role the agent broker uses holds the capabilities it
  checks exactly as before (`TestOneVocabularyChangesNoRight`), under the same names.
- The server's vocabulary gains `manage_agents`, the agent broker's, held by `admin`: an admin's
  `/api/me` lists nine capabilities in either program. The server's own broker keeps its agent
  keys under `manage_users` until Phase 5 replaces it.



### Phase 3: one database, one migration history (2026-12-07)

Both programs run against one PostgreSQL database with one migration history; the steps below
record how. What an existing deployment does is in
[deploy/UPGRADING.md](deploy/UPGRADING.md#phase-3-last-step-one-migration-history).

**Changed**

- **One migration history.** The server's runner (`MigrateTracks`) applies both programs'
  migrations as two tracks under one advisory lock and records them in one `schema_migrations`:
  the server's by number, the agent broker's under `broker/` and its file's name, applied in its
  schema. The history the agent broker kept in its own schema is adopted on its next start,
  every version and when it was applied kept, and that table dropped, in one transaction. Its
  own runner is gone.
- **The inventory moves with Phase 5, not here** (decided from the code): sharing targets and
  credentials sooner would let each program use the other's under its own rules, such as the
  agent broker opening for an agent a credential the server keeps under double lock. `users`,
  `agent_keys` and `audit_events` move with Phases 4, 5 and 6.

**Added**

- `TestOneMigrationHistory` and `TestOneMigrationHistoryFromScratch` (CI's `broker-pgstore` job).

### Phase 3, step 4: the inventory's columns (2026-12-07)

**Changed**

- **The server's `targets`, `credentials` and `target_grants` carry the agent broker's columns**
  (migration `0078`: a target's URL, allow list, CA, database, per-user logins and stop; a
  credential's OAuth and header fields; a grant's date, justification, last use and namespaces),
  empty on every row the server writes, so the agent broker's inventory can move in. Nothing the
  server does changes: every statement it runs on these tables names its columns, and
  `TestTheInventoryCarriesTheAgentBrokersColumns` shows its updates and rotations leaving what
  the agent broker wrote untouched.


### Phase 3, step 4: settings shared (2026-12-07)

**Changed**

- **The agent broker's settings live in the server's `settings` table.** They are runtime state
  (the kill switch, idle and risk stamps, the OAuth client keys' list, the usage clock), never
  secret, and never named `PAM_*` as the server's configuration is; its migration `0053` moves
  them in one transaction, and a key both programs hold stops it. The server reads only the keys
  it knows as configuration ([deploy/UPGRADING.md](deploy/UPGRADING.md#phase-3-step-4-shared-settings)).

**Fixed**

- **The server's configuration export (`GET /api/config/iac`) carries only configuration.** It
  rendered every row of `settings`, so a row that is not an overridable `PAM_*` key, such as the
  agent broker's state in a shared database, would have reached a deployment's IaC.

**Added**

- `TestSettingsAreShared` and `TestASharedNameStopsTheMove` (CI's `broker-pgstore` job), and
  `OpenLegacyIn` for a test that needs a database as the agent broker left it in a schema.

### Fixed: a stopping SIEM exporter reported a failure (2026-12-07)

- **The agent broker's SIEM export no longer records a turn its own shutdown cut short as a
  failure.** A replica stopped while reading the trail, reading the cursor or moving it after a
  delivery wrote `siem.export_failed` (`reason: … context canceled`) into the audit trail and
  sent the failure alert, on every rolling restart that landed mid-turn; only a delivery cut
  short was already treated as a stop. Now nothing is counted, recorded or alerted, the cursor
  stays, and the next leader sends the batch again (`siem.TestAShutdownMidTurnIsNotAFailure`).
  The row also made `TestSIEMExportPostgres` fail now and then: it moved the trail's head past
  the point the test waits for.


### Phase 3, step 3: shared key material, one KEK (2026-12-07)

**Changed**

- **The agent broker's keys under custody live in the server's `key_material` table**, in the
  default schema. The agent broker applies the server's migrations before its own, so the shared
  tables exist whichever program starts first, and its migration `0052` moves its keys across in
  one transaction; a name both programs hold stops it. Its role needs the right to create in the
  default schema, which a database's owner has.
- **In a database both programs use, they use one KEK.** Both seal key material under
  `keymaterial:<name>`, so either program's rotation (`pam-server -rotate-kek`, `pam-broker
  -rewrap`) re-seals both programs' keys, and the agent broker's start-up error says so when a
  key does not open. Moving an agent broker database into the server's now copies its key
  material too, after `-rewrap` puts it on the server's KEK
  ([deploy/UPGRADING.md](deploy/UPGRADING.md#phase-3-step-3-shared-key-material-one-kek)).

**Added**

- `pgstore.Migrate`, the server's migrations on their own.
- `TestKeyMaterialIsShared` (CI's `broker-pgstore` job): a database from before moves its key;
  beside the server's, the server's rotation re-seals both and the agent broker opens its own
  under the new KEK.

### Phase 3, step 2: the agent broker's own schema (2026-12-07)

**Changed**

- **The agent broker's tables live in the schema `broker`**, or the one `PAM_DATABASE_SCHEMA`
  names, which can no longer be `public`: the tables both programs will share go there. A
  database written before keeps them in the default schema until the first start moves them,
  rows and migration history with them, in one transaction before anything else runs. The
  agent broker's database role needs the right to create a schema, which a database's owner
  has ([deploy/UPGRADING.md](deploy/UPGRADING.md#phase-3-step-2-the-agent-brokers-own-schema)).
- Moving an agent broker database into the server's is now one `pg_dump --schema=broker`
  piped into `pg_restore`, once the agent broker has started on this release.

**Added**

- `TestTablesLeaveTheDefaultSchema` (in CI's `broker-pgstore` job) builds a database as it was
  before, starts the agent broker on it, checks that every table, row and migration moved, and
  migrates the server into the freed default schema; `TestBrokerTablesAreTheMigrations` holds the
  list of tables moved to what the migrations create.

### Phase 3, step 1: one database, two schemas (2026-12-07)

**Added**

- **`PAM_DATABASE_SCHEMA`** puts every agent broker table in that PostgreSQL schema, created if
  it is missing, so the agent broker can share the server's database. The server's tables stay
  in the default schema, and nothing else of the two collides: their advisory locks differ, and
  only the server uses notification channels. Empty, the default, is the database's default
  schema, as before. [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-3-step-1-one-database) says how an existing agent broker
  database moves in.
- CI's `broker-pgstore` job runs both programs against one database
  (`TestBothProgramsInOneDatabase`).

### Phase 2: one vault (2026-12-07)

The agent broker's secrets are sealed by the server's vault. Nothing has to change at the
upgrade; [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-2-one-vault) says what to run after it.

**Changed**

- **One vault for both programs.** `agentbroker/internal/vault` is deleted, and the agent broker
  seals and opens every secret with `internal/vault`, the server's. Its root key can live in
  HashiCorp Vault Transit, AWS KMS or a PKCS#11 HSM, chosen with the server's settings
  (`PAM_KEK_PROVIDER`, `PAM_KEK_*`); `PAM_MASTER_KEY` is required only for the local KEK.
- **What the agent broker sealed before still opens.** Its `v1:` tokens are read with the
  `PAM_MASTER_KEY` they were sealed under; everything it writes is `v2:`. The start-up check
  refuses a store holding a token the configured keys cannot open, and says what a `v1:` token
  needs.
- **`pam-broker -rewrap` converts and rotates.** Alone, it converts every `v1:` token to `v2:`
  under the KEK in use, in one transaction. With `PAM_NEW_KEK_PROVIDER` or `PAM_NEW_MASTER_KEY`
  it moves every token to that KEK, read as `pam-server -rotate-kek` reads it. It prints
  `converted: N rewrapped: N kept: N`. **`PAM_MASTER_KEY_OLD` is no longer read**: a run with it
  set is refused, naming what replaced it.

**Added**

- `vaulttest.SealV1`, for tests that need a database as the agent broker left it, and golden
  tokens from the agent broker's own vault code that pin the `v1:` format.
- CI's `broker-pgstore` job runs the phase's done-when on PostgreSQL
  (`TestADatabaseFromBeforePhase2Postgres`).

### Both programs say PAMv2 (2026-12-07)

Not a phase: no schema, setting, route or data format changed.

**Changed**

- **What the programs say names PAMv2.** The server: its messages to an operator over SSH,
  PostgreSQL, SQL Server, Telnet and WinRM (`PAMv2: …`) and the notes it writes into
  recordings, its API errors, the console's screens, report and alert e-mails (`[PAMv2] …`),
  Slack replies, the IaC export's header, the issuer a new TOTP enrolment shows, and the
  browser extension, now **PAMv2 Autofill**. The agent broker: its console, approval cards and
  pages, errors and logs, the tool descriptions an agent reads, the CIBA binding message
  (`PAMv2:<call>:<agent>:<tool>`), the name its OAuth client and protected resource give
  themselves (`PAMv2 agent broker`), and its detection rules' titles. The comments of the
  deployment examples and the appliance's scripts name PAMv2 as well.
- **What another system stores or matches on keeps the old name**: the AWS KMS encryption
  context `{"app": "PAMv1"}`, the source SIEM records and syslog alerts name, the SQL Server
  proxy's server name, the User-Agent of the server's Kubernetes requests, the agent broker's
  `X-PAMvMCP-*` headers and OCSF vendor, and every lowercase identifier. A mail filter, an
  `expect` script or a search over recordings that matched the old words needs the new ones:
  [deploy/UPGRADING.md](deploy/UPGRADING.md#after-v010-what-the-programs-say) lists them.

**Fixed**

- **`policy.TestWatch` and `cmdguard.TestWatch` write each version whole**, by rename, as a
  ConfigMap update does. A truncating write let a 20 ms poll see an empty file, a version
  nobody wrote: the policy test failed once in CI, and the deny-list test could pass on the
  wrong refusal. The agent broker's manual now says to replace a watched file the same way.
- **The documents' house style named PAMv2 as its own predecessor** and listed the image and
  binary names from before v0.1.0. It names PAMv1 and PAMvMCP, and the identifiers as they are.

### Documentation, rewritten for PAMv2 (2026-12-06 to 2026-12-07)

Not a phase: no code, schema, setting or route changed.

**Changed**

- **Every living document describes PAMv2 as it is.** The server's documents under `docs/`
  and the agent broker's under `agentbroker/` are titled for PAMv2, stamped with the release
  they describe (`Reflects: PAMv2 v0.1.0`), and name the predecessors only as the origin of
  each program and in links to their records under `docs/history/`.
- **The per-document change logs and phase narration are gone** (about 2,000 rows); each
  document starts a change log of its own. The old text is in git history.
- **Both self-audits list what is open, what is accepted and what is deferred**, with every
  fixed finding as one line of an index: 149 for the server (one still open, CX), 80 for the
  agent broker (none open).
- **The predecessors' records are together in [docs/history/](docs/history/PAMv1-ROADMAP.md)**:
  both roadmaps and changelogs, PAMv1's two dated security audits and PAMvMCP's four research
  notes, kept as written.
- Stale claims fixed: three documents still named v0.0.82 as the current release, and the
  server's list of deferred capabilities named WebAuthn, CIEM analysis and SQL Server, which
  have shipped.

## [0.1.0] - 2026-12-06

PAMv2's first release: both programs from one tag, signed and attested. A pre-release, because
PAMv2 is alpha.

| Image | Digest |
|---|---|
| `ghcr.io/morandeirachema/pamv2:0.1.0`, the server | `sha256:09b30e508dc604bfb7d48127f8c257aeebe587574560e4caa8baf7f975d41ffd` |
| `ghcr.io/morandeirachema/pamv2-broker:0.1.0`, the agent broker | `sha256:9e8546a9785c15e28dd9e37d8861d80f3cc39848753d66923e1a10953a03e819` |

The [release page](https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.0) carries
`pam-server`, `pam-broker` and `pam-agent` binaries, an SBOM per image, `SHA256SUMS`, and the
command that verifies each image's signature. It holds everything below, back to Phase 0.

### Phase 1: one name, first release (2026-12-06)

What a deployment made under the old names has to do is in
[deploy/UPGRADING.md](deploy/UPGRADING.md).

**Changed**

- **The agent broker's binary is `pam-broker`** (`agentbroker/cmd/pam-broker`), and its image's
  entrypoint `/pam-broker`. Scripts that ran `pamvmcp -rewrap`, `-verify-export`,
  `-checkpolicy` or `-genkey` take the same flags under the new name.
- **The images are `ghcr.io/morandeirachema/pamv2`** (the server) **and
  `ghcr.io/morandeirachema/pamv2-broker`** (the agent broker). Every manifest pins `0.1.0`.
- **The server's Helm chart is `deploy/helm/pamv2`**, chart `pamv2`, version 0.1.0; its
  Kubernetes objects, Flux sources, Terraform defaults and the appliance are named `pamv2`.
  The Helm values the console exports name the Secret `pamv2-secrets`.
- **The agent broker's Kubernetes objects** live in the namespace `pamv2-broker` under the name
  `pam-broker`; its compose service is `pam-broker`. Its database, database user and compose
  volume keep the name `pamvmcp`, so the data stays where it is.
- **The agent broker's image** has its bases pinned by digest and moves from distroless
  debian12 to debian13, the same bases as the server's.
- **Kept, on purpose:** every name a program writes into data, onto the wire or into another
  system (key-derivation and AAD labels, SSH certificate key IDs, the Conjur variable prefix,
  the `pamvmcp.io/` label keys, the agent broker's `/etc/pamvmcp`). The upgrade note lists them.

**Added**

- **One release for both programs.** A `v*` tag builds, signs (keyless) and attests (SBOM and
  SLSA provenance) both images, and attaches `pam-server` and `pam-broker` for Linux (amd64,
  arm64), `pam-agent` for Linux and Windows, an SBOM per image and one `SHA256SUMS`. The
  release notes give both digests and how to verify each. A tag whose version the manifests do
  not pin is refused before anything is built.

**Fixed**

- The Flux health check and the raw manifests' port-forward named the server's Deployment and
  Service `pamv1`; both are `pam-server`.

### After Phase 0: the first review (2026-12-04 to 2026-12-05)

Not a phase. A review of the server after the merge, the fixes it led to, and the dependency
updates that were waiting. Several entries change what a deployment sees: read **Security** and
**Changed** before you update one. The findings, with what is still open, are in the server's
[self-audit](docs/SECURITY-GAPS.md) (CQ to DJ; CX is the one still open, and DF is closed for OIDC with its SAML half stated) and, for the
agent broker, in [its own](docs/AGENT-BROKER-SECURITY-GAPS.md) (G79 and G80, both closed).

**Security**

- **RADIUS answers must carry a Message-Authenticator.** The client believed an answer on its
  Response Authenticator alone, which CVE-2024-3596 (Blast-RADIUS) forges for password-over-UDP,
  the mode it speaks. It now signs every request, verifies every answer, and refuses an answer
  that has no Message-Authenticator. A RADIUS server that does not send one stops signing
  people in until it is updated, or until `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false`.
- **One account is one user, however its name is typed.** A RADIUS sign-in was named exactly as
  typed, and per-user state is keyed by the name exactly: with a second factor enrolled as
  `rae`, signing in as `RAE` skipped it. RADIUS and directory sign-ins are now named in lower
  case without surrounding spaces. A RADIUS user who enrolled a factor under a spelling with
  capitals must enrol again.
- **A name that arrives by signing in is held to the naming rule, and nobody is called what
  PAMv1 acts under.** The rule that keeps a name from forging audit fields was on every route
  that creates a name and on no sign-in: a directory or an identity provider could sign somebody
  in as `mallory action:approved`. And a person could be created, or signed in, as `break-glass`
  or `system`, whose rows then read as the emergency key's or PAMv1's own. Both are refused now,
  at creation and at every sign-in route.
- **The blast-radius analysis cannot be made to cost what the caller likes.** Anybody who may
  read the audit trail can send it a graph, and its cost grew with the cube of the longest
  chain in it: a graph within the accepted size could occupy the server for hours and
  gigabytes. It now follows a path for at most 64 hops, does a bounded amount of work per
  request, and returns at most 10,000 findings.
- **An application's grant is undone only by somebody who could make it.** Revoking an
  application's grant on a vaulted credential, or changing its alias, asked only for the
  `reveal_secret` capability, so a person whose reach stops at their own safe could take any
  application's access away; behind External Secrets Operator that deletes the workload's
  Secret. Both routes now ask whether the caller may retrieve that credential.
- **An OIDC name belongs to the subject that signed in under it first.** An OIDC user is named
  by `preferred_username`, which a provider need not keep unique and some let people edit, and
  the name is who the person is here. A second person who took a first person's name at the
  provider signed in as them. The first provider subject to sign in under a name now holds it,
  and anybody else presenting it is refused.
- **An invite's address is validated.** The email on a session-share invite and on a magic-link
  approval invite was taken as typed, and on redemption it is the actor of audit rows
  (`guest:…`, `magiclink:…`) and, for a share, part of a line printed into the operator's
  terminal. It is now held to one bare address, and join notices reach a terminal as text only.
- **The browser extension fills only for a person, on the mapped site, over https.** Its
  button is part of the page and answered any click, a script's included, and its background
  revealed whichever credential the page named: a script on a mapped site could read the
  vaulted password with nobody at the keyboard. The background now decides the credential from
  the site that is asking, and only a real click is answered.
- **Agent broker: one name is one actor.** An agent could be created as `system`, `admin` or
  `anonymous`, or with the name of a human user, and a user with an agent's name; the audit
  trail's actor column does not say which kind acted. Both directions are refused now. The
  broker's bootstrap key is also held and compared as a digest, so a comparison no longer
  shows its length.
- **Joining a shared session needs a full sign-in.** `ssh join:<token>@pam` attaches to a live
  session without passing the gateway's admission, and its own checks did not name the token
  issued after a password and before the second factor. A password and an invite were enough
  to watch, or with a `view_control` invite type into, a live privileged session. The join now
  refuses every token that is not a full sign-in, and is held to the account's `ip_allowlist`
  and to `PAM_SOURCE_ALLOWLIST`, which it was not.
- **A read-only session keeps the target's rights.** `+observe` opened a shell on a target
  whose rights grant none. It could not be typed into; it showed what a login prints.
- **Four-eyes names a person, not a spelling.** "The requester cannot be the approver" compared
  two names as text in seven places. A directory sign-in is lower-case and a provisioned row
  keeps its capitals, so a request filed as `alice@corp.example` could be approved by
  `Alice@Corp.Example`: the same person. All ten such checks now compare people.
- **A lock, a deactivation and a deny rule bind a person whatever the capitals of their row.**
  A directory sign-in is lower-case; a row created by SCIM or `POST /api/users` keeps its
  capitals, and the lock was looked up by the exact text. Locking or deactivating
  `Alice@Corp.Example` did not end the session `alice@corp.example` had, nor stop the next
  sign-in; a deny typed `Alice` did not refuse alice. They do now. Grants and safe memberships
  are still matched exactly.
- **A checked-out secret is not leased again until it has been rotated.** When the rotation
  after a lease failed (an unreachable target was enough), the lease was closed anyway, nothing
  retried, and the next checkout was handed the secret the previous holder still knew. The
  lease now stays open, the background sweep retries until the rotation succeeds, and a
  checkout of that credential answers 503 until then. A checkout that arrives while the
  rotation is still running is told to try again (503 with `Retry-After`) instead of being
  handed the secret that is about to change.
- **Recorded first, or not done.** Nine paths in the server opened a vaulted secret and reached
  a host before any durable record: a rotation and the checks before it, a group rotation's
  check of each member, a reconcile, an account scan, a WinRM command and a Kubernetes
  operation over the REST API, a desktop in the console, a management credential on a
  dependent host, and the forensics pull after a session. Each now writes a `credential.use`
  row before the secret is opened and does not proceed when it cannot. A test lists every
  place the server opens a vaulted secret and fails when a new one is not accounted for.

**Changed**

- **PostgreSQL 19** in both compose files and in CI (was 18 and 17). A data volume written by
  17 or 18 is refused by the 19 image: move it by dump and restore
  ([procedure](deploy/docker/README.md#upgrading-from-postgresql-17-or-18)). The agent broker's
  compose mounts its volume at `/var/lib/postgresql`, which the 18+ images require.
- **Check-in** answers `502`, `424` or `503` and keeps the lease when the secret could not be
  rotated for a reason that can pass. It used to answer `200` with `"rotated": false`. A
  credential nothing can rotate still returns `200` with that warning.
- **Rotate** (`POST /api/credentials/{id}/rotate`, and the group route), **account
  discovery**, a **WinRM command**, a **Kubernetes operation** and a **desktop** answer `503`
  and do nothing when the audit trail cannot be written; **reconcile** reports the credential
  as `"status": "refused"`, a new value beside `in_sync`, `out_of_sync` and `unsupported`. A
  WinRM command and a Kubernetes operation used to run and have their result withheld.
- New audit action: `credential.use`, written before a vaulted credential is used against a
  host, with `op:` saying what for. `credential.checkin_rotate_failed` carries
  `lease:kept-open` or `lease:closed`.
- Creating a local user (API, SCIM, vendor) whose name differs from an existing user's only in
  case answers `409`; SCIM's `userName eq` filter ignores case. A name of any kind (user,
  target, safe) that begins or ends with white space answers `422`.
- A user cannot be created as `bootstrap-admin`, `break-glass`, `system`, `system-…`,
  `kek-rotation`, `relay` or `unknown` (`422`; `400` over SCIM). A sign-in whose name is one
  of those, or carries a colon or a control character, is refused: `403` from
  `POST /api/login`, `pam_error=invalid_name` from single sign-on, audited
  `login.failed reason:invalid-name`. A directory account so named must be renamed at the
  directory to sign in. Existing rows are left alone.
- A session-share join (`ssh join:<token>@pam`) is refused for a session that has not given its
  second factor and from outside the account's or the deployment's source allowlist; `+observe`
  opens no shell where the target's rights grant none.
- `POST /api/blast/analyze` no longer reports a principal more than 64 hops from its source,
  answers `422` for a graph too densely connected to analyse in one request, and adds
  `"findings_truncated": true` when more than 10,000 findings exist.
- `DELETE /v1/apps/{id}/grants/{gid}` and `POST /v1/apps/{id}/grants/{gid}/alias` answer `403`
  to a caller who may not retrieve the grant's credential.
- New table `sso_subjects` (migration `0077`, applied at start; nothing existing is changed) and
  routes `GET /api/sso-subjects`, `DELETE /api/sso-subjects/{id}`. An OIDC sign-in under a name
  another subject holds returns to the portal with `pam_error=name_taken`; an ID token with no
  `sub` is refused. If an account is made again at the provider, release its name first.
- `POST /api/sessions/{id}/share` and `POST /api/access-requests/{id}/invite` answer `422` for
  an email that is not one bare address, and the first for an `invitee` that breaks the naming
  rule. An invite stored earlier with such an address is refused when redeemed. A vendor's
  contact email is held to the same, slightly stricter, rule.
- Browser extension 1.1.0: a site is filled over https only; to allow a cleartext site, map it
  as `http://host`. A mapping made earlier for an http site must be entered again that way.
  Reload the unpacked extension to pick up the change.
- Agent broker: `POST /api/agents` answers `400` for a reserved name or a name a user has;
  `POST /api/users` answers `400` for `anonymous` and for a name an agent has.
- New setting: `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` (default `true`).
- Dependencies: the AWS SDK for Go v2 modules and `go-mssqldb` 1.12.0; the Go build image and
  both distroless base images by digest; `softprops/action-gh-release` 3.0.5.

**Fixed**

- Account discovery over WinRM reads a flag for "the listing was cut at the output cap"
  instead of looking for the marker text, which the remote host could print, and reports a
  truncated administrators list as partial too.

**Documentation**

- The READMEs (English and Spanish) are a product page: why, capabilities by program, supported
  targets, deployment options, security by design. Both documentation hubs open with a map and a
  path picker; the wiki and the deploy READMEs gained diagrams and checklists.
- RADIUS is in the protocols and cryptography reference, which had never listed it.

### Phase 0: one repository (2026-12-04)

PAMv1 and PAMvMCP become one repository and one Go module. Neither program's behaviour
changes: this phase moves code and documents, and changes how they are built and tested.

**Added**

- The agent broker, under `agentbroker/`, with PAMvMCP's whole history. PAMv1's history is the
  trunk. Every commit keeps its hash; the 159 release tags of both projects are carried as
  `pamv1/…` and `pamvmcp/…`.
- Five CI jobs for the agent broker (`broker-test`, `broker-pgstore`, `broker-mssql`,
  `broker-image`, `broker-manifests`) beside the server's seven.
- Dependabot coverage of the agent broker's Dockerfile and compose file.
- PAMv2's own README (English and Spanish), roadmap and changelog, and a wiki published from
  `wiki/`.
- Three documentation tests: every link in every Markdown file leads somewhere (relative
  links, full addresses into this repository, links between wiki pages), the README's status
  line agrees with the roadmap and with both programs' changelogs, and every maturity banner
  says the same word. The name-casing test now also holds `pamv2`.
- One `CONTRIBUTING.md` and one `SECURITY.md` for both programs. Private vulnerability
  reporting, which both policies pointed to, is switched on for this repository.

**Changed**

- **PAMv2 is alpha.** PAMv1 called itself beta; PAMvMCP, alpha. The product they become is
  alpha until its roadmap has merged the two programs, and every maturity banner in the
  server's documents, and its Helm chart's description, now says so. A test holds the banners
  to one word.
- **The Go module is `github.com/morandeirachema/pamv2`.** The server's packages moved from
  `…/pamv1/internal/…` to `…/pamv2/internal/…`, the agent broker's from `…/pamvmcp/internal/…`
  to `…/pamv2/agentbroker/internal/…`. All of them are `internal`, so nothing outside this
  repository imports them.
- **One `go.mod`, at the repository root.** It keeps every version PAMv1 required, adds
  `github.com/microsoft/go-mssqldb` for the agent broker, and carries the agent broker's
  `toolchain go1.27.4` line.
- **The agent broker's image builds from the repository root**:
  `docker build -f agentbroker/deploy/docker/Dockerfile .` Its compose file does this already;
  a build command run from `agentbroker/` no longer works.
- **The server's top-level documents moved** to make room for the product's:
  `README.md` to [`docs/SERVER.md`](docs/SERVER.md), `README.es.md` to
  [`docs/SERVER.es.md`](docs/SERVER.es.md), `ROADMAP.md` and `CHANGELOG.md` to
  [`docs/history/`](docs/history). Every link to them was rewritten.
- Links to the PAMv1 and PAMvMCP repositories point to this one. A link to a release of either
  goes to the same tag under its prefix.
- **A version tag does not release anything yet.** The release workflow is PAMv1's, and here
  it would publish the server alone under a name no manifest pins, so it fails a `v*` tag in
  its first step until Phase 1 makes it release both programs. Its manual rehearsal still runs.
- **Verifying build provenance** of the published image reads the attestation from the
  registry: `gh attestation verify … --repo morandeirachema/PAMv1 --bundle-from-oci`. The
  two `cosign` commands are unchanged; all three still name PAMv1's release workflow, which
  built and signed every image so far.
- `.dockerignore` keeps `.env`, key and certificate files out of the build context at any
  depth, not only at the root, now that the context holds two trees.
- The virtual appliance stamps the server's version from the server's own tags, and the source
  tree it carries is PAMv2's.

**Not changed**

- No release. The server's published image is still `ghcr.io/morandeirachema/pamv1:0.0.82`,
  and the deploy manifests pin it. The agent broker has no published image.
- What is deployed keeps its names: the Helm chart and Kubernetes objects are `pamv1`, the
  agent broker's binary is `pamvmcp`. Phase 1 renames them.
- No database migration, no setting, no route and no audit action was added, removed or
  renamed in either program.

[Unreleased]: https://github.com/morandeirachema/PAMv2/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.1
[0.1.0]: https://github.com/morandeirachema/PAMv2/releases/tag/v0.1.0
