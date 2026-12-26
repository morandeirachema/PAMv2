# PAMv2 server — Backup & Restore Runbook

> **Living document.** Update when the data model or deployment changes. See the
> [change log](#change-log).
>
> Last updated: 2026-12-16 · Reflects: PAMv2 v0.4.7.

> ⚠️ **Alpha · for learning purposes.** This is the server of PAMv2, and PAMv2 is alpha:
> nobody outside the project has audited it, and it is not production-ready.

PAMv2 has **two** things to protect, and they must be backed up **separately** —
backing them up together defeats the encryption:

1. **The database** — targets, encrypted credentials, users, sessions, MFA
   enrollments, audit trail. Secrets here are ciphertext.
2. **The vault key** — `PAM_MASTER_KEY` (local KEK) or the KMS key material
   (`vault-transit`). Without it, a database backup is unrecoverable *by design*.

> ⚠️ Keep the key backup in a **different** location/custodian from the database
> backup (e.g. the DB backup in object storage, the key in a secrets manager /
> sealed envelope). Anyone holding both can decrypt every secret.

Also back up, if used (these are **keys** → hold them under separate-custodian
handling like the vault key):

- the **audit trail's keys**, in shared custody since PAMv2's Phase 6 (`audit_hmac_key`,
  `audit_sign_seed`; `PAM_AUDIT_HMAC_KEY` and `PAM_AUDIT_SIGN_SEED` only seed them) —
  without the HMAC key you cannot verify the trail after a restore, and the archived
  `GET /api/audit/head` signed heads are your only tail-truncation anchor
  (`PAM_AUDIT_CHECKPOINT_DIR` writes them for you, since PAMv2's Phase 25);
  `PAM_AUDIT_HMAC_KEY` also verifies the keyed chain written before Phase 6;
- the **broker audit keys** `PAM_BROKER_AUDIT_KEY` and
  `PAM_BROKER_AUDIT_SIGN_SEED` back a second, independent HMAC + ed25519 chain (the one this
  server's own broker wrote until PAMv2's Phase 5, read-only since),
  and losing them costs the agent trail exactly what losing
  `PAM_AUDIT_HMAC_KEY` costs the main one. Whether you set them explicitly or
  not, they end up **custody-held** (an explicit value is written through to
  `key_material` at startup), so a database backup plus the KEK already
  restores them; keeping explicitly-set values out of band as well is the same
  belt-and-braces as the host/CA PEMs — the only recovery from a lost KEK;
- the **SSH proxy host key**, the **ZSP SSH-CA key**, and the custody-held
  **broker audit keys** — these live in the database (`key_material`) sealed
  under the KEK (the host and CA keys, and the broker's audit keys), so a database backup plus the KEK already restores them; the files
  at `PAM_SSH_HOST_KEY` / `PAM_SSH_CA_KEY` are on-disk *mirrors*, not the system
  of record (the broker keys have no mirror). Keeping the host/CA PEMs out of
  band is still worthwhile: it is the only recovery from a lost KEK that does
  not rotate the host key and the CA;
- session recordings (`PAM_RECORDING_DIR`, including the `.chain` head that anchors
  the [recording hash chain](ARCHITECTURE-LOW-LEVEL.md));
- **the retention archive** (`PAM_RETENTION_ARCHIVE_DIR`), if set — the retention
  sweep *moves* aged recordings out of `PAM_RECORDING_DIR` and writes aged audit
  rows there as digest-stamped JSON Lines. A backup scoped only to the recording
  directory silently loses everything past the retention cutoff, which is also
  where the *oldest* sealed recordings live — the ones most likely to outlast a
  KEK rotation.

> **Two rules for restoring recordings, both easy to get wrong:**
>
> 1. **Never rename them.** A sealed recording's file name is the AAD for both
>    its key envelope and every chunk, so a restore that renames, re-cases or
>    flattens file names produces recordings that cannot be decrypted at all.
> 2. **A sealed recording is not a file you can open.** It does not replay with
>    `asciinema`; it must be served by a running pam-server holding the KEK that
>    wrote it. A disaster-recovery plan that assumes "the recordings are just
>    files" is wrong.
>
> If `PAM_RECORDING_OPAQUE_NAMES` is on, the file name identifies neither target
> nor actor — that mapping exists **only** in the `session.record` / `winrm.run`
> audit rows. Restoring recordings while having pruned audit leaves you with
> unattributable files.

## Back up the database

```bash
# Consistent logical backup, compressed (custom format)
pg_dump --format=custom --no-owner "$PAM_DATABASE_URL" > pamv1-$(date +%F).dump

# Encrypt the dump before it leaves the host (age, gpg, or your KMS)
age -r <recipient> pamv1-*.dump > pamv1-*.dump.age && rm pamv1-*.dump
```

Store the dump in your backup system with retention that satisfies your audit
requirements (NIS2 retention — see [audit retention & SIEM forwarding](NIS2-COMPLIANCE.md#3-audit-retention--siem-forwarding)).

## Back up the vault key

- **Local KEK:** copy `PAM_MASTER_KEY` into your secrets manager (Vault, AWS
  Secrets Manager, 1Password) or a sealed envelope under dual control. Record the
  key version/date. Test recovery periodically.
- **vault-transit KEK:** nothing to export — Vault holds the key. Ensure **Vault
  itself** is backed up (its storage + unseal keys / recovery keys).

## Restore

```bash
# 1. Provision an empty PostgreSQL database and restore the dump
age -d -i <identity> pamv1-*.dump.age | pg_restore --no-owner --dbname "$PAM_DATABASE_URL"

# 2. Provide the SAME vault key the backup was encrypted under
export PAM_MASTER_KEY=<the-backed-up-key>          # or point vault-transit at the same key

# 3. Start pam-server; the schema is applied idempotently on boot
./pam-server
```

Verify by revealing/decrypting one credential (or opening a proxy session) — if
the key matches, it works; if not, the vault key is wrong.

**After a restore the trail is shorter than its newest checkpoint**, if you export
audit checkpoints (`PAM_AUDIT_CHECKPOINT_DIR`, PAMv2's Phase 25): the rows written
between the backup and the failure are not in the restored database, and the
checkpoint directory, which was not restored, still names them. The server starts,
and says so at once: `audit.checkpoint_unreached` in the trail, an alert, an error
in the log, and `409` from `GET /api/audit/verify` until the next checkpoint is
written, which records that its predecessor was not reached. That is the export
working, and the record of what the restore lost: keep the directory as it is, and
note the restore beside it. Do not clear the directory to make the message go
away; a deletion by somebody else would read exactly the same.

## Key-loss scenarios

- **Lost the vault key, have the DB:** you have lost considerably more than the
  credentials, and "re-onboard and carry on" is **not** a recovery path.
  - Every **vaulted secret** — credentials, TOTP enrollments, secret config
    values — is unrecoverable. This part is the intended failure mode: the
    database alone is useless.
  - Every **sealed session recording** (`PAM_RECORDING_ENCRYPT=true`) is
    permanently unreadable. Each recording carries its own AES-256-GCM data key
    wrapped by the KEK **inside the file**, not in the database, so a recording
    backup without its KEK is inert. Recordings written before sealing was turned
    on are unaffected — the format is detected per file.
  - **pam-server will not start.** The SSH proxy host key and the
    Zero Standing Privilege CA key live in the `key_material` table sealed under
    the KEK, and an envelope that cannot be unwrapped is treated as fatal by
    design — silently regenerating a host key or a CA is the
    machine-in-the-middle-shaped event that shared custody exists to prevent.
    Getting past it means deleting those rows so a fresh pair is claimed, which
    **does** rotate the proxy host key (every pinned client warns) and the SSH CA
    (every target trusting the old CA must be re-pointed, and every issued ZSP or
    operator certificate becomes void).

  Practically: **treat the KEK as no more losable than the database itself.**
  The one way back to the passwords without it is an escrow export (below).
- **Lost the DB, have the key:** restore from the last DB backup; secrets decrypt
  normally.
- **Compromise suspected:** rotate the vault key (`pam-server -rotate-kek`, see the
  [Admin Guide](ADMIN-GUIDE.md#rotating-the-vault-key)), rotate exposed target
  credentials, and review the audit trail (including any `break-glass` rows).

  > ⚠️ `-rotate-kek` re-wraps the four kinds of envelope held in the **store** —
  > credentials, TOTP enrollments, secret config values, and the Phase-42 SSH
  > host/CA key custody. It does **not** re-wrap sealed recordings, and it cannot:
  > rewriting a recording's bytes would invalidate the SHA-256 that the audit
  > trail and the recording hash chain attest to, destroying the tamper evidence
  > the sealing exists to provide. **Keep the old KEK for at least as long as you
  > retain sealed recordings**, including any already moved to
  > `PAM_RETENTION_ARCHIVE_DIR`. The command counts them and names the KEK they
  > still need.

## Secrets that survive the PAM: the escrow export

A database backup carries the vault, and opening it needs the KEK and a running PAMv2: the
day both are gone, so is every password. An **escrow export** (PAMv2's Phase 20) does not
need them. Name a recipient's public key, and on a schedule every current secret is sealed
to it and written to a directory; the private half is not PAMv2's to hold, so **PAMv2 can
write an export and cannot read one**.

```bash
# once, on the machine that will keep the private key (offline, a safe, an HSM's export):
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out escrow-recipient.key
openssl pkey -in escrow-recipient.key -pubout -out escrow-recipient.pub   # give PAMv2 this one

PAM_ESCROW_RECIPIENT_FILE=/etc/pam/escrow-recipient.pub
PAM_ESCROW_DIR=/escrow               # its own volume; write-once, as the retention archive
PAM_ESCROW_INTERVAL_HOURS=24         # the default
PAM_ESCROW_EXCLUDE=root-ca-host      # targets whose secrets never leave (comma-separated)
```

- **What is in it:** every credential's current secret (the agents' door opens the one
  inventory, so the agents' credentials are in it too) and every shared account once, with
  the targets that hold it. Each is named by its target, host, port, protocol and account, so
  the file says which secret is which without a database.
- **What is not, and the export says so:** a credential with no stored secret (zero standing
  privilege, minted at each use), a login nobody completed, a DoubleLocked credential (its
  holder's second password guards it from any one administrator, and an export would not; since
  v0.3.1), every credential of a target in `PAM_ESCROW_EXCLUDE` (names in any capitals; a name
  that matches no target is logged and named on the export's intent row), and nothing of key
  custody (the SSH CA's key, host keys), which is not
  a credential. The agent broker's own sealed state (call outcomes, retained results) is
  history, not a secret to recover.
- **The file:** `escrow-<UTC time>.json`, owner-readable, never written over and never mailed.
  Its payload is one AES-256-GCM ciphertext whose key is wrapped with RSA-OAEP-SHA256 to the
  recipient (3072 bits or more); its header (format, time, the recipient's fingerprint, the
  counts) is authenticated with it, so nothing in it can be changed unseen.
- **The record:** each export is an `escrow.export_started` row before a single secret is
  opened (`recipient:`, and `exclude_unmatched:` when an exclusion names no target; since
  v0.3.1), and an `escrow.export` row before the file is written (`recipient:` `secrets:`
  `left_out:` `file:` `sha256:`), and an alert; an export the trail could not record opens
  nothing and writes nothing. A failure at any step is `escrow.export_failed` and an
  alert. One replica writes at a time.
- **Opening one** needs only the file and the private key, on any machine:

  ```bash
  pam-server -open-escrow /escrow/escrow-20261213T020000Z.json -key escrow-recipient.key
  ```

  It prints the secrets and what was left out as JSON, and reads no environment, database or
  KEK. Do it where you would read the passwords themselves, and remove what it printed.

A deployment that names no recipient writes nothing.

## Hardened PostgreSQL (production)

- Require TLS: `sslmode=verify-full` in `PAM_DATABASE_URL` with a pinned CA.
- Enforce `scram-sha-256` (the bundled compose already does).
- Use a **least-privilege** DB role for pam-server (DML on its tables; not a
  superuser).
- Enable **[pgAudit](https://www.pgaudit.org/)** for database-side audit logging
  (needs an image that bundles the extension; the demo `postgres:19-alpine` does not).
- Managed HA with point-in-time recovery **ships** in `deploy/k8s/postgres-cnpg.yaml`
  (a 3-instance [CloudNativePG](https://cloudnative-pg.io/) cluster with automatic
  failover). Uncomment the `backup.barmanObjectStore` block and point it at object
  storage to enable continuous backup + PITR.

## Change log

| Date | Change |
|---|---|
| 2026-12-16 | Phase 25: *Restore*, a restored trail is shorter than its newest audit checkpoint, and what the server says then. |
| 2026-12-14 | v0.3.1: the escrow export records its intent before it opens anything (`escrow.export_started`), leaves DoubleLocked credentials out, and matches `PAM_ESCROW_EXCLUDE` in any capitals. |
| 2026-12-13 | Phase 20: the escrow export (`PAM_ESCROW_*`, `pam-server -open-escrow`). |
| 2026-12-07 | Phase 6, step 3a: the trail's keys are in shared custody. |
| 2026-12-07 | Phase 5, step 4: the old broker's chain is read-only. |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
