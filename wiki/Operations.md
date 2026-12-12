# Operations

The recurring jobs of running PAMv2. Each links to the document with the procedure.

## The routine at a glance

| How often | Job | Section |
|---|---|---|
| **Continuously** | Health, metrics, logs, the audit stream to a SIEM | [Watch it](#watch-it) |
| **On your backup schedule** | Back up the database; keep the key's backup somewhere else | [Back up two things](#back-up-two-things-separately) |
| **Regularly** | Verify the audit chain; review who and what has access | [Watch it](#watch-it) |
| **On a schedule** | Rotate target credentials | [Rotate the credentials](#rotate-the-credentials-themselves) |
| **Rarely, planned** | Rotate the vault key; upgrade; a PostgreSQL major upgrade | [Rotate the vault key](#rotate-the-vault-key) · [Upgrade](#upgrade) |
| **Before you need it** | Set up and rehearse break-glass | [Break-glass](#break-glass) |

```mermaid
flowchart LR
    db[("Database<br/>inventory, ciphertext, audit")] --> b1["Backup A"]
    key["Vault key"] --> b2["Backup B<br/>somewhere else"]
    b1 -. "useless without" .-> b2
    both["A + B in one place"] --> risk["Every secret,<br/>in the clear"]
```

## Back up two things, separately

1. **The database.** It holds the inventory, the encrypted credentials and the audit trail.
2. **The vault key.** Without it the encrypted credentials cannot be opened.

Keep them apart: a backup that contains both is a backup of every secret in the clear. If you
use them, also back up what is not in the database: the server's session recordings
(`PAM_RECORDING_DIR`) and their archive, and the keys of the audit chain. The
server's procedure, including what each key-loss scenario costs, is in
[Backup and restore](https://github.com/morandeirachema/PAMv2/blob/main/docs/BACKUP-AND-RESTORE.md).
The agent broker follows the same rule; its
[manual](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-MANUAL.md) covers
its keys, including the ones that sign its audit chain.

## Rotate the vault key

| Program | Command | Notes |
|---|---|---|
| Server | `pam-server -rotate-kek` | Re-encrypts every secret under a new key. Run it with the server stopped. It is also how you move from the local master key to Vault Transit, AWS KMS or an HSM. Keep the old key for as long as you keep encrypted recordings: they are not re-wrapped |
| Agent broker | `pam-server -rewrap` | Alone, converts the tokens the agent broker sealed before Phase 2. With `PAM_NEW_MASTER_KEY` or `PAM_NEW_KEK_PROVIDER` it moves every token to that KEK, read as the server's command reads it, which is also how the root key moves to Vault Transit or AWS KMS. One transaction; run it with the broker stopped. The broker refuses to start while any token does not open |

## Rotate the credentials themselves

Both programs can change a password on the target and in the vault. In the server, rotation
runs on a schedule or on demand, and accounts that share a password can be rotated together as a
credential group. In the agent broker, a rotation proves the new password with a fresh login
before the vault follows, and puts the old one back otherwise.

## Break-glass

Configure it before you need it. Generate an emergency key, give the server its hash
(`PAM_BREAK_GLASS_KEY_HASH`), and store the key offline, ideally split into shares with
`pam-server -split-key` so that no one person holds it. Shares can be redeemed only when the
server runs with `PAM_BREAK_GLASS_THRESHOLD` set to 2 or more. Every use is audited loudly and should
be followed by a new key.

## Watch it

- **Health**: `/healthz` and `/readyz`, and the agent broker's half at `/agents/healthz` and
  `/agents/readyz`; the container uses the binary's own `-healthcheck`.
- **Metrics**: the server exposes Prometheus metrics, including the version it is running.
- **Logs**: structured, to standard output.
- **Audit to a SIEM**: there is one trail, with people's rows and agents' rows in it, and one
  mapping of it to OCSF. It is forwarded over syslog (UDP, TCP or TLS) as RFC 5424, CEF or LEEF
  (`PAM_AUDIT_FORWARD_ADDR`), streamed as OCSF to an HTTPS collector or to syslog over TLS
  (`PAM_SIEM_URL`, `PAM_SIEM_SYSLOG`), and exported from the API. The repository ships
  [detection rules](https://github.com/morandeirachema/PAMv2/tree/main/deploy/agent-broker/detections)
  in Sigma format.
- **Verify the chain** regularly. A broken chain is an incident, not a warning.

## Upgrade

Database migrations are embedded in each binary and applied at startup, so an upgrade is: read
the changelog, back up, replace the image, start. Read the changelog first because an entry says
when a release changes behaviour:
[PAMv2](https://github.com/morandeirachema/PAMv2/blob/main/CHANGELOG.md),
[the server before the merge](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMv1-CHANGELOG.md),
[the agent broker before the merge](https://github.com/morandeirachema/PAMv2/blob/main/docs/history/PAMvMCP-CHANGELOG.md).

A PostgreSQL **major** upgrade is not an image bump: a data directory written by one major
version does not start under the next. Use `pg_upgrade` or dump and restore.

## When something is wrong

| Symptom | Look at |
|---|---|
| The program exits at startup | Its last log line: it names the setting it refused |
| A session or call is refused | The audit trail: every refusal is recorded with its reason |
| An agent's calls all fail suddenly | The kill switch, the agent's risk level, and whether its owner still exists |
| A secret does not decrypt | Whether the key in use is the one the secret was sealed under |

Further reading for the server: the
[system administrator guide](https://github.com/morandeirachema/PAMv2/blob/main/docs/SYSADMIN-GUIDE.md).
