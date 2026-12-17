# Configuration

`pam-server`, and the agent broker it runs, are configured by environment variables named `PAM_…`. There is no configuration
file to keep in step, apart from the files a variable points to (a policy, a deny list, a
certificate). The server also keeps some identity, single sign-on and policy settings in its
database, editable from the console and applied at the next start. A security setting with a
value that makes no sense stops the program at startup rather than being ignored.

## The ones you set first

**Read once, for both halves**

| Variable | Meaning |
|---|---|
| `PAM_MASTER_KEY` | The vault's root key. Generate one with the binary's `-genkey` flag. |
| `PAM_API_KEY` | The bootstrap administrator's key: use it to create real users. Every door of `pam-server`, the server's and the agent broker's under `/agents/`, accepts it only until the first person with the admin role exists (`PAM_API_KEY_MODE=bootstrap`, the default since Phase 14 for both halves; `always` keeps it). |
| `PAM_API_KEY_MODE` | `bootstrap` (default): `PAM_API_KEY` is refused at every door once an administrator exists, recorded as `auth.bootstrap_refused`. `always`: it stays a permanent administrator, logged as a warning at the start. |
| `PAM_DATABASE_URL` | A PostgreSQL URL, or `memory` for a demo with no database. |
| `PAM_LISTEN_ADDR` | Where the console and REST API listen, the agent broker's under `/agents/`. Default `:8080`. |
| `PAM_TLS_CERT`, `PAM_TLS_KEY` | Serve HTTPS natively. |
| `PAM_REQUIRE_HTTPS` | Refuse to start without TLS. |
| `PAM_COMMAND_DENY_FILE` | A file of patterns for commands that are never run. |
| `PAM_SSH_KNOWN_HOSTS` | Pin the SSH host keys of targets. |
| `PAM_LOG_LEVEL`, `PAM_LOG_FORMAT` | Logging. |
| `PAM_AUDIT_HMAC_KEY` | Optional. The audit trail is chained always (Phase 6), under a key the program generates and seals in the vault; this only seeds that key the first time, and keeps verifying the rows chained under it before Phase 6. |

**The server only**

| Variable | Meaning |
|---|---|
| `PAM_SSH_ADDR` | The SSH gateway. Default `:2222`; `off` disables it. |
| `PAM_DB_ADDR`, `PAM_MSSQL_ADDR`, `PAM_MYSQL_ADDR` | The PostgreSQL, SQL Server and MySQL session gateways. Off by default; MySQL's takes TLS only. |
| `PAM_WEB_ADDR`, `PAM_WEB_PUBLIC_URL` | The web session listener and where browsers reach it. Off by default; https only. |
| `PAM_GUACD_ADDR` | The Guacamole daemon that renders RDP and VNC. Unset means no desktops. |
| `PAM_BREAK_GLASS_KEY_HASH` | The SHA-256 of the emergency key, from `pam-server -hashkey`. Unset disables break-glass. |
| `PAM_KEK_PROVIDER` | Where the key that wraps the vault lives: `local`, `vault-transit`, `aws-kms` or `pkcs11`. |

**The agent broker only**

| Variable | Meaning |
|---|---|
| `PAM_POLICY_FILE` | The policy. Setting it is what turns the agent broker on. |
| `PAM_AGENT_BROKER_LISTEN_ADDR` | Where agents reach `/mcp`, and nothing else. Default `:8081`. |
| `PAM_MCP_ADDR` | A second listener for `/mcp`; `off` disables the front door. |
| `PAM_MCP_ALLOWED_ORIGINS` | Browser origins allowed to speak to `/mcp`. Any other is refused. |
| `PAM_RESULT_RETENTION_DAYS` | How long each executed result is kept, sealed, for auditors. `0` is off. |

## The production minimum

Setting these is what turns a demo into something you could run behind a real boundary. Each
is explained above or in [Deployment](Deployment):

- [ ] `PAM_DATABASE_URL` points at PostgreSQL, not `memory`
- [ ] `PAM_TLS_CERT` and `PAM_TLS_KEY` are set, with `PAM_REQUIRE_HTTPS=true` (or TLS ends at a proxy)
- [ ] `PAM_KEK_PROVIDER` is not `local`: the wrapping key lives in a KMS, Vault or an HSM (one vault seals both halves' secrets)
- [ ] The signed head of the audit chain (`GET /api/audit/head`) is fetched and archived somewhere else on a schedule: the chain is on always, and only an archived head catches a truncated tail
- [ ] `PAM_SSH_KNOWN_HOSTS` pins your targets' host keys
- [ ] `PAM_COMMAND_DENY_FILE` names a file that yields at least one usable pattern
- [ ] `PAM_BREAK_GLASS_KEY_HASH` is set, and the emergency key is split among people (the server only)
- [ ] If people sign in through RADIUS: the server answers with a Message-Authenticator, so `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` can stay at its default (the server only)

## One name, one meaning

Before Phase 7 the two halves were two programs, and fourteen variables had the same name in
both. Now the server reads each of them once and hands the agent broker its value, so a name
means one thing, and a test holds the list. One exception is recorded as an open finding:
`PAM_API_KEY` is honoured for longer at the server's doors than at the agent broker's (DM,
Phase 14 of the roadmap).

## The full tables

- The server: [low-level architecture, configuration](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE-LOW-LEVEL.md)
  lists every variable, its default and the package that reads it.
- The agent broker: [manual](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-MANUAL.md)
  and [low-level architecture](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md).

## Commands that do one job and exit

All are flags of `pam-server`:

| For | Flag | Does |
|---|---|---|
| Both halves | `-genkey` | Prints a new master key |
| Both halves | `-version` | Prints the version and the commit it was built from |
| Both halves | `-healthcheck` | Probes the local health endpoint; exit status 0 means healthy |
| Both halves | `-verify-export` | Verifies an exported evidence pack offline |
| The server | `-hashkey` | Reads an emergency key on standard input, prints the hash to configure |
| The server | `-split-key` | Splits an emergency key into shares for a quorum (3 of 5 unless told otherwise) |
| The server | `-rotate-kek` | Re-encrypts every vaulted secret of the server's tables under a new key. Run it offline, and run `-rewrap` too (below) |
| The server | `-one-name` | Lists the accounts that one name per person would make one; with `-keep`, resolves them |
| The agent broker | `-checkpolicy` | Validates a policy file; for CI |
| The agent broker | `-rewrap` | Converts the tokens sealed before Phase 2, or moves the agent broker's own tokens to a new KEK (`PAM_NEW_KEK_*`), in one transaction. Run it with the program stopped. A KEK rotation needs this and `-rotate-kek` both, until the roadmap's Phase 14 makes them one command |
| The agent broker | `-merge-people` | Shows, then with `-confirm` makes, the move of people from a database written before Phase 4 |
