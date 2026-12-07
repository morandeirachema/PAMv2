# Configuration

Both programs are configured by environment variables named `PAM_…`. There is no configuration
file to keep in step, apart from the files a variable points to (a policy, a deny list, a
certificate). The server also keeps some identity, single sign-on and policy settings in its
database, editable from the console and applied at the next start. A security setting with a
value that makes no sense stops the program at startup rather than being ignored.

## The ones you set first

**Both programs**

| Variable | Meaning |
|---|---|
| `PAM_MASTER_KEY` | The vault's root key. Generate one with the binary's `-genkey` flag. |
| `PAM_API_KEY` | The bootstrap administrator's key: use it to create real users. The server accepts it for as long as it is set. The agent broker requires at least 16 characters and accepts it only until the first `admin` user exists (`PAM_API_KEY_MODE=bootstrap`, the default; `always` keeps it). |
| `PAM_DATABASE_URL` | A PostgreSQL URL, or `memory` for a demo with no database. |
| `PAM_LISTEN_ADDR` | Where the console and REST API listen. Default `:8080`. |
| `PAM_TLS_CERT`, `PAM_TLS_KEY` | Serve HTTPS natively. |
| `PAM_REQUIRE_HTTPS` | Refuse to start without TLS. |
| `PAM_COMMAND_DENY_FILE` | A file of patterns for commands that are never run. |
| `PAM_SSH_KNOWN_HOSTS` | Pin the SSH host keys of targets. |
| `PAM_LOG_LEVEL`, `PAM_LOG_FORMAT` | Logging. |
| `PAM_AUDIT_HMAC_KEY` | The key of the audit hash chain. The server chains its audit trail only when this is set. The agent broker chains its tool-call trail whenever the MCP front door is on, and generates and seals a key itself when this is not given. |

**The server only**

| Variable | Meaning |
|---|---|
| `PAM_SSH_ADDR` | The SSH gateway. Default `:2222`; `off` disables it. |
| `PAM_DB_ADDR`, `PAM_MSSQL_ADDR` | The PostgreSQL and SQL Server session proxies. Off by default. |
| `PAM_GUACD_ADDR` | The Guacamole daemon that renders RDP and VNC. Unset means no desktops. |
| `PAM_BREAK_GLASS_KEY_HASH` | The SHA-256 of the emergency key, from `pam-server -hashkey`. Unset disables break-glass. |
| `PAM_KEK_PROVIDER` | Where the key that wraps the vault lives: `local`, `vault-transit`, `aws-kms` or `pkcs11`. |

**The agent broker only**

| Variable | Meaning |
|---|---|
| `PAM_POLICY_FILE` | The policy. Required while the MCP front door is on. |
| `PAM_MCP_ADDR` | A separate listener for `/mcp`. Empty serves it on `PAM_LISTEN_ADDR`; `off` disables it. |
| `PAM_MCP_ALLOWED_ORIGINS` | Browser origins allowed to speak to `/mcp`. Any other is refused. |
| `PAM_RESULT_RETENTION_DAYS` | How long each executed result is kept, sealed, for auditors. `0` is off. |

## The production minimum

Setting these is what turns a demo into something you could run behind a real boundary. Each
is explained above or in [Deployment](Deployment):

- [ ] `PAM_DATABASE_URL` points at PostgreSQL, not `memory`
- [ ] `PAM_TLS_CERT` and `PAM_TLS_KEY` are set, with `PAM_REQUIRE_HTTPS=true` (or TLS ends at a proxy)
- [ ] `PAM_KEK_PROVIDER` is not `local`: the wrapping key lives in a KMS, Vault or an HSM (the server only; the agent broker gains key providers in roadmap Phase 2)
- [ ] `PAM_AUDIT_HMAC_KEY` is set (the server only; the agent broker chains by default)
- [ ] `PAM_SSH_KNOWN_HOSTS` pins your targets' host keys
- [ ] `PAM_COMMAND_DENY_FILE` names a file that yields at least one usable pattern
- [ ] `PAM_BREAK_GLASS_KEY_HASH` is set, and the emergency key is split among people (the server only)
- [ ] If people sign in through RADIUS: the server answers with a Message-Authenticator, so `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` can stay at its default (the server only)

## Fourteen names, two programs

Fourteen variables have the same name in both programs, the twelve in the first table among
them. While they run as two processes that is harmless: each reads its own environment. It
matters only if you put both in one container or one `.env` file. The roadmap's last phase makes
each name mean one thing in one program.

## The full tables

- The server: [low-level architecture, configuration](https://github.com/morandeirachema/PAMv2/blob/main/docs/ARCHITECTURE-LOW-LEVEL.md)
  lists every variable, its default and the package that reads it.
- The agent broker: [manual](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-MANUAL.md)
  and [low-level architecture](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md).

## Commands that do one job and exit

| | Flag | Does |
|---|---|---|
| Both | `-genkey` | Prints a new master key |
| Both | `-version` | Prints the version and the commit it was built from |
| Both | `-healthcheck` | Probes the local health endpoint; exit status 0 means healthy |
| Server | `-hashkey` | Reads an emergency key on standard input, prints the hash to configure |
| Server | `-split-key` | Splits an emergency key into shares for a quorum (3 of 5 unless told otherwise) |
| Server | `-rotate-kek` | Re-encrypts every vaulted secret under a new key. Run it offline |
| Agent broker | `-checkpolicy` | Validates a policy file; for CI |
| Agent broker | `-rewrap` | Converts the tokens sealed before Phase 2, or moves every token to a new KEK (`PAM_NEW_KEK_*`, as `-rotate-kek`), in one transaction. Run it with the broker stopped |
| Agent broker | `-verify-export` | Verifies an exported evidence pack offline |
