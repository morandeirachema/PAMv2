# Getting Started

Both programs run in a minute with nothing installed but Go (1.26 or newer; `go.mod` names
toolchain 1.27.4, which an older Go fetches by itself on the first build). With
`PAM_DATABASE_URL=memory` each uses an in-memory store, so no database is needed and the
inventory is gone when you stop it. The server still writes session recordings to
`./recordings`.

```bash
git clone https://github.com/morandeirachema/PAMv2 && cd PAMv2
```

## The server: a person's first session

**1. Build and start it.**

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)   # the vault's root key
export PAM_API_KEY=demo-key                     # the bootstrap administrator
export PAM_DATABASE_URL=memory
./pam-server
```

The console and REST API listen on `:8080`, the SSH gateway on `:2222`.

**2. Sign on.** Open `http://localhost:8080/` and sign on with `demo-key`. The console is an
IBM 5250 green screen: you move with the keyboard, and each screen lists its function keys.

**3. Onboard a machine.** Add a *target* (a host you can reach over SSH) and a *credential* for
it (a user name and its password or key). The password is encrypted the moment you submit it.

**4. Connect through the gateway.** The user name tells the gateway which credential and which
target you want; the SSH password is your PAMv2 key, not the machine's.

```bash
ssh -p 2222 root@web-01@localhost     # <credential user>@<target>@<gateway>
```

You get a shell on the machine. You never typed, saw or received its password, and the session
was recorded.

Where next: [The Server](The-Server).

## The agent broker: an agent's first tool call

The agent broker runs in `pam-server`, started with its policy file. Stop the server you
started above first: it is the same program.

**1. Build and start it.**

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey)
export PAM_API_KEY=change-me-to-16-plus-chars
export PAM_DATABASE_URL=memory
export PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml
./pam-server
```

The agent broker's console and REST API are under `/agents/` on `:8080` (main menu 43 of the
server's console opens it), and its MCP front door listens on `:8081`.

**2. Onboard a machine, a person and an agent.** With the administrator key:

```bash
PAM=http://localhost:8080/agents KEY=change-me-to-16-plus-chars
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets -d '{"name":"web-01","host":"10.0.0.5"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/credentials -d '{"username":"root","secret":"…"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/users  -d '{"username":"alice","role":"approver"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/agents -d '{"name":"sre-copilot","owner":"alice"}'
curl -s -XPOST -H "X-API-Key: $KEY" $PAM/api/targets/1/grants -d '{"agent":"sre-copilot"}'
```

Creating the agent returns its key once. Every agent has an accountable human owner.

**3. Point an MCP client at it.**

```json
{ "mcpServers": { "pam": { "type": "http", "url": "http://localhost:8081/mcp",
                           "headers": { "Authorization": "Bearer <agent key>" } } } }
```

The agent sees tools such as `list_targets` and `ssh_exec`. When it calls one, the broker checks
the policy, runs the command itself with the vaulted credential, and returns the output.

**4. Write a rule for it.** No rule means no: a call that matches nothing is denied. The example
policy lets any agent list what it has been granted, allows three named read-only commands on
its own example staging targets, sends its example production targets to a human for approval,
and so denies a command on `web-01`. Add a rule to `deploy/agent-broker/policy.example.yaml`:

```yaml
  - id: web-01-readonly
    tool: ssh_exec
    agents: [sre-copilot]
    when:
      args.target: web-01
      args.command: { in: ["uptime", "df -h"] }
    effect: allow
```

Save the file. The broker re-reads its policy within 30 seconds and logs `policy reloaded`. Do
not restart it: with the in-memory store a restart loses everything from step 2. `ssh_exec` with
`uptime` or `df -h` on `web-01` now runs; any other command there is still denied, and the
denial is in the audit chain.

Where next: [The Agent Broker](The-Agent-Broker), and its
[manual](https://github.com/morandeirachema/PAMv2/blob/main/docs/AGENT-BROKER-MANUAL.md) for
the full walk-through.

## With a real database

The in-memory store is for trying things. For anything you want to keep, run PostgreSQL:
see [Deployment](Deployment).
