# FAQ

Jump to: [The basics](#the-basics) · [Agents and MCP](#agents-and-mcp) ·
[Running it](#running-it) · [The project](#the-project)

## The basics

**Is PAMv2 ready for production?**
No. It is an educational project with no outside audit. Use it to learn how privileged access
management works, and do not put real privileged credentials in it.

**Is it one program or two?**
One binary, `pam-server`, with two halves: the server, for people, and the agent broker, for AI
agents, which it runs when its policy file is set. Until Phase 7 the agent broker was a program
of its own, `pam-broker`. The [roadmap](Roadmap-and-Status) merged them in seven phases, and
both kept working after each; the last step put the agent broker's documents and examples in
the repository's own `docs/` and `deploy/`.

**Do I need both?**
No. Each runs on its own. If only people need access, run the server. If only agents do, run
the agent broker.

**Why not just give an agent a database password or a shell?**
Because then one prompt injection, one poisoned tool description or one bad model update is
enough for that credential to be used for something you never asked for, and the only record is
what the agent chooses to tell you. With the broker, the agent holds nothing, each action is
decided before it happens, and the record is written by something the agent cannot edit.

**How is this different from a secrets manager?**
A secrets manager hands the secret to whoever is allowed to read it. PAMv2 does not hand it to
anyone: it uses the secret on the requester's behalf. There is an audited "reveal" for the cases
where a human really must read one, and it is the exception.

## Agents and MCP

**Which MCP clients work with the agent broker?**
Any that speak MCP over HTTP with a bearer token. The broker serves the stateless 2026-07-28
revision and the earlier ones at the same address.

**Can the agent broker front an MCP server I already use?**
Yes. Register it as a target of kind `mcp`. The broker discovers its tools, pins each one by
hash, applies policy to every call, and injects the upstream's credential itself.

## Running it

**Why does the console look like a 1980s terminal?**
On purpose. It is an IBM 5250 green screen: numbered menus, function keys, nothing to hover
over. Touching a PAM should feel serious, and a keyboard-first screen is fast. It is not going
to be modernised.

**Which databases can it use for its own data?**
PostgreSQL only. The in-memory store is for demos and tests.

**Where are the container images?**
`ghcr.io/morandeirachema/pamv2`, signed and attested by this repository's release workflow, and
pinned by the manifests: since Phase 7 it carries the agent broker too. Release 0.1.0 also
published the agent broker's own image, `ghcr.io/morandeirachema/pamv2-broker`, the last to do
so. See [Deployment](Deployment).

**Why do some things still say `pamv1` and `pamvmcp`?**
Phase 1 renamed what is deployed: the images, the Helm chart, the Kubernetes objects, the
appliance, and the agent broker's binary, `pam-broker` (since Phase 7 the agent broker runs in
`pam-server`). What a program writes into data or
onto the wire kept its old name, because changing it would be a format change with a
migration. [deploy/UPGRADING.md](https://github.com/morandeirachema/PAMv2/blob/main/deploy/UPGRADING.md)
lists both. The programs' own words (messages, console screens, e-mails, the browser extension) say
PAMv2 from the release after v0.1.0, except the few that another system stores or matches
on, such as the AWS KMS encryption context and the source SIEM records name. The same page
lists those too.

## The project

**What happened to the PAMv1 and PAMvMCP repositories?**
They are archived. Their code, history, tags and documents are all here. See [History](History).

**The documentation is long. Where do I start?**
Here: [Getting Started](Getting-Started), then [Concepts](Concepts), then the page for the half
you care about. The reference documents in the repository go deeper and are listed in the
[documentation hub](https://github.com/morandeirachema/PAMv2/blob/main/docs/README.md).

**How do I report a security problem?**
Privately, through the repository's Security tab. See [Security Model](Security-Model).

**Can I contribute?**
Yes. Read [Development](Development) and
[CONTRIBUTING.md](https://github.com/morandeirachema/PAMv2/blob/main/CONTRIBUTING.md).

**What licence is it under?**
Apache-2.0.
