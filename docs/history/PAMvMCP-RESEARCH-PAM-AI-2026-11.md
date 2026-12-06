# Research note: AI features of the leading PAM products, shipped and announced

> **A dated snapshot, not a living document.** Read on 2026-11-28. It is not kept in step with the
> code or with the vendors; a later reading gets a file of its own. Idira is covered in depth in
> [RESEARCH-IDIRA-2026-11.md](PAMvMCP-RESEARCH-IDIRA-2026-11.md) and only summarised here.

## TL;DR

- **Who counts as "top".** Gartner's 2026 Magic Quadrant for Privileged Access Management (dated
  2026-10-21) names three Leaders: **BeyondTrust**, **Delinea** and **Palo Alto Networks** (Idira,
  the CyberArk estate). A third-party summary says there are no Visionaries and puts **One
  Identity** and **Saviynt** among the Challengers. This note covers those five.
- **The common move of 2026**: from vaulting an agent's credential to deciding each action an
  agent takes, at run time, before it executes. The vendors differ in *where* they decide: an
  identity broker in front of MCP servers (Idira), one control point on every connection, MCP or
  not (Delinea, with StrongDM), the endpoint the agent runs on (BeyondTrust), an access gateway
  (Saviynt).
- **Shipped in the last five months**: Delinea's runtime authorization for agents (2026-07-29);
  Idira's tool-level policies (2026-08-02) and general availability with Prisma AIRS
  (2026-10-22); BeyondTrust's AI Agent Security for Windows and macOS (2026-10-21).
- **Announced, not shipped**: Idira's SPIFFE identities native to AWS, zero standing privilege for
  cloud providers and protection of developer tokens; BeyondTrust's NHI Governance (planned for
  autumn 2026; no release found), Workload Credentials (early access, undated) and Linux and
  container coverage for AI Agent Security; Delinea's "extending runtime authorization further"
  (undated); Saviynt's further agent-platform integrations. Nobody published a dated 2027 plan.
- **Set against PAMvMCP**: deciding each action before it runs, with a human in the loop and the
  agent never holding the credential, is what PAMvMCP already does. What the leaders have that it
  lacks is in [ROADMAP.md](../../docs/history/PAMvMCP-ROADMAP.md) Phases 45–48, plus three things outside its design:
  agents that do not speak MCP, agents on endpoints, and discovery across agent platforms.
- **How far to trust this note**: Delinea's and Palo Alto's pages were read in full. BeyondTrust's
  own site answered 403, so it is read from trade press, a newswire copy and search summaries.
  Saviynt and One Identity are read from one or two pages each. All of it is vendors describing
  themselves, and no page states how a control is implemented.

## The five, side by side

| | Where an agent's action is decided | Newest AI release found | Stated as coming |
|---|---|---|---|
| **Palo Alto Networks (Idira)** | The *Agent Identity Broker* between agents and MCP servers; with Prisma AIRS, the AI Agent Gateway | GA as the agent identity provider of Prisma AIRS (2026-10-22); agents authenticating with SPIFFE or an external JWT (November) | SPIFFE native to AWS; zero standing privilege for cloud providers; *Developer Credential Protection* |
| **BeyondTrust (Pathfinder)** | On the endpoint, per agent action | *AI Agent Security* generally available for Windows and macOS (2026-10-21) | Linux and containers; *NHI Governance* (planned autumn 2026); *Workload Credentials* (early access) |
| **Delinea** | "A single control point" on every connection, whether or not it goes through MCP | *runtime authorization for AI agents* (2026-07-29) | "extending runtime authorization further"; no date |
| **Saviynt** | *Agent Access Gateway* | *Identity Security for AI* (2026-03-24); *Zuma (AI Identities)* marked new (October) | more agent-platform integrations |
| **One Identity** | not described | none specific to AI; *Safeguard 9.0* (2026-11-10) is about deployment | nothing found |

## Vendor by vendor

### Palo Alto Networks: Idira

See the [Idira note](PAMvMCP-RESEARCH-IDIRA-2026-11.md) for the dated list. In short: an agent is
registered with an owner; it authenticates to the broker with OAuth 2.1 client credentials, a
SPIFFE JWT-SVID or an external JWT; a policy ties users, agents and specific tools on a specific
MCP server together; the broker holds the secrets and injects them; an MCP server can be disabled;
a session is revoked on anomalous behaviour.

### BeyondTrust: the Pathfinder platform

| Date (2026) | What | Read from |
|---|---|---|
| Mar 23 | Password Safe for agentic workloads; discovery connectors for agents | press release (read 2026-10-22) |
| Apr 27 | *PathfinderAI* and the *Pathfinder MCP Server*: a read-only MCP server for a human's own assistant, under that human's identity | press release (read 2026-10-22) |
| Jun 30 | *AI Agent Security* in private beta, general availability planned for autumn as an add-on to Endpoint Privilege Management, to cover Linux and containers as well | press release (read 2026-10-22); search summary |
| Jul 9 | *NHI Governance*: ownership, least privilege and decommissioning of non-human and AI identities; general availability planned for autumn 2026 | press release (read 2026-10-22); product page via search |
| Aug 3 | *Workload Credentials*: a workload presents an OIDC token, policy decides, a short-lived credential comes back; early access "planned to open soon" | Black Hat coverage |
| Oct 21 | **AI Agent Security generally available for Windows and macOS endpoints** | trade press |
| Oct 26 | Named a Leader, "positioned highest of all vendors in its Ability to Execute" (its claim) | newswire copy |

How AI Agent Security works, as reported: a **visibility** part inventories agents on endpoints,
"including commercially available AI tools, internally hosted models, shadow AI deployments and
temporary sub-agents"; an **intelligence** part tells an agent's actions from its human's and
collects the human, the device, the agent session, the installed skills and the MCP connections; a
**protection** part evaluates each agent action against policy before it runs and can invoke
just-in-time access or ask a human. Not stated: what exactly is blocked, how an MCP server is
controlled beyond being listed, and what is logged.

Its research arm reported, from four weeks of endpoint telemetry: about 1.28 million shell
commands requested by coding agents from about 132,000 prompts; 85% of users with a coding agent
had at least one MCP server configured, 4.35 on average and 36 at most. The article notes the
figures do not show that any command was malicious.

**Coming**: Linux and containers were announced in June and are not in the October release.
NHI Governance was planned for autumn 2026 and no release was found. Workload Credentials has no
date.

### Delinea

| Date | What | Read from |
|---|---|---|
| 2025-09-23 | *Delinea MCP Server*, open source: an agent manages users, groups, secrets, roles and access requests and receives "ephemeral tokens and policy checks"; "credentials remain protected" | press release |
| 2026-03-05 | Acquisition of StrongDM completed: its "just-in-time (JIT) runtime authorization" and "Identity Firewall architecture" come to the platform; the control plane is "powered by Delinea Iris AI" | press release |
| 2026-04-16 | A Representative Vendor in the Agent Identity category of Gartner's Market Guide for Guardian Agents | press release |
| 2026-07-29 | **Runtime authorization for AI agents**, "available now as part of the Delinea Platform" | press release |
| 2026-10 | "protocol-level ephemeral credential injection for servers, databases and Kubernetes" | blog |

How runtime authorization works, as stated: each tool call is evaluated on its own, "allowing it,
blocking it, or pulling in a human before it executes"; the platform tells an agent-driven
connection from a human-driven one before it grants access; the targets are "production
databases, SSH hosts, Kubernetes clusters, cloud consoles, and MCP servers", reached by agents
"directly, not only through an MCP server"; the agent "never holds a credential", which is
injected just in time, scoped to the task and revoked when it ends; "every tool call, database
query, and SSH command is recorded". Not stated: whether the control point is a proxy, a gateway
or a hook in the session, the policy language, or how an agent is discovered.

**Coming**: "We plan to keep building in that direction by extending runtime authorization
further", with no date. None of the five pages says "coming", "later this year" or "2027".

### Saviynt

*Identity Security for AI* (announced 2026-03-24) has three parts: posture management that
discovers autonomous agents and surfaces over-privileged access; lifecycle management "from
registration to decommissioning"; and "an Agent Access Gateway" that "evaluates every agent
interaction in real time". It discovers agents on Amazon Bedrock, Microsoft Copilot Studio,
Google Vertex AI, ServiceNow AI and Salesforce Agentforce, and takes risk signals from
CrowdStrike, Zscaler, Wiz and Cyera. In October its site listed *Zuma (AI Identities)*, "the
Enterprise AI Identity Security Platform", and a *Saviynt MCP Server* as new, without describing
either. Where the gateway sits, what it does with MCP and what credentials it issues are not
stated. **Coming**: "further integrations continuing to expand".

### One Identity

No release specific to AI agents was found. *Safeguard 9.0* (2026-11-10) moves the product to
hardware-agnostic deployment. Its own comparison pages say it secures agents through the same
governance and privileged access products it uses for people, with time-limited access and
behavioural baselining; no MCP feature and no plan were found.

## What the five have in common, and PAMvMCP

| Capability | Idira | BeyondTrust | Delinea | Saviynt | PAMvMCP |
|---|---|---|---|---|---|
| Each action decided before it runs | per tool, at the broker | per action, on the endpoint | per tool call, query or command | per interaction, at the gateway | yes: policy over caller, tool and arguments (Phase 2) |
| A human asked inline | step-up approval named as a principle | "request human approval" | "pulling in a human" | not stated | yes: `require_approval`, four-eyes, decision links (4, 38); not yet from a standard client (**45**) |
| The agent never holds the credential | yes | not stated | yes | not stated | yes: the vault, inside `Execute` only (1, 3) |
| Credentials that exist only for the task | yes | Workload Credentials (early access) | yes | not stated | yes: SSH certificates, ephemeral roles, minted tokens, time-bound grants (23, 27, 34, 35) |
| The human behind the agent is known | yes: user and agent in policy and audit | yes: human, device, session collected | agent or human told apart at connection | not stated | no: only the agent's fixed owner (**47**) |
| Agents that do not speak MCP | no: the broker fronts MCP servers | yes: shell commands on the endpoint | yes: direct connections | not stated | no: only what goes through its front door |
| Discovery of agents | cloud scanners, origin IDs | endpoints, sub-agents, skills | not stated | five agent platforms | Kubernetes workloads only (37) |
| One thing stopped at once | an MCP server disabled; a session revoked | not stated | "a way to stop them", undescribed | "stops unauthorised activity" | a kill switch and a per-agent kill (22); not yet one target (**46**) |
| A record a third party can verify | "immutable audit trail" (its claim) | not stated | actions recorded | not stated | yes: a hash chain, a signed head, evidence packs checked offline (2, 43) |
| Upstreams that need a user's OAuth login | yes: the broker is the OAuth client | not stated | the MCP server "supports open standards like OAuth" | not stated | no (**48**) |

Three things the leaders do sit outside what PAMvMCP is, and are not planned:

- **Agents that do not speak MCP.** Delinea decides on a database connection or an SSH session
  the agent opens directly; BeyondTrust on the shell command an agent asks for on a laptop.
  PAMvMCP governs only what an agent asks through its MCP front door: an agent with another way
  to a target is not seen. This is the reason a target's credential must exist nowhere else.
- **Agents on endpoints.** Inventorying the agents, skills and MCP servers on a developer's
  machine needs software on that machine.
- **Discovery across agent platforms.** Finding agents on Bedrock, Copilot Studio or Vertex needs
  a connector to each.

## Sources

Read in full:

- Delinea: [Runtime Authorization for AI Agents](https://delinea.com/news/delinea-delivers-runtime-authorization-for-ai-agents) (2026-07-29); [StrongDM acquisition](https://delinea.com/news/delinea-acquires-strongdm-to-secure-ai-with-continuous-authorization) (2026-03-05); [A PAM Leader in the 2026 Magic Quadrant](https://delinea.com/blog/pam-leader-in-2026-gartner-magic-quadrant) (October 2026); [Market Guide for Guardian Agents](https://delinea.com/news/delinea-recognized-in-gartner-market-guide-for-guardian-agents) (2026-04-16); [MCP Server](https://delinea.com/news/delinea-mcp-server-to-provide-secure-credential-access-for-ai-agents) (2025-09-23)
- BeyondTrust, through others: [Intelligent CISO on AI Agent Security and the Phantom Labs research](https://www.intelligentciso.com/2026/10/29/beyondtrust-research-reveals-growing-security-risks-from-autonomous-ai-agents/) (2026-10-29); [newswire copy of the Magic Quadrant release](https://www.manilatimes.net/2026/10/26/tmt-newswire/globenewswire/beyondtrust-named-a-leader-in-2026-gartner-magic-quadrant-for-privileged-access-management-for-eighth-consecutive-report-positioned-highest-for-ability-to-execute/2454233/amp) (2026-10-26)
- Saviynt: [FinTech Global on Identity Security for AI](https://fintech.global/2026/03/25/saviynt-closes-ai-identity-gap-with-new-platform/) (2026-03-25); [Saviynt on the 2026 Magic Quadrant](https://saviynt.com/blog/saviynt-2026-gartner-mq-pam) (2026-10-26)
- The quadrant: [Consilien's summary](https://consilien.com/news/gartner-magic-quadrant-pam) (updated 2026-11-05), a third party; the Challenger and Niche placements are its reading of another vendor's description, not Gartner's text
- Palo Alto Networks: the pages listed in the [Idira note](PAMvMCP-RESEARCH-IDIRA-2026-11.md)

Read only as search-result summaries (the pages did not load, or were not opened):

- BeyondTrust: [AI Agent Security generally available](https://www.beyondtrust.com/press/ai-agent-security-general-availability), [NHI Governance](https://www.beyondtrust.com/products/nhi-governance), [the newswire release of 2026-10-21](https://www.globenewswire.com/news-release/2026/10/21/3385607/0/en/phantom-labs-research-shows-ai-agents-are-acting-beyond-intent-beyondtrust-ai-agent-security-now-available-stops-them.html), [Black Hat coverage](https://securityboulevard.com/2026/08/beyondtrust-extends-pathfinder-to-ai-agents-and-other-nonhuman-identities/)
- One Identity: [Safeguard 9.0](https://securityboulevard.com/2026/11/news-alert-one-identity-updates-safeguard-to-strengthen-privileged-access-management/), [its Magic Quadrant post](https://www.oneidentity.com/blog/one-identity-named-a-challenger-in-the-2026-gartner%EF%B8%8E-magic-quadrant%EF%B8%8E-for-privileged-access-management/)

The BeyondTrust rows marked "read 2026-10-22" rest on the sources listed at the foot of
[ROADMAP.md](../../docs/history/PAMvMCP-ROADMAP.md), read when the earlier plan was written.
