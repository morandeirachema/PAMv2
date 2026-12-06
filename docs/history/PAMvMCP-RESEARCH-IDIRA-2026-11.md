# Research note: what Idira shipped for AI agents, May to November 2026

> **A dated snapshot, not a living document.** Read on 2026-11-28 to decide what PAMvMCP builds
> next. It is not kept in step with the code or with Idira; a later reading gets a file of its own.
> The phases it led to are in [ROADMAP.md](../../docs/history/PAMvMCP-ROADMAP.md), "The next run: Phases 45–48".

## TL;DR

- **Idira** is Palo Alto Networks' identity security platform: the CyberArk estate, rebranded on
  2026-05-12 after the acquisition closed in February. Its part for AI agents is *Secure AI
  Agents*, built around an *Agent Identity Broker* that sits between agents and MCP servers.
- **Since PAMvMCP's plan was benchmarked against it (2026-10-22)** the notable changes are: general
  availability as the agent identity provider of the Prisma AIRS AI Agent Gateway (2026-10-22),
  agents authenticating to the broker with a SPIFFE JWT-SVID or any external JWT (November), and a
  post describing automatic revocation of a session on anomalous behaviour (2026-11-19).
- **Earlier releases the plan had not read**: access policies per MCP tool (2026-08-02), an
  "origin ID" that ties a registered agent to its discovered record (2026-08-24), SPIFFE
  identities for agents on Google's Gemini platform (2026-08-10), and the broker keeping an MCP
  server's OAuth app so audits carry the user (2026-07-13).
- **Set against PAMvMCP**, most of it is already there in another form. Four things are not, and
  became Phases 45–48: approvals usable from a standard MCP client, a stop for one target, the
  human behind a session, and upstreams that need an OAuth login.
- **How far to trust this note**: Palo Alto's blog posts were read in full. Idira's documentation
  site answered 404 to every fetch, so documentation items come from search-result snippets and are
  marked. Everything is the vendor describing itself.

## How it was read

| Source | How | Reliability |
|---|---|---|
| Palo Alto Networks blog posts (ten) | fetched and read in full | the vendor's own claims; dates and feature names as printed |
| Idira documentation (`docs.cyberark.com`): release notes, Secure AI agents pages | every fetch answered 404; read only as search-result snippets | **weakest**: a snippet is a search engine's extract, sometimes a paraphrase; names and dates should be checked on the page |
| Product pages | one loaded, one returned no content | marketing |
| Quarterly results (SEC filing, call transcripts) | search summaries | context only |
| CyberArk community FAQ | 403 to the fetch; search snippet | context only |

No post states a token lifetime, an RFC number for its OAuth use, or a status word such as
"preview" beyond the ones quoted below. Where two sources disagree on a date, the page that was
read in full is used and the disagreement is noted.

## What shipped, by date

| Date (2026) | What | Read from |
|---|---|---|
| May 7 | Enabling an MCP server makes it available to agents through the broker; disabling it cuts agent access at once, until it is enabled again | docs snippet |
| May 12 | Idira launched: one platform for human, machine and agent identities, zero standing privilege as its stated direction | press release |
| May 28 | *Secure Workload Access* (SWA), the SPIFFE-based workload identity service, generally available | docs snippet |
| Jul 13 | Custom remote MCP servers can use the mode in which Idira keeps the MCP server's OAuth app, so audits of registered agents include agent and user identity for every interaction | docs snippet |
| Jul 20 | Each agent is issued a SPIFFE Verifiable Identity Document after attestation; the SPIFFE ID is the subject in the audit log | blog |
| Aug 2 | *Access Policies for MCP Tool Execution*: a policy "ties together the users who can start a session, the agents they operate through, and the specific tools on a particular MCP server" | August update post |
| Aug 10 | *SPIFFE Identities for Google Gemini Enterprise*: SWA issues identities and short-lived tokens to agents on Google's Gemini Enterprise Agent Platform. (A search summary dated this Aug 24; the post itself says Aug 10.) | August update post |
| Aug 24 | *Onboard Discovered Agents Using an Origin ID*: registering an agent with its cloud-native identifier, "such as an AWS ARN or an app ID", merges it with its discovered record | August update post |
| Sep 3 | The Agent Identity Broker "authenticates Claude-built agents" and gives just-in-time access through MCP servers, revoked when the task ends | Claude post |
| Sep 15 | Kubernetes: workloads attest to Idira Secrets Manager for short-lived JWT-SVIDs; developers get namespace-scoped, short-lived cluster credentials; break-glass access with `kubectl exec` session recording; cloud IAM roles mapped to clusters are discovered | Kubernetes post |
| Sep 17 | On-behalf-of delegation flows "to isolate agent actions from human user sessions"; an agent activity map; the agent capabilities named as the identity module of Prisma AIRS 3.0 | modern-PAM post |
| Oct 9 | A standards position: attested workload identity under agent identity, short-lived audience-bound credentials, delegation in which "authority should only narrow", step-up human approval for high-risk actions, "a fast path to disable an agent and its credentials" | standards guide |
| Oct 22 | **Generally available with Prisma AIRS**: Idira as the agent identity provider of the AI Agent Gateway. Each registered agent is issued OAuth 2.1 client credentials for short-lived tokens; policies down to specific tools; audit of who ran what tool, on whose behalf, through which MCP server; *Automatic OAuth App Registration* for MCP servers that support dynamic client registration; zero standing privilege for databases through the Secure Infrastructure Access MCP server | GA post |
| Oct 26 | Named a leader in Gartner's 2026 Magic Quadrant for PAM; the post cites native SPIFFE/SVID support | blog |
| November (one search result says the 11th; not confirmed) | Autonomous agents authenticate to the broker with a JWT-SVID issued by SWA, or with any external JWT validated by a Secrets Manager authenticator; X.509 SVIDs are not supported | docs snippets |
| Nov 16 | Support, learning and community portals move to Palo Alto Networks' own. Not a product change | FAQ snippet |
| Nov 19 | "Continuous Session Monitoring and Revocation": when runtime sensors detect prompt manipulation, data scraping or unauthorized MCP calls, the broker revokes the short-lived credential and ends the session; the AI Gateway inspects LLM, MCP and agent-to-agent traffic | "not SSO" post |
| undated | The Secure Infrastructure Access MCP server covers SQL Server beside PostgreSQL; enabling, disabling and deleting MCP servers is reserved to a *Secure AI Admin*, while an *AI Builder* registers a server and needs an administrator to activate it; an "Unmanaged AI agent" risk is raised for an agent found by the Azure scanner, the AWS scanner or the external API and not registered; the activity map covers 90 days, is refreshed every 24 hours and is in early access | docs snippets |

**Announced, not shipped** (GA post, 2026-10-22): SPIFFE identities and identity management
native to AWS ("coming soon"); zero standing privilege for cloud providers ("coming soon");
*Developer Credential Protection*, to shield personal access tokens and API keys in tools such as
Cursor and Claude Code (future tense).

**Context**: Palo Alto Networks reported its first fiscal quarter of 2027 on 2026-11-18; the call
gave Idira's growth as 23% year over year on a pro forma basis. No Idira product announcement
dated after 2026-11-19 was found.

## How it works, as described

- **Identity.** An agent is registered in a central repository with an owner and its tools. It
  authenticates to the broker with OAuth 2.1 client credentials, a SPIFFE JWT-SVID, or an external
  JWT. The posts insist that an agent must not inherit a human's credentials.
- **The broker.** It sits between agents and MCP servers as the point where identity and policy
  are enforced. It holds the secrets and tokens and injects them at run time, so the model and the
  prompt never see them. With Prisma AIRS, the AI Gateway is the enforcement point and Idira the
  identity provider.
- **MCP servers.** A server's connection mode is chosen when it is registered and cannot be
  changed. In the recommended mode Idira is the OAuth client of the MCP server and obtains its
  tokens for the agent, which is what makes agent and user visible in the audit; a pass-through
  mode gives weaker audit detail. (Docs snippets.)
- **Policy.** Users, agents and specific tools on a specific MCP server, tied together in one
  policy. Access is described as granted per task and revoked when the task ends.
- **Audit.** Who ran which tool, on whose behalf, through which MCP server; the agent and, where
  there is one, the human.
- **Stops.** An MCP server can be disabled. A session is revoked automatically on anomalous
  behaviour. No post describes a manual kill switch for one agent, though the product page claims
  the broker can cut off an agent that goes rogue.

## Set against PAMvMCP

| Idira | PAMvMCP | Phase |
|---|---|---|
| Policies down to a tool on an MCP server | Policy over the caller, the tool and its arguments; first match wins, implicit deny | 2 |
| Credentials held by the broker and injected at run time | The vault; the plaintext exists only inside a tool's `Execute`; results are scrubbed | 1, 3, 21 |
| Agents authenticate with a SPIFFE JWT-SVID or an external JWT; X.509 SVIDs unsupported | Workload identity: tokens from trusted issuers, SPIFFE JWT-SVIDs among them; no X.509 SVIDs either | 26 |
| OAuth 2.1 client credentials issued to each agent | PAMvMCP is an OAuth 2.1 protected resource and issues nothing; it accepts tokens from issuers it is told to trust | 28 |
| Delegation in which authority only narrows | Delegation chains: a child gets a subset of its parent's tools, for less time, and needs every grant in the chain | 31 |
| Step-up human approval for high-risk actions | `require_approval`, four-eyes, signed decision links | 4, 38 |
| A session revoked automatically on anomalous behaviour | A risk score read from the record, and suspension at a threshold; rule-based, with no runtime sensors | 24 |
| An "immutable audit trail" tying an action to an agent and a human | A hash-chained trail with a signed head, and evidence packs verified offline | 2, 43 |
| Zero standing privilege for databases | Ephemeral roles on PostgreSQL; on SQL Server a read-only user, not a per-call login | 35, 42 |
| Discovery of unmanaged agents; origin IDs | Kubernetes discovery of labelled workloads only | 37 |
| Short-lived tokens toward upstreams | Tokens minted from a vaulted OAuth client secret | 27 |
| An MCP server disabled and enabled again | A global kill switch and a per-agent kill; no stop for one target short of deleting it | **46** |
| A policy naming the users who may start a session; audits carrying the user | `on_behalf_of` is the agent's fixed owner; the human of a session is unknown | **47** |
| The broker as OAuth client of the MCP server; registration by DCR | Bearer, header or client credentials only; a server that needs a user's login cannot be fronted | **48** |

Phase 45 does not come from Idira. It came from connecting a standard MCP client to PAMvMCP:
collecting an approved call's result is the JSON-RPC method `broker/resume`, a client gives its
model the tools a server lists and not its methods, and so from Claude Code or any other standard
client only `allow` rules are usable.

**Not planned**, and why: cloud discovery scanners and origin IDs, protection of developer tokens
on endpoints, and inspection of agent-to-agent traffic need an estate PAMvMCP does not have (the
same reason the earlier plan left out SaaS discovery and endpoint agents). An activity map over
the chain and per-call logins on SQL Server are possible and were left for later.

## Sources

Read in full:

- [Idira Platform Updates (August 2026): What Shipped for Machine and AI Agent Identity](https://www.paloaltonetworks.com/blog/identity-security/machine-agentic-identity-updates-august-2026/), 2026-09-30
- [Idira Agent Identity Security Now GA for Prisma AIRS](https://www.paloaltonetworks.com/blog/identity-security/idira-agent-identity-security-now-ga-for-prisma-airs/), 2026-10-22
- [Scale Enterprise Agentic AI Securely With Idira and Claude](https://www.paloaltonetworks.com/blog/identity-security/securing-claude-ai-agents-idira/), 2026-09-03
- [AI Agents Need Strong Privilege Control, Not SSO](https://www.paloaltonetworks.com/blog/identity-security/agentic-identity-security-privilege-control-vs-sso/), 2026-11-19
- [Resolving the AI Agent Identity Crisis: Many Standards, One Direction](https://www.paloaltonetworks.com/blog/identity-security/ai-agent-identity-security-standards-guide/), 2026-10-09
- [Securing Machine and Agentic Identities: The Next Frontier of Modern PAM](https://www.paloaltonetworks.com/blog/identity-security/securing-machine-agentic-identities-modern-pam/), 2026-09-17
- [Why Cryptographically Verifiable SPIFFE Identity is Key to Scaling AI Agents](https://www.paloaltonetworks.com/blog/identity-security/ai-agent-security-spiffe-machine-identity/), 2026-07-20
- [Secure Human, Machine, and AI Identities in Kubernetes with Idira](https://www.paloaltonetworks.com/blog/identity-security/zero-standing-privilege-managed-kubernetes/), 2026-09-15
- [Palo Alto Networks Named a Leader in the 2026 Gartner Magic Quadrant for Privileged Access Management](https://www.paloaltonetworks.com/blog/2026/10/palo-alto-networks-named-a-leader-in-the-2026-gartner-magic-quadrant-for-privileged-access-management/), 2026-10-26
- [A Defining Moment in Identity Security](https://www.paloaltonetworks.com/blog/2026/06/a-defining-moment-in-identity-security/), 2026-06-30 (a partner post; no features)
- [Agent Identity Security](https://www.paloaltonetworks.com/ai-security/agent-identity-security), product page
- [Idira Platform Updates 2026](https://softprom.com/idira-machine-ai-agent-identity-2026), a distributor's summary of the August post

Read only as search-result snippets (the pages did not load):

- [Idira Docs: What's new](https://docs.cyberark.com/whats-new/latest/en/)
- [Idira Docs: Secure AI agents support and scope](https://docs.cyberark.com/manage/latest/en/content/secureai/scope.htm)
- [Idira Docs: Secure AI agents with SPIFFE identity](https://docs.cyberark.com/manage/latest/en/content/secureai/spiffe-agent-identity.htm)
- [Secrets Manager SaaS: What's new](https://docs.cyberark.com/secrets-manager-saas/latest/en/content/conjurcloud/whatsnew.htm)
- [CyberArk is now Idira: Frequently Asked Questions](https://community.cyberark.com/s/article/CyberArk-is-now-Idira-Frequently-Asked-Questions)
- [Palo Alto Networks fiscal Q1 2027 earnings release](https://www.sec.gov/Archives/edgar/data/0001327567/000132756726000030/ex991q127earningsrelease.htm) and the [call transcript](https://www.fool.com/earnings/call-transcripts/2026/11/19/palo-alto-panw-q1-2027-earnings-call-transcript/)

For the standard-client finding: [Claude Code: Connect to MCP servers](https://code.claude.com/docs/en/mcp),
and `internal/api/mcp_handlers.go` (`broker/resume` and `broker/withdraw` are methods of the
dispatcher, not registered tools).
