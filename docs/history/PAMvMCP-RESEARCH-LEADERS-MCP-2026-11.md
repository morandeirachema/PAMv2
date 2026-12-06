# Research note: the PAM leaders and the MCP standards, late November 2026

> **A dated snapshot, not a living document.** Read on 2026-11-30, two days after
> [RESEARCH-IDIRA-2026-11.md](PAMvMCP-RESEARCH-IDIRA-2026-11.md) and
> [RESEARCH-PAM-AI-2026-11.md](PAMvMCP-RESEARCH-PAM-AI-2026-11.md), whose findings became Phases 45–53.
> It covers what those two notes did not: anything the vendors released since, what they had
> released that the notes missed, and the standards PAMvMCP speaks or could. The phases it led to
> are in [ROADMAP.md](../../docs/history/PAMvMCP-ROADMAP.md), "The next run: Phases 55–61". It is not kept in step with
> the code or the vendors.

## TL;DR

- **No vendor shipped anything new for AI agents between 2026-11-28 and 2026-11-30.** The newest
  dated items are still Idira's post on session revocation (2026-11-19) and BeyondTrust's AI Agent
  Security for Windows and macOS (2026-10-21). Delinea's newest is still runtime authorization
  (2026-07-29); a trade article of 2026-11-28 reports that same launch.
- **Missed by the earlier note:** Saviynt's *Intent-Aware Runtime Authorization* (2026-06-15). It
  judges an agent's actions "based on identity, context, policy, and intent" and blocks those
  outside "approved boundaries". The release does not say how intent is captured. Palo Alto
  Networks bought Koi, an *agentic endpoint security* company (announced 2026-02-17, closed
  2026-04-14), for Prisma AIRS and Cortex XDR.
- **The largest change is in the protocol, not in a product.** The MCP revision **2026-07-28**
  makes MCP stateless: protocol sessions and the `Mcp-Session-Id` header are removed, so is the
  `initialize` handshake, and every request carries its protocol version and the client's
  capabilities in `_meta`. A client of that revision "fails" against a server of an earlier one.
  On authorization, Dynamic Client Registration is deprecated in favour of Client ID Metadata
  Documents, and a client MUST check the `iss` of an authorization response (RFC 9207) before
  redeeming the code.
- **A standard for "end that session now"**: the OpenID Shared Signals Framework, with its CAEP
  (session revoked, credential changed) and RISC (account disabled) profiles, has been Final since
  August or September 2025 (sources differ). It is the interoperable form of Idira's automatic
  revocation.
- **Set against PAMvMCP**: its front door, its runs and its gateway's client are built on MCP
  sessions and `initialize`, so the stateless revision comes first. After it:
  - the OAuth client side of the same revision;
  - the shared signals, and a stop for one run;
  - approving a plan once rather than each call;
  - an activity map and least privilege from the record;
  - per-call credentials for Kubernetes and SQL Server.

  Each of these answers something a leader claims, as the table at the end shows.
- **How far to trust this note**: the MCP pages were read in full and are quoted. The vendor
  items are the vendors describing themselves, read from press releases, or from search summaries
  where marked. No page states how a vendor's control is implemented.

## What is new, or was missed

| Date (2026) | Who | What | Read from |
|---|---|---|---|
| Feb 17, closed Apr 14 | Palo Alto Networks | Intent to acquire, then acquisition of, Koi, "the pioneer of Agentic Endpoint Security"; Koi's technology to go into Prisma AIRS and a new Cortex XDR module for "the unmanaged AI software ecosystem" | press releases, search summaries |
| Jun 15 | Saviynt | *Intent-Aware Runtime Authorization* (IARA) on its Agent Access Gateway: "evaluates AI agent actions in real time based on identity, context, policy, and intent"; "If an action falls outside approved boundaries, Saviynt can block it and generate an audit event at runtime". Example: a sales agent allowed to read CRM data that tries to export customer records. Also: "determine who an AI agent acts for" (independently, for a human, or through another agent); biometric and liveness checks for human identity | the press release as republished by iTWire (2026-06-16), read in full |
| Jul 9 → autumn | BeyondTrust | *NHI Governance* (ownership, least privilege, retiring stale and orphaned identities, AI agents included), planned for general availability in the US in autumn 2026; in early access since August. No general-availability announcement found by 2026-11-30 | press releases, search summaries |
| Nov 28 | Delinea | A trade article reports "new runtime authorisation capabilities for AI agents"; its content is the 2026-07-29 release | search summary |
| — | One Identity | Nothing new for AI agents found | search |

None of the pages says how "intent" is established (Saviynt), how runtime revocation is
triggered beyond "runtime sensors" (Idira, from the earlier note), or what the control point is
(Delinea).

## The standards

### MCP, revision 2026-07-28

Read in full from modelcontextprotocol.io: the changelog, the transports overview, Streamable
HTTP, versioning and compatibility, authorization, and client registration. None of the pages
shows a date beyond the revision's name.

**Transport and lifecycle** (the changelog's major changes 1–4):
- "Remove protocol-level sessions and the `Mcp-Session-Id` header from the Streamable HTTP
  transport. List endpoints (`tools/list`, `resources/list`, `prompts/list`) no longer vary
  per-connection." Cross-call state: "explicit, server-minted handles passed as ordinary tool
  arguments".
- "Make MCP stateless: remove the `initialize`/`notifications/initialized` handshake." Every
  request carries `io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities` in `_meta`; clients SHOULD send `clientInfo`, and
  servers SHOULD return `serverInfo` in each result's `_meta`.
- "Servers MUST implement `server/discover`", advertising their versions, capabilities and
  identity. `subscriptions/listen` replaces the HTTP GET stream.
- Every POST MUST carry `MCP-Protocol-Version`, and it MUST match the body's
  `_meta.protocolVersion`, or the server answers 400 `HeaderMismatch`. An unsupported version is
  400 `UnsupportedProtocolVersionError`.
- Servers "MUST validate the `Origin` header on all incoming connections".
- **Compatibility.** "A dual-era server selects its behavior from how the client opens": a request
  with the modern `_meta` is served statelessly, and an `initialize` selects the legacy semantics
  for that session. It "MAY serve both eras concurrently on the same endpoint". A modern client
  against a legacy server "Fails", and so does a legacy client against a modern-only server.

**Authorization** (client side):
- Registration order: pre-registration, then Client ID Metadata Documents when the authorization
  server advertises `client_id_metadata_document_supported`, then Dynamic Client Registration,
  which "is deprecated as of protocol version `2026-07-28`" and stays at least twelve months.
- A CIMD `client_id` is an https URL with a path. The document MUST include `client_id`,
  `client_name` and `redirect_uris`, and the `client_id` in it must equal its URL. A client MAY
  authenticate with `private_key_jwt`.
- Clients "MUST apply the validation in RFC 9207 Section 2.4 before transmitting the
  authorization code to any token endpoint". They must record the issuer with the state, compare
  a present `iss` whether or not the server advertises it, and reject a missing one where it is
  advertised. On a mismatch they "MUST NOT act on or display `error`, `error_description`, or
  `error_uri`".
- Client credentials are bound to the authorization server that issued them, and MUST NOT be
  reused at another.
- Resource indicators are a MUST; a scope challenge is authoritative for the current operation.

**Enterprise-Managed Authorization** (ID-JAG) is not in the core revision. It is an extension in
a separate repository; third-party trackers call it stable since June 2026 (not checked at the
source).

### Shared Signals Framework, CAEP and RISC

The OpenID Foundation finalized SSF 1.0, CAEP 1.0 and RISC 1.0 in 2025. CAEP defines, among
others, `session-revoked` and `credential-change`; RISC defines `account-disabled`,
`account-enabled` and `account-purged`. A transmitter (typically the identity provider) sends
signed Security Event Tokens (RFC 8417) to a receiver, pushed (RFC 8935) or polled (RFC 8936). A
CAEP interoperability profile was in public review in 2026 and its review was restarted, so it is
not final. No binding specific to AI agents was found. Read from the OpenID Foundation's press
release and search summaries.

## Set against PAMvMCP

| What a leader or a standard has | PAMvMCP today | Phase |
|---|---|---|
| MCP 2026-07-28: stateless requests, `_meta`, `server/discover`, dual-era servers | A legacy server: `initialize`, `Mcp-Session-Id`, runs keyed by session, a gateway client that initializes | **55** |
| MCP 2026-07-28: CIMD, DCR deprecated, RFC 9207 `iss`, credentials bound to their AS | DCR for every login unless a client is given; no `iss` check | **56** |
| Idira: a session revoked on anomalous behaviour; SSF/CAEP/RISC | A kill switch, a per-agent kill, a stop for one target; nothing ends one run, and nothing listens to the identity provider | **57** |
| Saviynt: actions judged against intent; Idira and Delinea: access scoped to the task, revoked when it ends | `request_access` grants a target for a time; every parked call is decided alone | **58** |
| Idira: an agent activity map; BeyondTrust NHI Governance and Saviynt posture: least privilege, over-privileged access | Runs, risk, access reviews (`grant_unused`, `agent_idle`, …); no map of what each agent uses, and no proposal of the least that would do | **59** |
| Idira: zero standing privilege for databases, SQL Server included; Delinea: ephemeral credentials for servers, databases and Kubernetes | Per-call roles on PostgreSQL and certificates on SSH; a vaulted read-only user on SQL Server; a vaulted long-lived service-account token on Kubernetes | **60** |

Still outside PAMvMCP's design, as in the earlier notes:
- agents on endpoints (BeyondTrust, Koi);
- discovery across cloud and SaaS agent platforms;
- inspection of LLM and agent-to-agent traffic;
- biometric checks of humans.

Enterprise-Managed Authorization would let PAMvMCP obtain an upstream token for a user without
that user's consent in a browser. It needs the user's identity assertion, which PAMvMCP does not
hold, so it is not planned.

## Sources

Read in full:
- MCP 2026-07-28: [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog),
  [transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
  [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http),
  [versioning and compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle),
  [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
  [client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
- Saviynt: [Intent-Aware Runtime Authorization](https://itwire.com/business-it-news/security/saviynt-expands-identity-security-for-ai-solution-with-intent-aware-runtime-authorisation-for-ai-agents) (iTWire, 2026-06-16, the press release)

Read as search summaries:
- Palo Alto Networks: [intent to acquire Koi](https://paloaltonetworks.com/company/press/2026/palo-alto-networks-announces-intent-to-acquire-koi-to-secure-the-agentic-endpoint), [acquisition completed](https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-completes-acquisition-of-koi-to-secure-the-agentic-endpoint)
- BeyondTrust: [NHI Governance](https://www.globenewswire.com/news-release/2026/07/09/3324833/0/en/beyondtrust-extends-privileged-access-leadership-with-release-of-nhi-governance-for-every-non-human-and-ai-identity.html), [Black Hat 2026](https://www.globenewswire.com/news-release/2026/08/03/3337546/0/en/beyondtrust-showcases-the-first-wave-of-native-pathfinder-capabilities-for-every-identity-at-black-hat-usa-2026.html)
- Delinea: [runtime authorization](https://www.globenewswire.com/news-release/2026/07/29/3335183/0/en/delinea-delivers-runtime-authorization-for-ai-agents-the-only-platform-to-enforce-policy-on-actions-before-they-execute.html), [the 2026-11-28 article](https://www.eletimes.ai/delivering-policy-based-runtime-authorization-for-ai-agents)
- OpenID Foundation: [SSF, CAEP and RISC final](https://openid.net/press-release-openid-foundation-finalizes-global-standards-for-real-time-identity-security/), [CAEP 1.0](https://openid.net/specs/openid-caep-1_0.html), [the interoperability profile's review](https://openid.net/public-review-period-for-proposed-openid-caep-interoperbility-profile-final-specification/)
- MCP client registration, secondary: [Aaron Parecki on the 2025-11-25 revision](https://aaronparecki.com/2025/11/25/1/mcp-authorization-spec-update)
