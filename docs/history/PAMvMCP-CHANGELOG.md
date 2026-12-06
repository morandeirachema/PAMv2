# Changelog

> 🧭 **A record, kept as it was written.** PAMvMCP became the agent broker of
> [PAMv2](../README.md) on 2026-12-04. This file is what PAMvMCP released, v0.1.0 to v0.1.70;
> each release's tag is in the PAMv2 repository under the `pamvmcp/` prefix. Changes since then
> are in [PAMv2's changelog](../../CHANGELOG.md).

All notable changes to PAMvMCP. The per-phase history lives in [ROADMAP.md](PAMvMCP-ROADMAP.md).

## v0.1.70 — 2026-12-01

- Phase 69: the eighth review, of Phases 62–68. Four findings, one commit each
  ([docs/SECURITY-GAPS.md](../../agentbroker/docs/SECURITY-GAPS.md)).
- G75: a call nobody could judge (the external decision point gave no answer; policy's state
  across calls was unavailable) is recorded as `broker.tool_call.stopped`, not as the agent's
  failure. An outage on the operator's side no longer raises agents' risk scores, so it no
  longer suspends them.
- G76: a missing per-user login is recognised by PAMvMCP's own finding, not by the text of a
  call's reason, which an upstream's error message could imitate.
- G77: the fetch guard treats five IPv6 ranges as reserved: site-local, local-use NAT64,
  IPv4-compatible, Teredo and discard-only.
- G78: a proof of possession is held to an address PAMvMCP knows, never to the request's
  `Host` header. New setting `PAM_MCP_URL`, the MCP endpoint as agents reach it.
- **Behaviour change (G78):** a deployment that binds agents to a key (`dpop`), is reached by
  a name, and sets neither `PAM_OAUTH_RESOURCE` nor `PAM_MCP_URL` must set `PAM_MCP_URL`;
  until then its bound agents are refused, and the trail says so.
- **Behaviour change (G75):** an approved call that cannot be judged when it comes to run ends
  `failed`, not `denied`.
- No migration (`0053` unused).

## v0.1.69 — 2026-12-01

- Phase 68: an external decision point.
- `PAM_AUTHZEN_URL` names a policy decision point of the OpenID AuthZEN Authorization API 1.0.
  Every call PAMvMCP's own policy does not deny is evaluated there as well, shaped as the
  AuthZEN MCP binding shapes a `tools/call`, and both must permit.
- It can only refuse: it is never asked about a call policy denies, its permit never replaces
  an approval, and anything that is not a `200` with a boolean decision for that request
  refuses the call. There is no fail-open setting.
- It is asked at the first judgement, for a plan and each of its steps, and again when an
  approved call is about to run. A what-if asks nobody.
- The call's chain rows carry `pdp:permit` or `pdp:deny` and the question's id. New actions
  `policy.pdp_denied` (with the decision point's reason for an administrator, which the agent
  never reads) and `policy.pdp_unreachable` (alerted once a minute).
- New settings: `PAM_AUTHZEN_URL`, `PAM_AUTHZEN_TOKEN_FILE`, `PAM_AUTHZEN_CA`,
  `PAM_AUTHZEN_TIMEOUT_MS`, `PAM_AUTHZEN_SEND_ARGS` (arguments are not sent by default).
- No migration (`0052` unused). Off unless the URL is set.

## v0.1.68 — 2026-12-01

- Phase 67: approvals on the approver's phone.
- An issuer that declares `signin: {backchannel: {…}}` offers OpenID Client-Initiated
  Backchannel Authentication (CIBA Core 1.0, poll mode) to PAMvMCP's sign-in client. A parked
  call is then also put to the humans who may decide it, each on their own authenticator, and
  a completed authentication is that human's approval, taken through the same decision path as
  the console and recorded `via:backchannel`.
- Who is asked is who a decision link would go to, and only a human who has proven a subject
  at that issuer by signing in. That subject is the hint; the answer counts only if the
  provider's ID token names it.
- A refusal on the device, a lapse or a provider failure ends that one question and decides
  nothing: the call waits on for the console. It is not a denial.
- One question at a time per approver; never a plan; never longer than the call; nothing asked
  or redeemed under the kill switch; an authentication completed after the call left the queue
  is never read.
- New actions `approval.backchannel_asked`, `approval.backchannel_ended`,
  `approval.backchannel_refused`. `GET /api/approvals` shows `asked`.
- Migration `0051_backchannel`. No environment variable.
- Built from the specification and one provider's documentation; not yet run against a real
  identity provider.

## v0.1.67 — 2026-12-01

- Phase 66: parked calls as MCP Tasks, and a missing login as a URL.
- A client of MCP 2026-07-28 that declares the Tasks extension
  (`io.modelcontextprotocol/tasks`, SEP-2663) gets a call a rule sends to a human, or a plan,
  as a task: `resultType: "task"`, then `tasks/get` until a human has decided and
  `tasks/cancel` to withdraw it. The result is the call's own, delivered once; a denial
  completes with `isError`. `server/discover` advertises the extension.
- A task is the parked call: no new state, the same queue, four-eyes, window and record. Its
  id is the call's resume token, useless to another subject. The decision never travels
  through the task.
- A client that did not declare the extension gets `pending_approval` and `collect_result`
  as before, and `-32021` from a task method.
- A client that declared URL-mode elicitation is answered `input_required`, with the address
  of PAMvMCP's console, when a call fails because the session's user has no login on a
  per-user target; recorded as `oauth.login_elicited`. The URL names no user and carries no
  state.
- No migration (`0050` unused).

## v0.1.66 — 2026-12-01

- Phase 65: credentials that are not bearers (DPoP, RFC 9449).
- An agent can be bound to a private key it never sends: `"dpop": {"required": true, "jwk": …}`
  (or `"jkt"`) on `POST /api/agents`, and `POST /api/agents/{id}/dpop` for an agent that
  exists. Every request of a bound agent arrives as `Authorization: DPoP <credential>` with a
  `DPoP` proof: signed by that key, for this method, this URL and this credential, made within
  a minute, used once on any replica. The key alone, the key as a bearer, another key's proof,
  a proof for another request and a replayed one are the opaque 401.
- **Behaviour change.** A token that carries `cnf.jkt` is accepted only with a proof of that
  key, whatever the agent was registered as; a token whose `cnf` binds it by anything else is
  refused.
- An agent bound to an issuer registers `{"dpop": {"required": true}}` and proves the key its
  token names; such an agent is refused a token that names none. A delegated bearer for a
  child registered with a key is the child's to prove.
- `caller.proof` in policy (`dpop` or `none`); `proof:dpop` on every row of a proven call; a
  parked call judged as proven when it is decided; `proof` on `POST /api/policy/evaluate`.
- `auth.dpop_refused` under the agent, alerted, at most once a minute per agent.
- A proof's `htu` is `PAM_OAUTH_RESOURCE` when set, else the URL the request arrived at: set it
  behind a proxy.
- Opt-in: an agent that is not bound is a bearer as before.
- Migration `0049_dpop`.

## v0.1.65 — 2026-12-01

- Phase 64: policy across calls. Each addition narrows; none widens a rule.
- `after: {tool, same: run|user, within_minutes}` on a `deny` or `require_approval` rule:
  separation of duties. The rule matches only when a call of that tool ran in the same run, or
  for the same person, within the window; the audit chain is read to decide, and a chain that
  cannot be read denies the call.
- `monitor: true`: a rule on trial. A match is recorded (`policy.monitor_matched`) and alerted
  with what the rule would have done, and the call meets the verdict of the rules after it.
- `budget: {calls, per_minutes, of: rule|tool}` on an `allow` rule, per agent, beside the
  per-agent limits: counted and bounded in one step on every replica; the call past it is
  denied (`policy.budget_exhausted`, alerted).
- A `taint:` section in the policy file: `untrusted` tools (and every upstream tool not listed
  as `trusted`) taint the run that executes them (`run.tainted`); from then on that run's
  calls to `privileged` tools, and `delegate`, wait for the section's `approvers` whatever rule
  allowed them. `caller.run_tainted` in policy; `tainted` on `GET /api/runs/{session}`.
- `POST /api/policy/evaluate` takes `session` and answers `monitored`, `tainted` and `budget`;
  the rehearsal judges each recorded call against the record as it stood when it was made;
  the proposed least policy carries all of the above unchanged.
- Without any of these in the policy file nothing changes.
- Migration `0048_across_calls`.

## v0.1.64 — 2026-12-01

- Phase 63: fetches that cannot be turned inward.
- An OAuth login's server-named fetches (the resource metadata an upstream's 401 names, the
  authorization server the resource names, that server's token, registration and revocation
  endpoints) no longer reach inside the operator's network on a server's word. Each host is
  resolved; a loopback, private, link-local, unique-local, shared or reserved address (or an
  IPv4 one written as IPv6) is refused before any connection, and a name with one such answer
  is refused whole; the connection is made to the address that was checked. Reached all the
  same: the target's own host, the target's own private network, and hosts listed in the new
  `PAM_OAUTH_PRIVATE_HOSTS`.
- **Behaviour change.** A login whose authorization server is on another private network than
  its target, or behind a name that resolves to loopback or link-local, now needs that host in
  `PAM_OAUTH_PRIVATE_HOSTS`; the start says so (`502`, `netguard: …`).
- **Behaviour change.** The authorization endpoint must be https (http only on a loopback
  host), also with `PAM_UPSTREAM_ALLOW_HTTP`.
- A step-up's rows say which scopes it adds: `scope_had:` and `scope_added:` on
  `oauth.login_started`, and what the consent granted beyond the old login on
  `oauth.login_completed`.
- `oauth_client` credentials may authenticate with a key instead of a secret:
  `{"auth":"private_key_jwt","issuer":…}` and no `secret`. Each mint presents an assertion
  signed with the client key in custody; the vault holds no client secret for the row.
  Migration `0047_client_auth`.

## v0.1.63 — 2026-12-01

- Phase 62: tokens read exactly.
- Only an access token is a bearer. At the front door a token's `typ`, when it states one, must
  be `JWT`, `JOSE` or `at+jwt`; every other type an issuer signs (`secevent+jwt`, `wit+jwt`,
  `wpt+jwt`, `txntoken+jwt`, `oauth-id-jag+jwt`, `client-authentication+jwt`, a logout token,
  a DPoP proof, anything not on the list) is refused whatever its signature. A token whose
  header carries `crit` is refused as a bearer, an ID token or a SET.
- **Behaviour change.** A token from an issuer not declared `delegation: user` that carries an
  `act` claim is now refused: it says somebody other than its subject presents it.
- An agent named at another issuer: where a person's token names its actor's issuer
  (`act.iss`, the OAuth actor profile), the agent is bound by issuer, actor issuer and client
  together (`identity.actor_issuer` on `POST /api/agents`). The same name at the token's own
  issuer is another agent, and each is revoked by the Shared Signals of the issuer it is a
  subject of.
- The actors a token passed through before the agent (`act` nested in `act`) are on every row
  of the call as `actors:`, after `user:`: a JSON list, most recent first. A parked call and
  a delegation carry them. Never a policy input; `may_act` is not read. More than eight
  actors, or a list over 1024 bytes, refuses the token.
- SPIFFE bundles: an issuer declared `spiffe: {trust_domain}` takes its keys from the trust
  domain's bundle (only `jwt-svid` keys with a key id, re-read by the bundle's refresh hint
  within one to five minutes) and its tokens are JWT-SVIDs (RS256 or ES256, a named key, a
  SPIFFE ID of that domain as `sub`, `iss` optional). No OIDC discovery provider is needed.
- Gap G74 (found building this phase): keys fetched from an issuer are fetched again once five
  minutes old, so a signing key its issuer withdrew stops verifying; a key set published
  empty refuses every token; one that cannot be read leaves the last keys in force.
- Entra agent users are not handled yet: Microsoft's documentation still names no claim that
  tells an agent's own user account from a person's.
- Migration `0046_actors`.

## v0.1.62 — 2026-12-01

- Phase 61: the review of Phases 55–60, one commit each (G69–G73).
- G69: `collect_result` and `withdraw_call` renew the run they are made in: a modern client's
  plan is no longer stranded while it waits for its approver.
- G70: a SQL Server login a failed creation half made keeps its record until it is dropped.
- G71: a parked call and a plan's step are held to the version of the tool they were asked
  against (an upstream tool's pin). A re-pin inherits no approval: the decision is refused, and
  the step parks for a human again. Migration `0045_tool_version`.
- G72: the sweep records and alerts a left-behind login it cannot drop, at the third attempt.
- G73: the chain row of a collection names its call's argument digest.
- The shipped deny lists refuse reading private keys and cloud and tool credential files.
- The 2026 incidents replayed as tests; the threat model remapped to the OWASP LLM Top 10 for
  2026, the Agentic Top 10, the MCP Top 10 and MITRE ATLAS's agent techniques.

## v0.1.61 — 2026-12-01

- Phase 60: no standing credential for Kubernetes or SQL Server.
- `k8s_token_request` credentials on k8s targets: the vault holds a minting service account's
  token. Each call runs on a token TokenRequest mints for the service account named in
  `template` (`namespace/name`), for ten minutes, recorded as `k8s.token_issued` (with the
  token's `jti`) before it is used, and never stored. The minting token never reaches a call.
  The example RBAC gains the minter's Role.
- `ephemeral_role` credentials on mssql targets: each `db_query` runs as a login minted for it
  in the template role and dropped after, recorded as a pending drop before it is made. A drop
  that fails is recorded, alerted and retried by a sweep until the login is gone
  (`db.login_dropped`); `read_only` on a minted login runs with its own rights.
- The k8s tools' `username` takes a service account as `namespace/name` too.
- Migration `0044_pending_drops`.

## v0.1.60 — 2026-12-01

- Phase 59: what each agent uses, and the least that would do.
- The activity map, `GET /api/activity?since=&until=` (`read_audit`), from the chain on every
  read:
  - each call once, per person, target, tool, rule and outcome, with approvals, plan steps and
    the last use;
  - every live agent with what it may call, what it did not, and a privilege class (`highest`,
    `high`, `undetermined`, `low`) from what it can reach.

  Console menu 16; admin MCP `pam___activity`.
- `GET /api/activity/policy`: the narrowest policy that would have allowed what the period
  recorded, written from the policy in force and never wider than it, rehearsed on the same
  record and never applied. Access reviews gain `rule_unmatched` and `tool_unused`.
- `agent.first_use`: an agent's first call of a tool on a target, past a seven-day learning
  period, recorded, scored (weight 2) and an OCSF finding; usage kept in `agent_usage`.
- Idle agents: `agent.idle` past `PAM_AGENT_IDLE_NOTICE_DAYS` (default 60), disabled past
  `PAM_AGENT_IDLE_DISABLE_DAYS` (default off), once per stretch, never against a human's enable.
- `upstream.call` names the credentials that served it (`credentials:`).
- `deploy/detections/`: Sigma rules for the OCSF stream, held to the audit vocabulary by a test.
- Migration `0043_activity`.

## v0.1.59 — 2026-12-01

- Phase 58: approve the plan, not each call.
- `request_plan {purpose, minutes, steps: [{tool, args}]}`, the fifteenth native tool: at most
  20 steps and 120 minutes.
  - Every step is judged as its call would be, at once. A step its tool, its delegation or policy
    refuses refuses the plan; a step policy allows needs nothing.
  - The steps that need a human are parked as one approval, for a group every one of them accepts
    (none: the plan is refused), with four-eyes, decision links and the card as for a call. The
    queue (`plan`), the card and the link's page show every step and which of them it covers.
  - Approved, the plan opens for its minutes. A call by the same agent in the same run, whose
    tool, canonical arguments, rule and that rule's approver groups equal an unspent step, runs
    once under the approver's name without parking. Its rows name the step
    (`plan:"<plan>#<n>"`).
  - It ends with its window, with a stop of its run, or when its agent hands `withdraw_call` the
    plan's resume token, also after collecting (`broker.plan.ended`).
- Policy is asked again whenever an approved call runs, of the agent as the registry now
  describes it. A rule now denying the call, or wanting approvers the decider is not one of, wins
  over the approval (`denied`, after `approval.granted`); a plan is judged again whole.
- `caller.purpose` in policy: the purpose an administrator registered for the agent. The queue
  (`agent_purpose`), the card and the link's page show it beside each call; a plan's own purpose
  is shown quoted, as the agent's words.
- Migration `0042_plans`.
- Fix: a SIEM exporter stopped while it renewed its lease now frees it. The database may commit
  a lease write whose client was cancelled; the exporter recognises the lease as its own by its
  nonce and releases it, instead of leaving it held until expiry and delaying the next replica's
  takeover by that long.
- Roadmap: a deep reading of the PAM Leaders, the identity providers and the agent standards
  (`docs/RESEARCH-GATEWAYS-STANDARDS-2026-11.md`) amends the planned Phases 58, 59 and 61. It
  adds re-evaluation of policy when an approved call runs and the agent's purpose in policy
  (58), governance signals (59), and the threat model's remap and incident probes (61). It
  plans Phases 62–69:
  - tokens read exactly;
  - server-side fetches that cannot be turned inward;
  - policy across calls;
  - DPoP-bound agent credentials;
  - parked calls as MCP Tasks;
  - approvals over CIBA;
  - an AuthZEN decision point;
  - the run's review.

## v0.1.58 — 2026-11-30

- Phase 57: ending a session from outside.
- A stop for one run. `POST /api/runs/{run}/stop {reason}` (approvers and administrators):
  - the run's calls are refused first thing, as an operator's stop (`broker.tool_call.stopped`,
    no risk);
  - its parked calls are withdrawn, and what it was owed collects nothing;
  - the delegations it minted are revoked with everything below them.

  A modern run stays stopped as long as its credential keys it. `GET /api/runs` lists each stop,
  and the stop is recorded and alerted (`run.stopped`). A stop the trail cannot record is taken
  back (503).
- An OpenID Shared Signals receiver at `POST /api/signals` (RFC 8935 push of RFC 8417 SETs), for
  issuers that declare `signals:` in the issuers file.
  - Each SET is verified by that issuer's keys, typed `secevent+jwt`, held to `PAM_PUBLIC_URL`
    (or the declared audience), at most 24 hours old, and acted on once.
  - CAEP `session-revoked` and `credential-change` refuse the subject's earlier tokens, withdraw
    its parked calls and revoke its delegations.
  - RISC `account-disabled` and `account-purged` refuse the subject (until `account-enabled`, or
    for good) and suspend an agent.
  - Refusals are 400 with RFC 8935 codes. `signal.received` and `signal.refused` are recorded.
  - A SET is never accepted as an access token.
- Migration `0041_run_stop_signals`. Three actions, two routes, no env var.
- Fixes: pgstore's `Reset` (the contract suite's) also empties Phase 55's `modern_runs`; and
  `siem.TestTwoExportersOneLeader` now counts batches where the exporters send them, so it no
  longer fails under load (test only).

## v0.1.57 — 2026-11-30

- Phase 56: an OAuth client by the rules of MCP 2026-07-28.
- PAMvMCP becomes an authorization server's client in the revision's order: a client named by
  hand; the one a start made again keeps, at that server only; its own Client ID Metadata
  Document where the server takes one; and dynamic registration (now `application_type: web`)
  as the fallback.
  - The start answers `registration` and `oauth.login_started` records
    `registered:manual|kept|metadata|dcr`.
  - `{"registration": "dcr"}` or `"metadata"` on a start chooses.
- Client ID Metadata Documents. PAMvMCP publishes `<PAM_PUBLIC_URL>/oauth/client.json` and its
  key set at `/oauth/jwks.json`, both public.
  - Token and revocation requests carry an assertion PAMvMCP signs for that server alone
    (`private_key_jwt`, RFC 10070: the issuer as audience, typed `client-authentication+jwt`,
    one minute, single use).
  - Such a login holds no client secret.
  - The ES256 key is kept under custody like the chain's. An administrator rotates it with
    `POST /api/oauth/client-key/rotate` (`oauth.client_key_rotated`); the key before stays
    published beside the new one.
- RFC 9207 on every login and sign-in callback. The response's `iss` must be the server the
  login or sign-in was started with, byte for byte, and is required where that server promised
  it. It is checked before the browser, the code or an `error` is read. A refusal is
  `oauth.login_failed stage:issuer` or `signin.refused reason:"issuer: …"`.
  - A login pending across the upgrade cannot complete: start it again.
- A client is presented only to its own server: gap G68's reuse is held to the issuer too.
- Scope challenges. An upstream's 403 `insufficient_scope`, at the gateway or through
  `http_call`, is recorded on the login (`scope_challenge`), audited and alerted
  (`oauth.scope_challenged`). The agent is told who must connect again.
  - The next start of that login is a step-up, asking for what it had and what it lacked. The
    old login is revoked and replaced (`credential.delete … via:step-up`).
- Migration `0040_oauth_client`. Two actions, three routes, no env var.

## v0.1.56 — 2026-11-30

- Phase 55: the front door speaks MCP 2026-07-28. A client of that revision sends no
  `initialize` and holds no session, and failed against PAMvMCP. `/mcp` and `/admin/mcp` are now
  dual-era at one address:
  - A request whose `params._meta` names 2026-07-28 is served on its own, by that revision's
    rules: `_meta` carries the version and the client's capabilities, and the
    `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and the tool's `Mcp-Param-*` headers must
    say what the body says. The errors are its own: 400 `-32020`, `-32022` and `-32602`, and
    404 `-32601` for a method it does not have.
  - `server/discover` answers the versions, capabilities and instructions, and every result
    carries `resultType` and the server's identity in `_meta`.
  - An `initialize` (and a batch, and a request whose `_meta` names an earlier revision) keeps
    the session rules, unchanged. 2025-11-25 is negotiated too.
- The `Origin` check. Every request to `/mcp` and `/admin/mcp`, in either era, whose `Origin`
  header is present and not listed in the new `PAM_MCP_ALLOWED_ORIGINS` is refused with 403
  before authentication. Agents send none. A browser-based MCP client must have its origin
  listed: it is refused from this release on.
- A run without a session. A modern request's calls are recorded under a run named from the
  credential they were made with (`run.…`, a MAC under the session key):
  - a token: by its issuer and `jti` (else its digest), for as long as the token lives;
  - a delegated bearer: by its delegation;
  - a static key: by the key and the declared client, cut after 30 minutes idle (the minute
    ticker ends idle ones).

  `GET /api/runs` and the assistant's `list_runs` mark each run `era: modern` or `legacy`.
- The gateway speaks each upstream's era. It asks `server/discover` first and falls back to
  `initialize` by the revision's rule (a 400 whose body is no modern error, or a JSON-RPC error
  outside the modern range). It remembers the answer per upstream endpoint, and follows an
  upstream that changes era. To a modern upstream it sends `_meta` and the mirrored headers,
  `Mcp-Param-*` included. It leaves out tools whose `x-mcp-header` annotations break the
  revision's rules, and refuses a result that asks for input. Tool lists are now read page by
  page in both eras (at most 64 pages).
- A token whose `jti` is not a string is accepted as before; its run is keyed by its digest.
- Migration `0039_modern_runs`. One env var, no new action, no new route.
- Roadmap: Phases 55–61 were planned from a new reading of the PAM leaders and of the standards
  (`docs/RESEARCH-LEADERS-MCP-2026-11.md`); Phase 55 is shipped, Phases 56–61 are planned.

## v0.1.55 — 2026-11-30

- Phase 54: the review of Phases 52–53. A code review of `v0.1.52..v0.1.54`, which no audit had
  covered, is recorded in `docs/SECURITY-GAPS.md` as G64–G68 (four Low, one Hardening), each
  closed in its own commit with a test that fails on the code before it. No High, no Medium.
- G64: each sign-in and login start has a cookie of its own, named after its state
  (`pamvmcp_login_…`, `pamvmcp_signin_…`). A second start in one browser replaced the first's,
  which was then refused as another browser's.
- G65: `PAM_PUBLIC_URL` with a path works behind a proxy that serves PAMvMCP under it. The
  cookies are scoped under the path, the console calls the API relative to the page (it used
  absolute `/api/…` paths), and the sign-in page leads back relatively.
- G66: an issuer whose keys are a `jwks_file` no longer reads its `ca_file`. An unreadable one,
  unused, loaded at v0.1.52 and stopped v0.1.54 from starting.
- G67: a decision refused because the approver's proof could not be read says that (503), not
  that the call's user could not be resolved.
- G68: a login started again by the same person keeps the client its pending login registered.
  Each restart used to register a new client at the upstream's server.
- Roadmap: the sign-in run and its review are shipped; no phase is planned.

## v0.1.54 — 2026-11-30

- Phase 53: a login only its human can complete. Phase 48's consent URL was a bearer: whoever
  opened it connected their own upstream account, on a per-user target as the user it was
  started for. Now every login start sets a cookie on the browser that asked (`pamvmcp_login`,
  `HttpOnly`, `SameSite=Lax`, scoped to the callback, `Secure` on https). The callback completes
  the login only in that browser; anywhere else nothing is connected, and
  `oauth.login_failed stage:browser` is recorded.
- A per-user login is the human's own act. `POST /api/me/logins {target}` starts one, from their
  browser, for an account they have proven (Phase 52), and `DELETE /api/me/logins/{id}` ends it,
  revoked at the server (`credential.delete … via:me`). It completes only if the account is
  still proven theirs when the consent returns (`stage:proof`). `GET /api/me` lists their logins.
- Retired: an administrator's start of a per-user login. `POST /api/targets/{id}/oauth/start` on
  a `user_login` target is `409`, and its `user` and `issuer` fields are `400`. Shared logins are
  started as before, from the console, in the administrator's own browser. A start made with
  curl cannot be completed in a browser.
- An agent with no login is told the user connects their own (`POST /api/me/logins`).
- Console: option 6 on Work with Targets sends this browser to the consent of a shared login;
  main menu 15, *Work with My Logins*, connects and disconnects one's own.
- Migration `0037_login_browser` (`oauth_logins.browser_hash`). A login pending across the
  upgrade cannot complete: start it again. No new action, no env var.
- Roadmap: the sign-in run (Phases 51–53) is shipped and no phase is planned. Phases 52–53 have
  had no code review.

## v0.1.53 — 2026-11-30

- Phase 52: a binding proven by signing in. A human signed on to the console with their own key
  signs in at the identity provider in the same browser, and the subject of the ID token is bound
  to them as proven. PAMvMCP becomes an OpenID Connect relying party of an issuer that declares
  `signin:` (a `delegation: user` issuer, with `client_id` and `client_secret_file` for the client
  registered there).
- `POST /api/me/subjects/prove {issuer?}` answers the provider's authorization URL (code flow,
  PKCE S256, a nonce) and sets the `pamvmcp_signin` cookie on that browser (`HttpOnly`,
  `SameSite=Lax`, `Secure` on https, ten minutes). `GET /api/signin/callback` needs the signed,
  single-use state and that cookie. It exchanges the code, verifies the ID token with the keys
  PAMvMCP already holds for the issuer (issuer, audience, `azp`, expiry, issue time, nonce), and
  binds its subject: created, upgraded from an administrator's statement, renewed, or replacing
  another human's statement, never another human's proof.
- `signin: {approvers: proven}`: a call made for one of that issuer's users is decided only by a
  human who has proven a subject there. Anyone else, an administrator included, is refused
  (`403`, `reason:approver-unproven`) and sent no decision link. A proof that cannot be read
  decides nothing and spends no link.
- `GET /api/users` shows each binding's `made` (`stated` or `proven`) and `proven_at`;
  `GET /api/me` shows a human the issuers they may prove at and their own bindings.
- New actions `user.subject_proven` (recorded, or the proof is undone) and `signin.refused`. New
  package `internal/signin`; `jwtidtest` is also an OpenID provider for the tests.
- Console: main menu 14, *Prove Sign-in*; Work with Users shows *(proven)* or *(stated)*.
- A server whose issuers declare sign-in does not start without `PAM_PUBLIC_URL`; a reload that
  would leave it so keeps the previous issuers. The provider's discovery document is read when a
  sign-in starts, not at startup.
- Migration `0036_signin` (`user_subjects.proven_at`, table `signin_states`). No env var.
- Limit, on record: PAMvMCP sees subjects, not people. Someone with two accounts at the provider
  can prove one and act through the other.

## v0.1.52 — 2026-11-30

- Phase 51: the review of Phase 50. A code review of `v0.1.50..v0.1.51`, which no audit had
  covered, is recorded in `docs/SECURITY-GAPS.md` as G60–G63 (one Medium, two Low, one
  Hardening). Each is closed in its own commit, and every code fix has a test that fails on the
  code before it. No High finding.
- G61 (Medium): a per-user OAuth login is one person's, by `sub` and issuer. On a `user_login`
  target a call was served with the login whose `for_user` was the session's `sub`, so the same
  `sub` from a second `delegation: user` issuer rode another person's upstream account. That
  person also could not connect an account of their own. Now:
  - a login names the issuer of its user (`for_user_issuer`, migration `0035`), and one login per
    target is per (issuer, subject);
  - `POST /api/targets/{id}/oauth/start` and `/pin` take `issuer`, which may be left out while
    exactly one user issuer is declared (several and none named is 400; an issuer that vouches
    for no user is 409);
  - a login's trail rows say `for_user_issuer:`;
  - a login connected before this release serves the one user issuer while exactly one is
    declared, and nobody while several are.
- G60 (Low): a decision link is no longer spent by a refusal that leaves the call waiting. When
  PAMvMCP cannot say who a call was made for, the link answers 503 and still works afterwards.
- G62 (Low): when a change the trail cannot record cannot be undone either, the answer says it
  may stand with no record, and where to look, instead of "not changed". This covers the kill
  switch, a target's stop, a binding and an unbinding.
- G63 (Hardening): policy gains `caller.user_issuer`, the issuer that vouched for `caller.user`.
  It is absent with no user. A rule that names only `caller.user` matches that `sub` from every
  user issuer. The rehearsal and the replay derive it from the agent's binding.
- Console: the OAuth login and pin prompts of a per-user target ask for the user's issuer, which
  may be left blank while only one is declared.
- CI: `actions/checkout@v7` and `actions/setup-go@v7`, which run on Node 24, replace `@v4` and
  `@v5`. Those targeted the deprecated Node 20 and were being forced onto Node 24 by the runner.
  Every job is pinned to `ubuntu-24.04` instead of `ubuntu-latest`, so moving to Ubuntu 26 is a
  deliberate change.
- Tests: the contract suite's runs-order check waits for the clock instead of racing it (it
  failed on a fast machine whose clock stamped two rows in the same microsecond).
- Roadmap: Phases 52–53 are planned. Phase 52 is a binding the human proves by signing in at the
  identity provider in the same browser as their console, with an issuer able to require that
  proof of whoever decides its users' calls. Phase 53 is OAuth logins that complete only in the
  browser that started them, with each per-user login started by the human it is for.

## v0.1.51 — 2026-11-28

- Phase 50: the person behind a session, by who they are. Phase 47 names the human behind a
  session by the token's `sub` and four-eyes compared it with a PAMvMCP username, so with an
  identity provider whose subjects are opaque ids the person could approve their own call. An
  administrator now binds a human to the subjects they sign in with:
  `POST /api/users/{id}/subjects {issuer, subject}` and
  `DELETE /api/users/{id}/subjects/{sid}`; `GET /api/users` lists each human's `subjects`.
- Four-eyes refuses the human bound to the session user's (issuer, subject), resolved when the
  decision is taken, as well as a username equal to the `sub`; no decision link is minted for
  them, and a link issued before the binding is refused too. The queue (`user_account`), the
  approval card and the decision link's page say who the id is.
- If the binding cannot be read, nothing is decided: `503` and `reason:four-eyes-unchecked` on
  a decision, no decision links on the card, `500` on the queue. The call stays parked.
- The issuer rides with the user on identities, parked calls and delegations
  (`session_user_issuer` in `GET /api/delegations`); a delegation chain holds one issuer.
- Policy and the record do not change: `caller.user` and `user:` are still the verified `sub`.
- New actions `user.subject_bound` and `user.subject_unbound`, each recorded or undone;
  `user.delete` gains `subjects_unbound:` when the human was bound.
- Console: Work with Users shows *Signs in as* and gains 5=Display, 7=Bind subject and
  8=Unbind subject; the approval queue shows the bound account beside the id.
- Migration `0034_user_subjects` (the table, and `for_user_issuer` on `parked_calls` and
  `delegations`). A call parked before the upgrade carries no issuer and is judged by the name
  alone until it is decided or expires. No env var.
- Limit, on record: a binding is an administrator's statement; nothing checks that the subject
  is that human's. Removing one lets them approve calls made for that subject again.
- Roadmap: no phase is planned after this one. Phase 50 has had no code review.

## v0.1.50 — 2026-11-28

- Phase 49: the review of Phases 45–48. A code review of `v0.1.45..v0.1.49`, which no audit had
  covered, is recorded in `docs/SECURITY-GAPS.md` as G56–G59 (one Medium, three Low) with one
  scanner note, and closed one commit each, every code fix with a test that fails on the code
  before it. No High finding.
- G56 (Medium): the lease that serialises the refreshes of an OAuth login across replicas was a
  fixed 45 seconds, while the token request under it is bounded by `PAM_UPSTREAM_TIMEOUT_SEC`
  (30 seconds by default, no upper limit) and the swap of a rotated refresh token takes up to
  30 seconds more. A slow token endpoint let two replicas present the same refresh token, which
  a server that rotates them answers by ending the consent. The lease now lasts as long as a
  refresh can take, and calls wait for another replica's refresh instead of failing.
- G57: a consent given in the last seconds of a login's ten minutes was deleted by the minute
  sweep while its callback was still exchanging the code. The sweep now leaves a login for two
  minutes past its expiry; a state still cannot be spent once its window has closed.
- G58: the page a decision link opens (and its JSON form) shows the person a call was made for,
  as the queue and the card did.
- G59: `POST /api/targets/{id}/oauth/start` with `PAM_MCP_ADDR=off` answers that the front door
  is off, where it answered that `PAM_PUBLIC_URL` was not set.
- No migration (`0033` unused), no new action, no env var, no route.
- Roadmap: Phases 49–50 were planned on 2026-11-28 (this review; a PAMvMCP human bound to the
  subjects they sign in with, so four-eyes recognises the person behind a session). Phase 50 is
  not built.

## v0.1.49 — 2026-11-28

- Phase 48: upstreams that need a login. An MCP server or an API that accepts only a user's
  OAuth login could not be fronted: there was no secret to vault. A credential of kind
  `oauth_login`, on an `mcp` or `http` target, makes PAMvMCP that server's OAuth client.
- `POST /api/targets/{id}/oauth/start` finds the target's authorization server from its 401
  (RFC 9728, then RFC 8414 or OpenID Connect discovery), registers PAMvMCP there (RFC 7591)
  unless given `client_id` (and `client_secret`), and answers the URL a human consents at:
  authorization code with PKCE `S256`, naming the target as the `resource` (RFC 8707). The
  browser comes back to `<PAM_PUBLIC_URL>/api/oauth/callback` on the administration listener,
  with a state that is signed, kept as a hash and spent once.
- **`PAM_PUBLIC_URL` no longer requires `PAM_APPROVAL_LINKS`.** A deployment that set it with
  links off used to refuse to start; it now starts. Unset, a login cannot be started (409).
- The refresh token rests in the vault; a call gets an access token minted from it, cached per
  replica, refreshed when the upstream answers 401, and the agent sees neither. A server that
  rotates refresh tokens has the next one stored at once; one refresh runs at a time for a
  login across all replicas.
- Deleting an `oauth_login` credential, or its target, revokes it at the authorization server
  (RFC 7009) before it is deleted here; `credential.delete` records `revoked_at_server:`.
- `"user_login": true` on a new `mcp` or `http` target makes it take each session user's own
  login (Phase 47 names the user): `oauth/start` then takes `user`, `pin` takes `user`, a call
  is served with the connection of the human it is made for, and a call for a user without one,
  or for nobody, is refused. Such a target takes no other credential.
- A credential of kind `oauth_login` cannot be created with `POST …/credentials`; an `mcp` or
  `http` target that has one takes no second credential.
- New actions: `oauth.login_started`, `oauth.login_completed`, `oauth.login_failed`,
  `oauth.login_refused`, `oauth.login_expired`, `oauth.token_rotated`.
- Limits, on record: the upstream names its own authorization server (the start answers its
  name; read it before consenting), and a login link is a bearer for one consent (whoever
  opens it connects their own upstream account).
- Migration `0032_oauth_login`, applied at start. New packages `internal/oauthlogin` and its
  test double `oauthtest`. Console: `6=OAuth login` on the targets screen. No new env var.
- The roadmap's four planned phases (45–48) are all shipped; none has had a code review yet.

## v0.1.48 — 2026-11-28

- Phase 47: the human behind a session. An agent's owner is fixed at registration; when one
  agent serves several people neither policy nor the record could tell them apart. An issuer in
  `PAM_AGENT_ISSUERS_FILE` can now be declared `delegation: user`: its tokens are a person's,
  obtained for an agent (an MCP client that signed its user in, or an RFC 8693 token exchange).
- In such a token `sub` is the human and the agent is the client the token was issued to
  (`act.sub`, else `client_id`, else `azp`). The agent is registered with `identity.client`
  instead of `identity.subject`, and each is refused under the other kind of issuer. A user
  issuer's token is never matched by its `sub`, any other issuer's never by a client claim. A
  token whose `sub` is the client itself authenticates the agent with nobody behind it.
- Policy reads `caller.user`. It is absent for an agent acting on its own, so a rule naming
  users is never satisfied by having none; `{ present: false }` says "no person behind it".
- Every chain row of such a call carries `user:"…"`, and so does every trail row written under
  the agent while it is served (the broker's and a tool's own) and the approver's
  `broker.approval.*` row. `GET /api/runs/{session}` answers `user`; a pending approval and its
  card show it; `GET /api/delegations` shows `session_user`.
- The person a call was made for cannot approve it, as the owner cannot, and gets no decision
  link. A delegation carries the root session's user to the child. The session id and the
  resume tokens are bound to the agent and the user together: under another person's token the
  session is 404 and the token collects nothing. The cap of 32 parked calls counts per person.
- `POST /api/policy/evaluate` takes `user`; `/api/policy/simulate` replays each row for the
  user it records.
- Limits, on record: four-eyes compares the approver's PAMvMCP username with the token's `sub`,
  so it recognises the user only where the identity provider issues that name as `sub`; rate,
  budget and risk stay per agent; `agents:` and `not_agents:` name agents, not users.
- Nothing changes for a deployment that declares no such issuer: no row gains a field, no
  subject changes, no token is judged differently.
- Migration `0031_session_user`: `for_user` on `parked_calls` and `delegations`, applied at
  start (the column is not `session_user`, a reserved word in PostgreSQL). Console: *For user*
  on the approvals screen and on a run, Client on the create-agent screen.

## v0.1.47 — 2026-11-28

- Phase 46: a stop for one target. `POST /api/targets/{id}/disable {reason}` and
  `/enable {reason}`, for approvers and administrators. Until now the only way to take one target
  away from every agent was to delete it, with its credentials, its grants and its pinned tools.
  A disabled target keeps all three and is absent; enabling restores it as it was.
- Absent means what it means for a target an agent holds no grant on. `list_targets` omits it,
  a disabled upstream's tools leave `tools/list`, and every tool that names it answers
  `failed: agent not authorized for target`. `request_access` cannot open it, `release_access`
  cannot change it, `delegate` cannot hand on its tools, and a call parked for it is refused
  when a human approves it (the approver reads why). It holds on every replica at its next
  call: the state is on the target's row, switched by one conditional update.
- The record says what the agent is not told. A call the stop refused is
  `broker.tool_call.stopped`, with `target <name> is disabled: <reason>`, in the chain and the
  trail. `stopped` rows are not counted by the risk score, so a stop is no agent's risk signal;
  a call by an agent that held no grant is still `failed`. New actions `target.disabled` and
  `target.enabled`, under the human, each alerted; a stop or a release the trail cannot record
  is undone and answered 503.
- `broker.tool_call.stopped` therefore has a second meaning beside the kill switch's, and such
  a row follows the call's `requested` row. Anything that reads the chain by action sees an
  agent's call end in `stopped` where it would have ended in `failed`.
- Migration `0030_target_disabled`: `disabled_at`, `disabled_by`, `disabled_reason` on
  `targets`, applied at start. A target's JSON carries the three fields while it is disabled.
- `GET /api/posture` gains `targets_disabled`, and so does the posture inside every evidence
  pack. **A pack cut by this release needs this release's `pamvmcp -verify-export`**: an older
  verifier refuses a field it does not know. Packs cut earlier verify as before.
- Console: menu 1 shows each target's state and `9=Disable/Enable` asks for the reason; menu 13
  shows the disabled count.
- Not changed by a stop: a time-bound grant still expires; an administrator can still rotate
  the target's password and re-pin an upstream; a call already executing finishes.
- The `pgstore` CI job runs `TestTargetStopAcrossReplicasPostgres`.

## v0.1.46 — 2026-11-28

- Phase 45: approvals from a standard MCP client. Collecting a parked call was `broker/resume`
  and cancelling one `broker/withdraw`, two JSON-RPC methods of PAMvMCP's own. A standard client
  (Claude Code, Claude Desktop, an IDE agent) gives its model the tools a server lists and sends
  no other method, so from one a `require_approval` call was approved, ran, and its result could
  not be fetched. Two tools do what the methods do: `collect_result {resume_token}` and
  `withdraw_call {resume_token}`.
- They are answered by the dispatcher and never enter the broker's loop. The resume token is a
  bearer, and a brokered call's arguments go to the chain row and the argument store; the token
  reaches neither, nor the trail, and a refusal echoes no value. No rule is consulted: the
  token is bound to the agent that parked the call, as it always was. The rows written are the
  methods' (`broker.tool_call.resumed`, `broker.tool_call.withdrawn`). Polling is not a call, so
  it is not counted against the rate limit or the risk signals.
- Listed for every agent, delegated ones included. The two names are reserved: a policy with a
  rule on `collect_result` or `withdraw_call` **no longer loads** (none could have decided
  anything), nothing is registered under them, `POST /api/policy/evaluate` answers 400 for one
  and `delegate` refuses to hand one out. With `PAM_OAUTH_RESOURCE` they need `pam:tools`; the
  kill switch refuses both without spending the token. `broker/resume` and `broker/withdraw`
  stay.
- A `pending_approval` outcome carries a new field, `next`, naming the tool to call, and the
  `initialize` instructions name both tools. A refusal (no such token, one already used,
  another agent's, a bad argument) is a tool result with `isError`, not a JSON-RPC error;
  `withdraw_call` answers the withdrawn call's `failed` outcome without `isError`.
- What a standard client still cannot do is in the manual, §9.2: it is not told when a human
  decides (the model has to call `collect_result` again), and a resume token it loses cannot be
  recovered.
- `tools/list` therefore shows every agent two more tools than before; the README's status line
  counts 14 native tools, and `internal/repodocs` counts the two reserved names with the
  registered ones.
- No migration (`0029` unused), no env var, no new action, no route.
- Carried from after v0.1.45, with no server code changed: a `## TL;DR` opens the root README
  (what PAMvMCP is, how one call goes, what an agent can reach, who does what, the status, how
  to run it). Its status line is held to `CHANGELOG.md`, `ROADMAP.md`, the tool registry and the
  target kinds by `TestRootStatusLine` in `internal/repodocs`, a test-only package.
- Roadmap: Phases 45–48 were planned (approvals from a standard MCP client, a stop for one
  target, the human behind a session, upstreams that need a login); 46–48 remain unbuilt.
- Research notes, dated snapshots and not living documents: `docs/RESEARCH-IDIRA-2026-11.md`
  (Idira's releases for AI agents, May to November 2026) and `docs/RESEARCH-PAM-AI-2026-11.md`
  (the AI features of the five leading PAM products, shipped and announced), each set against
  PAMvMCP.

## v0.1.45 — 2026-11-28

- Phase 44: the review of Phases 31–43. A code review of `v0.1.30..v0.1.44`, which no audit had
  covered, is recorded in `docs/SECURITY-GAPS.md` as G50–G55 (one High, one Medium, three Low,
  one Hardening) with the documentation drift it found, and closed one commit each, every code
  fix with a test that fails on the code before it.
- G50 (High): what is recorded after an execution or a claim no longer rides the requester's
  connection. An agent that hung up while its call ran left `requested` and nothing else on
  PostgreSQL (no `executed` row, no trail row and so nothing for the SIEM, no budget spent); an
  approver whose connection dropped lost the agent its outcome. `broker.Settled` (the caller's
  values, none of its cancellation, 30 s) now carries everything after a point of no return, and
  `api.uninterrupted` detaches every POST, PATCH and DELETE from its client for up to 15 minutes.
  GETs stay cancellable. `TestRequesterHangsUpPostgres` joins the `pgstore` CI job.
- G51 (Medium): a chain row's `args:` summarises at most 32 arguments and counts the rest
  (`…+N`), so the row of a call refused for oversized arguments no longer grows with them (a
  1 MB body used to write a 1.3 MB row against a 16 KiB cap).
- G52: a call's arguments are stored before the delegated-subset, schema and bounds gates, so a
  refused call's `args_sha256` resolves. Three rows carry a digest with nothing stored, by
  design and now on record: a malformed tool name, a kill-switch stop, arguments over the cap.
  One outcome changes: a delegated call both outside its subset and oversized is `failed` for its
  size rather than `denied`.
- G53: a decided outcome that cannot be stored is tried three times, then told to the approver
  (503, `broker.ErrOutcomeUnstored`) and to the trail (`outcome:unstored` on the decision row),
  instead of being logged while the agent polls `decided; executing`.
- G54: `auth.insufficient_scope` names the method of the refused request, not the first of its
  batch.
- G55: `golang.org/x/crypto` v0.59.0 (with `x/sync` v0.25.0, `x/sys` v0.50.0, `x/text` v0.44.0),
  past the module-level GO-2026-5932; `govulncheck` is clean at every level.
- Documentation drift: `broker.Result.Sensitive` and the manual name `delegate` as the tool that
  sets it; the migration numbers that name no file (`0021`, `0023`, `0025`–`0028`) are on record
  in `migrate.go` and the low-level document, and `pgstore.TestMigrationFiles` holds the files to
  the rule.
- `docs/HOW-IT-WORKS.md`: a walk-through of the mechanism written from the code (the start-up
  order, one tool call gate by gate, identity, authorization, the vault, each tool, approval, the
  two trails, the replica model, the fail-closed table, a reading order), indexed from
  `README.md` and `docs/README.md`.
- No migration (`0028` stays unused), no new action, no env var, no route.

## v0.1.44 — 2026-11-22

Follow-ups to v0.1.43, no new phase: the toolchain past a reachable `net/http` crash, and what the
first live SQL Server runs found in Phase 42.

- `go.mod` pins `toolchain go1.27.4` (GO-2026-6859 in `net/http`: an HTTP/1 server crash from a
  `MaxBytesReader` header race, reachable through both listeners). `govulncheck` is clean again.
- GitHub Actions runs again (first full run 2026-11-16): the PostgreSQL live suites, the image
  check (with the Phase 43 evidence pack) and the manifests pass.
- Phase 42 follow-up: `db_query` on SQL Server accepts a SELECT that reads no table
  (`SELECT USER_NAME()`, `SELECT 1`). SQL Server 2022's plan types it `SELECT WITHOUT QUERY`, which
  the first live run refused; it is now read like any `SELECT`, in both modes. `mssqltest` names a
  SELECT without `FROM` the same way, and `TestCheckPlan` and `TestQuery` prove it.
- Phase 42 follow-up: an error while compiling the plan reads `db plan: …`, as the manual already
  said (it read `db query failed`). SQL Server compiles a showplan only for what the user may run,
  so the second live run saw a read_only `UPDATE` refused there by the reader's permissions (229)
  before anything ran; the live test now accepts that refusal as well as the type check's, and logs
  which one it saw. The `GRANT SHOWPLAN` hint is given only when error 262 names SHOWPLAN, not for
  every "permission denied in database".
- CI pins `gosec` to v2.30.0 instead of `@latest`. The five findings its new rules raised (G202,
  G402, G408, G703, G704) are deliberate or false positives (test servers, the loopback
  healthcheck, the agent's statement admitted by the server's plan) and carry `#nosec` with a reason.
- Phase 42 follow-up: `TestMSSQLLiveQuery` sends a `MERGE` (read_write: one row updated, one
  inserted, `MERGE 2`; refused in read_only). It was the one admitted statement type no live test
  had sent, so its spelling in the server's plan was unproven.
- `MAC-MINI.md` no longer says nothing is pending: `PAM_MSSQL_TLS=verify` and `strict` have run
  only against `mssqltest` (CI's SQL Server offers its self-signed fallback, hence `require`), and
  that run is listed as the one open item. Its type list names `SELECT WITHOUT QUERY`, it notes the
  `gosec` pin again, and `docs/README.md` describes the file as it now is.

## v0.1.43 — 2026-10-23

- Phase 43 — evidence packs and posture. `GET /api/audit/export?from=&to=` (auditors, approvers,
  administrators) returns one file holding a period of the record: the chain rows with their HMACs
  and links, the server's walk of every HMAC at export, the full arguments behind every call, the
  primary trail, the signed head, the signer lineage and a posture snapshot, signed by the head
  signer in force (format `pamvmcp-evidence/1`, new package `internal/evidence`). Periods are cut
  by row id, so packs whose periods meet split the record exactly; at most 50 000 chain and trail
  rows each. Every export is recorded as `audit.export` with the body's SHA-256 (also the
  `X-Evidence-SHA256` header) before it leaves. No secret is in a pack.
- `pamvmcp -verify-export FILE` checks a pack offline: the lineage, the signature, the anchor
  (`-trust` a key or kid you archived, or `-head` an archived head; refused without one unless
  `-allow-unanchored`), the server's HMAC walk, the rows' links, signer rotations, the head, the
  arguments' digests, the trail, archived heads against their rows, and with `-previous` that two
  packs meet with no row between them. Whitespace in the file may change; nothing else may.
- `GET /api/posture` (and `pam___posture`, console menu 13, and every pack): agents by status,
  live grants standing against time-bound, access-review coverage, targets by kind. Console menu
  13 also exports and saves a pack.
- `auditchain.LineageEntry`, `VerifyLineage`, `Chain.SignEvidence`/`VerifyEvidence`. No
  migration, no env var; one action, `audit.export` (OCSF API Activity, Read).
- Proof: `auditchain.TestVerifyLineage`, `TestSignEvidence`; `evidence.TestVerifyPack`,
  `TestVerifyPackTampered`, `TestVerifyArchivedHead`, `TestVerifyPrevious`;
  `api.TestEvidenceExport`; `cmd.TestVerifyExport`; `ocsf`. A probe that drops the period's denial
  from the export fails `TestEvidenceExport` on the chain link.

## v0.1.42 — 2026-10-23

- Phase 42 — `db_query` on SQL Server. A target of kind `mssql` is a SQL Server database (`host`,
  `port` default 1433, `database`, and the PEM `ca` its certificate chains to); its credentials
  are passwords of SQL logins, each naming in `template` the read-only database user its
  read_only statements run as. No migration.
- New package `internal/mssqlexec` over `github.com/microsoft/go-mssqldb` v1.11.2 (the first new
  direct dependency since pgx; the root package only). One connection per call, SQL
  authentication only, the whole session under TLS: `PAM_MSSQL_TLS` is `verify` (default),
  `strict` (TDS 8.0) or `require` (unverified, warned at startup); there is no plaintext mode.
- One statement by the server's own count: the batch is compiled under `SHOWPLAN_XML` (nothing
  runs) and executed only if the plan names exactly one `SELECT` (read_only) or one `SELECT`,
  `SELECT INTO`, `INSERT`, `UPDATE`, `DELETE` or `MERGE` (read_write). read_only runs as the
  read-only user (`EXECUTE AS USER … WITH NO REVERT`, before the plan), asks
  `ApplicationIntent=ReadOnly` and is rolled back; read_write commits. Distributed queries, file
  readers, `xp_`/`sp_OA*`, configuration and role changes are refused before connecting.
- `db_query` results gain `run_as` for a read on SQL Server; `list_targets` shows an mssql
  target's host, port and database. Console: kind `mssql`. NetworkPolicy comment (1433), compose
  `PAM_MSSQL_TLS`, example policy `erp-reads-*`/`erp-writes`, CI job `mssql` (SQL Server 2022).
- An mssql password is not rotatable on the target yet (409).
- Proof: `mssqlexec.TestPrecheck`, `TestParsePlan`, `TestCheckPlan`, `TestValidators`,
  `TestQuery`, `TestQueryBounds`, `TestQueryTransport` (against the in-process TDS server
  `mssqltest`); `config.TestMSSQLTLS`; `api.TestMSSQLDBQuery`. Live `mssqlexec.TestMSSQLLiveQuery`
  and `api.TestMSSQLLiveDBQuery` (`PAM_TEST_MSSQL_URL`) are written, not run locally: the `mssql`
  CI job and the Mac mini run them ([MAC-MINI.md](../../agentbroker/MAC-MINI.md)). Probes that drop the
  `EXECUTE AS` or skip the plan check fail `TestQuery` and `TestMSSQLDBQuery`.

## v0.1.41 — 2026-10-23

- Phase 41 — `winrm_exec`. A target of kind `winrm` is a WinRM HTTPS endpoint
  (`https://host:5986/wsman`; https only, always: Basic authentication sends the password in every
  request) and its CA; its credentials are passwords of local Windows accounts. `winrm_exec
  {target, command, username?}` runs one command through `cmd.exe` and returns `stdout`, `stderr`,
  `exit_code` and `truncated`.
- New package `internal/winrmexec` (standard library only): one shell per call, Create → Command
  → Receive until Done → Signal → Delete, the Delete run whatever happened, after a timeout too;
  TLS 1.2+ under the target's CA, no environment proxy, no redirect; `PAM_WINRM_TIMEOUT_SEC` (30);
  output bounded at 4 MiB, each answer at 1 MiB, parsed strictly (no entity is ever resolved).
- The guard on Windows: `cmdguard.WindowsEvasion` refuses cmd's `^` outside quotes, `%VAR:...%`
  editing, `cmd /v`, PowerShell `-EncodedCommand` (and its prefixes) and backtick escapes, and
  control characters, before the deny list, which is then matched case-insensitively
  (`Guard.BlockedFold`). Refusals are `command.blocked` (`builtin:<construct>` for the built-in
  ones), alerted, a risk signal, with nothing opened and nothing sent. The example deny list gains
  a Windows section; the example policy allow-lists diagnostics and parks service changes.
- A WinRM password is not rotatable on the target yet (409). Console: kind `winrm`. No migration.
- Proof: `api.TestWinRMExec`; `winrmexec.TestExec`, `TestExecWrongPassword`,
  `TestExecFailuresDeleteTheShell`, `TestExecOutputBound`, `TestExecTransport`;
  `cmdguard.TestWindowsEvasion`, `TestBlockedFold`; `config.TestWinRMTimeout`. A probe that skips
  the built-in refusals fails `TestWinRMExec`.

## v0.1.40 — 2026-10-23

- Phase 40 — Kubernetes tools. A target of kind `k8s` is an API server (`https://host[:port]`,
  https whatever `PAM_UPSTREAM_ALLOW_HTTP` says) and its CA (PEM; empty trusts the system roots);
  its credentials are `bearer` service-account tokens named by their service account (several
  allowed, picked with the tools' `username`); a grant on it names its `namespaces` (1–32,
  required; no wildcard; refused on every other kind). Migration `0024_k8s_targets`.
- `k8s_get` (one object, or one page of up to 500 with an equality label selector, from a fixed
  table of eighteen diagnostic kinds; never secrets; managedFields and kubectl's last-applied copy
  dropped), `k8s_logs` (one container's tail: 1–5000 lines, up to 7 days back, `previous`; no
  follow) and `k8s_rollout_restart` (deployments, statefulsets, daemonsets, kubectl's
  strategic-merge patch with `pamvmcp.io/call` and `pamvmcp.io/agent` on the pod template,
  `fieldManager=pamvmcp`). Every path is built by PAMvMCP from the table and names checked against
  their RFC 1123 rule before policy: no argument is a path, verb or subresource, so secrets, exec,
  attach, port-forward and proxy cannot be reached; the verbs are GET and the one PATCH.
- A call into a namespace the grant does not name (for a delegated call, one any agent in the
  chain lacks) is refused before the token is opened: `k8s.blocked` under the agent, alerted, an
  OCSF Detection Finding and a risk signal worth 5. `request_access` takes `namespace` (required on
  a k8s target, refused elsewhere) and grants exactly it, refusing to widen a live grant.
  `list_targets` shows a k8s target's URL and the namespaces its grant names.
- The token goes to the target's API server alone (TLS 1.2+ under its CA, no environment proxy,
  no redirect followed), bounded by `PAM_K8S_TOOL_TIMEOUT_SEC` (15) and `PAM_K8S_TOOL_MAX_BYTES`
  (1 MiB: an object over it is an error, a log is cut), and is scrubbed from what comes back.
  Console: kind `k8s` with its CA, bearer-only credentials, grant namespaces.
  `deploy/k8s/target-rbac.example.yaml` is the least-privilege Role for the vaulted service
  account; the example policy reads freely and parks production restarts.
- Proof: `api.TestKubernetesTools`, `TestKubernetesToolsDelegated`; `k8s.TestToolValidators`,
  `TestToolOperations`, `TestToolRefusals`; `config.TestK8sToolBounds`; `risk`, `ocsf`; storetest
  `k8sTarget` on both stores (the PostgreSQL run written, not run locally). A probe that skips the
  namespace check fails both api tests.

## v0.1.39 — 2026-10-22

- Phase 39 — SIEM streaming. The primary trail is exported as OCSF (the mapping
  `GET /api/audit/ocsf` serves; `metadata.uid` is the row id) to one sink after a durable cursor
  (`siem.cursor`), in batches of `PAM_SIEM_BATCH` (500). The cursor moves only after the sink took
  the batch, by compare-and-swap from the value read: at-least-once, never backwards; a SIEM
  de-duplicates by uid. One replica exports at a time under the lease `siem.lease`; the others
  take over when it lapses or is released at a clean stop. New package `internal/siem`.
- `PAM_SIEM_URL` (https; http only on loopback): one `POST` of NDJSON per batch with
  `X-PAMvMCP-Batch: <first>-<last>`, an optional bearer read from `PAM_SIEM_TOKEN_FILE` for every
  batch (rotation applies to the next one; never logged) and an optional `X-PAMvMCP-Signature`
  under `PAM_SIEM_SECRET`; TLS 1.2+ (`PAM_SIEM_CA`), no environment proxy, redirects refused; only
  a 2xx takes the batch. `PAM_SIEM_SYSLOG=tls://host:port`: one RFC 5424 message per record over
  TLS, octet-counting framing, authpriv at warning for a Detection Finding and informational
  otherwise, MSGID `ocsf-<class>`, origin structured data, a BOM and the OCSF object; a broken
  connection is dialled again. One sink at a time.
- Nothing in a request waits on the export: a SIEM that is down stops the cursor. Each send is
  bounded by `PAM_SIEM_TIMEOUT_SEC` (30); retries back off from `PAM_SIEM_INTERVAL_SEC` (10) to
  five minutes with jitter. `siem.export_failed` (an OCSF Detection Finding, alerted) at most once
  a minute while failing and `siem.export_recovered` when it ends, both under `system`;
  `PAM_SIEM_LAG_ALERT` (10000 rows; 0 = off) alerts `siem.lagging` at most every five minutes.
  `GET /api/siem/status` (`read_audit`) and console option 12 show cursor, head, rows behind,
  leader and this replica's last success and error.
- `store.AuditStreamStore` (`ListAuditAfter`, `AuditBacklog`; both stores, storetest
  `auditStream`): PostgreSQL's forward reader stops at a gap in the ids until the row above it is
  `store.AuditSettle` (10 s) old, so the cursor never passes a row still committing. No migration.
- Proof: `siem.TestExportShipsTheTrailAsOCSF`, `TestFailureThenRecovery`,
  `TestRestartResumesFromTheCursor`, `TestTwoExportersOneLeader`, `TestTokenRotatesAndNeverLeaks`,
  `TestRedirectRefusedAndBodySigned`, `TestCorruptCursorRefuses`, `TestLagAlert`,
  `TestSyslogOverTLS`, `TestSyslogReconnects`, `TestSyslogFields`; `api.TestSIEMStatus`,
  `TestSIEMExportsBrokerRows`, `TestSIEMHungSinkDoesNotSlowCalls`, live `TestSIEMExportPostgres`;
  pgstore live `TestAuditStreamInFlight`; `config.TestSIEMConfig`; `ocsf`; storetest
  `auditStream` on both stores.

## v0.1.38 — 2026-10-22

- Phase 38 — approval channels. `PAM_ALERT_FORMAT` = `json` (default; the event exactly as
  before), `slack` (a Block Kit message) or `teams` (an Adaptive Card in the Workflows webhook
  envelope). A parked call's card shows the agent, owner, actor chain, tool, rule, expiry and the
  arguments (compact, redacted, at most 300 characters). Agent-supplied text reaches Slack only as
  `plain_text` and Teams markdown-escaped, so it cannot become a link or a mention. The webhook
  signature covers whatever body is sent.
- `PAM_APPROVAL_LINKS=true` (with the front door, `PAM_ALERT_WEBHOOK_URL` and `PAM_PUBLIC_URL`,
  https or loopback http) puts one signed, single-use decision link on the card per human the
  rule names who may approve and owns no agent in the call (at most 25):
  `/api/approvals/{id}/decide?t=pal1.<nonce>.<mac>`. The MAC is keyed from the chain key under
  custody (its own label) and binds the call; the store keeps the link's SHA-256, its human and
  the call's expiry (`approval_links`, migration `0022`, `store.ApprovalLinkStore`, storetest
  `approvalLinks`). Minting is recorded fail-closed as `approval.links_issued`. In `json` the links
  ride under `approval.approvers` for a relay that DMs each human.
- `GET` on a link shows the call and a form and decides nothing (no link preview can approve);
  `POST {decision, reason}` (form or JSON; a denial needs a reason) checks the kill switch (the
  link survives a stop), spends the link with one conditional `UPDATE`, re-reads the human and
  decides through the broker's `Decide`: the rule's groups, four-eyes over every owner and the
  agent's revalidation at the click. Recorded as a console decision plus `via:link reason:"…"`;
  the call's other links die with the decision. Forged, unknown, spent, expired or no-longer-
  waiting links are one 404, counted like a failed authentication, `approval.link_refused` (an
  OCSF Detection Finding) once a minute per address. The minute sweep deletes expired links.
  `api.decisionAnswer` is the decision mapping both doors share; `broker.RedactSet` exposes the
  redaction set for the card.
- Proof: `api.TestApprovalLinks`, `TestApprovalLinkDenyAndRevokedApprovers`,
  `TestApprovalLinkAcrossReplicas`, `TestApprovalLinksOff`, live
  `TestApprovalLinksAcrossReplicasPostgres`; `alert.TestRenderJSONUnchanged`, `TestRenderSlack`,
  `TestRenderTeams`, `TestParseFormatAndClip`, `TestWebhookSlackSigned`;
  `config.TestApprovalLinksConfig`; `ocsf`; storetest `approvalLinks` (twenty concurrent spends,
  one winner) on both stores.

## v0.1.37 — 2026-10-22

- Phase 37 — Kubernetes discovery. `PAM_K8S_DISCOVERY` (`off` by default, `in-cluster`, or an
  API server URL with `PAM_K8S_CA_FILE` and `PAM_K8S_TOKEN_FILE`), `PAM_K8S_ISSUER` (the
  cluster's service-account issuer; must be one of `PAM_AGENT_ISSUERS_FILE`'s, checked at start)
  and `PAM_K8S_NAMESPACES` (empty = all). Needs the issuers file and the MCP front door.
- `GET /api/discovery/k8s` (`manage_agents`) lists the pods labelled `pamvmcp.io/agent` with
  PAMvMCP's own service account, one item per service account (the subject its token carries):
  `registered`, `mismatch` (bound under another name, or an unusable or conflicting label),
  `unregistered` (a shadow agent) or `stale` (bound, but nothing labelled runs under it in a
  scanned namespace), with workloads, pod count, problem and the agent row, and counts per class.
- `POST /api/discovery/k8s/register {namespace, service_account, name?, owner, …}`
  (`manage_agents`) re-reads the namespace and binds the service account to a new agent only
  when a labelled workload runs under it now (409 otherwise), through the same `addAgent` path as
  `POST /api/agents`; the name defaults to the label. `agent.create` carries `via:discovery
  namespace: service_account: workloads:`. No key is minted; no new action.
- `internal/k8s`: a standard-library Kubernetes client (TLS 1.2+ against the cluster CA, no
  environment proxy, no redirects, a timeout, 8 MiB bodies, `continue` paging, escaped paths, a
  token re-read from disk on every request) and `k8stest`, an in-process API server. Built to be
  reused by the Kubernetes tools (Phase 40).
- Console menu 11, *Discover Agents (Kubernetes)*. `deploy/k8s/discovery-rbac.yaml` (optional
  ServiceAccount, ClusterRole `get,list` pods, ClusterRoleBinding) and commented switches in the
  Deployment and NetworkPolicy. `api.addAgent` is the shared agent-creation core.
- Proof: `api.TestKubernetesDiscovery`, `TestKubernetesDiscoveryOffByDefault`;
  `k8s.TestListPodsPagingAndTokenRotation`, `TestClientBounds`, `TestConfigValidation`,
  `TestServiceAccountSubject`; `config.TestK8sDiscovery`; `main.TestK8sDiscoveryStartup`.

## v0.1.36 — 2026-10-22

- Phase 36 — credential rotation on the target. `POST /api/credentials/{id}/rotate`
  (`manage_credentials`) changes a `password` credential on its `ssh` or `postgres` target and in
  the vault, together, or neither. Every other kind is 409 with the reason. The new password is
  40 random letters and digits, generated and sealed before the target is touched, never
  returned, logged or recorded.
- The rotation logs in with the vaulted password and holds that session; changes the password
  over it (ssh: `PAM_ROTATE_SSH_COMMAND`, default `chpasswd`, fed `user:password` on standard
  input; postgres: `ALTER ROLE CURRENT_USER PASSWORD` with a SCRAM-SHA-256 verifier computed by
  PAMvMCP); proves the new password with a fresh login; then swaps the vault row on condition that
  it still holds the envelope the rotation opened (`store.CredentialRotationStore`, migration
  `0020_credential_rotation`, `Credential.RotatedAt`). It runs detached from the request.
- Any failure after the target changed puts the old password back over the held session and
  proves it. Records: `credential.rotation_started` (fail-closed, before the target is touched),
  `credential.rotated … verified:true`, `credential.rotation_failed` with `stage:` and `state:`
  (`unchanged`, `rolled_back`, `unknown`: reset by hand), an OCSF Detection Finding and alerted.
  One rotation per credential at a time across replicas (a lapsing lease in the
  `credential_rotation.<id>` setting); a second request is 409.
- Reviews: `PAM_ROTATE_AFTER_DAYS` (0 = off, up to 3650) makes an older rotatable password the
  finding `credential_unrotated`; revoking it rotates. A secret's age counts from its last
  rotation for `credential_old` too. `GET /api/reviews` reports `rotate_days`. The console's
  credential screen rotates (option 7) and shows the last rotation. The ssh and postgres
  connector settings (timeouts, `PAM_SSH_KNOWN_HOSTS`, `PAM_DB_SSLMODE`) now apply on an
  administration-only instance too.
- Proof: `api.TestRotateSSHPassword`, `TestRotateSSHFailures`, `TestRotateVaultFailureRollsBack`,
  `TestRotateRefusals`, `TestRotationReview`, `TestRotationPasswordShape`, live
  `TestRotationPostgres` (a `CONNECTION LIMIT 1` role is put back); `review.TestRotationRule`;
  `config.TestRotationSettings`; `ocsf` classification; storetest `credentialRotation` on both
  stores. `sshtest` learnt `chpasswd` and the ways a host refuses or half-takes a change.

## v0.1.35 — 2026-10-22

- Phase 35 — ephemeral database roles. A postgres target takes a new credential kind,
  `ephemeral_role`: `username` is an administrative login holding `CREATEROLE` and `ADMIN` on a
  `template` role, the vaulted secret is that login's password, and `template` (a plain
  identifier, never a predefined `pg_` role) is what each call's role joins. `db_query` picks it
  with `username` set to the template; `list_credentials` shows the template and never the
  administrative login.
- Per call, inside `Execute`: `CREATE ROLE pam_<call id> LOGIN INHERIT IN ROLE <template> VALID
  UNTIL <server clock + PAM_DB_TIMEOUT_SEC + 30 s> CONNECTION LIMIT 1`, its fresh 32-byte password
  sent only as a SCRAM-SHA-256 verifier (no statement log holds it), granted to the
  administrative login in the same transaction; the statement runs as the new role (one
  statement, the tripwire, `READ ONLY` unless `read_write`, all as before); then, detached from
  the call's cancellation, its sessions are terminated, what it created is reassigned to the
  template, `DROP OWNED`, `DROP ROLE`. A refusal that needs no connection creates nothing.
- Every `db_query` connection now carries `application_name = pamvmcp:<agent>:<call id>`, and the
  minted role is named by the same id, so `pg_stat_activity` and the server's logs join the chain
  by the call. `broker.CallIDOf(ctx)` gives a tool the id of the call it executes.
- A drop that cannot run is `db.role_drop_failed` under `system` (an OCSF Detection Finding),
  alerted; the call's result stands and VALID UNTIL ends the leftover role's logins. Migration
  `0019_credential_template`; `store.CredEphemeralRole`, `Credential.Template`; the console's
  credential screens take a template.
- Proof: `dbexec.TestQueryJITEphemeral` (live: membership, one connection, VALID UNTIL, a SCRAM
  verifier on record, template-bounded reads, `pg_stat_activity` attribution, a lingering session
  ended by the drop, a created table handed to the template, failed creations leave no role),
  `TestEphemeralNames`, `api.TestDBQueryEphemeral` (live through `/mcp`: five calls each run as
  `pam_<call id>` and are gone after, a failed drop recorded and alerted while the call stays
  executed, no password anywhere), `TestEphemeralCredential`, `broker.TestCallIDOf`, storetest
  `credentialTemplate` on both stores.

## v0.1.34 — 2026-10-22

- Phase 34 — SSH certificates: secretless hosts. A new credential kind, `ssh_ca`, holds an SSH
  certificate authority's private key (ed25519, ECDSA, or RSA ≥ 2048; unencrypted, since the
  vault seals it; a public key, a passphrase-protected key, DSA and short RSA are refused) with
  `username` as the one principal it signs for. Creation derives the public half and returns it
  as `public_key`, the `TrustedUserCAKeys` line hosts install; it is kept on the row (migration
  `0018_credential_public_key`) and shown by the listing and the console's `5=Display`.
- `ssh_exec` on an `ssh_ca` credential signs a user certificate for that call alone: a fresh
  ed25519 key pair, the principal, a random serial, valid from 30 s before signing until
  `PAM_SSH_CERT_TTL_SEC` after (default 120, 30–3600), key id `pamvmcp:<agent>:<call>`, the
  `source-address` option from `PAM_SSH_CERT_SOURCE` when set, and no extensions. The host
  needs no password and no authorized key; a certificate copied out of a session is dead within
  minutes. `ssh.cert_issued` (target, call, principal, serial, key id, expiry, authority
  fingerprint) is written under the agent before the certificate is presented, fail-closed. The
  ephemeral key is zeroed after the command; a row whose public key no longer matches its
  authority is refused before anything reaches the host. The result carries the certificate's
  serial, key id and expiry.
- `broker.CallIDOf(ctx)` gives tools the executing call's id; `sshexec.Config` gains `CertTTL`,
  `CertSourceAddress`, `Now`, `IssueUserCert`, `ExecCert` and `CAPublicKey`;
  `sshtest.StartCA` is an in-process sshd that trusts one authority for one user.
- Proof: `api.TestSSHCertificates` (a command on a host with no password; the certificate the
  host saw names the principal, the call's key id and a window within the TTL, and matches the
  `ssh.cert_issued` row; another principal and another authority refused by the host; a
  mismatched row never reaches it; the authority's key in no response, trail, chain or result),
  `TestSSHCertificatesRefusedByHost` (expired, outside `source-address`; inside it works),
  `TestSSHCertificateNotPresentedUnaudited`, `sshexec.TestExecCert`, `TestCAPublicKey`,
  `TestRSAAndECDSAAuthorities`, `config.TestSSHCertKnobs`, storetest `credentialSSHCA`.

## v0.1.33 — 2026-10-22

- Phase 33 — the `http_call` native tool. Target kind `http` (migration `0017_target_allow`):
  a base URL (https, or plain http only with `PAM_UPSTREAM_ALLOW_HTTP`; no user info, query or
  fragment) and an allow list of `METHOD /path/pattern` entries (`GET`, `HEAD`, `POST`, `PUT`,
  `PATCH`, `DELETE`; `*` is one segment, a final `**` the subtree), parsed at creation exactly as
  the tool parses it. One `bearer`, `header` or `oauth_client` credential per target, as for an
  `mcp` target; the Phase 27 token leg applies unchanged.
- `http_call {target, method, path, query?, body?, content_type?}` (`internal/httpexec`,
  `api/tool_http.go`). The request's shape is checked before policy (`ArgChecker`): `.`/`..` in
  any encoding, `//host`, encoded slashes and backslashes, `@`, double encoding, query or fragment
  characters in the path, whitespace, control characters, a body on a `GET`/`HEAD` and a content
  type that is not a media type are `failed` before anyone is asked to approve, as is a path or
  query not in its canonical form (the refusal names it), so what policy matches is what is
  sent. Then grant →
  allow list → credential → decrypt (`MarkOpened`) → one request. A miss on the allow list is
  `http.blocked` under the agent (alerted, a risk signal worth 5 like `command.blocked`, an OCSF
  Detection Finding) and nothing is sent. The URL is the decoded segments re-encoded onto the
  base, never agent input parsed as a URL, and must still name the registered origin. The agent
  sets no header; proxies from the environment are ignored; TLS 1.2+ under `PAM_UPSTREAM_CA`;
  redirects are returned with their `Location` and never followed.
- `PAM_HTTP_TIMEOUT_SEC` (30, 1–600) and `PAM_HTTP_MAX_BYTES` (1 MiB, 1 KiB–64 MiB) bound one
  request. The result is `{status, headers, body, bytes, truncated}` with a short header
  allowlist, the body JSON-decoded when the server says JSON, text otherwise, never a non-UTF-8
  body; a 4xx/5xx is an executed result. The broker's redactor and result cap apply. `list_targets`
  shows an http target's URL and allow list. Policy sees `args.method`/`args.path`/`args.query`,
  exactly as they are sent.
- `api.injectedHeader` is factored out of the gateway's `upstreamClient`, so `mcp` and `http`
  targets open their credential the same way. `store.TargetKindHTTP`, `Target.Allow`,
  `store.ActionHTTPBlocked`; storetest `httpTarget`. The console creates http targets (one allow
  entry per line) and lists them with their allow list.
- Proof: `api.TestHTTPCall` (an in-process TLS API accepting only the vaulted bearer and recording
  every request: an allowed GET; non-canonical spellings refused naming the canonical form; four
  allow-list misses and ten escape-shaped paths reach nothing,
  the misses are `http.blocked` and in the agent's risk; a cross-origin redirect is returned and
  the other origin sees nothing; a 10 000-byte body is cut at 4 096 and `truncated`; an echoed
  bearer is redacted; a POST parks and reaches the API only after an approver decides; an
  ungranted http target is invisible and unreachable; the credential is in no result, trail or
  chain row), `TestHTTPCallOAuthClient` (minted tokens only, a revoked one replaced once, the
  client secret never at the API), the `httpexec` unit tests, `config.TestHTTPCallBounds`.

## v0.1.32 — 2026-10-22

- Phase 32 — session recording. `PAM_RESULT_RETENTION_DAYS` (0 = off, the default; up to
  3650) keeps every executed call's result exactly as the agent received it, after redaction
  and the result cap, sealed by the vault under `store.CallResultAAD(call, session)` so an
  envelope moved to another call or run does not open. The bytes kept are the bytes the
  executed chain row's `result_sha256` digests; direct executions and calls executed at a
  human's decision are both kept; a result a tool marks `Sensitive` never is. Table
  `call_results` (migration `0016`), `store.CallResultStore` (both stores, storetest
  `callResults`); `-rewrap` and the start-up vault check walk the new envelopes
  (`store.RewrapCallResult`).
- `GET /api/runs/{session}/results/{call}` (`read_audit`) answers only under the call's own run,
  with `verified: true` when the result's digest equals the executed chain row's; a row that does
  not open (altered, or moved to another run) is 409 and never served; past its retention it is
  404 before any sweep. Every read is written fail-closed as `run.result_read` under the reader.
  The console's run screen shows a call's result (option 5); `/admin/mcp` gains
  `pam___get_result` (`read_audit`), recorded like the REST read.
- A recording that fails leaves the call's outcome as it was and writes `run.result_unrecorded`
  under `system`, alerted. The minute sweep deletes expired rows on any replica and writes one
  `run.results_expired count:N` row per sweep that removed something. OCSF reads `*_read` rows
  as API Activity *Read*.
- Proof: `api.TestSessionRecording`, `TestSessionRecordingOffAndUnrecorded`,
  `TestSessionRecordingPostgres` (SQL moves a row to another run and swaps an envelope; both
  refused), `broker.TestOnExecutedSeesWhatTheAgentSees`, `TestOnExecutedAtDecision`,
  storetest `callResults` and `rewrap`, `main.TestRewrap`, `config.TestResultRetention`.

## v0.1.31 — 2026-10-22

- Phase 31 — delegation chains. A native `delegate {agent, minutes, tools}` tool lets an
  orchestrating agent mint a short-lived bearer (`pamd_` + 64 hex, stored as SHA-256, returned
  once in a `Sensitive` result) for a registered child agent, narrowed to tools the delegator
  may call itself; policy decides who may delegate, to whom and for how long, like any tool.
  `PAM_DELEGATION_MAX_MIN` (default 60, at most a day); never past the delegator's own expiry.
- The child authenticates as itself with the chain attached: `caller.identity_kind:
  delegated`, the new `caller.delegator` and `caller.actor_chain`, `on_behalf_of` the root
  agent's current owner. It sees and calls only the delegated subset (`denied: tool not
  delegated to this agent` otherwise) and reaches only targets every agent in the chain is
  granted. `not_agents` now excludes every agent in a chain. Nesting up to three hops.
- Every request re-walks the ancestry, so disabling the delegator pauses the child at once on
  every replica; killing, retiring or risk-suspending an agent also revokes every delegation
  whose chain names it (`delegations:N` on `agent.killed`, `agent.retired`, `agent.suspended`)
  and withdraws the parked calls made under them. `GET /api/delegations` (`read_audit`),
  `POST /api/delegations/{id}/revoke` (`approve`; ends everything nested under it); the minute
  sweep removes expired rows.
- Chain and trail rows of a delegated call carry `actor_chain:a>b`; four-eyes refuses every
  owner along the chain; parked calls keep the chain and owners (`parked_calls.actor_chain`,
  `owners`). New actions `delegation.issued` (fail-closed), `delegation.revoked`,
  `delegation.expired` (OCSF API Activity Create/Delete). `POST /api/policy/evaluate` takes a
  `delegation` id; `simulate` replays delegated rows as delegated. A workload identity now
  expires with its token. Migration `0015_delegations`.
- Proof: `api.TestDelegateMintsANarrowedBearer`, `TestDelegationFourEyes`,
  `TestStoppingTheParentStopsTheChild`, `TestDelegationExpiryAndRevoke`,
  `TestNestedDelegation`, `TestDelegationWhatIf`, live `TestDelegationAcrossReplicasPostgres`;
  `agentid.TestDelegationVerifier`, `TestWithDelegations`, `TestDelegationTokenShape`;
  `policy.TestDelegatedCaller`; `config.TestDelegationMaxMin`; `ocsf.TestDelegationActivities`;
  storetest `delegations`.

## v0.1.30 — 2026-10-22

- Review fixes for Phases 19–30. A code review of `v0.1.17..v0.1.29` is recorded in
  `docs/SECURITY-GAPS.md` as G40–G49 (three Medium, five Low, two Hardening) and closed one
  commit each, every fix with a test that fails on the code before it.
- G40: `db_query` rows reach the redactor; any composite result shape is walked, so no tool can
  return a value the redactor skips.
- G41: a call the engaged kill switch refuses is chained and trailed as
  `broker.tool_call.stopped` (the agent is still told `denied`); no risk signal, rate count, run
  denial count, policy replay or denial alert counts it, so an incident stop cannot suspend agents.
- G42: `jwtid` never holds the verifier lock across a JWKS fetch; one fetch per issuer at a time;
  every attempt opens a window (a minute, ten seconds while no keys have loaded).
- G43: `store.SettingStore.SwapSetting` (compare-and-swap, both stores); a signer rotation
  activates by swapping the lineage it read, and a racing rotation answers 409 and never signs.
- G44: policy simulation replays a workload-bound agent as `caller.identity_kind: jwt`.
- G45: retiring an agent retires the key first and withdraws its parked calls after.
- G46: `release_access` answers `no grant to release on that target` for unknown and ungranted
  targets alike.
- G47: enabling an agent restarts its risk window (`risk_floor.<agent>` setting).
- G48: `store.RewrapStore.VaultTokens`, a read-only walk; the start-up vault check no longer
  locks every vault row.
- G49: every Phase 19–30 action name is a constant in `store/actions.go`; OCSF classifies scope
  and bootstrap-key refusals, risk suspensions and kill-switch stops as Detection Findings.
- Roadmap: from Phase 31 on, Phase N ships as `v0.1.N`.

## v0.1.29 — 2026-10-22

- Phase 30 — read-only MCP for human assistants. `PAM_ADMIN_MCP=true` serves `POST /admin/mcp`
  on the administration listener (never the agent listener): a human's own assistant connects
  with that human's token (`X-API-Key` or a bearer, resolved exactly as `/api/*` resolves it,
  behind the same failed-authentication throttle) and gets eleven read-only tools, each gated
  by the capability of its REST twin: `pam___list_targets`, `pam___list_grants`,
  `pam___killswitch` (`read_inventory`); `pam___list_agents` (`manage_agents`);
  `pam___list_approvals` (`approve`, scoped as `GET /api/approvals`); `pam___list_runs`,
  `pam___get_run`, `pam___audit_tail`, `pam___verify_chain`, `pam___risk`, `pam___reviews`
  (`read_audit`). `tools/list` shows only what the role can use; a call outside it is a
  JSON-RPC error and a trail row. Nothing in the table writes: no approve, no create, no kill.
- Not the broker: no policy, no chain row, no parked call. Sessions are the agent surface's
  signed ids bound to `user:<username>` (`user:bootstrap` for the bootstrap administrator), with
  the same `Mcp-Session-Id`, protocol-version and batch rules. Every `tools/call` lands in the
  primary trail as `admin_mcp.tool_call` under the human (`tool:`, `client:`, `status:executed|
  refused|failed`, `reason:`); the agents' `PAM_AGENT_RATE_PER_MIN` applies per human, counted
  from those rows across replicas, with `admin_mcp.rate_limited` written at most once a minute.
  A result over 256 KiB is an error that says to narrow the request. `PAM_ADMIN_MCP` without the
  MCP front door is a configuration error. `store.ActionAdminMCPToolCall` /
  `ActionAdminMCPRateLimited`; `api.approverOf` and `riskReports` factored for both doors.
- Proof: `api.TestAdminMCP` (two approvers in different groups each see their own parked call and
  cannot decide it, a tool outside the role refused and recorded, an auditor reads runs, a run,
  the trail, the verification, risk and reviews, agent key and wrong token 401, another human's
  session 404, the chain untouched, the per-human rate refuses the 31st call and records once),
  `TestAdminMCPOffByDefault`, `TestAdminMCPNotOnAgentListener`.

## v0.1.28 — 2026-10-22

- Phase 29 — custody rotation, the G31 remainder. `pamvmcp -rewrap` re-seals every vault token
  (credentials, the keys under custody, stored call outcomes) under `PAM_MASTER_KEY`, opening
  them with `PAM_MASTER_KEY_OLD`, through the new `store.RewrapStore`: one transaction on
  PostgreSQL and nothing applied on failure in memory, so a half-converted store cannot exist;
  a token already under the new key is kept and a token under neither key aborts the run. The
  server now checks at start that every token opens and refuses with
  `vault: N tokens do not open under PAM_MASTER_KEY; run -rewrap with PAM_MASTER_KEY_OLD`.
- `POST /api/audit/signer/rotate` (administrators) rotates the head signer: a fresh seed sealed
  into key material, a chain row `audit.signer_rotated` naming the new public key and carrying
  the old signer's endorsement (`handover_sig`), and a lineage (`signer_lineage` setting) every
  replica follows within a second before it signs a head. `GET /api/audit/head` gains
  `lineage` (`[{name, kid, public_key, from_id, at, by, handover_sig}]`, oldest first). The chain
  HMAC key is untouched: verification of the rows does not change. `auditchain` gains
  `SetSignKey`, `SignHandover`, `VerifyHandover`.
- **Behaviour change:** `PAM_API_KEY_MODE` defaults to `bootstrap`: the bootstrap key is accepted
  only while no user with the `admin` role exists (re-checked every five seconds per replica);
  afterwards it is an opaque `401` and `auth.bootstrap_refused` is written to the trail at most
  once a minute per replica. Deployments that still drive the API with `PAM_API_KEY` after
  minting an administrator must either switch to that administrator's token (recommended) or set
  `PAM_API_KEY_MODE=always` on purpose.
- Proof: `main.TestRewrap`, `api.TestSignerRotation` (two replicas), `api.TestBootstrapKeyIsBootstrapOnly`,
  `auditchain.TestSignerHandover`, storetest `rewrap` (the rollback proven on both stores).

## v0.1.27 — 2026-10-22

- Phase 28 — OAuth 2.1 protected resource. `PAM_OAUTH_RESOURCE` (absolute URL; https under
  `PAM_REQUIRE_HTTPS`; requires `PAM_AGENT_ISSUERS_FILE`) and `PAM_OAUTH_AUTHORIZATION_SERVERS`
  (comma-separated override of the advertised issuers). Unset, nothing changes.
- RFC 9728 metadata on the agent listener at `/.well-known/oauth-protected-resource` and the
  path-suffixed form; every 401 on the front door carries `resource_metadata="…"` in its
  `WWW-Authenticate` challenge.
- RFC 8707: with a resource configured every token must name it in `aud` beside its issuer's
  audience (`jwtid.Verifier.RequireAudience`); a token for another MCP server is a 401.
- Scopes `pam:inventory` (listings) and `pam:tools` (every other call, resume, withdraw) are
  enforced before dispatch: 403 `insufficient_scope` with the challenge and JSON-RPC error
  `-32001`, nothing chained or counted, `auth.insufficient_scope` under the agent at most once a
  minute. The issuers file gains `scopes: enforce | ignore` (default `enforce`); `ignore` is for
  attested workload tokens that carry no scope. Static keys are unaffected.
- Proof: `api.TestOAuthProtectedResource`, `jwtid.TestResourceAudienceAndScopes`,
  `jwtid.TestIssuersFileScopesFlag`, `config.TestOAuthResource`.

## v0.1.26 — 2026-10-22

- Phase 27 — secretless upstreams. Credential kind `oauth_client` for `mcp` targets:
  `token_url`, `client_id`, `scope` (public, listed as metadata) and the vaulted client secret.
  Inside `Execute` the gateway mints an access token by the client-credentials grant (RFC 6749
  §4.4, HTTP Basic client authentication) and injects it as the bearer; the static secret travels
  only to the token endpoint, never to the MCP server. Tokens are cached per credential and per
  replica until `expires_in` minus 30 s (five minutes when absent; never when shorter than the
  skew), forgotten when the credential or its target is deleted, and replaced once when the
  upstream answers 401 (`upstream.token_refreshed`); a token that cannot be minted fails the call
  before the upstream is reached (`failed: upstream token could not be minted …`,
  `upstream.token_failed` under the agent). Secret and token are both marked opened, so the
  Phase 21 scrub and the gateway redactor remove them from anything that comes back; no error
  text carries either.
- New package `internal/oauthcc` (standard library only: TLS 1.2+, `PAM_UPSTREAM_CA`, redirects
  never followed, 10 s timeout, 64 KiB bodies, bearer `token_type` required, errors scrubbed);
  `mcp.ErrUnauthorized`; `store.CredOAuthClient` and `Credential.{TokenURL, ClientID, Scope}`
  (migration `0014_credential_oauth`); `mcptest.WithClientCredentials` / `RevokeTokens` / `Auths` /
  `TokenRequests`; `credential.create` rows carry `token_url:` and `client_id:` for the new kind.
- Proof: `oauthcc` unit tests (Basic auth and form fields, cache and skew, short and missing
  expiry, `Forget`/`ForgetAll`, non-bearer refused, error bodies scrubbed, redirects not followed,
  plaintext refused); `api.TestSecretlessUpstream` (the upstream saw only minted bearers and never
  the secret; cached reuse; a revoked token replaced once; a one-second token re-minted after
  expiry; a deleted credential forgets its token; a second replica mints its own; a wrong secret
  fails before the upstream is reached with nothing leaked in the outcome, the chain or the
  trail); storetest `credentialOAuth`.

## v0.1.25 — 2026-10-22

- Phase 26 — workload identity: JWT-bearing agents. New package `internal/jwtid` (standard
  library only): compact JWS parsing, RS256 / ES256 / EdDSA, a JWKS cache per issuer refreshed
  on an unknown `kid` at most once a minute (10 s timeout, 1 MiB bound, TLS 1.2+, no redirects,
  optional `ca_file`), claims `iss`, `sub`, `aud` (string or array), `exp` (required), `nbf`,
  `iat` with 60 s of skew; `alg: none` and every other algorithm refused; every failure wraps
  one `ErrInvalid`.
- `PAM_AGENT_ISSUERS_FILE`: YAML `issuers: [{issuer, jwks_url | jwks_file, audience, ca_file}]`
  (unknown keys, an empty list, a missing audience, two sources or plain `http://` off loopback
  are refused at startup); hot-reloaded like the policy (`issuers.reloaded` /
  `issuers.reload_failed`, a bad edit keeps the last good set).
- An agent may be **bound** to `{issuer, subject}` instead of holding a key: `POST /api/agents`
  with `identity` (the issuer must be configured; no `key` in the response; `agent.create`
  names the binding), `store.AgentKey.{Issuer,Subject}`, `Bound()`, the `bound:<id>` sentinel
  in `token_hash` (migration `0013_agent_identity`, one live binding per pair; retirement keeps
  the row and releases the pair), `store.AgentBindingStore.GetAgentKeyByBinding`;
  `POST /api/agents/{id}/rotate` on a bound agent is 409.
- `agentid.JWTVerifier` (same `Active()` and dormancy rules as a key), `agentid.Chain(static,
  jwt)` (ordered by the bearer's shape, both tried), `Identity.Kind` (`key` | `jwt`) reaching
  policy as `caller.identity_kind`; `evaluate` judges a bound agent as `jwt`. The console's
  agents screen shows the identity kind and the create screen takes an optional issuer and
  subject.
- Proof: `jwtid` unit tests (three algorithms; every refusal; refresh on an unknown kid, rate
  limited, a rotated key picked up and the retired one refused; an unreachable JWKS; the
  issuers file loader's refusals; the watcher), storetest `agentBinding`, and
  `api.TestWorkloadIdentity` end to end (binding, token, policy on `identity_kind`, every
  opaque 401, rotate 409, a disabled binding, the trail and the chain, `evaluate`).

- Phase 24 — risk signals. New package `internal/risk`: a per-agent score over a rolling window
  (`PAM_RISK_WINDOW_H`, default 24 h) from rows attributed to the agent by actor: chain
  `denied` ×2 and `failed` ×1; trail `command.blocked` ×5, `agent.rate_limited` ×3,
  `agent.budget_exhausted` ×5, `broker.result.redacted` ×4. Levels `low` (< 10), `elevated`
  (10–29), `high` (≥ 30). The weight table is the contract and lives in one place; a count that
  cannot be read is an error, never a zero.
- `GET /api/risk` (every agent, highest score first) and `GET /api/agents/{id}/risk` (the
  signals behind the number), both `read_audit`; console menu 9, *Display Agent Risk*.
- `PAM_RISK_SUSPEND_AT` (default 0, report only): right after a denied or failed outcome, a rate
  or budget refusal or a redaction, an agent whose score has reached the threshold is suspended
  on the spot (key disabled, parked calls withdrawn as `failed: suspended: risk`,
  `agent.suspended` in the trail under `system` with `score:` and `level:`, alerted). Reversible
  with `POST /api/agents/{id}/enable`. An executed call runs no check.
- Store: `AuditCountStore.CountAuditActions`, the primary-trail twin of `CountChainActions`,
  with migration `0011_audit_count_index`. The containment action names `command.blocked`,
  `agent.rate_limited` and `agent.budget_exhausted` now live in `store/actions.go` beside the
  broker's; the api re-exports its two and the tools use the constant.
- Proof: `api.TestRiskSignalsAndSuspension` (a clean agent is `low`; five denials make it
  `elevated` at 10; three blocked commands take it to 28 and it still runs; the sixth denial
  reaches 30 and suspends it: 401 at once, the `agent.suspended` row with `score:30` and
  `parked:1`, the alert; the other agent untouched; re-enabled, the withdrawn parked call is
  collected as `failed: suspended: risk`; an agent key is 401 on the endpoints, an auditor reads
  the sorted list), `TestRiskThresholdOff`, `risk` unit tests for the level boundaries, the
  signal order and the fail-loud path, storetest `auditCount`.

## v0.1.24 — 2026-10-22

- Phase 25 — access reviews. New package `internal/review`: seven findings computed from the
  inventory on every read (`agent_idle`, `agent_orphaned`, `key_no_expiry`, `grant_unused`,
  `grant_standing`, `credential_old`, `target_unreachable`), each with the row id, the evidence in
  days and the suggested action; `PAM_REVIEW_IDLE_DAYS` (default 30) and `PAM_REVIEW_CRED_DAYS`
  (default 90) are the periods.
- `GET /api/reviews` (`read_audit`) lists the open findings and how many are certified;
  `POST /api/reviews/{kind}/{id}/certify {note}` (`manage_agents`) keeps a finding for one period
  (`store.ReviewStore`, table `reviews`, migration `0012_reviews`, replaced by the next decision);
  `…/revoke` applies the suggestion through the inventory's own paths (grant deleted, agent
  retired, credential deleted) and answers 409 for the two findings only a human can act on.
  Audited `review.certified` / `review.revoked` under the reviewer.
- The registry's retire path is one function (`api.retireAgent`) shared by `POST
  /api/agents/{id}/retire` and the review's revoke, so both leave the same `agent.retired` row.
- Console menu 10 *Access Reviews*: 1=Certify 4=Revoke 5=Display.
- Proof: `review` unit tests (every rule, the strict idle boundary, a source error is an error),
  storetest `reviews`, `api.TestAccessReviews` and `api.TestAccessReviewPeriods` end to end.

## v0.1.23 — 2026-10-22

- Phase 24 — risk signals. New package `internal/risk`: a per-agent score over a rolling window
  (`PAM_RISK_WINDOW_H`, default 24 h) from rows attributed to the agent by actor: chain
  `denied` ×2 and `failed` ×1; trail `command.blocked` ×5, `agent.rate_limited` ×3,
  `agent.budget_exhausted` ×5, `broker.result.redacted` ×4. Levels `low` (< 10), `elevated`
  (10–29), `high` (≥ 30). The weight table is the contract and lives in one place; a count that
  cannot be read is an error, never a zero.
- `GET /api/risk` (every agent, highest score first) and `GET /api/agents/{id}/risk` (the
  signals behind the number), both `read_audit`; console menu 9, *Display Agent Risk*.
- `PAM_RISK_SUSPEND_AT` (default 0, report only): right after a denied or failed outcome, a rate
  or budget refusal or a redaction, an agent whose score has reached the threshold is suspended
  on the spot (key disabled, parked calls withdrawn as `failed: suspended: risk`,
  `agent.suspended` in the trail under `system` with `score:` and `level:`, alerted). Reversible
  with `POST /api/agents/{id}/enable`. An executed call runs no check.
- Store: `AuditCountStore.CountAuditActions`, the primary-trail twin of `CountChainActions`,
  with migration `0011_audit_count_index`. The containment action names `command.blocked`,
  `agent.rate_limited` and `agent.budget_exhausted` now live in `store/actions.go` beside the
  broker's; the api re-exports its two and the tools use the constant.
- Proof: `api.TestRiskSignalsAndSuspension` (a clean agent is `low`; five denials make it
  `elevated` at 10; three blocked commands take it to 28 and it still runs; the sixth denial
  reaches 30 and suspends it: 401 at once, the `agent.suspended` row with `score:30` and
  `parked:1`, the alert; the other agent untouched; re-enabled, the withdrawn parked call is
  collected as `failed: suspended: risk`; an agent key is 401 on the endpoints, an auditor reads
  the sorted list), `TestRiskThresholdOff`, `risk` unit tests for the level boundaries, the
  signal order and the fail-loud path, storetest `auditCount`.

## v0.1.22 — 2026-10-22

- Phase 23 — time-bound grants and just-in-time access. `store.TargetGrant` gains `expires_at`,
  `granted_by`, `justification` and `last_used_at` (migration `0010_grant_expiry`); `Live(now)`
  is the one rule, so a grant past its expiry is absent for every tool and listing on every
  replica before the minute sweep deletes the row and audits `grant.expired` under `system`.
- Two native tools: `request_access {target, minutes, justification}` writes a grant that
  expires in `minutes` (1 … `PAM_JIT_MAX_MIN`, default 480), attributed to the approver who
  allowed the call or to `policy:<rule id>`; a live grant already present is returned unchanged.
  `release_access {target}` hands the grant back. The window and the justification are refused
  before policy (`broker.ArgChecker`), so an impossible request is never parked.
- `POST /api/targets/{id}/grants` accepts `expires_in_minutes` (≤ 30 days) and `justification`
  and records the administrator as `granted_by`; the console's grants screen shows expiry, issuer
  and last use and takes both on F6. `deploy/policy.example.yaml` gains JIT rules.
- Proof: `api.TestJustInTimeAccess` (park, four-eyes, approve, collect with `granted_by`, the
  target appears and `uptime` runs on the in-process sshd, release, invisible again, a rule-issued
  staging grant, the repeat-request rule, the three refusals, an expired grant absent before the
  sweep and audited by it, the REST bounds); `storetest` case `grantLifecycle`.

## v0.1.21 — 2026-10-22

- Phase 22 — kill switch. `POST /api/killswitch {engaged, reason}` (approvers and
  administrators) throws or releases one cluster-wide stop, persisted as a `settings` row
  (migration `0009_settings`) that every replica reads within a second: while it holds every
  `tools/call` is `denied` with `kill switch engaged: <reason>` before arguments are stored or
  policy consulted (chained, fail-closed like any verdict), `broker/resume` and `broker/withdraw`
  answer `failed` without spending the token, approvals are `409` (chained as a refusal), and
  `initialize` / `tools/list` keep answering. `GET /api/killswitch` serves the state for the
  console banner. Engaging and releasing audit `killswitch.engaged` / `killswitch.released`
  through `mustAudit` (503 and the state put back when the trail is down) and alert.
- `POST /api/agents/{id}/kill {reason}` suspends one agent at once on every replica, withdraws
  its parked calls (collected as `failed: killed` once re-enabled) and audits
  `agent.killed … parked:N`; a retired agent is 409.
- `store.SettingStore` (`GetSetting`, `PutSetting`) in both stores and the conformance suite;
  `broker.WithKillSwitch`, `broker.ErrKillSwitch`, `broker.KillSwitchReason`,
  `broker.IsKillSwitchRefusal`; a replica that cannot read the switch refuses calls (fail closed).
- Console: menu 8 *Emergency Stop* (STOP / RELEASE with a reason, confirmed), option 3=Kill on
  the agents screen, and a red `*** KILL SWITCH ENGAGED ***` line on every screen while it holds.
- Proof: `api.TestKillSwitchAcrossReplicas`, `broker.TestKillSwitchGate`, storetest `settings`.

## v0.1.20 — 2026-10-22

- Phase 21 — result guardrails: secrets never come back. New package `internal/redact`: the
  credential the broker opened for a call (ssh password or key, database role password,
  upstream bearer or header) is scrubbed from the result by exact match as
  `[REDACTED:credential]`, and a built-in pattern set (PEM private keys, AWS access keys and
  secrets, GitHub and Slack tokens, JWTs, `password=`-style assignments, passwords in URLs)
  redacts by shape as `[REDACTED:<name>]`; one secret counts once.
- Tools mark what they open (`broker.MarkOpened`) and the broker scrubs native and upstream
  results alike before the result cap, in place on the decoded value so JSON stays valid and a
  benign result is untouched; the holder is emptied as the tool returns; an error message gets
  the exact scrub.
- The outcome carries `redactions` (omitted when zero); every executed chain row carries
  `redactions:N`, zero included; a count above zero writes `broker.result.redacted` to the
  primary trail under the agent (`call:`, `tool:`, `redactions:`) and sends an alert of the
  same type.
- `PAM_REDACT_FILE` adds operator patterns (one Go regexp per line, optional `name=` prefix,
  `#` comments), hot-reloaded within `PAM_CONFIG_RELOAD_SEC` (`redact.reloaded` /
  `redact.reload_failed`); a file that yields nothing is a startup error; the built-ins cannot
  be switched off.
- Proof: `redact` unit tests (every built-in, exact longest-first, JSON validity, file load and
  reload), `broker.TestOpenedSecretsScrubbedAndForgotten`, `api.TestResultRedaction` end to
  end (a host printing its own password, an upstream handing back a private key, a benign
  result untouched, trail and alert, no secret anywhere). `sshtest` gains `showpw`, `mcptest`
  gains `pem`.

## v0.1.19 — 2026-10-22

- Phase 20 — policy simulation. `POST /api/policy/evaluate {agent, tool, args}` answers the live
  policy's verdict (`effect`, `rule_id`, `scope`, `reason`; `refused` when the schema gate or the
  argument cap would stop the call before policy) for a would-be call, judged as the broker
  judges it; nothing runs, nothing is chained, no rate or budget is consumed; audited
  `policy.evaluated`.
- `POST /api/policy/simulate {policy, since, limit}` loads a candidate policy with the live loader
  (a bad file is 400 with the loader's message; the engine in force is untouched) and replays the
  recorded verdict rows (`requested`, `denied`, `pending_approval`; arguments from `call_args`)
  through the live and the candidate engine: `rows`, `skipped`, `changed`, up to 500 itemised
  `changes` (call, agent, tool, from/to effect and rule) and `unmatched_rules`; audited
  `policy.simulated`.
- `pamvmcp -checkpolicy FILE` validates a policy file offline with the same loader (exit 0 = ok).
- `broker.ParseFields` reads a `key:"quoted"` audit detail back (the inverse of `broker.Field`);
  `broker.CallerOf`, `ArgCap` and `ValidToolName` are exported so the judgement outside
  `ProcessCall` is the same one.
- Console: menu 7, *Evaluate Policy*. Both endpoints need `read_audit`; agents never reach them.
  Routes 36 → 38. Kubernetes image tag v0.1.19.

## v0.1.18 — 2026-10-22

- Roadmap: Phases 19–43 planned as the agentic-PAM plan (2026-10-22), benchmarked against
  Idira (Palo Alto Networks, the CyberArk estate) and BeyondTrust Pathfinder; Phases 19–30 are
  the committed next run, one tag each (Phase N ships as `v0.1.(N−1)`).
- Phase 19 — the agent registry. An agent key carries `purpose` (≤ 256 runes), `kind` (the
  client family, name-shaped) and `environment` (name-shaped), settable on `POST /api/agents`
  and `PATCH /api/agents/{id}`, and a computed `status` (`active` | `suspended` | `retired`) in
  every response. Policy reads the context as `caller.agent_kind` and `caller.environment`,
  absent when unset. `POST /api/agents/{id}/owner` transfers accountability to another existing
  user (four-eyes follows; audited `agent.owner_changed from: to:`). `POST /api/agents/{id}/retire`
  decommissions in one store transaction: `retired_at`, the token hash replaced by a sentinel,
  the grants deleted; parked calls are withdrawn (`broker.WithdrawAllOf`, collected as
  `failed: agent retired`); the row stays and the name is never reused; enable, disable, edit
  and retire are then 409. Audit `agent.updated`, `agent.owner_changed`, `agent.retired`;
  `agent.create` carries `kind:` and `environment:`. Migration `0008_agent_registry`;
  `store.AgentRegistryStore` in both stores and the conformance suite. Console: agents screen
  shows kind, environment and status, `2=Change owner`, `7=Retire`, create takes the fields.
  Example rule in `deploy/policy.example.yaml`. Routes 36 → 39.

## v0.1.17 — 2026-10-21

- Phase 18 — a second self-audit of v0.1.16, recorded in `docs/SECURITY-GAPS.md` as G32–G39 plus
  documentation drift and closed one commit each:
- G32: the declared MCP client string is clipped to 128 runes (`mcp.MaxClientLen`) before it is
  cached or written to the chain; a `tools/call` name outside `^[A-Za-z0-9_-]{1,64}$` is refused
  before any work (`failed`), never cached or echoed at the caller's length.
- G33: an `initialize` inside a JSON-RPC batch sent with a live `Mcp-Session-Id` is refused with
  400, as the single form already was.
- G34: an agent's `owner` is stored as the owning user's canonical (lowercase) username, so policy's
  exact `caller.on_behalf_of` / `not_agents` comparisons agree with four-eyes and offboarding.
- G35: a `require_approval` call whose `pending_approval` chain row cannot be written is un-parked
  and refused (`failed: audit log unavailable; call refused`) instead of returning a resume token.
- G36: `POST /api/approvals/{id}/approve|deny` answers with `agent` set and the
  `broker.approval.granted|denied` audit rows carry `agent:"<name>"` instead of `agent:-`.
- G37: an upstream tool whose schema uses `items` in its array (tuple) form is skipped at pin
  time (`upstream.tool_skipped … keyword:items[]`) instead of being pinned unevaluated.
- G38: `go.mod` pins `toolchain go1.27.3` (GO-2026-6809 / CVE-2026-111943 in `crypto/x509`).
- G39: both listeners set `ReadTimeout` 30s and `IdleTimeout` 2m beside `ReadHeaderTimeout`.
- Docs: every stamp at v0.1.17, the v0.1.16 hardening row added to the low-level change log, the stale
  "rate defaults to off" bullet corrected, the migration-0005 comment explained, postgres targets
  named in the manual's opening. Kubernetes image tag v0.1.17.

## v0.1.16 — 2026-10-19

- Phase 17 hardening, one commit each: CI tools pinned and checksum-verified; warnings when the
  control-plane or target database leg is not TLS-verified; a verdict that cannot be chained is
  reported as unrecorded; scope values sanitised; credentials inserted already sealed; Kubernetes
  egress for database targets, PodDisruptionBudget and topology spread; no `initialize` on a live
  session; constant-time custody compare; tests for custody, the remaining admin handlers and
  split listeners.

## v0.1.15 — 2026-10-19

- Phase 17 — the Low audit findings, one commit each: redacted upstream credentials, approver-
  scoped queue, `broker/withdraw`, resume-token sweep, aligned run counts and chain timestamps,
  console postgres targets, hot-reloaded policy and deny list (bad files refused), capped key
  lifetime, no store error text to clients, signed bounded alert webhook, stricter JSON-Schema
  gate, in-place rotation of agent keys and user tokens. New: `PAM_CONFIG_RELOAD_SEC`,
  `PAM_ALERT_WEBHOOK_SECRET`, `POST /api/agents/{id}/rotate`, `POST /api/users/{id}/rotate`.
  Migration 0007.

## v0.1.14 — 2026-10-19

- Phase 16 — gaps G6, G13, G14, G18: `db_query` escape-hatch tripwire and server-side statement
  timeout, SQL deny-list patterns, least-privilege guidance; paged chain listing
  (`?after=&limit=`) and verification; TLS-safe `-healthcheck`, `/readyz` pings the store; CI
  proves the decision claim on PostgreSQL and boots the image. All High and Medium audit
  findings are now closed.

## v0.1.13 — 2026-10-19

- Phase 15 — bounding and throttling (gaps G5, G8, G9, G10, G16, G17): failed-auth throttling
  per client address (`PAM_AUTH_RATE_PER_MIN`, `PAM_TRUSTED_PROXY_HOPS`), chain-counted per-agent
  rate (default 120/min), batch cap of 32, per-agent parked cap of 32, throttled `last_used_at`,
  byte-bounded database results, array-aware result cap, no result caching, resume reports
  "executing" mid-decision with a collection grace (`PAM_APPROVAL_GRACE_MIN`), executions
  detached from the requester's connection.

## v0.1.12 — 2026-10-19

- Phase 14 — HA and lifecycle (gaps G2, G3, G4, G11, G12, G15, G19): upstream tool registry
  follows the store (pin fingerprint, drift deletes the pin, deleted targets drop their tools,
  pinned-target id check); stateless HMAC-signed MCP session ids any replica accepts; deleting a
  user suspends their agents; reserved usernames; fail-loud tool load. `api.New` now returns an
  error; `Options.SessionKey` is required with the MCP front door.

## v0.1.11 — 2026-10-19

- Phase 13 — chain fidelity (gaps G1, G7): full argument and result digests on every chain row,
  complete arguments persisted by digest before policy (`call_args`, migration 0006,
  `GET /api/runs/args/{hash}`), fail-closed approval decision rows naming the approver.
- Self-audit of Phases 0–12 recorded in `docs/SECURITY-GAPS.md` (0 Critical, 6 High, 12 Medium,
  13 Low, 15 Hardening).

## v0.1.10 — 2026-10-19

- Phase 12 — review of Phases 9–11: run `pending` counts settle on decision; run columns
  (`session_id`, `client`) are covered by the chain HMAC; the resumed event keeps the client;
  action names live once in `store/actions.go`; the conformance suite covers the run methods;
  deterministic run ordering; `limit` clamped once; shared chain query in pgstore.

## v0.1.9 — 2026-10-19

- Phase 11 — agent runs: chain rows indexed by MCP session and declared client (migration
  0005); `GET /api/runs` and `GET /api/runs/{session}`; console menu 6 *Display Agent Runs*
  reassembles one conversation from the hash chain.

## v0.1.8 — 2026-10-19

- Phase 10 — `db_query` for PostgreSQL targets: one statement per call with the vaulted role
  password injected just in time; `mode: read_only` enforced by the server, `read_write` for
  policy to park; deny list applies to SQL; rows and bytes bounded; `PAM_DB_TIMEOUT_SEC`,
  `PAM_DB_MAX_ROWS`, `PAM_DB_SSLMODE`. pgstore migration 0004 (`targets.database`).

## v0.1.7 — 2026-10-19

- Phase 9 — HA parked calls: parked `require_approval` calls and their decided outcomes
  (vault-sealed) live in the store; the row delete is the decision claim; any replica can list,
  decide, withdraw, sweep or hand back a call. pgstore migration 0003. The Kubernetes
  Deployment runs two replicas.

## v0.1.6 — 2026-10-19

- Phase 8 — hardening: per-agent rate limit and rolling daily budget (counted from the audit
  chain, fail closed), alert webhook for security events, `GET /api/audit/verify`, `/head`,
  `/chain` and `/ocsf` (OCSF API Activity / Detection Finding). Every roadmap phase has now
  shipped.

## v0.1.5 — 2026-10-19

- Phase 7 — PostgreSQL and deployment: `pgstore` (pgx, embedded migrations applied at start,
  advisory-locked chain appends, atomic token spend), the `storetest` conformance suite run
  against memstore and live PostgreSQL, `deploy/docker` (distroless non-root image with
  `-healthcheck`, Compose with hardened Postgres) and `deploy/k8s` (restricted Pod Security,
  two Services, NetworkPolicy, ConfigMap for policy + deny list, kustomization). Docker and
  Kubernetes are the only supported deployments.

## v0.1.4 — 2026-10-19

- Phase 6 — the 5250 console: an embedded AS/400-style green-screen for administrators,
  approvers and auditors at `/` on the administration listener (never the agent front door),
  keyboard-first, role-aware menu, every shipped capability operable from it; strict per-request
  CSP nonce; `node --check` of the inline script as a Go test.

## v0.1.3 — 2026-10-19

- Phase 5 — upstream MCP gateway: targets of kind `mcp` with a vaulted `bearer`/`header`
  credential; `POST /api/targets/{id}/pin` discovers and pins the upstream's tools (hash of
  name + description + schema); pinned tools are brokered as `<target>__<tool>` with the
  upstream's own JSON Schema enforced before policy; a changed tool is refused, hidden and
  audited (`upstream.tools_drifted`) until re-pinned; the credential is injected per call and
  never returned. `internal/mcp` gains a Streamable HTTP client (JSON and SSE responses, TLS CA
  pinning, plaintext refused by default, no redirects).

## v0.1.2 — 2026-10-19

- Phase 4 — human in the loop: `require_approval` parks the call with a single-use resume token
  (stored as a hash, bound to the parking agent); `GET /api/approvals`,
  `POST /api/approvals/{id}/approve|deny`; approver-group separation of duties; four-eyes with no
  administrator exception; re-validation of the agent at decision time (409); expiry sweep;
  `broker/resume` over MCP; withdraw. Results are delivered once to the agent, never to the
  approver. Fixed: a parked outcome was cached before its status was set.

## v0.1.1 — 2026-10-19

- Phase 3 — just-in-time SSH execution: `ssh_exec` runs one command on a granted ssh target with
  the vaulted credential opened only between decrypt and dial; `cmdguard` deny list
  (`PAM_COMMAND_DENY_FILE`, fatal when empty) refuses and audits `command.blocked` before any
  dial; host-key pinning via `PAM_SSH_KNOWN_HOSTS`; output bounded at 4 MiB and reported as
  `truncated`; non-zero exit is a result. Proven against an in-process sshd that accepts only
  the vaulted password. Deployment target fixed to Docker and Kubernetes only.

## v0.1.0 — 2026-10-19

The first release that brokers an agent: an MCP server that authenticates an agent, decides
every tool call against policy, and audits it into a hash chain.

- Phase 2 — the agent front door: `agentid` (static keys → verified identity with an accountable
  owner), `policy` (YAML rules over caller + tool + args, first match wins, implicit deny,
  presence-safe operators, `scope`, `ttl_seconds` only where it means something), `auditchain`
  (keyed-HMAC chain + ed25519 signed head, keys under vault-sealed custody), `broker` (schema
  validation before policy, capability backstop, chain-before-execute, result cap, outcome
  cache), `mcp` (JSON-RPC 2.0, revision negotiation, bounded sessions) and the Streamable HTTP
  transport at `/mcp` with `list_targets` / `list_credentials` answering for granted targets
  only. Optional split listener (`PAM_MCP_ADDR`).

- Phase 1 — inventory and administration: `store` contract + `memstore`, `auth` (admin /
  approver / auditor humans, non-human agent role, capability matrix, bootstrap-key and
  user-token resolver), the admin REST API (targets, vaulted credentials, agent keys with a
  mandatory human owner, agent→target grants, users, audit) with `authz` by capability and an
  audit event on every sensitive action. The binary now serves the API.

- Phase 0 — foundations: vault (envelope encryption, local KEK), strict configuration,
  structured logging, the `pamvmcp` binary (`-genkey`, `-version`, `-healthcheck`, `/healthz`),
  CI gates, and the living architecture and threat-model documents.
