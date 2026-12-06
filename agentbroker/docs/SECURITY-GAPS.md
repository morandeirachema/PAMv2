# PAMv2 agent broker — Security self-audit

> 🟢 **Living document** — updated in the same change as the code (see the [docs hub](README.md)).

> **Purpose.** A self-audit of the agent broker: what is open, the residual risks kept on
> purpose, and an index of every finding already closed. The [threat model](AGENT-THREAT-MODEL.md)
> lists the known boundaries, which are not repeated here. The server keeps
> [its own](../../docs/SECURITY-GAPS.md).
>
> Last updated: 2026-12-07 · Reflects: PAMv2 v0.1.0.

## Open findings

None. All 80 findings, G1 to G80, are closed, each with a test that fails without its fix.

## Residual risks

Kept on purpose, each with the reason and the operator's way around it:

- **`PAM_DB_SSLMODE=require` does not verify a target database's certificate.** It is the
  default because verification needs a CA only the operator can provide; startup warns, and the
  [manual](MANUAL.md) recommends `verify-full`.
- **Without `PAM_SSH_KNOWN_HOSTS`, an `ssh_exec` target's host key is not checked**, so a
  machine in the middle could receive a password credential. Startup logs it; pin the keys, or
  use `ssh_ca` credentials, which carry no password.
- **The daily call budget is off by default** (`PAM_AGENT_BUDGET_PER_DAY=0`): a sensible total
  depends on the deployment. The per-agent rate defaults to 120 calls a minute.
- **Policy cannot address nested arguments**: `args.a.b` is a literal key, so an upstream tool
  with nested inputs can be matched only on the whole object.
- **The `withdrawn` and `resumed` chain rows are best-effort**, by design: the call they follow
  was already recorded fail-closed, and neither row authorises anything.

## Closed findings

80 findings, one line each, grouped by the review that found them. The full account of each
(what it was, why it mattered, how it was closed and proven) is in this file's git history, and
the phases named here are in [PAMvMCP's roadmap](../../docs/history/PAMvMCP-ROADMAP.md).

<a id="high"></a>
**First audit (2026-10-19), high severity**

| # | Finding | Closed |
|---|---|---|
| <a id="g1-the-chain-records-only-a-prefix-of-each-argument-and-a-64-bit-result-digest--closed"></a>G1 | The chain records only a prefix of each argument and a 64-bit result digest | the review of 2026-10-19 |
| <a id="g2-deleting-an-upstream-target-leaves-its-tools-registered-recreating-the-name-rebinds-them-to-the-old-target--closed"></a>G2 | Deleting an upstream target leaves its tools registered; recreating the name rebinds them to the old target | the review of 2026-10-19 |
| <a id="g3-the-upstream-tool-registry-is-per-process-re-pin-drift-and-delete-do-not-propagate-across-replicas--closed"></a>G3 | The upstream tool registry is per process: re-pin, drift and delete do not propagate across replicas | the review of 2026-10-19 |
| <a id="g4-mcp-sessions-live-in-one-replicas-memory-and-the-kubernetes-service-has-no-affinity--closed"></a>G4 | MCP sessions live in one replica's memory and the Kubernetes Service has no affinity | the review of 2026-10-19 |
| <a id="g5-failed-authentication-is-not-throttled-on-either-surface--closed"></a>G5 | Failed authentication is not throttled on either surface | the review of 2026-10-19 |
| <a id="g6-db_query-read-only-mode-does-not-stop-server-side-side-effects-no-sql-tripwires-ship-least-privilege-is-not-required--closed"></a>G6 | `db_query` read-only mode does not stop server-side side effects; no SQL tripwires ship; least privilege is not required | the review of 2026-10-19 |

<a id="medium"></a>
**First audit (2026-10-19), medium severity**

| # | Finding | Closed |
|---|---|---|
| <a id="g7-the-approval-decision-row-is-best-effort-an-approved-execution-can-appear-in-the-chain-without-its-approver--closed"></a>G7 | The approval decision row is best-effort; an approved execution can appear in the chain without its approver | the review of 2026-10-19 |
| <a id="g8-the-result-byte-cap-is-ineffective-for-array-shaped-data-dbexec-bounds-rows-not-bytes-results-are-retained-in-a-cache-nothing-reads--closed"></a>G8 | The result byte cap is ineffective for array-shaped data; `dbexec` bounds rows, not bytes; results are retained in a cache nothing reads | the review of 2026-10-19 |
| <a id="g9-one-agent-can-exhaust-shared-capacity--closed"></a>G9 | One agent can exhaust shared capacity | the review of 2026-10-19 |
| <a id="g10-brokerresume-misreports-during-and-after-a-decision--closed"></a>G10 | `broker/resume` misreports during and after a decision | the review of 2026-10-19 |
| <a id="g11-deleting-a-user-orphans-the-agents-they-own-delete-audit-rows-carry-only-ids--closed"></a>G11 | Deleting a user orphans the agents they own; delete audit rows carry only ids | the review of 2026-10-19 |
| <a id="g12-the-username-namespace-collides-with-the-bootstrap-principal-and-with-role-names-used-in-approvers--closed"></a>G12 | The username namespace collides with the bootstrap principal and with role names used in `approvers:` | the review of 2026-10-19 |
| <a id="g13-get-apiauditchain-is-unclamped-and-verify-loads-the-whole-chain--closed"></a>G13 | `GET /api/audit/chain` is unclamped and `verify` loads the whole chain | the review of 2026-10-19 |
| <a id="g14-health-checks-break-the-moment-native-tls-is-enabled-readyz-never-touches-the-store--closed"></a>G14 | Health checks break the moment native TLS is enabled; `/readyz` never touches the store | the review of 2026-10-19 |
| <a id="g15-a-failed-loadupstreamtools-at-startup-is-logged-not-fatal--closed"></a>G15 | A failed `loadUpstreamTools` at startup is logged, not fatal | the review of 2026-10-19 |
| <a id="g16-the-per-agent-rate-limit-is-per-replica--closed"></a>G16 | The per-agent rate limit is per replica | the review of 2026-10-19 |
| <a id="g17-request-context-cancellation-records-failed-for-side-effects-that-ran--closed"></a>G17 | Request-context cancellation records `failed` for side effects that ran | the review of 2026-10-19 |
| <a id="g18-ci-does-not-prove-the-ha-claim-on-postgresql-never-boots-the-image-and-the-manifests-pin-a-stale-image--closed"></a>G18 | CI does not prove the HA claim on PostgreSQL, never boots the image, and the manifests pin a stale image | the review of 2026-10-19 |

<a id="low"></a>
**First audit (2026-10-19), low severity**

| # | Finding | Closed |
|---|---|---|
| <a id="g19-session-eviction-across-agents--closed"></a>G19 | Session eviction across agents | the review of 2026-10-19 |
| <a id="g20-the-raw-json-schema-gate-accepts-what-it-does-not-understand--closed"></a>G20 | The raw JSON Schema gate accepts what it does not understand | the review of 2026-10-19 |
| <a id="g21-upstream-error-text-and-content-pass-through-unredacted--closed"></a>G21 | Upstream error text and content pass through unredacted | the review of 2026-10-19 |
| <a id="g22-get-apiapprovals-shows-every-pending-calls-arguments-to-every-approver--closed"></a>G22 | `GET /api/approvals` shows every pending call's arguments to every approver | the review of 2026-10-19 |
| <a id="g23-withdraw-is-unreachable-from-the-agent-surface--closed"></a>G23 | `Withdraw` is unreachable from the agent surface | the review of 2026-10-19 |
| <a id="g24-resume_tokens-is-never-pruned--closed"></a>G24 | `resume_tokens` is never pruned | the review of 2026-10-19 |
| <a id="g25-store-divergences-the-suite-does-not-catch--closed"></a>G25 | Store divergences the suite does not catch | the review of 2026-10-19 |
| <a id="g26-the-console-cannot-create-postgres-targets-or-their-credentials--closed"></a>G26 | The console cannot create `postgres` targets or their credentials | the review of 2026-10-19 |
| <a id="g27-policy-and-deny-list-are-loaded-once--closed"></a>G27 | Policy and deny list are loaded once | the review of 2026-10-19 |
| <a id="g28-expires_in_days-overflows-timeduration--closed"></a>G28 | `expires_in_days` overflows `time.Duration` | the review of 2026-10-19 |
| <a id="g29-store-error-text-reaches-clients-on-500s--closed"></a>G29 | Store error text reaches clients on 500s | the review of 2026-10-19 |
| <a id="g30-the-alert-webhook-is-unauthenticated-and-unbounded--closed"></a>G30 | The alert webhook is unauthenticated and unbounded | the review of 2026-10-19 |
| <a id="g31-no-rotation-path-for-any-long-lived-secret--closed"></a>G31 | No rotation path for any long-lived secret | the review of 2026-10-19 |

<a id="second-audit-2026-10-21"></a>
**Second audit (2026-10-21)**

| # | Finding | Closed |
|---|---|---|
| <a id="g32-the-declared-client-name-and-the-tool-name-are-retained-with-no-byte-bound--closed"></a>G32 | The declared client name and the tool name are retained with no byte bound | the review of 2026-10-21 |
| <a id="g33-an-initialize-inside-a-json-rpc-batch-re-initializes-a-live-session--closed"></a>G33 | An `initialize` inside a JSON-RPC batch re-initializes a live session | the review of 2026-10-21 |
| <a id="g34-the-agent-owners-case-is-preserved-while-every-other-identity-comparison-is-case-insensitive--closed"></a>G34 | The agent owner's case is preserved while every other identity comparison is case-insensitive | the review of 2026-10-21 |
| <a id="g35-the-pending_approval-withdrawn-and-resumed-chain-rows-are-best-effort--closed"></a>G35 | The `pending_approval`, `withdrawn` and `resumed` chain rows are best-effort | the review of 2026-10-21 |
| <a id="g36-brokerapprovalgranted--denied-primary-trail-rows-carry-a-literal-agent---closed"></a>G36 | `broker.approval.granted` / `.denied` primary-trail rows carry a literal `agent:-` | the review of 2026-10-21 |
| <a id="g37-the-json-schema-gate-neither-flags-nor-evaluates-the-draft-4-tuple-form-of-items--closed"></a>G37 | The JSON Schema gate neither flags nor evaluates the draft-4 tuple form of `items` | the review of 2026-10-21 |
| <a id="g38-toolchain-advisory-go-2026-6809--closed"></a>G38 | Toolchain advisory GO-2026-6809 | the review of 2026-10-21 |
| <a id="g39-both-http-servers-set-only-readheadertimeout--closed"></a>G39 | Both HTTP servers set only `ReadHeaderTimeout` | the review of 2026-10-21 |

<a id="review-of-pamvmcp-phases-1930-2026-10-22"></a>
**Review of PAMvMCP Phases 19–30 (2026-10-22)**

| # | Finding | Closed |
|---|---|---|
| <a id="g40-db_query-rows-are-never-scrubbed-by-the-redactor--closed-review-fixes-v0130"></a>G40 | `db_query` rows are never scrubbed by the redactor | PAMvMCP v0.1.30 |
| <a id="g41-the-kill-switch-feeds-the-risk-score-and-can-suspend-every-agent--closed-review-fixes-v0130"></a>G41 | The kill switch feeds the risk score and can suspend every agent | PAMvMCP v0.1.30 |
| <a id="g42-a-jwks-fetch-runs-under-the-verifier-wide-lock-unthrottled-until-keys-load--closed-review-fixes-v0130"></a>G42 | A JWKS fetch runs under the verifier-wide lock, unthrottled until keys load | PAMvMCP v0.1.30 |
| <a id="g43-two-concurrent-signer-rotations-both-succeed-and-one-lineage-entry-is-lost--closed-review-fixes-v0130"></a>G43 | Two concurrent signer rotations both succeed and one lineage entry is lost | PAMvMCP v0.1.30 |
| <a id="g44-policy-simulation-replays-every-recorded-call-as-identity-kind-key--closed-review-fixes-v0130"></a>G44 | Policy simulation replays every recorded call as identity kind `key` | PAMvMCP v0.1.30 |
| <a id="g45-retirement-withdraws-parked-calls-before-it-retires-the-agent--closed-review-fixes-v0130"></a>G45 | Retirement withdraws parked calls before it retires the agent | PAMvMCP v0.1.30 |
| <a id="g46-release_access-tells-an-unknown-target-from-one-the-agent-holds-no-grant-on--closed-review-fixes-v0130"></a>G46 | `release_access` tells an unknown target from one the agent holds no grant on | PAMvMCP v0.1.30 |
| <a id="g47-a-re-enabled-risk-suspended-agent-is-suspended-again-by-its-next-refusal--closed-review-fixes-v0130"></a>G47 | A re-enabled risk-suspended agent is suspended again by its next refusal | PAMvMCP v0.1.30 |
| <a id="g48-the-start-up-vault-check-locks-every-vault-row-in-one-transaction--closed-review-fixes-v0130"></a>G48 | The start-up vault check locks every vault row in one transaction | PAMvMCP v0.1.30 |
| <a id="g49-pamvmcp-phase-1930-action-names-live-outside-storeactionsgo--closed-review-fixes-v0130"></a>G49 | PAMvMCP Phase 19–30 action names live outside `store/actions.go` | PAMvMCP v0.1.30 |

<a id="review-of-pamvmcp-phases-3143-2026-11-28"></a>
**Review of PAMvMCP Phases 31–43 (2026-11-28)**

| # | Finding | Closed |
|---|---|---|
| <a id="g50-the-rows-that-follow-an-execution-and-a-decided-calls-outcome-ride-the-requesters-connection--closed"></a>G50 | The rows that follow an execution, and a decided call's outcome, ride the requester's connection | the review of 2026-11-28 |
| <a id="g51-the-chain-row-of-a-call-refused-for-oversized-arguments-summarises-every-argument--closed"></a>G51 | The chain row of a call refused for oversized arguments summarises every argument | the review of 2026-11-28 |
| <a id="g52-a-chain-row-can-name-an-args_sha256-nothing-resolves--closed"></a>G52 | A chain row can name an `args_sha256` nothing resolves | the review of 2026-11-28 |
| <a id="g53-a-decided-outcome-that-cannot-be-stored-is-only-logged--closed"></a>G53 | A decided outcome that cannot be stored is only logged | the review of 2026-11-28 |
| <a id="g54-a-scope-refusals-trail-row-names-the-batchs-first-method--closed"></a>G54 | A scope refusal's trail row names the batch's first method | the review of 2026-11-28 |
| <a id="g55-module-advisory-go-2026-5932-in-golangorgxcrypto--closed"></a>G55 | Module advisory GO-2026-5932 in `golang.org/x/crypto` | the review of 2026-11-28 |

<a id="review-of-pamvmcp-phases-4548-2026-11-28"></a>
**Review of PAMvMCP Phases 45–48 (2026-11-28)**

| # | Finding | Closed |
|---|---|---|
| <a id="g56-a-token-request-can-outlast-the-lease-that-serialises-refreshes--closed"></a>G56 | A token request can outlast the lease that serialises refreshes | the review of 2026-11-28 |
| <a id="g57-the-expiry-sweep-deletes-a-login-that-is-being-completed--closed"></a>G57 | The expiry sweep deletes a login that is being completed | the review of 2026-11-28 |
| <a id="g58-the-decision-links-page-does-not-say-for-whom-the-call-was-made--closed"></a>G58 | The decision link's page does not say for whom the call was made | the review of 2026-11-28 |
| <a id="g59-with-the-front-door-off-a-login-is-refused-for-a-reason-that-is-not-the-reason--closed"></a>G59 | With the front door off, a login is refused for a reason that is not the reason | the review of 2026-11-28 |

<a id="review-of-pamvmcp-phase-50-2026-11-30"></a>
**Review of PAMvMCP Phase 50 (2026-11-30)**

| # | Finding | Closed |
|---|---|---|
| <a id="g61-a-per-user-upstream-connection-is-matched-by-the-sub-alone--closed"></a>G61 | A per-user upstream connection is matched by the `sub` alone | the review of 2026-11-30 |
| <a id="g60-a-decision-link-is-spent-by-a-refusal-that-leaves-the-call-waiting--closed"></a>G60 | A decision link is spent by a refusal that leaves the call waiting | the review of 2026-11-30 |
| <a id="g62-an-answer-says-nothing-changed-when-the-change-could-not-be-undone--closed"></a>G62 | An answer says nothing changed when the change could not be undone | the review of 2026-11-30 |
| <a id="g63-policy-cannot-tell-which-issuer-vouched-for-calleruser--closed"></a>G63 | Policy cannot tell which issuer vouched for `caller.user` | the review of 2026-11-30 |

<a id="review-of-pamvmcp-phases-5253-2026-11-30"></a>
**Review of PAMvMCP Phases 52–53 (2026-11-30)**

| # | Finding | Closed |
|---|---|---|
| <a id="g64-a-second-start-in-one-browser-breaks-the-first--closed"></a>G64 | A second start in one browser breaks the first | the review of 2026-11-30 |
| <a id="g65-a-public-address-with-a-path-breaks-every-sign-in-and-login--closed"></a>G65 | A public address with a path breaks every sign-in and login | the review of 2026-11-30 |
| <a id="g66-a-key-files-unused-ca_file-stops-an-upgrade--closed"></a>G66 | A key file's unused `ca_file` stops an upgrade | the review of 2026-11-30 |
| <a id="g67-a-refusal-names-the-wrong-cause--closed"></a>G67 | A refusal names the wrong cause | the review of 2026-11-30 |
| <a id="g68-any-proven-human-can-register-oauth-clients-at-an-upstream-without-bound--closed"></a>G68 | Any proven human can register OAuth clients at an upstream without bound | the review of 2026-11-30 |

<a id="review-of-pamvmcp-phases-5560-2026-12-01"></a>
**Review of PAMvMCP Phases 55–60 (2026-12-01)**

| # | Finding | Closed |
|---|---|---|
| <a id="g69-a-modern-clients-plan-is-stranded-while-it-waits-for-its-approver--closed"></a>G69 | A modern client's plan is stranded while it waits for its approver | the review of 2026-12-01 |
| <a id="g70-a-half-made-sql-server-login-loses-its-record--closed"></a>G70 | A half-made SQL Server login loses its record | the review of 2026-12-01 |
| <a id="g71-a-parked-call-or-a-plans-step-survives-a-re-pin-of-its-upstream-tool--closed"></a>G71 | A parked call or a plan's step survives a re-pin of its upstream tool | the review of 2026-12-01 |
| <a id="g72-a-left-behind-login-the-sweep-can-never-drop-is-said-only-once--closed"></a>G72 | A left-behind login the sweep can never drop is said only once | the review of 2026-12-01 |
| <a id="g73-a-collections-row-names-the-digest-of-no-arguments--closed"></a>G73 | A collection's row names the digest of no arguments | the review of 2026-12-01 |

<a id="found-while-building-pamvmcp-phase-62-2026-12-01"></a>
**Found while building PAMvMCP Phase 62 (2026-12-01)**

| # | Finding | Closed |
|---|---|---|
| <a id="g74-a-key-its-issuer-withdrew-keeps-verifying--closed"></a>G74 | A key its issuer withdrew keeps verifying | the review of 2026-12-01 |

<a id="review-of-pamvmcp-phases-6268-2026-12-01"></a>
**Review of PAMvMCP Phases 62–68 (2026-12-01)**

| # | Finding | Closed |
|---|---|---|
| <a id="g75-an-outage-on-the-operators-side-is-counted-against-every-agent--closed"></a>G75 | An outage on the operator's side is counted against every agent | the review of 2026-12-01 |
| <a id="g76-an-upstreams-own-words-can-have-a-user-sent-to-connect-a-login--closed"></a>G76 | An upstream's own words can have a user sent to connect a login | the review of 2026-12-01 |
| <a id="g77-ipv6-ranges-that-are-nobodys-internet-are-read-as-public--closed"></a>G77 | IPv6 ranges that are nobody's Internet are read as public | the review of 2026-12-01 |
| <a id="g78-a-proof-of-possession-is-held-to-an-address-the-sender-names--closed"></a>G78 | A proof of possession is held to an address the sender names | the review of 2026-12-01 |

<a id="found-reading-the-tree-after-the-merge-2026-12-05"></a>
**Found reading the tree after the merge (2026-12-05)**

| # | Finding | Closed |
|---|---|---|
| <a id="g79-the-bootstrap-key-was-compared-as-it-stood-and-the-comparison-showed-its-length--closed-pamv2-after-pamvmcp-phase-0"></a>G79 | The bootstrap key was compared as it stood, and the comparison showed its length | PAMv2's first review, 2026-12-05 |
| <a id="g80-an-agent-could-carry-a-humans-name-or-the-systems--closed-pamv2-after-pamvmcp-phase-0"></a>G80 | An agent could carry a human's name, or the system's | PAMv2's first review, 2026-12-05 |

## Change log

| Date | Change |
|---|---|
| 2026-12-07 | Rewritten for PAMv2: open findings (none), the residual risks in full, and every closed finding as one line of an index. The full text of each is in git history. |
