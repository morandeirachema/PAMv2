# PAMv2 server — External Infrastructure & Accounts Checklist

> 🟢 **Living document** — updated in the same change as the code, without a separate ask (see the [docs hub](README.md)).

> **Purpose.** PAMv2 follows a hard rule: *every phase is fully functional and
> tested end-to-end without faking the security-critical path.* Where a feature
> can only be **verified honestly against a real external system or a paid
> account**, we build the code, test it against an in-process fake or mock, and
> record the real-world dependency here rather than pretend it was validated
> live. This is the operator's checklist of what you must stand up (and what to
> re-verify) before relying on each capability in production.
>
> Last updated: 2026-12-18 · Reflects: PAMv2 v0.4.5.

## Legend

- **CI proof** — how the code is exercised in the automated test suite today.
  - `fake/mock` — an in-process fake or mock stands in for the external system
    (the protocol/logic is tested; the third party is not contacted).
  - `SoftHSM2` / `mock server` — a real software implementation is run in CI.
  - `— none` — no automated test; the code path needs live infra even to smoke-test.
- **You must provide** — the external infrastructure or account to run it for real.
- **Verify** — what to check once the real system is wired up.

---

## 1. Identity providers & directories (accounts)

| Capability | Env / code | CI proof | You must provide | Verify |
|---|---|---|---|---|
| **RADIUS login / second factor** | `PAM_RADIUS_*`, `internal/radius`, `internal/auth/radius.go` | `radiustest`, a real in-process RFC 2865 server (PAP recovered, replies signed) | A FreeRADIUS / NPS / token gateway accepting PAP | Accept, reject, a challenge for a code, and a wrong shared secret (the reply is ignored) behave as the tests say |
| **Active Directory / LDAP login** | `PAM_LDAP_*`, `internal/auth/ldap.go` | fake `ldapConn` | An AD/LDAPS directory + a service (bind) account | User bind verifies the password; `memberOf` groups map to roles; LDAPS cert validates |
| **Microsoft Entra ID (Azure AD)** | `PAM_ENTRA_*`, `internal/auth/entra.go` | mock token endpoint + RS256 JWKS | An Entra tenant + app registration (client id/secret) | ROPC returns an id_token; its signature validates against the tenant JWKS; app roles/groups map |
| **OIDC Authorization Code + PKCE** | `PAM_OIDC_*`, `internal/oidc` | RSA-signed token, mock IdP | An OIDC IdP (Okta/Keycloak/Entra/Google) | Auth-code round-trip; ID-token signature/iss/aud/nonce/exp verified; IdP-side MFA/Conditional Access applies |
| **RADIUS answers carry a Message-Authenticator** (2026-12 review, SECURITY-GAPS CV) | `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` (default `true`), `internal/radius` | `radiustest` as a patched server (signs every answer) and, with `Legacy`, as one that does not | The RADIUS server you will actually use | With the default setting a correct password signs in and a wrong one is refused. A sign-in that fails with "carries no Message-Authenticator" means the server does not send the attribute: update or configure it (FreeRADIUS `require_message_authenticator`, Windows NPS per KB5040268) rather than turning the setting off |
| **How loosely the directory matches a sign-in name** (2026-12 review, SECURITY-GAPS CX) | `auth.CanonicalName`, `internal/auth/ldap.go`, `internal/auth/radius.go` | fakes that ignore case and surrounding spaces, the two rules PAMv2 canonicalises | Your Active Directory / LDAP directory and RADIUS server | Sign in as one account three ways: with capitals, with a trailing space, and with an accented look-alike of one letter (`alicé` for `alice`). The first two must show the same lower-case name at `GET /api/me`. The third must be **refused by the directory**. If it signs in, that directory matches names more loosely than PAMv2 does and the account is two PAMv2 users: do not rely on a per-user second factor there until names come from the directory's own entry |
| **Who names a single sign-on user** (2026-12 review, SECURITY-GAPS DF; since then an OIDC name is pinned to the subject that first signed in under it, so for OIDC this is a check of what the provider does before that first sign-in, and for SAML it is the whole control) | `internal/api/oidc_handlers.go` (`preferred_username`, else `sub`), `internal/saml` (`PAM_SAML_NAME_ATTR`, else NameID) | an in-process provider that signs whatever name the test gives it | The identity provider you will actually use | In the provider's own settings: can a person edit the attribute PAMv2 names them by, or pick it when they register? Can a deleted account's name be given to somebody new? If either is yes, a person can become another by name. Map a claim the provider assigns and never reuses, and keep local user names out of the provider's name space |
| **Kerberos bind (LDAP)** — *deferred* | — | — none | A **KDC** (AD domain) | GSSAPI bind against the KDC. Not implemented — needs a KDC to build and test honestly |
| **Directory-driven identity reconciliation** | `POST /api/identity/reconcile` | fake directory | A live directory (LDAP) reporting disabled users | Disabled directory users are revoked; local-only accounts are surfaced, not revoked |
| **SCIM 2.0 provisioning interop** | `PAM_SCIM_ENABLED`, `internal/api/scim_handlers.go`, `/scim/v2/Users`; since PAMv2's Phase 23 `internal/api/scim_groups.go`, `/scim/v2/Groups` | hand-rolled fake IdP requests, including both RFC 7644's path-based `PATCH` shape and Azure AD's documented no-path variant; for groups, the member requests Entra ID's and Okta's references document (a member added under `members`, removed by value and by a filtered path, a whole replacement) | A real SCIM-speaking IdP (Okta, Azure AD, OneLogin) | Push-provisioned/deactivated users, and groups pushed with their members, behave correctly against a live IdP's actual request shapes, not just the documented ones — same caveat as the ITSM/SQL Server rows |
| **SAML 2.0 SSO interop with a live IdP** | `PAM_SAML_*`, `internal/saml`, `/api/auth/saml/{start,acs,metadata}` | a **real in-process SAML IdP** (`crewjam/saml`'s `IdentityProvider`, `internal/saml/samltest`) that signs — and, when the SP publishes a certificate, encrypts — genuine Responses; tampered/stripped/wrong-audience/wrong-issuer/expired/signature-wrapped variants refused | A live **AD FS** farm, or an Okta/OneLogin/Entra SAML application, to register PAMv2's SP metadata with | The IdP accepts the SP metadata import, sends its group/role claim under the attribute name PAMv2 expects (`PAM_SAML_GROUP_ATTR`), and its Response validates end to end — in particular ADFS's default RSA-SHA256 signing and, if enabled, its assertion encryption to the SP certificate. The mechanism is proven; vendor-specific claim-rule quirks are what a live tenant would surface |
| **Outbound-only endpoint agent across a real NAT / CGNAT path** | `PAM_ENDPOINT_AGENTS_ENABLED`, `cmd/pam-agent`, `internal/endpointagent`, `internal/proxy/endpointagent.go` | the REAL agent library dialing the REAL proxy in-process, tunneling to a real upstream sshd that accepts only the vaulted password; revoke/kick/refused-reconnect; every refusal path | An endpoint behind an actual NAT/CGNAT or deny-all-inbound firewall, plus a pam-server reachable on :2222 from it | The tunnel comes up from behind the NAT with no inbound rule, survives the NAT's idle timeout (the 30 s keepalive is sized for common CGNAT/UDP-style timeouts but was not measured against a real one), and reconnects after a mapping change. The mechanism is proven; what a real path would surface is timing/keepalive tuning and any middlebox that mangles long-lived SSH connections |
| **Kubernetes brokering against a real cluster** | `internal/k8s`, `POST /api/targets/{id}/kubectl`, `PAM_K8S_*` | a fake TLS API server that accepts ONLY the vaulted service-account token: every verb's method/path/query, server-side apply carrying the manifest verbatim, a cluster 403 surfaced as a result, path-injection refusals, and the end-to-end JIT-injection proof through the REST handler | A real cluster (a free `kind`/k3s is enough) plus a service account and RBAC bindings | The paths and the apply patch are accepted by a real API server exactly as the fake models them (in particular server-side apply with `fieldManager=pamv1&force=true`), a real cluster's RBAC refusal shape matches, and a private cluster CA verifies through `PAM_K8S_CA_FILE`. The mechanism is proven; what a live cluster would surface is version-specific API shapes and the ergonomics of naming `api_version` explicitly |
| **Post-session forensic reconstruction against a real auditd target** | `PAM_SESSION_FORENSICS`, `internal/sessionforensics`, `api.CollectSessionForensics` | a fake target answering the fixed `ausearch` command with fixture records covering all three auditd argv encodings, plus the proxy hook and artifact/audit plumbing end to end | A Linux target running `auditd` with exec auditing (`-S execve`) and a credential permitted to read its log | Real `ausearch` output parses as the fixtures model it across auditd versions and locales, and the credential can actually read the log on your baseline. The mechanism is proven; what a live fleet surfaces is auditd rule coverage and log-permission policy |

MFA (TOTP, RFC 6238) and recovery codes are **self-contained** — no external
dependency — and fully unit-tested.

---

## 2. Secret & key management backends (accounts / appliances)

The vault KEK is pluggable; the **local** KEK (dev/test) needs nothing. The
production backends externalize the root of trust and need the real service to
verify end-to-end:

| Capability | Env / code | CI proof | You must provide | Verify |
|---|---|---|---|---|
| **HashiCorp Vault Transit KEK** | `PAM_KEK_TRANSIT_*`, `vault/transit.go` | mock Transit server | A Vault server with a Transit key | Wrap/unwrap round-trips; the KEK never leaves Vault |
| **AWS KMS KEK** | `PAM_KEK_AWS_*`, `vault/awskms.go` | mock `kmsAPI` | An AWS account + a KMS CMK + IAM | Data key wrap/unwrap via KMS with the `app=PAMv1` encryption context |
| **PKCS#11 HSM KEK** | `PAM_KEK_PKCS11_*`, `vault/pkcs11.go` (`pkcs11` build tag) | **SoftHSM2 in CI** | A real HSM/token (or SoftHSM2) | AES wrap/unwrap inside the token; the key never leaves the HSM |
| **CyberArk Conjur secret sourcing** | `PAM_CONJUR_*`, `internal/conjur` | in-process fake Conjur | A Conjur appliance (+ authn-api-key host or Kubernetes authn-jwt) | Bootstrap `PAM_*` secrets are sourced at startup; fail-loud if unreachable |
| **SOPS + age sealed secrets** | `deploy/k8s/sops/`, `deploy/.sops.yaml` | round-trip with a committed demo key | Real age/PGP/cloud-KMS recipients for operators | `sops -d \| kubectl apply` decrypts only for held keys; cloud-KMS recipients wired into the chart is a follow-on |

---

## 3. Target connectors (real machines / services)

The SSH proxy's JIT path is proven against an in-process sshd. Everything that
touches a **real Windows host, database, bastion, or device** needs that system
to exercise fully:

| Capability | Env / code | CI proof | You must provide | Verify |
|---|---|---|---|---|
| **Windows session probe — the platform layer** | `PAM_AGENT_MODE=probe`, `internal/probe/platform_windows.go` (PowerShell `Get-CimInstance Win32_Process` / `Get-NetTCPConnection`, `TerminateProcess`) | The protocol, enforcement loop, hub, proxy branch and API are proven with the real agent library against the real proxy and a scripted logon session; the Windows file compiles and vets under `GOOS=windows` | A Windows Server with an RDP target and the probe launched at log-on as the operator | The session's processes and connections appear on menu 34; a process rule ends a matching program; a process another user owns is refused (`access is denied`) |
| **WinRM command execution (JIT)** | `POST /api/targets/{id}/winrm`, `internal/winrm` | fake `Runner` | A Windows host with WinRM (basic or NTLM) | Command runs with the vaulted credential; caller never sees the secret |
| **NTLM / Kerberos WinRM auth** | `PAM_WINRM_AUTH` | client-construction test | An AD-joined Windows host (+ a KDC for Kerberos) | NTLMv2 auth to a domain host. **Kerberos WinRM is deferred** — needs a KDC + AD-joined host |
| **RDP via Apache Guacamole** | `PAM_GUACD_ADDR`, `internal/guacd` | mock guacd handshake | An RDP host (a `guacd` daemon now **ships** with the Docker/K8s/Helm deploys; bring your own or use the bundled one) | JIT credential reaches guacd, never the browser; server-side recording |
| **Browser RDP viewer** — *shipped* | portal option 7, `web` (vendored guacamole-common-js), `POST /api/rdp-token` | full WebSocket round-trip vs a fake guacd (`TestRDPTunnelEndToEnd`) | Just a **Docker host** — a bundled demo (`deploy/docker/docker-compose.rdp-demo.yml`) ships a real xrdp desktop as the target, so even the pixels need no external host | In-portal canvas display. The renderer is vendored and the whole path is tested; the demo compose renders a live XFCE desktop end to end. See [RDP-TESTING.md §4a](RDP-TESTING.md) |
| **SSH jump host / bastion** | `PAM_SSH_JUMP_*` | in-process (via proxy tests) | A real bastion for production topology | `direct-tcpip` tunnel to targets only reachable via the bastion |
| **Credential rotation (SSH/WinRM)** | `internal/rotate` | in-process sshd; fake WinRM | Real Linux/Windows hosts | Password/`ssh_key` actually changes on the target; the old secret stops working |
| **Account & identity reconciliation** | `/api/reconcile`, `/reconcile` | in-process | Real hosts to detect out-of-band drift | Drift is detected and (opt-in) remediated |
| **Discovery scan** | `POST /api/discovery/scan` | injected dialer | A network with reachable SSH/WinRM/RDP hosts | Reachable management ports are found and (opt-in) onboarded |
| **Dependent-account propagation** | `/api/credentials/{id}/dependencies` | fake WinRM | A Windows host running Services / Scheduled Tasks / IIS App Pools | The consumer's stored password is updated on rotation so the service keeps running |
| **PostgreSQL session proxy** | `PAM_DB_ADDR`, `dbproxy.go` | in-process fake upstream | (optional) a real Postgres for interop breadth | JIT injection + per-statement `db.query` audit against a managed/SCRAM Postgres; the SCRAM server signature is verified |
| **Upstream DB TLS verification** | `PAM_DB_UPSTREAM_CA` / `_TLS_VERIFY` | in-process fake upstream | A Postgres with a CA-issued (or pinned) server cert | With a CA set, the proxy verifies the target's certificate fail-closed (no MITM of the injected credential); unset = trust-any + startup warning |
| **Zero Standing Privilege (SSH certs)** | `PAM_SSH_CA_KEY`, `internal/sshca` | in-process cert-only sshd; **KRL verified vs real `ssh-keygen`** | A target sshd trusting the PAMv2 CA (`TrustedUserCAKeys`); for operator certs, its `RevokedKeys` pointed at the published KRL | A minted short-lived cert authenticates; no standing secret exists; a revoked serial is refused once the target reloads the KRL |
| **Serial (RS-232) connectors** — *deferred* | — | — none | Serial hardware / a terminal server | Legacy OT equipment reached over serial. Not implemented — needs the hardware |

---

## 4. Cloud & Kubernetes deployment (accounts / clusters)

| Capability | Code | You must provide | Verify |
|---|---|---|---|
| **Helm deploy** | `deploy/helm/pamv2` | A Kubernetes cluster | Pod runs with the hardened security context; ServiceMonitor scrapes `/metrics` |
| **Postgres HA (CloudNativePG)** | `deploy/k8s/postgres-cnpg.yaml` | K8s + the CNPG operator | 3-instance cluster, automatic failover, scram-sha-256, optional PITR |
| **Cloud-managed Postgres (Terraform)** | `deploy/terraform/cloud-postgres` | An AWS account (RDS) | Multi-AZ, encrypted, `force_ssl` instance provisioned |
| **Signed releases (cosign + SLSA)** | `.github/workflows/release.yml` | GitHub Actions OIDC + registry | Keyless image signature, SBOM attestation, build provenance on a version tag |
| **Conjur authn-jwt (K8s-native)** | `deploy/k8s/conjur/` | A Conjur appliance reachable from the cluster | Pod presents its projected SA token; no bootstrap secret in Git |

---

## 5. Alerting & SIEM (endpoints)

| Channel | Env | You must provide | Verify |
|---|---|---|---|
| **Webhook alerts** | `PAM_ALERT_WEBHOOK` | An HTTP endpoint (Slack/PagerDuty/etc.) | Break-glass and analytics events POST as JSON |
| **Syslog alerts** | `PAM_ALERT_SYSLOG` | A syslog collector (udp/tcp) | Events arrive at the collector |
| **Email alerts** | `PAM_ALERT_EMAIL_*` | An SMTP server + credentials | Alert email is delivered to the recipient list — the same config also delivers external session-share invite emails (`alert.SendDirect`); same requirement, same CI-proof shape (an in-process fake SMTP server), nothing new to verify |
| **Audit → SIEM push forwarding** | `PAM_AUDIT_FORWARD_ADDR`/`_PROTO`/`_FORMAT`/`_CA`, `internal/auditfwd`; in-process fake collector in CI | A syslog/SIEM collector on udp, tcp or **TLS** (`:514`/`:6514`) speaking RFC 5424, ArcSight **CEF** or QRadar **LEEF 2.0** | Events arrive in order from a durable cursor, resume after a restart with no gap or replay, one forwarder per cluster under the Postgres leader lock; with `proto=tls`, `PAM_AUDIT_FORWARD_CA` verifies fail-closed |
| **Audit / log collection** | JSON logs on stdout; OCSF at `GET /api/audit/ocsf` | A log collector / SIEM | The append-only audit trail and JSON logs are ingested for detection |
| **Vendor employment attestation** | `PAM_VENDOR_ATTEST_URL`, `internal/vendor`; CI proves it against an `httptest` fake | A vendor-management or HR system that answers 2xx for a currently-employed technician | An offboarded technician's contract grant is refused at approval, audited `vendor.attestation_failed` |
| **Live device-posture attestation** | `PAM_POSTURE_ATTEST_URL`, `internal/posture` (people only since PAMv2's Phase 5: an agent's call is not put to it); CI proves the gate mechanism against an `httptest` fake, plus a real in-process sshd end-to-end (`TestPostureGateProxy`) | A **real** EDR/posture system (CrowdStrike, Defender, SentinelOne, or anything answering the same webhook shape) — the gate ships proven against the documented contract, but interop with a live vendor account is unverified, same caveat as the ITSM row below | An unhealthy device is refused on every connect and every authenticated call, audited `authz.denied`/`session.denied`/`db.session.denied` with `reason:posture-check-failed` |
| **ICAP file-transfer scanning** | `PAM_ICAP_URL`, `internal/icap`; CI proves the wire protocol against a fake RESPMOD responder, and the proxy integration end-to-end (real SFTP uploads through the proxy, including an unreachable-scanner case) | A **real** ICAP AV/DLP gateway (c-icap, Symantec, McAfee, Forcepoint/Websense, or anything speaking RFC 3507 RESPMOD) — the client ships proven against the documented wire protocol, but interop with a live commercial gateway is unverified, same caveat as the posture/ITSM rows | A flagged file is audited `sftp.icap_flagged` naming the vendor's own reason; a scan failure is audited `sftp.icap_scan_failed` — **detection only**, the transfer is never blocked on either outcome |
| **ITSM ticket gate** | `PAM_TICKET_VALIDATE_URL` + `PAM_TICKET_PATTERN` (a webhook); **first-class ServiceNow/Jira connectors** via `PAM_TICKET_PROVIDER`/`_URL`/`_USER`/`_TOKEN` (ticket state, change window, ticket names the operator); use-time re-check with `PAM_TICKET_REVALIDATE` — all in `internal/ticket`, proven in CI against in-process fakes speaking the documented REST shapes | A **real** ServiceNow or Jira instance — like SQL Server, the connector ships tested against the documented protocol but its interop with a live instance is unverified | An access request without a valid change ticket — or one whose ticket is in the wrong state, outside its window or not naming the requester — is refused, audited `access.ticket_rejected` |
| **WORM archive storage** | `PAM_RETENTION_ARCHIVE_DIR`, `internal/api/archive.go`; since PAMv2's Phase 32 also `PAM_EVIDENCE_S3_*`, `internal/worm`: checkpoints, the archive and recordings written to an S3 bucket with Object Lock, each locked in compliance mode, run in CI's `real-software` job against a real MinIO (`evidence-worm.sh`) | For a directory, genuinely write-once storage mounted at that path (a WORM NAS) — the code writes digest-stamped exports and moves recordings, it cannot itself make a directory immutable. For the bucket, an S3 service with Object Lock: MinIO is run in CI; AWS S3 itself and other vendors' S3-compatible stores need accounts and are not run | The `audit.archived` SHA-256 matches a re-hash of the file, and a failed archive leaves the rows unpruned; in the bucket, each object's retention is `COMPLIANCE` until its date and a delete of its version is refused by the store itself |

`PAM_OT_AIRGAP` disables the alert channels **and refuses to start** alongside
any integration in this catalogue that would reach the network — the ITSM ticket
webhook, the vendor-attestation webhook, the posture-attestation webhook,
the ICAP AV/DLP gateway, the SIEM forwarder, Conjur
sourcing, an OIDC issuer, the alert webhook. Each may be re-permitted individually by naming
it in `PAM_OT_AIRGAP_ALLOW`, which certifies that it resolves inside the enclave;
`PAM_KEK_PROVIDER=aws-kms` and `PAM_ENTRA_TENANT_ID` have no such hatch, because
there is no in-enclave version of somebody else's cloud.

---

## 6. Zero-trust agent identity (SPIFFE / SPIRE)

| Capability | Env / code | CI proof | You must provide | Verify |
|---|---|---|---|---|
| **Live SPIRE workload attestation** — *deferred* | — | — none | A SPIRE deployment | Workloads receive SVIDs via the SPIRE agent, attested by the node/workload |

**Recording an owner is not attestation.** The `agent_identities`
registry maps a SPIFFE ID to the human PAMv2 holds accountable for it, which is
what makes four-eyes and the offboarding cascade work on the attested path — and
it needs no external infrastructure, because it is a table in PAMv2's own
database. It admits nothing: the trust domain already decided which workloads may
authenticate, and a name in a table proves nothing about the workload that
presented the SVID. The row above is still the gap, and it is the one that would
be closed by infrastructure rather than code. The related in-process item — enrolling SVID identities so that only claimed
ones may call, with first-seen/last-seen — is built, with no external dependency, which is precisely the distinction: knowing *which* workloads
call and who answers for them is PAMv2's own bookkeeping, while proving *what* a
workload is remains the row above.

---

## 7. Tier-3 market-frontier gaps not yet built (need infra to build honestly)

Three Tier-3 gaps **shipped** and are tested in-process — **Zero Standing
Privilege** (§3), **privileged threat analytics**, and the
**identity blast-radius / CIEM engine** (`internal/blast` — a real AWS
IAM effective-permission evaluator + escalation-path analysis over a normalized
graph). The remaining pieces cannot be *built and verified honestly* without
external systems, so they are scoped here rather than stubbed:

| Gap | What it needs to build honestly | Fit in PAMv2 |
|---|---|---|
| ~~**SQL Server interop verification**~~ **✅ closed** (PAMv2's Phase 24) — the TDS gateway was proven against a hand-rolled fake upstream and its codec pinned to spec-derived byte literals, and had never spoken to a real Microsoft SQL Server, nor to a real client | CI's `mssql` job, which starts `mcr.microsoft.com/mssql/server:2022-latest` | `TestMSSQLGatewayLive` (`PAM_TEST_MSSQL_URL`) puts `go-mssqldb` in front of the gateway and that server behind it, on every push. Its first run found that the gateway answered PRELOGIN in the wrong packet type, so no real client had ever signed in; fixed, and held everywhere by `TestARealDriverAtTheGateway`. Still not run: ODBC, JDBC and SqlClient drivers, SQL Server on Windows, Azure SQL. |
| ~~**Browser-extension live verification**~~ **✅ closed** (PAMv2's Phase 24) — the `extension/` Manifest V3 autofill extension had its decisions tested under node with a stand-in browser (`TestExtensionFillsOnlyForAPersonOnTheMappedSite`) and had never been loaded into a real browser | The Chrome of CI's runner, headless | `.github/scripts/real-software/extension-chromium.sh`, a step of the `real-software` job: the unpacked extension loaded over the DevTools pipe, configured through its settings page, in front of real login forms with a `pam-server` behind it. A click made by the page's script fills nothing; an unmapped site and an http page of a mapped site show no button; a frame is offered none; a real click fills. Still not run: Edge, and Firefox, whose manifest would need adapting. |
| **Connector / plugin breadth** — network devices (Cisco/Juniper/F5/Palo Alto), MySQL/Oracle, VMware/SAP/mainframe | The real devices/databases (network gear speaks SSH and already rides the existing proxy; new DB wire protocols each need a real server to prove interop) | New `Rotator`/`Verifier` connectors and new DB wire-protocol proxies on the PostgreSQL proxy's pattern. **MySQL shipped** (PAMv2's Phase 29): the gateway, rotation and `db_query`, against MySQL 8.4 in CI's `mysql` job; MariaDB and managed services are not run. |
| **Cloud CIEM — live ingestion + credential brokering** (the analytical **engine is built**) | A cloud account + API clients (boto3 `GetAccountAuthorizationDetails`, Okta, GitHub, Workspace) to **ingest** the identity graph the engine consumes, and AWS STS `AssumeRole` (or Azure/GCP) to **mint** short-lived cloud creds | An ingester that produces `blast.Graph`, and a broker tool that mints short-lived cloud creds JIT (mirrors ZSP for cloud IAM) |
| **Third-party credential backends for the broker** — dynamic database credentials (Vault's database secrets engine), **GitHub App** installation tokens, **AWS STS** session credentials | Each needs the real service and an account to verify honestly: a Vault server with a configured database role, a GitHub App installation, an AWS account + role. The [pam-research](https://github.com/morandeirachema/pam-research) prototype implements all three behind one seam, which is the shape to follow | New backends behind the broker's existing credential seam, each minting a short-lived credential server-side that the agent never sees — the invariant `reveal_credential` and the ZSP certificate path already hold |
| ~~**Vault SSH secrets engine as the certificate authority**~~ **✅ closed** (PAMv2's Phase 27), by Vault's Transit engine | CI's `real-software` job starts a Vault dev server | `PAM_SSH_CA_PROVIDER=vault-transit`: Vault signs the certificate PAMv2 builds, and the process holds no CA key. Transit rather than the SSH engine, because the SSH engine builds the certificate itself and would drop PAMv2's key id, serials and scope. `.github/scripts/real-software/vault-ssh-ca.sh` signs with an ecdsa-p256 and an ed25519 key in a real Vault, and a real OpenSSH server accepts the certificates. The same phase added `pkcs11` (a key made in a SoftHSM token, in the `pkcs11` job). Not run: a hardware HSM, Vault Enterprise's namespaces, an HSM-backed Vault (seal wrap). |
| **Agent and non-human identity discovery beyond the estate** — the agents, tools and credentials that never reach PAMv2: coding agents on developer machines, credentials in code repositories, CI/CD, SaaS and other vaults ([Tier 17](SERVER.md#tier-17--palo-alto-networks-buys-clutch-security-2026-12-18), Clutch Security's product) | Connectors with read access to each system (a cloud account, an identity provider, GitHub or GitLab, a CI service, a vault or password manager), and endpoints to inventory | An ingester on the shape of the CIEM row's above, feeding the analytics engine and the agent registry as findings: an agent or credential found outside PAMv2 is a finding to bring in or remove, never a grant. Inside the estate PAMv2 already discovers agents as Kubernetes service accounts, local accounts and standing SSH keys on its targets |
| **Web / SaaS session proxying** — record + inject into web admin consoles | A headless browser + a real SaaS console to drive and record | The heaviest lift; a reverse-proxy/browser-isolation layer alongside SSH/RDP. The [pam-research](https://github.com/morandeirachema/pam-research) `saas-session-broker` prototype covers the *policy* half — per-action re-evaluation over arguments and in-session step-up — both of which PAMv2 already has; what stays out of reach is driving and recording a real browser session **Self-hosted consoles shipped** (PAMv2's Phase 30): `web-session.sh` in `real-software` runs Gitea over https and a real Chrome through the web session listener. SaaS consoles stay here: they need accounts. |

---

## 8. Tier-4 ecosystem (external systems / registries)

The **application-secrets API** (Conjur-style secret delivery for non-agent apps)
**is built**: it is fully in-process and tested (`PAM_APP_SECRETS_ENABLED`,
`GET /v1/app-secrets/{credential_id}`). The rest of Tier 4 needs an external system,
account, or a separate module/registry:

| Item | Needs |
|---|---|
| **Terraform provider** for PAMv2 objects | A separate Go module (terraform-plugin-framework) + the Terraform Registry; acceptance tests need a running PAMv2 to target |
| **Secrets-Hub-style sync-out** | AWS Secrets Manager / Azure Key Vault accounts to push managed secrets to (and a deliberate decision to export secrets outward) |
| **SSH-key fleet discovery** at scale | A fleet of hosts with existing authorized_keys to inventory. **Finding the keys shipped** (PAMv2's Phase 28): `ssh-key-discovery.sh` in CI's `real-software` job scans two real OpenSSH targets with keys placed by hand. What stays open is a fleet's scale, and an sshd that reads keys from an `AuthorizedKeysCommand`. |
| **A leaked agent key revoked on a secret-scanning report** ([Tier 17](SERVER.md#tier-17--palo-alto-networks-buys-clutch-security-2026-12-18)) | A GitHub secret-scanning partner registration (or another scanner's webhook) delivering reports for the `pama_` prefix that `deploy/secret-scanning/gitleaks.toml` already describes, to revoke the key and record the report |
| **Thick-app connection components** (SSMS / Toad / vSphere via RDP RemoteApp) | Windows RemoteApp hosts + the thick clients |

---

## 9. Parity with the research prototypes (`pam-research`)

PAMv2's sibling repository, **[pam-research](https://github.com/morandeirachema/pam-research)**,
is the market investigation that preceded this codebase plus five runnable
proof-of-concept prototypes (Python/FastAPI) for its five candidate products.
PAMv2 is the production-shaped answer to the same questions in Go, and the two
repos are audited against each other so a mechanism proven there does not
quietly go missing here. This is that audit, re-run on **2026-07-31**.

**Applied** — every control-plane mechanism the five prototypes demonstrate now
exists in PAMv2, in most cases more completely:

| Research prototype | The mechanism it proves | Where it lives in PAMv2 |
|---|---|---|
| ~~**External Secrets Operator end-to-end**~~ **✅ closed** (PAMv2's Phase 24) | The kind cluster CI's `real-software` job starts, with the operator installed from its own chart | `.github/scripts/real-software/external-secrets.sh` applies `deploy/k8s/eso` as written: the `ExternalSecret` reaches `SecretSynced`, the value lands in a `Secret`, a rotation on a real target arrives after `refreshInterval`, the reveal switch (403) leaves the Secret alone, and a revoked grant (404) leaves it too by the operator's default and removes it with `deletionPolicy: Delete`. Its first run found that the manifests never synced as documented (the application key's Secret lacked the label the webhook provider asks for, and a placeholder Secret overwrote the real key); fixed. Contract still pinned by `TestESOStatusContract`. |
| **01 · agent-access-broker** | policy decided over a tool call's **arguments**, human-in-the-loop approval, server-side execution the agent never sees, MCP transport (+ SSE, elicitation), SPIFFE agent identity, keyed-HMAC hash-chained audit with ed25519 checkpoints, OCSF export | `internal/policy`, `internal/broker`, `internal/mcp` + `api/mcp_sse.go`, `internal/agentid`, `internal/auditchain`, `internal/ocsf` |
| **02 · jit-smb-access** | zero standing privilege: a CA signs a short-lived OpenSSH certificate after approval; hosts trust only the CA | `internal/sshca` — plus proof-of-possession operator certs and a real KRL, which the prototype does not have |
| **03 · saas-session-broker** | policy re-evaluated on **every action**, **in-session step-up** that pauses without ending the session, per-session recording as its own tamper-evident hash chain | `internal/cmdguard` + `session.StepUp`, `internal/recording` |
| **04 · identity-blast-radius** | real AWS IAM effective-permission evaluation (an edge only where the permission actually holds), escalation-path traversal, toxic-combination findings, **remediation as Terraform** | `internal/blast`; the Terraform rendering included |
| **05 · vendor-access-gate** | customer-approved, time-boxed contract grants; credential injected per action; **instant offboard** that revokes everything and survives a restart | `internal/vendor` — plus a window-close session sweeper and evidence export |
| *engineering spine* | fail-closed startup preflight, structured JSON logs with correlation ids, security headers, graceful shutdown, SBOM + signed releases, dependency vulnerability gating | `cmd/pam-server`, `internal/logging`, `.github/workflows/{ci,release}.yml` |

**Not applied, with the reason** — each is catalogued above rather than
half-built: the three third-party **credential backends** (Vault dynamic-DB,
GitHub App, AWS STS) and the **Vault SSH engine CA** need the real service to
verify honestly (§7); **live IAM ingestion** needs cloud accounts (§7);
**browser/SaaS session proxying** needs a headless browser and a real SaaS
console (§7). The prototypes' **Ansible multi-PoC stack** and **aggregate
console** have no PAMv2 equivalent by design — PAMv2 is one binary with one
5250 console, so there is nothing to aggregate.

**Deliberately not carried over**: the prototypes' documented shortcuts — HMAC
where production wants real STS/OAuth, fixture data instead of live cloud
clients, single-writer stores, no HA. PAMv2 took the opposite trade on each
(real Postgres, shared custody, cross-replica buses), which is the point of
having two repos.

## Permanent limitation, not an infra gap

**Kernel-level IN-session tracing (eBPF Enhanced Session Recording) is not
available to a proxy, and no amount of infrastructure changes that.** Teleport
attaches eBPF probes to a session's processes because its SSH service *is* the
sshd on the node: the shell is its own child, in its own kernel. PAMv2 brokers —
an operator's shell runs on the TARGET, under the target's sshd, in the target's
kernel — so a probe attached on the pam-server host would observe **zero** events
for every brokered session. This was verified before any code was written: there
is no `os/exec` anywhere in PAMv2's production paths, the SSH proxy bridges
channels to the target's own sshd, and WinRM/Kubernetes/database work is remote
by construction.

The only PAMv2 code that ever runs on a target is the **endpoint agent**, on opt-in endpoints only. Even there, kernel tracing would need
system-wide probes plus a socket → sshd-child → process-tree correlation to know
which execs belong to which brokered session, *and* a reporting path from agent to server that the endpoint agent deliberately does not open ("an agent may open NO
channels toward PAMv2"). That is a different product shape — an agent-based PAM —
rather than a missing feature, so it is recorded here rather than as a to-do.

What PAMv2 does instead is **post-session reconstruction** (the row
in §3 above): the target's own kernel audit records, pulled after the session
over the same vaulted credential, which closes the same forensic gap
(obfuscated and unechoed commands) with the target's own subsystem as the
witness. Its trust boundary is stated plainly in the artifact itself: a root
operator on the target can tamper with those logs — as they could unload an
eBPF probe.

## Deliberate non-goal

**Endpoint Privilege Management** (removing local admin / elevating sudo via an
endpoint agent) is a different product category that does not fit a vault + proxy
chokepoint, and is **out of scope** by design — it is not an infra gap, it is not
planned.

## Change log

| Date | Change |
|---|---|
| 2026-12-18 | Tier 17 (Palo Alto Networks buys Clutch Security): agent and non-human identity discovery beyond the estate (§7), and a leaked agent key revoked on a secret-scanning report (§8). |
| 2026-12-17 | PAMv2's Phase 32: the WORM row's bucket with Object Lock, run against a real MinIO in CI; AWS S3 itself stays unrun. |
| 2026-12-17 | PAMv2's Phase 30 shipped web sessions to self-hosted consoles; the row keeps SaaS consoles. |
| 2026-12-17 | The web-session row names the roadmap's Phase 30 for self-hosted consoles; SaaS consoles stay. |
| 2026-12-16 | PAMv2's Phase 29 shipped MySQL sessions; the connector row keeps Oracle, network devices and the rest. |
| 2026-12-16 | PAMv2's Phase 28 shipped finding the keys on a target; a fleet's scale stays the open part of its row. |
| 2026-12-16 | PAMv2's Phase 27 closed the row of Vault as the SSH certificate authority, by its Transit engine, run against a real Vault in CI. |
| 2026-12-16 | PAMv2's Phase 24 closed three rows, each now a step of CI against the real software: the server's SQL Server gateway (which no real client could sign in at until that run), the browser extension, and External Secrets Operator (whose manifests never synced as documented until that run). |
| 2026-12-15 | Six rows carry the roadmap phase that plans them: the server's SQL Server gateway, the browser extension and External Secrets Operator against real software (Phase 24), Vault's SSH engine as the CA (Phase 27), SSH-key discovery (Phase 28) and MySQL sessions (Phase 29). Each is built and run in CI against the real software, not here. |
| 2026-12-07 | Phase 5, step 4: the server's own broker's SVID, token-exchange and agent-posture rows go with it. |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
