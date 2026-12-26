# PAMv2 server — Architecture Diagrams (generated)

> **Do not edit by hand.** This file is regenerated from the source by
> `go run ./cmd/archgen` (or `go generate ./...`). CI runs the
> generator and fails if the committed copy is stale, so these diagrams stay in
> step with the code on every change. Conceptual flows (trust zones, the JIT
> proxy sequence, deployment) live in the hand-authored
> [High-Level Architecture](ARCHITECTURE-HIGH-LEVEL.md) and
> [Low-Level Architecture](ARCHITECTURE-LOW-LEVEL.md).

Rendering: these are [Mermaid](https://mermaid.js.org/) diagrams; GitHub renders
them inline.

## 1. Package dependency graph

Every Go package of the server (the root `cmd/` and `internal/`) and the imports between them. Arrows point from a package to the packages it imports. The agent broker's packages, under `internal/agents/`, are not drawn: its map is `docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md`.

```mermaid
flowchart LR
  subgraph n_Entry_point["Entry point"]
    n_archgen[archgen]
    n_pam_server[pam-server]
  end
  subgraph n_Interface["Interface"]
    n_api[api]
    n_proxy[proxy]
    n_web[web]
  end
  subgraph n_Identity___authz["Identity & authz"]
    n_auth[auth]
    n_mfa[mfa]
    n_oidc[oidc]
  end
  subgraph n_Secrets["Secrets"]
    n_shamir[shamir]
    n_vault[vault]
  end
  subgraph n_Persistence["Persistence"]
    n_memstore[memstore]
    n_pgstore[pgstore]
    n_store[store]
    n_storetest[storetest]
  end
  subgraph n_Connectors["Connectors"]
    n_discovery[discovery]
    n_guacd[guacd]
    n_rotate[rotate]
    n_tds[tds]
    n_winrm[winrm]
  end
  subgraph n_Built_in_agent_broker["Built-in agent broker"]
    n_auditchain[auditchain]
  end
  subgraph n_Platform["Platform"]
    n_alert[alert]
    n_config[config]
    n_logging[logging]
    n_maint[maint]
    n_metrics[metrics]
    n_session[session]
  end
  subgraph n_Other["Other"]
    n_accountscan[accountscan]
    n_aesgcm[aesgcm]
    n_agents_config[agents/config]
    n_agents_pgstore[agents/pgstore]
    n_agents_program[agents/program]
    n_analytics[analytics]
    n_auditfmt[auditfmt]
    n_auditfwd[auditfwd]
    n_banner[banner]
    n_blast[blast]
    n_checkpoint[checkpoint]
    n_clientcert[clientcert]
    n_clientcerttest[clientcerttest]
    n_cmdguard[cmdguard]
    n_conjur[conjur]
    n_csvcell[csvcell]
    n_dirgroups[dirgroups]
    n_endpointagent[endpointagent]
    n_escrow[escrow]
    n_evidence[evidence]
    n_evidencetest[evidencetest]
    n_expect[expect]
    n_fips[fips]
    n_fipstest[fipstest]
    n_icap[icap]
    n_inventorycsv[inventorycsv]
    n_jwtutil[jwtutil]
    n_k8s[k8s]
    n_k8stest[k8stest]
    n_keycustody[keycustody]
    n_keyscan[keyscan]
    n_legacy[legacy]
    n_mysqlacct[mysqlacct]
    n_mysqltest[mysqltest]
    n_mysqlwire[mysqlwire]
    n_ocsf[ocsf]
    n_oncall[oncall]
    n_pam_agent[pam-agent]
    n_posture[posture]
    n_probe[probe]
    n_radius[radius]
    n_radiustest[radiustest]
    n_ratelimit[ratelimit]
    n_recarchive[recarchive]
    n_recording[recording]
    n_releasedocs[releasedocs]
    n_report[report]
    n_restrict[restrict]
    n_rotationnotice[rotationnotice]
    n_saml[saml]
    n_samltest[samltest]
    n_sessionforensics[sessionforensics]
    n_slack[slack]
    n_sshca[sshca]
    n_sshdtest[sshdtest]
    n_telnet[telnet]
    n_testutil[testutil]
    n_ticket[ticket]
    n_timeframe[timeframe]
    n_transittest[transittest]
    n_vaulttest[vaulttest]
    n_vendor[vendor]
    n_webproxy[webproxy]
    n_webtest[webtest]
    n_worm[worm]
    n_wormtest[wormtest]
  end
  n_alert --> n_auditfmt
  n_alert --> n_logging
  n_analytics --> n_store
  n_api --> n_accountscan
  n_api --> n_aesgcm
  n_api --> n_alert
  n_api --> n_analytics
  n_api --> n_auditchain
  n_api --> n_auditfmt
  n_api --> n_auth
  n_api --> n_banner
  n_api --> n_blast
  n_api --> n_checkpoint
  n_api --> n_clientcert
  n_api --> n_cmdguard
  n_api --> n_config
  n_api --> n_csvcell
  n_api --> n_dirgroups
  n_api --> n_discovery
  n_api --> n_escrow
  n_api --> n_evidence
  n_api --> n_expect
  n_api --> n_fips
  n_api --> n_guacd
  n_api --> n_icap
  n_api --> n_inventorycsv
  n_api --> n_k8s
  n_api --> n_keyscan
  n_api --> n_legacy
  n_api --> n_logging
  n_api --> n_maint
  n_api --> n_metrics
  n_api --> n_mfa
  n_api --> n_mysqlacct
  n_api --> n_mysqlwire
  n_api --> n_ocsf
  n_api --> n_oidc
  n_api --> n_oncall
  n_api --> n_posture
  n_api --> n_probe
  n_api --> n_ratelimit
  n_api --> n_recarchive
  n_api --> n_recording
  n_api --> n_report
  n_api --> n_restrict
  n_api --> n_rotate
  n_api --> n_rotationnotice
  n_api --> n_saml
  n_api --> n_session
  n_api --> n_sessionforensics
  n_api --> n_shamir
  n_api --> n_slack
  n_api --> n_sshca
  n_api --> n_store
  n_api --> n_ticket
  n_api --> n_timeframe
  n_api --> n_vault
  n_api --> n_vendor
  n_api --> n_web
  n_api --> n_webproxy
  n_api --> n_winrm
  n_api --> n_worm
  n_auditfwd --> n_auditfmt
  n_auditfwd --> n_ocsf
  n_auditfwd --> n_store
  n_auth --> n_dirgroups
  n_auth --> n_mfa
  n_auth --> n_oidc
  n_auth --> n_radius
  n_auth --> n_store
  n_checkpoint --> n_auditchain
  n_config --> n_clientcert
  n_config --> n_fips
  n_config --> n_worm
  n_conjur --> n_logging
  n_dirgroups --> n_store
  n_endpointagent --> n_fips
  n_endpointagent --> n_probe
  n_escrow --> n_aesgcm
  n_escrow --> n_store
  n_escrow --> n_vault
  n_evidencetest --> n_auditchain
  n_evidencetest --> n_evidence
  n_evidence --> n_auditchain
  n_guacd --> n_auditfmt
  n_inventorycsv --> n_csvcell
  n_k8stest --> n_k8s
  n_keycustody --> n_store
  n_keycustody --> n_vault
  n_legacy --> n_store
  n_maint --> n_store
  n_maint --> n_vault
  n_memstore --> n_auditchain
  n_memstore --> n_session
  n_memstore --> n_store
  n_mfa --> n_fips
  n_mysqlacct --> n_auditfmt
  n_mysqlacct --> n_mysqlwire
  n_mysqlacct --> n_store
  n_mysqltest --> n_fips
  n_mysqltest --> n_mysqlwire
  n_mysqlwire --> n_fips
  n_ocsf --> n_analytics
  n_ocsf --> n_store
  n_oidc --> n_jwtutil
  n_pam_agent --> n_endpointagent
  n_pam_agent --> n_logging
  n_pam_agent --> n_probe
  n_pam_server --> n_agents_config
  n_pam_server --> n_agents_pgstore
  n_pam_server --> n_agents_program
  n_pam_server --> n_alert
  n_pam_server --> n_analytics
  n_pam_server --> n_api
  n_pam_server --> n_auditchain
  n_pam_server --> n_auditfwd
  n_pam_server --> n_auth
  n_pam_server --> n_banner
  n_pam_server --> n_checkpoint
  n_pam_server --> n_clientcert
  n_pam_server --> n_cmdguard
  n_pam_server --> n_config
  n_pam_server --> n_conjur
  n_pam_server --> n_dirgroups
  n_pam_server --> n_escrow
  n_pam_server --> n_evidence
  n_pam_server --> n_fips
  n_pam_server --> n_icap
  n_pam_server --> n_k8s
  n_pam_server --> n_keycustody
  n_pam_server --> n_logging
  n_pam_server --> n_maint
  n_pam_server --> n_memstore
  n_pam_server --> n_ocsf
  n_pam_server --> n_oidc
  n_pam_server --> n_oncall
  n_pam_server --> n_pgstore
  n_pam_server --> n_posture
  n_pam_server --> n_probe
  n_pam_server --> n_proxy
  n_pam_server --> n_recording
  n_pam_server --> n_rotate
  n_pam_server --> n_rotationnotice
  n_pam_server --> n_saml
  n_pam_server --> n_session
  n_pam_server --> n_shamir
  n_pam_server --> n_sshca
  n_pam_server --> n_store
  n_pam_server --> n_ticket
  n_pam_server --> n_vault
  n_pam_server --> n_vendor
  n_pam_server --> n_winrm
  n_pam_server --> n_worm
  n_pgstore --> n_auditchain
  n_pgstore --> n_logging
  n_pgstore --> n_session
  n_pgstore --> n_store
  n_probe --> n_auditfmt
  n_proxy --> n_alert
  n_proxy --> n_auditfmt
  n_proxy --> n_auth
  n_proxy --> n_banner
  n_proxy --> n_cmdguard
  n_proxy --> n_expect
  n_proxy --> n_fips
  n_proxy --> n_icap
  n_proxy --> n_k8s
  n_proxy --> n_logging
  n_proxy --> n_mysqlacct
  n_proxy --> n_mysqlwire
  n_proxy --> n_oncall
  n_proxy --> n_posture
  n_proxy --> n_probe
  n_proxy --> n_ratelimit
  n_proxy --> n_recording
  n_proxy --> n_restrict
  n_proxy --> n_session
  n_proxy --> n_sshca
  n_proxy --> n_store
  n_proxy --> n_tds
  n_proxy --> n_telnet
  n_proxy --> n_vault
  n_proxy --> n_webproxy
  n_proxy --> n_winrm
  n_radius --> n_fips
  n_recording --> n_aesgcm
  n_report --> n_auditfmt
  n_report --> n_csvcell
  n_report --> n_store
  n_restrict --> n_store
  n_rotate --> n_fips
  n_rotate --> n_mysqlwire
  n_rotate --> n_store
  n_rotate --> n_winrm
  n_rotationnotice --> n_alert
  n_session --> n_aesgcm
  n_session --> n_logging
  n_slack --> n_fips
  n_sshdtest --> n_fips
  n_storetest --> n_auditchain
  n_storetest --> n_session
  n_storetest --> n_store
  n_store --> n_auditchain
  n_store --> n_auditfmt
  n_store --> n_session
  n_store --> n_timeframe
  n_vaulttest --> n_aesgcm
  n_vault --> n_aesgcm
  n_winrm --> n_fips
  n_worm --> n_checkpoint
  n_worm --> n_fips
```

## 2. Domain data model

Entities are the exported structs in `internal/store/store.go` (never-serialized fields such as `SecretEnc`/`TokenHash` are omitted). Relationships are inferred from `<Entity>ID` foreign keys.

```mermaid
erDiagram
  AccessRequest {
    int64 ID
    string Requester
    int64 TargetID
    string Reason
    string Status
    string Approver
    time_Time CreatedAt
    ptr_time_Time DecidedAt
    time_Time ExpiresAt
    string Ticket
    int RequiredApprovals
    string ApprovedBy
    string ApprovedAs
    ptr_time_Time NotBefore
    bool OneTime
    ptr_time_Time ConsumedAt
    int RecurDays
    arr_TierState Tiers
    string Notes
    ptr_time_Time NextRunAt
    string DirectoryGroup
    string GroupDN
    string GroupMemberDN
    ptr_time_Time GroupAddedAt
    ptr_time_Time GroupRemovedAt
    string GroupEndReason
    int GroupAttempts
    ptr_time_Time GroupNextAttempt
    string GroupLastError
    bool GroupPersonRow
  }
  AgentCallReservation {
    int64 ID
    string Agent
    string TokenID
    time_Time At
    string Refused
    int AgentUsed
    int TokenUsed
  }
  AgentIdentity {
    int64 ID
    string SPIFFEID
    string Owner
    string Note
    bool Enrolled
    ptr_time_Time FirstSeen
    ptr_time_Time LastSeen
    string CreatedBy
    time_Time CreatedAt
  }
  AgentKey {
    int64 ID
    string Name
    string Owner
    bool Disabled
    time_Time CreatedAt
    ptr_time_Time ExpiresAt
    ptr_time_Time LastUsedAt
    ptr_int BudgetPerDay
  }
  AgentQuarantine {
    int64 ID
    string Subject
    string Reason
    string CreatedBy
    time_Time CreatedAt
  }
  AppKey {
    int64 ID
    string Name
    string Owner
    bool Disabled
    time_Time CreatedAt
    string OIDCIssuer
    string OIDCSubject
  }
  AppSecretGrant {
    int64 ID
    int64 AppID
    int64 CredentialID
    string Alias
    time_Time CreatedAt
  }
  ApprovalInvite {
    int64 ID
    int64 AccessRequestID
    string Email
    string CreatedBy
    time_Time CreatedAt
    time_Time ExpiresAt
    string Decision
    ptr_time_Time ConsumedAt
    ptr_time_Time RevokedAt
  }
  AuditEvent {
    int64 ID
    time_Time TS
    string Actor
    string Action
    string Detail
    arr_byte HMAC
    string OnBehalfOf
    string Scope
    string SessionID
    string Client
    int Chain
  }
  BrokerAuditEvent {
    int64 ID
    time_Time TS
    string Actor
    string OnBehalfOf
    string ActorChain
    string Action
    string Detail
    string Scope
    arr_byte HMAC
  }
  BrokerToken {
    string CallID
    time_Time ExpiresAt
    ptr_time_Time UsedAt
  }
  Campaign {
    int64 ID
    string Name
    string CreatedBy
    time_Time CreatedAt
    ptr_time_Time DueAt
    string Status
    ptr_time_Time ClosedAt
    CampaignScope ScopeKind
    ptr_int64 ScopeSafeID
    string ScopeSubject
    int RecurDays
    ptr_time_Time NextRunAt
    string Reviewer
    ptr_time_Time RemindAt
  }
  CampaignItem {
    int64 ID
    int64 CampaignID
    string Kind
    int64 RefID
    string SubjectType
    string Subject
    string Detail
    string GrantedBy
    string Decision
    string DecidedBy
    ptr_time_Time DecidedAt
    string Reviewer
  }
  ChainQuery {
    string Action
    string Actor
    string SessionID
    time_Time Since
    time_Time Before
    arr_string Contains
    int Limit
  }
  Checkout {
    int64 ID
    int64 CredentialID
    int64 TargetID
    string Holder
    string Reason
    time_Time CheckedOutAt
    time_Time ExpiresAt
    ptr_time_Time ReturnedAt
  }
  Credential {
    int64 ID
    int64 TargetID
    string Username
    ptr_int64 SharedAccountID
    string SecretType
    bool Provisioner
    string DoubleLockHolder
    time_Time CreatedAt
    ptr_time_Time RotatedAt
    ptr_time_Time RestoredAt
    string HeaderName
    string TokenURL
    string ClientID
    string Scope
    string PublicKey
    string Template
    string RevokeURL
    string Resource
    string ForUser
    string ForUserIssuer
    ptr_time_Time ConnectedAt
    string AuthIssuer
    string Registration
    string ScopeChallenge
    string ClientAuth
  }
  CredentialDependency {
    int64 ID
    int64 CredentialID
    string Kind
    string Host
    int Port
    string Name
    int64 ManagementCredentialID
  }
  CredentialGroup {
    int64 ID
    string Name
    string CreatedBy
    time_Time CreatedAt
    arr_int64 Members
  }
  CredentialSecretVersion {
    int64 ID
    int64 CredentialID
    int64 TargetID
    time_Time ReplacedAt
    string ReplacedBy
    string Reason
  }
  EndpointAgent {
    int64 ID
    string Name
    int64 TargetID
    string Kind
    string CreatedBy
    time_Time CreatedAt
    ptr_time_Time LastSeen
    ptr_time_Time RevokedAt
  }
  GrantSubject {
    string Type
    string Name
  }
  KeyMaterial {
    string Name
  }
  LabelRule {
    int64 ID
    string Selector
    string SubjectType
    string Subject
    string Effect
    arr_string Permissions
    ptr_time_Time ExpiresAt
    string TimeFrame
    string CreatedBy
    time_Time CreatedAt
  }
  MFAEnrollment {
    string Username
    bool Confirmed
    time_Time CreatedAt
  }
  MFARescue {
    int64 ID
    string Username
    string RequestedBy
    string ApprovedBy
    time_Time CreatedAt
    time_Time ExpiresAt
    ptr_time_Time UsedAt
  }
  PersonalToken {
    int64 ID
    string Username
    string Name
    time_Time ExpiresAt
    time_Time CreatedAt
    ptr_time_Time LastUsedAt
  }
  ProbeRule {
    int64 ID
    int64 TargetID
    string Kind
    string Match
    int Port
    string Proto
    string Action
    string Note
    string CreatedBy
    time_Time CreatedAt
  }
  Profile {
    int64 ID
    string Name
    arr_string Capabilities
    time_Time CreatedAt
  }
  RecordingCollection {
    int64 ID
    string Name
    string Description
    string CreatedBy
    ptr_time_Time ExpiresAt
    time_Time CreatedAt
    arr_string Recordings
    arr_string Members
  }
  RestrictionRule {
    int64 ID
    string SubjectType
    string Subject
    string Subprotocol
    string Pattern
    string Action
    string Note
    string CreatedBy
    time_Time CreatedAt
  }
  RunSummary {
    string SessionID
    string Agent
    string Owner
    string Client
    time_Time FirstAt
    time_Time LastAt
    int Events
    int Executed
    int Denied
    int Pending
  }
  SSHCert {
    int64 ID
    int64 Serial
    string KeyID
    string Principal
    string Actor
    time_Time IssuedAt
    ptr_time_Time ValidBefore
    ptr_time_Time RevokedAt
    string RevokedBy
  }
  SSHLoginKey {
    int64 ID
    string Username
    string Name
    string Fingerprint
    string PublicKey
    time_Time CreatedAt
    ptr_time_Time ExpiresAt
  }
  SSOSubject {
    int64 ID
    string Username
    string Source
    string Issuer
    string Subject
    time_Time FirstSeen
    time_Time LastSeen
  }
  Safe {
    int64 ID
    string Name
    string Description
    time_Time CreatedAt
    bool RequireApproval
    int MinApprovers
    string ApprovalTiers
    bool RequireSessionMFA
    bool Personal
  }
  SafeMember {
    int64 ID
    int64 SafeID
    string SubjectType
    string Subject
    bool CanManage
    arr_string Permissions
    string CreatedBy
    ptr_time_Time ExpiresAt
    string TimeFrame
  }
  ScimGroup {
    int64 ID
    string Name
    string DisplayName
    string ExternalID
    string CreatedBy
    time_Time CreatedAt
    time_Time UpdatedAt
  }
  ScimKey {
    int64 ID
    string Name
    string Owner
    bool Disabled
    bool ManageGroups
    time_Time CreatedAt
  }
  Session {
    int64 ID
    string Username
    string Role
    string Roles
    string Scope
    time_Time CreatedAt
    time_Time ExpiresAt
    ptr_int64 TargetID
    string Remote
    arr_string Groups
    string UserAgent
    string CertSHA256
    ptr_time_Time LastUsedAt
  }
  SessionShareInvite {
    int64 ID
    string SessionID
    string Mode
    string Kind
    string Invitee
    string Email
    string Status
    string Requester
    string Approver
    time_Time CreatedAt
    ptr_time_Time DecidedAt
    ptr_time_Time ExpiresAt
    ptr_time_Time ConsumedAt
    ptr_time_Time RevokedAt
  }
  Setting {
    string Key
    string Value
    bool Secret
    time_Time UpdatedAt
  }
  SharedAccount {
    int64 ID
    string Name
    string Username
    string SecretType
    ptr_int64 HomeTargetID
    time_Time CreatedAt
    ptr_time_Time RotatedAt
    ptr_time_Time RestoredAt
    int Attached
  }
  SubjectGrant {
    int64 TargetID
    string TargetName
    string SubjectType
    string Subject
    string Via
    ptr_int64 SafeID
    ptr_int64 CredentialID
    ptr_time_Time ExpiresAt
    string TimeFrame
    arr_string Permissions
    string Effect
    string Selector
  }
  Target {
    int64 ID
    string Name
    string Host
    int Port
    string OSType
    string Protocol
    bool RequireApproval
    bool RequireSessionMFA
    bool RequireReason
    ptr_int64 SafeID
    bool RequireGrant
    string RDPClipboard
    string RDPClipboardAudit
    string WebLogin
    string Labels
    string ApprovalTiers
    string Rights
    bool Critical
    string Scenario
    time_Time CreatedAt
    string Database
    string URL
    arr_string Allow
    string CA
    bool UserLogin
    ptr_time_Time DisabledAt
    string DisabledBy
    string DisabledReason
  }
  TargetGrant {
    int64 ID
    int64 TargetID
    ptr_int64 CredentialID
    string SubjectType
    string Subject
    string CreatedBy
    ptr_time_Time ExpiresAt
    string TimeFrame
    arr_string Permissions
    string Effect
    string Rights
    string Justification
    arr_string Namespaces
    ptr_time_Time LastUsedAt
    time_Time CreatedAt
  }
  TargetHostKey {
    int64 TargetID
    string KeyType
    string Fingerprint
    string PublicKey
    time_Time FirstSeen
    time_Time LastSeen
  }
  User {
    int64 ID
    string Username
    string Role
    string IPAllowlist
    string DeviceFingerprint
    string ExternalID
    string SlackUserID
    string Manager
    arr_string Groups
    arr_string SignInGroups
    string LockedReason
    ptr_time_Time LockedUntil
    ptr_time_Time TokenExpiresAt
    bool Active
    time_Time CreatedAt
  }
  Vendor {
    int64 ID
    string Username
    string Org
    string Email
    bool Disabled
    time_Time CreatedAt
  }
  VendorGrant {
    int64 ID
    int64 VendorID
    int64 TargetID
    string Principal
    string Status
    ptr_time_Time NotBefore
    time_Time NotAfter
    string Approver
    ptr_time_Time ApprovedAt
    ptr_time_Time RevokedAt
    time_Time CreatedAt
  }
  WebAuthnCredential {
    int64 ID
    string Username
    string AttestationType
    string AttestationFormat
    string Transports
    arr_byte AAGUID
    bool CloneWarning
    string Name
    time_Time CreatedAt
    ptr_time_Time LastUsedAt
  }
  AccessRequest ||--o{ ApprovalInvite : "has"
  Campaign ||--o{ CampaignItem : "has"
  Credential ||--o{ AppSecretGrant : "has"
  Credential ||--o{ Checkout : "has"
  Credential ||--o{ CredentialDependency : "has"
  Credential ||--o{ CredentialSecretVersion : "has"
  Credential ||--o{ SubjectGrant : "has"
  Credential ||--o{ TargetGrant : "has"
  Safe ||--o{ SafeMember : "has"
  Safe ||--o{ SubjectGrant : "has"
  Safe ||--o{ Target : "has"
  Session ||--o{ AuditEvent : "has"
  Session ||--o{ ChainQuery : "has"
  Session ||--o{ RunSummary : "has"
  Session ||--o{ SessionShareInvite : "has"
  SharedAccount ||--o{ Credential : "has"
  Target ||--o{ AccessRequest : "has"
  Target ||--o{ Checkout : "has"
  Target ||--o{ Credential : "has"
  Target ||--o{ CredentialSecretVersion : "has"
  Target ||--o{ EndpointAgent : "has"
  Target ||--o{ ProbeRule : "has"
  Target ||--o{ Session : "has"
  Target ||--o{ SubjectGrant : "has"
  Target ||--o{ TargetGrant : "has"
  Target ||--o{ TargetHostKey : "has"
  Target ||--o{ VendorGrant : "has"
  Vendor ||--o{ VendorGrant : "has"
```

## 3. REST API surface

The 299 routes registered on the API mux, with the capability or guard each enforces (see `internal/auth` for the role → capability matrix).

| Method | Path | Guard |
|---|---|---|
| GET | `/agents` | public |
| ANY | `/agents/` | the agent broker's own, per route |
| GET | `/api/access-requests` | CapReadInventory |
| POST | `/api/access-requests` | CapConnect |
| POST | `/api/access-requests/{id}/approve` | CapReadInventory |
| POST | `/api/access-requests/{id}/cancel` | CapReadInventory |
| POST | `/api/access-requests/{id}/deny` | CapReadInventory |
| POST | `/api/access-requests/{id}/invite` | CapApprove |
| GET | `/api/access-requests/{id}/invites` | CapApprove |
| POST | `/api/access-requests/{id}/slack-notify` | CapApprove |
| POST | `/api/access-requests/{id}/stop-recurrence` | CapApprove |
| GET | `/api/access/ranking` | CapReadAudit |
| GET | `/api/access/reach` | CapReadAudit |
| POST | `/api/analytics/reviews` | CapReadAudit |
| GET | `/api/analytics/risk` | CapReadAudit |
| GET | `/api/analytics/signals` | CapReadAudit |
| POST | `/api/approval-invites/{id}/revoke` | CapApprove |
| GET | `/api/approval/preview/{token}` | token (single-use link) |
| POST | `/api/approval/redeem/{token}` | token (single-use link) |
| GET | `/api/audit` | CapReadAudit |
| GET | `/api/audit/export` | CapReadAudit |
| GET | `/api/audit/head` | CapReadAudit |
| GET | `/api/audit/ocsf` | CapReadAudit |
| GET | `/api/audit/verify` | CapReadAudit |
| GET | `/api/auth/oidc/callback` | public (rate-limited) |
| GET | `/api/auth/oidc/start` | public (rate-limited) |
| POST | `/api/auth/saml/acs` | public (rate-limited) |
| GET | `/api/auth/saml/metadata` | public (rate-limited) |
| GET | `/api/auth/saml/start` | public (rate-limited) |
| GET | `/api/banner` | public (rate-limited) |
| POST | `/api/blast/analyze` | CapReadAudit |
| POST | `/api/breakglass/unseal` | public (rate-limited) |
| GET | `/api/ca/ssh` | CapReadInventory |
| GET | `/api/ca/ssh/certs` | CapReadInventory |
| POST | `/api/ca/ssh/challenge` | CapConnect |
| GET | `/api/ca/ssh/krl` | CapReadInventory |
| POST | `/api/ca/ssh/revoke` | CapManageTargets |
| POST | `/api/ca/ssh/sign` | CapConnect |
| GET | `/api/campaigns` | CapReadAudit |
| POST | `/api/campaigns` | CapManageUsers |
| GET | `/api/campaigns/mine` | CapApprove |
| GET | `/api/campaigns/{id}` | CapReadAudit |
| POST | `/api/campaigns/{id}/close` | CapManageUsers |
| POST | `/api/campaigns/{id}/items/{iid}/decision` | CapApprove |
| PUT | `/api/campaigns/{id}/items/{itemID}/reviewer` | CapManageUsers |
| GET | `/api/checkouts` | CapReadAudit |
| GET | `/api/compliance/nis2` | CapReadAudit |
| GET | `/api/config` | CapManageUsers |
| PUT | `/api/config` | CapManageUsers |
| GET | `/api/config/effective` | CapManageUsers |
| GET | `/api/config/iac` | CapManageUsers |
| DELETE | `/api/config/{key}` | CapManageUsers |
| GET | `/api/credential-groups` | CapReadInventory |
| POST | `/api/credential-groups` | CapManageCredentials |
| DELETE | `/api/credential-groups/{id}` | CapManageCredentials |
| POST | `/api/credential-groups/{id}/members` | CapManageCredentials |
| DELETE | `/api/credential-groups/{id}/members/{cid}` | CapManageCredentials |
| POST | `/api/credential-groups/{id}/rotate` | CapManageCredentials |
| POST | `/api/credential-groups/{id}/share` | CapManageCredentials |
| GET | `/api/credentials` | CapReadInventory |
| POST | `/api/credentials` | CapManageCredentials |
| DELETE | `/api/credentials/{id}` | CapManageCredentials |
| POST | `/api/credentials/{id}/checkin` | CapRevealSecret |
| POST | `/api/credentials/{id}/checkout` | CapRevealSecret |
| POST | `/api/credentials/{id}/checkout/extend` | CapRevealSecret |
| GET | `/api/credentials/{id}/dependencies` | CapReadInventory |
| POST | `/api/credentials/{id}/dependencies` | CapManageCredentials |
| DELETE | `/api/credentials/{id}/dependencies/{did}` | CapManageCredentials |
| DELETE | `/api/credentials/{id}/doublelock` | CapRevealSecret |
| POST | `/api/credentials/{id}/doublelock` | CapRevealSecret |
| POST | `/api/credentials/{id}/reconcile` | CapManageCredentials |
| POST | `/api/credentials/{id}/reveal` | CapRevealSecret |
| POST | `/api/credentials/{id}/rotate` | CapManageCredentials |
| POST | `/api/credentials/{id}/secret` | CapManageCredentials |
| POST | `/api/credentials/{id}/totp` | CapRevealSecret |
| GET | `/api/credentials/{id}/versions` | CapManageCredentials |
| POST | `/api/credentials/{id}/versions/{vid}/restore` | CapManageCredentials |
| GET | `/api/deleted` | CapReadInventory |
| POST | `/api/deleted/{id}/removal` | CapReadInventory |
| POST | `/api/deleted/{id}/removal/approve` | CapReadInventory |
| POST | `/api/deleted/{id}/removal/refuse` | CapReadInventory |
| POST | `/api/deleted/{id}/restore` | CapReadInventory |
| GET | `/api/directory-groups` | CapReadInventory |
| GET | `/api/directory-groups/memberships` | CapReadAudit |
| POST | `/api/directory-groups/reconcile` | CapManageUsers |
| POST | `/api/discovery/scan` | CapManageTargets |
| GET | `/api/endpoint-agents` | CapReadInventory |
| POST | `/api/endpoint-agents` | CapManageTargets |
| DELETE | `/api/endpoint-agents/{id}` | CapManageTargets |
| POST | `/api/extension-token` | CapRevealSecret |
| GET | `/api/history` | authenticated |
| POST | `/api/identity/reconcile` | CapManageUsers |
| GET | `/api/inventory/credentials.csv` | CapReadInventory |
| POST | `/api/inventory/credentials.csv` | CapManageCredentials |
| GET | `/api/inventory/grants.csv` | CapManageTargets |
| POST | `/api/inventory/grants.csv` | CapManageTargets |
| GET | `/api/inventory/safes.csv` | CapReadInventory |
| POST | `/api/inventory/safes.csv` | CapManageTargets |
| GET | `/api/inventory/targets.csv` | CapReadInventory |
| POST | `/api/inventory/targets.csv` | CapManageTargets |
| GET | `/api/inventory/users.csv` | CapManageUsers |
| POST | `/api/inventory/users.csv` | CapManageUsers |
| GET | `/api/label-rules` | CapReadInventory |
| POST | `/api/label-rules` | CapManageTargets |
| DELETE | `/api/label-rules/{id}` | CapManageTargets |
| POST | `/api/login` | public (rate-limited) |
| GET | `/api/login-sessions` | CapManageUsers |
| POST | `/api/login-sessions/revoke` | CapManageUsers |
| DELETE | `/api/login-sessions/{id}` | CapManageUsers |
| POST | `/api/login/certificate` | public (rate-limited) |
| POST | `/api/logout` | authenticated |
| GET | `/api/me` | authenticated |
| GET | `/api/me/login-sessions` | authenticated |
| DELETE | `/api/me/login-sessions/{id}` | authenticated |
| GET | `/api/me/recording-collections` | authenticated |
| GET | `/api/me/recording-collections/{id}/recordings/{name}` | authenticated |
| GET | `/api/me/ssh-keys` | authenticated |
| POST | `/api/me/ssh-keys` | authenticated |
| DELETE | `/api/me/ssh-keys/{id}` | authenticated |
| GET | `/api/me/tokens` | authenticated |
| POST | `/api/me/tokens` | authenticated |
| DELETE | `/api/me/tokens/{id}` | authenticated |
| DELETE | `/api/mfa` | authenticated |
| GET | `/api/mfa` | authenticated |
| GET | `/api/mfa-rescues` | CapManageUsers |
| POST | `/api/mfa-rescues` | CapManageUsers |
| POST | `/api/mfa-rescues/{id}/approve` | CapManageUsers |
| POST | `/api/mfa/enroll` | authenticated |
| POST | `/api/mfa/recovery-codes` | authenticated |
| POST | `/api/mfa/verify` | authenticated (rate-limited) |
| GET | `/api/probe-rules` | CapReadInventory |
| POST | `/api/probe-rules` | CapManageTargets |
| DELETE | `/api/probe-rules/{id}` | CapManageTargets |
| GET | `/api/probes` | CapReadAudit |
| GET | `/api/probes/{id}` | CapReadAudit |
| POST | `/api/probes/{id}/kill` | CapManageTargets |
| GET | `/api/profiles` | CapManageUsers |
| POST | `/api/profiles` | CapManageUsers |
| DELETE | `/api/profiles/{id}` | CapManageUsers |
| POST | `/api/rdp-token` | CapConnect |
| GET | `/api/reconcile` | CapManageCredentials |
| GET | `/api/recording-collections` | CapReadAudit |
| POST | `/api/recording-collections` | CapManageUsers |
| DELETE | `/api/recording-collections/{id}` | CapManageUsers |
| POST | `/api/recording-collections/{id}/members` | CapManageUsers |
| DELETE | `/api/recording-collections/{id}/members/{username}` | CapManageUsers |
| POST | `/api/recording-collections/{id}/recordings` | CapManageUsers |
| DELETE | `/api/recording-collections/{id}/recordings/{name}` | CapManageUsers |
| GET | `/api/recordings` | CapReadAudit |
| GET | `/api/recordings/archive` | CapReadAudit |
| POST | `/api/recordings/archive` | CapManageUsers |
| POST | `/api/recordings/purge` | CapManageUsers |
| GET | `/api/recordings/search` | CapReadAudit |
| GET | `/api/recordings/{name}` | CapReadAudit |
| GET | `/api/recordings/{name}/summary` | CapReadAudit |
| GET | `/api/reports/connections` | CapReadAudit |
| GET | `/api/reports/hygiene` | CapReadAudit |
| GET | `/api/reports/unused` | CapReadAudit |
| GET | `/api/restriction-rules` | CapReadAudit |
| POST | `/api/restriction-rules` | CapManageUsers |
| DELETE | `/api/restriction-rules/{id}` | CapManageUsers |
| GET | `/api/rotation-notices` | CapReadAudit |
| GET | `/api/rotation-subscriptions` | CapManageCredentials |
| POST | `/api/rotation-subscriptions` | CapManageCredentials |
| DELETE | `/api/rotation-subscriptions/{id}` | CapManageCredentials |
| GET | `/api/safes` | CapReadInventory |
| POST | `/api/safes` | CapManageTargets |
| DELETE | `/api/safes/{id}` | CapManageTargets |
| PUT | `/api/safes/{id}` | CapManageTargets |
| GET | `/api/safes/{id}/members` | CapReadInventory |
| POST | `/api/safes/{id}/members` | CapReadInventory |
| DELETE | `/api/safes/{id}/members/{mid}` | CapReadInventory |
| POST | `/api/session-mfa` | authenticated (rate-limited) |
| POST | `/api/session-mfa/webauthn/begin` | authenticated (rate-limited) |
| POST | `/api/session-mfa/webauthn/finish` | authenticated (rate-limited) |
| GET | `/api/sessions` | CapReadAudit |
| GET | `/api/sessions/stepups` | CapReadAudit |
| DELETE | `/api/sessions/{id}` | CapManageTargets |
| GET | `/api/sessions/{id}/probes` | CapReadAudit |
| POST | `/api/sessions/{id}/resume` | CapApprove |
| GET | `/api/sessions/{id}/share` | CapReadAudit |
| POST | `/api/sessions/{id}/share` | CapConnect |
| POST | `/api/sessions/{id}/share/kick` | CapManageTargets |
| GET | `/api/sessions/{id}/share/roster` | CapReadAudit |
| POST | `/api/sessions/{id}/stepup` | CapApprove |
| GET | `/api/sessions/{id}/stream` | CapReadAudit |
| GET | `/api/sessions/{id}/suspend` | CapReadAudit |
| POST | `/api/sessions/{id}/suspend` | CapApprove |
| GET | `/api/sessions/{id}/view` | token (query) |
| POST | `/api/sessions/{id}/view-token` | CapReadAudit |
| POST | `/api/share-invites/{id}/approve` | CapApprove |
| POST | `/api/share-invites/{id}/deny` | CapApprove |
| POST | `/api/share-invites/{id}/revoke` | CapManageTargets |
| GET | `/api/share/desktop` | token (single-use link) |
| POST | `/api/share/desktop/redeem` | authenticated |
| POST | `/api/share/input` | token (single-use link) |
| POST | `/api/share/redeem/{token}` | token (single-use link) |
| GET | `/api/share/stream` | token (single-use link) |
| GET | `/api/shared-accounts` | CapReadInventory |
| POST | `/api/shared-accounts` | CapManageCredentials |
| DELETE | `/api/shared-accounts/{id}` | CapManageCredentials |
| POST | `/api/shared-accounts/{id}/rotate` | CapManageCredentials |
| POST | `/api/shared-accounts/{id}/targets` | CapManageCredentials |
| POST | `/api/slack/interactivity` | Slack request signature (HMAC) |
| GET | `/api/ssh-key-removals` | CapManageTargets |
| POST | `/api/ssh-key-removals/{id}/approve` | CapManageTargets |
| POST | `/api/ssh-key-removals/{id}/refuse` | CapManageTargets |
| GET | `/api/ssh-keys` | CapManageUsers |
| DELETE | `/api/ssh-keys/{id}` | CapManageUsers |
| POST | `/api/ssh-token` | CapConnect |
| GET | `/api/sso-subjects` | CapManageUsers |
| DELETE | `/api/sso-subjects/{id}` | CapManageUsers |
| GET | `/api/standing-ssh-keys` | CapReadAudit |
| POST | `/api/standing-ssh-keys/{id}/removal` | CapManageTargets |
| GET | `/api/targets` | CapReadInventory |
| POST | `/api/targets` | CapManageTargets |
| DELETE | `/api/targets/{id}` | CapManageTargets |
| GET | `/api/targets/{id}` | CapReadInventory |
| PUT | `/api/targets/{id}` | CapManageTargets |
| POST | `/api/targets/{id}/discover-accounts` | CapManageTargets |
| GET | `/api/targets/{id}/grants` | CapManageTargets |
| POST | `/api/targets/{id}/grants` | CapManageTargets |
| DELETE | `/api/targets/{id}/grants/{gid}` | CapManageTargets |
| DELETE | `/api/targets/{id}/host-key` | CapManageTargets |
| GET | `/api/targets/{id}/host-key` | CapReadInventory |
| POST | `/api/targets/{id}/kubectl` | CapConnect |
| GET | `/api/targets/{id}/rdp` | token (query) |
| PUT | `/api/targets/{id}/require-grant` | CapManageTargets |
| PUT | `/api/targets/{id}/safe` | CapManageTargets |
| POST | `/api/targets/{id}/scan-ssh-keys` | CapManageTargets |
| GET | `/api/targets/{id}/ssh/terminal` | token (query) |
| GET | `/api/targets/{id}/vnc` | token (query) |
| POST | `/api/targets/{id}/winrm` | CapConnect |
| GET | `/api/tokens` | CapManageUsers |
| DELETE | `/api/tokens/{id}` | CapManageUsers |
| GET | `/api/users` | CapManageUsers |
| POST | `/api/users` | CapManageUsers |
| DELETE | `/api/users/{id}` | CapManageUsers |
| PUT | `/api/users/{id}` | CapManageUsers |
| PUT | `/api/users/{id}/groups` | CapManageUsers |
| DELETE | `/api/users/{id}/lock` | CapManageUsers |
| POST | `/api/users/{id}/lock` | CapManageUsers |
| POST | `/api/users/{id}/mfa/rescue` | CapManageUsers |
| POST | `/api/users/{id}/token` | CapManageUsers |
| POST | `/api/vendor-grants/{gid}/approve` | CapApprove |
| POST | `/api/vendor-grants/{gid}/revoke` | CapManageTargets |
| GET | `/api/vendors` | CapReadInventory |
| POST | `/api/vendors` | CapManageUsers |
| PUT | `/api/vendors/{id}` | CapManageUsers |
| GET | `/api/vendors/{id}/evidence` | CapReadAudit |
| GET | `/api/vendors/{id}/grants` | CapReadInventory |
| POST | `/api/vendors/{id}/grants` | CapManageTargets |
| POST | `/api/vendors/{id}/offboard` | CapManageUsers |
| POST | `/api/vnc-token` | CapConnect |
| POST | `/api/web-token` | CapConnect |
| GET | `/api/webauthn/credentials` | authenticated |
| DELETE | `/api/webauthn/credentials/{id}` | authenticated |
| POST | `/api/webauthn/login/begin` | MFA-pending token (rate-limited) |
| POST | `/api/webauthn/login/finish` | MFA-pending token (rate-limited) |
| POST | `/api/webauthn/register/begin` | authenticated |
| POST | `/api/webauthn/register/finish` | authenticated |
| GET | `/approve.html` | public |
| GET | `/healthz` | public |
| GET | `/metrics` | public |
| GET | `/readyz` | public |
| GET | `/scim/v2/Groups` | SCIM client key (for groups) |
| POST | `/scim/v2/Groups` | SCIM client key (for groups) |
| DELETE | `/scim/v2/Groups/{id}` | SCIM client key (for groups) |
| GET | `/scim/v2/Groups/{id}` | SCIM client key (for groups) |
| PATCH | `/scim/v2/Groups/{id}` | SCIM client key (for groups) |
| PUT | `/scim/v2/Groups/{id}` | SCIM client key (for groups) |
| GET | `/scim/v2/ResourceTypes` | SCIM client key |
| GET | `/scim/v2/ServiceProviderConfig` | SCIM client key |
| GET | `/scim/v2/Users` | SCIM client key |
| POST | `/scim/v2/Users` | SCIM client key |
| DELETE | `/scim/v2/Users/{id}` | SCIM client key |
| GET | `/scim/v2/Users/{id}` | SCIM client key |
| PATCH | `/scim/v2/Users/{id}` | SCIM client key |
| PUT | `/scim/v2/Users/{id}` | SCIM client key |
| GET | `/share.html` | public |
| GET | `/static/guacamole-common.min.js` | public |
| GET | `/static/xterm.js` | public |
| GET | `/v1/app-secrets/by-alias/{alias}` | application key |
| GET | `/v1/app-secrets/{id}` | application key |
| GET | `/v1/apps` | CapManageUsers |
| POST | `/v1/apps` | CapManageUsers |
| DELETE | `/v1/apps/{id}` | CapManageUsers |
| GET | `/v1/apps/{id}/grants` | CapManageUsers |
| POST | `/v1/apps/{id}/grants` | CapRevealSecret |
| DELETE | `/v1/apps/{id}/grants/{gid}` | CapRevealSecret |
| POST | `/v1/apps/{id}/grants/{gid}/alias` | CapRevealSecret |
| GET | `/v1/audit` | CapReadAudit |
| GET | `/v1/audit/head` | CapReadAudit |
| GET | `/v1/audit/jwks` | CapReadAudit |
| GET | `/v1/audit/verify` | CapReadAudit |
| GET | `/v1/scim-keys` | CapManageUsers |
| POST | `/v1/scim-keys` | CapManageUsers |
| DELETE | `/v1/scim-keys/{id}` | CapManageUsers |
| GET | `/{$}` | public |

