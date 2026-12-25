# PAMv2 server — Protocols & Cryptography

> Every protocol PAMv2 speaks or brokers, and every cryptographic mechanism it
> relies on — with the file that implements each one.
>
> Last updated: 2026-12-25 · Reflects: PAMv2 v0.4.5.

**The FIPS build and the cipher profile** (PAMv2's Phase 22) have a page of their own,
[FIPS](FIPS.md): every algorithm below marked approved or not by the Go Cryptographic Module
v1.0.0, what the FIPS build does with each that is not, and the TLS and SSH profile both builds
serve (TLS 1.2 or later, ECDHE with AEAD only, the hybrid post-quantum groups, CNSA's order for
SSH in the FIPS build). Every AES-GCM envelope below is sealed through `internal/aesgcm`, the
random-nonce form that module allows, in the same bytes as before.

**A note on runtime secret refresh, because it looks like cryptography and is not.** The Conjur
refresher fingerprints each secret as the first 8 bytes of its SHA-256 to notice
that a value changed without keeping the value resident or logging it. That is a
**change detector, not an authenticator**: nothing is authorized on the strength
of a match, so its collision resistance is irrelevant — a collision would cause a
missed refresh, never a wrong one. The values that *are* compared for
authentication (`PAM_API_KEY`, `PAM_BREAK_GLASS_KEY_HASH`) keep the full SHA-256
and `crypto/subtle` constant-time comparison; runtime refresh only moves them behind an `atomic.Pointer` so they can be replaced while requests are
in flight.

> 🟢 **Living document** — updated in the same change as the code. Whenever a
> protocol, cipher, key, TLS posture or transport-security env var changes, this
> file changes with it.

> ⚠️ **Alpha · for learning purposes.** This is the server of PAMv2, and PAMv2 is alpha:
> nobody outside the project has audited it, and it is not production-ready.

Two audiences: an **auditor** asking "what protects this secret, and how", and a
**network engineer** asking "what will this process speak, and to whom". Ports
and firewall rules live in [PORTS-AND-FLOWS.md](PORTS-AND-FLOWS.md); known gaps
live in [SECURITY-GAPS.md](SECURITY-GAPS.md). This file is the *what and why*.

---

## 1. The short version

- **At rest**, every secret is AES-256-GCM with a per-secret data key, wrapped by
  a pluggable KEK (local key, HashiCorp Vault Transit, AWS KMS, or a PKCS#11
  HSM). The database only ever holds the envelope.
- **In transit**, every credential-bearing leg *can* be TLS — with one exception:
  the **PAMv2 → guacd hop is always plain TCP** and carries the vaulted RDP or
  VNC credential, so guacd belongs on a private network or in the same pod.
  Classic VNC adds a second exception of its own — it has no transport security
  at all, and its authentication is DES over an 8-character password (§3.5). The
  TDS
  **upstream** leg is the one place TLS cannot be opted out of; the
  operator-facing legs (portal/API, both database proxies) run plaintext until
  you configure a certificate. §4 is the honest table.
- **The audit trail** can be hash-chained with HMAC-SHA-256 and its head signed
  with Ed25519 — tamper-evidence and truncation-evidence respectively. For the
    **primary** trail both are **on always since PAMv2's Phase 6**, their keys in shared custody
  (`PAM_AUDIT_HMAC_KEY`, `PAM_AUDIT_SIGN_SEED` seed them); the chain the server's own broker
  wrote until PAMv2's Phase 5 has keys of its own and is read-only since; the agent broker's
  chain is its own, always on.
- **Nothing is trusted because it is on the inside.** Every brokered session
  re-runs authorization, and the durable audit write happens *before* the secret
  is decrypted.

---

## 2. Cryptography

### 2.1 Secrets at rest — the vault envelope

`internal/vault/vault.go` produces a versioned token: `"v2:" + base64url(...)`.
The `v2:` prefix is a **wire format**, kept stable so keys can rotate without
re-reading every row. The agent broker's tokens from before PAMv2's Phase 2 are `v1:`: the same
layout, the data key wrapped under `PAM_MASTER_KEY` with the AAD `pamvmcp-dek`. The vault reads
them only when built with `ReadsV1`, and never writes one.

| Property | Choice | Where |
|---|---|---|
| Data-key cipher | **AES-256-GCM**, fresh 32-byte key **per secret**, random 12-byte nonce per call | `internal/vault/vault.go` (`Encrypt`) |
| Envelope layout | `uint16(len(wrappedDEK)) ‖ wrappedDEK ‖ nonce ‖ ciphertext` | same |
| Binding | GCM **AAD** ties each ciphertext to its logical slot, so a valid envelope cannot be moved between rows | `internal/store/store.go` |
| Failure mode | every decrypt error collapses to one `ErrInvalidToken` — no padding/oracle distinction | `internal/vault/vault.go` (`Decrypt`) |

The AAD strings are the load-bearing detail. `CredentialAAD(targetID, credID)`
means a credential envelope copied onto another target simply fails to decrypt;
`SharedAccountAAD(accountID)` binds a shared account's one envelope to the account
(PAMv2's Phase 18), and `SecretAAD(cred)` is the one place that picks which of the
two a credential was sealed under;
`KeyMaterialAAD(name)` means a stored SSH host key cannot be swapped in for the
CA key. **Never inline these strings** — both the encrypting and decrypting side
must call the same helper, or decryption silently fails.

**KEK providers** (`PAM_KEK_PROVIDER`, `internal/vault/kek.go`):

| Provider | Mechanism | Notes |
|---|---|---|
| `local` (default) | AES-256-GCM under `PAM_MASTER_KEY` (32 bytes, urlsafe-base64) | The key is in the environment — fine for dev, a real KEK for production. |
| `vault-transit` | HashiCorp Vault Transit encrypt/decrypt | `https://` **required** unless loopback (`internal/vault/transit.go`) — the request carries plaintext data keys and the Vault token. |
| `aws-kms` | KMS Encrypt/Decrypt with encryption context `{"app":"PAMv1"}` | `internal/vault/awskms.go` |
| `pkcs11` | AES key inside an HSM, **CKM_AES_GCM** wrap | Build tag `pkcs11` only; the default build is a stub that errors (`internal/vault/pkcs11_stub.go`). |

Vault Transit and KMS both **reject a wrong-size unwrapped data key**, so a
provider misconfiguration cannot silently downgrade AES-256 to AES-128.

Rotation: `pam-server -rotate-kek` re-encrypts every secret under a new KEK read
from `PAM_NEW_KEK_*`. It is also the migration path *between* providers. Run it
offline; see [BACKUP-AND-RESTORE.md](BACKUP-AND-RESTORE.md).

### 2.2 Session recordings

Recordings are evidence, so they get both confidentiality and integrity.

- **Sealed at rest** (`PAM_RECORDING_ENCRYPT`): header `#pamrec1 <wrapped key>`
  then AES-256-GCM chunks. The per-recording key is wrapped by the KEK, and each
  chunk's AAD binds the recording name **and its chunk index** — so chunks cannot
  be reordered, duplicated or spliced between files (`internal/recording/recording.go`).
- **Hashed**: the SHA-256 of the bytes *as they land on disk* (sealed or not) is
  written into the audit trail — `session.record` for proxied sessions,
  `winrm.run` for WinRM transcripts. The **proxy** recordings (SSH, PostgreSQL,
  SQL Server `.cast` files) are additionally **hash-chained**
  (`chain = SHA-256(prev ‖ fileHash)`, head in `<dir>/.chain`), so removing one
  breaks the chain (`internal/proxy/record.go`). Two artifacts are **not** in
  that chain: WinRM run transcripts (hashed and audited, but unchained) and
  guacd's server-side RDP recordings (`PAM_GUACD_RECORDING_PATH`), which guacd
  writes itself — neither hashed, chained, nor sealed by PAMv2.
- **Verified on replay**: the portal re-hashes the stored file and reports whether
  that hash appears in the audit trail (`internal/api/recordings_handlers.go`).
- **Opaque names** (`PAM_RECORDING_OPAQUE_NAMES`): `<unixnano>_<8 random hex>`,
  because `<timestamp>_<target>_<actor>` told anyone with volume or backup access
  who reached which system and when. A random-source failure falls back to the
  descriptive name rather than minting a predictable one.

### 2.3 The audit trail

The primary chain is **on always** since PAMv2's Phase 6: every row is chained with the chain
library under keys in shared custody, and `GET /api/audit/head` answers its signed head; the
rows written before stay as they were, the keyed ones verifiable with `PAM_AUDIT_HMAC_KEY`.

| Mechanism | Algorithm | Protects against | Where |
|---|---|---|---|
| Primary audit chain (always on) | **HMAC-SHA-256** over the previous row's HMAC and the row's content (not its timestamp), under a key in shared custody | Editing, reordering or deleting a row | `internal/auditchain` (the rows chained before Phase 6, under `PAM_AUDIT_HMAC_KEY`: `internal/auditchain/legacy`) |
| Signed head (always on) | **Ed25519** over the running head, by a signer in shared custody with a signed handover on rotation | **Truncating the tail** — which a hash chain alone cannot detect, once the head is archived out of band | `internal/auditchain` (`signers.go`), `GET /api/audit/head` |
| Broker chain (agents) | HMAC-SHA-256 + **in-chain Ed25519 checkpoints** every N events | Same, for the chain the server's own broker wrote until PAMv2's Phase 5 (read-only since); forging a checkpoint needs the signing key too | `internal/auditchain/legacy` |
| Truncation floor | `?min_entries=N` against an archived checkpoint's count | Truncation with no out-of-band anchor | `internal/auditchain/legacy` (`VerifyFloor`) |
| Signer publication | **JWKS** (`OKP`/Ed25519, `EdDSA`) at `GET /v1/audit/jwks` | Lets an external verifier check checkpoints, including across a signer rotation | `internal/api/broker_chain_handlers.go` |

Timestamps are deliberately **excluded** from the canonical form: a chain that
covered them would break on any legitimate clock correction, and the ordering is
already pinned by the chain itself.

Verify with `GET /api/audit/verify` and `GET /api/audit/head`.

### 2.4 Keys that outlive a process — shared custody

A second replica that invents its own SSH host key looks exactly like a
man-in-the-middle to an operator, and a replica with its own audit chain key makes
honest events read as tampering. So the long-lived keys are held in **shared
custody** (`internal/keycustody/keycustody.go`): the candidate is sealed under the
KEK, offered to the store, and whichever replica wins the claim is adopted by the
rest. The database holds only the envelope.

Under custody: the **SSH proxy host key**, the **ZSP SSH-CA key**, and (when not
set in the environment) the **broker audit-chain HMAC key and Ed25519 signing
seed**. An explicit environment value wins *and is written through to custody*, so
a mixed fleet — or a later boot without the variable — cannot fork the chain.

### 2.5 Authentication secrets

| Secret | Storage | Comparison |
|---|---|---|
| `PAM_API_KEY` (bootstrap) | env only | SHA-256 digests compared in **constant time** (`crypto/subtle`) |
| Break-glass key | **only its SHA-256** (`PAM_BREAK_GLASS_KEY_HASH`) | constant time |
| Per-user PAM tokens | `pamt_` + 24 random bytes; **only the SHA-256 is stored** | hash lookup |
| Login sessions, agent keys, app keys, broker resume tokens | high-entropy random; only the SHA-256 stored; resume tokens single-use and,, bound to the subject that parked the call (refused for any other presenter at peek and spend) | hash lookup |
| Kubernetes service-account token | vaulted like any other secret (`k8s_token` credential, AES-256-GCM under the KEK with the usual `(target, credential)` AAD); decrypted just-in-time for ONE brokered API call, sent as `Authorization: Bearer …` over verified TLS, never written to the transcript, the audit trail or a log | not compared — presented to the cluster, which decides |
| Endpoint-agent key | high-entropy random (`generateToken`), **only the SHA-256 stored** (`endpoint_agents.key_hash`, `auth.TokenHash`), returned once at `POST /api/endpoint-agents`; presented as the SSH password under the `endpoint-agent:<name>` login, and NEVER accepted as an operator's password (the two identity kinds resolve on disjoint paths) | hash lookup |
| Session-share invite token / guest key | Invite token: high-entropy random, **only the SHA-256 stored** (`auth.TokenHash`), single-use. Guest key (minted on redemption): 32 bytes from `crypto/rand`, hex-encoded — kept in memory only, never written to the database, scoped to one replica, and **stored and looked up by its SHA-256** (the roster's `join_id` is that hash, never the key) | hash lookup (token) / in-memory hash lookup (guest key) |
| DoubleLock password (hardened) | never stored. A 16-byte random salt, then PBKDF2-HMAC-SHA-256 derives a **verifier** (`password+"\|verify"`) that is stored and an AES-256-GCM **key** (`password+"\|key"`) that seals `DoubleLockEnc`, a copy of the secret deliberately outside the KEK. **600 000 iterations** (was 100 000), the count stored per record as an `i=<n>;` prefix so older values open at the count they were sealed with; minimum password length 16, raisable by `PAM_DOUBLELOCK_MIN_LENGTH`, because entropy — not iteration count — is what defeats the offline attack this KEK-independent copy invites | verifier compared in **constant time** (`crypto/subtle`) |

Hashing before comparison is not decoration: comparing raw keys leaks length, and
a fixed-size digest comparison does not.

**MFA** (`internal/mfa/totp.go`): TOTP per RFC 6238 — HMAC-SHA-1 (mandated by the
RFC for authenticator-app compatibility, annotated `#nosec G505`), 6 digits, 30-second
period, ±1 step of skew, constant-time compare. The matched time step is
**consumed server-side**, so a captured code cannot be replayed inside its window.
Recovery codes carry 120 bits of entropy and are stored as unsalted SHA-256 — at
that entropy an offline search is infeasible, which is why no KDF is used.

**WebAuthn** (`internal/api/webauthn_handlers.go`, verification by
`github.com/go-webauthn/webauthn` rather than hand-rolled — the one deliberate
exception to this document's "we own the crypto" scope, reasoned through in [PAMv1's roadmap](history/PAMv1-ROADMAP.md)): a second, independent MFA factor to TOTP.
`webauthn_credentials.public_key` (COSE-encoded, whatever algorithm the
authenticator chose) is stored **in the clear** — unlike every row in the
table above, it is not a secret: knowing it lets nobody forge an assertion,
only the authenticator's own private key (which never leaves the device)
can. What *is* new state is `auth.SessionScopeMFAPending` — a login-session
token, same table row as any other, minted only after password verification
succeeds and good for nothing but `POST /api/webauthn/login/{begin,finish}`
(5-minute TTL) — the fix for a naive "give me a challenge for this username"
endpoint being a username-enumeration oracle: no challenge is ever built from
an unauthenticated request. The ceremony's own ephemeral state
(`mfa_webauthn_challenges`) is a nonce, not a credential — its only security
property is single-use-ness (`TakeWebAuthnChallenge`'s atomic delete-and-return,
the same shape the session-share invite token in the table above already
uses) and a short TTL, not confidentiality.

**Break-glass quorum** (`internal/shamir/shamir.go`): Shamir secret sharing over
GF(2^8) with the AES polynomial, using **branch-free constant-time** multiply and
inverse, because the shares are secret at reconstruction time. `-split-key`
produces the shares; `POST /api/breakglass/unseal` reassembles M of N.

### 2.6 SSH

- **Host key**: Ed25519, generated with `crypto/rand`, persisted as OpenSSH PEM
  `0600`, held in shared custody (`internal/proxy/hostkey.go`).
- **KEX, ciphers and MACs**: the `golang.org/x/crypto/ssh` defaults, not a hand-picked
  list, which is how you end up pinned to yesterday's algorithms. The gateway leaves out
  what they still carry of SHA-1 (`fips.SSHServer`), and an RSA host key signs with SHA-2
  alone. Toward a target the defaults stay whole, so one with nothing newer is still
  reached. The FIPS build has [its own list](FIPS.md#the-cipher-profile).
- **Zero Standing Privilege** (`internal/sshca/sshca.go`): an Ed25519 CA signs a
  **short-lived user certificate** (default 2-minute TTL, 1-minute clock skew) over
  a per-session ephemeral keypair, minted at dial time. Nothing durable is stored
  on the target.
- **Operator certificates**: PAMv2 signs the operator's *own* public key after a
  proof-of-possession challenge — 8-byte expiry + 16 random bytes authenticated
  with HMAC-SHA-256 truncated to 16 bytes, keyed from a value derived from the CA
  key. It is **stateless**, so it works across replicas without shared session
  state. Certificates-as-keys are rejected; `source-address` and `force-command`
  critical options are supported; revocation is published as an OpenSSH **KRL**.
- **Upstream host keys**: verified against `PAM_SSH_KNOWN_HOSTS` when set. Unset,
  the proxy trusts any upstream key and says so loudly at startup — a documented
  gap, annotated `#nosec G106`, not an accident.
- **Session-share join** (`internal/proxy/proxy.go`): the SSH
  username `join:<token>` layers a **second** check on top of ordinary
  password authentication — it does not replace it. The connecting principal
  must still resolve from their own PAM password first (an enroll-only or
  tunnel-only principal is refused here too, exactly as on any other
  connection), and only then must the token's invite name them as `invitee`
  (case-insensitive) and carry `kind:internal` — an external invite presented
  this way is refused outright. A successful join skips the ordinary
  connect-admission gates (grants, safe membership, ticket, approval): it
  mints no new access, only a seat on a session already legitimately open.

- **Endpoint-agent reverse tunnel** (`internal/proxy/endpointagent.go`
  + `internal/endpointagent`): the SSH username `endpoint-agent:<name>` is a
  wholly separate identity kind — resolved by key hash against
  `endpoint_agents`, never through the human resolver, no principal, no
  capabilities. Once authenticated the server accepts exactly ONE RFC 4254
  §7.1 `tcpip-forward` global request (the address/port in it are nominal —
  no socket is bound; the "listener" is the per-replica
  `session.EndpointAgents` registration), refuses every channel the agent
  opens, and thereafter originates `forwarded-tcpip` (§7.2) channels through
  that connection whenever an operator's admitted session needs the bound
  target — the proxy's ordinary upstream SSH client handshake (§2.6 above:
  password/key/ZSP-certificate auth, upstream host key checked by the target
  row's address against `PAM_SSH_KNOWN_HOSTS`) then runs INSIDE that channel,
  so the vaulted credential is never visible to the agent. Client side, the
  agent uses x/crypto's own `(*ssh.Client).Listen` (the `ssh -R` mechanism),
  pins pam-server's host key with `ssh.FixedHostKey` from an authorized_keys
  line (required; the insecure switch is a loud, explicit demo-only opt-in),
  and delivers every stream to ONE operator-configured local address — the
  agent, not pam-server, decides what is reachable. Keepalives are
  `keepalive@openssh.com` global requests every 30 s. KEX/ciphers: the
  x/crypto defaults on both hops, without SHA-1 where the gateway is the server.

### 2.7 Database authentication

**PostgreSQL upstream** (`internal/proxy/dbproxy.go`) speaks
**SCRAM-SHA-256** (RFC 5802): 18-byte random nonce, `PBKDF2-HMAC-SHA-256` for the
salted password, and — importantly — it **verifies the server signature**. Skipping
that check, as an earlier version did, forfeits mutual authentication. MD5 auth is
supported because the wire protocol mandates it (`#nosec G501/G401`), as is
cleartext for servers configured that way.

The **operator-facing** PostgreSQL leg authenticates with a cleartext password
message carrying the PAM key. That is the protocol's own design, and it is why
`PAM_REQUIRE_DB_CLIENT_TLS` exists.

**SQL Server / TDS** (`internal/tds`) has no upstream authentication crypto at
all: TDS "password obfuscation" is a **nibble swap XOR 0xA5** — a fixed transform
with no key. It protects nothing. That single fact drives the whole TDS TLS
posture in §3.4.

### 2.8 Token verification (five independent verifiers)

| Path | Algorithms | Hard rules |
|---|---|---|
| **OIDC** (`internal/oidc`) | **RS256 only** (alg pinned), `rsa.VerifyPKCS1v15` + SHA-256 against the JWKS key by `kid` | Authorization Code + **PKCE S256**; issuer, audience, nonce and expiry all checked (60 s leeway); metadata reads capped at 1 MiB |
| **Entra ROPC** (`internal/auth/entra.go`) | RS256 via the same verifier | Expiry **required** (fail closed); tenant (`tid`) checked against config |
| **SAML 2.0** (`internal/saml`) | **XML-DSig** over Exclusive C14N — RSA- or ECDSA-SHA256/384/512 (and the SHA-1 variants for legacy IdPs), verified by `github.com/crewjam/saml` + `russellhaering/goxmldsig` against the `<KeyDescriptor use="signing">` certificate in the IdP metadata; optional `<EncryptedAssertion>` decryption (XML Encryption: RSA-OAEP key transport — `rsa-1_5` is refused — and AES-128/192/256-CBC or -GCM; the SP metadata lists GCM first) with the SP's own RSA key | SP-initiated only (`AllowIDPInitiated=false`); the Response **or** the Assertion must be signed (a decoy unsigned assertion beside a signed one is never the one acted on); `Destination` == ACS URL, `Issuer` == IdP entity ID, `InResponseTo` == the single-use request ID bound to the browser's state cookie, `IssueInstant`/`NotBefore`/`NotOnOrAfter` within 90 s / 3 min skew, `AudienceRestriction` == SP entity ID; the assertion must carry an `AuthnStatement`, a Subject identifier and one valid bearer `SubjectConfirmation` addressed to the ACS; XML round-trip-validated before parsing; response and metadata reads capped at 1 MiB. **Deliberate library exception, like WebAuthn**; [PAMv1's roadmap](history/PAMv1-ROADMAP.md) records why |
| **SPIFFE JWT-SVID** (the agent broker's `internal/agents/jwtid`, since PAMv2's Phase 5; the server verifies none of its own) | RS256 or ES256, naming a `kid` | The subject must be a SPIFFE ID inside the issuer's trust domain, its keys from the trust bundle (`use: jwt-svid`); the agent broker's [low-level map, §2.15](AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md#215-jwtid-) |
| **RFC 9449 proof of possession** (the agent broker's `internal/agents/dpop`, since PAMv2's Phase 5) | ES256, EdDSA or RS256, by the key in the proof's header | `typ` `dpop+jwt`; `htm`, `htu`, `iat` within 60 seconds, a unique `jti` and `ath` binding the credential it accompanies; the agent broker's [manual, §6.3.6](AGENT-BROKER-MANUAL.md#636-credentials-that-are-not-bearers-dpop) |

All five make failures **indistinguishable** to the caller — no oracle telling an
attacker which check failed.

Two properties of the SVID path are worth stating precisely, because both are
containment rather than cryptography:

- **A delegated token carries its lineage, and PAMv2 now acts on it.** The `act`
  chain was verified from the start (in-domain, depth-bounded) but only recorded;
 a quarantine on any actor in the chain refuses the call at both
  the front door and the approval gate, and the four-eyes gate
  resolves the accountable owner of every link. A signed token cannot inject a
  foreign delegate — an out-of-domain `act.sub` is rejected — so the chain a
  decision reads is the chain the trust domain signed.
- **`may_act` is now issued as well as enforced.** `exchange.go` has
  always refused to mint for an actor the delegating token's `may_act` does not
  name; a token minted by an older release carried `jti` and `act`
  but no `may_act`, so the check had nothing to read beyond the first hop. A
  delegator may now pass `may_act` on the exchange request — a PAMv2 extension
  parameter, since the RFC defines the claim and not a request field — and it is
  stamped into the issued token, bounded to eight in-domain parties, never the
  subject itself, and recorded on the trail.
- **A minted token can be bound to a key.** Without that binding a delegated token is a
  **bearer** credential: anything that captures one is that sub-agent until it expires, with its
  TTL (narrowable per rule) as the only bound. The exchange accepts `cnf_jkt` — again a PAMv2
  extension parameter, since [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)
  defines no such field and [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)'s
  own binding flow has the *client* prove its key at the token endpoint, which
  cannot apply when the caller is the delegator — and stamps an
  [RFC 7800](https://datatracker.ietf.org/doc/html/rfc7800) `cnf: {jkt: …}`
  confirmation. Every call presenting that token must then carry a `DPoP` proof
  header, verified as in the table above. Three rules make the binding hold
  rather than merely exist: a **bound delegator may not mint an unbound token**,
  so the constraint cannot be walked off one hop down; a `cnf` this verifier
  cannot enforce (RFC 7800 also defines `jwk` and `kid` confirmations) **refuses
  the token** rather than reading as "unbound", which would downgrade what an
  issuer deliberately constrained; and `Authorization: DPoP <token>` is accepted
  alongside `Bearer` but the **scheme is never consulted** — the `cnf` claim
  inside the token, not a header word the caller chose, decides whether a proof
  is demanded. **What it does not establish**: the thumbprint is named by the
  DELEGATOR, so PAMv2 cannot attest that the bound key belongs to the sub-agent
  rather than to the delegator itself. The property gained is that a token
  lifted off the wire or out of a log is useless without the key — theft, not
  attestation, which stays SPIRE's job.

### 2.9 Supply chain and deploy

- **Images are signed keyless with cosign** (OIDC identity, no long-lived key),
  with an **SPDX SBOM attestation** and **SLSA build provenance**
  (`.github/workflows/release.yml`).
- **Secrets in manifests** are encrypted with **SOPS + age**, scoped by creation
  rule to `data`/`stringData` and `PAM_*` keys (`deploy/.sops.yaml`). The
  committed example age key is explicitly a throwaway.
- The bundled PostgreSQL runs `scram-sha-256` for host and local auth
  (`deploy/docker/docker-compose.yml`).

---

## 3. Protocols

### 3.1 Inbound — what connects to PAMv2

| Protocol | Port / env | Encrypted | Notes |
|---|---|---|---|
| **HTTP/HTTPS** REST + 5250 portal | `PAM_LISTEN_ADDR`, `:8080` | HTTPS with `PAM_TLS_CERT/KEY`; `PAM_REQUIRE_HTTPS` fails closed | Auth: `X-API-Key`, or `Bearer` for broker/MCP and the app-secrets API |
| **Server-Sent Events** | same port | follows the server | Live session monitoring (`/api/sessions/{id}/stream`) and the MCP stream |
| **WebSocket** | same port | follows the server | In-portal RDP **and VNC** viewers; subprotocol `guacamole`. The token rides the URL because browsers cannot set headers on a WS handshake — so it is short-lived and **tunnel-scoped**: leaked from an access log it cannot call the API |
| **Guest session-share surface** | same port | follows the server | `/share.html`, `POST /api/share/redeem/{token}`, `GET /api/share/stream`, `POST /api/share/input` — **unauthenticated**, no `X-API-Key`. A one-time redemption token (§2.5) mints a guest key that then rides as a `?key=` query parameter on every further call — the same token-in-the-URL trade-off as the WebSocket row above, but the guest key authenticates only that one session's stream/input, nothing else on the API |
| **SSH** | `PAM_SSH_ADDR`, `:2222` | yes | Operators authenticate with their PAM key as the SSH password; only session channels are proxied; 120-second pre-auth deadline. **The same listener also accepts outbound-only endpoint agents** (`endpoint-agent:<name>` + the agent's own bearer key, `PAM_ENDPOINT_AGENTS_ENABLED`): one `tcpip-forward` accepted, every agent-opened channel refused, streams flow only server → agent |
| **PostgreSQL wire** | `PAM_DB_ADDR`, off (`:5433` by convention) | only with a cert | `SSLRequest` answered `S`/`N`; **GSSEnc always refused**; message bodies bounded at **64 KiB before authentication** and 64 MiB in session (`pgproto3`'s default is no bound), with the connection rate limiter ahead of the first read |
| **TDS (SQL Server)** | `PAM_MSSQL_ADDR`, off (`:1433` by convention) | `ENCRYPT_ON` with a cert, else `NOT_SUP` | See §3.4 |
| **MySQL** | `PAM_MYSQL_ADDR`, off (`:3306` by convention) | **required**: `SSLRequest`, then TLS; a client that does not ask is refused before the PAM key is sent | The PAM key arrives as `caching_sha2_password`'s full authentication over that TLS; the target leg is TLS, by `caching_sha2_password` or `mysql_native_password` (SHA-1, refused in the FIPS build); no compression, no LOCAL INFILE, no query attributes; `COM_CHANGE_USER` and replication refused (PAMv2's Phase 29) |
| **Web sessions** | `PAM_WEB_ADDR`, off (`:8444` by convention) | **required**: https only, the session is its cookie (`Secure`, `HttpOnly`, `SameSite=Strict`) | A link token (`web`, 60 s, single use) opens a session; the console's cookies stay in PAMv2; the console leg is https, verified with `PAM_WEB_UPSTREAM_CA` / `_TLS_VERIFY`; WebSockets are not passed on (PAMv2's Phase 30) |
| **Prometheus metrics**, **healthz** | same port | follows the server | Hand-rolled text exposition; no client libraries |

### 3.2 Outbound — what PAMv2 connects to

| Protocol | Where | Encrypted by default |
|---|---|---|
| **SSH** to targets, and to a **jump host** (`direct-tcpip`) | `internal/proxy` | Yes; host keys verified only with `PAM_SSH_KNOWN_HOSTS` |
| **PostgreSQL** to database targets | `internal/proxy/dbproxy.go` | TLS if the server accepts; **verified** only with `PAM_DB_UPSTREAM_CA`/`_TLS_VERIFY` |
| **TDS** to SQL Server targets | `internal/proxy/mssqlproxy.go` | **TLS mandatory** — a plaintext upstream is refused outright |
| **TELNET** to telnet targets | `internal/telnet`, `internal/proxy/telnet.go` | **No — telnet has no encryption.** The operator's leg is SSH; the target leg carries the password the scenario types and the whole session in the clear. Off unless `PAM_TELNET_ENABLED=true` |
| **WinRM** (WS-Management SOAP) | `internal/winrm` | **HTTPS by default** (`PAM_WINRM_HTTPS=true`); Basic or **NTLM** |
| **guacd** (Guacamole protocol) for RDP **and VNC** | `internal/guacd` | **Plain TCP on this hop** — keep guacd on a private network; guacd→RDP is cert-verified unless `PAM_GUACD_IGNORE_CERT`; guacd→VNC has nothing to verify (§3.5) |
| **LDAP/LDAPS** (Active Directory) | `internal/auth/ldap.go` | **`ldaps://` enforced** — the scheme is rejected otherwise, because bind passwords travel on it |
| **RADIUS** (RFC 2865, PAP over UDP) to a login or second-factor server | `internal/radius`, `internal/auth/radius.go` | **No — RADIUS has no encryption.** The password is hidden with MD5 under the shared secret and everything else is in the clear. Integrity is what the client insists on: it signs every request with a **Message-Authenticator** (HMAC-MD5, RFC 2869 §5.14), verifies the one in every answer, and **refuses an answer without one** unless `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false`, because the bare Response Authenticator can be forged by a party on the path (CVE-2024-3596). Keep the server on a network segment nobody else can stand on |
| **Entra ID / OIDC** | `internal/auth/entra.go`, `internal/oidc` | Entra URLs are constructed `https://`. For a **generic OIDC provider the scheme is not enforced** — an `http://` issuer would be accepted, unlike Vault Transit, which rejects one. Configure HTTPS endpoints |
| **SAML IdP metadata** (one GET at startup / hot-swap; the login itself is browser-mediated) | `internal/saml` | Per `PAM_SAML_IDP_METADATA_URL`'s scheme — use `https://`; the document carries the IdP's signing certificate, so an `http://` metadata URL would let a network attacker substitute the key every later assertion is checked against. Air-gapped sites use `PAM_SAML_IDP_METADATA_FILE` instead (`PAM_OT_AIRGAP` refuses the URL form) |
| **Kubernetes API server** (one request per brokered operation) | `internal/k8s` | **HTTPS, verified** — `PAM_K8S_CA_FILE` (a pinned CA bundle, what a private cluster CA needs) or the system roots; TLS 1.2 floor. Unlike the database proxy's upstream leg there is NO trust-any fallback: every request carries a bearer token. `PAM_K8S_INSECURE_SKIP_VERIFY` turns verification off for demos and is warned about at startup |
| **Syslog RFC 5424 / CEF / LEEF** (SIEM) | `internal/auditfwd` | Only with `PAM_AUDIT_FORWARD_PROTO=tls` — and then certificate verification is **always on**, with no skip knob. RFC 5425 octet-counted framing applies to the `rfc5424` format; CEF and LEEF stay newline-delimited on every transport |
| **Alerts**: webhook, syslog, SMTP | `internal/alert` | Webhook per URL scheme; syslog no; SMTP **opportunistic** StartTLS |
| **ICAP** (RFC 3507 RESPMOD) to an AV/DLP gateway — SFTP files, and RDP/VNC files and clipboard held until judged | `internal/icap` | **Plain TCP only in v1** — no `icaps://`/TLS support; deploy the ICAP gateway on a trusted internal network, the same posture as guacd above |
| **CyberArk Conjur** | `internal/conjur` | TLS 1.2, optional pinned CA. Sources `PAM_MASTER_KEY`/`PAM_API_KEY` at boot, fail-loud |
| **AWS KMS** | `internal/vault/awskms.go` | Yes (SDK) |
| **S3** (an evidence bucket with Object Lock: GetObjectLockConfiguration, HeadObject, PutObject, GetObject, ListObjectVersions; PAMv2's Phase 32) | `internal/worm` | Per `PAM_EVIDENCE_S3_ENDPOINT`'s scheme (`https://s3.<region>.amazonaws.com` by default; `http://` refused unless `PAM_EVIDENCE_S3_ALLOW_HTTP=true`, because local evidence is removed on the bucket's answer); TLS 1.2 floor, system roots. Every request is signed with **SigV4** (HMAC-SHA-256, the AWS SDK's signer) over a SHA-256 of its body; each write carries `x-amz-checksum-sha256` and, outside the FIPS build's enforcing mode, `Content-MD5` (S3's integrity header, not a security primitive). No redirect is followed |
| **PostgreSQL LISTEN/NOTIFY** | `internal/store/pgstore/killbus.go`, `livebus.go`, `stepupbus.go` | Per connection string. The live-monitor relay's payloads are additionally **sealed with AES-256-GCM** under a shared-custody key (`internal/session/livecrypto.go`) — necessary because NOTIFY channels have no privilege model, so `sslmode` protects the hop but not the *readers* of the channel. The kill bus is sealed by the same key: its selectors carry an AES-256-GCM seal over a timestamp bound to the target fields, so a kill can be neither forged nor replayed. The step-up decision bus is sealed the same way — session/**pause**/verdict/decider as AAD, ±2 min freshness — and the shared `stepups` inventory stores each paused **statement** as an AES-256-GCM envelope under that key (AAD: session/actor/replica), so a database observer reads ciphertext and a fabricated pending row fails to open and is never listed. The **pause** in the decision's AAD is what makes freshness enough: a session pauses once per flagged statement, so a seal naming only the session stayed applicable to the *next* pause for as long as its timestamp held |
| **TCP reachability probes** | `internal/discovery` | n/a — connect-only, ports 22/1433/3389/5985/5986 |

The **identity blast-radius engine** (`internal/blast`) is worth calling out for
what it does *not* do: it evaluates AWS IAM **offline**, over an ingested JSON
snapshot. It makes no AWS API calls.

### 3.3 Brokered application protocols

These are protocols PAMv2 *parses* rather than merely carries — that is what makes
per-statement audit and command control possible.

- **SFTP** (`internal/proxy/sftpguard.go`) — the SSH subsystem stream is parsed so
  every file operation is audited, `readonly` refuses writes/deletes/renames with a
  synthesized `SSH_FX_PERMISSION_DENIED` (the target is never contacted), and a
  regex **path** denylist applies in **every** mode including downloads. A path you
  deny that can still be fetched is not denied. The `SSH_FXP_EXTENDED` family is
  governed from an **explicit list** rather than by familiarity, because a modern
  client's ordinary operations live there: `posix-rename@openssh.com` (what
  `rename` actually sends), `hardlink@openssh.com` (a second name for a denied
  path) and `lsetstat@openssh.com` (attribute mutation *by path*) obey the same
  policy as their classic packets; `copy-data@openssh.com` is refused under
  capture, since it copies inside the server where no `WRITE` or `DATA` crosses
  the proxy; the benign ones (statvfs, fsync, limits, path lookups) pass; and
  anything unrecognized is refused under read-only or capture rather than
  forwarded because it is unfamiliar. **The same fail-closed rule now covers the
  NATIVE request switch**: read-only forwards only the read family
  (stat/dir/realpath/readlink) and refuses any other packet type, so
  `SSH_FXP_LINK` (the v6 twin of `hardlink@openssh.com`) and the `BLOCK`/`UNBLOCK`
  locks cannot slip past as reads against a v6-speaking target — previously the
  native default was fail-open while the EXTENDED default was fail-closed.
  **Without content capture this inspector is fail-open**, and deliberately
  differs from the TDS proxy: a stream it cannot frame is audited once
  (`sftp.parse_error`) and then forwarded **un-inspected** — after that point
  neither the audit, the path denylist nor the read-only refusals apply. The TDS
  path takes the opposite choice (refuses what it cannot parse).
  **With content capture on (`PAM_SSH_SFTP_CAPTURE`) the posture
  inverts to fail-closed**: capture is containment, so an unframable stream on
  either leg, an unparsable OPEN/READ/WRITE/CLOSE, or an overflowing tracking
  bound fails the transfer rather than let bytes move unobserved. Capture parses
  **both legs** — OPEN/WRITE/READ/CLOSE on the request side; HANDLE (which binds
  the server's handle to the opened path), DATA and STATUS on the response side,
  forwarded byte-identical — and writes each transferred file as a **chunk-log
  artifact**: a JSON header (remote path, open mode), then one line per data
  movement `["w"|"r", offset, base64]` in arrival order. A log rather than a
  reassembled file, because random-access writes cannot stream through the
  at-rest Sealer and reassembly would merge overlapping rewrites the wire
  actually carried. The artifact rides the **same cryptography as a session
  recording**: sealed with a per-artifact data key wrapped by the vault KEK when
  `PAM_RECORDING_ENCRYPT` is on (`#pamrec1` chunked AES-256-GCM, AAD-bound to
  the artifact name and chunk index), SHA-256 hashed **as stored**, linked into
  the recordings' hash chain, and attested by `sftp.file_recorded`. The
  per-file cap refuses data past it (permission-denied), so it doubles as a
  transfer size limit. If you need no file transfer at all, `PAM_SSH_SFTP=deny`
  still refuses the subsystem outright.
- **PostgreSQL** — each `Query`/`Parse` is audited and recorded. The deprecated
  fast-path `FunctionCall` carries no SQL text, so it cannot be filtered; it is
  audited instead of being allowed to escape the trail silently.
- **TDS** — see below.
- **Guacamole** — the instruction stream is decoded so clipboard transfers can be
  gated and audited, and drive redirection is forced off in every mode.

### 3.4 TDS in detail, and why it is strict

The SQL Server proxy is the newest and least conventional, so its
decisions are recorded explicitly.

- **The upstream leg must be encrypted.** TDS's password transform is keyless, so
  the credential would otherwise be effectively in the clear. A server that
  declines encryption is **refused**, not downgraded.
- **The "encrypt the login packet only" mode is never selected.** That mode
  reverts to plaintext mid-stream, which is precisely where silent-downgrade bugs
  live. The proxy offers whole-session encryption or none.
- **MARS is disabled.** Multiplexed sessions would carry SMP headers the request
  parser never sees, so per-statement audit and command control would silently go
  blind rather than fail loudly.
- **Integrated/Windows (SSPI) authentication is refused**, and **federated-auth
  tokens are stripped** from the forwarded login. Brokering means swapping the
  operator's PAM key for a vaulted SQL login; a federated token would authenticate
  the *operator's own* identity upstream while the session was audited as the
  vaulted account. The specification forbids the integrated-auth flag alongside
  such a token, so stripping it is the only way to catch it.
- **TDS 8.0 strict encryption** (raw TLS before any TDS byte) is unsupported, and
  says so instead of hanging.
- **A statement the proxy cannot parse is refused** when a command guard is
  configured. Command control that cannot see a statement is not command control.
- **The TLS handshake is framed inside TDS packets** and split at 4096 bytes,
  because a TDS client sizes its read buffer from the packet size *during* the
  handshake and rejects anything larger.

**Not verified:** interop against a real Microsoft SQL Server. The codec is pinned
to specification-derived byte literals and the brokering is proven end to end
against an in-process fake upstream, but no licensed instance exists in CI. See
[EXTERNAL-INFRA-GAPS.md](EXTERNAL-INFRA-GAPS.md).

### 3.5 VNC in detail, and why it is brokered rather than exposed

VNC is rendered in the portal through guacd exactly as RDP is, and it
runs the same authorization gates in the same function. What differs is that VNC
brings **no security of its own**:

- **The wire is plaintext.** Classic RFB has no TLS. There is no certificate to
  verify on the guacd→target hop and no `ignore-cert` decision to make — the
  bytes, including the framebuffer of a privileged desktop, are in the clear.
  Keep guacd and its targets on a private network.
- **Authentication is DES with an 8-character key.** RFB security type 2 hands
  the server a challenge, and the client replies with it encrypted under the
  password — a 56-bit DES key. Every implementation therefore **truncates the
  password to 8 characters**; a longer one is not stronger, its tail is
  discarded. This is why the vaulted secret must never reach the operator: it is
  short, offline-crackable from a captured handshake, and usually shared.
- **There is no server authentication at all.** The client proves knowledge of
  the password to the server; nothing proves the server is the right host. A
  machine-in-the-middle on that hop is not detectable by the protocol.
- **The file-transfer channel is forced off.** guacd can layer SFTP onto a VNC
  session (`enable-sftp`); PAMv2 always sends it disabled, the same stance it
  takes on RDP drive redirection — file movement belongs on the audited SFTP
  path, not on a channel that leaves no record.
- **A clipboard policy that guacd cannot enforce refuses the session.** The gate
  is applied through guacd's `disable-copy`/`disable-paste` parameters, and guacd
  silently *drops* a parameter it did not advertise. So the tunnel checks the
  handshake's advertised argument list and, if a non-permissive policy cannot be
  applied, refuses with `vnc.refused … reason:clipboard-unenforceable` instead of
  rendering an ungated desktop while the portal reports the policy as in force.
  The same check protects RDP.

**Not verified:** rendered pixels against every VNC server implementation. The
brokering, credential injection and clipboard gating are proven end to end
against an in-process fake guacd, and `deploy/docker/docker-compose.vnc-demo.yml`
runs a real TigerVNC desktop for a by-hand check.

---

## 4. Where verification is opt-in (read this before deploying)

Being explicit is better than being reassuring. Most of these default to the
permissive setting and are annotated in the source. **Startup warnings exist for
the SSH host-key, both database upstream legs, both database operator legs and
the plaintext portal — but not for the guacd hop or SMTP StartTLS**, so their
absence in the log is not evidence of safety. The LDAP row is strict by default:

| Leg | Default | Make it strict |
|---|---|---|
| SSH → target host key | pinned on first contact (`PAM_SSH_HOST_KEY_CHECK=tofu`); rotation and the jump host trust any | `PAM_SSH_KNOWN_HOSTS` (authoritative), or `PAM_SSH_HOST_KEY_CHECK=strict` |
| PostgreSQL → target TLS | TLS if offered, **not verified** | `PAM_DB_UPSTREAM_CA` or `PAM_DB_UPSTREAM_TLS_VERIFY` |
| SQL Server → target TLS | TLS **required**, not verified | same two variables |
| Operator → DB proxies | plaintext unless a cert is configured | `PAM_TLS_CERT/KEY` + `PAM_REQUIRE_DB_CLIENT_TLS` |
| Portal/API | plaintext HTTP | `PAM_TLS_CERT/KEY` + `PAM_REQUIRE_HTTPS` |
| PAMv2 → guacd | plain TCP, no TLS option | Keep it on a private network / same pod |
| PAMv2 → ICAP gateway | plain TCP, no TLS option (v1) | Keep the AV/DLP gateway on a trusted internal network |
| guacd → VNC target | plaintext, **no server authentication** (the protocol offers none) | Nothing to configure — isolate the segment; prefer RDP/SSH where you can choose |
| LDAP | `ldaps://` enforced | (already strict; `PAM_LDAP_INSECURE_SKIP_VERIFY` is dev-only) |
| RADIUS → server | a Message-Authenticator is sent, verified and **required** in every answer | (already strict; `PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false` accepts an answer without one, for a server that cannot send it, and logs a warning at startup) |
| SMTP alerts | opportunistic StartTLS | Use a webhook or TLS syslog for sensitive alerting |

There are **four** verification-skip knobs. Three appear as a literal
`InsecureSkipVerify` in this repo — the loopback healthcheck probe, the LDAP dev
toggle, and the two documented database trust-any fallbacks above — each carrying
a `#nosec G402` or `//nolint:gosec` annotation with its reason. The fourth,
`PAM_WINRM_INSECURE_SKIP_VERIFY`, will **not** show up in such a grep: the skip
happens inside the `masterzen/winrm` dependency, which PAMv2 hands the flag to.
An unexplained skip in the server's own code is a review finding; this list is the
whole set.

**Air-gapped deployments** (`PAM_OT_AIRGAP`) refuse to start alongside the
egressing integrations they gate — the ITSM webhook, the vendor-attestation
webhook, the posture-attestation webhook, the on-call-attestation webhook,
the Slack notification webhook, the ICAP AV/DLP gateway, the SIEM
forwarder, Conjur, the webhook alerter and the evidence bucket's endpoint — and
**hard-refuse** the AWS-KMS KEK, Entra and an evidence bucket with no endpoint
(AWS S3) outright. Name a variable in `PAM_OT_AIRGAP_ALLOW` to
assert it resolves inside the enclave. Four caveats an auditor should know:
**alerting is disabled entirely** under air-gap regardless of the allow-list (the
alerter is replaced with a no-op, so allow-listing the webhook does not bring it
back); the syslog and SMTP alert channels are not in the gate list at all;
`PAM_LDAP_URL` and `PAM_KEK_TRANSIT_ADDR` are **assumed in-enclave** — they are
neither denied nor allow-listable; and an **external
session-share invite email is not silenced by the no-op above at all** —
`alert.SendDirect` calls SMTP directly on the same `PAM_ALERT_EMAIL_*` config,
**outside** the alerter abstraction air-gap replaces, so a site with SMTP
configured for other alerting will really deliver an invite's QR-coded link
off-enclave. See [OT-DEPLOYMENT.md](OT-DEPLOYMENT.md#3-air-gap--offline-mode).

---

## 5. Cryptographic inventory (one table)

For an auditor who wants the whole list on one screen.

| Primitive | Used for |
|---|---|
| AES-256-GCM | Secrets at rest, recording chunks, local/PKCS#11 KEK wrap |
| HMAC-SHA-256 | Audit chains, SCRAM, the operator-certificate challenge MAC (its key is derived by plain SHA-256 over a CA signature), Slack's own v0 request-signing scheme (`internal/slack.VerifySignature`) and the button-value tokens it signs |
| SHA-256 | Key/token hashing, recording and export digests, recording hash chain, PKCE challenge |
| HMAC-SHA-1 | TOTP only (RFC 6238 compatibility) |
| MD5 | PostgreSQL MD5 auth (wire-protocol mandated); RADIUS password hiding and Response Authenticator (RFC 2865 mandated, and not trusted on their own: see HMAC-MD5) |
| HMAC-MD5 | RADIUS Message-Authenticator (RFC 2869 §5.14), the keyed check that makes a RADIUS answer unforgeable without the shared secret. HMAC's security does not rest on MD5's collision resistance, which is what the attack on the bare Response Authenticator exploits |
| DES (56-bit, 8-char key) | Classic VNC authentication only — performed by **guacd**, not by PAMv2, and mandated by RFB security type 2. Listed because it bounds how much a vaulted VNC password can protect (§3.5) |
| NTLMv2 (MD4 NT hash, HMAC-MD5) | Optional WinRM auth (`PAM_WINRM_AUTH=ntlm`) — implemented by the `go-ntlmssp`/`bodgit` dependencies, not by PAMv2. Legacy by nature; prefer HTTPS + Basic, or Kerberos at the target |
| Ed25519 | SSH host key, SSH CA, rotated SSH keys, audit checkpoints, JWKS, and `EdDSA` SPIFFE-SVID token verification |
| RSA-OAEP + AES-CBC/GCM (XML Encryption; RSA-1.5 key transport refused) | SAML `<EncryptedAssertion>` decryption only, when an SP key pair is configured — by `crewjam/saml/xmlenc`, not the server's own code |
| RSA (PKCS#1 v1.5 + SHA-256) | OIDC/Entra/SVID token verification; SAML XML-DSig verification and optional AuthnRequest signing (by `crewjam/saml`/`goxmldsig`, not the server's own code — SHA-1/384/512 variants also accepted for legacy IdPs) |
| ECDSA P-256 | SVID `ES256` verification; WebAuthn assertion/attestation signature verification (by `go-webauthn`, not the server's own code) — an authenticator may use another COSE-registered algorithm instead, this is the common one |
| PBKDF2-HMAC-SHA-256 | SCRAM salted password; DoubleLock verifier + key (600 000 iterations, count stored per record) |
| Shamir over GF(2^8) | Break-glass M-of-N quorum |
| TLS 1.2+ | Every configured TLS surface sets an explicit `MinVersion`, except two client-side fallbacks that inherit Go's own 1.2 floor: the PostgreSQL upstream trust-any config and the SMTP StartTLS config |
| `crypto/rand` | Every key, nonce, token, session id and CSP nonce |
| `crypto/subtle` | Every **direct** comparison of a secret-derived value (API/break-glass keys, TOTP, SSH-CA challenge, break-glass unseal). Per-user tokens, agent keys and app keys are verified by **hashed-index lookup** instead — the digest is the database key, so there is no value to compare in constant time |

---

## 6. Related reading

- [PORTS-AND-FLOWS.md](PORTS-AND-FLOWS.md) — the listener/egress matrix for
  firewalls and NetworkPolicies.
- [ARCHITECTURE-LOW-LEVEL.md](ARCHITECTURE-LOW-LEVEL.md) — the full `PAM_*`
  table, wire formats, audit vocabulary and security invariants.
- [SECURITY-GAPS.md](SECURITY-GAPS.md) — the self-audit: every gap found, and
  whether it was fixed, mitigated or deferred.
- [AGENT-THREAT-MODEL.md](AGENT-THREAT-MODEL.md) — the threat model of the agent door,
  what the server still decides for an agent the agent broker brings.
- [BACKUP-AND-RESTORE.md](BACKUP-AND-RESTORE.md) — backing up the database and
  the KEK *separately*, and what each key's loss costs.
- Back to the [documentation hub](README.md).

## Change log

| Date | Change |
|---|---|
| 2026-12-25 | §2.6: the SSH gateway takes no SHA-1 key exchange, MAC or host key signature (finding FY). |
| 2026-12-17 | Phase 32: S3 to an evidence bucket with Object Lock (`internal/worm`, SigV4), outbound and under the air gap. |
| 2026-12-13 | Phase 22: the FIPS build and the cipher profile ([FIPS](FIPS.md)); `internal/aesgcm`; Phase 18's `SharedAccountAAD`. |
| 2026-12-12 | The audit of 2026-12-12: §2.3's table says what its prose said since Phase 6 (the chain and its signed head are always on, and the chain library's). |
| 2026-12-07 | Phase 6, step 3a: the primary trail is chained always. |
| 2026-12-07 | Phase 5, step 4: agent identity and proof of possession are the agent broker's. |
| 2026-12-07 | The agent broker's `v1:` tokens, which the shared vault reads since Phase 2 and never writes. |
| 2026-12-07 | Where it meant the running server, "PAMv1's own" now says "the server's own". |
| 2026-12-07 | Audit: predecessor phase citations that only told where something came from are removed; the ones that still explain something are written as references ("PAMv1 Phase N", "PAMvMCP Phase N"). |
| 2026-12-06 | Rewritten for PAMv2: the page says what the code does now. What the predecessors changed, phase by phase, is in their records under [docs/history/](history/) and in this file's git history. |
