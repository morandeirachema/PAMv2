# PAMv2 — The FIPS build and the cipher profile

> **Living document.** Update it with any change to an algorithm PAMv2 uses, to the build, or to
> the cipher profile. See the [change log](#change-log).
>
> Last updated: 2026-12-25 · Reflects: PAMv2 v0.4.7.

> ⚠️ **Alpha · for learning purposes.** PAMv2 is alpha: nobody outside the project has audited
> it, and it is not production-ready.

PAMv2's Phase 22 adds a second build of the same source. It is made with the Go toolchain's
FIPS 140-3 cryptographic module and runs that module in its **enforcing mode**, where the module
refuses every algorithm it does not approve. The phase also gives both builds one **cipher
profile** for what PAMv2 serves over TLS and SSH, following NSA guidance.

**This is a build with a validated module, not a validated product.**
- **The module.** The FIPS build uses the **Go Cryptographic Module v1.0.0**, selected with
  `GOFIPS140=v1.0.0`, which is the toolchain's `certified` alias, frozen as `v1.0.0-c2097c7c`.
- **Its certificates.** It holds CMVP certificate
  [#5247](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5247)
  and CAVP certificate A6650.
- **What PAMv2 holds.** PAMv2 itself holds no certificate and has had no validation of its own.

## At a glance

| | Standard build | FIPS build |
|---|---|---|
| Built with | `go build` | `GOFIPS140=v1.0.0 go build` |
| Runs | Go's cryptography | the Go Cryptographic Module v1.0.0, **enforcing** (`fips140=only`, set by `cmd/pam-server/fips_enforced.go`, no `GODEBUG` needed) |
| `pam-server -version` | `… standard` | `… fips140 v1.0.0 (enforced)` |
| Image | `ghcr.io/morandeirachema/pamv2:<version>` | `ghcr.io/morandeirachema/pamv2:<version>-fips` |
| Binary | `pam-server_linux_<arch>` | `pam-server-fips_linux_<arch>` |
| Stored data | the same bytes: a database moves between the builds either way |  |
| Refuses | — | TOTP, RADIUS, PostgreSQL MD5 password authentication, WinRM NTLM, an HMAC key under 112 bits, legacy SAML key transport |

```mermaid
flowchart LR
  src[one source] --> std["go build<br/>standard"]
  src --> fips["GOFIPS140=v1.0.0<br/>FIPS build"]
  std --> db[(one database:<br/>AES-256-GCM, HMAC-SHA-256, Ed25519)]
  fips --> db
  fips -. refuses .-> legacy["TOTP · RADIUS · MD5 · NTLM"]
```

## The inventory

Every algorithm PAMv2 uses, where it uses it, whether the module approves it, and what the
FIPS build does. `approved` means the module runs it in enforcing mode.

| Where | Algorithm | Approved | The FIPS build |
|---|---|---|---|
| Vault envelopes (`internal/vault`), per-secret data key and local KEK | AES-256-GCM, 96-bit random nonce prepended | yes, through `cipher.NewGCMWithRandomNonce` (`internal/aesgcm`) | the same bytes: the module draws the nonce, and the layout is the one every token has had |
| External KEKs | Vault Transit, AWS KMS, PKCS#11 | the provider's own module | unchanged |
| Sealed recordings, `.pcap` captures, the live bus, DoubleLock, escrow exports | AES-256-GCM (random nonce) | yes | the same bytes |
| DoubleLock key derivation | PBKDF2-HMAC-SHA-256 | yes | unchanged |
| The audit trail (`internal/auditchain`) | HMAC-SHA-256 chain, Ed25519 head signatures | yes (Ed25519 is FIPS 186-5) | unchanged, so the trail verifies in either build |
| Recording hash chain, token and key hashes | SHA-256 | yes | unchanged |
| Escrow export (Phase 20) | RSA-OAEP-SHA-256 (3072 bits or more) wrapping AES-256-GCM | yes | unchanged |
| Every random value | Go's DRBG (`crypto/rand`) | yes | the module's DRBG |
| TLS: the API and console, the agents' door, the database proxies' operator leg | see [the cipher profile](#the-cipher-profile) | in the FIPS build, only approved suites and groups | the module's TLS, which drops X25519 and ChaCha20-Poly1305 by itself |
| TLS as a client (targets, directories, identity providers, SIEM) | TLS 1.2 or later, Go's defaults | as above | approved only |
| SSH: the proxy, its upstream dials, rotation, the agents' `ssh_exec`, endpoint agents, the jump host, the browser terminal | key exchange, cipher, MAC | x/crypto/ssh's ML-KEM hybrid uses X25519, and SSH's AES-GCM cannot draw its own nonce: neither runs in enforcing mode | narrowed in RFC 9212's CNSA order: `ecdh-sha2-nistp384`, `-nistp521`, `-nistp256`; `aes256-ctr`, `aes192-ctr`, `aes128-ctr`; `hmac-sha2-512-etm`, `hmac-sha2-256-etm`, `hmac-sha2-512`, `hmac-sha2-256` |
| SSH host and user keys, SSH CA certificates | Ed25519, ECDSA P-256/384/521, RSA with SHA-2 | yes | `ssh-rsa` (SHA-1) is refused, as it is in the standard build since Phase 12 |
| MySQL sign-in, the gateway's target leg, the rotation and `db_query` (PAMv2's Phase 29) | `caching_sha2_password` (SHA-256) over TLS | yes | `mysql_native_password` is SHA-1 and refused by name before a byte of it is sent; an account that uses it cannot be reached by the FIPS build |
| The SSH authority's key in a provider (PAMv2's Phase 27) | `pkcs11`: ECDSA P-256 made in the token, the digest SHA-256; `vault-transit`: ECDSA P-256 with SHA-256, or Ed25519 | yes, both | An RSA key in Transit is refused at start, in either build. The token's and Vault's own validations are theirs: a FIPS deployment uses a validated HSM, or a Vault built and run for FIPS |
| JWTs, JWT-SVIDs, DPoP, WebAuthn | RS256, ES256, EdDSA | yes | unchanged |
| Client certificates and X.509-SVIDs (Phase 19) | X.509 path validation | yes, for SHA-2 signatures | unchanged |
| PostgreSQL to a target | SCRAM-SHA-256 | yes | unchanged |
| PostgreSQL to a target | MD5 password exchange | **no** (MD5) | refused, with the reason: *use SCRAM-SHA-256 on the target* |
| TOTP second factor and TOTP credentials | HMAC-SHA-1 (RFC 6238) | **no** | not enrolled, not verified, not computed (`409`, naming the reason); a security key (WebAuthn) is that build's second factor |
| RADIUS sign-in and second factor | MD5 (password hiding, Message-Authenticator) | **no** | refused at start (`PAM_RADIUS_ADDR`) and at every exchange |
| WinRM | NTLMv2 (MD4, MD5) | **no** | refused at start (`PAM_WINRM_AUTH=ntlm`); Basic over HTTPS works |
| SAML key transport | RSA-OAEP with SHA-1, RSA PKCS#1 v1.5 | **no** | refused by the module with its own reason; RSA-OAEP with SHA-256 works |
| Operator HMAC secrets (`PAM_ALERT_WEBHOOK_SECRET`, `PAM_SLACK_SIGNING_SECRET`, `PAM_SIEM_SECRET`) | HMAC-SHA-256 | yes, with a key of 112 bits or more | a shorter secret is refused at start, by name |
| The WebSocket handshake (terminal, desktop viewer, live watch; a pod's exec, as a client) | SHA-1 of the client's key (RFC 6455) | **no**, and not a security use | run outside enforcement (`fips140.WithoutEnforcement`): it proves the server read the request, and everything the socket then carries is under the listener's approved TLS. As the client of a Kubernetes API server's `pods/exec` (PAMv2's Phase 31) PAMv2 checks the server's answer the same way, the handshake alone outside enforcement, under the TLS of the API server's connection |
| Break-glass key split | Shamir secret sharing over GF(256) | not cryptography the module offers | unchanged |

## The cipher profile

Both builds apply one profile to what PAMv2 serves. It follows NSA's guidance:
[*Eliminating Obsolete Transport Layer Security (TLS) Protocol Configurations*](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2462345/nsa-releases-eliminating-obsolete-transport-layer-security-tls-protocol-configu)
(U/OO/197443-20, January 2021), and the CNSA suite profiles for TLS
([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151)) and SSH
([RFC 9212](https://www.rfc-editor.org/rfc/rfc9212)). It also offers the hybrid post-quantum key
exchanges CNSA 2.0 points to. It lives in `internal/fips`, held by `TestTheTLSProfile` and
`TestSSHInTheFIPSBuild`.

- **TLS 1.2 at least**, on every listener and every client. SSL, TLS 1.0 and TLS 1.1 are
  refused.
- **In TLS 1.2, ECDHE with an AEAD cipher only:** AES-256-GCM-SHA384 and AES-128-GCM-SHA256, plus
  ChaCha20-Poly1305 in the standard build.
  - No RSA key transport, no CBC, no SHA-1 MAC, no 3DES, RC4 or NULL.
  - A client that asks for AES-256-GCM alone, as CNSA requires, is served it.
  - Go orders the set itself, by what the hardware does fastest; the profile decides the set.
- **TLS 1.3's suites** are all AEAD and are Go's.
- **Key exchange:**
  - The hybrid post-quantum groups come first: ML-KEM-1024 with P-384 (`SecP384r1MLKEM1024`, CNSA
    2.0's direction), `X25519MLKEM768` and `SecP256r1MLKEM768`.
  - Then the classical curves, P-384 first.
  - Go chooses among them, and a hybrid whenever the client offers one.
  - The FIPS build offers no X25519.
- **SSH:**
  - The gateway in the standard build takes x/crypto/ssh's defaults without SHA-1. They lead with
    the hybrid post-quantum `mlkem768x25519-sha256` and carry no CBC or RC4. The library's own
    lists end with `diffie-hellman-group14-sha1`, `hmac-sha1` and `hmac-sha1-96`, which the gateway
    took until v0.4.5.
  - The FIPS build uses the CNSA order above.
  - Both refuse `ssh-rsa` (RSA over SHA-1) for a person's key, and an RSA host key
    (`PAM_SSH_HOST_KEY`) signs with `rsa-sha2-256` or `rsa-sha2-512` alone.
- **What PAMv2 dials** (a target's TLS, its SSH server) is held to TLS 1.2 or later and otherwise
  to the libraries' defaults, so an older target still connects. For SSH that includes SHA-1, last
  in the list, for a target that has nothing newer. The FIPS build connects only by approved
  algorithms.

## How it is held

- **The whole suite in enforcing mode.** CI's `test` job runs it again under
  `GOFIPS140=v1.0.0 GODEBUG=fips140=only`. A test that needs a refused algorithm says so and skips
  by name (`internal/fips/fipstest`), never by failing.
- **One stored format.** `TestATokenMovesBetweenBuilds` opens a token sealed the way every build
  before Phase 22 sealed it, in either build. `TestBothFormsReadEachOther` holds the AES-GCM
  layout both ways.
- **The image itself.** CI's `real-software` job runs `.github/scripts/real-software/fips-image.sh`:
  - the standard image writes a database;
  - the FIPS image says which build it is and takes the database over;
  - it signs a person in, and a real OpenSSH client opens a session through the proxy
    (`ecdh-sha2-nistp384`, `aes256-ctr`, `hmac-sha2-512-etm`) with the password the standard
    image sealed;
  - the trail verifies, and the database goes back to the standard image.
- **The release.** `.github/workflows/release.yml` publishes the FIPS image and binaries, signed
  and attested as the standard ones are.

## Change log

| Date | Change |
|---|---|
| 2026-12-25 | The SSH gateway takes no SHA-1 in the standard build, as this page already said (finding FY). |
| 2026-12-17 | PAMv2's Phase 31: the WebSocket row names a pod's exec, where PAMv2 is the client. |
| 2026-12-16 | PAMv2's Phase 29: the MySQL row. |
| 2026-12-16 | PAMv2's Phase 27: the row of the SSH authority's key in a provider (a PKCS#11 token, Vault Transit). |
| 2026-12-13 | Phase 22: the FIPS build, the inventory, and the cipher profile (NSA, CNSA). |
