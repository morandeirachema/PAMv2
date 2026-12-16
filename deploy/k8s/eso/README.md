# PAMv2 as an External Secrets Operator backend

PAMv2 delivers a granted secret to a workload in Kubernetes through
[External Secrets Operator](https://external-secrets.io/)'s generic **webhook**
provider. ESO templates a request, PAMv2 authenticates the application key,
checks the grant, audits the retrieval fail-closed, and answers JSON; ESO reads
`$.secret` out of it and writes a Kubernetes `Secret`.

## At a glance

| | |
|---|---|
| **Direction** | PAMv2 → your workloads. A secret vaulted in PAMv2 becomes a Kubernetes `Secret` that External Secrets Operator keeps in step |
| **You need** | External Secrets Operator in the cluster; `PAM_APP_SECRETS_ENABLED=true` on the server; an application key and a grant |
| **Route** | `GET /v1/app-secrets/by-alias/{alias}`, with the application key as a bearer |
| **Every retrieval** | Is checked against the grant and written to the audit trail first (`app.secret_retrieved`), or it is refused |
| **Revoking the grant** | The `ExternalSecret` fails and the Kubernetes `Secret` keeps its last value, which is the operator's default. With `deletionPolicy: Delete` the `Secret` is removed instead. Choose one on purpose |
| **Verified** | On a real cluster with the operator running, on every push: CI's `real-software` job, `.github/scripts/real-software/external-secrets.sh` (PAMv2's Phase 24). The response contract also by tests against an in-process server |

```mermaid
sequenceDiagram
    participant E as External Secrets Operator
    participant P as PAMv2
    participant K as Kubernetes API
    loop every refreshInterval
        E->>P: GET /v1/app-secrets/by-alias/prod-db-password (Bearer: application key)
        P->>P: is this key granted this credential? then audit, fail closed
        alt granted
            P-->>E: 200, the secret at $.secret
            E->>K: create or update the Secret
        else the alias is gone, or the grant was revoked
            P-->>E: 404
            Note over E,K: the ExternalSecret fails. The Secret stays, or is deleted with deletionPolicy Delete
        else refused for another reason
            P-->>E: 401 or 403
            Note over E,K: the Secret keeps its last value
        end
    end
```

## What this is, and what it is not

This makes PAMv2 a **source** of secrets for workloads. It does not make PAMv2
manage Kubernetes Secrets, and it is not the same thing as PAMv2's *own* secrets
in a cluster (those are SOPS-sealed and decrypted by Flux — see
[`../sops/`](../sops/) and [`../flux/`](../flux/)).

ESO's webhook provider does not support listing or discovery, so every secret is
named explicitly. That is a property of the provider, not a gap here.

## Setup

1. **Mint an application identity.** The token is shown exactly once.

   ```bash
   curl -X POST -H "X-API-Key: $PAM_API_KEY" \
        -d '{"name":"cluster-eso","owner":"platform-team"}' \
        https://pamv2/v1/apps
   ```

2. **Grant it the credential**, then **name the grant**. The alias is what the
   manifest references, and it is stable across environments and restores in a
   way a credential row id is not:

   ```bash
   curl -X POST -H "X-API-Key: $PAM_API_KEY" \
        -d '{"credential_id":42}' https://pamv2/v1/apps/$APP_ID/grants
   curl -X POST -H "X-API-Key: $PAM_API_KEY" \
        -d '{"alias":"prod-db-password"}' \
        https://pamv2/v1/apps/$APP_ID/grants/$GRANT_ID/alias
   ```

   Whoever makes, revokes or renames a grant must be allowed to retrieve that
   credential themselves: the `reveal_secret` capability alone is not enough.

   An alias may contain letters, digits, dot, dash and underscore — it travels in
   a URL path segment, and a name that needs escaping is a name that will
   eventually be addressed wrongly.

3. **Give the cluster the key and the CA**, then apply the manifests:

   ```bash
   kubectl -n pamv2 create secret generic pamv2-app-key --from-literal=token='<token>'
   kubectl -n pamv2 label secret pamv2-app-key external-secrets.io/type=webhook
   kubectl -n pamv2 create secret generic pamv2-ca --from-file=ca.crt=/path/to/pam-ca.crt
   kubectl -n pamv2 apply -f secretstore.yaml -f externalsecret.yaml
   ```

## Status codes, and why one of them is destructive

ESO assigns meaning to the response code, and **404 means "this secret no longer
exists"**: the operator then applies the `ExternalSecret`'s `deletionPolicy`.
The default, `Retain`, keeps the Kubernetes Secret with its last value and
reports the `ExternalSecret` as failed (`SecretSyncedError`). `Delete` removes
the Secret. Any other refusal is an error under either policy and deletes
nothing. PAMv2 therefore answers:

| Situation | Code | Why |
|---|---|---|
| Granted, alias resolves | `200` | the secret, at `$.secret` |
| No such alias for this app | `404` | it really is gone; what the operator does next is the `deletionPolicy`'s |
| Grant **revoked** | `404` on the by-alias route | the alias lives on the grant, so revoking it removes the name. **With the default policy the Secret stays where it is**, holding the last password it was given, and the `ExternalSecret` says it failed. If a revocation should also take the plaintext out of the cluster, set `deletionPolicy: Delete` (see below): a secret left sitting in a Kubernetes Secret after access is withdrawn is the worse outcome for most credentials |
| Credential never granted, addressed by id | `403` | a refusal, not a deletion |
| `PAM_REVEAL_DISABLED` is set | `403` | policy turned delivery off; same reasoning |
| Bad or missing application key | `401` | |

`TestESOStatusContract` pins all of these, and fails with an explicit message if
a refusal is ever turned into a 404.

## Which happens when a grant is revoked: choose it

Until PAMv2's Phase 24 this page said the operator removes the Secret when a
grant is revoked. It does so only when the `ExternalSecret` asks for it. The
example keeps the operator's default, so that applying it never deletes
anything you did not ask to have deleted; to make a revocation remove the
Secret, add one line to [`externalsecret.yaml`](externalsecret.yaml):

```yaml
  target:
    name: app-db-credentials
    creationPolicy: Owner
    deletionPolicy: Delete   # a revoked grant (404) removes the Secret
```

Either way, rotate the credential in PAMv2 when you revoke a grant: whatever
held the Secret has seen the password.

## Verified on a real cluster

CI runs this directory against External Secrets Operator on a kind cluster on
every push (`.github/scripts/real-software/external-secrets.sh`, PAMv2's Phase
24): the operator installed from its own chart, the two manifests applied as
they are written, PAMv2 serving TLS from a CA the cluster is given. What it
checks, which is also what to check on your own cluster:

- [x] `kubectl get externalsecret app-db-credentials` reaches `SecretSynced`.
- [x] The created `Secret` holds the vaulted password under `password`.
- [x] PAMv2's audit trail shows `app.secret_retrieved` with
      `alias:"prod-db-password"`, as the application, and **never the secret
      itself**.
- [x] Rotate the credential in PAMv2; after `refreshInterval`, the Kubernetes
      Secret carries the new value.
- [x] **Turn on the reveal kill switch** (`PAM_REVEAL_DISABLED`) with the grant
      intact. The `ExternalSecret` goes to `SecretSyncedError` and the
      Kubernetes Secret **still exists** with its last value. If it
      disappeared, PAMv2 would have answered 404 where it must answer 403.
- [x] **Revoke the grant.** With the example as written the `ExternalSecret`
      fails and the Secret stays; with `deletionPolicy: Delete` the Secret is
      removed.

The first run found two things wrong with this directory, both fixed in it:
the application key's Secret needs the label
`external-secrets.io/type: webhook` (step 3 above; without it the store is
valid and nothing syncs), and the manifest held a placeholder Secret that an
apply wrote over the real key.

The operator version CI runs is the chart version in that script
(`ESO_CHART`). The webhook provider is the operator's; a newer one may ask for
something else, and the run is how this page finds out.

## Status

Alpha, like the rest of PAMv2: not production-hardened and not audited by an
outside party. The contract with the operator is tested, and the round trip is
run on a real cluster in CI; your own cluster, network policy and operator
version are yours to check, with the list above.
