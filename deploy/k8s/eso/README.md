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
| **Revoking the grant** | Removes the Kubernetes `Secret`. That is intended; plan for it |
| **Verified** | The response contract, by tests against an in-process server. **Not** against a real cluster with the operator running |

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
            E->>K: delete the Secret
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
exists" — ESO deletes the Kubernetes Secret it manages.** PAMv2 therefore answers:

| Situation | Code | Why |
|---|---|---|
| Granted, alias resolves | `200` | the secret, at `$.secret` |
| No such alias for this app | `404` | it really is gone; letting ESO clean up is correct |
| Grant **revoked** | `404` on the by-alias route | the alias lives on the grant, so revoking it removes the name — **and ESO removes the Secret.** That is intended: revocation propagates, and a plaintext secret left sitting in a Kubernetes Secret after access is withdrawn is the worse outcome |
| Credential never granted, addressed by id | `403` | a refusal, not a deletion |
| `PAM_REVEAL_DISABLED` is set | `403` | policy turned delivery off; same reasoning |
| Bad or missing application key | `401` | |

`TestESOStatusContract` pins all of these, and fails with an explicit message if
a refusal is ever turned into a 404.

## Verifying against a real cluster

The contract above is covered by tests against an in-process server. **End-to-end
against a running ESO in a real cluster is not verified in CI** — it needs a
cluster, which this project does not have; it is catalogued in
[`docs/EXTERNAL-INFRA-GAPS.md`](../../../docs/EXTERNAL-INFRA-GAPS.md) with the
rest of the infra-bound items. When you do test it, this is what to check:

- [ ] `kubectl get externalsecret app-db-credentials` reaches `SecretSynced`.
- [ ] The created `Secret` holds the vaulted password under `password`.
- [ ] PAMv2's audit trail shows `app.secret_retrieved` with
      `alias:prod-db-password`, once per refresh — and **never the secret itself**.
- [ ] Rotate the credential in PAMv2; after `refreshInterval`, the Kubernetes
      Secret carries the new value.
- [ ] **Revoke the grant.** The Kubernetes Secret **is removed** — the alias goes
      with the grant, the route answers 404, and ESO cleans up. That is the
      intended behaviour: revocation propagates. Plan for it, because the workload
      loses the Secret rather than merely stopping refreshes.
- [ ] **Turn on the reveal kill switch** (`PAM_REVEAL_DISABLED=true`) with the
      grant intact. This is the case that must **not** delete anything: the
      `ExternalSecret` should go to `SecretSyncedError` and the Kubernetes Secret
      must **still exist** with its last value. If it disappears, PAMv2 answered
      404 where it must answer 403 — please report that.

## Status

Alpha, like the rest of PAMv2: not production-hardened and not audited by an
outside party. The contract with the operator is tested; the round trip in a
cluster is yours to run, with the list above.
