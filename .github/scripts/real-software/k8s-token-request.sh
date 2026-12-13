#!/usr/bin/env bash
# Per-call Kubernetes tokens on a real cluster (PAMv2's Phase 15): a kind
# cluster with the API server's audit log on, the target RBAC example applied,
# and pam-server holding a k8s_token_request credential. An agent's k8s_get
# runs on a token TokenRequest minted for the call (ten minutes), recorded as
# k8s.token_issued before it is used; the cluster's audit log shows the
# request as the service account the credential names, with the jti the trail
# recorded, and the minting token reaching nothing but the TokenRequest. Needs
# kind and kubectl besides lib.sh's; run from the repository's root.
#
# Usage: k8s-token-request.sh [NEW_IMAGE] (default pamv2:ci).
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server CLUSTER=$RUN_ID
API=http://127.0.0.1:18140 MCP=http://127.0.0.1:18141/mcp ADMIN_KEY=k8s-admin-key-0123456789
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig

say "a kind cluster with the API server's audit log"
printf 'apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: Metadata\n' >"$WORK/audit-policy.yaml"
cat >"$WORK/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  apiServerAddress: 127.0.0.1
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: $WORK/audit-policy.yaml
        containerPath: /etc/kubernetes/audit-policy.yaml
        readOnly: true
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            audit-policy-file: /etc/kubernetes/audit-policy.yaml
            audit-log-path: /var/log/kubernetes/audit.log
          extraVolumes:
            - name: audit-policy
              hostPath: /etc/kubernetes/audit-policy.yaml
              mountPath: /etc/kubernetes/audit-policy.yaml
              readOnly: true
              pathType: File
            - name: audit-logs
              hostPath: /var/log/kubernetes
              mountPath: /var/log/kubernetes
              readOnly: false
              pathType: DirectoryOrCreate
EOF
on_exit kind delete cluster --name "$CLUSTER"
kind create cluster --name "$CLUSTER" --config "$WORK/kind.yaml" --wait 180s >/dev/null 2>&1 || fail "the cluster did not start"
NODE=$CLUSTER-control-plane
kubectl create namespace payments >/dev/null
kubectl -n payments run worker-1 --image=registry.k8s.io/pause:3.10 --restart=Never >/dev/null
kubectl apply -f deploy/k8s/agent-broker-target-rbac.example.yaml >/dev/null
SA=system:serviceaccount:pamv2-agent-tools:pamv2-agent-minter
[ "$(kubectl auth can-i list pods --as=$SA -n payments)" = no ] || fail "the minter can list pods"
[ "$(kubectl auth can-i create serviceaccounts/pamv2-agent-tools --subresource=token --as=$SA -n pamv2-agent-tools)" = yes ] || fail "the minter cannot mint for pamv2-agent-tools"
[ "$(kubectl auth can-i create serviceaccounts/default --subresource=token --as=$SA -n pamv2-agent-tools || true)" = no ] || fail "the minter can mint for another account"
pass "the minter mints for pamv2-agent-tools alone and reads nothing"

say "pam-server with the cluster as a target"
net "$NET"
postgres "$NET" "$PG"
cat >"$WORK/policy.yaml" <<'EOF'
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: payments-reads
    tool: k8s_get
    agents: [ops-bot]
    when:
      args.namespace: payments
    effect: allow
EOF
chmod 0644 "$WORK/policy.yaml"
run "$SRV" --network "$NET" -p 127.0.0.1:18140:8080 -p 127.0.0.1:18141:8081 \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" \
	-e PAM_POLICY_FILE=/etc/pamv2/policy.yaml -v "$WORK/policy.yaml:/etc/pamv2/policy.yaml:ro" "$NEW_IMAGE"
docker network connect kind "$SRV"
on_exit docker network disconnect -f kind "$SRV"
on_exit docker network rm kind
wait_http "$API/healthz"
DANA=$(curl -s -H "X-API-Key: $ADMIN_KEY" -H 'Content-Type: application/json' -X POST "$API/api/users" -d '{"username":"dana","role":"admin"}' | jq -r .token)
k() { curl -s -H "X-API-Key: $DANA" -H 'Content-Type: application/json' -X POST "$API/agents$1" -d "$2"; }
AGENT=$(k /api/agents '{"name":"ops-bot","owner":"dana","purpose":"phase 15"}' | jq -r .key)
CA=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d)
TID=$(k /api/targets "$(jq -n --arg ca "$CA" --arg url "https://$NODE:6443" '{name:"kind-cluster", kind:"k8s", url:$url, ca:$ca}')" | jq -r .id)
[ -n "$TID" ] && [ "$TID" != null ] || fail "the cluster was not registered"
CRED=$(k "/api/targets/$TID/credentials" "$(jq -n --arg s "$(kubectl create token pamv2-agent-minter -n pamv2-agent-tools --duration=1h)" \
	'{kind:"k8s_token_request", username:"pamv2-agent-minter", template:"pamv2-agent-tools/pamv2-agent-tools", secret:$s}')")
[ "$(echo "$CRED" | jq -r .kind)" = k8s_token_request ] || fail "the k8s_token_request credential was refused: $CRED"
k "/api/targets/$TID/grants" '{"agent":"ops-bot","namespaces":["payments"]}' | jq -e .id >/dev/null || fail "the grant"
pass "registered, a k8s_token_request credential kept, ops-bot granted payments"

say "the agent's call, on a token minted for it"
R=$(mcp_call "$MCP" "$AGENT" k8s_get '{"target":"kind-cluster","namespace":"payments","kind":"pods"}')
[ "$(echo "$R" | jq -r .result.structuredContent.status)" = executed ] || fail "k8s_get: $R"
echo "$R" | jq -e '.result.structuredContent.result.items[] | select(.metadata.name == "worker-1")' >/dev/null || fail "worker-1 not listed: $R"
CALL=$(echo "$R" | jq -r .result.structuredContent.call_id)
ROW=$(psql_in "$PG" pam "select detail from audit_events where action = 'k8s.token_issued' and detail like '%call:$CALL%'")
JTI=$(echo "$ROW" | sed -nE 's/.*jti:"([^"]+)".*/\1/p')
[ -n "$JTI" ] || fail "no k8s.token_issued row names the call: $ROW"
EXP=$(echo "$ROW" | sed -nE 's/.*expires_at:([^ ]+).*/\1/p')
LEFT=$(python3 -I -c 'import datetime,sys; e=datetime.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")); print(int((e-datetime.datetime.now(datetime.timezone.utc)).total_seconds()))' "$EXP")
[ "$LEFT" -gt 480 ] && [ "$LEFT" -le 600 ] || fail "the token lives $LEFT s, not the ten minutes asked"
pass "executed; k8s.token_issued names the call, jti $JTI, ten minutes"
sleep 3
LOG=$(docker exec "$NODE" cat /var/log/kubernetes/audit.log)
grep "\"JTI=$JTI\"" <<<"$LOG" | jq -e 'select(.stage == "ResponseComplete" and .verb == "list" and .user.username == "system:serviceaccount:pamv2-agent-tools:pamv2-agent-tools" and .responseStatus.code == 200)' >/dev/null ||
	fail "the cluster's audit log does not show the call as pamv2-agent-tools with that jti"
OTHER=$(jq -r 'select(.stage == "ResponseComplete" and .user.username == "system:serviceaccount:pamv2-agent-tools:pamv2-agent-minter") | "\(.verb) \(.requestURI)"' <<<"$LOG" | grep -v ' /api/v1/namespaces/pamv2-agent-tools/serviceaccounts/pamv2-agent-tools/token$' || true)
[ -z "$OTHER" ] || fail "the minting token reached something besides the TokenRequest: $OTHER"
pass "the cluster's audit log: the list ran as pamv2-agent-tools with JTI=$JTI, the minter only minted"

say "per-call tokens on a real cluster pass"
