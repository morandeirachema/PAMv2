#!/usr/bin/env bash
# An agent's lineage, on real software (PAMv2's Phase 36): a kind cluster runs
# a pod labelled as an agent, the discovery (deploy/k8s's RBAC example, applied
# as written) registers its service account, and the agent signs in with a
# token that cluster issued. It calls ssh_exec on a real OpenSSH server twice,
# once as itself and once for a person whose own agent delegated to it, and is
# granted a second host it never touches. One request then answers all of it:
# the service account, the owner and who it was before, the person, the grant,
# the credential, the calls and their outcome, and the second grant as unused.
# No secret is in the answer, and the read is on the trail. Needs kind, kubectl
# and openssl besides lib.sh's; run from the repository's root.
#
# Usage: agent-lineage.sh [NEW_IMAGE] (default pamv2:ci).
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server SSHD=$RUN_ID-sshd CLUSTER=$RUN_ID
API=http://127.0.0.1:18170 MCP=http://127.0.0.1:18171/mcp ADMIN_KEY=lineage-admin-key-0123456789
IDP=https://login.example.test AUD=pamv2 ALICE_SUB=00u1alice
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# person_token KEY SUB: an RS256 access token of the people's issuer for SUB,
# issued to the client copilot-client.
person_token() {
	local now head body
	now=$(date +%s)
	head=$(printf '{"alg":"RS256","kid":"idp-1","typ":"JWT"}' | b64url)
	body=$(jq -cn --arg iss "$IDP" --arg aud "$AUD" --arg sub "$2" --argjson now "$now" \
		'{iss: $iss, aud: $aud, sub: $sub, client_id: "copilot-client", iat: $now, exp: ($now + 600)}' | tr -d '\n' | b64url)
	printf '%s.%s.%s' "$head" "$body" "$(printf '%s.%s' "$head" "$body" | openssl dgst -sha256 -sign "$1" -binary | b64url)"
}
# jwks KEY: the key's public half as a JWKS document.
jwks() {
	openssl rsa -in "$1" -noout -modulus | python3 -I -c '
import base64, json, sys
n = bytes.fromhex(sys.stdin.read().strip().split("=", 1)[1])
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
print(json.dumps({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "idp-1", "n": b(n), "e": "AQAB"}]}))'
}

say "a kind cluster with a workload labelled as an agent"
on_exit kind delete cluster --name "$CLUSTER"
kind create cluster --name "$CLUSTER" --wait 180s >/dev/null 2>&1 || fail "the cluster did not start"
kubectl create namespace agents >/dev/null
kubectl -n agents create serviceaccount deployer >/dev/null
kubectl -n agents apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: deployer
  labels: {pamvmcp.io/agent: deployer}
spec:
  serviceAccountName: deployer
  containers: [{name: main, image: "registry.k8s.io/pause:3.10"}]
EOF
kubectl apply -f deploy/k8s/namespace.yaml >/dev/null
kubectl apply -f deploy/k8s/agent-broker-discovery-rbac.example.yaml >/dev/null
CONF=$WORK/conf
mkdir "$CONF"
ISSUER=$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)
kubectl get --raw /openid/v1/jwks >"$CONF/cluster-jwks.json"
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CONF/cluster-ca.pem"
kubectl create token pam-server -n pamv2 --duration=1h >"$CONF/discovery-token"
pass "the cluster issues tokens as $ISSUER"

say "pam-server trusting the cluster and the people's issuer"
openssl genrsa -out "$WORK/idp.pem" 2048 2>/dev/null
jwks "$WORK/idp.pem" >"$CONF/idp-jwks.json"
cat >"$CONF/issuers.yaml" <<EOF
issuers:
  - issuer: $ISSUER
    jwks_file: /etc/pamv2/cluster-jwks.json
    audience: $AUD
    scopes: ignore
  - issuer: $IDP
    jwks_file: /etc/pamv2/idp-jwks.json
    audience: $AUD
    scopes: ignore
    delegation: user
EOF
cat >"$CONF/policy.yaml" <<'EOF'
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    agents: [copilot]
    effect: allow
  - id: uptime
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
EOF
# The image runs as a user of its own, which has to read what is mounted.
chmod 0755 "$CONF"
chmod 0644 "$CONF"/*
net "$NET"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
run "$SRV" --network "$NET" -p 127.0.0.1:18170:8080 -p 127.0.0.1:18171:8081 \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" \
	-e PAM_POLICY_FILE=/etc/pamv2/policy.yaml -e PAM_AGENT_ISSUERS_FILE=/etc/pamv2/issuers.yaml \
	-e PAM_K8S_DISCOVERY="https://$CLUSTER-control-plane:6443" -e PAM_K8S_ISSUER="$ISSUER" \
	-e PAM_K8S_CA_FILE=/etc/pamv2/cluster-ca.pem -e PAM_K8S_TOKEN_FILE=/etc/pamv2/discovery-token \
	-v "$CONF:/etc/pamv2:ro" "$NEW_IMAGE"
docker network connect kind "$SRV"
on_exit docker network disconnect -f kind "$SRV"
on_exit docker network rm kind
wait_http "$API/healthz"

person() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X POST "$API/api/users" -d "{\"username\":\"$2\",\"role\":\"$3\"}"; }
DANA=$(person "$ADMIN_KEY" dana admin | jq -r .token)
ALICE_ID=$(person "$DANA" alice user | jq -r .id)
ERIN=$(person "$DANA" erin auditor | jq -r .token)
k() { curl -s -H "X-API-Key: $DANA" -H 'Content-Type: application/json' -X POST "$API/agents$1" -d "$2"; }
# ok JSON FILTER WHAT fails, naming WHAT, unless the filter holds.
ok() { jq -e "$2" >/dev/null <<<"$1" || fail "$3: $1"; }

FOUND=$(curl -s -H "X-API-Key: $DANA" "$API/agents/api/discovery/k8s")
ok "$FOUND" '.items[] | select(.service_account == "deployer" and .class == "unregistered")' "the discovery does not see the workload"
R=$(k /api/discovery/k8s/register '{"namespace":"agents","service_account":"deployer","owner":"dana","purpose":"releases"}')
DEPLOYER=$(jq -r .agent.id <<<"$R")
[ -n "$DEPLOYER" ] && [ "$DEPLOYER" != null ] || fail "the workload was not registered: $R"
ok "$(k "/api/agents/$DEPLOYER/owner" '{"owner":"alice"}')" 'has("error") | not' "the owner did not change"
R=$(k /api/agents "$(jq -cn --arg i "$IDP" '{name: "copilot", owner: "dana", purpose: "assistant", identity: {issuer: $i, client: "copilot-client"}}')")
ok "$R" .agent.id "copilot was not registered"
ok "$(k "/api/users/$ALICE_ID/subjects" "$(jq -cn --arg i "$IDP" --arg s "$ALICE_SUB" '{issuer: $i, subject: $s}')")" 'has("error") | not' "alice's subject was not bound"
for t in web spare; do
	TID=$(k /api/targets "{\"name\":\"$t\",\"host\":\"$SSHD\",\"port\":2222}" | jq -r .id)
	ok "$(k "/api/targets/$TID/credentials" '{"username":"deploy","secret":"Target-Pa55-word"}')" .id "the credential on $t"
	ok "$(k "/api/targets/$TID/grants" '{"agent":"deployer"}')" .id "the grant on $t"
	[ "$t" = spare ] || ok "$(k "/api/targets/$TID/grants" '{"agent":"copilot"}')" .id "copilot's grant on $t"
done
pass "discovered, registered for dana, handed to alice, granted web and spare"

say "what the agent does: a call of its own, and one for alice"
WORKLOAD=$(kubectl create token deployer -n agents --audience "$AUD" --duration=10m)
UPTIME='{"target":"web","command":"uptime"}'
R=$(mcp_call "$MCP" "$WORKLOAD" ssh_exec "$UPTIME")
[ "$(jq -r .result.structuredContent.status <<<"$R")" = executed ] || fail "ssh_exec on the cluster's token: $R"
grep -q 'load average' <<<"$R" || fail "the host did not answer uptime: $R"
SESSION=$(person_token "$WORK/idp.pem" "$ALICE_SUB")
R=$(mcp_call "$MCP" "$SESSION" delegate '{"agent":"deployer","minutes":10,"tools":["ssh_exec"]}')
BEARER=$(jq -r .result.structuredContent.result.token <<<"$R")
[ -n "$BEARER" ] && [ "$BEARER" != null ] || fail "copilot did not delegate for alice: $R"
R=$(mcp_call "$MCP" "$BEARER" ssh_exec "$UPTIME")
[ "$(jq -r .result.structuredContent.status <<<"$R")" = executed ] || fail "ssh_exec on the delegation: $R"
pass "ssh_exec ran on the cluster's token, and again on alice's delegation"

say "its lineage, read by an auditor"
L=$(curl -s -H "X-API-Key: $ERIN" "$API/agents/api/agents/$DEPLOYER/lineage")
ok "$L" '.agent | .status == "active" and .sign_in == "token" and .service_account.namespace == "agents" and .service_account.name == "deployer" and .service_account.discovered == true' "who it is"
[ "$(jq -r .agent.issuer <<<"$L")" = "$ISSUER" ] || fail "the issuer is not the cluster: $L"
ok "$L" '.owner | .name == "alice" and .accountable and .created_by == "dana" and .first_owner == "dana" and (.changes | length == 1 and .[0].to == "alice" and .[0].by == "dana")' "who answers for it"
ok "$L" ".on_behalf_of.people | length == 1 and .[0].user == \"$ALICE_SUB\" and .[0].accounts == [\"alice\"] and .[0].calls == 1" "for whom it acted"
ok "$L" '.on_behalf_of.delegations | length == 1 and .[0].role == "received" and .[0].parent == "copilot" and .[0].status == "live"' "the delegation"
ok "$L" '.reach[] | select(.name == "web") | .via == "grant" and .calls == 2 and (.grants | length == 1) and (.credentials | length == 1 and .[0].account == "deploy" and .[0].use == "used")' "the target it used"
ok "$L" '.reach[] | select(.name == "spare") | .calls == 0 and .credentials[0].use == "unused"' "the target it did not use"
ok "$L" '[.activity.uses[] | select(.tool == "ssh_exec" and .target == "web" and .outcome == "executed" and .rule == "uptime") | .calls] | add == 2' "the calls and their outcome"
ok "$L" '[.unused[] | select(.what == "grant")] | length == 1 and .[0].target == "spare"' "the unused grant"
ok "$L" '.not_on_record // [] | length == 0' "a part is not on record"
pass "service account, owner, person, grant, credential, calls and outcome; the grant on spare is unused"

P=$(curl -s -H "X-API-Key: $ERIN" "$API/agents/api/users/$ALICE_ID/agents")
ok "$P" '(.answers_for | map(.name)) == ["deployer"] and (.delegated_to | map(.name)) == ["copilot", "deployer"]' "alice's agents"
for s in Target-Pa55-word "$WORKLOAD" "$SESSION" "$BEARER" "$DANA" "$ERIN" secret_enc token_hash; do
	if grep -qF -- "$s" <<<"$L$P"; then fail "a secret is in the answer"; fi
done
[ "$(psql_in "$PG" pam "select count(*) from audit_events where actor = 'erin' and action = 'agent.lineage_read'")" = 2 ] || fail "the two reads are not on the trail"
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $WORKLOAD" "$API/agents/api/agents/$DEPLOYER/lineage")" = 401 ] || fail "the agent read its own lineage"
pass "alice's side agrees, no secret is in either, both reads are on record, and the agent reads neither"

say "an agent's lineage on real software passes"
