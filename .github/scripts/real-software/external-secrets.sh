#!/usr/bin/env bash
# External Secrets Operator on a real cluster (PAMv2's Phase 24): a kind
# cluster with the operator installed from its own chart, and the manifests of
# deploy/k8s/eso applied as they are written, against a pam-server that serves
# TLS from a CA the cluster is given. The checklist of deploy/k8s/eso/README.md,
# run:
#
#   - the ExternalSecret reaches SecretSynced and the Secret holds the vaulted
#     password, each retrieval in the trail and the secret in none of them;
#   - a rotation on the target arrives in the Secret after the refresh interval;
#   - with the reveal switch on (403) the ExternalSecret fails and the Secret
#     keeps its value, and syncs again when the switch is off;
#   - revoking the grant (404) fails the ExternalSecret and leaves the Secret in
#     place, as the manifest is written; with deletionPolicy: Delete the same
#     revocation removes it.
#
# Needs kind, kubectl, helm and openssl besides lib.sh's; run from the
# repository's root.
#
# Usage: external-secrets.sh [NEW_IMAGE] (default pamv2:ci). ESO_CHART names the
# operator's chart version.
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
ESO_CHART=${ESO_CHART:-2.15.0}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server SSHD=$RUN_ID-sshd CLUSTER=$RUN_ID
API=https://127.0.0.1:18150 ADMIN_KEY=eso-admin-key-0123456789
ES=app-db-credentials NS=pamv2
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig

# why prints what the operator and the cluster say, then fails.
why() {
	echo "--- the ExternalSecret"
	kubectl -n "$NS" get externalsecret "$ES" -o yaml 2>&1 | sed -n '/^status:/,$p' || true
	echo "--- the operator's last lines"
	kubectl -n external-secrets logs deploy/external-secrets --tail=25 2>&1 || true
	echo "--- the trail's last rows"
	api "$API/api/audit?limit=12" | jq -r '.[]? | "\(.action) \(.detail)"' 2>/dev/null || true
	fail "$1"
}

say "a kind cluster with External Secrets Operator $ESO_CHART"
cat >"$WORK/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  apiServerAddress: 127.0.0.1
EOF
on_exit kind delete cluster --name "$CLUSTER"
kind create cluster --name "$CLUSTER" --config "$WORK/kind.yaml" --wait 180s >/dev/null 2>&1 || fail "the cluster did not start"
helm repo add external-secrets https://charts.external-secrets.io >/dev/null 2>&1 || fail "the operator's chart repository did not answer"
helm install external-secrets external-secrets/external-secrets -n external-secrets --create-namespace \
	--version "$ESO_CHART" --wait --timeout 6m >"$WORK/helm.log" 2>&1 || {
	tail -20 "$WORK/helm.log"
	kubectl -n external-secrets get pods 2>&1 || true
	fail "the operator did not install"
}
pass "the operator runs: $(kubectl -n external-secrets get deploy external-secrets -o jsonpath='{.spec.template.spec.containers[0].image}')"

say "pam-server over TLS from a CA of its own, a target whose password it can rotate"
mkdir "$WORK/tls"
(
	cd "$WORK/tls"
	openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=pamv2 real-software CA" >/dev/null 2>&1
	openssl req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr -subj "/CN=pamv2.pamv2.svc" >/dev/null 2>&1
	printf 'subjectAltName=DNS:pamv2.pamv2.svc,IP:127.0.0.1\n' >san.ext
	openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tls.crt -days 2 -extfile san.ext >/dev/null 2>&1
	chmod 0644 tls.key tls.crt ca.crt
)
net "$NET"
postgres "$NET" "$PG"
# An OpenSSH server whose root signs in with a password and may change it:
# what a rotation needs of a target.
pull alpine:3.22
docker build -q -t "$RUN_ID-rootsshd" - >/dev/null <<'EOF' || fail "the target's image did not build"
FROM alpine:3.22
RUN apk add --no-cache openssh && ssh-keygen -A && echo 'root:Root-Pa55-word-1' | chpasswd \
 && printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' >>/etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
EOF
on_exit docker rmi -f "$RUN_ID-rootsshd"
run "$SSHD" --network "$NET" "$RUN_ID-rootsshd"
run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" \
	-e PAM_APP_SECRETS_ENABLED=true \
	-e PAM_TLS_CERT=/tls/tls.crt -e PAM_TLS_KEY=/tls/tls.key -v "$WORK/tls:/tls:ro" "$NEW_IMAGE"
docker network connect kind "$SRV"
on_exit docker network disconnect -f kind "$SRV"
on_exit docker network rm kind
api() { curl -s --cacert "$WORK/tls/ca.crt" -H "X-API-Key: $ADMIN_KEY" -H 'Content-Type: application/json' "$@"; }
for _ in $(seq 1 120); do
	curl -fs --cacert "$WORK/tls/ca.crt" "$API/healthz" >/dev/null 2>&1 && break
	sleep 1
done
curl -fs --cacert "$WORK/tls/ca.crt" "$API/healthz" >/dev/null || fail "pam-server did not answer over TLS"

TID=$(api -X POST "$API/api/targets" -d "$(jq -n --arg h "$SSHD" '{name:"app-db-host", host:$h, port:22, os_type:"linux", protocol:"ssh"}')" | jq -r .id)
CID=$(api -X POST "$API/api/credentials" -d "$(jq -n --argjson t "$TID" '{target_id:$t, username:"root", secret:"Root-Pa55-word-1"}')" | jq -r .id)
APP=$(api -X POST "$API/v1/apps" -d '{"name":"cluster-eso","owner":"platform-team"}')
APP_ID=$(jq -r .id <<<"$APP") APP_TOKEN=$(jq -r .token <<<"$APP")
[ -n "$APP_TOKEN" ] && [ "$APP_TOKEN" != null ] || fail "no application key: $APP"
# grant names the credential to the application under the alias the manifest
# asks for, and prints the grant's id.
grant() {
	local gid
	gid=$(api -X POST "$API/v1/apps/$APP_ID/grants" -d "{\"credential_id\":$CID}" | jq -r .id)
	[ "$gid" != null ] && [ -n "$gid" ] || fail "the grant was not made"
	api -X POST "$API/v1/apps/$APP_ID/grants/$gid/alias" -d '{"alias":"prod-db-password"}' >/dev/null
	echo "$gid"
}
GID=$(grant)
[ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/tls/ca.crt" -H "Authorization: Bearer $APP_TOKEN" "$API/v1/app-secrets/by-alias/prod-db-password")" = 200 ] ||
	fail "the application key does not retrieve its alias"
pass "an application, its grant and the alias prod-db-password"

say "the manifests of deploy/k8s/eso, as written"
SRV_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$SRV")
kubectl create namespace "$NS" >/dev/null
# pamv2.pamv2.svc:8080, the address the SecretStore is written for, is this
# server: a Service with no selector and the one endpoint it stands for.
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata:
  name: pamv2
  namespace: $NS
spec:
  ports:
    - name: https
      port: 8080
      targetPort: 8080
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: pamv2-1
  namespace: $NS
  labels:
    kubernetes.io/service-name: pamv2
addressType: IPv4
ports:
  - name: https
    port: 8080
    protocol: TCP
endpoints:
  - addresses: ["$SRV_IP"]
EOF
# The three commands of deploy/k8s/eso/README.md, step 3, as it gives them.
kubectl -n "$NS" create secret generic pamv2-app-key --from-literal=token="$APP_TOKEN" >/dev/null
kubectl -n "$NS" label secret pamv2-app-key external-secrets.io/type=webhook >/dev/null
kubectl -n "$NS" create secret generic pamv2-ca --from-file=ca.crt="$WORK/tls/ca.crt" >/dev/null
kubectl -n "$NS" apply -f deploy/k8s/eso/secretstore.yaml -f deploy/k8s/eso/externalsecret.yaml >/dev/null || fail "the manifests did not apply"

# ready prints the ExternalSecret's Ready condition as STATUS/REASON.
ready() {
	kubectl -n "$NS" get externalsecret "$ES" \
		-o jsonpath='{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}' 2>/dev/null || true
}
# resync asks the operator to look again now.
resync() { kubectl -n "$NS" annotate externalsecret "$ES" force-sync="$(date +%s%N)" --overwrite >/dev/null; }
# wait_ready STATUS waits for the Ready condition to be True or False.
wait_ready() {
	for _ in $(seq 1 90); do
		case "$(ready)" in "$1"/*) return 0 ;; esac
		sleep 2
	done
	why "the ExternalSecret did not become Ready=$1 (it is $(ready))"
}
# in_secret prints the password the Kubernetes Secret holds, or nothing.
in_secret() {
	kubectl -n "$NS" get secret "$ES" -o jsonpath='{.data.password}' 2>/dev/null | base64 --decode 2>/dev/null || true
}
# vaulted prints the credential's secret as the vault holds it now.
vaulted() { api -X POST "$API/api/credentials/$CID/reveal" | jq -r .secret; }

resync
wait_ready True
[ "$(ready)" = True/SecretSynced ] || why "synced, but the reason is $(ready)"
[ "$(in_secret)" = 'Root-Pa55-word-1' ] || why "the Secret does not hold the vaulted password"
pass "the ExternalSecret is SecretSynced and the Secret holds the vaulted password"
TRAIL=$(api "$API/api/audit?limit=200")
jq -e '[.[] | select(.action == "app.secret_retrieved" and .actor == "app:cluster-eso" and (.detail | contains("alias:\"prod-db-password\"")))] | length > 0' <<<"$TRAIL" >/dev/null ||
	why "the retrieval is not in the trail under the application's name and its alias"
grep -q 'Root-Pa55-word-1' <<<"$TRAIL" && fail "the secret is in the trail"
pass "each retrieval is in the trail as the application's, with its alias and without the secret"

say "a rotation arrives after the refresh interval"
kubectl -n "$NS" patch externalsecret "$ES" --type merge -p '{"spec":{"refreshInterval":"10s"}}' >/dev/null
CODE=$(api -o "$WORK/rotate.json" -w '%{http_code}' -X POST "$API/api/credentials/$CID/rotate")
[ "$CODE" = 200 ] || fail "the rotation answered $CODE: $(cat "$WORK/rotate.json")"
ROTATED=$(vaulted)
[ -n "$ROTATED" ] && [ "$ROTATED" != null ] && [ "$ROTATED" != 'Root-Pa55-word-1' ] || fail "the rotation left the vaulted password as it was"
for _ in $(seq 1 45); do
	[ "$(in_secret)" = "$ROTATED" ] && break
	sleep 2
done
[ "$(in_secret)" = "$ROTATED" ] || why "the Secret did not take the rotated password within 90 s of a 10 s interval"
pass "the target's password was rotated, and the Secret took the new one by itself"

say "the reveal switch: refused, and the Secret keeps its value"
[ "$(api -o /dev/null -w '%{http_code}' -X PUT "$API/api/config" -d '{"key":"PAM_REVEAL_DISABLED","value":"true"}')" = 200 ] || fail "the switch was not set"
[ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/tls/ca.crt" -H "Authorization: Bearer $APP_TOKEN" "$API/v1/app-secrets/by-alias/prod-db-password")" = 403 ] ||
	fail "with the reveal switch on the route does not answer 403"
resync
wait_ready False
sleep 12 # one more interval: a deletion would have happened by now
[ "$(in_secret)" = "$ROTATED" ] || why "a refusal (403) removed or changed the Secret"
pass "with reveal off the ExternalSecret is $(ready) and the Secret is untouched"
[ "$(api -o /dev/null -w '%{http_code}' -X PUT "$API/api/config" -d '{"key":"PAM_REVEAL_DISABLED","value":"false"}')" = 200 ] || fail "the switch was not cleared"
resync
wait_ready True
pass "with reveal on again it syncs"

say "revoking the grant, as the manifest is written (deletionPolicy: Retain, the operator's default)"
[ "$(api -o /dev/null -w '%{http_code}' -X DELETE "$API/v1/apps/$APP_ID/grants/$GID")" = 204 ] || fail "the grant was not revoked"
[ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/tls/ca.crt" -H "Authorization: Bearer $APP_TOKEN" "$API/v1/app-secrets/by-alias/prod-db-password")" = 404 ] ||
	fail "a revoked grant's alias does not answer 404"
resync
wait_ready False
sleep 12
[ "$(in_secret)" = "$ROTATED" ] || why "with the default deletion policy, revoking the grant removed or changed the Secret"
pass "the ExternalSecret is $(ready), and the Secret stays with its last value"

say "revoking the grant with deletionPolicy: Delete"
GID=$(grant)
resync
wait_ready True
kubectl -n "$NS" patch externalsecret "$ES" --type merge -p '{"spec":{"target":{"deletionPolicy":"Delete"}}}' >/dev/null || fail "the deletion policy was not set"
[ "$(api -o /dev/null -w '%{http_code}' -X DELETE "$API/v1/apps/$APP_ID/grants/$GID")" = 204 ] || fail "the grant was not revoked"
resync
for _ in $(seq 1 45); do
	kubectl -n "$NS" get secret "$ES" >/dev/null 2>&1 || break
	sleep 2
done
kubectl -n "$NS" get secret "$ES" >/dev/null 2>&1 && why "with deletionPolicy: Delete, revoking the grant left the Secret"
pass "the Secret is removed, and the ExternalSecret is $(ready)"

say "External Secrets Operator on a real cluster: every check passed"
