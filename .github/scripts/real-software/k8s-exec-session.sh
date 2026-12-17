#!/usr/bin/env bash
# A person's shell in a pod on a real cluster (PAMv2's Phase 31): a kind
# cluster with the API server's audit log on and
# deploy/k8s/k8s-exec-session-rbac.example.yaml applied as it is written, and
# pam-server with PAM_K8S_EXEC_SESSIONS holding only the minter's token as a
# k8s_token_request credential. A real OpenSSH client, signed in with bob's
# registered key, runs a command in a busybox pod and then a shell with a
# terminal; nobody holds a standing token of the account the sessions run as.
# The trail records each session's token (k8s.token_issued, its jti) before it
# is used and its end (k8s.token_ended); the cluster's own audit log shows the
# exec as that account with that jti, the TokenRequest bound to the session's
# Secret, the Secret deleted after the session, and the minter reaching
# nothing else; and the cluster itself refuses a token bound the same way once
# its Secret is gone. A pod in a namespace bob's grant does not name is
# refused before the cluster hears of it, and a pam-server started without
# PAM_K8S_EXEC_SESSIONS opens no pods/exec. Needs kind, kubectl, ssh and
# ssh-keygen besides lib.sh's; run from the repository's root.
#
# Usage: k8s-exec-session.sh [NEW_IMAGE] (default pamv2:ci).
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server CLUSTER=$RUN_ID
API=http://127.0.0.1:18150 SSH_PORT=12250 ADMIN_KEY=k8s-exec-admin-key-0123456789
EXEC_SA=system:serviceaccount:pamv2-exec:pamv2-exec MINTER=system:serviceaccount:pamv2-exec:pamv2-exec-minter
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig

say "a kind cluster with the API server's audit log"
# The TokenRequest is logged with its request (its spec names the bound
# object; the token is in the response, which is not logged); the rest at
# Metadata, which carries each request's user and its token's jti.
cat >"$WORK/audit-policy.yaml" <<'EOF'
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Request
    resources:
      - group: ""
        resources: ["serviceaccounts/token"]
  - level: Metadata
EOF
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
kubectl create namespace ledger >/dev/null
kubectl -n payments run shell-1 --image=busybox:1.37 --restart=Never -- sleep 3600 >/dev/null
kubectl -n ledger run shell-2 --image=busybox:1.37 --restart=Never -- sleep 3600 >/dev/null
kubectl -n payments wait --for=condition=Ready pod/shell-1 --timeout=180s >/dev/null || fail "the pod did not start"
kubectl apply -f deploy/k8s/k8s-exec-session-rbac.example.yaml >/dev/null
can() { kubectl auth can-i "$@" 2>/dev/null || true; }
# A subresource is asked for as one: "pods/exec" would be a pod named exec.
for _ in $(seq 1 20); do [ "$(can create pods --subresource=exec --as=$EXEC_SA -n payments)" = yes ] && break; sleep 1; done
[ "$(can create pods --subresource=exec --as=$EXEC_SA -n payments)" = yes ] || fail "pamv2-exec cannot exec in payments"
[ "$(can create pods --subresource=exec --as=$EXEC_SA -n ledger)" = no ] || fail "pamv2-exec can exec in ledger"
[ "$(can create pods --subresource=exec --as=$MINTER -n payments)" = no ] || fail "the minter can exec"
[ "$(can get secrets --as=$MINTER -n pamv2-exec)" = no ] || fail "the minter can read secrets"
[ "$(can create serviceaccounts/pamv2-exec --subresource=token --as=$MINTER -n pamv2-exec)" = yes ] || fail "the minter cannot mint for pamv2-exec"
[ "$(can create serviceaccounts/default --subresource=token --as=$MINTER -n pamv2-exec)" = no ] || fail "the minter can mint for another account"
STANDING=$(kubectl get secrets -A -o json | jq '[.items[] | select(.type == "kubernetes.io/service-account-token" and .metadata.annotations["kubernetes.io/service-account.name"] == "pamv2-exec")] | length')
[ "$STANDING" = 0 ] || fail "a standing token of pamv2-exec exists"
# The admission policy: the minter makes only empty Opaque Secrets labelled
# for PAMv2 (it may take a moment to be enforced after it is applied).
refused=no
for _ in $(seq 1 30); do
	if ! kubectl -n pamv2-exec create secret generic probe --from-literal=k=v --as=$MINTER >/dev/null 2>&1; then
		refused=yes
		break
	fi
	kubectl -n pamv2-exec delete secret probe >/dev/null 2>&1 || true
	sleep 2
done
[ "$refused" = yes ] || fail "the minter made a Secret with data"
# And mints only tokens bound to a Secret, for ten minutes at most: an
# unbound token, or a bound one for two hours, is refused.
kubectl -n pamv2-exec create secret generic pamv2-bind-probe >/dev/null
PROBE_UID=$(kubectl -n pamv2-exec get secret pamv2-bind-probe -o jsonpath='{.metadata.uid}')
refused=no
for _ in $(seq 1 30); do
	UNBOUND=$(kubectl -n pamv2-exec create token pamv2-exec --duration=10m --as=$MINTER 2>&1 || true)
	LONG=$(kubectl -n pamv2-exec create token pamv2-exec --duration=2h --bound-object-kind=Secret --bound-object-name=pamv2-bind-probe \
		--bound-object-uid="$PROBE_UID" --as=$MINTER 2>&1 || true)
	if grep -q 'ten minutes at most' <<<"$UNBOUND" && grep -q 'ten minutes at most' <<<"$LONG"; then
		refused=yes
		break
	fi
	sleep 2
done
kubectl -n pamv2-exec delete secret pamv2-bind-probe >/dev/null
[ "$refused" = yes ] || fail "the minter minted an unbound or a long token: $UNBOUND / $LONG"
pass "pamv2-exec may exec in payments alone and has no standing token; the minter mints bound ten-minute tokens, binds and reads nothing"

say "pam-server with exec sessions on"
net "$NET"
postgres "$NET" "$PG"
CA_PEM=$WORK/k8s-ca.pem
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$CA_PEM"
chmod 0644 "$CA_PEM"
MASTER_KEY=$(docker run --rm "$NEW_IMAGE" -genkey)
start_server() { # extra env…
	run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 -p 127.0.0.1:$SSH_PORT:2222 \
		-e PAM_MASTER_KEY="$MASTER_KEY" -e PAM_API_KEY="$ADMIN_KEY" \
		-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" -e PAM_PROXY_PUBLICKEY_LOGIN=true \
		-e PAM_K8S_CA_FILE=/etc/pamv2/k8s-ca.pem -v "$CA_PEM:/etc/pamv2/k8s-ca.pem:ro" "$@" "$NEW_IMAGE"
	docker network connect kind "$SRV"
	wait_http "$API/healthz"
}
on_exit docker network disconnect -f kind "$SRV"
on_exit docker network rm kind
start_server -e PAM_K8S_EXEC_SESSIONS=true
api() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}; }
TID=$(api "$ADMIN_KEY" POST /api/targets "{\"name\":\"kind-cluster\",\"host\":\"$NODE\",\"port\":6443,\"os_type\":\"linux\",\"protocol\":\"kubernetes\"}" | jq -r .id)
[ -n "$TID" ] && [ "$TID" != null ] || fail "the cluster was not registered"
CRED=$(api "$ADMIN_KEY" POST /api/credentials "$(jq -n --argjson t "$TID" --arg s "$(kubectl -n pamv2-exec create token pamv2-exec-minter --duration=1h)" \
	'{target_id:$t, username:"pamv2-exec-minter", secret_type:"k8s_token_request", template:"pamv2-exec/pamv2-exec", secret:$s}')")
[ "$(echo "$CRED" | jq -r .secret_type)" = k8s_token_request ] || fail "the k8s_token_request credential was refused: $CRED"
BOB=$(api "$ADMIN_KEY" POST /api/users '{"username":"bob","role":"user"}' | jq -r .token)
api "$ADMIN_KEY" POST "/api/targets/$TID/grants" '{"subject_type":"user","subject":"bob","namespaces":["payments"]}' | jq -e .id >/dev/null || fail "bob's grant"
ssh-keygen -q -t ed25519 -N '' -C bob -f "$WORK/bob"
api "$BOB" POST /api/me/ssh-keys "$(jq -n --arg p "$(cat "$WORK/bob.pub")" '{name:"bob", public_key:$p}')" | jq -e .fingerprint >/dev/null || fail "bob's key"
pass "kind-cluster registered with the minter's token alone; bob granted it for payments, with a key"

pod_ssh() { # POD [ssh options…] -- [command]
	local pod=$1
	shift
	ssh -F /dev/null -p $SSH_PORT -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR -o BatchMode=yes \
		-o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ConnectTimeout=15 -i "$WORK/bob" -l "$pod@kind-cluster" "$@"
}

say "a command in a pod, then a shell with a terminal: $(ssh -V 2>&1)"
# shellcheck disable=SC2016 # expanded in the pod, not here
OUT=$(pod_ssh payments/shell-1 127.0.0.1 'cat /etc/hostname; echo uid=$(id -u)' 2>&1) || fail "the command failed: $OUT"
if ! grep -q '^shell-1' <<<"$OUT" || ! grep -q 'uid=' <<<"$OUT"; then fail "the command did not run in shell-1: $OUT"; fi
pass "ran in payments/shell-1: $(tr '\n' ' ' <<<"$OUT")"
set +e
# shellcheck disable=SC2016 # expanded in the pod, not here
OUT=$(printf 'echo pty-$((40+2))\nexit 3\n' | pod_ssh payments/shell-1 -tt 127.0.0.1 2>&1)
CODE=$?
set -e
grep -q 'pty-42' <<<"$OUT" || fail "the shell did not run what was typed: $OUT"
[ "$CODE" = 3 ] || fail "the shell's exit code came back as $CODE, not 3"
pass "a shell with a terminal ran what was typed and exited 3"

say "a pod outside bob's grant is refused before the cluster hears of it"
if OUT=$(pod_ssh ledger/shell-2 127.0.0.1 id 2>&1); then fail "ledger/shell-2 was opened: $OUT"; fi
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'session.denied' and detail like '%namespace:ledger reason:namespace-not-granted%'")" -ge 1 ] ||
	fail "the refusal is not on record"
pass "ledger/shell-2 refused: namespace-not-granted"

say "each session's token: on record, used once, ended with the session"
ROWS=$(psql_in "$PG" pam "select detail from audit_events where action = 'k8s.token_issued' order by id")
[ "$(grep -c . <<<"$ROWS")" = 2 ] || fail "want two k8s.token_issued rows, got: $ROWS"
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'k8s.token_ended' and detail like '%outcome:deleted%'")" = 2 ] ||
	fail "the tokens' ends are not on record"
sleep 3
LOG=$(docker exec "$NODE" cat /var/log/kubernetes/audit.log)
while read -r ROW; do
	JTI=$(sed -nE 's/.* jti:"([^"]+)".*/\1/p' <<<"$ROW")
	SECRET=$(sed -nE 's#.* bound:secret/pamv2-exec/([^ ]+).*#\1#p' <<<"$ROW")
	SID=$(sed -nE 's/.* session:([0-9a-f]+)$/\1/p' <<<"$ROW")
	EXP=$(sed -nE 's/.*expires_at:([^ ]+).*/\1/p' <<<"$ROW")
	[ -n "$JTI" ] && [ "$SECRET" = "pamv2-session-$SID" ] || fail "the row names no jti or no session's secret: $ROW"
	LEFT=$(python3 -I -c 'import datetime,sys; e=datetime.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")); print(int((e-datetime.datetime.now(datetime.timezone.utc)).total_seconds()))' "$EXP")
	[ "$LEFT" -le 600 ] || fail "the token lives $LEFT s, more than the ten minutes asked"
	grep "\"JTI=$JTI\"" <<<"$LOG" | jq -e "select(.objectRef.subresource == \"exec\" and .objectRef.namespace == \"payments\" and .objectRef.name == \"shell-1\" and .user.username == \"$EXEC_SA\")" >/dev/null ||
		fail "the cluster's audit log does not show the exec as pamv2-exec with JTI=$JTI"
	jq -e "select(.stage == \"ResponseComplete\" and .verb == \"create\" and .objectRef.subresource == \"token\" and .user.username == \"$MINTER\" and .requestObject.spec.boundObjectRef.kind == \"Secret\" and .requestObject.spec.boundObjectRef.name == \"$SECRET\" and .requestObject.spec.expirationSeconds == 600)" <<<"$LOG" >/dev/null ||
		fail "the cluster's audit log shows no TokenRequest bound to $SECRET"
	jq -e "select(.stage == \"ResponseComplete\" and .verb == \"delete\" and .objectRef.resource == \"secrets\" and .objectRef.name == \"$SECRET\" and .user.username == \"$MINTER\" and .responseStatus.code == 200)" <<<"$LOG" >/dev/null ||
		fail "the cluster's audit log does not show $SECRET deleted"
	pass "session $SID: the exec ran as pamv2-exec with JTI=$JTI, on a token bound to $SECRET, which was deleted"
done <<<"$ROWS"
LEFTOVER=$(kubectl -n pamv2-exec get secrets -l app.kubernetes.io/managed-by=pamv2 -o name)
[ -z "$LEFTOVER" ] || fail "a session's secret outlived it: $LEFTOVER"
OTHER=$(jq -r "select(.stage == \"ResponseComplete\" and .user.username == \"$MINTER\") | \"\(.verb) \(.objectRef.resource)/\(.objectRef.subresource // \"\")\"" <<<"$LOG" |
	grep -v -e '^create serviceaccounts/token$' -e '^create secrets/$' -e '^delete secrets/$' || true)
[ -z "$OTHER" ] || fail "the minting token reached something besides its tokens and secrets: $OTHER"
pass "no session's secret is left, and the minter reached nothing else"

say "the cluster refuses a token bound to a Secret once the Secret is gone"
# The tokens PAMv2 made are never shown, so the cluster's rule is shown on a
# token made the same way: pamv2-exec's, bound to a Secret, then the Secret
# deleted, as a session's end deletes its own.
SERVER=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.server}')
kubectl -n pamv2-exec create secret generic pamv2-probe >/dev/null
UID_=$(kubectl -n pamv2-exec get secret pamv2-probe -o jsonpath='{.metadata.uid}')
T=$(kubectl -n pamv2-exec create token pamv2-exec --duration=10m --bound-object-kind=Secret --bound-object-name=pamv2-probe --bound-object-uid="$UID_")
review() { curl -s -o /dev/null -w '%{http_code}' --cacert "$CA_PEM" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
	-X POST "$SERVER/apis/authentication.k8s.io/v1/selfsubjectreviews" -d '{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}'; }
[ "$(review)" = 201 ] || fail "the bound token was refused while its Secret was there"
kubectl -n pamv2-exec delete secret pamv2-probe >/dev/null
dead=no
for _ in $(seq 1 30); do
	if [ "$(review)" = 401 ]; then
		dead=yes
		break
	fi
	sleep 1
done
[ "$dead" = yes ] || fail "the cluster still accepts a token whose Secret is gone"
pass "a token bound to a Secret is refused (401) once the Secret is deleted"

say "a pam-server without PAM_K8S_EXEC_SESSIONS opens no pods/exec"
EXECS=$(jq -r 'select(.objectRef.subresource == "exec")' <<<"$LOG" | jq -s length)
docker network disconnect -f kind "$SRV" >/dev/null 2>&1 || true
forget "$SRV"
start_server
if OUT=$(pod_ssh payments/shell-1 127.0.0.1 id 2>&1); then fail "the pod was opened with exec sessions off: $OUT"; fi
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'session.denied' and detail like '%why:k8s-exec-off%'")" -ge 1 ] ||
	fail "the refusal is not on record"
sleep 3
AFTER=$(docker exec "$NODE" cat /var/log/kubernetes/audit.log | jq -r 'select(.objectRef.subresource == "exec")' | jq -s length)
[ "$AFTER" = "$EXECS" ] || fail "the cluster saw a pods/exec from a server with exec sessions off"
pass "refused (k8s-exec-off); the cluster saw no new pods/exec"

say "exec sessions on a real cluster pass"
