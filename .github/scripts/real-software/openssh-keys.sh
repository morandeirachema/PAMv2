#!/usr/bin/env bash
# A real OpenSSH client at the proxy (PAMv2's Phase 15): with
# PAM_PROXY_PUBLICKEY_LOGIN, an ed25519 key and an RSA key of 3072 bits a person
# registered sign in and run a command on the target; -o
# PubkeyAcceptedAlgorithms=ssh-rsa (RSA over SHA-1) is refused, and so is a
# key nobody registered. Needs the ssh client and ssh-keygen besides lib.sh's.
#
# Usage: openssh-keys.sh [NEW_IMAGE] (default pamv2:ci).
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SSHD=$RUN_ID-sshd SRV=$RUN_ID-server
API=http://127.0.0.1:18130 ADMIN_KEY=openssh-admin-key-0123456789
WORK=$(mktemp -d)

say "pam-server with key sign-in at the proxy"
net "$NET"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
run "$SRV" --network "$NET" -p 127.0.0.1:18130:8080 -p 127.0.0.1:12232:2222 \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" -e PAM_PROXY_PUBLICKEY_LOGIN=true "$NEW_IMAGE"
wait_http "$API/healthz"
api() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}; }
TID=$(api "$ADMIN_KEY" POST /api/targets "{\"name\":\"web-01\",\"host\":\"$SSHD\",\"port\":2222,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
api "$ADMIN_KEY" POST /api/credentials "{\"target_id\":$TID,\"username\":\"deploy\",\"secret_type\":\"password\",\"secret\":\"Target-Pa55-word\"}" >/dev/null
BOB=$(api "$ADMIN_KEY" POST /api/users '{"username":"bob","role":"user"}' | jq -r .token)
api "$ADMIN_KEY" POST "/api/targets/$TID/grants" '{"subject_type":"user","subject":"bob"}' | jq -e .id >/dev/null || fail "bob's grant"
ssh-keygen -q -t ed25519 -N '' -C bob-ed25519 -f "$WORK/ed25519"
ssh-keygen -q -t rsa -b 3072 -N '' -C bob-rsa -f "$WORK/rsa3072"
ssh-keygen -q -t ecdsa -b 256 -N '' -C nobody -f "$WORK/other"
for k in ed25519 rsa3072; do
	api "$BOB" POST /api/me/ssh-keys "$(jq -n --arg n "$k" --arg p "$(cat "$WORK/$k.pub")" '{name:$n, public_key:$p}')" | jq -e .fingerprint >/dev/null || fail "registering $k"
done
pass "bob holds a grant on web-01 and two registered keys"

dial() { # KEYFILE [ssh options…]; prints the command's output
	local key=$1
	shift
	ssh -F /dev/null -p 12232 -o UserKnownHostsFile="$WORK/known_hosts" -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
		-o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ConnectTimeout=15 -i "$key" "$@" deploy@web-01@127.0.0.1 id 2>&1
}
say "a real OpenSSH client: $(ssh -V 2>&1)"
for k in ed25519 rsa3072; do
	dial "$WORK/$k" | grep -q 'uid=1000(deploy)' || fail "the $k key did not sign in"
	pass "the $k key signs in and runs id on the target"
done
dial "$WORK/rsa3072" -o PubkeyAcceptedAlgorithms=rsa-sha2-512 | grep -q 'uid=1000(deploy)' || fail "rsa-sha2-512"
pass "an RSA key signs with rsa-sha2-512"
refused() { # LABEL KEYFILE [ssh options…]: the key must not sign in
	local label=$1 out
	shift
	out=$(dial "$@" || true)
	if echo "$out" | grep -q 'uid=1000(deploy)'; then fail "$label signed in"; fi
	pass "$label is refused ($(echo "$out" | tail -1))"
}
refused "-o PubkeyAcceptedAlgorithms=ssh-rsa (RSA over SHA-1)" "$WORK/rsa3072" -o PubkeyAcceptedAlgorithms=ssh-rsa
refused "a key nobody registered" "$WORK/other"
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'session.start' and actor = 'bob'")" -ge 3 ] || fail "the sessions are not on record"
pass "every session is on record"

say "OpenSSH at the proxy passes"
