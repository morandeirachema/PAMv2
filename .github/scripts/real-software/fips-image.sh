#!/usr/bin/env bash
# The FIPS image (PAMv2's Phase 22): the same source built with the Go
# toolchain's FIPS 140-3 module and run in its enforcing mode. On one
# PostgreSQL database:
#
#   - the standard image writes it: a person, a target with a vaulted
#     password, a grant, an SSH key the person signs in with;
#   - the FIPS image says which build it is, starts on that database, signs
#     the person in, opens a session through the proxy with a real OpenSSH
#     client that the standard image's sealed password logs in to the target
#     (an ECDSA P-384 key; key exchange, cipher and MAC from the CNSA order),
#     and verifies the trail both images wrote;
#   - a database moves between the builds: back on the standard image,
#     everything still opens.
#
# Usage: fips-image.sh [STANDARD_IMAGE] [FIPS_IMAGE] (default pamv2:ci and
# pamv2:ci-fips). Needs the ssh client and ssh-keygen besides lib.sh's.
. "$(dirname "$0")/lib.sh"

STD_IMAGE=${1:-pamv2:ci}
FIPS_IMAGE=${2:-pamv2:ci-fips}
NET=$RUN_ID-net PG=$RUN_ID-pg SSHD=$RUN_ID-sshd SRV=$RUN_ID-server
API=http://127.0.0.1:18150 ADMIN_KEY=fips-admin-key-0123456789
DB='postgres://pam:pam@'$PG':5432/pam?sslmode=disable'
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"

server() { # IMAGE
	run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 -p 127.0.0.1:12252:2222 \
		-e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_DATABASE_URL="$DB" -e PAM_PROXY_PUBLICKEY_LOGIN=true "$1"
	wait_http "$API/healthz"
}
api() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}; }
session() { # prints what `id` printed on the target, through the proxy
	ssh -F /dev/null -p 12252 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes \
		-o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ConnectTimeout=15 -o LogLevel=ERROR \
		-o KexAlgorithms=ecdh-sha2-nistp384 -o Ciphers=aes256-ctr -o MACs=hmac-sha2-512-etm@openssh.com \
		-i "$WORK/p384" deploy@web-01@127.0.0.1 id 2>&1
}

say "the build each image says it is"
docker run --rm "$STD_IMAGE" -version | grep -q ' standard$' || fail "the standard image does not say standard"
docker run --rm "$FIPS_IMAGE" -version | grep -q 'fips140 v1.0.0 (enforced)' || fail "the FIPS image does not say fips140 v1.0.0 (enforced): $(docker run --rm "$FIPS_IMAGE" -version)"
pass "$(docker run --rm "$FIPS_IMAGE" -version)"

say "the standard image writes the database"
net "$NET"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
KEY=$(docker run --rm "$STD_IMAGE" -genkey)
server "$STD_IMAGE"
TID=$(api "$ADMIN_KEY" POST /api/targets "{\"name\":\"web-01\",\"host\":\"$SSHD\",\"port\":2222,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
api "$ADMIN_KEY" POST /api/credentials "{\"target_id\":$TID,\"username\":\"deploy\",\"secret_type\":\"password\",\"secret\":\"Target-Pa55-word\"}" | jq -e .id >/dev/null || fail "the credential"
ADA=$(api "$ADMIN_KEY" POST /api/users '{"username":"ada","role":"user"}' | jq -r .token)
api "$ADMIN_KEY" POST "/api/targets/$TID/grants" '{"subject_type":"user","subject":"ada"}' | jq -e .id >/dev/null || fail "ada's grant"
ssh-keygen -q -t ecdsa -b 384 -N '' -C ada-p384 -f "$WORK/p384"
api "$ADA" POST /api/me/ssh-keys "$(jq -n --arg p "$(cat "$WORK/p384.pub")" '{name:"p384", public_key:$p}')" | jq -e .fingerprint >/dev/null || fail "ada's key"
session | grep -q 'uid=1000(deploy)' || fail "a session on the standard image"
forget "$SRV"
pass "a person, a target with a vaulted password, a grant and a key; a session on the standard image"

say "the FIPS image takes the database over"
server "$FIPS_IMAGE"
logs_have "$SRV" 'fips140 v1.0.0 (enforced)' || fail "the FIPS image did not log its build"
[ "$(api "$ADA" GET /api/me | jq -r .name)" = ada ] || fail "ada does not sign in on the FIPS image"
pass "ada signs in"
session | grep -q 'uid=1000(deploy)' || fail "the FIPS image did not open a session with the password the standard image sealed: $(session)"
pass "a session through the proxy: the standard image's sealed password opens, P-384, AES-256-CTR, HMAC-SHA-512"
[ "$(api "$ADMIN_KEY" GET /api/audit/verify | jq -r .ok)" = true ] || fail "the trail does not verify on the FIPS image: $(api "$ADMIN_KEY" GET /api/audit/verify)"
pass "the trail both images wrote verifies"
forget "$SRV"

say "and back"
server "$STD_IMAGE"
session | grep -q 'uid=1000(deploy)' || fail "the standard image after the FIPS one"
[ "$(api "$ADMIN_KEY" GET /api/audit/verify | jq -r .ok)" = true ] || fail "the trail after the FIPS image"
pass "the standard image opens what the FIPS image left, and the trail verifies"

say "the FIPS image passes"
