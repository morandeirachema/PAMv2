#!/usr/bin/env bash
# The databases of before (PAMv2's Phase 15): a database the agent broker wrote
# alone, before Phase 3 (v0.1.0's pam-broker image), populated with a person,
# an agent, a target with a vaulted password, a grant and calls, then
#
#   A. made the one: pam-server -merge-people, -confirm, -rewrap (its keys are
#      v1: tokens), then pam-server with the agent broker on it;
#   B. moved beside a server's database by deploy/UPGRADING.md (Phase 7,
#      step 4): -merge-people unconfirmed, -carry-chain-key, the copy, the
#      merge and -rewrap in the server's environment, then pam-server.
#
# In both, the person signs in at both halves, the agent's call runs on the
# one inventory under a rule naming its owner in capitals, and the server's
# trail and the agent broker's chain from before the move both verify.
#
# Usage: databases-of-before.sh [NEW_IMAGE] (default pamv2:ci). OLD_BROKER
# defaults to ghcr.io/morandeirachema/pamv2-broker:0.1.0.
. "$(dirname "$0")/lib.sh"

OLD_BROKER=${OLD_BROKER:-ghcr.io/morandeirachema/pamv2-broker:0.1.0}
NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SSHD=$RUN_ID-sshd
WORK=$(mktemp -d)
cat >"$WORK/policy.yaml" <<'EOF'
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: dana-uptime
    tool: ssh_exec
    agents: [ops-bot]
    when:
      caller.on_behalf_of: Dana
      args.target: app-01
      args.command: uptime
    effect: allow
  - id: dana-uptime-as-stored
    tool: ssh_exec
    agents: [ops-bot]
    when:
      caller.on_behalf_of: dana
      args.target: app-01
      args.command: uptime
    effect: allow
EOF
chmod 0644 "$WORK/policy.yaml"
db() { echo "postgres://pam:pam@$PG:5432/$1?sslmode=disable"; }
env_args() { # KEY DATABASE
	echo -e "PAM_MASTER_KEY=$1\nPAM_API_KEY=before-admin-key-0123456789\nPAM_DATABASE_URL=$(db "$2")\nPAM_POLICY_FILE=/etc/pamv2/policy.yaml" >"$WORK/env-$2"
	echo "--env-file $WORK/env-$2 -v $WORK/policy.yaml:/etc/pamv2/policy.yaml:ro"
}
oneshot() { # KEY DATABASE ARGS…
	local key=$1 database=$2
	shift 2
	# shellcheck disable=SC2046
	docker run --rm --network "$NET" $(env_args "$key" "$database") "$@"
}

say "a database v0.1.0's pam-broker wrote ($OLD_BROKER)"
docker pull -q --platform linux/amd64 "$OLD_BROKER" >/dev/null
net "$NET"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
docker exec "$PG" createdb -U pam brk
BKEY=$(docker run --rm "$NEW_IMAGE" -genkey)
run "$RUN_ID-b010" --platform linux/amd64 --network "$NET" -p 127.0.0.1:18100:8080 -p 127.0.0.1:18101:8081 \
	-e PAM_MASTER_KEY="$BKEY" -e PAM_API_KEY=before-admin-key-0123456789 -e PAM_DATABASE_URL="$(db brk)" \
	-e PAM_MCP_ADDR=:8081 -e PAM_POLICY_FILE=/etc/pamvmcp/policy.yaml -v "$WORK/policy.yaml:/etc/pamvmcp/policy.yaml:ro" "$OLD_BROKER"
wait_http http://127.0.0.1:18100/healthz
B=http://127.0.0.1:18100
DANA=$(curl -s -H 'X-API-Key: before-admin-key-0123456789' -H 'Content-Type: application/json' -X POST $B/api/users -d '{"username":"Dana","role":"admin"}' | jq -r .token)
k() { curl -s -H "X-API-Key: $DANA" -H 'Content-Type: application/json' -X POST "$B$1" -d "$2"; }
AGENT=$(k /api/agents '{"name":"ops-bot","owner":"Dana","purpose":"phase 15"}' | jq -r .key)
TID=$(k /api/targets "{\"name\":\"app-01\",\"kind\":\"ssh\",\"host\":\"$SSHD\",\"port\":2222}" | jq -r .id)
k "/api/targets/$TID/credentials" '{"username":"deploy","kind":"password","secret":"Target-Pa55-word"}' | jq -e .id >/dev/null || fail "credential"
k "/api/targets/$TID/grants" '{"agent":"ops-bot"}' | jq -e .id >/dev/null || fail "grant"
[ "$(mcp_call http://127.0.0.1:18101/mcp "$AGENT" ssh_exec '{"target":"app-01","command":"uptime"}' | jq -r .result.structuredContent.status)" = executed ] ||
	fail "the agent could not act at v0.1.0"
forget "$RUN_ID-b010"
[ "$(psql_in "$PG" brk "select left(value, 3) from key_material where name = 'audit_hmac_key'")" = "v1:" ] || fail "v0.1.0 did not seal its chain key as v1:"
docker exec "$PG" psql -U pam -c 'create database brk_beside template brk' >/dev/null
pass "a person, an agent, a target, a grant and a call, in the default schema, keys as v1:"

check() { # LABEL KEY DATABASE: start pam-server and check it
	local label=$1 key=$2 database=$3 api=http://127.0.0.1:18110
	# shellcheck disable=SC2046
	run "$RUN_ID-$label" --network "$NET" -p 127.0.0.1:18110:8080 -p 127.0.0.1:18111:8081 $(env_args "$key" "$database") "$NEW_IMAGE"
	wait_http "$api/healthz"
	[ "$(curl -s -H "X-API-Key: $DANA" "$api/api/me" | jq -r .name)" = dana ] || fail "$label: dana does not sign in at the server"
	[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $DANA" "$api/agents/api/agents")" = 200 ] || fail "$label: dana does not sign in at /agents/"
	local r
	r=$(mcp_call http://127.0.0.1:18111/mcp "$AGENT" ssh_exec '{"target":"app-01","command":"uptime"}')
	[ "$(echo "$r" | jq -r .result.structuredContent.rule_id)" = dana-uptime ] || fail "$label: the agent's call: $r"
	[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $DANA" "$api/api/audit/verify")" = 200 ] || fail "$label: the server's trail does not verify"
	r=$(curl -s -w ' %{http_code}' -H "X-API-Key: $DANA" "$api/agents/api/audit/verify")
	[ "${r##* }" = 200 ] || fail "$label: the agent broker's chain does not verify: $r"
	pass "$label: dana signs in at both halves, the agent acts under a rule naming Dana, both trails verify (before: $(echo "${r% *}" | jq -c .before))"
	forget "$RUN_ID-$label"
}

say "A. the database becomes the one"
oneshot "$BKEY" brk "$NEW_IMAGE" >"$WORK/refused.log" 2>&1 && fail "pam-server started on the old tables"
grep -q 'pam-server -merge-people' "$WORK/refused.log" || fail "the refusal does not name -merge-people"
D=$(oneshot "$BKEY" brk "$NEW_IMAGE" -merge-people | grep -oE 'confirm [0-9a-f]+' | awk '{print $2}')
oneshot "$BKEY" brk "$NEW_IMAGE" -merge-people -confirm "$D" | grep -q '^Merged' || fail "the merge"
oneshot "$BKEY" brk "$NEW_IMAGE" >"$WORK/v1.log" 2>&1 && fail "pam-server started on v1: keys"
grep -q 'pam-server -rewrap' "$WORK/v1.log" || fail "the refusal of v1: keys does not name -rewrap: $(tail -1 "$WORK/v1.log")"
oneshot "$BKEY" brk "$NEW_IMAGE" -rewrap | grep -q '^converted: [1-9]' || fail "-rewrap converted nothing"
check one "$BKEY" brk

say "B. the database moves beside a server's (deploy/UPGRADING.md, Phase 7, step 4)"
docker exec "$PG" createdb -U pam srv
SKEY=$(docker run --rm "$NEW_IMAGE" -genkey)
# shellcheck disable=SC2046
run "$RUN_ID-srv" --network "$NET" -p 127.0.0.1:18120:8080 $(env_args "$SKEY" srv) -e PAM_POLICY_FILE= "$NEW_IMAGE"
wait_http http://127.0.0.1:18120/healthz
curl -s -H 'X-API-Key: before-admin-key-0123456789' -H 'Content-Type: application/json' -X POST http://127.0.0.1:18120/api/users -d '{"username":"frank","role":"admin"}' | jq -e .token >/dev/null || fail "the server's person"
forget "$RUN_ID-srv"
oneshot "$BKEY" brk_beside "$NEW_IMAGE" -merge-people | grep -q 'Digest' || fail "step 2: -merge-people"
oneshot "$BKEY" brk_beside "$NEW_IMAGE" -carry-chain-key | grep -q '^carried' || fail "step 2: -carry-chain-key"
docker exec "$PG" sh -c '
set -e
pg_dump -U pam --format=custom --no-owner --schema=broker --dbname=brk_beside | pg_restore -U pam --no-owner --dbname=srv
pg_dump -U pam --format=custom --no-owner --data-only --table=public.settings --dbname=brk_beside | pg_restore -U pam --no-owner --data-only --dbname=srv
psql -U pam -d brk_beside -c "\copy (SELECT version, applied_at FROM schema_migrations WHERE version LIKE '"'"'broker/%'"'"') TO STDOUT" | psql -U pam -d srv -c "\copy schema_migrations (version, applied_at) FROM STDIN" >/dev/null
psql -U pam -d brk_beside -c "\copy (SELECT name, value FROM key_material WHERE name = '"'"'audit_hmac_key_before'"'"') TO STDOUT" | psql -U pam -d srv -c "\copy key_material (name, value) FROM STDIN" >/dev/null
' || fail "step 3: the copy"
D=$(oneshot "$SKEY" srv "$NEW_IMAGE" -merge-people | grep -oE 'confirm [0-9a-f]+' | awk '{print $2}')
oneshot "$SKEY" srv "$NEW_IMAGE" -merge-people -confirm "$D" | grep -q '^Merged' || fail "step 4: the merge"
oneshot "$BKEY" srv -e PAM_NEW_MASTER_KEY="$SKEY" "$NEW_IMAGE" -rewrap | grep -q '^converted' || fail "step 5: -rewrap"
check beside "$SKEY" srv

say "the databases of before pass"
