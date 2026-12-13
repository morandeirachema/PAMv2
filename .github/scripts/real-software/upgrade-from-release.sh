#!/usr/bin/env bash
# The upgrade from v0.1.1, the release before one name per person (PAMv2's Phase 15, the run CI had missed:
# an audit once found a migration that stopped every existing deployment from
# starting). A populated release image with the agent broker on, upgraded to
# the image under test, on one PostgreSQL database:
#
#   - people in capitals (Alice with a second factor), two accounts and two
#     grants that differ only in capitals, an agent owned by Alice, a target
#     with a vaulted password and a grant for the agent;
#   - the upgrade refuses to start on the clash, -one-name lists it, -keep
#     resolves it, and the image under test starts with every migration;
#   - everyone signs in under the one spelling, the dropped account does not,
#     Alice's second factor still opens, and the agent still acts for its owner
#     through a rule written in capitals;
#   - one -rotate-kek moves both halves to a new KEK, and the second factor
#     still opens under it.
#
# Usage: upgrade-from-release.sh [NEW_IMAGE] (default pamv2:ci). OLD_IMAGE
# defaults to that release, ghcr.io/morandeirachema/pamv2:0.1.1.
. "$(dirname "$0")/lib.sh"

OLD_IMAGE=${OLD_IMAGE:-ghcr.io/morandeirachema/pamv2:0.1.1}
NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SSHD=$RUN_ID-sshd SRV=$RUN_ID-server
API=http://127.0.0.1:18090 MCP=http://127.0.0.1:18091/mcp
ADMIN_KEY=upgrade-admin-key-0123456789
DB='postgres://pam:pam@'$PG':5432/pam?sslmode=disable'
WORK=$(mktemp -d)
cat >"$WORK/policy.yaml" <<'EOF'
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: alice-deploys
    tool: ssh_exec
    agents: [deploy-bot]
    when:
      caller.on_behalf_of: Alice
      args.target: web-01
      args.command: id
    effect: allow
EOF
chmod 0644 "$WORK/policy.yaml"

server() { # IMAGE [extra docker args…]
	local image=$1
	shift
	local platform=()
	[ "$image" = "$OLD_IMAGE" ] && platform=(--platform linux/amd64) # the release is published for amd64
	run "$SRV" "${platform[@]}" --network "$NET" -p 127.0.0.1:18090:8080 -p 127.0.0.1:18091:8081 \
		-e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_DATABASE_URL="$DB" \
		-e PAM_POLICY_FILE=/etc/pamv2/policy.yaml -v "$WORK/policy.yaml:/etc/pamv2/policy.yaml:ro" "$@" "$image"
}
oneshot() { # ARGS… run the image under test once, in the server's environment
	docker run --rm --network "$NET" -e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_DATABASE_URL="$DB" \
		-e PAM_POLICY_FILE=/etc/pamv2/policy.yaml -v "$WORK/policy.yaml:/etc/pamv2/policy.yaml:ro" "$@"
}
api() { # KEY METHOD PATH [JSON]
	curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}
}

say "the release ($OLD_IMAGE), populated"
docker pull -q --platform linux/amd64 "$OLD_IMAGE" >/dev/null
net "$NET"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
KEY=$(docker run --rm "$NEW_IMAGE" -genkey)
server "$OLD_IMAGE"
wait_http "$API/healthz"
ALICE=$(api "$ADMIN_KEY" POST /api/users '{"username":"Alice","role":"admin"}' | jq -r .token)
BOB=$(api "$ADMIN_KEY" POST /api/users '{"username":"Bob","role":"user"}' | jq -r .token)
CAROL=$(api "$ADMIN_KEY" POST /api/users '{"username":"Carol","role":"approver"}' | jq -r .token)
[ -n "$ALICE" ] && [ "$ALICE" != null ] && [ "$BOB" != null ] && [ "$CAROL" != null ] || fail "people were not created"
SECRET=$(curl -s -X POST -H "X-API-Key: $ALICE" "$API/api/mfa/enroll" | jq -r .secret)
[ "$(api "$ALICE" POST /api/mfa/verify "{\"otp\":\"$(totp "$SECRET")\"}" | jq -r .confirmed)" = true ] || fail "Alice's second factor did not enrol"
TID=$(api "$ADMIN_KEY" POST /api/targets "{\"name\":\"web-01\",\"host\":\"$SSHD\",\"port\":2222,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
api "$ADMIN_KEY" POST /api/credentials "{\"target_id\":$TID,\"username\":\"deploy\",\"secret_type\":\"password\",\"secret\":\"Target-Pa55-word\"}" >/dev/null
for g in user:Alice user:Bob user:bob agent:deploy-bot; do
	api "$ADMIN_KEY" POST "/api/targets/$TID/grants" "{\"subject_type\":\"${g%%:*}\",\"subject\":\"${g##*:}\"}" | jq -e .id >/dev/null || fail "grant $g"
done
AGENT=$(api "$ALICE" POST /agents/api/agents '{"name":"deploy-bot","owner":"Alice","purpose":"upgrade check"}' | jq -r .key)
[ -n "$AGENT" ] && [ "$AGENT" != null ] || fail "the agent was not created"
[ "$(mcp_call "$MCP" "$AGENT" ssh_exec '{"target":"web-01","command":"id"}' | jq -r .result.structuredContent.status)" = executed ] ||
	fail "the agent could not act on the release"
# The second account, as an older deployment could hold it.
BOB2="pamt_$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
psql_in "$PG" pam "insert into users (username, role, token_hash) values ('bob', 'user', '$(sha256 "$BOB2")')" >/dev/null
pass "the release holds Alice (second factor), Bob, bob, Carol, a target, four grants and an agent that acts"
BEFORE=$(psql_in "$PG" pam "select count(*) from schema_migrations")
forget "$SRV"

say "the image under test refuses the clash"
server "$NEW_IMAGE"
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Running}}' "$SRV")" = false ] && break; sleep 1; done
logs_have "$SRV" 'one name per person (PAMv2 Phase 9).*users: Bob, bob' || fail "the start did not refuse Bob and bob"
forget "$SRV"
oneshot "$NEW_IMAGE" -one-name | grep -q '"Bob", "bob" → "bob"' || fail "-one-name did not list the clash"
oneshot "$NEW_IMAGE" -one-name -keep Bob | grep -q 'deleted 1 row(s) of users' || fail "-keep Bob did not resolve it"
pass "refused, listed and resolved"

say "the image under test starts on it"
server "$NEW_IMAGE"
wait_http "$API/healthz"
AFTER=$(psql_in "$PG" pam "select count(*) from schema_migrations")
[ "$AFTER" -gt "$BEFORE" ] || fail "no migration applied ($BEFORE, then $AFTER)"
[ "$(psql_in "$PG" pam "select string_agg(username, ',' order by id) from users")" = alice,bob,carol ] || fail "people are not in one spelling"
[ "$(psql_in "$PG" pam "select owner from broker.agent_keys")" = alice ] || fail "the agent's owner is not alice"
for p in "alice:$ALICE" "bob:$BOB" "carol:$CAROL"; do
	[ "$(api "${p#*:}" GET /api/me | jq -r .name)" = "${p%%:*}" ] || fail "${p%%:*} does not sign in under the one spelling"
done
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $BOB2" "$API/api/me")" = 401 ] || fail "the dropped account still signs in"
pass "$((AFTER - BEFORE)) migrations applied; alice, bob and carol sign in; the dropped account does not"
next_window
[ "$(api "$ALICE" POST /api/mfa/verify "{\"otp\":\"$(totp "$SECRET")\"}" | jq -r .confirmed)" = true ] || fail "Alice's second factor no longer opens"
pass "Alice's second factor, enrolled under capitals, opens"
R=$(mcp_call "$MCP" "$AGENT" ssh_exec '{"target":"web-01","command":"id"}')
[ "$(echo "$R" | jq -r .result.structuredContent.status)" = executed ] && [ "$(echo "$R" | jq -r .result.structuredContent.rule_id)" = alice-deploys ] ||
	fail "the agent does not act for its owner: $R"
pass "the agent acts for alice through a rule written as Alice"

say "one -rotate-kek moves both halves"
forget "$SRV"
NEW_KEY=$(docker run --rm "$NEW_IMAGE" -genkey)
OUT=$(oneshot -e PAM_NEW_MASTER_KEY="$NEW_KEY" "$NEW_IMAGE" -rotate-kek)
echo "$OUT" | grep -q "the agent broker's tokens" || fail "the rotation did not walk the agent broker: $OUT"
KEY=$NEW_KEY
server "$NEW_IMAGE"
wait_http "$API/healthz"
next_window
[ "$(api "$ALICE" POST /api/mfa/verify "{\"otp\":\"$(totp "$SECRET")\"}" | jq -r .confirmed)" = true ] || fail "the second factor does not open under the new KEK"
[ "$(psql_in "$PG" pam "select sealed_as from mfa_enrollments where username = 'alice'")" = "" ] || fail "the second factor was not sealed under the one name"
[ "$(mcp_call "$MCP" "$AGENT" ssh_exec '{"target":"web-01","command":"id"}' | jq -r .result.structuredContent.status)" = executed ] ||
	fail "the agent cannot act after the rotation"
pass "rotated: the second factor opens under the new KEK, sealed under the one name, and the agent acts"

say "the upgrade from $OLD_IMAGE to $NEW_IMAGE passes"
