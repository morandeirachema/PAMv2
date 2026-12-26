#!/usr/bin/env bash
# A deleted credential that comes back, on a real OpenSSH host (PAMv2's Phase
# 37): the image under test rotates root's password, which nobody but PAMv2
# then knows. The credential is deleted, and a real ssh client is refused at
# the gateway. The key-encryption key is rotated with the server stopped. The
# credential is restored: the person who had a grant on it still does not get
# in, is granted again, and opens a session with the password PAMv2 had set.
# The same for the whole target. A second credential, deleted too, passes its
# date and leaves no envelope in the database.
#
# Usage: deleted-credential.sh [NEW_IMAGE] (default pamv2:ci). Needs the ssh
# client and ssh-keygen besides lib.sh's.
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server HOST=$RUN_ID-db01
API=http://127.0.0.1:18150 ADMIN_KEY=deleted-credential-admin-0123456789
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"

say "an OpenSSH host, and pam-server keeping what is deleted for 30 days"
pull alpine:3.22
docker build -q -t "$RUN_ID-rootsshd" - >/dev/null <<'DOCKERFILE' || fail "the target's image did not build"
FROM alpine:3.22
RUN apk add --no-cache openssh && ssh-keygen -A && echo 'root:Root-Pa55-word-1' | chpasswd \
 && printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' >>/etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE
on_exit docker rmi -f "$RUN_ID-rootsshd"
net "$NET"
postgres "$NET" "$PG"
run "$HOST" --network "$NET" "$RUN_ID-rootsshd"
KEY=$(docker run --rm "$NEW_IMAGE" -genkey)
DB="postgres://pam:pam@$PG:5432/pam?sslmode=disable"
server() {
	run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 -p 127.0.0.1:12250:2222 \
		-e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_API_KEY_MODE=always -e PAM_DATABASE_URL="$DB" \
		-e PAM_PROXY_PUBLICKEY_LOGIN=true -e PAM_DELETED_KEEP_DAYS=30 "$NEW_IMAGE"
	wait_http "$API/healthz"
}
server
api() { curl -s -H "X-API-Key: $ADMIN_KEY" -H 'Content-Type: application/json' -X "$1" "$API$2" ${3:+-d "$3"}; }
for _ in $(seq 1 60); do logs_have "$HOST" 'Server listening' && break; sleep 1; done

TID=$(api POST /api/targets "{\"name\":\"db-01\",\"host\":\"$HOST\",\"port\":22,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
credential() { api POST /api/credentials "{\"target_id\":$TID,\"username\":\"$1\",\"secret_type\":\"password\",\"secret\":\"$2\"}" | jq -r .id; }
CID=$(credential root Root-Pa55-word-1)
OLD=$(credential decommissioned an-account-that-is-gone)
[ "$CID" != null ] && [ "$OLD" != null ] || fail "the credentials"
BOB=$(api POST /api/users '{"username":"bob","role":"user"}' | jq -r .token)
ssh-keygen -q -t ed25519 -N '' -C bob -f "$WORK/bob"
curl -s -H "X-API-Key: $BOB" -H 'Content-Type: application/json' -X POST "$API/api/me/ssh-keys" \
	-d "$(jq -n --arg p "$(cat "$WORK/bob.pub")" '{name:"bob", public_key:$p}')" | jq -e .fingerprint >/dev/null || fail "bob's key"
grant() { api POST "/api/targets/$TID/grants" "{\"subject_type\":\"user\",\"subject\":\"bob\",\"credential_id\":$CID}" | jq -e .id >/dev/null || fail "bob's grant"; }
grant
dial() { # TARGET: a real ssh client as bob; prints what the host's id says
	ssh -F /dev/null -p 12250 -o UserKnownHostsFile="$WORK/known_hosts" -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
		-o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ConnectTimeout=15 -i "$WORK/bob" "root@$1@127.0.0.1" id 2>&1 || true
}
opens() { local out; out=$(dial "$1"); grep -q 'uid=0(root)' <<<"$out" || fail "$2: $out"; }
refused() { local out; out=$(dial "$1"); if grep -q 'uid=0(root)' <<<"$out"; then fail "$2"; fi; }

SHADOW=$(docker exec "$HOST" grep '^root:' /etc/shadow)
OUT=$(api POST "/api/credentials/$CID/rotate")
[ "$(docker exec "$HOST" grep '^root:' /etc/shadow)" != "$SHADOW" ] || fail "root's password did not change on the host: $OUT"
opens db-01 "a session with the rotated password"
pass "root's password is one only PAMv2 knows, and bob's grant opens a session with it"

say "deleted: out of reach"
for id in "$CID" "$OLD"; do
	[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $ADMIN_KEY" -X DELETE "$API/api/credentials/$id")" = 204 ] || fail "deleting credential $id"
done
refused db-01 "a deleted credential opened a session"
[ "$(psql_in "$PG" pam "select count(*) from credentials")" = 0 ] || fail "a deleted credential is still in its table"
[ "$(psql_in "$PG" pam "select count(*) from deleted_items d where d::text like '%v2:%'")" = 0 ] || fail "an envelope outside deleted_secrets"
item() { api GET /api/deleted | jq -r --arg k "$1" --argjson r "$2" '.deleted[] | select(.kind == $k and .ref_id == $r) | .id'; }
ITEM=$(item credential "$CID")
[ -n "$ITEM" ] || fail "the deleted credential is not listed"
pass "the gateway refuses it, and it is listed with its date"

say "the key-encryption key rotated, and a date that passes"
psql_in "$PG" pam "update deleted_items set keep_until = now() where ref_id = $OLD" >/dev/null
forget "$SRV"
NEW_KEY=$(docker run --rm "$NEW_IMAGE" -genkey)
docker run --rm --network "$NET" -e PAM_MASTER_KEY="$KEY" -e PAM_NEW_MASTER_KEY="$NEW_KEY" -e PAM_DATABASE_URL="$DB" \
	"$NEW_IMAGE" -rotate-kek >"$WORK/rotated" 2>&1 || fail "the rotation: $(cat "$WORK/rotated")"
KEY=$NEW_KEY
server
for _ in $(seq 1 90); do [ -z "$(item credential "$OLD")" ] && break; sleep 1; done
[ "$(psql_in "$PG" pam "select (select count(*) from deleted_items where ref_id = $OLD) + (select count(*) from deleted_secrets where credential_id = $OLD)")" = 0 ] ||
	fail "what passed its date is still in the database"
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'deleted.expired'")" = 1 ] || fail "its removal is not on record"
pass "what passed its date left no row and no envelope, on record"

say "restored: the secret comes back, the access does not"
OUT=$(api POST "/api/deleted/$ITEM/restore" '{}')
echo "$OUT" | jq -e '.credentials == 1 and (.item.lost | any(.kind == "grant" and .subject == "bob"))' >/dev/null || fail "the restore: $OUT"
refused db-01 "a grant came back with the credential"
pass "restored under a new key-encryption key, and bob, who had a grant, is refused"
OUT=$(api POST "/api/credentials/$CID/reconcile")
[ "$(echo "$OUT" | jq -r .status)" = in_sync ] || fail "the check of the restored credential: $OUT"
[ "$(psql_in "$PG" pam "select restored_at is null from credentials where id = $CID")" = t ] || fail "checked, and still shown as not checked"
grant
opens db-01 "a session with the restored credential"
pass "checked against the host, granted again, and a real ssh client signs in with it"

[ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $ADMIN_KEY" -X DELETE "$API/api/targets/$TID")" = 204 ] || fail "deleting the target"
refused db-01 "a deleted target opened a session"
api POST "/api/deleted/$(item target "$TID")/restore" '{"name":"db-01-again"}' | jq -e '.credentials == 1' >/dev/null || fail "restoring the target"
refused db-01-again "a restored target came back open"
grant
opens db-01-again "a session on the restored target"
[ "$(psql_in "$PG" pam "select (select count(*) from deleted_items) + (select count(*) from deleted_secrets)")" = 0 ] || fail "a restored item is still kept"
pass "the whole target too, under another name: closed until bob is granted again"

say "a deleted credential comes back passes"
