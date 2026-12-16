#!/usr/bin/env bash
# Standing SSH keys, found, on real OpenSSH servers (PAMv2's Phase 28): two
# Alpine targets running sshd, whose accounts hold keys placed by hand. The
# image under test scans them through each target's vaulted root login and
# reports: a key it vaults is managed, a line trusting its own certificate
# authority is managed, a stranger's key on root is a high finding and, being
# on both targets, a second one, and a 1024-bit RSA key is weak. Nothing on the
# targets changes: every file is the same after the scans as before.
#
# Usage: ssh-key-discovery.sh [NEW_IMAGE] (default pamv2:ci). Needs
# ssh-keygen and jq besides lib.sh's.
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server T1=$RUN_ID-db01 T2=$RUN_ID-web01
API=http://127.0.0.1:18140 ADMIN_KEY=key-discovery-admin-0123456789
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"

say "two OpenSSH targets, and pam-server with an SSH certificate authority"
docker build -q -t "$RUN_ID-rootsshd" - >/dev/null <<'DOCKERFILE' || fail "the target's image did not build"
FROM alpine:3.22
RUN apk add --no-cache openssh && ssh-keygen -A && echo 'root:Root-Pa55-word-1' | chpasswd \
 && adduser -D -s /bin/sh deploy && echo 'deploy:*' | chpasswd -e \
 && adduser -D -s /bin/sh legacy && echo 'legacy:*' | chpasswd -e \
 && printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' >>/etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE
on_exit docker rmi -f "$RUN_ID-rootsshd"
net "$NET"
postgres "$NET" "$PG"
run "$T1" --network "$NET" "$RUN_ID-rootsshd"
run "$T2" --network "$NET" "$RUN_ID-rootsshd"
run "$SRV" --network "$NET" -p 127.0.0.1:18140:8080 \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" -e PAM_SSH_CA_KEY=/tmp/pam_ssh_ca "$NEW_IMAGE"
wait_http "$API/healthz"
api() { curl -s -H "X-API-Key: $ADMIN_KEY" -H 'Content-Type: application/json' -X "$1" "$API$2" ${3:+-d "$3"}; }

ssh-keygen -q -t ed25519 -N '' -C someone@laptop -f "$WORK/stranger"
ssh-keygen -q -t ed25519 -N '' -C pamv2-managed -f "$WORK/vaulted"
ssh-keygen -q -t rsa -b 1024 -N '' -C old-backup -f "$WORK/weak"
CA_LINE="cert-authority $(api GET /api/ca/ssh | jq -r .public_key)"
[ "$CA_LINE" != "cert-authority null" ] || fail "the authority's public key"
put() { # TARGET ACCOUNT HOME LINES…: the account's authorized_keys, by hand
	local t=$1 acct=$2 home=$3
	shift 3
	printf '%s\n' "$@" | docker exec -i "$t" sh -c "mkdir -p $home/.ssh && cat > $home/.ssh/authorized_keys && chown -R $acct $home/.ssh && chmod 700 $home/.ssh && chmod 600 $home/.ssh/authorized_keys"
}
put "$T1" root /root "$(cat "$WORK/stranger.pub")" "$CA_LINE"
put "$T1" deploy /home/deploy "$(cat "$WORK/vaulted.pub")" "from=\"10.0.0.0/8\" $(cat "$WORK/weak.pub")"
put "$T2" root /root "$(cat "$WORK/stranger.pub")"
before() { for t in "$T1" "$T2"; do docker exec "$t" sh -c 'cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null | sha256sum'; done; }
BEFORE=$(before)
for _ in $(seq 1 60); do logs_have "$T2" 'Server listening' && logs_have "$T1" 'Server listening' && break; sleep 1; done
pass "keys placed by hand on $T1 and $T2"

target() { # NAME HOST: a target with a vaulted root login; prints its id
	local id
	id=$(api POST /api/targets "{\"name\":\"$1\",\"host\":\"$2\",\"port\":22,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
	api POST /api/credentials "{\"target_id\":$id,\"username\":\"root\",\"secret_type\":\"password\",\"secret\":\"Root-Pa55-word-1\"}" | jq -e .id >/dev/null || fail "$1's login"
	echo "$id"
}
ID1=$(target db-01 "$T1")
ID2=$(target web-01 "$T2")
api POST /api/credentials "$(jq -n --argjson t "$ID1" --arg k "$(cat "$WORK/vaulted")" '{target_id:$t, username:"deploy", secret_type:"ssh_key", secret:$k}')" | jq -e .id >/dev/null || fail "the vaulted key"

say "the scans"
for id in "$ID1" "$ID2"; do
	out=$(api POST "/api/targets/$id/scan-ssh-keys")
	echo "$out" | jq -e '.keys | length > 0' >/dev/null || fail "scanning target $id: $out"
done
LIST=$(api GET /api/standing-ssh-keys)
fp() { ssh-keygen -lf "$1" | awk '{print $2}'; }
STRANGER=$(fp "$WORK/stranger.pub") VAULTED=$(fp "$WORK/vaulted.pub") WEAK=$(fp "$WORK/weak.pub")
key() { echo "$LIST" | jq -c --argjson t "$1" --arg f "$2" '.keys[] | select(.target_id == $t and .fingerprint == $f)'; }
key "$ID1" "$VAULTED" | jq -e '.account == "deploy" and (.managed | startswith("credential:"))' >/dev/null || fail "the vaulted key is not managed: $(key "$ID1" "$VAULTED")"
pass "the key PAMv2 vaults is managed"
echo "$LIST" | jq -e --argjson t "$ID1" '.keys[] | select(.target_id == $t and .cert_authority and .managed == "ssh-ca")' >/dev/null || fail "the line trusting PAMv2's authority"
pass "the line trusting PAMv2's own authority is managed"
key "$ID1" "$STRANGER" | jq -e '.account == "root" and .privileged and .managed == null and .comment == "someone@laptop"' >/dev/null || fail "the stranger's key: $(key "$ID1" "$STRANGER")"
key "$ID1" "$WEAK" | jq -e '.key_type == "ssh-rsa" and .bits == 1024 and .from' >/dev/null || fail "the weak key: $(key "$ID1" "$WEAK")"
finding() { echo "$LIST" | jq -e --arg id "$1" --arg s "$2" '.findings[] | select(.id == $id) | .subjects | any(contains($s))' >/dev/null || fail "$1 does not name $2: $(echo "$LIST" | jq -c .findings)"; }
finding ssh_key_unmanaged_privileged "root@db-01 $STRANGER"
finding ssh_key_on_many_targets "$STRANGER on db-01, web-01"
finding ssh_key_weak "deploy@db-01 $WEAK"
finding ssh_key_unrestricted "root@web-01 $STRANGER"
if echo "$LIST" | jq -r '.findings[].subjects[]' | grep -q -- "$VAULTED"; then fail "a managed key is a finding"; fi
pass "the stranger's key on root of both targets, and the weak key, are findings; the managed key is none"
api GET /api/reports/hygiene | jq -e '.checks | index("ssh_key_unmanaged_privileged")' >/dev/null || fail "the hygiene report's checks"
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'target.ssh_keys_scanned'")" = 2 ] || fail "the scans are not on record"
pass "both scans are on record, and the hygiene report carries the checks"
[ "$(before)" = "$BEFORE" ] || fail "a scan changed a file on a target"
pass "every authorized_keys file is as it was: a scan removes nothing"
