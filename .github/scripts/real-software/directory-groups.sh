#!/usr/bin/env bash
# Just-in-time directory groups on a real Active Directory (PAMv2's Phase 33):
# a Samba AD domain controller (diegogslomp/samba-ad-dc, which provisions a
# domain from REALM, DOMAIN and ADMIN_PASS on its first start) and the image
# under test pointed at it over LDAPS. The person signs in with their directory
# password, asks for the group, an approver approves, and the person's own
# account is in the group for the window and out within seconds of its end; a
# second person's membership is revoked and they are out at once; and a member
# put in the group by hand is reported, by a reading on demand, in the hygiene
# report. PAMv2 changes the group as an account allowed to write its members
# and nothing else (an ACE on the group's member attribute).
#
# Usage: directory-groups.sh [NEW_IMAGE] (default pamv2:ci). Needs jq and
# python3 besides lib.sh's. The domain controller runs --privileged, as its
# image asks: provisioning writes the ACLs of its sysvol as extended attributes.
. "$(dirname "$0")/lib.sh"

NEW_IMAGE=${1:-pamv2:ci}
SAMBA_IMAGE=${SAMBA_IMAGE:-diegogslomp/samba-ad-dc:latest}
NET=$RUN_ID-net PG=$RUN_ID-pg SRV=$RUN_ID-server DC=$RUN_ID-dc
API=http://127.0.0.1:18150 ADMIN_KEY=directory-groups-admin-0123456789
BASE=DC=pamv2,DC=test USERS=CN=Users,DC=pamv2,DC=test
GROUP=pam-tier0 GROUP_DN=CN=pam-tier0,CN=Users,DC=pamv2,DC=test
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"

say "a Samba Active Directory domain controller"
docker pull -q "$SAMBA_IMAGE" >/dev/null
net "$NET"
postgres "$NET" "$PG"
run "$DC" --network "$NET" --privileged --hostname DC1 \
	-e REALM=PAMV2.TEST -e DOMAIN=PAMV2 -e ADMIN_PASS='Dc-Admin-Pa55-word-1' -e DNS_FORWARDER=127.0.0.11 \
	-e BIND_NETWORK_INTERFACES=false "$SAMBA_IMAGE"
up=""
for _ in $(seq 1 240); do
	if docker exec "$DC" samba-tool user list >/dev/null 2>&1 &&
		docker exec "$DC" bash -c 'exec 3<>/dev/tcp/127.0.0.1/636' >/dev/null 2>&1; then
		up=1
		break
	fi
	sleep 1
done
[ -n "$up" ] || fail "the domain controller did not start"
pass "the domain PAMV2.TEST answers LDAPS"

dc() { docker exec "$DC" samba-tool "$@"; }
# One password for every account here: a directory refuses one that holds the
# account's own name.
PW='Directory-Pa55-word-7'
for u in pam-svc pam-groups alice bob eve; do
	dc user create "$u" "$PW" >/dev/null || fail "creating $u"
done
dc group add pam-people >/dev/null || fail "creating pam-people"
dc group add "$GROUP" >/dev/null || fail "creating $GROUP"
dc group addmembers pam-people alice,bob,eve >/dev/null || fail "pam-people's members"
# The account PAMv2 changes the group as may write its member attribute
# (bf9679c0-…, the schema's member) and nothing else.
SID=$(dc user show pam-groups --attributes=objectSid | awk '/^objectSid:/ {print $2}')
[ -n "$SID" ] || fail "pam-groups' SID"
dc dsacl set --objectdn="$GROUP_DN" --sddl="(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;$SID)" >/dev/null ||
	fail "letting pam-groups write the group's members"
members() { dc group listmembers "$GROUP" 2>/dev/null | tr -d '\r'; }
# Read whole before it is searched: under pipefail a grep that stops at its
# first match can fail the pipe it ends (lib.sh's logs_have says why).
in_group() {
	local m
	m=$(members)
	grep -qix -- "$1" <<<"$m"
}
[ -z "$(members)" ] || fail "the group starts with members: $(members)"
pass "people alice, bob and eve, an empty group $GROUP, and pam-groups allowed to write its members"

say "pam-server, which signs people in at the domain and manages $GROUP"
cat >"$WORK/groups.yaml" <<YAML
groups:
  - name: tier0-admins
    dn: $GROUP_DN
    approvers: approver
    max_minutes: 5
YAML
chmod 644 "$WORK/groups.yaml"
run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 -v "$WORK/groups.yaml:/etc/pam/directory-groups.yaml:ro" \
	-e PAM_MASTER_KEY="$(docker run --rm "$NEW_IMAGE" -genkey)" -e PAM_API_KEY="$ADMIN_KEY" \
	-e PAM_DATABASE_URL="postgres://pam:pam@$PG:5432/pam?sslmode=disable" \
	-e PAM_LDAP_URL="ldaps://$DC:636" -e PAM_LDAP_INSECURE_SKIP_VERIFY=true \
	-e PAM_LDAP_BIND_DN="CN=pam-svc,$USERS" -e PAM_LDAP_BIND_PASSWORD="$PW" \
	-e PAM_LDAP_BASE_DN="$BASE" -e PAM_LDAP_GROUP_USER="CN=pam-people,$USERS" \
	-e PAM_DIRECTORY_GROUPS_FILE=/etc/pam/directory-groups.yaml \
	-e PAM_DIRECTORY_GROUP_BIND_DN="CN=pam-groups,$USERS" -e PAM_DIRECTORY_GROUP_BIND_PASSWORD="$PW" \
	-e PAM_DIRECTORY_GROUP_RECONCILE_MIN=60 "$NEW_IMAGE"
wait_http "$API/healthz"
call() { # KEY METHOD PATH [BODY]
	curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}
}
api() { call "$ADMIN_KEY" "$@"; }
api GET /api/directory-groups | jq -e '.groups[0].name == "tier0-admins"' >/dev/null || fail "the groups: $(api GET /api/directory-groups)"
# alice signs in with her directory password; carol (an approver) and bob are
# people of PAMv2's own, with the same names as their directory accounts.
ALICE=$(curl -s -H 'Content-Type: application/json' -X POST "$API/api/login" \
	-d "{\"username\":\"alice\",\"password\":\"$PW\"}" | jq -r .token)
[ -n "$ALICE" ] && [ "$ALICE" != null ] || fail "alice's sign-in at the domain"
person() { api POST /api/users "{\"username\":\"$1\",\"role\":\"$2\"}" | jq -r .token; }
CAROL=$(person carol approver) BOB=$(person bob user)
[ "$CAROL" != null ] && [ "$BOB" != null ] || fail "carol and bob"
pass "alice signed in at the domain; carol approves"

at() { python3 -I -c 'import datetime, sys; print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }
ask() { # KEY SECONDS: a request for tier0-admins for that window; prints its id
	call "$1" POST /api/access-requests "{\"directory_group\":\"tier0-admins\",\"reason\":\"CHG0012345\",\"not_after\":\"$(at "$2")\"}" | jq -r .id
}
approve() { call "$CAROL" POST "/api/access-requests/$1/approve" '{"comment":"ok"}' | jq -e '.status == "approved"' >/dev/null || fail "approving $1"; }
wait_member() { # NAME yes|no SECONDS
	for _ in $(seq 1 "$3"); do
		if in_group "$1"; then [ "$2" = yes ] && return 0; else [ "$2" = no ] && return 0; fi
		sleep 1
	done
	return 1
}

say "a window: in for it, and out at its end"
WINDOW=75
REQ=$(ask "$ALICE" "$WINDOW")
[ -n "$REQ" ] && [ "$REQ" != null ] || fail "alice's request"
END=$(api GET /api/directory-groups/memberships | jq -r --argjson id "$REQ" '.requests[] | select(.id == $id) | .expires_at')
in_group alice && fail "alice is in the group before anybody approved"
call "$ALICE" POST "/api/access-requests/$REQ/approve" '{}' | jq -e '.error' >/dev/null || fail "alice approved her own request"
approve "$REQ"
wait_member alice yes 15 || fail "alice is not in $GROUP after the approval: $(members)"
api GET /api/directory-groups/memberships | jq -e --argjson id "$REQ" \
	'.requests[] | select(.id == $id) | (.group_added_at != null) and (.group_member_dn | test("^CN=alice,"; "i"))' >/dev/null ||
	fail "the request does not say alice was added: $(api GET /api/directory-groups/memberships)"
pass "alice's own account is in $GROUP for the window"
secs_to_end() { python3 -I -c 'import datetime, sys; e = datetime.datetime.strptime(sys.argv[1][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc); print(int((e - datetime.datetime.now(datetime.timezone.utc)).total_seconds()))' "$1"; }
LEFT=$(secs_to_end "$END")
[ "$LEFT" -gt 6 ] || fail "the window's end came too soon to look ($LEFT s)"
sleep $((LEFT - 5))
in_group alice || fail "alice was taken out before her window ended"
wait_member alice no 15 || fail "alice is still in $GROUP after her window: $(members)"
LATE=$((-$(secs_to_end "$END")))
[ "$LATE" -le 5 ] || fail "alice left the group ${LATE}s after her window ended"
pass "alice was in until the window's last seconds, and out ${LATE}s after its end"

say "a revocation: out at once"
REQ2=$(ask "$BOB" 240)
approve "$REQ2"
wait_member bob yes 15 || fail "bob is not in $GROUP: $(members)"
call "$CAROL" POST "/api/access-requests/$REQ2/cancel" '{"comment":"incident closed"}' | jq -e '.status == "cancelled"' >/dev/null || fail "the cancel"
wait_member bob no 5 || fail "bob is still in $GROUP after the cancel: $(members)"
pass "a cancelled request takes bob out within seconds"

say "a member put in by hand is found"
dc group addmembers "$GROUP" eve >/dev/null || fail "adding eve by hand"
api POST /api/directory-groups/reconcile | jq -e '.reconciles[] | select(.group == "tier0-admins") | (.outside | any(test("^CN=eve,"; "i"))) and .held == 0' >/dev/null ||
	fail "the reading does not find eve: $(api POST /api/directory-groups/reconcile)"
api GET /api/reports/hygiene | jq -e '.findings[] | select(.id == "directory_group_member_outside") | .subjects | any(test("CN=eve,"; "i"))' >/dev/null ||
	fail "the hygiene report does not name eve: $(api GET /api/reports/hygiene | jq -c .findings)"
in_group eve || fail "PAMv2 removed a member it did not put there"
pass "eve, put in by hand, is a finding of the hygiene report, and left where she is"

say "the record"
count() { psql_in "$PG" pam "select count(*) from audit_events where action = '$1' and detail like '%$2%'"; }
[ "$(count directory.group_add 'CN=alice,')" -ge 1 ] && [ "$(count directory.group_remove 'reason:window-ended')" = 1 ] ||
	fail "alice's add and removal are not on record"
[ "$(count directory.group_remove 'reason:cancelled')" = 1 ] || fail "bob's removal is not on record"
[ "$(count directory.group_member_outside 'CN=eve')" = 1 ] || fail "eve's finding is not on record once"
pass "each change, and the member found, is on record"
