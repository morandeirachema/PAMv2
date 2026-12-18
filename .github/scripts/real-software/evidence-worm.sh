#!/usr/bin/env bash
# Evidence on write-once storage (PAMv2's Phase 32), on a real MinIO with
# Object Lock. The image under test writes its evidence to a bucket made with
# Object Lock, and to no directory but its recordings':
#
#   - it refuses to start against a bucket made without Object Lock;
#   - a session's sealed recording, a checkpoint, and the archive retention
#     writes before it cuts the trail each land in the bucket, locked in
#     compliance mode until a date, the recording as the bytes its row names;
#   - MinIO itself refuses to delete any of them before that date, to its
#     own root user, with or without the header that bypasses a governance
#     lock;
#   - the trail is checked against the checkpoint read back from the bucket
#     (GET /api/audit/verify says so, and finds rows deleted from the
#     database), and the bucket's checkpoints and the archived pack verify
#     offline, read from the bucket (-verify-checkpoints, -verify-export);
#   - a recording leaves the server's disk only once the bucket holds it.
#
# Usage: evidence-worm.sh [IMAGE] (default pamv2:ci). Needs the ssh client
# and ssh-keygen besides lib.sh's.
. "$(dirname "$0")/lib.sh"

IMAGE=${1:-pamv2:ci}
NET=$RUN_ID-net PG=$RUN_ID-pg MINIO=$RUN_ID-minio SSHD=$RUN_ID-sshd SRV=$RUN_ID-server REC=$RUN_ID-rec
API=http://127.0.0.1:18160 S3=http://127.0.0.1:19160 ADMIN_KEY=evidence-admin-key-0123456789
DB='postgres://pam:pam@'$PG':5432/pam?sslmode=disable'
export S3_KEY=pam-evidence-root S3_SECRET=pam-evidence-root-secret-0123456789
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"
# Exit hooks run before lib.sh removes the containers: the server holding the
# volume goes first, or the volume would not.
on_exit "docker rm -f -v $SRV; docker volume rm -f $REC"

# s3.py signs a request with SigV4 (written here from the specification, so
# MinIO is spoken to by something other than the code under test) and prints
# the status, then the body; `versions PREFIX` lists "key version" lines,
# `retention KEY VERSION` prints "MODE UNTIL".
cat >"$WORK/s3.py" <<'PY'
import datetime, hashlib, hmac, os, sys, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
base, ak, sk = os.environ["S3"], os.environ["S3_KEY"], os.environ["S3_SECRET"]
def mac(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
def req(method, path, query="", headers=(), body=b""):
    u = urllib.parse.urlsplit(base)
    pairs = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
    q = "&".join(urllib.parse.quote(k, safe="-_.~") + "=" + urllib.parse.quote(v, safe="-_.~") for k, v in pairs)
    path = urllib.parse.quote(path, safe="/-_.~")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    h = {"host": u.netloc, "x-amz-date": now, "x-amz-content-sha256": hashlib.sha256(body).hexdigest()}
    for x in headers:
        k, v = x.split(":", 1)
        h[k.strip().lower()] = v.strip()
    signed = ";".join(sorted(h))
    canon = "\n".join([method, path, q, "".join(k + ":" + h[k] + "\n" for k in sorted(h)), signed, h["x-amz-content-sha256"]])
    scope = now[:8] + "/us-east-1/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256(canon.encode()).hexdigest()])
    key = mac(mac(mac(mac(("AWS4" + sk).encode(), now[:8]), "us-east-1"), "s3"), "aws4_request")
    h["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (ak, scope, signed, hmac.new(key, sts.encode(), hashlib.sha256).hexdigest())
    del h["host"]
    r = urllib.request.Request(base + path + ("?" + q if q else ""), method=method, headers=h, data=body if method == "PUT" else None)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
def local(tag): return tag.rsplit("}", 1)[-1]
cmd = sys.argv[1]
if cmd == "req":
    status, body = req(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "", sys.argv[5:])
    print(status)
    sys.stdout.write(body.decode(errors="replace"))
elif cmd == "get":
    status, body = req("GET", "/evidence/" + sys.argv[2], "versionId=" + sys.argv[3] if len(sys.argv) > 3 else "")
    if status != 200:
        sys.exit("GET %s answered %d" % (sys.argv[2], status))
    sys.stdout.buffer.write(body)
elif cmd == "versions":
    status, body = req("GET", "/evidence", "versions=&prefix=" + sys.argv[2])
    if status != 200:
        sys.exit("ListObjectVersions answered %d: %s" % (status, body))
    for v in ET.fromstring(body):
        if local(v.tag) == "Version":
            f = {local(c.tag): c.text for c in v}
            print(f["Key"], f["VersionId"])
elif cmd == "retention":
    status, body = req("GET", "/evidence/" + sys.argv[2], "retention=&versionId=" + sys.argv[3])
    if status != 200:
        sys.exit("GetObjectRetention answered %d: %s" % (status, body))
    f = {local(c.tag): c.text for c in ET.fromstring(body)}
    print(f["Mode"], f["RetainUntilDate"])
PY
s3() { S3=$S3 python3 -I "$WORK/s3.py" "$@"; }

say "MinIO, a bucket with Object Lock and one without, PostgreSQL, an OpenSSH target"
net "$NET"
# MinIO no longer publishes images (minio/minio is gone from Docker Hub and
# quay.io's needs a login); pgsty/minio is MinIO built from its source, the
# same server and the same "minio server", pinned by digest (amd64 and arm64).
MINIO_IMAGE=pgsty/minio:RELEASE.2026-08-04T00-00-00Z@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372
docker pull -q "$MINIO_IMAGE" >/dev/null
run "$MINIO" --network "$NET" -p 127.0.0.1:19160:9000 -e MINIO_ROOT_USER="$S3_KEY" -e MINIO_ROOT_PASSWORD="$S3_SECRET" \
	"$MINIO_IMAGE" server /data
wait_http "$S3/minio/health/live"
[ "$(s3 req PUT /evidence "" "x-amz-bucket-object-lock-enabled: true" | head -1)" = 200 ] || fail "the bucket with Object Lock"
[ "$(s3 req PUT /plain | head -1)" = 200 ] || fail "the bucket without"
LOCK=$(s3 req GET /evidence object-lock=)
grep -q '<ObjectLockEnabled>Enabled</ObjectLockEnabled>' <<<"$LOCK" || fail "MinIO does not say the bucket locks: $LOCK"
postgres "$NET" "$PG"
sshd "$NET" "$SSHD"
KEY=$(docker run --rm "$IMAGE" -genkey)
# MinIO here speaks plain http on the job's own Docker network, so the
# server is told it may (PAM_EVIDENCE_S3_ALLOW_HTTP); it refuses http otherwise.
EVIDENCE=(-e PAM_EVIDENCE_S3_ALLOW_HTTP=true -e PAM_EVIDENCE_S3_ENDPOINT="http://$MINIO:9000" -e PAM_EVIDENCE_S3_ACCESS_KEY="$S3_KEY" -e PAM_EVIDENCE_S3_SECRET_KEY="$S3_SECRET" -e PAM_EVIDENCE_S3_PREFIX=pam)
pass "MinIO with Object Lock on the bucket evidence"

say "the start refuses a bucket without Object Lock"
if out=$(timeout 120 docker run --rm --network "$NET" -e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_DATABASE_URL=memory \
	"${EVIDENCE[@]}" -e PAM_EVIDENCE_S3_BUCKET=plain -e PAM_EVIDENCE_S3_RETAIN_DAYS=1 "$IMAGE" 2>&1); then
	fail "the server started against a bucket without Object Lock"
fi
grep -q "no Object Lock" <<<"$out" || fail "the refusal does not say why: $out"
pass "refused: $(grep -o 'PAM_EVIDENCE_S3_BUCKET: [^"]*' <<<"$out" | head -1)"

docker volume create "$REC" >/dev/null
docker run --rm -v "$REC:/rec" alpine:3.22 chown 65532:65532 /rec
server() { # extra docker-run arguments
	run "$SRV" --network "$NET" -p 127.0.0.1:18160:8080 -p 127.0.0.1:12262:2222 -v "$REC:/rec" \
		-e PAM_MASTER_KEY="$KEY" -e PAM_API_KEY="$ADMIN_KEY" -e PAM_DATABASE_URL="$DB" -e PAM_PROXY_PUBLICKEY_LOGIN=true \
		-e PAM_RECORDING_DIR=/rec -e PAM_RECORDING_ENCRYPT=true "${EVIDENCE[@]}" -e PAM_EVIDENCE_S3_BUCKET=evidence \
		-e PAM_EVIDENCE_S3_RETAIN_DAYS=1 -e PAM_AUDIT_CHECKPOINT_INTERVAL_MIN=1 "$@" "$IMAGE"
	wait_http "$API/healthz"
}
api() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -X "$2" "$API$3" ${4:+-d "$4"}; }
locked() { # KEY VERSION: locked in compliance mode until a date to come
	local r
	r=$(s3 retention "$1" "$2") || fail "the retention of $1: $r"
	[ "${r%% *}" = COMPLIANCE ] || fail "$1 is not in compliance mode: $r"
	python3 -I -c 'import datetime, sys; t = datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")); sys.exit(t <= datetime.datetime.now(datetime.timezone.utc))' "${r#* }" ||
		fail "$1 is locked until ${r#* }, which is not to come"
}
undeletable() { # KEY VERSION: MinIO refuses to remove it, to its root user
	# AWS answers a locked version's delete with 403 and MinIO with 400
	# ("Object is WORM protected"): what is held is that the delete is refused,
	# any 4xx, and that the version is still there after it.
	local h out
	for h in "" "x-amz-bypass-governance-retention: true"; do
		out=$(s3 req DELETE "/evidence/$1" "versionId=$2" ${h:+"$h"})
		case "$(head -1 <<<"$out")" in
		4??) ;;
		*) fail "MinIO removed $1 before its date (${h:-no header}): $out" ;;
		esac
		grep -q " $2\$" <<<"$(s3 versions "$1")" || fail "$1 is gone (${h:-no header}): $out"
	done
}
newest() { s3 versions "$1" | tail -1; } # PREFIX: one "key version" line, or none

say "a session, its sealed recording kept in the bucket"
server
TID=$(api "$ADMIN_KEY" POST /api/targets "{\"name\":\"web-01\",\"host\":\"$SSHD\",\"port\":2222,\"os_type\":\"linux\",\"protocol\":\"ssh\"}" | jq -r .id)
api "$ADMIN_KEY" POST /api/credentials "{\"target_id\":$TID,\"username\":\"deploy\",\"secret_type\":\"password\",\"secret\":\"Target-Pa55-word\"}" | jq -e .id >/dev/null || fail "the credential"
ADA=$(api "$ADMIN_KEY" POST /api/users '{"username":"ada","role":"user"}' | jq -r .token)
api "$ADMIN_KEY" POST "/api/targets/$TID/grants" '{"subject_type":"user","subject":"ada"}' | jq -e .id >/dev/null || fail "ada's grant"
ssh-keygen -q -t ed25519 -N '' -C ada -f "$WORK/ada"
api "$ADA" POST /api/me/ssh-keys "$(jq -n --arg p "$(cat "$WORK/ada.pub")" '{name:"laptop", public_key:$p}')" | jq -e .fingerprint >/dev/null || fail "ada's key"
SESSION=$(ssh -F /dev/null -p 12262 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o IdentitiesOnly=yes \
	-o PreferredAuthentications=publickey -o ConnectTimeout=15 -o LogLevel=ERROR -i "$WORK/ada" deploy@web-01@127.0.0.1 id 2>&1) || true
grep -q 'uid=1000(deploy)' <<<"$SESSION" || fail "the session: $SESSION"
for _ in $(seq 1 60); do
	ROW=$(psql_in "$PG" pam "select id || ' ' || detail from audit_events where action = 'session.record' order by id desc limit 1")
	[ -n "$ROW" ] && break
	sleep 1
done
[ -n "$ROW" ] || fail "the session's recording is not on record"
REC_ROW=${ROW%% *} REC_SUM=$(grep -o 'sha256:[0-9a-f]*' <<<"$ROW" | cut -d: -f2)
REC_KEY='' REC_VER=''
for _ in $(seq 1 60); do
	read -r REC_KEY REC_VER <<<"$(newest pam/recordings/)" || true
	[ -n "$REC_VER" ] && break
	sleep 1
done
[ -n "$REC_VER" ] || fail "no recording reached the bucket"
s3 get "$REC_KEY" "$REC_VER" >"$WORK/recording"
[ "$(head -c 8 "$WORK/recording")" = "#pamrec1" ] || fail "the recording in the bucket is not sealed"
[ "$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$WORK/recording")" = "$REC_SUM" ] ||
	fail "the bucket holds other bytes than the recording on record"
locked "$REC_KEY" "$REC_VER"
pass "$REC_KEY: sealed, the bytes its row names, locked in compliance mode"

say "a checkpoint, in the bucket alone, and the trail checked against it"
for _ in $(seq 1 150); do
	V=$(api "$ADMIN_KEY" GET /api/audit/verify)
	[ "$(jq -r '.checkpoint.last_id // 0' <<<"$V")" -ge "$REC_ROW" ] && break
	sleep 1
done
jq -e --argjson r "$REC_ROW" '.ok and .checkpoint.source == "bucket" and .checkpoint.reach == "reached" and .checkpoint.last_id >= $r' <<<"$V" >/dev/null ||
	fail "the verification against the bucket's checkpoint: $V"
CK_FILE=$(jq -r .checkpoint.file <<<"$V")
read -r CK_KEY CK_VER <<<"$(newest "pam/checkpoints/$CK_FILE")" || true
[ -n "$CK_VER" ] || fail "$CK_FILE is not in the bucket"
locked "$CK_KEY" "$CK_VER"
pass "$CK_FILE: read back from the bucket (source: bucket), the trail reaches it, locked"

say "MinIO refuses to remove them before their date"
undeletable "$REC_KEY" "$REC_VER"
undeletable "$CK_KEY" "$CK_VER"
pass "a delete of either version is refused by MinIO, with or without the governance bypass"

say "the bucket's checkpoints, offline"
TRUST=$(api "$ADMIN_KEY" GET /api/audit/head | jq -r '.lineage[0].kid')
offline() { docker run --rm --network "$NET" "${EVIDENCE[@]}" "$IMAGE" "$@"; }
out=$(offline -verify-checkpoints s3://evidence -trust "$TRUST") || fail "-verify-checkpoints s3://evidence: $out"
grep -q '^VERIFIED' <<<"$out" || fail "-verify-checkpoints: $out"
pass "$(grep '^VERIFIED' <<<"$out")"

say "retention: the archive in the bucket, the trail cut behind it, the recording off the disk"
forget "$SRV"
psql_in "$PG" pam "update audit_events set ts = ts - interval '3 days'" >/dev/null
docker run --rm -v "$REC:/rec" alpine:3.22 sh -c 'for f in /rec/*.cast; do [ -e "$f" ] && touch -d "2020-01-01 00:00:00" "$f"; done'
server -e PAM_AUDIT_RETENTION_DAYS=1 -e PAM_RECORDING_RETENTION_DAYS=1
archived() { grep -q '\.pack\.json ' <<<"$ARCHIVE" && grep -q '\.head\.json ' <<<"$ARCHIVE" && grep -q '\.jsonl ' <<<"$ARCHIVE"; }
for _ in $(seq 1 90); do
	ARCHIVE=$(s3 versions pam/archive/)
	archived && break
	sleep 1
done
archived || fail "the archive in the bucket: $ARCHIVE"
while read -r k v; do
	locked "$k" "$v"
	undeletable "$k" "$v"
done <<<"$ARCHIVE"
[ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'audit.trail_cut'")" -ge 1 ] || fail "the trail was not cut behind the bucket's archive"
[ "$(docker run --rm -v "$REC:/rec" alpine:3.22 sh -c 'ls /rec | grep -c "\.cast$" || true')" = 0 ] || fail "the aged recording is still on disk"
[ "$(s3 versions "$REC_KEY" | wc -l | tr -d ' ')" = 1 ] || fail "the recording was written to the bucket twice"
jq -e '.ok' <<<"$(api "$ADMIN_KEY" GET /api/audit/verify)" >/dev/null || fail "the cut trail: $(api "$ADMIN_KEY" GET /api/audit/verify)"
pass "$(wc -l <<<"$ARCHIVE" | tr -d ' ') archive objects locked and undeletable; the trail cut behind them and verifying; the recording off the disk, once in the bucket"
PACK=$(awk '/\.pack\.json /{print $1}' <<<"$ARCHIVE" | head -1)
HEAD=$(awk '/\.head\.json /{print $1}' <<<"$ARCHIVE" | head -1)
out=$(offline -verify-export "s3://evidence/$PACK" -head "s3://evidence/$HEAD" -trust "$TRUST") || fail "-verify-export from the bucket: $out"
grep -q '^VERIFIED' <<<"$out" || fail "-verify-export: $out"
pass "the archived pack verifies against its head, both read from the bucket"

say "a deleted tail is found from the bucket's checkpoint"
for _ in $(seq 1 150); do
	V=$(api "$ADMIN_KEY" GET /api/audit/verify)
	jq -e '.checkpoint.reach == "reached"' <<<"$V" >/dev/null && break
	sleep 1
done
LAST=$(jq -r .checkpoint.last_id <<<"$V")
[ "$LAST" -gt 0 ] || fail "no checkpoint after the restart: $V"
psql_in "$PG" pam "delete from audit_events where chain = 2 and id >= $LAST" >/dev/null
CODE=$(curl -s -o "$WORK/verify" -w '%{http_code}' -H "X-API-Key: $ADMIN_KEY" "$API/api/audit/verify")
lost() { [ "$(psql_in "$PG" pam "select count(*) from audit_events where action = 'audit.checkpoint_unreached'")" -ge 1 ]; }
if [ "$CODE" = 409 ]; then
	jq -e '.checkpoint.source == "bucket" and .checkpoint.reach == "unreached"' "$WORK/verify" >/dev/null ||
		fail "the deleted tail against the bucket's checkpoint: $(cat "$WORK/verify")"
	pass "409: the trail does not reach the checkpoint read back from the bucket"
elif ! lost; then
	# A pass of the worker between the delete and the verification records
	# the loss and writes the next checkpoint, which the trail reaches.
	fail "the deleted tail was not found: $CODE $(cat "$WORK/verify")"
fi
for _ in $(seq 1 120); do
	lost && break
	sleep 1
done
lost || fail "the loss is not on record"
logs_have "$SRV" 'NO LONGER REACHES ITS EXPORTED CHECKPOINT' || fail "the loss is not in the log"
for _ in $(seq 1 30); do
	out=$(offline -verify-checkpoints s3://evidence -trust "$TRUST" 2>&1) || true
	grep -q 'ROWS WERE LOST BEFORE IT' <<<"$out" && break
	sleep 1
done
grep -q 'ROWS WERE LOST BEFORE IT' <<<"$out" || fail "offline, the bucket's checkpoints do not say rows were lost: $out"
pass "the next pass records the loss (audit.checkpoint_unreached, the log), and offline the bucket's checkpoints say rows were lost"

say "the bucket keeps the evidence"
