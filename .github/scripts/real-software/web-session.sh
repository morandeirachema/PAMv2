#!/usr/bin/env bash
# A web session to a real console (PAMv2's Phase 30): Gitea over https in
# Docker, its classic login form guarded by a CSRF token; the image under test
# in front of it with its web session listener on; and the runner's Chrome
# following the link the API mints. web-session.mjs says what is checked.
#
# Usage: web-session.sh [IMAGE] (default pamv2:ci). Needs node (18 or later),
# openssl and a Chrome or Chromium (CHROME_BIN) besides lib.sh's.
. "$(dirname "$0")/lib.sh"

IMAGE=${1:-pamv2:ci}
GITEA_IMAGE=${GITEA_IMAGE:-gitea/gitea:latest}
NET=$RUN_ID-net GITEA=$RUN_ID-gitea SRV=$RUN_ID-server
here=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
on_exit rm -rf "$WORK"

chrome=${CHROME_BIN:-}
if [ -z "$chrome" ]; then
	for c in google-chrome google-chrome-stable chromium chromium-browser \
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
		if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then chrome=$c; break; fi
	done
fi
[ -n "$chrome" ] || fail "no Chrome or Chromium: set CHROME_BIN"

say "certificates: Gitea's, under the name PAMv2 reaches it by, and the listener's"
mkdir -p "$WORK/certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/certs/gitea.key" -out "$WORK/certs/gitea.pem" -days 2 \
	-subj "/CN=gitea" -addext "subjectAltName=DNS:gitea" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/certs/pam.key" -out "$WORK/certs/pam.pem" -days 2 \
	-subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
printf '^GET /admin\n' >"$WORK/certs/deny.txt"
chmod 644 "$WORK"/certs/*

say "Gitea over https ($GITEA_IMAGE)"
docker pull -q "$GITEA_IMAGE" >/dev/null
net "$NET"
run "$GITEA" --network "$NET" --network-alias gitea -p 127.0.0.1:13000:3000 -v "$WORK/certs:/certs:ro" \
	-e USER_UID=1000 -e USER_GID=1000 -e GITEA__security__INSTALL_LOCK=true \
	-e GITEA__server__PROTOCOL=https -e GITEA__server__ROOT_URL=https://gitea:3000/ \
	-e GITEA__server__CERT_FILE=/certs/gitea.pem -e GITEA__server__KEY_FILE=/certs/gitea.key \
	-e GITEA__database__DB_TYPE=sqlite3 "$GITEA_IMAGE"
for _ in $(seq 1 90); do curl -ksf https://127.0.0.1:13000/user/login >/dev/null 2>&1 && break; sleep 1; done
curl -ksf https://127.0.0.1:13000/user/login >/dev/null || fail "Gitea did not answer"
GITEA_PW="Gitea-Pa55-word-$RANDOM"
docker exec -u git "$GITEA" gitea admin user create --admin --username pamadmin --password "$GITEA_PW" \
	--email pamadmin@example.test --must-change-password=false >/dev/null || fail "the Gitea administrator"
pass "Gitea answers over https, with an administrator whose password only the vault will hold"

say "pam-server with the web session listener ($IMAGE)"
KEY=web-session-admin-key-0123456789
run "$SRV" --network "$NET" -p 127.0.0.1:18150:8080 -p 127.0.0.1:18444:8444 -v "$WORK/certs:/certs:ro" \
	-e PAM_MASTER_KEY="$(docker run --rm "$IMAGE" -genkey)" -e PAM_API_KEY="$KEY" -e PAM_DATABASE_URL=memory \
	-e PAM_TLS_CERT=/certs/pam.pem -e PAM_TLS_KEY=/certs/pam.key \
	-e PAM_WEB_ADDR=:8444 -e PAM_WEB_PUBLIC_URL=https://127.0.0.1:18444 -e PAM_WEB_UPSTREAM_CA=/certs/gitea.pem \
	-e PAM_COMMAND_DENY_FILE=/certs/deny.txt "$IMAGE"
for _ in $(seq 1 60); do curl -ksf https://127.0.0.1:18150/healthz >/dev/null 2>&1 && break; sleep 1; done
curl -ksf https://127.0.0.1:18150/healthz >/dev/null || { docker logs "$SRV" | tail -20; fail "pam-server did not start"; }
pass "pam-server answers, its web session listener on"

say "a web session in $chrome"
node "$here/web-session.mjs" "$chrome" https://127.0.0.1:18150 "$KEY" "$GITEA_PW" || { docker logs "$SRV" 2>&1 | tail -30; fail "the web session"; }
