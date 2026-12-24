#!/usr/bin/env bash
# Shared helpers for the real-software runs (PAMv2's Phase 15): each script
# starts what it needs in Docker on a network of its own, publishes nothing but
# loopback ports, and removes every container, network and volume it made when
# it exits, pass or fail. Needs docker, curl, jq and python3; nothing else.
set -euo pipefail

RUN_ID="pamv2-rs-$$"
CONTAINERS=()
NETWORKS=()
EXIT_HOOKS=()

# on_exit CMD… runs a command at exit, before the containers are removed.
on_exit() { EXIT_HOOKS+=("$*"); }

cleanup() {
	local code=$?
	if [ "$code" != 0 ] && [ -n "${CONTAINERS[*]:-}" ]; then
		for c in "${CONTAINERS[@]}"; do
			echo "--- last lines of $c"
			docker logs "$c" 2>&1 | tail -15 || true
		done
	fi
	for h in "${EXIT_HOOKS[@]:-}"; do [ -n "$h" ] && eval "$h" >/dev/null 2>&1 || true; done
	for c in "${CONTAINERS[@]:-}"; do [ -n "$c" ] && docker rm -f -v "$c" >/dev/null 2>&1 || true; done
	for n in "${NETWORKS[@]:-}"; do [ -n "$n" ] && docker network rm "$n" >/dev/null 2>&1 || true; done
	exit "$code"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

# net NAME creates a network removed at exit.
net() {
	docker network create "$1" >/dev/null
	NETWORKS+=("$1")
}

# run NAME ARGS… starts a detached container removed at exit.
run() {
	local name=$1
	shift
	docker run -d --name "$name" "$@" >/dev/null
	CONTAINERS+=("$name")
}

# forget NAME stops and removes a container now.
forget() { docker rm -f -v "$1" >/dev/null 2>&1 || true; }

# pull [--platform P] IMAGE downloads an image, and asks again when the registry
# refuses or drops the request: five times in all, over 75 seconds. Every image
# a script needs from a registry comes through here first; docker run and
# docker build would fetch a missing one with a single try. (kind asks again
# for its node image by itself.)
pull() {
	local pause err
	for pause in 5 10 20 40 0; do
		err=$(docker pull -q "$@" 2>&1 >/dev/null) && return 0
		printf 'docker pull %s: %s\n' "$*" "${err:-no reason given}" >&2
		[ "$pause" = 0 ] || sleep "$pause"
	done
	fail "docker pull $*: refused five times"
}

# postgres NETWORK NAME starts PostgreSQL 19 with password (SCRAM) sign-in.
postgres() {
	pull postgres:19
	run "$2" --network "$1" -e POSTGRES_USER=pam -e POSTGRES_PASSWORD=pam -e POSTGRES_DB=pam \
		-e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 postgres:19
	for _ in $(seq 1 90); do
		docker exec "$2" pg_isready -U pam >/dev/null 2>&1 && docker exec "$2" psql -U pam -tAc 'select 1' >/dev/null 2>&1 && return 0
		sleep 1
	done
	fail "PostgreSQL did not start"
}

# psql CONTAINER DB SQL runs one statement and prints the rows.
psql_in() { docker exec "$1" psql -U pam -d "$2" -tA -c "$3"; }

# sshd NETWORK NAME starts an OpenSSH server for user deploy, password
# Target-Pa55-word, on port 2222.
sshd() {
	pull lscr.io/linuxserver/openssh-server:latest
	run "$2" --network "$1" -e PUID=1000 -e PGID=1000 -e USER_NAME=deploy -e USER_PASSWORD='Target-Pa55-word' \
		-e PASSWORD_ACCESS=true lscr.io/linuxserver/openssh-server:latest
	for _ in $(seq 1 90); do
		logs_have "$2" 'Server listening\|sshd is listening' && return 0
		sleep 1
	done
	fail "the OpenSSH target did not start"
}

# logs_have NAME PATTERN reports whether a container's log matches (read whole:
# under pipefail, `docker logs | grep -q` fails with SIGPIPE when grep stops
# at its first match before docker has written the rest).
logs_have() {
	local out
	out=$(docker logs "$1" 2>&1 || true)
	grep -q -- "$2" <<<"$out"
}

# wait_http URL waits for a 200.
wait_http() {
	for _ in $(seq 1 120); do
		curl -fs "$1" >/dev/null 2>&1 && return 0
		sleep 1
	done
	fail "$1 did not answer"
}

# totp SECRET prints the current RFC 6238 code (SHA-1, 30 s, 6 digits).
totp() {
	python3 -I -c '
import base64, hashlib, hmac, struct, sys, time
s = sys.argv[1].upper().rstrip("=")
k = base64.b32decode(s + "=" * (-len(s) % 8))
h = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))
' "$1"
}

# sha256 TEXT prints its hex SHA-256 (sha256sum is not on every host).
sha256() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$1"; }

# next_window waits for the next TOTP time step, so a code is not one the
# replay guard has already seen.
next_window() { sleep $((31 - $(date +%s) % 30)); }

# mcp_call URL KEY TOOL ARGS_JSON initializes an MCP session and calls one
# tool; prints the tools/call response.
mcp_call() {
	local url=$1 key=$2 tool=$3 args=$4 h
	h=$(mktemp)
	curl -s -D "$h" -o /dev/null -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' -X POST "$url" \
		-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"real-software","version":"1"}}}'
	local sid
	sid=$(grep -i '^mcp-session-id:' "$h" | tr -d '\r' | awk '{print $2}')
	rm -f "$h"
	[ -n "$sid" ] || fail "MCP initialize at $url gave no session"
	curl -s -o /dev/null -H "Authorization: Bearer $key" -H "Mcp-Session-Id: $sid" -H 'MCP-Protocol-Version: 2025-06-18' \
		-H 'Content-Type: application/json' -X POST "$url" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
	curl -s -H "Authorization: Bearer $key" -H "Mcp-Session-Id: $sid" -H 'MCP-Protocol-Version: 2025-06-18' \
		-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -X POST "$url" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":$args}}"
}
