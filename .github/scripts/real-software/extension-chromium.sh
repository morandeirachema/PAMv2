#!/usr/bin/env bash
# The browser extension in a real Chromium (PAMv2's Phase 24): loads the
# unpacked extension/ into the Chrome or Chromium on this machine, configures
# it through its own settings page, and puts it in front of real login forms
# with a real pam-server behind it. extension-chromium.mjs says what is
# checked. Unlike its neighbours this run starts nothing in Docker: the browser
# is the host's, and so is the server it talks to, built here from the tree.
#
# Needs go, node (18 or later), openssl and a Chrome or Chromium. CHROME_BIN
# names the browser when it is not one of the usual ones; PAM_SERVER_BIN names
# a pam-server already built.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)

chrome=${CHROME_BIN:-}
if [ -z "$chrome" ]; then
	for c in google-chrome google-chrome-stable chromium chromium-browser \
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
		"/Applications/Chromium.app/Contents/MacOS/Chromium"; do
		if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then
			chrome=$c
			break
		fi
	done
fi
[ -n "$chrome" ] || {
	echo "FAIL: no Chrome or Chromium found; set CHROME_BIN" >&2
	exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

server=${PAM_SERVER_BIN:-}
if [ -z "$server" ]; then
	printf '\n== building pam-server\n'
	(cd "$root" && go build -o "$work/pam-server" ./cmd/pam-server)
	server=$work/pam-server
fi

# The login pages are served over https under a name of example.test, which
# the browser is told is this machine and whose certificate it is told to take.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -days 2 \
	-subj "/CN=example.test" -addext "subjectAltName=DNS:*.example.test" >/dev/null 2>&1

printf '\n== the extension in %s\n' "$chrome"
node "$here/extension-chromium.mjs" "$chrome" "$server" "$root/extension" "$work/cert.pem" "$work/key.pem"
