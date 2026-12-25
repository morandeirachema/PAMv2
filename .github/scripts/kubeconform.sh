#!/usr/bin/env bash
# kubeconform.sh ARGS... runs kubeconform, and asks again when a schema could
# not be downloaded: five times in all, over 75 seconds.
#
# kubeconform takes every schema from raw.githubusercontent.com, gives each
# three quick tries, and exits 1 for one it could not get exactly as it does
# for a manifest that is wrong. On 2026-12-25 that failed CI twice with nothing
# invalid. Only a failed download is asked for again: a wrong manifest fails at
# once, and so does a run whose downloads still fail at the end. What was
# downloaded is kept between the tries, so each asks for what is missing.
#
# KUBECONFORM names the program; the default is where `go install` puts it.
set -euo pipefail

bin=${KUBECONFORM:-$(go env GOPATH)/bin/kubeconform}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/schemas"

for pause in 5 10 20 40 0; do
	status=0
	"$bin" -cache "$work/schemas" "$@" >"$work/out" 2>&1 || status=$?
	cat "$work/out"
	[ "$status" != 0 ] || exit 0
	grep -q 'failed downloading schema' "$work/out" || exit "$status"
	! grep -q ' is invalid: ' "$work/out" || exit "$status"
	[ "$pause" != 0 ] || break
	echo "a schema could not be downloaded; asking again in $pause s" >&2
	sleep "$pause"
done
echo "::error::schemas could not be downloaded in five tries; no manifest was found invalid" >&2
exit "$status"
