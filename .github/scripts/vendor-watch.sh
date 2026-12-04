#!/usr/bin/env bash
# vendor-watch.sh <baseline.json>
#
# The standing half of the competitive tiers in docs/SERVER.md: it tells the maintainer
# when there is something new to read. It does NOT read it — a research pass
# is judgement (is this a mechanism or a slogan? does PAMv1 already do it?),
# and its result is a tier in docs/SERVER.md written by a person.
#
# For every page in the baseline's `sources` it asks one question: is this
# page published yet? Vendors publish release notes at predictable addresses,
# and a page that answered 404 on the day of the last pass and answers 200
# today is a release nobody here has read. That is a far steadier signal than
# hashing a page's content, which changes with every script tag and cookie
# banner. The one wrinkle — found on the first run — is a vendor that puts the
# page up early with only a coming-soon banner; a source may name that
# banner's phrase (`placeholder`), and a page still carrying it is reported
# as announced, not as published.
#
# It prints a Markdown report on stdout and, under GitHub Actions, sets the
# `findings` output to true or false. It exits non-zero only for a baseline it
# cannot read. A page it could not check (a timeout, a 403, a 5xx) is listed
# as unchecked and is NOT a finding: a vendor's outage must not open an issue.
set -euo pipefail

baseline=${1:?usage: vendor-watch.sh <baseline.json>}
today=${VENDOR_WATCH_TODAY:-$(date -u +%F)}

jq -e '.last_pass and (.sources | type == "array")' "$baseline" >/dev/null ||
	{ echo "vendor-watch: $baseline is not a baseline (needs last_pass and sources)" >&2; exit 2; }

# days_between A B: whole days from A to B, both YYYY-MM-DD. jq, so the same
# arithmetic runs on a Linux runner and a maintainer's Mac.
days_between() {
	jq -rn --arg a "$1" --arg b "$2" \
		'(($b | strptime("%Y-%m-%d") | mktime) - ($a | strptime("%Y-%m-%d") | mktime)) / 86400 | floor'
}

published=()
announced=()
unchecked=()
body=$(mktemp)
trap 'rm -f "$body"' EXIT
while IFS=$'\t' read -r vendor name url placeholder; do
	# A few seconds between requests: several sources share a host, and a
	# documentation site answers a burst with 429 — which would only be
	# reported as "could not be checked", but there is no reason to cause it.
	sleep "${VENDOR_WATCH_PAUSE:-3}"
	code=$(curl -s -o "$body" -L --max-time 60 --retry 3 --retry-delay "${VENDOR_WATCH_RETRY_DELAY:-30}" -A 'vendor-watch' -w '%{http_code}' "$url" || true)
	case "$code" in
	200)
		# A vendor may put the page up before the release, holding only a
		# coming-soon banner. That is an announcement, not something to read.
		if [ -n "$placeholder" ] && grep -qF -- "$placeholder" "$body"; then
			announced+=("- $vendor — $name: <$url>")
		else
			published+=("- **$vendor** — $name: <$url>")
		fi
		;;
	404) ;;
	*) unchecked+=("- $vendor — $name: HTTP ${code:-none} <$url>") ;;
	esac
done < <(jq -r '.sources[] | [.vendor, .name, .url, (.placeholder // "")] | @tsv' "$baseline")

# curl retries a transient answer — 429 above all: BeyondTrust's documentation
# rate-limits by address, and a GitHub runner shares its address with others —
# after VENDOR_WATCH_RETRY_DELAY seconds (default 30), up to three times. A 404
# is not transient and is never retried.

# Changelog indexes (Phase 311). Probing the next expected page only finds a
# release whose address can be guessed, and one vendor does not name its
# releases regularly: BeyondTrust's Insights changelog went 26-08-1, 2608,
# 2609, 26-10, 26-11 within four months, and Pathfinder added 2609 and a
# workload-credentials page beside 26-1 and 26-2. A pass on 2026-12-01 found
# "nothing new" while thirteen published entries had never been read. So a
# baseline may also name an index page, the pattern its entry slugs match,
# and the entries already read; any other entry the index links to is new.
# A pattern must not contain a backslash: jq's @tsv doubles it on the way
# here. Write `[.]`, not `\.`.
while IFS=$'\t' read -r vendor name url pattern known; do
	sleep "${VENDOR_WATCH_PAUSE:-3}"
	code=$(curl -s -o "$body" -L --max-time 60 --retry 3 --retry-delay "${VENDOR_WATCH_RETRY_DELAY:-30}" -A 'vendor-watch' -w '%{http_code}' "$url" || true)
	if [ "$code" != 200 ]; then
		unchecked+=("- $vendor — $name (index): HTTP ${code:-none} <$url>")
		continue
	fi
	found=$(grep -oE "$pattern" "$body" | sort -u || true)
	if [ -z "$found" ]; then
		# An index that lists nothing the pattern knows has changed shape;
		# say so rather than report it as quiet.
		unchecked+=("- $vendor — $name (index): no entry matched \`$pattern\`; the page may have changed <$url>")
		continue
	fi
	while IFS= read -r entry; do
		[ -n "$entry" ] || continue
		if ! printf '%s\n' "$known" | tr ',' '\n' | grep -qxF -- "$entry"; then
			published+=("- **$vendor** — $name: \`$entry\`, listed at <$url>")
		fi
	done <<<"$found"
done < <(jq -r '(.indexes // [])[] | [.vendor, .name, .url, .pattern, (.known | join(","))] | @tsv' "$baseline")

due=()
while IFS=$'\t' read -r after name; do
	[ -n "$after" ] || continue
	if [ "$(days_between "$after" "$today")" -ge 0 ]; then
		due+=("- $name")
	fi
done < <(jq -r '(.reminders // [])[] | [.after, .name] | @tsv' "$baseline")

last_pass=$(jq -r '.last_pass' "$baseline")
remind_after=$(jq -r '.remind_after_days // 90' "$baseline")
age=$(days_between "$last_pass" "$today")
stale=false
if [ "$age" -ge "$remind_after" ]; then
	stale=true
fi

findings=false
if [ ${#published[@]} -gt 0 ] || [ ${#due[@]} -gt 0 ] || [ "$stale" = true ]; then
	findings=true
fi

echo "The last research pass over Idira and the Gartner Magic Quadrant Leaders was recorded on **$last_pass** ($age days ago)."
echo
if [ ${#published[@]} -gt 0 ]; then
	echo "### Published since then"
	echo
	echo "These release notes did not exist at the last pass and do now:"
	echo
	printf '%s\n' "${published[@]}"
	echo
fi
if [ ${#due[@]} -gt 0 ]; then
	echo "### Due"
	echo
	printf '%s\n' "${due[@]}"
	echo
fi
if [ "$stale" = true ]; then
	echo "### Time for a pass"
	echo
	echo "It has been $age days, more than the $remind_after this repository allows itself. Idira's dated changes arrive as its monthly Platform Updates posts, which the indexes watch; its product pages say the rest, so read <https://www.paloaltonetworks.com/idira> and its blog."
	echo
fi
if [ ${#announced[@]} -gt 0 ]; then
	echo "### Announced, not yet published"
	echo
	echo "The page exists and still carries its vendor's coming-soon banner. Not a finding; it becomes one when the notes are real."
	echo
	printf '%s\n' "${announced[@]}"
	echo
fi
if [ ${#unchecked[@]} -gt 0 ]; then
	echo "### Could not be checked"
	echo
	echo "Neither published nor absent — the request did not get an answer either way. Not a finding."
	echo
	printf '%s\n' "${unchecked[@]}"
	echo
fi
if [ "$findings" = true ]; then
	cat <<'NEXT'
### What to do

1. Read what is listed, feature by feature, and check each candidate against the code before believing it is a gap.
2. Record the pass as the next tier in `docs/SERVER.md` (*Coverage vs. commercial PAM*), one row per gap. A row that gets built is a phase of `ROADMAP.md`.
3. Update `.github/vendor-watch.json`: remove the pages you read, add the next ones each vendor will publish, add each index entry you read to that index's `known`, and set `last_pass`. This issue is then closed by hand.
NEXT
else
	echo "Nothing new."
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
	echo "findings=$findings" >>"$GITHUB_OUTPUT"
fi
