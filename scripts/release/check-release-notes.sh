#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Release-notes gate: Development & Acknowledgements section, AI disclosure, no endorsement claim
# Implements: ADR-052
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — gate implementation and negative tests
# Assisted-by: ChatGPT (OpenAI) — release acknowledgement policy design
# =============================================================================
# Release-notes attribution check (ADR-052): `scripts/release/check-release-notes.sh FILE`.
# Requires a "Development & Acknowledgements" section that names the human owner and release
# authority, lists AI assistance with specific contributions (or states none), carries the
# non-endorsement statement, and contains no endorsement/certification claim. Template placeholders
# (`<UPPER_CASE>`, `TODO`) must be filled in.
set -eu
f=${1:?usage: $0 RELEASE_NOTES.md}
[ -r "$f" ] || { echo "check-release-notes: cannot read $f" >&2; exit 2; }
fail=0
err() { echo "check-release-notes: $*" >&2; fail=1; }

sec=$(awk '/^#+[[:space:]]*Development (&|and) Acknowledgements/{p=1; lvl=index($0," "); print; next}
           p && /^#+[[:space:]]/ { if (index($0," ") <= lvl) exit } p' "$f")
[ -n "$sec" ] || { err "missing '## Development & Acknowledgements' section"; exit 1; }
printf '%s\n' "$sec" | grep -q 'Antonios Voulvoulis / ITCMS' || err "owner 'Antonios Voulvoulis / ITCMS' not named"
printf '%s\n' "$sec" | grep -qi 'release authority' || err "release authority not stated"
printf '%s\n' "$sec" | grep -qiE 'AI (Engineering )?Assistance' || err "AI assistance subsection missing (state 'none' if no AI was used)"
printf '%s\n' "$sec" | grep -qiE 'does not imply (authorship|.*endorsement)' || err "non-endorsement statement missing"
printf '%s\n' "$sec" | grep -qE 'MPL-2\.0' || err "licence (MPL-2.0) not stated"
if printf '%s\n' "$sec" | grep -viE 'does not imply|not imply|no .*endorse|not .*endorse' | grep -qiE 'endorsed by|certified by|approved by (openai|anthropic|google)|validated by (openai|anthropic)'; then
    err "endorsement/certification claim found"
fi
if grep -qE '<[A-Z][A-Z0-9_ -]*>|TODO|TBD' "$f"; then
    err "unfilled template placeholders (<...>, TODO, TBD)"
fi
[ "$fail" -eq 0 ] && echo "check-release-notes: OK ($f)"
exit $fail
