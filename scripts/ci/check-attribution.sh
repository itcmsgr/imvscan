#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Commit attribution gate: Assisted-by trailers required, AI Co-Authored-By rejected
# Implements: ADR-052
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — gate implementation and negative tests
# Assisted-by: ChatGPT (OpenAI) — attribution and release-governance policy design
# =============================================================================
# Commit attribution policy check (ADR-052, AI_ASSISTED_DEVELOPMENT.md).
#
#   scripts/ci/check-attribution.sh [--require-signoff] [RANGE]
#                                  validate every non-merge commit in RANGE
#                                  (default: ${ATTRIBUTION_BASE:-<root commit>}..HEAD); a range
#                                  without such a commit is refused, because nothing was checked
#   scripts/ci/check-attribution.sh --message FILE validate one commit message (commit-msg hook)
#
# Rules
#  1. At least one trailer line `Assisted-by: none` or `Assisted-by: <tool> (<specific contribution>)`.
#     Every Assisted-by line must have that shape (one tool per line).
#  2. No `Co-Authored-By:` trailer naming an AI tool or provider (case-insensitive patterns below).
#     Human Co-Authored-By trailers are allowed.
#  3. Automated commits (author matching AUTOMATION_AUTHORS) must carry `Assisted-by: none`.
#  4. DCO (owner decision 2026-12-06): a `Signed-off-by:` line is a human Developer Certificate of
#     Origin declaration. It may never name an AI tool or provider (always checked). With
#     --require-signoff (CI and pre-push), every commit must carry a Signed-off-by equal to its
#     author identity. AI agents never add sign-offs; the responsible human adds them at review
#     time (e.g. `git commit -s`, or scripts/release/owner-signoff.sh on unpublished commits).
# The root commit (created by GitHub, LICENSE only) predates the policy. Unpublished pre-policy
# commits were corrected once before first publication (owner exception 2026-12-06); published
# history is never rewritten.
# The check validates metadata structure only; whether a declared contribution is accurate is a
# human review responsibility.
set -eu

AI_PATTERN=${AI_COAUTHOR_PATTERN:-'claude|anthropic|chatgpt|openai|gpt-[0-9]|codex|copilot|gemini|bard|deepmind|llama|mistral|noreply@anthropic\.com|noreply@openai\.com'}
AUTOMATION_AUTHORS=${AUTOMATION_AUTHORS:-'dependabot\[bot\]|renovate\[bot\]|github-actions\[bot\]'}
ASSIST_RE='^Assisted-by: (none|[^()]+ \([^()]+\))[[:space:]]*$'

# check_msg <label> <message-file> [author] → prints problems, returns 1 if any
check_msg() {
    label=$1 file=$2 author=${3:-}
    bad=0
    n=$(grep -c '^Assisted-by:' "$file" || true)
    if [ "$n" -eq 0 ]; then
        echo "$label: missing trailer 'Assisted-by: <tool> (<specific contribution>)' or 'Assisted-by: none'" >&2
        bad=1
    fi
    if grep '^Assisted-by:' "$file" | grep -qvE "$ASSIST_RE"; then
        echo "$label: malformed Assisted-by line(s) (one tool per line, contribution in parentheses):" >&2
        grep '^Assisted-by:' "$file" | grep -vE "$ASSIST_RE" | sed 's/^/    /' >&2
        bad=1
    fi
    if grep -iE '^Co-Authored-By:' "$file" | grep -qiE "$AI_PATTERN"; then
        echo "$label: AI Co-Authored-By trailer is not allowed (authorship claim); disclose with Assisted-by instead:" >&2
        grep -iE '^Co-Authored-By:' "$file" | grep -iE "$AI_PATTERN" | sed 's/^/    /' >&2
        bad=1
    fi
    if grep -iE '^Signed-off-by:' "$file" | grep -qiE "$AI_PATTERN"; then
        echo "$label: Signed-off-by is a human DCO declaration; an AI tool or provider may not sign off:" >&2
        grep -iE '^Signed-off-by:' "$file" | grep -iE "$AI_PATTERN" | sed 's/^/    /' >&2
        bad=1
    fi
    if [ "$REQUIRE_SIGNOFF" = 1 ] && [ -n "$author" ] && ! grep -qxF "Signed-off-by: $author" "$file"; then
        echo "$label: missing human DCO sign-off 'Signed-off-by: $author' (added by the responsible person, never by an AI agent)" >&2
        bad=1
    fi
    if [ -n "$author" ] && printf '%s\n' "$author" | grep -qE "$AUTOMATION_AUTHORS"; then
        if ! grep -qE '^Assisted-by: none[[:space:]]*$' "$file"; then
            echo "$label: automated commit by '$author' must carry 'Assisted-by: none'" >&2
            bad=1
        fi
    fi
    return $bad
}

REQUIRE_SIGNOFF=${REQUIRE_SIGNOFF:-0}
if [ "${1:-}" = "--require-signoff" ]; then
    REQUIRE_SIGNOFF=1
    shift
fi

if [ "${1:-}" = "--message" ]; then
    [ -n "${2:-}" ] || { echo "usage: $0 --message FILE" >&2; exit 2; }
    # Ignore comment lines git strips from the final message.
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    grep -v '^#' "$2" > "$tmp" || true
    check_msg "commit message" "$tmp" && exit 0
    exit 1
fi

if [ -n "${1:-}" ]; then
    range=$1
elif [ -n "${ATTRIBUTION_BASE:-}" ]; then
    range=$ATTRIBUTION_BASE..HEAD
else
    # Without a pipe here: it would hide an error of git, and the range would become empty.
    roots=$(git rev-list --max-parents=0 HEAD) || { echo "check-attribution: git cannot read the history" >&2; exit 2; }
    range=$(printf '%s\n' "$roots" | tail -n 1)..HEAD
fi
commits=$(git rev-list --no-merges "$range") || { echo "check-attribution: invalid range '$range'" >&2; exit 2; }
[ -n "$commits" ] || { echo "check-attribution: no commit to check in '$range'" >&2; exit 2; }
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
fail=0 count=0
for c in $commits; do
    count=$((count + 1))
    git log -1 --format=%B "$c" > "$tmp"
    author=$(git log -1 --format='%an <%ae>' "$c")
    check_msg "$(git log -1 --format='%h %s' "$c")" "$tmp" "$author" || fail=1
done
if [ "$fail" -ne 0 ]; then
    echo "check-attribution: FAILED (range $range). Policy: AI_ASSISTED_DEVELOPMENT.md" >&2
    exit 1
fi
echo "check-attribution: OK ($count commit(s) in $range)"
