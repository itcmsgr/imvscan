#!/usr/bin/env bash
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Owner-only interactive DCO sign-off of an unpublished range: messages only, trees and merge topology verified identical
# Implements: ADR-055
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="worktree"
#
# Assisted-by: Claude Code (Anthropic) — sign-off tool implementation and throwaway-repository test
# =============================================================================
# DCO sign-off of an unpublished commit range by the responsible human (ADR-055).
#
# For the OWNER ONLY, run by hand in an interactive terminal. An AI agent must never run it:
# a sign-off is the human's personal certification (Developer Certificate of Origin 1.1) that
# they reviewed the commits and have the right to submit them.
#
# What it does: adds `Signed-off-by: <git user.name> <git user.email>` to every commit message
# in BASE..BRANCH that lacks it. It changes MESSAGES ONLY. Every tree and the commit
# topology (including merge commits and their conflict resolutions) are verified identical
# afterwards. This is why it does not use `git rebase --signoff`, which would linearize
# merges or redo them.
# Safety:
# - refuses without a TTY;
# - requires your typed confirmation;
# - requires your identity to equal the commit author of every commit;
# - writes a local backup bundle and an old/new mapping before changing anything;
# - never pushes.
#
# Usage: scripts/release/owner-signoff.sh [BASE] [BRANCH]   (defaults: root commit, master)
set -euo pipefail
unset CDPATH
cd "$(git rev-parse --show-toplevel)"
BRANCH=${2:-master}
BASE=${1:-$(git rev-list --max-parents=0 "$BRANCH" | tail -n 1)}

if [ ! -t 0 ] || [ ! -t 1 ]; then
  echo "owner-signoff: refusing: must be run by the owner in an interactive terminal" >&2
  exit 3
fi
if [ -n "$(git status --porcelain)" ]; then
  echo "owner-signoff: refusing: working tree not clean" >&2
  exit 3
fi
NAME=$(git config user.name || true)
EMAIL=$(git config user.email || true)
if [ -z "$NAME" ] || [ -z "$EMAIL" ]; then
  echo "owner-signoff: set git user.name and user.email to your own identity first" >&2
  exit 3
fi
if grep -qiE 'claude|anthropic|chatgpt|openai|copilot|noreply@' <<< "$NAME $EMAIL"; then
  echo "owner-signoff: refusing: the configured identity looks like an AI or no-reply identity" >&2
  exit 3
fi
ID="$NAME <$EMAIL>"
mapfile -t COMMITS < <(git rev-list --reverse "$BASE..$BRANCH")
[ "${#COMMITS[@]}" -gt 0 ] || { echo "owner-signoff: no commits in $BASE..$BRANCH"; exit 0; }
others=$(git log --format='%an <%ae>' "$BASE..$BRANCH" | sort -u | grep -vxF "$ID" || true)
if [ -n "$others" ]; then
  echo "owner-signoff: refusing: commits authored by another identity (each author signs their own):" >&2
  printf '  %s\n' "$others" >&2
  exit 3
fi

echo "Commits to be signed off as: $ID"
git log --reverse --format='  %h %s' "$BASE..$BRANCH"
echo
echo "By signing off you certify the Developer Certificate of Origin 1.1 for each commit above"
echo "(https://developercertificate.org/) after your own review."
read -r -p "Type exactly 'I certify' followed by your name ($NAME): " answer
if [ "$answer" != "I certify $NAME" ]; then
  echo "owner-signoff: not confirmed; nothing changed" >&2
  exit 1
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$(git rev-parse --git-common-dir)/signoff-$STAMP"
mkdir -p "$OUT"
git bundle create "$OUT/before-signoff.bundle" --all >/dev/null 2>&1
git bundle verify "$OUT/before-signoff.bundle" >/dev/null 2>&1
git for-each-ref --format='%(objectname) %(refname)' > "$OUT/old-refs.txt"
for c in "${COMMITS[@]}"; do echo "$c $(git rev-parse "$c^{tree}")"; done > "$OUT/old-commits-trees.txt"

export SIGNOFF_TRAILER="Signed-off-by: $ID"
FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch -f \
  --msg-filter 'git interpret-trailers --if-exists doNothing --trailer "$SIGNOFF_TRAILER"' \
  --tag-name-filter cat -- "$BASE..$BRANCH" >/dev/null

# Verification: identical trees and topology, sign-off present everywhere.
mapfile -t NEW < <(git rev-list --reverse "$BASE..$BRANCH")
[ "${#NEW[@]}" -eq "${#COMMITS[@]}" ] || { echo "owner-signoff: commit count changed; restore from $OUT" >&2; exit 4; }
: > "$OUT/commit-mapping.txt"
for i in "${!COMMITS[@]}"; do
  o=${COMMITS[$i]} n=${NEW[$i]}
  if [ "$(git rev-parse "$o^{tree}")" != "$(git rev-parse "$n^{tree}")" ]; then
    echo "owner-signoff: TREE CHANGED for $o; restore from $OUT/before-signoff.bundle" >&2
    exit 4
  fi
  if [ "$(git rev-list --parents -n1 "$o" | wc -w)" != "$(git rev-list --parents -n1 "$n" | wc -w)" ]; then
    echo "owner-signoff: TOPOLOGY CHANGED for $o; restore from $OUT/before-signoff.bundle" >&2
    exit 4
  fi
  echo "$o $n" >> "$OUT/commit-mapping.txt"
done
git for-each-ref --format='%(refname)' refs/original | xargs -r -n1 git update-ref -d
scripts/ci/check-attribution.sh --require-signoff "$BASE..$BRANCH"
echo "owner-signoff: OK. ${#NEW[@]} commits signed off; trees and topology identical."
echo "Backup and mapping: $OUT. Nothing was pushed."
