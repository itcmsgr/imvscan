#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: List the files that form the source tree identity and the build-host sync set (NUL-separated)
# Implements: ADR-025, ADR-028
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — tracked-only sync and tree-identity file list
# =============================================================================
# Output: NUL-separated, sorted, unique paths of tracked files (index; working-tree content is what
# gets hashed and sent) that match scripts/ci/sync-allow.pathspec (default deny) and match neither
# scripts/ci/sync-deny.pathspec nor the optional local, untracked .git/info/sync-deny.pathspec.
# The deny patterns are git exclude pathspecs in the same git call, so no allow line can override
# them. Untracked files are never listed: `git add` (or `git add -N`) new files before a remote check.
# Fail-closed: exit 2 if a pattern file is missing, the selection is empty, or a selected path is
# not an existing regular file (deleted in the working tree, symlink, directory).
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
LC_ALL=C; export LC_ALL
ALLOW=scripts/ci/sync-allow.pathspec
DENY=scripts/ci/sync-deny.pathspec
GITDIR=$(git rev-parse --git-common-dir)
for f in "$ALLOW" "$DENY"; do
  [ -f "$f" ] || { echo "tree-files: missing $f" >&2; exit 2; }
done

# add_patterns <magic> <file>: write one pathspec per pattern line of <file> (comments and blank
# lines skipped) to $T/spec; the spec lines become the arguments of a single git ls-files call.
T=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-tree-files.XXXXXX"); trap 'rm -rf "$T"' EXIT INT TERM
: > "$T/spec"
add_patterns() {
  [ -f "$2" ] || return 0
  while IFS= read -r l || [ -n "$l" ]; do
    case $l in ''|'#'*|'!'*) continue ;; esac
    printf ':(%s)%s\n' "$1" "$l" >> "$T/spec"
  done < "$2"
}
add_patterns top,glob "$ALLOW"
add_patterns exclude,top,glob "$DENY"
add_patterns exclude,top,glob "$GITDIR/info/sync-deny.pathspec"
set --
while IFS= read -r l; do set -- "$@" "$l"; done < "$T/spec"
git ls-files -z --cached --full-name -- "$@" > "$T/raw"
# Exceptions of the tracked deny list ("!path"); the local deny list still applies to them.
sed -n 's/^!//p' "$DENY" > "$T/except"
if [ -s "$T/except" ]; then
  : > "$T/spec"
  add_patterns top,glob "$T/except"
  add_patterns exclude,top,glob "$GITDIR/info/sync-deny.pathspec"
  set --
  while IFS= read -r l; do set -- "$@" "$l"; done < "$T/spec"
  git ls-files -z --cached --full-name -- "$@" >> "$T/raw"
fi
if [ "$(tr -cd '\n' < "$T/raw" | wc -c)" -ne 0 ]; then
  echo "tree-files: a selected path contains a newline; refusing" >&2; exit 2
fi
tr '\0' '\n' < "$T/raw" | sort -u > "$T/list"
[ -s "$T/list" ] || { echo "tree-files: empty selection" >&2; exit 2; }
bad=0
while IFS= read -r f; do
  if [ ! -f "$f" ] || [ -L "$f" ]; then echo "tree-files: not a regular file in the working tree: $f" >&2; bad=1; fi
done < "$T/list"
[ "$bad" -eq 0 ] || exit 2
tr '\n' '\0' < "$T/list"
