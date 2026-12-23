#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Fail-closed deterministic identity (t2) of the allowlisted source tree
# Implements: ADR-028
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — tree-identity tooling
# =============================================================================
# Deterministic identity of the source tree: sha256 over the content of the files listed by
# scripts/ci/tree-files.sh (tracked files, minus the sync exclusions). In a git checkout the list is
# computed; on the build host (no .git) the list shipped by remote-check.sh (.tree-files) is used.
# Identity contract v2 (2026-12-13): output is "t2-" + 16 hex. v1 identities (16 hex, no prefix) hashed every
# file in the working tree, untracked files included; they stay valid in old evidence but are never
# comparable with v2 values.
# Fail-closed: the per-file hash manifest is built and validated first (every listed file hashed,
# one well-formed line per file); only then is the digest computed. Any failure exits 2 with no id.
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
LC_ALL=C; export LC_ALL
T=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-tree.XXXXXX"); trap 'rm -rf "$T"' EXIT INT TERM
fail() { echo "tree-id: $*; no identity computed" >&2; exit 2; }
if [ -e .git ]; then
  scripts/ci/tree-files.sh > "$T/list" || fail "tree-files.sh failed"
elif [ -f .tree-files ]; then
  cp .tree-files "$T/list"
else
  fail "no .git and no .tree-files; cannot determine the file set"
fi
[ -s "$T/list" ] || fail "empty file list"
sort -zcu "$T/list" 2>/dev/null || fail "file list is not sorted and unique"
n=$(tr -cd '\0' < "$T/list" | wc -c)
xargs -0 sha256sum -- < "$T/list" > "$T/manifest" || fail "hashing failed (unreadable or missing file)"
[ "$(wc -l < "$T/manifest")" -eq "$n" ] || fail "hash manifest has $(wc -l < "$T/manifest") lines for $n files"
! grep -qvE '^[0-9a-f]{64}  [^\\]' "$T/manifest" || fail "malformed hash manifest line"
d=$(sha256sum < "$T/manifest") || fail "digest failed"
d=$(printf '%s' "$d" | cut -c1-16)
case $d in *[!0-9a-f]*|'') fail "malformed digest" ;; esac
[ ${#d} -eq 16 ] || fail "malformed digest"
printf 't2-%s\n' "$d"
