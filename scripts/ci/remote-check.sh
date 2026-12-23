#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Sync the tree to the build host, verify the tree identity and run a make target there
# Implements: ADR-025, R30
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="worktree,build-host"
#
# Assisted-by: Claude Code (Anthropic) — remote build tooling
# =============================================================================
# Sync the local tree to the authorized build host (user-level only) and run a make target there.
# Only the files listed by scripts/ci/tree-files.sh are sent: tracked files matching the allowlist
# scripts/ci/sync-allow.pathspec, minus scripts/ci/sync-deny.pathspec (default deny). Every other
# file under the remote src/ is deleted, except the protected build output (target/, evidence/).
# Fail-closed gates, each refusing before anything is sent:
#   1. host and make target are validated (no option injection, no shell metacharacters);
#   2. scripts/ci/sync-gate.py: list validity, no denied tracked file, no confidentiality marker in
#      any tracked file, fixture size cap; any error is a refusal;
#   3. the remote workspace ~/imvscan-build (env.sh, src/) exists and is not a symlink;
#   4. the tree identity (scripts/ci/tree-id.sh, contract t2) is computed locally and must be
#      identical on the build host before make runs.
# The build host is never hard-coded: set IMVSCAN_BUILD_HOST (an ssh destination or alias).
# Usage: scripts/ci/remote-check.sh [make-target]   (default: check-code)
#        IMVSCAN_SYNC_DRY_RUN=1 scripts/ci/remote-check.sh   (read-only: show what would change, run nothing)
set -eu
unset CDPATH
HOST=${IMVSCAN_BUILD_HOST:?set IMVSCAN_BUILD_HOST to the build host (ssh destination or alias)}
TARGET=${1:-check-code}
[ $# -le 1 ] || { echo "remote-check: usage: remote-check.sh [make-target]" >&2; exit 2; }
refuse() { echo "remote-check: $*; refusing" >&2; exit 2; }
case $HOST in
  -*|*[!A-Za-z0-9._@:-]*|'') refuse "invalid build host '$HOST'" ;;
esac
case $TARGET in
  -*|*[!a-z0-9-]*|'') refuse "invalid make target '$TARGET' (lower-case letters, digits and '-')" ;;
esac
cd "$(dirname "$0")/../.."
LC_ALL=C; export LC_ALL
T=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-sync.XXXXXX"); trap 'rm -rf "$T"' EXIT INT TERM
scripts/ci/tree-files.sh > "$T/files0" || refuse "tree-files.sh failed"
python3 -I scripts/ci/sync-gate.py "$T/files0" || refuse "transfer gate did not pass"
ssh -o BatchMode=yes -- "$HOST" 'B=$HOME/imvscan-build; test -d "$B" && test ! -L "$B" && test -f "$B/env.sh" && test -d "$B/src" && test ! -L "$B/src"' \
  || refuse "$HOST:~/imvscan-build is not an initialised build workspace (env.sh, src/)"
TID=$(scripts/ci/tree-id.sh) || refuse "tree identity could not be computed"
case $TID in t2-*[!0-9a-f]*|t2-) refuse "malformed tree identity '$TID'" ;; t2-*) ;; *) refuse "malformed tree identity '$TID'" ;; esac
[ ${#TID} -eq 19 ] || refuse "malformed tree identity '$TID'"
cp "$T/files0" .tree-files
echo "$TID" > .tree-id
{ tr '\0' '\n' < "$T/files0" | sed 's|^|+ /|'; printf '+ /.tree-files\n+ /.tree-id\n'; } > "$T/filter"
DRY=${IMVSCAN_SYNC_DRY_RUN:+--dry-run --itemize-changes}
echo "tree-id $TID -> $HOST:~/imvscan-build/src (make $TARGET; $(tr -cd '\0' < "$T/files0" | wc -c) files${DRY:+; DRY RUN})"
# shellcheck disable=SC2086  # option string or word list, split on purpose
rsync -a $DRY --delete --delete-excluded --prune-empty-dirs \
  --filter='P /target/' --filter='P /evidence/' \
  --filter=". $T/filter" --filter='+ */' --filter='- *' \
  -- ./ "$HOST:imvscan-build/src/"
[ -z "$DRY" ] || exit 0
# TID and TARGET are validated above ([a-z0-9-] only), so they are safe inside the remote command.
ssh -o BatchMode=yes -- "$HOST" ". ~/imvscan-build/env.sh && cd ~/imvscan-build/src && R=\$(scripts/ci/tree-id.sh) && if [ \"\$R\" != $TID ]; then echo \"remote-check: tree identity mismatch on the build host (local $TID, remote \$R); refusing\" >&2; exit 2; fi && make $TARGET"
