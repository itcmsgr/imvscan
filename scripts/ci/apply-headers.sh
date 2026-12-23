#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Insert or update managed header blocks from docs/development/headers.toml (idempotent)
# Implements: ADR-052
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="worktree"
#
# Assisted-by: Claude Code (Anthropic) — header writer implementation and idempotence testing
# =============================================================================
# Insert or update managed header blocks from docs/development/headers.toml. Idempotent: a second
# run changes nothing. Existing module docs, usage comments and shebangs are preserved; a legacy
# single SPDX line at the top is absorbed into the block.
#
#   scripts/ci/apply-headers.sh PATH...           update the named files/directories
#   scripts/ci/apply-headers.sh --check PATH...   report what would change, exit 1 if anything would
# There is deliberately no whole-tree default: name what you mean to change.
set -eu
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
exec python3 -I "$here/headers.py" apply "$@"
