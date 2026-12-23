#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: File header gate: SPDX, ownership, controlled meta vocabularies and Assisted-by syntax
# Implements: ADR-052
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — gate implementation and self-test
# =============================================================================
# File header gate (HEADER_POLICY.md). Strict by default: exits 1 on any violation, and on any
# missing header inside the enforced scope ([policy].enforce in docs/development/headers.toml).
#
#   scripts/ci/check-headers.sh [PATH...]          strict (default)
#   scripts/ci/check-headers.sh --all [PATH...]    strict, every governed file enforced
#   scripts/ci/check-headers.sh --report [PATH...] list every gap and owner-confirmable credit, exit 0
#   scripts/ci/check-headers.sh --exemptions FILE  extra exemptions (one glob per line, '#' comments)
#   scripts/ci/check-headers.sh --self-test        prove every rule can fail (falsifiability)
# Exit: 0 ok · 1 violations · 2 usage or manifest error.
set -eu
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
if [ "${1:-}" = "--self-test" ]; then
    exec python3 -I "$here/headers.py" self-test
fi
exec python3 -I "$here/headers.py" check "$@"
