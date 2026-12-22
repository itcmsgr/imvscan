#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Write and verify SHA256SUMS for the built artifacts
# Implements: ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — artifact checksum writer
# =============================================================================
# Write DIR/SHA256SUMS for the release artifacts in DIR (*.deb, *.rpm, *.tar.gz), sorted, and
# verify it. Fails when there is no artifact (an empty checksum file is not a result).
set -eu
LC_ALL=C
export LC_ALL
d=${1:?usage: sums.sh DIR}
cd "$d"
set --
for f in *.deb *.rpm *.tar.gz *.cdx.json; do [ -f "$f" ] && set -- "$@" "$f"; done
[ $# -gt 0 ] || { echo "sums.sh: no artifacts in $d" >&2; exit 1; }
sha256sum -- "$@" > SHA256SUMS
sha256sum -c --quiet SHA256SUMS
echo "sums.sh: SHA256SUMS lists $# artifact(s)"
