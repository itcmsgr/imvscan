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
# Write DIR/SHA256SUMS for the release artifacts in DIR (*.deb, *.rpm, *.tar.gz, *.cdx.json, and
# BUILD-PROVENANCE-*.txt of a release), then the installer, and verify it. Fails when there is no artifact (an empty checksum file is not a result).
# First makes the copies with fixed download names (packaging/downloads.sh), so one list covers every
# name of the release. --variant: packages of the lifecycle tests, which get no such copy.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL
here=$(cd "$(dirname "$0")" && pwd)
variant=0
if [ "${1:-}" = --variant ]; then variant=1; shift; fi
d=${1:?usage: sums.sh [--variant] DIR}
[ "$variant" -eq 1 ] || "$here/downloads.sh" make "$d"
cd "$d"
set --
for f in *.deb *.rpm *.tar.gz *.cdx.json; do [ -f "$f" ] && set -- "$@" "$f"; done
[ $# -eq 0 ] || [ "$variant" -eq 1 ] || for f in BUILD-PROVENANCE-*.txt; do [ ! -f "$f" ] || set -- "$@" "$f"; done
[ $# -gt 0 ] || { echo "sums.sh: no artifacts in $d" >&2; exit 1; }
[ ! -f install.sh ] || set -- "$@" install.sh
sha256sum -- "$@" > SHA256SUMS
sha256sum -c --quiet SHA256SUMS
[ "$variant" -eq 1 ] || "$here/downloads.sh" check .
echo "sums.sh: SHA256SUMS lists $# artifact(s)"
