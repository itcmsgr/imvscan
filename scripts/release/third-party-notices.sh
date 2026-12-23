#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Generate and check THIRD_PARTY_NOTICES.md and THIRD_PARTY_LICENSES.txt
# Implements: ADR-048
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — generator implementation
# =============================================================================
# Generate the two third-party files from Cargo.lock and packaging/licenses (never hand-edited).
#   scripts/release/third-party-notices.sh            [METADATA_JSON] > THIRD_PARTY_NOTICES.md
#   scripts/release/third-party-notices.sh --licenses [METADATA_JSON] > THIRD_PARTY_LICENSES.txt
#   scripts/release/third-party-notices.sh --check    both committed files are complete and current
# Without METADATA_JSON the inventory covers every supported target, default and all features.
# Rules and data sources: scripts/release/third-party-licenses.py.
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
case "${1:-}" in
    --licenses) shift; exec python3 -I scripts/release/third-party-licenses.py licenses "$@" ;;
    --check) exec python3 -I scripts/release/third-party-licenses.py check ;;
    *) exec python3 -I scripts/release/third-party-licenses.py notices "$@" ;;
esac
