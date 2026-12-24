#!/usr/bin/env bash
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Regenerate or drift-check docs/{man,completions,reference,schemas} from the imvscan binary
# Implements: ADR-043
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="worktree,tmp"
#
# Assisted-by: Claude Code (Anthropic) — generation and drift-check tooling
# =============================================================================
# Generated documentation (ADR-043): man pages, completions, reference docs and JSON schemas.
#   gen-docs.sh generate BIN        rewrite docs/{man,completions,reference,schemas} from BIN
#   gen-docs.sh check BIN           regenerate into a temporary tree and fail on any difference
# BIN is the imvscan binary (`imvscan __generate --list` / `imvscan __generate <path>`); the manual pages of
# imvscan-update come from the program BIN-update beside it (`__generate`, `__generate <path>`). The programs
# only print, this script owns the file writes. The four directories hold generated files only.
set -euo pipefail
unset CDPATH

mode=${1:-}
bin=${2:-}
if [ -z "$mode" ] || [ ! -x "$bin" ] || [ ! -x "$bin-update" ]; then
  echo "usage: $0 generate|check <imvscan-binary>" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
DIRS=(man completions reference schemas)

render() { # $1 = output root
    local out=$1 rel
    for d in "${DIRS[@]}"; do mkdir -p "$out/$d"; done
    "$bin" __generate --list >"$out/.list"
    while IFS= read -r rel; do
        case "$rel" in man/* | completions/* | reference/* | schemas/*) ;; *) echo "unexpected artifact path: $rel" >&2; exit 1 ;; esac
        "$bin" __generate "$rel" >"$out/$rel"
    done <"$out/.list"
    "$bin-update" __generate >"$out/.list"
    while IFS= read -r rel; do
        case "$rel" in man/imvscan-update*.1) ;; *) echo "unexpected artifact path: $rel" >&2; exit 1 ;; esac
        "$bin-update" __generate "$rel" >"$out/$rel"
    done <"$out/.list"
    rm -f "$out/.list"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
render "$tmp"
case "$mode" in
generate)
    for d in "${DIRS[@]}"; do
        rm -rf "docs/$d"
        cp -R "$tmp/$d" "docs/$d"
    done
    echo "docs: regenerated $(find "$tmp" -type f | wc -l) files under docs/{$(IFS=,; echo "${DIRS[*]}")}"
    ;;
check)
    rc=0
    for d in "${DIRS[@]}"; do
        diff -ru "docs/$d" "$tmp/$d" || rc=1
    done
    if [ $rc -ne 0 ]; then
        echo "docs-check: generated documentation is out of date; run 'make docs' and commit the result" >&2
        exit 1
    fi
    echo "docs-check: OK ($(find "$tmp" -type f | wc -l) generated files match)"
    ;;
*) echo "usage: $0 generate|check <imvscan-binary>" >&2; exit 2 ;;
esac
