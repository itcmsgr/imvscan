#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Explicit two-step purge of operational data: read-only plan, then apply with the plan digest
# Implements: ADR-018
#
# meta:type="module"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — plan-digest purge helper
# =============================================================================
# imvscan-purge-data: explicit, two-step deletion of iMVScan operational data (a package purge
# keeps data). Installed as /usr/libexec/imvscan/imvscan-purge-data; the generated
# IMV_* variables in front of this file come from packaging/manifest.toml (`purge = "explicit"`).
#
#   imvscan-purge-data --plan  [--config] [--root DIR]
#        read-only: lists exactly what would be deleted, with sizes, and prints a plan digest
#   imvscan-purge-data --apply --confirm DIGEST [--config] [--root DIR]
#        root only; refuses while imvscan runs or when anything changed since the plan
#
# --config also deletes /etc/imvscan with imvscan.toml, conf.d and secrets: no package removes the
# configuration that you wrote, and RPM has no purge phase, so this is the documented explicit
# purge for RPM. Run it BEFORE removing the package. Interim helper until the product command `imvscan purge-data` exists.
# shellcheck disable=SC2154  # IMV_* variables are generated in front of this file
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL

usage() {
    echo "usage: imvscan-purge-data --plan [--config] [--root DIR]" >&2
    echo "       imvscan-purge-data --apply --confirm DIGEST [--config] [--root DIR]" >&2
    exit 2
}

mode='' confirm='' config=0 R=''
while [ $# -gt 0 ]; do
    case $1 in
        --plan) mode=plan ;;
        --apply) mode=apply ;;
        --confirm) [ $# -ge 2 ] || usage; confirm=$2; shift ;;
        --config) config=1 ;;
        --root) [ $# -ge 2 ] || usage; R=${2%/}; shift ;;
        *) usage ;;
    esac
    shift
done
[ -n "$mode" ] || usage
if [ -n "$R" ]; then
    case $R in /*) ;; *) echo "imvscan-purge-data: --root needs an absolute path" >&2; exit 2 ;; esac
    [ -d "$R" ] || { echo "imvscan-purge-data: $R is not a directory" >&2; exit 2; }
fi

targets=$IMV_PURGE_DATA
[ "$config" -eq 1 ] && targets="$targets $IMV_PURGE_CONFIG"

# The plan: every entry below each existing target (type, size, path), sorted; the digest
# covers the exact list, so any change between --plan and --apply is detected.
listing() {
    for t in $targets; do
        p="$R$t"
        [ -e "$p" ] || [ -L "$p" ] || continue
        find "$p" -xdev -printf '%y %s %p\n'
    done | sort
}

plan=$(listing)
digest=$(printf '%s\n' "$plan" | sha256sum | cut -c1-16)

if [ "$mode" = plan ]; then
    if [ -z "$plan" ]; then
        echo "imvscan-purge-data: nothing to delete (no iMVScan data present)"
        echo "plan digest: $digest"
        exit 0
    fi
    echo "imvscan-purge-data: PLAN (read-only; nothing has been deleted)"
    for t in $targets; do
        p="$R$t"
        [ -e "$p" ] || continue
        n=$(find "$p" -xdev | wc -l)
        s=$(du -sk -x "$p" | cut -f1)
        printf '  delete %s  (%s entries, %s KiB)\n' "$p" "$n" "$s"
    done
    echo "plan digest: $digest"
    # The line is made to be copied into a shell of root: a root with other than plain characters stands below it.
    # The helper is in no directory of PATH, so the line names it with the path of this copy.
    shown=$R self=$(cd -- "$(dirname -- "$0")" && pwd)/imvscan-purge-data
    case $R in *[!A-Za-z0-9/._+,:@%=-]*) shown=ROOT ;; esac
    case $self in *[!A-Za-z0-9/._+,:@%=-]*) self=./imvscan-purge-data ;; esac
    echo "to delete exactly this: $self --apply --confirm $digest$([ "$config" -eq 1 ] && printf ' --config')${R:+ --root $shown}"
    [ "$shown" = "$R" ] || printf 'ROOT: %s\n' "$(printf %s "$R" | tr '\001-\037\177' '?')"
    exit 0
fi

# apply
[ -n "$confirm" ] || { echo "imvscan-purge-data: --apply needs --confirm <plan digest> (run --plan first)" >&2; exit 2; }
if [ -z "$R" ] && [ "$(id -u)" -ne 0 ]; then
    echo "imvscan-purge-data: --apply must run as root" >&2
    exit 3
fi
for p in /proc/[0-9]*; do
    e=$(readlink "$p/exe" 2>/dev/null || true)
    case $e in
        "$R$IMV_BIN" | "$R$IMV_BIN (deleted)" | "$R$IMV_BIN_UPDATE" | "$R$IMV_BIN_UPDATE (deleted)")
            echo "imvscan-purge-data: refused: imvscan is running (pid ${p#/proc/}); nothing was deleted" >&2
            exit 3 ;;
    esac
done
if [ "$confirm" != "$digest" ]; then
    echo "imvscan-purge-data: refused: the data changed since the plan (plan $confirm, now $digest); run --plan again. Nothing was deleted." >&2
    exit 3
fi
for t in $targets; do
    p="$R$t"
    [ -e "$p" ] || [ -L "$p" ] || continue
    rm -rf --one-file-system -- "$p"
    echo "imvscan-purge-data: deleted $p"
done
if command -v logger >/dev/null 2>&1; then logger -t imvscan-purge-data "deleted iMVScan data (plan $digest)" || true; fi
echo "imvscan-purge-data: done (plan $digest)"