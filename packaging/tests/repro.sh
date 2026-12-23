#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Reproducibility: two builds of one commit in different directories compared byte for byte
# Implements: ADR-028
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — two-build comparison
# Assisted-by: Claude Code (Anthropic) — SBOM compared, empty comparison fails
# =============================================================================
# Reproducibility: build the same commit twice in two different directories (different paths
# and target directories, and an own empty compiler cache: with a shared one the second build takes
# compiled parts of the first and hides differences) and compare every artifact byte for byte. Differences are reported per
# artifact with the first differing members; they are findings, not silently accepted.
#
#   repro.sh [--commit REV] [--keep DIR]      (needs cargo, cargo-zigbuild and zig)
#   repro.sh --compare DIR_A DIR_B            (compare two existing build outputs)
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=reproducibility
export LC_ALL=C

compare() { # A B
    t_case compare
    n=0
    for f in "$1"/*.deb "$1"/*.tar.gz "$1"/*.rpm "$1"/*.cdx.json "$1"/install.sh "$1"/rpm-input/imvscan.spec "$1"/rpm-input/stage.tar; do
        [ -f "$f" ] || continue
        rel=${f#"$1"/}
        n=$((n + 1))
        g=$2/$rel
        if [ ! -f "$g" ]; then t_fail "$rel missing in the second build"; continue; fi
        if cmp -s "$f" "$g"; then
            t_pass "$rel byte-identical ($(sha256sum < "$f" | cut -c1-16))"
        else
            why=$(diff_detail "$f" "$g")
            t_fail "$rel differs: $why"
        fi
    done
    [ "$n" -gt 0 ] || t_fail "no artifact found in $1 (nothing compared is not a pass)"
}
diff_detail() {
    d=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-repro.XXXXXX")
    mkdir -p "$d/1" "$d/2"
    case $1 in
        *.deb) dpkg-deb -R "$1" "$d/1" 2>/dev/null; dpkg-deb -R "$2" "$d/2" 2>/dev/null ;;
        *.tar.gz | *.tar) tar -xf "$1" -C "$d/1" 2>/dev/null; tar -xf "$2" -C "$d/2" 2>/dev/null ;;
        *) rm -rf "$d"; echo "content"; return ;;
    esac
    r=$(diff -rq "$d/1" "$d/2" 2>&1 | sed "s#$d/[12]/##g" | head -n 3 | tr '\n' ';')
    rm -rf "$d"
    echo "${r:-same file contents; archive metadata differs}"
}

if [ "${1:-}" = --compare ]; then
    compare "$2" "$3"
    t_summary
    exit $?
fi
rev=HEAD keep=''
while [ $# -gt 0 ]; do
    case $1 in --commit) rev=$2; shift ;; --keep) keep=$2; shift ;; *) echo "repro.sh: unknown argument $1" >&2; exit 2 ;; esac
    shift
done
t_case build-twice
if ! command -v cargo-zigbuild >/dev/null 2>&1; then t_notexec_required "cargo-zigbuild not installed"; t_summary; exit $?; fi
W=${keep:-$(mktemp -d "${TMPDIR:-/tmp}/imvscan-repro.XXXXXX")}
mkdir -p "$W"
for x in a b; do
    rm -rf "$W/src-$x"
    git -C "$repo" worktree add --detach "$W/src-$x" "$rev" > /dev/null 2>&1 || git clone -q "$repo" "$W/src-$x"
    git -C "$W/src-$x" checkout -q --detach "$rev"
    rc=0
    mkdir -p "$W/cache-$x"
    (cd "$W/src-$x" && export XDG_CACHE_HOME="$W/cache-$x" ZIG_GLOBAL_CACHE_DIR="$W/cache-$x/zig" CARGO_ZIGBUILD_CACHE_DIR="$W/cache-$x/cargo-zigbuild" &&
        CARGO_TARGET_DIR=$W/target-$x timeout 3600 packaging/build.sh --build --out "$W/out-$x") > "$W/build-$x.log" 2>&1 || rc=$?
    check_rc "build $x of $(git -C "$W/src-$x" rev-parse --short HEAD) in $W/src-$x" 0 "$rc"
done
compare "$W/out-a" "$W/out-b"
for x in a b; do git -C "$repo" worktree remove --force "$W/src-$x" > /dev/null 2>&1 || true; done
[ -n "$keep" ] || rm -rf "$W"
t_summary
