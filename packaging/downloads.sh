#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Copies of the release files with fixed download names, and the check that they are identical and listed
# Implements: ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — fixed download names, check and negative tests
# =============================================================================
# Make the copies with fixed download names (packaging/downloads.tsv) and prove that they are the
# release files.
#
#   downloads.sh make DIR                 copy each versioned file in DIR to its fixed name
#   downloads.sh check [--complete] DIR   every versioned file has its copy, byte-identical, and
#                                         SHA256SUMS lists both names with one digest
#   downloads.sh self-test                the check accepts a good directory and refuses each fault
#
# The RPM is built after the DEB and the archive, so a kind that is not there yet is accepted;
# --complete also requires every kind (a release). packaging/sums.sh runs make and check.
# Exit: 0 correct, 1 a rule is broken, 2 usage or no list.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL
here=$(cd "$(dirname "$0")" && pwd)
LIST=$here/downloads.tsv
tab=$(printf '\t')

bad=0
problem() { echo "downloads.sh: $*" >&2; bad=1; }

# each FUNCTION: call FUNCTION with the fixed and the versioned name of every row; needs one row at least
each() {
    rows=0
    while IFS=$tab read -r fixed versioned; do
        case $fixed in '' | '#'*) continue ;; esac
        [ -n "$versioned" ] || { echo "downloads.sh: $fixed has no versioned name in $LIST" >&2; exit 2; }
        rows=$((rows + 1))
        "$1" "$fixed" "$versioned"
    done < "$LIST"
    [ "$rows" -gt 0 ] || { echo "downloads.sh: no name in $LIST" >&2; exit 2; }
}

# find_source VERSIONED: number of matching files in n, the last one in src
find_source() {
    n=0 src=''
    pattern=$(printf '%s\n' "$1" | sed 's/@VERSION@/*/')
    # shellcheck disable=SC2231  # the pattern is meant to expand
    for f in "$dir"/$pattern; do
        [ -f "$f" ] || continue
        n=$((n + 1)) src=$f
    done
    [ "$n" -le 1 ] || problem "$n files match $pattern; a release directory holds one version"
}

make_one() {
    find_source "$2"
    # A copy without its versioned file is left from another build.
    [ "$n" -ne 0 ] || rm -f -- "$dir/$1"
    [ "$n" -eq 1 ] || return 0
    cp -- "$src" "$dir/.$1.new"
    chmod 0644 "$dir/.$1.new"
    mv -- "$dir/.$1.new" "$dir/$1"
}

# listed NAME: the digest of NAME, when SHA256SUMS has exactly one entry for it
listed() {
    awk -v f="$1" '$2 == f || $2 == "*" f {n++; s = $1} END {if (n == 1 && length(s) == 64) print s}' "$dir/SHA256SUMS"
}

check_one() {
    find_source "$2"
    if [ "$n" -eq 0 ]; then
        [ ! -e "$dir/$1" ] || problem "$1 has no versioned file"
        [ "$complete" -eq 0 ] || problem "no file for $1 ($2)"
    fi
    [ "$n" -eq 1 ] || return 0
    found=$((found + 1))
    if [ ! -f "$dir/$1" ] || [ -L "$dir/$1" ]; then problem "$1 is missing (copy of ${src##*/})"; return 0; fi
    cmp -s -- "$src" "$dir/$1" || problem "$1 differs from ${src##*/}"
    a=$(listed "$1") b=$(listed "${src##*/}")
    [ -n "$a" ] || problem "$1 has no single entry in SHA256SUMS"
    [ -n "$b" ] || problem "${src##*/} has no single entry in SHA256SUMS"
    [ "$a" = "$b" ] || problem "SHA256SUMS gives $1 and ${src##*/} different digests"
    [ "$a" = "$(sha256sum < "$dir/$1" | cut -d' ' -f1)" ] || problem "$1 does not match SHA256SUMS"
}

run_check() { # DIR; complete is set
    dir=$1 bad=0 found=0
    [ -f "$dir/SHA256SUMS" ] || { problem "no SHA256SUMS in $dir"; return 1; }
    each check_one
    [ "$found" -gt 0 ] || problem "no release file in $dir (nothing checked is not a pass)"
    [ "$bad" -eq 0 ] || return 1
    echo "downloads.sh: OK, $found of $rows fixed names are copies of their release files and listed"
}

# --- self-test --------------------------------------------------------------------------------
self_test() {
    W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-downloads.XXXXXX")
    trap 'rm -rf "$W"' EXIT INT TERM
    ok=0 failed=0
    # A release directory from sums.sh itself, so that the test also covers how the copies are made.
    mkdir "$W/base"
    echo deb > "$W/base/imvscan_9.8.7_amd64.deb"
    echo rpm > "$W/base/imvscan-9.8.7-1.x86_64.rpm"
    echo tgz > "$W/base/imvscan-9.8.7-x86_64-linux-musl.tar.gz"
    echo old > "$W/base/imvscan-amd64.deb"
    "$here/sums.sh" "$W/base" > "$W/out" 2>&1 || { cat "$W/out"; return 1; }
    # expect NAME RC REASON MUTATION [--complete]: the mutation is shell text run in a copy
    expect() {
        rm -rf "$W/d"
        cp -R "$W/base" "$W/d"
        (cd "$W/d" && sh -euc "$4")
        rc=0
        # shellcheck disable=SC2086  # no option or one option
        sh "$here/downloads.sh" check ${5:-} "$W/d" > "$W/out" 2>&1 || rc=$?
        if [ "$rc" -eq "$2" ] && grep -q -e "$3" "$W/out"; then ok=$((ok + 1)); return 0; fi
        echo "self-test: FAIL, $1 (exit $rc)"
        cat "$W/out"
        failed=$((failed + 1))
    }
    sums='sha256sum imvscan* > SHA256SUMS'
    expect "a complete release" 0 'OK, 3 of 3' : --complete
    expect "no RPM yet" 0 'OK, 2 of 3' 'rm imvscan*rpm; sed -i /rpm/d SHA256SUMS'
    expect "no RPM in a release" 1 'no file for imvscan-x86_64.rpm' 'rm imvscan*rpm; sed -i /rpm/d SHA256SUMS' --complete
    for f in imvscan-amd64.deb imvscan-x86_64.rpm imvscan-linux-x86_64.tar.gz; do
        expect "$f missing" 1 "$f is missing" "rm $f; $sums"
        expect "$f differs" 1 "$f differs from" "echo x >> $f; $sums"
        expect "$f not listed" 1 "$f has no single entry" "sed -i '/ $f\$/d' SHA256SUMS"
    done
    expect "a link instead of a copy" 1 'imvscan-amd64.deb is missing' 'ln -sf imvscan_9.8.7_amd64.deb imvscan-amd64.deb'
    expect "listed twice" 1 'imvscan-amd64.deb has no single entry' 'grep " imvscan-amd64" SHA256SUMS > x; cat x >> SHA256SUMS'
    expect "listed with another digest" 1 'different digests' 'sed -i "/ imvscan-amd64/s/^......../00000000/" SHA256SUMS'
    expect "versioned file not listed" 1 'imvscan_9.8.7_amd64.deb has no single entry' 'sed -i "/ imvscan_/d" SHA256SUMS'
    expect "a changed pair with an old list" 1 'does not match SHA256SUMS' 'echo x | tee imvscan_9.8.7_amd64.deb > imvscan-amd64.deb'
    expect "a copy without its versioned file" 1 'has no versioned file' 'rm imvscan_*.deb'
    expect "two versions" 1 '2 files match' 'cp imvscan_9.8.7_amd64.deb imvscan_9.8.8_amd64.deb'
    expect "an empty directory" 1 'nothing checked' 'rm imvscan*; : > SHA256SUMS'
    expect "no checksum list" 1 'no SHA256SUMS' 'rm SHA256SUMS'
    # Packages of the lifecycle tests are no release files and get no fixed name.
    rm -f "$W"/base/imvscan-amd64.deb "$W"/base/imvscan-x86_64.rpm "$W"/base/imvscan-linux-x86_64.tar.gz
    "$here/sums.sh" --variant "$W/base" > "$W/out" 2>&1 || failed=$((failed + 1))
    if [ "$(wc -l < "$W/base/SHA256SUMS")" -eq 3 ] && [ ! -e "$W/base/imvscan-amd64.deb" ]; then ok=$((ok + 1)); else echo "self-test: FAIL, a test variant got fixed names"; failed=$((failed + 1)); fi
    # An empty list is an error, not a pass.
    grep '^#' "$LIST" > "$W/empty.tsv"
    rc=0
    (LIST=$W/empty.tsv dir=$W/base complete=0 found=0; each check_one) > "$W/out" 2>&1 || rc=$?
    if [ "$rc" -eq 2 ]; then ok=$((ok + 1)); else echo "self-test: FAIL, an empty list was accepted"; failed=$((failed + 1)); fi
    echo "downloads.sh self-test: $ok passed, $failed failed"
    [ "$failed" -eq 0 ] && [ "$ok" -eq 23 ]
}

usage() { echo "usage: downloads.sh make DIR | check [--complete] DIR | self-test" >&2; exit 2; }
mode=${1:-}
[ $# -eq 0 ] || shift
complete=0
case $mode in
    make)
        { [ $# -eq 1 ] && [ -d "$1" ]; } || usage
        dir=$1
        each make_one
        exit "$bad" ;;
    check)
        if [ "${1:-}" = --complete ]; then complete=1; shift; fi
        { [ $# -eq 1 ] && [ -d "$1" ]; } || usage
        run_check "$1" ;;
    self-test) self_test ;;
    *) usage ;;
esac
