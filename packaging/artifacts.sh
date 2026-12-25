#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: List of every file that a CI job hands on, and the check of the next job against the digest of that list
# Implements: ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — artifact chain between jobs, with negative tests
# =============================================================================
# The files that one job hands to the next one are the files that were built (build once).
#
#   artifacts.sh seal DIR            write DIR/ARTIFACTS.sha256 over every file in DIR; print digest=SHA256 of that list
#   artifacts.sh reseal DIR DIGEST   the same after files were added: every file of the list with DIGEST is still there and
#                                    unchanged; only a SHA256SUMS may differ, because it also lists the new files
#   artifacts.sh verify DIR DIGEST   the list has this digest, every file matches it, no file is missing or not listed
#   artifacts.sh self-test           each fault is refused
#
# A list inside an artifact proves nothing alone: who changes a file can change the list. The digest therefore travels as an
# output of the job, outside the artifact. make workflow-check refuses a download without this check.
# Exit: 0 correct, 1 a file or the list differs, 2 usage, no digest or no file. Needs sh and coreutils only.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL
LIST=ARTIFACTS.sha256

die() { echo "artifacts.sh: $2" >&2; exit "$1"; }

# walk PREFIX: every regular file below the current directory, without the list. Upload steps skip hidden files, and a link
# is not a file of its own: both are refused, as is a name that a checksum list cannot hold.
walk() {
    for f in "$1"* "$1".[!.]* "$1"..?*; do
        if [ -L "$f" ]; then die 1 "$f is a link"; fi
        [ -e "$f" ] || continue
        case /$f in
            */.*) die 1 "$f is hidden: it would not be handed on" ;;
            *[!A-Za-z0-9._~+/-]*) die 1 "file name with unexpected characters: $f" ;;
        esac
        if [ -d "$f" ]; then (walk "$f/") || exit 1
        elif [ -f "$f" ]; then [ "$f" = "$LIST" ] || printf '%s\n' "$f"
        else die 1 "$f is not a regular file"; fi
    done
}

digest() { sha256sum < "$1" | cut -d' ' -f1; }

seal() {
    names=$(walk '') || exit 1
    [ -n "$names" ] || die 2 "no file to hand on"
    # Names have no blank or pattern character (walk).
    # shellcheck disable=SC2086  # one argument for each name
    sha256sum -- $names > "$LIST"
    echo "digest=$(digest "$LIST")"
}

# known DIGEST: the list is the one that the other job wrote
known() {
    case $1 in *[!0-9a-f]*) die 2 "not a SHA-256: $1" ;; esac
    [ "${#1}" -eq 64 ] || die 2 "no digest from the job that built the files"
    if [ ! -f "$LIST" ] || [ -L "$LIST" ]; then die 1 "no $LIST"; fi
    [ "$(digest "$LIST")" = "$1" ] || die 1 "$LIST is not the list of the job that built the files"
}

verify() {
    known "$1"
    sha256sum -c --strict --quiet "$LIST" >&2 || die 1 "a file differs from the one that was built"
    names=$(walk '') || exit 1
    [ "$names" = "$(cut -c67- "$LIST")" ] || die 1 "a file is not in the list"
    echo "artifacts.sh: OK, $(wc -l < "$LIST") files are those of the job that built them"
}

reseal() {
    known "$1"
    while read -r sum name; do
        [ -f "$name" ] || die 1 "$name was built and is missing"
        case /$name in */SHA256SUMS) continue ;; esac
        [ "$(digest "$name")" = "$sum" ] || die 1 "$name changed after it was built"
    done < "$LIST"
    seal
}

self_test() {
    me=$here/artifacts.sh
    W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-artifacts.XXXXXX")
    trap 'rm -rf "$W"' EXIT INT TERM
    mkdir -p "$W/base/test/previous"
    echo deb > "$W/base/imvscan_9.8.7~rc1_amd64.deb"
    echo tgz > "$W/base/imvscan.tar.gz"
    echo old > "$W/base/test/previous/a.deb"
    (cd "$W/base" && sha256sum imvscan* > SHA256SUMS)
    good=$("$me" seal "$W/base") && good=${good#digest=}
    ok=0 failed=0
    # expect NAME RC REASON MODE DIGEST MUTATION: the mutation is shell text run in a copy
    expect() {
        rm -rf "$W/d"
        cp -R "$W/base" "$W/d"
        (cd "$W/d" && sh -euc "$6")
        rc=0
        "$me" "$4" "$W/d" "$5" > "$W/out" 2>&1 || rc=$?
        if [ "$rc" -eq "$2" ] && grep -q -e "$3" "$W/out"; then ok=$((ok + 1)); return 0; fi
        echo "self-test: FAIL, $1 (exit $rc)"
        cat "$W/out"
        failed=$((failed + 1))
    }
    again="rm $LIST; '$me' seal . > /dev/null"
    expect "the files that were built" 0 'OK, 4 files' verify "$good" :
    expect "one changed byte" 1 'differs from the one' verify "$good" 'printf Deb > imvscan_9.8.7~rc1_amd64.deb'
    expect "a changed byte in a subdirectory" 1 'differs from the one' verify "$good" 'echo x > test/previous/a.deb'
    expect "a changed file with a new list" 1 'is not the list' verify "$good" "echo x > imvscan.tar.gz; $again"
    expect "a missing file" 1 'differs from the one' verify "$good" 'rm imvscan.tar.gz'
    expect "a file too many" 1 'not in the list' verify "$good" 'echo x > extra'
    expect "a hidden file" 1 'is hidden' verify "$good" 'echo x > test/.extra'
    expect "a link" 1 'is a link' verify "$good" 'ln -s imvscan.tar.gz extra'
    expect "no list" 1 "no $LIST" verify "$good" "rm $LIST"
    expect "no digest" 2 'no digest' verify '' :
    expect "a short digest" 2 'no digest' verify abc :
    expect "no digest at all" 2 'not a SHA-256' verify 'UNKNOWN' :
    expect "an RPM was added" 0 'digest=' reseal "$good" 'echo rpm > a.rpm; sha256sum a.rpm >> SHA256SUMS'
    expect "an RPM was added and the DEB changed" 1 'changed after it was built' reseal "$good" 'echo rpm > a.rpm; echo x > imvscan_9.8.7~rc1_amd64.deb'
    expect "an RPM was added and a file removed" 1 'is missing' reseal "$good" 'echo rpm > a.rpm; rm imvscan.tar.gz'
    expect "reseal with a new list" 1 'is not the list' reseal "$good" "echo x > imvscan.tar.gz; $again"
    mkdir "$W/empty"
    rc=0
    "$me" seal "$W/empty" > "$W/out" 2>&1 || rc=$?
    if [ "$rc" -eq 2 ]; then ok=$((ok + 1)); else echo "self-test: FAIL, an empty directory was accepted"; failed=$((failed + 1)); fi
    echo "artifacts.sh self-test: $ok passed, $failed failed"
    [ "$failed" -eq 0 ] && [ "$ok" -eq 17 ]
}

here=$(cd "$(dirname "$0")" && pwd)
usage() { echo "usage: artifacts.sh seal DIR | reseal DIR DIGEST | verify DIR DIGEST | self-test" >&2; exit 2; }
case ${1:-}:$# in
    seal:2) cd "$2" && seal ;;
    reseal:3) cd "$2" && reseal "$3" ;;
    verify:3) cd "$2" && verify "$3" ;;
    self-test:1) self_test ;;
    *) usage ;;
esac
