#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Runs a test command with a private temporary directory and fails when it leaves something there
# Implements: ADR-008
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — leftover check for test runs, with self-test
# =============================================================================
# no-leftovers.sh COMMAND [ARGUMENT...] | self-test
# The command gets its own TMPDIR below /tmp. Exit: that of the command; 1 when it passed but left files
# or directories there. The directory is removed in every case.
set -eu
unset CDPATH

run() {
    T=$(mktemp -d /tmp/imvscan-run.XXXXXX)
    # Signature generations are read-only.
    trap 'chmod -R u+rwx "$T" 2>/dev/null || :; rm -rf -- "$T"' EXIT INT TERM
    rc=0
    TMPDIR=$T "$@" || rc=$?
    left=$(ls -A "$T")
    [ "$rc" -eq 0 ] || return "$rc"
    [ -z "$left" ] || { printf 'no-leftovers: the tests left these in the temporary directory:\n%s\n' "$left" >&2; return 1; }
}

if [ "${1:-}" = self-test ]; then
    fail=0
    expect() { want=$1; shift; rc=0; "$0" "$@" >/dev/null 2>&1 || rc=$?; [ "$rc" -eq "$want" ] || { echo "no-leftovers self-test: FAIL: $* gave $rc, not $want"; fail=1; }; }
    expect 0 true
    expect 7 sh -c 'exit 7'
    # shellcheck disable=SC2016  # expanded by the inner shell, which has the private TMPDIR
    expect 1 sh -c 'mkdir "$TMPDIR/imvscan-left"'
    # shellcheck disable=SC2016  # as above
    expect 0 sh -c 'mkdir "$TMPDIR/x"; rmdir "$TMPDIR/x"'
    [ "$fail" -eq 0 ] && echo "no-leftovers self-test: OK (4 cases)"
    exit "$fail"
fi
[ $# -gt 0 ] || { echo "usage: no-leftovers.sh COMMAND [ARGUMENT...] | self-test" >&2; exit 2; }
run "$@"
