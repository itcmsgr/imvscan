#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Packaging test harness: verdict counting, inconclusive verdicts and a run that executed nothing never pass
# Implements: ADR-008
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — verdict harness and its self-test
# =============================================================================
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
# Shared test harness for the packaging and installation-lifecycle tests. Sourced, not run.
#
# Verdicts (one per assertion; never inferred):
#   PASS          the assertion was executed and held
#   FAIL          the assertion was executed and did not hold
#   SKIP          not applicable to this target (e.g. dpkg purge on RPM), with the reason
#   NOT_EXECUTED  a capability the case needs is missing here (no root, no user namespaces,
#                 no tmpfs, no lab VM); never counted as a pass
#   PRECONDITION  the case could not establish its starting state (its own verdict)
#   TIMEOUT       the case did not finish in its bound (its own verdict)
#   GAP           a recorded product gap reproduced as recorded (strict: if the gap no longer
#                 reproduces the assertion FAILs, so the test is updated to the fixed behaviour)
# Exit (t_summary): 0 = no FAIL and at least one PASS and nothing inconclusive; 1 = any FAIL or
# zero PASS (a run that executed nothing is a failure); 4 = inconclusive (PRECONDITION,
# TIMEOUT, or a required case NOT_EXECUTED) with no FAIL.
# Results are also appended as TSV to $T_RESULTS when set (evidence).
# Shell rules: POSIX sh, no pipefail-sensitive pipelines in assertions (grep reads files with
# -a so NUL bytes do not stop it), no bare assignment from a grep substitution (SH-3).

T_PASS=0 T_FAIL=0 T_SKIP=0 T_NOTEXEC=0 T_PRECOND=0 T_TIMEOUT=0 T_GAP=0 T_REQ_MISSING=0
T_CASE=setup
T_SUITE=${T_SUITE:-tests}

t_case() { T_CASE=$1; printf '\n== %s: %s\n' "$T_SUITE" "$1"; }
t_rec() { # verdict message
    printf '%-12s %s: %s\n' "$1" "$T_CASE" "$2"
    if [ -n "${T_RESULTS:-}" ]; then
        printf '%s\t%s\t%s\t%s\n' "$T_SUITE" "$T_CASE" "$1" "$2" >> "$T_RESULTS"
    fi
}
t_pass() { T_PASS=$((T_PASS + 1)); t_rec PASS "$*"; }
t_fail() { T_FAIL=$((T_FAIL + 1)); t_rec FAIL "$*"; }
t_skip() { T_SKIP=$((T_SKIP + 1)); t_rec SKIP "$*"; }
t_notexec() { T_NOTEXEC=$((T_NOTEXEC + 1)); t_rec NOT_EXECUTED "$*"; }
t_notexec_required() { T_REQ_MISSING=$((T_REQ_MISSING + 1)); t_notexec "$* (required)"; }
t_precond() { T_PRECOND=$((T_PRECOND + 1)); t_rec PRECONDITION "$*"; }
t_timeout() { T_TIMEOUT=$((T_TIMEOUT + 1)); t_rec TIMEOUT "$*"; }
t_gap() { T_GAP=$((T_GAP + 1)); t_rec GAP "$*"; }

# check DESCRIPTION COMMAND...: PASS when the command succeeds.
check() {
    d=$1
    shift
    if "$@"; then t_pass "$d"; else t_fail "$d"; fi
}
# check_not DESCRIPTION COMMAND...: PASS when the command fails.
check_not() {
    d=$1
    shift
    if "$@"; then t_fail "$d"; else t_pass "$d"; fi
}
# check_rc DESCRIPTION EXPECTED_RC ACTUAL_RC
check_rc() {
    if [ "$3" -eq "$2" ]; then t_pass "$1 (exit $3)"; else t_fail "$1 (exit $3, expected $2)"; fi
}
# file_has FILE PATTERN (extended regex, binary-safe)
file_has() { grep -a -E -q -- "$2" "$1"; }

# run_to FILE SECONDS COMMAND...: run with a bound, stdout+stderr to FILE, return the exit code
# (124 = timed out).
run_to() {
    f=$1 s=$2
    shift 2
    rc=0
    timeout "$s" "$@" > "$f" 2>&1 || rc=$?
    return "$rc"
}

# t_hold PID SECONDS MARK: stop a job of this test. A command that waits for the stopped job must not
# hang the test: after SECONDS the file MARK appears and the job runs on, and after twice that it is killed.
t_hold() {
    kill -STOP "$1" || return 1
    (
        n=0
        while kill -0 "$1"; do
            [ "$n" -ne "$2" ] || { : > "$3"; kill -CONT "$1"; }
            [ "$n" -lt $((2 * $2)) ] || kill -KILL "$1"
            sleep 1
            n=$((n + 1))
        done
    ) > /dev/null 2>&1 &
    T_HOLD=$!
}
# t_release PID: the job runs on; returns its exit code.
t_release() {
    kill -CONT "$1" 2>/dev/null
    rc=0
    wait "$1" || rc=$?
    { kill "$T_HOLD"; wait "$T_HOLD"; } 2>/dev/null
    return "$rc"
}

t_summary() {
    total=$((T_PASS + T_FAIL + T_SKIP + T_NOTEXEC + T_PRECOND + T_TIMEOUT + T_GAP))
    printf '\n%s summary: %d PASS, %d FAIL, %d SKIP, %d NOT_EXECUTED (%d required), %d PRECONDITION, %d TIMEOUT, %d GAP (%d assertions)\n' \
        "$T_SUITE" "$T_PASS" "$T_FAIL" "$T_SKIP" "$T_NOTEXEC" "$T_REQ_MISSING" "$T_PRECOND" "$T_TIMEOUT" "$T_GAP" "$total"
    if [ "$T_FAIL" -gt 0 ]; then echo "$T_SUITE: FAILED"; return 1; fi
    if [ "$T_PASS" -eq 0 ]; then echo "$T_SUITE: FAILED (no assertion passed: a run that executed nothing is not a pass)"; return 1; fi
    if [ $((T_PRECOND + T_TIMEOUT + T_REQ_MISSING)) -gt 0 ]; then echo "$T_SUITE: INCONCLUSIVE"; return 4; fi
    echo "$T_SUITE: OK"
    return 0
}

# Self-test of the harness verdict rules (falsifiability): run in a subshell each.
t_selftest() {
    bad=0
    ( T_SUITE=st; t_skip x >/dev/null; t_summary >/dev/null ) && { echo "selftest: all-SKIP run passed"; bad=1; }
    ( T_SUITE=st; t_pass x >/dev/null; t_fail y >/dev/null; t_summary >/dev/null ) && { echo "selftest: FAIL ignored"; bad=1; }
    ( T_SUITE=st; t_pass x >/dev/null; t_timeout y >/dev/null; t_summary >/dev/null ) && { echo "selftest: TIMEOUT counted as pass"; bad=1; }
    ( T_SUITE=st; t_pass x >/dev/null; t_precond y >/dev/null; t_summary >/dev/null ) && { echo "selftest: PRECONDITION counted as pass"; bad=1; }
    ( T_SUITE=st; t_pass x >/dev/null; t_notexec_required y >/dev/null; t_summary >/dev/null ) && { echo "selftest: required NOT_EXECUTED counted as pass"; bad=1; }
    ( T_SUITE=st; t_notexec x >/dev/null; t_summary >/dev/null ) && { echo "selftest: NOT_EXECUTED-only run passed"; bad=1; }
    ( T_SUITE=st; t_pass x >/dev/null; t_summary >/dev/null ) || { echo "selftest: a clean PASS run failed"; bad=1; }
    # A held job: released in time it ends normally and nothing is marked; never released it runs on after
    # the limit with a mark; a job that does not end is killed.
    m=$(mktemp -d) || return 1
    sleep 1 & j=$!
    t_hold "$j" 30 "$m/a"
    { t_release "$j" && [ ! -e "$m/a" ]; } || { echo "selftest: a released job did not end normally"; bad=1; }
    sleep 1 & j=$!
    t_hold "$j" 3 "$m/b" # one second to the kill is too short on a busy host
    { wait "$j" && [ -e "$m/b" ]; } || { echo "selftest: a held job did not run on after the limit"; bad=1; }
    sleep 300 & j=$!
    t_hold "$j" 1 "$m/c"
    rc=0; wait "$j" 2>/dev/null || rc=$?
    [ "$rc" -eq 137 ] || { echo "selftest: a job that does not end was not killed (exit $rc)"; bad=1; }
    rm -rf "$m"
    [ "$bad" -eq 0 ] && echo "harness self-test: OK (7 verdict rules, 3 rules for a held job)"
    return "$bad"
}
