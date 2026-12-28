#!/usr/bin/env bash
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Prove that the gates reject bad input: each gate passes on a copy of the tree and fails after one mutation
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — gate falsifiability tests
# =============================================================================
# Usage: scripts/ci/gates-selftest.sh BIN   (BIN: the imvscan binary built from this tree)
# Works on a throwaway copy with its own Git repository; the work tree is only read. A case passes only
# if the gate passed before the mutation, fails after it, and its output names the expected reason, so a
# gate that merely crashes does not count.
set -euo pipefail
unset CDPATH
BIN=$(realpath -- "${1:?usage: gates-selftest.sh IMVSCAN_BINARY}")
cd "$(dirname "$0")/../.."
SRC=$PWD
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-gates.XXXXXX")
trap 'rm -rf "$W"' EXIT
C=$W/copy
mkdir "$C"
git ls-files -z --cached --others --exclude-standard > "$W/list"
[ -s "$W/list" ] || { echo "gates-selftest: empty file list" >&2; exit 2; }
xargs -0 cp --parents -t "$C" -- < "$W/list"
g() { git -C "$C" -c user.name=t -c user.email=t@example.org -c core.hooksPath=/dev/null "$@"; }
g init -q
g add -A
g commit -qm base
pass=0
fail=0
declare -A control

gate() { (cd "$C" && env -u MAKEFLAGS -u MAKELEVEL "$@") > "$W/out" 2>&1; }

# expect NAME REASON MUTATION GATE...   MUTATION is shell text run in the copy
expect() {
    local name=$1 reason=$2 mutation=$3 key a plain=()
    shift 3
    # The unchanged tree is tested without make overrides (VAR=), which are themselves a mutation.
    for a in "$@"; do case $a in *=) ;; *) plain+=("$a") ;; esac; done
    key="${plain[*]}"
    if [ -z "${control[$key]:-}" ]; then
        if gate "${plain[@]}"; then control[$key]=ok; else control[$key]=broken; sed 's/^/    /' "$W/out" | tail -5; fi
    fi
    if [ "${control[$key]}" != ok ]; then
        echo "FAIL $name: the gate does not pass on the unchanged tree: $key"
        fail=$((fail + 1))
        return
    fi
    (cd "$C" && bash -euc "$mutation")
    g add -A
    if gate "$@"; then
        echo "FAIL $name: accepted"
        fail=$((fail + 1))
    elif ! grep -qE -- "$reason" "$W/out"; then
        echo "FAIL $name: failed for another reason"
        tail -5 "$W/out" | sed 's/^/    /'
        fail=$((fail + 1))
    else
        echo "PASS $name"
        pass=$((pass + 1))
    fi
    g reset -q --hard
    g clean -qfdx
}

# shellcheck disable=SC2016  # fixture text, expanded by nobody
BAD='printf "%s\n" "#!/bin/sh" "set -eu" "rm -r \$1" > '
expect "shellcheck: unquoted variable" 'SC2086' "$BAD scripts/ci/zz-bad.sh" make shellcheck
expect "shellcheck: script without .sh suffix" 'SC2086' "$BAD scripts/ci/zz-bad" make shellcheck
expect "shellcheck: empty file list" 'no file' ':' make shellcheck SHELL_SCRIPTS=
expect "shell syntax error" 'syntax error|unexpected' 'printf "#!/bin/sh\nset -eu\nif true; then\n" > scripts/ci/zz-bad.sh' make lint-scripts
expect "suppression without a reason" 'S3' 'printf "#!/bin/sh\nset -eu\n# shellcheck disable=SC2086\n:\n" > scripts/ci/zz-bad.sh' make lint-scripts
expect "test directory named after the process id" 'zz\.rs:1: T1' 'printf "fn x() { std::env::temp_dir().join(std::process::id().to_string()); }\n" > tests/zz.rs' make lint-scripts
expect "fixed directory in a script" 'zz-bad\.sh:3: S5 fixed name' 'printf "#!/bin/sh\nset -eu\nmkdir -p /var/tmp/x\n" > scripts/ci/zz-bad.sh' make lint-scripts
expect "python syntax error" 'SyntaxError' 'printf "def x(:\n" > scripts/ci/zz.py' make lint-scripts
expect "broken TOML" 'TOML' 'printf "a = = 1\n" > data/feeds/zz.toml' make lint-scripts
expect "broken YAML" 'yaml' 'printf "a: [1\n" > .github/workflows/zz.yml' make lint-scripts
expect "empty Python inventory" 'no file' ':' make lint-scripts PY_FILES=
expect "source file without a header" 'zz\.rs' 'printf "fn x() {}\n" > src/zz.rs' make headers-check
expect "synthetic cloud key" 'possible credentials' 'printf "k = AKIA%s\n" ABCDEFGHIJKLMNOP > docs/operations/zz.md' make secrets-check
expect "unsafe block" 'unsafe code' 'printf "fn x() { unsafe { } }\n" > src/zz.rs' make unsafe-check
expect "provider database" 'signature data' 'printf "x\n" > data/zz.hdb' make data-policy
expect "provider switched on" 'enabled' 'sed -i "s/^enabled = false/enabled = true/" data/feeds/sanesecurity.toml' make data-policy
expect "missing licence texts" 'THIRD_PARTY_LICENSES' 'rm THIRD_PARTY_LICENSES.txt' make notices-check
expect "stale licence notices" 'THIRD_PARTY_NOTICES' 'echo x >> THIRD_PARTY_NOTICES.md' make notices-check
expect "rule file left out without a reason" 'names no reason' 'sed -i "s/^reason = .*/reason = \"\"/" data/rule-review/signature-base.toml' make notices-check
# shellcheck disable=SC2016  # expanded by the inner shell
expect "stale generated document" 'out of date' 'f=$(find docs/man -type f | head -n 1); echo x >> "$f"' scripts/ci/gen-docs.sh check "$BIN"
expect "check only in the workflow" 'written in the workflow' 'sed -i "s/run: make shellcheck/run: shellcheck x.sh/" .github/workflows/ci.yml' make workflow-check

# Commit messages: the good one passes, each bad one is refused.
msg() { # msg NAME WANT_RC TEXT
    local rc=0
    printf '%b' "$3" > "$W/msg"
    scripts/ci/check-attribution.sh --message "$W/msg" > "$W/out" 2>&1 || rc=$?
    if [ "$rc" -eq "$2" ]; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1: exit $rc"; fail=$((fail + 1)); fi
}
msg "attribution: valid" 0 'Subject\n\nAssisted-by: none\n'
msg "attribution: missing" 1 'Subject\n'
msg "attribution: AI as co-author" 1 'Subject\n\nAssisted-by: none\nCo-Authored-By: Claude <noreply@anthropic.com>\n'

# Commit ranges, in a history of its own: one commit before the policy and one good commit. A check of nothing is not a pass.
H=$W/history
git init -q -b main "$H"
h() { git -C "$H" -c user.name=t -c user.email=t@example.org -c core.hooksPath=/dev/null "$@"; }
mkdir -p "$H/scripts/ci"
printf 'raise SystemExit(0)\n' > "$H/scripts/ci/verify.py"   # stands for valid evidence
cp scripts/ci/check-attribution.sh "$H/scripts/ci/"
h add -A
h commit -qm root
good=$(printf 'Good\n\nAssisted-by: none\nSigned-off-by: t <t@example.org>\n')
h commit -q --allow-empty -m "$good"
judge() { # judge NAME WANT_RC REASON RC   the output is in $W/out
    if [ "$4" -eq "$2" ] && grep -qE -- "$3" "$W/out"; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1: exit $4"; sed 's/^/    /' "$W/out" | tail -5; fail=$((fail + 1)); fi
}
range() { # range NAME WANT_RC REASON [ENV=VALUE...] [-- RANGE]
    local name=$1 want=$2 reason=$3 rc=0 set=()
    shift 3
    while [ $# -gt 0 ] && [ "$1" != -- ]; do set+=("$1"); shift; done
    [ $# -eq 0 ] || shift
    (cd "$H" && env -u ATTRIBUTION_BASE "${set[@]}" sh "$SRC/scripts/ci/check-attribution.sh" "$@") > "$W/out" 2>&1 || rc=$?
    judge "$name" "$want" "$reason" "$rc"
}
range "attribution: whole history" 0 'OK \(1 commit'
range "attribution: range without a commit" 2 'no commit to check' -- HEAD..HEAD
range "attribution: base without a commit after it" 2 'no commit to check' ATTRIBUTION_BASE=HEAD
git init -q -b main "$W/one"
git -C "$W/one" -c user.name=t -c user.email=t@example.org -c core.hooksPath=/dev/null commit -q --allow-empty -m root
range "attribution: history of the root commit only" 2 'no commit to check' GIT_DIR="$W/one/.git"
# A history with a missing commit: git fails, and an empty range must not follow from it.
cp -R "$H" "$W/broken"
id=$(h rev-parse main~1)
rm -f "$W/broken/.git/objects/${id:0:2}/${id:2}"
range "attribution: git cannot read the history" 2 'cannot read the history' GIT_DIR="$W/broken/.git"
range "attribution: range that does not exist" 2 'invalid range' -- no-such-commit..HEAD

pushes() { # pushes NAME WANT_RC REASON REF   the pushed commit is the newest one of main
    local rc=0
    (cd "$H" && printf 'refs/heads/main %s %s %040d\n' "$(git rev-parse HEAD)" "$4" 0 | sh "$SRC/git-hooks/pre-push" r "$W/remote.git") > "$W/out" 2>&1 || rc=$?
    judge "$1" "$2" "$3" "$rc"
}
pushes "pre-push: tag on the newest commit of main" 0 'OK \(1 commit' refs/tags/v0
h commit -q --allow-empty -m "$(printf 'No sign-off\n\nAssisted-by: none\n')"
pushes "pre-push: tag on a commit without a sign-off" 1 'missing human DCO sign-off' refs/tags/v1

# Pre-push hook: refused without evidence.
git init -q --bare "$W/remote.git"
if (cd "$C" && printf 'refs/heads/x %s refs/heads/x %040d\n' "$(git rev-parse HEAD)" 0 | sh git-hooks/pre-push r "$W/remote.git") > "$W/out" 2>&1; then
    echo "FAIL pre-push: accepted without evidence"
    fail=$((fail + 1))
elif grep -q 'no evidence' "$W/out"; then
    echo "PASS pre-push: refused without evidence"
    pass=$((pass + 1))
else
    echo "FAIL pre-push: failed for another reason"
    fail=$((fail + 1))
fi

[ "$SRC" = "$PWD" ] || exit 2
echo "gates-selftest: $pass passed, $fail failed"
# Every case of this file has run: the lines with expect, msg, range and pushes, and the hook without evidence.
[ "$fail" -eq 0 ] && [ "$pass" -eq $(($(grep -cE '^(expect|msg|range|pushes) "' scripts/ci/gates-selftest.sh) + 1)) ]
