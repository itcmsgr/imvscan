#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Shell rules that ShellCheck does not cover: reasons for suppressions, no early-exit reader under pipefail
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — shell coding rules gate with self-test
# =============================================================================
"""check-shell-rules.py FILE... | self-test   (docs/development/VALIDATION.md, section "Shell rules")

  S1  the first line names sh or bash;
  S2  the script stops on errors: set -eu near the top; a script that must go on after an error (a test
      harness, a sourced library) says so: "# shell-rules: no errexit, REASON";
  S3  every ShellCheck suppression names rules (never "all") and gives a reason on the same line;
  S4  under pipefail no pipeline ends in grep -q: grep stops reading early, the writer gets SIGPIPE, and the
      result of the pipeline is wrong at random;
  S5  no eval of a variable, no fixed file name under /tmp.
Exit: 0 pass, 1 violation, 2 no file given or not readable.
"""
import re
import sys

SUPPRESS = re.compile(r"^\s*#\s*shellcheck\s+disable=(\S+)(.*)$")


def problems(name, text):
    bad = []
    lines = text.splitlines()
    if not lines or not re.match(r"#!(/usr/bin/env (ba)?sh|/bin/(ba)?sh)( |$)", lines[0]):
        bad.append(f"{name}:1: S1 interpreter is not sh or bash")
    code = [l for l in lines if not l.lstrip().startswith("#")]
    strict = any(re.match(r"\s*set -[a-z]*e[a-z]*u|\s*set -[a-z]*u[a-z]*e", l) for l in code)
    if not strict and not re.search(r"(?m)^# shell-rules: no errexit, \S.{8,}$", text):
        bad.append(f"{name}: S2 no set -eu")
    pipefail = any(re.match(r"\s*set .*pipefail", l) for l in code)
    for i, l in enumerate(lines, 1):
        m = SUPPRESS.match(l)
        if m:
            if m.group(1) == "all" or not re.fullmatch(r"SC\d+(,SC\d+)*", m.group(1)):
                bad.append(f"{name}:{i}: S3 blanket suppression")
            if len(m.group(2).strip(" #")) < 5:
                bad.append(f"{name}:{i}: S3 suppression without a reason")
        if l.lstrip().startswith("#"):
            continue
        if pipefail and re.search(r"[^|]\|\s*grep\s+(-[A-Za-z]*q|--quiet)", l) and not re.search(r"\bsh -c\b", l):
            bad.append(f"{name}:{i}: S4 grep -q at the end of a pipeline under pipefail")
        if re.search(r"(^|[;&|]\s*|\s)eval\s+[\"']?\$", l):
            bad.append(f"{name}:{i}: S5 eval of a variable")
        if re.search(r">\s*[\"']?/tmp/[A-Za-z0-9_.-]+[\"']?(\s|$)", l):
            bad.append(f"{name}:{i}: S5 fixed file name under /tmp")
    return bad


def self_test():
    ok = "#!/usr/bin/env bash\nset -euo pipefail\n# shellcheck disable=SC2086  # option list, split on purpose\nls $x\n"
    cases = [("valid", ok, False), ("no interpreter", ok[20:], True), ("python", "#!/usr/bin/env python3\nset -eu\n", True),
             ("no set -eu", ok.replace("set -euo pipefail\n", ""), True), ("stated reason", "#!/bin/sh\n# shell-rules: no errexit, sourced library\n", False), ("exception without reason", "#!/bin/sh\n# shell-rules: no errexit,\n", True),
             ("no reason", ok.replace("  # option list, split on purpose", ""), True), ("blanket", ok.replace("SC2086", "all"), True),
             ("grep -q", ok + "a | grep -q b\n", True), ("or with grep -q", ok + "a || grep -q b c\n", False), ("eval", ok + "eval \"$x\"\n", True),
             ("fixed temporary file", ok + "ls > /tmp/out\n", True), ("empty", "", True)]
    fail = [n for n, t, want in cases if bool(problems("f", t)) != want]
    print(f"shell-rules self-test: FAIL: {', '.join(fail)}" if fail else f"shell-rules self-test: OK ({len(cases)} cases)")
    return 1 if fail else 0


def main(a):
    if a == ["self-test"]:
        return self_test()
    if not a:
        print("shell-rules: no file given; refusing to report a pass")
        return 2
    bad = []
    for p in a:
        with open(p, encoding="utf-8") as fh:
            bad += problems(p, fh.read())
    for b in bad:
        print(f"shell-rules: {b}")
    if not bad:
        print(f"shell-rules: OK ({len(a)} files)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
