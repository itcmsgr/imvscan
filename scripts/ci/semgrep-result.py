# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Accept a Semgrep result only when every pack loaded and every tracked source file was scanned
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — scan completeness check and self-test
# =============================================================================
"""Accept a Semgrep result only when the scan really covered the repository, then write the SARIF to upload.
Usage: python3 -I scripts/ci/semgrep-result.py RAW.sarif RAW.json OUT.sarif | self-test
A failed or partial scan writes no OUT, so an empty result can never close open alerts.
Findings suppressed in the source (nosemgrep) are left out: code scanning does not read SARIF suppressions.
Exit: 0 accepted, 1 refused, 2 the check could not run (also a failure)."""
import copy
import json
import subprocess
import sys

# One rule-id prefix per requested pack: a pack that came back empty is a failure.
PACKS = {"p/rust": "rust.", "p/python": "python.", "p/github-actions": "yaml.github-actions.", "p/secrets": "generic.secrets."}
SCANNED = (".rs", ".py", ".yml", ".yaml")


def problems(sarif, report, tracked):
    bad = []
    runs = sarif.get("runs") or []
    if len(runs) != 1:
        return [f"{len(runs)} SARIF runs, expected 1"]
    inv = runs[0].get("invocations") or []
    if not inv or not all(i.get("executionSuccessful") is True for i in inv):
        bad.append("the scan does not report success")
    ids = [r.get("id", "") for r in runs[0]["tool"]["driver"].get("rules") or []]
    bad += [f"no rule of {p} was loaded" for p, prefix in PACKS.items() if not any(i.startswith(prefix) for i in ids)]
    bad += [f"scan error: {e.get('message', '')[:200]}" for e in report.get("errors", []) if e.get("level") == "error"]
    want = {f for f in tracked if f.endswith(SCANNED)}
    if not want:
        bad.append("no source file is tracked")
    missed = sorted(want - set(report.get("paths", {}).get("scanned", [])))
    if missed:
        bad.append(f"{len(missed)} tracked source files were not scanned: " + ", ".join(missed[:5]))
    return bad


def self_test():
    rules = [{"id": p + "x"} for p in PACKS.values()]
    s = {"runs": [{"invocations": [{"executionSuccessful": True}], "tool": {"driver": {"rules": rules}}, "results": []}]}
    r = {"errors": [], "paths": {"scanned": ["a.rs", "b.py"]}}
    t = ["a.rs", "b.py", "README.md"]
    if problems(s, r, t):
        print("semgrep-result self-test: a complete scan must be accepted")
        return 1
    cases = [("no run", {"runs": []}, r, t), ("no source tracked", s, r, []), ("file not scanned", s, r, t + ["tests/c.rs"]),
             ("zero files scanned", s, {"errors": [], "paths": {"scanned": []}}, t),
             ("scan error", s, {**r, "errors": [{"level": "error", "message": "x"}]}, t)]
    for i, p in enumerate(PACKS):
        m = copy.deepcopy(s); m["runs"][0]["tool"]["driver"]["rules"].pop(i); cases.append((p + " empty", m, r, t))
    m = copy.deepcopy(s); m["runs"][0]["invocations"][0]["executionSuccessful"] = False; cases.append(("not successful", m, r, t))
    m = copy.deepcopy(s); m["runs"][0]["invocations"] = []; cases.append(("no invocation", m, r, t))
    missed = [n for n, a, b, c in cases if not problems(a, b, c)]
    print("semgrep-result self-test: " + ("FAIL, accepted: " + ", ".join(missed) if missed else f"OK ({len(cases)} broken scans refused)"))
    return 1 if missed else 0


def main(argv):
    if argv[1:] == ["self-test"]:
        return self_test()
    raw_sarif, raw_json, out = argv[1:]
    with open(raw_sarif, encoding="utf-8") as fh:
        sarif = json.load(fh)
    with open(raw_json, encoding="utf-8") as fh:
        report = json.load(fh)
    tracked = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True, text=True).stdout.split("\0")
    bad = problems(sarif, report, tracked)
    for b in bad:
        print(f"semgrep-result: REFUSED: {b}")
    if bad:
        return 1
    run = sarif["runs"][0]
    found = run.get("results", [])
    run["results"] = [r for r in found if not r.get("suppressions")]
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh)
    print(f"semgrep-result: OK, {len(report['paths']['scanned'])} files, {len(run['tool']['driver']['rules'])} rules, "
          f"{len(run['results'])} findings, {len(found) - len(run['results'])} suppressed in the source")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as e:  # fail closed
        print(f"semgrep-result: ERROR, could not run: {type(e).__name__}: {e}")
        sys.exit(2)
