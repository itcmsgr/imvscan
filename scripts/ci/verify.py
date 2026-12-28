#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: One command that runs every locally reproducible gate, records what was tested, and refuses a push without valid evidence
# Implements: ADR-008, ADR-025, ADR-028
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — complete validation runner, evidence and workflow parity
# =============================================================================
"""Complete local validation (docs/development/VALIDATION.md).

  verify.py run [--range BASE..HEAD]   run every gate, write the evidence; make check
  verify.py evidence COMMIT            is there valid evidence for exactly this content? (pre-push)
  verify.py parity                     the CI workflow and this list name the same gates
  verify.py self-test                  the evidence rules and the parity rules reject bad input

A failed gate does not stop the others. A gate whose tool is missing is NOT_EXECUTED, and the whole
run is then not a pass. Evidence is stored outside the work tree, in <git dir>/imvscan-verify/, under the
Git tree id: a sign-off changes the commit id but not the tree, any other change makes it invalid.
Exit: 0 every gate passed, 1 a gate failed or the evidence is not valid, 2 not everything was executed.
"""
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys

# (make target, tools it needs). Order: cheap first.
GATES = [
    ("lint-scripts", ["python3", "bash"]), ("shellcheck", ["shellcheck"]), ("workflow-check", ["python3"]),
    ("headers-check", ["python3"]), ("headers-selftest", ["python3"]), ("secrets-check", ["git"]), ("unsafe-check", ["git"]),
    ("architecture-check", ["python3"]), ("compat-matrix-check", ["python3"]), ("data-policy", ["python3"]),
    ("packaging-check", ["python3"]), ("sync-gate", ["python3"]), ("sync-selftest", ["rsync"]), ("fmt", ["cargo"]),
    ("notices-check", ["cargo"]), ("deny", ["cargo", "cargo-deny"]), ("audit", ["cargo", "cargo-audit"]), ("lint", ["cargo"]),
    ("feature-check", ["cargo"]), ("docs-check", ["cargo"]), ("gates-selftest", ["cargo", "shellcheck"]), ("test", ["cargo"]),
    ("fuzz-smoke", ["cargo"]), ("runtime-evidence", ["cargo", "strace"]),
]
# Gates that CI does not run, with the reason.
LOCAL_ONLY = {
    "sync-gate": "protects the transfer to the build host; CI transfers nothing",
    "sync-selftest": "tests the transfer scripts; CI transfers nothing",
}
# Test files that the test gate builds without a test, with the reason. Every other one must run at least one.
NO_TESTS = {"tests/p3_delta_equivalence.rs": "prototype of ADR-051, only with the feature p3-prototype, never part of a shipped build"}
# Not reproducible on a developer machine: reported by name, never counted as passed.
GITHUB_ONLY = ["packaging/rpm", "packaging/lifecycle (15 distribution versions, real root)", "packaging/upgrade (from the published 0.1.0 and 0.2.0, 15 distribution versions, real root)", "packaging/installer (5 distributions, real root)", "packaging/diskfull", "packaging/isolated-scan", "packaging/lint-deb"]
# Workflow steps after the setup marker may only call make. The two exceptions need the event data or the runner.
STEP_EXCEPTIONS = (re.compile(r"scripts/ci/check-attribution\.sh --require-signoff"), re.compile(r"^command -v strace "))
TOOLS = [["git", "--version"], ["cargo", "--version"], ["rustc", "--version"], ["shellcheck", "--version"], ["cargo", "deny", "--version"],
         ["cargo", "audit", "--version"], ["python3", "--version"], ["bash", "--version"], ["strace", "--version"]]


def git(*a):
    return subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout.strip()


def store():
    return os.path.join(os.path.abspath(git("rev-parse", "--git-common-dir")), "imvscan-verify")


def identity():
    remote = subprocess.run(["git", "remote", "-v"], capture_output=True, text=True).stdout.split("\n")[0].split("\t")[-1]
    dirty = git("status", "--porcelain")
    return {"repository": os.path.basename(git("rev-parse", "--show-toplevel")), "remote": re.sub(r"//[^/@]*@", "//", remote) or "none",
            "branch": git("rev-parse", "--abbrev-ref", "HEAD"), "commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
            "state": "DIRTY" if dirty else "CLEAN"}


def versions():
    out = {}
    for c in TOOLS:
        try:
            r = subprocess.run(c, capture_output=True, text=True)
            lines = [l for l in r.stdout.splitlines() if re.search(r"\d+\.\d+", l)]
            out[" ".join(c[:-1])] = lines[0].strip() if r.returncode == 0 and lines else "missing"
        except OSError:
            out[" ".join(c[:-1])] = "missing"
    return out


def executables():
    """The binaries that the gates built and ran; never an installed one."""
    target = os.path.abspath(os.environ.get("CARGO_TARGET_DIR", "target"))
    out = []
    for profile in ("debug", "release"):
        p = os.path.join(target, profile, "imvscan")
        if os.path.isfile(p):
            with open(p, "rb") as fh:
                out.append({"path": p, "sha256": hashlib.sha256(fh.read()).hexdigest()})
    return out


def verdict(rec):
    """Problems that make a record worthless as evidence (empty list: valid)."""
    bad = []
    names = [g["name"] for g in rec.get("gates", [])]
    want = [n for n, _ in GATES]
    if names != want:
        bad.append(f"gate list is not the current one ({len(names)} recorded, {len(want)} required)")
    bad += [f"{g['name']}: {g['result']}" for g in rec.get("gates", []) if g["result"] != "PASS"]
    if rec.get("before", {}).get("state") != "CLEAN" or rec.get("after", {}).get("state") != "CLEAN":
        bad.append("work tree was not clean: the tested content is not a commit")
    if not rec.get("before") or rec.get("before", {}).get("tree") != rec.get("after", {}).get("tree"):
        bad.append("the tree changed during the run")
    if not rec.get("executables"):
        bad.append("no executable from the source tree was recorded")
    return bad


def untested(log, suites):
    """Test files of the tree that did not run at least one test, by the output of cargo test. A suite that is not found or is
    empty passes for cargo."""
    ran = {}
    for name, n in re.findall(r"^ +Running (?:unittests )?(\S+\.rs) \(.*\)\n+running (\d+) tests?$", log, re.M):
        ran[name] = max(ran.get(name, 0), int(n))
    return sorted(s for s in suites if not ran.get(s))


def suites():
    """As cargo names them: relative to the crate. The tests of the updater are in a crate of their own."""
    own = [f for f in git("ls-files", "tests/*.rs").splitlines() if f.count("/") == 1 and f not in NO_TESTS]
    updater = [f.split("/", 1)[1] for f in git("ls-files", "imvscan-update/tests/*.rs").splitlines() if f.count("/") == 2]
    return ["src/lib.rs"] + own + updater


def run(rng):
    os.chdir(git("rev-parse", "--show-toplevel"))
    before = identity()
    base = rng or os.environ.get("RANGE") or ""
    gates = [(n, t, ["make", "--no-print-directory", n]) for n, t in GATES]
    out = os.path.join(store(), "logs-" + before["tree"][:12])
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    print(f"verify: {before['repository']} {before['branch']} commit {before['commit'][:12]} tree {before['tree'][:12]} {before['state']} on {platform.node()}")
    results = []
    for name, tools, cmd in gates:
        missing = [t for t in tools if not shutil.which(t)]
        log = os.path.join(out, name + ".log")
        if missing:
            res = "NOT_EXECUTED"
            with open(log, "w") as fh:
                fh.write("missing tool: " + ", ".join(missing) + "\n")
        else:
            with open(log, "w") as fh:
                res = "PASS" if subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode == 0 else "FAIL"
            if name == "test" and res == "PASS":
                with open(log, "r+", encoding="utf-8", errors="replace") as fh:
                    none = untested(fh.read(), suites())
                    if none:
                        res = "FAIL"
                        fh.write("verify: no test ran in: " + ", ".join(none) + "\n")
        results.append({"name": name, "result": res})
        print(f"  {res:<13}{name}" + ("" if res == "PASS" else f"   {log}"), flush=True)
    rec = {"schema": 1, "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "host": platform.node(),
           "before": before, "after": identity(), "tools": versions(), "executables": executables(), "gates": results,
           "github_only": GITHUB_ONLY, "skipped": NO_TESTS}
    # Argument list, no shell; the range comes from the developer who runs this and git validates it.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    att = subprocess.run(["scripts/ci/check-attribution.sh"] + ([base] if base else []), capture_output=True, text=True)
    # Argument list, no shell; the range comes from the developer who runs this and git validates it.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    dco = subprocess.run(["scripts/ci/check-attribution.sh", "--require-signoff"] + ([base] if base else []), capture_output=True, text=True)
    rec["commits"] = {"range": base or "whole history", "attribution": "PASS" if att.returncode == 0 else "FAIL",
                      "sign_off": "PASS" if dco.returncode == 0 else "MISSING (the author signs; required for a push)"}
    print(f"  {rec['commits']['attribution']:<13}commit attribution ({rec['commits']['range']})\n  sign-off: {rec['commits']['sign_off']}")
    for f, why in NO_TESTS.items():
        print(f"  SKIPPED      {f}: {why}")
    for g in GITHUB_ONLY:
        print(f"  GitHub only  {g}")
    bad = verdict(rec)
    if att.returncode:
        bad.append("commit attribution: " + (att.stderr.strip().splitlines() or ["failed"])[-1])
    rec["valid"] = not bad
    path = os.path.join(store(), before["tree"] + ".json")
    if before["state"] == "CLEAN":
        with open(path, "w") as fh:
            json.dump(rec, fh, indent=2)
            fh.write("\n")
    for b in bad:
        print(f"verify: NOT VALID: {b}")
    if not bad:
        print(f"verify: OK, {len(results)} gates passed; evidence {path}")
        return 0
    return 1 if any(g["result"] == "FAIL" for g in results) or not any(g["result"] == "NOT_EXECUTED" for g in results) else 2


def evidence(commit, directory=None):
    tree = git("rev-parse", commit + "^{tree}")
    path = os.path.join(directory or store(), tree + ".json")
    try:
        with open(path) as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        print(f"verify: no evidence for commit {commit[:12]} (tree {tree[:12]}): run make check on a clean checkout of it", file=sys.stderr)
        return 1
    bad = verdict(rec)
    if rec.get("after", {}).get("tree") != tree:
        bad.append("the evidence is for another tree")
    if rec.get("commits", {}).get("attribution") != "PASS":
        bad.append("commit attribution did not pass")
    for b in bad:
        print(f"verify: evidence for {commit[:12]} is not valid: {b}", file=sys.stderr)
    if not bad:
        print(f"verify: valid evidence for commit {commit[:12]}, tree {tree[:12]}: {len(rec['gates'])} gates on {rec['host']} at {rec['time']}")
    return 1 if bad else 0


def parity_problems(docs):
    """docs: {file: parsed workflow}. Every gate runs in CI, and ci.yml runs nothing that is not a gate."""
    bad, seen = [], set()
    names = {n for n, _ in GATES}
    for path, doc in docs.items():
        for job, j in (doc.get("jobs") or {}).items():
            steps = j.get("steps") or []
            ready = next((i for i, s in enumerate(steps) if s.get("id") == "ready"), -1)
            for s in steps[ready + 1:]:
                text = str(s.get("run") or "")
                called = set(re.findall(r"^\s*make ([a-z-]+)\s*$", text, re.M))
                seen |= called
                if os.path.basename(path) != "ci.yml":
                    continue
                bad += [f"{job}: make {c} is not in the local list" for c in sorted(called - names)]
                rest = [l for l in text.splitlines() if l.strip() and not re.match(r"\s*make [a-z-]+\s*$", l)]
                if rest and not any(x.search(text) for x in STEP_EXCEPTIONS):
                    bad.append(f"{job}: a check is written in the workflow, not in a make target: {s.get('name') or rest[0].strip()}")
    bad += [f"{n}: no workflow runs it and no reason is recorded" for n in sorted(names - seen - set(LOCAL_ONLY))]
    return bad


def workflows():
    import glob
    import yaml
    out = {}
    for p in sorted(glob.glob(".github/workflows/*.yml")):
        with open(p, encoding="utf-8") as fh:
            out[p] = yaml.safe_load(fh)
    return out


def parity():
    docs = workflows()
    if ".github/workflows/ci.yml" not in docs:
        print("verify parity: ci.yml not found")
        return 2
    bad = parity_problems(docs)
    for b in bad:
        print(f"verify parity: {b}")
    if not bad:
        print(f"verify parity: OK ({len(GATES)} gates, {len(LOCAL_ONLY)} local only with a reason)")
    return 1 if bad else 0


def self_test():
    import copy
    ident = {"commit": "c", "tree": "t", "state": "CLEAN"}
    good = {"before": ident, "after": dict(ident), "executables": [{}], "gates": [{"name": n, "result": "PASS"} for n, _ in GATES]}
    cases = [("valid record", good, True)]

    def mut(name, f):
        r = copy.deepcopy(good)
        f(r)
        cases.append((name, r, False))
    mut("failed gate", lambda r: r["gates"][3].update(result="FAIL"))
    mut("gate not executed", lambda r: r["gates"][3].update(result="NOT_EXECUTED"))
    mut("gate missing", lambda r: r["gates"].pop())
    mut("no gates", lambda r: r.update(gates=[]))
    mut("dirty before", lambda r: r["before"].update(state="DIRTY"))
    mut("dirty after", lambda r: r["after"].update(state="DIRTY"))
    mut("changed during the run", lambda r: r["after"].update(tree="u"))
    mut("no executable", lambda r: r.update(executables=[]))
    mut("empty record", lambda r: r.clear())
    fail = [n for n, r, ok in cases if (not verdict(r)) != ok]
    log = "     Running unittests src/lib.rs (t/a)\n\nrunning 3 tests\n     Running tests/a.rs (t/b)\n\nrunning 1 test\n     Running tests/b.rs (t/c)\n\nrunning 0 tests\n"
    for name, wanted, want in (("every suite ran", ["src/lib.rs", "tests/a.rs"], []), ("suite with 0 tests", ["tests/a.rs", "tests/b.rs"], ["tests/b.rs"]),
                               ("suite not found", ["tests/a.rs", "tests/c.rs"], ["tests/c.rs"])):
        cases.append((name, None, not want))
        if untested(log, wanted) != want:
            fail.append(name)
    if untested("", suites()) != sorted(suites()) or len(suites()) < 2 or len(set(suites())) != len(suites()) or not all(os.path.isfile(f) for f in NO_TESTS):
        fail.append("no output, or no suite in the tree")
    docs = workflows()
    ci = ".github/workflows/ci.yml"
    if parity_problems(docs):
        fail.append("the real workflows must pass first")

    def par(name, f):
        d = copy.deepcopy(docs)
        f(d[ci]["jobs"]["quality"]["steps"])
        cases.append((name, None, False))
        if not parity_problems(d):
            fail.append(name)
    par("inline check in the workflow", lambda s: s.append({"name": "x", "run": "! grep -q x y"}))
    par("unknown make target", lambda s: s.append({"run": "make unknown-gate"}))
    par("gate removed from the workflow", lambda s: s.__delitem__(next(i for i, x in enumerate(s) if x.get("run") == "make shellcheck")))
    if fail:
        print("verify self-test: FAIL: " + ", ".join(fail))
        return 1
    print(f"verify self-test: OK ({len(cases)} cases)")
    return 0


def main(a):
    if a[:1] == ["run"] and (len(a) == 1 or (len(a) == 3 and a[1] == "--range")):
        return run(a[2] if len(a) == 3 else None)
    if a[:1] == ["evidence"] and len(a) in (2, 3):
        return evidence(*a[1:])
    if a == ["parity"]:
        return parity()
    if a == ["self-test"]:
        return self_test()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, subprocess.CalledProcessError, KeyError, ImportError) as e:
        print(f"verify: ERROR, could not run: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
