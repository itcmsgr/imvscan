# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Workflow gate: every mandatory CI check runs after setup even when an earlier check failed
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — workflow non-masking gate and self-test
# Assisted-by: Claude Code (Anthropic) — coverage of every workflow file and the packaging setup step
# Assisted-by: Claude Code (Anthropic) — recorded checkout prerequisites in every container job
# Assisted-by: Claude Code (Anthropic) — actions pinned to commit SHAs (W7)
# Assisted-by: Claude Code (Anthropic) — zypper exit 106 in the checkout prerequisite step
# =============================================================================
"""Check that no CI step can hide another one. Run as `python3 -I scripts/ci/check-workflow-steps.py
[check|self-test] [WORKFLOW]` (default: every .github/workflows/*.yml; none found is an error).

Rules, per job:
  W1  the job has a step with id `ready` (setup marker);
  W2  every step before `ready` is a setup step (checkout, artifact download from the same run,
      toolchain, tool installation, packaging/tests/ci-setup.sh);
  W3  every step after `ready` carries exactly the condition
      `${{ !cancelled() && steps.ready.outcome == 'success' }}`: it runs whenever setup succeeded,
      whatever earlier checks returned (the job still fails if any check fails);
  W4  the job has at least one check after `ready` (an empty job is not a pass);
  W5  a checkout-prerequisite step (run starting with `# prereq:checkout`) equals the text
      rendered from the checkout rows of packaging/prereqs.tsv;
  W6  every job that runs in a container starts with that step (minimal images lack tar);
  W7  every uses: entry names a full 40-hex commit SHA, never a tag or branch (a moved tag
      cannot change what runs; the tag goes in a comment).
Exit: 0 pass, 1 rule violation, 2 the gate could not run (also a failure).
"""
import copy
import re
import sys

COND = "${{ !cancelled() && steps.ready.outcome == 'success' }}"
SETUP_PREFIXES = ("actions/checkout@", "actions/download-artifact@", "rustup show", "cargo install ",
                  "packaging/tests/ci-setup.sh ", "# prereq:checkout")
PREREQ_MARK = "# prereq:checkout"
PREREQS = "packaging/prereqs.tsv"
PREREQ_TEMPLATE = (
    "# prereq:checkout - must equal the checkout rows of packaging/prereqs.tsv (make workflow-check)\n"
    "if command -v zypper >/dev/null 2>&1; then zypper -n -q install {zypper} || {{ rc=$?; [ \"$rc\" -eq 106 ] && rpm -q {zypper} >/dev/null || exit \"$rc\"; echo 'zypper exit 106 (repositories skipped), {zypper} installed' >&2; }}\n"
    "elif command -v dnf >/dev/null 2>&1; then dnf -y -q install {dnf}\n"
    "elif command -v apt-get >/dev/null 2>&1; then apt-get -q update && DEBIAN_FRONTEND=noninteractive "
    "apt-get -y -q install --no-install-recommends {apt}\n"
    "else echo 'no supported package manager' >&2; exit 2; fi\n")
_rendered = None
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def rendered_prereq():
    """The pre-checkout step text, rendered from the record (missing record: the gate cannot run)."""
    global _rendered
    if _rendered is None:
        rows = {}
        with open(PREREQS, encoding="utf-8") as fh:
            for line in fh:
                f = line.rstrip("\n").split("\t")
                if f[0] == "checkout" and len(f) == 3:
                    rows[f[1]] = f[2]
        _rendered = PREREQ_TEMPLATE.format(**{k: rows[k] for k in ("zypper", "dnf", "apt")})
    return _rendered


def is_setup(step):
    text = step.get("uses") or step.get("run") or ""
    return str(text).startswith(SETUP_PREFIXES)


def violations(doc):
    out = []
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    if not jobs:
        return ["workflow has no jobs"]
    for name, job in jobs.items():
        steps = job.get("steps") or []
        ids = [s.get("id") for s in steps]
        for s in steps:
            if "uses" in s and not PINNED.match(str(s["uses"])):
                out.append(f"{name}: W7 action not pinned to a full commit SHA: {s['uses']}")
        if "ready" not in ids:
            out.append(f"{name}: W1 no setup marker step (id: ready)")
            continue
        r = ids.index("ready")
        for s in steps[:r]:
            if not is_setup(s):
                out.append(f"{name}: W2 non-setup step before the marker: {s.get('name') or s.get('run') or s.get('uses')}")
        for s in steps:
            if str(s.get("run") or "").startswith(PREREQ_MARK) and s.get("run") != rendered_prereq():
                out.append(f"{name}: W5 checkout-prerequisite step differs from {PREREQS}")
        if job.get("container") and not (steps and str(steps[0].get("run") or "").startswith(PREREQ_MARK)):
            out.append(f"{name}: W6 container job does not start with the checkout-prerequisite step")
        checks = steps[r + 1:]
        if not checks:
            out.append(f"{name}: W4 no checks after the setup marker")
        for s in checks:
            if s.get("if") != COND:
                out.append(f"{name}: W3 step can be masked by an earlier failure: {s.get('name') or s.get('run')}")
    return out


def load(path):
    import yaml  # PyYAML, already required by make lint-scripts
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def self_test(path):
    doc = load(path)
    if violations(doc):
        print("self-test: the real workflow must pass first")
        return 1
    job = next(iter(doc["jobs"]))
    cases = []
    m = copy.deepcopy(doc); m["jobs"][job]["steps"][-1].pop("if", None); cases.append(("W3 condition removed", m))
    m = copy.deepcopy(doc); m["jobs"][job]["steps"][-1]["if"] = "success()"; cases.append(("W3 condition weakened", m))
    m = copy.deepcopy(doc); m["jobs"][job]["steps"] = [s for s in m["jobs"][job]["steps"] if s.get("id") != "ready"]; cases.append(("W1 marker removed", m))
    m = copy.deepcopy(doc); st = m["jobs"][job]["steps"]; st.insert(0, {"run": "make fmt"}); cases.append(("W2 check before marker", m))
    m = copy.deepcopy(doc); st = m["jobs"][job]["steps"]; m["jobs"][job]["steps"] = st[:[s.get("id") for s in st].index("ready") + 1]; cases.append(("W4 empty job", m))
    m = {"jobs": {}}; cases.append(("no jobs", m))
    cj = next((n for n, j in doc["jobs"].items() if j.get("container")), None)
    if cj:
        m = copy.deepcopy(doc); m["jobs"][cj]["steps"][0]["run"] += "make fmt\n"; cases.append(("W5 prerequisite step altered", m))
        m = copy.deepcopy(doc); m["jobs"][cj]["steps"].pop(0); cases.append(("W6 prerequisite step removed", m))
    uj, ui = next(((n, i) for n, j in doc["jobs"].items() for i, s in enumerate(j.get("steps") or []) if "uses" in s), (None, None))
    if uj is not None:
        m = copy.deepcopy(doc); s = m["jobs"][uj]["steps"][ui]; s["uses"] = s["uses"].split("@")[0] + "@v4"; cases.append(("W7 tag instead of SHA", m))
        m = copy.deepcopy(doc); s = m["jobs"][uj]["steps"][ui]; s["uses"] = s["uses"].split("@")[0] + "@main"; cases.append(("W7 branch instead of SHA", m))
        m = copy.deepcopy(doc); s = m["jobs"][uj]["steps"][ui]; s["uses"] = s["uses"][:-1]; cases.append(("W7 short SHA", m))
    bad = [n for n, d in cases if not violations(d)]
    if bad:
        print("self-test: FAIL, mutations not detected: " + ", ".join(bad))
        return 1
    print(f"self-test: OK ({len(cases)} mutations detected)")
    return 0


def workflows(argv):
    if len(argv) > 2:
        return [argv[2]]
    import glob
    return sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))


def main(argv):
    mode = argv[1] if len(argv) > 1 else "check"
    paths = workflows(argv)
    if not paths:
        print("workflow-check: no workflow found; refusing to report a pass")
        return 2
    if mode == "self-test":
        return max(self_test(p) for p in paths)
    if mode != "check":
        print("usage: check-workflow-steps.py [check|self-test] [WORKFLOW]")
        return 2
    rc = 0
    for path in paths:
        v = violations(load(path))
        for line in v:
            print(f"workflow-check: {path}: {line}")
        if v:
            rc = 1
        else:
            print(f"workflow-check: OK ({path}: no check can be masked by an earlier failure)")
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as e:  # fail closed: a gate that could not run is not a pass
        print(f"workflow-check: ERROR, could not run: {type(e).__name__}: {e}")
        sys.exit(2)
