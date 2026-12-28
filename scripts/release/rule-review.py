#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: New and changed rule files of the free sources: proposal for a person, record of the decisions
# Implements: ADR-037, ADR-048
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — comparison, checks and negative tests
# =============================================================================
"""New and changed rule files of the free sources: what a person must decide.

  rule-review.py propose SOURCE DIR [REVISION]   compare REVISION (default HEAD) of DIR, a git clone of the source,
                                                 with the bundled files and with the recorded decisions
  rule-review.py check                           the recorded decisions are complete and agree with bundle.toml
  rule-review.py self-test                       negative tests

Nothing enters the product by itself. A person reads the proposal, tests the file against clean systems and web sites,
and either adds it to data/signatures/SOURCE/bundle.toml or records in data/rule-review/SOURCE.toml why not. The
decisions are not part of a package.

data/rule-review/SOURCE.toml:
  baseline = commit id. Files that are in it, are not bundled and have no entry were left out before this record began:
             propose only counts them.
  [[file]]   path (below upstream_dir), blob (git id of the content that was read), date, decision, reason
             refused: not for this product.  later: useful, but something is missing.  test: a candidate, not tested yet.
A file whose content changes after the decision is proposed again.

A clone without file contents is enough (git clone --bare --filter=blob:none): git then fetches only the rule files that
are proposed. Do not check out a source that also holds malware samples.
Exit: 0 nothing to decide, 1 something to decide or a fault in the record, 2 usage or could not run.
"""
import datetime
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REVIEW = os.path.join(REPO, "data/rule-review")
DECISIONS = ("refused", "later", "test")
COMMIT = re.compile("[0-9a-f]{40}")
RULE_FILE = (".yar", ".yara")
MODULES = ("math",)  # modules of the rule compiler that iMVScan includes (Cargo.toml, yara-x)
OUTSIDE = ("filename", "filepath", "extension", "filetype", "owner")  # variables that other scanners define


def load_bundle():
    spec = importlib.util.spec_from_file_location("signature_bundle", os.path.join(REPO, "scripts/release/signature-bundle.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


bundle = load_bundle()


def review(src):
    with open(os.path.join(REVIEW, src + ".toml"), "rb") as fh:
        r = tomllib.load(fh)
    r.setdefault("file", [])
    return r


def is_date(v):
    try:
        return datetime.date.fromisoformat(str(v)) is not None
    except ValueError:
        return False


def review_problems(r, bundled):
    """Faults in the record of one source; bundled: paths of bundle.toml."""
    bad, seen = [], set()
    if not COMMIT.fullmatch(str(r.get("baseline", ""))):
        bad.append("baseline is not a full commit id")
    for e in r["file"]:
        p = str(e.get("path", ""))
        if set(e) != {"path", "blob", "date", "decision", "reason"}:
            bad.append(f"{p or 'an entry'}: needs path, blob, date, decision and reason, and nothing else")
            continue
        if not p.endswith(RULE_FILE):
            bad.append(f"{p}: not a rule file")
        if p in seen:
            bad.append(f"{p}: has two entries")
        seen.add(p)
        if p in bundled:
            bad.append(f"{p}: is bundled, so its entry must go")
        if e["decision"] not in DECISIONS:
            bad.append(f"{p}: decision {e['decision']!r} is not one of {', '.join(DECISIONS)}")
        if not COMMIT.fullmatch(str(e["blob"])):
            bad.append(f"{p}: blob is not a full git id")
        if not is_date(e["date"]):
            bad.append(f"{p}: date is not YYYY-MM-DD")
        if len(str(e["reason"]).strip()) < 10:
            bad.append(f"{p}: names no reason")
    return bad


def check():
    ids = bundle.sources()
    have = sorted(f[:-5] for f in os.listdir(REVIEW) if f.endswith(".toml"))
    bad = [f"{i}: no record data/rule-review/{i}.toml" for i in ids if i not in have]
    bad += [f"{i}: a record, but no bundled source" for i in have if i not in ids]
    n = 0
    for i in ids:
        if i in have:
            r = review(i)
            n += len(r["file"])
            bad += [f"{i}: {b}" for b in review_problems(r, bundle.config(i)["files"])]
    for b in bad:
        print(f"rule-review: {b}", file=sys.stderr)
    if not ids:
        print("rule-review: no bundled source found; refusing to report a pass", file=sys.stderr)
        return 2
    if not bad:
        print(f"rule-review: OK: {len(ids)} sources, {n} recorded decisions")
    return 1 if bad else 0


def git(d, *args):
    return subprocess.run(["git", "-C", d, *args], check=True, capture_output=True).stdout


def rule_blobs(d, rev, top):
    """Path below upstream_dir -> git id of the content, for each rule file."""
    out = {}
    for line in git(d, "ls-tree", "-r", "-z", rev, *(["--", top + "/"] if top else [])).decode("utf-8", "replace").split("\0"):
        head, _, path = line.partition("\t")
        if path.endswith(RULE_FILE) and head.split()[1] == "blob":
            out[path[len(top) + 1:] if top else path] = head.split()[2]
    return out


def blob_id(data):
    # The id that git gives to a content; used to find changes, not to trust a file.
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def compare(now, base, mine, decided):
    """What a person must see. now, base: path -> id at the revision and in the baseline; mine: id of each bundled file;
    decided: path -> (id, decision)."""
    r = {"new": [], "changed": [], "gone": [], "again": [], "old": 0, "open": []}
    for p, b in sorted(mine.items()):
        if p not in now:
            r["gone"].append((p, sorted(q for q, i in now.items() if i == b)))
        elif now[p] != b:
            r["changed"].append(p)
    for p, b in sorted(now.items()):
        if p in mine:
            continue
        if p in decided:
            if decided[p][0] != b:
                r["again"].append((p, decided[p][1]))
            elif decided[p][1] == "test":
                r["open"].append(p)
        elif p in base:
            r["old"] += 1
        elif b not in mine.values():  # a bundled file under a new name is reported as "gone"
            r["new"].append(p)
    return r


def facts(name, text, c):
    """(problems, facts) of one file, from reading alone."""
    bad, _, names = bundle.examine(name, text, c["header"], c["licence"])
    _, tok = bundle.tokens(text)
    mods = [tok[i + 1].strip('"') for i, t in enumerate(tok[:-1]) if t == "import" and tok[i + 1].startswith('"')]
    bad += [f"{name}: needs the module {m}, which iMVScan does not include" for m in mods if m not in MODULES]
    var = sorted({t for i, t in enumerate(tok) if t in OUTSIDE and tok[i - 1:i] != ["."]
                  and (tok[i + 1:i + 2] != ["="] or tok[i + 1:i + 3] == ["=", "="])})  # "=" alone: a key of meta
    if var:
        bad.append(f"{name}: perhaps needs a variable of another scanner: {', '.join(var)}")
    low = text.lower()
    kinds = [k for k, words in (("ELF or Linux", ("0x464c457f", "7f 45 4c 46", "linux")), ("Windows", ("0x5a4d", "windows")),
                                ("web", ("<?php", "webshell", "<%"))) if any(w in low for w in words)]
    return bad, f"rules ({len(names)}): {', '.join(names)}; words for: {', '.join(kinds) or 'nothing known'}"


def propose(src, d, rev="HEAD"):
    c, r = bundle.config(src), review(src)
    top = c["upstream_dir"]
    rev = git(d, "rev-parse", "--verify", "--end-of-options", rev + "^{commit}").decode().strip()
    read = bundle.reader(c)
    now, base = rule_blobs(d, rev, top), rule_blobs(d, r["baseline"], top)
    if not now:
        print(f"rule-review: {src}: no rule file in {top or 'the repository'} at {rev[:12]}; refusing to report a pass", file=sys.stderr)
        return 2
    found = compare(now, base, {f: blob_id(read(os.path.basename(f))) for f in c["files"]},
                    {e["path"]: (e["blob"], e["decision"]) for e in r["file"]})
    day = git(d, "log", "-1", "--format=%cs", rev).decode().strip()
    print(f"{src}: revision {rev[:12]} of {day}, compared with the bundled files ({c['revision'][:12]}) and {len(r['file'])} decisions")

    def show(p, what):
        full = os.path.join(top, p)
        added = git(d, "log", "--diff-filter=A", "--no-renames", "--format=%cs", "-1", rev, "--", full).decode().strip()
        bad, text = facts(os.path.basename(p), git(d, "show", f"{rev}:{full}").decode("utf-8", "replace"), c)
        print(f"\n{what}: {p}\n  blob {now[p]}, added {added or 'at an unknown date'}\n  {text}")
        for b in bad:
            print(f"  PROBLEM {b}")

    for p in found["changed"]:
        show(p, "CHANGED, bundled")
        print(f"  compare: git -C DIR diff {c['revision'][:12]} {rev[:12]} -- {os.path.join(top, p)}")
    for p, other in found["gone"]:
        print(f"\nGONE, bundled: {p}" + (f"\n  the same content is now {', '.join(other)}" if other else ""))
    for p, was in found["again"]:
        show(p, f"CHANGED since the decision {was!r}")
    for p in found["new"]:
        show(p, "NEW")
    n = sum(len(found[k]) for k in ("changed", "gone", "again", "new"))
    print(f"\n{n} to decide; {len(found['open'])} candidates not tested yet; "
          f"{found['old']} files were left out before the record began (baseline {r['baseline'][:12]})")
    return 1 if n else 0


def self_test():
    a, b, c = "a" * 40, "b" * 40, "c" * 40
    good = {"path": "x.yar", "blob": a, "date": "2026-12-26", "decision": "refused", "reason": "Windows only"}
    records = [
        ("valid", a, [good], None), ("no entries", a, [], None), ("short baseline", a[:12], [], "baseline"),
        ("no reason", a, [{**good, "reason": " "}], "no reason"), ("unknown decision", a, [{**good, "decision": "ok"}], "not one of"),
        ("two entries", a, [good, good], "two entries"), ("bundled and refused", a, [{**good, "path": "in.yar"}], "is bundled"),
        ("short id", a, [{**good, "blob": "a1"}], "full git id"), ("no date", a, [{**good, "date": "soon"}], "YYYY-MM-DD"),
        ("field missing", a, [{k: v for k, v in good.items() if k != "blob"}], "needs path"),
        ("unknown field", a, [{**good, "by": "x"}], "nothing else"), ("no rule file", a, [{**good, "path": "x.txt"}], "not a rule file"),
    ]
    fails = []
    for name, base, files, want in records:
        bad = review_problems({"baseline": base, "file": files}, ["in.yar"])
        if (want is None and bad) or (want and not any(want in x for x in bad)):
            fails.append(f"{name}: {bad}")
    none = {"new": [], "changed": [], "gone": [], "again": [], "old": 0, "open": []}
    compares = [
        ("nothing new", {"m": a}, {"m": a}, {"m": a}, {}, {}), ("new file", {"m": a, "n": b}, {"m": a}, {"m": a}, {}, {"new": ["n"]}),
        ("left out before", {"m": a, "n": b}, {"n": b}, {"m": a}, {}, {"old": 1}),
        ("bundled file changed", {"m": b}, {"m": a}, {"m": a}, {}, {"changed": ["m"]}),
        ("bundled file gone", {}, {"m": a}, {"m": a}, {}, {"gone": [("m", [])]}),
        ("bundled file renamed", {"n": a}, {"m": a}, {"m": a}, {}, {"gone": [("m", ["n"])]}),
        ("refused and unchanged", {"n": b}, {}, {}, {"n": (b, "refused")}, {}),
        ("refused and changed", {"n": c}, {}, {}, {"n": (b, "refused")}, {"again": [("n", "refused")]}),
        ("candidate", {"n": b}, {}, {}, {"n": (b, "test")}, {"open": ["n"]}),
    ]
    for name, now, base, mine, decided, want in compares:
        got = compare(now, base, mine, decided)
        if got != {**none, **want}:
            fails.append(f"{name}: {got}")
    conf = {"header": {}, "licence": "MIT"}
    rule = 'rule r { meta: author = "x" condition: %s }\n'
    for name, text, want in [
        ("plain file", rule % "true", None), ("module that is included", 'import "math"\n' + rule % "true", None),
        ("module that is missing", 'import "pe"\n' + rule % "true", "module pe"), ("outside variable", rule % 'filename == "x"', "variable"),
        ("the word in a text", rule.replace('"x"', '"filename"') % "true", None), ("no author", "rule r { condition: true }\n", "no author"),
    ]:
        bad, _ = facts("f", text, conf)
        if (want is None and bad) or (want and not any(want in x for x in bad)):
            fails.append(f"{name}: {bad}")
    with tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q")
        os.mkdir(os.path.join(d, "yara"))
        for p in ("yara/one.yar", "yara/two.txt", "three.yar"):
            with open(os.path.join(d, p), "w", encoding="utf-8") as fh:
                fh.write("text\n")
        git(d, "add", ".")
        tree = git(d, "write-tree").decode().strip()
        want = {"one.yar": blob_id(b"text\n")}
        if rule_blobs(d, tree, "yara") != want or len(rule_blobs(d, tree, "")) != 2:
            fails.append(f"files of a revision: {rule_blobs(d, tree, 'yara')}")
    for f in fails:
        print(f"rule-review self-test: FAIL: {f}", file=sys.stderr)
    if not fails:
        print(f"rule-review self-test: {len(records) + len(compares) + 7} cases pass")
    return 1 if fails else 0


if __name__ == "__main__":
    a = sys.argv[1:]
    try:
        if a == ["check"]:
            sys.exit(check())
        if a == ["self-test"]:
            sys.exit(self_test())
        if a[:1] == ["propose"] and len(a) in (3, 4) and a[1] in bundle.sources():
            sys.exit(propose(*a[1:]))
    except (OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError) as e:
        err = getattr(e, "stderr", None)
        print(f"rule-review: {e}{': ' + err.decode('utf-8', 'replace').strip() if err else ''}", file=sys.stderr)
        sys.exit(2)
    print(__doc__, file=sys.stderr)
    sys.exit(2)
