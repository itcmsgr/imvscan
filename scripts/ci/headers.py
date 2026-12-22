# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Header engine shared by check-headers.sh and apply-headers.sh: parse, render, validate
# Implements: ADR-052
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="worktree,tmp"
#
# Assisted-by: Claude Code (Anthropic) — header parser, validator, writer and self-test implementation
# =============================================================================
"""Header engine. Run only through scripts/ci/check-headers.sh or scripts/ci/apply-headers.sh,
always as `python3 -I` (no user site, no environment, no script directory on sys.path).

  headers.py check [--report] [--all] [--manifest F] [--exemptions F] [--root D] [PATH...]
  headers.py self-test
  headers.py apply [--check] [--manifest F] [--root D] PATH...

Policy: docs/development/HEADER_POLICY.md. Rule IDs (H00..H16) are defined there.
"""
import contextlib
import fnmatch
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

RULE = "=" * 77
RULE_RE = re.compile(r"={20,}")
AI_RE = re.compile(r"claude|anthropic|chatgpt|openai|gpt-?[0-9]|codex|copilot|gemini|bard|deepmind|llama|mistral", re.I)
AUTHOR_KEY_RE = re.compile(r"^(authors?|maintainers?|owner|copyright-owner|co-authored-by|signed-off-by|created-by|written-by)\s*:", re.I)
FORBIDDEN_META = {"author", "authors", "contributors", "maintainer", "co_author", "coauthor"}
KNOWN_META = {"type", "owner", "stability", "privilege", "mutates", "binaries"}
ID_RE = re.compile(r"^(ADR-[0-9]{3}[a-z]?|AC-[0-9]{2}|SEC-[0-9]{3}|R[0-9]{2}|D-[0-9]{2})$")
ID_SCAN_RE = re.compile(r"\b(ADR-[0-9]{3}[a-z]?|AC-[0-9]{2}|SEC-[0-9]{3}|R[0-9]{2}|D-[0-9]{2})\b")
ASSIST_RE = re.compile(r"^(?P<tool>[^()]+ \([^()]+\)) — (?P<contrib>\S.*)$")
GENERIC = {"help", "assistance", "misc", "various", "code", "everything", "support", "general", "stuff", "ai"}
CODE_KINDS = {"rust", "shell", "python"}
DEFAULT_MANIFEST = "docs/development/headers.toml"


def die(msg, code=2):
    print(f"headers: {msg}", file=sys.stderr)
    sys.exit(code)


# ---------------------------------------------------------------------------------------------
# file classification and parsing
# ---------------------------------------------------------------------------------------------
def file_kind(root, rel):
    ext = os.path.splitext(rel)[1]
    k = {".rs": "rust", ".sh": "shell", ".py": "python", ".toml": "toml", ".yml": "yaml", ".yaml": "yaml"}.get(ext)
    if k or ext:
        return k
    try:
        with open(os.path.join(root, rel), "rb") as f:
            first = f.readline(200).decode("utf-8", "replace")
    except OSError:
        return None
    if first.startswith("#!"):
        if re.search(r"\b(ba|da|z)?sh\b", first):
            return "shell"
        if "python" in first:
            return "python"
    return None


def prefix(kind):
    return "//" if kind == "rust" else "#"


def parse(text, kind):
    """Leading comment region and the managed block inside it (None if absent)."""
    lines = text.split("\n")
    p = prefix(kind)
    start = 0
    if kind != "rust" and lines and lines[0].startswith("#!"):
        start = 1
    if kind == "python" and len(lines) > start and re.match(r"^#.*coding[:=]", lines[start]):
        start += 1
    region = []
    for line in lines[start:]:
        if kind == "rust":
            if not line.startswith("//") or line.startswith("//!") or line.startswith("///"):
                break
        elif not line.startswith("#") or line.startswith("#!"):
            break
        region.append(line)
    body = [ln[len(p):][1:] if ln[len(p):].startswith(" ") else ln[len(p):] for ln in region]
    rules = [i for i, b in enumerate(body) if RULE_RE.fullmatch(b.strip())]
    block = None
    if len(rules) >= 3 and rules[1] == rules[0] + 2:
        block = (rules[0], rules[2])
        if kind == "rust" and rules[0] == 1:
            block = (0, rules[2])
    return {"lines": lines, "start": start, "region": region, "body": body, "block": block, "rules": rules}


def fields(parsed):
    """Fields of the managed block (lists, so duplicates are visible)."""
    b0, b1 = parsed["block"]
    f = {"spdx": [], "copyright": [], "purpose": [], "implements": [], "assisted": [], "meta": {}, "banner": None, "bad_meta": []}
    body = parsed["body"][b0:b1 + 1]
    rules = [i for i, b in enumerate(body) if RULE_RE.fullmatch(b.strip())]
    f["banner"] = body[rules[0] + 1].strip() if rules else None
    for b in body:
        s = b.rstrip()
        if s.startswith("SPDX-License-Identifier:"):
            f["spdx"].append(s.split(":", 1)[1].strip())
        elif s.startswith("SPDX-FileCopyrightText:"):
            f["copyright"].append(s.split(":", 1)[1].strip())
        elif s.startswith("Purpose:"):
            f["purpose"].append(s.split(":", 1)[1].strip())
        elif s.startswith("Implements:"):
            f["implements"].append(s.split(":", 1)[1].strip())
        elif s.startswith("Assisted-by:"):
            f["assisted"].append(s.split(":", 1)[1].strip())
        elif s.startswith("meta:"):
            m = re.fullmatch(r'meta:([a-z_.]+)="([^"]*)"', s)
            if not m:
                f["bad_meta"].append(s)
            else:
                f["meta"].setdefault(m.group(1), []).append(m.group(2))
    return f


# ---------------------------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------------------------
def load_manifest(root, path):
    full = path if os.path.isabs(path) else os.path.join(root, path)
    try:
        with open(full, "rb") as f:
            m = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        die(f"cannot load manifest {path}: {e}")
    for k in ("policy", "vocab"):
        if k not in m:
            die(f"manifest {path}: missing [{k}]")
    m.setdefault("files", {})
    m.setdefault("exempt", [])
    return m


def read_exemptions(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                out.append({"glob": line.split()[0], "class": "EXEMPTIONS_FILE", "reason": path})
    return out


def globmatch(path, pat):
    if fnmatch.fnmatchcase(path, pat):
        return True
    return pat.startswith("**/") and fnmatch.fnmatchcase(path, pat[3:])


def known_ids(root):
    ids = set()
    for d, _, fs in os.walk(os.path.join(root, "docs")):
        for fn in fs:
            if fn.endswith(".md"):
                try:
                    with open(os.path.join(d, fn), encoding="utf-8", errors="replace") as f:
                        ids.update(ID_SCAN_RE.findall(f.read()))
                except OSError:
                    pass
    return ids


def render(kind, rec, pol):
    p = prefix(kind)

    def c(s=""):
        return p if not s else f"{p} {s}"

    out = []
    if kind == "rust":
        out.append(c(f"SPDX-License-Identifier: {pol['license']}"))
    out += [c(RULE), c(pol["banner"]), c(RULE)]
    if kind != "rust":
        out.append(c(f"SPDX-License-Identifier: {pol['license']}"))
    out += [c(f"SPDX-FileCopyrightText: {pol['copyright']}"), c(),
            c(f"Purpose: {rec['purpose']}"), c(f"Implements: {', '.join(rec.get('implements', [])) or 'none'}"), c(),
            c(f'meta:type="{rec["type"]}"'), c(f'meta:owner="{pol["owner"]}"'), c(f'meta:stability="{rec["stability"]}"')]
    if "privilege" in rec:
        out.append(c(f'meta:privilege="{rec["privilege"]}"'))
    if "mutates" in rec:
        out.append(c(f'meta:mutates="{",".join(rec["mutates"])}"'))
    out.append(c())
    out += [c(f"Assisted-by: {a}") for a in rec["assisted_by"]]
    out.append(c(RULE))
    return out


# ---------------------------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------------------------
def check_assisted(values, tools):
    errs = []
    if not values:
        return ["H11 no Assisted-by line (use 'Assisted-by: none' when no AI tool contributed)"]
    if "none" in values and len(values) > 1:
        errs.append("H11 'Assisted-by: none' must be the only Assisted-by line")
    for v in values:
        if v == "none":
            continue
        m = ASSIST_RE.match(v)
        if not m:
            errs.append(f"H11 malformed Assisted-by '{v}' (expected '<Tool> (<Provider>) — <specific contribution>')")
            continue
        if m.group("tool") not in tools:
            errs.append(f"H11 Assisted-by tool '{m.group('tool')}' not in [vocab].tools")
        contrib = m.group("contrib").strip().rstrip(".")
        if contrib.lower() in GENERIC or len(contrib.split()) < 2:
            errs.append(f"H11 Assisted-by contribution '{contrib}' is not specific")
    return errs


def check_record(rel, kind, rec, voc, ids):
    """Manifest record validation (H16)."""
    errs = []
    for k in ("purpose", "type", "stability", "assisted_by"):
        if k not in rec:
            errs.append(f"H16 manifest record lacks '{k}'")
    if kind in CODE_KINDS:
        for k in ("privilege", "mutates"):
            if k not in rec:
                errs.append(f"H16 manifest record lacks '{k}' (required for {kind})")
    if errs:
        return errs
    if "\n" in rec["purpose"] or not rec["purpose"].strip():
        errs.append("H16 purpose must be one non-empty line")
    for k in ("type", "stability", "privilege"):
        if k in rec and rec[k] not in voc[k]:
            errs.append(f"H16 {k}='{rec[k]}' not in vocabulary {voc[k]}")
    if "mutates" in rec:
        if not rec["mutates"] or any(v not in voc["mutates"] for v in rec["mutates"]) or ("none" in rec["mutates"] and len(rec["mutates"]) > 1):
            errs.append(f"H16 mutates={rec['mutates']} invalid (vocabulary {voc['mutates']}; 'none' alone)")
    for i in rec.get("implements", []):
        if not ID_RE.match(i):
            errs.append(f"H16 implements ID '{i}' malformed")
        elif i not in ids:
            errs.append(f"H16 implements ID '{i}' not found in docs/")
    errs += ["H16 " + e[4:] for e in check_assisted(rec["assisted_by"], voc["tools"])]
    for e in rec.get("proposed_assisted_by", []):
        if not ASSIST_RE.match(e):
            errs.append(f"H16 proposed_assisted_by '{e}' malformed")
    return errs


def check_file(root, rel, kind, rec, man, ids):
    """Returns (status, errors); status ok | bad | noblock (noblock may still carry H12 errors)."""
    pol, voc = man["policy"], man["vocab"]
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        return "bad", [f"H00 unreadable: {e}"]
    ps = parse(text, kind)
    errs = []
    # H12 applies to the whole leading comment region, block or not.
    for b in ps["body"]:
        s = b.strip()
        if AUTHOR_KEY_RE.match(s) and AI_RE.search(s):
            errs.append(f"H12 AI named as owner/author: '{s}'")
        m = re.match(r"meta:([a-z_.]+)=", s)
        if m and m.group(1) in FORBIDDEN_META:
            errs.append(f"H12 forbidden field meta:{m.group(1)} (credit AI with Assisted-by, never as author/contributor)")
        if s.startswith("meta:owner=") and AI_RE.search(s):
            errs.append(f"H12 AI named as owner: '{s}'")
        if s.startswith("SPDX-FileCopyrightText:") and AI_RE.search(s):
            errs.append(f"H12 AI named in copyright: '{s}'")
    if ps["block"] is None:
        return "noblock", errs
    f = fields(ps)
    if f["banner"] != pol["banner"]:
        errs.append(f"H03 banner must be '{pol['banner']}'")
    spdx_all = [b for b in ps["body"] if b.startswith("SPDX-License-Identifier:")]
    if f["spdx"] != [pol["license"]] or len(spdx_all) != 1:
        errs.append(f"H01 exactly one 'SPDX-License-Identifier: {pol['license']}' required in the header")
    if kind == "rust" and ps["lines"][0] != f"// SPDX-License-Identifier: {pol['license']}":
        errs.append("H01 Rust: line 1 must be '// SPDX-License-Identifier: MPL-2.0'")
    if f["copyright"] != [pol["copyright"]]:
        errs.append(f"H02 SPDX-FileCopyrightText must be exactly '{pol['copyright']}'")
    if len(f["purpose"]) != 1 or not f["purpose"][0]:
        errs.append("H04 exactly one non-empty 'Purpose:' line required")
    if len(f["implements"]) != 1:
        errs.append("H05 exactly one 'Implements:' line required ('none' if no requirement applies)")
    elif f["implements"][0] != "none":
        for i in [x.strip() for x in f["implements"][0].split(",")]:
            if not ID_RE.match(i):
                errs.append(f"H05 Implements ID '{i}' malformed")
            elif i not in ids:
                errs.append(f"H05 Implements ID '{i}' not found in docs/")
    meta = f["meta"]
    for bad in f["bad_meta"]:
        errs.append(f"H06 malformed meta line '{bad}' (expected meta:key=\"value\")")
    for k, v in meta.items():
        if len(v) > 1:
            errs.append(f"H06 duplicate meta:{k}")
        if k not in KNOWN_META and k not in FORBIDDEN_META:
            errs.append(f"H06 unknown field meta:{k}")
    req = ["type", "owner", "stability"] + (["privilege", "mutates"] if kind in CODE_KINDS else [])
    for k in req:
        if k not in meta:
            errs.append(f"H06 missing meta:{k}")
    if "type" in meta and meta["type"][0] not in voc["type"]:
        errs.append(f"H06 meta:type='{meta['type'][0]}' not in {voc['type']}")
    if "owner" in meta and meta["owner"][0] != pol["owner"]:
        errs.append(f"H07 meta:owner must be exactly '{pol['owner']}'")
    if "stability" in meta and meta["stability"][0] not in voc["stability"]:
        errs.append(f"H08 meta:stability='{meta['stability'][0]}' not in {voc['stability']}")
    if "privilege" in meta and meta["privilege"][0] not in voc["privilege"]:
        errs.append(f"H09 meta:privilege='{meta['privilege'][0]}' not in {voc['privilege']}")
    if "mutates" in meta:
        mv = meta["mutates"][0].split(",")
        if any(v not in voc["mutates"] for v in mv) or ("none" in mv and len(mv) > 1):
            errs.append(f"H10 meta:mutates='{meta['mutates'][0]}' invalid (vocabulary {voc['mutates']}; 'none' alone)")
    errs += check_assisted(f["assisted"], voc["tools"])
    if rec is None:
        errs.append(f"H14 header present but no record in {DEFAULT_MANIFEST}")
    elif not errs:
        b0, b1 = ps["block"]
        if ps["region"][b0:b1 + 1] != render(kind, rec, pol):
            errs.append("H13 header differs from its manifest record (run scripts/ci/apply-headers.sh on it)")
    return ("bad" if errs else "ok"), errs


def list_files(root):
    if os.path.isdir(os.path.join(root, ".git")) or os.path.isfile(os.path.join(root, ".git")):
        r = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True)
        if r.returncode != 0:
            die(f"git ls-files failed: {r.stderr.decode(errors='replace').strip()}")
        cand = r.stdout.decode().split("\0")
    else:
        cand = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in (".git", "target")]
            cand += [os.path.relpath(os.path.join(d, x), root) for x in fs]
    return sorted({c for c in cand if c and os.path.isfile(os.path.join(root, c))})


def in_scope(rel, scopes):
    return not scopes or any(rel == s.rstrip("/") or rel.startswith(s.rstrip("/") + "/") for s in scopes)


def cmd_check(args, out=print):
    report = all_ = False
    manifest, root, extra_ex, scopes = DEFAULT_MANIFEST, None, [], []
    it = iter(args)
    for a in it:
        if a == "--report":
            report = True
        elif a == "--all":
            all_ = True
        elif a == "--manifest":
            manifest = next(it, None) or die("--manifest needs a file")
        elif a == "--root":
            root = next(it, None) or die("--root needs a directory")
        elif a == "--exemptions":
            extra_ex.append(next(it, None) or die("--exemptions needs a file"))
        elif a.startswith("-"):
            die(f"unknown option {a}")
        else:
            scopes.append(a)
    root = os.path.abspath(root or ".")
    man = load_manifest(root, manifest)
    exempt = list(man["exempt"])
    for e in extra_ex:
        exempt += read_exemptions(e)
    enforce = man["policy"].get("enforce", [])
    ids = known_ids(root)
    counts = {"governed": 0, "exempt": 0, "ok": 0, "fail": 0, "pending": 0}
    fails, pend = [], []

    def enforced(rel):
        return all_ or any(rel == e or rel.startswith(e) for e in enforce)

    files = list_files(root)
    present = set(files)
    for rel in files:
        if not in_scope(rel, scopes):
            continue
        if any(globmatch(rel, e["glob"]) for e in exempt):
            counts["exempt"] += 1
            continue
        kind = file_kind(root, rel)
        if kind is None:
            continue
        counts["governed"] += 1
        rec = man["files"].get(rel)
        rec_errs = check_record(rel, kind, rec, man["vocab"], ids) if rec is not None else []
        status, errs = check_file(root, rel, kind, rec, man, ids)  # status: ok | bad | noblock
        errs = rec_errs + errs
        gaps = []
        if status == "noblock":
            gaps.append("H00 no managed header block")
        if rec is None and status == "noblock":
            gaps.append(f"H14 no record in {DEFAULT_MANIFEST}")
        if errs or (gaps and enforced(rel)):
            counts["fail"] += 1
            fails.append((rel, errs + (gaps if enforced(rel) else [])))
            if gaps and not enforced(rel):
                pend.append((rel, gaps))
        elif gaps:
            counts["pending"] += 1
            pend.append((rel, gaps))
        else:
            counts["ok"] += 1
    for rel in sorted(man["files"]):
        if rel not in present and in_scope(rel, scopes):
            if enforced(rel):
                counts["fail"] += 1
                fails.append((rel, ["H15 manifest record for a file that does not exist"]))
            else:
                counts["pending"] += 1
                pend.append((rel, ["H15 manifest record for a file that does not exist (yet)"]))
    for rel, errs in fails:
        for e in errs:
            out(f"FAIL {rel}: {e}")
    for rel, gaps in pend:
        out(f"PEND {rel}: {'; '.join(gaps)}")
    if report:
        prop = [(r, p) for r, rec in sorted(man["files"].items()) for p in rec.get("proposed_assisted_by", []) if in_scope(r, scopes)]
        if prop:
            out("OWNER-CONFIRM proposed credits (not written into headers until moved to assisted_by):")
            for r, p in prop:
                out(f"  {r}: Assisted-by: {p}")
    mode = "report" if report else ("strict --all" if all_ else "strict")
    out(f"check-headers ({mode}): {counts['governed']} governed, {counts['exempt']} exempt, {counts['ok']} ok, "
        f"{counts['fail']} FAIL, {counts['pending']} pending; enforced scope: {'all' if all_ else ', '.join(enforce) or 'none'}")
    if report:
        return 0
    return 1 if counts["fail"] else 0


# ---------------------------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------------------------
def apply_one(root, rel, man, check_only):
    kind = file_kind(root, rel)
    if kind is None:
        return f"skip {rel}: not a header-governed file type"
    rec = man["files"].get(rel)
    if rec is None:
        die(f"{rel}: no record in the manifest; add one first", 1)
    errs = check_record(rel, kind, rec, man["vocab"], known_ids(root))
    if errs:
        die(f"{rel}: invalid manifest record: {'; '.join(errs)}", 1)
    full = os.path.join(root, rel)
    with open(full, encoding="utf-8") as f:
        text = f.read()
    ps = parse(text, kind)
    lines, start, region = ps["lines"], ps["start"], ps["region"]
    new = render(kind, rec, man["policy"])
    if ps["block"] is not None:
        b0, b1 = ps["block"]
        out = lines[:start + b0] + new + lines[start + b1 + 1:]
    else:
        drop = 0
        if region and re.match(r"^(//|#) ?SPDX-License-Identifier:", region[0]):
            drop = 1
        out = lines[:start] + new + lines[start + drop:]
    result = "\n".join(out)
    if result == text:
        return f"unchanged {rel}"
    if check_only:
        return f"would-update {rel}"
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(full), prefix=".hdr-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(result)
        shutil.copymode(full, tmp)
        os.replace(tmp, full)
    except BaseException:
        os.unlink(tmp)
        raise
    return f"updated {rel}"


def cmd_apply(args):
    check_only = False
    manifest, root, targets = DEFAULT_MANIFEST, None, []
    it = iter(args)
    for a in it:
        if a == "--check":
            check_only = True
        elif a == "--manifest":
            manifest = next(it, None) or die("--manifest needs a file")
        elif a == "--root":
            root = next(it, None) or die("--root needs a directory")
        elif a.startswith("-"):
            die(f"unknown option {a}")
        else:
            targets.append(a)
    if not targets:
        die("apply: name the files or directories to update (no implicit whole-tree run)")
    root = os.path.abspath(root or ".")
    man = load_manifest(root, manifest)
    files = list_files(root)
    sel = [f for f in files if in_scope(f, targets) and f in man["files"]]
    missing = [t for t in targets if not any(in_scope(f, [t]) for f in files)]
    if missing:
        die(f"apply: no such file or directory in the tree: {', '.join(missing)}")
    unrec = [f for f in files if in_scope(f, targets) and f not in man["files"] and file_kind(root, f)
             and not any(globmatch(f, e["glob"]) for e in man["exempt"])]
    for f in unrec:
        print(f"skip {f}: no manifest record")
    changed = 0
    for f in sel:
        msg = apply_one(root, f, man, check_only)
        print(msg)
        changed += msg.startswith(("updated", "would-update"))
    return 1 if (check_only and changed) else 0


# ---------------------------------------------------------------------------------------------
# self-test: every rule must be observed to fail (falsifiability), and apply must be idempotent
# ---------------------------------------------------------------------------------------------
def self_test():
    tmp = tempfile.mkdtemp(prefix="imvscan-hdr-selftest-")
    failures = []
    try:
        os.makedirs(os.path.join(tmp, "docs"))
        with open(os.path.join(tmp, "docs", "REG.md"), "w") as f:
            f.write("ADR-052 AC-03 SEC-006 R39\n")
        ab = ["Claude Code (Anthropic) — implementation and regression testing"]
        recs = {
            "e/good.rs": dict(purpose="Rust fixture", implements=["ADR-052"], type="module", stability="DRAFT", privilege="unprivileged", mutates=["none"], assisted_by=ab),
            "e/good.sh": dict(purpose="Shell fixture", implements=[], type="ci-gate", stability="DRAFT", privilege="unprivileged", mutates=["tmp"], assisted_by=["none"]),
            "e/good.py": dict(purpose="Python fixture", implements=["AC-03"], type="bench-tool", stability="DRAFT", privilege="unprivileged", mutates=["output"], assisted_by=ab),
            "e/good.toml": dict(purpose="TOML fixture", implements=[], type="config", stability="DRAFT", assisted_by=ab),
        }
        bodies = {"e/good.rs": "// SPDX-License-Identifier: MPL-2.0\n//! Module docs.\n\npub fn f() {}\n",
                  "e/good.sh": "#!/bin/sh\n# SPDX-License-Identifier: MPL-2.0\n# Usage notes.\nset -eu\n",
                  "e/good.py": '#!/usr/bin/env python3\n"""Doc."""\nprint(1)\n',
                  "e/good.toml": "[a]\nb = 1\n"}
        mutations = {  # name: (base, (old, new) or callable, expected rule)
            "owner.sh": ("e/good.sh", ('meta:owner="Antonios Voulvoulis / ITCMS"', 'meta:owner="identity"'), "H07"),
            "aiowner.sh": ("e/good.sh", ('meta:owner="Antonios Voulvoulis / ITCMS"', 'meta:owner="Claude Code (Anthropic)"'), "H12"),
            "author.rs": ("e/good.rs", ("// Purpose:", "// Author: ChatGPT (OpenAI)\n// Purpose:"), "H12"),
            "contrib.sh": ("e/good.sh", ("# Purpose:", "# meta:contributors=ChatGPT (OpenAI) - Architecture and implementation guidance\n# Purpose:"), "H12"),
            "copy.py": ("e/good.py", ("<contact@itcms.gr>", "<contact@nftban.com>"), "H02"),
            "nospdx.sh": ("e/good.sh", ("# SPDX-License-Identifier: MPL-2.0\n", ""), "H01"),
            "spdx2.rs": ("e/good.rs", ("// SPDX-License-Identifier: MPL-2.0\n", "// x\n// SPDX-License-Identifier: MPL-2.0\n"), "H01"),
            "stab.rs": ("e/good.rs", ('meta:stability="DRAFT"', 'meta:stability="beta"'), "H08"),
            "priv.sh": ("e/good.sh", ('meta:privilege="unprivileged"', 'meta:privilege="sudo"'), "H09"),
            "mut.sh": ("e/good.sh", ('meta:mutates="tmp"', 'meta:mutates="none,tmp"'), "H10"),
            "type.py": ("e/good.py", ('meta:type="bench-tool"', 'meta:type="helper"'), "H06"),
            "nomut.py": ("e/good.py", ('# meta:mutates="output"\n', ""), "H06"),
            "abmal.rs": ("e/good.rs", ("Assisted-by: Claude Code (Anthropic) — implementation", "Assisted-by: Claude Code - implementation"), "H11"),
            "abgen.rs": ("e/good.rs", ("— implementation and regression testing", "— help"), "H11"),
            "abnone.sh": ("e/good.sh", ("# Assisted-by: none", "# Assisted-by: none\n# Assisted-by: ChatGPT (OpenAI) — design review of fixture"), "H11"),
            "abmiss.sh": ("e/good.sh", ("# Assisted-by: none\n", ""), "H11"),
            "abtool.rs": ("e/good.rs", ("Claude Code (Anthropic)", "Gemini (Google)"), "H11"),
            "impl.rs": ("e/good.rs", ("Implements: ADR-052", "Implements: ADR-999"), "H05"),
            "implfmt.rs": ("e/good.rs", ("Implements: ADR-052", "Implements: HLD 4.2"), "H05"),
            "banner.toml": ("e/good.toml", ("iMVScan — Intelligent Malware & Virus Scanner", "MVScan"), "H03"),
            "purpose.toml": ("e/good.toml", ("# Purpose: TOML fixture\n", ""), "H04"),
            "drift.rs": ("e/good.rs", ("Purpose: Rust fixture", "Purpose: Something else"), "H13"),
        }
        pol = {"banner": "iMVScan — Intelligent Malware & Virus Scanner", "owner": "Antonios Voulvoulis / ITCMS",
               "copyright": "Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>", "license": "MPL-2.0"}

        def tq(v):
            return "[" + ", ".join('"' + x + '"' for x in v) + "]" if isinstance(v, list) else '"' + v + '"'

        def manifest(records, enforce):
            s = "[policy]\n" + "".join(f'{k} = "{v}"\n' for k, v in pol.items()) + f"enforce = {tq(enforce)}\n"
            s += ('[vocab]\ntype = ["module","ci-gate","bench-tool","config"]\nstability = ["DRAFT","STABLE"]\n'
                  'privilege = ["unprivileged","root"]\nmutates = ["none","tmp","output"]\n'
                  'tools = ["Claude Code (Anthropic)", "ChatGPT (OpenAI)"]\n[[exempt]]\nglob = "**/*.md"\nclass = "X"\nreason = "t"\n')
            for r, rec in records.items():
                s += f'[files."{r}"]\n' + "".join(f"{k} = {tq(v)}\n" for k, v in rec.items())
            with open(os.path.join(tmp, "h.toml"), "w") as f:
                f.write(s)

        os.makedirs(os.path.join(tmp, "e"))
        os.makedirs(os.path.join(tmp, "p"))
        for r, b in bodies.items():
            with open(os.path.join(tmp, r), "w") as f:
                f.write(b)
        manifest(recs, ["e/"])
        cap = []
        with contextlib.redirect_stdout(io.StringIO()):
            if cmd_apply(["--root", tmp, "--manifest", "h.toml", "e"]) != 0:
                failures.append("apply failed on fixtures")
            snap = {r: open(os.path.join(tmp, r)).read() for r in bodies}
            cmd_apply(["--root", tmp, "--manifest", "h.toml", "e"])
            recheck = cmd_apply(["--root", tmp, "--manifest", "h.toml", "--check", "e"])
        for r in bodies:
            if open(os.path.join(tmp, r)).read() != snap[r]:
                failures.append(f"apply not idempotent on {r}")
        if snap["e/good.rs"].count("SPDX-License-Identifier") != 1 or not snap["e/good.rs"].startswith("// SPDX-License-Identifier: MPL-2.0\n// ===="):
            failures.append("Rust header layout wrong (SPDX must stay line 1, legacy line replaced)")
        if "//! Module docs." not in snap["e/good.rs"] or "# Usage notes." not in snap["e/good.sh"] or not snap["e/good.sh"].startswith("#!/bin/sh\n# ===="):
            failures.append("apply lost existing module docs / shebang")
        if recheck != 0:
            failures.append("apply --check reports changes after apply")
        if cmd_check(["--root", tmp, "--manifest", "h.toml"], out=cap.append) != 0:
            failures.append("clean fixtures did not pass: " + " | ".join(cap))
        # Mutations: each must fail with its rule.
        for name, (base, (old, new), rule) in mutations.items():
            dst = "p/" + name
            if old not in snap[base]:
                failures.append(f"mutation {name}: pattern not found in base")
                continue
            with open(os.path.join(tmp, dst), "w") as f:
                f.write(snap[base].replace(old, new, 1))
            recs2 = dict(recs)
            recs2[dst] = recs[base]
            manifest(recs2, ["e/", "p/"])
            cap = []
            rc = cmd_check(["--root", tmp, "--manifest", "h.toml", "p/" + name], out=cap.append)
            if rc == 0 or not any(f" {rule} " in c for c in cap):
                failures.append(f"mutation {name}: expected {rule} failure, got rc={rc}: " + " | ".join(cap[:3]))
            os.unlink(os.path.join(tmp, dst))
        # Gap handling: unheadered file outside the enforced scope is pending, inside it fails;
        # --report always exits 0; stale record fails when enforced; exemptions file honoured.
        with open(os.path.join(tmp, "p", "bare.sh"), "w") as f:
            f.write("#!/bin/sh\necho hi\n")
        manifest(recs, ["e/"])
        cap = []
        if cmd_check(["--root", tmp, "--manifest", "h.toml"], out=cap.append) != 0 or not any(c.startswith("PEND p/bare.sh") for c in cap):
            failures.append("unenforced gap should be PEND with exit 0: " + " | ".join(cap))
        manifest(recs, ["e/", "p/"])
        if cmd_check(["--root", tmp, "--manifest", "h.toml"], out=cap.append) == 0:
            failures.append("enforced gap should fail")
        if cmd_check(["--root", tmp, "--manifest", "h.toml", "--report"], out=cap.append) != 0:
            failures.append("--report must exit 0")
        with open(os.path.join(tmp, "ex.txt"), "w") as f:
            f.write("p/bare.sh  # test exemption\n")
        cap = []
        if cmd_check(["--root", tmp, "--manifest", "h.toml", "--exemptions", os.path.join(tmp, "ex.txt")], out=cap.append) != 0:
            failures.append("exemptions file not honoured: " + " | ".join(cap))
        os.unlink(os.path.join(tmp, "p", "bare.sh"))
        recs3 = dict(recs)
        recs3["e/gone.rs"] = recs["e/good.rs"]
        manifest(recs3, ["e/"])
        cap = []
        if cmd_check(["--root", tmp, "--manifest", "h.toml"], out=cap.append) == 0 or not any(" H15 " in c for c in cap):
            failures.append("stale enforced manifest record should fail H15")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for f in failures:
        print(f"SELF-TEST FAIL: {f}", file=sys.stderr)
    print(f"check-headers self-test: {'FAILED' if failures else 'OK'} ({len(mutations)} mutations, apply idempotence, scope, report, exemptions, stale records)")
    return 1 if failures else 0


def main(argv):
    if not argv:
        die(__doc__)
    cmd, rest = argv[0], argv[1:]
    if cmd == "check":
        return cmd_check(rest)
    if cmd == "apply":
        return cmd_apply(rest)
    if cmd == "self-test":
        return self_test()
    die(f"unknown command {cmd}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
