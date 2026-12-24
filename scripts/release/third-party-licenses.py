# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Third-party inventory over all targets, licence texts, completeness and staleness checks
# Implements: ADR-048
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — generator, licence checks and negative tests
# =============================================================================
"""Third-party inventory, licence texts and checks.

  third-party-licenses.py notices  [METADATA_JSON]   THIRD_PARTY_NOTICES.md on stdout
  third-party-licenses.py licenses [METADATA_JSON]   THIRD_PARTY_LICENSES.txt on stdout
  third-party-licenses.py check                      both committed files are current and complete
  third-party-licenses.py self-test                  negative tests of the rules below
  third-party-licenses.py extract-rust-std HTML NAME...   in-tree and named-crate notices of the Rust library

Rules (any violation is an error, never a warning):
  * the inventory is the union over every target in TARGETS and over default and all features;
  * every licence expression is parsed (AND, OR, WITH, and the legacy "/") and must be satisfied
    by texts found in the crate source or in packaging/licenses/sources.toml;
  * supplementary texts are pinned by crate version and SHA-256, unused entries are refused;
  * a dead repository address is replaced only for the recorded crate version and declared address;
  * texts are merged only when they are identical after line-end normalisation, so a different
    copyright line always stays a different text.
No network access: the crate sources are those cargo has already fetched for Cargo.lock.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LICDIR = "packaging/licenses"
# Packaged today: x86_64 gnu (DEB, RPM) and musl (portable). aarch64 is built for compatibility evidence.
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl",
           "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl")
FEATURES = ((), ("--all-features",))
NAME = re.compile(r"(?i)^(.*[-_.])?(un)?licen[sc]e|^copying|^copyright|^notice|^patents|^authors")
NOT_TEXT = (".rs", ".py", ".sh", ".toml", ".html", ".json", ".c", ".h")
# What a text must contain to count as the text of a licence.
MARK = {
    "MIT": [r"Permission is hereby granted, free of charge, to any person obtaining", r"without warranty of any kind"],
    # MIT without the condition to keep the notice: the disclaimer follows the grant directly.
    "MIT-0": [r"Permission is hereby granted, free of charge, to any person obtaining", r"furnished to do so\. THE SOFTWARE IS PROVIDED"],
    "Apache-2.0": [r"Apache License\s+Version 2\.0, January 2004", r"9\. Accepting Warranty or Additional Liability"],
    "LLVM-exception": [r"LLVM Exceptions to the Apache 2\.0 License", r"embedded into an Object form"],
    "BSD-3-Clause": [r"Redistributions in binary form must reproduce", r"Neither the name"],
    "BSD-2-Clause": [r"Redistributions in binary form must reproduce"],
    "Zlib": [r"provided 'as-is', without any express or implied\s+warranty", r"Altered source versions must be plainly marked"],
    "Unlicense": [r"free and unencumbered software released into the public domain"],
    "Unicode-3.0": [r"UNICODE LICENSE V3", r"Unicode, Inc"],
    "ISC": [r"Permission to use, copy, modify, and/or distribute this software"],
    "NCSA": [r"University of Illinois", r"Redistributions in binary form must reproduce"],
    "CC0-1.0": [r"CC0 1\.0 Universal"],
}


class Problem(Exception):
    pass


# ---- licence expressions -------------------------------------------------------------------
def parse(expr):
    """SPDX expression to a tree: ("id", name) | ("with", a, b) | ("and"|"or", a, b)."""
    s = re.sub(r"\s*/\s*", " OR ", expr)
    tok = re.findall(r"\(|\)|[A-Za-z0-9.+:-]+", s)
    if re.sub(r"[\s()]|[A-Za-z0-9.+:-]", "", s) or not tok:
        raise Problem(f"cannot read licence expression {expr!r}")
    pos = 0

    def peek():
        return tok[pos].upper() if pos < len(tok) else None

    def take():
        nonlocal pos
        if pos >= len(tok):
            raise Problem(f"licence expression ends early: {expr!r}")
        pos += 1
        return tok[pos - 1]

    def atom():
        t = take()
        if t == "(":
            n = either()
            if take() != ")":
                raise Problem(f"unbalanced licence expression {expr!r}")
            return n
        if t == ")" or t.upper() in ("AND", "OR", "WITH"):
            raise Problem(f"unexpected {t!r} in licence expression {expr!r}")
        if peek() == "WITH":
            take()
            return ("with", ("id", t), ("id", take()))
        return ("id", t)

    def both():
        n = atom()
        while peek() == "AND":
            take()
            n = ("and", n, atom())
        return n

    def either():
        n = both()
        while peek() == "OR":
            take()
            n = ("or", n, both())
        return n
    tree = either()
    if pos != len(tok):
        raise Problem(f"trailing text in licence expression {expr!r}")
    return tree


def show(t, inner=False):
    if t[0] == "id":
        return t[1]
    if t[0] == "with":
        return f"{t[1][1]} WITH {t[2][1]}"
    s = f" {t[0].upper()} ".join(show(x, True) for x in t[1:])
    return f"({s})" if inner else s


def has_text(name, texts):
    if name not in MARK:
        raise Problem(f"no text rule for licence {name!r}: add it to MARK")
    return any(all(re.search(p, x, re.I) for p in MARK[name]) for x in (re.sub(r"\s+", " ", t) for t in texts))


def satisfied(t, texts):
    if t[0] == "id":
        return has_text(t[1], texts)
    a, b = satisfied(t[1], texts), satisfied(t[2], texts)
    return (a or b) if t[0] == "or" else (a and b)


# ---- inventory -----------------------------------------------------------------------------
def metadata(target, features):
    p = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target, *features],
                       capture_output=True, text=True, cwd=REPO)
    if p.returncode:
        raise Problem(f"cargo metadata failed for {target}: {p.stderr.strip()[-400:]}")
    m = json.loads(p.stdout)
    # The metadata also lists crates that only a switched-off option of another crate names. The tree has what is built.
    t = subprocess.run(["cargo", "tree", "--workspace", "--locked", "--target", target, "-e", "normal,build", "--prefix", "none", "-f", "{p}", *features],
                       capture_output=True, text=True, cwd=REPO)
    if t.returncode:
        raise Problem(f"cargo tree failed for {target}: {t.stderr.strip()[-400:]}")
    m["built"] = sorted({tuple(x.split()[:2]) for x in t.stdout.splitlines() if x.strip()})
    return m


def walk(m):
    """Package id to True (linked) or False (runs only inside the compiler) for the normal graph."""
    pk = {p["id"]: p for p in m["packages"]}
    nodes = {n["id"]: n for n in m["resolve"]["nodes"]}
    macro = {i for i, p in pk.items() if any("proc-macro" in t["kind"] for t in p["targets"])}
    # Both programs of the package: the scanner, and the updater when the metadata has it.
    roots = [i for i, p in pk.items() if i == m["resolve"]["root"] or p["name"] == "imvscan-update"]
    seen = {}
    todo = [(i, True) for i in roots]
    while todo:
        i, linked = todo.pop()
        for d in nodes[i]["deps"]:
            if not any(k["kind"] is None for k in d["dep_kinds"]):
                continue
            j = d["pkg"]
            if "built" in m and (pk[j]["name"], "v" + pk[j]["version"]) not in {tuple(x) for x in m["built"]}:
                continue
            if j in roots:
                continue
            link = linked and j not in macro
            if j not in seen or (link and not seen[j]):
                seen[j] = link
                todo.append((j, link))
    return pk, nodes, seen


def inventory(metas):
    """[(target, metadata)] to {(name, version): crate}."""
    crates = {}
    for target, m in metas:
        pk, nodes, seen = walk(m)
        for i, linked in seen.items():
            p = pk[i]
            c = crates.setdefault((p["name"], p["version"]), {
                "name": p["name"], "version": p["version"], "license": p.get("license"),
                "repository": p.get("repository") or "", "dir": os.path.dirname(p["manifest_path"]),
                "authors": p.get("authors") or [], "targets": set(), "linked": False, "features": set()})
            c["targets"].add(target)
            c["linked"] |= linked
            c["features"] |= set(nodes[i].get("features", []))
    return crates


def crate_texts(d):
    out = []
    for dp, dns, fns in os.walk(d):
        dns[:] = sorted(x for x in dns if x not in ("target", ".git"))
        for f in sorted(fns):
            if NAME.search(f) and not f.lower().endswith(NOT_TEXT):
                with open(os.path.join(dp, f), encoding="utf-8", errors="replace") as fh:
                    t = fh.read()
                if t.strip():
                    out.append((os.path.relpath(os.path.join(dp, f), d), t))
    return out


def normal(t):
    return "\n".join(x.rstrip() for x in t.replace("\r\n", "\n").replace("\r", "\n").replace("\f", "\n").strip("\n").split("\n")) + "\n"


# ---- supplementary texts -------------------------------------------------------------------
def sources():
    with open(os.path.join(REPO, LICDIR, "sources.toml"), "rb") as fh:
        s = tomllib.load(fh)
    texts, used = {}, set()
    for f in s["text"]:
        with open(os.path.join(REPO, LICDIR, f["file"]), "rb") as fh:
            data = fh.read()
        if hashlib.sha256(data).hexdigest() != f["sha256"]:
            raise Problem(f"{LICDIR}/{f['file']}: content differs from the recorded SHA-256")
        for k in ("source", "origin"):
            if not f.get(k):
                raise Problem(f"{LICDIR}/{f['file']}: {k} missing in sources.toml")
        texts[f["file"]] = data.decode("utf-8")
    for e in s["crate"] + s["component"]:
        used |= set(e["files"])
    have = {f for f in os.listdir(os.path.join(REPO, LICDIR)) if f != "sources.toml"}
    if used != set(texts) or have != set(texts):
        raise Problem(f"{LICDIR}: files and sources.toml disagree: {sorted(have ^ set(texts) | used ^ set(texts))}")
    return s, texts


def pinned_versions():
    with open(os.path.join(REPO, "rust-toolchain.toml"), "rb") as fh:
        rust = tomllib.load(fh)["toolchain"]["channel"]
    with open(os.path.join(REPO, "packaging/toolchain.toml"), "rb") as fh:
        zig = tomllib.load(fh)["zig"]["version"]
    return {"rust": rust, "zig": zig}


def resolve(crates, supp, supp_texts, pins=None):
    """Attach texts to every crate; returns the native components. Raises Problem on any gap."""
    bad, used = [], set()
    extra = {}
    for n, e in enumerate(supp["crate"]):
        for name in e["names"]:
            extra[(name, e["version"])] = (n, e)
    for key, c in sorted(crates.items()):
        who = f"{c['name']} {c['version']}"
        c["texts"] = crate_texts(c["dir"]) if "texts" not in c else c["texts"]
        c["note"] = ""
        if key in extra:
            n, e = extra[key]
            used.add(key)
            c["texts"] = c["texts"] + [(f"{LICDIR}/{f}", supp_texts[f]) for f in e["files"]]
            c["note"] = e.get("note", "")
        if not c["license"]:
            bad.append(f"{who}: no licence expression")
            continue
        try:
            tree = parse(c["license"])
            c["spdx"] = show(tree)
            if not satisfied(tree, [t for _, t in c["texts"]]):
                bad.append(f"{who}: no text satisfies {c['license']!r}; add a verified text to {LICDIR}")
        except Problem as x:
            bad.append(f"{who}: {x}")
    bad += [f"{LICDIR}/sources.toml: {n} {v} is not in the shipped graph (stale entry)" for n, v in sorted(set(extra) - used)]
    for a in supp.get("address", []):
        c = crates.get((a["name"], a["version"]))
        if c is None or c["repository"] != a["declared"]:
            bad.append(f"{LICDIR}/sources.toml: address of {a['name']} {a['version']}: the shipped graph has no such crate with the declared address (stale entry)")
        else:
            c["repository"], c["declared"] = a["repository"], a["declared"]
    for k in supp["component"]:
        k["texts"] = [(f"{LICDIR}/{f}", supp_texts[f]) for f in k["files"]]
        if pins and k.get("pin") and k["version"] != pins[k["pin"]]:
            bad.append(f"{LICDIR}/sources.toml: {k['name']} is recorded for {k['pin']} {k['version']}, the pinned toolchain is {pins[k['pin']]}")
        if k.get("crate") and k["crate"] not in {f"{n} {v}" for n, v in crates}:
            bad.append(f"{LICDIR}/sources.toml: {k['name']} belongs to {k['crate']}, which is not in the shipped graph")
        if k.get("spdx") and not satisfied(parse(k["spdx"]), [t for _, t in k["texts"]]):
            bad.append(f"{LICDIR}/sources.toml: {k['name']}: texts do not satisfy {k['spdx']!r}")
    if bad:
        raise Problem("\n".join(bad))
    return supp["component"]


# ---- output --------------------------------------------------------------------------------
def scope(c, all_targets):
    return "" if len(c["targets"]) == len(all_targets) else " (only " + ", ".join(sorted(c["targets"])) + ")"


def rule_sources():
    """The bundled detection rules, from data/signatures/*/bundle.toml (checked by signature-bundle.py)."""
    root, out = os.path.join(REPO, "data/signatures"), []
    for i in sorted(os.listdir(root)):
        with open(os.path.join(root, i, "bundle.toml"), "rb") as fh:
            c = tomllib.load(fh)
        with open(os.path.join(REPO, "data/feeds", i + ".toml"), "rb") as fh:
            name = tomllib.load(fh)["provider"]["name"]
        other = sorted({h["licence"] for h in c.get("header", {}).values()} - {c["licence"]})
        out.append({"id": i, "name": name, "revision": c["revision"][:12], "source": c["source"], "rules": c["rule_count"],
                    "licence": c["licence"] + (f" (some files: {', '.join(other)})" if other else "")})
    if not out:
        raise Problem("no bundled rule source found")
    return out


def notices(crates, comps, targets):
    link = [c for _, c in sorted(crates.items()) if c["linked"]]
    comp = [c for _, c in sorted(crates.items()) if not c["linked"]]
    moved = [f"`{c['name']}`" for _, c in sorted(crates.items()) if c.get("declared")]
    lic = {}
    for c in link + comp:
        lic[c["license"]] = lic.get(c["license"], 0) + 1
    row = "| {name} | {version} | {license} | {repository} |"
    head = ["| Crate | Version | License | Repository |", "|---|---|---|---|"]
    out = ["<!-- GENERATED by scripts/release/third-party-notices.sh from Cargo.lock. Do not edit. -->",
           "# Third-Party Notices", "",
           "iMVScan is distributed under the Mozilla Public License 2.0 (`LICENSE`). Copyright © 2026 Antonios Voulvoulis / ITCMS.", "",
           "The full licence texts and copyright notices are in `THIRD_PARTY_LICENSES.txt`, which is part of every package.", "",
           "## Scope", "",
           "The list is the normal dependency graph of the programs `imvscan` and `imvscan-update`, checked for these targets with default and",
           "with all features: " + ", ".join(f"`{t}`" for t in targets) + ".",
           "A crate that only some targets need is marked. License expressions are as declared by each crate (SPDX).",
           "Repository addresses are as declared" + (f", except for {', '.join(moved)}: the declared address no longer exists." if moved else "."), "",
           "- **Linked**: compiled into one or both programs.",
           "- **Compile time only**: procedural macros and the crates only they use. They run inside the compiler and are",
           "  not part of the program as such, but code they generate is. They are credited in the same way.",
           "- Build-script-only and test-only crates are neither linked nor shipped, and are not listed.", "",
           f"Crates: {len(link) + len(comp)} ({len(link)} linked, {len(comp)} compile time only)", "",
           "| License expression | Crates |", "|---|---:|"]
    out += [f"| {k} | {v} |" for k, v in sorted(lic.items(), key=lambda x: (-x[1], x[0]))]
    for title, cs in (("Rust crates linked into the programs", link), ("Rust crates used at compile time only", comp)):
        out += ["", f"## {title}", ""] + head
        out += [row.format(**{**c, "version": c["version"] + scope(c, targets)}) for c in cs]
    out += ["", "## Native code and runtime components", "",
            "| Component | Version | License | In |", "|---|---|---|---|"]
    out += [f"| {k['name']} | {k['version']} | {k.get('spdx') or k['terms']} | {k['shipped_in']} |" for k in comps]
    out += ["", "## Detection rules", "",
            "Unmodified files of these projects, installed below `/usr/share/imvscan/signatures/`. The directory of each source holds its",
            "licence text (`LICENSE`). A report names the author of each rule that it lists. The authors do not endorse iMVScan.", "",
            "| Source | Directory | Revision | Rules | License | Repository |", "|---|---|---|---:|---|---|"]
    out += [f"| {r['name']} | `{r['id']}` | {r['revision']} | {r['rules']} | {r['licence']} | {r['source']} |" for r in rule_sources()]
    out += ["",
            "## Not distributed with iMVScan", "",
            "- **Other signature databases and feeds** (ClamAV/Cisco Talos, SecuriteInfo, Linux Malware Detect, Sanesecurity,",
            "  MalwareBazaar/abuse.ch, Malware Patrol, Malware.Expert and others) are **not** included or redistributed.",
            "  Administrators obtain them directly under each provider's own licence and terms (BYOL).",
            "- Names of third-party products and providers are used only to identify compatibility; no affiliation,",
            "  endorsement or certification is implied.", ""]
    return "\n".join(out) + "\n"


def parts(t, op):
    """Operands of a chain of one operator, e.g. ((a OR b) OR c) to [a, b, c]."""
    return parts(t[1], op) + parts(t[2], op) if t[0] == op else [t]


def combined(crates, comps):
    """One expression for the whole package: every AND part once, choices kept as choices."""
    e = set()
    for x in [c["license"] for c in crates.values()] + [k["spdx"] for k in comps if k.get("spdx")]:
        for a in parts(parse(x), "and"):
            alt = sorted({show(b, True) for b in parts(a, "or")})
            e.add(alt[0] if len(alt) == 1 else "(" + " OR ".join(alt) + ")")
    return " AND ".join(["MPL-2.0"] + sorted(e - {"MPL-2.0"}))


def licenses(crates, comps):
    ids, order = {}, []
    users = []
    items = [(f"{c['name']} {c['version']}", c["license"], "linked" if c["linked"] else "compile time only", c["repository"],
              c["note"], c["texts"], c["authors"]) for _, c in sorted(crates.items())]
    items += [(f"{k['name']} {k['version']}", k.get("spdx") or k["terms"], k["shipped_in"], k["url"], k.get("note", ""), k["texts"], []) for k in comps]
    for who, lic, where, url, note, texts, authors in items:
        refs = []
        for path, t in texts:
            n = normal(t)
            if n not in ids:
                ids[n] = len(order) + 1
                order.append([n, []])
            tag = f"T{ids[n]:03d}"
            if tag not in refs:
                refs.append(tag)
            if who not in order[ids[n] - 1][1]:
                order[ids[n] - 1][1].append(who)
        users.append((who, lic, where, url, note, refs, authors))
    bar = "=" * 80
    out = ["iMVScan - third-party licences and copyright notices",
           "GENERATED by scripts/release/third-party-notices.sh --licenses. Do not edit.", bar, "",
           "iMVScan itself is distributed under the Mozilla Public License 2.0 (file LICENSE).",
           "Copyright (c) 2026 Antonios Voulvoulis / ITCMS.", "",
           "Combined-License: " + combined(crates, comps), "",
           "How to read this file",
           "  Part 1 names every component with its licence expression and its text numbers.",
           "  Part 2 holds the texts. Texts are merged only when they are identical, so every",
           "  copyright notice of every component is kept.",
           "  OR: the component offers a choice. All offered texts found in its source are",
           "  reproduced, and no choice is made here on behalf of a recipient.",
           "  AND: all parts apply.",
           "  WITH LLVM-exception: the exception waives some notice duties for code embedded by",
           "  compilation. iMVScan does not rely on it: the full licence and the exception are",
           "  reproduced for every such component.", "",
           bar, "PART 1 - COMPONENTS", bar, ""]
    for who, lic, where, url, note, refs, authors in users:
        out += [who, f"  Licence: {lic}", f"  Use:     {where}"]
        if url:
            out.append(f"  Source:  {url}")
        if authors:
            out.append("  Authors: " + "; ".join(authors))
        if note:
            out.append(f"  Note:    {note}")
        out += [f"  Texts:   {', '.join(refs)}", ""]
    out += [bar, "PART 2 - TEXTS", bar, ""]
    for n, (t, who) in enumerate(order, 1):
        out += [bar, f"T{n:03d}  used by: " + ", ".join(who), bar, "", t]
    return "\n".join(out).rstrip("\n") + "\n"


def build(meta_file=None):
    if meta_file:
        with open(meta_file, encoding="utf-8") as fh:
            metas = [("given metadata", json.load(fh))]
    else:
        metas = [(t, metadata(t, f)) for t in TARGETS for f in FEATURES]
    targets = list(dict.fromkeys(t for t, _ in metas))
    crates = inventory(metas)
    supp, texts = sources()
    comps = resolve(crates, supp, texts, pinned_versions())
    return notices(crates, comps, targets), licenses(crates, comps), crates


def check():
    n, l, crates = build()
    rc = 0
    for name, want in (("THIRD_PARTY_NOTICES.md", n), ("THIRD_PARTY_LICENSES.txt", l)):
        p = os.path.join(REPO, name)
        have = open(p, encoding="utf-8").read() if os.path.exists(p) else None
        if have != want:
            print(f"FAIL {name} is {'missing' if have is None else 'stale'}: run `make notices`", file=sys.stderr)
            rc = 1
    if not rc:
        print(f"notices-check: {len(crates)} crates, {len(TARGETS)} targets, every licence expression has its text")
    return rc


# ---- Rust library notices ------------------------------------------------------------------
def extract_rust_std(path, names):
    import html
    with open(path, encoding="utf-8") as fh:
        t = fh.read()
    head, _, tail = t.partition("Out-of-tree dependencies</h2>")
    if not tail:
        raise Problem(f"{path}: layout not recognised")

    def plain(x):
        x = html.unescape(re.sub(r"<[^>]+>", "", x))
        return re.sub(r"\n(\s*\n){2,}", "\n\n", "\n".join(s.rstrip() for s in x.split("\n"))).strip("\n")
    out = [plain(head[head.index("<body"):])]
    found = set()
    for part in re.split(r"(?=<h3)", tail)[1:]:
        title = plain(part.split("</h3>")[0]).strip().lstrip("\U0001F4E6 ").strip()
        name = re.sub(r"-\d[^ ]*$", "", title)
        if name.replace("-", "_") in names:
            found.add(name.replace("-", "_"))
            out.append("-" * 80 + "\n" + plain(part))
    print("\n\n".join(out))
    print("not listed separately (in-tree):", sorted(names - found), file=sys.stderr)


# ---- self-test -----------------------------------------------------------------------------
def self_test():
    ok = 0

    def expect(name, fn, fails=None):
        nonlocal ok
        try:
            r = fn()
            got = None
        except Problem as x:
            r, got = None, str(x)
        good = (got is None and r is not False) if fails is None else (got is not None and fails in got)
        if not good:
            print(f"FAIL self-test: {name}: result {r!r}, error {got!r}", file=sys.stderr)
            sys.exit(1)
        ok += 1
    mit = "Copyright (c) {}\nPermission is hereby granted, free of charge, to any person obtaining a copy\nWITHOUT WARRANTY OF ANY KIND\n"
    apache = "Apache License\n  Version 2.0, January 2004\n 9. Accepting Warranty or Additional Liability.\n"
    llvm = "---- LLVM Exceptions to the Apache 2.0 License ----\nembedded into an Object form\n"
    uni = "UNICODE LICENSE V3\nCopyright 1991-2023 Unicode, Inc.\n"
    A, M = mit.format("A"), mit.format("M")
    for e, texts, want in (
            ("MIT/Apache-2.0", [A], True), ("Apache-2.0 / MIT", [apache], True), ("MIT OR Apache-2.0", [uni], False),
            ("Apache-2.0 WITH LLVM-exception", [apache], False), ("Apache-2.0 WITH LLVM-exception", [apache + llvm], True),
            ("(MIT OR Apache-2.0) AND Unicode-3.0", [A], False), ("(MIT OR Apache-2.0) AND Unicode-3.0", [A, uni], True),
            ("MIT OR Apache-2.0 AND Unicode-3.0", [A], True),
            ("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", [apache], True)):
        expect(f"{e} with {len(texts)} text(s)", lambda e=e, texts=texts, want=want: satisfied(parse(e), texts) is want)
    for e in ("MIT OR", "(MIT", "MIT Apache-2.0", "AND MIT", "MIT, Apache-2.0", ""):
        expect(f"malformed {e!r}", lambda e=e: parse(e), "licence expression")
    expect("unknown licence", lambda: satisfied(parse("Foo-1.0"), [A]), "no text rule")

    def crate(name, lic, texts, **k):
        return {"name": name, "version": "1.0.0", "license": lic, "repository": "", "dir": "", "authors": [], "targets": {"t1", "t2"},
                "linked": True, "features": set(), "texts": texts, **k}

    def world(**over):
        c = {("a", "1.0.0"): crate("a", "MIT", [("LICENSE", A)]), ("m", "1.0.0"): crate("m", "MIT", [("LICENSE", M)]),
             ("n", "1.0.0"): crate("n", "MIT", [("LICENSE", A.replace("\n", "\r\n"))])}
        c.update({(k, "1.0.0"): v for k, v in over.items()})
        return c
    none = {"crate": [], "component": []}

    def render(c, s=none, t=None):
        return licenses(c, resolve(c, s, t or {}, {"rust": "1", "zig": "1"}))
    out = render(world())
    expect("different copyright holders stay separate", lambda: "Copyright (c) A\n" in out and "Copyright (c) M\n" in out)
    expect("identical texts are merged", lambda: out.count("Copyright (c) A\n") == 1 and "used by: a 1.0.0, n 1.0.0" in out)
    expect("output is deterministic", lambda: render(dict(reversed(list(world().items())))) == out)
    expect("missing text", lambda: render(world(x=crate("x", "MIT", []))), "x 1.0.0: no text satisfies")
    expect("missing expression", lambda: render(world(x=crate("x", None, []))), "no licence expression")
    s = {"crate": [{"names": ["x"], "version": "1.0.0", "files": ["f"]}], "component": []}
    expect("supplement closes the gap", lambda: "used by: x 1.0.0" in render(world(x=crate("x", "BSD-2-Clause", [])), s, {"f": "Redistributions in binary form must reproduce"}))
    expect("stale supplement", lambda: render(world(), s, {"f": "x"}), "stale entry")
    moved = {**none, "address": [{"name": "x", "version": "1.0.0", "declared": "https://old.example", "repository": "https://new.example"}]}

    def addressed(repository):
        c = world(x=crate("x", "MIT", [("L", A)], repository=repository))
        resolve(c, moved, {})
        return notices(c, [], ["t1", "t2"])
    expect("dead address is replaced and named", lambda: "| https://new.example |" in addressed("https://old.example")
           and "except for `x`: the declared address no longer exists." in addressed("https://old.example") and "https://old.example" not in addressed("https://old.example"))
    expect("changed address makes the replacement stale", lambda: addressed("https://other.example"), "stale entry")
    expect("replacement for a crate that is not shipped", lambda: resolve(world(), moved, {}), "stale entry")
    old = {"crate": [], "component": [{"name": "rt", "version": "0", "pin": "zig", "files": [], "terms": "x", "shipped_in": "", "url": ""}]}
    expect("component of another toolchain version", lambda: render(world(), old), "pinned toolchain")
    expect("combined expression keeps choices and names each part once",
           lambda: combined({1: crate("p", "MIT/Apache-2.0", []), 2: crate("q", "Apache-2.0 OR MIT", []), 3: crate("r", "(MIT OR Apache-2.0) AND Unicode-3.0", [])}, [])
           == "MPL-2.0 AND (Apache-2.0 OR MIT) AND Unicode-3.0")
    c = world(x=crate("x", "MIT", [("L", A)], targets={"t2"}))
    resolve(c, none, {})
    expect("target-only crate is marked", lambda: "| x | 1.0.0 (only t2) |" in notices(c, [], ["t1", "t2"]))

    ids = {r["id"] for r in rule_sources()}
    expect("every bundled rule source is listed with its licence and repository",
           lambda: ids and all(f"| `{i}` |" in notices(c, [], ["t1"]) for i in ids) and all(r["licence"] and r["source"] for r in rule_sources()))

    def pkg(n, kind="lib"):
        return {"id": n, "name": n, "version": "1.0.0", "license": "MIT", "manifest_path": f"/{n}/Cargo.toml", "targets": [{"kind": [kind]}]}

    def dep(n, kind=None):
        return {"pkg": n, "dep_kinds": [{"kind": kind}]}
    m = {"packages": [pkg("root"), pkg("lib"), pkg("mac", "proc-macro"), pkg("syn"), pkg("both"), pkg("cc")],
         "resolve": {"root": "root", "nodes": [{"id": "root", "deps": [dep("mac"), dep("lib"), dep("cc", "build")]}, {"id": "lib", "deps": [dep("both")]},
                                               {"id": "mac", "deps": [dep("syn"), dep("both")]}, {"id": "syn", "deps": []}, {"id": "both", "deps": []}, {"id": "cc", "deps": []}]}}
    inv = inventory([("t1", m)])
    expect("macro graph is compile time only, shared crates stay linked, build crates are out",
           lambda: {k[0]: v["linked"] for k, v in inv.items()} == {"lib": True, "both": True, "mac": False, "syn": False})
    print(f"third-party-licenses self-test: {ok} cases pass")


def main(a):
    if a[:1] == ["notices"] or a[:1] == ["licenses"]:
        n, l, _ = build(a[1] if len(a) > 1 else None)
        sys.stdout.write(n if a[0] == "notices" else l)
    elif a == ["check"]:
        return check()
    elif a == ["self-test"]:
        self_test()
    elif a[:1] == ["extract-rust-std"] and len(a) > 2:
        extract_rust_std(a[1], set(a[2:]))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Problem as x:
        print(f"third-party-licenses: {x}", file=sys.stderr)
        sys.exit(1)
