# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Bundled detection rules: build from the pinned revision, licence, author and digest checks
# Implements: ADR-037, ADR-048
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — generator, licence checks and negative tests
# =============================================================================
"""Bundled rule sources: selection, pinned revision, licence and author check.

  signature-bundle.py check                every bundled file matches its manifest and every rule passes the licence rules
  signature-bundle.py build SOURCE DIR     copy the selected files at the pinned revision and write manifest.json and the exclusions
  signature-bundle.py upstream SOURCE DIR  the files are those of the pinned revision, byte for byte
  signature-bundle.py self-test            negative tests

DIR is a git clone of the source, or a directory with its files as fetched at the pinned revision (for a
repository that also holds malware samples and must not be cloned).
Each directory data/signatures/SOURCE is one provider. Its bundle.toml is the source: revision, files (paths
below upstream_dir; installed under the file name alone), excluded rules with the reason.
The rule files are unmodified upstream files. Rules (any violation is an error):
  * every rule names its author; every licence that a rule names is on the list below;
  * a rule that names no licence is under the licence of its repository, which must be on the list below;
  * a comment that speaks of a licence is refused unless bundle.toml records exactly that text;
  * the number of rules is recorded; a test compares it with what the rule compiler reads.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.join(REPO, "data/signatures")
# Licences of a repository that permit redistribution of unmodified files, also in a commercial product.
REPO_LICENCES = ("DRL-1.1", "MIT", "BSD-2-Clause", "CC-BY-SA-4.0")
ALLOWED = {
    "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE": "DRL-1.1",
    "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md": "DRL-1.1",
    "BSD 2-Clause": "BSD-2-Clause",
}
# A comment with one of these words says something about the licence: only a recorded file header may.
LICENCE_WORDS = re.compile(r"licen[cs]|copyright|\b[AL]?GPL|general public|creative ?commons|\bCC[- ]?(BY|0)\b|proprietary|"
                           r"all rights|commercial|redistribut|permission (is|notice)", re.I)
TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:[^"\\\n]|\\.)*"|[A-Za-z_]\w*|\s+|.', re.S)
REGEX = re.compile(r"/(?:[^/\\\n]|\\.)+/[is]*")
OWN = ("bundle.toml", "manifest.json", "LICENSE")


def tokens(text):
    """(comments, tokens): strings stay whole, regular expressions become "/", white space goes."""
    com, out, i = [], [], 0
    while i < len(text):
        m = REGEX.match(text, i) if text[i] == "/" and out and out[-1] in ("=", "(", ",", "matches") and text[i:i + 2] not in ("//", "/*") else None
        if m:
            out.append("/")
        else:
            m = TOKEN.match(text, i)
            t = m.group(0)
            if t.startswith(("/*", "//")):
                com.append(t)
            elif not t.isspace():
                out.append(t)
        i = m.end()
    return com, out


def rules(tok):
    """([(name, [(meta key, value)])], other words outside the rules)."""
    out, outside, i, depth = [], [], 0, 0
    while i < len(tok):
        t = tok[i]
        if depth == 0:
            if t == "rule" and i + 1 < len(tok):
                out.append((tok[i + 1], []))
                i += 2
                while i < len(tok) and tok[i] != "{":
                    i += 1
                depth, meta = 1, False
            else:
                outside.append(t)
        elif t == "{":
            depth += 1
        elif t == "}":
            depth -= 1
        elif depth == 1 and i + 1 < len(tok) and tok[i + 1] == ":" and t in ("meta", "strings", "condition"):
            meta = t == "meta"
        elif depth == 1 and meta and i + 2 < len(tok) and tok[i + 1] == "=":
            out[-1][1].append((t.lower(), tok[i + 2].strip('"').strip()))
            i += 2
        i += 1
    return out, outside


def header_digest(com):
    return hashlib.sha256("\n".join(c for c in com if LICENCE_WORDS.search(c)).encode()).hexdigest()


def examine(name, text, headers, licence):
    """(problems, {licence: rules}, [rule names]) of one file."""
    bad, count = [], {}
    com, tok = tokens(text)
    rs, outside = rules(tok)
    if not rs:
        bad.append(f"{name}: no rule found")
    if "include" in outside:
        bad.append(f"{name}: include is not allowed")
    head = headers.get(name)
    said = [c for c in com if LICENCE_WORDS.search(c)]
    if head and header_digest(com) != head["sha256"]:
        bad.append(f"{name}: the licence text in the comments is not the recorded one")
    if said and not head:
        bad.append(f"{name}: a comment names a licence that is not recorded in bundle.toml: {said[0].strip()[:80]!r}")
    for r, meta in rs:
        if not any(k == "author" and v for k, v in meta):
            bad.append(f"{name}: rule {r} names no author")
        named = [v for k, v in meta if re.search("licen[cs]e", k)]
        unknown = [v for v in named if v not in ALLOWED]
        if unknown:
            bad.append(f"{name}: rule {r}: licence not on the list: {unknown[0]!r}")
            continue
        ids = {ALLOWED[v] for v in named} or {head["licence"] if head else licence}
        if len(ids) > 1:
            bad.append(f"{name}: rule {r} names more than one licence")
        lid = min(ids)
        count[lid] = count.get(lid, 0) + 1
    return bad, count, [r for r, _ in rs]


def sources():
    return sorted(os.listdir(ROOT))


def config(src):
    with open(os.path.join(ROOT, src, "bundle.toml"), "rb") as fh:
        c = tomllib.load(fh)
    c["id"] = src
    c.setdefault("header", {})
    c.setdefault("exclude", [])
    c["names"] = sorted(os.path.basename(f) for f in c["files"])
    return c


def config_problems(c):
    bad = []
    if c["licence"] not in REPO_LICENCES:
        bad.append(f"bundle.toml: repository licence not on the list: {c['licence']!r}")
    if not re.fullmatch("[0-9a-f]{40}", c["revision"]):
        bad.append("bundle.toml: revision is not a full commit id")
    if len(set(c["names"])) != len(c["names"]):
        bad.append("bundle.toml: two files have the same name")
    return bad


def own(c):
    return set(OWN) | ({"imvscan.ign2"} if c["exclude"] else set())


def exclusions(c):
    out = ["# GENERATED by scripts/release/signature-bundle.py from bundle.toml. Do not edit.",
           "# Rules of this bundle that iMVScan evaluates but does not report."]
    for e in c["exclude"]:
        out += [f"# {e['reason']}", e["rule"]]
    return "\n".join(out) + "\n"


def manifest(c, read):
    fs = []
    for n in sorted(set(c["names"]) | own(c) - set(OWN)):
        b = read(n)
        fs.append({"name": n, "format": "ign2" if n.endswith(".ign2") else "yara", "size": len(b), "sha256": hashlib.sha256(b).hexdigest()})
    # The content is part of the id: a corrected package of the same revision is a new snapshot.
    content = hashlib.sha256("".join(f["name"] + f["sha256"] for f in fs).encode()).hexdigest()[:8]
    return json.dumps({"provider": c["id"],
                       "id": f"bundled-{c['revision_date'][:10].replace('-', '')}-{c['revision'][:12]}-{content}",
                       "imported_at": c["revision_date"], "files": fs}, indent=2) + "\n"


def reader(c):
    def read(n):
        with open(os.path.join(ROOT, c["id"], n), "rb") as fh:
            return fh.read()
    return read


def check():
    ids = sources()
    if not ids:
        print("signature-bundle: no bundled source found; refusing to report a pass", file=sys.stderr)
        return 2
    return max(check_one(i) for i in ids)


def check_one(src):
    c = config(src)
    read = reader(c)
    bad, total, n_rules, names = [], {}, 0, set()
    bad += config_problems(c)
    have = set(os.listdir(os.path.join(ROOT, src)))
    if have != set(c["names"]) | own(c):
        bad.append(f"files and bundle.toml disagree: {sorted(have ^ (set(c['names']) | own(c)))}")
    for n in c["names"]:
        if n not in have:
            continue
        t = read(n).decode("utf-8")
        b, count, rs = examine(n, t, c["header"], c["licence"])
        bad += b
        n_rules += len(rs)
        names |= set(rs)
        for k, v in count.items():
            total[k] = total.get(k, 0) + v
    if n_rules != c["rule_count"]:
        bad.append(f"{n_rules} rules found, bundle.toml records {c['rule_count']}")
    for e in c["exclude"]:
        if e["rule"] not in names:
            bad.append(f"bundle.toml: excluded rule {e['rule']} is in no file")
    if "imvscan.ign2" in have and read("imvscan.ign2").decode() != exclusions(c):
        bad.append("imvscan.ign2 does not match bundle.toml")
    if not bad and read("manifest.json").decode() != manifest(c, read):
        bad.append("manifest.json does not match the files")
    if hashlib.sha256(read("LICENSE")).hexdigest() != c["licence_sha256"]:
        bad.append("LICENSE differs from the recorded text")
    for b in bad:
        print(f"signature-bundle: {src}: {b}", file=sys.stderr)
    if bad:
        return 1
    print(f"signature-bundle: {src}: OK: {len(c['files'])} files, {n_rules} rules, licences {total}, {len(c['exclude'])} excluded, revision {c['revision'][:12]}")
    return 0


def show(d, c, p):
    """Bytes of an upstream file: from a clone at the pinned revision, or from a directory of fetched files."""
    if not os.path.exists(os.path.join(d, ".git")) and not os.path.isfile(os.path.join(d, "HEAD")):
        with open(os.path.join(d, p), "rb") as fh:
            return fh.read()
    return subprocess.run(["git", "-C", d, "show", f"{c['revision']}:{p}"], check=True, capture_output=True).stdout


def upstream(src, d):
    """The files are byte for byte those of the pinned revision."""
    c = config(src)
    read = reader(c)
    bad = [f for f in c["files"] if read(os.path.basename(f)) != show(d, c, os.path.join(c["upstream_dir"], f))]
    if read("LICENSE") != show(d, c, c.get("licence_file", "LICENSE")):
        bad.append("LICENSE")
    print(f"signature-bundle: {'DIFFERENT from upstream: ' + ', '.join(bad) if bad else 'identical to upstream'}")
    return 1 if bad else 0


def build(src, d):
    c = config(src)
    out = os.path.join(ROOT, src)
    for f in c["files"]:
        with open(os.path.join(out, os.path.basename(f)), "wb") as fh:
            fh.write(show(d, c, os.path.join(c["upstream_dir"], f)))
    with open(os.path.join(out, "LICENSE"), "wb") as fh:
        fh.write(show(d, c, c.get("licence_file", "LICENSE")))
    if c["exclude"]:
        with open(os.path.join(out, "imvscan.ign2"), "w", encoding="utf-8") as fh:
            fh.write(exclusions(c))
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as fh:
        fh.write(manifest(c, reader(c)))
    return check_one(src)


def self_test():
    drl = next(iter(ALLOWED))
    good = f'rule a : TAG {{\n meta:\n  author = "X"\n  license = "{drl}"\n strings:\n  $a = "/*GPL"\n  $b = /"x\\/{{1,2}}/ i\n  $c = {{ 41 42 }}\n condition: $a\n}}\n'
    plain = good.replace(f'  license = "{drl}"\n', "")
    bsd = "// Redistribution and use in source and binary forms\n"
    rec = {"f": {"licence": "BSD-2-Clause", "sha256": header_digest([bsd.strip()])}}
    cases = [
        ("valid rule", "/* header */\n" + good, {}, None, 1),
        ("no licence named: repository licence", plain, {}, None, 1),
        ("no author", good.replace("author", "auth"), {}, "names no author", 1),
        ("blank author", good.replace('"X"', '" "'), {}, "names no author", 1),
        ("unknown licence", good.replace(drl, "CC BY 4.0"), {}, "not on the list", 1),
        ("second licence key", good.replace(" strings:", '  license = "GPLv3"\n strings:'), {}, "not on the list", 1),
        ("license_url key", plain.replace(" strings:", '  license_url = "https://x"\n strings:'), {}, "not on the list", 1),
        ("recorded header", bsd + plain, rec, None, 1),
        ("header not recorded", bsd + good, {}, "not recorded", 1),
        ("recorded header changed", bsd + "// not for commercial use\n" + good, rec, "not the recorded one", 1),
        ("second rule on the line of a brace", good.rstrip() + " rule b { condition: true }\n", {}, "rule b names no author", 2),
        ("rule after a comment on the line", "/* x */ rule b { condition: true }\n" + good, {}, "rule b names no author", 2),
        ("rule and name on separate lines", "rule\nb\n{ condition: true }\n" + good, {}, "rule b names no author", 2),
        ("include", 'include "x.yar"\n' + good, {}, "include", 1),
        ("no rule", "/* rule a { */\n", {}, "no rule found", 0),
    ]
    for word in ("License: GPLv2", "GPLv3", "LGPL-2.1", "CC BY-ND 4.0", "CC BY NC", "Elastic License 2.0", "Proprietary", "Non-Commercial use only",
                 "All rights reserved", "Creative Commons"):
        cases += [(f"comment {word!r}", f"// {word}\n" + good, {}, "not recorded", 1), (f"trailing comment {word!r}", good.rstrip() + f" /* {word} */", {}, "not recorded", 1)]
    for name, text, hdr, want, n in cases:
        bad, _, rs = examine("f", text, hdr, "DRL-1.1")
        if (want is None and bad) or (want and not any(want in b for b in bad)) or len(rs) != n:
            print(f"signature-bundle self-test: FAIL: {name}: {bad} {rs}", file=sys.stderr)
            return 1
    ok = {"licence": "MIT", "revision": "0" * 40, "names": ["a.yar", "b.yar"]}
    configs = [
        ("valid source", ok, None), ("non-commercial repository", {**ok, "licence": "CC-BY-NC-4.0"}, "not on the list"),
        ("no licence", {**ok, "licence": ""}, "not on the list"), ("copyleft repository", {**ok, "licence": "GPL-2.0"}, "not on the list"),
        ("short revision", {**ok, "revision": "0" * 12}, "full commit"), ("branch name", {**ok, "revision": "main"}, "full commit"),
        ("same file name twice", {**ok, "names": ["a.yar", "a.yar"]}, "same name"),
    ]
    for name, c, want in configs:
        bad = config_problems(c)
        if (want is None and bad) or (want and not any(want in b for b in bad)):
            print(f"signature-bundle self-test: FAIL: {name}: {bad}", file=sys.stderr)
            return 1
    # A rule that names no licence follows its own repository, not the first source.
    count = examine("f", plain, {}, "MIT")[1]
    if count != {"MIT": 1}:
        print(f"signature-bundle self-test: FAIL: repository licence of the source: {count}", file=sys.stderr)
        return 1
    print(f"signature-bundle self-test: {len(cases) + len(configs) + 1} cases pass")
    return 0


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["check"]:
        sys.exit(check())
    if a == ["self-test"]:
        sys.exit(self_test())
    if a[:1] in (["build"], ["upstream"]) and len(a) == 3 and a[1] in sources():
        sys.exit({"build": build, "upstream": upstream}[a[0]](a[1], a[2]))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
