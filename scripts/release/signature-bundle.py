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
"""Bundled signature-base rules: selection, pinned revision, licence and author check.

  signature-bundle.py check          every bundled file matches the manifest and every rule passes the licence rules
  signature-bundle.py build GITDIR   copy the selected files at the pinned revision and write manifest.json and the exclusions
  signature-bundle.py upstream GITDIR  the files are those of the pinned revision, byte for byte
  signature-bundle.py self-test      negative tests

data/signatures/signature-base/bundle.toml is the source: revision, files, excluded rules with the reason.
The rule files are unmodified upstream files. Rules (any violation is an error):
  * every rule names its author; every licence that a rule names is on the list below;
  * a rule that names no licence is under the repository licence, as the upstream README states;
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
DIR = os.path.join(REPO, "data/signatures/signature-base")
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
OWN = ("bundle.toml", "manifest.json", "LICENSE", "imvscan.ign2")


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


def examine(name, text, headers):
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
        ids = {ALLOWED[v] for v in named} or {head["licence"] if head else "DRL-1.1"}
        if len(ids) > 1:
            bad.append(f"{name}: rule {r} names more than one licence")
        lid = min(ids)
        count[lid] = count.get(lid, 0) + 1
    return bad, count, [r for r, _ in rs]


def config():
    with open(os.path.join(DIR, "bundle.toml"), "rb") as fh:
        return tomllib.load(fh)


def exclusions(c):
    out = ["# GENERATED by scripts/release/signature-bundle.py from bundle.toml. Do not edit.",
           "# Rules of this bundle that iMVScan evaluates but does not report."]
    for e in c["exclude"]:
        out += [f"# {e['reason']}", e["rule"]]
    return "\n".join(out) + "\n"


def manifest(c, read):
    fs = []
    for n in sorted(c["files"] + ["imvscan.ign2"]):
        b = read(n)
        fs.append({"name": n, "format": "ign2" if n.endswith(".ign2") else "yara", "size": len(b), "sha256": hashlib.sha256(b).hexdigest()})
    # The content is part of the id: a corrected package of the same revision is a new snapshot.
    content = hashlib.sha256("".join(f["name"] + f["sha256"] for f in fs).encode()).hexdigest()[:8]
    return json.dumps({"provider": "signature-base",
                       "id": f"bundled-{c['revision_date'][:10].replace('-', '')}-{c['revision'][:12]}-{content}",
                       "imported_at": c["revision_date"], "files": fs}, indent=2) + "\n"


def read(n):
    with open(os.path.join(DIR, n), "rb") as fh:
        return fh.read()


def check():
    c = config()
    bad, total, n_rules, names = [], {}, 0, set()
    have = set(os.listdir(DIR))
    if have != set(c["files"]) | set(OWN):
        bad.append(f"files and bundle.toml disagree: {sorted(have ^ (set(c['files']) | set(OWN)))}")
    for n in c["files"]:
        if n not in have:
            continue
        t = read(n).decode("utf-8")
        b, count, rs = examine(n, t, c["header"])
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
        print(f"signature-bundle: {b}", file=sys.stderr)
    if bad:
        return 1
    print(f"signature-bundle: OK: {len(c['files'])} files, {n_rules} rules, licences {total}, {len(c['exclude'])} excluded, revision {c['revision'][:12]}")
    return 0


def show(git, c, p):
    return subprocess.run(["git", "-C", git, "show", f"{c['revision']}:{p}"], check=True, capture_output=True).stdout


def upstream(git):
    """The files are byte for byte those of the pinned revision."""
    c = config()
    bad = [n for n in c["files"] if read(n) != show(git, c, "yara/" + n)]
    if read("LICENSE") != show(git, c, "LICENSE"):
        bad.append("LICENSE")
    print(f"signature-bundle: {'DIFFERENT from upstream: ' + ', '.join(bad) if bad else 'identical to upstream'}")
    return 1 if bad else 0


def build(git):
    c = config()
    for n in c["files"]:
        with open(os.path.join(DIR, n), "wb") as fh:
            fh.write(show(git, c, "yara/" + n))
    with open(os.path.join(DIR, "LICENSE"), "wb") as fh:
        fh.write(show(git, c, "LICENSE"))
    with open(os.path.join(DIR, "imvscan.ign2"), "w", encoding="utf-8") as fh:
        fh.write(exclusions(c))
    with open(os.path.join(DIR, "manifest.json"), "w", encoding="utf-8") as fh:
        fh.write(manifest(c, read))
    return check()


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
        bad, _, rs = examine("f", text, hdr)
        if (want is None and bad) or (want and not any(want in b for b in bad)) or len(rs) != n:
            print(f"signature-bundle self-test: FAIL: {name}: {bad} {rs}", file=sys.stderr)
            return 1
    print(f"signature-bundle self-test: {len(cases)} cases pass")
    return 0


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["check"]:
        sys.exit(check())
    if a == ["self-test"]:
        sys.exit(self_test())
    if a[:1] == ["build"] and len(a) == 2:
        sys.exit(build(a[1]))
    if a[:1] == ["upstream"] and len(a) == 2:
        sys.exit(upstream(a[1]))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
