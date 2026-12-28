#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Author page and licence tables against the included rule files
# Implements: ADR-037, ADR-048
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — comparison of credits and rule files with negative tests
# =============================================================================
"""Author page and licence tables against the included rule files.

  check-rule-credits.py check       FREE_RULE_CREDITS.md names exactly the authors in the rule files, each with the right collection;
                                    the licence, address and number of rules of each collection are right in FREE_RULE_CREDITS.md,
                                    CREDITS.md, docs/operations/DETECTION_RULES.md and README.md
  check-rule-credits.py self-test   negative tests

The rule files are the authority. An author text that is not in AUTHORS is an error: add the name to the page and to AUTHORS.
Exit: 0 correct, 1 a text is wrong, 2 the check could not run (never a pass).
"""
import importlib.util
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE, GENERAL, RULES, README = "FREE_RULE_CREDITS.md", "CREDITS.md", "docs/operations/DETECTION_RULES.md", "README.md"
# Name of a collection in the table of authors.
COLLECTION = {"bartblaze-yara": "bartblaze Yara-rules", "eset-malware-ioc": "ESET malware-ioc", "reversinglabs-yara": "ReversingLabs YARA rules",
              "signature-base": "signature-base", "stratosphere-yara": "Stratosphere yara-rules"}
ROTH = "Florian Roth, Nextron Systems"
LEVEILLE = "Marc-Etienne M.Léveillé"
PEZIER = "Pezier Pierre-Henri, Nextron Systems"
# Text of an author field: the people on the page.
AUTHORS = {
    "@bartblaze": ["@bartblaze"],
    "@_lubiedo": ["Lisandro Ubiedo (@_lubiedo)"],
    "Arnim Rupp (https://github.com/ruppde)": ["Arnim Rupp (<https://github.com/ruppde>)"],
    "Florian Roth": [ROTH],
    "Florian Roth (Nextron Systems)": [ROTH],
    "Frank Boldewin (@r3c0nst)": ["Frank Boldewin (@r3c0nst)"],
    "Frank Boldewin (@r3c0nst), slightly modifier by Florian Roth": ["Frank Boldewin (@r3c0nst)", ROTH],
    "Jeff Beley": ["Jeff Beley"],
    "John Lambert @JohnLaTwC": ["John Lambert (@JohnLaTwC)"],
    "Jonathan Peters (cod3nym)": ["Jonathan Peters (cod3nym)"],
    "MalGamy (Nextron System)": ["MalGamy, Nextron Systems"],
    "Mandiant": ["Mandiant"],
    "Marc-Etienne M.Leveille": [LEVEILLE],
    "Marc-Etienne M.Leveille, modified by Florian Roth": [LEVEILLE, ROTH],
    "Marc-Etienne M.Léveillé": [LEVEILLE],
    "Marius Benthin": ["Marius Benthin"],
    "Max Altgelt": ["Max Altgelt"],
    "Mehmet Ali Kerimoglu a.k.a. CYB3RMX": ["Mehmet Ali Kerimoglu (CYB3RMX)"],
    "Neo23x0 Yara BRG + customization by Stefan -dfate- Molls": [ROTH, "Stefan -dfate- Molls"],
    "Nils Kuhnert (modified by Florian Roth)": ["Nils Kuhnert", ROTH],
    "Olivier Bilodeau <bilodeau@eset.com>": ["Olivier Bilodeau"],
    "Peter Kálnai": ["Peter Kálnai"],
    "Pezier Pierre-Henri": [PEZIER],
    "Pezier Pierre-Henri (Nextron Systems)": [PEZIER],
    "ReversingLabs": ["ReversingLabs"],
    "RussianPanda": ["RussianPanda"],
    "Silas Cutler (havex [@] chronicle.security), Chronicle Security": ["Silas Cutler, Chronicle Security"],
    "Tony Lambert, Red Canary": ["Tony Lambert, Red Canary"],
}
# Licence names as the documents write them, without case, spaces and hyphens.
LICENCES = {"DRL-1.1": ("detectionrulelicense1.1", "drl1.1"), "MIT": ("mit",), "BSD-2-Clause": ("bsd2clause",), "CC-BY-SA-4.0": ("ccbysa4.0",)}


def bundle():
    spec = importlib.util.spec_from_file_location("signature_bundle", os.path.join(REPO, "scripts/release/signature-bundle.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def facts():
    """{source: address, licence, rules, files, excluded, authors in the files, {licence: files} other than the main one}"""
    b, out = bundle(), {}
    for src in b.sources():
        c, authors, other = b.config(src), set(), {}
        read = b.reader(c)
        for n in c["names"]:
            text = read(n).decode("utf-8")
            for _, meta in b.rules(b.tokens(text)[1])[0]:
                authors |= {v for k, v in meta if k == "author"}
            for lic in b.examine(n, text, c["header"], c["licence"])[1]:
                if lic != c["licence"]:
                    other.setdefault(lic, set()).add(n)
        out[src] = {"address": c["source"], "licence": c["licence"], "rules": c["rule_count"], "files": len(c["names"]),
                    "excluded": len(c["exclude"]), "authors": authors, "other": other}
    return out


def rows(text):
    return [[c.strip() for c in l.strip().strip("|").split("|")] for l in text.splitlines() if l.startswith("|")]


def starts_with_licence(cell, lic):
    return re.sub(r"[\s-]", "", cell.lower()).startswith(LICENCES[lic])


def problems(srcs, texts):
    bad = []
    want = {}
    for src, f in srcs.items():
        if src not in COLLECTION:
            bad.append(f"{PAGE}: collection {src} is new: add it to the page and to COLLECTION")
            continue
        for a in sorted(f["authors"]):
            if a not in AUTHORS:
                bad.append(f"{src}: author {a!r} is new: add the name to {PAGE} and to AUTHORS")
            for name in AUTHORS.get(a, []):
                want.setdefault(name, set()).add(COLLECTION[src])
    m = re.search(r"^## The authors$(.*?)(?=^## )", texts[PAGE], re.M | re.S)
    listed = [r for r in rows(m.group(1))[2:] if len(r) == 2] if m else []
    got = {r[0]: set(r[1].split(", ")) for r in listed}
    if len(got) != len(listed):
        bad.append(f"{PAGE}: an author is there twice")
    bad += [f"{PAGE}: author {n} is missing" for n in sorted(set(want) - set(got))]
    bad += [f"{PAGE}: {n} is not the author of an included rule" for n in sorted(set(got) - set(want))]
    bad += [f"{PAGE}: {n}: collection {', '.join(sorted(got[n]))}, the rule files say {', '.join(sorted(want[n]))}"
            for n in sorted(set(got) & set(want)) if got[n] != want[n]]
    for src, f in srcs.items():
        at = re.compile(re.escape(f["address"]) + r"(?![\w/-])")
        for doc, licence_cell in ((PAGE, 3), (GENERAL, 4), (RULES, 3)):
            r = [r for r in rows(texts[doc]) if len(r) > licence_cell and any(at.search(c) for c in r)]
            if len(r) != 1:
                bad.append(f"{doc}: {len(r)} table rows with {f['address']}, expected one")
                continue
            cell = r[0][licence_cell]
            if not starts_with_licence(cell, f["licence"]):
                bad.append(f"{doc}: {src}: licence {cell!r}, bundle.toml records {f['licence']}")
            if doc == RULES and r[0][2] != str(f["rules"]):
                bad.append(f"{doc}: {src}: {r[0][2]} rules, there are {f['rules']}")
            if doc == PAGE:
                named = set(re.findall(r"[\w.-]+\.yara?\b", cell))
                files = set().union(*f["other"].values()) if f["other"] else set()
                if named != files:
                    bad.append(f"{doc}: {src}: files with another licence: {sorted(named)}, the rule files say {sorted(files)}")
                bad += [f"{doc}: {src}: licence {lic} of {len(n)} files is not named" for lic, n in f["other"].items() if lic not in cell]
    total, files = sum(f["rules"] for f in srcs.values()), sum(f["files"] for f in srcs.values())
    active = total - sum(f["excluded"] for f in srcs.values())
    for doc in (README, RULES):
        said = re.findall(r"(\d+) rules in (\d+)", texts[doc])
        if said != [(str(total), str(files))]:
            bad.append(f"{doc}: number of rules and files {said}, expected once {total} in {files}")
    said = set(re.findall(r"(\d+) active rules", texts[README]))
    if said != {str(active)}:
        bad.append(f"{README}: active rules {sorted(said)}, there are {active}")
    return bad


def read_texts():
    out = {}
    for p in (PAGE, GENERAL, RULES, README):
        with open(os.path.join(REPO, p), encoding="utf-8") as fh:
            out[p] = fh.read()
    return out


def check():
    srcs = facts()
    if not srcs or not all(f["authors"] for f in srcs.values()):
        print("check-rule-credits: no rule or no author found; refusing to report a pass")
        return 2
    bad = problems(srcs, read_texts())
    for b in bad:
        print(f"check-rule-credits: {b}")
    if not bad:
        print(f"check-rule-credits: OK, {len(srcs)} collections, {sum(f['rules'] for f in srcs.values())} rules, "
              f"{len({n for f in srcs.values() for a in f['authors'] for n in AUTHORS[a]})} authors")
    return 1 if bad else 0


def self_test():
    srcs, texts = facts(), read_texts()
    failed, done = [], 0

    def expect(name, bad, reason):
        nonlocal done
        if (not bad) if reason is None else any(reason in b for b in bad):
            done += 1
        else:
            failed.append(f"{name}: {bad or 'accepted'}")

    def text(doc, old, new):
        if old not in texts[doc]:
            return []
        return problems(srcs, {**texts, doc: texts[doc].replace(old, new, 1)})

    def source(src, **change):
        return problems({**srcs, src: {**srcs[src], **change}}, texts)
    expect("as it is", problems(srcs, texts), None)
    expect("author removed from the page", text(PAGE, "| Jeff Beley | signature-base |\n", ""), "author Jeff Beley is missing")
    expect("author without a rule", text(PAGE, "| Jeff Beley |", "| Nobody |"), "Nobody is not the author")
    expect("author twice", text(PAGE, "| Jeff Beley | signature-base |\n", "| Jeff Beley | signature-base |\n" * 2), "twice")
    expect("wrong collection", text(PAGE, "| Jeff Beley | signature-base |", "| Jeff Beley | ESET malware-ioc |"), "the rule files say signature-base")
    expect("new author in a rule", source("eset-malware-ioc", authors=srcs["eset-malware-ioc"]["authors"] | {"New Person"}), "'New Person' is new")
    expect("last rule of an author gone", source("eset-malware-ioc", authors=set()), "Peter Kálnai is not the author")
    expect("new collection", problems({**srcs, "x-yara": srcs["signature-base"]}, texts), "x-yara is new")
    expect("licence changed in the bundle", source("bartblaze-yara", licence="BSD-2-Clause"), "bundle.toml records BSD-2-Clause")
    expect("licence wrong in the credits", text(GENERAL, "| BSD-2-Clause | <https://github.com/eset/", "| MIT | <https://github.com/eset/"), "eset-malware-ioc: licence 'MIT'")
    expect("file with another licence not named", text(PAGE, "apt_lnx_kobalos.yar", "other.yar"), "files with another licence")
    expect("rule number wrong", text(RULES, "| 889 |", "| 888 |"), "888 rules, there are 889")
    expect("total wrong", text(README, "920 rules in 73", "900 rules in 73"), "expected once 920 in 73")
    expect("active number wrong", text(README, "918 active rules", "920 active rules"), "there are 918")
    expect("collection not in a table", text(GENERAL, "https://github.com/bartblaze/Yara-rules", "https://example.org/x"), "0 table rows")
    for f in failed:
        print(f"check-rule-credits self-test: FAIL: {f}")
    print(f"check-rule-credits self-test: {'FAILED' if failed else 'OK'} ({done} cases pass)")
    return 1 if failed else 0


if __name__ == "__main__":
    run = {("check",): check, ("self-test",): self_test}.get(tuple(sys.argv[1:]))
    if not run:
        print(__doc__)
        sys.exit(2)
    try:
        sys.exit(run())
    except (OSError, ValueError, KeyError) as e:
        print(f"check-rule-credits: could not run: {e!r}")
        sys.exit(2)
