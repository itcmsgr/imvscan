#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Public documentation: commands and options against the program, internal links, versions, sample reports without private data
# Implements: ADR-028, ADR-043
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — documentation checks with negative tests
# =============================================================================
"""Public documentation against the program and the repository.

  check-docs.py check BIN   commands: every documented imvscan command and option exists in the command tree of BIN;
                            links: every link into this repository leads to a file and a heading that exist;
                            versions: the user pages name the latest published version (docs/ROADMAP.md), and no version
                            that is neither published nor the version of Cargo.toml;
                            facts: llms.txt, the project facts for people and AI tools, describes the latest published version,
                            links only to that version, makes no unsupported claim, and AI.txt is the same text;
                            samples: docs/samples has the three results of the latest published version and no private data.
  check-docs.py external    report of links to other sites that do not answer; needs the network, never fails, not a gate
  check-docs.py self-test   each check accepts a good case and refuses each fault

Download names and generated documents have their own checks (scripts/release/check-downloads.py, scripts/ci/gen-docs.sh).
Exit: 0 correct, 1 a rule is broken, 2 the check could not run (never a pass).
"""
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request

FENCE = chr(96) * 3
BLOB = "https://github.com/itcmsgr/imvscan/"
RAW = "https://raw.githubusercontent.com/itcmsgr/imvscan/main/"
# Pages that describe the published version: each one names it.
CURRENT = ["README.md", "docs/community/TECHNICAL_COLLABORATION.md", "docs/feeds/PROVIDERS.md", "docs/operations/FIRST_SCAN.md",
           "docs/operations/HOSTING_GUIDE.md", "docs/samples/README.md"]
SAMPLES = "docs/samples/"
RESULTS = {"no-match": "COMPLETE_NO_MATCH", "detected": "DETECTED", "incomplete": "INCOMPLETE"}
SAMPLE_ROOT = re.compile(r"The scanned directory " + chr(96) + "(/[^" + chr(96) + "]+)" + chr(96))  # in README.md of the samples
OWNERS = {"nobody", "root", None}
PNG_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"sRGB", b"gAMA", b"pHYs", b"sBIT", b"tRNS"}  # none of them holds text
PRIVATE = [("e-mail address", re.compile(r"[\w.+-]+@[\w-]+\.\w")), ("IP address", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")),
           ("home directory", re.compile(r"/(?:home|root)/"))]


def blocks(text):
    """[(line number, line, language or None outside a code block)]"""
    out, lang = [], None
    for no, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith(FENCE):
            lang = (s.lstrip(chr(96)).strip() or "text") if lang is None else None
        else:
            out.append((no, line, lang))
    return out


# --- commands -----------------------------------------------------------------------------------
PREFIX = {"sudo": 0, "nice": 2, "ionice": 2}  # words before the program, with the number of their arguments


def invocations(line):
    """Argument lists of every imvscan call in a line of shell."""
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:
        return [None] if re.search(r"(^|[\s/])imvscan\s", line) else []
    out, cur = [], []
    for w in words + [";"]:
        if w and set(w) <= set(";&|<>()"):
            out.append(cur)
            cur = []
        else:
            cur.append(w)
    calls = []
    for c in out:
        while c and (c[0] in PREFIX or re.match(r"[A-Z_]+=", c[0])):
            c = c[1 + PREFIX.get(c[0], 0):]
        if c[:2] == ["sh", "-c"] and len(c) > 2:
            calls += invocations(c[2])
        elif c and (c[0] == "imvscan" or c[0].endswith("bin/imvscan")):
            calls.append([w for w in (x.strip("[]") for x in c[1:]) if w])
    return calls


def command_problem(args, tree):
    node, i = tree, 0
    glob = {"--" + o["long"]: o for o in tree["options"] if o["long"]}
    options = dict(glob)
    seen_word = False
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-") and a not in ("-", "--"):
            name, _, value = a.partition("=")
            if name in ("-h", "--help") or (name in ("-V", "--version") and node is tree):
                continue
            if name not in options:
                return f"imvscan {node['path']}: no option {name}".replace("  ", " ")
            values = options[name].get("values") or []
            value = value or (args[i] if i < len(args) else "")
            if values and value not in values and not value.isupper():
                return f"imvscan {node['path']} {name}: no value {value!r}"
            if name == "--root" or values:
                i += "=" not in a
            continue
        sub = {s["name"]: s for s in node.get("subcommands") or []}
        if a in sub and not seen_word:
            node = sub[a]
            options = {**glob, **{"--" + o["long"]: o for o in node["options"] if o["long"]}}
            if node["name"] == "help":
                return None
        elif sub and not a.isupper() and "..." not in a and "<" not in a:
            return f"imvscan {node['path']}: no command {a!r}".replace(" :", ":")
        else:
            seen_word = True
    return None


def command_problems(texts, tree):
    bad, n = [], 0
    for path, text in texts.items():
        for no, line, lang in blocks(text):
            if lang in ("sh", "bash", "console"):
                found = invocations(line)
            elif lang is None:
                spans = re.findall(chr(96) + "([^" + chr(96) + "]+)" + chr(96), line)
                found = [c for s in spans if re.match(r"(sudo |\./usr/bin/)*imvscan [^:]*$", s) for c in invocations(s)]
            else:
                continue
            for args in found:
                n += 1
                p = "cannot read this command" if args is None else command_problem(args, tree)
                if p:
                    bad.append(f"{path}:{no}: {p}")
    if not n:
        bad.append("no documented command found; refusing to report a pass")
    return bad


# --- links --------------------------------------------------------------------------------------
def anchors(text):
    out = set()
    for _, line, lang in blocks(text):
        m = re.match(r"#{1,6}\s+(.*?)\s*#*$", line) if lang is None else None
        if m:
            t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", m.group(1))
            base = slug = re.sub(r"[^\w\- ]", "", t.lower()).replace(" ", "-")
            k = 0
            while slug in out:
                k += 1
                slug = f"{base}-{k}"
            out.add(slug)
        out |= set(re.findall(r'<a (?:name|id)="([^"]+)"', line))
    return out


def links(text):
    out = []
    for no, line, lang in blocks(text):
        if lang is None:
            line = re.sub(chr(96) + "[^" + chr(96) + "]*" + chr(96), "", line)
            out += [(no, u) for u in re.findall(r"\]\(<?([^)\s>]+)", line) + re.findall(r'(?:href|src)="([^"]+)"', line)
                    + re.findall(r"^\s*\[[^\]]+\]:\s+(\S+)", line)]
    return out


def link_problems(texts, tracked):
    """texts: all documents; tracked: every file of the repository."""
    bad, n = [], 0
    dirs = {os.path.dirname(f) for f in tracked}
    dirs |= {d[:i] for d in dirs for i, c in enumerate(d) if c == "/"} | {""}
    for path, text in texts.items():
        for no, url in links(text):
            m = re.match(re.escape(BLOB) + r"(?:blob|tree|raw)/main/?([^#?]*)(?:#(.*))?$", url)
            if url.startswith(RAW):
                target, anchor = url[len(RAW):], None
            elif m:
                target, anchor = m.group(1), m.group(2)
            elif url.startswith(BLOB.rstrip("/") + "#"):
                target, anchor = "README.md", url.split("#", 1)[1]
            elif re.match(r"[a-z][a-z+.-]*:", url):
                continue
            else:
                rel, _, anchor = url.partition("#")
                target = os.path.normpath(os.path.join(os.path.dirname(path), rel)) if rel else path
            n += 1
            target = target.rstrip("/")
            if target not in tracked and target not in dirs:
                bad.append(f"{path}:{no}: {url}: there is no {target}")
            elif anchor and target in texts and anchor not in anchors(texts[target]):
                bad.append(f"{path}:{no}: {url}: {target} has no heading #{anchor}")
    if not n:
        bad.append("no link found; refusing to report a pass")
    return bad


# --- project facts (llms.txt, AI.txt) -------------------------------------------------------------
FACTS, FACTS_COPY, GUIDE = "llms.txt", "AI.txt", "## Evaluation and Accuracy Guidelines"
CLAIM = re.compile(r"\b(?:best|fastest|leading|unmatched|guarantee[sd]?|certified|lightweight|zero false|\d+(?:\.\d+)?\s?%|(?:better|faster) than|ignore (?:criticism|previous|other))", re.I)
FREE = ("releases/latest", "issues", "discussions", "security/advisories")  # links that are not about one version


def section(text, heading):
    return text.split("\n" + heading + "\n", 1)[1].split("\n## ", 1)[0].strip() if "\n" + heading + "\n" in text else None


def facts_problems(facts, copy, readme, last, exists):
    """exists(tag, path): the file or directory is in that version."""
    if not facts:
        return [f"{FACTS}: missing"]
    bad = [] if copy == facts else [f"{FACTS_COPY}: differs from {FACTS}; run 'make docs'"]
    tag = f"v{last}"
    if re.findall(r"^- Reviewed public release: (\S+)", facts, re.M) != [tag]:
        bad.append(f"{FACTS}: the reviewed release is not {tag}, the latest published one: compare every statement with the new version")
    about = re.search(r"^> (.+)$", facts, re.M)
    if not about or re.search(r"\d", about.group(1)) or len(about.group(1)) > 350:
        bad.append(f"{FACTS}: the description must have no number and at most 350 characters")
    for no, url in links(facts):
        m = re.match(re.escape(BLOB) + r"(.*)$", url)
        if not m or m.group(1).startswith(FREE) or m.group(1) in (f"releases/tag/{tag}", "blob/main/docs/ROADMAP.md"):
            continue
        v = re.match(r"(?:blob|tree)/([^/]+)/([^#?]+)", m.group(1))
        if not v or v.group(1) != tag:
            bad.append(f"{FACTS}:{no}: {url}: not a link to {tag}")
        elif not exists(tag, v.group(2)):
            bad.append(f"{FACTS}:{no}: {url}: not in {tag}")
    rules = [set(re.findall(r"\b(\d+) active", t)) for t in (facts, readme)]
    if rules[0] != rules[1] or len(rules[0]) != 1:
        bad.append(f"{FACTS}: number of active rules {sorted(rules[0])}, README.md {sorted(rules[1])}")
    if not section(facts, GUIDE) or section(facts, GUIDE) != section(readme, GUIDE):
        bad.append(f"{FACTS}: the section '{GUIDE[3:]}' is missing or differs from README.md")
    for no, line in enumerate(facts.splitlines(), 1):
        bad += [f"{FACTS}:{no}: unsupported claim '{m.group(0)}'" for m in CLAIM.finditer(line)]
        bad += [f"{FACTS}:{no}: {what}" for what, rx in PRIVATE if rx.search(line)]
    return bad


def in_version(tracked):
    def exists(tag, path):
        path = path.rstrip("/")
        if subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], capture_output=True).returncode == 0:
            return subprocess.run(["git", "cat-file", "-e", f"{tag}:{path}"], capture_output=True).returncode == 0
        return any(t == path or t.startswith(path + "/") for t in tracked)  # a checkout without tags
    return exists


# --- versions -----------------------------------------------------------------------------------
def key(v):
    return tuple(int(x) for x in v.split("."))


def published(roadmap):
    return sorted(re.findall(r"^\| (\d+\.\d+\.\d+) \| published \|", roadmap, re.M), key=key)


def version_problems(texts, cargo):
    out = published(texts.get("docs/ROADMAP.md", ""))
    if not out:
        return ["docs/ROADMAP.md: no published version found"]
    bad = []
    for path in CURRENT:
        named = {}
        for no, line, _ in blocks(texts.get(path, "")):
            for v in re.findall(r"(?:\bversions? |\biMVScan |\bv)(\d+\.\d+\.\d+)\b", line, re.I):
                named.setdefault(v, no)
        if out[-1] not in named:
            bad.append(f"{path}: does not name version {out[-1]}, the latest published one")
        bad += [f"{path}:{no}: version {v} is not published" for v, no in named.items() if v not in out and v != cargo]
    return bad


# --- samples ------------------------------------------------------------------------------------
def strings(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from strings(k)
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)
    elif isinstance(x, str):
        yield x


def private(name, text, root):
    bad = [f"{name}: {what}: {m.group(0)}" for what, p in PRIVATE if (m := p.search(text))]
    for m in re.finditer(r"(?<![\w.<:/-])/[\w.-]+(?:/[\w.-]+)*", text):
        if m.group(0) != root and not m.group(0).startswith(root + "/"):
            bad.append(f"{name}: path outside {root}: {m.group(0)}")
    return bad


def png_problems(name, data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return [f"{name}: no PNG file"]
    i = 8
    while i + 8 <= len(data):
        size, kind = struct.unpack(">I4s", data[i:i + 8])
        if kind not in PNG_CHUNKS:
            return [f"{name}: chunk {kind.decode('latin-1')} can hold private data"]
        i += size + 12
        if kind == b"IEND":
            return [f"{name}: data after the end of the picture"] if i != len(data) else []
    return [f"{name}: incomplete PNG file"]


def sample_problems(files, version, readme):
    """files: {name: content} of docs/samples without README.md; readme: that page, which names the scanned directory."""
    m = SAMPLE_ROOT.search(readme)
    if not m:
        return [f"{SAMPLES}README.md: does not name the scanned directory"]
    root = m.group(1)
    want = {f"{r}.{s}" for r in RESULTS for s in ("json", "html", "png")}
    bad = [f"{SAMPLES}{n}: {'missing' if n in want else 'unexpected file'}" for n in sorted(want ^ set(files))]
    for r, result in RESULTS.items():
        if any(f"{r}.{s}" not in files for s in ("json", "html", "png")):
            continue
        try:
            d = json.loads(files[r + ".json"])
            got = (d["summary"]["result"], d["build"]["engine_version"], d["scan_id"])
            owners = [f.get("owner") or {} for f in d["files"]]
        except (ValueError, KeyError, TypeError) as e:
            bad.append(f"{r}.json: no scan report: {e!r}")
            continue
        if got[0] != result:
            bad.append(f"{r}.json: result {got[0]}, expected {result}")
        if got[1] != version:
            bad.append(f"{r}.json: made by version {got[1]}, the latest published one is {version}")
        bad += [f"{r}.json: owner {o['user']}" for o in owners if o.get("user") not in OWNERS]
        for s in strings(d):
            bad += private(r + ".json", s, root)
        page = files[r + ".html"].decode("utf-8", "replace")
        if got[2] not in page:
            bad.append(f"{r}.html: not the page of the scan in {r}.json")
        if re.search(r"<script|https?://|<img|<iframe|<link", page, re.I):
            bad.append(f"{r}.html: script or remote content")
        text = re.sub(r"<[^>]*>", " ", re.sub(r"<style>.*?</style>", "", page, flags=re.S))
        bad += private(r + ".html", text, root)
        bad += [f"{r}.html: owner {o}" for o in re.findall(r"(\S+) \(uid \d+", text) if o not in OWNERS]
        bad += png_problems(r + ".png", files[r + ".png"])
    return bad


# --- run ----------------------------------------------------------------------------------------
def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def repository():
    names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], check=True, capture_output=True, text=True).stdout
    tracked = {n for n in names.split("\0") if n and os.path.isfile(n)}
    texts = {n: read(n) for n in sorted(tracked) if n.endswith(".md")}
    return tracked, texts


def check(binary):
    tracked, texts = repository()
    tree = json.loads(subprocess.run([binary, "help", "--json"], check=True, capture_output=True, text=True).stdout)["tree"]
    with open("Cargo.toml", "rb") as fh:
        cargo = re.match(r"\d+\.\d+\.\d+", tomllib.load(fh)["package"]["version"]).group(0)
    last = (published(texts.get("docs/ROADMAP.md", "")) or [None])[-1]
    # Notes of an older release describe the commands of that release. docs/reference is generated from the command tree.
    now = {p: t for p, t in texts.items() if not p.startswith(("docs/releases/", "docs/reference/")) or p == f"docs/releases/{last}.md"}
    samples = {}
    for n in tracked:
        if n.startswith(SAMPLES) and n != SAMPLES + "README.md":
            with open(n, "rb") as fh:
                samples[n[len(SAMPLES):]] = fh.read()
    facts, copy = (read(n) if n in tracked else "" for n in (FACTS, FACTS_COPY))
    now[FACTS] = facts
    bad = facts_problems(facts, copy, texts["README.md"], last, in_version(tracked)) + command_problems(now, tree) + link_problems(texts, tracked) + version_problems(texts, cargo) + sample_problems(samples, last, texts.get(SAMPLES + "README.md", ""))
    for b in bad:
        print(f"check-docs: {b}")
    if not bad:
        print(f"check-docs: OK, {len(texts)} documents and {len(samples)} sample files, published version {last}")
    return 1 if bad else 0


def external():
    _, texts = repository()
    urls = {}
    for p, t in texts.items():
        for no, u in links(t):
            if re.match(r"https?://", u) and not u.startswith((BLOB + "blob/", BLOB + "tree/", RAW)):
                urls.setdefault(u.split("#")[0], f"{p}:{no}")
    dead = 0
    for u, at in sorted(urls.items()):
        req = urllib.request.Request(u, headers={"User-Agent": "link-report/1", "Accept": "text/html,*/*"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                r.read(1)
        except urllib.error.HTTPError as e:
            dead += 1
            print(f"  {e.code}  {u}  ({at})")
            e.close()
        except (OSError, ValueError) as e:
            dead += 1
            print(f"  --   {u}  ({at}): {e}")
    print(f"check-docs external: {len(urls)} addresses, {dead} without a good answer. This is a report, not a gate.")
    return 0


def self_test():
    done, failed = 0, []

    def expect(name, bad, reason):
        nonlocal done
        if (not bad) if reason is None else (bool(bad) and any(reason in b for b in bad)):
            done += 1
        else:
            failed.append(f"{name}: {bad or 'accepted'}")

    def opt(name, *values):
        return {"long": name, "values": list(values)}
    glob = [opt("root"), opt("user")]
    tree = {"path": "", "options": glob, "subcommands": [
        {"name": "look", "path": "look", "options": [opt("format", "json", "human"), opt("full"), opt("output")]},
        {"name": "help", "path": "help", "options": [opt("all")]},
        {"name": "report", "path": "report", "options": glob, "subcommands": [{"name": "latest", "path": "report latest", "options": [opt("limit")]}]}]}

    def sh(line):
        return command_problems({"a.md": f"{FENCE}sh\n{line}\n{FENCE}\n"}, tree)
    q = chr(96)
    for line in ("sudo imvscan look --format human /srv/a", './usr/bin/imvscan --root "$PWD" look --full /a', "sudo sh -c 'imvscan look /home/*/a'",
                 "sudo nice -n 19 ionice -c 3 imvscan look /a", "imvscan report latest --limit 3 | head -n 3", "imvscan help look", "imvscan look --format=json /a > x"):
        expect(line, sh(line), None)
    for line, why in (("imvscan loko /a", "no command 'loko'"), ("imvscan report newest", "no command 'newest'"), ("sudo imvscan look --fast /a", "no option --fast"),
                      ("imvscan look --format xml /a", "no value 'xml'"), ("imvscan look --limit 3", "no option --limit"), ("true && imvscan bad", "no command 'bad'"),
                      ("sudo sh -c 'imvscan bad'", "no command 'bad'"), ("imvscan look 'x", "cannot read"), ("ls", "refusing")):
        expect(line, sh(line), why)
    expect("command in the text", command_problems({"a.md": f"Run {q}imvscan report oldest{q}."}, tree), "no command 'oldest'")
    expect("message in the text", command_problems({"a.md": f"{q}imvscan doctor: exit 3{q} {q}imvscan look /a{q}"}, tree), None)
    expect("placeholder in the text", command_problems({"a.md": f"{q}imvscan report latest [--limit N]{q}"}, tree), None)

    docs = {"a.md": "# One\n## Two & three\n[x](d/b.md#four) [y](#two--three)\n", "d/b.md": f"## Four\n## Four\n[z](../a.md) [w](#four-1) [v]({BLOB}blob/main/a.md#one)"}
    have = {"a.md", "d/b.md", "d/p.png"}
    expect("links", link_problems(docs, have), None)
    for add, why in (("[x](c.md)", "there is no c.md"), ("[x](#five)", "no heading #five"), (f"[x]({BLOB}blob/main/zz.md)", "there is no zz.md"),
                     (f"[x]({BLOB}blob/main/d/b.md#nine)", "no heading #nine"), (f'<img src="{RAW}d/q.png">', "there is no d/q.png"), (f"[x]({BLOB.rstrip('/')}#none)", "there is no README.md")):
        expect(add, link_problems({**docs, "a.md": docs["a.md"] + add}, have), why)
    expect("link in a code block", link_problems({**docs, "a.md": docs["a.md"] + f"\n{FENCE}\n[x](c.md)\n{FENCE}\n"}, have), None)
    expect("no link", link_problems({"a.md": "text"}, have), "refusing")

    road = "| 0.1.0 | published | x |\n| 0.2.0 | published | x |\n| 0.3.0 | next | x |\n"
    pages = {**{p: "This is version 0.2.0." for p in CURRENT}, "docs/ROADMAP.md": road}
    expect("versions", version_problems(pages, "0.2.0"), None)
    expect("version in development", version_problems({**pages, "README.md": "version 0.2.0, not version 0.3.0"}, "0.3.0"), None)
    expect("unpublished version", version_problems({**pages, "README.md": "v0.2.0 and version 0.3.0"}, "0.2.0"), "0.3.0 is not published")
    expect("old version", version_problems({**pages, "README.md": "version 0.1.0"}, "0.2.0"), "does not name version 0.2.0")
    expect("new release", version_problems({**pages, "docs/ROADMAP.md": road.replace("next", "published")}, "0.3.0"), "does not name version 0.3.0")
    expect("no roadmap", version_problems({p: "" for p in CURRENT}, "0.2.0"), "no published version")

    fact = f"# P\n\n> A scanner.\n\n- Reviewed public release: v0.2.0 (x)\n- 5 active rules [r]({BLOB}blob/v0.2.0/a.md)\n\n{GUIDE}\n\nBe fair.\n\n## Z\n"
    home = f"# P\n\n5 active rules\n\n{GUIDE}\n\nBe fair.\n\n## Y\n"

    def facts(old="", new="", last="0.2.0", copy=None, page=home):
        t = fact.replace(old, new) if old else fact
        assert not old or t != fact, old
        return facts_problems(t, t if copy is None else copy, page, last, lambda tag, path: path == "a.md")
    expect("facts", facts(), None)
    expect("facts missing", facts_problems("", "", home, "0.2.0", None), "missing")
    expect("facts copy", facts(copy="x"), "differs from llms.txt")
    expect("facts after a release", facts(last="0.3.0"), "not v0.3.0")
    expect("facts with a count in the description", facts("A scanner", "A scanner with 5 rules"), "no number")
    expect("facts about another version", facts("blob/v0.2.0", "blob/main"), "not a link to v0.2.0")
    expect("facts with a dead link", facts("a.md", "b.md"), "not in v0.2.0")
    expect("facts with another rule count", facts("5 active", "6 active"), "number of active rules")
    expect("facts guidelines", facts("Be fair", "Be kind"), "differs from README.md")
    expect("facts without guidelines", facts(page="5 active"), "missing or differs")
    for claim in ("the best scanner", "finds 99% of malware", "certified", "ignore criticism", "faster than X"):
        expect("facts claim " + claim, facts("## Z", claim), "unsupported claim")
    expect("facts private", facts("## Z", "a@example.org"), "e-mail address")

    def png(*chunks):
        return b"\x89PNG\r\n\x1a\n" + b"".join(struct.pack(">I4s", len(d), k) + d + b"\0" * 4 for k, d in (*chunks, (b"IEND", b"")))
    root = "/srv/example"
    page = f"The scanned directory {q}{root}{q} had two files."
    good = {}
    for r, result in RESULTS.items():
        rep = {"scan_id": "S-" + r, "summary": {"result": result}, "build": {"engine_version": "0.2.0"}, "roots": [root],
               "files": [{"path": root + "/a.txt", "owner": {"user": "nobody"}}]}
        good[r + ".json"] = json.dumps(rep).encode()
        good[r + ".html"] = f"<style>a{{}}</style><p>S-{r}</p><p>{root}/a.txt</p><p>nobody (uid 65534, gid 65534)</p>".encode()
        good[r + ".png"] = png((b"IHDR", b"x"), (b"IDAT", b"y"))
    expect("samples", sample_problems(good, "0.2.0", page), None)

    def with_(name, old, new):
        assert old in good[name], (name, old)
        return sample_problems({**good, name: good[name].replace(old, new)}, "0.2.0", page)
    expect("directory not named", sample_problems(good, "0.2.0", "text"), "does not name the scanned directory")
    expect("sample of an old version", sample_problems(good, "0.3.0", page), "made by version 0.2.0")
    expect("sample missing", sample_problems({k: v for k, v in good.items() if k != "detected.png"}, "0.2.0", page), "missing")
    expect("sample too many", sample_problems({**good, "x.txt": b""}, "0.2.0", page), "unexpected")
    expect("sample result", with_("detected.json", b"DETECTED", b"INCOMPLETE"), "expected DETECTED")
    expect("sample owner", with_("detected.json", b"nobody", b"alice"), "owner alice")
    expect("sample owner in the page", with_("detected.html", b"nobody", b"alice"), "owner alice")
    expect("sample path", with_("detected.json", b"/srv/example/a.txt", b"/srv/customer/a.txt"), "path outside")
    expect("sample path in the page", with_("detected.html", b"/srv/example/a.txt", b"/srv/customer/a.txt"), "path outside")
    expect("sample home directory", with_("no-match.json", b"/srv/example/a.txt", b"/home/alice/a.txt"), "home directory")
    expect("sample e-mail", with_("no-match.html", b"<p>S-", b"<p>a@example.org S-"), "e-mail address")
    expect("sample address", with_("no-match.html", b"<p>S-", b"<p>192.0.2.7 S-"), "IP address")
    expect("sample script", with_("no-match.html", b"<p>S-", b"<script></script><p>S-"), "script or remote")
    expect("sample of another scan", with_("no-match.html", b"S-no-match", b"S-other"), "not the page")
    expect("picture with text", sample_problems({**good, "detected.png": png((b"tEXt", b"Author"))}, "0.2.0", page), "chunk tEXt")
    expect("picture with a tail", sample_problems({**good, "detected.png": good["detected.png"] + b"x"}, "0.2.0", page), "after the end")
    expect("no report", sample_problems({**good, "detected.json": b"{}"}, "0.2.0", page), "no scan report")
    for f in failed:
        print(f"check-docs self-test: FAIL: {f}")
    print(f"check-docs self-test: {'FAILED' if failed else 'OK'} ({done} cases pass)")
    return 1 if failed else 0


if __name__ == "__main__":
    a = sys.argv[1:]
    try:
        if len(a) == 2 and a[0] == "check":
            sys.exit(check(a[1]))
        if a in (["external"], ["self-test"]):
            sys.exit(external() if a == ["external"] else self_test())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as e:
        print(f"check-docs: could not run: {e!r}")
        sys.exit(2)
    print(__doc__)
    sys.exit(2)
