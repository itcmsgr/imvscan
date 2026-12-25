#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Download links: documents against the release step and the lifecycle matrix, and a published release against the approved checksums
# Implements: ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — link, table and publication checks with negative tests
# =============================================================================
"""Download links: what the documents promise and what a published release gives.

  check-downloads.py docs
      Every download link and file name in the user documents is a name that the release step makes
      (packaging/downloads.tsv, SHA256SUMS, install.sh); no document sends the reader to the releases
      page or to one version; the rows of the README table marked as tested equal the distributions
      in packaging/tests/images.txt, and the lifecycle and the upgrade job of
      .github/workflows/packaging.yml both take their matrix from that list.
  check-downloads.py published --version X.Y.Z --digest SHA256 [--sums NAME]
      After publication, read-only and without credentials: "latest" is version X.Y.Z and no
      pre-release, the checksum list there has the digest that the owner approved, and every fixed
      name downloads with the digest in that list. --sums names another list (0.1.0 only).
      From 0.3.0 on the list is signed: SHA256SUMS.asc is from the release key (packaging/signature.py). The one exception
      is 0.3.0 itself, an unsigned Preview: there must be no SHA256SUMS.asc.
  check-downloads.py self-test
      Both checks accept a good case and refuse each fault (the second one against a local server).

Exit: 0 correct, 1 a rule is broken, 2 the check could not run (never a pass).
"""
import argparse
import glob
import hashlib
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.request

REPO = "itcmsgr/imvscan"
NAMES = "packaging/downloads.tsv"
WORKFLOW = ".github/workflows/packaging.yml"
IMAGES_FILE = "packaging/tests/images.txt"
# How a job of the workflow takes the list; a list of its own is refused.
MATRIX = "${{ fromJSON(needs.build.outputs.images) }}"
SUMS = "SHA256SUMS"
INSTALLER = "install.sh"
FIRST_SIGNED = (0, 3, 0)
UNSIGNED = "0.3.0"  # this version only: the owner decided to publish it as an unsigned Preview
README = "README.md"
# Documents for users: every file name in them is checked, not only the links.
USER_DOCS = [README, "docs/operations/INSTALLATION.md", "packaging/files/README.portable.md", "docs/operations/FIRST_SCAN.md",
             "docs/operations/HOSTING_GUIDE.md"]
# Container image of the lifecycle matrix -> name in the README table, package type.
DISTRIBUTIONS = {"debian": ("Debian", ".deb"), "ubuntu": ("Ubuntu", ".deb"), "rockylinux": ("Rocky Linux", ".rpm"),
                 "rockylinux/rockylinux": ("Rocky Linux", ".rpm"), "almalinux": ("AlmaLinux", ".rpm"), "opensuse/leap": ("openSUSE Leap", ".rpm")}
# Images whose tag is not the version that the reader knows: (distribution, version, package type).
IMAGES = {"registry.access.redhat.com/ubi9/ubi:latest": ("Red Hat Enterprise Linux", "9", ".rpm"),
          "registry.access.redhat.com/ubi10/ubi:latest": ("Red Hat Enterprise Linux", "10", ".rpm"),
          "registry.suse.com/bci/bci-base:15.7": ("SUSE Linux Enterprise Server", "15 SP7", ".rpm"),
          "registry.suse.com/bci/bci-base:16.0": ("SUSE Linux Enterprise Server", "16.0", ".rpm")}
TABLE = ["Distribution", "Version", "Package", "Tested"]
LINK = re.compile(r"https://github\.com/" + REPO + r"/releases[^\s)>\]\"'`]*")
LATEST = re.compile(r"https://github\.com/" + REPO + r"/releases/latest/download/([^/?#]+)$")
FILE = re.compile(r"(?<![\w.-])imvscan[-_][\w.~<>@-]*\.(?:deb|rpm|tar\.gz)\b")
MAX_BYTES = 200 * 1024 * 1024


def names():
    """[(fixed name, versioned name with @VERSION@)]"""
    with open(NAMES, encoding="utf-8") as fh:
        rows = [tuple(l.rstrip("\n").split("\t")) for l in fh if l.strip() and not l.startswith("#")]
    if not rows or any(len(r) != 2 or "@VERSION@" not in r[1] for r in rows):
        raise ValueError(f"{NAMES}: no rows, or a row without a versioned name")
    return rows


# --- documents ----------------------------------------------------------------------------------
def table(text):
    """Rows of the download table: the cells of every line below its header."""
    m = re.search(r"^## Download\b[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    lines = [[c.strip() for c in l.strip().strip("|").split("|")] for l in (m.group(1) if m else "").splitlines() if l.startswith("|")]
    return lines[2:] if lines[:1] == [TABLE] else []


def doc_problems(texts, workflow, rows):
    fixed = {f for f, _ in rows}
    made = fixed | {SUMS, SUMS + ".asc", INSTALLER}  # the signature is made by the owner (packaging/owner-sign.sh)
    bad = []
    for path, text in texts.items():
        for no, line in enumerate(text.splitlines(), 1):
            at = f"{path}:{no}"
            for url in LINK.findall(line):
                m = LATEST.match(url)
                if m and m.group(1) not in made:
                    bad.append(f"{at}: the release step makes no file {m.group(1)}")
                elif not m and "/download/" in url:
                    bad.append(f"{at}: link to one version, not to the latest release: {url}")
                elif not m and not line.startswith("[!["):  # badges are no download links
                    bad.append(f"{at}: the reader has to search the releases page: {url}")
            if re.search(r"\breleases page\b", line, re.I):
                bad.append(f"{at}: the reader has to search the releases page")
            if path in USER_DOCS:
                bad += [f"{at}: {f} is no fixed download name" for f in FILE.findall(line) if f not in fixed]
                bad += [f"{at}: no checksum list with the name {s}" for s in re.findall(r"SHA256SUMS[\w-]*", line) if s != SUMS]
    readme = texts.get(README, "")
    linked = {m.group(1) for u in LINK.findall(readme) if (m := LATEST.match(u))}
    bad += [f"{README}: no download link for {f}" for f in sorted(fixed - linked)]
    checked = [a for l in readme.splitlines() if l.startswith("sha256sum ") for a in l.split()[1:] if not a.startswith("-")]
    if not checked:
        bad.append(f"{README}: no command that checks the download")
    bad += [f"{README}: the check command reads {f}, but nothing downloads it" for f in checked if f not in linked]

    want = {}
    for job in ("lifecycle", "upgrade"):
        if workflow["jobs"].get(job, {}).get("strategy", {}).get("matrix") != {"image": MATRIX}:
            bad.append(f"{WORKFLOW}: job {job} does not take its images from {IMAGES_FILE}")
    if not any(IMAGES_FILE in str(s.get("run")) for s in workflow["jobs"]["build"]["steps"] if s.get("id") == "images"):
        bad.append(f"{WORKFLOW}: the step images of the build job does not read {IMAGES_FILE}")
    for image in workflow["images"]:
        name, _, version = image.rpartition(":")
        if image in IMAGES:
            want[IMAGES[image][:2]] = IMAGES[image][2]
        elif name in DISTRIBUTIONS:
            want[(DISTRIBUTIONS[name][0], version)] = DISTRIBUTIONS[name][1]
        else:
            bad.append(f"{WORKFLOW}: image {image} has no name in DISTRIBUTIONS of this script")
    got = set()
    body = table(readme)
    if not body:
        bad.append(f"{README}: no download table with the columns {', '.join(TABLE)}")
    for cells in body:
        row = " ".join(cells[:2])
        m = re.fullmatch(r"\[(?:!\[)?([^\]]+)\](?:\(https://img\.shields\.io/badge/[^)]+\)\])?\(([^)]+)\)", cells[2]) if len(cells) == len(TABLE) else None
        link = LATEST.match(m.group(2)) if m else None
        if not link or link.group(1) not in fixed or m.group(1) != link.group(1):
            bad.append(f"{README}: row {row}: the package is not a link to a fixed download name with that name as text")
            continue
        if cells[3] not in ("yes", "no", "runs without installation"):
            bad.append(f"{README}: row {row}: unknown value {cells[3]!r} in the column Tested")
        if cells[3] != "yes":
            continue
        key = (cells[0], cells[1].removesuffix(" LTS"))
        if key in got:
            bad.append(f"{README}: row {row} is there twice")
        got.add(key)
        if key not in want:
            bad.append(f"{README}: row {row} is marked as tested, but the lifecycle matrix does not test it")
        elif not link.group(1).endswith(want[key]):
            bad.append(f"{README}: row {row} gives {link.group(1)}, the distribution needs a {want[key]} file")
    bad += [f"{README}: {' '.join(k)} is in the lifecycle matrix, but no row is marked as tested" for k in sorted(set(want) - got)]
    return bad


def read_docs():
    paths = sorted({*USER_DOCS, *glob.glob("docs/**/*.md", recursive=True), *glob.glob("packaging/**/*.md", recursive=True)})
    out = {}
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            out[p] = fh.read()
    return out


def read_workflow():
    import yaml  # PyYAML, already required by make lint-scripts
    with open(WORKFLOW, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    with open(IMAGES_FILE, encoding="utf-8") as fh:
        doc["images"] = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    return doc


# --- published release --------------------------------------------------------------------------
class NotFound(Exception):
    pass


class CannotRun(Exception):
    pass


class Site:
    """Anonymous GET requests: no token, no cookie, no .netrc."""

    def __init__(self, web="https://github.com", api="https://api.github.com", direct=False):
        self.web, self.api, self.direct = web, api, direct

    def get(self, url):
        """(content, every address of the redirect chain)"""
        hops = [url]

        class Hops(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if url.startswith("https:") and not newurl.startswith("https:"):
                    raise CannotRun(f"redirect to an address without TLS: {newurl.split('?')[0]}")
                hops.append(newurl)
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = urllib.request.build_opener(Hops, *([urllib.request.ProxyHandler({})] if self.direct else []))
        opener.addheaders = [("User-Agent", "release-check/1")]
        try:
            with opener.open(url, timeout=60) as r:
                data = r.read(MAX_BYTES + 1)
                size = r.headers.get("Content-Length")
        except urllib.error.HTTPError as e:
            e.close()
            if e.code == 404:
                raise NotFound(url) from None
            raise CannotRun(f"HTTP {e.code} for {url}" + (" (limit for anonymous requests?)" if e.code in (403, 429) else "")) from None
        except OSError as e:
            raise CannotRun(f"{url}: {e}") from None
        if len(data) > MAX_BYTES or (size and int(size) != len(data)):
            raise CannotRun(f"{url}: incomplete or too large")
        return data, hops


def signature_problem(text, sig):
    """Why the signature of the checksum list is not good, or None."""
    sys.path.insert(0, "packaging")
    import signature
    with tempfile.TemporaryDirectory(prefix="imvscan-published.") as tmp:
        paths = [os.path.join(tmp, n) for n in (SUMS, SUMS + ".asc")]
        for p, d in zip(paths, (text, sig)):
            with open(p, "wb") as fh:
                fh.write(d)
        try:
            signature.verify(".", *paths)
        except signature.Refused as e:
            return str(e)
    return None


def published_problems(site, version, digest, sums_name, rows, signed=signature_problem):
    tag = "v" + version
    bad = []

    def release(what):
        try:
            return json.loads(site.get(f"{site.api}/repos/{REPO}/releases/{what}")[0])
        except NotFound:
            return None
    latest = release("latest")
    if latest is None:
        bad.append("there is no latest release (404): nothing is published, or only drafts and pre-releases")
    elif latest["prerelease"] or latest["draft"]:
        bad.append(f"the latest release {latest['tag_name']} is a pre-release or a draft")
    if latest is None or latest["tag_name"] != tag:
        if latest is not None:
            bad.append(f"latest is {latest['tag_name']}, not {tag}")
        meant = release("tags/" + tag)
        if meant is None:
            bad.append(f"{tag} is not published (404)")
        elif meant["prerelease"]:
            bad.append(f"{tag} is marked as a pre-release: the download links do not lead to it")

    def fetch(name):
        """Content behind the link of the documents, or None with the reason in bad."""
        try:
            data, hops = site.get(f"{site.web}/{REPO}/releases/latest/download/{name}")
        except NotFound:
            bad.append(f"{name}: 404, the download link is broken")
            return None
        if f"{site.web}/{REPO}/releases/download/{tag}/{name}" not in hops:
            bad.append(f"{name}: the link does not lead to {tag}")
        return data
    text = fetch(sums_name)
    if text is None:
        return bad
    if hashlib.sha256(text).hexdigest() != digest:
        bad.append(f"{sums_name} is not the approved one: its digest is {hashlib.sha256(text).hexdigest()}")
        return bad  # its content proves nothing
    if version == UNSIGNED:
        try:
            site.get(f"{site.web}/{REPO}/releases/latest/download/{sums_name}.asc")
            bad.append(f"{sums_name}.asc is there, but {version} is an unsigned Preview")
        except NotFound:
            print(f"  note  {version} is an unsigned Preview: there is no {sums_name}.asc")
    elif tuple(int(x) for x in version.split(".")) >= FIRST_SIGNED:
        sig = fetch(sums_name + ".asc")
        why = signed(text, sig) if sig is not None else None
        if why:
            bad.append(f"{sums_name}.asc: {why}")
    listed = {}
    for line in text.decode("utf-8", "replace").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([^\s/]+)", line)
        if not m or m.group(2) in listed:
            bad.append(f"{sums_name}: invalid or repeated line: {line[:120]!r}")
        else:
            listed[m.group(2)] = m.group(1)
    full = sums_name == SUMS  # the list of 0.1.0 for the fixed names has no other entry
    for name, versioned in rows + ([(INSTALLER, None)] if full else []):
        if name not in listed:
            bad.append(f"{name}: not listed in {sums_name}")
            continue
        if full and versioned and listed.get(versioned.replace("@VERSION@", version)) != listed[name]:
            bad.append(f"{name}: {sums_name} does not give {versioned.replace('@VERSION@', version)} the same digest")
        data = fetch(name)
        if data is None:
            continue
        have = hashlib.sha256(data).hexdigest()
        if have != listed[name]:
            bad.append(f"{name}: digest {have}, approved is {listed[name]}")
        else:
            print(f"  ok  {name}  {len(data)} bytes  {have}")
    return bad


# --- self-test ----------------------------------------------------------------------------------
class Server:
    """A release site on the loopback interface; the tests change its fields."""

    def __init__(self, rows, version="9.8.7"):
        self.version, self.pre, self.published = version, False, ["v" + version]
        self.files = {INSTALLER: b"installer"}
        for i, (f, v) in enumerate(rows):
            self.files[f] = self.files[v.replace("@VERSION@", self.version)] = b"package %d" % i
        self.relist()
        self.code = 0

    def relist(self, drop=()):
        self.files[SUMS] = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in sorted(self.files.items()) if not n.startswith(SUMS) and n not in drop).encode()
        self.digest = hashlib.sha256(self.files[SUMS]).hexdigest()
        self.files[SUMS + ".asc"] = b"signature of " + self.digest.encode()  # stands for the one that gpg checks

    def answer(self, path):
        """(code, content or new address)"""
        if self.code:
            return self.code, b""
        latest = None if self.pre and len(self.published) == 1 else self.published[-1]
        base = f"/{REPO}/releases/"
        if path.startswith("/repos" + base):
            tag = path.rsplit("/", 1)[-1]
            tag = latest if tag == "latest" else tag
            known = tag in self.published
            return (200, json.dumps({"tag_name": tag, "prerelease": self.pre and tag == "v9.8.7", "draft": False}).encode()) if known else (404, b"")
        name = path.rsplit("/", 1)[-1]
        if path.startswith(base + "latest/download/"):
            return (302, f"{base}download/{latest}/{name}") if latest else (404, b"")
        if path.startswith(base + "download/") and name in self.files:
            return 200, self.files[name]
        return 404, b""


def self_test():
    rows = names()
    done, failed = 0, []

    def expect(name, bad, reason):
        nonlocal done
        if (not bad) if reason is None else any(reason in b for b in bad):
            done += 1
        else:
            failed.append(f"{name}: {bad or 'accepted'}")

    # Documents: the real ones, then one change each.
    texts, flow = read_docs(), read_workflow()
    expect("the documents of this tree", doc_problems(texts, flow, rows), None)
    deb = "https://github.com/" + REPO + "/releases/latest/download/imvscan-amd64.deb"

    def doc(name, reason, old, new, path=README):
        t = dict(texts)
        if old not in t[path]:
            failed.append(f"{name}: the text to change is not in {path}")
            return
        t[path] = t[path].replace(old, new)
        expect(name, doc_problems(t, flow, rows), reason)
    doc("link to a name that is not made", "makes no file imvscan-arm64.deb", deb, deb.replace("amd64", "arm64"))
    doc("link to one version", "link to one version", deb, deb.replace("latest/download", "download/v0.1.0"))
    doc("releases page as a link", "search the releases page", "## Read the scan report\n", "## Read the scan report\nSee https://github.com/" + REPO + "/releases\n")
    doc("releases page in words", "search the releases page", "## Read the scan report\n", "## Read the scan report\nGet the file from the releases page.\n")
    doc("versioned name in a command", "is no fixed download name", "./imvscan-amd64.deb", "./imvscan_0.2.0_amd64.deb")
    doc("versioned name in the guide", "is no fixed download name", "imvscan-linux-x86_64.tar.gz", "imvscan-<version>-x86_64-linux-musl.tar.gz", USER_DOCS[1])
    doc("another checksum list", "no checksum list with the name SHA256SUMS-latest", "SHA256SUMS", "SHA256SUMS-latest")
    doc("no check command", "no command that checks", "\nsha256sum ", "\ntrue ")
    doc("checksum list not downloaded", "nothing downloads it", "/latest/download/SHA256SUMS", "/latest/download/install.sh")
    doc("tested, but not in the matrix", "does not test it", "| Debian | 12 |", "| Debian | 11 |")
    doc("tested, but no row says so", "no row is marked as tested", "| Debian | 12 |", "| Mint | 22 |")
    row = next(l for l in texts[README].splitlines() if l.startswith("| Rocky Linux | 9 |"))
    doc("wrong package type", "needs a .rpm file", row, row.replace("imvscan-x86_64.rpm", "imvscan-amd64.deb"))
    doc("link text is another name", "with that name as text", "[imvscan-amd64.deb]", "[Download]")
    doc("unknown value", "unknown value", "| yes |", "| probably |")
    doc("no table", "no download table", "| Distribution | Version |", "| System | Version |")
    wf = json.loads(json.dumps(flow))
    for job in ("lifecycle", "upgrade"):
        own = json.loads(json.dumps(flow))
        own["jobs"][job]["strategy"]["matrix"]["image"] = ["debian:12"]
        expect(f"{job} job with a list of its own", doc_problems(texts, own, rows), f"job {job} does not take its images")
    own = json.loads(json.dumps(flow))
    del own["jobs"]["upgrade"]
    expect("no upgrade job", doc_problems(texts, own, rows), "job upgrade does not take its images")
    images = wf["images"]
    images.append("debian:14")
    expect("new image without a row", doc_problems(texts, wf, rows), "Debian 14 is in the lifecycle matrix")
    images[-1] = "alpine:3"
    expect("image without a name", doc_problems(texts, wf, rows), "has no name in DISTRIBUTIONS")
    images[:] = [i for i in images if not i.startswith(("alpine", "ubuntu"))]
    expect("image removed", doc_problems(texts, wf, rows), "Ubuntu 24.04 LTS is marked as tested")

    # Published release: a local server, then one fault each.
    state = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Authorization") or self.headers.get("Cookie"):
                state["credentials"] = True
            code, body = state["server"].answer(self.path)
            self.send_response(code)
            if code == 302:
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}{body}")
                body = b""
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{httpd.server_port}"
    site = Site(here, here, direct=True)

    def pub(name, reason, change=lambda s: None, version="9.8.7", made="9.8.7"):
        s = state["server"] = Server(rows, made)
        change(s)
        out, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
        try:
            bad = published_problems(site, version, s.digest, SUMS, rows,
                                     lambda text, sig: None if sig.decode() == "signature of " + hashlib.sha256(text).hexdigest() else "wrong signature")
        except CannotRun as e:
            bad = [f"cannot run: {e}"]
        finally:
            sys.stdout.close()
            sys.stdout = out
        expect(name, bad, reason)
    first = rows[0][0]
    pub("a correct release", None)
    pub("only a pre-release", "there is no latest release (404)", lambda s: setattr(s, "pre", True))
    pub("pre-release behind an older release", "v9.8.7 is marked as a pre-release", lambda s: (setattr(s, "pre", True), s.published.append("v9.8.6")))
    pub("latest is another version", "latest is v9.8.7, not v9.9.0", version="9.9.0")
    pub("version not published", "v9.9.0 is not published (404)", version="9.9.0")
    pub("link leads to another version", "does not lead to v9.8.7", lambda s: s.published.append("v9.8.8"))
    pub("fixed name missing", f"{first}: 404", lambda s: s.files.pop(first))
    pub("checksum list missing", f"{SUMS}: 404", lambda s: s.files.pop(SUMS))
    pub("signature missing", f"{SUMS}.asc: 404", lambda s: s.files.pop(SUMS + ".asc"))
    for v in ("0.3.1", "0.4.0", "1.0.0"):
        pub(f"signature missing in {v}", f"{SUMS}.asc: 404", lambda s: s.files.pop(SUMS + ".asc"), v, v)
    pub("0.3.0 without a signature", None, lambda s: s.files.pop(SUMS + ".asc"), UNSIGNED, UNSIGNED)
    pub("0.3.0 with a signature", "is an unsigned Preview", version=UNSIGNED, made=UNSIGNED)
    pub("0.3.0 with a changed file", "approved is", lambda s: (s.files.pop(SUMS + ".asc"), s.files.update({first: b"other"})), UNSIGNED, UNSIGNED)
    pub("signature of another list", f"{SUMS}.asc: wrong signature", lambda s: s.files.update({SUMS + ".asc": b"signature of 0"}))
    pub("installer missing", f"{INSTALLER}: 404", lambda s: s.files.pop(INSTALLER))
    pub("file changed after the approval", "approved is", lambda s: s.files.update({first: b"other"}))
    pub("list changed after the approval", "is not the approved one", lambda s: s.files.update({SUMS: s.files[SUMS] + b"\n"}))
    pub("fixed name not listed", f"{first}: not listed", lambda s: s.relist([first]))
    pub("versioned file not listed", "the same digest", lambda s: s.relist([rows[0][1].replace("@VERSION@", "9.8.7")]))
    pub("server error", "cannot run: HTTP 500", lambda s: setattr(s, "code", 500))
    pub("request limit", "limit for anonymous requests", lambda s: setattr(s, "code", 403))
    why = signature_problem(b"list", b"no signature")
    expect("signature check of this tree", [why] if why else [], "")
    httpd.shutdown()
    httpd.server_close()
    expect("no server", [r for r in [_refused(site)] if r], "cannot run")
    if state.get("credentials"):
        failed.append("a request carried credentials")
    for f in failed:
        print(f"check-downloads self-test: FAIL: {f}")
    if failed:
        return 1
    print(f"check-downloads self-test: OK ({done} cases)")
    return 0


def _refused(site):
    try:
        site.get(site.web + "/")
    except CannotRun as e:
        return f"cannot run: {e}"
    return ""


def main(argv):
    p = argparse.ArgumentParser(description="Check the download links of the documents and of a published release.")
    sub = p.add_subparsers(dest="mode", required=True)
    sub.add_parser("docs")
    sub.add_parser("self-test")
    q = sub.add_parser("published")
    q.add_argument("--version", required=True, help="the version that must be the latest one, for example 0.2.0")
    q.add_argument("--digest", required=True, help="SHA-256 of the checksum list, as the owner approved it")
    q.add_argument("--sums", default=SUMS, help="name of the checksum list (default: SHA256SUMS)")
    a = p.parse_args(argv)
    if a.mode == "published":
        if not re.fullmatch(r"\d+\.\d+\.\d+", a.version) or not re.fullmatch(r"[0-9a-f]{64}", a.digest) or not re.fullmatch(r"SHA256SUMS[\w-]*", a.sums):
            p.error("--version X.Y.Z, --digest with 64 hexadecimal digits, --sums SHA256SUMS or a name that starts with it")
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    if a.mode == "self-test":
        return self_test()
    if a.mode == "docs":
        texts = read_docs()
        bad, good = doc_problems(texts, read_workflow(), names()), f"{len(texts)} documents: every download link has a fixed name that the release step makes"
    else:
        bad, good = published_problems(Site(), a.version, a.digest, a.sums, names()), f"latest is v{a.version}, every fixed name has its approved digest"
    for b in bad:
        print(f"check-downloads: {b}")
    if bad:
        return 1
    print(f"check-downloads: OK, {good}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # fail closed: a check that could not run is not a pass
        print(f"check-downloads: ERROR, could not run: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
