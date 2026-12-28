#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Confidential content in built packages, in everything a CI job hands on and in CI logs
# Implements: ADR-008, ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — content scan of packages and logs, with negative tests
# =============================================================================
"""Nothing confidential leaves with a package, a CI upload or a CI log.

  confidential.py scan [--site] PATH...   files, or directories with everything below them. Packages and archives are
                                          opened: DEB, RPM, tar, cpio, gzip, xz, also inside one another.
  confidential.py self-test               every rule refuses its example, inside every kind of archive

Rules: credentials and private keys; private network addresses; confidentiality marks; references to internal planning;
signature data that is not one of the bundled free files, byte for byte; a program with the test hooks of a debug build (one of
them replaces the release key); names of this site. The lists are those of the
source gates (scripts/release/pre-push-check.py, scripts/ci/sync-gate.py), so there is one list for both.

Names of this site (hosts, users, paths) are never written into the repository. As in pre-push-check.py they are read from
the untracked file .git/info/internal-patterns, which does not exist in CI. The result then says NOT CHECKED. --site makes
a missing file an error: the check before a release uses it.

A finding names file, line and rule, never the text. Python 3.9 or newer, standard library only (it also runs in the RPM container).
Exit: 0 nothing found, 1 something found, 2 something could not be read or there was nothing to read.
"""
import gzip
import hashlib
import importlib.util
import io
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BUNDLED = os.path.join(REPO, "data", "signatures")
# Planning references mean nothing outside the project. ADR numbers are public: the source headers name them.
INTERNAL_REF = r"\b(?:CIG|DEF|GAP|HLD|OD|PKGF|RQ|WS)-[A-Z0-9][A-Z0-9-]*"
# Read by debug builds only (src/platform/failure.rs). A release build contains no such name.
TEST_HOOK = re.compile(rb"IMVSCAN_(?:FAULT|TEST_)")
UNREADABLE = {b"\x28\xb5\x2f\xfd": "zstd", b"PK\x03\x04": "zip", b"BZh": "bzip2"}


class Unreadable(Exception):
    pass


def gate(path):
    spec = importlib.util.spec_from_file_location("gate", os.path.join(REPO, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def site_patterns():
    """The untracked patterns of this site, or None when there is no such file."""
    try:
        r = subprocess.run(["git", "-C", REPO, "rev-parse", "--path-format=absolute", "--git-common-dir"], capture_output=True, text=True)
    except FileNotFoundError:  # a container without git has no such file either
        return None
    path = os.path.join(r.stdout.strip(), "info", "internal-patterns")
    if r.returncode or not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return [re.compile(l.strip()) for l in fh if l.strip() and not l.startswith(b"#")] or None


def bundled():
    """SHA-256 of the free signature files that are in this repository (make data-policy and notices-check check them)."""
    out = set()
    for dp, _, fns in os.walk(BUNDLED):
        for f in fns:
            with open(os.path.join(dp, f), "rb") as fh:
                out.add(hashlib.sha256(fh.read()).hexdigest())
    if not out:
        raise Unreadable("no bundled signature file in this repository")
    return out


class Rules:
    def __init__(self, site):
        push, sync = gate("scripts/release/pre-push-check.py"), gate("scripts/ci/sync-gate.py")
        self.text = [("credential", re.compile(b"|".join(b"(?:" + r.pattern + b")" for r in push.SECRET_RES)))]
        self.text += [("private network address", re.compile(p)) for p in push.INTERNAL_GENERIC]
        self.text += [("confidentiality mark", sync.MARKERS), ("internal planning reference", re.compile(INTERNAL_REF.encode()))]
        self.text += [(f"name of this site, pattern {i}", p) for i, p in enumerate(site or [], 1)]
        self.data_name, self.free, self.seen = push.SIG_EXT, bundled(), {}

    def problems(self, name, data):
        """(line or 0, rule) for one file; its name is checked as well."""
        out = [(0, rule + " in the file name") for rule, rx in self.text if rx.search(name.encode())]
        digest = hashlib.sha256(data).hexdigest()
        # A bundled free file is public, byte for byte: what its authors wrote in it (one rule names a private address) is
        # not ours. The program is in every package: equal content is searched once.
        if digest in self.free:
            return out
        if digest not in self.seen:
            hits = [(rule, rx.search(data)) for rule, rx in self.text]
            self.seen[digest] = [(data.count(b"\n", 0, m.start()) + 1, rule) for rule, m in hits if m]
        out += self.seen[digest]
        if self.data_name.search(name):
            out.append((0, "signature data that is not a bundled free file"))
        if data.startswith(b"\x7fELF") and TEST_HOOK.search(data):
            out.append((0, "program with the test hooks of a debug build"))
        if data.startswith(b"ClamAV-VDB:"):
            out.append((1, "signature database of a provider"))
        return out


def rpm_parts(data):
    """The two headers of an RPM as one block (tags and scripts), and its payload."""
    pos = 96
    for last in (False, True):
        if data[pos:pos + 3] != b"\x8e\xad\xe8":
            raise Unreadable("RPM header")
        n, size = int.from_bytes(data[pos + 8:pos + 12], "big"), int.from_bytes(data[pos + 12:pos + 16], "big")
        pos += 16 + 16 * n + size
        if not last:
            pos += -pos % 8
    return data[96:pos], data[pos:]


def cpio_parts(data):
    pos = 0
    while True:
        if data[pos:pos + 6] != b"070701":
            raise Unreadable("cpio entry")
        mode, size, name_size = (int(data[pos + a:pos + a + 8], 16) for a in (14, 54, 94))
        name = data[pos + 110:pos + 110 + name_size - 1].decode("utf-8", "replace")
        pos += 110 + name_size
        pos += -pos % 4
        if name == "TRAILER!!!":
            return
        if mode & 0o170000 != 0o040000:  # an RPM also lists its directories
            yield name, data[pos:pos + size]
        pos += size
        pos += -pos % 4


def ar_parts(data):
    pos = 8
    while pos < len(data):
        head = data[pos:pos + 60]
        if head[58:] != b"\x60\n":
            raise Unreadable("DEB member")
        size = int(head[48:58])
        yield head[:16].decode().strip().rstrip("/"), data[pos + 60:pos + 60 + size]
        pos += 60 + size + size % 2


def leaves(name, data):
    """Every file in name, archives opened."""
    if data.startswith(b"!<arch>\n"):
        parts = ar_parts(data)
    elif data.startswith(b"\xed\xab\xee\xdb"):
        head, payload = rpm_parts(data)
        parts = [("header", head), ("payload", payload)]
    elif data.startswith(b"\x1f\x8b"):
        yield from leaves(name + ":gz", gzip.decompress(data))
        return
    elif data.startswith(b"\xfd7zXZ\0"):
        yield from leaves(name + ":xz", lzma.decompress(data))
        return
    elif data.startswith(b"070701"):
        parts = cpio_parts(data)
    elif data[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for m in tar:
                if m.isfile():
                    yield from leaves(f"{name}:{m.name}", tar.extractfile(m).read())
                elif not m.isdir():
                    yield f"{name}:{m.name}", m.linkname.encode()
        return
    else:
        for magic, kind in UNREADABLE.items():
            if data.startswith(magic):
                raise Unreadable(f"{kind} is not supported")
        yield name, data
        return
    for part, content in parts:
        yield from leaves(f"{name}:{part}", content)


def inputs(paths):
    """(path, name in the result); where the caller keeps the files says nothing about them."""
    for p in paths:
        if os.path.isdir(p):
            for dp, dns, fns in os.walk(p):
                dns.sort()
                for f in sorted(fns):
                    yield os.path.join(dp, f), os.path.relpath(os.path.join(dp, f), p)
        else:
            yield p, os.path.basename(p)


def scan(paths, rules):
    """(files read, findings as text); a file that cannot be read is an error, never skipped."""
    n, found = 0, []
    for p, shown in inputs(paths):
        try:
            with open(p, "rb") as fh:
                data = fh.read()
            for name, content in leaves(shown, data):
                n += 1
                # A compressed file keeps its own name for the check of the name.
                found += [f"{name}{':' + str(line) if line else ''}: {rule}" for line, rule in rules.problems(re.sub(r"(:gz|:xz)+$", "", name), content)]
        except (OSError, EOFError, ValueError, lzma.LZMAError, tarfile.TarError, Unreadable) as e:
            raise Unreadable(f"{p}: {type(e).__name__}: {e}") from e
    return n, found


def self_test():
    # Examples are put together here, so that this file does not match its own rules.
    examples = {
        "credential": b"-----BEGIN OPENSSH PRIV" + b"ATE KEY-----", "private network address": b"192." + b"168.7.9",
        "confidentiality mark": b"ITCMS-" + b"CONFIDENTIAL", "internal planning reference": b"see PKGF" + b"-01",
        "name of this site": b"host kvm7", "signature database of a provider": b"ClamAV-" + b"VDB:1 Jan"}
    rules = Rules([re.compile(rb"\bkvm7\b")])
    done, bad = 0, []

    def tar(name, data):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def cpio(name, data):
        def entry(n, d):
            e = b"070701" + b"%08x" * 13 % (1, 0o100644, 0, 0, 1, 0, len(d), 0, 0, 0, 0, len(n) + 1, 0) + n.encode() + b"\0"
            e += b"\0" * (-len(e) % 4)
            return e + d + b"\0" * (-len(d) % 4)
        return entry(name, data) + entry("TRAILER!!!", b"")

    def rpm(name, data, tag=b""):
        def head(d):
            return b"\x8e\xad\xe8\x01" + bytes(4) + (0).to_bytes(4, "big") + len(d).to_bytes(4, "big") + d
        sig = head(b"sig")
        return b"\xed\xab\xee\xdb" + bytes(92) + sig + bytes(-(96 + len(sig)) % 8) + head(tag) + gzip.compress(cpio(name, data))

    def deb(name, data):
        d = lzma.compress(tar(name, data))
        return b"!<arch>\n" + b"".join(f"{n:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(c):<10}".encode() + b"\x60\n" + c + b"\n" * (len(c) % 2)
                                       for n, c in (("debian-binary", b"2.0\n"), ("data.tar.xz", d)))

    kinds = {"plain": lambda n, d: d, "tar.gz": lambda n, d: gzip.compress(tar(n, d)), "DEB": deb, "RPM": rpm,
             "RPM script": lambda n, d: rpm("x", b"", d), "a man page in a DEB": lambda n, d: deb(n + ".gz", gzip.compress(d))}
    with tempfile.TemporaryDirectory(prefix="imvscan-confidential.") as tmp:
        def run(label, data, want, name="file"):
            nonlocal done
            done += 1
            p = os.path.join(tmp, name)
            with open(p, "wb") as fh:
                fh.write(data)
            try:
                got = scan([p], rules)[1]
            except Unreadable:
                got = ["unreadable"]
            os.remove(p)
            if (want is None and got) or (want and not any(want in g for g in got)):
                bad.append(f"{label}: {got}")
            if want and any(x.decode() in g for x in examples.values() for g in got):
                bad.append(f"{label}: the text is shown")
        for kind, make in kinds.items():
            run(kind + ", harmless", make("doc/readme", b"version 10.2.3, see ADR" + b"-008\n"), None)
            for rule, text in examples.items():
                line = text if rule == "signature database of a provider" else b"first\n" + text + b"\n"
                if (kind, rule) != ("RPM script", "signature database of a provider"):
                    run(f"{kind}, {rule}", make("doc/readme", line), rule)
        with open(os.path.join(BUNDLED, "signature-base", "manifest.json"), "rb") as fh:
            first = re.search(rb'"name": "([^"]+)"', fh.read()).group(1).decode()
        with open(os.path.join(BUNDLED, "signature-base", first), "rb") as fh:
            rule_file = fh.read()
        run("a bundled rule file", deb("signatures/" + first, rule_file), None)
        run("a bundled rule file, changed", deb("signatures/" + first, rule_file + b"\n"), "not a bundled free file")
        run("another rule file", deb("signatures/other.ndb", b"X:0:*:00\n"), "not a bundled free file")
        for hook in (b"IMVSCAN_TEST_RELEASE_KEY", b"IMVSCAN_TEST_CLOCK_AHEAD", b"IMVSCAN_FAULT"):
            run("a debug build", deb("usr/bin/imvscan", b"\x7fELF\0" + hook + b"\0"), "test hooks of a debug build")
        url = b"https:" + b"//"
        run("a password in a URL of a program", deb("usr/bin/imvscan", b"\x7fELF\0" + url + b"user:pa55-w0rd@host/\0"), "credential")
        run("a password with letters outside ASCII in a URL", tar("note", url + b"user:\xce\xba\xcf\x89\xce\xb4@host/"), "credential")
        run("machine code that compares with https", deb("usr/bin/imvscan", b"\x7fELF\0" + url + b"HL$\x08I:\x0f\x85A@"), None)
        run("a release build", deb("usr/bin/imvscan", b"\x7fELF\0IMVSCAN_ROOT\0"), None)
        run("a text that names a test hook", b"IMVSCAN_FAULT exists in debug builds only\n", None)
        run("a name of this site as file name", tar("kvm7", b""), "in the file name")
        run("a cut archive", gzip.compress(b"x" * 999)[:-9], "unreadable")
        run("an archive that cannot be opened", b"PK\x03\x04", "unreadable")
        run("a cut RPM", rpm("x", b"y")[:110], "unreadable")
        done += 1
        if scan([tmp], rules)[0]:
            bad.append("files in an empty directory")
    for b in bad:
        print(f"confidential self-test: FAIL, {b}")
    print(f"confidential self-test: {'FAIL' if bad else 'OK'} ({done} cases)")
    return 1 if bad else 0


def main(argv):
    if argv == ["self-test"]:
        return self_test()
    if argv[:1] != ["scan"]:
        print(__doc__, file=sys.stderr)
        return 2
    must, paths = "--site" in argv, [a for a in argv[1:] if a != "--site"]
    site = site_patterns()
    if must and not site:
        raise Unreadable("no .git/info/internal-patterns: the names of this site cannot be checked")
    n, found = scan(paths, Rules(site))
    if not n:
        raise Unreadable("no file to check")
    for f in found:
        print(f"confidential: {f}")
    names = f"{len(site)} patterns" if site else "NOT CHECKED (no .git/info/internal-patterns here)"
    print(f"confidential: {'FAIL, ' + str(len(found)) + ' finding(s)' if found else 'OK'}, {n} files read; names of this site: {names}")
    return 1 if found else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Unreadable, OSError, re.error) as e:
        print(f"confidential: could not check: {e}", file=sys.stderr)
        sys.exit(2)
