#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Package imvscan-rules: two test versions signed with a throwaway key, and the rehearsal of a signed release
# Implements: ADR-018, ADR-048
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — test packages and release rehearsal with a throwaway key
# =============================================================================
"""Packages and releases that are signed with a throwaway key. Never with the key of the owner.

  rules-release.py packages OUT       OUT/old and OUT/new: imvscan-rules in two versions, for rules.sh. Each lacks one source
                                      of the other, so an upgrade adds files and removes files
  rules-release.py prepare WORK       rehearsal, part 1: WORK/tree is a clone of HEAD that trusts a throwaway key, with a
                                      signed rule set. The key is WORK/key
  rules-release.py rules WORK         part 2: a release of the rules: build, collect, sign, download again, check
  rules-release.py program WORK DIR   part 3: the same for the program. DIR: packages of WORK/tree (packaging/build.sh
                                      --build --final), with the RPM
  rules-release.py clean WORK         deletes the key and everything else

The rehearsal runs the commands of a real release. Nothing leaves this host: the "published" files come from a server on
127.0.0.1. Exit: 0 every step as expected, 1 not, 2 usage.
"""
import functools
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGING = os.path.dirname(HERE)
REPO = os.path.dirname(PACKAGING)
sys.path.insert(0, PACKAGING)
import rules  # noqa: E402
import signature  # noqa: E402

MARK = "throwaway"


class Failed(Exception):
    pass


def clone(target):
    subprocess.run(["git", "clone", "-q", "--no-tags", REPO, target], check=True)
    for k, v in (("user.name", "Release rehearsal"), ("user.email", "rehearsal@example.invalid"), ("commit.gpgsign", "false")):
        rules.git(target, "config", k, v)


def commit(tree, text):
    rules.git(tree, "add", "-A")
    rules.git(tree, "commit", "-q", "--no-verify", "-m", text)


def next_version(tree, step=1):
    """Higher than the one in the tree, and with a date near today: only such a version can be signed."""
    day, n = rules.current(tree)["version"].split(".")
    now = rules.today().strftime("%Y%m%d")
    return f"{now}.{step}" if now > day else f"{day}.{int(n) + step}"


def rpm(directory, version):
    """The RPM of the input in the directory, or a stand-in when this host has no rpmbuild."""
    if shutil.which("rpmbuild"):
        subprocess.run([os.path.join(PACKAGING, "rpm-build.sh"), os.path.join(directory, "rpm-input"), directory], check=True, stdout=subprocess.DEVNULL)
        return "built with rpmbuild"
    with open(os.path.join(directory, rules.names(version)[1]), "wb") as fh:
        fh.write(rules.fake_rpm(packed(directory, version)))
    return "a STAND-IN: rpmbuild is not on this host"


noted = f"{rules.SETDIR}/{rules.SOURCES}"


def packed(directory, version):
    archive = os.path.join(directory, rules.names(version)[2])
    return {f"{rules.SHARE}/{p}": d for p, d in rules.set_in(archive).items()}


def drop_source(tree, name):
    """The list then does not name the source at all, as if it had never been there."""
    path = os.path.join(tree, noted)
    parts = rules.read(path).split("\n[")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n[".join(p for p in parts if not p.startswith(name + "]")))


def packages(out):
    with tempfile.TemporaryDirectory(prefix="imvscan-rules.") as tmp:
        tree, key = os.path.join(tmp, "tree"), signature.TestKey(tmp, "key")
        try:
            clone(tree)
            key.install(tree)
            base = os.path.join(tree, "data/signatures")
            sources = sorted(os.listdir(base))
            for name, without in (("old", sources[0]), ("new", sources[-1])):
                shutil.rmtree(os.path.join(base, without))
                drop_source(tree, without)
                version = next_version(tree)
                rules.write_set(tree, version)
                key.sign(os.path.join(tree, rules.SETDIR, rules.LIST))
                rules.build(tree, os.path.join(out, name))
                rules.git(tree, "checkout", "-q", "HEAD", "--", "data/signatures", noted)
                print(f"rules-release: {name} {version}, without the source {without}")
        finally:
            key.close()


# --- rehearsal ----------------------------------------------------------------------------------
def step(text):
    print(f"rehearsal: {text}", flush=True)


def run(work, *cmd, answer=None, refused=None):
    """One command of the release, in the cloned tree. refused: the reason with which it must stop."""
    env = {**os.environ, "GNUPGHOME": os.path.join(work, "key")}
    r = subprocess.run(cmd, cwd=os.path.join(work, "tree"), env=env, input=answer or "", capture_output=True, text=True)
    out = r.stdout + r.stderr
    if refused is None and r.returncode != 0:
        raise Failed(f"{' '.join(cmd)}: exit {r.returncode}\n{out}")
    if refused is not None and (r.returncode != 1 or refused not in out):
        raise Failed(f"{' '.join(cmd)}: exit {r.returncode}, expected a refusal with {refused!r}\n{out}")
    return out


def prepare(work):
    os.mkdir(work, 0o700)
    tree = os.path.join(work, "tree")
    clone(tree)
    key = signature.TestKey(work, "key")
    try:
        with open(os.path.join(work, MARK), "w", encoding="utf-8") as fh:
            fh.write(key.fpr + "\n")
        key.install(tree)
        for d in signature.DOCS:
            with open(os.path.join(tree, d), "a", encoding="utf-8") as fh:
                fh.write(f"\nRehearsal, throwaway key {key.fpr}\n")
        version = next_version(tree)
        run(work, "packaging/rules.py", "set", version)
        commit(tree, "Rehearsal: throwaway key and rule set")
        lst = os.path.join(tree, rules.SETDIR, rules.LIST)
        run(work, "packaging/rules.py", "build", "--out", os.path.join(work, "unsigned"), refused="is missing")
        step("no package without a signature of the rule set: refused")
        run(work, "packaging/owner-sign.sh", "set", answer="no\n", refused="nothing was signed")
        if os.path.exists(lst + ".asc"):
            raise Failed("a signature exists although it was not confirmed")
        step("signing of the rule set not confirmed: nothing signed")
        run(work, "packaging/owner-sign.sh", "set", answer="yes\n")
        commit(tree, "Rehearsal: signature of the rule set")
        step(f"rule set {version} signed and committed as {rules.git(tree, 'rev-parse', 'HEAD').strip()}")
    finally:
        key.close()


def digest_of(directory):
    with open(os.path.join(directory, "SHA256SUMS"), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def sign_release(work, directory, tag):
    digest = digest_of(directory)
    run(work, "packaging/owner-sign.sh", "release", directory, "0" * 64, answer="yes\n", refused="not the one of the run page")
    step("release files with another digest than on the run page: refused")
    run(work, "packaging/owner-sign.sh", "release", directory, digest, answer="yes\n")
    run(work, "packaging/owner-sign.sh", "release", directory, digest, answer="yes\n", refused="exists already")
    step(f"SHA256SUMS ({digest}) and the tag {tag} signed; a second time: refused")


def download(source, target):
    """What a user gets: every file again, over HTTP, from a server on this host."""
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
    os.mkdir(target)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=source))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        for n in sorted(os.listdir(source)):
            # The address is this process.
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            with urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_port}/{n}", timeout=60) as r, open(os.path.join(target, n), "wb") as fh:
                shutil.copyfileobj(r, fh)
    finally:
        httpd.shutdown()
        httpd.server_close()


def changed(work, got, name, change, command, reason):
    """A copy of the download with one fault must be refused."""
    bad = os.path.join(work, "changed")
    shutil.rmtree(bad, ignore_errors=True)
    shutil.copytree(got, bad)
    change(os.path.join(bad, name))
    run(work, *command, bad, refused=reason)
    shutil.rmtree(bad)


def other_order(path):
    """The same digests, but not the bytes that were signed."""
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(reversed(lines))


def add_byte(path):
    with open(path, "ab") as fh:
        fh.write(b"\n")


def rules_release(work):
    tree = os.path.join(work, "tree")
    built, release, got = (os.path.join(work, "rules-" + n) for n in ("built", "release", "download"))
    version = rules.current(tree)["version"]
    run(work, "packaging/rules.py", "build", "--out", built)
    step(f"imvscan-rules {version}: DEB, archive and RPM input built; the RPM is {rpm(built, version)}")
    run(work, *"packaging/confidential.py scan".split(), built)
    run(work, "packaging/rules.py", "collect", built, release)
    run(work, "packaging/rules.py", "check-signed", release, refused="SHA256SUMS.asc is missing")
    step("release files collected; without a signature they do not count as published: refused")
    sign_release(work, release, f"rules-{version}")
    download(release, got)
    run(work, "packaging/rules.py", "check-signed", got)
    step("downloaded again: signatures, tag, every SHA-256 and the three packages are good")
    check = ("packaging/rules.py", "check-signed")
    changed(work, got, "SHA256SUMS", add_byte, check, "a line is not correct")
    changed(work, got, "SHA256SUMS", other_order, check, "wrong signature")
    changed(work, got, rules.names(version)[0], add_byte, check, "does not match")
    changed(work, got, "SHA256SUMS.asc", os.remove, check, "SHA256SUMS.asc is missing")
    step("changed list, changed package, removed signature: refused")


def program_release(work, source):
    release, got = os.path.join(work, "program-release"), os.path.join(work, "program-download")
    run(work, "packaging/release-files.py", "collect", source, release, "--built-by", "release rehearsal")
    step("release files of the program collected")
    with open(os.path.join(release, "MANIFEST.json"), encoding="utf-8") as fh:
        sign_release(work, release, json.load(fh)["tag"])
    download(release, got)
    check = ("packaging/release-files.py", "check")
    run(work, *check, got)
    run(work, "packaging/signature.py", "verify", os.path.join(got, "SHA256SUMS"), os.path.join(got, "SHA256SUMS.asc"))
    step("downloaded again: signature and every SHA-256 are good")
    changed(work, got, "SHA256SUMS", other_order, check, "wrong signature")
    changed(work, got, "imvscan-amd64.deb", add_byte, check, "does not match")
    step("changed list, changed package: refused")


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "packages":
            packages(os.path.abspath(argv[1]))
            return 0
        if len(argv) in (2, 3) and argv[0] in ("prepare", "rules", "program", "clean"):
            work = os.path.abspath(argv[1])
            if argv[0] != "prepare" and not os.path.isfile(os.path.join(work, MARK)):
                print(f"rules-release: {work} is not a rehearsal directory", file=sys.stderr)
                return 2
            if argv[0] == "prepare" and len(argv) == 2:
                prepare(work)
                return 0
            if argv[0] == "clean" and len(argv) == 2:
                shutil.rmtree(work)
                print(f"rehearsal: {work} and its key are deleted")
                return 0
            if argv[0] == "rules" and len(argv) == 2 or argv[0] == "program" and len(argv) == 3:
                try:
                    if argv[0] == "rules":
                        rules_release(work)
                    else:
                        program_release(work, os.path.abspath(argv[2]))
                finally:
                    subprocess.run(["gpgconf", "--homedir", os.path.join(work, "key"), "--kill", "all"], check=False, capture_output=True)
                step("OK")
                return 0
    except (Failed, rules.Refused, signature.Refused) as e:
        print(f"rules-release: FAILED: {e}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
