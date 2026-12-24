#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Collect the tested files of a final build into one release directory with MANIFEST.json and SHA256SUMS, and check it
# Implements: ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — release directory, its check and negative tests
# =============================================================================
"""The files of a release, taken from the packages that the tests of one workflow run used.

  release-files.py collect IN OUT [--built-by TEXT]   IN: packaging/build.sh --final and packaging/rpm-build.sh, tested.
                                                      Copies exactly the release files to the new directory OUT, writes
                                                      MANIFEST.json and SHA256SUMS there, and checks the result.
  release-files.py check DIR                          the set, every digest and every record in DIR; also the signature
                                                      SHA256SUMS.asc when it is there
  release-files.py check DIR --accepted RECORD SHA256 also: RECORD is the acceptance record with this SHA-256, its result is
                                                      ACCEPTED, and it was made with exactly these files
  release-files.py self-test                          each fault is refused

The acceptance record is a text file. It has one line "Result: ACCEPTED" and every line of SHA256SUMS of the files that
were tested. It stays outside the repository; its SHA-256 is part of the owner's authorization.

Nothing is built, signed, tagged or published here. Exit: 0 correct, 1 a rule is broken, 2 usage.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import signature  # noqa: E402

LISTS = ("MANIFEST.json", "SHA256SUMS")


class Refused(Exception):
    pass


def digest(path):
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def fixed_names(version):
    """Fixed download name -> versioned name, from the one list."""
    with open(os.path.join(HERE, "downloads.tsv"), encoding="utf-8") as fh:
        rows = [line.rstrip("\n").split("\t") for line in fh if line.strip() and not line.startswith("#")]
    return {fixed: versioned.replace("@VERSION@", version) for fixed, versioned in rows}


def release_set(version):
    fixed = fixed_names(version)
    return sorted([*fixed, *fixed.values(), "install.sh", "BUILD-PROVENANCE-gnu.txt", "BUILD-PROVENANCE-musl.txt",
                   *(f"imvscan-{version}-x86_64-linux-{libc}.cdx.json" for libc in ("gnu", "musl"))])


def provenance(directory):
    """The fields of both BUILD-PROVENANCE files; both must describe one clean final build."""
    out = []
    for libc in ("gnu", "musl"):
        with open(os.path.join(directory, f"BUILD-PROVENANCE-{libc}.txt"), encoding="utf-8") as fh:
            out.append(dict(line.rstrip("\n").split(": ", 1) for line in fh if ": " in line))
    a, b = out
    for k in ("Version", "Package version", "Commit", "Tree identity", "Build state", "Compiler", "Source date"):
        if not a.get(k) or a.get(k) != b.get(k):
            raise Refused(f"the two BUILD-PROVENANCE files do not agree on: {k}")
    if a["Package version"].split(" ")[0] != a["Version"] or not re.fullmatch(r"\d+\.\d+\.\d+", a["Version"]):
        raise Refused(f"not a final version: {a['Package version']}")
    if a["Build state"] != "CLEAN" or not re.fullmatch(r"[0-9a-f]{40}", a["Commit"]):
        raise Refused(f"not built from a clean commit: {a['Build state']}, {a['Commit']}")
    return a


def sums(directory):
    out = {}
    with open(os.path.join(directory, "SHA256SUMS"), encoding="utf-8") as fh:
        for line in fh:
            m = re.fullmatch(r"([0-9a-f]{64})  ([^/\s]+)\n", line)
            if not m or m.group(2) in out:
                raise Refused(f"SHA256SUMS: bad or repeated line: {line.strip()}")
            out[m.group(2)] = m.group(1)
    return out


def check(directory, tree=REPO):
    p = provenance(directory)
    files = release_set(p["Version"])
    present = sorted(os.listdir(directory))
    if "SHA256SUMS.asc" in present:  # made by the owner after this check
        present.remove("SHA256SUMS.asc")
        try:
            signature.verify(tree, os.path.join(directory, "SHA256SUMS"), os.path.join(directory, "SHA256SUMS.asc"))
        except signature.Refused as e:
            raise Refused(f"SHA256SUMS.asc: {e}") from None
    if present != sorted([*files, *LISTS]):
        raise Refused(f"not the files of a release: {sorted(set(present) ^ {*files, *LISTS})}")
    for f in present:
        path = os.path.join(directory, f)
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) == 0:
            raise Refused(f"{f}: not a regular file with content")
    listed = sums(directory)
    if sorted(listed) != sorted([*files, "MANIFEST.json"]):
        raise Refused(f"SHA256SUMS does not list every file: {sorted(set(listed) ^ {*files, 'MANIFEST.json'})}")
    for f, d in listed.items():
        if digest(os.path.join(directory, f)) != d:
            raise Refused(f"{f} does not match SHA256SUMS")
    for fixed, versioned in fixed_names(p["Version"]).items():
        if listed[fixed] != listed[versioned]:
            raise Refused(f"{fixed} is not a copy of {versioned}")
    with open(os.path.join(directory, "MANIFEST.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    want = [{"name": f, "size": os.path.getsize(os.path.join(directory, f)), "sha256": listed[f]} for f in files]
    if (m["version"], m["commit"], m["tree_identity"], m["artifacts"]) != (p["Version"], p["Commit"], p["Tree identity"], want):
        raise Refused("MANIFEST.json does not describe these files")
    return p, files


def check_accepted(directory, record, approved):
    """The record is the approved one, byte for byte, and speaks about these files and no others."""
    with open(record, "rb") as fh:
        data = fh.read()
    if hashlib.sha256(data).hexdigest() != approved:
        raise Refused("the acceptance record does not have the approved SHA-256")
    lines = data.decode("utf-8").splitlines()
    results = [line for line in lines if line.startswith("Result:")]
    if results != ["Result: ACCEPTED"]:
        raise Refused(f"the acceptance record does not say once 'Result: ACCEPTED': {results}")
    tested = [(m[2], m[1]) for m in (re.fullmatch(r"([0-9a-f]{64})  ([^/\s]+)", line) for line in lines) if m]
    if sorted(tested) != sorted(sums(directory).items()):
        raise Refused("the acceptance record is not about exactly these files")


def git(*args):
    return subprocess.run(["git", "-C", REPO, *args], check=True, capture_output=True, text=True).stdout.strip()


def collect(source, out, built_by, head, tree):
    p = provenance(source)
    if p["Commit"] != head:
        raise Refused(f"built from {p['Commit']}, but this is {head}")
    listed = sums(source)
    files = release_set(p["Version"])
    for f in files:
        path = os.path.join(source, f)
        if not os.path.isfile(path) or f not in listed:
            raise Refused(f"{f} is missing or not in the SHA256SUMS that the tests used")
        if digest(path) != listed[f]:
            raise Refused(f"{f} changed after SHA256SUMS was written")
    os.makedirs(out)  # an existing directory is refused
    for f in files:
        shutil.copyfile(os.path.join(source, f), os.path.join(out, f))
    os.chmod(os.path.join(out, "install.sh"), 0o755)
    manifest = {
        "product": "imvscan", "version": p["Version"], "tag": f"v{p['Version']}", "stage": "preview",
        "commit": head, "git_tree": tree, "tree_identity": p["Tree identity"], "toolchain": p["Compiler"],
        "source_date_epoch": int(re.search(r"SOURCE_DATE_EPOCH=(\d+)", p["Source date"]).group(1)),
        "built_by": built_by,
        "artifacts": [{"name": f, "size": os.path.getsize(os.path.join(out, f)), "sha256": listed[f]} for f in files],
    }
    with open(os.path.join(out, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(manifest, indent=2) + "\n")
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        for f in sorted([*files, "MANIFEST.json"]):
            fh.write(f"{digest(os.path.join(out, f))}  {f}\n")
    return check(out)


def self_test():
    head, tree, v = "a" * 40, "b" * 40, "9.8.7"
    failed = done = 0

    def put(d, name, text):
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def record(version=v, state="CLEAN", commit=head):
        return (f"Version: {v}\nPackage version: {version} (PREVIEW)\nCommit: {commit}\nTree identity: t2-0\nBuild state: {state}\n"
                "Compiler: rustc 1\nSource date: x (SOURCE_DATE_EPOCH=1)\n")

    def list_again(d, names):
        put(d, "SHA256SUMS", "".join(f"{digest(os.path.join(d, f))}  {f}\n" for f in names))

    def built(d):
        os.mkdir(d)
        fixed = fixed_names(v)
        for f in release_set(v):
            put(d, f, record() if f.startswith("BUILD-") else f"content of {fixed.get(f, f)}\n")
        put(d, "inventory-deb.tsv", "test data, not a release file\n")
        list_again(d, release_set(v))

    def append(name):
        def change(d):
            with open(os.path.join(d, name), "a", encoding="utf-8") as fh:
                fh.write("x\n")
        return change

    def both(text):
        def change(d):
            for libc in ("gnu", "musl"):
                put(d, f"BUILD-PROVENANCE-{libc}.txt", text)
            list_again(d, release_set(v))
        return change

    def unlist(name):
        def change(d):
            left = [f for f in sums(d) if f != name]
            list_again(d, left)
        return change

    def other_copy(d):
        append("imvscan-amd64.deb")(d)
        list_again(d, [*release_set(v), "MANIFEST.json"])

    def relisted(name):
        def change(d):
            append(name)(d)
            list_again(d, [*release_set(v), "MANIFEST.json"])
        return change

    def accepted(change=lambda text: text, approve=lambda text: text, after=lambda d: None):
        """A record for the files in d; change: the record that is there, approve: the record that the owner approved."""
        def run(d):
            with open(os.path.join(d, "SHA256SUMS"), encoding="utf-8") as fh:
                good = f"Acceptance of {v}\nResult: ACCEPTED\n\n{fh.read()}"
            put(tmp, "record.txt", change(good))
            after(d)
            check_accepted(d, os.path.join(tmp, "record.txt"), hashlib.sha256(approve(change(good)).encode()).hexdigest())
        return run

    deb = f"imvscan_{v}_amd64.deb"
    cases = [("good", None, None, None)]
    cases += [(n, c, None, why) for n, c, why in (
        ("a release candidate", both(record(version=v + "~rc1")), "not a final version"),
        ("a dirty tree", both(record(state="DIRTY")), "not built from a clean commit"),
        ("another commit", both(record(commit="c" * 40)), "but this is"),
        ("one other provenance", lambda d: put(d, "BUILD-PROVENANCE-musl.txt", record(commit="c" * 40)), "do not agree"),
        ("a package changed after the tests", append(deb), "changed after"),
        ("no RPM", lambda d: os.remove(os.path.join(d, f"imvscan-{v}-1.x86_64.rpm")), "is missing"),
        ("a file that the tests did not list", unlist("BUILD-PROVENANCE-gnu.txt"), "not in the SHA256SUMS"))]
    cases += [(n, None, c, why) for n, c, why in (
        ("a file too many", lambda d: put(d, "extra", "x"), "not the files of a release"),
        ("a missing file", lambda d: os.remove(os.path.join(d, "install.sh")), "not the files of a release"),
        ("a signature that is none", lambda d: put(d, "SHA256SUMS.asc", "x"), "SHA256SUMS.asc: "),
        ("an empty file", lambda d: put(d, "install.sh", ""), "not a regular file with content"),
        ("a changed file", append("install.sh"), "does not match SHA256SUMS"),
        ("a file without a checksum", unlist("MANIFEST.json"), "does not list every file"),
        ("a fixed name with other content", other_copy, "is not a copy of"),
        ("a manifest of other files", relisted("install.sh"), "does not describe these files"),
        ("the approved acceptance record", accepted(), None),
        ("a record changed after the approval", accepted(approve=lambda t: t + "x"), "does not have the approved SHA-256"),
        ("a record with another result", accepted(lambda t: t.replace("ACCEPTED", "REJECTED")), "does not say once"),
        ("a record with two results", accepted(lambda t: t + "Result: REJECTED\n"), "does not say once"),
        ("a record without a result", accepted(lambda t: t.replace("Result: ACCEPTED\n", "")), "does not say once"),
        ("a record of files that were built again", accepted(after=lambda d: (append(deb)(d), list_again(d, [*release_set(v), "MANIFEST.json"]))),
         "not about exactly these files"),
        ("a record without one of the files", accepted(lambda t: "".join(x for x in t.splitlines(True) if deb not in x)), "not about exactly these files"),
        ("a record with one more file", accepted(lambda t: t + "0" * 64 + "  other.deb\n"), "not about exactly these files"),
        ("a record without any file", accepted(lambda t: t.split("\n\n")[0] + "\n"), "not about exactly these files"))]
    with tempfile.TemporaryDirectory(prefix="imvscan-release.") as tmp:
        for i, (name, before, after, why) in enumerate(cases):
            source, out = os.path.join(tmp, f"in{i}"), os.path.join(tmp, f"out{i}")
            built(source)
            got = None
            try:
                if before:
                    before(source)
                collect(source, out, "self-test", head, tree)
                if after:
                    after(out)
                    check(out)
            except Refused as e:
                got = str(e)
            done += 1
            if (got is None) != (why is None) or (why and why not in got):
                failed += 1
                print(f"release-files self-test: FAIL, {name}: {got}")
    print(f"release-files self-test: {'OK' if not failed else 'FAIL'} ({done} cases)")
    return 1 if failed else 0


def main(argv):
    try:
        if argv == ["self-test"]:
            return self_test()
        record = "acceptance record NOT CHECKED"
        if argv[:1] == ["check"] and (len(argv) == 2 or (len(argv) == 5 and argv[2] == "--accepted")):
            p, files = check(argv[1])
            if len(argv) == 5:
                check_accepted(argv[1], argv[3], argv[4])
                record = "accepted with these files"
        elif argv[:1] == ["collect"] and (len(argv) == 3 or (len(argv) == 5 and argv[3] == "--built-by")):
            p, files = collect(argv[1], argv[2], argv[4] if len(argv) == 5 else "UNKNOWN", git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}"))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (Refused, OSError, KeyError, ValueError) as e:
        print(f"release-files: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(f"release-files: OK, iMVScan {p['Version']} from {p['Commit']}: {len(files)} files, MANIFEST.json and SHA256SUMS; {record}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
