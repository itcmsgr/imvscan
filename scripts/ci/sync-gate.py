# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Fail-closed transfer gate: sync list validity, denied tracked files, confidentiality markers, fixture size
# Implements: ADR-025, ADR-028
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — fail-closed transfer gate implementation
# =============================================================================
"""Transfer gate for scripts/ci/remote-check.sh. Run as `python3 -I scripts/ci/sync-gate.py [LIST]`.

LIST is the NUL-separated output of scripts/ci/tree-files.sh; without it the gate runs tree-files.sh.
Every check is fail-closed: anything the gate cannot establish is a refusal, never a pass.

  1. LIST is non-empty, sorted, unique; every entry is a relative, tracked path without '..',
     newlines or rsync wildcard characters, and names a readable regular file (no symlink).
  2. No tracked file (anywhere, sent or not) matches scripts/ci/sync-deny.pathspec or the local
     .git/info/sync-deny.pathspec: denied data must never be tracked.
  3. No tracked file (anywhere, sent or not) carries an internal classification marker; every
     tracked file must be readable for this check.
  4. Test and fuzz fixtures that are not Rust source (tests/**, fuzz/seeds/**) are at most
     FIXTURE_MAX bytes: synthetic data only, never a provider database under another name.

Exit: 0 pass; 1 policy refusal; 2 the gate could not complete (also a refusal).
"""
import json
import os
import re
import stat
import subprocess
import sys

FIXTURE_MAX = 64 * 1024
FIXTURE_DIRS = ("tests/", "fuzz/seeds/")
# Built from parts so that this file does not match its own patterns.
MARKERS = re.compile(b"|".join([b"ITCMS-" + b"CONFIDENTIAL", b"INTERNAL-" + b"ONLY",
                                b"publication: " + b"PROHIBITED"]))
BAD_CHARS = set("[]*?\\\n")


class GateError(Exception):
    pass


def git(root, *args):
    r = subprocess.run(["git", *args], cwd=root, capture_output=True)
    if r.returncode != 0:
        raise GateError(f"git {args[0]} failed (rc {r.returncode}): {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def split0(data):
    if not data:
        return []
    if not data.endswith(b"\0"):
        raise GateError("list is not NUL-terminated")
    return [p.decode("utf-8", "strict") for p in data[:-1].split(b"\0")]


def deny_patterns(root, tracked=True):
    out = []
    common = git(root, "rev-parse", "--git-common-dir").decode().strip()
    files = [os.path.join(root, "scripts/ci/sync-deny.pathspec"),
             os.path.join(root, common, "info/sync-deny.pathspec")]
    if not os.path.isfile(files[0]):
        raise GateError("missing scripts/ci/sync-deny.pathspec")
    for f in files if tracked else files[1:]:
        if not os.path.isfile(f):
            continue
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if line and not line.startswith(("#", "!")):
                    out.append(":(top,glob)" + line)
    if tracked and not out:
        raise GateError("deny list is empty")
    return out


BUNDLES = "data/signatures/"  # one directory per bundled rule source
BUNDLE_DIR = re.compile(r":\(top,glob\)data/signatures/[a-z0-9][a-z0-9-]*/[^/]+$")
BUNDLE_OWN = ("bundle.toml", "manifest.json", "LICENSE")


def bundle_files(root):
    """Rule files that the manifests of the bundled sources list."""
    out = set()
    for p in split0(git(root, "ls-files", "-z", "--cached", "--full-name", "--", ":(top,glob)" + BUNDLES + "*/manifest.json")):
        if not os.path.isfile(os.path.join(root, p)):
            continue
        with open(os.path.join(root, p), encoding="utf-8") as fh:
            out |= {os.path.dirname(p) + "/" + f["name"] for f in json.load(fh)["files"]}
    return out


def exceptions(root):
    """Rule files that the "!path" lines of the tracked deny list exempt: only names that the manifest of the bundle lists."""
    with open(os.path.join(root, "scripts/ci/sync-deny.pathspec"), encoding="utf-8") as fh:
        pats = [":(top,glob)" + x.rstrip("\n")[1:] for x in fh if x.startswith("!")]
    if any(not BUNDLE_DIR.match(p) for p in pats):
        raise GateError("sync-deny.pathspec: an exception outside a source directory of " + BUNDLES)
    local = deny_patterns(root, tracked=False)
    if not pats:
        return set()
    keep = set(split0(git(root, "ls-files", "-z", "--cached", "--full-name", "--", *pats))) & bundle_files(root)
    if local:
        keep -= set(split0(git(root, "ls-files", "-z", "--cached", "--full-name", "--", *local)))
    return keep


def regular_readable(root, rel):
    p = os.path.join(root, rel)
    st = os.lstat(p)  # raises if missing
    if not stat.S_ISREG(st.st_mode):
        raise GateError(f"not a regular file: {rel}")
    with open(p, "rb") as fh:
        return fh.read(), st.st_size


def main(argv):
    root = git(os.getcwd(), "rev-parse", "--show-toplevel").decode().strip()
    if len(argv) > 2:
        raise GateError("usage: sync-gate.py [LIST]")
    if len(argv) == 2:
        with open(argv[1], "rb") as fh:
            raw = fh.read()
    else:
        r = subprocess.run([os.path.join(root, "scripts/ci/tree-files.sh")], cwd=root, capture_output=True)
        if r.returncode != 0:
            raise GateError("tree-files.sh failed: " + r.stderr.decode(errors="replace").strip())
        raw = r.stdout
    send = split0(raw)
    tracked = split0(git(root, "ls-files", "-z", "--cached", "--full-name"))
    tracked_set = set(tracked)
    problems = []

    # 1. list validity
    if not send:
        raise GateError("empty sync list")
    if send != sorted(set(send)):
        raise GateError("sync list is not sorted and unique")
    for rel in send:
        if rel.startswith("/") or rel.split("/").count("..") or BAD_CHARS & set(rel):
            problems.append(f"invalid path in sync list: {rel!r}")
        elif rel not in tracked_set:
            problems.append(f"sync list names an untracked path: {rel}")

    # 2. denied tracked files
    denied = split0(git(root, "ls-files", "-z", "--cached", "--full-name", "--", *deny_patterns(root)))
    excepted = exceptions(root)
    denied = [rel for rel in denied if rel not in excepted]
    listed = bundle_files(root)
    known = listed | {os.path.dirname(p) + "/" + n for p in listed for n in BUNDLE_OWN}
    problems += [f"file is not listed in the manifest of the bundled rules: {rel}"
                 for rel in tracked if rel.startswith(BUNDLES) and rel not in known]
    problems += [f"denied file is tracked: {rel}" for rel in denied]

    # 3 and 4. content of every tracked file
    for rel in tracked:
        try:
            data, size = regular_readable(root, rel)
        except (OSError, GateError) as e:
            raise GateError(f"cannot read tracked file {rel}: {e}") from None
        if MARKERS.search(data):
            problems.append(f"confidential classification marker: {rel}")
        if rel.startswith(FIXTURE_DIRS) and not rel.endswith(".rs") and size > FIXTURE_MAX:
            problems.append(f"fixture larger than {FIXTURE_MAX} bytes (synthetic data only): {rel}")

    if problems:
        print("sync-gate: REFUSED", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1
    print(f"sync-gate: OK ({len(send)} files to send; {len(tracked)} tracked files scanned; "
          f"{len(denied)} denied; 0 markers)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (GateError, OSError, UnicodeError) as e:
        print(f"sync-gate: ERROR, refusing: {e}", file=sys.stderr)
        sys.exit(2)
