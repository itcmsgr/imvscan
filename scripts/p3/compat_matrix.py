#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Render the Linux compatibility matrix from evidence records, computing BUILDABLE/COMPATIBLE levels and refusing declared or SUPPORTED levels
# Implements: ADR-047
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — evidence-record schema and matrix renderer
# =============================================================================
"""Render the Linux compatibility matrix (ADR-047, HLD-AMD-002 §5) from evidence records.

Each docs/compat/evidence/*.json record is one artifact (target + libc floor) with its build
evidence and the runtime evidence collected for it on named hosts, or a planned entry with no
evidence. The level is computed here, never written by hand:

  BUILDABLE   build.result == "pass" and linkage evidence (file, readelf/objdump) recorded
  COMPATIBLE  BUILDABLE and, on that OS/arch, a runtime record with both a functional test suite
              pass ("suite") and a smoke scan pass ("smoke"), each with a tree-id (§5.1)
  SUPPORTED   never computed: it requires the AMD-01 §9 package acceptance tests plus
              security-module tests, attached to a release, with owner acceptance (§5.1).
              A record that asks for it is rejected.

The package tests in distribution containers are another kind of evidence. Their images come from
packaging/tests/images.txt, the list that the packaging workflow uses, and a planned entry for a
distribution version in that list is refused.

Usage: compat_matrix.py --evidence DIR --images FILE (--out FILE | --check FILE | --self-test)
"""
import argparse
import glob
import json
import os
import re
import sys

LEVELS = ("—", "BUILDABLE", "COMPATIBLE")


def fail(msg):
    print(f"compat_matrix: {msg}", file=sys.stderr)
    sys.exit(2)


def load(d):
    recs = []
    for p in sorted(glob.glob(os.path.join(d, "*.json"))):
        with open(p, encoding="utf-8") as f:
            r = json.load(f)
        if r.get("schema") != "imvscan-compat-evidence/1":
            fail(f"{p}: unknown schema")
        if "level" in r or "supported" in r:
            fail(f"{p}: levels are computed, not declared (SUPPORTED needs an owner acceptance record)")
        r["_file"] = os.path.basename(p)
        recs.append(r)
    return recs


def load_images(path):
    with open(path, encoding="utf-8") as f:
        images = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    if not images or len(set(images)) != len(images):
        fail(f"{path}: no image, or one twice")
    return images


# A word of the image name -> the word that a planned entry uses for that distribution.
DISTRIBUTIONS = {"ubuntu": "Ubuntu", "debian": "Debian", "ubi": "RHEL", "rockylinux": "Rocky", "almalinux": "AlmaLinux",
                 "bci": "SUSE Linux Enterprise", "leap": "openSUSE"}


def contradictions(recs, images):
    """Planned entries for a distribution version whose packages are tested in a container already."""
    out = []
    for image in images:
        name, _, tag = image.rpartition(":")
        word = next((w for w in DISTRIBUTIONS if w in name), None)
        if word is None:
            out.append(f"{image}: unknown distribution, extend DISTRIBUTIONS")
            continue
        version = tag if tag[0].isdigit() else re.search(r"\d+", name).group(0)
        for r in recs:
            for p in r.get("entries", []) if r.get("kind") == "planned" else []:
                if DISTRIBUTIONS[word] in p["os"] and version in re.findall(r"\d+(?:\.\d+)?", p["os"]):
                    out.append(f"'{p['os']}' is planned, but the packages are tested in {image}")
    return out


def self_test(recs, images):
    def planned(name):
        return [*recs, {"kind": "planned", "entries": [{"os": name}]}]
    bad = [n for n in ("Debian 12 / 13", "Ubuntu 22.04", "Rocky Linux 9 / AlmaLinux 9", "RHEL 10", "openSUSE Leap 15.6")
           if not contradictions(planned(n), images)]
    bad += [n for n in ("RHEL / Rocky / AlmaLinux 8", "Debian 11") if contradictions(planned(n), images)]
    if not contradictions(recs, [*images, "unknown:1"]):
        bad.append("unknown image")
    if any(f"`{i}`" not in render(recs, images) for i in images) or render(recs, images[1:]) == render(recs, images):
        bad.append("the list of images is not in the document")
    print(f"compat_matrix self-test: {'FAIL: ' + ', '.join(bad) if bad else 'OK (9 cases)'}")
    return 1 if bad else 0


def buildable(r):
    b = r.get("build") or {}
    a = r.get("artifact") or {}
    return b.get("result") == "pass" and bool(a.get("file")) and bool(a.get("linkage"))


def platforms(r):
    """(os, arch) -> (level, notes) for every runtime host of this artifact."""
    out = {}
    for rt in r.get("runtime", []):
        key = (rt["os"], r["arch"])
        tests = {t["kind"]: t for t in rt.get("tests", [])}
        suite = tests.get("suite", {})
        smoke = tests.get("smoke", {})
        ok_suite = suite.get("result") == "pass" and suite.get("tree_id")
        ok_smoke = smoke.get("result") == "pass" and smoke.get("tree_id")
        lvl = 2 if (buildable(r) and ok_suite and ok_smoke) else (1 if buildable(r) else 0)
        note = f"{rt['host']}: " + ", ".join(f"{k} {t['result']}" for k, t in sorted(tests.items()))
        prev = out.get(key)
        if prev is None or lvl > prev[0]:
            out[key] = (lvl, [note] + (prev[1] if prev else []))
        else:
            prev[1].append(note)
    return out


def render(recs, images):
    o = ["# iMVScan — Linux compatibility matrix", "",
         "<!-- SPDX-License-Identifier: MPL-2.0 -->",
         "<!-- Generated by scripts/p3/compat_matrix.py from docs/compat/evidence/*.json (make compat-matrix); do not edit by hand. -->",
         "",
         "This file has two kinds of evidence: the packages, tested in containers of each distribution, and the "
         "program itself, tested on complete hosts. The levels below are about the second kind only.", "",
         "## Packages tested in containers", "",
         "The [packaging workflow](https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml) installs, upgrades and "
         "removes the DEB or the RPM (x86_64) with the package manager of the distribution in each of these images. It also "
         "upgrades from the published releases 0.1.0 and 0.2.0 there. The results are in the runs of that workflow.", "",
         *(f"- `{i}`" for i in images), "",
         "A container uses the kernel of its host, so this does not test the kernel or the security module of the distribution.", "",
         "## Levels", "",
         "**BUILDABLE** = the pinned toolchain produces the artifact, with "
         "linkage evidence; **COMPATIBLE** = the artifact passes the functional test suite *and* a smoke scan on "
         "that OS/arch, each with a tree-id; **SUPPORTED** = all package acceptance tests plus "
         "security-module tests pass on that distribution and architecture, with an acceptance record attached "
         "to a release. **Nothing is SUPPORTED.** This file never claims SUPPORTED; that needs the owner's "
         "acceptance record.", "",
         "## Artifacts", "",
         "Sizes are unstripped release binaries (line-table debug info, `profile.release`); "
         "linkage from `file`, `readelf -d`, max GLIBC symbol version from `objdump -T`. "
         "Built on build-host with the user-level zig + cargo-zigbuild toolchain (`scripts/p3/compat-build.sh`).", "",
         "| Artifact | Target | libc floor | Level | Size (bytes) | Linkage | Max GLIBC symbol | Evidence |",
         "|---|---|---|---|---|---|---|---|"]
    arts = [r for r in recs if r.get("kind") == "artifact"]
    for r in arts:
        a = r.get("artifact", {})
        o.append(f"| {r['id']} | `{r['target']}` | {r.get('libc_floor', '—')} | {LEVELS[1 if buildable(r) else 0]} | "
                 f"{a.get('size', '—')} | {a.get('linkage', '—')} | {a.get('max_glibc') or '—'} | `{r['_file']}` |")
    o += ["", "## Program tested on complete hosts", "",
          "These tests are of a build of 2026-12-06, not of 0.3.0.", "",
          "| OS / distribution | Arch | Artifact | Level | Runtime evidence |", "|---|---|---|---|---|"]
    rows = []
    for r in arts:
        for (osn, arch), (lvl, notes) in platforms(r).items():
            rows.append((osn, arch, r["id"], LEVELS[lvl], "; ".join(notes)))
    for row in sorted(rows):
        o.append("| " + " | ".join(row) + " |")
    o += ["", "## Planned (no evidence yet)", "", "| OS / distribution | Arch | Artifact | Status | Blocker |",
          "|---|---|---|---|---|"]
    for r in recs:
        if r.get("kind") == "planned":
            for p in r["entries"]:
                o.append(f"| {p['os']} | {p['arch']} | {p['artifact']} | {p['status']} | {p['blocker']} |")
    o += ["", "## Notes", ""]
    for r in recs:
        for n in r.get("notes", []):
            o.append(f"- **{r['id']}:** {n}")
    o.append("")
    return "\n".join(o)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--images", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--out")
    g.add_argument("--check")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    recs, images = load(a.evidence), load_images(a.images)
    if a.self_test:
        return self_test(recs, images)
    wrong = contradictions(recs, images)
    if wrong:
        fail("; ".join(wrong))
    text = render(recs, images)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"compat_matrix: wrote {a.out}")
        return 0
    with open(a.check, encoding="utf-8") as f:
        if f.read() != text:
            print(f"compat_matrix: {a.check} is stale; run make compat-matrix", file=sys.stderr)
            return 1
    print("compat_matrix: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
