#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Provider data and provider defaults: only the licensed bundle is tracked, only it is on by default
# Implements: ADR-008, ADR-037
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — data policy gate moved out of the workflow, with self-test
# =============================================================================
"""check-data-policy.py [self-test]

  * no tracked signature database or rule file except those that the bundle manifest lists;
  * tracked fixtures are at most 64 KiB;
  * a shipped provider definition is enabled, or permits local compilation, only when its data is part of the
    package (method "bundled") and its licence permits redistribution.
Exit: 0 pass, 1 violation, 2 could not run (no provider definition or no tracked file found is an error).
"""
import json
import os
import re
import subprocess
import sys
import tomllib

BUNDLES = "data/signatures/"  # one directory per bundled rule source
DATA = re.compile(r"\.(hdb|hsb|hdu|ndb|ndu|ldb|mdb|msb|ign2?|cvd|cld|cud|yar|yara)$", re.I)
MAX_FIXTURE = 65536


def problems(files, listed, feeds):
    """files: {path: size}; listed: paths of the bundled files; feeds: {path: parsed definition}."""
    bad = []
    for p, size in files.items():
        if DATA.search(p) and not p.startswith("tests/fixtures/") and p not in listed:
            bad.append(f"{p}: signature data outside the listed bundle")
        if p.startswith("tests/fixtures/") and size > MAX_FIXTURE:
            bad.append(f"{p}: fixture larger than {MAX_FIXTURE} bytes")
    for p, d in feeds.items():
        acq, pol = d.get("acquisition", {}), d.get("policy", {})
        own = acq.get("method") == "bundled" and pol.get("redistribution") is True
        if acq.get("enabled") is not False and not own:
            bad.append(f"{p}: enabled, but its data is not part of the package")
        if pol.get("allow_local_compilation") is not False and not own:
            bad.append(f"{p}: permits compilation without a recorded permission")
    # One definition for each bundled source and the reverse: a source without one could not be switched off.
    dirs = {p[len(BUNDLES):].split("/")[0] for p in files if p.startswith(BUNDLES)}
    defs = {os.path.basename(p)[:-5] for p, d in feeds.items() if d.get("acquisition", {}).get("method") == "bundled"}
    bad += [f"{BUNDLES}{i}: no provider definition with method bundled" for i in sorted(dirs - defs)]
    bad += [f"data/feeds/{i}.toml: method bundled, but no directory {BUNDLES}{i}" for i in sorted(defs - dirs)]
    return bad


def check():
    names = [n for n in subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True, text=True).stdout.split("\0") if n]
    files = {n: os.path.getsize(n) for n in names if os.path.isfile(n)}
    feeds = {}
    for n in files:
        if re.match(r"data/feeds/[^/]+\.toml$", n):
            with open(n, "rb") as fh:
                feeds[n] = tomllib.load(fh)
    if not files or not feeds:
        print("data-policy: no tracked file or no provider definition found; refusing to report a pass")
        return 2
    listed = set()
    for n in files:
        if re.fullmatch(re.escape(BUNDLES) + r"[^/]+/manifest\.json", n):
            with open(n, encoding="utf-8") as fh:
                listed |= {os.path.dirname(n) + "/" + f["name"] for f in json.load(fh)["files"]}
    if not listed:
        print("data-policy: no bundled rule file found; refusing to report a pass")
        return 2
    bad = problems(files, listed, feeds)
    for b in bad:
        print(f"data-policy: {b}")
    if not bad:
        print(f"data-policy: OK ({len(files)} tracked files, {len(listed)} bundled rule files, {len(feeds)} provider definitions)")
    return 1 if bad else 0


def self_test():
    off = {"acquisition": {"method": "local-import", "enabled": False}, "policy": {"allow_local_compilation": False}}
    own = {"acquisition": {"method": "bundled", "enabled": True}, "policy": {"redistribution": True, "allow_local_compilation": True}}
    src, g = BUNDLES + "src/", {"data/feeds/src.toml": own}
    cases = [
        ("valid", {src + "a.yar": 1, "tests/fixtures/x.hdb": 5}, {"f": off, **g}, False),
        ("database in the tree", {"data/x.hdb": 1}, {}, True), ("rule file elsewhere", {"src/x.yar": 1}, {}, True),
        ("unlisted file in the bundle", {src + "a.yar": 1, src + "b.yar": 1}, g, True), ("large fixture", {"tests/fixtures/x": MAX_FIXTURE + 1}, {}, True),
        ("provider enabled", {}, {"f": {**off, "acquisition": {"method": "local-import", "enabled": True}}}, True),
        ("enabled not stated", {}, {"f": {**off, "acquisition": {}}}, True),
        ("compilation permitted", {}, {"f": {**off, "policy": {"allow_local_compilation": True}}}, True),
        ("bundled without redistribution", {}, {"f": {**own, "policy": {"redistribution": False, "allow_local_compilation": True}}}, True),
        ("listed name in another directory", {src + "a.yar": 1, BUNDLES + "a.yar": 1}, g, True),
        ("bundled source without a definition", {src + "a.yar": 1}, {}, True),
        ("bundled source with a definition of another method", {src + "a.yar": 1}, {"data/feeds/src.toml": off}, True),
        ("definition without its directory", {src + "a.yar": 1}, {**g, "data/feeds/other.toml": own}, True),
    ]
    fail = [n for n, f, d, want in cases if bool(problems(f, {src + "a.yar"}, d)) != want]
    print(f"data-policy self-test: FAIL: {', '.join(fail)}" if fail else f"data-policy self-test: OK ({len(cases)} cases)")
    return 1 if fail else 0


if __name__ == "__main__":
    try:
        sys.exit(self_test() if sys.argv[1:] == ["self-test"] else check())
    except Exception as e:  # a gate that could not run is not a pass
        print(f"data-policy: ERROR, could not run: {type(e).__name__}: {e}")
        sys.exit(2)
