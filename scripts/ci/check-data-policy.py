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

BUNDLE = "data/signatures/signature-base/"
DATA = re.compile(r"\.(hdb|hsb|hdu|ndb|ndu|ldb|mdb|msb|ign2?|cvd|cld|cud|yar|yara)$", re.I)
MAX_FIXTURE = 65536


def problems(files, listed, feeds):
    """files: {path: size}; listed: bundle file names; feeds: {path: parsed definition}."""
    bad = []
    for p, size in files.items():
        if DATA.search(p) and not p.startswith("tests/fixtures/") and not (p.startswith(BUNDLE) and p[len(BUNDLE):] in listed):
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
    with open(BUNDLE + "manifest.json", encoding="utf-8") as fh:
        listed = {f["name"] for f in json.load(fh)["files"]}
    bad = problems(files, listed, feeds)
    for b in bad:
        print(f"data-policy: {b}")
    if not bad:
        print(f"data-policy: OK ({len(files)} tracked files, {len(listed)} bundled rule files, {len(feeds)} provider definitions)")
    return 1 if bad else 0


def self_test():
    off = {"acquisition": {"method": "local-import", "enabled": False}, "policy": {"allow_local_compilation": False}}
    own = {"acquisition": {"method": "bundled", "enabled": True}, "policy": {"redistribution": True, "allow_local_compilation": True}}
    cases = [
        ("valid", {BUNDLE + "a.yar": 1, "tests/fixtures/x.hdb": 5}, {"f": off, "g": own}, False),
        ("database in the tree", {"data/x.hdb": 1}, {}, True), ("rule file elsewhere", {"src/x.yar": 1}, {}, True),
        ("unlisted file in the bundle", {BUNDLE + "b.yar": 1}, {}, True), ("large fixture", {"tests/fixtures/x": MAX_FIXTURE + 1}, {}, True),
        ("provider enabled", {}, {"f": {**off, "acquisition": {"method": "local-import", "enabled": True}}}, True),
        ("enabled not stated", {}, {"f": {**off, "acquisition": {}}}, True),
        ("compilation permitted", {}, {"f": {**off, "policy": {"allow_local_compilation": True}}}, True),
        ("bundled without redistribution", {}, {"f": {**own, "policy": {"redistribution": False, "allow_local_compilation": True}}}, True),
    ]
    fail = [n for n, f, d, want in cases if bool(problems(f, {"a.yar"}, d)) != want]
    print(f"data-policy self-test: FAIL: {', '.join(fail)}" if fail else f"data-policy self-test: OK ({len(cases)} cases)")
    return 1 if fail else 0


if __name__ == "__main__":
    try:
        sys.exit(self_test() if sys.argv[1:] == ["self-test"] else check())
    except Exception as e:  # a gate that could not run is not a pass
        print(f"data-policy: ERROR, could not run: {type(e).__name__}: {e}")
        sys.exit(2)
