#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Deterministic synthetic corpus and ruleset generator with expected detections (no real malware)
# Implements: ADR-039
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — synthetic corpus generator
# =============================================================================
"""Deterministic synthetic corpus + ruleset for P0 measurements (no real malware).

Usage: gen_corpus.py OUT_DIR [--files 10000] [--seed 20261205]
Creates OUT_DIR/tree (files) and OUT_DIR/rules (.hdb .hsb .ndb .yar) and OUT_DIR/manifest.json
with the expected detections, so results can be checked, not just timed.
"""
import argparse, hashlib, json, os, random

p = argparse.ArgumentParser()
p.add_argument("out"); p.add_argument("--files", type=int, default=10000); p.add_argument("--seed", type=int, default=20261205)
p.add_argument("--hash-rules", type=int, default=20000); p.add_argument("--pattern-rules", type=int, default=5000)
p.add_argument("--yara-rules", type=int, default=100)
a = p.parse_args()
r = random.Random(a.seed)
tree, rules = os.path.join(a.out, "tree"), os.path.join(a.out, "rules")
os.makedirs(tree, exist_ok=True); os.makedirs(rules, exist_ok=True)

def size():  # web-hosting-like mix: mostly small, a tail of large and oversized (> 8 MiB) files
    x = r.random()
    if x < 0.70: return r.randint(200, 16 * 1024)
    if x < 0.93: return r.randint(16 * 1024, 256 * 1024)
    if x < 0.995: return r.randint(256 * 1024, 4 * 1024 * 1024)
    return r.randint(9 * 1024 * 1024, 24 * 1024 * 1024)

words = [b"function ", b"return ", b"<?php ", b"echo ", b"$var", b"array(", b"<div>", b"</div>", b"var ", b"{", b"}", b";\n", b"if (", b"else ", b"// comment\n"]
def body(n):
    out = bytearray()
    while len(out) < n:
        out += r.choice(words) if r.random() < 0.8 else bytes(r.getrandbits(8) for _ in range(16))
    return bytes(out[:n])

patterns = [b"IMVSCAN-SYN-P-%05d-" % i + bytes(r.getrandbits(8) for _ in range(12)) for i in range(a.pattern_rules)]
yara_strs = ["IMVSCAN_SYN_Y_%04d_%08x" % (i, r.getrandbits(32)) for i in range(a.yara_rules)]
expected = {}
hash_targets = []
dirs = ["site%02d/%s" % (i % 40, d) for i in range(400) for d in [["wp-content/uploads", "includes", "assets/js", "cache"][i % 4]]]
for i in range(a.files):
    n = size()
    data = bytearray(body(n))
    rel = "%s/f%05d.%s" % (dirs[i % len(dirs)], i, r.choice(["php", "js", "html", "css", "bin", "txt"]))
    kind = None
    roll = r.random()
    if roll < 0.005 and n > 64:            # pattern hit
        pi = r.randrange(len(patterns)); off = r.randrange(0, max(1, n - len(patterns[pi])))
        data[off:off + len(patterns[pi])] = patterns[pi]; kind = ("pattern", pi)
    elif roll < 0.008 and n > 64:          # yara hit
        yi = r.randrange(len(yara_strs)); s = yara_strs[yi].encode(); off = r.randrange(0, max(1, n - len(s)))
        data[off:off + len(s)] = s; kind = ("yara", yi)
    elif roll < 0.011:                     # hash hit
        kind = ("hash", None)
    data = bytes(data[:n])
    path = os.path.join(tree, rel); os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data)
    if kind:
        if kind[0] == "hash": hash_targets.append((data, rel))
        oversized = n > 8 * 1024 * 1024
        if kind[0] == "hash" or not oversized:
            expected[rel] = kind[0]

with open(os.path.join(rules, "syn.hdb"), "w") as f:
    for j, (d, rel) in enumerate(hash_targets):
        f.write("%s:%d:Syn.Hash.Hit.%d\n" % (hashlib.md5(d, usedforsecurity=False).hexdigest(), len(d), j))
    for j in range(a.hash_rules - len(hash_targets)):   # decoys with plausible sizes
        f.write("%032x:%d:Syn.Hash.Decoy.%d\n" % (r.getrandbits(128), r.randint(200, 256 * 1024), j))
with open(os.path.join(rules, "syn.hsb"), "w") as f:
    for j in range(a.hash_rules // 4):
        f.write("%064x:%d:Syn.Sha256.Decoy.%d\n" % (r.getrandbits(256), r.randint(200, 256 * 1024), j))
with open(os.path.join(rules, "syn.ndb"), "w") as f:
    for j, pat in enumerate(patterns):
        f.write("Syn.Pattern.%d:0:*:%s\n" % (j, pat.hex()))
with open(os.path.join(rules, "syn.yar"), "w") as f:
    for j, s in enumerate(yara_strs):
        f.write('rule Syn_Yara_%d { strings: $a = "%s" condition: $a }\n' % (j, s))
tot = sum(os.path.getsize(os.path.join(dp, fn)) for dp, _, fns in os.walk(tree) for fn in fns)
json.dump({"seed": a.seed, "files": a.files, "bytes": tot, "expected_detected_files": len(expected), "expected": expected},
          open(os.path.join(a.out, "manifest.json"), "w"), indent=1, sort_keys=True)
print(json.dumps({"files": a.files, "bytes": tot, "expected_detected": len(expected)}))
