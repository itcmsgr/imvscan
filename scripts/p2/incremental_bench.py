#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Incremental-scanning evidence: cold/warm/churn/rule-change phases with incremental-versus-full equivalence checks
# Implements: R39
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — benchmark design and implementation
# =============================================================================
"""P2 incremental-scanning evidence (synthetic rules and corpus only).

Builds a portable root with generated local rules (hash + hex body rules), a
synthetic corpus with planted matches, then measures:
  cold      first scan (empty cache)
  warm      unchanged files (cache hits)
  churn     1% of files modified
  hash-chg  hash rules changed only (re-evaluation from stored digests)
  body-chg  body rules changed (every cached result ineligible)
  full      --full (cache ignored)
and checks that the set of detections is identical wherever it must be.

Usage: incremental_bench.py BIN WORKDIR [--files N] [--size BYTES] [--hex N] [--hashes N] [--workers N]
Prints one JSON line per phase.
"""
import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time


def run(binary, root, args):
    t = time.monotonic()
    p = subprocess.run([binary, "--root", root, *args], capture_output=True)
    return p.returncode, p.stdout, p.stderr, time.monotonic() - t


def write_rules(root, body_seed, n_hex, hash_seed, n_hash, hash_targets, hash_tag):
    """Body (ndb) and hash (hdb) rule files, each fully determined by its own seed."""
    d = os.path.join(root, "etc/imvscan/rules.d")
    os.makedirs(d, exist_ok=True)
    rb = random.Random(body_seed)
    with open(os.path.join(d, "bench.ndb"), "w") as f:
        f.write("P2.Planted.Body:0:*:%s\n" % b"IMVSCAN-P2-PLANTED-BODY".hex())
        for i in range(n_hex):
            f.write("P2.Hex.%d.%d:0:*:%s\n" % (body_seed, i, rb.randbytes(12).hex()))
    rh = random.Random(hash_seed)
    with open(os.path.join(d, "bench.hdb"), "w") as f:
        for i, (md5, size) in enumerate(hash_targets):
            f.write("%s:%d:P2.Planted.Hash.%s.%d\n" % (md5, size, hash_tag, i))
        for i in range(n_hash):
            f.write("%s:%d:P2.Hash.%s.%d\n" % (rh.randbytes(16).hex(), rh.randrange(1, 1 << 20), hash_tag, i))


def detections(report):
    return {(f["path"], x["rule_id"]) for f in report.get("files", []) for x in f.get("findings", [])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("workdir")
    ap.add_argument("--files", type=int, default=5000)
    ap.add_argument("--size", type=int, default=64 * 1024)
    ap.add_argument("--hex", type=int, default=20000)
    ap.add_argument("--hashes", type=int, default=100000)
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    rng = random.Random(20261205)
    root = os.path.join(a.workdir, "root")
    if os.path.exists(a.workdir):
        # Published generations are read-only by design; make them removable first.
        subprocess.run(["chmod", "-R", "u+rwx", a.workdir], check=False)
        shutil.rmtree(a.workdir)
    tree = os.path.join(root, "tree")
    os.makedirs(tree)
    hash_targets = []
    for i in range(a.files):
        d = os.path.join(tree, "d%03d" % (i % 100))
        os.makedirs(d, exist_ok=True)
        data = bytearray(rng.randbytes(a.size))
        if i % 500 == 0:
            data[100:123] = b"IMVSCAN-P2-PLANTED-BODY"
        if i % 700 == 0:
            hash_targets.append((hashlib.md5(data, usedforsecurity=False).hexdigest(), len(data)))
        with open(os.path.join(d, "f%06d.bin" % i), "wb") as f:
            f.write(data)
    write_rules(root, 1, a.hex, 11, a.hashes, hash_targets, "A")
    with open(os.path.join(root, "etc/imvscan/imvscan.toml"), "w") as f:
        f.write("schema_version = 1\n[scan]\nworkers = %d\n" % a.workers)

    def compile_():
        c, o, e, t = run(a.binary, root, ["signatures", "compile"])
        if c != 0:
            sys.exit("compile failed: %s" % e.decode())
        return json.loads(o), t

    def scan(phase, extra=()):
        c, o, e, t = run(a.binary, root, ["scan", "--format", "json", *extra, tree])
        r = json.loads(o)
        k, m = r["counts"], r["metrics"]
        line = {
            "phase": phase, "exit": c, "result": r["result"], "files": k["files_discovered"],
            "cache_hit": k["files_cache_hit"], "hash_reevaluated": k["files_hash_reevaluated"],
            "bytes_read": m["bytes_read"], "corpus_bytes": m["corpus_bytes"],
            "load_ms": m["load_ms"], "scan_ms": m["scan_ms"], "wall_s": round(t, 3),
            "peak_rss_mib": round((m["peak_rss_bytes"] or 0) / 2**20, 1), "detections": len(detections(r)),
        }
        print(json.dumps(line), flush=True)
        return r

    g, t = compile_()
    print(json.dumps({"phase": "compile", "rules_hex": a.hex + 1, "rules_hash": a.hashes + len(hash_targets),
                      "compile_wall_s": round(t, 3), "load_peak_rss_mib": round(g["load_peak_rss_bytes"] / 2**20, 1)}), flush=True)
    # The result of a file is kept only when the file is at least 60 s old.
    time.sleep(61)
    cold = scan("cold")
    warm = scan("warm")
    assert detections(cold) == detections(warm), "warm detections differ"
    assert warm["counts"]["files_cache_hit"] == a.files
    # churn: rewrite 1% of files, none of them a planted file; plant a new body match in the first.
    time.sleep(0.05)
    churned = list(range(50, a.files, 100))
    for n, i in enumerate(churned):
        p = os.path.join(tree, "d%03d" % (i % 100), "f%06d.bin" % i)
        data = bytearray(rng.randbytes(a.size))
        if n == 0:
            data[200:223] = b"IMVSCAN-P2-PLANTED-BODY"
        with open(p, "wb") as f:
            f.write(data)
    churn = scan("churn")
    assert churn["counts"]["files_cache_hit"] == a.files - len(churned)
    assert len(detections(churn)) == len(detections(cold)) + 1, "cached detections kept + new one found"
    ref = scan("full-after-churn", ["--full"])
    assert detections(churn) == detections(ref), "incremental vs full detections differ after churn"
    # hash-only change: same targets, new names
    write_rules(root, 1, a.hex, 12, a.hashes, hash_targets, "B")
    compile_()
    hc = scan("hash-chg")
    assert any(".Planted.Hash.B." in r for _, r in detections(hc)), "renamed hash rules found via stored digests"
    assert hc["counts"]["files_cache_hit"] == 0 and hc["counts"]["files_hash_reevaluated"] + 0 > 0
    ref = scan("full-after-hash-chg", ["--full"])
    assert detections(hc) == detections(ref), "hash re-evaluation differs from full scan"
    # body change
    write_rules(root, 2, a.hex, 12, a.hashes, hash_targets, "B")
    compile_()
    bc = scan("body-chg")
    assert bc["counts"]["files_cache_hit"] == 0 and bc["counts"]["files_hash_reevaluated"] == 0
    ref = scan("full-after-body-chg", ["--full"])
    assert detections(bc) == detections(ref)
    print(json.dumps({"phase": "verdict", "equivalence": "incremental == full in every phase"}), flush=True)


if __name__ == "__main__":
    main()
