#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Run imvscan over a generated corpus and verify findings against its manifest (P0 measurements)
# Implements: ADR-039
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — benchmark harness
# =============================================================================
"""Run imvscan over a generated corpus and verify findings against manifest.json.
Usage: bench.py BIN CORPUS_DIR LABEL [--workers N] [--runs K] [--wrap 'systemd-run ...']
Prints one JSON line per run. Warm-cache only (no privileged cache drop)."""
import argparse, json, shlex, subprocess, time, resource
p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("corpus"); p.add_argument("label")
p.add_argument("--workers", type=int, default=2); p.add_argument("--runs", type=int, default=2); p.add_argument("--wrap", default=""); p.add_argument("--tree", default=None)
a = p.parse_args()
tree = a.tree or a.corpus + "/tree"
man = json.load(open(a.corpus + "/manifest.json"))
exp = {k: v for k, v in man["expected"].items()}
for run in range(a.runs):
    cmd = shlex.split(a.wrap) + [a.bin, "scan", "--format", "json", "--rules", a.corpus + "/rules", "--workers", str(a.workers), tree]
    # Argument list, no shell; running the given binary and wrapper is the purpose of this harness.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    t = time.monotonic(); o = subprocess.run(cmd, capture_output=True); wall = time.monotonic() - t
    try:
        rep = json.loads(o.stdout)
    except Exception:
        print(json.dumps({"label": a.label, "run": run, "exit": o.returncode, "error": o.stderr.decode()[-300:]})); continue
    root = tree.rstrip("/") + "/"
    got = {f["path"][len(root):]: sorted({x["engine"] for x in f["findings"]}) for f in rep["files"] if f["verdict"] == "DETECTED"}
    missed = sorted(k for k in exp if k not in got); extra = sorted(k for k in got if k not in exp)
    wrong_engine = sorted(k for k in exp if k in got and exp[k] not in got[k])
    m, c, rl = rep["metrics"], rep["counts"], rep["rules"]
    print(json.dumps({"label": a.label, "workers": a.workers, "run": run, "exit": o.returncode, "result": rep["result"],
        "process_wall_s": round(wall, 2), "load_ms": m["load_ms"], "scan_ms": m["scan_ms"], "wall_ms": m["wall_ms"],
        "cpu_ms": m["cpu_time_ms"], "peak_rss_mib": round(m["peak_rss_bytes"] / 2**20, 1), "files_per_s": round(m["files_scanned_per_sec"]),
        "corpus_bytes": m["corpus_bytes"], "bytes_read": m["bytes_read"], "bytes_not_read": m["bytes_not_read"],
        "inspected": {"hash": m["bytes_inspected_hash"], "pattern": m["bytes_inspected_pattern"], "yara": m["bytes_inspected_yara"]},
        "effective_mib_s": round(m["effective_mib_per_sec"], 1), "read_mib_s": round(m["read_mib_per_sec"], 1),
        "rule_load": rl["load"], "rules": {k: rl[k] for k in ("hash_rules", "pattern_rules", "yara_rules")},
        "scanned": c["files_scanned"], "detected": c["files_detected"], "incomplete": c["files_incomplete"], "by_reason": c["by_reason"],
        "expected": len(exp), "missed": len(missed), "false_pos": len(extra), "wrong_engine": len(wrong_engine), "missed_sample": missed[:3]}))
