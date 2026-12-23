#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Differential oracle: compare detections of two imvscan binaries on adversarial synthetic hex rules and files
# Implements: R38
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — differential oracle implementation
# =============================================================================
"""Cross-version oracle for the HEX matcher (P2 HEX investigation).

Runs two imvscan binaries (reference = P1 tree, candidate = new matcher) over the same
adversarial synthetic rule set and data tree and requires identical results per file:
verdict, sorted finding rule ids, incompleteness reasons, plus identical rule coverage.

Usage: hex_oracle.py REF_BIN NEW_BIN WORKDIR [--rules N] [--files F] [--seed S]
Synthetic data only. Wildcard-heavy, short anchors, shared prefixes, nibbles,
bounded/unbounded gaps, absolute and EOF offsets, targets 0 and 1 (unsupported).
"""
import argparse, json, os, random, shutil, subprocess, sys

ALPHAS = [b"ABC", bytes(range(256)), bytes([0x00, 0xFF, 0x41, 0x42, 0x0F, 0xF0])]


def gen(r, alpha, prefixes):
    def run(lo, hi):
        return "".join(f"{r.choice(alpha):02x}" for _ in range(r.randint(lo, hi)))

    parts = []
    for _ in range(r.randint(1, 3)):
        p = (r.choice(prefixes) if prefixes and r.random() < 0.3 else "") + run(2, 6)
        for _ in range(r.randint(0, 2)):
            k = r.randrange(6)
            if k == 0:
                p += "??"
            elif k == 1:
                p += f"{r.choice(alpha) >> 4:x}?"
            elif k == 2:
                p += f"?{r.choice(alpha) & 15:x}"
            elif k == 3:
                lo = r.randint(0, 3)
                p += f"{{{lo}-{lo + r.randint(0, 4)}}}"
            elif k == 4:
                p += f"{{{r.randint(1, 3)}}}"
            else:
                p += f"{{-{r.randint(1, 4)}}}"
            p += run(2, 5)
        parts.append(p)
    content = "*".join(parts)
    off = r.choice(["*", "*", "*", str(r.randint(0, 20)), f"{r.randint(0, 20)},{r.randint(0, 40)}", f"EOF-{r.randint(0, 80)}", f"EOF-{r.randint(0, 80)},{r.randint(0, 40)}"])
    target = "1" if r.random() < 0.03 else "0"
    return content, off, target


def inst(r, content, alpha):
    out = bytearray()
    i = 0
    while i < len(content):
        c = content[i]
        if c == "*":
            out += bytes(r.choice(alpha) for _ in range(r.randint(0, 12)))
            i += 1
        elif c == "{":
            j = content.index("}", i)
            out += bytes(r.choice(alpha) for _ in range(r.randint(0, 5)))
            i = j + 1
        else:
            pair = content[i : i + 2]
            try:
                out.append(int(pair, 16))
            except ValueError:
                out.append(r.choice(alpha))
            i += 2
    return bytes(out)


def scan(binary, rules, data):
    o = subprocess.run([binary, "scan", "--format", "json", "--rules", rules, "--all", "--workers", "4", data], capture_output=True)
    rep = json.loads(o.stdout)
    files = {}
    for f in rep["files"]:
        files[f["path"]] = (f["verdict"], sorted(x["rule_id"] for x in f.get("findings", [])), sorted(map(str, f.get("reasons", []))))
    cov = rep["rules"]
    return o.returncode, files, {k: cov[k] for k in ("hash_rules", "pattern_rules", "yara_rules")}, rep["counts"]


def main():
    a = argparse.ArgumentParser()
    a.add_argument("ref"); a.add_argument("new"); a.add_argument("work")
    a.add_argument("--rules", type=int, default=20000); a.add_argument("--files", type=int, default=3000); a.add_argument("--seed", type=int, default=1205)
    a = a.parse_args()
    r = random.Random(a.seed)
    shutil.rmtree(a.work, ignore_errors=True)
    rules_dir, data_dir = os.path.join(a.work, "rules"), os.path.join(a.work, "data")
    os.makedirs(rules_dir); os.makedirs(data_dir)
    contents = []
    for k, alpha in enumerate(ALPHAS):
        prefixes = ["".join(f"{r.choice(alpha):02x}" for _ in range(r.randint(1, 4))) for _ in range(8)]
        with open(os.path.join(rules_dir, f"oracle{k}.ndb"), "w") as f:
            for i in range(a.rules // len(ALPHAS)):
                c, off, tgt = gen(r, alpha, prefixes)
                f.write(f"Oracle.{k}.{i}:{tgt}:{off}:{c}\n")
                contents.append((c, alpha))
                if r.random() < 0.02:  # duplicate alias with a different name
                    f.write(f"Oracle.{k}.{i}.dup:{tgt}:{off}:{c}\n")
    for n in range(a.files):
        c, alpha = r.choice(contents)
        data = bytearray()
        for _ in range(r.randint(1, 5)):
            c2, _ = r.choice(contents) if r.random() < 0.5 else (c, alpha)
            data += bytes(r.choice(alpha) for _ in range(r.randint(0, 40)))
            data += inst(r, c2, alpha)
        if r.random() < 0.2:
            data = bytes(r.choice(alpha) for _ in range(r.randint(0, 4096)))
        open(os.path.join(data_dir, f"f{n:05d}.bin"), "wb").write(data)
    ref = scan(a.ref, rules_dir, data_dir)
    new = scan(a.new, rules_dir, data_dir)
    diff = [p for p in ref[1] if ref[1][p] != new[1].get(p)] + [p for p in new[1] if p not in ref[1]]
    detected = sum(1 for v in ref[1].values() if v[0] == "DETECTED")
    findings = sum(len(v[1]) for v in ref[1].values())
    res = {
        "seed": a.seed, "rules": a.rules, "files": len(ref[1]), "ref_exit": ref[0], "new_exit": new[0],
        "pattern_rules": ref[2]["pattern_rules"], "coverage_equal": ref[2] == new[2],
        "detected_files": detected, "findings": findings, "differing_files": len(diff), "diff_sample": diff[:5],
        "counts_equal": {k: v for k, v in ref[3].items() if k != "detections_by_provider"} == {k: v for k, v in new[3].items() if k != "detections_by_provider"},
    }
    print(json.dumps(res))
    sys.exit(0 if not diff and ref[0] == new[0] and res["coverage_equal"] and res["counts_equal"] else 1)


if __name__ == "__main__":
    main()
