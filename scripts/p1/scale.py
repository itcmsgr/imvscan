#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: P1 scale validation: synthetic rule sets of one kind, planted matches, correctness and timing
# Implements: ADR-039, R34, R38
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — scale harness and measurements
# =============================================================================
"""P1 scale validation (synthetic only). Generates N rules of one kind, plants K matching files,
compiles (rules coverage), scans a fixed clean corpus + the planted files, verifies correctness.

Usage:
  scale.py corpus OUT --gib G               # fixed clean random corpus (shared by all sets)
  scale.py run BIN WORK CORPUS KIND N [--workers W] [--runs R] [--timeout S]
      KIND: hash | hex | yara | mixed ;  N: total rules
Prints one JSON line. All data is random; no real signatures or malware.

Design notes
* hash: 80% MD5 (.hdb, exact size), 20% SHA256 (.hsb, 10% of them with '*' size).
* hex:  .ndb, 12-32 static bytes; 30% contain wildcards: '??', '{a-b}' (b<=32), or one '*'
        splitting the signature into two parts of >=8 static bytes (keeps random FP odds negligible).
* yara: one hex-string rule per rule, 30% with a jump [a-b]; split into files of 10k rules.
* mixed: N/3 of each kind.
Planted files contain one rule's bytes (wildcards instantiated with random bytes) inside random filler;
expected = exactly the planted rule names, no other detection anywhere (clean corpus is random data).
"""
import argparse, hashlib, json, os, random, resource, shutil, subprocess, time, zlib

K = 60  # planted files per kind


def rnd(r, n):
    return bytes(r.getrandbits(8) for _ in range(n))


def gen_corpus(out, gib, seed=1205):
    r = random.Random(seed)
    tree = os.path.join(out, "clean")
    os.makedirs(tree, exist_ok=True)
    total, target, i = 0, int(gib * 2**30), 0
    while total < target:
        size = min(int(r.lognormvariate(12.5, 1.6)), 8 * 2**20 - 1)  # median ~270 KiB, < max body
        d = os.path.join(tree, f"d{i // 500:03d}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"f{i:06d}.bin"), "wb") as f:
            f.write(os.urandom(size))
        total += size
        i += 1
    json.dump({"files": i, "bytes": total, "seed": seed}, open(os.path.join(out, "clean.json"), "w"))


def hexs(b):
    return b.hex()


class Gen:
    def __init__(self, work, seed):
        self.r = random.Random(seed)
        self.rules = os.path.join(work, "rules")
        self.planted = os.path.join(work, "planted")
        for d in (self.rules, self.planted):
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        self.expected = {}  # planted file name -> rule name
        self.counts = {}

    def plant(self, name, payload):
        fn = f"p{len(self.expected):05d}.bin"
        pre, post = rnd(self.r, self.r.randint(0, 4096)), rnd(self.r, self.r.randint(0, 4096))
        data = pre + payload + post
        open(os.path.join(self.planted, fn), "wb").write(data)
        self.expected[fn] = name
        return data

    def plant_idx(self, n):
        return set(self.r.sample(range(n), min(K, n)))

    def hash(self, n):
        r, pl = self.r, self.plant_idx(n)
        with open(os.path.join(self.rules, "scale.hdb"), "w") as h, open(os.path.join(self.rules, "scale.hsb"), "w") as s:
            for i in range(n):
                name = f"Scale.Hash.{i}"
                if i in pl:
                    # A whole planted file is hashed (pre/post filler included) -> plant first, hash after.
                    fn = f"p{len(self.expected):05d}.bin"
                    data = rnd(r, r.randint(64, 65536))
                    open(os.path.join(self.planted, fn), "wb").write(data)
                    self.expected[fn] = name
                    digest_md5, digest_256, size = hashlib.md5(data, usedforsecurity=False).hexdigest(), hashlib.sha256(data).hexdigest(), len(data)
                else:
                    data = None
                    digest_md5, digest_256, size = rnd(r, 16).hex(), rnd(r, 32).hex(), r.randint(64, 2**22)
                if i % 5 == 4:
                    sz = "*" if i % 50 == 49 else str(size)
                    s.write(f"{digest_256}:{sz}:{name}" + (":73" if sz == "*" else "") + "\n")
                else:
                    h.write(f"{digest_md5}:{size}:{name}\n")
        self.counts["hash"] = n

    def hex_sig(self):
        """Returns (ndb content, function(r)->bytes instantiation)."""
        r = self.r
        kind = r.random()
        if kind < 0.70:
            b = rnd(r, r.randint(12, 32))
            return hexs(b), lambda: b
        if kind < 0.80:  # '??' nibble-free single wildcard bytes
            a, c = rnd(r, r.randint(6, 14)), rnd(r, r.randint(6, 14))
            return hexs(a) + "????" + hexs(c), lambda: a + rnd(r, 2) + c
        if kind < 0.90:  # bounded gap
            a, c = rnd(r, r.randint(6, 14)), rnd(r, r.randint(6, 14))
            lo = r.randint(0, 8)
            hi = r.randint(lo + 1, 32)
            return hexs(a) + f"{{{lo}-{hi}}}" + hexs(c), lambda: a + rnd(r, r.randint(lo, hi)) + c
        a, c = rnd(r, r.randint(8, 16)), rnd(r, r.randint(8, 16))  # unbounded gap
        return hexs(a) + "*" + hexs(c), lambda: a + rnd(r, r.randint(0, 2048)) + c

    def hex(self, n):
        pl = self.plant_idx(n)
        with open(os.path.join(self.rules, "scale.ndb"), "w") as f:
            for i in range(n):
                name = f"Scale.Hex.{i}"
                content, inst = self.hex_sig()
                f.write(f"{name}:0:*:{content}\n")
                if i in pl:
                    self.plant(name, inst())
        self.counts["hex"] = n

    def yara(self, n):
        r, pl = self.r, self.plant_idx(n)
        per = 10_000
        f = None
        for i in range(n):
            if i % per == 0:
                if f:
                    f.close()
                f = open(os.path.join(self.rules, f"scale-{i // per:04d}.yar"), "w")
            name = f"Scale_Yara_{i}"
            if r.random() < 0.7:
                b = rnd(r, r.randint(12, 32))
                s, inst = "{ " + hexs(b) + " }", (lambda b=b: b)
            else:
                a, c = rnd(r, r.randint(6, 14)), rnd(r, r.randint(6, 14))
                lo = r.randint(0, 8)
                hi = r.randint(lo + 1, 32)
                s, inst = "{ " + hexs(a) + f" [{lo}-{hi}] " + hexs(c) + " }", (lambda a=a, c=c, lo=lo, hi=hi: a + rnd(r, r.randint(lo, hi)) + c)
            f.write(f"rule {name} {{ strings: $a = {s} condition: $a }}\n")
            if i in pl:
                self.plant(name, inst())
        if f:
            f.close()
        self.counts["yara"] = n


def peak_child_rss_mib():
    return round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1)


def timed(cmd, timeout):
    t = time.monotonic()
    try:
        o = subprocess.run(["/usr/bin/time", "-f", "%M %e %U %S", *cmd], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, None, {"timeout_s": timeout}
    wall = time.monotonic() - t
    last = o.stderr.decode().strip().splitlines()[-1].split()
    return o, wall, {"exit": o.returncode, "max_rss_mib": round(int(last[0]) / 1024, 1), "wall_s": round(wall, 2), "user_s": float(last[2]), "sys_s": float(last[3])}


def run(a):
    seed = zlib.crc32(f"{a.kind}:{a.n}".encode())  # stable across processes
    g = Gen(a.work, seed)
    t = time.monotonic()
    if a.kind == "mixed":
        third = a.n // 3
        g.hash(third), g.hex(third), g.yara(a.n - 2 * third)
    else:
        getattr(g, a.kind)(a.n)
    gen_s = round(time.monotonic() - t, 1)
    rule_bytes = sum(os.path.getsize(os.path.join(g.rules, f)) for f in os.listdir(g.rules))
    res = {"kind": a.kind, "n_rules": a.n, "rule_files_bytes": rule_bytes, "generated_s": gen_s, "planted": len(g.expected)}

    # 1. Compile (parse + compile + accounting), separate process.
    o, wall, comp = timed([a.bin, "rules", "coverage", g.rules], a.timeout)
    res["compile"] = comp
    if o is None or o.returncode != 0:
        res["compile"]["stderr"] = (o.stderr.decode()[-400:] if o else "")
        print(json.dumps(res)); return
    cov = json.loads(o.stdout)
    groups = cov["coverage"]["by_provider"].values()
    t = {k: sum(gr[k] for gr in groups) for k in ("rules_received", "rules_supported", "rules_unsupported", "rules_invalid", "rules_duplicate", "rules_active")}
    res["compile"].update({"load_timings_ms": cov["summary"]["load"], "reported_peak_rss_mib": round(cov["peak_rss_bytes"] / 2**20, 1)})
    res["coverage"] = {k: t[k] for k in ("rules_received", "rules_supported", "rules_unsupported", "rules_invalid", "rules_duplicate", "rules_active")}
    res["coverage"]["reconciled"] = cov["coverage"]["reconciled"]
    res["coverage"]["by_format"] = {k: v["rules_active"] for k, v in cov["coverage"]["by_format"].items()}

    # 2. Scan: startup (load_ms) + throughput + correctness.
    clean = os.path.join(a.corpus, "clean")
    runs = []
    for i in range(a.runs):
        o, wall, sc = timed([a.bin, "scan", "--format", "json", "--rules", g.rules, "--workers", str(a.workers), clean, g.planted], a.timeout)
        if o is None or o.returncode not in (0, 1):
            sc["stderr"] = (o.stderr.decode()[-400:] if o else "")
            runs.append(sc); continue
        rep = json.loads(o.stdout)
        m, c = rep["metrics"], rep["counts"]
        got = {}
        for f in rep["files"]:
            if f["verdict"] == "DETECTED":
                got[os.path.basename(f["path"]) if f["path"].startswith(g.planted) else f["path"]] = sorted({x["rule_name"] for x in f["findings"]})
        missed = [k for k, v in g.expected.items() if v not in got.get(k, [])]
        extra = [k for k in got if k not in g.expected]
        sc.update({"load_ms": m["load_ms"], "scan_ms": m["scan_ms"], "effective_mib_s": round(m["effective_mib_per_sec"], 1),
                   "read_mib_s": round(m["read_mib_per_sec"], 1), "corpus_bytes": m["corpus_bytes"], "files": c["files_scanned"],
                   "incomplete": c["files_incomplete"], "by_reason": c["by_reason"], "detected": c["files_detected"],
                   "missed": len(missed), "false_pos": len(extra), "missed_sample": missed[:3], "fp_sample": extra[:3]})
        runs.append(sc)
    res["scan"] = runs
    print(json.dumps(res))


def main():
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("corpus"); c.add_argument("out"); c.add_argument("--gib", type=float, default=1.0)
    r = sp.add_parser("run"); r.add_argument("bin"); r.add_argument("work"); r.add_argument("corpus"); r.add_argument("kind", choices=["hash", "hex", "yara", "mixed"]); r.add_argument("n", type=int)
    r.add_argument("--workers", type=int, default=8); r.add_argument("--runs", type=int, default=2); r.add_argument("--timeout", type=int, default=3600)
    a = p.parse_args()
    if a.cmd == "corpus":
        gen_corpus(a.out, a.gib)
    else:
        run(a)


if __name__ == "__main__":
    main()
