#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Analyse runtime-evidence strace logs and maps samples: network, execve, write-path, W+X/executable-anonymous mapping and scan-root read-only assertions; JSON and Markdown report
# Implements: R44, ADR-027
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — strace log parser and assertion logic
# =============================================================================
"""Analyse the strace logs written by scripts/p3/runtime-evidence.sh and assert the runtime
invariants (no network, no child processes, writes confined to the portable root and the output
file, no W+X or executable anonymous mappings, read-only opens under the scan root).

Writes OUTDIR/runtime-evidence.json and, with --md, a Markdown report. Paths below the temporary
work directory are rewritten to $WORK so the outputs are reproducible text.
Exit status: 0 = pass, 1 = at least one violation, 2 = input error.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

NETWORK = {"socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
           "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg", "getsockopt", "setsockopt"}
EXEC = {"execve", "execveat"}
FORK = {"fork", "vfork", "clone", "clone3"}
OPEN = {"open", "openat", "openat2", "creat"}
MUTATE_1 = {"mkdir", "mkdirat", "unlink", "unlinkat", "rmdir", "truncate", "chmod", "fchmodat", "fchmodat2",
            "chown", "lchown", "fchownat", "utimensat", "utime", "utimes", "futimesat", "mknod", "mknodat",
            "setxattr", "lsetxattr", "removexattr", "lremovexattr"}
MUTATE_2 = {"rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat"}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

LINE = re.compile(r"^(\d+)\s+(.*)$")
CALL = re.compile(r"^([a-z0-9_]+)\((.*)\)\s+=\s+(.*)$")
UNFINISHED = re.compile(r"^([a-z0-9_]+)\((.*) <unfinished \.\.\.>$")
RESUMED = re.compile(r"^<\.\.\. ([a-z0-9_]+) resumed>(.*)\)\s+=\s+(.*)$")
FD_PATH = re.compile(r'^(?:-?\d+|AT_FDCWD)(?:<(.*)>)?$')


def split_args(s):
    """Split a strace argument list on top-level commas (quotes, (), {}, [] and <> aware)."""
    out, depth, cur, q, esc = [], 0, [], False, False
    for ch in s:
        if q:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                q = False
            continue
        if ch == '"':
            q = True
        elif ch in "({[<":
            depth += 1
        elif ch in ")}]>":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def unquote(s):
    s = s.strip()
    if s.endswith("..."):
        s = s[:-3]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return bytes(s[1:-1], "utf-8").decode("unicode_escape")
    return None


def fd_path(arg):
    m = FD_PATH.match(arg.strip())
    return m.group(1) if m else None


def resolve(dirarg, rel, cwd):
    if rel is None:
        return None
    if rel.startswith("/"):
        return os.path.normpath(rel)
    base = fd_path(dirarg) if dirarg is not None else None
    if base is None or base == "":
        base = cwd
    return os.path.normpath(os.path.join(base, rel))


def parse_log(path):
    """Yield (pid, syscall, args, ret) with unfinished/resumed pairs joined."""
    pending = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            raw = raw.rstrip("\n")
            m = LINE.match(raw)
            if not m:
                continue
            pid, rest = m.group(1), m.group(2)
            u = UNFINISHED.match(rest)
            if u:
                pending[pid] = (u.group(1), u.group(2))
                continue
            r = RESUMED.match(rest)
            if r:
                name, head = pending.pop(pid, (r.group(1), ""))
                yield pid, name, split_args(head + r.group(2)), r.group(3)
                continue
            c = CALL.match(rest)
            if c:
                yield pid, c.group(1), split_args(c.group(2)), c.group(3)


def under(p, root):
    return p == root or p.startswith(root.rstrip("/") + "/")


def analyse(log, a):
    counts, viol, exec_maps = {}, [], set()
    cwd = a.work
    allowed = [a.root]
    out_dir, out_base = os.path.dirname(a.output_file), os.path.basename(a.output_file)

    def write_ok(p):
        if any(under(p, r) for r in allowed):
            return True
        # the explicit output file, and its atomic-write temporary (".<name>.tmp-<pid>") beside it
        b = os.path.basename(p)
        return p == a.output_file or (os.path.dirname(p) == out_dir and b.startswith(f".{out_base}.tmp-"))

    def bad(kind, detail):
        viol.append({"kind": kind, "detail": detail})

    execs = 0
    for pid, name, args, ret in parse_log(log):
        counts[name] = counts.get(name, 0) + 1
        failed = ret.startswith("-1")
        if name in NETWORK:
            bad("network", f"{name}({', '.join(args)[:160]}) = {ret}")
        elif name in EXEC:
            execs += 1
            if execs > 1:
                bad("execve", f"{name}({args[0] if args else ''}) = {ret}")
        elif name in FORK:
            flags = " ".join(args)
            if "CLONE_THREAD" not in flags:
                bad("child-process", f"{name}({flags[:160]}) = {ret}")
        elif name in OPEN:
            if name == "creat":
                p, flags = resolve(None, unquote(args[0]), cwd), "O_CREAT|O_WRONLY|O_TRUNC"
            elif name == "open":
                p, flags = resolve(None, unquote(args[0]), cwd), args[1] if len(args) > 1 else ""
            else:
                p, flags = resolve(args[0], unquote(args[1]), cwd), args[2] if len(args) > 2 else ""
            got = fd_path(ret) if not failed else None
            if got:
                p = got
            if p is None:
                continue
            writes = [f for f in WRITE_FLAGS if f in flags]
            if under(p, a.scan_root):
                if writes or "O_RDONLY" not in flags:
                    bad("scan-root-open", f"{name} {p} {flags} = {ret}")
            elif writes and not failed and not write_ok(p):
                bad("write-outside", f"{name} {p} {flags} = {ret}")
        elif name in MUTATE_1 or name in MUTATE_2:
            paths = []
            if name in ("mkdirat", "unlinkat", "fchmodat", "fchmodat2", "fchownat", "utimensat", "futimesat", "mknodat"):
                paths.append(resolve(args[0], unquote(args[1]) if len(args) > 1 else None, cwd))
            elif name in ("renameat", "renameat2", "linkat"):
                paths += [resolve(args[0], unquote(args[1]), cwd), resolve(args[2], unquote(args[3]), cwd)]
            elif name == "symlinkat":
                paths.append(resolve(args[1], unquote(args[2]), cwd))
            elif name == "symlink":  # symlink(target, linkpath): only linkpath is written
                paths.append(resolve(None, unquote(args[1]), cwd))
            elif name in MUTATE_2:
                paths += [resolve(None, unquote(args[0]), cwd), resolve(None, unquote(args[1]), cwd)]
            else:
                paths.append(resolve(None, unquote(args[0]), cwd))
            for p in paths:
                if p is None or failed:
                    continue
                if under(p, a.scan_root) or not write_ok(p):
                    bad("write-outside" if not under(p, a.scan_root) else "scan-root-mutation", f"{name} {p} = {ret}")
        elif name in ("mmap", "mmap2"):
            prot = args[2] if len(args) > 2 else ""
            flags = args[3] if len(args) > 3 else ""
            if "PROT_EXEC" in prot:
                if "PROT_WRITE" in prot:
                    bad("wx-mapping", f"mmap prot={prot} flags={flags} fd={args[4] if len(args) > 4 else ''}")
                elif "MAP_ANONYMOUS" in flags:
                    bad("exec-anon-mapping", f"mmap prot={prot} flags={flags}")
                else:
                    exec_maps.add(fd_path(args[4]) or args[4])
        elif name in ("mprotect", "pkey_mprotect"):
            prot = args[2] if len(args) > 2 else ""
            if "PROT_EXEC" in prot:
                kind = "wx-mapping" if "PROT_WRITE" in prot else "mprotect-exec"
                bad(kind, f"{name}({', '.join(args)}) = {ret}")
    if execs < 1:
        bad("execve", "initial execve not observed (strace log incomplete?)")
    return counts, viol, sorted(exec_maps)


def analyse_maps(path):
    seen, viol, vseen = set(), [], set()
    if not os.path.exists(path):
        return [], [{"kind": "maps", "detail": "no maps file"}]
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split(None, 5)
            if len(parts) < 5:
                continue
            perms, inode = parts[1], parts[4]
            name = parts[5].strip() if len(parts) > 5 else ""
            if "x" not in perms:
                continue
            seen.add(f"{perms} {name or '[anonymous]'}")
            kind = "wx-mapping" if "w" in perms else (
                "exec-anon-mapping" if inode == "0" and name not in ("[vdso]", "[vsyscall]") else None)
            if kind and line.strip() not in vseen:  # samples repeat; report each mapping once
                vseen.add(line.strip())
                viol.append({"kind": kind, "detail": line.strip()})
    return sorted(seen), viol


def neutral(obj, work):
    s = json.dumps(obj)
    return json.loads(s.replace(work, "$WORK"))


def tool_version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout.splitlines()[0].strip()
    except (OSError, IndexError):
        return "unknown"


def render_md(s):
    o = ["# iMVScan — P3 runtime syscall evidence", "",
         "<!-- SPDX-License-Identifier: MPL-2.0 -->",
         "<!-- Generated by scripts/p3/runtime-evidence.sh (make runtime-evidence); do not edit by hand. -->", "",
         f"**Result: {'PASS' if s['pass'] else 'FAIL'}** · binary `{s['binary']['name']}` "
         f"sha256 `{s['binary']['sha256'][:16]}…` ({s['binary']['size']} bytes) · {s['host']['os']} · "
         f"kernel {s['host']['kernel']} · {s['host']['strace']}", "",
         "Synthetic data only: one MD5 hash rule, one NDB body rule, two YARA rules, 3004 files. "
         "`$WORK` is the temporary work directory; the portable root is `$WORK/root`, the scan root "
         "`$WORK/scanroot`, the explicit output file `$WORK/out/scan.json`.", "",
         "## Assertions", "", "| Assertion | Result |", "|---|---|"]
    for k, v in s["assertions"].items():
        o.append(f"| {k} | {'PASS' if v else 'FAIL'} |")
    o += ["", "## Commands", "", "| # | Command | Exit | Syscalls traced | exec mmaps (file-backed) | Violations |",
          "|---|---|---|---|---|---|"]
    for i, c in enumerate(s["commands"], 1):
        o.append(f"| {i} | `imvscan --root $WORK/root {c['args']}` | {c['exit']} | {sum(c['syscalls'].values())} | "
                 f"{len(c['exec_mappings'])} | {len(c['violations'])} |")
    o += ["", "Executable file-backed mappings seen across all commands:", ""]
    for m in s["exec_mappings_all"]:
        o.append(f"- `{m}`")
    o += ["", f"## /proc/<pid>/maps during a YARA scan ({s['maps']['samples']} samples)", "",
          "Distinct executable mappings:", ""]
    for m in s["maps"]["exec_mappings"]:
        o.append(f"- `{m}`")
    o += ["", "## Violations", ""]
    allv = [(c["name"], v) for c in s["commands"] for v in c["violations"]] + [("maps", v) for v in s["maps"]["violations"]]
    if not allv:
        o.append("None.")
    for n, v in allv:
        o.append(f"- {n}: {v['kind']}: `{v['detail']}`")
    o += ["", "## Method", "",
          "`strace -f -qq -y -e trace=%network,%process,%memory,%file,%desc` per command; "
          "`scripts/p3/runtime_evidence_check.py` joins unfinished/resumed lines, resolves `openat` "
          "paths from the fd-decoded return value (`-y`), and applies the assertions above. Thread "
          "creation (`clone3` with `CLONE_THREAD`) is allowed; any other `clone`/`fork` is a violation. "
          "A `PROT_EXEC` mapping is allowed only when file-backed and not writable; any `mprotect` "
          "adding `PROT_EXEC` is a violation. In parallel, `/proc/<pid>/maps` is sampled in a tight "
          "loop during a YARA scan; any `w`+`x` mapping or executable anonymous mapping other than "
          "`[vdso]`/`[vsyscall]` is a violation.", ""]
    return "\n".join(o)


def main():
    ap = argparse.ArgumentParser()
    for k in ("work", "root", "scan-root", "output-file", "bin", "outdir", "maps"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--maps-samples", type=int, default=0)
    ap.add_argument("--md")
    a = ap.parse_args()
    cmds = []
    with open(os.path.join(a.outdir, "commands.tsv"), encoding="utf-8") as f:
        for line in f:
            name, rc, log, args = line.rstrip("\n").split("\t", 3)
            counts, viol, em = analyse(os.path.join(a.outdir, "strace", log), a)
            cmds.append({"name": name, "args": args, "exit": int(rc), "log": log,
                         "syscalls": dict(sorted(counts.items())), "exec_mappings": em, "violations": viol})
    mexec, mviol = analyse_maps(a.maps)
    if a.maps_samples < 1:
        mviol.append({"kind": "maps", "detail": "no /proc/<pid>/maps sample captured"})
    # The traced scan must really have evaluated every synthetic rule (YARA included): otherwise
    # a pass would say nothing about the YARA-X / wasmtime path.
    expected = ["Rtev.Hash.Target", "Rtev.Body.Marker", "Rtev_Yara_Eval", "Rtev_Yara_Hex"]
    try:
        with open(os.path.join(a.outdir, "scan.json"), encoding="utf-8") as f:
            scan_text = f.read()
    except OSError:
        scan_text = ""
    found = [r for r in expected if r in scan_text]
    if found != expected:
        mviol.append({"kind": "detections", "detail": f"expected {expected}, found {found}"})
    kinds = {v["kind"] for c in cmds for v in c["violations"]} | {v["kind"] for v in mviol}
    assertions = {
        "no socket/connect/bind/listen (any network syscall)": "network" not in kinds,
        "no execve except the initial one": "execve" not in kinds,
        "no child processes (clone without CLONE_THREAD, fork, vfork)": "child-process" not in kinds,
        "no writes outside the portable root and the output file": "write-outside" not in kinds,
        "no W+X mapping (mmap/mprotect/maps)": "wx-mapping" not in kinds,
        "no executable anonymous mapping and no mprotect(PROT_EXEC)": not ({"exec-anon-mapping", "mprotect-exec"} & kinds),
        "scan-root files opened O_RDONLY only, never mutated": not ({"scan-root-open", "scan-root-mutation"} & kinds),
        "/proc/<pid>/maps sampled during a YARA scan": "maps" not in kinds,
        "traced scan reported all four synthetic detections (hash, NDB, 2 YARA)": "detections" not in kinds,
    }
    with open(a.bin, "rb") as f:
        data = f.read()
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            osr = dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line)
        osname = osr.get("PRETTY_NAME", "unknown").strip('"')
    except OSError:
        osname = "unknown"
    summary = {
        "schema": "imvscan-runtime-evidence/1",
        "pass": all(assertions.values()),
        "assertions": assertions,
        "binary": {"name": os.path.basename(a.bin), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
        "host": {"os": osname, "kernel": platform.release(), "strace": tool_version(["strace", "-V"])},
        "commands": cmds,
        "exec_mappings_all": sorted({m for c in cmds for m in c["exec_mappings"]}),
        "detections": {"expected": expected, "found": found},
        "maps": {"samples": a.maps_samples, "exec_mappings": mexec, "violations": mviol},
    }
    summary = neutral(summary, a.work)
    with open(os.path.join(a.outdir, "runtime-evidence.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    if a.md:
        with open(a.md, "w", encoding="utf-8") as f:
            f.write(render_md(summary))
    for k, v in assertions.items():
        print(f"{'PASS' if v else 'FAIL'}  {k}")
    print(f"runtime-evidence: {'PASS' if summary['pass'] else 'FAIL'} ({len(cmds)} commands; {a.outdir}/runtime-evidence.json)")
    return 0 if summary["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
