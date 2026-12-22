# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Architecture inventory generator, source invariant gate with self-test, and baseline diff
# Implements: ADR-015, ADR-036, ADR-044
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output,worktree,tmp"
#
# Assisted-by: Claude Code (Anthropic) — inventory generator, invariant rules, self-test and baseline diff implementation
# =============================================================================
"""Architecture inventory, invariant gate and baseline diff (IMVSCAN-ARCH-INV-001).

Run only as `python3 -I` (through scripts/ci/project-health.sh). Standard library only.

  project-health.py check    [--root D] [--allowlist F] [--json F]
      Source-only architecture invariants. No cargo, no network; fails (exit 1) on a violation.
  project-health.py generate [--root D] [--out D] [--baseline F] [--write-baseline F]
                             [--cargo BIN] [--no-cargo] [--with-tools]
      Writes the generated reports (*.json + summary.md) into --out (default target/project-health).
      With --baseline, also writes diff.json against that accepted baseline.
  project-health.py self-test [--root D] [--allowlist F]
      Falsifiability: every source rule must be observed to fail on a mutated temporary copy.
  project-health.py diff BASE.json NEW.json
      Compares two compact baselines; exit 0 = identical, 1 = differences.

Generated output is never hand-maintained. The accepted baseline (docs/architecture/baseline/) is
promoted from a generated baseline.json only with owner approval (`make architecture-baseline`).
Findings from regex inventories are evidence for a human reviewer, not verdicts: trait impls,
dyn dispatch, macro-generated and cfg-gated code are never classified as unused or orphaned.
"""

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib

SCHEMA = "imvscan-project-health/1"
BASELINE_SCHEMA = "imvscan-project-health-baseline/1"
TARGET = "x86_64-unknown-linux-gnu"
# Feature configurations that are built (ci/quality builds all three with `cargo check`).
CONFIGS = {
    "default": [],
    "jit-eval": ["--no-default-features", "--features", "yara-jit-eval"],
    "no-default": ["--no-default-features"],
}
# Crates whose presence in the *runtime* graph means network or IPC capability (DEP-NET-001).
NETWORK_CRATES = {
    "reqwest", "hyper", "h2", "h3", "ureq", "curl", "curl-sys", "isahc", "attohttpc", "surf",
    "tokio", "mio", "socket2", "async-std", "smol", "rustls", "native-tls", "openssl", "openssl-sys",
    "tungstenite", "zmq", "ssh2", "lettre", "dbus", "zbus", "trust-dns-resolver", "hickory-resolver",
}
# Code generators: reported, not failed (Cranelift is required to produce Pulley bytecode).
JIT_CRATES = {"cranelift-codegen", "wasmtime-internal-cranelift", "wasmtime-cranelift"}

# ---------------------------------------------------------------------------------------------
# Source inventory: categories (regex on code with comments removed).
# ---------------------------------------------------------------------------------------------
CATEGORIES = {
    "unsafe": r"(^|[^A-Za-z0-9_])unsafe\s*(\{|fn\b|impl\b|trait\b|extern\b)|(allow|expect|warn)\(unsafe_code",
    "ffi": r"\bextern\s+\"C\"|#\[link\b|no_mangle|export_name\s*=|\blibc::",
    "threads": r"thread::(spawn|scope|Builder)\b|\b[a-z_]+\.spawn\(",
    "channel_bounded": r"\bsync_channel\b|crossbeam[a-z_:]*::bounded\b",
    "channel_unbounded": r"(mpsc::|[^a-z_])channel(::<[^>]*>)?\(|\bunbounded\(",
    "locks": r"\bMutex\b|\bRwLock\b|\bCondvar\b|\bBarrier\b|\bflock\(",
    "atomics": r"\bAtomic(Bool|U8|U16|U32|U64|Usize|I8|I16|I32|I64|Isize|Ptr)\b",
    "global_state": r"^\s*(pub(\([^)]*\))?\s+)?static\s+(mut\s+)?[A-Z_][A-Z0-9_]*\s*:|thread_local!|\bOnceLock\b|\bLazyLock\b|\bOnceCell\b|lazy_static!",
    "child_process": r"Command::new|process::Command\b|\bexecv[pe]*\(|posix_spawn|\bfork\(",
    "network": r"\bTcpStream\b|\bTcpListener\b|\bUdpSocket\b|\bUnixStream\b|\bUnixListener\b|\bUnixDatagram\b|std::net::|rustix::net|\breqwest\b|\bhyper::|\bureq::|tokio::net",
    "ipc_other": r"\bdbus\b|\bzbus\b|\bmkfifo\b|\bshm_open\b|\bmmap\b|\bMmap\b|\bmemmap",
    "fs_writer": r"fs::write\(|File::create\b|OpenOptions::new\(\)|fs::rename\(|fs::remove_(file|dir|dir_all)\(|fs::create_dir(_all)?\(|fs::set_permissions\(|fs::copy\(|fs::hard_link\(|fs::symlink\(|\bwrite_atomic\(",
    "fs_nonatomic_create": r"fs::write\(|File::create\b",
    "db_access": r"\brusqlite::|\bConnection::open|\bopen_readonly\(|\.conn\b",
    "db_handle": r"\bDb::open\(",
    "db_write": r"\.execute(_batch)?\(|\.transaction\(|\bpragma_update\(",
    "env_read": r"env::var(_os)?\(|env::vars|env::args|current_dir\(",
    "panic_boundary": r"catch_unwind|resume_unwind|panic::set_hook",
    "process_exit": r"process::exit\(|\babort\(\)",
}
CAT_RE = {k: re.compile(v) for k, v in CATEGORIES.items()}
# Category -> IPC policy status (IMVSCAN-ARCH-INV-001 §4).
IPC_POLICY = {
    "function_call": "primary",
    "channel_bounded": "approved",
    "channel_unbounded": "forbidden (src/)",
    "sqlite": "approved (single writer authority: src/state/)",
    "atomic_file": "approved (write_atomic)",
    "flock": "approved",
    "unix_socket_dbus": "future (needs ADR)",
    "mmap": "needs review",
    "tcp_udp": "forbidden (offline scanner)",
    "rest": "future separate component, never in this binary",
}

# ---------------------------------------------------------------------------------------------
# Invariants. scope: path globs checked; allow: entries from the allowlist file.
# kind "sites": category sites outside the allowlist are violations.
# ---------------------------------------------------------------------------------------------
RULES = [
    ("NET-001", "network", "No network or socket API in src/ (offline scanner)"),
    ("IPC-001", "ipc_other", "No D-Bus, FIFO, shared memory or mmap in src/ without an ADR"),
    ("PROC-001", "child_process", "No child processes from src/"),
    ("CHAN-001", "channel_unbounded", "No unbounded channel in src/ (ADR-015: bounded only)"),
    ("THR-001", "threads", "Threads are created only by the scan engine"),
    ("UNSAFE-001", "unsafe", "No unsafe code or unsafe-lint override in src/ or tests/"),
    ("FFI-001", "ffi", "No FFI declarations or direct libc in src/ (native code only via vetted crates)"),
    ("DBW-001", "db_write", "SQLite writes only in src/state/ (single writer authority)"),
    ("DBC-001", "db_access", "Raw rusqlite handles outside src/state/ only where allowlisted (read-only use)"),
    ("FSW-001", "fs_writer", "Filesystem mutation only in allowlisted modules"),
    ("FSW-002", "fs_nonatomic_create", "No non-atomic file creation (fs::write / File::create) outside the allowlist"),
    ("ENV-001", "env_read", "Environment reads only in allowlisted modules"),
    ("GLOB-001", "global_state", "Global or lazy state only where allowlisted"),
    ("PANIC-001", "panic_boundary", "Panic boundaries (catch_unwind / hook) only where allowlisted"),
    ("EXIT-001", "process_exit", "No process::exit/abort: exit codes flow through main()"),
]
# Rules that may never be allowlisted.
NO_ALLOW = {"NET-001", "UNSAFE-001"}


def rel(root, p):
    return os.path.relpath(p, root).replace(os.sep, "/")


def rust_files(root, sub):
    out = []
    base = os.path.join(root, sub)
    for d, dirs, files in os.walk(base):
        dirs[:] = sorted(x for x in dirs if x != "target")
        out += [os.path.join(d, f) for f in sorted(files) if f.endswith(".rs")]
    return sorted(out)


def strip_line(line):
    """Code part of a line: drop // comments (naive about strings, conservative for regexes)."""
    s = line.strip()
    if s.startswith("//"):
        return ""
    i = line.find(" //")
    if i >= 0 and line.count('"', 0, i) % 2 == 0:
        line = line[:i]
    return line


def test_regions(lines):
    """Line numbers (1-based) inside `#[cfg(test)] mod name { ... }` blocks (brace counting)."""
    inside, pending, depth, opened = set(), False, None, False
    for n, line in enumerate(lines, 1):
        code = strip_line(line)
        s = code.strip()
        if depth is None:
            if s.startswith("#[cfg(test)]"):
                pending = True
                continue
            if not pending:
                continue
            if re.match(r"(pub(\([^)]*\))?\s+)?mod\s+\w+", s):
                depth, opened = 0, False
            elif s and not s.startswith("#["):
                pending = False
                continue
            else:
                continue
        inside.add(n)
        depth += code.count("{") - code.count("}")
        opened = opened or "{" in code
        if opened and depth <= 0:
            depth, pending = None, False
    return inside


def scan_sources(root):
    """Every category site in src/ and tests/: {category: [{file,line,text,test}]} + module table."""
    sites = {k: [] for k in CATEGORIES}
    modules = []
    for sub in ("src", "tests"):
        for path in rust_files(root, sub):
            r = rel(root, path)
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().split("\n")
            tests = test_regions(lines) if sub == "src" else set(range(1, len(lines) + 1))
            for n, line in enumerate(lines, 1):
                code = strip_line(line)
                if not code.strip():
                    continue
                for cat, rx in CAT_RE.items():
                    if rx.search(code):
                        sites[cat].append({"file": r, "line": n, "text": line.strip()[:160], "test": n in tests})
            if sub == "src":
                text = "\n".join(lines)
                modules.append({
                    "file": r,
                    "lines": len(lines) - (1 if lines and lines[-1] == "" else 0),
                    "fn": len(re.findall(r"(^|\s)fn\s+\w+", text)),
                    "pub_fn": len(re.findall(r"\bpub(\([^)]*\))?\s+fn\s+\w+", text)),
                    "trait_impls": len(re.findall(r"^\s*impl(<[^>]*>)?\s+[\w:<>, ']+\s+for\s+", text, re.M)),
                    "cfg_feature": len(re.findall(r"cfg\((not\()?feature", text)),
                    "tests": len(re.findall(r"#\[test\]", text)),
                    "entry_point": bool(re.search(r"^fn main\(", text, re.M)),
                })
    return sites, modules


# ---------------------------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------------------------
def load_allowlist(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    out = []
    for e in data.get("allow", []):
        for k in ("rule", "path", "justification"):
            if not str(e.get(k, "")).strip():
                raise SystemExit(f"allowlist {path}: entry {e!r} lacks '{k}'")
        if e["rule"] in NO_ALLOW:
            raise SystemExit(f"allowlist {path}: rule {e['rule']} may not be allowlisted")
        out.append(e)
    return out


def structural_checks(root, sites):
    """Invariants that are not 'category outside allowlist'."""
    res = []

    def add(rid, desc, violations):
        res.append({"id": rid, "description": desc, "status": "fail" if violations else "pass", "violations": violations})

    def grep(pattern, sub="src", code_only=True):
        rx, hits = re.compile(pattern), []
        for p in rust_files(root, sub):
            with open(p, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().split("\n")
            tests = test_regions(lines)
            for n, line in enumerate(lines, 1):
                code = strip_line(line) if code_only else line
                if rx.search(code) and n not in tests:
                    hits.append({"file": rel(root, p), "line": n, "text": line.strip()[:160]})
        return hits

    # Cargo manifest policy.
    with open(os.path.join(root, "Cargo.toml"), "rb") as fh:
        cargo = tomllib.load(fh)
    v = []
    if cargo.get("lints", {}).get("rust", {}).get("unsafe_code") != "forbid":
        v.append({"file": "Cargo.toml", "line": 0, "text": "[lints.rust] unsafe_code must be \"forbid\""})
    add("UNSAFE-002", "Cargo.toml keeps unsafe_code = \"forbid\"", v)
    v = []
    if os.path.exists(os.path.join(root, "build.rs")) or "build" in cargo.get("package", {}):
        v.append({"file": "Cargo.toml", "line": 0, "text": "crate has a build script (review: compile-time code)"})
    if cargo.get("lib", {}).get("proc-macro"):
        v.append({"file": "Cargo.toml", "line": 0, "text": "crate is a proc-macro"})
    add("BUILD-001", "No build script or proc-macro in the imvscan crate itself", v)
    feats, v = cargo.get("features", {}), []
    if feats.get("default") != ["yara"]:
        v.append({"file": "Cargo.toml", "line": 0, "text": f"default features {feats.get('default')!r} != ['yara']"})
    if "yara-x/pulley" not in feats.get("yara", []):
        v.append({"file": "Cargo.toml", "line": 0, "text": "feature 'yara' must enable yara-x/pulley"})
    if any(f in feats.get("default", []) for f in ("yara-jit-eval",)):
        v.append({"file": "Cargo.toml", "line": 0, "text": "yara-jit-eval must never be a default feature"})
    add("FEAT-001", "Shipped default = Pulley interpreter; JIT only in the evaluation feature", v)
    # D3 (owner 2026-12-06): serialized native executable code is prohibited. yara-x's
    # `native-code-serialization` would let compiled rules carry native code; it must never be
    # enabled, directly or through one of our features. Comments do not count.
    v = []
    with open(os.path.join(root, "Cargo.toml"), encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if "native-code-serialization" in line.split("#", 1)[0]:
                v.append({"file": "Cargo.toml", "line": n, "text": line.strip()[:160]})
    add("FEAT-002", "yara-x native-code-serialization is never enabled (D3: no serialized native code)", v)

    # Single authorities.
    add("PATH-001", "Paths is constructed only in src/platform/paths.rs (single PathResolver)",
        [h for h in grep(r"(^|[^A-Za-z_])Paths\s*\{") if h["file"] != "src/platform/paths.rs"])
    hits = grep(r"\bfn resolve\(")
    add("PATH-002", "Exactly one Paths::resolve definition",
        [] if [h["file"] for h in hits] == ["src/platform/paths.rs"] else hits or [{"file": "src", "line": 0, "text": "no fn resolve"}])
    add("PATH-003", "Paths::resolve is called only from the CLI entry point (src/main.rs)",
        [h for h in grep(r"Paths::resolve\(") if h["file"] != "src/main.rs"])
    hits = grep(r"\bfn write_atomic\(")
    add("ATOM-001", "Exactly one write_atomic implementation (src/platform/mod.rs)",
        [] if [h["file"] for h in hits] == ["src/platform/mod.rs"] else hits or [{"file": "src", "line": 0, "text": "no write_atomic"}])
    add("ATOM-002", "Reports and metrics are written only through write_atomic",
        [h for h in grep(r"fs::write\(|File::create\b|OpenOptions::new\(\)")
         if h["file"] in ("src/scanjob.rs", "src/metrics/mod.rs", "src/reporting/mod.rs", "src/main.rs")])
    add("RPT-001", "ScanReport is constructed only by the scan job (ADR-044 single producer)",
        [h for h in grep(r"(^|[^A-Za-z_])ScanReport\s*\{") if h["file"] != "src/scanjob.rs" and "struct ScanReport" not in h["text"]])
    hits = grep(r"\bfn exit_code\(")
    add("RPT-002", "Exactly one result/exit-code mapping (src/reporting/mod.rs)",
        [] if [h["file"] for h in hits] == ["src/reporting/mod.rs"] else hits or [{"file": "src", "line": 0, "text": "no fn exit_code"}])
    # Terminal output: one sink, one escaping authority (untrusted paths and ids never reach a
    # terminal raw). Machine formats go through the same sink unescaped (output::raw / json).
    add("OUT-001", "stdout/stderr are written only by the CLI output sink (src/output.rs)",
        [h for h in grep(r"\b(e?print(ln)?|dbg)!\s*\(|\b(stdout|stderr)\(\)|\.print\(\)") if h["file"] != "src/output.rs"])
    hits = grep(r"\bfn escape_(field|text)\(")
    v = [] if sorted(h["file"] for h in hits) == ["src/reporting/escape.rs"] * 2 else hits or [{"file": "src", "line": 0, "text": "no escape_field/escape_text"}]
    sink = os.path.join(root, "src", "output.rs")
    sink_text = ""
    if os.path.exists(sink):
        with open(sink, encoding="utf-8", errors="replace") as fh:
            sink_text = fh.read()
    if not all(f in sink_text for f in ("escape_text(", "escape_field(")):
        v.append({"file": "src/output.rs", "line": 0, "text": "the output sink must apply reporting::escape (escape_text, escape_field)"})
    add("OUT-002", "Exactly one terminal-escaping implementation (src/reporting/escape.rs), applied by the sink", v)
    add("RO-001", "Scanner file access (src/filesystem/) is read-only and never mutates",
        [h for h in grep(r"OFlags::(WRONLY|RDWR|CREATE|TRUNC|APPEND)|\bunlinkat\(|\brenameat\(|\bmkdirat\(")
         if h["file"].startswith("src/filesystem/")]
        + [s for s in sites["fs_writer"] if s["file"].startswith("src/filesystem/") and not s["test"]])
    add("LOCK-001", "Generation compile/activate/rollback hold the signatures flock",
        [] if len(grep(r"let _lock = lock\(paths\)\?")) >= 3 else [{"file": "src/generation/mod.rs", "line": 0, "text": "expected 3 lock() call sites"}])
    return res


def run_check(root, allowlist_path):
    sites, _ = scan_sources(root)
    allow = load_allowlist(allowlist_path)
    used = set()
    results = []
    for rid, cat, desc in RULES:
        entries = [(i, e) for i, e in enumerate(allow) if e["rule"] == rid]
        violations = []
        scope = sites[cat] if rid == "UNSAFE-001" else [s for s in sites[cat] if s["file"].startswith("src/") and not s["test"]]
        for s in scope:
            ok = False
            for i, e in entries:
                if fnmatch.fnmatch(s["file"], e["path"]) and (not e.get("match") or re.search(e["match"], s["text"])):
                    used.add(i)
                    ok = True
            if not ok:
                violations.append({k: s[k] for k in ("file", "line", "text")})
        results.append({"id": rid, "category": cat, "description": desc,
                        "status": "fail" if violations else "pass", "sites": len(scope), "violations": violations})
    results += structural_checks(root, sites)
    stale = [{"rule": e["rule"], "path": e["path"]} for i, e in enumerate(allow) if i not in used]
    return {"schema": SCHEMA, "kind": "invariants", "allowlist": rel(root, allowlist_path) if allowlist_path else None,
            "results": results, "stale_allowlist_entries": stale,
            "failed": [r["id"] for r in results if r["status"] == "fail"]}


def print_check(rep):
    for r in rep["results"]:
        print(f"  {r['status'].upper():4} {r['id']:10} {r['description']}")
        for v in r["violations"]:
            print(f"         {v['file']}:{v['line']}: {v['text']}")
    for s in rep["stale_allowlist_entries"]:
        print(f"  WARN stale allowlist entry: {s['rule']} {s['path']} (no matching site; remove it)")
    n = len(rep["results"])
    if rep["failed"]:
        print(f"architecture-check: FAILED {len(rep['failed'])}/{n}: {', '.join(rep['failed'])}")
    else:
        print(f"architecture-check: OK ({n} invariants)")


MUTATIONS = {
    "src/engine/cache.rs": (
        "fn m1() { let _ = std::net::TcpStream::connect(\"192.0.2.1:80\"); let (_a, _b) = std::sync::mpsc::channel::<u8>(); }\n"
        "fn m2() { let _ = std::process::Command::new(\"sh\"); let _ = std::thread::spawn(|| ()); }\n"
        "fn m3(c: &rusqlite::Connection) { c.execute(\"DELETE FROM cache\", []).ok(); std::fs::write(\"/tmp/x\", b\"\").ok(); }\n"
        "static M4: std::sync::OnceLock<u8> = std::sync::OnceLock::new();\n"
        "fn m5() { let _ = std::env::var(\"X\"); let _ = std::panic::catch_unwind(|| ()); std::process::exit(0); }\n"
        "fn m6() { unsafe { } }\n#[link(name = \"m\")] unsafe extern \"C\" {}\nfn m7() { let _ = memmap::Mmap; }\n"),
    "src/metrics/mod.rs": "fn m8() { let _ = Paths { mode: Mode::User }; let _ = ScanReport { x: 1 }; let _ = Paths::resolve(None, false); }\n",
    "src/filesystem/reader.rs": "fn m9() { let _ = OFlags::RDWR; }\n",
    "src/reporting/mod.rs": "fn write_atomic() {}\nfn resolve() {}\nfn m10() { let _ = std::fs::File::create(\"x\"); }\n"
                            "fn escape_text() {}\nfn m12() { println!(\"raw {}\", 1); }\n",
    "src/scanjob.rs": "fn exit_code() {}\nfn m11(_: &rusqlite::Connection) {}\n",
}
EXPECT_FAIL = {"NET-001", "IPC-001", "PROC-001", "CHAN-001", "THR-001", "UNSAFE-001", "FFI-001", "DBW-001", "FSW-001",
               "FSW-002", "ENV-001", "GLOB-001", "PANIC-001", "EXIT-001", "UNSAFE-002", "FEAT-001", "BUILD-001",
               "PATH-001", "PATH-002", "PATH-003", "ATOM-001", "ATOM-002", "RPT-001", "RPT-002", "RO-001", "DBC-001",
               "FEAT-002", "OUT-001", "OUT-002"}


def run_self_test(root, allowlist):
    """Falsifiability: the clean tree passes; a mutated copy fails every mutated rule."""
    import tempfile
    clean = run_check(root, allowlist)
    if clean["failed"]:
        print(f"self-test: clean tree already fails {clean['failed']}")
        return 1
    with tempfile.TemporaryDirectory(prefix="imvscan-arch-") as t:
        for x in ("src", "tests"):
            shutil.copytree(os.path.join(root, x), os.path.join(t, x))
        for x in ("Cargo.toml", "rust-toolchain.toml"):
            shutil.copy(os.path.join(root, x), os.path.join(t, x))
        for f, text in MUTATIONS.items():
            with open(os.path.join(t, f), "a", encoding="utf-8") as fh:
                fh.write(text)
        cp = os.path.join(t, "Cargo.toml")
        with open(cp, encoding="utf-8") as fh:
            c = fh.read()
        c = c.replace('unsafe_code = "forbid"', 'unsafe_code = "warn"').replace('default = ["yara"]', 'default = ["yara", "yara-jit-eval"]').replace(
            '"math-module"]', '"math-module", "native-code-serialization"]')
        with open(cp, "w", encoding="utf-8") as fh:
            fh.write(c + '\n[package.metadata.x]\n')
        with open(os.path.join(t, "build.rs"), "w", encoding="utf-8") as fh:
            fh.write("fn main() {}\n")
        bad = run_check(t, allowlist)
    missed = sorted(EXPECT_FAIL - set(bad["failed"]))
    if missed:
        print(f"self-test: FAILED, mutations not detected by: {', '.join(missed)}")
        return 1
    print(f"self-test: OK (clean tree passes; {len(EXPECT_FAIL)} rules observed to fail on mutations)")
    return 0


# ---------------------------------------------------------------------------------------------
# cargo-derived inventories
# ---------------------------------------------------------------------------------------------
def cargo_json(cargo, root, args):
    cmd = [cargo, "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET] + args
    out = subprocess.run(cmd, cwd=root, check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def pkg_key(p):
    return f"{p['name']}@{p['version']}"


def source_kind(p):
    s = p.get("source") or "path"
    return "crates.io" if "crates.io-index" in s else s.split("+")[0]


def analyse_config(meta):
    pk = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]

    def kinds(p):
        return {k for t in p["targets"] for k in t["kind"]}

    runtime, buildtime, testtime = set(), set(), set()

    def walk_runtime(start):
        """Normal edges = shipped code; a build edge or a proc-macro crate starts compile-time code."""
        stack = [start]
        while stack:
            i = stack.pop()
            for d in nodes[i]["deps"]:
                dk, tgt = {k["kind"] for k in d["dep_kinds"]}, d["pkg"]
                if "build" in dk or "proc-macro" in kinds(pk[tgt]):
                    if tgt not in buildtime:
                        buildtime.add(tgt)
                        walk_build(tgt)
                if None in dk and "proc-macro" not in kinds(pk[tgt]) and tgt not in runtime:
                    runtime.add(tgt)
                    stack.append(tgt)

    def walk_build(start):
        stack = [start]
        while stack:
            i = stack.pop()
            for d in nodes[i]["deps"]:
                if all(k["kind"] == "dev" for k in d["dep_kinds"]):
                    continue
                if d["pkg"] not in buildtime:
                    buildtime.add(d["pkg"])
                    stack.append(d["pkg"])

    walk_runtime(root)
    for d in nodes[root]["deps"]:
        if any(k["kind"] == "dev" for k in d["dep_kinds"]) and d["pkg"] not in runtime:
            testtime.add(d["pkg"])
    buildtime -= runtime
    testtime -= runtime | buildtime

    def describe(ids):
        return sorted(pkg_key(pk[i]) for i in ids)

    reach = runtime | buildtime
    feats = {pkg_key(pk[i]): sorted(nodes[i]["features"]) for i in sorted(reach | {root}) if nodes[i]["features"]}
    build_scripts = sorted(pkg_key(pk[i]) for i in reach | {root} if "custom-build" in kinds(pk[i]))
    proc_macros = sorted(pkg_key(pk[i]) for i in reach if "proc-macro" in kinds(pk[i]))
    links = {pkg_key(pk[i]): pk[i]["links"] for i in sorted(reach) if pk[i].get("links")}
    names_rt = {pk[i]["name"] for i in runtime}
    return {
        "root_features": sorted(nodes[root]["features"]),
        "runtime": describe(runtime),
        "build_time": describe(buildtime),
        "test_time": describe(testtime),
        "features": feats,
        "build_scripts": build_scripts,
        "build_scripts_in_runtime_crates": sorted(pkg_key(pk[i]) for i in runtime if "custom-build" in kinds(pk[i])),
        "proc_macros": proc_macros,
        "native_links": links,
        "non_registry_sources": sorted(pkg_key(pk[i]) for i in reach if source_kind(pk[i]) not in ("crates.io",)),
        "network_crates_runtime": sorted(names_rt & NETWORK_CRATES),
        "jit_crates_runtime": sorted(names_rt & JIT_CRATES),
        "counts": {"runtime": len(runtime), "build_time": len(buildtime), "test_time": len(testtime),
                   "build_scripts": len(build_scripts), "proc_macros": len(proc_macros), "native_links": len(links)},
    }


def tool_inventory(cargo, root, run_tools):
    tools = {}
    for name, how in [("cargo-audit", "cargo audit"), ("cargo-deny", "cargo deny"), ("cargo-machete", "cargo machete"),
                      ("cargo-geiger", "cargo geiger"), ("cargo-bloat", "cargo bloat"), ("cargo-llvm-cov", "cargo llvm-cov"),
                      ("cargo-nextest", "cargo nextest"), ("cargo-fuzz", "cargo fuzz"), ("cargo-expand", "cargo expand"),
                      ("cargo-flamegraph", "cargo flamegraph"), ("strace", "strace"), ("readelf", "readelf"),
                      ("objdump", "objdump"), ("perf", "perf")]:
        tools[name] = {"available": shutil.which(name) is not None, "invocation": how}
    tools["miri"] = {"available": False, "invocation": "cargo +nightly miri test",
                     "note": "needs a nightly toolchain; the pinned stable toolchain cannot run it"}
    tools["loom"] = {"available": False, "invocation": "dev-dependency + RUSTFLAGS='--cfg loom'",
                     "note": "not applicable until custom synchronisation exists (std mpsc + Mutex only)"}
    if run_tools and tools["cargo-machete"]["available"]:
        p = subprocess.run([cargo, "machete"], cwd=root, capture_output=True, text=True)
        tools["cargo-machete"]["result"] = {"exit": p.returncode, "unused": re.findall(r"^\t(\S+)$", p.stdout, re.M),
                                            "review": "md-5 is imported as `md5` (crate rename): false positive"}
    if run_tools and tools["cargo-audit"]["available"]:
        p = subprocess.run([cargo, "audit", "--json"], cwd=root, capture_output=True, text=True)
        try:
            a = json.loads(p.stdout)
            tools["cargo-audit"]["result"] = {"exit": p.returncode, "vulnerabilities": a.get("vulnerabilities", {}).get("count"),
                                              "warnings": {k: len(v) for k, v in a.get("warnings", {}).items()}}
        except ValueError:
            tools["cargo-audit"]["result"] = {"exit": p.returncode, "error": p.stderr.strip()[-300:]}
    return tools


# ---------------------------------------------------------------------------------------------
# baseline + diff
# ---------------------------------------------------------------------------------------------
def by_file(sites, cat):
    out = {}
    for s in sites[cat]:
        if s["test"]:
            continue
        out[s["file"]] = out.get(s["file"], 0) + 1
    return dict(sorted(out.items()))


def make_baseline(root, deps, sites, modules, inv):
    with open(os.path.join(root, "rust-toolchain.toml"), "rb") as fh:
        tc = tomllib.load(fh)["toolchain"]["channel"]
    b = {"schema": BASELINE_SCHEMA, "toolchain": tc,
         "modules": [m["file"] for m in modules],
         "entry_points": sorted(m["file"] for m in modules if m["entry_point"]),
         "source_sites": {cat: by_file(sites, cat) for cat in CATEGORIES},
         "invariants": {r["id"]: r["status"] for r in inv["results"]}}
    if deps:
        b["dependencies"] = {}
        for name, d in deps.items():
            b["dependencies"][name] = {k: d[k] for k in ("root_features", "runtime", "build_time", "test_time", "build_scripts",
                                                       "proc_macros", "native_links", "network_crates_runtime", "jit_crates_runtime")}
            # Features of runtime packages only (build-time crate features do not ship).
            b["dependencies"][name]["runtime_features"] = {k: v for k, v in d["features"].items()
                                                           if k in set(d["runtime"]) or k.startswith("imvscan@")}
    return b


def list_delta(a, b):
    a, b = set(a), set(b)
    return {"added": sorted(b - a), "removed": sorted(a - b)}


def diff_baselines(base, new):
    d = {"schema": SCHEMA, "kind": "diff", "changes": {}}
    c = d["changes"]
    if base.get("toolchain") != new.get("toolchain"):
        c["toolchain"] = {"from": base.get("toolchain"), "to": new.get("toolchain")}
    for k in ("modules", "entry_points"):
        x = list_delta(base.get(k, []), new.get(k, []))
        if x["added"] or x["removed"]:
            c[k] = x
    for cat in sorted(set(base.get("source_sites", {})) | set(new.get("source_sites", {}))):
        a, b = base.get("source_sites", {}).get(cat, {}), new.get("source_sites", {}).get(cat, {})
        ch = {f: {"from": a.get(f, 0), "to": b.get(f, 0)} for f in sorted(set(a) | set(b)) if a.get(f, 0) != b.get(f, 0)}
        if ch:
            c.setdefault("source_sites", {})[cat] = ch
    ia, ib = base.get("invariants", {}), new.get("invariants", {})
    ch = {k: {"from": ia.get(k), "to": ib.get(k)} for k in sorted(set(ia) | set(ib)) if ia.get(k) != ib.get(k)}
    if ch:
        c["invariants"] = ch
    da, db = base.get("dependencies"), new.get("dependencies")
    if da is not None and db is not None:
        for cfg in sorted(set(da) | set(db)):
            x, y, out = da.get(cfg, {}), db.get(cfg, {}), {}
            for k in ("root_features", "runtime", "build_time", "test_time", "build_scripts", "proc_macros",
                      "network_crates_runtime", "jit_crates_runtime"):
                delta = list_delta(x.get(k, []), y.get(k, []))
                if delta["added"] or delta["removed"]:
                    out[k] = delta
            la, lb = x.get("native_links", {}), y.get("native_links", {})
            if la != lb:
                out["native_links"] = {"from": la, "to": lb}
            fa, fb = x.get("runtime_features", {}), y.get("runtime_features", {})
            fch = {}
            for p in sorted(set(fa) | set(fb)):
                delta = list_delta(fa.get(p, []), fb.get(p, []))
                if (delta["added"] or delta["removed"]) and p in fa and p in fb:
                    fch[p] = delta
            if fch:
                out["runtime_features"] = fch
            if out:
                c.setdefault("dependencies", {})[cfg] = out
    elif (da is None) != (db is None):
        c["dependencies"] = "one side was generated without cargo (--no-cargo); dependency diff skipped"
    d["identical"] = not c
    return d


# ---------------------------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------------------------
def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True)
        fh.write("\n")


def site_list(sites, cat, include_tests=False):
    return [s for s in sites[cat] if include_tests or not s["test"]]


def summary_md(inv, deps, sites, modules, tools, diff):
    L = ["# iMVScan project health — generated summary", "",
         "Generated by `scripts/ci/project-health.sh generate`. Do not edit: regenerate. Policy and",
         "interpretation: docs/architecture/ARCHITECTURE_INVENTORY.md (IMVSCAN-ARCH-INV-001).", ""]
    nf = len(inv["failed"])
    L += [f"**Invariants:** {len(inv['results']) - nf}/{len(inv['results'])} pass"
          + (f"; FAILED: {', '.join(inv['failed'])}" if nf else ""), ""]
    L += ["## Five release questions", ""]
    if deps:
        d = deps["default"]
        L += [f"1. **What code ships?** {len(modules)} source files in src/ (entry points: "
              f"{', '.join(m['file'] for m in modules if m['entry_point'])}); {d['counts']['runtime']} runtime crates in the "
              f"default (Pulley) build; native libraries: {', '.join(f'{k} (links={v})' for k, v in d['native_links'].items()) or 'none'}."]
        L += [f"2. **What executes at compile time / at runtime?** Compile time: {d['counts']['build_scripts']} build scripts, "
              f"{d['counts']['proc_macros']} proc-macro crates, {d['counts']['build_time']} build-only crates. Runtime: the "
              f"binary plus the runtime crates above; YARA-X rules are compiled by Cranelift ({', '.join(d['jit_crates_runtime']) or 'absent'}) "
              f"and executed by the wasmtime Pulley interpreter (wasmtime features: {', '.join(next((v for k, v in d['features'].items() if k.startswith('wasmtime@')), [])) or 'n/a'})."]
    else:
        L += ["1-2. (generated with --no-cargo: dependency answers unavailable)"]
    L += [f"3. **How do components communicate?** Function calls; {len(site_list(sites, 'channel_bounded'))} bounded channel "
          f"sites, {len(site_list(sites, 'channel_unbounded'))} unbounded; {len(site_list(sites, 'threads'))} thread-creation sites; "
          f"{len(site_list(sites, 'network'))} network sites; {len(site_list(sites, 'ipc_other'))} D-Bus/FIFO/shm/mmap sites."]
    fw = sorted({s['file'] for s in site_list(sites, 'fs_writer')})
    dw = sorted({s['file'] for s in site_list(sites, 'db_write')})
    L += [f"4. **What can modify files, the database or the network?** Files: {', '.join(fw)}. Database writes: "
          f"{', '.join(dw)}. Network: {'none' if not site_list(sites, 'network') else 'SEE runtime.json'}; child processes: "
          f"{len(site_list(sites, 'child_process'))} sites."]
    if diff is None:
        L += ["5. **What changed since the last accepted baseline?** No baseline given."]
    elif diff["identical"]:
        L += ["5. **What changed since the last accepted baseline?** Nothing (identical)."]
    else:
        L += [f"5. **What changed since the last accepted baseline?** Changed sections: {', '.join(sorted(diff['changes']))} (see diff.json)."]
    L += ["", "## Invariants", "", "| ID | Status | Description |", "|---|---|---|"]
    L += [f"| {r['id']} | {r['status']} | {r['description']} |" for r in inv["results"]]
    if deps:
        L += ["", "## Dependencies per feature configuration", "",
              "| Config | Root features | Runtime | Build-time | Test-time | Build scripts | Proc macros | Native links | Network crates | Code generators |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for k, d in deps.items():
            c = d["counts"]
            L += [f"| {k} | {', '.join(d['root_features']) or '-'} | {c['runtime']} | {c['build_time']} | {c['test_time']} | "
                  f"{c['build_scripts']} | {c['proc_macros']} | {', '.join(f'{p} ({v})' for p, v in d['native_links'].items()) or '-'} | "
                  f"{', '.join(d['network_crates_runtime']) or '-'} | {', '.join(d['jit_crates_runtime']) or '-'} |"]
    L += ["", "## Runtime inventory (non-test sites in src/)", "", "| Category | Sites | Files |", "|---|---|---|"]
    for cat in CATEGORIES:
        s = site_list(sites, cat)
        L += [f"| {cat} | {len(s)} | {', '.join(sorted({x['file'] for x in s})) or '-'} |"]
    L += ["", "## Tools", "", "| Tool | Available here |", "|---|---|"]
    L += [f"| {k} | {'yes' if v['available'] else 'no'} |" for k, v in tools.items()]
    return "\n".join(L) + "\n"


def run_generate(a):
    root = a.root
    os.makedirs(a.out, exist_ok=True)
    inv = run_check(root, a.allowlist)
    sites, modules = scan_sources(root)
    deps = None
    if not a.no_cargo:
        deps = {name: analyse_config(cargo_json(a.cargo, root, args)) for name, args in CONFIGS.items()}
        for name, d in deps.items():
            v = [{"file": "Cargo.lock", "line": 0, "text": f"{name}: {c}"} for c in d["network_crates_runtime"]]
            inv["results"].append({"id": f"DEP-NET-001[{name}]", "description": "No network/IPC client crates in the runtime graph",
                                   "status": "fail" if v else "pass", "violations": v})
        # Pulley is a wasmtime *feature*; Cranelift (with its host backend) is compiled in either way,
        # because Cranelift generates the Pulley bytecode. The shipped build must enable `pulley`.
        f = deps["default"]["features"]
        v = [{"file": "Cargo.lock", "line": 0, "text": f"default: {k} lacks feature 'pulley'"}
             for k in f if k.split("@")[0] in ("wasmtime", "yara-x") and "pulley" not in f[k]]
        if not any(k.startswith("wasmtime@") for k in f):
            v.append({"file": "Cargo.lock", "line": 0, "text": "default: wasmtime not in the graph"})
        inv["results"].append({"id": "DEP-PULLEY-001[default]", "description": "Shipped build enables wasmtime/yara-x 'pulley' (interpreter)",
                               "status": "fail" if v else "pass", "violations": v})
        inv["failed"] = [r["id"] for r in inv["results"] if r["status"] == "fail"]
    tools = tool_inventory(a.cargo, root, a.with_tools)
    hdr = {"schema": SCHEMA, "target": TARGET}
    write_json(os.path.join(a.out, "invariants.json"), inv)
    write_json(os.path.join(a.out, "modules.json"), dict(hdr, kind="modules", modules=modules))
    runtime_cats = ["threads", "channel_bounded", "channel_unbounded", "locks", "atomics", "global_state", "child_process",
                    "network", "ipc_other", "fs_writer", "fs_nonatomic_create", "db_access", "db_handle", "db_write", "env_read",
                    "panic_boundary", "process_exit"]
    write_json(os.path.join(a.out, "runtime.json"), dict(hdr, kind="runtime", sites={c: site_list(sites, c) for c in runtime_cats}))
    write_json(os.path.join(a.out, "ipc.json"), dict(hdr, kind="ipc", policy=IPC_POLICY, observed={
        "channel_bounded": site_list(sites, "channel_bounded"), "channel_unbounded": site_list(sites, "channel_unbounded"),
        "sqlite": site_list(sites, "db_access"), "atomic_file": [s for s in site_list(sites, "fs_writer") if "write_atomic" in s["text"]],
        "flock": [s for s in site_list(sites, "locks") if "flock" in s["text"]], "tcp_udp_unix": site_list(sites, "network"),
        "dbus_fifo_shm_mmap": site_list(sites, "ipc_other")}))
    unsafe = dict(hdr, kind="unsafe", unsafe_sites=site_list(sites, "unsafe", True), ffi_sites=site_list(sites, "ffi", True))
    if deps:
        unsafe["native_links"] = {k: d["native_links"] for k, d in deps.items()}
        unsafe["build_scripts"] = {k: d["build_scripts"] for k, d in deps.items()}
        unsafe["note"] = ("The imvscan crate forbids unsafe code; dependencies contain unsafe and native code "
                          "(per-crate unsafe counts need cargo-geiger, see tools.json).")
        write_json(os.path.join(a.out, "dependencies.json"), dict(hdr, kind="dependencies", configs={
            k: {x: d[x] for x in d if x != "features"} for k, d in deps.items()}))
        write_json(os.path.join(a.out, "features.json"), dict(hdr, kind="features", configs={
            k: {"root_features": d["root_features"], "features": d["features"]} for k, d in deps.items()}))
    write_json(os.path.join(a.out, "unsafe.json"), unsafe)
    write_json(os.path.join(a.out, "tools.json"), dict(hdr, kind="tools", tools=tools))
    base = make_baseline(root, deps, sites, modules, inv)
    write_json(os.path.join(a.out, "baseline.json"), base)
    diff = None
    if a.baseline and os.path.exists(a.baseline):
        with open(a.baseline, encoding="utf-8") as fh:
            diff = diff_baselines(json.load(fh), base)
        write_json(os.path.join(a.out, "diff.json"), diff)
    if a.write_baseline:
        os.makedirs(os.path.dirname(a.write_baseline) or ".", exist_ok=True)
        write_json(a.write_baseline, base)
    with open(os.path.join(a.out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(summary_md(inv, deps, sites, modules, tools, diff))
    print(f"project-health: reports in {a.out} (invariants {len(inv['results']) - len(inv['failed'])}/{len(inv['results'])} pass"
          + (f"; diff vs baseline: {'identical' if diff['identical'] else ', '.join(sorted(diff['changes']))}" if diff else "") + ")")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="project-health.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    root_default = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    allow_default = os.path.join(root_default, "docs", "architecture", "architecture-allowlist.toml")
    c = sub.add_parser("check")
    c.add_argument("--root", default=root_default)
    c.add_argument("--allowlist", default=allow_default)
    c.add_argument("--json")
    g = sub.add_parser("generate")
    g.add_argument("--root", default=root_default)
    g.add_argument("--allowlist", default=allow_default)
    g.add_argument("--out", default=os.path.join(root_default, "target", "project-health"))
    g.add_argument("--baseline")
    g.add_argument("--write-baseline")
    g.add_argument("--cargo", default=os.environ.get("CARGO", "cargo"))
    g.add_argument("--no-cargo", action="store_true")
    g.add_argument("--with-tools", action="store_true", help="also run installed advanced tools (machete, audit)")
    st = sub.add_parser("self-test")
    st.add_argument("--root", default=root_default)
    st.add_argument("--allowlist", default=allow_default)
    d = sub.add_parser("diff")
    d.add_argument("base")
    d.add_argument("new")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        rep = run_check(a.root, a.allowlist)
        print_check(rep)
        if a.json:
            write_json(a.json, rep)
        return 1 if rep["failed"] else 0
    if a.cmd == "generate":
        return run_generate(a)
    if a.cmd == "self-test":
        return run_self_test(a.root, a.allowlist)
    with open(a.base, encoding="utf-8") as fh:
        base = json.load(fh)
    with open(a.new, encoding="utf-8") as fh:
        new = json.load(fh)
    rep = diff_baselines(base, new)
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0 if rep["identical"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
