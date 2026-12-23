#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Refuses a predictable name in a shared temporary directory in Rust and Python files
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — gate for temporary names, with self-test
# =============================================================================
"""check-temp-names.py FILE... | self-test   (docs/development/VALIDATION.md, section "Temporary directories in tests")

Rust and Python files. A name below a temporary directory that all users share, built from a fixed text or
a process id, can be taken first by another local user. Refused:

  T1  Rust: env::temp_dir or TMPDIR outside the test helper (tests/support/private_dir.rs);
  T2  Rust: a path literal at or below /tmp, /var/tmp or /dev/shm, except as the base of PrivateDir::new_in;
  T3  Python: tempfile.mktemp, tempfile.gettempdir, TMPDIR, or a path literal at or below those directories.

Shell scripts: rule S5 of check-shell-rules.py.
Exit: 0 pass, 1 violation, 2 no file of one of the languages, helper missing, or a file is not readable.
"""
import ast
import re
import sys

HELPER = "tests/support/private_dir.rs"
SHARED = r"(?:/tmp|/var/tmp|/dev/shm)(?=/|$)"
RUST_API = re.compile(r'\btemp_dir\b|"TMPDIR"')
RUST_PATH = re.compile(r'(?<!PrivateDir::new_in\(Path::new\()"(?:/tmp|/var/tmp|/dev/shm)(?=[/"])')


def rust(name, text):
    bad = []
    for i, l in enumerate(text.splitlines(), 1):
        if l.lstrip().startswith("//"):
            continue
        if RUST_API.search(l):
            bad.append(f"{name}:{i}: T1 shared temporary directory used directly; use PrivateDir")
        if RUST_PATH.search(l):
            bad.append(f"{name}:{i}: T2 fixed path in a shared temporary directory; use PrivateDir")
    return bad


def python(name, text):
    bad = []
    for n in ast.walk(ast.parse(text, name)):
        api = getattr(n, "attr", None) or (n.name if isinstance(n, ast.alias) else None)
        if api in ("mktemp", "gettempdir", "gettempdirb"):
            bad.append(f"{name}:{n.lineno}: T3 {api}: use tempfile.TemporaryDirectory or mkdtemp")
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and (n.value == "TMP" + "DIR" or re.match(SHARED, n.value)):
            bad.append(f"{name}:{n.lineno}: T3 fixed path in a shared temporary directory; use tempfile.TemporaryDirectory")
    return bad


def problems(name, text):
    if name == HELPER:
        return []
    return rust(name, text) if name.endswith(".rs") else python(name, text)


def self_test():
    cases = [
        ("helper used", "a.rs", 'let d = PrivateDir::new("x");\n', False),
        ("process id", "a.rs", 'let d = std::env::temp_dir().join(format!("x-{}", std::process::id()));\n', True),
        ("fixed name", "a.rs", 'let d = env::temp_dir().join("x");\n', True),
        ("imported function", "a.rs", "use std::env::temp_dir;\n", True),
        ("environment variable", "a.rs", 'let d = std::env::var("TMPDIR");\n', True),
        ("literal path", "a.rs", 'fs::write("/tmp/x", b"")\n', True),
        ("literal directory", "a.rs", 'let d = Path::new("/dev/shm");\n', True),
        ("literal in format!", "a.rs", 'let d = format!("/var/tmp/x-{}", id());\n', True),
        ("base of the helper", "a.rs", 'let d = PrivateDir::new_in(Path::new("/dev/shm"), "x");\n', False),
        ("comment", "a.rs", "// not std::env::temp_dir()\n", False),
        ("other path", "a.rs", 'let d = Path::new("/tmpfs/x");\n', False),
        ("the helper itself", HELPER, "std::env::temp_dir()\n", False),
        ("another file of that name", "src/private_dir.rs", "std::env::temp_dir()\n", True),
        ("Python private directory", "a.py", "import tempfile\nwith tempfile.TemporaryDirectory() as d:\n    pass\n", False),
        ("Python mktemp", "a.py", "import tempfile\nd = tempfile.mktemp()\n", True),
        ("Python imported mktemp", "a.py", "from tempfile import mktemp\n", True),
        ("Python gettempdir", "a.py", "import tempfile\nd = tempfile.gettempdir()\n", True),
        ("Python literal path", "a.py", "d = '/tmp/x'\n", True),
        ("Python formatted path", "a.py", "d = f'/tmp/x-{pid}'\n", True),
    ]
    fail = [n for n, f, t, want in cases if bool(problems(f, t)) != want]
    print(f"temp-names self-test: FAIL: {', '.join(fail)}" if fail else f"temp-names self-test: OK ({len(cases)} cases)")
    return 1 if fail else 0


def main(a):
    if a == ["self-test"]:
        return self_test()
    if HELPER not in a or not any(p.endswith(".py") for p in a):
        print("temp-names: no Python file or no test helper given; refusing to report a pass")
        return 2
    bad = []
    for p in a:
        with open(p, encoding="utf-8") as fh:
            bad += problems(p, fh.read())
    for b in bad:
        print(f"temp-names: {b}")
    if not bad:
        print(f"temp-names: OK ({len(a)} files)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
