#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Build one release artifact with zig and cargo-zigbuild and record its linkage evidence (size, file, readelf NEEDED, max GLIBC symbol)
# Implements: ADR-047
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — cross-build and linkage evidence recorder
# =============================================================================
# Build one release artifact with the user-level zig + cargo-zigbuild toolchain and record its
# linkage evidence (ADR-047 BUILDABLE): size, sha256, file(1), readelf -d NEEDED/interpreter,
# max GLIBC symbol version (objdump -T). Run on the build host from the source tree.
# Usage: scripts/p3/compat-build.sh ZIGTARGET OUTJSON
#   A copy of the artifact is kept beside OUTJSON as imvscan-ZIGTARGET.
#   ZIGTARGET e.g. x86_64-unknown-linux-gnu.2.28, x86_64-unknown-linux-musl, aarch64-unknown-linux-gnu.2.28
# Exit status: 0 = built and recorded, 1 = build failed (a failure record is still written).
set -eu
ZT=${1:?usage: compat-build.sh ZIGTARGET OUTJSON}
OUTJSON=${2:?usage: compat-build.sh ZIGTARGET OUTJSON}
TRIPLE=${ZT%%.[0-9]*}
FLOOR=${ZT#"$TRIPLE"}
FLOOR=${FLOOR#.}
TD=${CARGO_TARGET_DIR:-target}/zig
LOG=$(mktemp "${TMPDIR:-/tmp}/imvscan-compat-build.XXXXXX")
trap 'rm -f "$LOG"' EXIT
rc=0
cargo zigbuild --release --locked --target "$ZT" --target-dir "$TD" > "$LOG" 2>&1 || rc=$?
BIN=$TD/$TRIPLE/release/imvscan
TREE=$(scripts/ci/tree-id.sh 2>/dev/null || echo unknown)
if [ $rc -ne 0 ] || [ ! -f "$BIN" ]; then
    python3 -I - "$OUTJSON" "$ZT" "$TRIPLE" "$FLOOR" "$TREE" "$LOG" <<'EOF'
import json, sys
out, zt, triple, floor, tree, log = sys.argv[1:]
tail = open(log, encoding="utf-8", errors="replace").read().splitlines()[-25:]
json.dump({"zig_target": zt, "target": triple, "libc_floor": floor or None, "tree_id": tree,
           "result": "fail", "log_tail": tail}, open(out, "w"), indent=2)
EOF
    tail -25 "$LOG"
    exit 1
fi
# Keep a copy per zig target (gnu floors share one cargo output path).
cp "$BIN" "$(dirname "$OUTJSON")/imvscan-$ZT"
python3 -I - "$OUTJSON" "$ZT" "$TRIPLE" "$FLOOR" "$TREE" "$BIN" <<'EOF'
import hashlib, json, re, subprocess, sys
out, zt, triple, floor, tree, b = sys.argv[1:]
def run(*c):
    return subprocess.run(c, capture_output=True, text=True, check=False).stdout
data = open(b, "rb").read()
dyn = run("readelf", "-d", b)
needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dyn)
interp = re.search(r"Requesting program interpreter: ([^\]]+)\]", run("readelf", "-l", b))
vers = sorted({tuple(int(x) for x in v.split(".")) for v in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", run("objdump", "-T", b))})
fileout = run("file", "-b", b).strip()
static = not needed and interp is None
rec = {
    "zig_target": zt, "target": triple, "libc_floor": floor or None, "tree_id": tree, "result": "pass",
    "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "file": fileout,
    "needed": needed, "interpreter": interp.group(1) if interp else None,
    "linkage": "static" + (" (static-pie)" if "static-pie" in fileout else "") if static else "dynamic: " + ", ".join(needed),
    "max_glibc": "GLIBC_" + ".".join(map(str, vers[-1])) if vers else None,
    "rustc": run("rustc", "-V").strip(), "zig": run("zig", "version").strip(),
    "cargo_zigbuild": run("cargo-zigbuild", "--version").strip(),
}
json.dump(rec, open(out, "w"), indent=2)
print(json.dumps({k: rec[k] for k in ("zig_target", "size", "linkage", "max_glibc")}))
EOF
