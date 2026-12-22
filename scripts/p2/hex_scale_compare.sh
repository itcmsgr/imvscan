#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Run the P1 scale rule sets against two binaries and record throughput and memory
# Implements: R38
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp,output"
#
# Assisted-by: Claude Code (Anthropic) — scale comparison script
# =============================================================================
# Before/after scale runs for the HEX investigation (synthetic; same rule sets as P1 via scale.py seeds).
# Usage: hex_scale_compare.sh REF_BIN NEW_BIN CORPUS WORK OUT.jsonl
set -eu
REF=$1 NEW=$2 CORPUS=$3 WORK=$4 OUT=$5
run() { # label bin kind n workers
    python3 -I scripts/p1/scale.py run "$2" "$WORK/$1-$3-$4" "$CORPUS" "$3" "$4" --workers "$5" --runs 1 --timeout 3000 \
        | python3 -I -c "import json,sys; d=json.loads(sys.stdin.read()); d['label']='$1'; d['workers']=$5; print(json.dumps(d))" >> "$OUT"
    rm -rf "$WORK/$1-$3-$4"
}
for n in 100000 500000 1000000; do run new "$NEW" hex $n 8; done
run new "$NEW" mixed 1000000 8
run ref "$REF" hex 1000000 8
for n in 100000 1000000; do run new "$NEW" hex $n 1; run ref "$REF" hex $n 1; done
echo "done" >> "$OUT.done"
