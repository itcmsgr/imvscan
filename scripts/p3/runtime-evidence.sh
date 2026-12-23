#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Runtime syscall evidence: strace -f over representative commands of a release binary on synthetic rules and files, plus /proc maps sampling during a YARA scan
# Implements: R44, ADR-027
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp,output"
#
# Assisted-by: Claude Code (Anthropic) — strace evidence driver and synthetic rule set
# =============================================================================
# Runtime syscall evidence for a release binary (P3, R44): strace -f over representative
# commands on synthetic rules and files, then scripts/p3/runtime_evidence_check.py asserts
# no network, no child processes, no writes outside the portable root and the output file,
# no W+X or executable anonymous mappings, and read-only opens under the scan root.
# Usage: scripts/p3/runtime-evidence.sh BIN OUTDIR [MDFILE]
#   OUTDIR receives runtime-evidence.json and the raw strace logs (strace/*.log).
#   MDFILE (optional) receives the rendered Markdown report.
# Exit status: 0 = all assertions hold, 1 = a violation, 2 = usage or environment error.
set -eu
unset CDPATH
BIN=${1:?usage: runtime-evidence.sh BIN OUTDIR [MDFILE]}
OUT=${2:?usage: runtime-evidence.sh BIN OUTDIR [MDFILE]}
MD=${3:-}
command -v strace >/dev/null || { echo "runtime-evidence: strace not installed" >&2; exit 2; }
[ -x "$BIN" ] || { echo "runtime-evidence: $BIN is not executable" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
mkdir -p "$OUT/strace"
OUT=$(cd "$OUT" && pwd)
rm -f "$OUT"/strace/*.log "$OUT"/strace/*.maps "$OUT/commands.tsv"

W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-rtev.XXXXXX")
trap 'chmod -R u+rwx "$W" 2>/dev/null; rm -rf "$W"' EXIT
W=$(cd "$W" && pwd -P)
R="$W/root"        # portable root (all application state)
T="$W/scanroot"    # scan root (must only ever be read)
O="$W/out"         # explicit output file directory
mkdir -p "$R/etc/imvscan/rules.d" "$T/web/sub" "$T/home" "$O"

# --- synthetic rules and files (no live malware) --------------------------------------------
printf 'IMVSCAN-RTEV-HASH-TARGET\n' > "$T/home/hash-target.bin"
md5=$(md5sum "$T/home/hash-target.bin" | cut -d' ' -f1)
size=$(wc -c < "$T/home/hash-target.bin" | tr -d ' ')
printf '%s:%s:Rtev.Hash.Target\n' "$md5" "$size" > "$R/etc/imvscan/rules.d/local.hdb"
printf 'Rtev.Body.Marker:0:*:%s\n' "$(printf 'IMVSCAN-RTEV-MARKER' | od -An -tx1 | tr -d ' \n')" > "$R/etc/imvscan/rules.d/local.ndb"
# shellcheck disable=SC2016 # literal YARA string variables, not shell expansions
printf 'rule Rtev_Yara_Eval { strings: $a = "eval(base64_decode(" condition: $a }\nrule Rtev_Yara_Hex { strings: $h = { 49 4D 56 53 [2-6] 52 54 45 56 } condition: $h and filesize < 1MB }\n' > "$R/etc/imvscan/rules.d/local.yar"
printf 'schema_version = 1\n[scan]\nworkers = 2\n[metrics]\nenabled = true\n' > "$R/etc/imvscan/imvscan.toml"
printf '<?php eval(base64_decode("aGVsbG8=")); ?>\n' > "$T/web/shell.php"
printf 'data IMVSCAN-RTEV-MARKER data\n' > "$T/home/payload.bin"
printf 'IMVS--RTEV\n' > "$T/web/sub/hexrule.txt"
i=0
while [ $i -lt 3000 ]; do printf 'clean synthetic file %s\n' $i > "$T/web/sub/clean-$i.txt"; i=$((i + 1)); done

# --- traced commands --------------------------------------------------------------------------
TRACE='trace=%network,%process,%memory,%file,%desc'
n=0
run() {
    name=$1; shift
    n=$((n + 1))
    log="$OUT/strace/$(printf '%02d' $n)-$name.log"
    rc=0
    (cd "$W" && strace -f -qq -y -s 256 -e "$TRACE" -o "$log" "$BIN" --root "$R" "$@" > "$W/stdout.$n" 2>&1) || rc=$?
    printf '%s\t%s\t%s\t%s\n' "$name" "$rc" "$(basename "$log")" "$*" >> "$OUT/commands.tsv"
}

run signatures-compile signatures compile
run scan-yara-hash-ndb scan --all --format json --output "$O/scan.json" "$T"
run scan-warm-cache scan --format human "$T"
run report-latest report latest
run report-detections report detections --json
run metrics-publish metrics publish
run db-check db check
run doctor doctor
run version version --json

cp "$O/scan.json" "$OUT/scan.json" 2>/dev/null || : > "$OUT/scan.json"

# --- /proc/<pid>/maps sampling during a YARA scan (W+X and executable anonymous mappings) --
maps="$OUT/strace/maps-during-scan.maps"
: > "$maps"
(cd "$W" && exec "$BIN" --root "$R" scan --all --format json "$T" > "$W/maps-scan.out" 2>&1) &
pid=$!
samples=0
while kill -0 "$pid" 2>/dev/null; do
    if cat "/proc/$pid/maps" >> "$maps" 2>/dev/null; then samples=$((samples + 1)); fi
done
wait "$pid" || true
printf '%s\n' "$samples" > "$OUT/strace/maps-samples.txt"

python3 -I "$HERE/runtime_evidence_check.py" --work "$W" --root "$R" --scan-root "$T" \
    --output-file "$O/scan.json" --bin "$BIN" --outdir "$OUT" --maps "$maps" --maps-samples "$samples" \
    ${MD:+--md "$MD"}
