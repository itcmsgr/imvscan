#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Generate the P2 sample report outputs from synthetic rules and files
# Implements: ADR-044
#
# meta:type="bench-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp,output"
#
# Assisted-by: Claude Code (Anthropic) — sample generation script
# =============================================================================
# Produce the P2 sample outputs (synthetic rules and files only) into OUTDIR.
# Usage: scripts/p2/sample_reports.sh BIN OUTDIR
set -eu
BIN=$1
OUT=$2
W=$(mktemp -d /tmp/imvscan-samples.XXXXXX)
trap 'chmod -R u+rwx "$W"; rm -rf "$W"' EXIT
R="$W/root"
mkdir -p "$OUT" "$R/etc/imvscan/rules.d" "$R/tree/web" "$R/tree/home"
run() { name=$1; shift; "$BIN" --root "$R" "$@" > "$OUT/$name" 2>&1 || true; }

printf 'Sample.Body.Marker:0:*:%s\n' "$(printf 'IMVSCAN-SAMPLE-MARKER' | od -An -tx1 | tr -d ' \n')" > "$R/etc/imvscan/rules.d/local.ndb"
# shellcheck disable=SC2016 # literal YARA string variable, not a shell expansion
printf 'rule Sample_Yara_Eval { strings: $a = "eval(base64_decode(" condition: $a }\n' > "$R/etc/imvscan/rules.d/local.yar"
printf 'clean page\n' > "$R/tree/web/index.html"
printf '<?php eval(base64_decode("aGVsbG8=")); ?>\n' > "$R/tree/web/shell.php"
printf 'data IMVSCAN-SAMPLE-MARKER data\n' > "$R/tree/home/payload.bin"
printf 'notes\n' > "$R/tree/home/notes.txt"
printf 'schema_version = 1\n[scan]\nworkers = 2\n' > "$R/etc/imvscan/imvscan.toml"

run 01-signatures-compile.json signatures compile
run 02-scan-detected.json scan --format json --all "$R/tree"
run 03-scan-human-warm-cache.txt scan --format human "$R/tree"
run 04-report-latest.txt report latest
run 05-report-list.txt report list
run 06-report-detections.json report detections --json
run 07-report-coverage.txt report coverage
run 08-report-performance.txt report performance
run 09-report-feeds.txt report feeds
run 10-report-health.json report health --json

chmod 000 "$R/tree/home/notes.txt"
rm "$R/tree/web/shell.php" "$R/tree/home/payload.bin"
run 11-scan-incomplete-human.txt scan --format human "$R/tree"
run 12-report-coverage-incomplete.json report coverage --json
run 13-report-latest-incomplete.txt report latest
chmod 644 "$R/tree/home/notes.txt"

run 14-stats.txt stats
run 15-stats.json stats --json
run 16-status.txt status
run 17-doctor.txt doctor
run 18-metrics.prom metrics show --format prometheus
run 19-metrics.openmetrics metrics show --format openmetrics
run 20-metrics.json metrics show --format json
run 21-metrics-validate.json metrics validate
run 22-db-info.json db info
run 23-db-check.json db check
run 24-config-show.json config show
run 25-signatures-history.json signatures history
run 26-version.json version --json
run 27-license.json license show
run 28-help-tree.json help --json
"$BIN" completion bash | head -20 > "$OUT/29-completion-bash-head.txt"
# Neutralise the temporary path so the samples are reproducible text.
for f in "$OUT"/*; do sed -i "s#$W#/tmp/imvscan-samples#g" "$f"; done
echo "samples written to $OUT"
