#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Bounded parallel cargo-fuzz campaign over every fuzz target with an execs/coverage/artifact summary
# Implements: SEC-009
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="build-host,tmp"
#
# Assisted-by: Claude Code (Anthropic) — fuzz campaign runner
# =============================================================================
# Bounded cargo-fuzz campaign (scheduled/manual; never one of the required CI jobs).
#
# usage: scripts/p3/fuzz.sh [TIME_S] [JOBS_PER_TARGET] [TARGET...]
#   TIME_S            seconds per target (default 600)
#   JOBS_PER_TARGET   libFuzzer -fork workers per target (default 2); all targets run in parallel,
#                     so total cores = JOBS_PER_TARGET x number of targets (keep it <= 16 on build-host)
#   TARGET            default: every target in fuzz/Cargo.toml
# env: FUZZ_WORK (default fuzz/work-local: corpora, artifacts, logs; never committed),
#      FUZZ_TOOLCHAIN (default nightly; product builds stay on rust-toolchain.toml).
# Crashes, timeouts and OOMs are kept going (-ignore_*) so one run collects every artifact;
# the summary lists execs, coverage (cov/ft) and artifact counts per target. Exit 1 if any
# target produced an artifact.
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
TIME_S=${1:-600}
JOBS=${2:-2}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] && shift
TC=${FUZZ_TOOLCHAIN:-nightly}
WORK=${FUZZ_WORK:-$PWD/fuzz/work-local}
TARGETS=${*:-$(sed -n 's/^name = "\([a-z_]*\)"$/\1/p' fuzz/Cargo.toml | grep -v '^imvscan-fuzz$')}
TRIPLE=$(rustc +"$TC" -vV | sed -n 's/^host: //p')
(cd fuzz && cargo +"$TC" fuzz build -O)
BIN=${CARGO_TARGET_DIR:-fuzz/target}/$TRIPLE/release
mkdir -p "$WORK/logs"
rm -rf -- "$WORK/tmp"
for t in $TARGETS; do
    mkdir -p "$WORK/corpus/$t" "$WORK/artifacts/$t" "$WORK/tmp/$t"
    TMPDIR="$WORK/tmp/$t" "$BIN/$t" "$WORK/corpus/$t" "fuzz/seeds/$t" \
        -max_total_time="$TIME_S" -fork="$JOBS" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
        -timeout=10 -rss_limit_mb=2048 -max_len=16384 -artifact_prefix="$WORK/artifacts/$t/" \
        > "$WORK/logs/$t.log" 2>&1 &
done
wait
rm -rf -- "$WORK/tmp"
rc=0
printf '%-14s %12s %8s %8s %8s %10s\n' target execs cov ft corpus artifacts
for t in $TARGETS; do
    last=$(grep -E '^#[0-9]+: cov:' "$WORK/logs/$t.log" | tail -n 1 || true)
    execs=$(printf '%s' "$last" | sed -n 's/^#\([0-9]*\):.*/\1/p')
    cov=$(printf '%s' "$last" | sed -n 's/.* cov: \([0-9]*\).*/\1/p')
    ft=$(printf '%s' "$last" | sed -n 's/.* ft: \([0-9]*\).*/\1/p')
    corp=$(printf '%s' "$last" | sed -n 's/.* corp: \([0-9]*\).*/\1/p')
    arts=$(find "$WORK/artifacts/$t" -type f | wc -l)
    [ "$arts" -eq 0 ] || rc=1
    printf '%-14s %12s %8s %8s %8s %10s\n' "$t" "${execs:-?}" "${cov:-?}" "${ft:-?}" "${corp:-?}" "$arts"
done
exit $rc
