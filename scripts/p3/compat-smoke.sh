#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Portable smoke test of one artifact on a target host: version, help, synthetic portable-mode scan with expected detections, doctor; JSON result
# Implements: ADR-047
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — host smoke test with synthetic rules
# =============================================================================
# Portable smoke test of one imvscan artifact on a target host (ADR-047 runtime evidence):
# version, help --json, signatures compile and a synthetic scan in portable mode (hash, NDB and
# YARA rules; expected detections), doctor. Needs only POSIX sh and coreutils on the host;
# writes only below its own temporary directory, which it removes.
# Usage: compat-smoke.sh BIN   -> one JSON object on stdout; exit 0 = pass, 1 = fail
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
BIN=${1:?usage: compat-smoke.sh BIN}
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-smoke.XXXXXX") || exit 2
trap 'chmod -R u+rwx "$W" 2>/dev/null; rm -rf "$W"' EXIT
R=$W/root
T=$W/tree
mkdir -p "$R/etc/imvscan/rules.d" "$T/a" "$T/b"
printf 'IMVSCAN-SMOKE-HASH\n' > "$T/a/hash.bin"
md5=$(md5sum "$T/a/hash.bin" | cut -d' ' -f1)
printf '%s:%s:Smoke.Hash\n' "$md5" "$(wc -c < "$T/a/hash.bin" | tr -d ' ')" > "$R/etc/imvscan/rules.d/s.hdb"
printf 'Smoke.Body:0:*:%s\n' "$(printf 'IMVSCAN-SMOKE-BODY' | od -An -tx1 | tr -d ' \n')" > "$R/etc/imvscan/rules.d/s.ndb"
# shellcheck disable=SC2016 # literal YARA string variable, not a shell expansion
printf 'rule Smoke_Yara { strings: $a = "IMVSCAN-SMOKE-YARA" condition: $a }\n' > "$R/etc/imvscan/rules.d/s.yar"
printf 'x IMVSCAN-SMOKE-BODY x\n' > "$T/b/body.txt"
printf 'y IMVSCAN-SMOKE-YARA y\n' > "$T/b/yara.txt"
printf 'clean\n' > "$T/b/clean.txt"

res=""
pass=1
step() {  # name expected-exit-codes command...
    name=$1; ok=$2; shift 2
    "$@" > "$W/$name.out" 2>&1
    rc=$?
    case " $ok " in *" $rc "*) r=pass ;; *) r=fail; pass=0 ;; esac
    res="$res{\"step\":\"$name\",\"exit\":$rc,\"result\":\"$r\"},"
}
step version "0" "$BIN" version --json
step help-json "0" "$BIN" help --json
step signatures-compile "0" "$BIN" --root "$R" signatures compile
step scan "0 1" "$BIN" --root "$R" scan --all --format json "$T"
step doctor "0 1" "$BIN" --root "$R" doctor
# Expected detections: each of the three synthetic rules (hash, NDB body, YARA).
det=0
for s in Smoke.Hash Smoke.Body Smoke_Yara; do
    grep -q "$s" "$W/scan.out" && det=$((det + 1))
done
[ "$det" -eq 3 ] || pass=0
ver=$(tr -d '\n' < "$W/version.out" | sed 's/"/\\"/g' | cut -c1-300)
# shellcheck disable=SC1091 # host file, read at run time
os=$( (. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-unknown}") )
libc=$(ldd --version 2>&1 | head -n1 | sed 's/"/\\"/g')
printf '{"host":"%s","os":"%s","kernel":"%s","arch":"%s","libc":"%s","detections_expected":3,"detections_found":%s,"steps":[%s],"version_output":"%s","result":"%s"}\n' \
    "$(hostname)" "$os" "$(uname -r)" "$(uname -m)" "$libc" "$det" "${res%,}" "$ver" "$([ $pass -eq 1 ] && echo pass || echo fail)"
[ $pass -eq 1 ]
