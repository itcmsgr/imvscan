#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Portable archive lifecycle: run from the root, empty environment, signatures, schema refusal, confinement
# Implements: ADR-019, ADR-042
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — portable archive lifecycle cases
# =============================================================================
# Portable tar.gz lifecycle (unprivileged): checksum, extract, run from the archive root,
# empty environment, synthetic signature lifecycle, health, binary-level refusal of a newer
# database schema, replace-in-place upgrade keeping etc/ and var/, and no write outside the root.
#
#   portable.sh --artifacts DIR
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=portable
ART=${2:-}
if [ "${1:-}" != --artifacts ] || [ ! -d "$ART" ]; then echo "usage: portable.sh --artifacts DIR" >&2; exit 2; fi
ART=$(cd "$ART" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-portable.XXXXXX")
trap 'chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT INT TERM
export LC_ALL=C

TGZ=
for f in "$ART"/imvscan-*-x86_64-linux-musl.tar.gz; do [ -f "$f" ] && TGZ=$f; done
t_case extract
if [ -z "$TGZ" ]; then t_precond "no portable archive in $ART"; t_summary; exit $?; fi
top=$(basename "$TGZ" .tar.gz)
rc=0; (cd "$ART" && grep " $top.tar.gz\$" SHA256SUMS | sha256sum -c --quiet) > "$W/sum" 2>&1 || rc=$?
check_rc "archive verifies against SHA256SUMS" 0 "$rc"
mkdir -p "$W/home" "$W/x"
tar -xzf "$TGZ" -C "$W/x"
P=$W/x/$top
B=$P/usr/bin/imvscan
check "extracted program present" [ -x "$B" ]
: > "$W/marker"
sleep 1
# Every command runs with an empty environment except HOME pointing at an empty directory, so a
# write outside the root would be visible below $W/home.
# `imv` is a wrapper script on PATH (not a shell function) so `timeout` can run it.
mkdir -p "$W/bin"
printf '#!/bin/sh\nexec env -i HOME=%s %s --root %s "$@"\n' "'$W/home'" "'$B'" "'$P'" > "$W/bin/imv"
chmod 0755 "$W/bin/imv"
PATH=$W/bin:$PATH

t_case run-from-root
rc=0; run_to "$W/v" 30 imv version --json || rc=$?
check_rc "version" 0 "$rc"
check "static musl build" file_has "$W/v" '"libc": "musl"'
rc=0; run_to "$W/p" 30 imv paths || rc=$?
check "paths resolve below the root in portable mode" sh -c "[ $rc -eq 0 ] && grep -q '\"mode\": \"portable\"' '$W/p' && ! grep -q '\"/etc/imvscan' '$W/p'"
rc=0; run_to "$W/cv" 30 imv config validate || rc=$?
check_rc "shipped configuration validates" 0 "$rc"
rc=0; run_to "$W/d" 60 imv doctor || rc=$?
check_rc "doctor: nothing is broken on a fresh tree" 0 "$rc"
check "doctor asks for the first scan and shows no FAIL" sh -c "grep -a -q '^Doctor     : INITIALIZATION REQUIRED' '$W/d' && grep -a -q '^Next step  : imvscan scan ' '$W/d' && ! grep -a -q '^\[FAIL' '$W/d'"
rc=0; run_to "$W/st" 120 imv selftest || rc=$?
check_rc "selftest passes on a fresh tree, without root" 0 "$rc"
check "selftest: the rules are not prepared yet" file_has "$W/st" 'NOT PREPARED YET'
check "selftest wrote no application state" [ ! -e "$P/var/lib/imvscan/db/state.sqlite" ]
mkdir -p "$W/day0"
# shellcheck disable=SC2016  # PHP, not shell
printf '<?php eval(gzinflate(base64_decode($_POST["x"]))); ?>\n' > "$W/day0/shell.php"
rc=0; run_to "$W/day0.json" 120 imv scan --all --format json "$W/day0" || rc=$?
check_rc "first scan of a fresh tree: bundled rules prepared, detection reported" 1 "$rc"
check "the match names the rule author" file_has "$W/day0.json" '"author": "'
rc=0; run_to "$W/d2" 60 imv doctor || rc=$?
check_rc "doctor: ready after the first scan" 0 "$rc"
for c in status "report health" "db info" "feeds list"; do
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    { rc=0; run_to "$W/e" 30 env -i "$B" --root "$P" $c || rc=$?; }
    check "env -i imvscan $c: no environment dependency (exit $rc)" sh -c "[ $rc -ne 2 ] && ! grep -a -q -e 'HOME is not set' -e panicked '$W/e'"
done
rc=0; run_to "$W/e" 30 env -i IMVSCAN_ROOT="$P" "$B" paths || rc=$?
check "IMVSCAN_ROOT selects the same root" sh -c "[ $rc -eq 0 ] && grep -q '\"mode\": \"portable\"' '$W/e'"

t_case signatures
RD=$P/etc/imvscan/rules.d
# shellcheck disable=SC2016  # YARA syntax
printf 'rule pkgtest_p { strings: $a = "IMVSCAN-PKGTEST-PORTABLE" condition: $a }\n' > "$RD/pkgtest-p.yar"
rc=0; run_to "$W/c1" 60 imv signatures compile || rc=$?
check_rc "compile from a synthetic local rule" 0 "$rc"
G1=$(sed -n 's/.*"generation": "\([0-9]*\)".*/\1/p' "$W/c1")
# shellcheck disable=SC2016  # literal text, not a shell expansion
printf 'rule pkgtest_q { strings: $a = "IMVSCAN-PKGTEST-PORTABLE-Q" condition: $a }\n' > "$RD/pkgtest-q.yar"
rc=0; run_to "$W/c2" 60 imv signatures compile || rc=$?
check_rc "compile a second generation" 0 "$rc"
mkdir -p "$W/scan"
echo IMVSCAN-PKGTEST-PORTABLE > "$W/scan/hit"
rc=0; run_to "$W/s" 60 imv scan --format json "$W/scan" || rc=$?
check_rc "scan detects the synthetic marker" 1 "$rc"
rc=0; run_to "$W/rb" 30 imv signatures rollback || rc=$?
check_rc "rollback" 0 "$rc"
check "rollback returned to the first generation" file_has "$W/rb" "\"$G1\""
rc=0; run_to "$W/vf" 30 imv signatures verify "$G1" || rc=$?
check_rc "first generation verifies" 0 "$rc"
rc=0; run_to "$W/h" 60 imv report health || rc=$?
check_rc "report health OK after the lifecycle" 0 "$rc"
rc=0; run_to "$W/dc" 60 imv db check || rc=$?
check_rc "db check OK" 0 "$rc"

t_case newer-schema-refused
DBF=$P/var/lib/imvscan/db/state.sqlite
cp -p "$DBF" "$W/db.save"
sch=$(od -An -j60 -N4 -tu1 "$DBF" | awk '{print $1*16777216+$2*65536+$3*256+$4}')
printf '%b' "\\000\\000\\000\\$(printf '%03o' $((sch + 1)))" | dd of="$DBF" bs=1 seek=60 count=4 conv=notrunc 2>/dev/null
s0=$(sha256sum < "$DBF")
for c in "db info" "scan --format json $W/scan" "report health" "db migrate"; do
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    { rc=0; run_to "$W/n" 60 imv $c || rc=$?; }
    check "'$c' refuses a newer schema with a clear message (exit $rc)" sh -c "[ $rc -eq 3 ] && grep -a -q 'newer' '$W/n'"
done
# `status` is informational (exit 0) but must report the newer schema as unusable, never "no database".
rc=0; run_to "$W/st" 60 imv status || rc=$?
check "'status' reports the newer schema as UNSUPPORTED_NEWER (exit $rc)" sh -c "[ $rc -eq 0 ] && grep -a -q 'UNSUPPORTED_NEWER' '$W/st' && grep -a -q 'newer' '$W/st'"
check "database untouched by the refusals" [ "$(sha256sum < "$DBF")" = "$s0" ]
cp -p "$W/db.save" "$DBF"

t_case upgrade-in-place
snapsum() { find "$P/etc" "$P/var" -type f -exec sha256sum {} + | sort; }
snapsum > "$W/s0"
mkdir -p "$W/y"
tar -xzf "$TGZ" -C "$W/y"
rm -rf "${P:?}/usr"
cp -a "$W/y/$top/usr" "$P/usr"
snapsum > "$W/s1"
check "replacing usr/ keeps configuration, signatures and data" cmp -s "$W/s0" "$W/s1"
rc=0; run_to "$W/h2" 60 imv report health || rc=$?
check_rc "report health OK after the swap" 0 "$rc"

t_case confinement
out=$(find "$W/x" -newer "$W/marker" ! -path "$P" ! -path "$P/*" 2>/dev/null)
check "nothing written beside the root${out:+: $out}" [ -z "$out" ]
check "HOME stayed empty (no user-mode or cache files)" [ -z "$(ls -A "$W/home")" ]

t_summary