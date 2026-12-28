#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Disk-full lifecycle on a small state file system: failed update keeps the last valid generation
# Implements: SEC-004, SEC-012
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — disk-full cases
# =============================================================================
# Disk-full lifecycle (root, disposable system): /var/lib/imvscan on a small file system that
# fills up. A failed signature update keeps the last valid generation, a scan that cannot record
# fails visibly, the database stays intact, and everything works again once space is freed.
#
#   diskfull.sh --artifacts DIR [--format deb|rpm]
#   diskfull.sh self-test       the rule for a scan on a full disk refuses each wrong end
# Needs /var/lib/imvscan to be a small mounted file system before the package is installed (CI:
# docker --tmpfs; lab VM: this script mounts a tmpfs itself). Otherwise NOT_EXECUTED. Its size: 300 MiB to 1 GiB, because a compile
# with active rules leaves 256 MiB free for others (src/generation/mod.rs, COMPILE_SPARE) and would be refused before the disk is full.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=diskfull
# full_disk_scan RC FILE: judges a scan with a file to detect on a full disk. FILE has its output. Three ends are right: the detection
# with a word about the record (1), the scan put off before it began (2), a record that could not be written (4). Each names the disk.
# Everything else is a failure, above all a clean result, a scan that hangs (124), does not start (126, 127) or crashes (128 and more).
full_disk_scan() {
    case $1 in
        1) file_has "$2" '[Nn]o space|not enough free space|os error 28|not recorded' ;;
        2 | 4) file_has "$2" '[Nn]o space|not enough free space|os error 28' ;;
        *) return 1 ;;
    esac
}
self_test() {
    W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-diskfull.XXXXXX") || return 2
    trap 'rm -rf "$W"' EXIT
    echo 'scan DEFERRED (disk): not enough free space in /x' > "$W/named"
    echo 'something else' > "$W/other"
    for rc in 1 2 4; do
        check "exit $rc that names the disk is right" full_disk_scan "$rc" "$W/named"
        check_not "exit $rc without the reason is refused" full_disk_scan "$rc" "$W/other"
    done
    for rc in 0 3 5 101 124 126 127 134 137 139; do
        check_not "exit $rc is refused, also with the reason" full_disk_scan "$rc" "$W/named"
    done
    t_summary
}
[ "${1:-}" != self-test ] || { self_test; exit $?; }
ART='' FMT=''
while [ $# -gt 0 ]; do
    case $1 in
        --artifacts) ART=$2; shift ;;
        --format) FMT=$2; shift ;;
        *) echo "diskfull.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
[ -d "$ART" ] || { echo "usage: diskfull.sh --artifacts DIR [--format deb|rpm]" >&2; exit 2; }
ART=$(cd "$ART" && pwd)
[ -n "$FMT" ] || { if [ -f /etc/debian_version ]; then FMT=deb; else FMT=rpm; fi; }
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-diskfull.XXXXXX")
mounted=0
cleanup() { [ "$mounted" -eq 1 ] && umount /var/lib/imvscan 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT INT TERM
export LC_ALL=C
V=/var/lib/imvscan

t_case setup
if [ "$(id -u)" -ne 0 ]; then t_notexec_required "needs root on a disposable system"; t_summary; exit $?; fi
PKG=
for f in "$ART"/imvscan_*_amd64.deb "$ART"/imvscan-*.x86_64.rpm; do
    case $FMT:$f in deb:*.deb | rpm:*.rpm) [ -f "$f" ] && PKG=$f ;; esac
done
[ -n "$PKG" ] || { t_precond "no $FMT package in $ART"; t_summary; exit $?; }
if ! mountpoint -q "$V" 2>/dev/null; then
    if [ -e "$V" ]; then t_precond "$V exists and is not a mount point"; t_summary; exit $?; fi
    mkdir -m 0750 "$V"
    if mount -t tmpfs -o size=400m,mode=0750 imvscan-diskfull "$V" 2>/dev/null; then mounted=1
    else rmdir "$V"; t_notexec_required "cannot mount a small file system here (container without --tmpfs)"; t_summary; exit $?; fi
fi
size=$(df -Pk "$V" | awk 'NR==2 {print $2}')
check "$V is a small file system (${size} KiB)" [ "$size" -ge 307200 -a "$size" -le 1048576 ]
rc=0
if [ "$FMT" = deb ]; then dpkg -i "$PKG" > "$W/i" 2>&1 || rc=$?; else rpm -Uvh "$PKG" > "$W/i" 2>&1 || rc=$?; fi
check_rc "install with state on the small file system" 0 "$rc"
check "state directories created on it" [ -d "$V/db" -a -d "$V/signatures" ]

t_case disk-full
# shellcheck disable=SC2016  # YARA syntax
printf 'rule pkgtest_df_a { strings: $a = "IMVSCAN-PKGTEST-DF-A" condition: $a }\n' > /etc/imvscan/rules.d/pkgtest-df-a.yar
rc=0; run_to "$W/c1" 120 imvscan signatures compile || rc=$?
check_rc "compile generation A" 0 "$rc"
[ "$rc" -eq 0 ] || tail -n 3 "$W/c1"
GA=$(sed -n 's/.*"generation": "\([0-9]*\)".*/\1/p' "$W/c1")
mkdir -p "$W/scan"; echo IMVSCAN-PKGTEST-DF-A > "$W/scan/hit"
rc=0; run_to "$W/s1" 120 imvscan scan --format json "$W/scan" || rc=$?
check_rc "scan with space available" 1 "$rc"
dd if=/dev/zero of="$V/pkgtest-filler" bs=64k > /dev/null 2>&1 || true
avail=$(df -Pk "$V" | awk 'NR==2 {print $4}')
check "file system full (avail ${avail} KiB)" [ "$avail" -le 64 ]
awk 'BEGIN { for (i = 0; i < 20000; i++) printf "rule df_%d { strings: $a = \"IMVSCAN-PKGTEST-DF-BULK-%08d-PADDING\" condition: $a }\n", i, i }' > /etc/imvscan/rules.d/pkgtest-df-bulk.yar
rc=0; run_to "$W/c2" 180 imvscan signatures compile || rc=$?
check "signature update fails on a full disk with a documented code (exit $rc)" [ "$rc" -ge 2 -a "$rc" -le 4 ]
check "the failure names the cause" file_has "$W/c2" '[Nn]o space|not enough free space|ENOSPC|os error 28|quota'
cur=$(imvscan signatures status | sed -n 's/.*"current": "\([0-9]*\)".*/\1/p')
check "last valid generation still current ($cur)" [ "$cur" = "$GA" ]
rc=0; run_to "$W/v" 60 imvscan signatures verify "$GA" || rc=$?
check_rc "it still verifies" 0 "$rc"
avail=$(df -Pk "$V" | awk 'NR==2 {print $4}')
check "file system still full before the scan (avail ${avail} KiB)" [ "$avail" -le 64 ]
rc=0; run_to "$W/s2" 120 imvscan scan --format json "$W/scan" || rc=$?
check "scan on a full disk ends as documented and names the disk (exit $rc): $(tail -n2 "$W/s2" | tr '\n' ' ' | cut -c1-160)" full_disk_scan "$rc" "$W/s2"
rc=0; run_to "$W/dc" 60 imvscan db check || rc=$?
check_rc "database intact on a full disk" 0 "$rc"
rm -f "$V/pkgtest-filler" /etc/imvscan/rules.d/pkgtest-df-bulk.yar

t_case recovery
rc=0; run_to "$W/c3" 120 imvscan signatures compile || rc=$?
check_rc "compile succeeds once space is free" 0 "$rc"
rc=0; run_to "$W/s3" 120 imvscan scan --format json "$W/scan" || rc=$?
check_rc "scan records again" 1 "$rc"
rc=0; run_to "$W/h" 60 imvscan report health || rc=$?
check_rc "report health OK" 0 "$rc"
rc=0; run_to "$W/dc2" 60 imvscan db check || rc=$?
check_rc "db check OK" 0 "$rc"
rc=0
if [ "$FMT" = deb ]; then dpkg -r imvscan > "$W/r" 2>&1 || rc=$?; else rpm -e imvscan > "$W/r" 2>&1 || rc=$?; fi
check_rc "remove" 0 "$rc"
check "state kept on remove" [ -f "$V/db/state.sqlite" ]

t_summary
