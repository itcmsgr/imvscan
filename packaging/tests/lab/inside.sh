#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Lab-VM checks inside the VM: lifecycle under enforcing MAC, labels, owners, domains, denials, reboot
# Implements: ADR-047, ADR-018
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — in-VM MAC and reboot checks
# =============================================================================
# Lab-VM checks, run as root INSIDE a disposable lab VM by packaging/tests/lab/lab.sh.
# Mandatory access control is never disabled to pass a test: SELinux must already be Enforcing
# (EL) and AppArmor enabled (Ubuntu); otherwise the verdict is PRECONDITION.
#
#   inside.sh pre-reboot  ARTIFACTS_DIR   lifecycle + disk-full suites, MAC checks, then leaves
#                                         the release installed with synthetic state for reboot
#   inside.sh post-reboot ARTIFACTS_DIR   persistence and MAC re-test after the reboot
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=../lib.sh
. "$here/../lib.sh"
phase=${1:?usage: inside.sh pre-reboot|post-reboot ARTIFACTS_DIR}
ART=$(cd "${2:?usage: inside.sh PHASE ARTIFACTS_DIR}" && pwd)
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE="lab-$phase"
export LC_ALL=C
ST=/var/tmp/imvscan-lab
# Created here, never taken over: an existing name stops the first phase, a foreign one the second.
if [ "$phase" = pre-reboot ]; then mkdir -m 0700 "$ST"; else [ -d "$ST" ] && [ ! -L "$ST" ] && [ -O "$ST" ]; fi || exit 2
W=$(mktemp -d /var/tmp/imvscan-inside.XXXXXX)
trap 'rm -rf "$W"' EXIT INT TERM

if [ -f /etc/debian_version ]; then FMT=deb; MAC=apparmor; else FMT=rpm; MAC=selinux; fi

# ---- MAC helpers ----------------------------------------------------------------------------
mac_ready() {
    if [ "$MAC" = selinux ]; then
        [ "$(getenforce 2>/dev/null)" = Enforcing ]
    else
        [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] && aa-status --enabled 2>/dev/null
    fi
}
# Denials since an epoch (seconds), from the raw logs (not `ausearch -ts boot`, which
# undercounts after a snapshot revert). $2: optional filter (regex).
denials_since() {
    if [ "$MAC" = selinux ] && [ ! -s /var/log/audit/audit.log ]; then
        # auditd not running: SELinux denials go to the kernel log instead.
        journalctl -k -q --since "@$1" --no-pager 2>/dev/null | grep -a 'avc: *denied' || true
    elif [ "$MAC" = selinux ]; then
        awk -v t="$1" 'match($0, /^type=(AVC|USER_AVC|SELINUX_ERR) msg=audit\(([0-9]+)/) { s = substr($0, RSTART, RLENGTH); sub(/.*audit\(/, "", s); if (s + 0 >= t) print }' /var/log/audit/audit.log 2>/dev/null
    else
        journalctl -k -q --since "@$1" --no-pager 2>/dev/null | grep -a 'apparmor="DENIED"' || true
    fi
}
check_denials() { # $1 since, $2 label
    denials_since "$1" > "$W/den"
    n=$(grep -a -c . "$W/den" || true)
    # Attributed to imvscan by the denied process, not by path text.
    ni=$(grep -a -c -E 'comm="imvscan"|exe="/usr/bin/imvscan"|profile="[^"]*imvscan' "$W/den" || true)
    check "$2: no MAC denial involving imvscan ($ni of $n denials since the start)" [ "$ni" -eq 0 ]
    if [ "$n" -gt 0 ]; then echo "  denials (first 5):"; head -n 5 "$W/den" | cut -c1-220; fi
}
# File contexts by effect: what restorecon would change after install/update (nothing).
check_labels() { # $1 label
    if [ "$MAC" != selinux ]; then t_skip "$1: file contexts are SELinux-only"; return; fi
    out=$(restorecon -R -n -v /usr/bin/imvscan /usr/libexec/imvscan /usr/share/imvscan /etc/imvscan /var/lib/imvscan 2>&1)
    check "$1: installed and created paths carry their policy labels (restorecon -n: ${out:-no change})" [ -z "$out" ]
    stat -c '%C %n' /usr/bin/imvscan /etc/imvscan /etc/imvscan/secrets.d /var/lib/imvscan /var/lib/imvscan/db 2>/dev/null | sed 's/^/  /'
}
# Owner, group, mode by effect after every install/update (no CAP_CHOWN surprises).
check_owners() { # $1 label
    bad=$(find /usr/bin/imvscan /usr/libexec/imvscan /usr/share/imvscan /etc/imvscan /var/lib/imvscan \( ! -user 0 -o ! -group 0 -o \( -perm -0002 ! -type l \) \) -print 2>/dev/null | head -n 5)
    check "$1: every path root:root and not world-writable${bad:+: $bad}" [ -z "$bad" ]
    check "$1: secrets.d 0700" [ "$(stat -c %a /etc/imvscan/secrets.d)" = 700 ]
}
# The domain imvscan really runs in, from an admin shell and from a systemd unit.
check_domains() { # $1 label
    if [ "$MAC" != selinux ]; then
        p=$(cat /proc/self/attr/current 2>/dev/null)
        t_pass "$1: AppArmor confinement of the admin shell: ${p:-unknown} (no imvscan profile ships in this slice)"
        return
    fi
    mkdir -p "$W/dom"
    i=0; while [ $i -lt 20000 ]; do : > "$W/dom/f$i"; i=$((i + 1)); done
    imvscan scan --format json --full "$W/dom" > /dev/null 2>&1 &
    pid=$!
    d=''; k=0
    while [ $k -lt 500 ] && [ -z "$d" ]; do
        [ "$(readlink /proc/$pid/exe 2>/dev/null)" = /usr/bin/imvscan ] && d=$(tr -d '\0' < /proc/$pid/attr/current 2>/dev/null)
        k=$((k + 1))
    done
    wait "$pid" 2>/dev/null
    if [ -n "$d" ]; then
        check "$1: from an admin shell imvscan runs unconfined ($d)" sh -c "case '$d' in *:unconfined_t:*) exit 0;; *) exit 1;; esac"
    else
        t_precond "$1: scan finished before its domain could be read"
    fi
    # The unit's output goes through a pipe: a file descriptor on a user file would be checked in
    # the unit's domain and denied (inherited descriptors are checked in the child's domain).
    systemd-run --wait --pipe --quiet sh -c 'tr -d "\\0" < /proc/self/attr/current; echo; exec /usr/bin/imvscan doctor' 2>&1 | cat > "$W/unit"
    rc=$(systemd-run --wait -p Type=oneshot /usr/bin/imvscan doctor 2>&1 | sed -n 's/.*status=\([0-9]*\).*/\1/p' | head -n1)
    u=$(head -n1 "$W/unit")
    check "$1: imvscan doctor runs through a transient systemd unit in ${u:-unknown} (status ${rc:-0}: 0 or 3)" sh -c "case '${rc:-0}' in 0|3) exit 0;; *) exit 1;; esac"
    check_not "$1: no permission error from the unit path" file_has "$W/unit" 'Permission denied|EACCES'
}
health_ready() { # $1 label
    for c in doctor "db check" "report health"; do
        # shellcheck disable=SC2086  # option string or word list, split on purpose
        { rc=0; run_to "$W/h" 120 imvscan $c || rc=$?; }
        check_rc "$1: $c" 0 "$rc"
    done
}
snap() {
    find /etc/imvscan /var/lib/imvscan -type f -exec sha256sum {} + | sort
    find /etc/imvscan /var/lib/imvscan -printf '%y %m %u:%g %p\n' | sort
}

# ---------------------------------------------------------------------------------------------
t_case preconditions
if [ "$(id -u)" -ne 0 ]; then t_notexec_required "inside.sh runs as root in the lab VM"; t_summary; exit $?; fi
if mac_ready; then t_pass "$MAC enforcing/enabled ($( [ "$MAC" = selinux ] && getenforce || echo AppArmor enabled))"
else t_precond "$MAC is not enforcing; it is never switched off or on by this test"; t_summary; exit $?; fi
t_pass "kernel $(uname -r); $(. /etc/os-release && echo "$PRETTY_NAME")"

if [ "$phase" = pre-reboot ]; then
    start=$(date +%s)
    echo "$start" > "$ST/start"
    t_case lifecycle-suite
    rc=0; sh "$here/../lifecycle.sh" --artifacts "$ART" --format "$FMT" > "$ST/lifecycle.log" 2>&1 || rc=$?
    tail -n 2 "$ST/lifecycle.log"
    check_rc "full lifecycle suite under $MAC" 0 "$rc"
    check_denials "$start" "lifecycle suite"
    t_case diskfull-suite
    rc=0; sh "$here/../diskfull.sh" --artifacts "$ART" --format "$FMT" > "$ST/diskfull.log" 2>&1 || rc=$?
    tail -n 2 "$ST/diskfull.log"
    check_rc "disk-full suite (tmpfs mounted in the VM)" 0 "$rc"
    # The disk-full suite leaves its data on the unmounted tmpfs (gone) and the package removed.
    rm -rf /etc/imvscan /var/lib/imvscan
    if [ "$FMT" = deb ]; then dpkg -P imvscan > /dev/null 2>&1 || true; fi

    t_case cms-suite
    for f in "$FMT" portable; do
        rc=0; sh "$here/../cms.sh" --artifacts "$ART" --format "$f" > "$ST/cms-$f.log" 2>&1 || rc=$?
        tail -n 2 "$ST/cms-$f.log"
        check_rc "comparison of the four CMS with a reference ($f)" 0 "$rc"
    done

    t_case isolated-scan-suite
    rc=0; sh "$here/../isolated-scan.sh" --artifacts "$ART" --format "$FMT" > "$ST/isolated-scan.log" 2>&1 || rc=$?
    tail -n 2 "$ST/isolated-scan.log"
    check_rc "scan of a read-only tree without a network" 0 "$rc"
    rm -rf /etc/imvscan /var/lib/imvscan

    t_case install-for-reboot
    PKG=''
    for f in "$ART"/imvscan_*_amd64.deb "$ART"/imvscan-*.x86_64.rpm; do
        case $FMT:$f in deb:*.deb | rpm:*.rpm) [ -f "$f" ] && PKG=$f ;; esac
    done
    t2=$(date +%s)
    rc=0
    if [ "$FMT" = deb ]; then dpkg -i "$PKG" > "$W/i" 2>&1 || rc=$?; else rpm -Uvh "$PKG" > "$W/i" 2>&1 || rc=$?; fi
    check_rc "install the release" 0 "$rc"
    check_labels "after install"
    check_owners "after install"
    # shellcheck disable=SC2016  # YARA syntax
    printf 'rule pkgtest_lab { strings: $a = "IMVSCAN-PKGTEST-LAB" condition: $a }\n' > /etc/imvscan/rules.d/pkgtest-lab.yar
    rc=0; run_to "$W/c" 120 imvscan signatures compile || rc=$?
    check_rc "compile a synthetic generation" 0 "$rc"
    mkdir "$ST/scan" && echo IMVSCAN-PKGTEST-LAB > "$ST/scan/hit"
    rc=0; run_to "$W/s" 120 imvscan scan --format json "$ST/scan" || rc=$?
    check_rc "scan detects the synthetic marker" 1 "$rc"
    check_labels "after signature update and scan (temp+rename files)"
    check_owners "after signature update and scan"
    check_domains "domains"
    health_ready "before reboot"
    check_denials "$t2" "install, update, scan"
    if [ "$MAC" = selinux ]; then
        t_case dontaudit-pass
        t3=$(date +%s)
        if semodule -DB > /dev/null 2>&1; then
            run_to "$W/x1" 120 imvscan signatures compile > /dev/null 2>&1 || true
            run_to "$W/x2" 120 imvscan scan --format json "$ST/scan" > /dev/null 2>&1 || true
            timeout 120 systemd-run --wait --quiet /usr/bin/imvscan report health 2>&1 | cat > /dev/null
            check_denials "$t3" "with dontaudit rules disabled"
            semodule -B > /dev/null 2>&1
            check "dontaudit rules restored (semodule -B)" sh -c "semodule -B >/dev/null 2>&1"
        else
            t_notexec "semodule -DB failed"
        fi
    fi
    snap > "$ST/snap-before-reboot"
    t_pass "state recorded for the reboot check"
else
    t_case after-reboot
    since=$(cat "$ST/start" 2>/dev/null || echo 0)
    boot=$(date -d "$(uptime -s)" +%s)
    check "the VM rebooted after the pre-reboot phase" [ "$boot" -gt "$since" ]
    if [ "$FMT" = deb ]; then st=$(dpkg-query -W -f '${db:Status-Abbrev}' imvscan 2>/dev/null); else st=$(rpm -q imvscan 2>/dev/null); fi
    check "package still installed ($st)" sh -c "case '$st' in ii*|imvscan-*) exit 0;; *) exit 1;; esac"
    snap > "$W/snap"
    check "configuration, signatures and data unchanged across the reboot" cmp -s "$ST/snap-before-reboot" "$W/snap"
    check_not "nothing enabled itself at boot (no imvscan unit or timer active)" sh -c "systemctl list-units --all --no-legend 'imvscan*' 2>/dev/null | grep -q ."
    check_labels "after reboot"
    check_owners "after reboot"
    rc=0; run_to "$W/c" 120 imvscan signatures compile || rc=$?
    check_rc "signature update after reboot (/run/imvscan recreated on demand)" 0 "$rc"
    check "/run/imvscan recreated by the program" [ -d /run/imvscan/locks ]
    rc=0; run_to "$W/s" 120 imvscan scan --format json "$ST/scan" || rc=$?
    check_rc "scan after reboot" 1 "$rc"
    check_domains "domains after reboot"
    health_ready "after reboot"
    check_denials "$boot" "after reboot"
fi
t_summary
