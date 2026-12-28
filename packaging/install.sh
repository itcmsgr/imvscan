#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installer shipped with the release files: checks the system and the package, installs with the distribution package manager, verifies the outcome
# Implements: ADR-028, ADR-060
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — installer with prerequisites, check-only mode and outcome check
# =============================================================================
# Works from local files: this script, SHA256SUMS and the DEB or RPM in one directory. It downloads
# no iMVScan file, adds no repository or key, and enables no service or timer.
# Guide: docs/operations/INSTALLATION.md
# shell-rules: no errexit, every step checks its own result and reports the state before it stops
set -u

# Root prefix (always empty) and command path. Tests replace these two lines in a copy.
R=''
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 022
# The caller's CDPATH would redirect cd and add a line to its output.
unset IMVSCAN_ROOT CDPATH

KERNEL_FLOOR=5.14
GLIBC_FLOOR=2.34
BIN=/usr/bin/imvscan
CONF=/etc/imvscan/imvscan.toml
# Where an RPM upgrade from 0.1.0 keeps that file until its last step. Must equal IMV_CONFIG_KEEP in
# packaging/pkgtool.py (make packaging-check).
KEPT=/etc/imvscan/.imvscan.toml.kept-by-upgrade
# Free space besides the package itself: compiled rules, state database, reports.
STATE_KIB=65536

# Packages this script needs, per family. Must equal the installer rows of packaging/prereqs.tsv
# (make packaging-check). What iMVScan itself needs is in the package metadata.
prereqs() {
    case $1 in
        apt) echo "coreutils grep sed" ;;
        dnf) echo "coreutils grep sed" ;;
        zypper) echo "coreutils grep sed" ;;
    esac
}

usage() {
    cat <<'EOF'
usage: sh install.sh [--check] [--offline] [--package FILE]

  --check         change nothing; check this system and print what would be installed
  --offline       use no repository; stop if a prerequisite is missing
  --package FILE  the DEB or RPM to install (default: the only one next to this script)

SHA256SUMS must be in the same directory as the package.

Exit codes: 0 installed and verified (--check: can be installed), 1 a change failed,
2 usage error, 3 stopped before any change, 4 installed but the outcome check failed.
EOF
}

# --- messages ---------------------------------------------------------------------------------
CHECK=0 OFFLINE=0 PKG='' W='' PHASE=checks
S_PRE='not started' S_PKG='not started' S_OUT='not started' CHANGED=0

say() { printf '%s\n' "$*"; }
ok() { printf '  ok    %s\n' "$*"; }
note() { printf '  note  %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; }

cleanup() { if [ -n "$W" ]; then chmod -R u+w "$W" 2>/dev/null; rm -rf -- "$W"; W=''; fi; }

finish() { # exit code
    say
    say "Result"
    say "  prerequisites  $S_PRE"
    say "  package        $S_PKG"
    say "  outcome check  $S_OUT"
    if [ "$CHECK" -eq 1 ]; then say "  check only: nothing was changed"
    elif [ "$CHANGED" -eq 0 ]; then say "  nothing was changed on this system"; fi
    say "  exit code      $1"
    cleanup
    exit "$1"
}

# stop MESSAGE...: end before the package is changed. Exit 3, or 1 when prerequisites were installed.
stop() {
    bad "$1"
    shift
    for l in "$@"; do say "        $l"; done
    if [ "$CHANGED" -eq 1 ]; then finish 1; fi
    finish 3
}

portable_hint="Use the portable archive of this release instead (imvscan-linux-x86_64.tar.gz): it needs no installation."

# shellcheck disable=SC2317,SC2329  # called by the trap
on_signal() {
    say
    bad "interrupted during: $PHASE"
    case $PHASE in
        prerequisites) S_PRE="interrupted; run this script again" ;;
        package) pkg_state; S_PKG="interrupted; now: $(state_text)"; [ "$(kept_config)" = none ] || kept_help ;;
        outcome) S_OUT="interrupted" ;;
    esac
    if [ "$CHANGED" -eq 1 ]; then finish 1; fi
    finish 3
}
trap on_signal INT TERM HUP

# --- small helpers ------------------------------------------------------------------------------
# First two numbers of a version ("5.14.0-427.el9" -> "5 14").
mm() { printf '%s\n' "$1" | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p'; }
# ge HAVE FLOOR: 0 yes, 1 no, 2 cannot be read
ge() {
    a=$(mm "$1") b=$(mm "$2")
    [ -n "$a" ] && [ -n "$b" ] || return 2
    # shellcheck disable=SC2086  # four numbers
    set -- $a $b
    [ "$1" -gt "$3" ] || { [ "$1" -eq "$3" ] && [ "$2" -ge "$4" ]; }
}
# os_field KEY: value from os-release, read as data
os_field() {
    f=$R/etc/os-release
    [ -r "$f" ] || f=$R/usr/lib/os-release
    [ -r "$f" ] || return 0
    while IFS= read -r l || [ -n "$l" ]; do
        case $l in
            "$1"=*) v=${l#*=}; v=${v#[\"\']}; printf '%s\n' "${v%[\"\']}"; return 0 ;;
        esac
    done < "$f"
}
have() { command -v "$1" >/dev/null 2>&1; }

# --- system checks ------------------------------------------------------------------------------
FAM=''
detect_family() {
    id=$(os_field ID) ver=$(os_field VERSION_ID)
    for i in $id $(os_field ID_LIKE); do
        case $i in
            debian | ubuntu) FAM=apt ;;
            rhel | fedora | centos | rocky | almalinux) FAM=dnf ;;
            suse | opensuse | opensuse-leap | opensuse-tumbleweed | sles) FAM=zypper ;;
        esac
        [ -z "$FAM" ] || break
    done
    [ -n "$FAM" ] || stop "unsupported distribution: ${id:-unknown} ${ver:-}" "Supported families: Debian/Ubuntu (apt), RHEL and compatible (dnf), SUSE (zypper)." "$portable_hint"
    pm=$FAM; [ "$FAM" = apt ] && pm=apt-get
    for c in "$pm" "$([ "$FAM" = apt ] && echo dpkg-deb || echo rpm)"; do
        have "$c" || stop "$id ${ver:-}: the package manager command $c was not found" "$portable_hint"
    done
    case "$id $ver" in
        "rocky 9"* | "almalinux 10"* | "debian 12"* | "ubuntu 24.04"* | "opensuse-leap 15.6"*) ok "distribution: $id $ver ($FAM)" ;;
        *) ok "distribution: $id ${ver:-} ($FAM)"
           note "this version is not in the installation test list; the checks below still apply" ;;
    esac
}

check_tools() {
    miss=''
    for c in sed grep uname stat df sha256sum cut mktemp cp id readlink; do have "$c" || miss="$miss $c"; done
    [ -z "$miss" ] || stop "commands missing:$miss" "Install the packages: $(prereqs "$FAM")  then run this script again."
}

check_platform() {
    m=$(uname -m)
    [ "$m" = x86_64 ] || stop "architecture $m is not supported: this release has x86_64 builds only"
    if [ "$FAM" = apt ]; then u=$(dpkg --print-architecture 2>/dev/null) w=amd64
    else u=$(rpm --eval '%{_arch}' 2>/dev/null) w=x86_64; fi
    [ "$u" = "$w" ] || stop "the package manager works for architecture ${u:-unknown}, the package is $w" "$portable_hint"
    ok "architecture: $m"
    k=$(uname -r) rc=0
    ge "$k" "$KERNEL_FLOOR" || rc=$?
    [ "$rc" -eq 0 ] || stop "kernel $k: iMVScan needs $KERNEL_FLOOR or newer (also for the portable archive)"
    ok "kernel: $k"
    g=$(getconf GNU_LIBC_VERSION 2>/dev/null) || g=''
    [ -n "$g" ] || g=$(ldd --version 2>/dev/null | sed -n '1s/.* \([0-9][0-9.]*\)$/\1/p')
    g=${g#glibc } rc=0
    ge "$g" "$GLIBC_FLOOR" || rc=$?
    [ "$rc" -ne 2 ] || stop "the glibc version could not be read" "$portable_hint"
    [ "$rc" -eq 0 ] || stop "glibc $g: the packages need $GLIBC_FLOOR or newer" "$portable_hint"
    ok "glibc: $g"
    if [ "$ROOT" -eq 1 ] && [ ! -w "$R/usr" ]; then
        stop "/usr is read-only (image-based system)" "$portable_hint"
    fi
}

# lock_pid FILE: pid that holds a record lock on FILE. /proc/locks names the inode; the open file
# of that process confirms it. Prints "unknown" when the process cannot be inspected.
lock_pid() {
    [ -e "$R$1" ] && [ -r "$R/proc/locks" ] || return 0
    ino=$(stat -c %i "$R$1") key=$(stat -c %d:%i "$R$1")
    while read -r _ kind _ _ p where _; do
        case $kind:$where in *LCK:*:"$ino" | POSIX:*:"$ino" | FLOCK:*:"$ino") ;; *) continue ;; esac
        [ -r "$R/proc/$p/fd" ] || { [ "$ROOT" -eq 1 ] || echo unknown; continue; }
        for d in "$R/proc/$p/fd"/*; do
            if [ "$(stat -Lc %d:%i "$d" 2>/dev/null)" = "$key" ]; then echo "$p"; return 0; fi
        done
    done < "$R/proc/locks"
}
# file_pid FILE: live pid recorded in a pid file
file_pid() {
    [ -r "$R$1" ] || return 0
    p=''
    read -r p < "$R$1" || true
    case $p in '' | *[!0-9]*) return 0 ;; esac
    if [ -d "$R/proc/$p" ]; then echo "$p"; fi
}
check_lock() {
    case $FAM in
        apt) l1="/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock" l2='' ;;
        dnf) l1="/var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock"
             l2="/var/cache/dnf/metadata_lock.pid /var/cache/dnf/download_lock.pid /var/lib/dnf/rpmdb_lock.pid" ;;
        zypper) l1="/var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock" l2=/run/zypp.pid ;;
    esac
    for f in $l1 $l2; do
        case " $l2 " in *" $f "*) p=$(file_pid "$f") ;; *) p=$(lock_pid "$f") ;; esac
        p=$(printf '%s\n' "$p" | sed -n 1p)
        [ -n "$p" ] || continue
        if [ "$p" = unknown ]; then note "$f may be locked; run as root to be sure"; continue; fi
        n=''
        [ ! -r "$R/proc/$p/comm" ] || read -r n < "$R/proc/$p/comm" || true
        stop "the package manager is busy: process $p${n:+ ($n)} holds $f" "Wait until it has finished, then run this script again. Do not delete the lock file."
    done
    ok "package manager is not busy"
}

# --- the package --------------------------------------------------------------------------------
find_package() {
    if [ -z "$PKG" ]; then
        n=0
        case $FAM in apt) set -- "$HERE"/imvscan_*_amd64.deb ;; *) set -- "$HERE"/imvscan-*.x86_64.rpm ;; esac
        for f in "$@"; do [ -f "$f" ] && { PKG=$f; n=$((n + 1)); }; done
        # The download link without a version gives the same package under a fixed name.
        f=$HERE/imvscan-x86_64.rpm
        [ "$FAM" != apt ] || f=$HERE/imvscan-amd64.deb
        if [ "$n" -eq 0 ] && [ -f "$f" ]; then PKG=$f n=1; fi
        kind=RPM; [ "$FAM" = apt ] && kind=DEB
        [ "$n" -ne 0 ] || stop "no $kind package in $HERE" "Put this script, SHA256SUMS and the package in one directory, or use --package FILE."
        [ "$n" -eq 1 ] || stop "$n $kind packages in $HERE" "Choose one with --package FILE."
    fi
    { [ -f "$PKG" ] && [ -r "$PKG" ]; } || stop "cannot read the package file $PKG"
    PKG=$(readlink -f -- "$PKG")
    case $FAM:$PKG in apt:*.deb | dnf:*.rpm | zypper:*.rpm) ;; *) stop "$PKG is not a package for this system ($FAM)" ;; esac
    SUMS=$(dirname -- "$PKG")/SHA256SUMS
}

# listed NAME: the one digest recorded for NAME, else empty
listed() {
    n=0 s=''
    while read -r a b; do
        [ "${b#\*}" = "$1" ] || continue
        n=$((n + 1)) s=$a
    done < "$SUMS"
    case $s in *[!0-9a-f]*) s='' ;; esac
    if [ "$n" -eq 1 ] && [ "${#s}" -eq 64 ]; then echo "$s"; fi
}
digest() { sha256sum < "$1" | cut -d' ' -f1; }

check_package() {
    { [ -f "$SUMS" ] && [ -r "$SUMS" ]; } || stop "SHA256SUMS not found next to the package: $SUMS" "The package cannot be verified. Copy SHA256SUMS of the same release."
    name=${PKG##*/}
    SUM=$(listed "$name")
    [ -n "$SUM" ] || stop "SHA256SUMS has no valid single entry for $name"
    [ "$(digest "$PKG")" = "$SUM" ] || stop "wrong checksum: $name does not match SHA256SUMS" "The file is damaged or changed. Do not install it; copy it again from the release."
    ok "checksum: $name matches SHA256SUMS"
    self=$(listed "${0##*/}")
    if [ -z "$self" ]; then note "this script is not listed in SHA256SUMS"
    elif [ "$(digest "$0")" != "$self" ]; then stop "wrong checksum: ${0##*/} does not match SHA256SUMS" "Copy the script again from the release."; fi
    if [ "$FAM" = apt ]; then
        pn=$(dpkg-deb -f "$PKG" Package) PV=$(dpkg-deb -f "$PKG" Version) pa=$(dpkg-deb -f "$PKG" Architecture) wa=amd64
        kib=$(dpkg-deb -f "$PKG" Installed-Size)
    else
        info=$(rpm -qp --nosignature --qf '%{NAME}|%{VERSION}|%{ARCH}|%{SIZE}|%{SHA256HEADER}' "$PKG" 2>/dev/null) || info=''
        IFS='|' read -r pn PV pa kib HDR <<EOF
$info
EOF
        wa=x86_64
        case $kib in '' | *[!0-9]*) ;; *) kib=$((kib / 1024 + 1)) ;; esac
    fi
    [ "$pn" = imvscan ] || stop "$name is not an iMVScan package (name: ${pn:-unreadable})"
    [ "$pa" = "$wa" ] || stop "$name is for architecture ${pa:-unknown}; this system needs $wa"
    case $PV in '' | *[!A-Za-z0-9.~+]*) stop "$name: unexpected version '$PV'" ;; esac
    case $kib in '' | *[!0-9]*) stop "$name: the installed size cannot be read" ;; esac
    KIB=$kib
    ok "package: iMVScan $PV ($pa)"
}

# Free space, added up when directories share a file system.
fs_of() { # path -> "device available-KiB" of its nearest existing directory
    d=$R$1
    while [ ! -d "$d" ]; do d=${d%/*}; [ -n "$d" ] || d=/; done
    df -Pk "$d" | sed -n '2s/^\(.*[^ ]\)  *[0-9][0-9]*  *[0-9][0-9]*  *\([0-9][0-9]*\)  *[0-9]*%.*$/\2 \1/p'
}
check_space() {
    fkib=$(($(stat -c %s "$PKG") / 1024 + 1))
    # The copy and the test scan in /var/tmp, and the package manager's own copy in /var/cache.
    needs="/usr:$KIB /var/lib:$STATE_KIB /var/tmp:$((fkib + 16384)) /var/cache:$fkib"
    for n in $needs; do
        x=$(fs_of "${n%:*}") sum=0
        [ -n "$x" ] || stop "free space of ${n%:*} cannot be read"
        for o in $needs; do
            y=$(fs_of "${o%:*}")
            if [ "${x#* }" = "${y#* }" ]; then sum=$((sum + ${o#*:})); fi
        done
        [ "${x%% *}" -ge "$sum" ] || stop "not enough free space for ${n%:*}: $((${x%% *} / 1024)) MiB free, $((sum / 1024 + 1)) MiB needed"
    done
    ok "free space"
}

# --- installed state ----------------------------------------------------------------------------
# ST: absent | installed | broken; IV: installed version; RAW: the package manager's own word
pkg_state() {
    ST=absent IV='' RAW=''
    if [ "$FAM" = apt ]; then
        s=$(dpkg-query -W -f '${db:Status-Status}|${Version}' imvscan 2>/dev/null) || return 0
        RAW=${s%%|*}
        case $RAW in
            installed) ST=installed IV=${s#*|} ;;
            not-installed | config-files) ;;
            *) ST=broken IV=${s#*|} ;;
        esac
    else
        s=$(rpm -q --qf '%{VERSION}\n' imvscan 2>/dev/null) || return 0
        IV=$(printf '%s\n' "$s" | sed -n 1p) ST=installed
        if [ "$IV" != "$s" ]; then ST=broken RAW="more than one version"; fi
    fi
}
state_text() {
    case $ST in
        absent) echo "not installed" ;;
        installed) echo "iMVScan $IV installed" ;;
        broken) echo "iMVScan $IV incompletely installed (${RAW})" ;;
    esac
}
# vercmp A B: prints -1, 0 or 1 by the rules of the package manager
vercmp() {
    if [ "$1" = "$2" ]; then echo 0
    elif [ "$FAM" = apt ]; then
        if dpkg --compare-versions "$1" lt "$2"; then echo -1; else echo 1; fi
    else rpm --eval "%{lua:print(rpm.vercmp('$1','$2'))}" 2>/dev/null; fi
}
# Same version: is it the same build, with its program files intact?
same_build() {
    if [ "$FAM" = apt ]; then
        [ "$(dpkg-query --control-show imvscan md5sums 2>/dev/null)" = "$(dpkg-deb -I "$PKG" md5sums 2>/dev/null)" ] || return 1
        v=$(dpkg -V imvscan 2>/dev/null)
    else
        h=$(rpm -q --qf '%{SHA256HEADER}' imvscan 2>/dev/null)
        [ "$h" = "$HDR" ] || return 1
        v=$(rpm -V --nodeps imvscan 2>/dev/null)
    fi
    ! printf '%s\n' "$v" | grep -q -E ' /usr/(bin|libexec|share/imvscan)/'
}
broken_help() {
    if [ "$FAM" = apt ]; then
        set -- "Look at it with: dpkg --audit" \
            "Complete it with: dpkg --configure --force-confold imvscan" \
            "(an edited /etc/imvscan/imvscan.toml is kept)"
    else set -- "Look at it with: rpm -q imvscan; rpm -V imvscan"; fi
    for l in "$@" "Then run this script again."; do say "        $l"; done
}
decide() {
    pkg_state
    [ "$ST" != broken ] || { bad "$(state_text) by an earlier operation"; broken_help; [ "$(kept_config)" = none ] || kept_help; S_PKG="$(state_text)"; finish 3; }
    [ "$ST" = installed ] || { ACT=install; ok "installed now: none"; return 0; }
    c=$(vercmp "$IV" "$PV")
    case $c in
        -1) ACT=upgrade ;;
        1) S_PKG="unchanged: iMVScan $IV"
           stop "iMVScan $IV is installed and newer than $PV" "This script does not downgrade: an older version may not read the newer database." ;;
        0) if same_build; then ACT=none; else ACT=repair; fi ;;
        *) stop "the versions $IV and $PV cannot be compared" ;;
    esac
    ok "installed now: iMVScan $IV"
}

# --- prerequisites ------------------------------------------------------------------------------
installed_pkg() {
    if [ "$FAM" = apt ]; then [ "$(dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null)" = installed ]
    else rpm -q --whatprovides "$1" >/dev/null 2>&1; fi
}
missing_prereqs() {
    m=''
    for p in $(prereqs "$FAM"); do installed_pkg "$p" || m="$m $p"; done
    echo "${m# }"
}
install_prereqs() {
    PHASE=prerequisites CHANGED=1
    say "Installing prerequisites: $MISS"
    rc=0
    # shellcheck disable=SC2086  # list of package names
    case $FAM in
        apt) DEBIAN_FRONTEND=noninteractive apt-get -q update </dev/null &&
                 DEBIAN_FRONTEND=noninteractive apt-get -y -q install --no-install-recommends $MISS </dev/null || rc=$? ;;
        dnf) dnf -y -q install $MISS </dev/null || rc=$? ;;
        zypper) zypper -n -q install $MISS </dev/null || rc=$? ;;
    esac
    left=$(missing_prereqs)
    # The package database decides: zypper returns 1xx also after a complete installation.
    if [ -n "$left" ]; then
        S_PRE="FAILED (exit $rc); still missing: $left"
        bad "the prerequisites could not be installed (exit $rc): $left"
        finish 1
    fi
    [ "$rc" -eq 0 ] || note "$FAM returned $rc, but every prerequisite is installed"
    S_PRE="installed: $MISS"
}

# A private directory below /var/tmp, removed at the end. Resolved: iMVScan refuses a root behind a symlink.
work_dir() {
    [ -z "$W" ] || return 0
    W=$(mktemp -d "$R/var/tmp/imvscan-install.XXXXXX") || return 1
    W=$(readlink -f -- "$W")
}

# --- configuration left by an interrupted upgrade -----------------------------------------------
# kept_config: none | clear | unclear. Clear: one regular file, no imvscan.toml, no other candidate.
kept_config() {
    c=$R$CONF k=$R$KEPT s=$R$CONF.rpmsave
    if [ ! -e "$k" ] && [ ! -L "$k" ]; then echo none
    elif [ -e "$c" ] || [ -L "$c" ]; then echo none
    elif [ ! -f "$k" ] || [ ! -r "$k" ]; then echo unclear
    elif [ ! -e "$s" ] && [ ! -L "$s" ]; then echo clear
    elif [ -f "$s" ] && [ "$(digest "$s")" = "$(digest "$k")" ]; then echo clear
    else echo unclear; fi
}
kept_help() {
    say "        $CONF is missing; an interrupted upgrade left your configuration in $KEPT"
    [ ! -e "$R$CONF.rpmsave" ] || say "        Compare it with $CONF.rpmsave first."
    say "        Restore it with: mv -n $KEPT $CONF"
}
# Puts the file back under its name; an existing file is never overwritten.
restore_config() {
    case $(kept_config) in
        none) return 0 ;;
        clear)
            c=$R$CONF k=$R$KEPT
            CHANGED=1
            # A new link fails when the name exists. Not every file system has hard links.
            if ln -PT -- "$k" "$c" 2>/dev/null; then rm -f -- "$k"
            elif [ ! -e "$c" ] && [ ! -L "$c" ]; then mv -nT -- "$k" "$c"; fi
            if [ -f "$c" ] && [ ! -e "$k" ] && [ ! -L "$k" ]; then
                # The copy that rpm renamed is the same file (kept_config compared them).
                rm -f -- "$c.rpmsave"
                ok "your configuration, kept by an interrupted upgrade, is $CONF again"
                return 0
            fi ;;
    esac
    note "your configuration was not restored"
    kept_help
}

# --- package transaction ------------------------------------------------------------------------
install_package() {
    PHASE=package
    work_dir || stop "cannot create a directory in /var/tmp"
    # The copy is what is verified and installed; apt reads it as its own user.
    chmod 0755 "$W"
    f=$W/${PKG##*/}
    if ! cp -- "$PKG" "$f" || [ "$(digest "$f")" != "$SUM" ]; then stop "the copy of the package in /var/tmp does not match SHA256SUMS"; fi
    chmod 0644 "$W/${PKG##*/}"
    mkdir "$W/no-repos.d"
    say
    say "Package transaction ($FAM): $ACT iMVScan $PV"
    CHANGED=1 rc=0
    case $FAM in
        apt) set -- apt-get -y install --no-install-recommends
             [ "$ACT" != repair ] || set -- "$@" --reinstall ;;
        dnf) set -- dnf -y
             # dnf 4 waits for a lock without limit unless told otherwise.
             case $(dnf --version 2>/dev/null | sed -n 1p) in 4.*) set -- "$@" --setopt=exit_on_lock=True ;; esac
             [ "$OFFLINE" -eq 0 ] || set -- "$@" --disablerepo='*'
             if [ "$ACT" = repair ]; then set -- "$@" reinstall; else set -- "$@" install; fi ;;
        zypper) set -- zypper -n
             [ "$OFFLINE" -eq 0 ] || set -- "$@" --reposd-dir "$W/no-repos.d"
             # Preview packages are not signed; the checksum was verified above.
             set -- "$@" install --allow-unsigned-rpm
             [ "$ACT" != repair ] || set -- "$@" --force ;;
    esac
    DEBIAN_FRONTEND=noninteractive "$@" "$f" </dev/null || rc=$?
    say
    case $FAM:$rc in zypper:102 | zypper:103 | zypper:106) note "zypper returned $rc (information, not an error)"; rc=0 ;; esac
    pkg_state
    if [ "$rc" -ne 0 ] || [ "$ST" != installed ] || [ "$IV" != "$PV" ]; then
        bad "the package manager did not complete the transaction (exit $rc)"
        S_PKG="FAILED (exit $rc); now: $(state_text)"
        if [ "$ST" = broken ]; then broken_help
        else say "        The reason is in the output above. After correcting it, run this script again."; fi
        [ "$(kept_config)" = none ] || kept_help
        finish 1
    fi
    case $ACT in install) S_PKG="installed: iMVScan $PV" ;; upgrade) S_PKG="upgraded: iMVScan $OLD to $PV" ;; repair) S_PKG="reinstalled: iMVScan $PV" ;; esac
}

# --- outcome ------------------------------------------------------------------------------------
imv() { "$R$BIN" ${R:+--root "$R"} "$@" </dev/null; }
n_ok=0 n_all=0
res() { # exit-status text
    n_all=$((n_all + 1))
    if [ "$1" -eq 0 ]; then n_ok=$((n_ok + 1)); ok "$2"; else bad "$2"; fi
}
check_outcome() {
    PHASE=outcome
    work_dir || { S_OUT="FAILED: no temporary directory"; finish 4; }
    o=$W/out
    say "Outcome check"
    imv version --json > "$o" 2>&1
    grep -q "\"version\": \"${PV%%~*}\"" "$o"
    res $? "the installed program runs and reports version ${PV%%~*}"

    imv doctor > "$o" 2>&1; rc=$?
    res "$rc" "imvscan doctor: exit $rc"
    [ "$rc" -eq 0 ] || sed -n '/^\[FAIL/s/^/        /p' "$o"

    if [ "$(kept_config)" != none ]; then res 1 "your settings are in effect"; kept_help; fi

    g='' rc=1
    if imv signatures status > "$o" 2>&1; then g=$(sed -n 's/^ *"current": "\([^"]*\)".*/\1/p' "$o" | sed -n 1p); fi
    if [ -n "$g" ]; then rc=0; imv signatures verify "$g" > "$o" 2>&1 || rc=$?; fi
    res "$rc" "active detection rules: ${g:-none}${g:+, digests verified}"

    # A scan with the installed program and a copy of the active rules below its own root: scan history,
    # findings and metrics of this system stay as they are.
    t=$W/root s=var/lib/imvscan/signatures r=1
    mkdir -p "$W/test-scan" "$t/$s/generations" "$t/usr/share"
    cp -a "$R/usr/share/imvscan" "$t/usr/share/" 2>/dev/null
    if [ -n "$g" ] && cp -a "$R/$s/generations/$g" "$t/$s/generations/" 2>/dev/null; then ln -s "generations/$g" "$t/$s/current"; fi
    # The first line is the text that the web shell rules look for. It is never run. It is put together here,
    # so that a malware scanner does not report this installer.
    # shellcheck disable=SC2016  # PHP text
    printf '<?php %sl(%ste(%scode($_POST["x"]))); ?>\n' eva gzinfla base64_de > "$W/test-scan/match.php"
    printf 'iMVScan installation test: plain text\n' > "$W/test-scan/clean.txt"
    rc=0
    "$R$BIN" --root "$t" scan --no-cache --all --format json "$W/test-scan" > "$o" 2>"$W/err" </dev/null || rc=$?
    x="synthetic web shell reported, plain file not (exit $rc, expected 1)"
    if ! grep -q "\"generation\": \"${g:-none}\"" "$o" || ! verdict_is clean.txt NO_MATCH; then :
    elif [ "$rc" -eq 1 ] && verdict_is match.php DETECTED; then r=0
    elif [ "$rc" -eq 1 ] && verdict_is match.php SUSPICIOUS && ! grep -q '"provider": "signature-base"' "$o" &&
        [ -f "$R/etc/imvscan/feeds.d/signature-base.toml" ]; then
        r=0 x="the web shell rules of signature-base are turned off; the PHP analysis reported the file (exit 1)"
    fi
    res "$r" "test scan: $x"
    [ "$r" -eq 0 ] || sed -n '1,3s/^/        /p' "$W/err"

    if [ "$n_ok" -ne "$n_all" ]; then
        S_OUT="FAILED: $n_ok of $n_all passed"
        say "        The package is installed. Details: imvscan doctor; imvscan report health"
        finish 4
    fi
    S_OUT="passed: $n_ok of $n_all"
}
# verdict_is NAME VERDICT: the scan report in $o gives this verdict for the test file
verdict_is() { sed -n "/\"path\": \".*\/$1\"/,/\"verdict\"/p" "$o" | grep -q "\"verdict\": \"$2\""; }

# --- main ---------------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
    case $1 in
        --check) CHECK=1 ;;
        --offline) OFFLINE=1 ;;
        --package) { [ $# -ge 2 ] && [ -n "$2" ]; } || { usage >&2; exit 2; }; PKG=$2; shift ;;
        --prerequisites) # FAMILY: print the list (used by make packaging-check)
            { [ $# -eq 2 ] && [ -n "$(prereqs "$2")" ]; } || { usage >&2; exit 2; }
            prereqs "$2"; exit 0 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
case $0 in */*) HERE=${0%/*} ;; *) HERE=. ;; esac

say "iMVScan installer"
detect_family
check_tools
HERE=$(cd -- "$HERE" && pwd) || stop "cannot read the directory of this script"
ROOT=0
[ "$(id -u)" -ne 0 ] || ROOT=1
if [ "$ROOT" -eq 0 ]; then
    [ "$CHECK" -eq 1 ] || stop "installation needs root: sudo sh ${0##*/}" "Without root, --check works."
    note "not root: some checks are limited"
fi
check_platform
check_lock
find_package
check_package
check_space
decide
OLD=$IV
MISS=$(missing_prereqs)
if [ -z "$MISS" ]; then S_PRE="complete: nothing to install"
elif [ "$OFFLINE" -eq 1 ]; then stop "prerequisites missing and --offline was given: $MISS"; fi
if have clamscan || have clamd || have freshclam; then
    note "ClamAV is installed here. iMVScan does not need, use or change it; both can stay."
fi

if [ "$CHECK" -eq 1 ]; then
    [ -z "$MISS" ] || S_PRE="would install: $MISS"
    case $ACT in
        install) S_PKG="would install: iMVScan $PV" ;;
        upgrade) S_PKG="would upgrade: iMVScan $IV to $PV" ;;
        repair) S_PKG="would reinstall: iMVScan $PV (files differ from this package)" ;;
        none) S_PKG="nothing to do: iMVScan $PV is installed" ;;
    esac
    S_OUT="not run"
    case $(kept_config) in
        clear) note "would restore $CONF from $KEPT (left by an interrupted upgrade)" ;;
        unclear) note "this script will not restore your configuration by itself:"; kept_help ;;
    esac
    finish 0
fi

say
[ -z "$MISS" ] || install_prereqs
if [ "$ACT" = none ]; then S_PKG="unchanged: iMVScan $PV was already installed"; else install_package; fi
restore_config
check_outcome
say
say "Nothing was enabled or scheduled. First scan:  imvscan scan --format human /var/www"
case $FAM in apt) x="apt-get remove imvscan" ;; *) x="$FAM remove imvscan" ;; esac
say "Remove:  $x   (keeps /etc/imvscan and /var/lib/imvscan)"
say "Delete the data too, before removing:  /usr/libexec/imvscan/imvscan-purge-data --plan"
finish 0
