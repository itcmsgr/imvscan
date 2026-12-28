#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installation-lifecycle regression suite through the real package manager (DEB and RPM)
# Implements: ADR-018, ADR-042, SEC-004, SEC-012
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — lifecycle cases and assertions
# Assisted-by: Claude Code (Anthropic) — dropped file, package-manager front-end, unattended conffile and immutable file cases
# Assisted-by: Claude Code (Anthropic) — automatic migration, failure visibility and retry
# =============================================================================
# Installation-lifecycle regression suite for the DEB and RPM packages (daemonless CLI). Every case asserts
# real results through the real package manager; see packaging/tests/README.md.
#
#   lifecycle.sh --artifacts DIR [--format deb|rpm] [--root R]
#
# DIR is the output of packaging/build.sh: the release package in DIR, lifecycle-test variants
# in DIR/test/{previous,fail-preinst,fail-postinst}. Default: real root on a disposable system
# (CI container or lab VM); refuses to run on a host where imvscan is already installed.
# --root R (DEB only): dpkg --root=R with chroot-less maintainer scripts, run under fakeroot by
# an unprivileged user (build host). Ownership cannot be observed there (NOT_EXECUTED).
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=lifecycle

ART='' FMT='' R=''
while [ $# -gt 0 ]; do
    case $1 in
        --artifacts) ART=$2; shift ;;
        --format) FMT=$2; shift ;;
        --root) R=${2%/}; shift ;;
        *) echo "lifecycle.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
[ -d "$ART" ] || { echo "usage: lifecycle.sh --artifacts DIR [--format deb|rpm] [--root R]" >&2; exit 2; }
ART=$(cd "$ART" && pwd)
if [ -z "$FMT" ]; then
    if command -v dpkg >/dev/null 2>&1 && [ -n "$(ls "$ART"/*.deb 2>/dev/null)" ] && { [ -n "$R" ] || ! command -v rpm >/dev/null 2>&1 || [ -f /etc/debian_version ]; }; then FMT=deb; else FMT=rpm; fi
fi
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-lifecycle.XXXXXX")
jpid=''
trap '[ -z "$jpid" ] || kill -KILL "$jpid" 2>/dev/null; rm -rf "$W"' EXIT INT TERM
export LC_ALL=C
umask 022

pkgfile() { # $1 dir
    for f in "$1"/imvscan_*_amd64.deb "$1"/imvscan-*.x86_64.rpm; do
        case $FMT:$f in deb:*.deb | rpm:*.rpm) [ -f "$f" ] && { echo "$f"; return 0; } ;; esac
    done
    return 0
}
REAL=$(pkgfile "$ART")
PREV=$(pkgfile "$ART/test/previous")
FPRE=$(pkgfile "$ART/test/fail-preinst")
FPOST=$(pkgfile "$ART/test/fail-postinst")
INV=$ART/inventory-$FMT.tsv
[ "$FMT" = rpm ] && INV=$ART/rpm-input/inventory.tsv
[ -f "$INV" ] || INV=$ART/inventory-$FMT.tsv

# ---------------------------------------------------------------------------------------------
# package-manager adapter
# ---------------------------------------------------------------------------------------------
if [ "$FMT" = deb ]; then
    if [ -n "$R" ]; then
        DPKG="dpkg --root=$R --admindir=$R/var/lib/dpkg --force-script-chrootless --force-not-root --force-depends --log=$W/dpkg.log"
    else
        DPKG="dpkg"
    fi
fi
# No --force-conf* option and no input: a question of dpkg about a configuration file is a failure.
# shellcheck disable=SC2086  # $DPKG holds options
pm_install() { if [ "$FMT" = deb ]; then $DPKG -i "$1" < /dev/null; else rpm -Uvh "$1"; fi; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_reinstall() { if [ "$FMT" = deb ]; then $DPKG -i "$1" < /dev/null; else rpm -Uvh --replacepkgs "$1"; fi; }
# The older package has the conffile and asks when a file that it did not install is there.
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_downgrade() { if [ "$FMT" = deb ]; then $DPKG --force-confdef --force-confold -i "$1"; else rpm -Uvh --oldpackage "$1"; fi; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_remove() { if [ "$FMT" = deb ]; then $DPKG -r imvscan; else rpm -e imvscan; fi; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_purge() { $DPKG -P imvscan; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_files() { if [ "$FMT" = deb ]; then $DPKG -L imvscan; else rpm -ql imvscan; fi; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_state() { # "<version> <state>" or "absent"
    if [ "$FMT" = deb ]; then
        s=$(dpkg-query ${R:+--admindir=$R/var/lib/dpkg} -W -f '${Version}|${db:Status-Abbrev}' imvscan 2>/dev/null) || s=
        ver=${s%%|*} ab=${s#*|}
        # Status-Abbrev: desired action, package status, error flag. Only the status counts
        # (a refused removal leaves the desired action at "remove" on an installed package).
        case $ab in
            ?i | ?i" ") echo "$ver installed" ;;
            ?c | ?c" ") echo "$ver config-files" ;;
            "" | ?n*) echo absent ;;
            *) echo "$ver broken:$(printf '%s' "$ab" | tr -d ' ')" ;;
        esac
    else
        if rpm -q imvscan >/dev/null 2>&1; then echo "$(rpm -q --qf '%{VERSION}' imvscan) installed"; else echo absent; fi
    fi
}
pkgver() { # version string of a package file
    if [ "$FMT" = deb ]; then dpkg-deb -f "$1" Version; else rpm -qp --qf '%{VERSION}' "$1" 2>/dev/null; fi
}
# The timers. On a machine where systemd runs, systemd itself is asked.
TIMERS='imvscan-update.timer imvscan-maintenance.timer'
WANTS=$R/etc/systemd/system/timers.target.wants
sysd() { [ -z "$R" ] && [ -d /run/systemd/system ]; }
timer_enabled() { for u in $TIMERS; do [ ! -L "$WANTS/$u" ] || return 0; done; return 1; } # one of them
timer_switch_on() {
    for u in $TIMERS; do
        if sysd; then systemctl enable --now "$u"
        else mkdir -p "$WANTS"; ln -s "/usr/lib/systemd/system/$u" "$WANTS/$u"; fi
    done
}
timer_on() { # both
    for u in $TIMERS; do [ -L "$WANTS/$u" ] && { ! sysd || systemctl is-active --quiet "$u"; } || return 1; done
}
timer_gone() {
    ! timer_enabled && { ! sysd || [ -z "$(systemctl list-units --all --no-legend --plain 'imvscan*' | awk '$3 != "inactive"')" ]; }
}
# `imv` is a wrapper script on PATH (not a shell function) so `timeout` can run it.
mkdir -p "$W/bin"
if [ -n "$R" ]; then
    printf '#!/bin/sh\nexec %s --root %s "$@"\n' "'$R/usr/bin/imvscan'" "'$R'" > "$W/bin/imv"
else
    printf '#!/bin/sh\nexec /usr/bin/imvscan "$@"\n' > "$W/bin/imv"
fi
chmod 0755 "$W/bin/imv"
PATH=$W/bin:$PATH
imv_env0() { if [ -n "$R" ]; then env -i "$R/usr/bin/imvscan" --root "$R" "$@"; else env -i /usr/bin/imvscan "$@"; fi; }
purge_helper() { if [ -n "$R" ]; then "$R/usr/libexec/imvscan/imvscan-purge-data" --root "$R" "$@"; else /usr/libexec/imvscan/imvscan-purge-data "$@"; fi; }

DBF=$R/var/lib/imvscan/db/state.sqlite
ETC=$R/etc/imvscan
VAR=$R/var/lib/imvscan
REAL_ROOT=0
[ -z "$R" ] && [ "$(id -u)" -eq 0 ] && REAL_ROOT=1

# Snapshot of administrator configuration and operational data: type, mode, owner, size, mtime,
# content digest. Package-manager side files (.dpkg-*, .rpmnew, .rpmsave) are listed apart.
snap() { # $1 out
    for d in "$ETC" "$VAR"; do
        [ -e "$d" ] || continue
        # Directory mtimes are excluded: dpkg re-extracting a package directory touches it.
        find "$d" \( -name '*.dpkg-*' -o -name '*.rpmnew' -o -name '*.rpmsave' \) -prune -o -type d -printf '%y %m %u:%g %p\n' -o -printf '%y %m %u:%g %s %T@ %p\n'
        find "$d" \( -name '*.dpkg-*' -o -name '*.rpmnew' -o -name '*.rpmsave' \) -prune -o -type f -exec sha256sum {} +
    done | sort > "$1"
}
same_snap() { cmp -s "$1" "$2" || { diff "$1" "$2" | head -n 20; return 1; }; }
db_schema_hdr() { od -An -j60 -N4 -tu1 "$DBF" | awk '{print $1*16777216+$2*65536+$3*256+$4}'; }
db_set_schema() { # $1 version (test manipulation of PRAGMA user_version in the header)
    v=$1
    printf '%b' "$(printf '\\%03o\\%03o\\%03o\\%03o' $((v >> 24 & 255)) $((v >> 16 & 255)) $((v >> 8 & 255)) $((v & 255)))" |
        dd of="$DBF" bs=1 seek=60 count=4 conv=notrunc 2>/dev/null
}
# What a package manager writes beside imvscan.toml when it sees two versions of it.
side_files() { find "$ETC" -maxdepth 1 \( -name '*.dpkg-*' -o -name '*.rpmnew' -o -name '*.rpmsave' -o -name '.imvscan.toml*' \) 2>/dev/null; }
no_side_files() { # $1 label
    sf=$(side_files)
    check "$1: no second version of imvscan.toml${sf:+: $sf}" [ -z "$sf" ]
}
asked() { file_has "$1" 'conffile prompt|end of file on stdin|Configuration file .*imvscan\.toml'; }
mode_of() { stat -c '%a' "$1" 2>/dev/null; }

# Readiness: doctor, db check and report health all succeed (exit 0) and doctor shows no FAIL.
health_ready() { # $1 label
    rc=0; run_to "$W/doctor" 60 imv doctor || rc=$?
    if [ "$rc" -eq 0 ] && ! file_has "$W/doctor" '^\[FAIL'; then t_pass "$1: doctor exit 0, no FAIL"; else t_fail "$1: doctor exit $rc: $(grep -a '^\[FAIL' "$W/doctor" | head -n3)"; fi
    rc=0; run_to "$W/dbcheck" 60 imv db check || rc=$?
    if [ "$rc" -eq 0 ] && file_has "$W/dbcheck" '"ok": true'; then t_pass "$1: db check ok"; else t_fail "$1: db check exit $rc"; fi
    rc=0; run_to "$W/health" 60 imv report health || rc=$?
    if [ "$rc" -eq 0 ] && file_has "$W/health" '^Health +: OK'; then t_pass "$1: report health OK"; else t_fail "$1: report health exit $rc: $(grep -a '^Health' "$W/health")"; fi
}

# ---------------------------------------------------------------------------------------------
t_case preflight
if [ -z "$REAL" ]; then t_precond "no $FMT package in $ART"; t_summary; exit $?; fi
for v in PREV FPRE FPOST; do
    eval "f=\$$v"
    [ -n "$f" ] || t_precond "missing lifecycle-test variant $v under $ART/test"
done
if [ -n "$R" ]; then
    [ "$FMT" = deb ] || { t_precond "--root is DEB-only"; t_summary; exit $?; }
    [ "$(id -u)" -eq 0 ] || { t_notexec_required "root-prefix mode needs fakeroot (run: fakeroot sh lifecycle.sh --root R ...)"; t_summary; exit $?; }
    rm -rf "$R"; mkdir -p "$R/var/lib/dpkg/info" "$R/var/lib/dpkg/updates" "$R/etc" "$R/usr" "$R/run"
    : > "$R/var/lib/dpkg/status"; : > "$R/var/lib/dpkg/available"
elif [ "$(id -u)" -ne 0 ]; then
    t_notexec_required "the lifecycle suite needs root on a disposable system (CI container or lab VM)"
    t_summary; exit $?
fi
if [ "$(pm_state)" != absent ] || [ -e "$ETC" ] || [ -e "$VAR" ]; then
    t_precond "imvscan is already present here; the suite needs a clean disposable system"
    t_summary; exit $?
fi
# A minimized image (dpkg path-exclude) installs fewer files than the package holds, so the
# inventory comparison would fail for a reason outside the package (ci-setup.sh lifecycle
# restores normal dpkg behaviour).
if [ "$FMT" = deb ] && grep -qs '^path-exclude' /etc/dpkg/dpkg.cfg.d/*; then
    t_precond "dpkg path-exclude active (minimized image): run ci-setup.sh lifecycle or unminimize first"
    t_summary; exit $?
fi
V_REAL=$(pkgver "$REAL") V_PREV=$(pkgver "$PREV")
t_pass "format $FMT; release $V_REAL; previous $V_PREV; root ${R:-/}"

# ---------------------------------------------------------------------------------------------
t_case prerequisites
if setarch "$(uname -m)" --uname-2.6 true 2>/dev/null; then
    rc=0
    # shellcheck disable=SC2016  # expanded by the inner shell
    ( setarch "$(uname -m)" --uname-2.6 env DPKG="${DPKG:-}" FMT="$FMT" REAL="$REAL" \
        sh -c 'if [ "$FMT" = deb ]; then $DPKG -i "$REAL"; else rpm -Uvh "$REAL"; fi' ) > "$W/prereq" 2>&1 || rc=$?
    check "install refused on a kernel below the floor (exit $rc)" [ "$rc" -ne 0 ]
    check "clear prerequisite message" file_has "$W/prereq" 'prerequisite not met: Linux kernel 2\.6.* older than the supported floor'
    st=$(pm_state)
    case $st in absent | *config-files) t_pass "package not installed after the refusal ($st)" ;; *) t_fail "package state after refusal: $st" ;; esac
    check_not "nothing unpacked (no /usr/bin/imvscan)" [ -e "$R/usr/bin/imvscan" ]
    check_not "no state directory created" [ -e "$VAR" ]
    # dpkg keeps a not-installed record after a failed preinst on a fresh install; clear it.
    [ "$FMT" = deb ] && { $DPKG -P imvscan >/dev/null 2>&1 || true; }
else
    t_notexec "setarch --uname-2.6 unavailable: kernel-floor refusal not exercised"
fi

# ---------------------------------------------------------------------------------------------
t_case fresh-install
# With the portable archive's variable set: the package must still act on its own installation.
export IMVSCAN_ROOT="$W/elsewhere"
rc=0; pm_install "$REAL" > "$W/install" 2>&1 || rc=$?
unset IMVSCAN_ROOT
check_rc "install $V_REAL" 0 "$rc"
check_not "IMVSCAN_ROOT of the caller does not redirect the package scripts" [ -e "$W/elsewhere" ]
[ "$rc" -eq 0 ] || { cat "$W/install"; t_summary; exit $?; }
check "package state installed" [ "$(pm_state)" = "$V_REAL installed" ]
check "post-install notice says nothing is started" file_has "$W/install" 'nothing is started or scheduled'
# Inventory = manifest: every payload and created entry with its type and mode.
bad=0 n=0
while IFS="$(printf '\t')" read -r typ mode owned how path; do
    n=$((n + 1))
    p=$R$path
    case $typ in d) [ -d "$p" ] && [ ! -L "$p" ] ;; f) [ -f "$p" ] && [ ! -L "$p" ] ;; esac || { echo "  missing or wrong type: $path"; bad=$((bad + 1)); continue; }
    # Implicit parents (/usr/bin, /etc, ...) belong to the distribution: presence only (EL ships
    # /usr/bin 0555).
    [ "$owned" = - ] && [ "$how" = payload ] && continue
    m=$(mode_of "$p")
    [ "0$m" = "$mode" ] || [ "$m" = "$mode" ] || { echo "  mode $m != $mode: $path"; bad=$((bad + 1)); }
done < "$INV"
check "all $n manifest entries present with manifest type and mode" [ "$bad" -eq 0 -a "$n" -gt 0 ]
pm_files | sort -u > "$W/pmfiles"
if [ "$FMT" = deb ]; then
    awk -F'\t' '$4 !~ /^created/ {print $5}' "$INV" | sort -u > "$W/invfiles"
    grep -v -x -e '/\.' "$W/pmfiles" | sed "s#^$R##" | sort -u > "$W/pmfiles2"
else
    awk -F'\t' '$3 == "owned" {print $5}' "$INV" | sort -u > "$W/invfiles"
    cp "$W/pmfiles" "$W/pmfiles2"
fi
if cmp -s "$W/invfiles" "$W/pmfiles2"; then t_pass "package file list equals the generated inventory ($(wc -l < "$W/invfiles") paths)"
else t_fail "package file list differs from the inventory: $(diff "$W/invfiles" "$W/pmfiles2" | head -n 8 | tr '\n' ' ')"; fi
if [ "$FMT" = deb ]; then
    cf=$(dpkg-query ${R:+--admindir=$R/var/lib/dpkg} -W -f '${Conffiles}' imvscan | awk '{print $1}')
else
    cf=$(rpm -qc imvscan)
fi
check "no configuration file registered${cf:+: $cf}" [ -z "$cf" ]
check_not "no configuration file installed" [ -e "$ETC/imvscan.toml" ]
# Nothing enabled.
check_not "no cron file or socket unit shipped" grep -a -E -q '\.(socket|path)$|/cron' "$W/pmfiles"
for u in $TIMERS; do check "$u is shipped" grep -a -q -x ".*/usr/lib/systemd/system/$u" "$W/pmfiles"; done
check_not "no systemd enablement created" sh -c "ls '$R'/etc/systemd/system/*.wants/imvscan* '$R'/etc/systemd/system/imvscan* 2>/dev/null | grep -q ."
check_not "no imvscan process running after install" sh -c "for p in /proc/[0-9]*; do readlink \$p/exe; done 2>/dev/null | grep -q -x -e '$R/usr/bin/imvscan' -e '$R/usr/bin/imvscan-update'"
check "no scan and no state database after installation" [ -z "$(find "$VAR/db" "$VAR/reports" -type f 2>/dev/null)" ]
rc=0; run_to "$W/sg" 60 imv signatures verify || rc=$?
check_rc "the bundled rules are an active, verified generation" 0 "$rc"
imv feeds list > "$W/feeds" 2>&1
check "provider definitions installed, only the bundled rules enabled" sh -c "[ \"\$(grep -a -c '\"enabled\": true' '$W/feeds')\" = \"\$(find '$R/usr/share/imvscan/signatures' -mindepth 1 -maxdepth 1 -type d | wc -l)\" ]"
rc=0; run_to "$W/dbc" 60 imv db check || rc=$?
check_rc "db check: no state database yet" 3 "$rc"
check "db check says so" file_has "$W/dbc" 'no state database'
rc=0; run_to "$W/doctor" 60 imv doctor || rc=$?
check_rc "doctor reports ready" 0 "$rc"
mkdir -p "$W/day0"
# shellcheck disable=SC2016  # PHP variable, not a shell expansion
printf '<?php eval(gzinflate(base64_decode($_POST["x"]))); ?>\n' > "$W/day0/shell.php"
printf 'plain text\n' > "$W/day0/clean.txt"
rc=0; imv scan --all --format json "$W/day0" > "$W/day0.json" 2>&1 || rc=$?
check "first scan after installation, no configuration: detection reported (exit 1)" [ "$rc" -eq 1 ]
check "the match names the rule author" grep -a -q '"author": "' "$W/day0.json"
# Permissions.
check "secrets.d is 0700" [ "$(mode_of "$ETC/secrets.d")" = 700 ]
ww=$(find "$R/usr/bin/imvscan" "$R/usr/share/imvscan" "$R/usr/libexec/imvscan" "$ETC" "$VAR" "$R/usr/share/doc/imvscan" -perm -0002 ! -type l 2>/dev/null)
check "no world-writable installed path${ww:+: $ww}" [ -z "$ww" ]
su=$(find "$R/usr/bin/imvscan" "$R/usr/libexec/imvscan" "$R/usr/share/imvscan" -perm /6000 2>/dev/null)
check "no set-uid/set-gid file${su:+: $su}" [ -z "$su" ]
if [ "$REAL_ROOT" -eq 1 ]; then
    no=$(while read -r p; do find "$p" -maxdepth 0 ! -user 0 2>/dev/null; find "$p" -maxdepth 0 ! -group 0 2>/dev/null; done < "$W/invfiles"; find "$ETC" "$VAR" ! -user 0 2>/dev/null)
    check "every installed and created path is root:root${no:+: $(echo "$no" | head -n3)}" [ -z "$no" ]
else
    t_notexec "ownership not observable under fakeroot (asserted by the static archive check and in CI)"
fi
rc=0; run_to "$W/h" 60 imv report health || rc=$?
check_rc "report health after the first scan" 0 "$rc"
rc=0; run_to "$W/cv" 60 imv config validate || rc=$?
check_rc "the built-in configuration validates without a file" 0 "$rc"

# ---------------------------------------------------------------------------------------------
t_case empty-environment
for c in "version" "paths" "status" "doctor" "report health" "config validate" "db info" "feeds list"; do
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    { e1=0; imv $c > "$W/e1" 2>&1 || e1=$?; e2=0; imv_env0 $c > "$W/e2" 2>&1 || e2=$?; }
    if [ "$e1" -eq "$e2" ] && [ "$e2" -ne 2 ] && ! file_has "$W/e2" 'HOME is not set|panicked'; then
        t_pass "env -i imvscan $c: exit $e2, same as with the environment"
    else
        t_fail "env -i imvscan $c: exit $e2 (with environment $e1): $(head -n2 "$W/e2")"
    fi
done

# ---------------------------------------------------------------------------------------------
t_case signature-lifecycle
# Synthetic, self-made rules only (never provider data).
RD=$ETC/rules.d
# Local rules only from here on: the administrator turns the bundled rules off, and package
# operations must keep that choice.
for d in "$R"/usr/share/imvscan/signatures/*/; do
    printf '[feed]\nenabled = false\n' > "$ETC/feeds.d/$(basename "$d").toml"
done
# shellcheck disable=SC2016  # YARA syntax, not shell
printf 'rule pkgtest_a { strings: $a = "IMVSCAN-PKGTEST-MARKER-A" condition: $a }\n' > "$RD/pkgtest-a.yar"
rc=0; run_to "$W/c1" 120 imv signatures compile || rc=$?
check_rc "compile generation A from a local rule" 0 "$rc"
GA=$(sed -n 's/.*"generation": "\([0-9]*\)".*/\1/p' "$W/c1")
check "compile reported generation A ($GA)" [ -n "$GA" ]
cur() { imv signatures status 2>/dev/null | sed -n 's/.*"current": "\([0-9]*\)".*/\1/p'; }
check "signatures status current = A" [ "$(cur)" = "$GA" ]
rc=0; run_to "$W/v" 60 imv signatures verify "$GA" || rc=$?
check_rc "verify A" 0 "$rc"
# shellcheck disable=SC2016  # literal text, not a shell expansion
printf 'rule pkgtest_b { strings: $b = "IMVSCAN-PKGTEST-MARKER-B" condition: $b }\n' > "$RD/pkgtest-b.yar"
rc=0; run_to "$W/c2" 120 imv signatures compile || rc=$?
GB=$(sed -n 's/.*"generation": "\([0-9]*\)".*/\1/p' "$W/c2")
check_rc "compile generation B" 0 "$rc"
check "B is active and differs from A ($GB)" [ -n "$GB" -a "$GB" != "$GA" -a "$(cur)" = "$GB" ]
S=$W/scanroot
mkdir -p "$S"
echo "IMVSCAN-PKGTEST-MARKER-B" > "$S/hit.txt"
echo "clean" > "$S/clean.txt"
rc=0; run_to "$W/s1" 120 imv scan --format json "$S" || rc=$?
check_rc "scan detects the synthetic marker" 1 "$rc"
rc=0; run_to "$W/s2" 120 imv scan --format json "$S/clean.txt" || rc=$?
check_rc "scan of a clean file" 0 "$rc"
# Failed update: only invalid rules -> compile refuses, the last valid generation stays.
mkdir -p "$W/rules-hold"
mv "$RD"/pkgtest-*.yar "$W/rules-hold/"
# shellcheck disable=SC2016  # literal text, not a shell expansion
printf 'rule broken { strings: $a = "x" condition: $missing }\n' > "$RD/pkgtest-broken.yar"
rc=0; run_to "$W/cf" 120 imv signatures compile || rc=$?
check "failed update refused (exit $rc)" [ "$rc" -ne 0 ]
check "last valid generation still current after the failed update" [ "$(cur)" = "$GB" ]
rc=0; run_to "$W/v" 60 imv signatures verify "$GB" || rc=$?
check_rc "B still verifies" 0 "$rc"
rm -f "$RD/pkgtest-broken.yar"
mv "$W/rules-hold"/* "$RD/"
# Interrupted update: SIGKILL during a large compile -> the last valid generation stays.
awk 'BEGIN { for (i = 0; i < 40000; i++) printf "rule bulk_%d { strings: $a = \"IMVSCAN-PKGTEST-BULK-%08d-PADDING\" condition: $a }\n", i, i }' > "$RD/pkgtest-bulk.yar"
before=$(imv signatures status | grep -a -c '"0')
imv signatures compile > "$W/ck" 2>&1 &
cpid=$!
sleep 1
if kill -0 "$cpid" 2>/dev/null; then
    kill -9 "$cpid" 2>/dev/null; wait "$cpid" 2>/dev/null
    after=$(imv signatures status | grep -a -c '"0')
    check "interrupted compile published no generation ($before -> $after entries)" [ "$after" -eq "$before" ]
    check "last valid generation still current after the interruption" [ "$(cur)" = "$GB" ]
    rc=0; run_to "$W/v" 60 imv signatures verify "$GB" || rc=$?
    check_rc "B still verifies after the interruption" 0 "$rc"
else
    wait "$cpid" 2>/dev/null
    t_precond "compile finished within 1 s; interruption not exercised"
fi
rm -f "$RD/pkgtest-bulk.yar"
rc=0; run_to "$W/c3" 180 imv signatures compile --no-activate || rc=$?
check_rc "a compile after the interruption succeeds" 0 "$rc"
rc=0; run_to "$W/rb" 60 imv signatures rollback || rc=$?
check_rc "rollback" 0 "$rc"
check "rollback made A current" [ "$(cur)" = "$GA" ]
rc=0; run_to "$W/v" 60 imv signatures verify "$GA" || rc=$?
check_rc "A verifies after rollback" 0 "$rc"
rc=0; run_to "$W/act" 60 imv signatures activate "$GB" || rc=$?
check_rc "re-activate B" 0 "$rc"
rc=0; run_to "$W/s3" 120 imv scan --format json "$S" || rc=$?
check_rc "scan with B detects again" 1 "$rc"
health_ready "after the signature lifecycle"
imv signatures history > "$W/hist0" 2>&1
imv report list > "$W/rlist0" 2>&1

# Administrator state used by every preservation check below.
# imvscan.toml as the documentation says: a copy of the template, edited.
( umask 027; cat "$R/usr/share/imvscan/examples/imvscan.toml" > "$ETC/imvscan.toml" )
printf '# admin edit: pkgtest marker\n' >> "$ETC/imvscan.toml"
printf '[scan]\nworkers = 3\n' > "$ETC/conf.d/10-pkgtest.toml"
printf 'not-a-real-credential\n' > "$ETC/secrets.d/pkgtest.cred"
chmod 0600 "$ETC/secrets.d/pkgtest.cred"
ADMIN_SUM=$(sha256sum < "$ETC/imvscan.toml")

# ---------------------------------------------------------------------------------------------
t_case reinstall
snap "$W/snap0"
rm -f "$R/usr/share/imvscan/examples/imvscan.toml"
rc=0; pm_reinstall "$REAL" > "$W/re" 2>&1 || rc=$?
check_rc "reinstall the same version" 0 "$rc"
check "deleted package file restored" [ -f "$R/usr/share/imvscan/examples/imvscan.toml" ]
snap "$W/snap1"
check "configuration, secrets, data, signatures and history byte-identical" same_snap "$W/snap0" "$W/snap1"
imv config show > "$W/cs" 2>&1
check "conf.d fragment still effective (workers = 3)" file_has "$W/cs" '"workers": 3'
health_ready "after reinstall"

# ---------------------------------------------------------------------------------------------
t_case downgrade-same-schema
rc=0; pm_downgrade "$PREV" > "$W/dg" 2>&1 || rc=$?
check_rc "downgrade to $V_PREV (same database schema) allowed" 0 "$rc"
check "previous version installed" [ "$(pm_state)" = "$V_PREV installed" ]
snap "$W/snap2"
check "configuration and data byte-identical after the downgrade" same_snap "$W/snap0" "$W/snap2"
check "administrator's imvscan.toml unchanged" [ "$(sha256sum < "$ETC/imvscan.toml")" = "$ADMIN_SUM" ]
health_ready "after the downgrade"

# ---------------------------------------------------------------------------------------------
t_case upgrade
# The administrator decides about the timer: an upgrade and a reinstallation keep that, a removal
# stops it and takes its link away. Where systemd runs (lab VM) with systemctl, else the link alone;
# static.sh runs the scripts with a stand-in systemctl.
check_not "the timer that nobody switched on is still off after reinstallation and downgrade" timer_enabled
timer_switch_on
rm -f "$ETC"/imvscan.toml.dpkg-* "$ETC"/imvscan.toml.rpmnew # of the downgrade
DROPPED=$R/usr/share/imvscan/lifecycle-test-dropped-in-release.txt
check "file shipped only by $V_PREV present before the upgrade" [ -f "$DROPPED" ]
rc=0; pm_install "$REAL" > "$W/up" 2>&1 || rc=$?
check_rc "upgrade $V_PREV -> $V_REAL" 0 "$rc"
check "release version installed" [ "$(pm_state)" = "$V_REAL installed" ]
check "the switched-on timer stays on" timer_on
check_not "the notice does not say that nothing is scheduled" file_has "$W/up" 'nothing is started or scheduled'
check_not "file dropped by the release removed by the upgrade" [ -e "$DROPPED" ]
snap "$W/snap3"
check "configuration, secrets, data, signatures and history byte-identical" same_snap "$W/snap0" "$W/snap3"
check "administrator's edited imvscan.toml kept" [ "$(sha256sum < "$ETC/imvscan.toml")" = "$ADMIN_SUM" ]
check_not "no question about it" asked "$W/up"
no_side_files "after the upgrade"
check_not "no migration (schema unchanged)" file_has "$W/up" 'migrated from schema|did not complete'
imv signatures history > "$W/hist1" 2>&1
imv report list > "$W/rlist1" 2>&1
check "signature generation history unchanged" cmp -s "$W/hist0" "$W/hist1"
check "scan history unchanged" cmp -s "$W/rlist0" "$W/rlist1"
check "B still current" [ "$(cur)" = "$GB" ]
health_ready "after the upgrade"

# ---------------------------------------------------------------------------------------------
t_case automatic-migration
# ADR-059 (revised): the package migrates an older database automatically, with a backup; a
# failed migration does not fail the transaction, leaves the database unchanged and is visible.
# The older database is a real schema-3 fixture (packaging/tests/fixtures/README.md).
FX=$here/fixtures/state-v3.sqlite
DB_SCHEMA=$(db_schema_hdr)
OLD=3
load_old() { rm -f "$DBF-wal" "$DBF-shm" "$DBF.migration.json"; cat "$FX" > "$DBF"; }
if [ ! -f "$FX" ]; then
    t_precond "fixture $FX missing"
elif [ "$DB_SCHEMA" -le "$OLD" ]; then
    t_notexec "this build uses schema $DB_SCHEMA; the schema-$OLD fixture is not older"
else
    cp -p "$DBF" "$W/db.save"
    load_old
    rc=0; pm_reinstall "$REAL" > "$W/mig" 2>&1 || rc=$?
    check_rc "reinstall over a schema-$OLD database succeeds" 0 "$rc"
    check "post-install migrated automatically: one sentence that names the backup" file_has "$W/mig" "^imvscan: state database migrated from schema $OLD to $DB_SCHEMA; backup of the previous database: .*/state\.sqlite\.v$OLD-[0-9TZ]+\.bak$"
    check_not "the JSON for programs is not printed" file_has "$W/mig" '"(migrated|backup|from|to)" *:'
    check "database at schema $DB_SCHEMA" [ "$(db_schema_hdr)" = "$DB_SCHEMA" ]
    bk=$(find "$VAR/db" -maxdepth 1 -name "state.sqlite.v$OLD-*Z*.bak" | sort | tail -n 1)
    check "backup of the older database kept (${bk##*/})" [ -n "$bk" ]
    if [ -n "$bk" ]; then
        check "backup is mode 0600" [ "$(mode_of "$bk")" = 600 ]
        check "backup holds schema $OLD" [ "$(od -An -j60 -N4 -tu1 "$bk" | awk '{print $1*16777216+$2*65536+$3*256+$4}')" = "$OLD" ]
    fi
    check "status file records MIGRATED" file_has "$DBF.migration.json" '"state": *"MIGRATED"'
    rc=0; run_to "$W/mg2" 60 imv db migrate --if-needed || rc=$?
    check_rc "re-run is a no-op" 0 "$rc"
    check "re-run reports already current" file_has "$W/mg2" 'already current'
    rc=0; run_to "$W/di" 60 imv db info || rc=$?
    check_rc "db info after the migration" 0 "$rc"
    check "the fixture's two scan records survived" file_has "$W/di" '"scans": 2'
    rc=0; run_to "$W/dbc" 60 imv db check || rc=$?
    check_rc "db check after the migration" 0 "$rc"
    # A refused migration (exit 3): another process holds the state lock longer than the wait.
    if command -v flock >/dev/null 2>&1; then
        load_old
        s0=$(sha256sum < "$DBF")
        rm -f "$W/locked"
        ( umask 077; exec 9>>"$DBF.lock"; flock 9 && : > "$W/locked"; exec sleep 300 ) & lk=$!
        n=0; while [ ! -e "$W/locked" ] && [ "$n" -lt 50 ]; do n=$((n + 1)); sleep 0.1; done
        rc=0; pm_reinstall "$REAL" > "$W/migr" 2>&1 || rc=$?
        kill "$lk" 2>/dev/null; wait "$lk" 2>/dev/null
        check_rc "package transaction succeeds although the migration was refused" 0 "$rc"
        check "post-install reports the refusal" file_has "$W/migr" 'did not complete \(exit 3\).*refused'
        check "refused: database byte-identical" [ "$(sha256sum < "$DBF")" = "$s0" ]
        check_not "refused: no failure record written or announced" sh -c "[ -e '$DBF.migration.json' ] || grep -q 'migration\.json' '$W/migr'"
        rc=0; run_to "$W/hr" 60 imv report health || rc=$?
        check "report health shows MIGRATION_PENDING (exit $rc)" file_has "$W/hr" 'MIGRATION_PENDING'
        rc=0; run_to "$W/mgr" 120 imv db migrate --if-needed || rc=$?
        check_rc "retry after the lock is released migrates" 0 "$rc"
    else
        t_notexec "flock not available: refused migration not exercised"
    fi
    # A migration that cannot apply, through the package manager: the header says schema $OLD
    # but the tables are already at $DB_SCHEMA, so a step fails and is rolled back (exit 4).
    # (IMVSCAN_FAULT injection exists in debug builds only; packages carry release binaries.)
    db_set_schema "$OLD"
    s0=$(sha256sum < "$DBF")
    rc=0; pm_reinstall "$REAL" > "$W/migf" 2>&1 || rc=$?
    check_rc "package transaction succeeds although the migration failed" 0 "$rc"
    check "post-install reports the failed migration" file_has "$W/migf" 'did not complete \(exit 4\)'
    check "database byte-identical, schema $OLD" [ "$(sha256sum < "$DBF")" = "$s0" ]
    check "status file records MIGRATION_FAILED" file_has "$DBF.migration.json" 'MIGRATION_FAILED'
    rc=0; run_to "$W/hf" 60 imv report health || rc=$?
    check_rc "report health not ready after the failed migration" 3 "$rc"
    check "report health names MIGRATION_FAILED" file_has "$W/hf" 'MIGRATION_FAILED'
    rc=0; run_to "$W/stf" 60 imv status || rc=$?
    check "status shows MIGRATION_FAILED (exit $rc)" file_has "$W/stf" 'MIGRATION_FAILED'
    rm -f "$DBF-wal" "$DBF-shm"
    cat "$FX" > "$DBF"
    rc=0; run_to "$W/mg3" 120 imv db migrate || rc=$?
    check_rc "retry on a sound schema-$OLD database migrates" 0 "$rc"
    check "database at schema $DB_SCHEMA after the retry" [ "$(db_schema_hdr)" = "$DB_SCHEMA" ]
    check "the MIGRATED record replaces MIGRATION_FAILED after the retry" file_has "$DBF.migration.json" '"state": *"MIGRATED"'
    rm -f "$DBF-wal" "$DBF-shm" "$DBF.migration.json" "$VAR/db/state.sqlite.v$OLD-"*.bak
    cp -p "$W/db.save" "$DBF"
    health_ready "after restoring the test database"
fi

# ---------------------------------------------------------------------------------------------
t_case downgrade-newer-schema
db_set_schema $((DB_SCHEMA + 1))
s0=$(sha256sum < "$DBF")
rc=0; pm_downgrade "$PREV" > "$W/dgr" 2>&1 || rc=$?
check "downgrade refused when the database is newer (exit $rc)" [ "$rc" -ne 0 ]
check "refusal message explains the newer schema" file_has "$W/dgr" "schema version $((DB_SCHEMA + 1)) is newer than this version supports \($DB_SCHEMA\)"
check "release version still installed and configured" [ "$(pm_state)" = "$V_REAL installed" ]
check "database untouched" [ "$(sha256sum < "$DBF")" = "$s0" ]
for c in "db info" "report health" "doctor" "report list" "scan --format json $S/clean.txt" "db migrate"; do
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    { rc=0; run_to "$W/nb" 60 imv $c || rc=$?; }
    if [ "$rc" -eq 3 ] && file_has "$W/nb" 'newer'; then
        t_pass "binary refuses the newer schema: '$c' exit 3: $(grep -a -m1 newer "$W/nb" | sed 's/.*state.sqlite: //' | cut -c1-90)"
    else
        t_fail "binary on a newer schema: '$c' exit $rc: $(head -n2 "$W/nb" | tr '\n' ' ' | cut -c1-200)"
    fi
done
rc=0; run_to "$W/nb" 60 imv db check || rc=$?
check_rc "db check (read-only integrity) still works on a newer schema" 0 "$rc"
# `status` is informational (exit 0) but must report the newer schema as unusable, never "no database".
rc=0; run_to "$W/st" 60 imv status || rc=$?
check "'status' reports the newer schema as UNSUPPORTED_NEWER (exit $rc)" sh -c "[ $rc -eq 0 ] && grep -a -q 'UNSUPPORTED_NEWER' '$W/st' && grep -a -q 'newer' '$W/st'"
check "database untouched by the refused commands" [ "$(sha256sum < "$DBF")" = "$s0" ]
cp -p "$W/db.save" "$DBF"

# ---------------------------------------------------------------------------------------------
t_case rollback-as-documented
# The steps of DATABASE_MIGRATION.md section 5, by their bold names, in the order of the document,
# with its own commands. The newer version is played by a database with a newer schema.
DOC=$here/../../docs/operations/DATABASE_MIGRATION.md
[ -f "$DOC" ] || DOC=$here/../DATABASE_MIGRATION.md
if [ ! -f "$DOC" ]; then t_precond "DATABASE_MIGRATION.md not found beside the tests"
else
    sed -n '/^## 5\. /,$p' "$DOC" > "$W/sec5"
    sed -n 's/^[0-9]*\. \*\*\([^*.]*\)\.\{0,1\}\*\*.*/\1/p' "$W/sec5" > "$W/steps"
    BK=$DBF.v$DB_SCHEMA-20260101T000000Z.bak
    rollback_steps() { # FILE with the step names: runs them in that order, stops at the first failure
        while IFS= read -r step <&3; do
            case $step in
                "Stop scans") : ;;
                "Find the backup") [ -f "$BK" ] || return 1 ;;
                "Restore the backup") sh -e "$W/restore.sh" || return 1 ;;
                "Install the older package") pm_downgrade "$PREV" || return 1 ;;
                "Verify") imv db info | grep "\"schema_version\": *$DB_SCHEMA" && imv db check || return 1 ;;
                *) echo "step without a test: $step"; return 1 ;;
            esac
        done 3< "$1"
    }
    # shellcheck disable=SC2016  # literal text, the fence of the code block
    sed -n '/^ *```$/,/^ *```$/{/```/d;p;}' "$W/sec5" | sed "s#/var/lib/imvscan#$VAR#; s#state\.sqlite\.v<OLD>-<TS>Z\.bak#${BK##*/}#" > "$W/restore.sh"
    check "the document has five steps and the restore commands" [ "$(wc -l < "$W/steps") $(grep -c "^ *cp .*${BK##*/} state\.sqlite$" "$W/restore.sh")" = "5 1" ]
    for order in reversed documented; do
        cp -p "$W/db.save" "$DBF"; cp -p "$W/db.save" "$BK"; chmod 0600 "$BK"
        db_set_schema $((DB_SCHEMA + 1))
        if [ "$order" = reversed ]; then
            { grep -v -x 'Restore the backup' "$W/steps"; echo 'Restore the backup'; } > "$W/steps-rev"
            rc=0; rollback_steps "$W/steps-rev" > "$W/roll" 2>&1 || rc=$?
            check "package first, backup second: refused (exit $rc)" [ "$rc" -ne 0 ]
            check "the refusal says that the backup comes first, and names it" file_has "$W/roll" "first put the matching backup back .*${BK##*/}"
            check "release version still installed" [ "$(pm_state)" = "$V_REAL installed" ]
        else
            rc=0; rollback_steps "$W/steps" > "$W/roll" 2>&1 || rc=$?
            check_rc "the steps in the order of the document" 0 "$rc"
            [ "$rc" -eq 0 ] || sed 's/^/    /' "$W/roll"
            check "older version installed" [ "$(pm_state)" = "$V_PREV installed" ]
            check "the database is the backup" [ "$(sha256sum < "$DBF")" = "$(sha256sum < "$BK")" ]
        fi
    done
    pm_install "$REAL" > /dev/null 2>&1
    check "release installed again" [ "$(pm_state)" = "$V_REAL installed" ]
    rm -f "$BK" "$DBF".newer-* "$DBF-wal" "$DBF-shm" "$DBF.migration.json"
    cp -p "$W/db.save" "$DBF"
fi

# ---------------------------------------------------------------------------------------------
t_case failed-upgrade-preinst
pm_downgrade "$PREV" > /dev/null 2>&1
check "starting point: previous version installed" [ "$(pm_state)" = "$V_PREV installed" ]
snap "$W/snap4"
rc=0; pm_install "$FPRE" > "$W/fp" 2>&1 || rc=$?
check "upgrade with a failing pre-install step fails (exit $rc)" [ "$rc" -ne 0 ]
check "injected failure was the cause" file_has "$W/fp" 'injected failure in preinst'
check "previous version still installed and configured" [ "$(pm_state)" = "$V_PREV installed" ]
snap "$W/snap5"
check "configuration and data byte-identical" same_snap "$W/snap4" "$W/snap5"
rc=0; run_to "$W/ver" 30 imv version || rc=$?
check_rc "the installed program still runs" 0 "$rc"
rc=0; pm_install "$REAL" > "$W/rec" 2>&1 || rc=$?
check_rc "recovery: upgrade to the release succeeds" 0 "$rc"
check "release installed after recovery" [ "$(pm_state)" = "$V_REAL installed" ]

# ---------------------------------------------------------------------------------------------
t_case failed-upgrade-postinst
pm_downgrade "$PREV" > /dev/null 2>&1
rm -f "$ETC"/imvscan.toml.dpkg-* "$ETC"/imvscan.toml.rpmnew
snap "$W/snap6"
rc=0; pm_install "$FPOST" > "$W/fq" 2>&1 || rc=$?
if [ "$FMT" = deb ]; then
    check "upgrade with a failing post-install step reports failure (exit $rc)" [ "$rc" -ne 0 ]
else
    # RPM semantics: a failed %post is reported as a warning and the transaction completes.
    check "rpm reports the failed %post scriptlet (exit $rc)" file_has "$W/fq" 'scriptlet failed'
fi
check "injected failure was the cause" file_has "$W/fq" 'injected failure in postinst'
st=$(pm_state)
if [ "$FMT" = deb ]; then
    check "dpkg records the package as not configured ($st)" sh -c "case '$st' in *broken:*) exit 0;; *) exit 1;; esac"
else
    t_pass "rpm records the failed scriptlet and keeps the new files installed ($st)"
fi
snap "$W/snap7"
check "configuration and data byte-identical after the failure" same_snap "$W/snap6" "$W/snap7"
rc=0; run_to "$W/ver" 30 imv version || rc=$?
check_rc "the program still runs" 0 "$rc"
rc=0; pm_reinstall "$REAL" > "$W/rec2" 2>&1 || rc=$?
check_rc "recovery: install the fixed release" 0 "$rc"
check "release installed and configured after recovery" [ "$(pm_state)" = "$V_REAL installed" ]
health_ready "after recovery"
no_side_files "after recovery"

# ---------------------------------------------------------------------------------------------
t_case active-job-guard
JB=$W/many
mkdir -p "$JB"
( cd "$JB" && i=0 && while [ "$i" -lt 400 ]; do mkdir "d$i"; j=0; while [ "$j" -lt 150 ]; do : > "d$i/f$j"; j=$((j + 1)); done; i=$((i + 1)); done )
# Without the library of fakeroot: a stopped process that holds its lock would block every other command.
env -u LD_PRELOAD imv scan --format json --full "$JB" > /dev/null 2>&1 &
jpid=$!
JOB_LIMIT=300
stopped=0
k=0
while [ $k -lt 200 ]; do
    if [ "$(readlink "/proc/$jpid/exe" 2>/dev/null)" = "$R/usr/bin/imvscan" ]; then t_hold "$jpid" "$JOB_LIMIT" "$W/job-late" && stopped=1; break; fi
    kill -0 "$jpid" 2>/dev/null || break
    k=$((k + 1))
done
if [ "$stopped" -eq 1 ]; then
    rc=0; pm_remove > "$W/rmj" 2>&1 || rc=$?
    check "removal refused while a scan runs (exit $rc)" [ "$rc" -ne 0 ]
    check "refusal names the running job and does not kill it" file_has "$W/rmj" 'imvscan is running \(pid [0-9]+\)\. Jobs are never killed'
    st=$(pm_state)
    check "package still installed ($st)" [ "$st" = "$V_REAL installed" ]
    check "the scan process is alive" kill -0 "$jpid"
    rc=0; pm_downgrade "$PREV" > "$W/upj" 2>&1 || rc=$?
    check "upgrade/downgrade refused while a scan runs (exit $rc)" [ "$rc" -ne 0 ]
    check "release version still installed" [ "$(pm_state)" = "$V_REAL installed" ]
    imvscan_purge_plan=$(purge_helper --plan 2>/dev/null | sed -n 's/^plan digest: //p')
    rc=0; purge_helper --apply --confirm "$imvscan_purge_plan" > "$W/pdj" 2>&1 || rc=$?
    check_rc "purge-data refused while a scan runs" 3 "$rc"
    rc=0; t_release "$jpid" || rc=$?
    check_not "no command waited for the stopped scan (limit $JOB_LIMIT seconds)" [ -e "$W/job-late" ]
    check "the scan finished normally after the refusals (exit $rc)" [ "$rc" -le 1 ]
else
    wait "$jpid" 2>/dev/null
    t_precond "could not catch a running scan to hold it; guard not exercised"
fi
jpid=''
rm -rf "$JB"

# ---------------------------------------------------------------------------------------------
t_case remove
check "the timer is still switched on after the upgrades, downgrades and reinstallations" timer_on
snap "$W/snap8"
rc=0; pm_remove > "$W/rm" 2>&1 || rc=$?
check_rc "remove" 0 "$rc"
st=$(pm_state)
if [ "$FMT" = deb ]; then check "dpkg keeps the record for a purge ($st)" [ "$st" = "$V_REAL config-files" ]; else check "package absent ($st)" [ "$st" = absent ]; fi
check_not "program removed" [ -e "$R/usr/bin/imvscan" ]
check_not "updater removed" [ -e "$R/usr/bin/imvscan-update" ]
check "no timer or service of ours is left" timer_gone
if [ "$FMT" = rpm ]; then check "the message names the directories that are kept" file_has "$W/rm" 'kept in: /etc/imvscan /var/lib/imvscan\.'; fi
check "the removal says what is kept" file_has "$W/rm" 'removed; your settings and data are kept in: /etc/imvscan /var/lib/imvscan\. To delete them for good: rm -rf /etc/imvscan /var/lib/imvscan$'
check "the removal says that own scheduled scans stay" file_has "$W/rm" 'scans that you scheduled yourself, for example with cron, are not removed'
check_not "the message names no program of the removed package" file_has "$W/rm" 'imvscan-purge-data|/usr/(bin|libexec)/imvscan'
check_not "package data removed" [ -e "$R/usr/share/imvscan" ]
check_not "runtime directory removed" [ -e "$R/run/imvscan" ]
snap "$W/snap9"
check "data, signatures, history, imvscan.toml, conf.d, secrets kept byte-identical" same_snap "$W/snap8" "$W/snap9"
no_side_files "after the removal"

t_case reinstall-after-remove
rc=0; pm_install "$REAL" > "$W/ri" 2>&1 || rc=$?
check_rc "install again" 0 "$rc"
check "after a removal and a new installation the timer is off" timer_gone
snap "$W/snap10"
check "configuration, data, signatures and history found again unchanged" same_snap "$W/snap8" "$W/snap10"
check "B still current" [ "$(cur)" = "$GB" ]
imv config show > "$W/cs" 2>&1
check "conf.d fragment still effective" file_has "$W/cs" '"workers": 3'
health_ready "after remove and reinstall"

# ---------------------------------------------------------------------------------------------
t_case purge
if [ "$FMT" = deb ]; then
    for d in "$R"/usr/share/imvscan/signatures/*/; do rm -f "$ETC/feeds.d/$(basename "$d").toml"; done
    snap "$W/snap11"
    timer_switch_on
    rc=0; pm_purge > "$W/pg" 2>&1 || rc=$?
    check_rc "dpkg --purge" 0 "$rc"
    check "package fully gone" [ "$(pm_state)" = absent ]
    check_not "imvscan.toml of the older version removed by purge" [ -e "$ETC/imvscan.toml" ]
    check_not "empty administrator directory removed (feeds.d)" [ -e "$ETC/feeds.d" ]
    check "non-empty administrator directories kept (conf.d, rules.d, secrets.d)" [ -f "$ETC/conf.d/10-pkgtest.toml" -a -f "$ETC/rules.d/pkgtest-a.yar" -a -f "$ETC/secrets.d/pkgtest.cred" ]
    check "secrets.d still 0700" [ "$(mode_of "$ETC/secrets.d")" = 700 ]
    check "operational data kept by the package purge (package purge keeps data)" [ -f "$DBF" -a -d "$VAR/signatures/generations/$GB" ]
    check "purge prints where the data is and how to delete it" file_has "$W/pg" 'kept in: /etc/imvscan /var/lib/imvscan\. To delete them for good: rm -rf /etc/imvscan /var/lib/imvscan$'
    check "the purge leaves no timer or service of ours" timer_gone
    rc=0; pm_install "$REAL" > "$W/ri2" 2>&1 || rc=$?
    check_rc "install after purge" 0 "$rc"
    check "data found again after purge + install" [ "$(cur)" = "$GB" ]
else
    t_skip "RPM has no purge phase; the explicit purge is imvscan-purge-data (next case)"
fi

t_case purge-data
rc=0; purge_helper --plan > "$W/plan" 2>&1 || rc=$?
check_rc "purge-data --plan (read-only)" 0 "$rc"
check "plan lists exactly the operational data root" file_has "$W/plan" "delete $VAR "
check_not "plan does not include configuration without --config" file_has "$W/plan" "delete $ETC "
D1=$(sed -n 's/^plan digest: //p' "$W/plan")
check "the printed command names the installed helper" file_has "$W/plan" "^to delete exactly this: $R/usr/libexec/imvscan/imvscan-purge-data --apply --confirm $D1"
check "database still present after --plan" [ -f "$DBF" ]
rc=0; purge_helper --apply --confirm 0000000000000000 > "$W/pa0" 2>&1 || rc=$?
check_rc "apply with a wrong digest refused" 3 "$rc"
: > "$VAR/reports/pkgtest-late-file"
rc=0; purge_helper --apply --confirm "$D1" > "$W/pa1" 2>&1 || rc=$?
check_rc "apply refused when the data changed since the plan" 3 "$rc"
check "nothing deleted by the refused applies" [ -f "$DBF" ]
if [ "$REAL_ROOT" -eq 1 ]; then
    D2=$(purge_helper --plan | sed -n 's/^plan digest: //p')
    rc=0; purge_helper --apply --confirm "$D2" > "$W/pa2" 2>&1 || rc=$?
    check_rc "apply with the fresh plan" 0 "$rc"
    check_not "operational data deleted" [ -e "$VAR" ]
    check "configuration untouched" [ -f "$ETC/conf.d/10-pkgtest.toml" ]
    D3=$(purge_helper --plan --config | sed -n 's/^plan digest: //p')
    rc=0; purge_helper --apply --confirm "$D3" --config > "$W/pa3" 2>&1 || rc=$?
    check_rc "explicit configuration purge (--config)" 0 "$rc"
    check_not "/etc/imvscan deleted" [ -e "$ETC" ]
else
    # Generations are read-only. Fakeroot does not give the right to delete below such a directory, real root has it.
    t_notexec "apply with the fresh plan, with and without --config: needs real root (read-only directories of the generations)"
    chmod -R u+w "$VAR"
    rm -rf "$ETC" "$VAR"
fi
rc=0
if [ "$FMT" = deb ]; then pm_purge > "$W/fin" 2>&1 || rc=$?; else pm_remove > "$W/fin" 2>&1 || rc=$?; fi
check_rc "final package removal" 0 "$rc"
left=$(for p in "$R/usr/bin/imvscan" "$R/usr/bin/imvscan-update" "$R/usr/share/imvscan" "$R/usr/libexec/imvscan" "$R/usr/share/doc/imvscan" "$ETC" "$VAR" "$R/run/imvscan"; do [ -e "$p" ] && echo "$p"; done)
check "system clean after explicit purge${left:+: $left}" [ -z "$left" ]

# ---------------------------------------------------------------------------------------------
t_case configuration-file-transition
# The system is clean again. The previous version registers imvscan.toml, the release does not.
# Every step runs without options and without input, as an unattended update does.
CF=$ETC/imvscan.toml
cf_id() { stat -c '%i %a %u:%g %Y' "$CF" 2>/dev/null; sha256sum < "$CF"; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
pm_downgrade_plain() { if [ "$FMT" = deb ]; then $DPKG -i "$1" < /dev/null; else rpm -Uvh --oldpackage "$1"; fi; }
cf_clean() {
    if [ "$(pm_state)" != absent ]; then if [ "$FMT" = deb ]; then pm_purge; else pm_remove; fi > /dev/null 2>&1; fi
    chmod -R u+w "$VAR" 2>/dev/null
    rm -rf "$ETC" "$VAR"
}
for s in unedited edited; do
    rc=0; pm_install "$PREV" > "$W/cf1" 2>&1 || rc=$?
    check_rc "$s: $V_PREV installed" 0 "$rc"
    check "$s: $V_PREV installs imvscan.toml" [ -f "$CF" ]
    [ "$s" = unedited ] || printf '# admin edit: transition\n[scan]\nworkers = 3\n' >> "$CF"
    cf_id > "$W/cf-id"
    rc=0; pm_install "$REAL" > "$W/cf2" 2>&1 || rc=$?
    check_rc "$s: upgrade to $V_REAL" 0 "$rc"
    check_not "$s: no question" asked "$W/cf2"
    check "$s: same file, mode, owner, time and content after the upgrade" sh -c "[ \"\$(stat -c '%i %a %u:%g %Y' '$CF' 2>/dev/null; sha256sum < '$CF')\" = \"\$(cat '$W/cf-id')\" ]"
    no_side_files "$s, upgrade"
    if [ "$s" = edited ]; then
        imv config show > "$W/cs" 2>&1
        check "edited: the setting is in effect after the upgrade" file_has "$W/cs" '"workers": 3'
    fi
    rc=0; pm_downgrade_plain "$PREV" > "$W/cf3" 2>&1 || rc=$?
    check_rc "$s: downgrade to $V_PREV" 0 "$rc"
    check_not "$s: no question on the downgrade" asked "$W/cf3"
    check "$s: content kept by the downgrade" [ "$(sha256sum < "$CF")" = "$(tail -n 1 "$W/cf-id")" ]
    # rpm compares with the older package only, so an edited file gets its template beside it.
    if [ "$FMT" = deb ] || [ "$s" = unedited ]; then no_side_files "$s, downgrade"; else rm -f "$CF.rpmnew"; fi
    rc=0; pm_install "$REAL" > "$W/cf4" 2>&1 || rc=$?
    check_rc "$s: upgrade again" 0 "$rc"
    no_side_files "$s, second upgrade"
    rc=0; pm_remove > "$W/cf5" 2>&1 || rc=$?
    check_rc "$s: remove" 0 "$rc"
    check "$s: remove keeps the file" [ "$(sha256sum < "$CF")" = "$(tail -n 1 "$W/cf-id")" ]
    no_side_files "$s, remove"
    if [ "$FMT" = deb ]; then
        rc=0; pm_purge > "$W/cf6" 2>&1 || rc=$?
        check_rc "$s: purge" 0 "$rc"
        check_not "$s: purge deletes the file that $V_PREV installed" [ -e "$CF" ]
    fi
    cf_clean
done
if [ "$FMT" = rpm ]; then
    # Killed after the old package was erased and before %posttrans: repeating the upgrade does nothing, a
    # reinstallation runs the scriptlets (INSTALLATION.md).
    rc=0; pm_install "$REAL" > "$W/cfk" 2>&1 || rc=$?
    check_rc "interrupted: $V_REAL installed" 0 "$rc"
    ( umask 027; printf '[scan]\nworkers = 3\n' > "$ETC/.imvscan.toml.kept-by-upgrade" )
    imv config show > "$W/cs" 2>&1
    check "interrupted: the program warns" file_has "$W/cs" 'WARNING: .*kept-by-upgrade'
    rc=0; pm_reinstall "$REAL" > "$W/cfk" 2>&1 || rc=$?
    check_rc "interrupted: reinstallation" 0 "$rc"
    check "interrupted: the reinstallation restores the file" grep -q 'workers = 3' "$CF"
    no_side_files "interrupted, reinstallation"
    cf_clean
fi
rc=0; pm_install "$REAL" > "$W/cf7" 2>&1 || rc=$?
check_rc "own file: $V_REAL installed" 0 "$rc"
printf '[scan]\nworkers = 3\n' > "$CF"
cf_id > "$W/cf-id"
rc=0; pm_reinstall "$REAL" > "$W/cf8" 2>&1 || rc=$?
check_rc "own file: reinstall" 0 "$rc"
if [ "$FMT" = deb ]; then pm_purge > "$W/cf9" 2>&1; else pm_remove > "$W/cf9" 2>&1; fi
cf_id > "$W/cf-id2" 2>&1
check "own file: neither reinstall nor removal (DEB: purge) touches it" cmp -s "$W/cf-id" "$W/cf-id2"
no_side_files "own file"
cf_clean
# What INSTALLATION.md says about a purge once the previous version was installed: dpkg keeps the
# path on record, so the administrator's own file goes too, and conf.d stays.
if [ "$FMT" = deb ]; then
    for s in "written after the upgrade" "written before a downgrade"; do
        rc=0
        if [ "$s" = "written after the upgrade" ]; then
            { pm_install "$PREV" && pm_install "$REAL" && rm -f "$CF"; } > "$W/cf10" 2>&1 || rc=$?
            printf '[scan]\nworkers = 3\n' > "$CF"
        else
            pm_install "$REAL" > "$W/cf10" 2>&1 || rc=$?
            printf '[scan]\nworkers = 3\n' > "$CF"
            { pm_downgrade "$PREV" && pm_install "$REAL"; } >> "$W/cf10" 2>&1 || rc=$?
        fi
        check_rc "own file $s: package steps" 0 "$rc"
        check "own file $s: kept until the purge" grep -q 'workers = 3' "$CF"
        printf '[scan]\nworkers = 2\n' > "$ETC/conf.d/10-own.toml"
        pm_purge > "$W/cf11" 2>&1
        check_not "own file $s: a purge deletes it, as documented" [ -e "$CF" ]
        check "own file $s: a purge keeps conf.d" grep -q 'workers = 2' "$ETC/conf.d/10-own.toml"
        cf_clean
    done
fi

# ---------------------------------------------------------------------------------------------
t_case package-manager-frontend
# The distribution front-end (apt-get, dnf, zypper) instead of dpkg/rpm: declared dependencies
# are resolved against the installed system (repositories disabled, so the verdict does not
# depend on mirrors); upgrade from a version with an administrator-edited conffile, run
# unattended without any --force-conf* option; an immutable administrator file; remove.
FE=''
if [ -n "$R" ]; then t_notexec "front-ends need a real root (CI container or lab VM), not --root"
elif [ "$FMT" = deb ] && command -v apt-get >/dev/null 2>&1; then FE=apt
elif [ "$FMT" = rpm ] && command -v dnf >/dev/null 2>&1; then FE=dnf
elif [ "$FMT" = rpm ] && command -v zypper >/dev/null 2>&1; then FE=zypper
else t_notexec "no apt-get, dnf or zypper for $FMT"; fi
if [ -n "$FE" ]; then
    cat > "$W/bin/fe" <<'EOF'
#!/bin/sh
# fe FRONTEND install FILE | fe FRONTEND remove
# A file argument must be an absolute path: apt-get refuses a relative one and zypper reads a
# bare file name as a package name.
[ "$2" = install ] && set -- "$1" "$2" "$(readlink -f -- "$3")"
# No repositories: apt-get has no --no-download here (it then refuses a local .deb) and resolves
# dependencies from the installed system; zypper reads an empty repository directory (with
# --disable-repositories it also ignores the temporary repository that holds the local file).
NR=$(dirname -- "$0")/no-repos.d
mkdir -p "$NR"
case $1:$2 in
    apt:install) DEBIAN_FRONTEND=noninteractive exec apt-get -y install "$3" ;;
    apt:remove) DEBIAN_FRONTEND=noninteractive exec apt-get -y remove imvscan ;;
    dnf:install) exec dnf -y --disablerepo='*' install "$3" ;;
    dnf:remove) exec dnf -y --disablerepo='*' remove imvscan ;;
    zypper:install) exec zypper -n --reposd-dir "$NR" install --allow-unsigned-rpm "$3" ;;
    zypper:remove) exec zypper -n --reposd-dir "$NR" remove imvscan ;;
esac
echo "fe: unknown request $*" >&2
exit 2
EOF
    chmod 0755 "$W/bin/fe"
    rc=0; run_to "$W/fe1" 300 fe "$FE" install "$PREV" < /dev/null || rc=$?
    check_rc "$FE installs $V_PREV, dependencies resolved from the installed system" 0 "$rc"
    [ "$rc" -eq 0 ] || head -n 20 "$W/fe1"
    check "previous version installed through $FE" [ "$(pm_state)" = "$V_PREV installed" ]
    if [ "$(pm_state)" = "$V_PREV installed" ]; then
        printf '# admin edit: front-end case\n' >> "$ETC/imvscan.toml"
        ADM=$(sha256sum < "$ETC/imvscan.toml")
        IMF=$ETC/conf.d/20-pkgtest-immutable.toml
        printf '[scan]\nworkers = 2\n' > "$IMF"
        IMS=$(sha256sum < "$IMF")
        IMM=0
        chattr +i "$IMF" 2>/dev/null && IMM=1
        rc=0; run_to "$W/fe2" 300 fe "$FE" install "$REAL" < /dev/null || rc=$?
        check "unattended upgrade through $FE did not hang (exit $rc)" [ "$rc" -ne 124 ]
        check "administrator's edited imvscan.toml not overwritten" [ "$(sha256sum < "$ETC/imvscan.toml")" = "$ADM" ]
        check_rc "the upgrade through $FE completes" 0 "$rc"
        [ "$rc" -eq 0 ] || tail -n 5 "$W/fe2"
        check "release installed through $FE" [ "$(pm_state)" = "$V_REAL installed" ]
        check_not "no question about imvscan.toml" asked "$W/fe2"
        no_side_files "upgrade through $FE"
        check_not "file dropped by the release removed by the $FE upgrade" [ -e /usr/share/imvscan/lifecycle-test-dropped-in-release.txt ]
        if [ "$IMM" -eq 1 ]; then
            check "immutable administrator file kept unchanged" [ "$(sha256sum < "$IMF")" = "$IMS" ]
            check "immutable attribute still set after the upgrade" sh -c "lsattr -d '$IMF' | awk '{print \$1}' | grep -q i"
        else
            t_notexec "chattr +i not permitted here (no CAP_LINUX_IMMUTABLE or unsupported file system): immutable administrator file not exercised"
        fi
        rc=0; run_to "$W/fe3" 300 fe "$FE" remove < /dev/null || rc=$?
        check_rc "$FE removes the package" 0 "$rc"
        check_not "program removed" [ -e /usr/bin/imvscan ]
        if [ "$IMM" -eq 1 ]; then
            check "immutable administrator file kept unchanged by the removal" [ "$(sha256sum < "$IMF")" = "$IMS" ]
            check "immutable attribute still set after the removal" sh -c "lsattr -d '$IMF' | awk '{print \$1}' | grep -q i"
            chattr -i "$IMF"
        fi
        st=$(pm_state)
        case $st in absent | *config-files) t_pass "package state after $FE remove: $st" ;; *) t_fail "package state after $FE remove: $st" ;; esac
    else
        t_notexec "upgrade, immutable file and remove through $FE: the previous version was not installed"
    fi
    if [ "$FMT" = deb ]; then dpkg -P imvscan > /dev/null 2>&1 || true; fi
    rm -rf "$ETC" "$VAR"
    left=$(for p in /usr/bin/imvscan /usr/share/imvscan /usr/libexec/imvscan /usr/share/doc/imvscan "$ETC" "$VAR" /run/imvscan; do [ -e "$p" ] && echo "$p"; done)
    check "system clean after the front-end case${left:+: $left}" [ -z "$left" ]
fi

t_summary
