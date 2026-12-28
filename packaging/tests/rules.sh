#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installation lifecycle of the package imvscan-rules beside the program, through the real package manager (DEB and RPM)
# Implements: ADR-018, ADR-042
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — lifecycle cases of the rules package
# =============================================================================
#   rules.sh --artifacts DIR --rules RULES [--format deb|rpm] [--root R]
#
# DIR: the program packages of packaging/build.sh. RULES: the output of rules-release.py packages, with the RPMs of
# packaging/rpm-build.sh: RULES/old and RULES/new, signed with a throwaway key that the program does not trust. So the
# program must refuse both sets and keep its own rules, whatever the package manager does with the packages.
# Root on a disposable system without imvscan, or under fakeroot with --root R (DEB only, dpkg --root). There the
# cases that need real dependencies are NOT_EXECUTED.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=rules
export LC_ALL=C
umask 022

usage() { echo "usage: rules.sh --artifacts DIR --rules RULES [--format deb|rpm] [--root R]" >&2; exit 2; }
ART='' RULES='' FMT='' R=''
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || usage
    case $1 in
        --artifacts) ART=$2 ;;
        --rules) RULES=$2 ;;
        --format) FMT=$2 ;;
        --root) R=${2%/} ;;
        *) usage ;;
    esac
    shift 2
done
if [ ! -d "$ART" ] || [ ! -d "$RULES" ]; then usage; fi
ART=$(cd "$ART" && pwd) RULES=$(cd "$RULES" && pwd)
if [ -z "$FMT" ]; then
    FMT=rpm
    if command -v dpkg >/dev/null 2>&1 && { [ -n "$R" ] || [ -f /etc/debian_version ]; }; then FMT=deb; fi
fi
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-rules-test.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM

one() { # DIR: the one package of this format in it
    for f in "$1"/imvscan_*_amd64.deb "$1"/imvscan-[0-9]*.x86_64.rpm "$1"/imvscan-rules_*_all.deb "$1"/imvscan-rules-*.noarch.rpm; do
        case $FMT:$f in deb:*.deb | rpm:*.rpm) [ -f "$f" ] && { echo "$f"; return 0; } ;; esac
    done
    return 0
}
MAIN=$(one "$ART") OLD=$(one "$RULES/old") NEW=$(one "$RULES/new")
SHARE=$R/usr/share/imvscan-rules

# --- package manager ----------------------------------------------------------------------------
DPKG=dpkg
[ -z "$R" ] || DPKG="dpkg --root=$R --admindir=$R/var/lib/dpkg --force-script-chrootless --force-not-root --log=$W/dpkg.log"
# shellcheck disable=SC2086  # $DPKG holds options
pm_install() { if [ "$FMT" = deb ]; then $DPKG -i "$@" < /dev/null; else rpm -Uvh "$@"; fi; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_downgrade() { if [ "$FMT" = deb ]; then $DPKG -i "$1" < /dev/null; else rpm -Uvh --oldpackage "$1"; fi; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_again() { if [ "$FMT" = deb ]; then $DPKG -i "$1" < /dev/null; else rpm -Uvh --replacepkgs "$1"; fi; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_remove() { if [ "$FMT" = deb ]; then $DPKG -r "$@"; else rpm -e "$@"; fi; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_purge() { [ "$FMT" != deb ] || $DPKG -P imvscan-rules imvscan > /dev/null 2>&1; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_verify() { if [ "$FMT" = deb ]; then $DPKG --verify "$1"; else rpm -V --nodeps "$1"; fi; }
# shellcheck disable=SC2086  # $DPKG holds options
pm_files() { if [ "$FMT" = deb ]; then $DPKG -L "$1" | sed "s#^$R/#/#"; else rpm -ql "$1"; fi; }
pm_version() { # installed version, or nothing
    if [ "$FMT" = deb ]; then
        # shellcheck disable=SC2016  # fields of dpkg-query
        dpkg-query ${R:+--admindir="$R/var/lib/dpkg"} -W -f '${db:Status-Status} ${Version}' "$1" 2>/dev/null | sed -n 's/^installed //p'
    elif rpm -q "$1" >/dev/null 2>&1; then rpm -q --qf '%{VERSION}' "$1"; fi
}
file_version() { if [ "$FMT" = deb ]; then dpkg-deb -f "$1" Version; else rpm -qp --qf '%{VERSION}' "$1" 2>/dev/null; fi; }
file_needs() { if [ "$FMT" = deb ]; then dpkg-deb -f "$1" Depends; else rpm -qp --requires "$1" 2>/dev/null; fi; }
file_suggests() { if [ "$FMT" = deb ]; then dpkg-deb -f "$1" Suggests; else rpm -qp --suggests "$1" 2>/dev/null; fi; }

imv() { if [ -n "$R" ]; then "$R/usr/bin/imvscan" --root "$R" "$@"; else /usr/bin/imvscan "$@"; fi; }
current() { imv signatures status 2>/dev/null | sed -n 's/^ *"current": "\([0-9]*\)".*/\1/p'; }

mkdir -p "$W/sample"
echo 'a harmless file' > "$W/sample/a.txt"
rules_work() { # LABEL: the rules in use are those of the program, and they work
    now=$(current)
    if [ -n "$now" ] && [ "$now" = "$BASE" ]; then t_pass "$1: the active rules are those of the program (generation $now)"
    else t_fail "$1: active generation '$now', the one of the program is '$BASE'"; fi
    rc=0; imv signatures verify > "$W/verify" 2>&1 || rc=$?
    check_rc "$1: the active rules verify" 0 "$rc"
    rc=0; imv scan --format json "$W/sample" > "$W/scan" 2>&1 || rc=$?
    check_rc "$1: a scan is complete" 0 "$rc"
    [ "$rc" -eq 0 ] || head -n 5 "$W/scan"
}
not_activated() { # LABEL: from the output of the operation
    check_not "$1: the set was not activated" file_has "$W/out" 'imvscan-rules: detection rules compiled and activated'
}
state() { # OUT: configuration and compiled rules of the program (scans write reports and metrics)
    find "$R/etc/imvscan" "$R/var/lib/imvscan/signatures" "$R/var/lib/imvscan/feeds" -type f ! -name '*.lock' -exec sha256sum {} + 2>/dev/null | sort > "$1"
}
installed_set() { # LABEL PACKAGE-FILE: exactly the files of this package, unchanged
    v=$(file_version "$2")
    check "$1: version $v is installed" [ "$(pm_version imvscan-rules)" = "$v" ]
    rc=0; pm_verify imvscan-rules > "$W/pmverify" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ] && [ ! -s "$W/pmverify" ]; then t_pass "$1: every file as in the package"
    else t_fail "$1: files differ (exit $rc): $(head -n 3 "$W/pmverify")"; fi
    check "$1: the list has version $v" file_has "$SHARE/rule-set.json" "\"version\": \"$v\""
    for f in rule-set.json.asc release-key.asc; do check "$1: $f is there" [ -s "$SHARE/$f" ]; done
    find "$SHARE" | sed "s#^$R/#/#" | sort > "$W/have"
    pm_files imvscan-rules | grep '^/usr/share/imvscan-rules' | sort > "$W/want"
    if [ -s "$W/have" ] && cmp -s "$W/want" "$W/have"; then t_pass "$1: no other file in its directory ($(wc -l < "$W/have") entries)"
    else t_fail "$1: other files in its directory: $(diff "$W/want" "$W/have" | head -n 4 | tr '\n' ' ')"; fi
    bad=$(find "$SHARE" \( -type d ! -perm 755 \) -o \( -type f ! -perm 644 \) -o -type l)
    check "$1: directories 0755, files 0644, no link${bad:+: $bad}" [ -z "$bad" ]
    if [ -z "$R" ]; then
        bad=$(find "$SHARE" ! -user root -o ! -group root)
        check "$1: everything belongs to root${bad:+: $bad}" [ -z "$bad" ]
    fi
}
sources() { (cd "$SHARE/signatures" && echo *); }
wipe() { # configuration and data; the directory of a generation is read-only
    chmod -R u+w "$R/var/lib/imvscan" 2>/dev/null
    rm -rf "$R/etc/imvscan" "$R/var/lib/imvscan"
}
leftovers() { for p in "$@"; do [ ! -e "$R$p" ] || echo "$p"; done; }

# ------------------------------------------------------------------------------------------------
t_case preflight
for f in "$MAIN" "$OLD" "$NEW"; do
    [ -n "$f" ] || { t_precond "a $FMT package is missing in $ART, $RULES/old or $RULES/new"; t_summary; exit $?; }
done
if [ -n "$R" ] && [ "$FMT" != deb ]; then t_precond "--root is DEB only"; t_summary; exit $?; fi
if [ "$(id -u)" -ne 0 ]; then t_notexec_required "root on a disposable system, or fakeroot with --root"; t_summary; exit $?; fi
if [ -n "$R" ]; then
    rm -rf "$R"; mkdir -p "$R/var/lib/dpkg/info" "$R/var/lib/dpkg/updates" "$R/etc" "$R/usr" "$R/run"
    : > "$R/var/lib/dpkg/status"; : > "$R/var/lib/dpkg/available"
fi
left=$(pm_version imvscan; pm_version imvscan-rules; leftovers /etc/imvscan /var/lib/imvscan /usr/share/imvscan-rules)
[ -z "$left" ] || { t_precond "imvscan is here already; the suite needs a clean disposable system"; t_summary; exit $?; }
t_pass "format $FMT; program $(file_version "$MAIN"); rules $(file_version "$OLD") and $(file_version "$NEW")"

t_case package-fields
file_needs "$OLD" > "$W/dep"
check "the rules need the program from 0.3.0 on" file_has "$W/dep" 'imvscan \(?>= 0\.3\.0~\)?'
file_needs "$MAIN" > "$W/dep"
check_not "the program does not need the rules package" file_has "$W/dep" 'imvscan-rules'
file_suggests "$MAIN" > "$W/dep"
check "the program suggests the rules package" file_has "$W/dep" 'imvscan-rules'

t_case without-the-program
if [ -n "$R" ]; then t_notexec "the libraries of the program are not packages of this root: dependencies are not used here"
else
    rc=0; pm_install "$OLD" > "$W/out" 2>&1 || rc=$?
    check "the rules alone are refused (exit $rc)" [ "$rc" -ne 0 ]
    check "the rules are not installed" [ -z "$(pm_version imvscan-rules)" ]
    pm_purge
    check_not "nothing stays" [ -e "$SHARE" ]
fi

t_case program-alone
[ -z "$R" ] || DPKG="$DPKG --force-depends"
rc=0; pm_install "$MAIN" > "$W/out" 2>&1 || rc=$?
check_rc "the program is installed" 0 "$rc"
[ "$rc" -eq 0 ] || { cat "$W/out"; t_summary; exit $?; }
BASE=$(current)
rules_work "program alone"
check_not "no directory of the rules package" [ -e "$SHARE" ]
rc=0; imv doctor > "$W/doctor" 2>&1 || rc=$?
check_rc "doctor" 0 "$rc"
state "$W/state0"

t_case install
rc=0; pm_install "$OLD" > "$W/out" 2>&1 || rc=$?
check_rc "the rules are installed" 0 "$rc"
installed_set installed "$OLD"
not_activated installed
rules_work installed
pm_files imvscan | sort > "$W/a"; pm_files imvscan-rules | sort > "$W/b"
both=$(comm -12 "$W/a" "$W/b" | while read -r p; do [ -d "$R$p" ] || echo "$p"; done)
check "no file belongs to both packages${both:+: $both}" [ -z "$both" ]
rc=0; imv doctor > "$W/doctor" 2>&1 || rc=$?
check_rc "doctor with the rules package" 0 "$rc"
S_OLD=$(sources)

t_case upgrade
rc=0; pm_install "$NEW" > "$W/out" 2>&1 || rc=$?
check_rc "the newer rules are installed" 0 "$rc"
installed_set upgraded "$NEW"
not_activated upgraded
rules_work upgraded
S_NEW=$(sources)
check "one source came and one went ($S_OLD -> $S_NEW)" [ "$S_NEW" != "$S_OLD" ]

t_case program-again
rc=0; pm_again "$MAIN" > "$W/out" 2>&1 || rc=$?
check_rc "the program is installed again" 0 "$rc"
installed_set "program again" "$NEW"
rules_work "program again"

t_case damaged-set
find "$SHARE/signatures" -name '*.yar' | sort > "$W/yar"
f=$(head -n 1 "$W/yar")
printf '\n// changed\n' >> "$f"
rc=0; pm_verify imvscan-rules > "$W/pmverify" 2>&1 || rc=$?
if [ "$rc" -ne 0 ] || [ -s "$W/pmverify" ]; then t_pass "the package manager sees the changed file"; else t_fail "the changed file $f is not seen"; fi
rc=0; imv signatures compile --if-needed > "$W/out" 2>&1 || rc=$?
check_rc "compile --if-needed" 0 "$rc"
rules_work "changed file"

t_case downgrade
rc=0; pm_downgrade "$OLD" > "$W/out" 2>&1 || rc=$?
check_rc "the older rules are installed over the newer" 0 "$rc"
installed_set downgraded "$OLD"
rules_work downgraded

t_case program-first
if [ -n "$R" ]; then t_notexec "dependencies are not used here"
else
    rc=0; pm_remove imvscan > "$W/out" 2>&1 || rc=$?
    check "the program is not removed while the rules need it (exit $rc)" [ "$rc" -ne 0 ]
    check "the program is still installed" [ -n "$(pm_version imvscan)" ]
    rules_work "after the attempt"
fi

t_case remove
rc=0; pm_remove imvscan-rules > "$W/out" 2>&1 || rc=$?
check_rc "the rules are removed" 0 "$rc"
check "the package is not installed any more" [ -z "$(pm_version imvscan-rules)" ]
left=$(leftovers /usr/share/imvscan-rules /usr/share/doc/imvscan-rules /usr/share/licenses/imvscan-rules)
check "nothing of the package stays${left:+: $left}" [ -z "$left" ]
rules_work removed
state "$W/state1"
if [ -s "$W/state0" ] && cmp -s "$W/state0" "$W/state1"; then t_pass "configuration and compiled rules as before the first installation ($(wc -l < "$W/state0") files)"
else t_fail "configuration or compiled rules changed: $(diff "$W/state0" "$W/state1" | head -n 4 | tr '\n' ' ')"; fi

t_case both-together
rc=0; pm_install "$OLD" > "$W/out" 2>&1 || rc=$?
check_rc "the rules again" 0 "$rc"
rc=0; pm_remove imvscan-rules imvscan > "$W/out" 2>&1 || rc=$?
check_rc "both are removed in one operation" 0 "$rc"
check_not "no warning when the program goes too" file_has "$W/out" 'imvscan-rules: warning'
pm_purge
wipe
rc=0; pm_install "$NEW" "$MAIN" > "$W/out" 2>&1 || rc=$?
check_rc "both are installed in one operation, the rules named first" 0 "$rc"
BASE=$(current)
installed_set together "$NEW"
rules_work together
rc=0; pm_remove imvscan-rules imvscan > "$W/out" 2>&1 || rc=$?
check_rc "both are removed" 0 "$rc"
pm_purge
wipe

if [ -z "$R" ]; then
    t_case front-end
    # The package manager of the distribution, without repositories (as in lifecycle.sh).
    NR=$W/no-repos.d
    mkdir -p "$NR"
    fe() { # install FILE | remove NAME
        if command -v zypper >/dev/null 2>&1; then
            if [ "$1" = install ]; then timeout 300 zypper -n --reposd-dir "$NR" install --allow-unsigned-rpm "$2"
            else timeout 300 zypper -n --reposd-dir "$NR" remove "$2"; fi
        elif command -v dnf >/dev/null 2>&1; then timeout 300 dnf -y --disablerepo='*' "$1" "$2"
        else DEBIAN_FRONTEND=noninteractive timeout 300 apt-get -y "$1" "$2"; fi < /dev/null
    }
    rc=0; fe install "$MAIN" > "$W/out" 2>&1 || rc=$?
    check_rc "the program; no repository has the suggested package" 0 "$rc"
    [ "$rc" -eq 0 ] || tail -n 5 "$W/out"
    BASE=$(current)
    rc=0; fe install "$OLD" > "$W/out" 2>&1 || rc=$?
    check_rc "the rules" 0 "$rc"
    [ "$rc" -eq 0 ] || tail -n 5 "$W/out"
    rc=0; fe install "$NEW" > "$W/out" 2>&1 || rc=$?
    check_rc "the newer rules" 0 "$rc"
    [ "$rc" -eq 0 ] || tail -n 5 "$W/out"
    installed_set front-end "$NEW"
    rules_work front-end
    rc=0; fe remove imvscan > "$W/out" 2>&1 || rc=$?
    check_rc "the program is removed" 0 "$rc"
    check "the rules, which need it, went with it" [ -z "$(pm_version imvscan-rules)$(pm_version imvscan)" ]
    pm_purge
    wipe
fi

t_case clean
left=$(leftovers /usr/bin/imvscan /usr/share/imvscan /usr/share/imvscan-rules /usr/share/doc/imvscan-rules /etc/imvscan /var/lib/imvscan)
check "the system is clean again${left:+: $left}" [ -z "$left" ]
t_summary
