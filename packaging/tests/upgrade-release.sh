#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Upgrade from the published releases 0.1.0 and 0.2.0 to the packages of this build, with the distribution package manager
# Implements: ADR-018, ADR-042
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — real upgrade cases, download check and negative tests
# =============================================================================
#   upgrade-release.sh fetch DIR                             download the published packages (curl), compare
#                                                            them with published.tsv; one directory for each version
#   upgrade-release.sh run --published DIR --artifacts DIR   as root in a disposable container: apt-get,
#                                                            dnf or zypper, without repositories
#   fakeroot upgrade-release.sh run ... --root R             the DEB through dpkg --root (build host)
#   upgrade-release.sh self-test                             the digest check refuses each fault
#
# Every assertion runs on every system. A run with another number of assertions is a failure.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=upgrade-release
export LC_ALL=C
RECORD=$here/published.tsv
URL=https://github.com/itcmsgr/imvscan/releases/download
RELEASES='0.1.0 0.2.0'
OLD=0.1.0 # the release that rows and verified speak about
# 3 before the cases, 20 in each of the two cases of each of the two releases, 1 for this number.
EXPECTED=84

usage() { echo "usage: upgrade-release.sh fetch DIR | run --published DIR --artifacts DIR [--root R] | self-test" >&2; exit 2; }

rows() { awk -F'\t' -v v="$OLD" '!/^#/ && $1 == v && NF == 3 {print $2, $3}' "$RECORD"; }
# verified DIR: every recorded file is there with its digest, and there are exactly three
verified() {
    n=0
    while read -r f s; do
        [ -f "$1/$f" ] || { echo "missing: $f"; return 1; }
        [ "$(sha256sum < "$1/$f" | cut -d' ' -f1)" = "$s" ] || { echo "wrong digest: $f"; return 1; }
        n=$((n + 1))
    done <<EOF
$(rows)
EOF
    [ "$n" -eq 3 ] || { echo "$n files on record for $OLD, expected 3"; return 1; }
    # The published list names both packages with the same digests.
    rows | while read -r f s; do
        [ "$f" = SHA256SUMS ] || grep -qx "$s  $f" "$1/SHA256SUMS" || { echo "the published list does not confirm $f"; exit 1; }
    done
}

fetch() { # DIR: the files of $OLD
    mkdir -p "$1" || exit 1
    rows | while read -r f _; do
        curl -fsSL --proto '=https' --retry 3 -o "$1/$f" "$URL/v$OLD/$f" || { echo "download failed: $f" >&2; exit 1; }
    done || exit 1
    verified "$1" >&2 || exit 1
    echo "upgrade-release: the published packages of $OLD match the record"
}

self_test() {
    W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-upgrade.XXXXXX")
    trap 'rm -rf "$W"' EXIT INT TERM
    t_case self-test
    rows > "$W/real"
    check "three files on record for $OLD, each with a full digest" [ "$(grep -cE '^[^ /]+ [0-9a-f]{64}$' "$W/real")" -eq 3 ]
    OLD=0.2.0
    check "three files on record for $OLD, each with a full digest" [ "$(rows | grep -cE '^[^ /]+ [0-9a-f]{64}$')" -eq 3 ]
    check_not "the releases have different packages" sh -c "awk -F'\t' '!/^#/ && NF == 3 {print \$3}' '$RECORD' | sort | uniq -d | grep ."
    OLD=0.1.0
    RECORD=$W/record
    good() {
        rm -rf "$W/d"; mkdir "$W/d"
        echo deb > "$W/d/a.deb"; echo rpm > "$W/d/a.rpm"
        (cd "$W/d" && sha256sum a.deb a.rpm > SHA256SUMS && sha256sum a.deb a.rpm SHA256SUMS) | awk -v v="$OLD" '{print v "\t" $2 "\t" $1}' > "$RECORD"
    }
    good; check "files with the recorded digests are accepted" verified "$W/d"
    good; echo x >> "$W/d/a.rpm"; check_not "a changed package is refused" verified "$W/d"
    good; rm "$W/d/a.deb"; check_not "a missing package is refused" verified "$W/d"
    good; sed -i 1d "$RECORD"; check_not "an incomplete record is refused" verified "$W/d"
    good; echo other > "$W/d/SHA256SUMS"; h=$(sha256sum < "$W/d/SHA256SUMS" | cut -d' ' -f1)
    sed -i "s/^\(.*SHA256SUMS\t\).*/\1$h/" "$RECORD"; check_not "a list that does not name the packages is refused" verified "$W/d"
    t_summary
}

mode=${1:-}
[ $# -eq 0 ] || shift
case $mode in
    fetch) [ $# -eq 1 ] || usage; for OLD in $RELEASES; do fetch "$1/$OLD"; done; exit 0 ;;
    self-test) self_test; exit $? ;;
    run) ;;
    *) usage ;;
esac
PUB='' ART='' R=''
while [ $# -gt 1 ]; do
    case $1 in
        --published) PUB=$2 ;;
        --artifacts) ART=$2 ;;
        --root) R=${2%/} ;;
        *) usage ;;
    esac
    shift 2
done
{ [ $# -eq 0 ] && [ -d "$PUB" ] && [ -d "$ART" ]; } || usage
PUB=$(cd "$PUB" && pwd) ART=$(cd "$ART" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-upgrade.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM

if [ -n "$R" ]; then FE=dpkg
elif command -v zypper > /dev/null 2>&1; then FE=zypper
elif command -v dnf > /dev/null 2>&1; then FE=dnf
elif command -v apt-get > /dev/null 2>&1; then FE=apt
else FE=''; fi
t_case preflight
[ -n "$FE" ] || { t_notexec_required "no apt-get, dnf or zypper"; t_summary; exit $?; }
[ "$(id -u)" -eq 0 ] || { t_notexec_required "needs root in a disposable container, or fakeroot with --root"; t_summary; exit $?; }
case $FE in apt | dpkg) glob='imvscan_*_amd64.deb' ;; *) glob='imvscan-*.x86_64.rpm' ;; esac
one() { # DIR: the one package of this format, versioned name
    # shellcheck disable=SC2086  # the pattern is meant to expand
    (cd "$1" && set -- $glob && [ $# -eq 1 ] && [ -f "$1" ] && readlink -f -- "$1")
}
for OLD in $RELEASES; do check "the published packages of $OLD have the recorded digests" verified "$PUB/$OLD"; done
[ "$T_FAIL" -eq 0 ] || { t_summary; exit $?; } # an unknown package is not installed
P1=$(one "$ART")
for OLD in $RELEASES; do
    if [ -z "$(one "$PUB/$OLD")" ] || [ -z "$P1" ]; then t_precond "not exactly one package $glob in $PUB/$OLD and in $ART"; t_summary; exit $?; fi
done
check "the package of this build is the one in its SHA256SUMS" sh -c "cd '$ART' && grep -F '  ${P1##*/}' SHA256SUMS | sha256sum -c --quiet"
ETC=$R/etc/imvscan CF=$R/etc/imvscan/imvscan.toml VAR=$R/var/lib/imvscan
if [ -e "$R/usr/bin/imvscan" ] || [ -e "$R/etc/imvscan" ] || [ -e "$VAR" ]; then t_precond "imvscan is already present"; t_summary; exit $?; fi

NR=$W/no-repos.d
mkdir "$NR"
if [ -n "$R" ]; then
    mkdir -p "$R/var/lib/dpkg/info" "$R/var/lib/dpkg/updates" "$R/etc" "$R/usr" "$R/run"
    : > "$R/var/lib/dpkg/status"; : > "$R/var/lib/dpkg/available"
fi
dpkg_root() { dpkg --root="$R" --force-script-chrootless --force-not-root --force-depends --log="$W/dpkg.log" "$@"; }
# Unattended, as an administrator's automation does it: no input, no option about configuration files.
pm() { # install FILE | remove
    case $FE:$1 in
        apt:install) DEBIAN_FRONTEND=noninteractive apt-get -y install "$2" ;;
        apt:remove) DEBIAN_FRONTEND=noninteractive apt-get -y remove imvscan ;;
        dnf:install) dnf -y --disablerepo='*' install "$2" ;;
        dnf:remove) dnf -y --disablerepo='*' remove imvscan ;;
        zypper:install) zypper -n --reposd-dir "$NR" install --allow-unsigned-rpm "$2" ;;
        zypper:remove) zypper -n --reposd-dir "$NR" remove imvscan ;;
        dpkg:install) dpkg_root -i "$2" ;;
        dpkg:remove) dpkg_root -r imvscan ;;
    esac < /dev/null
}
installed() { # version on record, empty when the package is not installed
    case $FE in
        apt | dpkg) dpkg-query ${R:+--admindir=$R/var/lib/dpkg} -W -f '${db:Status-Status} ${Version}' imvscan 2> /dev/null | sed -n 's/^installed //p' ;;
        *) rpm -q --qf '%{VERSION}' imvscan 2> /dev/null | grep -v 'not installed' ;;
    esac
}
version_in() { case $FE in apt | dpkg) dpkg-deb -f "$1" Version ;; *) rpm -qp --qf '%{VERSION}' "$1" 2> /dev/null ;; esac; }
imv() { "$R/usr/bin/imvscan" ${R:+--root "$R"} "$@" < /dev/null; }
beside() { find "$ETC" -maxdepth 1 \( -name '*.rpmsave' -o -name '*.rpmnew' -o -name '*.dpkg-*' -o -name '.imvscan.toml*' \) 2> /dev/null; }
step() { # LABEL COMMAND...: exit 0 expected; the output is shown on a failure
    l=$1
    shift
    rc=0; "$@" > "$W/o" 2>&1 || rc=$?
    check_rc "$l" 0 "$rc"
    [ "$rc" -eq 0 ] || tail -n 15 "$W/o" | sed 's/^/    | /'
}
scan_works() { # LABEL
    rc=0; imv scan --all --format json "$W/tree" > "$W/scan" 2> "$W/err" || rc=$?
    check_rc "$1: scan reports the synthetic web shell" 1 "$rc"
    check "$1: the report names it" file_has "$W/scan" '"path": ".*/shell\.php"'
}

NEW=$(version_in "$P1")
mkdir "$W/tree"
# shellcheck disable=SC2016  # PHP text; never run
printf '<?php eval(gzinflate(base64_decode($_POST["x"]))); ?>\n' > "$W/tree/shell.php"
printf 'plain text\n' > "$W/tree/clean.txt"

upgrade() { # CASE: from $OLD, with a configuration file that is unedited or edited
    s=$1 P0=$(one "$PUB/$OLD")
    t_case "$OLD-$s"
    step "$FE installs the published $OLD" pm install "$P0"
    check "$OLD is on record" [ "$(installed)" = "$OLD" ]
    # From 0.2.0 on no package has a file below /etc: the administrator copies the template.
    if [ "$OLD" = 0.1.0 ]; then check "$OLD installed imvscan.toml" [ -s "$CF" ]
    else check "$OLD has no imvscan.toml, only a template" sh -c "[ ! -e '$CF' ] && cp '$R/usr/share/imvscan/examples/imvscan.toml' '$CF'"; fi
    workers=2 origin=default
    if [ "$s" = edited ]; then printf '\n# edited by the administrator\n[scan]\nworkers = 3\n' >> "$CF"; workers=3 origin=$CF; fi
    scan_works "$OLD"
    sum=$(sha256sum < "$CF") meta=$(stat -c '%a %u:%g %Y' "$CF")
    step "$FE upgrades to $NEW" pm install "$P1"
    check "$NEW is on record" [ "$(installed)" = "$NEW" ]
    check_not "nothing asked about imvscan.toml" file_has "$W/o" 'conffile prompt|end of file on stdin|Configuration file .*imvscan\.toml'
    check "same content" [ "$(sha256sum < "$CF")" = "$sum" ]
    check "same mode, owner and time ($meta)" [ "$(stat -c '%a %u:%g %Y' "$CF")" = "$meta" ]
    x=$(beside)
    check "no .rpmsave, .rpmnew, .dpkg-* or kept file beside it${x:+: $x}" [ -z "$x" ]
    step "config show" imv config show
    check "workers = $workers is in effect" file_has "$W/o" "\"workers\": $workers"
    check "its origin is $origin" file_has "$W/o" "\"scan\.workers\": \"$origin\""
    check_not "no warning about the configuration" file_has "$W/o" 'WARNING'
    scan_works "$NEW"
    step "db check" imv db check
    step "$FE removes $NEW" pm remove
    check "the program is gone and imvscan.toml is kept" sh -c "[ ! -e '$R/usr/bin/imvscan' ] && [ \"\$(sha256sum < '$CF')\" = '$sum' ]"
    case $FE in apt) dpkg -P imvscan ;; dpkg) dpkg_root -P imvscan ;; esac > /dev/null 2>&1
    chmod -R u+w "$VAR" 2> /dev/null
    rm -rf "$ETC" "$VAR"
}
for OLD in $RELEASES; do
    upgrade unedited
    upgrade edited
done

t_case complete
n=$((T_PASS + T_FAIL + 1))
check "every assertion ran ($n of $EXPECTED)" [ "$n" -eq "$EXPECTED" ]
t_summary
