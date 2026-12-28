#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Scan with the installed package of a tree that is mounted read-only, without a network
# Implements: SEC-001, SEC-002
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — isolated scan case
# =============================================================================
# The installed scanner needs no write access to what it scans and no network (root, disposable system):
# one scan in a mount namespace where the tree is read-only and a network namespace without a route.
#
#   isolated-scan.sh --artifacts DIR [--format deb|rpm]
# Needs the right to create these namespaces (CI: a container of its own with CAP_SYS_ADMIN and without
# the AppArmor profile of Docker; lab VM: root). The other suites run without these rights, so that none
# of them can pass only because of them.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=isolated-scan
ART='' FMT=''
while [ $# -gt 0 ]; do
    case $1 in
        --artifacts) ART=$2; shift ;;
        --format) FMT=$2; shift ;;
        *) echo "isolated-scan.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
[ -d "$ART" ] || { echo "usage: isolated-scan.sh --artifacts DIR [--format deb|rpm]" >&2; exit 2; }
ART=$(cd "$ART" && pwd)
[ -n "$FMT" ] || { if [ -f /etc/debian_version ]; then FMT=deb; else FMT=rpm; fi; }
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-isolated.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM
export LC_ALL=C
S=$W/tree

t_case setup
if [ "$(id -u)" -ne 0 ]; then t_notexec_required "needs root on a disposable system"; t_summary; exit $?; fi
if ! unshare --mount --net true 2>/dev/null; then
    t_notexec_required "mount and network namespaces not permitted here (no CAP_SYS_ADMIN)"; t_summary; exit $?
fi
if [ -e /etc/imvscan ] || [ -e /var/lib/imvscan ]; then
    t_precond "imvscan is already present here; the suite needs a clean disposable system"; t_summary; exit $?
fi
PKG=
for f in "$ART"/imvscan_*_amd64.deb "$ART"/imvscan-*.x86_64.rpm; do
    case $FMT:$f in deb:*.deb | rpm:*.rpm) [ -f "$f" ] && PKG=$f ;; esac
done
[ -n "$PKG" ] || { t_precond "no $FMT package in $ART"; t_summary; exit $?; }
rc=0
if [ "$FMT" = deb ]; then dpkg -i "$PKG" > "$W/i" 2>&1 || rc=$?; else rpm -Uvh "$PKG" > "$W/i" 2>&1 || rc=$?; fi
check_rc "install the release" 0 "$rc"
# shellcheck disable=SC2016  # YARA syntax
printf 'rule pkgtest_iso { strings: $a = "IMVSCAN-PKGTEST-ISOLATED" condition: $a }\n' > /etc/imvscan/rules.d/pkgtest-iso.yar
rc=0; run_to "$W/c" 180 imvscan signatures compile || rc=$?
check_rc "compile with a local rule" 0 "$rc"
mkdir -p "$S"
echo IMVSCAN-PKGTEST-ISOLATED > "$S/hit.txt"
echo clean > "$S/clean.txt"

t_case isolated-scan
tree_state() { find "$S" -printf '%y %m %U:%G %s %T@ %C@ %A@ %p\n' | sort; find "$S" -type f -exec sha256sum {} + | sort; }
cat > "$W/isolated" <<'EOF'
#!/bin/sh
# isolated TREE COMMAND...: exit 90 = the tree is still writable or cannot be mounted, 91 = there is a network.
tree=$1
shift
mount --bind "$tree" "$tree" && mount -o remount,bind,ro "$tree" || exit 90
if touch "$tree/probe" 2>/dev/null; then exit 90; fi
# The header line only: no address can be reached.
[ "$(wc -l < /proc/self/net/route)" -le 1 ] || exit 91
exec "$@"
EOF
chmod 0755 "$W/isolated"
# Read once before the comparison, so that the access times do not change because of the comparison itself.
tree_state > /dev/null
tree_state > "$W/tree0"
rc=0; run_to "$W/iso" 120 unshare --mount --net "$W/isolated" "$S" imvscan scan --full --format json "$S" || rc=$?
if [ "$rc" -eq 90 ] || [ "$rc" -eq 91 ]; then
    t_precond "no read-only tree or no empty network namespace (exit $rc): $(tail -n 2 "$W/iso" | tr '\n' ' ')"
else
    check_rc "a scan of a read-only tree without a network detects the marker" 1 "$rc"
    check "it read both files" file_has "$W/iso" '"files_scanned": 2'
    check_not "no file is incomplete" file_has "$W/iso" '"files_incomplete": [1-9]'
    check_not "it names no operational failure" file_has "$W/iso" 'OPERATIONAL FAILURE|INTERNAL FAILURE'
    tree_state > "$W/tree1"
    check "content, owners, modes and times of the tree are unchanged" cmp "$W/tree0" "$W/tree1"
    check_not "the namespace left no mount behind" grep -q -F " $S " /proc/self/mountinfo
fi

t_case remove
rc=0
if [ "$FMT" = deb ]; then dpkg -P imvscan > "$W/r" 2>&1 || rc=$?; else rpm -e imvscan > "$W/r" 2>&1 || rc=$?; fi
check_rc "remove" 0 "$rc"

t_summary
