#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Compare invented WordPress, Joomla, Drupal and PrestaShop sites with a reference, with the installed package and without a network
# Implements: ADR-014, SEC-009
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — CMS comparison case
# =============================================================================
# The comparison with official releases as an administrator uses it: the program of the package, its own rules, no
# network. Clean and changed sites of the four applications, a plugin with the list of its publisher, a baseline,
# identical files, and the same numbers in the JSON report, the text and the HTML page.
#
#   cms.sh --artifacts DIR [--format deb|rpm|portable]
# Needs root and the right to create a network namespace; for deb and rpm a disposable system.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
umask 022
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=cms
ART='' FMT=''
while [ $# -gt 0 ]; do
    case $1 in
        --artifacts) ART=$2; shift ;;
        --format) FMT=$2; shift ;;
        *) echo "cms.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
[ -d "$ART" ] || { echo "usage: cms.sh --artifacts DIR [--format deb|rpm|portable]" >&2; exit 2; }
ART=$(cd "$ART" && pwd)
[ -n "$FMT" ] || { if [ -f /etc/debian_version ]; then FMT=deb; else FMT=rpm; fi; }
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-cms.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM
export LC_ALL=C
S=$W/sites REF=$W/references

t_case setup
if [ "$(id -u)" -ne 0 ]; then t_notexec_required "needs root"; t_summary; exit $?; fi
if ! unshare --net true 2>/dev/null; then t_notexec_required "network namespaces not permitted here"; t_summary; exit $?; fi
PKG=
for f in "$ART"/imvscan_*_amd64.deb "$ART"/imvscan-*.x86_64.rpm "$ART"/imvscan-*-x86_64-linux-musl.tar.gz; do
    case $FMT:$f in deb:*.deb | rpm:*.rpm | portable:*.tar.gz) [ -f "$f" ] && PKG=$f ;; esac
done
[ -n "$PKG" ] || { t_precond "no $FMT package in $ART"; t_summary; exit $?; }
PROG=/usr/bin/imvscan
if [ "$FMT" = portable ]; then
    rc=0; tar -xzf "$PKG" --no-same-owner -C "$W" > "$W/i" 2>&1 || rc=$?
    PROG="$W/$(basename "$PKG" .tar.gz)/usr/bin/imvscan --root $W/$(basename "$PKG" .tar.gz)"
elif [ -e /etc/imvscan ] || [ -e /var/lib/imvscan ]; then
    t_precond "imvscan is already present here; the suite needs a clean disposable system"; t_summary; exit $?
elif [ "$FMT" = deb ]; then
    rc=0; dpkg -i "$PKG" > "$W/i" 2>&1 || rc=$?
else
    rc=0; rpm -Uvh "$PKG" > "$W/i" 2>&1 || rc=$?
fi
check_rc "install the release ($FMT)" 0 "$rc"
mkdir "$W/bin"
cat > "$W/bin/imv" <<EOF
#!/bin/sh
exec unshare --net env -i PATH=/usr/bin:/bin $PROG "\$@"
EOF
chmod 0755 "$W/bin/imv"
PATH=$W/bin:$PATH
# The header line only: no address can be reached.
check "the namespace of the program has no route" [ "$(unshare --net cat /proc/self/net/route | wc -l)" -le 1 ]
rc=0; run_to "$W/c" 300 imv signatures compile || rc=$?
check_rc "compile the rules of the package" 0 "$rc"
# Every case below needs these rules.
[ "$rc" -eq 0 ] || { tail -n 5 "$W/c"; t_summary; exit $?; }

# Invented files: only what tells iMVScan which application it is, and one file for each kind of place.
put() { mkdir -p "$(dirname "$1")" && printf '%s\n' "$2" > "$1"; }
wordpress() {
    put "$1/index.php" '<?php // front'
    put "$1/license.txt" 'licence'
    put "$1/wp-admin/about.php" '<?php // about'
    put "$1/wp-content/index.php" '<?php // Silence is golden.'
    put "$1/wp-includes/a/b.php" '<?php // b'
    # shellcheck disable=SC2016  # PHP, not shell
    put "$1/wp-includes/version.php" "$(printf '<?php\n$wp_version = %s;' "'6.5.2'")"
}
joomla() {
    put "$1/administrator/components/com_users/users.php" '<?php // users'
    put "$1/administrator/manifests/files/joomla.xml" '<extension><name>files_joomla</name><version>5.1.0</version></extension>'
    put "$1/components/com_content/content.php" '<?php // content'
    put "$1/includes/app.php" '<?php // app'
    put "$1/index.php" '<?php // front'
    put "$1/libraries/src/Version.php" '<?php // version'
    put "$1/plugins/system/cache/cache.php" '<?php // cache'
    put "$1/templates/cassiopeia/index.php" '<?php // template'
}
drupal() {
    put "$1/core/lib/Drupal.php" "$(printf '<?php\nclass Drupal {\n  const VERSION = %s;\n}' "'10.2.3'")"
    put "$1/core/modules/node/node.module" '<?php // node'
    put "$1/index.php" '<?php // front'
}
prestashop() {
    put "$1/admin/index.php" '<?php // admin'
    put "$1/admin/init.php" '<?php // init'
    put "$1/admin/themes/a.css" 'a'
    put "$1/app/metadata.json" '{"version":"9.2.2","distribution":"classic","distributionVersion":"7.0"}'
    put "$1/classes/Configuration.php" '<?php // configuration'
    put "$1/index.php" '<?php // front'
    put "$1/src/Core/Version.php" "$(printf '<?php\nfinal class Version\n{\n    public const VERSION = %s;\n}' "'9.2.2'")"
}
for a in wordpress joomla drupal prestashop; do "$a" "$REF/$a"; "$a" "$S/$a"; done
# On a real server the websites belong to somebody else than the references. Where a namespace has only root, this is not possible.
chown -R 65534:65534 "$S" 2>/dev/null || true

# with_references FILE FORMAT OPTION...: a scan of all sites with the four references
with_references() {
    out=$1 format=$2
    shift 2
    run_to "$out" 300 imv scan --full --format "$format" --cms-reference "$REF/wordpress" --cms-reference "$REF/joomla" \
        --cms-reference "$REF/drupal" --cms-reference "$REF/prestashop" "$@" "$S"
}
# block FILE: only the block cms_integrity of a JSON report
block() { sed -n '/^  "cms_integrity": {/,/^  }/p' "$1"; }
# total FILE KEY NUMBER: the number for all applications
total() { block "$1" | grep -q -x -E "    \"$2\": $3,?"; }
# site FILE DIR NAME: "1 VERIFIED, 2 MODIFIED, ..." of one application, from the JSON report
site() {
    block "$1" | awk -v want="\"$S/$2\"" '
        /^      [{]/ { path = ""; split("", n) }
        /^        "path": / { path = $2; sub(/,$/, "", path) }
        /^        "files_[a-z]+": [0-9]+,?$/ { k = $1; gsub(/[":]/, "", k); n[k] = $2 + 0 }
        /^      }/ && path == want { printf "%d VERIFIED, %d MODIFIED, %d MISSING, %d UNEXPECTED, %d UNVERIFIABLE\n",
            n["files_verified"], n["files_modified"], n["files_missing"], n["files_unexpected"], n["files_unverifiable"] }'
}
is() { [ "$1" = "$2" ] || { echo "    found:    $1"; echo "    expected: $2"; return 1; }; }

t_case clean
rc=0; with_references "$W/clean.json" json || rc=$?
check_rc "a scan of four clean sites" 0 "$rc"
check "four applications are found" total "$W/clean.json" applications_found 4
check "all of them are VERIFIED" total "$W/clean.json" applications_verified 4
is_site() { is "$(site "$1" "$2")" "$3"; }
check "WordPress: 5 files are equal" is_site "$W/clean.json" wordpress '5 VERIFIED, 0 MODIFIED, 0 MISSING, 0 UNEXPECTED, 0 UNVERIFIABLE'
check "Joomla: 8 files are equal" is_site "$W/clean.json" joomla '8 VERIFIED, 0 MODIFIED, 0 MISSING, 0 UNEXPECTED, 0 UNVERIFIABLE'
check "Drupal: 3 files are equal" is_site "$W/clean.json" drupal '3 VERIFIED, 0 MODIFIED, 0 MISSING, 0 UNEXPECTED, 0 UNVERIFIABLE'
check "PrestaShop: 7 files are equal" is_site "$W/clean.json" prestashop '7 VERIFIED, 0 MODIFIED, 0 MISSING, 0 UNEXPECTED, 0 UNVERIFIABLE'

t_case plugin
P=$S/wordpress/wp-content/plugins/invented
put "$P/invented.php" "$(printf '<?php\n/*\nPlugin Name: Invented\nVersion: 5.3\n*/')"
put "$P/inc/a.php" '<?php echo 2;'
sums() { printf '"%s": {"md5": "%s", "sha256": "%s"}' "$1" "$(md5sum < "$P/$1" | cut -d' ' -f1)" "$(sha256sum < "$P/$1" | cut -d' ' -f1)"; }
put "$W/store/plugins/invented/5.3.json" \
    "{\"plugin\": \"invented\", \"version\": \"5.3\", \"source\": \"https://example.org/\", \"files\": {$(sums invented.php), $(sums inc/a.php)}}"
rc=0; with_references "$W/noref.json" json || rc=$?
check "a plugin without a reference is UNVERIFIABLE" total "$W/noref.json" packages_unverifiable 1
rc=0; with_references "$W/plugin.json" json --cms-store "$W/store" || rc=$?
check_rc "a scan with a store" 0 "$rc"
check "the plugin is equal to the list of its publisher" total "$W/plugin.json" packages_verified 1
put "$P/inc/a.php" '<?php echo 3;'
rc=0; with_references "$W/plugin2.json" json --cms-store "$W/store" || rc=$?
check "a changed plugin is MODIFIED" total "$W/plugin2.json" packages_modified 1
rm -r "$P"
rmdir "$S/wordpress/wp-content/plugins"

t_case baseline
rc=0; run_to "$W/b0" 300 imv baseline create pkgtest-cms "$S" || rc=$?
check_rc "make a baseline of the clean sites" 0 "$rc"

t_case changed
# One changed, one missing and one additional file for each application.
put "$S/wordpress/wp-admin/about.php" '<?php // other'
rm "$S/wordpress/license.txt"
put "$S/wordpress/wp-includes/a/new.php" '<?php // new'
put "$S/joomla/templates/cassiopeia/index.php" '<?php // other'
rm "$S/joomla/includes/app.php"
put "$S/joomla/libraries/src/new.php" '<?php // new'
put "$S/drupal/index.php" '<?php // other'
rm "$S/drupal/core/modules/node/node.module"
put "$S/drupal/core/new.php" '<?php // new'
put "$S/prestashop/classes/Configuration.php" '<?php // other'
rm "$S/prestashop/admin/init.php"
put "$S/prestashop/classes/new.php" '<?php // new'
rc=0; with_references "$W/changed.json" json || rc=$?
check_rc "a difference alone does not change the exit code" 0 "$rc"
run_to "$W/page.html" 60 imv report html || t_fail "the HTML page of the scan"
check "four applications, all MODIFIED" total "$W/changed.json" applications_modified 4
rc=0; with_references "$W/changed.txt" human || rc=$?
for want in 'wordpress:3' 'joomla:6' 'drupal:1' 'prestashop:5'; do
    a=${want%:*}
    numbers="${want#*:} VERIFIED, 1 MODIFIED, 1 MISSING, 1 UNEXPECTED, 0 UNVERIFIABLE"
    check "$a: one file of each kind in the JSON report" is_site "$W/changed.json" "$a" "$numbers"
    # The name of the reference stands before the numbers, so the line is about this application.
    check "$a: the same numbers in the text" file_has "$W/changed.txt" "references/$a [^:]*: $numbers"
    check "$a: the same numbers in the HTML page" file_has "$W/page.html" "references/$a [^:]*: $numbers"
done
for f in wordpress/wp-admin/about.php wordpress/license.txt wordpress/wp-includes/a/new.php joomla/libraries/src/new.php \
    drupal/core/modules/node/node.module prestashop/admin/init.php; do
    check "the text names $f" grep -q -F -e "$S/$f" "$W/changed.txt"
    check "the HTML page names $f" grep -q -F -e "$S/$f" "$W/page.html"
done
rc=0; run_to "$W/b1" 300 imv scan --full --format json --baseline pkgtest-cms --fail-on-change || rc=$?
check_rc "the baseline sees the changes" 5 "$rc"
for k in modified missing unexpected; do check "baseline: 4 $k" file_has "$W/b1" "^    \"$k\": 4,?$"; done

t_case duplicates
mkdir "$S/copies"
# Longer than a cluster, and in no other file.
i=0; while [ "$i" -lt 2000 ]; do echo "invented line $i"; i=$((i + 1)); done > "$S/copies/a.txt"
cp "$S/copies/a.txt" "$S/joomla/copy.txt"
rc=0; run_to "$W/d" 300 imv scan --full --format human --duplicates "$S/copies" "$S/joomla/copy.txt" || rc=$?
check_rc "a scan with --duplicates" 0 "$rc"
check "two identical files are one group with one redundant copy" file_has "$W/d" '1 group of identical files with 1 redundant copy'

t_case no-reference
sed 's/6\.5\.2/6.5.3/' "$REF/wordpress/wp-includes/version.php" > "$S/wordpress/wp-includes/version.php"
rc=0; with_references "$W/other.json" json || rc=$?
check "another version has no reference and no statement" total "$W/other.json" applications_without_reference 1
rc=0; run_to "$W/bad" 60 imv scan --format json --cms-reference "$W/not-there" "$S" || rc=$?
check_rc "a reference that does not exist stops the scan" 3 "$rc"

if [ "$FMT" != portable ]; then
    t_case remove
    rc=0
    if [ "$FMT" = deb ]; then dpkg -P imvscan > "$W/r" 2>&1 || rc=$?; else rpm -e imvscan > "$W/r" 2>&1 || rc=$?; fi
    check_rc "remove" 0 "$rc"
    # Neither directory was here before this suite, see above.
    rm -rf /etc/imvscan /var/lib/imvscan
fi

t_summary
