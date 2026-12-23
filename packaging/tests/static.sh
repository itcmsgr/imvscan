#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Static artifact checks: checksums, provenance, owners, modes, inventory and script-function unit tests
# Implements: ADR-028, ADR-018
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — artifact and script checks
# Assisted-by: Claude Code (Anthropic) — automatic-migration step unit checks
# =============================================================================
# Static checks of the built artifacts (no root, no installation): checksums, experimental
# identification, provenance, archive owners and modes, inventory = manifest, conffiles,
# maintainer-script rules, and unit tests of the script functions (platform floors, schema
# guard, migration notice, purge-data plan).
#
#   static.sh --artifacts DIR
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=static
ART=${2:-}
if [ "${1:-}" != --artifacts ] || [ ! -d "$ART" ]; then echo "usage: static.sh --artifacts DIR" >&2; exit 2; fi
ART=$(cd "$ART" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-static.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM
export LC_ALL=C

# names_stable LISTING: readelf -sW output with functions in it and no __anon_NUMBER (see packaging/build.sh).
names_stable() { grep -q ' FUNC ' "$1" && ! grep -qE ' __anon_[0-9]+$' "$1"; }
symbols_stable() { readelf -sW "$1" > "$W/symbols" 2>/dev/null && names_stable "$W/symbols"; }

t_case harness
check "verdict rules of the harness (a run of skips, timeouts or nothing is never a pass)" t_selftest
printf '%s\n' '1: 0 9 FUNC GLOBAL DEFAULT 6 main' > "$W/names"
check "symbol rule accepts ordinary names" names_stable "$W/names"
printf '%s\n' '2: 0 9 OBJECT LOCAL DEFAULT 1 __anon_268446460' >> "$W/names"
check_not "symbol rule refuses a name with a compiler thread number" names_stable "$W/names"
: > "$W/names"
check_not "symbol rule refuses an empty listing" names_stable "$W/names"

t_case checksums
if [ -f "$ART/SHA256SUMS" ]; then
    rc=0; (cd "$ART" && sha256sum -c --quiet SHA256SUMS) > "$W/sums" 2>&1 || rc=$?
    check_rc "SHA256SUMS verifies" 0 "$rc"
    n=$(wc -l < "$ART/SHA256SUMS")
    check "SHA256SUMS lists the DEB and the portable archive at least ($n)" [ "$n" -ge 2 ]
    check_not "no lifecycle-test variant in the release checksums" file_has "$ART/SHA256SUMS" 'test/'
else
    t_fail "no SHA256SUMS in $ART"
fi
check "installer listed in SHA256SUMS" file_has "$ART/SHA256SUMS" '  install\.sh$'
check "fixed download names: byte-identical copies, listed with the same digest" "$here/../downloads.sh" check "$ART"
check "installer in the release equals packaging/install.sh" cmp -s "$ART/install.sh" "$here/../install.sh"

t_case sbom
for t in gnu musl; do
    f=
    for g in "$ART"/imvscan-*-x86_64-linux-"$t".cdx.json; do [ -f "$g" ] && f=$g; done
    if [ -z "$f" ]; then t_fail "no CycloneDX SBOM for the $t build in $ART"; continue; fi
    check "SBOM for the $t build listed in SHA256SUMS" file_has "$ART/SHA256SUMS" "  ${f##*/}\$"
    if python3 -c 'import tomllib' 2>/dev/null; then
        check "SBOM $t: CycloneDX rules S1-S6 against Cargo.lock" python3 -I "$here/../pkgtool.py" sbom-check --file "$f" --lock "$here/../../Cargo.lock"
        [ "$t" = musl ] || check "SBOM rules reject every mutation" python3 -I "$here/../pkgtool.py" sbom-self-test --file "$f" --lock "$here/../../Cargo.lock"
    else
        t_notexec "SBOM $t rule check: python3 with tomllib not available here (runs in the build job)"
    fi
done

DEB=
for f in "$ART"/imvscan_*_amd64.deb; do [ -f "$f" ] && DEB=$f; done
RPM=
for f in "$ART"/imvscan-*.x86_64.rpm; do [ -f "$f" ] && RPM=$f; done
TGZ=
for f in "$ART"/imvscan-*-x86_64-linux-musl.tar.gz; do [ -f "$f" ] && TGZ=$f; done

provenance_ok() { # $1 file, $2 expected binary sha256
    file_has "$1" '^Product: iMVScan' &&
        file_has "$1" '^Version: [0-9]+\.[0-9]+\.[0-9]+$' &&
        file_has "$1" '^Package version: [0-9]+\.[0-9]+\.[0-9]+(~rc[0-9]+)? \(PREVIEW' &&
        file_has "$1" '^Commit: ([0-9a-f]{40}|UNKNOWN)$' &&
        file_has "$1" '^Tree identity: (t2-[0-9a-f]{16}|UNKNOWN)$' &&
        file_has "$1" '^Build state: (CLEAN|DIRTY|UNKNOWN)$' &&
        file_has "$1" '^Target: x86_64-unknown-linux-(gnu|musl) ' &&
        file_has "$1" '^Compiler: rustc [0-9]' &&
        file_has "$1" '^Profile: release' &&
        file_has "$1" "^Binary SHA256: $2\$"
}

# licences_ok TEXTS NOTICES: complete third-party files, and every inventory row has its entry in the texts.
licences_ok() {
    for w in '^Combined-License: MPL-2\.0 AND ' '^musl libc ' '^Rust standard library' '^LLVM libunwind' '^SQLite ' \
        'UNICODE LICENSE V3' 'LLVM Exceptions to the Apache 2\.0 License' 'Victor M\. Alvarez|VirusTotal'; do
        file_has "$1" "$w" || { echo "missing in licence texts: $w"; return 1; }
    done
    awk -F' [|] ' '/^[|] [a-zA-Z0-9_-]+ [|] [0-9]+[.][0-9]/ {sub(/^[|] /,"",$1); split($2,v," "); print $1" "v[1]}' "$2" | sort -u > "$W/lic-rows"
    [ "$(wc -l < "$W/lic-rows")" -ge 100 ] || { echo "inventory has too few rows"; return 1; }
    while IFS= read -r c; do grep -qxF "$c" "$1" || { echo "no licence entry for $c"; return 1; }; done < "$W/lic-rows"
}
# The check itself must refuse a file with one component removed.
licences_refuse() {
    grep -vxF "$(sed -n 5p "$W/lic-rows")" "$1" > "$W/lic-cut"
    ! licences_ok "$W/lic-cut" "$2" > /dev/null
}

# rules_licensed SIGNATURES-DIR EXPRESSION [COPYRIGHT]: every bundled rule source in the payload has
# each licence of its record in the RPM License tag, and with COPYRIGHT its paragraph in that file.
rules_licensed() {
    n=0
    for d in "$1"/*/; do
        [ -f "$d/bundle.toml" ] || { echo "no licence record in $d"; return 1; }
        n=$((n + 1)) s=$(basename "$d")
        sed -n 's/^licence = "\(.*\)"$/\1/p' "$d/bundle.toml" | sort -u > "$W/rule-lic"
        [ -s "$W/rule-lic" ] || { echo "no licence on record for $s"; return 1; }
        while IFS= read -r l; do
            if [ -n "$2" ]; then case " AND $2 AND " in *" AND $l AND "*) ;; *) echo "$s: $l is not in the License tag"; return 1 ;; esac; fi
            [ -z "${3:-}" ] || awk -v p="usr/share/imvscan/signatures/$s/" -v l="$l" '/^Files: / {f = index($2, p) == 1} f && $0 == "License: " l {ok = 1} END {exit !ok}' "$3" ||
                { echo "$s: no paragraph with $l in the copyright file"; return 1; }
        done < "$W/rule-lic"
    done
    [ "$n" -gt 0 ] || { echo "no rule source in $1"; return 1; }
}
# The check itself must refuse metadata that says only what the program is licensed under.
rules_refused() { ! rules_licensed "$@" > /dev/null; }

# ---------------------------------------------------------------------------------------------
t_case deb
if [ -z "$DEB" ]; then t_fail "no DEB in $ART"
elif ! command -v dpkg-deb >/dev/null 2>&1; then t_notexec "dpkg-deb not available"
else
    v=$(dpkg-deb -f "$DEB" Version)
    check "version is a release or a release candidate ($v)" grep -qxE '[0-9]+\.[0-9]+\.[0-9]+(~rc[0-9]+)?' <<EOF
$v
EOF
    dpkg-deb -f "$DEB" Description > "$W/desc"
    check "description says PREVIEW, experimental" file_has "$W/desc" 'PREVIEW, experimental'
    check "glibc floor is a dependency" sh -c "dpkg-deb -f '$DEB' Depends | grep -q 'libc6 (>= 2.34)'"
    dpkg-deb -c "$DEB" > "$W/c"
    check "every archive member is root/root" sh -c "! awk '\$2 != \"root/root\"' '$W/c' | grep -q ."
    check_not "no world-writable member" sh -c "awk '{print \$1}' '$W/c' | grep -q '^.\{7\}w'"
    check_not "no set-uid/set-gid member" sh -c "awk '{print \$1}' '$W/c' | grep -q '^...[sS]\|^......[sS]'"
    awk '{print substr($1,1,1), $NF}' "$W/c" | sed 's#^\(.\) \./#\1 /#; s#/$##' | grep -v ' $' | awk '{print ($1=="d"?"d":"f"), $2}' | sort > "$W/members"
    awk -F'\t' '$4 !~ /^created/ {print $1, $5}' "$ART/inventory-deb.tsv" | sort > "$W/inv"
    if cmp -s "$W/members" "$W/inv"; then t_pass "archive members equal the manifest inventory ($(wc -l < "$W/inv"))"
    else t_fail "archive differs from the inventory: $(diff "$W/inv" "$W/members" | head -n 6 | tr '\n' ' ')"; fi
    mkdir -p "$W/ctl" "$W/fs"
    dpkg-deb -e "$DEB" "$W/ctl"
    dpkg-deb -x "$DEB" "$W/fs"
    check_not "no conffile" [ -e "$W/ctl/conffiles" ]
    check "no file below /etc" [ -z "$(find "$W/fs/etc" ! -type d)" ]
    for s in preinst postinst prerm postrm; do
        f=$W/ctl/$s
        check "$s: POSIX sh syntax" sh -n "$f"
        check_not "$s: enables, starts or schedules nothing (no systemctl, crontab, timers)" file_has "$f" '(^|[;&| ])(systemctl|crontab|at|deb-systemd-invoke|update-rc\.d|invoke-rc\.d)[[:space:]]'
        check_not "$s: no network tool" file_has "$f" '(^|[;&| ])(curl|wget|nc)[[:space:]]'
        check_not "$s: no bare assignment from a grep substitution (SH-3)" file_has "$f" '=\$\(grep'
        # Every call of the binary's db command, however the binary is spelled ("$@", "$IMV_BIN").
        # shellcheck disable=SC2016  # literal patterns
        calls=$(grep -E '"(\$@|\$R\$IMV_BIN|\$IMV_BIN)"[^|]* db [a-z]' "$f")
        # shellcheck disable=SC2016  # literal text, not a shell expansion
        check "$s: the only database command is the automatic migration" \
            [ "$calls" = '    out=$("$@" db migrate --if-needed --lock-timeout 30 2>&1) || rc=$?' ]
        check_not "$s: never opens the database itself" file_has "$f" '(^|[;&| (])sqlite3[[:space:]]'
        if command -v shellcheck >/dev/null 2>&1; then check "$s: shellcheck clean" shellcheck -s sh -e SC2154,SC2034 "$f"; else t_notexec "$s: shellcheck not installed"; fi
    done
    sha=$(sha256sum < "$W/fs/usr/bin/imvscan" | cut -d' ' -f1)
    if command -v readelf >/dev/null 2>&1; then
        check "no symbol name depends on the compiler thread" symbols_stable "$W/fs/usr/bin/imvscan"
    else
        t_notexec "readelf not available: symbol names not inspected"
    fi
    check "BUILD-PROVENANCE complete and matches the packaged binary" provenance_ok "$W/fs/usr/share/doc/imvscan/BUILD-PROVENANCE" "$sha"
    docs=$W/fs/usr/share/doc/imvscan
    check "third-party licence texts complete" licences_ok "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "licence check refuses a missing component" licences_refuse "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "copyright names the third-party part and its texts" sh -c "grep -q '^License: MPL-2.0 and third-party-components\$' '$docs/copyright' && grep -q 'THIRD_PARTY_LICENSES.txt' '$docs/copyright'"
    sig=$W/fs/usr/share/imvscan/signatures
    check "copyright has the licence of every bundled rule source" rules_licensed "$sig" '' "$docs/copyright"
    sed '/^Files: usr.share.imvscan.signatures.eset/,/^$/d' "$docs/copyright" > "$W/cut-copyright"
    check "that check refuses a copyright file without one source" rules_refused "$sig" '' "$W/cut-copyright"
    check "no build-host path leaks into the binary" sh -c "! grep -a -q -e '/home/' -e '/tmp/claude' '$W/fs/usr/bin/imvscan'"
    check "man pages are compressed" [ -n "$(find "$W/fs/usr/share/man/man1" -name '*.1.gz')" -a -z "$(find "$W/fs/usr/share/man/man1" -name '*.1')" ]

    # Unit tests of the shared script functions, from the shipped preinst.
    sed '$d' "$W/ctl/preinst" > "$W/fn.sh"
    # shellcheck disable=SC1091  # generated at test time
    ut() { (DPKG_ROOT=$W/root; export DPKG_ROOT; . "$W/fn.sh"; "$@") > "$W/ut" 2>&1; }
    for c in "5.14.0-427.el9.x86_64 5.14 0" "6.8.0-106-generic 5.14 0" "5.13.19 5.14 1" "4.18.0-553.el8 5.14 1" "5.15 5.14 0" "2.34 2.34 0" "2.31 2.34 1" "2.39 2.34 0" "garbage 5.14 2"; do
        # shellcheck disable=SC2086  # three fields
        set -- $c
        rc=0; ut imv_ge "$1" "$2" || rc=$?
        check_rc "floor compare $1 >= $2" "$3" "$rc"
    done
    mkdir -p "$W/root/var/lib/imvscan/db"
    db=$W/root/var/lib/imvscan/db/state.sqlite
    hdr() { head -c 100 /dev/zero > "$db"; printf '%b' "\\000\\000\\000\\$(printf '%03o' "$1")" | dd of="$db" bs=1 seek=60 count=4 conv=notrunc 2>/dev/null; }
    sch=$(sed -n "s/^IMV_DB_SCHEMA='\([0-9]*\)'$/\1/p" "$W/ctl/preinst")
    hdr $((sch + 1)); rc=0; ut imv_schema_guard || rc=$?
    check "schema guard refuses a newer database" [ "$rc" -ne 0 ]
    check "schema guard message is explicit" file_has "$W/ut" "schema version $((sch + 1)) is newer than this version supports \($sch\)"
    hdr "$sch"; rc=0; ut imv_schema_guard || rc=$?
    check_rc "schema guard accepts the current schema" 0 "$rc"
    : > "$db-wal"; printf x > "$db-wal"; rc=0; ut imv_schema_guard || rc=$?
    check "schema guard refuses while a write-ahead log is pending" [ "$rc" -ne 0 ]
    rm -f "$db-wal"
    # Automatic migration: a stand-in binary records its call; the step never fails.
    mkdir -p "$W/root/usr/bin"
    fake() { printf '#!/bin/sh
echo "$*" > "%s/called"
%s
' "$W" "$1" > "$W/root/usr/bin/imvscan"; chmod 0755 "$W/root/usr/bin/imvscan"; rm -f "$W/called"; }
    fake 'echo "{\"migrated\": true}"; exit 0'
    hdr "$sch"; rc=0; ut imv_auto_migrate || rc=$?
    check "current schema: no migration call" sh -c "[ $rc -eq 0 ] && [ ! -e '$W/called' ]"
    hdr $((sch - 1)); rc=0; ut imv_auto_migrate || rc=$?
    check_rc "older schema: migration step succeeds" 0 "$rc"
    check "it runs db migrate --if-needed in the root" file_has "$W/called" "--root $W/root db migrate --if-needed --lock-timeout 30"
    check "it reports the migration" file_has "$W/ut" "migrated from schema $((sch - 1)) to $sch"
    fake 'echo "imvscan: OPERATIONAL FAILURE: injected" >&2; exit 4'
    rc=0; ut imv_auto_migrate || rc=$?
    check_rc "a failed migration does not fail the package step" 0 "$rc"
    check "a rolled-back migration points to its record" file_has "$W/ut" 'recorded in .*migration\.json'
    check "the failure is printed with the binary's message" sh -c "grep -q 'did not complete (exit 4)' '$W/ut' && grep -q 'OPERATIONAL FAILURE: injected' '$W/ut'"
    fake 'echo "imvscan: not started: the database is in use" >&2; exit 3'
    rc=0; ut imv_auto_migrate || rc=$?
    check_rc "a refused migration does not fail the package step" 0 "$rc"
    check "a refusal is reported as refused" file_has "$W/ut" 'did not complete \(exit 3\).*refused'
    check_not "a refusal names no failure record (none is written)" file_has "$W/ut" 'migration\.json'
    fake 'echo "{\"migrated\": false, \"reason\": \"already current\"}"; exit 0'
    rc=0; ut imv_auto_migrate || rc=$?
    check_rc "nothing to migrate: step succeeds" 0 "$rc"
    check_not "exit 0 without a migration is never reported as migrated" file_has "$W/ut" 'migrated from schema'
    fake 'exit 0'
    rc=0; ut imv_auto_migrate || rc=$?
    check "exit 0 without a result is not confirmed" sh -c "[ $rc -eq 0 ] && grep -q 'not confirmed' '$W/ut' && ! grep -q 'migrated from schema' '$W/ut'"
    # Rules: what the package activates, and own edits that wait for the administrator.
    for own in true false; do
        fake "printf '{\n  \"activated\": true,\n  \"own_rules_not_compiled\": $own\n}\n'"
        rc=0; ut imv_provision_rules || rc=$?
        check_rc "rules step succeeds (own edits: $own)" 0 "$rc"
        check "rules step reports the activation (own edits: $own)" file_has "$W/ut" 'detection rules compiled and activated'
        n=$(grep -c 'not compiled.*imvscan signatures compile' "$W/ut")
        check "uncompiled own edits are named only when there are some ($n)" [ "$own:$n" = true:1 -o "$own:$n" = false:0 ]
    done
    rm -f "$W/root/usr/bin/imvscan"
    rc=0; ut imv_auto_migrate || rc=$?
    check_rc "a missing binary does not fail the package step" 0 "$rc"
    check "a missing binary: state not confirmed" file_has "$W/ut" 'did not complete \(exit 127\).*not confirmed'
    check_not "a missing binary: never claims an unchanged database" file_has "$W/ut" 'unchanged'
    rm -f "$db"; rc=0; ut imv_schema_guard || rc=$?
    check_rc "no database: guard passes" 0 "$rc"
    mkdir -p "$W/proot/var/lib/imvscan/db" && printf data > "$W/proot/var/lib/imvscan/db/state.sqlite"
    rc=0; "$W/fs/usr/libexec/imvscan/imvscan-purge-data" --plan --root "$W/proot" > "$W/pp" 2>&1 || rc=$?
    check_rc "purge-data --plan in a root" 0 "$rc"
    check "purge-data plan names only the data root" sh -c "grep -q 'delete $W/proot/var/lib/imvscan ' '$W/pp' && ! grep -q 'etc/imvscan' '$W/pp'"
    check "purge-data --plan deleted nothing" [ -f "$W/proot/var/lib/imvscan/db/state.sqlite" ]
fi

# ---------------------------------------------------------------------------------------------
t_case rpm
if [ -z "$RPM" ]; then
    t_notexec "no RPM in $ART (built by rpmbuild in an EL container: CI or lab VM)"
elif ! command -v rpm >/dev/null 2>&1; then
    t_notexec "rpm not available here"
else
    v=$(rpm -qp --qf '%{VERSION}' "$RPM" 2>/dev/null)
    check "version is a release or a release candidate ($v)" grep -qxE '[0-9]+\.[0-9]+\.[0-9]+(~rc[0-9]+)?' <<EOF
$v
EOF
    rpm -qp --qf '%{SUMMARY}\n%{DESCRIPTION}\n' "$RPM" > "$W/rdesc" 2>/dev/null
    check "summary and description say PREVIEW" file_has "$W/rdesc" 'PREVIEW, experimental'
    rpm -qplv "$RPM" > "$W/rl" 2>/dev/null
    check "every file root root" sh -c "! awk '\$3 != \"root\" || \$4 != \"root\"' '$W/rl' | grep -q ."
    check_not "no world-writable file" sh -c "awk '{print \$1}' '$W/rl' | grep -q '^.\{7\}w'"
    check "no %config file" [ -z "$(rpm -qpc "$RPM" 2>/dev/null)" ]
    check_not "no file below /etc" sh -c "rpm -qplv '$RPM' 2>/dev/null | grep -v '^d' | grep -q ' /etc/'"
    rpm -qp --scripts "$RPM" > "$W/rs" 2>/dev/null
    check "%posttrans runs the automatic migration" file_has "$W/rs" '^imv_main rpm-posttrans'
    check_not "scriptlets enable, start or schedule nothing" file_has "$W/rs" '(^|[;&| ])(systemctl|crontab)[[:space:]]'
    rpm -qpl "$RPM" 2>/dev/null | sort > "$W/rpmfiles"
    awk -F'\t' '$3 == "owned" {print $5}' "$ART/rpm-input/inventory.tsv" | sort > "$W/rinv"
    check "RPM file list equals the manifest inventory" cmp -s "$W/rpmfiles" "$W/rinv"
    check "RPM licence tag names the third-party part" sh -c "rpm -qp --qf '%{LICENSE}' '$RPM' 2>/dev/null | grep -q '^MPL-2.0 AND .*Unicode-3.0'"
    check "RPM licence tag equals the one in the checked spec" [ "$(rpm -qp --qf '%{LICENSE}' "$RPM" 2>/dev/null)" = "$(sed -n 's/^License: *//p' "$ART/rpm-input/imvscan.spec")" ]
    rpm -qpL "$RPM" 2>/dev/null > "$W/rlic"
    check "RPM marks both licence files as licences" sh -c "grep -q '/LICENSE\$' '$W/rlic' && grep -q '/THIRD_PARTY_LICENSES.txt\$' '$W/rlic'"
    check "glibc floor in the generated requirements" sh -c "rpm -qpR '$RPM' 2>/dev/null | grep -q 'GLIBC_2\.34'"
fi

# The staged RPM payload and spec are inspected on every host, also where rpmbuild is not available.
t_case rpm-input
r=$ART/rpm-input
if [ ! -f "$r/stage.tar" ]; then t_fail "no rpm-input in $ART"
else
    mkdir -p "$W/rs-root"
    tar -xf "$r/stage.tar" -C "$W/rs-root" --no-same-owner --no-same-permissions
    lt=$(find "$W/rs-root" -path '*/licenses/imvscan/THIRD_PARTY_LICENSES.txt' | head -n 1)
    ln=$(find "$W/rs-root" -name THIRD_PARTY_NOTICES.md | head -n 1)
    sp=$r/imvscan.spec
    if [ -z "$lt" ] || [ -z "$ln" ] || [ ! -f "$sp" ]; then t_fail "licence texts, notices or spec missing in rpm-input"
    else
        check "third-party licence texts complete" licences_ok "$lt" "$ln"
        check "licence check refuses a missing component" licences_refuse "$lt" "$ln"
        check "spec licence tag names the third-party part" file_has "$sp" '^License: +MPL-2\.0 AND .*Unicode-3\.0'
        sig=$W/rs-root/root/usr/share/imvscan/signatures
        lic=$(sed -n 's/^License: *//p' "$sp")
        check "spec licence tag has the licence of every bundled rule source" rules_licensed "$sig" "$lic"
        check "that check refuses the licence of the program alone" rules_refused "$sig" "$(sed -n 's/^Combined-License: //p' "$lt")"
        check "spec requires the tools of the scriptlets and of the purge helper" sh -c "grep -q '^Requires: *coreutils findutils$' '$sp' && grep -q '^Requires(posttrans): /bin/sh coreutils sed$' '$sp'"
        check_not "spec has no %config file" file_has "$sp" '^%config'
        check "spec marks the texts as licence files" file_has "$sp" '^%license .*/THIRD_PARTY_LICENSES\.txt$'
    fi
fi

# ---------------------------------------------------------------------------------------------
# Upgrade from an RPM that shipped imvscan.toml as %config, with the scriptlets of the new package
# and with rpm's own step between them (delete an unedited file, rename an edited one to .rpmsave).
# The real rpm does the same in lifecycle.sh.
t_case rpm-configuration-file
T=$W/rt
E=$T/etc/imvscan
scriptlet() { # the text of one scriptlet as rpm runs it
    awk -v s="%$1" '$0 == s {on = 1; next} on && /^%(pre|post|preun|postun|posttrans|files)$/ {exit} on' "$r/imvscan.spec" | sed 's/%%/%/g'
}
for s in pre posttrans; do
    scriptlet "$s" > "$W/rpm-$s"
    check "%$s: present, POSIX sh syntax" sh -c "[ -s '$W/rpm-$s' ] && sh -n '$W/rpm-$s'"
done
rpm_upgrade() { # $1 edited|unedited|absent; $2 skip = without %pre
    [ "${2:-}" = skip ] || DPKG_ROOT=$T sh "$W/rpm-pre" 2 > "$W/rpm.log" 2>&1 || return 1
    case $1 in
        edited) mv "$E/imvscan.toml" "$E/imvscan.toml.rpmsave" ;;
        unedited) rm "$E/imvscan.toml" ;;
    esac
    DPKG_ROOT=$T sh "$W/rpm-posttrans" 2 >> "$W/rpm.log" 2>&1
}
rpm_root() { rm -rf "$T"; mkdir -p "$E"; }
names() { find "$E" -mindepth 1 -printf '%f\n' | sort | tr '\n' ' '; }
for s in edited unedited; do
    rpm_root; echo "$s" > "$E/imvscan.toml"; chmod 0640 "$E/imvscan.toml"
    i0=$(stat -c '%i %a %u:%g %Y' "$E/imvscan.toml")
    check "$s file: scriptlets succeed" rpm_upgrade "$s"
    check "$s file: same file, owner, mode and time, nothing beside it ($(names))" [ "$(stat -c '%i %a %u:%g %Y' "$E/imvscan.toml" 2>/dev/null):$(names)" = "$i0:imvscan.toml " ]
    check "$s file: same content" [ "$(cat "$E/imvscan.toml")" = "$s" ]
done
rpm_root; echo old > "$E/imvscan.toml.rpmsave"
check "no file, older .rpmsave: scriptlets succeed" rpm_upgrade absent
check "an older .rpmsave is not taken for the configuration ($(names))" [ "$(names)" = "imvscan.toml.rpmsave " ]
rpm_root; ln -s target "$E/imvscan.toml"
check "symbolic link: scriptlets succeed" rpm_upgrade edited
check "a symbolic link stays the same link" [ "$(readlink "$E/imvscan.toml")" = target ]
rpm_root; echo kept > "$E/.imvscan.toml.kept-by-upgrade"
check "after an interrupted transaction: scriptlets succeed" rpm_upgrade absent
check "the file kept by it is used ($(names))" [ "$(names)$(cat "$E/imvscan.toml")" = "imvscan.toml kept" ]
# File systems without hard links: a copy, and what is left when the copy fails or is killed.
mkdir -p "$W/nolink" "$W/nocopy" "$W/killed"
printf '#!/bin/sh\nexit 1\n' | tee "$W/nolink/ln" "$W/nocopy/ln" > "$W/killed/ln"
# shellcheck disable=SC2016  # text of the stand-in script
printf '#!/bin/sh\nfor f; do :; done\nprintf "[sc" > "$f"\nexit 1\n' > "$W/nocopy/cp"
# shellcheck disable=SC2016  # text of the stand-in script
printf '#!/bin/sh\nfor f; do :; done\nprintf "[sc" > "$f"\nkill -9 "$PPID"\n' > "$W/killed/cp"
chmod 0755 "$W/nolink/ln" "$W/nocopy/ln" "$W/nocopy/cp" "$W/killed/ln" "$W/killed/cp"
pre_with() { (PATH=$W/$1:$PATH; export PATH; DPKG_ROOT=$T sh "$W/rpm-pre" 2) > "$W/rpm.log" 2>&1; }
rpm_root; echo mine > "$E/imvscan.toml"; chmod 0640 "$E/imvscan.toml"
check "no hard links: %pre succeeds with a copy" pre_with nolink
check "no hard links: the file comes back" rpm_upgrade edited skip
check "no hard links: same content and mode, nothing beside it ($(names))" [ "$(names)$(cat "$E/imvscan.toml") $(stat -c %a "$E/imvscan.toml")" = "imvscan.toml mine 640" ]
rpm_root; echo mine > "$E/imvscan.toml"
check_not "failed copy: the upgrade is refused" pre_with nocopy
check "failed copy: it says so" file_has "$W/rpm.log" 'refusing to upgrade'
check "failed copy: the original is unchanged and alone ($(names))" [ "$(names)$(cat "$E/imvscan.toml")" = "imvscan.toml mine" ]
rpm_root; echo mine > "$E/imvscan.toml"
check_not "killed during the copy: %pre fails" pre_with killed
check "killed during the copy: the original is unchanged" [ "$(cat "$E/imvscan.toml")" = mine ]
rm "$E/imvscan.toml"
check "killed during the copy, file then deleted: scriptlets succeed" rpm_upgrade absent
check "a partial copy never becomes the configuration ($(names))" [ -z "$(names)" ]
rpm_root; echo x > "$E/imvscan.toml"; rpm_upgrade edited skip
check_not "without the %pre step the file is lost (this case sees the defect)" [ -e "$E/imvscan.toml" ]

# ---------------------------------------------------------------------------------------------
t_case portable
if [ -z "$TGZ" ]; then t_fail "no portable archive in $ART"
else
    tar -tvzf "$TGZ" > "$W/tl"
    top=$(basename "$TGZ" .tar.gz)
    check "single top directory $top" sh -c "! awk '{print \$NF}' '$W/tl' | grep -v '^$top/' | grep -v '^$top\$' | grep -q ."
    check "every member is 0/0" sh -c "! awk '\$2 != \"0/0\" && \$2 != \"root/root\"' '$W/tl' | grep -q ."
    check_not "no world-writable member" sh -c "awk '{print \$1}' '$W/tl' | grep -q '^.\{7\}w'"
    check "secrets.d is 0700 in the archive" sh -c "grep -q '^drwx------ .* $top/etc/imvscan/secrets.d/\$' '$W/tl'"
    check "layout README present" sh -c "grep -q ' $top/usr/share/doc/imvscan/README.portable.md\$' '$W/tl'"
    awk '{print substr($1,1,1), $NF}' "$W/tl" | sed "s# $top/*# /#; s#/\$##" | awk '$2 != "" {print ($1=="d"?"d":"f"), $2}' | sort > "$W/pm"
    awk -F'\t' '{print $1, $5}' "$ART/inventory-portable.tsv" | sort > "$W/pinv"
    if cmp -s "$W/pm" "$W/pinv"; then t_pass "archive members equal the manifest inventory ($(wc -l < "$W/pinv"))"
    else t_fail "archive differs from the inventory: $(diff "$W/pinv" "$W/pm" | head -n 6 | tr '\n' ' ')"; fi
    mkdir -p "$W/px"
    tar -xzf "$TGZ" -C "$W/px"
    b=$W/px/$top/usr/bin/imvscan
    sha=$(sha256sum < "$b" | cut -d' ' -f1)
    docs=$W/px/$top/usr/share/doc/imvscan
    check "third-party licence texts complete" licences_ok "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "licence check refuses a missing component" licences_refuse "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "own licence present" file_has "$docs/LICENSE" 'Mozilla Public License Version 2\.0'
    check "BUILD-PROVENANCE complete and matches the static binary" provenance_ok "$W/px/$top/usr/share/doc/imvscan/BUILD-PROVENANCE" "$sha"
    if command -v readelf >/dev/null 2>&1; then
        check_not "binary is static (no program interpreter)" sh -c "readelf -l '$b' | grep -q 'Requesting program interpreter'"
        check "no symbol name depends on the compiler thread" symbols_stable "$b"
    else
        t_notexec "readelf not available: static linkage and symbol names not inspected"
    fi
    check "the archive carries no maintainer scripts or helpers" [ ! -e "$W/px/$top/usr/libexec" ]
fi

t_summary
