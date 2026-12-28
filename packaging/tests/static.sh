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

# key_fits LISTING FINGERPRINT: the public key of releases is installed exactly if there is one.
key_fits() {
    if grep -v '^#' "$2" | grep -q '[0-9A-Fa-f]'; then grep -q '/usr/share/imvscan/release-key\.asc$' "$1"
    else ! grep -q '/release-key\.asc$' "$1"; fi
}
t_case release-key
FPR=$here/../../data/release-key/fingerprint
if [ -n "$DEB" ] && [ -n "$TGZ" ]; then
    dpkg-deb -c "$DEB" | awk '{print $6}' > "$W/deb-list"; tar -tzf "$TGZ" > "$W/tgz-list"
    for l in deb tgz; do
        check "$l: a key file is there only if there is a release key" key_fits "$W/$l-list" "$FPR"
        { cat "$W/$l-list"; echo ./usr/share/imvscan/release-key.asc; } > "$W/$l-more"
        check_not "$l: that check refuses a placeholder" key_fits "$W/$l-more" /dev/null
    done
else t_fail "no DEB or no portable archive in $ART"; fi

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

# identity_ok PROGRAM FILE: BUILD-PROVENANCE starts with exactly what the program says about its build, and the
# updater beside it is from the same build.
identity_ok() {
    "$1" version --verbose > "$W/identity" 2>&1 || return 1
    [ "$(wc -l < "$W/identity")" -eq 8 ] && head -n 8 "$2" | cmp -s - "$W/identity" &&
        [ "$("$1" version | cut -d' ' -f2-)" = "$("$1-update" --version | cut -d' ' -f2-)" ]
}
# identity_case PROGRAM FILE: also that the check refuses another commit and another state.
identity_case() {
    if ! "$1" version > /dev/null 2>&1; then t_notexec "the program does not run on this host: its identity was not compared"; return; fi
    check "BUILD-PROVENANCE and both programs name the same build" identity_ok "$1" "$2"
    sed 's/^Commit: .*/Commit: 0000000000000000000000000000000000000000/' "$2" > "$W/other"
    check_not "that check refuses another commit" identity_ok "$1" "$W/other"
    sed 's/^Build state: .*/Build state: changed/' "$2" > "$W/other"
    check_not "that check refuses another build state" identity_ok "$1" "$W/other"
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
    for src in "$1"/*/; do
        [ -f "$src/bundle.toml" ] || { echo "no licence record in $src"; return 1; }
        n=$((n + 1)) s=$(basename "$src")
        sed -n 's/^licence = "\(.*\)"$/\1/p' "$src/bundle.toml" | sort -u > "$W/rule-lic"
        [ -s "$W/rule-lic" ] || { echo "no licence on record for $s"; return 1; }
        while IFS= read -r l; do
            if [ -n "$2" ]; then case " AND $2 AND " in *" AND $l AND "*) ;; *) echo "$s: $l is not in the License tag"; return 1 ;; esac; fi
            [ -z "${3:-}" ] || awk -v p="usr/share/imvscan/signatures/$s/" -v l="$l" '/^Files: / {f = index($2, p) == 1} f && $0 == "License: " l {ok = 1} END {exit !ok}' "$3" ||
                { echo "$s: no paragraph with $l in the copyright file"; return 1; }
        done < "$W/rule-lic"
    done
    [ "$n" -gt 0 ] || { echo "no rule source in $1"; return 1; }
}
# rule_texts_ok SIGNATURES-DIR: every bundled rule source has its LICENSE, with the digest of its record.
rule_texts_ok() {
    n=0
    for src in "$1"/*/; do
        s=$(basename "$src") n=$((n + 1))
        want=$(sed -n 's/^licence_sha256 = "\([0-9a-f]\{64\}\)"$/\1/p' "$src/bundle.toml" 2>/dev/null)
        [ -n "$want" ] || { echo "$s: no digest of a licence text on record"; return 1; }
        [ -f "$src/LICENSE" ] || { echo "$s: no LICENSE"; return 1; }
        [ "$(sha256sum < "$src/LICENSE" | cut -d' ' -f1)" = "$want" ] || { echo "$s: LICENSE is not the recorded text"; return 1; }
    done
    [ "$n" -gt 0 ] || { echo "no rule source in $1"; return 1; }
}
# rule_texts_case NAME SIGNATURES-DIR: that check, and that it refuses a missing and a changed text.
rule_texts_case() {
    check "$1: every rule source has its recorded licence text" rule_texts_ok "$2"
    rm -rf "$W/cut-sig"
    if ! cp -R "$2" "$W/cut-sig"; then t_fail "$1: no copy of the rule sources"; return; fi
    chmod -R u+w "$W/cut-sig"
    first=$(find "$W/cut-sig" -name LICENSE | sort | head -n 1)
    echo changed >> "$first"
    check_not "$1: that check refuses a changed text" rule_texts_ok "$W/cut-sig"
    rm -f "$first"
    check_not "$1: that check refuses a missing text" rule_texts_ok "$W/cut-sig"
}
# The check itself must refuse metadata that says only what the program is licensed under.
rules_refused() { ! rules_licensed "$@" > /dev/null; }
# same_closed_paths DIR (DEB): every service in it, with its extra files, closes the same paths, and at least one path. One difference is allowed and
# needed: the download reads the key of the provider in /etc/imvscan/secrets.d, every other service must not.
same_closed_paths() {
    rm -f "$W/closed-first"
    for u in "$1"/*.service; do
        cat "$u" "$1"/imvscan-.service.d/*.conf "$u".d/*.conf 2> /dev/null | sed -n 's/^InaccessiblePaths=//p' | tr -s ' ' '\n' | sort > "$W/closed"
        case $u in */imvscan-update.service)
            if grep -q 'secrets\.d' "$W/closed"; then return 1; fi
            echo '-/etc/imvscan/secrets.d' >> "$W/closed"; sort -o "$W/closed" "$W/closed" ;;
        esac
        [ "$(grep -c . "$W/closed")" -gt 1 ] && grep -qx -e '-/etc/imvscan/secrets.d' "$W/closed" || return 1
        [ -e "$W/closed-first" ] || cp "$W/closed" "$W/closed-first"
        cmp -s "$W/closed" "$W/closed-first" || { rm -f "$W/closed-first"; return 1; }
    done
    rm -f "$W/closed-first"
}
# schedules_nothing SCRIPT: comments apart, no crontab, at or service helper, and systemctl only with a verb that
# cannot start or enable. A verb in a variable is refused.
schedules_nothing() {
    grep -v '^ *#' "$1" > "$W/code"
    ! grep -qE '(^|[;&| ])(crontab|at|deb-systemd-(invoke|helper)|update-rc\.d|invoke-rc\.d)[[:space:]]' "$W/code" &&
        ! sed -E "s/command -v systemctl( |\$)//g; s/systemctl (stop|is-active|reset-failed|daemon-reload)( |'|\$)//g" "$W/code" | grep systemctl > /dev/null
}
# timer_rule SCRIPT PHASE: the postrm (deb-postrm) or %postun (rpm-postun) with a stand-in systemctl that
# knows one running timer. True when removal stops it and removes its link, also without systemd and
# when systemctl fails, and when a version that has the timer leaves it as it is.
timer_rule() { one_timer "$1" "$2" imvscan-update && one_timer "$1" "$2" imvscan-maintenance; }
one_timer() {
    tm=$3.timer
    T=$(mktemp -d "$W/timer.XXXXXX")
    mkdir "$T/bin" "$T/run" "$T/units" "$T/wants"
    {
        grep -v '^imv_main ' "$1"
        echo "IMV_SYSTEMD_RUNNING='$T/run' IMV_UNIT_DIR='$T/units' IMV_TIMER_LINKS='$T/wants/$tm'"
        echo "IMV_RUNTIME_DIRS='' IMV_PURGE_RMDIRS='' IMV_PURGE_DATA='' IMV_PURGE_CONFIG=''"
        echo "imv_main $2 \"\$@\""
    } > "$T/script"
    cat > "$T/bin/systemctl" << EOF
#!/bin/sh
echo "\$*" >> '$T/log'
[ ! -e '$T/broken' ] || [ "\$1" = is-active ] || exit 1
case \$1 in stop) rm -f '$T/active' ;; is-active) [ -e '$T/active' ] ;; esac
EOF
    chmod 0755 "$T/bin/systemctl"
    case $2 in deb-postrm) gone=remove same='upgrade 0.3.0' ;; *) gone=0 same=1 ;; esac
    timer_step() { # ARGUMENTS OF THE PHASE, unit file there (1) or gone (0)
        rm -f "${T:?}/units/$tm" "${T:?}/wants/$tm"
        ln -s "$T/units/$tm" "$T/wants/$tm"
        : > "$T/active"; : > "$T/log"
        [ "$2" -eq 0 ] || : > "$T/units/$tm"
        # shellcheck disable=SC2086  # split on purpose
        DPKG_ROOT='' PATH="$T/bin:$PATH" sh "$T/script" $1 > "$T/out" 2>&1
    }
    is_off() { [ ! -e "$T/active" ] && [ ! -L "$T/wants/$tm" ] && grep -q '^daemon-reload' "$T/log"; }
    is_on() { [ -e "$T/active" ] && [ -L "$T/wants/$tm" ] && ! grep -q '^stop' "$T/log"; }
    timer_step "$gone" 0 && is_off || return 1
    timer_step "$same" 1 && is_on || return 1
    if [ "$2" = deb-postrm ]; then
        timer_step purge 0 && is_off || return 1
        timer_step 'upgrade 0.2.0' 1 && is_off || return 1
    else
        timer_step 1 0 && is_off || return 1
    fi
    : > "$T/broken"
    timer_step "$gone" 0 && [ ! -L "$T/wants/$tm" ] && grep -q 'is still running; stop it with' "$T/out" || return 1
    rmdir "${T:?}/run"
    timer_step "$gone" 0 && [ ! -L "$T/wants/$tm" ] && [ ! -s "$T/log" ]
}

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
        check "$s: enables, starts or schedules nothing" schedules_nothing "$f"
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
        check "no symbol name depends on the compiler thread (updater)" symbols_stable "$W/fs/usr/bin/imvscan-update"
    else
        t_notexec "readelf not available: symbol names not inspected"
    fi
    check "BUILD-PROVENANCE names the packaged updater" file_has "$W/fs/usr/share/doc/imvscan/BUILD-PROVENANCE" "^Updater SHA256: $(sha256sum < "$W/fs/usr/bin/imvscan-update" | cut -d' ' -f1)\$"
    check "no build-host path leaks into the updater" sh -c "! grep -a -q -e '/home/' -e '/tmp/claude' '$W/fs/usr/bin/imvscan-update'"
    # Only the updater has the TLS library in it. The second check shows that the first one can see it.
    check_not "the scanner contains no TLS or HTTP library" grep -a -q -E 'rustls|aws_lc|AWS-LC|ureq' "$W/fs/usr/bin/imvscan"
    check "the updater contains them" grep -a -q -E 'aws_lc|AWS-LC' "$W/fs/usr/bin/imvscan-update"
    units=$W/fs/usr/lib/systemd/system
    check "only the two timers can be enabled" [ "$(grep -rl '^\[Install\]' "$units" | xargs -n1 basename | sort | tr '\n' ' ')" = 'imvscan-maintenance.timer imvscan-update.timer ' ]
    for u in imvscan-maintenance imvscan-update; do
        check "$u.timer waits a random time" file_has "$units/$u.timer" '^RandomizedDelaySec=[1-9]'
        check "the removal knows $u.timer" file_has "$W/ctl/postrm" "^IMV_TIMER_LINKS=.*/$u\.timer"
    done
    check "the maintenance has no network" file_has "$units/imvscan-maintenance.service" '^PrivateNetwork=yes'
    check_not "the maintenance sees every process: a living scan must not look dead" file_has "$units/imvscan-maintenance.service" '^(ProtectProc|ProcSubset|PrivatePIDs)='
    check "the step that reads downloaded files has no network" file_has "$units/imvscan-update-apply.service" '^PrivateNetwork=yes'
    check "the step that reads downloaded files has no local sockets" file_has "$units/imvscan-update-apply.service" '^RestrictAddressFamilies=none$'
    check "every service closes the same paths, the download alone keeps its key" same_closed_paths "$units"
    check "the password files and the sockets are among them" [ "$(grep -h '^InaccessiblePaths=' "$units"/imvscan-.service.d/*.conf)" = 'InaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow- -/run/systemd/private -/run/docker.sock' ]
    check_not "no service opens closed paths again" grep -rE '^InaccessiblePaths=$' "$units"
    check_not "no service can use a local socket" grep -rE '^RestrictAddressFamilies=.*(AF_UNIX|~)' "$units"
    check "every service says which sockets it can use" [ "$(grep -l '^RestrictAddressFamilies=' "$units"/*.service | grep -c .)" -eq 3 ]
    for bad in 'imvscan-update-apply.service|s# -/etc/ssh##' 'imvscan-update-apply.service|s#-/etc/imvscan/secrets.d ##' \
        'imvscan-update.service|s#^InaccessiblePaths=#&-/etc/imvscan/secrets.d #' 'imvscan-update.service|s# -/run/dbus##' 'imvscan-update.service|/^InaccessiblePaths=/d'; do
        rm -rf "$W/bad-units"; cp -r "$units" "$W/bad-units"; sed -i "${bad#*|}" "$W/bad-units/${bad%%|*}"
        check_not "that check refuses: $bad" same_closed_paths "$W/bad-units"
    done
    for u in "$units"/*.service; do
        check "$(basename "$u"): no special rights" [ "$(grep -E '^(CapabilityBoundingSet|AmbientCapabilities)' "$u")" = CapabilityBoundingSet= ]
        check "$(basename "$u"): one start, one program of the package" [ "$(grep -c '^Type=oneshot$' "$u") $(grep '^Exec' "$u" | grep -v -c -E '^ExecStart=/usr/bin/(imvscan-update [a-z]*|imvscan maintenance run)$')" = "1 0" ]
    done
    check "BUILD-PROVENANCE complete and matches the packaged binary" provenance_ok "$W/fs/usr/share/doc/imvscan/BUILD-PROVENANCE" "$sha"
    identity_case "$W/fs/usr/bin/imvscan" "$W/fs/usr/share/doc/imvscan/BUILD-PROVENANCE"
    docs=$W/fs/usr/share/doc/imvscan
    check "third-party licence texts complete" licences_ok "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "licence check refuses a missing component" licences_refuse "$docs/THIRD_PARTY_LICENSES.txt" "$docs/THIRD_PARTY_NOTICES.md"
    check "copyright names the third-party part and its texts" sh -c "grep -q '^License: MPL-2.0 and third-party-components\$' '$docs/copyright' && grep -q 'THIRD_PARTY_LICENSES.txt' '$docs/copyright'"
    sig=$W/fs/usr/share/imvscan/signatures
    check "copyright has the licence of every bundled rule source" rules_licensed "$sig" '' "$docs/copyright"
    sed '/^Files: usr.share.imvscan.signatures.eset/,/^$/d' "$docs/copyright" > "$W/cut-copyright"
    check "that check refuses a copyright file without one source" rules_refused "$sig" '' "$W/cut-copyright"
    rule_texts_case deb "$sig"
    check "no build-host path leaks into the binary" sh -c "! grep -a -q -e '/home/' -e '/tmp/claude' '$W/fs/usr/bin/imvscan'"
    check "man pages are compressed" [ -n "$(find "$W/fs/usr/share/man/man1" -name '*.1.gz')" -a -z "$(find "$W/fs/usr/share/man/man1" -name '*.1')" ]

    # The rule about the timer (packaging/README.md), and scripts that break it.
    # shellcheck disable=SC2016  # literal text
    for bad in 'systemctl enable --now imvscan-update.timer' 'systemctl --quiet start "$u"' 'systemctl restart "$u"' 'systemctl "$verb" "$u"' \
        'systemctl stop "$u" && systemctl preset "$u"' 'deb-systemd-invoke start x' 'deb-systemd-helper enable x' 'echo x | crontab -'; do
        { cat "$W/ctl/postrm"; printf '    %s\n' "$bad"; } > "$W/bad-script"
        check_not "that check refuses: $bad" schedules_nothing "$W/bad-script"
    done
    check "timer: removal stops it, upgrade and reinstallation leave it alone" timer_rule "$W/ctl/postrm" deb-postrm
    sed 's/^\( *remove) \)imv_drop_timers; /\1/' "$W/ctl/postrm" > "$W/bad-script"
    check_not "that check refuses a removal that leaves the timer" timer_rule "$W/bad-script" deb-postrm
    sed 's/^\( *systemctl \)stop "/\1is-active "/' "$W/ctl/postrm" > "$W/bad-script"
    check_not "that check refuses a removal that only deletes the link" timer_rule "$W/bad-script" deb-postrm
    sed 's/if dpkg --compare-versions .*; then imv/if true; then imv/' "$W/ctl/postrm" > "$W/bad-script"
    check_not "that check refuses an upgrade that stops the timer" timer_rule "$W/bad-script" deb-postrm
    gzip -dc "$W/fs/usr/share/man/man1/imvscan-db-migrate.1.gz" > "$W/man-migrate"
    check "the manual page restores the backup before the older package" file_has "$W/man-migrate" 'matching backup to .*; install the older package'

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
    check "without a backup it says so" file_has "$W/ut" "no backup of schema $sch found"
    : > "$db.v$sch-20260101T000000Z.bak"; : > "$db.v$sch-20260102T000000Z.bak"
    rc=0; ut imv_schema_guard || rc=$?
    check "it names the newest matching backup, and the backup comes before the package" file_has "$W/ut" "first put .*\.v$sch-20260102T000000Z\.bak\), then install this version"
    rm -f "$db".v*.bak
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
    fake 'printf "{\n  \"backup\": \"/var/lib/imvscan/db/state.sqlite.v1-20260101T000000Z.bak\",\n  \"migrated\": true\n}\n"; exit 0'
    hdr "$sch"; rc=0; ut imv_auto_migrate || rc=$?
    check "current schema: no migration call" sh -c "[ $rc -eq 0 ] && [ ! -e '$W/called' ]"
    hdr $((sch - 1)); rc=0; ut imv_auto_migrate || rc=$?
    check_rc "older schema: migration step succeeds" 0 "$rc"
    check "it runs db migrate --if-needed in the root" file_has "$W/called" "--root $W/root db migrate --if-needed --lock-timeout 30"
    check "it reports the migration in one sentence, with the backup" [ "$(cat "$W/ut")" = "imvscan: state database migrated from schema $((sch - 1)) to $sch; backup of the previous database: /var/lib/imvscan/db/state.sqlite.v1-20260101T000000Z.bak" ]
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
    # After a removal: only what is still there, and no program of the removed package.
    rm -rf "${W:?}/root/var" "${W:?}/root/etc"; mkdir -p "$W/root/var/lib/imvscan"
    ut imv_notice_kept removed
    check "removal message names the directory that is kept, and only that" [ "$(sed -n 1p "$W/ut")" = "imvscan: removed; your settings and data are kept in: /var/lib/imvscan. To delete them for good: rm -rf /var/lib/imvscan" ]
    check "and says that own scheduled scans stay" [ "$(sed 1d "$W/ut")" = "imvscan: scans that you scheduled yourself, for example with cron, are not removed: delete these entries by hand" ]
    mkdir -p "$W/root/etc/imvscan"; ut imv_notice_kept removed
    check "removal message names both directories" file_has "$W/ut" 'rm -rf /etc/imvscan /var/lib/imvscan$'
    rm -rf "${W:?}/root/var" "${W:?}/root/etc"; ut imv_notice_kept removed
    check_not "nothing left: it claims nothing" file_has "$W/ut" 'kept|rm -rf'
    check "nothing left: own scheduled scans are named all the same" file_has "$W/ut" 'with cron, are not removed'
    mkdir -p "$W/proot/var/lib/imvscan/db" && printf data > "$W/proot/var/lib/imvscan/db/state.sqlite"
    rc=0; "$W/fs/usr/libexec/imvscan/imvscan-purge-data" --plan --root "$W/proot" > "$W/pp" 2>&1 || rc=$?
    check_rc "purge-data --plan in a root" 0 "$rc"
    check "purge-data plan names only the data root" sh -c "grep -q 'delete $W/proot/var/lib/imvscan ' '$W/pp' && ! grep -q 'etc/imvscan' '$W/pp'"
    check "purge-data --plan deleted nothing" [ -f "$W/proot/var/lib/imvscan/db/state.sqlite" ]
    # The printed command is copied by an administrator: its first word must be a program that can be started from any directory.
    said=$(sed -n 's/^to delete exactly this: \([^ ]*\) .*/\1/p' "$W/pp")
    check "purge-data --plan prints a command that can be started" [ "$said" = "$W/fs/usr/libexec/imvscan/imvscan-purge-data" ]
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
    check "scriptlets enable, start or schedule nothing" schedules_nothing "$W/rs"
    rpm -qpl "$RPM" 2>/dev/null | sort > "$W/rpmfiles"
    awk -F'\t' '$3 == "owned" {print $5}' "$ART/rpm-input/inventory.tsv" | sort > "$W/rinv"
    check "RPM file list equals the manifest inventory" cmp -s "$W/rpmfiles" "$W/rinv"
    check "RPM licence tag names the third-party part" sh -c "rpm -qp --qf '%{LICENSE}' '$RPM' 2>/dev/null | grep -q '^MPL-2.0 AND .*Unicode-3.0'"
    check "RPM licence tag equals the one in the checked spec" [ "$(rpm -qp --qf '%{LICENSE}' "$RPM" 2>/dev/null)" = "$(sed -n 's/^License: *//p' "$ART/rpm-input/imvscan.spec")" ]
    rpm -qpL "$RPM" 2>/dev/null > "$W/rlic"
    check "RPM marks both licence files as licences" sh -c "grep -q '/LICENSE\$' '$W/rlic' && grep -q '/THIRD_PARTY_LICENSES.txt\$' '$W/rlic'"
    check "glibc floor in the generated requirements" sh -c "rpm -qpR '$RPM' 2>/dev/null | grep -q 'GLIBC_2\.34'"
fi

t_case portable-rule-licences
if [ -z "$TGZ" ]; then t_fail "no portable archive in $ART"
else
    mkdir -p "$W/tgz"
    tar -xzf "$TGZ" -C "$W/tgz" --no-same-owner --no-same-permissions
    rule_texts_case portable "$W/tgz/$(basename "$TGZ" .tar.gz)/usr/share/imvscan/signatures"
fi

# The staged RPM payload and spec are inspected on every host, also where rpmbuild is not available.
t_case rpm-input
r=$ART/rpm-input
if [ ! -f "$r/stage.tar" ]; then t_fail "no rpm-input in $ART"
else
    mkdir -p "$W/rs-root"
    tar -xf "$r/stage.tar" -C "$W/rs-root" --no-same-owner --no-same-permissions
    identity_case "$W/rs-root/root/usr/bin/imvscan" "$W/rs-root/root/usr/share/doc/imvscan/BUILD-PROVENANCE"
    # With SELinux one refused path is enough that a service does not start (packaging/pkgtool.py, M18).
    ru=$W/rs-root/root/usr/lib/systemd/system
    check "the RPM has the three services and no extra file for them" [ "$(find "$ru" -type f -name '*.service' | grep -c .) $(find "$ru" -name '*.conf' | grep -c .)" = "3 0" ]
    check_not "no service of the RPM closes a password file or a socket" grep -rE '^InaccessiblePaths=.*(/g?shadow|/run/systemd|docker)' "$ru"
    check "every service of the RPM closes the same directories, the download alone keeps its key" same_closed_paths "$ru"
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
        rule_texts_case rpm "$sig"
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
for s in pre posttrans postun; do
    scriptlet "$s" > "$W/rpm-$s"
    check "%$s: present, POSIX sh syntax" sh -c "[ -s '$W/rpm-$s' ] && sh -n '$W/rpm-$s'"
done
for s in pre post preun postun posttrans; do
    scriptlet "$s" > "$W/one"
    check "%$s: enables, starts or schedules nothing" schedules_nothing "$W/one"
done
check "timer: removal stops it, upgrade and reinstallation leave it alone" timer_rule "$W/rpm-postun" rpm-postun
sed 's/^\( *\)imv_drop_timers$/\1:/' "$W/rpm-postun" > "$W/bad-script"
check_not "that check refuses a removal that leaves the timer" timer_rule "$W/bad-script" rpm-postun
# shellcheck disable=SC2016  # literal pattern
sed 's/ && \[ -e "$R$IMV_UNIT_DIR\/$u" \]/ \&\& false/' "$W/rpm-postun" > "$W/bad-script"
check_not "that check refuses an upgrade that stops the timer" timer_rule "$W/bad-script" rpm-postun
T=$W/rt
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
    # rpm warns only about an edited file, so only then there is something to explain.
    n=0; [ "$s" = unedited ] || n=1
    check "$s file: $n line(s) that the configuration was kept" [ "$(grep -c 'configuration /etc/imvscan/imvscan.toml was kept unchanged' "$W/rpm.log")" = "$n" ]
done
rpm_root; echo old > "$E/imvscan.toml.rpmsave"
check "no file, older .rpmsave: scriptlets succeed" rpm_upgrade absent
check "an older .rpmsave is not taken for the configuration ($(names))" [ "$(names)" = "imvscan.toml.rpmsave " ]
check "nothing is said about a configuration that is not there" sh -c "! grep -q 'was kept unchanged' '$W/rpm.log'"
rpm_root; echo older > "$E/imvscan.toml.rpmsave"; echo mine > "$E/imvscan.toml"
check "another .rpmsave beside the file: scriptlets succeed" rpm_upgrade unedited
check "the other .rpmsave stays, without a claim about it" sh -c "[ \"\$(cat '$E/imvscan.toml.rpmsave')\$(cat '$E/imvscan.toml')\" = oldermine ] && ! grep -q 'was kept unchanged' '$W/rpm.log'"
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
    identity_case "$b" "$W/px/$top/usr/share/doc/imvscan/BUILD-PROVENANCE"
    if command -v readelf >/dev/null 2>&1; then
        check_not "binary is static (no program interpreter)" sh -c "readelf -l '$b' | grep -q 'Requesting program interpreter'"
        check_not "updater is static (no program interpreter)" sh -c "readelf -l '$b-update' | grep -q 'Requesting program interpreter'"
        check "no symbol name depends on the compiler thread" symbols_stable "$b"
    else
        t_notexec "readelf not available: static linkage and symbol names not inspected"
    fi
    check "the archive carries no maintainer scripts or helpers" [ ! -e "$W/px/$top/usr/libexec" ]
fi

t_summary
