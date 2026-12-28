#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installer tests: every family with stub package managers, the real DEB in a root prefix, the unmodified script in containers
# Implements: ADR-028, ADR-060
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — installer cases, stubs and negative tests
# =============================================================================
#   installer.sh                                       stub package managers, apt, dnf and zypper (no
#                                                      root, nothing installed; part of packaging-check)
#   fakeroot installer.sh --artifacts DIR --root R     the real DEB through dpkg --root (build host)
#   installer.sh --artifacts DIR --system              the unmodified install.sh as root in a
#                                                      disposable container, real package manager
#
# The first two modes run a copy of install.sh in which the root prefix and PATH lines are
# replaced; the case installer-copy proves that nothing else differs.
# shell-rules: no errexit, a failed case is counted and the next one still runs
set -u
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
# shellcheck disable=SC2031  # lib.sh self-test subshells only
export T_SUITE=installer
export LC_ALL=C
INST=$here/../install.sh
PREREQS=$here/../prereqs.tsv
# The shell that runs the installer: /bin/sh is dash on Debian and bash on RHEL and SUSE.
SH=${INSTALLER_SH:-sh}

ART='' ROOT='' SYSTEM=0
while [ $# -gt 0 ]; do
    case $1 in
        --artifacts) ART=$2; shift ;;
        --root) ROOT=${2%/}; shift ;;
        --system) SYSTEM=1 ;;
        *) echo "installer.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
if [ -n "$ART" ]; then ART=$(cd "$ART" && pwd) || exit 2; fi
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-installer.XXXXXX")
LOCKER=''
trap '[ -z "$LOCKER" ] || kill "$LOCKER" 2>/dev/null; chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT INT TERM

# make_copy OUT ROOT PATH: install.sh with the two test lines replaced
make_copy() { sed "s|^R=''$|R='$2'|; s|^PATH=/usr/sbin:/usr/bin:/sbin:/bin$|PATH='$3'|" "$INST" > "$1"; }
sums() { (cd "$1" && sha256sum -- * > "$W/sums.new" && mv "$W/sums.new" SHA256SUMS); }
# run LABEL EXPECTED-RC ARGS...: run the installer copy; the output is in $W/o
run() {
    r_label=$1 r_want=$2
    shift 2
    rc=0; run_to "$W/o" 120 "$SH" "$DIR/install.sh" "$@" || rc=$?
    check_rc "$r_label" "$r_want" "$rc"
    [ "$rc" -eq "$r_want" ] || sed 's/^/    | /' "$W/o"
}
says() { check "$1" file_has "$W/o" "$2"; }

# =================================================================================================
# Source checks and stub package managers
# =================================================================================================
stub_suite() {
    t_case installer-copy
    make_copy "$W/copy" /x /y
    n=$(diff "$INST" "$W/copy" | grep -c '^>')
    check "the tested copy differs from install.sh in exactly two lines ($n)" [ "$n" -eq 2 ]
    check "the root prefix is empty in the shipped script" grep -qx "R=''" "$INST"

    t_case record
    for f in apt dnf zypper; do
        want=$(awk -F'\t' -v f="$f" '$1 == "installer" && $2 == f {print $3}' "$PREREQS")
        check "$f: prerequisites in install.sh equal packaging/prereqs.tsv ($want)" [ "$(sh "$INST" --prerequisites "$f")" = "${want:-missing}" ]
    done
    # The administrator's document names exactly the recorded packages, in its one sentence about them.
    doc=$here/../../docs/operations/INSTALLATION.md
    # shellcheck disable=SC2016  # Markdown code marks, not shell
    named() { awk '/^Only packages of the distribution/ {on = 1} on && /^$/ {exit} on' "$1" | tr '\n' ' ' | sed 's/\. .*//' | grep -o '`[^`]*`' | tr -d '`' | sort | tr '\n' ' '; }
    all=$(awk -F'\t' '$1 == "installer" {print $3}' "$PREREQS" | tr ' ' '\n' | sort -u | tr '\n' ' ')
    check "INSTALLATION.md names the recorded prerequisites ($all)" [ "$(named "$doc")" = "$all" ]
    # shellcheck disable=SC2016  # Markdown code marks, not shell
    sed 's/`sed`/`sed` and `tar`/' "$doc" > "$W/mut-doc"
    check_not "a prerequisite that is not recorded is noticed" [ "$(named "$W/mut-doc")" = "$all" ]
    # What the RPM requires is written in the generated spec; the document names the same packages.
    # shellcheck disable=SC2016  # Markdown code marks, not shell
    rpm_named() { sed -n 's/^The RPM also requires \([^.]*\)\..*/\1/p' "$1" | grep -o '`[^`]*`' | tr -d '`' | sort | tr '\n' ' '; }
    rpm_requires() { sed -n 's/^Requires\(([a-z]*)\)*: *//p' "$1" | tr ' ' '\n' | grep -v '^/bin/sh$' | sort -u | tr '\n' ' '; }
    all=$(rpm_requires "$here/../pkgtool.py")
    check "INSTALLATION.md names what the RPM requires ($all)" [ "$(rpm_named "$doc")" = "${all:-nothing}" ]
    sed 's/^Requires: *coreutils/& gawk/' "$here/../pkgtool.py" > "$W/mut-pkgtool"
    check_not "a new requirement of the RPM is noticed" [ "$(rpm_named "$doc")" = "$(rpm_requires "$W/mut-pkgtool")" ]
    n=$(awk -F'\t' '$1 == "installer"' "$PREREQS" | wc -l)
    check "one installer row per family" [ "$n" -eq 3 ]
    sed 's/^\( *dnf) echo "\)coreutils /\1/' "$INST" > "$W/mut"
    check_not "a removed prerequisite is noticed" [ "$(sh "$W/mut" --prerequisites dnf)" = "$(sh "$INST" --prerequisites dnf)" ]
    # One name for the file that an interrupted upgrade leaves, in the package scripts, here and in the program.
    # shellcheck disable=SC2016  # Python source text, not shell
    v=$(sed -n 's/^ *("IMV_CONFIG_KEEP", "\(.*\)"),$/\1/p' "$here/../pkgtool.py")
    check "the kept configuration has the name of the package scripts (${v:-missing})" grep -qx "KEPT=${v:-missing}" "$INST"
    check "the program looks for the same name" grep -qF "KEPT_BY_UPGRADE: &str = \"${v##*/}\";" "$here/../../src/config/mod.rs"
    for k in kernel glibc; do
        v=$(sed -n '/^\[floors\]/,/^\[target/s/^'"$k"' = "\(.*\)"$/\1/p' "$here/../manifest.toml")
        K=$(echo "$k" | tr '[:lower:]' '[:upper:]')
        check "$k floor equals the packaging manifest ($v)" grep -qx "${K}_FLOOR=$v" "$INST"
    done

    t_case shipped-text
    # Comments and text of a file that administrators read; the header lines are exempt.
    sed '1,/^# ====.*$/{/^# Implements/d}' "$INST" | sed '/^# Implements:/d' > "$W/body"
    check_not "no internal reference" grep -Eq '(ADR|CIG|DEF|GAP|HLD|OD|PKGF|RQ|WS)-[A-Z0-9]' "$W/body"
    check_not "no download, repository, key or service command" grep -Eq '(^|[^-a-z])(curl|wget|systemctl|crontab|rpmkeys|apt-key|add-apt-repository|epel|config-manager|addrepo|nogpgcheck|no-gpg-checks|force-yes|allow-unauthenticated)([^a-z]|$)' "$W/body"

    for FAM in apt dnf zypper; do family_cases; done
    real_lock_case
}

# The stub: one program, linked under every name. State and faults are files in $S.
write_stub() {
    cat > "$W/stub.sh" <<'EOF'
#!/bin/sh
n=${0##*/}
S=@S@ R=@R@
kv() { [ ! -f "$S/$1" ] || cat "$S/$1"; }
field() { sed -n "s/^$2: //p" "$1"; }
older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }
for last in "$n" "$@"; do :; done
echo "$n $*" >> "$S/calls"
transaction() { # ARGS...: what the three front-ends have in common
    [ ! -f "$S/fail-pm" ] || exit "$(kv fail-pm)"
    inst=0
    for a in "$@"; do
        case $a in
            install | reinstall) inst=1 ;;
            /*.deb | /*.rpm)
                [ ! -f "$S/hang" ] || { : > "$S/started"; sleep 3; }
                cp "$a" "$S/received"
                [ -f "$S/silent" ] || {
                    printf '%s|%s|%s\n' "$(kv result-status | grep . || echo installed)" "$(field "$a" Version)" "$(field "$a" Build)" > "$S/inst"
                    rm -f "$S/damaged"
                    mkdir -p "$R/usr/bin"; cp "$S/imvscan" "$R/usr/bin/imvscan"
                } ;;
            -* | /* | */*) ;;
            *) [ "$inst" -eq 0 ] || { echo "$a" >> "$S/asked"; [ -f "$S/silent" ] || echo "$a" >> "$S/pkgs"; } ;;
        esac
    done
    exit "$(kv rc-pm | grep . || echo 0)"
}
case $n in
    uname) case $1 in -m) kv arch ;; -r) kv kernel ;; esac ;;
    getconf) echo "glibc $(kv glibc)" ;;
    id) kv uid ;;
    df) echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'; echo "/dev/stub 90000000 1000 $(kv free) 5% /" ;;
    apt-get) case " $* " in *' update '*) exit 0 ;; esac; transaction "$@" ;;
    dnf) [ "$1" != --version ] || { echo 4.14.0; exit 0; }; transaction "$@" ;;
    zypper) transaction "$@" ;;
    dpkg-deb)
        case $1 in
            -f) field "$2" "$3" ;;
            -I) field "$2" Build ;;
        esac ;;
    dpkg-query)
        if [ "$1" = --control-show ]; then cut -d'|' -f3 "$S/inst"; exit; fi
        if [ "$last" != imvscan ]; then grep -qx "$last" "$S/pkgs" || exit 1; printf installed; exit 0; fi
        [ -f "$S/inst" ] || exit 1
        cut -d'|' -f1,2 "$S/inst" ;;
    dpkg)
        case $1 in
            --print-architecture) kv pmarch ;;
            --compare-versions) older "$2" "$4" ;;
            -V) kv damaged ;;
        esac ;;
    rpm)
        case "$*" in
            *_arch*) kv pmarch ;;
            *vercmp*)
                a=$(printf '%s' "$2" | cut -d"'" -f2) b=$(printf '%s' "$2" | cut -d"'" -f4)
                if older "$a" "$b"; then echo -1; else echo 1; fi ;;
            -qp*) printf '%s|%s|%s|%s|%s' "$(field "$last" Package)" "$(field "$last" Version)" "$(field "$last" Architecture)" 4096000 "$(field "$last" Build)" ;;
            *whatprovides*) grep -qx "$last" "$S/pkgs" ;;
            -V*) kv damaged ;;
            *SHA256HEADER*) cut -d'|' -f3 "$S/inst" ;;
            -q*) [ -f "$S/inst" ] || { echo "package imvscan is not installed"; exit 1; }; cut -d'|' -f2 "$S/inst" ;;
        esac ;;
    imvscan)
        [ "$1" != --root ] || shift 2
        [ -z "${IMVSCAN_ROOT:-}" ] || { echo "IMVSCAN_ROOT reached the program"; exit 3; }
        case "$1 ${2:-}" in
            "version --json") echo "  \"version\": \"$(kv reports | grep . || cut -d'|' -f2 "$S/inst" | sed 's/~.*//')\"," ;;
            "doctor ") [ ! -f "$S/no-doctor" ] || { echo '[FAIL ] signature_generation     no active signature generation'; exit 3; } ;;
            "signatures status") [ -f "$S/no-rules" ] || { mkdir -p "$R/var/lib/imvscan/signatures/generations/0001"; echo '  "current": "0001",'; } ;;
            "signatures verify") [ ! -f "$S/bad-rules" ] || exit 3 ;;
            "scan "*)
                m=DETECTED c=NO_MATCH rc=1
                [ ! -f "$S/scan-suspicious" ] || m=SUSPICIOUS
                [ ! -f "$S/scan-blind" ] || { m=NO_MATCH rc=0; }
                [ ! -f "$S/scan-flags-all" ] || c=DETECTED
                g=0001; [ ! -f "$S/other-generation" ] || g=0002
                [ -f "$S/own-rules" ] || echo '  "provider": "signature-base"'
                echo "  \"generation\": \"$g\","
                printf '  "path": "%s/clean.txt",\n  "verdict": "%s",\n  "path": "%s/match.php",\n  "verdict": "%s",\n' "$last" "$c" "$last" "$m"
                exit "$rc" ;;
        esac ;;
esac
EOF
}

write_pkg() { # FILE VERSION BUILD [NAME] [ARCH]
    a=x86_64; [ "$FAM" != apt ] || a=amd64
    printf 'Package: %s\nVersion: %s\nArchitecture: %s\nInstalled-Size: 4000\nBuild: %s\n' "${4:-imvscan}" "$2" "${5:-$a}" "$3" > "$1"
}
pkgname() { if [ "$FAM" = apt ]; then echo "imvscan_$1_amd64.deb"; else echo "imvscan-$1-1.x86_64.rpm"; fi; }

# fresh: a clean system of family $FAM with every prerequisite, and a release directory
fresh() {
    rm -rf "$W/s" "$W/r" "$W/rel"
    S=$W/s RT=$W/r DIR=$W/rel
    mkdir -p "$S/bin" "$RT/etc" "$RT/usr" "$RT/var/tmp" "$RT/var/lib" "$RT/var/cache" "$RT/proc" "$DIR"
    write_stub
    sed "s|@S@|'$S'|; s|@R@|'$RT'|" "$W/stub.sh" > "$S/stub"
    chmod 0755 "$S/stub"
    cp "$S/stub" "$S/imvscan"
    for c in sed grep stat sha256sum md5sum cut mktemp cp mv chmod mkdir rm ln cat dirname readlink tar sort head sleep printf ldd; do
        p=$(command -v "$c") && case $p in /*) ln -s "$p" "$S/bin/$c" ;; esac
    done
    for c in uname getconf id df; do ln -s "$S/stub" "$S/bin/$c"; done
    case $FAM in
        apt) names="apt-get dpkg dpkg-query dpkg-deb" osr='ID=debian\nVERSION_ID="12"\n' ;;
        dnf) names="dnf rpm" osr='ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.5"\n' ;;
        zypper) names="zypper rpm" osr='ID="opensuse-leap"\nID_LIKE="suse opensuse"\nVERSION_ID="15.6"\n' ;;
    esac
    for c in $names; do ln -s "$S/stub" "$S/bin/$c"; done
    # shellcheck disable=SC2059  # escapes in the text are wanted
    printf "$osr" > "$RT/etc/os-release"
    echo x86_64 > "$S/arch"; echo 5.14.0-427.el9 > "$S/kernel"; echo 2.34 > "$S/glibc"; echo 0 > "$S/uid"; echo 9000000 > "$S/free"
    if [ "$FAM" = apt ]; then echo amd64; else echo x86_64; fi > "$S/pmarch"
    awk -F'\t' -v f="$FAM" '$1 == "installer" && $2 == f {print $3}' "$PREREQS" | tr ' ' '\n' > "$S/record"
    cp "$S/record" "$S/pkgs"
    : > "$S/calls"; : > "$S/asked"
    make_copy "$DIR/install.sh" "$RT" "$S/bin"
    PF=$DIR/$(pkgname 0.3.0~rc1)
    write_pkg "$PF" 0.3.0~rc1 build-b
    sums "$DIR"
}
# The commands that change a system, as the stubs saw them
changes() { grep -E '^(apt-get|dnf|zypper) ' "$S/calls" | grep -v -e '--version'; }
no_change() { check_not "$1: no package manager change" changes; }
snapshot() { find "$RT" -printf '%y %m %s %T@ %p\n' | sort; }
installed() { printf 'installed|%s|%s\n' "$1" "$2" > "$S/inst"; mkdir -p "$RT/usr/bin"; cp "$S/imvscan" "$RT/usr/bin/imvscan"; }
# refused LABEL TEXT ARGS...: exit 3, the message, and nothing changed
refused() {
    what=$1 text=$2
    shift 2
    run "$FAM: $what refused" 3 "$@"
    says "$FAM: $what: clear message" "$text"
    says "$FAM: $what: says that nothing was changed" 'nothing was changed'
    no_change "$FAM: $what"
}

family_cases() {
    t_case "$FAM-check"
    fresh; : > "$S/pkgs"; snapshot > "$W/s0"
    run "$FAM: --check on a clean system" 0 --check
    says "it names the package" 'would install: iMVScan 0\.3\.0~rc1'
    says "it names every recorded prerequisite" "would install: $(tr '\n' ' ' < "$S/record" | sed 's/ $//')$"
    no_change "$FAM: --check"
    snapshot > "$W/s1"
    check "--check left every file as it was" cmp -s "$W/s0" "$W/s1"
    echo 1000 > "$S/uid"
    run "$FAM: --check without root" 0 --check

    t_case "$FAM-install"
    fresh; : > "$S/pkgs"
    IMVSCAN_ROOT=/nonexistent run "$FAM: installation with every prerequisite missing" 0
    sort "$S/asked" > "$W/asked"; sort "$S/record" > "$W/record"
    check "the package manager was asked for exactly the recorded prerequisites" cmp -s "$W/asked" "$W/record"
    check "the verified bytes were installed" cmp -s "$S/received" "$PF"
    says "outcome" 'outcome check  passed: 4 of 4'
    says "removal is explained" "(apt-get|dnf|zypper) remove imvscan"
    check "temporary files removed" [ -z "$(ls -A "$RT/var/tmp")" ]
    : > "$S/calls"; : > "$S/asked"
    run "$FAM: second run" 0
    no_change "$FAM: second run"
    says "second run: nothing to do" 'unchanged: iMVScan 0\.3\.0~rc1 was already installed'
    fresh; rmdir "$RT/var/tmp"; mkdir "$RT/real-tmp"; ln -s "$RT/real-tmp" "$RT/var/tmp"
    run "$FAM: /var/tmp is a symbolic link" 0
    check "the program gets the resolved path for its test root" grep -q "^imvscan --root $RT/real-tmp/imvscan-install.*/root scan" "$S/calls"
    fresh; sed -i 1d "$S/pkgs"; first=$(head -n 1 "$S/record")
    run "$FAM: one prerequisite missing" 0
    check "only that one was requested ($first)" [ "$(cat "$S/asked")" = "$first" ]

    t_case "$FAM-upgrade"
    fresh; installed 0.1.0~rc1 build-a
    run "$FAM: upgrade" 0
    says "both versions named" 'upgraded: iMVScan 0\.1\.0~rc1 to 0\.3\.0~rc1'
    fresh; installed 0.3.0~rc1 build-a
    run "$FAM: same version from another build is reinstalled" 0
    says "reported as reinstalled" 'reinstalled: iMVScan'
    fresh; installed 0.3.0~rc1 build-b; echo 'missing     /usr/share/imvscan/signatures/x' > "$S/damaged"
    run "$FAM: a missing program file is repaired" 0
    says "reported as reinstalled" 'reinstalled: iMVScan'
    fresh; installed 0.3.0~rc1 build-b; echo '??5??????  c /etc/imvscan/imvscan.toml' > "$S/damaged"
    run "$FAM: edited configuration is no damage" 0
    no_change "$FAM: edited configuration"
    fresh; installed 0.3.0 build-c
    refused "a downgrade" 'newer than 0\.3\.0~rc1'

    t_case "$FAM-kept-configuration"
    # An upgrade killed before its last step: the new package is on record, imvscan.toml is not there.
    kept() { # [CONTENT-OF-RPMSAVE]
        fresh; installed 0.3.0~rc1 build-b
        E=$RT/etc/imvscan; mkdir -p "$E"
        echo mine > "$E/.imvscan.toml.kept-by-upgrade"; chmod 0640 "$E/.imvscan.toml.kept-by-upgrade"
        [ $# -eq 0 ] || echo "$1" > "$E/imvscan.toml.rpmsave"
    }
    listing() { find "$E" -mindepth 1 -printf '%f\n' | sort | tr '\n' ' '; }
    kept
    run "$FAM: --check names the kept file" 0 --check
    says "it would be restored" 'would restore /etc/imvscan/imvscan\.toml from /etc/imvscan/\.imvscan\.toml\.kept-by-upgrade'
    check "--check moved nothing" [ "$(listing)" = ".imvscan.toml.kept-by-upgrade " ]
    run "$FAM: the kept file is restored without a package change" 0
    no_change "$FAM: kept file"
    says "the restoration is reported" 'is /etc/imvscan/imvscan\.toml again'
    check "same content and mode, nothing beside it ($(listing))" [ "$(listing)$(cat "$E/imvscan.toml") $(stat -c %a "$E/imvscan.toml")" = "imvscan.toml mine 640" ]
    kept; rm "$S/bin/ln"; printf '#!/bin/sh\nexit 1\n' > "$S/bin/ln"; chmod 0755 "$S/bin/ln"
    "$SH" "$DIR/install.sh" > "$W/o" 2>&1
    check "$FAM: restored on a file system without hard links ($(listing))" [ "$(listing)$(cat "$E/imvscan.toml")" = "imvscan.toml mine" ]
    kept mine
    run "$FAM: an identical .rpmsave is the same file" 0
    check "one file is left ($(listing))" [ "$(listing)$(cat "$E/imvscan.toml")" = "imvscan.toml mine" ]
    kept older
    run "$FAM: another .rpmsave: not decided here" 4
    says "the command is shown" 'Restore it with: mv -n /etc/imvscan/\.imvscan\.toml\.kept-by-upgrade /etc/imvscan/imvscan\.toml'
    says "the other file is named" 'Compare it with /etc/imvscan/imvscan\.toml\.rpmsave'
    check "nothing was moved ($(listing))" [ "$(listing)" = ".imvscan.toml.kept-by-upgrade imvscan.toml.rpmsave " ]
    kept; echo newer > "$E/imvscan.toml"
    run "$FAM: an existing imvscan.toml" 0
    check "it is never overwritten" [ "$(cat "$E/imvscan.toml")" = newer ]
    kept; ln -s nowhere "$E/imvscan.toml"
    run "$FAM: a dangling link with that name" 0
    check "it is never overwritten either" [ "$(readlink "$E/imvscan.toml")" = nowhere ]
    kept; installed 0.1.0~rc1 build-a; echo 1 > "$S/fail-pm"
    run "$FAM: failed upgrade with a kept file" 1
    says "the command is shown" 'Restore it with: mv -n '

    t_case "$FAM-package-file"
    fresh; echo x >> "$PF"; refused "a wrong checksum" 'wrong checksum'
    fresh; echo '#' >> "$DIR/install.sh"; refused "a changed installer" 'wrong checksum: install\.sh'
    fresh; rm "$DIR/SHA256SUMS"; refused "a missing SHA256SUMS" 'SHA256SUMS not found'
    fresh; sed -i '/imvscan[-_]/d' "$DIR/SHA256SUMS"; refused "a package that is not listed" 'no valid single entry'
    fresh; grep 'imvscan[-_]' "$DIR/SHA256SUMS" > "$W/x"; cat "$W/x" >> "$DIR/SHA256SUMS"; refused "a package listed twice" 'no valid single entry'
    fresh; rm "$PF"; refused "a missing package" 'no (DEB|RPM) package'
    k='rpm$'; [ "$FAM" != apt ] || k='deb$'
    fixed=$(sed '/^#/d' "$here/../downloads.tsv" | cut -f1 | grep "$k")
    fresh; mv "$PF" "$DIR/$fixed"; PF=$DIR/$fixed; sums "$DIR"
    run "$FAM: the fixed download name ($fixed) is found" 0
    check "$FAM: the verified bytes of $fixed were installed" cmp -s "$S/received" "$PF"
    fresh; cp "$PF" "$DIR/$fixed"; sums "$DIR"
    run "$FAM: both names of the package in one directory are no choice of two" 0 --check
    says "$FAM: the versioned name is used" "checksum: $(pkgname 0.3.0~rc1) matches"
    fresh; mv "$PF" "$DIR/$fixed"; sums "$DIR"; echo x >> "$DIR/$fixed"; refused "a damaged $fixed" 'wrong checksum'
    fresh; write_pkg "$DIR/$(pkgname 0.1.0~rc1)" 0.1.0~rc1 build-a; sums "$DIR"; refused "a choice of two packages" 'Choose one with --package'
    run "$FAM: --package selects one of them" 0 --package "$PF"
    fresh; write_pkg "$PF" 0.3.0~rc1 b imvscan aarch64; sums "$DIR"; refused "a package for another architecture" 'is for architecture aarch64'
    fresh; write_pkg "$PF" 0.3.0~rc1 b other; sums "$DIR"; refused "another product" 'not an iMVScan package'

    t_case "$FAM-system"
    fresh; echo aarch64 > "$S/arch"; refused "architecture aarch64" 'architecture aarch64 is not supported'
    fresh; echo i386 > "$S/pmarch"; refused "a 32-bit package manager" 'works for architecture i386'
    fresh; echo 5.10.0-9-amd64 > "$S/kernel"; refused "an old kernel" 'kernel 5\.10.*needs 5\.14'
    fresh; echo 2.31 > "$S/glibc"; refused "an old glibc" 'glibc 2\.31.*need 2\.34'
    says "the portable archive is named" 'portable archive'
    fresh; printf 'ID=alpine\nVERSION_ID=3.20\n' > "$RT/etc/os-release"; refused "an unsupported distribution" 'unsupported distribution: alpine 3\.20'
    says "the portable archive is named" 'portable archive'
    fresh; rm "$RT/etc/os-release"; refused "a system without os-release" 'unsupported distribution: unknown'
    fresh; rm "$S/bin/apt-get" "$S/bin/dnf" "$S/bin/zypper" 2>/dev/null; refused "a missing package manager" 'was not found'
    fresh; echo 2000 > "$S/free"; refused "a full disk" 'not enough free space'
    fresh; echo 1000 > "$S/uid"; refused "installation without root" 'needs root'
    fresh; printf 'ID=mint\nID_LIKE="%s"\nVERSION_ID=1\n' "$(sed -n 's/^ID=//p' "$RT/etc/os-release" | tr -d '"')" > "$RT/etc/os-release"
    run "$FAM: a derivative is accepted" 0 --check
    says "and named as untested" 'not in the installation test list'

    t_case "$FAM-lock"
    lf=/var/lib/dpkg/lock-frontend; [ "$FAM" = apt ] || lf=/var/lib/rpm/.rpm.lock
    fresh; mkdir -p "$RT${lf%/*}" "$RT/proc/4242/fd"; : > "$RT$lf"; ln -s "$RT$lf" "$RT/proc/4242/fd/3"; echo upgrader > "$RT/proc/4242/comm"
    printf '1: POSIX  ADVISORY  WRITE 4242 fd:00:%s 0 EOF\n' "$(stat -c %i "$RT$lf")" > "$RT/proc/locks"
    refused "a held lock" "process 4242 \(upgrader\) holds $lf"
    rm "$RT/proc/4242/fd/3"
    run "$FAM: the same inode number of another file is no lock" 0 --check
    case $FAM in dnf) pf=/var/cache/dnf/metadata_lock.pid ;; zypper) pf=/run/zypp.pid ;; *) pf='' ;; esac
    if [ -n "$pf" ]; then
        fresh; mkdir -p "$RT${pf%/*}" "$RT/proc/77"; echo 77 > "$RT$pf"
        refused "a live pid file" "process 77 holds $pf"
        rmdir "$RT/proc/77"
        run "$FAM: a stale pid file is no lock" 0 --check
    fi

    t_case "$FAM-failures"
    fresh; echo 100 > "$S/fail-pm"
    run "$FAM: package manager failure" 1
    says "state after the failure" 'package        FAILED \(exit 100\); now: not installed'
    says "the outcome check did not run" 'outcome check  not started'
    fresh; : > "$S/silent"
    run "$FAM: success reported but nothing installed" 1
    fresh; installed 0.1.0~rc1 build-a; echo 1 > "$S/fail-pm"
    run "$FAM: failed upgrade" 1
    says "the old version is named" 'now: iMVScan 0\.1\.0~rc1 installed'
    fresh; : > "$S/pkgs"; echo 100 > "$S/fail-pm"
    run "$FAM: prerequisites cannot be installed" 1
    says "what is missing" 'still missing: coreutils'
    says "the package was not started" 'package        not started'
    fresh; : > "$S/pkgs"; refused "a missing prerequisite with --offline" 'prerequisites missing and --offline' --offline
    fresh; run "$FAM: --offline with everything present" 0 --offline
    case $FAM in
        dnf) check "repositories disabled" grep -q -e '--disablerepo=\*' "$S/calls" ;;
        zypper) check "empty repository directory" grep -q -e '--reposd-dir' "$S/calls" ;;
    esac
    fresh; : > "$S/hang"
    "$SH" "$DIR/install.sh" > "$W/o" 2>&1 & bg=$!
    i=0; while [ ! -f "$S/started" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    kill -TERM "$bg"; rc=0; wait "$bg" || rc=$?
    check_rc "$FAM: interrupted during the transaction" 1 "$rc"
    says "the transaction was not cut; its state is reported" 'interrupted; now: iMVScan 0\.3\.0~rc1 installed'
    check "temporary files removed after the interruption" [ -z "$(ls -A "$RT/var/tmp")" ]

    t_case "$FAM-outcome"
    for k in no-doctor:'imvscan doctor: exit 3' bad-rules:'active detection rules' scan-blind:'test scan' scan-flags-all:'test scan'; do
        fresh; : > "$S/${k%%:*}"
        run "$FAM: ${k%%:*}" 4
        says "the failed check is named" "FAIL  ${k#*:}"
        says "counted" 'outcome check  FAILED: 3 of 4 passed'
        says "the package is reported as installed" 'package        installed: iMVScan'
    done
    fresh; : > "$S/no-rules"
    run "$FAM: no active rules" 4
    says "the failed check is named" 'FAIL  active detection rules: none'
    fresh; : > "$S/other-generation"; run "$FAM: the test scan must use the active rules" 4
    fresh; : > "$S/own-rules"; : > "$S/scan-suspicious"; run "$FAM: bundled rules missing without the administrator's setting" 4
    mkdir -p "$RT/etc/imvscan/feeds.d"; : > "$RT/etc/imvscan/feeds.d/signature-base.toml"
    run "$FAM: bundled rules turned off by the administrator" 0
    says "said so" 'the web shell rules of signature-base are turned off'
    : > "$S/scan-blind"
    run "$FAM: bundled rules turned off and nothing reported" 4
    fresh; echo 9.9.9 > "$S/reports"; run "$FAM: another program version" 4

    if [ "$FAM" = zypper ]; then
        t_case zypper-codes
        fresh; echo 106 > "$S/rc-pm"; : > "$S/pkgs"
        run "zypper 106 after a complete installation" 0
        fresh; echo 106 > "$S/rc-pm"; : > "$S/silent"
        run "zypper 106 without the package" 1
        fresh; echo 4 > "$S/rc-pm"
        run "zypper 4 is a failure" 1
    fi
    [ "$FAM" = apt ] || return 0
    t_case apt-configuration-file
    # The package has no configuration file, so an edited one is never a reason to stop.
    fresh; installed 0.1.0~rc1 build-a; mkdir -p "$RT/etc/imvscan"
    echo mine > "$RT/etc/imvscan/imvscan.toml"
    run "edited configuration file: upgrade without a question" 0
    check "the file is unchanged" [ "$(cat "$RT/etc/imvscan/imvscan.toml")" = mine ]
    fresh; echo half-configured > "$S/result-status"
    run "apt: package left half-configured" 1
    says "state" 'incompletely installed \(half-configured\)'
    says "recovery" 'dpkg --configure'
    : > "$S/calls"
    refused "a half-configured package from before" 'by an earlier operation'

    t_case usage
    fresh
    run "unknown option" 2 --force
    run "--package without a file" 2 --package
    run "help" 0 --help
}

# A record lock of a real process, seen through the real /proc.
real_lock_case() {
    t_case real-lock
    FAM=apt; fresh
    if ! command -v python3 >/dev/null 2>&1 || [ ! -r /proc/locks ]; then t_notexec "python3 or /proc/locks not available"; return 0; fi
    rmdir "$RT/proc" && ln -s /proc "$RT/proc"
    mkdir -p "$RT/var/lib/dpkg"; : > "$RT/var/lib/dpkg/lock"
    python3 -I -c 'import fcntl,sys,time
f=open(sys.argv[1],"w"); fcntl.lockf(f,fcntl.LOCK_EX); open(sys.argv[2],"w").close(); time.sleep(60)' "$RT/var/lib/dpkg/lock" "$W/locked" & LOCKER=$!
    i=0; while [ ! -f "$W/locked" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    if [ -f "$W/locked" ]; then refused "a lock held by a real process" "process $LOCKER \(python3.*\) holds /var/lib/dpkg/lock"
    else t_precond "the lock holder did not start"; fi
    kill "$LOCKER" 2>/dev/null; wait "$LOCKER" 2>/dev/null; LOCKER=''
    run "apt: the lock is free again" 0
}

# =================================================================================================
# Real packages: DEB below a root prefix (fakeroot), or the real system in a container
# =================================================================================================
release_file() { # DIR
    for f in "$1"/imvscan_*_amd64.deb "$1"/imvscan-*.x86_64.rpm; do
        case $FAM:$f in apt:*.deb | dnf:*.rpm | zypper:*.rpm) [ ! -f "$f" ] || { echo "$f"; return 0; } ;; esac
    done
}
# release NAME SOURCE-DIR: a release directory as an operator has it: installer, checksums, package
release() {
    DIR=$W/$1
    rm -rf "$DIR"; mkdir -p "$DIR"
    PF=$(release_file "$2")
    [ -n "$PF" ] || { t_precond "no package for $FAM in $2"; return 1; }
    cp "$PF" "$DIR/"
    PF=$DIR/${PF##*/}
    if [ -n "$ROOT" ]; then make_copy "$DIR/install.sh" "$ROOT" "$W/bin:/usr/sbin:/usr/bin:/sbin:/bin"; sums "$DIR"
    else cp "$2/install.sh" "$2/SHA256SUMS" "$DIR/"; fi
}
version_of() { v=${1##*/imvscan[-_]}; v=${v%_amd64.deb}; echo "${v%-1.x86_64.rpm}"; }

real_cases() {
    ETC=$ROOT/etc/imvscan
    t_case release-files
    release rel "$ART" || return 0
    if [ -z "$ROOT" ]; then
        check "install.sh is listed in SHA256SUMS" file_has "$DIR/SHA256SUMS" '  install\.sh$'
        check "install.sh in the release equals the source" cmp -s "$DIR/install.sh" "$INST"
    fi
    V=$(version_of "$PF")
    if [ -e "$ROOT/usr/bin/imvscan" ] || [ -e "$ETC" ]; then t_precond "imvscan is already present"; return 0; fi

    t_case check-only
    run "--check on the clean system" 0 --check
    says "it names the version" "would install: iMVScan $V"
    check_not "nothing was installed" [ -e "$ROOT/usr/bin/imvscan" ]
    check_not "no directory was created" [ -e "$ETC" ]

    t_case damaged-package
    cp "$PF" "$W/good"; echo x >> "$PF"
    run "a changed package is refused" 3
    says "clear message" 'wrong checksum'
    check_not "nothing was installed" [ -e "$ROOT/usr/bin/imvscan" ]
    cp "$W/good" "$PF"

    t_case install
    run "installation" 0
    says "outcome with the real program" 'outcome check  passed: 4 of 4'
    cp "$W/o" "$W/sample-install"
    find "$ROOT/var/lib/imvscan" "$ETC" -printf '%y %m %s %T@ %p\n' | sort > "$W/v0"
    run "second run" 0
    find "$ROOT/var/lib/imvscan" "$ETC" -printf '%y %m %s %T@ %p\n' | sort > "$W/v1"
    check "scan history, findings, rules and configuration untouched by the second run" cmp -s "$W/v0" "$W/v1"
    check_not "the test scan is not in the scan history" sh -c "find '$ROOT/var/lib/imvscan/reports' -type f | grep -q ."
    says "nothing to do" "unchanged: iMVScan $V was already installed"
    says "outcome checked again" 'outcome check  passed: 4 of 4'

    t_case installer-is-clean
    # A malware scanner must not report its own installer: the shipped script gets no finding from the rules of the package.
    if [ -n "$ROOT" ]; then set -- "$ROOT/usr/bin/imvscan" --root "$ROOT"; else set -- /usr/bin/imvscan; fi
    mkdir -p "$W/own" "$W/own-bad"
    cp "$INST" "$W/own/install.sh"
    # shellcheck disable=SC2016  # PHP text
    { cat "$INST"; printf '# <?php %sl(%ste(%scode($_POST["x"]))); ?>\n' eva gzinfla base64_de; } > "$W/own-bad/install.sh"
    rc=0; "$@" scan --no-cache --all --format json "$W/own" > "$W/own.json" 2> "$W/o" < /dev/null || rc=$?
    check_rc "scan of install.sh: nothing detected, nothing suspicious" 0 "$rc"
    check "install.sh has the verdict NO_MATCH" file_has "$W/own.json" '"verdict": "NO_MATCH"'
    # The summary comes first in the report. Findings that are not for malware do not change the exit code, so they are read here.
    for k in findings files_other_findings files_to_review; do
        n=$(sed -n 's/^ *"'"$k"'": \([0-9]*\),*$/\1/p' "$W/own.json" | head -n 1)
        check "install.sh: $k is 0 (${n:-missing})" [ "$n" = 0 ]
    done
    rc=0; "$@" scan --no-cache --all --format json "$W/own-bad" > "$W/own-bad.json" 2> "$W/o" < /dev/null || rc=$?
    check_rc "the test text in one piece would be noticed" 1 "$rc"

    t_case repair
    rm -f "$ROOT/usr/share/imvscan/signatures/signature-base/manifest.json"
    run "a deleted program file is restored" 0
    says "reported as reinstalled" "reinstalled: iMVScan $V"
    check "the file is back" [ -s "$ROOT/usr/share/imvscan/signatures/signature-base/manifest.json" ]

    t_case kept-configuration
    # The state after an RPM upgrade that was killed before its last step, seen by the real program.
    ( umask 027; printf '[scan]\nworkers = 3\n' > "$ETC/.imvscan.toml.kept-by-upgrade" )
    if [ -n "$ROOT" ]; then set -- "$ROOT/usr/bin/imvscan" --root "$ROOT"; else set -- /usr/bin/imvscan; fi
    rc=0; run_to "$W/o" 60 "$@" doctor || rc=$?
    check_rc "doctor: a warning, no failure" 0 "$rc"
    says "doctor names the file and the command" '^\[WARN.*configuration .*mv -n .*kept-by-upgrade'
    mkdir -p "$W/kept-scan"; echo text > "$W/kept-scan/a.txt"
    rc=0; "$@" scan --format json "$W/kept-scan" > "$W/o.json" 2> "$W/o" || rc=$?
    check_rc "scan runs" 0 "$rc"
    says "scan warns on stderr" 'WARNING: .*imvscan\.toml is missing, so its settings are NOT in effect'
    run "the installer restores it" 0
    check "the settings are in effect again" sh -c '"$@" config show 2>&1 | grep -q "\"workers\": 3"' sh "$@"
    check_not "nothing is left beside it" [ -e "$ETC/.imvscan.toml.kept-by-upgrade" ]
    rm -f "$ETC/imvscan.toml"

    t_case downgrade
    release prev "$ART/test/previous" || return 0
    VP=$(version_of "$PF")
    run "an older package is refused" 3
    says "clear message" "iMVScan $V is installed and newer than $VP"

    t_case upgrade
    wipe
    run "installation of the previous version" 0
    printf '# edited by the administrator\n' >> "$ETC/imvscan.toml"
    ed=$(sha256sum < "$ETC/imvscan.toml")
    release rel "$ART" || return 0
    run "upgrade with an edited configuration file: no question" 0
    says "both versions named" "upgraded: iMVScan $VP to $V"
    check "the edited configuration was kept" [ "$(sha256sum < "$ETC/imvscan.toml")" = "$ed" ]
    check_not "no second version of it was written" sh -c "ls -A '$ETC' | grep -q -E 'dpkg-|rpmnew|rpmsave|kept-by'"

    t_case failing-package
    wipe
    release fail "$ART/test/fail-preinst" || return 0
    if [ -n "$ROOT" ] || [ -f "$DIR/SHA256SUMS" ]; then
        run "a package that fails in its first step" 1
        says "state after the failure" 'package        FAILED .*; now: not installed'
    fi
    wipe
}
wipe() {
    if [ -n "$ROOT" ]; then "$W/bin/dpkg" -P imvscan > /dev/null 2>&1; else
        case $FAM in
            apt) dpkg -P imvscan ;;
            dnf) dnf -y --disablerepo='*' remove imvscan ;;
            zypper) mkdir -p "$W/nr"; zypper -n --reposd-dir "$W/nr" remove imvscan ;;
        esac > /dev/null 2>&1 < /dev/null
    fi
    # 0550 rule directories cannot be deleted by a non-root user before a mode change.
    chmod -R u+w "$ROOT/var/lib/imvscan" 2>/dev/null
    rm -rf "$ROOT/etc/imvscan" "$ROOT/var/lib/imvscan"
    # dpkg removes empty base directories here, because no other package of this prefix owns them.
    if [ -n "$ROOT" ]; then mkdir -p "$ROOT/usr" "$ROOT/etc" "$ROOT/var/tmp" "$ROOT/var/cache" "$ROOT/run"; fi
    check_not "program removed before the next case" [ -e "$ROOT/usr/bin/imvscan" ]
}

if [ -z "$ART" ]; then stub_suite; t_summary; exit $?; fi
if [ "$SYSTEM" -eq 1 ]; then
    if [ "$(id -u)" -ne 0 ]; then t_case preflight; t_notexec_required "needs root in a disposable container"; t_summary; exit $?; fi
    if command -v zypper >/dev/null 2>&1; then FAM=zypper; elif command -v dnf >/dev/null 2>&1; then FAM=dnf; else FAM=apt; fi
    real_cases
    t_summary; exit $?
fi
[ -n "$ROOT" ] || { echo "installer.sh: --artifacts needs --root R or --system" >&2; exit 2; }
if [ "$(id -u)" -ne 0 ] || ! command -v dpkg >/dev/null 2>&1; then t_case preflight; t_notexec_required "--root needs fakeroot and dpkg"; t_summary; exit $?; fi
FAM=apt
rm -rf "$ROOT"
mkdir -p "$W/bin" "$ROOT/var/lib/dpkg/info" "$ROOT/var/lib/dpkg/updates" "$ROOT/var/tmp" "$ROOT/var/cache" "$ROOT/etc" "$ROOT/usr" "$ROOT/run"
: > "$ROOT/var/lib/dpkg/available"
cp /etc/os-release "$ROOT/etc/os-release"
# The base system as far as dpkg is asked about it.
for p in coreutils grep sed tar; do printf 'Package: %s\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\nMaintainer: test\nDescription: test\n\n' "$p"; done > "$ROOT/var/lib/dpkg/status"
DP="--root=$ROOT --admindir=$ROOT/var/lib/dpkg --force-script-chrootless --force-not-root --force-depends --log=$W/dpkg.log"
printf '#!/bin/sh\nexec /usr/bin/dpkg %s "$@"\n' "$DP" > "$W/bin/dpkg"
printf '#!/bin/sh\nexec /usr/bin/dpkg-query --root=%s --admindir=%s "$@"\n' "$ROOT" "$ROOT/var/lib/dpkg" > "$W/bin/dpkg-query"
# apt-get as far as the installer uses it: the last argument is the package file.
# shellcheck disable=SC2016  # expanded by the stub
printf '#!/bin/sh\nfor f in "$@"; do :; done\nexec /usr/bin/dpkg %s -i "$f"\n' "$DP" > "$W/bin/apt-get"
chmod 0755 "$W/bin"/*
real_cases
if [ -n "${INSTALLER_SAMPLE:-}" ] && [ -f "$W/sample-install" ]; then cp "$W/sample-install" "$INSTALLER_SAMPLE"; fi
t_summary
