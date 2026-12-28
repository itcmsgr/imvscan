#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Build the DEB, RPM input, portable archive, provenance and checksums from the manifest
# Implements: ADR-026, ADR-028
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — reproducible package build orchestration
# =============================================================================
# Build the packages from packaging/manifest.toml:
#   DEB (dpkg-deb), RPM input (spec + staged tree, built by packaging/rpm-build.sh in an EL
#   container), portable tar.gz of the static musl binary, install.sh, BUILD-PROVENANCE, SHA256SUMS.
#
#   packaging/build.sh [--out DIR] [--exp N | --final] [--build | --gnu-bin F --musl-bin F]
#                      [--variant NAME --test-fail preinst|postinst --test-template-rev S]
#                      [--test-variants]
#
# --exp N names the packages <version>~rc<N>, --final <version> alone (previous = the last candidate, ~rc1).
# --build compiles both binaries with cargo zigbuild (glibc 2.34 floor and static musl, as
# `make build-glibc234 build-musl`) with path remapping for reproducibility; otherwise the given
# binaries are used. A --variant build is a lifecycle-test artifact: it goes to <out>/test/<NAME>
# and is never listed in the release SHA256SUMS. --test-variants also builds the three variants
# the lifecycle tests need: previous (an earlier candidate, changed configuration template), fail-preinst
# and fail-postinst (same version as the release, with an injected scriptlet failure).
# Reproducibility: SOURCE_DATE_EPOCH (default: the HEAD commit time), sorted archives, root
# owners, no wall-clock timestamps.
set -eu
unset CDPATH
LC_ALL=C
TZ=UTC
export LC_ALL TZ
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
cd "$repo"

out=$repo/target/packages exp=1 build=0 gnu='' musl='' variant='' test_fail='' tmpl_rev='' variants=0 final=0
while [ $# -gt 0 ]; do
    case $1 in
        --out) out=$2; shift ;;
        --exp) exp=$2; shift ;;
        --final) final=1 ;;
        --build) build=1 ;;
        --gnu-bin) gnu=$2; shift ;;
        --musl-bin) musl=$2; shift ;;
        --variant) variant=$2; shift ;;
        --test-fail) test_fail=$2; shift ;;
        --test-template-rev) tmpl_rev=$2; shift ;;
        --test-variants) variants=1 ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
case $exp in '' | *[!0-9]*) echo "build.sh: --exp must be a number" >&2; exit 2 ;; esac
die() { echo "build.sh: $*" >&2; exit 1; }

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null) || die "SOURCE_DATE_EPOCH unset and no git history"
fi
export SOURCE_DATE_EPOCH

python3 -I packaging/pkgtool.py validate

# ---- identity (unknown is UNKNOWN, never guessed) --------------------------------------------
# Taken before the compiler runs and put into the programs. BUILD-PROVENANCE gets it from the programs.
source_identity() { # commit, state and tree identity of the source
    commit=UNKNOWN state=UNKNOWN
    # Only a repository of its own: an unpacked source archive can be inside another one.
    if [ "$(git rev-parse --show-toplevel 2>/dev/null)" = "$(pwd -P)" ]; then
        commit=$(git rev-parse HEAD)
        if [ -z "$(git status --porcelain --untracked-files=normal)" ]; then state=CLEAN; else state=DIRTY; fi
    fi
    tree=$(scripts/ci/tree-id.sh 2>/dev/null) || tree=UNKNOWN
    echo "$commit $state $tree"
}

# ---- binaries -------------------------------------------------------------------------------
work=$out/work
rm -rf "$work"
mkdir -p "$work/bin"
if [ "$build" -eq 1 ]; then
    tdir=${CARGO_TARGET_DIR:-$repo/target}/pkg
    ch=${CARGO_HOME:-$HOME/.cargo}
    rh=${RUSTUP_HOME:-$HOME/.rustup}
    RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$repo=/usr/src/imvscan --remap-path-prefix=$ch=/usr/src/cargo --remap-path-prefix=$rh=/usr/src/rustup --remap-path-prefix=$tdir=/usr/src/target"
    export RUSTFLAGS
    python3 -I packaging/tests/toolchain.py check-zig || die "zig is not the version pinned in packaging/toolchain.toml"
    source=$(source_identity)
    IMVSCAN_BUILD_COMMIT=${source%% *} IMVSCAN_BUILD_TREE=${source##* }
    IMVSCAN_BUILD_STATE=${source#* } IMVSCAN_BUILD_STATE=${IMVSCAN_BUILD_STATE% *}
    rustc_v=$(rustc -V 2>/dev/null) || rustc_v=UNKNOWN
    zig_v=$(zig version 2>/dev/null || python3 -m ziglang version 2>/dev/null) || zig_v=UNKNOWN
    IMVSCAN_BUILD_COMPILER="$rustc_v; linker zig $zig_v (cargo zigbuild)"
    IMVSCAN_BUILD_PROFILE="release (debug sections stripped)"
    export IMVSCAN_BUILD_COMMIT IMVSCAN_BUILD_TREE IMVSCAN_BUILD_STATE IMVSCAN_BUILD_COMPILER IMVSCAN_BUILD_PROFILE
    IMVSCAN_BUILD_TARGET="x86_64-unknown-linux-gnu (dynamic, glibc 2.34 floor)" \
        cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.34 --target-dir "$tdir"
    IMVSCAN_BUILD_TARGET="x86_64-unknown-linux-musl (static)" \
        cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --target-dir "$tdir"
    [ "$(source_identity)" = "$source" ] || die "the source changed during the build"
    gnu=$tdir/x86_64-unknown-linux-gnu/release/imvscan
    musl=$tdir/x86_64-unknown-linux-musl/release/imvscan
fi
[ -f "$gnu" ] || die "no gnu binary (--build or --gnu-bin)"
[ -f "$musl" ] || die "no musl binary (--build or --musl-bin)"
# Debug sections carry build paths and are not shipped; symbols stay for backtraces. Except the names
# __anon_NUMBER from zig's compiler_rt: the number has the compiler thread in it and changes between builds.
# The updater is built beside the scanner and has its name with "-update".
for b in "gnu $gnu" "musl $musl"; do
    [ -f "${b#* }-update" ] || die "no updater beside ${b#* }"
    for p in "" -update; do
        strip --strip-debug --wildcard --strip-symbol='__anon_[0-9]*' -o "$work/bin/imvscan$p-${b%% *}" "${b#* }$p"
    done
done
chmod 0755 "$work"/bin/*

info=$("$work/bin/imvscan-gnu" version --json) || die "the gnu binary does not run on this build host"
field() { printf '%s' "$info" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
cargo_version=$(field version)
db_schema=$(field db_schema_version)
musl_libc=$("$work/bin/imvscan-musl" version --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["libc"])') ||
    die "the musl binary does not run on this build host"
[ "$musl_libc" = musl ] || die "the portable binary reports libc=$musl_libc, expected musl"
suffix=$(sed -n 's/^version_suffix = "\(.*\)"$/\1/p' packaging/manifest.toml)
[ -n "$suffix" ] || die "no version_suffix in packaging/manifest.toml"
if [ "$final" -eq 1 ]; then version=$cargo_version; else version=$cargo_version$suffix$exp; fi

# ---- provenance: the identity as the program itself shows it, then what only the package knows ----
commit=$(field commit)
for t in gnu musl; do
    p=$work/bin/imvscan
    "$p-$t" version --verbose > "$work/identity-$t" || die "the $t binary does not show its identity"
    # Both programs of a package, and both packages, come from one build.
    [ "$("$p-$t" version | cut -d' ' -f2-)" = "$("$p-update-$t" --version | cut -d' ' -f2-)" ] || die "imvscan and imvscan-update ($t) are not from one build"
    [ "$(grep -v '^Target: ' "$work/identity-$t")" = "$(grep -v '^Target: ' "$work/identity-gnu")" ] || die "the gnu and musl binaries are not from one build"
    if [ "$build" -eq 1 ]; then
        want=$(printf 'Commit: %s\nTree identity: %s\nBuild state: %s\nCompiler: %s' "$IMVSCAN_BUILD_COMMIT" "$IMVSCAN_BUILD_TREE" "$IMVSCAN_BUILD_STATE" "$IMVSCAN_BUILD_COMPILER")
        [ "$(grep -E '^(Commit|Tree identity|Build state|Compiler): ' "$work/identity-$t")" = "$want" ] || die "the $t binary does not have the identity of this build"
    fi
done
provenance() { # $1 gnu or musl
    cat "$work/identity-$1"
    cat <<EOF
Package version: $version (PREVIEW, experimental; not for production use)
Engine: yara=$(field yara_mode); report schema $(field report_schema_version); config schema $(field config_schema_version); db schema $db_schema; metrics schema $(field metrics_schema_version)
Binary SHA256: $(sha256sum "$work/bin/imvscan-$1" | cut -d' ' -f1)
Updater SHA256: $(sha256sum "$work/bin/imvscan-update-$1" | cut -d' ' -f1)
Source date: $(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ) (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)
Manifest: packaging/manifest.toml (sha256 $(sha256sum packaging/manifest.toml | cut -d' ' -f1))
EOF
}
provenance gnu > "$work/provenance-gnu"
provenance musl > "$work/provenance-musl"

dest=$out
[ -z "$variant" ] || dest=$out/test/$variant
mkdir -p "$dest"
tf=
[ -z "$test_fail" ] || tf="--test-fail $test_fail"
tr=
[ -z "$tmpl_rev" ] || tr="--test-template-rev $tmpl_rev"

stage() { # $1 target, $2 binary, $3 provenance
    # shellcheck disable=SC2086  # optional test flags
    python3 -I packaging/pkgtool.py stage --target "$1" --out "$work/stage-$1" --binary "$2" \
        --updater "$(dirname "$2")/imvscan-update-${2##*-}" \
        --version "$version" --db-schema "$db_schema" --provenance "$3" $tf $tr
}

# ---- DEB ------------------------------------------------------------------------------------
stage deb "$work/bin/imvscan-gnu" "$work/provenance-gnu"
deb=$dest/imvscan_${version}_amd64.deb
python3 -I packaging/pkgtool.py deb --stage "$work/stage-deb" --version "$version" --out "$deb"

# ---- RPM input (rpmbuild runs in an EL container: packaging/rpm-build.sh) --------------------
stage rpm "$work/bin/imvscan-gnu" "$work/provenance-gnu"
rin=$dest/rpm-input
rm -rf "$rin"
mkdir -p "$rin"
python3 -I packaging/pkgtool.py spec --stage "$work/stage-rpm" --version "$version" --out "$rin/imvscan.spec"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C "$work/stage-rpm" -cf "$rin/stage.tar" root
cp "$work/stage-rpm/meta/inventory.tsv" "$rin/inventory.tsv"
printf '%s\n' "$version" > "$rin/VERSION"
printf '%s\n' "$SOURCE_DATE_EPOCH" > "$rin/SOURCE_DATE_EPOCH"

# ---- portable -------------------------------------------------------------------------------
stage portable "$work/bin/imvscan-musl" "$work/provenance-musl"
pname=imvscan-$version-x86_64-linux-musl
mv "$work/stage-portable/root" "$work/stage-portable/$pname"
touch -h -d "@$SOURCE_DATE_EPOCH" "$work/stage-portable/$pname"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --format=gnu \
    -C "$work/stage-portable" -cf - "$pname" | gzip -n -9 > "$dest/$pname.tar.gz"

# ---- SBOM: CycloneDX from the graph cargo resolves for each target (release artifacts only) ---
if [ -z "$variant" ]; then
    python3 -I packaging/pkgtool.py sbom --target-triple x86_64-unknown-linux-gnu --version "$version" \
        --epoch "$SOURCE_DATE_EPOCH" --commit "$commit" --out "$dest/imvscan-$version-x86_64-linux-gnu.cdx.json"
    python3 -I packaging/pkgtool.py sbom --target-triple x86_64-unknown-linux-musl --version "$version" \
        --epoch "$SOURCE_DATE_EPOCH" --commit "$commit" --out "$dest/imvscan-$version-x86_64-linux-musl.cdx.json"
fi

# ---- inventories, provenance, checksums ------------------------------------------------------
for t in deb portable; do cp "$work/stage-$t/meta/inventory.tsv" "$dest/inventory-$t.tsv"; done
cp "$work/provenance-gnu" "$dest/BUILD-PROVENANCE-gnu.txt"
cp "$work/provenance-musl" "$dest/BUILD-PROVENANCE-musl.txt"
# The installer for operators: the reviewed source file, unchanged.
cp "$here/install.sh" "$dest/install.sh"
chmod 0755 "$dest/install.sh"
if [ -z "$variant" ]; then "$here/sums.sh" "$dest"; else "$here/sums.sh" --variant "$dest"; fi
if [ "$variants" -eq 1 ]; then
    mkdir -p "$out/keep"
    for p in "" -update; do
        cp "$work/bin/imvscan$p-gnu" "$out/keep/gnu$p"
        cp "$work/bin/imvscan$p-musl" "$out/keep/musl$p"
    done
fi
rm -rf "$work"
echo "build.sh: $version -> $dest"
ls -l "$dest"
if [ "$variants" -eq 1 ]; then
    [ "$exp" -ge 1 ] || die "--test-variants needs --exp 1 or higher (previous = exp-1)"
    b="$here/build.sh --out $out --gnu-bin $out/keep/gnu --musl-bin $out/keep/musl"
    if [ "$final" -eq 1 ]; then prev=1 same=--final; else prev=$((exp - 1)) same="--exp $exp"; fi
    # shellcheck disable=SC2086  # option string
    $b --exp "$prev" --variant previous --test-template-rev previous
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    $b $same --variant fail-preinst --test-fail preinst
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    $b $same --variant fail-postinst --test-fail postinst
    rm -rf "$out/keep"
fi
