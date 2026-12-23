#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: CI setup for the packaging workflow: build or test tools only, never the package's own dependencies
# Implements: ADR-008
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — per-role CI tool setup
# Assisted-by: Claude Code (Anthropic) — install exactly the recorded prerequisites (packaging/prereqs.tsv)
# Assisted-by: Claude Code (Anthropic) — pinned, hash-verified zig and cargo-zigbuild (CI-ZIG-01)
# Assisted-by: Claude Code (Anthropic) — zypper exit 106 accepted only with every package installed
# =============================================================================
# CI setup for the packaging workflow (the only non-checkout step allowed before the workflow's
# setup marker). Installs build or test tools only: the package's own runtime dependencies are
# never preinstalled, so the package manager must resolve them from the package metadata.
# Distribution tools come from packaging/prereqs.tsv, the one record of what each role needs;
# a role without a record for this package manager fails closed.
#
#   ci-setup.sh build | rpmbuild | lifecycle | lint-deb
#   CI_SETUP_DRY_RUN=1 prints the install command instead of running it (used by the self-test).
set -eu
unset CDPATH
role=${1:?usage: ci-setup.sh build|rpmbuild|lifecycle|lint-deb}
here=$(cd "$(dirname "$0")" && pwd)
PREREQS=${CI_SETUP_PREREQS:-$here/../prereqs.tsv}

run() { if [ "${CI_SETUP_DRY_RUN:-}" = 1 ]; then echo "$*"; else "$@"; fi; }

family() {
    if command -v zypper >/dev/null 2>&1; then echo zypper
    elif command -v dnf >/dev/null 2>&1; then echo dnf
    elif command -v apt-get >/dev/null 2>&1; then echo apt
    else echo none; fi
}

# install_role ROLE [FAMILY]: install exactly the packages recorded for ROLE on this family.
install_role() {
    fam=${2:-$(family)} pkgs='' found=0
    [ -r "$PREREQS" ] || { echo "ci-setup.sh: prerequisite record $PREREQS not readable" >&2; exit 2; }
    while IFS="$(printf '\t')" read -r r f p; do
        case $r in '' | '#'*) continue ;; esac
        if [ "$r" = "$1" ] && [ "$f" = "$fam" ]; then pkgs=$p found=$((found + 1)); fi
    done < "$PREREQS"
    [ "$found" -eq 1 ] || { echo "ci-setup.sh: $found prerequisite records for role $1 on $fam in $PREREQS (need exactly 1)" >&2; exit 2; }
    [ "$pkgs" = - ] && { echo "ci-setup.sh: role $1 on $fam needs nothing beyond the base image"; return 0; }
    # shellcheck disable=SC2086  # the recorded list is split into package names on purpose
    case $fam in
        zypper)
            # Exit 106: some repositories could not be refreshed. Accepted only when every
            # recorded package is installed afterwards; any other failure stops the setup.
            rc=0
            run zypper -n -q install $pkgs || rc=$?
            if [ "$rc" -eq 106 ] && rpm -q $pkgs >/dev/null; then
                echo "ci-setup.sh: zypper exit 106 (repositories skipped); $pkgs installed" >&2
            elif [ "$rc" -ne 0 ]; then
                exit "$rc"
            fi ;;
        dnf) run dnf -y -q install $pkgs ;;
        apt) export DEBIAN_FRONTEND=noninteractive; run apt-get -q update && run apt-get -y -q install --no-install-recommends $pkgs ;;
    esac
}

case $role in
    build)
        # Same linker toolchain as `make build-glibc234 build-musl` on the build host, pinned and
        # hash-verified from packaging/toolchain.toml (CI-ZIG-01): pip refuses any other wheel bytes,
        # cargo verifies the crate against the registry checksum.
        req=$(mktemp)
        python3 -I "$here/toolchain.py" requirements > "$req"
        python3 -m pip install --user --require-hashes --no-deps --only-binary :all: -r "$req"
        rm -f "$req"
        cargo install --locked cargo-zigbuild --version "$(python3 -I "$here/toolchain.py" zigbuild-version)"
        python3 -I "$here/toolchain.py" check-zig
        ;;
    rpmbuild | lint-deb)
        install_role "$role"
        ;;
    lifecycle)
        install_role lifecycle
        # Minimized images (ubuntu:24.04) tell dpkg to skip /usr/share/man and docs, unlike an
        # installed system. Restore normal dpkg behaviour so the installed inventory can be
        # compared with the manifest; lifecycle.sh refuses to run (PRECONDITION) while any
        # path-exclude is active.
        if [ "$(family)" = apt ] && [ -f /etc/dpkg/dpkg.cfg.d/excludes ]; then
            echo "ci-setup.sh: minimized image: removing /etc/dpkg/dpkg.cfg.d/excludes"
            run rm -f /etc/dpkg/dpkg.cfg.d/excludes
        fi
        ;;
    selftest)
        # Every recorded role resolves on every recorded family; a missing record fails.
        t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
        grep -v '^#' "$PREREQS" | while IFS="$(printf '\t')" read -r r f _; do
            [ -n "$r" ] || continue
            CI_SETUP_DRY_RUN=1 install_role "$r" "$f" > /dev/null || exit 1
        done || { echo "ci-setup self-test: FAIL, a recorded role did not resolve"; exit 1; }
        printf 'checkout\tapt\ttar\n' > "$t/p"
        if ( PREREQS="$t/p"; CI_SETUP_DRY_RUN=1 install_role lifecycle apt ) > /dev/null 2>&1; then
            echo "ci-setup self-test: FAIL, a role without a record did not fail closed"; exit 1
        fi
        printf 'lifecycle\tapt\t-\nlifecycle\tapt\tx\n' > "$t/p"
        if ( PREREQS="$t/p"; CI_SETUP_DRY_RUN=1 install_role lifecycle apt ) > /dev/null 2>&1; then
            echo "ci-setup self-test: FAIL, a duplicate record did not fail closed"; exit 1
        fi
        echo "ci-setup self-test: OK"
        ;;
    *) echo "ci-setup.sh: unknown role $role" >&2; exit 2 ;;
esac
