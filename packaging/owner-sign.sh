#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The owner signs a rule set or a release: shows what is signed, asks once, signs, checks the result
# Implements: ADR-018, ADR-048
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="worktree,output"
#
# Assisted-by: Claude Code (Anthropic) — signing steps and their checks
# =============================================================================
# Run by the owner, on the computer that has the signing key. Nothing is sent anywhere.
#
#   packaging/owner-sign.sh set
#       Before the packages are built: signs the list of the rule set (data/rule-set/rule-set.json).
#       Then commit data/rule-set/rule-set.json.asc.
#   packaging/owner-sign.sh release DIR DIGEST
#       DIR: the release files from CI, of the program or of the rules. DIGEST: SHA-256 of SHA256SUMS, as the
#       run page shows it. Signs SHA256SUMS and the tag.
#
# The key is the one with the fingerprint in data/release-key/fingerprint; gpg asks for the passphrase.
# Exit: 0 signed and checked, 1 refused or not confirmed, 2 usage.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL
cd "$(dirname "$0")/.."
die() { echo "owner-sign: $*" >&2; exit 1; }
usage() { echo "usage: packaging/owner-sign.sh set | release DIR DIGEST" >&2; exit 2; }

fpr=$(grep -v '^#' data/release-key/fingerprint | tr -d ' \n')
[ -n "$fpr" ] || die "there is no release key yet (data/release-key/fingerprint)"
python3 -I packaging/signature.py key

confirm() {
    printf 'Sign with the key %s? Type yes: ' "$fpr"
    read -r answer || answer=
    [ "$answer" = yes ] || die "not confirmed; nothing was signed"
}
sign() { # $1 file; the signature replaces an older one only when it is good
    rm -f -- "$1.asc.new"
    gpg --armor --digest-algo SHA256 --local-user "$fpr" --output "$1.asc.new" --detach-sign "$1"
    python3 -I packaging/signature.py verify "$1" "$1.asc.new" || { rm -f -- "$1.asc.new"; die "the new signature is not good"; }
    mv -- "$1.asc.new" "$1.asc"
}

case ${1:-} in
    set)
        [ $# -eq 1 ] || usage
        python3 -I packaging/rules.py show
        confirm
        sign data/rule-set/rule-set.json
        python3 -I packaging/rules.py check
        echo "Next: commit data/rule-set/rule-set.json.asc"
        ;;
    release)
        [ $# -eq 3 ] || usage
        dir=$2
        have=$(sha256sum < "$dir/SHA256SUMS")
        [ "${have%% *}" = "$3" ] || die "SHA256SUMS has the SHA-256 ${have%% *}, not the one of the run page"
        field() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$dir/MANIFEST.json" "$1"; }
        product=$(field product) tag=$(field tag) commit=$(field commit)
        ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "the tag $tag exists already"
        case $product in
            imvscan) python3 -I packaging/release-files.py check "$dir" ;;
            imvscan-rules) python3 -I packaging/rules.py check-release "$dir" ;;
            *) die "unknown product $product" ;;
        esac
        git cat-file -e "$commit^{commit}" || die "commit $commit is not in this repository: git fetch"
        # The program must trust the same key that signs it.
        [ "$(git show "$commit:data/release-key/fingerprint" | grep -v '^#' | tr -d ' \n')" = "$fpr" ] || die "commit $commit has another release key"
        echo
        echo "Product  $product"
        echo "Tag      $tag"
        echo "Commit   $(git log -1 --format='%H%n         %ci  %s' "$commit")"
        echo "Files"
        sed 's/^/         /' "$dir/SHA256SUMS"
        confirm
        sign "$dir/SHA256SUMS"
        git -c gpg.format=openpgp tag -u "$fpr" -m "$product $tag" "$tag" "$commit"
        python3 -I packaging/signature.py tag "$tag" "$commit" || { git tag -d "$tag" >/dev/null; die "the signed tag is not good; it is removed"; }
        echo "Signed: $dir/SHA256SUMS.asc and the tag $tag. Nothing was sent."
        ;;
    *) usage ;;
esac
