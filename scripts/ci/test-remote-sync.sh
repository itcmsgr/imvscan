#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Regression tests of the fail-closed build-host transfer: allowlist, gate, tree identity, remote checks
# Implements: ADR-025, ADR-028
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — transfer regression tests with stubbed ssh and rsync
# =============================================================================
# Runs scripts/ci/remote-check.sh, tree-files.sh, tree-id.sh and sync-gate.py in a throwaway git
# repository. ssh and rsync are replaced by stubs that act on a local fake build host under the
# temporary directory: no network, no real host. Needs git, rsync, make, python3.
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
SRC=$(pwd)
LC_ALL=C; export LC_ALL
REAL_RSYNC=$(command -v rsync) || { echo "test-remote-sync: rsync not installed" >&2; exit 2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-sync-test.XXXXXX")
trap 'chmod -R u+rwX "$W" 2>/dev/null; rm -rf "$W"' EXIT INT TERM
mkdir -p "$W/bin"
pass=0; fail=0

# --- stubs ------------------------------------------------------------------------------------
cat > "$W/bin/ssh" <<'EOF'
#!/bin/sh
# ssh stub: ssh [-o X]... -- HOST CMD  ->  run CMD with HOME set to the fake build host
while [ $# -gt 0 ]; do case $1 in --) shift; break ;; -o) shift 2 ;; *) break ;; esac; done
host=$1; shift
echo "ssh $host" >> "$STUB_LOG"
HOME=$STUB_REMOTE exec sh -c "$*"
EOF
cat > "$W/bin/rsync" <<'EOF'
#!/bin/sh
# rsync stub: rewrite HOST:imvscan-build/src/ to the fake build host, then run the real rsync
dry=0
for a do
  shift
  case $a in --dry-run) dry=1 ;; *:imvscan-build/src/) a=$STUB_REMOTE/imvscan-build/src/ ;; esac
  set -- "$@" "$a"
done
echo "rsync dry=$dry" >> "$STUB_LOG"
# Safety: never let a test (or a mutated script under test) write outside the fake build host.
for a do
  case $a in "$STUB_REMOTE"/*)
    d=$(realpath -m -- "$a"); r=$(realpath -m -- "$STUB_REMOTE")
    case $d/ in "$r"/*) ;; *) echo "rsync stub: destination $a resolves outside the fake host; refusing" >&2; exit 99 ;; esac ;;
  esac
done
"$REAL_RSYNC" "$@"
rc=$?
if [ "$rc" -eq 0 ] && [ "$dry" -eq 0 ] && [ -n "${STUB_CORRUPT:-}" ]; then
  echo "// changed after transfer" >> "$STUB_REMOTE/imvscan-build/src/src/main.rs"
fi
exit "$rc"
EOF
chmod 0755 "$W/bin/ssh" "$W/bin/rsync"
export REAL_RSYNC
STUB_LOG=$W/stub.log; STUB_REMOTE=$W/remote; export STUB_LOG STUB_REMOTE

# --- fixture ----------------------------------------------------------------------------------
setup() {
  rm -rf "$W/repo" "$W/remote"; : > "$STUB_LOG"
  mkdir -p "$W/repo/scripts/ci" "$W/repo/src" "$W/repo/tests" "$W/repo/fuzz/seeds/hashdb_line" \
           "$W/remote/imvscan-build/src"
  for f in tree-files.sh tree-id.sh remote-check.sh sync-gate.py sync-allow.pathspec sync-deny.pathspec; do
    cp "$SRC/scripts/ci/$f" "$W/repo/scripts/ci/$f"
  done
  : > "$W/remote/imvscan-build/env.sh"
  ( cd "$W/repo"
    git init -q .
    printf '[package]\nname = "t"\n' > Cargo.toml
    printf 'fn main() {}\n' > src/main.rs
    printf '#[test]\nfn t() {}\n' > tests/basic.rs
    printf 'synthetic seed\n' > fuzz/seeds/hashdb_line/basic
    printf 'check:\n\t@touch ran-check\n' > Makefile
    git add -A )
}
run() {  # run <expected: ok|refused> <name> <command...> ; output in $W/out
  exp=$1; name=$2; shift 2
  if ( cd "$W/repo" && PATH="$W/bin:$PATH" IMVSCAN_BUILD_HOST=testhost "$@" ) > "$W/out" 2>&1; then got=ok; else got=refused; fi
  if [ "$got" = "$exp" ]; then pass=$((pass + 1)); echo "PASS $name ($got)"
    [ "$got" = ok ] || grep -m1 -E 'refusing|REFUSED|ERROR|no identity' "$W/out" | sed 's/^/    reason: /'
    [ "$got" = ok ] || grep -m1 -E '^  [a-z]' "$W/out" | sed 's/^ */    detail: /' || :
  else fail=$((fail + 1)); echo "FAIL $name (expected $exp, got $got)"; sed 's/^/    /' "$W/out"; fi
}
check() {  # check <name> <shell condition>
  if sh -c "$2"; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1"; fi
}
R=$W/remote/imvscan-build/src

# 1. Baseline: approved files and synthetic fixtures are sent, identity matches, make runs.
setup
run ok baseline-transfer scripts/ci/remote-check.sh check
check baseline-sent-rust-and-fixtures "[ -f $R/src/main.rs ] && [ -f $R/tests/basic.rs ] && [ -f $R/fuzz/seeds/hashdb_line/basic ]"
check baseline-make-ran "[ -f $R/ran-check ]"

# 2. Dry run: no remote mutation, make never runs.
setup
run ok dry-run env IMVSCAN_SYNC_DRY_RUN=1 scripts/ci/remote-check.sh check
check dry-run-no-remote-mutation "[ -z \"\$(ls -A $R)\" ]"
check dry-run-rsync-was-dry "grep -q 'rsync dry=1' $STUB_LOG && ! grep -q 'rsync dry=0' $STUB_LOG"

# 3. Confidential tracked file in a directory outside the allowlist: refused (scanned even if not sent).
setup
( cd "$W/repo" && mkdir notes && printf 'classification: ITCMS-%s\n' CONFIDENTIAL > notes/plan.md && git add notes/plan.md )
run refused confidential-file-unapproved-dir scripts/ci/remote-check.sh check
check confidential-nothing-sent "[ -z \"\$(ls -A $R)\" ]"

# 4. Commercial signature database inside tests/: refused (denylist beats any allow line).
setup
( cd "$W/repo" && mkdir -p tests/data && printf 'x:0:*:00\n' > tests/data/main.hdb && git add tests/data/main.hdb )
run refused commercial-db-in-tests scripts/ci/remote-check.sh check
# 4a. Bundled rules: sent from their directory only; another type or place is refused.
setup
( cd "$W/repo" && mkdir -p data/signatures/signature-base && printf 'rule a { condition: false }\n' > data/signatures/signature-base/a.yar && printf '{"files":[{"name":"a.yar"}]}' > data/signatures/signature-base/manifest.json && git add data )
run ok bundled-rules-sent scripts/ci/remote-check.sh check
check bundled-rules-arrived "[ -f $R/data/signatures/signature-base/a.yar ]"
setup
( cd "$W/repo" && mkdir -p data/signatures/signature-base && printf 'x:0:*:00\n' > data/signatures/signature-base/a.ndb && git add data )
run refused other-database-in-bundle-dir scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && mkdir -p data/signatures/eset-malware-ioc && printf 'rule a { condition: false }\n' > data/signatures/eset-malware-ioc/a.yar && printf '{"files":[{"name":"a.yar"}]}' > data/signatures/eset-malware-ioc/manifest.json && git add data )
run ok second-bundled-source-sent scripts/ci/remote-check.sh check
check second-bundled-source-arrived "[ -f $R/data/signatures/eset-malware-ioc/a.yar ]"
setup
( cd "$W/repo" && mkdir -p data/signatures/signature-base data/signatures/eset-malware-ioc && printf 'rule a { condition: false }\n' > data/signatures/eset-malware-ioc/a.yar && printf '{"files":[{"name":"a.yar"}]}' > data/signatures/signature-base/manifest.json && printf '{"files":[]}' > data/signatures/eset-malware-ioc/manifest.json && git add data )
run refused rule-file-listed-by-another-source scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && printf '!data/signatures/*.yar\n' >> scripts/ci/sync-deny.pathspec && git add -A )
run refused exception-for-every-source scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && mkdir -p data/signatures/other && printf 'rule a { condition: false }\n' > data/signatures/other/a.yar && git add data )
run refused rules-outside-bundle-dir scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && mkdir -p data/signatures/signature-base && printf 'rule a { condition: false }\n' > data/signatures/signature-base/a.yar && printf '{"files":[{"name":"a.yar"}]}' > data/signatures/signature-base/manifest.json && git add data && printf 'data/signatures/**\n' > .git/info/sync-deny.pathspec )
run refused local-deny-beats-exception scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && mkdir -p data/signatures/signature-base && printf '{"files":[]}' > data/signatures/signature-base/manifest.json && printf 'rule a { condition: false }\n' > data/signatures/signature-base/commercial.yar && git add data )
run refused unlisted-rule-file-in-bundle-dir scripts/ci/remote-check.sh check
setup
( cd "$W/repo" && printf '!**/*.ndb\n' >> scripts/ci/sync-deny.pathspec && git add -A )
run refused exception-outside-bundle-dir scripts/ci/remote-check.sh check
# 4b. Same data under an innocent name: refused by the fixture size cap.
setup
( cd "$W/repo" && mkdir -p tests/data && head -c 70000 /dev/zero | tr '\0' 'a' > tests/data/blob && git add tests/data/blob )
run refused oversize-fixture-in-tests scripts/ci/remote-check.sh check
# 4c. A denied file outside every sent path (e.g. a licence) is refused, not silently skipped.
setup
( cd "$W/repo" && mkdir keys && printf 'k\n' > keys/site.lic && git add keys/site.lic )
run refused denied-file-anywhere scripts/ci/remote-check.sh check

# 5. Unreadable tracked file: refused by the gate; tree-id computes no identity.
setup
chmod 000 "$W/repo/src/main.rs"
if [ -r "$W/repo/src/main.rs" ]; then
  echo "SKIP unreadable-file (running with privileges that ignore file modes)"
else
  run refused unreadable-file-gate scripts/ci/remote-check.sh check
  run refused hash-failure-tree-id scripts/ci/tree-id.sh
  check hash-failure-no-identity "! grep -q '^t2-' $W/out"
fi
chmod 644 "$W/repo/src/main.rs"

# 6. tree-id without .git: a .tree-files list naming a missing file is refused.
setup
mkdir -p "$W/nogit/scripts/ci"
cp "$W/repo/scripts/ci/tree-id.sh" "$W/nogit/scripts/ci/"
printf 'a\0b\0' > "$W/nogit/.tree-files"; printf 'x\n' > "$W/nogit/a"
if ( cd "$W/nogit" && scripts/ci/tree-id.sh ) > "$W/out" 2>&1; then fail=$((fail + 1)); echo "FAIL invalid-manifest-refused"
else pass=$((pass + 1)); echo "PASS invalid-manifest-refused"; fi

# 7. Invalid remote workspace: refused before any transfer.
setup
rm "$W/remote/imvscan-build/env.sh"
run refused invalid-remote-workspace scripts/ci/remote-check.sh check
check invalid-workspace-no-rsync "! grep -q rsync $STUB_LOG"
setup
mkdir -p "$W/decoy"; echo canary > "$W/decoy/canary"
rm -rf "$R"; ln -s "$W/decoy" "$R"   # never a real directory: the decoy lives in the test tree
run refused symlinked-remote-src scripts/ci/remote-check.sh check
check symlinked-remote-src-decoy-untouched "[ -f $W/decoy/canary ] && [ \"\$(ls -A $W/decoy)\" = canary ]"

# 8. Local/remote tree identity mismatch: refused, make never runs.
setup
run refused identity-mismatch env STUB_CORRUPT=1 scripts/ci/remote-check.sh check
check identity-mismatch-make-not-run "[ ! -f $R/ran-check ]"
check identity-mismatch-reported "grep -q 'tree identity mismatch' $W/out"

# 9. Unsafe host or make target: refused before any ssh or rsync.
setup
run refused unsafe-target scripts/ci/remote-check.sh 'check;id'
run refused unsafe-host env IMVSCAN_BUILD_HOST=-oProxyCommand=x scripts/ci/remote-check.sh check
check unsafe-input-no-remote-call "[ ! -s $STUB_LOG ]"

echo "test-remote-sync: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
