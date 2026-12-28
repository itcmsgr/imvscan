# Single build interface. Run locally on the build host or via `make remote-check`.
CARGO ?= cargo
.PHONY: docs docs-check check fmt lint test build build-jit-eval build-musl deny audit remote-check remote-fmt fmt-apply build-glibc234 attribution-check dco-check release-check notices notices-check

# The complete local validation (docs/development/VALIDATION.md): every gate, one result, evidence for
# the exact tree. check-code is the compiler part alone, for quick runs and for the build host.
check:
	python3 -I scripts/ci/verify.py run $(if $(RANGE),--range $(RANGE))
check-code: fmt lint test
hooks:
	install -m 0755 git-hooks/commit-msg git-hooks/pre-push "$$(git rev-parse --git-path hooks)/"
.PHONY: check-code hooks feature-check fuzz-smoke data-policy gates-selftest
feature-check:
	$(CARGO) check --locked
	$(CARGO) check --locked --no-default-features --features yara-jit-eval
	$(CARGO) check --locked --no-default-features
	$(CARGO) check --locked --examples --features p3-prototype
	cd fuzz && $(CARGO) check --locked --bins
# Release build, two fixed seeds (deterministic).
fuzz-smoke:
	@set -e; for seed in 20261205 1; do \
	    IMVSCAN_FUZZ_SEED=$$seed IMVSCAN_FUZZ_ITERS=200000 $(CARGO) test --release --locked --test fuzz_smoke -- --nocapture; \
	done
data-policy:
	python3 -I scripts/ci/check-data-policy.py self-test
	python3 -I scripts/ci/check-data-policy.py
# Every gate rejects bad input (works on a throwaway copy).
gates-selftest:
	$(CARGO) build --locked --quiet
	scripts/ci/gates-selftest.sh $(IMVSCAN_BIN)

fmt:
	$(CARGO) fmt --all -- --check
lint:
	$(CARGO) clippy --all-targets --locked -- -D warnings
# The tests remove what they create: the run fails when its private temporary directory is not empty. One run names every test that fails.
test:
	scripts/ci/no-leftovers.sh self-test
	scripts/ci/no-leftovers.sh $(CARGO) test --locked --no-fail-fast
build:
	$(CARGO) build --release --locked
build-jit-eval:
	$(CARGO) build --release --locked --no-default-features --features yara-jit-eval --target-dir $(CARGO_TARGET_DIR)/jit-eval
build-glibc234:
	$(CARGO) zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.34 --target-dir $(CARGO_TARGET_DIR)/zig
build-musl:
	$(CARGO) zigbuild --release --locked --target x86_64-unknown-linux-musl --target-dir $(CARGO_TARGET_DIR)/zig
deny:
	$(CARGO) deny check

# Generated documentation (ADR-043): docs/{man,completions,reference,schemas} from the clap tree,
# COMMAND_STATUS and the code authorities. docs-check fails on any drift (ci/quality), also when a download
# link or the table of tested distributions in README.md does not match the release step and its tests, and when
# a documented command, an internal link, a version or a sample report is wrong (scripts/ci/check-docs.py).
IMVSCAN_BIN = $(or $(CARGO_TARGET_DIR),target)/debug/imvscan
docs:
	$(CARGO) build --locked --quiet
	scripts/ci/gen-docs.sh generate $(IMVSCAN_BIN)
	cp llms.txt AI.txt
docs-check:
	$(CARGO) build --locked --quiet
	scripts/ci/gen-docs.sh check $(IMVSCAN_BIN)
	python3 -I scripts/release/check-downloads.py self-test
	python3 -I scripts/release/check-downloads.py docs
	python3 -I scripts/ci/check-docs.py self-test
	python3 -I scripts/ci/check-docs.py check $(IMVSCAN_BIN)
# Report of links to other sites that do not answer. Needs the network, never fails, no gate.
.PHONY: docs-links-report
docs-links-report:
	python3 -I scripts/ci/check-docs.py external
# The fuzz crate has its own lockfile: it must resolve against this version and be free of advisories too.
audit:
	$(CARGO) audit
	$(CARGO) metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null
	$(CARGO) audit --file fuzz/Cargo.lock
remote-check:
	scripts/ci/remote-check.sh check-code
remote-fmt:
	scripts/ci/remote-fmt.sh
fmt-apply:
	$(CARGO) fmt --all
attribution-check:
	scripts/ci/check-attribution.sh $(RANGE)
dco-check:
	scripts/ci/check-attribution.sh --require-signoff $(RANGE)
NOTES ?=
release-check: check dco-check
	@test -n "$(NOTES)" || { echo "usage: make release-check NOTES=docs/releases/<VERSION>.md"; exit 2; }
	scripts/release/check-release-notes.sh $(NOTES)
# After publication, by hand: read-only, anonymous downloads. DIGEST is the SHA-256 of SHA256SUMS that the owner approved.
.PHONY: published-check
VERSION ?=
DIGEST ?=
published-check:
	@test -n "$(VERSION)" && test -n "$(DIGEST)" || { echo "usage: make published-check VERSION=X.Y.Z DIGEST=<SHA-256 of SHA256SUMS>"; exit 2; }
	python3 -I scripts/release/check-downloads.py published --version $(VERSION) --digest $(DIGEST)
# The steps of a signed rules release with a throwaway key, in a clone of HEAD. Nothing leaves this host.
.PHONY: release-rehearsal
REHEARSAL = $(or $(CARGO_TARGET_DIR),target)/rehearsal
release-rehearsal:
	@test ! -e $(REHEARSAL) || packaging/tests/rules-release.py clean $(REHEARSAL)
	@mkdir -p $(dir $(REHEARSAL)); rc=0; \
	packaging/tests/rules-release.py prepare $(REHEARSAL) && packaging/tests/rules-release.py rules $(REHEARSAL) || rc=1; \
	packaging/tests/rules-release.py clean $(REHEARSAL); exit $$rc
notices:
	scripts/release/third-party-notices.sh > THIRD_PARTY_NOTICES.md
	scripts/release/third-party-notices.sh --licenses > THIRD_PARTY_LICENSES.txt
notices-check:
	python3 -I scripts/release/signature-bundle.py self-test
	python3 -I scripts/release/signature-bundle.py check
	python3 -I scripts/release/rule-review.py self-test
	python3 -I scripts/release/rule-review.py check
	python3 -I scripts/release/check-rule-credits.py self-test
	python3 -I scripts/release/check-rule-credits.py check
	python3 -I scripts/release/third-party-licenses.py self-test
	scripts/release/third-party-notices.sh --check

# ---------------------------------------------------------------------------------------------
# Headers, script lint and repository hygiene (docs/development/HEADER_POLICY.md, CI_PARITY.md).
# File lists = tracked + untracked-not-ignored, so a local run sees what a CI checkout will.
# ---------------------------------------------------------------------------------------------
.PHONY: headers-check headers-report headers-selftest headers-apply shellcheck lint-scripts secrets-check unsafe-check hygiene sync-gate sync-selftest workflow-check
REPO_FILES = git ls-files --cached --others --exclude-standard
# Every shell script: by suffix, hooks, and any other file whose first line names sh or bash.
HASH := \#
SHELL_SCRIPTS = $(shell $(REPO_FILES) '*.sh' git-hooks/; $(REPO_FILES) -- ':!*.sh' ':!git-hooks/' ':!data/' ':!docs/' | xargs -r awk 'FNR==1 { if ($$0 ~ /^$(HASH)!.*[\/ ](ba)?sh( |$$)/) print FILENAME; nextfile }')
PY_FILES = $(shell $(REPO_FILES) '*.py')
RS_FILES = $(shell $(REPO_FILES) '*.rs')
TOML_FILES = $(shell $(REPO_FILES) '*.toml')
YAML_FILES = $(shell $(REPO_FILES) '*.yml' '*.yaml')
HEADER_PATHS ?= scripts/ci scripts/release
# Credential shapes only (private repository: no hosted secret scanning). Matches print
# file:line, never the value. Provider URL tokens are secrets (feed register).
SECRET_PATTERNS = -----BEGIN ([A-Z]+ )*PRIVATE KEY( BLOCK)?-----|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-(proj-|ant-)?[A-Za-z0-9_-]{32,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|https?://[^/[:space:]:@]+:[^/[:space:]@]+@|securiteinfo\.com/get/signatures/[0-9a-fA-F]{16,}|(receipt|token|api[_-]?key|password|passwd|secret)[[:space:]]*[=:][[:space:]]*.?[A-Za-z0-9+/_-]{16,}

headers-check:
	scripts/ci/check-headers.sh
headers-report:
	scripts/ci/check-headers.sh --report
headers-selftest:
	scripts/ci/check-headers.sh --self-test
headers-apply:
	scripts/ci/apply-headers.sh $(HEADER_PATHS)
shellcheck:
	@command -v shellcheck >/dev/null || { echo "shellcheck: not installed"; exit 1; }
	@test $(words $(SHELL_SCRIPTS)) -gt 0 || { echo "shellcheck: no file found; refusing to report a pass"; exit 2; }
	shellcheck -x $(SHELL_SCRIPTS)
	@echo "shellcheck: OK ($(words $(SHELL_SCRIPTS)) files)"
lint-scripts:
	@for n in $(words $(SHELL_SCRIPTS)) $(words $(PY_FILES)) $(words $(TOML_FILES)) $(words $(YAML_FILES)); do \
	    test $$n -gt 0 || { echo "lint-scripts: no file found for one of the languages; refusing to report a pass"; exit 2; }; done
	python3 -I scripts/ci/check-shell-rules.py self-test
	python3 -I scripts/ci/check-shell-rules.py $(SHELL_SCRIPTS)
	python3 -I scripts/ci/check-temp-names.py self-test
	python3 -I scripts/ci/check-temp-names.py $(RS_FILES) $(PY_FILES)
	@set -e; for f in $(SHELL_SCRIPTS); do \
	    if head -n1 "$$f" | grep -q bash; then bash -n "$$f"; else sh -n "$$f"; fi; \
	done; echo "shell syntax: OK ($(words $(SHELL_SCRIPTS)) files)"
	@python3 -I -c 'import ast,sys; [ast.parse(open(p,"rb").read(),p) for p in sys.argv[1:]]; print("python syntax: OK (%d files)" % (len(sys.argv)-1))' $(PY_FILES)
	@python3 -I -c 'import sys,tomllib; [tomllib.load(open(p,"rb")) for p in sys.argv[1:]]; print("toml: OK (%d files)" % (len(sys.argv)-1))' $(TOML_FILES)
	@python3 -I -c 'import sys,yaml; [yaml.safe_load(open(p,"rb")) for p in sys.argv[1:]]; print("yaml: OK (%d files)" % (len(sys.argv)-1))' $(YAML_FILES)
	@bad=$$(git ls-files | grep -E '(^|/)__pycache__/|\.py[co]$$' || true); \
	 test -z "$$bad" || { echo "tracked Python bytecode (untrack it and ignore __pycache__/):"; echo "$$bad"; exit 1; }; \
	 echo "no tracked bytecode: OK"
secrets-check:
	@rc=0; hits=$$(git grep -nIE --untracked -e '$(SECRET_PATTERNS)' -- . ':!Cargo.lock') || rc=$$?; \
	 if [ $$rc -gt 1 ]; then echo "secrets-check: git grep failed (rc $$rc); refusing to report a pass"; exit 2; fi; \
	 if [ -n "$$hits" ]; then echo "secrets-check: possible credentials (file:line; values not shown):"; \
	     printf '%s\n' "$$hits" | cut -d: -f1,2; exit 1; fi; \
	 echo "secrets-check: OK"
unsafe-check:
	@grep -qE '^unsafe_code[[:space:]]*=[[:space:]]*"forbid"' Cargo.toml || { echo "unsafe-check: Cargo.toml must keep [lints.rust] unsafe_code = \"forbid\""; exit 1; }
	@rc=0; hits=$$(git grep -nE --untracked -e '(^|[^A-Za-z0-9_])unsafe[[:space:]]*(\{|fn[[:space:]]|impl|trait|extern)' -e '(allow|expect|warn)\(unsafe_code' -- src tests) || rc=$$?; \
	 if [ $$rc -gt 1 ]; then echo "unsafe-check: git grep failed (rc $$rc)"; exit 2; fi; \
	 if [ -n "$$hits" ]; then echo "unsafe-check: unsafe code needs an ADR and owner approval (HLD §2):"; echo "$$hits"; exit 1; fi; \
	 echo "unsafe-check: OK (forbid lint present, no unsafe blocks or lint overrides)"
# Build-host transfer: fail-closed gate on the current tree, and regression tests of the transfer
# scripts against a throwaway repository with stubbed ssh and rsync (no network, no real host).
sync-gate:
	python3 -I scripts/ci/sync-gate.py
sync-selftest:
	scripts/ci/test-remote-sync.sh
# CI workflow: no mandatory check may be skipped because an earlier one failed (and its self-test).
workflow-check:
	python3 -I scripts/ci/check-workflow-steps.py check
	python3 -I scripts/ci/check-workflow-steps.py self-test
	python3 -I scripts/ci/verify.py parity
	python3 -I scripts/ci/verify.py self-test
hygiene: headers-check shellcheck lint-scripts data-policy secrets-check unsafe-check architecture-check sync-gate sync-selftest workflow-check packaging-check

# ---------------------------------------------------------------------------------------------
# Architecture inventory and project health (docs/architecture/ARCHITECTURE_INVENTORY.md).
# architecture-check is source-only and cheap (ci/security-policy, per commit); architecture and
# project-health need cargo and write generated reports under target/ (never committed).
# Promoting a new accepted baseline is an owner decision: make architecture-baseline.
# ---------------------------------------------------------------------------------------------
.PHONY: architecture architecture-check project-health architecture-baseline
PROJECT_HEALTH_OUT ?= target/project-health
ARCH_BASELINE = docs/architecture/baseline/project-health-baseline.json

architecture:
	scripts/ci/project-health.sh generate --out $(PROJECT_HEALTH_OUT) --baseline $(ARCH_BASELINE) --cargo $(CARGO)
architecture-check:
	scripts/ci/project-health.sh check
	scripts/ci/project-health.sh self-test
project-health:
	scripts/ci/project-health.sh generate --out $(PROJECT_HEALTH_OUT) --baseline $(ARCH_BASELINE) --cargo $(CARGO) --with-tools
	@cat $(PROJECT_HEALTH_OUT)/summary.md
architecture-baseline:
	scripts/ci/project-health.sh generate --out $(PROJECT_HEALTH_OUT) --cargo $(CARGO) --write-baseline $(ARCH_BASELINE)
# Read-only pre-push evidence (never pushes). Publication needs explicit owner authorization.
PUSH_REPO ?= itcmsgr/imvscan
PUSH_BRANCH ?= master
PUSH_REMOTE_BRANCH ?= main
PREPUSH_OUT ?= target/pre-push
pre-push-check:
	python3 -I scripts/release/signature-bundle.py check
	python3 -I scripts/release/pre-push-check.py --repo $(PUSH_REPO) --branch $(PUSH_BRANCH) --remote-branch $(PUSH_REMOTE_BRANCH) --out $(PREPUSH_OUT) $(if $(DENY_LOG),--deny-log $(DENY_LOG))
.PHONY: pre-push-check


# ---------------------------------------------------------------------------------------------
# P3 runtime syscall evidence (written under target/runtime-evidence/) and the Linux
# compatibility matrix (ADR-047, docs/compat/COMPATIBILITY_MATRIX.md).
# runtime-evidence builds the release binary and needs strace; raw logs go under target/.
# ---------------------------------------------------------------------------------------------
.PHONY: locale-matrix locale-static
# Release acceptance: every language, regional setting and time zone, with the dynamic and the static binary that we ship.
# The normal test run has a short form of it (tests/locale_independence.rs). locale-static only reports.
LOCALE_BINS ?= $(or $(CARGO_TARGET_DIR),target)/release/imvscan $(or $(CARGO_TARGET_DIR),target)/zig/x86_64-unknown-linux-musl/release/imvscan
locale-matrix:
	python3 -I scripts/ci/locale-matrix.py self-test
	python3 -I scripts/ci/locale-matrix.py run --full $(foreach b,$(LOCALE_BINS),--bin $(b))
locale-static:
	python3 -I scripts/ci/locale-matrix.py static $(shell git ls-files 'src/*.rs' '*.sh')

.PHONY: runtime-evidence compat-matrix compat-matrix-check
RTEV_BIN ?= $(or $(CARGO_TARGET_DIR),target)/release/imvscan
RTEV_OUT ?= target/runtime-evidence
RTEV_MD ?= $(RTEV_OUT)/RUNTIME_EVIDENCE.md

runtime-evidence: build
	scripts/p3/runtime-evidence.sh $(RTEV_BIN) $(RTEV_OUT) $(RTEV_MD)
compat-matrix:
	python3 -I scripts/p3/compat_matrix.py --evidence docs/compat/evidence --images packaging/tests/images.txt --out docs/compat/COMPATIBILITY_MATRIX.md
compat-matrix-check:
	python3 -I scripts/p3/compat_matrix.py --evidence docs/compat/evidence --images packaging/tests/images.txt --self-test
	python3 -I scripts/p3/compat_matrix.py --evidence docs/compat/evidence --images packaging/tests/images.txt --check docs/compat/COMPATIBILITY_MATRIX.md


# ---------------------------------------------------------------------------------------------
# P3 security & correctness (scheduled/manual; never part of the required CI jobs).
# fuzz: cargo-fuzz/libFuzzer on a nightly toolchain (fuzz/ is a separate crate, outside the
# product build); FUZZ_TIME seconds per target, FUZZ_JOBS libFuzzer -fork workers per target
# (all targets run in parallel). coverage: cargo-llvm-cov on the pinned toolchain
# (rustup component llvm-tools-preview), stable test suite, per-file line/region summary.
# ---------------------------------------------------------------------------------------------
.PHONY: fuzz coverage
FUZZ_TIME ?= 600
FUZZ_JOBS ?= 2
FUZZ_TARGETS ?=
COVERAGE_OUT ?= target/coverage/summary.txt
fuzz:
	scripts/p3/fuzz.sh $(FUZZ_TIME) $(FUZZ_JOBS) $(FUZZ_TARGETS)
coverage:
	@mkdir -p $(dir $(COVERAGE_OUT))
	$(CARGO) llvm-cov --locked --summary-only > $(COVERAGE_OUT)
	@cat $(COVERAGE_OUT)


# ---------------------------------------------------------------------------------------------
# Experimental packages from the single packaging manifest (packaging/manifest.toml): DEB,
# RPM input (rpmbuild runs in an EL container, packaging/rpm-build.sh), portable tar.gz,
# BUILD-PROVENANCE and SHA256SUMS. Lifecycle suites: packaging/tests/README.md.
# packaging-check is source-only (manifest rules, their mutation self-test, harness verdicts).
# ---------------------------------------------------------------------------------------------
.PHONY: packaging-check packaging packaging-test
PKG_OUT ?= $(or $(CARGO_TARGET_DIR),target)/packages
PKG_EXP ?= 1
packaging-check:
	python3 -I packaging/pkgtool.py validate
	python3 -I packaging/pkgtool.py self-test
	@sh -c '. packaging/tests/lib.sh && t_selftest'
	sh packaging/tests/ci-setup.sh selftest
	packaging/downloads.sh self-test
	packaging/artifacts.sh self-test
	python3 -I packaging/confidential.py self-test
	packaging/tests/installer.sh
	packaging/tests/upgrade-release.sh self-test
	packaging/tests/diskfull.sh self-test
	python3 -I packaging/release-files.py self-test
	python3 -I packaging/signature.py self-test
	python3 -I packaging/signature.py key
	python3 -I packaging/rules.py self-test
	python3 -I packaging/rules.py check
	python3 -I packaging/tests/toolchain.py self-test
packaging:
	packaging/build.sh --build --out $(PKG_OUT) --exp $(PKG_EXP) --test-variants
packaging-test:
	packaging/tests/static.sh --artifacts $(PKG_OUT)
	packaging/tests/portable.sh --artifacts $(PKG_OUT)
