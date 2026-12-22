<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# iMVScan — CI Parity with NFTBan and ISEDRAF

**Status:** Enforced since 2026-12-22; the current state is in §0, the study of 2026-12-05 follows from §1.
**Scope:** which NFTBan (and ISEDRAF) checks iMVScan mirrors, where, and which are deferred. No new required check is added: the three required aggregates stay `ci/quality`, `ci/tests`, `ci/security-policy` (ADR-025, HLD-AMD-002 §11). All logic lives in `make` targets; workflows only call `make`.
**Evidence wording:** nothing below has run on GitHub Actions yet (no push authorized). "Verified locally" means run on the development workstation; build-host (build-host) tool availability is listed in §3.

## 0. Enforcement state (2026-12-22)

One command, `make check`, runs all local gates; `make workflow-check` compares its list with the workflows in both directions; the pre-push hook asks for its evidence (`VALIDATION.md`). Compared again with the current NFTBan workflows and ISEDRAF governance gates.

| Control | Before | Now |
|---|---|---|
| Format, clippy, tests | enforced | IMPLEMENTED_AND_ENFORCED |
| ShellCheck, shell, Python, TOML and YAML syntax | in CI, not in `make check` | IMPLEMENTED_AND_ENFORCED, also for scripts without suffix |
| Shell rules: reasons for suppressions, `grep -q` under pipefail (both reference projects have it) | missing | IMPLEMENTED_AND_ENFORCED |
| Headers, SPDX, copyright, per-file attribution | in CI only | IMPLEMENTED_AND_ENFORCED |
| Secrets, unsafe code, architecture, compatibility matrix | in CI only | IMPLEMENTED_AND_ENFORCED |
| Provider data and defaults | written inside the workflow, no local command | IMPLEMENTED_AND_ENFORCED (`make data-policy`) |
| Feature builds, fuzz smoke | written inside the workflow | IMPLEMENTED_AND_ENFORCED |
| Dependency policy, advisories, licence notices | in CI only | IMPLEMENTED_AND_ENFORCED |
| Commit attribution, DCO | in CI; optional hook | IMPLEMENTED_AND_ENFORCED (hooks and CI) |
| Workflow equals local list | missing | IMPLEMENTED_AND_ENFORCED |
| Evidence for the exact tree, tool versions, tested binary | partly (tree id for the build host) | IMPLEMENTED_AND_ENFORCED |
| Negative tests of the gates | partly | IMPLEMENTED_AND_ENFORCED (`make gates-selftest` and the self-tests) |
| RPM, lifecycle with real root, full disk, lintian | GitHub | GitHub only, named in every run |
| Branch protection | not available while the repository was private | IMPLEMENTED_AND_ENFORCED: pull request and the three required checks, also for administrators; no force push or deletion; release tags are fixed (repository setting) |
| CodeQL, gitleaks over the history, OSV-Scanner, Semgrep, dependency review, Scorecard | proposed | workflows present, advisory; not required checks until validated |
| actionlint, ruff | proposed | later milestone, optional |
| nftables, daemon and firewall gates of NFTBan | - | NOT_APPLICABLE |

## 1. How the reference projects do it (read-only inspection via `gh api`)

**NFTBan** (`itcmsgr/nftban`, public, branch protection on `main`, 13 required contexts): one workflow per concern. Required: `Shell Quality` (ci-bash: `bash -n` plus ShellCheck plus project gates), `ShellCheck - Find bash errors`, `Scan for secrets` (gitleaks-action), `CodeQL Analysis (Go)`, `Semgrep Scan`, `Build & Test` (go vet, `go mod tidy` drift, race tests), `Build, Test, Scan (Go)`, `Docs Quality`, `Policy Gates` (ci-architecture: ~40 `scripts/ci/check-*.sh` gates including `check-license-identity.sh`, `check-core-ownership-identity.sh`, `check-ai-coauthor-trailers.sh --selftest`, workflow YAML syntax, and `*-falsifiability.sh` proofs that gates can fail), plus privacy and lifecycle gates. Not required: REUSE lint (push/PR), dependency review (PR). Scheduled weekly: CodeQL, Semgrep, OSV-Scanner, Secure Go (staticcheck, gosec, govulncheck), Scorecard, fuzz, Project Health (shellcheck, shfmt, yamllint, actionlint, markdownlint). Headers: `tools/validate-headers.sh` runs **only as a pre-commit hook**, not in CI (its own `SPDX-HEADERS.md` corrects an earlier claim that it was wired into CI, and documents that it once validated zero files and passed). Copyright: `Antonios Voulvoulis <contact@nftban.com>`. All actions are SHA-pinned.

**ISEDRAF** (`itcmsgr/isedraf`, public, ruleset "main protection", 8 required checks): one `governance.yml` running `make check` (≈40 sub-gates, among them `check-headers` → `scripts/ci/check_headers.sh`, `check-shell` → `bash -n`, `check-repo-security`, `check-dco`), `make check-falsifiable` (mutation proof for gates), `make check-gate-coverage`, test vectors on two Python versions, DCO; CodeQL (python, actions) on push/PR plus weekly; Scorecard weekly; release-candidate workflow with build provenance and SBOM attestation. Header policy: `docs/development/HEADER_POLICY.md` (file classes, frozen identity `Antonios Voulvoulis / ITCMS <contact@itcms.gr>`, `meta:` grammar). No `Assisted-by` header lines exist there yet.

## 2. Parity table

Status: **existing** (already in iMVScan) · **added now** (this change) · **proposed scheduled** (for `scheduled.yml`, HLD-AMD-002 §11, P3) · **proposed release** (release pipeline, P6) · **N/A**.

| NFTBan check (wiring) | What it does | iMVScan equivalent | Status |
|---|---|---|---|
| gofmt (pre-commit hook) | formatting | `make fmt` (`cargo fmt --check`) in ci/quality | existing |
| go vet, staticcheck (required / weekly) | compiler-adjacent lint | `make lint` (clippy `-D warnings`, `--all-targets`) in ci/quality | existing |
| ShellCheck (required, two workflows) | shell static analysis | `make shellcheck` (all `*.sh` + `git-hooks/`) in ci/quality | **added now** |
| `bash -n` syntax (Shell Quality, required) | shell parse | `make lint-scripts` (`sh -n`/`bash -n` by shebang) in ci/quality | **added now** |
| Python lint (none in NFTBan workflows; ISEDRAF checks Python inside `make check`) | Python correctness | `make lint-scripts`: `ast.parse` of every `*.py` (no bytecode written) + no tracked `__pycache__`/`.pyc`. `ruff check` | syntax **added now**; ruff **proposed scheduled** (runner-only) |
| Workflow YAML syntax (Policy Gates, required); yamllint, actionlint (weekly) | config parse | `make lint-scripts`: `tomllib` for every `*.toml`, PyYAML `safe_load` for every `*.yml`/`*.yaml`. actionlint | parse **added now**; actionlint **proposed scheduled** |
| validate-headers.sh (pre-commit only); license/ownership identity (Policy Gates, required); REUSE lint (not required); ISEDRAF check_headers.sh (`make check`, required) | SPDX, holder, `meta:` grammar | `make headers-check` in ci/security-policy; `make headers-selftest` in ci/tests (HEADER_POLICY.md). REUSE lint | headers **added now**; REUSE **proposed** (needs a `REUSE.toml`, owner decision) |
| check-ai-coauthor-trailers.sh `--selftest` (Policy Gates, required); ISEDRAF DCO (required) | commit attribution | `scripts/ci/check-attribution.sh` in ci/security-policy; per-file `Assisted-by` and no-AI-owner rules (H11, H12) in `headers-check` | existing; per-file **added now** |
| Dependency review (PR), OSV-Scanner (weekly), `go mod tidy` drift (required) | dependency policy | `make deny` (licences, bans, sources, advisories) in ci/security-policy | existing |
| govulncheck (push/PR + weekly), OSV-Scanner | known vulnerabilities | `make audit` (RustSec) in ci/security-policy. Advisories appear without code changes, so a weekly re-run is needed | existing; weekly **proposed scheduled** |
| gitleaks-action "Scan for secrets" (required) | secret scanning | `make secrets-check`: `git grep` for credential shapes (private keys, cloud/GitHub/Slack/API tokens, `user:pass@` URLs, SecuriteInfo signature-URL tokens, `password=`-style assignments); prints file:line only; fails closed on grep errors. gitleaks scans the history (`gitleaks.yml`) | grep enforced; gitleaks advisory |
| — (Go/Bash project) | unsafe-code policy | `[lints.rust] unsafe_code = "forbid"` (compile-enforced) + `make unsafe-check` in ci/security-policy: forbid lint still present, no `unsafe` block/fn/impl/trait/extern and no `allow/expect/warn(unsafe_code)` in `src/`, `tests/` | lint existing; check **added now** |
| `go mod tidy` verification (required) | unused dependencies | `cargo machete` (HLD-AMD-001 §10.3 listed it for P1; not yet done). `cargo udeps` needs nightly: not proposed | **proposed scheduled** (runner-only) |
| — (Go version pinned) | MSRV | `rust-version = "1.95"` is declared but only the pinned 1.100.1 toolchain is ever built. Either `cargo +1.95 check --locked` weekly, or raise `rust-version` to the tested toolchain | **proposed scheduled** / owner decision |
| Docs Quality (required), schema drift (required) | docs drift | `make notices-check` (THIRD_PARTY_NOTICES and THIRD_PARTY_LICENSES vs Cargo.lock, every licence expression has its text) in ci/security-policy; `docs-check` (CLI help, schemas, feeds) planned in ci/quality (HLD-AMD-002 §10) | notices existing; docs-check planned P3 |
| CodeQL (required + weekly) | semantic SAST | `codeql.yml`: Rust, Python and workflows, weekly and on pull requests | advisory until validated |
| Semgrep (required + weekly) | pattern SAST | `semgrep.yml`: Rust, Python, workflow and secret rules, weekly and on pull requests | advisory until validated |
| release.yml syft SBOM; ISEDRAF SBOM attestation | SBOM | THIRD_PARTY_NOTICES is the interim inventory. `cargo cyclonedx` or syft at release | **proposed release** (P6) |
| fuzz.yml (weekly) | fuzzing | fuzz smoke, 2 seeds × 200k iterations in ci/tests | existing; long runs **proposed scheduled** |
| `*-falsifiability.sh`, `--selftest`; ISEDRAF `check-falsifiable` (required) | gates proven able to fail | `headers-selftest` (22 mutations); `secrets-check`/`unsafe-check` verified with canaries (§4). `check-attribution.sh` has no self-test yet | partly **added now**; attribution self-test proposed |
| Scorecard (weekly), SHA-pinned actions | supply-chain posture | every action is pinned to a commit SHA (`make workflow-check`); `scorecard.yml` runs weekly and publishes the score | pins enforced; Scorecard advisory |
| Branch protection with required contexts; ISEDRAF ruleset | merge gate | the three required checks plus local `make check`; the rule itself is a repository setting | enforced |
| markdownlint, shfmt (weekly) | style | not proposed: no requirement they would verify (HLD-AMD-001 §10.3 rule) | N/A |

### No scheduled workflow is added now

HLD-AMD-002 §11 already plans one non-required `scheduled.yml` for P3 (weekly audit refresh, long fuzz, health). Adding it now would be YAML that has never run, for tools that are not installed on the build host and so cannot be verified locally. Its proposed content: `make audit`, gitleaks (full history), `cargo machete`, `cargo +1.95 check --locked` (or the MSRV decision), semgrep, actionlint, ruff, long fuzz. Weekly, plus `workflow_dispatch`, `permissions: contents: read`.

## 3. Wiring and tool availability

| Make target | CI job | Runner (ubuntu-24.04) | Build host build-host (user-level) |
|---|---|---|---|
| `lint-scripts` | ci/quality | python3.12 + PyYAML (verify on first run) | python3.12.3, tomllib, PyYAML: available |
| `shellcheck` | ci/quality | preinstalled | `/usr/bin/shellcheck`: available |
| `headers-selftest` | ci/tests | python3 | available |
| `compat-matrix-check` (P3, ADR-047) | ci/security-policy (step) | python3 | available |
| `runtime-evidence` (P3) | ci/tests (step, not a new check) | strace: installed with `apt-get` in the step if absent (verify on first run) | `/usr/bin/strace` 6.8: available |
| `headers-check`, `secrets-check`, `unsafe-check` | ci/security-policy | python3, git | available |
| `deny`, `audit` | ci/security-policy | `cargo install` in the job | in `~/imvscan-build` toolchain (after `env.sh`) |
| ruff, gitleaks, actionlint, cargo-machete, semgrep, syft / cargo-cyclonedx, reuse | proposed | install in job | **not installed**: runner-only |

`make hygiene` runs the five new checks together. `make headers-report` lists every header gap and owner-confirmable credit.

## 4. Results of this change (verified locally, 2026-12-05)

- `make shellcheck`: the 9 committed-candidate scripts pass (ShellCheck 0.11.0). The new, still-untracked `scripts/p2/sample_reports.sh` fails with SC2016 (info) on an intentional single-quoted YARA string at line 15. It needs a `# shellcheck disable=SC2016` comment with its reason, the same pattern `third-party-notices.sh` uses.
- `make lint-scripts`: shell 9, Python 5, TOML 12, YAML 1 parse OK. **Fails** on one tracked bytecode file `scripts/p1/__pycache__/scale.cpython-314.pyc`. It must be untracked and `__pycache__/` added to `.gitignore` before `ci/quality` can pass.
- `make secrets-check`: OK. Canary test in a scratch repository: private-key header and `user:pass@` URL detected, the Makefile's own patterns not self-matched.
- `make unsafe-check`: OK. Canaries (`unsafe {}` block, `allow(unsafe_code)`, forbid lint removed) all fail.
- `make headers-selftest`: OK (22 mutations, apply idempotence, scope, report, exemptions, stale records).
- `make headers-check` (strict): 0 FAIL. Enforced scope (`scripts/ci/`, `scripts/release/`, the manifest) is fully headed; the rest is pending.
