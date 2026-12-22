<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# iMVScan — File Header and Per-File Attribution Policy

**Status:** Proposed (owner review). Implements ADR-052 at file level.
**Authority:** this document defines the header grammar. `AI_ASSISTED_DEVELOPMENT.md` remains the single attribution policy; this document only applies it to source files.
**Tooling:** `docs/development/headers.toml` (manifest, single source of every header) → `scripts/ci/apply-headers.sh` (writer) → `scripts/ci/check-headers.sh` (gate). Both shell scripts call `scripts/ci/headers.py` with `python3 -I`.

Adopted from the ITCMS practice in ISEDRAF (`docs/development/HEADER_POLICY.md`, `scripts/ci/check_headers.sh`) and NFTBan (`tools/validate-headers.sh`, `scripts/ci/check-core-ownership-identity.sh`), inspected read-only on 2026-12-05. The structure follows ISEDRAF; `Assisted-by:` header lines are new in iMVScan (neither repository carries them yet).

## 1. Three attribution layers

| Layer | Records | Where |
|---|---|---|
| File header | AI assistance **specific to this file**, as it stands | `Assisted-by:` lines in the managed header block |
| Commit trailer | AI assistance **for this change** | `Assisted-by: <tool> (<contribution>)` trailers, checked by `scripts/ci/check-attribution.sh` |
| Release notes | Acknowledgement **for the whole release** | "Development & Acknowledgements", checked by `scripts/release/check-release-notes.sh` |

The layers are independent. A file header is not rewritten on every commit; it is updated when the set of tools that materially shaped *that file* changes. Never credit a tool that did not contribute to that file.

## 2. Canonical identity (frozen, matched verbatim)

| Field | Value |
|---|---|
| Banner | `iMVScan — Intelligent Malware & Virus Scanner` |
| Licence | `SPDX-License-Identifier: MPL-2.0` |
| Copyright | `SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>` |
| Owner | `meta:owner="Antonios Voulvoulis / ITCMS"` |

The contact mirrors ISEDRAF (`contact@itcms.gr`, the ITCMS address). NFTBan uses `contact@nftban.com` and the bare holder `Antonios Voulvoulis`; those are NFTBan-specific and must not be inherited (ISEDRAF HEADER_POLICY §1 makes the same rule). `meta:owner` is a consistency assertion, never a source of legal ownership, and is never repurposed for subsystem or maintainer labels (the NFTBan drift ISEDRAF documents).

## 3. Header grammar

Order inside the managed block (between the opening rule, banner, rule and the closing rule):

```
SPDX-License-Identifier          (Rust: line 1, above the block; others: first line after the banner)
SPDX-FileCopyrightText
Purpose:        one line
Implements:     comma-separated IDs, or "none"
meta:type=      meta:owner=      meta:stability=
meta:privilege= meta:mutates=    (required for Rust, shell, Python; optional for TOML/YAML)
Assisted-by:    one line per tool, or exactly one "Assisted-by: none"
```

Optional: `meta:binaries="a,b"` (external executables the file itself spawns, ISEDRAF HDR-003). Any other `meta:` key fails. `meta:author`, `meta:contributors`, `meta:maintainer` are **forbidden** (see §6).

### 3.1 Rust

`// SPDX-License-Identifier: MPL-2.0` stays line 1 (existing convention, and what tools that sniff the first line expect). The block follows; the existing `//!` module documentation follows the block unchanged. Plain `//` comments before `//!` are valid Rust and are not touched by rustfmt. Real example (`src/filesystem/reader.rs`, as rendered from its manifest record):

```rust
// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Bounded single-pass file reader: descriptor-relative open, identity re-check, size-gated hashing
// Implements: ADR-012, D-04, SEC-006
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reader implementation and file-mutation regression tests
// =============================================================================
//! Bounded, single-pass file reader (D-04 / ADR-012).
```

### 3.2 Shell

Shebang on line 1, block from line 2 (ISEDRAF layout). Existing usage comments continue after the block. Real example (`scripts/release/third-party-notices.sh`, applied):

```sh
#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Generate and check THIRD_PARTY_NOTICES.md and THIRD_PARTY_LICENSES.txt
# Implements: ADR-048
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — generator implementation
# =============================================================================
# Generate the two third-party files from Cargo.lock and packaging/licenses (never hand-edited).
```

### 3.3 Python

Same `#` grammar as shell (ISEDRAF HDR-001: one metadata grammar). Shebang (and an encoding cookie, if any) stay above the block; the module docstring follows it. A docstring never carries governance keys.

### 3.4 TOML and YAML

Same `#` block, no shebang. `meta:privilege`/`meta:mutates` are optional (configuration does not execute); if present they are validated. Types `config` / `workflow`. `Cargo.toml`, `deny.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `data/feeds/*.toml` and `.github/workflows/ci.yml` are governed but not yet headed (listed as *pending*).

### 3.5 Markdown — exempt (decision)

Markdown is exempt from the managed block. Reasons: (1) documents already carry an invisible `<!-- SPDX ... -->` comment and a visible `Status:` line, the ISEDRAF §5 convention; (2) `meta:privilege`/`meta:mutates`/`meta:type` have no meaning for prose; (3) documentation attribution is a per-change fact, already recorded by commit trailers and release notes, and a per-file AI list on documents would drift with every review cycle; (4) a visible 15-line block would precede every published page. The SPDX comment remains the recommended first lines of a Markdown file but is not enforced by this gate.

### 3.6 Exempt classes

From ISEDRAF §7, declared in `[[exempt]]` of `headers.toml` (plus any `--exemptions FILE`):

| Class | iMVScan files |
|---|---|
| `GENERATED_BY_AUTHORITY` | `Cargo.lock`, `THIRD_PARTY_NOTICES.md`, `THIRD_PARTY_LICENSES.txt`, `**/__pycache__/**` |
| `FIXTURE_BYTE_SENSITIVE` | `tests/fixtures/**` |
| `THIRD_PARTY` | `LICENSE`; any vendored or copied third-party file keeps its own notice and is never re-stamped |
| `NON_HEADER_FORMAT` | `**/*.md` (§3.5); JSON (no comment syntax; never add `_license` keys) |

## 4. Controlled vocabularies

Defined once in `[vocab]` of `headers.toml`; this table is the meaning.

| Field | Values | Meaning |
|---|---|---|
| `meta:type` | `cli` | the binary entry point (`src/main.rs`) |
| | `module` | library module under `src/` |
| | `test` | integration/acceptance test under `tests/` |
| | `ci-gate` | script whose non-zero exit blocks a change |
| | `ci-tool` | engineering helper, not a gate (remote build, tree identity, header writer) |
| | `release-tool` | release-time gate or helper |
| | `bench-tool` | measurement harness, synthetic data only |
| | `generator` | produces a committed generated artifact |
| | `config` / `workflow` | TOML configuration / CI workflow |
| `meta:stability` | `DRAFT` `EXPERIMENTAL` `STABLE` `DEPRECATED` `RETIRED` | as ISEDRAF D-80. Nothing is `STABLE` before an owner-accepted release |
| `meta:privilege` | `unprivileged` `root` | privilege the file's code **requires**. iMVScan code is `unprivileged`; `root` needs an ADR (ADR-031/032) |
| `meta:mutates` | `none` | reads only |
| | `tmp` | private temporary files only |
| | `output` | a caller-named output file/directory |
| | `app-state` | application state below PathResolver roots (db, generations, handoff, metrics) |
| | `worktree` | files in the repository working tree |
| | `build-host` | the authorized build host (user-level) |
| `Implements` IDs | `ADR-NNN[a]` `AC-NN` `SEC-NNN` `RNN` `D-NN`, or `none` | must exist somewhere in `docs/` (register, HLD, proposal, evidence). Risk IDs are written as in the register (`R39`) |
| `Assisted-by` tool | `Claude Code (Anthropic)`, `ChatGPT (OpenAI)` | `[vocab].tools`; a tool is added only when it materially contributes |

`mutates` takes a comma list (`worktree,build-host`); `none` stands alone.

## 5. `Assisted-by` in headers

Form: `Assisted-by: <Tool> (<Provider>) — <specific contribution to this file>`, or `Assisted-by: none`. This is the owner's ISEDRAF example form. It differs from the commit-trailer form `Assisted-by: <tool> (<contribution>)` on purpose: in a header the parentheses name the provider; the em dash introduces the contribution. Contributions must be specific (≥ 2 words, not "help", "assistance", "code", ...).

### No fabricated credit

- **Claude Code (Anthropic)** implemented the code in `src/`, `tests/` and `scripts/` and is credited per file with what it did there.
- **ChatGPT (OpenAI)** is credited in a header **only after the owner confirms** its design contribution to that file. `AI_ASSISTED_DEVELOPMENT.md` lists ChatGPT's contributions by *area* (architecture, privilege boundaries, FHS/portability, provider/BYOL strategy, metrics/reporting design, CI/release governance); it does not map them to files. Candidate credits are therefore held in `proposed_assisted_by` in `headers.toml`; they are never written into a header and never checked, and `check-headers.sh --report` lists them for confirmation. Moving one into `assisted_by` and re-running `apply-headers.sh` is the owner's act.
- Generated and third-party files carry no `Assisted-by` (exempt, §3.6).

## 6. Ownership and authorship

- No AI tool or provider may appear as owner, author, maintainer, co-author or copyright holder in any header line (`meta:owner`, `SPDX-FileCopyrightText`, `Author:`, `Maintainer:`, `Co-Authored-By:`, `Signed-off-by:`, ...). Checked across the whole leading comment region, block or not (H12).
- `meta:contributors` is forbidden. NFTBan commit `3fdad97c94` (2025-11-02) added `meta:contributors=ChatGPT (OpenAI) - Architecture and implementation guidance` to `nftban_security.sh` with a `Co-Authored-By: ChatGPT` trailer; NFTBan's header standardisation `4f8eced5b6` later dropped the field as non-standard, so the credit was silently lost. iMVScan uses `Assisted-by:` (a disclosure with a controlled grammar that a gate keeps) instead.

## 7. Gate rules (`scripts/ci/check-headers.sh`)

| Rule | Check |
|---|---|
| H00 | governed file has no managed block (gap) |
| H01 | exactly one `SPDX-License-Identifier: MPL-2.0`; Rust: line 1 |
| H02 | `SPDX-FileCopyrightText` exactly canonical |
| H03 | banner exactly canonical |
| H04 | exactly one non-empty `Purpose:` |
| H05 | one `Implements:`; IDs well-formed and present in `docs/` |
| H06 | required `meta:` keys present, well-formed, not duplicated, known; `meta:type` in vocabulary |
| H07 | `meta:owner` exactly canonical |
| H08 / H09 / H10 | stability / privilege / mutates in vocabulary |
| H11 | `Assisted-by` present, well-formed, known tool, specific; `none` exclusive |
| H12 | no AI as owner/author; no `meta:contributors`/`meta:author` |
| H13 | header equals the rendering of its manifest record (drift) |
| H14 | governed file has no manifest record |
| H15 | manifest record for a missing file |
| H16 | manifest record itself invalid |

**Modes.** Strict (default) exits 1 on any violation in a file that carries a block, on any H12, and on gaps (H00/H14/H15) inside `[policy].enforce`. Gaps outside it are printed as `PEND` and do not fail; `--all` enforces everything. `--report` prints all findings plus owner-confirmable credits and exits 0. `--exemptions FILE` adds globs. `--self-test` mutates fixtures and requires every rule to fail (ISEDRAF/NFTBan falsifiability practice).

**Enforced scope today:** `scripts/ci/`, `scripts/release/`, `docs/development/headers.toml`. `src/`, `tests/`, `scripts/p0`, `scripts/p1`, configs and the workflow are pending until the owner approves applying headers there; then widen `enforce` (finally to `--all`).

## 8. Workflow

```sh
$EDITOR docs/development/headers.toml          # add/edit the record
scripts/ci/apply-headers.sh path/to/file       # insert or update (idempotent; --check = dry run)
make headers-check                             # strict gate, also in ci/security-policy
make headers-report                            # every gap + owner-confirmable credits
```

A new governed file must get a record in the same change. Hand edits of a managed block are reported as drift (H13).
