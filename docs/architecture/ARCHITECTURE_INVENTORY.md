<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# iMVScan — Architecture Inventory Baseline

**Document:** IMVSCAN-ARCH-INV-001 · **Revision:** 1.0 · **Date:** 2026-12-05 · **Status:** Proposed — owner review
**Baseline:** source tree at P2 (26 files in `src/`, 7,776 lines), toolchain 1.100.1, target x86_64-unknown-linux-gnu
**Scope:** proposed by the owner (drafted with ChatGPT assistance): code, build, runtime, IPC, authority and concurrency inventory plus project-health tooling. Inventory, tooling and findings: Claude Code (Anthropic).
**Rule followed:** inspect first, report findings, no refactoring. Nothing in `src/`, `tests/`, `Cargo.toml` or `Cargo.lock` was changed. Gaps (§7) need owner approval before any fix.

This is the single architecture inventory. Numbers in it come from generated reports; regenerate instead of editing them:

| Command | Cost | Where it runs | Output |
|---|---|---|---|
| `make architecture-check` | < 1 s, no cargo | per commit: `make hygiene`, **ci/security-policy** (one new step, no new required check) | pass/fail + gate self-test |
| `make architecture` | ~2 s, `cargo metadata` | on demand | `target/project-health/*.json`, `summary.md`, `diff.json` vs accepted baseline |
| `make project-health` | + installed tools (machete, audit) | on demand / scheduled | same, plus `tools.json` results |
| `make architecture-baseline` | as `architecture` | **owner decision only** | rewrites `docs/architecture/baseline/project-health-baseline.json` |

Generated reports go to `target/` (git-ignored) because they contain line numbers and change with every edit; committing them would create review noise and hand-merge conflicts. Only the **accepted baseline** is committed: compact, deterministic, no line numbers or timestamps (deps and features per configuration, build scripts, proc macros, native links, per-file site counts, invariant status). `make architecture` diffs against it, which answers release question 5.

---

## 1. Code inventory

| Area | Files (lines) | Role | Authority (§3) |
|---|---|---|---|
| CLI | `main.rs` (882), `report_cmd.rs` (593) | one clap tree, dispatch, exit mapping, read-side commands | entry point |
| Scan job | `scanjob.rs` (254) | the only `ScanReport` producer, lifecycle steps 1–6 | ScanResult |
| Engine | `engine/mod.rs` (243), `engine/cache.rs` (126) | walker + worker pool + collector; cache eligibility | threads |
| Filesystem | `filesystem/{mod,walker,reader}.rs` (433) | descriptor-based discovery and read-only access | discovery, reading |
| Signatures | `signatures/{mod,body,hashdb,logical,ndb,normalize,yara,exclusions}.rs` (2,019) | parse, normalise, compile in-memory rule sets | parsing |
| Generations | `generation/mod.rs` (558) | immutable generations, flock, `current` symlink | compile, activate |
| Feeds | `feeds/mod.rs` (455) | provider registry, local import into snapshots | feed import |
| State | `state/{mod,jobs}.rs` (574) | SQLite schema, migrations, records, completion txn, retention | SQLite writer |
| Reporting / metrics | `reporting/mod.rs` (255), `metrics/mod.rs` (492) | counts, exit code, report schema; metrics snapshot | result mapping, metrics |
| Config / platform | `config/mod.rs` (325), `platform/{mod,paths,failure}.rs` (326) | config layers; PathResolver; `write_atomic`; panic hook | config, paths |

- **Entry points:** one binary (`src/main.rs:326 main`), one lib (`src/lib.rs`, used by the binary and by 6 integration test files with 47 tests; 10 unit tests in `src/`). No `build.rs`, no proc-macro in the crate, no service or daemon.
- **Unused-code rule (accepted):** the generator counts `fn`, `pub fn`, trait impls and `cfg(feature)` sites per file (`modules.json`) but never classifies anything as orphaned. Trait impls, `dyn` dispatch, macro-generated and cfg-gated code are left to a human. Example of why: `cargo machete` reports `md-5` as unused, but it is imported as `md5` (`src/filesystem/reader.rs:32`, `src/signatures/exclusions.rs:51`). That is a false positive.

### 1.1 Build time, test time, runtime (from `cargo metadata --filter-platform x86_64-unknown-linux-gnu`)

| Configuration | Root features | Runtime crates | Build-only crates | Build scripts | Proc macros | Native links |
|---|---|---|---|---|---|---|
| `default` (shipped, Pulley) | yara, yara-engine | 141 | 43 | 35 | 13 | libsqlite3-sys → `sqlite3` |
| `--no-default-features --features yara-jit-eval` | yara-engine, yara-jit-eval | 141 | 43 | 35 | 13 | same |
| `--no-default-features` | — | 41 | 13 | 10 | 2 | same |

- **Test time:** no `[dev-dependencies]`; tests use only the crate and std. Fuzzing is `tests/fuzz_smoke.rs` on stable.
- **Compile-time code:** 35 build scripts (including `libsqlite3-sys`, which compiles bundled C SQLite with `cc`, and `wasmtime*`, `cranelift-*`, `yara-x`, `rustix`, `libc`, `protobuf`). 13 proc macros (`serde_derive`, `clap_derive`, `thiserror-impl` ×2, `yara-x-macros`, `pulley-macros`, `logos-derive`, `strum_macros`, `num-derive`, `darling_macro`, `walrus-macro`, `async-trait`, `wasmtime-internal-versioned-export-macros`). The C toolchain crates `cc`, `pkg-config`, `vcpkg` and `find-msvc-tools` are build-only. All crates come from crates.io, with no git or path dependencies.
- **Pulley vs JIT is a feature difference, not a dependency difference.** The two YARA configurations have identical crate sets. They differ only in the `pulley` feature on `wasmtime` and `yara-x`. Cranelift (`cranelift-codegen` with `host-arch`, `wasmtime-internal-cranelift`) ships in the default binary because Cranelift generates the Pulley bytecode. Runtime evidence for the shipped build: `strace` on a scan saw 3 `PROT_EXEC` mappings (the shared libraries) and **0 writable+executable mappings** (§2.1). The invariant is therefore "default enables `pulley`" (DEP-PULLEY-001), not "no Cranelift".

### 1.2 Unsafe, FFI, native code

| Item | Evidence | Status |
|---|---|---|
| `unsafe` in the crate | `Cargo.toml [lints.rust] unsafe_code = "forbid"`; 0 sites in `src/`+`tests/` (UNSAFE-001/002, also `make unsafe-check`) | clean |
| FFI declarations, `#[link]`, direct `libc` | 0 sites (FFI-001) | clean |
| Syscall layer | `rustix` (fs, param, process; `mm` via wasmtime). Used at `filesystem/walker.rs:35`, `filesystem/reader.rs:33`, `generation/mod.rs:164` (flock), `state/mod.rs:103`, `report_cmd.rs:572`, `platform/mod.rs:63` | vetted crate, contains unsafe |
| Native C | SQLite, statically compiled through `rusqlite` `bundled` → `libsqlite3-sys` build.rs + `cc`. The release binary contains 298 `sqlite3_*` symbols | in inventory; audited only as a crate |
| WASM runtime | YARA-X → wasmtime 48 (Pulley interpreter, Cranelift codegen, `wasmtime-internal-fiber`, `-unwinder`, `-jit-debug`) | largest unsafe surface; per-crate counts need cargo-geiger (§8) |
| Dynamic linkage (release) | `readelf -d`: NEEDED `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`; BIND_NOW, PIE, RELRO, non-executable stack; 62.5 MB with line tables | as expected for glibc build |

## 2. Runtime inventory (non-test sites in `src/`, from `runtime.json`)

| Item | Sites | Where |
|---|---|---|
| Threads | 3 | `engine/mod.rs:213` `thread::scope`, `:216` N workers, `:220` 1 walker; the main thread collects. **Plus 1 thread created by a dependency**: YARA-X `Scanner::scan_impl` (timeout heartbeat), seen with `strace -k` and not visible to source grep |
| Channels | 2, both bounded | `engine/mod.rs:209` candidates, `:210` results, capacity `workers × 64` each; 0 unbounded |
| Locks | 3 kinds | `Mutex<Receiver>` (`engine/mod.rs:211`, held only for `recv`); `static LAST: Mutex` (`platform/failure.rs:27`, panic hook); `flock` on `signatures.lock` (`generation/mod.rs:160-167`, non-blocking exclusive) |
| Atomics, lazy statics, `thread_local` | 0 / 1 | only `LAST` above |
| Environment reads | 6 | `platform/paths.rs:120-136` (IMVSCAN_ROOT, HOME, XDG_*); `platform/failure.rs:62` (IMVSCAN_FAULT, debug builds only) |
| Child processes | 0 | PROC-001; strace: one `execve` (the binary itself), only `CLONE_THREAD` clones |
| Network, Unix sockets, D-Bus, FIFOs, shm, mmap | 0 | NET-001, IPC-001; strace `-e trace=network`: **no socket calls**; DEP-NET-001: no network crates in any runtime graph |
| Updater `imvscan-update` (own crate) | network in 1 file | `imvscan-update/src/https.rs` (ureq, rustls with aws-lc-rs). NET-001 refuses a second file; DEP-NET-002: the scanner reaches none of these crates. No child process (PROC-001). It drops the connection and the key before a downloaded file is read |
| Filesystem writers | 7 files | `platform/mod.rs:69` `write_atomic`; `scanjob.rs:194-195,229`; `metrics/mod.rs:382-387`; `main.rs:653` (`--output`); `state/mod.rs:141-149`; `generation/mod.rs` (staging, generations, symlink swap `:470-472`, lock); `feeds/mod.rs:372-430` (snapshot import). `doctor`, `report`, `status`, `stats` and `db check` (without `--record`) write nothing (no probe; the state database is read through `Db::open_read`, which creates or writes no file). Scanned trees: never written (RO-001: `O_RDONLY\|O_NOFOLLOW\|O_NOATIME`, `reader.rs:81-82`) |
| SQLite | 1 writer handle type | `state::Db` (`state/mod.rs:113`), WAL, `synchronous=FULL`, `busy_timeout` 30 s (`:128-133`). Transactions: migration `:180`, recovery `:219`, retention `:307`, completion `state/jobs.rs:54`. Read-only per-worker connections: `engine/mod.rs:195` → `state/mod.rs:173` |
| Service lifecycle | none enabled | daemonless: one CLI invocation = one process. The packages contain `imvscan-update.timer` with two one-time services, switched off. Scheduling, jobs and notify are planned for P4 (`main.rs:320-322`). Quarantine is not scheduled (`main.rs:323`) |

### 2.1 Runtime evidence (build host build-host, release binary, synthetic rules: 1 NDB pattern + 1 YARA rule, 51 files)
`strace -f -e trace=network,process`: no `socket`/`connect`/`bind`. Process events: 1 `execve`, 4 `clone3` with `CLONE_THREAD` (2 workers, the walker and the YARA-X heartbeat), result DETECTED, exit 1. `strace -e mmap,mprotect`: 3 `PROT_EXEC`, 0 `PROT_WRITE|PROT_EXEC`. Not yet automated; runner-only (§8).

## 3. Authority table

| Authority | Single owner (file:line) | Verified by | Notes |
|---|---|---|---|
| File discovery | `filesystem/walker.rs:100 walk` | RO-001 | descriptor walk, never follows symlinks |
| File reading | `filesystem/reader.rs:74 read_candidate` | RO-001 | read-only, identity re-check |
| Signature parsing | `signatures/mod.rs:315 load_dir`, `:336 load_sources`; parsers `hashdb.rs:82`, `ndb.rs:73,161`, `body.rs:205`, `exclusions.rs:141` | manual review | |
| YARA compilation | `signatures/yara.rs:106 compile` | PANIC-001 (MDWE panic → exit 3, `yara.rs:88-100`) | |
| Generation compile | `generation/mod.rs:317 compile` (lock `:318`) | LOCK-001 | |
| Activation / rollback | `generation/mod.rs:455 activate`, `:544 rollback` (lock) | LOCK-001 | atomic symlink replace |
| Feed import | `feeds/mod.rs:372 import` | FSW-001 allowlist | **no flock**: unique staging + rename (§5) |
| Configuration | `config/mod.rs:245 Loaded::load`, `:250 defaults_with`; caller `main.rs:365` | review (no rule yet) | no path from config files (`paths.rs` doc) |
| Paths | `platform/paths.rs:119 Paths::resolve`; sole caller `main.rs:375` | PATH-001/002/003 | |
| ScanResult | `scanjob.rs:84 run` (`ScanReport` at `:158`); counts `reporting/mod.rs:193`, exit `:226` | RPT-001/002 | ADR-044 |
| SQLite writer | `state/mod.rs`, `state/jobs.rs:53 complete_scan` | DBW-001, DBC-001 | `Db.conn` is `pub` (G-04) |
| Statistics | `report_cmd.rs:454 stats` (reads); counters `state/mod.rs:339 bump` | DBW-001 | |
| Metrics | `metrics/mod.rs:249 build`, `:378 publish` (write_atomic) | ATOM-001/002 | 4 callers: `scanjob.rs:235`, `main.rs:487,512,567` |
| Reports | persisted `scanjob.rs:188-196`; `--output` `main.rs:653`; read `report_cmd.rs:103` | ATOM-002 | |
| Notifications | **none** (planned P4) | — | |
| Quarantine | **none** (not scheduled) | — | |

## 4. IPC policy

> **C-25 (OD-P4A-22 approved 2026-12-06, minimal workspace):** NET-001 and IPC-001 apply to the scanner package. Negative socket probes are allowlisted only in `crates/imvscan-probe`. **No memmap2 and no mmap mechanism is approved** (owner): the probe's MDWE verification method is an open item. Until the workspace exists, this section is unchanged.

| Mechanism | Policy | Observed |
|---|---|---|
| Function calls | **Primary** | all component interaction |
| Bounded channels (`sync_channel`) | **Approved**. The receiver must be owned only by its consumers (G-01) | 2 |
| Unbounded channels | **Forbidden** in `src/` (CHAN-001) | 0 |
| SQLite | **Approved**; one writer authority (`src/state/`), WAL, read-only connections for readers | yes |
| Atomic files (`write_atomic`) | **Approved** for reports, metrics, `--output` | yes |
| `flock` | **Approved** for process-level mutual exclusion | `signatures.lock` |
| Unix sockets, D-Bus | **Future**; needs an ADR before any use (IPC-001) | 0 |
| mmap (own code) | **Needs review** (IPC-001). wasmtime maps WASM memory internally; that is dependency-level and inventoried, not our IPC | 0 |
| TCP/UDP | **Forbidden** in the offline scanner (NET-001, DEP-NET-001; cannot be allowlisted) | 0 |
| REST | **Future separate component**, never in this binary | — |
| Signals, pipes, child processes | Not used; child processes forbidden (PROC-001) | 0 |

## 5. Concurrency and lifecycle

**Scan pipeline** (`engine/mod.rs:206-243`): walker → bounded candidates queue → N workers (each with its own body buffer, YARA-X scanner and read-only SQLite connection) → bounded results queue → collector (main thread) → sort by path. Compiled rules are shared read-only through `&RuleSet`. With `scan --duplicates` the same workers then serve a second bounded queue pair: the collector (decisions in `intel/duplicates.rs`) asks for reads of files that may equal another one, through the same reader. No second walk and no further thread.

**Lock order:** no nesting. The queue mutex is held only for `recv()` (temporary guard, `engine/mod.rs:197`). `signatures.lock` is released before any database write (`main.rs:681` → `:560`). By default (`limits.coordination = "exclusive"`) a scan holds `reader.lock` for its whole life; with `none` it does not take this lock. A scan takes it without blocking, before any other lock. It never waits for another lock while it waits for this one. Generations are immutable and each load re-verifies the digests of the sources it reads (activation, `signatures verify` and health verify all of them). SQLite serialises writers (`busy_timeout` 30 s).

**Job lifecycle** (`scanjob.rs` module doc; P3 merged state): recover interrupted, settle staged reports → insert `running` → scan → build report once → **stage** the report atomically (`reports/.<id>.json.pending`) → one completion transaction (cache, record, counters; write lock taken up front) → **publish** the staged report (rename + directory fsync) → retention → metrics (ordered publication, ADR-045).
- A configuration or internal error after the `running` row, including a panic unwinding through `FailGuard`, records `failed` with a reason and withdraws any staged report.
- A process that dies without running code (SIGKILL, power loss) leaves `running`; the next stateful run marks it `interrupted`.
- A crash between commit and rename leaves a `complete` record with a staged report, which the next run publishes.
- No path produces a `complete` record without a committed transaction, or a published report without a `complete` record (`tests/p3_concurrency.rs`, `tests/p3_metrics.rs`).

**Can a worker failure produce a successful result? No.** A worker panic propagates out of `thread::scope`, `main.rs:329` `catch_unwind` maps it to exit 4, and no report or completion record is written. The test is `tests/p0.rs:429`, which shows a detection does not override it. Per-file errors become `Disposition::Error`/INCOMPLETE (exit 2), never NO_MATCH. **But there is a liveness gap (G-01).**

## 6. Invariants (`make architecture-check`)
49 invariants, all passing on this tree: 45 source rules, no cargo: CLI-001, NET-001, IPC-001, PROC-001, CHAN-001, THR-001, UNSAFE-001/002, FFI-001, DBW-001, DBC-001, FSW-001/002, ENV-001, GLOB-001, PANIC-001, EXIT-001, BUILD-001, FEAT-001/002, PATH-001/002/003, ATOM-001/002, RPT-001/002/003, SCOPE-001, OUT-001/002, RO-001, LOCK-001, TEL-001/002, STOP-001, DOC-001, KPARSE-001, KREAD-001/002, PERM-001/002/003, FDV-001/002 (§6.1). DOC-001 keeps internal work-item numbers out of product files. STOP-001 keeps one stop path: a passed deadline is recorded in the job's token, which the report reads, and time limits read the governor clock. TEL-001 keeps every value of the governor's telemetry sample in an explicit state (no `Option` in `src/governor/telemetry.rs`), and TEL-002 keeps the kernel probes from testing presence with `exists`/`is_file`/`is_dir`, so an unreadable limit can never be read as "no limit" (BUDGET.md §8.1). OUT-001 keeps every stdout/stderr write in the CLI output sink (`src/output.rs`); OUT-002 keeps one terminal-escaping implementation (`src/reporting/escape.rs`), applied by that sink, so untrusted paths and rule ids never reach a terminal raw. SCOPE-001 keeps pseudo filesystems (proc, sysfs, cgroup and the other types of `PSEUDO_FILESYSTEMS`) out of every scan: the walker classifies each root and each object on another mount by the filesystem type of its opened descriptor (`fstatfs`), never by its path; below a root such a filesystem is the counted scope exclusion `pseudo_filesystem`, as a root it is refused before the scan (exit 3), and a type that cannot be read is an error (INCOMPLETE), neither storage nor pseudo. RPT-003 keeps completeness derived: only the cancellation that the report records stops the walk, and `complete` is computed from it, never a constant; any future reason to end a walk early (a job deadline, a resource limit) must be recorded in the report the same way. Plus 4 with cargo (`make architecture`): DEP-NET-001 for each of the 3 configurations and DEP-PULLEY-001. Exceptions live in `docs/architecture/architecture-allowlist.toml`, one entry per rule, path and justification. NET-001 and UNSAFE-001 cannot be allowlisted, and stale entries are reported. **Falsifiability:** `self-test` mutates a temporary copy and must observe 44 rules fail (it runs with every `architecture-check`). Regex inventories are evidence for review, not proof. Calls hidden behind macros or dependencies (for example, the YARA-X thread) are covered by the runtime evidence in §2.1.

### 6.1 Defect-closure invariants (input safety and file access)

Each rule closes a defect class (defect-closure rule: root cause, class sweep, rule, gate, negative test). None of them can be allowlisted; each has a negative fixture in `self-test`.

| Rule | Preventive rule | Why |
|---|---|---|
| KPARSE-001 | Untrusted text (kernel files, rule files, reports) is never sliced or indexed at an offset computed by arithmetic on a `find`/`rfind`/`position` result. The rest after a delimiter is taken with `str::get(i + n..)?`, `split_once` or `split_at_checked`; arithmetic on parsed kernel numbers is checked (`checked_add`, `checked_mul`). | `platform::cpu_time_ms` sliced two bytes past the last `)` of `/proc/self/stat` and panicked when `)` was the last byte or was followed by a multi-byte character. |
| KREAD-001, KREAD-002 | A kernel file (`/proc`, `/sys`) is read only through `platform::read_bounded`, with a byte cap per file; a larger file is refused (unavailable), never truncated and never read into memory. KREAD-001: a line that names a `/proc` or `/sys` path opens or reads it with no other API. KREAD-002: a kernel-reading module (`src/platform/`, `src/governor/`, or any file that names such a path) has no unbounded read primitive (`fs::read`, `read_to_string`, `read_to_end`, `BufReader`, `io::copy`, `read_until`, `read_line`) unless it is bounded by `take()` on the same line. Tests and dev examples may read `/proc` directly; they are not shipped. | `state::boot_id` read `/proc/sys/kernel/random/boot_id` with `read_to_string`, without a cap. |
| PERM-001, PERM-002, PERM-003 | iMVScan changes the mode or owner only of what it created. A directory that already existed keeps its mode and owner. An unsafe one is refused (`DirError::Untrusted`, exit 3 for the CLI); for any user, that includes a world-writable state directory, since anyone could replace the database. A safe one is used as found, never repaired. `ensure_app_dir` returns an `AppDir` that records whether the call created the directory; `AppDir::set_mode_if_created` changes only such a directory. `set_tree_mode` works only on one entry of a managed `AppDir` (no `/`, `.` or `..`), never follows a symlink, and changes only entries owned by the process user. A regular file with more than one hard link is refused and left unchanged (`Violation::Unmanaged`), and so is anything else. PERM-001: in `src/`, mode and owner changes (`chmod`, `fchmod`, `set_permissions`, `set_mode`, `chown`) exist only in these two helpers. PERM-002: the shipped package scripts (`packaging/scripts/`) create missing directories with their manifest mode and never run `chmod`, `chown`, `chgrp`, `setfacl` or `chattr`. The installer (`packaging/install.sh`) sets modes only inside the temporary directory that it created (no `..` in the path, no `install -m`, no `mkdir -m`). | `state::ensure_state_dir` ran `fchmod 0700` on the state directory even when it already existed (a repair). `set_tree_mode` re-moded every entry of the tree it was given, including a hard link to a file outside the tree. |
| FDV-001, FDV-002 | Code that verifies a file and then uses it does both on the same descriptor. The checks are a digest, a size, a type or a mode. The file is opened once with `platform::open_regular`, which uses `O_NONBLOCK`, checks with `fstat` on the descriptor that it is a regular file, and can refuse a symlink. It returns the open `File`. Size and type come from that descriptor, and the digest is computed in the same pass that copies or parses. Nothing is reopened by name after a check: feed import and generation compile copy and hash in one pass (`feeds::copy_hashed`), compile parses each staged copy verified against its recorded digest in the same read, a scan loads each source verified in the read that parses it, and the state database header is read from the descriptor that was type-checked. FDV-001: the modules that read rules, state, settings and reports (signatures, generation, feeds, state, config, metrics, scanjob, report_cmd) never call `File::open`, `fs::read`, `fs::read_to_string` or `fs::copy` and never open for reading through `OpenOptions`; they use `open_regular` or its whole-file readers `read_regular` and `read_regular_text`, which have a size limit, and sync directories through `platform::sync_dir`. FDV-002: the signature, generation and feed modules never ask about a path (`metadata`, `exists`, `is_file`, `is_dir`, `rustix::fs::stat`); listings come from `platform::regular_entries`, and a status-only check (credential mode) uses `platform::open_path`, whose `O_PATH` descriptor any later use must go through. **Stated exception:** SQLite opens the state database by name and cannot take a descriptor. The state module therefore keeps path stamps (size, inode, write-ahead log length) to detect a concurrent writer; these are observations, not authorisations. The writer is iMVScan itself, the consumer is the state module, and the protection against a swapped database is the trusted, symlink-free directory chain (`ensure_app_dir`, `verify_dir_chain`). | Feed import and the local rules of a compile checked the file type by path (`symlink_metadata`) and then opened the path again with `File::open`, which followed symlinks: a rule file replaced in between by a symlink had the other file copied into the generation. Compile hashed the staged copy for the manifest and then parsed it by path without verification. `state::inspect` checked the type by path and then opened the file again: a FIFO swapped in made it wait. |
| CLI-001 | A script, test or example that reads the output of a scan by program names the format (`--format json`). Only a person at a terminal gets the readable report without asking for it. | The default format depends on where the output goes (terminal or not), so a caller that does not name it depends on how it was started. |
| Work is bounded and stoppable (test `normalize::tests::work_is_linear_for_hostile_content`) | Code that searches the content of a file does not repeat a search that has already failed for the rest of the file, counts what it looks at, and ends at a limit or at a stop request. The file is then PARTIAL, never clean. The tests count work, not time. | The search for the end of an HTML tag started again at every `<`: 1 MiB of prepared content took minutes, and SIGTERM waited for it. |
| Content decides, not a magic (test `normalized_views::planted_bytes_do_not_hide_a_script`) | A magic number in a file adds a fact (NOT_UNPACKED); it never switches off a check of the same bytes. | Four bytes at offset 257 switched off the text and HTML rules. |
| What was not checked is not gone (tests in `reporting::compare` and `operator_report`) | A comparison calls a detection gone only when the same place was checked in the same way. A list that was cut, a path that is not valid UTF-8, a missing view or another program version is stated. | Files were reported as gone although the list of left-out paths was incomplete. |
| Lists are bounded, totals are exact (test `duplicates::tests::lists_are_bounded_and_every_number_stays_exact`) | Every list in a report has a limit and says how much it leaves out; totals are counted before the cut. | 200,000 equal files made a report of 104 MB. |
| `doctor` agrees with the scan (test `p2_state::doctor_fails_whenever_every_scan_is_refused`) | A condition that makes every scan refuse or fail is one function, used by the scan and by `doctor`. | A world-writable state directory was a warning, and every scan ended with exit code 3. |
| Counts name their version (test `p1_lifecycle::another_program_version_compiles_again_and_an_administrators_choice_stays`) | Counts stored with compiled rules are those of the program version that compiled them. Another version compiles again or names that version. | After an upgrade `report feeds` and the scan gave different numbers. |
| Packages own no configuration (manifest rule M11; lifecycle case configuration-file-transition) | No package ships a file below `/etc`. The administrator creates it, and no package operation asks about it, replaces it, renames it or deletes it. | An unattended upgrade stopped at a question of dpkg when both the administrator and the package had changed `imvscan.toml`. |

## 7. Findings for owner review (not fixed)

| ID | Severity | Finding | Evidence | Proposal | Status |
|---|---|---|---|---|---|
| G-01 | **High (liveness)** | If **every** worker panics while more than `workers×64` candidates remain, the walker blocks forever on `ctx.send`. The outer `Arc` keeps the receiver alive (`engine/mod.rs:211`, `:225` ignores the send result), so the process **hangs** instead of exiting 4. Never a false success, but a hung scan stays `running`. | Debug build, `IMVSCAN_FAULT=worker`: 1 file → exit 4; **600 files → still running after 20 s (timeout 124)** | One line, `drop(crx)` after the worker spawn loop. Validated in a scratch copy: 600 files → exit 4 in < 1 s. Add a regression test with > 128 files | **Fixed in P2:** `drop(crx)` after the worker spawn loop; regression `tests/p2_state.rs::all_workers_failing_exits_internal_without_hanging` (600 files, exit 4). Negative check on build-host: without the fix the test fails at its 30 s timeout |
| G-02 | Medium | The completion transaction runs **after** the report file is persisted. If it fails (or the process crashes at `before_commit`), `reports/<id>.json` says `complete: true` while the record stays `running` → `interrupted`. The file is never referenced, so retention never removes it. With DETECTED, the exit stays 1 (`scanjob.rs:211-218`). | `scanjob.rs:188-221`, `:224-233` | Decide: mark the orphan report, or have recovery remove report files of interrupted scans | **Fixed in P2:** a failed completion withdraws the persisted report; recovery removes the report files of interrupted scans. Regression in `interrupted_scan_is_recovered_never_complete` |
| G-03 | Medium | Read-side commands (`report`, `status`, `health`, `stats`, `db info`, metrics) open the **writer** handle `Db::open`, which creates the directory, chmods it 0700, sets `journal_mode=WAL` and may create the schema | `state/mod.rs:139-171`, `report_cmd.rs:93,355,507`, `main.rs:461,499,560` | Add a read-only `Db` constructor for readers | **Fixed in P2:** `Db::open_read` (read-only connection, exact schema version, no creation, no pragma changes) is used by report/status/stats/health/metrics/`db info`. Regression `read_commands_never_create_or_modify_state` |
| G-04 | Low | `state::Db.conn` is `pub`, so any module can write. `metrics/mod.rs:285-293` queries it directly (read) | `state/mod.rs:113-115` | Accessor in `state::` + private field. DBW-001 guards the meantime | **Accepted as low risk for P2:** DBW-001 guards writes; accessor refactor planned for P3. The metrics query now goes through `Db::last_fully_covered_scan` and its DBC-001 exception is removed, so a scan-record query outside `src/state/` fails the gate; the field is still `pub` |
| G-05 | Low | `recover_interrupted` decides outside the transaction and counts without checking `UPDATE` rows. Two concurrent scan starts can double-count `scans_interrupted_total` and the audit rows | `state/mod.rs:203-229` | Bump only when `execute` returns 1 | **Fixed in P2:** recovery counts only rows its own `UPDATE` changed |
| G-06 | Info | `feeds::import` takes no lock. It is safe by construction (unique pid-suffixed staging, atomic rename, immutable snapshots) | `feeds/mod.rs:372-430` | Accept; document |
| G-07 | Info | The default binary contains Cranelift's native x86-64 backend (`host-arch`). Pulley is selected by a feature, and runtime shows no W+X mapping | §1.1, §2.1 | **P3 (R44):** not removable by Cargo features (yara-x always enables wasmtime `cranelift` → cranelift-codegen `host-arch`, ~5.1 MiB .text); unreachable at runtime: Pulley fixed at compile time, scans run under MemoryDenyWriteExecute, `make runtime-evidence` (step in ci/tests) asserts no W+X / executable anonymous memory. Accepted residual pending owner (R44_CRANELIFT.md) |
| G-08 | Info | `cargo machete` false positive on `md-5` | §1 | `[package.metadata.cargo-machete] ignored = ["md-5"]` (Cargo.toml: owner approval) |

## 8. Tools

| Tool | build-host (pinned 1.100.1) | Use | Phase |
|---|---|---|---|
| cargo tree / metadata | yes | generator source | P2 (done) |
| cargo-audit, cargo-deny | yes; CI installs | `make audit/deny`. Audit: 0 vulnerabilities | in CI (accept) |
| cargo-machete | **installed now** (user-level, v0.10.1) | `make project-health` | P2 on demand |
| strace, readelf, objdump, perf | yes | §1.2/§2.1 evidence | scripted runtime-evidence target P3, runner-only |
| cargo-geiger, cargo-bloat, cargo-llvm-cov, cargo-nextest, cargo-expand, cargo-flamegraph | no | `tools.json` lists them | P3 on demand (llvm-cov needs `llvm-tools` component) |
| cargo-fuzz, Miri | no; need nightly | — | see §9 |
| Loom | n/a | — | see §9 |

## 9. Challenge / adapt / accept

| Owner proposal item | Decision | Reason | Phase |
|---|---|---|---|
| One inventory baseline, not parallel docs | **Accept** | this document + one generator | P2 now |
| Inventory list: modules, functions, entry points, deps, features per target, build.rs, proc macros, unsafe/FFI, native libs, WASM runtime, global state, threads, pools, channels, locks, IPC, sockets/D-Bus, network, child processes, writers, SQLite authorities, lifecycle, build/test/runtime | **Accept** | §1–§3 + generated JSON. "Service lifecycle" is N/A (daemonless) until P4 | P2 now |
| "Functions" inventory | **Adapt** | per-file counts only; a full function list is noise and goes stale | P2 |
| IPC policy table | **Accept + adapt** | adds flock (approved), signals/pipes/child processes (not used), the receiver-ownership rule (G-01) and dependency-level mmap | P2 now |
| Single-authority verification | **Accept** | automated for paths, ScanResult, exit mapping, atomic writes, DB writes. Config authority stays manual review for now | P2 now; config rule P3 |
| Concurrency rules | **Accept + adapt** | adds a liveness rule: every pipeline must terminate when all consumers die (G-01 test) | P2 (test with fix) |
| No orphan classification for trait/dyn/macro/cfg code | **Accept** | the generator never classifies; machete false positive shown | P2 |
| make targets ×8 | **Adapt** | 4 targets (`architecture`, `architecture-check`, `project-health`, `architecture-baseline`). Dependency, feature, runtime, unsafe and IPC reports are JSON files from one run, not 5 targets | P2 now |
| `reports/project-health/*.json` committed | **Challenge → adapt** | generated output goes to `target/project-health/` (not committed). The compact accepted baseline is committed in `docs/architecture/baseline/` | P2 now |
| Lightweight per commit, advanced scheduled | **Accept** | `architecture-check` in ci/security-policy + `hygiene`; generator and tools on demand; scheduled workflow after GitHub CI is live | P2 / P3 |
| No new required checks | **Accept** | one step in ci/security-policy | P2 now |
| cargo tree, metadata, audit, deny | **Accept** | in use | P2 |
| machete | **Accept** (on demand) | 1 false positive needs Cargo.toml metadata | P2 |
| geiger | **Adapt** | scheduled, informational. The crate is `forbid(unsafe)`, so the useful number is per-dependency | P3 |
| expand | **Adapt** | on demand when reviewing macro output; not CI | P3 |
| llvm-cov | **Accept** | coverage before the first release | P3 |
| fuzz (cargo-fuzz) | **Adapt** | stable `fuzz_smoke` already in CI; cargo-fuzz needs nightly, so scheduled runner only | P3+ |
| Miri | **Challenge** | no unsafe in the crate; Miri cannot run SQLite FFI or wasmtime; low value | Deferred (revisit if unsafe is ever approved) |
| Loom | **Challenge** | no custom synchronisation (std `sync_channel` + one `Mutex`). Deterministic fault-injection tests (G-01) give the evidence | Deferred |
| bloat | **Accept** (on demand) | 62.5 MB binary: size question for packaging | P3/P4 |
| flamegraph / perf | **Accept** (on demand) | performance gates | P3 |
| nextest | **Challenge** | `cargo test` is enough at 57 tests; no CI gain | Deferred |
| strace, readelf, objdump | **Accept** | release evidence (§1.2, §2.1); scripted target, runner-only | P3 |
| Five release questions | **Accept** | answered in generated `summary.md`; add `make architecture` diff to `release-check` after owner GO | P2 summary; release-check P3 |

## 10. Roadmap (proposed)
1. **P2 (this change):** inventory, allowlist, generator, gate in ci/security-policy, accepted baseline. **Owner:** accept the baseline, and decide on G-01 (recommended fix now, with a regression test) and G-02…G-05.
2. **P3:** scripted runtime evidence (strace/readelf) on the runner, config-authority rule, llvm-cov, scheduled geiger/machete/bloat, `release-check` includes the baseline diff.
3. **P4:** revisit lifecycle, IPC and notification rows when scheduler, jobs and notify exist. Any socket or D-Bus use needs an ADR first.

## 11. P3 lock inventory and concurrency findings (2026-12-06)
Full table (holder, scope, lock order, slow I/O under each lock): P3 engineering evidence, kept by the project owner. Summary: no nested lock acquisition in `src/`; the queue mutex covers only `recv()`; `signatures.lock` is non-blocking and covers slow I/O (copy, SHA-256, compile) but is never taken by scans and is released before any DB write; all SQLite write transactions now start `IMMEDIATE` (P3-SC-04), the WAL switch of a new DB retries on SQLITE_BUSY (P3-SC-03), the first migration is serialised under the write lock (P3-SC-02), and the persisted report is published only after the completion commit (P3-SC-01). Regression tests: `tests/p3_concurrency.rs`.
