<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# iMVScan — Reason codes contract

**Status:** contract, revision 2 (2026-12-22). Implements ADR-072 (reason codes for every
material governor decision) together with ADR-014 (verdict, coverage and disposition).
**Code:** `src/governor/reasons.rs` (governor codes, decision ring), `src/governor/budget.rs`
(`Exhausted` → per-file reason), `src/platform/mod.rs` (`StopReason` → job gap),
`src/model.rs` (`Reason`, per-file).
**Companion:** [BUDGET.md](BUDGET.md).

Markers: **[core]** in code in this release; **[existing]** already in the product;
otherwise the change that implements it, as in BUDGET.md:
**[adaptive mode]** (the parts of the adaptive controller that this release does not have, scan-start fit check),
**[admission]** (shared budgets of several readers).

## 1. Three vocabularies

| Vocabulary | Form | Where | Purpose |
|---|---|---|---|
| Governor decision reason | `UPPER_SNAKE` | decisions, logs, `resources` output | why the governor changed a control |
| Job gap / deferral | lowercase `kind` or `kind/detail` | report, job record | why a job is not complete, or did not start |
| Per-file reason | `snake_case` JSON (`model::Reason`) | per-file results | why a file is PARTIAL, NOT_UNPACKED, skipped or failed |

Rules:
1. A governor reason never sets a per-file reason by itself; only an effect on coverage
   does. Throttling, pausing and budget changes change duration, never coverage, and have
   no per-file reason.
2. Every per-file reason that makes a file incomplete makes it PARTIAL. NO_MATCH + PARTIAL
   is never presented as clean. Findings found before the reason are kept.
3. Each time limit names its quantity, and the quantities are never substituted for one
   another (BUDGET.md §6): real CPU time (`adapter_budget`, detail `cpu_ms`), elapsed
   processing time (`stalled_timeout`), the YARA-X wall-clock timeout (`yara_timeout`)
   and the job deadline (`deadline_reached`). Governor wait (throttling, pausing, waiting
   for a permit) is recorded as `GOVERNOR_WAIT` and never produces a reason that reduces
   coverage.

## 2. Governor decision reasons

[core] `ReasonCode` (serialized `UPPER_SNAKE`). No decision is made in `manual` mode.

| Code | Meaning | Job gap / deferral | Per-file reason |
|---|---|---|---|
| `IO_HEADROOM_AVAILABLE` | device latency and pressure leave room; increase justified | — | — |
| `DEVICE_RECOVERED` | device latency back below target | — | — |
| `REMOTE_RECOVERED` | network endpoint healthy again | — | — |
| `IO_LATENCY_INCREASED` | device latency above target: throttle | — | — |
| `CPU_CONTENTION` | CPU pressure: fewer workers | — | — |
| `REMOTE_LATENCY_INCREASED` | endpoint round-trip time rising: throttle | — | — |
| `IO_PRESSURE_CRITICAL` | severe I/O pressure | `deferred/pressure` at admission | files not reached are not scanned (job gap only) |
| `MEMORY_PRESSURE_HIGH` | severe memory pressure | `deferred/pressure` at admission; `resource_termination/memory_abort` if the job is stopped | files not reached are not scanned |
| `MEMORY_RESERVE_REACHED` | dynamic ceiling reached; elastic budget not raised, or job paused | `deferred/memory` at admission | — |
| `NO_MARGINAL_GAIN` | the last increase gave no throughput; undone and held | — | — |
| `GROUP_SHARE_CHANGED` | a job's share of a device group changed | — | — |
| `GROUP_READER_ADMITTED` | one more reading job admitted to a device group | — | — |
| `GROUP_CONTENDED` | shares below the progress floor; youngest job parked (counts against the pause bound) | — | — |
| `ADMISSION_DEFERRED` | job not admitted now | `deferred/slot`, `deferred/memory`, `deferred/scope_overlap`, `deferred/group_floor`, `deferred/disk` | — (no job record) |
| `REMOTE_WORKER_STUCK` | remote I/O stuck | `remote_unavailable/stuck_io` | `remote_unreachable` |
| `REMOTE_UNREACHABLE` | endpoint errors | `remote_unavailable/error_burst` | `remote_unreachable` |
| `REMOTE_ABANDONED_LIMIT` | too many abandoned remote operations | `remote_unavailable/abandoned_limit` | `remote_unreachable` |
| `ADMIN_LIMIT_REACHED` | an administrator ceiling binds | — | — |
| `TELEMETRY_UNAVAILABLE` | a signal is missing; conservative fallback in use | disclosed in the report's coordination / resource impact | — |
| `COORD_MARKER_CONTENDED` | a job of the other mode (system / user) holds the host courtesy marker | disclosed | — |
| `GOVERNOR_WAIT` | work waited for the governor (a permit or share, throttled or paused); records the wait time (`governor_wait_ms`) | — | — (never PARTIAL) |

`ReasonCode::job_gap()` and `ReasonCode::file_reason()` return the primary mapping of the
table (for `MEMORY_PRESSURE_HIGH` the in-run stop; for `ADMISSION_DEFERRED` `deferred/slot`;
the admission logic gives the precise deferral reason).

## 3. Job gaps and deferrals

| Gap | Detail | Producer | Status |
|---|---|---|---|
| interruption | signal or caller code | `StopReason::Caller` | [existing] (`interrupted.code`, `interrupted.reason` = `cancelled` in the report) |
| `deadline` | — | `StopReason::Deadline` (absolute elapsed time) | [core] (`interrupted.reason` = `deadline` in the report) |
| `resource_termination` | `memory_abort`, `pause_bound`, `disk_floor` | `StopReason::MemoryAbort`, `PauseBound`, `DiskFloor` | [core] `disk_floor` with every preset, the other two under `auto` (`interrupted.reason` in the report) |
| `remote_unavailable` | `stuck_io`, `error_burst`, `abandoned_limit` | remote I/O supervision | [adaptive mode] |
| `deferred` | `slot`, `scope_overlap`, `memory`, `group_floor`, `pressure`, `disk` | admission (`DeferReason`) | [core] `slot`, `scope_overlap`, `disk`, and `pressure` under `auto` (message on stderr, no report); `group_floor`: [admission]; `memory`: [adaptive mode] |
| `insufficient_resources` | `unfit_effective_limit` | admission (`InsufficientReason`) | [core] type; producer [adaptive mode] (scan-start fit check) |

A deferred or insufficient job never starts and creates no job record. A stopped job is
finished with `complete: false` and is never counted as a completed scan.

## 4. Per-file reasons

### 4.1 Reasons in the product

Incomplete reasons (the fixed set used for per-reason counts):

| Reason (JSON) | Meaning |
|---|---|
| `size_limit` | larger than the bounded body buffer; body engines not run |
| `changed_during_scan` | identity or metadata changed between discovery, open and end of read |
| `permission_denied` | not readable |
| `io_error` | read error (with text) |
| `yara_timeout` | the YARA-X timeout fired and the scan had used its time on the CPU; the engine stops at its next interruption point |
| `match_budget` | work limit of the body rules or of the normalised views reached |
| `hash_incomplete` | a needed whole-file digest was not finished (stop or hole budget) |
| `sparse_hole_budget` | accompanies `hash_incomplete`: hole zeros over the sparse-file budget |
| `deadline_reached` | accompanies `hash_incomplete` or `content_incomplete`: the time limit of the scan passed while this file was in progress |
| `stalled_timeout` | the per-object stall backstop (`stall_timeout_s`) fired: elapsed processing time, which excludes governor wait, so it reflects stalls (I/O wait, external contention), never throttling. The rules that had not run are left out. No such limit is set in this release. Also a YARA-X scan that reached its clock limit twice with too little CPU time |
| `adapter_budget` | a limit of the object or of the job was used up; the text names it: `cpu_ms`, `decoded_bytes`, `entries`, `depth`, `ratio`, `decoder_alloc`. No scan reaches one in this release |
| `yara_error` | YARA-X error (with text) |
| `content_incomplete` | the content rules did not finish on the file: the scan was stopped while it was read or matched |
| `php_analysis_incomplete` | the PHP analysis did not reach the end of the file; the text names the limit: `input`, `tokens`, `nesting`, `strings`, `names`, `work`, `time`, `stopped`, `unterminated` |

Not incomplete: `container_not_unpacked` (coverage NOT_UNPACKED, with the format), and the
policy exclusions `symlink`, `not_regular_file`, `other_mount`, `pseudo_filesystem`, `network_filesystem` (both with the
type) and `own_rule_file`.

### 4.2 Reasons of later changes (contract only; not in code in this release)

Adding a variant is an additive JSON change (schema minor) with fixtures. Each one below
except `excluded` makes the file PARTIAL, never clean.

| Reason (JSON) | Rust | Meaning | Produced by |
|---|---|---|---|
| `adapter_error` | `AdapterError` | a decoder or adapter failed (including a contained panic); its budget was released | adapter failure containment |
| `remote_unreachable` | `RemoteUnreachable` | the file's network endpoint failed | remote I/O supervision |
| `encrypted` | `Encrypted` | encrypted content that cannot be analysed | decoders |
| `unsupported_format` | `UnsupportedFormat` | recognised format without an analyser | decoders |
| `excluded` | `Excluded` | excluded by an administrator scope rule (policy exclusion, not incomplete) | scope selection |

Mapping from budget refusals ([core] `Exhausted::reason`, `Refusal::file_reason`):

| Refusal | Per-file reason | Detail |
|---|---|---|
| counter `decoded_bytes`, `entries`, `cpu_ms`, `bytes_reread`, `seek_ops`; depth; ratio; allocation | `adapter_budget` | the counter or limit name |
| counter `match_work` | `match_budget` | — |
| counter `processing_ms` | `stalled_timeout` | — |
| counter `hole_bytes` | `sparse_hole_budget` | — |
| stop (`Refusal::Stopped`) | job gap of the stop reason; `deadline_reached` for a deadline | — |

No decoder and no remote supervision runs in this release. The counter `governor_wait_ms` has no
limit and no per-file reason.

## 5. Stability

- Governor codes are `UPPER_SNAKE`, per-file reasons `snake_case`, job gaps lowercase.
  Names are never reused for a different meaning; removal is a major change.
- Metrics use these names as label values from fixed sets only; never paths.
