<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# iMVScan — Resource governor and job budget contract

**Status:** contract, revision 3 (2026-12-22). Implements ADR-072 (adaptive resource governor).
**Code:** `src/governor/` (types, `manual` mode, telemetry contract, per-disk storage
accounting), `src/platform/` (`CancelToken`, `StopReason`, the kernel telemetry probes,
`reading::Reading`).
**Companion:** [REASON_CODES.md](REASON_CODES.md) (reason vocabularies and their mapping).

> **Resource management is not complete.** This release contains the contract types, the
> `manual` mode, the budget that the scan runs under (worker permits, time limit, accounting),
> exclusive admission and the read-only kernel telemetry probes. The adaptive mode (`auto`)
> and budgets shared by several scans are not implemented. Nothing in this document
> may be read as a claim that resource management is complete or ready for production
> use. That claim needs the adaptive mode to pass real-workload and production-impact
> acceptance tests.

Markers used below:
- **[core]** (core types, `manual` mode, engine budget, exclusive admission) and **[telemetry]** (kernel probes,
  value states): implemented in this release.
- Contract only, implemented by the named later change: **[accounting]** the rest of unified accounting
  (scan record and metrics from usage); **[adaptive mode]** adaptive controller, memory
  budget, decisions, read-rate and walker permits; **[admission]** shared budgets and the admission of
  jobs other than scans; **[common reader]**
  common streaming reader; **[result stream]** bounded result stream and incremental persistence.
- **[GAP]** not yet decided, listed in §14.

---

## 1. Principles

1. **The governor changes how fast work runs, never what is analysed.** Workers, read
   rates, admitted jobs and elastic memory are dynamic. Coverage policy and security
   limits are fixed when a job starts and are never relaxed or tightened by load.
2. **One coordinated budget per job** (`JobBudget`). Every heavy subsystem uses the same
   admission, budget, accounting and cancellation contracts (§3). No subsystem gets its
   own thread pool, budget or stop path.
3. **No silent degradation.** Throttling and pausing change duration only. A limit hit,
   a stop or a failure is always an explicit per-file reason or job gap; never a clean
   result. A finding is never dropped.
4. **Library boundary.** The governor is library code: no command-line parsing, no
   environment reads, no exit codes, no global state. The CLI builds a `GovernorHandle`
   from configuration and maps outcomes to exit codes.
5. **No daemon and no second scheduler.** Independent `imvscan` processes coordinate
   through kernel-released primitives (§4). The scan engine's worker pool
   stays the only pool.

## 2. Modes, presets, ceilings and fallback

| Preset | Behaviour | Status |
|---|---|---|
| `auto` | Uses the capacity the workload can actually use; protects the host. The approved default for production use once accepted. | [adaptive mode] |
| `production` | Bias toward service latency: larger reserve, slower increase. | [adaptive mode] |
| `background` | Lowest share; lowest weight among concurrent jobs. | [adaptive mode] |
| `completion` | Finish sooner within the safety limits; highest weight. | [adaptive mode] |
| `manual` | The administrator chooses the worker count; nothing adapts. An operational option and a legitimate intermediate stage, never a replacement for `auto`. | **[core]** |

- **Workers.** Under `auto` the worker count is chosen dynamically; there is no fixed
  default count. Under `manual` it is the administrator's value. A worker count of 2 may
  exist only as the conservative fallback (below) or as an explicit administrator
  setting; it is never a universal ceiling.
- **Administrator ceilings** (`Ceilings`) are optional upper bounds the governor never
  crosses under any preset. `None` means no administrator ceiling; the governor's own
  computation still applies.

  | Field | Meaning | Today's configuration |
  |---|---|---|
  | `memory_mib` | memory ceiling A | `limits.memory_budget_mib` (0 = none) |
  | `workers` | maximum workers of one job | none (`scan.workers` is the `manual` count, not a ceiling) |
  | `max_readers` | reading jobs per device group and on the host | none |
  | `read_rate_bytes_per_s` | logical read rate per device group | none |
  | `download_concurrency`, `download_rate_bytes_per_s` | feed downloads (§10) | none |

- **Conservative fallback** (`CONSERVATIVE_FALLBACK`): used when telemetry is
  insufficient or coordination cannot be trusted. Initial values: 2 workers, 1 reading
  job per device group and on the host, 1 concurrent download. They are a fallback,
  never a ceiling and never a default of the adaptive presets; values to be confirmed by
  measurement.
- **Process scheduling** (CPU nice value, I/O scheduling class). Each preset has initial
  values (`Preset::scheduling`, [core] values; applied at job start [adaptive mode]). They express
  the administrator's intent and are experimental starting points, not permanent
  restrictions: the governor decides the actual allocation [adaptive mode]. `manual` leaves the
  process as started (today's behaviour).

  | Preset | Initial nice | Initial I/O class |
  |---|---|---|
  | `production` | 10 | best-effort |
  | `background` | 19 | idle |
  | `completion` | 0 | best-effort |
  | `auto` | starts like `production` | starts like `production` |
  | `manual` | unchanged | unchanged |

  The best-effort level is the kernel's default level for the nice value.
  **Known risk:** `background` with the idle I/O class can starve on a host whose storage
  is never idle, because idle-class I/O is served only when no other I/O is pending.
  The adaptive mode must measure unjustified completion delay (a job that makes no progress although
  it is not what loads the host) and correct the allocation. The initial values promise
  no progress by themselves.
- **Configuration.** No new configuration key in this release. The `governor.preset`
  key and the ceiling keys arrive with the [adaptive mode]; until then every job runs
  `manual` with `scan.workers`. An adaptive preset requested in code is refused with
  `GovernorError::PresetNotImplemented`, never run as something else.

## 3. Job classes

Every job maps to exactly one class (`JobClass`); every resource-relevant workload is a
`JobKind` mapped to a class. Both enums are `non_exhaustive`: a new subsystem adds a kind
and maps it to an existing class without redesign.

| Class | Admission and governance | Kinds |
|---|---|---|
| `reader` | device-group and host reservation; read rate; workers | malware scan, deep analysis, integrity scan, inventory build, duplicates, similar images, reports that re-read files (`--verify`) |
| `heavy` | heavy-job exclusion (existing `signatures.lock`); memory reservation | signature compile, activate, rollback |
| `maintenance` | admitted and I/O-governed like a reader of the device holding the data | full verify, signature verify, database check, feed import |
| `acquisition` | network acquisition: concurrency and rate from policy and measurement (§10) | feed download |
| `light` | no admission; deferred on severe host pressure | retention, cache maintenance |
| `db_only` | never admitted, never blocked | reports without `--verify`, status queries |

Decided on 2026-12-22: feed download is `acquisition`; feed import and the database check
are `maintenance`.

[core] types and mapping. The scan job uses class `reader` and is admitted as one (§4). Use of
the class by the other commands, and their admission: [admission].

## 4. Admission and cross-process coordination

Independent `imvscan` processes are coordinated, not only threads in one process. There
is no daemon, broker, shared memory, socket or second scheduler.

- **Budget levels:** host → physical storage device or pool → network filesystem
  endpoint → job (`Domain`: `host`, `device_group`, `network_endpoint`, `job`). A child
  budget never exceeds its parent's safety constraints.
- **Reservations are kernel-released.** Every admitted `reader`, `heavy`, `maintenance`
  and `acquisition` job holds an exclusive `flock` on its own reservation file for its
  whole life, opened close-on-exec and never inherited. The kernel releases it when the
  process ends for any reason, including `SIGKILL`, so a crashed process never keeps a
  reservation. A reservation is live if and only if its lock cannot be taken.
- **Shared budgets.** Small ledger files per device group, network endpoint and host,
  read and rewritten only under a short `flock`, hold the group budget and each admitted
  job's leased share. A ledger is a cache rebuildable from live reservations: losing or
  corrupting it can only lower concurrency. A job never reads with an expired share.
- **Fair sharing.** Shares are divided by weighted max-min fairness over each job's
  justified demand; weights by preset (`background` < `auto` = `production` <
  `completion`); waiters are served first-in first-out; a job below its progress floor
  gains weight with age.
- **Start condition and fallback.** One reading job per device group and on the host is
  the conservative starting condition and the fallback when safe coordination cannot be
  established (`Coordination::Exclusive(cause)`), never a permanent rule. More readers
  are admitted only when the device class, measured latency and pressure, spare group
  budget and a measured throughput gain justify it. Static concurrency limits per
  storage technology are excluded.
- **Outcomes** (`Admission`), JSON:

  | Outcome | JSON | CLI exit (unchanged codes) |
  |---|---|---|
  | admitted | `{"outcome":"admitted","coordination":{"mode":"shared"}}`, `{"mode":"exclusive","cause":"<cause>"}`, `{"mode":"none"}` | — |
  | deferred | `{"outcome":"deferred","reason":"slot\|scope_overlap\|memory\|group_floor\|pressure\|disk"}` | 2 |
  | insufficient resources | `{"outcome":"insufficient_resources","reason":"unfit_effective_limit"}` | 3 |

  Fallback causes: `topology_unresolved`, `lock_dir_not_tmpfs`, `ledger_unusable`,
  `live_job_without_entry`, `boottime_unavailable`, `insufficient_telemetry`,
  `administrator_exclusive`, `not_implemented`. A deferred job creates no job record.
  `coordination: none` (user mode without usable locks) is always disclosed in the report.
  An insufficient job is never run with a subset of signatures.
- [core] **Coordination is the administrator's choice** in this release
  (`limits.coordination`):
  - `none` (default): scans run side by side, as in earlier releases. The report says so
    (`{"mode":"none"}`). The start condition of one reading job is not applied by default,
    because it would refuse scans that run together today.
  - `exclusive`: one scan at a time (`{"mode":"exclusive","cause":"administrator_exclusive"}`)
    for all processes that use the same lock directory. System mode and user mode have
    different ones and do not see each other.
- [core] **Lease.** An exclusive scan holds a `flock` on one file for its whole life, from
  before the rules are loaded until its record and report are final. The text in the file
  (process, scan, paths) only explains a refusal; the lock alone decides. The text of a
  dead process is never believed.
- [core] **Deferral.** If the lease is held, the scan ends before it starts:
  `scope_overlap` if the paths overlap those of the running scan, otherwise `slot`. Exit 2,
  the reason on stderr, no report, no job record. With `--wait-admission SECONDS` it first
  waits, never without a bound; a signal ends the wait. The order in which waiting scans
  start is not defined yet. The wait is reported (`resources.admission_wait_ms`) and is not
  part of the job: the time limit counts from the start.
- [core] **Unusable lock directory.** A system scan that is configured as exclusive is refused
  (exit 3). In user and portable mode it runs with `{"mode":"none"}` and a notice.
- [core] **Free space** (`platform::disk`) is asked before a job writes, on the file system of the state:
  - *Scan*: runs at every percentage. It is deferred (`disk`) only when its report and record do not fit: twice the last
    report, the size of the database up to 8 MiB for its journal, and 1 MiB. A server with a nearly full disk must stay
    scannable. A scan without a record asks nothing.
  - *Compile*: refused (exit 3, before it writes) when twice the larger of the new sources and the active generation does
    not fit. The deferral level below does not apply to it, also on a large disk where 5 % are many GiB: a compile writes a few
    MiB and belongs to a rule update that should not wait.
  - *Import and download of signatures* (`feeds import`, `imvscan-update`), and later jobs that write as much: refused when twice the size of the files does not fit,
    deferred (exit 2) below `limits.disk_defer_percent` (5), and so is a new baseline.
  - All of them warn below `limits.disk_warn_percent` (10). 0 switches a level off. There is no fixed minimum in bytes.
  - "Fits" counts what this process can write, for root with the reserved blocks. The percentages are those of df(1). A size
    that is not known is not judged. Free inodes and space that runs out during a scan are not watched: such a write fails and is
    reported (exit 4, or 1 with detections).
- Not produced yet: `memory`, `pressure`, `group_floor` and
  `insufficient_resources` [adaptive mode]. Shared budgets, leased shares, more than one
  reader and first-in first-out waiting: [admission].

### 4.1 Storage domains and overlapping pools

- A scan root maps to one storage domain: a physical disk, a pool of disks (a device
  stacked over several disks, such as LVM or md RAID), a network filesystem endpoint, or
  unknown. All roots whose topology cannot be resolved share one conservative device
  group, `shared-unknown`; unknown storage is never guessed into a group of its own.
- **Accounting per physical disk.** Local storage budgets are kept per physical disk,
  never per group. A group's available budget is derived from its member disks: the
  smallest available budget among them. A commitment through a group is charged in full
  to every member disk, because the layout inside a pool (mirror, stripe, linear) is not
  known and any request may reach any member. A disk that belongs to two pools is one
  account, so two overlapping pools together can never commit more than the shared disk
  has. Totals are summed over distinct disks, never over groups.
- A member disk whose capacity is not KNOWN (§8.1) makes every group that contains it
  not KNOWN; nothing is committed through it, and the group uses the conservative
  fallback.
- Telemetry follows the same rule: each watched disk is sampled once, and group values
  are derived from the member disks (§8.2).
- [telemetry] the mapping, per-disk telemetry and `DiskBudgets` (per-disk accounts, derived
  group budget, shared disks counted once). The cross-process ledgers that hold these
  budgets: [admission]. Per-disk capacity values: [adaptive mode].

## 5. Limit policy (`LimitPolicy`)

Immutable per job. Built once at job start from administrator configuration (per
installation or profile) and recorded with the job.

| Group | Field | Initial value | Counted | Hit gives |
|---|---|---|---|---|
| coverage policy | `max_body_size` | 8 MiB (`scan.max_body_size`) | — | PARTIAL `size_limit` (body engines not run) |
| coverage policy | `profile` | `standard` | — | — |
| per object (security) | `decoded_bytes` | 128 MiB | cumulative over all members and layers | PARTIAL `adapter_budget` (detail `decoded_bytes`) |
| per object | `member_bytes` | 8 MiB | per member | `adapter_budget` |
| per object | `max_depth` | 3 (outer object = 0) | nesting | `adapter_budget` (detail `depth`) |
| per object | `max_entries` | 10,000 | cumulative | `adapter_budget` (detail `entries`) |
| per object | `ratio` | 1000:1 once 16 MiB are decoded | per object | `adapter_budget` (detail `ratio`) |
| per object | `decoder_alloc_bytes` | 8 MiB | per allocation | `adapter_budget` (detail `decoder_alloc`) |
| per object | `decode_cpu_ms` | 10,000 ms of CPU | on-CPU time | `adapter_budget` (detail `cpu_ms`) |
| per object | `match_work`, `match_hits` | 50,000,000 / 20,000,000 (current engine budgets) | per file | PARTIAL `match_budget` |
| per object | work of the normalised views | 20 per byte of the file (current engine budget) | per file | PARTIAL `match_budget` |
| per object | `hole` | 1 GiB + 4 × data read (`scan.sparse_hole_*`; `none` = unlimited) | per file | PARTIAL `hash_incomplete` + `sparse_hole_budget` |
| per object | `yara_timeout_s` | 30 (`scan.yara_timeout_s`) | wall clock of one YARA-X scan, not CPU time (§6) | PARTIAL `yara_timeout` |
| per object | `stall_timeout_s` | none in this release; enforced when set, value [adaptive mode] | elapsed processing time (§6) | PARTIAL `stalled_timeout` |
| job | `decoded_bytes`, `entries` | none | cumulative over the job | object budgets refused (`adapter_budget`) |
| job | `max_duration_s` | none (`scan.max_duration_s`, `--max-duration`) | absolute elapsed time | stop `deadline` (§7) |

- **Security limits are independent of available capacity.** Allocation and decoder
  limits are never raised because memory is free and never lowered because it is not.
  No allocation is ever sized from a size declared by the content.
- Decoder values are initial lab defaults from the unpacking feasibility study; no
  decoder runs in this release. Signature parser limits (rule file size, range width,
  part length) apply when a generation is built and are covered by the generation
  identity, not by the job policy.
- **Canonical form** (`LimitPolicy::canonical`), recorded with the job:
  `lp1;max_body=8388608;profile=standard;decoded=134217728;member=8388608;depth=3;entries=10000;ratio=1000@16777216;alloc=8388608;decode_cpu_ms=10000;match_work=50000000;match_hits=20000000;hole=1073741824+4x;yara_timeout_s=30;stall_timeout_s=none;job_decoded=none;job_entries=none;max_duration_s=none`
  Fixed key order; `none` for an absent value. Deterministic for equal policies.
- **JSON shape** (`serde`): `{"version":1,"coverage":{"max_body_size":…,"profile":"standard"},"object":{"decoded_bytes":…,"member_bytes":…,"max_depth":…,"max_entries":…,"ratio":{"max_ratio":…,"after_bytes":…},"decoder_alloc_bytes":…,"decode_cpu_ms":…,"match_work":…,"match_hits":…,"hole":{"base":…,"factor":…}|null,"yara_timeout_s":…,"stall_timeout_s":…|null},"job":{"decoded_bytes":…|null,"entries":…|null,"max_duration_s":…|null}}`.
- **Versioning.** `LIMIT_POLICY_VERSION` (1) versions both forms. A changed meaning of a
  field is a new version; a new field whose default keeps old behaviour is not.
- **Cache identity and validity.** A worker-count change or I/O throttling never
  invalidates an otherwise valid cached result: neither is part of the policy. What
  changes a COMPLETE or NOT_UNPACKED result is in the identity
  (`LimitPolicy::cache_identity`): today the body limit, written exactly as the cache has
  always written it (`max_body=<n>`), so existing cached results stay valid; a non-standard
  profile adds `;profile=<p>`. Security limits, timeouts and job limits are not in the
  identity because hitting one makes a result PARTIAL, and PARTIAL is never stored or
  reused. A result interrupted by a stop or by resource pressure is never stored or reused
  as complete (existing rule, unchanged).
- **Report.** The report keeps its existing `options` object (same keys and values, read from
  the policy and the grants). `resources.limits` has the canonical form of the full policy.
- [core] `LimitPolicy::from_config`, canonical form, JSON, cache identity; the scan
  job takes body limit, YARA timeout and hole budget from it, and the cache fingerprint
  from its body limit.

## 6. Job budget, charges and accounting

`JobBudget` (one per job; clones share it) holds the policy, the dynamic `Grants`, the
job's `CancelToken` and the cumulative accounting.

- **Grants** (dynamic): `workers`, `inflight_reads`, `read_rate_bytes_per_s`,
  `memory_bytes` (elastic budget B). Under `manual`: the administrator's workers, the
  rest `null` (not limited, as before).
- **Counters** (`Counter`): `bytes_read`, `bytes_reread`, `seek_ops`, `hole_bytes`,
  `decoded_bytes`, `entries`, `match_work`, `cpu_ms`, `io_wait_ms`, `governor_wait_ms`,
  `processing_ms`. Decode CPU and decoded bytes feed this one accounting.
- **Time quantities**, kept apart everywhere (accounting, limits, reasons), never
  substituted for one another:

  | Quantity | Counter or source | May limit | Reason when it fires |
  |---|---|---|---|
  | real CPU time of the work | `cpu_ms` | per-object decode CPU (`decode_cpu_ms`) | per-file `adapter_budget`, detail `cpu_ms` |
  | elapsed processing time: wall clock while an object is worked on, governor wait excluded | `processing_ms` | per-object stall backstop (`stall_timeout_s`) | per-file `stalled_timeout` |
  | governor wait: waiting for a permit or share, throttled or paused | `governor_wait_ms` | nothing; never makes a result PARTIAL | governor reason `GOVERNOR_WAIT` (records the wait) |
  | I/O wait | `io_wait_ms` | nothing by itself | — |
  | YARA-X timeout | wall clock of one YARA-X scan, measured by the matching engine | that scan (`yara_timeout_s`) | per-file `yara_timeout` |
  | job deadline | absolute elapsed time from the job start (`Usage::elapsed_ms`) | the job (`max_duration_s`) | stop `deadline`; per-file `deadline_reached` |

  - The YARA-X timeout is a wall-clock duration, never CPU time. The engine checks it at
    its own interruption points, so a scan can end some time after the timeout. No
    governor wait happens inside a YARA-X scan call: permits and shares are taken before
    matching starts. Contention from other processes can still lengthen the
    scan; its hit is PARTIAL and never cached. Its behaviour is unchanged in this release.
  - The stall backstop measures elapsed processing time, which excludes governor wait, so
    throttling alone can never fire it. A nested member's processing time is charged to
    the innermost object being worked on and settles into its parent once.
- **Charges** (`charge(counter, n) → Ok | Refusal`): `Refusal::Exhausted(limit)` or
  `Refusal::Stopped(reason)`. Every charge and carve is a stop point.
- **Object budgets** (`carve_object()`, then `ObjectBudget::carve()` for nested members):
  the child's limits are the per-object limits bounded by what the parent has left; the
  reservation is taken from the parent, so children together never exceed the parent.
  When the child is dropped, its usage is added to the parent and the unused reservation
  returned. Depth is checked at carve time; ratio and allocation by `check_ratio` and
  `check_alloc`.
- **`Exhausted` → per-file reason**: decoder and nesting limits → `adapter_budget` with
  the limit as detail; `match_work` → `match_budget`; `hole_bytes` → `sparse_hole_budget`.
  Never NO_MATCH + COMPLETE; findings so far are kept. JSON:
  `{"kind":"counter","counter":"decoded_bytes","limit":134217728,"scope":"object"}`,
  `{"kind":"depth","limit":3}`, `{"kind":"ratio","limit":1000}`, `{"kind":"allocation","limit":8388608}`.
- **Recording.** `record` accounts work that was already done and is never refused, so a
  stopped job still says what it used. Parts of a millisecond add up over files.
- **Worker permits.** The pool has as many threads as the job's worker count. A worker holds a
  permit while it processes one file or one duplicate read. Permits can be lowered and raised
  during a job, never below one: running files finish, nothing is left out, only the speed
  changes. `manual` mode never changes them, so nothing waits. The walker needs no permit: the
  bounded queue holds it back when workers wait.
- **Usage** (`Usage`, JSON object with one field per counter plus `elapsed_ms` and
  `max_depth`) is the accounting of the job. The report object `resources` holds the separate
  time quantities, `cpu_ms` null if it could not be read, and `wait_reasons`
  (`GOVERNOR_WAIT`, `ADMISSION_DEFERRED`) if the job had to wait.
- **Clock.** Every time limit reads the clock of the governor, which tests replace by one
  that moves only when told.
- [core] one object budget per scanned file and per duplicate read; bytes read, re-read and
  hole bytes, processing time, governor wait and the CPU time of the job. Not charged yet:
  `seek_ops`, `io_wait_ms`, `match_work` (the matcher keeps its own budget), and the decoder
  counters. Scan record and metrics from `Usage`: [accounting].

## 7. Cancellation, stop reasons, abrupt termination and recovery

- **One stop path.** The job's existing `CancelToken` carries every stop. `StopReason`
  extends it in place: codes below `0x10000` are the caller's own codes (the CLI stores
  the signal number, unchanged), governor stops use the codes above it.

  | `StopReason` | Code | Job gap |
  |---|---|---|
  | `Caller(code)` (signal or caller code) | the code | interruption record (as today) |
  | `Deadline` | `0x10001` | `deadline` |
  | `MemoryAbort` | `0x10002` | `resource_termination/memory_abort` |
  | `PauseBound` | `0x10003` | `resource_termination/pause_bound` |
  | `DiskFloor` | `0x10004` | `resource_termination/disk_floor` |

  `request_stop` records the first governor reason and never replaces an earlier one; an
  operator signal always overwrites (it is never hidden). Readers, walker, workers and
  adapters observe only this token. A stopped job is never complete: files not reached
  are not scanned, its result is never "clean", and a file that was not fully checked is never cached.
- **Orderly release (RAII).** Object budgets settle on drop, also while unwinding from a
  contained adapter failure; the file gets the explicit reason `adapter_error`, never
  clean, and work done before the failure stays accounted.
- **Abrupt termination.** Destructors do not run on `SIGKILL`, abort or power loss. The
  contract therefore never depends on them for safety:
  - *reservations* are `flock`s, released by the kernel when the process ends;
  - *ledgers* are rebuilt from live reservations; dead entries are removed by the next
    reader; rebuilding can only lower concurrency;
  - *job records*: the existing liveness binding (boot id, pid and process start time of
    the job's process) proves a `running` record stale; recovery marks it `interrupted`,
    never `complete`, and withdraws any report it published;
  - *temporary data*: staged reports and staging directories use hidden names inside
    application directories and are settled or removed by the next stateful run, as
    today; new temporary data must follow the same rule (unique name, rename to publish,
    removal by the next run);
  - *incomplete persistence*: nothing a job wrote before its completion transaction is
    counted as a completed job; results committed in batches before a crash are reused
    only under the existing evidence-validity rules (identity and fingerprints).
  A recovered job is never reported as complete.
- **Job deadline.** There is no timer. Every stop poll (walker, worker, hash in progress,
  content rules, duplicate read) compares the clock with the deadline; the first one after it records
  `StopReason::Deadline` in the token, and only the token stops the work (architecture check
  STOP-001). The scan then ends as after a signal: a file in progress stops at the next block of its
  hash (`hash_incomplete`) or of its content rules (`content_incomplete`), only a YARA scan that has
  started runs on, for at most its timeout; the result is DETECTED or INCOMPLETE, `complete: false`, `interrupted.reason` is
  `deadline`, the partial report is kept, the record says `interrupted` and nothing is cached.
  A scan that had already started its last file when the time passed cut nothing off and may
  still end as complete.
- [core] `StopReason` on the token (`request_stop`, `stop_reason`) with the job deadline; budgets
  refuse work after a stop; RAII settlement. The governor's own stops (`MemoryAbort`, `PauseBound`, `DiskFloor`): [adaptive mode]. The existing
  recovery is unchanged.

## 8. Telemetry

`TelemetrySource` (one method, `sample() → Sample`). Sources: `KernelTelemetry` (the
running kernel: read-only and unprivileged; every file is read with a byte cap; nothing
on scanned storage is touched and nothing is sent anywhere), `NoTelemetry` (nothing
sampled; used by `manual`) and `FakeTelemetry` (scripted samples for tests). [telemetry] all
three. The sampling loop and the controller that uses the samples: [adaptive mode].

### 8.1 Value states

Every value is a `Reading`, in exactly one state:

| State | Meaning | Examples |
|---|---|---|
| KNOWN(value) | read and valid | |
| UNLIMITED | the kernel states that no limit applies (limits only) | `max`; a CPU quota of `-1`; the v1 page-counter maximum; a controller not enabled at a cgroup level, or not attached to the process |
| UNKNOWN | no value can be determined now, without an error | a cgroup level that is not visible (own directory missing; ancestors above a cgroup namespace root); the first sample of an interval; a watched disk or export not present now |
| UNSUPPORTED | the kernel or layout does not provide the value | no PSI (file absent, or `EOPNOTSUPP` when disabled at boot); no `MemAvailable`; `memory.high` on a v1 memory controller; no swap accounting; no cgroups; a network filesystem without per-operation statistics |
| ERROR | the source exists but cannot be read or parsed | permission; oversized; malformed; a limit file missing although its controller is enabled; counters going backwards |

Rules:

1. **Unknown is never unlimited.** Only UNLIMITED removes a bound. UNKNOWN, UNSUPPORTED
   and ERROR never count as "no limit" and never raise capacity.
2. **Combining.** Of two limits that both apply, the smaller known one binds; a missing
   one makes the result missing even if the other is known (`Reading::min_limit`).
   Derived values (sums, rates, group values) keep the worst state. Severity: ERROR, then
   UNKNOWN, then UNSUPPORTED.
3. **Presence.** A probe tests whether a kernel file exists only in a way that reports
   an error as ERROR, never as "absent" (`reading::presence`). Enforced by the
   architecture check (TEL-001, TEL-002).
4. **Sufficiency** (`Sample::required`, `missing`, `missing_detail`, `sufficient`). The
   adaptive presets require: online CPUs, affinity and CPU quota; host CPU, memory and
   I/O pressure; total and available memory; the cgroup memory hard limit, throttling
   threshold and headroom; the process's own I/O. Each must be KNOWN or UNLIMITED; the
   throttling threshold may also be UNSUPPORTED where the memory controller is v1, which
   has no such threshold. Anything else is missing: the governor uses the conservative
   fallback (§2) and records `TELEMETRY_UNAVAILABLE`, naming each missing value with its
   state (for example `memory_max=error`). The other values are carried for the
   controller and for reports and do not make a sample insufficient. A per-domain value
   (disk, group, endpoint) that is not KNOWN makes that domain use the conservative
   fallback.
5. **Capacity** (`memory_capacity`, `cpu_capacity`). A capacity is a measured upper bound
   only when every input is usable: memory is the smallest of available memory, the
   cgroup headroom and the administrator ceiling, before the safety reserve (§11); CPU is
   the smallest of online CPUs, affinity and quota. Otherwise the result is the fallback
   with `TELEMETRY_UNAVAILABLE`. A missing input never gives more capacity than a known
   one.
6. **Validity.** A sample records when it was taken (`taken_at_ms`, monotonic) and the
   interval to the previous one (`interval_ms`); `Sample::is_fresh` rejects a sample that
   is too old for a decision.
7. **Kernel versions.** A host-level CPU pressure file without a `full` line (kernels
   before 5.13) maps to `full` = 0, which matches what kernels from 6.0 on report for
   host-level CPU `full`. A cgroup CPU pressure file without `full` gives `full`
   UNSUPPORTED. Memory or I/O pressure without `full` is ERROR.

### 8.2 The sample

| Group | Values | Kernel source |
|---|---|---|
| data quality | `taken_at_ms`, `interval_ms`; each value's state | — |
| CPU | `online`, `affinity`, `quota_millicpus` (effective: smallest over the cgroup chain); pressure, host and own cgroup | `/sys/devices/system/cpu/online`, `Cpus_allowed_list` in `/proc/self/status`, cgroup `cpu.max` or `cpu.cfs_*`, PSI |
| memory | `total`, `available`; cgroup `current`, `max` (hard limit) and `high` (throttling threshold), kept apart; `headroom` (smallest `max − current` over the chain); pressure, host and own cgroup | `/proc/meminfo`, cgroup, PSI |
| swap | `total`, `free`, `used`; cgroup `current`, `max`; `pages_in_per_s`, `pages_out_per_s`. Stalls on swap-in are part of memory pressure; the kernel has no separate swap pressure | `/proc/meminfo`, `/proc/vmstat`, cgroup v2 |
| I/O | pressure, host and own cgroup; bytes the process read from storage; bytes its cgroup read | PSI, `/proc/self/io`, cgroup `io.stat` |
| cgroups | `version` (v1, v2, hybrid); the hierarchy holding the memory controller; effective limits as above | `/proc/self/cgroup` |
| storage, per physical disk and per group (derived, §4.1) | `inflight`, `latency`, `read_bytes_per_s`, `write_bytes_per_s`, `utilisation_permille`; device class as a prior | `/proc/diskstats`, sysfs |
| network storage, per endpoint | filesystem family (NFS, SMB, other); `latency`, `operations`, `retransmissions`, `timeouts` (availability: major timeouts mean the server stopped answering) | `/proc/self/mountstats` for NFS; SMB and other families UNSUPPORTED |

- Every pressure value carries `some` and `full`, each with the 10, 60 and 300 second
  averages (hundredths of a percent) and the cumulative total (microseconds).
- **Latency** has two distinct known values: `idle` (nothing completed in the interval,
  a measurement) and the mean per completed request or operation. Without a previous
  sample it is UNKNOWN; when counters went backwards it is ERROR; when a member disk or
  the export is not present now it is UNKNOWN. "No completions" is never the same as
  "unavailable".
- Keys are opaque (`blk-…`, `pool-…`, `net-<hash>`), never paths or server names.

## 9. Result stream and durable detections

- Results stream from the workers to the report and the database through a **bounded
  channel with backpressure**: a full channel slows the workers; it never drops a
  result. The whole job's results are not held in memory.
- **Incremental persistence:** reusable rows (cache, inventory) are written in bounded
  batches during the job; detection records are durable within a bounded interval and
  are never delayed by the governor.
- **A finding is never dropped silently.** If a detection cannot be persisted, the job
  fails visibly (failed job record and operational failure), and the detection is still
  delivered on the job's output with its exit status.
- [result stream]. During a scan, cache rows and findings are written in batches; only the files that the report names, and
  short records for comparisons (§11), stay in memory until the end.

## 10. Feed downloads

Download concurrency and rate are policy-driven and resource-aware. Inputs: available
resources (network and staging disk I/O, memory), provider restrictions and rate limits,
and administrator settings (`download_concurrency`, `download_rate_bytes_per_s`
ceilings). One concurrent download is only the conservative initial value. Class
`acquisition` (decided on 2026-12-22). Admission of acquisition jobs: [admission]; concurrency
and rate control: [adaptive mode]. There is no network acquisition code in this release.

## 11. Memory

Memory has a fixed part G (the signature generation, loaded whole or refused) and an
elastic part (worker buffers, queues, batches, adapter working sets). The operating budget
B moves between a floor F (G plus one worker) and a dynamic ceiling C (the smallest of
cgroup headroom, host headroom after a safety reserve, and the administrator ceiling A).
F above the static capacity gives INSUFFICIENT_RESOURCES; F above the current C gives
DEFERRED `memory`; in-run shortage pauses and, at the abort threshold, stops with
`MemoryAbort`. Signature coverage is never reduced to fit. `limits.memory_budget_mib = 0`
means "no administrator ceiling", never "unbounded". C uses the telemetry of §8 under the
rules of §8.1: a cgroup limit that cannot be read never counts as "no limit". [adaptive mode], with
the in-run control. Today two checks against `memory_budget_mib` exist: at activation the rules
alone, and before a scan (`scanjob::memory_need`) G plus 12 MiB for the write batches, the
SQLite page cache and the walk and, for each worker, 1 MiB for its queues, two times `max_body_size` (body and normalised
view) and the working set of the PHP analysis. A scan that
does not fit is refused, exit 3 (256 MiB is the engineering target, 768 MiB an
optional value). Not part of the sum: the files that the report
names, and the record of every file (about 250 bytes) that `--duplicates` and the CMS checks keep.

## 12. Decisions

Every material decision is a `Decision` `{seq, at_ms, code, domain, control, from, to}`
kept in a ring of the 256 most recent (`DecisionRing`); older ones are dropped and
counted. The ring feeds progress output, the report and resource events. Controls:
`workers`, `read_rate`, `inflight_reads`, `metadata_rate`, `sqlite_batch`,
`compile_concurrency`, `admitted_readers`, `memory_budget`, `download_concurrency`,
`download_rate`, `paused`. `manual` makes no decisions. [core] types and ring; producing
decisions and exporting them to progress, report and resource events: [adaptive mode].

## 13. Versioning and compatibility

- Additive changes (a new preset, class, kind, counter, reason code, control) are
  compatible; the enums are `non_exhaustive` where callers may match on them.
- Report and schema changes are additive only (schema minor). Report schema 0.7 adds
  `resources`, `interrupted.reason` and three per-file reasons. Exit codes keep their meaning.

## 14. Open items

| Item | Status |
|---|---|
| Seek and re-read budgets (values, per analyser and per job) | open; counted (`seek_ops`, `bytes_reread`), no limit yet |
| Per-file reason for an exhausted limit: one reason with detail vs. several reasons | proposed: one reason `adapter_budget` with detail |
| Placeholder values (reserve, weights, thresholds, fallback values, initial scheduling, stall backstop) | to be set by measurement [adaptive mode] |

Decided on 2026-12-22 and no longer open: initial nice value and I/O class per preset
(§2); `stalled_timeout` replaces `throttled_timeout`, and governor wait has its own
reason `GOVERNOR_WAIT` (§6); the YARA-X timeout is a wall-clock limit, never CPU time
(§6); class `acquisition` for feed downloads, feed import and the database check in
`maintenance` (§3); the value states and the sample model (§8); accounting per physical
disk for overlapping pools (§4.1); the shared unknown storage group (§4.1).

## 15. Implementation status

| Contract item | This release | Owning change for the rest |
|---|---|---|
| `GovernorHandle`, `Preset`, `Ceilings`, fallback | `manual` only; adaptive presets refused explicitly; initial scheduling values per preset | adaptive controller, configuration keys, applying and adapting scheduling: [adaptive mode] |
| `JobClass`, `JobKind` | types, mapping; scan job = `reader` | per-command use and admission: [admission] |
| `Admission`, `Coordination` | outcome types; `none` and `exclusive` coordination of scans, lease, bounded wait, `slot`, `scope_overlap` and `disk` | shared ledgers, waiting order: [admission]; `memory`, `pressure`: [adaptive mode] |
| `DiskBudgets` (§4.1) | per-disk accounts, derived group budget | ledgers: [admission]; capacity values: [adaptive mode] |
| `LimitPolicy` | built from configuration; drives the scan's limits and cache fingerprint; time limit of the scan; `stall_timeout_s` enforced, none set | stall backstop value: [adaptive mode]; decoder limits enforced by the common reader: [common reader] |
| `JobBudget`, `ObjectBudget`, `Usage` | the engine runs under them: worker permits, stop polls, accounting; report object `resources` | read-rate shares: [adaptive mode]; scan record and metrics from `Usage`: [accounting] |
| `CancelToken` + `StopReason` | typed stop reasons, job deadline | governor stops: [adaptive mode] |
| `ReasonCode`, `Decision`, ring | types | producing and exporting decisions: [adaptive mode] |
| `TelemetrySource`, `Sample` (§8) | trait, `KernelTelemetry`, `NoTelemetry`, `FakeTelemetry`; every value with an explicit state; sufficiency and conservative capacity | sampling loop and use by the controller: [adaptive mode] |
| Result stream, durable detections | — | bounded channel, incremental persistence: [result stream] |
