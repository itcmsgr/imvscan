<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# iMVScan — Monitoring Guide

All metrics with their labels: [metric reference](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/metrics.md), in the packages
`/usr/share/doc/imvscan/reference/metrics.md`.

iMVScan has **no metrics daemon and no HTTP endpoint**. The process that commits a record (scan
completion or failure, signature compile/activate/rollback, `db check --record`, `metrics publish`)
rebuilds one snapshot from the canonical records and writes it atomically:

| File (`/var/lib/imvscan/metrics/`, portable: `<root>/var/lib/imvscan/metrics/`) | Consumer |
|---|---|
| `imvscan.prom` | Prometheus text format 0.0.4, for the node_exporter **textfile collector** |
| `snapshot.json` | Same snapshot as JSON (Zabbix, scripts) |
| `.publish-state.json` | Published high-water mark and stale-skip record (diagnostics only) |
| `.lock` | Publication lock (held only around the compare-and-write) |

`imvscan metrics show [--format prometheus|openmetrics|json]` renders the current state on
demand without writing; `imvscan metrics validate` checks the registry, the published file and
the strict OpenMetrics rendering.

---

## 1. Textfile collector setup (Prometheus)

> iMVScan installs neither node_exporter nor Prometheus.

1. **Directory and permissions.** node_exporter runs as its own user and must read
   `imvscan.prom`. Files are written `0640`, so give the directory the exporter's group and the
   setgid bit, so every new file inherits that group:

   ```sh
   install -d -m 2750 -o root -g node_exporter /var/lib/imvscan/metrics
   ```

   The directory above, `/var/lib/imvscan`, belongs to root and has mode `0750`, so the exporter cannot pass through it. Give
   it the group of the exporter and mode `0710`. The exporter can then pass through, but not list the directory:

   ```sh
   chgrp node_exporter /var/lib/imvscan
   chmod 0710 /var/lib/imvscan
   ```

   Write the files, then check that the exporter can read them:

   ```sh
   imvscan metrics publish
   sudo -u node_exporter head -n 1 /var/lib/imvscan/metrics/imvscan.prom
   ```

   Use the user and the group of your own exporter in all these commands.

   This group and these modes differ from those of the package, and that is intended. An upgrade, a reinstallation, and a
   removal followed by a new installation leave them as they are. The package then prints a note for each of the two directories, for
   example `note: /var/lib/imvscan has mode 710 (manifest: 0750); left unchanged`. We tested this in containers with Debian 12
   and Rocky Linux 9, with a user `node_exporter` that read the files. **Not tested:** SELinux in enforcing mode with the real
   node_exporter or the real Zabbix agent.

   The state database (`/var/lib/imvscan/db`, `0700`) stays private; the exporter never needs it.

2. **Point the collector at it.**

   ```sh
   node_exporter --collector.textfile.directory=/var/lib/imvscan/metrics
   ```

   If the collector already serves another directory, either give iMVScan's directory to a
   collector that accepts several directories (check your node_exporter version), or symlink
   `imvscan.prom` into the existing directory (the exporter must be able to traverse `/var/lib/imvscan` and
   `/var/lib/imvscan/metrics`). Only `*.prom` files are read: the temporary files
   (`.imvscan.prom.tmp-<pid>`), `snapshot.json`, `.lock` and `.publish-state.json` are ignored.

3. **Atomicity.** Every file is replaced by write-to-temporary + fsync + rename, so the collector
   never sees a partial file. Publication never moves backwards: a snapshot built from an older
   database state than the one already published is skipped and counted in
   `.publish-state.json` (`skipped_stale`, `last_skipped`).

4. **Check it.** `curl -s localhost:9100/metrics | grep '^imvscan_'`, and
   `node_textfile_scrape_error` must be `0`.

### Staleness and freshness

The textfile collector re-exposes the file at every scrape, however old it is. Staleness must
therefore be judged from the **content**:

- `imvscan_metrics_snapshot_timestamp_seconds`: when this snapshot was built. It changes only
  when a record changes, or when `imvscan metrics publish` runs. It is not a heartbeat.
- `imvscan_last_scan_timestamp_seconds`: when the last scan completed. This is the main freshness
  signal. Alert if it is older than your scan interval plus a margin (26 h for daily scans).
- `imvscan_signatures_generation_timestamp_seconds`: when the rules were last compiled on this server, not how old the rules are. Compiling old
  rules again makes it new. For the age of the included rules see `included_rules` in `imvscan status --json`.
- A time that iMVScan cannot read has **no sample**; it is never 0. An alert that only compares the age stays silent then, so also
  test for the missing sample, as the example alerts do (`absent(...)`, `unless`).
- `node_textfile_mtime_seconds{file=~".*imvscan.prom"}`: the file's modification time (collector side).

A scan that cannot begin, for example because of a configuration error before the job record
exists, a schema migration that was refused or failed, or no active generation, leaves **no record and publishes
nothing**. Only "no recent scan" catches it, for example
`imvscan maintenance run --expect-scan-within 26` (see [Hosting guide](HOSTING_GUIDE.md#be-told-when-a-scan-fails)). To keep the snapshot timestamp useful as a liveness
hint, run `imvscan metrics publish` after each scan in your own scan job, for example in cron. iMVScan schedules no scan; the
timers in the package start none either. The command is cheap and read-only towards the database.

### Counter resets

Counters (`*_total`) come from the state database's monotonic `counters` table. They survive
restarts and retention. They reset **only** if the database is re-initialised (deleted and
recreated). Then `imvscan_state_database_created_timestamp_seconds` changes. Prometheus
`rate()`/`increase()` already handle the reset. Alert on the change itself if you want to know
(`ImvscanCountersReset` in the example rules).

## 2. Metric reference

The authoritative list is the in-code registry (`src/metrics/mod.rs`, `REGISTRY`). The
generated reference is **[docs/reference/metrics.md](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/metrics.md)**. Key semantics
for alerting:

| Question | Metric | Notes |
|---|---|---|
| Did the scanner do its job? (operational) | `imvscan_scan_jobs_total{outcome="completed\|interrupted\|failed"}`, `imvscan_last_scan_job_failed`, `imvscan_last_scan_complete` | `failed`: configuration/internal error after the job began (exit 3/4); `interrupted`: the scan ended before every file was reached: stopped by a signal, by its time limit or because the server was short of resources (counted at once), or killed or lost with the power (counted when the next job finds it) |
| What did it find? (security) | `imvscan_scans_completed_total{result="clean\|detected\|suspicious\|test_file\|incomplete"}`, `imvscan_last_scan_files_detected`, `imvscan_last_scan_files_suspicious`, `imvscan_files_detected_total`, `imvscan_files_suspicious_total`, `imvscan_last_scan_files_other_findings`, `imvscan_files_other_findings_total`, `imvscan_findings_total`, `imvscan_interrupted_detections_total` | A finding is a **security finding**, never a service failure. `clean` means only: no malware rule matched, nothing suspicious, no file incomplete. `suspicious`: no malware rule matched, strong finding of the PHP analysis. `test_file`: only the EICAR test file was found. `other_findings`: files with matches that are not malware (possibly unwanted program, vulnerable version, spam); they change no result and no exit code, but look at them. `imvscan_last_scan_files_suspicious` and `imvscan_last_scan_files_other_findings` are absent, not 0, when the number is not known |
| Is the export fresh? | `imvscan_metrics_snapshot_timestamp_seconds`, `imvscan_last_scan_timestamp_seconds` | See above |
| Were counters reset? | `imvscan_state_database_created_timestamp_seconds` | Changes only on re-initialisation |

If the findings of scans that ended early cannot be read, `imvscan_last_scan_files_detected` and `imvscan_last_scan_files_suspicious` have no sample instead
of 0. `imvscan status --json` then names it in `not_known`, like every other answer that is missing there. Its exit code stays 0.

`imvscan_last_scan_complete` is 1 only when the most recent finished job completed with no file
incomplete. A DETECTED scan with incomplete files is 0: verdict and coverage are independent.

**Rule: file coverage is never derived from the verdict.** Every place that shows or counts a
recorded scan takes its file coverage from the number of incomplete files and from whether the
scan was interrupted, never from the result being "not INCOMPLETE". The values are COMPLETE,
PARTIAL and UNKNOWN (not recorded, never shown as complete). It applies to:

- `imvscan_last_scan_complete` and `imvscan_last_successful_scan_timestamp_seconds` (the latter
  is the last completed scan, whatever it found, with no file incomplete; it is absent until
  there is one);
- `report health` and `doctor` (`last_completed_scan`);
- `file_coverage` in the JSON of `status`, `stats`, `report latest`, `report detections`,
  `report coverage` and in the `summary` of the scan report, and the matching human output.

**Rules that were not executed.** Received rules that are unsupported or invalid do not change
the exit code. The `Result` line of the human report always names their number and formats, and
the line says "complete coverage of the stored bytes" only when every received rule is active or suppressed on
purpose. In JSON: `rule_coverage` and `summary.rules_not_executed`.

**Signatures of a scan.** The report lists each provider in the generation it used with the
imported snapshot (`revision`), the import time and the number of rules active of received
(`signatures`, since report schema 0.5). A value that is not recorded is `null` in JSON and
`unknown` in the human report. Administrator rules have no revision. `version` and
`version_date` (since 0.6) are the upstream revision of rules that are part of the package; for
imported rules they are null, because the import does not record the provider's version number.

**Providers that may not be used.** If the active generation has rules of a provider that is expired, disabled, revoked or no
longer authorized, scans leave them out and end with exit code 2, or 1 with a detected or suspicious file. `report health` and `doctor` fail
(`provider_eligibility`), and `imvscan_signatures_active{provider}` is 0 in the next snapshot. The same holds for a commercial
provider that is switched on and was left out by a compile, except that it then has no such metric. The snapshot changes with the next
scan or `imvscan metrics publish`, not at the hour of the expiry. `provider_eligibility` only warns for old rules, for permitted
use after the end, for a recorded licence end within 30 days, and for a commercial provider that is switched on
without rules. `provider_data_deletion` and `clock` are warnings. So is `provider_updates`: the last update of a provider failed, or none
succeeded for 7 days; `imvscan feeds status` shows why. Rules and next
steps: [Signature providers](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md).

**Reading a report.** The plain summary, the fields of a detected file and the comparison with
the previous scan are described in [REPORTS.md](REPORTS.md).

**Incomplete versus not unpacked.** A file is *incomplete* (coverage PARTIAL, scan result
INCOMPLETE, exit 2) only when a failure or truncation stopped its inspection, for example
unreadable, changed during the scan, size limit, work budget or an unfinished hash. A
recognised container whose members were not unpacked (gzip, zip, xz, bzip2, zstd, 7z, rar,
tar, ar including static libraries, cpio, deb and rpm packages, ELF files with compressed
sections, reported as `elf-compressed-sections`, and since 0.3.0 `pdf`, `ole2` for old Office files, `woff` and `woff2`) is a separate category. Its coverage is
NOT_UNPACKED and the reason `container_not_unpacked` names the format. Its outer bytes were fully scanned, and it does not
change the result or the exit code. PHP archives (phar) and RTF files are not in this category: they
are not counted, see [Limits](DETECTION_RULES.md#limits). Every Linux system has thousands of these, such as
compressed man pages, documentation, kernel modules and firmware. On one measured Ubuntu host
about one in six files under /usr was in this category (before PDF files, old Office files and fonts were counted). The first scan with 0.3.0
shows a higher number than the scans before. So:

- **do not alert on the presence** of not-unpacked containers;
- **alert on a change in the count** between comparable scans of the same scope, for example
  a jump in `detection_coverage.containers_not_unpacked` in the scan report, or in the
  `containers_not_unpacked` line of `imvscan report health`. A sudden rise in one
  directory is what deserves a look.

The count and the formats are in the report's `detection_coverage` block, with up to 100
paths. With `--all`, `files` also lists each container with coverage NOT_UNPACKED. The
metrics carry the count as `imvscan_last_scan_files_not_unpacked` and
`imvscan_files_not_unpacked_total`.

### Incomplete reasons: alert on change, not on exit 2

Exit code 2 (INCOMPLETE) is the truth: some bytes were not scanned. On a real system it can be
routine and stable, for example a scan of /usr where a few dozen files exceed the body-size
limit (`size_limit`) and one file is unreadable (`permission_denied`): every such scan exits 2
although nothing changed. The exit codes are 0 nothing found, 1 detected or suspicious, 2 incomplete,
3 configuration/usage, 4 operational, and 5 only with `--fail-on-change`. Monitoring should instead look at **which reasons** left
files incomplete and **whether that changed**.

Files over the size limit (`scan.max_body_size`, 8 MiB by default) are common in system directories, where programs and
libraries are larger than web files. A higher limit checks more of them and needs more memory, because each scan
worker holds one whole file. Measured on one Ubuntu server: `/usr`, 168,533 files, 2 workers, all files read again:

| Limit | Files over the limit | Highest memory use |
|---|---|---|
| 8388608 (8 MiB, default) | 89 | 70 MiB |
| 67108864 (64 MiB) | 13 | 181 MiB |
| 268435456 (256 MiB) | 4 | 514 MiB |

Use the higher limit only for the scan that needs it: `imvscan scan --format human --max-body-size 67108864 /usr`. The
largest value is 1073741824 (1 GiB). Files above the limit stay in the report as not fully checked.

### Memory limit of a scan

`limits.memory_budget_mib` is the memory, in MiB, that a scan may need; 0, the default, means no limit. It is checked before
the scan starts, against what the settings can need: the loaded rules, 12 MiB for results on their way to the state database, and
for every worker two times the size limit (one whole file and its normalised copy) plus 1 MiB for its queue and 4 MiB for the
PHP analysis. If that is more than the budget, the scan is refused
with exit code 3, and the message names `limits.memory_budget_mib`, `scan.max_body_size` and the other ways out. iMVScan never
leaves out rules, files or an analysis to fit the budget. `imvscan doctor` checks the same sum. Without a budget it warns when the sum is
more than 256 MiB; the scan still runs. Setting a budget that is large enough ends the warning.

New rules that need more memory than the budget are not activated: the older rules stay in use. An update of a provider then fails with the
reason. After a new package a scan says it on stderr and its exit code does not change, so read stderr, or raise the budget.

**Memory limit of the system.** With and without a budget, a scan compares the same sum with the memory limit of its own cgroup, for example
`MemoryMax=` of a systemd unit or the limit of a container. If the sum is larger, the scan is refused with exit code 3 before it loads the
rules, because the kernel could kill it in the middle. Raise that limit, or use fewer workers or a smaller size limit. If less memory is
free on the server than the sum, or the limit cannot be read, there is only a warning. What other programs in the same
cgroup use is not taken into account. `imvscan doctor` shows the same as `memory_limit`, for its own cgroup: a systemd unit can have
another limit.

If the kernel kills a scan because memory ran out while it still loads the rules, that scan leaves no message and no record. The exit code
shows it: 137 in a shell, and `oom-kill` as the result of a systemd unit. `imvscan maintenance run --expect-scan-within HOURS` also says
when no scan has completed in that time. A scan that is killed later leaves a record, and the next scan or `imvscan maintenance run` reports it.

- **256 MiB is the design target** for the default settings with the bundled rules. They can need about 110 MiB with two
  workers (106 MiB in a test; the exact figure depends on the server and is in the message of a refused scan). The scan of `/usr` above used 70 MiB, and with eight workers 119 MiB of the about 235 MiB that they can need.
- **768 MiB is an optional value** for a server that checks larger files or uses more rules: with the bundled rules it allows, for
  example, five workers with a size limit of 64 MiB. With 256 MiB the same limit allows one worker.

Files without a finding take no memory that lasts, so their number does not matter. Two things are not in the sum, because the
number of files is not known before the scan: the files that the report names (with `--all`, every file), and a short record of
every file with `--duplicates` or a CMS check. Allow about 400 bytes for each file with `--duplicates` and 200 with `--cms-integrity`, more with
long paths; both together need no more than `--duplicates` alone. With one small rule the whole scan used:

| Files | Normal | `--duplicates` | `--cms-integrity` |
|---|---|---|---|
| 100,000, measured with small files | 16 MiB | 51 MiB | 34 MiB |
| 1,000,000, measured with files that have a size and no content | 16 MiB | 328 MiB | 183 MiB |

The rules come on top. The state database takes about 450 bytes on the disk for each file.

The reasons are a fixed set: `size_limit`, `changed_during_scan`, `permission_denied`
(unreadable), `io_error`, `yara_timeout`, `match_budget`, `hash_incomplete`,
`sparse_hole_budget`, `deadline_reached`, `stalled_timeout`, `adapter_budget`, `yara_error`, `content_incomplete`, `php_analysis_incomplete`. A file with several reasons counts under each. Not-unpacked
containers and policy exclusions are not incomplete and are not in this set. An interrupted
scan, also one that reached its time limit, is a job outcome (`imvscan_scan_jobs_total{outcome="interrupted"}`), not a
file reason. A deferred scan never started: it has no scan record and no metric. It ends with exit code 2 and its message, and
`imvscan status`, `imvscan doctor` and the next report name it until a later scan has covered the same directories.

- Scan report: `counts.incomplete_by_reason` (every reason, zeros included; since report schema 0.4)
  and the `Incomplete :` line of the human summary.
- Metrics: `imvscan_last_scan_files_incomplete_by_reason{reason}`,
  `imvscan_files_incomplete_by_reason_total{reason}` and
  `imvscan_last_scan_incomplete_increase{reason}` (see below).
- `imvscan report health`: the `incomplete_reasons` check and, with `--json`, the
  `incomplete` object (`by_reason`, `baseline`: `PREVIOUS_SCAN` or `NO_BASELINE`,
  `previous_scan_id`, `previous_by_reason`, `increases`). The check level `info` is never a
  problem and does not change the overall health status.

**Previous comparable scan.** The latest completed scan is compared with the most recent earlier
*completed* scan that has the **same roots** (as a set, after resolution) and the **same scan
policy**. The scan policy is recorded with each completed scan and holds every option that
decides what can be left incomplete: body-size limit, YARA timeout, mount crossing, sparse-hole
budget, the analysis profile and whether the PHP analysis was switched off. The worker count, cache use and the signature generation are
not part of it, so a daily signature update does not reset the baseline. Interrupted and failed
jobs are never a baseline. Records written before state schema v4 carry no per-reason counts
and are never a baseline.

Health and the `imvscan_last_scan_incomplete_increase` gauge apply the same rule:

| Situation | `report health` | `..._incomplete_increase{reason}` |
|---|---|---|
| A reason's count is the same or lower than in the previous comparable scan | `ok`, with the counts | 0 |
| A reason appears that the previous comparable scan did not have | `warn` (new reason) | its count |
| A reason's count increased | `warn` (old -> new) | the increase |
| No previous comparable scan (first scan of these roots, or the scan policy changed) | `info`, reason `NO_BASELINE` (JSON `incomplete.baseline`); the counts become the baseline | 0; `imvscan_last_scan_incomplete_baseline` is 0 |

Alert examples (also in the example rules file):

```yaml
# A reason is new or grew against the previous scan of the same roots and policy.
- alert: ImvscanIncompleteReasonIncreased
  expr: imvscan_last_scan_incomplete_increase > 0
  labels: { severity: warning, category: operational }

# Unreadable or I/O-failing files grew (more urgent than a size-limit increase).
- alert: ImvscanUnreadableFilesIncreased
  expr: imvscan_last_scan_incomplete_increase{reason=~"permission_denied|io_error"} > 0
  labels: { severity: critical, category: operational }

# Optional, informational: the latest scan has no comparable baseline yet (first scan of these
# roots, or the scan policy changed), so increases cannot be judged.
- alert: ImvscanIncompleteNoBaseline
  expr: imvscan_last_scan_incomplete_baseline == 0 and imvscan_last_scan_files_incomplete > 0
  labels: { severity: info, category: operational }

# Cumulative view: files left incomplete per reason over a day, from the monotonic counters.
- record: imvscan:files_incomplete_by_reason:increase1d
  expr: increase(imvscan_files_incomplete_by_reason_total[1d])
```

When several scan targets share one state database (different roots or policies scanned in
turn), the `imvscan_last_scan_*` gauges describe whichever completed last; the increase gauge
still compares like with like.

Labels are bounded: `result` (5 values), `outcome` (3 values), `reason` (the incomplete
reasons above), `provider` (feed-registry ids). They never contain paths, hashes, scan ids or
rule names.

### `report health`: bounded by default

`imvscan report health` (and `doctor`) is cheap and read-only by default, so it can run from a
monitoring agent every few minutes. Its cost does not grow with the rule set or the database:
it checks configuration and application-path trust, opens the state database read-only, reads
the last scan records (including the incomplete-reason comparison), checks the active
generation from its manifest and one `lstat` per source file (presence, regular file, recorded
size, not modified after the manifest, not group/world-writable), reads the compile-lock state
passively from `/proc/locks`, and the age of the metrics snapshot. It does **not** re-hash the
generation's source files or run an integrity scan of the database, and says so: the
`verification` object (`mode: "bounded"`, `generation_digests_verified: false`,
`database_integrity_checked: false`) and the `Verify :` line. A same-size change that keeps the
modification time is only found by a full verification. So `signature_generation` and `state_database` have the level `info` here, not `ok`;
this changes neither `status` nor the exit code.

**What could not be decided** is in `completeness`, in the JSON of `report health` and `doctor`: `complete` is `false` if a check had nothing to look at or
its values do not tell, and `undecided` names each one with the reason, for example no scan yet, a database that cannot be read, or a scan
that is recorded as running but cannot be verified. For people it is the line `Not decided`. It changes neither `status` nor the exit code: a
failure is shown as a failure, also when other checks are undecided. What only a full verification looks at is in `verification`, not here.

**Before the first scan** `report health` ends with exit code 3 if no rules are prepared (portable archive), and with **0 and `WARN`** if the rules
are prepared, as after the installation of a package. So a server that was never scanned can end with 0. `doctor` ends with 0 in both cases, because
nothing is broken. For findings watch `security_status` in `report health --json`: it is `findings` also when a scan ended early and a later scan of
another directory found nothing. The JSON of `status` and `report latest` shows the latest scans only. An alert for "no recent scan" needs its own rule: the metric `imvscan_last_scan_timestamp_seconds` is absent before the first
completed scan and old when scans stop, and in `imvscan status --json` the field `last_completed_scan` is `null` or has `completed_at`.

`imvscan report health --full-verify` adds the full verification (every generation source
re-hashed against its manifest, as `imvscan signatures verify`, and SQLite `quick_check`). Its
cost grows with the rule set and the database: run it rarely (for example daily, or
after a signature update), not from a frequent monitoring probe. With `--record` the result is written into the scan history: which
generation, when, and which checks failed. `imvscan status` and `report health` then show it with its age, as
`full_verification` and `verification.last_full` in the JSON. Without `--record` a full check changes nothing. A record says nothing
about rules that became active later, and the output says so. A full check waits up to 10 minutes for a running scan; then it ends
with exit code 2 and has no result.

## 3. Example alert rules

[`prometheus-alerts.example.yml`](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/prometheus-alerts.example.yml) is an example, not in the packages.
Validate it with `promtool check rules`. It contains two separate groups:

- **imvscan-operational** (`category="operational"`, severity warning/critical/info): no scan in
  26 h, never scanned, last job failed, failed jobs increase, interrupted increase, incomplete
  reason new or increased, unreadable files increased, incomplete coverage (info), database integrity, snapshot stale, export missing, signature generation older than
  7 days, counters reset.
- **imvscan-security** (`category="security"`, `severity="security"`): detections increase, suspicious scans increase.
  Route it to the security team with its own receiver. It is not an outage page.

## 4. Grafana

[`grafana-dashboard.example.json`](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/grafana-dashboard.example.json) is an **example dashboard
skeleton, not shipped** and not maintained as a product artefact. It has two rows: operational
health (last scan age, last job failed, coverage, database integrity, jobs by outcome,
duration/memory, cache reuse, signature generation) and security findings (files detected,
scans by result). Import it and select the Prometheus data source.

## 5. Zabbix integration (design only, nothing shipped)

There is no Zabbix template in the repository yet. The design:

**Option A (recommended): read the published file with Zabbix agent 2.**

- Master item `vfs.file.contents[/var/lib/imvscan/metrics/snapshot.json]`, type Zabbix agent
  (active), interval 5m, text. The agent user needs read access: do the same setup as in
  section 1 (`install`, `chgrp`, `chmod`), with the group of the agent.
- Dependent items with JSONPath preprocessing, for example:
  - `imvscan.last_job_failed`: `$.families[?(@.name=='imvscan_last_scan_job_failed')].samples[0].value.first()`
  - `imvscan.last_scan_ts`: `$.families[?(@.name=='imvscan_last_scan_timestamp_seconds')].samples[0].value.first()`
  - `imvscan.detected_total`: `$.families[?(@.name=='imvscan_scans_completed_total')].samples[?(@.labels.result=='detected')].value.first()`
  - `imvscan.snapshot_ts`, `imvscan.integrity_ok`, `imvscan.jobs_failed_total`, `imvscan.jobs_interrupted_total`, `imvscan.generation_ts`.
- Alternative master item: `vfs.file.contents[.../imvscan.prom]` with the **Prometheus pattern**
  preprocessing step per metric (same data, text format).
- Triggers mirror the Prometheus rules. For example `now() - last(/host/imvscan.last_scan_ts) > 26h`
  (operational, Warning), `last(/host/imvscan.last_job_failed)=1` (operational, High), and
  `change(/host/imvscan.detected_total)>0` (**security**, with its own severity and tag
  `category:security` so actions route it to the security team).
- Low-level discovery over `provider` labels (`imvscan_signatures_active`) is possible, but the
  values are few and bounded.

**Option B: `UserParameter` running the CLI.**
`UserParameter=imvscan.metrics,/usr/bin/imvscan metrics show --format json`. The command is
read-only, opens the database read-only and never creates state. It needs read access to the
state database (`0700`, owned by the scanning user). The Zabbix agent user normally lacks that
access, and granting it widens access to scan records. Use B only where the agent runs as the
scanning user. Otherwise prefer A, which reads only the exported snapshot.

Both options follow the iMVScan rules: no daemon, no listening socket and no additional
writer.

## 6. State database schema upgrades

The state database is migrated **automatically**: the first writing command
after an upgrade (normally the next scan) migrates an older schema, after a consistent backup
next to the database (`state.sqlite.v<OLD>-<UTC>Z.bak`, mode 0600; the newest 5 are kept). The
package scripts run `imvscan db migrate --if-needed` for the system database. Until it is
migrated, read-only commands do not migrate it: `report health` shows `state_database` as WARN
("migration pending") and skips the database checks; other read-only commands refuse with the
same message (exit 3). A refused or failed migration publishes nothing: alert on "no recent
scan" as above. The scan's stderr names the backup after an automatic migration.

Rollback after an upgrade is a restore of the backup whose name carries the older schema version **and
then** a package downgrade, in this order: the older package refuses a newer database. See
[DATABASE_MIGRATION.md](DATABASE_MIGRATION.md) for the backup names, the status file
`state.sqlite.migration.json`, the `db migrate --if-needed` exit codes and the recovery procedure. `report health` shows a failed migration as FAIL `MIGRATION_FAILED` (exit 3) with its reason
and backup, and a pending one as WARN `MIGRATION_PENDING`; alert on `imvscan_state_migration_failed == 1` (critical) and on
`imvscan_state_migration_pending == 1` for longer than a scan interval (warning).
