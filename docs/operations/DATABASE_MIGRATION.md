<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# iMVScan: State Database Upgrades, Backups and Recovery

See also: [exit codes](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/exit-codes.md), [monitoring](MONITORING.md).

The state database (`<state dir>/state.sqlite`, for example `/var/lib/imvscan/db/state.sqlite`)
has a schema version (`imvscan db info`: `schema_version`). A newer iMVScan release may use a
newer schema.

## 1. Automatic migration

An older schema is migrated **automatically**:

- by the first **writing** command that opens it, normally the next `imvscan scan`, which prints
  `state database migrated from schema vA to vB; backup of the previous database: <path>` on
  stderr; or
- by `imvscan db migrate`. The package scripts run `imvscan db migrate --if-needed` for the
  system database (see section 4).

**Read-only** commands (`report health`, `status`, `doctor`, `metrics show|publish`, `db info`)
never migrate. Until migration, `report health` shows `state_database` as WARN
`MIGRATION_PENDING` and skips the database checks. `status --json` and `report health --json`
carry a `migration` object, and the metrics carry `imvscan_state_migration_pending 1`. `db info`
refuses with "migration pending" (exit 3).

The migration routine does the following, in order. Each step is all-or-nothing.

1. It waits up to `--lock-timeout` (default 30 s; 30 s for automatic migration) for running scan
   jobs. If one still runs, it refuses (exit 3) and nothing is changed.
2. It checks for free space in the state directory: at least twice the database size plus
   1 MiB. If there is not enough, it stops (exit 4) and nothing is changed.
3. It takes a backup next to the database using SQLite's `VACUUM INTO`. This is a consistent
   copy that includes committed write-ahead-log data, never a file copy. The backup has mode
   0600 and is opened and checked (`quick_check`, schema version) before the migration starts.
4. It migrates in **one transaction**. After every step, that step's data invariants are checked
   inside the transaction. Before COMMIT it checks:
   - the schema version;
   - `foreign_key_check` and `quick_check`;
   - that every scan record keeps its id, status, timestamps and totals;
   - that cache records, counters and earlier audit records are unchanged;
   - that exactly one `db_migrate` audit record, naming the backup, was added.

   Any failure rolls the transaction back: the database stays at its old schema and the backup
   is kept (exit 4, and the message names the backup). If the process crashes before COMMIT, the
   original database is left intact and the next run migrates it again.
5. It records the outcome in the status file and applies the retention policy.

A schema is **never downgraded**. A database with a newer schema than the binary is refused
(exit 3) without any change.

## 2. Backups: name, location, retention

| Item | Value |
|---|---|
| Location | the database's own directory |
| Name | `state.sqlite.v<SOURCE_SCHEMA>-<YYYYMMDDTHHMMSS>Z.bak` (UTC); if the name exists, a counter follows the `Z` |
| Mode | 0600, owned by the user that ran the migration |
| Content | a complete SQLite database at schema `<SOURCE_SCHEMA>` |
| Retention | the newest **5** migration backups of this database (by name timestamp) are kept; older ones are removed after a successful migration. Other files are never removed |
| Size | each backup is about the size of the database; the free-space check covers the new backup and the migration |

No backup is taken when the database is absent or already current. That path only reads the
schema version and writes nothing.

## 3. Status file

`state.sqlite.migration.json` sits next to the database and is written atomically after every
migration attempt that was not a refusal:

```json
{
  "state": "MIGRATED | MIGRATION_FAILED",
  "from": 3,
  "to": 4,
  "at": "2026-12-20T10:00:00.000Z",
  "engine_version": "0.x.y",
  "backup": "/var/lib/imvscan/db/state.sqlite.v3-20261220T100000Z.bak | null",
  "reason": "why it failed | null"
}
```

Read-only commands combine the status file with the schema version. If the database is still at
the schema `from` and the last attempt failed, the state is `MIGRATION_FAILED`; otherwise it is
`MIGRATION_PENDING`. `MIGRATION_FAILED` appears in the following places:

- `report health` and `doctor` as FAIL (exit 3), with the reason and the backup: scanning is
  blocked until the cause is fixed, so health never reports it as healthy (a pending migration
  is a WARN, because the next writing command performs it);
- `status`;
- the metric `imvscan_state_migration_failed 1`.

A later successful migration replaces the record with `MIGRATED`. This makes a failure visible
even when the package manager reported success.

## 4. Package scripts: `imvscan db migrate --if-needed`

| Exit | Meaning | Database |
|---|---|---|
| 0 | migrated (JSON `migrated: true`, `from`, `to`, `backup`), or nothing to do (`migrated: false`, `reason`: `already current` or `no state database`) | migrated, or untouched |
| 3 | refused: newer schema than this binary, damaged or foreign file, a database on a network file system, or a scan job still running after `--lock-timeout` | unchanged |
| 4 | the migration failed and was rolled back (free space, backup, step or validation failure); stderr names the kept backup; the status file records `MIGRATION_FAILED` | unchanged (old schema) |

`imvscan db migrate --plan` shows beforehand, as JSON, what a migration would do now: the steps, the rows of each table, the free and
the needed space, the name of the backup, and in `blocked_by` what stands in its way (running scans, too little space, missing
write permission, a newer database). It writes, creates and locks nothing. Exit 0: ready, or nothing to do; 3: blocked. The
migration checks everything again itself.

The JSON result is on stdout. Messages are on stderr, prefixed `imvscan:`, or
`imvscan: OPERATIONAL FAILURE:` for exit 4.

## 5. Recovery: going back to an older release

An older binary refuses a newer schema. It cannot know about backups made by newer releases, so
**restoring the database alone does not bring back the older binary**, and downgrading the
package first is not possible: the older package refuses the newer database and nothing changes. A rollback
needs both, in this order. The test `packaging/tests/lifecycle.sh` takes the bold step names and the
commands from this list and runs them in the order written here.

1. **Stop scans.** Stop the scans that you scheduled yourself, for example in cron, and the timers (`systemctl disable --now imvscan-update.timer imvscan-maintenance.timer`),
   and wait for any running `imvscan`.
2. **Find the backup.** Find the backup that matches the **older** release's schema. It is the `backup` path in
   `state.sqlite.migration.json` (the migration from that schema), or the newest
   `state.sqlite.v<OLD>-*Z.bak` in the state directory. A binary that refuses a newer schema
   names the newest matching backup it finds, and so does a package that refuses it.
3. **Restore the backup.** Run no command of the newer version that writes from here on, because it would migrate again:

   ```
   cd /var/lib/imvscan/db
   mv state.sqlite state.sqlite.newer-$(date -u +%Y%m%dT%H%M%SZ)
   rm -f state.sqlite-wal state.sqlite-shm
   cp --preserve=mode,ownership state.sqlite.v<OLD>-<TS>Z.bak state.sqlite
   ```

4. **Install the older package.** Use the package manager, for example `dnf downgrade ./imvscan-<OLD VERSION>.x86_64.rpm`
   or `apt-get install --allow-downgrades ./imvscan_<OLD VERSION>_amd64.deb`. 0.2.0 and older have no update timer.
5. **Verify** with `imvscan db info` (`schema_version` = the older schema) and `imvscan db check`,
   then re-enable scans.

Scans recorded after the migration are not in the backup. Their reports remain in the reports
directory.
