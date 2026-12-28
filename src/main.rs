// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: imvscan CLI: the single clap command tree, command dispatch and exit-code mapping
// Implements: ADR-043, ADR-036, ADR-036a, ADR-011, ADR-021
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="output,app-state"
//
// Assisted-by: Claude Code (Anthropic) — CLI implementation, command-status table and regression tests
// Assisted-by: Claude Code (Anthropic) — read-only db check with opt-in recording
// Assisted-by: Claude Code (Anthropic) — SIGINT/SIGTERM cancellation handlers
// Assisted-by: Claude Code (Anthropic) — escaped human output and closed-pipe exit mapping
// Assisted-by: Claude Code (Anthropic) — db migrate --if-needed command and migration-tolerant metrics command
// Assisted-by: Claude Code (Anthropic) — summary, providers and rules not executed in the human report
// Assisted-by: Claude Code (Anthropic) — duplicate section of the human report
// Assisted-by: Claude Code (Anthropic) — plain summary and detected-file blocks in the human report
// =============================================================================
//! `imvscan` CLI — the single command authority (ADR-043).
//!
//! The clap tree below is the only definition of commands and options. Help text,
//! `help --all`, `help --json`, shell completion and man pages derive from it, and
//! `COMMAND_STATUS` declares the implementation status of every command path
//! (checked against the tree by `help --json` and by tests).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};

use imvscan::config::{self, CliOverrides, Config, Loaded};
use imvscan::feeds::{self, Registry};
use imvscan::generation::{self, eligibility};
use imvscan::governor::{JobKind, heavy};
use imvscan::intel::baseline::Wanted;
use imvscan::intel::duplicates::{DuplicateReport, Options, PathName};
use imvscan::platform::disk;
use imvscan::platform::failure;
use imvscan::platform::paths::{Mode, Paths};
use imvscan::platform::{StopReason, peak_rss_bytes, rfc3339_utc};
use imvscan::reporting::{self, EXIT_CONFIG, EXIT_INCOMPLETE, EXIT_INTERNAL, REPORT_SCHEMA_VERSION, ScanReport, build_info, rule_summary};
use imvscan::scanjob;
use imvscan::signatures::load_dir;
use imvscan::state::Db;
use imvscan::state::baseline::Baseline;

mod baseline_cmd;
mod cli_docs;
mod cli_schemas;
mod credits;
mod output;
mod report_cmd;
mod status_views;

use output::{errln, outln};

#[derive(Parser)]
#[command(
    name = "imvscan",
    version,
    about = "iMVScan — Intelligent Malware & Virus Scanner (preview, read-only, report-only)",
    disable_help_subcommand = true
)]
struct Cli {
    /// Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT).
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,
    /// User mode: XDG directories.
    #[arg(long, global = true)]
    user: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    Json,
    Human,
}

/// The report format of a scan: the one asked for; else readable text only where a person reads
/// it (a terminal). A pipe, a file and `--output` get JSON, on which scripts rely.
fn report_format(asked: Option<Format>, to_file: bool, terminal: bool) -> Format {
    asked.unwrap_or(if terminal && !to_file { Format::Human } else { Format::Json })
}

/// Output of a command that prints a list: the rule of `scan`, so a pipe gets JSON as before.
#[derive(clap::Args, Clone, Copy)]
struct ListFormat {
    /// Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format.
    #[arg(long, value_enum)]
    format: Option<Format>,
    /// The same as --format json.
    #[arg(long, conflicts_with = "format")]
    json: bool,
}

impl ListFormat {
    fn human(self) -> bool {
        let asked = if self.json { Some(Format::Json) } else { self.format };
        report_format(asked, false, output::stdout_is_terminal()) == Format::Human
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum MetricsFormat {
    Prometheus,
    Openmetrics,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
}

/// Comparison of WordPress, Joomla, Drupal and PrestaShop with their releases.
#[derive(clap::Args)]
struct CmsArgs {
    /// Also compare WordPress, Joomla, Drupal and PrestaShop with this official release (repeatable; nothing is downloaded).
    ///
    /// PATH is a directory with the unpacked official release, or a checksum list as md5sum or
    /// sha256sum writes it, with the lines "# application: NAME" and "# version: VERSION", or the
    /// XML list that PrestaShop publishes. The report says which files of the program are VERIFIED (equal to this reference, which does not
    /// mean harmless), MODIFIED, MISSING, UNEXPECTED or UNVERIFIABLE, and names
    /// PHP files in places where the application has none of its own. It never changes the result or
    /// the exit code.
    /// A reference that does not exist, cannot be read or is damaged, that group or others can write,
    /// that has links in it, or that belongs to the owner of a scanned path, unless that is root, stops
    /// the command before the scan starts (exit code 3).
    #[arg(long, value_name = "PATH")]
    cms_reference: Vec<PathBuf>,
    /// Also list WordPress, Joomla, Drupal and PrestaShop with their PHP files outside the program, and WordPress plugins and themes.
    ///
    /// Without a reference every one of them is UNVERIFIABLE: nothing can be said about its files.
    /// --cms-reference includes this list. It never changes the result or the exit code.
    #[arg(long)]
    cms_integrity: bool,
    /// Also compare WordPress plugins and themes with the references in this directory (nothing is downloaded).
    ///
    /// It has "plugins/NAME/VERSION.json", the checksum list as WordPress.org publishes it, and
    /// "plugins/NAME/VERSION/" and "themes/NAME/VERSION/", the unpacked packages. It includes
    /// --cms-integrity. A directory that group or others can write, that has links in it, or that
    /// belongs to the owner of a scanned path, unless that is root, stops the command before the scan
    /// starts (exit code 3).
    #[arg(long, value_name = "DIR")]
    cms_store: Option<PathBuf>,
}

/// Comparison with a local integrity baseline.
#[derive(clap::Args)]
struct BaselineArgs {
    /// Scan the directory of this local baseline and also report what is new, missing or different since it was made.
    ///
    /// A baseline is made with `imvscan baseline create NAME DIR`. It shows the state of that time and can contain malware from
    /// before: a file that is equal to it is scanned like any other. Every file is read. A difference is no detection and
    /// does not change the exit code. If an object cannot be compared, for example because a mount is missing, the
    /// result is INCOMPLETE (exit 2) unless there are files to review. A baseline that does not exist or whose seal does not match
    /// stops the command before the scan starts (exit code 3).
    #[arg(long, value_name = "NAME", conflicts_with_all = ["paths", "rules"])]
    baseline: Option<String>,
    /// With --baseline: exit 5 instead of 0 if an object is new, missing or different.
    #[arg(long, requires = "baseline")]
    fail_on_change: bool,
    /// The name of a new baseline: `baseline create` is a scan with this.
    #[arg(skip)]
    create: Option<String>,
}

// One value per process: the size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Version and build information.
    Version {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
        /// Also show what the program was built from; UNKNOWN: the build did not record it.
        #[arg(long, conflicts_with = "json")]
        verbose: bool,
    },
    /// Help for one command, all commands (--all), or the machine-readable command tree (--json).
    Help {
        /// Print the full help of every command.
        #[arg(long)]
        all: bool,
        /// Command tree with options and implementation status (JSON).
        #[arg(long)]
        json: bool,
        /// Command path, e.g. `report show`.
        command: Vec<String>,
    },
    /// Print a shell completion script (generated from the command tree).
    Completion {
        /// Target shell.
        shell: Shell,
    },
    /// Scan files and directories (read-only, report-only: nothing is modified, moved or deleted).
    ///
    /// SIGINT or SIGTERM interrupts the scan cleanly: no new file is started, a file in progress can be cut
    /// off and is then reported as not fully checked, and the partial result is reported (`complete: false`, `interrupted`) with exit 1
    /// if anything was detected or is suspicious, otherwise 2 (never a clean 0). A stateful scan also keeps the
    /// partial report (`reports/<scan_id>.partial.json`) and records the job as interrupted.
    /// The time limit --max-duration ends a scan in the same way.
    /// Further signals are absorbed while it stops; SIGKILL leaves a stale record that the next
    /// scan recovers as interrupted.
    Scan {
        /// Development: load signature files from this directory (provider `local`) instead of
        /// the active generation. Stateless: no record, no cache, no persisted report.
        #[arg(long, value_name = "DIR", conflicts_with = "generation")]
        rules: Option<PathBuf>,
        /// Pin the scan to this generation id instead of `current`.
        #[arg(long, value_name = "ID")]
        generation: Option<String>,
        /// Read every file again and store the new results (the cache stays on). Files over the size limit are still not examined in full.
        #[arg(long)]
        full: bool,
        /// Do not use the incremental cache at all.
        #[arg(long, conflicts_with = "full")]
        no_cache: bool,
        /// Worker threads (config: scan.workers).
        #[arg(long, value_name = "N")]
        workers: Option<usize>,
        /// Bounded body buffer in bytes (config: scan.max_body_size). Larger files: hashes only, partial coverage.
        #[arg(long, value_name = "BYTES")]
        max_body_size: Option<usize>,
        /// Per-file YARA-X timeout in seconds (config: scan.yara_timeout_s).
        #[arg(long, value_name = "SECONDS")]
        yara_timeout: Option<u64>,
        /// Descend into other mounted filesystems, never into pseudo filesystems such as proc or sysfs, nor into network filesystems
        /// such as NFS or SMB: name their directory to scan them (config: scan.cross_mounts).
        #[arg(long)]
        cross_mounts: bool,
        /// Sparse-file hole budget base in bytes, or `unlimited` to disable the budget
        /// (config: scan.sparse_hole_base). Hole zeros hashed per file are bounded by
        /// base + factor x data bytes read; a file over it is PARTIAL hash_incomplete. Applies only
        /// where the filesystem reports holes (SEEK_DATA); elsewhere holes are read like data.
        #[arg(long, value_name = "BYTES|unlimited")]
        sparse_hole_base: Option<config::ByteLimit>,
        /// Sparse-file hole budget: hole bytes allowed per data byte read (config: scan.sparse_hole_factor).
        #[arg(long, value_name = "N")]
        sparse_hole_factor: Option<u64>,
        /// Stop the scan this many seconds after its start; 0 = no limit (config: scan.max_duration_s).
        ///
        /// A file in progress can be cut off and is then reported as not fully checked; a YARA scan that has started may run
        /// up to its own time limit, so the scan can end a little later. The result is DETECTED, SUSPICIOUS
        /// or INCOMPLETE, never clean, and the partial result is reported as for an interrupted scan. If all files are scanned
        /// and only the comparison with a CMS reference is stopped, the result of the scan stays and that part says "incomplete".
        #[arg(long, value_name = "SECONDS")]
        max_duration: Option<u64>,
        /// Only one scan runs at a time (config: limits.coordination, default "exclusive"). Wait up to
        /// this many seconds for the running scan to end, and with governor.preset "auto" for a server that is too loaded. Without it the scan is deferred at once: exit 2, no report; `imvscan status` names it.
        #[arg(long, value_name = "SECONDS", default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=3600))]
        wait_admission: u64,
        #[command(flatten)]
        cms: Box<CmsArgs>,
        #[command(flatten)]
        baseline: BaselineArgs,
        /// Also report exact duplicate files (report only: nothing is deleted, moved or linked).
        ///
        /// Files of equal size are compared by SHA-256 in the same scan; files the scan did not
        /// read completely are read when another file could equal them. Hardlinks are one copy.
        /// Duplicates never change the exit code; if a size group could not be decided, the
        /// result is INCOMPLETE (exit 2) unless a rule matched.
        #[arg(long)]
        duplicates: bool,
        /// Smallest file size to compare with --duplicates [default: 1]. Empty files are never duplicates.
        #[arg(long, value_name = "BYTES", requires = "duplicates", value_parser = clap::value_parser!(u64).range(1..))]
        duplicates_min_size: Option<u64>,
        /// Also report files that are unusual by their place or name, such as PHP code in an upload directory.
        ///
        /// Observations are listed apart from the detections and never change the result or the exit
        /// code. They come from the bytes that the scan reads anyway; files reused from the
        /// incremental cache are not read and are counted as not examined (use --full to include them).
        #[arg(long)]
        observations: bool,
        /// Do not analyse PHP code: suspicious files are then not looked for.
        ///
        /// By default the scan also follows data through the code of PHP files, without executing it. A
        /// file in which request data, decoded data or remote content is run as code is SUSPICIOUS (exit
        /// code 1), also when no rule matched; so is one that includes code from a ZIP archive or by an
        /// encoded path. Without the analysis the report says that this check did
        /// not run and that the number of suspicious files is not known.
        #[arg(long)]
        no_php_analysis: bool,
        /// Accepted for scripts written for a preview of this version; the analysis is on by default. Hidden on purpose, so it is
        /// not in cli.md either: it is only the counterpart of --no-php-analysis and does nothing.
        #[arg(long, hide = true, conflicts_with = "no_php_analysis")]
        php_analysis: bool,
        /// Include NO_MATCH and SKIPPED files and not-unpacked containers in the report (otherwise counted only).
        #[arg(long)]
        all: bool,
        /// Report format on stdout or in the --output file. Without it: human on a terminal,
        /// json in a pipe, in a file and with --output. Scripts should name the format.
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Write the report to this file (atomically) instead of stdout.
        ///
        /// Only the owner and the group can read a new file (mode 0640). An existing file is replaced and gets no more
        /// permissions than it had. A symbolic link or a device is refused before the scan starts (exit code 3).
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Paths to scan (default: config scan.roots).
        ///
        /// Symlinks in a given path are resolved once, with or without a trailing slash, and the
        /// report keeps both forms; symlinks below it are never followed. A looping symlink is an
        /// error for that path. A path that does not exist is named; the other paths are scanned and the scan is
        /// INCOMPLETE. If none of the paths exists, no scan starts (exit code 3).
        paths: Vec<PathBuf>,
    },
    /// Local integrity baselines: what a directory was like at one time, to see later what changed.
    ///
    /// A baseline is made only by `create` and compared only with `imvscan scan --baseline NAME`. It is never made, replaced
    /// or trusted automatically, and no scanned file is changed.
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCmd,
    },
    /// Persisted scan reports (all derived from the canonical scan report).
    Report {
        #[command(subcommand)]
        cmd: report_cmd::ReportCmd,
    },
    /// Work between scans: names scans that failed, were killed or did not start, and removes old records.
    Maintenance {
        #[command(subcommand)]
        cmd: MaintenanceCmd,
    },
    /// Statistics over recorded scans and cumulative counters.
    Stats {
        /// Only scans started in the last N days.
        #[arg(long, value_name = "N", default_value_t = 30)]
        days: u32,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// The installation at a glance: scanner, rules, health, last scan and next step.
    ///
    /// The state of the installation does not depend on what the last scan found. "Not checked" and "Not performed" mean what
    /// they say: this command reads records and verifies no content.
    Status {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Check the installation and environment (exit 0: no check failed; 3: a check failed).
    ///
    /// The last lines give the state and the next step. READY: everything is in place. INITIALIZATION REQUIRED: nothing
    /// is broken, the first scan has not run yet and prepares what is missing (exit 0). WARNING: scans
    /// work, but something needs attention (exit 0). FAILURE: something is damaged or missing (exit 3).
    ///
    /// Strictly read-only: nothing is created or written. Directory writability is checked
    /// from metadata and access rights (no write probe); a missing directory is reported.
    Doctor {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Test the scanner itself with harmless test files (exit 0: passed).
    ///
    /// Runs a real scan with a few test rules on test files in a private temporary directory: hash, literal and
    /// YARA match, the EICAR test file, files that must not match, the report and the exit codes. Then it loads
    /// the installed rules and says whether they are active. It reads none of your files, needs no network and
    /// writes nothing to the scan history, cache, reports or metrics. A passed test proves that the scanner
    /// works; it says nothing about malware on this server.
    /// Exit 0: passed (also when the first scan still has to prepare the installed rules); 2: interrupted;
    /// 3: no temporary directory, or the installed rules cannot be used; 4: a step of the scanner failed.
    Selftest {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// The people and free projects whose work helped iMVScan.
    Credits,
    /// Show resolved application paths (JSON).
    Paths,
    /// Configuration (layered, strict, versioned).
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Operational state database.
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Metrics snapshot (Single Metrics Authority).
    Metrics {
        #[command(subcommand)]
        cmd: MetricsCmd,
    },
    /// Feed registry (provider definitions, authorization, local import).
    Feeds {
        #[command(subcommand)]
        cmd: FeedsCmd,
    },
    /// Signature generations.
    Signatures {
        #[command(subcommand)]
        cmd: SigCmd,
    },
    /// Signature import diagnostics.
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Licence and entitlement information.
    License {
        #[command(subcommand)]
        cmd: LicenseCmd,
    },
    /// Build tooling: print one generated documentation artifact (man page, completion, reference, schema).
    #[command(name = "__generate", hide = true)]
    Generate {
        /// List the artifact paths (relative to docs/), one per line.
        #[arg(long, conflicts_with = "artifact")]
        list: bool,
        /// Artifact path as printed by --list, e.g. `man/imvscan.1`.
        artifact: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate the configuration layers (JSON; exit 0: valid; 3: invalid).
    Validate,
    /// Effective configuration with the origin of every key (JSON).
    Show,
    /// Configuration schema reference (JSON).
    Schema,
}

#[derive(Subcommand)]
enum DbCmd {
    /// Schema version, size and record counts (JSON).
    Info,
    /// Integrity check of the state database (JSON; exit 0: ok; 2: not finished, for example because a scan was running; 3: problems found).
    ///
    /// Read-only: the database, its write-ahead log and shared-memory index are not modified.
    Check {
        /// Also record the result in the state database (audit) and publish the metrics
        /// snapshot (`imvscan_database_integrity_ok`). Writes; never done for a damaged file.
        #[arg(long)]
        record: bool,
    },
    /// Migrate an older database schema to the current version (JSON).
    ///
    /// Migration is automatic: the first writing command (e.g. `scan`) that opens an older
    /// database migrates it. This command is the explicit maintenance and recovery path, and
    /// the entry point for package scripts (`--if-needed`). It waits for running scan jobs
    /// (up to --lock-timeout), checks free space, writes a consistent backup next to the
    /// database (`state.sqlite.v<OLD>-<UTC>Z.bak`, mode 0600; the newest 5 are kept),
    /// migrates in one transaction and validates the result (schema version, quick_check,
    /// row counts) before committing. Exit 0: migrated, or nothing to do (with --if-needed
    /// also when no database exists); 3: refused, database unchanged (newer schema than this
    /// build, damaged or foreign file, or still in use after --lock-timeout); 4: the
    /// migration failed and was rolled back, database unchanged, the message names the kept
    /// backup. Rollback after an upgrade, in this order: stop scans and the timer; move
    /// `state.sqlite` away and delete `state.sqlite-wal` and `state.sqlite-shm`; copy the
    /// matching backup to `state.sqlite`; install the older package. It refuses a newer
    /// database, so the backup comes first. Between the last two steps run no command of the
    /// newer version that writes: it would migrate again.
    Migrate {
        /// Non-interactive and idempotent (package scripts): exit 0 without any change when no
        /// state database exists or it is already current.
        #[arg(long)]
        if_needed: bool,
        /// Seconds to wait for running scan jobs before refusing (exit 3).
        #[arg(long, value_name = "SECONDS", default_value_t = 30)]
        lock_timeout: u64,
        /// Only show what a migration would do now and what stands in its way: steps, rows, running scans, free
        /// space, name of the backup. Nothing is written or locked. Exit 0: ready, or nothing to do; 3: blocked.
        #[arg(long, conflicts_with_all = ["if_needed", "lock_timeout"])]
        plan: bool,
    },
}

#[derive(Subcommand)]
enum MetricsCmd {
    /// Render the snapshot from the authoritative records.
    Show {
        /// Output format.
        #[arg(long, value_enum, default_value_t = MetricsFormat::Prometheus)]
        format: MetricsFormat,
    },
    /// Rebuild and publish the snapshot files atomically (JSON).
    Publish,
    /// Validate the metric registry and the published Prometheus file (JSON; exit 3 on errors).
    Validate {
        /// Prometheus text file to validate (default: the published imvscan.prom).
        file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum FeedsCmd {
    /// Show what arrived from each provider and what is in use.
    ///
    /// To download or import new files, and to set up a provider: imvscan-update(1). `imvscan` itself uses no network.
    Status {
        /// Show everything about this provider.
        provider: Option<String>,
        #[command(flatten)]
        out: ListFormat,
    },
    /// List the signature providers: those in use first, then the others.
    ///
    /// The JSON form has every detail: technical compatibility and authorization status. No form shows a credential.
    List {
        #[command(flatten)]
        out: ListFormat,
    },
    /// Import signature files placed by the administrator as an immutable snapshot (JSON).
    ///
    /// With little free space (limits.disk_defer_percent) the import does not start: exit 2, nothing is changed.
    Import {
        /// Provider id (see `feeds list`); the provider must be eligible.
        provider: String,
        /// Directory holding the signature files to import.
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum SigCmd {
    /// Compile a new generation from eligible providers and local rules (JSON).
    Compile {
        /// Publish the generation without activating it.
        #[arg(long)]
        no_activate: bool,
        /// Do nothing (exit 0) when the active generation already has the current provider snapshots (package scripts).
        #[arg(long, conflicts_with = "no_activate")]
        if_needed: bool,
    },
    /// Activate (pin) an existing generation after verification and the memory-budget check (JSON).
    Activate {
        /// Generation id (see `signatures status`).
        id: String,
    },
    /// Roll back to the newest earlier generation that verifies (JSON).
    Rollback,
    /// Verify a generation's digests (JSON).
    Verify {
        /// Generation id (default: the active generation).
        id: Option<String>,
    },
    /// The active rules: number, age and providers, and the generations that are kept.
    Status {
        #[command(flatten)]
        out: ListFormat,
    },
    /// Generation history with coverage summary (JSON).
    History,
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Parse and compile a rules directory and print the coverage report (JSON; exit 2 if not reconciled).
    Coverage {
        /// Directory of signature files.
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum MaintenanceCmd {
    /// One run, for a timer or cron. It starts no scan and reads none of your files.
    ///
    /// It settles the records of scans whose process is gone, names every new failure once on stderr, removes records and reports
    /// older than state.retention_days or beyond state.max_reports (at most once a day; the newest completed scan stays), and
    /// publishes the metrics. A scan that is running is not disturbed. The cause of a killed scan is not known here.
    ///
    /// Exit 0: no new failure; 2: another maintenance run is active, nothing was done; 3: a new failure, a scan is expected but the
    /// scan history is switched off, or the state database is missing or needs a migration; 4: the state database cannot be used, or
    /// a step did not work.
    Run {
        /// Also name it when no scan has completed for so many hours. iMVScan does not know when your scans start.
        #[arg(long, value_name = "HOURS", value_parser = clap::value_parser!(u32).range(1..=8760))]
        expect_scan_within: Option<u32>,
    },
}

fn maintenance(p: &Paths, cfg: &config::Config, within: Option<u32>) -> i32 {
    use imvscan::maintenance::{End, Line, run};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    // Notes go to stdout, so that cron sends a mail only for failures.
    let end = run(p, cfg, within, now, &mut |l| match l {
        Line::Warning(t) => errln!("imvscan: WARNING: {}", plain(t)),
        Line::Note(t) => outln!("{}", plain(t)),
    });
    match end {
        Ok(End::Nothing(why)) => {
            outln!("Nothing to maintain: {why}");
            0
        }
        Ok(End::Busy) => {
            errln!("imvscan: maintenance DEFERRED: another maintenance run is active. Nothing was done");
            EXIT_INCOMPLETE
        }
        Ok(End::Done(d)) => {
            let removed = match d.removed {
                Some(n) => format!("Reports removed by retention: {n}"),
                None => "Retention was not due".into(),
            };
            let failures =
                if d.failures == 0 { "no new failure".into() } else { format!("{} new failure(s), see the messages", d.failures) };
            outln!("Maintenance finished: {failures}. {removed}");
            for e in &d.broken {
                operational_failure(e);
            }
            match (d.broken.is_empty(), d.failures) {
                (false, _) => EXIT_INTERNAL,
                (true, 0) => 0,
                (true, _) => EXIT_CONFIG,
            }
        }
        Err(e) if e.prerequisite => config_error(e),
        Err(e) => operational_failure(format!("maintenance could not use the state database: {e}. Failed scans may be unreported")),
    }
}

#[derive(Subcommand)]
enum BaselineCmd {
    /// Scan a directory and record its files, directories and links as a new baseline.
    ///
    /// The exit code is that of the scan; 4 if the baseline could not be written and there is no file to review. Files that
    /// are detected are part of the baseline and are named in it. A scan that is stopped leaves no baseline. A name that is
    /// in use is refused (exit code 3): a baseline is never replaced.
    Create {
        /// Name of the new baseline: letters, digits, `.`, `_` and `-`.
        name: String,
        /// The directory, for example of one site.
        directory: PathBuf,
        /// Descend into other mounted filesystems, except network filesystems; use the same for the comparison (config: scan.cross_mounts).
        #[arg(long)]
        cross_mounts: bool,
        /// Report format, as for `imvscan scan`.
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Write the report to this file, as for `imvscan scan`.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// List the baselines. Seals are not checked here.
    List {
        #[command(flatten)]
        out: ListFormat,
    },
    /// Show one baseline and check its seal (exit 3: it does not match or there is no such baseline).
    Show {
        name: String,
        #[command(flatten)]
        out: ListFormat,
    },
    /// Delete one baseline, also a damaged one. Nothing else is deleted.
    Delete { name: String },
}

/// `baseline create` as the scan that it is, with the defaults of `scan`.
fn create_as_scan(cmd: Cmd) -> Cmd {
    let Cmd::Baseline { cmd: BaselineCmd::Create { name, directory, cross_mounts: mounts, format: form, output: file } } = cmd else {
        return cmd;
    };
    let mut scan = Cli::parse_from(["imvscan".as_ref(), "scan".as_ref(), "--".as_ref(), directory.as_os_str()]).cmd;
    if let Cmd::Scan { baseline, cross_mounts, format, output, .. } = &mut scan {
        baseline.create = Some(name);
        (*cross_mounts, *format, *output) = (mounts, form, file);
    }
    scan
}

#[derive(Subcommand)]
enum LicenseCmd {
    /// Product licence, signature-provider licence status and entitlements (JSON).
    Show,
}

/// Implementation status of every command path (ADR-043).
/// `planned` commands are not in the tree; they are listed so help --json is complete.
const COMMAND_STATUS: &[(&str, &str, &str)] = &[
    ("version", "implemented", "P2"),
    ("help", "implemented", "P2"),
    ("completion", "implemented", "P2"),
    ("scan", "implemented", "P0/P2"),
    ("baseline create", "implemented", "v0.3.0"),
    ("baseline list", "implemented", "v0.3.0"),
    ("baseline show", "implemented", "v0.3.0"),
    ("baseline delete", "implemented", "v0.3.0"),
    ("report latest", "implemented", "P2"),
    ("report compare", "implemented", "v0.2.0"),
    ("report html", "implemented", "v0.2.0"),
    ("report list", "implemented", "P2"),
    ("report show", "implemented", "P2"),
    ("report detections", "implemented", "P2"),
    ("report coverage", "implemented", "P2"),
    ("report performance", "implemented", "P2"),
    ("report feeds", "implemented", "P2"),
    ("report health", "implemented", "P2"),
    ("maintenance run", "implemented", "v0.3.0"),
    ("stats", "implemented", "P2"),
    ("status", "implemented", "P2"),
    ("doctor", "partial", "P2 (environment and state checks; install checks P4)"),
    ("selftest", "implemented", "v0.3.0"),
    ("credits", "implemented", "v0.3.0"),
    ("paths", "implemented", "P1"),
    ("config validate", "implemented", "P2"),
    ("config show", "implemented", "P2"),
    ("config schema", "implemented", "P2"),
    ("db info", "implemented", "P2"),
    ("db check", "implemented", "P2"),
    ("db migrate", "implemented", "P2"),
    ("metrics show", "implemented", "P2"),
    ("metrics publish", "implemented", "P2"),
    ("metrics validate", "implemented", "P2"),
    ("feeds list", "implemented", "P1"),
    ("feeds status", "implemented", "P1"),
    ("feeds import", "implemented", "P1"),
    ("signatures compile", "implemented", "P1"),
    ("signatures activate", "implemented", "P1/P2"),
    ("signatures rollback", "implemented", "P2"),
    ("signatures verify", "implemented", "P1"),
    ("signatures status", "implemented", "P1"),
    ("signatures history", "implemented", "P2"),
    ("rules coverage", "implemented", "P0"),
    ("license show", "partial", "P2 (licence of iMVScan, and the providers with their terms)"),
    ("feeds update", "planned", "P4 (update authority, separate gate)"),
    ("update", "planned", "P4"),
    ("service", "planned", "P4"),
    ("schedule", "planned", "P4"),
    ("jobs", "planned", "P4"),
    ("notify", "planned", "P4"),
    ("quarantine", "planned", "not scheduled (separate threat model and approval)"),
];

fn main() -> ExitCode {
    failure::install_hook();
    // Usage errors exit 3 (configuration/usage), never clap's default 2, which means INCOMPLETE.
    // Help and version text are ours (exact on stdout); a usage error echoes operator input
    // and goes to stderr through the escaping sink.
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            // What was typed is data: a line break in it begins no line.
            let mut text = e.render().to_string();
            for a in std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).filter(|a| a.contains('\n')) {
                let value = a.split_once('=').map_or("", |(_, v)| v);
                for v in [a.as_str(), value].into_iter().filter(|v| v.contains('\n')) {
                    text = text.replace(v, &reporting::escape::escape_field(v));
                }
            }
            if matches!(e.kind(), ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand) {
                output::text(&short_help());
            } else if e.kind() == ErrorKind::DisplayVersion {
                output::raw(&text);
            } else if e.exit_code() == 0 {
                output::text(&text);
            } else {
                // The advice to give a mistyped option as a value helps nobody.
                let text: String =
                    text.split_inclusive('\n').filter(|l| !l.contains("tip: to pass '")).collect::<String>().replace("\n\n\n", "\n\n");
                output::err_text(&text.replace("invalid digit found in string", "a whole number is needed"));
                if matches!(e.kind(), ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument) {
                    errln!("All commands: imvscan help");
                }
            }
            let code = if e.exit_code() == 0 { 0 } else { EXIT_CONFIG };
            output::end(code);
            return ExitCode::from(code as u8);
        }
    };
    let names_commands = !matches!(cli.cmd, Cmd::Version { .. });
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(cli))) {
        Ok(code) => {
            if names_commands {
                output::end(code);
            }
            ExitCode::from(delivered(code) as u8)
        }
        Err(_) => {
            // ADR-036: a defect. No report has been written; nothing is recorded as complete.
            errln!(
                "imvscan: INTERNAL FAILURE — this is a defect, not a configuration problem: {}. No scan result was produced.",
                failure::last_panic()
            );
            ExitCode::from(EXIT_INTERNAL as u8)
        }
    }
}

/// The help of the command that was given without the part that says what to do.
fn short_help() -> String {
    let mut c = Cli::command();
    c.build();
    let mut c = &mut c;
    for a in std::env::args_os().skip(1) {
        if c.find_subcommand(&a).is_some() {
            c = c.find_subcommand_mut(&a).expect("found before");
        }
    }
    format!("A command is missing.\n\n{}", c.render_help())
}

/// The program as it was started and the root it was given, for the commands that the output names. None unless the root was given on the
/// command line: only then every command needs it.
pub(crate) fn started_as() -> Option<(String, String)> {
    // Not every name is UTF-8; one that is not is shown, and never stands in a command.
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let at = args.iter().position(|a| a == "--root" || a.starts_with("--root="))?;
    let root = args[at].strip_prefix("--root=").map(str::to_string).or_else(|| args.get(at + 1).cloned())?;
    Some((args.first()?.clone(), root))
}

/// The exit code after stdout delivery. A closed stdout pipe (the reader exited, as in
/// `imvscan scan ... | head`) keeps the command's own code: everything durable (state record,
/// persisted report, metrics) was done before output, so the result stands and the process
/// ends quietly, like other CLI tools. Any other stdout write failure means the result was
/// not delivered: an operational failure, with detection keeping precedence (D2).
fn delivered(code: i32) -> i32 {
    match output::stdout_loss() {
        Some(output::StdoutLoss::Failed(e)) => output_failure(code, format!("cannot write to stdout: {e}")),
        Some(output::StdoutLoss::Closed) | None => code,
    }
}

/// What to try after a refused access. Nothing for root, whom sudo cannot help.
pub(crate) fn permission_hint(message: &str) -> &'static str {
    let refused = message.contains("Permission denied") || message.contains("Operation not permitted");
    if refused && !rustix::process::geteuid().is_root() { ". Run the same command with sudo." } else { "" }
}

/// One line when space or inodes get short below `dir`; the job goes on.
fn warn_low_disk(dir: &std::path::Path, limits: &imvscan::config::LimitsCfg) {
    let inodes = if limits.disk_warn_percent > 0 { disk::few_inodes(dir) } else { None };
    for why in disk::low(dir, disk::Level::warn(limits)).into_iter().chain(inodes) {
        errln!("imvscan: notice: {why}");
    }
}

pub(crate) use imvscan::reporting::plain;

const NO_RULES_HERE: &str = "No rules found. For the portable archive add --root DIR; for a package installation run the command with sudo";

pub(crate) fn config_error(e: impl std::fmt::Display) -> i32 {
    let e = plain(&e.to_string());
    errln!("imvscan: {e}{}", permission_hint(&e));
    EXIT_CONFIG
}

/// D2: internal or operational I/O failure (exit 4), on stderr (the service journal).
pub(crate) fn operational_failure(e: impl std::fmt::Display) -> i32 {
    let e = plain(&e.to_string());
    errln!("imvscan: OPERATIONAL FAILURE: {e}{}", permission_hint(&e));
    EXIT_INTERNAL
}

/// The result could not be delivered. Files to review keep exit 1 (precedence, D2); the failure
/// is reported separately. Any other result becomes an operational failure (exit 4).
fn output_failure(code: i32, e: impl std::fmt::Display) -> i32 {
    let c = operational_failure(e);
    if code == reporting::EXIT_REVIEW { code } else { c }
}

/// Cooperative cancellation of a scan on SIGINT and SIGTERM (signal-hook's safe flag API:
/// the handler only stores the signal number in the shared atomic). A repeated signal stores
/// it again and is otherwise absorbed: the job is already stopping.
fn install_scan_cancellation() -> std::io::Result<imvscan::platform::CancelToken> {
    install_cancellation(&[signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM])
}

fn install_cancellation(signals: &[i32]) -> std::io::Result<imvscan::platform::CancelToken> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for &sig in signals {
        signal_hook::flag::register_usize(sig, std::sync::Arc::clone(&flag), sig as usize)?;
    }
    Ok(imvscan::platform::CancelToken::from_shared(flag))
}

fn signal_name(code: usize) -> String {
    match code as i32 {
        signal_hook::consts::SIGINT => "SIGINT".into(),
        signal_hook::consts::SIGTERM => "SIGTERM".into(),
        _ if StopReason::from_code(code) == StopReason::Deadline => "the time limit (--max-duration, scan.max_duration_s)".into(),
        _ if StopReason::from_code(code) == StopReason::PauseBound => "a server that was too busy for too long".into(),
        _ if StopReason::from_code(code) == StopReason::MemoryAbort => "its memory limit, which was almost reached".into(),
        _ if StopReason::from_code(code) == StopReason::DiskFloor => "too little disk space".into(),
        _ => format!("cancellation code {code}"),
    }
}

pub(crate) fn print_json(v: &serde_json::Value) {
    output::json(v);
}

fn now() -> String {
    rfc3339_utc(SystemTime::now())
}

macro_rules! tryc {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return config_error(e),
        }
    };
}
pub(crate) use tryc;

fn load_config(p: &Paths, cli: &CliOverrides) -> Result<Loaded, config::ConfigError> {
    let l = Loaded::load(p, cli)?;
    for n in &l.notices {
        errln!("imvscan: notice: {n}");
    }
    for w in &l.warnings {
        errln!("imvscan: WARNING: {w}");
    }
    Ok(l)
}

fn run(cli: Cli) -> i32 {
    let (root, user) = (cli.root.clone(), cli.user);
    let paths = move || Paths::resolve(root.as_deref(), user);
    match create_as_scan(cli.cmd) {
        // Already a scan.
        Cmd::Baseline { cmd: BaselineCmd::Create { .. } } => EXIT_INTERNAL,
        Cmd::Baseline { cmd: BaselineCmd::List { out } } => baseline_cmd::list(&tryc!(paths()), out.human()),
        Cmd::Baseline { cmd: BaselineCmd::Show { ref name, out } } => baseline_cmd::show(&tryc!(paths()), name, out.human()),
        Cmd::Baseline { cmd: BaselineCmd::Delete { ref name } } => baseline_cmd::delete(&tryc!(paths()), name),
        Cmd::Version { json, verbose } => {
            let (b, id) = (build_info(), reporting::build_identity());
            if json {
                print_json(&serde_json::json!({
                    "name": "imvscan", "version": b.engine_version, "arch": b.arch, "libc": b.libc, "yara_mode": b.yara_mode,
                    "report_schema_version": REPORT_SCHEMA_VERSION, "config_schema_version": config::CONFIG_SCHEMA_VERSION,
                    "db_schema_version": imvscan::state::DB_SCHEMA_VERSION, "metrics_schema_version": imvscan::metrics::METRICS_SCHEMA_VERSION,
                    "license": "MPL-2.0", "product": reporting::PRODUCT, "commit": id.commit, "tree_identity": id.tree_identity,
                    "build_state": id.build_state, "target": id.target, "compiler": id.compiler, "profile": id.profile,
                }));
            } else {
                let text = if verbose { id.text() } else { format!("imvscan {}", reporting::version_text()) };
                // Scripts read the first line since the first version: in a pipe it stays the version.
                if output::stdout_is_terminal() {
                    outln!("{text}");
                } else {
                    output::raw(&format!("{text}\n"));
                }
            }
            0
        }
        Cmd::Help { all, json, ref command } => help(all, json, command),
        Cmd::Completion { shell } => {
            let sh = match shell {
                Shell::Bash => clap_complete::Shell::Bash,
                Shell::Zsh => clap_complete::Shell::Zsh,
                Shell::Fish => clap_complete::Shell::Fish,
                Shell::Elvish => clap_complete::Shell::Elvish,
                Shell::Powershell => clap_complete::Shell::PowerShell,
            };
            output::raw(&cli_docs::completion(sh));
            0
        }
        Cmd::Generate { list, ref artifact } => cli_docs::run(list, artifact.as_deref()),
        Cmd::Rules { cmd: RulesCmd::Coverage { ref dir } } => match load_dir(dir) {
            Ok(rs) => {
                print_json(&serde_json::json!({
                    "schema_version": REPORT_SCHEMA_VERSION,
                    "build": build_info(),
                    "summary": rule_summary(&rs),
                    "coverage": rs.coverage,
                    "peak_rss_bytes": peak_rss_bytes(),
                }));
                if rs.coverage.reconciled { 0 } else { reporting::EXIT_INCOMPLETE }
            }
            Err(e) => config_error(e),
        },
        Cmd::Paths => {
            let p = tryc!(paths());
            print_json(&serde_json::to_value(&p).unwrap());
            0
        }
        Cmd::Config { ref cmd } => {
            let p = tryc!(paths());
            match cmd {
                ConfigCmd::Schema => {
                    print_json(&config::schema());
                    0
                }
                ConfigCmd::Validate => match Loaded::load(&p, &CliOverrides::default()) {
                    Ok(l) => {
                        let notices: Vec<&String> = l.warnings.iter().chain(&l.notices).collect();
                        print_json(
                            &serde_json::json!({ "valid": true, "schema_version": l.schema_version, "files": l.files, "notices": notices }),
                        );
                        output::told("The configuration is valid");
                        0
                    }
                    Err(e) => {
                        print_json(&serde_json::json!({ "valid": false, "error": e.to_string() }));
                        output::told("The configuration is NOT valid: see the line with \"error\"");
                        EXIT_CONFIG
                    }
                },
                ConfigCmd::Show => {
                    let l = tryc!(load_config(&p, &CliOverrides::default()));
                    print_json(
                        &serde_json::json!({ "schema_version": l.schema_version, "mode": p.mode, "files": l.files, "config": l.config, "origin": l.origin }),
                    );
                    0
                }
            }
        }
        Cmd::Db { ref cmd } => {
            let p = tryc!(paths());
            let f = p.db_file();
            match cmd {
                DbCmd::Info => {
                    if !f.exists() {
                        print_json(
                            &serde_json::json!({ "path": f, "exists": false, "supported_schema_version": imvscan::state::DB_SCHEMA_VERSION }),
                        );
                        return 0;
                    }
                    let db = tryc!(Db::open_read(&f));
                    print_json(&serde_json::to_value(tryc!(db.info(&f))).unwrap());
                    0
                }
                DbCmd::Migrate { plan: true, .. } => match imvscan::state::plan::plan(&f) {
                    Ok(p) => {
                        print_json(&serde_json::to_value(&p).unwrap());
                        if p.ready { 0 } else { EXIT_CONFIG }
                    }
                    Err(e) if e.prerequisite || e.damaged => config_error(e),
                    Err(e) => operational_failure(e),
                },
                DbCmd::Migrate { if_needed, lock_timeout, plan: false } => {
                    let absent = match imvscan::state::inspect(&f) {
                        Ok(st) => st == imvscan::state::DbFile::Absent,
                        Err(e) => return operational_failure(e),
                    };
                    if absent {
                        if *if_needed {
                            print_json(&serde_json::json!({ "migrated": false, "reason": "no state database", "path": f }));
                            return 0;
                        }
                        // Without --if-needed: create a new database at the current schema.
                        let db = tryc!(Db::open(&f));
                        print_json(
                            &serde_json::json!({ "migrated": false, "reason": "created at the current schema", "info": tryc!(db.info(&f)) }),
                        );
                        return 0;
                    }
                    let opts = imvscan::state::migrate::MigrateOptions { lock_wait: std::time::Duration::from_secs(*lock_timeout) };
                    let m = match imvscan::state::migrate::migrate_file(&f, &opts) {
                        Ok(m) => m,
                        Err(e) if e.prerequisite || e.damaged => return config_error(e),
                        Err(e) => return operational_failure(e),
                    };
                    let info = match Db::open_read(&f).and_then(|db| db.info(&f)) {
                        Ok(i) => i,
                        Err(e) => return operational_failure(e),
                    };
                    match m {
                        Some(m) => print_json(&serde_json::json!({ "migrated": true, "from": m.from, "to": m.to, "backup": m.backup,
                                                                   "retired_backups": m.retired_backups, "info": info })),
                        None => print_json(&serde_json::json!({ "migrated": false, "reason": "already current", "info": info })),
                    }
                    0
                }
                DbCmd::Check { record } => {
                    // A damaged setting is no reason not to look at the database.
                    let cfg = Loaded::load(&p, &CliOverrides::default()).map(|l| l.config).unwrap_or_default();
                    governed(&p, &cfg, JobKind::DbCheck, &p.db_dir, |gate| {
                        if tryc!(imvscan::state::inspect(&f)) == imvscan::state::DbFile::Absent {
                            return config_error(format!("{}: no state database", f.display()));
                        }
                        // Read-only: a damaged file is reported, never opened for writing (which
                        // would silently re-initialise it), and a healthy one is not modified either.
                        let mut chk = tryc!(imvscan::state::integrity_check(&f, gate));
                        // Interrupted: neither in order nor damaged, and nothing is recorded.
                        if gate.refused() {
                            return EXIT_INCOMPLETE;
                        }
                        // Opt-in: record the result (feeds imvscan_database_integrity_ok).
                        if *record && chk.damaged.is_none() {
                            match Db::open(&f) {
                                Ok(db) => {
                                    if let Err(e) = db.audit("db_check", &serde_json::json!({ "ok": chk.ok() })) {
                                        errln!("imvscan: notice: check result not recorded: {e}");
                                    }
                                    match Loaded::load(&p, &CliOverrides::default()) {
                                        Ok(l) => {
                                            if let Err(e) = imvscan::metrics::publish(
                                                &p,
                                                &l.config.metrics,
                                                &imvscan::metrics::build(&p, Some(&db), &now()),
                                            ) {
                                                errln!("imvscan: notice: metrics snapshot not published: {e}");
                                            }
                                        }
                                        Err(e) => errln!("imvscan: notice: metrics snapshot not published: {e}"),
                                    }
                                }
                                Err(e) if e.damaged => {
                                    if chk.problems == ["ok"] {
                                        chk.problems = vec![e.message.clone()];
                                    }
                                    chk.damaged = Some(e);
                                }
                                Err(e) => errln!("imvscan: notice: check result not recorded: {e}"),
                            }
                        }
                        let ok = chk.ok();
                        print_json(
                            &serde_json::json!({ "path": f, "ok": ok, "damaged": chk.damaged.is_some(), "integrity_check": chk.problems }),
                        );
                        if let Some(e) = chk.damaged {
                            errln!("imvscan: {e}");
                        }
                        output::told(if ok {
                            "The state database is in order"
                        } else {
                            "The state database has errors: see integrity_check"
                        });
                        if ok { 0 } else { EXIT_CONFIG }
                    })
                }
            }
        }
        Cmd::Maintenance { cmd: MaintenanceCmd::Run { expect_scan_within } } => {
            let p = tryc!(paths());
            let l = tryc!(load_config(&p, &CliOverrides::default()));
            maintenance(&p, &l.config, expect_scan_within)
        }
        Cmd::Metrics { ref cmd } => {
            let p = tryc!(paths());
            let l = tryc!(load_config(&p, &CliOverrides::default()));
            let f = p.db_file();
            // An older schema (migration pending or failed) is not read; the snapshot then
            // carries imvscan_state_migration_pending / _failed and no database families.
            let old = imvscan::state::migrate::schema_version(&f).is_ok_and(|v| v > 0 && v < imvscan::state::DB_SCHEMA_VERSION);
            let db = if f.exists() && !old { Some(tryc!(Db::open_read(&f))) } else { None };
            let snap = imvscan::metrics::build(&p, db.as_ref(), &now());
            match cmd {
                MetricsCmd::Show { format } => {
                    let s = match format {
                        MetricsFormat::Prometheus => imvscan::metrics::to_prometheus(&snap),
                        MetricsFormat::Openmetrics => imvscan::metrics::to_openmetrics(&snap),
                        MetricsFormat::Json => imvscan::metrics::to_json(&snap),
                    };
                    output::raw(&s);
                    0
                }
                MetricsCmd::Publish => {
                    // A stale snapshot (a newer one was published meanwhile) is skipped, not an error.
                    failure::fault_point("metrics_before_publish");
                    let r = tryc!(imvscan::metrics::publish(&p, &l.config.metrics, &snap));
                    print_json(&serde_json::json!({
                        "published": matches!(r, imvscan::metrics::Published::Written { .. }),
                        "outcome": r, "state_sequence": snap.state_sequence, "dir": p.metrics,
                    }));
                    0
                }
                MetricsCmd::Validate { file } => {
                    let mut errs = imvscan::metrics::validate_registry();
                    let f = file.clone().unwrap_or_else(|| p.metrics.join("imvscan.prom"));
                    let text = if f.exists() { tryc!(std::fs::read_to_string(&f)) } else { imvscan::metrics::to_prometheus(&snap) };
                    errs.extend(imvscan::metrics::validate_prometheus(&text));
                    // Strict OpenMetrics check of the same snapshot's OpenMetrics serialization.
                    errs.extend(
                        imvscan::metrics::validate_openmetrics(&imvscan::metrics::to_openmetrics(&snap))
                            .into_iter()
                            .map(|e| format!("openmetrics: {e}")),
                    );
                    print_json(&serde_json::json!({
                        "file": if f.exists() { Some(&f) } else { None }, "families": imvscan::metrics::REGISTRY.len(),
                        "published": imvscan::metrics::read_publish_state(&p), "errors": errs,
                    }));
                    if errs.is_empty() { 0 } else { EXIT_CONFIG }
                }
            }
        }
        Cmd::Feeds { ref cmd } => {
            let p = tryc!(paths());
            let reg = tryc!(Registry::load(&p));
            let now = now();
            let clock = eligibility::Clock::of(&p, &reg, &now);
            for t in reg.left_out(&p) {
                errln!("imvscan: {t}");
            }
            match cmd {
                FeedsCmd::List { out } => {
                    let v = serde_json::json!({ "mode": p.mode, "providers": provider_report(&p) });
                    if out.human() {
                        output::text(&status_views::feeds_text(&v, &status_views::rules(&p)));
                    } else {
                        print_json(&v);
                    }
                    0
                }
                FeedsCmd::Status { provider, out } => {
                    let v = tryc!(feeds::view::status(&p, &reg, provider.as_deref(), clock.date(), imvscan::state::jobs::unix_now()));
                    match provider {
                        _ if !out.human() => print_json(&v),
                        Some(_) => output::text(&feeds::view::detail_text(&v["providers"][0])),
                        None => output::text(&feeds::view::list_text(&v)),
                    }
                    0
                }
                FeedsCmd::Import { provider, dir } => {
                    let Some(st) = reg.get(provider, &p, clock.date()) else {
                        return config_error(reg.unknown(&p, provider));
                    };
                    if !st.eligible {
                        return config_error(format!("provider '{provider}' is not eligible for import: {}", st.blocked_by.join("; ")));
                    }
                    // Permission to go on using what is there is not permission to take new data.
                    if st.state == "expired_permitted" {
                        let why: Vec<&str> = st.warnings.iter().map(|w| w.text.as_str()).collect();
                        return config_error(format!("provider '{provider}' is not eligible for import: {}", why.join("; ")));
                    }
                    if st.acquisition_method == feeds::BUNDLED {
                        return config_error(format!(
                            "provider '{provider}' is part of the package and is updated with it; put additional rules in {}",
                            p.rules_d.display()
                        ));
                    }
                    let limits = tryc!(load_config(&p, &CliOverrides::default())).config.limits;
                    if let Some(why) = disk::too_small(&p.feeds_state, disk::size_of_files(dir).saturating_mul(2)) {
                        return config_error(format!("{why} for the import; nothing was imported"));
                    }
                    if let Some(why) = disk::low(&p.feeds_state, disk::Level::defer(&limits)) {
                        errln!(
                            "imvscan: import DEFERRED (disk): {why}. Nothing was imported. Free some space, or lower limits.disk_defer_percent and limits.disk_defer_mib"
                        );
                        return EXIT_INCOMPLETE;
                    }
                    warn_low_disk(&p.feeds_state, &limits);
                    let (m, unchanged) = tryc!(feeds::import(&p, &st, dir, &now));
                    let mut v = serde_json::to_value(&m).unwrap();
                    v["unchanged"] = unchanged.into();
                    print_json(&v);
                    let what = if unchanged { "These files are here already" } else { "The files are imported" };
                    output::told(&format!("{what}: {provider}. To use their rules: imvscan signatures compile"));
                    0
                }
            }
        }
        Cmd::Signatures { ref cmd } => {
            let p = tryc!(paths());
            let cfg = tryc!(load_config(&p, &CliOverrides::default())).config;
            let kind = match cmd {
                SigCmd::Compile { .. } => Some(JobKind::SignatureCompile),
                SigCmd::Activate { .. } | SigCmd::Rollback => Some(JobKind::SignatureActivate),
                SigCmd::Verify { .. } => Some(JobKind::SignatureVerify),
                SigCmd::Status { .. } | SigCmd::History => None,
            };
            match kind {
                Some(kind) => governed(&p, &cfg, kind, &p.signatures, |gate| signatures_and_record(&p, cmd, &cfg.limits, gate)),
                None => signatures_and_record(&p, cmd, &cfg.limits, &heavy::Gate::open()),
            }
        }
        Cmd::Report { ref cmd } => {
            let p = tryc!(paths());
            report_cmd::run(&p, cmd)
        }
        Cmd::Stats { days, json } => {
            let p = tryc!(paths());
            report_cmd::stats(&p, days, json)
        }
        Cmd::Status { json } => {
            let p = tryc!(paths());
            report_cmd::status(&p, json)
        }
        Cmd::Doctor { json } => {
            let p = tryc!(paths());
            report_cmd::doctor(&p, json)
        }
        Cmd::License { cmd: LicenseCmd::Show } => {
            let p = paths().ok();
            let providers = p.as_ref().map(provider_report);
            print_json(&serde_json::json!({
                "product": { "name": "iMVScan", "edition": "Community", "license": "MPL-2.0",
                             "copyright": "Antonios Voulvoulis / ITCMS", "source": "https://www.mozilla.org/MPL/2.0/" },
                "entitlements": { "status": "none", "note": "iMVScan needs no licence key. Your own provider subscriptions: imvscan-update setup PROVIDER" },
                "signature_providers": providers.map(|v| serde_json::to_value(v).unwrap()).unwrap_or(serde_json::Value::Null),
                "third_party_notices": "THIRD_PARTY_NOTICES.md",
            }));
            0
        }
        Cmd::Credits => {
            output::text(&credits::text());
            0
        }
        Cmd::Selftest { json } => {
            use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
            // Also a closed terminal: the temporary directory is removed on the way out.
            let cancel = match install_cancellation(&[SIGHUP, SIGINT, SIGTERM]) {
                Ok(c) => c,
                Err(e) => return operational_failure(format!("cannot install the signal handlers: {e}")),
            };
            let p = paths();
            let t = imvscan::selftest::run(p.as_ref().map_err(|e| e.to_string()), &now(), &cancel);
            report_cmd::selftest(&t, json);
            t.exit_code
        }
        Cmd::Scan {
            ref rules,
            ref generation,
            full,
            no_cache,
            workers,
            max_body_size,
            yara_timeout,
            cross_mounts,
            sparse_hole_base,
            sparse_hole_factor,
            max_duration,
            wait_admission,
            ref cms,
            ref baseline,
            duplicates,
            duplicates_min_size,
            observations,
            no_php_analysis,
            php_analysis: _,
            all,
            format,
            ref output,
            paths: ref scan_paths,
        } => {
            let overrides = CliOverrides {
                workers,
                max_body_size,
                yara_timeout_s: yara_timeout,
                cross_mounts: cross_mounts.then_some(true),
                incremental: no_cache.then_some(false),
                sparse_hole_base,
                sparse_hole_factor,
                max_duration_s: max_duration,
            };
            // Development (--rules) scans do not require resolvable application paths.
            let p = match (rules, paths()) {
                (_, Ok(p)) => Some(p),
                (Some(_), Err(_)) => None,
                (None, Err(e)) => return config_error(e),
            };
            let cfg = match &p {
                Some(p) => tryc!(load_config(p, &overrides)).config,
                None => tryc!(Loaded::defaults_with(&overrides)).config,
            };
            let mut roots: Vec<PathBuf> =
                if scan_paths.is_empty() { cfg.scan.roots.iter().map(PathBuf::from).collect() } else { scan_paths.clone() };
            // Its seal is checked before anything else.
            let wanted = match (&baseline.create, &baseline.baseline, &p) {
                (Some(name), ..) => {
                    tryc!(imvscan::state::baseline::check_name(name));
                    Some(Wanted::Create { name: name.clone() })
                }
                (None, Some(name), Some(p)) => match Baseline::open(&p.baselines, name) {
                    Ok(b) => {
                        let Some(d) = imvscan::intel::baseline::directory(&b) else {
                            return config_error(format!("the baseline {name} does not name its directory"));
                        };
                        roots = vec![d];
                        Some(Wanted::Compare { baseline: Box::new(b), fail_on_change: baseline.fail_on_change })
                    }
                    Err(e) => return baseline_cmd::failed(&e),
                },
                _ => None,
            };
            if let Some(o) = output {
                tryc!(check_report_file(o));
            }
            let cancel = match install_scan_cancellation() {
                Ok(c) => c,
                Err(e) => return operational_failure(format!("cannot install the SIGINT/SIGTERM handlers: {e}")),
            };
            // Before anything is prepared for a scan that has nothing to scan.
            if roots.is_empty() {
                return config_error(scanjob::NO_ROOTS);
            }
            tryc!(scanjob::refuse_missing_roots(&roots));
            // Preparing the rules and the lock of the scan can write below the state directory too.
            if let Some(p) = p.as_ref().filter(|_| rules.is_none() && cfg.state.enabled) {
                tryc!(imvscan::state::refuse_network(&p.db_dir));
            }
            let shown: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
            let (mut above, mut unprepared) = (false, None);
            let shown = reporting::operator::some_paths(&shown, shown.len() as u64);
            output::begin(&format!("Scanning {} ...", reporting::escape::field(&shown)));
            if rules.is_none()
                && generation.is_none()
                && let Some(p) = &p
            {
                let prepare = |gate: &heavy::Gate| generation::first_use(p, &now(), cfg.limits.memory_budget_mib, gate);
                let prepared = if generation::first_use_needed(p).unwrap_or(false) {
                    output::told("Preparing the included rules (only once) ...");
                    // While a scan runs nothing is prepared: this scan then does not start either, and says it itself.
                    let say = &mut |t: &str| errln!("imvscan: {t}");
                    let wait = Duration::from_secs(wait_admission);
                    heavy::run_until(cancel.clone(), (p, &cfg), JobKind::SignatureCompile, &p.signatures, wait, say, prepare)
                } else {
                    Ok(prepare(&heavy::Gate::open()))
                };
                if cancel.requested().is_some() {
                    errln!("imvscan: stopped before the scan started; nothing was scanned and no scan was recorded");
                    return EXIT_INCOMPLETE;
                }
                match prepared.unwrap_or(Ok(generation::Provision::NotNeeded)) {
                    Ok(generation::Provision::Compiled(o)) => {
                        errln!(
                            "imvscan: notice: first use of {}: compiled and activated the installed rules (generation {}, {} rules active, from: {})",
                            if o.changes.is_empty() { "this version" } else { "these rules" },
                            o.manifest.id,
                            o.coverage.by_provider.values().map(|g| g.rules_active).sum::<u64>(),
                            o.whose()
                        );
                        notices(&o);
                        if o.own_rules_not_compiled {
                            errln!(
                                "imvscan: notice: {} has changes that are not compiled; your own rules stay as last compiled. To use the changes: imvscan signatures compile",
                                p.rules_d.display()
                            );
                        }
                    }
                    Ok(generation::Provision::Activated(id)) => errln!("imvscan: notice: first use: activated generation {id}"),
                    Ok(generation::Provision::NotNeeded) => {}
                    Ok(generation::Provision::Withheld(l)) => {
                        above = true;
                        errln!("imvscan: warning: {}", generation::lost_text(&l));
                    }
                    // Another process has not finished in the time that this scan waits for it.
                    Err(e) if e.is_busy() => {
                        if let Ok(None) = generation::current(p) {
                            return config_error(
                                "another iMVScan process is still preparing the rules; this scan did not start and has no result. Wait until that process has finished, then scan again",
                            );
                        }
                        errln!(
                            "imvscan: notice: another iMVScan process is still preparing the rules of this version; this scan uses the rules that are active now"
                        );
                    }
                    // The scan below then refuses with exit 3: no active generation.
                    Err(e) => {
                        let e = plain(&e.to_string());
                        let text = format!("imvscan: notice: the installed rules could not be prepared: {e}{}", permission_hint(&e));
                        // Said once: a scan that cannot start for the same reason says it itself.
                        if matches!(generation::current(p), Ok(Some(_))) { errln!("{text}") } else { unprepared = Some((e, text)) }
                    }
                }
                for t in generation::included::scan_warnings(p, &now()) {
                    errln!("imvscan: warning: {t}");
                }
            }
            let as_text = report_format(format, output.is_some(), output::stdout_is_terminal()) == Format::Human;
            // Only for somebody who waits: after two seconds, and every two seconds from then on.
            let mut last = std::time::Instant::now();
            let mut paused = None;
            let mut tell = |files: u64, found: u64, why: Option<&'static str>| {
                if why != std::mem::replace(&mut paused, why) {
                    output::progress("");
                    match why {
                        Some(why) => errln!("Scan paused: {why}. It goes on by itself when there is room again."),
                        None => errln!("The pause is over."),
                    }
                }
                if last.elapsed() >= Duration::from_secs(2) {
                    last = std::time::Instant::now();
                    output::progress(&format!("{files} files checked so far, {found} with findings"));
                }
            };
            let watched = as_text && output.is_none() && output::stderr_is_terminal();
            let req = scanjob::Request {
                paths: p.as_ref(),
                config: &cfg,
                rules: match rules {
                    Some(d) => scanjob::Rules::Dir(d),
                    None => scanjob::Rules::Generation(generation.as_deref()),
                },
                roots,
                full,
                all_files: all,
                cms: imvscan::intel::cms::Options {
                    list: cms.cms_integrity,
                    references: cms.cms_reference.clone(),
                    store: cms.cms_store.clone(),
                    ..Default::default()
                },
                baseline: wanted,
                duplicates: duplicates.then_some(Options { min_size: duplicates_min_size.unwrap_or(1) }),
                observations,
                php_analysis: !no_php_analysis,
                cancel,
                wait_admission: Duration::from_secs(wait_admission),
                say: |t| errln!("imvscan: {t}"),
                progress: watched.then_some(&mut tell as &mut dyn FnMut(u64, u64, Option<&'static str>)),
            };
            let done = scanjob::run(req);
            if watched {
                output::progress("");
                if paused.is_some() {
                    errln!("The pause is over.");
                }
            }
            if let (Err(e), Some((why, text))) = (&done, &unprepared)
                && !plain(&e.to_string()).contains(why.as_str())
            {
                errln!("{text}");
                above = true;
            }
            let out = match done {
                Ok(o) => o,
                Err(e) if e.deferred.is_some() => {
                    errln!("imvscan: {e}");
                    return EXIT_INCOMPLETE;
                }
                // D2: operational I/O or internal failure → 4; configuration/prerequisite → 3.
                Err(e) if e.operational => return operational_failure(e),
                Err(e) => {
                    // Only this one error; every other says itself what is wrong.
                    let none = p.as_ref().filter(|_| e.to_string().contains(generation::NONE_ACTIVE));
                    return match none {
                        Some(p) if p.mode == Mode::User => config_error(NO_RULES_HERE),
                        Some(_) if above => config_error("Nothing was scanned: there are no active rules. The reason stands above"),
                        Some(_) => config_error("Nothing was scanned: there are no active rules. What to do: imvscan signatures compile"),
                        None => config_error(e),
                    };
                }
            };
            if !out.report.missing_paths.is_empty() {
                errln!("imvscan: {}", imvscan::reporting::operator::missing_paths_text(&out.report.missing_paths));
            }
            for n in &out.notices {
                errln!("imvscan: notice: {n}");
            }
            if let Some(p) = p.as_ref().filter(|_| out.report_path.is_some()) {
                warn_low_disk(&p.reports, &cfg.limits);
            }
            if let Some(i) = &out.report.interrupted {
                errln!(
                    "imvscan: scan INTERRUPTED by {}: {} file(s) scanned before it stopped; partial result {} (NOT a complete scan){}",
                    signal_name(i.code),
                    out.report.counts.files_scanned,
                    out.report.result,
                    match &out.report_path {
                        Some(rp) => format!("; partial report {}, recorded as interrupted", rp.display()),
                        None => String::new(),
                    }
                );
            }
            // D2: a separate channel for operational failures that did not change the result.
            for f in &out.operational_failures {
                errln!("imvscan: OPERATIONAL FAILURE: {f}");
            }
            // A damaged state database never prevents detection: the scan ran without state.
            // Detection keeps precedence (1); any other result is an operational failure (4).
            let exit_code = out.exit_code;
            if let Some(su) = &out.report.state_unavailable {
                errln!(
                    "imvscan: OPERATIONAL FAILURE: state database unavailable; scanned without state \
                     (no incremental cache, no scan record, no persisted report): {}",
                    su.reason
                );
            }
            // JSON is written piece by piece, without a copy of the report in memory.
            let text = match as_text {
                false => None,
                // Untrusted fields are escaped in human(); the assembled text is escaped again
                // (defence in depth), for stdout and --output alike.
                true => Some(imvscan::reporting::escape::escape_text(&human(&out.report, out.report_path.is_some())).into_owned()),
            };
            failure::fault_point("before_output");
            // Stdout last: the state record and the persisted report are already final. A closed
            // pipe or a write failure is mapped once, in main (delivered()).
            match (output, &text) {
                (Some(o), text) => {
                    let written = write_file(o, |w| match text {
                        Some(t) => {
                            let started = started_as().map(|(program, root)| reporting::started_text(&program, &root));
                            write!(w, "{}\n\n{t}{}", reporting::product_line(), started.unwrap_or_default())
                        }
                        None => reporting::write_json(&out.report, w),
                    });
                    if let Err(e) = written {
                        return output_failure(exit_code, e);
                    }
                    let word = reporting::result_word(out.report.result);
                    output::told(&format!("Report written to {} ({word}, exit {exit_code})", o.display()));
                }
                (None, Some(t)) => output::text(t),
                (None, None) => output::report(&out.report),
            }
            exit_code
        }
    }
}

fn notices(o: &generation::CompileOutcome) {
    for t in o.notices() {
        errln!("imvscan: notice: {t}");
    }
}

/// An id that does not exist is said in words, not as an error of a file.
fn kept_generation(p: &Paths, id: &str) -> Result<(), String> {
    match generation::list(p) {
        Ok(l) if !l.iter().any(|x| x == id) => Err(format!("There is no generation {id}. Kept: imvscan signatures status")),
        _ => Ok(()),
    }
}

fn sig_action(c: &SigCmd) -> &'static str {
    match c {
        SigCmd::Compile { .. } => "compile",
        SigCmd::Activate { .. } => "activate",
        SigCmd::Rollback => "rollback",
        _ => "read",
    }
}

/// Run `work` as a job of this kind: one at a time with scans, and governed like one. The text says why it did not run.
fn governed(p: &Paths, cfg: &Config, kind: JobKind, disk: &Path, work: impl FnOnce(&heavy::Gate) -> i32) -> i32 {
    match heavy::run((p, cfg), kind, disk, heavy::wait(), &mut |t| errln!("imvscan: {t}"), work) {
        Ok(code) => code,
        Err(e) => {
            errln!("imvscan: {e}");
            if e.is_deferred() { EXIT_INCOMPLETE } else { EXIT_CONFIG }
        }
    }
}

/// [`signatures`], and what else has to know of a change.
fn signatures_and_record(p: &Paths, cmd: &SigCmd, limits: &config::LimitsCfg, gate: &heavy::Gate) -> i32 {
    let budget = limits.memory_budget_mib;
    let mut done = None;
    if matches!(cmd, SigCmd::Compile { if_needed: true, .. }) {
        let mut withheld = Vec::new();
        let (needed, own) = match tryc!(generation::provision(p, &tryc!(Registry::load(p)), &now(), budget, gate)) {
            generation::Provision::NotNeeded => (false, false),
            generation::Provision::Activated(_) => (true, false),
            generation::Provision::Compiled(o) => {
                notices(&o);
                (true, o.own_rules_not_compiled)
            }
            // Not an error: a package script runs this, and the rules in use stay in use.
            generation::Provision::Withheld(l) => {
                errln!("imvscan: warning: {}", generation::lost_text(&l));
                withheld = l;
                (false, false)
            }
        };
        for t in generation::included::set_warnings(p, &now()) {
            errln!("imvscan: warning: {t}");
        }
        let cur = tryc!(generation::current(p));
        print_json(
            &serde_json::json!({ "generation": cur, "activated": needed, "needed": needed, "own_rules_not_compiled": own, "withheld": withheld }),
        );
        if !needed {
            // A run that changes nothing leaves no trace.
            return 0;
        }
        done = Some(0);
    }
    let r = done.unwrap_or_else(|| {
        let r = signatures(p, cmd, budget, gate);
        if matches!(cmd, SigCmd::Compile { .. }) {
            warn_low_disk(&p.signatures, limits);
            for t in generation::included::set_warnings(p, &now()) {
                errln!("imvscan: warning: {t}");
            }
        }
        r
    });
    // Generation changes are reflected in the metrics snapshot immediately.
    if r == 0
        && matches!(cmd, SigCmd::Compile { .. } | SigCmd::Activate { .. } | SigCmd::Rollback)
        && let Ok(l) = Loaded::load(p, &CliOverrides::default())
    {
        let f = p.db_file();
        // A database with an older schema is left to `db migrate`: it is not migrated on the side here.
        let db = if f.exists() && Db::open_read(&f).is_ok() { Db::open(&f).ok() } else { None };
        if let Some(db) = &db {
            let _ =
                db.audit("signatures", &serde_json::json!({ "action": sig_action(cmd), "current": generation::current(p).ok().flatten() }));
        }
        let _ = imvscan::metrics::publish(p, &l.config.metrics, &imvscan::metrics::build(p, db.as_ref(), &now()));
    }
    r
}

fn signatures(p: &Paths, cmd: &SigCmd, budget: u64, gate: &heavy::Gate) -> i32 {
    match cmd {
        SigCmd::Compile { no_activate, .. } => {
            let reg = tryc!(Registry::load(p));
            // A portable archive started without its root has no sources here.
            let elsewhere = p.mode == Mode::User && !p.share_feeds.exists();
            let o = tryc!(generation::compile(p, &reg, &now(), !no_activate, budget, gate).map_err(|e| if elsewhere {
                NO_RULES_HERE.to_string()
            } else {
                e.to_string()
            }));
            print_json(&serde_json::json!({
                "generation": o.manifest.id,
                "activated": o.activated,
                "withheld": o.withheld,
                "compile_duration_ms": o.manifest.compile_duration_ms,
                "compiled_size_bytes": o.manifest.compiled_size_bytes,
                "load_peak_rss_bytes": o.manifest.load_peak_rss_bytes,
                "excluded_providers": o.manifest.excluded_providers,
                "by_provider": o.coverage.by_provider,
                "by_format": o.coverage.by_format,
                "exclusions": {
                    "global_scope_providers": o.coverage.exclusions.global_scope_providers,
                    "entries": o.coverage.exclusions.entries,
                    "applied": o.coverage.exclusions.applied,
                    "applied_cross_provider": o.coverage.exclusions.applied_cross_provider,
                    "cross_provider_not_applied": o.coverage.exclusions.cross_provider_not_applied,
                    "unmatched_entries": o.coverage.exclusions.unmatched_entries,
                },
                "reconciled": o.coverage.reconciled,
                "load_timings": o.timings,
                "peak_rss_bytes": peak_rss_bytes(),
            }));
            notices(&o);
            let active = o.coverage.by_provider.values().map(|g| g.rules_active).sum::<u64>();
            if o.activated {
                output::told(&format!("{active} rules are active now (generation {})", o.manifest.id));
            } else if o.withheld.is_empty() {
                output::told(&format!(
                    "{active} rules are ready, not active yet: {}",
                    reporting::command("imvscan signatures activate", &o.manifest.id, "GENERATION")
                ));
            }
            if !o.withheld.is_empty() {
                errln!("imvscan: generation {} is published but not activated: {}", o.manifest.id, generation::lost_text(&o.withheld));
                return EXIT_CONFIG;
            }
            0
        }
        SigCmd::Activate { id } => {
            tryc!(kept_generation(p, id));
            tryc!(generation::activate(p, id, budget, gate));
            print_json(&serde_json::json!({ "activated": id }));
            0
        }
        SigCmd::Rollback => {
            let (from, to, passed_over) = tryc!(generation::rollback(p, budget, gate));
            for x in &passed_over {
                errln!("NOTE: passed over {}", imvscan::reporting::escape::field(x));
            }
            print_json(&serde_json::json!({ "rolled_back_from": from, "activated": to, "passed_over": passed_over }));
            0
        }
        SigCmd::Verify { id } => {
            let id = match id {
                Some(id) => {
                    tryc!(kept_generation(p, id));
                    id.clone()
                }
                None => tryc!(tryc!(generation::current(p)).ok_or(generation::NONE_ACTIVE)),
            };
            let (_, m) = tryc!(generation::verify(p, &id, gate));
            print_json(&serde_json::json!({ "generation": id, "verified": true, "sources": m.sources.len() }));
            0
        }
        SigCmd::Status { out } => {
            let (c, l) = (tryc!(generation::current(p)), tryc!(generation::list(p)));
            // A manifest that cannot be read is an error of `signatures verify` and of the scan.
            let e = c.as_ref().and_then(|id| generation::read_manifest(p, id).ok()).map(|m| eligibility::check(p, &m)).unwrap_or_default();
            let v = serde_json::json!({ "mode": p.mode, "current": c, "generations": l, "not_used": e.not_used, "warnings": e.warnings,
                "included_rules": generation::included::included_rules(p, &now()[..10]) });
            if out.human() {
                output::text(&status_views::signatures_text(&v, &status_views::rules(p)));
            } else {
                print_json(&v);
            }
            0
        }
        SigCmd::History => {
            print_json(&serde_json::json!({ "generations": tryc!(generation::history(p)) }));
            0
        }
    }
}

/// Every provider of the registry, seen with the active generation.
fn provider_report(p: &Paths) -> Vec<eligibility::ProviderReport> {
    let m = generation::current(p).ok().flatten().and_then(|id| generation::read_manifest(p, &id).ok());
    eligibility::Evaluator::new(p).report(m.as_ref())
}

fn status_of(path: &str) -> (&'static str, &'static str) {
    COMMAND_STATUS.iter().find(|(p, _, _)| *p == path).map(|(_, s, ph)| (*s, *ph)).unwrap_or(("undeclared", ""))
}

fn tree_json(cmd: &clap::Command, prefix: &str) -> serde_json::Value {
    let path = if prefix.is_empty() { String::new() } else { prefix.to_string() };
    let subs: Vec<serde_json::Value> = cmd
        .get_subcommands()
        .filter(|s| !s.is_hide_set())
        .map(|s| tree_json(s, &if path.is_empty() { s.get_name().to_string() } else { format!("{path} {}", s.get_name()) }))
        .collect();
    let opts: Vec<serde_json::Value> = cmd
        .get_arguments()
        .filter(|a| a.get_id() != "help" && a.get_id() != "version")
        .map(|a| {
            serde_json::json!({
                "name": a.get_id().as_str(),
                "long": a.get_long(),
                "positional": a.is_positional(),
                "required": a.is_required_set(),
                "global": a.is_global_set(),
                "help": a.get_help().map(|h| h.to_string()),
                "values": a.get_possible_values().iter().map(|v| v.get_name().to_string()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut v = serde_json::json!({
        "name": cmd.get_name(),
        "path": path,
        "about": cmd.get_about().map(|a| a.to_string()),
        "options": opts,
    });
    if subs.is_empty() && !path.is_empty() {
        let (s, ph) = status_of(&path);
        v["status"] = s.into();
        v["phase"] = ph.into();
    } else {
        v["subcommands"] = subs.into();
    }
    v
}

fn leaf_paths(cmd: &clap::Command, prefix: &str, out: &mut Vec<String>) {
    for s in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        let p = if prefix.is_empty() { s.get_name().to_string() } else { format!("{prefix} {}", s.get_name()) };
        if s.get_subcommands().next().is_none() { out.push(p) } else { leaf_paths(s, &p, out) }
    }
}

fn help(all: bool, json: bool, command: &[String]) -> i32 {
    let mut root = Cli::command();
    root.build();
    if json {
        let mut leaves = Vec::new();
        leaf_paths(&root, "", &mut leaves);
        let undeclared: Vec<&String> = leaves.iter().filter(|l| status_of(l).0 == "undeclared").collect();
        let planned: Vec<serde_json::Value> = COMMAND_STATUS
            .iter()
            .filter(|(_, s, _)| *s == "planned")
            .map(|(p, s, ph)| serde_json::json!({ "path": p, "status": s, "phase": ph }))
            .collect();
        print_json(&serde_json::json!({
            "schema_version": cli_schemas::HELP_SCHEMA_VERSION,
            "tree": tree_json(&root, ""),
            "planned": planned,
            "undeclared": undeclared,
        }));
        return if undeclared.is_empty() { 0 } else { EXIT_INTERNAL };
    }
    if all {
        let mut leaves = Vec::new();
        leaf_paths(&root, "", &mut leaves);
        output::text(&format!("{}\n", root.render_long_help()));
        for l in leaves {
            let mut c = &mut root;
            for part in l.split(' ') {
                c = c.find_subcommand_mut(part).expect("leaf exists");
            }
            let (s, ph) = status_of(&l);
            output::text(&format!(
                "\n==== imvscan {l}  [{s}{}] ====\n{}\n",
                if ph.is_empty() { String::new() } else { format!(", {ph}") },
                c.render_long_help()
            ));
        }
        return 0;
    }
    let mut c = &mut root;
    for part in command {
        match c.find_subcommand_mut(part) {
            Some(s) => c = s,
            None => return config_error(format!("unknown command '{}'", command.join(" "))),
        }
    }
    output::text(&format!("{}\n", c.render_long_help()));
    if command.is_empty() {
        outln!(
            "In a pipe or a file, scan, feeds list, feeds status, signatures status, baseline list and baseline show print JSON. Name the \
             format if you want to be sure: --format human or --format json"
        );
    }
    0
}

/// Human-readable scan report. Every string that comes from outside the program (paths,
/// rule ids, generation, format and reason names) is wrapped in `field()`.
///
/// The details come first and the summary last, where a reader of a terminal looks. `saved`: the report is kept.
fn human(r: &ScanReport, saved: bool) -> String {
    use std::fmt::Write as _;

    use imvscan::reporting::escape::field;
    use imvscan::reporting::operator;
    let (c, m, exit_code) = (&r.counts, &r.metrics, r.exit_code);
    let opt = |v: Option<u64>, div: f64| v.map(|x| format!("{:.1}", x as f64 / div)).unwrap_or_else(|| "n/a".into());
    let mut s = String::new();
    let mut detected = r.files.iter().filter(|f| !f.findings.is_empty()).peekable();
    if detected.peek().is_some() {
        let detected = detected.map(|f| serde_json::to_value(f).unwrap_or_default());
        s.push_str(&operator::groups_text(&r.detection_groups));
        let rest = "the JSON report (--format json) lists every file";
        s.push_str(&operator::files_text(detected, "detected", c.files_detected, operator::FILES_TEXT_MAX, rest));
        s.push('\n');
    }
    let mut suspicious = r.files.iter().filter(|f| f.verdict == imvscan::model::Verdict::Suspicious).peekable();
    if suspicious.peek().is_some() {
        let suspicious = suspicious.map(|f| serde_json::to_value(f).unwrap_or_default());
        let (total, rest) = (c.files_suspicious.unwrap_or(0), "the JSON report (--format json) lists every file");
        s.push_str(&operator::files_text(suspicious, "suspicious", total, operator::FILES_TEXT_MAX, rest));
        s.push('\n');
    }
    if c.other_findings.files > 0 {
        let other = r.files.iter().filter(|f| !f.other_findings.is_empty()).map(|f| serde_json::to_value(f).unwrap_or_default());
        let rest = "the JSON report (--format json) lists every file";
        s.push_str(&operator::other_text(other, c.other_findings.files, operator::FILES_TEXT_MAX, rest));
        s.push('\n');
    }
    if c.files_test > 0 {
        let tests = r.files.iter().filter(|f| f.test_file.is_some()).take(operator::FILES_TEXT_MAX);
        let tests: Vec<serde_json::Value> = tests.map(|f| serde_json::to_value(f).unwrap_or_default()).collect();
        s.push_str(&operator::test_files_text(tests.iter(), c.files_test));
        s.push('\n');
    }
    if let Some(o) = &r.baseline_integrity {
        s.push_str(&reporting::baseline::text(&serde_json::to_value(o).unwrap_or_default()));
        s.push('\n');
    }
    if let Some(o) = &r.cms_integrity {
        s.push_str(&reporting::cms_integrity::text(&serde_json::to_value(o).unwrap_or_default()));
        s.push('\n');
    }
    if let Some(o) = &r.observations {
        s.push_str(&reporting::observations::text(&serde_json::to_value(o).unwrap_or_default()));
        s.push('\n');
    }
    if let Some(o) = &r.php_analysis {
        let t = reporting::php_analysis::text(&serde_json::to_value(o).unwrap_or_default());
        if !t.is_empty() {
            s.push_str(&t);
            s.push('\n');
        }
    }
    let findings = std::mem::replace(&mut s, String::from("DETAILS\n"));
    let sm = &r.summary;
    let _ = writeln!(s, "Summary    : {}  (exit {exit_code})  file coverage {}", reporting::result_word(sm.result), sm.file_coverage);
    let _ = writeln!(s, "  Detections : {} in {} file(s)", sm.findings, sm.files_detected);
    let suspicious = sm.files_suspicious.map_or("not known (PHP analysis off)".into(), |n| format!("{n} file(s)"));
    let _ = writeln!(s, "  Suspicious : {suspicious}");
    let _ = writeln!(
        s,
        "  Files      : scanned {}  incomplete {}  skipped by policy {}  containers not unpacked {}",
        sm.files_scanned, sm.files_incomplete, sm.files_skipped, sm.containers_not_unpacked
    );
    let _ =
        writeln!(s, "  Rules      : active {} of {} received  not executed {}", sm.rules_active, sm.rules_received, sm.rules_not_executed);
    let _ =
        writeln!(s, "Scan       : {}  generation {}", field(&r.scan_id), field(r.options["generation"].as_str().unwrap_or("(rules dir)")));
    let sg = &r.signatures;
    let known = |v: &Option<String>| field(v.as_deref().unwrap_or("unknown")).to_string();
    let _ = writeln!(
        s,
        "Signatures : generation {}  created {}",
        field(sg.generation.as_deref().unwrap_or("(rules dir)")),
        known(&sg.created_at)
    );
    for p in &sg.providers {
        let _ = writeln!(
            s,
            "  Provider   : {}  version {}  revision {}  imported {}  rules active {} of {} received",
            field(&p.provider),
            match (&p.version, &p.version_date) {
                (Some(v), Some(d)) => format!("{} ({})", field(v), field(d)),
                _ => "unknown".into(),
            },
            known(&p.revision),
            if p.revision.as_deref().is_some_and(|r| r.starts_with("bundled-")) {
                "with the package".into()
            } else {
                known(&p.imported_at)
            },
            p.rules_active,
            p.rules_received
        );
    }
    for n in &sg.not_used {
        let rules = n.rules_not_used.map_or("unknown".to_string(), |r| r.to_string());
        let _ = writeln!(s, "  NOT USED   : {}  rules {rules}", field(&n.text()));
    }
    for w in &sg.warnings {
        let _ = writeln!(s, "  Warning    : {}: {}", field(&w.provider), field(&w.text));
    }
    for x in sg.provider_states.iter().filter(|x| x.worth_a_line()) {
        let licence = x.licence.as_ref().map(|l| format!("licence {} until {}  ", l.state, l.valid_until)).unwrap_or_default();
        let _ = writeln!(
            s,
            "  States     : {}  {}data {}  rules {}",
            field(&x.provider),
            field(&licence),
            x.database.state,
            x.availability.state
        );
    }
    for e in &sg.excluded_providers {
        let _ = writeln!(s, "  Not in it  : {}: {}", field(&e.provider), field(&e.reasons.join("; ")));
    }
    let _ = writeln!(
        s,
        "Rules      : hash {}  pattern {}  yara {}  unsupported {}  invalid {}  reconciled {}",
        r.rules.totals.hash_rules,
        r.rules.totals.pattern_rules,
        r.rules.totals.yara_rules,
        r.rules.totals.unsupported,
        r.rules.totals.invalid,
        r.rules.reconciled
    );
    let rc = &r.rule_coverage;
    let mut line = format!("active {} of {} received ({:.1}%)", rc.rules_active, rc.rules_received, rc.active_pct);
    if rc.rules_suppressed > 0 {
        let _ = write!(line, ", {} suppressed", rc.rules_suppressed);
    }
    if !rc.formats_not_executed.is_empty() {
        let _ = write!(line, "; formats not executed: {}", field(&rc.formats_not_executed.join(", ")));
    }
    if !rc.formats_partially_executed.is_empty() {
        let _ = write!(line, "; partially executed: {}", field(&rc.formats_partially_executed.join(", ")));
    }
    let _ = writeln!(s, "Rule cov.  : {line}");
    if let Some(given) = &r.roots_given {
        for (root, g) in r.roots.iter().zip(given) {
            if root != g {
                let _ = writeln!(s, "Root       : {} (given as {}; resolved once, nothing below it is followed)", field(root), field(g));
            }
        }
    }
    let _ = writeln!(
        s,
        "Files      : discovered {}  scanned {}  skipped {}  incomplete {}  error {}  detected {}  suspicious {}  test files {}",
        c.files_discovered,
        c.files_scanned,
        c.files_skipped,
        c.files_incomplete,
        c.files_error,
        c.files_detected,
        c.files_suspicious.map_or("unknown".into(), |n| n.to_string()),
        c.files_test
    );
    let _ = writeln!(s, "Cache      : reused {}  hash re-evaluated {}", c.files_cache_hit, c.files_hash_reevaluated);
    let _ = writeln!(
        s,
        "Bytes      : corpus {}  read {}  not read {}  inspected hash {} / pattern {} / yara {}",
        m.corpus_bytes, m.bytes_read, m.bytes_not_read, m.bytes_inspected_hash, m.bytes_inspected_pattern, m.bytes_inspected_yara
    );
    let _ = writeln!(
        s,
        "Time       : load {} ms  scan {} ms  wall {} ms  cpu {} s  peak RSS {} MiB",
        m.load_ms,
        m.scan_ms,
        m.wall_ms,
        opt(m.cpu_time_ms, 1000.0),
        opt(m.peak_rss_bytes, 1_048_576.0)
    );
    let _ = writeln!(
        s,
        "Throughput : effective {:.1} MiB/s (corpus/scan)  read {:.1} MiB/s (read/scan)  {:.0} files/s",
        m.effective_mib_per_sec, m.read_mib_per_sec, m.files_scanned_per_sec
    );
    if let Some(i) = &r.interrupted {
        let _ = writeln!(s, "INTERRUPTED: {}; files not reached were not scanned (partial result)", signal_name(i.code));
    }
    let sc = &r.scope_coverage;
    let excluded = format!("{} policy-excluded{}", sc.policy_excluded, by_reason(&sc.policy_excluded_by_reason));
    let _ = writeln!(s, "Scope      : {}  {excluded}  failed {}", sc.coverage, sc.failed);
    let dc = &r.detection_coverage;
    let _ = write!(s, "Detection  : {}  {} file(s) with an incomplete check{}", dc.coverage, dc.files_partial, by_reason(&dc.by_reason));
    if !dc.providers_not_used.is_empty() {
        let names: Vec<&str> = dc.providers_not_used.iter().map(|p| eligibility::provider_name(p)).collect();
        let _ = write!(s, "  rules of {} not used", field(&names.join(", ")));
    }
    s.push('\n');
    let inc: std::collections::BTreeMap<String, u64> =
        r.counts.incomplete_by_reason.iter().filter(|(_, n)| **n > 0).map(|(k, n)| (k.clone(), *n)).collect();
    let _ = writeln!(s, "Incomplete : {} file(s){}", r.counts.files_incomplete, by_reason(&inc));
    if dc.containers_not_unpacked > 0 {
        let _ = writeln!(
            s,
            "Containers : {} not unpacked{} (outer bytes scanned, members not inspected; does not change the exit code)",
            dc.containers_not_unpacked,
            by_reason(&dc.containers_by_format)
        );
    }
    if let Some(d) = &r.duplicates {
        human_duplicates(&mut s, d);
    }
    let every_file = r.counts.files_incomplete == 0 && r.interrupted.is_none();
    let not_used = sg.not_used.iter().map(|n| eligibility::provider_name(&n.provider)).collect::<Vec<_>>().join(", ");
    let other = &r.counts.other_findings;
    let none = if other.files > 0 { format!("no malware match, {}, please review", other.files_text()) } else { "no rule matched".into() };
    let mut note = match r.result {
        "INCOMPLETE" if every_file && !not_used.is_empty() => {
            format!("  — {none}; every file was scanned, but rules of {} were not used", field(&not_used))
        }
        "INCOMPLETE" if every_file => {
            format!("  — {none}; every file was scanned, but the duplicate analysis is incomplete")
        }
        "INCOMPLETE" if other.files > 0 => format!("  — {none}; some files were not fully scanned"),
        "INCOMPLETE" => "  — some files were not fully scanned".to_string(),
        "COMPLETE_NO_MATCH" if sc.policy_excluded > 0 => {
            format!("  — {none}; complete within policy: {} excluded", sc.policy_excluded)
        }
        "COMPLETE_NO_MATCH" if dc.containers_not_unpacked > 0 => format!("  — {none}; scope complete"),
        "COMPLETE_NO_MATCH" if !rc.complete => format!("  — {none}; every file scanned to its end"),
        "COMPLETE_NO_MATCH" => format!("  — complete coverage of the stored bytes, {none}"),
        "TEST_FILE" if r.counts.files_incomplete == 0 && r.interrupted.is_none() => {
            format!("  — TEST FILE - EICAR, harmless; {}", imvscan::reporting::other::beside_a_test_file(Some(other.files)))
        }
        "DETECTED" | "SUSPICIOUS" | "TEST_FILE" if r.counts.files_incomplete > 0 => {
            format!("  — coverage PARTIAL: {} file(s) incomplete", r.counts.files_incomplete)
        }
        "DETECTED" | "SUSPICIOUS" | "TEST_FILE" if r.interrupted.is_some() => {
            "  — coverage PARTIAL: interrupted before every file was reached".to_string()
        }
        "DETECTED" | "SUSPICIOUS" if sc.policy_excluded > 0 => format!("  — complete within policy: {} excluded", sc.policy_excluded),
        _ => String::new(),
    };
    if dc.containers_not_unpacked > 0 && r.result != "INCOMPLETE" {
        let _ = write!(note, "; {} container(s) not unpacked (counted separately, not incomplete)", dc.containers_not_unpacked);
    }
    if r.php_analysis.is_none() {
        note += if note.is_empty() { "  — PHP analysis off" } else { "; PHP analysis off" };
    }
    // Signatures that could not be executed belong to the result, not only to the coverage lines.
    if !rc.complete {
        let sep = if note.is_empty() { "  —" } else { ";" };
        let _ = write!(note, "{sep} {} of {} received rules NOT executed", rc.not_executed(), rc.rules_received);
        let formats: Vec<&str> = rc.formats_not_executed.iter().chain(&rc.formats_partially_executed).map(String::as_str).collect();
        if !formats.is_empty() {
            let _ = write!(note, " (formats: {})", field(&formats.join(", ")));
        }
    }
    if exit_code == EXIT_INTERNAL {
        note += "; OPERATIONAL FAILURE: the result was not recorded, see stderr";
    }
    let _ = writeln!(s, "Result     : {}  (exit {exit_code}){note}\n", reporting::result_word(r.result));
    // The page of the latest completed scan needs no id; one that ended early does.
    let page = "imvscan report html";
    let page = if r.interrupted.is_some() { reporting::command(page, &r.scan_id, "SCAN") } else { page.into() };
    let saved = saved.then(|| format!("{}; as a page: {page} --output FILE", r.scan_id));
    let add = operator::Added { compared: None, saved };
    s + &findings + &operator::summary_text(&operator::Head::of(r), &r.overview, &add)
}

/// Limits of the duplicate section; the JSON report lists more.
const DUP_GROUPS_MAX: usize = 20;
const DUP_PATHS_MAX: usize = 10;
const DUP_OTHER_MAX: usize = 10;

/// The duplicate section of the human report: bounded, with a count of what is not shown.
fn human_duplicates(s: &mut String, d: &DuplicateReport) {
    use std::fmt::Write as _;

    use imvscan::reporting::escape::field;
    // A lossy path alone could stand for several files: add its exact bytes.
    let name = |p: &PathName| match &p.path_hex {
        None => field(&p.path).to_string(),
        Some(h) => format!("{}  (path not valid UTF-8; bytes in hex: {h})", field(&p.path)),
    };
    // `listed` are in the report; `omitted` more were only counted there.
    let more = |s: &mut String, indent: &str, listed: usize, omitted: u64, max: usize, what: &str| {
        let hidden = listed.saturating_sub(max) as u64 + omitted;
        if hidden > 0 {
            let json = if omitted == 0 { "all are in the JSON report".into() } else { format!("the JSON report lists {listed}") };
            let _ = writeln!(s, "{indent}... {hidden} more {what} not shown (limit {max}; {json})");
        }
    };
    let g = &d.size_groups;
    let _ = writeln!(
        s,
        "Duplicates : {}  size groups {}: confirmed {}  distinct {}  unresolved {}  ({}, files of at least {} bytes)",
        if d.complete { "COMPLETE" } else { "INCOMPLETE" },
        g.examined,
        g.confirmed,
        g.distinct,
        g.unresolved,
        d.algorithm,
        d.min_size
    );
    let _ = write!(
        s,
        "             {} duplicate group(s), {} redundant copies, {} bytes recoverable (allocated)",
        d.groups_total, d.redundant_copies, d.recoverable_bytes
    );
    if d.groups_sharing_unknown > 0 {
        let _ = write!(s, "; {} group(s) not counted: physical sharing unknown", d.groups_sharing_unknown);
    }
    let _ = writeln!(s, "\n             read for the comparison: {} bytes", d.reads.partial_bytes + d.reads.full_bytes);
    if d.groups_total > 0 {
        let _ = writeln!(
            s,
            "             {} group(s) in more than one site, {} with a detected or suspicious copy",
            d.groups_in_several_sites, d.groups_to_review
        );
    }
    if d.objects_not_examined > 0 {
        let _ = writeln!(s, "             {} object(s) could not take part (not readable or changed)", d.objects_not_examined);
    }
    for x in d.groups.iter().take(DUP_GROUPS_MAX) {
        let space = match x.recoverable_bytes {
            Some(n) => format!("{n} bytes recoverable"),
            None => "physical sharing unknown, no savings claimed".into(),
        };
        let _ = writeln!(
            s,
            "  DUPLICATE  {} copies of {} bytes, {space}  sha256 {}",
            x.copies.len() as u64 + x.copies_omitted,
            x.size,
            x.sha256
        );
        if x.copies_detected + x.copies_suspicious > 0 {
            let _ = writeln!(s, "    REVIEW: {} of these copies detected, {} suspicious", x.copies_detected, x.copies_suspicious);
        }
        if x.sites_total > 1 {
            let of = |d: &imvscan::intel::duplicates::Site| format!("{}: {}", d.copies, name(&d.directory));
            let sites: Vec<String> = x.sites.iter().take(DUP_PATHS_MAX).map(of).collect();
            let _ = writeln!(s, "    in {} sites (copies: site)  {}", x.sites_total, sites.join("  "));
        }
        let paths = || x.copies.iter().flat_map(|c| c.paths.iter().enumerate());
        for (i, p) in paths().take(DUP_PATHS_MAX) {
            let _ = writeln!(s, "    {}{}", name(p), if i > 0 { "  (hardlink of the path above, no space recoverable)" } else { "" });
        }
        let omitted = x.copies_omitted + x.copies.iter().map(|c| c.paths_omitted).sum::<u64>();
        more(s, "    ", paths().count(), omitted, DUP_PATHS_MAX, "path(s)");
    }
    more(s, "  ", d.groups.len(), d.groups_omitted, DUP_GROUPS_MAX, "duplicate group(s)");
    for x in d.unresolved.iter().take(DUP_OTHER_MAX) {
        let _ = writeln!(
            s,
            "  UNRESOLVED {} of {} files of {} bytes, {} bytes to verify",
            x.members.len() as u64 + x.members_omitted,
            x.inodes,
            x.size,
            x.bytes_to_verify
        );
        for m in x.members.iter().take(DUP_PATHS_MAX) {
            let cause = serde_json::to_value(m.cause).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
            let _ = writeln!(s, "    {}  [{cause}]", name(&m.path));
        }
        more(s, "    ", x.members.len(), x.members_omitted, DUP_PATHS_MAX, "file(s)");
    }
    more(s, "  ", d.unresolved.len(), d.unresolved_omitted, DUP_OTHER_MAX, "unresolved group(s)");
    for x in d.hardlinks.iter().take(DUP_OTHER_MAX) {
        let _ = writeln!(s, "  HARDLINKED {} paths of one file, no space recoverable", x.paths.len() as u64 + x.paths_omitted);
        for p in x.paths.iter().take(DUP_PATHS_MAX) {
            let _ = writeln!(s, "    {}", name(p));
        }
        more(s, "    ", x.paths.len(), x.paths_omitted, DUP_PATHS_MAX, "path(s)");
    }
    more(s, "  ", d.hardlinks.len(), d.hardlinks_omitted, DUP_OTHER_MAX, "hardlinked file(s)");
}

/// Write a report to the file the operator named (`scan --output`, `report html --output`):
/// atomically, mode 0640 or less. The only writer of such a file.
pub(crate) fn write_report_file(path: &std::path::Path, text: &str) -> Result<(), String> {
    write_file(path, |w| w.write_all(text.as_bytes()))
}

fn write_file(path: &std::path::Path, write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>) -> Result<(), String> {
    imvscan::platform::write_operator_file(path, write).map_err(|e| report_file_error(path, e))
}

fn report_file_error(path: &std::path::Path, e: std::io::Error) -> String {
    format!("cannot write report {}: {e}", path.display())
}

/// Asked before the work starts, so that no scan runs for a report that cannot be written.
pub(crate) fn check_report_file(path: &std::path::Path) -> Result<(), String> {
    imvscan::platform::check_operator_file(path).map(drop).map_err(|e| report_file_error(path, e))
}

/// ` (a 1, b 2)` for a non-empty count map, else nothing.
fn by_reason(m: &std::collections::BTreeMap<String, u64>) -> String {
    if m.is_empty() {
        return String::new();
    }
    format!(" ({})", m.iter().map(|(k, v)| format!("{} {v}", imvscan::reporting::escape::field(k))).collect::<Vec<_>>().join(", "))
}
