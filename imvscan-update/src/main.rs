// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The updater: set up a provider, keys, downloads and their use
// Implements: ADR-034, ADR-037
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — command line of the updater
// =============================================================================
//! The only program of iMVScan with network code; the connection itself is in [`https`]. It starts no other
//! program. In every command the connection is closed and the key is erased before a downloaded file is read.

mod https;
mod key;
mod line;
mod local;
mod output;
#[cfg(test)]
#[path = "../../tests/support/private_dir.rs"]
mod private_dir;
mod rules;
mod settings;
mod setup;
mod trial;

use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, CommandFactory, Parser, Subcommand};
use https::{Https, Redirects};
use imvscan::config::{CliOverrides, Config, Loaded};
use imvscan::feeds::download::{self, Failure, Fetch, FileResult, Reply, Validators};
use imvscan::feeds::{self, BUNDLED, ProviderStatus, Registry, validity};
use imvscan::generation::update::{NotNow, Options, Outcome, SETTLE};
use imvscan::generation::{self, update};
use imvscan::governor::{JobKind, heavy};
use imvscan::platform::disk;
use imvscan::platform::failure::fault_error;
use imvscan::platform::paths::Paths;
use imvscan::platform::rfc3339_utc;
use imvscan::reporting::command;
use imvscan::state::{Db, rules_wait};
use line::Line;
use output::{complain, say};

const OK: u8 = 0;
/// A download or an update failed, wholly or in part. The rules in use were not made worse.
const FAILED: u8 = 2;
/// Refused, or the settings are not usable.
const REFUSED: u8 = 3;
const INTERNAL: u8 = 4;

/// The command line library wants a text that lives as long as the program.
fn version_text() -> &'static str {
    imvscan::reporting::version_text().leak()
}

#[derive(Parser)]
#[command(
    name = "imvscan-update",
    version = version_text(),
    about = "Get signature files of providers and put them into use",
    disable_help_subcommand = true
)]
struct Cli {
    /// Use DIR instead of the system directories.
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up a provider: files, key and first update. Nothing changes before the last question.
    Setup(setup::SetupArgs),
    /// Get new files and put them into use.
    ///
    /// One download runs at a time. `update.max_download_kib_per_second` in imvscan.toml limits its speed. With `governor.preset =
    /// "auto"` no download starts while the server is overloaded, except when the last good update was 7 days ago or longer, or the
    /// licence ends within 3 days. The waiting times of the providers always apply.
    Update {
        /// Provider id; without it, every provider that is set up.
        provider: Option<String>,
        /// Take the new files once although more than half of the rules are gone.
        #[arg(long)]
        accept_fewer: bool,
    },
    /// The key of a provider.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Check the settings of a provider. Sends nothing.
    Test {
        /// Provider id.
        provider: String,
    },
    /// Switch a provider on.
    Enable {
        /// Provider id.
        provider: String,
    },
    /// Switch a provider off: its rules are not used any more.
    Disable {
        /// Provider id.
        provider: String,
        /// Also remove the local copies of its files, and the older rules that contain them.
        #[arg(long)]
        delete_data: bool,
    },
    #[command(about = about_rules())]
    Rules,
    /// Only download; for the timer. `apply` puts the files into use.
    Download,
    /// Put into use what was downloaded, and read local directories; for the timer. Uses no network.
    Apply,
    /// Print a manual page, or the names of all (make docs).
    #[command(name = "__generate", hide = true)]
    Generate { page: Option<String> },
}

fn about_rules() -> &'static str {
    if imvscan::ruleset::updates_available() {
        "Get the free rule set of iMVScan from GitHub, check its signature and put it into use. Needs no key"
    } else {
        "Signed updates of the free rules. Not available in this version: new rules come with a new imvscan package"
    }
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Store a key. It is asked for without being shown.
    Set {
        /// Provider id.
        provider: String,
        #[command(flatten)]
        from: KeySource,
    },
    /// Whether a key is stored. Says nothing about a subscription.
    Status {
        /// Provider id.
        provider: String,
    },
    /// Remove the stored key.
    Remove {
        /// Provider id.
        provider: String,
    },
}

#[derive(Args, Default)]
#[group(multiple = false)]
struct KeySource {
    /// Read the key from a file; the file is not changed.
    #[arg(long = "key-file", value_name = "FILE")]
    file: Option<PathBuf>,
    /// Read the key from standard input.
    #[arg(long = "key-stdin")]
    stdin: bool,
}

impl KeySource {
    fn given(&self) -> bool {
        self.stdin || self.file.is_some()
    }
    fn read(&self) -> Result<key::Key, String> {
        match &self.file {
            Some(f) => key::from_file(f),
            None if self.stdin => key::from_stdin(),
            None => key::ask(),
        }
    }
}

/// The manual pages, from the command tree (ADR-043): "man/NAME.1", or their names.
fn manual(page: Option<&str>) -> u8 {
    fn pages(c: &clap::Command, name: &str, out: &mut Vec<(String, clap::Command)>) {
        out.push((format!("man/{name}.1"), c.clone()));
        for s in c.get_subcommands().filter(|s| !s.is_hide_set()) {
            pages(s, &format!("{name}-{}", s.get_name()), out);
        }
    }
    // Without the commit: the pages are the same for every build.
    let mut tree = Cli::command().version(env!("CARGO_PKG_VERSION"));
    tree.build();
    let mut all = Vec::new();
    pages(&tree, "imvscan-update", &mut all);
    let Some(page) = page else {
        output::raw(&all.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join("\n"));
        return OK;
    };
    let Some((name, c)) = all.into_iter().find(|(n, _)| n == page) else { return refuse("no such page") };
    let mut buf = Vec::new();
    let man = clap_mangen::Man::new(c).source(concat!("imvscan ", env!("CARGO_PKG_VERSION"))).manual("iMVScan Manual");
    if man.render(&mut buf).is_err() {
        return INTERNAL;
    }
    let mut s = String::from_utf8_lossy(&buf).into_owned();
    if name == "man/imvscan-update.1" {
        s.push_str(EXIT_STATUS);
    }
    output::raw(s.trim_end());
    OK
}

const EXIT_STATUS: &str = r#".SH "EXIT STATUS"
.TP
\fB0\fR
Done. Also when nothing was new, or when it is too early for the next request.
.TP
\fB2\fR
A download or an update failed, wholly or in part. The rules in use are kept.
.TP
\fB3\fR
Refused, or the settings cannot be used. Nothing changed.
.TP
\fB4\fR
Internal error.
.SH "SEE ALSO"
\fBimvscan\fR(1), \fBimvscan\-feeds\fR(1)
"#;

fn refuse(s: impl std::fmt::Display) -> u8 {
    complain(&s.to_string());
    REFUSED
}

fn now() -> String {
    rfc3339_utc(SystemTime::now())
}
fn unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
/// "2026-12-24 08:15 UTC"
fn clock(unix: i64) -> String {
    let t = rfc3339_utc(UNIX_EPOCH + Duration::from_secs(u64::try_from(unix).unwrap_or(0)));
    format!("{} {} UTC", &t[..10], &t[11..16])
}

/// The key must not get into a core dump, nor can another process of the same user read it.
fn harden() -> Result<(), String> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) }).map_err(|e| e.to_string())?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|e| e.to_string())
}

/// Help, version, or a command line that cannot be used. Without a command: the short help, and still a refusal.
fn not_a_command(mut e: clap::Error) -> u8 {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    // An internal command is not proposed for a name that is like it.
    if let Some(ContextValue::Strings(v)) = e.get(ContextKind::SuggestedSubcommand)
        && v.iter().any(|s| s.starts_with("__"))
    {
        e.remove(ContextKind::SuggestedSubcommand);
    }
    let text = e.render().to_string();
    match e.kind() {
        ErrorKind::DisplayVersion => {
            output::raw(text.trim_end());
            OK
        }
        ErrorKind::DisplayHelp => {
            say(text.trim_end());
            OK
        }
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            say(text.trim_end());
            REFUSED
        }
        ErrorKind::MissingSubcommand => {
            // "imvscan-update key": the help of the command that needs another word.
            let typed = match e.get(ContextKind::InvalidSubcommand) {
                Some(ContextValue::String(s)) => s.clone(),
                _ => String::new(),
            };
            let mut c = Cli::command();
            c.build();
            for w in typed.split(' ').skip(1) {
                if let Some(s) = c.find_subcommand(w).cloned() {
                    c = s;
                }
            }
            say(c.render_help().to_string().trim_end());
            REFUSED
        }
        // It repeats what was typed, so it is escaped.
        _ => {
            output::usage(&text);
            REFUSED
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => return ExitCode::from(not_a_command(e)),
    };
    if let Cmd::Generate { page } = &cli.cmd {
        return ExitCode::from(manual(page.as_deref()));
    }
    if let Err(e) = harden() {
        complain(&format!("this process cannot be protected against core dumps: {e}"));
        return ExitCode::from(INTERNAL);
    }
    let paths = match Paths::resolve(cli.root.as_deref(), false) {
        Ok(p) => p,
        Err(e) => return ExitCode::from(refuse(e)),
    };
    ExitCode::from(run(&paths, &cli.cmd))
}

fn run(p: &Paths, cmd: &Cmd) -> u8 {
    let done = match cmd {
        Cmd::Setup(a) => setup::run(p, a),
        Cmd::Update { provider, accept_fewer } => updates(p, provider.as_deref(), *accept_fewer, Part::Both, &mut not_recorded),
        Cmd::Rules => rules::run(p),
        Cmd::Download => updates(p, None, false, Part::Download, &mut not_recorded),
        Cmd::Apply => updates(p, None, false, Part::Apply, &mut not_recorded),
        Cmd::Key { cmd } => keys(p, cmd),
        Cmd::Test { provider } => test(p, provider),
        Cmd::Enable { provider } => switch(p, provider, true, false),
        Cmd::Disable { provider, delete_data } => switch(p, provider, false, *delete_data),
        Cmd::Generate { page } => Ok(manual(page.as_deref())),
    };
    done.unwrap_or_else(refuse)
}

fn registry(p: &Paths) -> Result<Registry, String> {
    Registry::load(p).map_err(|e| e.0)
}

/// A provider whose files are not part of the package.
fn provider(p: &Paths, id: &str) -> Result<(Registry, ProviderStatus), String> {
    let reg = registry(p)?;
    let st = reg.get(id, p, &now()[..10]).ok_or_else(|| {
        if reg.undefined.contains_key(id) {
            return reg.unknown(p, id);
        }
        let known: Vec<&str> = reg.defs.values().filter(|d| d.acquisition.method != BUNDLED).map(|d| d.provider.id.as_str()).collect();
        format!("there is no provider '{id}'; known are: {}", known.join(", "))
    })?;
    if st.acquisition_method == BUNDLED {
        return Err(format!("the rules of {} are part of the package and are updated with it", st.name));
    }
    Ok((reg, st))
}

fn config(p: &Paths) -> Result<Loaded, String> {
    Loaded::load(p, &CliOverrides::default()).map_err(|e| e.0)
}

/// Compile rules as a job of the server: one at a time with scans, and governed like one. `of`: whose files it uses; attempts in a row
/// that could not are counted.
fn governed<T>(p: &Paths, cfg: &Config, of: Option<&str>, work: impl FnOnce(&heavy::Gate) -> T) -> Result<T, String> {
    let r = heavy::run((p, cfg), JobKind::SignatureCompile, &p.signatures, heavy::wait(), &mut say, work);
    if let Some(id) = of {
        used(p, id, r.as_ref().err().map(heavy::HeavyError::why));
    }
    r.map_err(|e| format!("{e}. The rules in use were not changed; the next run or scan tries again"))
}

/// Record that an update of `id` could use its files, or why it could not.
fn used(p: &Paths, id: &str, why_not: Option<String>) {
    if let Err(e) = rules_wait::note(&p.db_file(), id, why_not.as_deref(), unix()) {
        complain(&format!("cannot record whether the files of {id} wait: {e}"));
    }
}

// ---------------------------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Both,
    Download,
    Apply,
}

/// The connection to one provider, with its key. Both end when this is dropped.
struct Connection<'a> {
    https: &'a Https,
    address: String,
    key: Option<key::Key>,
}

impl Fetch for Connection<'_> {
    fn get(&mut self, file: &str, known: &Validators, out: &mut dyn Write, max: u64) -> Result<Reply, Failure> {
        if !file.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
            return Err(Failure::new("not_found"));
        }
        let r = self.https.get(key::address(&self.address, self.key.as_ref(), file), Redirects::Never, known, out, max)?;
        // They are stored: a server that puts the key into one gets no condition next time.
        let safe = |t: &String| !self.key.as_ref().is_some_and(|k| k.is_in(t));
        Ok(match r {
            Reply::New(v) => Reply::New(Validators { etag: v.etag.filter(safe), last_modified: v.last_modified.filter(safe) }),
            r => r,
        })
    }
}

/// Why an update asked the provider for nothing.
enum NotRun {
    /// It cannot be recorded.
    NotRecorded(String),
    /// The waiting time is not over. This was said already.
    TooEarly,
}

fn not_recorded(st: &ProviderStatus, why: NotRun) {
    if let NotRun::NotRecorded(why) = why {
        complain(&format!("{}: the update did not run, because it cannot be recorded: {why}", st.name));
    }
}

/// `stopped` is told when an update did not run at all.
fn updates(
    p: &Paths,
    only: Option<&str>,
    accept_fewer: bool,
    part: Part,
    stopped: &mut dyn FnMut(&ProviderStatus, NotRun),
) -> Result<u8, String> {
    let (reg, providers) = match only {
        Some(id) => {
            let (reg, st) = provider(p, id)?;
            (reg, vec![st])
        }
        None => {
            let reg = registry(p)?;
            for t in reg.left_out(p) {
                complain(&t);
            }
            let own = |st: &ProviderStatus| st.enabled && st.acquisition_method != BUNDLED;
            let ready = |st: &ProviderStatus| own(st) && (st.import_dir.is_some() || download::permitted(st).is_ok());
            let v: Vec<_> = reg.status(p, &now()[..10]).into_iter().filter(ready).collect();
            (reg, v)
        }
    };
    if providers.is_empty() {
        say("No provider is set up for updates. To set one up: imvscan-update setup PROVIDER");
        return Ok(OK);
    }
    let cfg = config(p)?.config;
    let mut worst = OK;
    let mut held: Vec<OwnedFd> = Vec::new();
    if part != Part::Apply {
        // The connection and every key are gone at the end of this block.
        let https = Https::new(&cfg.update);
        let mut line = Line::new(p, &cfg);
        for st in providers.iter().filter(|st| st.import_dir.is_none()) {
            let (code, lock) = fetch(p, st, accept_fewer, (&https, &mut line), disk::Level::defer(&cfg.limits), stopped);
            worst = worst.max(code);
            held.extend(lock);
        }
    }
    if part == Part::Download {
        return Ok(worst);
    }
    for st in &providers {
        let r = if st.import_dir.is_some() {
            let settle = if fault_error("short_timeouts") { Duration::ZERO } else { SETTLE };
            let o = Options { accept_fewer, settle, disk_defer: disk::Level::defer(&cfg.limits) };
            governed(p, &cfg, Some(&st.id), |gate| update::update(p, &reg, st, &now(), cfg.limits.memory_budget_mib, &o, gate).map(Some))
        } else {
            if part == Part::Apply {
                match download::lock(p, &st.id) {
                    Ok(l) => held.push(l),
                    Err(e) => {
                        complain(&e.0);
                        worst = worst.max(FAILED);
                        continue;
                    }
                }
            }
            governed(p, &cfg, Some(&st.id), |gate| update::apply(p, &reg, st, &now(), cfg.limits.memory_budget_mib, gate))
        };
        let r = match r {
            Ok(r) => r,
            Err(why) => {
                complain(&format!("{}: {why}", st.name));
                worst = worst.max(FAILED);
                continue;
            }
        };
        match r {
            Ok(None) => {}
            Ok(Some(o)) => {
                if o.reason == Some("busy") {
                    used(p, &st.id, Some("another compile or activation was running".into()));
                }
                worst = worst.max(show(st, &o));
            }
            Err(e) => {
                stopped(st, NotRun::NotRecorded(e.to_string()));
                worst = worst.max(FAILED);
            }
        }
    }
    Ok(worst)
}

/// When the files were requested that wait to be used.
fn waiting_since(p: &Paths, st: &ProviderStatus) -> Option<String> {
    let db = Db::open_read(&p.db_file()).ok()?;
    db.feed_update_waiting(&st.id).ok()?.map(|u| u.started_at)
}

/// Why the download of a provider does not wait for a calmer server.
fn cannot_wait(p: &Paths, st: &ProviderStatus) -> Option<String> {
    if let Some(l) = st.licence.as_ref().filter(|l| (0..=line::LAST_DAYS).contains(&l.days_left)) {
        return Some(format!("the licence ends on {}", l.valid_until));
    }
    let last = Db::open_read(&p.db_file()).and_then(|db| db.feed_update_history(&st.id)).ok().and_then(|h| h.last_success);
    let day = |t: &str| validity::day_number(t.get(..10)?);
    match last.and_then(|u| Some(day(&now())? - day(&u.completed_at?)?)) {
        None => Some("there was no successful update yet".into()),
        Some(n) => (n >= line::OLD_DAYS).then(|| format!("the last successful update was {n} days ago")),
    }
}

/// Download the files of one provider. The lock is held as long as they wait to be applied.
fn fetch(
    p: &Paths,
    st: &ProviderStatus,
    accept_fewer: bool,
    (https, line): (&Result<Https, Failure>, &mut Line<'_>),
    disk_defer: disk::Level,
    stopped: &mut dyn FnMut(&ProviderStatus, NotRun),
) -> (u8, Option<OwnedFd>) {
    let refused = |why: String| (refuse(format!("{}: {why}", st.name)), None);
    if let Err(why) = download::permitted(st) {
        return refused(why);
    }
    let lock = match download::lock(p, &st.id) {
        Ok(l) => l,
        Err(e) => return refused(e.0),
    };
    // Files that a long scan kept from being used come first. Another download would replace them, and that could go on for days.
    if !accept_fewer
        && !trial::untried(p, st)
        && let Some(since) = waiting_since(p, st)
    {
        say(&format!(
            "{}: the files that were downloaded at {since} are not in use yet. They are used first; nothing is downloaded now.",
            st.name
        ));
        stopped(st, NotRun::TooEarly);
        return (OK, Some(lock));
    }
    match update::may_download(p, st, unix()) {
        Ok(()) => {}
        // Once for each new key: this run is recorded, and then the key is older than it.
        Err(NotNow::Wait(_)) if trial::untried(p, st) => {}
        Err(NotNow::Wait(at)) => {
            say(&format!(
                "{}: no download before {} (waiting time of iMVScan between two downloads, or longer if the provider asks for it).",
                st.name,
                clock(at)
            ));
            stopped(st, NotRun::TooEarly);
            return (OK, Some(lock));
        }
        Err(NotNow::Refused(why)) => return refused(why),
        Err(NotNow::State(e)) => return refused(e.to_string()),
    }
    // Not recorded as an attempt: after space is free, the download does not have to wait.
    if let Some(why) = disk::low(&p.feeds_state, disk_defer) {
        complain(&format!(
            "{}: postponed, nothing was downloaded: {why}. Free some space, or lower limits.disk_defer_percent and limits.disk_defer_mib",
            st.name
        ));
        return (FAILED, Some(lock));
    }
    let https = match https {
        Ok(h) => h,
        Err(f) => {
            let (text, action) = download::explain(f.code, None);
            return refused(format!("{text}. {}", action.unwrap_or_default()));
        }
    };
    let key = match key::load(p, st) {
        Ok(k) => k,
        Err(e) => return refused(e),
    };
    // Not recorded as an attempt either: the next run does not have to wait.
    let turn = match line.turn(|| cannot_wait(p, st)) {
        Ok(t) => t,
        Err(why) => {
            complain(&format!("{}: postponed, nothing was downloaded: {why}", st.name));
            return (FAILED, Some(lock));
        }
    };
    say(&format!("{}: downloading {} files ...", st.name, download::wanted(st).len()));
    let mut c = Connection { https, address: st.address.clone().unwrap_or_default(), key };
    let r = update::fetch(p, st, accept_fewer, &mut c);
    drop(c);
    drop(turn);
    match r {
        Ok(None) => (OK, Some(lock)),
        Ok(Some(o)) => (show(st, &o), None),
        Err(e) => {
            stopped(st, NotRun::NotRecorded(e.to_string()));
            (FAILED, None)
        }
    }
}

/// The files that did not come, each with its reason.
fn missing(files: &[FileResult]) -> String {
    let mut s = String::new();
    let mut last = None;
    for f in files.iter().filter(|f| !f.arrived()) {
        let (text, action) = download::explain(&f.result, f.http);
        s += &format!("  {}: {text}\n", f.file);
        last = action.or(last);
    }
    last.map_or(s.clone(), |a| format!("{s}  {a}.\n"))
}

fn show(st: &ProviderStatus, o: &Outcome) -> u8 {
    let count = |n: Option<u64>| n.map_or("unknown".to_string(), |n| n.to_string());
    let rules = format!("{} active rules, {} before", count(o.rules_after), count(o.rules_before));
    let mut s = missing(&o.databases);
    let detail = o.detail.as_deref().map(|d| format!(" {d}.")).unwrap_or_default();
    s += &match (o.outcome, o.reason) {
        ("updated", _) => {
            format!("{}: updated. {rules}. Generation {} is active.{detail}", st.name, o.generation_after.as_deref().unwrap_or("?"))
        }
        ("unchanged", _) => format!("{}: nothing new. {} active rules.{detail}", st.name, count(o.rules_after)),
        ("not_activated", _) => {
            format!("{}: new files are ready but not in use, because you chose a generation. {rules}.{detail}", st.name)
        }
        ("deferred", _) => format!("{}: postponed.{detail}", st.name),
        (_, Some("some_files_failed")) => format!("{}: FAILED in part.{detail}", st.name),
        _ => format!("{}: FAILED.{detail} The rules in use were not changed.", st.name),
    };
    say(&output::plain(&s));
    if matches!(o.outcome, "failed" | "deferred") { FAILED } else { OK }
}

// ---------------------------------------------------------------------------------------------
// Keys, checks, switches
// ---------------------------------------------------------------------------------------------

fn keys(p: &Paths, cmd: &KeyCmd) -> Result<u8, String> {
    match cmd {
        KeyCmd::Set { provider: id, from } => {
            let (_, st) = provider(p, id)?;
            if st.credential_ref.is_none() {
                return Err(format!("{} needs no key", st.name));
            }
            key::store(p, &st, &from.read()?)?;
            say(&format!("The key of {} is stored. Whether the provider accepts it shows with the next download.", st.name));
        }
        KeyCmd::Status { provider: id } => {
            let (_, st) = provider(p, id)?;
            say(&format!("Key of {}: {}. This does not show whether a subscription is valid.", st.name, st.credential));
        }
        KeyCmd::Remove { provider: id } => {
            let (_, st) = provider(p, id)?;
            let was = key::remove(p, &st)?;
            say(if was { "The key is removed." } else { "There was no key." });
            if has_files(p, &st.id) {
                say(&format!(
                    "The downloaded files stay in use; to remove them: {} --delete-data",
                    command("imvscan-update disable", &st.id, "PROVIDER")
                ));
            }
        }
    }
    Ok(OK)
}

/// Files of the provider are here: imported, downloaded and waiting, or in rules that are kept. What cannot be read is not claimed.
fn has_files(p: &Paths, id: &str) -> bool {
    let contains = |g: &String| generation::read_manifest(p, g).is_ok_and(|m| m.snapshot_of(id).is_some());
    feeds::snapshots(p, id).is_ok_and(|v| !v.is_empty())
        || imvscan::platform::regular_entries(&p.feeds_state.join(id).join("incoming")).is_ok_and(|v| !v.is_empty())
        || generation::list(p).is_ok_and(|v| v.iter().any(contains))
}

fn test(p: &Paths, id: &str) -> Result<u8, String> {
    let (_, st) = provider(p, id)?;
    let mut bad = false;
    let mut line = |what: &str, r: Result<String, String>| {
        bad |= r.is_err();
        let (word, text) = r.map_or_else(|e| ("NO", e), |t| ("OK", t));
        say(&output::plain(&format!("{word:3} {what}: {text}")));
    };
    line("Use of the provider", st.importable().map(|()| "switched on and permitted by your settings".into()));
    match &st.import_dir {
        Some(d) => line(
            "Local directory",
            local::in_directory(d, &st).map_err(|e| format!("{} cannot be read: {}", d.display(), e.kind())).and_then(|f| {
                if f.is_empty() {
                    Err(format!("{} has no file of this provider", d.display()))
                } else {
                    Ok(format!("{} files in {}", f.len(), d.display()))
                }
            }),
        ),
        None => {
            line(
                "Download by iMVScan",
                download::permitted(&st).map(|()| format!("permitted, {} files selected", download::wanted(&st).len())),
            );
            if st.credential_ref.is_some() {
                line("Key", key::load(p, &st).map(|_| "stored, and has the form of a key".into()));
            }
            let cfg = config(p)?.config;
            line(
                "Certificates of this system",
                Https::new(&cfg.update).map(|_| "found".into()).map_err(|f| download::explain(f.code, None).0),
            );
            if download::permitted(&st).is_ok() {
                let next = update::next_download(p, &st).map_err(|e| e.to_string())?.filter(|t| *t > unix());
                say(&format!("    Next download possible: {}", next.map_or("now".into(), clock)));
            }
        }
    }
    if let Some(why) = st.import_dir.as_deref().and_then(|d| local::timer_problem(d, &st)) {
        say(&format!("    {why}"));
    }
    let key_counts = st.import_dir.is_none() && st.credential_ref.is_some() && download::permitted(&st).is_ok();
    say(if key_counts {
        "Nothing was sent. Whether the provider accepts the key shows with the first download."
    } else {
        "Nothing was sent."
    });
    Ok(if bad { REFUSED } else { OK })
}

fn switch(p: &Paths, id: &str, on: bool, delete: bool) -> Result<u8, String> {
    // Without a definition a provider can still be switched off: that is the way to go on without it.
    let name = if !on && registry(p)?.undefined.contains_key(id) { id.to_string() } else { provider(p, id)?.1.name };
    settings::write(p, id, &settings::plan(p, id, &[("feed", "enabled", on.to_string())], &[])?)?;
    let reg = registry(p)?;
    if on {
        let st = provider(p, id)?.1;
        if let Err(why) = st.importable() {
            return Err(format!(
                "{} is switched on but cannot be used: {why}. To set it up: {}",
                st.name,
                command("imvscan-update setup", id, "PROVIDER")
            ));
        }
        say(&format!("{} is switched on. To get its files: {}", st.name, command("imvscan-update update", id, "PROVIDER")));
        return Ok(OK);
    }
    say(&format!("{name} is switched off. The next scan does not use its rules."));
    if !delete {
        if has_files(p, id) {
            say(&format!("Its files are still here; to remove them: {} --delete-data", command("imvscan-update disable", id, "PROVIDER")));
        }
        return Ok(OK);
    }
    let _lock = download::lock(p, id).map_err(|e| e.0)?;
    let cfg = config(p)?.config;
    let budget = cfg.limits.memory_budget_mib;
    let contains = |g: String| generation::read_manifest(p, &g).map(|m| m.snapshot_of(id).is_some());
    let active = generation::current(p).map_err(|e| e.0)?.map(contains).transpose().map_err(|e| e.0)?;
    if active == Some(true) {
        let o = governed(p, &cfg, None, |gate| generation::compile(p, &reg, &now(), true, budget, gate))?
            .map_err(|e| format!("the rules without {name} cannot be compiled, so nothing was removed: {e}"))?;
        if !o.activated {
            return Err("the rules without this provider were not activated, so nothing was removed".into());
        }
    }
    let r = generation::retention::remove_provider(p, id).map_err(|e| e.0)?;
    say(&r
        .text()
        .map_or("There were no local copies.".into(), |t| format!("{t}. A return to rules that contain them is not possible any more.")));
    if let Some(x) = r.problem_text() {
        complain(&x);
        return Ok(FAILED);
    }
    Ok(OK)
}
