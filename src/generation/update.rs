// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Update of a provider from the directory of its own download tool: read, compare, compile, check, activate
// Implements: ADR-037, ADR-040, ADR-042
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — provider update without network code
// =============================================================================
//! New files of one provider become the active rules, or everything stays as it was.
//!
//! The files come from a directory of this computer (`import_dir`), into which for example the provider's own
//! tool writes, or from a download ([`crate::feeds::download`]). There is no network code here.
//!
//! * Files that are still being written are not taken: nothing in the directory may have changed for a
//!   time, and nothing may change while it is read.
//! * The same content is `unchanged`: no new snapshot, and the data does not get younger.
//! * New files are compiled before they become a snapshot. They are taken only if every selected file
//!   still has rules, and the provider enough of them. Refused files are remembered, so they are not compiled at every run.
//! * The attempt is recorded before anything is read. If that is not possible, nothing is imported.
//! * The administrator's choice of a generation (`rollback`, `activate`) is not replaced, and edits in
//!   `rules.d` are not put into effect.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;

use super::*;
use crate::feeds::download::{self, Fetch, FileResult};
use crate::feeds::{BUNDLED, FeedError, ProviderStatus, ways};
use crate::platform::disk;
use crate::state::updates::Completed;
use crate::state::{Db, StateError};

/// How long the files must be unchanged before they are taken, unless `--settle` says otherwise.
pub const SETTLE: Duration = Duration::from_secs(60);

/// How much longer than that an update waits for a directory that keeps changing.
const PATIENCE: Duration = Duration::from_secs(60);

pub struct Options {
    /// Take the files although more than half of the rules are gone.
    pub accept_fewer: bool,
    pub settle: Duration,
    /// Below this level of free space new files are not copied.
    pub disk_defer: disk::Level,
}

/// Where the files of an attempt are.
#[derive(Clone, Copy)]
enum From {
    /// `import_dir` of the administrator.
    Directory,
    /// Our own private directory.
    Download,
}

/// The result of one attempt.
#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub provider: String,
    /// `updated`, `unchanged`, `not_activated`, `deferred` or `failed`.
    pub outcome: &'static str,
    /// A code of a closed list, documented in docs/feeds/byol/OPERATIONS.md.
    pub reason: Option<&'static str>,
    pub detail: Option<String>,
    pub content_sha256: Option<String>,
    pub snapshot: Option<String>,
    pub generation_before: Option<String>,
    pub generation_after: Option<String>,
    pub rules_before: Option<u64>,
    pub rules_after: Option<u64>,
    pub accept_fewer: bool,
    /// Result of each file of a download.
    pub databases: Vec<FileResult>,
}

impl Outcome {
    fn completed(&self) -> Completed {
        Completed {
            outcome: self.outcome,
            reason: self.reason,
            databases: (!self.databases.is_empty()).then(|| serde_json::json!(self.databases)),
            content_sha256: self.content_sha256.clone(),
            snapshot: self.snapshot.clone(),
            generation_after: self.generation_after.clone(),
            rules_before: self.rules_before,
            rules_after: self.rules_after,
        }
    }
}

/// Why an attempt ended early: outcome, reason, text.
struct Stop(&'static str, &'static str, String);

fn failed<T>(reason: &'static str, text: impl Into<String>) -> Result<T, Stop> {
    Err(Stop("failed", reason, text.into()))
}

/// The error of a step as the end of an attempt.
fn stop<E: std::fmt::Display>(reason: &'static str) -> impl Fn(E) -> Stop {
    move |e| Stop("failed", reason, e.to_string())
}

/// Update `st` from the directory of the administrator and record the attempt. An error: it could not be
/// recorded.
pub fn update(
    paths: &Paths,
    reg: &Registry,
    st: &ProviderStatus,
    now: &str,
    budget_mib: u64,
    o: &Options,
    gate: &Gate,
) -> Result<Outcome, StateError> {
    let mut db = Db::open(&paths.db_file())?;
    let vendor = ways::allowed(&st.ways, ways::VENDOR_MANAGED).is_ok() && st.selection.chosen().is_some();
    let mode = if vendor { ways::VENDOR_MANAGED } else { ways::LOCAL_IMPORT };
    let mut r = Outcome::begin(paths, st, o.accept_fewer);
    let id = db.begin_feed_update(&st.id, mode, o.accept_fewer, r.generation_before.as_deref())?;
    crate::platform::failure::fault_point("feed_update_recorded");
    attempt(&Attempt { paths, reg, st, now, budget_mib, o, from: From::Directory, gate }, &mut r);
    db.complete_feed_update(id, &r.completed())?;
    Ok(r)
}

/// Why a download did not begin.
pub enum NotNow {
    /// Not permitted, or the settings are incomplete.
    Refused(String),
    /// Too early: the first second at which it is possible.
    Wait(i64),
    State(StateError),
}

/// Whether a download of `st` may begin at `unix`.
pub fn may_download(paths: &Paths, st: &ProviderStatus, unix: i64) -> Result<(), NotNow> {
    download::permitted(st).map_err(NotNow::Refused)?;
    match next_download(paths, st).map_err(NotNow::State)? {
        Some(at) if at > unix => Err(NotNow::Wait(at)),
        _ => Ok(()),
    }
}

/// When the provider may be asked again, in seconds since 1970; `None`: at any time.
pub fn next_download(paths: &Paths, st: &ProviderStatus) -> Result<Option<i64>, StateError> {
    if crate::state::inspect(&paths.db_file())? == crate::state::DbFile::Absent {
        return Ok(None);
    }
    let Some((began, files)) = Db::open_read(&paths.db_file())?.last_request(&st.id)? else { return Ok(None) };
    // Without results it was killed or is running: it may have asked.
    let pause = match files.and_then(|v| serde_json::from_value::<Vec<FileResult>>(v).ok()) {
        Some(f) => download::pause(&f),
        None => Some(download::MIN_INTERVAL_S),
    };
    Ok(pause.map(|p| began.saturating_add(p)))
}

/// Download the files of `st` into the private directory and record the attempt. The result is `Ok(None)` if
/// they wait for [`apply`], else the attempt has ended. The caller has asked [`may_download`] and holds
/// [`download::lock`].
pub fn fetch(paths: &Paths, st: &ProviderStatus, accept_fewer: bool, connection: &mut dyn Fetch) -> Result<Option<Outcome>, StateError> {
    let mut db = Db::open(&paths.db_file())?;
    let mut r = Outcome::begin(paths, st, accept_fewer);
    let id = db.begin_feed_update(&st.id, ways::NATIVE_HTTPS, accept_fewer, r.generation_before.as_deref())?;
    crate::platform::failure::fault_point("feed_update_recorded");
    match download::run(paths, st, connection) {
        Ok(files) => {
            if files.iter().any(FileResult::arrived) {
                db.feed_update_downloaded(id, &serde_json::json!(files))?;
                crate::platform::failure::fault_point("feed_update_downloaded");
                return Ok(None);
            }
            (r.outcome, r.reason, r.databases) = ("failed", Some("download_failed"), files);
        }
        Err(e) => (r.outcome, r.reason, r.detail) = ("failed", Some("not_stored"), Some(e.0)),
    }
    let _ = download::discard(paths, &st.id);
    r.generation_after = r.generation_before.clone();
    db.complete_feed_update(id, &r.completed())?;
    Ok(Some(r))
}

/// Put the files of the last [`fetch`] into use. `Ok(None)`: nothing waits. If the lock is busy, the files stay
/// for the next call.
pub fn apply(
    paths: &Paths,
    reg: &Registry,
    st: &ProviderStatus,
    now: &str,
    budget_mib: u64,
    gate: &Gate,
) -> Result<Option<Outcome>, StateError> {
    if crate::state::inspect(&paths.db_file())? == crate::state::DbFile::Absent {
        return Ok(None);
    }
    let mut db = Db::open(&paths.db_file())?;
    let Some(waiting) = db.feed_update_waiting(&st.id)? else { return Ok(None) };
    let files: Vec<FileResult> = waiting.databases.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    let mut r = Outcome { generation_before: waiting.generation_before, ..Outcome::begin(paths, st, waiting.accept_fewer) };
    let o = Options { accept_fewer: waiting.accept_fewer, settle: Duration::ZERO, disk_defer: disk::Level::NEVER };
    attempt(&Attempt { paths, reg, st, now, budget_mib, o: &o, from: From::Download, gate }, &mut r);
    if r.outcome == "deferred" {
        return Ok(Some(r));
    }
    r.databases = files;
    let missing: Vec<&str> = r.databases.iter().filter(|f| !f.arrived()).map(|f| f.file.as_str()).collect();
    if r.outcome != "failed" && !missing.is_empty() {
        // The files that came are in use. The run is a failure all the same.
        r.detail = Some(format!("did not arrive: {}; the other files were {}", missing.join(", "), r.outcome));
        (r.outcome, r.reason) = ("failed", Some("some_files_failed"));
    }
    db.complete_feed_update(waiting.id, &r.completed())?;
    let _ = download::discard(paths, &st.id);
    Ok(Some(r))
}

/// End the last [`fetch`] without using its files: the administrator does not want them. The rules in use stay. The caller holds
/// [`download::lock`]. False: nothing waits.
pub fn decline(paths: &Paths, st: &ProviderStatus) -> Result<bool, StateError> {
    let mut db = Db::open(&paths.db_file())?;
    let Some(waiting) = db.feed_update_waiting(&st.id)? else { return Ok(false) };
    let files: Vec<FileResult> = waiting.databases.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    let mut r = Outcome { generation_before: waiting.generation_before, ..Outcome::begin(paths, st, waiting.accept_fewer) };
    (r.outcome, r.reason, r.databases) = ("failed", Some("declined"), files);
    r.generation_after = r.generation_before.clone();
    db.complete_feed_update(waiting.id, &r.completed())?;
    let _ = download::discard(paths, &st.id);
    Ok(true)
}

impl Outcome {
    fn begin(paths: &Paths, st: &ProviderStatus, accept_fewer: bool) -> Self {
        Outcome {
            provider: st.id.clone(),
            outcome: "updated",
            reason: None,
            detail: None,
            content_sha256: None,
            snapshot: None,
            generation_before: current(paths).ok().flatten(),
            generation_after: None,
            rules_before: None,
            rules_after: None,
            accept_fewer,
            databases: Vec::new(),
        }
    }
}

/// What an attempt works with.
struct Attempt<'a> {
    paths: &'a Paths,
    reg: &'a Registry,
    st: &'a ProviderStatus,
    now: &'a str,
    budget_mib: u64,
    o: &'a Options,
    from: From,
    gate: &'a Gate,
}

fn attempt(a: &Attempt<'_>, r: &mut Outcome) {
    let (paths, st) = (a.paths, a.st);
    if let Err(Stop(outcome, reason, text)) = run(a, r) {
        // Not the fault of the files: they stay for the next run.
        let (outcome, reason) = if a.gate.refused() { ("deferred", "server_busy") } else { (outcome, reason) };
        // The directory is the administrator's; its name can say more than a report should.
        let dir = st.import_dir.as_ref().map(|d| d.display().to_string()).filter(|d| d.len() > 1);
        let text = dir.map_or(text.clone(), |d| text.replace(&d, "import_dir"));
        (r.outcome, r.reason, r.detail) = (outcome, Some(reason), Some(text));
    }
    r.generation_after = current(paths).ok().flatten();
}

fn run(a: &Attempt<'_>, r: &mut Outcome) -> Result<(), Stop> {
    let Attempt { paths, reg, st, now, budget_mib, o, from, gate } = *a;
    if st.acquisition_method == BUNDLED {
        return failed("bundled", "its rules are part of the package and are updated with it");
    }
    if let Err(why) = st.importable() {
        return failed("not_eligible", why);
    }
    let dir = match (from, &st.import_dir) {
        (From::Download, _) => download::incoming(paths, &st.id),
        (From::Directory, Some(d)) => d.clone(),
        (From::Directory, None) => {
            let f = paths.etc_feeds.join(format!("{}.toml", st.id));
            return failed("no_import_dir", format!("set import_dir under [feed] in {}", f.display()));
        }
    };
    let dir = dir.as_path();
    // The directory of a tool can hold the files of other providers too.
    let only = st.selection.chosen();
    let _lock = match lock(paths) {
        Err(e) if e.0 == LOCK_BUSY => return Err(Stop("deferred", "busy", e.0)),
        l => l.map_err(stop("not_readable"))?,
    };
    let seen = settled(dir, only, o.settle)?;
    let content = content_of(&seen, gate)?;
    r.content_sha256 = Some(content.clone());
    if let Some(x) = feeds::rejection(paths, st, &content).filter(|x| x.blocks() || !o.accept_fewer) {
        return failed("refused_before", format!("these files were refused on {} and have not changed: {}", x.at, x.text));
    }
    let gen_err = stop::<GenError>("generation_unreadable");
    let feed_err = stop::<FeedError>("not_readable");
    let active = match current(paths).map_err(&gen_err)? {
        Some(id) => Some(read_manifest(paths, &id).map_err(&gen_err)?),
        None => None,
    };
    let current_files = |m: &GenManifest| {
        let id = m.snapshot_of(&st.id)?;
        // With another selection, the same files give other rules.
        let selection = m.databases.iter().filter(|d| d.provider == st.id).all(|d| d.selected == st.selection.uses(&d.file));
        (selection && feeds::snapshot_content(paths, &st.id, id)? == content).then(|| id.to_string())
    };
    if let Some((m, id)) = active.as_ref().and_then(|m| Some((m, current_files(m)?))) {
        (r.outcome, r.snapshot) = ("unchanged", Some(id));
        (r.rules_before, r.rules_after) = (Some(m.rules_of(&st.id).0), Some(m.rules_of(&st.id).0));
        return Ok(());
    }
    // A choice of the administrator holds: once compiled, there is nothing more to do.
    let chosen = active.as_ref().is_some_and(|m| chosen(paths).as_deref() == Some(m.id.as_str()));
    let newest = feeds::effective_snapshot(paths, st).map_err(&feed_err)?.filter(|(_, m)| m.content() == content);
    if let Some((_, s)) = newest.as_ref().filter(|_| chosen) {
        let compiled = |id: &String| read_manifest(paths, id).is_ok_and(|m| m.snapshot_of(&st.id) == Some(&s.id));
        if list(paths).map_err(&gen_err)?.iter().any(compiled) {
            (r.outcome, r.reason, r.snapshot) = ("unchanged", Some("administrator_choice"), Some(s.id.clone()));
            return Ok(());
        }
    }
    let staged = match &newest {
        Some(_) => None,
        None => {
            // What a download brought was asked about before the download.
            let size: u64 = seen.iter().map(|e| e.size).sum();
            if let Some(why) = disk::too_small(&paths.feeds_state, size.saturating_mul(2)) {
                return failed("disk", why);
            }
            if let Some(why) = disk::low(&paths.feeds_state, o.disk_defer) {
                return Err(Stop(
                    "deferred",
                    "disk",
                    format!("{why}. Free some space, or lower limits.disk_defer_percent and limits.disk_defer_mib"),
                ));
            }
            let s = feeds::stage(paths, &st.id, dir, only, now, gate).map_err(&feed_err)?;
            if s.manifest.content() != content || listing(dir, only)? != seen {
                return Err(changing());
            }
            Some(s)
        }
    };
    let snapshot = staged.as_ref().map(|s| &s.manifest).or(newest.as_ref().map(|n| &n.1));
    let candidate = staged.as_ref().map(|s| Candidate { provider: &st.id, dir: &s.dir, manifest: &s.manifest });
    let included = Included::read(paths, reg, Clock::of(paths, reg, now).date(), Keep::Always).map_err(&gen_err)?;
    let b = build(paths, reg, now, OwnRules::Active, candidate, &included, gate).map_err(stop("compile_failed"))?;
    let sum = |m: &GenManifest| rules_by_file(m, st).values().map(|n| n.0).sum::<u64>();
    let (before, after) = (active.as_ref().map(sum), sum(&b.manifest));
    (r.rules_before, r.rules_after) = (before, Some(after));
    let numbers = format!("{} active rules before, {after} after", before.unwrap_or(0));
    if let Some((reason, why)) = judge(st, active.as_ref(), &b.manifest, o.accept_fewer) {
        let text = format!("{numbers}: {why}");
        feeds::reject(paths, st, &content, reason, &text, now).map_err(&feed_err)?;
        return failed(reason, text);
    }
    // Files of another provider that wait for a compile are judged as well.
    let others = active.as_ref().map(|m| lost(paths, reg, now, m, &b.manifest, &included)).unwrap_or_default();
    if !others.is_empty() {
        let mut why = Vec::new();
        for l in &others {
            refuse(paths, reg, l, now).map_err(stop("other_provider_lost_rules"))?;
            why.push(l.text());
        }
        return failed("other_provider_lost_rules", format!("{}; the files of {} are good", why.join("; "), st.id));
    }
    if budget_mib > 0 && b.manifest.load_peak_rss_bytes > budget_mib * 1024 * 1024 {
        let need = b.manifest.load_peak_rss_bytes / (1024 * 1024);
        return failed("memory_budget", format!("the rules need about {need} MiB, above limits.memory_budget_mib = {budget_mib}"));
    }
    let snapshot = snapshot.map(|s| s.id.clone());
    if let Some(s) = staged {
        feeds::publish(s).map_err(&feed_err)?;
    }
    feeds::forget_rejection(paths, &st.id, &content);
    r.snapshot = snapshot;
    let b = publish(paths, b).map_err(stop("activation_failed"))?;
    if chosen {
        (r.outcome, r.reason) = ("not_activated", Some("administrator_choice"));
        r.detail = Some(format!(
            "generation {} is ready; to use it: {}",
            b.manifest.id,
            crate::reporting::command("imvscan signatures activate", &b.manifest.id, "GENERATION")
        ));
        return Ok(());
    }
    fault_point("compile_before_activate");
    activate_newest(paths, &b.manifest.id, budget_mib, gate).map_err(stop("activation_failed"))?;
    let old = retention::apply(paths);
    // Only then the included rules changed as well.
    let revoked = included.revoked.map(|why| format!("the included rules in use before are REVOKED and were replaced: {why}"));
    let texts: Vec<String> = [revoked, old.text(), old.problem_text()].into_iter().flatten().collect();
    r.detail = (!texts.is_empty()).then(|| texts.join("; "));
    Ok(())
}

/// Whether `st` keeps enough rules: the reason why not, and the text. That a selected file has no rule any
/// more is certain damage. The half is a chosen limit, not a measured one: a file that was cut off still
/// has valid lines, and ordinary updates do not remove so much.
fn judge(st: &ProviderStatus, before: Option<&GenManifest>, after: &GenManifest, accept_fewer: bool) -> Option<(&'static str, String)> {
    let new = rules_by_file(after, st);
    let active: u64 = new.values().map(|n| n.0).sum();
    if active + new.values().map(|n| n.1).sum::<u64>() == 0 {
        return Some(("no_active_rules", "none of the rules in the files can be used".into()));
    }
    let old = rules_by_file(before?, st);
    let empty = |f: &str| new.get(f).is_none_or(|n| n.0 + n.1 == 0);
    let gone: Vec<&str> = old.iter().filter(|(f, n)| n.0 > 0 && empty(f)).map(|(f, _)| f.as_str()).collect();
    if !gone.is_empty() {
        return Some((
            "database_lost",
            format!("no rule is left of {}; if you do not want it, leave it out under [databases]", gone.join(", ")),
        ));
    }
    let half = active.saturating_mul(2) < old.values().map(|n| n.0).fold(0, u64::saturating_add);
    (half && !accept_fewer).then(|| ("fewer_rules", "more than half are gone; if that is right, run it once with --accept-fewer".into()))
}

/// One file of the directory: a difference means that it was written meanwhile.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

fn changing() -> Stop {
    Stop("deferred", "files_changing", "the files are still being written; run the update after the provider's tool has finished".into())
}

fn listing(dir: &Path, only: Option<&[String]>) -> Result<Vec<Entry>, Stop> {
    let bad = |e: std::io::Error| Stop("failed", "not_readable", format!("import_dir cannot be read: {}", e.kind()));
    let open = |st: &rustix::fs::Stat| st.st_mode & 0o002 != 0;
    let public = |what: &str| Stop("failed", "unsafe_permissions", format!("{what} can be changed by every user of this system"));
    if open(&crate::platform::open_path(dir).map_err(bad)?.1) {
        return Err(public("import_dir"));
    }
    let mut v = Vec::new();
    let wanted = |p: &PathBuf| only.is_none_or(|o| o.iter().any(|n| p.file_name() == Some(n.as_ref())));
    for path in crate::platform::regular_entries(dir).map_err(bad)?.into_iter().filter(wanted) {
        let st = match crate::platform::open_path_nofollow(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(changing()),
            m => m.map_err(bad)?.1,
        };
        if open(&st) {
            return Err(public("a file in import_dir"));
        }
        let (mtime, ctime) = ((st.st_mtime, st.st_mtime_nsec as i64), (st.st_ctime, st.st_ctime_nsec as i64));
        v.push(Entry { path, ino: st.st_ino, size: st.st_size as u64, mtime, ctime });
    }
    Ok(v)
}

/// The files once none of them has changed for `settle`. The change time decides: no program can set it back.
fn settled(dir: &Path, only: Option<&[String]>, settle: Duration) -> Result<Vec<Entry>, Stop> {
    let start = Instant::now();
    loop {
        let v = listing(dir, only)?;
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let newest = v.iter().map(|e| e.ctime.0).max().unwrap_or(i64::MIN);
        if settle.is_zero() || newest.saturating_add(settle.as_secs() as i64) <= now {
            return Ok(v);
        }
        if start.elapsed() > settle + PATIENCE {
            return Err(changing());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn content_of(v: &[Entry], gate: &Gate) -> Result<String, Stop> {
    let mut files = Vec::new();
    for e in v.iter().filter(|e| Format::detect(&e.path).is_some()) {
        let name = e.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        match sha256_file(&e.path, gate) {
            Ok((_, sha256)) => files.push((name, sha256)),
            Err(x) if x.kind() == std::io::ErrorKind::NotFound => return Err(changing()),
            Err(x) => return failed("not_readable", format!("{name} cannot be read: {}", x.kind())),
        }
    }
    if files.is_empty() {
        return failed("no_signature_files", "import_dir has no selected file in a known signature format");
    }
    Ok(feeds::content_id(files.iter().map(|(n, s)| (n.as_str(), s.as_str()))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(sources: &[(&str, u64, u64)]) -> GenManifest {
        let one =
            |(f, n, s): &(&str, u64, u64)| serde_json::json!({ "provider": "p", "source": f, "native_supported": n, "suppressed": s });
        serde_json::from_value(serde_json::json!({
            "schema": GEN_SCHEMA, "id": "000001", "created_at": "", "engine_version": "", "yara_mode": "", "sources": [],
            "excluded_providers": [], "compile_duration_ms": 0, "load_timings": null, "compiled_size_bytes": 0,
            "coverage": { "sources": sources.iter().map(one).collect::<Vec<_>>() },
        }))
        .unwrap()
    }

    fn provider(more: &str) -> ProviderStatus {
        let d = crate::private_dir::PrivateDir::new("judge");
        let p = Paths::resolve(Some(&d), false).unwrap();
        for (dir, text) in [
            (
                &p.share_feeds,
                "[provider]\nid = \"p\"\nname = \"P\"\ncategory = \"community\"\nlicense_model = \"free\"\n[acquisition]\nmethod = \
                 \"local-import\"\n[compatibility]\nformats = [\"ndb\"]\n[policy]\nauthorization_required = false\nredistribution = \
                 false\nallow_local_compilation = true\n[retention]\nexpiry_policy = \"none\"\n",
            ),
            (&p.etc_feeds, more),
        ] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("p.toml"), text).unwrap();
        }
        Registry::load(&p).unwrap().get("p", &p, "2027-01-01").unwrap()
    }

    #[test]
    fn the_limits_are_no_rule_no_file_and_half() {
        let st = provider("");
        let code =
            |b: &[(&str, u64, u64)], a: &[(&str, u64, u64)], accept| judge(&st, Some(&manifest(b)), &manifest(a), accept).map(|x| x.0);
        let old = [("a.ndb", 90, 0), ("b.ndb", 10, 0)];
        assert_eq!(code(&old, &[("a.ndb", 41, 0), ("b.ndb", 9, 0)], false), None, "exactly half is accepted");
        assert_eq!(code(&old, &[("a.ndb", 40, 0), ("b.ndb", 9, 0)], false), Some("fewer_rules"));
        assert_eq!(code(&old, &[("a.ndb", 40, 0), ("b.ndb", 9, 0)], true), None);
        for accept in [false, true] {
            assert_eq!(code(&old, &[("a.ndb", 500, 0), ("b.ndb", 0, 0)], accept), Some("database_lost"));
            assert_eq!(code(&old, &[("a.ndb", 500, 0)], accept), Some("database_lost"));
            assert_eq!(code(&old, &[("a.ndb", 0, 0), ("b.ndb", 0, 0)], accept), Some("no_active_rules"));
        }
        // Suppressed by an exclusion list: a decision, not damage.
        assert_eq!(code(&old, &[("a.ndb", 90, 0), ("b.ndb", 0, 10)], false), None);
        assert_eq!(judge(&st, None, &manifest(&[("a.ndb", 1, 0)]), false), None, "the first files have nothing to compare with");
        assert_eq!(judge(&st, None, &manifest(&[("a.ndb", 0, 0)]), true).unwrap().0, "no_active_rules");
        // A file that is no longer selected is not missing.
        let st = provider("[databases]\nenabled = [\"a.ndb\"]\n");
        assert_eq!(judge(&st, Some(&manifest(&old)), &manifest(&[("a.ndb", 80, 0)]), false), None);
    }
}
