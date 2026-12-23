// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan orchestration: one walker, a bounded worker pool with per-worker buffers, one collector, cooperative cancellation
// Implements: ADR-015, ADR-012, SEC-013, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — worker-pool implementation, benchmarking and regression tests
// Assisted-by: Claude Code (Anthropic) — cooperative cancellation of walker and workers
// Assisted-by: Claude Code (Anthropic) — duplicate-candidate reads on the scan worker pool
// Assisted-by: Claude Code (Anthropic) — scan options from the governor's job budget
// Assisted-by: Claude Code (Anthropic) — digest and details of detected files, declared rule metadata
// =============================================================================
//! Scan orchestration: one walker thread, a bounded pool of synchronous
//! workers (ADR-015: std threads + bounded channels), one collector.
//! Each worker owns its reusable buffers (body, normalised view, pattern-matcher scratch) and its own YARA-X scanner;
//! compiled rules are shared read-only.
//!
//! With [`ScanOptions::duplicates`] the same workers then read the duplicate candidates that
//! [`crate::intel::duplicates`] asks for: no second walk and no second pool.

pub mod cache;
pub mod container;

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::filesystem::Identity;
use crate::filesystem::reader::{Digests, HoleBudget, ReadControl, may_share_extents, read_candidate_with};
use crate::filesystem::walker::{Candidate, WalkEvent, WalkOptions, walk_until};
use crate::intel::duplicates::{self, Cause, Done, DuplicateReport, Evidence, Plan, Seen, Stage, Task};
use crate::model::{
    CacheRecord, CacheUse, ContentView, Coverage, Disposition, Engine, FileDetails, FileResult, Finding, Inspected, Owner, Reason,
};
use crate::platform::Stop;
use crate::signatures::body::{BodySet, MatchScratch, Unfinished};
use crate::signatures::{RuleSet, normalize};
use sha2::Digest as _;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub workers: usize,
    pub max_body: usize,
    pub yara_timeout: Duration,
    pub walk: WalkOptions,
    /// Incremental cache (None = stateless scan).
    pub cache: Option<cache::CacheCtx>,
    /// Cooperative cancellation: once requested, no further file is discovered or started;
    /// files already being scanned stop at the next block: a whole-file hash in progress (that
    /// file is PARTIAL with `hash_incomplete`) and the content rules (`content_incomplete`). Only
    /// a YARA scan that has started runs on, for at most `yara_timeout`. The results so far are
    /// returned.
    pub cancel: Option<crate::platform::CancelToken>,
    /// Job deadline (same effect on hashing and content rules as `cancel` once passed).
    pub deadline: Option<Instant>,
    /// Per-file wall-time budget for whole-file hashing (None = unbounded).
    pub hash_budget: Option<Duration>,
    /// Bound on the hole zeros hashed per sparse file, from the data actually read
    /// (None = unlimited). A file over it is PARTIAL with `hash_incomplete`.
    pub hole_budget: Option<HoleBudget>,
    /// Also find exact duplicate files ([`scan_all`] returns the report). None: no
    /// per-file state is kept and nothing is hashed or read for it.
    pub duplicates: Option<duplicates::Options>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            workers: 2,
            max_body: 8 * 1024 * 1024,
            yara_timeout: Duration::from_secs(30),
            walk: WalkOptions::default(),
            cache: None,
            cancel: None,
            deadline: None,
            hash_budget: None,
            hole_budget: Some(HoleBudget::default()),
            duplicates: None,
        }
    }
}

impl ScanOptions {
    /// Options of a governed job: workers from the job's grants, body limit, YARA timeout
    /// and hole budget from its fixed limit policy, and the job's token as the one stop
    /// path. Walk options, the cache and the duplicate analysis are the caller's. The job deadline is not wired
    /// yet (no deadline, as before).
    pub fn governed(budget: &crate::governor::JobBudget) -> Self {
        let p = budget.policy();
        ScanOptions {
            workers: budget.grants().workers,
            max_body: p.coverage.max_body_size,
            yara_timeout: p.yara_timeout(),
            walk: WalkOptions::default(),
            cache: None,
            cancel: Some(budget.cancel().clone()),
            deadline: None,
            hash_budget: None,
            hole_budget: p.hole_budget(),
            duplicates: None,
        }
    }

    /// Hashing deadline for a file whose read starts now: the earlier of the job
    /// deadline and the per-file budget.
    fn file_deadline(&self) -> Option<Instant> {
        let budget = self.hash_budget.and_then(|b| Instant::now().checked_add(b));
        match (self.deadline, budget) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

fn path_string(p: &std::path::Path) -> (String, bool) {
    match p.to_str() {
        Some(s) => (s.to_string(), false),
        None => (p.to_string_lossy().into_owned(), true),
    }
}

/// The result of an object that discovery skipped or could not describe.
fn not_scanned(path: &std::path::Path, size: u64, disposition: Disposition, reason: Reason) -> FileResult {
    let (p, lossy) = path_string(path);
    let mut r = FileResult::new(p, lossy, size, disposition, vec![reason], vec![], disposition == Disposition::Error, 0);
    r.set_path(path.as_os_str().as_bytes());
    r
}

/// Name, source and provider of a finding whose rule index is not in the rule table.
pub const UNRESOLVED: &str = "<unresolved>";

/// The finding for rule `idx` of `rules`, its provenance resolved from the rule table only
/// now, for the hit. Every index a matcher of `rules` returns is a rule of its table, so a
/// miss is a bug: debug builds stop on it; release builds keep the hit as a visible finding
/// ([`finding_or_unresolved`]), never drop it.
fn finding(rules: &RuleSet, engine: Engine, idx: u32) -> Finding {
    debug_assert!(rules.meta.get(idx).is_some(), "rule index {idx} outside the rule table");
    finding_or_unresolved(rules, engine, idx)
}

/// The finding for rule `idx`; if the rule table has no such rule, a finding that says so:
/// the engine that matched, rule id `<unresolved>:<idx>`, and name, source and provider
/// `<unresolved>`. The file is still DETECTED and the hit is counted, attributed to nobody.
fn finding_or_unresolved(rules: &RuleSet, engine: Engine, idx: u32) -> Finding {
    match rules.meta.get(idx) {
        Some(m) => Finding {
            engine,
            rule_id: m.rule_id,
            rule_name: m.name,
            source: m.source,
            provider: m.provider,
            author: None,
            rule_metadata: Default::default(),
            content_view: None,
        },
        None => Finding {
            engine,
            rule_id: format!("{UNRESOLVED}:{idx}"),
            rule_name: UNRESOLVED.to_string(),
            source: UNRESOLVED.to_string(),
            provider: UNRESOLVED.to_string(),
            author: None,
            rule_metadata: Default::default(),
            content_view: None,
        },
    }
}

/// Longest metadata value kept with a finding (characters).
#[cfg(feature = "yara-engine")]
const RULE_METADATA_MAX: usize = 100;

/// The severity, confidence and score a YARA rule declares (`RULE_METADATA_KEYS`, any case), as
/// written; the first value of a repeated key counts.
#[cfg(feature = "yara-engine")]
fn rule_metadata(r: &yara_x::Rule<'_, '_>) -> std::collections::BTreeMap<String, String> {
    let mut m = std::collections::BTreeMap::new();
    for (k, v) in r.metadata() {
        let k = k.to_ascii_lowercase();
        if !crate::model::RULE_METADATA_KEYS.contains(&k.as_str()) || m.contains_key(&k) {
            continue;
        }
        let v = match v {
            yara_x::MetaValue::Integer(i) => i.to_string(),
            yara_x::MetaValue::Float(f) => f.to_string(),
            yara_x::MetaValue::Bool(b) => b.to_string(),
            yara_x::MetaValue::String(s) => s.to_string(),
            yara_x::MetaValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        };
        let v: String = v.trim().chars().take(RULE_METADATA_MAX).collect();
        if !v.is_empty() {
            m.insert(k, v);
        }
    }
    m
}

/// Details of a detected file (nothing for any other file): owner and modification time from
/// the walker's record of the file that was read, and its SHA-256 if known.
fn describe(r: &mut FileResult, c: &Candidate, sha256: Option<[u8; 32]>) {
    let Some((uid, gid)) = c.owner.filter(|_| !r.findings.is_empty()) else { return };
    let (s, ns) = c.ident.mtime;
    let modified = u64::try_from(s).ok().and_then(|s| std::time::UNIX_EPOCH.checked_add(Duration::new(s, ns)));
    r.details = Some(Box::new(FileDetails {
        owner: Owner { uid, gid, user: None },
        modified_at: modified.map(crate::platform::rfc3339_utc),
        sha256: sha256.map(|d| d.iter().map(|b| format!("{b:02x}")).collect()),
    }));
}

#[cfg(feature = "yara-engine")]
type YaraScanner<'r> = yara_x::Scanner<'r>;
#[cfg(not(feature = "yara-engine"))]
type YaraScanner<'r> = std::marker::PhantomData<&'r ()>;

/// Cache-aware entry point: reuse an eligible cached result, otherwise scan and
/// attach a cache record for COMPLETE results.
fn scan_cached(
    c: &Candidate,
    rules: &RuleSet,
    opts: &ScanOptions,
    yara: Option<&mut YaraScanner<'_>>,
    buf: &mut Buffers,
    conn: Option<&rusqlite::Connection>,
) -> (FileResult, Evidence) {
    let key = c.path.as_os_str().as_bytes();
    // Digests stored for this unchanged identity; reused if the file must be rescanned anyway.
    let mut known = None;
    if let (Some(ctx), Some(conn)) = (opts.cache.as_ref(), conn)
        && ctx.reuse
        && let Some(e) = cache::lookup(conn, key)
    {
        if e.ident == c.ident {
            known = Some((e.ident, e.digests.clone()));
        }
        let w = rules.hashes.want(c.ident.size);
        let (path, lossy) = path_string(&c.path);
        let reuse = match cache::decide(e, &c.ident, &ctx.fps, (w.md5, w.sha1, w.sha256)) {
            cache::Decision::Miss => None,
            cache::Decision::Hit(f, nu) => Some((f, nu, CacheUse::Hit, None)),
            cache::Decision::HashReeval(mut f, d, nu) => {
                let mut ids = Vec::new();
                rules.hashes.lookup(c.ident.size, &d, &mut ids);
                f.extend(ids.drain(..).map(|i| finding(rules, Engine::Hash, i)));
                Some((f, nu, CacheUse::HashReevaluated, Some(d)))
            }
        };
        if let Some((findings, not_unpacked, how, digests)) = reuse {
            // A cached container keeps its category: NOT_UNPACKED, never COMPLETE.
            let reasons = not_unpacked.iter().map(|f| Reason::ContainerNotUnpacked(f.clone())).collect();
            let mut r = FileResult::new(path, lossy, c.ident.size, Disposition::Scanned, reasons, findings, false, 0);
            r.cache = how;
            r.set_path(key);
            // The record does not say whether the content had a view when it was scanned.
            r.view_missing = r.findings.is_empty() && c.ident.size > 0 && views_wanted(rules);
            describe(&mut r, c, known.as_ref().and_then(|(_, d)| d.sha256));
            // Hash re-evaluation produced new findings under the current hash rules: refresh the record.
            if let Some(d) = digests {
                r.cache_put = Some(Box::new(CacheRecord { ident: c.ident, digests: d, findings: r.findings.clone(), not_unpacked }));
            }
            return (r, Evidence::default());
        }
    }
    let (mut r, digests, evidence) = scan_one(c, rules, opts, yara, buf, known.as_ref());
    r.set_path(key);
    describe(&mut r, c, digests.sha256);
    // COMPLETE and NOT_UNPACKED results are deterministic for the same identity and
    // fingerprints; PARTIAL (failures, truncations, size limit) never is cached.
    if opts.cache.is_some()
        && r.disposition == Disposition::Scanned
        && matches!(r.coverage, Coverage::Complete | Coverage::NotUnpacked)
        && !r.path_lossy
    {
        let not_unpacked = r.container_format().map(str::to_string);
        r.cache_put = Some(Box::new(CacheRecord { ident: c.ident, digests, findings: r.findings.clone(), not_unpacked }));
    }
    (r, evidence)
}

fn unfinished(e: Unfinished) -> Reason {
    match e {
        Unfinished::Budget => Reason::MatchBudget,
        Unfinished::Stopped => Reason::ContentIncomplete,
    }
}

/// Whether active rules need a normalised view.
fn views_wanted(rules: &RuleSet) -> bool {
    rules.text_patterns.sig_count() > 0 || rules.html_patterns.sig_count() > 0
}

/// Match the rules written for normalised content on the views of `body`. The content alone
/// decides whether it has views, also when it was recognised as a container: a magic number
/// planted in a script must not switch these rules off. False: rules need a view, but this
/// content has none.
fn match_views(
    rules: &RuleSet,
    body: &[u8],
    view: &mut Vec<u8>,
    scratch: &mut MatchScratch,
    stop: &Stop,
    findings: &mut Vec<Finding>,
    inspected: &mut u64,
) -> Result<bool, Unfinished> {
    if !views_wanted(rules) {
        return Ok(true);
    }
    let mut work = normalize::Work::new(body.len(), stop.clone());
    if !normalize::has_view(body, &mut work)? {
        return Ok(false);
    }
    let mut run = |set: &BodySet, view: &[u8], kind| {
        *inspected += view.len() as u64;
        let mut ids = Vec::new();
        let r = set.matches_more(view, &mut ids, scratch);
        findings.extend(ids.into_iter().map(|i| Finding { content_view: Some(kind), ..finding(rules, Engine::Pattern, i) }));
        r
    };
    if rules.text_patterns.sig_count() > 0 {
        normalize::text(body, view, &mut work)?;
        run(&rules.text_patterns, view, ContentView::NormalizedText)?;
    }
    if rules.html_patterns.sig_count() > 0 && normalize::looks_like_html(body, &mut work)? {
        for tags in [normalize::Tags::Keep, normalize::Tags::Remove] {
            normalize::html(body, tags, view, &mut work)?;
            run(&rules.html_patterns, view, ContentView::NormalizedHtml)?;
        }
    }
    Ok(true)
}

fn scan_one(
    c: &Candidate,
    rules: &RuleSet,
    opts: &ScanOptions,
    _yara: Option<&mut YaraScanner<'_>>,
    buf: &mut Buffers,
    known: Option<&(Identity, Digests)>,
) -> (FileResult, Digests, Evidence) {
    let Buffers { body, view, scratch } = buf;
    let (path, lossy) = path_string(&c.path);
    crate::platform::failure::fault_point("worker");
    let ctl = ReadControl {
        cancel: opts.cancel.as_ref(),
        deadline: opts.file_deadline(),
        known: known.map(|(i, d)| (i, d)),
        hole_budget: opts.hole_budget,
    };
    let out = match read_candidate_with(c, opts.max_body, |s| rules.hashes.want(s), body, &ctl) {
        Ok(o) => o,
        Err((reason, bytes)) => {
            let r = FileResult::new(path, lossy, c.ident.size, Disposition::Error, vec![reason], vec![], true, bytes);
            return (r, Digests::default(), Evidence::default());
        }
    };
    let mut reasons = out.reasons;
    // Computed from the bytes just read, beside the scan: it changes neither what is read nor
    // when a read stops. Only a digest hashed now counts, not one stored by an earlier scan.
    let mut evidence = Evidence::default();
    if opts.duplicates.is_some_and(|d| d.wants(out.size)) {
        let full = out.digests.sha256.filter(|_| out.hashed.sha256 == out.size);
        evidence = if out.body_complete { Evidence::of_content(body, full) } else { Evidence { full, partial: None } };
    }
    let mut inspected = Inspected::default();
    let h = out.hashed;
    inspected.hash = h.md5.max(h.sha1).max(h.sha256);
    inspected.hash_by_algorithm = h;
    inspected.hole_zeros = out.hole_bytes;
    let mut findings = Vec::new();
    let mut ids = Vec::new();
    rules.hashes.lookup(out.size, &out.digests, &mut ids);
    findings.extend(ids.drain(..).map(|i| finding(rules, Engine::Hash, i)));
    let mut view_missing = false;
    let container = if out.body_complete { container::detect(body) } else { None };
    if out.body_complete {
        let stop = Stop { cancel: opts.cancel.clone(), deadline: opts.deadline };
        if rules.patterns.sig_count() > 0 {
            inspected.pattern = body.len() as u64;
        }
        scratch.begin_file(stop.clone());
        // Never a silent NO_MATCH: partial findings are kept, coverage becomes PARTIAL.
        let raw = rules.patterns.matches_more(body, &mut ids, scratch);
        findings.extend(ids.drain(..).map(|i| finding(rules, Engine::Pattern, i)));
        reasons.extend(raw.err().map(unfinished));
        match match_views(rules, body, view, scratch, &stop, &mut findings, &mut inspected.pattern) {
            // An empty file has nothing that a view could show.
            Ok(built) => view_missing = !built && !body.is_empty(),
            Err(e) => reasons.push(unfinished(e)),
        }
        #[cfg(feature = "yara-engine")]
        if rules.yara.is_some() && stop.requested() {
            reasons.push(Reason::ContentIncomplete);
        } else if let (Some(scanner), Some(y)) = (_yara, rules.yara.as_ref()) {
            inspected.yara = body.len() as u64;
            match scanner.scan(body) {
                Ok(res) => {
                    for r in res.matching_rules() {
                        if !y.suppressed.is_empty() && y.suppressed.contains(&(r.namespace().to_string(), r.identifier().to_string())) {
                            continue;
                        }
                        let (provider, src) = y.sources.get(r.namespace()).cloned().unwrap_or_default();
                        findings.push(Finding {
                            engine: Engine::Yara,
                            rule_id: format!("{}:{}", src, r.identifier()),
                            rule_name: r.identifier().to_string(),
                            source: src,
                            provider,
                            author: crate::signatures::yara::rule_author(&r),
                            rule_metadata: rule_metadata(&r),
                            content_view: None,
                        });
                    }
                }
                Err(yara_x::errors::ScanError::Timeout) => reasons.push(Reason::YaraTimeout),
                Err(e) => reasons.push(Reason::YaraError(e.to_string())),
            }
        }
    }
    // A detected file is reported with its SHA-256 (and the digest is cached with the result).
    let mut digests = out.digests;
    if !findings.is_empty() && out.body_complete && digests.sha256.is_none() {
        digests.sha256 = Some(sha2::Sha256::digest(&*body).into());
    }
    // Rule files of this installation contain the text their rules look for. Only the exact
    // content counts, never the path, so nothing can hide next to them.
    if !findings.is_empty() && out.body_complete && !rules.own_files.is_empty() && rules.own_files.contains(&crate::feeds::sha256_hex(body))
    {
        let r = FileResult::new(path, lossy, out.size, Disposition::Skipped, vec![Reason::OwnRuleFile], vec![], false, out.bytes_read);
        return (r, digests, evidence);
    }
    // A container whose members are not unpacked is never presented as fully inspected (its
    // outer bytes were): NOT_UNPACKED, or PARTIAL if something else was also incomplete.
    if let Some(format) = container {
        reasons.push(Reason::ContainerNotUnpacked(format.to_string()));
    }
    let incomplete = !reasons.is_empty();
    let mut r = FileResult::new(path, lossy, out.size, Disposition::Scanned, reasons, findings, incomplete, out.bytes_read);
    r.inspected = inspected;
    r.view_missing = view_missing;
    (r, digests, evidence)
}

/// Buffers of one worker, reused for every file. `body` and `view` hold at most
/// `ScanOptions::max_body` bytes each: a view is never longer than the body it is made from.
#[derive(Default)]
struct Buffers {
    body: Vec<u8>,
    /// Normalised view; stays empty if no active rule needs one.
    view: Vec<u8>,
    scratch: MatchScratch,
}

/// A file's result and, when duplicates are wanted, what their comparison keeps of it.
type Scanned = (FileResult, Option<Box<Seen>>);

fn worker(rx: &Mutex<Receiver<Candidate>>, tx: SyncSender<Scanned>, rules: &RuleSet, opts: &ScanOptions) {
    let mut buf = Buffers { body: Vec::with_capacity(opts.max_body.min(1 << 20)), ..Buffers::default() };
    #[cfg(feature = "yara-engine")]
    let mut scanner = rules.yara.as_ref().map(|y| {
        let mut s = yara_x::Scanner::new(&y.rules);
        s.set_timeout(opts.yara_timeout);
        s
    });
    #[cfg(not(feature = "yara-engine"))]
    let mut scanner: Option<YaraScanner<'_>> = None;
    // Each worker has its own read-only connection; an unusable database means no reuse (rescan).
    let conn = opts.cache.as_ref().and_then(|c| crate::state::Db::open_readonly(&c.db).ok());
    // Device → can its files share extents? Asked once per device.
    let mut devices: Vec<((u32, u32), bool)> = Vec::new();
    loop {
        let next = rx.lock().expect("queue lock").recv();
        let Ok(c) = next else { break };
        if cancelled(opts) {
            // Dropping the queue receiver (on return) makes the walker's sends fail.
            break;
        }
        let (r, evidence) = scan_cached(&c, rules, opts, scanner.as_mut(), &mut buf, conn.as_ref());
        let seen = opts.duplicates.map(|_| {
            let dev = (c.ident.dev_major, c.ident.dev_minor);
            let share = devices.iter().find(|(d, _)| *d == dev).map(|(_, s)| *s).unwrap_or_else(|| {
                let s = may_share_extents(&c);
                devices.push((dev, s));
                s
            });
            Box::new(Seen::new(c.ident, c.storage, evidence, &r, share))
        });
        if tx.send((r, seen)).is_err() {
            break;
        }
    }
}

/// Answers its task even if the read panics, so that the coordinator never waits for a dead
/// worker (the scope re-raises the panic: exit 4, no result).
struct Answer<'a> {
    tx: &'a SyncSender<Done>,
    done: Option<Done>,
}
impl Drop for Answer<'_> {
    fn drop(&mut self) {
        if let Some(d) = self.done.take() {
            let _ = self.tx.send(d);
        }
    }
}

/// The worker's second job, once every file has been scanned: read duplicate candidates.
fn duplicate_reads(rx: &Mutex<Receiver<Task>>, tx: &SyncSender<Done>, opts: &ScanOptions) {
    let mut body = Vec::new();
    loop {
        let next = rx.lock().expect("queue lock").recv();
        let Ok(t) = next else { break };
        answer(&t, tx, || {
            crate::platform::failure::fault_point("duplicate_read");
            let ctl =
                ReadControl { cancel: opts.cancel.as_ref(), deadline: opts.file_deadline(), known: None, hole_budget: opts.hole_budget };
            t.perform(&ctl, &mut body)
        });
    }
}

/// Exactly one answer for `t`, whether `read` returns or panics.
fn answer(t: &Task, tx: &SyncSender<Done>, read: impl FnOnce() -> Done) {
    let mut a = Answer { tx, done: Some(t.failed(Cause::IoError)) };
    a.done = Some(read());
}

/// Run the stages of the comparison on the workers behind `tx` and `rx`. At most `window`
/// tasks are under way, which both queues can hold, so neither side ever blocks the other.
fn compare_duplicates(
    plan: &mut Plan,
    files: &[FileResult],
    tx: &SyncSender<Task>,
    rx: &Receiver<Done>,
    window: usize,
    opts: &ScanOptions,
) {
    for stage in [Stage::Partial, Stage::Full, Stage::Recheck] {
        let mut slots = plan.slots(stage).into_iter();
        let mut under_way = 0;
        loop {
            while under_way < window
                && let Some(slot) = slots.next()
            {
                let t = plan.task(slot, stage, files);
                if cancelled(opts) {
                    plan.apply(t.failed(Cause::Interrupted));
                } else if opts.deadline.is_some_and(|d| Instant::now() >= d) {
                    plan.apply(t.failed(Cause::Deadline));
                } else if tx.send(t).is_ok() {
                    under_way += 1;
                } else {
                    return; // Every worker is gone: the scope re-raises their panic.
                }
            }
            if under_way == 0 {
                break;
            }
            let Ok(d) = rx.recv() else { return };
            plan.apply(d);
            under_way -= 1;
        }
    }
}

fn cancelled(opts: &ScanOptions) -> bool {
    opts.cancel.as_ref().is_some_and(|c| c.requested().is_some())
}

/// Scan `roots` and return every per-file result (sorted by path for determinism, SEC-013).
pub fn scan(roots: &[PathBuf], rules: &RuleSet, opts: &ScanOptions) -> Vec<FileResult> {
    scan_all(roots, rules, opts).0
}

/// [`scan`], plus the duplicate report when [`ScanOptions::duplicates`] asks for one.
pub fn scan_all(roots: &[PathBuf], rules: &RuleSet, opts: &ScanOptions) -> (Vec<FileResult>, Option<DuplicateReport>) {
    let workers = opts.workers.max(1);
    let (ctx, crx) = sync_channel::<Candidate>(workers * 64);
    let (rtx, rrx) = sync_channel::<Scanned>(workers * 64);
    let crx = Arc::new(Mutex::new(crx));
    let mut results = Vec::new();
    let mut duplicates = None;
    std::thread::scope(|s| {
        // Queues of the duplicate comparison: tasks to the workers, answers back.
        let (mut ttx, mut trx, mut dtx, mut drx) = (None, None, None, None);
        if opts.duplicates.is_some() {
            let (a, b) = sync_channel::<Task>(workers * 2);
            let (c, d) = sync_channel::<Done>(workers * 2);
            (ttx, trx, dtx, drx) = (Some(a), Some(Arc::new(Mutex::new(b))), Some(c), Some(d));
        }
        for _ in 0..workers {
            let (crx, rtx) = (Arc::clone(&crx), rtx.clone());
            let second = trx.clone().zip(dtx.clone());
            s.spawn(move || {
                worker(&crx, rtx, rules, opts);
                // Close this worker's end of the file queue before anything else (see G-01 below).
                drop(crx);
                if let Some((trx, dtx)) = second {
                    duplicate_reads(&trx, &dtx, opts);
                }
            });
        }
        drop((trx, dtx)); // Only the workers hold these ends: if all die, the comparison ends.
        // G-01: the coordinator must not keep the work queue's receiver alive. If every worker
        // dies, the queue closes, the walker's sends fail instead of blocking forever, and the
        // scope re-raises the worker panic (exit 4, never a result).
        drop(crx);
        let wtx = rtx.clone();
        let walk_opts = opts.walk;
        s.spawn(move || {
            walk_until(roots, walk_opts, &|| cancelled(opts), |ev| match ev {
                WalkEvent::File(c) => {
                    let _ = ctx.send(c);
                }
                WalkEvent::Skipped { path, size, reason } => {
                    let _ = wtx.send((not_scanned(&path, size, Disposition::Skipped, reason), None));
                }
                WalkEvent::Error { path, reason } => {
                    let _ = wtx.send((not_scanned(&path, 0, Disposition::Error, reason), None));
                }
            });
            // Dropping ctx closes the work queue; workers exit when it drains.
        });
        drop(rtx);
        let mut seen = Vec::new();
        let mut undiscovered = 0;
        for (r, d) in rrx.iter() {
            undiscovered += u64::from(d.is_none() && r.disposition == Disposition::Error);
            seen.extend(d.map(|d| d.at(results.len())));
            results.push(r);
        }
        // Every file has been scanned (or the scan was cancelled); the workers now wait here.
        if let (Some(o), Some(ttx), Some(drx)) = (opts.duplicates, ttx, drx) {
            crate::platform::failure::fault_point("before_duplicates");
            let mut plan = Plan::new(seen, o);
            plan.undiscovered(undiscovered);
            compare_duplicates(&mut plan, &results, &ttx, &drx, workers * 2, opts);
            duplicates = Some(plan.finish(&results, cancelled(opts)));
        }
    });
    results.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.path_bytes.cmp(&b.path_bytes)));
    (results, duplicates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::signatures::{RuleTable, load_dir};

    /// A rule set whose hash index refers to a rule its rule table does not hold: the rules
    /// of a real load with the table replaced by an empty one.
    fn inconsistent_rules() -> (RuleSet, u32) {
        let d = PrivateDir::new("engine-unresolved");
        // MD5 of "hello\n" (6 bytes).
        std::fs::write(d.join("t.hdb"), b"b1946ac92492d2347c6235b4d2611184:6:Test.Hash\n").unwrap();
        let mut rs = load_dir(&d).unwrap();
        let digest: [u8; 16] = [0xb1, 0x94, 0x6a, 0xc9, 0x24, 0x92, 0xd2, 0x34, 0x7c, 0x62, 0x35, 0xb4, 0xd2, 0x61, 0x11, 0x84];
        let mut ids = Vec::new();
        rs.hashes.lookup(6, &Digests { md5: Some(digest), sha1: None, sha256: None }, &mut ids);
        assert_eq!(ids.len(), 1, "the index matches the rule");
        assert_eq!(rs.meta.get(ids[0]).unwrap().name, "Test.Hash");
        rs.meta = RuleTable::default();
        (rs, ids[0])
    }

    #[test]
    fn unresolved_rule_index_stays_a_visible_finding() {
        let (rs, idx) = inconsistent_rules();
        assert!(rs.meta.get(idx).is_none());
        let f = finding_or_unresolved(&rs, Engine::Hash, idx);
        assert_eq!(
            f,
            Finding {
                engine: Engine::Hash,
                rule_id: format!("<unresolved>:{idx}"),
                rule_name: "<unresolved>".into(),
                source: "<unresolved>".into(),
                provider: "<unresolved>".into(),
                author: None,
                rule_metadata: Default::default(),
                content_view: None,
            }
        );
    }

    /// One worker dies, others live on: without an answer for its task the coordinator would
    /// wait forever, because the answer queue stays open.
    #[test]
    fn a_panicking_duplicate_read_is_still_answered() {
        let mut files = Vec::new();
        let mut seen = Vec::new();
        for i in 0..2u64 {
            let mut r = FileResult::new(format!("/{i}"), false, 1, Disposition::Scanned, vec![], vec![], false, 0);
            r.path_bytes = format!("/{i}").into_bytes();
            let ident = Identity { dev_major: 0, dev_minor: 0, ino: i, size: 1, mtime: (0, 0), ctime: (0, 0) };
            seen.push(Seen::new(ident, Default::default(), Evidence::default(), &r, false).at(files.len()));
            files.push(r);
        }
        let plan = Plan::new(seen, duplicates::Options { min_size: 1 });
        let t = plan.task(plan.slots(Stage::Full)[0], Stage::Full, &files);
        let (tx, rx) = sync_channel(1);
        let worker = tx.clone();
        assert!(std::thread::spawn(move || answer(&t, &worker, || panic!("read failed"))).join().is_err());
        assert!(rx.try_recv().is_ok(), "the task was answered");
        drop(tx);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "outside the rule table")]
    fn unresolved_rule_index_stops_a_debug_build() {
        let (rs, idx) = inconsistent_rules();
        let _ = finding(&rs, Engine::Hash, idx);
    }
}
