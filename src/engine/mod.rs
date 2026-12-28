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
pub mod mail;

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::filesystem::reader::{Digests, HashWant, ReadControl, may_share_extents, read_candidate_with};
use crate::filesystem::walker::{Candidate, Object, WalkEvent, WalkOptions, walk_until};
use crate::filesystem::{Identity, Meta};
#[cfg(any(test, feature = "yara-engine"))]
use crate::governor::YaraLimit;
use crate::governor::{Counter, JobBudget, ObjectBudget, Stop, StopReason};
use crate::intel::duplicates::{self, Cause, Done, DuplicateReport, Evidence, Plan, Seen, Stage, Task};
use crate::model::{
    CacheRecord, CacheUse, ContentView, Coverage, Disposition, Engine, FileDetails, FileEntry, FileResult, Finding, Inspected, Owner,
    Reason,
};
use crate::signatures::body::{BodySet, MatchScratch, Unfinished};
use crate::signatures::{RuleSet, normalize};
use sha2::Digest as _;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Resources and limits of the scan: worker pool and permits, the fixed limit policy
    /// (body size, rule-engine timeout, hole budget, deadline) and the one stop path. Once a
    /// stop is requested or the deadline has passed, no further file is discovered or
    /// started; files already being scanned stop at the next block: a whole-file hash in
    /// progress (that file is PARTIAL with `hash_incomplete`) and the content rules
    /// (`content_incomplete`). Only a YARA scan that has started runs on, for at most the
    /// rule-engine timeout, or ten times that for a file that is scanned again on a busy server, and never past
    /// the deadline by more than the timeout. The results so far are returned.
    pub job: JobBudget,
    /// With [`WalkOptions::describe`] every file also gets a [`Content`], and no result of an earlier scan is
    /// reused: every byte is read.
    pub walk: WalkOptions,
    /// Incremental cache (None = stateless scan).
    pub cache: Option<cache::CacheCtx>,
    /// Also find exact duplicate files ([`scan_all`] returns the report). None: no
    /// per-file state is kept and nothing is hashed or read for it.
    pub duplicates: Option<duplicates::Options>,
    /// Also record what is unusual about the place and the name of a file
    /// ([`crate::intel::context`]), from the bytes read for the scan.
    pub observations: bool,
    /// Analyse PHP code ([`crate::intel::php`]), in the bytes read for the scan. A strong finding
    /// makes the file SUSPICIOUS.
    pub php_analysis: bool,
}

impl Default for ScanOptions {
    /// The built-in configuration in `manual` mode, with a token that nobody else holds.
    fn default() -> Self {
        Self::governed(&JobBudget::manual(&crate::config::Config::default(), crate::platform::CancelToken::new()))
    }
}

impl ScanOptions {
    /// Options of a scan under `job`. Walk options, the cache, the duplicate analysis, the
    /// observations and the PHP analysis are the caller's.
    pub fn governed(job: &JobBudget) -> Self {
        let (walk, cache) = (WalkOptions::default(), None);
        ScanOptions { job: job.clone(), walk, cache, duplicates: None, observations: false, php_analysis: true }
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
            class: rules.class_of(&m.provider, &m.source, &m.name),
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
            class: Default::default(),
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

/// Details of a file that the report lists for a finding (nothing for any other file): owner and modification time from
/// the walker's record of the file that was read, and its SHA-256 if known.
fn describe(r: &mut FileResult, c: &Candidate, sha256: Option<[u8; 32]>) {
    let Some((uid, gid)) = c.owner.filter(|_| r.is_reported()) else { return };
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
        && !opts.walk.describe
        && let Some(e) = cache::lookup(conn, key)
    {
        if e.ident == c.ident && e.fps.same_engine(&ctx.fps) {
            known = Some((e.ident, e.digests.clone()));
        }
        let w = rules.hashes.want(c.ident.size);
        let (path, lossy) = path_string(&c.path);
        let reuse = match cache::decide(e, &c.ident, &ctx.fps, (w.md5, w.sha1, w.sha256), opts.php_analysis) {
            cache::Decision::Miss => None,
            cache::Decision::Hit(r) => Some((r, CacheUse::Hit, None)),
            cache::Decision::HashReeval(mut r, d) => {
                let mut ids = Vec::new();
                rules.hashes.lookup(c.ident.size, &d, &mut ids);
                let found: Vec<Finding> = ids.drain(..).map(|i| finding(rules, Engine::Hash, i)).collect();
                // Whether the content is mail is not stored: read the file.
                let read = found.iter().any(|f| rules.mail_only(f));
                r.findings.extend(found);
                (!read).then_some((r, CacheUse::HashReevaluated, Some(d)))
            }
        };
        if let Some((cache::Reused { findings, not_unpacked, php, stored_php }, how, digests)) = reuse {
            // A cached container keeps its category: NOT_UNPACKED, never COMPLETE.
            let reasons = not_unpacked.iter().map(|f| Reason::ContainerNotUnpacked(f.clone())).collect();
            let mut r = FileResult::new(path, lossy, c.ident.size, Disposition::Scanned, reasons, findings, false, 0);
            r.cache = how;
            r.set_php(php);
            r.set_path(key);
            // The record does not say whether the content had a view when it was scanned.
            r.view_missing = r.findings.is_empty() && c.ident.size > 0 && views_wanted(rules);
            describe(&mut r, c, known.as_ref().and_then(|(_, d)| d.sha256));
            // Hash re-evaluation produced new findings under the current hash rules: refresh the record.
            if let Some(d) = digests {
                let findings = r.all_findings();
                r.cache_put = Some(Box::new(CacheRecord { ident: c.ident, digests: d, findings, not_unpacked, php: stored_php }));
            }
            return (r, Evidence::default());
        }
    }
    // Before the read: what is written from now on gives the file a younger time.
    let at_rest = opts.cache.as_ref().is_some_and(|ctx| ctx.at_rest(&c.ident, (crate::platform::wall_ns(), opts.job.now())));
    let (mut r, digests, evidence, in_memory) = scan_one(c, rules, opts, yara, buf, known.as_ref());
    r.set_path(key);
    describe(&mut r, c, digests.sha256);
    // COMPLETE and NOT_UNPACKED results are deterministic for the same content and
    // fingerprints; PARTIAL (failures, truncations, size limit) never is cached. Of a file at rest, on
    // a disk, a change of the content also changes the times ([`cache`]).
    if at_rest
        && !in_memory
        && r.disposition == Disposition::Scanned
        && matches!(r.coverage, Coverage::Complete | Coverage::NotUnpacked)
        && !r.path_lossy
        // At most 128 bytes: read again every time, so the record needs no place for it.
        && r.test_file.is_none()
    {
        let not_unpacked = r.container_format().map(str::to_string);
        let (findings, php) = (r.all_findings(), r.php.stored());
        r.cache_put = Some(Box::new(CacheRecord { ident: c.ident, digests, findings, not_unpacked, php }));
    }
    (r, evidence)
}

/// Say that the content rules did not finish on this file. For a stop by the
/// time limit of the scan, that too, as for an unfinished hash.
fn unfinished(e: Unfinished, job: &JobBudget, reasons: &mut Vec<Reason>) {
    match e {
        Unfinished::Budget => reasons.push(Reason::MatchBudget),
        Unfinished::Stopped => {
            reasons.push(Reason::ContentIncomplete);
            if job.stop_reason() == Some(StopReason::Deadline) {
                reasons.push(Reason::DeadlineReached);
            }
        }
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
) -> (FileResult, Digests, Evidence, bool) {
    let Buffers { body, view, scratch } = buf;
    let (path, lossy) = path_string(&c.path);
    crate::platform::failure::fault_point("worker");
    crate::platform::failure::fault_point_late("worker", opts.job.now());
    let policy = opts.job.policy();
    let object = match opts.job.open_object() {
        Ok(o) => o,
        // The scan has used up a limit: the file is reported as not examined, never left out.
        Err(e) => {
            let r = FileResult::new(path, lossy, c.ident.size, Disposition::Scanned, vec![e.reason()], vec![], true, 0);
            return (r, Digests::default(), Evidence::default(), true);
        }
    };
    let ctl = ReadControl { object: Some(&object), known: known.map(|(i, d)| (i, d)), hole_budget: policy.hole_budget() };
    let out = match read_candidate_with(c, policy.coverage.max_body_size, |s| rules.hashes.want(s), body, &ctl) {
        Ok(o) => o,
        Err((reason, bytes)) => {
            object.record(Counter::BytesRead, bytes);
            let r = FileResult::new(path, lossy, c.ident.size, Disposition::Error, vec![reason], vec![], true, bytes);
            return (r, Digests::default(), Evidence::default(), true);
        }
    };
    object.record(Counter::BytesRead, out.bytes_read);
    object.record(Counter::HoleBytes, out.hole_bytes);
    let mut reasons = out.reasons;
    // Computed from the bytes just read, beside the scan: it changes neither what is read nor
    // when a read stops. Only a digest hashed now counts, not one stored by an earlier scan.
    let mut evidence = Evidence::default();
    if opts.duplicates.is_some_and(|d| d.wants(out.size)) {
        let full = out.digests.sha256.filter(|_| out.hashed.sha256 == out.size);
        evidence = if out.body_complete { Evidence::of_content(body, full) } else { Evidence { full, partial: None } };
    } else if opts.walk.describe {
        let full = out.digests.sha256.filter(|_| out.hashed.sha256 == out.size);
        evidence.full = full.or_else(|| out.body_complete.then(|| sha2::Sha256::digest(&*body).into()));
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
    if out.body_complete && in_time(&object, &mut reasons) {
        let stop = Stop::of(&opts.job);
        if rules.patterns.sig_count() > 0 {
            inspected.pattern = body.len() as u64;
        }
        scratch.begin_file(stop.clone());
        // Never a silent NO_MATCH: partial findings are kept, coverage becomes PARTIAL.
        let raw = rules.patterns.matches_more(body, &mut ids, scratch);
        findings.extend(ids.drain(..).map(|i| finding(rules, Engine::Pattern, i)));
        if let Err(e) = raw {
            unfinished(e, &opts.job, &mut reasons);
        }
        if in_time(&object, &mut reasons) {
            match match_views(rules, body, view, scratch, &stop, &mut findings, &mut inspected.pattern) {
                // An empty file has nothing that a view could show.
                Ok(built) => view_missing = !built && !body.is_empty(),
                Err(e) => unfinished(e, &opts.job, &mut reasons),
            }
        }
        #[cfg(feature = "yara-engine")]
        if rules.yara.is_some() && stop.requested() {
            unfinished(Unfinished::Stopped, &opts.job, &mut reasons);
        } else if let (Some(scanner), Some(y)) = (_yara, rules.yara.as_ref())
            && in_time(&object, &mut reasons)
        {
            inspected.yara = body.len() as u64;
            let done = within_cpu_time(&opts.job, crate::platform::thread_cpu_time, |limit| {
                scanner.set_timeout(limit);
                match scanner.scan(body) {
                    _ if crate::platform::failure::fault_error("yara_scan") => Err(Reason::YaraError("injected failure".into())),
                    Ok(res) => {
                        for r in res.matching_rules() {
                            if !y.suppressed.is_empty() && y.suppressed.contains(&(r.namespace().to_string(), r.identifier().to_string())) {
                                continue;
                            }
                            let (provider, src) = y.sources.get(r.namespace()).cloned().unwrap_or_default();
                            findings.push(Finding {
                                class: rules.class_of(&provider, &src, r.identifier()),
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
                        Ok(())
                    }
                    Err(yara_x::errors::ScanError::Timeout) => Err(Reason::YaraTimeout),
                    Err(e) => Err(Reason::YaraError(e.to_string())),
                }
            });
            match done {
                Ok(()) => {}
                Err(Reason::ContentIncomplete) => unfinished(Unfinished::Stopped, &opts.job, &mut reasons),
                Err(r) => reasons.push(r),
            }
        }
    }
    // After the rules, so that it can take nothing from them. What stops it is said as a reason of
    // the file: what comes after that place is not known, and the file is not "nothing found".
    let php = if opts.php_analysis && out.body_complete && !reasons.contains(&Reason::ChangedDuringScan) {
        crate::intel::php::examine(body, &|| match opts.job.stop_reason() {
            Some(_) => Some(crate::intel::php::Limit::Stopped),
            None => object.check_stall().err().map(|_| crate::intel::php::Limit::Time),
        })
    } else {
        Default::default()
    };
    if let Some(limit) = php.incomplete(c.path.as_os_str().as_bytes()) {
        reasons.push(Reason::PhpAnalysisIncomplete(limit.to_string()));
        if limit == "stopped" && opts.job.stop_reason() == Some(StopReason::Deadline) {
            reasons.push(Reason::DeadlineReached);
        }
    }
    // Rules for mail say nothing about other content. The match of another rule for the same pattern stays.
    if findings.iter().any(|f| rules.mail_only(f)) && !(out.body_complete && mail::is_mail(body)) {
        findings.retain(|f| !rules.mail_only(f));
    }
    let review = !findings.is_empty() || !php.suspicions().is_empty();
    // A file to review is reported with its SHA-256 (and the digest is cached with the result).
    let mut digests = out.digests;
    if review && out.body_complete && digests.sha256.is_none() {
        digests.sha256 = Some(sha2::Sha256::digest(&*body).into());
    }
    // Rule files of this installation contain the text their rules look for. Only the exact
    // content counts, never the path, so nothing can hide next to them.
    if review && out.body_complete && !rules.own_files.is_empty() && rules.own_files.contains(&crate::feeds::sha256_hex(body)) {
        let r = FileResult::new(path, lossy, out.size, Disposition::Skipped, vec![Reason::OwnRuleFile], vec![], false, out.bytes_read);
        return (r, digests, evidence, out.in_memory);
    }
    let context = if opts.observations && out.body_complete && !reasons.contains(&Reason::ChangedDuringScan) {
        crate::intel::context::examine(&path, body, digests.sha256)
    } else {
        Default::default()
    };
    // A container whose members are not unpacked is never presented as fully inspected (its
    // outer bytes were): NOT_UNPACKED, or PARTIAL if something else was also incomplete.
    if let Some(format) = container {
        reasons.push(Reason::ContainerNotUnpacked(format.to_string()));
    }
    let incomplete = !reasons.is_empty();
    let mut r = FileResult::new(path, lossy, out.size, Disposition::Scanned, reasons, findings, incomplete, out.bytes_read);
    r.inspected = inspected;
    // After every engine: it adds a fact and takes nothing away from what they found.
    if out.body_complete && crate::model::is_eicar(body) {
        r.set_eicar();
    }
    r.view_missing = view_missing;
    r.context = context;
    r.set_php(php);
    (r, digests, evidence, out.in_memory)
}

/// Run the YARA rules on one file so that a busy server alone does not end them: `run` scans with the given clock limit, `cpu`
/// tells the CPU time of this thread. What a scan that reached its limit had found is not kept, so nothing is reported twice.
#[cfg(any(test, feature = "yara-engine"))]
fn within_cpu_time(
    job: &JobBudget,
    cpu: impl Fn() -> Option<Duration>,
    mut run: impl FnMut(Duration) -> Result<(), Reason>,
) -> Result<(), Reason> {
    let (mut limit, mut first) = (job.policy().yara_timeout(), true);
    loop {
        let from = cpu();
        match run(limit) {
            Err(Reason::YaraTimeout) => {}
            other => return other,
        }
        let used = from.zip(cpu()).map(|(a, b)| b.saturating_sub(a));
        match job.policy().after_yara_limit(used, first, job.time_left()) {
            YaraLimit::Spent => return Err(Reason::YaraTimeout),
            YaraLimit::Stalled => return Err(Reason::StalledTimeout),
            // A stop of the job is said by the caller.
            YaraLimit::Again(_) if job.stop_reason().is_some() => return Err(Reason::ContentIncomplete),
            YaraLimit::Again(more) => (limit, first) = (more, false),
        }
        job.count_yara_repeat();
    }
}

/// Whether the next engine may start on this file. Once the file has used up its processing
/// time the rest is left out and the file says so (never a silent NO_MATCH). A stop of the job
/// is asked for separately ([`Stop`]).
fn in_time(object: &ObjectBudget<'_>, reasons: &mut Vec<Reason>) -> bool {
    let Err(e) = object.check_stall() else { return true };
    reasons.push(e.reason());
    false
}

/// Buffers of one worker, reused for every file. `body` and `view` hold at most
/// the policy's `max_body_size` bytes each: a view is never longer than the body it is made from.
#[derive(Default)]
struct Buffers {
    body: Vec<u8>,
    /// Normalised view; stays empty if no active rule needs one.
    view: Vec<u8>,
    scratch: MatchScratch,
}

/// What an integrity baseline needs of a file.
#[derive(Debug)]
pub struct Content {
    pub meta: Meta,
    /// SHA-256 of every byte, read in this scan, or why there is none.
    pub sha256: Result<[u8; 32], Cause>,
}

impl Content {
    /// The checksum that the scan of the file left behind; otherwise, for a file larger than the size limit, one more read.
    /// It changes nothing in the result.
    fn of(c: &Candidate, r: &FileResult, scanned: Option<[u8; 32]>, opts: &ScanOptions, buf: &mut Vec<u8>) -> Option<Box<Self>> {
        let meta = c.meta()?;
        let failed = Cause::of(&r.reasons, Cause::Interrupted)
            .filter(|c| matches!(c, Cause::ChangedDuringScan | Cause::PermissionDenied | Cause::IoError));
        let sha256 = match (failed, scanned) {
            (Some(cause), _) => Err(cause),
            (None, Some(d)) => Ok(d),
            (None, None) => Self::read(c, opts, buf),
        };
        Some(Box::new(Content { meta, sha256 }))
    }

    fn read(c: &Candidate, opts: &ScanOptions, buf: &mut Vec<u8>) -> Result<[u8; 32], Cause> {
        if let Some(r) = opts.job.stop_reason() {
            return Err(stop_cause(r));
        }
        let object = opts.job.open_object().map_err(|_| Cause::Deadline)?;
        let ctl = ReadControl { object: Some(&object), known: None, hole_budget: opts.job.policy().hole_budget() };
        let want = |_| HashWant { sha256: true, ..HashWant::default() };
        let cause = |r: &[Reason]| Cause::of(r, opts.job.stop_reason().map_or(Cause::Deadline, stop_cause));
        let out = read_candidate_with(c, 0, want, buf, &ctl).map_err(|(r, bytes)| {
            object.record(Counter::BytesReread, bytes);
            cause(&[r]).unwrap_or(Cause::IoError)
        })?;
        object.record(Counter::BytesReread, out.bytes_read);
        match cause(&out.reasons) {
            Some(c) => Err(c),
            None => out.digests.sha256.ok_or(Cause::IoError),
        }
    }
}

/// What the collector gets from the walker and the workers.
enum Scanned {
    /// A file's result and, when they are wanted, what the comparison of duplicates and a baseline keep of it.
    File(FileResult, Option<Box<Seen>>, Option<Box<Content>>),
    Object(Object),
    FuseEntered(PathBuf),
    NotListed(PathBuf, Reason),
}

/// What [`scan_with`] hands to its caller. The content, the objects and the directories that were not listed come only with
/// [`WalkOptions::describe`]; a directory comes before everything in it.
pub enum Event {
    File(FileResult, Option<Box<Content>>),
    Object(Object),
    NotListed(PathBuf, Reason),
    /// A FUSE filesystem below a root that is scanned: its files can lie on another machine. Always sent.
    FuseEntered(PathBuf),
    /// Nothing has arrived for a moment.
    Idle,
}

/// Set as soon as one worker ends, in whatever way: then no file is left, the scan stops, or a worker died and the others have to
/// do its work. From then on nobody waits for a turn.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn worker((i, over): (usize, &AtomicBool), rx: &Mutex<Receiver<Candidate>>, tx: SyncSender<Scanned>, rules: &RuleSet, opts: &ScanOptions) {
    let _over = Over(over);
    opts.job.wait_for_turn(i, || over.load(Ordering::SeqCst));
    let mut buf = Buffers { body: Vec::with_capacity(opts.job.policy().coverage.max_body_size.min(1 << 20)), ..Buffers::default() };
    #[cfg(feature = "yara-engine")]
    let mut scanner = rules.yara.as_ref().map(|y| {
        let mut s = yara_x::Scanner::new(&y.rules);
        s.set_timeout(opts.job.policy().yara_timeout());
        s
    });
    #[cfg(not(feature = "yara-engine"))]
    let mut scanner: Option<YaraScanner<'_>> = None;
    // Each worker has its own read-only connection; an unusable database means no reuse (rescan).
    let conn = opts.cache.as_ref().and_then(|c| crate::state::Db::open_readonly(&c.db).ok());
    // Device → can its files share extents? Asked once per device.
    let mut devices: Vec<((u32, u32), bool)> = Vec::new();
    loop {
        opts.job.wait_for_turn(i, || over.load(Ordering::SeqCst));
        let next = rx.lock().expect("queue lock").recv();
        let Ok(c) = next else { break };
        opts.job.file_taken();
        // No permit: the scan stops. Dropping the queue receiver (on return) makes the
        // walker's sends fail.
        let Ok(permit) = opts.job.worker_permit() else { break };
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
        let content = if opts.walk.describe { Content::of(&c, &r, evidence.full, opts, &mut buf.body) } else { None };
        drop(permit); // Not held while the collector is behind.
        if tx.send(Scanned::File(r, seen, content)).is_err() {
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
fn duplicate_reads((i, over): (usize, &AtomicBool), rx: &Mutex<Receiver<Task>>, tx: &SyncSender<Done>, opts: &ScanOptions) {
    let _over = Over(over);
    let mut body = Vec::new();
    loop {
        opts.job.wait_for_turn(i, || over.load(Ordering::SeqCst));
        let next = rx.lock().expect("queue lock").recv();
        let Ok(t) = next else { break };
        answer(&t, tx, || {
            crate::platform::failure::fault_point("duplicate_read");
            let _permit = match opts.job.worker_permit() {
                Ok(p) => p,
                Err(r) => return t.failed(stop_cause(r)),
            };
            let Ok(object) = opts.job.open_object() else { return t.failed(Cause::Deadline) };
            let ctl = ReadControl { object: Some(&object), known: None, hole_budget: opts.job.policy().hole_budget() };
            let done = t.perform(&ctl, &mut body);
            object.record(Counter::BytesReread, done.bytes_read());
            done
        });
    }
}

/// Exactly one answer for `t`, whether `read` returns or panics.
fn answer(t: &Task, tx: &SyncSender<Done>, read: impl FnOnce() -> Done) {
    let mut a = Answer { tx, done: Some(t.failed(Cause::IoError)) };
    a.done = Some(read());
}

/// How long the collector waits before it looks whether something else is due.
const TICK: Duration = Duration::from_millis(100);

/// The next item; None: there will be no more. Calls `tick` while it waits.
fn wait_for<T>(rx: &Receiver<T>, tick: &mut dyn FnMut()) -> Option<T> {
    loop {
        match rx.recv_timeout(TICK) {
            Ok(x) => return Some(x),
            Err(RecvTimeoutError::Timeout) => tick(),
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
}

/// Run the stages of the comparison on the workers behind `tx` and `rx`. At most `window`
/// tasks are under way, which both queues can hold, so neither side ever blocks the other.
fn compare_duplicates(
    plan: &mut Plan,
    files: &[FileEntry],
    tx: &SyncSender<Task>,
    rx: &Receiver<Done>,
    window: usize,
    opts: &ScanOptions,
    tick: &mut dyn FnMut(),
) {
    for stage in [Stage::Partial, Stage::Full, Stage::Recheck] {
        let mut slots = plan.slots(stage).into_iter();
        let mut under_way = 0;
        loop {
            while under_way < window
                && let Some(slot) = slots.next()
            {
                let t = plan.task(slot, stage, files);
                if let Some(r) = opts.job.stop_reason() {
                    plan.apply(t.failed(stop_cause(r)));
                } else if tx.send(t).is_ok() {
                    under_way += 1;
                } else {
                    return; // Every worker is gone: the scope re-raises their panic.
                }
            }
            if under_way == 0 {
                break;
            }
            let Some(d) = wait_for(rx, tick) else { return };
            plan.apply(d);
            under_way -= 1;
        }
    }
}

/// Why a duplicate candidate was not read when the scan stopped.
fn stop_cause(r: StopReason) -> Cause {
    if r == StopReason::Deadline { Cause::Deadline } else { Cause::Interrupted }
}

fn cancelled(opts: &ScanOptions) -> bool {
    opts.job.stop_reason().is_some()
}

/// Scan `roots` and return every per-file result (sorted by path for determinism, SEC-013).
pub fn scan(roots: &[PathBuf], rules: &RuleSet, opts: &ScanOptions) -> Vec<FileResult> {
    scan_all(roots, rules, opts).0
}

/// [`scan`], plus the duplicate report when [`ScanOptions::duplicates`] asks for one.
pub fn scan_all(roots: &[PathBuf], rules: &RuleSet, opts: &ScanOptions) -> (Vec<FileResult>, Option<DuplicateReport>) {
    let mut results = Vec::new();
    let (_, duplicates) = scan_with(roots, rules, opts, false, &mut |e| {
        if let Event::File(r, _) = e {
            results.push(r);
        }
    });
    in_path_order(&mut results);
    (results, duplicates)
}

/// The order of the results in a report.
pub fn in_path_order(results: &mut [FileResult]) {
    results.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.path_bytes.cmp(&b.path_bytes)));
}

/// Scan `roots` without keeping the results: `receive` gets each one as soon as it is there, in no
/// particular order and on the calling thread. The workers wait while it is busy (their queue is bounded).
/// While nothing arrives it is called with [`Event::Idle`] about every [`TICK`], also during the duplicate comparison.
/// Returns the duplicate report and, if `entries` or the duplicates need every path, a short record of
/// every result.
pub fn scan_with(
    roots: &[PathBuf],
    rules: &RuleSet,
    opts: &ScanOptions,
    entries: bool,
    receive: &mut dyn FnMut(Event),
) -> (Vec<FileEntry>, Option<DuplicateReport>) {
    let entries = entries || opts.duplicates.is_some();
    let workers = opts.job.worker_threads();
    let (files_over, reads_over) = (AtomicBool::new(false), AtomicBool::new(false));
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
        for i in 0..workers {
            let (files_over, reads_over) = (&files_over, &reads_over);
            let (crx, rtx) = (Arc::clone(&crx), rtx.clone());
            let second = trx.clone().zip(dtx.clone());
            s.spawn(move || {
                worker((i, files_over), &crx, rtx, rules, opts);
                // Close this worker's end of the file queue before anything else (see G-01 below).
                drop(crx);
                if let Some((trx, dtx)) = second {
                    duplicate_reads((i, reads_over), &trx, &dtx, opts);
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
            // Before each directory and entry: during a pause it waits at the gate.
            walk_until(roots, walk_opts, &|| cancelled(opts), &|| opts.job.gate(), |ev| match ev {
                WalkEvent::File(c) => {
                    opts.job.file_queued();
                    let _ = ctx.send(c);
                }
                WalkEvent::Skipped { path, size, reason } => {
                    let _ = wtx.send(Scanned::File(not_scanned(&path, size, Disposition::Skipped, reason), None, None));
                }
                WalkEvent::Error { path, reason } => {
                    let _ = wtx.send(Scanned::File(not_scanned(&path, 0, Disposition::Error, reason), None, None));
                }
                WalkEvent::Object(o) => {
                    let _ = wtx.send(Scanned::Object(o));
                }
                WalkEvent::FuseEntered(path) => {
                    let _ = wtx.send(Scanned::FuseEntered(path));
                }
                WalkEvent::NotListed { path, reason } => {
                    let _ = wtx.send(Scanned::NotListed(path, reason));
                }
            });
            // Dropping ctx closes the work queue; workers exit when it drains.
        });
        drop(rtx);
        let mut seen = Vec::new();
        let mut undiscovered = 0;
        while let Some(s) = wait_for(&rrx, &mut || receive(Event::Idle)) {
            let (r, d, content) = match s {
                Scanned::File(r, d, content) => (r, d, content),
                Scanned::Object(o) => {
                    receive(Event::Object(o));
                    continue;
                }
                Scanned::FuseEntered(path) => {
                    receive(Event::FuseEntered(path));
                    continue;
                }
                Scanned::NotListed(path, reason) => {
                    receive(Event::NotListed(path, reason));
                    continue;
                }
            };
            undiscovered += u64::from(d.is_none() && r.disposition == Disposition::Error);
            if entries {
                seen.extend(d.map(|d| d.at(results.len())));
                results.push(FileEntry::of(&r));
            }
            receive(Event::File(r, content));
        }
        // Every file has been scanned (or the scan was cancelled); the workers now wait here.
        if let (Some(o), Some(ttx), Some(drx)) = (opts.duplicates, ttx, drx) {
            crate::platform::failure::fault_point("before_duplicates");
            let mut plan = Plan::new(seen, o);
            plan.undiscovered(undiscovered);
            compare_duplicates(&mut plan, &results, &ttx, &drx, workers * 2, opts, &mut || receive(Event::Idle));
            duplicates = Some(plan.finish(&results, roots, cancelled(opts)));
        }
    });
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

    /// One scan of a file with YARA, played: each run uses this much CPU time and ends or reaches its limit.
    fn play(job: &JobBudget, runs: &[(u64, bool)]) -> (Result<(), Reason>, Vec<u64>) {
        let (cpu, limits) = (std::cell::Cell::new(Duration::ZERO), std::cell::RefCell::new(Vec::new()));
        let r = within_cpu_time(
            job,
            || Some(cpu.get()),
            |limit| {
                let (used, ends) = runs[limits.borrow().len()];
                limits.borrow_mut().push(limit.as_secs());
                cpu.set(cpu.get() + Duration::from_secs(used));
                if ends { Ok(()) } else { Err(Reason::YaraTimeout) }
            },
        );
        (r, limits.into_inner())
    }

    #[test]
    fn a_busy_server_alone_never_gives_yara_timeout() {
        let job = || JobBudget::manual(&crate::config::Config::default(), crate::platform::CancelToken::new());
        let repeats = |j: &JobBudget| {
            let none = crate::governor::AdmissionRequest {
                kind: crate::governor::JobKind::MalwareScan,
                mode: crate::governor::CoordinationMode::None,
                chosen: false,
                locks: None,
                required: false,
                scan_id: "",
                roots: &[],
                wait: Duration::ZERO,
            };
            let a = crate::governor::admit(&none, &Default::default(), &crate::platform::CancelToken::new()).unwrap();
            j.report(&a, None).yara_repeats
        };
        let j = job();
        assert_eq!((play(&j, &[(1, true)]), repeats(&j)), ((Ok(()), vec![30]), 0));
        // 3 of 30 s on the CPU: once more with more time, and the file is complete.
        assert_eq!((play(&j, &[(3, false), (4, true)]), repeats(&j)), ((Ok(()), vec![30, 300]), 1));
        assert_eq!(play(&j, &[(20, false), (25, true)]), (Ok(()), vec![30, 90]), "it lacked little, so it gets little more");
        // The file used its time: as before.
        assert_eq!(play(&job(), &[(29, false)]), (Err(Reason::YaraTimeout), vec![30]));
        assert_eq!(play(&job(), &[(3, false), (40, false)]), (Err(Reason::YaraTimeout), vec![30, 300]));
        // Too little of the CPU twice: not complete, with its own reason, and never a third time.
        assert_eq!(play(&job(), &[(3, false), (5, false)]), (Err(Reason::StalledTimeout), vec![30, 300]));
        // No second scan after a stop.
        let j = job();
        j.cancel().request(15);
        assert_eq!((play(&j, &[(3, false)]), repeats(&j)), ((Err(Reason::ContentIncomplete), vec![30]), 0));
        // Unknown CPU time counts as used.
        let r = within_cpu_time(&job(), || None, |_| Err(Reason::YaraTimeout));
        assert_eq!(r, Err(Reason::YaraTimeout));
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
                class: Default::default(),
            }
        );
    }

    #[test]
    fn the_collector_looks_after_other_work_while_no_result_arrives() {
        let (tx, rx) = sync_channel(1);
        let mut ticks = 0;
        let sender = std::thread::spawn(move || {
            std::thread::sleep(TICK * 5);
            tx.send(7).unwrap();
        });
        assert_eq!(wait_for(&rx, &mut || ticks += 1), Some(7));
        assert!(ticks > 0);
        sender.join().unwrap();
        assert_eq!(wait_for(&rx, &mut || ()), None);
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
            files.push(FileEntry::of(&r));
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
