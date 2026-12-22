// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan orchestration: one walker, a bounded worker pool with per-worker buffers, one collector, cooperative cancellation
// Implements: ADR-015, ADR-012, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — worker-pool implementation, benchmarking and regression tests
// Assisted-by: Claude Code (Anthropic) — cooperative cancellation of walker and workers
// =============================================================================
//! Scan orchestration: one walker thread, a bounded pool of synchronous
//! workers (ADR-015: std threads + bounded channels), one collector.
//! Each worker owns its reusable body buffer, pattern-matcher scratch and its own YARA-X scanner;
//! compiled rules are shared read-only.

pub mod cache;
pub mod container;

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::filesystem::Identity;
use crate::filesystem::reader::{Digests, HoleBudget, ReadControl, read_candidate_with};
use crate::filesystem::walker::{Candidate, WalkEvent, WalkOptions, walk_until};
use crate::model::{CacheRecord, CacheUse, Coverage, Disposition, Engine, FileResult, Finding, Inspected, Reason};
use crate::signatures::RuleSet;
use crate::signatures::body::MatchScratch;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub workers: usize,
    pub max_body: usize,
    pub yara_timeout: Duration,
    pub walk: WalkOptions,
    /// Incremental cache (None = stateless scan).
    pub cache: Option<cache::CacheCtx>,
    /// Cooperative cancellation: once requested, no further file is discovered or started;
    /// files already being scanned finish, except that a whole-file hash in progress stops
    /// (that file is PARTIAL with `hash_incomplete`), and the results so far are returned.
    pub cancel: Option<crate::platform::CancelToken>,
    /// Job deadline for whole-file hashing (same effect on hashing as `cancel` once passed).
    pub deadline: Option<Instant>,
    /// Per-file wall-time budget for whole-file hashing (None = unbounded).
    pub hash_budget: Option<Duration>,
    /// Bound on the hole zeros hashed per sparse file, from the data actually read
    /// (None = unlimited). A file over it is PARTIAL with `hash_incomplete`.
    pub hole_budget: Option<HoleBudget>,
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
        }
    }
}

impl ScanOptions {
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
        Some(m) => Finding { engine, rule_id: m.rule_id, rule_name: m.name, source: m.source, provider: m.provider, author: None },
        None => Finding {
            engine,
            rule_id: format!("{UNRESOLVED}:{idx}"),
            rule_name: UNRESOLVED.to_string(),
            source: UNRESOLVED.to_string(),
            provider: UNRESOLVED.to_string(),
            author: None,
        },
    }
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
    body: &mut Vec<u8>,
    scratch: &mut MatchScratch,
    conn: Option<&rusqlite::Connection>,
) -> FileResult {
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
            r.path_bytes = key.to_vec();
            // Hash re-evaluation produced new findings under the current hash rules: refresh the record.
            if let Some(d) = digests {
                r.cache_put = Some(Box::new(CacheRecord { ident: c.ident, digests: d, findings: r.findings.clone(), not_unpacked }));
            }
            return r;
        }
    }
    let (mut r, digests) = scan_one(c, rules, opts, yara, body, scratch, known.as_ref());
    r.path_bytes = key.to_vec();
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
    r
}

fn scan_one(
    c: &Candidate,
    rules: &RuleSet,
    opts: &ScanOptions,
    _yara: Option<&mut YaraScanner<'_>>,
    body: &mut Vec<u8>,
    scratch: &mut MatchScratch,
    known: Option<&(Identity, Digests)>,
) -> (FileResult, Digests) {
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
            return (FileResult::new(path, lossy, c.ident.size, Disposition::Error, vec![reason], vec![], true, bytes), Default::default());
        }
    };
    let mut reasons = out.reasons;
    let mut inspected = Inspected::default();
    let h = out.hashed;
    inspected.hash = h.md5.max(h.sha1).max(h.sha256);
    inspected.hash_by_algorithm = h;
    inspected.hole_zeros = out.hole_bytes;
    let mut findings = Vec::new();
    let mut ids = Vec::new();
    rules.hashes.lookup(out.size, &out.digests, &mut ids);
    findings.extend(ids.drain(..).map(|i| finding(rules, Engine::Hash, i)));
    if out.body_complete {
        if rules.patterns.sig_count() > 0 {
            inspected.pattern = body.len() as u64;
        }
        if rules.patterns.matches_with(body, &mut ids, scratch).is_err() {
            // Never a silent NO_MATCH: partial findings are kept, coverage becomes PARTIAL.
            reasons.push(Reason::MatchBudget);
        }
        findings.extend(ids.drain(..).map(|i| finding(rules, Engine::Pattern, i)));
        #[cfg(feature = "yara-engine")]
        if let (Some(scanner), Some(y)) = (_yara, rules.yara.as_ref()) {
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
                        });
                    }
                }
                Err(yara_x::errors::ScanError::Timeout) => reasons.push(Reason::YaraTimeout),
                Err(e) => reasons.push(Reason::YaraError(e.to_string())),
            }
        }
    }
    // Rule files of this installation contain the text their rules look for. Only the exact
    // content counts, never the path, so nothing can hide next to them.
    if !findings.is_empty() && out.body_complete && !rules.own_files.is_empty() && rules.own_files.contains(&crate::feeds::sha256_hex(body))
    {
        let r = FileResult::new(path, lossy, out.size, Disposition::Skipped, vec![Reason::OwnRuleFile], vec![], false, out.bytes_read);
        return (r, out.digests);
    }
    // A container whose members are not unpacked is never presented as fully inspected (its
    // outer bytes were): NOT_UNPACKED, or PARTIAL if something else was also incomplete.
    if out.body_complete
        && let Some(format) = container::detect(body)
    {
        reasons.push(Reason::ContainerNotUnpacked(format.to_string()));
    }
    let incomplete = !reasons.is_empty();
    let mut r = FileResult::new(path, lossy, out.size, Disposition::Scanned, reasons, findings, incomplete, out.bytes_read);
    r.inspected = inspected;
    (r, out.digests)
}

fn worker(rx: &Mutex<Receiver<Candidate>>, tx: std::sync::mpsc::SyncSender<FileResult>, rules: &RuleSet, opts: &ScanOptions) {
    let mut body = Vec::with_capacity(opts.max_body.min(1 << 20));
    let mut scratch = MatchScratch::default();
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
    loop {
        let next = rx.lock().expect("queue lock").recv();
        let Ok(c) = next else { break };
        if cancelled(opts) {
            // Dropping the queue receiver (on return) makes the walker's sends fail.
            break;
        }
        let r = scan_cached(&c, rules, opts, scanner.as_mut(), &mut body, &mut scratch, conn.as_ref());
        if tx.send(r).is_err() {
            break;
        }
    }
}

fn cancelled(opts: &ScanOptions) -> bool {
    opts.cancel.as_ref().is_some_and(|c| c.requested().is_some())
}

/// Scan `roots` and return every per-file result (sorted by path for determinism, SEC-013).
pub fn scan(roots: &[PathBuf], rules: &RuleSet, opts: &ScanOptions) -> Vec<FileResult> {
    let workers = opts.workers.max(1);
    let (ctx, crx) = sync_channel::<Candidate>(workers * 64);
    let (rtx, rrx) = sync_channel::<FileResult>(workers * 64);
    let crx = Arc::new(Mutex::new(crx));
    let mut results = Vec::new();
    std::thread::scope(|s| {
        for _ in 0..workers {
            let (crx, rtx) = (Arc::clone(&crx), rtx.clone());
            s.spawn(move || worker(&crx, rtx, rules, opts));
        }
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
                    let (p, l) = path_string(&path);
                    let _ = wtx.send(FileResult::new(p, l, size, Disposition::Skipped, vec![reason], vec![], false, 0));
                }
                WalkEvent::Error { path, reason } => {
                    let (p, l) = path_string(&path);
                    let _ = wtx.send(FileResult::new(p, l, 0, Disposition::Error, vec![reason], vec![], true, 0));
                }
            });
            // Dropping ctx closes the work queue; workers exit when it drains.
        });
        drop(rtx);
        for r in rrx.iter() {
            results.push(r);
        }
    });
    results.sort_by(|a, b| a.path.cmp(&b.path));
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{RuleTable, load_dir};

    /// A rule set whose hash index refers to a rule its rule table does not hold: the rules
    /// of a real load with the table replaced by an empty one.
    fn inconsistent_rules() -> (RuleSet, u32) {
        // One directory per call: the tests that use this run in parallel threads of one process.
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("imvscan-engine-unresolved-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // MD5 of "hello\n" (6 bytes).
        std::fs::write(d.join("t.hdb"), b"b1946ac92492d2347c6235b4d2611184:6:Test.Hash\n").unwrap();
        let mut rs = load_dir(&d).unwrap();
        let _ = std::fs::remove_dir_all(&d);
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
            }
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "outside the rule table")]
    fn unresolved_rule_index_stops_a_debug_build() {
        let (rs, idx) = inconsistent_rules();
        let _ = finding(&rs, Engine::Hash, idx);
    }
}
