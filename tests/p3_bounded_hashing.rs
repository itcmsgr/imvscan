// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Whole-file hashing tests: exact digests of dense and sparse files, demand precision, cancellation and deadline coverage, digest reuse
// Implements: ADR-012, ADR-038, ADR-051, SEC-006
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — bounded-hashing test design and implementation
// =============================================================================
//! Whole-file hashing. Digests must stay byte-exact (compared with coreutils), holes
//! are not read, only the digests some rule can match are computed, and a digest that
//! could not be finished is an explicit `hash_incomplete`, never a clean result.
//! All fixtures are synthetic, generated at test time.

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::Stdio;
use std::time::{Duration, Instant};

use imvscan::config::Config;
use imvscan::engine::{ScanOptions, scan};
use imvscan::filesystem::reader::{HashWant, HoleBudget, ReadControl, ReadOutcome, read_candidate, read_candidate_with};
use imvscan::filesystem::walker::{Candidate, WalkEvent, WalkOptions, walk};
use imvscan::governor::{Ceilings, FakeClock, GovernorHandle, JobBudget, JobClass, LimitPolicy, NoTelemetry, Preset, StopReason};
use imvscan::model::{Coverage, FileResult, Reason, Verdict};
use imvscan::platform::CancelToken;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const ALL: HashWant = HashWant { md5: true, sha1: true, sha256: true };

struct Fx(PrivateDir);
impl Fx {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Fx(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    /// A file of `len` bytes whose only data are `extents` (offset, bytes); the rest are holes.
    fn sparse(&self, rel: &str, len: u64, extents: &[(u64, &[u8])]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let f = File::create(&p).unwrap();
        f.set_len(len).unwrap();
        for (off, d) in extents {
            f.write_all_at(d, *off).unwrap();
        }
        f.sync_all().unwrap();
        p
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha256hex(d: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(d))
}
fn md5hex(d: &[u8]) -> String {
    use md5::Digest;
    hex(&md5::Md5::digest(d))
}

/// Pseudo-random, deterministic, incompressible-looking test data.
fn data(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Digest by the coreutils tool (`sha256sum`, `md5sum`, `sha1sum`): the reference.
fn coreutils(tool: &str, p: &Path) -> String {
    let o = Command::new(tool).arg(p).output().unwrap_or_else(|e| panic!("{tool}: {e}"));
    assert!(o.status.success(), "{tool} failed");
    String::from_utf8(o.stdout).unwrap().split_whitespace().next().unwrap().to_string()
}

fn cand(p: &Path) -> Candidate {
    let mut out = Vec::new();
    walk(&[p.to_path_buf()], WalkOptions::default(), |ev| {
        if let WalkEvent::File(c) = ev {
            out.push(c)
        }
    });
    assert_eq!(out.len(), 1, "{}", p.display());
    out.pop().unwrap()
}

fn read(p: &Path, max_body: usize, want: HashWant) -> (ReadOutcome, Vec<u8>) {
    let mut body = Vec::new();
    let o = read_candidate(&cand(p), max_body, |_| want, &mut body).unwrap();
    (o, body)
}

/// True if the filesystem stored `p` with holes (fewer allocated bytes than its size).
fn has_holes(p: &Path) -> bool {
    let m = fs::metadata(p).unwrap();
    m.blocks() * 512 < m.len()
}

fn assert_exact(p: &Path, o: &ReadOutcome) {
    let d = &o.digests;
    assert_eq!(hex(&d.sha256.unwrap()), coreutils("sha256sum", p), "sha256 {}", p.display());
    assert_eq!(hex(&d.md5.unwrap()), coreutils("md5sum", p), "md5 {}", p.display());
    assert_eq!(hex(&d.sha1.unwrap()), coreutils("sha1sum", p), "sha1 {}", p.display());
    assert!(o.reasons.iter().all(|r| *r == Reason::SizeLimit), "{:?}", o.reasons);
}

#[test]
fn digests_are_exact_for_regular_empty_sparse_and_hole_at_end_files() {
    exact_digests(128 << 20);
}

/// The same with a 1 GiB sparse file (slow in a debug build: `cargo test --release -- --ignored`).
#[test]
#[ignore]
fn digests_are_exact_for_a_1_gib_sparse_file() {
    exact_digests(1 << 30);
}

/// Exact digests; the sparse fixture is `sparse_len` bytes with two data extents.
fn exact_digests(sparse_len: u64) {
    let fx = Fx::new("exact");
    let regular = fx.w("regular.bin", &data(300_000, 1));
    let empty = fx.w("empty.bin", b"");
    let (a, b) = (data(100_000, 2), data(65_536, 3));
    let sparse = fx.sparse("sparse.bin", sparse_len, &[(4096, &a), (sparse_len / 2 + 12_345, &b)]);
    let tail = data(70_000, 4);
    let hole_end = fx.sparse("hole-at-end.bin", 16 << 20, &[(0, &tail)]);
    let hole_start = fx.sparse("hole-at-start.bin", 3 << 20, &[((3 << 20) - 5000, &tail[..5000])]);

    for p in [&regular, &empty, &sparse, &hole_end, &hole_start] {
        let (o, _) = read(p, 1 << 20, ALL);
        assert_exact(p, &o);
        let size = fs::metadata(p).unwrap().len();
        assert_eq!(o.bytes_read + o.hole_bytes, size, "every byte covered once: {}", p.display());
        assert_eq!(o.hashed.sha256, size, "every byte hashed: {}", p.display());
        assert_eq!((o.hashed.md5, o.hashed.sha1), (size, size));
        // Holes are not read (where the filesystem keeps them).
        if p == &sparse && has_holes(p) {
            assert!(o.bytes_read < 1 << 20, "a sparse file with 160 KiB of data read {} bytes", o.bytes_read);
            assert!(o.hole_bytes > sparse_len - (1 << 20));
        }
    }
    // A hole inside the body buffer is zeros there too (same single pass).
    let (o, body) = read(&hole_end, 32 << 20, ALL);
    assert!(o.body_complete);
    assert_exact(&hole_end, &o);
    assert_eq!(body, fs::read(&hole_end).unwrap());
    let (o, body) = read(&hole_start, 32 << 20, HashWant::default());
    assert!(o.body_complete && o.reasons.is_empty(), "{:?}", o.reasons);
    assert_eq!(body, fs::read(&hole_start).unwrap());
    assert_eq!(o.hashed, Default::default(), "nothing hashed when no digest is wanted");
}

#[test]
fn wildcard_rules_still_match_sparse_and_dense_files() {
    let fx = Fx::new("wild");
    let dense = fx.w("tree/dense.bin", &data(50_000, 5));
    let sparse = fx.sparse("tree/sparse.bin", 64 << 20, &[(1 << 20, b"payload"), ((64 << 20) - 7, b"trailer")]);
    let sha256 = coreutils("sha256sum", &sparse);
    let sha1 = coreutils("sha1sum", &dense);
    fx.w("rules/wild.hsb", format!("{sha256}:*:Test.Wild.Sparse:73\n{sha1}:*:Test.Wild.Dense:73\n").as_bytes());
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::default());
    for (r, name) in res.iter().zip(["Test.Wild.Dense", "Test.Wild.Sparse"]) {
        assert_eq!(r.verdict, Verdict::Detected, "{}: {:?}", r.path, r.reasons);
        assert!(r.findings.iter().any(|f| f.rule_name == name), "{:?}", r.findings);
    }
}

/// Only the digests a rule can match are computed: a sized rule hashes only files of that size.
#[test]
fn only_sizes_and_algorithms_a_rule_can_match_are_hashed() {
    let fx = Fx::new("demand");
    let target = fx.w("tree/target.bin", &data(4321, 6));
    fx.w("tree/other.bin", &data(9999, 7));
    fx.w("tree/empty.bin", b"");
    fx.sparse("tree/big.bin", 32 << 20, &[(0, b"x")]);
    let t = fs::read(&target).unwrap();
    fx.w("rules/sized.hdb", format!("{}:{}:Test.Sized\n", md5hex(&t), t.len()).as_bytes());
    let by = |res: &[FileResult], name: &str| res.iter().find(|r| r.path.ends_with(name)).unwrap().clone();

    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    assert!(rs.hashes.want(t.len() as u64).md5);
    assert!(!rs.hashes.want(t.len() as u64 + 1).any() && !rs.hashes.want(0).any());
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::default());
    let r = by(&res, "target.bin");
    assert_eq!(r.verdict, Verdict::Detected);
    assert_eq!(r.inspected.hash_by_algorithm.md5, t.len() as u64);
    assert_eq!((r.inspected.hash_by_algorithm.sha1, r.inspected.hash_by_algorithm.sha256), (0, 0));
    for name in ["other.bin", "empty.bin", "big.bin"] {
        let r = by(&res, name);
        assert_eq!(r.inspected.hash, 0, "{name} must not be hashed: no rule of its size");
    }
    let big = by(&res, "big.bin");
    assert_eq!(big.bytes_read, 0, "oversized file with no wanted digest is not read");
    assert_eq!(big.coverage, Coverage::Partial);

    // A `*` rule adds its algorithm for every size, and only that algorithm.
    fx.w("rules/wild.hsb", format!("{}:*:Test.Wild:73\n", sha256hex(b"not in tree")).as_bytes());
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::default());
    for r in &res {
        let h = r.inspected.hash_by_algorithm;
        assert_eq!(h.sha256, r.size, "{}", r.path);
        assert_eq!(h.sha1, 0, "{}", r.path);
        assert_eq!(h.md5, if r.path.ends_with("target.bin") { r.size } else { 0 }, "{}", r.path);
    }
}

/// A job whose clock moves by `step` every time it is read, with a time limit for the job
/// and for one file (seconds).
fn limited(step: Duration, job_s: Option<u64>, file_s: Option<u64>) -> JobBudget {
    let clock = FakeClock::new();
    clock.step_per_reading(step);
    let g = GovernorHandle::with_clock(Preset::Manual, 2, Ceilings::default(), Box::new(NoTelemetry), clock.clock()).unwrap();
    let mut p = LimitPolicy::from_config(&Config::default());
    p.job.max_duration_s = job_s;
    p.object.stall_timeout_s = file_s;
    g.job_budget(JobClass::Reader, p, CancelToken::new())
}

/// A hash stopped by cancellation or a time limit is explicit, has no digest, and is never clean.
#[test]
fn interrupted_or_deadline_hit_hash_is_hash_incomplete_never_clean() {
    let fx = Fx::new("stop");
    let p = fx.w("tree/file.bin", &data(300_000, 8));
    let c = cand(&p);
    let mut body = Vec::new();

    let cancel = CancelToken::new();
    let job = JobBudget::manual(&Config::default(), cancel.clone());
    let object = job.open_object().unwrap();
    cancel.request(15);
    let ctl = ReadControl { object: Some(&object), ..Default::default() };
    let o = read_candidate_with(&c, 1 << 20, |_| ALL, &mut body, &ctl).unwrap();
    assert_eq!(o.reasons, vec![Reason::HashIncomplete]);
    assert!(o.digests.md5.is_none() && o.digests.sha1.is_none() && o.digests.sha256.is_none());
    assert!(!o.body_complete && body.is_empty());

    // Cancellation does not affect reads that hash nothing (bounded body reads).
    let o = read_candidate_with(&c, 1 << 20, |_| HashWant::default(), &mut body, &ctl).unwrap();
    assert!(o.body_complete && o.reasons.is_empty());

    // A hole-dominated file (64 GiB of holes): feeding zeros respects both time limits, each
    // with its own reason. One second passes per check, so about a hundred chunks are fed.
    let huge = fx.sparse("huge.bin", 64 << 30, &[(1 << 30, b"data")]);
    for (job_s, file_s, why) in [(Some(100), None, Reason::DeadlineReached), (None, Some(100), Reason::StalledTimeout)] {
        let job = limited(Duration::from_secs(1), job_s, file_s);
        let object = job.open_object().unwrap();
        let ctl = ReadControl { object: Some(&object), ..Default::default() };
        let o = read_candidate_with(&cand(&huge), 1 << 20, |_| ALL, &mut body, &ctl).unwrap();
        assert_eq!(o.reasons, vec![Reason::HashIncomplete, why, Reason::SizeLimit]);
        assert!(o.digests.sha256.is_none());
        assert!(o.hashed.sha256 > 0 && o.hashed.sha256 <= 100 * 64 * 1024, "{:?}", o.hashed);
        assert_eq!(job.stop_reason(), job_s.map(|_| StopReason::Deadline), "a slow file does not stop the job");
        if has_holes(&huge) {
            assert_eq!(o.bytes_read, 0, "holes are never read");
        }
    }

    // Engine: the result is PARTIAL / NOT_EVALUATED with the reason, even though the rule would match.
    let digest = coreutils("sha256sum", &p);
    fx.w("rules/wild.hsb", format!("{digest}:*:Test.Wild:73\n").as_bytes());
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    {
        let res = scan(&[fx.p("tree")], &rs, &ScanOptions::governed(&limited(Duration::from_secs(1), None, Some(1))));
        let r = &res[0];
        assert_eq!((r.verdict, r.coverage), (Verdict::NotEvaluated, Coverage::Partial), "{:?}", r.reasons);
        assert_eq!(r.reasons, vec![Reason::HashIncomplete, Reason::StalledTimeout]);
        assert!(r.is_incomplete());
        let json = serde_json::to_value(r).unwrap();
        assert!(json["reasons"].as_array().unwrap().iter().any(|x| x == "hash_incomplete"), "{json}");
    }
    // A token requested before the scan starts no file at all (the scan-level interrupted path);
    // a request during a hash is covered by `sigterm_during_a_long_hash_stops_it_and_is_never_clean`.
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::governed(&job));
    assert!(res.iter().all(|r| r.verdict != Verdict::NoMatch), "{res:?}");
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::governed(&limited(Duration::ZERO, Some(1), Some(1))));
    assert_eq!((res[0].verdict, res[0].coverage), (Verdict::Detected, Coverage::Complete));
}

/// The limit for one file leaves no file out: each has a result, PARTIAL if it was cut off.
/// The time limit of the job ends the traversal: files are missing, so the job says that it
/// was stopped. Neither can ever give a clean result.
#[test]
fn an_expired_time_limit_never_gives_a_clean_result() {
    use imvscan::reporting::{EXIT_COMPLETE_NO_MATCH, EXIT_INCOMPLETE, counts, exit_code, scope_coverage};
    let fx = Fx::new("deadline");
    // More files than the work queue holds, so an early stop could not go unnoticed. The one
    // hash rule wants files of 100 bytes only.
    for i in 0..400u32 {
        fx.w(&format!("tree/d{}/f{i:03}", i % 7), &data(if i % 2 == 0 { 100 } else { 50 }, i));
    }
    fx.w("rules/sized.hdb", b"00000000000000000000000000000000:100:Test.Sized\n");
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    let run = |job: JobBudget| {
        let files = scan(&[fx.p("tree")], &rs, &ScanOptions::governed(&job));
        // As the scan job decides it: by what is recorded in the token.
        let stopped = job.cancel().requested().is_some();
        let c = counts(&files, false);
        (exit_code(&c, stopped, false), c, scope_coverage(&files, stopped), job.cancel().stop_reason())
    };
    let (code, c, scope, stop) = run(limited(Duration::from_secs(2), None, Some(1)));
    assert_eq!((code, stop), ((EXIT_INCOMPLETE, "INCOMPLETE"), None));
    assert_eq!((c.files_scanned, c.files_incomplete, scope.failed), (400, 400, 0), "every file has a result");
    assert_eq!((c.incomplete_by_reason["hash_incomplete"], c.incomplete_by_reason["stalled_timeout"]), (200, 400));
    for (step, job_s) in [(Duration::from_secs(1), 1), (Duration::from_millis(10), 1)] {
        let (code, c, scope, stop) = run(limited(step, Some(job_s), None));
        assert_eq!((code, stop), ((EXIT_INCOMPLETE, "INCOMPLETE"), Some(StopReason::Deadline)));
        assert!(c.files_scanned < 400, "{}", c.files_scanned);
        assert_eq!(scope.coverage, "INCOMPLETE");
    }
    let (code, c, _, stop) = run(limited(Duration::ZERO, Some(1), Some(1)));
    assert_eq!((code, c.files_scanned, c.files_incomplete, stop), ((EXIT_COMPLETE_NO_MATCH, "COMPLETE_NO_MATCH"), 400, 0, None));
}

/// SEC-006 kept: a file that shrinks or grows while it is hashed is flagged, never clean.
#[test]
fn file_changing_while_hashed_is_changed_during_scan() {
    let fx = Fx::new("mutate");
    for (i, new_len) in [(0, 1u64 << 20), (1, 9u64 << 30)] {
        let p = fx.sparse(&format!("m{i}.bin"), 8 << 30, &[(0, &data(70_000, 9))]);
        let c = cand(&p);
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            f.set_len(new_len).unwrap();
        });
        let mut body = Vec::new();
        let mut cfg = Config::default();
        cfg.scan.max_duration_s = 3; // Only bounds the test if the change is not seen.
        let job = JobBudget::manual(&cfg, CancelToken::new());
        let object = job.open_object().unwrap();
        let ctl = ReadControl { object: Some(&object), ..Default::default() };
        let o = read_candidate_with(&c, 1 << 20, |_| ALL, &mut body, &ctl).unwrap();
        t.join().unwrap();
        assert!(o.reasons.contains(&Reason::ChangedDuringScan), "len {new_len}: {:?}", o.reasons);
    }
}

#[test]
fn unreadable_file_is_an_error_not_a_digest() {
    let fx = Fx::new("perm");
    let p = fx.w("locked.bin", &data(1000, 10));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&p).is_ok() {
        return; // running as root: permission test not meaningful
    }
    let mut body = Vec::new();
    let e = read_candidate(&cand(&p), 1 << 20, |_| ALL, &mut body).unwrap_err();
    assert_eq!(e, (Reason::PermissionDenied, 0));
}

// ----- digest reuse through the incremental cache (stateful CLI) -----

struct Root(Fx);
impl Root {
    fn run(&self, args: &[&str]) -> (i32, Value) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .arg("--root")
            .arg(&self.0.0)
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null))
    }
    fn compile(&self) {
        let (c, v) = self.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {v}");
    }
    fn scan(&self, extra: &[&str]) -> Value {
        let tree = self.0.p("tree");
        let mut a = vec!["scan", "--all"];
        a.extend_from_slice(extra);
        a.push(tree.to_str().unwrap());
        self.run(&a).1
    }
}

/// An unchanged file that must be re-read (body rules changed) reuses its stored digests.
#[test]
fn stored_digests_are_reused_for_unchanged_files() {
    let r = Root(Fx::new("reuse"));
    let target = r.0.w("tree/target.bin", &data(20_000, 11));
    r.0.w("tree/clean.bin", &data(30_000, 12));
    let ndb = |extra: &str| format!("Test.Body.A:0:*:{}\n{extra}", hex(b"IMVSCAN-HASH-BODY-A"));
    r.0.w("etc/imvscan/rules.d/local.ndb", ndb("").as_bytes());
    r.0.w("etc/imvscan/rules.d/local.hsb", format!("{}:*:Test.Wild:73\n", coreutils("sha256sum", &target)).as_bytes());
    r.compile();
    let v1 = r.scan(&[]);
    assert_eq!(v1["result"], "DETECTED", "{v1}");
    assert_eq!(v1["metrics"]["bytes_inspected_hash"], 50_000);

    // Body rules change: every file is re-read for the body engines, but its digest is reused.
    r.0.w("etc/imvscan/rules.d/local.ndb", ndb(&format!("Test.Body.B:0:*:{}\n", hex(b"IMVSCAN-HASH-BODY-B"))).as_bytes());
    r.compile();
    let v2 = r.scan(&[]);
    assert_eq!(v2["counts"]["files_cache_hit"], 0, "{}", v2["counts"]);
    assert_eq!(v2["metrics"]["bytes_read"], 50_000);
    assert_eq!(v2["metrics"]["bytes_inspected_hash"], 0, "digests reused, not recomputed");
    let detected: Vec<&Value> = v2["files"].as_array().unwrap().iter().filter(|f| f["verdict"] == "DETECTED").collect();
    assert_eq!(detected.len(), 1);
    assert!(detected[0]["findings"][0]["rule_id"].as_str().unwrap().ends_with("Test.Wild"));

    // `--full` never reuses: digests are recomputed.
    let v3 = r.scan(&["--full"]);
    assert_eq!(v3["metrics"]["bytes_inspected_hash"], 50_000);
    assert_eq!(v3["result"], "DETECTED");
}

/// A record of an older program can have the digests of another content, although size and times are the same: they are not used.
#[test]
fn digests_of_an_older_program_are_computed_again() {
    let r = Root(Fx::new("older"));
    let target = r.0.w("tree/target.bin", &data(20_000, 11));
    r.0.w("etc/imvscan/rules.d/local.hsb", format!("{}:*:Test.Wild:73\n", coreutils("sha256sum", &target)).as_bytes());
    r.compile();
    assert_eq!(r.scan(&[])["result"], "DETECTED");
    let manifest = std::fs::read(r.0.0.join("var/lib/imvscan/signatures/generations/000001/manifest.json")).unwrap();
    let m: imvscan::generation::GenManifest = serde_json::from_slice(&manifest).unwrap();
    let store = |engine: &str| {
        let f = imvscan::generation::fingerprints_for(&m, 8 * 1024 * 1024, engine);
        let db = rusqlite::Connection::open(r.0.0.join("var/lib/imvscan/db/state.sqlite")).unwrap();
        let sql = "UPDATE cache SET hash_fp = ?1, body_fp = ?2, yara_fp = ?3, sha256 = zeroblob(32), findings = '[]'";
        assert_eq!(db.execute(sql, rusqlite::params![f.hash, f.body, f.yara]).unwrap(), 1);
    };
    // With the present engine the record counts: this shows that the wrong digest is really there.
    store(&imvscan::generation::engine_identity());
    assert_eq!(r.scan(&[])["result"], "COMPLETE_NO_MATCH");
    store(&format!("{}+rs8", env!("CARGO_PKG_VERSION")));
    let v = r.scan(&[]);
    assert_eq!((v["result"].as_str(), v["metrics"]["bytes_inspected_hash"].as_u64()), (Some("DETECTED"), Some(20_000)), "{v:#}");
}

/// A SIGTERM while a large sparse file is being hashed stops the hash promptly (no waiting for
/// the full digest) and the job is INTERRUPTED; the file is PARTIAL `hash_incomplete`, never clean.
#[test]
fn sigterm_during_a_long_hash_stops_it_and_is_never_clean() {
    let r = Root(Fx::new("sigterm"));
    // 64 GiB of holes: a full SHA-256 would take minutes even without any I/O.
    r.0.sparse("tree/huge.bin", 64 << 30, &[(1 << 30, b"data")]);
    r.0.w("etc/imvscan/rules.d/local.hsb", format!("{}:*:Test.Wild:73\n", sha256hex(b"not in tree")).as_bytes());
    r.compile();
    let tree = r.0.p("tree");
    let mut child = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
        .arg("--root")
        .arg(&r.0.0)
        // No hole budget: this test needs a hash that runs until it is signalled.
        .args(["scan", "--all", "--workers", "1", "--full", "--sparse-hole-base", "unlimited"])
        .arg(&tree)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Wait until the job is running, then give the worker time to be inside the hash.
    let db = r.0.p("var/lib/imvscan/db/state.sqlite");
    let t0 = Instant::now();
    loop {
        assert!(child.try_wait().unwrap().is_none(), "scan ended before it was signalled");
        assert!(t0.elapsed() < Duration::from_secs(60), "scan never reached the running state");
        if db.exists()
            && let Ok(c) = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            && c.query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get::<_, i64>(0)).unwrap_or(0) > 0
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(500));
    let ts = Instant::now();
    assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let out = child.wait_with_output().unwrap();
    let took = ts.elapsed();
    assert!(took < Duration::from_secs(20), "the hash did not stop promptly: {took:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(v["interrupted"]["code"], 15, "{v}");
    assert_eq!((out.status.code(), v["result"].as_str()), (Some(2), Some("INCOMPLETE")), "{v}");
    let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("huge.bin")).unwrap();
    assert_eq!((f["verdict"].as_str(), f["coverage"].as_str()), (Some("NOT_EVALUATED"), Some("PARTIAL")), "{f}");
    assert!(f["reasons"].as_array().unwrap().iter().any(|x| x == "hash_incomplete"), "{f}");
}

// ----- sparse-file hole budget -----

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const SHA256: HashWant = HashWant { md5: false, sha1: false, sha256: true };

/// Data extents `[start, end)` of `p` as the filesystem reports them (SEEK_DATA / SEEK_HOLE).
fn data_extents(p: &Path) -> Vec<(u64, u64)> {
    use rustix::fs::{SeekFrom, seek};
    let f = File::open(p).unwrap();
    let len = f.metadata().unwrap().len();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < len {
        let Ok(d) = seek(&f, SeekFrom::Data(pos)) else { break };
        let h = seek(&f, SeekFrom::Hole(d)).unwrap();
        out.push((d, h));
        pos = h;
    }
    out
}

fn read_budget(p: &Path, want: HashWant, b: Option<HoleBudget>) -> (ReadOutcome, Vec<u8>) {
    let mut body = Vec::new();
    let ctl = ReadControl { hole_budget: b, ..Default::default() };
    let o = read_candidate_with(&cand(p), 32 << 20, |_| want, &mut body, &ctl).unwrap();
    (o, body)
}

/// Stopped by the hole budget: both reasons, no digest, no body.
fn assert_budget_stop(o: &ReadOutcome, body: &[u8], what: &str) {
    assert!(o.reasons.contains(&Reason::HashIncomplete) && o.reasons.contains(&Reason::SparseHoleBudget), "{what}: {:?}", o.reasons);
    assert!(o.digests.md5.is_none() && o.digests.sha1.is_none() && o.digests.sha256.is_none(), "{what}: a stopped hash has no digest");
    assert!(!o.body_complete && body.is_empty(), "{what}: a stopped read has no body");
}

const fn budget(base: u64, factor: u64) -> Option<HoleBudget> {
    Some(HoleBudget { base, factor })
}

/// A 64 GiB file with 4 KiB of data stops at the first hole that exceeds the budget, before
/// feeding it: quickly, PARTIAL `hash_incomplete` + `sparse_hole_budget`, never clean.
#[test]
fn hole_dominated_64_gib_file_stops_at_the_hole_budget_never_clean() {
    let fx = Fx::new("holes64");
    let d = data(4096, 20);
    let tail = fx.sparse("tree/data-then-holes.bin", 64 << 30, &[(0, &d)]);
    fx.sparse("tree/holes-then-data.bin", 64 << 30, &[(32 << 30, &d)]);
    if !has_holes(&tail) {
        eprintln!("filesystem keeps no holes: the hole budget does not apply (documented)");
        return;
    }
    fx.w("rules/wild.hsb", format!("{}:*:Test.Wild:73\n", sha256hex(b"not in tree")).as_bytes());
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    let t = Instant::now();
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::default());
    let took = t.elapsed();
    eprintln!("64 GiB sparse files (x2) under the default hole budget: {took:?}");
    assert!(took < Duration::from_secs(5), "the hole budget did not stop the hash quickly: {took:?}");
    assert_eq!(res.len(), 2);
    for r in &res {
        assert_eq!((r.verdict, r.coverage), (Verdict::NotEvaluated, Coverage::Partial), "{}: {:?}", r.path, r.reasons);
        assert!(r.reasons.contains(&Reason::HashIncomplete) && r.reasons.contains(&Reason::SparseHoleBudget), "{:?}", r.reasons);
        assert!(r.is_incomplete());
        assert_eq!(r.inspected.hole_zeros, 0, "{}: stopped before any zero of the hole was hashed", r.path);
        assert!(r.bytes_read <= 4096, "{}: {}", r.path, r.bytes_read);
        let json = serde_json::to_value(r).unwrap();
        let reasons = json["reasons"].as_array().unwrap();
        assert!(reasons.iter().any(|x| x == "hash_incomplete") && reasons.iter().any(|x| x == "sparse_hole_budget"), "{json}");
    }
    // Aggregate accounting: files stopped by the budget and hole zeros fed.
    let c = imvscan::reporting::counts(&res, false);
    assert_eq!(c.by_reason.get("sparse_hole_budget"), Some(&2), "{:?}", c.by_reason);
    let m = imvscan::reporting::metrics(&res, imvscan::reporting::Timing { load_ms: 0, scan_ms: 1, wall_ms: 1 });
    assert_eq!(m.bytes_hole_zeros, 0);

    let (o, body) = read_budget(&tail, ALL, Some(HoleBudget::default()));
    assert_budget_stop(&o, &body, "64 GiB");
    assert_eq!((o.bytes_read, o.hole_bytes), (4096, 0));
}

/// 100 MiB of data and 300 MiB of holes fit the default budget: the digest is complete and
/// equals sha256sum. The budget counts the data read before each hole.
#[test]
fn sparse_file_with_enough_data_is_hashed_completely() {
    let fx = Fx::new("holes400");
    let half = data(MIB as usize, 21).repeat(50);
    // data 50 MiB | hole 100 MiB | data 50 MiB | hole 200 MiB (to the end)
    let p = fx.sparse("tree/s.bin", 400 * MIB, &[(0, &half), (150 * MIB, &half)]);
    let exact = data_extents(&p) == [(0, 50 * MIB), (150 * MIB, 200 * MIB)];
    eprintln!("exact extents: {exact}");
    let sha256 = coreutils("sha256sum", &p);
    fx.w("rules/wild.hsb", format!("{sha256}:*:Test.Sparse400:73\n").as_bytes());
    let rs = imvscan::signatures::load_dir(&fx.p("rules")).unwrap();
    let res = scan(&[fx.p("tree")], &rs, &ScanOptions::default());
    let r = &res[0];
    // Larger than the body buffer, so body engines do not run (size_limit); the hash is complete.
    assert_eq!((r.verdict, &r.reasons[..]), (Verdict::Detected, &[Reason::SizeLimit][..]), "{:?}", r.reasons);
    assert_eq!(r.inspected.hash_by_algorithm.sha256, 400 * MIB);
    if exact {
        assert_eq!((r.bytes_read, r.inspected.hole_zeros), (100 * MIB, 300 * MIB));
    }
    // 0 + 2 x data: the first hole fits (100 <= 2 x 50 MiB), the last does not (300 > 2 x 100 MiB).
    if exact {
        let (o, body) = read_budget(&p, SHA256, budget(0, 2));
        assert_budget_stop(&o, &body, "factor 2");
        assert_eq!((o.bytes_read, o.hole_bytes), (100 * MIB, 100 * MIB));
    }
}

/// A dense file has no holes: even a zero budget does not affect it.
#[test]
fn dense_large_file_is_unaffected_by_the_hole_budget() {
    let fx = Fx::new("dense");
    let p = fx.w("dense.bin", &data(MIB as usize, 22).repeat(48));
    let (o, body) = read_budget(&p, ALL, budget(0, 0));
    assert_exact(&p, &o);
    assert_eq!((o.bytes_read, o.hole_bytes), (48 * MIB, 0));
    assert!(!o.body_complete && body.is_empty(), "an oversized file keeps no body");
}

/// Hole at the start, hole at the end, many small holes: exact under the default budget; the
/// budget is enforced hole by hole against the data read so far.
#[test]
fn hole_budget_at_start_end_and_across_many_small_holes() {
    let fx = Fx::new("holeshape");
    let d = data(MIB as usize, 23);
    let start = fx.sparse("start.bin", 8 * MIB, &[(7 * MIB, &d)]);
    let end = fx.sparse("end.bin", 8 * MIB, &[(0, &d)]);
    let seg = 64 * KIB;
    let chunk = data(seg as usize, 24);
    let many_ext: Vec<(u64, &[u8])> = (0..100).map(|k| (2 * k * seg, &chunk[..])).collect();
    let many = fx.sparse("many.bin", 200 * seg, &many_ext);
    let exact = |p: &Path, e: Vec<(u64, u64)>| data_extents(p) == e;
    let start_x = exact(&start, vec![(7 * MIB, 8 * MIB)]);
    let end_x = exact(&end, vec![(0, MIB)]);
    let many_x = exact(&many, (0..100).map(|k| (2 * k * seg, (2 * k + 1) * seg)).collect());
    eprintln!("exact extents: start {start_x} end {end_x} many {many_x}");

    for p in [&start, &end, &many] {
        let (o, _) = read_budget(p, ALL, Some(HoleBudget::default()));
        assert_exact(p, &o);
        let (o, _) = read_budget(p, ALL, None);
        assert_exact(p, &o);
    }
    // No hole byte may be hashed (0 + 0 x data): each stops at its first hole, before feeding it.
    for (p, x, read_before) in [(&start, start_x, 0), (&end, end_x, MIB), (&many, many_x, seg)] {
        if !x {
            continue;
        }
        let (o, body) = read_budget(p, ALL, budget(0, 0));
        assert_budget_stop(&o, &body, &p.display().to_string());
        assert_eq!((o.bytes_read, o.hole_bytes), (read_before, 0), "{}", p.display());
    }
    // A hole that would need more than the data read so far, even if more data followed.
    if end_x {
        let (o, body) = read_budget(&end, ALL, budget(0, 6));
        assert_budget_stop(&o, &body, "end, factor 6"); // 7 MiB > 6 x 1 MiB
        let (o, _) = read_budget(&end, ALL, budget(0, 7));
        assert_exact(&end, &o); // 7 MiB <= 7 x 1 MiB (the bound is inclusive)
    }
    if many_x {
        // Holes never exceed the data read before them: 0 + 1 x data is exactly enough.
        let (o, _) = read_budget(&many, ALL, budget(0, 1));
        assert_exact(&many, &o);
        assert_eq!(o.hole_bytes, 100 * seg);
        // A base alone: 50 holes fit, the 51st does not (cumulative across holes).
        let (o, body) = read_budget(&many, ALL, budget(50 * seg, 0));
        assert_budget_stop(&o, &body, "many, base 50 holes");
        assert_eq!((o.bytes_read, o.hole_bytes), (51 * seg, 50 * seg));
    }
    // Reads that hash nothing are not bounded (the body buffer bounds them).
    let (o, body) = read_budget(&start, HashWant::default(), budget(0, 0));
    assert!(o.body_complete && o.reasons.is_empty(), "{:?}", o.reasons);
    assert_eq!(body, fs::read(&start).unwrap());
}

/// Configuration file and CLI values are honoured (including `unlimited`), shown in the
/// report's options and traced in `config show`; invalid values are configuration errors.
#[test]
fn hole_budget_is_configurable_and_reported() {
    let r = Root(Fx::new("holecfg"));
    // 64 KiB of data, then a hole of 4 MiB - 64 KiB to the end.
    let p = r.0.sparse("tree/s.bin", 4 * MIB, &[(0, &data(64 * KIB as usize, 25))]);
    let x = data_extents(&p) == [(0, 64 * KIB)];
    eprintln!("exact extents: {x}");
    r.0.w("etc/imvscan/rules.d/local.hsb", format!("{}:*:Test.Wild:73\n", sha256hex(b"not in tree")).as_bytes());
    r.compile();
    let file = |v: &Value| v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("s.bin")).unwrap().clone();
    let stopped = |v: &Value| {
        let f = file(v);
        let reasons = f["reasons"].as_array().cloned().unwrap_or_default();
        f["coverage"] == "PARTIAL" && f["verdict"] == "NOT_EVALUATED" && reasons.iter().any(|x| x == "sparse_hole_budget")
    };

    let v = r.scan(&["--full"]);
    assert_eq!((v["options"]["sparse_hole_base"].as_u64(), v["options"]["sparse_hole_factor"].as_u64()), (Some(1 << 30), Some(4)), "{v}");
    assert_eq!(file(&v)["coverage"], "COMPLETE", "{v}");
    assert_eq!(v["counts"]["by_reason"].get("sparse_hole_budget"), None);
    if x {
        assert_eq!(v["metrics"]["bytes_hole_zeros"], 4 * MIB - 64 * KIB, "{}", v["metrics"]);
    }

    let v = r.scan(&["--full", "--sparse-hole-base", "0", "--sparse-hole-factor", "0"]);
    assert_eq!((v["options"]["sparse_hole_base"].as_u64(), v["options"]["sparse_hole_factor"].as_u64()), (Some(0), Some(0)));
    if x {
        assert!(stopped(&v), "{v}");
        assert_eq!(v["counts"]["by_reason"]["sparse_hole_budget"], 1);
        assert_eq!(v["counts"]["by_reason"]["hash_incomplete"], 1);
        assert_eq!(v["result"], "INCOMPLETE");
        assert_eq!(v["metrics"]["bytes_hole_zeros"], 0);
    }

    // 0 + 64 x 64 KiB = 4 MiB covers the hole; 62 x 64 KiB does not.
    for (factor, ok) in [(64, true), (62, false)] {
        r.0.w("etc/imvscan/conf.d/50-holes.toml", format!("[scan]\nsparse_hole_base = 0\nsparse_hole_factor = {factor}\n").as_bytes());
        let v = r.scan(&["--full"]);
        assert_eq!(v["options"]["sparse_hole_factor"], factor);
        if x {
            assert_eq!(stopped(&v), !ok, "factor {factor}: {v}");
        }
    }
    let (c, v) = r.run(&["config", "show"]);
    assert_eq!(c, 0, "{v}");
    assert!(v["origin"]["scan.sparse_hole_factor"].as_str().unwrap().ends_with("50-holes.toml"), "{v}");

    // `unlimited` disables the budget, from the configuration file and from the CLI.
    r.0.w("etc/imvscan/conf.d/50-holes.toml", b"[scan]\nsparse_hole_base = \"unlimited\"\nsparse_hole_factor = 0\n");
    let v = r.scan(&["--full"]);
    assert_eq!(v["options"]["sparse_hole_base"], "unlimited", "{v}");
    assert_eq!(file(&v)["coverage"], "COMPLETE", "{v}");
    let v = r.scan(&["--full", "--sparse-hole-base", "0"]);
    if x {
        assert!(stopped(&v), "the CLI overrides the file: {v}");
    }
    r.0.w("etc/imvscan/conf.d/50-holes.toml", b"[scan]\nsparse_hole_base = 0\nsparse_hole_factor = 0\n");
    let v = r.scan(&["--full", "--sparse-hole-base", "unlimited"]);
    assert_eq!(file(&v)["coverage"], "COMPLETE", "{v}");

    for (bad, why) in [("[scan]\nsparse_hole_base = \"lots\"\n", "unlimited"), ("[scan]\nsparse_hole_factor = 2000000\n", "out of range")] {
        r.0.w("etc/imvscan/conf.d/50-holes.toml", bad.as_bytes());
        let (c, v) = r.run(&["config", "validate"]);
        assert_eq!(c, 3, "{bad}: {v}");
        assert!(v["error"].as_str().unwrap_or_default().contains(why), "{bad}: {v}");
    }
    let _ = fs::remove_file(r.0.p("etc/imvscan/conf.d/50-holes.toml"));
    let (c, _) = r.run(&["scan", "--sparse-hole-base", "lots", r.0.p("tree").to_str().unwrap()]);
    assert_eq!(c, 3, "an invalid CLI value is a configuration error");
}
