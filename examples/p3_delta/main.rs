// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PROTOTYPE (P3 investigation, not shipped): delta-evaluation benchmark for ADR-051 options C and D
// Implements: ADR-051, R39
//
// meta:type="bench-tool"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — prototype benchmark design and implementation
// =============================================================================
//! PROTOTYPE benchmark — P3 investigation ADR-051 (delta signature evaluation). Not wired into any
//! production path; built only with `--features p3-prototype`. One JSON object per line.
//!
//!   p3_delta body <full.ndb> <delta.ndb> <corpus-dir> <MiB>
//!       option C, body: build + match cost of the full set vs a delta set (single thread,
//!       corpus held in memory so only matching CPU is compared; read cost is identical)
//!   p3_delta yara <yara-dir> <max-files-full> <max-files-delta> <corpus-dir> <MiB>
//!       option C, YARA: compile + scan of the full set vs the first <max-files-delta> files
//!   p3_delta dup <dir>
//!       option D: share of bytes/files whose content is identical to another file in the tree,
//!       and the sha256 cost of the content key vs the bytes it saves from matching
#[allow(dead_code)]
mod proto;

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

use imvscan::signatures::body::BodyBuilders;
use imvscan::signatures::{Format, Source, SourceCoverage, ndb};
use serde_json::json;
use sha2::{Digest, Sha256};

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![dir.to_path_buf()];
    let mut out = Vec::new();
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                dirs.push(e.path());
            } else if ft.is_file() {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

fn corpus(dir: &Path, mib: usize) -> Vec<Vec<u8>> {
    let mut files = Vec::new();
    let mut total = 0;
    for p in walk(dir) {
        if total >= mib << 20 {
            break;
        }
        let b = std::fs::read(&p).unwrap();
        total += b.len();
        files.push(b);
    }
    files
}

fn body(full: &Path, delta: &Path, cdir: &Path, mib: usize) {
    let files = corpus(cdir, mib);
    let bytes: usize = files.iter().map(Vec::len).sum();
    for (label, p) in [("full", full), ("delta", delta)] {
        let r0 = rss_kib();
        let t = Instant::now();
        let text = std::fs::read(p).unwrap();
        let mut cov = SourceCoverage::new("bench", p, Format::Ndb);
        let mut b = BodyBuilders::default();
        let mut meta = imvscan::signatures::RuleTable::default();
        ndb::parse_ndb(&text, &mut cov, &mut b, &mut meta, &mut |_, _, _| true);
        let set = b.raw.build().unwrap();
        let build_ms = t.elapsed().as_millis();
        let rss = (rss_kib() - r0) / 1024;
        let t = Instant::now();
        let mut ids = Vec::new();
        let mut hits = 0;
        for f in &files {
            set.matches(f, &mut ids).unwrap();
            hits += ids.len();
            ids.clear();
        }
        let s = t.elapsed().as_secs_f64();
        println!(
            "{}",
            json!({"bench":"option_c_body","set":label,"rules":meta.len(),"build_ms":build_ms,"rss_delta_mib":rss,
                   "corpus_bytes":bytes,"files":files.len(),"match_s":(s*1000.0).round()/1000.0,
                   "mib_per_s":((bytes as f64/(1<<20) as f64/s)*10.0).round()/10.0,"hits":hits})
        );
    }
}

fn yara(dir: &Path, nfull: usize, ndelta: usize, cdir: &Path, mib: usize) {
    let files = corpus(cdir, mib);
    let bytes: usize = files.iter().map(Vec::len).sum();
    let all: Vec<PathBuf> = walk(dir).into_iter().filter(|p| Format::detect(p) == Some(Format::Yara)).collect();
    for (label, n) in [("full", nfull), ("delta", ndelta)] {
        let srcs: Vec<Source> =
            all.iter().take(n).map(|p| Source { provider: "local".into(), path: p.clone(), format: Format::Yara }).collect();
        let refs: Vec<&Source> = srcs.iter().collect();
        let r0 = rss_kib();
        let t = Instant::now();
        let mut cov = Vec::new();
        let mut ex = imvscan::signatures::exclusions::Exclusions::new(&BTreeSet::new());
        let y = imvscan::signatures::yara::compile(&refs, &mut cov, &mut ex).unwrap();
        let compile_ms = t.elapsed().as_millis();
        let rss = (rss_kib() - r0) / 1024;
        let rules = y.rules.iter().count();
        let mut sc = yara_x::Scanner::new(&y.rules);
        let t = Instant::now();
        let mut hits = 0;
        for f in &files {
            hits += sc.scan(f).unwrap().matching_rules().count();
        }
        let s = t.elapsed().as_secs_f64();
        println!(
            "{}",
            json!({"bench":"option_c_yara","set":label,"source_files":n,"rules":rules,"compile_ms":compile_ms,"rss_delta_mib":rss,
                   "corpus_bytes":bytes,"files":files.len(),"scan_s":(s*1000.0).round()/1000.0,
                   "mib_per_s":((bytes as f64/(1<<20) as f64/s)*10.0).round()/10.0,"hits":hits})
        );
    }
}

fn dup(dir: &Path) {
    let t = Instant::now();
    let mut seen: HashMap<[u8; 32], u64> = HashMap::new();
    let (mut files, mut bytes, mut dup_files, mut dup_bytes) = (0u64, 0u64, 0u64, 0u64);
    for p in walk(dir) {
        let Ok(b) = std::fs::read(&p) else { continue };
        files += 1;
        bytes += b.len() as u64;
        let k: [u8; 32] = Sha256::digest(&b).into();
        let c = seen.entry(k).or_default();
        if *c > 0 {
            dup_files += 1;
            dup_bytes += b.len() as u64;
        }
        *c += 1;
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "{}",
        json!({"bench":"option_d_duplicates","dir":dir.to_string_lossy(),"files":files,"bytes":bytes,"unique_contents":seen.len(),
               "duplicate_files":dup_files,"duplicate_bytes":dup_bytes,
               "dup_bytes_pct":((dup_bytes as f64*1000.0/bytes.max(1) as f64).round()/10.0),
               "read_plus_sha256_mib_per_s":((bytes as f64/(1<<20) as f64/s)*10.0).round()/10.0})
    );
}

fn main() {
    // Developer benchmark: element 0 is never read, no security decision uses the arguments.
    // nosemgrep: rust.lang.security.args.args
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("body") => body(Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4]), a[5].parse().unwrap()),
        Some("yara") => yara(Path::new(&a[2]), a[3].parse().unwrap(), a[4].parse().unwrap(), Path::new(&a[5]), a[6].parse().unwrap()),
        Some("dup") => dup(Path::new(&a[2])),
        _ => eprintln!("usage: see module documentation"),
    }
}
