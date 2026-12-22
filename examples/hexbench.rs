// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: HEX matcher microbenchmark: anchor-search throughput and memory per rule count
// Implements: R38
//
// meta:type="bench-tool"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — benchmark implementation
// =============================================================================
//! HEX matcher evidence harness (P2 investigation). Single thread, release build.
//! Usage: hexbench <file.ndb> <corpus-dir> <MiB> [modes: ac-kinds,full]
use std::path::Path;
use std::time::Instant;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use imvscan::signatures::body::{BodyBuilder, BodySig, parse_content, parse_offset};

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .parse()
        .unwrap()
}

fn load_corpus(dir: &Path, mib: usize) -> Vec<Vec<u8>> {
    let mut dirs = vec![dir.to_path_buf()];
    let mut paths = Vec::new();
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() { dirs.push(p) } else { paths.push(p) }
        }
    }
    paths.sort();
    let mut files = Vec::new();
    let mut total = 0;
    for p in paths {
        if total >= mib << 20 {
            break;
        }
        let b = std::fs::read(&p).unwrap();
        total += b.len();
        files.push(b);
    }
    files
}

fn main() {
    // Developer benchmark: element 0 is never read, no security decision uses the arguments.
    // nosemgrep: rust.lang.security.args.args
    let a: Vec<String> = std::env::args().collect();
    let modes = a.get(4).cloned().unwrap_or_else(|| "ac-kinds,full".into());
    let r0 = rss_kib();
    let text = std::fs::read(&a[1]).unwrap();
    let corpus = load_corpus(Path::new(&a[2]), a[3].parse().unwrap());
    let corpus_bytes: usize = corpus.iter().map(Vec::len).sum();
    let r1 = rss_kib();
    let t = Instant::now();
    let mut sigs: Vec<BodySig> = Vec::new();
    for line in text.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let f: Vec<&[u8]> = line.splitn(4, |b| *b == b':').collect();
        let off = parse_offset(std::str::from_utf8(f[2]).unwrap()).unwrap();
        sigs.push(parse_content(f[3], off).unwrap());
    }
    let parse_ms = t.elapsed().as_millis();
    let r2 = rss_kib();
    let mut anchors: Vec<Vec<u8>> = sigs.iter().flat_map(|s| s.parts.iter().map(|p| p.anchor().to_vec())).collect();
    anchors.sort();
    anchors.dedup();
    let anchor_bytes: usize = anchors.iter().map(Vec::len).sum();
    let mut lens = [0usize; 5];
    for x in &anchors {
        lens[match x.len() {
            2 => 0,
            3 => 1,
            4..=7 => 2,
            8..=15 => 3,
            _ => 4,
        }] += 1;
    }
    println!(
        "{{\"event\":\"input\",\"sigs\":{},\"anchors\":{},\"anchor_bytes\":{},\"anchor_len_hist\":{{\"2\":{},\"3\":{},\"4-7\":{},\"8-15\":{},\"16+\":{}}},\"corpus_bytes\":{},\"parse_ms\":{},\"rss_corpus_kib\":{},\"rss_sigs_kib\":{}}}",
        sigs.len(),
        anchors.len(),
        anchor_bytes,
        lens[0],
        lens[1],
        lens[2],
        lens[3],
        lens[4],
        corpus_bytes,
        parse_ms,
        r1 - r0,
        r2 - r1
    );
    if modes.contains("ac-kinds") {
        for (name, kind) in [
            ("noncontiguous", AhoCorasickKind::NoncontiguousNFA),
            ("contiguous", AhoCorasickKind::ContiguousNFA),
            ("dfa", AhoCorasickKind::DFA),
        ] {
            if name == "dfa" && anchors.len() > 100_000 {
                continue;
            }
            let rb = rss_kib();
            let t = Instant::now();
            let ac = AhoCorasick::builder().match_kind(MatchKind::Standard).kind(Some(kind)).build(&anchors).unwrap();
            let build_ms = t.elapsed().as_millis();
            let ra = rss_kib();
            for (iter, label) in [(0, "overlapping"), (1, "find_iter")] {
                let t = Instant::now();
                let mut hits = 0u64;
                for f in &corpus {
                    if iter == 0 {
                        hits += ac.find_overlapping_iter(f.as_slice()).count() as u64
                    } else {
                        hits += ac.find_iter(f.as_slice()).count() as u64
                    }
                }
                let s = t.elapsed().as_secs_f64();
                println!(
                    "{{\"event\":\"ac\",\"kind\":\"{name}\",\"iter\":\"{label}\",\"build_ms\":{build_ms},\"ac_heap_bytes\":{},\"rss_delta_kib\":{},\"mib_s\":{:.1},\"hits\":{hits}}}",
                    ac.memory_usage(),
                    ra.saturating_sub(rb),
                    corpus_bytes as f64 / 1048576.0 / s
                );
            }
        }
    }
    for (mode, reference) in [("full", false), ("ref", true)] {
        if !modes.split(',').any(|m| m == mode) {
            continue;
        }
        let rb = rss_kib();
        let t = Instant::now();
        let mut b = BodyBuilder::default();
        for (i, s) in sigs.iter().enumerate() {
            b.add(s.clone(), i as u32);
        }
        let r_added = rss_kib();
        let set = if reference { b.build_reference() } else { b.build() }.unwrap();
        let build_ms = t.elapsed().as_millis();
        let r_built = rss_kib();
        let t = Instant::now();
        let mut out = Vec::new();
        let mut matched = 0;
        for f in &corpus {
            out.clear();
            set.matches(f, &mut out).unwrap();
            matched += out.len();
        }
        let s = t.elapsed().as_secs_f64();
        println!(
            "{{\"event\":\"{mode}\",\"build_ms\":{build_ms},\"scanner_heap_bytes\":{},\"rss_builder_kib\":{},\"rss_built_kib\":{},\"mib_s\":{:.1},\"matched\":{matched}}}",
            set.scanner_heap_bytes(),
            r_added.saturating_sub(rb),
            r_built.saturating_sub(rb),
            corpus_bytes as f64 / 1048576.0 / s
        );
    }
}
