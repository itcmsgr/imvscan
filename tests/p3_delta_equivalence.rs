// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PROTOTYPE differential test (feature p3-prototype): delta-derived results equal a full scan across random rule, exclusion and policy changes
// Implements: ADR-051, R39
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — differential test design, synthetic generator and negative control
// =============================================================================
//! PROTOTYPE differential test (P3 investigation, ADR-051 delta evaluation). Built only with
//! `--features p3-prototype`; nothing here is used by production code.
//!
//! Random chains of generations over synthetic rules and a synthetic corpus. After every step the
//! prototype's delta-derived results must equal a full stateless scan by the production engine,
//! file by file and finding by finding (rule id, name, source, provider). Steps cover body-rule
//! additions, removals, modifications, renames, duplicates, moves and reorders; hash rules; YARA
//! additions/removals/modifications (incl. private and global rules); provider-scoped,
//! MD5-qualified, cross-provider and global-scope exclusions; and policy (body limit, engine).
//! A negative control shows the harness detects an unsound delta.
#![cfg(feature = "p3-prototype")]

#[path = "../examples/p3_delta/proto.rs"]
mod proto;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use imvscan::signatures::{Format, Source};
use md5::{Digest, Md5};
use proto::{Gen, Policy, Stored};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn hx(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[derive(Clone)]
struct YRule {
    ident: String,
    content: usize,
    private: bool,
}

/// Logical rule configuration of one generation.
#[derive(Clone)]
struct Spec {
    /// provider pa: two ndb files.
    ndb: [Vec<(String, usize)>; 2],
    /// provider pb: LMD hex.dat (content index, name).
    lmd: Vec<(String, usize)>,
    /// provider pa: hdb rules (name, corpus file index or random digest seed).
    hdb: Vec<(String, Result<usize, u64>)>,
    /// YARA files: (provider, file name) → rules; optional global rule (max filesize).
    yara: BTreeMap<(String, String), (Vec<YRule>, Option<u64>)>,
    /// provider → ign2 lines.
    ign: BTreeMap<String, Vec<String>>,
    global: BTreeSet<String>,
    policy: Policy,
}

struct World {
    root: PathBuf,
    corpus: PathBuf,
    pool: Vec<Vec<u8>>,
    files: Vec<Vec<u8>>,
    gen_n: usize,
    names: usize,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl World {
    fn new(seed: u64) -> (World, Rng) {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let root = std::env::temp_dir().join(format!("imvscan-p3delta-{}-{seed}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let corpus = root.join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        let pool: Vec<Vec<u8>> = (0..120)
            .map(|_| {
                let n = 12 + r.below(6);
                r.bytes(n)
            })
            .collect();
        let mut files = Vec::new();
        for i in 0..60 {
            let n = 100 + r.below(4000);
            let mut data = r.bytes(n);
            for _ in 0..r.below(5) {
                let c = &pool[r.below(pool.len())];
                let at = r.below(data.len());
                data.splice(at..at, c.iter().copied());
            }
            std::fs::write(corpus.join(format!("f{i:03}.bin")), &data).unwrap();
            files.push(data);
        }
        (World { root, corpus, pool, files, gen_n: 0, names: 0 }, r)
    }

    fn name(&mut self, p: &str) -> String {
        self.names += 1;
        format!("{p}.R{}", self.names)
    }

    fn initial(&mut self, r: &mut Rng) -> Spec {
        let mut s = Spec {
            ndb: [Vec::new(), Vec::new()],
            lmd: Vec::new(),
            hdb: Vec::new(),
            yara: BTreeMap::new(),
            ign: BTreeMap::new(),
            global: BTreeSet::new(),
            policy: Policy { engine_version: "0.0.1".into(), max_body: 1 << 20, yara_mode: "pulley".into() },
        };
        for _ in 0..40 {
            let (n, c) = (self.name("Pa.Ndb"), r.below(self.pool.len()));
            s.ndb[r.below(2)].push((n, c));
        }
        for _ in 0..20 {
            let (n, c) = (self.name("Pb.Hex"), r.below(self.pool.len()));
            s.lmd.push((n, c));
        }
        for _ in 0..15 {
            let n = self.name("Pa.Md5");
            s.hdb.push((n, if r.below(2) == 0 { Ok(r.below(self.files.len())) } else { Err(r.next()) }));
        }
        for (p, f) in [("pa", "a1.yar"), ("pa", "a2.yar"), ("pb", "b1.yar")] {
            let rules = (0..8).map(|_| self.yrule(r)).collect();
            s.yara.insert((p.into(), f.into()), (rules, None));
        }
        s
    }

    fn yrule(&mut self, r: &mut Rng) -> YRule {
        self.names += 1;
        YRule { ident: format!("Y_{}", self.names), content: r.below(self.pool.len()), private: r.below(5) == 0 }
    }

    fn ndb_line(&self, n: &str, c: usize) -> String {
        format!("{n}:0:*:{}", hx(&self.pool[c]))
    }
    fn lmd_line(&self, n: &str, c: usize) -> String {
        format!("{}:{n}", hx(&self.pool[c]))
    }

    /// Write the spec as a generation directory; returns the source list.
    fn write(&mut self, s: &Spec) -> (Vec<Source>, BTreeSet<String>) {
        self.gen_n += 1;
        let g = self.root.join(format!("g{:04}", self.gen_n));
        let mut out = Vec::new();
        let mut put = |prov: &str, name: &str, text: String| {
            let d = g.join(prov);
            std::fs::create_dir_all(&d).unwrap();
            let p = d.join(name);
            std::fs::write(&p, text).unwrap();
            out.push(Source { provider: prov.into(), format: Format::detect(&p).unwrap(), path: p });
        };
        for (i, f) in ["pa.ndb", "pa2.ndb"].iter().enumerate() {
            put("pa", f, s.ndb[i].iter().map(|(n, c)| self.ndb_line(n, *c) + "\n").collect());
        }
        put("pb", "hex.dat", s.lmd.iter().map(|(n, c)| self.lmd_line(n, *c) + "\n").collect());
        let hdb: String = s
            .hdb
            .iter()
            .map(|(n, t)| match t {
                Ok(fi) => format!("{}:{}:{n}\n", hx(&Md5::digest(&self.files[*fi])), self.files[*fi].len()),
                Err(seed) => format!("{}:{}:{n}\n", hx(&Md5::digest(seed.to_le_bytes())), 100 + seed % 4000),
            })
            .collect();
        put("pa", "pa.hdb", hdb);
        for ((p, f), (rules, global)) in &s.yara {
            let mut t = String::new();
            if let Some(max) = global {
                let _ = writeln!(t, "global rule G_{} {{ condition: filesize < {max} }}", f.replace('.', "_"));
            }
            for y in rules {
                let _ = writeln!(
                    t,
                    "{}rule {} {{ strings: $a = {{ {} }} condition: $a }}",
                    if y.private { "private " } else { "" },
                    y.ident,
                    hx(&self.pool[y.content])
                );
            }
            // A public rule that depends on the file's private rules (cross-rule dependency).
            let privs: Vec<&str> = rules.iter().filter(|y| y.private).map(|y| y.ident.as_str()).collect();
            if !privs.is_empty() {
                let _ = writeln!(t, "rule Dep_{} {{ condition: {} }}", f.replace('.', "_"), privs.join(" or "));
            }
            put(p, f, t);
        }
        for (p, lines) in &s.ign {
            if !lines.is_empty() {
                put(p, "local.ign2", lines.iter().map(|l| l.clone() + "\n").collect());
            }
        }
        (out, s.global.clone())
    }

    /// One random mutation; returns its class label.
    fn mutate(&mut self, s: &mut Spec, r: &mut Rng) -> &'static str {
        let np = self.pool.len();
        match r.below(20) {
            0 | 1 => {
                let (n, c) = (self.name("Pa.Ndb"), r.below(np));
                s.ndb[r.below(2)].push((n, c));
                "body_add"
            }
            2 | 3 => {
                let f = r.below(2);
                if !s.ndb[f].is_empty() {
                    let i = r.below(s.ndb[f].len());
                    s.ndb[f].remove(i);
                }
                "body_remove"
            }
            4 => {
                let f = r.below(2);
                if !s.ndb[f].is_empty() {
                    let i = r.below(s.ndb[f].len());
                    s.ndb[f][i].1 = r.below(np);
                }
                "body_modify"
            }
            5 => {
                let f = r.below(2);
                if !s.ndb[f].is_empty() {
                    let i = r.below(s.ndb[f].len());
                    s.ndb[f][i].0 = self.name("Pa.Ren");
                }
                "body_rename"
            }
            6 => {
                // identical duplicate line, a move between files, or a reorder (line numbers shift)
                let f = r.below(2);
                if !s.ndb[f].is_empty() {
                    let i = r.below(s.ndb[f].len());
                    match r.below(3) {
                        0 => {
                            let d = s.ndb[f][i].clone();
                            s.ndb[f].push(d);
                        }
                        1 => {
                            let d = s.ndb[f].remove(i);
                            s.ndb[1 - f].insert(0, d);
                        }
                        _ => s.ndb[f].rotate_left(i),
                    }
                }
                "body_dup_move_reorder"
            }
            7 => {
                if r.below(2) == 0 || s.lmd.is_empty() {
                    let (n, c) = (self.name("Pb.Hex"), r.below(np));
                    s.lmd.push((n, c));
                    "body_add"
                } else {
                    let i = r.below(s.lmd.len());
                    s.lmd.remove(i);
                    "body_remove"
                }
            }
            8 | 9 => {
                // exclusion addition: own provider by name, or MD5-qualified, or cross-provider
                let all: Vec<(String, String, String)> = s.ndb[0]
                    .iter()
                    .chain(&s.ndb[1])
                    .map(|(n, c)| ("pa".to_string(), n.clone(), self.ndb_line(n, *c)))
                    .chain(s.lmd.iter().map(|(n, c)| ("pb".to_string(), n.clone(), self.lmd_line(n, *c))))
                    .collect();
                if all.is_empty() {
                    return "noop";
                }
                let (prov, name, line) = all[r.below(all.len())].clone();
                match r.below(3) {
                    0 => s.ign.entry(prov).or_default().push(name),
                    1 => s.ign.entry(prov).or_default().push(format!("{name}:{}", hx(&Md5::digest(line.as_bytes())))),
                    _ => {
                        let other = if prov == "pa" { "pb" } else { "pa" };
                        s.ign.entry(other.into()).or_default().push(name);
                    }
                }
                "exclusion_add"
            }
            10 => {
                let ps: Vec<String> = s.ign.keys().cloned().collect();
                if let Some(p) = ps.get(r.below(ps.len().max(1))) {
                    let v = s.ign.get_mut(p).unwrap();
                    if !v.is_empty() {
                        let i = r.below(v.len());
                        v.remove(i);
                    }
                }
                "exclusion_remove"
            }
            11 => {
                for p in ["pa", "pb"] {
                    if r.below(2) == 0 && !s.global.remove(p) {
                        s.global.insert(p.into());
                    }
                }
                "policy_exclusion_scope"
            }
            12 => {
                if r.below(2) == 0 || s.hdb.is_empty() {
                    let n = self.name("Pa.Md5");
                    s.hdb.push((n, Ok(r.below(self.files.len()))));
                } else {
                    let i = r.below(s.hdb.len());
                    let _ = s.hdb.remove(i);
                }
                "hash_change"
            }
            13 | 14 => {
                let keys: Vec<_> = s.yara.keys().cloned().collect();
                let k = &keys[r.below(keys.len())];
                let y = self.yrule(r);
                let (rules, global) = s.yara.get_mut(k).unwrap();
                match r.below(4) {
                    0 => rules.push(y),
                    1 if !rules.is_empty() => {
                        let i = r.below(rules.len());
                        rules.remove(i);
                    }
                    2 if !rules.is_empty() => {
                        let i = r.below(rules.len());
                        rules[i].content = y.content;
                    }
                    _ => *global = if global.is_some() { None } else { Some(1000 + r.below(3000) as u64) },
                }
                "yara_modify"
            }
            15 => {
                let k = ("pb".to_string(), format!("b{}.yar", 2 + r.below(3)));
                if s.yara.remove(&k).is_none() {
                    let rules = (0..4).map(|_| self.yrule(r)).collect();
                    s.yara.insert(k, (rules, None));
                }
                "yara_file_add_remove"
            }
            16 => {
                let all: Vec<(String, String)> =
                    s.yara.iter().flat_map(|((p, _), (rs, _))| rs.iter().map(move |y| (p.clone(), y.ident.clone()))).collect();
                if let Some((p, id)) = all.get(r.below(all.len().max(1))) {
                    s.ign.entry(p.clone()).or_default().push(id.clone());
                }
                "yara_exclusion_add"
            }
            17 => {
                s.policy.max_body = if s.policy.max_body == 1 << 20 { 2500 } else { 1 << 20 };
                "policy_body_limit"
            }
            18 => {
                s.policy.engine_version = format!("0.0.{}", 2 + r.below(100));
                "engine_version"
            }
            _ => {
                // mixed: removal + exclusion together (the option B shape)
                let f = r.below(2);
                if !s.ndb[f].is_empty() {
                    let i = r.below(s.ndb[f].len());
                    let (n, _) = s.ndb[f].remove(i);
                    s.ign.entry("pa".into()).or_default().push(n);
                }
                "body_remove"
            }
        }
    }
}

/// Returns (mismatching files, findings in the full-scan oracle).
fn check(world: &World, g: &Gen, files: &BTreeMap<PathBuf, Stored>, ctx: &str) -> (usize, usize) {
    let want = proto::oracle(&world.corpus, g);
    assert_eq!(want.len(), files.len(), "{ctx}: file count");
    let total = want.values().map(Vec::len).sum();
    let mut mismatches = 0;
    for (p, rec) in files {
        let got = proto::render(g, rec);
        if want.get(p) != Some(&got) {
            mismatches += 1;
        }
    }
    (mismatches, total)
}

fn full_state(world: &World, g: &Gen) -> BTreeMap<PathBuf, Stored> {
    let mut m = BTreeMap::new();
    for (i, data) in world.files.iter().enumerate() {
        m.insert(world.corpus.join(format!("f{i:03}.bin")), proto::full_eval(g, data));
    }
    m
}

fn chain(seed: u64, steps: usize, log: &mut String) -> (usize, usize) {
    let (mut w, mut r) = World::new(seed);
    let mut spec = w.initial(&mut r);
    let (src, gl) = w.write(&spec);
    let mut g = Gen::load(&src, &gl, spec.policy.clone());
    let mut files = full_state(&w, &g);
    assert_eq!(check(&w, &g, &files, "initial").0, 0, "seed {seed}: prototype full evaluation differs from the engine");
    let total: u64 = w.files.iter().map(|f| f.len() as u64).sum();
    let mut steps_ok = 0;
    for step in 0..steps {
        let mut ops = BTreeSet::new();
        for _ in 0..1 + r.below(2) {
            ops.insert(w.mutate(&mut spec, &mut r));
        }
        let (src, gl) = w.write(&spec);
        let g1 = Gen::load(&src, &gl, spec.policy.clone());
        let st = proto::apply_delta(&g, &g1, &mut files);
        let (bad, findings) = check(&w, &g1, &files, &format!("seed {seed} step {step}"));
        assert_eq!(bad, 0, "seed {seed} step {step} ops {ops:?}: {bad} files differ from a full scan");
        let _ = writeln!(
            log,
            "{{\"seed\":{seed},\"step\":{step},\"ops\":{:?},\"full_rescan\":{},\"files\":{},\"files_read\":{},\"bytes_read\":{},\"corpus_bytes\":{total},\"body_added\":{},\"body_removed\":{},\"yara_files_changed\":{},\"oracle_findings\":{findings},\"equivalent\":true}}",
            ops.iter().copied().collect::<Vec<_>>(),
            st.full_rescan,
            st.files,
            st.files_read,
            st.bytes_read,
            st.body_added,
            st.body_removed,
            st.yara_files_changed
        );
        g = g1;
        steps_ok += 1;
    }
    (steps_ok, w.files.len())
}

#[test]
fn delta_chains_equal_full_scan() {
    let mut log = String::new();
    let seeds: u64 = std::env::var("P3_DELTA_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    let steps: usize = std::env::var("P3_DELTA_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(25);
    let mut n = 0;
    for seed in 1..=seeds {
        n += chain(seed, steps, &mut log).0;
    }
    if let Ok(p) = std::env::var("P3_DELTA_JSONL") {
        std::fs::write(Path::new(&p), &log).unwrap();
    }
    assert_eq!(n, seeds as usize * steps);
}

/// Negative control: skipping the reads that additions require must be detected.
#[test]
fn harness_detects_unsound_delta() {
    let (mut w, mut r) = World::new(99);
    let mut spec = w.initial(&mut r);
    let (src, gl) = w.write(&spec);
    let g0 = Gen::load(&src, &gl, spec.policy.clone());
    let mut files = full_state(&w, &g0);
    // Add rules whose content is planted in the corpus (every pool entry is a candidate).
    for c in 0..w.pool.len() {
        let n = w.name("Pa.Neg");
        spec.ndb[0].push((n, c));
    }
    let (src, gl) = w.write(&spec);
    let g1 = Gen::load(&src, &gl, spec.policy.clone());
    proto::apply_delta_with(&g0, &g1, &mut files, true);
    assert!(check(&w, &g1, &files, "negative control").0 > 0, "an unsound delta went undetected");
}
