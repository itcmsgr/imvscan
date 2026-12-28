// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PROTOTYPE (P3 investigation, not shipped): delta planner with stable rule identities, stored per-file results and a full-scan oracle
// Implements: ADR-051, R39
//
// meta:type="bench-tool"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — prototype delta evaluation model and implementation
// =============================================================================
//! PROTOTYPE — P3 investigation ADR-051 "delta signature evaluation". NOT wired into any
//! production path; built only with `--features p3-prototype`. Shared by the benchmark
//! (`examples/p3_delta/main.rs`) and the differential test (`tests/p3_delta_equivalence.rs`).
//!
//! Model: a per-file stored result keyed by *stable* rule identities, and a delta planner that
//! derives the new generation's result from (stored result, rule-set diff) and reads a file only
//! when an added/changed content rule must be evaluated on it.
//!
//! * Body (ndb / LMD hex) rules: stable id = sha256(provider, format, full line, occurrence k).
//!   The diff is taken over the *effective active* rule set (after exclusions and exclusion
//!   scope policy), so exclusion and scope changes are ordinary additions/removals.
//! * YARA: per source-file granularity (namespace per file, includes disabled ⇒ no rule can
//!   reference another file). Raw matches are stored *including* suppressed rules, so an
//!   exclusion change re-filters without reading.
//! * Hash rules: always re-evaluated from stored digests (as production does today).
//! * Engine version, body-size limit, YARA execution mode: conservative full rescan.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use imvscan::engine::{ScanOptions, scan};
use imvscan::filesystem::reader::Digests;
use imvscan::model::{Engine, Finding};
use imvscan::signatures::{Format, RuleSet, Source, SourceCoverage, body::BodySet, exclusions::Exclusions, load_sources, ndb};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub type StableId = [u8; 32];

/// Policy that can change results without changing a rule source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub engine_version: String,
    pub max_body: usize,
    pub yara_mode: String,
}

/// A loaded generation plus the indexes the delta planner needs.
pub struct Gen {
    pub rs: RuleSet,
    pub policy: Policy,
    /// Active body rules: stable id → meta index.
    pub body: HashMap<StableId, u32>,
    /// stable id → (provider, format name, line) for building a delta matcher.
    pub body_lines: HashMap<StableId, (String, Format, Vec<u8>)>,
    /// YARA source files: (provider, source file name) → (sha256 of the file, path).
    pub yara_files: BTreeMap<(String, String), (String, PathBuf)>,
    /// Suppressed YARA rules: (provider, source, identifier).
    pub yara_suppressed: HashSet<(String, String, String)>,
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn is_body(f: Format) -> bool {
    matches!(f, Format::Ndb | Format::LmdHex)
}

impl Gen {
    pub fn load(sources: &[Source], global: &BTreeSet<String>, policy: Policy) -> Gen {
        let rs = load_sources(sources, Vec::new(), global).expect("load");
        // (provider, source name) → (format, file bytes) for line recovery.
        let mut files: HashMap<(String, String), (Format, Vec<u8>)> = HashMap::new();
        let mut yara_files = BTreeMap::new();
        for s in sources {
            let name = imvscan::signatures::display_name(&s.path);
            let bytes = std::fs::read(&s.path).unwrap();
            if s.format == Format::Yara {
                yara_files.insert((s.provider.clone(), name.clone()), (sha256_hex(&bytes), s.path.clone()));
            }
            files.insert((s.provider.clone(), name), (s.format, bytes));
        }
        let mut body = HashMap::new();
        let mut body_lines = HashMap::new();
        let mut occ: HashMap<[u8; 32], u32> = HashMap::new();
        for (idx, m) in rs.meta.iter().enumerate() {
            let Some((fmt, bytes)) = files.get(&(m.provider.clone(), m.source.clone())) else { continue };
            if !is_body(*fmt) {
                continue;
            }
            // rule_id = "<source>:<line>:<name>" (production format).
            let rest = &m.rule_id[m.source.len() + 1..];
            let lineno: usize = rest.split(':').next().unwrap().parse().unwrap();
            let line = bytes.split(|b| *b == b'\n').nth(lineno - 1).unwrap();
            let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
            let mut h = Sha256::new();
            for part in [m.provider.as_bytes(), fmt.name().as_bytes(), &line] {
                h.update((part.len() as u64).to_le_bytes());
                h.update(part);
            }
            let base: [u8; 32] = h.finalize().into();
            let k = occ.entry(base).or_default();
            let mut h = Sha256::new();
            h.update(base);
            h.update(k.to_le_bytes());
            *k += 1;
            let id: StableId = h.finalize().into();
            body.insert(id, idx as u32);
            body_lines.insert(id, (m.provider.clone(), *fmt, line));
        }
        let mut yara_suppressed = HashSet::new();
        if let Some(y) = rs.yara.as_ref() {
            for (ns, ident) in &y.suppressed {
                let (p, s) = y.sources.get(ns).cloned().unwrap_or_default();
                yara_suppressed.insert((p, s, ident.clone()));
            }
        }
        Gen { rs, policy, body, body_lines, yara_files, yara_suppressed }
    }
}

/// What is stored per file (the data-model change this prototype evaluates).
#[derive(Debug, Clone, Default)]
pub struct Stored {
    pub size: u64,
    pub digests: Digests,
    pub body: Vec<StableId>,
    /// Raw YARA matches incl. suppressed rules: (provider, source, identifier).
    pub yara: Vec<(String, String, String)>,
}

/// Statistics of one delta evaluation.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeltaStats {
    pub full_rescan: bool,
    pub files: u64,
    pub files_read: u64,
    pub bytes_read: u64,
    pub body_added: u64,
    pub body_removed: u64,
    pub yara_files_changed: u64,
    pub yara_files_removed: u64,
}

fn digests_of(b: &[u8]) -> Digests {
    Digests { md5: Some(Md5::digest(b).into()), sha1: Some(Sha1::digest(b).into()), sha256: Some(Sha256::digest(b).into()) }
}

/// A small body matcher over a subset of active rules; index → stable id.
pub struct DeltaBody {
    pub set: BodySet,
    pub ids: Vec<StableId>,
}

pub fn delta_body(g: &Gen, ids: &[StableId]) -> DeltaBody {
    // The prototype compares raw-content rules only.
    let mut b = imvscan::signatures::body::BodyBuilders::default();
    let mut meta = imvscan::signatures::RuleTable::default();
    let mut order = Vec::new();
    for fmt in [Format::Ndb, Format::LmdHex] {
        let mut buf = Vec::new();
        for id in ids {
            let (_, f, line) = &g.body_lines[id];
            if *f == fmt {
                buf.extend_from_slice(line);
                buf.push(b'\n');
                order.push(*id);
            }
        }
        let mut cov = SourceCoverage::new("delta", Path::new("delta"), fmt);
        let mut keep = |_: usize, _: &[u8], _: &str| true;
        match fmt {
            Format::Ndb => ndb::parse_ndb(&buf, &mut cov, &mut b, &mut meta, &mut keep),
            _ => ndb::parse_lmd_hex(&buf, &mut cov, &mut b.raw, &mut meta, &mut keep),
        }
    }
    assert_eq!(meta.len(), order.len(), "every active line re-parses as exactly one rule");
    DeltaBody { set: b.raw.build().expect("delta build"), ids: order }
}

/// Raw YARA matches of `rules` on `data` (suppression NOT applied).
fn yara_raw(y: &imvscan::signatures::yara::YaraRules, data: &[u8]) -> Vec<(String, String, String)> {
    let mut s = yara_x::Scanner::new(&y.rules);
    let res = s.scan(data).expect("yara scan");
    res.matching_rules()
        .map(|r| {
            let (p, src) = y.sources.get(r.namespace()).cloned().unwrap_or_default();
            (p, src, r.identifier().to_string())
        })
        .collect()
}

fn compile_yara(files: &[(String, PathBuf)]) -> Option<imvscan::signatures::yara::YaraRules> {
    if files.is_empty() {
        return None;
    }
    let srcs: Vec<Source> =
        files.iter().map(|(p, path)| Source { provider: p.clone(), path: path.clone(), format: Format::Yara }).collect();
    let refs: Vec<&Source> = srcs.iter().collect();
    let mut cov = Vec::new();
    let mut ex = Exclusions::new(&BTreeSet::new());
    Some(imvscan::signatures::yara::compile(&refs, &mut cov, &mut ex).expect("yara compile"))
}

/// Full evaluation of one file under `g` producing the stored record (prototype scanner).
pub fn full_eval(g: &Gen, data: &[u8]) -> Stored {
    let mut ids = Vec::new();
    let mut body = Vec::new();
    if data.len() <= g.policy.max_body {
        g.rs.patterns.matches(data, &mut ids).expect("budget");
        let inv: HashMap<u32, StableId> = g.body.iter().map(|(k, v)| (*v, *k)).collect();
        body = ids.iter().filter_map(|i| inv.get(i).copied()).collect();
    }
    let yara = match (g.rs.yara.as_ref(), data.len() <= g.policy.max_body) {
        (Some(y), true) => yara_raw(y, data),
        _ => vec![],
    };
    Stored { size: data.len() as u64, digests: digests_of(data), body, yara }
}

/// Render a stored record as the findings a full scan under `g` reports.
pub fn render(g: &Gen, st: &Stored) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut ids = Vec::new();
    g.rs.hashes.lookup(st.size, &st.digests, &mut ids);
    for i in ids.drain(..) {
        out.push(fin(g, Engine::Hash, i));
    }
    for id in &st.body {
        if let Some(i) = g.body.get(id) {
            out.push(fin(g, Engine::Pattern, *i));
        }
    }
    for (p, s, ident) in &st.yara {
        if g.yara_suppressed.contains(&(p.clone(), s.clone(), ident.clone())) {
            continue;
        }
        out.push(Finding {
            engine: Engine::Yara,
            rule_id: format!("{s}:{ident}"),
            rule_name: ident.clone(),
            source: s.clone(),
            provider: p.clone(),
            author: None,
            content_view: None,
            class: Default::default(),
            rule_metadata: Default::default(),
        });
    }
    out.sort();
    out.dedup();
    out
}

fn fin(g: &Gen, e: Engine, i: u32) -> Finding {
    let m = g.rs.meta.get(i).expect("rule index of this generation");
    Finding {
        engine: e,
        rule_id: m.rule_id,
        rule_name: m.name,
        source: m.source,
        provider: m.provider,
        author: None,
        content_view: None,
        class: Default::default(),
        rule_metadata: Default::default(),
    }
}

/// Derive the stored records under `new` from those under `old`, reading files only when needed.
/// `files`: path → stored record (updated in place).
pub fn apply_delta(old: &Gen, new: &Gen, files: &mut BTreeMap<PathBuf, Stored>) -> DeltaStats {
    apply_delta_with(old, new, files, false)
}

/// `unsound_skip_additions`: negative control only — never reads files for added rules, so the
/// differential test must detect a mismatch. Proves the harness can fail.
pub fn apply_delta_with(old: &Gen, new: &Gen, files: &mut BTreeMap<PathBuf, Stored>, unsound_skip_additions: bool) -> DeltaStats {
    let mut st = DeltaStats { files: files.len() as u64, ..Default::default() };
    if old.policy != new.policy {
        st.full_rescan = true;
        for (p, rec) in files.iter_mut() {
            let data = std::fs::read(p).unwrap();
            st.files_read += 1;
            st.bytes_read += data.len() as u64;
            *rec = full_eval(new, &data);
        }
        return st;
    }
    let removed: HashSet<StableId> = old.body.keys().filter(|k| !new.body.contains_key(*k)).copied().collect();
    let added: Vec<StableId> = new.body.keys().filter(|k| !old.body.contains_key(*k)).copied().collect();
    st.body_added = added.len() as u64;
    st.body_removed = removed.len() as u64;
    let changed_y: Vec<(String, PathBuf)> = new
        .yara_files
        .iter()
        .filter(|(k, (sha, _))| old.yara_files.get(*k).is_none_or(|(s0, _)| s0 != sha))
        .map(|((p, _), (_, path))| (p.clone(), path.clone()))
        .collect();
    let stale_y: HashSet<(String, String)> = old
        .yara_files
        .iter()
        .filter(|(k, (sha, _))| new.yara_files.get(*k).is_none_or(|(s1, _)| s1 != sha))
        .map(|(k, _)| k.clone())
        .collect();
    st.yara_files_changed = changed_y.len() as u64;
    st.yara_files_removed = old.yara_files.keys().filter(|k| !new.yara_files.contains_key(*k)).count() as u64;
    let delta = (!added.is_empty()).then(|| delta_body(new, &added));
    let dy = compile_yara(&changed_y);
    for (p, rec) in files.iter_mut() {
        rec.body.retain(|id| !removed.contains(id));
        rec.yara.retain(|(pr, s, _)| !stale_y.contains(&(pr.clone(), s.clone())));
        let applicable = rec.size as usize <= new.policy.max_body;
        if applicable && !unsound_skip_additions && (delta.is_some() || dy.is_some()) {
            let data = std::fs::read(p).unwrap();
            st.files_read += 1;
            st.bytes_read += data.len() as u64;
            if let Some(d) = delta.as_ref() {
                let mut ids = Vec::new();
                d.set.matches(&data, &mut ids).expect("budget");
                rec.body.extend(ids.into_iter().map(|i| d.ids[i as usize]));
            }
            if let Some(y) = dy.as_ref() {
                rec.yara.extend(yara_raw(y, &data));
            }
        }
    }
    st
}

/// Production oracle: a full stateless scan with the real engine. path → sorted findings.
pub fn oracle(root: &Path, g: &Gen) -> BTreeMap<PathBuf, Vec<Finding>> {
    let mut cfg = imvscan::config::Config::default();
    cfg.scan.max_body_size = g.policy.max_body;
    let opts = ScanOptions::governed(&imvscan::governor::JobBudget::manual(&cfg, imvscan::platform::CancelToken::new()));
    scan(&[root.to_path_buf()], &g.rs, &opts)
        .into_iter()
        .map(|r| {
            // Oversized files are PARTIAL (hash findings only) in both paths; findings are compared.
            assert_eq!(r.disposition, imvscan::model::Disposition::Scanned, "{}", r.path);
            let mut f = r.findings;
            f.sort();
            (PathBuf::from(r.path), f)
        })
        .collect()
}
