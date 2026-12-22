// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PROTOTYPE (P3 investigation, not shipped): load-time profile, bounded binary hash artifact and YARA-X serialization measurements
// Implements: R40, ADR-042
//
// meta:type="bench-tool"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — prototype artifact format, corruption tests and measurements
// =============================================================================
//! PROTOTYPE — P3 investigation "precompiled signature generations". Not wired into any production
//! path; built only with `--features p3-prototype`. Prints one JSON object per measurement.
//!
//!   p3_precompiled profile <rules-dir> <artifact-out>   where the oneshot load time goes; custom
//!                                                       bounded binary hash artifact vs text parse
//!   p3_precompiled yara <rules-dir> <max-files> [planted-dir]
//!                                                       YARA-X compile vs Rules::serialize/deserialize,
//!                                                       artifact corruption behaviour
//!
//! The binary format below ("IMVHSH01") is a measurement vehicle, not a proposed final layout.
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

use imvscan::signatures::body::{BodyBuilder, parse_content, parse_offset};
use imvscan::signatures::{Format, RuleMeta, Source, load_dir};
use serde_json::json;
use sha2::{Digest, Sha256};

fn rss_kib(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1e4).round() / 10.0
}

fn files_of(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    v.sort();
    v
}

fn hexd(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2).map(|p| Some(((p[0] as char).to_digit(16)? * 16 + (p[1] as char).to_digit(16)?) as u8)).collect()
}

/// One decoded hash rule.
struct HRec {
    kind: u8, // 0 md5, 1 sha1, 2 sha256
    size: Option<u64>,
    digest: [u8; 32],
    name: String,
    src: u16,
    line: u32,
}

type M<const N: usize> = HashMap<(u64, [u8; N]), Vec<u32>>;
type A<const N: usize> = HashMap<[u8; N], Vec<u32>>;
#[derive(Default)]
struct Tables {
    md5: M<16>,
    sha1: M<20>,
    sha256: M<32>,
    md5_any: A<16>,
    sha1_any: A<20>,
    sha256_any: A<32>,
}
impl Tables {
    fn insert(&mut self, r: &HRec, idx: u32) {
        let d = &r.digest;
        match (r.kind, r.size) {
            (0, Some(s)) => self.md5.entry((s, d[..16].try_into().unwrap())).or_default().push(idx),
            (1, Some(s)) => self.sha1.entry((s, d[..20].try_into().unwrap())).or_default().push(idx),
            (_, Some(s)) => self.sha256.entry((s, *d)).or_default().push(idx),
            (0, None) => self.md5_any.entry(d[..16].try_into().unwrap()).or_default().push(idx),
            (1, None) => self.sha1_any.entry(d[..20].try_into().unwrap()).or_default().push(idx),
            (_, None) => self.sha256_any.entry(*d).or_default().push(idx),
        }
    }
    fn len(&self) -> usize {
        self.md5.len() + self.sha1.len() + self.sha256.len() + self.md5_any.len() + self.sha1_any.len() + self.sha256_any.len()
    }
}

// ───────────────────────── prototype bounded binary format ─────────────────────────

const MAGIC: &[u8; 8] = b"IMVHSH01";
const REC: usize = 56;
/// Hard caps checked before any allocation (bounded parsing).
const MAX_RULES: u32 = 50_000_000;
const MAX_STRTAB: u32 = 2 << 30;

/// Compatibility metadata the loader requires to match exactly (else: rebuild from sources).
#[derive(Clone, PartialEq, Debug)]
struct Compat {
    schema: String,
    engine: String,
    arch: String,
    mode: String,
}

fn put_str(o: &mut Vec<u8>, s: &str) {
    o.push(s.len() as u8);
    o.extend_from_slice(s.as_bytes());
}

fn write_artifact(c: &Compat, sources: &[String], recs: &[HRec]) -> Vec<u8> {
    let mut strtab = Vec::new();
    let mut o = Vec::with_capacity(recs.len() * (REC + 24));
    o.extend_from_slice(MAGIC);
    o.extend_from_slice(&1u32.to_le_bytes());
    for s in [&c.schema, &c.engine, &c.arch, &c.mode] {
        put_str(&mut o, s);
    }
    o.extend_from_slice(&(recs.len() as u32).to_le_bytes());
    o.extend_from_slice(&(sources.len() as u16).to_le_bytes());
    let strtab_len: usize = recs.iter().map(|r| r.name.len()).sum();
    o.extend_from_slice(&(strtab_len as u32).to_le_bytes());
    for s in sources {
        o.extend_from_slice(&(s.len() as u16).to_le_bytes());
        o.extend_from_slice(s.as_bytes());
    }
    for r in recs {
        o.push(r.kind);
        o.push(r.size.is_none() as u8);
        o.extend_from_slice(&[0, 0]);
        o.extend_from_slice(&r.line.to_le_bytes());
        o.extend_from_slice(&r.size.unwrap_or(0).to_le_bytes());
        o.extend_from_slice(&r.src.to_le_bytes());
        o.extend_from_slice(&(r.name.len() as u16).to_le_bytes());
        o.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        o.extend_from_slice(&r.digest);
        strtab.extend_from_slice(r.name.as_bytes());
    }
    o.extend_from_slice(&strtab);
    o
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let e = self.p.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.p..e];
        self.p = e;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn s8(&mut self) -> Result<String, String> {
        let n = self.take(1)?[0] as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| "utf8".into())
    }
}

/// Verify (sha256 against the manifest value), check compatibility, decode with bounds, build tables.
fn load_artifact(bytes: &[u8], want_sha: &[u8; 32], want: &Compat, lazy_ids: bool) -> Result<(Tables, Vec<RuleMeta>, usize), String> {
    if Sha256::digest(bytes).as_slice() != want_sha {
        return Err("sha256 mismatch".into());
    }
    decode(bytes, want, lazy_ids)
}

fn decode(bytes: &[u8], want: &Compat, lazy_ids: bool) -> Result<(Tables, Vec<RuleMeta>, usize), String> {
    let mut r = Rd { b: bytes, p: 0 };
    if r.take(8)? != MAGIC || r.u32()? != 1 {
        return Err("magic/version".into());
    }
    let c = Compat { schema: r.s8()?, engine: r.s8()?, arch: r.s8()?, mode: r.s8()? };
    if &c != want {
        return Err(format!("incompatible artifact {c:?}: rebuild from sources"));
    }
    let n = r.u32()?;
    let ns = r.u16()? as usize;
    let st = r.u32()?;
    if n > MAX_RULES || st > MAX_STRTAB {
        return Err("count above cap".into());
    }
    let mut sources = Vec::with_capacity(ns);
    for _ in 0..ns {
        let l = r.u16()? as usize;
        sources.push(std::str::from_utf8(r.take(l)?).map_err(|_| "utf8")?.to_string());
    }
    // Exact length check before allocating per-rule structures.
    if (bytes.len() - r.p) as u64 != n as u64 * REC as u64 + st as u64 {
        return Err("length mismatch".into());
    }
    let recs = r.take(n as usize * REC)?;
    let strtab = r.take(st as usize)?;
    let strtab = std::str::from_utf8(strtab).map_err(|_| "strtab utf8")?;
    let mut t = Tables::default();
    let mut meta = Vec::with_capacity(n as usize);
    for (i, x) in recs.as_chunks::<REC>().0.iter().enumerate() {
        let kind = x[0];
        let any = x[1];
        if kind > 2 || any > 1 || x[2] != 0 || x[3] != 0 {
            return Err(format!("record {i}: bad kind/flags"));
        }
        let line = u32::from_le_bytes(x[4..8].try_into().unwrap());
        let size = u64::from_le_bytes(x[8..16].try_into().unwrap());
        let src = u16::from_le_bytes(x[16..18].try_into().unwrap()) as usize;
        let nl = u16::from_le_bytes(x[18..20].try_into().unwrap()) as usize;
        let no = u32::from_le_bytes(x[20..24].try_into().unwrap()) as usize;
        let name = strtab.get(no..no + nl).ok_or_else(|| format!("record {i}: name out of bounds"))?;
        let source = sources.get(src).ok_or_else(|| format!("record {i}: source out of range"))?;
        if (any == 0 && (size == 0 || size >= 0xFFFF_FFFF)) || name.is_empty() {
            return Err(format!("record {i}: invalid size/name"));
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&x[24..56]);
        let h = HRec { kind, size: (any == 0).then_some(size), digest, name: String::new(), src: 0, line };
        t.insert(&h, i as u32);
        let (p, s) = source.split_once('/').unwrap_or(("local", source));
        meta.push(RuleMeta {
            rule_id: if lazy_ids { String::new() } else { format!("{s}:{line}:{name}") },
            name: name.to_string(),
            source: s.to_string(),
            provider: p.to_string(),
        });
    }
    let l = t.len();
    Ok((t, meta, l))
}

/// Lookup-ready layout: per digest kind a sorted Vec of (size or u64::MAX for "any", digest, rule),
/// searched by binary search; names stay in one arena. No per-rule allocation at load.
struct Direct {
    md5: Vec<(u64, [u8; 16], u32)>,
    sha1: Vec<(u64, [u8; 20], u32)>,
    sha256: Vec<(u64, [u8; 32], u32)>,
    names: String,
    meta: Vec<(u32, u16, u16, u32)>,
}

impl Direct {
    fn lookup_md5(&self, size: u64, d: &[u8; 16]) -> usize {
        let a = self.md5.partition_point(|e| (e.0, e.1) < (size, *d));
        self.md5[a..].iter().take_while(|e| e.0 == size && e.1 == *d).count()
    }
}

/// Bounded decode straight into the lookup layout; rejects records that are not sorted
/// (the writer sorts; a loader never sorts untrusted input).
fn decode_direct(bytes: &[u8], want: &Compat) -> Result<Direct, String> {
    let mut r = Rd { b: bytes, p: 0 };
    if r.take(8)? != MAGIC || r.u32()? != 1 {
        return Err("magic/version".into());
    }
    let c = Compat { schema: r.s8()?, engine: r.s8()?, arch: r.s8()?, mode: r.s8()? };
    if &c != want {
        return Err("incompatible".into());
    }
    let n = r.u32()?;
    let ns = r.u16()? as usize;
    let st = r.u32()?;
    if n > MAX_RULES || st > MAX_STRTAB {
        return Err("count above cap".into());
    }
    for _ in 0..ns {
        let l = r.u16()? as usize;
        r.take(l)?;
    }
    if (bytes.len() - r.p) as u64 != n as u64 * REC as u64 + st as u64 {
        return Err("length mismatch".into());
    }
    let recs = r.take(n as usize * REC)?;
    let names = std::str::from_utf8(r.take(st as usize)?).map_err(|_| "strtab utf8")?.to_string();
    let mut d = Direct { md5: Vec::new(), sha1: Vec::new(), sha256: Vec::new(), names, meta: Vec::with_capacity(n as usize) };
    for (i, x) in recs.as_chunks::<REC>().0.iter().enumerate() {
        let (kind, any) = (x[0], x[1]);
        if kind > 2 || any > 1 || x[2] != 0 || x[3] != 0 {
            return Err(format!("record {i}: bad kind/flags"));
        }
        let size = if any == 1 { u64::MAX } else { u64::from_le_bytes(x[8..16].try_into().unwrap()) };
        let src = u16::from_le_bytes(x[16..18].try_into().unwrap());
        let nl = u16::from_le_bytes(x[18..20].try_into().unwrap());
        let no = u32::from_le_bytes(x[20..24].try_into().unwrap());
        if src as usize >= ns || !d.names.is_char_boundary(no as usize) || (no as usize + nl as usize) > d.names.len() || nl == 0 {
            return Err(format!("record {i}: out of bounds"));
        }
        let line = u32::from_le_bytes(x[4..8].try_into().unwrap());
        d.meta.push((no, nl, src, line));
        match kind {
            0 => d.md5.push((size, x[24..40].try_into().unwrap(), i as u32)),
            1 => d.sha1.push((size, x[24..44].try_into().unwrap(), i as u32)),
            _ => d.sha256.push((size, x[24..56].try_into().unwrap(), i as u32)),
        }
    }
    let sorted =
        d.md5.windows(2).all(|w| w[0] <= w[1]) && d.sha1.windows(2).all(|w| w[0] <= w[1]) && d.sha256.windows(2).all(|w| w[0] <= w[1]);
    if !sorted {
        return Err("records not sorted".into());
    }
    Ok(d)
}

/// Text decode replica of hashdb::parse for the synthetic hdb/hsb sets (timing decomposition).
fn decode_text(bytes: &[u8], src: u16, md5_family: bool, out: &mut Vec<HRec>) {
    for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let f: Vec<&[u8]> = line.split(|b| *b == b':').collect();
        let d = hexd(f[0]).unwrap();
        let kind = match d.len() {
            16 if md5_family => 0,
            20 => 1,
            _ => 2,
        };
        let mut digest = [0u8; 32];
        digest[..d.len()].copy_from_slice(&d);
        let size = if f[1] == b"*" { None } else { Some(std::str::from_utf8(f[1]).unwrap().parse().unwrap()) };
        out.push(HRec { kind, size, digest, name: String::from_utf8(f[2].to_vec()).unwrap(), src, line: i as u32 + 1 });
    }
}

fn profile(dir: &Path, art: &Path) {
    let files = files_of(dir);
    // 1. Generation verify cost: sha256 over every source (done on every load today).
    let t = Instant::now();
    let mut bytes_total = 0u64;
    for p in &files {
        let b = std::fs::read(p).unwrap();
        bytes_total += b.len() as u64;
        let _ = Sha256::digest(&b);
    }
    println!("{}", json!({"bench":"verify_sources_sha256","files":files.len(),"bytes":bytes_total,"ms":ms(t)}));
    // 2. The production load (parse + accounting + matcher build).
    let r0 = rss_kib("VmRSS:");
    let t = Instant::now();
    let rs = load_dir(dir).unwrap();
    let total = ms(t);
    println!(
        "{}",
        json!({"bench":"production_load_dir","ms":total,"parse_ms":rs.timings.parse_ms,"ac_build_ms":rs.timings.ac_build_ms,
               "yara_compile_ms":rs.timings.yara_compile_ms,"rules":rs.meta.len(),"hash_keys":rs.hashes.len(),
               "body_sigs":rs.patterns.sig_count(),"rss_delta_mib":(rss_kib("VmRSS:") - r0) / 1024})
    );
    drop(rs);
    // 3. Decomposition of the hash path (replica of hashdb::parse).
    let mut sources = Vec::new();
    let mut recs = Vec::new();
    let (mut read_ms, mut dec_ms) = (0.0, 0.0);
    for p in &files {
        let fmt = Format::detect(p);
        let md5f = match fmt {
            Some(Format::Hdb | Format::Hsb | Format::LmdMd5) => true,
            Some(Format::LmdSha256) => false,
            _ => continue,
        };
        let t = Instant::now();
        let b = std::fs::read(p).unwrap();
        read_ms += ms(t);
        let t = Instant::now();
        decode_text(&b, sources.len() as u16, md5f, &mut recs);
        dec_ms += ms(t);
        sources.push(format!("local/{}", p.file_name().unwrap().to_string_lossy()));
    }
    if !recs.is_empty() {
        let t = Instant::now();
        let mut tb = Tables::default();
        for (i, r) in recs.iter().enumerate() {
            tb.insert(r, i as u32);
        }
        let ins_ms = ms(t);
        let t = Instant::now();
        let meta: Vec<RuleMeta> = recs
            .iter()
            .map(|r| RuleMeta {
                rule_id: format!("{}:{}:{}", &sources[r.src as usize][6..], r.line, r.name),
                name: r.name.clone(),
                source: sources[r.src as usize][6..].to_string(),
                provider: "local".into(),
            })
            .collect();
        let meta_ms = ms(t);
        // Per-rule exclusion check as production calls it (rule id formatted + name normalised),
        // here against an EMPTY exclusion list.
        let mut ex = imvscan::signatures::exclusions::Exclusions::new(&BTreeSet::new());
        let t = Instant::now();
        let mut kept = 0u64;
        for r in &recs {
            let id = format!("{}:{}:{}", &sources[r.src as usize][6..], r.line, r.name);
            kept += ex.keep("local", &id, &r.name, r.name.as_bytes()) as u64;
        }
        let keep_ms = ms(t);
        let t = Instant::now();
        let skip_empty = if ex.is_empty() { recs.len() as u64 } else { 0 };
        let keep_skip_ms = ms(t);
        // Compact metadata: one name arena + (offset, len, source, line) per rule; rule_id formatted on demand.
        let t = Instant::now();
        let mut arena = String::new();
        let mut compact: Vec<(u32, u16, u16, u32)> = Vec::with_capacity(recs.len());
        for r in &recs {
            compact.push((arena.len() as u32, r.name.len() as u16, r.src, r.line));
            arena.push_str(&r.name);
        }
        let compact_ms = ms(t);
        println!(
            "{}",
            json!({"bench":"hash_text_decomposition","rules":recs.len(),"read_ms":read_ms,"split_hex_decode_ms":dec_ms,
                   "hashmap_insert_ms":ins_ms,"meta_strings_ms":meta_ms,"exclusion_keep_ms_empty_list":keep_ms,
                   "exclusion_keep_ms_if_skipped_when_empty":keep_skip_ms,"kept":kept.max(skip_empty),
                   "compact_meta_ms":compact_ms,"compact_meta_bytes":arena.len() + compact.len() * 12,"keys":tb.len()})
        );
        drop((arena, compact));
        drop((tb, meta));
        // 4. Binary artifact: write, then verified bounded load.
        let c = Compat {
            schema: "imvscan-generation-1".into(),
            engine: env!("CARGO_PKG_VERSION").into(),
            arch: std::env::consts::ARCH.into(),
            mode: "pulley".into(),
        };
        let t = Instant::now();
        let bin = write_artifact(&c, &sources, &recs);
        let w_ms = ms(t);
        std::fs::write(art, &bin).unwrap();
        let sha: [u8; 32] = Sha256::digest(&bin).into();
        drop(recs);
        for lazy in [false, true] {
            let r0 = rss_kib("VmRSS:");
            let t = Instant::now();
            let b = std::fs::read(art).unwrap();
            let read = ms(t);
            let t1 = Instant::now();
            let _ = Sha256::digest(&b);
            let sha_ms = ms(t1);
            let (tb, meta, keys) = load_artifact(&b, &sha, &c, lazy).unwrap();
            println!(
                "{}",
                json!({"bench":"hash_binary_load","lazy_rule_id":lazy,"artifact_bytes":bin.len(),"write_ms":w_ms,"read_ms":read,
                       "sha256_ms":sha_ms,"total_ms":ms(t),"rules":meta.len(),"keys":keys,"rss_delta_mib":(rss_kib("VmRSS:") - r0) / 1024})
            );
            drop((tb, meta));
        }
        // 4b. Lookup-ready variant: records sorted by (kind, size, digest) at write time.
        let mut recs2 = Vec::new();
        {
            let mut rd = Rd { b: &bin, p: 0 };
            let _ = decode(&bin, &c, true).unwrap();
            // Re-derive records from the artifact (names from the strtab) and sort them.
            rd.take(12).unwrap();
            for _ in 0..4 {
                rd.s8().unwrap();
            }
            let n = rd.u32().unwrap() as usize;
            let ns = rd.u16().unwrap() as usize;
            let st = rd.u32().unwrap() as usize;
            for _ in 0..ns {
                let l = rd.u16().unwrap() as usize;
                rd.take(l).unwrap();
            }
            let recb = rd.take(n * REC).unwrap();
            let strtab = rd.take(st).unwrap();
            for x in recb.as_chunks::<REC>().0 {
                let no = u32::from_le_bytes(x[20..24].try_into().unwrap()) as usize;
                let nl = u16::from_le_bytes(x[18..20].try_into().unwrap()) as usize;
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&x[24..56]);
                recs2.push(HRec {
                    kind: x[0],
                    size: (x[1] == 0).then(|| u64::from_le_bytes(x[8..16].try_into().unwrap())),
                    digest,
                    name: String::from_utf8(strtab[no..no + nl].to_vec()).unwrap(),
                    src: u16::from_le_bytes(x[16..18].try_into().unwrap()),
                    line: u32::from_le_bytes(x[4..8].try_into().unwrap()),
                });
            }
        }
        recs2.sort_by(|a, b| (a.kind, a.size.unwrap_or(u64::MAX), a.digest).cmp(&(b.kind, b.size.unwrap_or(u64::MAX), b.digest)));
        let sbin = write_artifact(&c, &sources, &recs2);
        let probe = recs2.iter().find(|r| r.kind == 0 && r.size.is_some()).map(|r| (r.size.unwrap(), r.digest));
        drop(recs2);
        let ssha: [u8; 32] = Sha256::digest(&sbin).into();
        let r0 = rss_kib("VmRSS:");
        let t = Instant::now();
        assert!(Sha256::digest(&sbin).as_slice() == ssha);
        let sha_ms = ms(t);
        let t1 = Instant::now();
        let d = decode_direct(&sbin, &c).unwrap();
        let dec = ms(t1);
        let found = probe.map(|(s, dg)| d.lookup_md5(s, dg[..16].try_into().unwrap())).unwrap_or(0);
        println!(
            "{}",
            json!({"bench":"hash_binary_load_direct_sorted","artifact_bytes":sbin.len(),"sha256_ms":sha_ms,"decode_ms":dec,"total_ms":ms(t),
                   "rules":d.meta.len(),"probe_found":found,"unsorted_rejected":decode_direct(&bin, &c).is_err(),
                   "rss_delta_mib":(rss_kib("VmRSS:") - r0) / 1024})
        );
        drop(d);
        // 5. Corruption / incompatibility rejection.
        let mut res: HashMap<&str, u64> = HashMap::new();
        let mut x = 0x2545F4914F6CDD1Du64;
        for i in 0..40 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut b = bin.clone();
            let k = match i % 4 {
                0 => {
                    let p = (x as usize) % b.len();
                    b[p] ^= 1 << (x % 8);
                    "bitflip"
                }
                1 => {
                    b.truncate((x as usize) % b.len());
                    "truncate"
                }
                2 => {
                    // count field forged huge (header offset after magic+version+4 strings)
                    let off = 12 + 1 + c.schema.len() + 1 + c.engine.len() + 1 + c.arch.len() + 1 + c.mode.len();
                    b[off..off + 4].copy_from_slice(&(x as u32 | 0x8000_0000).to_le_bytes());
                    "forged_count"
                }
                _ => {
                    let p = (x as usize) % b.len();
                    b[p] ^= 1 << (x % 8);
                    "bitflip"
                }
            };
            let sha_rej = load_artifact(&b, &sha, &c, true).is_err();
            let dec_rej = decode(&b, &c, true).is_err();
            *res.entry(k).or_default() += 1;
            *res.entry(if sha_rej { "rejected_by_sha256" } else { "ACCEPTED_by_sha256" }).or_default() += 1;
            *res.entry(if dec_rej { "decoder_alone_rejects" } else { "decoder_alone_accepts" }).or_default() += 1;
        }
        let mut other = c.clone();
        other.engine = "9.9.9".into();
        let incompatible_rejected = decode(&bin, &other, true).is_err();
        println!("{}", json!({"bench":"hash_binary_corruption","cases":res,"incompatible_engine_rejected":incompatible_rejected}));
    }
    // 6. Body (ndb) decomposition: text→BodySig parse vs dedup insert vs matcher build.
    for p in files.iter().filter(|p| Format::detect(p) == Some(Format::Ndb)) {
        let b = std::fs::read(p).unwrap();
        let t = Instant::now();
        let mut sigs = Vec::new();
        for line in b.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
            let f: Vec<&[u8]> = line.splitn(4, |c| *c == b':').collect();
            let off = parse_offset(std::str::from_utf8(f[2]).unwrap()).unwrap();
            sigs.push(parse_content(f[3], off).unwrap());
        }
        let parse = ms(t);
        let n = sigs.len();
        let t = Instant::now();
        let mut bb = BodyBuilder::default();
        for (i, s) in sigs.into_iter().enumerate() {
            bb.add(s, i as u32);
        }
        let add = ms(t);
        let t = Instant::now();
        let set = bb.build().unwrap();
        let build = ms(t);
        println!(
            "{}",
            json!({"bench":"body_text_decomposition","file":p.file_name().unwrap().to_string_lossy(),"rules":n,
                   "parse_content_ms":parse,"dedup_add_ms":add,"matcher_build_ms":build,"anchors":set.anchor_count()})
        );
    }
}

fn compile_yara(files: &[PathBuf]) -> yara_x::Rules {
    let srcs: Vec<Source> = files.iter().map(|p| Source { provider: "local".into(), path: p.clone(), format: Format::Yara }).collect();
    let refs: Vec<&Source> = srcs.iter().collect();
    let mut cov = Vec::new();
    let mut ex = imvscan::signatures::exclusions::Exclusions::new(&BTreeSet::new());
    imvscan::signatures::yara::compile(&refs, &mut cov, &mut ex).unwrap().rules
}

fn matches(rules: &yara_x::Rules, planted: &[Vec<u8>]) -> Vec<Vec<String>> {
    let mut s = yara_x::Scanner::new(rules);
    planted
        .iter()
        .map(|d| {
            let mut v: Vec<String> = s.scan(d).unwrap().matching_rules().map(|r| format!("{}:{}", r.namespace(), r.identifier())).collect();
            v.sort();
            v
        })
        .collect()
}

fn yara(dir: &Path, max_files: usize, planted: Option<&Path>) {
    let files: Vec<PathBuf> = files_of(dir).into_iter().filter(|p| Format::detect(p) == Some(Format::Yara)).take(max_files).collect();
    let planted: Vec<Vec<u8>> = planted.map(|d| files_of(d).iter().map(|p| std::fs::read(p).unwrap()).collect()).unwrap_or_default();
    let r0 = rss_kib("VmRSS:");
    let t = Instant::now();
    let rules = compile_yara(&files);
    let compile = ms(t);
    let rss_c = (rss_kib("VmRSS:") - r0) / 1024;
    let n = rules.iter().count();
    let t = Instant::now();
    let bin = rules.serialize().unwrap();
    let ser = ms(t);
    let t = Instant::now();
    let sha: [u8; 32] = Sha256::digest(&bin).into();
    let sha_ms = ms(t);
    let m0 = matches(&rules, &planted);
    drop(rules);
    let r1 = rss_kib("VmRSS:");
    let t = Instant::now();
    let back = yara_x::Rules::deserialize(&bin).unwrap();
    let de = ms(t);
    let rss_d = rss_kib("VmRSS:").saturating_sub(r1) / 1024;
    let equal = matches(&back, &planted) == m0;
    let hits: usize = m0.iter().map(Vec::len).sum();
    println!(
        "{}",
        json!({"bench":"yara_serialize","rules":n,"files":files.len(),"compile_ms":compile,"compile_rss_delta_mib":rss_c,
               "serialize_ms":ser,"artifact_bytes":bin.len(),"sha256_ms":sha_ms,"deserialize_ms":de,"deserialize_rss_delta_mib":rss_d,
               "planted_files":planted.len(),"planted_hits":hits,"scan_equal_after_roundtrip":equal,
               "native_code_serialization_feature":false})
    );
    drop(back);
    // Corruption without the outer sha256 check: what does YARA-X itself catch? (small sets only)
    if n <= 20_000 {
        let _ = sha;
        let mut out: HashMap<&str, u64> = HashMap::new();
        let mut x = 0x9E3779B97F4A7C15u64;
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        for _ in 0..300 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut b = bin.clone();
            let p = 12 + (x as usize) % (b.len() - 12);
            b[p] ^= 1 << (x % 8);
            let r = std::panic::catch_unwind(|| match yara_x::Rules::deserialize(&b) {
                Err(_) => "error",
                Ok(r) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| matches(&r, &planted))) {
                    Ok(m) if m == m0 => "accepted_same_results",
                    Ok(_) => "accepted_DIFFERENT_results",
                    Err(_) => "accepted_then_PANIC_in_scan",
                },
            });
            *out.entry(r.unwrap_or("PANIC_in_deserialize")).or_default() += 1;
        }
        std::panic::set_hook(prev);
        println!("{}", json!({"bench":"yara_deserialize_bitflip_without_sha256","rules":n,"cases":300,"outcomes":out}));
    }
}

fn main() {
    // Developer benchmark: element 0 is never read, no security decision uses the arguments.
    // nosemgrep: rust.lang.security.args.args
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("profile") => profile(Path::new(&a[2]), Path::new(&a[3])),
        Some("yara") => yara(Path::new(&a[2]), a[3].parse().unwrap(), a.get(4).map(Path::new)),
        _ => eprintln!("usage: p3_precompiled profile <rules-dir> <artifact> | yara <rules-dir> <max-files> [planted-dir]"),
    }
}
