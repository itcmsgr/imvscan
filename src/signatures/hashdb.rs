// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Hash signatures: ClamAV .hdb/.hsb and LMD MD5/SHA256 grammar with size-gated matching
// Implements: ADR-038
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — parser implementation and format fixtures
// Assisted-by: Claude Code (Anthropic) — compact sorted hash index
// =============================================================================
//! Hash signatures: ClamAV `.hdb` / `.hsb` and LMD `md5v2.dat` / `sha256v2.dat`
//! (+ `custom.*`). One record per line, `HashString:FileSize:Name[:MinFL[:MaxFL]]`
//! (3 to 5 fields). The ClamAV semantics below were established against ClamAV
//! 1.5.5 itself, run out of process on synthetic rows; `.hdb` and `.hsb` behave
//! identically.
//!
//! * HashString: exactly 32, 40 or 64 hex digits, any case, nothing around them.
//!   The length selects the algorithm: 32 MD5, 40 SHA1, 64 SHA256. In `.hdb` and
//!   `.hsb` every algorithm is valid (most of ClamAV's `main.hsb` is MD5). LMD files
//!   are single-algorithm: `md5v2.dat` MD5, `sha256v2.dat` SHA256; any other length
//!   is `hash_length`.
//! * FileSize: `*` (any size), or a decimal in 1..=0xFFFF_FFFE, read as C `strtol`
//!   reads it: leading white space and one `+` are allowed, anything after the
//!   digits is not. `*` requires MinFL >= 73.
//!   The size is part of the match; hashing is size-gated: an algorithm is
//!   computed for a file only if a rule of that algorithm can match its size
//!   ([`HashIndex::want`]). A `*` rule can match any size, so it needs that
//!   algorithm's digest of every file; the reader bounds this cost (holes are
//!   not read; cancellation or a deadline gives the explicit reason
//!   `hash_incomplete`, never an unevaluated rule reported as evaluated).
//! * MinFL / MaxFL: read as C `strtoul` reads a number (leading white space, a
//!   sign, the leading digits; no digits reads as 0), so these fields never make
//!   a record invalid. MinFL is accepted at any value. A MaxFL bound is counted
//!   as unsupported (`max_flevel`, not loaded).
//! * Name: trimmed; an empty name is invalid.
//! * `#` comment lines and blank lines are non-rule lines.
//!
//! Differences from ClamAV, all deliberate: ClamAV refuses a whole database at
//! its first malformed record, here each record is accounted on its own; ClamAV
//! also refuses blank lines, which are non-rule lines here; ClamAV skips records
//! whose MinFL/MaxFL exclude its engine level, here MinFL is not compared with a
//! level and MaxFL records are unsupported; a name of only white space is
//! invalid here.

use super::{RuleTable, SourceCoverage, lines, parse_hex};
use crate::filesystem::reader::{Digests, HashWant};

/// Which digest lengths a hash-signature file may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// ClamAV `.hdb` / `.hsb`: MD5, SHA1 or SHA256, chosen by digest length.
    ClamAv,
    /// LMD md5v2.dat / custom.md5.dat: MD5 only.
    Md5,
    /// LMD sha256v2.dat / custom.sha256.dat: SHA256 only.
    Sha256,
}

/// The size stored for a `*` rule. Exact sizes are 1..=0xFFFF_FFFE ([`file_size`]), so 0
/// never names an exact size, and every exact size fits a `u32`.
const ANY_SIZE: u32 = 0;

/// One loaded hash rule: its size key, its digest and its rule index (into the rule table).
/// Field order is the sort order: by size, then digest, then rule, so the rules of one
/// (size, digest) key are adjacent and in load order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Row<const N: usize> {
    size: u32,
    digest: [u8; N],
    rule: u32,
}

/// Rows of one algorithm while a load is in progress (unsorted, in load order).
#[derive(Default)]
pub struct HashBuilder {
    md5: Vec<Row<16>>,
    sha1: Vec<Row<20>>,
    sha256: Vec<Row<32>>,
}

/// The rows of one algorithm, sorted ([`Row`] order), searched by binary search.
struct Table<const N: usize> {
    rows: Box<[Row<N>]>,
    /// Unique (size, digest) keys.
    keys: usize,
}

/// Compact hash-rule index: per algorithm one sorted array of fixed-size rows (no per-rule
/// allocation, no hash map). Identical (size, digest) keys stay as separate rows, one per
/// rule, so every provenance is kept; names and attribution live in the rule table and are
/// resolved only for a hit.
pub struct HashIndex {
    md5: Table<16>,
    sha1: Table<20>,
    sha256: Table<32>,
}

enum Digest {
    Md5([u8; 16]),
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

impl Digest {
    fn from_bytes(d: &[u8]) -> Option<Digest> {
        match d.len() {
            16 => d.try_into().ok().map(Digest::Md5),
            20 => d.try_into().ok().map(Digest::Sha1),
            32 => d.try_into().ok().map(Digest::Sha256),
            _ => None,
        }
    }

    fn allowed_in(&self, family: Family) -> bool {
        match family {
            Family::ClamAv => true,
            Family::Md5 => matches!(self, Digest::Md5(_)),
            Family::Sha256 => matches!(self, Digest::Sha256(_)),
        }
    }
}

/// C `isspace` in the "C" locale.
fn c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// A functionality level as C `strtoul` reads it: leading white space, an optional
/// sign, then the leading decimal digits. No digits reads as 0; overflow saturates;
/// a `-` negates modulo 2^64. Never fails.
fn functionality_level(s: &str) -> u64 {
    let s = s.trim_start_matches(c_space);
    let (neg, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let digits = s.bytes().take_while(u8::is_ascii_digit);
    let mut v: u64 = 0;
    for d in digits {
        match v.checked_mul(10).and_then(|x| x.checked_add(u64::from(d - b'0'))) {
            Some(x) => v = x,
            None => return u64::MAX,
        }
    }
    if neg { v.wrapping_neg() } else { v }
}

/// An exact file size as C `strtol` reads it, the whole field consumed: leading white
/// space, an optional `+`, at least one digit and nothing after. Valid sizes are
/// 1..=0xFFFF_FFFE, so every valid size fits a `u32` and none is [`ANY_SIZE`].
fn file_size(s: &str) -> Option<u32> {
    let s = s.trim_start_matches(c_space);
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u64 = s.parse().ok()?;
    if !(1..0xFFFF_FFFF).contains(&v) {
        return None;
    }
    u32::try_from(v).ok()
}

/// Parse one hash-signature file: [`parse_line`] for every line.
pub fn parse(
    bytes: &[u8],
    family: Family,
    cov: &mut SourceCoverage,
    b: &mut HashBuilder,
    meta: &mut RuleTable,
    keep: &mut dyn FnMut(usize, &[u8], &str) -> bool,
) {
    for (lineno, line) in lines(bytes) {
        parse_line(lineno, line, family, cov, b, meta, keep);
    }
}

/// Parse line `lineno` of a hash-signature file. `line` is the line without its
/// terminator (`\n`, `\r\n`). Every line gets exactly one disposition in `cov`.
/// `keep(lineno, line, name)` is called for every syntactically valid rule *before*
/// it is added; returning false suppresses it (exclusions, counted by the caller).
///
/// Duplicate (size, digest) keys are not known until the index is sorted: they are
/// reported by [`HashBuilder::build`], and the caller adds them to `duplicate_aliases`
/// of the source each duplicate rule came from.
pub fn parse_line(
    lineno: usize,
    line: &[u8],
    family: Family,
    cov: &mut SourceCoverage,
    b: &mut HashBuilder,
    meta: &mut RuleTable,
    keep: &mut dyn FnMut(usize, &[u8], &str) -> bool,
) {
    cov.physical_lines += 1;
    if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
        cov.non_rule_lines += 1;
        return;
    }
    let Ok(text) = std::str::from_utf8(line) else {
        cov.invalid("not_utf8");
        return;
    };
    let f: Vec<&str> = text.split(':').collect();
    if !(3..=5).contains(&f.len()) {
        cov.invalid("field_count");
        return;
    }
    let (hash, size, name) = (f[0], f[1], f[2].trim());
    if name.is_empty() {
        cov.invalid("empty_name");
        return;
    }
    let min_fl = f.get(3).map(|s| functionality_level(s));
    let Some(digest) = parse_hex(hash.as_bytes()) else {
        cov.invalid("hash_hex");
        return;
    };
    let Some(digest) = Digest::from_bytes(&digest).filter(|d| d.allowed_in(family)) else {
        cov.invalid("hash_length");
        return;
    };
    let size = if size == "*" {
        if min_fl.is_none_or(|v| v < 73) {
            cov.invalid("wildcard_size_without_flevel_73");
            return;
        }
        ANY_SIZE
    } else {
        let Some(s) = file_size(size) else {
            cov.invalid("size");
            return;
        };
        s
    };
    if f.len() == 5 {
        cov.unsupported("max_flevel");
        return;
    }
    if !keep(lineno, line, name) {
        cov.suppressed += 1;
        return;
    }
    let Some(rule) = meta.push(&cov.source, &cov.provider, lineno, name) else {
        // The rule table is full (more than 4 GiB of names or 2^32 rules). The loader
        // refuses such a load; the record is accounted here so the source still reconciles.
        cov.invalid("rule_table_capacity");
        return;
    };
    match digest {
        Digest::Md5(digest) => b.md5.push(Row { size, digest, rule }),
        Digest::Sha1(digest) => b.sha1.push(Row { size, digest, rule }),
        Digest::Sha256(digest) => b.sha256.push(Row { size, digest, rule }),
    }
    cov.native_supported += 1;
}

impl<const N: usize> Table<N> {
    /// Sort the rows and count keys. Every row whose (size, digest) key equals the previous
    /// row's is a duplicate alias of the first rule with that key (the lowest rule index, the
    /// first loaded); its rule index is appended to `dups`.
    fn build(mut rows: Vec<Row<N>>, dups: &mut Vec<u32>) -> Self {
        rows.sort_unstable();
        let mut keys = 0;
        let mut prev: Option<(u32, [u8; N])> = None;
        for r in &rows {
            if prev == Some((r.size, r.digest)) {
                dups.push(r.rule);
            } else {
                keys += 1;
                prev = Some((r.size, r.digest));
            }
        }
        Table { rows: rows.into_boxed_slice(), keys }
    }

    /// Append the rules of key (size, digest), in load order.
    fn find(&self, size: u32, digest: &[u8; N], out: &mut Vec<u32>) {
        let start = self.rows.partition_point(|r| (r.size, &r.digest) < (size, digest));
        let rest = self.rows.get(start..).unwrap_or_default();
        out.extend(rest.iter().take_while(|r| r.size == size && r.digest == *digest).map(|r| r.rule));
    }

    fn has_size(&self, size: u32) -> bool {
        let i = self.rows.partition_point(|r| r.size < size);
        self.rows.get(i).is_some_and(|r| r.size == size)
    }

    /// Whether a rule of this algorithm can match a file of `exact` bytes (`None`: no exact
    /// rule can, the size is 0 or above every valid size).
    fn wanted(&self, exact: Option<u32>) -> bool {
        self.has_size(ANY_SIZE) || exact.is_some_and(|s| self.has_size(s))
    }

    /// Exact-size rules first, then `*` rules (each in load order).
    fn lookup(&self, exact: Option<u32>, digest: Option<[u8; N]>, out: &mut Vec<u32>) {
        let Some(d) = digest else { return };
        if let Some(s) = exact {
            self.find(s, &d, out);
        }
        self.find(ANY_SIZE, &d, out);
    }

    fn heap_bytes(&self) -> usize {
        std::mem::size_of_val::<[Row<N>]>(&self.rows)
    }
}

/// The exact-size key a file of `size` bytes can match: `None` if no valid exact size
/// equals it (0, or above 0xFFFF_FFFE).
fn exact_key(size: u64) -> Option<u32> {
    u32::try_from(size).ok().filter(|&s| s != ANY_SIZE)
}

impl HashBuilder {
    /// Sort the loaded rows into the index. Returns the index and the rule indices that
    /// are duplicate aliases (same algorithm, size and digest as an earlier rule), in no
    /// particular order: the caller counts each against the source it came from.
    pub fn build(self) -> (HashIndex, Vec<u32>) {
        let mut dups = Vec::new();
        let index = HashIndex {
            md5: Table::build(self.md5, &mut dups),
            sha1: Table::build(self.sha1, &mut dups),
            sha256: Table::build(self.sha256, &mut dups),
        };
        (index, dups)
    }
}

impl HashIndex {
    /// The digests that some rule can match for a file of `size` bytes, and only those:
    /// an algorithm is wanted if a rule of that algorithm has exactly this size, or has
    /// the `*` size. [`HashIndex::lookup`] matches nothing that this does not request.
    pub fn want(&self, size: u64) -> HashWant {
        let exact = exact_key(size);
        HashWant { md5: self.md5.wanted(exact), sha1: self.sha1.wanted(exact), sha256: self.sha256.wanted(exact) }
    }

    /// Append to `out` the rule index of every rule matching a file of `size` bytes with
    /// these digests: per algorithm (MD5, SHA1, SHA256) exact-size rules, then `*` rules,
    /// each in load order.
    pub fn lookup(&self, size: u64, d: &Digests, out: &mut Vec<u32>) {
        let exact = exact_key(size);
        self.md5.lookup(exact, d.md5, out);
        self.sha1.lookup(exact, d.sha1, out);
        self.sha256.lookup(exact, d.sha256, out);
    }

    /// Unique (size, digest) keys.
    pub fn len(&self) -> usize {
        self.md5.keys + self.sha1.keys + self.sha256.keys
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Loaded rows (one per active hash rule).
    pub fn rows(&self) -> usize {
        self.md5.rows.len() + self.sha1.rows.len() + self.sha256.rows.len()
    }

    /// Heap bytes held by the index (the row arrays).
    pub fn heap_bytes(&self) -> usize {
        self.md5.heap_bytes() + self.sha1.heap_bytes() + self.sha256.heap_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::signatures::{Format, RuleMeta};

    const MD5: &str = "b1946ac92492d2347c6235b4d2611184";
    const SHA1: &str = "f572d396fae9206628714fb2ce00f72e94f2258f";
    const SHA256: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

    struct Parsed {
        cov: SourceCoverage,
        meta: RuleTable,
        index: HashIndex,
    }

    fn parse_all(text: &[u8], family: Family) -> Parsed {
        let mut cov = SourceCoverage::new("p", Path::new("t.hsb"), Format::Hsb);
        let (mut b, mut meta) = (HashBuilder::default(), RuleTable::default());
        parse(text, family, &mut cov, &mut b, &mut meta, &mut |_, _, _| true);
        let (index, dups) = b.build();
        cov.duplicate_aliases += dups.len() as u64;
        Parsed { cov, meta, index }
    }

    /// The disposition of a single row in a `.hsb` file: "loaded", "invalid:<reason>",
    /// "unsupported:<reason>" or "non_rule".
    fn disposition(row: &str) -> String {
        let p = parse_all(row.as_bytes(), Family::ClamAv);
        assert_eq!(p.cov.physical_lines, 1, "{row}");
        assert!(p.cov.reconciles());
        if p.cov.native_supported == 1 {
            return "loaded".into();
        }
        if p.cov.non_rule_lines == 1 {
            return "non_rule".into();
        }
        let (kind, m) = if p.cov.invalid.is_empty() { ("unsupported", &p.cov.unsupported) } else { ("invalid", &p.cov.invalid) };
        format!("{kind}:{}", m.keys().next().map(String::as_str).unwrap_or("?"))
    }

    /// Rows and dispositions mirroring ClamAV 1.5.5 (engine level 235), run out of
    /// process on the same synthetic rows: ClamAV loaded the "loaded" rows and refused
    /// the database for every "invalid" one. The comments mark the deliberate
    /// differences (ClamAV: skipped silently, not loaded).
    #[test]
    fn clamav_row_semantics() {
        let cases: Vec<(String, &str)> = vec![
            // Algorithm by digest length, in `.hsb` as in `.hdb`; any case.
            (format!("{MD5}:6:N"), "loaded"),
            (format!("{MD5}:6:N:73"), "loaded"),
            (format!("{SHA1}:6:N"), "loaded"),
            (format!("{SHA256}:6:N:73"), "loaded"),
            (format!("{}:6:N", MD5.to_uppercase()), "loaded"),
            (format!("{}{}:6:N", SHA256[..5].to_uppercase(), &SHA256[5..]), "loaded"),
            (format!("{}:6:N", &MD5[..30]), "invalid:hash_length"),
            (format!("{}:6:N", "a".repeat(96)), "invalid:hash_length"),
            (format!("{}:6:N", "a".repeat(128)), "invalid:hash_length"),
            (format!("{}:6:N", &MD5[..31]), "invalid:hash_hex"),
            (format!("g{}:6:N", &MD5[1..]), "invalid:hash_hex"),
            (format!(" {MD5}:6:N"), "invalid:hash_hex"),
            (format!("{MD5} :6:N"), "invalid:hash_hex"),
            (":6:N".to_string(), "invalid:hash_hex"),
            // Size: `*` needs MinFL >= 73; decimals as strtol reads them, 1..=0xFFFFFFFE.
            (format!("{MD5}:*:N"), "invalid:wildcard_size_without_flevel_73"),
            (format!("{SHA1}:*:N:72"), "invalid:wildcard_size_without_flevel_73"),
            (format!("{MD5}:*:N:x"), "invalid:wildcard_size_without_flevel_73"),
            (format!("{MD5}:*:N:"), "invalid:wildcard_size_without_flevel_73"),
            (format!("{MD5}:*:N:73"), "loaded"),
            (format!("{SHA256}:*:N:74"), "loaded"),
            (format!("{MD5}:*:N:73x"), "loaded"),
            (format!("{MD5}:*:N: 73"), "loaded"),
            (format!("{MD5}:*:N:+73"), "loaded"),
            (format!("{MD5}:*:N:073"), "loaded"),
            (format!("{MD5}: *:N:73"), "invalid:size"),
            (format!("{MD5}:* :N:73"), "invalid:size"),
            (format!("{MD5}:+6:N"), "loaded"),
            (format!("{MD5}: 6:N"), "loaded"),
            (format!("{MD5}:\t6:N"), "loaded"),
            (format!("{MD5}: +6:N"), "loaded"),
            (format!("{MD5}:000006:N"), "loaded"),
            (format!("{MD5}:4294967294:N"), "loaded"),
            (format!("{MD5}:6 :N"), "invalid:size"),
            (format!("{MD5}:0:N"), "invalid:size"),
            (format!("{MD5}:-6:N"), "invalid:size"),
            (format!("{MD5}:-0:N"), "invalid:size"),
            (format!("{MD5}:+:N"), "invalid:size"),
            (format!("{MD5}:+-6:N"), "invalid:size"),
            (format!("{MD5}::N"), "invalid:size"),
            (format!("{MD5}:6x:N"), "invalid:size"),
            (format!("{MD5}:0x6:N"), "invalid:size"),
            (format!("{MD5}:6.0:N"), "invalid:size"),
            (format!("{MD5}:4294967295:N"), "invalid:size"),
            (format!("{MD5}:4294967296:N"), "invalid:size"),
            (format!("{MD5}:18446744073709551616:N"), "invalid:size"),
            // Fields and names.
            (format!("{MD5}:6"), "invalid:field_count"),
            (format!("{MD5}:6:N:73:999:1"), "invalid:field_count"),
            (format!("{MD5}:6:"), "invalid:empty_name"),
            (format!("{MD5}:6:N "), "loaded"),
            (format!("{MD5}:6:N X"), "loaded"),
            (format!("{MD5}:6:N\r"), "loaded"),
            ("# comment".to_string(), "non_rule"),
            // MinFL: never invalid; any value accepted.
            (format!("{MD5}:6:N:"), "loaded"),
            (format!("{MD5}:6:N:x"), "loaded"),
            (format!("{MD5}:6:N: 73"), "loaded"),
            (format!("{MD5}:6:N:235"), "loaded"),
            (format!("{MD5}:6:N:236"), "loaded"), // ClamAV 1.5.5: skipped (MinFL above its level)
            (format!("{MD5}:6:N:-5"), "loaded"),  // ClamAV: skipped (reads as 2^64 - 5)
            (format!("{MD5}:*:N:-73"), "loaded"), // ClamAV: skipped (as above)
            // MaxFL: counted unsupported, never loaded.
            (format!("{MD5}:6:N:1:999"), "unsupported:max_flevel"),  // ClamAV: loaded
            (format!("{MD5}:6:N:1:235"), "unsupported:max_flevel"),  // ClamAV: loaded
            (format!("{MD5}:6:N:1:2"), "unsupported:max_flevel"),    // ClamAV: skipped
            (format!("{MD5}:6:N:1:x"), "unsupported:max_flevel"),    // ClamAV: skipped
            (format!("{MD5}:6:N::999"), "unsupported:max_flevel"),   // ClamAV: loaded
            (format!("{MD5}:*:N:73:999"), "unsupported:max_flevel"), // ClamAV: loaded
        ];
        let mut wrong = Vec::new();
        for (row, want) in &cases {
            let got = disposition(row);
            if got != *want {
                wrong.push(format!("{row:?}: got {got}, want {want}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn algorithm_by_length_and_family() {
        let rows = format!("{MD5}:6:Md5:73\n{SHA1}:6:Sha1\n{SHA256}:6:Sha256\n");
        let p = parse_all(rows.as_bytes(), Family::ClamAv);
        assert_eq!(p.cov.native_supported, 3);
        let w = p.index.want(6);
        assert!(w.md5 && w.sha1 && w.sha256);
        let w = p.index.want(7);
        assert!(!w.md5 && !w.sha1 && !w.sha256, "exact-size rows want nothing at another size");
        // LMD files stay single-algorithm.
        let p = parse_all(rows.as_bytes(), Family::Md5);
        assert_eq!((p.cov.native_supported, p.cov.invalid.get("hash_length").copied()), (1, Some(2)));
        let p = parse_all(rows.as_bytes(), Family::Sha256);
        assert_eq!((p.cov.native_supported, p.cov.invalid.get("hash_length").copied()), (1, Some(2)));
    }

    #[test]
    fn digests_match_with_their_own_algorithm_and_size_only() {
        let d = |x: &str| parse_hex(x.as_bytes()).unwrap();
        let rows = format!("{MD5}:6:Md5:73\n{SHA1}:6:Sha1\n{SHA256}:*:Any:73\n");
        let p = parse_all(rows.as_bytes(), Family::ClamAv);
        let mut digests = Digests { md5: Some(d(MD5).try_into().unwrap()), sha1: None, sha256: None };
        let mut out = Vec::new();
        p.index.lookup(6, &digests, &mut out);
        assert_eq!(out.iter().map(|&i| p.meta.name(i).unwrap()).collect::<Vec<_>>(), ["Md5"]);
        out.clear();
        p.index.lookup(7, &digests, &mut out);
        assert!(out.is_empty(), "wrong size");
        // At another size only the `*` row can match; the SHA1 row is for size 6 only.
        digests = Digests { md5: None, sha1: Some(d(SHA1).try_into().unwrap()), sha256: Some(d(SHA256).try_into().unwrap()) };
        p.index.lookup(1234, &digests, &mut out);
        assert_eq!(out.iter().map(|&i| p.meta.name(i).unwrap()).collect::<Vec<_>>(), ["Any"], "`*` matches any size");
        assert!(p.index.want(1234).sha256 && !p.index.want(1234).md5 && !p.index.want(1234).sha1);
    }

    fn md5(x: &str) -> [u8; 16] {
        parse_hex(x.as_bytes()).unwrap().try_into().unwrap()
    }

    fn only_md5(x: &str) -> Digests {
        Digests { md5: Some(md5(x)), sha1: None, sha256: None }
    }

    #[test]
    fn empty_index_wants_and_matches_nothing() {
        let p = parse_all(b"# nothing\n\n", Family::ClamAv);
        assert!(p.index.is_empty() && p.index.rows() == 0 && p.meta.is_empty());
        for size in [0, 1, 6, u64::from(u32::MAX), u64::MAX] {
            assert!(!p.index.want(size).any(), "{size}");
            let d = Digests { md5: Some([0; 16]), sha1: Some([0; 20]), sha256: Some([0; 32]) };
            let mut out = Vec::new();
            p.index.lookup(size, &d, &mut out);
            assert!(out.is_empty());
        }
    }

    /// Identical (size, digest) rows from several sources: one key, every rule kept and
    /// returned in load order with its own name, source, provider and line; the later ones
    /// counted as duplicate aliases against their own source.
    #[test]
    fn identical_keys_keep_every_provenance() {
        let (mut b, mut meta) = (HashBuilder::default(), RuleTable::default());
        let mut covs = Vec::new();
        for (provider, file, text) in [
            ("p1", "a.hsb", format!("{MD5}:6:First\n{MD5}:7:OtherSize\n{MD5}:6:Second\n")),
            ("p2", "b.hdb", format!("# c\n{}:6:Third\n{MD5}:*:Wild:73\n", MD5.to_uppercase())),
        ] {
            let mut cov = SourceCoverage::new(provider, Path::new(file), Format::Hsb);
            parse(text.as_bytes(), Family::ClamAv, &mut cov, &mut b, &mut meta, &mut |_, _, _| true);
            covs.push(cov);
        }
        let (index, mut dups) = b.build();
        dups.sort_unstable();
        assert_eq!(dups, [2, 3], "Second and Third repeat First's key; OtherSize and Wild are other keys");
        assert_eq!((index.len(), index.rows()), (3, 5));
        let mut out = Vec::new();
        index.lookup(6, &only_md5(MD5), &mut out);
        let got: Vec<_> = out.iter().map(|&i| meta.get(i).unwrap()).collect();
        let ids: Vec<_> = got.iter().map(|m| (m.rule_id.as_str(), m.provider.as_str(), m.source.as_str())).collect();
        assert_eq!(
            ids,
            [
                ("a.hsb:1:First", "p1", "a.hsb"),
                ("a.hsb:3:Second", "p1", "a.hsb"),
                ("b.hdb:2:Third", "p2", "b.hdb"),
                ("b.hdb:3:Wild", "p2", "b.hdb")
            ],
            "exact-size rules in load order, then the `*` rule"
        );
        out.clear();
        index.lookup(7, &only_md5(MD5), &mut out);
        assert_eq!(out.iter().map(|&i| meta.name(i).unwrap()).collect::<Vec<_>>(), ["OtherSize", "Wild"]);
        assert_eq!(meta.iter().count(), 5);
        assert!(meta.get(5).is_none() && meta.name(u32::MAX).is_none());
    }

    /// Sizes at and beyond the edges of the valid range, and sizes that would alias an exact
    /// size if truncated to 32 bits, never match an exact rule; `*` rules match them all.
    #[test]
    fn adversarial_sizes() {
        let other = "00000000000000000000000000000001";
        let rows = format!("{MD5}:1:One\n{MD5}:4294967294:Max\n{MD5}:6:Six\n{other}:*:Wild:73\n");
        let p = parse_all(rows.as_bytes(), Family::ClamAv);
        let names = |size: u64, d: &str| {
            let mut out = Vec::new();
            p.index.lookup(size, &only_md5(d), &mut out);
            out.iter().map(|&i| p.meta.name(i).unwrap().to_string()).collect::<Vec<_>>()
        };
        assert_eq!(names(1, MD5), ["One"]);
        assert_eq!(names(0xFFFF_FFFE, MD5), ["Max"]);
        assert_eq!(names(6, MD5), ["Six"]);
        for size in [0, 2, 5, 7, 0xFFFF_FFFF, 1 << 32, (1 << 32) + 6, (1 << 32) + 1, u64::MAX] {
            assert!(names(size, MD5).is_empty(), "{size}");
            assert_eq!(names(size, other), ["Wild"], "{size}");
            assert!(p.index.want(size).md5, "the `*` row wants MD5 at {size}");
        }
        // Without a `*` row, only the exact sizes want MD5.
        let p = parse_all(format!("{MD5}:1:One\n{MD5}:4294967294:Max\n").as_bytes(), Family::ClamAv);
        for (size, want) in
            [(0, false), (1, true), (2, false), (0xFFFF_FFFE, true), (0xFFFF_FFFF, false), ((1 << 32) + 1, false), (u64::MAX, false)]
        {
            assert_eq!(p.index.want(size).md5, want, "{size}");
        }
    }

    /// The compact index answers exactly as a plain map from (algorithm, size key, digest) to
    /// rule indices does, on a dense synthetic set with many shared sizes and digests.
    #[test]
    fn index_matches_a_reference_map() {
        use std::collections::BTreeMap;
        let hex = |n: u64, len: usize| format!("{:0>len$x}", n.wrapping_mul(0x9e37_79b9_7f4a_7c15) % 97);
        let mut text = String::new();
        let mut want: BTreeMap<(usize, Option<u64>, String), Vec<u32>> = BTreeMap::new();
        for i in 0..3000u64 {
            let len = [32, 40, 64][(i % 3) as usize];
            let digest = hex(i / 3, len);
            let size = (i % 11 != 0).then_some(1 + i % 13);
            let size_field = size.map_or("*".to_string(), |s| s.to_string());
            text.push_str(&format!("{digest}:{size_field}:R{i}:73\n"));
            want.entry((len, size, digest)).or_default().push(i as u32);
        }
        let p = parse_all(text.as_bytes(), Family::ClamAv);
        assert_eq!(p.cov.native_supported, 3000);
        assert_eq!(p.index.len(), want.len());
        assert_eq!(p.cov.duplicate_aliases as usize, 3000 - want.len());
        for ((len, size, digest), rules) in &want {
            let d = parse_hex(digest.as_bytes()).unwrap();
            let digests = match len {
                32 => Digests { md5: d.try_into().ok(), sha1: None, sha256: None },
                40 => Digests { md5: None, sha1: d.try_into().ok(), sha256: None },
                _ => Digests { md5: None, sha1: None, sha256: d.try_into().ok() },
            };
            let probe = size.unwrap_or(1000);
            let mut out = Vec::new();
            p.index.lookup(probe, &digests, &mut out);
            let mut expect: Vec<u32> = want.get(&(*len, Some(probe), digest.clone())).cloned().unwrap_or_default();
            expect.extend(want.get(&(*len, None, digest.clone())).into_iter().flatten());
            assert_eq!(&out, &expect, "{len} {size:?}");
            assert!(out.iter().all(|r| p.meta.name(*r) == Some(format!("R{r}").as_str())));
            assert!(rules.iter().all(|r| out.contains(r)));
        }
    }

    #[test]
    fn rule_table_resolves_names_sources_and_lines() {
        let mut t = RuleTable::default();
        assert_eq!(t.push("a.ndb", "p", 1, "Ä.Name"), Some(0));
        assert_eq!(t.push("a.ndb", "p", 9, ""), Some(1));
        assert_eq!(t.push("a.ndb", "q", 2, "Other.Provider"), Some(2));
        assert_eq!(t.push("b.hsb", "q", 4294967295, "Last"), Some(3));
        assert_eq!(t.push("b.hsb", "q", 4294967296, "TooFar"), None, "line numbers above 2^32 - 1 do not fit");
        assert!(t.overflowed());
        assert_eq!(t.push("b.hsb", "q", 1, "AfterOverflow"), None, "an overflowed table takes nothing more");
        assert_eq!(t.len(), 4);
        assert_eq!(
            t.get(0).unwrap(),
            RuleMeta { rule_id: "a.ndb:1:Ä.Name".into(), name: "Ä.Name".into(), source: "a.ndb".into(), provider: "p".into() }
        );
        assert_eq!(t.name(1), Some(""));
        assert_eq!((t.get(2).unwrap().provider, t.get(2).unwrap().rule_id), ("q".to_string(), "a.ndb:2:Other.Provider".to_string()));
        assert_eq!(t.get(3).unwrap().rule_id, "b.hsb:4294967295:Last");
        t.set_line(0, 77);
        assert_eq!(t.get(0).unwrap().rule_id, "a.ndb:77:Ä.Name");
        assert!(t.get(4).is_none());
    }

    #[test]
    fn number_readers() {
        assert_eq!(functionality_level("73"), 73);
        assert_eq!(functionality_level(" \t+73x"), 73);
        assert_eq!(functionality_level(""), 0);
        assert_eq!(functionality_level("x73"), 0);
        assert_eq!(functionality_level("-0"), 0);
        assert_eq!(functionality_level("-5"), u64::MAX - 4);
        assert_eq!(functionality_level("99999999999999999999"), u64::MAX);
        assert_eq!(file_size("1"), Some(1));
        assert_eq!(file_size(" +0006"), Some(6));
        assert_eq!(file_size("4294967294"), Some(0xFFFF_FFFE));
        for bad in ["", "0", "+", "-1", "4294967295", "6 ", "6\t", "++6", "0x6", "1e3", "99999999999999999999999"] {
            assert_eq!(file_size(bad), None, "{bad:?}");
        }
    }

    /// `parse_line` on each line, numbered as in the file, gives what `parse` gives on
    /// the whole file: the same accounting, rule identities and index.
    #[test]
    fn per_line_parse_equals_whole_file_parse() {
        let mut text =
            format!("# c\r\n{MD5}:6:A:73\r\n\n  \n{SHA1}:*:B:73\n{MD5}:6:A.Dup\nbad\n{SHA256}:7:Excluded\n{MD5}:*:C\n{MD5}:6:D:1:2\n")
                .into_bytes();
        text.extend_from_slice(b"\xff:1:E\n");
        text.extend_from_slice(format!("{SHA256}: +9:Last").as_bytes());
        for family in [Family::ClamAv, Family::Md5, Family::Sha256] {
            let keep = |_: usize, _: &[u8], n: &str| n != "Excluded";
            let mut whole = SourceCoverage::new("p", Path::new("t.hsb"), Format::Hsb);
            let (mut wb, mut wm) = (HashBuilder::default(), RuleTable::default());
            let mut whole_keep = Vec::new();
            parse(&text, family, &mut whole, &mut wb, &mut wm, &mut |l, line, n| {
                whole_keep.push((l, line.to_vec(), n.to_string()));
                keep(l, line, n)
            });
            let mut each = SourceCoverage::new("p", Path::new("t.hsb"), Format::Hsb);
            let (mut eb, mut em) = (HashBuilder::default(), RuleTable::default());
            let mut each_keep = Vec::new();
            for (lineno, line) in lines(&text) {
                parse_line(lineno, line, family, &mut each, &mut eb, &mut em, &mut |l, line, n| {
                    each_keep.push((l, line.to_vec(), n.to_string()));
                    keep(l, line, n)
                });
            }
            assert_eq!(serde_json::to_value(&whole).unwrap(), serde_json::to_value(&each).unwrap(), "{family:?}");
            let ids = |m: &RuleTable| m.iter().map(|m| m.rule_id).collect::<Vec<_>>();
            assert_eq!(ids(&wm), ids(&em));
            assert_eq!(whole_keep, each_keep, "exclusion callbacks see the same lines and numbers");
            let ((wi, wd), (ei, ed)) = (wb.build(), eb.build());
            assert_eq!((wi.len(), wd), (ei.len(), ed));
            for size in [6, 7, 9, 1234] {
                assert_eq!(format!("{:?}", wi.want(size)), format!("{:?}", ei.want(size)));
            }
            assert!(whole.reconciles());
        }
        let p = parse_all(&text, Family::ClamAv);
        assert!(p.meta.iter().any(|m| m.rule_id == "t.hsb:12:Last"), "file line numbers");
        assert_eq!(p.cov.duplicate_aliases, 1, "A.Dup repeats A's MD5 and size");
    }
}
