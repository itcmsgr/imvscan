// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: ClamAV .ign/.ign2 exclusion lists parsed and applied before deduplication, with attribution
// Implements: ADR-041, R36
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — ClamAV semantics verification, implementation and tests
// =============================================================================
//! Signature exclusion lists: ClamAV `.ign` / `.ign2` (ADR-041).
//!
//! Exclusions are a separate authority from parsing and detection: they are
//! parsed first, applied by the loader to every valid rule *before*
//! deduplication, and every suppression is attributed to the exclusion entry
//! that caused it.
//!
//! Semantics verified against ClamAV `libclamav/readdb.c` (`cli_loadign`,
//! `cli_chkign`, `cli_signorm`) and `matcher-bm.c`:
//! * Grammar per line: `Name` | `Name:MD5` | legacy `db:line:Name`. Lines
//!   starting with `#` are comments. More than 3 fields, an empty name
//!   (including an empty line) or an MD5 that is not 32 hex digits make the
//!   **whole file** malformed. iMVScan fails closed: a malformed exclusion file
//!   fails the load (no generation is published without its exclusions).
//! * Match: exact, case-sensitive equality between the entry name and the
//!   *normalized* signature name. Normalization: a name longer than 3 that ends
//!   in `}` is cut at its first `.{`; otherwise a name longer than 11 that ends
//!   in `.UNOFFICIAL` loses that suffix. Both sides are space-padded to 3
//!   characters (ClamAV's Boyer-Moore minimum). Entry names are not normalized.
//! * `Name:MD5`: applies only if MD5 of the complete database line (CR/LF
//!   removed) equals the given digest. For YARA rules the "line" is the rule
//!   identifier.
//! * Scope: ClamAV applies every entry engine-wide. iMVScan applies an entry
//!   only to rules of the **same provider** unless the administrator lists the
//!   provider in the global-scope policy (owner decision 2026-12-05). Entries
//!   that would match another provider's rule but are not applied are counted
//!   and reported (`cross_provider_not_applied`).
//! * Deviation (documented): when several entries share a name, ClamAV
//!   consults only the first one its matcher returns; iMVScan suppresses if
//!   any applicable entry matches (order-independent).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use md5::{Digest, Md5};
use serde::Serialize;

use super::{SourceCoverage, lines};

#[derive(Debug, Clone)]
struct Entry {
    provider: String,
    source: String,
    line: usize,
    md5: Option<[u8; 16]>,
}

/// One applied suppression (attribution record).
#[derive(Debug, Clone, Serialize)]
pub struct Suppression {
    pub rule_id: String,
    pub rule_provider: String,
    /// `<provider>:<file>:<line>` of the exclusion entry.
    pub excluded_by: String,
    pub cross_provider: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExclusionReport {
    /// Providers whose exclusions apply globally (administrator policy).
    pub global_scope_providers: Vec<String>,
    pub entries: u64,
    pub applied: u64,
    pub applied_cross_provider: u64,
    /// Entries matching another provider's rule that were not applied (provider scope).
    pub cross_provider_not_applied: u64,
    /// Entries that suppressed nothing.
    pub unmatched_entries: u64,
    pub suppressions: Vec<Suppression>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cross_provider_candidates: Vec<Suppression>,
}

#[derive(Default)]
pub struct Exclusions {
    by_name: HashMap<Vec<u8>, Vec<usize>>,
    entries: Vec<Entry>,
    used: Vec<bool>,
    global: BTreeSet<String>,
    pub report: ExclusionReport,
}

fn pad3(mut v: Vec<u8>) -> Vec<u8> {
    while v.len() < 3 {
        v.push(b' ');
    }
    v
}

/// ClamAV `cli_signorm` + padding.
pub fn normalize(name: &[u8]) -> Vec<u8> {
    let n = name.len();
    let cut = if n > 3 && name[n - 1] == b'}' {
        name.windows(2).position(|w| w == b".{").unwrap_or(n)
    } else if n > 11 && name.ends_with(b".UNOFFICIAL") {
        n - 11
    } else {
        n
    };
    pad3(name[..cut].to_vec())
}

fn hex16(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let v = super::parse_hex(s)?;
    v.try_into().ok()
}

impl Exclusions {
    pub fn new(global_scope_providers: &BTreeSet<String>) -> Self {
        Exclusions {
            global: global_scope_providers.clone(),
            report: ExclusionReport { global_scope_providers: global_scope_providers.iter().cloned().collect(), ..Default::default() },
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parse one `.ign`/`.ign2` file. Any malformed line → `Err` (whole file rejected).
    pub fn parse(&mut self, bytes: &[u8], cov: &mut SourceCoverage) -> Result<(), String> {
        let mut parsed: Vec<(Vec<u8>, Entry)> = Vec::new();
        for (lineno, line) in lines(bytes) {
            cov.physical_lines += 1;
            if line.first() == Some(&b'#') {
                cov.non_rule_lines += 1;
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|b| *b == b':').collect();
            let (name, md5) = match fields.len() {
                1 => (fields[0], None),
                2 => (fields[0], Some(hex16(fields[1]).ok_or_else(|| format!("line {lineno}: malformed MD5"))?)),
                3 => (fields[2], None),
                _ => return Err(format!("line {lineno}: more than 3 fields")),
            };
            if name.is_empty() {
                return Err(format!("line {lineno}: no signature name"));
            }
            parsed.push((pad3(name.to_vec()), Entry { provider: cov.provider.clone(), source: cov.source.clone(), line: lineno, md5 }));
        }
        for (name, e) in parsed {
            cov.exclusion_entries += 1;
            self.by_name.entry(name).or_default().push(self.entries.len());
            self.entries.push(e);
            self.used.push(false);
        }
        self.report.entries = self.entries.len() as u64;
        Ok(())
    }

    /// Decide whether a valid rule is kept. `line` = full database line (YARA: identifier).
    pub fn keep(&mut self, rule_provider: &str, rule_id: &str, name: &str, line: &[u8]) -> bool {
        let Some(ids) = self.by_name.get(&normalize(name.as_bytes())) else { return true };
        let mut digest: Option<[u8; 16]> = None;
        let mut hit: Option<usize> = None;
        let mut cross_candidate: Option<usize> = None;
        for &i in ids {
            let e = &self.entries[i];
            if let Some(want) = e.md5 {
                let d = *digest.get_or_insert_with(|| Md5::digest(line).into());
                if d != want {
                    continue;
                }
            }
            if e.provider == rule_provider || self.global.contains(&e.provider) {
                hit = Some(i);
                break;
            }
            cross_candidate.get_or_insert(i);
        }
        let rec = |e: &Entry, cross: bool| Suppression {
            rule_id: rule_id.to_string(),
            rule_provider: rule_provider.to_string(),
            excluded_by: format!("{}:{}:{}", e.provider, e.source, e.line),
            cross_provider: cross,
        };
        match hit {
            Some(i) => {
                self.used[i] = true;
                let e = &self.entries[i];
                let cross = e.provider != rule_provider;
                self.report.applied += 1;
                if cross {
                    self.report.applied_cross_provider += 1;
                }
                let s = rec(e, cross);
                self.report.suppressions.push(s);
                false
            }
            None => {
                if let Some(i) = cross_candidate {
                    self.report.cross_provider_not_applied += 1;
                    let s = rec(&self.entries[i], true);
                    self.report.cross_provider_candidates.push(s);
                }
                true
            }
        }
    }

    pub fn finish(mut self) -> ExclusionReport {
        self.report.unmatched_entries = self.used.iter().filter(|u| !**u).count() as u64;
        self.report
    }
}

/// Count suppressions per (provider, source) for reporting checks.
pub fn per_provider(r: &ExclusionReport) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for s in &r.suppressions {
        *m.entry(s.rule_provider.clone()).or_default() += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_matches_clamav() {
        assert_eq!(normalize(b"Win.Trojan.X-1.{UNOFFICIAL}"), b"Win.Trojan.X-1".to_vec());
        assert_eq!(normalize(b"A.b.{x}.c.{y}"), b"A.b".to_vec()); // first ".{"
        assert_eq!(normalize(b"Foo.Bar.UNOFFICIAL"), b"Foo.Bar".to_vec());
        assert_eq!(normalize(b"X.UNOFFICIAL"), b"X  ".to_vec()); // len 12 > 11 → "X", padded
        assert_eq!(normalize(b"ab"), b"ab ".to_vec());
        assert_eq!(normalize(b"Abc}"), b"Abc}".to_vec()); // no ".{" → unchanged
        assert_eq!(normalize(b"Case.Sensitive"), b"Case.Sensitive".to_vec());
    }
}
