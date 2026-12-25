// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Body signatures: ClamAV .ndb and LMD hex.dat record parsing into the shared body grammar
// Implements: ADR-038
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — parser implementation and format fixtures
// =============================================================================
//! Body signatures: ClamAV `.ndb` and LMD `hex.dat` / `custom.hex.dat`.
//!
//! `.ndb`: `Name:TargetType:Offset:HexSignature[:MinFL[:MaxFL]]` (4–6 fields).
//! * TargetType: digits or `*` (= 0). 0 (any file) is matched on the bytes of the file.
//!   7 (normalised text) and 3 (normalised HTML) are matched on those views only, see
//!   [`super::normalize`]; such a rule is counted unsupported if it has an offset (the documentation does not define offsets
//!   in normalised content) or can never match the view (HTML: also if it
//!   needs the script view, which does not exist here). All others up to 12 are counted
//!   unsupported per type; ≥ 13 invalid.
//! * Offset / content: see [`super::body`].
//! * A MaxFL bound is counted unsupported (not loaded).
//!
//! LMD HEX: `HEXSTRING:{HEX}name` — split at the first `:`. Semantics follow
//! LMD's own ClamAV hand-off (`name:0:*:hex`): byte-aligned, whole file,
//! case-insensitive hex. (LMD's native engine greps hex *text* within the first
//! `scan_hexdepth` bytes, which can also match at odd nibble offsets; that
//! artefact is deliberately not reproduced — feed register §Format contract.)

use super::body::{BodyBuilder, BodyBuilders, Offset, Reject, parse_content, parse_offset};
use super::normalize;
use super::{RuleTable, SourceCoverage, lines};

pub(super) fn reject(cov: &mut SourceCoverage, r: Reject) {
    match r {
        Reject::Unsupported(k) => cov.unsupported(k),
        Reject::Invalid(k) => cov.invalid(k),
    }
}

pub(super) fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit())
}

/// The reason under which a rule for target type `target`, which is not executed, is counted.
pub(super) fn target_reason(target: u32) -> &'static str {
    match target {
        1 => "target_type_1_pe",
        2 => "target_type_2_ole2",
        4 => "target_type_4_mail",
        5 => "target_type_5_graphics",
        6 => "target_type_6_elf",
        9 => "target_type_9_macho",
        10 => "target_type_10_pdf",
        11 => "target_type_11_flash",
        12 => "target_type_12_java",
        _ => "target_type_8_unused",
    }
}

/// `rec` = (line number, rule name, raw line).
fn add(
    cov: &mut SourceCoverage,
    b: &mut BodyBuilder,
    meta: &mut RuleTable,
    rec: (usize, &str, &[u8]),
    sig: super::body::BodySig,
    keep: &mut dyn FnMut(usize, &[u8], &str) -> bool,
) {
    let (lineno, name, line) = rec;
    if !keep(lineno, line, name) {
        cov.suppressed += 1;
        return;
    }
    let Some(idx) = meta.push(&cov.source, &cov.provider, lineno, name) else {
        // The rule table is full; the loader refuses such a load (see `RuleTable::push`).
        cov.invalid("rule_table_capacity");
        return;
    };
    if b.add(sig, idx) {
        cov.duplicate_aliases += 1;
    }
    cov.native_supported += 1;
}

pub fn parse_ndb(
    bytes: &[u8],
    cov: &mut SourceCoverage,
    b: &mut BodyBuilders,
    meta: &mut RuleTable,
    keep: &mut dyn FnMut(usize, &[u8], &str) -> bool,
) {
    for (lineno, line) in lines(bytes) {
        cov.physical_lines += 1;
        if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
            cov.non_rule_lines += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            cov.invalid("not_utf8");
            continue;
        };
        let f: Vec<&str> = text.split(':').collect();
        if !(4..=6).contains(&f.len()) {
            cov.invalid("field_count");
            continue;
        }
        let (name, target, offset, sig) = (f[0].trim(), f[1].trim(), f[2].trim(), f[3].trim());
        if name.is_empty() {
            cov.invalid("empty_name");
            continue;
        }
        if !f[4..].iter().all(|x| digits(x.trim())) {
            cov.invalid("functionality_level");
            continue;
        }
        let target = if target == "*" {
            0
        } else if digits(target) {
            target.parse::<u32>().unwrap()
        } else {
            cov.invalid("target_type");
            continue;
        };
        if target >= 13 {
            cov.invalid("target_type");
            continue;
        }
        // Validate syntax first so malformed content is "invalid" even for unsupported targets.
        let off = match parse_offset(offset) {
            Ok(o) => o,
            Err(r) => {
                reject(cov, r);
                continue;
            }
        };
        let parsed = parse_content(sig.as_bytes(), off);
        if let Err(Reject::Invalid(k)) = parsed {
            cov.invalid(k);
            continue;
        }
        if !matches!(target, 0 | 3 | 7) {
            cov.unsupported(target_reason(target));
            continue;
        }
        let sig = match parsed {
            Ok(s) => s,
            Err(r) => {
                reject(cov, r);
                continue;
            }
        };
        if f.len() == 6 {
            cov.unsupported("max_flevel");
            continue;
        }
        let set = match target {
            3 => &mut b.html,
            7 => &mut b.text,
            _ => &mut b.raw,
        };
        if target != 0 {
            if off != Offset::Any {
                cov.unsupported("normalized_offset");
                continue;
            }
            if normalize::unmatchable(&sig) {
                cov.unsupported("normalized_unmatchable");
                continue;
            }
            if target == 3 && normalize::needs_script_view(&sig) {
                cov.unsupported("normalized_script");
                continue;
            }
        }
        add(cov, set, meta, (lineno, name, line), sig, keep);
    }
}

pub fn parse_lmd_hex(
    bytes: &[u8],
    cov: &mut SourceCoverage,
    b: &mut BodyBuilder,
    meta: &mut RuleTable,
    keep: &mut dyn FnMut(usize, &[u8], &str) -> bool,
) {
    for (lineno, line) in lines(bytes) {
        cov.physical_lines += 1;
        if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
            cov.non_rule_lines += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            cov.invalid("not_utf8");
            continue;
        };
        let Some((hex, name)) = text.split_once(':') else {
            cov.invalid("field_count");
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            cov.invalid("empty_name");
            continue;
        }
        match parse_content(hex.trim().as_bytes(), Offset::Any) {
            Ok(sig) => add(cov, b, meta, (lineno, name, line), sig, keep),
            Err(r) => reject(cov, r),
        }
    }
}
