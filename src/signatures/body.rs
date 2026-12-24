// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Body-signature grammar and bounded matcher shared by ClamAV .ndb and LMD HEX
// Implements: ADR-038, R34
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — grammar and matcher implementation, fuzz and boundary tests
// Assisted-by: Claude Code (Anthropic) — subsignatures of logical rules: letter case, wide, full word, counts
// =============================================================================
//! Body-signature grammar and matcher shared by ClamAV `.ndb` and LMD HEX
//! (ADR-038, feed register §Format contract).
//!
//! Supported content tokens: hex bytes (case-insensitive), `??`, nibble
//! wildcards `a?` / `?a`, bounded gaps `{n}`, `{-n}`, `{n-m}`, `[x-y]`
//! (ClamAV placement rules, y ≤ 32) and unbounded gaps `*`, `{n-}`.
//! Everything else is classified as unsupported (never weakened) or invalid.
//!
//! Semantics: a signature is a sequence of *parts* separated by unbounded
//! gaps. Parts match in order and do not overlap: part k starts at or after
//! the end of part k-1 plus the gap minimum. Within a part, bounded gaps are
//! exact ranges. An offset constrains the start of part 0. Matching is
//! existential and exhaustive (a superset of ClamAV, which tracks only the
//! last 8 part end positions). Every part needs a static run of ≥ 2 bytes,
//! which is its *anchor*.
//!
//! Anchor selection: each signature is probed on ONE anchor, the static run
//! of its strongest part (longest; equal lengths broken by a compiled-in
//! byte-rarity table, then the first part). Every part keeps its own anchor
//! (longest static run of the part, first on ties) for verification.
//!
//! Matching (verify-on-hit, no hit storage): a first pass probes the
//! signature anchors with the prefix-window index (below). A single-part
//! signature is verified on the hit and resolved at its first match. A
//! multi-part signature whose anchor occurs is armed; if any is armed, one
//! ordered pass over the part anchors of the multi-part signatures verifies
//! the armed ones part by part, holding only the earliest valid end per part.
//! The result equals the reference (collect every part hit, sort, verify per
//! signature), and memory is bounded by the signature set, not by the hits.
//! A signature whose best anchor is shorter than 4 bytes is still verified on
//! each hit (within its offset window if it has one); the per-file work budget
//! bounds the cost and its exhaustion is reported (PARTIAL), never dropped.
//! Each pass also counts the hits it handles against `HIT_BUDGET`, so the CPU
//! of a file is bounded (probes over the body, at most `HIT_BUDGET` hits per
//! pass, at most `WORK_BUDGET` verification steps); every limit is reported.
//!
//! Prefix-window index (P2, IMVSCAN-P2 HEX investigation): at each position
//! a cache-friendly bitmap keyed by the next 2, 3 or 4 bytes (the anchor's
//! prefix window) is probed and full anchors are compared only on a bitmap
//! hit; it reports exactly the hit set of an overlapping Aho-Corasick scan.
//! The reference oracle (`BodyBuilder::build_reference`) is the P1 matcher:
//! Aho-Corasick over every part anchor, collect, sort, verify. Verification
//! of wildcards, gaps, nibbles and offsets is shared by both.
//!
//! Subsignatures of logical rules ([`super::logical`]) are signatures of the same set and
//! share data with equal body rules. Letters that match in either case have an index of
//! their own, on capitals. Occurrences are counted only for a signature whose rule needs
//! more than their presence, and only as far as it needs them.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use serde::Serialize;

use super::logical::{Logical, SubHit};
use crate::governor::Stop;

/// Maximum width (max − min) of a bounded gap. Wider ranges are unsupported in P1.
pub const MAX_RANGE_WIDTH: usize = 65_536;
/// Maximum decoded length of one part (ClamAV: UINT16_MAX).
pub const MAX_PART_LEN: usize = 65_535;
/// Minimum static run per part (ClamAV `ac_mindepth`).
pub const MIN_STATIC: usize = 2;
/// Verification work budget per file (candidate positions examined).
pub const WORK_BUDGET: u64 = 50_000_000;
/// Anchor hits per file before the budget is declared exceeded: hits stored by the
/// reference matcher and the `anchor_hits` diagnostic; hits handled (never stored) by each
/// pass of the default matcher. Exceeding it is reported (PARTIAL, match_budget).
pub const HIT_BUDGET: usize = 20_000_000;

/// Mask of a letter that matches in either case: the two cases differ in this one bit.
const EITHER_CASE: u8 = 0xDF;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Elem {
    /// Bytes with per-byte mask (0xFF fixed, 0xF0/0x0F nibble, 0x00 any, [`EITHER_CASE`]
    /// a letter in either case, stored as a capital).
    /// `mask` is `None` exactly when every byte is fixed (canonical form, so
    /// equality-based deduplication is unaffected).
    Seg {
        bytes: Box<[u8]>,
        mask: Option<Box<[u8]>>,
    },
    Gap {
        min: usize,
        max: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Part {
    pub elems: Box<[Elem]>,
    anchor_elem: u32,
    anchor_off: u32,
    anchor_len: u32,
    /// Letters of the signature match in either case (the same for every part of one).
    fold: bool,
    /// The byte before the part's start / after its end is not a letter or digit, or there
    /// is none (full word; set on the first / last part only).
    word_start: bool,
    word_end: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Offset {
    Any,
    /// Start of match in [start, start + shift].
    Abs {
        start: usize,
        shift: usize,
    },
    /// Start of match in [size − back, size − back + shift].
    Eof {
        back: usize,
        shift: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BodySig {
    pub parts: Box<[Part]>,
    /// Minimum distance before part i+1 (unbounded maximum).
    pub sep_min: Box<[usize]>,
    pub offset: Offset,
}

/// Parse failure classification: `Unsupported` = documented semantics we do not
/// implement (counted, never weakened); `Invalid` = malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    Unsupported(&'static str),
    Invalid(&'static str),
}

enum Tok {
    Byte(u8, u8),
    Gap(usize, usize),
    Bracket(usize, usize),
    Unbounded(usize),
}

fn hexval(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn num(s: &[u8]) -> Result<usize, Reject> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) || s.len() > 9 {
        return Err(Reject::Invalid("gap_number"));
    }
    Ok(std::str::from_utf8(s).unwrap().parse().unwrap())
}

fn tokenize(s: &[u8]) -> Result<Vec<Tok>, Reject> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b'*' => {
                out.push(Tok::Unbounded(0));
                i += 1;
            }
            b'{' => {
                let end = s[i..].iter().position(|&b| b == b'}').ok_or(Reject::Invalid("unterminated_brace"))? + i;
                let body = &s[i + 1..end];
                let tok = if let Some(rest) = body.strip_prefix(b"-") {
                    Tok::Gap(0, num(rest)?)
                } else if let Some(p) = body.iter().position(|&b| b == b'-') {
                    let (a, b) = (&body[..p], &body[p + 1..]);
                    let n = num(a)?;
                    if b.is_empty() {
                        Tok::Unbounded(n)
                    } else {
                        let m = num(b)?;
                        if m < n {
                            return Err(Reject::Invalid("gap_range_order"));
                        }
                        Tok::Gap(n, m)
                    }
                } else {
                    let n = num(body)?;
                    if n == 0 {
                        // ClamAV treats {0} as an unbounded separator; ambiguous → not supported.
                        return Err(Reject::Unsupported("zero_jump"));
                    }
                    Tok::Gap(n, n)
                };
                out.push(tok);
                i = end + 1;
            }
            b'[' => {
                let end = s[i..].iter().position(|&b| b == b']').ok_or(Reject::Invalid("unterminated_bracket"))? + i;
                let body = &s[i + 1..end];
                let (x, y) = match body.iter().position(|&b| b == b'-') {
                    Some(p) => (num(&body[..p])?, num(&body[p + 1..])?),
                    None => {
                        let n = num(body)?;
                        (n, n)
                    }
                };
                if x > y || y > 32 {
                    return Err(Reject::Invalid("bracket_range"));
                }
                out.push(Tok::Bracket(x, y));
                i = end + 1;
            }
            b'(' => {
                let close = s[i..].iter().position(|&b| b == b')').map(|p| p + i);
                if let Some(cl) = close
                    && cl == i + 2
                    && matches!(s[i + 1], b'B' | b'L' | b'W')
                {
                    return Err(Reject::Unsupported("char_class"));
                }
                return Err(Reject::Unsupported("alternation"));
            }
            b'!' => return Err(Reject::Unsupported("negation")),
            b'~' => return Err(Reject::Unsupported("byte_negation")),
            _ => {
                if i + 1 >= s.len() {
                    return Err(Reject::Invalid("hex"));
                }
                let (a, b) = (s[i], s[i + 1]);
                let tok = match (a, b) {
                    (b'?', b'?') => Tok::Byte(0, 0),
                    (b'?', d) => Tok::Byte(hexval(d).ok_or(Reject::Invalid("hex"))?, 0x0F),
                    (d, b'?') => Tok::Byte(hexval(d).ok_or(Reject::Invalid("hex"))? << 4, 0xF0),
                    (h, l) => Tok::Byte((hexval(h).ok_or(Reject::Invalid("hex"))? << 4) | hexval(l).ok_or(Reject::Invalid("hex"))?, 0xFF),
                };
                out.push(tok);
                i += 2;
            }
        }
    }
    Ok(out)
}

/// Parse ClamAV hex content (`.ndb` field 4, LMD HEX field 1).
pub fn parse_content(content: &[u8], offset: Offset) -> Result<BodySig, Reject> {
    if content.is_empty() {
        return Err(Reject::Invalid("empty_signature"));
    }
    let toks = tokenize(content)?;
    // Split into parts on unbounded gaps (consecutive gaps collapse, minimums add).
    let mut parts_toks: Vec<Vec<Tok>> = vec![Vec::new()];
    let mut sep_min = Vec::new();
    for t in toks {
        match t {
            Tok::Unbounded(n) => {
                if parts_toks.last().unwrap().is_empty() {
                    if parts_toks.len() == 1 {
                        return Err(Reject::Unsupported("edge_gap"));
                    }
                    *sep_min.last_mut().unwrap() += n;
                } else {
                    sep_min.push(n);
                    parts_toks.push(Vec::new());
                }
            }
            other => parts_toks.last_mut().unwrap().push(other),
        }
    }
    if parts_toks.last().unwrap().is_empty() {
        return Err(Reject::Unsupported("edge_gap"));
    }
    let mut parts = Vec::with_capacity(parts_toks.len());
    for pt in parts_toks {
        parts.push(build_part(pt)?);
    }
    Ok(BodySig { parts: parts.into_boxed_slice(), sep_min: sep_min.into_boxed_slice(), offset })
}

fn build_part(toks: Vec<Tok>) -> Result<Part, Reject> {
    if matches!(toks.first(), Some(Tok::Gap(..) | Tok::Bracket(..))) || matches!(toks.last(), Some(Tok::Gap(..) | Tok::Bracket(..))) {
        return Err(Reject::Unsupported("edge_gap"));
    }
    // ClamAV [x-y] placement: single byte on one side of the bracket at the part edge.
    let nb = toks.len();
    for (i, t) in toks.iter().enumerate() {
        if let Tok::Bracket(..) = t {
            let prefix_single = i == 1;
            let suffix_single = i == nb - 2;
            if !(prefix_single || suffix_single) {
                return Err(Reject::Invalid("bracket_placement"));
            }
        }
    }
    let mut elems: Vec<B> = Vec::new();
    let mut len = 0usize;
    for t in toks {
        match t {
            Tok::Byte(b, m) => {
                len += 1;
                if let Some(B::Seg(bytes, mask)) = elems.last_mut() {
                    bytes.push(b);
                    mask.push(m);
                } else {
                    elems.push(B::Seg(vec![b], vec![m]));
                }
            }
            Tok::Gap(min, max) | Tok::Bracket(min, max) => {
                if max - min > MAX_RANGE_WIDTH {
                    return Err(Reject::Unsupported("large_range"));
                }
                len += max;
                if let Some(B::Gap(a, b)) = elems.last_mut() {
                    *a += min;
                    *b += max;
                } else {
                    elems.push(B::Gap(min, max));
                }
            }
            Tok::Unbounded(_) => unreachable!(),
        }
    }
    if len > MAX_PART_LEN {
        return Err(Reject::Invalid("part_too_long"));
    }
    Part::new(elems)
}

/// Growable build form of a part: (bytes, mask) runs or gaps.
enum B {
    Seg(Vec<u8>, Vec<u8>),
    Gap(usize, usize),
}

/// Appends the bytes and masks that replace one (byte, mask).
type Rewrite = dyn Fn(u8, u8, &mut Vec<u8>, &mut Vec<u8>);

impl Part {
    fn new(elems: Vec<B>) -> Result<Part, Reject> {
        let fixed = |m: u8| m == 0xFF || m == EITHER_CASE;
        // Anchor: longest fully static run (first on ties).
        let mut best: Option<(usize, usize, usize)> = None; // (elem, off, len)
        for (ei, e) in elems.iter().enumerate() {
            if let B::Seg(_, mask) = e {
                let mut i = 0;
                while i < mask.len() {
                    if fixed(mask[i]) {
                        let j = mask[i..].iter().position(|&m| !fixed(m)).map(|p| p + i).unwrap_or(mask.len());
                        if best.is_none_or(|b| j - i > b.2) {
                            best = Some((ei, i, j - i));
                        }
                        i = j;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        let Some((ae, ao, al)) = best.filter(|b| b.2 >= MIN_STATIC) else {
            return Err(Reject::Invalid("no_static_2"));
        };
        // Compact, exact-size storage (part length ≤ MAX_PART_LEN, so u32 fields cannot overflow).
        let elems: Box<[Elem]> = elems
            .into_iter()
            .map(|e| match e {
                B::Seg(bytes, mask) => {
                    let mask = if mask.iter().all(|&m| m == 0xFF) { None } else { Some(mask.into_boxed_slice()) };
                    Elem::Seg { bytes: bytes.into_boxed_slice(), mask }
                }
                B::Gap(min, max) => Elem::Gap { min, max },
            })
            .collect();
        let (anchor_elem, anchor_off, anchor_len) = (ae as u32, ao as u32, al as u32);
        Ok(Part { elems, anchor_elem, anchor_off, anchor_len, fold: false, word_start: false, word_end: false })
    }

    /// The part with every (byte, mask) replaced by what `f` appends for it.
    fn rewritten(&self, f: &Rewrite) -> Result<Part, Reject> {
        let elems = self.elems.iter().map(|e| match e {
            Elem::Gap { min, max } => B::Gap(*min, *max),
            Elem::Seg { bytes, mask } => {
                let (mut b, mut m) = (Vec::with_capacity(bytes.len()), Vec::with_capacity(bytes.len()));
                for (i, &v) in bytes.iter().enumerate() {
                    f(v, mask.as_ref().map_or(0xFF, |m| m[i]), &mut b, &mut m);
                }
                B::Seg(b, m)
            }
        });
        Part::new(elems.collect())
    }
}

impl BodySig {
    fn rewritten(&self, f: &Rewrite) -> Result<BodySig, Reject> {
        let parts = self.parts.iter().map(|p| p.rewritten(f)).collect::<Result<_, _>>()?;
        Ok(BodySig { parts, sep_min: self.sep_min.clone(), offset: self.offset })
    }

    fn has_nibble(&self) -> bool {
        let nibble = |m: &u8| matches!(m, 0xF0 | 0x0F);
        self.parts.iter().flat_map(|p| &p.elems).any(|e| matches!(e, Elem::Seg { mask: Some(m), .. } if m.iter().any(nibble)))
    }

    /// The signature with its letters matching in either case. A half-byte wildcard has no
    /// documented meaning here.
    pub fn any_case(&self) -> Result<BodySig, Reject> {
        if self.has_nibble() {
            return Err(Reject::Unsupported("modifier_nocase_nibble"));
        }
        let mut s = self.rewritten(&|v, m, b, mask| {
            let letter = m == 0xFF && v.is_ascii_alphabetic();
            b.push(if letter { v.to_ascii_uppercase() } else { v });
            mask.push(if letter { EITHER_CASE } else { m });
        })?;
        let letters = |e: &Elem| matches!(e, Elem::Seg { mask: Some(m), .. } if m.contains(&EITHER_CASE));
        let fold = s.parts.iter().flat_map(|p| &p.elems).any(letters);
        s.parts.iter_mut().for_each(|p| p.fold = fold);
        Ok(s)
    }

    /// The signature with a NUL after every byte it names. Wildcards stay as they are, as
    /// documented; for a half-byte wildcard that is not clear.
    pub fn wide(&self) -> Result<BodySig, Reject> {
        if self.has_nibble() {
            return Err(Reject::Unsupported("modifier_wide_nibble"));
        }
        let mut s = self.rewritten(&|v, m, b, mask| {
            b.push(v);
            mask.push(m);
            if m != 0 {
                b.push(0);
                mask.push(0xFF);
            }
        })?;
        for (p, old) in s.parts.iter_mut().zip(&self.parts) {
            p.fold = old.fold;
        }
        let len = |p: &Part| p.elems.iter().map(Elem::max_len).sum::<usize>();
        if s.parts.iter().any(|p| len(p) > MAX_PART_LEN) { Err(Reject::Unsupported("modifier_wide_length")) } else { Ok(s) }
    }

    /// The signature as a full word: no letter or digit directly before or after it.
    pub fn full_word(mut self) -> BodySig {
        if let Some(p) = self.parts.first_mut() {
            p.word_start = true;
        }
        if let Some(p) = self.parts.last_mut() {
            p.word_end = true;
        }
        self
    }

    /// Whether every occurrence has the same length, so that occurrences can be counted.
    pub fn fixed_length(&self) -> bool {
        self.parts.len() == 1 && self.parts[0].elems.iter().all(|e| !matches!(e, Elem::Gap { min, max } if min != max))
    }

    fn fold(&self) -> bool {
        self.parts[0].fold
    }
}

impl Elem {
    fn max_len(&self) -> usize {
        match self {
            Elem::Seg { bytes, .. } => bytes.len(),
            Elem::Gap { max, .. } => *max,
        }
    }
}

impl Part {
    /// The fixed bytes used to locate this part (longest fully static run).
    pub fn anchor(&self) -> &[u8] {
        match &self.elems[self.anchor_elem as usize] {
            Elem::Seg { bytes, .. } => &bytes[self.anchor_off as usize..(self.anchor_off + self.anchor_len) as usize],
            Elem::Gap { .. } => unreachable!("anchor element is always a byte segment"),
        }
    }
}

/// Parse a ClamAV offset field (P1 subset: `*`, `n`, `n,m`, `EOF-n`, `EOF-n,m`).
pub fn parse_offset(s: &str) -> Result<Offset, Reject> {
    if s == "*" {
        return Ok(Offset::Any);
    }
    if s.len() > 64 {
        return Err(Reject::Invalid("offset"));
    }
    let (base, shift) = match s.split_once(',') {
        Some((b, sh)) => (b, num(sh.as_bytes()).map_err(|_| Reject::Invalid("offset"))?),
        None => (s, 0),
    };
    if let Some(n) = base.strip_prefix("EOF-") {
        return Ok(Offset::Eof { back: num(n.as_bytes()).map_err(|_| Reject::Invalid("offset"))?, shift });
    }
    if base.starts_with("EP") || base.starts_with('S') {
        return Err(Reject::Unsupported("offset_executable"));
    }
    if base.starts_with("VI") || base.starts_with('$') {
        return Err(Reject::Unsupported("offset_special"));
    }
    Ok(Offset::Abs { start: num(base.as_bytes()).map_err(|_| Reject::Invalid("offset"))?, shift })
}

// ───────────────────────────── matcher ─────────────────────────────

/// Static byte-rarity weights (higher = rarer in typical executables, archives and text).
/// Compiled in, no data dependency. Used only to break ties between anchors of equal
/// length when a signature's probed part is chosen.
const RARITY: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = if b == 0x00 {
            0
        } else if b == 0xFF {
            1
        } else if b <= 0x0F || matches!(b, 0x20 | 0x24 | 0x48 | 0x83 | 0x89 | 0x8B | 0x90 | 0xCC | 0xE8) {
            2
        } else if b.is_ascii_digit() || b.is_ascii_lowercase() {
            3
        } else if b < 0x7F {
            4
        } else {
            5
        };
        i += 1;
    }
    t
};

/// Tie-break score of an anchor: sum of byte rarities; a byte equal to its predecessor
/// scores 0, so a run of one repeated byte ranks below a varied run of equal length.
fn rarity_score(a: &[u8]) -> u32 {
    let mut prev: Option<u8> = None;
    let mut sum = 0u32;
    for &b in a {
        if prev != Some(b) {
            sum += u32::from(RARITY[b as usize]);
        }
        prev = Some(b);
    }
    sum
}

impl Part {
    /// Largest distance from the start of the part to its anchor.
    fn lead_max(&self) -> usize {
        let lead: usize = self.elems[..self.anchor_elem as usize].iter().map(Elem::max_len).sum();
        lead + self.anchor_off as usize
    }

    /// The anchor's whole byte segment (including its masked bytes) matches with the
    /// anchor at `h`. Necessary for any occurrence; costs no verification work.
    #[inline]
    fn anchor_seg_at(&self, buf: &[u8], h: usize) -> bool {
        match (h.checked_sub(self.anchor_off as usize), &self.elems[self.anchor_elem as usize]) {
            (Some(s), Elem::Seg { bytes, mask }) => seg_at(buf, s, bytes, mask.as_deref()),
            _ => false,
        }
    }
}

impl BodySig {
    /// Index of the probed part: longest anchor, then the rarest bytes, then the first.
    pub fn strong_part(&self) -> usize {
        let mut best = (0usize, (0usize, 0u32));
        for (i, p) in self.parts.iter().enumerate() {
            let key = (p.anchor_len as usize, rarity_score(p.anchor()));
            if key > best.1 {
                best = (i, key);
            }
        }
        best.0
    }

    /// Allowed start range of part 0 in a buffer of `n` bytes (`None`: cannot match).
    #[inline]
    fn window(&self, n: usize) -> Option<(usize, usize)> {
        match self.offset {
            Offset::Any => Some((0, usize::MAX)),
            Offset::Abs { start, shift } => Some((start, start.saturating_add(shift))),
            Offset::Eof { back, shift } => n.checked_sub(back).map(|s| (s, s.saturating_add(shift))),
        }
    }

    /// Single-part signature with its anchor at `h`: start and end of the first occurrence
    /// that starts in the window.
    fn single_at(&self, buf: &[u8], h: usize, w: &mut Work) -> Result<Option<(usize, usize)>, Unfinished> {
        let Some((lo, hi)) = self.window(buf.len()) else { return Ok(None) };
        let part = &self.parts[0];
        // The part starts at or before its anchor and at most lead_max before it.
        if h < lo || (hi != usize::MAX && h > hi.saturating_add(part.lead_max())) {
            return Ok(None);
        }
        Ok(part.occurrence(buf, h, w)?.and_then(|(starts, ends)| part.accept(buf, &starts, &ends, lo, hi)))
    }
}

/// Aggregate anchor-quality accounting of a compiled body-signature set (no per-hit data).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorQuality {
    /// Unique body signatures.
    pub signatures: u64,
    /// Signatures with more than one part (two-stage strategy: probe, then verify in order).
    pub multi_part: u64,
    /// Signatures by the length of the probed anchor (strongest part): 2, 3, 4–8, ≥ 9 bytes.
    pub anchor_2: u64,
    pub anchor_3: u64,
    pub anchor_4_8: u64,
    pub anchor_9_plus: u64,
    /// Multi-part signatures probed on a longer anchor than their weakest part's.
    pub reanchored: u64,
    /// Weak signatures (probed anchor < 4 bytes): verified on every hit within the per-file
    /// work budget (exhaustion = PARTIAL coverage, reason match_budget). Offset-bounded ones
    /// only verify hits inside their offset window.
    pub weak_offset_bounded: u64,
    pub weak_unbounded: u64,
}

impl AnchorQuality {
    /// Add the counts of another set.
    pub fn add(&mut self, o: &AnchorQuality) {
        self.signatures += o.signatures;
        self.multi_part += o.multi_part;
        self.anchor_2 += o.anchor_2;
        self.anchor_3 += o.anchor_3;
        self.anchor_4_8 += o.anchor_4_8;
        self.anchor_9_plus += o.anchor_9_plus;
        self.reanchored += o.reanchored;
        self.weak_offset_bounded += o.weak_offset_bounded;
        self.weak_unbounded += o.weak_unbounded;
    }

    fn of(sigs: &[BodySig]) -> AnchorQuality {
        let mut q = AnchorQuality { signatures: sigs.len() as u64, ..Default::default() };
        for s in sigs {
            let len = s.parts[s.strong_part()].anchor_len as usize;
            match len {
                0..=2 => q.anchor_2 += 1,
                3 => q.anchor_3 += 1,
                4..=8 => q.anchor_4_8 += 1,
                _ => q.anchor_9_plus += 1,
            }
            if s.parts.len() > 1 {
                q.multi_part += 1;
                if s.parts.iter().any(|p| (p.anchor_len as usize) < len) {
                    q.reanchored += 1;
                }
            }
            if len < 4 {
                if matches!(s.offset, Offset::Any) {
                    q.weak_unbounded += 1;
                } else {
                    q.weak_offset_bounded += 1;
                }
            }
        }
        q
    }
}

pub struct BodySet {
    matcher: Matcher,
    sigs: Vec<BodySig>,
    /// sig → first rule metadata index; further duplicate aliases in `aliases` (add order).
    rules: Vec<u32>,
    aliases: HashMap<u32, Vec<u32>>,
    /// Distinct per-part anchors (the unique-anchor figure of the rule summary).
    part_anchors: usize,
    quality: AnchorQuality,
    /// (sig, subsignature) pairs of the logical rules, sorted.
    subs: Vec<(u32, u32)>,
    /// Signatures whose occurrences are counted → (index of the counter, highest count needed).
    counted: HashMap<u32, (u32, u32)>,
    logical: Logical,
}

// One matcher per loaded rule set: the size difference between the variants is irrelevant.
#[allow(clippy::large_enum_variant)]
enum Matcher {
    /// Default: the signatures matched byte for byte, then those with letters in either case.
    /// A signature is in exactly one of the two.
    Default([Anchors; 2]),
    /// Reference oracle (P1 implementation): overlapping Aho-Corasick over every part
    /// anchor, every hit collected and sorted, then verified per signature.
    Reference { ac: Option<AhoCorasick>, users: AnchorUsers },
}

/// The anchor indexes of one class of signatures.
struct Anchors {
    /// One anchor per signature (its strongest part), verified on hit.
    primary: Option<(PrefixIndex, AnchorUsers)>,
    /// Every part anchor of the multi-part signatures, scanned in position order only for
    /// files in which such a signature's primary anchor occurred.
    parts: Option<(PrefixIndex, AnchorUsers)>,
}

/// anchor id → (sig, part) pairs, compressed rows: pairs[start[a]..start[a + 1]].
struct AnchorUsers {
    start: Vec<u32>,
    pairs: Vec<(u32, u16)>,
}

impl AnchorUsers {
    #[inline]
    fn of(&self, anchor: u32) -> &[(u32, u16)] {
        &self.pairs[self.start[anchor as usize] as usize..self.start[anchor as usize + 1] as usize]
    }
}

/// Distinct anchors of the given (sig, part) pairs and their users (pair order kept per anchor).
fn group(sigs: &[BodySig], pairs: impl Iterator<Item = (u32, u16)>) -> (Vec<Vec<u8>>, AnchorUsers) {
    let mut anchors: Vec<Vec<u8>> = Vec::new();
    let mut aidx: HashMap<&[u8], u32> = HashMap::new();
    let mut triples: Vec<(u32, u32, u16)> = Vec::new(); // (anchor, sig, part)
    for (si, pi) in pairs {
        let a = sigs[si as usize].parts[pi as usize].anchor();
        let id = *aidx.entry(a).or_insert_with(|| {
            anchors.push(a.to_vec());
            anchors.len() as u32 - 1
        });
        triples.push((id, si, pi));
    }
    // Stable by anchor: per-anchor pair order equals insertion order.
    triples.sort_by_key(|t| t.0);
    let mut start = vec![0u32; anchors.len() + 1];
    for t in &triples {
        start[t.0 as usize + 1] += 1;
    }
    for i in 0..anchors.len() {
        start[i + 1] += start[i];
    }
    let pairs = triples.into_iter().map(|(_, s, p)| (s, p)).collect();
    (anchors, AnchorUsers { start, pairs })
}

fn all_parts(sigs: &[BodySig]) -> impl Iterator<Item = (u32, u16)> + '_ {
    sigs.iter().enumerate().flat_map(|(i, s)| (0..s.parts.len()).map(move |p| (i as u32, p as u16)))
}

#[derive(Default)]
pub struct BodyBuilder {
    sigs: Vec<BodySig>,
    rules: Vec<u32>,
    aliases: HashMap<u32, Vec<u32>>,
    /// Signature hash → first sig with that hash; `chain` links further sigs with
    /// the same hash (no clone of a signature is retained).
    index: HashMap<u64, u32>,
    chain: Vec<u32>,
    subs: Vec<(u32, u32)>,
    counted: HashMap<u32, (u32, u32)>,
    /// Logical rules whose subsignatures are in this set.
    pub logical: Logical,
    /// Identities of the logical rules added so far (only while the set is built).
    pub(super) logical_seen: HashSet<[u8; 16]>,
}

/// One builder per kind of content. A rule goes into exactly one of them, so a rule written
/// for normalised content is never tried on the bytes of the file, nor the other way round.
#[derive(Default)]
pub struct BodyBuilders {
    pub raw: BodyBuilder,
    pub text: BodyBuilder,
    pub html: BodyBuilder,
}

const NONE: u32 = u32::MAX;

fn sig_hash(s: &BodySig) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

impl BodyBuilder {
    /// Add a parsed signature for rule `rule_idx`. Returns true if it is a duplicate alias.
    pub fn add(&mut self, sig: BodySig, rule_idx: u32) -> bool {
        let i = self.intern(sig);
        let first = &mut self.rules[i as usize];
        if *first == NONE {
            // New, or so far only the subsignature of logical rules.
            *first = rule_idx;
            return false;
        }
        self.aliases.entry(i).or_default().push(rule_idx);
        true
    }

    /// Add a parsed signature as subsignature `sub` of a logical rule, which needs its number
    /// of occurrences up to `count` (1: only whether it occurs). Data is shared with an equal
    /// signature.
    pub fn add_sub(&mut self, sig: BodySig, sub: u32, count: u32) {
        let i = self.intern(sig);
        self.subs.push((i, sub));
        if count > 1 {
            let n = self.counted.len() as u32;
            let c = self.counted.entry(i).or_insert((n, 0));
            c.1 = c.1.max(count);
        }
    }

    /// The index of `sig`, added without a rule if it is new.
    fn intern(&mut self, sig: BodySig) -> u32 {
        let h = sig_hash(&sig);
        let new = self.sigs.len() as u32;
        let head = *self.index.entry(h).or_insert(new);
        let mut i = head;
        while i != new && i != NONE {
            if self.sigs[i as usize] == sig {
                return i;
            }
            i = self.chain[i as usize];
        }
        // New signature: link it after the head of its hash bucket.
        if head == new {
            self.chain.push(NONE);
        } else {
            self.chain.push(self.chain[head as usize]);
            self.chain[head as usize] = new;
        }
        self.sigs.push(sig);
        self.rules.push(NONE);
        new
    }

    fn compact(&mut self) {
        self.index = HashMap::new();
        self.chain = Vec::new();
        self.logical_seen = HashSet::new();
        self.sigs.shrink_to_fit();
        self.rules.shrink_to_fit();
        self.subs.sort_unstable();
        self.subs.shrink_to_fit();
        self.logical.shrink_to_fit();
    }

    fn finish(self, matcher: Matcher, part_anchors: usize) -> BodySet {
        let quality = AnchorQuality::of(&self.sigs);
        let BodyBuilder { sigs, rules, aliases, subs, counted, logical, .. } = self;
        BodySet { matcher, sigs, rules, aliases, part_anchors, quality, subs, counted, logical }
    }

    /// Build the default matcher: signature-level anchoring on the strongest part,
    /// verify-on-hit, and an ordered second pass for multi-part signatures.
    pub fn build(mut self) -> Result<BodySet, aho_corasick::BuildError> {
        self.compact();
        let part_anchors = all_parts(&self.sigs)
            .map(|(s, p)| (self.sigs[s as usize].fold(), self.sigs[s as usize].parts[p as usize].anchor()))
            .collect::<HashSet<_>>()
            .len();
        let sigs = &self.sigs;
        let anchors = |fold: bool| {
            let index = |(anchors, users): (Vec<Vec<u8>>, AnchorUsers), rare_key| {
                (!anchors.is_empty()).then(|| (PrefixIndex::new(&anchors, rare_key, fold), users))
            };
            let strong = sigs.iter().enumerate().filter(|(_, s)| s.fold() == fold).map(|(i, s)| (i as u32, s.strong_part() as u16));
            let primary = index(group(sigs, strong), true);
            // The second pass needs start order: prefix windows.
            let multi = all_parts(sigs).filter(|&(s, _)| sigs[s as usize].fold() == fold && sigs[s as usize].parts.len() > 1);
            Anchors { primary, parts: index(group(sigs, multi), false) }
        };
        let matcher = Matcher::Default([anchors(false), anchors(true)]);
        Ok(self.finish(matcher, part_anchors))
    }

    /// Build the P1 matcher (per-part Aho-Corasick anchors, collect, sort, verify): the
    /// reference oracle of the equivalence tests, for signatures matched byte for byte.
    #[doc(hidden)]
    pub fn build_reference(mut self) -> Result<BodySet, aho_corasick::BuildError> {
        self.compact();
        let (anchors, users) = group(&self.sigs, all_parts(&self.sigs));
        let ac = if anchors.is_empty() {
            None
        } else {
            let kind = if anchors.len() > 50_000 { Some(AhoCorasickKind::ContiguousNFA) } else { None };
            Some(AhoCorasick::builder().match_kind(MatchKind::Standard).kind(kind).build(&anchors)?)
        };
        let n = anchors.len();
        Ok(self.finish(Matcher::Reference { ac, users }, n))
    }
}

// ─────────────────────────── prefix-window index ───────────────────────────

const H: u64 = 0x9E37_79B9_7F4A_7C15;

/// Bitmap over a key space, plus an open-addressing table key → anchor ids.
struct Window {
    /// Window length in bytes (2, 3 or 4).
    w: usize,
    bits: Vec<u64>,
    /// Bitmap index = hash >> bshift (4-byte keys) or the key itself (2/3 bytes).
    bshift: u32,
    hashed: bool,
    /// Open addressing: slot → (key, start, end) into `ids`; `end == 0` = empty.
    slots: Vec<(u32, u32, u32)>,
    tshift: u32,
    ids: Vec<u32>,
}

impl Window {
    fn new(w: usize, groups: Vec<(u32, Vec<u32>)>) -> Window {
        let n = groups.len().max(1);
        let hashed = w == 4;
        // 4-byte keys: ≥ 32 bitmap bits per key (≈3% false probes), 2^16..2^27 bits.
        let bbits: u32 = if hashed { (usize::BITS - (n - 1).leading_zeros() + 5).clamp(16, 27) } else { 8 * w as u32 };
        let mut bits = vec![0u64; (1usize << bbits).div_ceil(64)];
        // Load factor 0.33–0.67 (linear probing).
        let tbits = (usize::BITS - (n + n / 2 - 1).leading_zeros()).max(4);
        let mut slots = vec![(0u32, 0u32, 0u32); 1usize << tbits];
        let mut ids = Vec::new();
        let (bshift, tshift) = (64 - bbits, 64 - tbits);
        for (key, list) in groups {
            let b = if hashed { ((key as u64).wrapping_mul(H) >> bshift) as usize } else { key as usize };
            bits[b >> 6] |= 1 << (b & 63);
            let mut s = ((key as u64).wrapping_mul(H) >> tshift) as usize;
            while slots[s].2 != 0 {
                s = (s + 1) & (slots.len() - 1);
            }
            let start = ids.len() as u32;
            ids.extend(list);
            slots[s] = (key, start, ids.len() as u32);
        }
        Window { w, bits, bshift, hashed, slots, tshift, ids }
    }

    #[inline]
    fn probe(&self, key: u32) -> Option<&[u32]> {
        let b = if self.hashed { ((key as u64).wrapping_mul(H) >> self.bshift) as usize } else { key as usize };
        if self.bits[b >> 6] & (1 << (b & 63)) == 0 {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut s = ((key as u64).wrapping_mul(H) >> self.tshift) as usize;
        loop {
            let (k, a, e) = self.slots[s];
            if e == 0 {
                return None;
            }
            if k == key {
                return Some(&self.ids[a as usize..e as usize]);
            }
            s = (s + 1) & mask;
        }
    }
}

struct PrefixIndex {
    /// Concatenated anchor bytes; anchor i = pool[off[i]..off[i + 1]].
    pool: Vec<u8>,
    off: Vec<u32>,
    /// Offset of the probed window inside anchor i (0 unless built with `rare_key`).
    kofs: Vec<u32>,
    /// Ascending window length.
    windows: Vec<Window>,
    /// Anchors hold capitals and match letters in either case.
    fold: bool,
}

/// Offset of the rarest 4-byte window of an anchor (first on ties). A key shared by
/// many anchors, or common in data (runs of 0x00), costs full compares at every
/// position where it occurs; a rare window keeps the probe selective.
fn rarest_window(a: &[u8]) -> usize {
    if a.len() <= 4 {
        return 0;
    }
    let mut best = (0usize, 0u32);
    for o in 0..=a.len() - 4 {
        let r = rarity_score(&a[o..o + 4]);
        if r > best.1 {
            best = (o, r);
        }
    }
    best.0
}

/// `key` with every letter a-z in it made a capital.
#[inline]
fn fold_key(key: u32) -> u32 {
    u32::from_be_bytes(key.to_be_bytes().map(|b| b.to_ascii_uppercase()))
}

#[inline]
fn key_at(buf: &[u8], p: usize, w: usize) -> u32 {
    match w {
        4 => u32::from_be_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]),
        3 => u32::from_be_bytes([0, buf[p], buf[p + 1], buf[p + 2]]),
        _ => u32::from_be_bytes([0, 0, buf[p], buf[p + 1]]),
    }
}

/// Positions of a pass between two looks at the stop request, also without any hit.
const STOP_BLOCK: usize = 1 << 16;

/// Runs `f` on `0..n` in blocks of positions. The content itself is not cut: an anchor that starts
/// in one block is compared across its end, so no hit is lost or seen twice. False: `f` returned
/// false, or `stop` was requested.
fn blocks(n: usize, stop: &Stop, f: &mut dyn FnMut(std::ops::Range<usize>) -> bool) -> bool {
    (0..n).step_by(STOP_BLOCK).all(|p| !stop.requested() && f(p..n.min(p + STOP_BLOCK)))
}

impl PrefixIndex {
    /// `rare_key`: probe each anchor on its rarest 4-byte window instead of its prefix
    /// (same hit set; occurrences are then reported out of start order, so `scan` only).
    /// `fold`: letters match in either case; the anchors must hold capitals.
    fn new(anchors: &[Vec<u8>], rare_key: bool, fold: bool) -> PrefixIndex {
        let mut pool = Vec::with_capacity(anchors.iter().map(Vec::len).sum());
        let mut off = Vec::with_capacity(anchors.len() + 1);
        let mut kofs = Vec::with_capacity(anchors.len());
        let mut by_w: [HashMap<u32, Vec<u32>>; 3] = Default::default();
        for (i, a) in anchors.iter().enumerate() {
            off.push(pool.len() as u32);
            pool.extend_from_slice(a);
            // Anchors are ≥ MIN_STATIC (2) bytes; window = min(len, 4).
            let w = a.len().min(4);
            let k = if rare_key { rarest_window(a) } else { 0 };
            kofs.push(k as u32);
            by_w[w - 2].entry(key_at(a, k, w)).or_default().push(i as u32);
        }
        off.push(pool.len() as u32);
        let mut windows = Vec::new();
        for (wi, m) in by_w.into_iter().enumerate() {
            if !m.is_empty() {
                let mut g: Vec<(u32, Vec<u32>)> = m.into_iter().collect();
                g.sort_unstable();
                windows.push(Window::new(wi + 2, g));
            }
        }
        PrefixIndex { pool, off, kofs, windows, fold }
    }

    #[inline]
    fn anchor(&self, id: u32) -> &[u8] {
        &self.pool[self.off[id as usize] as usize..self.off[id as usize + 1] as usize]
    }

    #[inline]
    fn hits_at(&self, win: &Window, buf: &[u8], p: usize, f: &mut dyn FnMut(u32, usize) -> bool) -> bool {
        let key = key_at(buf, p, win.w);
        if let Some(ids) = win.probe(if self.fold { fold_key(key) } else { key }) {
            for &id in ids {
                let Some(s) = p.checked_sub(self.kofs[id as usize] as usize) else { continue };
                let a = self.anchor(id);
                let equal = |b: &[u8]| if self.fold { b.eq_ignore_ascii_case(a) } else { b == a };
                if buf.len() - s >= a.len() && equal(&buf[s..s + a.len()]) && !f(id, s) {
                    return false;
                }
            }
        }
        true
    }

    /// Call `f(anchor_id, start)` for every occurrence of every anchor, one pass per
    /// window length. False: `f` returned false, or `stop` was requested (see [`blocks`]).
    fn scan(&self, buf: &[u8], stop: &Stop, f: &mut dyn FnMut(u32, usize) -> bool) -> bool {
        self.windows
            .iter()
            .filter(|win| buf.len() >= win.w)
            .all(|win| blocks(buf.len() - win.w + 1, stop, &mut |mut positions| positions.all(|p| self.hits_at(win, buf, p, f))))
    }

    /// As `scan`, in one merged pass: occurrences are reported in ascending start position
    /// (index built without `rare_key`).
    fn scan_ordered(&self, buf: &[u8], stop: &Stop, f: &mut dyn FnMut(u32, usize) -> bool) -> bool {
        blocks(buf.len(), stop, &mut |mut positions| {
            positions.all(|p| self.windows.iter().take_while(|win| buf.len() - p >= win.w).all(|win| self.hits_at(win, buf, p, f)))
        })
    }

    fn heap_bytes(&self) -> usize {
        self.pool.capacity()
            + self.off.capacity() * 4
            + self.kofs.capacity() * 4
            + self.windows.iter().map(|w| w.bits.capacity() * 8 + w.slots.capacity() * 12 + w.ids.capacity() * 4).sum::<usize>()
    }
}

/// Why work on the content of a file ended before it was finished: the result is partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfinished {
    /// The work budget of the file is used up.
    Budget,
    /// The scan was stopped or its deadline passed.
    Stopped,
}

/// Per-file verification budget. `used`: positions examined by verification (WORK_BUDGET).
/// `first` / `second`: (sig, part, position) hits handled by the default matcher's first and
/// second pass (HIT_BUDGET each). Each count is a subset of the hits the reference stores,
/// so the default matcher reports [`Unfinished::Budget`] only where the reference would too.
/// `eval`: steps of logical expressions ([`super::logical::EVAL_BUDGET`]).
#[derive(Default)]
struct Work {
    used: u64,
    first: u64,
    second: u64,
    eval: u64,
    /// Units since the last look at `stop`.
    unasked: u64,
    stop: Stop,
}

/// Units of matching work between two looks at the stop request (well below a millisecond).
const STOP_INTERVAL: u64 = 1 << 14;

impl Work {
    #[inline]
    fn spend(&mut self, n: u64) -> Result<(), Unfinished> {
        self.used += n;
        if self.used > WORK_BUDGET { Err(Unfinished::Budget) } else { self.ask(n) }
    }
    #[inline]
    fn hit_first(&mut self) -> Result<(), Unfinished> {
        self.first += 1;
        if self.first > HIT_BUDGET as u64 { Err(Unfinished::Budget) } else { self.ask(1) }
    }
    #[inline]
    fn hit_second(&mut self, n: usize) -> Result<(), Unfinished> {
        self.second += n as u64;
        if self.second > HIT_BUDGET as u64 { Err(Unfinished::Budget) } else { self.ask(n as u64) }
    }
    #[inline]
    fn ask(&mut self, n: u64) -> Result<(), Unfinished> {
        self.unasked += n;
        if self.unasked < STOP_INTERVAL {
            return Ok(());
        }
        self.unasked = 0;
        if self.stop.requested() { Err(Unfinished::Stopped) } else { Ok(()) }
    }
}

type Iv = Vec<(usize, usize)>; // inclusive intervals, sorted

fn norm(mut v: Iv) -> Iv {
    v.sort_unstable();
    let mut out: Iv = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

#[inline]
fn seg_at(buf: &[u8], p: usize, bytes: &[u8], mask: Option<&[u8]>) -> bool {
    if p + bytes.len() > buf.len() {
        return false;
    }
    let win = &buf[p..p + bytes.len()];
    match mask {
        None => win == bytes,
        Some(mask) => win.iter().zip(bytes.iter().zip(mask)).all(|(&b, (&v, &m))| b & m == v),
    }
}

impl Part {
    /// Given the anchor matched at `h`, return (possible starts, possible ends).
    fn occurrence(&self, buf: &[u8], h: usize, w: &mut Work) -> Result<Option<(Iv, Iv)>, Unfinished> {
        let s = match h.checked_sub(self.anchor_off as usize) {
            Some(s) => s,
            None => return Ok(None),
        };
        let ae = self.anchor_elem as usize;
        let Elem::Seg { bytes, mask } = &self.elems[ae] else { unreachable!() };
        w.spend(1)?;
        if !seg_at(buf, s, bytes, mask.as_deref()) {
            return Ok(None);
        }
        // Backward: possible starts of the part.
        let mut b: Iv = vec![(s, s)];
        for e in self.elems[..ae].iter().rev() {
            b = match e {
                Elem::Gap { min, max } => {
                    norm(b.into_iter().filter(|&(_, hi)| hi >= *min).map(|(lo, hi)| (lo.saturating_sub(*max), hi - min)).collect())
                }
                Elem::Seg { bytes, mask } => {
                    let mut out = Vec::new();
                    for (lo, hi) in b {
                        for end in lo..=hi {
                            w.spend(1)?;
                            if let Some(p) = end.checked_sub(bytes.len())
                                && seg_at(buf, p, bytes, mask.as_deref())
                            {
                                out.push((p, p));
                            }
                        }
                    }
                    norm(out)
                }
            };
            if b.is_empty() {
                return Ok(None);
            }
        }
        // Forward: possible ends (exclusive) of the part.
        let n = buf.len();
        let mut f: Iv = vec![(s + bytes.len(), s + bytes.len())];
        for e in &self.elems[ae + 1..] {
            f = match e {
                Elem::Gap { min, max } => {
                    norm(f.into_iter().filter(|&(lo, _)| lo + min <= n).map(|(lo, hi)| (lo + min, (hi + max).min(n))).collect())
                }
                Elem::Seg { bytes, mask } => {
                    let mut out = Vec::new();
                    for (lo, hi) in f {
                        for p in lo..=hi {
                            w.spend(1)?;
                            if seg_at(buf, p, bytes, mask.as_deref()) {
                                out.push((p + bytes.len(), p + bytes.len()));
                            }
                        }
                    }
                    norm(out)
                }
            };
            if f.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some((b, f)))
    }
}

/// The first position of `iv` in `lo..=hi` that satisfies `ok`.
fn first_in(iv: &Iv, lo: usize, hi: usize, ok: impl Fn(usize) -> bool) -> Option<usize> {
    iv.iter().find_map(|&(a, b)| (a.max(lo)..=b.min(hi)).find(|&p| ok(p)))
}

impl Part {
    /// First start in `lo..=hi` and first end of an occurrence that satisfy the part's word
    /// boundaries. Each start of one anchor position goes with each of its ends.
    fn accept(&self, buf: &[u8], starts: &Iv, ends: &Iv, lo: usize, hi: usize) -> Option<(usize, usize)> {
        let word = |i: usize| buf.get(i).is_some_and(u8::is_ascii_alphanumeric);
        let start = first_in(starts, lo, hi, |p| !(self.word_start && p > 0 && word(p - 1)))?;
        let end = first_in(ends, 0, usize::MAX, |p| !(self.word_end && word(p)))?;
        Some((start, end))
    }
}

impl BodySig {
    /// Reference verification. `hits[i]` = sorted anchor positions for part i.
    fn matches(&self, buf: &[u8], hits: &[&[usize]], w: &mut Work) -> Result<bool, Unfinished> {
        let Some((mut lo, hi0)) = self.window(buf.len()) else { return Ok(false) };
        for (pi, part) in self.parts.iter().enumerate() {
            let hi = if pi == 0 { hi0 } else { usize::MAX };
            let mut best_end: Option<usize> = None;
            for &h in hits[pi] {
                if h < lo {
                    continue;
                }
                if let Some(be) = best_end
                    && h >= be
                {
                    break;
                }
                if let Some((starts, ends)) = part.occurrence(buf, h, w)?
                    && let Some((_, e)) = part.accept(buf, &starts, &ends, lo, hi)
                {
                    best_end = Some(best_end.map_or(e, |b: usize| b.min(e)));
                }
            }
            match best_end {
                Some(e) => lo = e + self.sep_min.get(pi).copied().unwrap_or(0),
                None => return Ok(false),
            }
        }
        Ok(true)
    }
}

/// Counters of the default matcher, accumulated over the calls that used one scratch
/// (diagnostics and benchmarks; never persisted).
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy)]
pub struct MatchStats {
    pub calls: u64,
    pub bytes: u64,
    /// (sig, part, position) hits of the primary anchors (one anchor per signature).
    pub primary_hits: u64,
    /// (sig, part, position) hits of the part anchors seen by the ordered second pass.
    pub part_hits: u64,
    /// Multi-part signatures whose primary anchor occurred (second-pass candidates).
    pub armed: u64,
    /// Files that needed the second pass.
    pub second_passes: u64,
    /// Positions examined by verification.
    pub verified: u64,
    /// Steps spent on the expressions of logical rules.
    pub eval_steps: u64,
}

/// Unset end position in the per-part state.
const NO_END: usize = usize::MAX;

/// Occurrences of one signature, in ascending order of their start.
#[derive(Debug, Default, Clone, Copy)]
struct Count {
    /// Every occurrence.
    all: u32,
    /// Those that begin at or after the end of the one counted before.
    apart: u32,
    end: usize,
}

/// Per-worker matcher state, reused across files. Its size is bounded by the signature
/// set (one flag per signature, one end position per part of a second-pass candidate),
/// never by the number of anchor hits.
#[derive(Default)]
pub struct MatchScratch {
    /// Bit per signature: resolved in the first pass (matched, or armed for the second pass).
    flags: Vec<u64>,
    flagged: Vec<u32>,
    /// Signature → offset of its per-part state in `ends` (`NONE` = not armed).
    slot: Vec<u32>,
    armed: Vec<u32>,
    /// Per armed signature and part: earliest end of a valid in-order occurrence.
    ends: Vec<usize>,
    matched: Vec<u32>,
    /// Occurrences of each counted signature, and the counters in use.
    counts: Vec<Count>,
    counting: Vec<u32>,
    /// Subsignatures found in the current content.
    found: Vec<SubHit>,
    /// Budget used for the current file, over all of its views.
    work: Work,
    stats: MatchStats,
}

impl MatchScratch {
    /// Counters accumulated so far.
    #[doc(hidden)]
    pub fn stats(&self) -> MatchStats {
        self.stats
    }

    /// Start the budget of another file; matching ends early with [`Unfinished::Stopped`] when
    /// `stop` says so.
    pub fn begin_file(&mut self, stop: Stop) {
        self.work = Work { stop, ..Work::default() };
    }

    fn begin(&mut self, nsigs: usize) {
        for &s in &self.flagged {
            self.flags[s as usize >> 6] &= !(1u64 << (s & 63));
        }
        for &s in &self.armed {
            self.slot[s as usize] = NONE;
        }
        self.flagged.clear();
        self.armed.clear();
        self.ends.clear();
        self.matched.clear();
        for &c in &self.counting {
            self.counts[c as usize] = Count::default();
        }
        self.counting.clear();
        self.found.clear();
        if self.flags.len() < nsigs.div_ceil(64) {
            self.flags.resize(nsigs.div_ceil(64), 0);
        }
    }

    #[inline]
    fn flagged(&self, s: u32) -> bool {
        self.flags[s as usize >> 6] & (1u64 << (s & 63)) != 0
    }

    #[inline]
    fn flag(&mut self, s: u32) {
        self.flags[s as usize >> 6] |= 1u64 << (s & 63);
        self.flagged.push(s);
    }

    /// Count an occurrence for counter `c` of a set with `counters`. True for its first one;
    /// the second value is true once `limit` separate occurrences are known.
    fn count(&mut self, c: u32, counters: usize, limit: u32, (start, end): (usize, usize)) -> (bool, bool) {
        if self.counts.len() < counters {
            self.counts.resize(counters, Count::default());
        }
        let n = &mut self.counts[c as usize];
        let first = n.all == 0;
        n.all = n.all.saturating_add(1);
        if start >= n.end {
            n.apart += 1;
            n.end = end;
        }
        let enough = n.apart >= limit;
        if first {
            self.counting.push(c);
        }
        (first, enough)
    }

    fn arm(&mut self, s: u32, parts: usize, nsigs: usize) {
        if self.slot.len() < nsigs {
            self.slot.resize(nsigs, NONE);
        }
        self.slot[s as usize] = self.ends.len() as u32;
        self.ends.extend(std::iter::repeat_n(NO_END, parts));
        self.armed.push(s);
    }
}

impl BodySet {
    pub fn sig_count(&self) -> usize {
        self.sigs.len()
    }
    /// Distinct per-part anchors.
    pub fn anchor_count(&self) -> usize {
        self.part_anchors
    }
    /// Aggregate anchor-quality accounting of this set.
    pub fn anchor_quality(&self) -> &AnchorQuality {
        &self.quality
    }

    /// Heap bytes of the anchor scanners (prefix indexes or AC automaton).
    pub fn scanner_heap_bytes(&self) -> usize {
        match &self.matcher {
            Matcher::Default(classes) => classes.iter().flat_map(|a| a.primary.iter().chain(&a.parts)).map(|(ix, _)| ix.heap_bytes()).sum(),
            Matcher::Reference { ac, .. } => ac.as_ref().map_or(0, AhoCorasick::memory_usage),
        }
    }

    /// Every (sig, part, position) hit of the anchors this set probes first, sorted: one
    /// anchor per signature for the default matcher, every part anchor for the reference.
    /// Diagnostic; `Err` above `HIT_BUDGET` hits.
    #[doc(hidden)]
    pub fn anchor_hits(&self, buf: &[u8]) -> Result<Vec<(u32, u16, usize)>, Unfinished> {
        let mut hits: Vec<(u32, u16, usize)> = Vec::new();
        let mut collect = |users: &AnchorUsers, id: u32, pos: usize| {
            for &(s, p) in users.of(id) {
                hits.push((s, p, pos));
            }
            hits.len() <= HIT_BUDGET
        };
        let complete = match &self.matcher {
            Matcher::Reference { ac: None, .. } => true,
            Matcher::Default(classes) => classes
                .iter()
                .flat_map(|a| &a.primary)
                .all(|(ix, users)| ix.scan(buf, &Stop::default(), &mut |id, pos| collect(users, id, pos))),
            Matcher::Reference { ac: Some(ac), users } => {
                ac.find_overlapping_iter(buf).all(|m| collect(users, m.pattern().as_usize() as u32, m.start()))
            }
        };
        if !complete {
            return Err(Unfinished::Budget);
        }
        hits.sort_unstable();
        Ok(hits)
    }

    /// Append the rule indices of every matching signature to `out` (signature order).
    pub fn matches(&self, buf: &[u8], out: &mut Vec<u32>) -> Result<(), Unfinished> {
        self.matches_with(buf, out, &mut MatchScratch::default())
    }

    /// As `matches`, reusing the caller's per-worker scratch. On `Err` (work budget
    /// exhausted) `out` holds the signatures verified so far; the result is partial.
    pub fn matches_with(&self, buf: &[u8], out: &mut Vec<u32>, sc: &mut MatchScratch) -> Result<(), Unfinished> {
        let stop = std::mem::take(&mut sc.work.stop);
        sc.begin_file(stop);
        self.matches_more(buf, out, sc)
    }

    /// As `matches_with`, for a further view of the same file: the budget continues where the
    /// call before stopped, so views do not raise the work allowed for one file.
    pub fn matches_more(&self, buf: &[u8], out: &mut Vec<u32>, sc: &mut MatchScratch) -> Result<(), Unfinished> {
        let Matcher::Default(classes) = &self.matcher else {
            return self.matches_reference(buf, out);
        };
        if self.sigs.is_empty() {
            return Ok(());
        }
        if sc.work.stop.requested() {
            return Err(Unfinished::Stopped);
        }
        sc.begin(self.sigs.len());
        sc.stats.calls += 1;
        sc.stats.bytes += buf.len() as u64;
        let mut w = std::mem::take(&mut sc.work);
        let (used, eval) = (w.used, w.eval);
        let mut res = Ok(());
        for a in classes {
            let armed = sc.armed.len();
            res = self.first_pass(a.primary.as_ref(), buf, sc, &mut w);
            if res.is_ok()
                && sc.armed.len() > armed
                && let Some(parts) = &a.parts
            {
                res = self.second_pass(parts, buf, sc.armed.len() - armed, sc, &mut w);
            }
            if res.is_err() {
                break;
            }
        }
        sc.matched.sort_unstable();
        for i in 0..sc.matched.len() {
            let s = sc.matched[i];
            if self.rules[s as usize] != NONE {
                out.push(self.rules[s as usize]);
            }
            if let Some(more) = self.aliases.get(&s) {
                out.extend_from_slice(more);
            }
            self.found_subs(s, sc);
        }
        // After an incomplete search the logical rules still see what was found, and know that
        // there may be more.
        let logical = self.logical.evaluate(&mut sc.found, res.is_ok(), buf.len(), &mut w.eval, out);
        sc.stats.verified += w.used - used;
        sc.stats.eval_steps += w.eval - eval;
        sc.work = w;
        res.and(logical)
    }

    /// Note the subsignatures of logical rules that signature `s`, which matched, stands for.
    fn found_subs(&self, s: u32, sc: &mut MatchScratch) {
        let from = self.subs.partition_point(|p| p.0 < s);
        let (apart, all) = match self.counted.get(&s) {
            Some(&(c, _)) => (sc.counts[c as usize].apart, sc.counts[c as usize].all),
            None => (1, 1),
        };
        sc.found.extend(self.subs[from..].iter().take_while(|p| p.0 == s).map(|p| SubHit { sub: p.1, apart, all }));
    }

    /// Probe one anchor per signature. A single-part signature is verified on the hit and
    /// resolved at its first match, or once it has been counted as far as a logical rule needs
    /// it; a multi-part signature is armed for the second pass.
    fn first_pass(
        &self,
        primary: Option<&(PrefixIndex, AnchorUsers)>,
        buf: &[u8],
        sc: &mut MatchScratch,
        w: &mut Work,
    ) -> Result<(), Unfinished> {
        let Some((ix, users)) = primary else { return Ok(()) };
        let nsigs = self.sigs.len();
        let stop = w.stop.clone();
        let mut res = Ok(());
        let done = ix.scan(buf, &stop, &mut |id, pos| {
            let users = users.of(id);
            sc.stats.primary_hits += users.len() as u64;
            for &(s, p) in users {
                if sc.flagged(s) {
                    continue;
                }
                if let Err(e) = w.hit_first() {
                    res = Err(e);
                    return false;
                }
                let sig = &self.sigs[s as usize];
                if sig.parts.len() == 1 {
                    match sig.single_at(buf, pos, w) {
                        Ok(Some(at)) => {
                            let (first, enough) = match self.counted.get(&s) {
                                Some(&(c, limit)) => sc.count(c, self.counted.len(), limit, at),
                                None => (true, true),
                            };
                            if first {
                                sc.matched.push(s);
                            }
                            if enough {
                                sc.flag(s);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            res = Err(e);
                            return false;
                        }
                    }
                } else if sig.parts[p as usize].anchor_seg_at(buf, pos) {
                    sc.flag(s);
                    sc.arm(s, sig.parts.len(), nsigs);
                    sc.stats.armed += 1;
                }
            }
            true
        });
        res.and(if done { Ok(()) } else { Err(Unfinished::Stopped) })
    }

    /// Ordered pass over the part anchors of the armed signatures. Positions ascend, so the
    /// reference's per-part greedy (earliest valid end of part i bounds part i + 1) is
    /// computed online: an occurrence of part i + 1 anchored at `h` starts at or before `h`,
    /// while every occurrence of part i anchored at or after `h` ends after `h`, so the
    /// end of part i known when `h` arrives is already the one that decides validity.
    fn second_pass(
        &self,
        (ix, users): &(PrefixIndex, AnchorUsers),
        buf: &[u8],
        mut pending: usize,
        sc: &mut MatchScratch,
        w: &mut Work,
    ) -> Result<(), Unfinished> {
        sc.stats.second_passes += 1;
        let stop = w.stop.clone();
        let mut res = Ok(());
        let done = ix.scan_ordered(buf, &stop, &mut |id, pos| {
            let users = users.of(id);
            sc.stats.part_hits += users.len() as u64;
            if let Err(e) = w.hit_second(users.len()) {
                res = Err(e);
                return false;
            }
            for &(s, p) in users {
                let base = sc.slot.get(s as usize).copied().unwrap_or(NONE);
                if base == NONE {
                    continue;
                }
                let sig = &self.sigs[s as usize];
                let (p, np) = (p as usize, sig.parts.len());
                let st = &mut sc.ends[base as usize..base as usize + np];
                if st[np - 1] != NO_END {
                    continue; // already matched
                }
                let (lo, hi) = if p == 0 {
                    match sig.window(buf.len()) {
                        Some(x) => x,
                        None => continue,
                    }
                } else if st[p - 1] == NO_END {
                    continue; // part p − 1 has no valid occurrence ending before this anchor
                } else {
                    (st[p - 1].saturating_add(sig.sep_min[p - 1]), usize::MAX)
                };
                if pos < lo || pos >= st[p] || (hi != usize::MAX && pos > hi.saturating_add(sig.parts[p].lead_max())) {
                    continue;
                }
                match sig.parts[p].occurrence(buf, pos, w) {
                    Err(e) => {
                        res = Err(e);
                        return false;
                    }
                    Ok(Some((starts, ends))) => {
                        let Some((_, end)) = sig.parts[p].accept(buf, &starts, &ends, lo, hi) else { continue };
                        st[p] = st[p].min(end);
                        if p == np - 1 {
                            sc.matched.push(s);
                            pending -= 1;
                            if pending == 0 {
                                return false; // every candidate resolved
                            }
                        }
                    }
                    Ok(_) => {}
                }
            }
            true
        });
        // Without a pending signature the pass ended early because it was finished.
        res.and(if done || pending == 0 { Ok(()) } else { Err(Unfinished::Stopped) })
    }

    /// Reference: collect and sort every part-anchor hit, then verify per signature.
    fn matches_reference(&self, buf: &[u8], out: &mut Vec<u32>) -> Result<(), Unfinished> {
        let hits = self.anchor_hits(buf)?;
        if hits.is_empty() {
            return Ok(());
        }
        let mut w = Work::default();
        let mut i = 0;
        while i < hits.len() {
            let sig = hits[i].0;
            let j = hits[i..].iter().position(|h| h.0 != sig).map_or(hits.len(), |p| p + i);
            let s = &self.sigs[sig as usize];
            // Positions per part (hits are sorted by part then position).
            let group = &hits[i..j];
            let mut per_part: Vec<Vec<usize>> = vec![Vec::new(); s.parts.len()];
            for &(_, p, pos) in group {
                per_part[p as usize].push(pos);
            }
            if per_part.iter().all(|v| !v.is_empty()) {
                let refs: Vec<&[usize]> = per_part.iter().map(|v| v.as_slice()).collect();
                if s.matches(buf, &refs, &mut w)? {
                    out.push(self.rules[sig as usize]);
                    if let Some(more) = self.aliases.get(&sig) {
                        out.extend_from_slice(more);
                    }
                }
            }
            i = j;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Matches with the default index and asserts the reference (AC) build agrees.
    fn m(sig: &str, off: &str, data: &[u8]) -> Result<bool, Reject> {
        let s = parse_content(sig.as_bytes(), parse_offset(off)?)?;
        let mut res = Vec::new();
        for reference in [false, true] {
            let mut b = BodyBuilder::default();
            b.add(s.clone(), 0);
            let set = if reference { b.build_reference() } else { b.build() }.unwrap();
            let mut out = Vec::new();
            set.matches(data, &mut out).unwrap();
            res.push(!out.is_empty());
        }
        assert_eq!(res[0], res[1], "prefix index and reference disagree on {sig} @ {off}");
        Ok(res[0])
    }

    #[test]
    fn literals_and_nibbles() {
        assert!(m("41424344", "*", b"xxABCDyy").unwrap());
        assert!(!m("41424344", "*", b"xxabcd").unwrap());
        assert!(m("4142??44", "*", b"ABzD").unwrap());
        assert!(m("41424?", "*", b"ABO").unwrap()); // 0x4F high nibble 4
        assert!(!m("41424?", "*", b"ABa").unwrap()); // 0x61
        assert!(m("4142?3", "*", b"ABs").unwrap()); // 0x73 low nibble 3
        assert!(m("4142", "*", b"AB").unwrap()); // exactly 2 static bytes is enough
    }

    #[test]
    fn bounded_gaps_exact_boundaries() {
        // {2-4}: gaps of 2,3,4 match; 1 and 5 do not.
        for (gap, ok) in [(1, false), (2, true), (3, true), (4, true), (5, false)] {
            let mut d = b"AB".to_vec();
            d.extend(std::iter::repeat_n(b'.', gap));
            d.extend_from_slice(b"CD");
            assert_eq!(m("4142{2-4}4344", "*", &d).unwrap(), ok, "gap {gap}");
        }
        assert!(m("4142{3}4344", "*", b"AB...CD").unwrap());
        assert!(!m("4142{3}4344", "*", b"AB..CD").unwrap());
        assert!(m("4142{-2}4344", "*", b"ABCD").unwrap()); // {-n} includes 0
        assert!(m("41[1-3]4243", "*", b"A..BC").unwrap());
        assert!(!m("41[1-3]4243", "*", b"A....BC").unwrap());
    }

    #[test]
    fn unbounded_gaps_order_and_overlap() {
        assert!(m("4142*4344", "*", b"AB......CD").unwrap());
        assert!(m("4142*4344", "*", b"ABCD").unwrap()); // * matches zero bytes
        assert!(!m("4142*4344", "*", b"CD..AB").unwrap()); // order
        // parts may not overlap: "ABA" then "ABA" needs two occurrences
        assert!(!m("414241*414241", "*", b"ABABA").unwrap());
        assert!(m("414241*414241", "*", b"ABAABA").unwrap());
        assert!(m("4142{3-}4344", "*", b"AB...CD").unwrap());
        assert!(!m("4142{3-}4344", "*", b"AB..CD").unwrap());
        // Later occurrence needed for a bounded constraint inside the last part.
        assert!(m("4142*4344{0-1}4546", "*", b"AB CD xx CDEF").unwrap());
    }

    #[test]
    fn offsets() {
        assert!(m("4142", "2", b"..AB").unwrap());
        assert!(!m("4142", "1", b"..AB").unwrap());
        assert!(m("4142", "0,3", b"...AB").unwrap());
        assert!(!m("4142", "0,2", b"...AB").unwrap());
        assert!(m("4142", "EOF-2", b"....AB").unwrap());
        assert!(!m("4142", "EOF-3", b"....AB").unwrap());
        assert!(!m("4142", "EOF-10", b"AB").unwrap());
    }

    #[test]
    fn classification() {
        use Reject::*;
        let e = |s: &str| parse_content(s.as_bytes(), Offset::Any).err();
        assert_eq!(e("41(42|43)44"), Some(Unsupported("alternation")));
        assert_eq!(e("4142(B)4344"), Some(Unsupported("char_class")));
        assert_eq!(e("41!(42)4344"), Some(Unsupported("negation")));
        assert_eq!(e("41~424344"), Some(Unsupported("byte_negation")));
        assert_eq!(e("4142{0}4344"), Some(Unsupported("zero_jump")));
        assert_eq!(e("*41424344"), Some(Unsupported("edge_gap")));
        assert_eq!(e("41??43??45"), Some(Invalid("no_static_2")));
        assert_eq!(e("414"), Some(Invalid("hex")));
        assert_eq!(e("41zz"), Some(Invalid("hex")));
        assert_eq!(e("4142{5-3}4344"), Some(Invalid("gap_range_order")));
        assert_eq!(e("41[1-33]4243"), Some(Invalid("bracket_range")));
        assert_eq!(e("4142[1-2]43444546"), Some(Invalid("bracket_placement")));
        assert_eq!(parse_offset("EP+10").err(), Some(Unsupported("offset_executable")));
        assert_eq!(parse_offset("S2+4").err(), Some(Unsupported("offset_executable")));
        assert_eq!(parse_offset("abc").err(), Some(Invalid("offset")));
    }

    #[test]
    fn duplicate_sigs_share_and_keep_all_rule_ids() {
        let mut b = BodyBuilder::default();
        let s = parse_content(b"41424344", Offset::Any).unwrap();
        assert!(!b.add(s.clone(), 7));
        assert!(b.add(s, 9));
        let set = b.build().unwrap();
        let mut out = Vec::new();
        set.matches(b"ABCD", &mut out).unwrap();
        assert_eq!(out, vec![7, 9]);
    }

    fn set_of(sigs: &[(&str, &str)], reference: bool) -> BodySet {
        let mut b = BodyBuilder::default();
        for (i, (c, o)) in sigs.iter().enumerate() {
            b.add(parse_content(c.as_bytes(), parse_offset(o).unwrap()).unwrap(), i as u32);
        }
        if reference { b.build_reference() } else { b.build() }.unwrap()
    }

    /// Default and reference agree (rule list and budget outcome) on `data`; returns the rules.
    fn both(sigs: &[(&str, &str)], data: &[u8]) -> Vec<u32> {
        let (n, o) = (set_of(sigs, false), set_of(sigs, true));
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let (ra, rb) = (n.matches(data, &mut a).is_ok(), o.matches(data, &mut b).is_ok());
        assert_eq!((ra, &a), (rb, &b), "default and reference differ on {data:?}");
        a
    }

    #[test]
    fn strongest_part_is_probed_and_rarity_breaks_ties() {
        let s = parse_content(b"4142*4344454647*48494a4b", Offset::Any).unwrap();
        assert_eq!(s.strong_part(), 1); // 5 bytes beat 2 and 4
        // Equal length: a varied run beats a repeated byte, rare bytes beat 0x00 / 0xFF.
        let s = parse_content(b"00000000*41e1f2b3", Offset::Any).unwrap();
        assert_eq!(s.strong_part(), 1);
        let s = parse_content(b"ffff0000*00ff00ff", Offset::Any).unwrap();
        assert_eq!(s.strong_part(), 1);
        // Full tie: the first part.
        let s = parse_content(b"41424344*41424344", Offset::Any).unwrap();
        assert_eq!(s.strong_part(), 0);
        assert!(rarity_score(b"\x00\x00\x00\x00") < rarity_score(b"\x00\x01\x00\x01"));
        // Only the strong anchor is probed first; every part anchor is still counted.
        let set = set_of(&[("4142*4344454647", "*")], false);
        assert_eq!(set.anchor_count(), 2);
        assert_eq!(set.anchor_hits(b"ABxCDEFG AB").unwrap(), vec![(0, 1, 3)]);
    }

    #[test]
    fn multi_part_order_gaps_and_offsets_with_a_weak_part() {
        let sigs =
            [("4142*4344454647", "*"), ("4344454647*4142", "*"), ("4142{2-3}43*4445464748", "0,4"), ("4130*4243444546*4748", "EOF-12")];
        assert_eq!(both(&sigs, b"AB..CDEFG"), vec![0]);
        assert_eq!(both(&sigs, b"CDEFG..AB"), vec![1]);
        assert_eq!(both(&sigs, b"CDEFGAB"), vec![1]);
        assert_eq!(both(&sigs, b"CDEFG"), Vec::<u32>::new());
        assert_eq!(both(&sigs, b"ABCDEFG"), vec![0]); // parts adjacent: allowed
        assert_eq!(both(&sigs, b"..AB..C.DEFGH"), vec![2]);
        assert_eq!(both(&sigs, b"....AB..C.DEFGH"), vec![2]); // part 0 starts at 4 (window 0..=4)
        assert_eq!(both(&sigs, b".....AB..C.DEFGH"), Vec::<u32>::new()); // starts at 5
        assert_eq!(both(&sigs, b"AB.C.DEFGH"), Vec::<u32>::new()); // gap 1 < 2
        assert_eq!(both(&sigs, b"A0BCDEF.GH.."), vec![3]); // starts exactly at EOF-12
        assert_eq!(both(&sigs, b"A0BCDEF.GH..."), Vec::<u32>::new());
        // The strong part occurs, the weak part only after it: no match for sig 0.
        assert_eq!(both(&sigs[..1], b"CDEFGxxAB"), Vec::<u32>::new());
        // Parts may not overlap, even when the strong anchor repeats.
        assert_eq!(both(&[("434445*43444546", "*")], b"CDEF"), Vec::<u32>::new());
        assert_eq!(both(&[("434445*43444546", "*")], b"CDECDEF"), vec![0]);
    }

    #[test]
    fn dense_weak_anchors_need_no_hit_storage() {
        // 2-byte weak part repeated a million times around one strong part occurrence.
        let sigs = [("4142*434445464748", "*"), ("4142*5152535455", "*"), ("4142", "100")];
        let mut data = b"AB".repeat(500_000);
        data.extend_from_slice(b"CDEFGH");
        data.extend(b"AB".repeat(500_000));
        assert_eq!(both(&sigs, &data), vec![0, 2]);
        let set = set_of(&sigs, false);
        let mut sc = MatchScratch::default();
        let mut out = Vec::new();
        set.matches_with(&data, &mut out, &mut sc).unwrap();
        let st = sc.stats();
        // Primary anchors: 1 strong occurrence + the single-part sig's 2-byte anchor.
        assert_eq!((st.armed, st.second_passes), (1, 1));
        // The ordered pass stops once every armed signature is resolved (at the strong part).
        // Each AB occurrence has two users (part 0 of both multi-part signatures).
        assert_eq!(st.part_hits, 1_000_001, "{st:?}");
        // Without the strong part nothing is armed and no second pass runs.
        let mut out = Vec::new();
        set.matches_with(&b"AB".repeat(100_000), &mut out, &mut sc).unwrap();
        assert_eq!(out, vec![2]);
        assert_eq!(sc.stats().second_passes, 1);
    }

    /// The stop of a job without a time limit.
    fn stopped_by(cancel: &crate::platform::CancelToken) -> Stop {
        Stop::of(&crate::governor::JobBudget::manual(&Default::default(), cancel.clone()))
    }

    #[test]
    fn matching_notices_a_stop_request_between_units_of_work() {
        let cancel = crate::platform::CancelToken::new();
        let mut w = Work { stop: stopped_by(&cancel), ..Work::default() };
        assert_eq!(w.spend(STOP_INTERVAL), Ok(()));
        cancel.request(15);
        let mut n = 0;
        while w.hit_first().is_ok() && w.hit_second(1).is_ok() && w.spend(1).is_ok() {
            n += 1;
        }
        assert!(n <= STOP_INTERVAL && w.spend(STOP_INTERVAL) == Err(Unfinished::Stopped), "{n}");
        // A stop requested before the call: nothing is matched.
        let mut b = BodyBuilder::default();
        b.add(parse_content(b"6162", Offset::Any).unwrap(), 0);
        let mut sc = MatchScratch::default();
        sc.begin_file(w.stop.clone());
        assert_eq!(b.build().unwrap().matches_more(b"ab", &mut Vec::new(), &mut sc), Err(Unfinished::Stopped));
    }

    /// Content without any hit gives the matcher no other occasion to look.
    #[test]
    fn a_pass_without_hits_notices_a_stop_request() {
        let set = set_of(&[("4142", "*"), ("51525354*55565758", "*")], false);
        let Matcher::Default(classes) = &set.matcher else { unreachable!() };
        let [Anchors { primary, parts }, _] = classes;
        let cancel = crate::platform::CancelToken::new();
        cancel.request(15);
        let buf = vec![b'.'; 1 << 20];
        let mut sc = MatchScratch::default();
        sc.begin(set.sigs.len());
        let mut w = Work { stop: stopped_by(&cancel), ..Work::default() };
        assert_eq!(set.first_pass(primary.as_ref(), &buf, &mut sc, &mut w), Err(Unfinished::Stopped));
        let two_parts = set.sigs.iter().position(|s| s.parts.len() == 2).unwrap();
        sc.arm(two_parts as u32, 2, set.sigs.len());
        assert_eq!(set.second_pass(parts.as_ref().unwrap(), &buf, 1, &mut sc, &mut w), Err(Unfinished::Stopped));
    }

    /// Anchors around every block border are found once each, and a stop ends the pass at the next one.
    #[test]
    fn blocks_of_positions_lose_and_repeat_nothing() {
        let anchors: Vec<Vec<u8>> = [&b"AB"[..], b"ABC", b"ABCDEFGH"].iter().map(|a| a.to_vec()).collect();
        let len = 2 * STOP_BLOCK + 40;
        for border in [STOP_BLOCK, 2 * STOP_BLOCK, len] {
            for start in border - 10..=(border + 1).min(len - 2) {
                let mut buf = vec![b'.'; len];
                let n = 8.min(len - start);
                buf[start..start + n].copy_from_slice(&b"ABCDEFGH"[..n]);
                let want: Vec<(u32, usize)> = (0u32..3).filter(|&i| anchors[i as usize].len() <= n).map(|i| (i, start)).collect();
                for rare in [false, true] {
                    let ix = PrefixIndex::new(&anchors, rare, false);
                    let mut got = Vec::new();
                    assert!(ix.scan(&buf, &Stop::default(), &mut |id, p| {
                        got.push((id, p));
                        true
                    }));
                    got.sort_unstable();
                    assert_eq!(got, want, "start {start}, rare {rare}");
                }
                let mut got = Vec::new();
                assert!(PrefixIndex::new(&anchors, false, false).scan_ordered(&buf, &Stop::default(), &mut |id, p| {
                    got.push((id, p));
                    true
                }));
                got.sort_unstable();
                assert_eq!(got, want, "start {start}, ordered");
            }
        }
        // Stopped at the first hit: hits of the same block still arrive, none of the next.
        let mut buf = vec![b'.'; len];
        for p in [0, STOP_BLOCK - 2, STOP_BLOCK, len - 2] {
            buf[p..p + 2].copy_from_slice(b"AB");
        }
        let ix = PrefixIndex::new(&anchors[..1], false, false);
        for ordered in [false, true] {
            let cancel = crate::platform::CancelToken::new();
            let stop = stopped_by(&cancel);
            let mut got = Vec::new();
            let mut f = |_: u32, p: usize| {
                cancel.request(15);
                got.push(p);
                true
            };
            assert!(!if ordered { ix.scan_ordered(&buf, &stop, &mut f) } else { ix.scan(&buf, &stop, &mut f) });
            assert_eq!(got, [0, STOP_BLOCK - 2]);
        }
    }

    #[test]
    fn weak_single_part_signature_respects_offset_window_and_budget() {
        // Offset-bounded weak signatures: only hits inside the window are verified.
        let sigs = [("4142??43", "9,2"), ("4142??43", "10,2")];
        assert_eq!(both(&sigs, &b"AB.C".repeat(300_000)), vec![1]); // occurrences at multiples of 4
        // Unbounded weak signature that never verifies (each hit costs ~32 work units):
        // exhaustion of the work budget is reported, never silently truncated.
        let sigs = [("41{0-30}4243", "*")];
        let data = b"BC".repeat(2_000_000);
        let mut out = Vec::new();
        assert!(set_of(&sigs, false).matches(&data, &mut out).is_err());
        assert_eq!(both(&sigs, &data), Vec::<u32>::new());
    }

    #[test]
    fn scratch_is_reused_across_files_and_sets() {
        let a = set_of(&[("4142*4344454647", "*"), ("51525354", "*")], false);
        let b = set_of(&[("61626364", "*")], false);
        let mut sc = MatchScratch::default();
        let run = |s: &BodySet, d: &[u8], sc: &mut MatchScratch| {
            let mut o = Vec::new();
            s.matches_with(d, &mut o, sc).unwrap();
            o
        };
        assert_eq!(run(&a, b"AB CDEFG QRST", &mut sc), vec![0, 1]);
        assert_eq!(run(&a, b"CDEFG AB", &mut sc), Vec::<u32>::new());
        assert_eq!(run(&b, b"abcd", &mut sc), vec![0]);
        assert_eq!(run(&a, b"QRST", &mut sc), vec![1]);
        assert_eq!(run(&a, b"AB CDEFG", &mut sc), vec![0]);
    }

    #[test]
    fn ordered_scan_reports_the_reference_hit_set_in_position_order() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..200 {
            let anchors: Vec<Vec<u8>> =
                (0..1 + rnd() % 12).map(|_| (0..2 + rnd() % 9).map(|_| b"AB\x00"[(rnd() % 3) as usize]).collect()).collect();
            let mut uniq = anchors.clone();
            uniq.sort();
            uniq.dedup();
            let buf: Vec<u8> = (0..rnd() % 300).map(|_| b"AB\x00"[(rnd() % 3) as usize]).collect();
            let ix = PrefixIndex::new(&uniq, false, false);
            let rare = PrefixIndex::new(&uniq, true, false);
            let ac = AhoCorasick::builder().match_kind(MatchKind::Standard).build(&uniq).unwrap();
            let mut got = Vec::new();
            ix.scan_ordered(&buf, &Stop::default(), &mut |id, p| {
                got.push((p, id));
                true
            });
            assert!(got.windows(2).all(|w| w[0].0 <= w[1].0), "positions must ascend");
            let mut want: Vec<(usize, u32)> = ac.find_overlapping_iter(&buf).map(|m| (m.start(), m.pattern().as_usize() as u32)).collect();
            let mut unordered = Vec::new();
            ix.scan(&buf, &Stop::default(), &mut |id, p| {
                unordered.push((p, id));
                true
            });
            let mut rare_hits = Vec::new();
            rare.scan(&buf, &Stop::default(), &mut |id, p| {
                rare_hits.push((p, id));
                true
            });
            rare_hits.sort_unstable();
            got.sort_unstable();
            want.sort_unstable();
            unordered.sort_unstable();
            assert_eq!(rare_hits, want, "rarest-window probing must report the same hit set");
            assert_eq!(got, want);
            assert_eq!(unordered, want);
        }
    }

    #[test]
    fn anchor_quality_accounting() {
        let set = set_of(&[("4142", "*"), ("414243", "5"), ("4142*434445464748494a4b", "*"), ("41424344", "*"), ("4142", "*")], false);
        let q = set.anchor_quality();
        assert_eq!(
            q,
            &AnchorQuality {
                signatures: 4,
                multi_part: 1,
                anchor_2: 1,
                anchor_3: 1,
                anchor_4_8: 1,
                anchor_9_plus: 1,
                reanchored: 1,
                weak_offset_bounded: 1,
                weak_unbounded: 1,
            }
        );
    }

    #[test]
    fn earliest_end_overlap_and_parts_before_the_anchor() {
        // Earliest end across parts: part 0 can end at 3 or 4; only the earliest admits part 1.
        let e = [("4142{0-2}43*434445464748", "*")];
        assert_eq!(both(&e, b"ABCCDEFGH"), vec![0]);
        assert_eq!(both(&e, b"ABCDEFGH"), Vec::<u32>::new()); // part 1 would overlap part 0
        // A part that occurs only before the strong anchor, in either declared order.
        assert_eq!(both(&[("434445464748*4142", "*")], b"AB CDEFGH"), Vec::<u32>::new());
        assert_eq!(both(&[("4142*434445464748", "*")], b"CDEFGH AB"), Vec::<u32>::new());
        // Overlapping occurrences; the strong part (rarer) is the second one.
        let o = [("41414141*41414142", "*")];
        assert_eq!(set_of(&o, false).sigs[0].strong_part(), 1);
        assert_eq!(both(&o, b"AAAAAAAB"), vec![0]);
        assert_eq!(both(&o, b"AAAAAAB"), Vec::<u32>::new());
        assert_eq!(both(&o, b"AAAAAAAAAAAAAAB"), vec![0]);
    }

    #[test]
    fn offsets_and_wildcards_on_multi_part_signatures() {
        // Absolute window (x,y) on part 0 while the strong anchor is part 1.
        let a = [("4142*434445464748", "2,3")];
        assert_eq!(both(&a, b"..AB.CDEFGH"), vec![0]);
        assert_eq!(both(&a, b".....AB.CDEFGH"), vec![0]); // start 5 = 2 + 3
        assert_eq!(both(&a, b"......AB.CDEFGH"), Vec::<u32>::new());
        assert_eq!(both(&a, b".AB.CDEFGH"), Vec::<u32>::new());
        // EOF-relative window.
        let f = [("4142*43444546", "EOF-9,1")];
        assert_eq!(both(&f, b"AB.CDEF.."), vec![0]);
        assert_eq!(both(&f, b".AB.CDEF."), vec![0]);
        assert_eq!(both(&f, b"..AB.CDEF"), Vec::<u32>::new());
        // Nibble and ?? wildcards inside the strong part; {n-m} gap inside the weak part.
        let w = [("4130{1-2}4243*4?44??464748", "*")];
        assert_eq!(both(&w, b"A0.BC.ODxFGH"), vec![0]);
        assert_eq!(both(&w, b"A0..BC.ODxFGH"), vec![0]);
        assert_eq!(both(&w, b"A0...BC.ODxFGH"), Vec::<u32>::new()); // gap 3 > 2
        assert_eq!(both(&w, b"A0.BC.oDxFGH"), Vec::<u32>::new()); // 0x6f: high nibble 6
        assert_eq!(both(&w, b"A0.BC.ODFGH"), Vec::<u32>::new()); // ?? needs one byte
        // Alternatives and negations are classified unsupported (never weakened).
        assert_eq!(parse_content(b"4142*43(44|45)46", Offset::Any).err(), Some(Reject::Unsupported("alternation")));
        assert_eq!(parse_content(b"4142*43!(44)4546", Offset::Any).err(), Some(Reject::Unsupported("negation")));
    }

    #[test]
    fn first_pass_hit_bound_is_reported() {
        // Ten weak signatures that never match (odd offsets, anchor only at even positions):
        // every hit is skipped by the offset window, so verification work stays ~0, but the
        // handled hits (10 per position pair, > HIT_BUDGET) are bounded and reported.
        let sigs: Vec<(String, String)> = (0..10).map(|i| ("4142".to_string(), format!("{}", 2 * i + 1))).collect();
        let refs: Vec<(&str, &str)> = sigs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let set = set_of(&refs, false);
        let mut out = Vec::new();
        assert!(set.matches(&b"AB".repeat(HIT_BUDGET / 10 + 1), &mut out).is_err());
        assert!(out.is_empty());
        let mut out = Vec::new();
        assert!(set.matches(&b"AB".repeat(HIT_BUDGET / 10 - 1), &mut out).is_ok());
    }

    #[test]
    fn second_pass_hit_bound_is_reported() {
        // Ten parts sharing the 2-byte anchor "AB" before a strong part at the very end: the
        // ordered pass handles 10 hits per "AB" and reaches HIT_BUDGET before the end.
        let sig = format!("{}*63646566676869", ["6162"; 10].join("*"));
        let set = set_of(&[(sig.as_str(), "*")], false);
        let mut data = b"ab".repeat(HIT_BUDGET / 10 + 1);
        data.extend_from_slice(b"cdefghi");
        let mut out = Vec::new();
        assert!(set.matches(&data, &mut out).is_err(), "bounded and reported, never silently complete");
        // Below the bound the same signature matches.
        let mut data = b"ab".repeat(1000);
        data.extend_from_slice(b"cdefghi");
        let mut out = Vec::new();
        set.matches(&data, &mut out).unwrap();
        assert_eq!(out, vec![0]);
    }
}
