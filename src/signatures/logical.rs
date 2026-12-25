// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Logical signatures: ClamAV .ldb record parsing and bounded evaluation of their expressions
// Implements: ADR-038
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — parser and evaluator implementation from the public documentation
// =============================================================================
//! Logical signatures: ClamAV `.ldb`, one record per line:
//! `Name;TargetDescription;Expression;Subsig0[;Subsig1...]` (at most 64 subsignatures).
//!
//! Written from the public ClamAV documentation (docs.clamav.net: "Logical signatures",
//! "Body-based Signature Content Format", "Extended signatures", "File Types"). Where that text
//! leaves something open, the record is not run or the reading that matches less is used, as
//! stated here. The same matches as ClamAV are not claimed.
//!
//! * Description: `Engine` (first, up to 255, from 240 or lower), `Target` 0, 3 or 7
//!   (required), `FileSize` (both ends included, target 0 only) and `Container:CL_TYPE_ANY`
//!   (always true: every file scanned is a root object).
//! * Subsignature: `[Offset:]Hex[::Modifiers]`, the content as in [`super::body`]. Modifiers:
//!   `i` letters in either case; `w` a NUL after every byte named; `a` with `w`: also as
//!   written; `f` no letter or digit directly before or after, or the content ends there.
//! * Expression: subsignature numbers, `&`, `|`, parentheses, and `=X`, `>X`, `<X` with an
//!   optional `,Y` after one subsignature or a group of alternatives: the number of matches,
//!   and at least Y different subsignatures among them.
//! * Overlapping occurrences: the documentation does not say how they count. They are counted
//!   both ways, and a comparison is true only if it is true for both counts.
//! * Everything else makes the whole record unsupported, counted under the name of the reason.
//!   A malformed record is invalid. Nothing of either is loaded.
//!
//! The subsignatures are signatures of the body-rule set of the target. The expression is
//! kept as postfix steps and evaluated only for a rule with a subsignature in the content; the
//! steps count against [`EVAL_BUDGET`] for each file. If a budget is exhausted, matches may be
//! missing: `=` and `<` are then false, so that a rule never fires on what was not searched.

use std::hash::{Hash, Hasher};

use sha2::{Digest, Sha256};

use super::body::{BodyBuilders, BodySig, Offset, Reject, Unfinished, parse_content, parse_offset};
use super::ndb::{digits, reject, target_reason};
use super::{RuleTable, SourceCoverage, lines, normalize};

/// Most subsignatures of one record.
pub const MAX_SUBSIGS: usize = 64;
/// Longest expression (bytes) and deepest nesting of parentheses.
pub const MAX_EXPRESSION: usize = 4096;
pub const MAX_DEPTH: usize = 32;
/// Evaluation steps per file, over all of its views.
pub const EVAL_BUDGET: u64 = 10_000_000;
/// Highest functionality level in the public documentation (ClamAV 1.6).
const NEWEST_LEVEL: u64 = 240;
/// "Every later version" in the `Engine` range.
const ANY_LEVEL: u64 = 255;
const NONE: u32 = u32::MAX;

// ───────────────────────────── evaluation ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Cmp {
    Equal,
    More,
    Less,
}

/// Postfix step. A set of subsignatures is one bit per number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Op {
    Any(u64),
    All(u64),
    Count { cmp: Cmp, distinct: u8, n: u32, set: u64 },
    And,
    Or,
}

/// A subsignature found in the content, with its number of occurrences: those that do not
/// overlap, and all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SubHit {
    pub sub: u32,
    pub apart: u32,
    pub all: u32,
}

#[derive(Debug)]
struct Rule {
    idx: u32,
    /// First subsignature and first step; they end where the next rule's start.
    subs: u32,
    ops: u32,
    /// Position in `sizes`, or `NONE`.
    size: u32,
}

/// The logical rules of one body-rule set.
#[derive(Debug, Default)]
pub struct Logical {
    rules: Vec<Rule>,
    ops: Vec<Op>,
    /// Content sizes, both ends included.
    sizes: Vec<(u64, u64)>,
    subs: u32,
}

impl Logical {
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether one more rule fits the 32-bit positions.
    fn has_room(&self) -> bool {
        let most = (MAX_SUBSIGS.max(MAX_EXPRESSION)) as u32;
        self.subs < NONE - most && self.ops.len() < (NONE - most) as usize && self.sizes.len() < NONE as usize
    }

    /// Add rule `idx`; returns the number of its first subsignature.
    fn push(&mut self, idx: u32, r: &Record<'_>) -> u32 {
        let (subs, ops) = (self.subs, self.ops.len() as u32);
        let size = r.size.map_or(NONE, |s| {
            self.sizes.push(s);
            self.sizes.len() as u32 - 1
        });
        self.rules.push(Rule { idx, subs, ops, size });
        self.ops.extend_from_slice(&r.ops);
        self.subs += r.subs.len() as u32;
        subs
    }

    pub(super) fn shrink_to_fit(&mut self) {
        self.rules.shrink_to_fit();
        self.ops.shrink_to_fit();
        self.sizes.shrink_to_fit();
    }

    /// Append the rules that are true for `found` in a content of `size` bytes to `out`, in
    /// rule order. `complete` is false if the search stopped early.
    pub(super) fn evaluate(
        &self,
        found: &mut [SubHit],
        complete: bool,
        size: usize,
        steps: &mut u64,
        out: &mut Vec<u32>,
    ) -> Result<(), Unfinished> {
        found.sort_unstable();
        let mut rest = &*found;
        while let Some(h) = rest.first() {
            let at = self.rules.partition_point(|r| r.subs <= h.sub).saturating_sub(1);
            let Some(rule) = self.rules.get(at) else { break };
            let (subs_end, ops_end) = self.rules.get(at + 1).map_or((self.subs, self.ops.len()), |n| (n.subs, n.ops as usize));
            let hits;
            (hits, rest) = rest.split_at(rest.partition_point(|h| h.sub < subs_end));
            let ops = &self.ops[rule.ops as usize..ops_end];
            let counts = ops.iter().filter(|o| matches!(o, Op::Count { .. })).count();
            *steps += (ops.len() + hits.len() * (1 + counts)) as u64;
            if *steps > EVAL_BUDGET {
                return Err(Unfinished::Budget);
            }
            let fits = self.sizes.get(rule.size as usize).is_none_or(|&(min, max)| (min..=max).contains(&(size as u64)));
            if fits && holds(ops, hits, rule.subs, complete) {
                out.push(rule.idx);
            }
        }
        Ok(())
    }
}

/// The value of the expression `ops` for the subsignatures `hits` of a rule whose first
/// subsignature is number `base`.
fn holds(ops: &[Op], hits: &[SubHit], base: u32, complete: bool) -> bool {
    let bit = |h: &SubHit| 1u64 << (h.sub - base);
    let present = hits.iter().fold(0, |m, h| m | bit(h));
    // One bit per value; the depth limit of the parser keeps far below 128 values.
    let mut stack = 0u128;
    for op in ops {
        let value = match *op {
            Op::Any(set) => present & set != 0,
            Op::All(set) => present & set == set,
            Op::Count { cmp, distinct, n, set } => {
                let of = hits.iter().filter(|h| bit(h) & set != 0);
                let (low, high) = of.fold((0u64, 0u64), |(a, b), h| (a + u64::from(h.apart), b + u64::from(h.all)));
                let (high, n) = (if complete { high } else { u64::MAX }, u64::from(n));
                (present & set).count_ones() >= u32::from(distinct)
                    && match cmp {
                        Cmp::Equal => low == n && high == n,
                        Cmp::More => low > n,
                        Cmp::Less => high < n,
                    }
            }
            Op::And | Op::Or => {
                let (b, a) = (stack & 1 == 1, stack >> 1 & 1 == 1);
                stack >>= 2;
                if *op == Op::And { a && b } else { a || b }
            }
        };
        stack = stack << 1 | u128::from(value);
    }
    stack & 1 == 1
}

// ───────────────────────────── expression ─────────────────────────────

enum Node {
    Sub(u8),
    Any(Vec<Node>),
    All(Vec<Node>),
    Count(Op),
}

/// Reads an expression. A construct that is not run is noted in `no` and reading goes on, so
/// that a malformed record is invalid whatever else it contains.
struct Expression<'a> {
    rest: &'a [u8],
    subsigs: usize,
    no: Option<&'static str>,
}

const MALFORMED: Reject = Reject::Invalid("expression");

impl Expression<'_> {
    fn eat(&mut self, b: u8) -> bool {
        let hit = self.rest.first() == Some(&b);
        self.rest = &self.rest[usize::from(hit)..];
        hit
    }

    fn number(&mut self) -> Result<u32, Reject> {
        let n = self.rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let (d, rest) = self.rest.split_at(n);
        self.rest = rest;
        if !(1..=9).contains(&n) {
            return Err(MALFORMED);
        }
        Ok(d.iter().fold(0, |v, b| v * 10 + u32::from(b - b'0')))
    }

    fn unsupported(&mut self, reason: &'static str) {
        self.no.get_or_insert(reason);
    }

    fn whole(&mut self) -> Result<Node, Reject> {
        let n = self.list(0)?;
        if self.rest.is_empty() { Ok(n) } else { Err(MALFORMED) }
    }

    fn list(&mut self, depth: usize) -> Result<Node, Reject> {
        let mut v = vec![self.term(depth)?];
        let mut op = None;
        while let Some(&b @ (b'&' | b'|')) = self.rest.first() {
            self.rest = &self.rest[1..];
            if *op.get_or_insert(b) != b {
                // Which of the two binds more tightly is not documented.
                self.unsupported("expression_mixed_operators");
            }
            v.push(self.term(depth)?);
        }
        Ok(match (op, v.pop()) {
            (None, Some(n)) => n,
            (op, last) => {
                v.extend(last);
                if op == Some(b'&') { Node::All(v) } else { Node::Any(v) }
            }
        })
    }

    fn term(&mut self, depth: usize) -> Result<Node, Reject> {
        let node = if self.eat(b'(') {
            if depth == MAX_DEPTH {
                return Err(Reject::Unsupported("expression_too_deep"));
            }
            let n = self.list(depth + 1)?;
            if !self.eat(b')') {
                return Err(MALFORMED);
            }
            n
        } else {
            let i = self.number()?;
            if i as usize >= self.subsigs {
                return Err(Reject::Invalid("subsig_index"));
            }
            Node::Sub(i as u8)
        };
        let cmp = match self.rest.first() {
            Some(b'=') => Cmp::Equal,
            Some(b'>') => Cmp::More,
            Some(b'<') => Cmp::Less,
            _ => return Ok(node),
        };
        self.rest = &self.rest[1..];
        let n = self.number()?;
        let distinct = if self.eat(b',') { self.number()? } else { 0 };
        Ok(self.count(&node, cmp, n, distinct))
    }

    fn count(&mut self, of: &Node, cmp: Cmp, n: u32, distinct: u32) -> Node {
        let mut set = 0;
        if let Err(reason) = alternatives(of, &mut set) {
            self.unsupported(reason);
        } else if matches!(of, Node::Sub(_)) && distinct > 1 {
            // Documented for groups only.
            self.unsupported("count_distinct");
        } else if distinct > set.count_ones() || (cmp == Cmp::Equal && n < distinct) || (cmp == Cmp::Less && n <= distinct) {
            self.unsupported("count_impossible");
        }
        Node::Count(Op::Count { cmp, distinct: distinct.min(MAX_SUBSIGS as u32) as u8, n, set })
    }
}

/// The subsignatures of a group of alternatives, or why its matches cannot be counted: the
/// documentation defines a count for any of several signatures, not for a combination of them.
fn alternatives(n: &Node, set: &mut u64) -> Result<(), &'static str> {
    match n {
        Node::Sub(i) if *set & 1 << i != 0 => Err("count_repeated"),
        Node::Sub(i) => {
            *set |= 1 << i;
            Ok(())
        }
        Node::Any(v) => v.iter().try_for_each(|n| alternatives(n, set)),
        Node::All(_) => Err("count_and_block"),
        Node::Count(_) => Err("count_nested"),
    }
}

fn emit(n: &Node, ops: &mut Vec<Op>) {
    let (v, join) = match n {
        Node::Sub(i) => return ops.push(Op::Any(1 << i)),
        Node::Count(op) => return ops.push(*op),
        Node::Any(v) => (v, Op::Or),
        Node::All(v) => (v, Op::And),
    };
    let set = v.iter().fold(0u64, |m, n| if let Node::Sub(i) = n { m | 1 << i } else { m });
    let mut first = set == 0;
    if !first {
        ops.push(if join == Op::Or { Op::Any(set) } else { Op::All(set) });
    }
    for n in v.iter().filter(|n| !matches!(n, Node::Sub(_))) {
        emit(n, ops);
        if !first {
            ops.push(join);
        }
        first = false;
    }
}

/// How many occurrences of each subsignature the expression needs to know: 0 = not used,
/// 1 = whether it occurs.
fn needs(ops: &[Op]) -> [u32; MAX_SUBSIGS] {
    let mut need = [0; MAX_SUBSIGS];
    for op in ops {
        let (set, count) = match *op {
            Op::Any(s) | Op::All(s) => (s, 1),
            // More different subsignatures than matches asked for: their presence is enough.
            Op::Count { cmp: Cmp::More, distinct, n, set } if u32::from(distinct) > n => (set, 1),
            Op::Count { n, set, .. } => (set, n + 1),
            Op::And | Op::Or => (0, 0),
        };
        for (_, c) in need.iter_mut().enumerate().filter(|(i, _)| set >> i & 1 == 1) {
            *c = (*c).max(count);
        }
    }
    need
}

// ───────────────────────────── record ─────────────────────────────

#[derive(Debug, Default)]
struct Description {
    target: Option<u32>,
    size: Option<(u64, u64)>,
    engine: Option<(u64, u64)>,
}

fn range(s: &str, reason: &'static str) -> Result<(u64, u64), Reject> {
    let n = |s: &str| s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse::<u64>().ok()).flatten();
    match s.split_once('-').map(|(a, b)| (n(a), n(b))) {
        Some((Some(a), Some(b))) if a <= b => Ok((a, b)),
        _ => Err(Reject::Invalid(reason)),
    }
}

fn description(s: &str, no: &mut Option<&'static str>) -> Result<Description, Reject> {
    let mut d = Description::default();
    let mut seen: Vec<&str> = Vec::new();
    for (i, item) in s.split(',').enumerate() {
        let (key, value) = item.split_once(':').ok_or(Reject::Invalid("description"))?;
        if seen.contains(&key) {
            no.get_or_insert("description_repeated");
            continue;
        }
        seen.push(key);
        match key {
            "Engine" => {
                let (min, max) = range(value, "engine_range")?;
                d.engine = Some((min, max));
                if i > 0 {
                    no.get_or_insert("engine_position");
                } else if max < ANY_LEVEL {
                    no.get_or_insert("max_flevel");
                } else if min > NEWEST_LEVEL {
                    no.get_or_insert("min_flevel");
                }
            }
            "Target" => match value.parse::<u32>() {
                Ok(t) if digits(value) && t < 13 => d.target = Some(t),
                _ => return Err(Reject::Invalid("target_type")),
            },
            "FileSize" => d.size = Some(range(value, "file_size")?),
            "Container" if value == "CL_TYPE_ANY" => {}
            _ => {
                no.get_or_insert(match key {
                    "Container" => "container_type",
                    "Intermediates" => "container_intermediates",
                    "EntryPoint" => "entry_point",
                    "NumberOfSections" => "number_of_sections",
                    "IconGroup1" | "IconGroup2" => "icon_group",
                    "HandlerType" => "handler_type",
                    _ => "description_unknown_key",
                });
            }
        }
    }
    match d.target {
        None => no.get_or_insert("target_missing"),
        Some(t) if !matches!(t, 0 | 3 | 7) => no.get_or_insert(target_reason(t)),
        Some(0) => return Ok(d),
        // Of the file or of the view: not documented.
        Some(_) if d.size.is_some() => no.get_or_insert("file_size_normalized"),
        Some(_) => return Ok(d),
    };
    Ok(d)
}

/// The signatures of one subsignature: one, or two for `::wa`.
fn subsignature(s: &str, target: u32) -> Result<Vec<BodySig>, Reject> {
    if s.starts_with("fuzzy_img#") {
        return Err(Reject::Unsupported("subsig_fuzzy_image"));
    }
    if s.contains('/') {
        return Err(Reject::Unsupported("subsig_pcre"));
    }
    if s.contains('$') {
        return Err(Reject::Unsupported("subsig_macro"));
    }
    if s.contains('#') {
        return Err(Reject::Unsupported("subsig_byte_compare"));
    }
    let (body, modifiers) = s.split_once("::").map_or((s, None), |(b, m)| (b, Some(m)));
    let (offset, content) = match body.split_once(':') {
        Some((o, c)) => (parse_offset(o)?, c),
        None => (Offset::Any, body),
    };
    let sig = parse_content(content.as_bytes(), offset)?;
    let mut set = [false; 4];
    if modifiers == Some("") {
        return Err(Reject::Invalid("modifier"));
    }
    for c in modifiers.unwrap_or_default().chars() {
        let i = "iwfa".find(c).ok_or(Reject::Unsupported("modifier_unknown"))?;
        if std::mem::replace(&mut set[i], true) {
            return Err(Reject::Unsupported("modifier_repeated"));
        }
    }
    let [nocase, wide, fullword, ascii] = set;
    if wide && fullword {
        // What delimits a word of two-byte characters is not documented.
        return Err(Reject::Unsupported("modifier_wide_fullword"));
    }
    if target != 0 {
        if offset != Offset::Any {
            return Err(Reject::Unsupported("normalized_offset"));
        }
        if target == 3 && normalize::needs_script_view(&sig) {
            return Err(Reject::Unsupported("normalized_script"));
        }
    }
    let sig = if nocase { sig.any_case()? } else { sig };
    let sigs = match (wide, ascii) {
        (false, _) => vec![if fullword { sig.full_word() } else { sig }],
        (true, false) => vec![sig.wide()?],
        (true, true) => {
            let w = sig.wide()?;
            vec![sig, w]
        }
    };
    if target != 0 && sigs.iter().any(normalize::unmatchable) {
        return Err(Reject::Unsupported("normalized_unmatchable"));
    }
    Ok(sigs)
}

struct Record<'a> {
    name: &'a str,
    target: u32,
    size: Option<(u64, u64)>,
    engine: Option<(u64, u64)>,
    ops: Vec<Op>,
    /// Per subsignature: its signatures and the number of occurrences needed (0: not used).
    subs: Vec<(Vec<BodySig>, u32)>,
}

/// Parse one record completely; it is either supported as a whole or rejected.
fn record(text: &str) -> Result<Record<'_>, Reject> {
    let f: Vec<&str> = text.split(';').map(str::trim).collect();
    let [name, desc, expr, subsigs @ ..] = f.as_slice() else { return Err(Reject::Invalid("field_count")) };
    if name.is_empty() {
        return Err(Reject::Invalid("empty_name"));
    }
    if subsigs.is_empty() {
        return Err(Reject::Invalid("field_count"));
    }
    if subsigs.len() > MAX_SUBSIGS {
        return Err(Reject::Invalid("subsig_count"));
    }
    let mut no = None;
    let desc = description(desc, &mut no)?;
    let target = desc.target.unwrap_or(0);
    let mut subs = Vec::with_capacity(subsigs.len());
    for s in subsigs {
        match subsignature(s, target) {
            Ok(v) => subs.push((v, 0)),
            Err(Reject::Unsupported(k)) => {
                no.get_or_insert(k);
                subs.push((Vec::new(), 0));
            }
            Err(e) => return Err(e),
        }
    }
    if expr.len() > MAX_EXPRESSION {
        return Err(Reject::Unsupported(no.unwrap_or("expression_too_long")));
    }
    let mut e = Expression { rest: expr.as_bytes(), subsigs: subsigs.len(), no };
    let node = e.whole()?;
    if let Some(k) = e.no {
        return Err(Reject::Unsupported(k));
    }
    let mut ops = Vec::new();
    emit(&node, &mut ops);
    if holds(&ops, &[], 0, true) {
        // True for a file in which nothing was found.
        return Err(Reject::Unsupported("expression_without_match"));
    }
    if target == 3 && ops.iter().any(|o| matches!(o, Op::Count { cmp: Cmp::Equal | Cmp::Less, .. })) {
        // There are two views of an HTML file; "at most" in one says nothing about the other.
        return Err(Reject::Unsupported("count_html"));
    }
    for (i, need) in needs(&ops).into_iter().enumerate().take(subs.len()) {
        let (sigs, n) = &mut subs[i];
        *n = need;
        if need > 1 && sigs.len() > 1 {
            return Err(Reject::Unsupported("count_wide_ascii"));
        }
        if need > 1 && !sigs.iter().all(BodySig::fixed_length) {
            return Err(Reject::Unsupported("count_variable_length"));
        }
    }
    let counted = |set: u64| (0..subs.len()).filter(move |i| set >> i & 1 == 1);
    for op in &ops {
        if let Op::Count { set, .. } = *op
            && counted(set).any(|i| counted(set).any(|j| i < j && subs[i].0 == subs[j].0))
        {
            // The same content twice in one group: once or twice is not documented.
            return Err(Reject::Unsupported("count_repeated"));
        }
    }
    Ok(Record { name, target, size: desc.size, engine: desc.engine, ops, subs })
}

/// Feeds what a value hashes to a digest: equal digests stand for equal values.
struct Digesting(Sha256);

impl Hasher for Digesting {
    fn write(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    fn finish(&self) -> u64 {
        0 // not used: the digest is read
    }
}

impl Record<'_> {
    /// Identity of everything but the name, for the count of exact duplicates: conditions (also the
    /// `Engine` range), expression and subsignatures in their order, those that are not used included.
    fn key(&self) -> [u8; 16] {
        let mut h = Digesting(Sha256::new());
        (self.target, self.size, self.engine, &self.ops, &self.subs).hash(&mut h);
        let d: [u8; 32] = h.0.finalize().into();
        std::array::from_fn(|i| d[i])
    }
}

pub fn parse_ldb(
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
        let r = match record(text) {
            Ok(r) => r,
            Err(e) => {
                reject(cov, e);
                continue;
            }
        };
        if !keep(lineno, line, r.name) {
            cov.suppressed += 1;
            continue;
        }
        let set = match r.target {
            3 => &mut b.html,
            7 => &mut b.text,
            _ => &mut b.raw,
        };
        let room = set.logical.has_room();
        let Some(idx) = room.then(|| meta.push(&cov.source, &cov.provider, lineno, r.name)).flatten() else {
            cov.invalid("rule_table_capacity");
            continue;
        };
        if !set.logical_seen.insert(r.key()) {
            cov.duplicate_aliases += 1;
        }
        let first = set.logical.push(idx, &r);
        for (i, (sigs, need)) in (first..).zip(r.subs) {
            for s in sigs.into_iter().filter(|_| need > 0) {
                set.add_sub(s, i, need);
            }
        }
        cov.native_supported += 1;
    }
}
