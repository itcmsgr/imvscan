// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: YARA rules compiled with YARA-X (Pulley) with per-rule accounting and includes disabled
// Implements: ADR-027, ADR-038, ADR-036
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — YARA-X integration and compile-error accounting tests
// Assisted-by: Claude Code (Anthropic) — single-open bounded YARA source read
// =============================================================================
//! YARA rules compiled with YARA-X (Pulley; ADR-027).
//!
//! * One namespace per source file; `include` directives are disabled (a rule
//!   file must not pull other files from the system).
//! * Legacy regexp syntax is accepted (`relaxed_re_syntax`) so rules keep their
//!   YARA meaning instead of failing.
//! * Per-rule accounting: YARA-X keeps the valid rules of a source in which
//!   other rules fail. Received = declared rules; supported = compiled rules;
//!   dropped rules are classified from the compiler errors (unknown module →
//!   unsupported, other → invalid).
//! * Exact duplicates ([`super::yara_identity`]) are counted for the active rules, also between files.
//!   YARA-X refuses a second rule of the same name in one file. If it is a copy of the first, nothing
//!   is lost: it is counted as active and as a duplicate. With other content it is invalid.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::exclusions::Exclusions;
use super::yara_identity::{Declared, Identity, declared};
use super::{MAX_RULE_FILE, Source, SourceCoverage};
use crate::governor::heavy::Gate;

pub struct YaraRules {
    pub rules: yara_x::Rules,
    /// namespace → (provider, source file name)
    pub sources: HashMap<String, (String, String)>,
    /// (namespace, identifier) of rules suppressed by an exclusion list (ADR-041).
    /// YARA-X cannot drop one rule of a compiled source, so suppressed rules are
    /// evaluated but their matches are discarded; rules that reference them are unaffected.
    pub suppressed: HashSet<(String, String)>,
}

/// Author of a rule from its metadata (`author`, any case; several are joined).
pub fn rule_author(r: &yara_x::Rule<'_, '_>) -> Option<String> {
    let v: Vec<String> = yara_x::Rule::metadata(r)
        .filter(|(k, _)| k.eq_ignore_ascii_case("author"))
        .filter_map(|(_, v)| match v {
            yara_x::MetaValue::String(s) => Some(s.to_string()),
            yara_x::MetaValue::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        })
        .collect();
    (!v.is_empty()).then(|| v.join("; "))
}

fn namespace_for(i: usize, file: &str) -> String {
    let stem: String = file.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    format!("f{i}_{stem}")
}

/// Lexical count of rule declarations (`[private|global ]*rule <ident>` at line start,
/// skipping `/* */` blocks). An estimate; never allowed to undercount compiled rules.
pub fn declared_rules(text: &str) -> u64 {
    let mut n = 0;
    let mut in_block = false;
    for line in text.lines() {
        let mut l = line.trim_start();
        if in_block {
            match l.find("*/") {
                Some(p) => {
                    in_block = false;
                    l = l[p + 2..].trim_start();
                }
                None => continue,
            }
        }
        if l.starts_with("/*") && !l.contains("*/") {
            in_block = true;
            continue;
        }
        let mut words = l.split_whitespace();
        let mut w = words.next();
        while matches!(w, Some("private") | Some("global")) {
            w = words.next();
        }
        if w == Some("rule") && words.next().is_some_and(|id| id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')) {
            n += 1;
        }
    }
    n
}

/// The declarations of one file, and which of them YARA-X did not take because the name was in use.
#[derive(Default)]
struct Names {
    /// Name → identity of the first declaration, number of later ones, number of copies among them.
    /// Empty if the text was not understood; nothing is called a duplicate then.
    declared: HashMap<String, (Identity, u64, u64)>,
    refused: HashMap<String, u64>,
}

impl Names {
    fn of(declared: Vec<Declared>) -> Self {
        let mut n = Names::default();
        for d in declared {
            n.declared
                .entry(d.name)
                .and_modify(|(first, later, copies)| {
                    *later += 1;
                    *copies += u64::from(d.identity == *first);
                })
                .or_insert((d.identity, 0, 0));
        }
        n
    }

    fn refused(&self, name: &str) -> u64 {
        self.refused.get(name).copied().unwrap_or(0)
    }

    /// The first declaration of `name` is the one that was compiled: every later one was refused for
    /// its name. Returns its identity and the number of later copies of it.
    fn compiled(&self, name: &str) -> Option<(Identity, u64)> {
        let (first, later, copies) = *self.declared.get(name)?;
        (later == self.refused(name)).then_some((first, copies))
    }

    /// Every declaration refused for `name` is a copy.
    fn only_copies(&self, name: &str) -> bool {
        self.compiled(name).is_some_and(|(_, copies)| copies == self.refused(name))
    }
}

/// The name in "duplicate rule `NAME`".
fn refused_name(e: &yara_x::errors::CompileError) -> Option<String> {
    if !matches!(e, yara_x::errors::CompileError::DuplicateRule(_)) {
        return None;
    }
    e.to_string().split('`').nth(1).map(str::to_string)
}

/// Build the compiled rules. One *environmental* failure is classified, not hidden:
/// YARA-X (via wasmtime) panics when the OS refuses executable memory (JIT
/// evaluation build under `MemoryDenyWriteExecute=yes` / SELinux `deny_execmem`).
/// That case becomes a configuration error (exit 3). Any other panic is a defect
/// and is re-raised unchanged (ADR-036).
fn build_guarded(compiler: yara_x::Compiler<'_>) -> Result<yara_x::Rules, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || compiler.build())) {
        Ok(rules) => Ok(rules),
        Err(e) => {
            let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
            if msg.contains("make memory executable") {
                crate::platform::failure::forget_last_panic();
                Err(format!(
                    "YARA-X engine initialisation failed: executable memory refused by the OS ({}). This build uses the JIT, which is \
                     evaluation-only; use the default (Pulley) build",
                    msg.lines().next().unwrap_or("").trim()
                ))
            } else {
                std::panic::resume_unwind(e)
            }
        }
    }
}

/// Text of one YARA source as read by the caller of `compile_with`.
pub struct YaraText {
    /// Size of the source, recorded in its accounting (0 when it could not be examined or is too large).
    pub original_bytes: u64,
    /// The rule text, or the reason it is unusable (counted as one invalid record).
    pub text: Result<String, String>,
}

/// Read one YARA source from disk (bounded by `MAX_RULE_FILE`). The file is opened once;
/// its size is taken from that descriptor and at most `MAX_RULE_FILE` bytes are read from
/// it (no `stat` of the path followed by a second open).
pub fn read_text(path: &Path, gate: &Gate) -> YaraText {
    use std::io::Read;
    let too_large = || YaraText { original_bytes: 0, text: Err("file_too_large".to_string()) };
    let mut f = match crate::platform::open_regular(path, false) {
        Ok(f) => f,
        Err(e) => return YaraText { original_bytes: 0, text: Err(e.to_string()) },
    };
    let len = match crate::platform::file_len(&f) {
        Ok(n) if n > MAX_RULE_FILE => return too_large(),
        Ok(n) => n,
        Err(e) => return YaraText { original_bytes: 0, text: Err(e.to_string()) },
    };
    let mut b = Vec::new();
    if let Err(e) = gate.reads(&mut f).take(MAX_RULE_FILE + 1).read_to_end(&mut b) {
        return YaraText { original_bytes: len, text: Err(e.to_string()) };
    }
    if b.len() as u64 > MAX_RULE_FILE {
        return too_large();
    }
    YaraText { original_bytes: len, text: String::from_utf8(b).map_err(|_| "not_utf8".to_string()) }
}

pub fn compile(files: &[&Source], coverage: &mut Vec<SourceCoverage>, excl: &mut Exclusions) -> Result<YaraRules, String> {
    compile_with(files, coverage, excl, &mut |_, src| Ok(read_text(&src.path, &Gate::open())))
}

/// `compile`, with the text of `files[i]` supplied by `read(i, file)`, one source at a time.
/// An `Err` from `read` aborts the compile (e.g. a source that fails verification).
pub fn compile_with<E: From<String>>(
    files: &[&Source],
    coverage: &mut Vec<SourceCoverage>,
    excl: &mut Exclusions,
    read: &mut dyn FnMut(usize, &Source) -> Result<YaraText, E>,
) -> Result<YaraRules, E> {
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    compiler.enable_includes(false);
    let mut sources = HashMap::new();
    let mut covs: Vec<(String, SourceCoverage, u64, bool)> = Vec::new(); // (ns, cov, module errors, readable)
    let mut names: HashMap<String, Names> = HashMap::new();
    for (i, src) in files.iter().enumerate() {
        let path: &Path = &src.path;
        let mut cov = SourceCoverage::new(&src.provider, path, super::Format::Yara);
        let ns = namespace_for(i, &cov.source);
        let t = std::time::Instant::now();
        let YaraText { original_bytes, text } = read(i, src)?;
        cov.original_bytes = original_bytes;
        let mut module_err = 0;
        let readable = text.is_ok();
        match text {
            Err(reason) => {
                cov.physical_lines = 1;
                cov.invalid(&reason);
                cov.error = Some(reason);
            }
            Ok(text) => {
                let found = declared(&text).unwrap_or_default();
                cov.physical_lines = declared_rules(&text).max(found.len() as u64);
                let mut found = Names::of(found);
                compiler.new_namespace(&ns);
                let before = compiler.errors().len();
                let origin = path.to_string_lossy().into_owned();
                let _ = compiler.add_source(yara_x::SourceCode::from(text.as_str()).with_origin(origin.as_str()));
                let errors = &compiler.errors()[before..];
                for name in errors.iter().filter_map(refused_name) {
                    *found.refused.entry(name).or_default() += 1;
                }
                for e in errors {
                    let m = e.to_string();
                    if m.contains("unknown module") {
                        module_err += 1;
                    }
                    if cov.error.is_none() && !refused_name(e).is_some_and(|n| found.only_copies(&n)) {
                        cov.error = Some(m.lines().next().unwrap_or("compile error").to_string());
                    }
                }
                names.insert(ns.clone(), found);
                sources.insert(ns.clone(), (src.provider.clone(), cov.source.clone()));
            }
        }
        cov.parse_ms = t.elapsed().as_millis() as u64;
        covs.push((ns, cov, module_err, readable));
    }
    let rules = build_guarded(compiler).map_err(E::from)?;
    let mut compiled: HashMap<String, u64> = HashMap::new();
    let mut suppressed: HashSet<(String, String)> = HashSet::new();
    let mut suppressed_n: HashMap<String, u64> = HashMap::new();
    let mut duplicates: HashMap<String, u64> = HashMap::new();
    let mut seen: HashSet<Identity> = HashSet::new();
    for r in rules.iter() {
        let ns = r.namespace().to_string();
        let (provider, src) = sources.get(&ns).cloned().unwrap_or_default();
        let ident = r.identifier();
        let known = names.get(&ns).and_then(|n| n.compiled(ident));
        let copies = known.map_or(0, |(_, n)| n);
        *compiled.entry(ns.clone()).or_default() += 1 + copies;
        // ClamAV: the MD5 form of an exclusion is computed over the rule identifier.
        if !excl.keep(&provider, &format!("{src}:{ident}"), ident, ident.as_bytes()) {
            *suppressed_n.entry(ns.clone()).or_default() += 1 + copies;
            suppressed.insert((ns, ident.to_string()));
        } else if let Some((identity, _)) = known {
            *duplicates.entry(ns).or_default() += copies + u64::from(!seen.insert(identity));
        }
    }
    for (ns, mut cov, module_err, readable) in covs {
        if readable {
            let ok = compiled.get(&ns).copied().unwrap_or(0);
            cov.physical_lines = cov.physical_lines.max(ok);
            let sup = suppressed_n.get(&ns).copied().unwrap_or(0);
            cov.native_supported = ok - sup;
            cov.suppressed = sup;
            cov.duplicate_aliases = duplicates.get(&ns).copied().unwrap_or(0);
            let dropped = cov.physical_lines - ok;
            let unsup = module_err.min(dropped);
            cov.unsupported_n("yara_unknown_module", unsup);
            cov.invalid_n("yara_compile_error", dropped - unsup);
        }
        coverage.push(cov);
    }
    Ok(YaraRules { rules, sources, suppressed })
}
