// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Where request data, decoded data and remote content go inside one PHP file, without executing it
// Implements: SEC-001, SEC-009
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — expression reader and data flow
// =============================================================================
//! What happens to the data of a request, to decoded data and to remote content inside one PHP file.
//!
//! The code is read once from the start to the end, expression by expression; nothing is executed and
//! no syntax tree is kept. For every value the reader knows at most: where it comes from (request,
//! decoder, network), and its text if that is short and constant. Variables keep this within their
//! function. A branch does not forget what a variable had before it.
//!
//! What is not followed: object properties, array elements that are assigned one by one, parameters and
//! return values of the file's own functions, included files. The result of an unknown function
//! counts as harmless. So a missing observation says nothing about a file.

use std::borrow::Cow;
use std::collections::HashMap;

use super::token::{Meter, Op, Poll, Quote, Tok, Token, Tokens, name_byte, name_start};
use super::{LIMITS, Level, Limit, Structure};

/// What is known about a value, one bit each.
type Marks = u32;

/// The value comes from the request.
const REQUEST: Marks = 1;
/// A decoder produced the value.
const DECODED: Marks = 2;
/// The value was read from another server.
const REMOTE: Marks = 4;
/// It was read from inside an archive.
const FROM_ZIP: Marks = 1 << 8;
const FROM_PHAR: Marks = 1 << 9;
/// The same, and the name of the ZIP archive is not written in the file.
const FROM_ANY_ZIP: Marks = 1 << 16;
const DATA: Marks = REQUEST | DECODED | REMOTE | FROM_ZIP | FROM_PHAR | FROM_ANY_ZIP;
/// Text that starts with a web address.
const ADDRESS: Marks = 8;
/// An array written down here: its elements are not known one by one.
const ARRAY: Marks = 16;
/// `$_SERVER`, of which some elements come from the request.
const SERVER: Marks = 32;
/// `$_FILES`, of which some elements come from PHP itself.
const FILES: Marks = 64;
/// Only a part of the text comes from there: the rest is written in the file.
const PART: Marks = 128;
/// What is left of a path of which only a part is known: its start names a place inside an archive.
const ZIP: Marks = 1 << 10;
const PHAR: Marks = 1 << 11;
/// The same: a constant part is written so that a reader does not see it.
const HIDDEN: Marks = 1 << 12;
/// The same: its end names a hidden file, or a file that is no code.
const NO_CODE: Marks = 1 << 13;
/// The same: its last file name is written down, or, with ENTRY, that of the archive before the `#`.
const NAMED: Marks = 1 << 14;
const ENTRY: Marks = 1 << 15;
/// The same: its known end is a slash, so the known text that follows is a name.
const SLASH: Marks = 1 << 17;
const NAME: Marks = NAMED | ENTRY | SLASH;
const PATH: Marks = ZIP | PHAR | HIDDEN | NO_CODE | NAME;

/// Functions that run code or a command.
const EXECUTE: &[&str] =
    &["assert", "create_function", "eval", "exec", "passthru", "pcntl_exec", "popen", "proc_open", "shell_exec", "system"];
const DECODE: &[&str] = &[
    "base64_decode",
    "convert_uudecode",
    "gzdecode",
    "gzinflate",
    "gzuncompress",
    "hex2bin",
    "openssl_decrypt",
    "str_rot13",
    "strrev",
    "zlib_decode",
];
const FETCH: &[&str] = &["curl_exec", "wp_remote_get", "wp_remote_retrieve_body"];
/// The result is made of the arguments.
const PASS: &[&str] = &[
    "addslashes",
    "array_filter",
    "array_merge",
    "array_pop",
    "array_shift",
    "array_values",
    "current",
    "end",
    "explode",
    "html_entity_decode",
    "htmlspecialchars_decode",
    "implode",
    "join",
    "json_decode",
    "ltrim",
    "preg_replace",
    "rawurldecode",
    "reset",
    "rtrim",
    "sprintf",
    "str_ireplace",
    "str_replace",
    "stripcslashes",
    "stripslashes",
    "strtolower",
    "strtr",
    "strval",
    "substr",
    "trim",
    "unserialize",
    "urldecode",
    "wp_unslash",
];
/// Functions that call another function, and which argument names it.
const CALLBACK: &[(&str, usize)] = &[
    ("array_filter", 1),
    ("array_map", 0),
    ("array_reduce", 1),
    ("array_walk", 1),
    ("call_user_func", 0),
    ("call_user_func_array", 0),
    ("forward_static_call", 0),
    ("ob_start", 0),
    ("preg_replace_callback", 1),
    ("register_shutdown_function", 0),
    ("uasort", 1),
    ("uksort", 1),
    ("usort", 1),
];
/// Longest function name in these lists.
const NAME_MAX: usize = 32;
/// Arguments of a call that are kept apart.
const ARGUMENTS: usize = 4;

type Res<T> = Result<T, Limit>;

/// A short constant text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Text<'a> {
    bytes: Cow<'a, [u8]>,
    /// Put together from pieces, or decoded: it does not stand in the file as it is.
    built: bool,
    /// Decoders one after the other that produced it.
    decoders: usize,
    /// Letters or digits of it are written as escapes, by `chr`, or for a decoder.
    hidden: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Value<'a> {
    marks: Marks,
    /// Where the marked data comes from.
    from: usize,
    text: Option<Text<'a>>,
    number: Option<i64>,
}

impl<'a> Value<'a> {
    fn data(marks: Marks, from: usize) -> Self {
        Value { marks, from, ..Value::default() }
    }

    /// One of the two.
    fn or(self, other: Self) -> Self {
        let from = if self.marks & DATA == 0 { other.from } else { self.from };
        Value::data(self.marks | other.marks | self.path() | other.path(), from)
    }

    fn without_text(self) -> Self {
        Value::data(self.marks & !(ADDRESS | PATH), self.from)
    }

    /// What is known about the value as a path.
    fn path(&self) -> Marks {
        let Some(t) = &self.text else { return self.marks & PATH };
        path_start(&t.bytes) | path_end(&t.bytes, true) | archive(NAMED, &t.bytes) | if t.hidden { HIDDEN } else { 0 }
    }

    fn is_empty_text(&self) -> bool {
        self.text.as_ref().is_some_and(|t| t.bytes.is_empty())
    }

    fn is_plain(&self) -> bool {
        self.marks == 0 && self.text.is_none() && self.number.is_none()
    }
}

/// Arguments of a call, elements of an array, or what stands in brackets.
#[derive(Default)]
struct List<'a> {
    first: Vec<Value<'a>>,
    all: Value<'a>,
    count: usize,
}

impl<'a> List<'a> {
    fn add(&mut self, v: Value<'a>) {
        self.all = std::mem::take(&mut self.all).or(v.clone());
        self.count += 1;
        if self.first.len() < ARGUMENTS {
            self.first.push(v);
        }
    }

    fn get(&self, i: usize) -> Value<'a> {
        self.first.get(i).cloned().unwrap_or_default()
    }

    /// The value of brackets: the only one, or any of several.
    fn value(mut self) -> Value<'a> {
        if self.count == 1 { self.first.pop().unwrap_or_default() } else { self.all }
    }
}

struct Variable<'a> {
    value: Value<'a>,
    /// The block (by its depth) that assigned it last.
    block: usize,
}

/// Variables of one function.
#[derive(Default)]
struct Scope<'a> {
    variables: HashMap<&'a [u8], Variable<'a>>,
    /// For every open block, what its variables were before it.
    before: Vec<Vec<(&'a [u8], Option<Variable<'a>>)>>,
}

/// Something found: the structure, where it is and where its data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub structure: Structure,
    pub at: usize,
    pub from: Option<usize>,
}

struct Flow<'a, 'p> {
    tokens: Tokens<'a, 'p>,
    ahead: Option<Token<'a>>,
    /// Tokens taken.
    taken: u64,
    /// Functions of this file that decode.
    own_decoders: Vec<&'a [u8]>,
    scopes: Vec<Scope<'a>>,
    /// Variables held in all scopes, with their earlier values.
    held: usize,
    /// Bytes of text put together.
    built: usize,
    depth: usize,
    hits: Vec<Hit>,
    more: u32,
}

fn is_one_of(name: &[u8], list: &[&str]) -> bool {
    list.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
}

/// The arrays that hold the data of a request.
fn is_request_array(name: &[u8]) -> bool {
    matches!(name, b"_GET" | b"_POST" | b"_REQUEST" | b"_COOKIE" | b"_FILES")
}

fn is(name: &[u8], word: &str) -> bool {
    name.eq_ignore_ascii_case(word.as_bytes())
}

/// A function name without the leading separator; nothing if it names something in a namespace.
fn global_name(name: &[u8]) -> Option<&[u8]> {
    let name = name.strip_prefix(b"\\").unwrap_or(name);
    (name.len() <= NAME_MAX && !name.contains(&b'\\')).then_some(name)
}

/// The functions of `body` in which a decoder is called: calling them is decoding too.
fn own_decoders<'a>(body: &'a [u8], long: bool, poll: Poll<'_>) -> Res<Vec<&'a [u8]>> {
    let mut tokens = Tokens::new(body, long, LIMITS.tokens, Meter::new(work_limit(body), poll));
    let mut found: Vec<&[u8]> = Vec::new();
    // Open functions with the brace depth of their body.
    let mut open: Vec<(&[u8], usize)> = Vec::new();
    let mut depth = 0usize;
    let mut declared = None;
    let (mut last, mut before) = (Tok::End, Tok::End);
    loop {
        let tok = tokens.next()?.tok;
        match tok {
            Tok::End => return Ok(found),
            // Behind it is data.
            Tok::Word(w) if is(w, "__halt_compiler") => return Ok(found),
            Tok::Word(name) if matches!(last, Tok::Word(w) if is(w, "function")) => declared = Some(name),
            Tok::Op(Op::Open(b'{')) => {
                depth += 1;
                if let Some(name) = declared.take().filter(|_| open.len() < LIMITS.nesting) {
                    open.push((name, depth));
                }
            }
            Tok::Op(Op::Close(b'}')) => {
                if open.last().is_some_and(|(_, d)| *d == depth) {
                    open.pop();
                }
                depth = depth.saturating_sub(1);
            }
            Tok::Op(Op::Open(b'(')) => {
                let method = matches!(before, Tok::Op(Op::Member | Op::DoubleColon)) || matches!(before, Tok::Word(w) if is(w, "function"));
                if let (Tok::Word(w), false, Some((name, _))) = (last, method, open.last())
                    && global_name(w).is_some_and(|w| is_one_of(w, DECODE) && !is(w, "strrev"))
                    && !found.contains(name)
                {
                    if found.len() == LIMITS.own_decoders {
                        return Err(Limit::Names);
                    }
                    found.push(name);
                }
            }
            _ => {}
        }
        (before, last) = (last, tok);
    }
}

fn work_limit(body: &[u8]) -> u64 {
    (body.len() as u64).saturating_mul(LIMITS.work_per_byte).saturating_add(1024)
}

/// Follow the data through `body`. The hits up to a limit stay valid.
pub fn follow(body: &[u8], long: bool, poll: Poll<'_>) -> (Vec<Hit>, u32, Option<Limit>) {
    let (own_decoders, limit) = match own_decoders(body, long, poll) {
        Ok(v) => (v, None),
        Err(e @ (Limit::Stopped | Limit::Time)) => return (Vec::new(), 0, Some(e)),
        Err(e) => (Vec::new(), Some(e)),
    };
    let mut f = Flow {
        tokens: Tokens::new(body, long, LIMITS.tokens, Meter::new(work_limit(body), poll)),
        ahead: None,
        taken: 0,
        own_decoders,
        scopes: vec![Scope::default()],
        held: 0,
        built: 0,
        depth: 0,
        hits: Vec::new(),
        more: 0,
    };
    let limit = f.statements(false).err().or(limit);
    (f.hits, f.more, limit)
}

impl<'a> Flow<'a, '_> {
    // ----- Tokens -----------------------------------------------------------------------------

    fn peek(&mut self) -> Res<Tok<'a>> {
        if self.ahead.is_none() {
            self.ahead = Some(self.tokens.next()?);
        }
        Ok(self.ahead.map_or(Tok::End, |t| t.tok))
    }

    fn take(&mut self) -> Res<Token<'a>> {
        self.peek()?;
        self.taken += 1;
        Ok(self.ahead.take().unwrap_or(Token { tok: Tok::End, at: 0 }))
    }

    fn eat(&mut self, op: Op) -> Res<bool> {
        let hit = self.peek()? == Tok::Op(op);
        if hit {
            self.take()?;
        }
        Ok(hit)
    }

    fn word(&mut self, word: &str) -> Res<bool> {
        Ok(matches!(self.peek()?, Tok::Word(w) if is(w, word)))
    }

    /// One level deeper; the caller goes back with `self.depth -= 1`.
    fn enter(&mut self) -> Res<()> {
        self.depth += 1;
        if self.depth > LIMITS.nesting { Err(Limit::Nesting) } else { Ok(()) }
    }

    // ----- Variables --------------------------------------------------------------------------

    fn hold(&mut self) -> Res<()> {
        self.held += 1;
        if self.held > LIMITS.variables { Err(Limit::Names) } else { Ok(()) }
    }

    fn lookup(&self, name: &[u8], at: usize) -> Value<'a> {
        match name {
            b"_GET" | b"_POST" | b"_REQUEST" | b"_COOKIE" => Value::data(REQUEST, at),
            b"_FILES" => Value::data(REQUEST | FILES, at),
            b"_SERVER" => Value::data(SERVER, at),
            _ => self.scopes.last().and_then(|s| s.variables.get(name)).map(|v| v.value.clone()).unwrap_or_default(),
        }
    }

    fn assign(&mut self, name: &'a [u8], mut value: Value<'a>) -> Res<()> {
        if value.marks & ARRAY != 0 {
            value = Value::default();
        }
        let Some(scope) = self.scopes.last_mut() else { return Ok(()) };
        let block = scope.before.len();
        let old = scope.variables.get(name);
        // What is not in the list has nothing worth knowing.
        if old.is_none() && value.is_plain() {
            return Ok(());
        }
        let (new, same_block) = (old.is_none(), old.is_some_and(|v| v.block == block));
        let old = scope.variables.insert(name, Variable { value, block });
        let saved = match scope.before.last_mut() {
            Some(before) if !same_block => {
                before.push((name, old));
                true
            }
            _ => false,
        };
        if new {
            self.hold()?;
        }
        if saved { self.hold() } else { Ok(()) }
    }

    fn open_block(&mut self) -> Res<()> {
        let Some(scope) = self.scopes.last_mut() else { return Ok(()) };
        scope.before.push(Vec::new());
        if scope.before.len() > LIMITS.blocks { Err(Limit::Nesting) } else { Ok(()) }
    }

    /// The block may not have run: its variables are what they were before or what they are now.
    fn close_block(&mut self) {
        let Some(scope) = self.scopes.last_mut() else { return };
        for (name, old) in scope.before.pop().unwrap_or_default() {
            self.held = self.held.saturating_sub(1);
            let Some(now) = scope.variables.get_mut(name) else { continue };
            now.block = old.as_ref().map_or(0, |o| o.block);
            if let Some(old) = old {
                let new = std::mem::take(&mut now.value);
                let (text, number) = match new.text {
                    Some(t) => (Some(t), new.number),
                    None => (old.value.text.clone(), old.value.number),
                };
                now.value = Value { text, number, ..old.value.or(Value::data(new.marks, new.from)) };
            }
        }
    }

    fn close_scope(&mut self) {
        let Some(s) = self.scopes.pop() else { return };
        self.held = self.held.saturating_sub(s.variables.len() + s.before.iter().map(Vec::len).sum::<usize>());
    }

    // ----- Findings ---------------------------------------------------------------------------

    /// **Rule: code that no PHP can compile does not run**, so what stands behind a certain syntax error
    /// is no finding. Only the content decides, never the name of the file, and only up to the next tag.
    fn hit(&mut self, structure: Structure, at: usize, from: Option<usize>) {
        if self.tokens.broken {
            return;
        }
        let hit = Hit { structure, at, from };
        if self.hits.len() < LIMITS.per_file {
            self.hits.push(hit);
            return;
        }
        self.more = self.more.saturating_add(1);
        // A full list never hides a strong finding: it takes the place of an informational one.
        if structure.level() == Level::Suspicious
            && let Some(weak) = self.hits.iter_mut().rfind(|h| h.structure.level() == Level::Informational)
        {
            *weak = hit;
        }
    }

    /// `v` is executed at `at`.
    fn executed(&mut self, v: &Value<'a>, at: usize) {
        for (mark, structure) in [
            (REQUEST, Structure::RequestDataReachesExecution),
            (DECODED, Structure::DecodedDataReachesExecution),
            (REMOTE, Structure::RemoteContentReachesExecution),
            (FROM_ZIP, Structure::ZipContentReachesExecution),
            (FROM_ANY_ZIP, Structure::VariableZipContentReachesExecution),
            (FROM_PHAR, Structure::PharContentReachesExecution),
        ] {
            if v.marks & mark != 0 {
                self.hit(structure, at, Some(v.from));
            }
        }
    }

    /// The file `v` is included at `at`. It is judged by its path only and never opened.
    fn included(&mut self, v: &Value<'a>, at: usize) {
        if v.marks & REQUEST != 0 {
            self.hit(Structure::RequestDataReachesInclude, at, Some(v.from));
        }
        let path = v.path();
        let zip = if path & NAMED != 0 { Structure::ZipContentReachesExecution } else { Structure::VariableZipContentReachesExecution };
        for (mark, structure) in
            [(ZIP, zip), (PHAR, Structure::PharContentReachesExecution), (HIDDEN, Structure::EncodedPathReachesInclude)]
        {
            if path & mark != 0 {
                self.hit(structure, at, None);
            }
        }
        // Inside an archive the name says nothing more.
        if path & NO_CODE != 0 && path & (ZIP | PHAR) == 0 {
            self.hit(Structure::UnusualFileReachesInclude, at, None);
        }
    }

    // ----- Statements -------------------------------------------------------------------------

    /// Statements up to the end, or up to the closing brace if they are a `body`.
    fn statements(&mut self, body: bool) -> Res<()> {
        let mut open = 0usize;
        loop {
            match self.peek()? {
                Tok::End => break,
                Tok::Op(Op::Open(b'{')) => {
                    self.take()?;
                    self.open_block()?;
                    open += 1;
                }
                Tok::Op(Op::Close(b'}')) => {
                    self.take()?;
                    if open > 0 {
                        open -= 1;
                        self.close_block();
                    } else if body {
                        break;
                    }
                }
                _ => self.statement()?,
            }
        }
        (0..open).for_each(|_| self.close_block());
        Ok(())
    }

    fn statement(&mut self) -> Res<()> {
        self.enter()?;
        match self.peek()? {
            Tok::Word(w) if is_one_of(w, &["if", "elseif", "while", "for"]) => {
                self.take()?;
                if self.eat(Op::Open(b'('))? {
                    self.list(b')')?;
                }
                self.controlled()?;
            }
            Tok::Word(w) if is(w, "foreach") => {
                self.take()?;
                if self.eat(Op::Open(b'('))? {
                    let v = self.expression()?.without_text();
                    // Everything that is named after `as` gets an element.
                    loop {
                        match self.take()?.tok {
                            Tok::End | Tok::Op(Op::Close(b')')) => break,
                            Tok::Var(name) => self.assign(name, v.clone())?,
                            _ => {}
                        }
                    }
                }
                self.controlled()?;
            }
            Tok::Word(w) if is(w, "else") => {
                self.take()?;
                if !self.word("if")? {
                    self.controlled()?;
                }
            }
            _ => {
                let before = self.taken;
                self.expression()?;
                if self.taken == before {
                    self.take()?;
                }
            }
        }
        self.depth -= 1;
        Ok(())
    }

    /// What an `if` or a loop controls. In braces it is a block like any other.
    fn controlled(&mut self) -> Res<()> {
        if matches!(self.peek()?, Tok::Op(Op::Open(b'{') | Op::Colon | Op::Semicolon)) {
            return Ok(());
        }
        self.open_block()?;
        self.statement()?;
        self.close_block();
        Ok(())
    }

    // ----- Expressions ------------------------------------------------------------------------

    fn expression(&mut self) -> Res<Value<'a>> {
        self.enter()?;
        let mut v = self.first_that_exists()?;
        while self.eat(Op::Question)? {
            if self.eat(Op::Colon)? {
                v = v.or(self.first_that_exists()?);
            } else {
                v = self.expression()?;
                if self.eat(Op::Colon)? {
                    v = v.or(self.first_that_exists()?);
                }
            }
        }
        self.depth -= 1;
        Ok(v)
    }

    fn first_that_exists(&mut self) -> Res<Value<'a>> {
        let mut v = self.truth()?;
        while self.eat(Op::Coalesce)? {
            v = v.or(self.truth()?);
        }
        Ok(v)
    }

    /// The result of a comparison says nothing about the data.
    fn truth(&mut self) -> Res<Value<'a>> {
        let mut v = self.joined()?;
        while self.eat(Op::Truth)? || self.word("instanceof")? {
            self.joined()?;
            v = Value::default();
        }
        Ok(v)
    }

    fn joined(&mut self) -> Res<Value<'a>> {
        let mut v = self.sum()?;
        while self.eat(Op::Dot)? {
            let w = self.sum()?;
            v = self.join(v, w)?;
        }
        Ok(v)
    }

    fn sum(&mut self) -> Res<Value<'a>> {
        let mut v = self.single()?;
        while let Tok::Op(Op::Arithmetic(op)) = self.peek()? {
            self.take()?;
            let w = self.single()?;
            v = self.calculate(op, v, w)?;
        }
        Ok(v)
    }

    /// Bytes of text are put together. All of it is counted.
    fn build(&mut self, n: usize) -> Res<()> {
        self.built += n;
        if self.built > LIMITS.built { Err(Limit::Strings) } else { Ok(()) }
    }

    fn text(&mut self, bytes: Vec<u8>, decoders: usize, hidden: bool) -> Option<Text<'a>> {
        (bytes.len() <= LIMITS.text).then_some(Text { bytes: Cow::Owned(bytes), built: true, decoders, hidden })
    }

    fn join(&mut self, a: Value<'a>, b: Value<'a>) -> Res<Value<'a>> {
        let address = a.marks & ADDRESS;
        let part = (a.marks ^ b.marks) & REQUEST != 0 && !a.is_empty_text() && !b.is_empty_text();
        let start = if a.is_empty_text() { b.path() } else { a.path() } & (ZIP | PHAR);
        let end = match &b.text {
            Some(t) if t.bytes.is_empty() => a.path() & NO_CODE,
            Some(t) => path_end(&t.bytes, a.is_empty_text()),
            None => b.path() & NO_CODE,
        };
        let name = match &b.text {
            Some(t) => archive(a.path(), &t.bytes),
            None => then(a.path(), b.path()),
        };
        let path = start | end | name | (a.path() | b.path()) & HIDDEN;
        let digits = |v: &Value<'a>| {
            v.number.map(|n| Text { bytes: Cow::Owned(n.to_string().into_bytes()), built: false, decoders: 0, hidden: false })
        };
        let (left, right) = (a.text.clone().or_else(|| digits(&a)), b.text.clone().or_else(|| digits(&b)));
        let text = match (left, right) {
            (Some(l), Some(r)) if r.bytes.is_empty() => Some(l),
            (Some(l), Some(r)) if l.bytes.is_empty() => Some(r),
            (Some(l), Some(r)) if l.bytes.len() + r.bytes.len() <= LIMITS.text => {
                self.build(l.bytes.len() + r.bytes.len())?;
                self.text([&*l.bytes, &*r.bytes].concat(), l.decoders.max(r.decoders), l.hidden | r.hidden)
            }
            _ => None,
        };
        let mut v = a.or(b);
        // A known text speaks for itself.
        let path = if text.is_none() { path } else { 0 };
        v.marks = v.marks & !(ADDRESS | ARRAY | PATH) | address | path | if part { PART } else { 0 };
        v.text = text;
        Ok(v)
    }

    fn calculate(&mut self, op: u8, a: Value<'a>, b: Value<'a>) -> Res<Value<'a>> {
        if let (Some(x), Some(y)) = (a.number, b.number) {
            let number = match op {
                b'+' => x.checked_add(y),
                b'-' => x.checked_sub(y),
                b'*' => x.checked_mul(y),
                b'^' => Some(x ^ y),
                b'/' => x.checked_div(y),
                b'%' => x.checked_rem(y),
                _ => None,
            };
            return Ok(Value { number, ..Value::default() });
        }
        // Two texts can be combined byte by byte.
        if !matches!(op, b'^' | b'|' | b'&') {
            return Ok(Value::default());
        }
        let text = match (&a.text, &b.text) {
            (Some(x), Some(y)) if op == b'^' => {
                self.build(x.bytes.len())?;
                self.text(x.bytes.iter().zip(y.bytes.iter()).map(|(x, y)| x ^ y).collect(), 0, true)
            }
            _ => None,
        };
        Ok(Value { text, ..a.or(b).without_text() })
    }

    /// One value with what stands before it.
    fn single(&mut self) -> Res<Value<'a>> {
        let (mut number, mut invert, mut negative) = (false, false, false);
        loop {
            match self.peek()? {
                Tok::Op(Op::Prefix(b'!')) | Tok::Cast(false) => number = true,
                Tok::Op(Op::Prefix(b'~')) => invert = !invert,
                Tok::Op(Op::Arithmetic(b'-')) => negative = !negative,
                Tok::Op(Op::Prefix(_) | Op::Step | Op::Arithmetic(b'+' | b'&')) | Tok::Cast(true) => {}
                Tok::Word(w) if is_one_of(w, &["clone", "echo", "print", "return", "throw", "yield", "from", "case"]) => {}
                Tok::Word(w) if is_one_of(w, &["include", "include_once", "require", "require_once"]) => {
                    let at = self.take()?.at;
                    let v = self.expression()?;
                    self.included(&v, at);
                    return Ok(Value::default());
                }
                Tok::Word(w) if is(w, "new") => {
                    self.take()?;
                    return self.instance();
                }
                _ => break,
            }
            self.take()?;
        }
        let mut v = self.value()?;
        if number {
            return Ok(Value { number: v.number, ..Value::default() });
        }
        if negative {
            v.number = v.number.and_then(i64::checked_neg);
        }
        if invert && let Some(t) = v.text.take() {
            self.build(t.bytes.len())?;
            v.text = self.text(t.bytes.iter().map(|b| !b).collect(), 0, true);
        }
        Ok(v)
    }

    /// Behind `new`: the brackets hold arguments of a constructor, not of a function.
    fn instance(&mut self) -> Res<Value<'a>> {
        match self.peek()? {
            Tok::Word(w) if is(w, "class") => {
                self.take()?;
                self.class()?;
            }
            Tok::Word(_) | Tok::Var(_) | Tok::Dollar | Tok::Op(Op::Open(b'(')) => {
                if self.take()?.tok == Tok::Op(Op::Open(b'(')) {
                    self.list(b')')?;
                }
                loop {
                    match self.peek()? {
                        Tok::Op(Op::Member | Op::DoubleColon) => {
                            self.take()?;
                            if matches!(self.peek()?, Tok::Word(_) | Tok::Var(_)) {
                                self.take()?;
                            }
                        }
                        Tok::Op(Op::Open(b'[')) => {
                            self.take()?;
                            self.list(b']')?;
                        }
                        _ => break,
                    }
                }
                if self.eat(Op::Open(b'('))? {
                    self.list(b')')?;
                }
            }
            _ => {}
        }
        self.parts(Value::default())
    }

    fn value(&mut self) -> Res<Value<'a>> {
        // What separates or ends expressions is left to the caller.
        if matches!(
            self.peek()?,
            Tok::End | Tok::Op(Op::Close(_) | Op::Semicolon | Op::Comma | Op::Colon | Op::Arrow | Op::Question | Op::Open(b'{'))
        ) {
            return Ok(Value::default());
        }
        let Token { tok, at } = self.take()?;
        let v = match tok {
            Tok::Var(name) => return self.variable(name, at),
            Tok::Dollar => self.indirect(at)?,
            Tok::Word(w) => return self.named(w, at),
            Tok::Number(n) => Value { number: parse_number(n), ..Value::default() },
            Tok::Text(Quote::Plain, raw) => self.plain(raw, at)?,
            Tok::Text(Quote::Variables, raw) => self.with_variables(raw, at)?,
            Tok::Text(Quote::Backtick, raw) => {
                let v = self.with_variables(raw, at)?;
                self.executed(&v, at);
                Value::default()
            }
            Tok::Op(Op::Open(b'(')) => self.list(b')')?.value(),
            Tok::Op(Op::Open(b'[')) => array(self.list(b']')?),
            Tok::Attribute => {
                self.list(b']')?;
                return Ok(Value::default());
            }
            _ => return Ok(Value::default()),
        };
        self.parts(v)
    }

    fn variable(&mut self, name: &'a [u8], at: usize) -> Res<Value<'a>> {
        let op = match self.peek()? {
            Tok::Op(op @ (Op::Assign | Op::AssignConcat | Op::AssignCoalesce | Op::AssignOther)) => op,
            _ => {
                let v = self.lookup(name, at);
                return self.parts(v);
            }
        };
        self.take()?;
        let new = self.expression()?;
        let v = match op {
            Op::Assign => new,
            Op::AssignConcat => {
                let old = self.lookup(name, at);
                self.join(old, new)?
            }
            Op::AssignCoalesce => self.lookup(name, at).or(new),
            _ => Value::default(),
        };
        self.assign(name, v.clone())?;
        Ok(v)
    }

    /// `$$name` and `${'name'}`: the variable, if its name is known.
    fn indirect(&mut self, at: usize) -> Res<Value<'a>> {
        let name = match self.peek()? {
            Tok::Op(Op::Open(b'{')) => {
                self.take()?;
                self.list(b'}')?.value()
            }
            Tok::Var(name) => {
                self.take()?;
                self.lookup(name, at)
            }
            _ => return Ok(Value::default()),
        };
        Ok(name.text.map(|t| self.lookup(&t.bytes, at)).unwrap_or_default())
    }

    fn plain(&mut self, raw: &'a [u8], at: usize) -> Res<Value<'a>> {
        self.tokens.meter.charge(1)?;
        let mut marks = if starts_with_address(raw) { ADDRESS } else { 0 };
        let text = (raw.len() <= LIMITS.text).then_some(Text { bytes: Cow::Borrowed(raw), built: false, decoders: 0, hidden: false });
        if text.is_none() {
            marks |= path_start(raw) | path_end(raw, true) | archive(NAMED, raw);
        }
        Ok(Value { text, ..Value::data(marks, at) })
    }

    /// A string with its variables and escapes.
    fn with_variables(&mut self, raw: &'a [u8], at: usize) -> Res<Value<'a>> {
        self.tokens.meter.charge(raw.len())?;
        if !raw.iter().any(|b| matches!(b, b'$' | b'\\')) {
            return self.plain(raw, at);
        }
        let mut v = Value::data(if starts_with_address(raw) { ADDRESS } else { 0 }, at);
        let (mut out, mut known, mut built) = (Vec::new(), true, false);
        // Nothing unknown comes before the text.
        let mut name_of_archive = NAMED;
        // For a text that is known in part only: how it starts (once a part is missing), what the last
        // unknown part ends with, and whether a part is hidden. `out` then holds what follows that part.
        let (mut start, mut end, mut hides) = (None::<Marks>, 0, false);
        let (mut i, mut braces, mut literal) = (0, false, false);
        while let Some(&b) = raw.get(i) {
            let rest = raw.get(i..).unwrap_or_default();
            i += 1;
            match b {
                b'\\' => {
                    let (n, byte, hidden) = escape(rest);
                    i += n - 1;
                    built |= hidden;
                    hides |= hidden;
                    literal = true;
                    out.extend(byte);
                    if byte.is_none() {
                        (known, end) = (false, 0);
                        start.get_or_insert(path_start(&out));
                        name_of_archive = then(archive(name_of_archive, &out), 0);
                        out.clear();
                    }
                }
                // The braces around a variable do not belong to the text.
                b'{' if rest.get(1) == Some(&b'$') => braces = true,
                b'}' if braces => braces = false,
                b'$' => {
                    let skip = 1 + usize::from(rest.get(1) == Some(&b'{'));
                    braces |= skip == 2;
                    let name = rest.get(skip..).unwrap_or_default();
                    if !name.first().copied().is_some_and(name_start) {
                        (known, end) = (false, 0);
                        start.get_or_insert(path_start(&out));
                        name_of_archive = then(archive(name_of_archive, &out), 0);
                        out.clear();
                        continue;
                    }
                    let n = name.iter().take_while(|b| name_byte(**b)).count();
                    i += skip - 1 + n;
                    let mut part = self.lookup(name.get(..n).unwrap_or_default(), at);
                    let element = name.get(n..name.len().min(n + ELEMENT_MAX)).unwrap_or_default();
                    let member = element.starts_with(b"->") || element.starts_with(b"?->");
                    let mut len_of_element = 0;
                    if member || element.starts_with(b"[") {
                        let end = if braces { b'}' } else { b']' };
                        let len = match element.iter().position(|b| *b == end) {
                            _ if member && !braces => 0,
                            Some(p) => p + usize::from(!braces),
                            None => 0,
                        };
                        i += len;
                        len_of_element = len;
                        let element = element.get(..len).unwrap_or_default();
                        part = if member
                            || part.marks & FILES != 0 && FROM_PHP.iter().any(|k| element.windows(k.len()).any(|w| w == k.as_bytes()))
                        {
                            Value::default()
                        } else {
                            part.without_text()
                        };
                    }
                    // A request array as a whole becomes the word "Array" in a text.
                    if len_of_element == 0 && !member && is_request_array(name.get(..n).unwrap_or_default()) {
                        part = Value::default();
                    }
                    match &part.text {
                        Some(t) => {
                            out.extend_from_slice(&t.bytes);
                            hides |= t.hidden;
                        }
                        None => {
                            (known, end) = (false, part.path() & NO_CODE);
                            start.get_or_insert(if out.is_empty() { part.path() & (ZIP | PHAR) } else { path_start(&out) });
                            name_of_archive = then(archive(name_of_archive, &out), part.path());
                            hides |= part.path() & HIDDEN != 0;
                            out.clear();
                        }
                    }
                    built = true;
                    let marks = v.marks & ADDRESS;
                    v = v.or(part);
                    v.marks = v.marks & DATA | marks;
                }
                b => {
                    literal = true;
                    out.push(b);
                }
            }
            if out.len() > LIMITS.text {
                (known, end) = (false, 0);
                start.get_or_insert(path_start(&out));
                name_of_archive = archive(name_of_archive, &out);
                out.clear();
            }
        }
        if literal && v.marks & REQUEST != 0 {
            v.marks |= PART;
        }
        if known {
            self.build(out.len())?;
            v.text = Some(Text { bytes: Cow::Owned(out), built, decoders: 0, hidden: hides });
        } else {
            let end = if out.is_empty() { end } else { path_end(&out, false) };
            v.marks |= start.unwrap_or_default() | end | archive(name_of_archive, &out) | if hides { HIDDEN } else { 0 };
        }
        Ok(v)
    }

    fn named(&mut self, w: &'a [u8], at: usize) -> Res<Value<'a>> {
        let next = self.peek()?;
        let bracket = next == Tok::Op(Op::Open(b'('));
        if is(w, "function") || (is(w, "fn") && matches!(next, Tok::Op(Op::Open(b'(') | Op::Arithmetic(b'&')))) {
            self.function(is(w, "fn"))?;
            return Ok(Value::default());
        }
        if is_one_of(w, &["class", "interface", "trait", "enum"]) && matches!(next, Tok::Word(_)) {
            self.class()?;
            return Ok(Value::default());
        }
        if is(w, "__halt_compiler") {
            self.tokens.finish();
            self.ahead = None;
            return Ok(Value::default());
        }
        if !bracket {
            return self.parts(Value::default());
        }
        self.take()?;
        let args = self.list(b')')?;
        let v = if is_one_of(w, &["array", "list"]) {
            array(args)
        } else if is(w, "match") && self.eat(Op::Open(b'{'))? {
            self.list(b'}')?.value()
        } else {
            self.call(w, args, at)?
        };
        self.parts(v)
    }

    /// From the parameters to the end of the body. `short`: `fn`, which sees the variables around it.
    fn function(&mut self, short: bool) -> Res<()> {
        self.eat(Op::Arithmetic(b'&'))?;
        if let Tok::Word(_) = self.peek()? {
            self.take()?;
        }
        if !short {
            self.scopes.push(Scope::default());
        }
        if self.eat(Op::Open(b'('))? {
            self.list(b')')?;
        }
        if self.word("use")? {
            self.take()?;
            loop {
                match self.take()?.tok {
                    Tok::End | Tok::Op(Op::Close(b')')) => break,
                    Tok::Var(name) => {
                        let outer = self.scopes.len().checked_sub(2).and_then(|i| self.scopes.get(i));
                        let v = outer.and_then(|s| s.variables.get(name)).map(|v| v.value.clone());
                        self.assign(name, v.unwrap_or_default())?;
                    }
                    _ => {}
                }
            }
        }
        // The type of the result.
        while !matches!(
            self.peek()?,
            Tok::End | Tok::Op(Op::Open(b'{') | Op::Close(_) | Op::Semicolon | Op::Comma | Op::Arrow | Op::Assign)
        ) {
            self.take()?;
        }
        if short {
            if self.eat(Op::Arrow)? {
                self.expression()?;
            }
            return Ok(());
        }
        if self.eat(Op::Open(b'{'))? {
            self.statements(true)?;
        }
        self.close_scope();
        Ok(())
    }

    /// From the name of a class, or the arguments of one without a name, to the end of its body.
    fn class(&mut self) -> Res<()> {
        loop {
            match self.peek()? {
                Tok::Op(Op::Open(b'(')) => {
                    self.take()?;
                    self.list(b')')?;
                }
                Tok::Op(Op::Open(b'{')) => {
                    self.take()?;
                    self.scopes.push(Scope::default());
                    self.statements(true)?;
                    self.close_scope();
                    return Ok(());
                }
                Tok::End | Tok::Op(Op::Semicolon | Op::Close(_)) => return Ok(()),
                _ => {
                    self.take()?;
                }
            }
        }
    }

    /// Everything up to the bracket `close`, which is taken too.
    fn list(&mut self, close: u8) -> Res<List<'a>> {
        let mut list = List::default();
        let mut item: Option<Value<'a>> = None;
        loop {
            match self.peek()? {
                Tok::End => break,
                Tok::Op(Op::Close(c)) if c == close => {
                    self.take()?;
                    break;
                }
                // A bracket is missing: the block ends here all the same.
                Tok::Op(Op::Close(b'}')) => break,
                Tok::Op(Op::Comma) => {
                    self.take()?;
                    list.add(item.take().unwrap_or_default());
                }
                // Before it stood the name of an argument.
                Tok::Op(Op::Colon) => {
                    self.take()?;
                    item = None;
                }
                Tok::Op(Op::Arrow | Op::Semicolon | Op::Close(_)) => {
                    self.take()?;
                }
                _ => {
                    let before = self.taken;
                    let v = self.expression()?;
                    if self.taken == before {
                        self.take()?;
                    }
                    item = Some(match item.take() {
                        Some(i) => i.or(v),
                        None => v,
                    });
                }
            }
        }
        if let Some(v) = item {
            list.add(v);
        }
        Ok(list)
    }

    /// What follows a value: elements, members, calls, assignments to a part of it.
    fn parts(&mut self, mut v: Value<'a>) -> Res<Value<'a>> {
        loop {
            let Tok::Op(op) = self.peek()? else { return Ok(v) };
            match op {
                Op::Open(b'[') => {
                    self.take()?;
                    let i = self.list(b']')?.value();
                    v = self.element(v, &i);
                }
                Op::Member | Op::DoubleColon => {
                    self.take()?;
                    match self.peek()? {
                        Tok::Word(_) | Tok::Var(_) => {
                            self.take()?;
                        }
                        Tok::Op(Op::Open(b'{')) => {
                            self.take()?;
                            self.list(b'}')?;
                        }
                        _ => {}
                    }
                    if self.eat(Op::Open(b'('))? {
                        self.list(b')')?;
                    }
                    v = Value::default();
                }
                Op::Open(b'(') => {
                    let at = self.take()?.at;
                    let args = self.list(b')')?;
                    v = self.dynamic(&v, args, at)?;
                }
                Op::Step => {
                    self.take()?;
                    v = Value::default();
                }
                Op::Assign | Op::AssignConcat | Op::AssignCoalesce | Op::AssignOther => {
                    self.take()?;
                    return self.expression();
                }
                _ => return Ok(v),
            }
        }
    }

    fn element(&mut self, v: Value<'a>, i: &Value<'a>) -> Value<'a> {
        let key = i.text.as_ref().map(|t| &*t.bytes).unwrap_or_default();
        if v.marks & SERVER != 0 {
            let request = key.starts_with(b"HTTP_") || matches!(key, b"QUERY_STRING" | b"REQUEST_URI");
            return if request { Value::data(REQUEST, v.from) } else { Value::default() };
        }
        if v.marks & FILES != 0 && FROM_PHP.iter().any(|k| key == k.as_bytes()) {
            return Value::default();
        }
        // One character of a text.
        if let (Some(t), Some(n)) = (&v.text, i.number) {
            let n = if n < 0 { n.checked_add_unsigned(t.bytes.len() as u64) } else { Some(n) };
            let byte = n.and_then(|n| usize::try_from(n).ok()).and_then(|n| t.bytes.get(n)).copied();
            return Value {
                text: byte.and_then(|b| self.text(vec![b], t.decoders, t.hidden || name_byte(b))),
                ..Value::data(v.marks & DATA, v.from)
            };
        }
        v.without_text()
    }

    // ----- Calls ------------------------------------------------------------------------------

    /// `v` is called as a function.
    fn dynamic(&mut self, v: &Value<'a>, args: List<'a>, at: usize) -> Res<Value<'a>> {
        if v.marks & REQUEST != 0 && v.marks & (ARRAY | PART) == 0 {
            self.hit(Structure::RequestValueCalledAsFunction, at, Some(v.from));
        }
        let Some(t) = &v.text else { return Ok(Value::default()) };
        let sensitive = global_name(&t.bytes).is_some_and(|n| is_one_of(n, EXECUTE) || is_one_of(n, DECODE));
        if t.built && sensitive {
            self.hit(Structure::FunctionNameBuiltFromPieces, at, None);
        }
        self.enter()?;
        let v = self.call(&t.bytes, args, at);
        self.depth -= 1;
        v
    }

    fn call(&mut self, name: &[u8], args: List<'a>, at: usize) -> Res<Value<'a>> {
        let own = self.own_decoders.iter().any(|d| d.eq_ignore_ascii_case(name));
        let Some(name) = global_name(name) else { return Ok(Value::default()) };
        if is_one_of(name, EXECUTE) {
            let code = is_one_of(name, &["create_function", "eval", "pcntl_exec"]);
            let v = if code { args.all } else { args.get(0) };
            self.executed(&v, at);
            return Ok(Value::default());
        }
        if own || is_one_of(name, DECODE) {
            let from = if args.all.marks & DATA == 0 { at } else { args.all.from };
            let text = if own { None } else { self.decode(name, &args)? };
            // What a decoder makes of a constant is hidden, also when the text is not known here.
            let first = args.get(0);
            let hidden = if !own && (first.text.is_some() || first.marks & HIDDEN != 0) { HIDDEN } else { 0 };
            return Ok(Value { text, ..Value::data(args.all.marks & DATA | DECODED | hidden, from) });
        }
        if let Some((_, n)) = CALLBACK.iter().find(|(f, _)| is(name, f)) {
            let function = args.get(*n);
            let mut rest = List::default();
            for (_, v) in args.first.iter().enumerate().filter(|(i, _)| i != n) {
                rest.add(v.clone());
            }
            // The function gets the elements, or the arguments as an array.
            let data = std::mem::take(&mut rest.all);
            let marks = data.marks & !ARRAY;
            rest.add(Value { marks, ..data });
            rest.first = vec![rest.all.clone()];
            return self.dynamic(&function, rest, at);
        }
        if is_one_of(name, FETCH) {
            return Ok(Value::data(REMOTE, at));
        }
        if is(name, "file_get_contents") {
            let source = args.get(0);
            let path = source.path();
            let zip = if path & NAMED != 0 { FROM_ZIP } else { FROM_ANY_ZIP };
            let archive = if path & ZIP != 0 { zip } else { 0 } | if path & PHAR != 0 { FROM_PHAR } else { 0 };
            if source.text.is_some_and(|t| t.bytes.eq_ignore_ascii_case(b"php://input")) {
                return Ok(Value::data(REQUEST, at));
            }
            let remote = if source.marks & (ADDRESS | REQUEST) != 0 { REMOTE } else { 0 };
            return Ok(Value::data(remote | archive, at));
        }
        if is_one_of(name, &["getallheaders", "apache_request_headers"]) {
            return Ok(Value::data(REQUEST, at));
        }
        if is(name, "chr") {
            let byte = args.get(0).number.map(|n| n.rem_euclid(256) as u8);
            return Ok(Value { text: byte.and_then(|b| self.text(vec![b], 0, name_byte(b))), ..Value::default() });
        }
        if is_one_of(name, PASS) {
            let text = if is(name, "str_replace") { self.replace(&args)? } else { None };
            // The format starts the text.
            let start = if is(name, "sprintf") { args.get(0).path() & (ZIP | PHAR | HIDDEN | NAME) } else { 0 };
            return Ok(Value { text, ..Value::data(args.all.marks & (DATA | PART) | start, args.all.from) });
        }
        Ok(Value::default())
    }

    /// The decoded text of a short constant.
    fn decode(&mut self, name: &[u8], args: &List<'a>) -> Res<Option<Text<'a>>> {
        let Some(t) = args.get(0).text else { return Ok(None) };
        if t.decoders >= LIMITS.decoders {
            return Err(Limit::Strings);
        }
        self.build(t.bytes.len())?;
        let bytes = if is(name, "strrev") {
            Some(t.bytes.iter().rev().copied().collect())
        } else if is(name, "str_rot13") {
            Some(t.bytes.iter().map(|b| rot13(*b)).collect())
        } else if is(name, "base64_decode") {
            base64(&t.bytes)
        } else if is(name, "hex2bin") {
            hex(&t.bytes)
        } else {
            None
        };
        Ok(bytes.and_then(|b| self.text(b, t.decoders + 1, true)))
    }

    /// `str_replace` on short constants.
    fn replace(&mut self, args: &List<'a>) -> Res<Option<Text<'a>>> {
        let (Some(what), Some(with), Some(text)) = (args.get(0).text, args.get(1).text, args.get(2).text) else { return Ok(None) };
        if what.bytes.is_empty() {
            return Ok(Some(text));
        }
        let (mut out, mut rest) = (Vec::new(), &*text.bytes);
        while let Some((&b, tail)) = rest.split_first() {
            match rest.strip_prefix(&*what.bytes) {
                Some(tail) => {
                    out.extend_from_slice(&with.bytes);
                    rest = tail;
                }
                None => {
                    out.push(b);
                    rest = tail;
                }
            }
            if out.len() > LIMITS.text {
                return Ok(None);
            }
        }
        self.build(text.bytes.len() + out.len())?;
        Ok(self.text(out, text.decoders, text.hidden))
    }
}

/// Longest element or member of a variable that is recognised within a string.
const ELEMENT_MAX: usize = 256;
/// Elements of `$_FILES` that PHP sets itself.
const FROM_PHP: &[&str] = &["tmp_name", "size", "error"];

fn array(list: List<'_>) -> Value<'_> {
    let v = list.all.without_text();
    Value { marks: v.marks | ARRAY, ..v }
}

fn starts_with_address(b: &[u8]) -> bool {
    ["http://", "https://", "ftp://"].iter().any(|p| b.get(..p.len()).is_some_and(|b| b.eq_ignore_ascii_case(p.as_bytes())))
}

/// Whether a path starts inside an archive.
fn path_start(b: &[u8]) -> Marks {
    let starts = |p: &str| b.get(..p.len()).is_some_and(|b| b.eq_ignore_ascii_case(p.as_bytes()));
    if starts("zip://") {
        ZIP
    } else if starts("phar://") {
        PHAR
    } else {
        0
    }
}

/// The marks of NAME for a path when `b` follows what was `before`. A name counts from the last slash on, so
/// the directory may be unknown; a place holder of `sprintf` is no name.
fn archive(before: Marks, b: &[u8]) -> Marks {
    let before = before & NAME;
    if before & ENTRY != 0 {
        return before;
    }
    let end = b.iter().position(|c| *c == b'#');
    let path = b.get(..end.unwrap_or(b.len())).unwrap_or_default();
    let slash = path.iter().rposition(|c| matches!(c, b'/' | b'\\'));
    let name = path.get(slash.map_or(0, |i| i + 1)..).unwrap_or_default();
    let after_slash = slash.is_some() || before & SLASH != 0;
    let named = if after_slash { !name.is_empty() } else { before & NAMED != 0 } && !name.contains(&b'%');
    let mark = |is: bool, mark: Marks| if is { mark } else { 0 };
    mark(named, NAMED) | mark(end.is_some(), ENTRY) | mark(after_slash && name.is_empty(), SLASH)
}

/// The same for a part of which only the marks are known.
fn then(before: Marks, part: Marks) -> Marks {
    if before & ENTRY != 0 { before & NAME } else { part & NAME }
}

/// Endings of pictures, fonts, sound, films, documents and archives. Style sheets, scripts, vector
/// graphics and plain texts are not here: honest software includes them as templates.
const NO_CODE_EXTENSIONS: &[&str] = &[
    "avi", "bmp", "eot", "flac", "gif", "gz", "ico", "jpeg", "jpg", "mkv", "mov", "mp3", "mp4", "ogg", "otf", "pdf", "png", "rar", "tar",
    "tgz", "tif", "tiff", "ttf", "wav", "webm", "webp", "woff", "woff2", "zip",
];

/// Whether a path ends with a hidden file or one that is no code. `whole`: nothing comes before it.
fn path_end(b: &[u8], whole: bool) -> Marks {
    let cut = b.iter().rposition(|c| matches!(c, b'/' | b'\\'));
    let name = b.get(cut.map_or(0, |i| i + 1)..).unwrap_or_default();
    let hidden = (whole || cut.is_some()) && name.first() == Some(&b'.') && name.get(1).is_some_and(|c| *c != b'.');
    let extension = name.iter().rposition(|c| *c == b'.').and_then(|i| name.get(i + 1..)).unwrap_or_default();
    if hidden || is_one_of(extension, NO_CODE_EXTENSIONS) { NO_CODE } else { 0 }
}

/// The escape at the start of `b`: its length, its byte (nothing if it is not one byte), and whether a
/// letter or digit is hidden in it.
fn escape(b: &[u8]) -> (usize, Option<u8>, bool) {
    let digits = |from: usize, max: usize, radix: u32| {
        let d = b.get(from..).unwrap_or_default().iter().take(max).map_while(|b| char::from(*b).to_digit(radix));
        d.fold((from, 0u32), |(n, v), d| (n + 1, v * radix + d))
    };
    let coded = |n: usize, v: u32| {
        let byte = (v & 0xff) as u8;
        (n, Some(byte), name_byte(byte))
    };
    match b.get(1).copied() {
        Some(b'x' | b'X') if b.get(2).is_some_and(u8::is_ascii_hexdigit) => {
            let (n, v) = digits(2, 2, 16);
            coded(n, v)
        }
        Some(b'0'..=b'7') => {
            let (n, v) = digits(1, 3, 8);
            coded(n, v)
        }
        Some(b'u') if b.get(2) == Some(&b'{') => {
            let (n, v) = digits(3, 6, 16);
            if b.get(n) == Some(&b'}') && v < 0x80 { coded(n + 1, v) } else { (2, None, false) }
        }
        Some(b'n') => (2, Some(b'\n'), false),
        Some(b't') => (2, Some(b'\t'), false),
        Some(b'r') => (2, Some(b'\r'), false),
        Some(c @ (b'\\' | b'$' | b'"' | b'`')) => (2, Some(c), false),
        // Not an escape: both characters stay. A name has no such character.
        Some(_) => (1, Some(b'\\'), false),
        None => (1, Some(b'\\'), false),
    }
}

fn parse_number(n: &[u8]) -> Option<i64> {
    let digits: String = n.iter().filter(|b| **b != b'_').map(|b| char::from(*b)).collect();
    let (digits, radix) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (digits.get(2..)?, 16),
        [b'0', b'b' | b'B', ..] => (digits.get(2..)?, 2),
        [b'0', b'o' | b'O', ..] => (digits.get(2..)?, 8),
        [b'0', _, ..] => (digits.get(1..)?, 8),
        _ => (&*digits, 10),
    };
    i64::from_str_radix(digits, radix).ok()
}

fn rot13(b: u8) -> u8 {
    match b {
        b'a'..=b'm' | b'A'..=b'M' => b + 13,
        b'n'..=b'z' | b'N'..=b'Z' => b - 13,
        _ => b,
    }
}

fn hex(b: &[u8]) -> Option<Vec<u8>> {
    let digit = |b: u8| char::from(b).to_digit(16);
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2).map(|p| Some((digit(*p.first()?)? * 16 + digit(*p.get(1)?)?) as u8)).collect()
}

/// Like PHP without its strict mode: other characters are passed over.
fn base64(b: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    for b in b.iter().take_while(|b| **b != b'=') {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = bits << 6 & 0xff_ffff | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n & 0xff) as u8);
        }
    }
    Some(out)
}
