// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Tokens of PHP code read from the bytes of a file, in bounded linear work
// Implements: SEC-009
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — tokenizer and unit tests
// =============================================================================
//! Tokens of PHP code, read one at a time from the bytes of a file. Nothing is copied and nothing is
//! stored: comments and the text outside the PHP tags are passed over, a string is one token.
//!
//! Every search goes forward and ends where the next one begins, so reading a file is linear in its
//! length. What does not end (a string, a comment, a here document) stops the reading and says so.

use super::Limit;

/// Bytes handled between two questions whether to go on.
const BLOCK: usize = 64 * 1024;
/// Strings and braces inside one another within an interpolated string.
const STRING_DEPTH: usize = 32;

/// Asked now and then during the work on a file: the reason to stop, if there is one.
pub type Poll<'p> = &'p dyn Fn() -> Option<Limit>;

/// Counts the work on one file. Every loop over content is charged here.
pub struct Meter<'p> {
    used: u64,
    limit: u64,
    unasked: usize,
    poll: Poll<'p>,
}

impl<'p> Meter<'p> {
    pub fn new(limit: u64, poll: Poll<'p>) -> Self {
        Meter { used: 0, limit, unasked: 0, poll }
    }

    pub fn charge(&mut self, n: usize) -> Result<(), Limit> {
        self.used += n as u64;
        if self.used > self.limit {
            return Err(Limit::Work);
        }
        self.unasked += n;
        if self.unasked < BLOCK {
            return Ok(());
        }
        self.unasked = 0;
        (self.poll)().map_or(Ok(()), Err)
    }

    /// First position of `raw` from `start` for which `hit` is true, looking at one byte at a time.
    fn find(&mut self, raw: &[u8], start: usize, mut hit: impl FnMut(usize, u8) -> bool) -> Result<Option<usize>, Limit> {
        let mut at = start;
        for block in raw.get(start..).unwrap_or_default().chunks(BLOCK) {
            let found = block.iter().enumerate().position(|(i, &b)| hit(at + i, b));
            self.charge(found.map_or(block.len(), |i| i + 1))?;
            if let Some(i) = found {
                return Ok(Some(at + i));
            }
            at += block.len();
        }
        Ok(None)
    }
}

/// How a string is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quote {
    /// Without variables: `'...'` and the now document.
    Plain,
    /// With variables: `"..."` and the here document.
    Variables,
    /// A command for the shell.
    Backtick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `(`, `[` or `{`.
    Open(u8),
    /// `)`, `]` or `}`.
    Close(u8),
    /// Also a PHP tag, which ends a statement.
    Semicolon,
    Comma,
    Colon,
    DoubleColon,
    Question,
    /// `=>`
    Arrow,
    /// `->` and `?->`
    Member,
    Assign,
    /// `.=`
    AssignConcat,
    /// `??=`
    AssignCoalesce,
    AssignOther,
    Dot,
    /// `??`
    Coalesce,
    /// Comparison or logic between two values.
    Truth,
    /// Other operator between two values, by its first byte.
    Arithmetic(u8),
    /// Before a value: `!`, `~`, `@`; also `...` and bytes that mean nothing.
    Prefix(u8),
    /// `++` and `--`
    Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tok<'a> {
    End,
    /// A variable, without its dollar sign.
    Var(&'a [u8]),
    /// A dollar sign that no name follows: `$$x`, `${...}`.
    Dollar,
    /// A name or keyword, with its namespace.
    Word(&'a [u8]),
    Number(&'a [u8]),
    /// The content of a string as it is written.
    Text(Quote, &'a [u8]),
    /// `(int)` and the like; whether text stays text.
    Cast(bool),
    /// `#[`
    Attribute,
    Op(Op),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub tok: Tok<'a>,
    /// Offset in the file.
    pub at: usize,
}

pub fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

pub fn name_byte(b: u8) -> bool {
    name_start(b) || b.is_ascii_digit()
}

/// Length of the PHP opening tag at the start of `b`. `long`: only `<?php` counts, because the short
/// tags are two or three bytes that binary data contains by chance.
fn open_tag(b: &[u8], long: bool) -> Option<usize> {
    let space = |n: usize| b.get(n).is_none_or(u8::is_ascii_whitespace);
    if b.get(..5).is_some_and(|t| t.eq_ignore_ascii_case(b"<?php")) && space(5) {
        Some(5)
    } else if long {
        None
    } else if b.starts_with(b"<?=") {
        Some(3)
    } else {
        (b.starts_with(b"<?") && space(2)).then_some(2)
    }
}

/// What is no tag for [`open_tag`] but can be one for PHP with short tags. Behind `<?php\` and `<?xml`
/// PHP then finds no valid code.
fn may_be_a_tag(b: &[u8]) -> bool {
    let known = |t: &[u8]| b.get(..t.len()).is_some_and(|b| b.eq_ignore_ascii_case(t));
    b.starts_with(b"<?") && !known(b"<?php\\") && !known(b"<?xml")
}

/// The first PHP opening tag of `body`.
pub fn first_tag(body: &[u8], long: bool, meter: &mut Meter<'_>) -> Result<Option<usize>, Limit> {
    meter.find(body, 0, |i, b| b == b'<' && open_tag(body.get(i..).unwrap_or_default(), long).is_some())
}

/// Reads the tokens of a file.
pub struct Tokens<'a, 'p> {
    body: &'a [u8],
    pos: usize,
    /// Between the tags.
    code: bool,
    long: bool,
    left: usize,
    /// Before the present code stands something that PHP, by its settings, can take for a tag and this
    /// reader does not. So the code may in truth be the inside of a string or a comment.
    unsure: bool,
    /// The present code, up to its closing tag, has a syntax error in every version of PHP.
    pub broken: bool,
    pub meter: Meter<'p>,
}

impl<'a, 'p> Tokens<'a, 'p> {
    pub fn new(body: &'a [u8], long: bool, max: usize, meter: Meter<'p>) -> Self {
        Tokens { body, pos: 0, code: false, long, left: max, unsure: false, broken: false, meter }
    }

    /// Nothing follows (`__halt_compiler`: the rest is data).
    pub fn finish(&mut self) {
        self.pos = self.body.len();
    }

    fn rest(&self) -> &'a [u8] {
        self.body.get(self.pos..).unwrap_or_default()
    }

    fn slice(&self, from: usize, to: usize) -> &'a [u8] {
        self.body.get(from..to).unwrap_or_default()
    }

    /// The next token. After the last one, always [`Tok::End`].
    pub fn next(&mut self) -> Result<Token<'a>, Limit> {
        let at = self.blank()?;
        let tok = self.read()?;
        self.meter.charge(1)?;
        if tok != Tok::End {
            self.left = self.left.checked_sub(1).ok_or(Limit::Tokens)?;
        }
        Ok(Token { tok, at })
    }

    /// Pass white space and comments; the position of what follows.
    fn blank(&mut self) -> Result<usize, Limit> {
        while self.code {
            let space = self.rest().iter().take_while(|b| b.is_ascii_whitespace() || **b == 0x0b).count();
            self.meter.charge(space)?;
            self.pos += space;
            let (rest, body, pos) = (self.rest(), self.body, self.pos);
            if rest.starts_with(b"//") || (rest.starts_with(b"#") && !rest.starts_with(b"#[")) {
                let end = self.meter.find(body, pos, |i, b| matches!(b, b'\n' | b'\r') || (b == b'?' && body.get(i + 1) == Some(&b'>')))?;
                self.pos = end.unwrap_or(body.len());
            } else if rest.starts_with(b"/*") {
                let end = self.meter.find(body, pos + 2, |i, b| b == b'*' && body.get(i + 1) == Some(&b'/'))?;
                self.pos = end.ok_or(Limit::Unterminated)? + 2;
            } else {
                break;
            }
        }
        Ok(self.pos)
    }

    fn read(&mut self) -> Result<Tok<'a>, Limit> {
        let (body, long) = (self.body, self.long);
        if !self.code {
            let mut unsure = self.unsure;
            let tag = self.meter.find(body, self.pos, |i, b| {
                let rest = if b == b'<' { body.get(i..).unwrap_or_default() } else { &[] };
                let tag = open_tag(rest, long).is_some();
                unsure |= !tag && may_be_a_tag(rest);
                tag
            })?;
            self.unsure = unsure;
            let Some(tag) = tag else {
                self.finish();
                return Ok(Tok::End);
            };
            self.pos = tag + open_tag(body.get(tag..).unwrap_or_default(), long).unwrap_or(2);
            (self.code, self.broken) = (true, false);
            return Ok(Tok::Op(Op::Semicolon));
        }
        let rest = self.rest();
        let Some(&first) = rest.first() else { return Ok(Tok::End) };
        let second = rest.get(1).copied().unwrap_or(0);
        if rest.starts_with(b"?>") {
            self.pos += 2;
            self.code = false;
            return Ok(Tok::Op(Op::Semicolon));
        }
        match first {
            b'$' if name_start(second) => {
                let n = self.name(1)?;
                Ok(Tok::Var(n.get(1..).unwrap_or_default()))
            }
            b'$' => {
                self.pos += 1;
                Ok(Tok::Dollar)
            }
            b if name_start(b) || (b == b'\\' && name_start(second)) => Ok(Tok::Word(self.name(0)?)),
            b if b.is_ascii_digit() || (b == b'.' && second.is_ascii_digit()) => {
                let digits = |i: usize, b: u8| {
                    b.is_ascii_alphanumeric() || b == b'_' || (b == b'.' && rest.get(i + 1).is_some_and(u8::is_ascii_digit))
                };
                let n = rest.iter().enumerate().take_while(|(i, b)| digits(*i, **b)).count();
                self.meter.charge(n)?;
                self.pos += n;
                Ok(Tok::Number(rest.get(..n).unwrap_or_default()))
            }
            b'\'' => self.string(b'\'', Quote::Plain),
            b'"' => self.string(b'"', Quote::Variables),
            b'`' => self.string(b'`', Quote::Backtick),
            b'#' => {
                self.pos += 2;
                Ok(Tok::Attribute)
            }
            b'(' if let Some((n, keeps)) = cast(rest) => {
                self.pos += n;
                Ok(Tok::Cast(keeps))
            }
            b'<' if rest.starts_with(b"<<<")
                && let Some(t) = self.document()? =>
            {
                Ok(t)
            }
            _ => {
                // A backslash belongs to a name. Before a quote or a variable it is a syntax error: this is
                // code quoted in the string of another language, such as JavaScript. `[...]` stands for
                // code that was left out: this is prose about code, such as a comment in a C source file.
                let error = first == b'\\' && matches!(second, b'"' | b'\'' | b'`' | b'$') || rest.starts_with(b"...]");
                self.broken |= error && !self.unsure;
                let (n, op) = operator(rest);
                self.pos += n;
                Ok(Tok::Op(op))
            }
        }
    }

    /// The name at the position, after `skip` bytes that belong to it.
    fn name(&mut self, skip: usize) -> Result<&'a [u8], Limit> {
        let rest = self.rest();
        let part = |i: usize, b: u8| name_byte(b) || (skip == 0 && b == b'\\' && rest.get(i + 1).copied().is_some_and(name_start));
        let n = rest.iter().enumerate().skip(skip).take_while(|(i, b)| part(*i, **b)).count() + skip;
        self.meter.charge(n)?;
        self.pos += n;
        Ok(rest.get(..n).unwrap_or_default())
    }

    fn string(&mut self, quote: u8, kind: Quote) -> Result<Tok<'a>, Limit> {
        let start = self.pos + 1;
        let end = self.string_end(start, quote, kind != Quote::Plain)?;
        self.pos = end + 1;
        Ok(Tok::Text(kind, self.slice(start, end)))
    }

    /// Where the string ends whose content begins at `i`. `variables`: an expression in braces can
    /// have strings of its own.
    fn string_end(&mut self, mut i: usize, quote: u8, variables: bool) -> Result<usize, Limit> {
        let body = self.body;
        loop {
            let stop = |i: usize, b: u8| b == quote || b == b'\\' || (variables && b == b'{' && body.get(i + 1) == Some(&b'$'));
            i = self.meter.find(body, i, stop)?.ok_or(Limit::Unterminated)?;
            i = match body.get(i) {
                Some(b'\\') => i + 2,
                Some(b'{') if variables => self.braces(i)?,
                _ => return Ok(i),
            };
        }
    }

    /// Behind the expression in braces that starts at `i`.
    fn braces(&mut self, mut i: usize) -> Result<usize, Limit> {
        let body = self.body;
        // What is open: a brace, or a string with variables by its quote.
        let mut open = vec![b'{'];
        i += 1;
        while let Some(&inside) = open.last() {
            let b = *body.get(i).ok_or(Limit::Unterminated)?;
            self.meter.charge(1)?;
            i += 1;
            match b {
                b'\\' if inside != b'{' => i += 1,
                b'\'' if inside == b'{' => i = self.string_end(i, b'\'', false)? + 1,
                b'"' | b'`' if inside == b'{' => open.push(b),
                b'{' if inside == b'{' || body.get(i) == Some(&b'$') => open.push(b),
                b'}' if inside == b'{' => {
                    open.pop();
                }
                b if b == inside => {
                    open.pop();
                }
                _ => {}
            }
            if open.len() > STRING_DEPTH {
                return Err(Limit::Nesting);
            }
        }
        Ok(i)
    }

    /// A here or now document; nothing if `<<<` does not start one.
    fn document(&mut self) -> Result<Option<Tok<'a>>, Limit> {
        let rest = self.rest();
        let blanks = rest.iter().skip(3).take_while(|b| matches!(b, b' ' | b'\t')).count();
        let mut n = 3 + blanks;
        let quote = rest.get(n).copied().filter(|b| matches!(b, b'\'' | b'"'));
        n += usize::from(quote.is_some());
        let label = rest.get(n..).unwrap_or_default();
        let len = label.iter().take_while(|b| name_byte(**b)).count();
        self.meter.charge(n + len)?;
        let label = label.get(..len).unwrap_or_default();
        n += len;
        if !label.first().copied().is_some_and(name_start) || (quote.is_some() && rest.get(n).copied() != quote) {
            return Ok(None);
        }
        n += usize::from(quote.is_some());
        n += match rest.get(n..).unwrap_or_default() {
            [b'\r', b'\n', ..] => 2,
            [b'\n' | b'\r', ..] => 1,
            _ => return Ok(None),
        };
        let start = self.pos + n;
        let body = self.body;
        let mut line = start;
        loop {
            let blanks = body.get(line..).unwrap_or_default().iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
            self.meter.charge(blanks + 1)?;
            let text = body.get(line + blanks..).unwrap_or_default();
            if text.starts_with(label) && !text.get(len).copied().is_some_and(name_byte) {
                self.pos = line + blanks + len;
                let kind = if quote == Some(b'\'') { Quote::Plain } else { Quote::Variables };
                // The line break before the label does not belong to the text.
                let text = self.slice(start, line);
                let text = text.strip_suffix(b"\n").unwrap_or(text);
                return Ok(Some(Tok::Text(kind, text.strip_suffix(b"\r").unwrap_or(text))));
            }
            line = self.meter.find(body, line + blanks, |_, b| b == b'\n')?.ok_or(Limit::Unterminated)? + 1;
        }
    }
}

/// `(int)` and the like at the start of `b`: its length, and whether text stays text.
fn cast(b: &[u8]) -> Option<(usize, bool)> {
    const LONGEST: usize = 24;
    let end = b.iter().take(LONGEST).position(|b| *b == b')')?;
    let word = b.get(1..end)?.trim_ascii();
    let is = |names: &[&str]| names.iter().any(|n| word.eq_ignore_ascii_case(n.as_bytes()));
    if is(&["int", "integer", "bool", "boolean", "float", "double", "real", "unset"]) {
        Some((end + 1, false))
    } else {
        is(&["string", "binary", "array", "object"]).then_some((end + 1, true))
    }
}

/// The operator at the start of `b` and its length. Bytes that are none are passed over.
fn operator(b: &[u8]) -> (usize, Op) {
    const LONG: &[(&[u8], Op)] = &[
        (b"<=>", Op::Truth),
        (b"===", Op::Truth),
        (b"!==", Op::Truth),
        (b"**=", Op::AssignOther),
        (b"<<=", Op::AssignOther),
        (b">>=", Op::AssignOther),
        (b"??=", Op::AssignCoalesce),
        (b"?->", Op::Member),
        (b"...", Op::Prefix(b'.')),
        (b"==", Op::Truth),
        (b"!=", Op::Truth),
        (b"<>", Op::Truth),
        (b"<=", Op::Truth),
        (b">=", Op::Truth),
        (b"&&", Op::Truth),
        (b"||", Op::Truth),
        (b"|>", Op::Truth),
        (b"??", Op::Coalesce),
        (b"=>", Op::Arrow),
        (b"->", Op::Member),
        (b"::", Op::DoubleColon),
        (b".=", Op::AssignConcat),
        (b"+=", Op::AssignOther),
        (b"-=", Op::AssignOther),
        (b"*=", Op::AssignOther),
        (b"/=", Op::AssignOther),
        (b"%=", Op::AssignOther),
        (b"&=", Op::AssignOther),
        (b"|=", Op::AssignOther),
        (b"^=", Op::AssignOther),
        (b"++", Op::Step),
        (b"--", Op::Step),
        (b"**", Op::Arithmetic(b'*')),
        (b"<<", Op::Arithmetic(b'<')),
        (b">>", Op::Arithmetic(b'>')),
    ];
    if let Some((text, op)) = LONG.iter().find(|(text, _)| b.starts_with(text)) {
        return (text.len(), *op);
    }
    let op = match b.first().copied().unwrap_or(0) {
        c @ (b'(' | b'[' | b'{') => Op::Open(c),
        c @ (b')' | b']' | b'}') => Op::Close(c),
        b';' => Op::Semicolon,
        b',' => Op::Comma,
        b':' => Op::Colon,
        b'?' => Op::Question,
        b'=' => Op::Assign,
        b'.' => Op::Dot,
        b'<' | b'>' => Op::Truth,
        c @ (b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^') => Op::Arithmetic(c),
        c => Op::Prefix(c),
    };
    (1, op)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(body: &[u8]) -> Result<Vec<Tok<'_>>, Limit> {
        let mut t = Tokens::new(body, false, 1000, Meter::new(body.len() as u64 * 8 + 64, &|| None));
        let mut v = Vec::new();
        loop {
            match t.next()?.tok {
                Tok::End => return Ok(v),
                tok => v.push(tok),
            }
        }
    }

    fn code(text: &str) -> Vec<Tok<'_>> {
        // Without the tag.
        all(text.as_bytes()).unwrap().split_off(1)
    }

    const fn op(o: Op) -> Tok<'static> {
        Tok::Op(o)
    }

    #[test]
    fn only_the_code_between_the_tags_is_read() {
        let semi = op(Op::Semicolon);
        assert_eq!(all(b"no tag $a").unwrap(), []);
        assert_eq!(
            all(b"<b>$a</b><?php $b ?>\n$c<?= $d ?><?xml $e ?><? $f").unwrap(),
            [semi, Tok::Var(b"b"), semi, semi, Tok::Var(b"d"), semi, semi, Tok::Var(b"f")]
        );
        let mut binary = Tokens::new(b"<?= $a <? $b <?PHP\n$c", true, 9, Meter::new(999, &|| None));
        assert_eq!((binary.next().unwrap().tok, binary.next().unwrap().tok), (semi, Tok::Var(b"c")));
    }

    #[test]
    fn comments_end_at_a_line_or_a_closing_tag() {
        assert_eq!(
            code("<?php // ' \" $a\n$b # $c\r$d /* $e ?> */ $f // $g ?> $h"),
            [Tok::Var(b"b"), Tok::Var(b"d"), Tok::Var(b"f"), op(Op::Semicolon)]
        );
        assert_eq!(code("<?php #[A]\n1"), [Tok::Attribute, Tok::Word(b"A"), op(Op::Close(b']')), Tok::Number(b"1")]);
    }

    #[test]
    fn a_string_is_one_token() {
        use Quote::{Backtick, Plain, Variables};
        for (text, kind, want) in [
            (r"'a\'b $c /* '", Plain, r"a\'b $c /* "),
            (r#""a\"b ?> // ""#, Variables, r#"a\"b ?> // "#),
            (r#""{$a["x"]} {$b->c("d{$e['}']}")} }""#, Variables, r#"{$a["x"]} {$b->c("d{$e['}']}")} }"#),
            ("`ls $a`", Backtick, "ls $a"),
            ("<<<A\none\n  A2\n  A", Variables, "one\n  A2"),
            ("<<<\"A\"\r\none\r\nA", Variables, "one"),
            ("<<< 'A'\n$x\\\nA", Plain, "$x\\"),
            ("<<<A\nA", Variables, ""),
        ] {
            assert_eq!(code(&format!("<?php {text};")), [Tok::Text(kind, want.as_bytes()), op(Op::Semicolon)], "{text}");
        }
    }

    #[test]
    fn what_does_not_end_is_said() {
        for text in ["'a", "\"a\\\"", "/* a", "<<<A\nb\nAB", "\"{$a[\"", "`", "\"{$a\""] {
            assert_eq!(all(format!("<?php {text}").as_bytes()), Err(Limit::Unterminated), "{text}");
        }
        assert_eq!(all(format!("<?php \"{}", "{$a[\"".repeat(40)).as_bytes()), Err(Limit::Nesting));
    }

    #[test]
    fn names_numbers_casts_and_operators() {
        assert_eq!(
            code(r"<?php \A\b $x->y ?-> :: ( INT ) (string) (a) 0x1F 1.5 a.b $$c << <"),
            [
                Tok::Word(br"\A\b"),
                Tok::Var(b"x"),
                op(Op::Member),
                Tok::Word(b"y"),
                op(Op::Member),
                op(Op::DoubleColon),
                Tok::Cast(false),
                Tok::Cast(true),
                op(Op::Open(b'(')),
                Tok::Word(b"a"),
                op(Op::Close(b')')),
                Tok::Number(b"0x1F"),
                Tok::Number(b"1.5"),
                Tok::Word(b"a"),
                op(Op::Dot),
                Tok::Word(b"b"),
                Tok::Dollar,
                Tok::Var(b"c"),
                op(Op::Arithmetic(b'<')),
                op(Op::Truth)
            ]
        );
    }

    #[test]
    fn a_long_file_is_asked_about_and_the_token_limit_holds() {
        let body = [b"<?php ".to_vec(), b"a ".repeat(100_000)].concat();
        let run = |max, poll: Poll<'_>| {
            let mut t = Tokens::new(&body, false, max, Meter::new(u64::MAX, poll));
            loop {
                match t.next() {
                    Ok(Token { tok: Tok::End, .. }) => return None,
                    Ok(_) => {}
                    Err(e) => return Some(e),
                }
            }
        };
        assert_eq!(run(100_001, &|| None), None);
        assert_eq!(run(100_000, &|| None), Some(Limit::Tokens));
        assert_eq!(run(200_000, &|| Some(Limit::Stopped)), Some(Limit::Stopped));
    }
}
