// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Identity of the content of YARA rules, for the count of exact duplicates
// Implements: ADR-038, SEC-003
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reader for rule declarations and identity of rules
// =============================================================================
//! Identity of the content of YARA rules, for the count of exact duplicates.
//!
//! Two rules are equal when they are `private` or `global` alike and have the same strings and the same
//! condition, token by token. Name, tags, metadata, comments and layout do not matter. A reference to
//! another rule of the file stands for the content of that rule, and the global rules of a file belong
//! to every rule in it: the same text can mean something else in another file.
//!
//! This reads declarations; it does not check them (YARA-X does). What it does not understand gives no
//! identity for the whole file, so a rule is never called a duplicate by mistake. Rules that differ only
//! in the names or the order of their strings are not recognised as equal.

use std::collections::{BTreeSet, HashMap};

use sha2::{Digest, Sha256};

pub type Identity = [u8; 16];

/// A rule declaration, in the order of the file.
#[derive(Debug, PartialEq, Eq)]
pub struct Declared {
    pub name: String,
    pub identity: Identity,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

struct Lexer<'a> {
    text: &'a str,
    at: usize,
    /// The last token was `=`: a brace starts a hex string.
    value: bool,
}

impl<'a> Lexer<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.text.as_bytes()[self.at..]
    }

    /// Skip a comment at the current position. `None`: it does not end.
    fn comment(&mut self) -> Option<bool> {
        let rest = &self.text[self.at..];
        if rest.starts_with("//") {
            self.at += rest.find('\n').unwrap_or(rest.len());
        } else if let Some(inside) = rest.strip_prefix("/*") {
            self.at += inside.find("*/")? + 4;
        } else {
            return Some(false);
        }
        Some(true)
    }

    fn skip(&mut self) -> Option<()> {
        loop {
            self.at += self.rest().iter().take_while(|b| b.is_ascii_whitespace()).count();
            if !self.comment()? {
                return Some(());
            }
        }
    }

    /// Length of a text or regular expression that starts here, with both delimiters.
    fn quoted(&self) -> Option<usize> {
        let b = self.rest();
        let mut i = 1;
        loop {
            match *b.get(i)? {
                b'\n' => return None,
                b'\\' => i += 2,
                c if c == b[0] => return Some(i + 1),
                _ => i += 1,
            }
        }
    }

    /// A hex string without its white space and comments, in upper case.
    fn hex(&mut self) -> Option<String> {
        let mut s = String::new();
        loop {
            self.skip()?;
            let b = *self.rest().first()?;
            if !b.is_ascii() {
                return None;
            }
            s.push(char::from(b.to_ascii_uppercase()));
            self.at += 1;
            if b == b'}' {
                return Some(s);
            }
        }
    }

    /// The next token; `Some(None)` at the end of the text, `None` for text that is not understood.
    fn next(&mut self) -> Option<Option<String>> {
        self.skip()?;
        let b = self.rest();
        let Some(&first) = b.first() else { return Some(None) };
        let words = |from: usize| from + b[from..].iter().take_while(|b| is_word(**b)).count();
        let n = match first {
            b'{' if self.value => {
                self.value = false;
                return self.hex().map(Some);
            }
            b'"' => self.quoted()?,
            b'/' => words(self.quoted()?),
            b'$' | b'#' | b'@' | b'!' => words(1),
            c if is_word(c) => words(0),
            c if c.is_ascii_punctuation() => 1,
            _ => return None,
        };
        let token = self.text.get(self.at..self.at + n)?;
        self.at += n;
        self.value = token == "=";
        Some(Some(token.to_string()))
    }
}

/// The content of one rule before references and global rules are filled in.
struct Rule {
    name: String,
    global: bool,
    identity: Identity,
}

fn short(h: Sha256) -> Identity {
    let d: [u8; 32] = h.finalize().into();
    std::array::from_fn(|i| d[i])
}

/// The rules declared in `text`, or `None` if any part of it is not understood.
pub fn declared(text: &str) -> Option<Vec<Declared>> {
    let mut l = Lexer { text, at: 0, value: false };
    let mut rules: Vec<Rule> = Vec::new();
    let mut first: HashMap<String, Identity> = HashMap::new();
    let mut modifiers = BTreeSet::new();
    while let Some(t) = l.next()? {
        match t.as_str() {
            "import" | "include" if modifiers.is_empty() => {
                l.next()?.filter(|t| t.starts_with('"'))?;
            }
            "private" | "global" => {
                modifiers.insert(t);
            }
            "rule" => {
                let global = modifiers.contains("global");
                let rule = body(&mut l, std::mem::take(&mut modifiers), &rules, &first)?;
                let rule = Rule { global, ..rule };
                first.entry(rule.name.clone()).or_insert(rule.identity);
                rules.push(rule);
            }
            _ => return None,
        }
    }
    if !modifiers.is_empty() {
        return None;
    }
    let globals: BTreeSet<Identity> = rules.iter().filter(|r| r.global).map(|r| r.identity).collect();
    Some(
        rules
            .into_iter()
            .map(|r| {
                let mut h = Sha256::new();
                h.update(r.identity);
                globals.iter().for_each(|g| h.update(g));
                Declared { name: r.name, identity: short(h) }
            })
            .collect(),
    )
}

/// The rest of a declaration after the word `rule`.
fn body(l: &mut Lexer<'_>, modifiers: BTreeSet<String>, before: &[Rule], first: &HashMap<String, Identity>) -> Option<Rule> {
    let mut h = Sha256::new();
    let mut add = |t: &[u8]| {
        h.update((t.len() as u64).to_le_bytes());
        h.update(t);
    };
    modifiers.iter().for_each(|m| add(m.as_bytes()));
    let name = l.next()?.filter(|n| n.bytes().all(is_word))?;
    // Tags.
    let mut t = l.next()??;
    if t == ":" {
        t = l.next()??;
        while t.bytes().all(is_word) {
            t = l.next()??;
        }
    }
    if t != "{" {
        return None;
    }
    t = l.next()??;
    if t == "meta" {
        // Up to the next section: a key is always followed by "=", a section by ":".
        l.next()?.filter(|c| c == ":")?;
        t = l.next()??;
        while !matches!(t.as_str(), "strings" | "condition") {
            t = l.next()??;
        }
    }
    if t == "strings" {
        add(b"strings");
        l.next()?.filter(|c| c == ":")?;
        t = l.next()??;
        while t != "condition" {
            if t == "}" {
                return None;
            }
            add(t.as_bytes());
            t = l.next()??;
        }
    }
    if t != "condition" {
        return None;
    }
    add(b"condition");
    l.next()?.filter(|c| c == ":")?;
    t = l.next()??;
    while t != "}" {
        if t == "{" {
            return None;
        }
        let next = l.next()??;
        match first.get(&t) {
            Some(rule) => add(rule),
            None => add(t.as_bytes()),
        }
        if next == "*" && t.bytes().all(is_word) {
            // Possibly every earlier rule whose name starts with it.
            before.iter().filter(|r| r.name.starts_with(&t)).for_each(|r| add(&r.identity));
        }
        t = next;
    }
    Some(Rule { name, global: false, identity: short(h) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Option<Vec<String>> {
        declared(text).map(|v| v.into_iter().map(|d| d.name).collect())
    }

    fn one(text: &str) -> Identity {
        let v = declared(text).unwrap_or_else(|| panic!("{text}"));
        v.last().unwrap().identity
    }

    #[test]
    fn declarations_are_found_wherever_they_stand() {
        let text = r#"import "pe" include "x" /* rule no { condition: true } */ private global rule a:t1 t2{condition:true}
            rule b { meta: rule_x = "rule c { condition: true }" n = -1 strings: $x = /[\/"}]{2}/is $h = { 41 ?? // }
            [2-3] (42|43) } $s = "}" wide condition: any of them and #x in (0..10) > 1 and 1.5 < 2 } rule c { condition: a and b }"#;
        assert_eq!(names(text).unwrap(), ["a", "b", "c"]);
        assert_eq!(names("// nothing\n").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn text_that_is_not_understood_gives_no_identity() {
        for text in [
            "rule",
            "rule a",
            "rule a { condition: true",
            "rule a { strings: $a = \"x }",
            "rule a { strings: $a = \"x\n\" condition: $a }",
            "rule a { strings: $a = { 41 condition: $a }",
            "rule a { condition: true } }",
            "rule a { condition: { true } }",
            "rule a { strings: $a = \"x\" } rule b { condition: true }",
            "rule a { meta: x = 1 }",
            "rule a { condition: true } /* open",
            "private",
            "import pe",
            "rule a { condition: true } stray",
            "rule a { condition: \u{3b1} }",
        ] {
            assert_eq!(declared(text), None, "{text}");
        }
    }

    #[test]
    fn only_the_content_counts() {
        let a = one("rule a { strings: $a = { 4a ?? } condition: $a }");
        assert_eq!(a, one("rule b : t { meta: x = \"}\" strings: $a={4A/* } */??}condition:$a/* */}"));
        for other in [
            "rule a { strings: $a = { 4a 0? } condition: $a }",
            "rule a { strings: $b = { 4a ?? } condition: $b }",
            "rule a { strings: $a = { 4a ?? } condition: not $a }",
            "global rule a { strings: $a = { 4a ?? } condition: $a }",
        ] {
            assert_ne!(a, one(other), "{other}");
        }
        // Token by token: nothing runs together.
        assert_ne!(one("rule a { condition: a b }"), one("rule a { condition: ab }"));
        // Upper and lower case matter outside hex strings.
        assert_ne!(one("rule a { strings: $a = \"x\" condition: $a }"), one("rule a { strings: $a = \"X\" condition: $a }"));
        // A set of rules by the start of their names.
        let set = |s: &str| one(&format!("rule h1 {{ condition: filesize == {s} }} rule m {{ condition: any of (h*) }}"));
        assert_ne!(set("1"), set("2"));
        assert_eq!(set("1"), set("1"));
    }
}
