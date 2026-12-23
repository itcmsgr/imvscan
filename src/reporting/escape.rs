// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Terminal-safe rendering of untrusted strings: the single escaping authority for human-readable output
// Implements: ADR-043
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — escaping design, implementation and unit tests
// Assisted-by: Claude Code (Anthropic) — HTML escaping
// =============================================================================
//! Terminal-safe rendering of untrusted strings: the single escaping authority.
//!
//! File paths, rule ids, provider and source names and configuration values come from
//! outside the program. Printed raw, a control character, an ANSI escape sequence or a
//! Unicode bidi override in one of them can rewrite the operator's terminal or disguise a
//! path. Every human-readable line goes through this module (the CLI's output sink is the
//! only writer of stdout and stderr; architecture rules OUT-001 and OUT-002).
//!
//! Escapes, chosen to be unambiguous and readable:
//! - C0 controls, DEL and C1 controls (U+0080..U+009F): `\xNN` (two hex digits);
//! - invisible or format characters (Unicode Cf: bidi embeddings, overrides and isolates,
//!   ZWSP, ZWJ, BOM, soft hyphen, tag characters, ...; also line/paragraph separators,
//!   variation selectors, fillers, noncharacters and U+FFFD, the marker of a lossy non-UTF-8
//!   conversion): `\u{NNNN}`;
//! - in a field, a backslash: `\\`, so an escape in the output never collides with a
//!   literal backslash in the name.
//!
//! JSON output is not escaped here: serde_json escapes controls, and the JSON string stays
//! the exact value. JSON consumers must not render report strings raw on a terminal.
//!
//! Pure library code: no terminal, environment or CLI dependency.

use std::borrow::Cow;
use std::fmt;

/// How one character is shown.
enum Shown {
    Plain,
    Hex,
    Unicode,
}

/// Invisible or format characters that can reorder or hide text.
fn invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD                  // soft hyphen
        | 0x034F                // combining grapheme joiner
        | 0x061C                // Arabic letter mark
        | 0x0600..=0x0605 | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x115F..=0x1160       // Hangul fillers
        | 0x17B4..=0x17B5
        | 0x180B..=0x180F       // Mongolian variation selectors and vowel separator
        | 0x200B..=0x200F       // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x2028..=0x2029       // line and paragraph separator
        | 0x202A..=0x202E       // bidi embeddings and overrides
        | 0x2060..=0x206F       // word joiner, invisible operators, bidi isolates, deprecated format
        | 0x3164 | 0xFFA0       // Hangul fillers
        | 0xFE00..=0xFE0F       // variation selectors
        | 0xFEFF                // BOM / zero-width no-break space
        | 0xFFF9..=0xFFFB       // interlinear annotation
        | 0xFFFD                // replacement character (lossy non-UTF-8 conversion)
        | 0xFFFE..=0xFFFF
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0001 | 0xE0020..=0xE007F   // tag characters
        | 0xE0100..=0xE01EF     // variation selectors supplement
    )
}

fn shown(c: char) -> Shown {
    let u = c as u32;
    if u < 0x20 || (0x7F..=0x9F).contains(&u) {
        Shown::Hex
    } else if invisible(c) {
        Shown::Unicode
    } else {
        Shown::Plain
    }
}

/// `field`: escape everything, including newline and backslash. `!field` (assembled text):
/// keep newline (line structure) and backslash (fields in it are already escaped).
fn escape(s: &str, field: bool) -> Cow<'_, str> {
    let needs = |c: char| match shown(c) {
        Shown::Plain => field && c == '\\',
        Shown::Hex => field || c != '\n',
        Shown::Unicode => true,
    };
    let Some(first) = s.find(needs) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str(&s[..first]);
    for c in s[first..].chars() {
        if !needs(c) {
            out.push(c);
            continue;
        }
        match shown(c) {
            Shown::Plain => out.push_str("\\\\"),
            Shown::Hex => out.push_str(&format!("\\x{:02x}", c as u32)),
            Shown::Unicode => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
        }
    }
    Cow::Owned(out)
}

/// One untrusted value (a path, rule id, provider or source name, configuration value or a
/// whole one-line message): every control, invisible character, newline and backslash escaped.
pub fn escape_field(s: &str) -> Cow<'_, str> {
    escape(s, true)
}

/// Assembled multi-line text at the output sink: controls and invisible characters escaped,
/// newlines kept. Fields inside should already be escaped with [`field`]; this pass is the
/// defence in depth that keeps a forgotten field from reaching the terminal raw.
pub fn escape_text(s: &str) -> Cow<'_, str> {
    escape(s, false)
}

/// One untrusted value inside HTML text or a quoted attribute: escaped like a field (so no
/// control or invisible character can hide or reorder text), then the HTML special characters.
pub fn html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in escape(s, true).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `Display` adapter for an untrusted field; honours width and alignment (`{:<32}`).
pub struct Field<'a>(&'a str);

/// Wrap an untrusted value for human output: `format!("{}", field(path))`.
pub fn field(s: &str) -> Field<'_> {
    Field(s)
}

impl fmt::Display for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&escape_field(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_borrowed_unchanged() {
        for s in ["", "/srv/www/index.php", "Ünïcödé — ελληνικά 日本語", "a b"] {
            assert!(matches!(escape_field(s), Cow::Borrowed(_)), "{s}");
        }
        assert!(matches!(escape_text("line 1\nline 2\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn controls_ansi_and_del_are_hex() {
        assert_eq!(escape_field("a\x1b[31mred\x1b[0m"), "a\\x1b[31mred\\x1b[0m");
        assert_eq!(escape_field("x\ry\x08z\x7f\0"), "x\\x0dy\\x08z\\x7f\\x00");
        assert_eq!(escape_field("a\nb\tc"), "a\\x0ab\\x09c");
        assert_eq!(escape_field("c1\u{9b}31m"), "c1\\x9b31m");
    }

    #[test]
    fn bidi_and_invisible_are_unicode_escapes() {
        assert_eq!(escape_field("invoice\u{202e}fdp.exe"), "invoice\\u{202e}fdp.exe");
        assert_eq!(escape_field("a\u{200b}b\u{200d}c\u{feff}"), "a\\u{200b}b\\u{200d}c\\u{feff}");
        assert_eq!(escape_field("\u{2066}x\u{2069}"), "\\u{2066}x\\u{2069}");
        assert_eq!(escape_field("lossy\u{fffd}"), "lossy\\u{fffd}");
        assert_eq!(escape_field("tag\u{e0041}"), "tag\\u{e0041}");
    }

    #[test]
    fn backslash_is_escaped_in_fields_so_escapes_are_unambiguous() {
        // A literal "\x1b" in a name and a real ESC must not render the same.
        assert_eq!(escape_field("a\\x1b"), "a\\\\x1b");
        assert_ne!(escape_field("a\\x1b"), escape_field("a\x1b"));
    }

    #[test]
    fn text_keeps_lines_and_backslashes_but_escapes_controls() {
        assert_eq!(escape_text("ok \\x1b\nnext\x1b]0;t\x07\r\n"), "ok \\x1b\nnext\\x1b]0;t\\x07\\x0d\n");
        assert_eq!(escape_text("a\u{202e}b\n"), "a\\u{202e}b\n");
    }

    #[test]
    fn text_pass_is_idempotent_on_escaped_fields() {
        let f = escape_field("evil\x1b[2J\u{202e}\n\\name").into_owned();
        assert_eq!(escape_text(&f), f);
    }

    #[test]
    fn display_adapter_pads_the_escaped_form() {
        assert_eq!(format!("[{:<8}]", field("a\x1b")), "[a\\x1b   ]");
        assert_eq!(format!("{}", field("p\u{202e}")), "p\\u{202e}");
    }

    #[test]
    fn html_escapes_markup_quotes_and_controls() {
        assert_eq!(html("<a href=\"x\" b='y'>&amp;</a>"), "&lt;a href=&quot;x&quot; b=&#39;y&#39;&gt;&amp;amp;&lt;/a&gt;");
        assert_eq!(html("a\nb\u{202e}c\u{1b}\\"), "a\\x0ab\\u{202e}c\\x1b\\\\");
        assert_eq!(html("/srv/é.php"), "/srv/é.php");
    }
}
