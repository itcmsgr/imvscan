// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Normalised views of text and HTML content for body rules written for normalised content
// Implements: ADR-038, SEC-009
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — normaliser written from the public signature documentation, bounds and property tests
// =============================================================================
//! Normalised views of a file's content.
//!
//! A ClamAV `.ndb` rule with target type 7 (ASCII text) or 3 (HTML) is written for *normalised*
//! content, not for the bytes of the file. The views built here follow the public ClamAV documentation
//! (docs.clamav.net: "Signatures" and "File Types"): lower-case, superfluous white space
//! and control characters removed. Where that text leaves a detail open, the choice made
//! here is stated below. Equality with ClamAV's own output is not claimed.
//!
//! Text view:
//! * `A`-`Z` become `a`-`z`; bytes from 0x80 are kept as they are;
//! * every run of space, tab, line feed, vertical tab, form feed and carriage return
//!   becomes one space;
//! * all other control characters (0x00-0x1F, 0x7F) are dropped.
//!
//! HTML views (with the tags, and with the tags removed), in addition to the above:
//! * comments are removed; one that never ends is kept, so that it cannot hide what follows;
//! * numeric character references below 128 are decoded, with or without the final `;`; a
//!   decoded character never starts a tag. All other references are kept as written;
//! * the content of `script` and `style` elements is kept in both views, without decoding and
//!   without looking for comments in it. ClamAV's separate script normalisation (renamed
//!   identifiers, decoded strings, unpacking) does not exist here;
//! * attributes keep their order and quotes; a removed tag leaves nothing behind. PHP code
//!   (`<?`) is not a tag.
//!
//! A view is never longer than its input and depends on nothing but the input. Building it is
//! linear in the length for every content: a search either ends inside what is consumed next, or
//! reaches the end of the content and is never made again ([`Ends`]). [`Work`] counts every byte
//! looked at, for all views of a file together; beyond its limit the file is PARTIAL
//! (`match_budget`), and it notices a stop request between blocks.
//!
//! Views are built for content that looks like text and for scripts ([`has_view`]), whatever else
//! the bytes look like: a few planted bytes that make a script look like an archive or like binary
//! data do not switch the rules off. A rule that needs bytes the view never contains is not loaded
//! ([`unmatchable`]): it would look active and could never match.

use super::body::{BodySig, Elem, Unfinished};
use crate::governor::Stop;

/// Bytes at the start of a file that decide whether it is text.
const SAMPLE: usize = 4096;
/// A file is text if at most one byte in this many of the sample is a control character.
const CONTROL_SHARE: usize = 16;
/// Bytes handled between two looks at the stop request.
const BLOCK: usize = 64 * 1024;
/// Work allowed per byte of the file, for all of its views together. The views need less than
/// this for every content, so reaching the limit means a defect here, never a normal large file.
pub const WORK_PER_BYTE: u64 = 20;

/// Bytes looked at while the views of one file are built.
#[derive(Debug, Default)]
pub struct Work {
    used: u64,
    limit: u64,
    unasked: usize,
    stop: Stop,
}

impl Work {
    /// The budget of a file of `len` bytes.
    pub fn new(len: usize, stop: Stop) -> Self {
        Work { limit: (len as u64).saturating_mul(WORK_PER_BYTE).saturating_add(1024), stop, ..Work::default() }
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    /// Account for `n` bytes, at most [`BLOCK`] at a time.
    fn charge(&mut self, n: usize) -> Result<(), Unfinished> {
        self.used += n as u64;
        if self.used > self.limit {
            return Err(Unfinished::Budget);
        }
        self.unasked += n;
        if self.unasked < BLOCK {
            return Ok(());
        }
        self.unasked = 0;
        if self.stop.requested() { Err(Unfinished::Stopped) } else { Ok(()) }
    }

    /// First position of `raw` for which `hit` is true. Every search of this module goes through
    /// here; `hit` looks at a bounded number of bytes.
    fn find(&mut self, raw: &[u8], mut hit: impl FnMut(usize, u8) -> bool) -> Result<Option<usize>, Unfinished> {
        for (n, block) in raw.chunks(BLOCK).enumerate() {
            let start = n * BLOCK;
            let found = block.iter().enumerate().position(|(i, &b)| hit(start + i, b));
            self.charge(found.map_or(block.len(), |i| i + 1))?;
            if let Some(i) = found {
                return Ok(Some(start + i));
            }
        }
        Ok(None)
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | 0x09..=0x0D)
}

/// A control character that the view drops.
fn is_dropped(b: u8) -> bool {
    b.is_ascii_control() && !is_space(b)
}

/// How a script or a page can start (after a byte order mark, white space and control characters).
const SCRIPT_STARTS: [&[u8]; 6] = [b"#!", b"<?", b"<%", b"<script", b"<!doctype html", b"<html"];

/// Whether the views are built for this content: it looks like text, or it is a script that does
/// not (control characters planted in it, or a script inside other data): it starts like one, or
/// `<?php` occurs anywhere, where a web server would run it.
pub fn has_view(raw: &[u8], work: &mut Work) -> Result<bool, Unfinished> {
    if looks_like_text(raw) {
        return Ok(true);
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let blank = body.iter().take(SAMPLE).take_while(|&&b| is_space(b) || is_dropped(b)).count();
    if SCRIPT_STARTS.iter().any(|s| starts_with(&body[blank..], s)) {
        return Ok(true);
    }
    Ok(work.find(raw, |i, b| b == b'<' && starts_with(&raw[i..], b"<?php"))?.is_some())
}

/// Whether the content is text by its first bytes. NUL counts like any control character,
/// so that a few planted bytes do not switch the rules off, while executables, images,
/// UTF-16 and compressed data stay out. PDF has a target type of its own.
pub fn looks_like_text(raw: &[u8]) -> bool {
    let sample = &raw[..raw.len().min(SAMPLE)];
    let control = sample.iter().filter(|&&b| is_dropped(b)).count();
    !sample.is_empty() && control * CONTROL_SHARE <= sample.len() && !raw.starts_with(b"%PDF-")
}

/// Appends normalised bytes; remembers white space across everything that is left out.
struct Writer<'a> {
    out: &'a mut Vec<u8>,
    in_space: bool,
}

impl<'a> Writer<'a> {
    /// Empties `out` and makes room for the longest possible view of `raw`, no more.
    fn new(raw: &[u8], out: &'a mut Vec<u8>) -> Self {
        out.clear();
        out.reserve_exact(raw.len());
        Writer { out, in_space: false }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        if is_space(b) {
            if !self.in_space {
                self.out.push(b' ');
            }
            self.in_space = true;
        } else if !is_dropped(b) {
            self.out.push(b.to_ascii_lowercase());
            self.in_space = false;
        }
    }
}

/// Replaces the content of `out` with the text view of `raw`.
pub fn text(raw: &[u8], out: &mut Vec<u8>, work: &mut Work) -> Result<(), Unfinished> {
    plain(raw, &mut Writer::new(raw, out), work)
}

/// Writes `raw` without decoding anything.
fn plain(raw: &[u8], w: &mut Writer<'_>, work: &mut Work) -> Result<(), Unfinished> {
    for block in raw.chunks(BLOCK) {
        work.charge(block.len())?;
        block.iter().for_each(|&b| w.push(b));
    }
    Ok(())
}

/// Elements that make a text file HTML, as an opening tag.
const HTML_TAGS: [&[u8]; 12] =
    [b"html", b"head", b"body", b"title", b"meta", b"script", b"style", b"iframe", b"frameset", b"table", b"div", b"img"];

fn starts_with(raw: &[u8], lower: &[u8]) -> bool {
    raw.get(..lower.len()).is_some_and(|r| r.eq_ignore_ascii_case(lower))
}

/// Whether `raw` starts with the tag name `lower` and nothing more belongs to the name.
fn starts_with_name(raw: &[u8], lower: &[u8]) -> bool {
    starts_with(raw, lower) && raw.get(lower.len()).is_none_or(|&b| is_space(b) || b == b'>' || b == b'/')
}

/// Whether text content also gets the HTML views: a doctype, a link or one of the usual tags
/// anywhere in it.
pub fn looks_like_html(raw: &[u8], work: &mut Work) -> Result<bool, Unfinished> {
    let tag = |r: &[u8]| starts_with(r, b"!doctype html") || starts_with(r, b"a href") || HTML_TAGS.iter().any(|t| starts_with_name(r, t));
    Ok(work.find(raw, |i, b| b == b'<' && tag(&raw[i + 1..]))?.is_some())
}

/// What an HTML view does with tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tags {
    Keep,
    Remove,
}

/// `&#102;` or `&#x66;` at the start of `raw`: its length and character, if below 128. The digits
/// are looked at once here and, if this is no such reference, once more as text.
fn char_ref(raw: &[u8], work: &mut Work) -> Result<Option<(usize, u8)>, Unfinished> {
    let (start, radix) = match raw {
        [b'&', b'#', b'x' | b'X', ..] => (3, 16),
        [b'&', b'#', ..] => (2, 10),
        _ => return Ok(None),
    };
    let mut value = 0u32;
    let no_digit = |_: usize, b: u8| match char::from(b).to_digit(radix) {
        Some(d) => {
            value = value.saturating_mul(radix).saturating_add(d);
            false
        }
        None => true,
    };
    let end = start + work.find(&raw[start..], no_digit)?.unwrap_or(raw.len() - start);
    let c = u8::try_from(value).ok().filter(|c| end > start && c.is_ascii());
    Ok(c.map(|c| (end + usize::from(raw.get(end) == Some(&b';')), c)))
}

/// What the end of a comment or tag is searched for.
#[derive(Clone, Copy)]
enum End {
    Comment,
    /// The first `>` outside a quoted attribute value.
    Tag,
    /// The first `>`, for all tags once a search for [`End::Tag`] reached the end of the content:
    /// from there on the quotes do not tell where a tag ends.
    AnyTag,
}

/// Finds the ends of comments and tags. A search that succeeds is followed by a jump to where it
/// ended; one that does not has seen everything up to the end of the content, and [`Ends::search`]
/// never makes it again. So no byte is looked at more than a fixed number of times.
#[derive(Default)]
struct Ends {
    exhausted: [bool; 3],
}

impl Ends {
    fn search(&mut self, kind: End, raw: &[u8], work: &mut Work, hit: impl FnMut(usize, u8) -> bool) -> Result<Option<usize>, Unfinished> {
        if self.exhausted[kind as usize] {
            return Ok(None);
        }
        let end = work.find(raw, hit)?;
        self.exhausted[kind as usize] = end.is_none();
        Ok(end)
    }

    /// End of the comment at the start of `raw`. `<!-->` and `<!--->` are complete comments.
    fn comment(&mut self, raw: &[u8], work: &mut Work) -> Result<Option<usize>, Unfinished> {
        if !raw.starts_with(b"<!--") {
            return Ok(None);
        }
        let body = &raw[2..];
        Ok(self.search(End::Comment, body, work, |i, b| b == b'-' && body[i..].starts_with(b"-->"))?.map(|p| 2 + p + 3))
    }

    /// End of the tag at the start of `raw`.
    fn tag(&mut self, raw: &[u8], work: &mut Work) -> Result<Option<usize>, Unfinished> {
        let name = match raw {
            [b'<', b'/' | b'!', c, ..] | [b'<', c, ..] => c.is_ascii_alphabetic(),
            _ => false,
        };
        if !name {
            return Ok(None);
        }
        let (mut quote, mut last) = (None, 0);
        let unquoted = |_: usize, b: u8| {
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => return false,
                None if b == b'>' => return true,
                None if last == b'=' && matches!(b, b'"' | b'\'') => quote = Some(b),
                None => {}
            }
            if !is_space(b) {
                last = b;
            }
            false
        };
        let end = match self.search(End::Tag, raw, work, unquoted)? {
            Some(p) => Some(p),
            None => self.search(End::AnyTag, raw, work, |_, b| b == b'>')?,
        };
        Ok(end.map(|p| p + 1))
    }
}

/// Length of the content of a `script` or `style` element whose opening tag is `tag`, up to
/// its closing tag or the end; 0 for every other tag. All of it is consumed.
fn raw_content(tag: &[u8], after: &[u8], work: &mut Work) -> Result<usize, Unfinished> {
    let Some(name) = [&b"script"[..], b"style"].into_iter().find(|n| starts_with_name(&tag[1..], n)) else { return Ok(0) };
    let end = work.find(after, |i, b| b == b'<' && after[i..].starts_with(b"</") && starts_with_name(&after[i + 2..], name))?;
    Ok(end.unwrap_or(after.len()))
}

/// Writes `raw` with its character references decoded.
fn decoded(raw: &[u8], w: &mut Writer<'_>, work: &mut Work) -> Result<(), Unfinished> {
    let mut i = 0;
    while i < raw.len() {
        let end = raw.len().min(i + BLOCK);
        work.charge(end - i)?;
        while i < end {
            let (n, c) = char_ref(&raw[i..], work)?.unwrap_or((1, raw[i]));
            w.push(c);
            i += n;
        }
    }
    Ok(())
}

/// Replaces the content of `out` with an HTML view of `raw`.
pub fn html(raw: &[u8], tags: Tags, out: &mut Vec<u8>, work: &mut Work) -> Result<(), Unfinished> {
    let mut w = Writer::new(raw, out);
    let mut ends = Ends::default();
    let mut i = 0;
    while i < raw.len() {
        let rest = &raw[i..];
        if let Some(n) = ends.comment(rest, work)? {
            i += n;
        } else if let Some(n) = ends.tag(rest, work)? {
            let (tag, after) = rest.split_at(n);
            if tags == Tags::Keep {
                decoded(tag, &mut w, work)?;
            }
            let content = raw_content(tag, after, work)?;
            plain(&after[..content], &mut w, work)?;
            i += n + content;
        } else {
            // Text up to the next possible tag.
            let n = 1 + work.find(&rest[1..], |_, b| b == b'<')?.unwrap_or(rest.len() - 1);
            decoded(&rest[..n], &mut w, work)?;
            i += n;
        }
    }
    Ok(())
}

/// Whether a view can contain `b`.
fn in_view(b: u8) -> bool {
    b == b' ' || !(is_space(b) || is_dropped(b) || b.is_ascii_uppercase())
}

/// Whether the signature needs something no view contains: a capital letter, a control
/// character, white space other than a space, or two spaces in a row.
pub fn unmatchable(sig: &BodySig) -> bool {
    sig.parts.iter().flat_map(|p| p.elems.iter()).any(|e| match e {
        Elem::Gap { .. } => false,
        Elem::Seg { bytes, mask: None } => !bytes.iter().all(|&b| in_view(b)) || bytes.windows(2).any(|w| w == b"  "),
        Elem::Seg { bytes, mask: Some(mask) } => {
            let fixed = |i: usize| mask[i] == 0xFF && bytes[i] == b' ';
            bytes.iter().zip(mask).any(|(&v, &m)| !(0..=u8::MAX).any(|b| b & m == v && in_view(b)))
                || (1..bytes.len()).any(|i| fixed(i - 1) && fixed(i))
        }
    })
}

/// Whether the signature names an identifier of ClamAV's script normaliser (`n001`), which
/// renames the variables and functions of a script; no view here contains such names.
pub fn needs_script_view(sig: &BodySig) -> bool {
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    sig.parts.iter().flat_map(|p| p.elems.iter()).any(|e| match e {
        Elem::Seg { bytes, .. } => bytes.windows(4).enumerate().any(|(i, w)| {
            w[0].eq_ignore_ascii_case(&b'n')
                && w[1..].iter().all(u8::is_ascii_digit)
                && !(i > 0 && word(bytes.get(i - 1)))
                && !word(bytes.get(i + 4))
        }),
        Elem::Gap { .. } => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::{CancelToken, JobBudget, StopReason};
    use crate::signatures::body::{Offset, parse_content};

    fn t(raw: &[u8]) -> Vec<u8> {
        let mut out = b"left over from the file before".to_vec();
        text(raw, &mut out, &mut work(raw)).unwrap();
        out
    }

    fn work(raw: &[u8]) -> Work {
        Work::new(raw.len(), Stop::default())
    }

    #[test]
    fn text_is_lower_case_with_single_spaces_and_no_control_characters() {
        assert_eq!(t(b"<?PHP\r\n\tEVAL ( $_POST['X'] );\n"), b"<?php eval ( $_post['x'] ); ");
        assert_eq!(t(b"a \x01 \x00\tb\x00c\x7f"), b"a bc");
        assert_eq!(t(b" \n a"), b" a");
        assert_eq!(t("\u{391}B\u{e9}".as_bytes()), "\u{391}b\u{e9}".as_bytes(), "bytes from 0x80 are kept");
        assert_eq!(t(b""), b"");
    }

    #[test]
    fn text_is_recognised_by_its_first_bytes() {
        assert!(looks_like_text(b"plain"));
        assert!(looks_like_text("\u{3b1}\u{3b2}\u{3b3}".as_bytes()));
        assert!(looks_like_text(&[&b"<?php eval(1);\x00"[..], &b"x"[..]].concat()), "one planted NUL does not hide a file");
        assert!(!looks_like_text(b""));
        assert!(!looks_like_text(b"\x7fELF\x02\x01\x01\x00\x00\x00"));
        assert!(!looks_like_text(b"<\0?\0p\0h\0p\0"), "UTF-16");
        assert!(!looks_like_text(b"%PDF-1.7\nplain"));
        // Exactly 1/16 is text, one more is not; only the sample decides.
        let mut v = vec![b'a'; SAMPLE];
        v[..SAMPLE / CONTROL_SHARE].fill(1);
        assert!(looks_like_text(&v));
        v[SAMPLE / CONTROL_SHARE] = 1;
        assert!(!looks_like_text(&v));
        v[..SAMPLE].fill(b'a');
        v.resize(SAMPLE * 3, 0);
        assert!(looks_like_text(&v));
    }

    fn both(raw: &str, keep: &str, remove: &str) {
        let mut out = b"left over".to_vec();
        for (tags, want) in [(Tags::Keep, keep), (Tags::Remove, remove)] {
            html(raw.as_bytes(), tags, &mut out, &mut work(raw.as_bytes())).unwrap();
            assert_eq!(String::from_utf8_lossy(&out), want, "{tags:?} of {raw}");
        }
    }

    #[test]
    fn html_comments_tags_and_references() {
        both("<P  Class='A'>\n Hello <!-- x > y -->\n <B>World</B></P>", "<p class='a'> hello <b>world</b></p>", " hello world");
        both("a<!-->b<!--->c<!---->d", "abcd", "abcd");
        both("a <!-- never closed <b>x</b>", "a <!-- never closed <b>x</b>", "a <!-- never closed x");
        both("&#102;&#x4F;&#X6f;&#111 &#0;&#9;&#32;x", "fooo x", "fooo x");
        let kept = "&#233;&amp;&#;&#x;&#99999999999999999999;&";
        both(kept, kept, kept);
        both("&#60;b>x", "<b>x", "<b>x");
        both("<a href='&#106;s'>x</a>", "<a href='js'>x</a>", "x");
        both("<!DOCTYPE html>x", "<!doctype html>x", "x");
        both("1 < 2 <3 <?php echo 'A'; ?> </ b>", "1 < 2 <3 <?php echo 'a'; ?> </ b>", "1 < 2 <3 <?php echo 'a'; ?> </ b>");
    }

    #[test]
    fn html_tag_ends_respect_quoted_values() {
        both("<a title=\"x > y\" b='<!--'>T</a>", "<a title=\"x > y\" b='<!--'>t</a>", "t");
        both("<a title = '>'>T", "<a title = '>'>t", "t");
        both("<a don't>T<b>'", "<a don't>t<b>'", "t'");
        both("<a x=\"never>T<b>U", "<a x=\"never>t<b>u", "tu");
        both("<a x=\"never", "<a x=\"never", "<a x=\"never");
        both("T<b", "t<b", "t<b");
    }

    #[test]
    fn html_script_and_style_content_is_kept_as_it_is() {
        both(
            "<Script Type=x>\nif (A<b) '&#102;' <!-- C --> '</p>'</SCRIPT ><i>Z",
            "<script type=x> if (a<b) '&#102;' <!-- c --> '</p>'</script ><i>z",
            " if (a<b) '&#102;' <!-- c --> '</p>'z",
        );
        both("<style>A</styles></style>b", "<style>a</styles></style>b", "a</styles>b");
        both("<script>never <!-- closed --> <b>", "<script>never <!-- closed --> <b>", "never <!-- closed --> <b>");
        both("<scripts>A<!-- x --></scripts>", "<scripts>a</scripts>", "a");
    }

    #[test]
    fn html_is_recognised_by_a_tag_anywhere() {
        for y in ["<html>", "x\n<!DocType HTML", "<?php ?><DIV class=x>", "<a href=x", "<img/", "<body"] {
            assert!(looks_like_html(y.as_bytes(), &mut work(y.as_bytes())).unwrap(), "{y}");
        }
        for n in ["", "<", "html", "< html>", "<htmlx>", "</div>", "a<b", "<?php", "Vec<Table2>"] {
            assert!(!looks_like_html(n.as_bytes(), &mut work(n.as_bytes())).unwrap(), "{n}");
        }
    }

    /// Quadratic work on these would take minutes to hours for a large file; the counter shows it
    /// at once.
    #[test]
    fn work_is_linear_for_hostile_content() {
        let mut out = Vec::new();
        let units = [
            "<!--",
            "<!-- --",
            "<a x=\"",
            "<a x=\"'",
            "<a x='>",
            "<a ",
            "<",
            "<script",
            "<script>",
            "</script",
            "&#",
            "&#1",
            "&#x1",
            // Quotes that balance, with no `>` outside them.
            "<img x=\">\" ",
            "<img x='>' ",
            "<a x=\"<b>\" ",
            "<a x=\"<!--\" ",
            "<a x='><script>' ",
            "<!-- <a x='>' ",
            "&#0",
            "<style>&#1",
        ];
        for unit in units {
            for tail in ["", ">", "-->", "\">", "'>", "\"", "</script>"] {
                let raw = [unit.repeat((1 << 16) / unit.len()).as_bytes(), tail.as_bytes()].concat();
                let mut w = Work { limit: u64::MAX, ..work(&raw) };
                has_view(&[&[0; 64], &raw[..]].concat(), &mut w).unwrap();
                looks_like_html(&raw, &mut w).unwrap();
                text(&raw, &mut out, &mut w).unwrap();
                for tags in [Tags::Keep, Tags::Remove] {
                    let before = w.used();
                    html(&raw, tags, &mut out, &mut w).unwrap();
                    assert!(out.len() <= raw.len(), "{unit}{tail}");
                    let used = w.used() - before;
                    assert!(used <= 8 * raw.len() as u64 + 64, "{unit}{tail}: {used} for {}", raw.len());
                }
                assert!(w.used() <= work(&raw).limit, "{unit}{tail}: {} is over the budget", w.used());
            }
        }
    }

    #[test]
    fn work_ends_at_the_limit_and_at_a_stop_request() {
        let raw = b"<b>x</b> ".repeat(100_000);
        let mut out = Vec::new();
        let run = |w: &mut Work, out: &mut Vec<u8>| {
            [
                has_view(&[0; 200_000], w).map(drop),
                looks_like_html(&raw, w).map(drop),
                text(&raw, out, w),
                html(&raw, Tags::Keep, out, w),
                html(&raw, Tags::Remove, out, w),
            ]
        };
        assert_eq!(run(&mut work(&raw), &mut out), [Ok(()); 5]);
        assert_eq!(run(&mut Work { limit: 100_000, ..Work::default() }, &mut out), [Err(Unfinished::Budget); 5]);
        // A request ends the work within one block, not at the end of the file.
        for reason in [StopReason::Caller(15), StopReason::Deadline] {
            let job = JobBudget::manual(&Default::default(), CancelToken::new());
            job.stop(reason);
            let mut w = Work::new(raw.len(), Stop::of(&job));
            assert_eq!(text(&raw, &mut out, &mut w), Err(Unfinished::Stopped));
            assert!(w.used() <= 2 * BLOCK as u64, "{}", w.used());
            let before = w.used();
            assert_eq!(html(&raw, Tags::Keep, &mut out, &mut w), Err(Unfinished::Stopped));
            assert!(w.used() - before <= 2 * BLOCK as u64, "{}", w.used());
        }
    }

    #[test]
    fn a_script_has_a_view_whatever_its_bytes_look_like() {
        let yes = |raw: &[u8]| has_view(raw, &mut work(raw)).unwrap();
        let noise = [1u8; 6000];
        for start in ["<?php ", "<?PHP\n", "<?= ", "<? ", "#!/bin/sh\n", "<% ", "<script>", "<!DOCTYPE HTML>", "<html>"] {
            let raw = [start.as_bytes(), &noise].concat();
            assert!(!looks_like_text(&raw) && yes(&raw), "{start}");
            assert!(yes(&[b"\xef\xbb\xbf \x00\n", &raw[..]].concat()), "{start} after a mark and blanks");
        }
        assert!(yes(&[&noise[..], b"<?php eval(1);"].concat()), "a script inside other data");
        assert!(yes(&[&b"%PDF-1.7\n"[..], b"<?php eval(1);"].concat()));
        for no in [&noise[..], b"\x7fELF\x02\x01\x01\x00\x00\x00", b"%PDF-1.7\nplain", b"", b"<\0?\0p\0h\0p\0"] {
            assert!(!yes(no), "{:?}", &no[..no.len().min(20)]);
        }
    }

    #[test]
    fn names_of_the_script_normaliser_are_recognised() {
        let n = |s: &str| {
            let hex: String = s.bytes().map(|b| format!("{b:02x}")).collect();
            needs_script_view(&parse_content(hex.as_bytes(), Offset::Any).unwrap())
        };
        assert!(n("var n001=") && n("n123") && n("(n000)"));
        assert!(!n("mann001") && !n("n0012") && !n("n01") && !n("n001a"));
    }

    #[test]
    fn rules_that_need_bytes_outside_the_view_are_unmatchable() {
        let bad = |h: &str| unmatchable(&parse_content(h.as_bytes(), Offset::Any).unwrap());
        assert!(!bad("6576616c28"));
        assert!(!bad("6576616c20??20*cebb"));
        assert!(bad("4576616c"), "capital letter");
        assert!(bad("6576616c0a28"), "line feed");
        assert!(bad("6576616c*61622020"), "two spaces, second part");
        assert!(bad("6576616c??2020"), "two spaces beside a wildcard");
        assert!(bad("6576616c0?"), "every byte 0x00-0x0f is dropped or white space");
        assert!(bad("6576616c1?"));
        assert!(!bad("6576616c4?"), "0x40 is possible");
        assert!(!bad("6576616c5?"), "0x5b is possible");
        assert!(!bad("6576616c?1"));
    }
}
