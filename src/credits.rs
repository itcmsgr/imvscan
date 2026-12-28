// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Credits command: the credits document of the source as plain text
// Implements: ADR-052
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — credits command
// =============================================================================
//! `imvscan credits`: CREDITS.md of the source, built into the program and shown as plain text. The document is
//! the only list; there is nothing to keep up to date here.

const CREDITS: &str = include_str!("../CREDITS.md");

/// `[text](target)` becomes `text`, `<https://…>` the address.
fn plain(s: &str) -> String {
    let (mut out, mut rest) = (String::new(), s);
    while let Some(i) = rest.find('[') {
        let link = rest[i..].find("](").and_then(|m| rest[i + m..].find(')').map(|e| (i + m, i + m + e)));
        let Some((m, e)) = link else { break };
        out += &rest[..i];
        out += &rest[i + 1..m];
        rest = &rest[e + 1..];
    }
    (out + rest).replace("<https://", "https://").replace('>', "")
}

pub fn text() -> String {
    let mut s = String::new();
    // The first row of a table names its columns.
    let mut in_table = false;
    for l in CREDITS.lines().filter(|l| !l.starts_with("<!--")) {
        let Some(row) = l.strip_prefix('|') else {
            in_table = false;
            s += &plain(l.trim_start_matches('#').trim_start());
            s.push('\n');
            continue;
        };
        if !std::mem::replace(&mut in_table, true) || row.starts_with("---") {
            continue;
        }
        let cells: Vec<String> = row.trim_end_matches('|').split('|').map(|c| plain(c.trim())).collect();
        match cells.as_slice() {
            [name, authors, what, usage, licence, link] => {
                s += &format!("  {name}\n    {authors}\n    {what}\n    {usage}. Licence: {licence}\n    {link}\n");
            }
            other => s += &format!("  {}\n", other.join(": ")),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every entry of the document is shown, and no mark-up is left.
    #[test]
    fn the_whole_document_is_shown_as_plain_text() {
        let t = text();
        let rows = CREDITS.lines().filter(|l| l.starts_with("| ") && l.matches('|').count() == 7 && !l.starts_with("| Project |"));
        let mut n = 0;
        for r in rows {
            let name = r.split('|').nth(1).unwrap().trim();
            assert!(t.lines().any(|l| l == format!("  {name}")), "{name}");
            n += 1;
        }
        assert!(n > 40, "{n} entries");
        assert_eq!(t.matches("Licence: ").count(), n);
        assert!(t.starts_with("Credits\n") && t.contains("Antonios Voulvoulis / ITCMS leads the project"));
        assert!(!t.contains("](") && !t.contains("|") && !t.contains("<https") && !t.contains("\n#"), "{t}");
        assert_eq!(plain("a [b](c.md) d [e] <https://x.y>"), "a b d [e] https://x.y");
    }
}
