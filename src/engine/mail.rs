// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Recognition of e-mail by its content, for rules that are made for mail only
// Implements: ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — recognition of mail headers
// =============================================================================
//! Rules against spam describe advertising text, and ordinary web pages have such text too. Their match
//! counts only in mail. Mail is recognised by its content, never by the name of the file.
//!
//! This decides about rules for mail alone. Every other rule runs on every file, so a file that
//! imitates mail escapes no check; it only gets the rules for mail in addition.

/// The header block is looked for in this many bytes.
const HEAD_MAX: usize = 64 * 1024;
/// Two of these make a header block that of a mail.
const NAMES: [&str; 8] = ["From", "To", "Date", "Subject", "Message-ID", "Received", "Return-Path", "MIME-Version"];
/// Fixed by the format, not a word of the language of the system.
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Whether `content` starts with the header block of a mail, or is a mailbox file (mbox).
pub fn is_mail(content: &[u8]) -> bool {
    let head = &content[..content.len().min(HEAD_MAX)];
    let mut seen = 0u8;
    for (i, line) in head.split(|b| *b == b'\n').enumerate() {
        if i == 0 && mbox_line(line) {
            return true;
        }
        // The header goes on in a line that starts with a blank.
        if i > 0 && matches!(line.first(), Some(b' ' | b'\t')) {
            continue;
        }
        let Some(name) = line.iter().position(|b| *b == b':').map(|n| &line[..n]) else { return false };
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return false;
        }
        if let Some(n) = NAMES.iter().position(|x| x.as_bytes().eq_ignore_ascii_case(name)) {
            seen |= 1 << n;
        }
        if seen.count_ones() >= 2 {
            return true;
        }
    }
    false
}

/// `From SENDER Thu Jan  1 00:00:00 2026`: the line before each message of a mailbox file.
fn mbox_line(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"From ") else { return false };
    let mut words = rest.split(|b| *b == b' ').filter(|w| !w.is_empty());
    words.next().is_some() && words.next().is_some_and(|w| WEEKDAYS.iter().any(|d| d.as_bytes() == w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_is_recognised_by_its_header() {
        for yes in [
            "From: a@example.org\nTo: b@example.org\n\nHello",
            "Received: from x\r\n\tby y;\r\n date\r\nX-Any: 1\r\nsubject: Hello\r\n\r\n",
            "Return-Path: <a@example.org>\nMIME-Version: 1.0\n",
            "From a@example.org Thu Jan  1 00:00:00 2026\nX: 1\n",
        ] {
            assert!(is_mail(yes.as_bytes()), "{yes}");
        }
    }

    #[test]
    fn other_content_is_no_mail() {
        let late = format!("X: {}\nFrom: a\nTo: b\n", "y".repeat(HEAD_MAX));
        for no in [
            "",
            "\n",
            "<html>\nFrom: a\nTo: b\n",
            "<?php\n// From: a\n// To: b\n",
            // One header, also when it is repeated, is not enough.
            "Subject: list\nSubject: more\n\nTo: b\n",
            "\nFrom: a\nTo: b\n",
            " From: a\nTo: b\n",
            "body { color: red }\nFrom: a\nTo: b\n",
            "From the start: a story\nTo: b\n",
            "From here on Monday\n",
            &late,
        ] {
            assert!(!is_mail(no.as_bytes()), "{}", &no[..no.len().min(60)]);
        }
        assert!(!is_mail(b"\xff\xfeF\0r\0o\0m\0:\0"));
    }
}
