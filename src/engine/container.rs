// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Container recognition by magic bytes, so that containers that are not unpacked are reported NOT_UNPACKED instead of fully inspected
// Implements: ADR-005, ADR-014
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — container magic-byte recognition and tests
// =============================================================================
//! Container formats recognised by their magic bytes.
//!
//! No container adapter exists yet: compressed streams and archives are scanned as their
//! outer bytes only, so their members are not inspected. Recognising them here lets the
//! result say so (`container_not_unpacked`) instead of presenting the file as fully
//! inspected. Detection is by leading magic bytes only (tar: the `ustar` magic at offset
//! 257), never by file name.

/// Format name of a recognised container, or `None`.
pub fn detect(b: &[u8]) -> Option<&'static str> {
    let at = |off: usize, magic: &[u8]| b.get(off..off + magic.len()) == Some(magic);
    if at(0, b"\x1f\x8b") {
        Some("gzip")
    } else if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") || at(0, b"PK\x07\x08") {
        Some("zip")
    } else if at(0, b"\xfd7zXZ\x00") {
        Some("xz")
    } else if at(0, b"BZh") && b.get(3).is_some_and(|d| (b'1'..=b'9').contains(d)) && (at(4, b"1AY&SY") || at(4, b"\x17rE8P\x90")) {
        // Block magic (or the end-of-stream magic of an empty stream) after the level digit.
        Some("bzip2")
    } else if at(0, b"\x28\xb5\x2f\xfd") {
        Some("zstd")
    } else if at(0, b"7z\xbc\xaf\x27\x1c") {
        Some("7z")
    } else if at(0, b"Rar!\x1a\x07\x00") || at(0, b"Rar!\x1a\x07\x01\x00") {
        Some("rar")
    } else if at(257, b"ustar") {
        Some("tar")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::detect;

    #[test]
    fn recognises_each_container_by_magic() {
        let mut tar = vec![0u8; 512];
        tar[257..263].copy_from_slice(b"ustar\0");
        let cases: &[(&[u8], &str)] = &[
            (b"\x1f\x8b\x08\x00rest", "gzip"),
            (b"PK\x03\x04rest", "zip"),
            (b"PK\x05\x06rest", "zip"),
            (b"\xfd7zXZ\x00rest", "xz"),
            (b"BZh91AY&SYrest", "bzip2"),
            (b"BZh9\x17rE8P\x90", "bzip2"),
            (b"\x28\xb5\x2f\xfdrest", "zstd"),
            (b"7z\xbc\xaf\x27\x1crest", "7z"),
            (b"Rar!\x1a\x07\x00rest", "rar"),
            (b"Rar!\x1a\x07\x01\x00rest", "rar"),
            (&tar, "tar"),
        ];
        for (bytes, name) in cases {
            assert_eq!(detect(bytes), Some(*name), "{name}");
        }
    }

    #[test]
    fn plain_and_truncated_data_is_not_a_container() {
        for b in
            [&b""[..], b"\x1f", b"PK", b"BZh", b"BZh9 plain text", b"BZhx1AY&SY", b"plain text\n", b"\x7fELF\x02\x01\x01", b"Rar!\x1a\x07"]
        {
            assert_eq!(detect(b), None, "{b:?}");
        }
        let mut short_tar = vec![0u8; 260];
        short_tar[257..260].copy_from_slice(b"ust");
        assert_eq!(detect(&short_tar), None);
    }
}
