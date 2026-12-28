// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Container recognition by magic bytes and bounded header checks (archives, packages, documents, web fonts, ELF compressed sections), so that content that is not unpacked is reported NOT_UNPACKED instead of fully inspected
// Implements: ADR-005, ADR-014
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — container magic-byte recognition and tests
// Assisted-by: Claude Code (Anthropic) — package, ar, cpio and ELF compressed-section recognition with bounds-checked parsing
// Assisted-by: Claude Code (Anthropic) — PDF, OLE2 and web font recognition
// =============================================================================
//! Content recognised by magic bytes whose inner content is not inspected.
//!
//! No content adapter exists yet: compressed streams, archives, packages and compressed ELF
//! sections are scanned as their outer bytes only. Recognising them here lets the result say
//! so (`container_not_unpacked`) instead of presenting the file as fully inspected. Detection
//! never uses the file name and never reads beyond the bytes it is given (the whole file: the
//! caller runs it only when the body buffer holds the complete file).
//!
//! Rules (first match wins):
//!
//! * compressed streams and archives by leading magic: gzip, zip, xz, bzip2, zstd, 7z, rar;
//! * `ole2`: the compound file magic `D0 CF 11 E0 A1 B1 1A E1`. Office files before 2007 (doc, xls, ppt) have
//!   it, and so have msi, msg and other files; the streams inside, such as macros, are not looked into;
//! * `woff`, `woff2`: web fonts whose tables are compressed, by magic (`wOFF`, `wOF2`) and a complete header;
//! * `rpm`: the lead magic `ED AB EE DB`. The payload is a compressed cpio archive;
//! * `deb`: an `ar` archive (`!<arch>\n` and a well-formed first member header) whose first
//!   member is `debian-binary`, as deb(5) requires. Its `control.tar` and `data.tar` members
//!   are normally compressed;
//! * `ar`: any other `ar` archive with a well-formed first member header, including a plain
//!   static library (`.a`) whose members are uncompressed object files. Although the member
//!   bytes lie inside the outer bytes, the members are not inspected as files: a hash rule
//!   for a member never matches the archive digest, and rules anchored at the start or end of
//!   a file (body offsets, YARA `uint32(0)`, `filesize`) are evaluated against the archive,
//!   not the member. This is the same reason an uncompressed `tar` is NOT_UNPACKED. A GNU
//!   thin archive (`!<thin>\n`) holds no member data and is not a container;
//! * `cpio`: the ASCII cpio magics `070701`, `070702` (newc, header fields in hexadecimal)
//!   and `070707` (odc, octal), with a well-formed first header; same reasoning as `ar`.
//!   The old binary cpio format (2-byte magic) is too weak a signal and is not recognised;
//! * `tar`: the `ustar` magic at offset 257;
//! * `elf-compressed-sections`: an ELF file whose section header table lies wholly inside the
//!   bytes and contains a section with content that has the `SHF_COMPRESSED` flag or a name
//!   beginning `.zdebug` (zlib-compressed sections). Only the ELF header, the section header
//!   table and the section-name string table are read, each with checked bounds; anything
//!   malformed or truncated makes no claim (the file stays COMPLETE, as before). An ELF file
//!   without compressed sections is not a container;
//! * `pdf`: `%PDF-` at the start, or in the first 1024 bytes at the start of a line (or after nothing but white
//!   space, NUL and a byte order mark) and followed by a digit. Readers open such files too, so bytes put in
//!   front must not make a PDF look fully inspected. Last in the order: a tar or zip that begins with a PDF
//!   is named by what it is. A script with such a line near its start is also named `pdf`; its text is
//!   scanned as before.
//!
//! Not recognised, so still COMPLETE: a PDF whose mark comes later or in the middle of a line, a phar (it begins
//! as ordinary PHP and has its mark inside), RTF (encoded text), and EOT, TrueType and OpenType fonts.

/// Web fonts: every site has them, and they come last in the list of paths, so that they do not hide an archive.
pub fn is_font(format: &str) -> bool {
    matches!(format, "woff" | "woff2")
}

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
    } else if at(0, b"\xed\xab\xee\xdb") {
        Some("rpm")
    } else if at(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        Some("ole2")
    } else if at(0, b"wOFF") && b.len() >= 44 {
        Some("woff")
    } else if at(0, b"wOF2") && b.len() >= 48 {
        Some("woff2")
    } else if let Some(first) = ar_first_member(b) {
        Some(if first == b"debian-binary" { "deb" } else { "ar" })
    } else if cpio_header(b) {
        Some("cpio")
    } else if at(257, b"ustar") {
        Some("tar")
    } else if elf_has_compressed_sections(b) {
        Some("elf-compressed-sections")
    } else if pdf_mark(b) {
        Some("pdf")
    } else {
        None
    }
}

/// The mark of a PDF at the start or near it, see the module documentation. Reads at most 1024 bytes.
fn pdf_mark(b: &[u8]) -> bool {
    const MARK: &[u8] = b"%PDF-";
    if b.starts_with(MARK) {
        return true;
    }
    let head = b.get(..1024).unwrap_or(b);
    let blank = |c: &u8| c.is_ascii_whitespace() || *c == 0;
    head.windows(MARK.len() + 1).enumerate().any(|(i, w)| {
        w.starts_with(MARK)
            && w.last().is_some_and(u8::is_ascii_digit)
            && head.get(..i).is_some_and(|before| {
                let text = before.strip_prefix(b"\xef\xbb\xbf").unwrap_or(before);
                before.ends_with(b"\n") || before.ends_with(b"\r") || text.iter().all(blank)
            })
    })
}

/// Name of the first member of an `ar` archive with a well-formed first member header
/// (trailing spaces and the GNU `/` terminator removed), or `None`.
fn ar_first_member(b: &[u8]) -> Option<&[u8]> {
    const HDR: usize = 60;
    if b.get(..8) != Some(b"!<arch>\n") {
        return None;
    }
    let h = b.get(8..8 + HDR)?;
    // Member header: name[16] mtime[12] uid[6] gid[6] mode[8] size[10] fmag[2] = "`\n".
    if h.get(58..60) != Some(b"`\n") {
        return None;
    }
    let size = h.get(48..58)?;
    let digits = size.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || !size.get(digits..)?.iter().all(|&c| c == b' ') {
        return None;
    }
    let name = h.get(..16)?;
    let end = name.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    let name = name.get(..end)?;
    Some(name.strip_suffix(b"/").filter(|n| !n.is_empty()).unwrap_or(name))
}

/// A first ASCII cpio header (newc/crc: 110 bytes, hexadecimal fields; odc: 76 bytes, octal).
fn cpio_header(b: &[u8]) -> bool {
    let fields = |len: usize, ok: fn(&u8) -> bool| b.get(6..len).is_some_and(|f| f.iter().all(ok));
    match b.get(..6) {
        Some(b"070701" | b"070702") => fields(110, u8::is_ascii_hexdigit),
        Some(b"070707") => fields(76, |c| (b'0'..=b'7').contains(c)),
        _ => false,
    }
}

/// ELF section-header flag: the section content is compressed (`Elf_Chdr` + stream).
const SHF_COMPRESSED: u64 = 0x800;
/// Section type without file content.
const SHT_NOBITS: u32 = 8;
/// `e_shstrndx` escape: the index is in `sh_link` of section 0.
const SHN_XINDEX: u16 = 0xffff;

/// Field reader for one ELF file: byte order and word size from `e_ident`.
struct Elf<'a> {
    b: &'a [u8],
    le: bool,
    wide: bool,
}

impl Elf<'_> {
    fn u16(&self, off: usize) -> Option<u16> {
        let a: [u8; 2] = self.b.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if self.le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
    }
    fn u32(&self, off: usize) -> Option<u32> {
        let a: [u8; 4] = self.b.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if self.le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    }
    fn u64(&self, off: usize) -> Option<u64> {
        let a: [u8; 8] = self.b.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if self.le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
    }
    /// Address-sized field (`ElfN_Off`, `ElfN_Xword` of section flags and sizes).
    fn word(&self, off: usize) -> Option<u64> {
        if self.wide { self.u64(off) } else { self.u32(off).map(u64::from) }
    }
}

/// One section header, the fields detection needs.
struct Shdr {
    name: u32,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
}

/// True only for a well-formed ELF section header table, wholly inside `b`, with a
/// content-bearing section that is `SHF_COMPRESSED` or named `.zdebug*`. Every read is
/// bounds-checked; malformed input returns false. Work is linear in the number of section
/// headers, which the bounds check limits to `b.len() / e_shentsize`.
fn elf_has_compressed_sections(b: &[u8]) -> bool {
    elf_compressed(b).unwrap_or(false)
}

fn elf_compressed(b: &[u8]) -> Option<bool> {
    if b.get(..4) != Some(b"\x7fELF") {
        return None;
    }
    let wide = match b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match b.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let e = Elf { b, le, wide };
    // (e_shoff, e_shentsize, e_shnum, e_shstrndx) offsets and the section header size.
    let (shoff_at, entsize_at, ent) = if wide { (0x28, 0x3a, 64usize) } else { (0x20, 0x2e, 40usize) };
    let shoff = usize::try_from(e.word(shoff_at)?).ok()?;
    if shoff == 0 || usize::from(e.u16(entsize_at)?) != ent {
        return None;
    }
    let shdr = |i: usize| -> Option<Shdr> {
        let o = shoff.checked_add(i.checked_mul(ent)?)?;
        // Within one header: name@0 type@4 then flags, addr, offset, size, link (word-sized
        // fields are 8 bytes in ELF64, 4 in ELF32).
        let w = if wide { 8 } else { 4 };
        b.get(o..o.checked_add(ent)?)?;
        Some(Shdr {
            name: e.u32(o)?,
            kind: e.u32(o + 4)?,
            flags: e.word(o + 8)?,
            offset: e.word(o + 8 + 2 * w)?,
            size: e.word(o + 8 + 3 * w)?,
            link: e.u32(o + 8 + 4 * w)?,
        })
    };
    // Extended numbering: a zero count or the escape index lives in section 0.
    let first = shdr(0)?;
    let count = match e.u16(entsize_at + 2)? {
        0 => usize::try_from(first.size).ok()?,
        n => usize::from(n),
    };
    let strndx = match e.u16(entsize_at + 4)? {
        SHN_XINDEX => usize::try_from(first.link).ok()?,
        n => usize::from(n),
    };
    // The whole table must lie inside the bytes; this also bounds `count`.
    let table_end = shoff.checked_add(count.checked_mul(ent)?)?;
    if count == 0 || table_end > b.len() {
        return None;
    }
    // An unusable name table disables only the `.zdebug` name check.
    let names = (strndx < count).then(|| shdr(strndx)).flatten().and_then(|s| slice(b, s.offset, s.size));
    for i in 0..count {
        let s = shdr(i)?;
        // Only a section whose content lies inside the bytes can carry a claim.
        if s.kind == SHT_NOBITS || s.size == 0 || slice(b, s.offset, s.size).is_none() {
            continue;
        }
        if s.flags & SHF_COMPRESSED != 0 {
            return Some(true);
        }
        let name = names.and_then(|n| n.get(usize::try_from(s.name).ok()?..));
        if name.is_some_and(|n| n.starts_with(b".zdebug")) {
            return Some(true);
        }
    }
    Some(false)
}

/// `b[off..off + len]` for file-supplied 64-bit values, or `None` if out of bounds.
fn slice(b: &[u8], off: u64, len: u64) -> Option<&[u8]> {
    let off = usize::try_from(off).ok()?;
    b.get(off..off.checked_add(usize::try_from(len).ok()?)?)
}

#[cfg(test)]
mod tests {
    use super::detect;

    const ELF_COMPRESSED: Option<&str> = Some("elf-compressed-sections");

    fn put(b: &mut [u8], le: bool, off: usize, v: u64, width: usize) {
        let bytes = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let src = if le { &bytes[..width] } else { &bytes[8 - width..] };
        b[off..off + width].copy_from_slice(src);
    }

    /// Minimal ELF: header, section-name table, section contents, section header table at
    /// the end. Sections are (name, sh_type, sh_flags, content size), preceded by the null
    /// section and followed by `.shstrtab`.
    fn elf(wide: bool, le: bool, secs: &[(&str, u32, u64, usize)]) -> Vec<u8> {
        let (eh, ent, w) = if wide { (64, 64, 8) } else { (52, 40, 4) };
        let (shoff_at, entsize_at) = if wide { (0x28, 0x3a) } else { (0x20, 0x2e) };
        let mut names = vec![0u8];
        let mut name_off = Vec::new();
        for (n, ..) in secs {
            name_off.push(names.len() as u64);
            names.extend_from_slice(n.as_bytes());
            names.push(0);
        }
        let strtab_name = names.len() as u64;
        names.extend_from_slice(b".shstrtab\0");
        let mut b = vec![0u8; eh];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if wide { 2 } else { 1 };
        b[5] = if le { 1 } else { 2 };
        b[6] = 1;
        let strtab_off = b.len();
        b.extend_from_slice(&names);
        let mut content = Vec::new();
        for (.., size) in secs {
            content.push(b.len());
            b.extend(std::iter::repeat_n(0xaa, *size));
        }
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let shoff = b.len();
        let n = secs.len() + 2;
        b.resize(shoff + n * ent, 0);
        put(&mut b, le, shoff_at, shoff as u64, w);
        put(&mut b, le, entsize_at, ent as u64, 2);
        put(&mut b, le, entsize_at + 2, n as u64, 2);
        put(&mut b, le, entsize_at + 4, (n - 1) as u64, 2);
        let hdr = |b: &mut Vec<u8>, i: usize, name: u64, kind: u64, flags: u64, off: u64, size: u64| {
            let o = shoff + i * ent;
            put(b, le, o, name, 4);
            put(b, le, o + 4, kind, 4);
            put(b, le, o + 8, flags, w);
            put(b, le, o + 8 + 2 * w, off, w);
            put(b, le, o + 8 + 3 * w, size, w);
        };
        for (i, (_, kind, flags, size)) in secs.iter().enumerate() {
            hdr(&mut b, i + 1, name_off[i], u64::from(*kind), *flags, content[i] as u64, *size as u64);
        }
        hdr(&mut b, n - 1, strtab_name, 3, 0, strtab_off as u64, names.len() as u64);
        b
    }

    const PROGBITS: u32 = 1;
    const NOBITS: u32 = 8;
    const ALLOC_EXEC: u64 = 0x6;
    const COMPRESSED: u64 = 0x800;

    fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut h = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, 100644, data.len()).into_bytes();
        h.extend_from_slice(data);
        if !data.len().is_multiple_of(2) {
            h.push(b'\n');
        }
        h
    }

    fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = b"!<arch>\n".to_vec();
        for (n, d) in members {
            b.extend(ar_member(n, d));
        }
        b
    }

    fn deb() -> Vec<u8> {
        ar(&[("debian-binary", b"2.0\n"), ("control.tar.xz", b"\xfd7zXZ\x00control"), ("data.tar.zst", b"\x28\xb5\x2f\xfddata")])
    }

    fn cpio_newc() -> Vec<u8> {
        let mut b = b"070701".to_vec();
        b.extend_from_slice(&[b'0'; 104]);
        b.extend_from_slice(b"TRAILER!!!\0");
        b
    }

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
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest", "ole2"),
            (&font(b"wOFF", 44), "woff"),
            (&font(b"wOF2", 48), "woff2"),
            (b"%PDF-1.7\nrest", "pdf"),
            (b"%PDF-", "pdf"),
        ];
        for (bytes, name) in cases {
            assert_eq!(detect(bytes), Some(*name), "{name}");
        }
    }

    fn font(magic: &[u8], len: usize) -> Vec<u8> {
        let mut b = magic.to_vec();
        b.resize(len, 0);
        b
    }

    /// Bytes in front of the mark do not make a PDF look fully inspected; the words alone are no PDF.
    #[test]
    fn a_pdf_is_recognised_where_readers_accept_it() {
        let lines = |n: usize| [vec![b'x'; n - 1], b"\n%PDF-1.4\n".to_vec()].concat();
        for b in [
            &b"\n%PDF-1.4"[..],
            b"\xef\xbb\xbf%PDF-1.4",
            b" \0\t%PDF-2.0",
            b"junk\r%PDF-1.4",
            b"<?php evil(); ?>\n%PDF-1.4\n",
            &lines(1018),
        ] {
            assert_eq!(detect(b), Some("pdf"), "{b:?}");
        }
        for b in [
            &b"%PDF"[..],
            b"%pdf-1.4",
            b"\n%PDF-",
            b"\n%PDF-x",
            b"<?php echo '%PDF-1.4'; ?>",
            b"A PDF begins with %PDF-1.4",
            &lines(1019),
            &lines(4000),
        ] {
            assert_eq!(detect(b), None, "{b:?}");
        }
        // The outer format wins.
        let mut tar = vec![0u8; 1024];
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[512..521].copy_from_slice(b"\n%PDF-1.4");
        assert_eq!(detect(&tar), Some("tar"));
        assert_eq!(detect(b"PK\x03\x04stored\n%PDF-1.4"), Some("zip"));
    }

    #[test]
    fn plain_and_truncated_data_is_not_a_container() {
        for b in [
            &b""[..],
            b"\x1f",
            b"PK",
            b"BZh",
            b"BZh9 plain text",
            b"BZhx1AY&SY",
            b"plain text\n",
            b"\x7fELF\x02\x01\x01",
            b"Rar!\x1a\x07",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a",
            b"wOFF",
            b"wOF2 text",
            b"<?php \n__HALT_COMPILER(); ?>",
            b"{\\rtf1 text}",
        ] {
            assert_eq!(detect(b), None, "{b:?}");
        }
        let mut short_tar = vec![0u8; 260];
        short_tar[257..260].copy_from_slice(b"ust");
        assert_eq!(detect(&short_tar), None);
    }

    #[test]
    fn deb_and_rpm_packages_are_recognised() {
        assert_eq!(detect(&deb()), Some("deb"));
        // GNU-style name terminator.
        assert_eq!(detect(&ar(&[("debian-binary/", b"2.0\n"), ("data.tar.gz", b"\x1f\x8bdata")])), Some("deb"));
        // rpm lead: magic, major 3, minor 0, type 0 (binary).
        let mut rpm = b"\xed\xab\xee\xdb\x03\x00\x00\x00".to_vec();
        rpm.resize(96, 0);
        rpm.extend_from_slice(b"\x8e\xad\xe8\x01");
        assert_eq!(detect(&rpm), Some("rpm"));
    }

    /// Rule (module docs): an `ar` archive is NOT_UNPACKED even when its members are
    /// uncompressed object files, like an uncompressed tar.
    #[test]
    fn ar_archives_are_recognised_and_malformed_ones_are_not() {
        let obj = elf(true, true, &[(".text", PROGBITS, ALLOC_EXEC, 16)]);
        let static_lib = ar(&[("/", b"\0\0\0\0"), ("foo.o/", &obj)]);
        assert_eq!(detect(&static_lib), Some("ar"));
        assert_eq!(detect(&ar(&[("foo.o", b"plain")])), Some("ar"));
        let mut bad_fmag = deb();
        bad_fmag[8 + 58] = b'x';
        let mut bad_size = deb();
        bad_size[8 + 48] = b'z';
        for b in [&b"!<arch>\n"[..], &b"!<arch>\ndebian-binary   "[..], b"!<thin>\n", &bad_fmag, &bad_size, &deb()[..8 + 59]] {
            assert_eq!(detect(b), None, "{b:?}");
        }
    }

    /// Rule (module docs): ASCII cpio is NOT_UNPACKED, like tar; a text file that merely
    /// begins with the magic digits is not.
    #[test]
    fn ascii_cpio_is_recognised_with_a_well_formed_header() {
        assert_eq!(detect(&cpio_newc()), Some("cpio"));
        let mut crc = cpio_newc();
        crc[5] = b'2';
        assert_eq!(detect(&crc), Some("cpio"));
        let mut odc = b"070707".to_vec();
        odc.extend_from_slice(&[b'7'; 70]);
        assert_eq!(detect(&odc), Some("cpio"));
        let mut odc_bad = odc.clone();
        odc_bad[20] = b'8';
        for b in [&b"070701 is a number\n"[..], &cpio_newc()[..109], &odc_bad, &odc[..75]] {
            assert_eq!(detect(b), None, "{b:?}");
        }
    }

    #[test]
    fn elf_with_compressed_sections_is_recognised_in_every_class_and_byte_order() {
        for wide in [true, false] {
            for le in [true, false] {
                let tag = format!("wide={wide} le={le}");
                let flagged = elf(wide, le, &[(".text", PROGBITS, ALLOC_EXEC, 16), (".debug_info", PROGBITS, COMPRESSED, 24)]);
                assert_eq!(detect(&flagged), ELF_COMPRESSED, "SHF_COMPRESSED {tag}");
                let zdebug = elf(wide, le, &[(".text", PROGBITS, ALLOC_EXEC, 16), (".zdebug_info", PROGBITS, 0, 24)]);
                assert_eq!(detect(&zdebug), ELF_COMPRESSED, ".zdebug {tag}");
                let normal = elf(wide, le, &[(".text", PROGBITS, ALLOC_EXEC, 16), (".debug_info", PROGBITS, 0, 24)]);
                assert_eq!(detect(&normal), None, "a normal ELF stays COMPLETE {tag}");
            }
        }
    }

    #[test]
    fn elf_sections_without_content_make_no_claim() {
        assert_eq!(detect(&elf(true, true, &[(".zdebug_info", NOBITS, COMPRESSED, 0)])), None);
        assert_eq!(detect(&elf(true, true, &[(".debug_info", PROGBITS, COMPRESSED, 0)])), None);
        // Content outside the file.
        let mut b = elf(true, true, &[(".debug_info", PROGBITS, COMPRESSED, 8)]);
        let shoff = u64::from_le_bytes(b[0x28..0x30].try_into().unwrap()) as usize;
        put(&mut b, true, shoff + 64 + 24, 1 << 40, 8);
        assert_eq!(detect(&b), None);
    }

    #[test]
    fn malformed_or_truncated_elf_makes_no_claim() {
        let good = elf(true, true, &[(".text", PROGBITS, ALLOC_EXEC, 16), (".debug_info", PROGBITS, COMPRESSED, 24)]);
        assert_eq!(detect(&good), ELF_COMPRESSED);
        // Every truncation cuts the section header table (it is last): no claim, no panic.
        for n in 0..good.len() {
            assert_eq!(detect(&good[..n]), None, "prefix {n}");
        }
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            detect(&b)
        };
        assert_eq!(edit(&|b| b[4] = 3), None, "unknown class");
        assert_eq!(edit(&|b| b[5] = 0), None, "unknown byte order");
        assert_eq!(edit(&|b| put(b, true, 0x28, 0, 8)), None, "no section header table");
        assert_eq!(edit(&|b| put(b, true, 0x28, u64::MAX, 8)), None, "table offset overflows");
        assert_eq!(edit(&|b| put(b, true, 0x28, u64::MAX - 63, 8)), None, "table end overflows");
        assert_eq!(edit(&|b| put(b, true, 0x3a, 40, 2)), None, "wrong entry size");
        assert_eq!(edit(&|b| put(b, true, 0x3c, 0xfff0, 2)), None, "count beyond the file");
        // Extended numbering with an absurd count in section 0.
        assert_eq!(
            edit(&|b| {
                let shoff = u64::from_le_bytes(b[0x28..0x30].try_into().unwrap()) as usize;
                put(b, true, 0x3c, 0, 2);
                put(b, true, shoff + 32, u64::MAX, 8);
            }),
            None,
            "extended count overflows"
        );
        // A broken name table disables only the name check: SHF_COMPRESSED still counts,
        // a `.zdebug` name alone does not.
        assert_eq!(edit(&|b| put(b, true, 0x3e, 0xff00, 2)), ELF_COMPRESSED);
        let zdebug = elf(true, true, &[(".zdebug_info", PROGBITS, 0, 24)]);
        let mut b = zdebug.clone();
        put(&mut b, true, 0x3e, 0xff00, 2);
        assert_eq!(detect(&b), None);
        let mut b = zdebug;
        put(&mut b, true, 0x3e, 0xffff, 2); // SHN_XINDEX with sh_link 0: section 0 has no names
        assert_eq!(detect(&b), None);
    }

    /// Fuzz smoke (no fuzz target exists for this module): single-byte mutations of every
    /// fixture and pseudo-random bodies behind each magic never panic.
    #[test]
    fn mutated_and_random_inputs_never_panic() {
        let fixtures = [
            elf(true, true, &[(".zdebug_info", PROGBITS, COMPRESSED, 8)]),
            elf(false, false, &[(".zdebug_info", PROGBITS, COMPRESSED, 8)]),
            deb(),
            cpio_newc(),
        ];
        for f in &fixtures {
            for i in 0..f.len() {
                for v in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                    let mut b = f.clone();
                    b[i] = v;
                    let _ = detect(&b);
                }
            }
        }
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for prefix in
            [&b"%PDF"[..], b"\n%PDF-", b"wOFF", b"\x7fELF\x02\x01\x01", b"\x7fELF\x01\x02\x01", b"!<arch>\n", b"070701", b"070707"]
        {
            for _ in 0..2000 {
                let len = (next() % 600) as usize;
                let mut b = prefix.to_vec();
                b.extend((0..len).map(|_| (next() & 0xff) as u8));
                let _ = detect(&b);
            }
        }
    }
}
