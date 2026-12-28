// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Checksum list of PrestaShop, the renamed administration directory of a shop and its edition
// Implements: ADR-014, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — list reader, directory search and unit tests
// =============================================================================
//! What only PrestaShop has: a published checksum list in XML, and an administration directory that every
//! shop renames.
//!
//! The list comes from outside, so the reader knows no XML beyond what the publisher writes: two elements,
//! `dir` and `md5file`, in a fixed frame. A document type, an entity, a comment or any other element is
//! refused, and with it the whole list. It keeps its own stack, at most [`DEPTH_MAX`] directories deep.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::layout::valid_version;
use super::reference::{Digest, ENTRIES_MAX, Files, Hash, digest, safe};
use super::{Reader, VERSION_FILE_MAX, path, regular};
use crate::filesystem::reader::{HashWant, candidate_now};
use crate::model::FileEntry;

/// Directories inside each other in a list.
pub const DEPTH_MAX: usize = 64;
/// The administration directory in a release. The shop asks the administrator to rename it.
const ADMIN: &[u8] = b"admin";
/// Names the edition, since PrestaShop 9.
const METADATA: &str = "app/metadata.json";

/// Whether a list is the one of PrestaShop and not one of md5sum.
pub(super) fn is_list(text: &str) -> bool {
    text.starts_with('<')
}

/// One tag: its name, whether it ends an element, and its attribute.
struct Tag<'t> {
    name: &'t str,
    end: bool,
    attribute: Option<(&'t str, &'t str)>,
}

struct List<'t> {
    text: &'t str,
    rest: &'t str,
}

impl<'t> List<'t> {
    /// An error names the line, never its content.
    fn bad(&self, what: &str) -> String {
        let read = self.text.len() - self.rest.len();
        let line = self.text.as_bytes().iter().take(read).filter(|b| **b == b'\n').count() + 1;
        format!("line {line}: {what}")
    }

    fn tag(&mut self) -> Result<Tag<'t>, String> {
        self.rest = self.rest.trim_start();
        let parsed = (|| {
            let (inner, after) = self.rest.strip_prefix('<')?.split_once('>')?;
            let (end, inner) = inner.strip_prefix('/').map_or((false, inner), |i| (true, i));
            let (name, attribute) = match inner.split_once(' ') {
                None => (inner, None),
                Some((name, a)) => {
                    let (key, value) = a.strip_suffix('"')?.split_once("=\"")?;
                    // No quote, and nothing that XML would replace or read as markup.
                    (name, Some((key, value)).filter(|(_, v)| !v.contains(['"', '&', '<'])))
                }
            };
            Some((Tag { name, end, attribute }, after))
        })();
        let (tag, after) = parsed.ok_or_else(|| self.bad("not an element of a checksum list of PrestaShop, or the file is cut off"))?;
        self.rest = after;
        Ok(tag)
    }

    /// The next tag must be this one.
    fn expect(&mut self, name: &str, end: bool, attribute: Option<&str>) -> Result<Option<&'t str>, String> {
        let t = self.tag()?;
        if (t.name, t.end, t.attribute.map(|(k, _)| k)) != (name, end, attribute) {
            return Err(self.bad("another element was expected here"));
        }
        Ok(t.attribute.map(|(_, v)| v))
    }
}

/// The version and the files of a checksum list of PrestaShop.
pub(super) fn parse_list(text: &str) -> Result<(String, Files), String> {
    let mut l = List { text, rest: text };
    if let Some(declaration) = l.rest.strip_prefix("<?xml ") {
        l.rest = declaration.split_once("?>").ok_or("line 1: the first line has no end")?.1;
    }
    l.expect("checksum_list", false, None)?;
    let version = l.expect("ps_root_dir", false, Some("version"))?.filter(|v| valid_version(v));
    let version = version.ok_or_else(|| l.bad("this is not a version"))?.to_string();
    let mut files = Files::default();
    let mut directory = String::new();
    // The length of the path above each open directory.
    let mut open: Vec<usize> = Vec::new();
    loop {
        let tag = l.tag()?;
        match (tag.name, tag.end, tag.attribute) {
            ("dir", false, Some(("name", name))) => {
                if open.len() >= DEPTH_MAX {
                    return Err(l.bad(&format!("more than {DEPTH_MAX} directories inside each other")));
                }
                open.push(directory.len());
                directory.push_str(part(name).ok_or_else(|| l.bad("this name is not allowed in a list"))?);
                // The names add up, so the path is bounded here and not only at its files.
                safe(&directory).ok_or_else(|| l.bad("this path is not allowed in a list"))?;
                directory.push('/');
            }
            ("dir", true, None) => directory.truncate(open.pop().ok_or_else(|| l.bad("a directory ends that did not begin"))?),
            ("md5file", false, Some(("name", name))) => {
                let name = part(name).ok_or_else(|| l.bad("this name is not allowed in a list"))?;
                let full = format!("{directory}{name}");
                let full = safe(&full).ok_or_else(|| l.bad("this path is not allowed in a list"))?;
                let end = l.rest.find('<').unwrap_or(l.rest.len());
                let (hex, after) = l.rest.split_at(end);
                let value: Option<Digest> = digest(hex.trim()).filter(|(h, _)| *h == Hash::Md5).map(|(_, d)| d);
                let value = value.ok_or_else(|| l.bad("the checksum is not MD5"))?;
                l.rest = after;
                l.expect("md5file", true, None)?;
                if !files.insert(full.as_bytes(), value) {
                    return Err(l.bad("this path is given twice"));
                }
                if files.len() > ENTRIES_MAX {
                    return Err(format!("it has more than {ENTRIES_MAX} files"));
                }
            }
            ("ps_root_dir", true, None) if open.is_empty() => break,
            _ => return Err(l.bad("another element was expected here")),
        }
    }
    l.expect("checksum_list", true, None)?;
    if !l.rest.trim().is_empty() {
        return Err(l.bad("there is more after the end of the list"));
    }
    Ok((version, files))
}

/// One part of a path.
fn part(name: &str) -> Option<&str> {
    safe(name).filter(|n| *n == name && !n.contains('/'))
}

fn below<'p>(name: &'p [u8], dir: &[u8]) -> Option<&'p [u8]> {
    name.strip_prefix(dir).filter(|rest| rest.starts_with(b"/"))
}

/// The directory in the web root that has the files of the administration: at least half of those of the
/// release. None: there is none, so its files are missing. An error says why there is no answer; the shop is
/// then not compared, because a guess would call the files of one of them missing or additional.
/// "base": the directory of the shop with a '/'. "here": its files.
pub(super) fn admin_directory<'f>(base: &[u8], here: &[&'f FileEntry], release: &Files) -> Result<Option<&'f [u8]>, String> {
    let all = release.iter().filter(|(p, _)| below(p, ADMIN).is_some()).count();
    if all == 0 {
        return Ok(None);
    }
    let mut found: BTreeMap<&'f [u8], usize> = BTreeMap::new();
    let mut closed = None;
    for f in here {
        let name = f.path_bytes.get(base.len()..).unwrap_or_default();
        let Some(at) = name.iter().position(|c| *c == b'/') else {
            // A link or a closed directory can be the one that is looked for.
            if closed.is_none() && !regular(f) && !release.contains(name) {
                closed = Some(name);
            }
            continue;
        };
        let (top, rest) = name.split_at(at);
        let candidate = top == ADMIN || found.contains_key(top) || !release.release_has_directory(top);
        if candidate && release.contains(&[ADMIN, rest].concat()) {
            *found.entry(top).or_default() += 1;
        }
    }
    let shown = |d: &[u8]| String::from_utf8_lossy(d).into_owned();
    let mut candidates = found.into_iter().filter(|(_, n)| n * 2 >= all).map(|(d, _)| d);
    match (candidates.next(), candidates.next(), closed) {
        (Some(a), Some(b), _) => Err(format!(
            "it has {} directories with the files of the administration, among them {} and {}, and only one can be in use. \
             Move the others out of the web root, or scan again without them",
            2 + candidates.count(),
            shown(a),
            shown(b)
        )),
        (None, _, Some(c)) => {
            Err(format!("the directory of the administration was not found, and {} in the web root was not entered", shown(c)))
        }
        (one, _, _) => Ok(one),
    }
}

/// The path in the release of the object "name" in a shop whose administration directory is "admin".
/// None: the release has nothing there, because its directory "admin" is the one with the other name.
pub(super) fn in_release<'p>(name: &'p [u8], admin: Option<&[u8]>) -> Option<Cow<'p, [u8]>> {
    match admin {
        Some(d) if d != ADMIN => match below(name, d) {
            Some(rest) => Some([ADMIN, rest].concat().into()),
            None if below(name, ADMIN).is_some() => None,
            None => Some(name.into()),
        },
        _ => Some(name.into()),
    }
}

/// Give the administration directory of the release this name, or its own name back.
pub(super) fn rename_admin(release: &mut Files, admin: &[u8], back: bool) {
    if admin != ADMIN {
        let (from, to) = if back { (admin, ADMIN) } else { (ADMIN, admin) };
        release.rename_directory(from, to);
    }
}

/// Says so if the file that names the edition differs: a version can have more than one release.
pub(super) fn other_edition(root: &[u8], files: &Files, hash: Hash, reader: &mut Reader<'_>) -> Option<String> {
    let expected = files.digest(METADATA.as_bytes())?;
    let file = [root, b"/", METADATA.as_bytes()].concat();
    reader.read(candidate_now(path(&file)), VERSION_FILE_MAX, HashWant::default()).ok()?;
    if hash.digest(reader.body())? == expected {
        return None;
    }
    let json: Option<serde_json::Value> = serde_json::from_slice(reader.body()).ok();
    let field = |k: &str| json.as_ref()?.get(k)?.as_str().filter(|v| valid_version(v)).map(str::to_string);
    let edition = [field("distribution"), field("distributionVersion")].into_iter().flatten().collect::<Vec<_>>().join(" ");
    Some(format!(
        "{METADATA}, which names the edition, is not the one of the reference. Edition named by the site: {}. The same version \
         can have a list for each edition; compare with the one for the edition of the site",
        if edition.is_empty() { "none" } else { &edition }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "0123456789abcdef0123456789ABCDEF";

    fn list(inner: &str) -> Result<(String, Files), String> {
        parse_list(&format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<checksum_list>\n\t<ps_root_dir version=\"9.2.2\">\n{inner}\n</ps_root_dir>\n</checksum_list>\n"
        ))
    }
    fn file(name: &str) -> String {
        format!("<md5file name=\"{name}\">{MD5}</md5file>")
    }

    #[test]
    fn a_list_is_read_with_its_directories() {
        let inner = format!("<dir name=\"admin\">{}<dir name=\"a b\">{}</dir></dir>{}", file("x.php"), file("y>.js"), file(".env"));
        assert!(list(&inner).is_err(), "'>' in a name is not supported");
        let (version, files) = list(&inner.replace("y>", "y")).unwrap();
        let names: Vec<_> = files.iter().map(|(p, _)| String::from_utf8_lossy(p).into_owned()).collect();
        assert_eq!((version.as_str(), names.join(",")), ("9.2.2", ".env,admin/a b/y.js,admin/x.php".into()));
        assert!(list("").unwrap().1.is_empty());
    }

    #[test]
    fn everything_else_is_refused_as_a_whole() {
        let good = file("x");
        for inner in [
            "<!DOCTYPE a [<!ENTITY b \"c\">]>".to_string(),
            "<!-- x -->".into(),
            "<![CDATA[x]]>".into(),
            "<?php ?>".into(),
            "text".into(),
            "<dir>".into(),
            "</dir>".into(),
            "<dir name=\"a\">".into(),
            "<dir name=\"a\"/>".into(),
            "<dir name='a'></dir>".into(),
            "<dir name=\"a\" x=\"b\"></dir>".into(),
            "<file name=\"a\"></file>".into(),
            format!("<md5file name=\"x\">{MD5}"),
            format!("<md5file name=\"x\">{MD5}</dir>"),
            format!("<md5file name=\"x\">{}</md5file>", &MD5[1..]),
            format!("<md5file name=\"x\">{}</md5file>", "0".repeat(64)),
            "<md5file name=\"x\">&b;</md5file>".into(),
            format!("{good}{good}"),
            format!("{good}</ps_root_dir></checksum_list>"),
        ] {
            assert!(list(&inner).is_err(), "{inner}");
        }
        for name in ["", ".", "..", "a/b", "./a", "/a", "a&amp;b", "&b;", "a\u{1b}b", "a\nb"] {
            assert!(list(&file(name)).is_err(), "{name:?}");
            assert!(list(&format!("<dir name=\"{name}\"></dir>")).is_err(), "{name:?}");
        }
        for text in [
            "<!DOCTYPE checksum_list SYSTEM \"file:///etc/passwd\"><checksum_list><ps_root_dir version=\"1\"></ps_root_dir></checksum_list>",
            "<checksum_list><ps_root_dir version=\"../1\"></ps_root_dir></checksum_list>",
            "<checksum_list><ps_root_dir></ps_root_dir></checksum_list>",
            "<checksum_list><ps_root_dir version=\"1\"></ps_root_dir></checksum_list>x",
            "<checksum_list></checksum_list>",
            "<?xml version=\"1.0\"",
            "<",
        ] {
            assert!(parse_list(text).is_err(), "{text}");
        }
        let e = list(&format!("{good}\n<secret>")).unwrap_err();
        assert!(e.starts_with("line 5: ") && !e.contains("secret"), "{e}");
    }

    #[test]
    fn depth_and_length_are_bounded() {
        let nested = |n: usize, name: &str| format!("{}{}{}", format!("<dir name=\"{name}\">").repeat(n), file("x"), "</dir>".repeat(n));
        assert_eq!(list(&nested(DEPTH_MAX, "d")).unwrap().1.len(), 1);
        assert!(list(&nested(DEPTH_MAX + 1, "d")).unwrap_err().contains("64 directories"));
        assert!(list(&nested(1_000_000, "d")).is_err());
        assert!(list(&nested(60, &"d".repeat(100))).is_err(), "a path of more than 4096 bytes");
        let many: String = (0..=ENTRIES_MAX).map(|i| file(&i.to_string())).collect();
        assert!(list(&many).unwrap_err().contains("more than"));
    }

    #[test]
    fn a_path_in_the_shop_has_one_path_in_the_release() {
        let at =
            |p: &str, d: Option<&str>| in_release(p.as_bytes(), d.map(str::as_bytes)).map(|p| String::from_utf8_lossy(&p).into_owned());
        assert_eq!(at("adm1/x.php", Some("adm1")).as_deref(), Some("admin/x.php"));
        assert_eq!(at("adm12/x.php", Some("adm1")).as_deref(), Some("adm12/x.php"));
        assert_eq!(at("admin/x.php", Some("adm1")), None);
        assert_eq!(at("admin-api/x.php", Some("adm1")).as_deref(), Some("admin-api/x.php"));
        for d in [None, Some("admin")] {
            assert_eq!(at("admin/x.php", d).as_deref(), Some("admin/x.php"));
        }
    }
}
