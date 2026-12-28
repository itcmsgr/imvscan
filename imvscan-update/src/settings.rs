// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Changes to the settings of a provider: single values, everything else stays
// Implements: ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — editing of provider settings
// =============================================================================
//! Only the named values change; comments and other settings stay as they are. The new text is read back
//! before it replaces the file: if it does not say what was meant, nothing is written.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use imvscan::feeds::AdminFeed;
use imvscan::platform::paths::Paths;

/// Section, key and value in TOML.
pub type Change = (&'static str, &'static str, String);

pub fn text(s: &str) -> String {
    // Anything else that would need an escape is found when the text is read back.
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn list(v: &[String]) -> String {
    format!("[{}\n]", v.iter().map(|s| format!("\n  {},", text(s))).collect::<String>())
}

pub fn file(paths: &Paths, provider: &str) -> PathBuf {
    paths.etc_feeds.join(format!("{provider}.toml"))
}

/// The name in `[name]`, if the line begins a section.
fn section(line: &str) -> Option<&str> {
    let s = line.trim().strip_prefix('[')?.split(']').next()?.trim();
    (!s.is_empty() && !s.contains(['"', '\'', ',', '['])).then_some(s)
}

fn key(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

/// `old` with one value set.
fn set(old: &str, (sec, name, value): &Change) -> String {
    let lines: Vec<&str> = old.lines().collect();
    let new = format!("{name} = {value}");
    let Some(start) = lines.iter().position(|l| section(l) == Some(sec)) else {
        let gap = if old.is_empty() { "" } else { "\n" };
        return format!("{}{gap}[{sec}]\n{new}\n", lines.iter().map(|l| format!("{l}\n")).collect::<String>());
    };
    let end = (start + 1..lines.len()).find(|i| section(lines[*i]).is_some()).unwrap_or(lines.len());
    let mut out: Vec<&str> = lines[..=start].to_vec();
    match (start + 1..end).find(|i| key(lines[*i]) == Some(name)) {
        Some(at) => {
            // A list can go over several lines.
            let last = if lines[at].contains('[') { (at..end).find(|i| lines[*i].contains(']')).unwrap_or(at) } else { at };
            out.extend(&lines[start + 1..at]);
            out.push(&new);
            out.extend(&lines[last + 1..]);
        }
        None => {
            out.push(&new);
            out.extend(&lines[start + 1..]);
        }
    }
    out.join("\n") + "\n"
}

/// The text of the settings; none: there is no file yet.
pub fn before(paths: &Paths, provider: &str) -> Result<Option<String>, String> {
    let f = file(paths, provider);
    match imvscan::platform::read_regular_text(&f, false, 1 << 20) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", f.display())),
    }
}

/// `old` without one value.
fn unset(old: &str, (sec, name): (&str, &str)) -> String {
    let lines: Vec<&str> = old.lines().collect();
    let Some(start) = lines.iter().position(|l| section(l) == Some(sec)) else { return old.into() };
    let end = (start + 1..lines.len()).find(|i| section(lines[*i]).is_some()).unwrap_or(lines.len());
    let Some(at) = (start + 1..end).find(|i| key(lines[*i]) == Some(name)) else { return old.into() };
    lines.iter().enumerate().filter(|(i, _)| *i != at).map(|(_, l)| format!("{l}\n")).collect()
}

/// The file after `changes` and without `removed`, not written yet. A removed value is one line.
pub fn plan(paths: &Paths, provider: &str, changes: &[Change], removed: &[(&'static str, &'static str)]) -> Result<String, String> {
    let f = file(paths, provider);
    let old = before(paths, provider)?.unwrap_or_default();
    let parse = |s: &str| toml::from_str::<toml::Table>(s).map_err(|e| format!("{}: {}", f.display(), e.message()));
    let mut want = parse(&old)?;
    for (sec, name, value) in changes {
        let v = parse(&format!("v = {value}"))?.remove("v").ok_or("no value")?;
        let t = want.entry(*sec).or_insert_with(|| toml::Value::Table(toml::Table::new()));
        t.as_table_mut().ok_or_else(|| format!("{}: {sec} is not a section", f.display()))?.insert((*name).to_string(), v);
    }
    for (sec, name) in removed {
        if let Some(t) = want.get_mut(*sec).and_then(toml::Value::as_table_mut) {
            t.remove(*name);
        }
    }
    let new = changes.iter().fold(old, |s, c| set(&s, c));
    let new = removed.iter().fold(new, |s, r| unset(&s, *r));
    let same = parse(&new).is_ok_and(|t| t == want) && toml::from_str::<AdminFeed>(&new).is_ok();
    if !same {
        let mut wanted: String = changes.iter().map(|(s, k, v)| format!("\n[{s}] {k} = {v}")).collect();
        wanted.extend(removed.iter().map(|(s, k)| format!("\n[{s}] without {k}")));
        return Err(format!("{} has a form that this program does not change; please set there:{wanted}", f.display()));
    }
    Ok(new)
}

pub fn write(paths: &Paths, provider: &str, text: &str) -> Result<(), String> {
    let policy = imvscan::platform::paths::TrustPolicy::for_process();
    imvscan::platform::ensure_app_dir(&paths.etc_feeds, imvscan::platform::DIR_MODE, &policy).map_err(|e| e.to_string())?;
    let f = file(paths, provider);
    let tmp = paths.etc_feeds.join(format!(".{provider}.new-{}", std::process::id()));
    let put = || -> std::io::Result<()> {
        // Every user who may scan has to read it; it holds no secret.
        let mut o = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        o.write_all(text.as_bytes())?;
        o.sync_all()?;
        std::fs::rename(&tmp, &f)
    };
    put().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {}", f.display(), e.kind())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_value_changes_and_the_rest_stays() {
        let old = "# my note\n[feed]\n# off until May\nenabled = false\nimport_dir = \"/a\"\n\n[databases]\nenabled = [\n  \"a.ndb\", # first\n  \"b.ndb\",\n]\n[exclusions]\nscope = \"global\"\n";
        let new = set(old, &("feed", "enabled", "true".into()));
        assert_eq!(new, old.replace("enabled = false", "enabled = true"));
        let new = set(&new, &("databases", "enabled", "[\"c.ndb\"]".into()));
        assert!(new.contains("[databases]\nenabled = [\"c.ndb\"]\n[exclusions]\nscope = \"global\"\n"), "{new}");
        // A value goes without the comments around it, and only from its own section.
        assert_eq!(unset(old, ("feed", "import_dir")), old.replace("import_dir = \"/a\"\n", ""));
        assert_eq!(unset(old, ("databases", "import_dir")), old);
        assert_eq!(unset(old, ("none", "import_dir")), old);
        let new = set("", &("feed", "enabled", "true".into()));
        assert_eq!(new, "[feed]\nenabled = true\n");
        let new = set(&new, &("databases", "enabled", list(&["a.ndb".into(), "b.ndb".into()])));
        assert_eq!(new, "[feed]\nenabled = true\n\n[databases]\nenabled = [\n  \"a.ndb\",\n  \"b.ndb\",\n]\n");
    }
}
