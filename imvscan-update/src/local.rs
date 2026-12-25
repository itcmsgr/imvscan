// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Signature files that ClamAV or FreshClam of this computer already have; read only
// Implements: ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — detection of local databases
// =============================================================================
//! FreshClam is never started, and its settings are never changed. Of its configuration only the line
//! `DatabaseDirectory` is used: other lines can hold addresses with keys, so nothing else is kept or shown.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use imvscan::feeds::{ProviderStatus, download};
use imvscan::platform::paths::{Mode, Paths};
use zeroize::Zeroizing;

const DATABASES: &str = "var/lib/clamav";
const CONFIGS: [&str; 2] = ["etc/clamav/freshclam.conf", "etc/freshclam.conf"];
/// The service that reads local directories for the timer, as the packages contain it.
const SERVICE: &str = include_str!("../../packaging/files/systemd/imvscan-update-apply.service");

/// The directories that a service with this unit file does not see, or sees empty.
fn hidden(unit: &str) -> Vec<PathBuf> {
    let on = |v: &str| matches!(v.to_ascii_lowercase().as_str(), "1" | "yes" | "true" | "on");
    // Names only: nothing is created there.
    let below_root = |names: &[&str]| names.iter().map(|n| Path::new("/").join(n)).collect::<Vec<_>>();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for (k, v) in unit.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim(), v.trim())) {
        match k {
            "PrivateTmp" if on(v) || v == "disconnected" => dirs.extend(below_root(&["tmp", "var/tmp"])),
            "ProtectHome" if on(v) || v == "tmpfs" => dirs.extend(below_root(&["home", "root", "run/user"])),
            "InaccessiblePaths" | "TemporaryFileSystem" => {
                let one = |w: &str| PathBuf::from(w.trim_start_matches(['-', '+']).split(':').next().unwrap_or_default());
                dirs.extend(v.split_whitespace().map(one));
            }
            _ => {}
        }
    }
    dirs
}

/// Why the daily update cannot use the files in `dir`, if so. An update by hand sees every directory.
pub fn not_for_timer(dir: &Path) -> Option<String> {
    let hidden = hidden(SERVICE);
    let real = dir.canonicalize().ok();
    let inside = |h: &&PathBuf| dir.starts_with(h) || real.as_ref().is_some_and(|r| r.starts_with(h));
    let place = hidden.iter().find(inside)?.display();
    let all: Vec<String> = hidden.iter().map(|h| h.display().to_string()).collect();
    Some(format!(
        "The daily update (imvscan-update.timer) cannot see {}: its service does not have the {place} of this system. Updates that you \
         start by hand work. For the timer, keep the files in a directory that is not below {}, for example in /srv.",
        dir.display(),
        all.join(" or ")
    ))
}

pub struct Found {
    pub dir: PathBuf,
    /// Files of the provider that iMVScan can use, with their age in days.
    pub files: Vec<(String, Option<u64>)>,
}

fn directory_of(config: &str) -> Option<PathBuf> {
    config.lines().find_map(|l| {
        let (k, v) = l.trim().split_once([' ', '\t'])?;
        let v = v.trim().trim_matches('"');
        (k.eq_ignore_ascii_case("DatabaseDirectory") && v.starts_with('/')).then(|| PathBuf::from(v))
    })
}

/// Directories to look in, and what could not be read.
fn directories(paths: &Paths) -> (Vec<PathBuf>, Vec<String>) {
    let root = match paths.mode {
        Mode::Portable => paths.etc_feeds.ancestors().nth(3).unwrap_or(Path::new("/")),
        _ => Path::new("/"),
    };
    let (mut dirs, mut problems) = (vec![root.join(DATABASES)], Vec::new());
    for c in CONFIGS.map(|c| root.join(c)) {
        match imvscan::platform::read_regular_text(&c, false, 1 << 20).map(Zeroizing::new) {
            Ok(s) => dirs.extend(directory_of(&s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{} cannot be read: {}", c.display(), e.kind())),
        }
    }
    dirs.sort();
    dirs.dedup();
    (dirs, problems)
}

/// Where files of `st` are already.
pub fn find(paths: &Paths, st: &ProviderStatus) -> (Vec<Found>, Vec<String>) {
    let (dirs, mut problems) = directories(paths);
    let mut found = Vec::new();
    for dir in dirs {
        match in_directory(&dir, st) {
            Ok(files) if files.is_empty() => {}
            Ok(files) => found.push(Found { dir, files }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{} cannot be read: {}; no permission was changed", dir.display(), e.kind())),
        }
    }
    (found, problems)
}

/// The files of `st` in one directory.
pub fn in_directory(dir: &Path, st: &ProviderStatus) -> std::io::Result<Vec<(String, Option<u64>)>> {
    let name = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let known = |n: &str| st.selection.get(n).is_some() && download::usable(n);
    Ok(imvscan::platform::regular_entries(dir)?.iter().map(|p| (name(p), age(p))).filter(|(n, _)| known(n)).collect())
}

fn age(p: &Path) -> Option<u64> {
    let (_, st) = imvscan::platform::open_path_nofollow(p).ok()?;
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    Some(now.saturating_sub(u64::try_from(st.st_mtime).ok()?) / 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is hidden comes from the unit file. A setting that hides more, and that `hidden` does not know, fails here.
    #[test]
    fn the_unit_file_decides_which_directories_the_timer_sees() {
        let name = |d: &PathBuf| d.strip_prefix("/").unwrap().display().to_string();
        let dirs = |unit: &str| hidden(unit).iter().map(name).collect::<Vec<_>>();
        assert_eq!(dirs(SERVICE), ["tmp", "var/tmp"]);
        assert_eq!(dirs("PrivateTmp=no\nProtectHome=read-only\nProtectSystem=strict\n#PrivateTmp=yes\n"), [""; 0]);
        let more = "ProtectHome=yes\nInaccessiblePaths=-/a /b\nTemporaryFileSystem=/c:ro\n";
        assert_eq!(dirs(more), ["home", "root", "run/user", "a", "b", "c"]);
        for k in ["RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "MountImages", "ExtensionImages", "DynamicUser"] {
            let set = SERVICE.lines().any(|l| l.trim().starts_with(&format!("{k}=")));
            assert!(!set, "{k} changes what the service sees: extend hidden()");
        }
        for d in ["tmp/x", "var/tmp", "tmp"] {
            let t = not_for_timer(&Path::new("/").join(d)).unwrap();
            assert!(t.contains(d) && t.contains("imvscan-update.timer") && t.contains("by hand"), "{t}");
        }
        for d in ["/srv/x", "/tmpx", "/var/lib/clamav", "/home/u/files", "/root/files"] {
            assert_eq!(not_for_timer(Path::new(d)), None, "{d}");
        }
    }

    #[test]
    fn only_the_directory_is_taken_from_the_configuration() {
        let c = "# x\nDatabaseCustomURL https://h/INVENTED-key/a.ndb\n#DatabaseDirectory /no\nDatabaseDirectory   /srv/av\n";
        assert_eq!(directory_of(c), Some("/srv/av".into()));
        assert_eq!(directory_of("DatabaseDirectory relative\n"), None);
        assert_eq!(directory_of(""), None);
    }
}
