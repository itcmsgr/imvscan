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

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use imvscan::feeds::{ProviderStatus, download, ways};
use imvscan::platform::paths::{Mode, Paths};
use imvscan::signatures::Format;
use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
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
fn not_for_timer(dir: &Path) -> Option<String> {
    let real = dir.canonicalize().ok();
    let inside = |h: &PathBuf| dir.starts_with(h) || real.as_ref().is_some_and(|r| r.starts_with(h));
    let place = hidden(SERVICE).into_iter().find(inside)?;
    Some(format!(
        "The daily update (imvscan-update.timer) cannot see {}: its service does not have the {} of this system. Updates that you \
         start by hand work. For the timer, keep the files in another directory, for example in /srv.",
        dir.display(),
        place.display()
    ))
}

/// Runs `f` without the rights to pass over file permissions, as in the service, and takes them back. Rights belong to a thread:
/// other threads keep them. If `f` panics, this thread ends with fewer rights, never with more.
fn without_rights<T>(f: impl FnOnce() -> T) -> std::io::Result<T> {
    let all = capabilities(None)?;
    let mut fewer = all;
    fewer.effective.remove(CapabilitySet::DAC_OVERRIDE | CapabilitySet::DAC_READ_SEARCH);
    set_capabilities(None, fewer)?;
    let found = f();
    set_capabilities(None, all)?;
    Ok(found)
}

/// The first directory above `dir`, `dir` itself or the first wanted file in it that this thread may not read.
fn closed(dir: &Path, wanted: &dyn Fn(&str) -> bool) -> Option<PathBuf> {
    let denied = |e: &std::io::Error| e.kind() == ErrorKind::PermissionDenied;
    let mut above: Vec<&Path> = dir.ancestors().collect();
    above.reverse();
    if let Some(d) = above.windows(2).find(|w| w[1].symlink_metadata().is_err_and(|e| denied(&e))) {
        return Some(d[0].to_path_buf());
    }
    // Reading the names does not need the right to enter; opening a file does.
    match imvscan::platform::regular_entries(dir) {
        Err(e) if denied(&e) => Some(dir.to_path_buf()),
        Err(_) => None,
        Ok(files) => files
            .into_iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(wanted))
            .find(|p| std::fs::File::open(p).is_err_and(|e| denied(&e))),
    }
}

/// Why the service of the timer cannot read the files of `st` in `dir`, although root can. The kernel is asked, so access lists count too.
fn closed_to_timer(dir: &Path, st: &ProviderStatus) -> Option<String> {
    let real = dir.canonicalize().ok()?;
    let wanted = |n: &str| st.selection.get(n).is_some() && download::usable(n);
    let place = match without_rights(|| closed(&real, &wanted)) {
        Ok(p) => p?,
        Err(e) => return Some(format!("Whether the daily update can read {} could not be checked: {e}", dir.display())),
    };
    let owner = place.metadata().map_or(String::new(), |m| format!(" (owner: user {}, mode {:04o})", m.uid(), m.mode() & 0o7777));
    Some(format!(
        "The daily update (imvscan-update.timer) cannot read {}: {}{owner} is closed for its service, which has no right to pass over \
         permissions. Updates that you start by hand work. For the timer, make it readable for the group root or for all, or keep the \
         files in another directory, for example in /srv. iMVScan changes no permission.",
        dir.display(),
        place.display()
    ))
}

/// Why the daily update cannot use the files of `st` in `dir`, if so.
pub fn timer_problem(dir: &Path, st: &ProviderStatus) -> Option<String> {
    not_for_timer(dir).or_else(|| closed_to_timer(dir, st))
}

/// Files with their age in days.
pub type Aged = Vec<(String, Option<u64>)>;

/// Everything in one directory: each file belongs to a provider, or has a reason why it is not used.
pub struct Listed {
    pub dir: PathBuf,
    /// Id of a provider, and its files that iMVScan can use.
    pub usable: Vec<(String, Aged)>,
    /// A reason, and the files that it is for.
    pub others: Vec<(String, Vec<String>)>,
    /// Symbolic links: they are not followed.
    pub links: usize,
}

/// Why iMVScan does not use a file, if no provider of `all` has it as a usable one.
fn reason(file: &str, all: &[ProviderStatus]) -> String {
    let free = ["main.", "daily.", "bytecode."].iter().any(|n| file.starts_with(n));
    match (Format::detect(Path::new(file)), all.iter().find(|st| st.selection.get(file).is_some())) {
        (None, _) => "not a signature file that iMVScan knows".into(),
        (Some(Format::Container(_)), _) if free => "free databases of ClamAV; this version cannot read these containers".into(),
        (Some(Format::Container(_)), _) => "this version cannot read these containers".into(),
        (Some(_), Some(st)) if download::usable(file) => format!("{}; its settings do not permit local files", st.name),
        (Some(_), Some(st)) => format!("{}; the format is not supported", st.name),
        (Some(_), None) if download::usable(file) => "the format is supported, but no definition names the provider".into(),
        (Some(_), None) => "the format is not supported".into(),
    }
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

/// Whether files of this computer may be used for the provider.
pub fn permitted(st: &ProviderStatus) -> Result<(), String> {
    ways::allowed(&st.ways, ways::VENDOR_MANAGED).or_else(|_| ways::allowed(&st.ways, ways::LOCAL_IMPORT))
}

/// All files in the directories of ClamAV and FreshClam, by the providers in `all`. A directory without files is left out.
pub fn list(paths: &Paths, all: &[ProviderStatus]) -> (Vec<Listed>, Vec<String>) {
    let (dirs, mut problems) = directories(paths);
    let mut found = Vec::new();
    for dir in dirs {
        match listed(&dir, all) {
            Ok(l) if l.usable.is_empty() && l.others.is_empty() && l.links == 0 => {}
            Ok(l) => found.push(l),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{} cannot be read: {}; no permission was changed", dir.display(), e.kind())),
        }
    }
    (found, problems)
}

fn listed(dir: &Path, all: &[ProviderStatus]) -> std::io::Result<Listed> {
    let mut l = Listed { dir: dir.to_path_buf(), usable: Vec::new(), others: Vec::new(), links: 0 };
    for st in all.iter().filter(|st| permitted(st).is_ok()) {
        let files = in_directory(dir, st)?;
        if !files.is_empty() {
            l.usable.push((st.id.clone(), files));
        }
    }
    let mut others = std::collections::BTreeMap::<String, Vec<String>>::new();
    for p in imvscan::platform::regular_entries(dir)? {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !l.usable.iter().any(|(_, v)| v.iter().any(|f| f.0 == name)) {
            others.entry(reason(&name, all)).or_default().push(name);
        }
    }
    l.others = others.into_iter().collect();
    l.links = std::fs::read_dir(dir)?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_symlink())).count();
    Ok(l)
}

/// The files of `st` in one directory.
pub fn in_directory(dir: &Path, st: &ProviderStatus) -> std::io::Result<Aged> {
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
        let closed = "etc/imvscan/secrets.d etc/ssh etc/ssl/private etc/pki/tls/private etc/letsencrypt run/credentials run/dbus";
        let all: Vec<&str> = ["tmp", "var/tmp", "home", "root", "run/user"].into_iter().chain(closed.split_whitespace()).collect();
        assert_eq!(dirs(SERVICE), all);
        assert_eq!(dirs("PrivateTmp=no\nProtectHome=read-only\nProtectSystem=strict\n#PrivateTmp=yes\n"), [""; 0]);
        let more = "ProtectHome=yes\nInaccessiblePaths=-/a /b\nTemporaryFileSystem=/c:ro\n";
        assert_eq!(dirs(more), ["home", "root", "run/user", "a", "b", "c"]);
        for k in ["RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "MountImages", "ExtensionImages", "DynamicUser"] {
            let set = SERVICE.lines().any(|l| l.trim().starts_with(&format!("{k}=")));
            assert!(!set, "{k} changes what the service sees: extend hidden()");
        }
        for d in ["tmp/x", "var/tmp", "tmp", "home/u/files", "root/files", "etc/ssh/x"] {
            let t = not_for_timer(&Path::new("/").join(d)).unwrap();
            assert!(t.contains(d) && t.contains("imvscan-update.timer") && t.contains("by hand"), "{t}");
        }
        for d in ["/srv/x", "/tmpx", "/homes/x", "/var/lib/clamav", "/etc/sshx"] {
            assert_eq!(not_for_timer(Path::new(d)), None, "{d}");
        }
    }

    /// The rights are given up for this question only: as root and as an ordinary user, a closed place is named, and afterwards the
    /// program has the rights that it had.
    #[test]
    fn a_place_that_only_special_rights_open_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let base = crate::private_dir::PrivateDir::new("closed");
        let dir = base.join("up/files");
        std::fs::create_dir_all(&dir).unwrap();
        for f in ["wanted.ndb", "other.txt"] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let before = capabilities(None).unwrap();
        let ask = || without_rights(|| closed(&dir, &|n| n == "wanted.ndb")).unwrap();
        assert_eq!(ask(), None);
        mode(&dir.join("other.txt"), 0);
        assert_eq!(ask(), None, "a file that is not wanted does not matter");
        for closed in [dir.join("wanted.ndb"), dir.clone(), base.join("up")] {
            let was = closed.metadata().unwrap().permissions().mode();
            mode(&closed, 0);
            let found = ask();
            mode(&closed, was);
            assert_eq!(found, Some(closed));
        }
        assert_eq!(ask(), None);
        assert_eq!(capabilities(None).unwrap(), before);
    }

    #[test]
    fn only_the_directory_is_taken_from_the_configuration() {
        let c = "# x\nDatabaseCustomURL https://h/INVENTED-key/a.ndb\n#DatabaseDirectory /no\nDatabaseDirectory   /srv/av\n";
        assert_eq!(directory_of(c), Some("/srv/av".into()));
        assert_eq!(directory_of("DatabaseDirectory relative\n"), None);
        assert_eq!(directory_of(""), None);
    }
}
