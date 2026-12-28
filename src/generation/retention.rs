// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Retention of signature copies: which generations and snapshots stay, and removal of the others
// Implements: ADR-037, ADR-040
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — retention of signature copies
// =============================================================================
//! Old copies of signatures are removed after an activation. These stay:
//!
//! * the active generation; an administrator's choice is the active one;
//! * the two generations before it, for a rollback, and the two newest after it, which wait for an
//!   activation;
//! * the snapshots that these generations came from, every newer snapshot, and the first snapshot with
//!   the same files, which says how old the data is.
//!
//! Reports, scan records and the update history are not touched. A generation that a scan is loading is
//! locked ([`in_use`]) and stays until a later run. A removal first moves the copy out of its place, so an
//! interrupted one leaves no half generation; the next run finishes it.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::FlockOperation;

use super::*;

/// How many generations before the active one stay, and how many after it.
pub const KEEP: usize = 2;

/// Keep a generation while it is read: as long as the descriptor is open, nothing removes it.
pub(super) fn in_use(dir: &Path) -> Result<OwnedFd, GenError> {
    let fd = crate::platform::open_dir_nofollow(dir).map_err(io(dir))?;
    // Only a removal holds it exclusively, and that one never touches the active generation.
    rustix::fs::flock(&fd, FlockOperation::NonBlockingLockShared).map_err(|_| GenError(format!("{} is being removed", dir.display())))?;
    Ok(fd)
}

/// The generations that stay.
fn kept(all: &[String], active: &str) -> BTreeSet<String> {
    let before = all.iter().filter(|g| g.as_str() < active).rev().take(KEEP);
    let after = all.iter().filter(|g| g.as_str() > active).rev().take(KEEP);
    before.chain(after).cloned().chain([active.to_string()]).collect()
}

/// What a run removed, and what it could not remove.
#[derive(Debug, Clone, Default)]
pub struct Removed {
    generations: Vec<String>,
    imports: usize,
    problems: Vec<String>,
}

impl Removed {
    /// One line about what is gone.
    pub fn text(&self) -> Option<String> {
        let mut v = Vec::new();
        if !self.generations.is_empty() {
            v.push(format!("generation {}", self.generations.join(", ")));
        }
        if self.imports > 0 {
            v.push(format!("{} earlier import{}", self.imports, if self.imports == 1 { "" } else { "s" }));
        }
        (!v.is_empty()).then(|| format!("removed old copies of signatures: {}", v.join("; ")))
    }
    pub fn problem_text(&self) -> Option<String> {
        (!self.problems.is_empty()).then(|| format!("old copies of signatures could not be removed: {}", self.problems.join("; ")))
    }
}

/// Remove what is not needed any more. The caller holds the lock. What could not be removed is no reason
/// to undo the activation, and the next run tries again.
pub(super) fn apply(paths: &Paths) -> Removed {
    let mut r = Removed::default();
    if let Err(e) = generations(paths, &mut r).and_then(|()| snapshots(paths, &mut r)) {
        r.problems.push(e.0);
    }
    r
}

fn generations(paths: &Paths, r: &mut Removed) -> Result<(), GenError> {
    let Some(active) = current(paths)? else { return Ok(()) };
    let all = list(paths)?;
    let keep = kept(&all, &active);
    let (gens, staging) = (app_dir(&gens_dir(paths))?, app_dir(&staging_dir(paths))?);
    // What an interrupted removal left.
    for e in std::fs::read_dir(staging.path()).into_iter().flatten().flatten() {
        remove_tree(&staging, &e.file_name())?;
    }
    for id in all.iter().filter(|g| !keep.contains(*g)) {
        remove_unless_used(&gens, &staging, id, r, false)?;
    }
    Ok(())
}

/// Remove every local copy of the data of one provider that is not in use any more: its imports and the
/// generations that contain it. The active generation must not contain it.
pub fn remove_provider(paths: &Paths, provider: &str) -> Result<Removed, GenError> {
    let _lock = lock(paths)?;
    let mut r = Removed::default();
    let has = |id: &str| Ok::<bool, GenError>(read_manifest(paths, id)?.snapshot_of(provider).is_some());
    let active = current(paths)?;
    if active.as_deref().map(has).transpose()? == Some(true) {
        return Err(GenError(format!("the active rules contain the data of {provider}")));
    }
    let (gens, staging) = (app_dir(&gens_dir(paths))?, app_dir(&staging_dir(paths))?);
    for id in list(paths)? {
        if has(&id)? {
            remove_unless_used(&gens, &staging, &id, &mut r, true)?;
        }
    }
    for id in feeds::snapshots(paths, provider).map_err(|e| GenError(e.0))? {
        match feeds::remove_snapshot(paths, provider, &id) {
            Ok(()) => r.imports += 1,
            Err(e) => r.problems.push(format!("snapshot {id} of {provider}: {e}")),
        }
    }
    if r.problems.is_empty() {
        let dir = paths.feeds_state.join(provider);
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&dir)(e)),
            _ => {}
        }
    }
    Ok(r)
}

fn remove_unless_used(
    gens: &crate::platform::AppDir,
    staging: &crate::platform::AppDir,
    id: &str,
    r: &mut Removed,
    wanted: bool,
) -> Result<(), GenError> {
    let dir = gens.path().join(id);
    let fd = crate::platform::open_dir_nofollow(&dir).map_err(io(&dir))?;
    if rustix::fs::flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive).is_err() {
        // A scan is reading it. Retention comes back; the administrator has to be told.
        if wanted {
            r.problems.push(format!("generation {id} is in use by a scan; run the command again later"));
        }
        return Ok(());
    }
    match remove(gens, id, staging, id) {
        Ok(()) => r.generations.push(id.to_string()),
        Err(e) => r.problems.push(format!("generation {id}: {e}")),
    }
    Ok(())
}

/// Move a read-only tree out of its place and remove it.
fn remove(from: &crate::platform::AppDir, name: &str, to: &crate::platform::AppDir, as_name: &str) -> Result<(), GenError> {
    crate::platform::set_tree_mode(from, OsStr::new(name), 0o750, None).map_err(|e| GenError(e.to_string()))?;
    let (a, b) = (from.path().join(name), to.path().join(as_name));
    std::fs::rename(&a, &b).map_err(io(&a))?;
    fsync_dir(from.path())?;
    fault_point("retention_moved");
    std::fs::remove_dir_all(&b).map_err(io(&b))
}

fn snapshots(paths: &Paths, r: &mut Removed) -> Result<(), GenError> {
    let feed = |e: feeds::FeedError| GenError(e.0);
    let mut used: BTreeSet<(String, String)> = BTreeSet::new();
    for id in list(paths)? {
        // Without a readable manifest nobody can say which snapshots it needs.
        used.extend(read_manifest(paths, &id)?.sources.into_iter().filter_map(|s| Some((s.provider, s.snapshot?))));
    }
    for provider in used.iter().map(|u| u.0.clone()).collect::<BTreeSet<_>>() {
        let all = feeds::snapshots(paths, &provider).map_err(feed)?;
        let mut keep: BTreeSet<&String> = used.iter().filter(|u| u.0 == provider).map(|u| &u.1).collect();
        let Some(newest) = keep.iter().max().map(|s| s.to_string()) else { continue };
        let first: Vec<String> = keep.iter().filter_map(|s| feeds::first_with_same_files(paths, &provider, s)).collect();
        keep.extend(&first);
        for id in all.iter().filter(|s| !keep.contains(s) && **s < newest) {
            match feeds::remove_snapshot(paths, &provider, id) {
                Ok(()) => r.imports += 1,
                Err(e) => r.problems.push(format!("snapshot {id} of {provider}: {e}")),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_active_two_before_and_two_after_stay() {
        let all: Vec<String> = (1..=8).map(|n| format!("{n:06}")).collect();
        let of = |active: &str| kept(&all, active).iter().map(|g| g.trim_start_matches('0').to_string()).collect::<Vec<_>>().join(" ");
        assert_eq!(of("000008"), "6 7 8");
        assert_eq!(of("000003"), "1 2 3 7 8");
        assert_eq!(of("000001"), "1 7 8");
    }
}
