// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Get the free signed rule set from GitHub and put it into use
// Implements: ADR-034, ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — download and use of the free rule set
// =============================================================================
//! `imvscan-update rules`: the free rule set that iMVScan signs and publishes on GitHub.
//!
//! The list of the releases names the newest version; the address of its archive is made here and never taken
//! from an answer. No key takes part. The connection is closed before the archive is opened, and the library
//! checks signature, integrity and version ([`imvscan::ruleset`]) before a file of it is written.

use std::fs::File;
use std::io::{Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;

use imvscan::feeds::Registry;
use imvscan::feeds::download::{self, Failure, Reply, Validators};
use imvscan::feeds::validity;
use imvscan::generation::{self, Provision};
use imvscan::platform::paths::{Paths, TrustPolicy};
use imvscan::ruleset::{self, Found, RuleSetError, Sets, Step, Trust, Version};
use imvscan::state::rules_wait::RULE_SET;
use zeroize::Zeroizing;

use crate::https::{Https, Redirects};
use crate::line::{Line, OLD_DAYS};
use crate::output::{complain, say};
use crate::{FAILED, OK, config, governed, now};

/// The releases of the project, newest first, those of the program among them.
const RELEASES: &str = "https://api.github.com/repos/itcmsgr/imvscan/releases";
const PER_PAGE: usize = 30;
/// Further pages are read until one has a rule set, but no more than this.
const PAGES: usize = 10;
const FILES: &str = "https://github.com/itcmsgr/imvscan/releases/download";
/// GitHub keeps the files of a release on these hosts. The only list of hosts that a redirect may lead to.
const HOSTS: &[&str] = &["release-assets.githubusercontent.com", "objects.githubusercontent.com"];
const MAX_LIST: u64 = 4 << 20;

pub fn run(p: &Paths) -> Result<u8, String> {
    // Without a key of the project nothing could be checked: nothing is requested.
    let trust = Trust::release().map_err(|e| e.to_string())?;
    let cfg = config(p)?.config;
    let old = || {
        let sets = Sets::with(p, &trust);
        let day = |v: Version| validity::day_number(&v.date());
        let age = in_use(p, &sets).max(sets.best_version()).and_then(day).and_then(|d| Some(validity::day_number(&now()[..10])? - d));
        match age {
            None => Some("no free rules are in use yet".into()),
            Some(n) => (n >= OLD_DAYS).then(|| format!("the free rules are {n} days old")),
        }
    };
    let turn = match Line::new(p, &cfg).turn(old) {
        Ok(t) => t,
        Err(why) => {
            complain(&format!("Postponed, nothing was requested: {why}"));
            return Ok(FAILED);
        }
    };
    let https = Https::new(&cfg.update).map(|h| h.holding(turn));
    get(p, &trust, https, cfg.limits.memory_budget_mib)
}

fn step(name: &str, result: &str) {
    say(&format!("{name:.<34} {result}"));
}

/// The command with a given key and connection.
fn get(p: &Paths, trust: &Trust, https: Result<Https, Failure>, memory_budget_mib: u64) -> Result<u8, String> {
    let _lock = lock(p)?;
    let failed = |name: &str, why: &str| {
        step(name, "FAILED");
        complain(&format!("{why}. The rules in use were not changed"));
        Ok(FAILED)
    };
    let sets = Sets::with(p, trust);
    for (f, e) in sets.refused() {
        let v = f.claimed().map_or("(version not known)".into(), |v| v.to_string());
        complain(&format!("The installed rule set {v} of {} is refused: {e}", f.origin.text()));
    }
    let checking = "Checking for updates ";
    let list = https.and_then(|h| newest(&h).map(|v| (h, v)));
    let (https, version) = match list {
        Ok((h, Ok(v))) => (h, v),
        Ok((_, Err(n))) => return failed(checking, &format!("There is no rule set among the {n} newest releases on GitHub")),
        Err(f) => return failed(checking, &reason(&f)),
    };
    step(checking, "OK");
    say(&format!("The newest published rule set is {version} of {}.", version.date()));
    let (installed, used) = (sets.best_version(), in_use(p, &sets));
    if installed >= Some(version) || used > Some(version) {
        let (what, have) = if used > installed { ("rules in use", used) } else { ("installed rules", installed) };
        say(&format!("Nothing new: the {what} have version {}.", have.map_or(String::new(), |v| v.to_string())));
        drop(https);
        // A set that an earlier run installed but could not put into use.
        return use_it(p, memory_budget_mib, false);
    }

    let downloading = "Downloading rules ";
    let archive = match archive(p, &https, version) {
        Ok(f) => f,
        Err(f) => return failed(downloading, &reason(&f)),
    };
    drop(https);
    step(downloading, "OK");

    let (signature, integrity) = ("Verifying signature ", "Verifying integrity ");
    let mut next = signature;
    let done = ruleset::install(p, trust, Some(version), archive, &mut |s| {
        let (name, then) = match s {
            Step::Signature => (signature, integrity),
            Step::Integrity => (integrity, "Installing rules "),
        };
        step(name, "OK");
        next = then;
    });
    match done {
        Ok(i) => say(&format!("Rule set {} is installed.", i.version)),
        Err(e @ RuleSetError::Program { .. }) => return failed(next, &format!("{e}. Update iMVScan first")),
        Err(e) => return failed(next, &e.to_string()),
    }
    use_it(p, memory_budget_mib, true)
}

/// Compile and activate what is installed, if that is needed.
fn use_it(p: &Paths, memory_budget_mib: u64, new: bool) -> Result<u8, String> {
    let (compiling, activating) = ("Compiling rules ", "Activating rules ");
    let reg = Registry::load(p).map_err(|e| e.0)?;
    let active = |id: &str| {
        step(activating, "OK");
        say(&format!("Generation {id} is active."));
        Ok(OK)
    };
    let cfg = config(p)?.config;
    let done = match governed(p, &cfg, Some(RULE_SET), |gate| generation::provision(p, &reg, &now(), memory_budget_mib, gate)) {
        Ok(done) => done,
        Err(e) => {
            step(compiling, "FAILED");
            complain(&e);
            return Ok(FAILED);
        }
    };
    match done {
        Ok(Provision::Compiled(o)) => {
            step(compiling, "OK");
            for n in o.notices() {
                say(&n);
            }
            active(&o.manifest.id)
        }
        Ok(Provision::Activated(id)) => active(&id),
        Ok(Provision::NotNeeded) => {
            if new {
                say("The rules in use did not change.");
            }
            // A set that is here and not used, with the reason.
            for t in generation::included::set_warnings(p, &now()) {
                complain(&t);
            }
            Ok(OK)
        }
        Ok(Provision::Withheld(l)) => {
            step(activating, "FAILED");
            complain(&generation::lost_text(&l));
            Ok(FAILED)
        }
        Err(e) => {
            step(compiling, "FAILED");
            complain(&format!("{e}. The rules in use were not changed; the next run or scan tries again"));
            Ok(FAILED)
        }
    }
}

/// One run at a time.
fn lock(p: &Paths) -> Result<OwnedFd, String> {
    let dir = &p.rule_sets;
    imvscan::platform::ensure_dir(dir, 0o750, &TrustPolicy::for_process()).map_err(|e| e.to_string())?;
    let fd = imvscan::platform::open_dir_nofollow(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "another update of the rule set is running".to_string())?;
    Ok(fd)
}

/// The version of the rules in use, also if their set is damaged or gone. Not if their key is revoked or the
/// signature is refused: such a version proves nothing and must not keep a good set away.
fn in_use(p: &Paths, sets: &Sets) -> Option<Version> {
    let id = generation::current(p).ok()??;
    let used = generation::read_manifest(p, &id).ok()?.rule_set?;
    let v = used.version()?;
    let revoked = used.signer.is_some_and(|s| sets.revoked(&s).is_some());
    let refused = |(f, e): (&Found, &RuleSetError)| f.claimed() == Some(v) && matches!(e, RuleSetError::Signature(_));
    (!revoked && !sets.refused().any(refused)).then_some(v)
}

/// The highest version on the first page that has one. The inner error: there is none among so many releases.
fn newest(https: &Https) -> Result<Result<Version, usize>, Failure> {
    let mut seen = 0;
    for page in 1..=PAGES {
        let mut list = Vec::new();
        let address = format!("{RELEASES}?per_page={PER_PAGE}&page={page}");
        match https.get(Zeroizing::new(address), Redirects::Never, &Validators::default(), &mut list, MAX_LIST)? {
            Reply::New(_) => {}
            Reply::NotModified => return Err(Failure::new("unexpected_answer")),
        }
        let (n, version) = versions(&list).ok_or_else(|| Failure::new("unexpected_answer"))?;
        seen += n;
        match version {
            Some(v) => return Ok(Ok(v)),
            None if n < PER_PAGE => break,
            None => {}
        }
    }
    Ok(Err(seen))
}

/// The number of releases of a page and the highest version of a rule set. Only the tag and the two switches
/// of a release are read.
fn versions(list: &[u8]) -> Option<(usize, Option<Version>)> {
    let v: serde_json::Value = serde_json::from_slice(list).ok()?;
    let published = |r: &&serde_json::Value| r["draft"] == false && r["prerelease"] == false;
    let version = |r: &serde_json::Value| Version::parse(r["tag_name"].as_str()?.strip_prefix("rules-")?);
    let all = v.as_array()?;
    Some((all.len(), all.iter().filter(published).filter_map(version).max()))
}

/// The archive in a file without a name: nothing is left behind, however this process ends.
fn archive(p: &Paths, https: &Https, v: Version) -> Result<File, Failure> {
    let stored = |_| Failure::new("not_stored");
    let name = p.rule_sets.join(format!(".download-{}", std::process::id()));
    let _ = std::fs::remove_file(&name);
    let mut f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&name).map_err(stored)?;
    std::fs::remove_file(&name).map_err(stored)?;
    let address = format!("{FILES}/rules-{v}/imvscan-rules-{v}.tar.gz");
    match https.get(Zeroizing::new(address), Redirects::Hosts(HOSTS), &Validators::default(), &mut f, ruleset::MAX_ARCHIVE)? {
        Reply::New(_) => {}
        Reply::NotModified => return Err(Failure::new("unexpected_answer")),
    }
    f.flush().and_then(|()| f.rewind()).map_err(stored)?;
    Ok(f)
}

/// The texts for providers speak of a subscription, which does not exist here.
fn reason(f: &Failure) -> String {
    let http = f.http.unwrap_or(0);
    match f.code {
        "denied" | "rate_limited" => format!("HTTP {http} - GitHub accepts no more requests from this address for now. Try again later"),
        "not_found" => format!("HTTP {http} - The file is not there. Try again later"),
        "redirect_refused" | "redirect_to_http" | "too_many_redirects" => {
            "GitHub sent us to an address that iMVScan does not know; it was not used. Look for a newer version of iMVScan".into()
        }
        "unexpected_answer" => "An answer that iMVScan does not understand. Look for a newer version of iMVScan".into(),
        _ => {
            let (text, action) = download::explain(f.code, f.http);
            action.map_or(text.clone(), |a| format!("{text}. {a}"))
        }
    }
}
