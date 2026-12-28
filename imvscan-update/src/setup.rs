// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Guided setup of a provider: questions first, then all changes, then the first update
// Implements: ADR-034, ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — guided setup
// =============================================================================
//! Every answer is collected before anything changes. Whoever stops before the last question has the old state.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use clap::Args;
use imvscan::feeds::cost::{self, Cost, Costs};
use imvscan::feeds::{self, ProviderStatus, databases, download, view, ways};
use imvscan::generation::{self, update};
use imvscan::platform::paths::Paths;
use imvscan::reporting::command;

use super::output::{ask, complain, denied, root, say};
use super::trial::{self, Tested};
use super::{BUNDLED, FAILED, KeySource, NotRun, OK, Part, REFUSED, config, key, local, now, provider, registry, settings, updates};

#[derive(Args)]
pub struct SetupArgs {
    /// Provider id. Without it, the setup shows what is on this server and asks.
    provider: Option<String>,
    /// Read the files from this directory, for example that of FreshClam. It is only read.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["file", "stdin"])]
    from: Option<PathBuf>,
    /// Files to use, separated by commas. Default: those that the definition suggests.
    #[arg(long, value_name = "FILES", value_delimiter = ',')]
    databases: Vec<String>,
    #[command(flatten)]
    key: KeySource,
    /// Ask nothing. You confirm that your terms with the provider permit the use on this server.
    #[arg(long)]
    yes: bool,
    /// Only store the settings.
    #[arg(long)]
    no_update: bool,
}

fn yes(question: &str) -> bool {
    ask(&format!("{question} [y/N]")).is_some_and(|a| matches!(a.to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Before the first question: whether this user can store the settings. Nothing is created for it.
fn may_store(p: &Paths) -> Result<(), String> {
    use rustix::fs::{Access, access};
    use rustix::io::Errno;
    let there = p.etc_feeds.ancestors().find(|d| d.exists()).unwrap_or(Path::new("/"));
    access(there, Access::WRITE_OK | Access::EXEC_OK).map_err(|e| match e {
        Errno::ACCESS | Errno::PERM => {
            let sudo = if root() { "" } else { ". Run the same command with sudo" };
            format!("the setup writes to {}, and this user may not. Nothing was changed{sudo}", p.etc_feeds.display())
        }
        e => format!("the setup cannot write to {}: {e}. Nothing was changed", p.etc_feeds.display()),
    })
}

/// Files of the provider are in the rules that scans use now. What cannot be read is not claimed.
fn in_use(p: &Paths, id: &str) -> bool {
    let active = generation::current(p).ok().flatten().and_then(|g| generation::read_manifest(p, &g).ok());
    active.is_some_and(|m| m.snapshot_of(id).is_some())
}

enum Way {
    Directory(PathBuf),
    Https,
}

/// The end of the setup by an empty answer or the end of the input.
fn stopped() -> String {
    "stopped. Nothing was changed".into()
}

/// The number of a line, counted from 1; an empty answer ends the setup.
fn number(question: &str) -> Result<usize, String> {
    let answer = ask(question).filter(|a| !a.is_empty()).ok_or_else(stopped)?;
    answer.parse().map_err(|_| format!("'{answer}' is not a number of the list"))
}

/// The providers that name their files: only those can be told apart in a directory.
fn known(p: &Paths) -> Result<Vec<ProviderStatus>, String> {
    let all = registry(p)?.status(p, &now()[..10]).into_iter();
    Ok(all.filter(|st| st.acquisition_method != BUNDLED && st.selection.files().next().is_some()).collect())
}

/// What else is in the directory, and why it is not used.
fn not_used(l: &local::Listed) -> String {
    let mut out: String = l.others.iter().map(|(why, files)| format!("  {}\n      {why}\n", files.join(", "))).collect();
    if l.links > 0 {
        out += &format!("  {} symbolic links\n      they are not followed\n", l.links);
    }
    if out.is_empty() { out } else { format!("Not used:\n{out}") }
}

/// Without a provider on the command line: what is here, and which one it shall be.
fn choose(p: &Paths, a: &SetupArgs) -> Result<(String, Option<Way>), String> {
    let all = known(p)?;
    say("Setup of signature providers. Nothing changes before the last question.\n");
    if a.from.is_none() && !a.key.given() {
        let (found, problems) = local::list(p, &all);
        for x in &problems {
            complain(x);
        }
        let mut lines = Vec::new();
        for l in &found {
            say(&format!("ClamAV or FreshClam of this server has files in {}. They are only read.", l.dir.display()));
            if !l.usable.is_empty() {
                say("Can be used:");
            }
            for (id, files) in &l.usable {
                lines.push((id.clone(), l.dir.clone()));
                let name = all.iter().find(|st| st.id == *id).map_or(id.as_str(), |st| st.name.as_str());
                let newest = files.iter().filter_map(|f| f.1).min().map_or(String::new(), |d| format!(", the newest {d} days old"));
                say(&format!("  {:2}  {name}: {} files{newest}", lines.len(), files.len()));
            }
            say(&not_used(l));
        }
        if lines.is_empty() {
            say("No files of a provider were found in the directories of ClamAV and FreshClam.\n");
        } else {
            match number("Number of the provider to set up, 0 for another source, or Enter to stop:")? {
                0 => {}
                n => {
                    let (id, dir) = lines.into_iter().nth(n - 1).ok_or_else(|| format!("'{n}' is not a number of the list"))?;
                    return Ok((id, Some(Way::Directory(dir))));
                }
            }
        }
    }
    say("Providers:");
    for (n, st) in all.iter().enumerate() {
        say(&format!("  {:2}  {}", n + 1, st.name));
    }
    let n = number("Number of the provider, or Enter to stop:")?;
    let st = n.checked_sub(1).and_then(|n| all.get(n)).ok_or_else(|| format!("'{n}' is not a number of the list"))?;
    Ok((st.id.clone(), None))
}

pub fn run(p: &Paths, a: &SetupArgs) -> Result<u8, String> {
    if let Some(id) = &a.provider {
        provider(p, id)?;
    }
    may_store(p)?;
    if !a.yes && !std::io::stdin().is_terminal() {
        return Err("setup asks questions and needs a terminal; without one, use --yes".into());
    }
    let (id, picked) = match &a.provider {
        Some(id) => (id.clone(), None),
        None if a.yes => return Err("with --yes the name of the provider is needed: imvscan-update setup PROVIDER --yes".into()),
        None => choose(p, a)?,
    };
    let id = id.as_str();
    let (_, st) = provider(p, id)?;
    if st.authorization_status == "revoked" {
        return Err(format!(
            "your settings say that the authorization of {} is revoked; change {} first",
            st.name,
            settings::file(p, id).display()
        ));
    }
    say(&format!("Setup of {}. Nothing changes before the last question.\n", st.name));
    let way = match picked {
        Some(w) => w,
        None => way(p, a, &st)?,
    };
    let files = files(a, &st)?;
    let mut by_hand = false;
    if let Way::Directory(d) = &way {
        if let Some(why) = local::timer_problem(d, &st) {
            complain(&why);
            by_hand = true;
        }
        let there = local::in_directory(d, &st).map_err(|e| format!("{} cannot be read: {}", d.display(), e.kind()))?;
        let missing: Vec<&str> = files.iter().filter(|f| !there.iter().any(|t| t.0 == **f)).map(String::as_str).collect();
        if missing.len() == files.len() {
            return Err(format!("none of the selected files is in {}", d.display()));
        }
        if !missing.is_empty() {
            say(&format!("Not in {}: {}. They are used as soon as they are there.\n", d.display(), missing.join(", ")));
        }
    }
    let mut declared = Vec::new();
    let recorded = st.authorization_status == "authorized" && !st.authorization_reference.is_empty() && st.local_compilation_permitted;
    if !recorded {
        if !a.yes {
            say("\niMVScan cannot know what you agreed with the provider.");
            if !yes(&format!("Do your terms with {} permit the use of these files on this server?", st.name)) {
                say("Nothing was changed.");
                return Ok(REFUSED);
            }
        }
        let by = format!("declared by the administrator on {}", &now()[..10]);
        declared.push(("authorization", "status", settings::text("authorized")));
        declared.push(("authorization", "reference", settings::text(&by)));
        declared.push(("authorization", "local_compilation", "true".into()));
    }
    let new_key = match way {
        Way::Https if st.credential_ref.is_some() => match new_key(p, a, &st)? {
            Ok(k) => k,
            Err(code) => return Ok(code),
        },
        _ => None,
    };
    say("Measuring the selected files. Nothing is stored or activated by this.");
    let costs = cost::measure(id, &places(p, &st, &way, &files)?);
    say(&needs(&st, &costs, config(p)?.config.limits.memory_budget_mib));
    let mut removed = Vec::new();
    let mut changes: Vec<settings::Change> = vec![("feed", "enabled", "true".into()), ("databases", "enabled", settings::list(&files))];
    match &way {
        Way::Directory(d) => {
            let d = d.to_str().ok_or("the name of the directory is not text")?;
            changes.push(("feed", "import_dir", settings::text(d)));
        }
        // An earlier directory would be read instead of a download.
        Way::Https => removed.push(("feed", "import_dir")),
    }
    changes.extend(declared);
    let plan = settings::plan(p, id, &changes, &removed)?;
    let class = |f: &str| databases::class(st.selection.get(f).map(|d| d.category.as_str()));
    let other = databases::other_findings_text(files.iter().filter_map(|f| Some((f.as_str(), class(f)?))));
    say(&format!(
        "\nReady:\n  Files:    {}\n{}  From:     {}\n  Key:      {}\n  Settings: {}",
        files.join(", "),
        other.map_or(String::new(), |t| format!("            {t}\n")),
        match &way {
            Way::Directory(d) => format!("{} (only read)", d.display()),
            Way::Https => "download by iMVScan over https".into(),
        },
        match (&new_key, &way) {
            (Some(_), _) => "new",
            (None, Way::Https) if st.credential_ref.is_some() => "the stored one",
            _ => "not needed",
        },
        settings::file(p, id).display()
    ));
    if !a.yes && !yes("Store this?") {
        say("Nothing was changed.");
        return Ok(REFUSED);
    }
    // A running update must not see half of the change. The update below takes the lock again.
    let lock = download::lock(p, id).map_err(|e| format!("{}. Nothing was changed", e.0))?;
    let before = settings::before(p, id)?;
    let key_stored = new_key.is_some();
    if let Some(k) = &new_key {
        key::store(p, &st, k)?;
    }
    drop(new_key);
    if let Err(e) = settings::write(p, id, &plan) {
        if !key_stored {
            return Err(e);
        }
        complain(&format!("the key is stored, but the settings are not: {e}"));
        return Ok(FAILED);
    }
    drop(lock);
    // From here on something has changed: no failure is a refusal.
    // Files of a directory were measured already; those of a download are shown before they are used.
    let show = !a.yes && matches!(way, Way::Https);
    Ok(first_update(p, id, a, by_hand, show.then_some(before)).unwrap_or_else(|why| {
        complain(&why);
        FAILED
    }))
}

/// Keys that are tried in one setup.
const TRIES: usize = 3;

/// A new key that the provider accepted, or that could not be tested; none: the stored one stays. `Err`: the exit code after a key
/// that did not pass the test. Nothing is stored here.
fn new_key(p: &Paths, a: &SetupArgs, st: &ProviderStatus) -> Result<Result<Option<key::Key>, u8>, String> {
    let there = st.credential == "present";
    if !a.key.given() {
        if there && (a.yes || !yes("A key is stored. Enter a new one?")) {
            return Ok(Ok(None));
        }
        if a.yes {
            return Err("there is no key; give it with --key-file or --key-stdin".into());
        }
    }
    for n in 1.. {
        let k = a.key.read()?;
        let f = match trial::test(p, st, &k)? {
            Tested::Accepted => {
                say("The provider answered with a file. This does not show how long a subscription runs.\n");
                return Ok(Ok(Some(k)));
            }
            Tested::Not(why) => {
                say(&format!("The key was not tested: {why}.\n"));
                return Ok(Ok(Some(k)));
            }
            Tested::Failed(f) => f,
        };
        let (text, action) = download::explain(f.code, f.http);
        complain(&format!("{text}. {}", action.map_or(String::new(), |a| format!("{a}."))));
        // Another key helps only if this one was the reason.
        let of_key = matches!(f.code, "denied" | "web_page");
        if !of_key || a.yes || a.key.given() || n == TRIES || !yes("Try another key?") {
            say(if of_key { "The key was not accepted. Nothing was stored." } else { "The key was not tested. Nothing was stored." });
            return Ok(Err(FAILED));
        }
    }
    unreachable!("the last try returns")
}

/// What the downloaded files need, and whether they shall be used. After a "no" they are removed, and the settings are as before; a
/// provider that had none is off. False: the setup ends here.
fn wanted(p: &Paths, st: &ProviderStatus, before: Option<&str>) -> Result<bool, String> {
    let dir = download::incoming(p, &st.id);
    if !dir.is_dir() {
        return Ok(true);
    }
    // The timer must not use them while the question is open.
    let _lock = download::lock(p, &st.id).map_err(|e| format!("the settings are stored, but the new files are not in use: {}", e.0))?;
    let place = |f: String| {
        let at = dir.join(&f);
        let there = if at.is_file() { Ok(at) } else { Err("the file did not come".to_string()) };
        (f, there)
    };
    let costs = cost::measure(&st.id, &download::wanted(st).into_iter().map(place).collect::<Vec<_>>());
    say(&needs(st, &costs, config(p)?.config.limits.memory_budget_mib));
    if yes("Put these files into use?") {
        return Ok(true);
    }
    update::decline(p, st).map_err(|e| format!("the new files could not be removed: {e}"))?;
    match before {
        Some(old) => settings::write(p, &st.id, old)?,
        None => settings::write(p, &st.id, &settings::plan(p, &st.id, &[("feed", "enabled", "false".into())], &[])?)?,
    }
    let state = if before.is_some() { "Your earlier settings are back." } else { "The provider is switched off." };
    say(&format!("The new files were removed. The rules in use were not changed. {state}"));
    if st.credential_ref.is_some() {
        say(&format!("The key is stored; to remove it: {}", command("imvscan-update key remove", &st.id, "PROVIDER")));
    }
    Ok(false)
}

/// About the daily update, for an installation in which it is on, off, or not there.
fn daily(state: Option<bool>, again: &str) -> String {
    match state {
        Some(true) => "The daily update is on.".into(),
        Some(false) => format!("To switch the daily update on:\n  {TIMER}"),
        None => format!("This installation has no timer. For daily updates, let cron run this once a day:\n  {again}"),
    }
}

const TIMER: &str = "sudo systemctl enable --now imvscan-update.timer";

/// The settings are stored: get and use the files, and say what is true afterwards. `show`: the settings before, if the files are to
/// be shown before they are used.
fn first_update(p: &Paths, id: &str, a: &SetupArgs, by_hand: bool, show: Option<Option<String>>) -> Result<u8, String> {
    let no_update = a.no_update;
    let (_, st) = provider(p, id).map_err(|e| format!("the settings are stored, but cannot be used: {e}"))?;
    st.importable().map_err(|why| format!("the settings are stored, but {} cannot be used: {why}", st.name))?;
    let again = command("imvscan-update update", id, "PROVIDER");
    let (mut code, mut too_early) = (OK, false);
    if !no_update {
        let mut stopped = None;
        let mut run = |part| {
            updates(p, Some(id), false, part, &mut |_, why| match why {
                NotRun::NotRecorded(why) => stopped = Some(why),
                NotRun::TooEarly => too_early = true,
            })
            .map_err(|e| format!("the settings are stored, but the update did not run: {e}"))
        };
        code = match &show {
            None => run(Part::Both)?,
            Some(before) => {
                let got = run(Part::Download)?;
                if !wanted(p, &st, before.as_deref())? {
                    return Ok(OK);
                }
                got.max(run(Part::Apply)?)
            }
        };
        if let Some(why) = stopped {
            let sudo = if denied(&why) && !root() { "sudo " } else { "" };
            complain(&format!("The settings are stored, but the update did not run: {why}. Run: {sudo}{again}"));
            return Ok(FAILED);
        }
    }
    if code != OK {
        code = FAILED;
        complain(&format!("The settings are stored, but the update failed, see above. To try again: {again}"));
    } else if no_update {
        say(&format!("The settings of {} are stored. No update was made (--no-update). To make it: {again}", st.name));
    } else if too_early {
        say(&format!("The settings of {} are stored, but nothing was downloaded, see above. Later: {again}", st.name));
    } else if in_use(p, id) {
        say(&format!("{} is set up.", st.name));
    } else {
        say(&format!("The settings of {} are stored, but its rules are not in use yet, see above.", st.name));
    }
    if by_hand {
        say(&format!("\nThe daily update does not work with this directory, see above. To update by hand:\n  {again}"));
        return Ok(code);
    }
    let state = view::daily_update(p);
    if state == Some(false) && !a.yes && code == OK {
        say("\nThe daily update is off. It runs once a day for all providers that are set up: it gets new files, if a provider permits \
             it, checks them and puts them into use.");
        if yes("Do you want the daily update?") {
            say(&format!("iMVScan starts no other program. To switch it on, run:\n  {TIMER}"));
        } else {
            say(&format!("The daily update stays off. {}", daily(state, &again)));
        }
        return Ok(code);
    }
    say(&format!("\n{}", daily(state, &again)));
    Ok(code)
}

/// Local files first: no key and no download is needed for them.
fn way(p: &Paths, a: &SetupArgs, st: &ProviderStatus) -> Result<Way, String> {
    if let Some(d) = &a.from {
        local::permitted(st)?;
        return Ok(Way::Directory(std::path::absolute(d).map_err(|e| e.to_string())?));
    }
    let (found, problems) = local::list(p, &known(p)?);
    for x in &problems {
        complain(x);
    }
    let vendor = ways::allowed(&st.ways, ways::VENDOR_MANAGED).is_ok();
    for l in found.into_iter().filter(|_| vendor && !a.key.given()) {
        let Some((_, files)) = l.usable.iter().find(|u| u.0 == st.id) else {
            say(&format!(
                "ClamAV or FreshClam of this server has files in {}, but none of {} that iMVScan can use.",
                l.dir.display(),
                st.name
            ));
            say(&not_used(&l));
            continue;
        };
        say(&format!("ClamAV or FreshClam of this server already has files of {} in {}:", st.name, l.dir.display()));
        for (name, age) in files {
            say(&format!("  {name}{}", age.map_or(String::new(), |d| format!(", {d} days old"))));
        }
        say(&not_used(&l));
        say("iMVScan can read them there. It needs no key for this, downloads nothing, and changes nothing of ClamAV.");
        if a.yes || yes("Use these files?") {
            return Ok(Way::Directory(l.dir));
        }
    }
    if a.yes || a.key.given() {
        return download_permitted(st).map(|()| Way::Https);
    }
    source(st)
}

/// No files of FreshClam, or others are wanted. A way that is not open is shown with its reason, and no key is asked for it.
fn source(st: &ProviderStatus) -> Result<Way, String> {
    let (download, directory) = (ways::allowed(&st.ways, ways::NATIVE_HTTPS), local::permitted(st));
    let closed = |r: &Result<(), String>| r.as_ref().err().map_or(String::new(), |why| format!("\n      Not available: {why}"));
    say(&format!(
        "Where do the files come from?\n   1  Download by iMVScan with your key{}\n   2  A directory of this server{}",
        closed(&download),
        closed(&directory)
    ));
    if download.is_err() && ways::allowed(&st.ways, ways::VENDOR_MANAGED).is_ok() {
        say(&format!(
            "To use FreshClam instead:\n  1. Install it with the package manager of this system.\n  2. Add the lines that {} gives you to \
             freshclam.conf. They contain your key: keep that file private.\n  3. Run FreshClam.\n  4. Run this setup again.",
            st.name
        ));
    }
    match number("Number, or Enter to stop:")? {
        1 => download_permitted(st).map(|()| Way::Https),
        2 => {
            directory?;
            let d = ask("Directory:").filter(|d| !d.is_empty()).ok_or_else(stopped)?;
            if !d.starts_with('/') {
                return Err("the directory needs its whole path, beginning with /".into());
            }
            Ok(Way::Directory(d.into()))
        }
        n => Err(format!("'{n}' is not a number of the list")),
    }
}

fn download_permitted(st: &ProviderStatus) -> Result<(), String> {
    ways::allowed(&st.ways, ways::NATIVE_HTTPS).map_err(|why| {
        format!(
            "{} may not be downloaded by iMVScan: {why} If you have its files in a directory of this server: {} --from DIR",
            st.name,
            command("imvscan-update setup", &st.id, "PROVIDER")
        )
    })
}

fn files(a: &SetupArgs, st: &ProviderStatus) -> Result<Vec<String>, String> {
    let usable: Vec<_> = st.selection.files().filter(|(f, _)| download::usable(f)).collect();
    let on = |f: &str, default: bool| st.selection.chosen().map_or(default, |c| c.iter().any(|n| n == f));
    let suggested: Vec<String> = usable.iter().filter(|(f, d)| on(f, d.is_none_or(|d| d.default))).map(|(f, _)| f.to_string()).collect();
    let check = |v: Vec<String>| match v.iter().find(|n| !download::usable(n)) {
        Some(bad) => Err(format!("iMVScan cannot use '{bad}'")),
        None if v.is_empty() => Err("no file is selected".into()),
        None => Ok(v),
    };
    if !a.databases.is_empty() {
        return check(a.databases.clone());
    }
    if a.yes || usable.is_empty() {
        return check(suggested);
    }
    say("Files:");
    for (n, (f, d)) in usable.iter().enumerate() {
        let mark = if suggested.iter().any(|s| s == f) { "x" } else { " " };
        say(&format!("  {:2} [{mark}] {f}  {}", n + 1, d.map_or("", |d| d.about.as_str())));
    }
    let answer = ask("Numbers of the files to use, separated by spaces, or Enter for the marked ones:").ok_or_else(stopped)?;
    if answer.is_empty() {
        return check(suggested);
    }
    let one = |w: &str| {
        w.parse::<usize>()
            .ok()
            .and_then(|n| usable.get(n.checked_sub(1)?))
            .map(|(f, _)| f.to_string())
            .ok_or_else(|| format!("'{w}' is not a number of the list"))
    };
    check(answer.split([' ', ',']).filter(|w| !w.is_empty()).map(one).collect::<Result<Vec<_>, _>>()?)
}

/// Where the selected files are now. Before the first download there is nothing to measure.
fn places(p: &Paths, st: &ProviderStatus, way: &Way, files: &[String]) -> Result<Vec<cost::Wanted>, String> {
    let stored = match way {
        Way::Directory(_) => None,
        Way::Https => feeds::latest_snapshot(p, st).map_err(|e| e.0)?,
    };
    let place = |f: &String| match (way, &stored) {
        (Way::Directory(d), _) if d.join(f).try_exists().is_ok_and(|there| !there) => Err(format!("the file is not in {}", d.display())),
        (Way::Directory(d), _) => Ok(d.join(f)),
        (Way::Https, Some((dir, m))) if m.files.iter().any(|x| x.name == *f) => Ok(dir.join(f)),
        (Way::Https, _) => Err("the file has not been downloaded yet".into()),
    };
    Ok(files.iter().map(|f| (f.clone(), place(f))).collect())
}

fn size(n: u64) -> String {
    match n {
        0..1024 => format!("{n} bytes"),
        1024..1_048_576 => format!("{} KiB", n.div_ceil(1024)),
        _ => format!("{} MiB", n.div_ceil(1_048_576)),
    }
}

fn numbers(c: &Cost) -> String {
    let count = match (c.signatures, c.exclusions) {
        (0, x) if x > 0 => format!("exclusions {x}"),
        (n, _) => format!("signatures {n}, usable {}", c.usable),
    };
    let memory = c.memory_bytes.map_or("not measured, the system does not say".into(), |m| format!("at most {}", size(m)));
    format!("{count}; size {}; memory {memory}; load time {} ms", size(c.size_bytes), c.load_ms)
}

/// What the administrator is told before the last question.
fn needs(st: &ProviderStatus, c: &Costs, budget_mib: u64) -> String {
    let result = |r: &Result<Cost, String>| r.as_ref().map_or_else(|why| format!("not measured: {why}"), numbers);
    let mut out = String::from("\nWhat the selected files need:\n");
    for (f, r) in &c.files {
        out += &format!("  {f}\n      {}\n", result(r));
    }
    let measured = c.files.iter().filter(|f| f.1.is_ok()).count();
    if let Some(r) = &c.together {
        out += &format!("  The {measured} measured files together\n      {}\n", result(r));
    }
    if measured > 0 {
        out +=
            "  Measured on this server just now, without the rules that are in use already. The memory is an upper limit while loading.\n";
    }
    if measured < c.files.len() {
        out += &format!(
            "  After the first update, {} shows the signatures of every file.\n",
            command("imvscan feeds status", &st.id, "PROVIDER")
        );
    }
    let last = c.together.as_ref().or(c.files.iter().map(|f| &f.1).find(|r| r.is_ok()));
    let memory = last.and_then(|r| r.as_ref().ok()?.memory_bytes);
    if let Some(m) = memory.filter(|m| budget_mib > 0 && *m > budget_mib.saturating_mul(1_048_576)) {
        out += &format!(
            "  Your limit limits.memory_budget_mib is {budget_mib} MiB. These files can need {}: their rules may be refused.\n",
            size(m)
        );
    }
    let others = |usable: bool| {
        let v: Vec<&str> =
            st.selection.files().map(|(f, _)| f).filter(|f| download::usable(f) == usable && !c.files.iter().any(|x| x.0 == *f)).collect();
        (!v.is_empty()).then(|| v.join(", "))
    };
    if let Some(v) = others(true) {
        out += &format!("Not selected: {v}\n");
    }
    if let Some(v) = others(false) {
        out += &format!("Not supported by iMVScan: {v}\n");
    }
    out.trim_end().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_advice_for_the_daily_update_fits_the_installation() {
        let (on, off, none) = (daily(Some(true), "AGAIN"), daily(Some(false), "AGAIN"), daily(None, "AGAIN"));
        assert!(!on.contains("systemctl") && !on.contains("AGAIN"), "{on}");
        assert!(off.contains("systemctl enable --now imvscan-update.timer") && !off.contains("AGAIN"), "{off}");
        assert!(!none.contains("systemctl") && none.contains("AGAIN"), "{none}");
    }
}
