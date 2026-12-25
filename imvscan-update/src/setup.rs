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
use std::path::PathBuf;

use clap::Args;
use imvscan::feeds::cost::{self, Cost, Costs};
use imvscan::feeds::{self, ProviderStatus, databases, download, ways};
use imvscan::platform::paths::Paths;
use imvscan::reporting::command;

use super::output::{ask, complain, denied, root, say};
use super::{KeySource, OK, Part, REFUSED, config, key, local, now, provider, settings, updates};

#[derive(Args)]
pub struct SetupArgs {
    /// Provider id.
    provider: String,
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

enum Way {
    Directory(PathBuf),
    Https,
}

pub fn run(p: &Paths, a: &SetupArgs) -> Result<u8, String> {
    let id = a.provider.as_str();
    let (_, st) = provider(p, id)?;
    if !a.yes && !std::io::stdin().is_terminal() {
        return Err("setup asks questions and needs a terminal; without one, use --yes".into());
    }
    if st.authorization_status == "revoked" {
        return Err(format!(
            "your settings say that the authorization of {} is revoked; change {} first",
            st.name,
            settings::file(p, id).display()
        ));
    }
    say(&format!("Setup of {}. Nothing changes before the last question.\n", st.name));
    let way = way(p, a, &st)?;
    let files = files(a, &st)?;
    let mut by_hand = false;
    if let Way::Directory(d) = &way {
        if let Some(why) = local::not_for_timer(d) {
            complain(&format!("{why}\n"));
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
    say("Measuring the selected files. Nothing is stored or activated by this.");
    let costs = cost::measure(id, &places(p, &st, &way, &files)?);
    say(&needs(&st, &costs, config(p)?.config.limits.memory_budget_mib));
    let new_key = match way {
        Way::Https if a.key.given() => Some(a.key.read()?),
        Way::Https if st.credential_ref.is_some() && st.credential != "present" => {
            if a.yes {
                return Err("there is no key; give it with --key-file or --key-stdin".into());
            }
            Some(a.key.read()?)
        }
        _ => None,
    };
    let mut changes: Vec<settings::Change> = vec![("feed", "enabled", "true".into()), ("databases", "enabled", settings::list(&files))];
    match &way {
        Way::Directory(d) => {
            let d = d.to_str().ok_or("the name of the directory is not text")?;
            changes.push(("feed", "import_dir", settings::text(d)));
        }
        Way::Https if st.import_dir.is_some() => {
            return Err(format!(
                "your settings read a local directory; remove import_dir from {} to download instead",
                settings::file(p, id).display()
            ));
        }
        Way::Https => {}
    }
    let recorded = st.authorization_status == "authorized" && !st.authorization_reference.is_empty() && st.local_compilation_permitted;
    if !recorded {
        if !a.yes {
            say("iMVScan cannot know what you agreed with the provider.");
            if !yes(&format!("Do your terms with {} permit the use of these files on this server?", st.name)) {
                say("Nothing was changed.");
                return Ok(REFUSED);
            }
        }
        let by = format!("declared by the administrator on {}", &now()[..10]);
        changes.push(("authorization", "status", settings::text("authorized")));
        changes.push(("authorization", "reference", settings::text(&by)));
        changes.push(("authorization", "local_compilation", "true".into()));
    }
    let plan = settings::plan(p, id, &changes)?;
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
    if let Some(k) = &new_key {
        key::store(p, &st, k)?;
    }
    drop(new_key);
    settings::write(p, id, &plan)?;
    let (_, st) = provider(p, id)?;
    st.importable().map_err(|why| format!("the settings are stored, but {} cannot be used: {why}", st.name))?;
    let again = command("imvscan-update update", id, "PROVIDER");
    let mut code = OK;
    if !a.no_update {
        let mut stopped = None;
        code = updates(p, Some(id), false, Part::Both, &mut |_, why| stopped = Some(why))
            .map_err(|e| format!("the settings are stored, but the update did not run: {e}"))?;
        if let Some(why) = stopped {
            let sudo = if denied(&why) && !root() { "sudo " } else { "" };
            complain(&format!("The settings are stored, but the update did not run: {why}. Run: {sudo}{again}"));
            return Ok(code);
        }
    }
    if code == OK {
        say(&format!("{} is set up.", st.name));
    } else {
        complain(&format!("The settings are stored, but the update failed, see above. To try again: {again}"));
    }
    if by_hand {
        say(&format!("\nThe daily update does not work with this directory, see above. To update by hand:\n  {again}"));
    } else {
        say("\nFor daily updates (off until you switch them on):\n  systemctl enable --now imvscan-update.timer");
    }
    Ok(code)
}

/// Local files first: no key and no download is needed for them.
fn way(p: &Paths, a: &SetupArgs, st: &ProviderStatus) -> Result<Way, String> {
    if let Some(d) = &a.from {
        ways::allowed(&st.ways, ways::VENDOR_MANAGED).or_else(|_| ways::allowed(&st.ways, ways::LOCAL_IMPORT))?;
        return Ok(Way::Directory(std::path::absolute(d).map_err(|e| e.to_string())?));
    }
    let (found, problems) = local::find(p, st);
    for x in &problems {
        complain(x);
    }
    let vendor = ways::allowed(&st.ways, ways::VENDOR_MANAGED).is_ok();
    for f in found.into_iter().filter(|_| vendor && !a.key.given()) {
        say(&format!("ClamAV or FreshClam of this server already has files of {} in {}:", st.name, f.dir.display()));
        for (name, age) in &f.files {
            say(&format!("  {name}{}", age.map_or(String::new(), |d| format!(", {d} days old"))));
        }
        say("iMVScan can read them there. It needs no key for this, downloads nothing, and changes nothing of ClamAV.");
        if a.yes || yes("Use these files?") {
            return Ok(Way::Directory(f.dir));
        }
    }
    download_permitted(st).map(|()| Way::Https)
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
    let answer = ask("Numbers of the files to use, separated by spaces, or Enter for the marked ones:").ok_or("stopped")?;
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
