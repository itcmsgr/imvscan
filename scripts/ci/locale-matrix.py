#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Locale matrix: the same results in every language, regional setting and time zone; report of locale-dependent calls
# Implements: ADR-008
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="DRAFT"
# meta:privilege="unprivileged"
# meta:mutates="tmp"
#
# Assisted-by: Claude Code (Anthropic) — locale matrix with self-test
# =============================================================================
"""locale-matrix.py run --bin FILE... [--full] | static FILE... | self-test

run: the results must not depend on language, regional settings or time zone (INV-LOC-01). Locales are built with
localedef in a private directory and used through LOCPATH; nothing of the system changes. In every environment the
same commands run on the same files; exit code, results, file order, times (UTC) and text must be equal to those in
the C locale and UTC. The first run is also compared with what is expected, so that the same mistake everywhere is
not a pass. A locale that cannot be built, or is built and not active, is SKIPPED, never PASS.
Without --full: six environments, for the normal test run. With --full: every locale, zone and mixture.
static: names calls whose result can depend on the locale and that are not in REVIEWED. Report only.
Exit: 0 equal (skipped ones are named), 1 a difference, 2 not usable: no binary, or no locale but C was active.
"""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LOCALES = "en_US el_GR de_DE fr_FR es_ES pt_BR it_IT tr_TR ru_RU zh_CN zh_TW ja_JP ko_KR ar_SA hi_IN".split()
ZONES = "UTC Europe/Athens America/New_York Asia/Shanghai Asia/Tokyo Asia/Kolkata Pacific/Auckland".split()
MIXED = [{"LANG": "el_GR.UTF-8", "LC_NUMERIC": "de_DE.UTF-8", "LC_TIME": "tr_TR.UTF-8", "TZ": "Pacific/Auckland"},
         {"LANG": "C", "LC_TIME": "el_GR.UTF-8", "LC_COLLATE": "tr_TR.UTF-8", "TZ": "America/New_York"},
         {"LANG": "ja_JP.UTF-8", "LC_CTYPE": "tr_TR.UTF-8", "LC_MESSAGES": "de_DE.UTF-8", "TZ": "Asia/Kolkata"}]
QUICK = [("el_GR", "Europe/Athens"), ("tr_TR", "America/New_York"), ("de_DE", "Pacific/Auckland"), ("ja_JP", "Asia/Tokyo")]
# Greek, Turkish (dotted and dotless i) and Japanese names, and extensions in upper case.
FILES = {"αρχείο ΙıİŞ.PHP": "<?php echo 1;", "İndex.PHP": '<?php eval($_POST["a"]);', "INDEX.HTML": "<b>MATCH-THIS-TEXT</b>",
         "日本.txt": "x MATCH-THIS-TEXT", "z.txt": "plain", "ä.txt": "plain", "A.txt": "plain", "a.txt": "plain"}
EXPECT = {"İndex.PHP": "SUSPICIOUS", "INDEX.HTML": "DETECTED", "日本.txt": "DETECTED"}
# One second before and at a change of daylight saving time: Athens, New York, Auckland. The files with a result
# are the second to the fourth.
MTIMES = [1775311199, 1774745999, 1774746000, 1772953199, 1772953200, 1775311200]
UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
COMMANDS = [["report", "latest"], ["report", "latest", "--json"], ["report", "detections", "--json"], ["report", "compare"],
            ["report", "html"], ["report", "list"], ["report", "health"], ["signatures", "status", "--format", "human"],
            ["signatures", "status", "--json"], ["feeds", "list", "--format", "human"], ["feeds", "list", "--json"], ["status"],
            ["status", "--json"], ["doctor"], ["doctor", "--json"], ["stats", "--json"], ["metrics", "show"]]
PROBE = ("import locale\nlocale.setlocale(locale.LC_ALL,'')\n"
         "print(locale.nl_langinfo(locale.DAY_1),locale.localeconv()['decimal_point'],locale.setlocale(locale.LC_ALL))")


def call(argv, env):
    return subprocess.run(argv, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **env}, capture_output=True)


def build_locales(names, into):
    """The locales that can be built and are active in a process (name -> what shows it), and the others with the reason."""
    active, skipped = {}, {}
    if not shutil.which("localedef"):
        return {}, {n: "localedef is not installed" for n in names}
    for n in names:
        subprocess.run(["localedef", "-c", "-i", n, "-f", "UTF-8", os.path.join(into, n + ".UTF-8")], capture_output=True)
        if not os.path.isdir(os.path.join(into, n + ".UTF-8")):
            skipped[n] = "could not be built"
            continue
        p = call([sys.executable, "-I", "-c", PROBE], {"HOME": into, "LOCPATH": into, "LC_ALL": n + ".UTF-8"})
        out = p.stdout.decode("utf-8", "replace").strip()
        # setlocale refuses a locale that it cannot load; the name of Sunday shows that its data is in use.
        if p.returncode or not out.endswith(n + ".UTF-8") or (not n.startswith("en_") and out.startswith("Sunday")):
            skipped[n] = "built, but not active"
        else:
            active[n] = out
    return active, skipped


def now_utc(m):
    """The time of a scan as people read it, if it is right: at most ten minutes from now. A local time with the word UTC stays."""
    at = datetime.datetime.strptime(m[1], "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc)
    return "NOW UTC, took D" if abs((datetime.datetime.now(datetime.timezone.utc) - at).total_seconds()) < 600 else m[0]


def stable(text):
    """The text without what differs between two runs: UTC times, the length of the scan, scan identifiers, the age of the last scan.
    A time in another form stays and is a difference."""
    text = UTC.sub("TIME", text)
    text = re.sub(r"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}) UTC, took (?:less than 1 second|1 second|[0-9]+ seconds|[0-9]+ minutes)(?=$|\n)", now_utc, text)
    text = re.sub(r"SCAN-[0-9A-Za-z-]+", "SCAN", text)
    return re.sub(r"(completed|published) \d+ s ago", r"\1 N s ago", text)


VOLATILE = {"timing", "resources", "scan_id", "previous_scan_id", "id", "sequence", "wall_ms", "bytes_read"}
# Values of stats that grow with every scan of this test.
GROWING = {"scans", "jobs", "security_results", "file_coverage", "files", "cumulative_counters", "peak_rss_bytes_max"}


def strip(v, drop):
    if isinstance(v, dict):
        return {k: strip(x, drop) for k, x in v.items() if k not in drop and not k.endswith(("_ms", "_bytes", "_unix"))}
    if isinstance(v, list):
        return [strip(x, drop) for x in v]
    return stable(v) if isinstance(v, str) else v


def reduce(command, out):
    if command[-1] == "--json":
        return strip(json.loads(out), VOLATILE | (GROWING if command[0] == "stats" else set()))
    if command == ["metrics", "show"]:  # without times, sizes and totals of the runs
        return [x for x in out.splitlines() if not re.search(r"seconds|bytes|_total", x)]
    if command == ["report", "list"]:  # one line more for every scan
        return [re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", "TIME", stable(x)) for x in out.splitlines()[:3]]
    return [x for x in stable(out).splitlines() if not re.search(r"\bms\b|MiB|\bCPU\b", x)]


def scan_facts(raw):
    """What a scan says, in its own order; its times must be UTC."""
    d = json.loads(raw)
    for k in ("started_at", "completed_at"):
        if not UTC.fullmatch(d[k]):
            raise ValueError(f"{k} is not UTC: {d[k]}")
    files = [(f["path"].rsplit("/", 1)[1], f["verdict"], f.get("modified_at")) for f in d["files"]]
    text = [d["overview"]["headline"], [s["text"] for s in d["overview"]["statements"]]]
    return {"result": d["result"], "exit_code": d["exit_code"], "files": files, "counts": d["counts"], "overview": text}


def observe(binary, app, tree, env):
    p = call([binary, "--root", app, "scan", "--full", "--all", "--format", "json", tree], env)
    try:
        facts = scan_facts(p.stdout)
    except (ValueError, KeyError) as e:
        facts = f"no usable report: {e}"
    seen = {"scan": (p.returncode, facts, stable(p.stderr.decode("utf-8", "replace")))}
    for c in COMMANDS:
        p = call([binary, "--root", app] + c, env)
        try:
            out = reduce(c, p.stdout.decode("utf-8", "replace"))
        except ValueError as e:
            out = f"no JSON: {e}"
        seen[" ".join(c)] = (p.returncode, out, stable(p.stderr.decode("utf-8", "replace")))
    return seen


def wrong(first):
    """What is not as expected in the environment that all others are compared with."""
    code, facts, _ = first["scan"]
    if not isinstance(facts, dict):
        return [facts]
    bad = [f"scan: {code} {facts['result']}"] if (code, facts["result"]) != (1, "DETECTED") else []
    got = {n: v for n, v, _ in facts["files"]}
    bad += [f"{n}: {got.get(n)}" for n in FILES if got.get(n) != EXPECT.get(n, "NO_MATCH")]
    times = {n: t for n, _, t in facts["files"] if n in EXPECT}
    return bad + [f"modification time of {n}: {t}" for n, t in times.items() if not UTC.fullmatch(t or "")]


def environments(full, active):
    if not full:
        e = [{"LC_ALL": f"{n}.UTF-8", "LANG": f"{n}.UTF-8", "TZ": z} for n, z in QUICK if n in active]
        return e + [{"LC_ALL": "C.UTF-8", "TZ": "Asia/Kolkata"}] + [m for m in MIXED[:1] if usable(m, active)]
    names = ["C", "C.UTF-8"] + [f"{n}.UTF-8" for n in LOCALES if n in active]
    return [{"LC_ALL": n, "LANG": n, "TZ": z} for n in names for z in ZONES] + [m for m in MIXED if usable(m, active)]


def usable(mix, active):
    return all(v == "C" or k == "TZ" or v.split(".")[0] in active for k, v in mix.items())


def run(binaries, full):
    no_zone = [z for z in ZONES if not os.path.exists("/usr/share/zoneinfo/" + z)]
    work = tempfile.mkdtemp(prefix="imvscan-locale-")
    try:
        loc = os.path.join(work, "locales")
        os.mkdir(loc)
        active, skipped = build_locales(LOCALES if full else [n for n, _ in QUICK], loc)
        for n, why in sorted(skipped.items()):
            print(f"SKIPPED {n}: {why}")
        for z in no_zone:
            print(f"SKIPPED zone {z}: no time zone data")
        for n, shows in active.items():
            print(f"active {n}: {shows}")
        if not active:
            print("locale-matrix: NOT USABLE: no locale but C is active, nothing is proved")
            return 2
        bad = runs = 0
        for binary in binaries:
            with open(binary, "rb") as fh:
                kind = "dynamic" if b"/ld-linux" in fh.read(65536) else "static"
            b, n = one(os.path.abspath(binary), work, loc, [e for e in environments(full, active) if e["TZ"] not in no_zone])
            print(f"{'FAIL' if b else 'PASS'} {kind} binary {binary}: {n} environments, {b} problem(s)")
            bad, runs = bad + b, runs + n
        print(f"locale-matrix: {'FAIL' if bad else 'PASS'} ({runs} runs, {bad} problem(s), {len(skipped)} locale(s) and "
              f"{len(no_zone)} zone(s) skipped)")
        return 1 if bad else 0
    finally:
        for d, _, _ in os.walk(work):  # an active rule generation is read-only
            os.chmod(d, 0o700)
        shutil.rmtree(work)


def one(binary, work, loc, envs):
    d = tempfile.mkdtemp(dir=work)
    app, tree = os.path.join(d, "app"), os.path.join(d, "tree")
    os.makedirs(os.path.join(app, "etc/imvscan/rules.d"))
    os.mkdir(tree)
    with open(os.path.join(app, "etc/imvscan/rules.d/local.ndb"), "w", encoding="ascii") as fh:
        fh.write("Test.Locale:0:*:" + b"MATCH-THIS-TEXT".hex() + "\n")
    for i, (n, t) in enumerate(FILES.items()):
        p = os.path.join(tree, n)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(t)
        os.utime(p, (MTIMES[i % len(MTIMES)],) * 2)
    env = {"HOME": d, "LOCPATH": loc}
    start = {**env, "LC_ALL": "C", "TZ": "UTC"}
    if call([binary, "--root", app, "signatures", "compile"], start).returncode:
        print(f"DIFF {binary}: the rules do not compile")
        return 1, 0
    # Two scans first: from then on each scan is compared with an equal one.
    for _ in range(2):
        observe(binary, app, tree, start)
    first, again = observe(binary, app, tree, start), observe(binary, app, tree, start)
    problems = [f"not as expected in the C locale: {w}" for w in wrong(first)]
    problems += [f"{k} differs between two equal runs:\n  {first[k]}\n  {again[k]}" for k in first if first[k] != again[k]]
    for e in envs:
        got = observe(binary, app, tree, {**env, **e})
        diff = [k for k in first if got[k] != first[k]]
        if diff:
            name = " ".join(f"{k}={v}" for k, v in e.items())
            problems.append(f"{name}: {', '.join(diff)}\n  {first[diff[0]]}\n  {got[diff[0]]}")
    for p in problems:
        print("DIFF " + p)
    return len(problems), len(envs)


# (file, line) that was looked at: its result does not depend on the locale, or it is only shown.
REVIEWED = {
    ("packaging/tests/lab/inside.sh", 'boot=$(date -d "$(uptime -s)" +%s)'),  # local time in, seconds since 1970 out, same zone
    ("scripts/ci/no-leftovers.sh", 'left=$(ls -A "$T")'),  # only: empty or not
    ("scripts/release/owner-signoff.sh",  # only: removes repeated lines
     "others=$(git log --format='%an <%ae>' \"$BASE..$BRANCH\" | sort -u | grep -vxF \"$ID\" || true)"),
}
RUST = re.compile(r"\b(?:setlocale|localtime\w*|strftime\(|strcoll|Local::now|now_local|toupper|tolower)\b")
SHELL = re.compile(r"(?:^|[|;&(\s])(?:(sort|join|comm|date|ls)(?=\s|$)|(tr)\s[^|;]*[a-zA-Z]-[a-zA-Z])")


def static(files):
    found = []
    for f in files:
        with open(f, encoding="utf-8") as fh:
            text = fh.read()
        shell = f.endswith(".sh")
        # A script that sets LC_ALL for itself does not depend on the caller; a date must still name its zone.
        fixed = re.search(r"^\s*(?:export )?LC_ALL=C\b", text, re.M)
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            m = (SHELL if shell else RUST).search(s)
            if not m or s.startswith(("#", "//")) or (f, s) in REVIEWED or "LC_ALL=C" in s:
                continue
            if shell and (re.search(r"date\s+(-u|\+%s)", s) if m.group(1) == "date" else fixed):
                continue
            found.append(f"{f}:{i}: {s[:120]}")
    print("\n".join(found + [f"locale-static: {len(found)} call(s) to look at (report only)"]))
    return 0


def self_test():
    """A difference in each observed property is seen, and a local time is refused."""
    report = {"started_at": "2026-12-23T19:00:00.000Z", "completed_at": "2026-12-23T19:00:01.000Z", "result": "DETECTED", "exit_code": 1,
              "counts": {}, "overview": {"headline": "h", "statements": []},
              "files": [{"path": "/t/" + n, "verdict": EXPECT.get(n, "NO_MATCH"), "modified_at": "2026-03-29T00:59:59.000Z"} for n in FILES]}

    def facts(change):
        d = json.loads(json.dumps(report))
        change(d)
        return scan_facts(json.dumps(d))
    good = facts(lambda d: None)
    now = datetime.datetime.now(datetime.timezone.utc)

    def took(minutes, form="%Y-%m-%d %H:%M", text="took 1 second"):
        return reduce(["report", "latest"], f"  Time : {(now + datetime.timedelta(minutes=minutes)).strftime(form)} UTC, {text}\n")
    cases = {"the next minute, one second more": took(0) == took(-1, text="took less than 1 second"),
             "local time called UTC": took(0) != took(120),
             "local form of the date": took(0) != took(0, form="%d.%m.%Y %H:%M"),
             "translated length": took(0) != took(0, text="took 1 secondo"),
             "good": not wrong({"scan": (1, good, "")}),
             "verdict": wrong({"scan": (1, facts(lambda d: d["files"][1].update(verdict="NO_MATCH")), "")}),
             "exit code": wrong({"scan": (0, good, "")}),
             "local file time": wrong({"scan": (1, facts(lambda d: d["files"][1].update(modified_at="29.03.2026 02:59")), "")}),
             "order": facts(lambda d: d["files"].reverse()) != good,
             "decimal comma": reduce(["status"], "1,5") != reduce(["status"], "1.5"),
             "local time stays visible": stable("2026-12-23T21:00:00+02:00") != stable("2026-12-23T19:00:00Z")}
    try:
        facts(lambda d: d.update(started_at="2026-12-23T21:00:00+02:00"))
        cases["local scan time"] = False
    except ValueError:
        cases["local scan time"] = True
    bad = [k for k, ok in cases.items() if not ok]
    print("locale-matrix self-test: " + ("FAIL: " + ", ".join(bad) if bad else f"OK ({len(cases)} cases)"))
    return 1 if bad else 0


def main(a):
    if a == ["self-test"]:
        return self_test()
    if a[:1] == ["static"] and len(a) > 1:
        return static(a[1:])
    rest = [x for x in a[1:] if x != "--full"]
    bins = rest[1::2]
    if a[:1] != ["run"] or not bins or len(rest) % 2 or set(rest[::2]) != {"--bin"} or not all(os.access(b, os.X_OK) for b in bins):
        print(__doc__, file=sys.stderr)
        return 2
    return run(bins, "--full" in a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
