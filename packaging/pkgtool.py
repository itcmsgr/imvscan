#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Packaging generator: manifest rules and self-test, staged trees, DEB control data, RPM spec, scripts, inventory
# Implements: ADR-018, ADR-025
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — manifest validation and package generators
# Assisted-by: Claude Code (Anthropic) — CycloneDX SBOM from the cargo-resolved graph, check and self-test
# Assisted-by: Claude Code (Anthropic) — dropped-file lifecycle-test payload
# Assisted-by: Claude Code (Anthropic) — RPM %posttrans scriptlet
# =============================================================================
"""Packaging generator: packaging/manifest.toml -> staged trees, DEB control data, RPM spec,
maintainer scripts, purge-data helper and the expected inventory.

  pkgtool.py validate                          manifest rules (exit 1 on a violation)
  pkgtool.py self-test                         every validate rule must reject a mutated manifest
  pkgtool.py stage   --target T --out DIR --binary BIN --updater BIN --version V --db-schema N
                     --provenance FILE [--test-fail preinst|postinst] [--test-template-rev S]
  pkgtool.py deb     --stage DIR --version V --out FILE.deb       (dpkg-deb, needs SOURCE_DATE_EPOCH)
  pkgtool.py spec    --stage DIR --version V --out FILE.spec      (built by rpmbuild in an EL container)
  pkgtool.py inventory --target T --version V                     expected payload (TSV)
  pkgtool.py script  --target T --version V --db-schema N --name NAME   one generated script
  pkgtool.py sbom    --target-triple T --version V --epoch N --commit C --out FILE.cdx.json
                     CycloneDX 1.5 from `cargo metadata --locked --filter-platform T` (needs cargo)
  pkgtool.py sbom-check --file F [--lock Cargo.lock]               SBOM rules S1-S6 against Cargo.lock
  pkgtool.py sbom-self-test --file F [--lock Cargo.lock]           every SBOM rule rejects a mutation

Python 3.11+ standard library only (tomllib). Deterministic: sorted traversal, no clock reads.
"""
import gzip
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MANIFEST = os.path.join(HERE, "manifest.toml")
KINDS = {"file", "glob", "dir", "state-dir", "admin-dir", "runtime-dir"}
CLASSES = {"binary", "helper", "unit", "doc", "man", "completion", "license", "data", "state", "admin", "secret", "runtime"}
TARGETS = ("deb", "rpm", "portable")
DB_FILE = "/var/lib/imvscan/db/state.sqlite"  # src/platform/paths.rs (Paths::db_file)


class ManifestError(Exception):
    pass


def load(path=MANIFEST):
    with open(path, "rb") as fh:
        return tomllib.load(fh)


# ---------------------------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------------------------
def violations(m):
    out = []
    if m.get("schema_version") != 1:
        out.append("M1 schema_version must be 1")
    pkg = m.get("package", {})
    if any("PREVIEW" not in pkg.get(k, "") or "experimental" not in pkg.get(k, "") for k in ("summary", "description")):
        out.append("M2 summary and description must say PREVIEW and experimental")
    if str(pkg.get("summary", "")).lower().startswith(str(pkg.get("name", "")).lower()):
        out.append("M2 summary must not start with the package name (lintian description-starts-with-package-name)")
    if not str(pkg.get("version_suffix", "")).startswith("~"):
        out.append("M2 version_suffix must start with '~' (sorts before the final version)")
    for t in TARGETS:
        if t not in m.get("target", {}):
            out.append(f"M3 missing [target.{t}]")
    seen = {t: set() for t in TARGETS}
    for i, r in enumerate(m.get("path", [])):
        where = f"path[{i}] {r.get('path')}"
        kind, cls, mode = r.get("kind"), r.get("class"), str(r.get("mode", ""))
        if kind not in KINDS:
            out.append(f"M4 {where}: unknown kind {kind}")
        if cls not in CLASSES:
            out.append(f"M4 {where}: unknown class {cls}")
        if not re.fullmatch(r"0[0-7]{3}", mode):
            out.append(f"M5 {where}: mode must be 4-digit octal, got {mode!r}")
            continue
        mv = int(mode, 8)
        if mv & 0o002:
            out.append(f"M6 {where}: world-writable mode {mode}")
        if mv & 0o6000:
            out.append(f"M7 {where}: set-uid/set-gid mode {mode}")
        if r.get("owner", "root") != "root" or r.get("group", "root") != "root":
            out.append(f"M8 {where}: owners other than root:root need the service identities (not in this slice)")
        if cls == "secret" and mv & 0o077:
            out.append(f"M9 {where}: secret readable beyond its owner ({mode})")
        if cls in ("state", "secret") and kind not in ("state-dir", "admin-dir"):
            out.append(f"M10 {where}: {cls} must be a state-dir/admin-dir (never in the payload, never deleted by a package operation)")
        if cls == "state" and r.get("purge") != "explicit":
            out.append(f"M10 {where}: state must be purge = \"explicit\"")
        if "config" in r:
            out.append(f"M11 {where}: no package has a configuration file of its own (dpkg conffile, RPM %config)")
        if kind in ("file", "glob") and str(r.get("path", "")).startswith("/etc/"):
            out.append(f"M11 {where}: files below /etc belong to the administrator and are never shipped")
        if kind in ("file", "glob") and not r.get("source"):
            out.append(f"M12 {where}: payload entry without source")
        src = r.get("source", "")
        if src and not src.startswith("@"):
            if kind == "glob":
                import glob as g
                if not g.glob(os.path.join(REPO, src)):
                    out.append(f"M12 {where}: glob {src} matches nothing")
            elif not os.path.isfile(os.path.join(REPO, src)):
                out.append(f"M12 {where}: missing source {src}")
        for t in r.get("targets", []):
            if t not in TARGETS:
                out.append(f"M13 {where}: unknown target {t}")
                continue
            try:
                p = expand(m, t, r["path"])
            except ManifestError as e:
                out.append(f"M13 {where}: {e}")
                continue
            if not p.startswith("/") or "/../" in p or p.endswith("/"):
                out.append(f"M13 {where}: path must be absolute and normalised")
            if p in seen[t]:
                out.append(f"M14 {where}: duplicate path for target {t}")
            seen[t].add(p)
        if not r.get("targets"):
            out.append(f"M13 {where}: no targets")
    # Every directory of our own is declared: rpm removes only directories that the package owns.
    if not out:
        for t in m["target"]:
            es = entries(m, t)
            have = {e["path"] for e in es if e["type"] == "d"}
            for e in es:
                parts = e["path"].split("/")
                if "imvscan" not in parts[:-1]:
                    continue
                for n in range(parts.index("imvscan") + 1, len(parts)):
                    d = "/".join(parts[:n])
                    if d not in have:
                        have.add(d)
                        out.append(f"M16 target {t}: directory {d} is not declared and would stay after removal")
    # Closed paths of the services in the RPM: a file that SELinux refuses keeps the service from starting, a missing directory opens keys.
    if not out:
        for e in entries(m, "rpm"):
            if e["cls"] == "unit" and e["path"].endswith((".service", ".conf")):
                with open(os.path.join(REPO, e["src"]), encoding="utf-8") as fh:
                    out += [f"M18 target rpm: {e['path']} {x}" for x in closed_paths_wrong(os.path.basename(e["path"]), fh.read())]
    # A link in an installed document leads to an installed file, or it is a full address.
    if not out:
        for t in m["target"]:
            es = entries(m, t)
            have = {e["path"] for e in es}
            for e in es:
                if e["type"] == "f" and e["path"].endswith(".md") and not str(e["src"]).startswith("@"):
                    with open(os.path.join(REPO, e["src"]), encoding="utf-8") as fh:
                        links = re.findall(r"\]\(([^)\s]+)", fh.read())
                    for x in links:
                        to = os.path.normpath(os.path.join(os.path.dirname(e["path"]), x.split("#")[0]))
                        if not re.match(r"[a-z]+:|#", x) and to not in have:
                            out.append(f"M17 target {t}: {e['path']} links to {x}, which is not installed")
    # Every package carries the licence texts and the third-party notices.
    for t in m["target"]:
        have = {r.get("source") for r in m["path"] if t in r["targets"]}
        for need in ("THIRD_PARTY_LICENSES.txt", "THIRD_PARTY_NOTICES.md", "@generated:debian-copyright" if t == "deb" else "LICENSE"):
            if need not in have:
                out.append(f"target {t}: {need} is not packaged")
    # Every bundled rule source has its licence in the metadata of both package formats.
    if not out:
        try:
            for t in ("deb", "rpm"):
                shipped = {e["path"].split("/")[-2] for e in entries(m, t) if "/imvscan/signatures/" in e["path"] and e["type"] == "f"}
                known = {s["name"] for s in rule_sources(m, t)}
                out += [f"M18 target {t}: {n} is shipped without a licence record" for n in sorted(shipped - known)]
                out += licence_problems(m, t, deb_copyright(m), package_license(m, t))
        except ManifestError as e:
            out.append(f"M18 {e}")
    texts = [(k, str(pkg.get(k, ""))) for k in ("summary", "description")]
    texts += [(f"scripts/{n}", lib_body(n)) for n in ("pkg-lifecycle.sh", "purge-data.sh")]
    for name, text in texts:
        out += [f"M15 {name}: internal reference {i} in shipped text" for i in internal_refs(text)]
    return out


# Internal planning references mean nothing to an administrator who reads an installed script.
def internal_refs(text):
    return re.findall(r"\b(?:ADR|CIG|DEF|GAP|HLD|OD|PKGF|RQ|WS)-[A-Z0-9][A-Z0-9-]*", text)


def self_test():
    import copy
    base = load()
    if violations(base):
        print("self-test: the real manifest must pass first")
        return 1
    def mut(fn):
        m = copy.deepcopy(base)
        fn(m)
        return m
    def rec(m, path):
        return next(r for r in m["path"] if r["path"] == path)
    cases = [
        ("world-writable", mut(lambda m: rec(m, "/var/lib/imvscan/reports").update(mode="0757"))),
        ("setuid binary", mut(lambda m: rec(m, "/usr/bin/imvscan").update(mode="4755"))),
        ("secret readable", mut(lambda m: rec(m, "/etc/imvscan/secrets.d").update(mode="0750"))),
        ("state in payload", mut(lambda m: rec(m, "/var/lib/imvscan/db").update(kind="dir"))),
        ("state purged by package", mut(lambda m: rec(m, "/var/lib/imvscan/db").update(purge="keep"))),
        ("non-root owner", mut(lambda m: rec(m, "/usr/bin/imvscan").update(owner="build"))),
        ("conffile", mut(lambda m: rec(m, "/usr/share/imvscan/examples/imvscan.toml").update(config=True))),
        ("file shipped below /etc", mut(lambda m: m["path"].append(dict(rec(m, "/usr/share/imvscan/examples/imvscan.toml"), path="/etc/imvscan/imvscan.toml")))),
        ("duplicate path", mut(lambda m: m["path"].append(dict(rec(m, "/usr/bin/imvscan"))))),
        ("missing source", mut(lambda m: rec(m, "/usr/bin/imvscan").update(source="nope/none"))),
        ("not marked as preview", mut(lambda m: m["package"].update(summary="iMVScan"))),
        ("summary starts with name", mut(lambda m: m["package"].update(summary="iMVScan scanner - PREVIEW, experimental"))),
        ("licence texts not packaged", mut(lambda m: rec(m, "{licensedir}/THIRD_PARTY_LICENSES.txt").update(targets=["deb", "portable"]))),
        ("notices not packaged", mut(lambda m: rec(m, "{docdir}/THIRD_PARTY_NOTICES.md").update(targets=["rpm"]))),
        ("internal reference in shipped text", mut(lambda m: m["package"].update(description=m["package"]["description"] + "\nSee ADR-" + "000."))),
        ("undeclared directory", mut(lambda m: m["path"].remove(rec(m, "/usr/share/imvscan/signatures")))),
        ("link to a document that is not installed", mut(lambda m: m["path"].remove(rec(m, "{docdir}/docs/operations/REPORTS.md")))),
        ("file for password files and sockets in the RPM package", mut(lambda m: rec(m, "/usr/lib/systemd/system/imvscan-.service.d").update(targets=["deb", "rpm"]))),
        ("bad mode", mut(lambda m: rec(m, "/usr/bin/imvscan").update(mode="755"))),
    ]
    bad = [n for n, m in cases if not violations(m)]
    bad += licence_self_test(base)
    units_bad, units_cases = closed_paths_self_test()
    bad += units_bad
    if not internal_refs("#   validation; ADR-" + "000 as revised)"):
        bad.append("internal reference in a shipped script")
    if bad:
        print("self-test: FAIL, mutations not detected: " + ", ".join(bad))
        return 1
    print(f"self-test: OK ({len(cases) + 1} mutations of the manifest, {units_cases} of the closed paths and {LICENCE_CASES} of the licence metadata detected)")
    return 0


LICENCE_CASES = 7


def licence_self_test(base):
    """Metadata without the licence of one bundled source, and sources without a complete record."""
    import tempfile
    global REPO
    text, expr = deb_copyright(base), package_license(base, "rpm")
    first = rule_sources(base, "deb")[0]
    other = next(s for s in rule_sources(base, "deb") if s["files"])
    cases = [
        ("a source without a Files paragraph", (text.replace(first["dir"][1:] + "/*", "nothing/*"), expr)),
        ("a source with another licence", (text.replace(f"Files: {other['dir'][1:]}/*", "Files: x/*").replace("Files: *", f"Files: {other['dir'][1:]}/*", 1), expr)),
        ("a file under its own licence without a paragraph", (text.replace(other["files"][0][0], "nothing.yar"), expr)),
        ("RPM License tag without the licence of a source", (text, " AND ".join(x for x in expr.split(" AND ") if x != other["licence"]))),
        ("RPM License tag of the program alone", (text, combined_license())),
    ]
    bad = [n for n, c in cases if not licence_problems(base, "deb", *c)]
    real = REPO
    with tempfile.TemporaryDirectory(prefix="imvscan-licence.") as tmp:
        for n, change in (("a source without a licence on record", ("bundle.toml", r'(?m)^licence = .*\n', "")),
                          ("a source without a licence text", ("LICENSE", None, None))):
            tree = os.path.join(tmp, change[0])
            shutil.copytree(os.path.join(real, "data"), os.path.join(tree, "data"))
            p = os.path.join(tree, SIGNATURES, first["name"], change[0])
            if change[1]:
                with open(p, encoding="utf-8") as fh:
                    content = re.sub(change[1], change[2], fh.read())
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(content)
            else:
                os.remove(p)
            REPO = tree
            try:
                rule_sources(base, "deb")
                bad.append(n)
            except ManifestError:
                pass
            finally:
                REPO = real
    return bad


# ---------------------------------------------------------------------------------------------
# expansion
# ---------------------------------------------------------------------------------------------
def expand(m, target, path):
    t = m["target"][target]
    def sub(mo):
        k = mo.group(1)
        if k not in t:
            raise ManifestError(f"placeholder {{{k}}} undefined for target {target}")
        return str(t[k])
    return re.sub(r"\{([a-z_]+)\}", sub, path)


def entries(m, target):
    """Payload entries and created directories for one target, in manifest order.

    Returns a list of dicts: path, type ('f'|'d'), mode, src (repo path, '@...' or None),
    kind, cls, compress, owned (listed by RPM %files), created (made by post-install).
    """
    out = []
    for r in m["path"]:
        if target not in r["targets"]:
            continue
        p = expand(m, target, r["path"])
        kind, cls = r["kind"], r["class"]
        mode = int(r["mode"], 8)
        base = dict(kind=kind, cls=cls, compress=r.get("compress"), purge=r.get("purge", "keep"))
        if kind == "file":
            dest = p + (".gz" if r.get("compress") == "gzip" else "")
            out.append(dict(base, path=dest, type="f", mode=mode, src=r["source"], owned=True, created=False))
        elif kind == "glob":
            import glob as g
            if not r.get("shared_dir"):
                out.append(dict(base, path=p, type="d", mode=int(r.get("dir_mode", "0755"), 8), src=None, owned=True, created=False))
            for f in sorted(g.glob(os.path.join(REPO, r["source"]))):
                name = os.path.basename(f) + (".gz" if r.get("compress") == "gzip" else "")
                out.append(dict(base, path=f"{p}/{name}", type="f", mode=mode, src=os.path.relpath(f, REPO), owned=True, created=False))
        elif kind == "dir":
            out.append(dict(base, path=p, type="d", mode=mode, src=None, owned=True, created=False))
        elif kind in ("state-dir", "admin-dir"):
            # Packages create these in the post-install step; the portable tarball carries them.
            portable = target == "portable"
            out.append(dict(base, path=p, type="d", mode=mode, src=None, owned=portable, created=not portable))
        elif kind == "runtime-dir":
            out.append(dict(base, path=p, type="d", mode=mode, src=None, owned=False, created=False))
    return out


# What a service in the RPM closes, exactly: directories that systemd could close with SELinux enforcing, each tried alone on Rocky Linux 9.
# Password files and sockets were refused there (226/NAMESPACE). A new path is first tried there, then added here.
SELINUX_CLOSES = {"/etc/imvscan/secrets.d", "/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private", "/etc/letsencrypt", "/run/credentials", "/run/dbus"}


# ProtectSystem=strict alone leaves /run writable together with RuntimeDirectory= and ProtectControlGroups= (systemd 252).
READ_ONLY = "/run -/dev/shm"


def closed_paths_wrong(name, text):
    """What is wrong with InaccessiblePaths= and ReadOnlyPaths= in this unit of the RPM; the download alone needs the keys of the providers."""
    lines = re.findall(r"^\s*InaccessiblePaths\s*=(.*)$", text, re.M)
    want = SELINUX_CLOSES - ({"/etc/imvscan/secrets.d"} if name == "imvscan-update.service" else set())
    have = " ".join(lines).split()
    out = [f"closes {p}, not proven with SELinux: the service may not start" for p in have if p.lstrip("-") not in SELINUX_CLOSES]
    out += [f"closes {p} without the minus sign: without that path the service would not start" for p in have if not p.startswith("-")]
    out += [f"does not close {p}" for p in sorted(want - {p.lstrip("-") for p in have})]
    if name == "imvscan-update.service" and "-/etc/imvscan/secrets.d" in have:
        out.append("closes the keys that the download needs")
    if any(not x.strip() for x in lines):
        out.append("opens the closed paths again")
    if re.findall(r"^\s*ReadOnlyPaths\s*=(.*)$", text, re.M) != [READ_ONLY]:
        out.append(f"has not exactly ReadOnlyPaths={READ_ONLY}: /run with the units of systemd, or /dev/shm, would be writable")
    return out


def closed_paths_self_test():
    """Faults in a unit of the RPM that must be refused; returns those that were not, and the number of cases."""
    line = f"[Service]\nReadOnlyPaths={READ_ONLY}\nInaccessiblePaths=" + " ".join("-" + p for p in sorted(SELINUX_CLOSES)) + "\n"
    download = line.replace("-/etc/imvscan/secrets.d ", "")
    cases = [(f"closes {p}", "x.service", line + f"InaccessiblePaths=-{p}\n")
             for p in ("/etc/shadow", "/etc/gshadow-", "/run/systemd/private", "/run/docker.sock", "/etc/other")]
    cases += [(f"does not close {p}", "x.service", line.replace("-" + p + " ", "").replace(" -" + p + "\n", "\n")) for p in sorted(SELINUX_CLOSES)]
    cases += [("no closed path", "x.service", "[Service]\n"), ("opened again", "x.service", line + "InaccessiblePaths=\n"),
              ("/run is writable", "x.service", line.replace(f"ReadOnlyPaths={READ_ONLY}\n", "")),
              ("/run is writable again", "x.service", line + "ReadOnlyPaths=\n"), ("/dev/shm is writable", "x.service", line.replace(" -/dev/shm", "")),
              ("without minus", "x.service", line.replace("-/etc/ssh", "/etc/ssh")), ("download without its keys", "imvscan-update.service", line)]
    bad = [f"RPM service {n}" for n, name, text in cases if not closed_paths_wrong(name, text)]
    if closed_paths_wrong("x.service", line) or closed_paths_wrong("imvscan-update.service", download):
        bad.append("a right RPM service was refused")
    return bad, len(cases)


def pkg_version(m, cargo_version, exp):
    return f"{cargo_version}{m['package']['version_suffix']}{exp}"


# ---------------------------------------------------------------------------------------------
# generated content
# ---------------------------------------------------------------------------------------------
def shq(s):
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def script_vars(m, target, version, db_schema):
    es = entries(m, target)
    created = [e for e in es if e["created"]]
    fl = m.get("floors", {})
    glibc = fl.get("glibc", "") if m["target"][target]["binary"] == "@gnu-binary" else ""
    rmdirs = sorted({e["path"] for e in es if e["cls"] in ("admin", "secret") and e["type"] == "d"},
                    key=lambda p: (-p.count("/"), p))
    explicit = [e["path"] for e in es if e["purge"] == "explicit"]
    roots = [p for p in explicit if not any(p != q and p.startswith(q + "/") for q in explicit)]
    runtime = [e["path"] for e in es if e["kind"] == "runtime-dir"]
    units = [e["path"] for e in es if e["cls"] == "unit" and e["path"].endswith((".service", ".timer"))]
    v = [
        ("IMV_PKG_VERSION", version),
        ("IMV_FORMAT", target),
        ("IMV_KERNEL_FLOOR", fl.get("kernel", "")),
        ("IMV_GLIBC_FLOOR", glibc),
        ("IMV_DB_SCHEMA", str(db_schema)),
        ("IMV_BIN", "/usr/bin/imvscan"),
        ("IMV_BIN_UPDATE", next(e["path"] for e in es if e["src"] == "@updater")),
        ("IMV_UNIT_DIR", next((os.path.dirname(p) for p in units), "")),
        ("IMV_UNITS", " ".join(map(os.path.basename, units))),
        ("IMV_SYSTEMD_RUNNING", "/run/systemd/system"),
        ("IMV_TIMER_LINKS", " ".join(f"/etc/systemd/system/timers.target.wants/{os.path.basename(p)}" for p in units if p.endswith(".timer"))),
        ("IMV_TIMER_SINCE", "0.3.0~"),
        ("IMV_DB_FILE", DB_FILE),
        ("IMV_CONFIG_FILE", "/etc/imvscan/imvscan.toml"),
        ("IMV_CONFIG_KEEP", "/etc/imvscan/.imvscan.toml.kept-by-upgrade"),
        ("IMV_CREATE_DIRS", "\n".join(f"{e['mode']:04o} {e['path']}" for e in created)),
        ("IMV_PURGE_RMDIRS", " ".join(rmdirs)),
        ("IMV_RUNTIME_DIRS", " ".join(runtime)),
        ("IMV_PURGE_DATA", " ".join(roots)),
        ("IMV_PURGE_CONFIG", "/etc/imvscan"),
    ]
    return "\n".join(f"{k}={shq(val)}" for k, val in v) + "\n"


def lib_body(name):
    with open(os.path.join(HERE, "scripts", name), encoding="utf-8") as fh:
        text = fh.read()
    # Drop the managed header block (everything up to and including the closing rule).
    lines = text.split("\n")
    rules = [i for i, line in enumerate(lines) if line.startswith("# =====")]
    if len(rules) >= 3:
        lines = lines[rules[2] + 1:]
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    return "\n".join(lines)


GEN_NOTE = "# Generated by packaging/pkgtool.py from packaging/manifest.toml; do not edit.\n"


def maintainer_script(m, target, version, db_schema, name, test_fail=None):
    head = "#!/bin/sh\n" + GEN_NOTE + "set -e\n" + script_vars(m, target, version, db_schema)
    if test_fail:
        head += f"IMV_TEST_FAIL={shq(test_fail)}\n"
    return head + lib_body("pkg-lifecycle.sh") + f'\nimv_main {target}-{name} "$@"\n'


def purge_helper(m, target, version, db_schema):
    return "#!/bin/sh\n" + GEN_NOTE + script_vars(m, target, version, db_schema) + lib_body("purge-data.sh")


def deb_changelog(m, version, epoch):
    import email.utils
    date = email.utils.formatdate(int(epoch), usegmt=True).replace("GMT", "+0000")
    return (f"imvscan ({version}) UNRELEASED; urgency=low\n\n"
            f"  * PREVIEW version, experimental, generated from packaging/manifest.toml.\n"
            f"    Not a release. See /usr/share/doc/imvscan/BUILD-PROVENANCE.\n\n"
            f" -- {m['package']['maintainer']}  {date}\n")


def combined_license():
    """Licence expression of the program with everything linked into it, from the generated file."""
    with open(os.path.join(REPO, "THIRD_PARTY_LICENSES.txt"), encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("Combined-License: MPL-2.0 AND "):
                return line.split(": ", 1)[1].strip()
    raise ManifestError("THIRD_PARTY_LICENSES.txt has no Combined-License line: run make notices")


SIGNATURES = "data/signatures/"


def rule_sources(m, target):
    """The bundled rule directories of one target, with licence and copyright holders.

    The records that exist already are the only source: bundle.toml (licence, revision, files under
    another licence), the LICENSE file beside it, and the provider definition (name of the project).
    """
    out = []
    for r in m["path"]:
        if target not in r["targets"] or not str(r.get("source", "")).startswith(SIGNATURES):
            continue
        name = r["source"][len(SIGNATURES):].split("/")[0]
        base = os.path.join(REPO, SIGNATURES, name)
        try:
            bundle = load(os.path.join(base, "bundle.toml"))
            provider = load(os.path.join(REPO, "data/feeds", name + ".toml"))["provider"]["name"]
            with open(os.path.join(base, "LICENSE"), encoding="utf-8") as fh:
                text = fh.read()
            licence = bundle["licence"]
            # A licence text without a holder (DRL, Creative Commons): the authors that the provider record names.
            holders = copyright_lines(text) or re.findall(r"\((.+)\)$", provider)
            files = []
            for f, h in sorted(bundle.get("header", {}).items()):
                if h["licence"] == licence:
                    continue  # covered by the paragraph of the directory
                with open(os.path.join(base, f), encoding="utf-8") as fh:
                    lines = [line[2:].removeprefix(" ").rstrip() if line.startswith("//") else None for line in fh]
                start = next(i for i, line in enumerate(lines) if line and copyright_lines(line))
                head = lines[start:lines.index(None, start)]
                files.append((f, h["licence"], copyright_lines(head[0]), "\n".join(head)))
        except (OSError, KeyError, StopIteration) as e:
            raise ManifestError(f"{name}: no complete licence record ({type(e).__name__}: {e})") from None
        if not licence or not holders:
            raise ManifestError(f"{name}: no licence or no copyright holder on record")
        out.append(dict(name=name, dir=expand(m, target, r["path"]), licence=licence, holders=holders, text=text, files=files,
                        url=bundle["source"], revision=bundle["revision"]))
    return out


def copyright_lines(text):
    return [h.rstrip() for h in re.findall(r"^Copyright \(c\) (.+)$", text, re.M)]


def package_license(m, target):
    """SPDX expression of the whole package: the program with everything linked into it, and the bundled rules."""
    own, *terms = combined_license().split(" AND ")
    rules = {x for s in rule_sources(m, target) for x in [s["licence"], *(f[1] for f in s["files"])]}
    return " AND ".join([own, *sorted({*terms, *rules})])


def licence_problems(m, target, copyright_text, expression):
    """Every bundled rule source has its licence in the DEB copyright file and in the RPM License tag."""
    out = []
    paragraphs = {}
    for p in copyright_text.split("\n\n"):
        f = re.match(r"Files: (.+)\nCopyright: (.+)\n(?:[ \w].*\n)*?License: (.+)", p)
        if f:
            paragraphs[f.group(1)] = f.group(3)
    for s in rule_sources(m, target):
        for pattern, licence in [(s["dir"][1:] + "/*", s["licence"])] + [(f"{s['dir'][1:]}/{f[0]}", f[1]) for f in s["files"]]:
            if paragraphs.get(pattern) != licence:
                out.append(f"M18 {s['name']}: the copyright file gives {pattern} the licence {paragraphs.get(pattern)}, on record is {licence}")
            if licence not in expression.split(" AND "):
                out.append(f"M18 {s['name']}: the RPM License tag lacks {licence}")
    return out


def deb_text(text):
    """A text as continuation lines of a Debian control field."""
    return "".join(f" {line.rstrip() or '.'}\n" for line in text.strip("\n").split("\n"))


def deb_rules_copyright(m):
    """One Files paragraph for each bundled rule source; the last paragraph that matches a file counts."""
    out, ours = "", []
    for s in rule_sources(m, "deb"):
        d = s["dir"][1:]
        for pattern, licence, holders, text in [(d + "/*", s["licence"], s["holders"], s["text"])] + [(f"{d}/{f[0]}", *f[1:]) for f in s["files"]]:
            out += (f"Files: {pattern}\n"
                    f"Copyright: {(chr(10) + ' ').join(holders)}\n"
                    f"Comment: Unmodified files of {s['url']},\n revision {s['revision']}. Each rule names its author.\n"
                    f"License: {licence}\n{deb_text(text)}\n")
        ours += [f"{d}/{f}" for f in ("bundle.toml", "manifest.json", "imvscan.ign2") if os.path.exists(os.path.join(REPO, SIGNATURES, s["name"], f))]
    return out + "Files: " + "\n ".join(ours) + "\n"


def deb_copyright(m):
    own = "2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>"
    texts = "/usr/share/doc/imvscan/THIRD_PARTY_LICENSES.txt"
    return ("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
            "Upstream-Name: imvscan\n"
            f"Source: {m['package']['homepage']}\n"
            "Comment: The program contains statically linked third-party components. Their names,\n"
            f" copyright notices and full licence texts are in {texts};\n"
            " the inventory is in /usr/share/doc/imvscan/THIRD_PARTY_NOTICES.md.\n\n"
            "Files: *\n"
            f"Copyright: {own}\n"
            "License: MPL-2.0\n\n"
            "Files: usr/bin/imvscan\n usr/bin/imvscan-update\n"
            f"Copyright: {own}\n"
            f" and the third-party copyright holders listed in {texts}\n"
            "License: MPL-2.0 and third-party-components\n\n"
            f"{deb_rules_copyright(m)}"
            f"Copyright: {own}\n"
            "License: MPL-2.0\n\n"
            "License: MPL-2.0\n"
            " On Debian systems, the full text of the Mozilla Public License 2.0 is in\n"
            " /usr/share/common-licenses/MPL-2.0.\n\n"
            "License: third-party-components\n"
            f" SPDX: {combined_license()}\n"
            " .\n"
            " GNU C Library startup code: LGPL-2.1-or-later with the unlimited linking permission\n"
            " of the Free Software Foundation. SQLite: public domain.\n"
            " .\n"
            f" The full texts are in {texts}.\n")


def gz(data):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0, filename="") as f:
        f.write(data)
    return buf.getvalue()


# ---------------------------------------------------------------------------------------------
# staging
# ---------------------------------------------------------------------------------------------
# Lifecycle-test builds with a template revision (the "previous" variant) also ship this file, which
# the release does not: an upgrade must remove it (dropped-file case of lifecycle.sh).
TEST_DROPPED_FILE = "/usr/share/imvscan/lifecycle-test-dropped-in-release.txt"
# Version 0.1.0 shipped its configuration file as a dpkg conffile and as RPM %config(noreplace). The
# "previous" variant does the same, so an upgrade meets a file that the older package registered.
TEST_CONFFILE = "/etc/imvscan/imvscan.toml"


def stage(m, target, out, binary, updater, version, db_schema, provenance, test_fail=None, template_rev=None):
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    root = os.path.join(out, "root")
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(root)
    # The package root becomes /, which is 0755.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(root, 0o755)
    generated = {
        "@updater": open(updater, "rb").read(),
        "@generated:provenance": open(provenance, "rb").read(),
        "@generated:purge-data": purge_helper(m, target, version, db_schema).encode(),
        "@generated:debian-changelog": deb_changelog(m, version, epoch).encode(),
        "@generated:debian-copyright": deb_copyright(m).encode() if target == "deb" else b"",
    }
    es = entries(m, target)
    for e in es:
        if e["created"] or e["kind"] == "runtime-dir":
            continue
        dst = root + e["path"]
        parent = os.path.dirname(dst)
        if not os.path.isdir(parent):
            os.makedirs(parent)
        if e["type"] == "d":
            os.makedirs(dst, exist_ok=True)
            continue
        if e["src"] == "@binary":
            data = open(binary, "rb").read()
        elif e["src"].startswith("@"):
            data = generated[e["src"]]
        else:
            data = open(os.path.join(REPO, e["src"]), "rb").read()
        if e["compress"] == "gzip":
            data = gz(data)
        with open(dst, "wb") as fh:
            fh.write(data)
    dropped = template_rev and target in ("deb", "rpm")
    if dropped:
        with open(root + TEST_DROPPED_FILE, "wb") as fh:
            fh.write(b"Shipped only by the lifecycle-test previous build; upgrading to the release removes it.\n")
        with open(os.path.join(REPO, "packaging/files/imvscan.toml"), "rb") as fh:
            template = fh.read()
        with open(root + TEST_CONFFILE, "wb") as fh:
            fh.write(template + f"# template revision: {template_rev} (lifecycle-test build)\n".encode())
    # Modes: implicit parents 0755, then every manifest entry exactly.
    for dp, dns, fns in os.walk(root):
        for d in dns:
            # Packaged system directories are 0755; manifest modes are applied below.
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(os.path.join(dp, d), 0o755)
        for f in fns:
            os.chmod(os.path.join(dp, f), 0o644)
    for e in es:
        if not (e["created"] or e["kind"] == "runtime-dir"):
            os.chmod(root + e["path"], e["mode"])
    if dropped:
        os.chmod(root + TEST_CONFFILE, 0o640)
    # Package metadata next to the tree (not part of it).
    meta = os.path.join(out, "meta")
    os.makedirs(meta)
    if target in ("deb", "rpm"):
        for name in (("preinst", "postinst", "prerm", "postrm") if target == "deb" else ("pre", "post", "preun", "postun", "posttrans")):
            with open(os.path.join(meta, name), "w", encoding="utf-8") as fh:
                fh.write(maintainer_script(m, target, version, db_schema, name, test_fail))
            # Maintainer scripts must be executable.
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(os.path.join(meta, name), 0o755)
    with open(os.path.join(meta, "inventory.tsv"), "w", encoding="utf-8") as fh:
        fh.write(inventory_text(m, target))
    if dropped:
        with open(os.path.join(meta, "test-extra-files"), "w", encoding="utf-8") as fh:
            fh.write(TEST_DROPPED_FILE + "\n")
        with open(os.path.join(meta, "test-conffiles"), "w", encoding="utf-8") as fh:
            fh.write(TEST_CONFFILE + "\n")
    # Deterministic timestamps.
    for dp, dns, fns in os.walk(out):
        for n in dns + fns:
            os.utime(os.path.join(dp, n), (epoch, epoch), follow_symlinks=False)
    os.utime(out, (epoch, epoch))
    return root


def inventory_text(m, target):
    """type mode owned created path, one line per entry, implicit payload parents included."""
    es = entries(m, target)
    rows = {}
    for e in es:
        if e["kind"] == "runtime-dir":
            continue
        rows[e["path"]] = (e["type"], f"{e['mode']:04o}", "owned" if e["owned"] else "-", "created" if e["created"] else "payload", e["path"])
    payload = [p for p, r in rows.items() if r[3] == "payload"]
    for p in payload:
        d = os.path.dirname(p)
        while d not in ("/", ""):
            rows.setdefault(d, ("d", "0755", "-", "payload", d))
            d = os.path.dirname(d)
    lines = []
    for p in sorted(rows):
        t, mode, owned, how, _ = rows[p]
        lines.append("\t".join((t, mode, owned, how, p)))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------
# DEB
# ---------------------------------------------------------------------------------------------
def build_deb(m, stage_dir, version, out):
    root = os.path.join(stage_dir, "root")
    meta = os.path.join(stage_dir, "meta")
    t = m["target"]["deb"]
    pkg = m["package"]
    ctl = os.path.join(root, "DEBIAN")
    os.makedirs(ctl)
    files = []
    size = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if not (dp == root and d == "DEBIAN"))
        for f in sorted(fns):
            fp = os.path.join(dp, f)
            files.append(fp)
            size += os.path.getsize(fp)
    md5 = []
    for fp in sorted(files):
        h = hashlib.md5(open(fp, "rb").read(), usedforsecurity=False).hexdigest()
        md5.append(f"{h}  {os.path.relpath(fp, root)}")
    desc_lines = pkg["description"].strip("\n").split("\n")
    long = "\n".join(" " + (line if line.strip() else ".") for line in desc_lines)
    control = (
        f"Package: {pkg['name']}\nVersion: {version}\nArchitecture: {t['arch']}\n"
        f"Maintainer: {pkg['maintainer']}\nInstalled-Size: {(size + 1023) // 1024}\n"
        + (f"Depends: {', '.join(t['depends'])}\n" if t.get("depends") else "")
        + (f"Suggests: {', '.join(t['suggests'])}\n" if t.get("suggests") else "")
        + f"Section: {pkg['section']}\nPriority: {pkg['priority']}\nHomepage: {pkg['homepage']}\n"
        f"Description: {pkg['summary']}\n{long}\n"
    )
    texts = [("control", control), ("md5sums", "\n".join(md5) + "\n")]
    legacy = os.path.join(meta, "test-conffiles")
    if os.path.exists(legacy):
        with open(legacy, encoding="utf-8") as fh:
            texts.append(("conffiles", fh.read()))
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    for name, text in texts:
        p = os.path.join(ctl, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(p, 0o644)
        os.utime(p, (epoch, epoch))
    for name in ("preinst", "postinst", "prerm", "postrm"):
        shutil.copy2(os.path.join(meta, name), os.path.join(ctl, name))
        # Maintainer scripts must be executable.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(os.path.join(ctl, name), 0o755)
    # dpkg-deb requires mode 0755 to 0775 on the control directory.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(ctl, 0o755)
    os.utime(ctl, (epoch, epoch))
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "-z9", "--build", root, out], check=True,
                   stdout=subprocess.DEVNULL)
    shutil.rmtree(ctl)


# ---------------------------------------------------------------------------------------------
# RPM spec (rpmbuild runs in an EL container: packaging/rpm-build.sh)
# ---------------------------------------------------------------------------------------------
def build_spec(m, stage_dir, version, out):
    meta = os.path.join(stage_dir, "meta")
    pkg = m["package"]
    t = m["target"]["rpm"]
    ver, _, exp = version.partition("~")
    rpm_version = f"{ver}~{exp}" if exp else ver
    files = []
    for e in entries(m, "rpm"):
        if not e["owned"]:
            continue
        attr = f"%attr({e['mode']:04o},root,root)"
        if e["type"] == "d":
            files.append(f"%dir {attr} {e['path']}")
        elif e["cls"] == "license":
            files.append(f"%license {attr} {e['path']}")
        else:
            files.append(f"{attr} {e['path']}")
    extra = os.path.join(meta, "test-extra-files")
    if os.path.exists(extra):
        files += [f"%attr(0644,root,root) {p}" for p in open(extra, encoding="utf-8").read().split()]
        files += [f"%config(noreplace) %attr(0640,root,root) {p}" for p in open(os.path.join(meta, "test-conffiles"), encoding="utf-8").read().split()]

    def scriptlet(name):
        return open(os.path.join(meta, name), encoding="utf-8").read().replace("%", "%%")
    desc = pkg["description"].strip("\n")
    spec = f"""# Generated by packaging/pkgtool.py from packaging/manifest.toml; do not edit.
# Binary RPM from a pre-staged tree (the payload is built and verified outside rpmbuild, so the
# DEB, RPM and portable archives carry the same bytes). Reproducibility: SOURCE_DATE_EPOCH.
%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%global _build_id_links none
%global _binary_payload w9.gzdio
%global source_date_epoch_from_changelog 0
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1
%global _buildhost reproducible
%global __brp_check_rpaths %{{nil}}

Name:           {pkg['name']}
Version:        {rpm_version}
Release:        1
Summary:        {pkg['summary']}
License:        {package_license(m, 'rpm')}
URL:            {pkg['homepage']}
Vendor:         {pkg['vendor']}
Group:          {pkg['rpm_group']}
ExclusiveArch:  {t['arch']}
AutoReqProv:    yes
Requires:       coreutils findutils
Requires(pre):  /bin/sh coreutils sed
Requires(post): /bin/sh coreutils sed
Requires(preun): /bin/sh coreutils
Requires(postun): /bin/sh coreutils
Requires(posttrans): /bin/sh coreutils sed
Suggests:       {' '.join(t['suggests'])}

%description
{desc}

%prep
%build

%install
rm -rf %{{buildroot}}
mkdir -p %{{buildroot}}
cp -a %{{stage_root}}/. %{{buildroot}}/

%pre
{scriptlet('pre')}
%post
{scriptlet('post')}
%preun
{scriptlet('preun')}
%postun
{scriptlet('postun')}
%posttrans
{scriptlet('posttrans')}
%files
{chr(10).join(files)}
"""
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(spec)


# ---------------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------------
# SBOM (CycloneDX 1.5 JSON) from the dependency graph cargo actually resolves for one target
# ---------------------------------------------------------------------------------------------
SBOM_SPEC = "1.5"
SBOM_KEY_CRATES = ("rusqlite", "imvscan-update", "rustls", "aws-lc-sys")


def lock_packages(path):
    with open(path, "rb") as fh:
        lock = tomllib.load(fh)
    return {(p["name"], p["version"]): p for p in lock.get("package", [])}


def purl(name, version):
    return f"pkg:cargo/{name}@{version}"


def bundled_sqlite(pkg, node):
    """The SQLite amalgamation libsqlite3-sys compiles in (feature "bundled"), read from its source."""
    if pkg["name"] != "libsqlite3-sys" or "bundled" not in node.get("features", []):
        return None
    d = os.path.join(os.path.dirname(pkg["manifest_path"]), "sqlite3")
    with open(os.path.join(d, "sqlite3.h"), encoding="utf-8", errors="replace") as fh:
        m = re.search(r'#define SQLITE_VERSION\s+"([0-9.]+)"', fh.read())
    if not m:
        raise ManifestError("libsqlite3-sys: SQLITE_VERSION not found in the bundled sqlite3.h")
    with open(os.path.join(d, "sqlite3.c"), "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    v = m.group(1)
    return {"type": "library", "bom-ref": f"pkg:generic/sqlite@{v}", "name": "sqlite", "version": v,
            "purl": f"pkg:generic/sqlite@{v}", "hashes": [{"alg": "SHA-256", "content": digest}],
            "licenses": [{"license": {"id": "blessing"}}], "scope": "required",
            "description": "SQLite amalgamation (sqlite3.c) compiled into libsqlite3-sys (bundled)"}


def sbom_build(triple, version, epoch, commit, out, lock_path="Cargo.lock"):
    import datetime
    import json
    import uuid
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", triple],
        check=True, capture_output=True, text=True).stdout)
    pkgs = {p["id"]: p for p in meta["packages"]}
    # The metadata also lists crates that only a switched-off option of another crate names. The tree has what is built.
    tree = subprocess.run(
        ["cargo", "tree", "--workspace", "--locked", "--target", triple, "-e", "normal,build", "--prefix", "none", "-f", "{p}"],
        check=True, capture_output=True, text=True).stdout
    built = {tuple(x.split()[:2]) for x in tree.splitlines() if x.strip()}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    if root is None or pkgs[root]["name"] != "imvscan":
        raise ManifestError("cargo metadata: the resolve root is not the imvscan package")
    lock = lock_packages(lock_path)
    # Walk normal and build edges (dev-dependencies are never compiled into the artifact).
    # A crate reached only through build edges runs at build time and is not in the binary.
    # The package has two programs: the updater is an application beside the scanner.
    updater = [i for i, p in pkgs.items() if p["name"] == "imvscan-update"]
    if len(updater) != 1:
        raise ManifestError("cargo metadata: no imvscan-update package")
    todo = [root] + updater
    kind = dict.fromkeys(todo, "normal")
    edges = {}
    while todo:
        cur = todo.pop()
        for d in nodes[cur]["deps"]:
            ks = {k["kind"] for k in d["dep_kinds"]} - {"dev"}
            if not ks or (pkgs[d["pkg"]]["name"], "v" + pkgs[d["pkg"]]["version"]) not in built:
                continue
            edges.setdefault(cur, set()).add(d["pkg"])
            k = "normal" if (None in ks and kind[cur] == "normal") else "build"
            if d["pkg"] not in kind or (k == "normal" and kind[d["pkg"]] == "build"):
                kind[d["pkg"]] = k
                todo.append(d["pkg"])
    comps, extra = [], []
    for pid in sorted(kind, key=lambda i: (pkgs[i]["name"], pkgs[i]["version"])):
        if pid == root:
            continue
        p = pkgs[pid]
        if kind[pid] == "normal" and all("proc-macro" in t["kind"] for t in p["targets"] if "lib" in t["kind"] or "proc-macro" in t["kind"]) \
                and any("proc-macro" in t["kind"] for t in p["targets"]):
            kind[pid] = "proc-macro"
        c = {"type": "application" if pid in updater else "library", "bom-ref": purl(p["name"], p["version"]), "name": p["name"],
             "version": p["version"], "purl": purl(p["name"], p["version"]),
             "scope": "required" if kind[pid] == "normal" else "excluded"}
        lp = lock.get((p["name"], p["version"]))
        if lp is None:
            raise ManifestError(f"{p['name']} {p['version']} is resolved but not in {lock_path}")
        if lp.get("checksum"):
            c["hashes"] = [{"alg": "SHA-256", "content": lp["checksum"]}]
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        c["properties"] = [{"name": "cargo:source", "value": p.get("source") or "path"}]
        if kind[pid] == "build":
            c["properties"].append({"name": "cargo:dependency_kind", "value": "build-time only, not in the binary"})
        if kind[pid] == "proc-macro":
            c["properties"].append({"name": "cargo:dependency_kind", "value": "proc-macro, runs at compile time, not in the binary"})
        comps.append(c)
        s = bundled_sqlite(p, nodes[pid])
        if s:
            extra.append((purl(p["name"], p["version"]), s))
    for parent, s in extra:
        comps.append(s)
        edges.setdefault(next(i for i in kind if purl(pkgs[i]["name"], pkgs[i]["version"]) == parent), set())
    ref = {pid: purl(pkgs[pid]["name"], pkgs[pid]["version"]) for pid in kind}
    deps = []
    for pid in sorted(kind, key=lambda i: ref[i]):
        on = sorted(ref[d] for d in edges.get(pid, ()) if d in kind)
        on += [s["bom-ref"] for parent, s in extra if parent == ref[pid]]
        deps.append({"ref": ref[pid], "dependsOn": sorted(on)})
    rp = pkgs[root]
    ts = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(lock_path, "rb") as fh:
        lock_sha = hashlib.sha256(fh.read()).hexdigest()
    bom = {"bomFormat": "CycloneDX", "specVersion": SBOM_SPEC, "version": 1,
           "metadata": {"timestamp": ts,
                        "tools": {"components": [{"type": "application", "name": "imvscan packaging/pkgtool.py sbom"}]},
                        "component": {"type": "application", "bom-ref": purl("imvscan", rp["version"]),
                                      "name": "imvscan", "version": version, "purl": purl("imvscan", rp["version"]),
                                      "licenses": [{"expression": rp.get("license") or "NOASSERTION"}]},
                        "properties": [{"name": "imvscan:target", "value": triple},
                                       {"name": "imvscan:commit", "value": commit},
                                       {"name": "imvscan:cargo_lock_sha256", "value": lock_sha},
                                       {"name": "imvscan:resolver", "value": "cargo metadata --locked --filter-platform (default features, dev-dependencies excluded)"},
                                       {"name": "imvscan:status", "value": "PREVIEW, experimental; not for production use"}]},
           "components": comps, "dependencies": deps}
    body = json.dumps(bom, sort_keys=True, separators=(",", ":")).encode()
    bom["serialNumber"] = "urn:uuid:" + str(uuid.UUID(bytes=hashlib.sha256(body).digest()[:16], version=5))
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return len(comps)


def sbom_violations(bom, lock):
    out = []
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != SBOM_SPEC:
        out.append(f"S1 not CycloneDX {SBOM_SPEC}")
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", str(bom.get("serialNumber", ""))):
        out.append("S1 serialNumber is not a urn:uuid")
    mc = bom.get("metadata", {}).get("component", {})
    if mc.get("name") != "imvscan" or "PREVIEW" not in json_props(bom).get("imvscan:status", ""):
        out.append("S2 metadata component is not the PREVIEW imvscan build")
    comps = bom.get("components") or []
    if not comps:
        out.append("S3 no components")
    refs = {mc.get("bom-ref")}
    names = set()
    for c in comps:
        r = c.get("bom-ref")
        if r in refs:
            out.append(f"S3 duplicate component {r}")
        refs.add(r)
        names.add(c.get("name"))
        if str(r).startswith("pkg:cargo/"):
            lp = lock.get((c.get("name"), c.get("version")))
            if lp is None:
                out.append(f"S4 {r} is not in Cargo.lock")
            elif lp.get("checksum") and [h.get("content") for h in c.get("hashes", [])] != [lp["checksum"]]:
                out.append(f"S4 {r} SHA-256 differs from Cargo.lock")
            if c.get("purl") != r:
                out.append(f"S4 {r} purl differs from bom-ref")
    for k in SBOM_KEY_CRATES:
        if k not in names:
            out.append(f"S5 key dependency {k} missing")
    for d in bom.get("dependencies") or []:
        for t in [d.get("ref")] + list(d.get("dependsOn", [])):
            if t not in refs:
                out.append(f"S6 dependency reference {t} has no component")
    if not bom.get("dependencies"):
        out.append("S6 no dependency graph")
    return out


def json_props(bom):
    return {p.get("name"): p.get("value") for p in bom.get("metadata", {}).get("properties", [])}


def sbom_check(path, lock_path="Cargo.lock"):
    import json
    with open(path, encoding="utf-8") as fh:
        bom = json.load(fh)
    v = sbom_violations(bom, lock_packages(lock_path))
    for line in v:
        print(f"sbom: {path}: {line}")
    if v:
        return 1
    req = sum(1 for c in bom["components"] if c.get("scope") == "required")
    print(f"sbom: OK ({path}: {len(bom['components'])} components, {req} in the binary)")
    return 0


def sbom_self_test(path, lock_path="Cargo.lock"):
    import copy
    import json
    with open(path, encoding="utf-8") as fh:
        base = json.load(fh)
    lock = lock_packages(lock_path)
    if sbom_violations(base, lock):
        print("sbom self-test: the real SBOM must pass first")
        return 1
    cargo = [i for i, c in enumerate(base["components"]) if c["bom-ref"].startswith("pkg:cargo/") and c.get("hashes")]
    i = cargo[0]

    def mut(fn):
        m = copy.deepcopy(base)
        fn(m)
        return m
    cases = [
        ("wrong format", mut(lambda m: m.update(specVersion="1.4"))),
        ("hash altered", mut(lambda m: m["components"][i]["hashes"][0].update(content="0" * 64))),
        ("version not locked", mut(lambda m: m["components"][i].update(version="999.0.0", **{"bom-ref": "pkg:cargo/x@999.0.0", "purl": "pkg:cargo/x@999.0.0"}))),
        ("component dropped", mut(lambda m: m["components"].pop(i))),
        ("key crate missing", mut(lambda m: m.update(components=[c for c in m["components"] if c["name"] != "rusqlite"]))),
        ("no components", mut(lambda m: m.update(components=[]))),
        ("not marked as preview", mut(lambda m: m["metadata"].update(properties=[]))),
    ]
    bad = [n for n, m in cases if not sbom_violations(m, lock)]
    if bad:
        print("sbom self-test: FAIL, mutations not detected: " + ", ".join(bad))
        return 1
    print(f"sbom self-test: OK ({len(cases)} mutations detected)")
    return 0


def opts(argv, names):
    o = {}
    it = iter(argv)
    for a in it:
        if not a.startswith("--") or a[2:] not in names:
            raise SystemExit(f"pkgtool: unknown argument {a}")
        o[a[2:].replace("-", "_")] = next(it, None)
    return o


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, rest = argv[1], argv[2:]
    m = load()
    if cmd == "validate":
        v = violations(m)
        for line in v:
            print("manifest: " + line)
        if v:
            return 1
        n = {t: len(entries(m, t)) for t in TARGETS}
        print(f"manifest: OK ({len(m['path'])} records; entries deb {n['deb']}, rpm {n['rpm']}, portable {n['portable']})")
        return 0
    if cmd == "self-test":
        return self_test()
    if cmd == "sbom-check":
        o = opts(rest, {"file", "lock"})
        return sbom_check(o["file"], o.get("lock") or "Cargo.lock")
    if cmd == "sbom-self-test":
        o = opts(rest, {"file", "lock"})
        return sbom_self_test(o["file"], o.get("lock") or "Cargo.lock")
    v = violations(m)
    if v:
        print("pkgtool: manifest invalid:\n  " + "\n  ".join(v))
        return 1
    if cmd == "stage":
        o = opts(rest, {"target", "out", "binary", "updater", "version", "db-schema", "provenance", "test-fail", "test-template-rev"})
        stage(m, o["target"], o["out"], o["binary"], o["updater"], o["version"], int(o["db_schema"]), o["provenance"],
              o.get("test_fail"), o.get("test_template_rev"))
        return 0
    if cmd == "deb":
        o = opts(rest, {"stage", "version", "out"})
        build_deb(m, o["stage"], o["version"], o["out"])
        return 0
    if cmd == "spec":
        o = opts(rest, {"stage", "version", "out"})
        build_spec(m, o["stage"], o["version"], o["out"])
        return 0
    if cmd == "sbom":
        o = opts(rest, {"target-triple", "version", "epoch", "commit", "out"})
        n = sbom_build(o["target_triple"], o["version"], o["epoch"], o["commit"], o["out"])
        print(f"pkgtool: SBOM {o['out']} ({n} components)")
        return 0
    if cmd == "inventory":
        o = opts(rest, {"target"})
        sys.stdout.write(inventory_text(m, o["target"]))
        return 0
    if cmd == "script":
        o = opts(rest, {"target", "version", "db-schema", "name"})
        if o["name"] == "purge-data":
            sys.stdout.write(purge_helper(m, o["target"], o["version"], int(o["db_schema"])))
        else:
            sys.stdout.write(maintainer_script(m, o["target"], o["version"], int(o["db_schema"]), o["name"]))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (ManifestError, OSError, KeyError, subprocess.CalledProcessError) as e:
        print(f"pkgtool: ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
