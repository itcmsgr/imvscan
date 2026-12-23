<!-- SPDX-License-Identifier: MPL-2.0 -->
# Packages

**Status:** PREVIEW, experimental. Builds are release candidates named `<version>~rc<N>`, except the final build
below, and their descriptions say that they are not for production use. Nothing here publishes, signs or tags.

## One manifest

`packaging/manifest.toml` is the single source of truth: every installed path with its kind,
class, mode, owner, targets and purge rule. `packaging/pkgtool.py` generates
from it, for each target:

| Output | How |
|---|---|
| DEB | staged tree + `DEBIAN/{control,md5sums,preinst,postinst,prerm,postrm}`, `dpkg-deb --root-owner-group` |
| RPM | generated spec (`%attr`, `%dir`, `%license`, scriptlets) built by the distribution `rpmbuild` from the same staged tree (`packaging/rpm-build.sh`, EL container or EL lab VM) |
| Portable | `imvscan-<version>-x86_64-linux-musl.tar.gz`: the static musl binary in the same layout below one directory, `README.portable.md` |
| Scripts | maintainer scripts and RPM scriptlets from one function library (`scripts/pkg-lifecycle.sh`) plus generated variables: no path or mode literal of their own |
| Helper | `/usr/libexec/imvscan/imvscan-purge-data` (`scripts/purge-data.sh`) |
| Inventory | `inventory-<target>.tsv`: the expected payload and created directories, which the tests compare with `dpkg -L`, `rpm -ql` and `tar -t` |

`make packaging-check` validates the manifest (no world-writable or set-uid entry, restrictive
`secrets.d`, state never deleted by a package operation, unique absolute paths, sources present)
and proves each rule rejects a mutated manifest. It also requires (rule M18) that every bundled rule source has its licence
in the DEB copyright file and in the RPM License tag. Both are generated from the records of the source: `bundle.toml`, `LICENSE` and
its provider definition in `data/feeds`.

## Build

```sh
make packaging                      # = packaging/build.sh --build --out target/packages --exp 1 --test-variants
packaging/rpm-build.sh target/packages/rpm-input target/packages     # in an EL9 container or VM
```

Binaries: glibc 2.34 floor (`cargo zigbuild`, as `make build-glibc234`) for DEB and RPM; static
musl for the portable archive. Debug sections are stripped (symbols kept for backtraces). Build
paths are remapped. Each artifact carries `/usr/share/doc/imvscan/BUILD-PROVENANCE`: product,
version, package version, commit, tree identity (`scripts/ci/tree-id.sh`), build state
(CLEAN, DIRTY or UNKNOWN; never guessed), target, compiler, profile, binary SHA256, source date.
`SHA256SUMS` lists the release artifacts only. Reproducibility: `SOURCE_DATE_EPOCH` (HEAD commit
time), sorted archives, numeric root owners, `gzip -n`; `packaging/tests/repro.sh` builds one
commit twice in different directories, each with an own empty compiler cache, and compares every artifact
byte for byte. Local symbols that zig names after its compiler thread (`__anon_NUMBER`) are removed;
`static.sh` refuses a binary that has one.

## Final build

The packaging workflow builds candidates, unless it is started by hand with `final=true`:

```sh
gh workflow run packaging.yml --ref main -f final=true
gh run list --workflow packaging.yml --event workflow_dispatch --limit 1    # the run number
gh run watch RUN --exit-status
gh run download RUN --name release-files --dir release-files
packaging/release-files.py check release-files
```

It builds `<version>` with `build.sh --final`, builds the RPM from the same input, and runs every test of the workflow on
these files. Only when all jobs passed does the last job run `release-files.py collect`: it takes exactly the release files
from the tested artifact, compares each with the list that the tests used, refuses a candidate, an unclean tree or another
commit, and writes `MANIFEST.json` and `SHA256SUMS` over all of them. The artifact `release-files` stays for 30 days. The
workflow has no write permission: it creates no tag and no release. The owner publishes the files of this artifact, unchanged.

## Download names

A release carries each package twice: under its versioned name and, byte for byte the same, under a fixed name.
The path `releases/latest/download/` of the repository, followed by such a name, therefore always gives the package of the
latest release, and no user has to search for a file. `downloads.tsv` is the one list of these names.

| Step | What it does |
|---|---|
| `sums.sh DIR` | Copies the built files to their fixed names, writes `SHA256SUMS` over both names and checks the result. Nothing is built again |
| `downloads.sh check --complete DIR` | Fails when a copy is missing, differs from its versioned file or is not in `SHA256SUMS`. Part of `static.sh` and of the RPM job |
| `make docs-check` | Every download link in the documents is a name from this list, and the rows of the README marked as tested equal the lifecycle matrix |
| `make published-check VERSION=X.Y.Z DIGEST=SHA256` | After publication, by hand: downloads the fixed names without credentials and compares them with the `SHA256SUMS` that the owner approved |

The digest of `SHA256SUMS` stands for every file of the release, so the owner approves one value. Upload all files that it
lists, `SHA256SUMS` itself, and nothing that was built later. The links work only for a release that is not marked as a
pre-release. Release 0.1.0 had a second list, `SHA256SUMS-latest`, because its `SHA256SUMS` was written before the
fixed names existed. Later releases do not need it.

## Installer

`install.sh` is copied unchanged into every release directory and listed in SHA256SUMS. It checks the system and
the package, installs the packages recorded for the role `installer` in `prereqs.tsv` that are missing, installs
the DEB or RPM with apt-get, dnf or zypper, and tests the installed program. `--check` changes nothing. It works
from local files, adds no repository or key and enables nothing. Operator guide:
`docs/operations/INSTALLATION.md`. The rows in the script and in `prereqs.tsv` must be equal
(`make packaging-check`). RPM packages are not signed, so zypper runs with `--allow-unsigned-rpm`, after the
checksum of the package was verified.

## Install semantics

* Pre-install: kernel 5.14 and glibc 2.34 floors (portable: kernel only); schema guard (a
  database newer than the incoming version refuses the install, so a downgrade never strands
  data); a running `imvscan` refuses an upgrade or removal (jobs are never killed).
* Post-install: persistent directories created when missing with the manifest mode, never
  re-moded; configuration validated read-only; an older state database is migrated
  automatically (DEB postinst, RPM %posttrans: `imvscan db migrate --if-needed --lock-timeout 30`,
  with a backup next to the database). A refused or failed migration does not fail the package
  transaction: the message is printed, the database stays at its old schema, and
  `report health`, `doctor`, `status` and the metrics show it as pending (refused) or failed. A failed
  migration is also recorded in `state.sqlite.migration.json`; a refusal is not.
* Nothing is enabled, started or scheduled; no units, timers, cron files or provider data ship.
* No package ships a file below `/etc` (manifest rule M11), so there is no dpkg conffile and no
  RPM `%config` file. The template is `/usr/share/imvscan/examples/imvscan.toml`; `imvscan.toml` and
  `conf.d/*.toml` belong to the administrator.
* Upgrade from 0.1.0, which shipped `imvscan.toml`: the file stays as it is, edited or not, and
  nothing asks. dpkg keeps it as an obsolete conffile. rpm would delete it or rename it to
  `.rpmsave` together with the old package, so `%pre` gives the file a second name (hard link) and
  `%posttrans` puts it back. A transaction killed between the two leaves only the second name: the program
  then warns in every command that reads the configuration, `doctor` shows a warning, and `install.sh` or a
  reinstallation puts the file back. `%ghost` is not used: rpm deletes a ghost file when the package is
  removed.
* Remove keeps `/etc/imvscan` and `/var/lib/imvscan`.
* Purge: `dpkg --purge` removes `imvscan.toml` if dpkg still has it on record from version 0.1.0 (also one that the
  administrator wrote later at that path) and empty administrator directories, and **keeps
  operational data** (approved rule: a package purge keeps data). Data is deleted only by the
  explicit two-step helper, run before removing the package (also the documented RPM purge):

  ```sh
  /usr/libexec/imvscan/imvscan-purge-data --plan [--config]
  /usr/libexec/imvscan/imvscan-purge-data --apply --confirm <plan digest> [--config]
  ```
* Owners are root:root in this slice; the service identities follow with the identity guard.

## SBOM

Every build writes one CycloneDX 1.5 JSON SBOM per binary next to the artifacts
(`imvscan-<version>-x86_64-linux-{gnu,musl}.cdx.json`, listed in SHA256SUMS). It is generated by
`pkgtool.py sbom` from `cargo metadata --locked --filter-platform <target>`: the graph cargo
actually resolves for that target with the default features the build uses, dev-dependencies
excluded. Crates in the binary have scope `required`; build scripts' dependencies and proc-macros
have scope `excluded` with the reason. Each crate carries its Cargo.lock SHA-256; the SQLite
amalgamation that libsqlite3-sys compiles in (feature `bundled`) is listed with the version and
hash read from its source. The timestamp is SOURCE_DATE_EPOCH and the serial number is derived from
the content, so two builds of one commit give the same bytes. `static.sh` checks rules S1-S6
(`pkgtool.py sbom-check`); `pkgtool.py sbom-self-test` proves each rule rejects a mutation.

## Toolchain (CI-ZIG-01)

`packaging/toolchain.toml` pins zig (PyPI wheel and its SHA-256) and cargo-zigbuild (version and
crates.io checksum). `ci-setup.sh build` installs with `pip --require-hashes` and `cargo install
--locked`; `build.sh --build` refuses another zig version. `packaging/tests/toolchain.py verify`
(scheduled and manual packaging runs) proves the pins against independent published sources: the
PyPI published hash, the minisign-signed ziglang.org release (pinned Zig key) whose files equal the
wheel's zig tree byte for byte, and the crates.io checksum. Its offline self-test runs in
`make packaging-check`.

## Prerequisites (recorded, installed automatically)

Every tool a CI role needs is recorded once, per package-manager family, in
`packaging/prereqs.tsv`, and installed automatically: `packaging/tests/ci-setup.sh ROLE` installs
exactly its row, and every container job starts with a checkout-prerequisite step (tar, gzip for
`actions/checkout` on minimal images) that `make workflow-check` compares with the record (W5, W6).
A role without a record for its package manager fails closed; `-` records that the base image is
enough. The package's own runtime dependencies are never listed or preinstalled: they come from the
package metadata (Depends/Requires).
Minimized images (`ubuntu:24.04`) are restored to normal dpkg behaviour by `ci-setup.sh lifecycle`;
`lifecycle.sh` refuses to run (PRECONDITION) while a dpkg `path-exclude` is active.

## Tests

See `packaging/tests/README.md`. Known limit of the build-host `--root` mode (fakeroot,
not root): signature generation directories are created 0550, and fakeroot does not grant real
write permission, so the purge-data apply cases FAIL there; they pass as real root (CI containers,
lab VMs). Owner decision 2026-12-20: documented, the shipped helper is not changed. Every case is an automated regression test with counted
verdicts; a run that executed nothing, or only skipped, never passes.

## lintian suppressions (CI)

`unstripped-binary-or-object` (symbols kept for backtraces in preview builds), `embedded-library`
(SQLite is bundled by design), `non-standard-dir-perm` and `non-standard-file-perm`
(`/etc/imvscan` 0750 and its configuration 0640 are deliberate).
