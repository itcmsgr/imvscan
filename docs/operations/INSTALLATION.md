<!-- SPDX-License-Identifier: MPL-2.0 -->
# Installation

**Status:** PREVIEW, experimental. Not for production use.

A release contains `install.sh`, `SHA256SUMS`, a DEB, an RPM and a portable archive. The installer checks
the system and the package, installs what is missing with the package manager of the distribution, and then tests the
installed program. It uses local files only: it downloads no iMVScan file, adds no repository or key, and enables no
service or timer.

## Requirements

| | |
|---|---|
| Architecture | x86_64 |
| Kernel | 5.14 or newer |
| glibc | 2.34 or newer (portable archive: not needed) |
| Free space | about 64 MiB in `/var/lib`, besides the package |
| Distribution | Debian or Ubuntu (apt), RHEL and compatible (dnf), SUSE (zypper) |

The installer names a distribution version that is not in the installation test list and continues, if the checks pass.
On other systems it stops; use the portable archive there.

## Install

Download the package for your system, `install.sh` and `SHA256SUMS` into one directory. These links always give the latest
release:

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb     # Debian, Ubuntu
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm    # RHEL and compatible, SUSE
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/install.sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/SHA256SUMS
```

You need only one of the two packages. Every package is in the release a second time, under a name with its version. Both
files are identical, and `SHA256SUMS` lists both.

```sh
sh install.sh --check        # changes nothing; shows what would be installed
sudo sh install.sh
```

| Option | Meaning |
|---|---|
| `--check` | Check only. Works without root; some checks are then limited |
| `--offline` | Use no repository. Stops if a prerequisite is missing |
| `--package FILE` | Choose the package, when the directory has more than one |

| Exit code | Meaning |
|---|---|
| 0 | Installed and verified. With `--check`: can be installed |
| 1 | A change failed. The last lines say what was done and what was not |
| 2 | Wrong option |
| 3 | Stopped before any change |
| 4 | The package is installed, but the outcome check failed |

The checksum shows that a file is complete and unchanged since `SHA256SUMS` was written. It does not show who wrote it:
preview releases are not signed. Get `SHA256SUMS` from a source that you trust.

### What is installed besides iMVScan

Only packages of the distribution that the installer uses and that are missing: `coreutils`, `grep` and `sed`. Almost every system has them already.

The packages name what iMVScan itself needs, and the package manager installs it. The program needs only glibc.
The RPM also requires `coreutils`, `findutils` and `sed`. Its installation scripts and the command that removes the scan data use them.
On Debian and Ubuntu these tools are part of every system.

ClamAV is not needed. If it is installed, the installer says so and leaves it alone. iMVScan does not use its databases.

### The outcome check

After the installation, and on every later run, the installer tests the installed program: version, `imvscan doctor`,
active detection rules with their digests, and a scan of two small files that it creates in `/var/tmp` and deletes
again. One contains the text of a web shell and must be reported; the other must not. The files are never run. The scan
uses a copy of the active rules below its own root, so your scan history, findings and metrics do not change.

## Upgrade and repair

Run the installer of the new release. It can be repeated at any time:

- An older version is upgraded. Configuration and data are kept; the state database is migrated with a backup.
- The same version is left alone, or reinstalled if program files are missing or changed.
- A newer version is never replaced by an older one.

**Your configuration.** The packages install no file in `/etc/imvscan`. iMVScan works with its built-in values. To change
one, copy the template `/usr/share/imvscan/examples/imvscan.toml` to `/etc/imvscan/imvscan.toml` and edit the copy, or put
only your settings in `/etc/imvscan/conf.d/NAME.toml`. No package operation asks about these files, changes them or renames
them.

Version 0.1.0 installed `imvscan.toml` as a file of the package. The upgrade leaves it as it is, edited or not, and dpkg or
rpm asks nothing. Three details follow from the older package:

- On Debian and Ubuntu, `apt-get purge imvscan` can delete `/etc/imvscan/imvscan.toml` if version 0.1.0 was ever installed
  since the last purge: also a file that you edited, or that you created yourself under a later version. Copy it before
  a purge, or keep your settings in `/etc/imvscan/conf.d`: a purge deletes no file there. If version 0.1.0 was never
  installed, a purge keeps `imvscan.toml` too.
- After a return to version 0.1.0, that version treats the file as its own again. If you created or edited it, rpm keeps
  your file and writes the one of version 0.1.0 as `imvscan.toml.rpmnew`. dpkg asks only if you created the file under a later
  version; `--force-confold` keeps yours.
- If an RPM upgrade from 0.1.0 is killed before its last step, `imvscan.toml` is missing and your configuration is in
  `/etc/imvscan/.imvscan.toml.kept-by-upgrade`. iMVScan then works with its built-in values; every scan and
  `imvscan doctor` say so. To repeat the upgrade does not help, because the new version is already on record. Do one of these:
  - Run `install.sh` again. It puts the file back, unless a different `imvscan.toml.rpmsave` makes the choice unclear. It
    never overwrites an existing file.
  - Install the package again: `dnf reinstall ./imvscan-x86_64.rpm`, or
    `zypper install --force --allow-unsigned-rpm ./imvscan-x86_64.rpm`.
  - Rename the file: `mv -n /etc/imvscan/.imvscan.toml.kept-by-upgrade /etc/imvscan/imvscan.toml`.

## If it fails

The last lines give the state of the prerequisites, the package and the outcome check. After correcting the cause, run the
installer again.

| Message | What to do |
|---|---|
| `the package manager is busy` | Wait for the named process. Do not delete the lock file |
| `wrong checksum` | Copy the file again from the release |
| `incompletely installed` | Use the command that the installer shows |
| `imvscan doctor: exit 3` | Run `imvscan doctor`; each failed check names its cause |

## Remove

```sh
sudo apt-get remove imvscan      # or: dnf remove imvscan, zypper remove imvscan
```

This keeps `/etc/imvscan` and `/var/lib/imvscan`. To delete the data as well, use the separate tool **before** you remove the
package. It first shows a plan, and deletes only with the digest of that plan:

```sh
sudo /usr/libexec/imvscan/imvscan-purge-data --plan            # add --config to include /etc/imvscan
sudo /usr/libexec/imvscan/imvscan-purge-data --apply --confirm <plan digest>
```

## Without installation

[imvscan-linux-x86_64.tar.gz](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz) runs from any directory, without root and without glibc. See
`README.portable.md` in the archive.
