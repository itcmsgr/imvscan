<!-- SPDX-License-Identifier: MPL-2.0 -->
# Installation

**Status:** PREVIEW, experimental. Not for production use.

A release contains `install.sh`, `SHA256SUMS`, a DEB, an RPM and a portable archive. The installer checks
the system and the package, installs what is missing with the package manager of the distribution, and then tests the
installed program. It uses local files only: it downloads no iMVScan file, adds no repository or key, and enables no
service or timer. No part of iMVScan schedules a scan: the two timers in the package, both switched off, update signature files and do maintenance between scans.

## Requirements

| | |
|---|---|
| Architecture | x86_64 |
| Kernel | 5.14 or newer |
| glibc | 2.34 or newer (portable archive: not needed) |
| Free space | at least 64 MiB in `/var/lib`, besides the package. Reports and imports of rules need [more](REPORTS.md) |
| Distribution | Debian or Ubuntu (apt), RHEL and compatible (dnf), SUSE (zypper) |

The installer names a distribution version that is not in the installation test list and continues, if the checks pass.
On other systems it stops; use the portable archive there.

> [!WARNING]
> **SUSE: read this before you switch on a timer.** SUSE validation currently covers package installation, upgrade and removal in container environments. Full systemd service isolation and reboot validation remain pending.
> Tested in containers: SUSE Linux Enterprise Server 15 SP7 and 16.0 (BCI images of the vendor), and openSUSE Leap 15.6 and 16.0.
>
> On SUSE the three services of iMVScan could read `/etc/shadow` and `/etc/gshadow`. Both timers of the package are off by default.
> Before you switch one on, read [SUSE: close the password files](HOSTING_GUIDE.md#suse-close-the-password-files).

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

### Release verification

**Release verification:** This preview release provides SHA-256 checksums for integrity verification. Cryptographic release signatures are not yet available.

The checksum shows that a file is complete and equal to the one in the
list. It does not show who made it. So take the package, `install.sh` and `SHA256SUMS` only from the release page of the project, over https.

Signed updates of the detection rules are not available in this version either. New rules come with a new package of iMVScan.

### What is installed besides iMVScan

Only packages of the distribution that the installer uses and that are missing: `coreutils`, `grep` and `sed`. Almost every system has them already.

The packages name what iMVScan itself needs, and the package manager installs it. A scan needs only glibc.
Downloads with `imvscan-update` also need the package `ca-certificates`. Our packages do not install it: install it yourself if it is missing.
The RPM also requires `coreutils`, `findutils` and `sed`. Its installation scripts and the command that removes the scan data use them.
On Debian and Ubuntu these tools are part of every system.

ClamAV is not needed. If it is installed, the installer says so and leaves it alone. iMVScan does not use its databases.

### The outcome check

After the installation, and on every later run, the installer tests the installed program: version, `imvscan doctor`,
active detection rules with their digests, and a scan of two small files that it creates in `/var/tmp` and deletes
again. One contains the text of a web shell and must be reported; the other must not. The files are never run. The scan
uses a copy of the active rules below its own root, so your scan history, findings and metrics do not change.

You can repeat the test of the scanner at any time with `imvscan selftest`. It runs a real scan with its own small rules on its own
test files in a private temporary directory: hash, literal and YARA match, the EICAR test file, files that must not match, the
report and the exit codes. Then it says whether the installed rules are active. A passed test proves that this scanner works on
test files. It says nothing about malware on the server. It needs no network and no root, reads none of your files and changes
neither history, cache, reports nor metrics.

The last lines of `imvscan doctor` give the state and the next step:

| State | Exit code | Meaning |
|---|---|---|
| `READY` | 0 | Everything is in place. The free disk space is not checked |
| `INITIALIZATION REQUIRED` | 0 | Nothing is broken. No scan has run yet; the first scan prepares what is missing |
| `WARNING` | 0 | Scans work, but the lines marked WARN need attention |
| `FAILURE` | 3 | Something is missing or damaged; the lines marked FAIL say what |

`doctor` does not compare the installed program with its package, because iMVScan starts no other program. The line
`package_files` names the command that does: `dpkg --verify imvscan` (Debian, Ubuntu) or `rpm -V imvscan`. No output means no
difference. It compares with the records on the same machine, so it finds damage, not a careful attacker with root rights.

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
rpm asks nothing. Four details follow from the older package:

- On Debian and Ubuntu, `apt-get purge imvscan` can delete `/etc/imvscan/imvscan.toml` if version 0.1.0 was ever installed
  since the last purge: also a file that you edited, or that you created yourself under a later version. Copy it before
  a purge, or keep your settings in `/etc/imvscan/conf.d`: a purge deletes no file there. If version 0.1.0 was never
  installed, a purge keeps `imvscan.toml` too.
- After a return to version 0.1.0, that version treats the file as its own again. If you created or edited it, rpm keeps
  your file and writes the one of version 0.1.0 as `imvscan.toml.rpmnew`. dpkg asks only if you created the file under a later
  version; `--force-confold` keeps yours.
- An RPM upgrade from 0.1.0 with an edited file prints `warning: /etc/imvscan/imvscan.toml saved as
  /etc/imvscan/imvscan.toml.rpmsave`. This message comes from rpm itself while it removes the old package. The last step of the
  upgrade puts your file back and says `your configuration /etc/imvscan/imvscan.toml was kept unchanged`. You need to do nothing.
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
| `imvscan doctor: exit 3` | Run `sudo imvscan doctor`; each failed check names its cause |

## Remove

```sh
sudo apt-get remove imvscan      # or: dnf remove imvscan, zypper remove imvscan
```

This keeps `/etc/imvscan` and `/var/lib/imvscan`. **Scans that you scheduled yourself, for example with cron, are not removed: delete these
entries by hand.** Otherwise they fail every day. If you switched on a timer of iMVScan (signature updates or maintenance), the removal stops it and switches it
off; after a new installation you switch it on again. An upgrade or a reinstallation leaves it as it is.

`apt-get purge imvscan` also keeps `/var/lib/imvscan` with the reports, the signatures and the scan history, and your files in `/etc/imvscan`. It says
what is still there and how to delete it. One exception: if version 0.1.0 was ever installed, a purge can delete `/etc/imvscan/imvscan.toml`. Copy it first.

To delete the data as well, use the separate tool **before** you remove the
package. It first shows a plan, and deletes only with the digest of that plan:

```sh
sudo /usr/libexec/imvscan/imvscan-purge-data --plan            # add --config to include /etc/imvscan
sudo /usr/libexec/imvscan/imvscan-purge-data --apply --confirm <plan digest>
```

After the removal the tool is gone as well. Then delete the two directories yourself; the removal shows the command:

```sh
sudo rm -rf /etc/imvscan /var/lib/imvscan      # settings, reports, signatures and history: gone for good
```

## Without installation

[imvscan-linux-x86_64.tar.gz](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz) runs from any directory, without root and without glibc. See
`README.portable.md` in the archive.
