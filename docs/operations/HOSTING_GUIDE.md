<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Hosting guide

How to use iMVScan 0.3.0 on servers with websites. Do the [first scan](FIRST_SCAN.md) before you use this page.

The commands are for an installation from the DEB or RPM. With the portable archive, replace `sudo imvscan` with
`./usr/bin/imvscan --root "$PWD"`, and run it as a user who can read the files.

**What was tested.** We ran the scan and report commands with the portable archive of a pre-release build of 0.3.0 on small test directories, but not
the [comparison with an official release](#compare-with-the-official-release) and not `imvscan-update`. We did not
test the steps of this guide on a server with cPanel, Plesk, DirectAdmin or another control panel. Release candidate 2 scanned `/usr` and `/opt` of one
server with Plesk; the files that it reported are in [Detection rules](DETECTION_RULES.md). All paths below are examples: check them on your server.

## Find the website directory

| Server | Usual directory of a website | Status |
|---|---|---|
| cPanel | `/home/USER/public_html`; other domains of the account can be in other directories of `/home/USER` | example, not tested |
| Plesk | `/var/www/vhosts/DOMAIN/httpdocs`; other domains and subdomains can have their own directory | example, not tested |
| DirectAdmin | `/home/USER/domains/DOMAIN/public_html` | example, not tested |
| No control panel | the `DocumentRoot` (Apache) or `root` (nginx) of the site | read it in the configuration of the web server |

An administrator can change these directories. The panel or the configuration of the web server shows the real one.

Symbolic links below a scanned directory are not followed. The report counts them. If a link leads to files of the website, scan its target too.

## Choose what to scan

```sh
# one domain
sudo imvscan scan --format human /home/USER/public_html

# one account, with all its domains, mail and other files
sudo imvscan scan --format human /home/USER

# several domains in one report
sudo imvscan scan --format human /home/USER1/public_html /home/USER2/public_html

# the same directory of every account
sudo sh -c 'imvscan scan --format human /home/*/public_html'
```

The last command starts a shell as root, so that `*` finds every account. Without `sh -c`, your own shell looks for the directories. It leaves out
accounts that you cannot enter, and there is no message about it.

- This version has no option to leave out a directory. Name the directories that you want.
- Other file systems below a scanned directory are left out and counted. `--cross-mounts` includes them, but not network file systems
  (NFS, SMB, Ceph, sshfs and others): the report names each one. To scan a share, give its directory: `imvscan scan --format human /mnt/share`. A FUSE file system of a type
  that iMVScan does not know as a network one, and a local file system on top of a share (overlay), are entered. The report
  names the FUSE file systems that were entered, at most ten, under "attention". It does not know 9p, GPFS and BeeGFS as network
  file systems: with `--cross-mounts` they are entered like a local disk, without a line in the report.
- On a busy server, start the scan with low priority: `sudo nice -n 19 ionice -c 3 imvscan scan --format human /home/USER`.

## Your software

The same rules are used for every website. iMVScan does not scan databases. If you have the official release on the machine, it can also
compare WordPress, Joomla, Drupal and PrestaShop with it: see [below](#compare-with-the-official-release).

| Software | Scan | Also look at |
|---|---|---|
| WordPress | the whole directory of the site, not only `wp-content` | PHP files in `wp-content/uploads`: this directory is for media |
| WooCommerce | as WordPress | orders and settings are in the database, which is not scanned |
| Joomla | the whole directory of the site | PHP files in `images` |
| Drupal | the project directory, also if the web server uses only its subdirectory `web` | PHP files in `sites/default/files` |
| PrestaShop | the whole directory of the shop | PHP files in `img` and `upload` |
| Own PHP application | the whole project, with `vendor` and upload directories | directories where the web server can write |

To see files that are unusual by their place or name, for example PHP code in an upload directory or in a file that is named like an image:

```sh
sudo imvscan scan --full --observations --format human /home/USER/public_html
```

An observation is not a detection, and such a file is not always malware. Some plugins put small `index.php` files there. Look at each one.

Some official plugins match a rule. See [known false positives](DETECTION_RULES.md#limits).

### Compare with the official release

```sh
sudo imvscan scan --cms-reference /root/references/wordpress-7.2 --format human /home/USER/public_html
```

The report names files of the program that are modified, missing or unexpected. iMVScan downloads nothing: get the same version from the publisher
first, and keep it in a directory that only root can write. [Reports](REPORTS.md#comparison-with-an-official-wordpress-joomla-drupal-or-prestashop-release) has the steps. `VERIFIED` means only equal to
your reference, and a difference is no detection.

## Watch a website for changes

A baseline records what a directory is like now. Make it when you know that the website is in order:

```sh
sudo imvscan baseline create site1 /home/USER/public_html
sudo imvscan scan --format human --baseline site1
```

The second command scans the same directory and names what is different. Output of a test, after we added a file:

```text
BASELINE INTEGRITY: site1 4 VERIFIED, 0 MODIFIED, 1 UNEXPECTED, 0 MISSING, 0 UNVERIFIABLE
...
    UNEXPECTED   detection: NO DETECTION: /var/tmp/example/site1/public_html/new.php
```

Updates and normal work cause differences too. For scripts, `--fail-on-change` gives exit code 5 if there is a difference and nothing else was found.

## Scan every day with cron

iMVScan schedules no scan. The timers in the package update signature files and do maintenance. For a daily scan, write this file yourself, `/etc/cron.d/imvscan-scan`, with your
own address and directory:

```text
MAILTO=admin@example.com
30 2 * * * root nice -n 19 ionice -c 3 /usr/bin/imvscan scan --format human --output /var/lib/imvscan/daily-scan.txt /path/to/website || echo "iMVScan ended with exit code $?. Report: /var/lib/imvscan/daily-scan.txt"
```

The scan runs at 02:30 with low priority and replaces the report file each time. Only one scan runs at a time: if you start several, add
`--wait-admission 3600` to each, or a scan that finds another one running ends with exit code 2 and scans nothing. cron sends a mail only if there is output:

| Exit code | Mail | Meaning |
|---|---|---|
| 0 | none | no malware rule matched, and no file in scope was left incomplete. There can be other findings: see below. This does not prove that the website is clean |
| 1 | yes | files to review: read the report, then [After a detection](#after-a-detection) |
| 2 | yes | no malware rule matched, but the scan was incomplete: see [After an incomplete scan](#after-an-incomplete-scan). Or the scan did not start, and the message says "scan DEFERRED": the report file is then from an earlier scan |
| 3, 4 | yes | the scan did not work; the message says why. The report file can be from an earlier scan |

- **Other findings give exit code 0, so no mail comes.** These are matches of rules for possibly unwanted programs, for vulnerable versions of software and for spam.
  To see them: `sudo imvscan status` shows how many files there are, `sudo imvscan report detections` names them. To get a mail for them too, add this at the
  end of the line in `/etc/cron.d/imvscan-scan`: `; grep -m1 "with other findings, please review" /var/lib/imvscan/daily-scan.txt`.
  If the scan did not run, the report file and this line can be from an earlier scan
- Messages of the program, for example a warning about old rules, are also in the mail, with any exit code.
- No mail is no proof that the scan ran. Look at `sudo imvscan status` from time to time: it shows the last scan.
- To end the daily scan: `sudo rm /etc/cron.d/imvscan-scan`. Removing the package does not delete this file.

## Be told when a scan fails

A scan that is killed, for example because memory ran out, cannot send a message itself. `imvscan maintenance run` finds it afterwards. It
starts no scan. It names every new failure once: a scan that was killed or failed, scans that did not start because another one was
running, the disk was full or, with `governor.preset = "auto"`, the server was overloaded, and a missing report. It also removes old records, at most once a day; the newest completed scan stays.

It takes a few seconds and does not look at the load of the server, also with `governor.preset = "auto"`.

With cron, write `/etc/cron.d/imvscan-maintenance`. A mail comes only for a new failure:

```text
MAILTO=admin@example.com
5 * * * * root nice -n 19 ionice -c 3 /usr/bin/imvscan maintenance run --expect-scan-within 26 > /dev/null
```

`--expect-scan-within 26` also names it when no scan has completed for 26 hours. Every completed scan counts, also one of another
directory: it does not show that a certain website was scanned. iMVScan does not know when your scans start, so use a
number that fits them. With `state.enabled = false` there are no records of scans, so it ends with exit code 3 at every run and says why.
The watch begins with the first scan that has a record: before it, the command ends with 0, also when that first scan never comes. So look at
`imvscan status` once after the first planned time.
Or, without a mail, switch on the timer of the package:

```sh
sudo systemctl enable --now imvscan-maintenance.timer
```

As installed, the timer does not notice a scan that never started; for that, add `--expect-scan-within` as shown below.

After a new failure the service is shown as failed for about one hour, until its next run (`systemctl status imvscan-maintenance.service`).
`imvscan status` and `imvscan doctor` show the failure until a scan completes. To let the timer also expect a scan:
`sudo systemctl edit imvscan-maintenance.service`, with these three lines:

```text
[Service]
ExecStart=
ExecStart=/usr/bin/imvscan maintenance run --expect-scan-within 26
```

- The message does not say why a scan was killed. Look in the system log, for example `journalctl -k`.
- If neither cron nor the timer runs, nothing is told by itself. `imvscan status` and `imvscan doctor` say it when the timer is on and no run is
  recorded for more than three hours. Only monitoring from another machine notices it without you.

## When a service does not start

The package has three services: `imvscan-update` (download), `imvscan-update-apply` and `imvscan-maintenance`. None of them scans. After you switched on a timer,
look once whether they run:

```sh
sudo systemctl start imvscan-maintenance.service imvscan-update.service
systemctl status 'imvscan*.service'
```

`status=226/NAMESPACE` means that systemd could not set up the protection of the service, so the program was not started: no maintenance, no update. The
usual reason is an SELinux policy that does not let systemd close one of the directories with keys. `journalctl -u imvscan-update.service` names it, after
`Failed to set up mount namespacing: /run/systemd/unit-root`.
As a way out you can switch off the closed directories for all three services. Then they can read these directories and, on Debian and Ubuntu,
the password files, so write to us too:

```sh
sudo mkdir -p /etc/systemd/system/imvscan-.service.d
printf '[Service]\nInaccessiblePaths=\n' | sudo tee /etc/systemd/system/imvscan-.service.d/zz-paths.conf
sudo systemctl daemon-reload
```

To undo it, delete `zz-paths.conf` and run `sudo systemctl daemon-reload` again.

### SUSE: close the password files

On SUSE the three services could read `/etc/shadow` and `/etc/gshadow`. If SELinux is not active there (`getenforce` says `Disabled`, or the command does not
exist), you can close these files yourself. **We did not test this on SUSE:**

```sh
sudo mkdir -p /etc/systemd/system/imvscan-.service.d
printf '[Service]\nInaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow-\n' | sudo tee /etc/systemd/system/imvscan-.service.d/password-files.conf
sudo systemctl daemon-reload
sudo systemctl start imvscan-maintenance.service
systemctl status imvscan-maintenance.service
```

If the service does not start (`status=226/NAMESPACE`), undo it:

```sh
sudo rm /etc/systemd/system/imvscan-.service.d/password-files.conf
sudo systemctl daemon-reload
```

## Scan a backup

iMVScan does not unpack archives. A scan of `backup.tar.gz` can end with exit code 0, and `Not checked` then says that what is packed inside was not checked.
Unpack the backup first:

```sh
mkdir -m 700 /var/tmp/backup-check
tar -xzf backup.tar.gz -C /var/tmp/backup-check
sudo imvscan scan --format human /var/tmp/backup-check
```

- Unpack as an ordinary user, not as root, and never inside a website directory. The web server must not be able to run these files.
- Check the free space first. Delete the directory when you are finished.
- A database dump is a text file for iMVScan. The rules are not made for the content of a database.

## When to scan

### Repeated scans

A repeated scan does not read a file again if its size, its times and the rules are the same. Times are a good sign, not a proof. So
these files are read every time: files that changed less than 60 seconds before they were read, files with a time in the future, and files in memory
(`tmpfs`, for example `/dev/shm`).

In these cases a repeated scan can still miss a changed file:

- **Network drives and FUSE file systems** (NFS, SMB, sshfs): another machine or program gives the times. The same is true for FAT drives,
  where every program can set them.
- **A server that writes changed data to the disk late.** Linux does it after about 30 seconds. If somebody has raised
  `vm.dirty_expire_centisecs` or `vm.dirty_writeback_centisecs`, or if the disk is very slow, 60 seconds can be too short. See the values with
  `sysctl vm.dirty_expire_centisecs vm.dirty_writeback_centisecs`; the usual ones are 3000 and 500.
- **Containers whose files lie in memory below an overlay.**
- **Somebody with root rights** can set every time.

`sudo imvscan scan --full --format human DIRECTORY` reads every file. Use it after an incident, and regularly, for example once a week, if one of these cases is yours.

### After an incident

1. Keep evidence first: a snapshot or a copy of the files and of the logs. Do not delete anything yet.
2. If you can, scan the copy on another server. On a server where an attacker had root access, no program can be trusted, and this includes iMVScan.
3. Scan the whole account, not only the website directory.
4. Save the report outside the website, as in [step 5](FIRST_SCAN.md#5-save-the-report-as-a-page).
5. A scan does not show how the attacker came in. Check the logs, users, scheduled tasks, passwords and the database separately.

### Before a migration

Scan the website on the old server and review each match before you copy the files. Scan again on the new server. Each installation keeps its own
reports, so `report compare` does not compare two servers.

### After a clean-up

Scan **the same paths with the same settings** as before, then compare:

```sh
sudo imvscan scan --format human /home/USER/public_html
sudo imvscan report compare
```

Output of a test, after we removed a harmless file that matched our own test rule:

```text
Scan       : SCAN-1798146835413-2581992  (2026-12-24T21:13:56.471Z)
Compared   : 0 new, 0 still present, 1 gone since 2026-12-24T21:13:54.388Z (SCAN-1798146833535-2581957)
GONE (1)
  /var/tmp/example/site1/public_html/note.txt
Result     : NO MATCH — no rule matched, no file incomplete
```

`NO MATCH` in this line is no proof that the website is clean. It means only that no rule matched and no file was incomplete.
The [comparison](REPORTS.md#comparison-with-the-previous-scan) explains every list.

If the report says "no earlier scan of the same paths with the same settings to compare with", the paths or a setting such as `--max-body-size`
are different. The order of the paths does not matter.

## After a detection

1. **Do not delete the file yet.** Read the path, the rule, the author of the rule and the modification time: `sudo imvscan report detections`.
2. **Compare the file** with the same file of the official release, in the same version, or with a backup from before the problem.
3. **It is identical to the official file:** probably a [false positive](#after-a-false-positive).
4. **It is not part of the software, or it was changed:** treat it as an [incident](#after-an-incident). Keep a private copy as evidence. Then restore the
   website from a trusted source; to remove one file is often not enough.
5. Update the software, change the passwords, and scan the same paths again.

If you are not sure, ask somebody who knows the website. Do not send the file or customer data to a public place.

## After a false positive

- Leave the file as it is.
- See if it is a [known false positive](DETECTION_RULES.md#limits). If not, [report it](https://github.com/itcmsgr/imvscan/issues/new/choose) with the name of the rule, the software with its version, and the
  SHA-256. Do not attach the file.
- The next scan reports the file again: there is no list of accepted files. You can [switch off the rule](DETECTION_RULES.md#use), but then it is off
  for every file, also for real malware.

**A file of a control panel or another administration program is SUSPICIOUS.** Such programs run commands of the server, and the analysis of PHP code can also
report a data flow that cannot happen, for example in the page for the server settings (`edit/server/index.php`) of Vesta, myVesta and HestiaCP. The file is
reported in every scan, with exit code 1. Compare it with the official file of the same version:
[how to check the file](DETECTION_RULES.md#how-to-check-the-file). Do not exclude the directory.

## After an incomplete scan

`sudo imvscan report coverage` lists the files and the reason.

| Reason | What to do |
|---|---|
| `permission denied` | scan with `sudo`, or as a user who can read the files |
| `size limit` | the file is larger than 8 MiB. Often it is a log, a video or a backup. The official releases have such files too: WordPress 7.2 `wp-includes/js/dist/script-modules/vips/worker.min.js`, Joomla 6.2.2 `plugins/system/webauthn/fido.jwt`, Drupal 12.0.1 `core/assets/vendor/ckeditor5/ckeditor5.umd.js.map`. So a scan of such a site ends with exit code 2 even if every other file was checked. To check these files too, scan with a higher limit: `--max-body-size 16777216` (16 MiB) is enough for the three. With two workers a scan can then need 32 MiB more memory than with 8 MiB. For the file of WordPress the reason is then `php analysis incomplete`, and the exit code stays 2. With `--no-php-analysis` as well it is 0, but then no file is reported as suspicious because of its code: do not make this your only scan |
| `io error` | the file or one of the paths is gone, or the file system has an error |
| `php analysis incomplete` | the PHP analysis did not reach the end of the file, for example because it is larger than 4 MiB. Look at the file yourself |
| other reasons | scan again when the server is quiet. If the reason stays, [ask](https://github.com/itcmsgr/imvscan/discussions) |

`--full` does not solve this. It reads unchanged files again, but the size limit still applies, links and other file systems are still left out, and archives stay closed.
