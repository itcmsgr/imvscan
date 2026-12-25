<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Hosting guide

How to use iMVScan 0.3.0 on servers with websites. Do the [first scan](FIRST_SCAN.md) before you use this page.

The commands are for an installation from the DEB or RPM. With the portable archive, replace `sudo imvscan` with
`./usr/bin/imvscan --root "$PWD"`, and run it as a user who can read the files.

**What was tested.** We ran the scan and report commands with the portable archive of a pre-release build of 0.3.0 on small test directories, but not
the [comparison with an official release](#compare-with-the-official-release) and not `imvscan-update`. We did not
test them on a server with cPanel, Plesk, DirectAdmin or another control panel. All paths below are examples: check them on your server.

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
- Other file systems below a scanned directory are left out and counted. `--cross-mounts` includes them.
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
| Own PHP application | the whole project, with `vendor` and upload directories | directories where the web server can write |

To see files that are unusual by their place or name, for example PHP code in an upload directory or in a file that is named like an image:

```sh
sudo imvscan scan --full --observations --format human /home/USER/public_html
```

An observation is not a detection, and such a file is not always malware. Some plugins put small `index.php` files there. Look at each one.

Some official plugins match a rule. See [known false positives](DETECTION_RULES.md#limits).

### Compare with the official release

```sh
sudo imvscan scan --cms-reference /root/references/wordpress --format human /home/USER/public_html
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

iMVScan schedules no scan. The timer in the package only updates signature files. For a daily scan, write this file yourself, `/etc/cron.d/imvscan-scan`, with your
own address and directory:

```text
MAILTO=admin@example.com
30 2 * * * root nice -n 19 ionice -c 3 /usr/bin/imvscan scan --format human --output /var/lib/imvscan/daily-scan.txt /path/to/website || echo "iMVScan ended with exit code $?. Report: /var/lib/imvscan/daily-scan.txt"
```

The scan runs at 02:30 with low priority and replaces the report file each time. cron sends a mail only if there is output:

| Exit code | Mail | Meaning |
|---|---|---|
| 0 | none | nothing was found, and every file in scope was checked. This does not prove that the website is clean |
| 1 | yes | files to review: read the report, then [After a detection](#after-a-detection) |
| 2 | yes | nothing was found, but the scan was incomplete: see [After an incomplete scan](#after-an-incomplete-scan) |
| 3, 4 | yes | the scan did not work; the message says why. The report file can be from an earlier scan |

- Messages of the program, for example a warning about old rules, are also in the mail, with any exit code.
- No mail is no proof that the scan ran. Look at `sudo imvscan status` from time to time: it shows the last scan.
- To end the daily scan: `sudo rm /etc/cron.d/imvscan-scan`. Removing the package does not delete this file.

## Scan a backup

iMVScan does not unpack archives. A scan of `backup.tar.gz` can end with exit code 0, and `Not checked` then says that the files inside were not checked.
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
| `size limit` | the file is larger than 8 MiB. Often it is a log, a video or a backup. To check it too, scan with a higher limit, for example `--max-body-size 33554432` (32 MiB). This needs more memory |
| `io error` | the file or one of the paths is gone, or the file system has an error |
| `php analysis incomplete` | the PHP analysis did not reach the end of the file, for example because it is larger than 4 MiB. Look at the file yourself |
| other reasons | scan again when the server is quiet. If the reason stays, [ask](https://github.com/itcmsgr/imvscan/discussions) |

`--full` does not solve this. It reads unchanged files again, but the size limit still applies, links and other file systems are still left out, and archives stay closed.
