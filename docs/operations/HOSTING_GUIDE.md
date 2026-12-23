<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Hosting guide

How to use iMVScan 0.2.0 on servers with websites. Do the [first scan](FIRST_SCAN.md) before you use this page.

The commands are for an installation from the DEB or RPM. With the portable archive, replace `sudo imvscan` with
`./usr/bin/imvscan --root "$PWD"`, and run it as a user who can read the files.

**What was tested.** We ran the scan and report commands with the portable archive of version 0.2.0 on small test directories. We did not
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

The same rules are used for every website. iMVScan 0.2.0 does not know which software a website uses. It does not scan databases, and it does not compare
files with an official release.

| Software | Scan | Also look at |
|---|---|---|
| WordPress | the whole directory of the site, not only `wp-content` | PHP files in `wp-content/uploads`: this directory is for media |
| WooCommerce | as WordPress | orders and settings are in the database, which is not scanned |
| Joomla | the whole directory of the site | PHP files in `images` |
| Drupal | the project directory, also if the web server uses only its subdirectory `web` | PHP files in `sites/default/files` |
| Own PHP application | the whole project, with `vendor` and upload directories | directories where the web server can write |

To list PHP files in an upload directory:

```sh
sudo find /home/USER/public_html/wp-content/uploads -type f -name '*.php'
```

A file in this list is not always malware. Some plugins put small `index.php` files there. Look at each one.

Some official plugins match a rule. See [known false positives](DETECTION_RULES.md#limits).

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
Scan       : SCAN-1798050254359-156291  (2026-12-23T18:24:16.703Z)
Compared   : 0 new, 0 still present, 1 gone since 2026-12-23T18:24:14.295Z (SCAN-1798050252657-156224)
GONE (1)
  /var/tmp/example/site1/public_html/note.txt
Result     : CLEAN — no rule matched, no file incomplete
```

`CLEAN` in this line is no proof that the website is clean. It means only that no rule matched and no file was incomplete.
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
- The next scan reports the file again. Version 0.2.0 has no list of accepted files, and no documented setting to switch off one included rule.
  You can switch off [one whole source](DETECTION_RULES.md#use), but then you lose all its rules. For signature-base these are most of the included rules.

## After an incomplete scan

`sudo imvscan report coverage` lists the files and the reason.

| Reason | What to do |
|---|---|
| `permission_denied` | scan with `sudo`, or as a user who can read the files |
| `size_limit` | the file is larger than 8 MiB. Often it is a log, a video or a backup. To check it too, scan with a higher limit, for example `--max-body-size 33554432` (32 MiB). This needs more memory |
| `io_error` | the path does not exist, or the file system has an error |
| other reasons | scan again when the server is quiet. If the reason stays, [ask](https://github.com/itcmsgr/imvscan/discussions) |

`--full` does not solve this. It reads unchanged files again, but the size limit still applies, links and other file systems are still left out, and archives stay closed.
