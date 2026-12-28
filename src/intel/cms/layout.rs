// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Version file and program directories of WordPress, Joomla, Drupal and PrestaShop
// Implements: ADR-014, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — application layouts and unit tests
// =============================================================================
//! What the scanner knows about WordPress, Joomla, Drupal and PrestaShop: the file that states the version, and
//! which paths are part of the program and which belong to the user. The version is read as text;
//! PHP is never run.

use serde::Serialize;

use crate::intel::context::php_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cms {
    Wordpress,
    Joomla,
    Drupal,
    Prestashop,
}

/// Every application with its name in checksum lists and reports, and its name for people.
pub const APPLICATIONS: &[(Cms, &str, &str)] = &[
    (Cms::Wordpress, "wordpress", "WordPress"),
    (Cms::Joomla, "joomla", "Joomla"),
    (Cms::Drupal, "drupal", "Drupal"),
    (Cms::Prestashop, "prestashop", "PrestaShop"),
];

impl Cms {
    pub fn from_id(id: &str) -> Option<Cms> {
        APPLICATIONS.iter().find(|(_, i, _)| *i == id).map(|(c, _, _)| *c)
    }

    pub fn name(self) -> &'static str {
        APPLICATIONS.iter().find(|(c, _, _)| *c == self).map_or("unknown", |(_, _, n)| n)
    }
}

/// A program of the user that a publisher releases apart from the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    Plugin,
    Theme,
}

/// Every kind with its stable name.
pub const PACKAGE_KINDS: &[(PackageKind, &str)] = &[(PackageKind::Plugin, "plugin"), (PackageKind::Theme, "theme")];

/// A place whose PHP files are listed one by one if the comparison does not cover them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Single {
    WebRoot,
    WpContent,
    /// WordPress loads these files without an activation.
    MustUse,
}

/// Where an object lies that is neither a program file nor additional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'p> {
    Single(Single),
    /// The topmost directory above it that the release does not have; if it has them all, the
    /// directory of the object.
    Directory(&'p [u8]),
    /// In this directory every subdirectory is a package of the user: one group for all of them.
    Container(&'p [u8]),
    /// In a plugin or theme.
    Package,
}

/// What a well-known name says. It never takes a file from a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Remark {
    SettingsFile,
    DropIn,
}

/// Every remark with its stable name.
pub const REMARKS: &[(Remark, &str)] = &[(Remark::SettingsFile, "settings_file"), (Remark::DropIn, "drop_in")];

/// The names that WordPress loads from wp-content by itself (`_get_dropins` in its source).
const DROP_INS: &[&str] = &[
    "advanced-cache.php",
    "blog-deleted.php",
    "blog-inactive.php",
    "blog-suspended.php",
    "db-error.php",
    "db.php",
    "fatal-error-handler.php",
    "install.php",
    "maintenance.php",
    "object-cache.php",
    "php-error.php",
    "sunrise.php",
];

/// The paths of one application, relative to its directory, with '/' between the parts.
#[derive(Debug)]
pub struct Layout {
    pub cms: Cms,
    /// The file that states the version.
    pub version_file: &'static str,
    /// Files that must be there too, where the version file alone is not typical enough.
    pub also: &'static [&'static str],
    version: fn(&str) -> Option<String>,
    /// Files and directories that belong to the user or change with every installation: never compared.
    user: &'static [&'static str],
    /// Directories in which only the program has files: every other file there is additional.
    core: &'static [&'static str],
    /// Directories with one directory per package, some of the program and some of the user. A
    /// package that the reference has is treated like a core directory, any other is the user's.
    /// '*' stands for one directory of any name.
    packages: &'static [&'static str],
    /// The same, but only PHP files are additional: the user adds styles and images there.
    php_packages: &'static [&'static str],
    /// Directories with one directory per package of the user: see [`Place::Container`].
    containers: &'static [&'static str],
    /// Directories of plugins and themes: see [`Place::Package`].
    pub extensions: &'static [(&'static str, PackageKind)],
    /// Directories whose own PHP files are listed one by one. Those in the web root always are.
    single: &'static [(&'static str, Single)],
    /// Directories that the application knows, also if the reference has no file there.
    parents: &'static [&'static str],
    /// The PHP file with the settings: this path only, not its name in another place.
    settings: &'static str,
    /// Files that a complete installation has, whatever its version.
    pub typical: &'static [&'static str],
}

const PLUGINS: &str = "wp-content/plugins";
const THEMES: &str = "wp-content/themes";
const MU_PLUGINS: &str = "wp-content/mu-plugins";
const DRUPAL_SETTINGS: &str = "sites/default/settings.php";

/// Two files that a PrestaShop of any version has. Without the version file of its layout it is older than
/// 8.1, or that file is gone: it is named, but not compared.
pub const SHOP_OF_ANY_VERSION: (&str, &[&str]) = ("classes/Configuration.php", &["config/defines.inc.php"]);

pub const LAYOUTS: &[Layout] = &[
    Layout {
        cms: Cms::Wordpress,
        version_file: "wp-includes/version.php",
        also: &[],
        version: |t| assigned(t, "$wp_version", '='),
        user: &["wp-content", "wp-config.php", ".htaccess"],
        core: &["wp-admin", "wp-includes"],
        packages: &[],
        php_packages: &[],
        containers: &[],
        extensions: &[(PLUGINS, PackageKind::Plugin), (THEMES, PackageKind::Theme)],
        single: &[("wp-content", Single::WpContent), (MU_PLUGINS, Single::MustUse)],
        parents: &["wp-content", PLUGINS, THEMES, MU_PLUGINS],
        settings: "wp-config.php",
        typical: &[
            "index.php",
            "wp-load.php",
            "wp-login.php",
            "wp-settings.php",
            "wp-admin/admin.php",
            "wp-includes/functions.php",
            "wp-includes/load.php",
            "wp-includes/plugin.php",
        ],
    },
    Layout {
        cms: Cms::Joomla,
        version_file: "administrator/manifests/files/joomla.xml",
        also: &[],
        version: |t| Some(t.split_once("<version>")?.1.split_once("</version>")?.0.trim().to_string()),
        user: &[
            "configuration.php",
            "installation",
            "images",
            "files",
            "tmp",
            "cache",
            "logs",
            "administrator/cache",
            "administrator/logs",
            ".htaccess",
            "robots.txt",
        ],
        core: &["includes", "administrator/includes", "api/includes"],
        packages: &[
            "components",
            "administrator/components",
            "api/components",
            "modules",
            "administrator/modules",
            "plugins/*",
            "libraries",
            "layouts",
        ],
        php_packages: &["templates", "administrator/templates"],
        containers: &[
            "components",
            "administrator/components",
            "api/components",
            "modules",
            "administrator/modules",
            "plugins",
            "libraries",
            "layouts",
            "templates",
            "administrator/templates",
        ],
        extensions: &[],
        single: &[],
        parents: &[],
        settings: "configuration.php",
        typical: &[
            "index.php",
            "administrator/index.php",
            "administrator/includes/framework.php",
            "includes/defines.php",
            "includes/framework.php",
            "libraries/loader.php",
        ],
    },
    Layout {
        cms: Cms::Drupal,
        version_file: "core/lib/Drupal.php",
        also: &[],
        version: |t| assigned(t, "const VERSION", '='),
        user: &[
            "sites",
            "modules",
            "themes",
            "profiles",
            "recipes",
            "vendor",
            "composer.json",
            "composer.lock",
            ".htaccess",
            "robots.txt",
            "web.config",
        ],
        core: &["core"],
        packages: &[],
        php_packages: &[],
        containers: &["modules", "themes", "profiles", "recipes", "vendor"],
        extensions: &[],
        single: &[],
        parents: &["sites"],
        settings: DRUPAL_SETTINGS,
        typical: &[
            "autoload.php",
            "index.php",
            "core/core.services.yml",
            "core/includes/bootstrap.inc",
            "core/lib/Drupal/Core/DrupalKernel.php",
            "core/modules/node/node.info.yml",
        ],
    },
    // Drupal 7. Newer versions have a file of the same name below "core", but no cron.php next to it.
    Layout {
        cms: Cms::Drupal,
        version_file: "includes/bootstrap.inc",
        also: &["cron.php", "misc/drupal.js"],
        version: |t| assigned(t, "define('VERSION'", ','),
        user: &["sites", ".htaccess", "robots.txt", "web.config"],
        core: &["includes", "misc", "scripts"],
        packages: &["modules", "themes", "profiles"],
        php_packages: &[],
        containers: &["modules", "themes", "profiles", "sites/all/modules", "sites/all/themes", "sites/all/libraries"],
        extensions: &[],
        single: &[],
        parents: &["sites", "sites/all"],
        settings: DRUPAL_SETTINGS,
        typical: &[
            "index.php",
            "includes/common.inc",
            "includes/database/database.inc",
            "includes/module.inc",
            "modules/node/node.module",
            "modules/system/system.module",
        ],
    },
    // PrestaShop 8.1 and later: older versions state their version in another file. "admin" is the name in
    // the release; every shop has another one. Modules are updated apart from the shop.
    Layout {
        cms: Cms::Prestashop,
        version_file: "src/Core/Version.php",
        also: &["classes/Configuration.php"],
        version: |t| assigned(t, "public const VERSION", '='),
        user: &[
            "install",
            "modules",
            "config/themes",
            "config/xml",
            "img",
            "upload",
            "download",
            "var",
            "cache",
            "override",
            "translations",
            "mails",
            "admin/autoupgrade",
            "admin/backups",
            "admin/export",
            "admin/import",
            ".htaccess",
            "robots.txt",
        ],
        core: &["admin", "classes", "controllers", "src", "vendor", "js", "tools", "webservice"],
        packages: &[],
        php_packages: &["themes"],
        containers: &["modules", "themes"],
        extensions: &[],
        single: &[],
        parents: &[],
        settings: "app/config/parameters.php",
        typical: &[
            "index.php",
            "init.php",
            "app/AppKernel.php",
            "classes/Tools.php",
            "classes/controller/FrontController.php",
            "config/config.inc.php",
            "controllers/front/IndexController.php",
        ],
    },
];

/// The text in quotes after "name sign" at the start of a line. None if there is none, or if two lines disagree.
fn assigned(text: &str, name: &str, sign: char) -> Option<String> {
    let value = |line: &str| {
        let rest = line.trim_start().strip_prefix(name)?.trim_start().strip_prefix(sign)?.trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        Some(rest.strip_prefix(quote)?.split_once(quote)?.0.to_string())
    };
    let mut values = text.lines().filter_map(value);
    let first = values.next()?;
    values.all(|v| v == first).then_some(first)
}

/// Whether "v" can be a version or a language: short, and only letters, digits, '.', '-', '+' and '_'.
/// It comes from a file that others can write. It never starts with '.' or '-', so it is no name with
/// a meaning of its own if it becomes a part of a path or of a command: not ".", "..", hidden or an option.
pub fn valid_version(v: &str) -> bool {
    (1..=64).contains(&v.len()) && !v.starts_with(['.', '-']) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
}

fn under(path: &[u8], base: &str) -> bool {
    path.strip_prefix(base.as_bytes()).is_some_and(|rest| rest.first().is_none_or(|c| *c == b'/'))
}

fn split(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = path.iter().position(|c| *c == b'/')?;
    let (head, tail) = path.split_at(at);
    Some((head, tail.strip_prefix(b"/")?))
}

impl Layout {
    /// The version that the content of the version file states.
    pub fn version_of(&self, content: &[u8]) -> Option<String> {
        (self.version)(&String::from_utf8_lossy(content)).filter(|v| valid_version(v))
    }

    /// The language that the version file of WordPress states. The release in English (US) states none.
    pub fn language_of(&self, content: &[u8]) -> Option<String> {
        if self.cms != Cms::Wordpress {
            return None;
        }
        assigned(&String::from_utf8_lossy(content), "$wp_local_package", '=').filter(|l| valid_version(l))
    }

    /// Whether the file is part of the program, if the reference has it.
    pub fn compared(&self, path: &[u8]) -> bool {
        !self.user.iter().any(|u| under(path, u))
    }

    /// Whether an object that the reference does not have lies where only the program has files.
    /// "known": whether the reference has files below a directory.
    pub fn is_additional(&self, path: &[u8], regular_file: bool, known: &dyn Fn(&[u8]) -> bool) -> bool {
        self.compared(path)
            && (self.core.iter().any(|c| under(path, c))
                || self.packages.iter().any(|p| in_package(path, p, regular_file, known))
                || (php_name(path) && self.php_packages.iter().any(|p| in_package(path, p, regular_file, known))))
    }

    /// The place of an object that is neither a program file nor additional.
    /// "known": whether the release has files below a directory, compared or not.
    pub fn place<'p>(&self, path: &'p [u8], known: &dyn Fn(&[u8]) -> bool) -> Place<'p> {
        let Some(at) = path.iter().rposition(|c| *c == b'/') else { return Place::Single(Single::WebRoot) };
        let directory = path.get(..at).unwrap_or_default();
        if let Some((_, s)) = self.single.iter().find(|(d, _)| d.as_bytes() == directory) {
            return Place::Single(*s);
        }
        if self.extensions.iter().any(|(e, _)| under(directory, e) && directory.len() > e.len()) {
            return Place::Package;
        }
        if let Some(c) = self.containers.iter().find(|c| under(directory, c)).and_then(|c| path.get(..c.len())) {
            return Place::Container(c);
        }
        let slashes = path.iter().enumerate().filter(|(_, c)| **c == b'/').filter_map(|(end, _)| path.get(..end));
        let unknown = |d: &&[u8]| !known(d) && !self.is_parent(d);
        Place::Directory(slashes.into_iter().find(unknown).unwrap_or(directory))
    }

    /// Whether the application has this directory, whatever the reference says.
    pub fn is_parent(&self, path: &[u8]) -> bool {
        self.parents.iter().any(|p| p.as_bytes() == path)
    }

    /// Whether the application itself reads its settings from the file at this path.
    pub fn is_settings(&self, path: &[u8]) -> bool {
        self.settings.as_bytes() == path
    }

    /// What the name of a file says, by its path in the application.
    pub fn remark(&self, path: &[u8]) -> Option<Remark> {
        let drop_in = |s: &(&str, Single)| {
            let name = path.strip_prefix(s.0.as_bytes()).and_then(|r| r.strip_prefix(b"/"));
            s.1 == Single::WpContent && name.is_some_and(|n| DROP_INS.iter().any(|d| d.as_bytes() == n))
        };
        if self.is_settings(path) {
            return Some(Remark::SettingsFile);
        }
        self.single.iter().any(drop_in).then_some(Remark::DropIn)
    }
}

fn in_package(path: &[u8], container: &str, regular_file: bool, known: &dyn Fn(&[u8]) -> bool) -> bool {
    let mut rest = path;
    let known_up_to = |rest: &[u8]| path.len().checked_sub(rest.len() + 1).and_then(|n| path.get(..n)).is_some_and(known);
    for part in container.split('/') {
        let Some((head, tail)) = split(rest) else { return false };
        rest = tail;
        // A group of packages that the reference does not have is the user's.
        if head != part.as_bytes() && !(part == "*" && known_up_to(rest)) {
            return false;
        }
    }
    match split(rest) {
        Some((_, tail)) => known_up_to(tail),
        // A directory or link next to the packages is a package of the user; a file is not.
        None => regular_file,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(cms: Cms) -> &'static Layout {
        LAYOUTS.iter().find(|l| l.cms == cms).unwrap()
    }

    #[test]
    fn versions_are_read_as_text() {
        let wp = |t: &str| layout(Cms::Wordpress).version_of(t.as_bytes());
        assert_eq!(wp("<?php\n * @global string $wp_version\n$wp_version = '6.5.2';\n$wp_version_x = '1';").as_deref(), Some("6.5.2"));
        assert_eq!(wp("$wp_version=\"7.0-RC1\";").as_deref(), Some("7.0-RC1"));
        for bad in [
            "",
            "$wp_version = 6;",
            "$wp_version = '1';\n$wp_version = '2';",
            "$wp_version = '../x';",
            "$wp_version = '';",
            "$wp_version = '1",
            "$wp_version = '.';",
            "$wp_version = '..';",
            "$wp_version = '...';",
            "$wp_version = '.x';",
            "$wp_version = '-x';",
            "$wp_version = '--x';",
        ] {
            assert_eq!(wp(bad), None, "{bad}");
        }
        assert_eq!(wp("$wp_version = '6.5-rc.1+x_y';").as_deref(), Some("6.5-rc.1+x_y"));
        assert_eq!(wp(&format!("$wp_version = '{}';", "1".repeat(65))), None);
        let j = |t: &str| layout(Cms::Joomla).version_of(t.as_bytes());
        assert_eq!(j("<extension><version>5.1.0</version><x><version>1</version></x>").as_deref(), Some("5.1.0"));
        assert_eq!(j("<version>5.1.0"), None);
        assert_eq!(layout(Cms::Drupal).version_of(b"  const VERSION = '10.2.3';").as_deref(), Some("10.2.3"));
        assert_eq!(LAYOUTS[3].version_of(b"define('VERSION', '7.103');").as_deref(), Some("7.103"));
    }

    #[test]
    fn the_language_is_read_from_wordpress_only() {
        let text = b"$wp_version = '6.5.2';\n\n$wp_local_package = 'de_DE_formal';\n";
        assert_eq!(layout(Cms::Wordpress).language_of(text).as_deref(), Some("de_DE_formal"));
        assert_eq!(layout(Cms::Joomla).language_of(text), None);
        for bad in ["", "$wp_local_package = '../x';", "$wp_local_package = '..';", "$wp_local_package = '<b>';"] {
            assert_eq!(layout(Cms::Wordpress).language_of(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn every_place_has_one_group() {
        use Place::{Container, Directory, Package, Single as One};
        let known = |d: &[u8]| [&b"media"[..], b"media/system", b"administrator", b"language", b"sites/default"].contains(&d);
        for (l, path, want) in [
            (0, "x.php", One(Single::WebRoot)),
            (0, "cgi-bin/x.php", Directory(b"cgi-bin")),
            (0, "a/b/c/x.php", Directory(b"a")),
            (0, "wp-content/db.php", One(Single::WpContent)),
            (0, "wp-content/mu-plugins/x.php", One(Single::MustUse)),
            (0, "wp-content/mu-plugins/a/b/x.php", Directory(b"wp-content/mu-plugins/a")),
            (0, "wp-content/mu-pluginsx/x.php", Directory(b"wp-content/mu-pluginsx")),
            (0, "wp-content/languages/a/x.php", Directory(b"wp-content/languages")),
            (0, "wp-content/plugins/x.php", Directory(b"wp-content/plugins")),
            (0, "wp-content/plugins/p/a/x.php", Package),
            (0, "wp-content/themes/t/x.php", Package),
            (0, "wp-content/pluginsx/p/x.php", Directory(b"wp-content/pluginsx")),
            // Names of files that belong to the user are no known directories.
            (0, "wp-config.php/x.php", Directory(b"wp-config.php")),
            (1, "robots.txt/x.php", Directory(b"robots.txt")),
            // The user's directories without programs.
            (1, "tmp/x.php", Directory(b"tmp")),
            (1, "logs/x.php", Directory(b"logs")),
            (1, "installation/a/x.php", Directory(b"installation")),
            (1, "media/x.php", Directory(b"media")),
            (1, "media/system/x.php", Directory(b"media/system")),
            (1, "media/com_x/js/x.php", Directory(b"media/com_x")),
            (1, "language/el-GR/x.php", Directory(b"language/el-GR")),
            (1, "administrator/x.php", Directory(b"administrator")),
            (1, "administrator/components/com_x/a/x.php", Container(b"administrator/components")),
            (1, "plugins/system/x/x.php", Container(b"plugins")),
            (1, "componentsx/x.php", Directory(b"componentsx")),
            (2, "sites/x.php", Directory(b"sites")),
            (2, "sites/default/x.php", Directory(b"sites/default")),
            (2, "sites/example.com/a/x.php", Directory(b"sites/example.com")),
            (2, "modules/contrib/a/x.php", Container(b"modules")),
            (2, "vendor/a/b/x.php", Container(b"vendor")),
            (2, "libraries/x.php", Directory(b"libraries")),
            (3, "sites/all/x.php", Directory(b"sites/all")),
            (3, "sites/all/modules/m/x.php", Container(b"sites/all/modules")),
            (3, "x/x.php", Directory(b"x")),
        ] {
            assert_eq!(LAYOUTS[l].place(path.as_bytes(), &known), want, "{path}");
        }
        let remark = |l: usize, p: &str| LAYOUTS[l].remark(p.as_bytes());
        assert_eq!((remark(0, "wp-config.php"), remark(1, "configuration.php")), (Some(Remark::SettingsFile), Some(Remark::SettingsFile)));
        assert_eq!(remark(2, "sites/default/settings.php"), Some(Remark::SettingsFile));
        assert!(remark(2, "sites/x/settings.php").is_none() && remark(2, "settings.php").is_none());
        assert_eq!(remark(0, "wp-content/object-cache.php"), Some(Remark::DropIn));
        for p in [
            "wp-config-old.php",
            "wp-config.php.bak.php",
            "wp-content/wp-config.php",
            "WP-CONFIG.PHP",
            "object-cache.php",
            "wp-content/x/db.php",
            "wp-content/DB.php",
            "x/wp-config.php",
            "wordfence-waf.php",
        ] {
            assert_eq!(remark(0, p), None, "{p}");
        }
        for (r, name) in REMARKS {
            assert_eq!(serde_json::to_value(r).unwrap(), *name);
        }
    }

    #[test]
    fn additional_files_are_reported_only_where_the_user_has_none() {
        let known = |d: &[u8]| {
            [&b"plugins/system"[..], b"plugins/system/cache", b"components/com_content", b"libraries/src", b"templates/system"].contains(&d)
        };
        let joomla = |p: &str, file: bool| layout(Cms::Joomla).is_additional(p.as_bytes(), file, &known);
        for p in [
            "includes/x.php",
            "plugins/system/cache/x.php",
            "components/com_content/a/x.php",
            "components/x.php",
            "libraries/src/x",
            "templates/system/x.php",
            "templates/x.PHTML",
        ] {
            assert!(joomla(p, true), "{p}");
        }
        for p in [
            "x.php",
            "configuration.php",
            "images/x.php",
            "plugins/system/mine/x.php",
            "plugins/mine/mine/x.php",
            "plugins/mine/x.php",
            "components/com_mine/x.php",
            "templates/mine/index.php",
            "templates/system/css/user.css",
            "templates/readme.txt",
            "includesx/a.php",
        ] {
            assert!(!joomla(p, true), "{p}");
        }
        assert!(!joomla("components/com_linked", false), "a linked component is the user's");
        let wp = |p: &str| layout(Cms::Wordpress).is_additional(p.as_bytes(), true, &|_| false);
        assert!(wp("wp-admin/x.php") && wp("wp-includes/a/b.php") && !wp("wp-content/x.php") && !wp("x.php"));
    }
}
