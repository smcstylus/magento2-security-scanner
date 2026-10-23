// SMCstylus M2 Scaner – change journal.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The local journal of the changes made in the database (per site).

use crate::dbtext::CellRef;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub site: String,
    /// RFC3339.
    pub at: String,
    /// "aitext" | "review"
    pub kind: String,
    pub label: String,
    pub cell: Option<CellRef>,
    pub old_hex: String,
    pub new_hex: String,
    pub review_ids: Vec<u64>,
    pub backup: Option<String>,
    pub restored: bool,
        /// Restore entry: the id of the entry it undoes (reviews).
    pub undoes: Option<String>,
        /// The server's identity at write time (`host` + `magento_root` of the profile);
        /// empty for old entries.
    pub host: String,
    pub magento_root: String,
}

impl Entry {
        /// New entry with the site's and the server's identity from the profile.
    pub fn for_site(site: &crate::config::SiteProfile) -> Self {
        Entry { site: site.name.clone(), host: site.host.clone(), magento_root: site.magento_root.clone(), ..Default::default() }
    }

        /// Restoring on a shop other than the one written to is refused.
    pub fn check_identity(&self, site: &crate::config::SiteProfile) -> Result<()> {
        if self.site != site.name {
            anyhow::bail!("{}: {} ≠ {}", crate::i18n::tr("the entry belongs to another site"), self.site, site.name);
        }
        if !self.host.is_empty() && (self.host != site.host || self.magento_root != site.magento_root) {
            anyhow::bail!(
                "{}: {}:{} ≠ {}:{}",
                crate::i18n::tr("the entry belongs to another server (the profile changed)"),
                self.host,
                self.magento_root,
                site.host,
                site.magento_root
            );
        }
        Ok(())
    }
}

/// All journal writes (read-modify-write) go through this lock: both
/// screens have worker threads that write to the same `<site>.json`.
// ponytail: process-global lock; flock on the file if multiple processes will write.
static WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    WRITE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The file name: lowercase, digits, `-` and `_`; the rest becomes `-`.
pub(crate) fn slug(site: &str) -> String {
    site.to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' { c } else { '-' })
        .collect()
}

fn dir() -> PathBuf {
    crate::config::data_dir().join("journal")
}

fn file(dir: &Path, site: &str) -> PathBuf {
    dir.join(format!("{}.json", slug(site)))
}

/// The site's entries (the file is per `slug`: another site with the same slug may share it).
pub fn load_in(dir: &Path, site: &str) -> Vec<Entry> {
    std::fs::read_to_string(file(dir, site))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Entry>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.site == site)
        .collect()
}

/// Strict load for the write paths: only "missing" = empty list.
/// An unreadable or corrupt file is not overwritten: it is moved aside
/// (`<name>.corrupt-<time>`) and an error is returned. Returns the whole file (and
/// the entries of another site with the same slug, so they are not lost on rewrite);
/// the changes touch only the site's entries. Called only under `write_lock`.
fn load_strict(dir: &Path, site: &str) -> Result<Vec<Entry>> {
    let f = file(dir, site);
    let text = match std::fs::read_to_string(&f) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e).context(crate::i18n::tr("cannot read the journal")),
    };
    match serde_json::from_str(&text) {
        Ok(v) => Ok(v),
        Err(e) => {
            let aside = f.with_extension(format!("json.corrupt-{}", chrono::Local::now().format("%Y%m%d-%H%M%S%3f")));
            let moved = std::fs::rename(&f, &aside).is_ok();
            anyhow::bail!(
                "{}: {e} ({})",
                crate::i18n::tr("corrupt journal"),
                if moved { aside.display().to_string() } else { f.display().to_string() }
            )
        }
    }
}

fn save_in(dir: &Path, site: &str, all: &[Entry]) -> Result<()> {
    let json = serde_json::to_vec_pretty(all)?;
    crate::report::private_write_atomic(&file(dir, site), &json).context(crate::i18n::tr("cannot write the journal"))
}

pub fn append_in(dir: &Path, site: &str, entries: &[Entry]) -> Result<()> {
    let _lock = write_lock();
    let mut all = load_strict(dir, site)?;
    all.extend_from_slice(entries);
    save_in(dir, site, &all)
}

pub fn mark_restored_in(dir: &Path, site: &str, id: &str) -> Result<()> {
    set_restored_in(dir, site, id, true)
}

pub fn set_restored_in(dir: &Path, site: &str, id: &str, restored: bool) -> Result<()> {
    let _lock = write_lock();
    let mut all = load_strict(dir, site)?;
    for e in all.iter_mut().filter(|e| e.id == id && e.site == site) {
        e.restored = restored;
    }
    save_in(dir, site, &all)
}

pub fn set_restored(site: &str, id: &str, restored: bool) -> Result<()> {
    set_restored_in(&dir(), site, id, restored)
}

pub fn load(site: &str) -> Vec<Entry> {
    load_in(&dir(), site)
}

pub fn append(site: &str, entries: &[Entry]) -> Result<()> {
    append_in(&dir(), site, entries)
}

pub fn mark_restored(site: &str, id: &str) -> Result<()> {
    mark_restored_in(&dir(), site, id)
}

#[cfg(test)]
pub(crate) fn profile(name: &str, host: &str, root: &str) -> crate::config::SiteProfile {
    crate::config::SiteProfile {
        name: name.into(),
        host: host.into(),
        port: None,
        identity_file: None,
        magento_root: root.into(),
        php_bin: "php".into(),
        domlogs: None,
        sql_host: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> Entry {
        Entry {
            id: id.into(),
            site: "Site A".into(),
            at: "2026-01-01T00:00:00+00:00".into(),
            kind: "aitext".into(),
            label: "x".into(),
            cell: None,
            old_hex: "41".into(),
            new_hex: "42".into(),
            review_ids: vec![1],
            backup: None,
            restored: false,
            undoes: None,
            ..Default::default()
        }
    }


    #[test]
    fn same_slug_sites_do_not_mix() {
        let d = std::env::temp_dir().join(format!("smc-journal-slug-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
                // "Site A" and "site a" have the same file
        append_in(&d, "Site A", &[entry("a")]).unwrap();
        append_in(&d, "site a", &[Entry { site: "site a".into(), ..entry("b") }]).unwrap();
        assert_eq!(load_in(&d, "Site A").iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["a"]);
        assert_eq!(load_in(&d, "site a").iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["b"]);
                // marking an id of the other site does not touch it; nothing is lost on rewrite
        mark_restored_in(&d, "Site A", "b").unwrap();
        assert!(!load_in(&d, "site a")[0].restored);
        assert_eq!(load_in(&d, "Site A").len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn restore_identity_is_checked() {
        let p = profile("Site A", "user@shop", "/var/www");
        let e = Entry::for_site(&p);
        assert!(e.check_identity(&p).is_ok());
        assert!(e.check_identity(&profile("Site B", "user@shop", "/var/www")).is_err(), "other site");
        assert!(e.check_identity(&profile("Site A", "user@other", "/var/www")).is_err(), "other server");
        assert!(e.check_identity(&profile("Site A", "user@shop", "/srv")).is_err(), "other root");
                // old entry, without server identity: only the name matters
        let old = Entry { host: String::new(), magento_root: String::new(), ..e.clone() };
        assert!(old.check_identity(&profile("Site A", "user@other", "/srv")).is_ok());
        assert!(old.check_identity(&profile("Site B", "user@shop", "/var/www")).is_err());
                // old journals (without the new fields) are readable
        let legacy: Vec<Entry> = serde_json::from_str(r#"[{"id":"x","site":"Site A","kind":"aitext"}]"#).unwrap();
        assert!(legacy[0].host.is_empty());
    }

    #[test]
    fn append_load_mark_restored() {
        let d = std::env::temp_dir().join(format!("smc-journal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(load_in(&d, "Site A").is_empty());
        append_in(&d, "Site A", &[entry("a")]).unwrap();
        append_in(&d, "Site A", &[entry("b")]).unwrap();
        mark_restored_in(&d, "Site A", "a").unwrap();
        let all = load_in(&d, "Site A");
        assert_eq!(all.len(), 2);
        assert!(all[0].restored && !all[1].restored);
                // redo restores the entry to unrestored
        set_restored_in(&d, "Site A", "a", false).unwrap();
        assert!(!load_in(&d, "Site A")[0].restored);
        mark_restored_in(&d, "Site A", "a").unwrap();
        assert!(d.join("site-a.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn concurrent_appends_keep_every_entry() {
        let d = std::env::temp_dir().join(format!("smc-journal-conc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::thread::scope(|s| {
            for t in 0..8 {
                let d = &d;
                s.spawn(move || {
                    for i in 0..25 {
                        append_in(d, "Site A", &[entry(&format!("{t}-{i}"))]).unwrap();
                    }
                });
            }
        });
        let text = std::fs::read_to_string(d.join("site-a.json")).unwrap();
        let all: Vec<Entry> = serde_json::from_str(&text).expect("valid file");
        assert_eq!(all.len(), 200);
                // no file moved aside as "corrupt"
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_journal_is_not_overwritten() {
        let d = std::env::temp_dir().join(format!("smc-journal-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("s.json"), "{not json").unwrap();
        assert!(mark_restored_in(&d, "s", "a").is_err());
        std::fs::write(d.join("s.json"), "{not json").unwrap();
        assert!(append_in(&d, "s", &[entry("a")]).is_err());
                // the corrupt file was moved aside, not lost
        let kept = std::fs::read_dir(&d).unwrap().filter_map(|e| e.ok()).any(|e| std::fs::read_to_string(e.path()).map(|t| t == "{not json").unwrap_or(false));
        assert!(kept);
        let _ = std::fs::remove_dir_all(&d);
    }
}
