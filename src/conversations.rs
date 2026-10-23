// SMCstylus M2 Scaner – AI conversations store.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Persistence of the AI conversations and of the projects (folders), as in wpa.
//!
//! A single JSON file in `data_dir()`. Projects are just names of
//! folders in which the user groups conversations; a conversation
//! without a project has `project = ""`.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Store {
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub conversations: Vec<ConvRecord>,
    #[serde(default)]
    pub next_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvRecord {
    pub id: u64,
    pub name: String,
        /// Project name (folder) or "" if it is in none.
    pub project: String,
        /// Name of the site profile the conversation was held on.
    pub site: String,
        /// (role "user"/"assistant", text) — exactly the form used by the UI.
    pub history: Vec<(String, String)>,
        /// At the position of each message in `history`: when it was written and with which
        /// provider/model/effort. Old conversations don't have it (empty list).
    #[serde(default)]
    pub meta: Vec<MsgMeta>,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MsgMeta {
    pub at: Option<DateTime<Utc>>,
        /// "provider - model - effort" for the assistant's answers; empty otherwise.
    #[serde(default)]
    pub by: String,
}

pub fn store_path() -> PathBuf {
    crate::config::data_dir().join("conversations.json")
}

/// `Store::default()` if the file is missing or invalid — doesn't panic.
pub fn load() -> Store {
    load_from(&store_path())
}

/// Atomic write: temp in the same directory + rename, 0600 on unix.
pub fn save(store: &Store) -> Result<()> {
    save_to(store, &store_path())
}

fn load_from(path: &Path) -> Store {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Store::default();
    };
    match serde_json::from_str(&raw) {
        Ok(store) => store,
        Err(e) => {
                        // The next save would overwrite the corrupted file; we keep it
                        // alongside so the user can recover their conversations manually.
            let bad = path.with_extension("json.bad");
            eprintln!("{} invalid ({e}); moved to {}", path.display(), bad.display());
            let _ = std::fs::rename(path, &bad);
            Store::default()
        }
    }
}

fn save_to(store: &Store, path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .with_context(|| format!("{} {}", path.display(), crate::i18n::tr("has no parent directory")))?;
    std::fs::create_dir_all(dir).with_context(|| format!("{} {}", crate::i18n::tr("cannot create"), dir.display()))?;
        // Temp in the same directory: rename is atomic only on the same filesystem.
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let raw = serde_json::to_string_pretty(store)?;
    std::fs::write(&tmp, raw).with_context(|| format!("{} {}", crate::i18n::tr("cannot write"), tmp.display()))?;
        // The history may contain paths, account names, command outputs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("{} {} -> {}", crate::i18n::tr("cannot move"), tmp.display(), path.display()))
}

impl Store {
        /// New id, strictly increasing; starts from max(id)+1 if `next_id` is 0
        /// (or fell behind after a manual edit of the file).
    pub fn alloc_id(&mut self) -> u64 {
        let floor = self.conversations.iter().map(|c| c.id + 1).max().unwrap_or(1);
        self.next_id = self.next_id.max(floor);
        let id = self.next_id;
        self.next_id += 1;
        id
    }

        /// Adds the project if missing and not empty; keeps the order.
    pub fn ensure_project(&mut self, name: &str) {
        let name = name.trim();
        if !name.is_empty() && !self.projects.iter().any(|p| p == name) {
            self.projects.push(name.to_string());
        }
    }

        /// `false` if `old` is missing or `new` already exists / is empty.
    pub fn rename_project(&mut self, old: &str, new: &str) -> bool {
        let new = new.trim();
        if new.is_empty() || self.projects.iter().any(|p| p == new) {
            return false;
        }
        let Some(slot) = self.projects.iter_mut().find(|p| p.as_str() == old) else {
            return false;
        };
        *slot = new.to_string();
        for c in self.conversations.iter_mut().filter(|c| c.project == old) {
            c.project = new.to_string();
        }
        true
    }

        /// Removes the project; its conversations stay, without a project.
    pub fn delete_project(&mut self, name: &str) {
        self.projects.retain(|p| p != name);
        for c in self.conversations.iter_mut().filter(|c| c.project == name) {
            c.project.clear();
        }
    }

        /// Replaces by id or adds; `updated` becomes now.
    #[allow(dead_code)] // library API; the UI rewrites the whole list on persist()
    pub fn upsert(&mut self, mut rec: ConvRecord) {
        rec.updated = Utc::now();
        match self.conversations.iter_mut().find(|c| c.id == rec.id) {
            Some(slot) => *slot = rec,
            None => self.conversations.push(rec),
        }
    }

    #[allow(dead_code)]
    pub fn remove(&mut self, id: u64) {
        self.conversations.retain(|c| c.id != id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

        /// Unique temporary directory per test, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "smc-conversations-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn records_without_meta_still_load() {
        let old = r#"{"id":1,"name":"n","project":"","site":"s","history":[["user","x"]],"created":"2026-10-01T10:00:00Z","updated":"2026-10-01T10:00:00Z"}"#;
        let r: ConvRecord = serde_json::from_str(old).unwrap();
        assert!(r.meta.is_empty());
    }

    fn rec(id: u64, name: &str, project: &str) -> ConvRecord {
        let now = Utc::now();
        ConvRecord {
            id,
            name: name.into(),
            project: project.into(),
            site: "prod".into(),
            history: vec![
                ("user".into(), "salut".into()),
                ("assistant".into(), "bună".into()),
            ],
            meta: Vec::new(),
            created: now,
            updated: now,
        }
    }

    #[test]
    fn roundtrip_save_load() {
        let tmp = TempDir::new("roundtrip");
                // Nonexistent subdirectory: save must create it.
        let path = tmp.0.join("nested").join("conversations.json");
        let mut store = Store::default();
        store.ensure_project("Shop");
        store.upsert(rec(1, "prima", "Shop"));
        store.next_id = 2;

        save_to(&store, &path).expect("save");
        let back = load_from(&path);

        assert_eq!(back.projects, vec!["Shop".to_string()]);
        assert_eq!(back.next_id, 2);
        assert_eq!(back.conversations.len(), 1);
        assert_eq!(back.conversations[0].name, "prima");
        assert_eq!(back.conversations[0].history, store.conversations[0].history);
        assert_eq!(back.conversations[0].created, store.conversations[0].created);
                // No temporary file left behind.
        let leftovers = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn alloc_id_is_monotonic_and_starts_after_max() {
        let mut store = Store::default();
        store.conversations.push(rec(7, "veche", ""));
        assert_eq!(store.alloc_id(), 8);
        assert_eq!(store.alloc_id(), 9);

        let mut empty = Store::default();
        assert_eq!(empty.alloc_id(), 1);
        assert_eq!(empty.alloc_id(), 2);
    }

    #[test]
    fn rename_project_moves_conversations() {
        let mut store = Store::default();
        store.ensure_project("A");
        store.ensure_project("B");
        store.ensure_project("A"); // duplicate ignored
        store.ensure_project("  "); // empty ignored
        assert_eq!(store.projects, vec!["A".to_string(), "B".to_string()]);
        store.conversations.push(rec(1, "x", "A"));
        store.conversations.push(rec(2, "y", "B"));

        assert!(store.rename_project("A", "C"));
        assert_eq!(store.projects, vec!["C".to_string(), "B".to_string()]);
        assert_eq!(store.conversations[0].project, "C");
        assert_eq!(store.conversations[1].project, "B");

        assert!(!store.rename_project("lipsa", "D"));
        assert!(!store.rename_project("C", "B")); // already exists
        assert!(!store.rename_project("C", "")); // empty
    }

    #[test]
    fn delete_project_clears_project_on_conversations() {
        let mut store = Store::default();
        store.ensure_project("A");
        store.conversations.push(rec(1, "x", "A"));
        store.conversations.push(rec(2, "y", "alt"));

        store.delete_project("A");
        assert!(store.projects.is_empty());
        assert_eq!(store.conversations.len(), 2);
        assert_eq!(store.conversations[0].project, "");
        assert_eq!(store.conversations[1].project, "alt");
    }

    #[test]
    fn upsert_replaces_by_id() {
        let mut store = Store::default();
        let first = rec(1, "x", "");
        let before = first.updated;
        store.upsert(first);
        store.upsert(rec(1, "x2", ""));
        store.upsert(rec(2, "y", ""));

        assert_eq!(store.conversations.len(), 2);
        assert_eq!(store.conversations[0].name, "x2");
        assert!(store.conversations[0].updated >= before);

        store.remove(1);
        assert_eq!(store.conversations.len(), 1);
        assert_eq!(store.conversations[0].id, 2);
    }

    #[test]
    fn load_corrupt_file_gives_default_and_keeps_backup() {
        let tmp = TempDir::new("corrupt");
        let path = tmp.0.join("conversations.json");
        std::fs::write(&path, "{ nu e json").unwrap();

        let store = load_from(&path);
        assert!(store.projects.is_empty());
        assert!(store.conversations.is_empty());
        assert_eq!(store.next_id, 0);
        assert!(!path.exists());
        assert!(path.with_extension("json.bad").exists());

                // Missing file: still Default, no error.
        let missing = load_from(&tmp.0.join("nu-exista.json"));
        assert!(missing.conversations.is_empty());
    }
}
