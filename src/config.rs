// SMCstylus M2 Scaner – configuration.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Application configuration: site profiles (SSH) + AI providers.
//!
//! The provider schema follows wpa (`internal/config/config.go`): a provider
//! has `base_url`, `api_key` (literal or `env:NAME`), `model`. `env:`-type
//! secrets are dereferenced at use time, not at load time.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteProfile {
    pub name: String,
        /// Alias from ~/.ssh/config or user@host.
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
        /// Explicit private key (optional; otherwise ssh/the agent decides).
    #[serde(default)]
    pub identity_file: Option<String>,
        /// Root of the Magento installation, e.g. /home/user/public_html
    pub magento_root: String,
        /// The correct PHP binary (on cPanel: /opt/cpanel/ea-phpXX/root/usr/bin/php).
    #[serde(default = "default_php")]
    pub php_bin: String,
        /// Directory with Apache access logs (domlogs) — optional.
    #[serde(default)]
    pub domlogs: Option<String>,
        /// Separate host for mysql/mysqldump (SSH alias or `docker:…`);
        /// empty = SQL commands run on `host`.
    #[serde(default)]
    pub sql_host: Option<String>,
}

fn default_php() -> String {
    "php".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProviderConfig {
        /// Identifier from the catalog: "anthropic", "openrouter", "openai",
        /// "ollama", "openai-compatible", and the local CLIs with their own login
        /// (as in wpa): "claude-cli", "codex-cli".
    pub provider: String,
    #[serde(default)]
    pub base_url: String,
        /// Literal or `env:NAME` reference.
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub model: String,
        /// Only for provider = *-cli: path of the binary (empty = from PATH).
    #[serde(default)]
    pub command: String,
        /// Effort / reasoning level, among those published by the provider.
    #[serde(default)]
    pub effort: String,
        /// Show only free models when listing (e.g. OpenRouter ":free").
    #[serde(default)]
    pub free_only: bool,
}

impl ProviderConfig {
        /// The effective endpoint: explicit or the catalog default.
    pub fn effective_base_url(&self) -> String {
        if !self.base_url.is_empty() {
            return self.base_url.trim_end_matches('/').to_string();
        }
        match self.provider.as_str() {
            "anthropic" => "https://api.anthropic.com/v1".into(),
            "openrouter" => "https://openrouter.ai/api/v1".into(),
            "openai" => "https://api.openai.com/v1".into(),
            "ollama" => "http://localhost:11434/v1".into(),
            _ => String::new(),
        }
    }

        /// Dereferences `env:NAME`; a literal passes through unchanged.
    ///
        /// Lookup for `env:`: process environment → `~/.config/smcstylus-m2-scaner/env`
        /// → `~/.wpa/env` (we reuse the keys already set for wpa). Apps
        /// started from the desktop menu don't inherit the shell's exports — that is
        /// why the file fallback exists.
    pub fn resolve_api_key(&self) -> Result<String> {
        if let Some(var) = self.api_key.strip_prefix("env:") {
            if let Ok(v) = std::env::var(var) {
                return Ok(v);
            }
            if let Some(v) = lookup_env_file(var) {
                return Ok(v);
            }
            anyhow::bail!(
                "{}",
                crate::i18n::tr("variable {var} is not set (neither in the environment, nor in ~/.config/smcstylus-m2-scaner/env, nor in ~/.wpa/env)")
                    .replace("{var}", var)
            );
        }
        Ok(self.api_key.clone())
    }

        /// Anthropic has its own API; the rest speak the OpenAI dialect.
    pub fn is_anthropic(&self) -> bool {
        self.provider == "anthropic"
    }

        /// Provider through a local CLI with its own login (no API key), as in wpa.
    pub fn is_cli(&self) -> bool {
        matches!(self.provider.as_str(), "claude-cli" | "codex-cli")
    }

        /// The effective CLI binary.
    pub fn effective_command(&self) -> String {
        if !self.command.is_empty() {
            return self.command.clone();
        }
        match self.provider.as_str() {
            "claude-cli" => "claude".into(),
            "codex-cli" => "codex".into(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AiConfig {
    #[serde(default)]
    pub default_provider: String,
    #[serde(default)]
    pub providers: std::collections::BTreeMap<String, ProviderConfig>,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
}

fn default_max_tokens() -> u32 {
    4096
}

impl AiConfig {
    pub fn active(&self) -> Option<(&str, &ProviderConfig)> {
        let name = if self.default_provider.is_empty() {
            self.providers.keys().next()?.as_str()
        } else {
            self.default_provider.as_str()
        };
        self.providers.get(name).map(|p| (name, p))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct General {
    #[serde(default)]
    pub lang: crate::i18n::Lang,
        /// "dark" | "light" | "system"
    #[serde(default = "default_theme")]
    pub theme: String,
        /// "Matrix" rain in the results panel while a search runs.
    #[serde(default = "default_true")]
    pub matrix: bool,
        /// Interval of the scheduled scan (systemd timer), in hours.
    #[serde(default = "default_auto_hours")]
    pub auto_scan_hours: u32,
}

fn default_auto_hours() -> u32 {
    24
}

fn default_true() -> bool {
    true
}

fn default_theme() -> String {
    "dark".into()
}

impl Default for General {
    fn default() -> Self {
        Self {
            lang: crate::i18n::Lang::Ro,
            theme: default_theme(),
            matrix: true,
            auto_scan_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub sites: Vec<SiteProfile>,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub general: General,
}

/// Looks up VAR=value in the known dotenv files (the first one found wins).
fn lookup_env_file(var: &str) -> Option<String> {
    let mut candidates = vec![config_dir().join("env")];
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".wpa").join("env"));
    }
    for path in candidates {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == var {
                    return Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

/// The technical name: config/data folders, package, menu entry, icons, units.
pub const APP_ID: &str = "smcstylus-m2-scaner";
/// The folder name used before 1.15.0 (migration only).
const LEGACY_ID: &str = "smc-m2-scanner";

pub fn config_dir() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join(APP_ID)
}

pub fn data_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join(APP_ID)
}

/// Moves the configuration and data folders of versions before 1.15.0 to the
/// new names. Runs at start-up (GUI and `--scan`) before anything reads them.
pub fn migrate_legacy_dirs() {
    for base in [dirs::config_dir(), dirs::data_dir()].into_iter().flatten() {
        let (old, new) = (base.join(LEGACY_ID), base.join(APP_ID));
        match migrate_dir(&old, &new, |a, b| std::fs::rename(a, b)) {
            Ok(Migrated::Copied(why)) => eprintln!("copied {} to {} (move failed: {why}); the old folder is kept", old.display(), new.display()),
            Ok(_) => {}
            Err(e) => eprintln!("could not move {} to {}: {e}; the old folder is kept", old.display(), new.display()),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Migrated {
    Nothing,
    Moved,
    /// The rename failed (reason); the folder was copied and the old one kept.
    Copied(String),
}

/// `old` → `new` only when `new` does not exist and `old` is a folder. A rename
/// keeps everything (permissions included); if it fails, the tree is copied
/// through `<new>.partial` (so `new` never appears half-written), the old
/// folder stays and `migration.log` in the new one says why.
fn migrate_dir(old: &std::path::Path, new: &std::path::Path, rename: impl Fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>) -> std::io::Result<Migrated> {
    if new.symlink_metadata().is_ok() || !old.is_dir() {
        return Ok(Migrated::Nothing);
    }
    let Err(why) = rename(old, new) else { return Ok(Migrated::Moved) };
    let partial = new.with_extension("partial");
    let _ = std::fs::remove_dir_all(&partial);
    let res = copy_tree(old, &partial).and_then(|_| {
        std::fs::write(
            partial.join("migration.log"),
            format!("{} copied from {} (move failed: {why}); the old folder was kept.\n", chrono::Local::now().to_rfc3339(), old.display()),
        )?;
        std::fs::rename(&partial, new)
    });
    if let Err(e) = res {
        let _ = std::fs::remove_dir_all(&partial);
        return Err(e);
    }
    Ok(Migrated::Copied(why.to_string()))
}

/// Recursive copy that keeps the permission bits; symlinks are copied as links.
fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let t = e.file_type()?;
        if t.is_dir() {
            copy_tree(&src, &dst)?;
        } else if t.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&src)?, &dst)?;
        } else {
            std::fs::copy(&src, &dst)?;
        }
    }
    std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())
}

/// A file path recorded before 1.15.0 (e.g. a backup in the change journal)
/// → the same file in the moved data folder, when the recorded one is gone.
pub fn relocated(recorded: &str) -> PathBuf {
    match dirs::data_dir() {
        Some(base) => relocate(recorded, &base.join(LEGACY_ID), &data_dir()),
        None => PathBuf::from(recorded),
    }
}

fn relocate(recorded: &str, old_root: &std::path::Path, new_root: &std::path::Path) -> PathBuf {
    let p = PathBuf::from(recorded);
    match p.strip_prefix(old_root) {
        Ok(rest) if !p.exists() => new_root.join(rest),
        _ => p,
    }
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.toml")
}

impl AppConfig {
    pub fn load() -> Result<Self> {
        let path = config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("{} {}", crate::i18n::tr("cannot read"), path.display()))?;
        toml::from_str(&raw).with_context(|| format!("{} {}", crate::i18n::tr("invalid TOML in"), path.display()))
    }

    pub fn save(&self) -> Result<()> {
        let dir = config_dir();
        std::fs::create_dir_all(&dir)?;
        let raw = toml::to_string_pretty(self)?;
        let path = config_path();
        std::fs::write(&path, raw)?;
                // Contains API keys — only the owner has any business here.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// A fresh base folder with an old-style tree: dir 700, file 600.
    fn base(tag: &str) -> PathBuf {
        let b = std::env::temp_dir().join(format!("smcstylus-m2-scaner-migrate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(&b).unwrap();
        b
    }

    fn old_tree(b: &Path) -> PathBuf {
        let old = b.join(LEGACY_ID);
        std::fs::create_dir_all(old.join("backups")).unwrap();
        std::fs::write(old.join("backups/x.sql"), "REPLACE INTO t VALUES (1);").unwrap();
        std::fs::set_permissions(old.join("backups/x.sql"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(old.join("backups"), std::fs::Permissions::from_mode(0o700)).unwrap();
        old
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn old_only_is_moved() {
        let b = base("old");
        let (old, new) = (old_tree(&b), b.join(APP_ID));
        assert_eq!(migrate_dir(&old, &new, |a, c| std::fs::rename(a, c)).unwrap(), Migrated::Moved);
        assert!(!old.exists());
        assert_eq!(std::fs::read_to_string(new.join("backups/x.sql")).unwrap(), "REPLACE INTO t VALUES (1);");
        assert_eq!((mode(&new.join("backups")), mode(&new.join("backups/x.sql"))), (0o700, 0o600));
        // second start: nothing to do
        assert_eq!(migrate_dir(&old, &new, |a, c| std::fs::rename(a, c)).unwrap(), Migrated::Nothing);
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn both_or_new_only_are_untouched() {
        let b = base("both");
        let (old, new) = (old_tree(&b), b.join(APP_ID));
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("config.toml"), "new").unwrap();
        assert_eq!(migrate_dir(&old, &new, |a, c| std::fs::rename(a, c)).unwrap(), Migrated::Nothing);
        assert!(old.join("backups/x.sql").exists());
        assert_eq!(std::fs::read_to_string(new.join("config.toml")).unwrap(), "new");
        assert!(!new.join("backups").exists());
        // new only
        std::fs::remove_dir_all(&old).unwrap();
        assert_eq!(migrate_dir(&old, &new, |a, c| std::fs::rename(a, c)).unwrap(), Migrated::Nothing);
        assert_eq!(std::fs::read_to_string(new.join("config.toml")).unwrap(), "new");
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn failed_rename_copies_and_keeps_the_old_folder() {
        let b = base("copy");
        let (old, new) = (old_tree(&b), b.join(APP_ID));
        std::os::unix::fs::symlink("backups/x.sql", old.join("latest")).unwrap();
        let fail = |_: &Path, _: &Path| Err(std::io::Error::other("cross-device"));
        assert_eq!(migrate_dir(&old, &new, fail).unwrap(), Migrated::Copied("cross-device".into()));
        assert!(old.join("backups/x.sql").exists(), "old folder kept");
        assert_eq!(std::fs::read_to_string(new.join("backups/x.sql")).unwrap(), "REPLACE INTO t VALUES (1);");
        assert_eq!((mode(&new.join("backups")), mode(&new.join("backups/x.sql"))), (0o700, 0o600));
        assert_eq!(std::fs::read_link(new.join("latest")).unwrap(), PathBuf::from("backups/x.sql"));
        assert!(std::fs::read_to_string(new.join("migration.log")).unwrap().contains("cross-device"));
        assert!(!new.with_extension("partial").exists());
        // a failed copy leaves no new folder (and no partial one)
        let (old2, new2) = (b.join("missing"), b.join("target2"));
        std::fs::create_dir(&old2).unwrap();
        std::fs::write(old2.join("f"), "x").unwrap();
        std::fs::set_permissions(old2.join("f"), std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(old2.join("f")).is_err() {
            // (skipped as root, which can read anything)
            assert!(migrate_dir(&old2, &new2, fail).is_err());
            assert!(!new2.exists() && !new2.with_extension("partial").exists());
        }
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn journal_paths_follow_the_moved_folder() {
        let (old, new) = (Path::new("/nonexistent/share").join(LEGACY_ID), Path::new("/nonexistent/share").join(APP_ID));
        let (old, new) = (old.as_path(), new.as_path());
        assert_eq!(relocate(old.join("backups/a.sql").to_str().unwrap(), old, new), new.join("backups/a.sql"));
        assert_eq!(relocate("/elsewhere/a.sql", old, new), PathBuf::from("/elsewhere/a.sql"));
        // an existing recorded file is used as is
        let here = std::env::current_dir().unwrap().join("Cargo.toml");
        let root = here.parent().unwrap();
        assert_eq!(relocate(here.to_str().unwrap(), root, new), here);
    }
}
