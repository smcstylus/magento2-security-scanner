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
        /// Lookup for `env:`: process environment → `~/.config/smc-m2-scanner/env`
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
                crate::i18n::tr("variable {var} is not set (neither in the environment, nor in ~/.config/smc-m2-scanner/env, nor in ~/.wpa/env)")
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

pub fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("smc-m2-scanner")
}

pub fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("smc-m2-scanner")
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
