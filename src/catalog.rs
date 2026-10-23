// SMCstylus M2 Scaner – AI provider catalog.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The AI provider catalog + model discovery.
//!
//! Same flow as in wpa: you pick the provider from the catalog, press "verify and
//! list models", then pick the model (and the effort level, where the
//! provider publishes one) from the list — you type nothing by hand.

use crate::config::ProviderConfig;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
        /// API key (literal or env:)
    ApiKey,
        /// Local CLI with its own login
    Cli,
        /// No authentication (Ollama)
    None,
}

#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    pub default_endpoint: String,
    pub auth: Auth,
        /// Default binary, for CLI-type entries.
    pub command: String,
}

/// Shape in the user's catalog file.
#[derive(Debug, Deserialize)]
struct UserEntry {
    id: String,
    name: String,
    #[serde(default)]
    default_endpoint: String,
        /// "api_key" (default), "cli" or "none"
    #[serde(default)]
    auth: String,
    #[serde(default)]
    command: String,
}

#[derive(Debug, Deserialize)]
struct UserCatalog {
    #[serde(default, rename = "provider")]
    providers: Vec<UserEntry>,
}

/// The file through which you can add or fix providers without a new version
/// of the app. Endpoints change rarely, but new services appear often.
pub fn user_catalog_path() -> std::path::PathBuf {
    crate::config::config_dir().join("providers.toml")
}

/// The known providers: the embedded ones + those from `providers.toml`
/// (the same `id` overrides the embedded one).
pub fn catalog() -> &'static [CatalogEntry] {
    static CATALOG: std::sync::OnceLock<Vec<CatalogEntry>> = std::sync::OnceLock::new();
    CATALOG.get_or_init(|| {
        let mut out = builtin_catalog();
        let path = user_catalog_path();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            match toml::from_str::<UserCatalog>(&raw) {
                Ok(uc) => {
                    for u in uc.providers {
                        let entry = CatalogEntry {
                            auth: match u.auth.as_str() {
                                "cli" => Auth::Cli,
                                "none" => Auth::None,
                                _ => Auth::ApiKey,
                            },
                            id: u.id,
                            name: u.name,
                            default_endpoint: u.default_endpoint,
                            command: u.command,
                        };
                        match out.iter_mut().find(|e| e.id == entry.id) {
                            Some(slot) => *slot = entry,
                            None => out.push(entry),
                        }
                    }
                }
                Err(e) => eprintln!("providers.toml invalid ({}): {e}", path.display()),
            }
        }
        out
    })
}

fn entry(id: &str, name: &str, endpoint: &str, auth: Auth, command: &str) -> CatalogEntry {
    CatalogEntry {
        id: id.into(),
        name: name.into(),
        default_endpoint: endpoint.into(),
        auth,
        command: command.into(),
    }
}

fn builtin_catalog() -> Vec<CatalogEntry> {
    use Auth::{ApiKey, Cli, None as NoAuth};
    vec![
        entry("claude-cli", "Anthropic (Claude CLI — local login)", "", Cli, "claude"),
        entry("codex-cli", "OpenAI (Codex CLI — local login)", "", Cli, "codex"),
        entry("anthropic", "Anthropic (API)", "https://api.anthropic.com/v1", ApiKey, ""),
        entry("openai", "OpenAI (API)", "https://api.openai.com/v1", ApiKey, ""),
        entry("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", ApiKey, ""),
        entry("nvidia", "NVIDIA", "https://integrate.api.nvidia.com/v1", ApiKey, ""),
        entry("kilo", "Kilo Code", "https://api.kilo.ai/api/gateway", ApiKey, ""),
        entry("deepseek", "DeepSeek", "https://api.deepseek.com/v1", ApiKey, ""),
        entry("mistral", "Mistral AI", "https://api.mistral.ai/v1", ApiKey, ""),
        entry("google", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", ApiKey, ""),
        entry("xai", "xAI", "https://api.x.ai/v1", ApiKey, ""),
        entry("moonshot", "Moonshot AI (Kimi)", "https://api.moonshot.ai/v1", ApiKey, ""),
        entry("ollama", "Ollama (local)", "http://localhost:11434/v1", NoAuth, ""),
        entry("openai-compatible", "OpenAI-compatible endpoint", "", ApiKey, ""),
    ]
}

// --------------------------------------------------- model cache on disk

/// A provider's model list, with the time it was downloaded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedModels {
    pub fetched: chrono::DateTime<chrono::Utc>,
    pub models: Vec<ModelInfo>,
}

impl CachedModels {
        /// Models change often (vendors add/retire versions), so
        /// the list is considered expired after a day and refreshes itself.
    pub fn is_stale(&self) -> bool {
        chrono::Utc::now() - self.fetched > chrono::Duration::hours(24)
    }
}

pub type ModelCache = std::collections::BTreeMap<String, CachedModels>;

fn cache_path() -> std::path::PathBuf {
    crate::config::data_dir().join("models-cache.json")
}

pub fn load_cache() -> ModelCache {
    std::fs::read_to_string(cache_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_cache(cache: &ModelCache) {
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(raw) = serde_json::to_string_pretty(cache) {
        let _ = std::fs::write(path, raw);
    }
}

pub fn by_id(id: &str) -> Option<&'static CatalogEntry> {
    catalog().iter().find(|e| e.id == id)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModelInfo {
    pub id: String,
        /// Effort levels published by the provider (empty = it doesn't publish any).
    #[serde(default)]
    pub efforts: Vec<String>,
}

/// Queries the provider and returns the models it publishes.
/// Validates the configuration implicitly: if the list comes back, the provider works.
pub fn fetch_models(p: &ProviderConfig) -> Result<Vec<ModelInfo>> {
    match p.provider.as_str() {
        "claude-cli" => claude_cli_models(p),
        "codex-cli" => codex_cli_models(p),
        "anthropic" => anthropic_models(p),
        _ => openai_models(p),
    }
}

fn http_get(url: &str, headers: &[(&str, String)]) -> Result<serde_json::Value> {
    let mut req = ureq::get(url).timeout(std::time::Duration::from_secs(30));
    for (k, v) in headers {
        req = req.set(k, v);
    }
    match req.call() {
        Ok(r) => r.into_json().context(crate::i18n::tr("non-JSON response")),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            bail!("{code}: {}", crate::scan::truncate_raw(&body, 400))
        }
        Err(e) => bail!("{}: {e}", crate::i18n::tr("connection failed")),
    }
}

/// GET {base}/models — the OpenAI format, followed by almost all endpoints.
fn openai_models(p: &ProviderConfig) -> Result<Vec<ModelInfo>> {
    let base = p.effective_base_url();
    if base.is_empty() {
        bail!("{}", crate::i18n::tr("fill in the Base URL for this provider"));
    }
    let key = p.resolve_api_key().unwrap_or_default();
    let mut headers = Vec::new();
    if !key.is_empty() {
        headers.push(("authorization", format!("Bearer {key}")));
    }
    let v = http_get(&format!("{base}/models"), &headers)?;
    let arr = v["data"]
        .as_array()
        .or_else(|| v["models"].as_array())
        .context(crate::i18n::tr("the response does not contain the model list"))?;
    let mut out: Vec<ModelInfo> = arr
        .iter()
        .filter_map(|m| {
            m["id"]
                .as_str()
                .or_else(|| m["name"].as_str())
                .map(|id| ModelInfo { id: id.to_string(), efforts: Vec::new() })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    if out.is_empty() {
        bail!("{}", crate::i18n::tr("the provider published no models"));
    }
    Ok(out)
}

fn anthropic_models(p: &ProviderConfig) -> Result<Vec<ModelInfo>> {
    let base = p.effective_base_url();
    let key = p.resolve_api_key()?;
    let v = http_get(
        &format!("{base}/models"),
        &[
            ("x-api-key", key),
            ("anthropic-version", "2023-06-01".into()),
        ],
    )?;
    let arr = v["data"].as_array().context(crate::i18n::tr("response without a model list"))?;
    let mut out: Vec<ModelInfo> = arr
        .iter()
        .filter_map(|m| m["id"].as_str().map(|id| ModelInfo { id: id.into(), efforts: Vec::new() }))
        .collect();
    out.sort_by(|a, b| b.id.cmp(&a.id)); // newest first
    Ok(out)
}

fn run_cli(bin: &str, args: &[&str], timeout_hint: &str) -> Result<String> {
    use std::process::Command;
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("{} «{bin}» — {} ({timeout_hint})", crate::i18n::tr("cannot start"), crate::i18n::tr("is it installed?")))?;
    if !out.status.success() {
        bail!(
            "«{bin} {}» {}: {}",
            args.join(" "),
            crate::i18n::tr("failed"),
            crate::scan::truncate_raw(&String::from_utf8_lossy(&out.stderr), 400)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Checks whether a local CLI is authenticated (`codex login status`,
/// `claude auth status`). Returns false on any failure — it's only a UI
/// indicator, not a gate.
pub fn cli_logged_in(p: &ProviderConfig) -> bool {
    use std::process::Command;
    let bin = p.effective_command();
    let args: &[&str] = match p.provider.as_str() {
        "codex-cli" => &["login", "status"],
        "claude-cli" => &["auth", "status"],
        _ => return false,
    };
    Command::new(&bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `codex debug models` publishes JSON with slug + effort levels.
fn codex_cli_models(p: &ProviderConfig) -> Result<Vec<ModelInfo>> {
    let bin = p.effective_command();
    let raw = run_cli(&bin, &["debug", "models"], "login codex activ?")?;
    let v: serde_json::Value =
        serde_json::from_str(raw.trim()).context(crate::i18n::tr("`codex debug models` did not return JSON"))?;
    let arr = v["models"].as_array().context(crate::i18n::tr("JSON without a models field"))?;
    let out: Vec<ModelInfo> = arr
        .iter()
        .filter(|m| m["visibility"].as_str() != Some("hide"))
        .filter_map(|m| {
            let id = m["slug"].as_str()?.to_string();
            let efforts = m["supported_reasoning_levels"]
                .as_array()
                .map(|lv| {
                    lv.iter()
                        .filter_map(|l| l["effort"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            Some(ModelInfo { id, efforts })
        })
        .collect();
    if out.is_empty() {
        bail!("{}", crate::i18n::tr("codex published no visible model"));
    }
    Ok(out)
}

/// The Claude CLI publishes the aliases in `--help`, under the `--model` option.
fn claude_cli_models(p: &ProviderConfig) -> Result<Vec<ModelInfo>> {
    let bin = p.effective_command();
    let help = run_cli(&bin, &["--help"], "login claude activ?")?;
    let aliases = quoted_values(&help, "--model");
    let efforts = paren_values(&help, "--effort");
    let out: Vec<ModelInfo> = aliases
        .into_iter()
        .map(|id| ModelInfo { id, efforts: efforts.clone() })
        .collect();
    if out.is_empty() {
                // The CLI doesn't always publish aliases; empty model = the CLI's default.
        return Ok(vec![ModelInfo { id: String::new(), efforts }]);
    }
    Ok(out)
}

/// Extracts the quoted values from a help option's description.
fn quoted_values(help: &str, option: &str) -> Vec<String> {
    let Some(start) = help.find(option) else {
        return Vec::new();
    };
        // the description runs until the next option on a new line
    let tail = &help[start..];
    let end = tail[1..].find("\n  -").map(|i| i + 1).unwrap_or(tail.len());
    let text = &tail[..end];
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(a) = rest.find('\'') {
        let after = &rest[a + 1..];
        let Some(b) = after.find('\'') else { break };
        let val = &after[..b];
        if !val.is_empty() && !val.contains(' ') && !out.contains(&val.to_string()) {
            out.push(val.to_string());
        }
        rest = &after[b + 1..];
    }
    out
}

/// Extracts the values from a parenthesis: "(low, medium, high)".
fn paren_values(help: &str, option: &str) -> Vec<String> {
    let Some(start) = help.find(option) else {
        return Vec::new();
    };
    let tail = &help[start..];
    let Some(open) = tail.find('(') else { return Vec::new() };
    let Some(close) = tail[open..].find(')') else { return Vec::new() };
    tail[open + 1..open + close]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains(' '))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_values() {
        let help = "  --model <model>  Model to use, e.g. 'sonnet' or 'opus'\n  --effort <level>  Reasoning effort (low, medium, high)\n";
        assert_eq!(quoted_values(help, "--model"), vec!["sonnet", "opus"]);
        assert_eq!(paren_values(help, "--effort"), vec!["low", "medium", "high"]);
    }
}


