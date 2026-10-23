// SMCstylus M2 Scaner – scan types and registry.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Common scan types + the registry.
//!
//! Two kinds of scans:
//!  - native (Rust) — those that need local state (e.g. the vendor
//!    integrity baseline);
//!  - declarative — TOML files from the `modules/` folder (the app's own and
//!    the user's), loaded at startup. A new module = a new file,
//!    no recompilation. See [module::ModuleDef].

pub mod config_files;
pub mod module;
pub mod vendor;

use crate::config::SiteProfile;
use crate::ssh::Ssh;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
        /// Label in the interface's current language.
    pub fn label(&self) -> &'static str {
        crate::i18n::tr(match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
    pub fn parse(s: &str) -> Severity {
        match s.to_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub scan: String,
    pub severity: Severity,
    pub title: String,
        /// Evidence: the lines/values that triggered the rule.
    pub detail: String,
        /// "What can be done" — actionable text, shown and also given to the AI.
    pub remediation: String,
        /// The first line of `detail` is a table header (the rule has `header`).
    #[serde(default)]
    pub has_header: bool,
        /// Remediation actions (from `fix` and `[[rule.action]]`), each with
        /// its commands; empty = no buttons.
    #[serde(default)]
    pub actions: Vec<FindingAction>,
}

/// A remediation action for a result.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FindingAction {
        /// Text of the button / menu entry.
    pub label: String,
        /// Label of the input field (empty = no field); the value goes into the
        /// commands in place of `{input}`.
    #[serde(default)]
    pub input: String,
        /// "number" (digits only) or "name" (letters, digits, . _ -; default).
    #[serde(default)]
    pub input_kind: String,
        /// Commands for all rows ("for all").
    #[serde(default)]
    pub all: Vec<String>,
        /// Command for each table row (no header); None = no action.
    #[serde(default)]
    pub rows: Vec<Option<String>>,
}

/// The value entered for `{input}`: «number» = 1–10 digits, otherwise
/// 0–64 characters from letters, digits and . _ - (empty allowed — the template decides).
pub fn valid_input(kind: &str, v: &str) -> bool {
    if kind == "number" {
        !v.is_empty() && v.len() <= 10 && v.chars().all(|c| c.is_ascii_digit())
    } else {
        v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub scan_id: String,
    pub scan_name: String,
    pub site: String,
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    pub findings: Vec<Finding>,
        /// Raw (truncated) output — goes into the journal, useful for verification.
    pub raw: String,
    pub started: DateTime<Utc>,
    pub duration_ms: u64,
}

/// DB credentials read from the site's app/etc/env.php (cached per session).
#[derive(Debug, Clone, Deserialize)]
pub struct DbCreds {
    pub host: String,
    pub dbname: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub table_prefix: String,
}

pub struct ScanCtx {
    pub ssh: Ssh,
    pub site: SiteProfile,
        /// Language the findings are written in (title, remediation).
    pub lang: crate::i18n::Lang,
        /// How many rows paginated modules ask for ({{limit}}); "Load more" increases it.
    pub limit: usize,
    db: RefCell<Option<DbCreds>>,
}

/// Default row count of a paginated module (and the step of its "Load more").
pub const PAGE: usize = 100;

impl ScanCtx {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(site: SiteProfile) -> Self {
        Self::with_lang(site, crate::i18n::Lang::Ro)
    }

    pub fn with_lang(site: SiteProfile, lang: crate::i18n::Lang) -> Self {
        Self {
            ssh: Ssh::from_profile(&site),
            site,
            lang,
            limit: PAGE,
            db: RefCell::new(None),
        }
    }

        /// Substitutes the standard variables in a module script/SQL.
    pub fn substitute(&self, text: &str) -> String {
        let mut s = text.replace("{{magento_root}}", &self.site.magento_root);
        s = s.replace("{{php_bin}}", &self.site.php_bin);
        s = s.replace("{{site_name}}", &self.site.name);
        s = s.replace("{{limit}}", &self.limit.to_string());
        s = s.replace(
            "{{domlogs}}",
            self.site.domlogs.as_deref().unwrap_or("/etc/apache2/logs/domlogs"),
        );
        if text.contains("{{bot_emails}}") {
            s = s.replace("{{bot_emails}}", &crate::botlist::sql_list(&crate::botlist::load()));
        }
        if text.contains("{{prefix}}") {
            let prefix = self
                .db_creds()
                .map(|c| c.table_prefix)
                .unwrap_or_default();
            s = s.replace("{{prefix}}", &prefix);
        }
        s
    }

        /// Transport for SQL commands: `sql_host` if set, otherwise `ssh`.
    fn sql_ssh(&self) -> Ssh {
        match self.site.sql_host.as_deref().filter(|h| !h.is_empty()) {
            Some(h) => Ssh { host: h.to_string(), ..self.ssh.clone() },
            None => self.ssh.clone(),
        }
    }

    pub fn db_creds(&self) -> Result<DbCreds> {
        if let Some(c) = self.db.borrow().as_ref() {
            return Ok(c.clone());
        }
        let script = format!(
            r#"{php} -r '$e = include "{root}/app/etc/env.php";
$c = $e["db"]["connection"]["default"] ?? null;
if (!$c) {{ fwrite(STDERR, "env.php: no db section"); exit(1); }}
$c["table_prefix"] = $e["db"]["table_prefix"] ?? "";
echo json_encode($c);'"#,
            php = self.site.php_bin,
            root = self.site.magento_root
        );
        let out = self.ssh.run_script(&script, 30)?;
        if out.status != 0 {
            anyhow::bail!("{}: {}", crate::i18n::tr("cannot read env.php"), out.stderr.trim());
        }
        let creds: DbCreds = serde_json::from_str(out.stdout.trim())
            .context(crate::i18n::tr("env.php: unexpected JSON for the DB credentials"))?;
        check_table_prefix(&creds.table_prefix)?;
        *self.db.borrow_mut() = Some(creds.clone());
        Ok(creds)
    }

        /// Copy of the rows matching the condition, as `REPLACE
        /// INTO` statements (mysqldump) — run back, they restore the rows exactly as they were.
    pub fn dump_where(&self, table: &str, cond: &str) -> Result<String> {
        if table.is_empty() || !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            anyhow::bail!("{}: {table}", crate::i18n::tr("invalid table"));
        }
        let creds = self.db_creds()?;
        let script = format!(
            "export MYSQL_PWD={pw}\nmysqldump -h {host} -u {user} --default-character-set={DUMP_CHARSET} --no-create-info --skip-triggers --compact --skip-tz-utc --skip-lock-tables --no-tablespaces --replace --skip-extended-insert --where={cond} {db} {table} 2>&1",
            pw = shell_single_quote(&creds.password),
            host = shell_single_quote(&creds.host),
            user = shell_single_quote(&creds.username),
            db = shell_single_quote(&creds.dbname),
            cond = shell_single_quote(cond),
        );
        let out = self.sql_ssh().run_script(&script, 120)?;
        if out.status != 0 {
            anyhow::bail!("mysqldump: {}", out.stdout.trim());
        }
                // only the REPLACE statements (one row per line): a mysqldump
                // warning mixed into the copy would make the restore fail
        Ok(out.stdout.lines().filter(|l| l.starts_with("REPLACE INTO ")).map(|l| format!("{l}\n")).collect())
    }

        /// Runs SQL through the remote mysql client; TSV result without header (-N -B).
    pub fn sql(&self, query: &str) -> Result<String> {
        let creds = self.db_creds()?;
                // Query on stdin — no quoting problems; password via
                // MYSQL_PWD so it doesn't show up on the command line.
        let script = format!(
            "export MYSQL_PWD={pw}\nmysql -h {host} -u {user} {db} -N -B 2>&1",
            pw = shell_single_quote(&creds.password),
            host = shell_single_quote(&creds.host),
            user = shell_single_quote(&creds.username),
            db = shell_single_quote(&creds.dbname),
        );
        let full = format!("{script} <<'SMC_SQL_EOF'\n{query}\nSMC_SQL_EOF\n");
        let out = self.sql_ssh().run_script(&full, 60)?;
        if out.status != 0 {
            anyhow::bail!("{}: {}", crate::i18n::tr("mysql failed"), out.stdout.trim());
        }
        Ok(out.stdout)
    }
}

/// The prefix comes from env.php and goes into SQL: only `[A-Za-z0-9_]{0,64}`.
pub fn check_table_prefix(p: &str) -> Result<()> {
    if p.len() > 64 || !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        anyhow::bail!("{}", crate::i18n::tr("invalid table prefix"));
    }
    Ok(())
}

/// Connection charset of `mysqldump` from `dump_where`.
pub const DUMP_CHARSET: &str = "utf8mb4";

/// A `dump_where` copy ready to run through `ScanCtx::sql`: `--compact` drops `SET NAMES`,
/// and the `mysql` client may start in latin1 — without it, non-ASCII text would be double-encoded.
pub fn replay_sql(dump: &str) -> String {
    let head = format!("SET NAMES {DUMP_CHARSET};\n");
    if dump.starts_with(&head) {
                // new copies already start with it
        return dump.to_string();
    }
    format!("{head}{dump}")
}

pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub trait Scan: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn category(&self) -> &str;
        /// Kind of scan: "traces" (you were attacked), "surface" (it can be entered),
        /// "change" (something changed). Empty = unclassified.
    fn kind(&self) -> &str {
        ""
    }
        /// Module version (semver); bumped on every change to it.
    fn version(&self) -> &str {
        "1.0.0"
    }
        /// Icon in Help and in the scan list (name from assets/icons).
    fn icon(&self) -> &str {
        "scans"
    }
        /// The module limits its rows with {{limit}} — it has "Load more".
    fn paged(&self) -> bool {
        false
    }
        /// Text for the Help page; defaults to the short description.
    fn help(&self) -> &str {
        self.description()
    }
        /// Localized variants; defaults to the base text (English).
    fn name_in(&self, _lang: crate::i18n::Lang) -> &str {
        self.name()
    }
    fn description_in(&self, _lang: crate::i18n::Lang) -> &str {
        self.description()
    }
    fn help_in(&self, _lang: crate::i18n::Lang) -> &str {
        self.help()
    }
    fn run(&self, ctx: &ScanCtx) -> ScanOutcome;
}

/// Modules shipped with the app, embedded in the binary at compile time —
/// the app works from wherever it is started, with no files next to it.
static BUNDLED_MODULES: include_dir::Dir<'_> =
    include_dir::include_dir!("$CARGO_MANIFEST_DIR/modules");

/// The full registry: native scans + declarative modules.
///
/// Load order (later overrides by id): the embedded modules,
/// the `modules/` folder next to the binary / in the repo, then
/// `~/.config/smcstylus-m2-scaner/modules/` (the user's — the AI can also
/// write new modules here).
pub fn registry() -> Vec<Box<dyn Scan>> {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, Box<dyn Scan>> = BTreeMap::new();
    for (id, def) in module_defs() {
        by_id.insert(id, Box::new(def));
    }
    for native in native_scans() {
        by_id.insert(native.id().to_string(), native);
    }
    by_id.into_values().collect()
}

/// The declarative modules with their translations, by id.
fn module_defs() -> std::collections::BTreeMap<String, module::ModuleDef> {
    use std::collections::BTreeMap;
        // 1. declarative modules (base = English), embedded ones first, then from disk
    let mut defs: BTreeMap<String, module::ModuleDef> = BTreeMap::new();
    let mut translations: Vec<(String, String, module::ModuleI18n)> = Vec::new();

    for file in BUNDLED_MODULES.files() {
        let Some(name) = file.path().file_name().and_then(|f| f.to_str()) else { continue };
        if !name.ends_with(".toml") {
            continue;
        }
        let Some(raw) = file.contents_utf8() else { continue };
        if let Some((id, lang)) = module::translation_file(name) {
            if let Some(t) = module::load_translation_str(name, raw) {
                translations.push((id, lang, t));
            }
        } else if let Some(def) = module::load_str(name, raw) {
            defs.insert(def.id.clone(), def);
        }
    }
    for dir in module_dirs() {
        for def in module::load_dir(&dir) {
            defs.insert(def.id.clone(), def);
        }
        translations.extend(module::load_translations_dir(&dir));
    }
        // 2. translations attach to the module with the same id (last one wins)
    for (id, lang, mut t) in translations {
        t.rename_markers_in_texts();
        if let Some(def) = defs.get_mut(&id) {
            def.translations.insert(lang, t);
        }
    }
    defs
}

/// Native scans — those that need local state (baselines).
fn native_scans() -> Vec<Box<dyn Scan>> {
    vec![
        Box::new(vendor::VendorIntegrity),
        Box::new(config_files::ConfigIntegrity),
    ]
}

pub fn module_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
        // 1. next to the binary (installed) or in cwd (development)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.join("modules"));
        }
    }
    dirs.push(std::path::PathBuf::from("modules"));
        // 2. the user's
    dirs.push(crate::config::config_dir().join("modules"));
    dirs
}

pub fn truncate_raw(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…\n[{} {} {}]", &s[..cut], crate::i18n::tr("truncated,"), s.len(), crate::i18n::tr("bytes in total"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn replayed_dump_uses_the_dump_charset() {
        let s = super::replay_sql("REPLACE INTO `t` VALUES ('\u{0103}');\n");
        assert!(s.starts_with(&format!("SET NAMES {};\n", super::DUMP_CHARSET)));
        assert!(s.ends_with("REPLACE INTO `t` VALUES ('\u{0103}');\n"));
                // idempotent: a copy that already starts with SET NAMES doesn't get it twice
        assert_eq!(super::replay_sql(&s), s);
    }

    fn profile(sql_host: Option<&str>) -> crate::config::SiteProfile {
        crate::config::SiteProfile {
            name: "t".into(),
            host: "docker:www-data@app".into(),
            port: None,
            identity_file: None,
            magento_root: "/r".into(),
            php_bin: "php".into(),
            domlogs: None,
            sql_host: sql_host.map(Into::into),
        }
    }

    #[test]
    fn table_prefix_validator() {
        for ok in ["", "m2_", "A9_z"] {
            assert!(super::check_table_prefix(ok).is_ok(), "{ok}");
        }
        for bad in ["a`b", "a b", "x';--", "é_", &"a".repeat(65)] {
            assert!(super::check_table_prefix(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sql_uses_sql_host_when_set() {
        let ctx = super::ScanCtx::new(profile(Some("docker:db_container")));
        assert_eq!(ctx.sql_ssh().host, "docker:db_container");
        assert_eq!(ctx.ssh.host, "docker:www-data@app");
        let ctx = super::ScanCtx::new(profile(None));
        assert_eq!(ctx.sql_ssh().host, "docker:www-data@app");
    }

    #[test]
    fn profile_without_sql_host_deserializes() {
        let p: crate::config::SiteProfile = toml::from_str("name=\"a\"\nhost=\"h\"\nmagento_root=\"/r\"").unwrap();
        assert!(p.sql_host.is_none());
    }

    #[test]
    fn registry_applies_ro_translations() {
        use crate::i18n::Lang;
        let scans = super::registry();
        let m = scans.iter().find(|s| s.id() == "admin-users").expect("admin-users");
        assert_ne!(m.name_in(Lang::Ro), m.name_in(Lang::En), "RO translation was not applied");
        assert!(!m.help_in(Lang::Ro).is_empty());
                // native scans have RO too
        let v = scans.iter().find(|s| s.id() == "vendor-integrity").unwrap();
        assert_ne!(v.name_in(Lang::Ro), v.name_in(Lang::En));
    }


    #[test]
    fn registry_loads_bundled_modules() {
        let scans = super::registry();
                // 15 embedded TOML modules + native vendor-integrity
        assert!(
            scans.len() >= 22,
            "the registry has only {} scans — the embedded modules were not loaded",
            scans.len()
        );
        for required in [
            "media-php", "webshell-ioc", "htaccess-guard", "upload-probes", "upload-validators",
            "admin-users", "api-tokens", "admin-sessions", "ssh-keys",
            "cron-audit", "cron-health", "magento-version", "config-flags",
            "env-perms", "recent-php", "cms-injection", "vendor-integrity",
            "rest-anonymous-write", "csrf-formkey", "eav-html-content", "config-integrity", "bot-customers",
        ] {
            assert!(
                scans.iter().any(|s| s.id() == required),
                "missing scan «{required}»"
            );
        }
    }
}
