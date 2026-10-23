// SMCstylus M2 Scaner – declarative module engine.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Declarative module engine: a scan module = a TOML file.
//!
//! ```toml
//! id = "media-php"
//! name = "PHP in pub/media"
//! description = "pub/media must not contain PHP executables"
//! category = "filesystem"
//! timeout_secs = 120            # optional, default 120
//!
//! [script]                      # exactly one of [script] / sql
//! shell = '''
//! find {{magento_root}}/pub/media -type f -name "*.ph*"
//! '''
//! # sql = "SELECT ... FROM {{prefix}}admin_user"
//!
//! [[rule]]
//! when = "nonempty"             # nonempty | regex | count_gt | exit_nonzero
//! pattern = ""                  # for regex
//! value = 0                     # for count_gt (number of lines)
//! severity = "critical"
//! title = "PHP files in pub/media"
//! remediation = "Delete the files and check the php[0-9]* rule in pub/media/.htaccess"
//! ```
//!
//! Available variables: {{magento_root}}, {{php_bin}}, {{domlogs}},
//! {{prefix}} (the table prefix from env.php).

use super::{Finding, Scan, ScanCtx, ScanOutcome, Severity};
use crate::i18n::Lang;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct ScriptDef {
    pub shell: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleDef {
    pub when: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub value: u64,
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub remediation: String,
        /// Header row placed above the evidence (column names), optional.
    #[serde(default)]
    pub header: String,
        /// Remediation command (with {{magento_root}} etc.). If it contains `{path}`,
        /// one is generated for each absolute path from the evidence located under
        /// the Magento root. Runs only after user confirmation.
    #[serde(default)]
    pub fix: String,
        /// Folder (relative to the Magento root) the paths for `{path}` must be
        /// in — e.g. "pub/media". Empty = the whole root.
    #[serde(default)]
    pub fix_scope: String,
        /// Button text (e.g. "Log out"); empty = "Fix".
    #[serde(default)]
    pub fix_label: String,
        /// Extra actions (per-row menu): `[[rule.action]]`.
    #[serde(default, rename = "action")]
    pub actions: Vec<ActionDef>,
        /// How many evidence lines we keep in the finding (default 20).
    #[serde(default = "default_max_evidence")]
    pub max_evidence: usize,
}

fn default_max_evidence() -> usize {
    20
}

/// Translation of a rule, from a `<id>.<lang>.toml` file.
///
/// The rule is identified by `pattern` (the marker — stable, unique in the module);
/// for rules without a pattern (`nonempty`, `count_gt`, `exit_nonzero`) the
/// position is used. Empty fields fall back to the base text.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct RuleI18n {
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub fix_label: String,
        /// Translation of the actions, in their order in the module.
    #[serde(default, rename = "action")]
    pub actions: Vec<ActionI18n>,
}

/// An action of a rule: `[[rule.action]]` with label, fix (same
/// rules as `fix`: steps per line, SQL:, BLOCKIP:, {path}, {cell:N}), optional
/// fix_scope and input (the field label; the value replaces {input}).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ActionDef {
    pub label: String,
    pub fix: String,
    #[serde(default)]
    pub fix_scope: String,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub input_kind: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ActionI18n {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub input: String,
}

/// Contents of a translation file. Any missing field = the base text.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ModuleI18n {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub help: String,
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleI18n>,
        /// Phrases from the script/SQL output (markers, "summary:", "ok: …")
        /// replaced in the evidence at display time. Rule matching happens before,
        /// on the original output — so scripts and patterns stay untouched.
    #[serde(default)]
    pub output: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModuleDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
        /// Kind of scan: "traces" | "surface" | "change". Empty = unclassified.
    #[serde(default)]
    pub kind: String,
        /// Module version (semver), bumped on every change.
    #[serde(default = "default_version")]
    pub version: String,
        /// Icon (name from assets/icons); empty = default icon.
    #[serde(default)]
    pub icon: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
        /// Help text for the Help page: what it does, how to read the result.
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub script: Option<ScriptDef>,
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleDef>,
        /// Translations by language code ("en"), loaded from the paired
        /// `<id>.<lang>.toml` files. The text in the base module is English.
    #[serde(skip)]
    pub translations: std::collections::BTreeMap<String, ModuleI18n>,
}

fn default_category() -> String {
    "general".into()
}
fn default_version() -> String {
    "1.0.0".into()
}

fn default_timeout() -> u64 {
    120
}

/// `admin-users.ro.toml` → `Some(("admin-users", "ro"))`; `admin-users.toml` → `None`.
pub fn translation_file(name: &str) -> Option<(String, String)> {
    let base = name.strip_suffix(".toml")?;
    let (id, lang) = base.rsplit_once('.')?;
    if id.is_empty() || lang.len() != 2 || !lang.chars().all(|c| c.is_ascii_lowercase()) {
        return None;
    }
    Some((id.to_string(), lang.to_string()))
}

pub fn load_translation_str(name: &str, raw: &str) -> Option<ModuleI18n> {
    match toml::from_str::<ModuleI18n>(raw) {
        Ok(t) => Some(t),
        Err(err) => {
            eprintln!("invalid translation {name}: {err}");
            None
        }
    }
}

/// All translation files in a folder: (module id, language, contents).
pub fn load_translations_dir(dir: &Path) -> Vec<(String, String, ModuleI18n)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let path = e.path();
        let Some(fname) = path.file_name().and_then(|f| f.to_str()) else { continue };
        let Some((id, lang)) = translation_file(fname) else { continue };
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Some(t) = load_translation_str(fname, &raw) {
                out.push((id, lang, t));
            }
        }
    }
    out
}

impl ModuleDef {
    fn tr(&self, lang: Lang) -> Option<&ModuleI18n> {
                // the base module text is English
        if lang == Lang::En {
            return None;
        }
        self.translations.get(lang.code())
    }

    pub fn name_in(&self, lang: Lang) -> &str {
        match self.tr(lang) {
            Some(t) if !t.name.is_empty() => &t.name,
            _ => &self.name,
        }
    }
    pub fn description_in(&self, lang: Lang) -> &str {
        match self.tr(lang) {
            Some(t) if !t.description.is_empty() => &t.description,
            _ => &self.description,
        }
    }
    pub fn help_in(&self, lang: Lang) -> &str {
        match self.tr(lang) {
            Some(t) if !t.help.is_empty() => &t.help,
            _ => &self.help,
        }
    }

        /// Translation of rule `idx`: first by `pattern`, then by position.
    fn rule_tr(&self, lang: Lang, idx: usize) -> Option<&RuleI18n> {
        let t = self.tr(lang)?;
        let base = self.rules.get(idx)?;
        if !base.pattern.is_empty() {
            if let Some(r) = t.rules.iter().find(|r| r.pattern == base.pattern) {
                return Some(r);
            }
        }
        t.rules.get(idx).filter(|r| r.pattern.is_empty() || r.pattern == base.pattern)
    }

    pub fn rule_title_in(&self, lang: Lang, idx: usize) -> &str {
        match self.rule_tr(lang, idx) {
            Some(r) if !r.title.is_empty() => &r.title,
            _ => self.rules.get(idx).map(|r| r.title.as_str()).unwrap_or(""),
        }
    }
    pub fn rule_header_in(&self, lang: Lang, idx: usize) -> &str {
        match self.rule_tr(lang, idx) {
            Some(r) if !r.header.is_empty() => &r.header,
            _ => self.rules.get(idx).map(|r| r.header.as_str()).unwrap_or(""),
        }
    }
        /// The rule's actions, translated: first the one from `fix` (if any), then
        /// `[[rule.action]]` in order.
    pub fn rule_actions_in(&self, lang: Lang, idx: usize) -> Vec<ActionDef> {
        let Some(rule) = self.rules.get(idx) else { return Vec::new() };
        let mut out = Vec::new();
        if !rule.fix.is_empty() {
            out.push(ActionDef {
                label: self.rule_fix_label_in(lang, idx).to_string(),
                fix: rule.fix.clone(),
                fix_scope: rule.fix_scope.clone(),
                ..Default::default()
            });
        }
        let tr = self.rule_tr(lang, idx);
        for (i, a) in rule.actions.iter().enumerate() {
            let t = tr.and_then(|r| r.actions.get(i));
            let mut a = a.clone();
            if let Some(t) = t {
                if !t.label.is_empty() {
                    a.label = t.label.clone();
                }
                if !t.input.is_empty() {
                    a.input = t.input.clone();
                }
            }
            out.push(a);
        }
        out
    }

    pub fn rule_fix_label_in(&self, lang: Lang, idx: usize) -> &str {
        match self.rule_tr(lang, idx) {
            Some(r) if !r.fix_label.is_empty() => &r.fix_label,
            _ => self.rules.get(idx).map(|r| r.fix_label.as_str()).unwrap_or(""),
        }
    }
    pub fn rule_remediation_in(&self, lang: Lang, idx: usize) -> &str {
        match self.rule_tr(lang, idx) {
            Some(r) if !r.remediation.is_empty() => &r.remediation,
            _ => self.rules.get(idx).map(|r| r.remediation.as_str()).unwrap_or(""),
        }
    }
}

/// Parses a module from a string (used for the embedded modules).
pub fn load_str(name: &str, raw: &str) -> Option<ModuleDef> {
    match toml::from_str::<ModuleDef>(raw) {
        Ok(def) => {
            if def.script.is_some() == def.sql.is_some() {
                eprintln!("module ignored {name}: it needs exactly one of [script] and sql");
                return None;
            }
            Some(def)
        }
        Err(err) => {
            eprintln!("invalid module {name}: {err}");
            None
        }
    }
}

pub fn load_dir(dir: &Path) -> Vec<ModuleDef> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("toml") {
            continue;
        }
                // the paired translation files are loaded separately (load_translations_dir)
        if path
            .file_name()
            .and_then(|f| f.to_str())
            .and_then(translation_file)
            .is_some()
        {
            continue;
        }
        match std::fs::read_to_string(&path)
            .map_err(anyhow::Error::from)
            .and_then(|raw| toml::from_str::<ModuleDef>(&raw).map_err(Into::into))
        {
            Ok(def) => {
                if def.script.is_some() == def.sql.is_some() {
                    eprintln!(
                        "module ignored {}: it needs exactly one of [script] and sql",
                        path.display()
                    );
                    continue;
                }
                out.push(def);
            }
            Err(err) => eprintln!("invalid module {}: {err:#}", path.display()),
        }
    }
    out
}

impl Scan for ModuleDef {
    fn id(&self) -> &str {
        &self.id
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn category(&self) -> &str {
        &self.category
    }
    fn kind(&self) -> &str {
        &self.kind
    }
    fn version(&self) -> &str {
        &self.version
    }
    fn icon(&self) -> &str {
        if self.icon.is_empty() { "scans" } else { &self.icon }
    }
    fn paged(&self) -> bool {
        self.sql.as_deref().unwrap_or("").contains("{{limit}}") || self.script.as_ref().is_some_and(|s| s.shell.contains("{{limit}}"))
    }
    fn help(&self) -> &str {
        &self.help
    }
    fn name_in(&self, lang: Lang) -> &str {
        ModuleDef::name_in(self, lang)
    }
    fn description_in(&self, lang: Lang) -> &str {
        ModuleDef::description_in(self, lang)
    }
    fn help_in(&self, lang: Lang) -> &str {
        ModuleDef::help_in(self, lang)
    }

    fn run(&self, ctx: &ScanCtx) -> ScanOutcome {
        let started = chrono::Utc::now();
        let t0 = std::time::Instant::now();
        let mut outcome = ScanOutcome {
            scan_id: self.id.clone(),
            scan_name: self.name_in(ctx.lang).to_string(),
            site: ctx.site.name.clone(),
            ok: true,
            error: None,
            findings: Vec::new(),
            raw: String::new(),
            started,
            duration_ms: 0,
        };

        let (output, status) = match self.fetch(ctx) {
            Ok(r) => r,
            Err(err) => {
                outcome.ok = false;
                outcome.error = Some(format!("{err:#}"));
                outcome.duration_ms = t0.elapsed().as_millis() as u64;
                return outcome;
            }
        };
        outcome.raw = super::truncate_raw(&output, 64 * 1024);
        outcome.findings = self.findings(ctx, ctx.lang, &output, status);
        outcome.duration_ms = t0.elapsed().as_millis() as u64;
        outcome
    }
}

impl ModuleDef {
        /// Raw output of the module's script/SQL and its exit status.
    fn fetch(&self, ctx: &ScanCtx) -> anyhow::Result<(String, i32)> {
        if let Some(script) = &self.script {
            let o = ctx.ssh.run_script(&ctx.substitute(&script.shell), self.timeout_secs)?;
            Ok((format!("{}{}", o.stdout, o.stderr), o.status))
        } else if let Some(sql) = &self.sql {
            Ok((ctx.sql(&ctx.substitute(sql))?, 0))
        } else {
            unreachable!("validated at load time");
        }
    }

        /// The findings (with their actions) for a script/SQL output, in `lang`.
    fn findings(&self, ctx: &ScanCtx, lang: Lang, output: &str, status: i32) -> Vec<Finding> {
        let mut out = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(mut f) = eval_rule(self, rule, idx, lang, output, status) {
                let all: Vec<&str> = f.detail.lines().filter(|l| !l.trim().is_empty()).collect();
                                // with a header, each row must have exactly as many columns as
                                // the header — a stray «|» in a value would shift the columns
                let columns = (f.has_header && !all.is_empty()).then(|| all[0].split('|').count());
                let lines: Vec<&str> = all.into_iter().skip(f.has_header as usize).collect();
                for a in self.rule_actions_in(lang, idx) {
                    let template = ctx.substitute(&a.fix);
                    let mut fa = crate::scan::FindingAction { label: a.label, input: a.input, input_kind: a.input_kind, ..Default::default() };
                    if is_per_row(&template) {
                        fa.rows = build_fix_rows(&template, &lines, &ctx.site.magento_root, &a.fix_scope, columns);
                        for c in fa.rows.iter().flatten() {
                            if !fa.all.contains(c) {
                                fa.all.push(c.clone());
                            }
                        }
                    } else {
                        fa.all = vec![template];
                    }
                    if !fa.all.is_empty() {
                        f.actions.push(fa);
                    }
                }
                out.push(f);
            }
        }
        out
    }
}

impl ModuleI18n {
        /// The translated texts mention the markers; we rename them as in the evidence,
        /// so the help and remediation name exactly what the user sees.
    pub fn rename_markers_in_texts(&mut self) {
                // In texts the markers appear without «: » ("BOT_SCANNER (medium)"), so we also use
                // the cleaned form of the keys that are a single word.
        let token = |k: &str| k.trim_matches(|c: char| c == ':' || c.is_whitespace()).to_string();
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (k, v) in &self.output {
            pairs.push((k.clone(), v.clone()));
            let (tk, tv) = (token(k), token(v));
            if !tk.is_empty() && tk != *k && tk.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                pairs.push((tk, tv));
            }
        }
        pairs.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        let apply = |text: &mut String| {
            for (from, to) in &pairs {
                if text.contains(from.as_str()) {
                    *text = replace_whole(text, from, to);
                }
            }
        };
        apply(&mut self.description);
        apply(&mut self.help);
        for r in &mut self.rules {
            apply(&mut r.title);
            apply(&mut r.remediation);
        }
    }
}

/// `text.replace(from, to)`, but a `from` that starts/ends with a word character only
/// matches at a word boundary there — `ALT_HEADER_SET` must not rename `ALT_HEADER_SETAT`.
fn replace_whole(text: &str, from: &str, to: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let (fw, lw) = (from.chars().next().is_some_and(word), from.chars().last().is_some_and(word));
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(from) {
        let end = i + from.len();
        let prev = rest[..i].chars().last().or_else(|| out.chars().last());
        let before_ok = !fw || !prev.is_some_and(word);
        let after_ok = !lw || !rest[end..].chars().next().is_some_and(word);
        if before_ok && after_ok {
            out.push_str(&rest[..i]);
            out.push_str(to);
        } else {
            out.push_str(&rest[..end]);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

impl ModuleDef {
        /// Translates the known phrases in the evidence; longest first, so a phrase
        /// that contains another isn't broken by replacing the shorter one.
    pub fn localize_output(&self, lang: Lang, text: &str) -> String {
        let Some(t) = self.translations.get(lang.code()) else {
            return text.to_string();
        };
        let mut pairs: Vec<(&String, &String)> = t.output.iter().collect();
        pairs.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        let mut out = text.to_string();
        for (from, to) in pairs {
            out = out.replace(from.as_str(), to);
        }
        out
    }
}

/// A template with `{path}` or `{cell:N}` produces one command per row.
pub fn is_per_row(template: &str) -> bool {
    template.contains("{path}") || template.contains("{cell:")
}

/// Command for each evidence row. The values come from the output on the server
/// (so they are untrusted):
/// - `{path}`: the cell/line that is a path, only in the allowed zone (`scope`,
///   relative to the Magento root), without «..» and control characters, put
///   between single quotes;
/// - `{cell:N}`: column N, only simple characters (letters, digits, . _ - / :).
///
/// A row that fails validation gets no command (None).
pub fn build_fix_rows(template: &str, lines: &[&str], magento_root: &str, scope: &str, columns: Option<usize>) -> Vec<Option<String>> {
    let root = format!("{}/", magento_root.trim_end_matches('/'));
    let zone = match scope.trim_matches('/') {
        "" => root.clone(),
        s => format!("{root}{s}/"),
    };
    lines
        .iter()
        .map(|line| {
            if columns.is_some_and(|n| row_cells(line).len() != n) {
                return None;
            }
            fix_for_line(template, line, &zone)
        })
        .collect()
}

/// Cells of a row "MARKER: a | b" or "a | b | c" (the marker with «: » is not a column).
fn row_cells(line: &str) -> Vec<&str> {
    let body = match line.split_once(": ") {
        Some((pre, rest)) if !pre.is_empty() && pre.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && rest.contains('|') => rest,
        _ => line,
    };
    body.split('|').map(str::trim).collect()
}

fn fix_for_line(template: &str, line: &str, zone: &str) -> Option<String> {
    let mut cmd = template.to_string();
    if cmd.contains("{path}") {
                // a strange folder name (e.g. with a newline) can make the output
                // contain a "line" with another path; outside the zone it gets no command
        let path = evidence_path(line)?;
        let safe = path.starts_with(zone)
            && path.len() > zone.len()
            && !path.split('/').any(|seg| seg == "..")
            && !path.chars().any(|c| c.is_control());
        if !safe {
            return None;
        }
        cmd = cmd.replace("{path}", &super::shell_single_quote(path));
    }
    let cells = row_cells(line);
        // the local BOTEMAIL step receives an e-mail (with @ and +); the rest, only safe characters
    let email_step = template.starts_with("BOTEMAIL: ");
    while let Some(start) = cmd.find("{cell:") {
        let len = cmd[start..].find('}')?;
        let n: usize = cmd[start + 6..start + len].parse().ok()?;
        let v = cells.get(n).filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-/:".contains(c) || (email_step && "@+".contains(c))))?;
        cmd.replace_range(start..start + len + 1, v);
    }
    if email_step && crate::botlist::normalize(cmd.trim_start_matches("BOTEMAIL: ")).is_none() {
        return None;
    }
    Some(cmd)
}

/// List of unique commands; used by tests.
#[cfg(test)]
pub fn build_fix(template: &str, evidence: &str, magento_root: &str, scope: &str) -> Vec<String> {
    if !is_per_row(template) {
        return vec![template.to_string()];
    }
    let lines: Vec<&str> = evidence.lines().collect();
    let mut out: Vec<String> = Vec::new();
    for c in build_fix_rows(template, &lines, magento_root, scope, None).into_iter().flatten() {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Path from an evidence row: the whole cell starting with «/» (row
/// "a | b | /path | c") or the whole line — never a piece cut at
/// spaces. The same criterion is used by the Fix button on the table row.
pub fn evidence_path(line: &str) -> Option<&str> {
    let body = match line.split_once(": ") {
        Some((pre, rest)) if !pre.is_empty() && pre.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => rest,
        _ => line,
    };
    if body.contains('|') {
        body.split('|').map(str::trim).find(|c| c.starts_with('/'))
    } else {
        Some(body.trim()).filter(|b| b.starts_with('/'))
    }
}

fn eval_rule(def: &ModuleDef, rule: &RuleDef, idx: usize, lang: Lang, output: &str, status: i32) -> Option<Finding> {
    let lines: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
    let (hit, evidence): (bool, String) = match rule.when.as_str() {
        "nonempty" => (
            !lines.is_empty(),
            lines
                .iter()
                .take(rule.max_evidence)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        "regex" => {
                        // ponytail: regex-lite — we use contains on alternatives separated
                        // by «|» so we don't pull in the regex crate; enough for v1 modules.
            let pats: Vec<&str> = rule.pattern.split('|').filter(|p| !p.is_empty()).collect();
            let matched: Vec<&str> = lines
                .iter()
                .filter(|l| pats.iter().any(|p| l.contains(p)))
                .take(rule.max_evidence)
                .cloned()
                .collect();
            (!matched.is_empty(), matched.join("\n"))
        }
        "count_gt" => {
            let n = lines.len() as u64;
            (
                n > rule.value,
                format!(
                    "{n} {} {})\n{}",
                    crate::i18n::tr_in(lang, "lines (threshold:"),
                    rule.value,
                    lines
                        .iter()
                        .take(rule.max_evidence)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            )
        }
        "exit_nonzero" => (status != 0, format!("exit code {status}")),
        other => {
            eprintln!("module {}: unknown rule «{other}»", def.id);
            (false, String::new())
        }
    };
    if !hit {
        return None;
    }
    Some(Finding {
        scan: def.id.clone(),
        severity: Severity::parse(&rule.severity),
        title: def.rule_title_in(lang, idx).to_string(),
        has_header: !def.rule_header_in(lang, idx).is_empty(),
        actions: Vec::new(),
        detail: match def.rule_header_in(lang, idx) {
            "" => def.localize_output(lang, &evidence),
            h => format!("{h}\n{}", def.localize_output(lang, &evidence)),
        },
        remediation: def.rule_remediation_in(lang, idx).to_string(),
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn email_cells_only_for_the_local_bot_step() {
        let line = "ABANDONED_CART | 5 | X | a+b@c.de | guest";
        assert_eq!(fix_for_line("BOTEMAIL: {cell:3}", line, "/r").as_deref(), Some("BOTEMAIL: a+b@c.de"));
        assert_eq!(fix_for_line("BOTEMAIL: {cell:3}", "ABANDONED_CART | 5 | X | - | guest", "/r"), None);
        assert_eq!(fix_for_line("SQL: SELECT '{cell:3}'", line, "/r"), None);
    }
    use super::*;

    #[test]
    fn rule_header_goes_above_evidence_and_is_translated() {
        let mut d: ModuleDef = toml::from_str(r#"
id = "h"
name = "n"
[script]
shell = "true"
[[rule]]
when = "regex"
pattern = "BOT_"
severity = "low"
title = "t"
header = "ID | Name"
"#).unwrap();
        let t: ModuleI18n = toml::from_str("[[rule]]\npattern = \"BOT_\"\nheader = \"ID | Nume\"\n[output]\n\"| NO\" = \"| NU\"\n").unwrap();
        d.translations.insert("ro".into(), t);
        let rule = d.rules[0].clone();
        let f = eval_rule(&d, &rule, 0, Lang::Ro, "BOT_X: 1 | NO\nother row", 0).unwrap();
        assert_eq!(f.detail, "ID | Nume\nBOT_X: 1 | NU");
        let f = eval_rule(&d, &rule, 0, Lang::En, "BOT_X: 1 | NO", 0).unwrap();
        assert_eq!(f.detail, "ID | Name\nBOT_X: 1 | NO");
    }

    #[test]
    fn build_fix_only_for_safe_paths_under_root() {
        let ev = "WORLD_READABLE: 644 deploy /home/m/public_html/app/etc/config.php\n\
                  ALERT_OTHERS_READ: /home/m/public_html/app/etc/config.php\n\
                  ALERT_OTHERS_READ: /home/m/public_html/app/etc/di.xml\n\
                  ALERT_OTHERS_READ: /etc/passwd\n\
                  ALERT_OTHERS_READ: /home/m/public_html/../x\n\
                  ALERT_OTHERS_READ: /home/m/public_html/a'b";
        let f = build_fix("chmod o-rwx {path}", ev, "/home/m/public_html/", "");
        assert_eq!(f, vec![
            "chmod o-rwx '/home/m/public_html/app/etc/config.php'".to_string(),
            "chmod o-rwx '/home/m/public_html/app/etc/di.xml'".to_string(),
            "chmod o-rwx '/home/m/public_html/a'\\''b'".to_string(),
        ]);
        assert_eq!(build_fix("true", ev, "/x", ""), vec!["true".to_string()]);
        let rows = "WORLD_READABLE | 644 | deploy | /r/app/etc/config.php | 600\n\
                    ALERT_OTHERS_READ | 664 | deploy | /r/app/etc/di.xml | 660\n\
                    ALERT_OTHERS_READ | 664 | deploy | /r/app/etc/x.xml | 6;rm";
        assert_eq!(build_fix("chmod {cell:4} {path}", rows, "/r", "app/etc"), vec![
            "chmod 600 '/r/app/etc/config.php'".to_string(),
            "chmod 660 '/r/app/etc/di.xml'".to_string(),
        ]);
    }

    #[test]
    fn build_fix_rows_sql_aligned_with_rows() {
        let lines = ["ACTIVE_NOW | 12 | admin | 1.2.3.4", "OPEN_IDLE | 13 | x'y | 5.6.7.8", "OPEN_IDLE | 14;DROP | b | c"];
        let r = build_fix_rows("SQL: UPDATE s SET status=3 WHERE id='{cell:1}'", &lines, "/r", "", None);
        assert_eq!(r[0].as_deref(), Some("SQL: UPDATE s SET status=3 WHERE id='12'"));
        assert_eq!(r[1].as_deref(), Some("SQL: UPDATE s SET status=3 WHERE id='13'"));
        assert_eq!(r[2], None); // «;» doesn't pass
        let r = build_fix_rows("SQL: x WHERE u='{cell:2}'", &lines[1..2], "/r", "", None);
        assert_eq!(r[0], None); // the apostrophe doesn't pass
                // a «|» in a value shifts the columns: the row no longer gets a command
        let shifted = ["ALERT_X | a/b | 90000 | x | default | 0 | 14400", "ALERT_X | a/b | 90000 | default | 0 | 14400"];
        let r = build_fix_rows("SQL: SET '{cell:5}' WHERE p = '{cell:1}'", &shifted, "/r", "", Some(6));
        assert_eq!(r[0], None);
        assert_eq!(r[1].as_deref(), Some("SQL: SET '14400' WHERE p = 'a/b'"));
    }

    #[test]
    fn build_fix_scope_and_whole_paths() {
                // a folder with a newline in its name makes the second "line" look like env.php
        let ev = "/r/pub/media/a\n/r/app/etc/env.php\n/r/pub/media/my file.php";
        assert_eq!(build_fix("mv {path} /q/", ev, "/r", "pub/media"), vec![
            "mv '/r/pub/media/a' /q/".to_string(),
            "mv '/r/pub/media/my file.php' /q/".to_string(),
        ]);
        assert_eq!(evidence_path("ALERT_OTHERS_READ | 664 | m | /r/app/etc/di.xml | 660"), Some("/r/app/etc/di.xml"));
        assert_eq!(evidence_path("WORLD_READABLE: 644 deploy /r/x"), None);
    }

    #[test]
    fn output_phrases_translated_longest_first() {
        let mut d = base();
        let t: ModuleI18n = toml::from_str("[output]\n\"summary:\" = \"rezumat:\"\n\"ok: no probes\" = \"ok: fara sondari\"\n\"no\" = \"nu\"\n").unwrap();
        d.translations.insert("ro".into(), t);
        assert_eq!(d.localize_output(Lang::Ro, "summary: 3\nok: no probes"), "rezumat: 3\nok: fara sondari");
        assert_eq!(d.localize_output(Lang::En, "summary: 3"), "summary: 3");
    }

    fn base() -> ModuleDef {
        let mut d: ModuleDef = toml::from_str(r#"
id = "x"
name = "Name EN"
description = "Description EN"
help = "Help EN"
[script]
shell = "true"
[[rule]]
when = "regex"
pattern = "ALERT_A"
severity = "high"
title = "Title A EN"
remediation = "Rem A EN"
[[rule]]
when = "nonempty"
severity = "info"
title = "List EN"
remediation = "Rem list EN"
"#).unwrap();
        let t: ModuleI18n = toml::from_str(r#"
name = "Nume RO"
help = "Ajutor RO"
[[rule]]
pattern = "ALERT_A"
title = "Titlu A RO"
[[rule]]
pattern = ""
title = "Lista RO"
remediation = "Rem lista RO"
"#).unwrap();
        d.translations.insert("ro".into(), t);
        d
    }

    #[test]
    fn marker_rename_in_texts_respects_word_boundaries() {
        assert_eq!(replace_whole("ALT_HEADER_SETAT, ALT_HEADER_SET.", "ALT_HEADER_SET", "X"), "ALT_HEADER_SETAT, X.");
        assert_eq!(replace_whole("aSET SET", "SET", "Y"), "aSET Y");
        assert_eq!(replace_whole("| da |x| da |", "| da |", "| yes |"), "| yes |x| yes |");
    }

    #[test]
    fn translation_file_names() {
        assert_eq!(translation_file("admin-users.ro.toml"), Some(("admin-users".into(), "ro".into())));
        assert_eq!(translation_file("admin-users.toml"), None);
        assert_eq!(translation_file("x.RO.toml"), None);
        assert_eq!(translation_file("x.rom.toml"), None);
    }

    #[test]
    fn localized_texts_fall_back_to_base() {
        let d = base();
        assert_eq!(d.name_in(Lang::Ro), "Nume RO");
        assert_eq!(d.description_in(Lang::Ro), "Description EN"); // missing in RO → base
        assert_eq!(d.help_in(Lang::Ro), "Ajutor RO");
        assert_eq!(d.name_in(Lang::En), "Name EN");
                // rule 0 by pattern: translated title, missing remediation → base
        assert_eq!(d.rule_title_in(Lang::Ro, 0), "Titlu A RO");
        assert_eq!(d.rule_remediation_in(Lang::Ro, 0), "Rem A EN");
                // rule 1 (no pattern) by position
        assert_eq!(d.rule_title_in(Lang::Ro, 1), "Lista RO");
        assert_eq!(d.rule_remediation_in(Lang::Ro, 1), "Rem lista RO");
        assert_eq!(d.rule_title_in(Lang::En, 1), "List EN");
    }

    #[test]
    fn rule_matched_by_pattern_even_if_order_differs() {
        let mut d = base();
        let t: ModuleI18n = toml::from_str(r#"
[[rule]]
pattern = ""
title = "Lista RO"
[[rule]]
pattern = "ALERT_A"
title = "Titlu A RO (mutat)"
"#).unwrap();
        d.translations.insert("ro".into(), t);
        assert_eq!(d.rule_title_in(Lang::Ro, 0), "Titlu A RO (mutat)");
    }
}
