// SMCstylus M2 Scaner – configuration file integrity.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Configuration file integrity.
//!
//! `vendor-integrity` catches changes in code; this catches those in
//! configuration — for example a `composer update` that rewrites the `.htaccess` files
//! and removes the protection rules without anyone noticing.
//!
//! For `.htaccess` we keep the contents, so we can show which lines
//! disappeared. For `env.php` and `config.php` we keep ONLY the fingerprint: the first
//! contains the database password and the encryption key, and they have no business in a
//! file on the workstation.

use super::{Finding, Scan, ScanCtx, ScanOutcome, Severity};
use crate::i18n::{tr_in, Lang};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// (path relative to the Magento root, do we keep the contents?)
const TRACKED: &[(&str, bool)] = &[
    (".htaccess", true),
    ("pub/.htaccess", true),
    ("pub/media/.htaccess", true),
    ("pub/static/.htaccess", true),
    ("pub/errors/local.xml", true),
    ("app/etc/env.php", false),
    ("app/etc/config.php", false),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrackedFile {
    sha256: String,
        /// Absent for files with secrets.
    #[serde(default)]
    content: Option<String>,
}

type Baseline = BTreeMap<String, TrackedFile>;

pub struct ConfigIntegrity;

fn baseline_path(site: &str) -> PathBuf {
    crate::config::data_dir()
        .join("baselines")
        .join(site)
        .join("config-files.json")
}

impl Scan for ConfigIntegrity {
    fn id(&self) -> &str {
        "config-integrity"
    }
    fn name(&self) -> &str {
        "Configuration file integrity"
    }
    fn description(&self) -> &str {
        "Compares the .htaccess files, env.php and config.php against a local baseline; shows which lines disappeared from an .htaccess"
    }
    fn category(&self) -> &str {
        "integrity"
    }
    fn kind(&self) -> &str {
        "change"
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn icon(&self) -> &str {
        "file-lock"
    }
    fn name_in(&self, lang: Lang) -> &str {
        tr_in(lang, self.name())
    }
    fn description_in(&self, lang: Lang) -> &str {
        tr_in(lang, self.description())
    }
    fn help_in(&self, lang: Lang) -> &str {
        tr_in(lang, self.help())
    }
    fn help(&self) -> &str {
        "Keeps a baseline of the configuration files (.htaccess in the root, pub/, pub/media, pub/static, plus pub/errors/local.xml, env.php and config.php) and on every run shows what changed. For .htaccess it keeps the content, so it can list exactly which lines DISAPPEARED — useful because composer update rewrites these files on every upgrade and can silently drop the protection rules. For env.php and config.php it keeps only the fingerprint, never the content, because env.php holds the database password and the encryption key. A change to an .htaccess (high) usually means a lost rule; one to env.php — a credential rotation or unauthorized access, to be confirmed with the team."
    }

    fn run(&self, ctx: &ScanCtx) -> ScanOutcome {
        let started = chrono::Utc::now();
        let t0 = std::time::Instant::now();
        let mut outcome = ScanOutcome {
            scan_id: self.id().into(),
            scan_name: self.name_in(ctx.lang).into(),
            site: ctx.site.name.clone(),
            ok: true,
            error: None,
            findings: Vec::new(),
            raw: String::new(),
            started,
            duration_ms: 0,
        };

        let current = match collect(ctx) {
            Ok(c) => c,
            Err(err) => {
                outcome.ok = false;
                outcome.error = Some(format!("{err:#}"));
                outcome.duration_ms = t0.elapsed().as_millis() as u64;
                return outcome;
            }
        };
        outcome.raw = format!("{} {}, {} {}", TRACKED.len(), crate::i18n::tr("files tracked"), current.len(), crate::i18n::tr("found"));

        let path = baseline_path(&ctx.site.name);
        if !path.exists() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            match serde_json::to_string_pretty(&current)
                .map_err(anyhow::Error::from)
                .and_then(|raw| std::fs::write(&path, raw).map_err(Into::into))
            {
                Ok(()) => outcome.findings.push(Finding {
                    has_header: false,
                actions: Vec::new(),
                    scan: self.id().into(),
                    severity: Severity::Info,
                    title: format!("{} ({} {})", tr_in(ctx.lang, "Baseline created"), current.len(), tr_in(ctx.lang, "files")),
                    detail: format!(
                        "{} {}.\n{}",
                        tr_in(ctx.lang, "Saved to"),
                        path.display(),
                        tr_in(ctx.lang, "For env.php and config.php only the fingerprint is kept, never the content — the former holds the database password and the encryption key.")
                    ),
                    remediation: tr_in(ctx.lang, "The baseline is only worth something if the current state is the one you want. First check that the protection rules in .htaccess are in place (htaccess-guard scan), then run periodically.")
                        .into(),
                }),
                Err(e) => {
                    outcome.ok = false;
                    outcome.error = Some(format!("{}: {e}", crate::i18n::tr("cannot write the baseline")));
                }
            }
            outcome.duration_ms = t0.elapsed().as_millis() as u64;
            return outcome;
        }

        let baseline: Baseline = std::fs::read_to_string(&path)
            .ok()
            .and_then(|r| serde_json::from_str(&r).ok())
            .unwrap_or_default();

        for (name, cur) in &current {
            match baseline.get(name) {
                None => outcome.findings.push(Finding {
                    has_header: false,
                actions: Vec::new(),
                    scan: self.id().into(),
                    severity: Severity::Medium,
                    title: format!("{}: {name}", tr_in(ctx.lang, "New configuration file")),
                    detail: String::new(),
                    remediation: tr_in(ctx.lang, "Did not exist when the baseline was created. Check who added it.").into(),
                }),
                Some(old) if old.sha256 == cur.sha256 => {}
                Some(old) => {
                    let detail = match (&old.content, &cur.content) {
                        (Some(o), Some(n)) => describe_changes(ctx.lang, o, n),
                        _ => format!(
                            "{} ({}… -> {}…); {}",
                            tr_in(ctx.lang, "fingerprint changed"),
                            &old.sha256[..12.min(old.sha256.len())],
                            &cur.sha256[..12.min(cur.sha256.len())],
                            tr_in(ctx.lang, "content is not kept for this file")
                        ),
                    };
                    outcome.findings.push(Finding {
                        has_header: false,
                actions: Vec::new(),
                        scan: self.id().into(),
                        severity: severity_for(name),
                        title: format!("{}: {name}", tr_in(ctx.lang, "Changed")),
                        detail,
                        remediation: remediation_for(ctx.lang, name),
                    });
                }
            }
        }
        for name in baseline.keys() {
            if !current.contains_key(name) {
                outcome.findings.push(Finding {
                    has_header: false,
                actions: Vec::new(),
                    scan: self.id().into(),
                    severity: Severity::High,
                    title: format!("{}: {name}", tr_in(ctx.lang, "Missing")),
                    detail: String::new(),
                    remediation: tr_in(ctx.lang, "A configuration file that existed is gone. If it is an .htaccess, the protections it carried are no longer active.")
                        .into(),
                });
            }
        }

        if outcome.findings.is_empty() {
            outcome.findings.push(Finding {
                has_header: false,
                actions: Vec::new(),
                scan: self.id().into(),
                severity: Severity::Info,
                title: format!("{} ({} {})", tr_in(ctx.lang, "No changes"), current.len(), tr_in(ctx.lang, "files checked")),
                detail: String::new(),
                remediation: String::new(),
            });
        }
        outcome.duration_ms = t0.elapsed().as_millis() as u64;
        outcome
    }
}

/// `.htaccess` holds the active protections; a change there can open
/// the server, which is why it has higher severity than the rest.
fn severity_for(name: &str) -> Severity {
    if name.ends_with(".htaccess") {
        Severity::High
    } else {
        Severity::Medium
    }
}

fn remediation_for(lang: Lang, name: &str) -> String {
    if name.ends_with(".htaccess") {
        tr_in(lang, "A changed .htaccess may mean a protection rule is gone. The most common cause is not an attack but `composer update`, which rewrites these files on every upgrade — and can silently re-enable PHP execution in pub/media. Compare the lines below with what you expect, then either restore the rules or refresh the baseline if the change was intended.")
            .into()
    } else if name.ends_with("env.php") {
        tr_in(lang, "env.php holds the database password and the encryption key. An unexpected change means either a credential rotation by someone on the team, or unauthorized access. Confirm with the team before anything else.")
            .into()
    } else {
        tr_in(lang, "Check who made the change and whether it was intended.").into()
    }
}

/// Line-based difference, sufficient for configuration files: what disappeared
/// and what appeared. It is not a real diff — it compares sets of lines, so
/// order doesn't matter and duplicate lines are not counted. Concretely: if
/// a `RewriteRule .* - [F,L]` disappears but an identical one remains in the file,
/// the loss doesn't show up (verified on a real `.htaccess` with four such
/// rules). The distinctive line before it — the condition — always shows up,
/// and it is the one that says WHICH protection was lost.
fn describe_changes(lang: Lang, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let new_lines: Vec<&str> = new.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let removed: Vec<&str> = old_lines
        .iter()
        .filter(|l| !new_lines.contains(l))
        .copied()
        .collect();
    let added: Vec<&str> = new_lines
        .iter()
        .filter(|l| !old_lines.contains(l))
        .copied()
        .collect();

    let mut out = String::new();
    if !removed.is_empty() {
        out.push_str(&format!("--- {} {}:\n", removed.len(), tr_in(lang, "lines DISAPPEARED")));
        for l in removed.iter().take(25) {
            out.push_str(&format!("  - {l}\n"));
        }
        if removed.len() > 25 {
            out.push_str(&format!("  … +{}\n", removed.len() - 25));
        }
    }
    if !added.is_empty() {
        out.push_str(&format!("+++ {} {}:\n", added.len(), tr_in(lang, "lines appeared")));
        for l in added.iter().take(25) {
            out.push_str(&format!("  + {l}\n"));
        }
        if added.len() > 25 {
            out.push_str(&format!("  … +{}\n", added.len() - 25));
        }
    }
    if out.is_empty() {
        out.push_str(tr_in(lang, "content differs only by whitespace or blank lines"));
    }
    out
}

/// Reads all tracked files in a single connection.
/// Per-line format: `F <path> <sha256> <base64 or ->`.
fn collect(ctx: &ScanCtx) -> anyhow::Result<Baseline> {
    let mut script = format!(
        "cd {} || exit 2\n",
        super::shell_single_quote(&ctx.site.magento_root)
    );
    for (path, keep) in TRACKED {
        script.push_str(&format!(
            "if [ -f {p} ]; then \
               H=$(sha256sum {p} | cut -d' ' -f1); \
               if [ {k} = 1 ]; then B=$(base64 -w0 {p}); else B='-'; fi; \
               echo \"F {path} $H $B\"; \
             fi\n",
            p = super::shell_single_quote(path),
            k = if *keep { 1 } else { 0 },
        ));
    }
    let out = ctx.ssh.run_script(&script, 90)?;
    if out.status != 0 && out.stdout.is_empty() {
        anyhow::bail!("{}: {}", crate::i18n::tr("reading failed"), out.stderr.trim());
    }

    let mut map = Baseline::new();
    for line in out.stdout.lines() {
        let mut parts = line.splitn(4, ' ');
        if parts.next() != Some("F") {
            continue;
        }
        let (Some(path), Some(sha), Some(b64)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let content = if b64 == "-" {
            None
        } else {
            decode_base64(b64)
        };
        map.insert(
            path.to_string(),
            TrackedFile {
                sha256: sha.to_string(),
                content,
            },
        );
    }
    Ok(map)
}

/// Minimal base64 decoder — avoids a dependency for a few small files.
fn decode_base64(s: &str) -> Option<String> {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut nbits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = TBL.iter().position(|&t| t == c)? as u32;
        bits = (bits << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
                // "RewriteRule .* - [F,L]" encoded
        assert_eq!(
            decode_base64("UmV3cml0ZVJ1bGUgLiogLSBbRixMXQ==").as_deref(),
            Some("RewriteRule .* - [F,L]")
        );
        assert_eq!(decode_base64("YQ==").as_deref(), Some("a"));
        assert_eq!(decode_base64("YWI=").as_deref(), Some("ab"));
        assert_eq!(decode_base64("YWJj").as_deref(), Some("abc"));
    }


    #[test]
    fn diff_reports_removed_protection() {
        let old = "RewriteEngine On\nRewriteCond %{THE_REQUEST} upload\nRewriteRule .* - [F,L]\n";
        let new = "RewriteEngine On\n";
        let d = describe_changes(Lang::Ro, old, new);
        assert!(d.contains("DISPĂRUT"), "{d}");
        assert!(d.contains("RewriteRule .* - [F,L]"), "{d}");
        assert!(!d.contains("au apărut"), "{d}");
    }
}
