// SMCstylus M2 Scaner – vendor code integrity.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Vendor code integrity — catches modified core files even
//! when the attacker forged their date (mtime), which `find -newer` misses.
//!
//! The method here is the repeatable variant: on the first run a local
//! baseline is made (sha256 for each .php in vendor/magento); on following
//! runs the modified / new / missing files are reported.
//! The baseline is made ONLY on a state verified clean — the app says
//! so explicitly in the first-run finding.
//!
//! Comparison with pristine composer archives (the definitive method) stays on the
//! v2 list — it needs the site's composer cache and is much slower.

use super::{Finding, Scan, ScanCtx, ScanOutcome, Severity};
use crate::i18n::{tr_in, Lang};

use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct VendorIntegrity;

fn baseline_path(site: &str) -> PathBuf {
    crate::config::data_dir()
        .join("baselines")
        .join(site)
        .join("vendor-sha256.txt")
}

impl Scan for VendorIntegrity {
    fn id(&self) -> &str {
        "vendor-integrity"
    }
    fn name(&self) -> &str {
        "vendor/ integrity (sha256 baseline)"
    }
    fn description(&self) -> &str {
        "sha256 of every .php in vendor/magento; diff against a local baseline. Catches changes with a forged mtime."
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
        "shield-check"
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
        "On the first run it hashes every .php file in vendor/magento with sha256 and stores a local baseline. On later runs it reports files that changed, appeared or disappeared. It is the only method that catches a core file modified with a forged date: an attacker can reset an infected file's mtime to the package date so it never shows up in 'recently modified' searches, but cannot forge the content without changing the hash. The baseline is only worth something if it was taken on a verified-clean state. A MODIFIED file (critical) is either a conscious patch or malware; compare it against the pristine composer archive before anything else."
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

                // 25k+ files → LC_ALL=C sort for a stable diff; 10 min timeout.
        let script = format!(
            r#"cd {root} || exit 2
find vendor/magento -type f -name '*.php' -print0 2>/dev/null \
  | LC_ALL=C sort -z | xargs -0 -r sha256sum"#,
            root = crate::scan::shell_single_quote(&ctx.site.magento_root)
        );
        let out = match ctx.ssh.run_script(&script, 600) {
            Ok(o) if o.status == 0 || !o.stdout.is_empty() => o,
            Ok(o) => {
                outcome.ok = false;
                outcome.error = Some(format!("exit {}: {}", o.status, o.stderr.trim()));
                outcome.duration_ms = t0.elapsed().as_millis() as u64;
                return outcome;
            }
            Err(err) => {
                outcome.ok = false;
                outcome.error = Some(format!("{err:#}"));
                outcome.duration_ms = t0.elapsed().as_millis() as u64;
                return outcome;
            }
        };

        let current = parse_sha_lines(&out.stdout);
        outcome.raw = format!("{} {}", current.len(), crate::i18n::tr(".php files in vendor/magento"));

        let bpath = baseline_path(&ctx.site.name);
        if !bpath.exists() {
            if let Some(dir) = bpath.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(err) = std::fs::write(&bpath, &out.stdout) {
                outcome.ok = false;
                outcome.error = Some(format!("{}: {err}", crate::i18n::tr("cannot write the baseline")));
            } else {
                outcome.findings.push(Finding {
                    has_header: false,
                actions: Vec::new(),
                    scan: self.id().into(),
                    severity: Severity::Info,
                    title: format!("{} ({} {})", tr_in(ctx.lang, "Baseline created"), current.len(), tr_in(ctx.lang, "files")),
                    detail: format!(
                        "{} {}. {}",
                        tr_in(ctx.lang, "Saved to"),
                        bpath.display(),
                        tr_in(ctx.lang, "WARNING: the baseline is only meaningful if the current state is verified clean (e.g. right after a composer install from pristine archives).")
                    ),
                    remediation: tr_in(ctx.lang, "Run the scan periodically; future differences show up as findings.").into(),
                });
            }
            outcome.duration_ms = t0.elapsed().as_millis() as u64;
            return outcome;
        }

        let baseline_raw = std::fs::read_to_string(&bpath).unwrap_or_default();
        let baseline = parse_sha_lines(&baseline_raw);

        let mut changed = Vec::new();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        for (path, hash) in &current {
            match baseline.get(path) {
                Some(old) if old == hash => {}
                Some(_) => changed.push(path.as_str()),
                None => added.push(path.as_str()),
            }
        }
        for path in baseline.keys() {
            if !current.contains_key(path) {
                removed.push(path.as_str());
            }
        }

                // A modified file in vendor = either a legitimate patch or malware (backdoor
                // with forged mtime). Maximum severity, the human decides.
        if !changed.is_empty() {
            outcome.findings.push(Finding {
                has_header: false,
                actions: Vec::new(),
                scan: self.id().into(),
                severity: Severity::Critical,
                title: format!("{} {}", changed.len(), tr_in(ctx.lang, "files MODIFIED vs. baseline")),
                detail: list_evidence(&changed),
                remediation: tr_in(ctx.lang, "Compare each file against the pristine composer archive (composer show -i; cache in ~/.cache/composer/files). If the difference is not a patch you applied on purpose, restore the file from the archive and treat the server as compromised.")
                    .into(),
            });
        }
        if !added.is_empty() {
            outcome.findings.push(Finding {
                has_header: false,
                actions: Vec::new(),
                scan: self.id().into(),
                severity: Severity::High,
                title: format!("{} {}", added.len(), tr_in(ctx.lang, "NEW files in vendor/magento")),
                detail: list_evidence(&added),
                remediation: tr_in(ctx.lang, "New files in vendor appear legitimately only on composer install/update. Check the date, the content and composer.lock.")
                    .into(),
            });
        }
        if !removed.is_empty() {
            outcome.findings.push(Finding {
                has_header: false,
                actions: Vec::new(),
                scan: self.id().into(),
                severity: Severity::Medium,
                title: format!("{} {}", removed.len(), tr_in(ctx.lang, "files missing vs. baseline")),
                detail: list_evidence(&removed),
                remediation: tr_in(ctx.lang, "Normal after an upgrade (rebuild the baseline then); otherwise investigate.").into(),
            });
        }
        if outcome.findings.is_empty() {
            outcome.findings.push(Finding {
                has_header: false,
                actions: Vec::new(),
                scan: self.id().into(),
                severity: Severity::Info,
                title: format!("{} ({} {}, {})", tr_in(ctx.lang, "Integrity OK"), current.len(), tr_in(ctx.lang, "files"), tr_in(ctx.lang, "no differences")),
                detail: String::new(),
                remediation: String::new(),
            });
        }

        outcome.duration_ms = t0.elapsed().as_millis() as u64;
        outcome
    }
}

fn parse_sha_lines(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
                // sha256sum format: «<hash>  <path>»
        if let Some((hash, path)) = line.split_once("  ") {
            if hash.len() == 64 {
                map.insert(path.trim().to_string(), hash.to_string());
            }
        }
    }
    map
}

fn list_evidence(paths: &[&str]) -> String {
    const MAX: usize = 40;
    let mut s = paths.iter().take(MAX).cloned().collect::<Vec<_>>().join("\n");
    if paths.len() > MAX {
        s.push_str(&format!("\n… +{}", paths.len() - MAX));
    }
    s
}
