// SMCstylus M2 Scaner – log and report export.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Journal (JSONL) + Markdown report export.

use crate::scan::{ScanOutcome, Severity};
use anyhow::Result;
use chrono::Local;
use std::io::Write;
use std::path::PathBuf;

/// User-only folder (700): the journals, reports, history and
/// backups contain e-mails, IPs and data from the database.
pub fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Opens a user-only file (600), creating it if missing;
/// and one that already exists with other permissions is brought to 600.
pub fn private_file(path: &std::path::Path, append: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(d) = path.parent() {
        private_dir(d)?;
    }
    let f = std::fs::OpenOptions::new().create(true).write(true).append(append).truncate(!append).mode(0o600).open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

/// Writes a user-only file (600).
pub fn private_write(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    private_file(path, false)?.write_all(data)
}

/// Rewrites a whole file atomically (600): unique temporary file in the same folder,
/// `sync_all`, then `rename` over the target. A reader (or a crash) sees either the old
/// contents or the new ones — never an empty or partial file.
pub fn private_write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    private_dir(dir)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Brings the app's data folder (and what is already in it) to 700/600 —
/// including files created by older versions with wide permissions.
pub fn harden_data_dir() {
    use std::os::unix::fs::PermissionsExt;
    fn walk(dir: &std::path::Path, depth: u8) {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() && depth < 3 => walk(&p, depth + 1),
                Ok(t) if t.is_file() => {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
                _ => {}
            }
        }
    }
    let root = crate::config::data_dir();
    if root.exists() {
        walk(&root, 0);
    }
}

pub fn logs_dir() -> PathBuf {
    crate::config::data_dir().join("logs")
}

pub fn reports_dir() -> PathBuf {
    crate::config::data_dir().join("reports")
}

/// Each scan result — one JSON line, one file per day.
pub fn append_outcome(outcome: &ScanOutcome) -> Result<PathBuf> {
    let path = logs_dir().join(format!("scan-{}.jsonl", Local::now().format("%Y%m%d")));
    let mut f = private_file(&path, true)?;
    writeln!(f, "{}", serde_json::to_string(outcome)?)?;
    Ok(path)
}

/// Path of a new journal file, unique per app start.
/// Each session has its own file, not a shared one that grows forever.
pub fn new_session_log() -> PathBuf {
    logs_dir().join(format!("session-{}.log", Local::now().format("%Y%m%d-%H%M%S")))
}

/// Appends a line to the current session's journal file.
pub fn append_log(path: &std::path::Path, line: &str) -> Result<()> {
    let mut f = private_file(path, true)?;
    writeln!(f, "[{}] {}", Local::now().format("%Y-%m-%d %H:%M:%S"), line)?;
    Ok(())
}

/// Markdown report: findings
/// grouped by severity, with evidence and remediation.
pub fn export_markdown(site: &str, outcomes: &[ScanOutcome]) -> Result<PathBuf> {
    let dir = reports_dir();
    private_dir(&dir)?;
    let ts = Local::now();
    let path = dir.join(format!("report-{site}-{}.md", ts.format("%Y%m%d-%H%M%S")));

    let mut md = String::new();
    md.push_str(&format!(
        "# SMCstylus M2 Scaner — {} {site}\n\n**{}:** {}\n\n",
        crate::i18n::tr("report"),
        crate::i18n::tr("Generated"),
        ts.format("%Y-%m-%d %H:%M:%S")
    ));

    let total_findings: usize = outcomes.iter().map(|o| o.findings.len()).sum();
    let failed: Vec<&ScanOutcome> = outcomes.iter().filter(|o| !o.ok).collect();
    md.push_str(&format!(
        "{}: {} · findings: {} · {}: {}\n\n",
        crate::i18n::tr("Scans run"),
        outcomes.len(),
        total_findings,
        crate::i18n::t(crate::i18n::current(), "report.failed"),
        failed.len()
    ));

    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let group: Vec<_> = outcomes
            .iter()
            .flat_map(|o| o.findings.iter().map(move |f| (o, f)))
            .filter(|(_, f)| f.severity == sev)
            .collect();
        if group.is_empty() {
            continue;
        }
        md.push_str(&format!("## {}: {}\n\n", crate::i18n::tr("Severity"), sev.label()));
        for (o, f) in group {
            md.push_str(&format!("### [{}] {}\n\n", o.scan_id, f.title));
            if !f.detail.is_empty() {
                md.push_str(&format!("```\n{}\n```\n\n", f.detail));
            }
            if !f.remediation.is_empty() {
                md.push_str(&format!("**{}:** {}\n\n", crate::i18n::tr("What can be done"), f.remediation));
            }
        }
    }

    if !failed.is_empty() {
        md.push_str(&format!("## {}\n\n", crate::i18n::tr("Failed scans")));
        for o in failed {
            md.push_str(&format!(
                "- **{}**: {}\n",
                o.scan_id,
                o.error.as_deref().unwrap_or(crate::i18n::tr("unknown error"))
            ));
        }
        md.push('\n');
    }

    private_write(&path, md.as_bytes())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_files_are_owner_only() {
        let dir = std::env::temp_dir().join(format!("smc-priv-{}", std::process::id()));
        let file = dir.join("sub/x.sql");
        super::private_write(&file, b"secret").unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&dir.join("sub")), 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

        /// A concurrent reader always sees either the old contents or the new ones — never
        /// an empty or partial file.
    #[test]
    fn atomic_write_never_exposes_partial_content() {
        let dir = std::env::temp_dir().join(format!("smc-atomic-{}", std::process::id()));
        let file = dir.join("j.json");
        let (a, b) = (vec![b'a'; 1 << 20], vec![b'b'; 1 << 20]);
        super::private_write_atomic(&file, &a).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        let bad = std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut bad = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let got = std::fs::read(&file).unwrap();
                    if got != a && got != b {
                        bad += 1;
                    }
                }
                bad
            });
            for i in 0..100 {
                super::private_write_atomic(&file, if i % 2 == 0 { &b } else { &a }).unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap()
        });
        assert_eq!(bad, 0, "partial reads");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
                // no temporary file left behind
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
