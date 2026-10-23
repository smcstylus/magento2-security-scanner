// SMCstylus M2 Scaner – scan history.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The latest result of each scan, per site — so that what is NEW shows up on
//! the next run (in the app and in scheduled scans).

use crate::scan::{Finding, ScanOutcome, Severity};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// The key: "site/scan_id".
pub type Store = BTreeMap<String, ScanOutcome>;

pub fn key(site: &str, scan_id: &str) -> String {
    format!("{site}/{scan_id}")
}

fn path() -> PathBuf {
    crate::config::data_dir().join("last-outcomes.json")
}

pub fn load() -> Store {
    std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save(store: &Store) {
    let p = path();
    if let Ok(s) = serde_json::to_string(store) {
        // 600: contains the scan evidence (emails, IPs)
        let _ = crate::report::private_write_atomic(&p, s.as_bytes());
    }
}

fn data_lines(f: &Finding) -> Vec<&str> {
    f.detail.lines().filter(|l| !l.trim().is_empty()).skip(f.has_header as usize).collect()
}

/// How many new rows each result has compared with the previous run of the same
/// scan (by title). No previous run or a failed scan: all 0 —
/// the first run is only the starting point.
pub fn new_lines(prev: Option<&ScanOutcome>, cur: &ScanOutcome) -> Vec<usize> {
    let Some(prev) = prev.filter(|p| p.ok && cur.ok) else {
        return vec![0; cur.findings.len()];
    };
    cur.findings
        .iter()
        .map(|f| {
            let old: HashSet<&str> = prev.findings.iter().filter(|p| p.title == f.title).flat_map(data_lines).collect();
            data_lines(f).into_iter().filter(|l| !old.contains(l)).count()
        })
        .collect()
}

/// Critical/high results with new rows: (title, count).
pub fn new_serious(prev: Option<&ScanOutcome>, cur: &ScanOutcome) -> Vec<(String, usize)> {
    new_lines(prev, cur)
        .into_iter()
        .zip(&cur.findings)
        .filter(|(n, f)| *n > 0 && f.severity >= Severity::High)
        .map(|(n, f)| (f.title.clone(), n))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(rows: &[&str]) -> ScanOutcome {
        ScanOutcome {
            scan_id: "x".into(),
            scan_name: "x".into(),
            site: "s".into(),
            ok: true,
            error: None,
            findings: vec![Finding {
                scan: "x".into(),
                severity: Severity::High,
                title: "T".into(),
                detail: format!("H | H\n{}", rows.join("\n")),
                remediation: String::new(),
                has_header: true,
                actions: Vec::new(),
            }],
            raw: String::new(),
            started: chrono::Utc::now(),
            duration_ms: 0,
        }
    }

    #[test]
    fn counts_only_rows_not_seen_before() {
        let a = outcome(&["A | 1", "B | 2"]);
        let b = outcome(&["A | 1", "B | 2", "C | 3"]);
        assert_eq!(new_lines(None, &b), vec![0]);
        assert_eq!(new_lines(Some(&a), &b), vec![1]);
        assert_eq!(new_lines(Some(&b), &a), vec![0]);
        assert_eq!(new_serious(Some(&a), &b), vec![("T".to_string(), 1)]);
    }
}
