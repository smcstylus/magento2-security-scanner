// SMCstylus M2 Scaner – exact database text transport.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Exact transport of text to/from the database: hex only, writes
//! with an MD5 guard, local backup and journal.

use crate::journal;
use crate::scan::ScanCtx;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CellRef {
    pub table: String,
    pub key_col: String,
    pub key: u64,
    pub col: String,
}

pub(crate) fn ident(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 64 || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("{}: {s}", crate::i18n::tr("invalid identifier"));
    }
    Ok(())
}

impl CellRef {
    fn check(&self) -> Result<()> {
        ident(&self.table)?;
        ident(&self.key_col)?;
        ident(&self.col)
    }
}

/// The condition for the backup: only the key, no text from the value.
pub fn backup_cond(c: &CellRef) -> String {
    format!("`{}` = {}", c.key_col, c.key)
}

fn update_sql(c: &CellRef, set: &[u8], guard: &str) -> Result<String> {
    c.check()?;
    Ok(format!(
        "UPDATE `{t}` SET `{col}` = X'{hex}' WHERE `{k}` = {n} AND {guard};\nSELECT ROW_COUNT();",
        t = c.table,
        col = c.col,
        hex = hex_encode(set),
        k = c.key_col,
        n = c.key,
    ))
}

pub fn guarded_update_sql(c: &CellRef, new: &[u8], old_md5: &str) -> Result<String> {
    if old_md5.len() != 32 || !old_md5.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("{}", crate::i18n::tr("invalid md5"));
    }
    c.check()?;
    update_sql(c, new, &format!("MD5(`{}`) = '{}'", c.col, old_md5.to_lowercase()))
}

pub fn restore_sql(c: &CellRef, old: &[u8], written: &[u8]) -> Result<String> {
    c.check()?;
    update_sql(c, old, &format!("MD5(`{}`) = MD5(X'{}')", c.col, hex_encode(written)))
}

pub struct CellChange {
    pub cell: CellRef,
    pub old: Vec<u8>,
    pub old_md5: String,
    pub new: Vec<u8>,
    pub label: String,
}

pub enum ApplyOutcome {
        // The "AI texts" screen rereads the whole journal; the id stays for reviews (following tasks).
    #[allow(dead_code)]
    Applied { journal_id: String },
    Stale,
    Failed(String),
        /// UPDATE sent, result unknown: it may have written. Journaled.
    Unknown(String),
}

/// The last non-empty line of the output = `ROW_COUNT()`.
fn row_count(out: &str) -> Option<u64> {
    out.lines().map(str::trim).rfind(|l| !l.is_empty())?.parse().ok()
}

fn err_text(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

/// Creates (create_new, 600) a backup file with a unique name: milliseconds in the
/// name, and on collision a suffix — an old backup is never truncated.
/// The site name goes in as `slug` (a `/` in the name would break the write); the first line
/// is the backup's charset, so anyone can run it directly.
pub(crate) fn new_backup_file(site: &str, kind: &str) -> std::io::Result<PathBuf> {
    new_backup_file_in(&crate::config::data_dir().join("backups"), site, kind)
}

fn new_backup_file_in(dir: &std::path::Path, site: &str, kind: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    crate::report::private_dir(dir)?;
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S%3f");
    let (site, kind) = (journal::slug(site), journal::slug(kind));
    for n in 0u32.. {
        let suffix = if n == 0 { String::new() } else { format!("-{n}") };
        let p = dir.join(format!("{ts}-{site}-{kind}{suffix}.sql"));
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p) {
            Ok(mut f) => {
                return match f.write_all(format!("SET NAMES {};\n", crate::scan::DUMP_CHARSET).as_bytes()) {
                    Ok(()) => Ok(p),
                    Err(e) => {
                        let _ = std::fs::remove_file(&p);
                        Err(e)
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Appends a block to the backup (append, never rewrite).
pub(crate) fn append_backup(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    crate::report::private_file(path, true)?.write_all(text.as_bytes())
}

/// What happened to an UPDATE whose result is unknown.
#[derive(Debug, PartialEq)]
enum Observed {
    Applied,
    NotWritten,
    Unknown,
}

/// Classifies by the MD5 observed on reread: the new value = written, the
/// old one = not written, anything else or unreadable = unknown.
fn classify(observed: Option<&str>, old_md5: &str, new_md5: &str) -> Observed {
    match observed {
        Some(o) if o.eq_ignore_ascii_case(new_md5) => Observed::Applied,
        Some(o) if o.eq_ignore_ascii_case(old_md5) => Observed::NotWritten,
        _ => Observed::Unknown,
    }
}

/// Rereads `MD5(col)` and `MD5(X'new')` for the key and classifies.
fn observe(ctx: &ScanCtx, ch: &CellChange) -> Observed {
    let c = &ch.cell;
    let q = format!("SELECT MD5(`{}`), MD5(X'{}') FROM `{}` WHERE `{}` = {};", c.col, hex_encode(&ch.new), c.table, c.key_col, c.key);
    let seen = ctx.sql(&q).ok().and_then(|o| {
        let line = o.lines().map(str::trim).rfind(|l| !l.is_empty())?.to_string();
        let mut it = line.split('\t');
        Some((it.next()?.to_string(), it.next()?.to_string()))
    });
    match seen {
        Some((cur, new_md5)) => classify(Some(&cur), &ch.old_md5, &new_md5),
        None => classify(None, &ch.old_md5, ""),
    }
}

/// How many written rows are journaled at once: an interruption (application
/// closed, crash) loses from "Cleaned" at most that many rows.
const JOURNAL_BATCH: usize = 25;

/// Applies the changes one by one: backup -> guarded UPDATE; the journal is
/// written every `JOURNAL_BATCH` rows (written or with unknown result).
/// A single backup file per call (unique, append-only); without a backup,
/// the row is not modified.
pub fn apply(ctx: &ScanCtx, kind: &str, changes: &[CellChange]) -> (Vec<ApplyOutcome>, Option<PathBuf>) {
    let now = chrono::Local::now();
    let stamp = now.format("%Y%m%d%H%M%S%3f").to_string();
    let path = new_backup_file(&ctx.site.name, kind);
    let mut saved = false;
    let mut outcomes = Vec::with_capacity(changes.len());
    for (b, batch) in changes.chunks(JOURNAL_BATCH).enumerate() {
        let steps = batch
            .iter()
            .enumerate()
            .map(|(j, ch)| match &path {
                Ok(p) => apply_one(ctx, kind, ch, &format!("{stamp}-{}", b * JOURNAL_BATCH + j), &now, p, &mut saved),
                Err(e) => Err(ApplyOutcome::Failed(backup_failed(&e.to_string()))),
            })
            .collect();
        outcomes.extend(finish(steps, |entries| journal::append(&ctx.site.name, entries)));
    }
    if let Ok(p) = &path {
        if !saved {
            let _ = std::fs::remove_file(p);
        }
    }
    (outcomes, path.ok().filter(|_| saved))
}

/// A sent row: its journal entry and whether the result is unknown.
type Sent = (journal::Entry, bool);

/// Journals all sent rows once, then gives each one's result.
fn finish(steps: Vec<std::result::Result<Sent, ApplyOutcome>>, append: impl FnOnce(&[journal::Entry]) -> Result<()>) -> Vec<ApplyOutcome> {
    let entries: Vec<journal::Entry> = steps.iter().filter_map(|s| s.as_ref().ok().map(|(e, _)| e.clone())).collect();
    let jerr = if entries.is_empty() { None } else { append(&entries).err().map(|e| err_text(&e)) };
    steps
        .into_iter()
        .map(|s| match s {
            Err(out) => out,
            Ok((_, true)) => {
                let mut m = crate::i18n::tr("unknown result: the write may have happened — check the value; the backup is saved")
                .to_string();
                if let Some(e) = &jerr {
                    m.push_str(&format!(" ({}: {e})", crate::i18n::tr("journal failed")));
                }
                ApplyOutcome::Unknown(m)
            }
            Ok((e, false)) => match &jerr {
                None => ApplyOutcome::Applied { journal_id: e.id },
                                // the write was done, only the journal is missing: the backup stays
                Some(j) => ApplyOutcome::Failed(format!("{}: {j}", crate::i18n::tr("written, but the journal failed"))),
            },
        })
        .collect()
}

pub(crate) fn backup_failed(e: &str) -> String {
    format!("{}: {e}", crate::i18n::tr("backup failed — nothing was written"))
}

/// Saves the row's `REPLACE INTO` in the backup file; Err = nothing is written.
fn backup_row(ctx: &ScanCtx, cell: &CellRef, header: &str, path: &std::path::Path) -> std::result::Result<(), String> {
    let dump = ctx.dump_where(&cell.table, &backup_cond(cell)).map_err(|e| err_text(&e))?;
    if !dump.lines().any(|l| l.starts_with("REPLACE INTO ")) {
        return Err(crate::i18n::tr("the row does not exist").into());
    }
    append_backup(path, &format!("-- {header}\n{dump}\n")).map_err(|e| e.to_string())
}

fn apply_one(
    ctx: &ScanCtx,
    kind: &str,
    ch: &CellChange,
    id: &str,
    now: &chrono::DateTime<chrono::Local>,
    path: &std::path::Path,
    saved: &mut bool,
) -> std::result::Result<Sent, ApplyOutcome> {
    let sql = guarded_update_sql(&ch.cell, &ch.new, &ch.old_md5).map_err(|e| ApplyOutcome::Failed(err_text(&e)))?;
    if let Err(e) = backup_row(ctx, &ch.cell, sql.lines().next().unwrap_or_default(), path) {
        return Err(ApplyOutcome::Failed(backup_failed(&e)));
    }
    *saved = true;
        // after sending, the result may be unknown (SSH dropped, strange output)
    let sent = ctx.sql(&sql);
    let verdict = match sent.as_ref().ok().and_then(|o| row_count(o)) {
        Some(0) => return Err(ApplyOutcome::Stale),
        Some(1) => Observed::Applied,
        _ => observe(ctx, ch),
    };
    let unknown = match verdict {
        Observed::NotWritten => {
            let why = sent.map(|o| o.trim().to_string()).unwrap_or_else(|e| err_text(&e));
            return Err(ApplyOutcome::Failed(why));
        }
        Observed::Applied => false,
        Observed::Unknown => true,
    };
    let entry = journal::Entry {
        id: id.to_string(),
        at: now.to_rfc3339(),
        kind: kind.to_string(),
        label: ch.label.clone(),
        cell: Some(ch.cell.clone()),
        old_hex: hex_encode(&ch.old),
        new_hex: hex_encode(&ch.new),
        backup: Some(path.display().to_string()),
        ..journal::Entry::for_site(&ctx.site)
    };
    Ok((entry, unknown))
}

/// Brings back the old value, only if the cell still has the written value.
/// `false` = the guard was not satisfied (the cell was modified in the meantime).
/// A local backup is made before writing (kind `restore`).
pub fn restore(ctx: &ScanCtx, entry: &journal::Entry) -> Result<bool> {
    entry.check_identity(&ctx.site)?;
    let cell = entry.cell.as_ref().ok_or_else(|| anyhow::anyhow!("{}", crate::i18n::tr("entry without a cell")))?;
    let bad = || anyhow::anyhow!("{}", crate::i18n::tr("invalid hex in the journal"));
    let old = hex_decode(&entry.old_hex).ok_or_else(bad)?;
    let written = hex_decode(&entry.new_hex).ok_or_else(bad)?;
    let sql = restore_sql(cell, &old, &written)?;
    let path = new_backup_file(&ctx.site.name, "restore").map_err(|e| anyhow::anyhow!("{}", backup_failed(&e.to_string())))?;
    if let Err(e) = backup_row(ctx, cell, sql.lines().next().unwrap_or_default(), &path) {
        let _ = std::fs::remove_file(&path);
        bail!("{}", backup_failed(&e));
    }
    let out = ctx.sql(&sql)?;
    match row_count(&out) {
        Some(1) => {
            journal::mark_restored(&ctx.site.name, &entry.id)?;
            Ok(true)
        }
        Some(0) => Ok(false),
        _ => bail!("{}: {}", crate::i18n::tr("unexpected reply"), out.trim()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell() -> CellRef {
        CellRef { table: "t".into(), key_col: "value_id".into(), key: 42, col: "value".into() }
    }

    #[test]
    fn hex_roundtrip() {
        let a = b"\x00'\\\t\n SMC_SQL_EOF \xF0\x9F\x98\x80".to_vec();
        assert_eq!(hex_decode(&hex_encode(&a)), Some(a));
        let mut x: u32 = 12345;
        let b: Vec<u8> = (0..50_000)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                (x >> 24) as u8
            })
            .collect();
        assert_eq!(hex_decode(&hex_encode(&b)), Some(b));
        assert_eq!(hex_encode(b"\xAB\x01"), "AB01", "uppercase, like HEX() from MySQL");
        assert_eq!(hex_decode("ABC"), None);
        assert_eq!(hex_decode("ZZ"), None);
    }

    #[test]
    fn guarded_update_roundtrip_any_bytes() {
        let v = b"it's SMC_SQL_EOF \\ \n";
        let md5 = "0123456789abcdef0123456789abcdef";
        let s = guarded_update_sql(&cell(), v, md5).unwrap();
        assert!(!s.contains("SMC_SQL_EOF"));
        assert!(s.contains(&format!("X'{}'", hex_encode(v))));
        assert_eq!(s.matches('\'').count(), 4, "X'..' + 'md5'");
        assert!(s.ends_with("SELECT ROW_COUNT();"));
        assert!(s.contains(&format!("MD5(`value`) = '{md5}'")));
        assert!(guarded_update_sql(&cell(), v, "x' OR '1").is_err());
    }

    #[test]
    fn cellref_rejects_bad_identifiers() {
        let mut c = cell();
        c.table = "t; DROP".into();
        assert!(guarded_update_sql(&c, b"a", &"0".repeat(32)).is_err());
        assert!(restore_sql(&c, b"a", b"b").is_err());
    }

    #[test]
    fn restore_sql_guards_on_written_value() {
        let s = restore_sql(&cell(), b"old", b"new").unwrap();
        assert!(s.contains(&format!("MD5(`value`) = MD5(X'{}')", hex_encode(b"new"))));
        assert!(s.contains(&format!("SET `value` = X'{}'", hex_encode(b"old"))));
    }

    #[test]
    fn sql_backup_cond_is_key_only() {
        assert_eq!(backup_cond(&cell()), "`value_id` = 42");
    }

    #[test]
    fn classify_observed_md5() {
        let (old, new) = ("aa".repeat(16), "bb".repeat(16));
        assert_eq!(classify(Some(&new.to_uppercase()), &old, &new), Observed::Applied);
        assert_eq!(classify(Some(&old), &old, &new), Observed::NotWritten);
        assert_eq!(classify(Some(&"cc".repeat(16)), &old, &new), Observed::Unknown);
        assert_eq!(classify(None, &old, &new), Observed::Unknown);
    }

    #[test]
    fn backup_names_are_unique_and_never_truncated() {
        let d = std::env::temp_dir().join(format!("smc-backup-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = new_backup_file_in(&d, "slug-test", "k").unwrap();
        append_backup(&a, "x\n").unwrap();
        let b = new_backup_file_in(&d, "slug-test", "k").unwrap();
        assert_ne!(a, b);
                // the backup's charset is the first line; replay_sql does not double it
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "SET NAMES utf8mb4;\nx\n");
        assert_eq!(crate::scan::replay_sql(&std::fs::read_to_string(&a).unwrap()).matches("SET NAMES").count(), 1);
                // a `/` in the site name does not escape the folder
        let c = new_backup_file_in(&d, "Shop A/B", "review-restore").unwrap();
        assert_eq!(c.parent(), Some(d.as_path()));
        assert!(c.file_name().unwrap().to_string_lossy().ends_with("-shop-a-b-review-restore.sql"));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn sent(id: &str, unknown: bool) -> std::result::Result<Sent, ApplyOutcome> {
        Ok((journal::Entry { id: id.into(), ..Default::default() }, unknown))
    }

    #[test]
    fn journal_written_once_per_apply() {
        let calls = std::cell::RefCell::new(vec![]);
        let steps = vec![sent("a", false), Err(ApplyOutcome::Stale), sent("b", true), sent("c", false)];
        let out = finish(steps, |e| {
            calls.borrow_mut().push(e.iter().map(|x| x.id.clone()).collect::<Vec<_>>());
            Ok(())
        });
                // a single call, with the written rows and the unknown one
        assert_eq!(*calls.borrow(), [vec!["a", "b", "c"]]);
        assert!(matches!(&out[0], ApplyOutcome::Applied { journal_id } if journal_id == "a"));
        assert!(matches!(out[1], ApplyOutcome::Stale));
        assert!(matches!(out[2], ApplyOutcome::Unknown(_)));
        assert!(matches!(&out[3], ApplyOutcome::Applied { journal_id } if journal_id == "c"));
                // journal failed: written = Failed, unknown ones stay Unknown with the note
        let out = finish(vec![sent("a", false), sent("b", true)], |_| anyhow::bail!("disc plin"));
        assert!(matches!(&out[0], ApplyOutcome::Failed(m) if m.contains("disc plin")));
        assert!(matches!(&out[1], ApplyOutcome::Unknown(m) if m.contains("disc plin")));
                // nothing sent: no call
        let out = finish(vec![Err(ApplyOutcome::Stale)], |_| panic!("no journal"));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn row_count_is_last_nonempty_line() {
        assert_eq!(row_count("warn\n1\n\n"), Some(1));
        assert_eq!(row_count("0\n"), Some(0));
        assert_eq!(row_count(""), None);
    }

}
