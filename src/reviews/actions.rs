// SMCstylus M2 Scaner – review actions.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Actions on reviews (approve, pending, not approve, edit, delete) through
//! Magento (the PHP helper), with a local backup beforehand and per-action restore.

use super::ReviewStatus;
use crate::i18n::tr;
use crate::scan::ScanCtx;
use crate::{dbtext, journal};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct ReviewEdit {
    pub title: String,
    pub detail: String,
    pub nickname: String,
    pub status: ReviewStatus,
    pub stores: Vec<u32>,
        /// (rating_id, value 1..=5)
    pub ratings: Vec<(u32, u8)>,
}

#[derive(Clone, Debug)]
pub enum ReviewAction {
    SetStatus(ReviewStatus),
    Delete,
    Save(ReviewEdit),
}

#[derive(Debug)]
pub struct ActionReport {
    pub done: Vec<u64>,
    pub failed: Vec<(u64, String)>,
    pub backup: PathBuf,
    pub journal_id: String,
        /// The write was done, but the cache cleaning (Redis/Varnish…) failed.
    pub cache_error: Option<String>,
}

/// Sorted, unique, non-zero IDs; at least one.
fn norm_ids(ids: &[u64]) -> Result<Vec<u64>> {
    let mut v = ids.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() || v[0] == 0 {
        bail!("{}", tr("invalid review IDs"));
    }
    Ok(v)
}

fn status_id(s: ReviewStatus) -> Result<u8> {
    if s == ReviewStatus::Unknown {
        bail!("{}", tr("unknown review status"));
    }
    Ok(s as u8)
}

/// The PHP helper command and its arguments, validated.
fn command(ids: &[u64], action: &ReviewAction) -> Result<(&'static str, Value)> {
    let ids = norm_ids(ids)?;
    let (cmd, args) = match action {
        ReviewAction::SetStatus(s) => ("review.set_status", json!({"ids": ids, "status": status_id(*s)?})),
        ReviewAction::Delete => ("review.delete", json!({"ids": ids})),
        ReviewAction::Save(e) => {
            if ids.len() != 1 {
                bail!("{}", tr("only one review can be edited at a time"));
            }
            let ratings: Vec<[u32; 2]> = e.ratings.iter().map(|&(r, v)| [r, u32::from(v)]).collect();
            let args = json!({
                "id": ids[0], "title": e.title, "detail": e.detail, "nickname": e.nickname,
                "status": status_id(e.status)?, "stores": e.stores, "ratings": ratings,
            });
            ("review.save", args)
        }
    };
    crate::phphelper::validate(cmd, &args)?;
    Ok((cmd, args))
}

fn join(v: &[u64]) -> String {
    v.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
}

/// The scope of a backup: the reviews, their products and the third-party tables (full table,
/// FK column) that point to `review`.
#[derive(Clone, Debug, Default, PartialEq)]
struct Scope {
    ids: Vec<u64>,
    products: Vec<u64>,
    extra: Vec<(String, String)>,
}

/// (third-party tables copied: table, FK column; deeper tables, not copyable)
type FkChildren = (Vec<(String, String)>, Vec<String>);

/// The native children of `review` (FK on `review_id`, ON DELETE CASCADE).
const NATIVE_CHILDREN: [&str; 3] = ["review_detail", "review_store", "rating_option_vote"];

/// (table, condition) for the backup, in restore order: the review rows,
/// the native children, the third-party tables, then the product aggregates (put back
/// exactly, then re-aggregated).
fn backup_plan(prefix: &str, sc: &Scope) -> Vec<(String, String)> {
    let ids = join(&sc.ids);
    let by_review = format!("review_id IN ({ids})");
    let mut plan: Vec<(String, String)> =
        std::iter::once("review").chain(NATIVE_CHILDREN).map(|t| (format!("{prefix}{t}"), by_review.clone())).collect();
    plan.extend(sc.extra.iter().map(|(t, c)| (t.clone(), format!("`{c}` IN ({ids})"))));
    if !sc.products.is_empty() {
        let pk = format!("entity_pk_value IN ({})", join(&sc.products));
        plan.push((
            format!("{prefix}review_entity_summary"),
            format!("{pk} AND entity_type IN (SELECT entity_id FROM `{prefix}review_entity` WHERE entity_code = 'product')"),
        ));
        plan.push((format!("{prefix}rating_option_vote_aggregated"), pk));
    }
    plan
}

const IDS_TAG: &str = "-- smc-review-ids: ";
const PRODUCTS_TAG: &str = "-- smc-products: ";
const EXTRA_TAG: &str = "-- smc-extra: ";

fn header_text(sc: &Scope) -> String {
    let extra: Vec<String> = sc.extra.iter().map(|(t, c)| format!("{t}.{c}")).collect();
    format!("{IDS_TAG}{}\n{PRODUCTS_TAG}{}\n{EXTRA_TAG}{}\n", join(&sc.ids), join(&sc.products), extra.join(","))
}

/// The backup header. Missing `smc-extra` = no third-party tables.
fn header(backup: &str) -> Result<Scope> {
    let bad = || anyhow!("{}", tr("the backup is not from a review action"));
    let line = |tag: &str| backup.lines().find_map(|l| l.strip_prefix(tag));
    let list = |tag: &str| -> Option<Vec<u64>> { line(tag)?.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().ok()).collect() };
    let (Some(ids), Some(products)) = (list(IDS_TAG), list(PRODUCTS_TAG)) else { return Err(bad()) };
    if ids.is_empty() {
        return Err(bad());
    }
    let mut extra = Vec::new();
    for item in line(EXTRA_TAG).unwrap_or("").split(',').filter(|x| !x.is_empty()) {
        let (t, c) = item.split_once('.').ok_or_else(bad)?;
        dbtext::ident(t)?;
        dbtext::ident(c)?;
        extra.push((t.to_string(), c.to_string()));
    }
    Ok(Scope { ids, products, extra })
}

/// From the FKs pointing to `review` or to its children (TSV: table, column, referenced
/// table, referenced column): (third-party tables copied, deeper tables we do not copy).
fn fk_children(prefix: &str, tsv: &str) -> Result<FkChildren> {
    let review = format!("{prefix}review");
    let natives: Vec<String> = NATIVE_CHILDREN.iter().map(|t| format!("{prefix}{t}")).collect();
    let (mut extra, mut deeper) = (Vec::new(), Vec::new());
    for l in tsv.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').map(str::trim).collect();
        if c.len() != 4 {
            bail!("{}", tr("unexpected row"));
        }
        dbtext::ident(c[0])?;
        dbtext::ident(c[1])?;
        if c[2] != review || c[3] != "review_id" {
            deeper.push(c[0].to_string());
        } else if !natives.iter().any(|n| n == c[0]) {
            extra.push((c[0].to_string(), c[1].to_string()));
        }
    }
    extra.sort();
    extra.dedup();
    deeper.sort();
    deeper.dedup();
    Ok((extra, deeper))
}

/// Reads (read-only) the FKs towards `review` and towards its children.
fn read_fk_children(ctx: &ScanCtx, prefix: &str) -> Result<FkChildren> {
    let tsv = ctx.sql(&format!(
        "SELECT TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE \
         WHERE REFERENCED_TABLE_SCHEMA = DATABASE() AND (REFERENCED_TABLE_NAME = '{prefix}review' OR REFERENCED_TABLE_NAME IN \
         (SELECT TABLE_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = '{prefix}review'));"
    ))?;
    fk_children(prefix, &tsv)
}

/// Why entry `id` cannot be restored now (None = it can). The order is that of the
/// journal: a newer, unrestored entry on the same reviews must be restored
/// first. An undo entry (`undoes`) of an action newer than the target does not block:
/// the action + undo pair has compensated.
fn refusal(all: &[journal::Entry], id: &str) -> Option<String> {
    let Some(pos) = all.iter().position(|e| e.id == id) else {
        return Some(tr("the entry is no longer in the journal").into());
    };
    let me = &all[pos];
    if me.restored {
        return Some(tr("the action was already restored").into());
    }
    let pos_of = |id: &str| all.iter().position(|e| e.id == id);
    let newer = all[pos + 1..].iter().rev().find(|e| {
        e.kind == "review"
            && !e.restored
            && e.review_ids.iter().any(|r| me.review_ids.contains(r))
            && !e.undoes.as_deref().and_then(pos_of).is_some_and(|p| p > pos)
    })?;
    Some(format!("{} #{} ({})", tr("restore the newer action first"), newer.id, newer.label))
}

/// The restore SQL: in one transaction, deletes the rows in the backup's scope (and those
/// added by the action: votes, stores, new aggregates), then runs the `REPLACE INTO`s.
/// FOREIGN_KEY_CHECKS=0 only in the session: `REPLACE` on `review` no longer cascade-deletes
/// rows from other tables that point to the review. `SET NAMES` = the backup's charset.
fn restore_sql(prefix: &str, sc: &Scope, backup: &str) -> Result<String> {
    let plan = backup_plan(prefix, sc);
    let mut s = String::from("SET FOREIGN_KEY_CHECKS=0;\nSTART TRANSACTION;\n");
    for (t, c) in &plan {
        s.push_str(&format!("DELETE FROM `{t}` WHERE {c};\n"));
    }
    for l in backup.lines().filter(|l| l.starts_with("REPLACE INTO ")) {
        if !plan.iter().any(|(t, _)| l.starts_with(&format!("REPLACE INTO `{t}` VALUES ("))) {
            bail!("{}", tr("unexpected backup content"));
        }
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("COMMIT;\nSET FOREIGN_KEY_CHECKS=1;\nSELECT 'SMC_RESTORED';");
    Ok(crate::scan::replay_sql(&s))
}

/// The reviews' products (product reviews only).
fn products_of(ctx: &ScanCtx, prefix: &str, ids: &[u64]) -> Result<Vec<u64>> {
    let out = ctx.sql(&format!(
        "SELECT DISTINCT r.entity_pk_value FROM `{prefix}review` r JOIN `{prefix}review_entity` e ON e.entity_id = r.entity_id \
         WHERE e.entity_code = 'product' AND r.review_id IN ({}) ORDER BY 1;",
        join(ids)
    ))?;
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.parse().map_err(|_| anyhow!("{}", tr("unexpected row"))))
        .collect()
}

/// The backup (new file, 600): header + `REPLACE INTO` from all tables of the plan.
/// Any failure = Err and the file is deleted; nothing runs without a backup.
fn write_backup(ctx: &ScanCtx, kind: &str, prefix: &str, sc: &Scope) -> Result<PathBuf> {
    let path = dbtext::new_backup_file(&ctx.site.name, kind).map_err(|e| anyhow!("{}", dbtext::backup_failed(&e.to_string())))?;
    let body = || -> Result<()> {
        let mut s = header_text(sc);
        for (t, c) in backup_plan(prefix, sc) {
            s.push_str(&format!("-- {t}\n{}", ctx.dump_where(&t, &c)?));
        }
        Ok(dbtext::append_backup(&path, &s)?)
    };
    if let Err(e) = body() {
        let _ = std::fs::remove_file(&path);
        bail!("{}", dbtext::backup_failed(&format!("{e:#}")));
    }
    Ok(path)
}

fn label(action: &ReviewAction, ids: &[u64]) -> String {
    let n = ids.len();
    let noun = if n == 1 { tr("review") } else { tr("reviews") };
    let verb = match action {
        ReviewAction::SetStatus(ReviewStatus::Approved) => tr("Approve"),
        ReviewAction::SetStatus(ReviewStatus::Pending) => tr("Set pending"),
        ReviewAction::SetStatus(_) => tr("Not approve"),
        ReviewAction::Delete => tr("Delete"),
        ReviewAction::Save(_) => return format!("{} #{}", tr("Edit review"), ids[0]),
    };
    format!("{verb} {n} {noun}")
}

/// The helper's answer: `{done:[id…], failed:[[id,msg]…]}`.
fn parse_report(v: &Value) -> (Vec<u64>, Vec<(u64, String)>) {
    let done = v["done"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default();
    let failed = v["failed"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| Some((p.get(0)?.as_u64()?, p.get(1)?.as_str().unwrap_or_default().to_string()))).collect())
        .unwrap_or_default();
    (done, failed)
}

/// Cache cleaning failed after a successful write (the helper's `cache_error`).
fn cache_error(v: &Value) -> Option<String> {
    v["cache_error"].as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// How many reviews a single PHP helper call sends.
const CHUNK: usize = 1000;

/// (the chunk's IDs, the command, the arguments), all validated before any write.
type Chunk = (Vec<u64>, &'static str, Value);

fn chunks(ids: &[u64], action: &ReviewAction) -> Result<Vec<Chunk>> {
    norm_ids(ids)?
        .chunks(CHUNK)
        .map(|c| {
            let (cmd, args) = command(c, action)?;
            Ok((c.to_vec(), cmd, args))
        })
        .collect()
}

/// Runs the chunks one by one and merges their answers. A failed chunk does not stop the
/// others: its IDs go into "failed", with the reason. → (succeeded, failed, cache errors)
fn run_chunks(chunks: &[Chunk], mut call: impl FnMut(&str, &Value) -> Result<Value>) -> (Vec<u64>, Vec<(u64, String)>, Vec<String>) {
    let (mut done, mut failed, mut cache) = (Vec::new(), Vec::new(), Vec::new());
    for (ids, cmd, args) in chunks {
        match call(cmd, args) {
            Ok(v) => {
                let (d, f) = parse_report(&v);
                done.extend(d);
                failed.extend(f);
                cache.extend(cache_error(&v));
            }
            Err(e) => {
                let why = format!(
                    "{e:#} — {}",
                    tr("unknown result, the action can be restored from the journal")
                );
                failed.extend(ids.iter().map(|&id| (id, why.clone())));
            }
        }
    }
    (done, failed, cache)
}

/// Backup -> journal -> the action through Magento (in chunks of at most `CHUNK`
/// reviews; one backup and one journal entry per action). The journal is written before
/// the call: if the link drops midway, the action stays restorable.
pub fn run(ctx: &ScanCtx, ids: &[u64], action: &ReviewAction) -> Result<ActionReport> {
    let chunks = chunks(ids, action)?;
    let ids = norm_ids(ids)?;
    let prefix = ctx.db_creds()?.table_prefix;
    let products = products_of(ctx, &prefix, &ids)?;
        // the third-party tables linked to `review` go into the backup; the ones linked deeper we cannot
        // copy, and deleting (or rewriting the stores on edit) would empty them in cascade
    let (extra, deeper) = read_fk_children(ctx, &prefix)?;
    if !deeper.is_empty() && !matches!(action, ReviewAction::SetStatus(_)) {
        bail!(
            "{}: {}",
            tr("refused: tables linked indirectly to reviews, which cannot be backed up, would lose rows"),
            deeper.join(", ")
        );
    }
    let sc = Scope { ids: ids.clone(), products, extra };
    let backup = write_backup(ctx, "review", &prefix, &sc)?;
    let now = chrono::Local::now();
    let entry = journal::Entry {
        id: format!("{}-review", now.format("%Y%m%d%H%M%S%3f")),
        at: now.to_rfc3339(),
        kind: "review".into(),
        label: label(action, &ids),
        review_ids: ids.clone(),
        backup: Some(backup.display().to_string()),
        ..journal::Entry::for_site(&ctx.site)
    };
    journal::append(&ctx.site.name, std::slice::from_ref(&entry))?;
    let (done, failed, cache) = run_chunks(&chunks, |cmd, args| crate::phphelper::call(&ctx.site, cmd, args, 600));
    Ok(ActionReport { done, failed, backup, journal_id: entry.id, cache_error: (!cache.is_empty()).then(|| cache.join("; ")) })
}

/// Puts back the rows from the action's backup (after a new backup of the current state),
/// re-aggregates the products and cleans the cache. Refuses an already restored entry or one over which
/// there is a newer action on the same reviews. On success: an action gets an undo entry
/// (the current backup, itself restorable); restoring an undo entry
/// redoes the action, which becomes restorable again. `Some` = restored, but the cache
/// cleaning failed (warning).
pub fn restore(ctx: &ScanCtx, entry: &journal::Entry) -> Result<Option<String>> {
    entry.check_identity(&ctx.site)?;
    let all = journal::load(&ctx.site.name);
    if let Some(why) = refusal(&all, &entry.id) {
        bail!("{why}");
    }
        // the state from the journal, not the (possibly old) backup received
    let entry = all.iter().find(|e| e.id == entry.id).expect("checked by refusal");
    entry.check_identity(&ctx.site)?;
    let path = entry.backup.as_deref().filter(|_| entry.kind == "review");
    let path = path.ok_or_else(|| anyhow!("{}", tr("entry without a review backup")))?;
    let text = std::fs::read_to_string(crate::config::relocated(path))?;
    let sc = header(&text)?;
    if norm_ids(&entry.review_ids).ok().as_deref() != Some(&sc.ids[..]) {
        bail!("{}", tr("the backup does not match the journal entry"));
    }
    let prefix = ctx.db_creds()?.table_prefix;
    let sql = restore_sql(&prefix, &sc, &text)?;
    let pre = write_backup(ctx, "review-restore", &prefix, &sc)?;
    let out = ctx.sql(&sql)?;
    if out.lines().map(str::trim).rfind(|l| !l.is_empty()) != Some("SMC_RESTORED") {
        bail!("{}", tr("unexpected reply to the restore"));
    }
    let mut cache = None;
    let mut failed = Vec::new();
        // in chunks: the helper accepts at most 5000 IDs per call
    for part in sc.products.chunks(CHUNK) {
        let v = crate::phphelper::call(&ctx.site, "review.aggregate", &json!({ "product_ids": part }), 600)?;
        cache = cache.or(cache_error(&v));
        failed.extend(parse_report(&v).1);
    }
    if let Some((_, why)) = failed.first() {
        let which: Vec<u64> = failed.iter().map(|f| f.0).collect();
        bail!(
            "{}: {which:?} ({why})",
            tr("rows restored, but re-aggregation failed for products")
        );
    }
    let site = &ctx.site.name;
    match &entry.undoes {
        None => {
            let now = chrono::Local::now();
            let undo = journal::Entry {
                id: format!("{}-review-restore", now.format("%Y%m%d%H%M%S%3f")),
                at: now.to_rfc3339(),
                kind: "review".into(),
                label: format!("{}: {}", tr("Restore"), entry.label),
                review_ids: entry.review_ids.clone(),
                backup: Some(pre.display().to_string()),
                undoes: Some(entry.id.clone()),
                ..journal::Entry::for_site(&ctx.site)
            };
            journal::append(site, &[undo])?;
        }
        Some(target) => journal::set_restored(site, target, false)?,
    }
    journal::mark_restored(site, &entry.id)?;
    Ok(cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn edit() -> ReviewEdit {
        ReviewEdit {
            title: "it's \"quoted\"\nline 2 \u{1F600}".into(),
            detail: "a'b\\c \n\t SMC_SQL_EOF SMC_PHP_EOF \u{0103}\u{20AC} \u{200B}".into(),
            nickname: "Nick \u{1F44D}".into(),
            status: ReviewStatus::Approved,
            stores: vec![0, 6],
            ratings: vec![(1, 5), (2, 3)],
        }
    }

    #[test]
    fn ids_validated_and_nonempty() {
        let pend = ReviewAction::SetStatus(ReviewStatus::Pending);
        assert!(command(&[], &pend).is_err());
        assert!(command(&[0], &pend).is_err());
        assert!(command(&[], &ReviewAction::Delete).is_err());
        assert!(command(&[1], &ReviewAction::SetStatus(ReviewStatus::Unknown)).is_err());
                // edit: exactly one review
        assert!(command(&[1, 2], &ReviewAction::Save(edit())).is_err());
        assert!(command(&[], &ReviewAction::Save(edit())).is_err());
        let (cmd, args) = command(&[3, 1, 3], &pend).unwrap();
        assert_eq!((cmd, args), ("review.set_status", json!({"ids": [1, 3], "status": 2})));
        let (cmd, args) = command(&[7], &ReviewAction::Delete).unwrap();
        assert_eq!((cmd, args), ("review.delete", json!({"ids": [7]})));
                // rating and status out of range, empty stores, empty text
        for bad in [
            ReviewEdit { ratings: vec![(1, 6)], ..edit() },
            ReviewEdit { ratings: vec![(1, 0)], ..edit() },
            ReviewEdit { ratings: vec![(0, 3)], ..edit() },
            ReviewEdit { status: ReviewStatus::Unknown, ..edit() },
            ReviewEdit { stores: vec![], ..edit() },
            ReviewEdit { title: String::new(), ..edit() },
            ReviewEdit { nickname: "x".repeat(129), ..edit() },
            ReviewEdit { title: "x".repeat(256), ..edit() },
            ReviewEdit { detail: "x".repeat(70_000), ..edit() },
        ] {
            assert!(command(&[1], &ReviewAction::Save(bad.clone())).is_err(), "{:?}", (bad.title.len(), bad.ratings, bad.stores));
        }
                // the PHP helper validation rejects anything non-numeric, even if the JSON comes from elsewhere
        use crate::phphelper::validate;
        assert!(validate("review.set_status", &json!({"ids": ["1; DROP"], "status": 1})).is_err());
        assert!(validate("review.set_status", &json!({"ids": [1], "status": 4})).is_err());
        assert!(validate("review.set_status", &json!({"ids": [1], "status": "1"})).is_err());
        assert!(validate("review.delete", &json!({"ids": []})).is_err());
        assert!(validate("review.delete", &json!({"ids": [-1]})).is_err());
        assert!(validate("review.aggregate", &json!({"product_ids": [0]})).is_err());
        assert!(validate("review.aggregate", &json!({"product_ids": [12]})).is_ok());
        assert!(validate("review.save", &json!({"id": 1, "title": "t", "detail": "d", "nickname": "n", "status": 1, "stores": ["x"], "ratings": []})).is_err());
        assert!(validate("review.save", &json!({"id": 1, "title": "t", "detail": "d", "nickname": "n", "status": 1, "stores": [1], "ratings": [[1, 9]]})).is_err());
        assert!(validate("review.save", &json!({"id": 1, "title": "t", "detail": "d", "nickname": "n", "status": 1, "stores": [1], "ratings": [[1, 4]]})).is_ok());
    }

    #[test]
    fn edit_payload_roundtrips_any_text() {
        let e = edit();
        let (cmd, args) = command(&[42], &ReviewAction::Save(e.clone())).unwrap();
        assert_eq!(cmd, "review.save");
                // transport: JSON -> text -> JSON (in base64 at the call)
        let back: Value = serde_json::from_str(&args.to_string()).unwrap();
        assert_eq!(back["id"], json!(42));
        assert_eq!(back["title"].as_str(), Some(e.title.as_str()));
        assert_eq!(back["detail"].as_str(), Some(e.detail.as_str()));
        assert_eq!(back["nickname"].as_str(), Some(e.nickname.as_str()));
        assert_eq!(back["status"], json!(1));
        assert_eq!(back["stores"], json!([0, 6]));
        assert_eq!(back["ratings"], json!([[1, 5], [2, 3]]));
    }

    fn scope(ids: &[u64], products: &[u64], extra: &[(&str, &str)]) -> Scope {
        Scope { ids: ids.to_vec(), products: products.to_vec(), extra: extra.iter().map(|(t, c)| (t.to_string(), c.to_string())).collect() }
    }

    #[test]
    fn backup_tables_in_restore_order() {
        let plan = backup_plan("m_", &scope(&[5, 9], &[77], &[]));
        let tables: Vec<&str> = plan.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            tables,
            ["m_review", "m_review_detail", "m_review_store", "m_rating_option_vote", "m_review_entity_summary", "m_rating_option_vote_aggregated"]
        );
        assert!(plan[..4].iter().all(|(_, c)| c == "review_id IN (5,9)"));
        assert!(plan[4].1.starts_with("entity_pk_value IN (77) AND entity_type IN (SELECT entity_id FROM `m_review_entity`"));
        assert_eq!(plan[5].1, "entity_pk_value IN (77)");
                // no products: only the review rows
        assert_eq!(backup_plan("", &scope(&[1], &[], &[])).len(), 4);
                // the third-party tables linked to `review`: after the native children, before the aggregates
        let plan = backup_plan("m_", &scope(&[5], &[77], &[("m_x_review_img", "rid")]));
        assert_eq!(plan[4], ("m_x_review_img".to_string(), "`rid` IN (5)".to_string()));
        assert_eq!(plan[5].0, "m_review_entity_summary");
    }

    #[test]
    fn restore_sql_deletes_scope_then_replaces() {
        let backup = "-- smc-review-ids: 5\n-- smc-products: 77\n-- smc-extra: m_x.rid\n-- m_review\nREPLACE INTO `m_review` VALUES (5,'x;\\n');\n\
                      -- m_x\nREPLACE INTO `m_x` VALUES (1,5);\n\
                      -- m_rating_option_vote_aggregated\nREPLACE INTO `m_rating_option_vote_aggregated` VALUES (1,1,77);\n";
        let sc = header(backup).unwrap();
        assert_eq!(sc, scope(&[5], &[77], &[("m_x", "rid")]));
        assert!(header_text(&sc).starts_with("-- smc-review-ids: 5\n-- smc-products: 77\n-- smc-extra: m_x.rid\n"));
        let s = restore_sql("m_", &sc, backup).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(&lines[..3], ["SET NAMES utf8mb4;", "SET FOREIGN_KEY_CHECKS=0;", "START TRANSACTION;"]);
        assert_eq!(lines[3], "DELETE FROM `m_review` WHERE review_id IN (5);");
        assert_eq!(lines.iter().filter(|l| l.starts_with("DELETE FROM ")).count(), 7);
        assert!(lines.contains(&"DELETE FROM `m_x` WHERE `rid` IN (5);"));
        assert_eq!(lines[10], "REPLACE INTO `m_review` VALUES (5,'x;\\n');");
        assert!(s.ends_with("COMMIT;\nSET FOREIGN_KEY_CHECKS=1;\nSELECT 'SMC_RESTORED';"));
                // only the plan's tables; missing header = not a reviews backup; no `smc-extra` = none
        assert!(restore_sql("m_", &sc, "REPLACE INTO `m_admin_user` VALUES (1);").is_err());
        assert!(header("REPLACE INTO `m_review` VALUES (5);").is_err());
        assert_eq!(header("-- smc-review-ids: 1,2\n-- smc-products: \n").unwrap(), scope(&[1, 2], &[], &[]));
        assert!(header("-- smc-review-ids: 1\n-- smc-products: \n-- smc-extra: a`b.c\n").is_err());
    }

    #[test]
    fn fk_children_split_native_extra_and_deeper() {
        // TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
        let native = "m_review_detail\treview_id\tm_review\treview_id\nm_review_store\treview_id\tm_review\treview_id\n\
                      m_rating_option_vote\treview_id\tm_review\treview_id\n";
        assert_eq!(fk_children("m_", native).unwrap(), (vec![], vec![]));
        let extra = format!("{native}m_x_img\trid\tm_review\treview_id\n");
        assert_eq!(fk_children("m_", &extra).unwrap(), (vec![("m_x_img".to_string(), "rid".to_string())], vec![]));
                // a table that points to a child (native or third-party) = deeper level
        let deeper = format!("{extra}m_x_img_tag\timg_id\tm_x_img\tid\nm_y\tdetail_id\tm_review_detail\tdetail_id\n");
        assert_eq!(fk_children("m_", &deeper).unwrap().1, vec!["m_x_img_tag".to_string(), "m_y".to_string()]);
                // reference to `review` on a column other than review_id: we do not know how to copy it
        assert_eq!(fk_children("m_", "m_z\tcode\tm_review\tother\n").unwrap().1, vec!["m_z".to_string()]);
        assert!(fk_children("m_", "m_x;y\trid\tm_review\treview_id\n").is_err());
    }

    fn je(id: &str, ids: &[u64], restored: bool, undoes: Option<&str>) -> journal::Entry {
        journal::Entry {
            id: id.into(),
            kind: "review".into(),
            review_ids: ids.to_vec(),
            restored,
            undoes: undoes.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn restore_order_guard() {
                // A edits 5, then B deletes 5 (and 6), C touches only 7
        let mut j = vec![je("A", &[5], false, None), je("B", &[5, 6], false, None), je("C", &[7], false, None)];
        assert!(refusal(&j, "A").unwrap().contains("#B"), "B is newer and overlaps");
        assert!(refusal(&j, "B").is_none(), "C does not overlap");
        assert!(refusal(&j, "nu-exista").is_some());
                // B restored (with undo entry uB): now A is allowed; B a second time is not
        j[1].restored = true;
        j.push(je("uB", &[5, 6], false, Some("B")));
        assert!(refusal(&j, "A").is_none());
        assert!(refusal(&j, "B").is_some(), "already restored");
                // A restored (uA): redoing B (uB) first requires redoing A
        j[0].restored = true;
        j.push(je("uA", &[5], false, Some("A")));
        assert!(refusal(&j, "uB").unwrap().contains("#uA"));
        assert!(refusal(&j, "uA").is_none());
                // a new action on another id does not block; one on 5 does
        j.push(je("D", &[9], false, None));
        assert!(refusal(&j, "uA").is_none());
        j.push(je("E", &[5], false, None));
        assert!(refusal(&j, "uA").unwrap().contains("#E"));
                // another kind of entry (aitext) does not matter
        j.last_mut().unwrap().kind = "aitext".into();
        assert!(refusal(&j, "uA").is_none());
    }

    #[test]
    fn bulk_actions_are_chunked() {
                // 6000 reviews (over the 5000 limit of a call) -> chunks of at most 1000
        let ids: Vec<u64> = (1..=6000).rev().collect();
        let c = chunks(&ids, &ReviewAction::Delete).unwrap();
        assert_eq!(c.iter().map(|x| x.0.len()).collect::<Vec<_>>(), [1000; 6]);
        assert_eq!(c[0].0[0], 1, "sorted");
        assert!(c.iter().all(|(ids, cmd, args)| *cmd == "review.delete" && args["ids"].as_array().unwrap().len() == ids.len()));
                // a failed chunk does not stop the others; the results are merged
        let c = chunks(&(1..=2500).collect::<Vec<_>>(), &ReviewAction::SetStatus(ReviewStatus::NotApproved)).unwrap();
        let mut n = 0;
        let (done, failed, cache) = run_chunks(&c, |_, args| {
            n += 1;
            let ids: Vec<u64> = args["ids"].as_array().unwrap().iter().filter_map(Value::as_u64).collect();
            match n {
                2 => anyhow::bail!("ssh căzut"),
                3 => Ok(json!({"done": ids[1..], "failed": [[ids[0], "boom"]], "cache_error": "Redis: down"})),
                _ => Ok(json!({"done": ids, "failed": [], "cache_error": null})),
            }
        });
        assert_eq!(n, 3);
        assert_eq!(done.len(), 1000 + 499);
        assert_eq!(failed.len(), 1000 + 1);
        assert!(failed.iter().filter(|f| f.1.contains("ssh căzut")).map(|f| f.0).eq(1001..=2000));
        assert_eq!(cache, ["Redis: down"]);
                // edit stays at a single review
        assert!(chunks(&[1, 2], &ReviewAction::Save(edit())).is_err());
    }

    #[test]
    fn restore_refuses_another_shop() {
                // the refusal comes before any SSH (the hosts do not exist)
        let here = journal::profile("Shop A", "nobody@invalid.invalid", "/var/www");
        let ctx = ScanCtx::new(here.clone());
        let mine = journal::Entry { id: "x".into(), kind: "review".into(), review_ids: vec![1], ..journal::Entry::for_site(&here) };
        let other_site = journal::Entry { site: "Shop B".into(), ..mine.clone() };
        let other_server = journal::Entry { host: "nobody@elsewhere.invalid".into(), ..mine.clone() };
        for e in [other_site, other_server] {
            let err = format!("{:#}", restore(&ctx, &e).unwrap_err());
            assert!(err.contains(tr("another")), "{err}");
        }
        let err = format!("{:#}", dbtext::restore(&ctx, &journal::Entry { site: "Shop B".into(), ..mine }).unwrap_err());
        assert!(err.contains(tr("another site")), "{err}");
    }

    #[test]
    fn report_mirrors_partial_failure() {
        let (done, failed) = parse_report(&json!({"done": [1, 3], "failed": [[2, "boom"]]}));
        assert_eq!(done, vec![1, 3]);
        assert_eq!(failed, vec![(2, "boom".to_string())]);
        assert_eq!(label(&ReviewAction::Delete, &[1]), crate::i18n::tr("Delete 1 review"));
    }


}
