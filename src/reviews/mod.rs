// SMCstylus M2 Scaner – review reading.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Reading native Magento reviews (read-only): ratings, IP, visibility, product.
pub mod actions;
pub mod page;
mod page_ui;
pub mod verdict;

use crate::aitext::sources::{store_langs, utf8_opt, Stores};
use crate::scan::ScanCtx;
use anyhow::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStatus {
    Approved = 1,
    Pending = 2,
    NotApproved = 3,
        /// Unknown status id: the row stays visible, the raw id is in `Review.status_id`.
    Unknown = 0,
}

impl ReviewStatus {
    pub fn from_id(id: u8) -> Self {
        match id {
            1 => Self::Approved,
            2 => Self::Pending,
            3 => Self::NotApproved,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Review {
    pub id: u64,
    pub created_at: chrono::NaiveDateTime,
    pub status: ReviewStatus,
    pub status_id: u8,
    pub store_id: u32,
    pub store_label: String,
    pub lang: String,
    pub nickname: String,
    pub title: String,
    pub detail: String,
    pub customer_id: Option<u64>,
    pub product_id: Option<u64>,
    pub product_name: String,
    pub product_url: Option<String>,
    pub ratings: Vec<(String, u8)>,
    pub ip: Option<String>,
    pub visible_in: Vec<u32>,
}

/// The raw TSV results of the queries (for pure parsing).
#[derive(Default)]
pub struct Raw<'a> {
    pub main: &'a str,
    pub votes: &'a str,
    pub visibility: &'a str,
    pub names: &'a str,
    pub rewrites: &'a str,
    pub bases: &'a str,
}

/// How much of `detail` goes into the list (bytes); the rest is fetched on edit.
const DETAIL_CUT: usize = 2048;

fn bad(what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what}: {}", crate::i18n::tr("unexpected row"))
}

/// `detail` from HEX. If the HEX was cut at the limit, the cut may fall in the middle of
/// a character: we keep only the valid UTF-8 prefix. Below the limit, tolerant decoding.
fn detail_text(hex: &str) -> Result<String> {
    if hex.len() < DETAIL_CUT * 2 {
        return utf8_opt(hex);
    }
    let b = crate::dbtext::hex_decode(hex)
        .ok_or_else(|| anyhow::anyhow!("{}", crate::i18n::tr("invalid hex in the SQL answer")))?;
    Ok(match std::str::from_utf8(&b) {
        Ok(s) => s.to_string(),
        Err(e) => String::from_utf8_lossy(&b[..e.valid_up_to()]).into_owned(),
    })
}

fn rows<'a>(tsv: &'a str, cols: usize, what: &str) -> Result<Vec<Vec<&'a str>>> {
    let mut out = Vec::new();
    for l in tsv.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != cols {
            return Err(bad(what));
        }
        out.push(c);
    }
    Ok(out)
}

fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.trim().parse().ok()
}

type Votes = (Vec<(String, u8)>, Option<String>);

pub fn parse_reviews(raw: &Raw, stores: &Stores) -> Result<Vec<Review>> {
    use std::collections::{HashMap, HashSet};
    let mut votes: HashMap<u64, Votes> = HashMap::new();
    for c in rows(raw.votes, 4, "rating_option_vote")? {
        let Some(id) = num::<u64>(c[0]) else { continue };
        let e = votes.entry(id).or_default();
        if let Some(v) = num::<u8>(c[2]) {
            e.0.push((c[1].to_string(), v));
        }
        let ip = c[3].trim();
        if e.1.is_none() && !ip.is_empty() && ip != "NULL" {
            e.1 = Some(ip.to_string());
        }
    }
    let mut vis: HashMap<u64, Vec<u32>> = HashMap::new();
    for c in rows(raw.visibility, 2, "review_store")? {
        if let (Some(r), Some(s)) = (num(c[0]), num(c[1])) {
            vis.entry(r).or_default().push(s);
        }
    }
    let mut names: HashMap<(u64, u32), String> = HashMap::new();
    for c in rows(raw.names, 3, "product name")? {
        if let (Some(p), Some(s)) = (num(c[0]), num(c[1])) {
            names.insert((p, s), utf8_opt(c[2].trim())?);
        }
    }
        // the shortest path for (product, store)
    let mut paths: HashMap<(u64, u32), String> = HashMap::new();
    for c in rows(raw.rewrites, 3, "url_rewrite")? {
        if let (Some(p), Some(s)) = (num(c[0]), num(c[1])) {
            let path = utf8_opt(c[2].trim())?;
            let e = paths.entry((p, s)).or_insert_with(|| path.clone());
            if path.len() < e.len() {
                *e = path;
            }
        }
    }
    let mut bases: HashMap<(String, u32), String> = HashMap::new();
    for c in rows(raw.bases, 3, "base_url")? {
        bases.insert((c[0].to_string(), num(c[1]).unwrap_or(0)), utf8_opt(c[2].trim())?);
    }
    let base_of = |store: u32| {
        bases
            .get(&("stores".to_string(), store))
            .or_else(|| bases.get(&("default".to_string(), 0)))
            .filter(|b| b.starts_with("http"))
            .cloned()
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in rows(raw.main, 10, "review")? {
        let Some(id) = num::<u64>(c[0]) else { return Err(bad("review")) };
        if !seen.insert(id) {
            continue;
        }
                // invalid date (e.g. 0000-00-00): epoch, the row stays
        let created_at = chrono::NaiveDateTime::parse_from_str(c[1].trim(), "%Y-%m-%d %H:%M:%S").unwrap_or_default();
        let status_id: u8 = num(c[2]).unwrap_or(0);
        let status = ReviewStatus::from_id(status_id);
        let store_id: u32 = num(c[5]).unwrap_or(0);
        let (store_label, lang) = stores.get(&store_id).cloned().unwrap_or_else(|| (format!("store {store_id}"), String::new()));
        let product_id = (c[3] == "product").then(|| num::<u64>(c[4])).flatten();
        let product_name = product_id
            .and_then(|p| names.get(&(p, store_id)).or_else(|| names.get(&(p, 0))))
            .cloned()
            .unwrap_or_default();
        let product_url = product_id.and_then(|p| {
            let base = base_of(store_id)?;
            let path = paths.get(&(p, store_id))?;
            Some(format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/')))
        });
        let (ratings, ip) = votes.remove(&id).unwrap_or_default();
        out.push(Review {
            id,
            created_at,
            status,
            status_id,
            store_id,
            store_label,
            lang,
            nickname: utf8_opt(c[6].trim())?,
            title: utf8_opt(c[7].trim())?,
            detail: detail_text(c[8].trim())?,
            customer_id: num::<u64>(c[9]).filter(|&n| n != 0),
            product_id,
            product_name,
            product_url,
            ratings,
            ip,
            visible_in: vis.remove(&id).unwrap_or_default(),
        });
    }
    Ok(out)
}

/// Reviews per page: no query carries more than ~a few MB.
const PAGE: usize = 2000;

/// Pure: after a page of `rows` rows with the last `max_id`, the next cursor
/// (`None` = last page, i.e. the page was not full).
fn next_cursor(rows: usize, max_id: u64, limit: usize) -> Option<u64> {
    (rows >= limit).then_some(max_id)
}

/// Pure: (row count, last review_id, product ids) from a main page.
fn page_info(main: &str) -> (usize, u64, Vec<u64>) {
    let (mut n, mut max, mut prods) = (0, 0, Vec::new());
    for c in main.lines().filter(|l| !l.trim().is_empty()).map(|l| l.split('\t').collect::<Vec<_>>()) {
        n += 1;
        max = max.max(num::<u64>(c[0]).unwrap_or(0));
        if c.len() > 4 && c[3] == "product" {
            prods.extend(num::<u64>(c[4]).filter(|&p| p != 0));
        }
    }
    prods.sort_unstable();
    prods.dedup();
    (n, max, prods)
}


/// Like `fetch`, but reports the number of reviews read after each page.
pub fn fetch_with_progress(ctx: &ScanCtx, progress: &mut dyn FnMut(usize)) -> Result<Vec<Review>> {
    let p = ctx.db_creds()?.table_prefix;
    let stores = store_langs(ctx)?;
    let bases = ctx.sql(&format!(
        "SELECT scope, scope_id, HEX(value) FROM `{p}core_config_data` WHERE path = 'web/unsecure/base_url' AND value IS NOT NULL;"
    ))?;
    let mut out = Vec::new();
    let mut last = 0u64;
    loop {
        let main = ctx.sql(&format!(
            "SELECT r.review_id, r.created_at, r.status_id, IFNULL(e.entity_code,''), IFNULL(r.entity_pk_value,0), \
             IFNULL(d.store_id,0), IFNULL(HEX(d.nickname),''), IFNULL(HEX(d.title),''), \
             IFNULL(LEFT(HEX(d.detail), {hexcut}),''), IFNULL(d.customer_id,0) \
             FROM `{p}review` r LEFT JOIN `{p}review_entity` e ON e.entity_id = r.entity_id \
             LEFT JOIN `{p}review_detail` d ON d.review_id = r.review_id \
             WHERE r.review_id > {last} ORDER BY r.review_id LIMIT {PAGE};",
            hexcut = DETAIL_CUT * 2
        ))?;
        let (rows, max_id, prods) = page_info(&main);
        if rows == 0 {
            break;
        }
        let votes = ctx.sql(&format!(
            "SELECT v.review_id, IFNULL(t.rating_code,''), v.value, IFNULL(v.remote_ip,'') \
             FROM `{p}rating_option_vote` v LEFT JOIN `{p}rating` t ON t.rating_id = v.rating_id \
             WHERE v.review_id BETWEEN {} AND {max_id} ORDER BY v.review_id, v.vote_id;",
            last + 1
        ))?;
        let visibility = ctx.sql(&format!(
            "SELECT review_id, store_id FROM `{p}review_store` WHERE review_id BETWEEN {} AND {max_id} ORDER BY review_id, store_id;",
            last + 1
        ))?;
        let (names, rewrites) = if prods.is_empty() {
            (String::new(), String::new())
        } else {
            let ids = prods.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
            let names = ctx.sql(&format!(
                "SELECT v.entity_id, v.store_id, IFNULL(HEX(v.value),'') FROM `{p}catalog_product_entity_varchar` v \
                 JOIN `{p}eav_attribute` a ON a.attribute_id = v.attribute_id AND a.attribute_code = 'name' \
                 JOIN `{p}eav_entity_type` t ON t.entity_type_id = a.entity_type_id AND t.entity_type_code = 'catalog_product' \
                 WHERE v.entity_id IN ({ids});"
            ))?;
            let rewrites = ctx.sql(&format!(
                "SELECT entity_id, store_id, HEX(request_path) FROM `{p}url_rewrite` \
                 WHERE entity_type = 'product' AND redirect_type = 0 AND metadata IS NULL AND entity_id IN ({ids});"
            ))?;
            (names, rewrites)
        };
        out.extend(parse_reviews(
            &Raw { main: &main, votes: &votes, visibility: &visibility, names: &names, rewrites: &rewrites, bases: &bases },
            &stores,
        )?);
        progress(out.len());
        match next_cursor(rows, max_id, PAGE) {
            Some(c) => last = c,
            None => break,
        }
    }
    Ok(out)
}

/// Pure: (rating_id, code) from `rating_id \t HEX(rating_code)`.
fn parse_ratings(tsv: &str) -> Result<Vec<(u32, String)>> {
    rows(tsv, 2, "rating")?
        .into_iter()
        .map(|c| Ok((num(c[0]).ok_or_else(|| bad("rating"))?, utf8_opt(c[1].trim())?)))
        .collect()
}

/// The active ratings for products on a store (the "Edit" form), in admin order.
pub fn ratings_for(ctx: &ScanCtx, store_id: u32) -> Result<Vec<(u32, String)>> {
    let p = ctx.db_creds()?.table_prefix;
    parse_ratings(&ctx.sql(&format!(
        "SELECT r.rating_id, HEX(r.rating_code) FROM `{p}rating` r \
         JOIN `{p}rating_entity` e ON e.entity_id = r.entity_id AND e.entity_code = 'product' \
         JOIN `{p}rating_store` s ON s.rating_id = r.rating_id AND s.store_id = {store_id} \
         WHERE r.is_active = 1 ORDER BY r.position, r.rating_id;"
    ))?)
}

/// The full text of a review (for editing).
pub fn fetch_full_detail(ctx: &ScanCtx, id: u64) -> Result<String> {
    let p = ctx.db_creds()?.table_prefix;
    let out = ctx.sql(&format!("SELECT IFNULL(HEX(detail),'') FROM `{p}review_detail` WHERE review_id = {id} LIMIT 1;"))?;
    let hex = out.lines().next().unwrap_or("").trim();
    utf8_opt(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02X}")).collect()
    }
    fn stores() -> Stores {
        let mut s = Stores::new();
        s.insert(1, ("Boutique".into(), "fr".into()));
        s
    }

    #[test]
    fn parse_review_rows_tolerates_missing_parts() {
                // id, created, status, entity_code, pk, store, nick, title, detail(hex), customer
        let main = format!(
            "10\t2026-01-02 03:04:05\t1\tproduct\t77\t1\t{}\t{}\t{}\t5\n\
             11\t2026-01-03 03:04:05\t2\tproduct\t99\t9\t\t\t\t0\n\
             12\t2026-01-04 03:04:05\t3\tcustomer\t5\t0\t{}\t{}\t{}\t0\n",
            hx("nick"), hx("titre"), hx("texte"), hx("n"), hx("t"), hx("d")
        );
        let votes = "10\tquality\t4\t1.2.3.4\n10\tvalue\t5\t1.2.3.4\n";
        let vis = "10\t1\n10\t2\n";
        let names = format!("77\t0\t{}\n77\t1\t{}\n", hx("Nom global"), hx("Nom FR"));
        let rewrites = format!("77\t1\t{}\n", hx("nom-fr.html"));
        let bases = format!("default\t0\t{}\n", hx("https://exemple.test/"));
        let raw = Raw { main: &main, votes, visibility: vis, names: &names, rewrites: &rewrites, bases: &bases };
        let r = parse_reviews(&raw, &stores()).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].id, 10);
        assert_eq!(r[0].status, ReviewStatus::Approved);
        assert_eq!(r[0].store_label, "Boutique");
        assert_eq!(r[0].lang, "fr");
        assert_eq!(r[0].customer_id, Some(5));
        assert_eq!(r[0].product_id, Some(77));
        assert_eq!(r[0].product_name, "Nom FR");
        assert_eq!(r[0].product_url.as_deref(), Some("https://exemple.test/nom-fr.html"));
        assert_eq!(r[0].ratings, vec![("quality".to_string(), 4), ("value".to_string(), 5)]);
        assert_eq!(r[0].ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(r[0].visible_in, vec![1, 2]);
                // no rating, no product, nonexistent store, no customer
        assert_eq!(r[1].status, ReviewStatus::Pending);
        assert!(r[1].ratings.is_empty());
        assert_eq!(r[1].product_name, "");
        assert_eq!(r[1].product_url, None);
        assert_eq!(r[1].store_label, "store 9");
        assert_eq!(r[1].customer_id, None);
        assert_eq!(r[1].ip, None);
        assert!(r[1].visible_in.is_empty());
                // non-product review: no product
        assert_eq!(r[2].product_id, None);
        assert_eq!(r[2].status, ReviewStatus::NotApproved);
    }

    #[test]
    fn null_store_and_customer_do_not_abort() {
        let main = format!("1\t2026-01-02 03:04:05\t1\tproduct\t7\tNULL\t{}\t{}\t{}\tNULL\n", hx("a"), hx("b"), hx("c"));
        let raw = Raw { main: &main, ..Default::default() };
        let r = parse_reviews(&raw, &stores()).unwrap();
        assert_eq!(r[0].store_id, 0);
        assert_eq!(r[0].customer_id, None);
    }

    #[test]
    fn detail_utf8_cut_safely() {
                // "é" = C3 A9; cut at 2048 bytes exactly in the middle of it
        let mut bytes = vec![b'a'; 2047];
        bytes.extend_from_slice("é".as_bytes());
        let full: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        let cut = &full[..4096];
        let main = format!("1\t2026-01-02 03:04:05\t1\tproduct\t7\t1\t\t\t{cut}\t0\n");
        let raw = Raw { main: &main, ..Default::default() };
        let r = parse_reviews(&raw, &stores()).unwrap();
        assert_eq!(r[0].detail, "a".repeat(2047));
        assert!(!r[0].detail.contains('\u{FFFD}'));
    }

    #[test]
    fn ratings_parsed_in_order() {
        let tsv = format!("3\t{}\n1\t{}\n\n", hx("Qualité"), hx("Value"));
        assert_eq!(parse_ratings(&tsv).unwrap(), vec![(3, "Qualité".to_string()), (1, "Value".to_string())]);
        assert!(parse_ratings("").unwrap().is_empty());
        assert!(parse_ratings("x\tzz\n").is_err());
        assert!(parse_ratings("1\n").is_err());
    }

    #[test]
    fn status_ids() {
        assert_eq!(ReviewStatus::from_id(2), ReviewStatus::Pending);
        assert_eq!(ReviewStatus::from_id(9), ReviewStatus::Unknown);
    }

    #[test]
    fn unknown_status_and_zero_date_keep_the_row() {
        let main = "5\t0000-00-00 00:00:00\t7\tproduct\t1\t1\t\t\t\t0\n";
        let r = parse_reviews(&Raw { main, ..Default::default() }, &stores()).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].id, r[0].status_id, r[0].status), (5, 7, ReviewStatus::Unknown));
        assert_eq!(r[0].created_at, chrono::NaiveDateTime::default());
    }

    #[test]
    fn paging_cursor_and_stop() {
        assert_eq!(next_cursor(2000, 4321, 2000), Some(4321));
        assert_eq!(next_cursor(1999, 9000, 2000), None);
        assert_eq!(next_cursor(0, 0, 2000), None);
        let (n, max, prods) = page_info("3\tx\t1\tproduct\t9\t1\t\t\t\t0\n8\tx\t1\tproduct\t9\t1\t\t\t\t0\n6\tx\t1\tcustomer\t4\t1\t\t\t\t0\n");
        assert_eq!((n, max, prods), (3, 8, vec![9]));
    }

}
