// SMCstylus M2 Scaner – AI text sources.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Reading candidate content from the shop database (spec §3.3). Read-only: the text comes
//! exclusively through `HEX(col)` together with `MD5(col)` (the write guard of the following tasks).

use super::clean::{self, Hit};
use super::patterns::{Catalog, CleanKind, Pattern, Tier};
use crate::dbtext::{hex_decode, hex_encode, CellRef};
use crate::scan::ScanCtx;
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    ProductDescription,
    ProductShortDescription,
    ProductMeta,
    ProductName,
    Category,
    CmsPage,
    CmsBlock,
    Widget,
    BlogPost,
    Review,
}

pub struct Selection {
    pub sources: HashSet<Source>,
        /// `None` = all stores.
    pub store: Option<u32>,
    pub tiers: HashSet<Tier>,
    pub include_info: bool,
}

#[derive(Clone, Debug)]
pub struct Found {
    pub source: Source,
    pub cell: CellRef,
        /// E.g. "#4331 · 5945763009172".
    pub element: String,
        // Not read by the screen yet (opening in admin goes to the base address); kept for
        // direct links to the entity.
    #[allow(dead_code)]
    pub entity_id: u64,
    pub store_id: u32,
    pub store_label: String,
    pub lang: String,
    pub value: Vec<u8>,
    pub md5: String,
    pub hits: Vec<Hit>,
    pub cache_tags: Vec<String>,
}

pub(crate) type Stores = HashMap<u32, (String, String)>;

const ALL: [Source; 10] = [
    Source::ProductDescription,
    Source::ProductShortDescription,
    Source::ProductMeta,
    Source::ProductName,
    Source::Category,
    Source::CmsPage,
    Source::CmsBlock,
    Source::Widget,
    Source::BlogPost,
    Source::Review,
];

// ---------- stores and languages ----------

fn utf8(hex: &str) -> Result<String> {
    match hex_decode(hex) {
        Some(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        None => bail!("{}", crate::i18n::tr("invalid hex in the SQL answer")),
    }
}

/// Like `utf8`, but `NULL` (as `mysql -B` writes it) and empty yield empty text.
pub(crate) fn utf8_opt(hex: &str) -> Result<String> {
    if hex == "NULL" {
        return Ok(String::new());
    }
    utf8(hex)
}

fn lang_of(locale: &str) -> String {
    locale.chars().take(2).collect::<String>().to_lowercase()
}

/// Pure: `stores` = `store_id \t website_id \t HEX(name)`, `cfg` = `scope \t scope_id \t HEX(value)`
/// (only `general/locale/code`). Language: store → website → default; store 0 = default.
pub fn parse_store_langs(stores: &str, cfg: &str) -> Result<Stores> {
    let mut by_scope: HashMap<(String, u32), String> = HashMap::new();
    for l in cfg.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != 3 {
            bail!("core_config_data: {}", crate::i18n::tr("unexpected row"));
        }
        by_scope.insert((c[0].to_string(), c[1].parse().unwrap_or(0)), lang_of(&utf8(c[2].trim())?));
    }
    let default = by_scope.get(&("default".to_string(), 0)).cloned().unwrap_or_else(|| "en".into());
    let mut out = Stores::new();
    out.insert(0, (crate::i18n::tr("Default").to_string(), default.clone()));
    for l in stores.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != 3 {
            bail!("store: {}", crate::i18n::tr("unexpected row"));
        }
        let id: u32 = c[0].parse().unwrap_or(0);
        if id == 0 {
            continue;
        }
        let web: u32 = c[1].parse().unwrap_or(0);
        let lang = by_scope
            .get(&("stores".to_string(), id))
            .or_else(|| by_scope.get(&("websites".to_string(), web)))
            .cloned()
            .unwrap_or_else(|| default.clone());
        out.insert(id, (utf8(c[2].trim())?, lang));
    }
    Ok(out)
}

pub fn store_langs(ctx: &ScanCtx) -> Result<HashMap<u32, (String, String)>> {
    let p = ctx.db_creds()?.table_prefix;
    let stores = ctx.sql(&format!("SELECT store_id, website_id, HEX(name) FROM `{p}store`;"))?;
    let cfg = ctx.sql(&format!(
        "SELECT scope, scope_id, HEX(value) FROM `{p}core_config_data` WHERE path = 'general/locale/code';"
    ))?;
    parse_store_langs(&stores, &cfg)
}

// ---------- the SQL prefilter ----------

fn is_literal(b: &[u8]) -> bool {
    b.iter().all(|c| (0x20..0x7F).contains(c))
}

/// An ASCII literal (case-insensitive, on any non-binary collation) or, for any
/// other bytes, a binary match on hex. `None` only for an empty prefilter.
fn prefilter_term(col: &str, pf: &[u8]) -> Result<Option<String>> {
    if pf.is_empty() {
        return Ok(None);
    }
    if is_literal(pf) {
        let mut s = String::new();
                // `\` in LIKE requires `\\`, and the SQL literal doubles it again (default SQL mode).
        for ch in String::from_utf8_lossy(&pf.to_ascii_lowercase()).chars() {
            match ch {
                '\\' => s.push_str("\\\\\\\\"),
                '%' | '_' => {
                    s.push('\\');
                    s.push(ch);
                }
                '\'' => s.push_str("''"),
                c => s.push(c),
            }
        }
        return Ok(Some(format!("LOWER({col}) LIKE '%{s}%'")));
    }
    let h = hex_encode(pf);
    if h.is_empty() || !h.len().is_multiple_of(2) || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'A'..=b'F')) {
        bail!("{}", crate::i18n::tr("invalid hex prefilter"));
    }
    Ok(Some(format!("CAST({col} AS BINARY) LIKE CONCAT('%', UNHEX('{h}'), '%')")))
}

/// The `(a OR b …)` condition from the prefilters of the given patterns; `None` if there is nothing to search for.
pub fn prefilter_sql(col: &str, patterns: &[&Pattern]) -> Result<Option<String>> {
    let mut seen: HashSet<&[u8]> = HashSet::new();
    let mut terms = Vec::new();
    for p in patterns {
        for pf in &p.prefilter {
            if seen.insert(pf.as_slice()) {
                if let Some(t) = prefilter_term(col, pf)? {
                    terms.push(t);
                }
            }
        }
    }
    Ok(if terms.is_empty() { None } else { Some(format!("({})", terms.join(" OR "))) })
}

fn selected_patterns<'a>(sel: &Selection, cat: &'a Catalog) -> Vec<&'a Pattern> {
    cat.patterns
        .iter()
        .filter(|p| sel.tiers.contains(&p.tier) && (p.tier != Tier::Info || sel.include_info))
        .collect()
}

// ---------- parsing ----------

fn store_info(stores: &Stores, id: u32) -> (String, String) {
    match stores.get(&id) {
        Some((l, g)) => (l.clone(), g.clone()),
        None => (format!("#{id}"), stores.get(&0).map(|s| s.1.clone()).unwrap_or_else(|| "en".into())),
    }
}

fn element(id: u64, label: &str) -> String {
    if label.is_empty() {
        format!("#{id}")
    } else {
        format!("#{id} · {label}")
    }
}

/// The smallest non-zero store from a `1,2,3` list; 0 if the list is empty or only "all".
fn lowest_store(list: &str) -> u32 {
    list.split(',').filter_map(|s| s.trim().parse::<u32>().ok()).filter(|&s| s > 0).min().unwrap_or(0)
}

struct Row<'a> {
    source: Source,
    cell: CellRef,
    entity_id: u64,
    label: &'a str,
    store_id: u32,
    value_hex: &'a str,
    md5: &'a str,
    cache_tags: Vec<String>,
}

fn push_found(out: &mut Vec<Found>, r: Row, stores: &Stores) -> Result<()> {
    let Some(value) = hex_decode(r.value_hex) else {
        bail!("{}", crate::i18n::tr("invalid hex in the SQL answer"));
    };
    let (store_label, lang) = store_info(stores, r.store_id);
    out.push(Found {
        source: r.source,
        cell: r.cell,
        element: element(r.entity_id, r.label),
        entity_id: r.entity_id,
        store_id: r.store_id,
        store_label,
        lang,
        value,
        md5: r.md5.trim().to_lowercase(),
        hits: Vec::new(),
        cache_tags: r.cache_tags,
    });
    Ok(())
}

fn bad_row() -> anyhow::Error {
    anyhow::anyhow!("{}", crate::i18n::tr("unexpected SQL row"))
}

fn is_category(source: Source) -> bool {
    source == Source::Category
}

/// Pure: `value_id \t store_id \t entity_id \t HEX(sku) \t attribute_code \t HEX(value) \t md5`.
/// `table` = the full name (with prefix) of the EAV table the rows come from.
pub fn parse_eav_rows(tsv: &str, source: Source, table: &str, stores: &Stores) -> Result<Vec<Found>> {
    let mut out = Vec::new();
    for l in tsv.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != 7 {
            return Err(bad_row());
        }
        let (Ok(value_id), Ok(store), Ok(entity)) = (c[0].parse::<u64>(), c[1].parse::<u32>(), c[2].parse::<u64>()) else {
            return Err(bad_row());
        };
        let sku = utf8(c[3])?;
        let tag = if is_category(source) { format!("cat_c_{entity}") } else { format!("cat_p_{entity}") };
        let cell = CellRef { table: table.to_string(), key_col: "value_id".into(), key: value_id, col: "value".into() };
        let row = Row { source, cell, entity_id: entity, label: &sku, store_id: store, value_hex: c[5], md5: c[6], cache_tags: vec![tag] };
        push_found(&mut out, row, stores)?;
    }
    Ok(out)
}

/// Pure: `col \t key \t entity_id \t HEX(stores) \t HEX(label) \t HEX(value) \t md5 \t product`.
/// `stores` is either a single store or the `1,2,3` list (the smallest non-zero one is taken); `product` =
/// the review's product (empty/NULL for the other sources).
pub fn parse_plain_rows(tsv: &str, source: Source, table: &str, key_col: &str, stores: &Stores) -> Result<Vec<Found>> {
    let mut out = Vec::new();
    for l in tsv.lines().filter(|l| !l.trim().is_empty()) {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != 8 {
            return Err(bad_row());
        }
        let (Ok(key), Ok(entity)) = (c[1].parse::<u64>(), c[2].parse::<u64>()) else { return Err(bad_row()) };
        let product = match c[7].trim() {
            "" | "NULL" => None,
            p => Some(p.parse::<u64>().map_err(|_| bad_row())?),
        };
        let store = lowest_store(&utf8_opt(c[3])?);
        let label = utf8_opt(c[4])?;
        let tags = match source {
            Source::CmsPage => vec![format!("cms_p_{entity}")],
            Source::CmsBlock => {
                let mut t = vec![format!("cms_b_{entity}")];
                if !label.is_empty() {
                    t.push(format!("cms_b_{label}"));
                }
                t
            }
                        // Review::CACHE_TAG + Product::CACHE_TAG_<id>, as for the review actions
            Source::Review => std::iter::once("review_block".to_string()).chain(product.map(|p| format!("cat_p_{p}"))).collect(),
                        // widgets have no cache tag in 2.4.6 (Magento only invalidates the cache types)
            _ => Vec::new(),
        };
        let cell = CellRef { table: table.to_string(), key_col: key_col.into(), key, col: c[0].to_string() };
        let row = Row { source, cell, entity_id: entity, label: &label, store_id: store, value_hex: c[5], md5: c[6], cache_tags: tags };
        push_found(&mut out, row, stores)?;
    }
    Ok(out)
}

// ---------- queries ----------

fn q_list(codes: &[&str]) -> String {
    codes.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(", ")
}

fn eav_codes(s: Source) -> &'static [&'static str] {
    match s {
        Source::ProductDescription => &["description"],
        Source::ProductShortDescription => &["short_description"],
        Source::ProductMeta => &["meta_title", "meta_description", "meta_keyword"],
        Source::ProductName => &["name"],
        Source::Category => &["description", "meta_title", "meta_description", "meta_keyword", "name"],
        _ => &[],
    }
}

fn etable(source: Source) -> &'static str {
    if is_category(source) {
        "catalog_category_entity"
    } else {
        "catalog_product_entity"
    }
}

/// Common `FROM … WHERE …` for reading and counting. `k` = `entity_id` or `row_id`.
fn eav_from(p: &str, source: Source, ty: &str, k: &str, codes: &str) -> String {
    let et = etable(source);
    format!(
        "FROM `{p}{et}_{ty}` v \
         JOIN `{p}eav_attribute` a ON a.attribute_id = v.attribute_id \
         JOIN `{p}eav_entity_type` t ON t.entity_type_id = a.entity_type_id AND t.entity_type_code = '{ecode}' \
         JOIN `{p}{et}` e ON e.{k} = v.{k} \
         WHERE a.attribute_code IN ({codes}) AND v.value IS NOT NULL",
        ecode = &et[..et.len() - "_entity".len()],
    )
}

fn eav_select(p: &str, source: Source, ty: &str, k: &str, pf: &str) -> String {
    let sku = if is_category(source) { "''" } else { "e.sku" };
    format!(
        "SELECT v.value_id, v.store_id, e.entity_id, HEX({sku}), a.attribute_code, HEX(v.value), MD5(v.value) {} AND {pf};",
        eav_from(p, source, ty, k, &q_list(eav_codes(source)))
    )
}

/// Definition of the non-EAV sources: table (with prefix), key, entity, store expr., label expr., columns.
struct PlainDef {
    table: String,
    key: &'static str,
    entity: &'static str,
    store: String,
    label: &'static str,
    cols: &'static [&'static str],
        /// The row's product, for the cache tag (reviews only; otherwise `NULL`).
    product: String,
}

fn plain_def(p: &str, source: Source, blog: Option<&str>) -> Option<PlainDef> {
    let cms = |t: &str, k: &str| {
        format!("IFNULL((SELECT MIN(s.store_id) FROM `{p}{t}_store` s WHERE s.{k} = t.{k} AND s.store_id > 0), 0)")
    };
    Some(match source {
        Source::CmsPage => PlainDef {
            table: format!("{p}cms_page"),
            key: "page_id",
            entity: "page_id",
            store: cms("cms_page", "page_id"),
            label: "t.identifier",
            cols: &["title", "content_heading", "content", "meta_title", "meta_keywords", "meta_description"],
            product: "NULL".into(),
        },
        Source::CmsBlock => PlainDef {
            table: format!("{p}cms_block"),
            key: "block_id",
            entity: "block_id",
            store: cms("cms_block", "block_id"),
            label: "t.identifier",
            cols: &["title", "content"],
            product: "NULL".into(),
        },
        Source::Widget => PlainDef {
            table: format!("{p}widget_instance"),
            key: "instance_id",
            entity: "instance_id",
            store: "t.store_ids".into(),
            label: "t.title",
            cols: &["widget_parameters"],
            product: "NULL".into(),
        },
        Source::BlogPost if blog?.ends_with("magefan_blog_post") => PlainDef {
            table: blog?.to_string(),
            key: "post_id",
            entity: "post_id",
            store: cms("magefan_blog_post", "post_id"),
            label: "COALESCE(NULLIF(t.identifier, ''), t.title)",
            cols: &["title", "content", "short_content", "content_heading", "meta_title", "meta_description"],
            product: "NULL".into(),
        },
        Source::BlogPost => PlainDef {
            table: blog?.to_string(),
            key: "post_id",
            entity: "post_id",
            store: "t.store_ids".into(),
            label: "COALESCE(NULLIF(t.url_key, ''), t.name)",
            cols: &["name", "short_description", "post_content", "meta_title", "meta_description", "meta_keywords"],
            product: "NULL".into(),
        },
        Source::Review => PlainDef {
            table: format!("{p}review_detail"),
            key: "detail_id",
            entity: "review_id",
            store: "t.store_id".into(),
            label: "''",
            cols: &["title", "detail"],
            product: format!(
                "(SELECT r.entity_pk_value FROM `{p}review` r JOIN `{p}review_entity` re ON re.entity_id = r.entity_id \
                 AND re.entity_code = 'product' WHERE r.review_id = t.review_id)"
            ),
        },
        _ => return None,
    })
}

fn plain_select(d: &PlainDef, patterns: &[&Pattern]) -> Result<Option<String>> {
    let mut arms = Vec::new();
    for col in d.cols {
        let Some(pf) = prefilter_sql(&format!("t.{col}"), patterns)? else { return Ok(None) };
        arms.push(format!(
            "SELECT '{col}', t.{k}, t.{e}, IFNULL(HEX(CAST({st} AS CHAR)), ''), IFNULL(HEX({lb}), ''), HEX(t.{col}), MD5(t.{col}), \
             IFNULL({pr}, '') FROM `{tb}` t WHERE t.{col} IS NOT NULL AND {pf}",
            pr = d.product,
            k = d.key,
            e = d.entity,
            st = d.store,
            lb = d.label,
            tb = d.table,
        ));
    }
    Ok(Some(format!("{};", arms.join(" UNION ALL "))))
}

/// The first existing blog table (smcstylus and mageplaza have the same schema; magefan has another, with a store table).
fn blog_table(ctx: &ScanCtx, p: &str) -> Result<Option<String>> {
    for t in ["smcstylus_blog_post", "mageplaza_blog_post", "magefan_blog_post"] {
        let full = format!("{p}{t}");
        let out = ctx.sql(&format!("SHOW TABLES LIKE '{full}';"))?;
        if out.lines().any(|l| l.trim() == full) {
            return Ok(Some(full));
        }
    }
    Ok(None)
}

/// Adobe Commerce: the EAV tables have `row_id` instead of `entity_id`.
fn key_col(ctx: &ScanCtx, p: &str, source: Source) -> Result<&'static str> {
    let out = ctx.sql(&format!("SHOW COLUMNS FROM `{p}{}_text` LIKE 'row_id';", etable(source)))?;
    Ok(if out.trim().is_empty() { "entity_id" } else { "row_id" })
}

// ---------- counts and scanning ----------

/// The number of (non-null) values in each source; the blog source is missing if the table does not exist.
pub fn counts(ctx: &ScanCtx) -> Result<HashMap<Source, u64>> {
    let p = ctx.db_creds()?.table_prefix;
    let mut m: HashMap<Source, u64> = HashMap::new();
    let product = ["description", "short_description", "meta_title", "meta_description", "meta_keyword", "name"];
    for (src, codes) in [(Source::ProductDescription, &product[..]), (Source::Category, eav_codes(Source::Category))] {
        let k = key_col(ctx, &p, src)?;
        for ty in ["text", "varchar"] {
                        // A single pass over the attributes, then split into sub-sources.
            let q = format!("SELECT a.attribute_code, COUNT(*) {} GROUP BY a.attribute_code;", eav_from(&p, src, ty, k, &q_list(codes)));
            for l in ctx.sql(&q)?.lines().filter(|l| !l.trim().is_empty()) {
                let (code, n) = l.split_once('\t').ok_or_else(bad_row)?;
                let n: u64 = n.trim().parse().map_err(|_| bad_row())?;
                let s = if is_category(src) {
                    Source::Category
                } else {
                    [Source::ProductDescription, Source::ProductShortDescription, Source::ProductMeta, Source::ProductName]
                        .into_iter()
                        .find(|s| eav_codes(*s).contains(&code))
                        .ok_or_else(bad_row)?
                };
                *m.entry(s).or_default() += n;
            }
        }
    }
    let blog = blog_table(ctx, &p)?;
    for source in [Source::CmsPage, Source::CmsBlock, Source::Widget, Source::BlogPost, Source::Review] {
        let Some(d) = plain_def(&p, source, blog.as_deref()) else { continue };
        let sum = d.cols.iter().map(|c| format!("COUNT({c})")).collect::<Vec<_>>().join(" + ");
        let out = ctx.sql(&format!("SELECT {sum} FROM `{}`;", d.table))?;
        m.insert(source, out.trim().parse().map_err(|_| bad_row())?);
    }
    Ok(m)
}

/// Hits filtered by the chosen patterns; the widget rule (spec §3.3): cleaning must leave
/// valid JSON, otherwise report only.
fn analyze(f: &mut Found, cat: &Catalog) {
    let Ok(text) = std::str::from_utf8(&f.value) else { return };
    let mut hits = clean::find(text, &f.lang, cat);
    if f.source == Source::Widget {
        let valid = |b: &[u8]| serde_json::from_slice::<serde_json::Value>(b).is_ok();
        let ok = valid(text.as_bytes()) && valid(clean::clean(text, &hits, Tier::Review).as_bytes());
        if !ok {
            for h in &mut hits {
                h.clean = CleanKind::None;
            }
        }
    }
    f.hits = hits;
}

pub fn scan(ctx: &ScanCtx, sel: &Selection, cat: &Catalog) -> Result<Vec<Found>> {
    let pats = selected_patterns(sel, cat);
    if pats.is_empty() || sel.sources.is_empty() {
        return Ok(Vec::new());
    }
        // Overlaps are resolved only among the chosen patterns: an unchecked pattern can no longer hide a checked one.
    let sub = Catalog { patterns: pats.iter().map(|p| (*p).clone()).collect() };
    let p = ctx.db_creds()?.table_prefix;
    let stores = store_langs(ctx)?;
    let mut found = Vec::new();
    let mut blog: Option<Option<String>> = None;
    let (mut kp, mut kc): (Option<&str>, Option<&str>) = (None, None);
    for source in ALL.into_iter().filter(|s| sel.sources.contains(s)) {
        if !eav_codes(source).is_empty() {
            let slot = if is_category(source) { &mut kc } else { &mut kp };
            let k = match *slot {
                Some(k) => k,
                None => *slot.insert(key_col(ctx, &p, source)?),
            };
            let Some(pf) = prefilter_sql("v.value", &pats)? else { continue };
            for ty in ["text", "varchar"] {
                let tsv = ctx.sql(&eav_select(&p, source, ty, k, &pf))?;
                found.extend(parse_eav_rows(&tsv, source, &format!("{p}{}_{ty}", etable(source)), &stores)?);
            }
        } else {
            let b = match &blog {
                Some(b) => b.clone(),
                None => blog.insert(blog_table(ctx, &p)?).clone(),
            };
            let Some(d) = plain_def(&p, source, b.as_deref()) else { continue };
            let Some(q) = plain_select(&d, &pats)? else { continue };
            found.extend(parse_plain_rows(&ctx.sql(&q)?, source, &d.table, d.key, &stores)?);
        }
    }
    found.retain(|f| sel.store.is_none_or(|s| f.store_id == s));
    for f in &mut found {
        analyze(f, &sub);
    }
    found.retain(|f| !f.hits.is_empty());
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat() -> Catalog {
        crate::aitext::patterns::load_from(include_str!("../../assets/ai-patterns.toml"), None).unwrap()
    }

    fn stores() -> Stores {
        parse_store_langs("1\t1\t44656661756C74\n6\t2\t524F\n", "default\t0\t656E5F4742\nstores\t6\t726F5F524F\n").unwrap()
    }

    #[test]
    fn parse_eav_rows_decodes_utf8_and_fields() {
        let val = "Descriere ăîșț <p>x</p>";
        let tsv = format!(
            "77\t6\t4331\t{}\tdescription\t{}\t0123456789ABCDEF0123456789abcdef\n\n",
            hex_encode(b"5945763009172"),
            hex_encode(val.as_bytes())
        );
        let f = parse_eav_rows(&tsv, Source::ProductDescription, "catalog_product_entity_text", &stores()).unwrap();
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!(f.value, val.as_bytes());
        assert_eq!(f.element, "#4331 · 5945763009172");
        assert_eq!((f.entity_id, f.store_id, f.lang.as_str()), (4331, 6, "ro"));
        assert_eq!(f.store_label, "RO");
        assert_eq!(f.cell, CellRef { table: "catalog_product_entity_text".into(), key_col: "value_id".into(), key: 77, col: "value".into() });
        assert_eq!(f.md5, "0123456789abcdef0123456789abcdef");
        assert_eq!(f.cache_tags, vec!["cat_p_4331".to_string()]);
                // broken row -> error, not a value silently ignored
        assert!(parse_eav_rows("1\t2\t3\n", Source::ProductMeta, "t", &stores()).is_err());
    }

    #[test]
    fn parse_plain_rows_picks_lowest_nonzero_store_and_tags() {
        let h = |s: &str| hex_encode(s.as_bytes());
        let tsv = format!("content\t5\t5\t{}\t{}\t{}\tabc\t\n", h("0"), h("footer"), h("<p>x</p>"));
        let f = parse_plain_rows(&tsv, Source::CmsBlock, "cms_block", "block_id", &stores()).unwrap();
        assert_eq!(f[0].element, "#5 · footer");
        assert_eq!(f[0].store_id, 0);
        assert_eq!(f[0].store_label, "Implicit");
        assert_eq!(f[0].cache_tags, vec!["cms_b_5".to_string(), "cms_b_footer".to_string()]);
        assert_eq!(f[0].cell.col, "content");
        let tsv = format!("widget_parameters\t3\t3\t{}\t{}\t{}\tabc\t\n", h("0,6,2"), h("Titlu"), h("{}"));
        let f = parse_plain_rows(&tsv, Source::Widget, "widget_instance", "instance_id", &stores()).unwrap();
        assert_eq!(f[0].store_id, 2);
        assert_eq!(f[0].store_label, "#2");
                // Magento 2.4.6 has no cache tag for widgets (it only invalidates the cache types)
        assert!(f[0].cache_tags.is_empty());
                // the review: the review blocks + its product's page; without a product, only the blocks
        let tsv = format!("detail\t9\t4\t{}\t\t{}\tabc\t77\ntitle\t9\t4\t{}\t\t{}\tabc\t\n", h("1"), h("x"), h("1"), h("y"));
        let f = parse_plain_rows(&tsv, Source::Review, "review_detail", "detail_id", &stores()).unwrap();
        assert_eq!(f[0].cache_tags, vec!["review_block".to_string(), "cat_p_77".to_string()]);
        assert_eq!(f[1].cache_tags, vec!["review_block".to_string()]);
        assert!(f.iter().flat_map(|f| &f.cache_tags).all(|t| crate::phphelper::valid_tag(t)));
                // a product that is not a number = broken row
        let tsv = format!("detail\t9\t4\t\t\t{}\tabc\t7x\n", h("x"));
        assert!(parse_plain_rows(&tsv, Source::Review, "review_detail", "detail_id", &stores()).is_err());
    }

    fn first_pattern(c: &Catalog, pf: &[&[u8]]) -> Pattern {
        let p = &c.patterns[0];
        Pattern {
            id: p.id.clone(),
            provider: p.provider.clone(),
            tier: p.tier,
            regex: p.regex.clone(),
            clean: p.clean,
            prefilter: pf.iter().map(|b| b.to_vec()).collect(),
            only_langs: vec![],
            except_langs: vec![],
            label_ro: String::new(),
            label_en: String::new(),
        }
    }

    #[test]
    fn prefilter_sql_from_selected_patterns() {
        let c = cat();
        let p = first_pattern(&c, &[b"OAIcite", b"a%b_c\\d'e", &[0xEE, 0x88]]);
        let sql = prefilter_sql("v.value", &[&p]).unwrap().unwrap();
        assert!(sql.contains("LOWER(v.value) LIKE '%oaicite%'"), "{sql}");
        assert!(sql.contains(r"LIKE '%a\%b\_c\\\\d''e%'"), "{sql}");
        assert!(sql.contains("CAST(v.value AS BINARY) LIKE CONCAT('%', UNHEX('EE88'), '%')"), "{sql}");
        assert_eq!(sql.matches(" OR ").count(), 2);
        assert_eq!(prefilter_sql("v.value", &[]).unwrap(), None);
                // only the checked patterns
        let sel = Selection { sources: HashSet::new(), store: None, tiers: [Tier::Sure].into(), include_info: true };
        assert!(selected_patterns(&sel, &c).iter().all(|p| p.tier == Tier::Sure));
        let sel = Selection { tiers: [Tier::Sure, Tier::Info].into(), include_info: false, ..sel };
        assert!(selected_patterns(&sel, &c).iter().all(|p| p.tier == Tier::Sure));
    }

    #[test]
    fn null_store_and_label_do_not_abort_parsing() {
        let tsv = format!("detail\t9\t9\t\t\t{}\tabc\t\ntitle\t9\t9\tNULL\tNULL\t{}\tabc\tNULL\n", hex_encode(b"x"), hex_encode(b"y"));
        let f = parse_plain_rows(&tsv, Source::Review, "review_detail", "detail_id", &stores()).unwrap();
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.store_id == 0 && f.element == "#9"));
    }

    #[test]
    fn review_only_selection_keeps_hit_overlapping_unselected_sure_marker() {
        let c = cat();
        let sel = Selection { sources: HashSet::new(), store: None, tiers: [Tier::Review].into(), include_info: false };
        let sub = Catalog { patterns: selected_patterns(&sel, &c).into_iter().cloned().collect() };
        let mut f = Found {
            source: Source::ProductDescription,
            cell: CellRef { table: "t".into(), key_col: "value_id".into(), key: 1, col: "value".into() },
            element: String::new(),
            entity_id: 1,
            store_id: 0,
            store_label: String::new(),
            lang: "en".into(),
            value: b"**text :contentReference[oaicite:0]{index=0}**".to_vec(),
            md5: String::new(),
            hits: vec![],
            cache_tags: vec![],
        };
        analyze(&mut f, &sub);
        assert!(f.hits.iter().any(|h| h.pattern_id == "markdown-bold"), "{:?}", f.hits);
        assert!(f.hits.iter().all(|h| h.tier == Tier::Review));
    }

    #[test]
    fn magefan_blog_uses_its_columns_and_store_table() {
        let d = plain_def("pre_", Source::BlogPost, Some("pre_magefan_blog_post")).unwrap();
        assert!(d.cols.contains(&"short_content") && d.store.contains("`pre_magefan_blog_post_store`"));
        let d = plain_def("pre_", Source::BlogPost, Some("pre_smcstylus_blog_post")).unwrap();
        assert!(d.cols.contains(&"post_content"));
    }

    #[test]
    fn store_locale_inherits_website_then_default() {
                // store 5: no row of its own, website 2 has fr_FR; store 0 -> default en_US
        let m = parse_store_langs(
            "1\t1\t4531\n5\t2\t4742\n9\t3\t5858\n",
            &format!("default\t0\t{}\nwebsites\t2\t{}\n", hex_encode(b"en_US"), hex_encode(b"fr_FR")),
        )
        .unwrap();
        assert_eq!(m[&0].1, "en");
        assert_eq!(m[&1].1, "en");
        assert_eq!(m[&5].1, "fr");
        assert_eq!(m[&5].0, "GB");
        assert_eq!(m[&9].1, "en");
    }

    #[test]
    fn widget_hits_are_report_only_unless_json_stays_valid() {
        let c = cat();
        let sel = Selection { sources: HashSet::new(), store: None, tiers: [Tier::Sure].into(), include_info: false };
        let c = Catalog { patterns: selected_patterns(&sel, &c).into_iter().cloned().collect() };
        let mk = |v: &str| Found {
            source: Source::Widget,
            cell: CellRef { table: "w".into(), key_col: "instance_id".into(), key: 1, col: "widget_parameters".into() },
            element: String::new(),
            entity_id: 1,
            store_id: 0,
            store_label: String::new(),
            lang: "en".into(),
            value: v.as_bytes().to_vec(),
            md5: String::new(),
            hits: vec![],
            cache_tags: vec![],
        };
        let mut ok = mk(r#"{"a":"Text :contentReference[oaicite:0]{index=0} fin"}"#);
        analyze(&mut ok, &c);
        assert!(!ok.hits.is_empty() && ok.hits.iter().all(|h| h.clean != CleanKind::None), "{:?}", ok.hits);
        let mut bad = mk(r#"a:1:{s:1:"a";s:20:":contentReference[oaicite:0]{index=0}";}"#);
        analyze(&mut bad, &c);
        assert!(!bad.hits.is_empty() && bad.hits.iter().all(|h| h.clean == CleanKind::None));
    }

}
