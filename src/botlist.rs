// SMCstylus M2 Scaner – bot e-mail list.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The app's own list of bot e-mails (besides those detected automatically, e.g.
//! the .invalid domains). Kept locally, common to all sites, and
//! goes into the modules' SQL through the `{{bot_emails}}` variable.

use anyhow::{bail, Result};
use std::path::PathBuf;

fn path() -> PathBuf {
    crate::config::data_dir().join("bot-emails.json")
}

/// Stored form: no spaces, lowercase; `None` if it isn't an e-mail.
/// The character set is strict (no quotes or backslash), so the value
/// can go straight between apostrophes in SQL.
pub fn normalize(email: &str) -> Option<String> {
    let e = email.trim().to_ascii_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = e.len() <= 254
        && !local.is_empty()
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    ok.then_some(e)
}

pub fn load() -> Vec<String> {
    let list: Vec<String> = std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    list.iter().filter_map(|e| normalize(e)).collect()
}

pub fn save(list: &[String]) -> Result<()> {
    let s = serde_json::to_string_pretty(list)?;
        // 600: e-mails, personal data
    crate::report::private_write_atomic(&path(), s.as_bytes())?;
    Ok(())
}

/// Adds an e-mail; `false` if it was already in the list.
pub fn add(email: &str) -> Result<bool> {
    let Some(e) = normalize(email) else {
        bail!("{}: {email}", crate::i18n::tr("invalid e-mail"));
    };
    let mut list = load();
    if list.contains(&e) {
        return Ok(false);
    }
    list.push(e);
    list.sort();
    save(&list)?;
    Ok(true)
}

pub fn remove(email: &str) -> Result<()> {
    let mut list = load();
    list.retain(|e| e != email);
    save(&list)
}

/// The list as `'a@b.c','d@e.f'` for `IN (…)`; empty → `NULL` (matches
/// nothing — `IN ('')` would catch carts without an e-mail).
pub fn sql_list(list: &[String]) -> String {
    let v: Vec<String> = list.iter().filter_map(|e| normalize(e)).map(|e| format!("'{e}'")).collect();
    if v.is_empty() {
        "NULL".into()
    } else {
        v.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_emails_reach_sql() {
        assert_eq!(normalize(" Bot+1@Spam.example "), Some("bot+1@spam.example".into()));
        for bad in ["-", "a@b", "x'@y.z", "a@b.c' OR 1=1 --", "a\\@b.c", "@b.c", "a@.c", "a b@c.d"] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
        assert_eq!(sql_list(&[]), "NULL");
        assert_eq!(sql_list(&["a@b.c".into(), "x'@y.z".into()]), "'a@b.c'");
    }
}


