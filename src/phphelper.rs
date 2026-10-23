// SMCstylus M2 Scaner – temporary PHP helper.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Temporary PHP helper on the server: the script `assets/php/smc_helper.php` is written
//! to a temporary file, run in the Magento root and deleted at the end.
//! Always runs on `host` (PHP/Magento), never on `sql_host`.


use crate::config::SiteProfile;
use crate::scan::shell_single_quote;
use crate::ssh::Ssh;
use anyhow::{anyhow, bail, Result};
use serde_json::Value;

const PHP: &str = include_str!("../assets/php/smc_helper.php");
const MARKER: &str = "SMCJSON\t";

/// Standard Base64, with padding (we have no dedicated crate).
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

/// Accepted cache tag: `^[a-z_]{1,20}_[0-9A-Za-z_\-]{1,100}$`.
pub fn valid_tag(t: &str) -> bool {
        // We look for any "_" that splits the tag into a prefix [a-z_]{1,20} and a suffix.
    t.bytes().enumerate().filter(|&(_, b)| b == b'_').any(|(k, _)| {
        let (p, s) = (&t.as_bytes()[..k], &t.as_bytes()[k + 1..]);
        (1..=20).contains(&p.len())
            && p.iter().all(|b| b.is_ascii_lowercase() || *b == b'_')
            && (1..=100).contains(&s.len())
            && s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    })
}

fn script(site: &SiteProfile, cmd: &str, args_b64: &str) -> String {
    format!(
        "cd {root} || exit 3\nf=$(mktemp /tmp/smc_helper.XXXXXX.php) || exit 4\ntrap 'rm -f \"$f\"' EXIT\ncat > \"$f\" <<'SMC_PHP_EOF'\n{PHP}\nSMC_PHP_EOF\n{php} \"$f\" {cmd} {args_b64} 2>&1\n",
        root = shell_single_quote(&site.magento_root),
        php = shell_single_quote(&site.php_bin),
    )
}

fn parse(stdout: &str) -> Result<Value> {
    let Some(line) = stdout.lines().find_map(|l| l.strip_prefix(MARKER)) else {
        bail!("{}", stdout.chars().take(400).collect::<String>());
    };
    let v: Value = serde_json::from_str(line)?;
    if v["ok"] == Value::Bool(true) {
        Ok(v["data"].clone())
    } else {
        Err(anyhow!("{}", v["error"].as_str().unwrap_or("unknown error")))
    }
}

/// Pure validation, before any network access.
pub(crate) fn validate(cmd: &str, args: &Value) -> Result<()> {
    if cmd.is_empty() || !cmd.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_') {
        bail!("invalid command");
    }
    if cmd == "cache.clean_tags" {
        let ok = args["tags"].as_array().is_some_and(|a| a.iter().all(|t| t.as_str().is_some_and(valid_tag)));
        if !ok {
            bail!("invalid cache tag");
        }
    }
        // integer in range (JSON number, not text)
    let int = |v: &Value, lo: u64, hi: u64| v.as_u64().is_some_and(|n| (lo..=hi).contains(&n));
    let ids = |v: &Value| v.as_array().is_some_and(|a| (1..=5000).contains(&a.len()) && a.iter().all(|x| int(x, 1, u64::MAX)));
    let text = |v: &Value, max_chars: usize, max_bytes: usize| {
        v.as_str().is_some_and(|s| !s.trim().is_empty() && s.len() <= max_bytes && s.chars().count() <= max_chars)
    };
    let ok = match cmd {
        "review.set_status" => ids(&args["ids"]) && int(&args["status"], 1, 3),
        "review.delete" => ids(&args["ids"]),
        "review.aggregate" => ids(&args["product_ids"]),
        "review.save" => {
            int(&args["id"], 1, u64::MAX)
                && int(&args["status"], 1, 3)
                                // the review_detail column limits
                && text(&args["title"], 255, 1020)
                && text(&args["nickname"], 128, 512)
                && text(&args["detail"], 65_535, 65_535)
                && args["stores"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(|s| int(s, 0, 65_535)))
                && args["ratings"].as_array().is_some_and(|a| {
                    a.iter().all(|r| r.as_array().is_some_and(|p| p.len() == 2 && int(&p[0], 1, 65_535) && int(&p[1], 1, 5)))
                })
                                // the base64 argument stays under the limit of one argument (128 KiB)
                && args.to_string().len() <= 96_000
        }
        _ => true,
    };
    if !ok {
        bail!("invalid arguments for {cmd}");
    }
    Ok(())
}

pub fn call(site: &SiteProfile, cmd: &str, args: &Value, timeout_secs: u64) -> Result<Value> {
    validate(cmd, args)?;
    let out = Ssh::from_profile(site).run_script(&script(site, cmd, &b64(args.to_string().as_bytes())), timeout_secs)?;
    parse(&out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn site() -> SiteProfile {
        SiteProfile { name: "t".into(), host: "h".into(), port: None, identity_file: None, magento_root: "/r".into(), php_bin: "php".into(), domlogs: None, sql_host: None }
    }

    #[test]
    fn script_has_no_unescaped_terminator() {
        assert!(!PHP.lines().any(|l| l.trim_end() == "SMC_PHP_EOF"));
        let s = script(&site(), "ping", "e30=");
        assert_eq!(s.lines().filter(|l| *l == "SMC_PHP_EOF").count(), 1);
    }

    #[test]
    fn args_are_base64_only() {
        let a = b64(json!({"tags": ["cat_p_1", "ü~?>"]}).to_string().as_bytes());
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)));
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
        assert_eq!(b64(b"Man"), "TWFu");
    }

    #[test]
    fn parse_marker_line() {
        let ok = parse("Warning: x\nSMCJSON\t{\"ok\":true,\"data\":{\"cleaned\":2}}\n").unwrap();
        assert_eq!(ok, json!({"cleaned": 2}));
        let e = parse("SMCJSON\t{\"ok\":false,\"error\":\"boom\"}").unwrap_err();
        assert!(e.to_string().contains("boom"));
        let long = "x".repeat(900);
        assert_eq!(parse(&long).unwrap_err().to_string().len(), 400);
    }

    #[test]
    fn rejects_bad_tags() {
        for t in ["", "cat", "Cat_p_1", "cat_p 1", "cat_p;1", "cat_", "_x", "cat_p_1\n"] {
            assert!(!valid_tag(t), "{t:?}");
            assert!(validate("cache.clean_tags", &json!({"tags": [t]})).is_err());
        }
        assert!(valid_tag("cat_p_4327") && valid_tag("cat_p_a-B_9"));
        assert!(validate("cache.clean_tags", &json!({"tags": ["cat_p_4327", "cms_b_x-1"]})).is_ok());
        assert!(validate("cache.clean_tags", &json!({})).is_err());
        assert!(validate("cache.clean_tags", &json!({"tags": [5]})).is_err());
        assert!(validate("ping", &json!({})).is_ok());
        for c in ["x;rm", "", "a b", "a$(x)"] {
            assert!(validate(c, &json!({})).is_err(), "{c:?}");
        }
    }



}
