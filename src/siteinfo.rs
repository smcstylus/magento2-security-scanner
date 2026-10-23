// SMCstylus M2 Scaner – active site card.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The active site card in the sidebar: the server, the versions and the addresses
//! (store, admin), read over a single SSH connection + one SQL query.

use crate::config::SiteProfile;
use crate::scan::{shell_single_quote, ScanCtx};
use crate::ssh::Ssh;
use anyhow::Result;

#[derive(Clone, Debug, Default)]
pub struct SiteInfo {
    pub hostname: String,
    pub ips: String,
    pub os: String,
    pub php: String,
    pub mysql: String,
    pub magento: String,
    pub mode: String,
    pub disk: String,
    pub base_url: String,
    pub admin_url: String,
}

pub fn fetch(site: &SiteProfile) -> Result<SiteInfo> {
    let root = shell_single_quote(&site.magento_root);
    let php = shell_single_quote(&site.php_bin);
    let script = format!(
        r#"cd {root} 2>/dev/null || exit 3
echo "HOST=$(hostname -f 2>/dev/null || hostname)"
echo "IPS=$(hostname -I 2>/dev/null | xargs)"
echo "OS=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
echo "DISK=$(df -h . 2>/dev/null | awk 'NR==2 {{print $4 " / " $2}}')"
{php} -r '
$e = @include "app/etc/env.php";
echo "PHP=", PHP_VERSION, "\n";
echo "FRONT=", is_array($e) ? ($e["backend"]["frontName"] ?? "") : "", "\n";
echo "MODE=", is_array($e) ? ($e["MAGE_MODE"] ?? "default") : "", "\n";
$c = @json_decode(@file_get_contents("vendor/magento/magento2-base/composer.json"), true);
echo "MAGENTO=", $c["version"] ?? "", "\n";
' 2>/dev/null
"#
    );
    let out = Ssh::from_profile(site).run_script(&script, 40)?;
    if out.status == 3 {
        anyhow::bail!("{}: {}", crate::i18n::tr("Magento root does not exist"), site.magento_root);
    }
    if out.status != 0 && out.stdout.trim().is_empty() {
        anyhow::bail!("{}", out.stderr.trim());
    }
    let get = |k: &str| {
        out.stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let mut info = SiteInfo {
        hostname: get("HOST"),
        ips: get("IPS"),
        os: get("OS"),
        php: get("PHP"),
        magento: get("MAGENTO"),
        mode: get("MODE"),
        disk: get("DISK"),
        ..Default::default()
    };
    // MySQL version and store address from the database; if the database does not
    // respond, the card keeps what it read from files.
    let ctx = ScanCtx::new(site.clone());
    if let Ok(o) = ctx.sql(
        "SELECT CONCAT('MYSQL=', VERSION()) UNION ALL \
         SELECT CONCAT('BASE=', value) FROM {{prefix}}core_config_data WHERE path = 'web/secure/base_url' AND scope = 'default'"
            .replace("{{prefix}}", &ctx.db_creds().map(|c| c.table_prefix).unwrap_or_default())
            .as_str(),
    ) {
        for l in o.lines() {
            if let Some(v) = l.strip_prefix("MYSQL=") {
                info.mysql = v.trim().to_string();
            } else if let Some(v) = l.strip_prefix("BASE=") {
                info.base_url = v.trim().to_string();
            }
        }
    }
    let front = get("FRONT");
    if !info.base_url.is_empty() && !front.is_empty() {
        info.admin_url = format!("{}/{}/", info.base_url.trim_end_matches('/'), front);
    }
    Ok(info)
}

/// The addresses in the site card come from the store database (`web/secure/base_url`): on a
/// compromised store they can be `file://`, `smb://`, `javascript:` or an "option" (`-x`).
/// Only `http(s)://<host>…` is opened in the browser, with no spaces or control characters.
pub fn safe_web_url(url: &str) -> Option<&str> {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &url[8..]
    } else if lower.starts_with("http://") {
        &url[7..]
    } else {
        return None;
    };
    let clean = !rest.is_empty() && !rest.starts_with('/') && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    clean.then_some(url)
}

#[cfg(test)]
mod tests {
    use super::safe_web_url;

    #[test]
    fn only_http_urls_open_in_the_browser() {
        for ok in ["https://shop.example/admin/", "http://shop.example/", "HTTPS://shop.example/x"] {
            assert_eq!(safe_web_url(ok), Some(ok), "{ok}");
        }
        for bad in [
            "file:///etc/passwd",
            "smb://x",
            "-x",
            "--help https://a",
            "javascript:alert(1)",
            "",
            "https://",
            "http:///etc/passwd",
            "https://a b",
            "https://a\nb",
            "ftp://shop.example/",
            "x.desktop",
        ] {
            assert_eq!(safe_web_url(bad), None, "{bad:?}");
        }
    }
}
