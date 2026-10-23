// SMCstylus M2 Scaner – cache management.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Cache Management: the same page as in the Magento admin — the cache types
//! with their status (enabled, disabled, invalidated) and the flush actions.

use crate::config::SiteProfile;
use crate::i18n::tr;
use crate::scan::shell_single_quote;
use crate::ssh::Ssh;
use anyhow::{bail, Result};

#[derive(Clone, Debug, Default)]
pub struct CacheType {
    pub id: String,
    pub label: String,
    pub description: String,
    pub tags: String,
    pub enabled: bool,
    pub invalidated: bool,
}

/// The cache types, read from Magento (TypeListInterface), with the
/// invalidated ones marked — exactly what System → Cache Management shows.
pub fn fetch(site: &SiteProfile) -> Result<Vec<CacheType>> {
    let script = format!(
        r#"cd {root} || exit 3
{php} -r '
require "app/bootstrap.php";
$om = \Magento\Framework\App\Bootstrap::create(BP, $_SERVER)->getObjectManager();
$tl = $om->get(\Magento\Framework\App\Cache\TypeListInterface::class);
$inv = array_keys($tl->getInvalidated());
$c = function ($s) {{ return str_replace(["\t", "\n", "\r"], " ", (string)$s); }};
foreach ($tl->getTypes() as $id => $t) {{
  echo "CT\t", $c($id), "\t", $c($t->getCacheType()), "\t", $c($t->getDescription()), "\t", $c($t->getTags()), "\t", (int)$t->getStatus(), "\t", in_array($id, $inv, true) ? 1 : 0, "\n";
}}
' 2>&1
"#,
        root = shell_single_quote(&site.magento_root),
        php = shell_single_quote(&site.php_bin),
    );
    let out = Ssh::from_profile(site).run_script(&script, 90)?;
    let types: Vec<CacheType> = out
        .stdout
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() == 7 && f[0] == "CT").then(|| CacheType {
                id: f[1].to_string(),
                label: f[2].to_string(),
                description: f[3].to_string(),
                tags: f[4].to_string(),
                enabled: f[5] == "1",
                invalidated: f[6] == "1",
            })
        })
        .collect();
    if types.is_empty() {
        bail!("{}: {}", tr("cannot read the cache types"), out.stdout.trim().chars().take(400).collect::<String>());
    }
    Ok(types)
}

/// Cache ids are simple identifiers (lowercase letters, digits, _).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn magento(site: &SiteProfile, args: &str) -> String {
    format!("cd {} && {} bin/magento {args}", shell_single_quote(&site.magento_root), shell_single_quote(&site.php_bin))
}

/// The commands of each action (run after confirmation, like the fixes).
pub fn commands(site: &SiteProfile, action: &str, ids: &[String]) -> Result<Vec<String>> {
    if ids.iter().any(|i| !valid_id(i)) {
        bail!("{}", tr("invalid cache type"));
    }
    let list = ids.join(" ");
    let root = shell_single_quote(&site.magento_root);
    Ok(match action {
        "enable" => vec![magento(site, &format!("cache:enable {list}"))],
        "disable" => vec![magento(site, &format!("cache:disable {list}"))],
        "refresh" => vec![magento(site, &format!("cache:clean {list}"))],
        "flush_magento" => vec![magento(site, "cache:clean")],
        "flush_storage" => vec![magento(site, "cache:flush")],
        "flush_images" => vec![format!("rm -rf {root}/pub/media/catalog/product/cache/* && echo ok")],
        "flush_jscss" => vec![format!("rm -rf {root}/pub/static/_cache/merged/* && echo ok")],
        "flush_static" => vec![format!(
            "cd {root} && find pub/static -mindepth 1 -maxdepth 1 ! -name .htaccess -exec rm -rf {{}} + && rm -rf var/view_preprocessed/* && echo ok"
        )],
        _ => bail!("{}: {action}", tr("unknown action")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_validated_and_commands_built() {
        let site = SiteProfile { name: "t".into(), host: "h".into(), port: None, identity_file: None, magento_root: "/r".into(), php_bin: "php".into(), domlogs: None, sql_host: None };
        assert!(commands(&site, "refresh", &["config".into(), "full_page".into()]).unwrap()[0].ends_with("cache:clean config full_page"));
        assert!(commands(&site, "enable", &["x;rm".into()]).is_err());
        assert!(commands(&site, "nope", &[]).is_err());
        assert!(commands(&site, "flush_storage", &[]).unwrap()[0].ends_with("cache:flush"));
    }
}
