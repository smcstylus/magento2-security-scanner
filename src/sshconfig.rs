// SMCstylus M2 Scaner – SSH config parser.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Minimal parser for `~/.ssh/config`, just enough to populate the "pick the
//! SSH host" dropdown in settings.
//!
//! Deliberately does NOT reproduce ssh's full resolution: `Include` is
//! ignored (it would need glob + recursion), `Match` blocks are skipped, and
//! default values from templates (`Host *`) are not merged into the
//! concrete hosts. No need: the connection goes through the system `ssh` binary, which
//! applies all the rules itself — here we only want the list of aliases and what
//! we show next to them.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct SshHost {
    pub alias: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
}

/// `~/.ssh/config`, if a home directory exists.
pub fn default_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("config"))
}

/// The hosts from `~/.ssh/config`; empty list if the file is missing or can't
/// be read — for a dropdown it's not an error, we just have no suggestions.
pub fn list_hosts() -> Vec<SshHost> {
    default_config_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| parse(&text))
        .unwrap_or_default()
}

/// One `SshHost` per concrete alias in each `Host` block; aliases with
/// `*`/`?` (patterns) or `!` (negations) are skipped. Keys are
/// case-insensitive, in the form `Key value` or `Key=value`; the first
/// occurrence of a key in a block wins, as in ssh. `~` in `IdentityFile` is
/// expanded to home.
pub fn parse(text: &str) -> Vec<SshHost> {
    parse_with_home(text, dirs::home_dir().as_deref())
}

/// `home` is injectable so tests don't depend on the machine.
fn parse_with_home(text: &str, home: Option<&Path>) -> Vec<SshHost> {
    let mut hosts: Vec<SshHost> = Vec::new();
        // The current block's aliases are always the last ones added: `hosts[block..]`.
        // After `Match` (or before the first `Host`) the slice is empty, so the values
        // there are ignored by themselves.
    let mut block = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = split_kv(line);
        let args = tokens(value);
        let Some(first) = args.first() else { continue };
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                block = hosts.len();
                for alias in args.iter().filter(|a| !a.contains(['*', '?']) && !a.starts_with('!')) {
                    hosts.push(SshHost {
                        alias: alias.clone(),
                        hostname: None,
                        user: None,
                        port: None,
                        identity_file: None,
                    });
                }
            }
            "match" => block = hosts.len(),
            "hostname" => {
                for h in &mut hosts[block..] {
                    h.hostname.get_or_insert_with(|| first.clone());
                }
            }
            "user" => {
                for h in &mut hosts[block..] {
                    h.user.get_or_insert_with(|| first.clone());
                }
            }
            "port" => {
                if let Ok(p) = first.parse() {
                    for h in &mut hosts[block..] {
                        h.port.get_or_insert(p);
                    }
                }
            }
            "identityfile" => {
                let path = expand_home(first, home);
                for h in &mut hosts[block..] {
                    h.identity_file.get_or_insert_with(|| path.clone());
                }
            }
            _ => {}
        }
    }
    hosts
}

/// The dropdown label: `alias  —  user@hostname:port`. Missing parts are
/// omitted (without `HostName`, ssh uses the alias, so we show that), the port
/// only if it differs from 22; when there is nothing to show only the alias remains.
pub fn describe(h: &SshHost) -> String {
    let port = h.port.filter(|&p| p != 22);
    if h.user.is_none() && h.hostname.is_none() && port.is_none() {
        return h.alias.clone();
    }
    let mut target = String::new();
    if let Some(u) = &h.user {
        target.push_str(u);
        target.push('@');
    }
    target.push_str(h.hostname.as_deref().unwrap_or(&h.alias));
    if let Some(p) = port {
        target.push_str(&format!(":{p}"));
    }
    format!("{}  —  {target}", h.alias)
}

/// `Key value` or `Key=value`, with any spaces around the `=`.
fn split_kv(line: &str) -> (&str, &str) {
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let value = line[end..].trim_start();
    (&line[..end], value.strip_prefix('=').unwrap_or(value).trim_start())
}

/// Splits the value into arguments like OpenSSH's `argv_split`: quotes
/// (`"` or `'`) group, `\` escapes quote/backslash/space, and `#` at the
/// start of an argument cuts the rest of the line (comment).
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut tok = String::new();
        let mut quote = None;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some(e @ ('"' | '\'' | '\\')) => tok.push(e),
                    Some(' ') if quote.is_none() => tok.push(' '),
                    Some(e) => {
                        tok.push('\\');
                        tok.push(e);
                    }
                    None => tok.push('\\'),
                },
                '"' | '\'' if quote.is_none() => quote = Some(c),
                _ if quote == Some(c) => quote = None,
                _ if quote.is_none() && c.is_whitespace() => break,
                _ => tok.push(c),
            }
        }
        out.push(tok);
    }
    out
}

/// `~` and `~/...` → home; `~other_user/...` and the `%d`/`%h` tokens stay
/// untouched (ssh resolves them itself at connect time).
fn expand_home(path: &str, home: Option<&Path>) -> String {
    match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy())
        }
        _ => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Vec<SshHost> {
        parse_with_home(text, Some(Path::new("/home/test")))
    }

    fn host(alias: &str) -> SshHost {
        SshHost {
            alias: alias.into(),
            hostname: None,
            user: None,
            port: None,
            identity_file: None,
        }
    }

    #[test]
    fn bloc_simplu() {
        let hosts = p("Host prod\n  HostName 10.0.0.1\n  User deploy\n  Port 2222\n  IdentityFile /keys/prod\n");
        assert_eq!(
            hosts,
            vec![SshHost {
                alias: "prod".into(),
                hostname: Some("10.0.0.1".into()),
                user: Some("deploy".into()),
                port: Some(2222),
                identity_file: Some("/keys/prod".into()),
            }]
        );
    }

    #[test]
    fn aliasuri_multiple_si_blocuri_separate() {
        let hosts = p("Host a b\n  User x\nHost c\n  User y\n");
        let aliases: Vec<_> = hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(aliases, ["a", "b", "c"]);
        assert_eq!(hosts[0].user.as_deref(), Some("x"));
        assert_eq!(hosts[1].user.as_deref(), Some("x"));
        assert_eq!(hosts[2].user.as_deref(), Some("y"));
    }

    #[test]
    fn wildcard_sarit() {
        let hosts = p("Host *\n  User global\nHost web-? !web-3 real\n  User w\n");
        assert_eq!(hosts, vec![SshHost { user: Some("w".into()), ..host("real") }]);
    }

    #[test]
    fn forma_key_egal_value() {
        let hosts = p("Host=eq\nHostName=h.example\nUser = u\nPort= 2200\n");
        assert_eq!(hosts[0].alias, "eq");
        assert_eq!(hosts[0].hostname.as_deref(), Some("h.example"));
        assert_eq!(hosts[0].user.as_deref(), Some("u"));
        assert_eq!(hosts[0].port, Some(2200));
    }

    #[test]
    fn comentarii_si_linii_goale() {
        let hosts = p("# antet\n\nHost c\n   # indentat\n  HostName h # coada\n  User \"nume cu#diez\"\n");
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].hostname.as_deref(), Some("h"));
        assert_eq!(hosts[0].user.as_deref(), Some("nume cu#diez"));
    }

    #[test]
    fn tilda_expandata() {
        let hosts = p("Host t\n  IdentityFile ~/.ssh/id_t\nHost u\n  IdentityFile ~\nHost v\n  IdentityFile ~alt/k\n");
        assert_eq!(hosts[0].identity_file.as_deref(), Some("/home/test/.ssh/id_t"));
        assert_eq!(hosts[1].identity_file.as_deref(), Some("/home/test"));
        assert_eq!(hosts[2].identity_file.as_deref(), Some("~alt/k"));
    }

    #[test]
    fn match_ignorat() {
        let hosts = p("Host m\n  User a\nMatch host m\n  User b\n  Port 9\nHost n\n  User c\n");
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].user.as_deref(), Some("a"));
        assert_eq!(hosts[0].port, None);
        assert_eq!(hosts[1].user.as_deref(), Some("c"));
    }

    #[test]
    fn prima_aparitie_castiga_si_port_invalid_ignorat() {
        let hosts = p("Host f\n  User first\n  User second\n  Port abc\n  Port 70000\n  Port 22\n");
        assert_eq!(hosts[0].user.as_deref(), Some("first"));
        assert_eq!(hosts[0].port, Some(22));
    }

    #[test]
    fn chei_case_insensitive_si_ghilimele() {
        let hosts = p("host q\n  HOSTNAME \"my host\"\n  identityfile '~/my keys/id'\n");
        assert_eq!(hosts[0].hostname.as_deref(), Some("my host"));
        assert_eq!(hosts[0].identity_file.as_deref(), Some("/home/test/my keys/id"));
    }

    #[test]
    fn describe_cu_si_fara_port() {
        let mut h = host("prod");
        assert_eq!(describe(&h), "prod");
        h.user = Some("deploy".into());
        h.hostname = Some("10.0.0.1".into());
        h.port = Some(22);
        assert_eq!(describe(&h), "prod  —  deploy@10.0.0.1");
        h.port = Some(2222);
        assert_eq!(describe(&h), "prod  —  deploy@10.0.0.1:2222");
        h.user = None;
        h.hostname = None;
        assert_eq!(describe(&h), "prod  —  prod:2222");
    }
}
