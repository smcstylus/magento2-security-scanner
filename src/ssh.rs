// SMCstylus M2 Scaner – SSH transport.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! SSH transport: uses the system `ssh` binary (BatchMode), so it
//! reuses ~/.ssh/config, the agent and the existing keys.
//!
//! Every execution has a local timeout (thread + recv_timeout) and, for
//! scripts, a remote timeout (`timeout N bash -s`), so that a dead connection
//! doesn't block the app.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ExecOut {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

#[derive(Debug, Clone)]
pub struct Ssh {
    pub host: String,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
}

impl Ssh {
    pub fn from_profile(p: &crate::config::SiteProfile) -> Self {
        Self {
            host: p.host.clone(),
            port: p.port,
            identity_file: p.identity_file.clone(),
        }
    }

        /// `docker:[user@]container` runs the command with `docker exec`, without SSH.
    fn docker_target(&self) -> Option<(Option<&str>, &str)> {
        let rest = self.host.strip_prefix("docker:")?;
        Some(match rest.split_once('@') {
            Some((u, c)) => (Some(u), c),
            None => (None, rest),
        })
    }

        /// Builds the full command; `remote` is the command executed at the far end.
    fn build(&self, remote: &str) -> Command {
        if let Some((user, container)) = self.docker_target() {
            let mut c = Command::new("docker");
            c.arg("exec").arg("-i");
            if let Some(u) = user {
                c.arg("-u").arg(u);
            }
            c.arg(container).arg("bash").arg("-c").arg(remote);
            return c;
        }
        let mut c = self.command();
        c.arg(remote);
        c
    }

    fn command(&self) -> Command {
        let mut c = Command::new("ssh");
        c.arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=15")
            .arg("-o")
            .arg("ServerAliveInterval=10")
            .arg("-o")
            .arg("ServerAliveCountMax=3");
        if let Some(p) = self.port {
            c.arg("-p").arg(p.to_string());
        }
        if let Some(id) = &self.identity_file {
            if !id.is_empty() {
                c.arg("-i").arg(id);
            }
        }
        c.arg(&self.host);
        c
    }

        /// Runs a bash script on the remote's stdin. Timeout applied both remote
        /// and local (local = remote + 30s, for connections that die silently).
    pub fn run_script(&self, script: &str, timeout_secs: u64) -> Result<ExecOut> {
        let cmd = self.build(&format!("timeout {timeout_secs} bash -s"));
        self.spawn_with_stdin(cmd, script, timeout_secs + 30)
    }

        /// A single command, without stdin.
    pub fn exec(&self, remote_cmd: &str, timeout_secs: u64) -> Result<ExecOut> {
                // We still go through bash -s to avoid a second level of quoting.
        self.run_script(remote_cmd, timeout_secs)
    }

    fn spawn_with_stdin(
        &self,
        mut cmd: Command,
        stdin_data: &str,
        local_timeout_secs: u64,
    ) -> Result<ExecOut> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().context(crate::i18n::tr("cannot start ssh/docker (are they installed?)"))?;

        let mut stdin = child.stdin.take().unwrap();
        let data = stdin_data.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(data.as_bytes());
                        // drop closes the pipe → EOF for bash -s
        });

        let mut stdout_pipe = child.stdout.take().unwrap();
        let mut stderr_pipe = child.stderr.take().unwrap();
        let out_h = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stdout_pipe.read_to_string(&mut s);
            s
        });
        let err_h = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr_pipe.read_to_string(&mut s);
            s
        });

        let (tx, rx) = mpsc::channel();
        let wait_h = std::thread::spawn(move || {
            let status = child.wait();
            let _ = tx.send(());
            (status, child)
        });
                // ponytail: wait with timeout through a channel; kill on expiry.
        if rx.recv_timeout(Duration::from_secs(local_timeout_secs)).is_err() {
                        // We no longer have the handle (it's in the thread); killing by name is risky,
                        // so we only report — the ssh process dies on its own at ServerAlive.
            bail!("{} ({local_timeout_secs}s) {} {}", crate::i18n::tr("local timeout"), crate::i18n::tr("on the ssh connection to"), self.host);
        }
        let (status, _child) = wait_h.join().expect("wait thread");
        let status = status.context(crate::i18n::tr("error while waiting for ssh"))?;
        Ok(ExecOut {
            stdout: out_h.join().unwrap_or_default(),
            stderr: err_h.join().unwrap_or_default(),
            status: status.code().unwrap_or(-1),
        })
    }
}

/// Allows only read commands in the AI's tools.
///
/// The allowlist contains ONLY programs that cannot launch other code. Interpreters
/// and launchers (`php`, `awk`, `sed`, `xargs`, `mysql`, `composer`) are
/// excluded deliberately: the command name says nothing about what it executes
/// further — `php -r 'system(...)'` and `awk 'BEGIN{system(...)}'` are complete
/// shells under another name. For anything beyond reading there is `propose_fix`,
/// which goes through human approval.
pub fn assert_read_only(cmd: &str) -> Result<()> {
    const ALLOWED: &[&str] = &[
        "ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "zgrep", "zcat", "find", "stat",
        "wc", "file", "du", "df", "md5sum", "sha256sum", "sort", "uniq", "cut", "tr", "date",
        "hostname", "id", "uname", "last", "lastlog", "getent", "readlink", "basename",
        "dirname", "test", "echo", "printf", "true", "false",
    ];
        /// `find` predicates that execute programs or write to disk.
    const FIND_FORBIDDEN: &[&str] = &[
        "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprint0",
        "-fprintf",
    ];

    if cmd.contains('>') || cmd.contains('<') || cmd.contains("$(") || cmd.contains('`') {
        bail!("{}", crate::i18n::tr("the command contains a redirection or substitution — not allowed in read-only mode"));
    }
    for part in cmd.split(['|', ';', '&', '\n']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let head = part.split_whitespace().next().unwrap_or("");
                // An explicit path could point to a binary planted by an attacker that
                // carries a name from the list; we accept only programs from PATH.
        if head.contains('/') {
            bail!("{} ({head})", crate::i18n::tr("use the command name, without a path"));
        }
        if !ALLOWED.contains(&head) {
            bail!("{} «{head}» {}", crate::i18n::tr("the command"), crate::i18n::tr("is not on the read-only list"));
        }
        if head == "find" {
            for tok in part.split_whitespace() {
                if FIND_FORBIDDEN.contains(&tok) {
                    bail!("«find {tok}» {}", crate::i18n::tr("runs programs or writes to disk — not allowed"));
                }
            }
        }
    }
    Ok(())
}

/// The AI tool's SQL: a single statement, strictly read-only.
pub fn assert_select_only(sql: &str) -> Result<()> {
        // The mysql client executes multiple statements separated by «;», so
        // checking the first word is not enough: «SELECT 1; DROP TABLE x»
        // would pass. We accept at most one trailing semicolon.
    if sql.trim().trim_end_matches(';').contains(';') {
        bail!("{}", crate::i18n::tr("db_query accepts a single statement (no «;» in the middle)"));
    }
    let upper = sql.to_uppercase();
    for forbidden in ["INTO OUTFILE", "INTO DUMPFILE"] {
        if upper.contains(forbidden) {
            bail!("«{forbidden}» {}", crate::i18n::tr("writes files on the server — not allowed"));
        }
    }
    let first = sql.split_whitespace().next().unwrap_or("").to_uppercase();
    match first.as_str() {
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" => Ok(()),
        _ => bail!("{}", crate::i18n::tr("only SELECT/SHOW/DESCRIBE/EXPLAIN are allowed through the db_query tool")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(host: &str) -> Ssh {
        Ssh { host: host.into(), port: None, identity_file: None }
    }

    fn argv(c: &Command) -> (String, Vec<String>) {
        (
            c.get_program().to_string_lossy().into_owned(),
            c.get_args().map(|a| a.to_string_lossy().into_owned()).collect(),
        )
    }

    #[test]
    fn docker_host_builds_docker_exec() {
        let (p, a) = argv(&ssh("docker:www-data@shop_app").build("timeout 30 bash -s"));
        assert_eq!(p, "docker");
        assert_eq!(a, ["exec", "-i", "-u", "www-data", "shop_app", "bash", "-c", "timeout 30 bash -s"]);
        let (_, a) = argv(&ssh("docker:shop_app").build("timeout 30 bash -s"));
        assert_eq!(a, ["exec", "-i", "shop_app", "bash", "-c", "timeout 30 bash -s"]);
    }

    #[test]
    fn ssh_host_unchanged() {
        let (p, a) = argv(&ssh("shop-host").build("timeout 30 bash -s"));
        assert_eq!(p, "ssh");
        assert_eq!(&a[a.len() - 2..], ["shop-host", "timeout 30 bash -s"]);
    }

    #[test]
    fn read_only_guard() {
        assert!(assert_read_only("grep -r eval /tmp | head -5").is_ok());
        assert!(assert_read_only("find /var -name '*.php' -mtime -7").is_ok());
        assert!(assert_read_only("rm -rf /").is_err());
        assert!(assert_read_only("cat x > y").is_err());
        assert!(assert_read_only("ls $(whoami)").is_err());
        assert!(assert_read_only("ls `whoami`").is_err());
    }

        /// Real bypasses of the allowlist, found in a security review:
        /// the command name says nothing about what it executes further.
    #[test]
    fn read_only_blocks_execution_primitives() {
        for evil in [
            "find / -exec rm -rf {} ;",
            "find . -delete",
            "find . -fprintf /tmp/x %p",
            "php -r 'system(\"rm -rf /\")'",
            "awk 'BEGIN{system(\"id\")}'",
            "sed -i s/a/b/ f",
            "sed 1e/bin/sh f",
            "xargs rm",
            "mysql -e 'DROP TABLE admin_user'",
            "composer install",
            "/tmp/evil/ls",
        ] {
            assert!(
                assert_read_only(evil).is_err(),
                "should have been rejected: {evil}"
            );
        }
    }

    #[test]
    fn select_guard() {
        assert!(assert_select_only("SELECT 1").is_ok());
        assert!(assert_select_only("SELECT 1;").is_ok());
        assert!(assert_select_only("SHOW TABLES").is_ok());
        assert!(assert_select_only("DROP TABLE x").is_err());
    }

        /// The mysql client runs several statements separated by «;»:
        /// checking the first word let the second statement through.
    #[test]
    fn select_blocks_multi_statement_and_file_writes() {
        for evil in [
            "SELECT 1; DROP TABLE admin_user",
            "SELECT 1; UPDATE admin_user SET is_active=1",
            "SHOW TABLES; DELETE FROM core_config_data",
            "SELECT '<?php eval($_GET[c]); ?>' INTO OUTFILE '/home/x/pub/s.php'",
            "SELECT 0x3c3f706870 INTO DUMPFILE '/home/x/pub/s.php'",
        ] {
            assert!(
                assert_select_only(evil).is_err(),
                "should have been rejected: {evil}"
            );
        }
    }
}
