// SMCstylus M2 Scaner – local CLI detection.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Detection of local CLI installs (`claude`, `codex`): the same binary
//! can exist in several places (nvm, ~/.local/bin, global npm), and the
//! user picks from a dropdown which one to use.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// How long we wait for `<bin> --version`: a broken launcher (missing node) or a
/// CLI waiting for input must not block the UI.
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_MAX_CHARS: usize = 80;

/// Usual locations besides $PATH: package managers don't always end up in the
/// minimal PATH of an app started from the desktop menu.
const HOME_BINS: [&str; 6] = [
    ".local/bin",
    ".cargo/bin",
    ".npm-global/bin",
    ".volta/bin",
    ".bun/bin",
    ".deno/bin",
];
const SYSTEM_BINS: [&str; 3] = ["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"];

#[derive(Debug, Clone, PartialEq)]
pub struct CliCandidate {
    pub path: PathBuf,
    pub version: Option<String>,
}

/// The directories we search, in priority order: $PATH, then the usual
/// locations, then all nvm versions (newest first). Only the ones that
/// exist, without duplicates (by canonical path) and without those bundled by an IDE.
pub fn candidate_dirs() -> Vec<PathBuf> {
    let home = dirs::home_dir();
    let mut raw: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if let Some(home) = &home {
        raw.extend(HOME_BINS.iter().map(|rel| home.join(rel)));
    }
    raw.extend(SYSTEM_BINS.iter().map(PathBuf::from));
    if let Some(home) = &home {
        raw.extend(nvm_bins(&home.join(".nvm/versions/node")));
    }

    let mut seen = HashSet::new();
    raw.into_iter()
        .filter(|dir| {
            let Ok(canon) = dir.canonicalize() else {
                return false;
            };
            canon.is_dir() && !ide_bundled(dir) && !ide_bundled(&canon) && seen.insert(canon)
        })
        .collect()
}

/// All installs of `binary`, in the order of [`candidate_dirs`].
pub fn detect(binary: &str, with_version: bool) -> Vec<CliCandidate> {
    detect_in(&candidate_dirs(), binary, with_version)
}

/// Looks for `binary` in `dirs`. The same physical path appears only once, under the
/// first form encountered (non-canonicalized, as the user will use it).
pub(crate) fn detect_in(dirs: &[PathBuf], binary: &str, with_version: bool) -> Vec<CliCandidate> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for dir in dirs {
        let path = dir.join(binary);
        if !is_executable_file(&path) {
            continue;
        }
        let Ok(canon) = path.canonicalize() else {
            continue;
        };
        if ide_bundled(&path) || ide_bundled(&canon) || !seen.insert(canon) {
            continue;
        }
        let version = if with_version {
            probe_version(&path)
        } else {
            None
        };
        found.push(CliCandidate { path, version });
    }
    found
}

/// CLIs bundled by an IDE (Antigravity) behave differently from those
/// installed by the user — same rule as in wpa.
fn ide_bundled(path: &Path) -> bool {
    path.to_string_lossy().contains("/.antigravity/")
}

/// Regular file (following the symlink) with the execute bit.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// `~/.nvm/versions/node/*/bin`, newest version first.
fn nvm_bins(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    versions.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    versions.into_iter().map(|v| v.join("bin")).collect()
}

/// `<path> --version`: the first non-empty line from stdout (or stderr), cut
/// to 80 characters. `None` if it doesn't start, prints nothing or exceeds the
/// timeout.
fn probe_version(path: &Path) -> Option<String> {
    let mut child = Command::new(path)
        .arg("--version")
        .env("PATH", cli_env_path(path))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let (tx, rx) = mpsc::channel();
        // ponytail: we read sequentially; `--version` writes a few bytes, below the pipe
        // buffer. A CLI that fills stderr before closing stdout falls back to the timeout.
    std::thread::spawn(move || {
        let _ = tx.send((slurp(stdout), slurp(stderr)));
    });
    let output = rx.recv_timeout(VERSION_TIMEOUT).ok();
        // Finished (it closed the pipes) or hung: kill is harmless on a process
        // that already exited and guarantees wait() doesn't block.
    let _ = child.kill();
    let _ = child.wait();
    let (out, err) = output?;
    first_line(&out).or_else(|| first_line(&err))
}

fn slurp(reader: Option<impl Read>) -> String {
    let mut buf = Vec::new();
    if let Some(mut r) = reader {
        let _ = r.read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(VERSION_MAX_CHARS).collect())
}

/// PATH with the binary's directory (and the symlink target's) in front:
/// npm launchers are `#!/usr/bin/env node`, and `node` sits next to them in
/// nvm, not in the minimal PATH of an app started from the desktop menu.
pub(crate) fn cli_env_path(bin: &Path) -> OsString {
    let mut dirs: Vec<PathBuf> = [Some(bin.to_path_buf()), bin.canonicalize().ok()]
        .into_iter()
        .flatten()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect();
    let current = std::env::var_os("PATH").unwrap_or_default();
    dirs.extend(std::env::split_paths(&current));
    std::env::join_paths(dirs).unwrap_or(current)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

        /// Unique temporary directory per test, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "smc-cli-detect-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fake_cli(dir: &Path, mode: u32) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let path = dir.join("fakecli");
        std::fs::write(&path, "#!/bin/sh\necho fakecli 1.2.3\n").expect("script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    #[test]
    fn finds_every_install_in_order() {
        let tmp = TempDir::new("two");
        let (a, b) = (tmp.0.join("a"), tmp.0.join("b"));
        fake_cli(&a, 0o755);
        fake_cli(&b, 0o755);

        let found = detect_in(&[a.clone(), b.clone()], "fakecli", false);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].path, a.join("fakecli"));
        assert_eq!(found[1].path, b.join("fakecli"));
        assert!(found.iter().all(|c| c.version.is_none()));
    }

    #[test]
    fn symlink_to_same_binary_keeps_first_raw_path() {
        let tmp = TempDir::new("symlink");
        let (a, b) = (tmp.0.join("a"), tmp.0.join("b"));
        let real = fake_cli(&a, 0o755);
        std::fs::create_dir_all(&b).expect("dir");
        symlink(&real, b.join("fakecli")).expect("symlink");

        let found = detect_in(&[b.clone(), a], "fakecli", false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, b.join("fakecli"));
    }

    #[test]
    fn reads_version_from_first_stdout_line() {
        let tmp = TempDir::new("version");
        let a = tmp.0.join("a");
        fake_cli(&a, 0o755);

        let found = detect_in(&[a], "fakecli", true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].version.as_deref(), Some("fakecli 1.2.3"));
    }

    #[test]
    fn ide_bundled_dir_is_excluded() {
        let tmp = TempDir::new("antigravity");
        let bundled = tmp.0.join(".antigravity/extensions/bin");
        fake_cli(&bundled, 0o755);

        assert!(detect_in(&[bundled], "fakecli", false).is_empty());
    }

    #[test]
    fn non_executable_file_is_ignored() {
        let tmp = TempDir::new("noexec");
        let a = tmp.0.join("a");
        fake_cli(&a, 0o644);

        assert!(detect_in(&[a], "fakecli", false).is_empty());
    }

    #[test]
    fn nvm_newest_version_first() {
        let tmp = TempDir::new("nvm");
        for v in ["v18.0.0", "v20.1.0"] {
            std::fs::create_dir_all(tmp.0.join(v).join("bin")).expect("dir");
        }

        assert_eq!(
            nvm_bins(&tmp.0),
            vec![tmp.0.join("v20.1.0/bin"), tmp.0.join("v18.0.0/bin")]
        );
    }

    #[test]
    fn candidate_dirs_exist_and_are_unique() {
        let dirs = candidate_dirs();
        assert!(dirs.iter().all(|d| d.is_dir() && !ide_bundled(d)));
        let canon: HashSet<PathBuf> = dirs.iter().filter_map(|d| d.canonicalize().ok()).collect();
        assert_eq!(canon.len(), dirs.len());
    }
}
