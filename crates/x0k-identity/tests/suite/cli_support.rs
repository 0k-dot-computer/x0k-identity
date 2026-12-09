//! Running the `x0k-identity` binary against scratch data roots: every run
//! sets `X0K_HOME` and `HOME` to the scratch directory, points the debug
//! build's fallback root (`/tmp/.0k` in a release build) under it, and clears
//! `C0K_HOME`, so the CLI's local-x0kd check reads the test's own profiles
//! and never connects to a real x0kd's socket. Each run is in a session of
//! its own, with no controlling terminal, so a prompt refuses instead of
//! waiting.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use x0k_crypto::SeedPhrase;

/// A fresh 24-word `hkdf-v1` phrase, generated for the test.
pub fn test_phrase() -> String {
    SeedPhrase::generate().expect("generate a test phrase").as_phrase()
}

/// Write `body` as the `daemon.status` of profile `main` under `root`.
pub fn write_daemon_status(root: &Path, body: &str) -> PathBuf {
    let profile = root.join("profiles").join("main");
    std::fs::create_dir_all(&profile).unwrap();
    let status = profile.join("daemon.status");
    std::fs::write(&status, body).unwrap();
    status
}

/// A `daemon.status` body naming `socket`, as x0kd writes it.
pub fn status_naming(socket: &Path) -> String {
    serde_json::json!({ "local_socket": { "path": socket.display().to_string() } }).to_string()
}

/// A scratch data root the CLI runs under.
pub struct Scratch {
    pub home: TempDir,
}

impl Scratch {
    pub fn new() -> Self {
        Self { home: TempDir::new().expect("scratch data root") }
    }

    /// A path under the scratch root.
    pub fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    /// Run the CLI with `args`, `stdin` piped in (empty when `None`), and
    /// `env` set over the scratch environment.
    pub fn run_env<S: AsRef<OsStr>>(&self, args: &[S], stdin: Option<&str>, env: &[(&str, &Path)]) -> Output {
        self.spawn(args, stdin, env, None)
    }

    /// Run the CLI with no file it writes allowed past `limit` bytes, and
    /// the signal that limit raises ignored, so an over-long write fails.
    #[cfg(unix)]
    pub fn run_with_file_size_limit(&self, args: &[&str], limit: u64) -> Output {
        self.spawn(args, None, &[], Some(limit))
    }

    /// The fallback data root the debug CLI reads in place of `/tmp/.0k`.
    pub fn fallback_root(&self) -> PathBuf {
        self.path("tmp-0k")
    }

    fn spawn<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        stdin: Option<&str>,
        env: &[(&str, &Path)],
        #[cfg_attr(not(unix), allow(unused))] file_size_limit: Option<u64>,
    ) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_x0k-identity"));
        command
            .args(args)
            .env("X0K_HOME", self.home.path())
            .env("HOME", self.home.path())
            .env("X0K_IDENTITY_TEST_FALLBACK_ROOT", self.fallback_root())
            .env_remove("C0K_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in env {
            command.env(name, value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: setsid, setrlimit and signal are async-signal-safe and
            // touch no memory of the parent; they detach the child from the
            // terminal and, when asked, cap the size of the files it writes.
            unsafe {
                command.pre_exec(move || {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if let Some(limit) = file_size_limit {
                        let cap = libc::rlimit { rlim_cur: limit as libc::rlim_t, rlim_max: limit as libc::rlim_t };
                        if libc::setrlimit(libc::RLIMIT_FSIZE, &cap) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().expect("spawn cli");
        let mut pipe = child.stdin.take().unwrap();
        // A CLI that refuses before reading stdin closes it; that is not the test's failure.
        let _ = pipe.write_all(stdin.unwrap_or("").as_bytes());
        drop(pipe);
        child.wait_with_output().expect("cli output")
    }

    /// Run the CLI with `args` and `stdin` piped in (empty when `None`).
    pub fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        self.run_env(args, stdin, &[])
    }

    /// Run the CLI, require success, and return its stdout.
    pub fn ok(&self, args: &[&str], stdin: Option<&str>) -> String {
        let out = self.run(args, stdin);
        assert!(
            out.status.success(),
            "cli {args:?} failed (exit {:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Require `out` to have failed having printed nothing to stdout, and
    /// return its stderr.
    pub fn expect_refused(out: Output, what: &str) -> String {
        assert!(!out.status.success(), "cli {what} must refuse; stdout: {}", String::from_utf8_lossy(&out.stdout));
        assert!(out.stdout.is_empty(), "a refusal prints nothing to stdout: {}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Run the CLI, require it to fail having printed nothing to stdout, and
    /// return its stderr.
    pub fn refused(&self, args: &[&str], stdin: Option<&str>) -> String {
        Self::expect_refused(self.run(args, stdin), &format!("{args:?}"))
    }
}

/// The names of the entries in `dir`, sorted.
pub fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}
