use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use nix::pty::openpty;
use tempfile::TempDir;

struct Fixture {
    directory: TempDir,
    config_path: PathBuf,
    dotfiles_dir: PathBuf,
    sops_log: PathBuf,
    sops_args_log: PathBuf,
    sops_cwd_log: PathBuf,
    sops_stdin_mode_log: PathBuf,
    editor: PathBuf,
    runtime_dir: PathBuf,
    path: OsString,
}

impl Fixture {
    fn agent(contents: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let dotfiles_dir = directory.path().join("dotfiles");
        let config_path = directory.path().join("config.toml");
        let bin_dir = directory.path().join("bin");
        let sops_log = directory.path().join("sops.log");
        let sops_args_log = directory.path().join("sops-args.log");
        let sops_cwd_log = directory.path().join("sops-cwd.log");
        let sops_stdin_mode_log = directory.path().join("sops-stdin-mode.log");
        let editor = bin_dir.join("editor");
        let runtime_dir = directory.path().join("runtime");
        fs::create_dir_all(&dotfiles_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir(&runtime_dir).unwrap();
        fs::write(
            &config_path,
            format!(
                "[source.dotfiles]\npath = \"{}\"\n",
                dotfiles_dir.display()
            ),
        )
        .unwrap();
        fs::write(dotfiles_dir.join("secrets.env"), contents).unwrap();
        symlink(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-sops-ok"),
            bin_dir.join("sops"),
        )
        .unwrap();
        symlink(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-editor"),
            &editor,
        )
        .unwrap();

        let inherited_path = std::env::var_os("PATH").unwrap();
        let path = std::env::join_paths(
            std::iter::once(bin_dir).chain(std::env::split_paths(&inherited_path)),
        )
        .unwrap();

        Self {
            directory,
            config_path,
            dotfiles_dir,
            sops_log,
            sops_args_log,
            sops_cwd_log,
            sops_stdin_mode_log,
            editor,
            runtime_dir,
            path,
        }
    }

    fn human(name: &str) -> Self {
        let fixture = Self::agent("");
        fixture.write_human_name(name);
        fixture
    }

    fn write_local(&self, contents: &str) {
        fs::write(self.dotfiles_dir.join("secrets.local.env"), contents).unwrap();
    }

    fn write_human_name(&self, name: &str) {
        self.write_human_name_in("dotfiles", &format!("{name}.env"));
    }

    fn add_root(&self, name: &str) {
        let root_dir = self.root_dir(name);
        fs::create_dir_all(&root_dir).unwrap();
        self.add_root_at(name, &root_dir);
    }

    /// Register `path` as source root `name` without creating it.
    fn add_root_at(&self, name: &str, path: &Path) {
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(&self.config_path)
            .unwrap();
        writeln!(config, "\n[source.{name}]\npath = \"{}\"", path.display()).unwrap();
    }

    fn write_human_name_in(&self, root: &str, file_name: &str) {
        let human_dir = self.root_dir(root).join("secrets.human.d");
        fs::create_dir_all(&human_dir).unwrap();
        fs::write(human_dir.join(file_name), b"ciphertext").unwrap();
    }

    fn write_agent_in(&self, root: &str, file_name: &str, contents: &str) {
        fs::write(self.root_dir(root).join(file_name), contents).unwrap();
    }

    fn write_token(&self, token: &str) -> PathBuf {
        let path = self.dotfiles_dir.join("session.token");
        fs::write(&path, token).unwrap();
        path
    }

    fn run_minimal<I, S>(&self, arguments: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.command(arguments).output().unwrap()
    }

    fn run_in_tty(mut command: Command) -> Output {
        let terminal = openpty(None, None).unwrap();
        command
            .stdin(Stdio::from(fs::File::from(terminal.slave)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn run_with_stdin<I, S>(&self, arguments: I, stdin: &[u8]) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut child = self
            .command(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        // A broken pipe here is not a test failure: several of these cases
        // assert that the client refuses *before* reading stdin, so the child
        // can legitimately exit first and the write loses the race. Under a
        // loaded machine it loses it often. Any other error is real.
        if let Err(error) = input.write_all(stdin) {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe,
                "writing stdin to the client failed"
            );
        }
        drop(input);
        child.wait_with_output().unwrap()
    }

    fn run_editor<I, S>(
        &self,
        arguments: I,
        expected: &str,
        mode: &str,
        key: Option<&str>,
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut command = self.command(arguments);
        command
            .env("EDITOR", &self.editor)
            .env("FAKE_EDITOR_EXPECTED", expected)
            .env("FAKE_EDITOR_MODE", mode);
        if let Some(key) = key {
            command.env("FAKE_EDITOR_KEY", key);
        }
        Self::run_in_tty(command)
    }

    fn command<I, S>(&self, arguments: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut command = Command::new(env!("CARGO_BIN_EXE_secrets"));
        command
            .args(arguments)
            .env_clear()
            .env("PATH", &self.path)
            .env("SECRETSD_CONFIG", &self.config_path)
            .env("HOME", self.directory.path())
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("FAKE_SOPS_LOG", &self.sops_log)
            .env("FAKE_SOPS_ARGS_LOG", &self.sops_args_log)
            .env("FAKE_SOPS_CWD_LOG", &self.sops_cwd_log)
            .env("FAKE_SOPS_STDIN_MODE_LOG", &self.sops_stdin_mode_log)
            .env("FAKE_SOPS_PASSTHROUGH", "1");
        command
    }

    fn use_sops_fixture(&self, name: &str) {
        let sops = self.editor.parent().unwrap().join("sops");
        fs::remove_file(&sops).unwrap();
        symlink(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
            sops,
        )
        .unwrap();
    }

    fn run_broker<I, S>(
        &self,
        arguments: I,
        socket: &Path,
        token_file: Option<&Path>,
        ignored_token_environment: Option<&str>,
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut command = self.command(arguments);
        command
            .env("SECRETSD_SOCK", socket);
        if let Some(token_file) = token_file {
            command.env("SECRETSD_SESSION_TOKEN_FILE", token_file);
        }
        if let Some(token) = ignored_token_environment {
            command.env("SECRETSD_SESSION_TOKEN", token);
        }
        command.output().unwrap()
    }

    fn sops_log(&self) -> String {
        fs::read_to_string(&self.sops_log).unwrap_or_default()
    }

    fn sops_arguments(&self) -> Vec<u8> {
        fs::read(&self.sops_args_log).unwrap_or_default()
    }

    fn sops_cwd(&self) -> String {
        fs::read_to_string(&self.sops_cwd_log).unwrap()
    }

    fn sops_stdin_mode(&self) -> String {
        fs::read_to_string(&self.sops_stdin_mode_log).unwrap()
    }

    fn sops_calls(&self) -> usize {
        self.sops_log().lines().count()
    }

    fn dotfiles_dir(&self) -> &Path {
        &self.dotfiles_dir
    }

    fn editor(&self) -> &Path {
        &self.editor
    }

    fn root_dir(&self, root: &str) -> PathBuf {
        if root == "dotfiles" {
            self.dotfiles_dir.clone()
        } else {
            self.directory.path().join(root)
        }
    }

    fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }
}

impl Fixture {
    /// Wait until every marker exists, which a fixture publishes by rename, or
    /// until `child` exits first, when no marker can still appear. Returns
    /// whether every marker appeared. Nothing here is bounded by time: a
    /// healthy run ends on its event however slow the box is, and a wedged
    /// child is ended by the runner's `slow-timeout` (`.config/nextest.toml`).
    fn wait_for_markers(child: &mut std::process::Child, markers: &[&Path]) -> bool {
        let all = || markers.iter().all(|marker| marker.exists());
        while !all() {
            if child.try_wait().ok().flatten().is_some() {
                // Look again: a marker may have landed just before the exit.
                return all();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        true
    }
}

