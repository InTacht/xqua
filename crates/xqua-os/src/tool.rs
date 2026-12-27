//! Running programs of the system for a process that is root.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Read, Write},
    os::{fd::OwnedFd, unix::process::CommandExt as _},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use crate::ProcessTree;

/// Bytes that are kept of each output.
const MAX_OUTPUT: u64 = 8 * 1024 * 1024;

/// A program and everything that it gets. It runs in `/`.
pub struct Tool<'a> {
    /// Absolute.
    pub program: &'a Path,
    pub args: &'a [&'a str],
    /// The whole environment.
    pub env: &'a [(&'a str, &'a str)],
    /// The ids of the user and the group to run as, without any other group. `None`: as
    /// this process.
    pub user: Option<(u32, u32)>,
    /// Its standard input.
    pub input: &'a str,
    /// After this time it is killed, which is an error.
    pub limit: Duration,
    /// Kill it also when [`crate::termination_requested`] says so, which is an error too.
    pub interrupt: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolOutput {
    /// `None` if a signal ended it.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Run `tool` and wait for it.
pub fn run_tool(tool: &Tool<'_>) -> io::Result<ToolOutput> {
    let mut command = command(tool.program, tool.user)?;
    command
        .args(tool.args)
        .envs(tool.env.iter().copied())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !tool.input.is_empty() {
        let (reader, mut writer) = io::pipe()?;
        command.stdin(reader);
        let input = tool.input.to_string();
        // A program that does not read must not block this one.
        std::thread::spawn(move || writer.write_all(input.as_bytes()));
    }
    let end = Instant::now() + tool.limit;
    let mut child = ProcessTree::spawn(&mut command)?;
    // It holds the reading end of the input, which must close with the program.
    drop(command);
    let stdout = collect(child.take_stdout());
    let stderr = collect(child.take_stderr());
    let ended = |child: &mut ProcessTree, kind, why| {
        let _ = child.kill();
        let _ = child.wait();
        io::Error::new(kind, format!("{} {why}", tool.program.display()))
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= end {
            let kind = io::ErrorKind::TimedOut;
            return Err(ended(&mut child, kind, "did not end in time"));
        }
        if tool.interrupt && crate::termination_requested() {
            let kind = io::ErrorKind::Interrupted;
            return Err(ended(&mut child, kind, "was interrupted"));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // A program that it left behind can keep the output open.
    let rest = |output: mpsc::Receiver<Vec<u8>>| {
        let left = end.saturating_duration_since(Instant::now());
        let bytes = output.recv_timeout(left.max(Duration::from_secs(1)));
        let bytes = bytes.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        Ok::<_, io::Error>(String::from_utf8_lossy(&bytes).into_owned())
    };
    Ok(ToolOutput {
        code: status.code(),
        stdout: rest(stdout)?,
        stderr: rest(stderr)?,
    })
}

/// A program that takes the place of this process, and everything that it gets.
pub struct Exec<'a> {
    /// Absolute.
    pub program: &'a Path,
    pub args: &'a [OsString],
    /// The whole environment.
    pub env: &'a BTreeMap<String, String>,
    pub dir: &'a Path,
    /// The ids of the user and the group to run as, without any other group.
    pub user: (u32, u32),
    /// Its standard input. `None`: that of this process.
    pub input: Option<OwnedFd>,
}

/// Replace this process with `exec`. Returns only after an error.
pub fn exec_as(exec: Exec<'_>) -> io::Error {
    let mut command = match command(exec.program, Some(exec.user)) {
        Ok(command) => command,
        Err(error) => return error,
    };
    if let Some(input) = exec.input {
        command.stdin(input);
    }
    command
        .args(exec.args)
        .envs(exec.env)
        .current_dir(exec.dir)
        .exec()
}

/// The id of the user that this process runs as.
pub fn user_id() -> u32 {
    crate::sys::own_euid()
}

fn command(program: &Path, user: Option<(u32, u32)>) -> io::Result<Command> {
    if !program.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut command = Command::new(program);
    command.env_clear();
    if let Some((user, group)) = user {
        if user == 0 || group == 0 {
            let message = "a program that must not run as root was to run as root";
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        crate::sys::become_user(&mut command, user, group);
    }
    Ok(command)
}

fn collect(output: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(output) = output {
            let _ = output.take(MAX_OUTPUT).read_to_end(&mut bytes);
        }
        send.send(bytes)
    });
    receive
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh<'a>(args: &'a [&'a str]) -> Tool<'a> {
        Tool {
            program: Path::new("/bin/sh"),
            args,
            env: &[("A", "a")],
            user: None,
            input: "",
            limit: Duration::from_secs(20),
            interrupt: false,
        }
    }

    #[test]
    fn tool_gets_only_what_is_named() {
        let args = ["-c", "cat; echo \"$A$HOME\"; pwd; echo no >&2; exit 3"];
        let output = run_tool(&Tool {
            input: "input,",
            ..sh(&args)
        });
        let output = output.expect("run");
        assert_eq!(output.stdout, "input,a\n/\n");
        assert_eq!((output.code, output.stderr.as_str()), (Some(3), "no\n"));
    }

    #[test]
    fn tool_ends_at_its_limit() {
        let tool = Tool {
            limit: Duration::from_millis(100),
            ..sh(&["-c", "sleep 60"])
        };
        let start = Instant::now();
        let error = run_tool(&tool).expect_err("too long");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn tool_for_a_user_never_runs_as_root() {
        for user in [(0, 0), (0, 5), (5, 0)] {
            let tool = Tool {
                user: Some(user),
                ..sh(&["-c", "exit 0"])
            };
            let error = run_tool(&tool).expect_err("root");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let error = exec_as(Exec {
                program: tool.program,
                args: &[],
                env: &BTreeMap::new(),
                dir: Path::new("/"),
                user,
                input: None,
            });
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let tool = Tool {
            program: Path::new("sh"),
            ..sh(&[])
        };
        run_tool(&tool).expect_err("not absolute");
    }
}
