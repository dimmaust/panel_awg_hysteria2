use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use thiserror::Error;
use wait_timeout::ChildExt;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("{0} is not installed")]
    NotFound(String),
    #[error("{0} timed out")]
    Timeout(String),
    #[error("{command} failed: {detail}")]
    Failed { command: String, detail: String },
    #[error("command I/O failure: {0}")]
    Io(#[from] std::io::Error),
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, argv: &[String], stdin: Option<&str>) -> Result<String, RunnerError>;
}

#[derive(Debug, Clone, Copy)]
pub struct ProcessRunner {
    timeout: Duration,
}

impl ProcessRunner {
    pub fn new(timeout_seconds: u64) -> Self {
        Self {
            timeout: Duration::from_secs(timeout_seconds),
        }
    }
}

impl CommandRunner for ProcessRunner {
    fn run(&self, argv: &[String], stdin: Option<&str>) -> Result<String, RunnerError> {
        let Some(program) = argv.first() else {
            return Err(RunnerError::Failed {
                command: "<empty>".to_owned(),
                detail: "empty command".to_owned(),
            });
        };
        let mut command = Command::new(program);
        command
            .args(&argv[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                RunnerError::NotFound(program.clone())
            } else {
                RunnerError::Io(error)
            }
        })?;

        let mut stdout = child.stdout.take().expect("stdout was piped");
        let mut stderr = child.stderr.take().expect("stderr was piped");
        let stdout_reader = thread::spawn(move || {
            let mut output = Vec::new();
            let result = stdout.read_to_end(&mut output);
            (result, output)
        });
        let stderr_reader = thread::spawn(move || {
            let mut output = Vec::new();
            let result = stderr.read_to_end(&mut output);
            (result, output)
        });
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(input.as_bytes())?;
            }
        }

        let status = match child.wait_timeout(self.timeout)? {
            Some(status) => status,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(RunnerError::Timeout(command_label(&argv[1..])));
            }
        };
        let (stdout_result, stdout) = stdout_reader.join().map_err(|_| RunnerError::Failed {
            command: command_label(&argv[1..]),
            detail: "stdout reader thread failed".to_owned(),
        })?;
        let (stderr_result, stderr) = stderr_reader.join().map_err(|_| RunnerError::Failed {
            command: command_label(&argv[1..]),
            detail: "stderr reader thread failed".to_owned(),
        })?;
        stdout_result?;
        stderr_result?;

        if !status.success() {
            let detail = if stderr.is_empty() { &stdout } else { &stderr };
            let detail = String::from_utf8_lossy(detail)
                .trim()
                .chars()
                .take(200)
                .collect();
            return Err(RunnerError::Failed {
                command: command_label(&argv[1..]),
                detail,
            });
        }
        Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
    }
}

fn command_label(args: &[String]) -> String {
    args.iter().take(2).cloned().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{CommandRunner, ProcessRunner, RunnerError};

    #[test]
    fn executes_without_a_shell_and_returns_trimmed_stdout() {
        let runner = ProcessRunner::new(3);
        let output = runner
            .run(&["/usr/bin/printf".to_owned(), "hello\n".to_owned()], None)
            .unwrap();
        assert_eq!(output, "hello");
    }

    #[test]
    fn passes_stdin_without_shell_interpolation() {
        let runner = ProcessRunner::new(3);
        let output = runner
            .run(
                &["/usr/bin/tr".to_owned(), "a-z".to_owned(), "A-Z".to_owned()],
                Some("secret text"),
            )
            .unwrap();
        assert_eq!(output, "SECRET TEXT");
    }

    #[test]
    fn missing_executable_is_reported_without_shell_fallback() {
        let runner = ProcessRunner::new(3);
        assert!(matches!(
            runner.run(&["/missing/awg".to_owned(), "--version".to_owned()], None),
            Err(RunnerError::NotFound(_))
        ));
    }

    #[test]
    fn command_timeout_kills_child_process() {
        let runner = ProcessRunner {
            timeout: Duration::from_millis(30),
        };
        assert!(matches!(
            runner.run(&["/usr/bin/sleep".to_owned(), "1".to_owned()], None),
            Err(RunnerError::Timeout(_))
        ));
    }
}
