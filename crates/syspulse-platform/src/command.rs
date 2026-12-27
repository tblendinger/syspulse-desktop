//! Runner de comandos del sistema. En Windows usa Job Objects para terminar
//! el árbol de procesos ante timeout o cancelación.

use syspulse_diagnostics::runner::CommandRunner;
use syspulse_diagnostics::types::{CommandOptions, CommandResult};

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    pub fn new() -> Self {
        Self
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, file: &str, args: &[String], options: &CommandOptions) -> CommandResult {
        run_command(file, args, options)
    }
}

#[cfg(windows)]
fn run_command(file: &str, args: &[String], options: &CommandOptions) -> CommandResult {
    crate::command_windows::run(file, args, options)
}

#[cfg(not(windows))]
fn run_command(file: &str, args: &[String], options: &CommandOptions) -> CommandResult {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

    if options
        .cancel
        .as_ref()
        .is_some_and(syspulse_diagnostics::runner::CancelToken::is_cancelled)
    {
        return CommandResult::aborted();
    }

    let mut command = Command::new(file);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(&options.env);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            return CommandResult {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
                aborted: false,
                timed_out: false,
            };
        }
    };

    fn read_capped<R: Read + Send + 'static>(mut reader: R) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut output = Vec::new();
            let mut buffer = [0u8; 8192];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        let remaining = MAX_OUTPUT_BYTES.saturating_sub(output.len());
                        if remaining > 0 {
                            output.extend_from_slice(&buffer[..read.min(remaining)]);
                        }
                    }
                }
            }
            output
        })
    }

    let stdout_thread = child.stdout.take().map(read_capped);
    let stderr_thread = child.stderr.take().map(read_capped);
    let start = Instant::now();
    let timeout = if options.timeout_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(options.timeout_ms))
    };

    enum Outcome {
        Exited(std::process::ExitStatus),
        Aborted,
        TimedOut,
        Failed,
    }

    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Outcome::Exited(status),
            Ok(None) => {
                if options
                    .cancel
                    .as_ref()
                    .is_some_and(syspulse_diagnostics::runner::CancelToken::is_cancelled)
                {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Outcome::Aborted;
                }
                if timeout.is_some_and(|limit| start.elapsed() >= limit) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Outcome::TimedOut;
                }
                let sleep_for = timeout
                    .map(|limit| limit.saturating_sub(start.elapsed()))
                    .map_or(Duration::from_millis(20), |remaining| {
                        remaining.min(Duration::from_millis(20))
                    });
                std::thread::sleep(sleep_for);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Outcome::Failed;
            }
        }
    };

    let stdout = stdout_thread
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    let stderr = stderr_thread
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout).into_owned();
    let stderr = String::from_utf8_lossy(&stderr).into_owned();

    match outcome {
        Outcome::Aborted => CommandResult {
            stdout,
            stderr,
            exit_code: 130,
            aborted: true,
            timed_out: false,
        },
        Outcome::TimedOut => CommandResult {
            stdout,
            stderr,
            exit_code: 124,
            aborted: false,
            timed_out: true,
        },
        Outcome::Exited(status) => CommandResult {
            stdout,
            stderr,
            exit_code: status.code().unwrap_or(1),
            aborted: false,
            timed_out: false,
        },
        Outcome::Failed => CommandResult {
            stdout,
            stderr,
            exit_code: 1,
            aborted: false,
            timed_out: false,
        },
    }
}
