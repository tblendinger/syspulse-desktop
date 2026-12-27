//! Ejecución de comandos en Windows con Job Object `KILL_ON_JOB_CLOSE` para
//! terminar el árbol completo ante cancelación o timeout.

use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use syspulse_diagnostics::runner::CancelToken;
use syspulse_diagnostics::types::{CommandOptions, CommandResult};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

const MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

struct JobHandle(HANDLE);

impl JobHandle {
    fn new() -> Option<Self> {
        // SAFETY: se pasan atributos y nombre nulos, válidos para crear un job anónimo.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: la estructura se inicializa a cero y se completa antes de usarla.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let configured = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            unsafe {
                CloseHandle(handle);
            }
            return None;
        }
        Some(Self(handle))
    }

    fn assign(&self, child: &Child) -> bool {
        let process = child.as_raw_handle() as HANDLE;
        // SAFETY: ambos handles son válidos mientras viven `self` y `child`.
        unsafe { AssignProcessToJobObject(self.0, process) != 0 }
    }

    fn terminate(&self) -> bool {
        // SAFETY: `self.0` es un handle de job válido.
        unsafe { TerminateJobObject(self.0, 1) != 0 }
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        // SAFETY: el handle se creó con CreateJobObjectW y aún no se cerró.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn read_capped<R: Read + Send + 'static>(mut reader: R) -> JoinHandle<Vec<u8>> {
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

fn kill_tree_fallback(child: &mut Child) {
    let pid = child.id().to_string();
    let status = Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = status;
    let _ = child.kill();
}

fn terminate_child(child: &mut Child, job: Option<&JobHandle>, assigned: bool) {
    let terminated = if assigned {
        job.is_some_and(JobHandle::terminate)
    } else {
        false
    };
    if !terminated {
        kill_tree_fallback(child);
    }
    let _ = child.wait();
}

fn is_cancelled(options: &CommandOptions) -> bool {
    options
        .cancel
        .as_ref()
        .is_some_and(CancelToken::is_cancelled)
}

enum Outcome {
    Exited(ExitStatus),
    Aborted,
    TimedOut,
    Failed,
}

pub(crate) fn run(file: &str, args: &[String], options: &CommandOptions) -> CommandResult {
    if is_cancelled(options) {
        return CommandResult::aborted();
    }

    let job = JobHandle::new();
    let mut command = Command::new(file);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(&options.env)
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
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

    let assigned = job.as_ref().is_some_and(|handle| handle.assign(&child));
    let stdout_thread = child.stdout.take().map(read_capped);
    let stderr_thread = child.stderr.take().map(read_capped);

    let start = Instant::now();
    let timeout = if options.timeout_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(options.timeout_ms))
    };

    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Outcome::Exited(status),
            Ok(None) => {
                if is_cancelled(options) {
                    terminate_child(&mut child, job.as_ref(), assigned);
                    break Outcome::Aborted;
                }
                if timeout.is_some_and(|limit| start.elapsed() >= limit) {
                    terminate_child(&mut child, job.as_ref(), assigned);
                    break Outcome::TimedOut;
                }
                let sleep_for = timeout
                    .map(|limit| limit.saturating_sub(start.elapsed()))
                    .map_or(POLL_INTERVAL, |remaining| remaining.min(POLL_INTERVAL));
                std::thread::sleep(sleep_for);
            }
            Err(_) => {
                terminate_child(&mut child, job.as_ref(), assigned);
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
