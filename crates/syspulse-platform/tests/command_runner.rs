use syspulse_platform::get_host_info;

#[test]
fn host_info_reports_local_identity() {
    let info = get_host_info();
    assert!(!info.name.is_empty());
    assert!(!info.user.is_empty());
    assert!(!info.release.is_empty());
    #[cfg(windows)]
    assert_eq!(info.platform, "win32");
}

#[cfg(windows)]
mod windows {
    use std::fs;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    use syspulse_core::kill::ProcessControl;
    use syspulse_diagnostics::runner::{CancelReason, CancelToken};
    use syspulse_diagnostics::types::{CommandOptions, CommandResult};
    use syspulse_platform::{CommandRunner, SysinfoProcessControl, SystemCommandRunner};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    fn wait_until_dead(pid: u64) -> bool {
        let control = SysinfoProcessControl::new().expect("control de procesos");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(None) = control.lookup(pid) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn force_kill(pid: u64) {
        let _ = Command::new("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
    }

    #[test]
    fn runner_returns_exit_code_stdout_and_stderr() {
        let runner = SystemCommandRunner::new();
        let result = runner.run(
            "cmd.exe",
            &args(&["/C", "echo hola & echo error 1>&2 & exit /b 7"]),
            &CommandOptions::new(10_000),
        );
        assert_eq!(result.exit_code, 7);
        assert!(result.stdout.contains("hola"), "stdout: {result:?}");
        assert!(result.stderr.contains("error"), "stderr: {result:?}");
        assert!(!result.aborted);
        assert!(!result.timed_out);
    }

    #[test]
    fn runner_passes_environment_variables() {
        let runner = SystemCommandRunner::new();
        let options = CommandOptions::new(10_000).with_env("SYSPULSE_TEST_VAR", "valor-de-prueba");
        let result = runner.run(
            "cmd.exe",
            &args(&["/C", "echo %SYSPULSE_TEST_VAR%"]),
            &options,
        );
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout.trim(), "valor-de-prueba");
        assert!(!result.aborted && !result.timed_out);
    }

    #[test]
    fn runner_reports_spawn_failure_as_exit_code_one() {
        let runner = SystemCommandRunner::new();
        let result = runner.run(
            r"C:\syspulse-no-existe\comando-inexistente.exe",
            &[],
            &CommandOptions::new(5_000),
        );
        assert_eq!(result.exit_code, 1);
        assert!(!result.aborted);
        assert!(!result.timed_out);
        assert!(result.stdout.is_empty());
    }

    #[test]
    fn runner_does_not_spawn_when_token_is_already_cancelled() {
        let dir = tempfile::tempdir().expect("directorio temporal");
        let marker = dir.path().join("no-debe-crearse.txt");
        let token = CancelToken::new();
        token.cancel(CancelReason::User);

        let runner = SystemCommandRunner::new();
        let options = CommandOptions::new(0).with_cancel(Some(token));
        let command = format!(r#"echo creado > "{}""#, marker.display());
        let result = runner.run("cmd.exe", &args(&["/C", &command]), &options);

        assert_eq!(result.exit_code, 130);
        assert!(result.aborted);
        assert!(!result.timed_out);
        assert!(!marker.exists(), "no debió ejecutarse el comando");
    }

    #[test]
    fn runner_times_out_a_real_process() {
        let runner = SystemCommandRunner::new();
        let started = Instant::now();
        let result = runner.run(
            "cmd.exe",
            &args(&["/C", "ping -n 20 127.0.0.1 >nul"]),
            &CommandOptions::new(250),
        );
        let elapsed = started.elapsed();
        assert_eq!(result.exit_code, 124);
        assert!(result.timed_out);
        assert!(!result.aborted);
        assert!(
            elapsed < Duration::from_secs(5),
            "el timeout debió cortar el proceso rápido, tardó {elapsed:?}"
        );
    }

    #[test]
    fn runner_cancels_a_real_process_tree() {
        let dir = tempfile::tempdir().expect("directorio temporal");
        let pid_file = dir.path().join("child.pid");
        let script = format!(
            "$p = Start-Process -FilePath ping.exe -ArgumentList '-n','30','127.0.0.1' -WindowStyle Hidden -PassThru; Set-Content -LiteralPath '{}' -Value $p.Id; Start-Sleep -Seconds 30",
            pid_file.display()
        );
        let token = CancelToken::new();
        let options = CommandOptions::new(15_000).with_cancel(Some(token.clone()));
        let script_for_worker = script.clone();
        let worker = thread::spawn(move || {
            SystemCommandRunner::new().run(
                "powershell.exe",
                &args(&[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &script_for_worker,
                ]),
                &options,
            )
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let child_pid = loop {
            if let Ok(content) = fs::read_to_string(&pid_file)
                && let Ok(pid) = content.trim().parse::<u64>()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "PowerShell no escribió el PID del hijo a tiempo"
            );
            thread::sleep(Duration::from_millis(50));
        };

        token.cancel(CancelReason::User);
        let result: CommandResult = worker.join().expect("el worker no debe entrar en pánico");
        assert_eq!(result.exit_code, 130);
        assert!(result.aborted);
        assert!(!result.timed_out);

        let dead = wait_until_dead(child_pid);
        if !dead {
            force_kill(child_pid);
        }
        assert!(
            dead,
            "el proceso hijo {child_pid} sobrevivió a la cancelación del árbol"
        );
    }
}
