// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some((job, out)) =
        syspulse_desktop_lib::elevated::parse_elevated_job_args(std::env::args_os().skip(1))
    {
        match syspulse_desktop_lib::elevated::run_elevated_job_cli(&job, &out) {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                eprintln!("syspulse elevated-job: {error}");
                std::process::exit(1);
            }
        }
    }
    syspulse_desktop_lib::run();
}
