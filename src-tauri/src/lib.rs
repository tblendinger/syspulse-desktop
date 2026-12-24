mod bridge;
mod commands;
mod paths;
mod state;

use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();

    tauri::Builder::default()
        .setup(|app| {
            let state = AppState::initialize(app)?;
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::metrics::get_metrics,
            commands::processes::kill_process,
            commands::security::get_security_status,
            commands::security::list_reports,
            commands::security::get_report_json,
            commands::security::get_report_html,
            commands::security::start_scan,
            commands::security::cancel_scan,
            commands::security::list_baselines,
            commands::security::create_baseline,
            commands::security::get_baseline,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SysPulse");
}
