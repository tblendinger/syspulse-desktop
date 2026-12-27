//! Información del host local para los reportes de diagnóstico.

use syspulse_diagnostics::types::HostInfo;

pub fn get_host_info() -> HostInfo {
    let name = sysinfo::System::host_name()
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string());
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());
    let domain = std::env::var("USERDOMAIN").ok();
    let platform = if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
    .to_string();
    let release = sysinfo::System::kernel_version()
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "0.0.0".to_string());
    HostInfo {
        name,
        user,
        domain,
        platform,
        release,
    }
}
