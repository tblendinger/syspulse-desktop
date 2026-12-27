//! Herramientas legítimas de acceso remoto/RMM que también usa el malware.
//! No son maliciosas por sí mismas: la regla pide confirmar si son intencionales.

pub struct RemoteAccessTool {
    pub id: &'static str,
    pub label: &'static str,
    /// Patrones equivalentes a los `RegExp` de v1 sobre el texto en minúsculas.
    pub patterns: &'static [&'static str],
}

pub const REMOTE_ACCESS_TOOLS: &[RemoteAccessTool] = &[
    RemoteAccessTool {
        id: "anydesk",
        label: "AnyDesk",
        patterns: &["anydesk"],
    },
    RemoteAccessTool {
        id: "teamviewer",
        label: "TeamViewer",
        patterns: &["teamviewer"],
    },
    RemoteAccessTool {
        id: "rustdesk",
        label: "RustDesk",
        patterns: &["rustdesk"],
    },
    RemoteAccessTool {
        id: "tightvnc",
        label: "TightVNC",
        patterns: &["tightvnc", "tvnserver"],
    },
    RemoteAccessTool {
        id: "ultravnc",
        label: "UltraVNC",
        patterns: &["ultravnc", "winvnc"],
    },
    RemoteAccessTool {
        id: "realvnc",
        label: "RealVNC",
        patterns: &["realvnc", "vnc server"],
    },
    RemoteAccessTool {
        id: "splashtop",
        label: "Splashtop",
        patterns: &["splashtop"],
    },
    RemoteAccessTool {
        id: "screenconnect",
        label: "ScreenConnect",
        patterns: &["screenconnect", "connectwise control"],
    },
    RemoteAccessTool {
        id: "chrome-remote-desktop",
        label: "Chrome Remote Desktop",
        patterns: &["chrome remote desktop", "remoting_host"],
    },
    RemoteAccessTool {
        id: "logmein",
        label: "LogMeIn",
        patterns: &["logmein"],
    },
];

pub fn match_remote_tool(value: &str) -> Option<&'static RemoteAccessTool> {
    let text = value.to_lowercase();
    REMOTE_ACCESS_TOOLS
        .iter()
        .find(|tool| tool.patterns.iter().any(|pattern| text.contains(pattern)))
}
