//! Guardas de configuración: CSP estricta, sin plugins privilegiados, puente
//! cargado antes de los módulos y allowlist de comandos. Si alguien afloja la
//! seguridad "para que funcione", estos tests fallan.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri debe tener un directorio padre")
        .to_path_buf()
}

fn read(relative: &str) -> String {
    fs::read_to_string(repo_root().join(relative)).unwrap_or_else(|error| {
        panic!("no se pudo leer {relative}: {error}");
    })
}

fn tauri_config() -> Value {
    serde_json::from_str(&read("src-tauri/tauri.conf.json")).unwrap()
}

fn csp_directives(csp: &str) -> BTreeMap<String, Vec<String>> {
    csp.split(';')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .map(|directive| {
            let mut parts = directive.split_whitespace();
            let name = parts.next().unwrap().to_string();
            let tokens = parts.map(str::to_string).collect();
            (name, tokens)
        })
        .collect()
}

#[test]
fn identificador_ventana_y_frontend_estatico() {
    let config = tauri_config();
    assert_eq!(config["productName"], "SysPulse");
    assert_eq!(config["identifier"], "com.tblendinger.syspulse");
    assert_eq!(config["build"]["frontendDist"], "../ui");
    assert!(
        config["build"].get("devUrl").is_none(),
        "sin devUrl: Tauri usa su dev server integrado"
    );
    assert!(config["build"].get("beforeDevCommand").is_none());
    assert!(config["build"].get("beforeBuildCommand").is_none());
    assert_eq!(config["app"]["withGlobalTauri"], Value::Bool(true));
    assert!(config["app"].get("plugins").is_none());
    assert!(config.get("plugins").is_none());

    let window = &config["app"]["windows"][0];
    assert_eq!(window["label"], "main");
    assert_eq!(window["title"], "SysPulse");
    assert_eq!(window["width"], 1280);
    assert_eq!(window["height"], 820);
    assert_eq!(window["minWidth"], 960);
    assert_eq!(window["minHeight"], 640);

    assert_eq!(
        config["bundle"]["active"],
        Value::Bool(true),
        "el empaquetado está activo desde el Hito 4"
    );
    let targets = config["bundle"]["targets"]
        .as_array()
        .expect("bundle.targets debe ser una lista");
    assert!(targets.iter().any(|target| target == "nsis"));
    assert!(targets.iter().any(|target| target == "msi"));
    assert_eq!(
        config["bundle"]["windows"]["nsis"]["installMode"],
        "currentUser"
    );
}

#[test]
fn csp_es_estricta_y_habilita_solo_el_ipc_de_tauri() {
    let config = tauri_config();
    let security = &config["app"]["security"];
    let csp = security["csp"]
        .as_str()
        .expect("app.security.csp debe ser una cadena, no null");
    let directives = csp_directives(csp);

    assert_eq!(directives["default-src"], vec!["'self'"]);
    assert_eq!(directives["script-src"], vec!["'self'"]);
    assert_eq!(directives["style-src"], vec!["'self'"]);
    assert_eq!(directives["font-src"], vec!["'self'"]);
    assert_eq!(
        directives["connect-src"],
        vec!["'self'", "ipc:", "http://ipc.localhost"],
        "connect-src debe permitir solo self y el canal IPC de Tauri"
    );
    assert_eq!(directives["object-src"], vec!["'none'"]);
    assert_eq!(directives["base-uri"], vec!["'none'"]);
    assert_eq!(directives["form-action"], vec!["'self'"]);
    assert_eq!(directives["frame-ancestors"], vec!["'none'"]);
    assert_eq!(directives["img-src"], vec!["'self'", "data:"]);

    let lower = csp.to_ascii_lowercase();
    assert!(!lower.contains("unsafe-inline"));
    assert!(!lower.contains("unsafe-eval"));
    assert!(!lower.contains("unsafe-hashes"));
    assert!(!lower.contains("strict-dynamic"));
    for (name, tokens) in &directives {
        for token in tokens {
            assert_ne!(token, "*", "la directiva {name} no puede usar comodín");
            if name != "img-src" {
                assert!(
                    !token.starts_with("data:") && !token.starts_with("blob:"),
                    "la directiva {name} no puede permitir {token}"
                );
            }
        }
    }
    for script_token in &directives["script-src"] {
        assert!(
            !script_token.contains("http:") && !script_token.contains("https:"),
            "script-src no puede cargar scripts remotos"
        );
    }

    assert!(
        security
            .get("dangerousDisableAssetCspModification")
            .is_none(),
        "no se debe desactivar la modificación automática de CSP de Tauri"
    );
    assert!(security.get("devCsp").is_none());
}

#[test]
fn capability_minima_sin_plugins_privilegiados() {
    let capability: Value =
        serde_json::from_str(&read("src-tauri/capabilities/default.json")).unwrap();
    assert_eq!(capability["windows"], serde_json::json!(["main"]));
    assert_eq!(
        capability["permissions"],
        serde_json::json!(["core:default"]),
        "solo core:default: sin shell, fs, http, opener ni diálogos"
    );

    let cargo = read("src-tauri/Cargo.toml");
    assert!(
        !cargo.contains("tauri-plugin-"),
        "no se permiten plugins de Tauri"
    );
    for forbidden in ["tauri-plugin-shell", "tauri-plugin-fs", "tauri-plugin-http"] {
        assert!(!cargo.contains(forbidden));
    }
}

#[test]
fn index_carga_el_puente_antes_de_los_modulos_y_sin_inline() {
    let html = read("ui/index.html");
    let theme_position = html
        .find(r#"<script src="/theme.js"></script>"#)
        .expect("index.html debe cargar /theme.js como script clásico");
    let bridge_position = html
        .find(r#"<script src="/bridge.js"></script>"#)
        .expect("index.html debe cargar /bridge.js como script clásico");
    let app_position = html
        .find(r#"<script src="/app.js" type="module"></script>"#)
        .expect("index.html debe cargar /app.js");
    let tabs_position = html.find(r#"<script src="/tabs.js""#).unwrap();
    let diagnostics_position = html.find(r#"<script src="/diagnostics.js""#).unwrap();
    assert!(
        theme_position < app_position,
        "theme.js debe aplicarse antes de montar la interfaz"
    );
    assert!(
        bridge_position < app_position,
        "bridge.js debe ejecutarse antes de que api-client.js resuelva el transporte"
    );
    assert!(app_position < tabs_position && tabs_position < diagnostics_position);

    let script_tags = html.matches("<script").count();
    assert_eq!(script_tags, 5, "theme.js + bridge.js + los tres módulos");
    for chunk in html.split("<script").skip(1) {
        let tag = chunk.split('>').next().unwrap_or_default();
        assert!(
            tag.contains("src="),
            "no se permiten scripts inline en index.html: <script{tag}>"
        );
        let tag_lower = tag.to_ascii_lowercase();
        assert!(!tag_lower.contains("http://") && !tag_lower.contains("https://"));
    }
    assert!(!html.to_ascii_lowercase().contains("javascript:"));
    assert!(!html.contains("unsafe-inline"));
}

#[test]
fn puente_usa_allowlist_de_comandos_y_no_fetch() {
    let bridge = read("ui/bridge.js");
    assert!(bridge.contains("window.__TAURI__"));
    assert!(bridge.contains("window.syspulse"));
    assert!(bridge.contains("syspulse.api"));
    assert!(!bridge.contains("fetch("), "el puente no debe usar fetch");
    assert!(!bridge.contains("XMLHttpRequest"));
    assert!(!bridge.contains("eval("));
    assert!(!bridge.contains("new Function"));

    for command in [
        "get_metrics",
        "kill_process",
        "get_security_status",
        "list_reports",
        "get_report_json",
        "get_report_html",
        "open_report_html",
        "save_report",
        "start_scan",
        "cancel_scan",
        "list_baselines",
        "create_baseline",
        "get_baseline",
    ] {
        assert!(
            bridge.contains(&format!("'{command}'")),
            "bridge.js debe mapear el comando {command}"
        );
        let lib = read("src-tauri/src/lib.rs");
        assert!(
            lib.contains(&format!("commands::{}::{command}", module_of(command))),
            "lib.rs debe registrar {command} en generate_handler"
        );
    }

    fn module_of(command: &str) -> &'static str {
        match command {
            "get_metrics" => "metrics",
            "kill_process" => "processes",
            _ => "security",
        }
    }

    let lib = read("src-tauri/src/lib.rs");
    let handler = lib
        .split("generate_handler![")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .expect("lib.rs debe declarar generate_handler![...]");
    assert_eq!(
        handler.matches("commands::").count(),
        13,
        "solo los 13 comandos de la allowlist"
    );

    // La UI mantiene la regla de v1: solo api-client.js conoce rutas /api y fetch.
    for file in ["ui/app.js", "ui/diagnostics.js", "ui/tabs.js"] {
        let source = read(file);
        assert!(!source.contains("fetch("), "{file} no debe llamar fetch");
        assert!(
            !source.contains("XMLHttpRequest"),
            "{file} no debe usar XMLHttpRequest"
        );
        assert!(
            !source.contains("/api/"),
            "{file} no debe conocer rutas /api directamente"
        );
    }
}
