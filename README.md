# SysPulse Desktop

Versión instalable de **SysPulse** (monitor local de CPU, RAM, discos y top 10 de procesos + diagnóstico de seguridad) construida con **Tauri v2 + Rust**. La UI es la misma de la versión web v1, servida como assets embebidos: sin servidor HTTP, sin Node y sin bundler.

Estado actual: **Hitos 0–4 completados**. Incluye instaladores NSIS/MSI, workflow de release en GitHub Actions, firma opcional e íconos finales. Ver [`docs/RELEASE.md`](docs/RELEASE.md).

## Funcionalidad

- **Monitor en vivo**: métricas de CPU, memoria, discos y top 10 de procesos con caché TTL, single-flight y degradación parcial.
- **Terminación de procesos**: confirmación obligatoria, protección de PIDs/nombres críticos y auditoría JSONL fail-closed con rotación.
- **Diagnóstico de seguridad**: perfiles `quick` y `full`, colectores de procesos, red, persistencia, integridad y superficie; normalización, reglas, diff y baselines v2 con migración desde v1; reportes JSON persistidos.
- **Reportes HTML offline**: HTML autocontenido con CSP estricta por hash SHA-256 y escape de todo dato dinámico; apertura y guardado (HTML/JSON) por IPC con diálogo nativo.
- **Elevación UAC**: job elevado `--elevated-job` con `ShellExecuteExW("runas")`, rutas confinadas sin symlinks, identidad de archivo verificada sobre el mismo handle, escritura atómica, techo de 180 s y limpieza de directorios huérfanos.
- **Lock entre procesos**: exclusión atómica (`create_new`) con metadata y stale recovery que nunca roba un PID vivo; conflicto `409` con `code: "locked"` y `holder`.
- **Bandeja del sistema**: cerrar la ventana `main` la oculta en la bandeja; menú `Abrir` / `Salir` y clic izquierdo para reabrir. Implementada solo en Rust (`tray-icon`), sin permisos nuevos en `capabilities/default.json` (`core:default`).

## Requisitos (Windows)

- Rust estable `1.100.1` vía rustup, con `rustfmt` y `clippy` (`rust-toolchain.toml`).
- Microsoft C++ Build Tools + Windows SDK (MSVC).
- WebView2 Runtime.
- Tauri CLI 2: `cargo install tauri-cli --version "^2" --locked`.
- Para el instalador MSI: característica opcional **VBSCRIPT** de Windows; NSIS no la requiere (detalle en [`docs/RELEASE.md`](docs/RELEASE.md)).

Si `cargo` no aparece en una terminal abierta antes de instalar rustup:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
```

## Comandos

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo tauri dev                        # ventana de desarrollo
cargo tauri build --debug --no-bundle  # ejecutable sin instalador
cargo tauri build --bundles nsis,msi   # instaladores NSIS y MSI
```

## Estructura

| Ruta | Contenido |
|---|---|
| `crates/syspulse-core/` | Dominio puro: contratos, métricas (TTL/single-flight/degradación), política de kill, auditoría JSONL, config. |
| `crates/syspulse-platform/` | Adaptadores del sistema: `sysinfo` para métricas y procesos, ejecución de comandos con timeout/cancelación e info de host. |
| `crates/syspulse-diagnostics/` | Motor de diagnóstico: colectores, normalización, reglas, baseline/diff, stores, `ScanManager`, lock entre procesos, job elevado y reporte HTML offline. |
| `src-tauri/` | Shell Tauri: estado, CSP, comandos de métricas/procesos/seguridad, elevación UAC, bandeja del sistema, capability mínima. |
| `ui/` | UI estática de v1 + `bridge.js` (puente `window.syspulse.api.send` y `window.syspulse.reports` → IPC). |
| `docs/` | `openapi.yaml` (copia de v1), `PORTING.md` (mapa de módulos e hitos), `BRIDGE.md` (contrato ruta → comando), `RELEASE.md` (instaladores, releases, checksums y firma). |
| `.github/workflows/` | `ci.yml` (fmt/clippy/tests) y `release.yml` (instaladores NSIS/MSI, checksums SHA-256, artefactos y GitHub Release en tags `v*`). |
| `tests/` | Fixtures de v1 y manifiesto SHA-256 de paridad. |

## Seguridad y diagnóstico

- El motor de diagnóstico vive en `crates/syspulse-diagnostics/` y responde por IPC (`get_security_status`, `list_reports`, `get_report_json`, `get_report_html`, `open_report_html`, `save_report`, `start_scan`, `cancel_scan`, `list_baselines`, `create_baseline`, `get_baseline`).
- Reportes JSON y baselines se guardan en `reports/` y `baselines/` bajo el directorio de datos; IDs de reporte UUID estricto y nombres de baseline `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` confinados a su directorio.
- `--elevated-job <job> <out>` ejecuta el job elevado headless antes de iniciar Tauri y trabaja bajo `<data_dir>/elevated/<uuid>/` con `job.json` y `out.json`.
- La UI no usa `fetch` ni `reportUrl()` para abrir/descargar reportes: todo pasa por el puente IPC y `rfd`.
- Contrato completo de comandos en [`docs/BRIDGE.md`](docs/BRIDGE.md); mapa v1 → Rust en [`docs/PORTING.md`](docs/PORTING.md).

## Datos y configuración

- Datos: `%LOCALAPPDATA%\com.tblendinger.syspulse\` (fallback a `%TEMP%\syspulse-desktop` si Tauri no puede resolverlo); auditoría en `logs\audit.log`.
- `SYSPULSE_AUDIT_LOG`: ruta alternativa del log.
- `SYSPULSE_AUDIT_MAX_BYTES` (default 5 MiB) y `SYSPULSE_AUDIT_MAX_FILES` (default 5); `0` desactiva la rotación.
- `SYSPULSE_METRICS_TTL_MS` (default 1000).
- `SYSPULSE_MAX_REPORTS`: límite del store de reportes.

## Instaladores y releases

- `bundle.active` está activo con targets `nsis` y `msi`, instalación NSIS por usuario (`currentUser`, sin UAC) y metadatos de Windows completos.
- Publicación con tag `v*` o `workflow_dispatch`: `.github/workflows/release.yml` compila, genera checksums `.sha256`, sube artefactos y crea el GitHub Release en tags.
- Firma de código opcional e instrucciones para build local y verificación de SHA-256 en [`docs/RELEASE.md`](docs/RELEASE.md).

Más detalles para agentes y colaboradores en [`AGENTS.md`](AGENTS.md).
