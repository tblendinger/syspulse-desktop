# AGENTS.md

SysPulse Desktop: versión instalable de SysPulse con **Tauri v2 + Rust**. Frontend HTML/CSS/JS vanilla (sin bundler ni Node), backend Rust con workspace dividido en dominio puro, adaptadores del sistema y shell Tauri. La UI, los comentarios y la documentación están en español; mantené eso al editar.

Este archivo es la guía para cualquier sesión de OpenCode que se abra dentro de `syspulse-desktop/`. El proyecto de referencia v1 vive en `../Proyecto_prueba/` y es **solo lectura**: nunca lo modifiques.

Estado: Hitos 0–4 completados. Empaquetado NSIS/MSI activo, workflow de release en `.github/workflows/release.yml`, firma opcional e íconos finales; instrucciones en `docs/RELEASE.md`.

## Comandos

- Toolchain: Rust `1.100.1` (fijado en `rust-toolchain.toml`) con `rustfmt` y `clippy`, MSVC Build Tools, Windows SDK y WebView2. En esta máquina además hay `tauri-cli 2.13.1`.
- Si `cargo` no se reconoce en una terminal vieja: `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.
- `cargo fmt --all -- --check` — formato.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — lints como errores.
- `cargo test --workspace` — tests unitarios, de integración (sysinfo real + proceso hijo real) y guardas de paridad/CSP.
- `cargo build --workspace --locked` — compila el binario con el frontend embebido (`generate_context!`).
- `cargo tauri dev` — ventana de desarrollo (Tauri CLI usa su dev server integrado sobre `ui/`; no hay `devUrl` ni `beforeDevCommand`).
- `cargo tauri build --debug --no-bundle` / `cargo tauri build --no-bundle` — ejecutable sin instalador.
- `cargo tauri info` — diagnóstico del entorno Tauri.
- `cargo tauri build --bundles nsis,msi` — instaladores NSIS y MSI en `target/release/bundle/{nsis,msi}/` (MSI requiere la característica opcional **VBSCRIPT** de Windows; NSIS no). Detalle de release, checksums y firma opcional en `docs/RELEASE.md`.

## Arquitectura

- `crates/syspulse-core/` — dominio puro, sin Tauri ni `sysinfo`:
  - `contracts.rs`: contrato JSON de métricas (espejo de `src/types.ts` de v1).
  - `metrics.rs`: trait `MetricsSource`, conversión/redondeo/clamp, degradación parcial, `MetricsCollector` con caché TTL y single-flight.
  - `kill.rs`: `parse_pid`, `sanitize_raw_pid`, política de PIDs/nombres protegidos, trait `ProcessControl` y `KillService` (flujo auditado completo).
  - `audit.rs`: `AuditEntry`, `AuditSink`, `MemoryAuditSink`, `FileAuditSink` (JSONL, mutex, rotación).
  - `config.rs`: parsing de entorno (`env_int`), TTL de métricas, ajustes de auditoría, resolución de la ruta del log.
  - `error.rs`: `MetricsUnavailable`, `ConfigError`, `AuditError`, `ControlError`.
- `crates/syspulse-platform/` — adaptadores del sistema operativo con `sysinfo 0.40`:
  - `metrics_sysinfo.rs`: `SysinfoMetricsSource` con `System` persistente (deltas reales de CPU/procesos).
  - `processes_sysinfo.rs`: `SysinfoProcessControl` (lookup/kill; si `kill()` falla, distingue permiso denegado de proceso inexistente; `application_root` solo asciende a un padre con nombre normalizado igual).
  - `command.rs` / `command_windows.rs`: `SystemCommandRunner` sobre `CommandRunner`; `host.rs`: `get_host_info`.
- `crates/syspulse-diagnostics/` — motor de diagnóstico (sin Tauri ni `sysinfo`):
  - `types.rs`, `schema.rs`, `profiles.rs`: DTOs, validación de reportes y perfiles.
  - `collectors/*`: colectores reales de procesos, red, persistencia, integridad y superficie con `CommandRunner` y parsers con paridad de fixtures.
  - `normalize.rs`, `diff.rs`, `baseline.rs`, `rules/*`, `engine.rs`: normalización, diff, baseline v2 con migración v1, reglas y ejecución de escaneos.
  - `report_store.rs`, `baseline_store.rs`, `scan_manager.rs`, `store_paths.rs`, `paths.rs`, `redact.rs`: persistencia en `reports/` y `baselines/`, orquestación y redacción.
  - `process_lock.rs` / `process_liveness.rs`: lock atómico entre procesos (`create_new`, metadata, stale recovery que nunca roba un PID vivo; `409 code:"locked"` con `holder`).
  - `elevated_job.rs` + `engine.rs`: contrato y merges del job elevado (`elevatedModules`, techo 180 s) con `ElevationProvider` opcional y degradación sin provider.
  - `report_html.rs`: HTML offline autocontenido con CSP por hash SHA-256 y escape de todo dato dinámico.
- `src-tauri/` — shell Tauri v2:
  - `src/lib.rs`: setup, `tracing-subscriber`, registro de los 13 comandos y bandeja del sistema (`tray-icon`; menú `Abrir`/`Salir`, clic izquierdo reabre, `CloseRequested` de `main` oculta en bandeja).
  - `src/state.rs`: `AppState { metrics, kills, reports, baselines, scans }`; resuelve raíz de datos, auditoría, TTL, stores de seguridad y proveedor de elevación.
  - `src/elevated.rs`: proveedor UAC `ShellExecuteExW("runas")` con `--elevated-job`, rutas confinadas sin symlinks, identidad de archivo por handle, escritura atómica, timeout 180 s y limpieza de huérfanos; despacho CLI en `src/main.rs`.
  - `src/paths.rs`: `app_local_data_dir()` con fallback al temporal si Tauri falla.
  - `src/bridge.rs`: `BridgeResponse { ok, status, body }`.
  - `src/commands/{metrics,processes,security}.rs`: comandos finos; los bloqueantes corren en `spawn_blocking`. Seguridad responde con el motor real, `get_report_html` devuelve el HTML offline y `open_report_html`/`save_report` usan `rfd`.
  - `capabilities/default.json`: solo `core:default` para la ventana `main`.
- `ui/` — copia estática de `public/` de v1 más `bridge.js`. Sin bundler, sin `package.json`, sin Node. `diagnostics.js` usa checkboxes UAC habilitados y exportación HTML/JSON por IPC (`openReportHtml`/`saveReport`).
- `tests/fixtures/` y `docs/openapi.yaml` — copias literales de v1 verificadas por SHA-256 en `tests/parity/manifest.json` (`src-tauri/tests/parity.rs`).
- `docs/PORTING.md` — mapa de módulos v1 → Rust y estrategia de hitos. `docs/BRIDGE.md` — contrato ruta → comando. `docs/RELEASE.md` — build local de instaladores, tags `v*`, checksums SHA-256, SmartScreen y firma opcional.
- `src-tauri/tests/csp_config.rs` — guardas de CSP, capability, scripts de `index.html`, allowlist del puente y comandos registrados.

## Invariantes heredadas de v1 (no romper)

- **Fail-closed de auditoría**: un kill autorizado escribe `attempt` antes de consultar/terminar el proceso. Si falla `attempt`, responde 503 (`Auditoría no disponible; operación no ejecutada`) y **no se ejecuta** nada. Si falla `result` (o un rechazo), se preserva la respuesta real y el error se loguea.
- **Auditoría JSONL** (`schemaVersion: 1`, `timestamp` ISO-8601 UTC, `requestId` UUID, `action: "kill"`, `phase` `attempt`/`result`, `result`, `status`, `pid`, `rawPid`, `name`, `reason`, `origin`): mismas claves y orden que v1; en escritorio `origin` es siempre `null`. Rotación 5 MiB / 5 archivos (`SYSPULSE_AUDIT_MAX_BYTES`, `SYSPULSE_AUDIT_MAX_FILES`; `0` desactiva), un mutex serializa escrituras y un fallo de rotación se tolera (warning) sin perder la entrada. Los tests nunca escriben el log real: usan `MemoryAuditSink` o directorios temporales.
- **PID estricto**: `parse_pid` acepta solo `^[1-9]\d*$` con valor ≤ `Number.MAX_SAFE_INTEGER`; rechaza signos, decimales, hex, exponentes, ceros a la izquierda, espacios y texto parcial. El segmento crudo del PID viaja sin decodificar desde el puente y se sanitiza (64 caracteres, sin controles) solo para la auditoría.
- **Protección**: se rechazan con 403 el PID propio, el PID padre, los PIDs críticos de la plataforma (`0`/`4` en Windows; `0`/`1` en Linux/macOS) y los nombres críticos normalizados (minúsculas, sin `.exe`, lista `CRITICAL_NAMES`). Un PID > `u32::MAX` se trata como inexistente (404). `confirm === true` es obligatorio siempre en escritorio.
- **Métricas**: cada fuente falla por separado; si falla al menos una, 200 con `partial: true`, `issues` con mensajes seguros y valores neutros para esa fuente; si fallan las cuatro, 503 con `{ok:false, error, issues}`. El detalle crudo solo va al log. Los fallos totales no se cachean. TTL por defecto 1000 ms (`SYSPULSE_METRICS_TTL_MS`); pedidos concurrentes comparten una recolección (single-flight); `clear()` invalida caché y vuelo en curso.
- **Reglas de presentación de métricas**: CPU/RAM/procesos clampeados a 0..100 y redondeados a 1 decimal; se excluyen PID 0 y "System Idle Process"; nombre vacío → `pid <n>`; top 10 por `cpu + mem`; discos deduplicados por `fs`, tamaño > 0, orden descendente por tamaño, máximo 4; `fs` en Windows sin barra final (`C:`).
- **CSP estricta**: `script-src 'self'`, `style-src 'self'`, sin `'unsafe-inline'`, `'unsafe-eval'`, comodines ni contenido remoto; `connect-src 'self' ipc: http://ipc.localhost` es el único agregado sobre v1 para el IPC de Tauri. No desactivar `dangerousDisableAssetCspModification` ni tocar la CSP para "que funcione". Tauri agrega hashes/nonces propios a sus scripts inyectados.
- **Sin servidor HTTP**: no hay `PORT`, `HOST`, tokens Bearer, validación de `Origin`, CORS ni socket. El único canal es el IPC de Tauri con allowlist de comandos. No agregar plugins `shell`, `fs`, `http`, `opener` ni diálogos; `capabilities/default.json` debe quedar en `core:default`.
- **Puente**: `ui/bridge.js` es script clásico cargado **antes** que los módulos (api-client resuelve el transporte al importarse), único lugar que usa `window.__TAURI__`, hace allowlist de rutas y devuelve siempre `{ ok, status, body }`; nunca `fetch`. `ui/api-client.js` es el único módulo que conoce rutas `/api/*`; `app.js`, `diagnostics.js` y `tabs.js` no llaman `fetch`.
- **Seguridad (Hitos 2 y 3 completados)**: rigen IDs de reporte UUID estricto y nombres de baseline `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, ambos contenidos en su directorio; reportes JSON y baselines v2 con migración v1 en `reports/` y `baselines/`; comandos de seguridad reales en `spawn_blocking` con envelope `{ ok, status, body }`; `render` con `textContent`/nodos DOM, nunca `innerHTML` con datos del servidor. UAC `--elevated-job` con intercambio sin symlinks verificado sobre el mismo handle (fallo cerrado si `dev`/`ino` no coinciden o `ino` es 0), temporal exclusivo con `fsync` y techo 180 s; lock atómico entre procesos con `create_new`, metadata y stale recovery que nunca roba un PID vivo; HTML offline autocontenido con CSP por hash y escape de todo dato dinámico; descargas/apertura por IPC (`open_report_html`/`save_report` con `rfd`); bandeja del sistema solo en Rust (`tray-icon`), sin permisos de frontend. El Hito 3 está cerrado. Hito 4 completado: `bundle.active` con targets `nsis`/`msi`, instalación NSIS `currentUser`, metadatos de Windows, workflow `.github/workflows/release.yml` (tags `v*`/`workflow_dispatch`, checksums SHA-256, artefactos, GitHub Release y firma opcional vía secrets) y `docs/RELEASE.md`.
- **`Proyecto_prueba` intacto**: todo acceso es de lectura. Al cerrar un cambio, `git -C ..\Proyecto_prueba status --porcelain` debe quedar vacío y HEAD en `36ffeb5`.

## Configuración y rutas

- Datos: `%LOCALAPPDATA%\com.tblendinger.syspulse\`. Log de auditoría: `logs\audit.log` dentro de ese directorio, o `SYSPULSE_AUDIT_LOG` si está definida (ruta relativa resuelta contra el directorio actual; vacía usa el default).
- `SYSPULSE_METRICS_TTL_MS` (entero ≥ 0; un valor inválido se loguea y se usa 1000). `SYSPULSE_AUDIT_MAX_BYTES` / `SYSPULSE_AUDIT_MAX_FILES` (enteros ≥ 0; inválidos → default con warning).
- Hitos 2–3: `/api/security/*` responde con el motor real (`reports/` y `baselines/` bajo `%LOCALAPPDATA%\com.tblendinger.syspulse`; `SYSPULSE_MAX_REPORTS` limita el store de reportes), el lock entre procesos evita escaneos concurrentes (`409`), `get_report_html` devuelve el HTML offline autocontenido y `open_report_html`/`save_report` operan con `rfd` por IPC. UAC `--elevated-job` trabaja bajo `<data_dir>/elevated/<uuid>/` con `job.json`/`out.json`. El cierre de la ventana `main` la oculta en la bandeja; `Salir` desde la bandeja termina el proceso. Hito 4: instaladores NSIS/MSI (`cargo tauri build --bundles nsis,msi`), release en tags `v*` y verificación de checksums/firma documentadas en `docs/RELEASE.md`.

## Testing

- `crates/syspulse-core/tests/`: contratos JSON, métricas (redondeo, top 10, discos, TTL, single-flight, degradación, fallo total no cacheado, `clear`), kill (PIDs inválidos, protección, confirmación, 405 auditado, 404, 403 por nombre/permisos, 500, fallo de `attempt` → 503 sin tocar el proceso, fallo de `result` → respuesta preservada), auditoría (JSONL, esquema/orden, concurrencia, error de escritura, rotación), config.
- `crates/syspulse-diagnostics/tests/`: contratos, rutas/redacción, colectores con fixtures, normalización/baseline/diff, reglas/engine, stores/`ScanManager`, `process_lock`, `elevated_job`, `report_html` y `fixtures_parity.rs` (las 11 fixtures de `tests/fixtures/` procesadas con colectores, normalizador y baseline reales).
- `crates/syspulse-platform/tests/`: `command_runner.rs` (ejecución, timeout, cancelación y entorno reales) y `sysinfo_integration.rs` (métricas reales contra el SO y terminación real de un proceso hijo inocuo auditada en memoria; no usa UAC ni toca procesos del sistema).
- `src-tauri/tests/parity.rs`: SHA-256 de `docs/openapi.yaml` y los 11 fixtures contra `tests/parity/manifest.json`; rutas del contrato presentes en `openapi.yaml` y `api-client.js`.
- `src-tauri/tests/csp_config.rs`: identificador, frontend estático, `withGlobalTauri`, CSP directiva por directiva, ausencia de `unsafe-*`/plugins, capability mínima, orden de scripts en `index.html`, allowlist de `bridge.js`, comandos registrados y ausencia de `fetch`/`/api/` fuera de `api-client.js`.
- `src-tauri/src/elevated.rs` y `commands/security.rs`: tests unitarios de rutas/CLI, escritura atómica, HTML offline, validaciones y estados de error; nunca lanzan UAC real.
- Tests de kill/auditoría no deben tocar el log real de `%LOCALAPPDATA%`.

## Definición de terminado

1. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace` y `cargo tauri build --debug --no-bundle` sin errores; para release, `cargo tauri build --bundles nsis,msi` (o solo `nsis` si no hay VBSCRIPT).
2. Si se tocó la UI o la CSP, verificación manual con `cargo tauri dev` (Monitor actualiza, Diagnóstico usa el motor real con checkboxes de UAC habilitados, reportes HTML/JSON exportables y descargables por IPC, bandeja del sistema operativa, sin violaciones de CSP en consola ni pedidos `fetch`).
3. `git -C ..\Proyecto_prueba status --porcelain` vacío y HEAD `36ffeb5`.
4. Actualizar `docs/BRIDGE.md` / `docs/PORTING.md` si cambia el contrato o el mapeo de módulos.
