# AGENTS.md

SysPulse Desktop: versión instalable de SysPulse con **Tauri v2 + Rust**. Frontend HTML/CSS/JS vanilla (sin bundler ni Node), backend Rust con workspace dividido en dominio puro, adaptadores del sistema y shell Tauri. La UI, los comentarios y la documentación están en español; mantené eso al editar.

Este archivo es la guía para cualquier sesión de OpenCode que se abra dentro de `syspulse-desktop/`. El proyecto de referencia v1 vive en `../Proyecto_prueba/` y es **solo lectura**: nunca lo modifiques.

Estado: Hitos 0–2 completados. Pasan al Hito 3: elevación UAC (`--elevated-job`), lock entre procesos, bandeja del sistema, reporte HTML offline y descargas.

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
- El empaquetado (`bundle.active`) sigue desactivado hasta el Hito 4.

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
- `src-tauri/` — shell Tauri v2:
  - `src/lib.rs`: setup, `tracing-subscriber`, registro de los 11 comandos.
  - `src/state.rs`: `AppState { metrics, kills, reports, baselines, scans }`; resuelve raíz de datos, auditoría, TTL y stores de seguridad.
  - `src/paths.rs`: `app_local_data_dir()` con fallback al temporal si Tauri falla.
  - `src/bridge.rs`: `BridgeResponse { ok, status, body }`.
  - `src/commands/{metrics,processes,security}.rs`: comandos finos; los bloqueantes corren en `spawn_blocking`. Seguridad responde con el motor real y `get_report_html` mantiene 501 hasta el Hito 3.
  - `capabilities/default.json`: solo `core:default` para la ventana `main`.
- `ui/` — copia estática de `public/` de v1 más `bridge.js`. Sin bundler, sin `package.json`, sin Node. `diagnostics.js` deshabilita checkboxes de elevación UAC y botones de reporte HTML/descarga con avisos de Hito 3.
- `tests/fixtures/` y `docs/openapi.yaml` — copias literales de v1 verificadas por SHA-256 en `tests/parity/manifest.json` (`src-tauri/tests/parity.rs`).
- `docs/PORTING.md` — mapa de módulos v1 → Rust y estrategia de hitos. `docs/BRIDGE.md` — contrato ruta → comando.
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
- **Seguridad (Hito 2 completado; límites del Hito 3)**: ya rigen IDs de reporte UUID estricto y nombres de baseline `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, ambos contenidos en su directorio; reportes JSON y baselines v2 con migración v1 en `reports/` y `baselines/`; comandos de seguridad reales en `spawn_blocking` con envelope `{ ok, status, body }`; `render` con `textContent`/nodos DOM, nunca `innerHTML` con datos del servidor. Pasan al Hito 3: UAC `--elevated-job` (intercambio sin symlinks y verificado sobre el mismo handle, fallo cerrado si `dev`/`ino` no coinciden o `ino` es 0, temporal exclusivo con `fsync` y techo 180 s), lock atómico entre procesos con `create_new`, metadata y stale recovery que nunca roba un PID vivo, bandeja del sistema, HTML offline autocontenido con CSP por hash y escape de todo dato dinámico, y descargas por IPC. Mientras tanto `get_report_html` responde 501 y la UI deshabilita UAC y enlaces HTML/descarga con aviso de Hito 3.
- **`Proyecto_prueba` intacto**: todo acceso es de lectura. Al cerrar un cambio, `git -C ..\Proyecto_prueba status --porcelain` debe quedar vacío y HEAD en `36ffeb5`.

## Configuración y rutas

- Datos: `%LOCALAPPDATA%\com.tblendinger.syspulse\`. Log de auditoría: `logs\audit.log` dentro de ese directorio, o `SYSPULSE_AUDIT_LOG` si está definida (ruta relativa resuelta contra el directorio actual; vacía usa el default).
- `SYSPULSE_METRICS_TTL_MS` (entero ≥ 0; un valor inválido se loguea y se usa 1000). `SYSPULSE_AUDIT_MAX_BYTES` / `SYSPULSE_AUDIT_MAX_FILES` (enteros ≥ 0; inválidos → default con warning).
- Hito 2: `/api/security/*` responde con el motor real (`reports/` y `baselines/` bajo `%LOCALAPPDATA%\com.tblendinger.syspulse`; `SYSPULSE_MAX_REPORTS` limita el store de reportes). `get_report_html` sigue en 501 `La exportación HTML estará disponible en el Hito 3`; `reportUrl()` de `api-client.js` apunta a rutas HTTP que en escritorio se resolverán en el Hito 3 y `ui/diagnostics.js` no las renderiza. Pasan al Hito 3: UAC `--elevated-job`, lock entre procesos, bandeja del sistema, reporte HTML offline y descargas.

## Testing

- `crates/syspulse-core/tests/`: contratos JSON, métricas (redondeo, top 10, discos, TTL, single-flight, degradación, fallo total no cacheado, `clear`), kill (PIDs inválidos, protección, confirmación, 405 auditado, 404, 403 por nombre/permisos, 500, fallo de `attempt` → 503 sin tocar el proceso, fallo de `result` → respuesta preservada), auditoría (JSONL, esquema/orden, concurrencia, error de escritura, rotación), config.
- `crates/syspulse-diagnostics/tests/`: contratos, rutas/redacción, colectores con fixtures, normalización/baseline/diff, reglas/engine, stores/`ScanManager` y `fixtures_parity.rs` (las 11 fixtures de `tests/fixtures/` procesadas con colectores, normalizador y baseline reales).
- `crates/syspulse-platform/tests/`: `command_runner.rs` (ejecución, timeout, cancelación y entorno reales) y `sysinfo_integration.rs` (métricas reales contra el SO y terminación real de un proceso hijo inocuo auditada en memoria; no usa UAC ni toca procesos del sistema).
- `src-tauri/tests/parity.rs`: SHA-256 de `docs/openapi.yaml` y los 11 fixtures contra `tests/parity/manifest.json`; rutas del contrato presentes en `openapi.yaml` y `api-client.js`.
- `src-tauri/tests/csp_config.rs`: identificador, frontend estático, `withGlobalTauri`, CSP directiva por directiva, ausencia de `unsafe-*`/plugins, capability mínima, orden de scripts en `index.html`, allowlist de `bridge.js`, comandos registrados y ausencia de `fetch`/`/api/` fuera de `api-client.js`.
- Tests de kill/auditoría no deben tocar el log real de `%LOCALAPPDATA%`.

## Definición de terminado

1. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace` y `cargo tauri build --debug --no-bundle` en verde.
2. Si se tocó la UI o la CSP, verificación manual con `cargo tauri dev` (Monitor actualiza, Diagnóstico usa el motor real con checkboxes de UAC y botones HTML/descarga deshabilitados y sus avisos, sin violaciones de CSP en consola, sin pedidos `fetch`).
3. `git -C ..\Proyecto_prueba status --porcelain` vacío y HEAD `36ffeb5`.
4. Actualizar `docs/BRIDGE.md` / `docs/PORTING.md` si cambia el contrato o el mapeo de módulos.
