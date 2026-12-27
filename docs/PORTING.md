# Porting v1 → SysPulse Desktop (Tauri v2 + Rust)

Referencia congelada: `Proyecto_prueba` en `36ffeb5f98f8845d89d6a05dcacb23bd4d2376c6` (tag `v1.0.0`). Ese repo es **solo lectura**. Las copias literales que el escritorio debe conservar (`docs/openapi.yaml` y los 11 fixtures de `tests/fixtures/`) están registradas por SHA-256 en `tests/parity/manifest.json` y verificadas por `src-tauri/tests/parity.rs`.

## Estrategia por hitos

| Hito | Alcance | Estado |
|---|---|---|
| **0** | Estructura del repo, copias de paridad, manifiesto SHA-256, `AGENTS.md`, este documento, CI, repo privado en GitHub. | Hecho |
| **1** | Monitor en vivo + kill auditado + stubs de seguridad: `ui/bridge.js`, `syspulse-core`, `syspulse-platform`, shell Tauri con CSP estricta y comandos reales, tests. | Hecho |
| **2** | Motor de diagnóstico en `syspulse-diagnostics`: colectores, normalización, reglas, baseline v2 con migración v1, motor de escaneo, reportes JSON y baselines persistidos y comandos `/api/security/*` reales. | Hecho |
| **3** | UI de diagnóstico completa y límites diferidos: UAC con `--elevated-job`, lock atómico entre procesos, bandeja del sistema, reporte HTML offline con CSP por hash, descargas por IPC (`open_report_html`/`save_report` con `rfd`), render con `textContent`. | Hecho |
| **4** | Empaquetado e instalación: `bundle.active` con instaladores NSIS/MSI, metadata de Windows (`publisher`, descripciones, NSIS `currentUser`), workflow `.github/workflows/release.yml` (tags `v*`/`workflow_dispatch`, checksums SHA-256, artefactos, GitHub Release y firma opcional vía secrets), íconos finales y `docs/RELEASE.md`. | Hecho |

## Mapa de módulos v1 → Rust

### Núcleo HTTP/servidor

| v1 (`Proyecto_prueba/src/`) | Escritorio | Notas |
|---|---|---|
| `types.ts` | `crates/syspulse-core/src/contracts.rs` | Mismos nombres JSON; `partial`/`issues` se omiten cuando no hay degradación. |
| `metrics.ts` | `crates/syspulse-core/src/metrics.rs` + `crates/syspulse-platform/src/metrics_sysinfo.rs` | El core conserva redondeo, clamp, filtros, TTL, single-flight, `clear()` y política de issues; los adaptadores `sysinfo` reemplazan los comandos de PowerShell/WMI de v1. |
| `processes.ts` | `crates/syspulse-core/src/kill.rs` + `crates/syspulse-platform/src/processes_sysinfo.rs` | `parse_pid`, `CRITICAL_PIDS`/`CRITICAL_NAMES` y el flujo de terminación viven en el core; `sysinfo` aporta lookup/kill. |
| `audit.ts` | `crates/syspulse-core/src/audit.rs` | `FileAuditSink`: JSONL, mismas claves y orden, mutex, rotación 5 MiB/5, tolerancia a fallos de rotación. `origin` siempre `null`. |
| `config.ts` | `crates/syspulse-core/src/config.rs` + `src-tauri/src/state.rs` + `src-tauri/src/paths.rs` | `env_int` con la misma política; TTL inválido → error logueado + fallback 1000; ruta de auditoría `%LOCALAPPDATA%\com.tblendinger.syspulse\logs\audit.log` o `SYSPULSE_AUDIT_LOG`. |
| `server.ts` | `src-tauri/src/bridge.rs`, `src-tauri/src/commands/*.rs`, `ui/bridge.js` | Sin socket HTTP. El handler de kill de v1 se parte en `KillService::handle` (core) + comando `kill_process`; el resto de rutas son comandos finos con envelope `{ ok, status, body }`. |
| `http-utils.ts` | `ui/bridge.js` + `crates/syspulse-core/src/kill.rs` | El parseo de método/ruta/JSON pasa a la allowlist del puente; los mensajes de error HTTP se conservan. |
| `index.ts` | `src-tauri/src/lib.rs` + `src-tauri/src/main.rs` | Arranque: `tracing-subscriber`, `AppState` en `setup`, `generate_handler!` con los 13 comandos, bandeja del sistema (`Abrir`/`Salir` y cierre que oculta la ventana `main`) y despacho CLI `--elevated-job` antes de Tauri en `main.rs`. |
| `logger.ts` | `tracing` + `tracing-subscriber` | Log por stderr (visible con `cargo tauri dev`); el detalle crudo de fallos solo va al log, nunca al payload. |
| `src/security/**` | `crates/syspulse-diagnostics/src/**` + `src-tauri/src/commands/security.rs` | Ver abajo. |
| `public/*` | `ui/*` | Copia literal; únicos cambios: `index.html` carga `/bridge.js` antes de los módulos, `bridge.js` traduce rutas a IPC y `diagnostics.js` habilita checkboxes UAC y exportación HTML/JSON. `ui/api-client.js` es idéntico a v1. |

### Seguridad (Hitos 2 y 3)

El motor vive en `crates/syspulse-diagnostics/` (dominio, colectores, normalización, reglas, baseline, stores, `ScanManager`, lock entre procesos, elevación y reporte HTML) y los adaptadores de sistema en `crates/syspulse-platform/` (`CommandRunner`, `HostInfo`). `src-tauri/src/commands/security.rs` expone los comandos reales con envelope `{ ok, status, body }` y `spawn_blocking`; `src-tauri/src/elevated.rs` implementa el proveedor UAC y el CLI `--elevated-job`. Mapeo:

| v1 | Rust | Invariantes críticas |
|---|---|---|
| `security/store-paths.ts`, `paths.ts`, `report-store.ts`, `baseline-store.ts` | `store_paths.rs`, `paths.rs`, `report_store.rs`, `baseline_store.rs` | Reportes y baselines contenidos en su directorio; UUID estricto y `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. |
| `security/collectors/*`, `normalize.ts`, `platform.ts`, `redact.ts`, `utils.ts` | `collectors/*`, `normalize.rs`, `paths.rs`, `redact.rs`, `util.rs` | Mismos esquemas de datos y redacción; sin comandos shell genéricos desde la UI. |
| `security/rules/*`, `diff.ts`, `baseline.ts`, `schema.ts` | `rules/*`, `diff.rs`, `baseline.rs`, `schema.rs` | Mismos IDs de regla y severidades; los fixtures de `tests/fixtures/` son la referencia de compatibilidad. |
| `security/scan-manager.ts`, `engine.ts`, `coverage.ts`, `types.ts`, `profiles.ts` | `scan_manager.rs`, `engine.rs`, `coverage.rs`, `types.rs`, `profiles.rs` | Mismo estado (`running`, `job`, `lastReport`) y cancelación. |
| `security/process-lock.ts` | `process_lock.rs` + `process_liveness.rs` | Lock atómico entre procesos con `create_new`, metadata y stale recovery que nunca roba un PID vivo; conflicto `409` con `code:"locked"` y `holder`. |
| `security/elevation.ts`, `elevated-job.ts`, `bin.ts`, `cli.ts` | `elevated_job.rs` (diagnostics) + `src-tauri/src/elevated.rs`, `src-tauri/src/main.rs` | UAC y job elevado `--elevated-job`: rutas confinadas sin symlinks, identidad de archivo verificada sobre el mismo handle, escritura atómica con `fsync`, `ShellExecuteExW("runas")`, techo 180 s y limpieza de directorios huérfanos. |
| `security/report-html.ts` | `report_html.rs` + `src-tauri/src/commands/security.rs` | HTML offline autocontenido con CSP por hash SHA-256, escape de todo dato dinámico y descargas por IPC (`open_report_html` con `rfd`, `save_report`). |
| `security/security-api.ts` | `src-tauri/src/commands/security.rs` | Tabla de `docs/BRIDGE.md`. |

Los tests de v1 en `Proyecto_prueba/test/**` (incluidos `test/security/*` y sus fixtures) son la especificación de comportamiento a replicar; las 11 fixtures se validan en `crates/syspulse-diagnostics/tests/fixtures_parity.rs` y `src-tauri/tests/parity.rs`. El Hito 3 quedó cerrado con lock entre procesos, reporte HTML offline y descargas, elevación UAC y bandeja del sistema. El Hito 4 quedó cerrado con empaquetado NSIS/MSI, workflow de release con checksums SHA-256 y firma opcional, e instrucciones en `docs/RELEASE.md`.

## Diferencias deliberadas con v1

- **Transporte**: no hay servidor HTTP, puerto, token Bearer, validación de `Origin`, CORS ni TLS local. El canal es IPC de Tauri con allowlist de comandos y capability `core:default`.
- **Datos**: en v1 el directorio de datos dependía del proyecto; en escritorio es `app_local_data_dir()` (`%LOCALAPPDATA%\com.tblendinger.syspulse`) con fallback a `%TEMP%\syspulse-desktop` si Tauri no puede resolverlo (se loguea el error).
- **Métricas**: `sysinfo` reemplaza PowerShell/CIM. CPU de proceso se divide por la cantidad de CPUs para quedar en 0..100; el warm-up de CPU usa `MINIMUM_CPU_UPDATE_INTERVAL`; discos deduplicados por `fs` y truncados a 4; procesos top 10 por `cpu + mem` excluyendo PID 0 y "System Idle Process".
- **Kill**: `sysinfo::Process::kill()` devuelve `bool` sin errno; si devuelve `false` se reconsulta existencia para responder `404` o `403`. No hay `unauthorized` (no existe auth de transporte), pero el enum de auditoría conserva el valor `unauthorized` por compatibilidad de esquema.
- **Configuración**: `PORT`, `HOST`, `SYSPULSE_TOKEN` y `SYSPULSE_ORIGINS` dejan de aplicar. Se conservan `SYSPULSE_METRICS_TTL_MS`, `SYSPULSE_AUDIT_LOG`, `SYSPULSE_AUDIT_MAX_BYTES` y `SYSPULSE_AUDIT_MAX_FILES`.
- **Bandeja del sistema**: en escritorio cerrar la ventana `main` la oculta en la bandeja (el proceso sigue vivo); el icono de bandeja (feature `tray-icon` de Tauri, solo en Rust sin permisos de frontend) ofrece `Abrir` y `Salir`, y el clic izquierdo reabre la ventana. `capabilities/default.json` sigue en `core:default`.

## Verificación

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo tauri build --debug --no-bundle
cargo tauri build --bundles nsis,msi
```

La paridad de copias se comprueba en `src-tauri/tests/parity.rs`; el procesamiento real de las 11 fixtures con colectores, normalizador y baseline en `crates/syspulse-diagnostics/tests/fixtures_parity.rs`; las guardas de CSP, capability, scripts y allowlist en `src-tauri/tests/csp_config.rs`. Cualquier cambio en `docs/openapi.yaml` o en los fixtures debe venir de una nueva versión de v1 y actualizar `tests/parity/manifest.json` en el mismo commit.
