# Porting v1 → SysPulse Desktop (Tauri v2 + Rust)

Referencia congelada: `Proyecto_prueba` en `36ffeb5f98f8845d89d6a05dcacb23bd4d2376c6` (tag `v1.0.0`). Ese repo es **solo lectura**. Las copias literales que el escritorio debe conservar (`docs/openapi.yaml` y los 11 fixtures de `tests/fixtures/`) están registradas por SHA-256 en `tests/parity/manifest.json` y verificadas por `src-tauri/tests/parity.rs`.

## Estrategia por hitos

| Hito | Alcance | Estado |
|---|---|---|
| **0** | Estructura del repo, copias de paridad, manifiesto SHA-256, `AGENTS.md`, este documento, CI, repo privado en GitHub. | Hecho |
| **1** | Monitor en vivo + kill auditado + stubs de seguridad: `ui/bridge.js`, `syspulse-core`, `syspulse-platform`, shell Tauri con CSP estricta y comandos reales, tests. | Hecho |
| **2** | Motor de diagnóstico: colectores, reglas, baseline, motor de escaneo, reportes JSON/HTML y baselines detrás de los comandos ya existentes (hoy 501). Incluye lock de proceso, intercambio UAC verificado y HTML offline con CSP por hash. | Pendiente |
| **3** | UI de diagnóstico completa en escritorio: estados reales, descarga/apertura de reportes por IPC (hoy `reportUrl()` apunta a rutas HTTP sin resolver), render con `textContent`. | Pendiente |
| **4** | Empaquetado e instalación: activar `bundle`, NSIS/MSI, iconos, firma/versionado, verificaciones en máquina limpia. | Pendiente |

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
| `index.ts` | `src-tauri/src/lib.rs` | Arranque: `tracing-subscriber`, `AppState` en `setup`, `generate_handler!` con los 11 comandos. |
| `logger.ts` | `tracing` + `tracing-subscriber` | Log por stderr (visible con `cargo tauri dev`); el detalle crudo de fallos solo va al log, nunca al payload. |
| `src/security/**` | Pendiente (Hito 2) | Ver abajo. |
| `public/*` | `ui/*` | Copia literal; único cambio: `index.html` carga `/bridge.js` antes de los módulos. `ui/api-client.js` es idéntico a v1. |

### Seguridad (Hito 2, aún no portado)

La API de `src/security/security-api.ts` ya está reflejada como stubs en `src-tauri/src/commands/security.rs` (validaciones y mensajes idénticos; lecturas vacías; escrituras 501). El mapeo previsto:

| v1 | Rust previsto | Invariantes críticas |
|---|---|---|
| `security/store-paths.ts`, `paths.ts` | Módulo de rutas de datos | Reportes y baselines contenidos en su directorio; UUID estricto y `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. |
| `security/process-lock.ts` | Lock de escaneo | `create_new`, metadata y stale recovery que nunca roba un PID vivo. |
| `security/elevation.ts`, `elevated-job.ts`, `bin.ts`, `cli.ts` | Elevación UAC y job elevado | Intercambio sin symlinks, verificado sobre el mismo handle; fallo cerrado si `dev`/`ino` no coinciden o `ino` es 0; temporal exclusivo con `fsync` y techo 180 s. |
| `security/scan-manager.ts`, `engine.ts`, `coverage.ts` | Orquestación de escaneo | Mismo estado (`running`, `job`, `lastReport`) y cancelación. |
| `security/collectors/*`, `normalize.ts`, `platform.ts`, `redact.ts`, `utils.ts` | Colectores y normalización | Mismos esquemas de datos y redacción; sin comandos shell genéricos desde la UI. |
| `security/rules/*`, `diff.ts`, `baseline.ts`, `baseline-store.ts`, `schema.ts` | Reglas, diff y baselines | Mismos IDs de regla y severidades; los fixtures de `tests/fixtures/` son la referencia de compatibilidad. |
| `security/report-html.ts`, `report-store.ts` | Reportes JSON/HTML | HTML offline autocontenido, CSP por hash, escape de todo dato dinámico. |
| `security/types.ts`, `profiles.ts`, `security-api.ts` | DTOs y comandos | Tabla de `docs/BRIDGE.md`. |

Los tests de v1 en `Proyecto_prueba/test/**` (incluidos `test/security/*` y sus fixtures) son la especificación de comportamiento a replicar; los fixtures ya están copiados en `tests/fixtures/`.

## Diferencias deliberadas con v1

- **Transporte**: no hay servidor HTTP, puerto, token Bearer, validación de `Origin`, CORS ni TLS local. El canal es IPC de Tauri con allowlist de comandos y capability `core:default`.
- **Datos**: en v1 el directorio de datos dependía del proyecto; en escritorio es `app_local_data_dir()` (`%LOCALAPPDATA%\com.tblendinger.syspulse`) con fallback a `%TEMP%\syspulse-desktop` si Tauri no puede resolverlo (se loguea el error).
- **Métricas**: `sysinfo` reemplaza PowerShell/CIM. CPU de proceso se divide por la cantidad de CPUs para quedar en 0..100; el warm-up de CPU usa `MINIMUM_CPU_UPDATE_INTERVAL`; discos deduplicados por `fs` y truncados a 4; procesos top 10 por `cpu + mem` excluyendo PID 0 y "System Idle Process".
- **Kill**: `sysinfo::Process::kill()` devuelve `bool` sin errno; si devuelve `false` se reconsulta existencia para responder `404` o `403`. No hay `unauthorized` (no existe auth de transporte), pero el enum de auditoría conserva el valor `unauthorized` por compatibilidad de esquema.
- **Configuración**: `PORT`, `HOST`, `SYSPULSE_TOKEN` y `SYSPULSE_ORIGINS` dejan de aplicar. Se conservan `SYSPULSE_METRICS_TTL_MS`, `SYSPULSE_AUDIT_LOG`, `SYSPULSE_AUDIT_MAX_BYTES` y `SYSPULSE_AUDIT_MAX_FILES`.

## Verificación

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo tauri build --debug --no-bundle
```

La paridad de copias se comprueba en `src-tauri/tests/parity.rs`; las guardas de CSP, capability, scripts y allowlist en `src-tauri/tests/csp_config.rs`. Cualquier cambio en `docs/openapi.yaml` o en los fixtures debe venir de una nueva versión de v1 y actualizar `tests/parity/manifest.json` en el mismo commit.
