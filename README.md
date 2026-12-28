# SysPulse Desktop

Aplicación de escritorio para Windows que monitorea en vivo CPU, memoria, discos y procesos, y ejecuta diagnóstico de seguridad local bajo demanda. Construida con Tauri v2 y Rust, sin servidor HTTP, sin Node y sin bundler.

![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D6?logo=windows&logoColor=white)
![Tauri](https://img.shields.io/badge/Tauri-v2-24C8D8?logo=tauri&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-1.100-000000?logo=rust&logoColor=white)
![Versión](https://img.shields.io/badge/versi%C3%B3n-0.1.2-blue)

## Instalación

Los instaladores se publican en la página de [Releases](https://github.com/tblendinger/syspulse-desktop/releases):

- **NSIS** (`SysPulse_<versión>_x64-setup.exe`): instalación por usuario, sin permisos de administrador.
- **MSI** (`SysPulse_<versión>_x64_en-US.msi`): instalador Windows estándar (su compilación requiere la característica opcional VBSCRIPT; detalle en [`docs/RELEASE.md`](docs/RELEASE.md)).

Cada instalador incluye su archivo `.sha256` con el hash SHA-256. Verificá el hash antes de ejecutar el archivo; sin firma de código, SmartScreen puede mostrar un aviso de editor desconocido. Instrucciones de verificación, build local y firma opcional en [`docs/RELEASE.md`](docs/RELEASE.md).

## Capturas

| Monitor (modo oscuro) | Diagnóstico (modo claro) |
|---|---|
| ![SysPulse Monitor en modo oscuro](docs/images/monitor-dark.png) | ![SysPulse Diagnóstico en modo claro](docs/images/diagnostics-light.png) |

## Funcionalidades

- **Monitor en vivo**: CPU, memoria, discos y top 10 de procesos, con caché TTL, single-flight y degradación parcial.
- **Terminación auditada**: confirmación obligatoria, protección de PIDs y nombres críticos, y auditoría JSONL fail-closed con rotación.
- **Diagnóstico `quick` / `full`**: colectores de procesos, red, persistencia, integridad y superficie; normalización, reglas, comparación contra baseline e historial de reportes JSON.
- **Reportes HTML offline**: HTML autocontenido con CSP por hash SHA-256 y escape de todo dato dinámico; apertura y guardado (HTML/JSON) con diálogo nativo.
- **Elevación UAC opcional**: por escaneo o creación de baseline; si se rechaza, el escaneo continúa en modo degradado con la cobertura informada.
- **Bandeja del sistema**: cerrar la ventana la oculta en la bandeja; menú `Abrir` / `Salir` y clic izquierdo para reabrir.
- **Tema claro/oscuro**: alternancia desde la interfaz (`ui/theme.js`) sobre una paleta azul y grafito.

## Seguridad

- CSP estricta: `script-src 'self'`, `style-src 'self'`, sin estilos ni scripts inline, sin `unsafe-*` y sin CDNs ni contenido remoto.
- Capability mínima: `capabilities/default.json` solo con `core:default`; sin plugins de shell, fs, http ni diálogos del sistema.
- Único canal IPC de Tauri con allowlist de comandos; `ui/bridge.js` es el único punto que accede a `window.__TAURI__`.
- Auditoría JSONL fail-closed: si no se puede registrar el intento de terminación, la operación no se ejecuta.
- Lock atómico entre procesos para escaneos y escritura de baselines; los conflictos responden `409` con `code: "locked"`.
- Elevación UAC confinada a `<data_dir>/elevated/<uuid>/`, sin symlinks, con identidad de archivo verificada, escritura atómica, techo de 180 s y limpieza de huérfanos.

## Desarrollo local

Requisitos en Windows: Rust `1.100.1` (fijado en `rust-toolchain.toml`) con `rustfmt` y `clippy`, Microsoft C++ Build Tools + Windows SDK, WebView2 y Tauri CLI 2 (`cargo install tauri-cli --version "^2" --locked`).

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo tauri dev                        # ventana de desarrollo
cargo tauri build --debug --no-bundle  # ejecutable sin instalador
cargo tauri build --bundles nsis,msi   # instaladores NSIS y MSI
```

| Ruta | Contenido |
|---|---|
| `crates/syspulse-core/` | Dominio puro: contratos, métricas, política de kill, auditoría JSONL y configuración. |
| `crates/syspulse-platform/` | Adaptadores del sistema con `sysinfo`, ejecución de comandos e información de host. |
| `crates/syspulse-diagnostics/` | Motor de diagnóstico: colectores, reglas, baseline/diff, stores, lock, job elevado y reporte HTML. |
| `src-tauri/` | Shell Tauri: estado, CSP, comandos IPC, elevación UAC y bandeja del sistema. |
| `ui/` | Frontend estático HTML/CSS/JS: `bridge.js`, `api-client.js`, `app.js`, `diagnostics.js`, `theme.js`. |
| `docs/` | Contrato y documentación técnica: `BRIDGE.md`, `PORTING.md`, `RELEASE.md`, `openapi.yaml`. |
| `.github/workflows/` | CI (`ci.yml`) y publicación de instaladores y checksums (`release.yml`). |
| `tests/` | Fixtures de paridad y manifiesto SHA-256. |

## Datos y variables de entorno

Los datos se guardan en `%LOCALAPPDATA%\com.tblendinger.syspulse\` (el nombre sigue el formato estándar de aplicaciones de Windows/Tauri usando el identificador del proyecto), con reportes y baselines persistidos, auditoría en `logs\audit.log` y trabajos elevados en `elevated\<uuid>\`. Esa carpeta contiene datos de tu equipo; revisá los reportes antes de compartirlos.
SysPulse funciona **100% en local y no envía telemetría ni datos a ningún servidor**

| Variable | Descripción | Default |
|---|---|---|
| `SYSPULSE_AUDIT_LOG` | Ruta alternativa del log de auditoría | `logs\audit.log` en el directorio de datos |
| `SYSPULSE_AUDIT_MAX_BYTES` | Tamaño máximo del log antes de rotar (`0` desactiva) | `5242880` (5 MiB) |
| `SYSPULSE_AUDIT_MAX_FILES` | Cantidad de archivos rotados (`0` desactiva) | `5` |
| `SYSPULSE_METRICS_TTL_MS` | TTL de la caché de métricas en milisegundos | `1000` |
| `SYSPULSE_MAX_REPORTS` | Límite del store de reportes | — |

## Documentación

- [`docs/PORTING.md`](docs/PORTING.md): mapa de módulos y arquitectura.
- [`docs/BRIDGE.md`](docs/BRIDGE.md): contrato de rutas IPC.
- [`docs/RELEASE.md`](docs/RELEASE.md): instaladores, releases, checksums y firma.
- [`AGENTS.md`](AGENTS.md): guía para colaboradores y agentes.
