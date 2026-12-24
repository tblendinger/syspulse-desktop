# SysPulse Desktop

Versión instalable de **SysPulse** (monitor local de CPU, RAM, discos y top 10 de procesos + diagnóstico de seguridad) construida con **Tauri v2 + Rust**. La UI es la misma de la versión web v1, servida como assets embebidos: sin servidor HTTP, sin Node y sin bundler.

Estado actual: **Hito 0 + Hito 1** — monitor en vivo, terminación de procesos con confirmación y auditoría JSONL, y stubs de la API de diagnóstico (el motor de seguridad llega en el Hito 2).

## Requisitos (Windows)

- Rust estable `1.100.1` vía rustup, con `rustfmt` y `clippy` (`rust-toolchain.toml`).
- Microsoft C++ Build Tools + Windows SDK (MSVC).
- WebView2 Runtime.
- Tauri CLI 2: `cargo install tauri-cli --version "^2" --locked`.
- Para el Hito 4 (MSI): característica opcional **VBSCRIPT** de Windows; NSIS no la requiere.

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
```

## Estructura

| Ruta | Contenido |
|---|---|
| `crates/syspulse-core/` | Dominio puro: contratos, métricas (TTL/single-flight/degradación), política de kill, auditoría JSONL, config. |
| `crates/syspulse-platform/` | Adaptadores `sysinfo` de métricas y control de procesos. |
| `src-tauri/` | Shell Tauri: estado, configuración IPC y CSP, comandos, capability mínima. |
| `ui/` | UI estática de v1 + `bridge.js` (puente `window.syspulse.api.send` → IPC). |
| `docs/` | `openapi.yaml` (copia de v1), `PORTING.md` (mapa de módulos e hitos), `BRIDGE.md` (contrato ruta → comando). |
| `tests/` | Fixtures de v1 y manifiesto SHA-256 de paridad. |

## Datos y configuración

- Datos: `%LOCALAPPDATA%\com.tblendinger.syspulse\`; auditoría en `logs\audit.log`.
- `SYSPULSE_AUDIT_LOG`: ruta alternativa del log.
- `SYSPULSE_AUDIT_MAX_BYTES` (default 5 MiB) y `SYSPULSE_AUDIT_MAX_FILES` (default 5); `0` desactiva la rotación.
- `SYSPULSE_METRICS_TTL_MS` (default 1000).

Más detalles para agentes y colaboradores en [`AGENTS.md`](AGENTS.md).
