# Puente UI ↔ Tauri

En escritorio no hay servidor HTTP: la UI habla con Rust por el IPC de Tauri. `ui/bridge.js` traduce el contrato de rutas `/api/*` (el mismo de v1, documentado en `docs/openapi.yaml`) a los comandos permitidos y devuelve siempre un envelope con la forma del transporte HTTP:

```json
{ "ok": true, "status": 200, "body": { } }
```

- `ok` es `true` solo para estados `200..299`.
- Un error de protocolo o un `invoke` rechazado se traduce a `{ ok: false, status: 500, body: { ok: false, error: "Error interno de la aplicación" } }`.
- `ui/api-client.js` resuelve `window.syspulse.api.send` una sola vez al importarse; por eso `bridge.js` es un script clásico que se carga en `index.html` **antes** que los módulos. Si `window.__TAURI__` no existe (por ejemplo, la UI abierta en un navegador), el puente no se instala y `api-client.js` usa su `fetch` de siempre.
- `api-client.js` es el único módulo de la UI que conoce rutas `/api/*`. `app.js`, `diagnostics.js` y `tabs.js` pasan por él.

## Sin autenticación de transporte

En v1 el servidor HTTP validaba token Bearer, `Origin` y CORS porque escuchaba en la red local. En escritorio no hay socket, ni puerto, ni token, ni cabecera `Origin`: el único cliente posible es el contenido embebido en la ventana `main`, con CSP `connect-src 'self' ipc: http://ipc.localhost` y una capability que solo concede `core:default`. La autorización real vive en los comandos: allowlist de rutas, validación de argumentos, `{"confirm": true}` obligatorio y auditoría fail-closed. `bridge.js` es la única pieza que referencia `window.__TAURI__`.

## Tabla de rutas

| Ruta (método) | Comando Tauri | Argumentos JS | Respuesta (Hitos 1–3) |
|---|---|---|---|
| `GET /api/metrics` | `get_metrics` | — | `200` snapshot (`cpu`, `memory`, `disks`, `processes`, opcionales `partial`/`issues`) o `503 { ok:false, error, issues }` si fallan las cuatro fuentes. |
| `POST /api/processes/{rawPid}/kill` | `kill_process` | `rawPid`, `method`, `body` | `200 { ok:true, pid, name }`; `400` PID inválido; `403` falta confirmación / protegido / sin permisos; `404` inexistente; `405` método distinto de POST; `503` auditoría no disponible; `500` error interno. |
| `GET /api/security/status` | `get_security_status` | — | `200 { ok:true, running, job, lastReport }`. |
| `GET /api/security/reports?limit=N` | `list_reports` | `limit` (`null` si ausente → 20) | `200 { ok:true, reports:[...] }`; `400 "limit debe ser un entero entre 1 y 100"`. |
| `GET /api/security/reports/{id}/json` | `get_report_json` | `id` | `200` reporte; `400 "ID de reporte inválido"`; `404 "Reporte no encontrado"`. |
| `GET /api/security/reports/{id}/html` | `get_report_html` | `id` | `200` HTML offline autocontenido con CSP por hash; `400 "ID de reporte inválido"`; `404 "Reporte no encontrado"`. |
| `POST /api/security/scan` | `start_scan` | `body` | `202` inicio (`scanId`, `status`, `kind`, `profile`, `baseline`, `startedAt`); `400` validaciones; `404 "Baseline no encontrado"`; `409` escaneo en curso (incluye `code:"locked"` y `holder` si otra instancia tiene el lock). |
| `POST /api/security/cancel` | `cancel_scan` | — | `200 { ok:true, scanId, status:"cancelling" }`; `409 "No hay un diagnóstico en curso"`. |
| `GET /api/security/baselines` | `list_baselines` | — | `200 { ok:true, baselines:[...] }`. |
| `POST /api/security/baselines` | `create_baseline` | `body` | `202` inicio (`name` ausente → hostname); `400` validaciones; `409` baseline existente o escaneo en curso. |
| `GET /api/security/baselines/{name}` | `get_baseline` | `name` | `200 { ok:true, baseline }`; `400 "Nombre de baseline inválido"`; `404 "Baseline no encontrado"`. |

Además del contrato `/api/*`, la UI usa `window.syspulse.reports` (definido por `bridge.js`) para dos comandos de escritorio sin equivalente HTTP: `open_report_html` (abre el HTML del reporte con el visor del sistema vía `rfd`) y `save_report` (guarda el HTML o el JSON con diálogo nativo `rfd`), ambos con validación de ID/formato en Rust. Los checkboxes de elevación UAC quedan habilitados y viajan como `elevate` en `start_scan` y `create_baseline` (`--elevated-job` con UAC en Windows).

## Detalles del puente

- **Ruta de kill**: se reconoce con `^/api/processes/([^/]+)/kill$` sobre `url.pathname` y se deriva **sea cual sea el método**, para que un `405` también quede auditado en Rust. El segmento del PID viaja crudo (como lo entrega `URL`, sin `decodeURIComponent`) y `parse_pid` lo rechaza si no es `^[1-9]\d*$`; así `12%30` no se decodifica a `120`. El puente no hace `encodeURIComponent` adicional: `api-client.js` ya envía el PID codificado.
- **Query strings**: solo `?limit=N` se usa (se pasa el string crudo o `null`; la validación y el rango viven en Rust). Cualquier otro parámetro se ignora, incluido `?download=1` de `reportUrl()`. En escritorio la UI no usa `reportUrl()` para abrir/descargar: los botones de reporte pasan por `openReportHtml`/`saveReport` sobre `window.syspulse.reports` (IPC con `rfd`, sin navegación ni descarga HTTP).
- **Validaciones que viven en Rust**: `limit` entero 1..=100 (acepta número o string numérico), UUID `8-4-4-4-12` hexadecimal (case-insensitive) y nombre de baseline `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. Los mensajes de error son idénticos a los de `src/security/security-api.ts` de v1.
- **Métodos**: cada ruta acepta solo su verbo; cualquier otro devuelve `405 { ok:false, error:"Method Not Allowed" }` sin invocar ningún comando (salvo kill, que audita el `405`).
- **Rutas desconocidas**: `404 { ok:false, error:"Ruta no encontrada" }`.
- **URLs absolutas**: se resuelven contra una base ficticia (`http://syspulse.invalid`) y se usa solo `pathname`, de modo que un path con esquema/host no puede redirigir el puente a otro destino.
- **Hito 3 completado**: `get_security_status`, `list_reports`, `get_report_html`, `get_report_json`, `start_scan`, `cancel_scan`, `list_baselines`, `create_baseline` y `get_baseline` conservan firmas y argumentos; suman `open_report_html` y `save_report` por IPC. Quedan implementados el reporte HTML offline, las descargas/apertura por IPC, el lock entre procesos, la elevación UAC (`--elevated-job` con `ShellExecuteExW("runas")`) y la bandeja del sistema (en Rust, sin permisos nuevos en `capabilities/default.json`, que sigue en `core:default`). Solo resta el Hito 4 (instaladores NSIS/MSI, firma e íconos finales). Si se agrega o renombra una ruta hay que actualizar `docs/openapi.yaml`, `ui/bridge.js`, `src-tauri/src/commands/`, `src-tauri/src/lib.rs`, este documento y los tests de `src-tauri/tests/csp_config.rs` y `parity.rs`.
