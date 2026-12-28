# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Usuario principal (inferido de la documentación de v1 y del escritorio; no hubo entrevista):** usuario técnico de Windows (desarrollador, administrador o usuario avanzado) que opera su propio equipo y necesita inspeccionar el consumo de recursos y revisar la postura de seguridad local sin depender de un servicio en la nube.
- **Uso secundario (inferido):** auditoría puntual de equipos Windows personales o de trabajo, con reportes exportables para archivo o revisión posterior.
- La UI, los mensajes y la documentación están en español; el producto se comunica en un registro técnico y directo (voseo rioplatense en la documentación de v1).

## Product Purpose

SysPulse Desktop es la versión instalable para Windows de **SysPulse**, un monitor local de recursos y una herramienta de diagnóstico de seguridad **bajo demanda**:

- **Monitor en vivo:** CPU, memoria RAM, discos y top 10 de procesos, con filtro por nombre y terminación de procesos auditada.
- **Diagnóstico y baseline:** escaneos `quick` y `full`, findings con severidad y filtros, comparación contra un baseline sano, historial de reportes y exportación JSON/HTML offline.

Existe para llevar la misma experiencia y el mismo motor de diagnóstico de SysPulse v1 a una aplicación de escritorio instalable (NSIS/MSI) sin servidor HTTP, sin Node y sin bundler. El éxito significa: métricas confiables, diagnóstico explicable y repetible, operaciones destructivas protegidas y auditadas, y reportes que se pueden guardar y revisar sin conexión.

## Positioning

- **Diagnóstico explicable, no veredictos:** SysPulse no es un antivirus residente; corre cuando se lo pide, explica qué señal disparó cada alerta, cómo verificarla y compara el resultado contra un baseline para detectar cambios. No emite veredictos absolutos de malware ni remedia automáticamente.
- **Escritorio local y de mínimo privilegio:** reemplaza el servidor HTTP de v1 por IPC de Tauri con allowlist de comandos, CSP estricta, capability mínima y sin plugins de shell/fs/http; corre como usuario estándar y pide UAC solo de forma puntual y opcional.
- **Fail-closed en lo delicado:** la terminación de procesos escribe auditoría JSONL antes de ejecutar y se bloquea si la auditoría no está disponible; los PIDs y nombres críticos están protegidos.
- **Paridad verificada con v1:** el contrato y el comportamiento del motor de seguridad se validan contra fixtures y un manifiesto SHA-256; las diferencias deliberadas están documentadas.

## Operating Context

- **Entorno:** Windows 10/11 con WebView2. Instalación por usuario con NSIS (`currentUser`, sin UAC) o MSI; también hay build de desarrollo (`cargo tauri dev`) y ejecutable sin instalador.
- **Datos:** `%LOCALAPPDATA%\com.tblendinger.syspulse\` (reportes y baselines persistidos, log de auditoría en `logs\audit.log`, trabajos elevados bajo `elevated\<uuid>\`). El directorio contiene datos de la máquina; los reportes y baselines deben revisarse antes de compartirse.
- **Bandeja del sistema:** cerrar la ventana `main` la oculta en la bandeja; el menú ofrece `Abrir` y `Salir`, y el clic izquierdo reabre.
- **Flujo recomendado de diagnóstico:** auditoría en frío sin baseline → revisar findings y confirmar falsos positivos → crear/actualizar baseline → diffs periódicos → exportar HTML para archivo.
- **Elevación UAC:** opcional por escaneo o creación de baseline; si el prompt se rechaza, el escaneo continúa degradado y el motivo queda en `elevation` y `coverage`.
- **Concurrencia:** un lock atómico entre procesos impide escaneos o escrituras de baseline simultáneas (`409` con `code: "locked"` y `holder` en IPC); la cancelación deja el lock tomado hasta que el trabajo termina.
- **Uso del producto:** la app es de escritorio; no hay superficie web pública, landing ni documentación de marketing en el repositorio.

## Capabilities and Constraints

- **Capacidades confirmadas:** monitor en vivo con caché TTL (1000 ms por defecto), single-flight y degradación parcial; kill con confirmación obligatoria, protección de PIDs/nombres críticos y auditoría JSONL fail-closed con rotación (5 MiB / 5 archivos); diagnóstico con cinco colectores (procesos, red, persistencia, integridad, superficie); perfiles `quick` (procesos + red + superficie, 3 min) y `full` (agrega persistencia + integridad, 5 min); normalización, reglas, diff, baseline v2 con migración desde v1; reportes JSON y HTML offline autocontenido con CSP por hash SHA-256 y escape de todo dato dinámico; apertura/guardado de reportes por diálogo nativo (`rfd`) vía IPC; job elevado `--elevated-job` con techo de 180 s y limpieza de huérfanos; bandeja del sistema.
- **Stack y empaquetado (existente, no greenfield):** workspace Rust (edición 2024, toolchain fijada en `rust-toolchain.toml`), Tauri v2, `sysinfo 0.40`, frontend HTML/CSS/JS vanilla sin bundler ni Node; targets de bundle `nsis` y `msi`; release por GitHub Actions en tags `v*` o `workflow_dispatch` con checksums SHA-256; firma Authenticode/Tauri opcional por secrets.
- **Restricciones técnicas durables:** sin servidor HTTP, puertos, tokens Bearer, CORS ni socket; único canal IPC de Tauri con allowlist; CSP sin `unsafe-inline`/`unsafe-eval`/comodines ni contenido remoto; `capabilities/default.json` solo con `core:default`; `ui/bridge.js` es el único lugar que toca `window.__TAURI__`; `ui/api-client.js` es el único que conoce rutas `/api/*`; render con `textContent`/nodos DOM, nunca `innerHTML` con datos del servidor; IDs de reporte UUID estricto y nombres de baseline `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` confinados a su directorio; configuración por variables `SYSPULSE_*` documentadas (TTL de métricas, ruta y rotación de auditoría, máximo de reportes).
- **Restricciones de UI y edición (no romper):** con la CSP estricta no se permiten estilos inline (`style="…"`), scripts inline, Google Fonts ni CDNs; solo fuentes locales del sistema o `.woff2` locales empaquetados. No modificar `ui/bridge.js` ni `ui/api-client.js`; no tocar `src-tauri/` ni renombrar IDs ni atributos `data-*` que consume la JS existente.
- **Límites y alcance (heredados de v1):** diagnóstico on-demand, no protección residente 24/7 ni bloqueo en tiempo real; no remedia hallazgos, solo reporta y recomienda verificación; sin elevación parte de los procesos protegidos queda fuera de cobertura (`partial`); la verificación de firmas depende de Authenticode y de que el archivo sea legible; el baseline es específico de cada equipo; los valores `PORT`, `HOST`, `SYSPULSE_TOKEN` y `SYSPULSE_ORIGINS` de v1 no aplican en escritorio.
- **Terminología de producto:** Monitor en vivo, Diagnóstico y Baseline, findings, baseline, perfiles `quick`/`full`, elevación UAC puntual, reporte HTML offline, bandeja del sistema.
- **Sin decisiones abiertas documentadas** en el repositorio; cualquier alcance nuevo (otras plataformas, funciones no listadas) no está confirmado.

## Brand Commitments

- **Nombre:** SysPulse (producto); `SysPulse Desktop` para esta versión; publisher `tblendinger`; identificador `com.tblendinger.syspulse`; paquete/repositorio `syspulse-desktop`.
- **Idioma y voz:** UI, comentarios, documentación y mensajes en español, técnicos y directos. Se conserva la voz de v1 documentada en su README (voseo rioplatense en documentación).
- **Activos existentes:** conjunto de íconos finales en `src-tauri/icons/` (PNG, ICO, ICNS, logos de tienda); marca de prompt `$` junto a `SysPulse` en la barra superior de la UI.
- **Dirección visual buscada:** herramienta técnica de escritorio sobria y con identidad propia (no genérica ni plantilla de dashboard), con excelente legibilidad en las tablas de procesos y findings y tipografías con más carácter que las del sistema por defecto.
- **Legado:** SysPulse v1 (`../Proyecto_prueba`, tag `v1.0.0`, commit `36ffeb5`) es la referencia congelada de producto y contrato; es solo lectura y no debe modificarse.

## Evidence on Hand

- `README.md`, `AGENTS.md`, `docs/BRIDGE.md`, `docs/PORTING.md`, `docs/RELEASE.md`.
- Contrato y fixtures de paridad: `docs/openapi.yaml`, `tests/fixtures/` (11 fixtures) y `tests/parity/manifest.json`, verificados por SHA-256 en tests.
- Referencia v1 de solo lectura en `../Proyecto_prueba/` (README con flujo recomendado, perfiles, limitaciones y operación).
- Workflows reales en `.github/workflows/ci.yml` y `.github/workflows/release.yml`.
- **Ausencias:** no hay testimonios, casos de estudio, precios, benchmarks, investigación de usuarios ni sitio de marketing; no inventarlos.

## Product Principles

1. **Fail-closed en operaciones sensibles:** si la auditoría de un kill no se puede escribir, la operación no se ejecuta; ante duda de seguridad, se deniega y se explica.
2. **Diagnóstico explicable y bajo demanda:** cada finding debe poder rastrearse a una señal, una regla y una acción de verificación; el producto no promete más de lo que puede probar.
3. **Local, offline y de mínimo privilegio:** los datos y el análisis viven en el equipo; sin red obligatoria, sin servidor local, sin permisos amplios de frontend y con UAC solo cuando el usuario lo pide.
4. **Paridad con v1 como contrato:** el comportamiento y los esquemas se conservan salvo diferencias deliberadas y documentadas; las fixtures y el manifiesto SHA-256 son la verdad de referencia.
5. **La máquina del usuario primero:** mostrar cobertura y degradación con honestidad, no tocar procesos protegidos y dejar reportes legibles y exportables para revisión humana.

## Accessibility & Inclusion

- La UI declara `lang="es"`, usa roles y atributos ARIA (`tablist`/`tab`, `tabpanel`, `status`, `alert`, `aria-live`, `aria-label`) y estilos de foco visibles (`:focus-visible`) en controles interactivos.
- Respeta `prefers-reduced-motion` y tiene breakpoints responsivos para ventanas angostas (mínimo de ventana 960×640; la UI además colapsa a una columna en anchos menores).
- No hay auditoría formal de accesibilidad (WCAG) ni pruebas con lectores de pantalla documentadas; no asumir cumplimiento certificado.
