/*
 * Puente entre la UI y los comandos Tauri. Debe cargarse como script clásico
 * ANTES de los módulos: api-client.js resuelve el transporte una sola vez al
 * importarse. Expone window.syspulse.api.send(path, { method, body }) con la
 * misma forma de respuesta que el transporte HTTP de v1: { ok, status, body }.
 *
 * Allowlist estricta de rutas: nada de comandos genéricos de shell, archivos
 * ni URLs. Si __TAURI__ no existe (UI abierta en un navegador) no se define el
 * puente y api-client.js conserva su fallback HTTP.
 */
(function installSyspulseBridge() {
  'use strict';

  const tauri = window.__TAURI__;
  const invoke = tauri && tauri.core && tauri.core.invoke;
  if (typeof invoke !== 'function') return;

  const BASE = 'http://syspulse.invalid';

  function bridgeError(status, error) {
    return { ok: false, status, body: { ok: false, error } };
  }

  function decodeSegment(segment) {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment;
    }
  }

  async function invokeSafe(command, args) {
    try {
      return await invoke(command, args);
    } catch (error) {
      console.error(`[syspulse-bridge] Falló el comando ${command}`, error);
      return bridgeError(500, 'Error interno de la aplicación');
    }
  }

  async function send(path, { method = 'GET', body } = {}) {
    const verb = String(method || 'GET').toUpperCase();
    let url;
    try {
      url = new URL(String(path), BASE);
    } catch {
      return bridgeError(400, 'Ruta inválida');
    }
    const pathname = url.pathname;
    const payload = body === undefined ? null : body;

    // La ruta de kill se deriva siempre, sea cual sea el método, para que un
    // 405 también quede auditado en Rust. El PID viaja crudo, sin decodificar.
    const killRoute = /^\/api\/processes\/([^/]+)\/kill$/.exec(pathname);
    if (killRoute) {
      return invokeSafe('kill_process', { rawPid: killRoute[1], method: verb, body: payload });
    }

    if (pathname === '/api/metrics') {
      if (verb !== 'GET') return bridgeError(405, 'Method Not Allowed');
      return invokeSafe('get_metrics');
    }

    if (pathname === '/api/security/status') {
      if (verb !== 'GET') return bridgeError(405, 'Method Not Allowed');
      return invokeSafe('get_security_status');
    }

    if (pathname === '/api/security/reports') {
      if (verb !== 'GET') return bridgeError(405, 'Method Not Allowed');
      const limit = url.searchParams.has('limit') ? url.searchParams.get('limit') : null;
      return invokeSafe('list_reports', { limit });
    }

    const reportRoute = /^\/api\/security\/reports\/([^/]+)\/(json|html)$/.exec(pathname);
    if (reportRoute) {
      if (verb !== 'GET') return bridgeError(405, 'Method Not Allowed');
      const id = decodeSegment(reportRoute[1]);
      if (reportRoute[2] === 'json') return invokeSafe('get_report_json', { id });
      return invokeSafe('get_report_html', { id });
    }

    if (pathname === '/api/security/scan') {
      if (verb !== 'POST') return bridgeError(405, 'Method Not Allowed');
      return invokeSafe('start_scan', { body: payload });
    }

    if (pathname === '/api/security/cancel') {
      if (verb !== 'POST') return bridgeError(405, 'Method Not Allowed');
      return invokeSafe('cancel_scan');
    }

    if (pathname === '/api/security/baselines') {
      if (verb === 'GET') return invokeSafe('list_baselines');
      if (verb === 'POST') return invokeSafe('create_baseline', { body: payload });
      return bridgeError(405, 'Method Not Allowed');
    }

    const baselineRoute = /^\/api\/security\/baselines\/([^/]+)$/.exec(pathname);
    if (baselineRoute) {
      if (verb !== 'GET') return bridgeError(405, 'Method Not Allowed');
      return invokeSafe('get_baseline', { name: decodeSegment(baselineRoute[1]) });
    }

    return bridgeError(404, 'Ruta no encontrada');
  }

  const REPORT_FORMATS = { html: true, json: true };

  async function openReportHtml(id) {
    return invokeSafe('open_report_html', { id: String(id ?? '') });
  }

  async function saveReport(id, format) {
    const value = String(format ?? '');
    if (!Object.prototype.hasOwnProperty.call(REPORT_FORMATS, value)) {
      return bridgeError(400, 'Formato de reporte inválido');
    }
    return invokeSafe('save_report', { id: String(id ?? ''), format: value });
  }

  window.syspulse = window.syspulse || {};
  window.syspulse.api = { send };
  window.syspulse.reports = { openHtml: openReportHtml, save: saveReport };
})();
