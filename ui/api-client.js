const DEFAULT_REPORT_LIMIT = 20;

export class ApiError extends Error {
  constructor(message, { status, code = 'ERROR' } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

const httpTransport = {
  async send(path, { method = 'GET', body } = {}) {
    let response;
    try {
      const init = { method, cache: 'no-store' };
      if (body !== undefined) {
        init.headers = { 'content-type': 'application/json' };
        init.body = JSON.stringify(body);
      }
      response = await fetch(path, init);
    } catch (cause) {
      throw new ApiError(errorMessage(cause), { code: 'NETWORK' });
    }
    const payload = await response.json().catch(() => ({}));
    return { ok: response.ok, status: response.status, body: payload };
  },
};

function resolveTransport() {
  const bridge = globalThis.window?.syspulse?.api;
  return bridge && typeof bridge.send === 'function' ? bridge : httpTransport;
}

/**
 * Crea un cliente con transporte inyectable. El transporte debe exponer
 * `send(path, { method, body }) -> { ok, status, body }`.
 */
export function createApiClient(transport = resolveTransport()) {
  async function request(path, options = {}) {
    let result;
    try {
      result = await transport.send(path, options);
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError(errorMessage(error), { code: 'NETWORK' });
    }

    if (!result?.ok) {
      const status = result?.status ?? 0;
      const message = result?.body?.error || `HTTP ${status}`;
      throw new ApiError(message, {
        status: status > 0 ? status : undefined,
        code: status > 0 ? `HTTP_${status}` : 'ERROR',
      });
    }
    return result.body;
  }

  return {
    getMetrics: () => request('/api/metrics'),
    killProcess: (pid) =>
      request(`/api/processes/${encodeURIComponent(String(pid))}/kill`, {
        method: 'POST',
        body: { confirm: true },
      }),
    getSecurityStatus: () => request('/api/security/status'),
    startScan: (payload) => request('/api/security/scan', { method: 'POST', body: payload }),
    cancelScan: () => request('/api/security/cancel', { method: 'POST' }),
    listReports: async (limit = DEFAULT_REPORT_LIMIT) => {
      const payload = await request(
        `/api/security/reports?limit=${encodeURIComponent(String(limit))}`,
      );
      return payload.reports;
    },
    getReportJson: (id) => request(`/api/security/reports/${encodeURIComponent(String(id))}/json`),
    listBaselines: async () => {
      const payload = await request('/api/security/baselines');
      return payload.baselines;
    },
    createBaseline: (payload) =>
      request('/api/security/baselines', { method: 'POST', body: payload }),
    reportUrl: (id, format = 'html', { download = false } = {}) => {
      if (format !== 'html' && format !== 'json') {
        throw new Error('Formato de reporte inválido');
      }
      const base = `/api/security/reports/${encodeURIComponent(String(id))}/${format}`;
      return download ? `${base}?download=1` : base;
    },
  };
}

const defaultClient = createApiClient();

export const getMetrics = () => defaultClient.getMetrics();
export const killProcess = (pid) => defaultClient.killProcess(pid);
export const getSecurityStatus = () => defaultClient.getSecurityStatus();
export const startScan = (payload) => defaultClient.startScan(payload);
export const cancelScan = () => defaultClient.cancelScan();
export const listReports = (limit) => defaultClient.listReports(limit);
export const getReportJson = (id) => defaultClient.getReportJson(id);
export const listBaselines = () => defaultClient.listBaselines();
export const createBaseline = (payload) => defaultClient.createBaseline(payload);
export const reportUrl = (id, format, options) => defaultClient.reportUrl(id, format, options);
