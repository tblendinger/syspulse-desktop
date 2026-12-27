import {
  cancelScan,
  createBaseline,
  getReportJson,
  getSecurityStatus,
  listBaselines,
  listReports,
  startScan,
} from './api-client.js';

const POLL_MS = 2000;
const MAX_POLL_RETRIES = 2;
const SEVERITIES = ['critica', 'alta', 'media', 'baja', 'info'];
const SEVERITY_LABEL = {
  critica: 'crítica',
  alta: 'alta',
  media: 'media',
  baja: 'baja',
  info: 'info',
};
const MODULE_LABEL = {
  processes: 'procesos',
  network: 'red',
  persistence: 'persistencia',
  integrity: 'integridad',
  surface: 'superficie',
};
const COVERAGE_LABEL = {
  complete: 'completo',
  partial: 'parcial',
  unavailable: 'sin permisos',
};

const $ = (id) => document.getElementById(id);

const el = {
  profile: $('diag-profile'),
  baseline: $('diag-baseline'),
  elevate: $('diag-elevate'),
  scan: $('diag-scan'),
  baselineButton: $('diag-baseline-btn'),
  baselineName: $('diag-baseline-name'),
  baselineProfile: $('diag-baseline-profile'),
  baselineElevate: $('diag-baseline-elevate'),
  overwrite: $('diag-overwrite'),
  jobBadge: $('diag-job-badge'),
  jobState: $('diag-job-state'),
  jobError: $('diag-job-error'),
  cancel: $('diag-cancel'),
  retry: $('diag-retry'),
  progress: $('diag-progress'),
  counters: $('diag-counters'),
  coverage: $('diag-coverage'),
  meta: $('diag-meta'),
  export: $('diag-export'),
  filterSeverity: $('diag-filter-severity'),
  filterModule: $('diag-filter-module'),
  filterText: $('diag-filter-text'),
  findings: $('diag-findings-list'),
  findingsEmpty: $('diag-findings-empty'),
  diff: $('diag-diff-content'),
  history: $('diag-history-list'),
};

const state = {
  running: false,
  job: null,
  lastReport: null,
  baselines: [],
  reports: [],
  handledJobId: null,
  timer: null,
  pollFailures: 0,
  pollStopped: false,
};

function describeError(error) {
  const code = error.code ?? (error.status ? `HTTP ${error.status}` : 'ERROR');
  return `${code}: ${error.message}`;
}

function option(value, label) {
  const node = document.createElement('option');
  node.value = value;
  node.textContent = label;
  return node;
}

function actionButton(label, className, onClick) {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = label;
  if (className) button.className = className;
  button.addEventListener('click', onClick);
  return button;
}

function reportBridge() {
  const reports = window.syspulse && window.syspulse.reports;
  if (
    !reports ||
    typeof reports.openHtml !== 'function' ||
    typeof reports.save !== 'function'
  ) {
    return null;
  }
  return reports;
}

function responseErrorMessage(response) {
  const message = response?.body?.error ?? 'Error desconocido';
  return `${response?.status ?? 'ERROR'}: ${message}`;
}

async function openReportHtml(reportId) {
  const reports = reportBridge();
  if (!reports) {
    showJobError('Abrir el reporte HTML solo está disponible en la aplicación de escritorio.');
    return;
  }
  try {
    const response = await reports.openHtml(reportId);
    if (!response?.ok) {
      showJobError(`No se pudo abrir el reporte HTML. ${responseErrorMessage(response)}`);
      return;
    }
    setJobMessage('Reporte HTML abierto.');
  } catch (error) {
    showJobError(`No se pudo abrir el reporte HTML. ${describeError(error)}`);
  }
}

async function saveReportFile(reportId, format) {
  const reports = reportBridge();
  if (!reports) {
    showJobError('La descarga de reportes solo está disponible en la aplicación de escritorio.');
    return;
  }
  try {
    const response = await reports.save(reportId, format);
    if (!response?.ok) {
      showJobError(`No se pudo guardar el reporte. ${responseErrorMessage(response)}`);
      return;
    }
    if (response.body?.cancelled) {
      setJobMessage('Guardado cancelado.');
      return;
    }
    const path = response.body?.path;
    setJobMessage(path ? `Reporte guardado en ${path}` : 'Reporte guardado.');
  } catch (error) {
    showJobError(`No se pudo guardar el reporte. ${describeError(error)}`);
  }
}

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('es-AR');
}

function setJobMessage(message, isError = false) {
  el.jobState.textContent = message;
  el.jobState.classList.toggle('error-text', isError);
}

function showJobError(message) {
  const time = new Date().toLocaleTimeString();
  el.jobError.textContent = `[${time}] ${message}`;
  el.jobError.classList.remove('hidden');
}

function clearJobError() {
  el.jobError.textContent = '';
  el.jobError.classList.add('hidden');
}

function setBusy(busy) {
  for (const node of [
    el.scan,
    el.baselineButton,
    el.profile,
    el.baseline,
    el.elevate,
    el.baselineElevate,
    el.baselineName,
    el.baselineProfile,
    el.overwrite,
  ]) {
    node.disabled = busy;
  }
}

function renderJob(status) {
  state.running = Boolean(status.running);
  state.job = status.job ?? null;

  const job = state.job;
  const cancelling = job?.status === 'cancelling';

  el.progress.classList.toggle('hidden', !state.running);
  el.jobBadge.classList.toggle('hidden', !state.running);
  el.jobBadge.textContent = cancelling ? 'cancelando' : 'en curso';
  el.cancel.classList.toggle('hidden', !state.running);
  el.retry.classList.toggle('hidden', !state.pollStopped);
  el.cancel.disabled = cancelling;
  el.cancel.textContent = cancelling ? 'Cancelando…' : 'Finalizar diagnóstico';
  setBusy(state.running);

  if (!job) {
    setJobMessage('Sin trabajos recientes.');
    return;
  }

  const kind = job.kind === 'baseline' ? 'baseline' : 'escaneo';
  const start = Date.parse(job.startedAt);
  const end = job.finishedAt ? Date.parse(job.finishedAt) : Date.now();
  const elapsed = Number.isFinite(start) ? Math.max(0, Math.round((end - start) / 1000)) : 0;

  if (job.status === 'running') {
    setJobMessage(`Corriendo ${kind} (${job.profile})… ${elapsed}s`);
  } else if (job.status === 'cancelling') {
    setJobMessage(`Cancelando diagnóstico (${job.profile})… ${elapsed}s`);
  } else if (job.status === 'cancelled') {
    setJobMessage(`Diagnóstico cancelado (${job.profile}) tras ${elapsed}s.`);
  } else if (job.status === 'failed') {
    setJobMessage(`Falló ${kind} (${job.profile}): ${job.error ?? 'error desconocido'}`, true);
  } else {
    setJobMessage(`Completado ${kind} (${job.profile}) en ${elapsed}s.`);
  }
}

function schedulePoll(delay = POLL_MS) {
  clearTimeout(state.timer);
  state.timer = setTimeout(refreshStatus, delay);
}

async function refreshStatus() {
  clearTimeout(state.timer);
  try {
    const status = await getSecurityStatus();
    state.pollFailures = 0;
    state.pollStopped = false;
    renderJob(status);

    if (status.running) {
      schedulePoll();
      return;
    }

    if (status.job && state.handledJobId !== status.job.id) {
      state.handledJobId = status.job.id;
      if (status.job.reportId) await loadReport(status.job.reportId);
      await loadReports();
      if (status.job.kind === 'baseline') await loadBaselines();
    }
  } catch (error) {
    state.pollFailures += 1;
    if (state.pollFailures <= MAX_POLL_RETRIES) {
      setJobMessage(
        `Error al consultar el estado; reintentando (${state.pollFailures}/${MAX_POLL_RETRIES})…`,
      );
      schedulePoll(POLL_MS);
      return;
    }

    setBusy(false);
    state.pollStopped = true;
    el.retry.classList.remove('hidden');
    setJobMessage('Polling detenido por error de red.', true);
    showJobError(
      `No se pudo consultar el estado tras ${state.pollFailures + 1} intentos. ${describeError(error)}`,
    );
  }
}

async function loadBaselines() {
  const baselines = await listBaselines();
  state.baselines = baselines;

  const current = el.baseline.value;
  el.baseline.replaceChildren(
    option('', 'Sin baseline'),
    ...baselines.map((baseline) =>
      option(
        baseline.name,
        `${baseline.name} · ${baseline.profile} · ${formatDate(baseline.createdAt)}`,
      ),
    ),
  );
  if (baselines.some((baseline) => baseline.name === current)) {
    el.baseline.value = current;
  }
}

async function loadReports() {
  const reports = await listReports(20);
  state.reports = reports;
  el.history.replaceChildren(...reports.map(renderHistoryRow));
  if (reports.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'detail';
    empty.textContent = 'Todavía no hay reportes guardados.';
    el.history.replaceChildren(empty);
  }
}

function renderHistoryRow(report) {
  const row = document.createElement('div');
  row.className = 'history-row';
  row.dataset.id = report.id;

  const open = document.createElement('button');
  open.type = 'button';
  open.className = 'history-open';
  const title = document.createElement('strong');
  title.textContent = `${formatDate(report.timestamp)} · ${report.profile} · ${report.findings} findings`;
  const sub = document.createElement('span');
  sub.className = 'muted';
  sub.textContent = `${report.host} · ${Math.round(report.durationMs / 1000)}s · ${report.elevation.used ? 'UAC' : 'estándar'}`;
  open.append(title, sub);
  open.addEventListener('click', () => loadReport(report.id));

  const actions = document.createElement('div');
  actions.className = 'history-actions';
  const html = actionButton('html', '', () => saveReportFile(report.id, 'html'));
  const json = actionButton('json', '', () => saveReportFile(report.id, 'json'));
  actions.append(html, json);
  row.append(open, actions);
  if (state.lastReport?.scanId === report.id) row.classList.add('active');
  return row;
}

function updateHistoryActive() {
  for (const row of el.history.querySelectorAll('.history-row')) {
    row.classList.toggle('active', row.dataset.id === state.lastReport?.scanId);
  }
}

async function loadReport(id) {
  try {
    const report = await getReportJson(id);
    state.lastReport = report;
    renderReport(report);
    updateHistoryActive();
  } catch (error) {
    setJobMessage(`No se pudo cargar el reporte: ${error.message}`, true);
  }
}

function renderCounters(report) {
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of report.findings) {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
  }

  const nodes = SEVERITIES.map((severity) => {
    const box = document.createElement('div');
    box.className = `counter sev-${severity}`;
    const value = document.createElement('strong');
    value.textContent = String(counts[severity]);
    const label = document.createElement('span');
    label.textContent = SEVERITY_LABEL[severity];
    box.append(value, label);
    return box;
  });

  const total = document.createElement('div');
  total.className = 'counter total';
  const totalValue = document.createElement('strong');
  totalValue.textContent = String(report.findings.length);
  const totalLabel = document.createElement('span');
  totalLabel.textContent = 'total';
  total.append(totalValue, totalLabel);

  el.counters.replaceChildren(...nodes, total);
}

function renderCoverage(report) {
  if (report.coverage.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'detail';
    empty.textContent = 'Sin datos de cobertura.';
    el.coverage.replaceChildren(empty);
    return;
  }

  el.coverage.replaceChildren(
    ...report.coverage.map((entry) => {
      const row = document.createElement('div');
      row.className = 'cov-row';
      const head = document.createElement('div');
      head.className = 'cov-head';

      const module = document.createElement('span');
      module.className = 'cov-module';
      module.textContent = MODULE_LABEL[entry.module] ?? entry.module;

      const chip = document.createElement('span');
      chip.className = `chip ${entry.status}`;
      chip.textContent = COVERAGE_LABEL[entry.status] ?? entry.status;

      head.append(module, chip);
      if (entry.reason) {
        const reason = document.createElement('span');
        reason.className = 'muted';
        reason.textContent = entry.reason;
        head.append(reason);
      }
      row.append(head);

      for (const detail of entry.details ?? []) {
        const text = document.createElement('p');
        text.className = 'cov-detail';
        text.textContent = detail;
        row.append(text);
      }
      return row;
    }),
  );
}

function renderExport() {
  const reportId = state.lastReport?.scanId;
  if (!reportId) {
    el.export.replaceChildren();
    return;
  }
  const open = actionButton('Ver HTML', 'link-btn', () => openReportHtml(reportId));
  const html = actionButton('Descargar HTML', 'link-btn', () =>
    saveReportFile(reportId, 'html'),
  );
  const json = actionButton('Descargar JSON', 'link-btn', () =>
    saveReportFile(reportId, 'json'),
  );
  el.export.replaceChildren(open, html, json);
}

function findingMatches(finding, severity, module, term) {
  if (severity && finding.severity !== severity) return false;
  if (module && finding.module !== module) return false;
  if (!term) return true;
  return JSON.stringify(finding).toLowerCase().includes(term);
}

function renderFindings() {
  const report = state.lastReport;
  if (!report) return;

  const severity = el.filterSeverity.value;
  const module = el.filterModule.value;
  const term = el.filterText.value.trim().toLowerCase();
  const list = report.findings.filter((finding) => findingMatches(finding, severity, module, term));

  el.findings.replaceChildren(
    ...list.map((finding) => {
      const card = document.createElement('article');
      card.className = `diag-finding sev-${finding.severity}`;

      const meta = document.createElement('div');
      meta.className = 'finding-meta';
      const severityLabel = document.createElement('span');
      severityLabel.className = `sev-label ${finding.severity}`;
      severityLabel.textContent = SEVERITY_LABEL[finding.severity] ?? finding.severity;
      const moduleLabel = document.createElement('span');
      moduleLabel.className = 'muted';
      moduleLabel.textContent = MODULE_LABEL[finding.module] ?? finding.module;
      meta.append(severityLabel, moduleLabel);

      const title = document.createElement('h3');
      title.textContent = finding.title;

      const signal = document.createElement('p');
      signal.textContent = finding.triggeredSignal;

      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Evidencia';
      const pre = document.createElement('pre');
      pre.textContent = JSON.stringify(finding.evidence, null, 2);
      details.append(summary, pre);

      const verify = document.createElement('p');
      verify.className = 'detail';
      verify.textContent = `Verificación: ${finding.verificationRecommendation}`;

      card.append(meta, title, signal, details, verify);
      return card;
    }),
  );

  el.findingsEmpty.classList.toggle('hidden', list.length > 0);
}

function renderDiff(report) {
  const diff = report.diff;
  if (!diff) {
    el.diff.textContent = 'Sin baseline en esta corrida: no se calculó diff.';
    return;
  }

  const meta = document.createElement('p');
  meta.className = 'detail';
  meta.textContent = `Baseline: ${diff.baselinePath} · ${formatDate(diff.baselineCreatedAt)}`;

  const categories = [
    ['Procesos', diff.processes],
    ['Puertos', diff.listening],
    ['Persistencia', diff.persistence],
    ['Integridad', diff.integrity],
    ['Superficie', diff.surface],
  ];

  const blocks = categories.map(([label, category]) => {
    const block = document.createElement('div');
    block.className = 'diff-block';
    const title = document.createElement('h3');
    title.textContent = label;
    const counts = document.createElement('p');
    counts.textContent = `+${category.added.length} agregados · -${category.removed.length} removidos · ~${category.changed.length} modificados`;
    block.append(title, counts);
    return block;
  });

  const extras = [];
  for (const note of diff.notes ?? []) {
    const text = document.createElement('p');
    text.className = 'detail';
    text.textContent = `Nota: ${note}`;
    extras.push(text);
  }
  if ((diff.skipped ?? []).length > 0) {
    const text = document.createElement('p');
    text.className = 'detail';
    text.textContent = `Categorías omitidas: ${diff.skipped
      .map((module) => MODULE_LABEL[module] ?? module)
      .join(', ')}`;
    extras.push(text);
  }

  el.diff.replaceChildren(meta, ...blocks, ...extras);
}

function renderReport(report) {
  const elevation = report.elevation.requested
    ? report.elevation.used
      ? 'UAC aplicado'
      : `UAC no aplicado${report.elevation.reason ? `: ${report.elevation.reason}` : ''}`
    : 'no solicitada';

  const baselineUsed = report.diff?.baselinePath
    ? report.diff.baselinePath.split(/[\\/]/).pop() || report.diff.baselinePath
    : 'Sin baseline';

  el.meta.textContent =
    `${report.host.name} · ${formatDate(report.timestamp)} · perfil ${report.profile} · ` +
    `UAC: ${elevation} · baseline: ${baselineUsed}`;

  renderCounters(report);
  renderCoverage(report);
  renderExport();
  renderFindings();
  renderDiff(report);
}

async function startJob(kind) {
  if (state.running) return;

  clearJobError();
  state.pollFailures = 0;
  state.pollStopped = false;
  el.retry.classList.add('hidden');

  setBusy(true);
  setJobMessage('Iniciando…');

  try {
    let response;
    if (kind === 'baseline') {
      const payload = {
        profile: el.baselineProfile.value,
        elevate: Boolean(el.baselineElevate?.checked),
        overwrite: el.overwrite.checked,
      };
      const name = el.baselineName.value.trim();
      if (name) payload.name = name;
      response = await createBaseline(payload);
    } else {
      const payload = { profile: el.profile.value, elevate: Boolean(el.elevate?.checked) };
      if (el.baseline.value) payload.baseline = el.baseline.value;
      response = await startScan(payload);
    }

    state.handledJobId = null;
    el.cancel.classList.remove('hidden');
    setJobMessage(`Trabajo ${response.scanId} iniciado…`);
    schedulePoll(500);
  } catch (error) {
    setBusy(false);
    setJobMessage('El trabajo no se pudo iniciar.', true);
    showJobError(`No se pudo iniciar el trabajo. ${describeError(error)}`);
  }
}

async function cancelJob() {
  el.cancel.disabled = true;
  el.cancel.textContent = 'Cancelando…';
  try {
    const response = await cancelScan();
    setJobMessage(`Cancelación solicitada para ${response.scanId}…`);
    schedulePoll(500);
  } catch (error) {
    el.cancel.disabled = false;
    el.cancel.textContent = 'Finalizar diagnóstico';
    showJobError(`No se pudo cancelar el diagnóstico. ${describeError(error)}`);
  }
}

function retryPolling() {
  state.pollStopped = false;
  state.pollFailures = 0;
  el.retry.classList.add('hidden');
  schedulePoll(0);
}

function bindEvents() {
  el.scan.addEventListener('click', () => startJob('scan'));
  el.baselineButton.addEventListener('click', () => startJob('baseline'));
  el.cancel.addEventListener('click', cancelJob);
  el.retry.addEventListener('click', retryPolling);
  el.filterSeverity.addEventListener('change', renderFindings);
  el.filterModule.addEventListener('change', renderFindings);
  el.filterText.addEventListener('input', renderFindings);
}

async function init() {
  bindEvents();
  await Promise.allSettled([loadBaselines(), loadReports()]);

  try {
    const status = await getSecurityStatus();
    renderJob(status);
    if (status.job) state.handledJobId = status.job.id;
    if (status.running) {
      schedulePoll();
    } else if (status.lastReport) {
      await loadReport(status.lastReport.id);
    }
  } catch (error) {
    setJobMessage('No se pudo consultar el estado inicial.', true);
    showJobError(`No se pudo consultar el estado inicial. ${describeError(error)}`);
  }
}

init();
