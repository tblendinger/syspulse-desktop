import { getMetrics, killProcess as killProcessRequest } from './api-client.js';

const POLL_MS = 2000;

const $ = (id) => document.getElementById(id);

const el = {
  dot: $('status-dot'),
  status: $('status-text'),
  updated: $('updated-at'),
  cpuValue: $('cpu-value'),
  cpuBar: $('cpu-bar'),
  cpuCores: $('cpu-cores'),
  memCard: $('mem-card'),
  memBadge: $('mem-badge'),
  memValue: $('mem-value'),
  memBar: $('mem-bar'),
  memDetail: $('mem-detail'),
  disks: $('disks'),
  procBody: $('proc-body'),
  procEmpty: $('proc-empty'),
  procSearch: $('proc-search'),
  toast: $('toast'),
};

let latest = null;
let filter = '';
let timer = null;
let toastTimer = null;
const pendingKills = new Set();

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** i;
  return `${value.toFixed(value >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

function clampPct(value) {
  return Math.max(0, Math.min(100, Number(value) || 0));
}

function severity(pct) {
  if (pct >= 85) return 'danger';
  if (pct >= 65) return 'warn';
  return '';
}

function setStatus(online, timestamp, issues = []) {
  el.dot.classList.toggle('online', online);
  el.dot.classList.toggle('offline', !online);
  const partial = online && issues.length > 0;
  el.status.textContent = online ? (partial ? 'en línea (parcial)' : 'en línea') : 'sin conexión';
  el.status.title = partial
    ? `Fuentes con error: ${issues.map((issue) => issue.source).join(', ')}`
    : '';
  el.updated.textContent = timestamp
    ? `actualizado ${new Date(timestamp).toLocaleTimeString()}`
    : '';
}

function setBar(node, pct) {
  const value = clampPct(pct);
  node.style.width = `${value}%`;
  node.classList.remove('warn', 'danger');
  const sev = severity(value);
  if (sev) node.classList.add(sev);
}

function renderCores(cores) {
  el.cpuCores.replaceChildren(
    ...cores.map((load, index) => {
      const wrap = document.createElement('span');
      wrap.className = 'core';
      wrap.title = `Núcleo ${index + 1}: ${load.toFixed(0)}%`;
      const track = document.createElement('span');
      track.className = 'core-track';
      const fill = document.createElement('i');
      fill.style.height = `${clampPct(load)}%`;
      const sev = severity(load);
      if (sev) fill.classList.add(sev);
      track.append(fill);
      wrap.append(track);
      return wrap;
    }),
  );
}

function renderDisks(disks) {
  el.disks.replaceChildren(
    ...disks.map((disk) => {
      const row = document.createElement('div');
      row.className = 'disk';

      const head = document.createElement('div');
      head.className = 'disk-head';
      const name = document.createElement('span');
      name.textContent = disk.fs;
      const detail = document.createElement('span');
      detail.className = 'muted';
      detail.textContent = `${formatBytes(disk.used)} / ${formatBytes(disk.size)} · ${disk.usage.toFixed(0)}%`;
      head.append(name, detail);

      const bar = document.createElement('div');
      bar.className = 'bar';
      const fill = document.createElement('div');
      fill.className = `bar-fill ${severity(disk.usage)}`;
      fill.style.width = `${clampPct(disk.usage)}%`;
      bar.append(fill);

      row.append(head, bar);
      return row;
    }),
  );
}

function showToast(message, kind) {
  el.toast.textContent = message;
  el.toast.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 4000);
}

async function killProcess(proc, button) {
  const confirmed = window.confirm(
    `¿Terminar "${proc.name}" (PID ${proc.pid})?\nEsta acción no se puede deshacer.`,
  );
  if (!confirmed) return;

  pendingKills.add(proc.pid);
  button.disabled = true;
  button.textContent = '…';

  try {
    await killProcessRequest(proc.pid);

    if (latest) {
      latest.processes = latest.processes.filter((item) => item.pid !== proc.pid);
      renderProcesses(latest.processes);
    }
    showToast(`Terminado: ${proc.name} (PID ${proc.pid})`, 'ok');
  } catch (error) {
    showToast(`No se pudo terminar PID ${proc.pid}: ${error.message}`, 'error');
  } finally {
    pendingKills.delete(proc.pid);
    if (latest) renderProcesses(latest.processes);
  }
}

function renderProcesses(processes) {
  const term = filter.trim().toLowerCase();
  const rows = term
    ? processes.filter((proc) => proc.name.toLowerCase().includes(term))
    : processes;

  el.procBody.replaceChildren(
    ...rows.map((proc) => {
      const tr = document.createElement('tr');
      const values = [proc.pid, proc.name, proc.cpu.toFixed(1), proc.mem.toFixed(1)];
      values.forEach((value, index) => {
        const td = document.createElement('td');
        td.textContent = String(value);
        if (index === 1) td.className = 'proc-name';
        if (index > 1) td.className = 'num';
        tr.append(td);
      });

      const action = document.createElement('td');
      action.className = 'action';
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'kill-btn';
      button.setAttribute('aria-label', `Terminar ${proc.name} (PID ${proc.pid})`);
      const pending = pendingKills.has(proc.pid);
      button.disabled = pending;
      button.textContent = pending ? '…' : 'Terminar';
      button.addEventListener('click', () => killProcess(proc, button));
      action.append(button);
      tr.append(action);

      return tr;
    }),
  );

  el.procEmpty.classList.toggle('hidden', rows.length > 0);
}

function render(snapshot) {
  el.cpuValue.textContent = `${snapshot.cpu.usage.toFixed(0)}%`;
  setBar(el.cpuBar, snapshot.cpu.usage);
  renderCores(snapshot.cpu.cores);

  const memAlert = snapshot.memory.usage > 80;
  el.memCard.classList.toggle('alert', memAlert);
  el.memBadge.classList.toggle('hidden', !memAlert);
  el.memValue.classList.toggle('alert', memAlert);
  el.memValue.textContent = `${snapshot.memory.usage.toFixed(0)}%`;
  setBar(el.memBar, snapshot.memory.usage);
  el.memDetail.textContent =
    `${formatBytes(snapshot.memory.used)} en uso de ${formatBytes(snapshot.memory.total)}` +
    ` · ${formatBytes(snapshot.memory.free)} disponible`;

  renderDisks(snapshot.disks);
  renderProcesses(snapshot.processes);
}

async function poll() {
  try {
    latest = await getMetrics();
    render(latest);
    setStatus(true, latest.timestamp, latest.issues ?? []);
  } catch {
    setStatus(false);
  } finally {
    timer = setTimeout(poll, POLL_MS);
  }
}

el.procSearch.addEventListener('input', (event) => {
  filter = event.target.value;
  if (latest) renderProcesses(latest.processes);
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    clearTimeout(timer);
    poll();
  }
});

poll();
