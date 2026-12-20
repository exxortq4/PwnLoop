'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ESC_MAP[c]);

const FLAG_STATUS = {
  new: ['новый', 'muted'], queued: ['в очереди', 'info'], submitting: ['отправляется', 'info'],
  accepted: ['принят', 'ok'], rejected: ['отклонён', 'err'], error: ['ошибка', 'err'], dry_run: ['dry-run', 'warn'],
};
const JOB_STATUS = {
  queued: ['в очереди', 'muted'], running: ['выполняется', 'info'], done: ['готово', 'ok'],
  failed: ['ошибка', 'err'], timeout: ['таймаут', 'warn'], stopped: ['остановлено', 'warn'],
};
const RUN_STATUS = {
  running: ['идёт', 'info'], completed: ['завершён', 'ok'], stopped: ['остановлен', 'warn'], failed: ['ошибка', 'err'],
};
const HISTORY_ACTIONS = {
  found: ['найден', 'ok'], queued: ['в очереди', 'muted'], dry_run: ['dry-run', 'warn'],
  accepted: ['принят', 'ok'], rejected: ['отклонён', 'err'], submit_error: ['ошибка отправки', 'err'],
};
const SCOPE_LABELS = {
  host: 'host · корень цели', page: 'page · каждая страница', params: 'params · страницы с параметрами/формами',
};
const VIEW_TITLES = {
  dashboard: 'Обзор', exploits: 'Эксплойты', pages: 'Страницы', jobs: 'Задачи',
  flags: 'Флаги', logs: 'Логи', settings: 'Настройки',
};
const VIEW_SUBS = {
  exploits: 'Управление встроенными и пользовательскими эксплойтами',
  pages: 'Страницы, JS-файлы и эндпоинты, найденные краулером',
  jobs: 'Очередь и результаты задач эксплойтов',
  flags: 'Собранные флаги, статусы отправки и история',
  logs: 'События фермы в реальном времени',
  settings: 'Соревнование, флаги, краулер, изоляция и аргументы инструментов',
};
const TOOL_NAMES = ['nmap', 'sqlmap', 'nikto', 'nuclei', 'ffuf', 'dalfox'];

const state = {
  view: 'dashboard',
  overview: null,
  bootstrapped: false,
  pollTick: 0,
  pollBusy: false,
  toolsSig: '',
  runsSig: '',
  runs: [],
  exploits: [],
  tools: {},
  pages: [],
  pagesRun: '',
  pagesSearch: '',
  jobs: [],
  jobsRun: '',
  jobsStatus: '',
  flags: [],
  flagHistory: [],
  flagsFilter: { status: '', q: '' },
  flagsTab: 'flags',
  logs: [],
  logsAfterId: 0,
  logsGeneration: 0,
  logsLoading: false,
  logsRun: '',
  logsLevel: 'all',
  logsAuto: true,
  settings: null,
  settingsBusy: false,
  settingsDirty: false,
  openJobId: null,
  lab: { running: false, url: 'http://127.0.0.1:8081' },
};

const pad2 = (n) => String(n).padStart(2, '0');
function fmtTime(ts) { const d = new Date(ts * 1000); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`; }
function fmtDate(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
function fmtDur(sec) {
  if (sec === null || sec === undefined) return '—';
  sec = Number(sec);
  if (sec < 60) return `${sec.toFixed(1)} с`;
  return `${Math.floor(sec / 60)}м ${pad2(Math.round(sec % 60))}с`;
}
function shortUrl(url, max = 46) {
  url = String(url || '');
  return url.length > max ? url.slice(0, max - 1) + '…' : url;
}
function pill(label, cls) { return `<span class="pill ${cls || ''}">${esc(label)}</span>`; }
function jobPill(status) { const [l, c] = JOB_STATUS[status] || [status, 'muted']; return pill(l, c); }
function flagPill(status) { const [l, c] = FLAG_STATUS[status] || [status, 'muted']; return pill(l, c); }
function runPill(status) { const [l, c] = RUN_STATUS[status] || [status, 'muted']; return pill(l, c); }
function parseJson(text, def) { try { const v = JSON.parse(text); return v ?? def; } catch (e) { return def; } }

async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: { 'Content-Type': 'application/json' } };
  if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
  let res;
  try { res = await fetch(path, init); }
  catch (e) { throw new Error('нет соединения с сервером'); }
  let data = null;
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) throw new Error((data && data.error) || `ошибка ${res.status}`);
  return data;
}

let toastTimer = null;
function toast(msg, kind = 'info') {
  const el = $('#toast');
  el.textContent = msg;
  el.className = `toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, 3600);
}

function setConnected(ok) {
  const el = $('#connState');
  el.textContent = ok ? '● online' : '● offline';
  el.className = `conn ${ok ? 'ok' : 'bad'}`;
}

function renderShell(ov) {
  const cur = ov.current_run;
  $('#sideTools').innerHTML = TOOL_NAMES.map((t) =>
    `<span class="tool-chip ${ov.tools[t] ? 'ok' : ''}" title="${ov.tools[t] ? 'установлен' : 'не найден в PATH'}">${t}</span>`
  ).join('') + `<span class="tool-chip ${ov.tools.docker ? 'ok' : ''}" title="${ov.tools.docker ? 'docker установлен' : 'docker не найден'}">docker</span>`;
  $('#sideWorkers').textContent = `${ov.workers.count} воркеров · очередь ${ov.workers.queue}`;
  $('#sideIsolation').textContent = ov.isolation_mode === 'docker' ? 'docker-контейнер' : 'subprocess · rlimit · без shell';
  $('#navFlagsBadge').textContent = ov.stats.flags_total;

  const pillEl = $('#topRunPill');
  if (!cur) {
    pillEl.textContent = 'нет прогонов';
    pillEl.className = 'pill muted';
  } else {
    const [label, cls] = RUN_STATUS[cur.status] || [cur.status, 'muted'];
    pillEl.textContent = `прогон #${cur.id}: ${label}`;
    pillEl.className = `pill ${cls}`;
  }

  $('#topTitle').textContent = VIEW_TITLES[state.view] || state.view;
  const comp = ov.competition || {};
  if (state.view === 'dashboard') {
    $('#topSub').textContent = `${comp.name || 'CTF'}${comp.team ? ' · команда ' + comp.team : ''} · флагов ${ov.stats.flags_total} · страниц ${ov.stats.pages_total}`;
  } else {
    $('#topSub').textContent = VIEW_SUBS[state.view] || '';
  }
}

function logLineHtml(l) {
  const lvl = esc(l.level || 'info');
  return `<div class="log-line lvl-${lvl}"><span class="log-time">${fmtTime(l.ts)}</span>` +
    `<span class="log-lvl lvl-${lvl}">${lvl}</span><span class="log-src">${esc(l.source || '')}</span>` +
    `<span class="log-msg">${esc(l.message)}</span></div>`;
}

function renderDashboard(ov) {
  const cur = ov.current_run;
  const running = !!(cur && cur.status === 'running');
  const btnStart = $('#btnStart');
  const btnStop = $('#btnStop');
  btnStart.disabled = running || !state.bootstrapped;
  btnStart.textContent = running ? 'Прогон уже идёт…' : 'Запустить прогон';
  btnStop.classList.toggle('hidden', !running);
  if (running) btnStop.dataset.runId = cur.id;

  const st = ov.stats, fs = st.flags_by_status || {}, js = st.jobs_by_status || {};
  const sub = ov.submit || {};
  const submitState = !sub.enabled ? 'выкл.' : (sub.dry_run ? 'dry-run' : 'вкл.');
  let submitSub = 'автоотправка отключена';
  if (sub.enabled && sub.url) { try { submitSub = new URL(sub.url).host; } catch (e) { submitSub = sub.url; } }
  else if (sub.enabled) submitSub = 'URL не настроен';
  const waiting = (fs.new || 0) + (fs.queued || 0) + (fs.dry_run || 0);
  const cards = [
    ['Флаги', st.flags_total, `принято ${fs.accepted || 0} · ожидают ${waiting}`],
    ['Страницы', st.pages_total, 'собрано краулером'],
    ['Задачи', st.jobs_total, `в работе ${(js.running || 0) + (js.queued || 0)} · ошибок ${(js.failed || 0) + (js.timeout || 0)}`],
    ['Воркеры', ov.workers.count, `очередь ${ov.workers.queue} · ${ov.isolation_mode}`],
    ['Отправка', submitState, submitSub],
    ['Прогоны', st.runs_total, `активных ${st.runs_active}`],
  ];
  $('#statCards').innerHTML = cards.map(([label, value, hint]) =>
    `<div class="stat"><div class="stat-label">${esc(label)}</div><div class="stat-value">${esc(value)}</div>` +
    `<div class="stat-sub" title="${esc(hint)}">${esc(hint)}</div></div>`
  ).join('');

  const aj = ov.active_jobs || [];
  $('#activeJobsHint').textContent = aj.length ? `${aj.length} в очереди / работе` : '';
  $('#activeJobs').innerHTML = aj.length ? aj.map((j) => `
    <div class="row">
      <div class="row-main">
        <div class="row-title">${esc(j.exploit_name)} <span class="cell-sub">#${j.id}</span></div>
        <div class="row-sub mono" title="${esc(j.target)}">${esc(j.target)}</div>
      </div>
      <div class="row-right">${jobPill(j.status)}</div>
    </div>`).join('') : '<div class="empty">Активных задач нет</div>';

  const rf = ov.recent_flags || [];
  $('#recentFlags').innerHTML = rf.length ? rf.map((f) => `
    <div class="row">
      <div class="row-main">
        <div class="row-title"><span class="flag-value ${f.status === 'accepted' ? 'accepted' : ''}">${esc(f.value)}</span></div>
        <div class="row-sub" title="${esc(f.source_url || '')}">${esc(f.exploit_name || '—')}${f.source_url ? ' · ' + esc(shortUrl(f.source_url, 60)) : ''}</div>
      </div>
      <div class="row-right">${flagPill(f.status)}</div>
    </div>`).join('') : '<div class="empty">Флагов пока нет</div>';

  const runs = ov.runs || [];
  $('#runsList').innerHTML = runs.length ? runs.map((r) => `
    <div class="row">
      <div class="row-main">
        <div class="row-title">#${r.id} · <span class="mono">${esc(shortUrl(r.target_url, 70))}</span></div>
        <div class="row-sub">${fmtDate(r.started_at)} · страниц ${r.pages_found}${r.jobs_total ? ` · задач ${r.jobs_done}/${r.jobs_total}` : ''} · флагов ${r.flags_count ?? r.flags_found}</div>
      </div>
      <div class="row-right">${runPill(r.status)}</div>
    </div>`).join('') : '<div class="empty">Прогонов ещё не было</div>';

  const logs = ov.recent_logs || [];
  $('#miniLog').innerHTML = logs.length ? logs.map(logLineHtml).join('') : '<div class="empty">Логов пока нет</div>';
}

function renderRunPicker() {
  const box = $('#runExploits');
  if (!box) return;
  if (!state.exploits.length) {
    box.innerHTML = '<span class="hint">Эксплойтов нет — будет только краулинг и пассивный сбор флагов</span>';
    return;
  }
  box.innerHTML = state.exploits.map((e) => {
    const unavailable = e.builtin && e.tool && !e.available;
    return `<label class="pick ${e.enabled ? '' : 'disabled'}" title="${esc(e.description || '')}">` +
      `<input type="checkbox" value="${e.id}" ${e.enabled ? 'checked' : ''}>` +
      `<span>${esc(e.name)}</span>${unavailable ? '<em>нет инструмента</em>' : ''}</label>`;
  }).join('');
}

function renderExploits() {
  const list = $('#exploitsList');
  if (!state.exploits.length) { list.innerHTML = '<div class="empty">Эксплойтов нет</div>'; return; }
  list.innerHTML = state.exploits.map((e) => {
    const toolText = e.builtin
      ? (e.tool ? (e.available ? e.tool : `${e.tool} не найден`) : 'встроенный')
      : (e.shell ? 'shell' : (e.tool || 'команда'));
    const toolClass = e.builtin && e.tool ? (e.available ? 'ok' : 'bad') : '';
    const editActions = e.builtin
      ? `<label class="inline-num">таймаут, с <input type="number" min="5" max="86400" value="${e.timeout}" data-ex-timeout="${e.id}"></label>` +
        `<label class="inline-num">лимит целей <input type="number" min="0" max="5000" value="${e.max_targets}" data-ex-maxtargets="${e.id}"></label>`
      : `<button class="btn ghost small" type="button" data-ex-edit="${e.id}">Изменить</button>` +
        `<button class="btn ghost small danger-text" type="button" data-ex-delete="${e.id}">Удалить</button>` +
        `<span class="hint">таймаут ${e.timeout} с · ${e.max_targets ? 'лимит ' + e.max_targets : 'без лимита'}</span>`;
    return `<div class="exploit ${e.enabled ? '' : 'off'}">
      <div class="exploit-head">
        <div>
          <div class="exploit-name">${esc(e.name)}<span class="tag ${e.builtin ? 'builtin' : 'custom'}">${e.builtin ? 'встроенный' : 'кастомный'}</span></div>
          <div class="exploit-desc">${esc(e.description || '')}</div>
        </div>
        <label class="switch" title="${e.enabled ? 'Включён' : 'Отключён'}">
          <input type="checkbox" data-ex-toggle="${e.id}" ${e.enabled ? 'checked' : ''}><span></span>
        </label>
      </div>
      <div class="exploit-meta">
        <span class="chip ${toolClass}">${esc(toolText)}</span>
        <span class="chip">${esc(SCOPE_LABELS[e.scope] || e.scope)}</span>
        <span class="chip">таймаут ${e.timeout} с</span>
        <span class="chip">${e.max_targets ? 'лимит ' + e.max_targets : 'без лимита'}</span>
      </div>
      ${e.builtin ? '' : `<div class="exploit-cmd">${esc(e.command)}</div>`}
      <div class="exploit-actions">${editActions}</div>
    </div>`;
  }).join('');
}

async function loadExploits() {
  try {
    const data = await api('/api/exploits');
    state.exploits = data.exploits || [];
    state.tools = data.tools || {};
    renderExploits();
    renderRunPicker();
  } catch (e) { toast('Не удалось загрузить эксплойты: ' + e.message, 'err'); }
}

function resetExploitForm() {
  $('#exId').value = '';
  $('#exName').value = '';
  $('#exDesc').value = '';
  $('#exScope').value = 'host';
  $('#exCommand').value = '';
  $('#exTimeout').value = '300';
  $('#exMaxTargets').value = '25';
  $('#exShell').checked = false;
  $('#exploitFormTitle').textContent = 'Новый эксплойт';
  $('#exSubmit').textContent = 'Добавить эксплойт';
  $('#exCancel').classList.add('hidden');
  $('#exCancelTop').classList.add('hidden');
}

function fillExploitForm(e) {
  $('#exId').value = e.id;
  $('#exName').value = e.name || '';
  $('#exDesc').value = e.description || '';
  $('#exScope').value = e.scope || 'host';
  $('#exCommand').value = e.command || '';
  $('#exTimeout').value = e.timeout;
  $('#exMaxTargets').value = e.max_targets;
  $('#exShell').checked = !!e.shell;
  $('#exploitFormTitle').textContent = `Редактирование: ${e.name}`;
  $('#exSubmit').textContent = 'Сохранить изменения';
  $('#exCancel').classList.remove('hidden');
  $('#exCancelTop').classList.remove('hidden');
  $('#exploitForm').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function bindExploits() {
  $('#exploitsList').addEventListener('click', async (ev) => {
    const editBtn = ev.target.closest('[data-ex-edit]');
    if (editBtn) {
      const ex = state.exploits.find((e) => e.id === Number(editBtn.dataset.exEdit));
      if (ex) fillExploitForm(ex);
      return;
    }
    const delBtn = ev.target.closest('[data-ex-delete]');
    if (delBtn) {
      const ex = state.exploits.find((e) => e.id === Number(delBtn.dataset.exDelete));
      if (!ex) return;
      if (!confirm(`Удалить кастомный эксплойт «${ex.name}»?`)) return;
      try {
        await api(`/api/exploits/${ex.id}`, { method: 'DELETE' });
        toast('Эксплойт удалён', 'ok');
        resetExploitForm();
        await loadExploits();
      } catch (err) { toast(err.message, 'err'); }
    }
  });

  $('#exploitsList').addEventListener('change', async (ev) => {
    const el = ev.target;
    let body = null, id = null;
    if (el.matches('[data-ex-toggle]')) { id = el.dataset.exToggle; body = { enabled: el.checked }; }
    else if (el.matches('[data-ex-timeout]')) { id = el.dataset.exTimeout; body = { timeout: Number(el.value) }; }
    else if (el.matches('[data-ex-maxtargets]')) { id = el.dataset.exMaxtargets; body = { max_targets: Number(el.value) }; }
    if (!body || !id) return;
    try {
      await api(`/api/exploits/${id}`, { method: 'PATCH', body });
      await loadExploits();
      toast('Эксплойт обновлён', 'ok');
    } catch (err) { toast(err.message, 'err'); await loadExploits(); }
  });

  $('#exploitForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const id = $('#exId').value;
    const body = {
      name: $('#exName').value.trim(),
      description: $('#exDesc').value.trim(),
      scope: $('#exScope').value,
      command: $('#exCommand').value.trim(),
      timeout: Number($('#exTimeout').value || 300),
      max_targets: Number($('#exMaxTargets').value || 0),
      shell: $('#exShell').checked,
    };
    try {
      if (id) await api(`/api/exploits/${id}`, { method: 'PATCH', body });
      else await api('/api/exploits', { method: 'POST', body });
      toast(id ? 'Эксплойт сохранён' : 'Эксплойт добавлен', 'ok');
      resetExploitForm();
      await loadExploits();
    } catch (err) { toast(err.message, 'err'); }
  });

  const cancel = () => resetExploitForm();
  $('#exCancel').addEventListener('click', cancel);
  $('#exCancelTop').addEventListener('click', cancel);
}

function bindDashboard() {
  $('#runForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const target = $('#targetUrl').value.trim();
    if (!target) return;
    const ids = $$('#runExploits input[type=checkbox]:checked').map((i) => Number(i.value));
    if (!ids.length && !confirm('Ни один эксплойт не выбран — будет только краулинг и пассивный сбор флагов. Запустить?')) return;
    const body = { target_url: target, authorized: true, exploit_ids: ids };
    const mp = $('#runMaxPages').value.trim();
    const md = $('#runMaxDepth').value.trim();
    if (mp) body.max_pages = Number(mp);
    if (md !== '') body.max_depth = Number(md);
    try {
      const res = await api('/api/runs', { method: 'POST', body });
      toast(`Прогон #${res.run_id} запущен`, 'ok');
      await refreshNow();
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#btnStop').addEventListener('click', async () => {
    const id = $('#btnStop').dataset.runId;
    if (!id) return;
    try {
      await api(`/api/runs/${id}/stop`, { method: 'POST' });
      toast(`Остановка прогона #${id} запрошена`, 'warn');
      await refreshNow();
    } catch (err) { toast(err.message, 'err'); }
  });
}

function fillRunSelect(sel, runs, placeholder) {
  const prev = sel.value;
  sel.innerHTML = `<option value="">${esc(placeholder)}</option>` + runs.map((r) => {
    const [label] = RUN_STATUS[r.status] || [r.status];
    return `<option value="${r.id}">#${r.id} · ${esc(shortUrl(r.target_url, 40))} · ${esc(label)}</option>`;
  }).join('');
  if (prev && runs.some((r) => String(r.id) === prev)) sel.value = prev;
  else sel.value = '';
}

async function loadRunsForSelectors() {
  try {
    const data = await api('/api/runs');
    state.runs = data.runs || [];
    fillRunSelect($('#pagesRun'), state.runs, 'последний прогон');
    fillRunSelect($('#jobsRun'), state.runs, 'все прогоны');
    fillRunSelect($('#logsRun'), state.runs, 'все прогоны');
    state.pagesRun = $('#pagesRun').value;
    state.jobsRun = $('#jobsRun').value;
    state.logsRun = $('#logsRun').value;
  } catch (e) {}
}

function codeCell(code) {
  if (code === null || code === undefined) return '<span class="pill err">ERR</span>';
  const cls = code < 300 ? 'ok' : code < 400 ? 'info' : code < 500 ? 'warn' : 'err';
  return `<span class="pill ${cls}">${esc(code)}</span>`;
}

async function loadPages() {
  try {
    const params = new URLSearchParams();
    if (state.pagesRun) params.set('run_id', state.pagesRun);
    const qs = params.toString();
    const data = await api('/api/pages' + (qs ? '?' + qs : ''));
    state.pages = data.pages || [];
    renderPages();
  } catch (e) {}
}

function renderPages() {
  const body = $('#pagesBody');
  const needle = state.pagesSearch.toLowerCase();
  const rows = state.pages.filter((p) => !needle || p.url.toLowerCase().includes(needle) || (p.title || '').toLowerCase().includes(needle));
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="6" class="empty-cell">${state.pages.length ? 'Ничего не найдено по фильтру' : 'Страниц пока нет — запустите прогон'}</td></tr>`;
    return;
  }
  body.innerHTML = rows.map((p) => {
    const params = parseJson(p.params, []);
    const forms = parseJson(p.forms, []);
    const paramHtml = params.length ? params.map((x) => `<span class="num-chip">${esc(x)}</span>`).join('') : '—';
    let formHtml = '—';
    if (forms.length) {
      formHtml = `${forms.length}` + forms.map((f) => {
        const names = (f.inputs || []).map((i) => i.name).join(', ');
        return `<div class="cell-sub" title="${esc(f.action || '')}">${esc(f.method || 'get').toUpperCase()} · ${esc(names)}</div>`;
      }).join('');
    }
    const typeTag = p.kind === 'js' ? '<span class="tag js">js</span>' : '<span class="tag">page</span>';
    return `<tr>
      <td class="url">${esc(p.url)}${p.title ? `<div class="cell-sub">${esc(p.title)}</div>` : ''}</td>
      <td class="nowrap">${codeCell(p.status)}</td>
      <td class="nowrap">${typeTag}</td>
      <td>${paramHtml}</td>
      <td>${formHtml}</td>
      <td class="nowrap">${esc(p.depth)}</td>
    </tr>`;
  }).join('');
}

function bindPages() {
  $('#pagesRun').addEventListener('change', (e) => { state.pagesRun = e.target.value; loadPages(); });
  $('#pagesSearch').addEventListener('input', (e) => { state.pagesSearch = e.target.value.trim(); renderPages(); });
}

async function loadJobs() {
  try {
    const params = new URLSearchParams();
    if (state.jobsRun) params.set('run_id', state.jobsRun);
    if (state.jobsStatus) params.set('status', state.jobsStatus);
    const qs = params.toString();
    const data = await api('/api/jobs' + (qs ? '?' + qs : ''));
    state.jobs = data.jobs || [];
    renderJobs();
  } catch (e) {}
}

function renderJobs() {
  const body = $('#jobsBody');
  if (!state.jobs.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty-cell">Задач пока нет</td></tr>';
    return;
  }
  body.innerHTML = state.jobs.map((j) => `<tr>
    <td class="nowrap">#${j.id}</td>
    <td>${esc(j.exploit_name)}${j.tool ? `<div class="cell-sub mono">${esc(j.tool)}</div>` : ''}</td>
    <td class="url">${esc(j.target)}${j.run_id ? `<div class="cell-sub">прогон #${j.run_id}</div>` : ''}</td>
    <td class="nowrap">${jobPill(j.status)}${j.error ? `<div class="cell-sub" title="${esc(j.error)}">${esc(shortUrl(j.error, 60))}</div>` : ''}</td>
    <td class="nowrap">${j.duration != null ? fmtDur(j.duration) : '—'}</td>
    <td class="nowrap">${j.flags_found ? `<span class="pill ok">${esc(j.flags_found)}</span>` : '—'}</td>
    <td class="actions"><button class="btn ghost small" type="button" data-job-open="${j.id}">вывод</button></td>
  </tr>`).join('');
}

function bindJobs() {
  $('#jobsRun').addEventListener('change', (e) => { state.jobsRun = e.target.value; loadJobs(); });
  $('#jobsStatus').addEventListener('change', (e) => { state.jobsStatus = e.target.value; loadJobs(); });
  $('#jobsBody').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-job-open]');
    if (btn) openJob(Number(btn.dataset.jobOpen));
  });
}

async function refreshOpenJob(silent) {
  const id = state.openJobId;
  if (!id) return;
  try {
    const jobRes = await api(`/api/jobs/${id}`);
    const outResp = await fetch(`/api/jobs/${id}/output`);
    const output = await outResp.text();
    const job = jobRes.job;
    $('#jobModalTitle').textContent = `Задача #${job.id} · ${job.exploit_name}`;
    $('#jobMeta').innerHTML = [
      `<span>${jobPill(job.status)}</span>`,
      job.tool ? `<span>инструмент: <span class="mono">${esc(job.tool)}</span></span>` : '',
      `<span>цель: <span class="mono">${esc(job.target)}</span></span>`,
      job.duration != null ? `<span>время: ${fmtDur(job.duration)}</span>` : '',
      job.exit_code != null ? `<span>код возврата: ${esc(job.exit_code)}</span>` : '',
      job.flags_found ? `<span>найдено флагов: ${esc(job.flags_found)}</span>` : '',
      job.error ? `<span style="color:var(--err)">${esc(job.error)}</span>` : '',
    ].filter(Boolean).join('');
    const pre = $('#jobOutput');
    const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 40;
    const text = output || '(вывод пуст)';
    if (pre.textContent !== text) pre.textContent = text;
    if (stick || pre.dataset.fresh === '1') { pre.scrollTop = pre.scrollHeight; pre.dataset.fresh = '0'; }
  } catch (e) {
    if (!silent) { $('#jobOutput').textContent = 'Не удалось загрузить задачу: ' + e.message; }
  }
}

async function openJob(id) {
  state.openJobId = id;
  $('#jobModal').classList.remove('hidden');
  $('#jobModalTitle').textContent = `Задача #${id}`;
  $('#jobMeta').innerHTML = '';
  $('#jobOutput').textContent = 'загрузка…';
  $('#jobOutput').dataset.fresh = '1';
  await refreshOpenJob(false);
  await loadJobs();
}

function closeJob() {
  state.openJobId = null;
  $('#jobModal').classList.add('hidden');
}

function bindModal() {
  $('#jobModalClose').addEventListener('click', closeJob);
  $('#jobModal').addEventListener('click', (e) => { if (e.target === $('#jobModal')) closeJob(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && state.openJobId) closeJob(); });
}

async function loadFlags() {
  try {
    const params = new URLSearchParams();
    if (state.flagsFilter.status) params.set('status', state.flagsFilter.status);
    if (state.flagsFilter.q) params.set('q', state.flagsFilter.q);
    const qs = params.toString();
    const [flagsRes, histRes] = await Promise.all([
      api('/api/flags' + (qs ? '?' + qs : '')),
      api('/api/flags/history'),
    ]);
    state.flags = flagsRes.flags || [];
    state.flagHistory = histRes.history || [];
    renderFlags();
    renderFlagHistory();
  } catch (e) {}
}

function renderFlags() {
  const body = $('#flagsBody');
  if (!state.flags.length) {
    body.innerHTML = `<tr><td colspan="7" class="empty-cell">${state.flagsFilter.q || state.flagsFilter.status ? 'Ничего не найдено' : 'Флагов пока нет'}</td></tr>`;
    return;
  }
  body.innerHTML = state.flags.map((f) => {
    const busy = f.status === 'queued' || f.status === 'submitting';
    const action = f.status === 'accepted'
      ? '<span class="hint">—</span>'
      : `<button class="btn ghost small" type="button" data-flag-submit="${f.id}" ${busy ? 'disabled' : ''}>Отправить</button>`;
    return `<tr>
      <td><span class="flag-value ${f.status === 'accepted' ? 'accepted' : ''}">${esc(f.value)}</span>${f.run_id ? `<div class="cell-sub">прогон #${f.run_id}${f.hits > 1 ? ` · встречен ${f.hits} раз` : ''}</div>` : ''}</td>
      <td class="nowrap">${flagPill(f.status)}</td>
      <td>${esc(f.exploit_name || '—')}${f.source_url ? `<div class="cell-sub mono">${esc(shortUrl(f.source_url, 70))}</div>` : ''}</td>
      <td class="nowrap">${fmtDate(f.first_seen)}</td>
      <td class="nowrap">${esc(f.submit_attempts || 0)}</td>
      <td><div class="cell-sub" title="${esc(f.submit_response || '')}">${esc(f.submit_response ? shortUrl(f.submit_response, 70) : '—')}</div></td>
      <td class="actions">${action}</td>
    </tr>`;
  }).join('');
}

function renderFlagHistory() {
  const body = $('#flagHistoryBody');
  if (!state.flagHistory.length) {
    body.innerHTML = '<tr><td colspan="4" class="empty-cell">История пуста</td></tr>';
    return;
  }
  body.innerHTML = state.flagHistory.map((h) => {
    const [label, cls] = HISTORY_ACTIONS[h.action] || [h.action, 'muted'];
    return `<tr>
      <td class="nowrap">${fmtDate(h.created_at)}</td>
      <td><span class="flag-value">${esc(h.flag_value)}</span></td>
      <td class="nowrap">${pill(label, cls)}</td>
      <td><div class="cell-sub">${esc(h.detail || '—')}</div></td>
    </tr>`;
  }).join('');
}

async function submitFlag(id) {
  const flag = state.flags.find((f) => f.id === id);
  const value = flag ? flag.value : `#${id}`;
  if (!confirm(`Отправить флаг ${value} на платформу? Запрос уйдёт по адресу из настроек.`)) return;
  try {
    const res = await api(`/api/flags/${id}/submit`, { method: 'POST', body: { force: true } });
    const r = res.result || {};
    if (r.status === 'accepted') toast(`Флаг принят: ${value}`, 'ok');
    else if (r.status === 'dry_run') toast('Dry-run: запрос не отправлялся', 'warn');
    else if (r.error) toast(`Ошибка: ${r.error}`, 'err');
    else toast(`Результат: ${r.detail || r.status || 'неизвестно'}`, 'err');
    await loadFlags();
    await refreshNow();
  } catch (e) { toast(e.message, 'err'); }
}

function setFlagsTab(tab) {
  state.flagsTab = tab;
  $$('.tab[data-flagstab]').forEach((b) => b.classList.toggle('active', b.dataset.flagstab === tab));
  $('#flagsTabFlags').classList.toggle('hidden', tab !== 'flags');
  $('#flagsTabHistory').classList.toggle('hidden', tab !== 'history');
  $('#flagsTools').classList.toggle('hidden', tab !== 'flags');
}

function bindFlags() {
  let searchTimer = null;
  $('#flagsSearch').addEventListener('input', (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { state.flagsFilter.q = e.target.value.trim(); loadFlags(); }, 250);
  });
  $('#flagsStatus').addEventListener('change', (e) => { state.flagsFilter.status = e.target.value; loadFlags(); });
  $$('.tab[data-flagstab]').forEach((b) => b.addEventListener('click', () => setFlagsTab(b.dataset.flagstab)));
  $('#flagsBody').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-flag-submit]');
    if (btn && !btn.disabled) submitFlag(Number(btn.dataset.flagSubmit));
  });
  $('#btnSubmitPending').addEventListener('click', async () => {
    if (!confirm('Отправить все неотправленные и отклонённые флаги? Запросы уйдут на платформу из настроек.')) return;
    try {
      const res = await api('/api/flags/submit-pending', { method: 'POST', body: { force: true } });
      toast(res.queued ? `Поставлено в очередь: ${res.queued}` : 'Нет флагов для отправки', res.queued ? 'ok' : 'warn');
      setTimeout(() => { loadFlags(); }, 500);
    } catch (err) { toast(err.message, 'err'); }
  });
}

async function loadLogs(reset) {
  if (reset) {
    state.logsGeneration++;
    state.logs = [];
    state.logsAfterId = 0;
    renderLogsView();
  } else if (state.logsLoading) return;
  const generation = state.logsGeneration;
  state.logsLoading = true;
  try {
    const params = new URLSearchParams();
    if (state.logsAfterId) {
      params.set('after_id', String(state.logsAfterId));
    } else {
      params.set('tail', '1');
      params.set('limit', '250');
    }
    if (state.logsRun) params.set('run_id', state.logsRun);
    if (state.logsLevel && state.logsLevel !== 'all') params.set('level', state.logsLevel);
    const data = await api('/api/logs?' + params.toString());
    if (generation !== state.logsGeneration) return;
    const logs = data.logs || [];
    if (logs.length) {
      state.logs = state.logs.concat(logs).slice(-2000);
      state.logsAfterId = logs[logs.length - 1].id;
      renderLogsView();
    }
  } catch (e) {
    if (generation === state.logsGeneration && reset) toast(e.message, 'err');
  } finally {
    if (generation === state.logsGeneration) state.logsLoading = false;
  }
}

function renderLogsView() {
  const box = $('#logsBox');
  box.innerHTML = state.logs.length ? state.logs.map(logLineHtml).join('') : '<div class="empty">Логов пока нет</div>';
  if (state.logsAuto) box.scrollTop = box.scrollHeight;
}

function bindLogs() {
  $('#logsRun').addEventListener('change', (e) => { state.logsRun = e.target.value; loadLogs(true); });
  $('#logsLevel').addEventListener('change', (e) => { state.logsLevel = e.target.value; loadLogs(true); });
  $('#logsAuto').addEventListener('change', (e) => { state.logsAuto = e.target.checked; if (state.logsAuto) loadLogs(false); });
  $('#logsClear').addEventListener('click', () => {
    state.logsGeneration++;
    state.logsLoading = false;
    state.logs = [];
    renderLogsView();
  });
}

function setPath(obj, path, value) {
  const parts = path.split('.');
  let o = obj;
  for (let i = 0; i < parts.length - 1; i++) { o = o[parts[i]] = o[parts[i]] || {}; }
  o[parts[parts.length - 1]] = value;
}
function getPath(obj, path) {
  return path.split('.').reduce((o, k) => (o === null || o === undefined ? undefined : o[k]), obj);
}

function collectSettings() {
  const out = {};
  $$('#settingsForm [data-setting]').forEach((el) => {
    const type = el.dataset.type || 'str';
    let val;
    if (type === 'bool') val = el.checked;
    else if (type === 'int') val = el.value.trim() === '' ? 0 : Number(el.value);
    else if (type === 'float') val = el.value.trim() === '' ? 0 : Number(el.value);
    else if (type === 'list') val = el.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    else if (type === 'lines') val = el.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    else val = el.value;
    if (JSON.stringify(val) !== JSON.stringify(getPath(state.settings, el.dataset.setting))) {
      setPath(out, el.dataset.setting, val);
    }
  });
  if ($('#authClear').checked) setPath(out, 'flags.auth_value', '');
  else if ($('#authValue').value) setPath(out, 'flags.auth_value', $('#authValue').value);
  return out;
}

function fillSettingsForm() {
  if (!state.settings) return;
  $$('#settingsForm [data-setting]').forEach((el) => {
    const type = el.dataset.type || 'str';
    const v = getPath(state.settings, el.dataset.setting);
    if (type === 'bool') el.checked = !!v;
    else if (type === 'list' || type === 'lines') el.value = Array.isArray(v) ? v.join('\n') : (v || '');
    else el.value = (v === undefined || v === null) ? '' : String(v);
  });
  const saved = state.settings.flags.auth_value_set;
  $('#authValue').value = '';
  $('#authValue').disabled = false;
  $('#authValue').placeholder = saved ? 'Сохранено. Оставьте пустым, чтобы не менять' : 'Значение не задано';
  $('#authClearLabel').classList.toggle('hidden', !saved);
  $('#authClear').checked = false;
  state.settingsDirty = false;
}

function settingsBusy(busy) {
  state.settingsBusy = busy;
  $('#settingsFields').disabled = busy || !state.settings;
  $('#settingsSave').disabled = busy || !state.settings || !state.settingsDirty;
  $('#settingsReload').disabled = busy;
  $('#settingsStatus').textContent = busy ? 'Обновление…' :
    state.settingsDirty ? 'Есть несохранённые изменения' : '';
}

async function loadSettings() {
  if (state.settingsBusy) return;
  if (state.settingsDirty && !confirm('Отменить несохранённые изменения во всех вкладках настроек?')) return;
  settingsBusy(true);
  try {
    const data = await api('/api/settings');
    state.settings = data.settings;
    fillSettingsForm();
  } catch (e) { toast('Настройки: ' + e.message, 'err'); }
  finally { settingsBusy(false); }
}

function selectSettingsTab(selected) {
  $$('.settings-tabs [role="tab"]').forEach((tab) => {
    const active = tab === selected;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
    document.getElementById(tab.getAttribute('aria-controls')).hidden = !active;
  });
}

function bindSettings() {
  const tabs = $$('.settings-tabs [role="tab"]');
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => selectSettingsTab(tab));
    tab.addEventListener('keydown', (event) => {
      const index = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length,
        Home: 0, End: tabs.length - 1 }[event.key];
      if (!Number.isInteger(index)) return;
      event.preventDefault();
      selectSettingsTab(tabs[index]);
      tabs[index].focus();
    });
  });
  const form = $('#settingsForm');
  $('#authClear').addEventListener('change', (event) => {
    $('#authValue').disabled = event.target.checked;
  });
  form.addEventListener('input', () => {
    state.settingsDirty = true;
    settingsBusy(false);
  });
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (state.settingsBusy || !state.settings || !state.settingsDirty) return;
    const invalid = form.querySelector('[data-setting]:invalid');
    if (invalid) {
      selectSettingsTab(document.getElementById(invalid.closest('[role="tabpanel"]').getAttribute('aria-labelledby')));
      invalid.reportValidity();
      return;
    }
    const changes = collectSettings();
    if (!Object.keys(changes).length) {
      state.settingsDirty = false;
      settingsBusy(false);
      return;
    }
    settingsBusy(true);
    try {
      const res = await api('/api/settings', { method: 'PUT', body: changes });
      state.settings = res.settings;
      fillSettingsForm();
      toast('Настройки сохранены', 'ok');
      await refreshNow();
    } catch (err) {
      const field = $$('[data-setting]', form).find(el => err.message.startsWith(el.dataset.setting + ':'));
      if (field && state.view === 'settings') {
        selectSettingsTab(document.getElementById(field.closest('[role="tabpanel"]').getAttribute('aria-labelledby')));
      }
      toast('Настройки: ' + err.message, 'err');
    } finally { settingsBusy(false); }
  });
  $('#settingsReload').addEventListener('click', loadSettings);
}

async function switchView(name) {
  if (!VIEW_TITLES[name]) return;
  state.view = name;
  $$('.nav-item').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === name);
    if (b.dataset.view === name) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + name));
  if (state.overview) renderShell(state.overview);
  try {
    if (name === 'dashboard') { if (state.overview) renderDashboard(state.overview); }
    else if (name === 'exploits') { await loadExploits(); }
    else if (name === 'pages') { await loadPages(); }
    else if (name === 'jobs') { await loadJobs(); }
    else if (name === 'flags') { await loadFlags(); }
    else if (name === 'logs') { await loadLogs(true); }
    else if (name === 'settings' && !state.settingsDirty) { await loadSettings(); }
  } catch (e) {}
  window.scrollTo({ top: 0 });
}

function bindNav() {
  $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
  document.addEventListener('click', (e) => {
    const link = e.target.closest('[data-goto]');
    if (link) switchView(link.dataset.goto);
  });
}

async function refreshNow() {
  if (!state.pollBusy) await poll();
}

async function poll() {
  if (state.pollBusy) return;
  state.pollBusy = true;
  try {
    let ov;
    try { ov = await api('/api/overview'); }
    catch (e) { setConnected(false); return; }
    setConnected(true);
    state.overview = ov;
    renderShell(ov);
    state.pollTick += 1;

    if (!state.bootstrapped) {
      state.bootstrapped = true;
      await loadRunsForSelectors();
      await loadExploits();
      await refreshLabStatus();
    } else if (state.pollTick % 5 === 0) {
      await refreshLabStatus();
    }

    const toolsSig = JSON.stringify([ov.tools, ov.isolation_mode]);
    if (state.toolsSig !== toolsSig) {
      state.toolsSig = toolsSig;
      await loadExploits();
    }

    const runsSig = (ov.runs || []).map((r) => `${r.id}:${r.status}:${r.pages_found}:${r.flags_count}`).join('|');
    if (state.runsSig !== runsSig) {
      state.runsSig = runsSig;
      await loadRunsForSelectors();
      if (state.view === 'pages') await loadPages();
      if (state.view === 'jobs') await loadJobs();
    }

    if (state.view === 'dashboard') {
      renderDashboard(ov);
    } else if (state.view === 'pages') {
      if (state.pollTick % 3 === 0) await loadPages();
    } else if (state.view === 'jobs') {
      if (state.pollTick % 2 === 0) await loadJobs();
    } else if (state.view === 'flags') {
      if (state.pollTick % 2 === 0) await loadFlags();
    } else if (state.view === 'logs') {
      if (state.logsAuto) await loadLogs(false);
    }

    if (state.openJobId) await refreshOpenJob(true);
  } finally {
    state.pollBusy = false;
  }
}

function renderLab(info) {
  state.lab = info || { running: false, url: 'http://127.0.0.1:8081' };
  const btn = $('#btnLabToggle');
  const link = $('#labLink');
  if (!btn || !link) return;
  btn.textContent = state.lab.running ? 'Остановить лабу' : 'Запустить лабу';
  link.href = state.lab.url || 'http://127.0.0.1:8081';
  link.classList.toggle('hidden', !state.lab.running);
}

async function refreshLabStatus() {
  try { renderLab(await api('/api/lab')); } catch (e) {}
}

function bindLab() {
  const btn = $('#btnLabToggle');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    try {
      const path = state.lab.running ? '/api/lab/stop' : '/api/lab/start';
      const res = await api(path, { method: 'POST' });
      renderLab(res);
      if (res.external) {
        toast('Лаба запущена внешним процессом на порту 8081', 'warn');
      } else if (res.running) {
        toast(`Лаба запущена: ${res.url}`, 'ok');
        const targetInput = $('#targetUrl');
        if (targetInput && !targetInput.value.trim()) targetInput.value = res.url;
      } else {
        toast('Лаба остановлена', 'info');
      }
    } catch (err) { toast(err.message, 'err'); }
    finally { btn.disabled = false; }
  });
}

function init() {
  bindNav();
  bindDashboard();
  bindLab();
  bindExploits();
  bindPages();
  bindJobs();
  bindFlags();
  bindLogs();
  bindSettings();
  bindModal();
  poll();
  setInterval(() => { if (!state.pollBusy) poll(); }, 2000);
}

document.addEventListener('DOMContentLoaded', init);
