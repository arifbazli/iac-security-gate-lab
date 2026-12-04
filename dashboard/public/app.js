/* ============================================================
   IaC Security Gate Lab — dashboard
   One renderer for three pages (body[data-page]):
     overview  → both clouds side by side
     aws/azure → status-first cloud page
   Data:  static JSON in /data (published by CI), polled every 30 s.
   Local: on localhost, AWS uses the data-server SSE stream and the
          Run buttons call data-server.py (token-protected POSTs).
   No external scripts/fonts — compatible with the strict CSP in _headers.
   ============================================================ */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const PAGE = document.body.dataset.page || 'overview';
const IS_LOCAL = ['localhost', '127.0.0.1', ''].includes(location.hostname);
const DATA_SERVER = 'http://localhost:7788';
const REPO = 'https://github.com/arifbazli/iac-security-gate-lab';
const REFRESH_MS = Math.max(5000, parseInt(new URLSearchParams(location.search).get('refresh'), 10) || 30000);
const DAY = 86_400_000;

// ── cloud configuration ─────────────────────────────────────
const AWS_MAP = [
  ['aws_vpc', 'network'], ['aws_subnet', 'network'], ['aws_security_group', 'network'],
  ['aws_route', 'network'], ['aws_internet_gateway', 'network'], ['aws_nat', 'network'], ['aws_flow_log', 'network'],
  ['aws_s3', 'storage'], ['aws_dynamodb', 'storage'], ['aws_db', 'data'], ['aws_rds', 'data'], ['aws_elasticache', 'data'],
  ['aws_instance', 'compute'], ['aws_lambda', 'compute'], ['aws_ecs', 'compute'], ['aws_eks', 'compute'],
  ['aws_sqs', 'messaging'], ['aws_sns', 'messaging'], ['aws_msk', 'messaging'],
  ['aws_iam', 'security'], ['aws_kms', 'security'], ['aws_secretsmanager', 'security'], ['aws_acm', 'security'],
  ['aws_api_gateway', 'api'], ['aws_cloudwatch', 'api'],
];
const AZURE_MAP = [
  ['azurerm_resource_group', 'network'], ['azurerm_virtual_network', 'network'], ['azurerm_subnet', 'network'],
  ['azurerm_network_security', 'network'], ['azurerm_storage', 'storage'], ['azurerm_key_vault', 'security'],
  ['azurerm_linux_virtual_machine', 'compute'], ['azurerm_network_interface', 'compute'],
  ['azurerm_service_plan', 'compute'], ['azurerm_linux_function_app', 'compute'],
  ['azurerm_kubernetes_cluster', 'compute'], ['tls_private_key', 'compute'],
];
const CLOUDS = {
  aws: {
    key: 'aws', name: 'AWS', emulator: 'floci-core', port: 4566, map: AWS_MAP, hasDeploy: true, live: true,
    files: { scan: 'tfsec-last', deploy: 'deploy-last', growth: 'growth-last', verify: 'verify-last', drift: 'drift-last', agent: 'agent-actions' },
    hist: { drift: 'drift-history' },
  },
  azure: {
    key: 'azure', name: 'Azure', emulator: 'floci-az', port: 4577, map: AZURE_MAP, hasDeploy: false, live: false,
    files: { scan: 'tfsec-azure-last', growth: 'growth-last-azure', verify: 'verify-last-azure', drift: 'drift-last-azure', agent: 'agent-actions-azure' },
    hist: { drift: 'drift-history-azure' },
  },
};
// Which cards CI refreshes vs. which only change after a local run.
const ciUpdates = (cfg, kind) => kind === 'scan' || (kind === 'growth' && cfg.key === 'aws');

// ── icons (inline SVG, stroke-based) ────────────────────────
const P = {
  shield: '<path d="M12 3 5 6v5c0 4.4 3 8.3 7 10 4-1.7 7-5.6 7-10V6z"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  alert: '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
  rocket: '<path d="M4.5 16.5c-1.5 1.3-2 5-2 5s3.7-.5 5-2c.7-.8.7-2.1-.1-2.9a2.2 2.2 0 0 0-2.9-.1z"/><path d="m12 15-3-3a22 22 0 0 1 2-4A12.9 12.9 0 0 1 22 2c0 2.7-.8 7.5-6 11a22 22 0 0 1-4 2z"/><path d="M9 12H4s.6-3 2-4c1.6-1.1 5 0 5 0M12 15v5s3-.6 4-2c1.1-1.6 0-5 0-5"/>',
  pulse: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  box: '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="m3 8 9 5 9-5M12 13v8"/>',
  git: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M6 8.5v3a4 4 0 0 0 4 4h5.5"/>',
  bot: '<rect x="4" y="8" width="16" height="12" rx="3"/><path d="M12 4v4M9 14h.01M15 14h.01"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  github: '<path d="M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
  play: '<path d="m7 4 13 8-13 8z"/>',
  ext: '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/>',
  cloud: '<path d="M17.5 19a4.5 4.5 0 1 0-1.4-8.8A6 6 0 0 0 4.3 12 3.5 3.5 0 0 0 6 19z"/>',
};
const icon = (n, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n] || ''}</svg>`;

// ── helpers ─────────────────────────────────────────────────
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

function parseTs(ts) {
  if (!ts) return null;
  let s = String(ts);
  const m = s.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/); // 20260803T061134Z
  if (m) s = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : t;
}
function ago(t) {
  if (!t) return 'never';
  const d = Date.now() - t;
  if (d < 60_000) return 'just now';
  const units = [['year', 365 * DAY], ['month', 30 * DAY], ['day', DAY], ['hour', 3_600_000], ['minute', 60_000]];
  for (const [u, ms] of units) if (d >= ms) { const n = Math.floor(d / ms); return `${n} ${u}${n > 1 ? 's' : ''} ago`; }
  return 'just now';
}
const fmtDate = t => t ? new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
const freshness = t => !t ? 'none' : Date.now() - t < 2 * DAY ? 'fresh' : Date.now() - t < 14 * DAY ? 'aging' : 'old';
const shortAddr = a => String(a || '').replace(/^(module\.[\w-]+\.)+/, '');
const isErr = d => !d || d.__error || d.__networkError;

function category(resource, map) {
  if (!resource) return 'other';
  const mm = resource.match(/^module\.(?:azure-)?([a-z]+)/);
  if (mm) return mm[1];
  const e = map.find(([p]) => resource.startsWith(p));
  return e ? e[1] : 'other';
}

async function getJSON(name) {
  try {
    const r = await fetch(`/data/${name}.json`, { cache: 'no-store' });
    if (!r.ok) return null;
    return await r.json();
  } catch { return { __networkError: true }; }
}
async function loadCloud(cfg) {
  const keys = Object.keys(cfg.files);
  const vals = await Promise.all(keys.map(k => getJSON(cfg.files[k])));
  const out = Object.fromEntries(keys.map((k, i) => [k, vals[i]]));
  out.driftHist = await getJSON(cfg.hist.drift);
  return out;
}

// ── derived "plain English" state ───────────────────────────
function gateState(scan) {
  if (isErr(scan) || !scan.counts) return { state: 'unknown', title: 'No scan yet', text: 'Run scripts/scan.sh or wait for the next CI run.' };
  const c = scan.counts, blocking = (c.critical || 0) + (c.high || 0);
  const minor = (c.medium || 0) + (c.low || 0);
  const pass = (scan.gate || '').toUpperCase() === 'PASS' && blocking === 0;
  if (pass) return {
    state: 'pass', blocking, minor,
    title: 'Secure — ready to deploy',
    text: minor ? `No blocking issues. ${plural(minor, 'minor finding')} to review when convenient.` : 'No security findings at all.',
  };
  const top = (scan.findings || []).find(f => ['CRITICAL', 'HIGH'].includes(f.severity));
  return {
    state: 'fail', blocking, minor, top,
    title: `Blocked — ${plural(blocking, 'issue')} must be fixed`,
    text: top ? `${top.description}` : 'HIGH or CRITICAL findings stop the deploy.',
  };
}

const DRIFT_TEXT = {
  no_drift: ['ok', 'In sync', 'The emulator matches the Terraform code.'],
  safe: ['warn', 'Safe drift', 'Small differences the agent is allowed to fix automatically.'],
  destructive: ['bad', 'Needs review', 'Fixing this would delete and recreate resources, so it waits for a human.'],
  security_only: ['warn', 'Frozen', 'Security-related changes are frozen until the gate passes.'],
};
function friendlyAgent(e) {
  const r = e.reason || '';
  const k = `${e.kind}.${e.action}`;
  if (k === 'action.apply_drift') return ['ok', 'Fixed drift automatically', 'Applied a safe change with terraform apply.'];
  if (k === 'action.restart_container') return ['ok', 'Restarted the emulator', 'The emulator had stopped; the agent brought it back.'];
  if (k === 'no_action.restart_container') return ['warn', 'Emulator was stopped', 'Detected the emulator was not running.'];
  if (k === 'no_action.apply_drift') {
    if (/known_issue/.test(r)) return ['info', 'Skipped a known limitation', 'The drift is a documented emulator gap, so it is ignored on purpose.'];
    if (/destructive/.test(r)) return ['warn', 'Held a change for review', 'The fix would delete resources — the agent may only apply safe changes.'];
    if (/FROZEN/.test(r)) return ['warn', 'Frozen by the security gate', 'No changes are applied while the gate is failing.'];
    return ['info', 'Decided not to act', r];
  }
  return ['info', `${e.kind} · ${e.action}`, r];
}
function changeKind(actions) {
  const a = actions || [];
  if (a.includes('delete') && a.includes('create')) return ['bad', 'replace'];
  if (a.includes('delete')) return ['bad', 'delete'];
  if (a.includes('create')) return ['info', 'create'];
  if (a.includes('update')) return ['warn', 'update'];
  return ['muted', a.join('/') || 'no-op'];
}

// ── UI pieces ───────────────────────────────────────────────
function ring(value, total, tone = 'brand', label = '') {
  const pct = total ? Math.max(0, Math.min(1, value / total)) : 0;
  const C = 2 * Math.PI * 26;
  return `<div class="ring ring--${tone}" role="img" aria-label="${esc(label || `${value} of ${total}`)}">
    <svg viewBox="0 0 64 64"><circle class="ring-bg" cx="32" cy="32" r="26"/>
      <circle class="ring-fg" cx="32" cy="32" r="26" stroke-dasharray="${(pct * C).toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 32 32)"/></svg>
    <span class="ring-txt">${Math.round(pct * 100)}<small>%</small></span></div>`;
}
function freshTag(t, src) {
  const f = freshness(t);
  const srcTxt = src === 'ci' ? 'updated by CI' : 'from last local run';
  return `<span class="fresh fresh--${f}" title="${esc(fmtDate(t))}"><i></i>${t ? `Updated ${ago(t)}` : 'No data yet'} · ${srcTxt}</span>`;
}
function runBtn(cfg, name) {
  if (!IS_LOCAL || !cfg.live || !['scan', 'verify', 'drift', 'deploy'].includes(name)) return '';
  return `<button class="btn btn--ghost btn--sm" data-run="${name}">${icon('play')} Run</button>`;
}
function card({ id, ic, title, sub, body, t, src, cfg, run, wide, tone, nofoot }) {
  return `<article class="card ${wide ? 'card--wide' : ''} ${tone ? `card--${tone}` : ''}" id="${id}">
    <header class="card-h"><span class="card-ic">${icon(ic)}</span>
      <div><h3>${title}</h3><p class="muted">${sub}</p></div></header>
    <div class="card-b">${body}</div>
    ${nofoot ? '' : `<footer class="card-f">${freshTag(t, src)}${run ? runBtn(cfg, run) : ''}</footer>`}
  </article>`;
}
function empty(msg, cmd) {
  return `<div class="empty">${icon('info')}<span>${msg}${cmd ? ` Run <code>${esc(cmd)}</code>.` : ''}</span></div>`;
}

// ── topbar / footer ─────────────────────────────────────────
function renderTopbar() {
  const nav = [['overview', '/', 'Overview'], ['aws', '/aws/', 'AWS'], ['azure', '/azure/', 'Azure']]
    .map(([k, h, l]) => `<a href="${h}" class="${PAGE === k ? 'active' : ''}" ${PAGE === k ? 'aria-current="page"' : ''}>${l}</a>`).join('');
  const theme = document.documentElement.dataset.theme;
  $('#topbar').innerHTML = `<div class="wrap topbar-in">
    <a class="brand" href="/">${icon('shield', 'brand-ic')}<span>IaC Security Gate <b>Lab</b></span></a>
    <nav class="tabs" aria-label="Pages">${nav}</nav>
    <div class="top-actions">
      <button class="chip" id="sync" title="Refresh now">${icon('refresh')}<span id="sync-txt">Loading…</span></button>
      ${IS_LOCAL ? `<span class="chip chip--live" id="live-badge" hidden>● Live</span>
        <button class="btn btn--primary btn--sm" id="trigger">${icon('play')} Run pipeline</button>` : ''}
      <button class="icon-btn" id="theme" aria-label="Switch to ${theme === 'dark' ? 'light' : 'dark'} theme">${icon(theme === 'dark' ? 'sun' : 'moon')}</button>
      <a class="icon-btn" href="${REPO}" target="_blank" rel="noopener" aria-label="GitHub repository">${icon('github')}</a>
    </div></div>`;
  $('#theme').onclick = () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('dash.theme', next); } catch {}
    renderTopbar(); paintSync();
  };
  $('#sync').onclick = () => refresh(true);
  const tr = $('#trigger');
  if (tr) tr.onclick = () => runAction(tr, '/trigger', 'Pipeline triggered');
}
function renderFoot() {
  $('#foot').innerHTML = `<p>Terraform must pass a <b>tfsec</b> security gate before it is applied — and only ever to local
    <a href="https://floci.io" target="_blank" rel="noopener">floci</a> emulators. No real cloud, no cost.</p>
    <p class="muted"><a href="${REPO}" target="_blank" rel="noopener">GitHub</a> · <a href="${REPO}/blob/main/CONTEXT.md" target="_blank" rel="noopener">Architecture</a> · MIT licence</p>`;
}
let lastCiTs = null;
function paintSync() {
  const el = $('#sync-txt'); if (!el) return;
  const f = freshness(lastCiTs);
  el.textContent = lastCiTs ? `Data ${ago(lastCiTs)}` : 'No data';
  $('#sync').className = `chip chip--${f}`;
  $('#sync').title = lastCiTs ? `Latest CI data: ${fmtDate(lastCiTs)} — click to refresh` : 'Refresh';
}

// ── cloud page ──────────────────────────────────────────────
const ui = { sev: 'ALL', q: '' };

function heroHTML(cfg, d) {
  const g = gateState(d.scan);
  const t = parseTs(d.scan?.timestamp);
  const ic = g.state === 'pass' ? 'check' : g.state === 'fail' ? 'x' : 'info';
  const fix = g.top ? `<a class="btn btn--light" href="https://avd.aquasec.com/misconfig/${esc(g.top.rule_id.toLowerCase())}" target="_blank" rel="noopener">How to fix ${icon('ext')}</a>` : '';
  return `<section class="hero hero--${g.state}" aria-labelledby="hero-t">
    <div class="hero-ic">${icon(ic)}</div>
    <div class="hero-main">
      <p class="eyebrow">${cfg.name} · security gate</p>
      <h1 id="hero-t">${esc(g.title)}</h1>
      <p class="hero-txt">${esc(g.text)}</p>
      <div class="hero-actions"><a class="btn btn--light" href="#findings">View findings ${icon('arrow')}</a>${fix}${runBtn(cfg, 'scan')}</div>
    </div>
    <div class="hero-meta">${freshTag(t, 'ci')}</div>
  </section>`;
}
function sevTilesHTML(scan) {
  const c = (!isErr(scan) && scan.counts) || {};
  const tiles = [['CRITICAL', 'Critical', 'Blocks deploy'], ['HIGH', 'High', 'Blocks deploy'], ['MEDIUM', 'Medium', 'Review soon'], ['LOW', 'Low', 'Nice to fix']];
  return `<div class="sev-grid">${tiles.map(([k, l, h]) => {
    const n = c[k.toLowerCase()] || 0;
    return `<button class="sev sev--${k.toLowerCase()} ${n ? '' : 'sev--zero'}" data-sev="${k}" aria-label="${n} ${l} findings — show in list">
      <span class="sev-n">${n}</span><span class="sev-l">${l}</span><span class="sev-h">${h}</span></button>`;
  }).join('')}</div>`;
}
function growthCard(cfg, g) {
  const t = parseTs(g?.timestamp);
  let body;
  if (isErr(g) || g.total_queued === undefined) body = empty('No rollout data yet.', 'scripts/grow-stack.sh');
  else {
    const done = g.status === 'complete';
    const n = done ? g.total_queued : g.applied_count || 0;
    body = `<div class="metric">${ring(n, g.total_queued, 'brand', `${n} of ${g.total_queued} resources rolled out`)}
      <div><div class="big">${n}<span> / ${g.total_queued}</span></div><p class="muted">resources created in the emulator</p>
      ${done ? '<p class="ok-txt">Rollout complete 🎉</p>' : `<p class="small">Next: <code title="${esc(g.next_target)}">${esc(shortAddr(g.next_target))}</code></p>`}</div></div>`;
  }
  const ci = ciUpdates(cfg, 'growth');
  return card({ id: 'c-growth', ic: 'rocket', title: 'Rollout progress',
    sub: ci ? 'CI adds one resource per run, safely and in order.' : 'Resources are added one at a time, safely and in order.',
    body, t, src: ci ? 'ci' : 'local' });
}
function verifyCard(cfg, v) {
  const t = parseTs(v?.timestamp);
  let body, tone;
  if (isErr(v) || v.total === undefined) body = empty('No health check yet.', `scripts/verify${cfg.key === 'azure' ? '-azure' : ''}.sh`);
  else if (cfg.key === 'aws') {
    const ok = v.all_passed;
    tone = ok ? '' : 'warn';
    body = `<div class="metric">${ring(v.passed, v.total, ok ? 'ok' : 'warn')}
      <div><div class="big">${v.passed}<span> / ${v.total}</span></div>
      <p class="muted">${ok ? 'All checked resources respond' : `${v.total - v.passed} resource(s) not reachable`}</p></div></div>`;
  } else {
    const issues = v.unexpected_issues || 0, known = (v.results || []).filter(r => r.known_issue).length;
    tone = issues ? 'warn' : '';
    body = `<div class="metric">${ring(v.found, v.total, issues ? 'warn' : 'ok')}
      <div><div class="big">${v.found}<span> / ${v.total}</span></div><p class="muted">resources found in the emulator</p>
      <p class="small">${issues ? `<span class="tag tag--warn">${plural(issues, 'unexpected issue')}</span> ` : ''}${known > 0 ? `<span class="tag">${known} known emulator gaps</span>` : ''}</p></div></div>`;
  }
  return card({ id: 'c-verify', ic: 'pulse', title: 'Health check', sub: 'Calls the cloud API directly to confirm resources really exist.', body, t, src: 'local', cfg, run: 'verify', tone });
}
function deployCard(cfg, dep) {
  if (!cfg.hasDeploy) {
    return card({ id: 'c-deploy', ic: 'box', title: 'Deployment', sub: 'How Azure resources are created.',
      body: `<p class="note">${icon('info')} Azure has no one-shot deploy — resources are created step by step by the rollout above.</p>`, nofoot: true });
  }
  const t = parseTs(dep?.timestamp);
  let body;
  if (isErr(dep) || !dep.outputs) body = empty('Not deployed yet.', 'scripts/deploy.sh');
  else {
    const outs = Object.entries(dep.outputs);
    body = `<div class="kv">${outs.slice(0, 5).map(([k, v]) => `<div><span>${esc(k.replace(/_/g, ' '))}</span><code title="${esc(v.value)}">${esc(String(v.value).split(':').pop())}</code></div>`).join('')}</div>`;
  }
  return card({ id: 'c-deploy', ic: 'box', title: 'Last deployment', sub: 'Key values Terraform reported after the last full deploy.', body, t, src: 'local', cfg, run: 'deploy' });
}
function sparkline(hist) {
  const runs = Array.isArray(hist) ? hist.slice(-20) : [];
  if (runs.length < 2) return '';
  const vals = runs.map(r => (r.changes || []).filter(c => !(c.actions || []).every(a => a === 'no-op')).length);
  const max = Math.max(1, ...vals), W = 300, H = 56, step = W / (vals.length - 1);
  const pts = vals.map((v, i) => [i * step, H - 6 - (v / max) * (H - 14)]);
  const path = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ');
  return `<figure class="spark"><svg viewBox="-4 0 ${W + 8} ${H}" preserveAspectRatio="none" role="img" aria-label="Drift changes over the last ${vals.length} runs">
      <path class="spark-area" d="${path} L${W} ${H} L0 ${H} Z"/><path class="spark-line" d="${path}"/>
      ${pts.map((p, i) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3.5"><title>${fmtDate(parseTs(runs[i].timestamp))}: ${plural(vals[i], 'change')}</title></circle>`).join('')}
    </svg><figcaption><span>${fmtDate(parseTs(runs[0].timestamp)).split(',')[0]}</span><span>Changes per check · max ${max}</span><span>latest</span></figcaption></figure>`;
}
function driftCard(cfg, dr, hist) {
  const t = parseTs(dr?.timestamp);
  let body, tone = '';
  if (isErr(dr) || dr.result === undefined) body = empty('No drift check yet.', `scripts/drift-check${cfg.key === 'azure' ? '-azure' : ''}.sh`);
  else {
    const cls = dr.result === 'no_drift' ? 'no_drift' : dr.classification;
    const [tn, label, txt] = DRIFT_TEXT[cls] || ['warn', 'Drift detected', 'The emulator differs from the code.'];
    tone = tn === 'bad' ? 'bad' : tn === 'warn' ? 'warn' : '';
    const changes = (dr.changes || []).filter(c => !(c.actions || []).every(a => a === 'no-op'));
    const row = c => { const [k, l] = changeKind(c.actions); return `<li><span class="tag tag--${k}">${l}</span><code title="${esc(c.address)}">${esc(shortAddr(c.address))}</code></li>`; };
    const pending = (dr.pending_growth || []).length;
    body = `<div class="drift-top"><span class="status status--${tn}">${esc(label)}</span><p>${esc(txt)}</p></div>
      ${sparkline(hist)}
      ${changes.length ? `<ul class="changes">${changes.slice(0, 4).map(row).join('')}</ul>
        ${changes.length > 4 ? `<details class="more"><summary>Show all ${changes.length} changes</summary><ul class="changes">${changes.slice(4).map(row).join('')}</ul></details>` : ''}` : ''}
      ${pending ? `<p class="small muted">${plural(pending, 'resource')} not created yet — that is rollout, not drift.</p>` : ''}`;
  }
  return card({ id: 'c-drift', ic: 'git', title: 'Infrastructure drift', sub: 'Does the running environment still match the code?', body, t, src: 'local', cfg, run: 'drift', wide: true, tone });
}
function agentCard(cfg, ag) {
  const arr = Array.isArray(ag) ? ag : [];
  const events = arr.filter(e => e.kind !== 'heartbeat');
  const hb = arr.filter(e => e.kind === 'heartbeat').pop();
  const t = parseTs((hb || events[events.length - 1])?.timestamp);
  let body;
  if (!arr.length) body = empty('The agent has not run yet.', `scripts/agent-loop${cfg.key === 'azure' ? '-azure' : ''}.sh`);
  else {
    const dedup = [];
    for (const e of events.slice().reverse()) {
      const p = dedup[dedup.length - 1];
      if (p && p.kind === e.kind && p.action === e.action && p.reason === e.reason) p.n++;
      else if (dedup.length < 4) dedup.push({ ...e, n: 1 });
    }
    body = `<ol class="timeline">${dedup.map(e => {
      const [tn, title, txt] = friendlyAgent(e);
      return `<li class="tl tl--${tn}" title="${esc(`${e.kind}.${e.action}: ${e.reason || ''}`)}">
        <span class="tl-dot"></span><div><b>${esc(title)}</b>${e.n > 1 ? ` <span class="tag">×${e.n}</span>` : ''}
        <p class="muted">${esc(txt)}</p><time>${esc(fmtDate(parseTs(e.timestamp)))}</time></div></li>`;
    }).join('') || '<li class="muted">Only heartbeats so far — nothing needed fixing.</li>'}</ol>`;
  }
  return card({ id: 'c-agent', ic: 'bot', title: 'Auto-remediation agent', sub: 'Fixes only safe drift on its own; anything risky waits for a human.', body, t, src: 'local' });
}

function findingsHTML(cfg, scan) {
  const all = (!isErr(scan) && scan.findings) || [];
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const counts = all.reduce((a, f) => (a[f.severity] = (a[f.severity] || 0) + 1, a), {});
  const chips = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s =>
    `<button class="fchip ${ui.sev === s ? 'on' : ''}" data-filter="${s}" aria-pressed="${ui.sev === s}">${s === 'ALL' ? 'All' : s[0] + s.slice(1).toLowerCase()} <span>${s === 'ALL' ? all.length : counts[s] || 0}</span></button>`).join('');
  return `<section class="panel" id="findings" aria-labelledby="f-t">
    <div class="panel-h"><div><h2 id="f-t">Security findings</h2><p class="muted">What tfsec found in the ${cfg.name} Terraform code. Click a row for details and a fix guide.</p></div></div>
    <div class="toolbar"><div class="fchips" role="group" aria-label="Filter by severity">${chips}</div>
      <label class="search">${icon('search')}<input id="fsearch" type="search" placeholder="Search findings…" value="${esc(ui.q)}" aria-label="Search findings"></label></div>
    <div id="flist">${findingsList(cfg, all, order)}</div></section>`;
}
function findingsList(cfg, all, order) {
  const q = ui.q.trim().toLowerCase();
  const list = all.filter(f => (ui.sev === 'ALL' || f.severity === ui.sev) &&
    (!q || `${f.description} ${f.rule_id} ${f.resource}`.toLowerCase().includes(q)))
    .sort((a, b) => order[a.severity] - order[b.severity]);
  if (!all.length) return empty('No findings — the code is clean. 🎉');
  if (!list.length) return empty('No findings match this filter.');
  const groups = {};
  list.forEach(f => (groups[category(f.resource, cfg.map)] ||= []).push(f));
  return Object.entries(groups).map(([g, fs]) => `<div class="fgroup"><h3>${esc(g)} <span>${fs.length}</span></h3>
    ${fs.map(f => `<details class="finding"><summary><span class="badge badge--${f.severity.toLowerCase()}">${f.severity[0] + f.severity.slice(1).toLowerCase()}</span>
      <span class="f-desc">${esc(f.description)}</span>${icon('chevron', 'chev')}</summary>
      <div class="f-body"><dl><div><dt>Rule</dt><dd><code>${esc(f.rule_id)}</code></dd></div>
        <div><dt>Resource</dt><dd><code>${esc(f.resource)}</code></dd></div>${f.line ? `<div><dt>Line</dt><dd>${esc(f.line)}</dd></div>` : ''}</dl>
        <a class="btn btn--ghost btn--sm" href="https://avd.aquasec.com/misconfig/${esc(String(f.rule_id).toLowerCase())}" target="_blank" rel="noopener">Fix guide ${icon('ext')}</a></div></details>`).join('')}</div>`).join('');
}

function renderCloud(cfg, d) {
  const old = ['deploy', 'verify', 'drift', 'agent', ...(ciUpdates(cfg, 'growth') ? [] : ['growth'])].map(k => parseTs(k === 'agent' ? (Array.isArray(d.agent) ? d.agent[d.agent.length - 1]?.timestamp : null) : d[k]?.timestamp)).filter(Boolean);
  const oldest = old.length ? Math.max(...old) : null;
  const notice = oldest && Date.now() - oldest > 14 * DAY
    ? `<p class="notice">${icon('info')}<span>CI refreshes the <b>security scan</b>${cfg.key === 'aws' ? ' and <b>rollout</b>' : ''} automatically. The other cards show the last <b>local run</b> against the emulator (${esc(fmtDate(oldest).split(',')[0])}) and update when the scripts are run again.</span></p>` : '';
  $('#main').innerHTML = `${heroHTML(cfg, d)}${sevTilesHTML(d.scan)}
    <div class="sec-h"><h2>Environment health</h2><p class="muted">The ${cfg.name} emulator (${cfg.emulator}, port ${cfg.port}).</p></div>${notice}
    <div class="grid">${growthCard(cfg, d.growth)}${verifyCard(cfg, d.verify)}${deployCard(cfg, d.deploy)}${driftCard(cfg, d.drift, d.driftHist)}${agentCard(cfg, d.agent)}</div>
    ${findingsHTML(cfg, d.scan)}`;
  wireCloud(cfg, d);
}
function wireCloud(cfg, d) {
  const all = (!isErr(d.scan) && d.scan.findings) || [];
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const redraw = () => {
    $('#flist').innerHTML = findingsList(cfg, all, order);
    $$('.fchip').forEach(b => { const on = b.dataset.filter === ui.sev; b.classList.toggle('on', on); b.setAttribute('aria-pressed', on); });
  };
  $$('.fchip').forEach(b => b.onclick = () => { ui.sev = b.dataset.filter; redraw(); });
  $$('.sev').forEach(b => b.onclick = () => { ui.sev = b.dataset.sev; redraw(); $('#findings').scrollIntoView({ behavior: 'smooth' }); });
  const s = $('#fsearch');
  if (s) s.oninput = () => { ui.q = s.value; $('#flist').innerHTML = findingsList(cfg, all, order); };
  wireRunButtons();
}

// ── overview page ───────────────────────────────────────────
function overviewCard(cfg, d) {
  const g = gateState(d.scan);
  const c = (!isErr(d.scan) && d.scan.counts) || {};
  const gr = d.growth && !isErr(d.growth) ? d.growth : null;
  const n = gr ? (gr.status === 'complete' ? gr.total_queued : gr.applied_count || 0) : 0;
  return `<a class="ov ov--${g.state}" href="/${cfg.key}/">
    <div class="ov-h"><span class="ov-cloud">${icon('cloud')} ${cfg.name}</span>
      <span class="status status--${g.state === 'pass' ? 'ok' : g.state === 'fail' ? 'bad' : 'muted'}">${g.state === 'pass' ? 'Passing' : g.state === 'fail' ? 'Blocked' : 'No data'}</span></div>
    <h2>${esc(g.title)}</h2><p class="muted ov-txt">${esc(g.text)}</p>
    <div class="ov-sev">${['critical', 'high', 'medium', 'low'].map(k => `<span class="mini mini--${k}"><b>${c[k] || 0}</b>${k}</span>`).join('')}</div>
    <div class="ov-foot">${gr ? `<div class="ov-roll">${ring(n, gr.total_queued, 'brand')}<div><b>${n} / ${gr.total_queued}</b><span class="muted">rolled out</span></div></div>` : '<span></span>'}
      <span class="ov-go">Open ${cfg.name} ${icon('arrow')}</span></div></a>`;
}
function renderOverview(aws, az) {
  $('#main').innerHTML = `<section class="intro">
      <p class="eyebrow">Shift-left infrastructure security</p>
      <h1>Insecure Terraform never reaches the cloud.</h1>
      <p class="lead">Every change is scanned by <b>tfsec</b>. HIGH or CRITICAL issues block the deploy; everything else is applied to local AWS and Azure emulators — no real cloud, no cost.</p>
    </section>
    <div class="ov-grid">${overviewCard(CLOUDS.aws, aws)}${overviewCard(CLOUDS.azure, az)}</div>
    <section class="panel how"><div class="panel-h"><div><h2>How it works</h2><p class="muted">From pull request to emulator, with a hard security stop in between.</p></div></div>
      <ol class="steps">
        <li>${icon('git')}<b>1 · Push</b><span>A pull request or the scheduled CI run starts the pipeline.</span></li>
        <li>${icon('shield')}<b>2 · Gate</b><span>tfsec scans the Terraform. HIGH / CRITICAL findings stop here.</span></li>
        <li>${icon('rocket')}<b>3 · Roll out</b><span>Code that passes is applied to the floci emulators, one resource at a time.</span></li>
        <li>${icon('bot')}<b>4 · Watch</b><span>Health checks, drift detection and a bounded agent keep it in sync.</span></li>
      </ol>
      <img class="diagram" src="/pipeline.svg" alt="Pipeline diagram: push, tfsec gate, blocked or terraform apply to AWS and Azure emulators, dashboard" width="880" height="270" loading="lazy"></section>`;
}

// ── data refresh / live mode ────────────────────────────────
let state = {};
async function refresh(manual = false) {
  try {
    if (PAGE === 'overview') {
      const [aws, az] = await Promise.all([loadCloud(CLOUDS.aws), loadCloud(CLOUDS.azure)]);
      state = { aws, azure: az };
      if (!document.querySelector('details[open]')) renderOverview(aws, az);
      lastCiTs = Math.max(...[aws.scan, aws.growth, az.scan, az.growth].map(x => parseTs(x?.timestamp) || 0)) || null;
      checkNetwork([aws.scan, az.scan]);
    } else {
      const cfg = CLOUDS[PAGE];
      const d = await loadCloud(cfg);
      applyCloud(cfg, d);
    }
    paintSync();
    if (manual) announce('Dashboard refreshed');
  } catch (e) { console.error('[dashboard] refresh failed', e); }
}
function applyCloud(cfg, d) {
  state = d;
  // Don't yank the page while the user has a finding expanded or is typing.
  const busy = document.querySelector('.finding[open], .more[open]') || document.activeElement?.id === 'fsearch';
  if (!busy || !$('#findings')) renderCloud(cfg, d);
  lastCiTs = Math.max(parseTs(d.scan?.timestamp) || 0, parseTs(d.growth?.timestamp) || 0) || null;
  checkNetwork([d.scan]);
}
function checkNetwork(xs) {
  const t = $('#toast');
  if (xs.every(x => x && x.__networkError)) { t.textContent = 'Can’t reach the dashboard data — retrying…'; t.hidden = false; }
  else t.hidden = true;
}
const announce = m => { const el = $('#aria-live'); if (el) el.textContent = m; };

function startLive(cfg) {
  const es = new EventSource(`${DATA_SERVER}/live`);
  es.onopen = () => { const b = $('#live-badge'); if (b) b.hidden = false; };
  es.onmessage = async e => {
    try {
      const s = JSON.parse(e.data);
      const d = { scan: s.scan, deploy: s.deploy, growth: s.growth, verify: s.verify, drift: s.drift, agent: s.agent, driftHist: state.driftHist };
      applyCloud(cfg, d); paintSync();
      Object.entries(s._running || {}).forEach(([k, on]) => $$(`[data-run="${k}"]`).forEach(b => b.classList.toggle('running', !!on)));
    } catch (err) { console.warn('[dashboard] SSE parse error', err); }
  };
  es.onerror = () => { const b = $('#live-badge'); if (b) b.hidden = true; es.close(); setTimeout(() => startLive(cfg), 5000); };
}

// Token-protected POSTs to the local data-server (see scripts/data-server.py).
let token = null;
async function serverAction(path, retried = false) {
  if (!token) {
    const s = await fetch(`${DATA_SERVER}/session`);
    if (!s.ok) throw new Error(`session HTTP ${s.status}`);
    token = (await s.json()).token;
  }
  const r = await fetch(`${DATA_SERVER}${path}`, { method: 'POST', headers: { 'X-Floci-Token': token } });
  if (r.status === 401 && !retried) { token = null; return serverAction(path, true); }
  return r;
}
async function runAction(btn, path, okMsg) {
  const html = btn.innerHTML;
  btn.disabled = true; btn.classList.add('running');
  try {
    const r = await serverAction(path);
    const j = await r.json().catch(() => ({}));
    toast(r.ok && (j.started || j.triggered || j.already_running) ? (j.already_running ? 'Already running' : okMsg) : 'Request failed');
  } catch { toast('Local data-server is not running (scripts/data-server.py)'); }
  setTimeout(() => { btn.disabled = false; btn.classList.remove('running'); btn.innerHTML = html; }, 2500);
}
function wireRunButtons() {
  $$('[data-run]').forEach(b => b.onclick = () => runAction(b, `/run/${encodeURIComponent(b.dataset.run)}`, `Started ${b.dataset.run}`));
}
let toastTimer;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 4000);
}

// ── boot ────────────────────────────────────────────────────
renderTopbar();
renderFoot();
refresh();
setInterval(refresh, REFRESH_MS);
setInterval(paintSync, 30_000);
if (IS_LOCAL && CLOUDS[PAGE]?.live) startLive(CLOUDS[PAGE]);
