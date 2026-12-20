/* MiroDesk by Mirotech Solutions – management panel (same look as OmniPrint) */
(() => {
'use strict';
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmt = (n, d = 0) => (n === null || n === undefined || n === '' ? '—' : Number(n).toLocaleString('he-IL', { maximumFractionDigits: d }));
const DAY = 86400;
const verGt = (a, b) => { const x = String(a || '').split('.').map(Number), y = String(b || '').split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };
const nowS = () => Math.floor(Date.now() / 1000);
const dt = (t) => (t ? new Date(t * 1000).toLocaleString('he-IL', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' }) : '—');
const ago = (t) => {
  if (!t) return 'אף פעם';
  const s = nowS() - t;
  if (s < 90) return 'עכשיו';
  if (s < 3600) return `לפני ${Math.round(s / 60)} דק׳`;
  if (s < DAY) return `לפני ${Math.round(s / 3600)} שע׳`;
  return `לפני ${Math.round(s / DAY)} ימים`;
};
const SEV_HE = { critical: 'קריטי', warning: 'אזהרה', info: 'מידע' };
const ROLE_HE = { admin: 'מנהל', tech: 'טכנאי' };
const SW_HE = { added: 'הותקנה', removed: 'הוסרה', updated: 'עודכנה' };
const POS_HE = { br: 'ימין למטה', bl: 'שמאל למטה', tr: 'ימין למעלה', tl: 'שמאל למעלה' };

// ---------- icons & logo ----------
const ICONS = {
  dash: 'M3 13h8V3H3zM13 21h8v-6h-8zM13 3v8h8V3zM3 21h8v-4H3z', customers: 'M3 21V7l9-4 9 4v14M9 21v-6h6v6',
  devices: 'M2 4h20v12H2zM8 20h8M12 16v4', alerts: 'M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0',
  software: 'M21 16V8l-9-5-9 5v8l9 5zM3.3 7L12 12l8.7-5M12 22V12',
  team: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8',
  audit: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', settings: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
  logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9', menu: 'M3 6h18M3 12h18M3 18h18',
  remote: 'M2 4h20v12H2zM8 20h8M12 16v4M9 8l-2 2 2 2M15 8l2 2-2 2', info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z', trash: 'M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6',
  msg: 'M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z', key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zM15.5 7.5l3 3L22 7l-3-3',
  copy: 'M9 9h13v13H9zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1', link: 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7',
  cpu: 'M4 4h16v16H4zM9 9h6v6H9zM9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3', ram: 'M2 7h20v10H2zM6 7v10M10 7v10M14 7v10M18 7v10',
  disk: 'M22 12H2M5.5 5h13L22 12v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6zM6 16h.01M10 16h.01', net: 'M5 12.6a10 10 0 0 1 14 0M8.5 16.1a5 5 0 0 1 7 0M2 8.8a15 15 0 0 1 20 0M12 20h.01',
  board: 'M3 3h18v18H3zM7 7h4v4H7zM15 7h2M15 11h2M7 15h10', screen: 'M2 3h20v14H2zM8 21h8M12 17v4', battery: 'M1 7h18v10H1zM23 11v2M5 10v4', gpu: 'M2 6h20v12H2zM6 18v3M10 18v3M7 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0M14 10h4v4h-4z',
  wa: 'M3 21l1.7-5A8.5 8.5 0 1 1 8 19.4zM9 9.5c0 3 2.5 5.5 5.5 5.5l1.3-1.3-2-1-1 .8a4 4 0 0 1-2.3-2.3l.8-1-1-2z', mail: 'M4 4h16v16H4zM22 6l-10 7L2 6',
  calls: 'M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-2.5z', phone: 'M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.7 2z',
  user: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', note: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M16 13H8M16 17H8', pin: 'M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0zM12 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  hand: 'M18 11V6a2 2 0 0 0-4 0M14 10V4a2 2 0 0 0-4 0v2M10 10.5V6a2 2 0 0 0-4 0v8M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.9-6-2.4l-3.6-3.6a2 2 0 0 1 2.8-2.8L7 15', check: 'M20 6L9 17l-5-5', mobile: 'M5 2h14v20H5zM12 18h.01',
  plus: 'M12 5v14M5 12h14', search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3', lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4',
};
const I = (name, size = 18) => `<svg class="ic" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name] || ''}"/></svg>`;
// MiroDesk app icon (brand/mirodesk-icon.svg): gradient monitor with gear + screwdriver. bg=null → no tile (navy surfaces only)
let _lg = 0;
const LOGO_ICON = (size = 40, bg = '#11243E') => { const g = 'lg' + (++_lg); return `<svg width="${size}" height="${size}" viewBox="0 0 512 512" aria-hidden="true">${bg ? `<rect width="512" height="512" rx="112" fill="${bg}"/>` : ''}<defs> <linearGradient id="${g}a" x1="0%" y1="0%" x2="100%" y2="0%"> <stop offset="0%" stop-color="#2596FF"/> <stop offset="50%" stop-color="#5889C8"/> <stop offset="100%" stop-color="#FF8319"/> </linearGradient> <linearGradient id="${g}b" gradientUnits="userSpaceOnUse" x1="64" y1="0" x2="448" y2="0"> <stop offset="0%" stop-color="#2596FF"/> <stop offset="50%" stop-color="#5889C8"/> <stop offset="100%" stop-color="#FF8319"/> </linearGradient> </defs> <rect x="64" y="88" width="384" height="256" rx="24" ry="24" fill="none" stroke="url(#${g}a)" stroke-width="18" stroke-linejoin="round"/> <line x1="64" y1="296" x2="448" y2="296" stroke="url(#${g}b)" stroke-width="16"/> <path d="M 212 344 C 212 380, 196 404, 168 416 L 344 416 C 316 404, 300 380, 300 344" fill="none" stroke="url(#${g}a)" stroke-width="18" stroke-linecap="round" stroke-linejoin="round"/> <g transform="translate(226, 192)" fill="none" stroke="#FFFFFF" stroke-width="11" stroke-linecap="round" stroke-linejoin="round"> <circle cx="0" cy="0" r="20"/> <path d="M -8 -48 L 8 -48 L 11 -36 A 38 38 0 0 1 22 -31 L 33 -37 L 44 -26 L 37 -15 A 38 38 0 0 1 42 -4 L 54 -1 L 54 15 L 42 18 A 38 38 0 0 1 37 29 L 44 40 L 33 51 L 22 44 A 38 38 0 0 1 11 49 L 8 61 L -8 61 L -11 49 A 38 38 0 0 1 -22 44 L -33 51 L -44 40 L -37 29 A 38 38 0 0 1 -42 18 L -54 15 L -54 -1 L -42 -4 A 38 38 0 0 1 -37 -15 L -44 -26 L -33 -37 L -22 -31 A 38 38 0 0 1 -11 -36 Z" transform="translate(0, -6.5) scale(0.88)"/> </g> <g transform="translate(278, 192) rotate(45)" fill="none" stroke="#FFFFFF" stroke-width="11" stroke-linecap="round" stroke-linejoin="round"> <rect x="-12" y="6" width="24" height="48" rx="10" fill="#11243E" stroke="#FFFFFF" stroke-width="11"/> <line x1="0" y1="6" x2="0" y2="-42"/> <polygon points="-5,-42 5,-42 3,-54 -3,-54" fill="#FFFFFF" stroke="#FFFFFF" stroke-width="4"/> </g></svg>`; };
const WORDMARK = (color = '#13294B', size = 19) => `<span class="wm${/^#(fff|ffffff|c9d3e3)$/i.test(color) ? ' dk' : ''}" dir="ltr" style="font-size:${size}px"><span class="o">Miro</span><span class="p">Desk</span></span>`;

let ME = null;

// ---------- api ----------
async function api(path, opts = {}) {
  const o = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
  if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers['content-type'] = 'application/json'; }
  const r = await fetch(path, o);
  let j = {};
  try { j = await r.json(); } catch {}
  if (r.status === 401 && !path.startsWith('/api/auth')) { ME = null; go('/login'); throw new Error('נדרשת התחברות'); }
  if (!r.ok) { const e = new Error(j.error || 'שגיאה'); e.data = j; throw e; }
  return j;
}
function toast(msg, isErr) {
  const d = document.createElement('div');
  d.textContent = msg;
  if (isErr) d.className = 'e';
  $('#toast').appendChild(d);
  setTimeout(() => d.remove(), isErr ? 6000 : 3500);
}
const fail = (e) => toast(e.message || String(e), true);
function modal(title, inner, onOk, okText = 'שמירה') {
  const bg = document.createElement('div');
  bg.className = 'modal-bg';
  bg.innerHTML = `<div class="modal"><h3>${esc(title)}</h3><div class="mb">${inner}</div>
    <div class="foot">${onOk ? `<button class="btn ok">${esc(okText)}</button>` : ''}<button class="btn sec cancel">${onOk ? 'ביטול' : 'סגירה'}</button></div></div>`;
  document.body.appendChild(bg);
  const close = () => bg.remove();
  bg.addEventListener('click', (e) => { if (e.target === bg) close(); });
  $('.cancel', bg).onclick = close;
  if (onOk) {
    $('.ok', bg).onclick = async () => {
      const b = $('.ok', bg);
      b.disabled = true;
      try { if ((await onOk(bg)) !== false) close(); } catch (e) { fail(e); } finally { b.disabled = false; }
    };
  }
  const f = $('input,select,textarea', bg);
  if (f) f.focus();
  return bg;
}
const confirmBox = (text, okText = 'אישור') => new Promise((res) => {
  const m = modal('אישור', `<p>${esc(text)}</p>`, () => { res(true); }, okText);
  $('.cancel', m).addEventListener('click', () => res(false));
});
const form = (root) => { const o = {}; $$('[name]', root).forEach((el) => { o[el.name] = el.type === 'checkbox' ? el.checked : el.value.trim(); }); return o; };
const copy = async (text, what = 'הועתק') => { try { await navigator.clipboard.writeText(text); toast(what); } catch { prompt('העתקה:', text); } };

// ---------- router ----------
function go(p) { if (location.hash !== '#' + p) location.hash = '#' + p; else route(); }
function parseHash() {
  const h = location.hash.slice(1) || '/';
  const [path, qs] = h.split('?');
  return { path, q: new URLSearchParams(qs || '') };
}
const ROUTES = [];
const on = (re, fn, opts = {}) => ROUTES.push({ re, fn, ...opts });
async function route() {
  closeCtx();
  const { path, q } = parseHash();
  for (const r of ROUTES) {
    const m = path.match(r.re);
    if (!m) continue;
    if (r.public) return r.fn(m, q);
    if (!ME) { try { ME = await api('/api/me'); } catch { return go('/login'); } }
    if (r.admin && ME.user.role !== 'admin') return go('/');
    shell(r.nav || '');
    const main = $('#main');
    main.innerHTML = '<div class="boot">טוען…</div>';
    try { await r.fn(m, q, main); } catch (e) { if (e.message !== 'נדרשת התחברות') main.innerHTML = `<div class="card empty">${esc(e.message)}</div>`; }
    return;
  }
  go('/');
}
window.addEventListener('hashchange', route);

// ---------- shell ----------
function shell(active) {
  if (!$('.shell')) {
    const u = ME.user;
    const navItem = (k, href, icon, text) => `<a href="#${href}" data-k="${k}">${I(icon)}<span>${text}</span></a>`;
    const initials = (u.name || u.email).trim().split(/\s+/).map((w) => w[0]).slice(0, 2).join('');
    $('#app').innerHTML = `
    <div class="mobbar"><button id="mb" aria-label="תפריט">${I('menu', 22)}</button>${LOGO_ICON(30, null)}${WORDMARK('#FFFFFF', 17)}</div>
    <div class="shell">
      <aside class="side" id="side">
        <div class="brand">${LOGO_ICON(40, '#fff0')}<div>${WORDMARK('#FFFFFF', 19)}<small dir="ltr">by Mirotech Solutions</small></div></div>
        <nav class="nav">
          ${navItem('dash', '/', 'dash', 'לוח בקרה')}
          ${navItem('customers', '/customers', 'customers', 'לקוחות')}
          ${navItem('devices', '/devices', 'devices', 'מחשבים')}
          ${navItem('calls', '/calls', 'calls', 'קריאות שירות')}
          ${navItem('alerts', '/alerts', 'alerts', 'התראות')}
          ${navItem('software', '/software', 'software', 'חיפוש תוכנות')}
          <div class="sep">חשבון</div>
          ${u.role === 'admin' ? navItem('team', '/team', 'team', 'צוות וטכנאים') : ''}
          ${u.role === 'admin' ? navItem('audit', '/audit', 'audit', 'יומן פעולות') : ''}
          ${navItem('settings', '/settings', 'settings', 'הגדרות')}
        </nav>
        <div class="me"><div class="av">${esc(initials)}</div><div class="who"><b>${esc(u.name || u.email)}</b><span>${ROLE_HE[u.role] || ''}</span></div>
          <a href="#" id="logout" aria-label="יציאה" title="יציאה">${I('logout')}</a></div>
      </aside>
      <main class="main"><div id="secb"></div><div id="main"></div></main>
    </div>`;
    $('#logout').onclick = async (e) => { e.preventDefault(); await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); ME = null; $('#app').innerHTML = ''; go('/login'); };
    $('#mb').onclick = () => $('#side').classList.toggle('open');
  }
  $$('.nav a[data-k]').forEach((a) => a.classList.toggle('on', a.dataset.k === active));
  $('#side').classList.remove('open');
  $('#secb').innerHTML = ME.user.role === 'admin' && !ME.user.totp
    ? `<div class="banner">${I('lock')} מומלץ מאוד להפעיל אימות דו-שלבי לחשבון המנהל – יש לו גישת שליטה מרחוק לכל המחשבים. <a href="#/settings">להפעלה</a></div>` : '';
  refreshAlertBadge();
  refreshCallsBadge();
}
async function refreshAlertBadge() {
  try {
    const { kpi } = await api('/api/dashboard');
    const a = $('.nav a[data-k="alerts"]');
    if (!a) return;
    let b = $('.badge', a);
    if (!kpi.alerts) { if (b) b.remove(); return; }
    if (!b) { b = document.createElement('span'); b.className = 'badge'; a.appendChild(b); }
    b.textContent = kpi.alerts;
  } catch {}
}
async function refreshCallsBadge() {
  try {
    const { calls } = await api('/api/calls?status=active');
    const a = $('.nav a[data-k="calls"]');
    if (!a) return;
    let b = $('.badge', a);
    if (!calls.length) { if (b) b.remove(); return; }
    if (!b) { b = document.createElement('span'); b.className = 'badge'; a.appendChild(b); }
    b.textContent = calls.length;
  } catch {}
}
const top = (title, actions = '') => `<div class="top"><h1>${title}</h1><div class="btns">${actions}</div></div>`;

// ---------- widgets ----------
const onlineDot = (d) => `<span class="dot ${d.online ? 'ok' : d.last_seen ? 'bad' : 'off'}" title="${d.online ? 'מחובר' : 'לא מחובר · ' + ago(d.last_seen)}"></span>`;
const devName = (d) => esc(d.label || d.hostname || 'מחשב חדש');
function mbar(pct) {
  if (pct === null || pct === undefined) return '<span class="muted">—</span>';
  const p = Math.max(0, Math.min(100, Math.round(pct)));
  return `<span class="mbar ${p >= 90 ? 'bad' : p >= 75 ? 'warn' : ''}"><span class="b"><i style="width:${p}%"></i></span><span>${p}%</span></span>`;
}
function diskBar(d) {
  if (!d.disk_total_gb) return '<span class="muted">—</span>';
  const used = 100 - (d.disk_free_gb / d.disk_total_gb) * 100;
  return `<span title="${fmt(d.disk_free_gb)}GB פנוי">${mbar(used)}</span>`;
}
function lineChart(points, keys, h = 160) {
  if (!points.length) return '<div class="empty">אין עדיין נתונים מ-24 השעות האחרונות</div>';
  const W = 720, P = 26;
  const t0 = points[0].ts, t1 = points[points.length - 1].ts || t0 + 1;
  const X = (t) => P + ((t - t0) / Math.max(1, t1 - t0)) * (W - P * 2);
  const Y = (v) => h - P - (Math.max(0, Math.min(100, v)) / 100) * (h - P * 2);
  const colors = { cpu: '#1D6FE0', ram: '#F7801A' };
  const lines = keys.map((k) => `<polyline fill="none" stroke="${colors[k]}" stroke-width="2" points="${points.filter((p) => p[k] != null).map((p) => `${X(p.ts).toFixed(1)},${Y(p[k]).toFixed(1)}`).join(' ')}"/>`).join('');
  const grid = [0, 50, 100].map((v) => `<line x1="${P}" x2="${W - P}" y1="${Y(v)}" y2="${Y(v)}" stroke="#E3E8F1"/><text x="${P - 6}" y="${Y(v) + 4}" font-size="10" fill="#5B6B82" text-anchor="end">${v}%</text>`).join('');
  return `<svg class="chart" viewBox="0 0 ${W} ${h}" dir="ltr">${grid}${lines}</svg>
    <div class="small muted" style="display:flex;gap:14px;justify-content:center"><span><b style="color:#1D6FE0">━</b> מעבד</span><span><b style="color:#F7801A">━</b> זיכרון</span></div>`;
}
function alertsTable(list, withCustomer = true) {
  if (!list.length) return '<div class="empty">אין התראות פתוחות 🎉</div>';
  return `<div class="tw"><table><thead><tr><th>חומרה</th>${withCustomer ? '<th>לקוח</th>' : ''}<th>מחשב</th><th>התראה</th><th>מאז</th><th></th></tr></thead><tbody>
    ${list.map((a) => `<tr><td><span class="tag ${a.severity}">${SEV_HE[a.severity] || a.severity}</span></td>
      ${withCustomer ? `<td><a href="#/customers/${a.customer_id}">${esc(a.customer)}</a></td>` : ''}
      <td><a href="#/devices/${a.device_id}">${esc(a.label || a.hostname || 'מחשב')}</a></td><td class="wrap">${esc(a.message)}</td><td class="muted">${a.resolved_at ? 'נסגרה ' + ago(a.resolved_at) : ago(a.started_at)}</td>
      <td>${a.resolved_at ? '' : `<div class="btns"><button class="btn sm" data-remote="${a.device_id}">${I('remote', 15)} שליטה</button><button class="btn sm sec" data-close="${a.id}">סגור</button></div>`}</td></tr>`).join('')}
    </tbody></table></div>`;
}
function bindAlerts(root, reload) {
  $$('[data-close]', root).forEach((b) => (b.onclick = async () => { try { await api(`/api/alerts/${b.dataset.close}/close`, { method: 'POST' }); reload(); } catch (e) { fail(e); } }));
  $$('[data-remote]', root).forEach((b) => (b.onclick = () => remoteControl(+b.dataset.remote)));
}

// ---------- devices table + right-click menu ----------
// ---------- health gauge ----------
const HEALTH = { good: ['#15803D', 'תקין'], fair: ['#D97706', 'דורש תשומת לב'], bad: ['#B91C1C', 'דורש טיפול'] };
function healthGauge(h, size = 150) {
  if (!h) return '';
  const [col] = HEALTH[h.level] || HEALTH.good;
  const r = 54, c = Math.PI * r, val = Math.max(0, Math.min(100, h.score)) / 100;
  return `<svg width="${size}" height="${size * 0.62}" viewBox="0 0 140 86" role="img" aria-label="בריאות ${h.score} מתוך 100">
    <path d="M16 74 A54 54 0 0 1 124 74" fill="none" stroke="#E3E8F1" stroke-width="13" stroke-linecap="round"/>
    <path d="M16 74 A54 54 0 0 1 124 74" fill="none" stroke="${col}" stroke-width="13" stroke-linecap="round" stroke-dasharray="${(c * val).toFixed(1)} ${c.toFixed(1)}"/>
    <text x="70" y="66" text-anchor="middle" font-size="30" font-weight="800" fill="#0F1B2D">${h.score}</text></svg>`;
}
const healthPill = (h) => h ? `<span class="hp-pill" style="background:${HEALTH[h.level][0]}" title="${esc(HEALTH[h.level][1] + (h.reasons.length ? ': ' + h.reasons.map((x) => x.why).join(' · ') : ''))}">${h.score}</span>` : '';
function devicesTable(list, withCustomer = true) {
  if (!list.length) return '<div class="empty">אין עדיין מחשבים. שלחו ללקוח את קישור ההתקנה מכרטיס הלקוח.</div>';
  return `<div class="tw"><table><thead><tr><th></th><th>מחשב</th>${withCustomer ? '<th>לקוח</th>' : ''}<th>משתמש</th><th class="hide-md">מערכת הפעלה</th><th>מעבד</th><th>זיכרון</th><th>דיסק</th><th>בריאות</th><th>RustDesk ID</th><th>דיווח אחרון</th><th></th></tr></thead><tbody>
    ${list.map((d) => `<tr class="click ctxable" data-dev="${d.id}">
      <td>${onlineDot(d)}</td><td><b>${devName(d)}</b>${d.pol_status && d.pol_status.lock && d.pol_status.lock !== 'off' ? ` <span class="tag warning" title="${esc(LOCK_HE[d.pol_status.lock])}">${I('lock', 11)}</span>` : ''}${d.label && d.hostname ? `<div class="small muted ltr">${esc(d.hostname)}</div>` : ''}</td>
      ${withCustomer ? `<td>${esc(d.customer)}</td>` : ''}
      <td class="small">${esc(d.logged_user || '—')}</td><td class="small hide-md">${esc((d.os || '—').replace('Microsoft ', ''))}</td>
      <td>${mbar(d.cpu_pct)}</td><td>${mbar(d.ram_pct)}</td><td>${diskBar(d)}</td><td>${healthPill(d.health)}</td>
      <td class="num">${d.rd_id ? `<span class="code">${esc(d.rd_id)}</span>` : '<span class="muted">—</span>'}</td>
      <td class="muted small">${ago(d.last_seen)}${d.alerts ? ` <span class="tag warning">${d.alerts}</span>` : ''}</td>
      <td><button class="btn sm sec" data-menu="${d.id}" aria-label="פעולות">⋮</button></td></tr>`).join('')}
    </tbody></table></div>
    <p class="small muted" style="margin-top:10px">טיפ: קליק ימני על מחשב פותח את תפריט הפעולות, כולל שליטה מרחוק.</p>`;
}
const MOBILE = matchMedia('(pointer: coarse)').matches && innerWidth < 900;
let CTX = null;
function closeCtx() { if (CTX) { CTX.remove(); CTX = null; } }
document.addEventListener('click', (e) => { if (CTX && !CTX.contains(e.target)) closeCtx(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeCtx(); });
window.addEventListener('scroll', closeCtx, true);
function deviceMenu(dev, x, y, reload) {
  closeCtx();
  const admin = ME.user.role === 'admin';
  const m = document.createElement('div');
  m.className = 'ctx';
  m.innerHTML = `<div class="h">${devName(dev)}</div>
    <button class="pri" data-a="remote">${I('remote')} שליטה מרחוק</button>
    <button data-a="open">${I('info')} פרטי המחשב</button>
    <hr>
    <button data-a="refresh">${I('refresh')} רענון מלאי חומרה ותוכנה</button>
    <button data-a="message">${I('msg')} שליחת הודעה למשתמש</button>
    <button data-a="rename">${I('edit')} שינוי שם תצוגה</button>
    <button data-a="copy">${I('copy')} העתקת RustDesk ID</button>
    <hr>
    ${(dev.override && dev.override.lock ? dev.override.lock : dev.pol_status && dev.pol_status.lock) === 'full' ? `<button data-a="unlocknet">${I('lock')} שחרור האינטרנט</button>` : `<button data-a="locknet">${I('lock')} נעילת אינטרנט</button>`}
    <button data-a="policy">${I('edit')} סינון והגנה…</button>
    <button data-a="update">${I('refresh')} עדכון גרסת הסוכן</button>
    ${admin ? `<button data-a="ucode">${I('lock')} קוד הסרה חד-פעמי</button>` : ''}
    ${admin ? `<hr><button class="bad" data-a="remove">${I('trash')} הסרת המחשב</button>` : ''}`;
  document.body.appendChild(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(8, Math.min(x, innerWidth - r.width - 8)) + 'px';
  m.style.top = Math.max(8, Math.min(y, innerHeight - r.height - 8)) + 'px';
  CTX = m;
  m.onclick = async (e) => {
    const b = e.target.closest('button[data-a]');
    if (!b) return;
    closeCtx();
    try { await deviceAction(b.dataset.a, dev, reload); } catch (er) { fail(er); }
  };
}
async function deviceAction(a, dev, reload) {
  if (a === 'remote') return remoteControl(dev.id);
  if (a === 'open') return go(`/devices/${dev.id}`);
  if (a === 'refresh') { await api(`/api/devices/${dev.id}/refresh`, { method: 'POST' }); return toast('המלאי יתעדכן בדיווח הבא של המחשב'); }
  if (a === 'policy') return go(`/devices/${dev.id}?t=pol`);
  if (a === 'ucode') return uninstallCodeBox(dev);
  if (a === 'update') { await api(`/api/devices/${dev.id}/update`, { method: 'POST' }); return toast('המחשב יתעדכן לגרסה האחרונה בדיווח הבא'); }
  if (a === 'locknet') {
    if (!(await confirmBox(`לנעול את האינטרנט ב-${dev.label || dev.hostname}? רק התמיכה והרשת המקומית יעבדו.`, 'נעילה'))) return;
    await api(`/api/devices/${dev.id}/policy`, { method: 'PUT', body: { policy: { lock: 'full' } } }); toast('האינטרנט יינעל בדיווח הבא של המחשב'); return reload && reload();
  }
  if (a === 'unlocknet') { await api(`/api/devices/${dev.id}/policy`, { method: 'PUT', body: { policy: { lock: 'off' } } }); toast('האינטרנט ישוחרר בדיווח הבא של המחשב'); return reload && reload(); }
  if (a === 'copy') return dev.rd_id ? copy(dev.rd_id, 'המזהה הועתק') : toast('אין עדיין מזהה RustDesk', true);
  if (a === 'message') {
    return modal(`הודעה ל-${dev.label || dev.hostname}`, '<div class="f"><label>תוכן ההודעה (תופיע כחלון במחשב)</label><input name="text" maxlength="400"></div>', async (bg) => {
      await api(`/api/devices/${dev.id}/message`, { method: 'POST', body: form(bg) }); toast('ההודעה תוצג בדיווח הבא של המחשב');
    }, 'שליחה');
  }
  if (a === 'rename') {
    return modal('שינוי שם תצוגה', `<div class="f"><label>שם תצוגה (ריק = שם המחשב)</label><input name="label" value="${esc(dev.label || '')}" placeholder="${esc(dev.hostname || '')}"></div>`, async (bg) => {
      await api(`/api/devices/${dev.id}`, { method: 'PUT', body: form(bg) }); reload && reload();
    });
  }
  if (a === 'remove') {
    if (!(await confirmBox(`להסיר את ${dev.label || dev.hostname} מהמערכת? התוכנה במחשב תפסיק לדווח.`, 'הסרה'))) return;
    await api(`/api/devices/${dev.id}`, { method: 'DELETE' }); toast('המחשב הוסר'); reload && reload();
  }
}
function bindDevices(root, list, reload) {
  const byId = new Map(list.map((d) => [String(d.id), d]));
  $$('tr[data-dev]', root).forEach((tr) => {
    const d = byId.get(tr.dataset.dev);
    tr.addEventListener('contextmenu', (e) => { e.preventDefault(); deviceMenu(d, e.clientX, e.clientY, reload); });
    tr.addEventListener('click', (e) => {
      if (e.target.closest('[data-menu]')) { e.stopPropagation(); const r = e.target.getBoundingClientRect(); deviceMenu(d, r.left, r.bottom + 4, reload); return; }
      if (e.target.closest('a,button')) return;
      go(`/devices/${d.id}`);
    });
  });
}

// ---------- policy: content filter, internet lock, uninstall protection ----------
const FILTER_HE = { off: 'ללא סינון', security: 'אבטחה', family: 'משפחתי', strict: 'מחמיר' };
const FILTER_DESC = {
  off: 'אין סינון תוכן (חסימת אתרים ונעילה עדיין עובדות).',
  security: 'חוסם אתרים זדוניים, פישינג ונוזקות.',
  family: 'אבטחה + תוכן למבוגרים. חיפוש בטוח בגוגל, בינג ויוטיוב.',
  strict: 'משפחתי + פרוקסי ו-VPN, תוכן מעורב, גלישה בסתר חסומה, יוטיוב מוגבל.',
};
const LOCK_HE = { off: 'פתוח', allow: 'רק אתרים מאושרים', full: 'נעילה מלאה' };
const LOCK_DESC = { off: 'גלישה רגילה, לפי הסינון והחסימות.', allow: 'אפשר לגלוש רק לאתרים שברשימת "מותרים תמיד". כל השאר חסום.', full: 'אין אינטרנט בכלל. רק התמיכה, השליטה מרחוק והרשת המקומית.' };
const CAT_HE = { social: 'רשתות חברתיות', video: 'וידאו וסטרימינג', games: 'משחקים', gambling: 'הימורים', dating: 'היכרויות' };
const lines = (a) => (a || []).join('\n');
const YT_HE = { off: 'ללא הגבלה', moderate: 'מצב מוגבל', strict: 'מוגבל מחמיר', block: 'חסום' };
const YT_DESC = { off: 'YouTube רגיל', moderate: 'מסתיר תוכן בוגר (בערך 13+)', strict: 'רק תוכן שמתאים לילדים, בלי תגובות', block: 'YouTube חסום, חוץ מהקישורים שלמטה' };
function policySummary(p) {
  const parts = [`<span class="tag ${p.filter === 'off' ? '' : 'blue'}">סינון: ${FILTER_HE[p.filter]}</span>`];
  if (p.lock !== 'off') parts.push(`<span class="tag warning">${I('lock', 12)} ${LOCK_HE[p.lock]}</span>`);
  if (p.cats.length) parts.push(`<span class="tag">${p.cats.map((c) => CAT_HE[c]).join(' · ')}</span>`);
  if (p.block.length) parts.push(`<span class="tag">${p.block.length} אתרים חסומים</span>`);
  if (p.allow.length) parts.push(`<span class="tag ok">${p.allow.length} מותרים</span>`);
  if (p.safesearch && p.filter !== 'family' && p.filter !== 'strict') parts.push('<span class="tag">חיפוש בטוח</span>');
  parts.push(p.protect ? '<span class="tag ok">מוגן מהסרה</span>' : '<span class="tag">ללא הגנה מהסרה</span>');
  if (p.youtube && p.youtube !== 'off') parts.push(`<span class="tag ${p.youtube === 'block' ? 'warning' : 'blue'}">YouTube: ${YT_HE[p.youtube]}${p.youtube === 'block' && p.yt_allow.length ? ` (${p.yt_allow.length} קישורים מותרים)` : ''}</span>`);
  if (p.img && p.img !== 'off') parts.push(`<span class="tag blue">טשטוש תמונות${p.img === 'strict' ? ' · מחמיר' : ''}</span>`);
  parts.push(p.ransom !== false ? '<span class="tag ok">הגנת כופרה</span>' : '<span class="tag">ללא הגנת כופרה</span>');
  return parts.join(' ');
}
function policyForm(p, cats) {
  const admin = ME.user.role === 'admin';
  return `<div class="pol">
    <div class="sup-h">סינון תוכן</div>
    <div class="opts">${Object.keys(FILTER_HE).map((k) => `<label class="opt ${p.filter === k ? 'on' : ''}"><input type="radio" name="filter" value="${k}" ${p.filter === k ? 'checked' : ''}><b>${FILTER_HE[k]}</b><span>${FILTER_DESC[k]}</span></label>`).join('')}</div>
    <label class="chk" style="margin-top:8px"><input type="checkbox" name="safesearch" ${p.safesearch ? 'checked' : ''}> לאכוף חיפוש בטוח (גוגל, בינג, יוטיוב, DuckDuckGo) גם בלי סינון משפחתי</label>
    <div class="sup-h">חסימת קטגוריות</div>
    <div class="cats">${cats.map((c) => `<label class="chk"><input type="checkbox" name="cat_${c}" ${p.cats.includes(c) ? 'checked' : ''}> ${CAT_HE[c] || c}</label>`).join('')}</div>
    <div class="row"><div class="f"><label>אתרים חסומים (שורה לכל אתר, כולל תת-דומיינים)</label><textarea name="block" rows="5" dir="ltr" placeholder="facebook.com&#10;tiktok.com">${esc(lines(p.block))}</textarea></div>
    <div class="f"><label>מותרים תמיד (גוברים על החסימות)</label><textarea name="allow" rows="5" dir="ltr" placeholder="gov.il&#10;office.com">${esc(lines(p.allow))}</textarea></div></div>
    <div class="sup-h">נעילת אינטרנט</div>
    <div class="opts">${Object.keys(LOCK_HE).map((k) => `<label class="opt ${p.lock === k ? 'on' : ''} ${k === 'full' ? 'bad' : ''}"><input type="radio" name="lock" value="${k}" ${p.lock === k ? 'checked' : ''}><b>${LOCK_HE[k]}</b><span>${LOCK_DESC[k]}</span></label>`).join('')}</div>
    <div class="sup-h">הגנה מהסרה</div>
    <label class="chk"><input type="checkbox" name="protect" ${p.protect ? 'checked' : ''} ${admin ? '' : 'disabled'}> הסרת התוכנה (וגם עצירת השירות) מחייבת קוד חד-פעמי מהקונסול</label>
    ${admin ? '' : '<p class="small muted">רק מנהל יכול לבטל את ההגנה.</p>'}
    <div class="sup-h">YouTube</div>
    <div class="opts">${Object.keys(YT_HE).map((k) => `<label class="opt ${(p.youtube || 'off') === k ? 'on' : ''} ${k === 'block' ? 'bad' : ''}"><input type="radio" name="youtube" value="${k}" ${(p.youtube || 'off') === k ? 'checked' : ''}><b>${YT_HE[k]}</b><span>${YT_DESC[k]}</span></label>`).join('')}</div>
    <div class="f" id="ytallow" style="margin-top:8px;${p.youtube === 'block' ? '' : 'display:none'}"><label>מותרים כשהיוטיוב חסום: קישור לסרטון או לפלייליסט (שורה לכל קישור)</label>
      <textarea name="yt_allow" rows="4" dir="ltr" placeholder="https://www.youtube.com/watch?v=...&#10;https://www.youtube.com/playlist?list=...">${esc((p.yt_allow || []).map((x) => 'https://www.' + x).join('\n'))}</textarea>
      <p class="small muted" style="margin:4px 0 0">טיפ: כדי לאשר ערוץ, יוצרים ב-YouTube פלייליסט עם הסרטונים שלו ומדביקים כאן את הקישור לפלייליסט. כל הסרטונים בפלייליסט ייפתחו. עובד ב-Chrome, Edge ו-Brave.</p></div>
    <div class="sup-h">טשטוש תמונות וסרטונים בדפדפן</div>
    <div class="opts">${[['off', 'כבוי', 'בלי תוסף'], ['normal', 'רגיל', 'מטשטש עירום ותוכן מיני'], ['strict', 'מחמיר', 'גם לבוש חושפני']].map(([k, b, d]) => `<label class="opt ${(p.img || 'off') === k ? 'on' : ''}"><input type="radio" name="img" value="${k}" ${(p.img || 'off') === k ? 'checked' : ''}><b>${b}</b><span>${d}</span></label>`).join('')}</div>
    <p class="small muted" style="margin:6px 0 0">תוסף SafeView נכנס אוטומטית ל-Chrome, Edge ו-Brave ובודק כל תמונה וסרטון במחשב עצמו, גם באתרי https. החלונות הפרטיים נסגרים כשהטשטוש פעיל. (מזהה התוסף מוגדר בהגדרות.)</p>
    <div class="sup-h">הגנת כופרה</div>
    <label class="chk"><input type="checkbox" name="ransom" ${p.ransom !== false ? 'checked' : ''}> קבצי פיתיון בתיקיות המשתמש. אם תהליך מתחיל להצפין קבצים, הוא נעצר, המחשב מנותק מהרשת ונשלחת התראה</label>
  </div>`;
}
function bindPolicyForm(root) {
  $$('input[name="youtube"]', root).forEach((i) => i.addEventListener('change', () => { $('#ytallow', root).style.display = i.value === 'block' && i.checked ? '' : 'none'; }));
  $$('.opt input', root).forEach((i) => (i.onchange = () => $$(`.opt input[name="${i.name}"]`, root).forEach((x) => x.closest('.opt').classList.toggle('on', x.checked))));
}
function readPolicy(root, cats) {
  const f = form(root);
  return { filter: $('input[name="filter"]:checked', root)?.value || 'off', lock: $('input[name="lock"]:checked', root)?.value || 'off',
    safesearch: !!f.safesearch, cats: cats.filter((c) => f['cat_' + c]), block: f.block, allow: f.allow, protect: $('input[name="protect"]', root).checked, ransom: $('input[name="ransom"]', root).checked, img: $('input[name="img"]:checked', root)?.value || 'off',
    youtube: $('input[name="youtube"]:checked', root)?.value || 'off', yt_allow: f.yt_allow || '' };
}
function policyModal(title, p, cats, save) {
  const m = modal(title, policyForm(p, cats), async (bg) => { await save(readPolicy(bg, cats)); toast('נשמר. המחשבים יקבלו את השינוי בדיווח הבא (עד 5 דקות).'); });
  bindPolicyForm(m);
  $('.modal', m).classList.add('wide');
}
function polStatusLine(ps) {
  if (!ps) return '<span class="muted">המחשב עוד לא דיווח על מצב הסינון (גרסת סוכן 1.1 ומעלה).</span>';
  const bits = [];
  bits.push(ps.filter && ps.filter !== 'off' ? `<span class="tag blue">סינון פעיל${FILTER_HE[ps.filter] ? ' · ' + FILTER_HE[ps.filter] : ''}</span>` : '<span class="tag">ללא סינון</span>');
  if (ps.lock && ps.lock !== 'off') bits.push(`<span class="tag warning">${I('lock', 12)} ${LOCK_HE[ps.lock]}</span>`);
  bits.push(ps.protected ? '<span class="tag ok">מוגן מהסרה</span>' : '<span class="tag">לא מוגן</span>');
  if (ps.ransom) bits.push('<span class="tag ok">הגנת כופרה פעילה</span>');
  if (ps.isolated) bits.push('<span class="tag critical">מבודד – כופרה</span>');
  if (ps.error) bits.push(`<span class="tag critical" title="${esc(ps.error)}">שגיאה: ${esc(ps.error.slice(0, 60))}</span>`);
  return bits.join(' ') + ` <span class="small muted">· ${ago(ps.ts)}</span>`;
}
async function uninstallCodeBox(d) {
  const r = await api(`/api/devices/${d.id}/uninstall-code`, { method: 'POST' });
  modal('קוד הסרה חד-פעמי', `<div class="rd"><div class="muted" style="text-align:center">קוד להסרת MiroDesk מ-${devName(d)}</div>
    <div class="id">${esc(r.code.replace(/(\d{3})(\d{3})/, '$1 $2'))}</div>
    <p class="small muted" style="text-align:center">תקף עד ${new Date(r.valid_until * 1000).toLocaleTimeString('he-IL', { hour: '2-digit', minute: '2-digit' })}. המשתמש מקליד אותו כשההסרה מבקשת קוד. הבקשה נרשמת ביומן הפעולות.</p></div>`, null, 'סגירה');
}

// ---------- remote control ----------
async function remoteControl(id) {
  const r = await api(`/api/devices/${id}/remote`, { method: 'POST' });
  const m = modal('שליטה מרחוק', `<div class="rd">
    ${r.online ? '' : '<div class="banner">המחשב לא דיווח ב-15 הדקות האחרונות. ייתכן שהוא כבוי או מנותק.</div>'}
    <div class="muted" style="text-align:center">מזהה RustDesk</div>
    <div class="id">${esc(r.rd_id.replace(/(\d{3})(?=\d)/g, '$1 '))}</div>
    ${r.password ? `<div class="pw"><span class="muted">סיסמה:</span><span class="code" id="pw">••••••••••</span><button class="btn sm sec" id="showpw">הצגה</button><button class="btn sm sec" id="cppw">${I('copy', 14)} העתקה</button></div>` : '<div class="banner blue">המחשב עוד לא שלח סיסמה קבועה – הלקוח יתבקש לאשר את החיבור.</div>'}
    <div class="btns" style="justify-content:center;gap:8px;margin-top:6px"><a class="btn" href="${esc(r.uri)}" id="open">${I('remote')} פתיחה ב-MiroDesk</a>
      <a class="btn sec" href="${esc(r.uri_rustdesk)}" id="open2">פתיחה ב-RustDesk רגיל</a></div>
    <p class="small muted" style="text-align:center;margin:0">לא נפתח? התקינו אצלכם את MiroDesk (<a href="/support/download">הורדה</a>), או העתיקו את המזהה והסיסמה ידנית.<br>הסיסמה מתחלפת אוטומטית 10 דקות אחרי החיבור.</p>
    ${r.server ? `<details class="small" ${MOBILE ? 'open' : ''}><summary class="muted">${MOBILE ? 'שליטה מהטלפון – הגדרה חד-פעמית' : 'הגדרת RustDesk רגיל אצל הטכנאי (פעם אחת)'}</summary>
      ${MOBILE ? `<p class="small" style="margin:6px 0">1. מתקינים את אפליקציית RustDesk: <a href="https://play.google.com/store/apps/details?id=com.carriez.flutter_hbb" target="_blank" rel="noopener">אנדרואיד</a> · <a href="https://apps.apple.com/app/id1581225015" target="_blank" rel="noopener">אייפון</a><br>
        2. באפליקציה: הגדרות ← שרת ID/Relay ← מדביקים את שרת ה-ID וה-Key שלמטה (פעם אחת).<br>3. חוזרים לכאן, לוחצים "פתיחה ב-RustDesk רגיל", או מקלידים באפליקציה את המזהה ואת הסיסמה.</p>` : ''}
      <p class="small" style="margin:6px 0">ב-RustDesk ← הגדרות ← רשת ← שרת ID/Relay:</p>
      <div class="pw"><span class="muted">שרת ID:</span><span class="code">${esc(r.server)}</span><button class="btn sm sec" data-cp="${esc(r.server)}">${I('copy', 14)}</button></div>
      ${r.key ? `<div class="pw"><span class="muted">Key:</span><span class="code" style="font-size:11px">${esc(r.key)}</span><button class="btn sm sec" data-cp="${esc(r.key)}">${I('copy', 14)}</button></div>` : ''}</details>` : ''}
  </div>`, null);
  const sp = $('#showpw', m);
  if (sp) sp.onclick = () => { $('#pw', m).textContent = r.password; sp.remove(); };
  const cp = $('#cppw', m);
  if (cp) cp.onclick = () => copy(r.password, 'הסיסמה הועתקה');
  $$('[data-cp]', m).forEach((b) => (b.onclick = () => copy(b.dataset.cp)));
  $('#open', m).addEventListener('click', () => setTimeout(() => m.remove(), 800));
}

// ---------- auth ----------
function authPage(inner) {
  $('#app').innerHTML = `<div class="auth"><div class="logo">${LOGO_ICON(48)}<div>${WORDMARK('#13294B', 30)}<small dir="ltr">by Mirotech Solutions</small></div></div><div class="card">${inner}</div></div>`;
}
on(/^\/login$/, () => {
  authPage(`<h1>כניסה למערכת</h1><p class="muted">ניהול מחשבים ושליטה מרחוק</p>
    <form id="f"><div class="f"><label>מייל</label><input name="email" type="email" required autocomplete="username"></div>
    <div class="f"><label>סיסמה</label><input name="password" type="password" required autocomplete="current-password"></div>
    <button class="btn" style="width:100%;justify-content:center">כניסה</button></form>`);
  $('#f').onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: form(e.target) });
      if (r.need_2fa) return twoFactorPage();
      ME = null; $('#app').innerHTML = ''; go('/');
    } catch (er) { fail(er); }
  };
}, { public: true });
function twoFactorPage() {
  authPage(`<h1>אימות דו-שלבי</h1><p class="muted">הזינו את הקוד מאפליקציית האימות, או קוד שחזור</p>
    <form id="f"><div class="f"><input name="code" inputmode="numeric" autocomplete="one-time-code" required dir="ltr" style="text-align:center;font-size:22px;letter-spacing:.2em"></div>
    <button class="btn" style="width:100%;justify-content:center">אישור</button></form>`);
  $('#f').onsubmit = async (e) => {
    e.preventDefault();
    try { await api('/api/auth/2fa', { method: 'POST', body: form(e.target) }); ME = null; $('#app').innerHTML = ''; go('/'); } catch (er) { fail(er); }
  };
}

// ---------- dashboard ----------
on(/^\/$/, async (m, q, main) => {
  const d = await api('/api/dashboard');
  const k = d.kpi;
  const max = Math.max(1, ...d.top.map((x) => x.n));
  main.innerHTML = top('לוח בקרה') + `
    <div class="grid g4" style="margin-bottom:8px">
      <div class="kpi"><div class="l">לקוחות</div><div class="v">${fmt(k.customers)}</div></div>
      <div class="kpi"><div class="l">מחשבים</div><div class="v">${fmt(k.devices)}</div><div class="s">${fmt(k.online)} מחוברים עכשיו</div></div>
      <div class="kpi"><div class="l">לא מחוברים</div><div class="v">${fmt(k.devices - k.online)}</div><div class="s">לא דיווחו ב-15 הדקות האחרונות</div></div>
      <div class="kpi"><div class="l">התראות פתוחות</div><div class="v" style="color:${k.critical ? 'var(--bad)' : 'inherit'}">${fmt(k.alerts)}</div><div class="s">${fmt(k.critical)} קריטיות</div></div>
    </div>
    <div class="grid g2">
      <div class="card"><h2>הלקוחות עם הכי הרבה מחשבים</h2>${d.top.length ? d.top.map((x) => `<div class="hbar"><a class="n" href="#/customers/${x.id}">${esc(x.name)}</a><div class="b"><i style="width:${(x.n / max) * 100}%"></i></div><div class="v">${fmt(x.n)}</div></div>`).join('') : '<div class="empty">אין עדיין לקוחות</div>'}</div>
      <div class="card"><h2>מערכות הפעלה</h2>${d.os.length ? d.os.map((x) => `<div class="hbar"><span class="n">${esc(x.os.replace('Microsoft ', ''))}</span><div class="b"><i style="width:${(x.n / Math.max(1, k.devices)) * 100}%"></i></div><div class="v">${fmt(x.n)}</div></div>`).join('') : '<div class="empty">אין עדיין מחשבים</div>'}</div>
    </div>
    <div class="card"><h2>התראות פתוחות<span class="sp"></span><a class="small" href="#/alerts">לכל ההתראות</a></h2><div id="al">${alertsTable(d.alerts)}</div></div>`;
  bindAlerts(main, route);
}, { nav: 'dash' });

// ---------- customers ----------
function customerForm(c = {}) {
  return `<div class="row"><div class="f"><label>שם הלקוח *</label><input name="name" value="${esc(c.name || '')}" required></div>
    <div class="f"><label>איש קשר</label><input name="contact" value="${esc(c.contact || '')}"></div></div>
    <div class="row"><div class="f"><label>טלפון</label><input name="phone" value="${esc(c.phone || '')}" dir="ltr"></div>
    <div class="f"><label>מייל</label><input name="email" value="${esc(c.email || '')}" dir="ltr"></div></div>
    <div class="f"><label>כתובת</label><input name="address" value="${esc(c.address || '')}"></div>
    <div class="sup-h">סימן מים על שולחן העבודה</div>
    <label class="chk"><input type="checkbox" name="wm_enabled" ${c.wm_enabled === 0 ? '' : 'checked'}> להציג סימן מים במחשבי הלקוח</label>
    <div class="row" style="margin-top:8px"><div class="f"><label>שורה נוספת (למשל: מספר לקוח, טלפון תמיכה ייעודי)</label><input name="wm_text" value="${esc(c.wm_text || '')}" maxlength="80"></div></div>
    <div class="row"><div class="f"><label>מיקום</label><select name="wm_position">${Object.entries(POS_HE).map(([k, v]) => `<option value="${k}" ${(c.wm_position || 'br') === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
    <div class="f"><label>שקיפות (%)</label><input name="wm_opacity" type="number" min="10" max="90" value="${c.wm_opacity ?? 35}"></div></div>
    <div class="f"><label>הערות</label><input name="notes" value="${esc(c.notes || '')}"></div>`;
}
on(/^\/customers$/, async (m, q, main) => {
  const { customers } = await api('/api/customers');
  main.innerHTML = top('לקוחות', `<button class="btn" id="add">${I('plus')} לקוח חדש</button>`) + `<div class="card">${customers.length ? `<div class="tw"><table><thead><tr><th>לקוח</th><th>איש קשר</th><th>טלפון</th><th>מחשבים</th><th>מחוברים</th><th>התראות</th><th>סימן מים</th></tr></thead><tbody>
    ${customers.map((c) => `<tr class="click" data-c="${c.id}"><td><b>${esc(c.name)}</b></td><td>${esc(c.contact || '—')}</td><td class="num">${esc(c.phone || '')}</td><td>${fmt(c.devices)}</td>
      <td>${fmt(c.online || 0)}</td><td>${c.alerts ? `<span class="tag warning">${c.alerts}</span>` : '<span class="muted">0</span>'}</td><td>${c.wm_enabled ? '<span class="tag ok">פעיל</span>' : '<span class="tag">כבוי</span>'}</td></tr>`).join('')}
    </tbody></table></div>` : '<div class="empty">עדיין אין לקוחות. לחצו "לקוח חדש" כדי להתחיל.</div>'}</div>`;
  $$('[data-c]', main).forEach((tr) => (tr.onclick = () => go(`/customers/${tr.dataset.c}`)));
  $('#add').onclick = () => modal('לקוח חדש', customerForm(), async (bg) => {
    const r = await api('/api/customers', { method: 'POST', body: form(bg) });
    go(`/customers/${r.id}?new=1`);
  }, 'יצירה');
}, { nav: 'customers' });

on(/^\/customers\/(\d+)$/, async (m, q, main) => {
  const load = async () => {
    const { customer: c, devices, alerts, calls, cats } = await api(`/api/customers/${m[1]}`);
    const waText = encodeURIComponent(`שלום ${c.contact || ''},\nלהתקנת תוכנת התמיכה והניהול של ${ME.brand.company || 'Mirotech'} במחשב:\n${c.install_url}`);
    main.innerHTML = top(esc(c.name), `<button class="btn sec" id="edit">${I('edit')} עריכה</button>${ME.user.role === 'admin' ? `<button class="btn bad" id="del">${I('trash')}</button>` : ''}`) + `
      <div class="card"><h2>${I('link')} קישור התקנה למחשבי הלקוח</h2>
        ${q.get('new') ? '<div class="banner blue">הלקוח נוצר! שלחו לו את הקישור – כל מחשב שיתקין יופיע כאן תוך דקות.</div>' : ''}
        <div class="row"><div><input readonly value="${esc(c.install_url)}" dir="ltr" id="iu"></div>
        <div class="btns" style="flex:none"><button class="btn sec" id="cp">${I('copy')} העתקה</button>
        <a class="btn wa" target="_blank" rel="noopener" href="https://wa.me/${esc((c.phone || '').replace(/\D/g, '').replace(/^0/, '972'))}?text=${waText}">${I('wa')} וואטסאפ</a>
        <a class="btn sec" href="mailto:${esc(c.email || '')}?subject=${encodeURIComponent('התקנת תוכנת תמיכה')}&body=${waText}">${I('mail')} מייל</a>
        ${ME.user.role === 'admin' ? `<button class="btn sec" id="nc" title="הקישור הישן יפסיק לעבוד">${I('refresh')} קישור חדש</button>` : ''}</div></div>
        <p class="small muted" style="margin:10px 0 0">אפשר להתקין את אותו קישור על כמה מחשבים שרוצים – כל מחשב נרשם בנפרד. הקובץ כולל גם את רכיב השליטה מרחוק.</p></div>
      <div class="card"><h2>${I('lock')} סינון, נעילת אינטרנט והגנה מהסרה</h2>
        <div class="btns" style="justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px"><div>${policySummary(c.policy)}</div>
        <button class="btn sec" id="pol">${I('edit')} עריכת מדיניות</button></div>
        <p class="small muted" style="margin:10px 0 0">חל על כל מחשבי הלקוח. אפשר לשנות מחשב בודד מעמוד המחשב (לשונית "סינון והגנה") או בקליק ימני.</p></div>
      <div class="card"><h2>${I('devices')} מחשבים (${devices.length})</h2><div id="dv">${devicesTable(devices, false)}</div></div>
      <div class="card"><h2>${I('alerts')} התראות פתוחות</h2>${alertsTable(alerts, false)}</div>
      <div class="card"><h2>${I('calls')} קריאות שירות<span class="sp" style="flex:1"></span><button class="btn sm" id="newcall">${I('plus', 15)} פתח קריאה</button></h2>${callsSection(calls)}
        <p class="small muted" style="margin:10px 0 0">משתמשים פותחים קריאה מהאייקון ליד השעון. אפשר גם לשלוח להם את הקישור: <a href="${esc(c.report_url)}" target="_blank" rel="noopener" dir="ltr">${esc(c.report_url)}</a></p></div>
      <div class="card"><h2>פרטים וסימן מים</h2><div class="specs">
        <div><span>איש קשר</span><b>${esc(c.contact || '—')}</b></div><div><span>טלפון</span><b>${esc(c.phone || '—')}</b></div>
        <div><span>מייל</span><b>${esc(c.email || '—')}</b></div><div><span>כתובת</span><b>${esc(c.address || '—')}</b></div>
        <div><span>סימן מים</span><b>${c.wm_enabled ? `פעיל · ${POS_HE[c.wm_position]} · ${c.wm_opacity}%` : 'כבוי'}</b></div><div><span>שורה נוספת</span><b>${esc(c.wm_text || '—')}</b></div>
      </div></div>`;
    $('#cp').onclick = () => copy(c.install_url, 'הקישור הועתק');
    $('#pol').onclick = () => policyModal(`מדיניות – ${c.name}`, c.policy, cats, async (p) => { await api(`/api/customers/${c.id}/policy`, { method: 'PUT', body: p }); load(); });
    bindDevices($('#dv'), devices, load);
    bindAlerts(main, load);
    bindCalls(main);
    $('#newcall').onclick = () => callDialog({ customer_id: c.id });
    $('#edit').onclick = () => modal('עריכת לקוח', customerForm(c), async (bg) => { await api(`/api/customers/${c.id}`, { method: 'PUT', body: form(bg) }); load(); });
    const nc = $('#nc');
    if (nc) nc.onclick = async () => { if (await confirmBox('ליצור קישור חדש? הקישור הישן יפסיק לעבוד להתקנות חדשות (מחשבים שכבר מותקנים ממשיכים לעבוד).')) { await api(`/api/customers/${c.id}/new-code`, { method: 'POST' }); load(); } };
    const del = $('#del');
    if (del) del.onclick = async () => { if (await confirmBox(`למחוק את הלקוח ${c.name}?`, 'מחיקה')) { try { await api(`/api/customers/${c.id}`, { method: 'DELETE' }); go('/customers'); } catch (e) { fail(e); } } };
  };
  await load();
}, { nav: 'customers' });

// ---------- devices ----------
on(/^\/devices$/, async (m, q, main) => {
  main.innerHTML = top('מחשבים', `<div style="min-width:260px"><input id="s" placeholder="חיפוש: שם, לקוח, משתמש, ID, סידורי" value="${esc(q.get('q') || '')}"></div>`) + '<div class="card" id="dv"><div class="boot">טוען…</div></div>';
  const load = async () => {
    const { devices } = await api('/api/devices?q=' + encodeURIComponent($('#s').value));
    $('#dv').innerHTML = devicesTable(devices);
    bindDevices($('#dv'), devices, load);
  };
  let tmr;
  $('#s').oninput = () => { clearTimeout(tmr); tmr = setTimeout(load, 300); };
  await load();
}, { nav: 'devices' });

const row2 = (k, v) => `<div class="row2"><span>${k}</span><b>${v === undefined || v === null || v === '' ? '—' : esc(v)}</b></div>`;
function hardwareView(hw) {
  if (!hw) return '<div class="empty">המלאי המלא יגיע בדיווח הראשון של המחשב (עד כמה דקות אחרי ההתקנה).</div>';
  const box = (icon, title, inner) => `<div class="hwbox"><h3>${I(icon, 16)} ${title}</h3>${inner}</div>`;
  const out = [];
  if (hw.cpu) out.push(box('cpu', 'מעבד', row2('דגם', hw.cpu.name) + row2('ליבות / תהליכונים', `${hw.cpu.cores ?? '—'} / ${hw.cpu.threads ?? '—'}`) + row2('מהירות', hw.cpu.mhz ? `${hw.cpu.mhz} MHz` : '')));
  if (hw.memory) out.push(box('ram', 'זיכרון', row2('סה״כ', hw.memory.total_gb ? `${hw.memory.total_gb} GB` : '') + row2('חריצים בשימוש', hw.memory.slots_used != null ? `${hw.memory.slots_used} מתוך ${hw.memory.slots_total ?? '?'}` : '')
    + (hw.memory.modules || []).map((x) => row2(x.slot || 'מודול', `${x.gb}GB ${x.type || ''} ${x.mhz ? x.mhz + 'MHz' : ''} ${x.maker || ''}`.trim())).join('')));
  for (const d of hw.disks || []) out.push(box('disk', esc(d.model || 'דיסק'), row2('גודל', d.size_gb ? `${d.size_gb} GB` : '') + row2('סוג', d.media || d.bus) + row2('סידורי', d.serial)
    + row2('תקינות (SMART)', d.smart_ok === false ? '⚠️ תקלה' : d.smart_ok ? 'תקין' : 'לא ידוע') + (d.temp_c != null ? row2('טמפרטורה', `${d.temp_c}°C`) : '') + (d.wear_pct != null ? row2('שחיקה', `${d.wear_pct}%`) : '')));
  if (hw.volumes && hw.volumes.length) out.push(box('disk', 'כוננים', hw.volumes.map((v) => `<div class="row2"><span>${esc(v.letter)} ${esc(v.label || '')}</span><b>${mbar(100 - (v.free_gb / v.size_gb) * 100)} ${fmt(v.free_gb)} / ${fmt(v.size_gb)} GB</b></div>`).join('')));
  if (hw.board || hw.bios) out.push(box('board', 'לוח אם ו-BIOS', row2('יצרן', hw.board?.maker) + row2('דגם', hw.board?.model) + row2('BIOS', hw.bios ? `${hw.bios.vendor || ''} ${hw.bios.version || ''}`.trim() : '') + row2('תאריך BIOS', hw.bios?.date) + row2('TPM', hw.tpm) + row2('Secure Boot', hw.secure_boot === true ? 'פעיל' : hw.secure_boot === false ? 'כבוי' : '')));
  for (const g of hw.gpus || []) out.push(box('gpu', 'כרטיס מסך', row2('דגם', g.name) + row2('זיכרון', g.ram_mb ? `${g.ram_mb} MB` : '') + row2('דרייבר', g.driver)));
  if (hw.nics && hw.nics.length) out.push(box('net', 'רשת', hw.nics.map((n) => row2(n.name, `${n.ip || ''} ${n.mac ? '· ' + n.mac : ''} ${n.speed_mbps ? '· ' + n.speed_mbps + 'Mbps' : ''}`.trim())).join('')));
  if (hw.monitors && hw.monitors.length) out.push(box('screen', 'מסכים', hw.monitors.map((x) => row2(x.maker || 'מסך', `${x.model || ''} ${x.serial ? '· ' + x.serial : ''}`.trim())).join('')));
  if (hw.battery) out.push(box('battery', 'סוללה', row2('טעינה', hw.battery.charge_pct != null ? `${hw.battery.charge_pct}%` : '') + row2('בריאות', hw.battery.health_pct != null ? `${hw.battery.health_pct}%` : '')));
  if (hw.av && hw.av.length) out.push(box('lock', 'אבטחה', hw.av.map((a) => row2(a.name, a.enabled ? (a.uptodate === false ? 'פעיל · לא מעודכן' : 'פעיל') : 'כבוי')).join('') + row2('BitLocker', hw.bitlocker) + row2('חומת אש', hw.firewall)));
  return `<div class="hwgrid">${out.join('')}</div>`;
}
on(/^\/devices\/(\d+)$/, async (m, q, main) => {
  const tab = q.get('t') || 'hw';
  const load = async () => {
    const r = await api(`/api/devices/${m[1]}`);
    const d = r.device;
    const up = d.boot_ts ? Math.round((nowS() - d.boot_ts) / DAY) : null;
    const tabs = [['hw', 'חומרה'], ['sw', `תוכנות (${r.software.length})`], ['log', 'שינויים'], ['pol', 'סינון והגנה'], ['alerts', 'התראות'], ['remote', 'חיבורים מרחוק']];
    const outdated = r.latest_version && d.agent_version && verGt(r.latest_version, d.agent_version);
    main.innerHTML = top(`${onlineDot(d)} ${devName(d)}`, `<button class="btn" id="rc">${I('remote')} שליטה מרחוק</button><button class="btn sec" id="more">⋮ פעולות</button>`) + `
      <p class="muted" style="margin:-8px 0 8px"><a href="#/customers/${d.customer_id}">${esc(d.customer)}</a> · ${d.online ? 'מחובר עכשיו' : 'דיווח אחרון ' + ago(d.last_seen)}</p>
      ${d.pol_status?.isolated ? `<div class="card isolated"><div><b>⚠ זוהתה פעילות כופרה – המחשב מנותק מהרשת</b>
        <p class="small" style="margin:4px 0 0">${d.pol_status.isolated_at ? dt(d.pol_status.isolated_at) + ' · ' : ''}${esc(d.pol_status.isolated)}. התהליכים החשודים נעצרו. רק MiroDesk והשליטה מרחוק מחוברים. בדקו את המחשב בשליטה מרחוק, ושחררו רק כשהוא נקי.</p></div>
        <button class="btn" id="release">שחרור מבידוד</button></div>` : ''}
      <div class="card health"><div class="hg">${healthGauge(d.health)}<div class="hl" style="color:${HEALTH[d.health.level][0]}">${HEALTH[d.health.level][1]}</div></div>
        <div class="hr"><h2 style="margin-bottom:8px">בריאות המחשב</h2>${d.health.reasons.length ? `<ul>${d.health.reasons.map((x) => `<li><span class="muted">−${x.n}</span> ${esc(x.why)}</li>`).join('')}</ul>` : '<p class="muted" style="margin:0">הכל תקין: מקום בדיסק, זיכרון, מעבד, אנטי-וירוס ועדכונים.</p>'}</div></div>
      <div class="grid g4" style="margin-bottom:8px">
        <div class="kpi"><div class="l">מעבד</div><div class="v">${d.cpu_pct != null ? Math.round(d.cpu_pct) + '%' : '—'}</div><div class="s">${esc(d.cpu || '')}</div></div>
        <div class="kpi"><div class="l">זיכרון</div><div class="v">${d.ram_pct != null ? Math.round(d.ram_pct) + '%' : '—'}</div><div class="s">${d.ram_gb ? fmt(d.ram_gb, 1) + ' GB מותקן' : ''}</div></div>
        <div class="kpi"><div class="l">דיסק פנוי</div><div class="v">${d.disk_free_gb != null ? fmt(d.disk_free_gb) + 'GB' : '—'}</div><div class="s">${d.disk_total_gb ? 'מתוך ' + fmt(d.disk_total_gb) + 'GB' : ''}</div></div>
        <div class="kpi"><div class="l">זמן פעולה</div><div class="v">${up != null ? up + ' ימים' : '—'}</div><div class="s">מאז ההפעלה האחרונה</div></div>
      </div>
      <div class="card"><h2>מערכת</h2><div class="specs">
        <div><span>שם מחשב</span><b>${esc(d.hostname || '—')}</b></div><div><span>משתמש מחובר</span><b>${esc(d.logged_user || '—')}</b></div>
        <div><span>מערכת הפעלה</span><b>${esc(d.os || '—')} ${esc(d.os_build || '')}</b></div><div><span>דומיין / קבוצת עבודה</span><b>${esc(d.domain || '—')}</b></div>
        <div><span>יצרן ודגם</span><b>${esc([d.manufacturer, d.model].filter(Boolean).join(' ') || '—')}</b></div><div><span>מספר סידורי</span><b>${esc(d.serial || '—')}</b></div>
        <div><span>IP פנימי</span><b>${esc(d.local_ip || '—')}</b></div><div><span>IP חיצוני</span><b>${esc(d.public_ip || '—')}</b></div>
        <div><span>MAC</span><b>${esc(d.mac || '—')}</b></div><div><span>RustDesk ID</span><b>${esc(d.rd_id || '—')}</b></div>
        <div><span>גרסת סוכן</span><b>${esc(d.agent_version || '—')}${outdated ? ` <span class="tag warning">זמינה ${esc(r.latest_version)}</span> <a href="#" id="upd" class="small">עדכון עכשיו</a>` : ''}</b></div><div><span>נרשם במערכת</span><b>${dt(d.created_at)}</b></div>
      </div></div>
      <div class="card"><h2>מעבד וזיכרון – 24 שעות</h2>${lineChart(r.metrics, ['cpu', 'ram'])}</div>
      <div class="tabs">${tabs.map(([k, v]) => `<a href="#/devices/${d.id}?t=${k}" class="${k === tab ? 'on' : ''}">${v}</a>`).join('')}</div>
      <div class="card" id="tab"></div>`;
    const T = $('#tab');
    if (tab === 'hw') T.innerHTML = hardwareView(r.hardware) + (r.hw_updated ? `<p class="small muted" style="margin:12px 0 0">המלאי עודכן ${ago(r.hw_updated)}</p>` : '');
    if (tab === 'sw') {
      T.innerHTML = `<div class="f" style="max-width:320px"><input id="sws" placeholder="חיפוש תוכנה"></div><div id="swt"></div>`;
      const draw = () => {
        const s = $('#sws').value.trim().toLowerCase();
        const rows = r.software.filter((x) => !s || x.name.toLowerCase().includes(s) || (x.publisher || '').toLowerCase().includes(s));
        $('#swt').innerHTML = rows.length ? `<div class="tw"><table><thead><tr><th>תוכנה</th><th>גרסה</th><th>יצרן</th><th>הותקנה</th></tr></thead><tbody>${rows.map((x) => `<tr><td dir="auto">${esc(x.name)}</td><td class="num">${esc(x.version || '')}</td><td class="small" dir="auto">${esc(x.publisher || '')}</td><td class="small muted">${esc(x.installed_on || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">אין תוצאות</div>';
      };
      $('#sws').oninput = draw; draw();
    }
    if (tab === 'log') T.innerHTML = r.swlog.length ? `<div class="tw"><table><thead><tr><th>מתי</th><th>שינוי</th><th>תוכנה</th><th>גרסה</th></tr></thead><tbody>${r.swlog.map((x) => `<tr><td class="muted">${dt(x.ts)}</td><td><span class="tag ${x.change === 'added' ? 'blue' : x.change === 'removed' ? 'warning' : ''}">${SW_HE[x.change]}</span></td><td dir="auto">${esc(x.name)}</td><td class="num">${esc(x.version || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">לא נרשמו שינויים בתוכנות מאז ההתקנה</div>';
    if (tab === 'pol') {
      const admin = ME.user.role === 'admin';
      const unlocked = d.unlock_until && d.unlock_until > nowS();
      T.innerHTML = `<div class="specs" style="margin-bottom:14px">
          <div><span>מדיניות</span><b>${d.override ? 'מותאמת למחשב הזה' : 'לפי הלקוח'}</b></div><div><span>מצב בפועל במחשב</span><b>${polStatusLine(d.pol_status)}</b></div></div>
        <div style="margin-bottom:14px">${policySummary(r.policy)}</div>
        <div class="btns" style="flex-wrap:wrap;gap:8px">
          <button class="btn sec" id="pedit">${I('edit')} התאמה למחשב הזה</button>
          ${d.override ? `<button class="btn sec" id="pinh">${I('refresh')} חזרה למדיניות הלקוח</button>` : ''}
          ${r.policy.lock === 'full' ? `<button class="btn" id="punlock">${I('lock')} שחרור האינטרנט</button>` : `<button class="btn bad" id="plock">${I('lock')} נעילת אינטרנט מלאה</button>`}
        </div>
        <div class="sup-h">הסרת התוכנה</div>
        ${r.policy.protect ? `<p class="small" style="margin:0 0 10px">${unlocked ? `<span class="tag warning">ההסרה מותרת עד ${dt(d.unlock_until)}</span>` : 'המחשב מוגן: הסרה או עצירה של השירות מחייבות קוד חד-פעמי.'}</p>
          ${admin ? `<div class="btns" style="gap:8px"><button class="btn sec" id="ucode">${I('lock')} קוד הסרה חד-פעמי</button>
            ${unlocked ? '<button class="btn sec" id="urelock">ביטול ההיתר</button>' : '<button class="btn sec" id="uallow">היתר הסרה לשעה בלי קוד</button>'}</div>` : '<p class="small muted">קוד הסרה מוצג למנהלים בלבד.</p>'}`
          : '<p class="small muted">ההגנה מהסרה כבויה במדיניות. כל מנהל מקומי יכול להסיר את התוכנה.</p>'}
        <div class="sup-h">אתרים שנחסמו – 7 ימים אחרונים</div>
        ${r.blocks.length ? `<div class="tw"><table><thead><tr><th>אתר</th><th>ניסיונות</th><th>לאחרונה</th></tr></thead><tbody>${r.blocks.map((b) => `<tr><td dir="ltr" style="text-align:right">${esc(b.domain)}</td><td class="num">${fmt(b.n)}</td><td class="small muted">${new Date(b.last_day * DAY * 1000).toLocaleDateString('he-IL')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">לא נחסמו אתרים בשבוע האחרון</div>'}`;
      const setPol = async (body) => { await api(`/api/devices/${d.id}/policy`, { method: 'PUT', body }); toast('נשמר. המחשב יקבל את השינוי בדיווח הבא.'); load(); };
      $('#pedit').onclick = () => policyModal(`מדיניות – ${d.label || d.hostname}`, r.policy, r.cats, (p) => setPol({ policy: p }));
      if ($('#pinh')) $('#pinh').onclick = () => setPol({ inherit: true });
      if ($('#plock')) $('#plock').onclick = async () => { if (await confirmBox(`לנעול את האינטרנט ב-${d.label || d.hostname}? רק התמיכה והרשת המקומית יעבדו.`, 'נעילה')) setPol({ policy: { lock: 'full' } }); };
      if ($('#punlock')) $('#punlock').onclick = () => setPol({ policy: { lock: r.customer_policy.lock === 'full' ? 'off' : r.customer_policy.lock } });
      if ($('#ucode')) $('#ucode').onclick = () => uninstallCodeBox(d).catch(fail);
      if ($('#uallow')) $('#uallow').onclick = async () => { if (await confirmBox('לאפשר הסרה של התוכנה במחשב הזה בשעה הקרובה, בלי קוד?')) { await api(`/api/devices/${d.id}/unlock`, { method: 'POST', body: { minutes: 60 } }); load(); } };
      if ($('#urelock')) $('#urelock').onclick = async () => { await api(`/api/devices/${d.id}/unlock`, { method: 'POST', body: { minutes: 0 } }); load(); };
    }
    if (tab === 'alerts') { T.innerHTML = alertsTable(r.alerts.map((a) => ({ ...a, hostname: d.hostname, label: d.label })), false); bindAlerts(T, load); }
    if (tab === 'remote') T.innerHTML = r.sessions.length ? `<div class="tw"><table><thead><tr><th>מתי</th><th>טכנאי</th><th>IP</th></tr></thead><tbody>${r.sessions.map((x) => `<tr><td>${dt(x.started_at)}</td><td>${esc(x.name || x.email)}</td><td class="num">${esc(x.ip || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">עדיין לא היו חיבורים מרחוק למחשב הזה</div>';
    $('#rc').onclick = () => remoteControl(d.id).catch(fail);
    if ($('#release')) $('#release').onclick = async () => {
      if (!(await confirmBox(`לחבר את ${d.label || d.hostname} חזרה לרשת? עשו זאת רק אחרי שבדקתם שהמחשב נקי.`, 'שחרור'))) return;
      await api(`/api/devices/${d.id}/release`, { method: 'POST' }); toast('נשלח. המחשב יתחבר חזרה תוך שניות.'); load();
    };
    if ($('#upd')) $('#upd').onclick = (e) => { e.preventDefault(); deviceAction('update', d, load).catch(fail); };
    $('#more').onclick = (e) => { e.stopPropagation(); const b = e.currentTarget.getBoundingClientRect(); deviceMenu(d, b.left, b.bottom + 4, load); };
  };
  await load();
}, { nav: 'devices' });

// ---------- alerts ----------

// ---------- service calls (same as OmniPrint) ----------
const CALL_ST = { open: ['פתוחה', 'warning'], accepted: ['בטיפול', 'blue'], done: ['בוצעה', 'ok'], cancelled: ['בוטלה', ''] };
const CALL_SRC = { tray: 'נפתחה מהמחשב', web: 'נפתחה ע״י הלקוח' };
const QUICK_ACTIONS = ['טופל בשליטה מרחוק', 'הותקנה / עודכנה תוכנה', 'הוסר וירוס / ניקוי', 'תוקנה הגדרת רשת', 'הוגדר מייל', 'הוגדרה מדפסת', 'הוחלף רכיב', 'הדרכת משתמש'];
async function callDialog(pre = {}) {
  const [{ customers }, { users }] = await Promise.all([api('/api/customers'), api('/api/calls/assignees')]);
  const bg = modal('קריאת שירות חדשה', `
    <div class="f"><label>לקוח</label><select name="customer_id">${customers.map((c) => `<option value="${c.id}" ${String(c.id) === String(pre.customer_id) ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></div>
    <div class="f"><label>מחשב (לא חובה)</label><select name="device_id"><option value="">— כללי —</option></select></div>
    <div class="f"><label>נושא</label><input name="title" value="${esc(pre.title || '')}" placeholder="למשל: אין אינטרנט בעמדת הקבלה" required></div>
    <div class="f"><label>פרטים</label><input name="description" placeholder="איש קשר, שעות, הערות…"></div>
    <div class="row"><div class="f"><label>דחיפות</label><select name="priority"><option value="normal">רגילה</option><option value="urgent">דחופה</option></select></div>
    <div class="f"><label>טכנאי</label><select name="assigned_to"><option value="">— ללא שיוך —</option>${users.map((u) => `<option value="${u.id}">${esc(u.name || u.email)}${u.id === ME.user.id ? ' (אני)' : ''}</option>`).join('')}</select></div></div>
    <p class="small muted">הטכנאי יקבל התרעה לטלפון עם פרטי הקריאה.</p>`, async (b) => {
    const f = form(b);
    if (!f.title) { toast('יש להזין נושא', true); return false; }
    await api('/api/calls', { method: 'POST', body: f });
    toast('הקריאה נפתחה'); route();
  }, 'פתיחת קריאה');
  const csel = $('[name="customer_id"]', bg), dsel = $('[name="device_id"]', bg);
  const loadDevices = async () => {
    try {
      const { devices } = await api('/api/customers/' + csel.value);
      dsel.innerHTML = '<option value="">— כללי —</option>' + devices.map((x) => `<option value="${x.id}" ${String(x.id) === String(pre.device_id) ? 'selected' : ''}>${devName(x)}${x.local_ip ? ' · ' + esc(x.local_ip) : ''}</option>`).join('');
    } catch {}
  };
  csel.onchange = loadDevices;
  if (csel.value) loadDevices();
}
function closeCallDialog(call) {
  const bg = modal(`סגירת קריאה – ${esc(call.customer || '')}`, `
    <p class="small muted">${esc(call.title)}${call.device_label || call.hostname ? ' · ' + esc(call.device_label || call.hostname) : ''}</p>
    <div class="f"><label>מה בוצע?</label><textarea name="actions" required></textarea></div>
    <div class="btns" style="margin-bottom:10px">${QUICK_ACTIONS.map((q) => `<button type="button" class="btn sm sec" data-q="${esc(q)}">${esc(q)}</button>`).join('')}</div>`, async (b) => {
    const f = form(b);
    if (!f.actions) { toast('יש לפרט מה בוצע', true); return false; }
    await api(`/api/calls/${call.id}/close`, { method: 'POST', body: f });
    toast('הקריאה נסגרה ונשמרה בהיסטוריה'); route();
  }, 'סגירת קריאה');
  const ta = $('[name="actions"]', bg);
  $$('[data-q]', bg).forEach((x) => (x.onclick = () => { ta.value = (ta.value.trim() ? ta.value.trim() + '\n' : '') + x.dataset.q; ta.focus(); }));
}
async function editCallDialog(call) {
  const { users } = await api('/api/calls/assignees');
  modal('עריכת קריאה', `<div class="f"><label>נושא</label><input name="title" value="${esc(call.title)}"></div>
    <div class="f"><label>פרטים</label><input name="description" value="${esc(call.description || '')}"></div>
    <div class="row"><div class="f"><label>דחיפות</label><select name="priority"><option value="normal">רגילה</option><option value="urgent" ${call.priority === 'urgent' ? 'selected' : ''}>דחופה</option></select></div>
    <div class="f"><label>טכנאי</label><select name="assigned_to"><option value="">— ללא שיוך —</option>${users.map((u) => `<option value="${u.id}" ${u.id === call.assigned_to ? 'selected' : ''}>${esc(u.name || u.email)}</option>`).join('')}</select></div></div>`, async (b) => {
    await api('/api/calls/' + call.id, { method: 'PUT', body: form(b) }); toast('נשמר'); route();
  });
}
function callCard(c, withCustomer = true) {
  const [stText, stCls] = CALL_ST[c.status] || [c.status, ''];
  const dev = c.device_label || c.hostname;
  return `<div class="card callc" style="margin-bottom:10px;border-inline-start:4px solid ${c.priority === 'urgent' ? 'var(--bad)' : 'var(--pri)'}">
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <b style="font-size:16px">${esc(c.title)}</b>${c.priority === 'urgent' ? '<span class="tag critical">דחוף</span>' : ''}${CALL_SRC[c.source] ? `<span class="tag blue">${CALL_SRC[c.source]}</span>` : ''}<span class="tag ${stCls}">${stText}</span>
      <span class="sp" style="flex:1"></span><span class="small muted">#${c.id} · נפתחה ${ago(c.created_at)}</span></div>
    <div class="small" style="margin:8px 0;line-height:1.9">
      ${withCustomer ? `${I('customers', 14)} <a href="#/customers/${c.customer_id}"><b>${esc(c.customer)}</b></a>${c.address ? ' · ' + I('pin', 14) + ' ' + esc(c.address) : ''}${c.customer_phone ? ` · ${I('phone', 14)} <a href="tel:${esc(c.customer_phone)}">${esc(c.customer_phone)}</a>` : ''}${c.contact ? ' · ' + esc(c.contact) : ''}<br>` : ''}
      ${dev ? `${I('devices', 14)} ${c.device_id ? `<a href="#/devices/${c.device_id}">${esc(dev)}</a>` : esc(dev)} ${c.ip ? '· ' + esc(c.ip) : ''}<br>` : ''}
      ${c.description ? `<span style="white-space:pre-line">${I('note', 14)} ${esc(c.description)}</span><br>` : ''}
      ${c.photo_ids ? `<span class="cphotos">${String(c.photo_ids).split(',').map((pid) => `<a href="/api/calls/${c.id}/photos/${+pid}" target="_blank" rel="noopener" title="פתיחת התמונה"><img src="/api/calls/${c.id}/photos/${+pid}" alt="תמונה מהלקוח" loading="lazy"></a>`).join('')}</span><br>` : ''}
      ${c.reporter_phone ? `${I('phone', 14)} מדווח: <a href="tel:${esc(c.reporter_phone)}">${esc(c.reporter_phone)}</a><br>` : ''}
      ${I('user', 14)} ${c.tech_name ? esc(c.tech_name) : '<span class="muted">לא שויך</span>'}${c.accepted_at ? ` · התקבלה ${ago(c.accepted_at)}` : ''}</div>
    <div class="btns">
      ${c.device_id && c.rd_id ? `<button class="btn sm" data-rc="${c.device_id}">${I('remote', 15)} שליטה מרחוק</button>` : ''}
      ${c.status === 'open' ? `<button class="btn sm sec" data-accept="${c.id}">${I('hand', 15)} קיבלתי – בטיפול</button>` : ''}
      <button class="btn sm" data-close="${c.id}">${I('check', 15)} סגירת קריאה</button>
      <button class="btn sm sec" data-editcall="${c.id}">עריכה / שיוך</button><button class="btn sm bad" data-cancel="${c.id}">ביטול</button>
    </div></div>`;
}
function callsSection(calls) {
  const active = calls.filter((c) => c.status === 'open' || c.status === 'accepted');
  const done = calls.filter((c) => c.status === 'done' || c.status === 'cancelled');
  window.__calls = calls;
  return `${active.length ? active.map((c) => callCard(c, false)).join('') : '<div class="muted small" style="margin-bottom:10px">אין קריאות פתוחות</div>'}
    <h3 style="font-size:14px;margin:16px 0 8px">היסטוריית קריאות (${done.length})</h3>
    ${done.length ? `<div class="tw"><table><thead><tr><th>נפתחה</th><th>נסגרה</th><th>נושא</th><th>מחשב</th><th>טכנאי</th><th>מה בוצע</th><th>סטטוס</th></tr></thead><tbody>
    ${done.map((c) => `<tr><td class="small">${dt(c.created_at)}</td><td class="small">${dt(c.closed_at)}</td><td>${esc(c.title)}</td><td class="small">${esc(c.device_label || c.hostname || '—')}</td>
      <td>${esc(c.tech_name || '—')}</td><td style="white-space:pre-line;min-width:220px">${esc(c.actions || '')}</td>
      <td><span class="tag ${CALL_ST[c.status][1]}">${CALL_ST[c.status][0]}</span></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">אין עדיין קריאות שנסגרו</div>'}`;
}
function bindCalls(root) {
  const find = (id) => (window.__calls || []).find((c) => String(c.id) === String(id));
  $$('[data-rc]', root).forEach((b) => (b.onclick = () => remoteControl(+b.dataset.rc)));
  $$('[data-accept]', root).forEach((b) => (b.onclick = async () => { try { await api(`/api/calls/${b.dataset.accept}/accept`, { method: 'POST' }); toast('סומן בטיפול'); route(); } catch (e) { fail(e); } }));
  $$('[data-close]', root).forEach((b) => (b.onclick = () => closeCallDialog(find(b.dataset.close))));
  $$('[data-editcall]', root).forEach((b) => (b.onclick = () => editCallDialog(find(b.dataset.editcall))));
  $$('[data-cancel]', root).forEach((b) => (b.onclick = () => {
    modal('ביטול קריאה', '<div class="f"><label>סיבה</label><input name="reason" placeholder="למשל: הלקוח פתר בעצמו"></div>', async (bg) => {
      await api(`/api/calls/${b.dataset.cancel}/cancel`, { method: 'POST', body: form(bg) }); route();
    }, 'ביטול הקריאה');
  }));
}
on(/^\/calls$/, async (m, q, main) => {
  const tab = q.get('tab') || 'active';
  const { calls } = await api('/api/calls?status=' + tab);
  window.__calls = calls;
  main.innerHTML = top('קריאות שירות', `<button class="btn" id="newcall">${I('plus')} קריאה חדשה</button>`) + `
    <div class="btns" style="margin-bottom:14px"><a class="btn ${tab === 'active' ? '' : 'sec'}" href="#/calls">פתוחות</a><a class="btn ${tab === 'done' ? '' : 'sec'}" href="#/calls?tab=done">סגורות</a></div>
    ${tab === 'active'
      ? (calls.length ? calls.map((c) => callCard(c)).join('') : `<div class="card empty">אין קריאות פתוחות. משתמשים פותחים קריאה מהאייקון של MiroDesk ליד השעון, ואתה מקבל התרעה לטלפון.</div>`)
      : `<div class="card"><div class="tw"><table><thead><tr><th>נסגרה</th><th>לקוח</th><th>נושא</th><th>מחשב</th><th>טכנאי</th><th>מה בוצע</th><th>סטטוס</th></tr></thead><tbody>
        ${calls.map((c) => `<tr><td class="small">${dt(c.closed_at)}</td><td><a href="#/customers/${c.customer_id}">${esc(c.customer)}</a></td><td>${esc(c.title)}</td><td class="small">${esc(c.device_label || c.hostname || '—')}</td><td>${esc(c.tech_name || '—')}</td><td style="white-space:pre-line;min-width:220px">${esc(c.actions || '')}</td><td><span class="tag ${CALL_ST[c.status][1]}">${CALL_ST[c.status][0]}</span></td></tr>`).join('') || '<tr><td colspan="7" class="empty">אין קריאות סגורות</td></tr>'}
        </tbody></table></div></div>`}`;
  $('#newcall').onclick = () => callDialog({});
  bindCalls(main);
}, { nav: 'calls' });
async function enablePush() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw new Error('הדפדפן לא תומך בהתרעות. באייפון: פתח בספארי ← שתף ← "הוסף למסך הבית", ופתח מהאייקון.');
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error('ההרשאה להתרעות נדחתה');
  const reg = await navigator.serviceWorker.ready;
  const { key } = await api('/api/push/key');
  let sub = await reg.pushManager.getSubscription();
  if (!sub) {
    const raw = atob(key.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((key.length + 3) % 4));
    sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: Uint8Array.from(raw, (c) => c.charCodeAt(0)) });
  }
  await api('/api/push/subscribe', { method: 'POST', body: { endpoint: sub.endpoint } });
}

on(/^\/alerts$/, async (m, q, main) => {
  const resolved = q.get('resolved') === '1';
  const { alerts } = await api('/api/alerts' + (resolved ? '?resolved=1' : ''));
  main.innerHTML = top('התראות', `<a class="btn sec" href="#/alerts${resolved ? '' : '?resolved=1'}">${resolved ? 'התראות פתוחות' : 'היסטוריה'}</a>`) + `<div class="card">${alertsTable(alerts)}</div>`;
  bindAlerts(main, route);
}, { nav: 'alerts' });

// ---------- software search ----------
on(/^\/software$/, async (m, q, main) => {
  main.innerHTML = top('חיפוש תוכנות') + `<div class="card"><p class="muted" style="margin-top:0">איפה מותקנת תוכנה מסוימת? למשל AnyDesk, Office 2016, Chrome.</p>
    <div class="f" style="max-width:380px"><input id="s" placeholder="שם תוכנה (2 תווים לפחות)" value="${esc(q.get('q') || '')}"></div><div id="res"></div></div>`;
  const load = async () => {
    const { rows } = await api('/api/software?q=' + encodeURIComponent($('#s').value));
    $('#res').innerHTML = rows.length ? `<p class="small muted">${rows.length} תוצאות</p><div class="tw"><table><thead><tr><th>תוכנה</th><th>גרסה</th><th>מחשב</th><th>לקוח</th></tr></thead><tbody>${rows.map((x) => `<tr><td dir="auto">${esc(x.name)}</td><td class="num">${esc(x.version || '')}</td><td><a href="#/devices/${x.device_id}?t=sw">${esc(x.label || x.hostname)}</a></td><td>${esc(x.customer)}</td></tr>`).join('')}</tbody></table></div>` : ($('#s').value.trim().length >= 2 ? '<div class="empty">לא נמצאו מחשבים עם התוכנה הזו</div>' : '');
  };
  let tmr;
  $('#s').oninput = () => { clearTimeout(tmr); tmr = setTimeout(load, 350); };
  if (q.get('q')) await load();
}, { nav: 'software' });

// ---------- team ----------
on(/^\/team$/, async (m, q, main) => {
  const { users } = await api('/api/users');
  main.innerHTML = top('צוות וטכנאים', `<button class="btn" id="add">${I('plus')} משתמש חדש</button>`) + `<div class="card"><div class="tw"><table><thead><tr><th>שם</th><th>מייל</th><th>תפקיד</th><th>2FA</th><th>כניסה אחרונה</th><th></th></tr></thead><tbody>
    ${users.map((u) => `<tr><td>${esc(u.name || '—')}</td><td class="ltr">${esc(u.email)}</td><td>${ROLE_HE[u.role]}</td><td>${u.totp_enabled ? '<span class="tag ok">פעיל</span>' : '<span class="tag">כבוי</span>'}</td><td class="muted">${ago(u.last_login)}</td>
      <td>${u.id === ME.user.id ? '' : `<button class="btn sm ${u.active ? 'bad' : 'sec'}" data-u="${u.id}" data-a="${u.active ? 0 : 1}">${u.active ? 'השבתה' : 'הפעלה'}</button>`}</td></tr>`).join('')}
    </tbody></table></div></div>`;
  $$('[data-u]', main).forEach((b) => (b.onclick = async () => { try { await api(`/api/users/${b.dataset.u}`, { method: 'PUT', body: { active: b.dataset.a === '1' } }); route(); } catch (e) { fail(e); } }));
  $('#add').onclick = () => modal('משתמש חדש', `<div class="f"><label>שם</label><input name="name"></div><div class="f"><label>מייל</label><input name="email" type="email" dir="ltr"></div>
    <div class="f"><label>סיסמה ראשונית (8+ תווים)</label><input name="password" type="text" dir="ltr"></div>
    <div class="f"><label>תפקיד</label><select name="role"><option value="tech">טכנאי – לקוחות, מחשבים ושליטה מרחוק</option><option value="admin">מנהל – גם הגדרות, צוות ומחיקות</option></select></div>`,
  async (bg) => { await api('/api/users', { method: 'POST', body: form(bg) }); route(); }, 'יצירה');
}, { nav: 'team', admin: true });

// ---------- audit ----------
const AUDIT_HE = { login: 'כניסה', login_failed: 'כניסה נכשלה', remote_control: 'שליטה מרחוק', customer_created: 'לקוח נוצר', customer_updated: 'לקוח עודכן', customer_deleted: 'לקוח נמחק',
  device_removed: 'מחשב הוסר', install_link_reset: 'קישור התקנה חדש', settings_saved: 'הגדרות נשמרו', user_created: 'משתמש נוצר', password_changed: 'סיסמה הוחלפה', '2fa_enabled': 'אימות דו-שלבי הופעל', message_sent: 'הודעה נשלחה',
  policy_customer: 'מדיניות לקוח עודכנה', policy_device: 'מדיניות מחשב עודכנה', uninstall_code: 'הוצג קוד הסרה', uninstall_unlocked: 'הותרה הסרה', uninstall_relocked: 'בוטל היתר הסרה',
  agent_uninstalled: 'הסוכן הוסר ממחשב', update_all: 'עדכון גרסה לכל המחשבים', ransomware_detected: 'זוהתה כופרה', isolation_released: 'שחרור מבידוד' };
on(/^\/audit$/, async (m, q, main) => {
  const { rows } = await api('/api/audit');
  main.innerHTML = top('יומן פעולות') + `<div class="card"><div class="tw"><table><thead><tr><th>מתי</th><th>משתמש</th><th>פעולה</th><th>יעד</th><th>IP</th></tr></thead><tbody>
    ${rows.map((r) => `<tr><td class="muted">${dt(r.ts)}</td><td>${esc(r.name || r.email || '—')}</td><td>${r.action === 'remote_control' ? `<span class="tag blue">${AUDIT_HE[r.action]}</span>` : r.action === 'login_failed' ? `<span class="tag critical">${AUDIT_HE[r.action]}</span>` : esc(AUDIT_HE[r.action] || r.action)}</td>
      <td>${esc(r.target || '')}</td><td class="num">${esc(r.ip || '')}</td></tr>`).join('')}</tbody></table></div></div>`;
}, { nav: 'audit', admin: true });

// ---------- settings ----------
function wmPreview(s, c = {}) {
  const pos = c.wm_position || 'br';
  return `<div class="wm-prev"><div class="w ${pos}" style="opacity:${(c.wm_opacity ?? 35) / 100 + 0.25}">${s.has_logo ? `<img src="/api/settings/logo?v=${s.logo_ver}" alt="">` : LOGO_ICON(30)}
    <div><b>${esc(s.wm_company || '')}</b><br>מחשב: קבלה – דנה · DESKTOP-ABC123<br>IP: 192.168.1.23${s.wm_phone ? `<br>תמיכה: ${esc(s.wm_phone)}` : ''}${c.wm_text ? `<br>${esc(c.wm_text)}` : ''}</div></div><div class="task"></div></div>`;
}
on(/^\/settings$/, async (m, q, main) => {
  const { settings: s, update: U } = await api('/api/settings');
  const admin = ME.user.role === 'admin';
  const dis = admin ? '' : 'disabled';
  main.innerHTML = top('הגדרות') + `
    <div class="card"><h2>${I('mobile')} התרעות לטלפון על קריאות חדשות</h2>
      <p class="small muted">התקן את הקונסול כאפליקציה: באנדרואיד – תפריט כרום ← "התקן אפליקציה". באייפון – ספארי ← שתף ← "הוסף למסך הבית". אחר כך לחץ כאן מתוך האפליקציה (וגם במחשב, בכרום):</p>
      <div class="btns"><button class="btn" id="push">הפעל התרעות במכשיר הזה</button><button class="btn sec" id="ptest">שלח התרעת בדיקה</button></div></div>
    <div class="card"><h2>${I('screen')} מיתוג וסימן מים</h2>
      <div class="grid g2"><div>
        <div class="f"><label>שם החברה בסימן המים</label><input name="wm_company" value="${esc(s.wm_company)}" ${dis}></div>
        <div class="f"><label>טלפון תמיכה</label><input name="wm_phone" value="${esc(s.wm_phone)}" dir="ltr" ${dis}></div>
        <div class="f"><label>לוגו (PNG שקוף מומלץ, עד 300KB)</label><div class="btns"><input type="file" id="logo" accept="image/png,image/jpeg,image/webp" ${dis} style="flex:1">${s.has_logo && admin ? '<button class="btn sm sec" id="dellogo">הסרה</button>' : ''}</div></div>
      </div><div><label>תצוגה מקדימה</label><div id="prev">${wmPreview(s)}</div><p class="small muted">המיקום, השקיפות והשורה הנוספת נקבעים לכל לקוח בכרטיס שלו.</p></div></div>
    </div>
    <div class="card"><h2>${I('remote')} שרת השליטה מרחוק (RustDesk)</h2>
      ${s.rd_locked ? '<div class="banner blue">השרת מוגדר במשתני ה-Worker (RD_SERVER / RD_KEY).</div>' : ''}
      <div class="row"><div class="f"><label>כתובת שרת ID (hbbs)</label><input name="rd_server" value="${esc(s.rd_server)}" dir="ltr" placeholder="rd.mirotech.tech" ${s.rd_locked ? 'disabled' : dis}></div>
      <div class="f"><label>מפתח ציבורי (id_ed25519.pub)</label><input name="rd_key" value="${esc(s.rd_key)}" dir="ltr" ${s.rd_locked ? 'disabled' : dis}></div></div>
      <div class="sup-h">תוסף טשטוש תמונות (SafeView)</div>
      <div class="f"><label>מזהה התוסף בחנות של Chrome (32 אותיות)</label><input name="ext_id" value="${esc(s.ext_id || '')}" dir="ltr" placeholder="abcdefghijklmnopabcdefghijklmnop" ${dis}></div>
      <div class="f"><label>מזהה התוסף ב-Firefox (אחרי אישור של Mozilla)</label><input name="ext_ff" value="${esc(s.ext_ff || '')}" dir="ltr" placeholder="safeview@mirotech.solutions" ${dis}></div>
      <p class="small muted" style="margin:0 0 8px">התוסף מותקן אוטומטית ב-Chrome, Edge ו-Brave (ומ-Firefox כשהמזהה שלו מוזן) בכל לקוח שהפעיל "טשטוש תמונות וסרטונים".</p>
      <div class="sup-h">מחשבים בלי ניטור</div>
      <p class="small muted" style="margin:0 0 8px">שולחים ללקוח את הקישור. הוא מוריד את תוכנת התמיכה (בלי התקנה, כבר מחוברת לשרת שלנו) ומקריא לך מזהה וסיסמה.</p>
      <div class="btns"><input readonly dir="ltr" value="${location.origin}/support" style="flex:1"><button class="btn sm sec" id="supcopy">העתקה</button><a class="btn sm sec" href="/support" target="_blank">פתיחה</a></div>
    </div>
    <div class="card"><h2>${I('settings')} סוכן ותדירות</h2>
      <div class="row"><div class="f"><label>דיווח מצב כל (שניות)</label><input name="poll_seconds" type="number" min="60" value="${esc(s.poll_seconds)}" ${dis}></div>
      <div class="f"><label>מלאי מלא כל (שעות)</label><input name="inventory_hours" type="number" min="1" value="${esc(s.inventory_hours)}" ${dis}></div>
      <div class="f"><label>אזהרת דיסק מתחת ל-(%)</label><input name="disk_warn_pct" type="number" value="${esc(s.disk_warn_pct)}" ${dis}></div>
      <div class="f"><label>קריטי מתחת ל-(%)</label><input name="disk_crit_pct" type="number" value="${esc(s.disk_crit_pct)}" ${dis}></div></div>
      <div class="f"><label>קישור לקובץ ההתקנה (GitHub Release) – אם אין R2</label><input name="installer_url" value="${esc(s.installer_url)}" dir="ltr" placeholder="https://github.com/…/releases/latest/download/MiroDesk_Setup.exe" ${dis}></div>
      ${admin ? '<button class="btn" id="save">שמירה</button>' : ''}
    </div>
    <div class="card"><h2>${I('refresh')} עדכוני גרסה לסוכן</h2>
      <div class="specs" style="margin-bottom:12px"><div><span>הגרסה האחרונה</span><b>${U.latest ? esc(U.latest) : U.error ? `<span class="tag critical">${esc(U.error)}</span>` : 'לא נמצאה (צריך קישור GitHub Releases למעלה)'}</b></div>
        <div><span>מחשבים בגרסה ישנה</span><b>${U.latest ? fmt(U.outdated) : '—'}</b></div>
        <div><span>גרסאות מותקנות</span><b>${U.versions.length ? U.versions.map((v) => `${esc(v.v)} (${fmt(v.n)})`).join(' · ') : '—'}</b></div></div>
      <label class="chk"><input type="checkbox" id="autoup" ${s.auto_update ? 'checked' : ''} ${dis}> עדכון אוטומטי: המחשבים מתעדכנים בלילה (00:00–05:00), ומחשב שלא היה דלוק בלילה מתעדכן אחרי 3 ימים</label>
      ${admin && U.latest && U.outdated ? `<div class="btns" style="margin-top:10px"><button class="btn" id="upall">${I('refresh')} עדכון ${fmt(U.outdated)} מחשבים עכשיו</button></div>` : ''}
    </div>
    <div class="card"><h2>${I('lock')} אבטחה</h2>
      <div class="btns"><button class="btn sec" id="pw">החלפת סיסמה</button>${ME.user.totp ? '<span class="tag ok">אימות דו-שלבי פעיל</span>' : '<button class="btn" id="tfa">הפעלת אימות דו-שלבי</button>'}</div>
    </div>`;
  const collect = () => form(main);
  const repaint = () => { $('#prev').innerHTML = wmPreview({ ...s, ...collect() }); };
  $$('[name=wm_company],[name=wm_phone]', main).forEach((el) => (el.oninput = repaint));
  $('#supcopy').onclick = () => copy(`${location.origin}/support`, 'הקישור הועתק');
  $('#push').onclick = async () => { try { await enablePush(); toast('ההתרעות הופעלו במכשיר הזה ✔'); } catch (e) { fail(e); } };
  $('#ptest').onclick = async () => { try { const r = await api('/api/push/test', { method: 'POST' }); toast(r.sent.length ? 'נשלחה התרעת בדיקה' : 'אין מכשירים רשומים – הפעל התרעות קודם', !r.sent.length); } catch (e) { fail(e); } };
  const sv = $('#save');
  if (sv) sv.onclick = async () => { const b = collect(); delete b.code; try { await api('/api/settings', { method: 'POST', body: b }); ME = null; toast('נשמר'); route(); } catch (e) { fail(e); } };
  const au = $('#autoup');
  if (au && admin) au.onchange = async () => { await api('/api/settings', { method: 'POST', body: { auto_update: au.checked } }); toast('נשמר'); };
  const ua = $('#upall');
  if (ua) ua.onclick = async () => { const r = await api('/api/settings/update-all', { method: 'POST' }); toast(`${r.count} מחשבים יתעדכנו לגרסה ${r.version} בדיווח הבא`); route(); };
  const lf = $('#logo');
  if (lf) lf.onchange = () => {
    const f = lf.files[0];
    if (!f) return;
    const rd = new FileReader();
    rd.onload = async () => { try { await api('/api/settings/logo', { method: 'POST', body: { data: rd.result } }); toast('הלוגו עודכן'); route(); } catch (e) { fail(e); } };
    rd.readAsDataURL(f);
  };
  const dl = $('#dellogo');
  if (dl) dl.onclick = async () => { await api('/api/settings/logo', { method: 'DELETE' }); route(); };
  $('#pw').onclick = () => modal('החלפת סיסמה', '<div class="f"><label>סיסמה נוכחית</label><input name="current" type="password"></div><div class="f"><label>סיסמה חדשה (8+ תווים)</label><input name="password" type="password"></div>',
    async (bg) => { await api('/api/me/password', { method: 'POST', body: form(bg) }); toast('הסיסמה הוחלפה'); });
  const tf = $('#tfa');
  if (tf) tf.onclick = async () => {
    const r = await api('/api/me/2fa/setup', { method: 'POST' });
    modal('הפעלת אימות דו-שלבי', `<p>הוסיפו לאפליקציית האימות (Google / Microsoft Authenticator) את המפתח:</p><p class="code" style="text-align:center;font-size:16px">${esc(r.secret)}</p>
      <p class="small muted">או פתחו בטלפון: <a href="${esc(r.uri)}">קישור הוספה</a></p><div class="f"><label>קוד מהאפליקציה</label><input name="code" inputmode="numeric" dir="ltr"></div>`,
    async (bg) => {
      const x = await api('/api/me/2fa/enable', { method: 'POST', body: form(bg) });
      ME = null;
      modal('קודי שחזור – שמרו במקום בטוח', `<p>כל קוד עובד פעם אחת, אם הטלפון לא זמין:</p><p class="code" style="line-height:2">${x.codes.map(esc).join('<br>')}</p>`, null);
      route();
    }, 'הפעלה');
  };
}, { nav: 'settings' });

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
route();
})();
