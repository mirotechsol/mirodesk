// MiroDesk by Mirotech Solutions — cloud Worker (API + management panel + agent endpoints)
// Same stack as OmniPrint. Bindings: DB (D1 "mirodesk-db"), optional FILES (R2, object "MiroDesk_Setup.exe")
// Variables: SETUP_KEY (secret, one-time admin setup), RD_SERVER (RustDesk ID server host), RD_KEY (RustDesk public key)

const DAY = 86400;
const now = () => Math.floor(Date.now() / 1000);
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- helpers ----------
function J(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
}
const err = (msg, status = 400) => J({ error: msg }, status);
function html(body, status = 200) {
  return new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8' } });
}
function rnd(n = 24) {
  const a = 'abcdefghijkmnpqrstuvwxyz23456789';
  return [...crypto.getRandomValues(new Uint8Array(n))].map((x) => a[x % 32]).join('');
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
function b64(buf) {
  let s = '';
  const u = new Uint8Array(buf);
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(s) {
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
const b64url = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(str)));
}
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const validEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e || '');
const num = (v) => (v === null || v === undefined || v === '' || isNaN(+v) ? null : Math.round(+v));

// ---------- DB ----------
const nul = (p) => p.map((x) => (x === undefined ? null : x));
const st = (env, sql, ...p) => env.DB.prepare(sql).bind(...nul(p));
const all = async (env, sql, ...p) => (await st(env, sql, ...p).all()).results || [];
const first = (env, sql, ...p) => st(env, sql, ...p).first();
const run = (env, sql, ...p) => st(env, sql, ...p).run();

// sensitive settings are stored encrypted (AES-GCM, key derived from the SETUP_KEY secret)
const SENSITIVE = ['smtp_pass'];
async function settingsKey(env) {
  if (!env.SETUP_KEY) return null;
  return crypto.subtle.importKey('raw', await sha256('settings:' + env.SETUP_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function encValue(env, v) {
  const k = await settingsKey(env);
  if (!k || !v) return v;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(v)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return 'enc:v1:' + b64(out);
}
async function decValue(env, v) {
  if (!v || !String(v).startsWith('enc:v1:')) return v;
  try {
    const k = await settingsKey(env);
    const raw = unb64(v.slice(7));
    return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, k, raw.slice(12)));
  } catch { return ''; }
}
async function getSettings(env) {
  const rows = await all(env, 'SELECT key, value FROM settings');
  const s = {};
  for (const r of rows) s[r.key] = SENSITIVE.includes(r.key) ? await decValue(env, r.value) : r.value;
  if (env.SMTP_PASS) s.smtp_pass = env.SMTP_PASS;
  return s;
}
async function setSetting(env, key, value) {
  const v = SENSITIVE.includes(key) ? await encValue(env, value) : value;
  await run(env, 'INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', key, v);
}


// ---------- audit log ----------
const ipOf = (req) => req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for') || 'local';
async function audit(env, req, user, action, target = null, details = null) {
  try {
    await run(env, 'INSERT INTO audit_log(ts,user_id,ip,action,target,details) VALUES(?,?,?,?,?,?)',
      now(), user?.id ?? null, ipOf(req), action, target === null ? null : String(target).slice(0, 200),
      details === null ? null : (typeof details === 'string' ? details : JSON.stringify(details)).slice(0, 1000));
  } catch {}
}
// ---------- brute-force protection ----------
const LOCK_FAILS_EMAIL = 5, LOCK_FAILS_IP = 20, LOCK_WINDOW = 900, LOCK_TIME = 900;
async function lockState(env, keys) {
  const t = now();
  for (const k of keys) {
    const r = await first(env, 'SELECT * FROM login_attempts WHERE key=?', k);
    if (r && r.locked_until && r.locked_until > t) return Math.ceil((r.locked_until - t) / 60);
  }
  return 0;
}
async function registerFail(env, key, limit) {
  const t = now();
  const r = await first(env, 'SELECT * FROM login_attempts WHERE key=?', key);
  if (!r || t - r.first_ts > LOCK_WINDOW) {
    await run(env, 'INSERT INTO login_attempts(key,count,first_ts,locked_until) VALUES(?,1,?,NULL) ON CONFLICT(key) DO UPDATE SET count=1, first_ts=excluded.first_ts, locked_until=NULL', key, t);
    return false;
  }
  const count = r.count + 1;
  const lock = count >= limit;
  await run(env, 'UPDATE login_attempts SET count=?, locked_until=? WHERE key=?', count, lock ? t + LOCK_TIME : r.locked_until, key);
  return lock && !(r.locked_until && r.locked_until > t);
}
async function clearFails(env, key) { await run(env, 'DELETE FROM login_attempts WHERE key=?', key); }
function safeEqual(a, b) {
  a = String(a || ''); b = String(b || '');
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

// ---------- TOTP (RFC 6238) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(bytes) {
  let bits = 0, val = 0, out = '';
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32dec(str) {
  const s = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, val = 0; const out = [];
  for (const c of s) { val = (val << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey('raw', b32dec(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = h[19] & 15;
  const code = ((h[o] & 127) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1000000;
  return String(code).padStart(6, '0');
}
// returns the matched time-step counter, or 0
async function totpCheck(secret, code, lastUsed = 0) {
  const c = String(code || '').replace(/\D/g, '');
  if (c.length !== 6 || !secret) return 0;
  const step = Math.floor(Date.now() / 30000);
  for (const d of [0, -1, 1]) {
    const ctr = step + d;
    if (ctr <= (lastUsed || 0)) continue;
    if (safeEqual(await totpAt(secret, ctr), c)) return ctr;
  }
  return 0;
}
async function makeRecoveryCodes() {
  const codes = [], hashes = [];
  for (let i = 0; i < 8; i++) {
    const c = rnd(5) + '-' + rnd(5);
    codes.push(c);
    hashes.push(hex(await sha256('rc:' + c)));
  }
  return { codes, hashes };
}
async function useRecoveryCode(env, u, code) {
  const c = String(code || '').trim().toLowerCase();
  if (!/^[a-z0-9]{5}-[a-z0-9]{5}$/.test(c)) return false;
  let list = [];
  try { list = JSON.parse(u.recovery || '[]'); } catch {}
  const h = hex(await sha256('rc:' + c));
  const i = list.findIndex((x) => safeEqual(x, h));
  if (i < 0) return false;
  list.splice(i, 1);
  await run(env, 'UPDATE users SET recovery=? WHERE id=?', JSON.stringify(list), u.id);
  return true;
}

// ---------- passwords & sessions ----------
async function hashPass(pass, saltHex) {
  const salt = saltHex || hex(crypto.getRandomValues(new Uint8Array(16)));
  const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256);
  return { hash: hex(bits), salt };
}
function cookie(req, name) {
  const c = req.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}
async function getUser(req, env) {
  const sid = cookie(req, 'sid');
  if (!sid) return null;
  const u = await first(env,
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires > ? AND s.pending = 0 AND u.active = 1`,
    sid, now());
  return u || null;
}
async function newSession(env, userId, ip = null, pending = false) {
  const token = rnd(40);
  const life = pending ? 300 : 30 * DAY;
  await run(env, 'INSERT INTO sessions(token,user_id,expires,pending,ip) VALUES(?,?,?,?,?)', token, userId, now() + life, pending ? 1 : 0, ip);
  if (!pending) await run(env, 'UPDATE users SET last_login=? WHERE id=?', now(), userId);
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${life}`;
}


// ---------- MiroDesk domain ----------
const ONLINE_SEC = 900;                         // a device is "online" if it reported in the last 15 minutes
const online = (d) => !!(d && d.last_seen && now() - d.last_seen < ONLINE_SEC);
const str = (v, n = 200) => (v === null || v === undefined ? null : String(v).slice(0, n));
const flt = (v) => (v === null || v === undefined || v === '' || isNaN(+v) ? null : Math.round(+v * 10) / 10);
const enrollCode = () => 'M' + rnd(19);
const DEFAULTS = { poll_seconds: '300', inventory_hours: '6', wm_company: 'Mirotech Solutions', wm_phone: '', disk_warn_pct: '10', disk_crit_pct: '3', metrics_days: '30' };
async function cfg(env) { return { ...DEFAULTS, ...(await getSettings(env)) }; }
const pubDevice = (d) => { if (!d) return d; const { token_hash, rd_pass, uninst_secret, policy, pol_status, ...rest } = d; return { ...rest, online: online(d), has_rd_pass: !!rd_pass, override: deviceOverride(d), pol_status: jparse(pol_status) }; };

// open / resolve one alert per (device, code)
async function setAlert(env, dev, code, active, severity = 'warning', message = '') {
  const open = await first(env, 'SELECT id, message FROM alerts WHERE device_id=? AND code=? AND resolved_at IS NULL', dev.id, code);
  if (active && !open) {
    await run(env, 'INSERT INTO alerts(device_id,customer_id,code,severity,message,started_at) VALUES(?,?,?,?,?,?)', dev.id, dev.customer_id, code, severity, message, now());
  } else if (active && open && open.message !== message) {
    await run(env, 'UPDATE alerts SET message=?, severity=? WHERE id=?', message, severity, open.id);
  } else if (!active && open) {
    await run(env, 'UPDATE alerts SET resolved_at=? WHERE id=?', now(), open.id);
  }
}

// derive alerts from a report (hardware snapshot may be the stored one)
async function deriveAlerts(env, dev, hw, b, s) {
  const name = dev.label || dev.hostname || 'מחשב';
  const vols = Array.isArray(hw?.volumes) ? hw.volumes : [];
  let worst = null;
  for (const v of vols) {
    if (!v.size_gb) continue;
    const pct = (v.free_gb / v.size_gb) * 100;
    if (!worst || pct < worst.pct) worst = { ...v, pct };
  }
  const warnPct = +s.disk_warn_pct || 10, critPct = +s.disk_crit_pct || 3;
  await setAlert(env, dev, 'disk_low', !!worst && worst.pct < warnPct, worst && worst.pct < critPct ? 'critical' : 'warning',
    worst ? `${name}: נשארו ${Math.round(worst.free_gb)}GB פנויים בכונן ${worst.letter || ''} (${Math.round(worst.pct)}%)` : '');
  const bad = (Array.isArray(hw?.disks) ? hw.disks : []).filter((d) => d.smart_ok === false || d.health === 'Unhealthy');
  await setAlert(env, dev, 'smart_fail', bad.length > 0, 'critical', bad.length ? `${name}: הדיסק ${bad[0].model || ''} מדווח על תקלה (SMART) – כדאי לגבות ולהחליף` : '');
  if (Array.isArray(b.av)) {
    const on = b.av.some((a) => a.enabled);
    await setAlert(env, dev, 'av_off', b.av.length > 0 && !on, 'critical', `${name}: האנטי-וירוס כבוי`);
  }
  if (b.metrics && b.metrics.ram != null) await setAlert(env, dev, 'ram_high', +b.metrics.ram >= 95, 'warning', `${name}: הזיכרון בשימוש ${Math.round(b.metrics.ram)}%`);
  if (b.pending_reboot != null) await setAlert(env, dev, 'reboot', !!b.pending_reboot && b.uptime_days > 7, 'info', `${name}: ממתין להפעלה מחדש אחרי עדכונים`);
  await setAlert(env, dev, 'offline', false);
}

async function saveSoftware(env, dev, list) {
  const old = await all(env, 'SELECT name, version FROM software WHERE device_id=?', dev.id);
  const oldMap = new Map(old.map((r) => [r.name, r.version]));
  const t = now();
  const seen = new Set();
  const stmts = [];
  const firstTime = old.length === 0;
  for (const x of list.slice(0, 1500)) {
    const n = str(x.name, 200);
    if (!n || seen.has(n)) continue;
    seen.add(n);
    const v = str(x.version, 60);
    if (!oldMap.has(n)) {
      stmts.push(st(env, 'INSERT INTO software(device_id,name,version,publisher,installed_on,first_seen) VALUES(?,?,?,?,?,?)', dev.id, n, v, str(x.publisher, 120), str(x.installed_on, 20), t));
      if (!firstTime) stmts.push(st(env, 'INSERT INTO software_log(device_id,ts,change,name,version) VALUES(?,?,?,?,?)', dev.id, t, 'added', n, v));
    } else if (oldMap.get(n) !== v) {
      stmts.push(st(env, 'UPDATE software SET version=?, publisher=? WHERE device_id=? AND name=?', v, str(x.publisher, 120), dev.id, n));
      stmts.push(st(env, 'INSERT INTO software_log(device_id,ts,change,name,version) VALUES(?,?,?,?,?)', dev.id, t, 'updated', n, v));
    }
  }
  for (const [n, v] of oldMap) {
    if (seen.has(n)) continue;
    stmts.push(st(env, 'DELETE FROM software WHERE device_id=? AND name=?', dev.id, n));
    stmts.push(st(env, 'INSERT INTO software_log(device_id,ts,change,name,version) VALUES(?,?,?,?,?)', dev.id, t, 'removed', n, v));
  }
  for (let i = 0; i < stmts.length; i += 80) await env.DB.batch(stmts.slice(i, i + 80));
}

async function watermarkFor(env, dev, s, origin) {
  const c = await first(env, 'SELECT * FROM customers WHERE id=?', dev.customer_id);
  return {
    enabled: !!(c && c.wm_enabled),
    company: s.wm_company || '',
    phone: s.wm_phone || '',
    line: c?.wm_text || '',
    customer: c?.name || '',
    position: c?.wm_position || 'br',
    opacity: c?.wm_opacity ?? 35,
    logo_url: s.wm_logo ? `${origin}/api/agent/logo?v=${s.wm_logo_ver || 0}` : '',
    logo_ver: +(s.wm_logo_ver || 0),
  };
}

// ---------- policy: content filter, internet lock, uninstall protection ----------
const FILTER_LEVELS = ['off', 'security', 'family', 'strict'];
const LOCK_LEVELS = ['off', 'allow', 'full'];
// built-in category lists (K9-style quick switches); the agent gets them expanded into the block list
const CATS = {
  social: ['facebook.com', 'fbcdn.net', 'instagram.com', 'cdninstagram.com', 'tiktok.com', 'tiktokcdn.com', 'tiktokv.com', 'twitter.com', 'x.com', 'twimg.com', 'snapchat.com', 'sc-cdn.net', 'threads.net', 'pinterest.com', 'reddit.com', 'redd.it', 'linkedin.com', 'tumblr.com', 'vk.com'],
  video: ['youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com', 'youtube-nocookie.com', 'netflix.com', 'nflxvideo.net', 'twitch.tv', 'ttvnw.net', 'vimeo.com', 'dailymotion.com', 'disneyplus.com', 'primevideo.com', 'kick.com'],
  games: ['roblox.com', 'rbxcdn.com', 'epicgames.com', 'fortnite.com', 'steampowered.com', 'steamcommunity.com', 'minecraft.net', 'ea.com', 'battle.net', 'blizzard.com', 'riotgames.com', 'leagueoflegends.com', 'miniclip.com', 'poki.com', 'crazygames.com', 'friv.com', 'y8.com', 'agame.com'],
  gambling: ['bet365.com', 'williamhill.com', '888.com', '888casino.com', 'pokerstars.com', 'betfair.com', 'bwin.com', 'unibet.com', 'stake.com', 'roobet.com', 'partypoker.com', 'ladbrokes.com', 'paddypower.com', '1xbet.com', 'betway.com'],
  dating: ['tinder.com', 'gotinder.com', 'bumble.com', 'okcupid.com', 'match.com', 'badoo.com', 'hinge.co', 'grindr.com', 'pof.com', 'happn.com'],
};
const CAT_KEYS = Object.keys(CATS);
const cleanDomains = (v) => [...new Set((Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/))
  .map((x) => String(x).trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/:?#].*$/, '').replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').replace(/^www\./, ''))
  .filter((x) => x.length <= 253 && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(x)))].slice(0, 2000);
const bool = (v, def) => (v === undefined || v === null || v === '' ? def : v === true || v === 1 || v === '1' || v === 'true' || v === 'on');
function normPolicy(p = {}) {
  return {
    filter: FILTER_LEVELS.includes(p.filter) ? p.filter : 'off',
    safesearch: bool(p.safesearch, false),
    cats: (Array.isArray(p.cats) ? p.cats : String(p.cats || '').split(',')).map((x) => String(x).trim()).filter((x, i, a) => CATS[x] && a.indexOf(x) === i),
    block: cleanDomains(p.block),
    allow: cleanDomains(p.allow),
    lock: LOCK_LEVELS.includes(p.lock) ? p.lock : 'off',
    protect: bool(p.protect, true),
  };
}
const customerPolicy = (c) => normPolicy({ filter: c?.pol_filter, safesearch: c?.pol_safesearch, cats: c?.pol_cats, block: c?.pol_block, allow: c?.pol_allow, lock: c?.pol_lock, protect: c?.pol_protect });
const jparse = (s, d = null) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
// a PC may override single keys of its customer's policy (e.g. only the internet lock)
const deviceOverride = (d) => { const o = jparse(d?.policy); return o && typeof o === 'object' ? o : null; };
const devicePolicy = (d, c) => { const o = deviceOverride(d); return o ? normPolicy({ ...customerPolicy(c), ...o }) : customerPolicy(c); };
const hostOf = (u) => { try { return new URL(/^[a-z]+:\/\//i.test(u) ? u : 'http://' + u).hostname; } catch { return ''; } };
function agentPolicy(env, dev, c, s, origin) {
  const p = devicePolicy(dev, c);
  const block = new Set(p.block);
  for (const k of p.cats) CATS[k].forEach((x) => block.add(x));
  for (const a of p.allow) block.delete(a);
  return {
    filter: p.filter, safesearch: p.safesearch || p.filter === 'family' || p.filter === 'strict', block: [...block], allow: p.allow, lock: p.lock,
    protect: p.protect, allow_uninstall: !p.protect || (dev.unlock_until || 0) > now(), secret: dev.uninst_secret || '',
    mgmt: [hostOf(origin), hostOf(env.RD_SERVER || s.rd_server || '')].filter(Boolean),
  };
}
// one-time uninstall code: HMAC(secret, 10-minute window) → 6 digits (the agent computes the same)
async function uninstallCode(secret, win) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(String(win))));
  const n = ((h[0] & 0x7f) << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
  return String(n % 1000000).padStart(6, '0');
}

// ---------- agent auto-update: newest version from the GitHub release that installer_url points to ----------
async function latestRelease(env) {
  const s = await getSettings(env);
  const m = String(s.installer_url || '').match(/github\.com\/([\w.-]+)\/([\w.-]+)\/releases/);
  const fresh = num(s.latest_checked) && now() - num(s.latest_checked) < 300;
  if (m && !fresh) {
    await setSetting(env, 'latest_checked', String(now()));
    try {
      // private repository: set a read-only GITHUB_TOKEN secret (fine-grained, Contents: read) in the Worker
      const gh = { 'user-agent': 'MiroDesk', accept: 'application/vnd.github+json', ...(env.GITHUB_TOKEN ? { authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}) };
      const api = `https://api.github.com/repos/${m[1]}/${m[2]}/releases/latest`;
      let r = await fetch(api, { headers: gh, signal: AbortSignal.timeout(4000) });
      // public repository with a stale/invalid token: retry anonymously
      if (!r.ok && env.GITHUB_TOKEN) { const r2 = await fetch(api, { headers: { 'user-agent': 'MiroDesk', accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(4000) }); if (r2.ok) r = r2; }
      await setSetting(env, 'latest_error', r.ok ? '' : `GitHub ${r.status}${r.status === 404 || r.status === 401 ? (env.GITHUB_TOKEN ? ' – הטוקן לא תקין או בלי הרשאה למאגר' : ' – מאגר פרטי: חסר סוד GITHUB_TOKEN ב-Worker') : ''}`);
      if (r.ok) {
        const j = await r.json();
        const asset = (j.assets || []).find((a) => /_Setup\.exe$/i.test(a.name));
        const ver = String(j.tag_name || '').replace(/^v/i, '');
        if (/^\d+\.\d+\.\d+$/.test(ver)) await setSetting(env, 'latest_version', ver);
        if (asset) {
          await setSetting(env, 'latest_installer', asset.browser_download_url);
          await setSetting(env, 'latest_asset_api', asset.url);
          await setSetting(env, 'latest_sha256', String(asset.digest || '').replace(/^sha256:/i, ''));
        }
      }
      // GitHub API refused (Cloudflare's shared IPs hit the anonymous rate limit, or a token without access):
      // public repository → read the newest tag from the github.com redirect, which has no API limit
      if (!r.ok) {
        const h = await fetch(`https://github.com/${m[1]}/${m[2]}/releases/latest`, { redirect: 'manual', headers: { 'user-agent': 'MiroDesk' }, signal: AbortSignal.timeout(4000) });
        const tag = (String(h.headers.get('location') || '').match(/\/releases\/tag\/(v?\d+\.\d+\.\d+)$/) || [])[1];
        if (tag) {
          const base = `https://github.com/${m[1]}/${m[2]}/releases/download/${tag}/`;
          let sha = '';
          try { const x = await fetch(base + 'MiroDesk_Setup.exe.sha256', { headers: { 'user-agent': 'MiroDesk' }, signal: AbortSignal.timeout(4000) }); if (x.ok) sha = (await x.text()).trim().toLowerCase().slice(0, 64); } catch {}
          await setSetting(env, 'latest_version', tag.replace(/^v/i, ''));
          await setSetting(env, 'latest_installer', base + 'MiroDesk_Setup.exe');
          await setSetting(env, 'latest_asset_api', '');
          await setSetting(env, 'latest_sha256', /^[0-9a-f]{64}$/.test(sha) ? sha : '');
          await setSetting(env, 'latest_error', '');
        }
      }
    } catch {}
    const n = await getSettings(env);
    return { version: n.latest_version || '', url: n.latest_installer || n.installer_url || '', sha256: n.latest_sha256 || '' };
  }
  return { version: s.latest_version || '', url: s.latest_installer || s.installer_url || '', sha256: s.latest_sha256 || '' };
}
const verGt = (a, b) => { const x = String(a || '').split('.').map(Number), y = String(b || '').split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };

// ---------- agent API ----------
async function agentApi(req, env, path, url) {
  const M = req.method;
  const s = await cfg(env);
  if (M === 'POST' && path === '/api/agent/enroll') {
    const b = await body(req);
    const code = String(b.code || '').trim();
    const guid = String(b.guid || '').trim().toLowerCase();
    if (!/^M[a-z0-9]{19}$/.test(code) || !/^[0-9a-f-]{36}$/.test(guid)) return err('קוד התקנה לא תקין');
    const lk = 'enroll:' + ipOf(req);
    if (await lockState(env, [lk])) return err('יותר מדי ניסיונות', 429);
    const c = await first(env, 'SELECT * FROM customers WHERE enroll_code=?', code);
    if (!c) { await registerFail(env, lk, 20); return err('קוד ההתקנה לא נמצא או בוטל', 404); }
    const token = rnd(40);
    const th = hex(await sha256('agent:' + token));
    const t = now();
    const ex = await first(env, 'SELECT * FROM devices WHERE guid=?', guid);
    const label = str(String(b.label || '').trim(), 60) || null;      // name typed in the installer (Hebrew is fine)
    if (ex) await run(env, `UPDATE devices SET customer_id=?, token_hash=?, hostname=?, revoked=0, uninstalled_at=NULL, uninst_secret=COALESCE(uninst_secret,?),
      label=COALESCE(?,label), label_from_install=CASE WHEN ? IS NULL THEN label_from_install ELSE 1 END WHERE id=?`, c.id, th, str(b.hostname, 60), rnd(32), label, label, ex.id);
    else await run(env, 'INSERT INTO devices(customer_id,guid,token_hash,hostname,label,label_from_install,uninst_secret,created_at) VALUES(?,?,?,?,?,?,?,?)',
      c.id, guid, th, str(b.hostname, 60), label, label ? 1 : 0, rnd(32), t);
    return J({ ok: true, token, customer: c.name });
  }
  // authenticated agent calls
  const guid = String(req.headers.get('x-device') || '').toLowerCase();
  const auth = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const dev = guid && (await first(env, 'SELECT * FROM devices WHERE guid=?', guid));
  if (!dev || !auth || !safeEqual(hex(await sha256('agent:' + auth)), dev.token_hash)) return err('unknown device', 401);
  if (dev.revoked) return err('revoked', 403);

  if (M === 'GET' && path === '/api/agent/logo') {
    if (!s.wm_logo) return new Response('', { status: 404 });
    return new Response(unb64(s.wm_logo), { headers: { 'content-type': s.wm_logo_type || 'image/png', 'cache-control': 'private, max-age=86400' } });
  }
  if (M === 'GET' && path === '/api/agent/installer') {
    const r = await installerResponse(env, 'MiroDesk_Setup.exe');
    return r || err('installer not available', 503);
  }
  // the uninstaller / service tell the cloud that the agent is being removed (only after a valid code or console unlock)
  if (M === 'POST' && path === '/api/agent/event') {
    const b = await body(req);
    if (b.type === 'uninstall') {
      // the PC leaves the lists (like 'remove computer'); reinstalling re-enrolls it. The alert stays open for the admin.
      await run(env, 'UPDATE devices SET uninstalled_at=?, unlock_until=NULL, revoked=1 WHERE id=?', now(), dev.id);
      await run(env, `UPDATE alerts SET resolved_at=? WHERE device_id=? AND resolved_at IS NULL AND code<>'uninstalled'`, now(), dev.id);
      await setAlert(env, dev, 'uninstalled', true, 'info', `${dev.label || dev.hostname || 'מחשב'}: התוכנה הוסרה (${b.how === 'code' ? 'בקוד הסרה' : 'באישור מהקונסול'})`);
      await run(env, 'INSERT INTO audit_log(ts,user_id,ip,action,target,details) VALUES(?,?,?,?,?,?)', now(), null, ipOf(req), 'agent_uninstalled', dev.hostname, JSON.stringify({ how: str(b.how, 20) }));
    }
    return J({ ok: true });
  }
  if (M === 'POST' && path === '/api/agent/report') {
    const b = await body(req);
    const t = now();
    if (!dev.uninst_secret) { dev.uninst_secret = rnd(32); await run(env, 'UPDATE devices SET uninst_secret=? WHERE id=?', dev.uninst_secret, dev.id); }
    // name typed in the installer of an existing PC (reinstall with /NAME or the name page)
    if (b.label && String(b.label).trim()) await run(env, 'UPDATE devices SET label=?, label_from_install=1 WHERE id=?', str(String(b.label).trim(), 60), dev.id);
    // filter / lock / protection as actually applied on the PC
    if (b.policy_status && typeof b.policy_status === 'object') {
      const ps = b.policy_status;
      await run(env, 'UPDATE devices SET pol_status=? WHERE id=?', JSON.stringify({ filter: str(ps.filter, 20), lock: str(ps.lock, 20), dns: !!ps.dns, firewall: !!ps.firewall,
        protected: !!ps.protected, browsers: !!ps.browsers, error: str(ps.error, 300), ts: t }), dev.id);
    }
    // blocked sites since the last report: { domain: count }
    if (b.blocked && typeof b.blocked === 'object') {
      const day = Math.floor(t / DAY);
      const ents = Object.entries(b.blocked).filter(([d]) => /^[a-z0-9.-]{3,253}$/.test(d)).slice(0, 60);
      if (ents.length) await env.DB.batch(ents.map(([d, n]) => st(env, `INSERT INTO web_blocks(device_id,day,domain,count) VALUES(?,?,?,?)
        ON CONFLICT(device_id,day,domain) DO UPDATE SET count=count+excluded.count`, dev.id, day, d, Math.max(1, Math.min(100000, num(n) || 1)))));
    }
    const sys = b.system || {};
    const m = b.metrics || {};
    const rd = b.rd || {};
    let rdPass = dev.rd_pass;
    if (rd.password && /^[A-Za-z0-9]{8,32}$/.test(rd.password)) rdPass = await encValue(env, rd.password);
    await run(env, `UPDATE devices SET last_seen=?, hostname=?, os=?, os_build=?, logged_user=?, domain=?, manufacturer=?, model=?, serial=?, cpu=?, ram_gb=?,
      disk_total_gb=?, disk_free_gb=?, local_ip=?, public_ip=?, mac=?, agent_version=?, rd_id=COALESCE(?,rd_id), rd_version=COALESCE(?,rd_version), rd_pass=?,
      boot_ts=?, cpu_pct=?, ram_pct=? WHERE id=?`,
      t, str(sys.hostname, 60) || dev.hostname, str(sys.os, 80), str(sys.os_build, 40), str(sys.user, 80), str(sys.domain, 80), str(sys.manufacturer, 80), str(sys.model, 80),
      str(sys.serial, 60), str(sys.cpu, 120), flt(sys.ram_gb), flt(sys.disk_total_gb), flt(sys.disk_free_gb), str(sys.local_ip, 120),
      req.headers.get('cf-connecting-ip'), str(sys.mac, 40), str(b.version, 20), rd.id ? str(String(rd.id).replace(/\s/g, ''), 20) : null, str(rd.version, 20), rdPass,
      num(sys.boot_ts), flt(m.cpu), flt(m.ram), dev.id);
    if (m.cpu != null || m.ram != null) {
      await run(env, 'INSERT OR REPLACE INTO metrics(device_id,ts,cpu,ram,disk_free_gb,temp) VALUES(?,?,?,?,?,?)', dev.id, t - (t % 60), flt(m.cpu), flt(m.ram), flt(sys.disk_free_gb), flt(m.temp));
    }
    let hw = null;
    if (b.hardware && typeof b.hardware === 'object') {
      const j = JSON.stringify(b.hardware).slice(0, 200000);
      await run(env, 'INSERT INTO hw_snapshot(device_id,json,updated_at) VALUES(?,?,?) ON CONFLICT(device_id) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at', dev.id, j, t);
      hw = b.hardware;
    } else {
      const r = await first(env, 'SELECT json FROM hw_snapshot WHERE device_id=?', dev.id);
      try { hw = r ? JSON.parse(r.json) : null; } catch {}
    }
    if (hw && Array.isArray(b.volumes)) hw.volumes = b.volumes;      // volumes come with every heartbeat
    if (Array.isArray(b.software)) await saveSoftware(env, dev, b.software);
    // command results
    for (const r of Array.isArray(b.results) ? b.results.slice(0, 20) : []) {
      await run(env, 'UPDATE commands SET done_at=?, result=? WHERE id=? AND device_id=?', t, str(r.result, 500) || (r.ok ? 'ok' : 'error'), num(r.id), dev.id);
    }
    await deriveAlerts(env, { ...dev, hostname: sys.hostname || dev.hostname }, hw, b, s);
    // pending commands
    const cmds = await all(env, 'SELECT id, kind, payload FROM commands WHERE device_id=? AND delivered_at IS NULL AND expires>? AND COALESCE(not_before,0)<=? ORDER BY id LIMIT 10', dev.id, t, t);
    if (cmds.length) await run(env, `UPDATE commands SET delivered_at=? WHERE id IN (${cmds.map(() => '?').join(',')})`, t, ...cmds.map((c) => c.id));
    const snap = await first(env, 'SELECT updated_at FROM hw_snapshot WHERE device_id=?', dev.id);
    const cust = await first(env, 'SELECT * FROM customers WHERE id=?', dev.customer_id);
    const lr = await latestRelease(env);
    const lab = await first(env, 'SELECT label FROM devices WHERE id=?', dev.id);
    return J({
      label: lab?.label || '',
      policy: agentPolicy(env, dev, cust, s, url.origin),
      update: lr.version ? { version: lr.version, url: `${url.origin}/api/agent/installer`, sha256: lr.sha256, auto: s.auto_update !== '0' } : null,
      ok: true,
      poll_seconds: Math.max(60, +s.poll_seconds || 300),
      inventory_hours: Math.max(1, +s.inventory_hours || 6),
      need_inventory: !snap,
      watermark: await watermarkFor(env, dev, s, url.origin),
      rd: { server: env.RD_SERVER || s.rd_server || '', key: env.RD_KEY || s.rd_key || '' },
      commands: cmds.map((c) => ({ id: c.id, kind: c.kind, payload: c.payload ? JSON.parse(c.payload) : null })),
    });
  }
  return err('not found', 404);
}

// ---------- installer ----------
async function installerResponse(env, fname) {
  const headers = { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${fname}"`, 'cache-control': 'no-store' };
  if (env.FILES) {
    const obj = await env.FILES.get('MiroDesk_Setup.exe');
    if (obj) return new Response(obj.body, { headers });
  }
  await latestRelease(env);              // refreshes latest_installer / latest_asset_api (cached 5 minutes)
  const s = await cfg(env);
  // private GitHub repository: download the release asset through the API with the read-only GITHUB_TOKEN
  if (env.GITHUB_TOKEN && s.latest_asset_api) {
    const r = await fetch(s.latest_asset_api, { headers: { authorization: `Bearer ${env.GITHUB_TOKEN}`, accept: 'application/octet-stream', 'user-agent': 'MiroDesk' }, redirect: 'follow' });
    if (r.ok) return new Response(r.body, { headers });
  }
  const src = s.latest_installer || s.installer_url;
  if (!src) return null;
  const r = await fetch(src, { redirect: 'follow' });
  if (!r.ok) return null;
  return new Response(r.body, { headers });
}
const BRAND_ICON = (size = 42) => `<img src="/icon.svg" width="${size}" height="${size}" alt="">`;
function landingPage(c, s, origin) {
  return html(`<!doctype html><html dir="rtl" lang="he"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>התקנת MiroDesk</title><style>
body{margin:0;font-family:Heebo,Segoe UI,Arial,sans-serif;background:#F4F6FA;color:#0F1B2D}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:22px}
@font-face{font-family:OmniWM;src:url(/wm-700.ttf) format('truetype');font-weight:700}
.wm{font-family:OmniWM,Poppins,Arial,sans-serif;font-weight:700;font-size:26px;letter-spacing:-.02em;line-height:1}.wm i{font-style:normal;color:#1D6FE0}.wm b{color:#F7801A}.wm small{display:block;font-family:Heebo,Arial,sans-serif;font-weight:400;font-size:11px;color:#8a94a3;letter-spacing:0;margin-top:3px}
.card{max-width:560px;margin:40px auto;background:#fff;border-radius:16px;padding:32px;box-shadow:0 4px 24px rgba(0,0,0,.06)}
h1{font-size:22px;margin:0 0 6px}.sub{color:#6b7684;margin-bottom:24px}
a.btn{display:block;text-align:center;background:#13294B;color:#fff;text-decoration:none;padding:16px;border-radius:10px;font-size:18px;font-weight:600}
ol{line-height:2;padding-right:20px}.note{background:#FFF8E6;border-radius:10px;padding:12px 16px;font-size:14px;color:#334}
</style><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Heebo:wght@400;700;800&display=swap"></head><body><div class="card">
<div class="brand" dir="ltr">${BRAND_ICON(42)}<span class="wm"><i>Miro</i><b>Desk</b><small>by Mirotech Solutions</small></span></div>
<h1>תוכנת תמיכה וניהול מחשבים</h1>
<div class="sub">עבור: <b>${esc(c.name)}</b> · מאת: ${esc(s.wm_company || 'Mirotech Solutions')}</div>
<a class="btn" href="${origin}/dl/${c.enroll_code}">הורדת התוכנה</a>
<ol><li>לוחצים על "הורדת התוכנה"</li><li>פותחים את הקובץ שירד ולוחצים "אישור" עד הסוף</li>
<li>אייקון קטן יופיע ליד השעון – נקודה ירוקה = מחובר</li></ol>
<div class="note">התוכנה מדווחת על מצב המחשב (חומרה, תוכנות, מקום פנוי) ומאפשרת לטכנאי להתחבר לתמיכה מרחוק. היא לא קוראת מסמכים, מיילים או קבצים אישיים.</div>
<p style="font-size:13px;color:#8a94a3;margin-top:20px">אם הקובץ שירד שונה שמו, יש להזין בהתקנה את הקוד: <b dir="ltr">${c.enroll_code}</b></p>
</div></body></html>`);
}

// ---------- static ----------
const STATIC = /*__STATIC__*/ {};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; connect-src 'self'; " +
  "font-src 'self' https://fonts.gstatic.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
function withSecurityHeaders(res) {
  const r = new Response(res.body, res);
  const h = r.headers;
  h.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('X-Frame-Options', 'DENY');
  h.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  h.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  if ((h.get('content-type') || '').includes('text/html')) h.set('Content-Security-Policy', CSP);
  return r;
}

export default {
  async fetch(req, env, ctx) {
    let res;
    try { res = await handle(req, env, ctx); } catch (e) { console.error(e); res = err('שגיאת שרת', 500); }
    return withSecurityHeaders(res);
  },
  async scheduled(event, env, ctx) { ctx.waitUntil(cron(env)); },
};

async function cron(env) {
  const t = now();
  const s = await cfg(env);
  await run(env, 'DELETE FROM sessions WHERE expires < ?', t);
  try { await latestRelease(env); } catch {}   // keep the newest agent version fresh even with no visitors
  await run(env, 'DELETE FROM login_attempts WHERE first_ts < ? AND (locked_until IS NULL OR locked_until < ?)', t - DAY, t);
  await run(env, 'DELETE FROM audit_log WHERE ts < ?', t - 365 * DAY);
  await run(env, 'DELETE FROM metrics WHERE ts < ?', t - (+s.metrics_days || 30) * DAY);
  await run(env, 'DELETE FROM commands WHERE created_at < ?', t - 30 * DAY);
  await run(env, 'DELETE FROM software_log WHERE ts < ?', t - 365 * DAY);
  await run(env, 'DELETE FROM web_blocks WHERE day < ?', Math.floor(t / DAY) - 30);
  // devices silent for 30 minutes+
  const silent = await all(env, `SELECT * FROM devices d WHERE revoked=0 AND last_seen IS NOT NULL AND last_seen < ?
    AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.device_id=d.id AND a.code='offline' AND a.resolved_at IS NULL)`, t - 1800);
  for (const d of silent) await setAlert(env, d, 'offline', true, 'warning', `${d.label || d.hostname || 'מחשב'} לא מדווח מאז ${new Date(d.last_seen * 1000).toLocaleString('he-IL', { timeZone: 'Asia/Jerusalem' })}`);
}

async function body(req) { try { return await req.json(); } catch { return {}; } }
function setupPage(req, env, url) { return setupImpl(req, env, url); }
async function setupImpl(req, env, url) {
  if (!env.SETUP_KEY) return html('<p dir="rtl">יש להגדיר משתנה SETUP_KEY ב-Worker</p>', 403);
  if (await first(env, `SELECT id FROM users WHERE role='admin' LIMIT 1`)) return html('<p dir="rtl" style="font-family:Arial">מנהל כבר הוגדר. <a href="/">כניסה</a></p>', 403);
  if (req.method === 'POST') {
    const f = await req.formData();
    const ip = ipOf(req);
    if (await lockState(env, ['s:' + ip])) return html('<p dir="rtl">יותר מדי ניסיונות. נסה שוב בעוד 15 דקות.</p>', 429);
    if (!safeEqual(f.get('key'), env.SETUP_KEY)) { await registerFail(env, 's:' + ip, 5); return html('<p dir="rtl">מפתח שגוי</p>', 403); }
    const email = String(f.get('email') || '').trim().toLowerCase();
    const pass = String(f.get('password') || '');
    if (!validEmail(email) || pass.length < 8) return html('<p dir="rtl">מייל לא תקין או סיסמה קצרה מ-8 תווים</p>', 400);
    const { hash, salt } = await hashPass(pass);
    await run(env, `INSERT INTO users(email,name,pass_hash,pass_salt,role,created_at) VALUES(?,?,?,?,'admin',?)`, email, f.get('name'), hash, salt, now());
    return Response.redirect(url.origin + '/#/login', 302);
  }
  return html(`<!doctype html><html dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>הקמת MiroDesk</title>
<style>body{font-family:Heebo,Arial,sans-serif;background:#F4F6FA;margin:0}form{max-width:380px;margin:8vh auto;background:#fff;padding:28px;border-radius:16px}
input{width:100%;padding:10px;margin:6px 0 14px;border:1px solid #D3DBE7;border-radius:10px;box-sizing:border-box}button{width:100%;padding:12px;background:#13294B;color:#fff;border:0;border-radius:10px;font-weight:700}</style></head>
<body><form method="post"><h2>הקמת מנהל ראשי</h2><label>SETUP_KEY</label><input name="key" type="password" required><label>שם</label><input name="name">
<label>מייל</label><input name="email" type="email" required><label>סיסמה (8+ תווים)</label><input name="password" type="password" required minlength="8"><button>יצירה</button></form></body></html>`);
}

// ---------- router ----------
async function handle(req, env, ctx) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const M = req.method;
  const origin = url.origin;
  let m;

  if (M === 'GET' && STATIC[path === '/' ? '/index.html' : path]) {
    const f = STATIC[path === '/' ? '/index.html' : path];
    return new Response(f.b64 ? unb64(f.body) : f.body, { headers: { 'content-type': f.type, 'cache-control': path === '/' ? 'no-cache' : 'public, max-age=300' } });
  }
  if (!env.DB) return path.startsWith('/api/') ? err('חסר חיבור D1 בשם DB ב-Worker', 500) : html('<p dir="rtl" style="font-family:Arial">חסר חיבור למסד הנתונים: Settings ← Bindings ← D1, שם המשתנה DB, המסד mirodesk-db.</p>', 500);
  if (path === '/setup') return setupPage(req, env, url);

  // installer landing + download (code in the file name, like OmniPrint)
  if (M === 'GET' && (m = path.match(/^\/(i|dl)\/(M[a-z0-9]{19})$/))) {
    const c = await first(env, 'SELECT * FROM customers WHERE enroll_code=?', m[2]);
    if (!c) return html('<h2 dir="rtl" style="font-family:Arial">הקישור לא תקין או בוטל</h2>', 404);
    const s = await cfg(env);
    if (m[1] === 'i') return landingPage(c, s, origin);
    const r = await installerResponse(env, `MiroDesk_Setup_${c.enroll_code}.exe`);
    return r || html('<h2 dir="rtl" style="font-family:Arial">קובץ ההתקנה עדיין לא זמין. נסו שוב מאוחר יותר.</h2>', 503);
  }
  if (path === '/api/agent/ping') return J({ ok: true, service: 'mirodesk', time: now() });
  if (path.startsWith('/api/agent/')) return agentApi(req, env, path, url);
  if (!path.startsWith('/api/')) return STATIC['/index.html'] ? new Response(STATIC['/index.html'].body, { headers: { 'content-type': 'text/html; charset=utf-8' } }) : err('not found', 404);

  // ----- auth -----
  if (M === 'POST' && path === '/api/auth/login') {
    const b = await body(req);
    const email = String(b.email || '').trim().toLowerCase();
    const ip = ipOf(req);
    const locked = await lockState(env, ['e:' + email, 'i:' + ip]);
    if (locked) return err(`יותר מדי ניסיונות כניסה כושלים. נסה שוב בעוד ${locked} דקות.`, 429);
    const u = await first(env, 'SELECT * FROM users WHERE email=? AND active=1', email);
    const { hash } = await hashPass(String(b.password || ''), u?.pass_salt || 'nouser-salt');
    if (!u || !u.pass_hash || !safeEqual(hash, u.pass_hash)) {
      await registerFail(env, 'e:' + email, LOCK_FAILS_EMAIL);
      await registerFail(env, 'i:' + ip, LOCK_FAILS_IP);
      await audit(env, req, u || null, 'login_failed', email);
      return err('מייל או סיסמה שגויים', 401);
    }
    await clearFails(env, 'e:' + email);
    if (u.totp_enabled) return J({ ok: true, need_2fa: true }, 200, { 'set-cookie': await newSession(env, u.id, ip, true) });
    await audit(env, req, u, 'login');
    return J({ ok: true }, 200, { 'set-cookie': await newSession(env, u.id, ip) });
  }
  if (M === 'POST' && path === '/api/auth/2fa') {
    const sid = cookie(req, 'sid');
    const sess = sid && (await first(env, 'SELECT * FROM sessions WHERE token=? AND pending=1 AND expires>?', sid, now()));
    if (!sess) return err('פג תוקף הכניסה – התחבר מחדש', 401);
    const u = await first(env, 'SELECT * FROM users WHERE id=? AND active=1', sess.user_id);
    if (await lockState(env, ['e:' + u.email])) return err('יותר מדי ניסיונות. נסה שוב מאוחר יותר.', 429);
    const b = await body(req);
    const ctr = await totpCheck(u.totp_secret, b.code, u.totp_last);
    let ok = !!ctr;
    if (ctr) await run(env, 'UPDATE users SET totp_last=? WHERE id=?', ctr, u.id);
    else if (await useRecoveryCode(env, u, b.code)) ok = true;
    if (!ok) { await registerFail(env, 'e:' + u.email, LOCK_FAILS_EMAIL); return err('הקוד שגוי', 401); }
    await run(env, 'DELETE FROM sessions WHERE token=?', sid);
    await audit(env, req, u, 'login', null, '2FA');
    return J({ ok: true }, 200, { 'set-cookie': await newSession(env, u.id, ipOf(req)) });
  }
  if (M === 'POST' && path === '/api/auth/logout') {
    const sid = cookie(req, 'sid');
    if (sid) await run(env, 'DELETE FROM sessions WHERE token=?', sid);
    return J({ ok: true }, 200, { 'set-cookie': 'sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax' });
  }

  const user = await getUser(req, env);
  if (!user) return err('נדרשת התחברות', 401);
  const isAdmin = user.role === 'admin';
  const adminOnly = () => (isAdmin ? null : err('אין הרשאה', 403));

  if (M === 'GET' && path === '/api/me') {
    const s = await cfg(env);
    return J({ user: { id: user.id, email: user.email, name: user.name, role: user.role, totp: !!user.totp_enabled },
      brand: { company: s.wm_company, phone: s.wm_phone, has_logo: !!s.wm_logo, logo_ver: +(s.wm_logo_ver || 0) } });
  }
  if (M === 'POST' && path === '/api/me/password') {
    const b = await body(req);
    const { hash } = await hashPass(String(b.current || ''), user.pass_salt);
    if (!safeEqual(hash, user.pass_hash)) return err('הסיסמה הנוכחית שגויה');
    if (String(b.password || '').length < 8) return err('הסיסמה חייבת להכיל לפחות 8 תווים');
    const h = await hashPass(b.password);
    await run(env, 'UPDATE users SET pass_hash=?, pass_salt=? WHERE id=?', h.hash, h.salt, user.id);
    await audit(env, req, user, 'password_changed');
    return J({ ok: true });
  }
  if (M === 'POST' && path === '/api/me/2fa/setup') {
    const secret = b32enc(crypto.getRandomValues(new Uint8Array(20)));
    await run(env, 'UPDATE users SET totp_secret=?, totp_enabled=0 WHERE id=?', secret, user.id);
    return J({ secret, uri: `otpauth://totp/MiroDesk:${encodeURIComponent(user.email)}?secret=${secret}&issuer=MiroDesk` });
  }
  if (M === 'POST' && path === '/api/me/2fa/enable') {
    const b = await body(req);
    const ctr = await totpCheck(user.totp_secret, b.code, 0);
    if (!ctr) return err('הקוד שגוי');
    const { codes, hashes } = await makeRecoveryCodes();
    await run(env, 'UPDATE users SET totp_enabled=1, totp_last=?, recovery=? WHERE id=?', ctr, JSON.stringify(hashes), user.id);
    await audit(env, req, user, '2fa_enabled');
    return J({ ok: true, codes });
  }

  // ----- branding / settings -----
  if (path === '/api/settings') {
    if (M === 'GET') {
      const s = await cfg(env);
      return J({ settings: { wm_company: s.wm_company, wm_phone: s.wm_phone, poll_seconds: s.poll_seconds, inventory_hours: s.inventory_hours,
        disk_warn_pct: s.disk_warn_pct, disk_crit_pct: s.disk_crit_pct, rd_server: env.RD_SERVER || s.rd_server || '', rd_key: env.RD_KEY || s.rd_key || '',
        rd_locked: !!env.RD_SERVER, installer_url: s.installer_url || '', has_logo: !!s.wm_logo, logo_ver: +(s.wm_logo_ver || 0), auto_update: s.auto_update !== '0' },
        update: await (async () => { const lr = await latestRelease(env); const vs = await all(env, 'SELECT agent_version AS v, COUNT(*) AS n FROM devices WHERE revoked=0 AND agent_version IS NOT NULL GROUP BY 1');
          return { latest: lr.version, error: (await getSettings(env)).latest_error || '', outdated: lr.version ? vs.filter((x) => verGt(lr.version, x.v)).reduce((a, x) => a + x.n, 0) : 0, versions: vs }; })() });
    }
    if (M === 'POST') {
      const no = adminOnly(); if (no) return no;
      const b = await body(req);
      for (const k of ['wm_company', 'wm_phone', 'poll_seconds', 'inventory_hours', 'disk_warn_pct', 'disk_crit_pct', 'rd_server', 'rd_key', 'installer_url']) {
        if (b[k] !== undefined) await setSetting(env, k, String(b[k]).trim().slice(0, 300));
      }
      if (b.auto_update !== undefined) await setSetting(env, 'auto_update', bool(b.auto_update, true) ? '1' : '0');
      if (b.installer_url !== undefined) await setSetting(env, 'latest_checked', '0');
      await audit(env, req, user, 'settings_saved');
      return J({ ok: true });
    }
  }
  if (M === 'POST' && path === '/api/settings/update-all') {
    const no = adminOnly(); if (no) return no;
    const lr = await latestRelease(env);
    if (!lr.version) return err('לא נמצאה גרסה חדשה. בדקו את "קישור לקובץ ההתקנה" (GitHub Releases).');
    const t = now();
    const devs = (await all(env, 'SELECT id, agent_version FROM devices WHERE revoked=0')).filter((d) => verGt(lr.version, d.agent_version));
    for (const d of devs) {
      await setSetting(env, 'latest_checked', '0');   // a version released minutes ago must be seen now, not after the cache
      await run(env, `DELETE FROM commands WHERE device_id=? AND kind='update' AND delivered_at IS NULL`, d.id);
      await run(env, 'INSERT INTO commands(device_id,kind,created_by,created_at,expires) VALUES(?,?,?,?,?)', d.id, 'update', user.id, t, t + 3 * DAY);
    }
    await audit(env, req, user, 'update_all', lr.version, { devices: devs.length });
    return J({ ok: true, count: devs.length, version: lr.version });
  }
  if (path === '/api/settings/logo') {
    if (M === 'GET') {
      const s = await cfg(env);
      if (!s.wm_logo) return new Response('', { status: 404 });
      return new Response(unb64(s.wm_logo), { headers: { 'content-type': s.wm_logo_type || 'image/png', 'cache-control': 'private, max-age=86400' } });
    }
    const no = adminOnly(); if (no) return no;
    if (M === 'DELETE') { await run(env, `DELETE FROM settings WHERE key IN ('wm_logo','wm_logo_type')`); return J({ ok: true }); }
    if (M === 'POST') {
      const b = await body(req);
      const mm = String(b.data || '').match(/^data:(image\/(png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
      if (!mm) return err('יש להעלות קובץ PNG, JPG או WEBP');
      if (mm[3].length > 400000) return err('הקובץ גדול מדי (עד 300KB)');
      const s = await cfg(env);
      await setSetting(env, 'wm_logo', mm[3]);
      await setSetting(env, 'wm_logo_type', mm[1]);
      await setSetting(env, 'wm_logo_ver', String((+(s.wm_logo_ver || 0)) + 1));
      return J({ ok: true });
    }
  }

  // ----- dashboard -----
  if (M === 'GET' && path === '/api/dashboard') {
    const t = now();
    const k = await first(env, `SELECT (SELECT COUNT(*) FROM customers) AS customers, (SELECT COUNT(*) FROM devices WHERE revoked=0) AS devices,
      (SELECT COUNT(*) FROM devices WHERE revoked=0 AND last_seen>?) AS online, (SELECT COUNT(*) FROM alerts WHERE resolved_at IS NULL) AS alerts,
      (SELECT COUNT(*) FROM alerts WHERE resolved_at IS NULL AND severity='critical') AS critical`, t - ONLINE_SEC);
    const alerts = await all(env, `SELECT a.*, c.name AS customer, d.hostname, d.label FROM alerts a JOIN customers c ON c.id=a.customer_id JOIN devices d ON d.id=a.device_id
      WHERE a.resolved_at IS NULL ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.started_at DESC LIMIT 12`);
    const os = await all(env, `SELECT COALESCE(os,'לא ידוע') AS os, COUNT(*) AS n FROM devices WHERE revoked=0 GROUP BY 1 ORDER BY 2 DESC LIMIT 6`);
    const top = await all(env, `SELECT c.id, c.name, COUNT(d.id) AS n FROM customers c LEFT JOIN devices d ON d.customer_id=c.id AND d.revoked=0 GROUP BY c.id ORDER BY n DESC LIMIT 6`);
    return J({ kpi: k, alerts, os, top });
  }

  // ----- customers -----
  if (path === '/api/customers' && M === 'GET') {
    const list = await all(env, `SELECT c.*, COUNT(d.id) AS devices, SUM(CASE WHEN d.last_seen>? THEN 1 ELSE 0 END) AS online,
      (SELECT COUNT(*) FROM alerts a WHERE a.customer_id=c.id AND a.resolved_at IS NULL) AS alerts
      FROM customers c LEFT JOIN devices d ON d.customer_id=c.id AND d.revoked=0 GROUP BY c.id ORDER BY c.name`, now() - ONLINE_SEC);
    return J({ customers: list });
  }
  const custFields = (b) => [str(b.name, 120), str(b.contact, 120), str(b.phone, 40), str(b.email, 120), str(b.address, 200), str(b.notes, 1000),
    b.wm_enabled === false || b.wm_enabled === 0 ? 0 : 1, str(b.wm_text, 80), ['br', 'bl', 'tr', 'tl'].includes(b.wm_position) ? b.wm_position : 'br',
    Math.min(90, Math.max(10, num(b.wm_opacity) || 35))];
  if (path === '/api/customers' && M === 'POST') {
    const b = await body(req);
    if (!String(b.name || '').trim()) return err('יש להזין שם לקוח');
    const r = await run(env, `INSERT INTO customers(name,contact,phone,email,address,notes,wm_enabled,wm_text,wm_position,wm_opacity,enroll_code,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
      ...custFields(b), enrollCode(), now());
    await audit(env, req, user, 'customer_created', b.name);
    return J({ ok: true, id: r.meta.last_row_id });
  }
  if ((m = path.match(/^\/api\/customers\/(\d+)$/))) {
    const c = await first(env, 'SELECT * FROM customers WHERE id=?', +m[1]);
    if (!c) return err('הלקוח לא נמצא', 404);
    if (M === 'GET') {
      const devices = await all(env, 'SELECT * FROM devices WHERE customer_id=? AND revoked=0 ORDER BY COALESCE(label,hostname)', c.id);
      const alerts = await all(env, `SELECT a.*, d.hostname, d.label FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.customer_id=? AND a.resolved_at IS NULL ORDER BY a.started_at DESC`, c.id);
      return J({ customer: { ...c, install_url: `${origin}/i/${c.enroll_code}`, policy: customerPolicy(c) }, devices: devices.map(pubDevice), alerts, cats: CAT_KEYS });
    }
    if (M === 'PUT') {
      const b = await body(req);
      await run(env, `UPDATE customers SET name=?,contact=?,phone=?,email=?,address=?,notes=?,wm_enabled=?,wm_text=?,wm_position=?,wm_opacity=? WHERE id=?`, ...custFields({ ...c, ...b }), c.id);
      await audit(env, req, user, 'customer_updated', c.name);
      return J({ ok: true });
    }
    if (M === 'DELETE') {
      const no = adminOnly(); if (no) return no;
      const n = await first(env, 'SELECT COUNT(*) AS n FROM devices WHERE customer_id=? AND revoked=0', c.id);
      if (n.n) return err('יש להסיר קודם את המחשבים של הלקוח');
      await run(env, 'DELETE FROM customers WHERE id=?', c.id);
      await audit(env, req, user, 'customer_deleted', c.name);
      return J({ ok: true });
    }
  }
  if (M === 'POST' && (m = path.match(/^\/api\/customers\/(\d+)\/new-code$/))) {
    const no = adminOnly(); if (no) return no;
    await run(env, 'UPDATE customers SET enroll_code=? WHERE id=?', enrollCode(), +m[1]);
    await audit(env, req, user, 'install_link_reset', m[1]);
    return J({ ok: true });
  }

  if (M === 'PUT' && (m = path.match(/^\/api\/customers\/(\d+)\/policy$/))) {
    const c = await first(env, 'SELECT * FROM customers WHERE id=?', +m[1]);
    if (!c) return err('הלקוח לא נמצא', 404);
    const b = await body(req);
    const p = normPolicy({ ...customerPolicy(c), ...b });
    if (!p.protect && !isAdmin) return err('רק מנהל יכול לבטל הגנה מהסרה', 403);
    await run(env, 'UPDATE customers SET pol_filter=?, pol_safesearch=?, pol_cats=?, pol_block=?, pol_allow=?, pol_lock=?, pol_protect=? WHERE id=?',
      p.filter, p.safesearch ? 1 : 0, p.cats.join(','), p.block.join('\n'), p.allow.join('\n'), p.lock, p.protect ? 1 : 0, c.id);
    await audit(env, req, user, 'policy_customer', c.name, { filter: p.filter, lock: p.lock, protect: p.protect, cats: p.cats, block: p.block.length, allow: p.allow.length });
    return J({ ok: true, policy: p });
  }

  // ----- devices -----
  if (path === '/api/devices' && M === 'GET') {
    const q = `%${(url.searchParams.get('q') || '').trim()}%`;
    const list = await all(env, `SELECT d.*, c.name AS customer, (SELECT COUNT(*) FROM alerts a WHERE a.device_id=d.id AND a.resolved_at IS NULL) AS alerts
      FROM devices d JOIN customers c ON c.id=d.customer_id WHERE d.revoked=0 AND (? = '%%' OR d.hostname LIKE ? OR d.label LIKE ? OR c.name LIKE ? OR d.logged_user LIKE ? OR d.rd_id LIKE ? OR d.serial LIKE ?)
      ORDER BY c.name, COALESCE(d.label, d.hostname) LIMIT 2000`, q, q, q, q, q, q, q);
    return J({ devices: list.map(pubDevice) });
  }
  if ((m = path.match(/^\/api\/devices\/(\d+)$/))) {
    const d = await first(env, 'SELECT d.*, c.name AS customer FROM devices d JOIN customers c ON c.id=d.customer_id WHERE d.id=?', +m[1]);
    if (!d) return err('המחשב לא נמצא', 404);
    if (M === 'GET') {
      const hw = await first(env, 'SELECT json, updated_at FROM hw_snapshot WHERE device_id=?', d.id);
      const software = await all(env, 'SELECT name, version, publisher, installed_on, first_seen FROM software WHERE device_id=? ORDER BY name COLLATE NOCASE', d.id);
      const swlog = await all(env, 'SELECT * FROM software_log WHERE device_id=? ORDER BY ts DESC LIMIT 100', d.id);
      const metrics = await all(env, 'SELECT ts, cpu, ram, disk_free_gb, temp FROM metrics WHERE device_id=? AND ts>? ORDER BY ts', d.id, now() - DAY);
      const alerts = await all(env, 'SELECT * FROM alerts WHERE device_id=? ORDER BY resolved_at IS NOT NULL, started_at DESC LIMIT 50', d.id);
      const sessions = await all(env, 'SELECT r.*, u.name, u.email FROM remote_sessions r JOIN users u ON u.id=r.user_id WHERE r.device_id=? ORDER BY r.started_at DESC LIMIT 20', d.id);
      let hardware = null;
      try { hardware = hw ? JSON.parse(hw.json) : null; } catch {}
      const c = await first(env, 'SELECT * FROM customers WHERE id=?', d.customer_id);
      const blocks = await all(env, 'SELECT domain, SUM(count) AS n, MAX(day) AS last_day FROM web_blocks WHERE device_id=? AND day>=? GROUP BY domain ORDER BY n DESC LIMIT 100', d.id, Math.floor(now() / DAY) - 7);
      const s = await cfg(env);
      return J({ device: pubDevice(d), hardware, hw_updated: hw?.updated_at || null, software, swlog, metrics, alerts, sessions,
        policy: devicePolicy(d, c), customer_policy: customerPolicy(c), blocks, cats: CAT_KEYS, latest_version: s.latest_version || '' });
    }
    if (M === 'PUT') {
      const b = await body(req);
      await run(env, 'UPDATE devices SET label=?, notes=?, tags=? WHERE id=?', str(b.label ?? d.label, 60) || null, str(b.notes ?? d.notes, 1000), str(b.tags ?? d.tags, 200), d.id);
      return J({ ok: true });
    }
    if (M === 'DELETE') {
      const no = adminOnly(); if (no) return no;
      await run(env, 'UPDATE devices SET revoked=1 WHERE id=?', d.id);
      await run(env, 'UPDATE alerts SET resolved_at=? WHERE device_id=? AND resolved_at IS NULL', now(), d.id);
      await audit(env, req, user, 'device_removed', d.hostname);
      return J({ ok: true });
    }
  }
  if (M === 'PUT' && (m = path.match(/^\/api\/devices\/(\d+)\/policy$/))) {
    const d = await first(env, 'SELECT * FROM devices WHERE id=? AND revoked=0', +m[1]);
    if (!d) return err('המחשב לא נמצא', 404);
    const b = await body(req);
    let o = null;
    if (!b.inherit) {
      // keep only the keys that were sent, normalised; merged over any earlier override
      const n = normPolicy({ ...devicePolicy(d, await first(env, 'SELECT * FROM customers WHERE id=?', d.customer_id)), ...(b.policy || {}) });
      o = { ...(deviceOverride(d) || {}) };
      for (const k of Object.keys(b.policy || {})) if (k in n) o[k] = n[k];
      if (o.protect === false && !isAdmin) return err('רק מנהל יכול לבטל הגנה מהסרה', 403);
    }
    await run(env, 'UPDATE devices SET policy=? WHERE id=?', o ? JSON.stringify(o) : null, d.id);
    await audit(env, req, user, 'policy_device', d.label || d.hostname, o || { inherit: true });
    return J({ ok: true });
  }
  if (M === 'POST' && (m = path.match(/^\/api\/devices\/(\d+)\/(update|unlock|uninstall-code)$/))) {
    const d = await first(env, 'SELECT * FROM devices WHERE id=? AND revoked=0', +m[1]);
    if (!d) return err('המחשב לא נמצא', 404);
    const t = now();
    if (m[2] === 'update') {
      await setSetting(env, 'latest_checked', '0');   // a version released minutes ago must be seen now, not after the cache
      await run(env, `DELETE FROM commands WHERE device_id=? AND kind='update' AND delivered_at IS NULL`, d.id);
      await run(env, 'INSERT INTO commands(device_id,kind,created_by,created_at,expires) VALUES(?,?,?,?,?)', d.id, 'update', user.id, t, t + DAY);
      return J({ ok: true });
    }
    const no = adminOnly(); if (no) return no;
    if (m[2] === 'unlock') {
      const b = await body(req);
      const min = Math.min(24 * 60, Math.max(0, num(b.minutes) ?? 60));
      await run(env, 'UPDATE devices SET unlock_until=? WHERE id=?', min ? t + min * 60 : null, d.id);
      await audit(env, req, user, min ? 'uninstall_unlocked' : 'uninstall_relocked', d.label || d.hostname, { minutes: min });
      return J({ ok: true, until: min ? t + min * 60 : null });
    }
    if (!d.uninst_secret) return err('המחשב עוד לא קיבל את הגדרות ההגנה. נסו שוב אחרי הדיווח הבא.');
    const win = Math.floor(t / 600);
    await audit(env, req, user, 'uninstall_code', d.label || d.hostname);
    return J({ ok: true, code: await uninstallCode(d.uninst_secret, win), valid_until: (win + 2) * 600 });
  }
  if (M === 'POST' && (m = path.match(/^\/api\/devices\/(\d+)\/(remote|refresh|rotate|message)$/))) {
    const d = await first(env, 'SELECT * FROM devices WHERE id=? AND revoked=0', +m[1]);
    if (!d) return err('המחשב לא נמצא', 404);
    const t = now();
    const cmd = (kind, payload = null, ttl = DAY, delay = 0) => run(env, 'INSERT INTO commands(device_id,kind,payload,created_by,created_at,expires,not_before) VALUES(?,?,?,?,?,?,?)', d.id, kind, payload && JSON.stringify(payload), user.id, t, t + ttl, t + delay);
    if (m[2] === 'remote') {
      if (!d.rd_id) return err('רכיב השליטה מרחוק עדיין לא דיווח מזהה במחשב הזה');
      const pass = d.rd_pass ? await decValue(env, d.rd_pass) : '';
      await run(env, 'INSERT INTO remote_sessions(device_id,user_id,started_at,ip) VALUES(?,?,?,?)', d.id, user.id, t, ipOf(req));
      await audit(env, req, user, 'remote_control', d.hostname, { rd_id: d.rd_id });
      // rotate the permanent password 10 minutes after the last connect click, so every session uses a fresh one
      await run(env, `DELETE FROM commands WHERE device_id=? AND kind='rd_rotate' AND delivered_at IS NULL`, d.id);
      await cmd('rd_rotate', null, DAY, 600);
      const s = await cfg(env);
      const qs = pass ? `?password=${encodeURIComponent(pass)}` : '';
      return J({ ok: true, rd_id: d.rd_id, password: pass, online: online(d), uri: `mirodesk://connection/new/${d.rd_id}${qs}`,
        uri_rustdesk: `rustdesk://connection/new/${d.rd_id}${qs}`, server: env.RD_SERVER || s.rd_server || '', key: env.RD_KEY || s.rd_key || '' });
    }
    if (m[2] === 'refresh') { await cmd('inventory'); return J({ ok: true }); }
    if (m[2] === 'rotate') { await cmd('rd_rotate'); return J({ ok: true }); }
    if (m[2] === 'message') {
      const b = await body(req);
      if (!String(b.text || '').trim()) return err('יש להזין הודעה');
      await cmd('message', { text: str(b.text, 400) }, 2 * 3600);
      await audit(env, req, user, 'message_sent', d.hostname);
      return J({ ok: true });
    }
  }

  // ----- alerts -----
  if (path === '/api/alerts' && M === 'GET') {
    const resolved = url.searchParams.get('resolved') === '1';
    const list = await all(env, `SELECT a.*, c.name AS customer, d.hostname, d.label FROM alerts a JOIN customers c ON c.id=a.customer_id JOIN devices d ON d.id=a.device_id
      WHERE ${resolved ? 'a.resolved_at IS NOT NULL' : 'a.resolved_at IS NULL'} ORDER BY ${resolved ? 'a.resolved_at' : 'a.started_at'} DESC LIMIT 500`);
    return J({ alerts: list });
  }
  if (M === 'POST' && (m = path.match(/^\/api\/alerts\/(\d+)\/close$/))) {
    await run(env, 'UPDATE alerts SET resolved_at=? WHERE id=? AND resolved_at IS NULL', now(), +m[1]);
    return J({ ok: true });
  }

  // ----- software search across the fleet -----
  if (M === 'GET' && path === '/api/software') {
    const q = (url.searchParams.get('q') || '').trim();
    if (q.length < 2) return J({ rows: [] });
    const rows = await all(env, `SELECT s.name, s.version, d.id AS device_id, d.hostname, d.label, c.name AS customer FROM software s JOIN devices d ON d.id=s.device_id AND d.revoked=0
      JOIN customers c ON c.id=d.customer_id WHERE s.name LIKE ? ORDER BY s.name, c.name LIMIT 500`, `%${q}%`);
    return J({ rows });
  }

  // ----- team & audit (admin) -----
  if (path === '/api/users') {
    const no = adminOnly(); if (no) return no;
    if (M === 'GET') return J({ users: await all(env, 'SELECT id,email,name,role,active,totp_enabled,last_login,created_at FROM users ORDER BY id') });
    if (M === 'POST') {
      const b = await body(req);
      const email = String(b.email || '').trim().toLowerCase();
      if (!validEmail(email)) return err('כתובת מייל לא תקינה');
      if (String(b.password || '').length < 8) return err('הסיסמה חייבת להכיל לפחות 8 תווים');
      if (await first(env, 'SELECT id FROM users WHERE email=?', email)) return err('המייל כבר קיים');
      const h = await hashPass(b.password);
      await run(env, 'INSERT INTO users(email,name,pass_hash,pass_salt,role,created_at) VALUES(?,?,?,?,?,?)', email, str(b.name, 80), h.hash, h.salt, b.role === 'admin' ? 'admin' : 'tech', now());
      await audit(env, req, user, 'user_created', email);
      return J({ ok: true });
    }
  }
  if ((m = path.match(/^\/api\/users\/(\d+)$/)) && M === 'PUT') {
    const no = adminOnly(); if (no) return no;
    const b = await body(req);
    if (+m[1] === user.id && b.active === false) return err('אי אפשר להשבית את עצמך');
    await run(env, 'UPDATE users SET active=? WHERE id=?', b.active === false ? 0 : 1, +m[1]);
    if (b.active === false) await run(env, 'DELETE FROM sessions WHERE user_id=?', +m[1]);
    return J({ ok: true });
  }
  if (M === 'GET' && path === '/api/audit') {
    const no = adminOnly(); if (no) return no;
    return J({ rows: await all(env, 'SELECT a.*, u.name, u.email FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.ts DESC LIMIT 300') });
  }
  return err('not found', 404);
}
