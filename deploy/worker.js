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
const DEFAULTS = { poll_seconds: '300', inventory_hours: '6', wm_company: 'Mirotech Solutions', wm_phone: '', disk_warn_pct: '10', disk_crit_pct: '3', metrics_days: '30',
  ext_id: 'gmojihdklkpmnfohjcelpchocdjcibdd',   // Mirotech SafeView in the Chrome Web Store (approved 2026-12)
  ext_ff: '' };                                 // SafeView on addons.mozilla.org, e.g. safeview@mirotech.solutions, once Mozilla approves it
const FF_ID = /^([A-Za-z0-9._+-]+@[A-Za-z0-9.-]+|\{[0-9A-Fa-f-]{36}\})$/;
async function cfg(env) { return { ...DEFAULTS, ...(await getSettings(env)) }; }
// computer health 0–100 (gauge in the console): disk space, memory, CPU, disk SMART, antivirus, pending reboot, uptime
function healthOf(d) {
  const codes = String(d.alert_codes || '').split(',').filter(Boolean);
  const r = [];
  const minus = (n, why) => r.push({ n, why });
  if (d.disk_total_gb) {
    const pct = (d.disk_free_gb / d.disk_total_gb) * 100;
    if (pct < 3) minus(40, `דיסק כמעט מלא (${Math.round(pct)}% פנוי)`); else if (pct < 10) minus(20, `מעט מקום בדיסק (${Math.round(pct)}% פנוי)`); else if (pct < 20) minus(8, `מקום בדיסק מתמעט (${Math.round(pct)}% פנוי)`);
  }
  if (codes.includes('ransomware')) minus(60, 'זוהתה פעילות כופרה – המחשב מבודד');
  if (codes.includes('smart_fail')) minus(40, 'הדיסק מדווח על תקלה (SMART)');
  if (codes.includes('av_off')) minus(30, 'האנטי-וירוס כבוי');
  if (d.ram_pct >= 95) minus(15, `זיכרון מלא (${Math.round(d.ram_pct)}%)`); else if (d.ram_pct >= 85) minus(8, `זיכרון עמוס (${Math.round(d.ram_pct)}%)`);
  if (d.cpu_pct >= 90) minus(10, `מעבד עמוס (${Math.round(d.cpu_pct)}%)`);
  if (codes.includes('reboot')) minus(8, 'ממתין להפעלה מחדש אחרי עדכונים');
  if (d.boot_ts && now() - d.boot_ts > 30 * DAY) minus(5, `לא הופעל מחדש ${Math.floor((now() - d.boot_ts) / DAY)} ימים`);
  if (d.ram_gb && d.ram_gb < 7.5) minus(5, `רק ${Math.round(d.ram_gb)}GB זיכרון`);
  const score = Math.max(0, 100 - r.reduce((a, x) => a + x.n, 0));
  return { score, level: score >= 85 ? 'good' : score >= 60 ? 'fair' : 'bad', reasons: r.sort((a, b) => b.n - a.n) };
}
const pubDevice = (d) => { if (!d) return d; const { token_hash, rd_pass, uninst_secret, policy, pol_status, alert_codes, ...rest } = d; return { ...rest, online: online(d), has_rd_pass: !!rd_pass, override: deviceOverride(d), pol_status: jparse(pol_status), health: healthOf(d) }; };
const ALERT_CODES = `(SELECT group_concat(a.code) FROM alerts a WHERE a.device_id=d.id AND a.resolved_at IS NULL) AS alert_codes`;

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
const IMG_LEVELS = ['off', 'normal', 'strict'];
const YT_LEVELS = ['off', 'moderate', 'strict', 'block'];
// allowed YouTube links when YouTube is blocked → browser URL-allowlist patterns (a video, a playlist, a channel page)
function ytAllow(v) {
  const out = new Set();
  for (const raw of (Array.isArray(v) ? v : String(v || '').split(/[\s,]+/))) {
    const x = String(raw).trim(); if (!x) continue;
    let u; try { u = new URL(/^https?:\/\//i.test(x) ? x : 'https://' + x); } catch { continue; }
    const h = u.hostname.toLowerCase().replace(/^(www|m|music)\./, '');
    const id = (s) => (/^[A-Za-z0-9_-]{6,64}$/.test(s || '') ? s : null);
    if (h === 'youtu.be') { const vid = id(u.pathname.slice(1)); if (vid) out.add(`youtube.com/watch?v=${vid}`); continue; }
    if (h !== 'youtube.com') continue;
    const list = id(u.searchParams.get('list')), vid = id(u.searchParams.get('v'));
    if (list) { out.add(`youtube.com/watch?list=${list}`); out.add(`youtube.com/playlist?list=${list}`); }
    else if (vid) out.add(`youtube.com/watch?v=${vid}`);
    else { const m = u.pathname.match(/^\/(@[A-Za-z0-9._-]{2,60}|channel\/UC[A-Za-z0-9_-]{10,40}|shorts\/[A-Za-z0-9_-]{6,20}|embed\/[A-Za-z0-9_-]{6,20})/); if (m) out.add(`youtube.com/${m[1]}`); }
  }
  return [...out].slice(0, 300);
}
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
    ransom: bool(p.ransom, true),
    img: IMG_LEVELS.includes(p.img) ? p.img : 'off',
    youtube: YT_LEVELS.includes(p.youtube) ? p.youtube : 'off',
    yt_allow: ytAllow(p.yt_allow),
  };
}
const customerPolicy = (c) => normPolicy({ filter: c?.pol_filter, safesearch: c?.pol_safesearch, cats: c?.pol_cats, block: c?.pol_block, allow: c?.pol_allow, lock: c?.pol_lock, protect: c?.pol_protect, ransom: c?.pol_ransom, img: c?.pol_img, youtube: c?.pol_youtube, yt_allow: c?.pol_yt_allow });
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
    protect: p.protect, ransom: p.ransom, img: p.img, youtube: p.youtube, yt_allow: p.youtube === 'block' ? p.yt_allow : [], ext_id: /^[a-p]{32}$/.test(s.ext_id || '') ? s.ext_id : '', ext_ff: FF_ID.test(s.ext_ff || '') ? s.ext_ff : '', allow_uninstall: !p.protect || (dev.unlock_until || 0) > now(), secret: dev.uninst_secret || '',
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


const CALL_SELECT = `SELECT s.*, c.name AS customer, c.address, c.phone AS customer_phone, c.contact, d.hostname, d.label AS device_label, d.local_ip AS ip, d.rd_id, a.name AS tech_name,
  (SELECT group_concat(p.id) FROM call_photos p WHERE p.call_id=s.id) AS photo_ids
  FROM service_calls s JOIN customers c ON c.id=s.customer_id LEFT JOIN devices d ON d.id=s.device_id LEFT JOIN users a ON a.id=s.assigned_to`;
// ---------- service calls (copied from OmniPrint: tray → web form → push to console / phone) ----------
const ISSUE_ICONS = {
  slow: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2',
  network: 'M5 12.6a10 10 0 0 1 14 0M8.5 16.1a5 5 0 0 1 7 0M2 8.8a15 15 0 0 1 20 0M12 20h.01',
  error: 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01',
  app: 'M3 4h18v16H3zM3 9h18M7 6.5h.01M10 6.5h.01',
  mail: 'M4 4h16v16H4zM22 6l-10 7L2 6',
  print: 'M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v7H6z',
  virus: 'M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6zM9 12l2 2 4-4',
  pc: 'M2 4h20v12H2zM8 20h8M12 16v4',
  other: 'M5 12h.01M12 12h.01M19 12h.01',
};
const DEFAULT_ISSUES = [
  { id: 'slow', label: 'המחשב איטי / נתקע', icon: 'slow' }, { id: 'network', label: 'אין אינטרנט / רשת', icon: 'network' },
  { id: 'error', label: 'הודעת שגיאה על המסך', icon: 'error' }, { id: 'app', label: 'בעיה בתוכנה', icon: 'app' },
  { id: 'mail', label: 'בעיה במייל', icon: 'mail' }, { id: 'print', label: 'בעיה בהדפסה', icon: 'print' },
  { id: 'virus', label: 'חשד לווירוס / פריצה', icon: 'virus' }, { id: 'site', label: 'בקשה לפתיחת אתר חסום', icon: 'network' }, { id: 'other', label: 'אחר', icon: 'other' },
];
const ico = (name, size = 26) => `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ISSUE_ICONS[name] || ISSUE_ICONS.other}"/></svg>`;
async function ensureReportToken(env, c) {
  if (c.report_token) return c.report_token;
  const t = rnd(20);
  await run(env, 'UPDATE customers SET report_token=? WHERE id=? AND report_token IS NULL', t, c.id);
  return (await first(env, 'SELECT report_token FROM customers WHERE id=?', c.id)).report_token;
}
// ---------- call photos ----------
// The report page shrinks photos in the browser (max 1600px, JPEG ~70%) → ~150–300KB each.
// Server keeps at most 3 per call, max 1.5MB each, and the cron deletes them 30 days after the call is closed (90 days max).
const MAX_PHOTOS = 3, MAX_PHOTO_BYTES = 1_500_000, PHOTO_KEEP_DAYS = 30, PHOTO_MAX_DAYS = 90;
function imageType(b) {
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return null;
}
async function savePhotos(env, callId, files) {
  let n = 0;
  for (const f of files || []) {
    if (n >= MAX_PHOTOS) break;
    if (!f || typeof f === 'string' || !f.size || f.size > MAX_PHOTO_BYTES) continue;
    const b = new Uint8Array(await f.arrayBuffer());
    const type = imageType(b);
    if (!type) continue;                       // only real JPEG/PNG/WEBP (checked by content, not by name)
    await run(env, 'INSERT INTO call_photos(call_id,mime,size,data,created_at) VALUES(?,?,?,?,?)', callId, type, b.length, b, now());
    n++;
  }
  return n;
}

function reportShell(title, inner, head = '') {
  return `<!doctype html><html dir="rtl" lang="he"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#13294B"><title>${esc(title)}</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Heebo:wght@400;500;700;800&display=swap"><style>
*{box-sizing:border-box}body{margin:0;font-family:Heebo,Arial,sans-serif;background:#F4F6FA;color:#0F1B2D;overflow-x:hidden}
.top{background:#13294B;color:#fff;padding:22px 18px 64px;text-align:center}.top .lg{display:inline-flex;background:#fff;border-radius:14px;padding:8px 14px;margin-bottom:12px}
.top .lg img{max-height:48px;max-width:200px;object-fit:contain;display:block}.top .co{font-weight:800;font-size:18px;margin-bottom:10px}
.top h1{margin:0;font-size:24px;font-weight:800}.top p{margin:4px 0 0;color:#C9D3E3;font-size:15px}
.wrap{position:relative;max-width:520px;margin:-46px auto 0;padding:0 14px 32px}
.card{background:#fff;border-radius:18px;padding:18px;margin-bottom:14px;box-shadow:0 6px 24px rgba(19,41,75,.08)}
.step{display:flex;align-items:center;gap:8px;font-weight:700;font-size:16px;margin:0 0 12px}.step b{width:26px;height:26px;border-radius:50%;background:#F2A900;color:#13294B;display:inline-flex;align-items:center;justify-content:center;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.tile{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;text-align:center;min-height:100px;padding:12px 8px;border:2px solid #E3E8F1;border-radius:14px;background:#fff;color:#13294B;font-size:14px;font-weight:500;line-height:1.3;cursor:pointer}
.tile input{position:absolute;opacity:0;pointer-events:none}.tile svg{color:#13294B}
.tile:has(input:checked){border-color:#13294B;background:#F2F6FC;box-shadow:inset 0 0 0 1px #13294B}.tile:has(input:checked) svg{color:#F2A900}
.tile:has(input:focus-visible){outline:3px solid #9DB6E3}
.mach{display:flex;flex-direction:column;gap:8px}.mach .tile{flex-direction:row;justify-content:flex-start;min-height:60px;padding:10px 14px;text-align:right;gap:12px}
.mach .tile small{display:block;color:#5B6B82;font-weight:400}
label.f{display:block;font-size:14px;color:#5B6B82;margin:12px 0 6px}input.t,textarea{width:100%;padding:13px;border:1px solid #D3DBE7;border-radius:12px;font:inherit;font-size:16px;background:#fff}
textarea{min-height:84px}.two{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button{width:100%;margin-top:6px;padding:16px;border:0;border-radius:14px;background:#13294B;color:#fff;font:inherit;font-weight:800;font-size:18px;cursor:pointer}
button.sec{background:#fff;color:#B91C1C;border:1.5px solid #F3C3C3;font-size:16px;font-weight:700;padding:13px}
.ok{display:flex;flex-direction:column;align-items:center;gap:6px;text-align:center;padding:8px 0 4px}.ok .ck{width:64px;height:64px;border-radius:50%;background:#DCFCE7;color:#15803D;display:flex;align-items:center;justify-content:center}
.ok h2{margin:6px 0 0;font-size:22px}.mut{color:#5B6B82;font-size:14px;text-align:center}.mut a{color:#13294B;font-weight:700}
.hp{position:absolute;top:0;right:0;width:1px;height:1px;opacity:0;overflow:hidden;pointer-events:none;border:0;padding:0}
.phpick{display:flex;align-items:center;justify-content:center;gap:10px;border:2px dashed #C9D3E3;border-radius:14px;padding:16px;cursor:pointer;color:#13294B;font-weight:700;background:#F8FAFD}
.phpick input{position:absolute;opacity:0;width:1px;height:1px}
.phpick:focus-within{outline:3px solid #F7801A55}
.thumbs{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.thumbs img{width:76px;height:76px;object-fit:cover;border-radius:10px;border:1px solid #E3E8F1}
.phnote{font-size:12px;color:#5B6B82;margin-top:6px}
.call{display:flex;align-items:center;gap:10px;border-top:1px solid #EEF2F7;padding-top:12px;margin-top:12px}.call div{flex:1}.call form{flex-shrink:0}.call button{width:auto;padding:9px 12px;font-size:14px;margin:0}
.tag{display:inline-block;background:#FEF3C7;color:#92400E;border-radius:20px;padding:2px 10px;font-size:12px;font-weight:700}
</style></head><body>${head}<div class="wrap">${inner}</div></body></html>`;
}
function reportHead(token, s, title, sub) {
  const logo = s.wm_logo ? `<div class="lg"><img src="/r/${token}/logo?v=${s.wm_logo_ver || 0}" alt="${esc(s.wm_company || '')}"></div>` : `<div class="co">${esc(s.wm_company || 'Mirotech Solutions')}</div>`;
  return `<header class="top">${logo}<h1>${esc(title)}</h1>${sub ? `<p>${esc(sub)}</p>` : ''}</header>`;
}
const CHECK_SVG = '<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>';
function openCallsFromCookies(req) {
  const out = [];
  for (const m of (req.headers.get('cookie') || '').matchAll(/(?:^|;\s*)mpc_(\d+)=([a-z0-9]{24})/g)) out.push({ id: +m[1], ct: m[2] });
  return out.slice(0, 10);
}
// ---------- remote support for computers without the agent ("/support") ----------
// The official RustDesk client, served under a name that carries our server and key, so it connects to our server
// with nothing to set up (RustDesk reads host= / key= from its own file name).
const MIROTECH_MARK = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="64" height="64"><rect width="120" height="120" rx="28" fill="#11243E"/><g stroke-opacity=".22" stroke="#fff" stroke-width="2.5"><line x1="33" y1="33" x2="87" y2="33"/><line x1="25" y1="89" x2="95" y2="89"/></g><g fill="none" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"><polyline points="25,89 33,33 60,64" stroke="#2596FF"/><polyline points="60,64 87,33 95,89" stroke="#FF8319"/></g><g stroke="#11243E" stroke-width="3.5"><circle cx="25" cy="89" r="9" fill="#2596FF"/><circle cx="33" cy="33" r="9" fill="#2596FF"/><circle cx="87" cy="33" r="9" fill="#FF8319"/><circle cx="95" cy="89" r="9" fill="#FF8319"/><circle cx="60" cy="64" r="10.5" fill="#fff"/></g></svg>';
async function rustdeskAsset() {
  const r = await fetch('https://github.com/rustdesk/rustdesk/releases/latest', { redirect: 'manual', headers: { 'user-agent': 'MiroDesk' } });
  const tag = (r.headers.get('location') || '').split('/tag/')[1];
  if (!tag || !/^[0-9][0-9a-z.\-]*$/i.test(tag)) return null;
  return { tag, url: `https://github.com/rustdesk/rustdesk/releases/download/${tag}/rustdesk-${tag}-x86_64.exe` };
}
async function supportPage(req, env, url, sub) {
  const s = await cfg(env);
  const server = env.RD_SERVER || s.rd_server || '', key = env.RD_KEY || s.rd_key || '';
  if (sub === 'download') {
    // the Mirotech build (Hebrew, our logo, server and key built in); the stock client with the config in its name otherwise
    const mt = await fetch('https://github.com/mirotechsol/mirodesk-rustdesk/releases/download/mirotech/MiroDesk-Setup.exe', { headers: { 'user-agent': 'MiroDesk' } }).catch(() => null);
    if (mt && mt.ok) return new Response(mt.body, { headers: { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="MiroDesk-Support.exe"', 'cache-control': 'no-store', ...(mt.headers.get('content-length') ? { 'content-length': mt.headers.get('content-length') } : {}) } });
    if (!server || !key) return html('<h2 dir="rtl" style="font-family:Arial">שרת השליטה מרחוק עדיין לא הוגדר.</h2>', 503);
    const a = await rustdeskAsset();
    const f = a && await fetch(a.url, { headers: { 'user-agent': 'MiroDesk' } });
    if (!f || !f.ok) return html('<h2 dir="rtl" style="font-family:Arial">ההורדה לא זמינה כרגע. נסו שוב בעוד כמה דקות.</h2>', 503);
    const name = `MirotechSupport-host=${server},key=${key},.exe`;
    return new Response(f.body, { headers: { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${name.replace(/"/g, '')}"`, 'cache-control': 'no-store', ...(f.headers.get('content-length') ? { 'content-length': f.headers.get('content-length') } : {}) } });
  }
  const head = `<header class="top"><div style="display:inline-block;margin-bottom:10px">${MIROTECH_MARK}</div><h1>תמיכה מרחוק – מירוטק פתרונות</h1><p>נעזור לך ישירות במחשב, בלי להגיע</p></header>`;
  const step = (n, t, d) => `<div class="card"><div class="step"><b>${n}</b>${t}</div><p class="mut" style="text-align:right;margin:0">${d}</p></div>`;
  return html(reportShell('תמיכה מרחוק – מירוטק פתרונות', `
    <div class="card" style="text-align:center"><p style="margin:0 0 12px;font-size:16px">מורידים, פותחים, ומקריאים לנו שני מספרים. זהו.</p>
      <a href="/support/download" style="display:block;padding:16px;border-radius:14px;background:#F7801A;color:#fff;font-weight:800;font-size:18px;text-decoration:none">הורדת תוכנת התמיכה</a>
      <p class="mut" style="margin:10px 0 0">Windows · לא צריך להתקין · בטוח לשימוש</p></div>
    ${step(1, 'פותחים את הקובץ שירד', 'אם Windows שואל, לוחצים "הפעל". התוכנה נפתחת מיד בלי התקנה.')}
    ${step(2, 'מקריאים לטכנאי את המזהה והסיסמה', 'בחלון שנפתח מופיעים "מזהה" (מספר בן 9 ספרות) ו"סיסמה". מקריאים אותם לטכנאי בטלפון.')}
    ${step(3, 'מאשרים את החיבור', 'כשהטכנאי מתחבר, תופיע בקשה לאישור. לוחצים "קבל". אפשר לנתק בכל רגע בלחיצה על "נתק".')}
    <p class="mut">כשסוגרים את התוכנה, החיבור מסתיים ואף אחד לא יכול להתחבר שוב בלי מזהה וסיסמה חדשים.</p>`, head));
}
async function reportPage(req, env, ctx, token, origin, sub, url) {
  const c = await first(env, 'SELECT * FROM customers WHERE report_token=?', token);
  if (!c) return html(reportShell('קישור לא תקין', '<div class="card"><div class="ok"><h2>הקישור לא תקין</h2><p class="mut">פנו לתמיכה הטכנית.</p></div></div>', '<header class="top"><h1>פתיחת קריאת שירות</h1></header>'), 404);
  const s = await cfg(env);
  if (sub === 'logo') {
    if (!s.wm_logo || !['image/png', 'image/jpeg', 'image/webp'].includes(s.wm_logo_type || 'image/png')) return new Response('not found', { status: 404 });
    return new Response(unb64(s.wm_logo), { headers: { 'content-type': s.wm_logo_type || 'image/png', 'cache-control': 'public, max-age=86400', 'content-security-policy': "default-src 'none'" } });
  }
  const ip = ipOf(req);
  const phoneLine = s.wm_phone ? `<p class="mut">לשאלות: <a href="tel:${esc(s.wm_phone)}" dir="ltr">${esc(s.wm_phone)}</a></p>` : '';
  const head = (t, st) => reportHead(token, s, t, st);
  const issues = DEFAULT_ISSUES;
  const devLabel = (d) => d.label && d.label !== d.hostname ? `${d.label} (${d.hostname || ''})` : d.label || d.hostname || 'מחשב';
  if (req.method === 'POST' && sub === 'cancel') {
    const f = await req.formData();
    const call = await first(env, 'SELECT * FROM service_calls WHERE id=? AND customer_id=?', num(f.get('call')), c.id);
    if (!call || !call.cancel_token || !safeEqual(call.cancel_token, f.get('ct'))) return html(reportShell('שגיאה', '<div class="card"><div class="ok"><h2>לא ניתן לבטל</h2></div></div>', head('פתיחת קריאת שירות')), 403);
    if (['open', 'accepted'].includes(call.status)) {
      await run(env, `UPDATE service_calls SET status='cancelled', closed_at=?, actions=? WHERE id=?`, now(), 'בוטלה ע״י הלקוח – התקלה הסתדרה', call.id);
      ctx.waitUntil(pushAll(env, { title: `הלקוח ביטל קריאה – ${c.name}`, body: `${call.title}: התקלה הסתדרה`, url: '/#/calls' }).catch(() => {}));
    }
    return new Response(reportShell('הקריאה בוטלה', `<div class="card"><div class="ok"><div class="ck">${CHECK_SVG}</div><h2>הקריאה בוטלה</h2><p class="mut">תודה שעדכנתם! אם התקלה חוזרת, אפשר לפתוח קריאה שוב מהאייקון ליד השעון.</p></div></div>`, head('תודה!')),
      { headers: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': `mpc_${call.id}=; Path=/r/${token}; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });
  }
  if (req.method === 'POST') {
    if (await lockState(env, ['q:' + ip])) return html(reportShell('נסו מאוחר יותר', '<div class="card"><div class="ok"><h2>נשלחו יותר מדי קריאות</h2><p class="mut">נסו שוב בעוד כרבע שעה, או התקשרו לתמיכה.</p>' + phoneLine + '</div></div>', head('פתיחת קריאת שירות')), 429);
    await registerFail(env, 'q:' + ip, 6);
    const f = await req.formData();
    if (String(f.get('website') || '')) return html(reportShell('נשלח', '<div class="card"><div class="ok"><h2>הקריאה נשלחה</h2></div></div>', head('תודה!')));
    const issue = issues.find((x) => x.id === String(f.get('issue') || '')) || { label: 'אחר' };
    const name = String(f.get('name') || '').trim().slice(0, 60), phone = String(f.get('phone') || '').trim().slice(0, 20);
    const details = String(f.get('details') || '').trim().slice(0, 600);
    const digits = phone.replace(/\D/g, '');
    if (name.length < 2 || digits.length < 9 || digits.length > 13)
      return html(reportShell('חסרים פרטים', `<div class="card"><div class="ok"><h2>חסרים שם וטלפון לחזרה</h2><p class="mut">כדי שנוכל לחזור אליכם, יש למלא שם ומספר טלפון תקין.</p>
        <a class="sec" style="display:inline-block;margin-top:10px;padding:10px 18px;border-radius:10px;text-decoration:none" href="/r/${token}">חזרה לטופס</a></div></div>`, head('פתיחת קריאת שירות')), 400);
    let dev = num(f.get('device_id'));
    const d = dev ? await first(env, 'SELECT id, hostname, label, local_ip FROM devices WHERE id=? AND customer_id=? AND revoked=0', dev, c.id) : null;
    if (!d) dev = null;
    const ct = rnd(24);
    const devName = d ? devLabel(d) : '';
    const desc = [details, name || phone ? `דיווח: ${name}${phone ? ' · ' + phone : ''}` : ''].filter(Boolean).join('\n');
    const source = String(f.get('src') || '') === 'tray' ? 'tray' : 'web';
    const r = await run(env,
      `INSERT INTO service_calls(customer_id,device_id,title,description,priority,status,created_at,source,reporter,reporter_phone,cancel_token)
       VALUES(?,?,?,?,'normal','open',?,?,?,?,?)`, c.id, dev, issue.label, desc, now(), source, name, phone, ct);
    const id = r.meta.last_row_id;
    const nPhotos = await savePhotos(env, id, f.getAll('photo'));
    ctx.waitUntil(pushAll(env, { title: `קריאה חדשה – ${c.name}`, body: `${issue.label}${devName ? ' · ' + devName : ''}${name ? ' · ' + name : ''}${nPhotos ? ' · 📷' : ''}`, url: '/#/calls' }).catch(() => {}));
    return new Response(reportShell('הקריאה נשלחה', `<div class="card"><div class="ok"><div class="ck">${CHECK_SVG}</div><h2>הקריאה נשלחה</h2>
      <p class="mut">מספר קריאה ${id} · ${esc(issue.label)}${devName ? ' · ' + esc(devName) : ''}</p><p class="mut">${esc(s.wm_company || 'התמיכה')} קיבלו הודעה ויטפלו בהקדם.</p>${phoneLine}</div>
      <form method="post" action="/r/${token}/cancel"><input type="hidden" name="call" value="${id}"><input type="hidden" name="ct" value="${ct}">
      <button class="sec">התקלה הסתדרה – ביטול הקריאה</button></form></div>`, head('תודה!', 'הקריאה התקבלה')),
      { headers: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': `mpc_${id}=${ct}; Path=/r/${token}; Max-Age=${30 * DAY}; HttpOnly; Secure; SameSite=Lax` } });
  }
  // GET: the form (+ calls this browser opened that are still open). ?pc=<device id> comes from the tray of that computer.
  const devices = await all(env, 'SELECT id, hostname, label, local_ip FROM devices WHERE customer_id=? AND revoked=0 ORDER BY COALESCE(label,hostname)', c.id);
  const pc = devices.find((x) => x.id === num(url.searchParams.get('pc')));
  const fromTray = url.searchParams.get('src') === 'tray';
  // from the block page on the PC: "send us the address and we'll check"
  const site = String(url.searchParams.get('site') || '').toLowerCase().replace(/[^a-z0-9.-]/g, '').slice(0, 253);
  const pre = site ? 'site' : issues[0].id;
  const mine = [];
  for (const k of openCallsFromCookies(req)) {
    const call = await first(env, `SELECT id, title, status, created_at, cancel_token FROM service_calls WHERE id=? AND customer_id=? AND status IN ('open','accepted')`, k.id, c.id);
    if (call && safeEqual(call.cancel_token, k.ct)) mine.push({ ...call, ct: k.ct });
  }
  const mineHtml = mine.length ? `<div class="card"><div class="step">קריאות פתוחות ששלחתם</div>${mine.map((m) => `<div class="call"><div><b>${esc(m.title)}</b><br><span class="tag">${m.status === 'accepted' ? 'בטיפול' : 'פתוחה'}</span></div>
    <form method="post" action="/r/${token}/cancel"><input type="hidden" name="call" value="${m.id}"><input type="hidden" name="ct" value="${m.ct}"><button class="sec">הסתדר – ביטול</button></form></div>`).join('')}</div>` : '';
  let n = 0;
  const machines = pc ? `<input type="hidden" name="device_id" value="${pc.id}"><div class="card"><div class="step">${ico('pc', 22)}<span>המחשב: ${esc(devLabel(pc))}</span></div><p class="mut" style="text-align:right;margin:0">${pc.local_ip ? 'IP: ' + esc(pc.local_ip) : ''}</p></div>`
    : devices.length > 1 ? `<div class="card"><div class="step"><b>${++n}</b>איזה מחשב?</div><div class="mach">
      ${devices.map((x, i) => `<label class="tile"><input type="radio" name="device_id" value="${x.id}" ${i === 0 ? 'checked' : ''}>${ico('pc', 26)}<span><b>${esc(x.label || x.hostname || 'מחשב')}</b>${x.label && x.hostname ? `<small>${esc(x.hostname)}</small>` : ''}</span></label>`).join('')}
      <label class="tile"><input type="radio" name="device_id" value="">${ico('other', 26)}<span>לא בטוח/ה</span></label></div></div>`
    : devices.length === 1 ? `<input type="hidden" name="device_id" value="${devices[0].id}">` : '';
  return html(reportShell('פתיחת קריאת שירות', `${mineHtml}<form method="post" action="/r/${token}" enctype="multipart/form-data" id="rf">${machines}
    <input type="hidden" name="src" value="${fromTray ? 'tray' : 'web'}">
    <div class="card"><div class="step"><b>${++n}</b>מה קרה?</div><div class="grid">
      ${issues.map((x, i) => `<label class="tile"><input type="radio" name="issue" value="${esc(x.id)}" ${x.id === pre ? 'checked' : ''}>${ico(x.icon, 30)}<span>${esc(x.label)}</span></label>`).join('')}</div></div>
    <div class="card"><div class="step"><b>${++n}</b>פרטים (לא חובה)</div>
      <textarea name="details" maxlength="600" placeholder="מה בדיוק קרה? באיזו תוכנה?" aria-label="פרטים">${site ? esc(`בקשה לבדוק ולפתוח את האתר: ${site}\nלמה צריך אותו: `) : ''}</textarea>
      <div class="two"><div><label class="f" for="nm">שם <span style="color:#dc2626">*</span></label><input class="t" id="nm" name="name" maxlength="60" minlength="2" autocomplete="name" required></div>
      <div><label class="f" for="ph">טלפון לחזרה <span style="color:#dc2626">*</span></label><input class="t" id="ph" name="phone" type="tel" maxlength="20" dir="ltr" autocomplete="tel" required pattern="[0-9+\\-\\s]{9,20}" title="מספר טלפון, למשל 050-1234567"></div></div></div>
    <div class="card"><div class="step"><b>${++n}</b>צילום מסך / תמונה (לא חובה)</div>
      <label class="phpick">${ico('other', 22).replace(ISSUE_ICONS.other, 'M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2zM12 17a4 4 0 1 0 0-8 4 4 0 0 0 0 8z')}<span id="phl">צירוף צילום מסך או תמונה של התקלה</span>
        <input type="file" name="photo" id="photo" accept="image/*" multiple></label>
      <div class="thumbs" id="thumbs"></div><div class="phnote">עד ${MAX_PHOTOS} תמונות. למשל: הודעת השגיאה שעל המסך.</div></div>
    <input class="hp" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
    <button id="sendb">שליחת קריאה</button></form>${phoneLine}<script src="/r.js"></script>`, head('פתיחת קריאת שירות', c.name)));
}

// ---------- Web Push (VAPID, payload-less) ----------
async function vapidKeys(env) {
  const s = await getSettings(env);
  if (s.vapid_public && s.vapid_private) return { pub: s.vapid_public, priv: JSON.parse(s.vapid_private) };
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pub = b64url(await crypto.subtle.exportKey('raw', kp.publicKey));
  const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  await setSetting(env, 'vapid_public', pub);
  await setSetting(env, 'vapid_private', JSON.stringify(priv));
  return { pub, priv };
}
async function sendPush(env, endpoint) {
  const { pub, priv } = await vapidKeys(env);
  const key = await crypto.subtle.importKey('jwk', priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const aud = new URL(endpoint).origin;
  const header = b64url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = b64url(enc.encode(JSON.stringify({ aud, exp: now() + 12 * 3600, sub: 'mailto:admin@mirotech.tech' })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(`${header}.${payload}`));
  const jwt = `${header}.${payload}.${b64url(sig)}`;
  const r = await fetch(endpoint, {
    method: 'POST',
    headers: { TTL: '86400', Urgency: 'high', Authorization: `vapid t=${jwt}, k=${pub}`, 'Content-Length': '0' },
  });
  if (r.status === 404 || r.status === 410) await run(env, 'DELETE FROM push_subs WHERE endpoint=?', endpoint);
  return r.status;
}
// MiroDesk: one company → every active console user gets it
async function pushAll(env, note) {
  const users = await all(env, 'SELECT id FROM users WHERE active=1');
  await notifyUsers(env, users.map((u) => u.id), note);
}
// store a notification per user (the service worker fetches it on push) and send the push
async function notifyUsers(env, userIds, note) {
  const ids = [...new Set(userIds)].filter(Boolean);
  if (!ids.length) return;
  const t = now();
  await env.DB.batch(ids.map((id) => st(env, 'INSERT INTO notifications(user_id,title,body,url,created_at) VALUES(?,?,?,?,?)', id, note.title, note.body, note.url || '/', t)));
  const ph = ids.map(() => '?').join(',');
  const subs = await all(env, `SELECT endpoint FROM push_subs WHERE user_id IN (${ph})`, ...ids);
  await Promise.all(subs.map((x) => sendPush(env, x.endpoint).catch(() => {})));
}

// ---------- agent API ----------
async function agentApi(req, env, path, url, ctx) {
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
  // instant changes: the agent keeps one request open; it returns as soon as the console changes the policy of this
  // computer (internet lock on/off, filter, sites) or queues a command, and the agent then reports right away
  if (M === 'POST' && path === '/api/agent/wait') {
    const b = await body(req);
    const since = num(b.since) || 0;
    const until = Date.now() + Math.min(55000, num(env.WAIT_MS) ?? 50000);
    for (;;) {
      const t = now();
      const w = await first(env, `SELECT d.wake_at, (SELECT 1 FROM commands c WHERE c.device_id=d.id AND c.delivered_at IS NULL AND c.expires>? AND COALESCE(c.not_before,0)<=? LIMIT 1) AS cmd
        FROM devices d WHERE d.id=?`, t, t, dev.id);
      if (!w) return err('unknown device', 401);
      if ((w.wake_at || 0) > since || w.cmd) return J({ wake: true, now: t });
      if (Date.now() >= until) return J({ wake: false, now: t });
      await new Promise((r) => setTimeout(r, 3000));
    }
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
    if (b.type === 'ransomware') {
      // decoy files were touched / mass renames: the agent already killed the writers and cut the PC off the network
      const name = dev.label || dev.hostname || 'מחשב';
      const killed = (Array.isArray(b.killed) ? b.killed : []).slice(0, 5).map((x) => str(x, 120));
      await setAlert(env, dev, 'ransomware', true, 'critical', `${name}: זוהתה פעילות כופרה – המחשב נותק מהרשת${killed.length ? ' (נעצר: ' + killed.join(', ') + ')' : ''}`);
      await run(env, 'INSERT INTO audit_log(ts,user_id,ip,action,target,details) VALUES(?,?,?,?,?,?)', now(), null, ipOf(req), 'ransomware_detected', dev.hostname, JSON.stringify({ what: str(b.what, 300), killed }));
      const c = await first(env, 'SELECT name FROM customers WHERE id=?', dev.customer_id);
      const p = pushAll(env, { title: `⚠ כופרה – ${name}${c ? ' · ' + c.name : ''}`, body: 'זוהתה פעילות חשודה. המחשב נותק מהרשת עד לשחרור מהקונסול.', url: `/#/devices/${dev.id}` }).catch(() => {});
      if (ctx) ctx.waitUntil(p); else await p;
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
        protected: !!ps.protected, browsers: !!ps.browsers, ransom: !!ps.ransom, isolated: str(ps.isolated, 100), isolated_at: num(ps.isolated_at) || null,
        error: str(ps.error, 300), ts: t }), dev.id);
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
    const lab = await first(env, `SELECT d.*, ${ALERT_CODES} FROM devices d WHERE d.id=?`, dev.id);
    const hl = healthOf(lab || {});
    return J({
      label: lab?.label || '',
      health: { score: hl.score, level: hl.level, reasons: hl.reasons.slice(0, 4).map((x) => x.why) },
      now: t,
      report_url: `${url.origin}/r/${await ensureReportToken(env, cust)}?pc=${dev.id}&src=tray`,
      support: { company: s.wm_company || '', phone: s.wm_phone || '' },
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
const STATIC = {"/app.css":{"type":"text/css; charset=utf-8","body":"/* MiroDesk – same design tokens as OmniPrint */\n:root{--bg:#F4F6FA;--card:#fff;--ink:#0F1B2D;--mut:#5B6B82;--line:#E3E8F1;--pri:#13294B;--pri2:#0B1C36;--link:#2563EB;--amber:#F2A900;--omni:#1D6FE0;--omni-dk:#4DA6FF;--print:#F7801A;--ok:#15803D;--warn:#B45309;--bad:#B91C1C;--side:#13294B;\n--c-black:#222;--c-cyan:#06b6d4;--c-magenta:#d6249f;--c-yellow:#eab308;--c-unknown:#94a3b8;--r:12px}\n*{box-sizing:border-box}\nhtml,body{margin:0;height:100%}\nbody{font-family:Heebo,\"Segoe UI\",Arial,sans-serif;background:var(--bg);color:var(--ink);font-size:15px;-webkit-font-smoothing:antialiased}\na{color:var(--link);text-decoration:none}\n.ic{flex-shrink:0;vertical-align:-3px}\n@font-face{font-family:OmniWM;src:url(/wm-700.ttf) format('truetype');font-weight:700;font-display:swap}\n.wm{font-family:OmniWM,Poppins,\"Segoe UI\",Arial,sans-serif;font-weight:700;letter-spacing:-.02em;line-height:1;white-space:nowrap}.wm .o{color:var(--omni)}.wm.dk .o{color:var(--omni-dk)}.wm .p{color:var(--print)}\nbutton,input,select,textarea{font:inherit}\n.boot{padding:40px;text-align:center;color:var(--mut)}\n/* layout */\n.shell{display:grid;grid-template-columns:240px 1fr;min-height:100vh}\n.side{background:var(--side);color:#C9D3E3;padding:22px 14px 12px;position:sticky;top:0;height:100vh;overflow:auto;display:flex;flex-direction:column;box-sizing:border-box}\n.brand{display:flex;align-items:center;gap:10px;padding:0 8px 22px}\n.brand small{display:block;font-size:11px;color:#8FA1BD;margin-top:3px}\n.nav{flex:1}\n.brand.dl{flex-direction:column;align-items:stretch;gap:8px}\n.brand.dl .dlogo{background:#fff;border-radius:12px;padding:10px;display:flex;align-items:center;justify-content:center;min-height:56px}\n.brand.dl .dlogo img{max-width:100%;max-height:64px;object-fit:contain}\n.brand.dl .pw{display:flex;align-items:center;justify-content:center;gap:6px;opacity:.85}\n.mlogo{max-height:30px;max-width:150px;background:#fff;border-radius:6px;padding:3px 6px}\n.logo-prev{width:220px;height:84px;border:1px dashed #C9D3E3;border-radius:12px;display:flex;align-items:center;justify-content:center;background:#fff;padding:8px;box-sizing:border-box}\n.logo-prev img{max-width:100%;max-height:100%;object-fit:contain}\n.nav a{display:flex;align-items:center;gap:12px;color:#C9D3E3;padding:9px 12px;border-radius:10px;margin:2px 0;font-size:15px}\n.nav a:hover{background:#1C3866;color:#fff}\n.nav a.on{background:#fff;color:var(--side);font-weight:700}\n.nav .sep{font-size:11px;color:#7F93B3;padding:16px 12px 4px;letter-spacing:.3px}\n.nav .badge{margin-inline-start:auto;background:var(--amber);color:var(--side);font-weight:700;border-radius:20px;font-size:12px;padding:1px 8px}\n.me{display:flex;align-items:center;gap:10px;padding:12px 8px 4px;border-top:1px solid #23406B;margin-top:12px}\n.me .av{width:36px;height:36px;border-radius:50%;background:var(--amber);color:var(--side);display:flex;align-items:center;justify-content:center;font-weight:800;flex-shrink:0}\n.me .who{flex:1;min-width:0;font-size:13px;line-height:1.3}.me .who b{display:block;color:#fff;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.me .who span{color:#8FA1BD}\n.me a{color:#8FA1BD;padding:8px;border-radius:8px;display:flex}.me a:hover{background:#1C3866;color:#fff}\n.main{padding:24px 30px;min-width:0}\n.top{display:flex;align-items:center;gap:12px;margin-bottom:18px;flex-wrap:wrap}\n.top h1{font-size:26px;font-weight:800;margin:0;flex:1}\n.top.center{flex-direction:column;align-items:center;text-align:center;gap:14px;margin-bottom:6px}\n.top.center h1{flex:none}\n.top.center .btns{display:flex;flex-wrap:nowrap;justify-content:center;gap:8px;width:100%}\n.top.center .btns .btn{white-space:nowrap;flex:0 1 auto;min-width:0}\n.sub-c{text-align:center;margin:0 0 6px;padding-bottom:14px;border-bottom:1px solid var(--line)}\n@media (max-width:480px){.top.center .btns .btn{padding:9px 11px;font-size:14px}.top.center h1{font-size:24px}}\n.mobbar{display:none}\n@media (max-width:860px){\n .shell{grid-template-columns:1fr}\n .side{position:fixed;inset:0 0 0 auto;width:250px;z-index:30;transform:translateX(100%);transition:.2s}\n .side.open{transform:none}\n .mobbar{display:flex;align-items:center;gap:10px;background:var(--side);color:#fff;padding:10px 14px;position:sticky;top:0;z-index:20}\n .mobbar button{background:none;border:0;color:#fff;display:flex;padding:6px}\n .main{padding:14px}\n}\n/* cards & grid */\n.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:16px}\n.main{background:#fff}\n.main .card{background:transparent;border:0;border-radius:0;padding:22px 0;margin:0;border-bottom:1px solid var(--line)}\n.main .card:last-child{border-bottom:0}\n.main .card h2{flex-wrap:wrap;row-gap:8px}\n.main .kpi{border:0;background:#F6F8FB}\n.card h2{font-size:16px;font-weight:700;margin:0 0 14px;display:flex;align-items:center;gap:8px}\n.card h2 .sp{flex:1}\n.grid{display:grid;gap:14px}\n.g4{grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}\n.g2{grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}\n.kpi{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px}\n.kpi .v{font-size:32px;font-weight:800;margin-top:2px}\n.kpi .l{color:var(--mut);font-size:13px}\n.kpi .s{font-size:12px;color:var(--mut);margin-top:4px}\n/* tables */\n.tw{overflow:auto}\ntable{width:100%;border-collapse:collapse}\nth,td{padding:9px 10px;text-align:right;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}\nth{font-size:12px;color:var(--mut);font-weight:500;background:#fff;position:sticky;top:0}\ntd{border-bottom-color:#EEF2F7}\ntr.click{cursor:pointer}\ntr.click:hover td{background:#F5F8FD}\ntd.num,th.num{text-align:left;direction:ltr;font-variant-numeric:tabular-nums}\n.muted{color:var(--mut)}\n.small{font-size:12px}\n/* forms */\nlabel{display:block;font-size:13px;color:var(--mut);margin:0 0 4px}\ninput,select,textarea{width:100%;padding:10px 12px;border:1px solid #D3DBE7;border-radius:10px;background:#fff;color:var(--ink)}\ninput:focus,select:focus,textarea:focus{outline:3px solid #DCE6F7;border-color:var(--pri)}\ntextarea{min-height:90px;font-family:Consolas,monospace;direction:ltr;text-align:left}\n.f{margin-bottom:12px}\n.row{display:flex;gap:10px;align-items:end;flex-wrap:wrap}\n.row>*{flex:1;min-width:140px}\n.chk{display:flex;align-items:center;gap:8px;color:var(--ink);font-size:14px}\n.chk input{width:auto}\n.btn{display:inline-flex;align-items:center;gap:6px;padding:10px 18px;border-radius:10px;border:1px solid transparent;background:var(--pri);color:#fff;cursor:pointer;font-weight:700;white-space:nowrap;min-height:42px;box-sizing:border-box}\n.btn:hover{background:var(--pri2)}\n.btn.sec{background:#fff;color:var(--ink);border-color:#D3DBE7;font-weight:500}\n.btn.sec:hover{background:#F4F6FA}\n.btn.bad{background:#fff;color:var(--bad);border-color:#F3C3C3;font-weight:500}\n.btn.sm{padding:5px 12px;font-size:13px;min-height:32px}\n.btn.wa{background:#25d366}\n.btn:disabled{opacity:.5;cursor:default}\n.btns{display:flex;gap:8px;flex-wrap:wrap}\ntd .btns{flex-wrap:nowrap}\n/* status */\n.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--c-unknown);vertical-align:middle}\n.dot.ok{background:#16A34A;box-shadow:0 0 0 3px #dcfce7}\n.dot.bad{background:var(--bad);box-shadow:0 0 0 3px #fee2e2}\n.dot.off{background:#a3adb9}\n.tag{display:inline-block;padding:3px 10px;border-radius:20px;font-size:12px;font-weight:700;background:#EEF1F5;color:#3D4A5C}\n.tag.critical{background:#FEE2E2;color:#991B1B}\n.tag.warning{background:#FEF3C7;color:#92400E}\n.tag.info{background:#e0f2fe;color:#075985}\n.tag.ok{background:#dcfce7;color:#166534}\n.tag.blue{background:#dbeafe;color:#1e40af}\n/* toner */\n.toners{display:flex;gap:6px;align-items:end}\n.tn{width:12px;height:28px;border-radius:3px;background:#EDF1F6;position:relative;overflow:hidden}\n.tn i{position:absolute;bottom:0;left:0;right:0;display:block}\n.tn.low{box-shadow:0 0 0 2px #FCA5A5}\n.tbar{display:flex;align-items:center;gap:10px;margin:8px 0}\n.tbar .name{width:120px;font-size:13px}\n.sup-h{font-size:12px;font-weight:700;color:var(--mut);margin:14px 0 6px}.sup-h:first-child{margin-top:0}\n.walkreq{display:flex;gap:10px;align-items:center;margin-top:14px;flex-wrap:wrap}\n.tbar .bar{flex:1;height:14px;border-radius:7px;background:#eef1f5;overflow:hidden}\n.tbar .bar i{display:block;height:100%}\n.tbar .pct{width:110px;font-size:13px;text-align:left;direction:ltr}\n/* auth */\n.auth{max-width:420px;margin:7vh auto;padding:0 16px}\n.auth .card{padding:28px;border-radius:16px;box-shadow:0 10px 30px rgba(19,41,75,.06)}\n.auth h1{font-size:22px;font-weight:800;margin:0 0 4px;text-align:center}\n.auth h1+p{text-align:center}\n.auth .logo{display:flex;align-items:center;justify-content:center;gap:12px;margin-bottom:22px}\n.auth .logo small{display:block;font-size:12px;color:var(--mut);margin-top:4px;text-align:left}\n.links{display:flex;justify-content:space-between;margin-top:14px;font-size:14px}\n/* misc */\n#toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);z-index:100;display:grid;gap:8px}\n#toast div{background:#13294B;color:#fff;padding:11px 18px;border-radius:10px;box-shadow:0 6px 20px rgba(0,0,0,.2);font-size:14px}\n#toast div.e{background:var(--bad)}\n.modal-bg{position:fixed;inset:0;background:rgba(15,23,42,.45);display:flex;align-items:flex-start;justify-content:center;z-index:50;padding:6vh 12px;overflow:auto}\n.modal{background:#fff;border-radius:14px;width:100%;max-width:520px;padding:22px}\n.modal h3{margin:0 0 14px;font-size:18px}\n.modal .foot{display:flex;gap:8px;justify-content:flex-start;margin-top:16px}\n.empty{text-align:center;color:var(--mut);padding:26px}\n.banner{background:#FFF8E6;border:1px solid #F7D27A;color:#7A4B00;border-radius:12px;padding:11px 14px;margin-bottom:14px;display:flex;gap:10px;align-items:center}\n.banner.blue{background:#eff6ff;border-color:#bfdbfe;color:#1e40af}\n.code{font-family:Consolas,monospace;direction:ltr;background:#f3f5f8;padding:2px 6px;border-radius:5px;font-size:13px}\n.chart{width:100%;height:auto;display:block}\n.hbar{display:flex;align-items:center;gap:8px;margin:6px 0;font-size:13px}\n.hbar .n{width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.hbar .b{flex:1;background:#eef1f5;border-radius:6px;height:18px;overflow:hidden}\n.hbar .b i{display:block;height:100%;background:var(--pri);border-radius:6px}\n.hbar:first-of-type .b i{background:var(--amber)}\n.hbar .v{width:80px;text-align:left;direction:ltr;font-variant-numeric:tabular-nums}\n.delta{color:#15803D;font-weight:700}\n.drop{border:2px dashed #C9D3E3;border-radius:14px;padding:30px;text-align:center;color:var(--mut);cursor:pointer;display:flex;flex-direction:column;align-items:center;gap:8px}\n.drop.over{border-color:var(--pri);background:#f0f6ff}\n@media print{.side,.mobbar,.top .btns,.noprint{display:none!important}.shell{display:block}.card{border:0}}\n\n.main .card.callc{padding-inline-start:14px}\n.cphotos{display:inline-flex;gap:8px;flex-wrap:wrap;margin:6px 0}.cphotos img{width:84px;height:84px;object-fit:cover;border-radius:10px;border:1px solid var(--line);display:block}\n/* ---------- MiroDesk additions ---------- */\n.ctx{position:fixed;z-index:60;background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:0 12px 32px rgba(15,27,45,.18);padding:6px;min-width:210px}\n.ctx button{display:flex;align-items:center;gap:10px;width:100%;background:none;border:0;padding:9px 12px;border-radius:8px;cursor:pointer;color:var(--ink);font-size:14px;text-align:right}\n.ctx button:hover{background:#F2F5FA}\n.ctx button.pri{font-weight:700;color:var(--pri)}\n.ctx button.pri .ic{color:var(--print)}\n.ctx button.bad{color:var(--bad)}\n.ctx hr{border:0;border-top:1px solid var(--line);margin:4px 6px}\n.ctx .h{font-size:12px;color:var(--mut);padding:6px 12px 4px}\n.mbar{display:inline-flex;align-items:center;gap:6px;min-width:110px}\n.mbar .b{flex:1;height:8px;border-radius:4px;background:#EEF1F5;overflow:hidden;min-width:60px}\n.mbar .b i{display:block;height:100%;background:var(--omni);border-radius:4px}\n.mbar.warn .b i{background:var(--amber)}\n.mbar.bad .b i{background:var(--bad)}\n.mbar span{font-size:12px;direction:ltr;color:var(--mut);width:34px;text-align:left}\n.specs{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:2px 28px}\n.specs div{display:flex;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px solid #EEF2F7;font-size:14px}\n.specs div span{color:var(--mut)}\n.specs div b{font-weight:500;text-align:left;direction:ltr;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.hwgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}\n.hwbox{background:#F6F8FB;border-radius:14px;padding:14px 16px}\n.hwbox h3{font-size:14px;margin:0 0 8px;display:flex;align-items:center;gap:8px;color:var(--pri)}\n.hwbox .row2{display:flex;justify-content:space-between;gap:10px;font-size:13px;padding:4px 0}\n.hwbox .row2 span{color:var(--mut)}\n.hwbox .row2 b{font-weight:500;direction:ltr;text-align:left}\n.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:4px 0 0;flex-wrap:wrap}\n.tabs a{padding:10px 14px;color:var(--mut);border-bottom:2px solid transparent;font-weight:500}\n.tabs a.on{color:var(--pri);border-bottom-color:var(--print);font-weight:700}\n.rd{display:grid;gap:10px}\n.rd .id{font-family:OmniWM,Poppins,\"Segoe UI\",sans-serif;font-size:30px;direction:ltr;text-align:center;letter-spacing:.06em;color:var(--pri)}\n.rd .pw{display:flex;gap:8px;align-items:center;justify-content:center}\n.wm-prev{position:relative;height:210px;border-radius:12px;background:linear-gradient(135deg,#1f4e8c,#3a7bd5 55%,#6aa6f0);overflow:hidden}\n.wm-prev .w{position:absolute;color:#fff;font-size:12px;line-height:1.35;display:flex;gap:8px;align-items:center;text-shadow:0 1px 2px rgba(0,0,0,.35)}\n.wm-prev .w img{max-height:34px;max-width:90px}\n.wm-prev .w.br{bottom:32px;right:14px}.wm-prev .w.bl{bottom:32px;left:14px}.wm-prev .w.tr{top:14px;right:14px}.wm-prev .w.tl{top:14px;left:14px}\n.wm-prev .task{position:absolute;bottom:0;left:0;right:0;height:22px;background:rgba(10,20,40,.55)}\n.chip{display:inline-flex;align-items:center;gap:6px;background:#EEF1F5;border-radius:20px;padding:3px 10px;font-size:12px;color:#3D4A5C}\n.ltr{direction:ltr;unicode-bidi:embed}\ntr.ctxable td:first-child{position:relative}\ntd.wrap{white-space:normal;min-width:220px}\n.mbar{min-width:84px}.mbar .b{min-width:38px}\n@media (max-width:1400px){.hide-md{display:none}}\n\n/* policy editor */\n.modal.wide{max-width:760px;width:calc(100vw - 32px)}\n.pol .sup-h:first-child{margin-top:0}\n.opts{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}\n.opt{display:flex;flex-direction:column;gap:4px;border:1px solid var(--line,#E3E8F1);border-radius:12px;padding:10px 12px;cursor:pointer;background:#fff;transition:border-color .15s,background .15s}\n.opt input{position:absolute;opacity:0;pointer-events:none}\n.opt b{font-size:14px}\n.opt span{font-size:12px;color:#64748B;line-height:1.4}\n.opt.on{border-color:#1D6FE0;background:#EEF5FF;box-shadow:0 0 0 1px #1D6FE0 inset}\n.opt.bad.on{border-color:#DC2626;background:#FEF2F2;box-shadow:0 0 0 1px #DC2626 inset}\n.cats{display:flex;flex-wrap:wrap;gap:6px 18px;margin-bottom:10px}\ntextarea{width:100%;box-sizing:border-box;border:1px solid #D3DBE7;border-radius:10px;padding:8px 10px;font:13px/1.5 ui-monospace,Consolas,monospace;resize:vertical}\n.cphotos{display:inline-flex;gap:8px;flex-wrap:wrap;margin:6px 0}.cphotos img{width:84px;height:84px;object-fit:cover;border-radius:10px;border:1px solid var(--line);display:block}\n.hp-pill{display:inline-block;min-width:34px;text-align:center;color:#fff;font-weight:800;font-size:12px;border-radius:20px;padding:2px 8px}\n.card.health{display:flex;gap:22px;align-items:center;flex-wrap:wrap}.card.health .hg{text-align:center}.card.health .hl{font-weight:800;font-size:14px;margin-top:-4px}\n.card.health .hr{flex:1;min-width:220px}.card.health ul{margin:0;padding:0 18px 0 0;line-height:1.9}\n.card.isolated{display:flex;gap:16px;align-items:center;justify-content:space-between;flex-wrap:wrap;background:#FDECEC;border:1px solid #F4B4B4;color:#8A1C1C}.card.isolated>div{flex:1;min-width:240px}\n"},"/app.js":{"type":"application/javascript; charset=utf-8","body":"/* MiroDesk by Mirotech Solutions – management panel (same look as OmniPrint) */\n(() => {\n'use strict';\nconst $ = (s, el = document) => el.querySelector(s);\nconst $$ = (s, el = document) => [...el.querySelectorAll(s)];\nconst esc = (s) => String(s ?? '').replace(/[&<>\"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' })[c]);\nconst fmt = (n, d = 0) => (n === null || n === undefined || n === '' ? '—' : Number(n).toLocaleString('he-IL', { maximumFractionDigits: d }));\nconst DAY = 86400;\nconst verGt = (a, b) => { const x = String(a || '').split('.').map(Number), y = String(b || '').split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };\nconst nowS = () => Math.floor(Date.now() / 1000);\nconst dt = (t) => (t ? new Date(t * 1000).toLocaleString('he-IL', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' }) : '—');\nconst ago = (t) => {\n  if (!t) return 'אף פעם';\n  const s = nowS() - t;\n  if (s < 90) return 'עכשיו';\n  if (s < 3600) return `לפני ${Math.round(s / 60)} דק׳`;\n  if (s < DAY) return `לפני ${Math.round(s / 3600)} שע׳`;\n  return `לפני ${Math.round(s / DAY)} ימים`;\n};\nconst SEV_HE = { critical: 'קריטי', warning: 'אזהרה', info: 'מידע' };\nconst ROLE_HE = { admin: 'מנהל', tech: 'טכנאי' };\nconst SW_HE = { added: 'הותקנה', removed: 'הוסרה', updated: 'עודכנה' };\nconst POS_HE = { br: 'ימין למטה', bl: 'שמאל למטה', tr: 'ימין למעלה', tl: 'שמאל למעלה' };\n\n// ---------- icons & logo ----------\nconst ICONS = {\n  dash: 'M3 13h8V3H3zM13 21h8v-6h-8zM13 3v8h8V3zM3 21h8v-4H3z', customers: 'M3 21V7l9-4 9 4v14M9 21v-6h6v6',\n  devices: 'M2 4h20v12H2zM8 20h8M12 16v4', alerts: 'M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0',\n  software: 'M21 16V8l-9-5-9 5v8l9 5zM3.3 7L12 12l8.7-5M12 22V12',\n  team: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8',\n  audit: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', settings: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',\n  logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9', menu: 'M3 6h18M3 12h18M3 18h18',\n  remote: 'M2 4h20v12H2zM8 20h8M12 16v4M9 8l-2 2 2 2M15 8l2 2-2 2', info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01',\n  refresh: 'M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15',\n  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z', trash: 'M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6',\n  msg: 'M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z', key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zM15.5 7.5l3 3L22 7l-3-3',\n  copy: 'M9 9h13v13H9zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1', link: 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7',\n  cpu: 'M4 4h16v16H4zM9 9h6v6H9zM9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3', ram: 'M2 7h20v10H2zM6 7v10M10 7v10M14 7v10M18 7v10',\n  disk: 'M22 12H2M5.5 5h13L22 12v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6zM6 16h.01M10 16h.01', net: 'M5 12.6a10 10 0 0 1 14 0M8.5 16.1a5 5 0 0 1 7 0M2 8.8a15 15 0 0 1 20 0M12 20h.01',\n  board: 'M3 3h18v18H3zM7 7h4v4H7zM15 7h2M15 11h2M7 15h10', screen: 'M2 3h20v14H2zM8 21h8M12 17v4', battery: 'M1 7h18v10H1zM23 11v2M5 10v4', gpu: 'M2 6h20v12H2zM6 18v3M10 18v3M7 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0M14 10h4v4h-4z',\n  wa: 'M3 21l1.7-5A8.5 8.5 0 1 1 8 19.4zM9 9.5c0 3 2.5 5.5 5.5 5.5l1.3-1.3-2-1-1 .8a4 4 0 0 1-2.3-2.3l.8-1-1-2z', mail: 'M4 4h16v16H4zM22 6l-10 7L2 6',\n  calls: 'M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-2.5z', phone: 'M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.7 2z',\n  user: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', note: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M16 13H8M16 17H8', pin: 'M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0zM12 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',\n  hand: 'M18 11V6a2 2 0 0 0-4 0M14 10V4a2 2 0 0 0-4 0v2M10 10.5V6a2 2 0 0 0-4 0v8M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.9-6-2.4l-3.6-3.6a2 2 0 0 1 2.8-2.8L7 15', check: 'M20 6L9 17l-5-5', mobile: 'M5 2h14v20H5zM12 18h.01',\n  plus: 'M12 5v14M5 12h14', search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3', lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4',\n};\nconst I = (name, size = 18) => `<svg class=\"ic\" width=\"${size}\" height=\"${size}\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"${ICONS[name] || ''}\"/></svg>`;\n// MiroDesk app icon (brand/mirodesk-icon.svg): gradient monitor with gear + screwdriver. bg=null → no tile (navy surfaces only)\nlet _lg = 0;\nconst LOGO_ICON = (size = 40, bg = '#11243E') => { const g = 'lg' + (++_lg); return `<svg width=\"${size}\" height=\"${size}\" viewBox=\"0 0 512 512\" aria-hidden=\"true\">${bg ? `<rect width=\"512\" height=\"512\" rx=\"112\" fill=\"${bg}\"/>` : ''}<defs> <linearGradient id=\"${g}a\" x1=\"0%\" y1=\"0%\" x2=\"100%\" y2=\"0%\"> <stop offset=\"0%\" stop-color=\"#2596FF\"/> <stop offset=\"50%\" stop-color=\"#5889C8\"/> <stop offset=\"100%\" stop-color=\"#FF8319\"/> </linearGradient> <linearGradient id=\"${g}b\" gradientUnits=\"userSpaceOnUse\" x1=\"64\" y1=\"0\" x2=\"448\" y2=\"0\"> <stop offset=\"0%\" stop-color=\"#2596FF\"/> <stop offset=\"50%\" stop-color=\"#5889C8\"/> <stop offset=\"100%\" stop-color=\"#FF8319\"/> </linearGradient> </defs> <rect x=\"64\" y=\"88\" width=\"384\" height=\"256\" rx=\"24\" ry=\"24\" fill=\"none\" stroke=\"url(#${g}a)\" stroke-width=\"18\" stroke-linejoin=\"round\"/> <line x1=\"64\" y1=\"296\" x2=\"448\" y2=\"296\" stroke=\"url(#${g}b)\" stroke-width=\"16\"/> <path d=\"M 212 344 C 212 380, 196 404, 168 416 L 344 416 C 316 404, 300 380, 300 344\" fill=\"none\" stroke=\"url(#${g}a)\" stroke-width=\"18\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/> <g transform=\"translate(226, 192)\" fill=\"none\" stroke=\"#FFFFFF\" stroke-width=\"11\" stroke-linecap=\"round\" stroke-linejoin=\"round\"> <circle cx=\"0\" cy=\"0\" r=\"20\"/> <path d=\"M -8 -48 L 8 -48 L 11 -36 A 38 38 0 0 1 22 -31 L 33 -37 L 44 -26 L 37 -15 A 38 38 0 0 1 42 -4 L 54 -1 L 54 15 L 42 18 A 38 38 0 0 1 37 29 L 44 40 L 33 51 L 22 44 A 38 38 0 0 1 11 49 L 8 61 L -8 61 L -11 49 A 38 38 0 0 1 -22 44 L -33 51 L -44 40 L -37 29 A 38 38 0 0 1 -42 18 L -54 15 L -54 -1 L -42 -4 A 38 38 0 0 1 -37 -15 L -44 -26 L -33 -37 L -22 -31 A 38 38 0 0 1 -11 -36 Z\" transform=\"translate(0, -6.5) scale(0.88)\"/> </g> <g transform=\"translate(278, 192) rotate(45)\" fill=\"none\" stroke=\"#FFFFFF\" stroke-width=\"11\" stroke-linecap=\"round\" stroke-linejoin=\"round\"> <rect x=\"-12\" y=\"6\" width=\"24\" height=\"48\" rx=\"10\" fill=\"#11243E\" stroke=\"#FFFFFF\" stroke-width=\"11\"/> <line x1=\"0\" y1=\"6\" x2=\"0\" y2=\"-42\"/> <polygon points=\"-5,-42 5,-42 3,-54 -3,-54\" fill=\"#FFFFFF\" stroke=\"#FFFFFF\" stroke-width=\"4\"/> </g></svg>`; };\nconst WORDMARK = (color = '#13294B', size = 19) => `<span class=\"wm${/^#(fff|ffffff|c9d3e3)$/i.test(color) ? ' dk' : ''}\" dir=\"ltr\" style=\"font-size:${size}px\"><span class=\"o\">Miro</span><span class=\"p\">Desk</span></span>`;\n\nlet ME = null;\n\n// ---------- api ----------\nasync function api(path, opts = {}) {\n  const o = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };\n  if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers['content-type'] = 'application/json'; }\n  const r = await fetch(path, o);\n  let j = {};\n  try { j = await r.json(); } catch {}\n  if (r.status === 401 && !path.startsWith('/api/auth')) { ME = null; go('/login'); throw new Error('נדרשת התחברות'); }\n  if (!r.ok) { const e = new Error(j.error || 'שגיאה'); e.data = j; throw e; }\n  return j;\n}\nfunction toast(msg, isErr) {\n  const d = document.createElement('div');\n  d.textContent = msg;\n  if (isErr) d.className = 'e';\n  $('#toast').appendChild(d);\n  setTimeout(() => d.remove(), isErr ? 6000 : 3500);\n}\nconst fail = (e) => toast(e.message || String(e), true);\nfunction modal(title, inner, onOk, okText = 'שמירה') {\n  const bg = document.createElement('div');\n  bg.className = 'modal-bg';\n  bg.innerHTML = `<div class=\"modal\"><h3>${esc(title)}</h3><div class=\"mb\">${inner}</div>\n    <div class=\"foot\">${onOk ? `<button class=\"btn ok\">${esc(okText)}</button>` : ''}<button class=\"btn sec cancel\">${onOk ? 'ביטול' : 'סגירה'}</button></div></div>`;\n  document.body.appendChild(bg);\n  const close = () => bg.remove();\n  bg.addEventListener('click', (e) => { if (e.target === bg) close(); });\n  $('.cancel', bg).onclick = close;\n  if (onOk) {\n    $('.ok', bg).onclick = async () => {\n      const b = $('.ok', bg);\n      b.disabled = true;\n      try { if ((await onOk(bg)) !== false) close(); } catch (e) { fail(e); } finally { b.disabled = false; }\n    };\n  }\n  const f = $('input,select,textarea', bg);\n  if (f) f.focus();\n  return bg;\n}\nconst confirmBox = (text, okText = 'אישור') => new Promise((res) => {\n  const m = modal('אישור', `<p>${esc(text)}</p>`, () => { res(true); }, okText);\n  $('.cancel', m).addEventListener('click', () => res(false));\n});\nconst form = (root) => { const o = {}; $$('[name]', root).forEach((el) => { o[el.name] = el.type === 'checkbox' ? el.checked : el.value.trim(); }); return o; };\nconst copy = async (text, what = 'הועתק') => { try { await navigator.clipboard.writeText(text); toast(what); } catch { prompt('העתקה:', text); } };\n\n// ---------- router ----------\nfunction go(p) { if (location.hash !== '#' + p) location.hash = '#' + p; else route(); }\nfunction parseHash() {\n  const h = location.hash.slice(1) || '/';\n  const [path, qs] = h.split('?');\n  return { path, q: new URLSearchParams(qs || '') };\n}\nconst ROUTES = [];\nconst on = (re, fn, opts = {}) => ROUTES.push({ re, fn, ...opts });\nasync function route() {\n  closeCtx();\n  const { path, q } = parseHash();\n  for (const r of ROUTES) {\n    const m = path.match(r.re);\n    if (!m) continue;\n    if (r.public) return r.fn(m, q);\n    if (!ME) { try { ME = await api('/api/me'); } catch { return go('/login'); } }\n    if (r.admin && ME.user.role !== 'admin') return go('/');\n    shell(r.nav || '');\n    const main = $('#main');\n    main.innerHTML = '<div class=\"boot\">טוען…</div>';\n    try { await r.fn(m, q, main); } catch (e) { if (e.message !== 'נדרשת התחברות') main.innerHTML = `<div class=\"card empty\">${esc(e.message)}</div>`; }\n    return;\n  }\n  go('/');\n}\nwindow.addEventListener('hashchange', route);\n\n// ---------- shell ----------\nfunction shell(active) {\n  if (!$('.shell')) {\n    const u = ME.user;\n    const navItem = (k, href, icon, text) => `<a href=\"#${href}\" data-k=\"${k}\">${I(icon)}<span>${text}</span></a>`;\n    const initials = (u.name || u.email).trim().split(/\\s+/).map((w) => w[0]).slice(0, 2).join('');\n    $('#app').innerHTML = `\n    <div class=\"mobbar\"><button id=\"mb\" aria-label=\"תפריט\">${I('menu', 22)}</button>${LOGO_ICON(30, null)}${WORDMARK('#FFFFFF', 17)}</div>\n    <div class=\"shell\">\n      <aside class=\"side\" id=\"side\">\n        <div class=\"brand\">${LOGO_ICON(40, '#fff0')}<div>${WORDMARK('#FFFFFF', 19)}<small dir=\"ltr\">by Mirotech Solutions</small></div></div>\n        <nav class=\"nav\">\n          ${navItem('dash', '/', 'dash', 'לוח בקרה')}\n          ${navItem('customers', '/customers', 'customers', 'לקוחות')}\n          ${navItem('devices', '/devices', 'devices', 'מחשבים')}\n          ${navItem('calls', '/calls', 'calls', 'קריאות שירות')}\n          ${navItem('alerts', '/alerts', 'alerts', 'התראות')}\n          ${navItem('software', '/software', 'software', 'חיפוש תוכנות')}\n          <div class=\"sep\">חשבון</div>\n          ${u.role === 'admin' ? navItem('team', '/team', 'team', 'צוות וטכנאים') : ''}\n          ${u.role === 'admin' ? navItem('audit', '/audit', 'audit', 'יומן פעולות') : ''}\n          ${navItem('settings', '/settings', 'settings', 'הגדרות')}\n        </nav>\n        <div class=\"me\"><div class=\"av\">${esc(initials)}</div><div class=\"who\"><b>${esc(u.name || u.email)}</b><span>${ROLE_HE[u.role] || ''}</span></div>\n          <a href=\"#\" id=\"logout\" aria-label=\"יציאה\" title=\"יציאה\">${I('logout')}</a></div>\n      </aside>\n      <main class=\"main\"><div id=\"secb\"></div><div id=\"main\"></div></main>\n    </div>`;\n    $('#logout').onclick = async (e) => { e.preventDefault(); await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); ME = null; $('#app').innerHTML = ''; go('/login'); };\n    $('#mb').onclick = () => $('#side').classList.toggle('open');\n  }\n  $$('.nav a[data-k]').forEach((a) => a.classList.toggle('on', a.dataset.k === active));\n  $('#side').classList.remove('open');\n  $('#secb').innerHTML = ME.user.role === 'admin' && !ME.user.totp\n    ? `<div class=\"banner\">${I('lock')} מומלץ מאוד להפעיל אימות דו-שלבי לחשבון המנהל – יש לו גישת שליטה מרחוק לכל המחשבים. <a href=\"#/settings\">להפעלה</a></div>` : '';\n  refreshAlertBadge();\n  refreshCallsBadge();\n}\nasync function refreshAlertBadge() {\n  try {\n    const { kpi } = await api('/api/dashboard');\n    const a = $('.nav a[data-k=\"alerts\"]');\n    if (!a) return;\n    let b = $('.badge', a);\n    if (!kpi.alerts) { if (b) b.remove(); return; }\n    if (!b) { b = document.createElement('span'); b.className = 'badge'; a.appendChild(b); }\n    b.textContent = kpi.alerts;\n  } catch {}\n}\nasync function refreshCallsBadge() {\n  try {\n    const { calls } = await api('/api/calls?status=active');\n    const a = $('.nav a[data-k=\"calls\"]');\n    if (!a) return;\n    let b = $('.badge', a);\n    if (!calls.length) { if (b) b.remove(); return; }\n    if (!b) { b = document.createElement('span'); b.className = 'badge'; a.appendChild(b); }\n    b.textContent = calls.length;\n  } catch {}\n}\nconst top = (title, actions = '') => `<div class=\"top\"><h1>${title}</h1><div class=\"btns\">${actions}</div></div>`;\n\n// ---------- widgets ----------\nconst onlineDot = (d) => `<span class=\"dot ${d.online ? 'ok' : d.last_seen ? 'bad' : 'off'}\" title=\"${d.online ? 'מחובר' : 'לא מחובר · ' + ago(d.last_seen)}\"></span>`;\nconst devName = (d) => esc(d.label || d.hostname || 'מחשב חדש');\nfunction mbar(pct) {\n  if (pct === null || pct === undefined) return '<span class=\"muted\">—</span>';\n  const p = Math.max(0, Math.min(100, Math.round(pct)));\n  return `<span class=\"mbar ${p >= 90 ? 'bad' : p >= 75 ? 'warn' : ''}\"><span class=\"b\"><i style=\"width:${p}%\"></i></span><span>${p}%</span></span>`;\n}\nfunction diskBar(d) {\n  if (!d.disk_total_gb) return '<span class=\"muted\">—</span>';\n  const used = 100 - (d.disk_free_gb / d.disk_total_gb) * 100;\n  return `<span title=\"${fmt(d.disk_free_gb)}GB פנוי\">${mbar(used)}</span>`;\n}\nfunction lineChart(points, keys, h = 160) {\n  if (!points.length) return '<div class=\"empty\">אין עדיין נתונים מ-24 השעות האחרונות</div>';\n  const W = 720, P = 26;\n  const t0 = points[0].ts, t1 = points[points.length - 1].ts || t0 + 1;\n  const X = (t) => P + ((t - t0) / Math.max(1, t1 - t0)) * (W - P * 2);\n  const Y = (v) => h - P - (Math.max(0, Math.min(100, v)) / 100) * (h - P * 2);\n  const colors = { cpu: '#1D6FE0', ram: '#F7801A' };\n  const lines = keys.map((k) => `<polyline fill=\"none\" stroke=\"${colors[k]}\" stroke-width=\"2\" points=\"${points.filter((p) => p[k] != null).map((p) => `${X(p.ts).toFixed(1)},${Y(p[k]).toFixed(1)}`).join(' ')}\"/>`).join('');\n  const grid = [0, 50, 100].map((v) => `<line x1=\"${P}\" x2=\"${W - P}\" y1=\"${Y(v)}\" y2=\"${Y(v)}\" stroke=\"#E3E8F1\"/><text x=\"${P - 6}\" y=\"${Y(v) + 4}\" font-size=\"10\" fill=\"#5B6B82\" text-anchor=\"end\">${v}%</text>`).join('');\n  return `<svg class=\"chart\" viewBox=\"0 0 ${W} ${h}\" dir=\"ltr\">${grid}${lines}</svg>\n    <div class=\"small muted\" style=\"display:flex;gap:14px;justify-content:center\"><span><b style=\"color:#1D6FE0\">━</b> מעבד</span><span><b style=\"color:#F7801A\">━</b> זיכרון</span></div>`;\n}\nfunction alertsTable(list, withCustomer = true) {\n  if (!list.length) return '<div class=\"empty\">אין התראות פתוחות 🎉</div>';\n  return `<div class=\"tw\"><table><thead><tr><th>חומרה</th>${withCustomer ? '<th>לקוח</th>' : ''}<th>מחשב</th><th>התראה</th><th>מאז</th><th></th></tr></thead><tbody>\n    ${list.map((a) => `<tr><td><span class=\"tag ${a.severity}\">${SEV_HE[a.severity] || a.severity}</span></td>\n      ${withCustomer ? `<td><a href=\"#/customers/${a.customer_id}\">${esc(a.customer)}</a></td>` : ''}\n      <td><a href=\"#/devices/${a.device_id}\">${esc(a.label || a.hostname || 'מחשב')}</a></td><td class=\"wrap\">${esc(a.message)}</td><td class=\"muted\">${a.resolved_at ? 'נסגרה ' + ago(a.resolved_at) : ago(a.started_at)}</td>\n      <td>${a.resolved_at ? '' : `<div class=\"btns\"><button class=\"btn sm\" data-remote=\"${a.device_id}\">${I('remote', 15)} שליטה</button><button class=\"btn sm sec\" data-close=\"${a.id}\">סגור</button></div>`}</td></tr>`).join('')}\n    </tbody></table></div>`;\n}\nfunction bindAlerts(root, reload) {\n  $$('[data-close]', root).forEach((b) => (b.onclick = async () => { try { await api(`/api/alerts/${b.dataset.close}/close`, { method: 'POST' }); reload(); } catch (e) { fail(e); } }));\n  $$('[data-remote]', root).forEach((b) => (b.onclick = () => remoteControl(+b.dataset.remote)));\n}\n\n// ---------- devices table + right-click menu ----------\n// ---------- health gauge ----------\nconst HEALTH = { good: ['#15803D', 'תקין'], fair: ['#D97706', 'דורש תשומת לב'], bad: ['#B91C1C', 'דורש טיפול'] };\nfunction healthGauge(h, size = 150) {\n  if (!h) return '';\n  const [col] = HEALTH[h.level] || HEALTH.good;\n  const r = 54, c = Math.PI * r, val = Math.max(0, Math.min(100, h.score)) / 100;\n  return `<svg width=\"${size}\" height=\"${size * 0.62}\" viewBox=\"0 0 140 86\" role=\"img\" aria-label=\"בריאות ${h.score} מתוך 100\">\n    <path d=\"M16 74 A54 54 0 0 1 124 74\" fill=\"none\" stroke=\"#E3E8F1\" stroke-width=\"13\" stroke-linecap=\"round\"/>\n    <path d=\"M16 74 A54 54 0 0 1 124 74\" fill=\"none\" stroke=\"${col}\" stroke-width=\"13\" stroke-linecap=\"round\" stroke-dasharray=\"${(c * val).toFixed(1)} ${c.toFixed(1)}\"/>\n    <text x=\"70\" y=\"66\" text-anchor=\"middle\" font-size=\"30\" font-weight=\"800\" fill=\"#0F1B2D\">${h.score}</text></svg>`;\n}\nconst healthPill = (h) => h ? `<span class=\"hp-pill\" style=\"background:${HEALTH[h.level][0]}\" title=\"${esc(HEALTH[h.level][1] + (h.reasons.length ? ': ' + h.reasons.map((x) => x.why).join(' · ') : ''))}\">${h.score}</span>` : '';\nfunction devicesTable(list, withCustomer = true) {\n  if (!list.length) return '<div class=\"empty\">אין עדיין מחשבים. שלחו ללקוח את קישור ההתקנה מכרטיס הלקוח.</div>';\n  return `<div class=\"tw\"><table><thead><tr><th></th><th>מחשב</th>${withCustomer ? '<th>לקוח</th>' : ''}<th>משתמש</th><th class=\"hide-md\">מערכת הפעלה</th><th>מעבד</th><th>זיכרון</th><th>דיסק</th><th>בריאות</th><th>RustDesk ID</th><th>דיווח אחרון</th><th></th></tr></thead><tbody>\n    ${list.map((d) => `<tr class=\"click ctxable\" data-dev=\"${d.id}\">\n      <td>${onlineDot(d)}</td><td><b>${devName(d)}</b>${d.pol_status && d.pol_status.lock && d.pol_status.lock !== 'off' ? ` <span class=\"tag warning\" title=\"${esc(LOCK_HE[d.pol_status.lock])}\">${I('lock', 11)}</span>` : ''}${d.label && d.hostname ? `<div class=\"small muted ltr\">${esc(d.hostname)}</div>` : ''}</td>\n      ${withCustomer ? `<td>${esc(d.customer)}</td>` : ''}\n      <td class=\"small\">${esc(d.logged_user || '—')}</td><td class=\"small hide-md\">${esc((d.os || '—').replace('Microsoft ', ''))}</td>\n      <td>${mbar(d.cpu_pct)}</td><td>${mbar(d.ram_pct)}</td><td>${diskBar(d)}</td><td>${healthPill(d.health)}</td>\n      <td class=\"num\">${d.rd_id ? `<span class=\"code\">${esc(d.rd_id)}</span>` : '<span class=\"muted\">—</span>'}</td>\n      <td class=\"muted small\">${ago(d.last_seen)}${d.alerts ? ` <span class=\"tag warning\">${d.alerts}</span>` : ''}</td>\n      <td><button class=\"btn sm sec\" data-menu=\"${d.id}\" aria-label=\"פעולות\">⋮</button></td></tr>`).join('')}\n    </tbody></table></div>\n    <p class=\"small muted\" style=\"margin-top:10px\">טיפ: קליק ימני על מחשב פותח את תפריט הפעולות, כולל שליטה מרחוק.</p>`;\n}\nconst MOBILE = matchMedia('(pointer: coarse)').matches && innerWidth < 900;\nlet CTX = null;\nfunction closeCtx() { if (CTX) { CTX.remove(); CTX = null; } }\ndocument.addEventListener('click', (e) => { if (CTX && !CTX.contains(e.target)) closeCtx(); });\ndocument.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeCtx(); });\nwindow.addEventListener('scroll', closeCtx, true);\nfunction deviceMenu(dev, x, y, reload) {\n  closeCtx();\n  const admin = ME.user.role === 'admin';\n  const m = document.createElement('div');\n  m.className = 'ctx';\n  m.innerHTML = `<div class=\"h\">${devName(dev)}</div>\n    <button class=\"pri\" data-a=\"remote\">${I('remote')} שליטה מרחוק</button>\n    <button data-a=\"open\">${I('info')} פרטי המחשב</button>\n    <hr>\n    <button data-a=\"refresh\">${I('refresh')} רענון מלאי חומרה ותוכנה</button>\n    <button data-a=\"message\">${I('msg')} שליחת הודעה למשתמש</button>\n    <button data-a=\"rename\">${I('edit')} שינוי שם תצוגה</button>\n    <button data-a=\"copy\">${I('copy')} העתקת RustDesk ID</button>\n    <hr>\n    ${(dev.override && dev.override.lock ? dev.override.lock : dev.pol_status && dev.pol_status.lock) === 'full' ? `<button data-a=\"unlocknet\">${I('lock')} שחרור האינטרנט</button>` : `<button data-a=\"locknet\">${I('lock')} נעילת אינטרנט</button>`}\n    <button data-a=\"policy\">${I('edit')} סינון והגנה…</button>\n    <button data-a=\"update\">${I('refresh')} עדכון גרסת הסוכן</button>\n    ${admin ? `<button data-a=\"ucode\">${I('lock')} קוד הסרה חד-פעמי</button>` : ''}\n    ${admin ? `<hr><button class=\"bad\" data-a=\"remove\">${I('trash')} הסרת המחשב</button>` : ''}`;\n  document.body.appendChild(m);\n  const r = m.getBoundingClientRect();\n  m.style.left = Math.max(8, Math.min(x, innerWidth - r.width - 8)) + 'px';\n  m.style.top = Math.max(8, Math.min(y, innerHeight - r.height - 8)) + 'px';\n  CTX = m;\n  m.onclick = async (e) => {\n    const b = e.target.closest('button[data-a]');\n    if (!b) return;\n    closeCtx();\n    try { await deviceAction(b.dataset.a, dev, reload); } catch (er) { fail(er); }\n  };\n}\nasync function deviceAction(a, dev, reload) {\n  if (a === 'remote') return remoteControl(dev.id);\n  if (a === 'open') return go(`/devices/${dev.id}`);\n  if (a === 'refresh') { await api(`/api/devices/${dev.id}/refresh`, { method: 'POST' }); return toast('המלאי יתעדכן בדיווח הבא של המחשב'); }\n  if (a === 'policy') return go(`/devices/${dev.id}?t=pol`);\n  if (a === 'ucode') return uninstallCodeBox(dev);\n  if (a === 'update') { await api(`/api/devices/${dev.id}/update`, { method: 'POST' }); return toast('המחשב יתעדכן לגרסה האחרונה בדיווח הבא'); }\n  if (a === 'locknet') {\n    if (!(await confirmBox(`לנעול את האינטרנט ב-${dev.label || dev.hostname}? רק התמיכה והרשת המקומית יעבדו.`, 'נעילה'))) return;\n    await api(`/api/devices/${dev.id}/policy`, { method: 'PUT', body: { policy: { lock: 'full' } } }); toast('האינטרנט יינעל בדיווח הבא של המחשב'); return reload && reload();\n  }\n  if (a === 'unlocknet') { await api(`/api/devices/${dev.id}/policy`, { method: 'PUT', body: { policy: { lock: 'off' } } }); toast('האינטרנט ישוחרר בדיווח הבא של המחשב'); return reload && reload(); }\n  if (a === 'copy') return dev.rd_id ? copy(dev.rd_id, 'המזהה הועתק') : toast('אין עדיין מזהה RustDesk', true);\n  if (a === 'message') {\n    return modal(`הודעה ל-${dev.label || dev.hostname}`, '<div class=\"f\"><label>תוכן ההודעה (תופיע כחלון במחשב)</label><input name=\"text\" maxlength=\"400\"></div>', async (bg) => {\n      await api(`/api/devices/${dev.id}/message`, { method: 'POST', body: form(bg) }); toast('ההודעה תוצג בדיווח הבא של המחשב');\n    }, 'שליחה');\n  }\n  if (a === 'rename') {\n    return modal('שינוי שם תצוגה', `<div class=\"f\"><label>שם תצוגה (ריק = שם המחשב)</label><input name=\"label\" value=\"${esc(dev.label || '')}\" placeholder=\"${esc(dev.hostname || '')}\"></div>`, async (bg) => {\n      await api(`/api/devices/${dev.id}`, { method: 'PUT', body: form(bg) }); reload && reload();\n    });\n  }\n  if (a === 'remove') {\n    if (!(await confirmBox(`להסיר את ${dev.label || dev.hostname} מהמערכת? התוכנה במחשב תפסיק לדווח.`, 'הסרה'))) return;\n    await api(`/api/devices/${dev.id}`, { method: 'DELETE' }); toast('המחשב הוסר'); reload && reload();\n  }\n}\nfunction bindDevices(root, list, reload) {\n  const byId = new Map(list.map((d) => [String(d.id), d]));\n  $$('tr[data-dev]', root).forEach((tr) => {\n    const d = byId.get(tr.dataset.dev);\n    tr.addEventListener('contextmenu', (e) => { e.preventDefault(); deviceMenu(d, e.clientX, e.clientY, reload); });\n    tr.addEventListener('click', (e) => {\n      if (e.target.closest('[data-menu]')) { e.stopPropagation(); const r = e.target.getBoundingClientRect(); deviceMenu(d, r.left, r.bottom + 4, reload); return; }\n      if (e.target.closest('a,button')) return;\n      go(`/devices/${d.id}`);\n    });\n  });\n}\n\n// ---------- policy: content filter, internet lock, uninstall protection ----------\nconst FILTER_HE = { off: 'ללא סינון', security: 'אבטחה', family: 'משפחתי', strict: 'מחמיר' };\nconst FILTER_DESC = {\n  off: 'אין סינון תוכן (חסימת אתרים ונעילה עדיין עובדות).',\n  security: 'חוסם אתרים זדוניים, פישינג ונוזקות.',\n  family: 'אבטחה + תוכן למבוגרים. חיפוש בטוח בגוגל, בינג ויוטיוב.',\n  strict: 'משפחתי + פרוקסי ו-VPN, תוכן מעורב, גלישה בסתר חסומה, יוטיוב מוגבל.',\n};\nconst LOCK_HE = { off: 'פתוח', allow: 'רק אתרים מאושרים', full: 'נעילה מלאה' };\nconst LOCK_DESC = { off: 'גלישה רגילה, לפי הסינון והחסימות.', allow: 'אפשר לגלוש רק לאתרים שברשימת \"מותרים תמיד\". כל השאר חסום.', full: 'אין אינטרנט בכלל. רק התמיכה, השליטה מרחוק והרשת המקומית.' };\nconst CAT_HE = { social: 'רשתות חברתיות', video: 'וידאו וסטרימינג', games: 'משחקים', gambling: 'הימורים', dating: 'היכרויות' };\nconst lines = (a) => (a || []).join('\\n');\nconst YT_HE = { off: 'ללא הגבלה', moderate: 'מצב מוגבל', strict: 'מוגבל מחמיר', block: 'חסום' };\nconst YT_DESC = { off: 'YouTube רגיל', moderate: 'מסתיר תוכן בוגר (בערך 13+)', strict: 'רק תוכן שמתאים לילדים, בלי תגובות', block: 'YouTube חסום, חוץ מהקישורים שלמטה' };\nfunction policySummary(p) {\n  const parts = [`<span class=\"tag ${p.filter === 'off' ? '' : 'blue'}\">סינון: ${FILTER_HE[p.filter]}</span>`];\n  if (p.lock !== 'off') parts.push(`<span class=\"tag warning\">${I('lock', 12)} ${LOCK_HE[p.lock]}</span>`);\n  if (p.cats.length) parts.push(`<span class=\"tag\">${p.cats.map((c) => CAT_HE[c]).join(' · ')}</span>`);\n  if (p.block.length) parts.push(`<span class=\"tag\">${p.block.length} אתרים חסומים</span>`);\n  if (p.allow.length) parts.push(`<span class=\"tag ok\">${p.allow.length} מותרים</span>`);\n  if (p.safesearch && p.filter !== 'family' && p.filter !== 'strict') parts.push('<span class=\"tag\">חיפוש בטוח</span>');\n  parts.push(p.protect ? '<span class=\"tag ok\">מוגן מהסרה</span>' : '<span class=\"tag\">ללא הגנה מהסרה</span>');\n  if (p.youtube && p.youtube !== 'off') parts.push(`<span class=\"tag ${p.youtube === 'block' ? 'warning' : 'blue'}\">YouTube: ${YT_HE[p.youtube]}${p.youtube === 'block' && p.yt_allow.length ? ` (${p.yt_allow.length} קישורים מותרים)` : ''}</span>`);\n  if (p.img && p.img !== 'off') parts.push(`<span class=\"tag blue\">טשטוש תמונות${p.img === 'strict' ? ' · מחמיר' : ''}</span>`);\n  parts.push(p.ransom !== false ? '<span class=\"tag ok\">הגנת כופרה</span>' : '<span class=\"tag\">ללא הגנת כופרה</span>');\n  return parts.join(' ');\n}\nfunction policyForm(p, cats) {\n  const admin = ME.user.role === 'admin';\n  return `<div class=\"pol\">\n    <div class=\"sup-h\">סינון תוכן</div>\n    <div class=\"opts\">${Object.keys(FILTER_HE).map((k) => `<label class=\"opt ${p.filter === k ? 'on' : ''}\"><input type=\"radio\" name=\"filter\" value=\"${k}\" ${p.filter === k ? 'checked' : ''}><b>${FILTER_HE[k]}</b><span>${FILTER_DESC[k]}</span></label>`).join('')}</div>\n    <label class=\"chk\" style=\"margin-top:8px\"><input type=\"checkbox\" name=\"safesearch\" ${p.safesearch ? 'checked' : ''}> לאכוף חיפוש בטוח (גוגל, בינג, יוטיוב, DuckDuckGo) גם בלי סינון משפחתי</label>\n    <div class=\"sup-h\">חסימת קטגוריות</div>\n    <div class=\"cats\">${cats.map((c) => `<label class=\"chk\"><input type=\"checkbox\" name=\"cat_${c}\" ${p.cats.includes(c) ? 'checked' : ''}> ${CAT_HE[c] || c}</label>`).join('')}</div>\n    <div class=\"row\"><div class=\"f\"><label>אתרים חסומים (שורה לכל אתר, כולל תת-דומיינים)</label><textarea name=\"block\" rows=\"5\" dir=\"ltr\" placeholder=\"facebook.com&#10;tiktok.com\">${esc(lines(p.block))}</textarea></div>\n    <div class=\"f\"><label>מותרים תמיד (גוברים על החסימות)</label><textarea name=\"allow\" rows=\"5\" dir=\"ltr\" placeholder=\"gov.il&#10;office.com\">${esc(lines(p.allow))}</textarea></div></div>\n    <div class=\"sup-h\">נעילת אינטרנט</div>\n    <div class=\"opts\">${Object.keys(LOCK_HE).map((k) => `<label class=\"opt ${p.lock === k ? 'on' : ''} ${k === 'full' ? 'bad' : ''}\"><input type=\"radio\" name=\"lock\" value=\"${k}\" ${p.lock === k ? 'checked' : ''}><b>${LOCK_HE[k]}</b><span>${LOCK_DESC[k]}</span></label>`).join('')}</div>\n    <div class=\"sup-h\">הגנה מהסרה</div>\n    <label class=\"chk\"><input type=\"checkbox\" name=\"protect\" ${p.protect ? 'checked' : ''} ${admin ? '' : 'disabled'}> הסרת התוכנה (וגם עצירת השירות) מחייבת קוד חד-פעמי מהקונסול</label>\n    ${admin ? '' : '<p class=\"small muted\">רק מנהל יכול לבטל את ההגנה.</p>'}\n    <div class=\"sup-h\">YouTube</div>\n    <div class=\"opts\">${Object.keys(YT_HE).map((k) => `<label class=\"opt ${(p.youtube || 'off') === k ? 'on' : ''} ${k === 'block' ? 'bad' : ''}\"><input type=\"radio\" name=\"youtube\" value=\"${k}\" ${(p.youtube || 'off') === k ? 'checked' : ''}><b>${YT_HE[k]}</b><span>${YT_DESC[k]}</span></label>`).join('')}</div>\n    <div class=\"f\" id=\"ytallow\" style=\"margin-top:8px;${p.youtube === 'block' ? '' : 'display:none'}\"><label>מותרים כשהיוטיוב חסום: קישור לסרטון או לפלייליסט (שורה לכל קישור)</label>\n      <textarea name=\"yt_allow\" rows=\"4\" dir=\"ltr\" placeholder=\"https://www.youtube.com/watch?v=...&#10;https://www.youtube.com/playlist?list=...\">${esc((p.yt_allow || []).map((x) => 'https://www.' + x).join('\\n'))}</textarea>\n      <p class=\"small muted\" style=\"margin:4px 0 0\">טיפ: כדי לאשר ערוץ, יוצרים ב-YouTube פלייליסט עם הסרטונים שלו ומדביקים כאן את הקישור לפלייליסט. כל הסרטונים בפלייליסט ייפתחו. עובד ב-Chrome, Edge ו-Brave.</p></div>\n    <div class=\"sup-h\">טשטוש תמונות וסרטונים בדפדפן</div>\n    <div class=\"opts\">${[['off', 'כבוי', 'בלי תוסף'], ['normal', 'רגיל', 'מטשטש עירום ותוכן מיני'], ['strict', 'מחמיר', 'גם לבוש חושפני']].map(([k, b, d]) => `<label class=\"opt ${(p.img || 'off') === k ? 'on' : ''}\"><input type=\"radio\" name=\"img\" value=\"${k}\" ${(p.img || 'off') === k ? 'checked' : ''}><b>${b}</b><span>${d}</span></label>`).join('')}</div>\n    <p class=\"small muted\" style=\"margin:6px 0 0\">תוסף SafeView נכנס אוטומטית ל-Chrome, Edge ו-Brave ובודק כל תמונה וסרטון במחשב עצמו, גם באתרי https. החלונות הפרטיים נסגרים כשהטשטוש פעיל. (מזהה התוסף מוגדר בהגדרות.)</p>\n    <div class=\"sup-h\">הגנת כופרה</div>\n    <label class=\"chk\"><input type=\"checkbox\" name=\"ransom\" ${p.ransom !== false ? 'checked' : ''}> קבצי פיתיון בתיקיות המשתמש. אם תהליך מתחיל להצפין קבצים, הוא נעצר, המחשב מנותק מהרשת ונשלחת התראה</label>\n  </div>`;\n}\nfunction bindPolicyForm(root) {\n  $$('input[name=\"youtube\"]', root).forEach((i) => i.addEventListener('change', () => { $('#ytallow', root).style.display = i.value === 'block' && i.checked ? '' : 'none'; }));\n  $$('.opt input', root).forEach((i) => (i.onchange = () => $$(`.opt input[name=\"${i.name}\"]`, root).forEach((x) => x.closest('.opt').classList.toggle('on', x.checked))));\n}\nfunction readPolicy(root, cats) {\n  const f = form(root);\n  return { filter: $('input[name=\"filter\"]:checked', root)?.value || 'off', lock: $('input[name=\"lock\"]:checked', root)?.value || 'off',\n    safesearch: !!f.safesearch, cats: cats.filter((c) => f['cat_' + c]), block: f.block, allow: f.allow, protect: $('input[name=\"protect\"]', root).checked, ransom: $('input[name=\"ransom\"]', root).checked, img: $('input[name=\"img\"]:checked', root)?.value || 'off',\n    youtube: $('input[name=\"youtube\"]:checked', root)?.value || 'off', yt_allow: f.yt_allow || '' };\n}\nfunction policyModal(title, p, cats, save) {\n  const m = modal(title, policyForm(p, cats), async (bg) => { await save(readPolicy(bg, cats)); toast('נשמר. המחשבים יקבלו את השינוי בדיווח הבא (עד 5 דקות).'); });\n  bindPolicyForm(m);\n  $('.modal', m).classList.add('wide');\n}\nfunction polStatusLine(ps) {\n  if (!ps) return '<span class=\"muted\">המחשב עוד לא דיווח על מצב הסינון (גרסת סוכן 1.1 ומעלה).</span>';\n  const bits = [];\n  bits.push(ps.filter && ps.filter !== 'off' ? `<span class=\"tag blue\">סינון פעיל${FILTER_HE[ps.filter] ? ' · ' + FILTER_HE[ps.filter] : ''}</span>` : '<span class=\"tag\">ללא סינון</span>');\n  if (ps.lock && ps.lock !== 'off') bits.push(`<span class=\"tag warning\">${I('lock', 12)} ${LOCK_HE[ps.lock]}</span>`);\n  bits.push(ps.protected ? '<span class=\"tag ok\">מוגן מהסרה</span>' : '<span class=\"tag\">לא מוגן</span>');\n  if (ps.ransom) bits.push('<span class=\"tag ok\">הגנת כופרה פעילה</span>');\n  if (ps.isolated) bits.push('<span class=\"tag critical\">מבודד – כופרה</span>');\n  if (ps.error) bits.push(`<span class=\"tag critical\" title=\"${esc(ps.error)}\">שגיאה: ${esc(ps.error.slice(0, 60))}</span>`);\n  return bits.join(' ') + ` <span class=\"small muted\">· ${ago(ps.ts)}</span>`;\n}\nasync function uninstallCodeBox(d) {\n  const r = await api(`/api/devices/${d.id}/uninstall-code`, { method: 'POST' });\n  modal('קוד הסרה חד-פעמי', `<div class=\"rd\"><div class=\"muted\" style=\"text-align:center\">קוד להסרת MiroDesk מ-${devName(d)}</div>\n    <div class=\"id\">${esc(r.code.replace(/(\\d{3})(\\d{3})/, '$1 $2'))}</div>\n    <p class=\"small muted\" style=\"text-align:center\">תקף עד ${new Date(r.valid_until * 1000).toLocaleTimeString('he-IL', { hour: '2-digit', minute: '2-digit' })}. המשתמש מקליד אותו כשההסרה מבקשת קוד. הבקשה נרשמת ביומן הפעולות.</p></div>`, null, 'סגירה');\n}\n\n// ---------- remote control ----------\nasync function remoteControl(id) {\n  const r = await api(`/api/devices/${id}/remote`, { method: 'POST' });\n  const m = modal('שליטה מרחוק', `<div class=\"rd\">\n    ${r.online ? '' : '<div class=\"banner\">המחשב לא דיווח ב-15 הדקות האחרונות. ייתכן שהוא כבוי או מנותק.</div>'}\n    <div class=\"muted\" style=\"text-align:center\">מזהה RustDesk</div>\n    <div class=\"id\">${esc(r.rd_id.replace(/(\\d{3})(?=\\d)/g, '$1 '))}</div>\n    ${r.password ? `<div class=\"pw\"><span class=\"muted\">סיסמה:</span><span class=\"code\" id=\"pw\">••••••••••</span><button class=\"btn sm sec\" id=\"showpw\">הצגה</button><button class=\"btn sm sec\" id=\"cppw\">${I('copy', 14)} העתקה</button></div>` : '<div class=\"banner blue\">המחשב עוד לא שלח סיסמה קבועה – הלקוח יתבקש לאשר את החיבור.</div>'}\n    <div class=\"btns\" style=\"justify-content:center;gap:8px;margin-top:6px\"><a class=\"btn\" href=\"${esc(r.uri)}\" id=\"open\">${I('remote')} פתיחה ב-MiroDesk</a>\n      <a class=\"btn sec\" href=\"${esc(r.uri_rustdesk)}\" id=\"open2\">פתיחה ב-RustDesk רגיל</a></div>\n    <p class=\"small muted\" style=\"text-align:center;margin:0\">לא נפתח? התקינו אצלכם את MiroDesk (<a href=\"/support/download\">הורדה</a>), או העתיקו את המזהה והסיסמה ידנית.<br>הסיסמה מתחלפת אוטומטית 10 דקות אחרי החיבור.</p>\n    ${r.server ? `<details class=\"small\" ${MOBILE ? 'open' : ''}><summary class=\"muted\">${MOBILE ? 'שליטה מהטלפון – הגדרה חד-פעמית' : 'הגדרת RustDesk רגיל אצל הטכנאי (פעם אחת)'}</summary>\n      ${MOBILE ? `<p class=\"small\" style=\"margin:6px 0\">1. מתקינים את אפליקציית RustDesk: <a href=\"https://play.google.com/store/apps/details?id=com.carriez.flutter_hbb\" target=\"_blank\" rel=\"noopener\">אנדרואיד</a> · <a href=\"https://apps.apple.com/app/id1581225015\" target=\"_blank\" rel=\"noopener\">אייפון</a><br>\n        2. באפליקציה: הגדרות ← שרת ID/Relay ← מדביקים את שרת ה-ID וה-Key שלמטה (פעם אחת).<br>3. חוזרים לכאן, לוחצים \"פתיחה ב-RustDesk רגיל\", או מקלידים באפליקציה את המזהה ואת הסיסמה.</p>` : ''}\n      <p class=\"small\" style=\"margin:6px 0\">ב-RustDesk ← הגדרות ← רשת ← שרת ID/Relay:</p>\n      <div class=\"pw\"><span class=\"muted\">שרת ID:</span><span class=\"code\">${esc(r.server)}</span><button class=\"btn sm sec\" data-cp=\"${esc(r.server)}\">${I('copy', 14)}</button></div>\n      ${r.key ? `<div class=\"pw\"><span class=\"muted\">Key:</span><span class=\"code\" style=\"font-size:11px\">${esc(r.key)}</span><button class=\"btn sm sec\" data-cp=\"${esc(r.key)}\">${I('copy', 14)}</button></div>` : ''}</details>` : ''}\n  </div>`, null);\n  const sp = $('#showpw', m);\n  if (sp) sp.onclick = () => { $('#pw', m).textContent = r.password; sp.remove(); };\n  const cp = $('#cppw', m);\n  if (cp) cp.onclick = () => copy(r.password, 'הסיסמה הועתקה');\n  $$('[data-cp]', m).forEach((b) => (b.onclick = () => copy(b.dataset.cp)));\n  $('#open', m).addEventListener('click', () => setTimeout(() => m.remove(), 800));\n}\n\n// ---------- auth ----------\nfunction authPage(inner) {\n  $('#app').innerHTML = `<div class=\"auth\"><div class=\"logo\">${LOGO_ICON(48)}<div>${WORDMARK('#13294B', 30)}<small dir=\"ltr\">by Mirotech Solutions</small></div></div><div class=\"card\">${inner}</div></div>`;\n}\non(/^\\/login$/, () => {\n  authPage(`<h1>כניסה למערכת</h1><p class=\"muted\">ניהול מחשבים ושליטה מרחוק</p>\n    <form id=\"f\"><div class=\"f\"><label>מייל</label><input name=\"email\" type=\"email\" required autocomplete=\"username\"></div>\n    <div class=\"f\"><label>סיסמה</label><input name=\"password\" type=\"password\" required autocomplete=\"current-password\"></div>\n    <button class=\"btn\" style=\"width:100%;justify-content:center\">כניסה</button></form>`);\n  $('#f').onsubmit = async (e) => {\n    e.preventDefault();\n    try {\n      const r = await api('/api/auth/login', { method: 'POST', body: form(e.target) });\n      if (r.need_2fa) return twoFactorPage();\n      ME = null; $('#app').innerHTML = ''; go('/');\n    } catch (er) { fail(er); }\n  };\n}, { public: true });\nfunction twoFactorPage() {\n  authPage(`<h1>אימות דו-שלבי</h1><p class=\"muted\">הזינו את הקוד מאפליקציית האימות, או קוד שחזור</p>\n    <form id=\"f\"><div class=\"f\"><input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required dir=\"ltr\" style=\"text-align:center;font-size:22px;letter-spacing:.2em\"></div>\n    <button class=\"btn\" style=\"width:100%;justify-content:center\">אישור</button></form>`);\n  $('#f').onsubmit = async (e) => {\n    e.preventDefault();\n    try { await api('/api/auth/2fa', { method: 'POST', body: form(e.target) }); ME = null; $('#app').innerHTML = ''; go('/'); } catch (er) { fail(er); }\n  };\n}\n\n// ---------- dashboard ----------\non(/^\\/$/, async (m, q, main) => {\n  const d = await api('/api/dashboard');\n  const k = d.kpi;\n  const max = Math.max(1, ...d.top.map((x) => x.n));\n  main.innerHTML = top('לוח בקרה') + `\n    <div class=\"grid g4\" style=\"margin-bottom:8px\">\n      <div class=\"kpi\"><div class=\"l\">לקוחות</div><div class=\"v\">${fmt(k.customers)}</div></div>\n      <div class=\"kpi\"><div class=\"l\">מחשבים</div><div class=\"v\">${fmt(k.devices)}</div><div class=\"s\">${fmt(k.online)} מחוברים עכשיו</div></div>\n      <div class=\"kpi\"><div class=\"l\">לא מחוברים</div><div class=\"v\">${fmt(k.devices - k.online)}</div><div class=\"s\">לא דיווחו ב-15 הדקות האחרונות</div></div>\n      <div class=\"kpi\"><div class=\"l\">התראות פתוחות</div><div class=\"v\" style=\"color:${k.critical ? 'var(--bad)' : 'inherit'}\">${fmt(k.alerts)}</div><div class=\"s\">${fmt(k.critical)} קריטיות</div></div>\n    </div>\n    <div class=\"grid g2\">\n      <div class=\"card\"><h2>הלקוחות עם הכי הרבה מחשבים</h2>${d.top.length ? d.top.map((x) => `<div class=\"hbar\"><a class=\"n\" href=\"#/customers/${x.id}\">${esc(x.name)}</a><div class=\"b\"><i style=\"width:${(x.n / max) * 100}%\"></i></div><div class=\"v\">${fmt(x.n)}</div></div>`).join('') : '<div class=\"empty\">אין עדיין לקוחות</div>'}</div>\n      <div class=\"card\"><h2>מערכות הפעלה</h2>${d.os.length ? d.os.map((x) => `<div class=\"hbar\"><span class=\"n\">${esc(x.os.replace('Microsoft ', ''))}</span><div class=\"b\"><i style=\"width:${(x.n / Math.max(1, k.devices)) * 100}%\"></i></div><div class=\"v\">${fmt(x.n)}</div></div>`).join('') : '<div class=\"empty\">אין עדיין מחשבים</div>'}</div>\n    </div>\n    <div class=\"card\"><h2>התראות פתוחות<span class=\"sp\"></span><a class=\"small\" href=\"#/alerts\">לכל ההתראות</a></h2><div id=\"al\">${alertsTable(d.alerts)}</div></div>`;\n  bindAlerts(main, route);\n}, { nav: 'dash' });\n\n// ---------- customers ----------\nfunction customerForm(c = {}) {\n  return `<div class=\"row\"><div class=\"f\"><label>שם הלקוח *</label><input name=\"name\" value=\"${esc(c.name || '')}\" required></div>\n    <div class=\"f\"><label>איש קשר</label><input name=\"contact\" value=\"${esc(c.contact || '')}\"></div></div>\n    <div class=\"row\"><div class=\"f\"><label>טלפון</label><input name=\"phone\" value=\"${esc(c.phone || '')}\" dir=\"ltr\"></div>\n    <div class=\"f\"><label>מייל</label><input name=\"email\" value=\"${esc(c.email || '')}\" dir=\"ltr\"></div></div>\n    <div class=\"f\"><label>כתובת</label><input name=\"address\" value=\"${esc(c.address || '')}\"></div>\n    <div class=\"sup-h\">סימן מים על שולחן העבודה</div>\n    <label class=\"chk\"><input type=\"checkbox\" name=\"wm_enabled\" ${c.wm_enabled === 0 ? '' : 'checked'}> להציג סימן מים במחשבי הלקוח</label>\n    <div class=\"row\" style=\"margin-top:8px\"><div class=\"f\"><label>שורה נוספת (למשל: מספר לקוח, טלפון תמיכה ייעודי)</label><input name=\"wm_text\" value=\"${esc(c.wm_text || '')}\" maxlength=\"80\"></div></div>\n    <div class=\"row\"><div class=\"f\"><label>מיקום</label><select name=\"wm_position\">${Object.entries(POS_HE).map(([k, v]) => `<option value=\"${k}\" ${(c.wm_position || 'br') === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>\n    <div class=\"f\"><label>שקיפות (%)</label><input name=\"wm_opacity\" type=\"number\" min=\"10\" max=\"90\" value=\"${c.wm_opacity ?? 35}\"></div></div>\n    <div class=\"f\"><label>הערות</label><input name=\"notes\" value=\"${esc(c.notes || '')}\"></div>`;\n}\non(/^\\/customers$/, async (m, q, main) => {\n  const { customers } = await api('/api/customers');\n  main.innerHTML = top('לקוחות', `<button class=\"btn\" id=\"add\">${I('plus')} לקוח חדש</button>`) + `<div class=\"card\">${customers.length ? `<div class=\"tw\"><table><thead><tr><th>לקוח</th><th>איש קשר</th><th>טלפון</th><th>מחשבים</th><th>מחוברים</th><th>התראות</th><th>סימן מים</th></tr></thead><tbody>\n    ${customers.map((c) => `<tr class=\"click\" data-c=\"${c.id}\"><td><b>${esc(c.name)}</b></td><td>${esc(c.contact || '—')}</td><td class=\"num\">${esc(c.phone || '')}</td><td>${fmt(c.devices)}</td>\n      <td>${fmt(c.online || 0)}</td><td>${c.alerts ? `<span class=\"tag warning\">${c.alerts}</span>` : '<span class=\"muted\">0</span>'}</td><td>${c.wm_enabled ? '<span class=\"tag ok\">פעיל</span>' : '<span class=\"tag\">כבוי</span>'}</td></tr>`).join('')}\n    </tbody></table></div>` : '<div class=\"empty\">עדיין אין לקוחות. לחצו \"לקוח חדש\" כדי להתחיל.</div>'}</div>`;\n  $$('[data-c]', main).forEach((tr) => (tr.onclick = () => go(`/customers/${tr.dataset.c}`)));\n  $('#add').onclick = () => modal('לקוח חדש', customerForm(), async (bg) => {\n    const r = await api('/api/customers', { method: 'POST', body: form(bg) });\n    go(`/customers/${r.id}?new=1`);\n  }, 'יצירה');\n}, { nav: 'customers' });\n\non(/^\\/customers\\/(\\d+)$/, async (m, q, main) => {\n  const load = async () => {\n    const { customer: c, devices, alerts, calls, cats } = await api(`/api/customers/${m[1]}`);\n    const waText = encodeURIComponent(`שלום ${c.contact || ''},\\nלהתקנת תוכנת התמיכה והניהול של ${ME.brand.company || 'Mirotech'} במחשב:\\n${c.install_url}`);\n    main.innerHTML = top(esc(c.name), `<button class=\"btn sec\" id=\"edit\">${I('edit')} עריכה</button>${ME.user.role === 'admin' ? `<button class=\"btn bad\" id=\"del\">${I('trash')}</button>` : ''}`) + `\n      <div class=\"card\"><h2>${I('link')} קישור התקנה למחשבי הלקוח</h2>\n        ${q.get('new') ? '<div class=\"banner blue\">הלקוח נוצר! שלחו לו את הקישור – כל מחשב שיתקין יופיע כאן תוך דקות.</div>' : ''}\n        <div class=\"row\"><div><input readonly value=\"${esc(c.install_url)}\" dir=\"ltr\" id=\"iu\"></div>\n        <div class=\"btns\" style=\"flex:none\"><button class=\"btn sec\" id=\"cp\">${I('copy')} העתקה</button>\n        <a class=\"btn wa\" target=\"_blank\" rel=\"noopener\" href=\"https://wa.me/${esc((c.phone || '').replace(/\\D/g, '').replace(/^0/, '972'))}?text=${waText}\">${I('wa')} וואטסאפ</a>\n        <a class=\"btn sec\" href=\"mailto:${esc(c.email || '')}?subject=${encodeURIComponent('התקנת תוכנת תמיכה')}&body=${waText}\">${I('mail')} מייל</a>\n        ${ME.user.role === 'admin' ? `<button class=\"btn sec\" id=\"nc\" title=\"הקישור הישן יפסיק לעבוד\">${I('refresh')} קישור חדש</button>` : ''}</div></div>\n        <p class=\"small muted\" style=\"margin:10px 0 0\">אפשר להתקין את אותו קישור על כמה מחשבים שרוצים – כל מחשב נרשם בנפרד. הקובץ כולל גם את רכיב השליטה מרחוק.</p></div>\n      <div class=\"card\"><h2>${I('lock')} סינון, נעילת אינטרנט והגנה מהסרה</h2>\n        <div class=\"btns\" style=\"justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px\"><div>${policySummary(c.policy)}</div>\n        <button class=\"btn sec\" id=\"pol\">${I('edit')} עריכת מדיניות</button></div>\n        <p class=\"small muted\" style=\"margin:10px 0 0\">חל על כל מחשבי הלקוח. אפשר לשנות מחשב בודד מעמוד המחשב (לשונית \"סינון והגנה\") או בקליק ימני.</p></div>\n      <div class=\"card\"><h2>${I('devices')} מחשבים (${devices.length})</h2><div id=\"dv\">${devicesTable(devices, false)}</div></div>\n      <div class=\"card\"><h2>${I('alerts')} התראות פתוחות</h2>${alertsTable(alerts, false)}</div>\n      <div class=\"card\"><h2>${I('calls')} קריאות שירות<span class=\"sp\" style=\"flex:1\"></span><button class=\"btn sm\" id=\"newcall\">${I('plus', 15)} פתח קריאה</button></h2>${callsSection(calls)}\n        <p class=\"small muted\" style=\"margin:10px 0 0\">משתמשים פותחים קריאה מהאייקון ליד השעון. אפשר גם לשלוח להם את הקישור: <a href=\"${esc(c.report_url)}\" target=\"_blank\" rel=\"noopener\" dir=\"ltr\">${esc(c.report_url)}</a></p></div>\n      <div class=\"card\"><h2>פרטים וסימן מים</h2><div class=\"specs\">\n        <div><span>איש קשר</span><b>${esc(c.contact || '—')}</b></div><div><span>טלפון</span><b>${esc(c.phone || '—')}</b></div>\n        <div><span>מייל</span><b>${esc(c.email || '—')}</b></div><div><span>כתובת</span><b>${esc(c.address || '—')}</b></div>\n        <div><span>סימן מים</span><b>${c.wm_enabled ? `פעיל · ${POS_HE[c.wm_position]} · ${c.wm_opacity}%` : 'כבוי'}</b></div><div><span>שורה נוספת</span><b>${esc(c.wm_text || '—')}</b></div>\n      </div></div>`;\n    $('#cp').onclick = () => copy(c.install_url, 'הקישור הועתק');\n    $('#pol').onclick = () => policyModal(`מדיניות – ${c.name}`, c.policy, cats, async (p) => { await api(`/api/customers/${c.id}/policy`, { method: 'PUT', body: p }); load(); });\n    bindDevices($('#dv'), devices, load);\n    bindAlerts(main, load);\n    bindCalls(main);\n    $('#newcall').onclick = () => callDialog({ customer_id: c.id });\n    $('#edit').onclick = () => modal('עריכת לקוח', customerForm(c), async (bg) => { await api(`/api/customers/${c.id}`, { method: 'PUT', body: form(bg) }); load(); });\n    const nc = $('#nc');\n    if (nc) nc.onclick = async () => { if (await confirmBox('ליצור קישור חדש? הקישור הישן יפסיק לעבוד להתקנות חדשות (מחשבים שכבר מותקנים ממשיכים לעבוד).')) { await api(`/api/customers/${c.id}/new-code`, { method: 'POST' }); load(); } };\n    const del = $('#del');\n    if (del) del.onclick = async () => { if (await confirmBox(`למחוק את הלקוח ${c.name}?`, 'מחיקה')) { try { await api(`/api/customers/${c.id}`, { method: 'DELETE' }); go('/customers'); } catch (e) { fail(e); } } };\n  };\n  await load();\n}, { nav: 'customers' });\n\n// ---------- devices ----------\non(/^\\/devices$/, async (m, q, main) => {\n  main.innerHTML = top('מחשבים', `<div style=\"min-width:260px\"><input id=\"s\" placeholder=\"חיפוש: שם, לקוח, משתמש, ID, סידורי\" value=\"${esc(q.get('q') || '')}\"></div>`) + '<div class=\"card\" id=\"dv\"><div class=\"boot\">טוען…</div></div>';\n  const load = async () => {\n    const { devices } = await api('/api/devices?q=' + encodeURIComponent($('#s').value));\n    $('#dv').innerHTML = devicesTable(devices);\n    bindDevices($('#dv'), devices, load);\n  };\n  let tmr;\n  $('#s').oninput = () => { clearTimeout(tmr); tmr = setTimeout(load, 300); };\n  await load();\n}, { nav: 'devices' });\n\nconst row2 = (k, v) => `<div class=\"row2\"><span>${k}</span><b>${v === undefined || v === null || v === '' ? '—' : esc(v)}</b></div>`;\nfunction hardwareView(hw) {\n  if (!hw) return '<div class=\"empty\">המלאי המלא יגיע בדיווח הראשון של המחשב (עד כמה דקות אחרי ההתקנה).</div>';\n  const box = (icon, title, inner) => `<div class=\"hwbox\"><h3>${I(icon, 16)} ${title}</h3>${inner}</div>`;\n  const out = [];\n  if (hw.cpu) out.push(box('cpu', 'מעבד', row2('דגם', hw.cpu.name) + row2('ליבות / תהליכונים', `${hw.cpu.cores ?? '—'} / ${hw.cpu.threads ?? '—'}`) + row2('מהירות', hw.cpu.mhz ? `${hw.cpu.mhz} MHz` : '')));\n  if (hw.memory) out.push(box('ram', 'זיכרון', row2('סה״כ', hw.memory.total_gb ? `${hw.memory.total_gb} GB` : '') + row2('חריצים בשימוש', hw.memory.slots_used != null ? `${hw.memory.slots_used} מתוך ${hw.memory.slots_total ?? '?'}` : '')\n    + (hw.memory.modules || []).map((x) => row2(x.slot || 'מודול', `${x.gb}GB ${x.type || ''} ${x.mhz ? x.mhz + 'MHz' : ''} ${x.maker || ''}`.trim())).join('')));\n  for (const d of hw.disks || []) out.push(box('disk', esc(d.model || 'דיסק'), row2('גודל', d.size_gb ? `${d.size_gb} GB` : '') + row2('סוג', d.media || d.bus) + row2('סידורי', d.serial)\n    + row2('תקינות (SMART)', d.smart_ok === false ? '⚠️ תקלה' : d.smart_ok ? 'תקין' : 'לא ידוע') + (d.temp_c != null ? row2('טמפרטורה', `${d.temp_c}°C`) : '') + (d.wear_pct != null ? row2('שחיקה', `${d.wear_pct}%`) : '')));\n  if (hw.volumes && hw.volumes.length) out.push(box('disk', 'כוננים', hw.volumes.map((v) => `<div class=\"row2\"><span>${esc(v.letter)} ${esc(v.label || '')}</span><b>${mbar(100 - (v.free_gb / v.size_gb) * 100)} ${fmt(v.free_gb)} / ${fmt(v.size_gb)} GB</b></div>`).join('')));\n  if (hw.board || hw.bios) out.push(box('board', 'לוח אם ו-BIOS', row2('יצרן', hw.board?.maker) + row2('דגם', hw.board?.model) + row2('BIOS', hw.bios ? `${hw.bios.vendor || ''} ${hw.bios.version || ''}`.trim() : '') + row2('תאריך BIOS', hw.bios?.date) + row2('TPM', hw.tpm) + row2('Secure Boot', hw.secure_boot === true ? 'פעיל' : hw.secure_boot === false ? 'כבוי' : '')));\n  for (const g of hw.gpus || []) out.push(box('gpu', 'כרטיס מסך', row2('דגם', g.name) + row2('זיכרון', g.ram_mb ? `${g.ram_mb} MB` : '') + row2('דרייבר', g.driver)));\n  if (hw.nics && hw.nics.length) out.push(box('net', 'רשת', hw.nics.map((n) => row2(n.name, `${n.ip || ''} ${n.mac ? '· ' + n.mac : ''} ${n.speed_mbps ? '· ' + n.speed_mbps + 'Mbps' : ''}`.trim())).join('')));\n  if (hw.monitors && hw.monitors.length) out.push(box('screen', 'מסכים', hw.monitors.map((x) => row2(x.maker || 'מסך', `${x.model || ''} ${x.serial ? '· ' + x.serial : ''}`.trim())).join('')));\n  if (hw.battery) out.push(box('battery', 'סוללה', row2('טעינה', hw.battery.charge_pct != null ? `${hw.battery.charge_pct}%` : '') + row2('בריאות', hw.battery.health_pct != null ? `${hw.battery.health_pct}%` : '')));\n  if (hw.av && hw.av.length) out.push(box('lock', 'אבטחה', hw.av.map((a) => row2(a.name, a.enabled ? (a.uptodate === false ? 'פעיל · לא מעודכן' : 'פעיל') : 'כבוי')).join('') + row2('BitLocker', hw.bitlocker) + row2('חומת אש', hw.firewall)));\n  return `<div class=\"hwgrid\">${out.join('')}</div>`;\n}\non(/^\\/devices\\/(\\d+)$/, async (m, q, main) => {\n  const tab = q.get('t') || 'hw';\n  const load = async () => {\n    const r = await api(`/api/devices/${m[1]}`);\n    const d = r.device;\n    const up = d.boot_ts ? Math.round((nowS() - d.boot_ts) / DAY) : null;\n    const tabs = [['hw', 'חומרה'], ['sw', `תוכנות (${r.software.length})`], ['log', 'שינויים'], ['pol', 'סינון והגנה'], ['alerts', 'התראות'], ['remote', 'חיבורים מרחוק']];\n    const outdated = r.latest_version && d.agent_version && verGt(r.latest_version, d.agent_version);\n    main.innerHTML = top(`${onlineDot(d)} ${devName(d)}`, `<button class=\"btn\" id=\"rc\">${I('remote')} שליטה מרחוק</button><button class=\"btn sec\" id=\"more\">⋮ פעולות</button>`) + `\n      <p class=\"muted\" style=\"margin:-8px 0 8px\"><a href=\"#/customers/${d.customer_id}\">${esc(d.customer)}</a> · ${d.online ? 'מחובר עכשיו' : 'דיווח אחרון ' + ago(d.last_seen)}</p>\n      ${d.pol_status?.isolated ? `<div class=\"card isolated\"><div><b>⚠ זוהתה פעילות כופרה – המחשב מנותק מהרשת</b>\n        <p class=\"small\" style=\"margin:4px 0 0\">${d.pol_status.isolated_at ? dt(d.pol_status.isolated_at) + ' · ' : ''}${esc(d.pol_status.isolated)}. התהליכים החשודים נעצרו. רק MiroDesk והשליטה מרחוק מחוברים. בדקו את המחשב בשליטה מרחוק, ושחררו רק כשהוא נקי.</p></div>\n        <button class=\"btn\" id=\"release\">שחרור מבידוד</button></div>` : ''}\n      <div class=\"card health\"><div class=\"hg\">${healthGauge(d.health)}<div class=\"hl\" style=\"color:${HEALTH[d.health.level][0]}\">${HEALTH[d.health.level][1]}</div></div>\n        <div class=\"hr\"><h2 style=\"margin-bottom:8px\">בריאות המחשב</h2>${d.health.reasons.length ? `<ul>${d.health.reasons.map((x) => `<li><span class=\"muted\">−${x.n}</span> ${esc(x.why)}</li>`).join('')}</ul>` : '<p class=\"muted\" style=\"margin:0\">הכל תקין: מקום בדיסק, זיכרון, מעבד, אנטי-וירוס ועדכונים.</p>'}</div></div>\n      <div class=\"grid g4\" style=\"margin-bottom:8px\">\n        <div class=\"kpi\"><div class=\"l\">מעבד</div><div class=\"v\">${d.cpu_pct != null ? Math.round(d.cpu_pct) + '%' : '—'}</div><div class=\"s\">${esc(d.cpu || '')}</div></div>\n        <div class=\"kpi\"><div class=\"l\">זיכרון</div><div class=\"v\">${d.ram_pct != null ? Math.round(d.ram_pct) + '%' : '—'}</div><div class=\"s\">${d.ram_gb ? fmt(d.ram_gb, 1) + ' GB מותקן' : ''}</div></div>\n        <div class=\"kpi\"><div class=\"l\">דיסק פנוי</div><div class=\"v\">${d.disk_free_gb != null ? fmt(d.disk_free_gb) + 'GB' : '—'}</div><div class=\"s\">${d.disk_total_gb ? 'מתוך ' + fmt(d.disk_total_gb) + 'GB' : ''}</div></div>\n        <div class=\"kpi\"><div class=\"l\">זמן פעולה</div><div class=\"v\">${up != null ? up + ' ימים' : '—'}</div><div class=\"s\">מאז ההפעלה האחרונה</div></div>\n      </div>\n      <div class=\"card\"><h2>מערכת</h2><div class=\"specs\">\n        <div><span>שם מחשב</span><b>${esc(d.hostname || '—')}</b></div><div><span>משתמש מחובר</span><b>${esc(d.logged_user || '—')}</b></div>\n        <div><span>מערכת הפעלה</span><b>${esc(d.os || '—')} ${esc(d.os_build || '')}</b></div><div><span>דומיין / קבוצת עבודה</span><b>${esc(d.domain || '—')}</b></div>\n        <div><span>יצרן ודגם</span><b>${esc([d.manufacturer, d.model].filter(Boolean).join(' ') || '—')}</b></div><div><span>מספר סידורי</span><b>${esc(d.serial || '—')}</b></div>\n        <div><span>IP פנימי</span><b>${esc(d.local_ip || '—')}</b></div><div><span>IP חיצוני</span><b>${esc(d.public_ip || '—')}</b></div>\n        <div><span>MAC</span><b>${esc(d.mac || '—')}</b></div><div><span>RustDesk ID</span><b>${esc(d.rd_id || '—')}</b></div>\n        <div><span>גרסת סוכן</span><b>${esc(d.agent_version || '—')}${outdated ? ` <span class=\"tag warning\">זמינה ${esc(r.latest_version)}</span> <a href=\"#\" id=\"upd\" class=\"small\">עדכון עכשיו</a>` : ''}</b></div><div><span>נרשם במערכת</span><b>${dt(d.created_at)}</b></div>\n      </div></div>\n      <div class=\"card\"><h2>מעבד וזיכרון – 24 שעות</h2>${lineChart(r.metrics, ['cpu', 'ram'])}</div>\n      <div class=\"tabs\">${tabs.map(([k, v]) => `<a href=\"#/devices/${d.id}?t=${k}\" class=\"${k === tab ? 'on' : ''}\">${v}</a>`).join('')}</div>\n      <div class=\"card\" id=\"tab\"></div>`;\n    const T = $('#tab');\n    if (tab === 'hw') T.innerHTML = hardwareView(r.hardware) + (r.hw_updated ? `<p class=\"small muted\" style=\"margin:12px 0 0\">המלאי עודכן ${ago(r.hw_updated)}</p>` : '');\n    if (tab === 'sw') {\n      T.innerHTML = `<div class=\"f\" style=\"max-width:320px\"><input id=\"sws\" placeholder=\"חיפוש תוכנה\"></div><div id=\"swt\"></div>`;\n      const draw = () => {\n        const s = $('#sws').value.trim().toLowerCase();\n        const rows = r.software.filter((x) => !s || x.name.toLowerCase().includes(s) || (x.publisher || '').toLowerCase().includes(s));\n        $('#swt').innerHTML = rows.length ? `<div class=\"tw\"><table><thead><tr><th>תוכנה</th><th>גרסה</th><th>יצרן</th><th>הותקנה</th></tr></thead><tbody>${rows.map((x) => `<tr><td dir=\"auto\">${esc(x.name)}</td><td class=\"num\">${esc(x.version || '')}</td><td class=\"small\" dir=\"auto\">${esc(x.publisher || '')}</td><td class=\"small muted\">${esc(x.installed_on || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class=\"empty\">אין תוצאות</div>';\n      };\n      $('#sws').oninput = draw; draw();\n    }\n    if (tab === 'log') T.innerHTML = r.swlog.length ? `<div class=\"tw\"><table><thead><tr><th>מתי</th><th>שינוי</th><th>תוכנה</th><th>גרסה</th></tr></thead><tbody>${r.swlog.map((x) => `<tr><td class=\"muted\">${dt(x.ts)}</td><td><span class=\"tag ${x.change === 'added' ? 'blue' : x.change === 'removed' ? 'warning' : ''}\">${SW_HE[x.change]}</span></td><td dir=\"auto\">${esc(x.name)}</td><td class=\"num\">${esc(x.version || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class=\"empty\">לא נרשמו שינויים בתוכנות מאז ההתקנה</div>';\n    if (tab === 'pol') {\n      const admin = ME.user.role === 'admin';\n      const unlocked = d.unlock_until && d.unlock_until > nowS();\n      T.innerHTML = `<div class=\"specs\" style=\"margin-bottom:14px\">\n          <div><span>מדיניות</span><b>${d.override ? 'מותאמת למחשב הזה' : 'לפי הלקוח'}</b></div><div><span>מצב בפועל במחשב</span><b>${polStatusLine(d.pol_status)}</b></div></div>\n        <div style=\"margin-bottom:14px\">${policySummary(r.policy)}</div>\n        <div class=\"btns\" style=\"flex-wrap:wrap;gap:8px\">\n          <button class=\"btn sec\" id=\"pedit\">${I('edit')} התאמה למחשב הזה</button>\n          ${d.override ? `<button class=\"btn sec\" id=\"pinh\">${I('refresh')} חזרה למדיניות הלקוח</button>` : ''}\n          ${r.policy.lock === 'full' ? `<button class=\"btn\" id=\"punlock\">${I('lock')} שחרור האינטרנט</button>` : `<button class=\"btn bad\" id=\"plock\">${I('lock')} נעילת אינטרנט מלאה</button>`}\n        </div>\n        <div class=\"sup-h\">הסרת התוכנה</div>\n        ${r.policy.protect ? `<p class=\"small\" style=\"margin:0 0 10px\">${unlocked ? `<span class=\"tag warning\">ההסרה מותרת עד ${dt(d.unlock_until)}</span>` : 'המחשב מוגן: הסרה או עצירה של השירות מחייבות קוד חד-פעמי.'}</p>\n          ${admin ? `<div class=\"btns\" style=\"gap:8px\"><button class=\"btn sec\" id=\"ucode\">${I('lock')} קוד הסרה חד-פעמי</button>\n            ${unlocked ? '<button class=\"btn sec\" id=\"urelock\">ביטול ההיתר</button>' : '<button class=\"btn sec\" id=\"uallow\">היתר הסרה לשעה בלי קוד</button>'}</div>` : '<p class=\"small muted\">קוד הסרה מוצג למנהלים בלבד.</p>'}`\n          : '<p class=\"small muted\">ההגנה מהסרה כבויה במדיניות. כל מנהל מקומי יכול להסיר את התוכנה.</p>'}\n        <div class=\"sup-h\">אתרים שנחסמו – 7 ימים אחרונים</div>\n        ${r.blocks.length ? `<div class=\"tw\"><table><thead><tr><th>אתר</th><th>ניסיונות</th><th>לאחרונה</th></tr></thead><tbody>${r.blocks.map((b) => `<tr><td dir=\"ltr\" style=\"text-align:right\">${esc(b.domain)}</td><td class=\"num\">${fmt(b.n)}</td><td class=\"small muted\">${new Date(b.last_day * DAY * 1000).toLocaleDateString('he-IL')}</td></tr>`).join('')}</tbody></table></div>` : '<div class=\"empty\">לא נחסמו אתרים בשבוע האחרון</div>'}`;\n      const setPol = async (body) => { await api(`/api/devices/${d.id}/policy`, { method: 'PUT', body }); toast('נשמר. המחשב יקבל את השינוי בדיווח הבא.'); load(); };\n      $('#pedit').onclick = () => policyModal(`מדיניות – ${d.label || d.hostname}`, r.policy, r.cats, (p) => setPol({ policy: p }));\n      if ($('#pinh')) $('#pinh').onclick = () => setPol({ inherit: true });\n      if ($('#plock')) $('#plock').onclick = async () => { if (await confirmBox(`לנעול את האינטרנט ב-${d.label || d.hostname}? רק התמיכה והרשת המקומית יעבדו.`, 'נעילה')) setPol({ policy: { lock: 'full' } }); };\n      if ($('#punlock')) $('#punlock').onclick = () => setPol({ policy: { lock: r.customer_policy.lock === 'full' ? 'off' : r.customer_policy.lock } });\n      if ($('#ucode')) $('#ucode').onclick = () => uninstallCodeBox(d).catch(fail);\n      if ($('#uallow')) $('#uallow').onclick = async () => { if (await confirmBox('לאפשר הסרה של התוכנה במחשב הזה בשעה הקרובה, בלי קוד?')) { await api(`/api/devices/${d.id}/unlock`, { method: 'POST', body: { minutes: 60 } }); load(); } };\n      if ($('#urelock')) $('#urelock').onclick = async () => { await api(`/api/devices/${d.id}/unlock`, { method: 'POST', body: { minutes: 0 } }); load(); };\n    }\n    if (tab === 'alerts') { T.innerHTML = alertsTable(r.alerts.map((a) => ({ ...a, hostname: d.hostname, label: d.label })), false); bindAlerts(T, load); }\n    if (tab === 'remote') T.innerHTML = r.sessions.length ? `<div class=\"tw\"><table><thead><tr><th>מתי</th><th>טכנאי</th><th>IP</th></tr></thead><tbody>${r.sessions.map((x) => `<tr><td>${dt(x.started_at)}</td><td>${esc(x.name || x.email)}</td><td class=\"num\">${esc(x.ip || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class=\"empty\">עדיין לא היו חיבורים מרחוק למחשב הזה</div>';\n    $('#rc').onclick = () => remoteControl(d.id).catch(fail);\n    if ($('#release')) $('#release').onclick = async () => {\n      if (!(await confirmBox(`לחבר את ${d.label || d.hostname} חזרה לרשת? עשו זאת רק אחרי שבדקתם שהמחשב נקי.`, 'שחרור'))) return;\n      await api(`/api/devices/${d.id}/release`, { method: 'POST' }); toast('נשלח. המחשב יתחבר חזרה תוך שניות.'); load();\n    };\n    if ($('#upd')) $('#upd').onclick = (e) => { e.preventDefault(); deviceAction('update', d, load).catch(fail); };\n    $('#more').onclick = (e) => { e.stopPropagation(); const b = e.currentTarget.getBoundingClientRect(); deviceMenu(d, b.left, b.bottom + 4, load); };\n  };\n  await load();\n}, { nav: 'devices' });\n\n// ---------- alerts ----------\n\n// ---------- service calls (same as OmniPrint) ----------\nconst CALL_ST = { open: ['פתוחה', 'warning'], accepted: ['בטיפול', 'blue'], done: ['בוצעה', 'ok'], cancelled: ['בוטלה', ''] };\nconst CALL_SRC = { tray: 'נפתחה מהמחשב', web: 'נפתחה ע״י הלקוח' };\nconst QUICK_ACTIONS = ['טופל בשליטה מרחוק', 'הותקנה / עודכנה תוכנה', 'הוסר וירוס / ניקוי', 'תוקנה הגדרת רשת', 'הוגדר מייל', 'הוגדרה מדפסת', 'הוחלף רכיב', 'הדרכת משתמש'];\nasync function callDialog(pre = {}) {\n  const [{ customers }, { users }] = await Promise.all([api('/api/customers'), api('/api/calls/assignees')]);\n  const bg = modal('קריאת שירות חדשה', `\n    <div class=\"f\"><label>לקוח</label><select name=\"customer_id\">${customers.map((c) => `<option value=\"${c.id}\" ${String(c.id) === String(pre.customer_id) ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></div>\n    <div class=\"f\"><label>מחשב (לא חובה)</label><select name=\"device_id\"><option value=\"\">— כללי —</option></select></div>\n    <div class=\"f\"><label>נושא</label><input name=\"title\" value=\"${esc(pre.title || '')}\" placeholder=\"למשל: אין אינטרנט בעמדת הקבלה\" required></div>\n    <div class=\"f\"><label>פרטים</label><input name=\"description\" placeholder=\"איש קשר, שעות, הערות…\"></div>\n    <div class=\"row\"><div class=\"f\"><label>דחיפות</label><select name=\"priority\"><option value=\"normal\">רגילה</option><option value=\"urgent\">דחופה</option></select></div>\n    <div class=\"f\"><label>טכנאי</label><select name=\"assigned_to\"><option value=\"\">— ללא שיוך —</option>${users.map((u) => `<option value=\"${u.id}\">${esc(u.name || u.email)}${u.id === ME.user.id ? ' (אני)' : ''}</option>`).join('')}</select></div></div>\n    <p class=\"small muted\">הטכנאי יקבל התרעה לטלפון עם פרטי הקריאה.</p>`, async (b) => {\n    const f = form(b);\n    if (!f.title) { toast('יש להזין נושא', true); return false; }\n    await api('/api/calls', { method: 'POST', body: f });\n    toast('הקריאה נפתחה'); route();\n  }, 'פתיחת קריאה');\n  const csel = $('[name=\"customer_id\"]', bg), dsel = $('[name=\"device_id\"]', bg);\n  const loadDevices = async () => {\n    try {\n      const { devices } = await api('/api/customers/' + csel.value);\n      dsel.innerHTML = '<option value=\"\">— כללי —</option>' + devices.map((x) => `<option value=\"${x.id}\" ${String(x.id) === String(pre.device_id) ? 'selected' : ''}>${devName(x)}${x.local_ip ? ' · ' + esc(x.local_ip) : ''}</option>`).join('');\n    } catch {}\n  };\n  csel.onchange = loadDevices;\n  if (csel.value) loadDevices();\n}\nfunction closeCallDialog(call) {\n  const bg = modal(`סגירת קריאה – ${esc(call.customer || '')}`, `\n    <p class=\"small muted\">${esc(call.title)}${call.device_label || call.hostname ? ' · ' + esc(call.device_label || call.hostname) : ''}</p>\n    <div class=\"f\"><label>מה בוצע?</label><textarea name=\"actions\" required></textarea></div>\n    <div class=\"btns\" style=\"margin-bottom:10px\">${QUICK_ACTIONS.map((q) => `<button type=\"button\" class=\"btn sm sec\" data-q=\"${esc(q)}\">${esc(q)}</button>`).join('')}</div>`, async (b) => {\n    const f = form(b);\n    if (!f.actions) { toast('יש לפרט מה בוצע', true); return false; }\n    await api(`/api/calls/${call.id}/close`, { method: 'POST', body: f });\n    toast('הקריאה נסגרה ונשמרה בהיסטוריה'); route();\n  }, 'סגירת קריאה');\n  const ta = $('[name=\"actions\"]', bg);\n  $$('[data-q]', bg).forEach((x) => (x.onclick = () => { ta.value = (ta.value.trim() ? ta.value.trim() + '\\n' : '') + x.dataset.q; ta.focus(); }));\n}\nasync function editCallDialog(call) {\n  const { users } = await api('/api/calls/assignees');\n  modal('עריכת קריאה', `<div class=\"f\"><label>נושא</label><input name=\"title\" value=\"${esc(call.title)}\"></div>\n    <div class=\"f\"><label>פרטים</label><input name=\"description\" value=\"${esc(call.description || '')}\"></div>\n    <div class=\"row\"><div class=\"f\"><label>דחיפות</label><select name=\"priority\"><option value=\"normal\">רגילה</option><option value=\"urgent\" ${call.priority === 'urgent' ? 'selected' : ''}>דחופה</option></select></div>\n    <div class=\"f\"><label>טכנאי</label><select name=\"assigned_to\"><option value=\"\">— ללא שיוך —</option>${users.map((u) => `<option value=\"${u.id}\" ${u.id === call.assigned_to ? 'selected' : ''}>${esc(u.name || u.email)}</option>`).join('')}</select></div></div>`, async (b) => {\n    await api('/api/calls/' + call.id, { method: 'PUT', body: form(b) }); toast('נשמר'); route();\n  });\n}\nfunction callCard(c, withCustomer = true) {\n  const [stText, stCls] = CALL_ST[c.status] || [c.status, ''];\n  const dev = c.device_label || c.hostname;\n  return `<div class=\"card callc\" style=\"margin-bottom:10px;border-inline-start:4px solid ${c.priority === 'urgent' ? 'var(--bad)' : 'var(--pri)'}\">\n    <div style=\"display:flex;gap:10px;align-items:center;flex-wrap:wrap\">\n      <b style=\"font-size:16px\">${esc(c.title)}</b>${c.priority === 'urgent' ? '<span class=\"tag critical\">דחוף</span>' : ''}${CALL_SRC[c.source] ? `<span class=\"tag blue\">${CALL_SRC[c.source]}</span>` : ''}<span class=\"tag ${stCls}\">${stText}</span>\n      <span class=\"sp\" style=\"flex:1\"></span><span class=\"small muted\">#${c.id} · נפתחה ${ago(c.created_at)}</span></div>\n    <div class=\"small\" style=\"margin:8px 0;line-height:1.9\">\n      ${withCustomer ? `${I('customers', 14)} <a href=\"#/customers/${c.customer_id}\"><b>${esc(c.customer)}</b></a>${c.address ? ' · ' + I('pin', 14) + ' ' + esc(c.address) : ''}${c.customer_phone ? ` · ${I('phone', 14)} <a href=\"tel:${esc(c.customer_phone)}\">${esc(c.customer_phone)}</a>` : ''}${c.contact ? ' · ' + esc(c.contact) : ''}<br>` : ''}\n      ${dev ? `${I('devices', 14)} ${c.device_id ? `<a href=\"#/devices/${c.device_id}\">${esc(dev)}</a>` : esc(dev)} ${c.ip ? '· ' + esc(c.ip) : ''}<br>` : ''}\n      ${c.description ? `<span style=\"white-space:pre-line\">${I('note', 14)} ${esc(c.description)}</span><br>` : ''}\n      ${c.photo_ids ? `<span class=\"cphotos\">${String(c.photo_ids).split(',').map((pid) => `<a href=\"/api/calls/${c.id}/photos/${+pid}\" target=\"_blank\" rel=\"noopener\" title=\"פתיחת התמונה\"><img src=\"/api/calls/${c.id}/photos/${+pid}\" alt=\"תמונה מהלקוח\" loading=\"lazy\"></a>`).join('')}</span><br>` : ''}\n      ${c.reporter_phone ? `${I('phone', 14)} מדווח: <a href=\"tel:${esc(c.reporter_phone)}\">${esc(c.reporter_phone)}</a><br>` : ''}\n      ${I('user', 14)} ${c.tech_name ? esc(c.tech_name) : '<span class=\"muted\">לא שויך</span>'}${c.accepted_at ? ` · התקבלה ${ago(c.accepted_at)}` : ''}</div>\n    <div class=\"btns\">\n      ${c.device_id && c.rd_id ? `<button class=\"btn sm\" data-rc=\"${c.device_id}\">${I('remote', 15)} שליטה מרחוק</button>` : ''}\n      ${c.status === 'open' ? `<button class=\"btn sm sec\" data-accept=\"${c.id}\">${I('hand', 15)} קיבלתי – בטיפול</button>` : ''}\n      <button class=\"btn sm\" data-close=\"${c.id}\">${I('check', 15)} סגירת קריאה</button>\n      <button class=\"btn sm sec\" data-editcall=\"${c.id}\">עריכה / שיוך</button><button class=\"btn sm bad\" data-cancel=\"${c.id}\">ביטול</button>\n    </div></div>`;\n}\nfunction callsSection(calls) {\n  const active = calls.filter((c) => c.status === 'open' || c.status === 'accepted');\n  const done = calls.filter((c) => c.status === 'done' || c.status === 'cancelled');\n  window.__calls = calls;\n  return `${active.length ? active.map((c) => callCard(c, false)).join('') : '<div class=\"muted small\" style=\"margin-bottom:10px\">אין קריאות פתוחות</div>'}\n    <h3 style=\"font-size:14px;margin:16px 0 8px\">היסטוריית קריאות (${done.length})</h3>\n    ${done.length ? `<div class=\"tw\"><table><thead><tr><th>נפתחה</th><th>נסגרה</th><th>נושא</th><th>מחשב</th><th>טכנאי</th><th>מה בוצע</th><th>סטטוס</th></tr></thead><tbody>\n    ${done.map((c) => `<tr><td class=\"small\">${dt(c.created_at)}</td><td class=\"small\">${dt(c.closed_at)}</td><td>${esc(c.title)}</td><td class=\"small\">${esc(c.device_label || c.hostname || '—')}</td>\n      <td>${esc(c.tech_name || '—')}</td><td style=\"white-space:pre-line;min-width:220px\">${esc(c.actions || '')}</td>\n      <td><span class=\"tag ${CALL_ST[c.status][1]}\">${CALL_ST[c.status][0]}</span></td></tr>`).join('')}</tbody></table></div>` : '<div class=\"empty\">אין עדיין קריאות שנסגרו</div>'}`;\n}\nfunction bindCalls(root) {\n  const find = (id) => (window.__calls || []).find((c) => String(c.id) === String(id));\n  $$('[data-rc]', root).forEach((b) => (b.onclick = () => remoteControl(+b.dataset.rc)));\n  $$('[data-accept]', root).forEach((b) => (b.onclick = async () => { try { await api(`/api/calls/${b.dataset.accept}/accept`, { method: 'POST' }); toast('סומן בטיפול'); route(); } catch (e) { fail(e); } }));\n  $$('[data-close]', root).forEach((b) => (b.onclick = () => closeCallDialog(find(b.dataset.close))));\n  $$('[data-editcall]', root).forEach((b) => (b.onclick = () => editCallDialog(find(b.dataset.editcall))));\n  $$('[data-cancel]', root).forEach((b) => (b.onclick = () => {\n    modal('ביטול קריאה', '<div class=\"f\"><label>סיבה</label><input name=\"reason\" placeholder=\"למשל: הלקוח פתר בעצמו\"></div>', async (bg) => {\n      await api(`/api/calls/${b.dataset.cancel}/cancel`, { method: 'POST', body: form(bg) }); route();\n    }, 'ביטול הקריאה');\n  }));\n}\non(/^\\/calls$/, async (m, q, main) => {\n  const tab = q.get('tab') || 'active';\n  const { calls } = await api('/api/calls?status=' + tab);\n  window.__calls = calls;\n  main.innerHTML = top('קריאות שירות', `<button class=\"btn\" id=\"newcall\">${I('plus')} קריאה חדשה</button>`) + `\n    <div class=\"btns\" style=\"margin-bottom:14px\"><a class=\"btn ${tab === 'active' ? '' : 'sec'}\" href=\"#/calls\">פתוחות</a><a class=\"btn ${tab === 'done' ? '' : 'sec'}\" href=\"#/calls?tab=done\">סגורות</a></div>\n    ${tab === 'active'\n      ? (calls.length ? calls.map((c) => callCard(c)).join('') : `<div class=\"card empty\">אין קריאות פתוחות. משתמשים פותחים קריאה מהאייקון של MiroDesk ליד השעון, ואתה מקבל התרעה לטלפון.</div>`)\n      : `<div class=\"card\"><div class=\"tw\"><table><thead><tr><th>נסגרה</th><th>לקוח</th><th>נושא</th><th>מחשב</th><th>טכנאי</th><th>מה בוצע</th><th>סטטוס</th></tr></thead><tbody>\n        ${calls.map((c) => `<tr><td class=\"small\">${dt(c.closed_at)}</td><td><a href=\"#/customers/${c.customer_id}\">${esc(c.customer)}</a></td><td>${esc(c.title)}</td><td class=\"small\">${esc(c.device_label || c.hostname || '—')}</td><td>${esc(c.tech_name || '—')}</td><td style=\"white-space:pre-line;min-width:220px\">${esc(c.actions || '')}</td><td><span class=\"tag ${CALL_ST[c.status][1]}\">${CALL_ST[c.status][0]}</span></td></tr>`).join('') || '<tr><td colspan=\"7\" class=\"empty\">אין קריאות סגורות</td></tr>'}\n        </tbody></table></div></div>`}`;\n  $('#newcall').onclick = () => callDialog({});\n  bindCalls(main);\n}, { nav: 'calls' });\nasync function enablePush() {\n  if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw new Error('הדפדפן לא תומך בהתרעות. באייפון: פתח בספארי ← שתף ← \"הוסף למסך הבית\", ופתח מהאייקון.');\n  const perm = await Notification.requestPermission();\n  if (perm !== 'granted') throw new Error('ההרשאה להתרעות נדחתה');\n  const reg = await navigator.serviceWorker.ready;\n  const { key } = await api('/api/push/key');\n  let sub = await reg.pushManager.getSubscription();\n  if (!sub) {\n    const raw = atob(key.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((key.length + 3) % 4));\n    sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: Uint8Array.from(raw, (c) => c.charCodeAt(0)) });\n  }\n  await api('/api/push/subscribe', { method: 'POST', body: { endpoint: sub.endpoint } });\n}\n\non(/^\\/alerts$/, async (m, q, main) => {\n  const resolved = q.get('resolved') === '1';\n  const { alerts } = await api('/api/alerts' + (resolved ? '?resolved=1' : ''));\n  main.innerHTML = top('התראות', `<a class=\"btn sec\" href=\"#/alerts${resolved ? '' : '?resolved=1'}\">${resolved ? 'התראות פתוחות' : 'היסטוריה'}</a>`) + `<div class=\"card\">${alertsTable(alerts)}</div>`;\n  bindAlerts(main, route);\n}, { nav: 'alerts' });\n\n// ---------- software search ----------\non(/^\\/software$/, async (m, q, main) => {\n  main.innerHTML = top('חיפוש תוכנות') + `<div class=\"card\"><p class=\"muted\" style=\"margin-top:0\">איפה מותקנת תוכנה מסוימת? למשל AnyDesk, Office 2016, Chrome.</p>\n    <div class=\"f\" style=\"max-width:380px\"><input id=\"s\" placeholder=\"שם תוכנה (2 תווים לפחות)\" value=\"${esc(q.get('q') || '')}\"></div><div id=\"res\"></div></div>`;\n  const load = async () => {\n    const { rows } = await api('/api/software?q=' + encodeURIComponent($('#s').value));\n    $('#res').innerHTML = rows.length ? `<p class=\"small muted\">${rows.length} תוצאות</p><div class=\"tw\"><table><thead><tr><th>תוכנה</th><th>גרסה</th><th>מחשב</th><th>לקוח</th></tr></thead><tbody>${rows.map((x) => `<tr><td dir=\"auto\">${esc(x.name)}</td><td class=\"num\">${esc(x.version || '')}</td><td><a href=\"#/devices/${x.device_id}?t=sw\">${esc(x.label || x.hostname)}</a></td><td>${esc(x.customer)}</td></tr>`).join('')}</tbody></table></div>` : ($('#s').value.trim().length >= 2 ? '<div class=\"empty\">לא נמצאו מחשבים עם התוכנה הזו</div>' : '');\n  };\n  let tmr;\n  $('#s').oninput = () => { clearTimeout(tmr); tmr = setTimeout(load, 350); };\n  if (q.get('q')) await load();\n}, { nav: 'software' });\n\n// ---------- team ----------\non(/^\\/team$/, async (m, q, main) => {\n  const { users } = await api('/api/users');\n  main.innerHTML = top('צוות וטכנאים', `<button class=\"btn\" id=\"add\">${I('plus')} משתמש חדש</button>`) + `<div class=\"card\"><div class=\"tw\"><table><thead><tr><th>שם</th><th>מייל</th><th>תפקיד</th><th>2FA</th><th>כניסה אחרונה</th><th></th></tr></thead><tbody>\n    ${users.map((u) => `<tr><td>${esc(u.name || '—')}</td><td class=\"ltr\">${esc(u.email)}</td><td>${ROLE_HE[u.role]}</td><td>${u.totp_enabled ? '<span class=\"tag ok\">פעיל</span>' : '<span class=\"tag\">כבוי</span>'}</td><td class=\"muted\">${ago(u.last_login)}</td>\n      <td>${u.id === ME.user.id ? '' : `<button class=\"btn sm ${u.active ? 'bad' : 'sec'}\" data-u=\"${u.id}\" data-a=\"${u.active ? 0 : 1}\">${u.active ? 'השבתה' : 'הפעלה'}</button>`}</td></tr>`).join('')}\n    </tbody></table></div></div>`;\n  $$('[data-u]', main).forEach((b) => (b.onclick = async () => { try { await api(`/api/users/${b.dataset.u}`, { method: 'PUT', body: { active: b.dataset.a === '1' } }); route(); } catch (e) { fail(e); } }));\n  $('#add').onclick = () => modal('משתמש חדש', `<div class=\"f\"><label>שם</label><input name=\"name\"></div><div class=\"f\"><label>מייל</label><input name=\"email\" type=\"email\" dir=\"ltr\"></div>\n    <div class=\"f\"><label>סיסמה ראשונית (8+ תווים)</label><input name=\"password\" type=\"text\" dir=\"ltr\"></div>\n    <div class=\"f\"><label>תפקיד</label><select name=\"role\"><option value=\"tech\">טכנאי – לקוחות, מחשבים ושליטה מרחוק</option><option value=\"admin\">מנהל – גם הגדרות, צוות ומחיקות</option></select></div>`,\n  async (bg) => { await api('/api/users', { method: 'POST', body: form(bg) }); route(); }, 'יצירה');\n}, { nav: 'team', admin: true });\n\n// ---------- audit ----------\nconst AUDIT_HE = { login: 'כניסה', login_failed: 'כניסה נכשלה', remote_control: 'שליטה מרחוק', customer_created: 'לקוח נוצר', customer_updated: 'לקוח עודכן', customer_deleted: 'לקוח נמחק',\n  device_removed: 'מחשב הוסר', install_link_reset: 'קישור התקנה חדש', settings_saved: 'הגדרות נשמרו', user_created: 'משתמש נוצר', password_changed: 'סיסמה הוחלפה', '2fa_enabled': 'אימות דו-שלבי הופעל', message_sent: 'הודעה נשלחה',\n  policy_customer: 'מדיניות לקוח עודכנה', policy_device: 'מדיניות מחשב עודכנה', uninstall_code: 'הוצג קוד הסרה', uninstall_unlocked: 'הותרה הסרה', uninstall_relocked: 'בוטל היתר הסרה',\n  agent_uninstalled: 'הסוכן הוסר ממחשב', update_all: 'עדכון גרסה לכל המחשבים', ransomware_detected: 'זוהתה כופרה', isolation_released: 'שחרור מבידוד' };\non(/^\\/audit$/, async (m, q, main) => {\n  const { rows } = await api('/api/audit');\n  main.innerHTML = top('יומן פעולות') + `<div class=\"card\"><div class=\"tw\"><table><thead><tr><th>מתי</th><th>משתמש</th><th>פעולה</th><th>יעד</th><th>IP</th></tr></thead><tbody>\n    ${rows.map((r) => `<tr><td class=\"muted\">${dt(r.ts)}</td><td>${esc(r.name || r.email || '—')}</td><td>${r.action === 'remote_control' ? `<span class=\"tag blue\">${AUDIT_HE[r.action]}</span>` : r.action === 'login_failed' ? `<span class=\"tag critical\">${AUDIT_HE[r.action]}</span>` : esc(AUDIT_HE[r.action] || r.action)}</td>\n      <td>${esc(r.target || '')}</td><td class=\"num\">${esc(r.ip || '')}</td></tr>`).join('')}</tbody></table></div></div>`;\n}, { nav: 'audit', admin: true });\n\n// ---------- settings ----------\nfunction wmPreview(s, c = {}) {\n  const pos = c.wm_position || 'br';\n  return `<div class=\"wm-prev\"><div class=\"w ${pos}\" style=\"opacity:${(c.wm_opacity ?? 35) / 100 + 0.25}\">${s.has_logo ? `<img src=\"/api/settings/logo?v=${s.logo_ver}\" alt=\"\">` : LOGO_ICON(30)}\n    <div><b>${esc(s.wm_company || '')}</b><br>מחשב: קבלה – דנה · DESKTOP-ABC123<br>IP: 192.168.1.23${s.wm_phone ? `<br>תמיכה: ${esc(s.wm_phone)}` : ''}${c.wm_text ? `<br>${esc(c.wm_text)}` : ''}</div></div><div class=\"task\"></div></div>`;\n}\non(/^\\/settings$/, async (m, q, main) => {\n  const { settings: s, update: U } = await api('/api/settings');\n  const admin = ME.user.role === 'admin';\n  const dis = admin ? '' : 'disabled';\n  main.innerHTML = top('הגדרות') + `\n    <div class=\"card\"><h2>${I('mobile')} התרעות לטלפון על קריאות חדשות</h2>\n      <p class=\"small muted\">התקן את הקונסול כאפליקציה: באנדרואיד – תפריט כרום ← \"התקן אפליקציה\". באייפון – ספארי ← שתף ← \"הוסף למסך הבית\". אחר כך לחץ כאן מתוך האפליקציה (וגם במחשב, בכרום):</p>\n      <div class=\"btns\"><button class=\"btn\" id=\"push\">הפעל התרעות במכשיר הזה</button><button class=\"btn sec\" id=\"ptest\">שלח התרעת בדיקה</button></div></div>\n    <div class=\"card\"><h2>${I('screen')} מיתוג וסימן מים</h2>\n      <div class=\"grid g2\"><div>\n        <div class=\"f\"><label>שם החברה בסימן המים</label><input name=\"wm_company\" value=\"${esc(s.wm_company)}\" ${dis}></div>\n        <div class=\"f\"><label>טלפון תמיכה</label><input name=\"wm_phone\" value=\"${esc(s.wm_phone)}\" dir=\"ltr\" ${dis}></div>\n        <div class=\"f\"><label>לוגו (PNG שקוף מומלץ, עד 300KB)</label><div class=\"btns\"><input type=\"file\" id=\"logo\" accept=\"image/png,image/jpeg,image/webp\" ${dis} style=\"flex:1\">${s.has_logo && admin ? '<button class=\"btn sm sec\" id=\"dellogo\">הסרה</button>' : ''}</div></div>\n      </div><div><label>תצוגה מקדימה</label><div id=\"prev\">${wmPreview(s)}</div><p class=\"small muted\">המיקום, השקיפות והשורה הנוספת נקבעים לכל לקוח בכרטיס שלו.</p></div></div>\n    </div>\n    <div class=\"card\"><h2>${I('remote')} שרת השליטה מרחוק (RustDesk)</h2>\n      ${s.rd_locked ? '<div class=\"banner blue\">השרת מוגדר במשתני ה-Worker (RD_SERVER / RD_KEY).</div>' : ''}\n      <div class=\"row\"><div class=\"f\"><label>כתובת שרת ID (hbbs)</label><input name=\"rd_server\" value=\"${esc(s.rd_server)}\" dir=\"ltr\" placeholder=\"rd.mirotech.tech\" ${s.rd_locked ? 'disabled' : dis}></div>\n      <div class=\"f\"><label>מפתח ציבורי (id_ed25519.pub)</label><input name=\"rd_key\" value=\"${esc(s.rd_key)}\" dir=\"ltr\" ${s.rd_locked ? 'disabled' : dis}></div></div>\n      <div class=\"sup-h\">תוסף טשטוש תמונות (SafeView)</div>\n      <div class=\"f\"><label>מזהה התוסף בחנות של Chrome (32 אותיות)</label><input name=\"ext_id\" value=\"${esc(s.ext_id || '')}\" dir=\"ltr\" placeholder=\"abcdefghijklmnopabcdefghijklmnop\" ${dis}></div>\n      <div class=\"f\"><label>מזהה התוסף ב-Firefox (אחרי אישור של Mozilla)</label><input name=\"ext_ff\" value=\"${esc(s.ext_ff || '')}\" dir=\"ltr\" placeholder=\"safeview@mirotech.solutions\" ${dis}></div>\n      <p class=\"small muted\" style=\"margin:0 0 8px\">התוסף מותקן אוטומטית ב-Chrome, Edge ו-Brave (ומ-Firefox כשהמזהה שלו מוזן) בכל לקוח שהפעיל \"טשטוש תמונות וסרטונים\".</p>\n      <div class=\"sup-h\">מחשבים בלי ניטור</div>\n      <p class=\"small muted\" style=\"margin:0 0 8px\">שולחים ללקוח את הקישור. הוא מוריד את תוכנת התמיכה (בלי התקנה, כבר מחוברת לשרת שלנו) ומקריא לך מזהה וסיסמה.</p>\n      <div class=\"btns\"><input readonly dir=\"ltr\" value=\"${location.origin}/support\" style=\"flex:1\"><button class=\"btn sm sec\" id=\"supcopy\">העתקה</button><a class=\"btn sm sec\" href=\"/support\" target=\"_blank\">פתיחה</a></div>\n    </div>\n    <div class=\"card\"><h2>${I('settings')} סוכן ותדירות</h2>\n      <div class=\"row\"><div class=\"f\"><label>דיווח מצב כל (שניות)</label><input name=\"poll_seconds\" type=\"number\" min=\"60\" value=\"${esc(s.poll_seconds)}\" ${dis}></div>\n      <div class=\"f\"><label>מלאי מלא כל (שעות)</label><input name=\"inventory_hours\" type=\"number\" min=\"1\" value=\"${esc(s.inventory_hours)}\" ${dis}></div>\n      <div class=\"f\"><label>אזהרת דיסק מתחת ל-(%)</label><input name=\"disk_warn_pct\" type=\"number\" value=\"${esc(s.disk_warn_pct)}\" ${dis}></div>\n      <div class=\"f\"><label>קריטי מתחת ל-(%)</label><input name=\"disk_crit_pct\" type=\"number\" value=\"${esc(s.disk_crit_pct)}\" ${dis}></div></div>\n      <div class=\"f\"><label>קישור לקובץ ההתקנה (GitHub Release) – אם אין R2</label><input name=\"installer_url\" value=\"${esc(s.installer_url)}\" dir=\"ltr\" placeholder=\"https://github.com/…/releases/latest/download/MiroDesk_Setup.exe\" ${dis}></div>\n      ${admin ? '<button class=\"btn\" id=\"save\">שמירה</button>' : ''}\n    </div>\n    <div class=\"card\"><h2>${I('refresh')} עדכוני גרסה לסוכן</h2>\n      <div class=\"specs\" style=\"margin-bottom:12px\"><div><span>הגרסה האחרונה</span><b>${U.latest ? esc(U.latest) : U.error ? `<span class=\"tag critical\">${esc(U.error)}</span>` : 'לא נמצאה (צריך קישור GitHub Releases למעלה)'}</b></div>\n        <div><span>מחשבים בגרסה ישנה</span><b>${U.latest ? fmt(U.outdated) : '—'}</b></div>\n        <div><span>גרסאות מותקנות</span><b>${U.versions.length ? U.versions.map((v) => `${esc(v.v)} (${fmt(v.n)})`).join(' · ') : '—'}</b></div></div>\n      <label class=\"chk\"><input type=\"checkbox\" id=\"autoup\" ${s.auto_update ? 'checked' : ''} ${dis}> עדכון אוטומטי: המחשבים מתעדכנים בלילה (00:00–05:00), ומחשב שלא היה דלוק בלילה מתעדכן אחרי 3 ימים</label>\n      ${admin && U.latest && U.outdated ? `<div class=\"btns\" style=\"margin-top:10px\"><button class=\"btn\" id=\"upall\">${I('refresh')} עדכון ${fmt(U.outdated)} מחשבים עכשיו</button></div>` : ''}\n    </div>\n    <div class=\"card\"><h2>${I('lock')} אבטחה</h2>\n      <div class=\"btns\"><button class=\"btn sec\" id=\"pw\">החלפת סיסמה</button>${ME.user.totp ? '<span class=\"tag ok\">אימות דו-שלבי פעיל</span>' : '<button class=\"btn\" id=\"tfa\">הפעלת אימות דו-שלבי</button>'}</div>\n    </div>`;\n  const collect = () => form(main);\n  const repaint = () => { $('#prev').innerHTML = wmPreview({ ...s, ...collect() }); };\n  $$('[name=wm_company],[name=wm_phone]', main).forEach((el) => (el.oninput = repaint));\n  $('#supcopy').onclick = () => copy(`${location.origin}/support`, 'הקישור הועתק');\n  $('#push').onclick = async () => { try { await enablePush(); toast('ההתרעות הופעלו במכשיר הזה ✔'); } catch (e) { fail(e); } };\n  $('#ptest').onclick = async () => { try { const r = await api('/api/push/test', { method: 'POST' }); toast(r.sent.length ? 'נשלחה התרעת בדיקה' : 'אין מכשירים רשומים – הפעל התרעות קודם', !r.sent.length); } catch (e) { fail(e); } };\n  const sv = $('#save');\n  if (sv) sv.onclick = async () => { const b = collect(); delete b.code; try { await api('/api/settings', { method: 'POST', body: b }); ME = null; toast('נשמר'); route(); } catch (e) { fail(e); } };\n  const au = $('#autoup');\n  if (au && admin) au.onchange = async () => { await api('/api/settings', { method: 'POST', body: { auto_update: au.checked } }); toast('נשמר'); };\n  const ua = $('#upall');\n  if (ua) ua.onclick = async () => { const r = await api('/api/settings/update-all', { method: 'POST' }); toast(`${r.count} מחשבים יתעדכנו לגרסה ${r.version} בדיווח הבא`); route(); };\n  const lf = $('#logo');\n  if (lf) lf.onchange = () => {\n    const f = lf.files[0];\n    if (!f) return;\n    const rd = new FileReader();\n    rd.onload = async () => { try { await api('/api/settings/logo', { method: 'POST', body: { data: rd.result } }); toast('הלוגו עודכן'); route(); } catch (e) { fail(e); } };\n    rd.readAsDataURL(f);\n  };\n  const dl = $('#dellogo');\n  if (dl) dl.onclick = async () => { await api('/api/settings/logo', { method: 'DELETE' }); route(); };\n  $('#pw').onclick = () => modal('החלפת סיסמה', '<div class=\"f\"><label>סיסמה נוכחית</label><input name=\"current\" type=\"password\"></div><div class=\"f\"><label>סיסמה חדשה (8+ תווים)</label><input name=\"password\" type=\"password\"></div>',\n    async (bg) => { await api('/api/me/password', { method: 'POST', body: form(bg) }); toast('הסיסמה הוחלפה'); });\n  const tf = $('#tfa');\n  if (tf) tf.onclick = async () => {\n    const r = await api('/api/me/2fa/setup', { method: 'POST' });\n    modal('הפעלת אימות דו-שלבי', `<p>הוסיפו לאפליקציית האימות (Google / Microsoft Authenticator) את המפתח:</p><p class=\"code\" style=\"text-align:center;font-size:16px\">${esc(r.secret)}</p>\n      <p class=\"small muted\">או פתחו בטלפון: <a href=\"${esc(r.uri)}\">קישור הוספה</a></p><div class=\"f\"><label>קוד מהאפליקציה</label><input name=\"code\" inputmode=\"numeric\" dir=\"ltr\"></div>`,\n    async (bg) => {\n      const x = await api('/api/me/2fa/enable', { method: 'POST', body: form(bg) });\n      ME = null;\n      modal('קודי שחזור – שמרו במקום בטוח', `<p>כל קוד עובד פעם אחת, אם הטלפון לא זמין:</p><p class=\"code\" style=\"line-height:2\">${x.codes.map(esc).join('<br>')}</p>`, null);\n      route();\n    }, 'הפעלה');\n  };\n}, { nav: 'settings' });\n\nif ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});\nroute();\n})();\n"},"/icon-192.png":{"type":"image/png","b64":true,"body":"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"},"/icon-32.png":{"type":"image/png","b64":true,"body":"iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEB0lEQVR4nL2WW0ycRRTHfzP7Lde9US62odYElmCokGLTptZCRYMxFVObICaNl2CqkZf6aMKLNrEx+oqNjbUqaUjTVPEBkpYY6wLVKrWlllRw26KlhXLbwi50KXv5xgd2kQUWWFz6TyYz35wz8/9/52TmjGAOTLk7s4xSO4jiRSAPSCU+cAPdKNUwJkzHuHFmOmwQ4cE6++5XFOo4YI4TaTT0SCn3uZyOnlkBIfJTcwWtMVxBnac8vW3XhSl3Z5ZRaDdY+z+PhODqWLbcqoVyHkEutCSEpoX8ANTMWP03nrGp2X655g8qpgJzAqwosvWr1zWUqJglSEjFuvcwKdkFGFUATflDLYAx1IfnwvZkNYVFubHgCfVuLMqDOdTPfLsxKQ+X7/g40JoxK0Qo/Q0NVG5YVFLRSwghGTz2KgT9cYyAIElaqH92iDfz3BzttoV32KIBpvCG0pSBf/gv9PtjMaVzJfAg6BhO5FGTf+60Ta5ms6KCPMp2bYuLMC0W57ycTRx8Zz+Z6TZc99xUPF+C4+dLNLW0YtQ0Dr3/LrWHP4tJQEwRKH9mBz+1d9B+4TIDgyM0nD7Dvj1lCCH45IP38PkDMZHHJCArcx3PlWzHajFjMBg4197Ba1V7sJhNnPziYy52XuPDT4+unQClK5RSCCkQQpCQoFFc+Dh/9/VjtZg52Xg2ZvKYBIy4xnD8cgmfz49SiprqKo4cP4XBIPnyROOqyGMSANDc0kZBfg4lO54kNSWZmuoqHkz7+K75x1ULiOkU/HN7gNqP6sh5LBur1Uzn1Z5VE69KQBi9t/r/N3EYq7qI4okFEUgprsSyZW/ci9GMfYKv/kxeWoC381smHUfi/J8CsHJom45G5GUVIUD3DJGcX4ZMTYfg9OzS+dVQCANKBSOqoSZAV3rUipggdYozfLT0JUQXMNXVROKmraw/0IARfdEUhCRgCbojUlCo/4FCoguxaArMaoKuu4J6pzUyNmn2UsU8LPUisj5Rjm1DLrd++DwiAtWlOQwP9nPW6V3Zi2ixCIShAg9QUepKysZCJm9fITDtjZjvHXKza4OR77v8iy+M8t6N6RimFpSTmGXH1d26wParcxh7hpGX7XosWyLS7KXjgHVpL4n5hVps+U9D30WCd6+FjqKPVHUfmxrDpsbYnuml4pEBfrvpoub8evQFyV0AjwZcAXYv5xkcv8PE76cx6j6MUXycI9N8PSxJCkTzWICbmoATajkBSsd74Ru8SzqFYQDSV+QpUE3y3kZZD3StaEV84fZLQ53E4QgYdL0ScD1EcqUEb004HaMSYLT3vFNKuQvofgjkbiWoHL/e1gjzD+fmzQlp0+lvA/uBAsAWJ9JJwClQzX5pqJtwOkbDhn8BWvncsl7whJEAAAAASUVORK5CYII="},"/icon-512.png":{"type":"image/png","b64":true,"body":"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D1TeHrhi1VqdOzvZ+k3ZPvdY07adezH80ls4+RNZDAMAkc5++W2N4fuYOXceLr7uHmzdtsvnGqqqYubcHzB0zI3YtNX72xmJKLTxGgAinf2yck1A9vHXhi3oO3IcLr9gOO65dRxaNmuiaduqpxM+OfVNn9YxIKLwwABApLN1f29FQWGRYdcBFBQWYf2mLACVpxw++ux7fPz5PHQ5pR2GDeqD/md2R5NGqUhv3BDRUQ4cPpKHQzm52JK1Ez8v/Q0/LvoVR3LzDemNiEIHAwCRztxuFctW/olRZw8wpP6ylX/C7T5x0SEpJf7asAV/bdiC/5v+niH7JaLwwmsAiAzw9sdfhmRtIrIOBgAiAyxc9jtenPGJ7nVfnPEJr9YnIl3wFACRQf77zGv4c90m3Dr+MnQ9rYNPj+IFAJfbjb/Wb8bLb32KL79fpG+TRGRZDABEBvry+0WctIkoKPEUABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQUxABAREVkQAwAREZEFMQAQERFZEAMAERGRBTEAEBERWRADABERkQXZzW4gOMkT/tdo0oITXhM1xopqHwOo/FzW8dpJn8vjX63ctvrnNV5D7a8d//z4l07s88SxtXwP1bar2We934Os5Xuo6/ur/rmspy8fe669D209V37u4TXp4ffdQ58nvCY1/t2p7XuQGv/u1PY9yPq+P+nxF074HCe/Juva1s/aHn/hn9c97B8e6npVu96+cdL+PW8LDfv2oW/pbW3Pfya1b19PbelrbdSzX41/j6Tn2pX/rfnvg6rjEQAiIiILYgAgIiKyIAYAIiIiC2IAICIisiAGACIiIgtiACAiIrIgBgAiIiILYgAgIiKyIAYAIiIiC2IAICIisiAGACIiIgtiACAiIrIgBgAiIiILYgAgIiKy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"},"/icon.svg":{"type":"image/svg+xml","body":"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" width=\"512\" height=\"512\">\n  <rect width=\"512\" height=\"512\" rx=\"112\" fill=\"#11243E\"/>\n  <defs>\n    <linearGradient id=\"brandGrad\" x1=\"0%\" y1=\"0%\" x2=\"100%\" y2=\"0%\">\n      <stop offset=\"0%\" stop-color=\"#2596FF\"/>\n      <stop offset=\"50%\" stop-color=\"#5889C8\"/>\n      <stop offset=\"100%\" stop-color=\"#FF8319\"/>\n    </linearGradient>\n    <linearGradient id=\"chinGrad\" gradientUnits=\"userSpaceOnUse\" x1=\"64\" y1=\"0\" x2=\"448\" y2=\"0\">\n      <stop offset=\"0%\" stop-color=\"#2596FF\"/>\n      <stop offset=\"50%\" stop-color=\"#5889C8\"/>\n      <stop offset=\"100%\" stop-color=\"#FF8319\"/>\n    </linearGradient>\n  </defs>\n\n  <!-- Monitor Outer Frame -->\n  <rect x=\"64\" y=\"88\" width=\"384\" height=\"256\" rx=\"24\" ry=\"24\" fill=\"none\" stroke=\"url(#brandGrad)\" stroke-width=\"18\" stroke-linejoin=\"round\"/>\n  \n  <!-- Monitor Bottom Chin Line -->\n  <line x1=\"64\" y1=\"296\" x2=\"448\" y2=\"296\" stroke=\"url(#chinGrad)\" stroke-width=\"16\"/>\n\n  <!-- Monitor Stand Neck -->\n  <path d=\"M 212 344 C 212 380, 196 404, 168 416 L 344 416 C 316 404, 300 380, 300 344\" fill=\"none\" stroke=\"url(#brandGrad)\" stroke-width=\"18\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\n\n  <!-- Inside Screen: Gear Outline (Left-Center) -->\n  <g transform=\"translate(226, 192)\" fill=\"none\" stroke=\"#FFFFFF\" stroke-width=\"11\" stroke-linecap=\"round\" stroke-linejoin=\"round\">\n    <circle cx=\"0\" cy=\"0\" r=\"20\"/>\n    <path d=\"M -8 -48 L 8 -48 L 11 -36 A 38 38 0 0 1 22 -31 L 33 -37 L 44 -26 L 37 -15 A 38 38 0 0 1 42 -4 L 54 -1 L 54 15 L 42 18 A 38 38 0 0 1 37 29 L 44 40 L 33 51 L 22 44 A 38 38 0 0 1 11 49 L 8 61 L -8 61 L -11 49 A 38 38 0 0 1 -22 44 L -33 51 L -44 40 L -37 29 A 38 38 0 0 1 -42 18 L -54 15 L -54 -1 L -42 -4 A 38 38 0 0 1 -37 -15 L -44 -26 L -33 -37 L -22 -31 A 38 38 0 0 1 -11 -36 Z\" transform=\"translate(0, -6.5) scale(0.88)\"/>\n  </g>\n\n  <!-- Inside Screen: Screwdriver Outline (Diagonal Crossing) -->\n  <g transform=\"translate(278, 192) rotate(45)\" fill=\"none\" stroke=\"#FFFFFF\" stroke-width=\"11\" stroke-linecap=\"round\" stroke-linejoin=\"round\">\n    <!-- Handle -->\n    <rect x=\"-12\" y=\"6\" width=\"24\" height=\"48\" rx=\"10\" fill=\"#11243E\" stroke=\"#FFFFFF\" stroke-width=\"11\"/>\n    <!-- Shaft -->\n    <line x1=\"0\" y1=\"6\" x2=\"0\" y2=\"-42\"/>\n    <!-- Tip -->\n    <polygon points=\"-5,-42 5,-42 3,-54 -3,-54\" fill=\"#FFFFFF\" stroke=\"#FFFFFF\" stroke-width=\"4\"/>\n  </g>\n</svg>\n"},"/index.html":{"type":"text/html; charset=utf-8","body":"<!doctype html>\n<html lang=\"he\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#13294B\">\n<title>MiroDesk – ניהול מחשבים ושליטה מרחוק</title>\n<link rel=\"manifest\" href=\"/manifest.json\">\n<link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\">\n<link rel=\"icon\" href=\"/icon-32.png\" sizes=\"32x32\" type=\"image/png\">\n<link rel=\"apple-touch-icon\" href=\"/icon-512.png\">\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Heebo:wght@400;500;700;800&display=swap\">\n<link rel=\"preload\" href=\"/wm-700.ttf\" as=\"font\" type=\"font/ttf\" crossorigin>\n<link rel=\"stylesheet\" href=\"/app.css\">\n</head>\n<body>\n<div id=\"app\"><div class=\"boot\">טוען…</div></div>\n<div id=\"toast\"></div>\n<script src=\"/app.js\"></script>\n</body>\n</html>\n"},"/manifest.json":{"type":"application/manifest+json","body":"{\"name\":\"MiroDesk\",\"short_name\":\"MiroDesk\",\"start_url\":\"/\",\"display\":\"standalone\",\"background_color\":\"#F4F6FA\",\"theme_color\":\"#13294B\",\"dir\":\"rtl\",\"lang\":\"he\",\"icons\":[{\"src\":\"/icon.svg\",\"sizes\":\"any\",\"type\":\"image/svg+xml\"},{\"src\":\"/icon-192.png\",\"sizes\":\"192x192\",\"type\":\"image/png\"},{\"src\":\"/icon-512.png\",\"sizes\":\"512x512\",\"type\":\"image/png\"}]}\n"},"/r.js":{"type":"application/javascript; charset=utf-8","body":"/* Service-call page: shrink photos in the browser before upload (max 1600px, JPEG ~70%). */\n(function () {\n  var input = document.getElementById('photo');\n  var thumbs = document.getElementById('thumbs');\n  var label = document.getElementById('phl');\n  var form = document.getElementById('rf');\n  var send = document.getElementById('sendb');\n  if (!input || !form || !window.DataTransfer) return;\n  var MAX = 3, SIDE = 1600, Q = 0.7;\n  var busy = false;\n\n  function shrink(file) {\n    return new Promise(function (resolve) {\n      if (!/^image\\//.test(file.type)) return resolve(null);\n      var url = URL.createObjectURL(file);\n      var img = new Image();\n      img.onload = function () {\n        var w = img.naturalWidth, h = img.naturalHeight, k = Math.min(1, SIDE / Math.max(w, h));\n        var c = document.createElement('canvas');\n        c.width = Math.round(w * k); c.height = Math.round(h * k);\n        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);\n        URL.revokeObjectURL(url);\n        c.toBlob(function (b) {\n          resolve(b ? new File([b], 'photo.jpg', { type: 'image/jpeg' }) : file);\n        }, 'image/jpeg', Q);\n      };\n      img.onerror = function () { URL.revokeObjectURL(url); resolve(file.size <= 1500000 ? file : null); };\n      img.src = url;\n    });\n  }\n\n  input.addEventListener('change', function () {\n    var files = Array.prototype.slice.call(input.files || [], 0, MAX);\n    if (!files.length) { thumbs.innerHTML = ''; label.textContent = 'צירוף צילום מסך או תמונה של התקלה'; return; }\n    busy = true; send.disabled = true; label.textContent = 'מכין תמונות…';\n    Promise.all(files.map(shrink)).then(function (out) {\n      var dt = new DataTransfer();\n      thumbs.innerHTML = '';\n      out.forEach(function (f) {\n        if (!f) return;\n        dt.items.add(f);\n        var im = document.createElement('img');\n        im.alt = 'תמונה מצורפת';\n        im.src = URL.createObjectURL(f);\n        thumbs.appendChild(im);\n      });\n      input.files = dt.files;\n      label.textContent = dt.files.length === 1 ? 'תמונה אחת צורפה · החלפה' : dt.files.length ? dt.files.length + ' תמונות צורפו · החלפה' : 'צירוף צילום מסך או תמונה של התקלה';\n      busy = false; send.disabled = false;\n    });\n  });\n\n  form.addEventListener('submit', function (e) {\n    if (busy) { e.preventDefault(); return; }\n    send.disabled = true; send.textContent = 'שולח…';\n  });\n})();\n"},"/sw.js":{"type":"application/javascript; charset=utf-8","body":"// MiroDesk service worker: web push (payload-less, like OmniPrint) → the note is fetched from the console\nself.addEventListener('install', () => self.skipWaiting());\nself.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));\nself.addEventListener('push', (e) => {\n  e.waitUntil((async () => {\n    let title = 'MiroDesk', body = 'הודעה חדשה', tag = 'md', url = '/#/calls';\n    try {\n      const n = await (await fetch('/api/notifications/latest', { credentials: 'include' })).json();\n      if (n.note) { title = n.note.title || title; body = n.note.body || ''; tag = 'n' + n.note.id; url = n.note.url || url; }\n    } catch (err) {}\n    await self.registration.showNotification(title, { body, tag, icon: '/icon-192.png', badge: '/icon-192.png', dir: 'rtl', lang: 'he', requireInteraction: url === '/#/calls', data: { url } });\n  })());\n});\nself.addEventListener('notificationclick', (e) => {\n  e.notification.close();\n  e.waitUntil((async () => {\n    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });\n    for (const c of all) { if ('focus' in c) { c.navigate(e.notification.data.url); return c.focus(); } }\n    return self.clients.openWindow(e.notification.data.url);\n  })());\n});\n"},"/wm-700.ttf":{"type":"font/ttf","b64":true,"body":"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"}};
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
  await run(env, 'DELETE FROM notifications WHERE created_at < ?', t - 30 * DAY);
  await run(env, `DELETE FROM call_photos WHERE created_at < ? OR call_id IN (SELECT id FROM service_calls WHERE status IN ('done','cancelled') AND COALESCE(closed_at, created_at) < ?)`, t - PHOTO_MAX_DAYS * DAY, t - PHOTO_KEEP_DAYS * DAY);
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
  // service-call page (tray → פתיחת קריאה), like OmniPrint's QR page
  if (M === 'GET' && (m = path.match(/^\/support(?:\/(download))?\/?$/))) return supportPage(req, env, url, m[1]);
  if ((m = path.match(/^\/r\/([a-z0-9]{20})(?:\/(cancel|logo))?$/))) return reportPage(req, env, ctx, m[1], origin, m[2], url);
  if (path === '/api/agent/ping') return J({ ok: true, service: 'mirodesk', time: now() });
  if (path.startsWith('/api/agent/')) return agentApi(req, env, path, url, ctx);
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
        rd_locked: !!env.RD_SERVER, installer_url: s.installer_url || '', has_logo: !!s.wm_logo, logo_ver: +(s.wm_logo_ver || 0), auto_update: s.auto_update !== '0', ext_id: s.ext_id || '', ext_ff: s.ext_ff || '' },
        update: await (async () => { const lr = await latestRelease(env); const vs = await all(env, 'SELECT agent_version AS v, COUNT(*) AS n FROM devices WHERE revoked=0 AND agent_version IS NOT NULL GROUP BY 1');
          return { latest: lr.version, error: (await getSettings(env)).latest_error || '', outdated: lr.version ? vs.filter((x) => verGt(lr.version, x.v)).reduce((a, x) => a + x.n, 0) : 0, versions: vs }; })() });
    }
    if (M === 'POST') {
      const no = adminOnly(); if (no) return no;
      const b = await body(req);
      const s0 = await getSettings(env);
      for (const k of ['wm_company', 'wm_phone', 'poll_seconds', 'inventory_hours', 'disk_warn_pct', 'disk_crit_pct', 'rd_server', 'rd_key', 'installer_url']) {
        if (b[k] !== undefined) await setSetting(env, k, String(b[k]).trim().slice(0, 300));
      }
      if (b.ext_id !== undefined) {
        const id = String(b.ext_id).trim().toLowerCase();
        if (id && !/^[a-p]{32}$/.test(id)) return err('מזהה התוסף צריך להיות 32 אותיות a-p, כמו שמופיע בחנות של Chrome');
        await setSetting(env, 'ext_id', id);
        if (id !== (s0.ext_id || '')) await run(env, 'UPDATE devices SET wake_at=? WHERE revoked=0', now());
      }
      if (b.ext_ff !== undefined) {
        const id = String(b.ext_ff).trim();
        if (id && !FF_ID.test(id)) return err('מזהה התוסף ב-Firefox נראה כמו safeview@mirotech.solutions (כמו שמופיע בדף התוסף ב-addons.mozilla.org)');
        await setSetting(env, 'ext_ff', id);
        if (id !== (s0.ext_ff || '')) await run(env, 'UPDATE devices SET wake_at=? WHERE revoked=0', now());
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
  // ----- service calls (OmniPrint) -----
  if (path === '/api/calls' && M === 'GET') {
    const status = url.searchParams.get('status') || 'active';
    const stWhere = status === 'active' ? "s.status IN ('open','accepted')" : status === 'done' ? "s.status IN ('done','cancelled')" : '1=1';
    const dev = num(url.searchParams.get('device'));
    const rows = await all(env, `${CALL_SELECT} WHERE ${stWhere}${dev ? ' AND s.device_id=?' : ''}
       ORDER BY CASE s.priority WHEN 'urgent' THEN 0 ELSE 1 END, s.created_at DESC LIMIT 300`, ...(dev ? [dev] : []));
    return J({ calls: rows });
  }
  if (path === '/api/calls/assignees' && M === 'GET') return J({ users: await all(env, 'SELECT id, name, email, role FROM users WHERE active=1 ORDER BY role, name') });
  if (path === '/api/calls' && M === 'POST') {
    const b = await body(req);
    const c = await first(env, 'SELECT * FROM customers WHERE id=?', num(b.customer_id));
    if (!c) return err('לקוח לא נמצא', 404);
    if (!String(b.title || '').trim()) return err('יש להזין נושא לקריאה');
    let deviceId = num(b.device_id);
    if (deviceId) { const d = await first(env, 'SELECT id FROM devices WHERE id=? AND customer_id=?', deviceId, c.id); if (!d) deviceId = null; }
    let assignee = num(b.assigned_to);
    if (assignee && !(await first(env, 'SELECT id FROM users WHERE id=? AND active=1', assignee))) return err('הטכנאי לא נמצא');
    const r = await run(env,
      `INSERT INTO service_calls(customer_id,device_id,title,description,priority,status,assigned_to,created_by,created_at,source) VALUES(?,?,?,?,?,'open',?,?,?,'console')`,
      c.id, deviceId, str(b.title.trim(), 120), str(b.description, 1000), b.priority === 'urgent' ? 'urgent' : 'normal', assignee, user.id, now());
    const id = r.meta.last_row_id;
    if (assignee && assignee !== user.id) ctx.waitUntil(notifyUsers(env, [assignee], { title: `שויכה אליך קריאה – ${c.name}`, body: String(b.title).trim(), url: '/#/calls' }).catch(() => {}));
    return J({ id });
  }
  if ((m = path.match(/^\/api\/calls\/(\d+)\/photos\/(\d+)$/)) && M === 'GET') {
    const ph = await first(env, 'SELECT mime, data FROM call_photos WHERE id=? AND call_id=?', +m[2], +m[1]);
    if (!ph) return err('התמונה נמחקה', 404);
    return new Response(ph.data instanceof ArrayBuffer ? ph.data : new Uint8Array(ph.data), { headers: { 'content-type': ph.mime, 'cache-control': 'private, max-age=86400', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'" } });
  }
  if ((m = path.match(/^\/api\/calls\/(\d+)(?:\/(accept|close|cancel))?$/))) {
    const call = await first(env, 'SELECT * FROM service_calls WHERE id=?', +m[1]);
    if (!call) return err('לא נמצא', 404);
    const action = m[2];
    if (!action && M === 'GET') return J({ call: await first(env, `${CALL_SELECT} WHERE s.id=?`, call.id) });
    if (!action && M === 'PUT') {
      if (!['open', 'accepted'].includes(call.status)) return err('הקריאה כבר סגורה');
      const b = await body(req);
      const assignee = b.assigned_to !== undefined ? num(b.assigned_to) : call.assigned_to;
      if (assignee && !(await first(env, 'SELECT id FROM users WHERE id=? AND active=1', assignee))) return err('הטכנאי לא נמצא');
      await run(env, 'UPDATE service_calls SET title=?, description=?, priority=?, assigned_to=?, status=?, accepted_at=? WHERE id=?',
        str(b.title, 120) || call.title, b.description !== undefined ? str(b.description, 1000) : call.description, b.priority === 'urgent' ? 'urgent' : 'normal', assignee,
        assignee !== call.assigned_to ? 'open' : call.status, assignee !== call.assigned_to ? null : call.accepted_at, call.id);
      if (assignee && assignee !== call.assigned_to && assignee !== user.id) {
        const cust = await first(env, 'SELECT name FROM customers WHERE id=?', call.customer_id);
        ctx.waitUntil(notifyUsers(env, [assignee], { title: `שויכה אליך קריאה – ${cust?.name || ''}`, body: call.title, url: '/#/calls' }).catch(() => {}));
      }
      return J({ ok: true });
    }
    if (action === 'accept' && M === 'POST') {
      if (call.status !== 'open') return err('הקריאה כבר טופלה');
      await run(env, `UPDATE service_calls SET status='accepted', accepted_at=?, assigned_to=COALESCE(assigned_to, ?) WHERE id=?`, now(), user.id, call.id);
      return J({ ok: true });
    }
    if (action === 'close' && M === 'POST') {
      if (!['open', 'accepted'].includes(call.status)) return err('הקריאה כבר סגורה');
      const b = await body(req);
      if (!String(b.actions || '').trim()) return err('יש לפרט מה בוצע');
      await run(env, `UPDATE service_calls SET status='done', closed_at=?, closed_by=?, actions=?, assigned_to=COALESCE(assigned_to, ?) WHERE id=?`, now(), user.id, str(b.actions.trim(), 2000), user.id, call.id);
      return J({ ok: true });
    }
    if (action === 'cancel' && M === 'POST') {
      if (!['open', 'accepted'].includes(call.status)) return err('הקריאה כבר סגורה');
      const b = await body(req);
      await run(env, `UPDATE service_calls SET status='cancelled', closed_at=?, closed_by=?, actions=? WHERE id=?`, now(), user.id, str(b.reason, 300) || 'בוטלה', call.id);
      await audit(env, req, user, 'call_cancelled', call.title);
      return J({ ok: true });
    }
  }
  // ----- web push to the console / phone -----
  if (M === 'GET' && path === '/api/push/key') return J({ key: (await vapidKeys(env)).pub });
  if (M === 'POST' && path === '/api/push/subscribe') {
    const b = await body(req);
    if (!b.endpoint || !/^https:\/\//.test(b.endpoint)) return err('invalid');
    await run(env, 'INSERT INTO push_subs(user_id,endpoint,created_at) VALUES(?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id', user.id, b.endpoint, now());
    return J({ ok: true });
  }
  if (M === 'POST' && path === '/api/push/test') {
    const subs = await all(env, 'SELECT endpoint FROM push_subs WHERE user_id=?', user.id);
    await run(env, 'INSERT INTO notifications(user_id,title,body,url,created_at) VALUES(?,?,?,?,?)', user.id, 'MiroDesk', 'התרעת בדיקה – ההתרעות עובדות ✔', '/#/calls', now());
    const res = await Promise.all(subs.map((x) => sendPush(env, x.endpoint).catch((e) => e.message)));
    return J({ ok: true, sent: res });
  }
  if (M === 'GET' && path === '/api/notifications/latest') {
    const n = await first(env, 'SELECT * FROM notifications WHERE user_id=? AND seen=0 AND created_at>? ORDER BY id DESC LIMIT 1', user.id, now() - 3600);
    if (n) await run(env, 'UPDATE notifications SET seen=1 WHERE user_id=? AND id<=?', user.id, n.id);
    return J({ note: n });
  }

  if ((m = path.match(/^\/api\/customers\/(\d+)$/))) {
    const c = await first(env, 'SELECT * FROM customers WHERE id=?', +m[1]);
    if (!c) return err('הלקוח לא נמצא', 404);
    if (M === 'GET') {
      const devices = await all(env, `SELECT d.*, ${ALERT_CODES} FROM devices d WHERE d.customer_id=? AND d.revoked=0 ORDER BY COALESCE(d.label,d.hostname)`, c.id);
      const alerts = await all(env, `SELECT a.*, d.hostname, d.label FROM alerts a JOIN devices d ON d.id=a.device_id WHERE a.customer_id=? AND a.resolved_at IS NULL ORDER BY a.started_at DESC`, c.id);
      const calls = await all(env, `${CALL_SELECT} WHERE s.customer_id=? ORDER BY s.created_at DESC LIMIT 200`, c.id);
      return J({ customer: { ...c, install_url: `${origin}/i/${c.enroll_code}`, report_url: `${origin}/r/${await ensureReportToken(env, c)}`, policy: customerPolicy(c) }, devices: devices.map(pubDevice), alerts, calls, cats: CAT_KEYS });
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
    await run(env, 'UPDATE customers SET pol_filter=?, pol_safesearch=?, pol_cats=?, pol_block=?, pol_allow=?, pol_lock=?, pol_protect=?, pol_ransom=?, pol_img=?, pol_youtube=?, pol_yt_allow=? WHERE id=?',
      p.filter, p.safesearch ? 1 : 0, p.cats.join(','), p.block.join('\n'), p.allow.join('\n'), p.lock, p.protect ? 1 : 0, p.ransom ? 1 : 0, p.img, p.youtube, p.yt_allow.join('\n'), c.id);
    await run(env, 'UPDATE devices SET wake_at=? WHERE customer_id=?', now(), c.id);
    await audit(env, req, user, 'policy_customer', c.name, { filter: p.filter, lock: p.lock, protect: p.protect, cats: p.cats, block: p.block.length, allow: p.allow.length });
    return J({ ok: true, policy: p });
  }

  // ----- devices -----
  if (path === '/api/devices' && M === 'GET') {
    const q = `%${(url.searchParams.get('q') || '').trim()}%`;
    const list = await all(env, `SELECT d.*, c.name AS customer, (SELECT COUNT(*) FROM alerts a WHERE a.device_id=d.id AND a.resolved_at IS NULL) AS alerts, ${ALERT_CODES}
      FROM devices d JOIN customers c ON c.id=d.customer_id WHERE d.revoked=0 AND (? = '%%' OR d.hostname LIKE ? OR d.label LIKE ? OR c.name LIKE ? OR d.logged_user LIKE ? OR d.rd_id LIKE ? OR d.serial LIKE ?)
      ORDER BY c.name, COALESCE(d.label, d.hostname) LIMIT 2000`, q, q, q, q, q, q, q);
    return J({ devices: list.map(pubDevice) });
  }
  if ((m = path.match(/^\/api\/devices\/(\d+)$/))) {
    const d = await first(env, `SELECT d.*, c.name AS customer, ${ALERT_CODES} FROM devices d JOIN customers c ON c.id=d.customer_id WHERE d.id=?`, +m[1]);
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
    await run(env, 'UPDATE devices SET policy=?, wake_at=? WHERE id=?', o ? JSON.stringify(o) : null, now(), d.id);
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
  if (M === 'POST' && (m = path.match(/^\/api\/devices\/(\d+)\/(remote|refresh|rotate|message|release)$/))) {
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
      return J({ ok: true, rd_id: d.rd_id, password: pass, online: online(d), uri: `mirodeskremote://connection/new/${d.rd_id}${qs}`,
        uri_rustdesk: `rustdesk://connection/new/${d.rd_id}${qs}`, server: env.RD_SERVER || s.rd_server || '', key: env.RD_KEY || s.rd_key || '' });
    }
    if (m[2] === 'refresh') { await cmd('inventory'); return J({ ok: true }); }
    if (m[2] === 'rotate') { await cmd('rd_rotate'); return J({ ok: true }); }
    if (m[2] === 'release') {
      // ransomware isolation: reconnect the PC (only after the technician checked it)
      await run(env, `DELETE FROM commands WHERE device_id=? AND kind='release_isolation' AND delivered_at IS NULL`, d.id);
      await cmd('release_isolation');
      await run(env, 'UPDATE devices SET wake_at=? WHERE id=?', t, d.id);
      await setAlert(env, d, 'ransomware', false);
      await audit(env, req, user, 'isolation_released', d.label || d.hostname);
      return J({ ok: true });
    }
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
