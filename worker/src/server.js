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
