// MiroDesk end-to-end test against an in-memory D1 shim (node:sqlite). Run: node build.mjs && node test/run.mjs
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import assert from 'node:assert';

const db = new DatabaseSync(':memory:');
db.exec(fs.readFileSync('schema.sql', 'utf8'));
class Stmt {
  constructor(sql) { this.sql = sql; this.p = []; }
  bind(...p) { this.p = p.map((x) => (typeof x === 'boolean' ? (x ? 1 : 0) : x)); return this; }
  async all() { return { results: db.prepare(this.sql).all(...this.p) }; }
  async first() { return db.prepare(this.sql).get(...this.p) ?? null; }
  async run() { const r = db.prepare(this.sql).run(...this.p); return { meta: { last_row_id: Number(r.lastInsertRowid), changes: r.changes } }; }
}
const env = { SETUP_KEY: 'k123', WAIT_MS: '0', DB: { prepare: (s) => new Stmt(s), batch: async (a) => { const o = []; for (const s of a) o.push(await s.run()); return o; } } };
const W = (await import('./worker.test.mjs')).default;
const jar = {};
async function call(who, method, path, body, headers = {}) {
  const h = { ...headers };
  if (jar[who]) h.cookie = jar[who];
  let b;
  if (body instanceof FormData) b = body;
  else if (body !== undefined) { b = JSON.stringify(body); h['content-type'] = 'application/json'; }
  const r = await W.fetch(new Request('https://desk.test' + path, { method, headers: h, body: b, redirect: 'manual' }), env, { waitUntil() {} });
  const sc = r.headers.get('set-cookie');
  if (sc) jar[who] = sc.split(';')[0];
  const t = await r.text();
  let j; try { j = JSON.parse(t); } catch { j = t; }
  return { s: r.status, j };
}
let n = 0; const ok = (name) => console.log(`✓ ${++n}. ${name}`);
const ADMIN = 'admin@example.com', TECH = 'tech@example.com';

// setup + login
const fd = new FormData(); fd.set('key', 'k123'); fd.set('email', ADMIN); fd.set('password', 'secret123'); fd.set('name', 'Admin');
assert.equal((await call('a', 'POST', '/setup', fd)).s, 302); ok('setup creates admin');
assert.equal((await call('a', 'POST', '/api/auth/login', { email: ADMIN, password: 'bad' })).s, 401);
assert.equal((await call('a', 'POST', '/api/auth/login', { email: ADMIN, password: 'secret123' })).s, 200); ok('login');
assert.equal((await call('a', 'GET', '/api/me')).j.user.role, 'admin');
assert.equal((await call('x', 'GET', '/api/devices')).s, 401); ok('api requires login');

const page = await call('x', 'GET', '/');
assert.ok(String(page.j).includes('MiroDesk')); ok('panel served');

// customer + install link
const c = await call('a', 'POST', '/api/customers', { name: 'Test Customer Ltd', phone: '050-0000000', wm_text: 'Customer 1001' });
assert.equal(c.s, 200);
const cust = (await call('a', 'GET', `/api/customers/${c.j.id}`)).j.customer;
const code = cust.install_url.split('/i/')[1];
assert.match(code, /^M[a-z0-9]{19}$/); ok('customer + install link');
assert.equal((await call('x', 'GET', `/i/${code}`)).s, 200); ok('landing page');

// agent enroll + report
const guid = '0f8fad5b-d9cb-469f-a165-70867728950e';
assert.equal((await call('x', 'POST', '/api/agent/enroll', { code: 'Mbadbadbadbadbadbadb', guid })).s, 404);
const en = await call('x', 'POST', '/api/agent/enroll', { code, guid, hostname: 'PC-RECEPTION' });
assert.equal(en.s, 200); ok('agent enroll');
const AH = { authorization: 'Bearer ' + en.j.token, 'x-device': guid };
assert.equal((await call('x', 'POST', '/api/agent/report', {}, { ...AH, authorization: 'Bearer nope' })).s, 401); ok('agent auth enforced');
const rep = (extra = {}) => call('x', 'POST', '/api/agent/report', {
  version: '1.0.0',
  system: { hostname: 'PC-RECEPTION', os: 'Microsoft Windows 11 Pro', os_build: '22631', user: 'OFFICE\\user1', manufacturer: 'Dell Inc.', model: 'OptiPlex 7090', serial: 'ABC123', cpu: 'Intel Core i5-10500', ram_gb: 16, disk_total_gb: 476, disk_free_gb: 20, boot_ts: Math.floor(Date.now() / 1000) - 3 * 86400 },
  metrics: { cpu: 12, ram: 61 },
  volumes: [{ letter: 'C:', size_gb: 476, free_gb: 60 }],
  rd: { id: '123456789', version: '1.3.9', password: 'Abcdef123456' },
  av: [{ name: 'Windows Defender', enabled: true }],
  ...extra,
}, AH);
let r1 = await rep({ hardware: { cpu: { name: 'Intel Core i5-10500', cores: 6, threads: 12 }, disks: [{ model: 'Samsung SSD 980', size_gb: 500, smart_ok: true }] },
  software: [{ name: 'Google Chrome', version: '120.0' }, { name: '7-Zip', version: '23.01' }] });
assert.equal(r1.s, 200);
assert.equal(r1.j.watermark.enabled, true);
assert.equal(r1.j.watermark.line, 'Customer 1001'); ok('agent report returns watermark config');
let al = (await call('a', 'GET', '/api/alerts')).j.alerts;
assert.equal(al.length, 0); ok('no alerts when healthy');

r1 = await rep({ volumes: [{ letter: 'C:', size_gb: 476, free_gb: 9 }], hardware: { disks: [{ model: 'Samsung SSD 980', smart_ok: false }] },
  software: [{ name: 'Google Chrome', version: '121.0' }, { name: 'AnyDesk', version: '8.0' }] });
al = (await call('a', 'GET', '/api/alerts')).j.alerts;
assert.ok(al.find((a) => a.code === 'disk_low' && a.severity === 'critical'));
assert.ok(al.find((a) => a.code === 'smart_fail')); ok('disk + SMART alerts');
const devs = (await call('a', 'GET', '/api/devices')).j.devices;
assert.equal(devs.length, 1);
assert.equal(devs[0].online, true);
assert.equal(devs[0].token_hash, undefined);
assert.equal(devs[0].rd_pass, undefined); ok('devices list hides secrets');
const det = (await call('a', 'GET', `/api/devices/${devs[0].id}`)).j;
assert.deepEqual(det.swlog.map((x) => x.change).sort(), ['added', 'removed', 'updated']); ok('software change log');
const sw = (await call('a', 'GET', '/api/software?q=any')).j.rows;
assert.equal(sw[0].name, 'AnyDesk'); ok('fleet software search');

// remote control (right-click)
const rc = await call('a', 'POST', `/api/devices/${devs[0].id}/remote`);
assert.equal(rc.s, 200);
assert.equal(rc.j.rd_id, '123456789');
assert.equal(rc.j.password, 'Abcdef123456');
assert.ok(rc.j.uri.startsWith('mirodeskremote://connection/new/123456789')); ok('remote control returns ID + password + URI');
assert.ok(db.prepare('SELECT rd_pass FROM devices').get().rd_pass.startsWith('enc:v1:')); ok('RustDesk password stored encrypted');
r1 = await rep();
assert.equal(r1.j.commands.length, 0);
db.prepare('UPDATE commands SET not_before=not_before-601').run();
r1 = await rep();
assert.equal(r1.j.commands[0].kind, 'rd_rotate'); ok('password rotation 10 minutes after connect');
assert.ok((await call('a', 'GET', '/api/audit')).j.rows.find((x) => x.action === 'remote_control')); ok('remote session audited');

// technician permissions (tech user is created here and reused below)
assert.equal((await call('a', 'POST', '/api/users', { email: TECH, password: 'secret123', role: 'tech' })).s, 200);
await call('t', 'POST', '/api/auth/login', { email: TECH, password: 'secret123' });
assert.equal((await call('t', 'POST', '/api/settings', { wm_company: 'x' })).s, 403);
assert.equal((await call('t', 'DELETE', `/api/devices/${devs[0].id}`)).s, 403);
assert.equal((await call('t', 'POST', `/api/devices/${devs[0].id}/remote`)).s, 200); ok('technician permissions');


// ---------- 1.1: Hebrew name, policy, uninstall protection, auto-update ----------
const guid2 = '1f8fad5b-d9cb-469f-a165-70867728950f';
const en2 = await call('x', 'POST', '/api/agent/enroll', { code, guid: guid2, hostname: 'DESKTOP-7QX2', label: 'מחשב קבלה – דנה' });
assert.equal(en2.s, 200);
const AH2 = { authorization: 'Bearer ' + en2.j.token, 'x-device': guid2 };
const rep2 = (extra = {}) => call('x', 'POST', '/api/agent/report', { version: '1.1.0', system: { hostname: 'DESKTOP-7QX2' }, ...extra }, AH2);
assert.equal((await rep2()).j.label, 'מחשב קבלה – דנה'); ok('agent gets its console name (watermark)');
let d2 = (await call('a', 'GET', '/api/devices?q=7QX2')).j.devices[0];
assert.equal(d2.label, 'מחשב קבלה – דנה');
assert.equal(d2.uninst_secret, undefined); ok('Hebrew computer name from the installer, secret hidden');
await rep2({ label: 'קבלה 2' });
d2 = (await call('a', 'GET', `/api/devices/${d2.id}`)).j.device;
assert.equal(d2.label, 'קבלה 2'); ok('name typed on reinstall updates the label');

assert.equal((await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { filter: 'family', cats: ['social', 'nope'], block: 'https://Example.com/path\nnot a domain\n*.ads.net', allow: 'kids.facebook.com', lock: 'off' })).s, 200);
let pr = (await rep2()).j;
assert.equal(pr.policy.filter, 'family');
assert.equal(pr.policy.safesearch, true);
assert.ok(pr.policy.block.includes('example.com') && pr.policy.block.includes('ads.net') && pr.policy.block.includes('facebook.com'));
assert.ok(!pr.policy.block.includes('not'));
assert.deepEqual(pr.policy.allow, ['kids.facebook.com']);
assert.equal(pr.policy.protect, true);
assert.equal(pr.policy.allow_uninstall, false);
assert.ok(pr.policy.secret.length >= 20);
assert.ok(pr.policy.mgmt.includes('desk.test')); ok('customer policy reaches the agent (filter, categories, lists)');

assert.equal((await call('t', 'PUT', `/api/devices/${d2.id}/policy`, { policy: { protect: false } })).s, 403);
assert.equal((await call('t', 'PUT', `/api/devices/${d2.id}/policy`, { policy: { lock: 'full' } })).s, 200);
pr = (await rep2()).j;
assert.equal(pr.policy.lock, 'full');
assert.equal(pr.policy.filter, 'family'); ok('per-PC internet lock overrides only the lock');
await call('a', 'PUT', `/api/devices/${d2.id}/policy`, { inherit: true });
assert.equal((await rep2()).j.policy.lock, 'off'); ok('back to the customer policy');

assert.equal((await call('t', 'POST', `/api/devices/${d2.id}/uninstall-code`)).s, 403);
const uc = (await call('a', 'POST', `/api/devices/${d2.id}/uninstall-code`)).j;
const hm = async (secret, win) => { const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(String(win)))); return String((((h[0] & 0x7f) << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) % 1000000).padStart(6, '0'); };
assert.equal(uc.code, await hm(pr.policy.secret, Math.floor(Date.now() / 1000 / 600))); ok('one-time uninstall code (admin only) matches the agent formula');
await call('a', 'POST', `/api/devices/${d2.id}/unlock`, { minutes: 60 });
assert.equal((await rep2()).j.policy.allow_uninstall, true); ok('console can allow removal for an hour');

await rep2({ blocked: { 'www.facebook.com': 5, 'bad host!': 1 }, policy_status: { filter: 'family', lock: 'off', dns: true, protected: true } });
await rep2({ blocked: { 'www.facebook.com': 2 } });
const det2 = (await call('a', 'GET', `/api/devices/${d2.id}`)).j;
assert.equal(det2.blocks.length, 1);
assert.equal(det2.blocks[0].n, 7);
assert.equal(det2.device.pol_status.filter, 'family'); ok('blocked-site log + applied status');

assert.equal((await call('x', 'POST', '/api/agent/event', { type: 'uninstall', how: 'code' }, AH2)).s, 200);
assert.ok((await call('a', 'GET', '/api/alerts')).j.alerts.find((a) => a.code === 'uninstalled')); ok('uninstall reported to the console');
assert.equal((await call('a', 'GET', '/api/devices?q=7QX2')).j.devices.length, 0);
assert.equal((await rep2()).s, 403); ok('uninstalled PC leaves the lists');
const en3 = await call('x', 'POST', '/api/agent/enroll', { code, guid: guid2, hostname: 'DESKTOP-7QX2' });
AH2.authorization = 'Bearer ' + en3.j.token;
assert.equal((await call('a', 'GET', '/api/devices?q=7QX2')).j.devices[0].label, 'קבלה 2'); ok('reinstall brings it back with its name');

db.prepare(`INSERT OR REPLACE INTO settings(key,value) VALUES('latest_version','1.2.0'),('latest_checked',?)`).run(String(Math.floor(Date.now() / 1000)));
pr = (await rep2()).j;
assert.equal(pr.update.version, '1.2.0');
assert.ok(pr.update.url.endsWith('/api/agent/installer'));
assert.equal(pr.update.auto, true);
const ua = (await call('a', 'POST', '/api/settings/update-all')).j;
assert.equal(ua.count, 2);
assert.equal((await rep2()).j.commands.find((x) => x.kind === 'update').kind, 'update'); ok('auto-update info + "update all" command');
assert.equal((await call('a', 'GET', '/api/settings')).j.update.outdated, 2); ok('settings show outdated agents');

// service calls (tray → web form → console), like OmniPrint
pr = (await rep2()).j;
assert.match(pr.report_url, /\/r\/[a-z0-9]{20}\?pc=\d+&src=tray$/); ok('agent gets the service-call link');
const rpath = pr.report_url.replace('https://desk.test', '');
const form1 = await call('y', 'GET', rpath);
assert.equal(form1.s, 200); assert.ok(String(form1.j).includes('DESKTOP-7QX2')); ok('service-call page shows this computer');
const form2 = String((await call('y', 'GET', rpath + '&site=www.TikTok.com"><x')).j);
assert.ok(form2.includes('value="site" checked') && form2.includes('www.tiktok.comx') && !form2.includes('"><x')); ok('block page opens a site request');
const sup = await call('y', 'GET', '/support');
assert.equal(sup.s, 200); assert.ok(String(sup.j).includes('/support/download')); ok('remote support page for computers without the agent');
const tok = rpath.split('/r/')[1].split('?')[0];
const pcId = rpath.match(/pc=(\d+)/)[1];
let rf = new FormData(); rf.set('issue', 'network'); rf.set('name', 'ד'); rf.set('phone', '050-1234567'); rf.set('device_id', pcId);
assert.equal((await call('y', 'POST', `/r/${tok}`, rf)).s, 400); ok('name + phone required');
rf = new FormData(); rf.set('issue', 'network'); rf.set('name', 'דנה'); rf.set('phone', '050-1234567'); rf.set('device_id', pcId); rf.set('src', 'tray'); rf.set('details', 'אין אינטרנט מהבוקר');
const sent = await call('y', 'POST', `/r/${tok}`, rf);
assert.equal(sent.s, 200); assert.ok(String(sent.j).includes('הקריאה נשלחה'));
let calls = (await call('a', 'GET', '/api/calls')).j.calls;
assert.equal(calls.length, 1); assert.equal(calls[0].title, 'אין אינטרנט / רשת'); assert.equal(calls[0].source, 'tray'); assert.equal(calls[0].hostname, 'DESKTOP-7QX2'); ok('call opened from the tray');
assert.ok(db.prepare('SELECT COUNT(*) AS n FROM notifications').get().n >= 1); ok('console users notified');
assert.equal((await call('a', 'POST', `/api/calls/${calls[0].id}/accept`)).s, 200);
assert.equal((await call('a', 'POST', `/api/calls/${calls[0].id}/close`, { actions: '' })).s, 400);
assert.equal((await call('a', 'POST', `/api/calls/${calls[0].id}/close`, { actions: 'הוחלף נתב' })).s, 200);
assert.equal((await call('a', 'GET', '/api/calls')).j.calls.length, 0);
assert.equal((await call('a', 'GET', '/api/calls?status=done')).j.calls[0].actions, 'הוחלף נתב'); ok('accept + close call');
assert.ok((await call('a', 'GET', `/api/customers/${c.j.id}`)).j.calls.length >= 1); ok('customer page lists calls');
const mc = await call('a', 'POST', '/api/calls', { customer_id: c.j.id, title: 'התקנת מדפסת' });
assert.equal(mc.s, 200); assert.equal((await call('a', 'POST', `/api/calls/${mc.j.id}/cancel`, { reason: 'כפול' })).s, 200); ok('manual call + cancel');
assert.ok((await call('a', 'GET', '/api/push/key')).j.key.length > 40); ok('push key');

// instant internet lock: the agent's open request returns as soon as the policy changes
let rr = (await rep2()).j;
assert.ok(rr.now > 0);
assert.equal((await call('x', 'POST', '/api/agent/wait', { since: rr.now }, AH2)).j.wake, false);
assert.equal((await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { lock: 'full' })).s, 200);
assert.equal((await call('x', 'POST', '/api/agent/wait', { since: rr.now - 1 }, AH2)).j.wake, true);
assert.equal((await rep2()).j.policy.lock, 'full');
await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { lock: 'off' });
assert.equal((await rep2()).j.policy.lock, 'off'); ok('internet lock wakes the agent at once');

// anti-ransomware: on by default, event → critical alert + push, console releases the isolation
assert.equal((await rep2()).j.policy.ransom, true); ok('ransomware guard on by default');
assert.ok((await rep2()).j.health.score > 0); ok('report returns health for the tray');
assert.equal((await call('x', 'POST', '/api/agent/event', { type: 'ransomware', what: 'decoy changed', killed: ['evil.exe (4120)'] }, AH2)).s, 200);
let dv2 = (await call('a', 'GET', '/api/devices')).j.devices.find((x) => x.hostname === 'DESKTOP-7QX2');
assert.ok((await call('a', 'GET', '/api/alerts')).j.alerts.find((a) => a.code === 'ransomware' && a.severity === 'critical'));
assert.ok((await call('a', 'GET', `/api/devices/${dv2.id}`)).j.device.health.score <= 40); ok('ransomware alert + health');
assert.equal((await call('a', 'POST', `/api/devices/${dv2.id}/release`)).s, 200);
assert.ok(!(await call('a', 'GET', '/api/alerts')).j.alerts.find((a) => a.code === 'ransomware'));
assert.ok((await rep2()).j.commands.find((x) => x.kind === 'release_isolation')); ok('release isolation command');
await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { ransom: false });
assert.equal((await rep2()).j.policy.ransom, false); ok('ransomware guard can be turned off');
assert.equal((await call('a', 'GET', '/api/settings')).j.settings.ext_id, 'gmojihdklkpmnfohjcelpchocdjcibdd'); ok('SafeView store id by default');
assert.equal((await call('a', 'POST', '/api/settings', { ext_id: 'not-an-id' })).s, 400);
assert.equal((await call('a', 'POST', '/api/settings', { ext_id: 'abcdefghijklmnopabcdefghijklmnop' })).s, 200);
await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { img: 'strict' });
let pimg = (await rep2()).j.policy; assert.equal(pimg.img, 'strict'); assert.equal(pimg.ext_id, 'abcdefghijklmnopabcdefghijklmnop'); ok('image blurring policy + extension id');
assert.equal(pimg.ext_ff, '');
assert.equal((await call('a', 'POST', '/api/settings', { ext_ff: 'not an id' })).s, 400);
assert.equal((await call('a', 'POST', '/api/settings', { ext_ff: 'safeview@mirotech.solutions' })).s, 200);
assert.equal((await rep2()).j.policy.ext_ff, 'safeview@mirotech.solutions'); ok('Firefox add-on id');
await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { youtube: 'block', yt_allow: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ\nhttps://youtube.com/playlist?list=PLabcdef123\nyoutu.be/abcdefgh\nhttps://www.youtube.com/@kan11\nhttps://evil.com/@x' });
let pyt = (await rep2()).j.policy; assert.equal(pyt.youtube, 'block');
assert.deepEqual(pyt.yt_allow, ['youtube.com/watch?v=dQw4w9WgXcQ', 'youtube.com/watch?list=PLabcdef123', 'youtube.com/playlist?list=PLabcdef123', 'youtube.com/watch?v=abcdefgh', 'youtube.com/@kan11']);
await call('a', 'PUT', `/api/customers/${c.j.id}/policy`, { youtube: 'strict' });
pyt = (await rep2()).j.policy; assert.equal(pyt.youtube, 'strict'); assert.equal(pyt.yt_allow.length, 0); ok('YouTube policy + allowed links');

// offline cron
db.prepare('UPDATE devices SET last_seen=last_seen-7200').run();
const jobs = [];
await W.scheduled({}, env, { waitUntil: (p) => jobs.push(p) });
await Promise.all(jobs);
al = (await call('a', 'GET', '/api/alerts')).j.alerts;
assert.ok(al.find((a) => a.code === 'offline')); ok('offline alert from cron');
console.log(`\nAll ${n} tests passed`);
