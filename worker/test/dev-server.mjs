// Local preview: node build.mjs && node test/dev-server.mjs → http://localhost:8787 (login admin@example.com / secret123)
import { DatabaseSync } from 'node:sqlite';
import http from 'node:http';
import fs from 'node:fs';

const db = new DatabaseSync(':memory:');
db.exec(fs.readFileSync('schema.sql', 'utf8'));
class Stmt {
  constructor(sql) { this.sql = sql; this.p = []; }
  bind(...p) { this.p = p.map((x) => (typeof x === 'boolean' ? (x ? 1 : 0) : x)); return this; }
  async all() { return { results: db.prepare(this.sql).all(...this.p) }; }
  async first() { return db.prepare(this.sql).get(...this.p) ?? null; }
  async run() { const r = db.prepare(this.sql).run(...this.p); return { meta: { last_row_id: Number(r.lastInsertRowid), changes: r.changes } }; }
}
const env = { SETUP_KEY: 'k123', DB: { prepare: (s) => new Stmt(s), batch: async (a) => { for (const s of a) await s.run(); } } };
const W = (await import('./worker.test.mjs')).default;
const call = async (method, path, body, headers = {}) => {
  const h = { ...headers };
  let b;
  if (body instanceof FormData) b = body; else if (body) { b = JSON.stringify(body); h['content-type'] = 'application/json'; }
  const r = await W.fetch(new Request('http://localhost:8787' + path, { method, headers: h, body: b, redirect: 'manual' }), env, { waitUntil() {} });
  return { r, j: await r.json().catch(() => null) };
};

// ---- demo data ----
const fd = new FormData(); fd.set('key', 'k123'); fd.set('email', 'admin@example.com'); fd.set('password', 'secret123'); fd.set('name', 'מנהל המערכת');
await call('POST', '/setup', fd);
const login = await call('POST', '/api/auth/login', { email: 'admin@example.com', password: 'secret123' });
const ck = login.r.headers.get('set-cookie').split(';')[0];
await call('POST', '/api/settings', { wm_company: 'Mirotech Solutions', wm_phone: '055-000-0000', rd_server: 'rd.example.com' }, { cookie: ck });
const customers = [['משרד רואי חשבון לוי', 6], ['מרפאת שיניים גבעון', 4], ['סטודיו אדריכלות נוף', 3], ['חברת הובלות צפון', 2]];
const T = Math.floor(Date.now() / 1000);
let k = 0;
for (const [name, count] of customers) {
  const c = await call('POST', '/api/customers', { name, contact: 'איש קשר', phone: '050-0000000', wm_text: k === 0 ? 'מספר לקוח 1001' : '' }, { cookie: ck });
  const code = (await call('GET', `/api/customers/${c.j.id}`, null, { cookie: ck })).j.customer.install_url.split('/i/')[1];
  for (let i = 0; i < count; i++) {
    k++;
    const guid = `0f8fad5b-d9cb-469f-a165-${String(k).padStart(12, '0')}`;
    const host = ['RECEPTION', 'MANAGER', 'ACCOUNTING', 'LAPTOP', 'SERVER', 'CLINIC'][i % 6] + '-' + String(k).padStart(2, '0');
    const HE = ['קבלה – דנה', 'מחשב מנהל', 'הנהלת חשבונות', 'לפטופ יוסי', 'שרת', 'חדר טיפולים'];
    const en = await call('POST', '/api/agent/enroll', { code, guid, hostname: host, label: k <= 6 ? HE[i % 6] : '' });
    const AH = { authorization: 'Bearer ' + en.j.token, 'x-device': guid };
    const low = k === 3, smart = k === 8;
    await call('POST', '/api/agent/report', {
      version: k % 5 ? '1.1.0' : '1.0.0',
      policy_status: k <= 6 ? { filter: 'family', lock: k === 2 ? 'full' : 'off', dns: true, firewall: true, protected: true, browsers: true } : { filter: 'off', lock: 'off', protected: true },
      blocked: k === 1 ? { 'www.tiktok.com': 41, 'www.facebook.com': 23, 'm.facebook.com': 9, 'www.instagram.com': 3, 'www.bet365.com': 2 } : undefined,
      system: { hostname: host, os: k % 4 ? 'Microsoft Windows 11 Pro' : 'Microsoft Windows 10 Pro', os_build: '22631', user: 'OFFICE\\user' + k, domain: 'OFFICE', manufacturer: ['Dell Inc.', 'HP', 'Lenovo'][k % 3], model: ['OptiPlex 7090', 'EliteDesk 800 G6', 'ThinkPad T14'][k % 3], serial: 'SN' + (1000 + k), cpu: 'Intel(R) Core(TM) i5-10500 CPU @ 3.10GHz', ram_gb: [8, 16, 32][k % 3], disk_total_gb: 476, disk_free_gb: low ? 11 : 120 + k * 7, local_ip: '192.168.1.' + (20 + k), mac: '00:1A:2B:3C:4D:' + String(k).padStart(2, '0'), boot_ts: T - (k % 9) * 86400 },
      metrics: { cpu: 5 + ((k * 13) % 70), ram: 40 + ((k * 7) % 55) },
      volumes: [{ letter: 'C:', label: 'Windows', size_gb: 476, free_gb: low ? 11 : 120 + k * 7 }],
      rd: { id: String(100000000 + k * 7919), version: '1.3.9', password: 'Abcdef' + (100000 + k) },
      av: [{ name: 'Windows Defender', enabled: k !== 5 }],
      hardware: {
        cpu: { name: 'Intel(R) Core(TM) i5-10500 CPU @ 3.10GHz', cores: 6, threads: 12, mhz: 3096 },
        memory: { total_gb: 16, slots_used: 2, slots_total: 4, modules: [{ slot: 'DIMM1', gb: 8, type: 'DDR4', mhz: 2666, maker: 'Samsung' }, { slot: 'DIMM2', gb: 8, type: 'DDR4', mhz: 2666, maker: 'Samsung' }] },
        disks: [{ model: 'Samsung SSD 980 500GB', size_gb: 500, media: 'SSD', bus: 'NVMe', serial: 'S64DNX0R' + k, smart_ok: !smart, temp_c: 38, wear_pct: 4 }],
        board: { maker: 'Dell Inc.', model: '0XYZ12' }, bios: { vendor: 'Dell Inc.', version: '1.14.0', date: '2023-05-10' }, tpm: '2.0', secure_boot: true,
        gpus: [{ name: 'Intel(R) UHD Graphics 630', ram_mb: 1024, driver: '31.0.101.2111' }],
        nics: [{ name: 'Intel(R) Ethernet Connection I219-LM', ip: '192.168.1.' + (20 + k), mac: '00:1A:2B:3C:4D:' + String(k).padStart(2, '0'), speed_mbps: 1000 }],
        monitors: [{ maker: 'DELL', model: 'P2422H', serial: 'CN0ABC' + k }],
        av: [{ name: 'Windows Defender', enabled: k !== 5, uptodate: true }], bitlocker: 'מופעל', firewall: 'פעילה',
      },
      software: [['Google Chrome', '131.0.6778.86', 'Google LLC'], ['Microsoft 365 Apps for business', '16.0.18129', 'Microsoft Corporation'], ['7-Zip 23.01 (x64)', '23.01', 'Igor Pavlov'], ['Adobe Acrobat Reader', '24.004.20220', 'Adobe'], ['WhatsApp', '2.2445.4', 'WhatsApp Inc.'], ['AnyDesk', '8.1.0', 'AnyDesk Software GmbH'], ['חשבשבת', '8.0', 'חשבשבת']].slice(0, 4 + (k % 4)).map(([name, version, publisher]) => ({ name, version, publisher, installed_on: '2024-03-1' + (k % 9) })),
    }, AH);
    for (let h = 24; h > 0; h--) db.prepare('INSERT OR REPLACE INTO metrics(device_id,ts,cpu,ram) VALUES(?,?,?,?)').run(k, T - h * 3600, 10 + ((h * k * 7) % 60), 45 + ((h * 3 + k) % 40));
  }
}
db.prepare('UPDATE devices SET last_seen=? WHERE id IN (6,11)').run(T - 5 * 3600);
await call('PUT', '/api/customers/1/policy', { filter: 'family', cats: ['social', 'gambling'], block: 'tiktok.com\nnetflix.com', allow: 'gov.il\nmisim.gov.il\noffice.com', lock: 'off', protect: true }, { cookie: ck });
await call('PUT', '/api/devices/2/policy', { policy: { lock: 'full' } }, { cookie: ck });
db.prepare(`INSERT OR REPLACE INTO settings(key,value) VALUES('latest_version','1.1.0'),('latest_checked',?),('installer_url','https://github.com/mirotechsol/mirodesk/releases/latest/download/MiroDesk_Setup.exe')`).run(String(T + 999999));

http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const r = await W.fetch(new Request('http://localhost:8787' + req.url, { method: req.method, headers: req.headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks) }), env, { waitUntil() {} });
  const h = {};
  r.headers.forEach((v, key) => { h[key] = key === 'set-cookie' ? v.replace('; Secure', '') : v; });
  res.writeHead(r.status, h);
  res.end(Buffer.from(await r.arrayBuffer()));
}).listen(8787, () => console.log('MiroDesk preview on http://localhost:8787'));
