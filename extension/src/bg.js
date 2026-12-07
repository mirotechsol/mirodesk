// Mirotech SafeView – service worker: settings (from the computer's policy) and the classifier in an offscreen page.
const DEF = { enabled: true, level: 'normal' };
let cfg = { ...DEF };
async function loadCfg() {
  try { const m = await chrome.storage.managed.get(null); cfg = { ...DEF, ...m }; } catch { cfg = { ...DEF }; }
}
loadCfg();
chrome.storage.onChanged.addListener((_, area) => { if (area === 'managed') loadCfg(); });

let creating = null;
async function ensureOffscreen() {
  if (await chrome.offscreen.hasDocument()) return;
  if (!creating) creating = chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['BLOBS'], justification: 'Classify images on the device to blur inappropriate content' }).finally(() => { creating = null; });
  await creating;
}

const cache = new Map();   // url → verdict (bounded)
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.t === 'cfg') { loadCfg().then(() => reply(cfg)); return true; }
  if (msg.t !== 'img') return;
  if (!cfg.enabled) { reply({ nsfw: false }); return; }
  if (msg.src && cache.has(msg.src)) { reply(cache.get(msg.src)); return; }
  ensureOffscreen()
    .then(() => chrome.runtime.sendMessage({ t: 'classify', src: msg.src, data: msg.data, level: cfg.level }))
    .then((r) => {
      const v = { nsfw: !!(r && r.nsfw) };
      if (msg.src && r && !r.error) { cache.set(msg.src, v); if (cache.size > 5000) cache.delete(cache.keys().next().value); }
      reply(v);
    })
    .catch(() => reply({ nsfw: false }));
  return true;
});
