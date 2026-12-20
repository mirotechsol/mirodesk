// Mirotech SafeView – Firefox background page: settings (from the computer's policy, 3rdparty) and the classifier
// in the page itself (Firefox has no offscreen documents, and its background page has a DOM).
import { init, load, classify } from '../src/classify.js';

init(() => load(browser.runtime.getURL('model/model.json'), { size: 224 }));

const DEF = { enabled: true, level: 'normal' };
let cfg = { ...DEF };
async function loadCfg() {
  try { const m = await browser.storage.managed.get(null); cfg = { ...DEF, ...m }; } catch { cfg = { ...DEF }; }
}
loadCfg();
browser.storage.onChanged.addListener((_, area) => { if (area === 'managed') loadCfg(); });

const cache = new Map();   // url → verdict (bounded)
browser.runtime.onMessage.addListener((msg) => {
  if (msg.t === 'cfg') return loadCfg().then(() => cfg);
  if (msg.t !== 'img') return;
  if (!cfg.enabled) return Promise.resolve({ nsfw: false });
  if (msg.src && cache.has(msg.src)) return Promise.resolve(cache.get(msg.src));
  return classify({ src: msg.src, data: msg.data, level: cfg.level }).then((r) => {
    const v = { nsfw: !!(r && r.nsfw) };
    if (msg.src && r && !r.error) { cache.set(msg.src, v); if (cache.size > 5000) cache.delete(cache.keys().next().value); }
    return v;
  });
});
