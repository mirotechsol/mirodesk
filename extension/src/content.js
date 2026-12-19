// Mirotech SafeView – content script: finds images and videos, asks the classifier, reveals the safe ones.
(() => {
  if (window.__msv) return; window.__msv = true;
  const api = globalThis.browser || chrome;     // Firefox: promise-based browser.*; Chrome, Edge, Brave: chrome.*
  const root = document.documentElement;
  const MIN = 48;                       // icons and tiny thumbnails are never a problem
  const seen = new WeakMap();           // element → src checked
  let enabled = true;

  api.runtime.sendMessage({ t: 'cfg' }).then((c) => { enabled = !c || c.enabled !== false; if (!enabled) root.classList.add('msv-off'); }).catch(() => {});

  const mark = (el, v) => { el.dataset.msv = v; };
  const big = (el) => { const r = el.getBoundingClientRect(); const w = el.naturalWidth || el.videoWidth || r.width; const h = el.naturalHeight || el.videoHeight || r.height; return w >= MIN && h >= MIN && r.width >= 24 && r.height >= 24; };

  // pixels we can read ourselves (same-origin, data:, blob:) are sent as a small JPEG; other images by URL
  function snap(el) {
    try {
      const c = document.createElement('canvas'); c.width = 224; c.height = 224;
      c.getContext('2d').drawImage(el, 0, 0, 224, 224);
      return c.toDataURL('image/jpeg', 0.8);       // throws when the image is cross-origin (tainted)
    } catch { return null; }
  }

  async function checkImg(img) {
    const src = img.currentSrc || img.src;
    if (!src || seen.get(img) === src) return;
    seen.set(img, src);
    if (!img.complete || !img.naturalWidth) { img.addEventListener('load', () => { seen.delete(img); queue(img); }, { once: true }); return; }
    if (!big(img)) return mark(img, 'ok');
    const local = /^(data|blob):/.test(src) || new URL(src, location.href).origin === location.origin;
    const data = local ? snap(img) : null;
    try {
      const r = await api.runtime.sendMessage({ t: 'img', src: data ? null : src, data });
      if ((img.currentSrc || img.src) === src) mark(img, r && r.nsfw ? 'bad' : 'ok');
    } catch { mark(img, 'ok'); }        // extension reloading: fail open for images
  }

  // videos: a frame every 2.5 s while playing; cross-origin videos we can't read stay blurred until clicked
  const vids = new Set();
  function addVideo(v) {
    if (vids.has(v)) return; vids.add(v);
    v.addEventListener('click', () => { if (v.dataset.msvTaint) mark(v, 'ok'); }, true);
    if (v.readyState >= 2) checkVideo(v);
    v.addEventListener('loadeddata', () => checkVideo(v));
  }
  async function checkVideo(v) {
    if (!v.isConnected || v.readyState < 2 || !big(v)) return;
    const data = snap(v);
    if (!data) { v.dataset.msvTaint = '1'; v.title = v.title || 'SafeView: לחצו להצגת הסרטון'; return; }
    try {
      const r = await api.runtime.sendMessage({ t: 'img', data, video: true });
      mark(v, r && r.nsfw ? 'bad' : 'ok');
      if (r && r.nsfw && !v.paused) v.pause();
    } catch {}
  }
  setInterval(() => { if (enabled && !document.hidden) for (const v of vids) { if (!v.isConnected) { vids.delete(v); continue; } if (!v.paused && !v.dataset.msvTaint) checkVideo(v); } }, 2500);

  const pending = new Set(); let timer = 0;
  function queue(el) { pending.add(el); if (!timer) timer = setTimeout(flush, 30); }
  function flush() {
    timer = 0;
    for (const el of pending) { if (el.tagName === 'IMG') io.observe(el); else if (el.tagName === 'VIDEO') addVideo(el); }
    pending.clear();
  }
  // only what is (about to be) on screen
  const io = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) { io.unobserve(e.target); checkImg(e.target); } }, { rootMargin: '600px' });
  const scan = (n) => {
    if (n.nodeType !== 1) return;
    if (n.tagName === 'IMG' || n.tagName === 'VIDEO') queue(n);
    n.querySelectorAll && n.querySelectorAll('img,video').forEach(queue);
  };
  new MutationObserver((ms) => {
    for (const m of ms) {
      if (m.type === 'attributes') { const t = m.target; if (t.tagName === 'IMG') { delete t.dataset.msv; seen.delete(t); io.observe(t); } continue; }
      m.addedNodes.forEach(scan);
    }
  }).observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'srcset'] });
  if (document.readyState !== 'loading') scan(root); else document.addEventListener('DOMContentLoaded', () => scan(root));
})();
