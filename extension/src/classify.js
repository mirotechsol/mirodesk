// Mirotech SafeView – the NSFW model (nsfwjs MobileNetV2, bundled, nothing leaves the computer).
// Used by the Chrome offscreen page and by the Firefox background page.
// The caller picks how the model is loaded: Chrome bundles it in the script, Firefox ships it as model/ files
// (addons.mozilla.org can't review a script over 5 MB).
import * as tf from '@tensorflow/tfjs';
export { load } from 'nsfwjs/core';

let model = null, ready = null;
/** loadModel: () => Promise<NSFWJS> */
export function init(loadModel) { ready = (async () => { await tf.ready(); model = await loadModel(); })(); }

const TH = { normal: { porn: 0.6, sexy: 0.88 }, strict: { porn: 0.4, sexy: 0.7 } };
const canvas = document.createElement('canvas'); canvas.width = 224; canvas.height = 224;
const ctx = canvas.getContext('2d', { willReadFrequently: true });

async function bitmapOf(msg) {
  if (msg.data) { const b = await (await fetch(msg.data)).blob(); return createImageBitmap(b); }
  const r = await fetch(msg.src, { credentials: 'omit', cache: 'force-cache' });
  if (!r.ok) throw new Error('fetch ' + r.status);
  const b = await r.blob();
  if (!/^image\//.test(b.type) && b.type) throw new Error('not an image');
  return createImageBitmap(b);
}

/** msg: { src | data, level } → { nsfw, p } or { nsfw: false, error } */
export async function classify(msg) {
  try {
    await ready;
    const bmp = await bitmapOf(msg);
    ctx.drawImage(bmp, 0, 0, 224, 224); bmp.close && bmp.close();
    const preds = await model.classify(canvas, 5);
    const p = Object.fromEntries(preds.map((x) => [x.className, x.probability]));
    const t = TH[msg.level] || TH.normal;
    const porn = (p.Porn || 0) + (p.Hentai || 0);
    return { nsfw: porn >= t.porn || (p.Sexy || 0) >= t.sexy, p };
  } catch (e) { return { nsfw: false, error: String((e && e.message) || e) }; }
}
