// Mirotech SafeView – runs the NSFW model (nsfwjs MobileNetV2, bundled, nothing leaves the computer).
import * as tf from '@tensorflow/tfjs';
import { load } from 'nsfwjs/core';
import { MobileNetV2Model } from 'nsfwjs/models/mobilenet_v2';

let model = null;
const ready = (async () => { await tf.ready(); model = await load('MobileNetV2', { modelDefinitions: [MobileNetV2Model] }); })();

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

chrome.runtime.onMessage.addListener((msg, _s, reply) => {
  if (msg.t !== 'classify') return;
  (async () => {
    await ready;
    const bmp = await bitmapOf(msg);
    ctx.drawImage(bmp, 0, 0, 224, 224); bmp.close && bmp.close();
    const preds = await model.classify(canvas, 5);
    const p = Object.fromEntries(preds.map((x) => [x.className, x.probability]));
    const t = TH[msg.level] || TH.normal;
    const porn = (p.Porn || 0) + (p.Hentai || 0);
    reply({ nsfw: porn >= t.porn || (p.Sexy || 0) >= t.sexy, p });
  })().catch((e) => reply({ nsfw: false, error: String(e && e.message || e) }));
  return true;
});
