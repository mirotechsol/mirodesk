// Mirotech SafeView – Chrome offscreen page: runs the classifier for the service worker.
import { init, load, classify } from './classify.js';
import { MobileNetV2Model } from 'nsfwjs/models/mobilenet_v2';

init(() => load('MobileNetV2', { modelDefinitions: [MobileNetV2Model] }));
chrome.runtime.onMessage.addListener((msg, _s, reply) => {
  if (msg.t !== 'classify') return;
  classify(msg).then(reply);
  return true;
});
