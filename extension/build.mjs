// node build.mjs → dist/ + SafeView.zip (Chrome Web Store; Chrome, Edge, Brave)
//                 dist-firefox/ + SafeView-firefox.zip (addons.mozilla.org) + SafeView-firefox-source.zip (source for the AMO review)
import { build } from 'esbuild';
import fs from 'node:fs';
import { execSync } from 'node:child_process';
import { createRequire } from 'node:module';

const SHARED = ['_locales', 'content.css', 'content.js', 'icon-16.png', 'icon-48.png', 'icon-128.png'];
const zip = (dir, out) => { fs.rmSync(out, { force: true }); execSync(`cd ${dir} && zip -qr ../${out} .`); return Math.round(fs.statSync(out).size / 1024) + ' KB'; };

// Chrome / Edge / Brave (MV3: service worker + offscreen page)
fs.rmSync('dist', { recursive: true, force: true });
fs.cpSync('src', 'dist', { recursive: true, filter: (f) => !/(offscreen-src|classify)\.js$/.test(f) });
await build({ entryPoints: ['src/offscreen-src.js'], bundle: true, minify: true, format: 'iife', outfile: 'dist/offscreen.js', target: 'chrome110', logLevel: 'warning' });
console.log('dist/ and SafeView.zip ready, ' + zip('dist', 'SafeView.zip'));

// Firefox (MV2 event page with the classifier inside; the same content script). Not minified, so the AMO review can read it.
fs.rmSync('dist-firefox', { recursive: true, force: true });
fs.mkdirSync('dist-firefox');
for (const f of SHARED) fs.cpSync('src/' + f, 'dist-firefox/' + f, { recursive: true });
fs.copyFileSync('firefox/manifest.json', 'dist-firefox/manifest.json');
// the model as plain files (model.json + binary weights), taken from the nsfwjs package
fs.mkdirSync('dist-firefox/model');
const req = createRequire(import.meta.url);
const mdir = './node_modules/nsfwjs/dist/models/mobilenet_v2/';
const mj = req(mdir + 'model.min.js'); fs.writeFileSync('dist-firefox/model/model.json', JSON.stringify(mj.default || mj));
const w = req(mdir + 'group1-shard1of1.min.js'); fs.writeFileSync('dist-firefox/model/group1-shard1of1', Buffer.from(w.default || w, 'base64'));
await build({ entryPoints: ['firefox/bg-src.js'], bundle: true, minify: false, format: 'iife', outfile: 'dist-firefox/bg.js', target: 'firefox140', logLevel: 'warning' });
console.log('dist-firefox/ and SafeView-firefox.zip ready, ' + zip('dist-firefox', 'SafeView-firefox.zip'));

// source package for the Mozilla reviewer (they rebuild it with: npm ci && node build.mjs)
fs.rmSync('SafeView-firefox-source.zip', { force: true });
execSync('zip -qr SafeView-firefox-source.zip src firefox build.mjs package.json package-lock.json README.md PRIVACY.md');
console.log('SafeView-firefox-source.zip ready');
