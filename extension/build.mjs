// node build.mjs → dist/ (load unpacked in chrome://extensions) and SafeView.zip (upload to the Chrome Web Store)
import { build } from 'esbuild';
import fs from 'node:fs';
import { execSync } from 'node:child_process';
fs.rmSync('dist', { recursive: true, force: true });
fs.cpSync('src', 'dist', { recursive: true, filter: (f) => !f.endsWith('offscreen-src.js') });
await build({ entryPoints: ['src/offscreen-src.js'], bundle: true, minify: true, format: 'iife', outfile: 'dist/offscreen.js', target: 'chrome110', logLevel: 'warning' });
fs.rmSync('SafeView.zip', { force: true });
execSync('cd dist && zip -qr ../SafeView.zip .');
console.log('dist/ and SafeView.zip ready, ' + Math.round(fs.statSync('SafeView.zip').size / 1024) + ' KB');
