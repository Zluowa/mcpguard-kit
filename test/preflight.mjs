import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const root = process.cwd();
const bundle = path.join(root, 'dist', 'vercel-app');
const checked = [];
const fail = (message) => { console.error(`FAIL: ${message}`); process.exitCode = 1; };
if (!fs.existsSync(bundle)) fail('dist/vercel-app is missing');
function walk(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}
for (const file of walk(bundle)) {
  const ext = path.extname(file).toLowerCase();
  if (!['.js', '.mjs', '.ts', '.json', '.html'].includes(ext)) continue;
  checked.push(file);
  const bytes = fs.readFileSync(file);
  if (bytes.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) fail(`BOM: ${path.relative(root, file)}`);
  const text = bytes.toString('utf8');
  if (/^\s*import\s+.*from\s+['"]\.\.\//m.test(text) || /import\s*\(\s*['"]\.\.\//.test(text)) fail(`parent import: ${path.relative(root, file)}`);
  if (ext === '.html') {
    for (const script of text.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)) {
      if (script[0].toLowerCase().includes("application/ld+json")) continue;
      const result = spawnSync(process.execPath, ['--input-type=module', '-e', `new Function(${JSON.stringify(script[1])});`], { encoding: 'utf8' });
      if (result.status !== 0) fail(`inline script syntax: ${path.relative(root, file)}`);
    }
  }
}
for (const name of ['.consumed-tx.json', '.env', '.sqlite-wal']) {
  if (fs.existsSync(path.join(bundle, 'api', name))) fail(`runtime file: api/${name}`);
}
for (const file of walk(path.join(bundle, 'api'))) {
  if (!/\.(?:js|mjs|ts)$/.test(file)) continue;
  const text = fs.readFileSync(file, 'utf8');
  if (/__dirname|import\.meta\.dirname/.test(text)) fail(`dirname reference: ${path.relative(root, file)}`);
}
if (!process.exitCode) console.log(`preflight passed: ${checked.length} source files checked`);
