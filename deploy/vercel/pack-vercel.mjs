#!/usr/bin/env node
/**
 * pack-vercel.mjs — Builds a 100% self-contained Vercel deployment directory
 * (no parent-directory relative imports, zero external npm dependencies).
 *
 * Usage:
 *   node deploy/vercel/pack-vercel.mjs [outDir]
 * Default outDir: dist/vercel-app
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = path.resolve(__dirname, '..', '..');

const RUNTIME_SRC_FILES = [
  'scanner.mjs',
  'rules-auditor.mjs',
  'repo-auditor.mjs',
  'breaker.mjs',
  'prompt-screener.mjs',
  'payment-hooks.mjs',
  'discovery.mjs',
  'mcp-server.mjs',
];

export function packVercelApp(outDir = path.join(KIT_ROOT, 'dist', 'vercel-app')) {
  const resolvedOut = path.resolve(outDir);
  fs.rmSync(resolvedOut, { recursive: true, force: true });
  fs.mkdirSync(path.join(resolvedOut, 'src'), { recursive: true });
  fs.mkdirSync(path.join(resolvedOut, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(resolvedOut, 'api'), { recursive: true });
  fs.copyFileSync(path.join(KIT_ROOT, 'web', 'index.html'), path.join(resolvedOut, 'index.html'));

  for (const file of RUNTIME_SRC_FILES) {
    fs.copyFileSync(path.join(KIT_ROOT, 'src', file), path.join(resolvedOut, 'src', file));
  }

  // Rewrite relative imports from ../../src/ to ../src/ inside self-contained lib/handler.mjs
  const rawHandler = fs.readFileSync(path.join(__dirname, 'handler.mjs'), 'utf8');
  const bundledHandler = rawHandler.replaceAll("'../../src/", "'../src/");
  fs.writeFileSync(path.join(resolvedOut, 'lib', 'handler.mjs'), bundledHandler, 'utf8');

  const apiEntry = [
    "import { createVercelHandler } from '../lib/handler.mjs';",
    '',
    'let cachedHandler = null;',
    '',
    'export default async function handler(req, res) {',
    '  if (!cachedHandler) {',
    '    cachedHandler = createVercelHandler(process.env);',
    '  }',
    '  return cachedHandler(req, res);',
    '}',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(resolvedOut, 'api', 'index.mjs'), apiEntry, 'utf8');

  fs.copyFileSync(path.join(__dirname, 'vercel.json'), path.join(resolvedOut, 'vercel.json'));

  const pkg = {
    name: 'mcpguard-x402-api',
    version: '1.3.0',
    private: true,
    type: 'module',
    engines: { node: '24.x' },
  };
  fs.writeFileSync(path.join(resolvedOut, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`, 'utf8');

  return {
    outDir: resolvedOut,
    files: [
      'package.json',
      'vercel.json',
      'api/index.mjs',
      'index.html',
      'lib/handler.mjs',
      ...RUNTIME_SRC_FILES.map((f) => `src/${f}`),
    ],
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const target = process.argv[2] || path.join(KIT_ROOT, 'dist', 'vercel-app');
  const res = packVercelApp(target);
  process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
}
