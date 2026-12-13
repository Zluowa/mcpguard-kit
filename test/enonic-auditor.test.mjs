import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditEnonicMcp,
  discoverEnonicResources,
  enonicReportToSarif,
  enonicReportToMarkdown,
} from '../src/enonic-auditor.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const EXAMPLES = path.join(ROOT, '..', 'examples');

test('safe Enonic contribution passes static contract checks', () => {
  const root = path.join(EXAMPLES, 'enonic-mcp-safe');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, true);
  assert.deepEqual(report.counts, { descriptors: 1, controllers: 1 });
  assert.deepEqual(report.summary, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 });
  assert.equal(report.findings.length, 0);
});

test('unsafe contribution fails without echoing token values', () => {
  const root = path.join(EXAMPLES, 'enonic-mcp-bad');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, false);
  assert.ok(report.summary.HIGH >= 4);
  const text = JSON.stringify(report);
  assert.equal(text.includes('demo-token'), false);
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ALLOW_WILDCARD'));
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_CONTROLLER_NETWORK'));
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_PLAINTEXT_HTTP'));
});

test('resource discovery follows mcp/group/stem convention', () => {
  const root = path.join(EXAMPLES, 'enonic-mcp-safe');
  const { descriptors } = discoverEnonicResources(root);
  assert.equal(descriptors[0].rel, 'mcp/example/example.yaml');
  assert.equal(descriptors[0].controller.rel, 'mcp/example/example.js');
});

test('SARIF and Markdown preserve limitations and finding locations', () => {
  const report = auditEnonicMcp(path.join(EXAMPLES, 'enonic-mcp-bad'));
  const sarif = enonicReportToSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.version, '1.3.0');
  assert.ok(sarif.runs[0].results.some((item) => item.ruleId === 'ENONIC_CONTROLLER_NETWORK'));
  assert.match(enonicReportToMarkdown(report), /runtime audit logs/);
});

test('missing controller is a deterministic high finding', () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'tmp-enonic-'));
  const descriptor = path.join(root, 'mcp', 'missing', 'missing.yaml');
  fs.mkdirSync(path.dirname(descriptor), { recursive: true });
  fs.writeFileSync(descriptor, 'allow:\n  - role: reader\ntools:\n  - name: echo\n', 'utf8');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, false);
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_CONTROLLER_MISSING'));
  fs.rmSync(root, { recursive: true, force: true });
});

test('missing inputSchema is a deterministic high finding', () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'tmp-enonic-schema-'));
  const descriptor = path.join(root, 'mcp', 'schema', 'schema.yaml');
  const controller = path.join(root, 'mcp', 'schema', 'schema.js');
  fs.mkdirSync(path.dirname(descriptor), { recursive: true });
  fs.writeFileSync(descriptor, 'allow:\n  - role: reader\ntools:\n  - name: echo\n    description: Echo\n', 'utf8');
  fs.writeFileSync(controller, 'export function execute(name, args) { return { content: [{ type: \'text\', text: JSON.stringify(args) }] }; }\n', 'utf8');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, false);
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_INPUT_SCHEMA_MISSING'));
  fs.rmSync(root, { recursive: true, force: true });
});

test('iteration-one descriptor accepts optional allow and CommonJS controller export', () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'tmp-enonic-commonjs-'));
  const descriptor = path.join(root, 'mcp', 'chucknorris', 'chucknorris.yaml');
  const controller = path.join(root, 'mcp', 'chucknorris', 'chucknorris.js');
  fs.mkdirSync(path.dirname(descriptor), { recursive: true });
  fs.writeFileSync(descriptor, 'kind: MCP\ntools:\n  - name: fact\n    inputSchema:\n      type: object\n', 'utf8');
  fs.writeFileSync(controller, 'exports.execute = function (name, args, context) { if (context) context.progress(1, 1, \'done\'); return { content: [{ type: \'text\', text: \'ok\' }] }; };\n', 'utf8');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, true);
  assert.deepEqual(report.summary, { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0 });
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ALLOW_MISSING'));
  assert.equal(report.findings.some((item) => item.ruleId === 'ENONIC_CONTROLLER_EXPORT'), false);
  assert.equal(report.findings.some((item) => item.ruleId === 'ENONIC_CONTROLLER_ESCAPE'), false);
  fs.rmSync(root, { recursive: true, force: true });
});

test('nested property named inputSchema does not satisfy the tool field', () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'tmp-enonic-nested-schema-'));
  const descriptor = path.join(root, 'mcp', 'nested', 'nested.yaml');
  const controller = path.join(root, 'mcp', 'nested', 'nested.js');
  fs.mkdirSync(path.dirname(descriptor), { recursive: true });
  fs.writeFileSync(descriptor, 'allow:\n  - role: reader\ntools:\n  - name: echo\n    properties:\n      inputSchema: string\n', 'utf8');
  fs.writeFileSync(controller, 'export function execute(name, args) { return { content: [{ type: \'text\', text: JSON.stringify(args) }] }; }\n', 'utf8');
  const report = auditEnonicMcp(root);
  assert.equal(report.passed, false);
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_INPUT_SCHEMA_MISSING'));
  fs.rmSync(root, { recursive: true, force: true });
});

test('CLI exposes deterministic exit codes and SARIF output', () => {
  const cli = path.join(ROOT, '..', 'cli', 'mcpguard.mjs');
  const safe = spawnSync(process.execPath, [cli, 'audit-enonic', path.join(EXAMPLES, 'enonic-mcp-safe'), '--json'], { encoding: 'utf8' });
  assert.equal(safe.status, 0);
  assert.equal(JSON.parse(safe.stdout).passed, true);
  const bad = spawnSync(process.execPath, [cli, 'audit-enonic', path.join(EXAMPLES, 'enonic-mcp-bad'), '--sarif'], { encoding: 'utf8' });
  assert.equal(bad.status, 4);
  assert.equal(JSON.parse(bad.stdout).version, '2.1.0');
});
