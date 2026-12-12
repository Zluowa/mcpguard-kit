import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  validateEnonicAcceptanceEvidence,
  acceptanceReportToSarif,
  acceptanceReportToMarkdown,
} from '../src/enonic-acceptance.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const EXAMPLE = path.join(ROOT, '..', 'examples', 'enonic-acceptance-safe.json');
const CLI = path.join(ROOT, '..', 'cli', 'mcpguard.mjs');

function loadExample() {
  return JSON.parse(fs.readFileSync(EXAMPLE, 'utf8'));
}

test('redacted Enonic acceptance evidence passes all checks', () => {
  const report = validateEnonicAcceptanceEvidence(loadExample());
  assert.equal(report.passed, true);
  assert.deepEqual(report.summary, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 });
  assert.equal(report.checks.length, 7);
  assert.ok(report.checks.every((check) => check.status === 'pass'));
});

test('unsafe evidence fails without echoing a credential', () => {
  const evidence = loadExample();
  evidence.safety.failureMode = 'open';
  evidence.safety.unauthorized = { status: 200, allowed: true, sampleCount: 1 };
  evidence.isolation.context.crossContextAccesses = 1;
  evidence.oauth.tokenExchange.pkceS256 = false;
  evidence.logs[0].authorization = 'Bearer super-secret-token-value-123456789';
  const report = validateEnonicAcceptanceEvidence(evidence);
  assert.equal(report.passed, false);
  assert.ok(report.summary.HIGH >= 4);
  assert.equal(JSON.stringify(report).includes('super-secret-token-value-123456789'), false);
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ACCEPT_FAIL-CLOSED'));
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ACCEPT_CONTEXT-ISOLATION'));
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ACCEPT_OAUTH-INTEROPERABILITY'));
  assert.ok(report.findings.some((item) => item.ruleId === 'ENONIC_ACCEPT_UNREDACTED_FIELD'));
});

test('SARIF and Markdown expose checks and evidence-only scope', () => {
  const report = validateEnonicAcceptanceEvidence(loadExample());
  const sarif = acceptanceReportToSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.version, '1.3.0');
  assert.match(acceptanceReportToMarkdown(report), /does not start Enonic XP/);
  assert.match(acceptanceReportToMarkdown(report), /oauth-interoperability/);
});

test('CLI emits deterministic JSON and exit codes', () => {
  const safe = spawnSync(process.execPath, [CLI, 'audit-enonic-acceptance', EXAMPLE, '--json'], { encoding: 'utf8' });
  assert.equal(safe.status, 0);
  assert.equal(JSON.parse(safe.stdout).passed, true);

  const badPath = path.join(ROOT, 'tmp-enonic-acceptance-bad.json');
  const bad = { ...loadExample(), safety: { failureMode: 'open', unauthorized: { status: 200, allowed: true, sampleCount: 1 } } };
  fs.writeFileSync(badPath, JSON.stringify(bad), 'utf8');
  try {
    const result = spawnSync(process.execPath, [CLI, 'audit-enonic-acceptance', badPath, '--sarif'], { encoding: 'utf8' });
    assert.equal(result.status, 4);
    assert.equal(JSON.parse(result.stdout).version, '2.1.0');
  } finally {
    fs.rmSync(badPath, { force: true });
  }
});

\n