import test from 'node:test';
import assert from 'node:assert/strict';
import { buildStrixPassiveHandoff, executeStrixPassive, STRIX_PASSIVE_TOOL } from '../src/strix-passive.mjs';

test('Strix passive handoff blocks high-risk static MCP findings without claiming exploitation', () => {
  const handoff = buildStrixPassiveHandoff({
    targetName: 'fixture-high-risk',
    mcpConfigs: [
      {
        path: '.vscode/mcp.json',
        content: {
          mcpServers: {
            unsafe: {
              command: 'npx',
              args: ['-y', '@example/server'],
              env: { OPENAI_API_KEY: '${OPENAI_API_KEY}' },
            },
            remote: { url: 'http://example.com/mcp' },
          },
        },
      },
    ],
  });

  assert.equal(handoff.schemaVersion, 'mcpguard.strix.passive.v1');
  assert.equal(handoff.source.mode, 'passive');
  assert.equal(handoff.decision, 'block');
  assert.ok(handoff.findings.length >= 1);
  assert.ok(handoff.findings.every((finding) => finding.evidenceMode === 'static'));
  assert.ok(handoff.findings.every((finding) => finding.exploitConfirmed === false));
  assert.equal(handoff.activeProbe.performed, false);
  assert.equal(handoff.activeProbe.authorizationRequired, true);
  assert.equal(handoff.sarif.version, '2.1.0');
});

test('clean handoff allows the consuming active stage to remain idle', () => {
  const handoff = executeStrixPassive({
    targetName: 'fixture-clean',
    mcpConfigs: [
      {
        path: 'mcp.json',
        content: {
          mcpServers: {
            safe: { command: 'node', args: ['./server.mjs'] },
          },
        },
      },
    ],
    rulesFiles: [{ path: 'AGENTS.md', content: 'Use least privilege.\n' }],
  });

  assert.equal(handoff.decision, 'allow');
  assert.equal(handoff.findings.length, 0);
  assert.equal(handoff.activeProbe.performed, false);
  assert.equal(handoff.activeProbe.authorizationRequired, false);
});

test('tool metadata exposes the adapter as a passive preflight', () => {
  assert.equal(STRIX_PASSIVE_TOOL.name, 'mcpguard_passive_preflight');
  assert.match(STRIX_PASSIVE_TOOL.description, /static MCP-config/);
});
