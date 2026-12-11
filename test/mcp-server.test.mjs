import test from 'node:test';
import assert from 'node:assert/strict';

import { executeToolCall, handleJsonRpcMessage } from '../src/mcp-server.mjs';

test('MCP audit_deps awaits OSV and returns the standard tool envelope', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        results: [{ vulns: [{ id: 'GHSA-test', summary: 'fixture vulnerability' }] }],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );

  try {
    const args = { packages: [{ name: 'fixture-package', version: '1.0.0' }] };
    const direct = await executeToolCall('audit_deps', args);
    assert.equal(direct.isError, false);
    assert.equal(direct.structuredContent.packages[0].name, 'fixture-package');
    assert.equal(direct.structuredContent.packages[0].vulnerabilities[0].id, 'GHSA-test');
    assert.equal(JSON.parse(direct.content[0].text).source, 'https://api.osv.dev/v1/querybatch');

    const rpc = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'audit_deps', arguments: args },
    });
    assert.equal(rpc.id, 7);
    assert.equal(rpc.result.isError, false);
    assert.equal(rpc.result.structuredContent.packages[0].version, '1.0.0');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
