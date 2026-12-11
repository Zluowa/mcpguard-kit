import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { createVercelHandler, DEFAULT_X402_AMOUNT_USDC } from '../deploy/vercel/handler.mjs';
import { packVercelApp } from '../deploy/vercel/pack-vercel.mjs';
import { BASE_USDC_MAINNET, fromBase64Utf8, toBase64Utf8 } from '../src/payment-hooks.mjs';

const TEST_PAY_TO = '0x1111111111111111111111111111111111111111';

test('vercel-x402: landing page exposes valid SoftwareApplication JSON-LD', () => {
  const landing = fs.readFileSync(path.resolve('web/index.html'), 'utf8');
  const match = landing.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.ok(match, 'landing page must include JSON-LD');
  const schema = JSON.parse(match[1]);
  assert.equal(schema['@type'], 'SoftwareApplication');
  assert.equal(schema.name, 'MCPGuard LoopBreaker');
  assert.equal(schema.offers.find((offer) => offer.price === '0.005').priceCurrency, 'USD');
});

async function withServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('vercel-x402: free discovery endpoints (/api/health, /.well-known/x402, /openapi.json, /llms.txt) & $0.005 default pricing', async () => {
  const handler = createVercelHandler({
    X402_PAY_TO: TEST_PAY_TO,
    PUBLIC_BASE_URL: 'https://mcpguard-x402-api.vercel.app',
  });

  await withServer(handler, async (base) => {
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.status, 'ok');
    assert.equal(health.runtime, 'vercel-serverless');
    assert.equal(health.x402Enabled, true);
    assert.equal(health.x402AmountUsdcAtomic, DEFAULT_X402_AMOUNT_USDC);
    assert.equal(health.x402PriceUsd, 0.005);

    const wk = await fetch(`${base}/.well-known/x402`).then((r) => r.json());
    assert.equal(wk.x402Version, 2);
    assert.equal(wk.pricing.network, 'eip155:8453');
    assert.equal(wk.pricing.amountAtomic, '5000');
    assert.equal(wk.pricing.payTo, TEST_PAY_TO);
    assert.equal(wk.resources[0].url, 'https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp');

    const openapi = await fetch(`${base}/openapi.json`).then((r) => r.json());
    assert.equal(openapi.openapi, '3.1.0');

    const llms = await fetch(`${base}/llms.txt`).then((r) => r.text());
    assert.match(llms, /MCPGuard & LoopBreaker/);
    assert.match(llms, /\$0\.005 USDC/);
    assert.doesNotMatch(llms, /\$0\.01 USDC/);
  });
});

test('vercel-x402: PayAPI Market HTTP 402 format check (Base eip155:8453, USD Coin v2, header + top-level body)', async () => {
  const handler = createVercelHandler({
    X402_PAY_TO: TEST_PAY_TO,
    PUBLIC_BASE_URL: 'https://mcpguard-x402-api.vercel.app',
  });

  await withServer(handler, async (base) => {
    const resp = await fetch(`${base}/api/v1/audit-mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mcpServers: {} }),
    });
    assert.equal(resp.status, 402);

    const prHeader = resp.headers.get('payment-required');
    assert.ok(prHeader, 'PAYMENT-REQUIRED Base64 header must be set');
    const decodedHeader = JSON.parse(fromBase64Utf8(prHeader));
    const body = await resp.json();

    // Both header and top-level body must satisfy PayAPI x402 v2 machine checks
    for (const obj of [decodedHeader, body, body.paymentRequired]) {
      assert.equal(obj.x402Version, 2);
      assert.equal(obj.accepts[0].scheme, 'exact');
      assert.equal(obj.accepts[0].network, 'eip155:8453');
      assert.equal(obj.accepts[0].asset, BASE_USDC_MAINNET);
      assert.equal(obj.accepts[0].amount, '5000');
      assert.equal(obj.accepts[0].payTo, TEST_PAY_TO);
      assert.deepEqual(obj.accepts[0].extra, { name: 'USD Coin', version: '2' });
      assert.equal(obj.resource.url, 'https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp');
      assert.ok(obj.extensions?.bazaar?.info?.input, 'CDP x402 Bazaar extension must be present');
    }
  });
});

test('vercel-x402: enforces 404 route-before-x402, 503 fail-closed without facilitator, 413 1 MiB cap, and /verify + /settle', async () => {
  // 1. Unknown route returns 404 (never 402)
  const noFacHandler = createVercelHandler({ X402_PAY_TO: TEST_PAY_TO });
  await withServer(noFacHandler, async (base) => {
    const r404 = await fetch(`${base}/api/v1/does-not-exist`, { method: 'POST' });
    assert.equal(r404.status, 404);

    // Signed header without facilitatorUrl must fail closed with 503
    const fakeSig = toBase64Utf8(JSON.stringify({ x402Version: 2, payload: { sig: '0xabc' } }));
    const r503 = await fetch(`${base}/api/v1/audit-mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': fakeSig },
      body: JSON.stringify({ mcpServers: {} }),
    });
    assert.equal(r503.status, 503);
  });

  // 2. Full /verify + /settle lifecycle & bad-input zero-settle guarantee
  const facCalls = [];
  const mockFetch = async (url, init) => {
    facCalls.push({ url, body: JSON.parse(init.body) });
    if (url.endsWith('/verify')) {
      return new Response(JSON.stringify({ isValid: true, payer: '0x2222222222222222222222222222222222222222' }), {
        status: 200,
      });
    }
    if (url.endsWith('/settle')) {
      return new Response(
        JSON.stringify({ success: true, transaction: '0xdeadbeef', network: 'eip155:8453', payer: '0x2222222222222222222222222222222222222222' }),
        { status: 200 }
      );
    }
    return new Response('Not Found', { status: 404 });
  };

  const paidHandler = createVercelHandler(
    {
      X402_PAY_TO: TEST_PAY_TO,
      X402_FACILITATOR_URL: 'https://facilitator.test',
    },
    { fetchImpl: mockFetch }
  );
  const validSig = toBase64Utf8(JSON.stringify({ x402Version: 2, payload: { authorization: { nonce: '1' } } }));

  await withServer(paidHandler, async (base) => {
    // Oversized body -> 413 and NEVER settles
    const hugeBody = JSON.stringify({ content: 'a'.repeat(1024 * 1024 + 100) });
    const r413 = await fetch(`${base}/api/v1/audit-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': validSig },
      body: hugeBody,
    });
    assert.equal(r413.status, 413);
    assert.equal(facCalls.filter((c) => c.url.endsWith('/settle')).length, 0);

    // Invalid input (missing content) -> 400 and NEVER settles
    const r400 = await fetch(`${base}/api/v1/audit-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': validSig },
      body: JSON.stringify({}),
    });
    assert.equal(r400.status, 400);
    assert.equal(facCalls.filter((c) => c.url.endsWith('/settle')).length, 0);

    // Valid paid audit -> settles once and returns PAYMENT-RESPONSE header
    const r200 = await fetch(`${base}/api/v1/audit-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': validSig },
      body: JSON.stringify({ fileName: 'AGENTS.md', content: '# Clean Rules\nRun tests.\n' }),
    });
    assert.equal(r200.status, 200);
    const receiptHdr = r200.headers.get('payment-response');
    assert.ok(receiptHdr);
    const receipt = JSON.parse(fromBase64Utf8(receiptHdr));
    assert.equal(receipt.success, true);
    assert.equal(receipt.transaction, '0xdeadbeef');
    assert.equal(facCalls.filter((c) => c.url.endsWith('/settle')).length, 1);
  });
});

test('vercel-x402: pack-vercel.mjs produces a self-contained runnable Vercel deployment bundle', async () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpguard-vercel-pack-'));
  try {
    const packed = packVercelApp(tmpOut);
    assert.ok(packed.files.includes('api/index.mjs'));
    assert.ok(packed.files.includes('api/handler.mjs'));
    assert.ok(packed.files.includes('api/src/discovery.mjs'));
    assert.ok(packed.files.includes('vercel.json'));

    // Dynamically import the packed api/index.mjs in isolation and hit it via HTTP
    const mod = await import(`${pathToFileURL(path.join(tmpOut, 'api', 'index.mjs')).href}?t=${Date.now()}`);
    assert.equal(typeof mod.default, 'function');

    await withServer(mod.default, async (base) => {
      const health = await fetch(`${base}/api/health`).then((r) => r.json());
      assert.equal(health.status, 'ok');
      assert.equal(health.runtime, 'vercel-serverless');

      const audit = await fetch(`${base}/api/v1/audit-mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mcpServers: { ok: { command: 'npx', args: ['-y', '@scope/pkg@1.0.0'] } } }),
      }).then((r) => r.json());
      assert.equal(audit.passed, true);

      const deps = await fetch(`${base}/api/v1/audit-deps`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packages: ['lodash@4.17.21'] }),
      }).then((r) => r.json());
      assert.equal(Array.isArray(deps.packages), true);
    });
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test('vercel-x402: Aegis GET/HEAD probes return 402 + Allow: POST without settling, signed GET/HEAD returns 405 before /verify', async () => {
  let facCalls = 0;
  const handler = createVercelHandler(
    {
      X402_PAY_TO: TEST_PAY_TO,
      X402_FACILITATOR_URL: 'https://facilitator.test',
      PUBLIC_BASE_URL: 'https://mcpguard-x402-api.vercel.app',
    },
    {
      fetchImpl: async () => {
        facCalls++;
        throw new Error('Facilitator must NEVER be called on GET/HEAD');
      },
    }
  );

  await withServer(handler, async (base) => {
    // 1. Unsigned GET on paid POST route -> 402 + PAYMENT-REQUIRED + Allow: POST + exampleBody
    const rGet = await fetch(`${base}/api/v1/audit-mcp`, { method: 'GET' });
    assert.equal(rGet.status, 402);
    assert.equal(rGet.headers.get('allow'), 'POST');
    const prHdr = rGet.headers.get('payment-required');
    assert.ok(prHdr);
    const decoded = JSON.parse(fromBase64Utf8(prHdr));
    assert.equal(decoded.x402Version, 2);
    assert.equal(decoded.accepts[0].amount, '5000');
    const body = await rGet.json();
    assert.equal(body.method, 'POST');
    assert.ok(body.exampleBody && typeof body.exampleBody === 'object');

    // 2. Unsigned HEAD on paid POST route -> 402 + PAYMENT-REQUIRED + Allow: POST (empty body)
    const rHead = await fetch(`${base}/api/v1/audit-repo-bundle`, { method: 'HEAD' });
    assert.equal(rHead.status, 402);
    assert.equal(rHead.headers.get('allow'), 'POST');
    assert.ok(rHead.headers.get('payment-required'));

    // 3. Signed GET/HEAD -> 405 Method Not Allowed, ZERO facilitator calls
    const fakeSig = toBase64Utf8(JSON.stringify({ x402Version: 2, payload: { sig: '0xabc' } }));
    const rSignedGet = await fetch(`${base}/api/v1/audit-mcp`, {
      method: 'GET',
      headers: { 'PAYMENT-SIGNATURE': fakeSig },
    });
    assert.equal(rSignedGet.status, 405);
    assert.equal(rSignedGet.headers.get('allow'), 'POST');

    const rSignedHead = await fetch(`${base}/api/v1/audit-mcp`, {
      method: 'HEAD',
      headers: { 'X-PAYMENT': fakeSig },
    });
    assert.equal(rSignedHead.status, 405);
    assert.equal(facCalls, 0);

    // 4. Unknown route GET still returns 404
    const rUnknown = await fetch(`${base}/api/v1/does-not-exist`, { method: 'GET' });
    assert.equal(rUnknown.status, 404);

    // 5. 402index.io domain claim verification endpoint returns exact hash for production host
    const rClaim = await fetch(`${base}/.well-known/402index-verify.txt`, {
      headers: { 'x-forwarded-host': 'mcpguard-x402-api.vercel.app' },
    });
    assert.equal(rClaim.status, 200);
    assert.equal(await rClaim.text(), 'daab775a32a14abc8133181021b6ac530d75e72b43316023255b29262052a5dd');
  });
});
