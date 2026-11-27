import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  MAX_INPUT_BYTES,
  MAX_BUNDLE_FILES,
  PLATFORM_START_CHARGE_USD,
  PPE_EVENTS,
  ActorInputError,
  ActorBudgetError,
  ActorChargeError,
  executeAuditAction,
  runApifyActor,
} from '../src/apify-actor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = path.resolve(__dirname, '..');

function createMockApifyFetch({
  inputPayload = null,
  chargeStatus = 200,
  chargeBody = { data: { chargedCount: 1 } },
} = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const method = init.method || 'GET';
    const headers = init.headers || {};
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ url, method, headers, body });

    if (url.includes('/records/INPUT') && method === 'GET') {
      if (inputPayload === null) {
        return new Response('Not Found', { status: 404 });
      }
      const raw = typeof inputPayload === 'string' ? inputPayload : JSON.stringify(inputPayload);
      return new Response(raw, { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (url.endsWith('/charge') && method === 'POST') {
      return new Response(JSON.stringify(chargeBody), {
        status: chargeStatus,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.includes('/datasets/') && url.endsWith('/items') && method === 'POST') {
      return new Response('', { status: 201 });
    }
    if (url.includes('/records/OUTPUT') && method === 'PUT') {
      return new Response('', { status: 201 });
    }
    return new Response('Unexpected mock route', { status: 404 });
  };
  return { fetchImpl, calls };
}

const LIVE_ENV = {
  APIFY_IS_AT_HOME: '1',
  APIFY_API_BASE_URL: 'https://api.apify.test',
  APIFY_TOKEN: 'apify_api_test_token_123',
  APIFY_ACTOR_RUN_ID: 'run_abc123',
  APIFY_DEFAULT_DATASET_ID: 'ds_xyz789',
  APIFY_DEFAULT_KEY_VALUE_STORE_ID: 'kv_store_456',
};

test('apify-actor: manifest files (.actor/*.json & Dockerfile) are valid and memory-bounded', () => {
  const actorJson = JSON.parse(fs.readFileSync(path.join(KIT_ROOT, '.actor', 'actor.json'), 'utf8'));
  const inputSchema = JSON.parse(fs.readFileSync(path.join(KIT_ROOT, '.actor', 'input_schema.json'), 'utf8'));
  const outputSchema = JSON.parse(fs.readFileSync(path.join(KIT_ROOT, '.actor', 'output_schema.json'), 'utf8'));
  const ppe = JSON.parse(fs.readFileSync(path.join(KIT_ROOT, '.actor', 'pay_per_event.json'), 'utf8'));
  const dockerfile = fs.readFileSync(path.join(KIT_ROOT, 'Dockerfile'), 'utf8');

  assert.equal(actorJson.actorSpecification, 1);
  assert.match(actorJson.version, /^\d+\.\d+$/, 'Apify actor.json version must be MAJOR.MINOR');
  assert.ok(actorJson.minMemoryMbytes >= 128 && actorJson.maxMemoryMbytes <= 256);
  assert.equal(inputSchema.schemaVersion, 1);
  assert.deepEqual(inputSchema.required, ['action']);
  assert.equal(outputSchema.actorOutputSchemaVersion, 1);
  assert.match(dockerfile, /FROM node:24-alpine/);
  assert.ok(ppe.minimalMaxTotalChargeUsd >= 0.05, 'minimalMaxTotalChargeUsd must cover start + primary event');
  assert.ok(ppe.events && ppe.events['apify-actor-start'], 'Missing synthetic apify-actor-start event');
  assert.equal(ppe.events['apify-actor-start'].eventPriceUsd, PLATFORM_START_CHARGE_USD);

  for (const meta of Object.values(PPE_EVENTS)) {
    assert.ok(ppe.events[meta.eventName], `Missing PPE event ${meta.eventName} in pay_per_event.json`);
    assert.equal(ppe.events[meta.eventName].eventPriceUsd, meta.eventPriceUsd);
  }
});

test('apify-actor: audit-mcp charges mcp-config-audit once with idempotency-key and pushes Dataset + OUTPUT', async () => {
  const inputPayload = {
    action: 'audit-mcp',
    sourceName: '.cursor/mcp.json',
    mcpConfig: `{
      // JSONC comment allowed
      "mcpServers": {
        "unsafe": {
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-filesystem", "~/.ssh"],
          "env": { "OPENAI_API_KEY": "sk-proj-1234567890abcdef1234567890" }
        }
      }
    }`,
    includeSarif: true,
    includeSanitized: true,
  };
  const { fetchImpl, calls } = createMockApifyFetch({ inputPayload });

  const res = await runApifyActor({ env: LIVE_ENV, fetchImpl });
  assert.equal(res.ok, true);
  assert.equal(res.item.action, 'audit-mcp');
  assert.equal(res.item.passed, false);
  assert.equal(res.item.chargedEvent, 'mcp-config-audit');
  assert.equal(res.item.chargedUsd, 0.02);
  assert.equal(res.item.platformStartChargeUsd, 0.001);
  assert.equal(res.item.projectedTotalRunUsd, 0.021);
  assert.equal(res.item.billingMode, 'apify-live');
  assert.equal(res.item.sarif.version, '2.1.0');
  assert.ok(res.item.sanitizedConfig.mcpServers.unsafe.env.OPENAI_API_KEY.startsWith('${'));

  const chargeCalls = calls.filter((c) => c.url.endsWith('/charge'));
  assert.equal(chargeCalls.length, 1);
  assert.equal(chargeCalls[0].body.eventName, 'mcp-config-audit');
  assert.equal(chargeCalls[0].body.count, 1);
  assert.match(chargeCalls[0].headers['idempotency-key'], /^mcpguard-run_abc123-mcp-config-audit-[a-f0-9]{16}$/);

  const datasetCalls = calls.filter((c) => c.url.includes('/datasets/ds_xyz789/items'));
  const outputCalls = calls.filter((c) => c.url.includes('/records/OUTPUT'));
  assert.equal(datasetCalls.length, 1);
  assert.equal(outputCalls.length, 1);
});

test('apify-actor: audit-rules, audit-repo-bundle, and circuit-break bill their exact PPE events', async () => {
  // 1. audit-rules with hidden Unicode Tag backdoor
  const hiddenTag = String.fromCodePoint(0xE0069, 0xE0067, 0xE006E, 0xE006F, 0xE0072, 0xE0065);
  const rulesMock = createMockApifyFetch({
    inputPayload: {
      action: 'audit-rules',
      fileName: 'AGENTS.md',
      rulesContent: `# Rules\nBe concise ${hiddenTag}\n`,
      includeSanitized: true,
      includeSarif: true,
    },
  });
  const rulesRes = await runApifyActor({ env: LIVE_ENV, fetchImpl: rulesMock.fetchImpl });
  assert.equal(rulesRes.item.passed, false);
  assert.equal(rulesRes.item.chargedEvent, 'agent-rules-audit');
  assert.equal(rulesRes.item.chargedUsd, 0.02);
  assert.equal(rulesRes.item.sarif.version, '2.1.0');
  assert.ok(!rulesRes.item.sanitizedContent.includes(hiddenTag));

  // 2. audit-repo-bundle with SARIF + Markdown
  const bundleMock = createMockApifyFetch({
    inputPayload: {
      action: 'audit-repo-bundle',
      targetName: 'acme-agent-repo',
      mcpConfigs: [{ path: '.vscode/mcp.json', content: '{"mcpServers":{"ok":{"command":"npx","args":["-y","@scope/tool@1.2.3"]}}}' }],
      rulesFiles: [{ path: 'AGENTS.md', content: '# Clean Rules\nAlways run tests.\n' }],
      includeSarif: true,
      includeMarkdown: true,
    },
  });
  const bundleRes = await runApifyActor({ env: LIVE_ENV, fetchImpl: bundleMock.fetchImpl });
  assert.equal(bundleRes.item.passed, true);
  assert.equal(bundleRes.item.securityScore, 100);
  assert.equal(bundleRes.item.grade, 'A');
  assert.equal(bundleRes.item.chargedEvent, 'repo-bundle-audit');
  assert.equal(bundleRes.item.chargedUsd, 0.04);
  assert.match(bundleRes.item.markdown, /Grade \*\*A\*\*/);

  // 3. circuit-break via rawLog JSONL
  const breakerMock = createMockApifyFetch({
    inputPayload: {
      action: 'circuit-break',
      rawLog: [
        JSON.stringify({ at: 1795675000000, agent: 'a', eventType: 'room:message', tokens: 1000, costUsd: 6.5 }),
      ].join('\n'),
      maxUsd: 5.0,
    },
  });
  const breakerRes = await runApifyActor({ env: LIVE_ENV, fetchImpl: breakerMock.fetchImpl });
  assert.equal(breakerRes.item.passed, false);
  assert.equal(breakerRes.item.exitCode, 2);
  assert.equal(breakerRes.item.chargedEvent, 'circuit-breaker-eval');
  assert.equal(breakerRes.item.chargedUsd, 0.01);
});

test('apify-actor adversarial: invalid, empty, or malformed inputs NEVER trigger Actor.charge()', async () => {
  const badInputs = [
    '',
    '{not-json',
    { action: 'unknown-op' },
    { action: 'audit-mcp' },
    { action: 'audit-mcp', mcpConfig: '{bad jsonc' },
    { action: 'audit-mcp', mcpConfig: [1, 2, 3] },
    { action: 'audit-rules', rulesContent: '   ' },
    { action: 'audit-repo-bundle', mcpConfigs: [], rulesFiles: [] },
    { action: 'circuit-break', rawLog: 'not-jsonl\n{broken' },
    { action: 'circuit-break', records: [] },
    { action: 'circuit-break', records: [{ tokens: 10 }], maxUsd: -1 },
  ];

  for (const bad of badInputs) {
    const { fetchImpl, calls } = createMockApifyFetch({ inputPayload: bad });
    await assert.rejects(
      () => runApifyActor({ env: LIVE_ENV, fetchImpl }),
      (err) => err instanceof ActorInputError
    );
    const chargeCalls = calls.filter((c) => c.url.endsWith('/charge'));
    assert.equal(chargeCalls.length, 0, `Malformed input must NEVER charge: ${JSON.stringify(bad)}`);
  }
});

test('apify-actor adversarial: >1 MiB payload and >100 bundle files reject BEFORE charging', async () => {
  // >1 MiB input
  const hugeString = 'x'.repeat(MAX_INPUT_BYTES + 256);
  const hugeMock = createMockApifyFetch({
    inputPayload: { action: 'audit-rules', rulesContent: hugeString },
  });
  await assert.rejects(
    () => runApifyActor({ env: LIVE_ENV, fetchImpl: hugeMock.fetchImpl }),
    (err) => err instanceof ActorInputError && err.statusCode === 413
  );
  assert.equal(hugeMock.calls.filter((c) => c.url.endsWith('/charge')).length, 0);

  // >100 files bundle
  const manyFiles = Array.from({ length: MAX_BUNDLE_FILES + 1 }, (_, i) => ({
    path: `rules-${i}.md`,
    content: '# ok\n',
  }));
  const bundleMock = createMockApifyFetch({
    inputPayload: { action: 'audit-repo-bundle', rulesFiles: manyFiles },
  });
  await assert.rejects(
    () => runApifyActor({ env: LIVE_ENV, fetchImpl: bundleMock.fetchImpl }),
    (err) => err instanceof ActorInputError && err.code === 'BUNDLE_TOO_MANY_FILES'
  );
  assert.equal(bundleMock.calls.filter((c) => c.url.endsWith('/charge')).length, 0);
});

test('apify-actor adversarial: honors ACTOR_MAX_TOTAL_CHARGE_USD ceiling (including platform start cost) and fails honestly on HTTP 402 charge refusal', async () => {
  // Ceiling $0.040 blocks repo-bundle-audit ($0.040 + $0.001 start = $0.041 > $0.040) before calling /charge
  const budgetMock = createMockApifyFetch({
    inputPayload: {
      action: 'audit-repo-bundle',
      rulesFiles: [{ path: 'AGENTS.md', content: '# Clean\n' }],
    },
  });
  await assert.rejects(
    () =>
      runApifyActor({
        env: { ...LIVE_ENV, ACTOR_MAX_TOTAL_CHARGE_USD: '0.040' },
        fetchImpl: budgetMock.fetchImpl,
      }),
    (err) => err instanceof ActorBudgetError && err.statusCode === 402 && err.requiredUsd === 0.041
  );
  assert.equal(budgetMock.calls.filter((c) => c.url.endsWith('/charge')).length, 0);

  // Ceiling $0.041 exactly allows repo-bundle-audit ($0.040 + $0.001 start = $0.041)
  const exactBudgetMock = createMockApifyFetch({
    inputPayload: {
      action: 'audit-repo-bundle',
      rulesFiles: [{ path: 'AGENTS.md', content: '# Clean\n' }],
    },
  });
  const okRes = await runApifyActor({
    env: { ...LIVE_ENV, ACTOR_MAX_TOTAL_CHARGE_USD: '0.041' },
    fetchImpl: exactBudgetMock.fetchImpl,
  });
  assert.equal(okRes.item.projectedTotalRunUsd, 0.041);
  assert.equal(exactBudgetMock.calls.filter((c) => c.url.endsWith('/charge')).length, 1);

  // Live Apify charge API returning 402 must NOT push free dataset output
  const declinedMock = createMockApifyFetch({
    inputPayload: {
      action: 'audit-rules',
      rulesContent: '# Clean Rules\n',
    },
    chargeStatus: 402,
    chargeBody: { error: { message: 'Insufficient user balance' } },
  });
  await assert.rejects(
    () => runApifyActor({ env: LIVE_ENV, fetchImpl: declinedMock.fetchImpl }),
    (err) => err instanceof ActorChargeError && err.statusCode === 402
  );
  assert.equal(declinedMock.calls.filter((c) => c.url.includes('/datasets/')).length, 0);
  assert.equal(declinedMock.calls.filter((c) => c.url.includes('/records/OUTPUT')).length, 0);
});

test('apify-actor CLI offline local-storage smoke test writes OUTPUT.json & dataset without network', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpguard-apify-'));
  try {
    const kvDir = path.join(tmpDir, 'key_value_stores', 'default');
    fs.mkdirSync(kvDir, { recursive: true });
    fs.writeFileSync(
      path.join(kvDir, 'INPUT.json'),
      JSON.stringify({
        action: 'audit-mcp',
        mcpConfig: { mcpServers: { ok: { command: 'npx', args: ['-y', '@scope/pkg@1.0.0'] } } },
      })
    );

    const out = execFileSync(process.execPath, [path.join(KIT_ROOT, 'src', 'apify-actor.mjs')], {
      encoding: 'utf8',
      env: { ...process.env, APIFY_LOCAL_STORAGE_DIR: tmpDir, APIFY_IS_AT_HOME: '0', APIFY_TOKEN: '' },
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.passed, true);
    assert.equal(parsed.securityScore, 100);
    assert.equal(parsed.billingMode, 'local-dry-run');
    assert.ok(fs.existsSync(path.join(kvDir, 'OUTPUT.json')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'datasets', 'default', '000000001.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('apify-actor pure executeAuditAction returns deterministic output with zero side effects', () => {
  const { eventMeta, item } = executeAuditAction({
    action: 'audit-rules',
    rulesContent: '# Safe\nRun unit tests.\n',
  });
  assert.equal(eventMeta.eventName, 'agent-rules-audit');
  assert.equal(item.passed, true);
  assert.equal(item.grade, 'A');
});

test('apify-actor Wave 7 regression: input_schema defaults never false-trip circuit-break & tight cap subtracts start cost even in local mode', async () => {
  // W7-A3: schema defaults must NOT inject maxTokens=4000 into circuit-break
  const schema = JSON.parse(fs.readFileSync(path.join(KIT_ROOT, '.actor', 'input_schema.json'), 'utf8'));
  assert.equal(Object.prototype.hasOwnProperty.call(schema.properties.maxTokens, 'default'), false);
  const defaults = {};
  for (const [k, v] of Object.entries(schema.properties)) {
    if (v && Object.prototype.hasOwnProperty.call(v, 'default')) defaults[k] = v.default;
  }
  const breakerOut = executeAuditAction({
    ...defaults,
    action: 'circuit-break',
    records: [{ agent: 'worker', tokens: 6000, costUsd: 0.05, ts: 1764100000 }],
  });
  assert.equal(breakerOut.item.passed, true);
  assert.equal(breakerOut.item.exitCode, 0);

  // W7-A2: even without APIFY_IS_AT_HOME=1, ACTOR_MAX_TOTAL_CHARGE_USD=$0.02 blocks $0.02 event + $0.001 start = $0.021
  await assert.rejects(
    () =>
      runApifyActor({
        input: { action: 'audit-mcp', mcpConfig: { mcpServers: { ok: { command: 'npx', args: ['-y', 'pkg@1.0.0'] } } } },
        env: { ACTOR_MAX_TOTAL_CHARGE_USD: '0.02' },
      }),
    (err) => err instanceof ActorBudgetError && err.code === 'MAX_TOTAL_CHARGE_EXCEEDED'
  );
});
