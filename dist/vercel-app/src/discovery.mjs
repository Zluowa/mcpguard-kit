/**
 * discovery.mjs — Canonical x402 v2 Resource URL & Machine-Readable API Discovery Helpers (v1.3.0)
 * Generates /.well-known/x402, /openapi.json (3.1.0), and /llms.txt for AI agent & x402 marketplace discovery.
 * Pure ESM (Node.js & Cloudflare Workers compatible; zero node:* imports).
 */

import { BASE_USDC_MAINNET } from './payment-hooks.mjs';

export const API_ENDPOINTS_META = [
  {
    path: '/api/v1/audit-mcp',
    method: 'POST',
    summary: 'Audit an MCP JSON/JSONC config for secrets, Docker/FS risks & unpinned npx/uvx packages',
    exampleBody: { config: { mcpServers: { demo: { command: 'npx', args: ['-y', '@scope/pkg@1.0.0'] } } } },
  },
  {
    path: '/api/v1/sanitize-mcp',
    method: 'POST',
    summary: 'Replace hardcoded MCP credentials with safe ${ENV_VAR} placeholders',
    exampleBody: { config: { mcpServers: { demo: { env: { API_KEY: 'sk-test-placeholder' } } } } },
  },
  {
    path: '/api/v1/audit-rules',
    method: 'POST',
    summary: 'Audit AGENTS.md / CLAUDE.md / .cursorrules / SKILL.md for hidden backdoors & Context Bloat',
    exampleBody: { fileName: 'AGENTS.md', content: '# Project Rules\nAlways run npm test.\n' },
  },
  {
    path: '/api/v1/audit-repo-bundle',
    method: 'POST',
    summary: 'Audit a full bundle of MCP configs + Agent Rules/SKILL.md files into one Security Score, Grade, SARIF & Markdown report',
    exampleBody: {
      targetName: 'my-repo',
      mcpConfigs: [{ path: '.vscode/mcp.json', content: '{}' }],
      rulesFiles: [{ path: 'AGENTS.md', content: '# Clean Rules\n' }],
    },
  },
  {
    path: '/api/v1/circuit-break',
    method: 'POST',
    summary: 'Evaluate agent JSON/JSONL run logs against hard USD/token caps & ping-pong loop thresholds',
    exampleBody: { records: [{ agent: 'worker', tokens: 1200, costUsd: 0.01, ts: 1764100000 }], maxUsd: 5.0 },
  },
];

/**
 * Resolves a canonical absolute https/http URL for x402 v2 `resource.url` and discovery manifests.
 */
export function resolveCanonicalBaseUrl({ requestUrl, hostHeader, forwardedProto, publicBaseUrl } = {}) {
  if (publicBaseUrl && typeof publicBaseUrl === 'string') {
    return publicBaseUrl.replace(/\/+$/, '');
  }
  if (requestUrl && /^https?:\/\//i.test(requestUrl)) {
    const parsed = new URL(requestUrl);
    return `${parsed.protocol}//${parsed.host}`;
  }
  const proto = forwardedProto ? String(forwardedProto).split(',')[0].trim() : 'http';
  const host = hostHeader ? String(hostHeader).split(',')[0].trim() : '127.0.0.1:8787';
  return `${proto}://${host}`;
}

export function resolveCanonicalResourceUrl(pathname, opts = {}) {
  const base = resolveCanonicalBaseUrl(opts);
  const cleanPath = pathname.startsWith('/') ? pathname : `/${pathname}`;
  return `${base}${cleanPath}`;
}

export function buildX402DiscoveryManifest({
  baseUrl,
  payTo = null,
  amountUsdcAtomic = '100000',
  network = 'eip155:8453',
  asset = BASE_USDC_MAINNET,
} = {}) {
  const cleanBase = String(baseUrl || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  return {
    x402Version: 2,
    service: 'mcpguard-loopbreaker',
    version: '1.3.0',
    description: 'Zero-dependency AI Agent Security & Cost Gate: MCP Config Auditor, Rules/SKILL.md Backdoor Scanner, Unified Repo Security Score & Budget Circuit Breaker.',
    x402Enabled: Boolean(payTo),
    pricing: {
      scheme: 'exact',
      network,
      asset,
      currency: 'USDC',
      amountAtomic: String(amountUsdcAtomic),
      amountUsd: Number((Number(amountUsdcAtomic) / 1_000_000).toFixed(6)),
      ...(payTo ? { payTo } : {}),
    },
    resources: API_ENDPOINTS_META.map((ep) => ({
      url: `${cleanBase}${ep.path}`,
      method: ep.method,
      description: ep.summary,
      mimeType: 'application/json',
    })),
    documentation: {
      openapi: `${cleanBase}/openapi.json`,
      llmsTxt: `${cleanBase}/llms.txt`,
      health: `${cleanBase}/health`,
    },
  };
}

export function buildOpenApiSpec({ baseUrl, x402Enabled = false } = {}) {
  const cleanBase = String(baseUrl || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  const paths = {
    '/health': {
      get: {
        summary: 'Health check and runtime metadata',
        responses: { '200': { description: 'Healthy service metadata' } },
      },
    },
    '/.well-known/x402': {
      get: {
        summary: 'Machine-readable x402 v2 payment discovery manifest',
        responses: { '200': { description: 'x402 v2 discovery document' } },
      },
    },
  };

  for (const ep of API_ENDPOINTS_META) {
    paths[ep.path] = {
      post: {
        summary: ep.summary,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: ep.exampleBody,
            },
          },
        },
        responses: {
          '200': { description: 'Deterministic JSON audit or circuit-breaker report' },
          '400': { description: 'Invalid JSON or missing required fields' },
          ...(x402Enabled ? { '402': { description: 'Payment Required (x402 v2 PAYMENT-REQUIRED header)' } } : {}),
          '413': { description: 'Payload exceeds 1 MiB limit' },
        },
      },
    };
  }

  return {
    openapi: '3.1.0',
    info: {
      title: 'MCPGuard & LoopBreaker API',
      version: '1.3.0',
      description: 'Stateless zero-dependency security auditing for MCP configs, AI agent rules/SKILL.md files, unified repo bundles, and agent run-log circuit breaking.',
    },
    servers: [{ url: cleanBase }],
    paths,
  };
}

export function buildBazaarExtension(pathname) {
  const meta = API_ENDPOINTS_META.find((ep) => ep.path === pathname) || API_ENDPOINTS_META[0];
  return {
    bazaar: {
      info: {
        input: {
          type: 'http',
          method: meta.method,
          bodyType: 'json',
          body: meta.exampleBody,
        },
        output: {
          type: 'json',
          example: {
            passed: true,
            securityScore: 100,
            grade: 'A',
          },
        },
      },
      schema: {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        type: 'object',
        properties: {
          input: {
            type: 'object',
            properties: {
              type: { type: 'string', const: 'http' },
              method: { type: 'string', enum: [meta.method] },
              bodyType: { type: 'string', const: 'json' },
              body: { type: 'object' },
            },
            required: ['type', 'method', 'bodyType', 'body'],
          },
          output: {
            type: 'object',
            properties: {
              type: { type: 'string', const: 'json' },
            },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt({ baseUrl, x402Enabled = false, amountUsdcAtomic = '100000' } = {}) {
  const cleanBase = String(baseUrl || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  const exactUsd = Number((Number(amountUsdcAtomic) / 1_000_000).toFixed(6));
  const priceStr = `$${exactUsd} USDC on Base (eip155:8453)`;
  return [
    '# MCPGuard & LoopBreaker (v1.3.0)',
    '',
    '> Zero-dependency AI Agent Security & Cost Gate API: audit MCP configs, scan AGENTS.md / CLAUDE.md / SKILL.md for hidden backdoors & Context Bloat, compute unified repo Security Scores + SARIF 2.1.0, and trip runaway agent budget/loop breakers.',
    '',
    `## Payment Mode: ${x402Enabled ? `x402 v2 (${priceStr} per POST)` : 'Free / Open Mode'}`,
    '',
    '## Discovery',
    `- Health: ${cleanBase}/health`,
    `- OpenAPI 3.1: ${cleanBase}/openapi.json`,
    `- x402 Manifest: ${cleanBase}/.well-known/x402`,
    '',
    '## Endpoints',
    ...API_ENDPOINTS_META.map((ep) => `- ${ep.method} ${cleanBase}${ep.path}: ${ep.summary}`),
    '',
  ].join('\n');
}
