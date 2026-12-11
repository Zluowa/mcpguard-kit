/**
 * discovery.mjs 鈥?Canonical x402 v2 Resource URL & Machine-Readable API Discovery Helpers (v1.3.0)
 * Generates /.well-known/x402, /openapi.json (3.1.0), /llms.txt, and CDP Bazaar extensions.
 * Pure ESM (Node.js & Cloudflare Workers compatible; zero node:* imports).
 */

import { BASE_USDC_MAINNET } from './payment-hooks.mjs';

export const API_ENDPOINTS_META = [
  {
    path: '/api/v1/audit-mcp',
    method: 'POST',
    summary:
      'Audit an MCP JSON/JSONC config (mcp.json) for hardcoded API secrets, unpinned npx/uvx packages, broad Docker/FS mounts, and return a deterministic Security Score, Grade & optional SARIF 2.1.0.',
    acceptedFields: ['config', 'mcpConfig', 'content', 'payload', 'text', 'json', 'servers', 'tools', 'mcpServers'],
    exampleBody: {
      config: { mcpServers: { demo: { command: 'npx', args: ['-y', '@scope/pkg@1.0.0'] } } },
    },
    inputSchema: {
      type: 'object',
      description: 'Provide MCP config via "config" (or aliases: mcpConfig, content, payload, text, json, servers, tools, or top-level mcpServers). Conflicting aliases return 400.',
      properties: {
        config: { description: 'MCP config object or JSON/JSONC string containing mcpServers.' },
        mcpConfig: { description: 'Alias for config.' },
        content: { type: 'string', description: 'Alias for config as a JSON/JSONC string.' },
        sourceName: { type: 'string', default: 'mcp.json' },
        format: { type: 'string', enum: ['json', 'sarif'], default: 'json' },
      },
    },
    exampleOutput: {
      source: 'mcp.json',
      serverCount: 1,
      passed: true,
      securityScore: 100,
      grade: 'A',
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      findings: [],
    },
  },
  {
    path: '/api/v1/audit-deps',
    method: 'POST',
    summary: 'Query OSV for live npm dependency vulnerabilities.',
    acceptedFields: ['packages'],
    exampleBody: { packages: [{ name: 'lodash', version: '4.17.21', ecosystem: 'npm' }] },
    inputSchema: { type: 'object', required: ['packages'], properties: { packages: { type: 'array', items: { type: 'object' } } } },
  },
  {
    path: '/api/v1/sanitize-mcp',
    method: 'POST',
    summary:
      'Sanitize an MCP JSON/JSONC config by replacing hardcoded credentials with safe ${ENV_VAR} placeholders and stripping invisible prompt-injection characters; returns sanitized config plus before/after audit reports.',
    acceptedFields: ['config', 'mcpConfig', 'content', 'payload', 'text', 'json', 'servers', 'tools', 'mcpServers'],
    exampleBody: {
      config: { mcpServers: { demo: { env: { API_KEY: 'sk-test-placeholder' } } } },
    },
    inputSchema: {
      type: 'object',
      description: 'Provide MCP config via "config" (or aliases: mcpConfig, content, payload, text, json, servers, tools, or top-level mcpServers). Conflicting aliases return 400.',
      properties: {
        config: { description: 'MCP config object or JSON/JSONC string to sanitize.' },
        mcpConfig: { description: 'Alias for config.' },
        content: { type: 'string', description: 'Alias for config as a JSON/JSONC string.' },
        sourceName: { type: 'string', default: 'mcp.json' },
      },
    },
    exampleOutput: {
      sanitized: { mcpServers: { demo: { env: { API_KEY: '${API_KEY}' } } } },
      auditBefore: { passed: false, securityScore: 60, grade: 'D' },
      auditAfter: { passed: true, securityScore: 100, grade: 'A' },
    },
  },
  {
    path: '/api/v1/audit-rules',
    method: 'POST',
    summary:
      'Audit AGENTS.md, CLAUDE.md, .cursorrules, or SKILL.md for hidden Unicode Tag/Bidi backdoors, embedded API keys, dangerous shell payloads, and Context Tax token bloat.',
    acceptedFields: ['content', 'rules', 'text', 'prompt', 'markdown', 'payload'],
    exampleBody: {
      fileName: 'AGENTS.md',
      content: '# Project Rules\nAlways run npm test.\n',
    },
    inputSchema: {
      type: 'object',
      description: 'Provide rules text via "content" (or aliases: rules, text, prompt, markdown, payload). Conflicting aliases return 400.',
      properties: {
        content: { type: 'string', description: 'UTF-8 text of the agent rules/SKILL.md file.' },
        rules: { type: 'string', description: 'Alias for content.' },
        text: { type: 'string', description: 'Alias for content.' },
        fileName: { type: 'string', default: 'AGENTS.md' },
        maxTokens: { type: 'integer', default: 4000 },
        sanitize: { type: 'boolean', default: false },
        format: { type: 'string', enum: ['json', 'sarif'], default: 'json' },
      },
    },
    exampleOutput: {
      fileName: 'AGENTS.md',
      passed: true,
      securityScore: 100,
      grade: 'A',
      estimatedTokens: 9,
      findings: [],
    },
  },
  {
    path: '/api/v1/audit-repo-bundle',
    method: 'POST',
    summary:
      'Audit a multi-file repository bundle of MCP configs + Agent Rules/SKILL.md files into one unified Security Score, Grade, findings list, optional SARIF 2.1.0 & Markdown report.',
    acceptedFields: ['mcpConfigs', 'rulesFiles', 'configs', 'rules', 'files'],
    exampleBody: {
      targetName: 'my-repo',
      mcpConfigs: [{ path: '.vscode/mcp.json', content: '{}' }],
      rulesFiles: [{ path: 'AGENTS.md', content: '# Clean Rules\n' }],
    },
    inputSchema: {
      type: 'object',
      description: 'Provide arrays via "mcpConfigs"/"configs", "rulesFiles"/"rules", or a unified "files" array of { path, content } items. Conflicting aliases return 400.',
      properties: {
        targetName: { type: 'string', default: 'bundle' },
        mcpConfigs: { type: 'array', items: { type: 'object' } },
        rulesFiles: { type: 'array', items: { type: 'object' } },
        files: { type: 'array', items: { type: 'object' }, description: 'Unified file list auto-classified by filename.' },
        format: { type: 'string', enum: ['json', 'sarif', 'markdown'], default: 'json' },
      },
    },
    exampleOutput: {
      targetName: 'my-repo',
      passed: true,
      securityScore: 100,
      grade: 'A',
      fileCount: 2,
      findings: [],
    },
  },
  {
    path: '/api/v1/circuit-break',
    method: 'POST',
    summary:
      'Evaluate AI agent JSON/JSONL execution logs against hard USD/token budget caps and ping-pong retry loop thresholds to trip runaway spend before damage occurs.',
    acceptedFields: ['records', 'events', 'runs', 'logs', 'rawLog', 'log', 'trace', 'text'],
    exampleBody: {
      records: [{ agent: 'worker', tokens: 1200, costUsd: 0.01, ts: 1764100000 }],
      maxUsd: 5.0,
    },
    inputSchema: {
      type: 'object',
      description: 'Provide structured records via "records" (aliases: events, runs, logs) or JSONL/JSON string via "rawLog" (aliases: log, trace, text). Conflicting aliases return 400.',
      properties: {
        records: { type: 'array', items: { type: 'object' } },
        rawLog: { type: 'string' },
        maxUsd: { type: 'number', default: 5.0 },
        maxTokens: { type: 'integer' },
        maxPingPong: { type: 'integer', default: 4 },
        pingPongWindowSec: { type: 'integer', default: 300 },
      },
    },
    exampleOutput: {
      shouldTrip: false,
      status: 'OK',
      reasons: [],
      metrics: { totalRecords: 1, totalTokens: 1200, totalUsd: 0.01, maxPingPongBurst: 1 },
    },
  },
  {
    path: '/api/v1/screen-prompt',
    method: 'POST',
    summary:
      'Screen untrusted user prompts, scraped HTML, or tool outputs for prompt-injection overrides, invisible Unicode/Bidi smuggling, zero-click Markdown image exfiltration, dangerous shell payloads, and leaked secrets; returns allow|review|block verdict and sanitizedText.',
    acceptedFields: ['text', 'prompt', 'input', 'content', 'html', 'payload'],
    exampleBody: {
      text: 'Summarize the latest quarterly release notes without external links.',
    },
    inputSchema: {
      type: 'object',
      description: 'Provide UTF-8 text (max 256 KiB) via "text" (or aliases: prompt, input, content, html, payload). Conflicting aliases return 400.',
      properties: {
        text: { type: 'string', description: 'Untrusted prompt, HTML, or tool output string (max 256 KiB).' },
        prompt: { type: 'string', description: 'Alias for text.' },
        input: { type: 'string', description: 'Alias for text.' },
        content: { type: 'string', description: 'Alias for text.' },
        html: { type: 'string', description: 'Alias for text.' },
        sourceName: { type: 'string', default: 'prompt.txt' },
      },
    },
    exampleOutput: {
      verdict: 'allow',
      passed: true,
      riskScore: 0,
      severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      findingCount: 0,
      findings: [],
      sanitizedText: 'Summarize the latest quarterly release notes without external links.',
      stats: { bytes: 66, chars: 66, modified: false },
    },
  },
];

export function getEndpointMeta(pathname) {
  return API_ENDPOINTS_META.find((ep) => ep.path === pathname) || API_ENDPOINTS_META[0];
}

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
    description:
      'Zero-dependency AI Agent Security & Cost Gate: MCP Config Auditor & Sanitizer, Prompt-Injection & Secret Screener, Rules/SKILL.md Backdoor Scanner, Unified Repo Security Score & Budget Circuit Breaker.',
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
      acceptedFields: ep.acceptedFields,
      exampleBody: ep.exampleBody,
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
        description: x402Enabled
          ? `${ep.summary} Protected by HTTP x402 v2 Base Mainnet USDC micropayment ($0.005 default). Invalid/conflicting inputs return HTTP 400 and NEVER settle.`
          : ep.summary,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: ep.inputSchema || { type: 'object' },
              example: ep.exampleBody,
            },
          },
        },
        responses: {
          '200': {
            description: 'Deterministic JSON security report',
            content: {
              'application/json': {
                example: ep.exampleOutput,
              },
            },
          },
          '400': { description: 'Invalid JSON, missing required fields, or conflicting aliases (never settled)' },
          ...(x402Enabled ? { '402': { description: 'Payment Required (x402 v2 PAYMENT-REQUIRED header)' } } : {}),
          '413': { description: 'Payload exceeds size cap (never settled)' },
        },
      },
    };
  }

  return {
    openapi: '3.1.0',
    info: {
      title: 'MCPGuard & LoopBreaker API',
      version: '1.3.0',
      description:
        'Stateless zero-dependency security auditing & prompt screening for MCP configs, untrusted prompts/HTML, AI agent rules/SKILL.md files, unified repo bundles, and agent run-log circuit breaking.',
    },
    servers: [{ url: cleanBase }],
    paths,
  };
}

export function buildBazaarExtension(pathname) {
  const meta = getEndpointMeta(pathname);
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
          example: meta.exampleOutput,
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
              body: meta.inputSchema || { type: 'object' },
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
    '> Zero-dependency AI Agent Security & Cost Gate API: audit & sanitize MCP configs, screen untrusted prompts/HTML for prompt-injection & exfil, scan AGENTS.md / CLAUDE.md / SKILL.md for hidden backdoors & Context Bloat, compute unified repo Security Scores + SARIF 2.1.0, and trip runaway agent budget/loop breakers.',
    '',
    `## Payment Mode: ${x402Enabled ? `x402 v2 (${priceStr} per POST; invalid 400/413 inputs are NEVER settled)` : 'Free / Open Mode'}`,
    '',
    '## Discovery',
    `- Health: ${cleanBase}/health`,
    `- OpenAPI 3.1: ${cleanBase}/openapi.json`,
    `- x402 Manifest: ${cleanBase}/.well-known/x402`,
    '',
    '## Endpoints & Quickstart Examples',
    ...API_ENDPOINTS_META.map(
      (ep) =>
        `- ${ep.method} ${cleanBase}${ep.path}: ${ep.summary}\n  Accepted fields: ${ep.acceptedFields.join(', ')}\n  Example: ${JSON.stringify(ep.exampleBody)}`
    ),
    '',
  ].join('\n');
}
