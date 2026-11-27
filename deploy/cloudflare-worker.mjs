/**
 * cloudflare-worker.mjs — Zero-dependency Cloudflare Workers Edge Entry (v1.1.1, Free Tier: 100k req/day)
 * Exposes MCPGuard's MCP Secret Auditor, Sanitizer, and Circuit Breaker as a stateless Edge API
 * with optional HTTP x402 (v2 Base USDC) monetization (/verify + /settle).
 *
 * Security & honesty guarantees:
 *  - Explicit route whitelist checked BEFORE x402 auth/settlement (V11-02)
 *  - Hard 1 MiB request body limit checked BEFORE JSON parse or settlement (V11-02)
 *  - Full x402 v2 /verify + /settle flow with PAYMENT-RESPONSE receipt header (V11-01)
 *
 * Environment bindings (set via `wrangler secret put` or wrangler.toml [vars]):
 *   X402_PAY_TO          - Optional Base mainnet 0x address; leave unset for free public mode
 *   X402_AMOUNT_USDC     - Atomic USDC amount (6 decimals, default "100000" = $0.10)
 *   X402_FACILITATOR_URL - Required when X402_PAY_TO is set (e.g. https://x402.org/facilitator)
 */

import { auditMcpConfig, sanitizeMcpConfig, toSarifReport } from '../src/scanner.mjs';
import { auditRulesText, sanitizeRulesText, rulesReportToSarif } from '../src/rules-auditor.mjs';
import { auditRepoBundle, repoReportToSarif, repoReportToMarkdown } from '../src/repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog } from '../src/breaker.mjs';
import {
  buildX402PaymentRequired,
  parseX402PaymentSignature,
  verifyX402WithFacilitator,
  settleX402WithFacilitator,
} from '../src/payment-hooks.mjs';
import {
  resolveCanonicalBaseUrl,
  resolveCanonicalResourceUrl,
  buildX402DiscoveryManifest,
  buildOpenApiSpec,
  buildLlmsTxt,
} from '../src/discovery.mjs';

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const SUPPORTED_POST_ROUTES = new Set([
  '/api/v1/audit-mcp',
  '/api/v1/sanitize-mcp',
  '/api/v1/audit-rules',
  '/api/v1/audit-repo-bundle',
  '/api/v1/circuit-break',
]);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, PAYMENT-SIGNATURE, X-PAYMENT',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readBoundedJson(request) {
  const clHeader = request.headers.get('content-length');
  if (clHeader !== null && Number(clHeader) > MAX_BODY_BYTES) {
    throw Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 });
  }
  const rawText = await request.text();
  const byteLength = new TextEncoder().encode(rawText).byteLength;
  if (byteLength > MAX_BODY_BYTES) {
    throw Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 });
  }
  const trimmed = rawText.trim();
  if (!trimmed) return {};
  try {
    return JSON.parse(trimmed);
  } catch (err) {
    throw Object.assign(new Error(`Invalid JSON body: ${err.message}`), { statusCode: 400 });
  }
}

async function verifyX402(request, pathname, env) {
  const payTo = env?.X402_PAY_TO;
  if (!payTo) return { ok: true, challenge: null, paymentPayload: null };

  const resourceUrl = resolveCanonicalResourceUrl(pathname, {
    requestUrl: request.url,
    publicBaseUrl: env?.PUBLIC_BASE_URL,
  });

  const challenge = buildX402PaymentRequired({
    recipientAddress: payTo,
    amountUsdcAtomic: env?.X402_AMOUNT_USDC || '100000',
    network: env?.X402_NETWORK || 'eip155:8453',
    resource: resourceUrl,
    description: `MCPGuard Edge API ${pathname}`,
  });

  const sigHeader = request.headers.get('payment-signature') || request.headers.get('x-payment');
  if (!sigHeader) {
    return {
      ok: false,
      response: jsonResponse(
        { error: 'Payment Required', protocol: 'x402-v2', paymentRequired: challenge.payload },
        402,
        { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] }
      ),
    };
  }

  const parsed = parseX402PaymentSignature(sigHeader);
  if (!parsed.ok) {
    return {
      ok: false,
      response: jsonResponse(
        { error: 'Invalid x402 payment header', reason: parsed.reason },
        402,
        { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] }
      ),
    };
  }

  const verifyRes = await verifyX402WithFacilitator({
    facilitatorUrl: env?.X402_FACILITATOR_URL,
    paymentPayload: parsed.paymentPayload,
    paymentRequirements: challenge.payload.accepts[0],
  });

  if (!verifyRes.verified) {
    return {
      ok: false,
      response: jsonResponse(
        { error: 'x402 verification failed', reason: verifyRes.reason },
        verifyRes.statusCode || 402,
        verifyRes.statusCode === 402 ? { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] } : {}
      ),
    };
  }

  return { ok: true, challenge, paymentPayload: parsed.paymentPayload };
}

export default {
  async fetch(request, env = {}) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;
    const baseUrl = resolveCanonicalBaseUrl({
      requestUrl: request.url,
      publicBaseUrl: env?.PUBLIC_BASE_URL,
    });

    if (request.method === 'GET' && pathname === '/health') {
      return jsonResponse({
        status: 'ok',
        runtime: 'cloudflare-workers',
        service: 'mcpguard-loopbreaker',
        version: '1.3.0',
        x402Enabled: Boolean(env?.X402_PAY_TO),
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/x402') {
      return jsonResponse(
        buildX402DiscoveryManifest({
          baseUrl,
          payTo: env?.X402_PAY_TO || null,
          amountUsdcAtomic: env?.X402_AMOUNT_USDC || '100000',
          network: env?.X402_NETWORK || 'eip155:8453',
        })
      );
    }

    if (request.method === 'GET' && pathname === '/openapi.json') {
      return jsonResponse(buildOpenApiSpec({ baseUrl, x402Enabled: Boolean(env?.X402_PAY_TO) }));
    }

    if (request.method === 'GET' && pathname === '/llms.txt') {
      return new Response(
        buildLlmsTxt({
          baseUrl,
          x402Enabled: Boolean(env?.X402_PAY_TO),
          amountUsdcAtomic: env?.X402_AMOUNT_USDC || '100000',
        }),
        {
          status: 200,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            ...CORS_HEADERS,
          },
        }
      );
    }

    if (request.method === 'GET' && pathname === '/') {
      return jsonResponse({
        service: 'mcpguard-loopbreaker',
        version: '1.3.0',
        x402Enabled: Boolean(env?.X402_PAY_TO),
        endpoints: [
          'GET /health',
          'GET /.well-known/x402',
          'GET /openapi.json',
          'GET /llms.txt',
          'POST /api/v1/audit-mcp',
          'POST /api/v1/sanitize-mcp',
          'POST /api/v1/audit-rules',
          'POST /api/v1/audit-repo-bundle',
          'POST /api/v1/circuit-break',
        ],
      });
    }

    // V11-02: Only known routes enter x402 verification/settlement
    if (request.method === 'POST' && SUPPORTED_POST_ROUTES.has(pathname)) {
      const gate = await verifyX402(request, pathname, env);
      if (!gate.ok) return gate.response;

      let body;
      try {
        body = await readBoundedJson(request);
      } catch (err) {
        return jsonResponse({ error: err.message }, err.statusCode || 400);
      }

      let responseData;
      try {
        if (pathname === '/api/v1/audit-mcp') {
          const cfg = body.config ?? body;
          const report = auditMcpConfig(cfg, body.sourceName || 'mcp.json');
          responseData = body.format === 'sarif' ? { report, sarif: toSarifReport(report) } : report;
        } else if (pathname === '/api/v1/sanitize-mcp') {
          const cfg = body.config ?? body;
          const auditBefore = auditMcpConfig(cfg, body.sourceName || 'mcp.json');
          const sanitized = sanitizeMcpConfig(cfg);
          const auditAfter = auditMcpConfig(sanitized, 'sanitized-mcp.json');
          responseData = { sanitized, auditBefore, auditAfter };
        } else if (pathname === '/api/v1/audit-rules') {
          if (typeof body.content !== 'string') {
            return jsonResponse({ error: 'Provide "content" (UTF-8 string of rules file).' }, 400);
          }
          const report = auditRulesText(body.content, body.fileName || 'AGENTS.md', {
            maxTokens: body.maxTokens !== undefined ? Number(body.maxTokens) : 4000,
          });
          responseData = {
            ...report,
            ...(body.sanitize ? { sanitizedContent: sanitizeRulesText(body.content) } : {}),
            ...(body.format === 'sarif' ? { sarif: rulesReportToSarif(report) } : {}),
          };
        } else if (pathname === '/api/v1/audit-repo-bundle') {
          if (!Array.isArray(body.mcpConfigs) && !Array.isArray(body.rulesFiles)) {
            return jsonResponse({ error: 'Provide at least one array: "mcpConfigs" and/or "rulesFiles".' }, 400);
          }
          const report = auditRepoBundle({
            mcpConfigs: Array.isArray(body.mcpConfigs) ? body.mcpConfigs : [],
            rulesFiles: Array.isArray(body.rulesFiles) ? body.rulesFiles : [],
            targetName: body.targetName || 'bundle',
            maxTokens: body.maxTokens !== undefined ? Number(body.maxTokens) : 4000,
          });
          responseData = {
            ...report,
            ...(body.format === 'sarif' || body.sarif ? { sarif: repoReportToSarif(report) } : {}),
            ...(body.format === 'markdown' || body.markdown ? { markdown: repoReportToMarkdown(report) } : {}),
          };
        } else if (pathname === '/api/v1/circuit-break') {
          const records = Array.isArray(body.records)
            ? body.records
            : typeof body.rawLog === 'string'
              ? parseRunLog(body.rawLog)
              : null;
          if (!records) {
            return jsonResponse({ error: 'Provide either "records" (array) or "rawLog" (JSONL/JSON string).' }, 400);
          }
          responseData = evaluateCircuitBreaker(records, {
            maxUsd: body.maxUsd !== undefined ? Number(body.maxUsd) : 5.0,
            maxTokens: body.maxTokens !== undefined ? Number(body.maxTokens) : Infinity,
            maxPingPong: body.maxPingPong !== undefined ? Number(body.maxPingPong) : 4,
            pingPongWindowSec: body.pingPongWindowSec !== undefined ? Number(body.pingPongWindowSec) : 300,
          });
        }
      } catch (err) {
        return jsonResponse({ error: err.message }, 400);
      }

      // V11-01: Settle payment on-chain via facilitator /settle before returning paid result
      if (env?.X402_PAY_TO) {
        const settleRes = await settleX402WithFacilitator({
          facilitatorUrl: env?.X402_FACILITATOR_URL,
          paymentPayload: gate.paymentPayload,
          paymentRequirements: gate.challenge.payload.accepts[0],
        });
        if (!settleRes.settled) {
          return jsonResponse(
            { error: 'x402 settlement failed', reason: settleRes.reason },
            settleRes.statusCode || 402,
            settleRes.statusCode === 402 ? { 'PAYMENT-REQUIRED': gate.challenge.headers['PAYMENT-REQUIRED'] } : {}
          );
        }
        return jsonResponse(responseData, 200, { 'PAYMENT-RESPONSE': settleRes.paymentResponseHeader });
      }

      return jsonResponse(responseData);
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  },
};
