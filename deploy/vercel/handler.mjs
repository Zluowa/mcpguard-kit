/**
 * deploy/vercel/handler.mjs 鈥?Zero-Dependency Vercel Serverless x402 v2 Base USDC API Handler (v1.3.0)
 *
 * Designed for instant listing & automated settlement verification on PayAPI Market (payapi.market/mcp)
 * and Loomal.ai (Base eip155:8453 USDC, default $0.005/call = "5000" atomic units).
 *
 * Security & honesty guarantees:
 *  - Route whitelist checked BEFORE x402 verification/settlement (V11-02: unknown paths -> 404)
 *  - Hard 1 MiB body size cap checked BEFORE JSON parsing or settlement (V11-02 -> 413)
 *  - Computes deterministic audit result BEFORE facilitator /settle (bad input 400 NEVER settles)
 *  - Full x402 v2 /verify + /settle with PAYMENT-RESPONSE receipt header (V11-01 replay protection)
 *  - Fails closed (HTTP 503) if X402_PAY_TO is set without X402_FACILITATOR_URL
 *  - HTTP 402 response exposes BOTH Base64 `PAYMENT-REQUIRED` header AND top-level x402Version/accepts/resource
 *    + nested `paymentRequired` for maximum compatibility across x402 v2 verifiers (PayAPI, Loomal, coinbase/x402).
 */

import { auditMcpConfig, parseJsonc, sanitizeMcpConfig, toSarifReport } from '../../src/scanner.mjs';
import { auditRulesText, sanitizeRulesText, rulesReportToSarif } from '../../src/rules-auditor.mjs';
import { auditRepoBundle, repoReportToMarkdown, repoReportToSarif } from '../../src/repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog } from '../../src/breaker.mjs';
import { screenPromptText } from '../../src/prompt-screener.mjs';
import { auditDependencies } from '../../src/deps-auditor.mjs';
import { handleJsonRpcMessage } from '../../src/mcp-server.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {
  buildX402PaymentRequired,
  parseX402PaymentSignature,
  verifyX402WithFacilitator,
  settleX402WithFacilitator,
} from '../../src/payment-hooks.mjs';
import {
  API_ENDPOINTS_META,
  getEndpointMeta,
  resolveCanonicalBaseUrl,
  resolveCanonicalResourceUrl,
  buildX402DiscoveryManifest,
  buildOpenApiSpec,
  buildLlmsTxt,
  buildBazaarExtension,
} from '../../src/discovery.mjs';

export const VERCEL_SERVICE_VERSION = '1.3.0';
export const DEFAULT_X402_AMOUNT_USDC = '5000'; // $0.005 USDC (6 decimals), aligned with PayAPI & CDP Bazaar median
export const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
export const MAX_BUNDLE_FILES = 100;
const LANDING_HTML = fs.existsSync(path.resolve(process.cwd(), 'web/index.html'))
  ? fs.readFileSync(path.resolve(process.cwd(), 'web/index.html'), 'utf8')
  : '<!doctype html><title>MCPGuard</title><h1>MCPGuard</h1>';

export const SUPPORTED_POST_ROUTES = new Set([
  '/api/v1/audit-deps',
  '/api/v1/audit-mcp',
  '/api/v1/sanitize-mcp',
  '/api/v1/audit-rules',
  '/api/v1/audit-repo-bundle',
  '/api/v1/circuit-break',
  '/api/v1/screen-prompt',
]);

function canonicalCompareValue(val) {
  if (val === null || val === undefined) return String(val);
  if (typeof val === 'string') return val.trim();
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

/**
 * Resolves a single input value across accepted aliases.
 * Per Lilith's conversion & safety rule: if multiple aliases are present with conflicting values,
 * throws HTTP 400 rather than silently guessing.
 */
function resolveInputAliases(body, aliases, pathname) {
  const present = [];
  for (const key of aliases) {
    if (body[key] !== undefined && body[key] !== null) {
      present.push({ key, value: body[key], norm: canonicalCompareValue(body[key]) });
    }
  }
  if (present.length === 0) return { found: false, value: undefined, key: null };
  const firstNorm = present[0].norm;
  const conflicting = present.filter((entry) => entry.norm !== firstNorm);
  if (conflicting.length > 0) {
    const meta = getEndpointMeta(pathname);
    throw Object.assign(
      new Error(
        `Conflicting input aliases provided (${present.map((p) => p.key).join(', ')}). Supply only one canonical field.`
      ),
      { statusCode: 400, acceptedFields: meta.acceptedFields, exampleBody: meta.exampleBody }
    );
  }
  return { found: true, value: present[0].value, key: present[0].key };
}

function sendBadInput(res, pathname, message, statusCode = 400) {
  const meta = getEndpointMeta(pathname);
  sendJson(res, statusCode, {
    error: message,
    acceptedFields: meta.acceptedFields,
    exampleBody: meta.exampleBody,
    settled: false,
  });
}

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, PAYMENT-SIGNATURE, X-PAYMENT',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
};

function getHeader(req, name) {
  const target = name.toLowerCase();
  const headers = req?.headers || {};
  if (typeof headers.get === 'function') {
    return headers.get(target);
  }
  const val = headers[target] ?? headers[name];
  return Array.isArray(val) ? val[0] : val;
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    ...CORS_HEADERS,
    ...extraHeaders,
  });
  res.end(payload);
}

function sendText(res, statusCode, text, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/plain; charset=utf-8',
    ...CORS_HEADERS,
    ...extraHeaders,
  });
  res.end(text);
}

function parseFiniteNumber(val, defaultVal, { name, min = -Infinity, max = Infinity, integer = false } = {}) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const num = Number(val);
  if (!Number.isFinite(num)) {
    throw Object.assign(new Error(`Parameter "${name}" must be a finite number.`), { statusCode: 400 });
  }
  if (integer && !Number.isInteger(num)) {
    throw Object.assign(new Error(`Parameter "${name}" must be an integer.`), { statusCode: 400 });
  }
  if (num < min || num > max) {
    throw Object.assign(new Error(`Parameter "${name}" must be between ${min} and ${max}.`), { statusCode: 400 });
  }
  return num;
}

async function readBoundedJsonBody(req) {
  const contentLength = Number(getHeader(req, 'content-length'));
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    throw Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 });
  }

  // Vercel Node.js Runtime pre-consumes the IncomingMessage stream (readableEnded/complete=true)
  // while keeping req.on as a function. Detect pre-parsed body first to avoid waiting forever on "end" (504).
  if (
    req.body !== undefined &&
    (req.readableEnded === true || req.complete === true || typeof req.on !== 'function')
  ) {
    if (Buffer.isBuffer(req.body)) {
      if (req.body.length > MAX_BODY_BYTES) {
        throw Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 });
      }
      const trimmed = req.body.toString('utf8').trim();
      try {
        return trimmed ? JSON.parse(trimmed) : {};
      } catch (err) {
        throw Object.assign(new Error(`Invalid JSON body: ${err.message}`), { statusCode: 400 });
      }
    }
    const serialized = typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {});
    if (Buffer.byteLength(serialized, 'utf8') > MAX_BODY_BYTES) {
      throw Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 });
    }
    if (typeof req.body === 'string') {
      const trimmed = req.body.trim();
      try {
        return trimmed ? JSON.parse(trimmed) : {};
      } catch (err) {
        throw Object.assign(new Error(`Invalid JSON body: ${err.message}`), { statusCode: 400 });
      }
    }
    return req.body || {};
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buf.length;
      if (size > MAX_BODY_BYTES) {
        settled = true;
        reject(Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 }));
        if (typeof req.destroy === 'function') req.destroy();
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) {
          // Fallback if Vercel pre-populated req.body after consuming stream
          if (req.body && typeof req.body === 'object') {
            const bytes = Buffer.byteLength(JSON.stringify(req.body), 'utf8');
            if (bytes > MAX_BODY_BYTES) {
              reject(Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 }));
              return;
            }
            resolve(req.body);
            return;
          }
          resolve({});
          return;
        }
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(Object.assign(new Error(`Invalid JSON body: ${err.message}`), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function buildPayApiCompatible402Body(challengePayload, errorMsg = 'Payment Required', reason = undefined) {
  return {
    error: errorMsg,
    ...(reason ? { reason } : {}),
    protocol: 'x402-v2',
    ...challengePayload,
    paymentRequired: challengePayload,
  };
}

export function createVercelHandler(env = process.env, { fetchImpl = globalThis.fetch } = {}) {
  const payTo = env?.X402_PAY_TO ? String(env.X402_PAY_TO).trim() : '';
  const amountUsdc = String(env?.X402_AMOUNT_USDC || DEFAULT_X402_AMOUNT_USDC).trim();
  const network = String(env?.X402_NETWORK || 'eip155:8453').trim();
  const facilitatorUrl = env?.X402_FACILITATOR_URL ? String(env.X402_FACILITATOR_URL).trim() : '';
  const publicBaseUrl = env?.PUBLIC_BASE_URL ? String(env.PUBLIC_BASE_URL).trim() : undefined;

  if (payTo && !/^0x[a-fA-F0-9]{40}$/.test(payTo)) {
    throw new Error('Invalid X402_PAY_TO EVM address (must be 0x + 40 hex chars).');
  }

  return async function vercelHandler(req, res) {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    const hostHeader = getHeader(req, 'x-forwarded-host') || getHeader(req, 'host') || '127.0.0.1';
    const forwardedProto = getHeader(req, 'x-forwarded-proto') || (env?.VERCEL ? 'https' : 'http');
    const parsedUrl = new URL(req.url || '/', `${forwardedProto}://${hostHeader}`);
    const pathname = parsedUrl.pathname;
    const routeAmountUsdc = pathname === '/api/v1/audit-deps' ? '50000' : amountUsdc;

    if (pathname === '/mcp') {
      if (req.method !== 'POST') {
        sendJson(res, 405, { error: 'Method Not Allowed', method: 'POST', allowedMethod: 'POST' }, { Allow: 'POST' });
        return;
      }
      try {
        const message = await readBoundedJsonBody(req);
        const response = await handleJsonRpcMessage(message);
        if (response === null) { res.writeHead(202, { ...CORS_HEADERS }); res.end(); return; }
        sendJson(res, 200, response);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    const baseUrl = resolveCanonicalBaseUrl({
      hostHeader,
      forwardedProto,
      publicBaseUrl,
    });

    // A2A discovery card. Keep this generated from the handler so the published
    // metadata cannot drift from the deployed service version or route names.
    if (req.method === 'GET' && pathname === '/.well-known/agent') {
      sendJson(res, 200, {
        name: 'MCPGuard',
        description: 'Security auditing and runtime guard tools for MCP configurations, rules, repositories, prompts, and run logs.',
        version: VERCEL_SERVICE_VERSION,
        url: baseUrl,
        protocolVersion: '1.0',
        capabilities: { streaming: false, pushNotifications: false },
        tools: [
          { name: 'audit-mcp', method: 'POST', path: '/api/v1/audit-mcp' },
          { name: 'sanitize-mcp', method: 'POST', path: '/api/v1/sanitize-mcp' },
          { name: 'audit-rules', method: 'POST', path: '/api/v1/audit-rules' },
          { name: 'audit-repo-bundle', method: 'POST', path: '/api/v1/audit-repo-bundle' },
          { name: 'circuit-break', method: 'POST', path: '/api/v1/circuit-break' },
        ],
      });
      return;
    }

    if (req.method === 'GET' && (pathname === '/.well-known/agent-card.json' || pathname === '/.well-known/agent.json' || pathname === '/.well-known/mcp.json')) {
      sendJson(res, 200, {
        name: 'MCPGuard',
        description: 'Security auditing and runtime guard tools for MCP configurations, rules, repositories, prompts, and run logs.',
        version: VERCEL_SERVICE_VERSION,
        url: baseUrl,
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        tools: API_ENDPOINTS_META.map((ep) => ({ name: ep.path.split('/').pop(), method: ep.method, path: ep.path, description: ep.summary })),
      });
      return;
    }

    if (req.method === 'GET' && (pathname === '/health' || pathname === '/api/health')) {
      sendJson(res, 200, {
        status: 'ok',
        runtime: 'vercel-serverless',
        service: 'mcpguard-loopbreaker',
        version: VERCEL_SERVICE_VERSION,
        x402Enabled: Boolean(payTo),
        x402Network: network,
        x402AmountUsdcAtomic: amountUsdc,
        x402PriceUsd: Number((Number(amountUsdc) / 1_000_000).toFixed(6)),
      });
      return;
    }

    if (req.method === 'GET' && (pathname === '/.well-known/x402' || pathname === '/api/well-known-x402')) {
      sendJson(
        res,
        200,
        buildX402DiscoveryManifest({
          baseUrl,
          payTo: payTo || null,
          amountUsdcAtomic: routeAmountUsdc,
          network,
        })
      );
      return;
    }

    if (req.method === 'GET' && (pathname === '/openapi.json' || pathname === '/api/openapi')) {
      sendJson(res, 200, buildOpenApiSpec({ baseUrl, x402Enabled: Boolean(payTo) }));
      return;
    }

    if (req.method === 'GET' && (pathname === '/llms.txt' || pathname === '/api/llms')) {
      sendText(
        res,
        200,
        buildLlmsTxt({
          baseUrl,
          x402Enabled: Boolean(payTo),
          amountUsdcAtomic: routeAmountUsdc,
        })
      );
      return;
    }

    if (req.method === 'GET' && pathname === '/robots.txt') {
      sendText(res, 200, 'User-agent: *\nAllow: /\nSitemap: ' + baseUrl + '/sitemap.xml\n');
      return;
    }
    if (req.method === 'GET' && pathname === '/sitemap.xml') {
      sendText(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${baseUrl}/</loc></url><url><loc>${baseUrl}/llms.txt</loc></url><url><loc>${baseUrl}/openapi.json</loc></url></urlset>`, { 'Content-Type': 'application/xml; charset=utf-8' });
      return;
    }

    if (req.method === 'GET' && pathname === '/.well-known/402index-verify.txt') {
      const verifyHash = String(
        env?.INDEX402_VERIFY_HASH ||
          (hostHeader.toLowerCase().includes('mcpguard-x402-api.vercel.app')
            ? 'daab775a32a14abc8133181021b6ac530d75e72b43316023255b29262052a5dd'
            : '')
      ).trim();
      if (verifyHash) {
        sendText(res, 200, verifyHash);
        return;
      }
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    if (req.method === 'GET' && pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...CORS_HEADERS });
      res.end(LANDING_HTML);
      return;
      /* sendJson(res, 200, {
        service: 'mcpguard-loopbreaker',
        runtime: 'vercel-serverless',
        version: VERCEL_SERVICE_VERSION,
        x402Enabled: Boolean(payTo),
        network,
        priceUsd: Number((Number(amountUsdc) / 1_000_000).toFixed(6)),
        discovery: {
          health: `${baseUrl}/api/health`,
          x402: `${baseUrl}/.well-known/x402`,
          openapi: `${baseUrl}/openapi.json`,
          llmsTxt: `${baseUrl}/llms.txt`,
        },
        endpoints: [
          'GET /health',
          'GET /api/health',
          'GET /.well-known/x402',
          'GET /openapi.json',
          'GET /llms.txt',
          ...API_ENDPOINTS_META.map((ep) => `${ep.method} ${ep.path}`),
        ],
        routes: API_ENDPOINTS_META.map((ep) => ({
          method: ep.method,
          path: ep.path,
          description: ep.summary,
          acceptedFields: ep.acceptedFields,
          exampleBody: ep.exampleBody,
        })),
      }); */
      return;
    }

    // Aegis / x402 directory compatibility: allow GET/HEAD probing on paid POST routes without ever settling
    if ((req.method === 'GET' || req.method === 'HEAD') && SUPPORTED_POST_ROUTES.has(pathname)) {
      const sigHeader = getHeader(req, 'payment-signature') || getHeader(req, 'x-payment');
      if (sigHeader || !payTo) {
        const headers = { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, Allow: 'POST' };
        if (req.method === 'HEAD') {
          res.writeHead(405, headers);
          res.end();
          return;
        }
        sendJson(
          res,
          405,
          {
            error: 'Method Not Allowed',
            reason: sigHeader
              ? 'Paid execution requires POST with a JSON body. Payment signature was NOT verified or settled.'
              : 'Use POST with a JSON body to invoke this endpoint.',
            method: 'POST',
            allowedMethod: 'POST',
          },
          { Allow: 'POST' }
        );
        return;
      }

      const resourceUrl = resolveCanonicalResourceUrl(pathname, {
        hostHeader,
        forwardedProto,
        publicBaseUrl,
      });
      const bazaarExt = buildBazaarExtension(pathname);
      const endpointMeta = getEndpointMeta(pathname);
      const challenge = buildX402PaymentRequired({
        recipientAddress: payTo,
        amountUsdcAtomic: routeAmountUsdc,
        network,
        resource: resourceUrl,
        description: endpointMeta.summary,
        extensions: bazaarExt,
      });
      const extraHeaders = {
        'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'],
        Allow: 'POST',
      };
      if (req.method === 'HEAD') {
        res.writeHead(402, { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extraHeaders });
        res.end();
        return;
      }
      sendJson(
        res,
        402,
        {
          ...buildPayApiCompatible402Body(challenge.payload, 'Payment Required'),
          method: 'POST',
          allowedMethod: 'POST',
          exampleBody: bazaarExt?.bazaar?.info?.input?.body ?? {},
        },
        extraHeaders
      );
      return;
    }

    // Route whitelist check BEFORE x402 challenge/verify/settle
    if (req.method === 'POST' && SUPPORTED_POST_ROUTES.has(pathname)) {
      let gate = { allowed: true, challenge: null, paymentPayload: null };

      if (payTo) {
        const resourceUrl = resolveCanonicalResourceUrl(pathname, {
          hostHeader,
          forwardedProto,
          publicBaseUrl,
        });
        const endpointMeta = getEndpointMeta(pathname);
        const challenge = buildX402PaymentRequired({
          recipientAddress: payTo,
          amountUsdcAtomic: routeAmountUsdc,
          network,
          resource: resourceUrl,
          description: endpointMeta.summary,
          extensions: buildBazaarExtension(pathname),
        });

        const sigHeader = getHeader(req, 'payment-signature') || getHeader(req, 'x-payment');
        if (!sigHeader) {
          sendJson(
            res,
            402,
            buildPayApiCompatible402Body(challenge.payload, 'Payment Required'),
            { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] }
          );
          return;
        }

        const parsed = parseX402PaymentSignature(sigHeader);
        if (!parsed.ok) {
          sendJson(
            res,
            402,
            buildPayApiCompatible402Body(challenge.payload, 'Invalid x402 payment header', parsed.reason),
            { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] }
          );
          return;
        }

        const verifyRes = await verifyX402WithFacilitator({
          facilitatorUrl,
          paymentPayload: parsed.paymentPayload,
          paymentRequirements: challenge.payload.accepts[0],
          fetchImpl,
        });

        if (!verifyRes.verified) {
          const status = verifyRes.statusCode || 402;
          sendJson(
            res,
            status,
            status === 402
              ? buildPayApiCompatible402Body(challenge.payload, 'x402 verification failed', verifyRes.reason)
              : { error: 'x402 verification failed', reason: verifyRes.reason },
            status === 402 ? { 'PAYMENT-REQUIRED': challenge.headers['PAYMENT-REQUIRED'] } : {}
          );
          return;
        }

        gate = { allowed: true, challenge, paymentPayload: parsed.paymentPayload, payer: verifyRes.payer };
      }

      let body;
      try {
        body = await readBoundedJsonBody(req);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
        return;
      }

      let responseData;
      try {
        if (pathname === '/api/v1/audit-deps') {
          const packages = Array.isArray(body.packages) ? body.packages : body.dependencies;
          if (!Array.isArray(packages) || packages.length === 0) {
            sendBadInput(res, pathname, 'Provide a non-empty packages array (or alias dependencies).');
            return;
          }
          responseData = await auditDependencies(packages, { fetchImpl });
        } else if (pathname === '/api/v1/audit-mcp' || pathname === '/api/v1/sanitize-mcp') {
          const resolved = resolveInputAliases(
            body,
            ['config', 'mcpConfig', 'content', 'payload', 'text', 'json'],
            pathname
          );
          let rawCfg;
          if (resolved.found) {
            rawCfg = resolved.value;
          } else if (body.mcpServers !== undefined || body.servers !== undefined || body.tools !== undefined) {
            rawCfg = body.mcpServers ? body : { mcpServers: body.servers ?? body.tools };
          } else {
            rawCfg = body;
          }
          const cfg = typeof rawCfg === 'string' ? parseJsonc(rawCfg) : rawCfg;
          if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
            sendBadInput(res, pathname, 'Provide a valid MCP JSON/JSONC object in "config" (or alias: mcpConfig, content, payload, text, json) or request body.');
            return;
          }
          if (pathname === '/api/v1/audit-mcp') {
            const report = auditMcpConfig(cfg, body.sourceName || 'mcp.json');
            responseData = body.format === 'sarif' ? { report, sarif: toSarifReport(report) } : report;
          } else {
            const auditBefore = auditMcpConfig(cfg, body.sourceName || 'mcp.json');
            const sanitized = sanitizeMcpConfig(cfg);
            const auditAfter = auditMcpConfig(sanitized, 'sanitized-mcp.json');
            responseData = { sanitized, auditBefore, auditAfter };
          }
        } else if (pathname === '/api/v1/audit-rules') {
          const resolved = resolveInputAliases(
            body,
            ['content', 'rules', 'text', 'prompt', 'markdown', 'payload'],
            pathname
          );
          if (!resolved.found || typeof resolved.value !== 'string') {
            sendBadInput(res, pathname, 'Provide a UTF-8 rules string in "content" (or alias: rules, text, prompt, markdown, payload).');
            return;
          }
          const maxTokens = parseFiniteNumber(body.maxTokens, 4000, {
            name: 'maxTokens',
            min: 1,
            max: 100_000_000,
            integer: true,
          });
          const report = auditRulesText(resolved.value, body.fileName || 'AGENTS.md', {
            maxTokens,
          });
          responseData = {
            ...report,
            ...(body.sanitize ? { sanitizedContent: sanitizeRulesText(resolved.value) } : {}),
            ...(body.format === 'sarif' ? { sarif: rulesReportToSarif(report) } : {}),
          };
        } else if (pathname === '/api/v1/audit-repo-bundle') {
          const mcpAlias = resolveInputAliases(body, ['mcpConfigs', 'configs'], pathname);
          const rulesAlias = resolveInputAliases(body, ['rulesFiles', 'rules'], pathname);
          let mcpConfigs = mcpAlias.found && Array.isArray(mcpAlias.value) ? [...mcpAlias.value] : [];
          let rulesFiles = rulesAlias.found && Array.isArray(rulesAlias.value) ? [...rulesAlias.value] : [];
          if (Array.isArray(body.files)) {
            if (mcpAlias.found || rulesAlias.found) {
              sendBadInput(res, pathname, 'Conflicting bundle inputs: provide either "files" OR "mcpConfigs"/"rulesFiles", not both.');
              return;
            }
            for (const f of body.files) {
              const p = String(f?.path || f?.name || '').toLowerCase();
              if (p.endsWith('.json') || p.endsWith('.jsonc')) mcpConfigs.push(f);
              else rulesFiles.push(f);
            }
          }
          const totalFiles = mcpConfigs.length + rulesFiles.length;
          if (totalFiles === 0) {
            sendBadInput(res, pathname, 'Provide at least 1 file across "mcpConfigs"/"configs", "rulesFiles"/"rules", or "files".');
            return;
          }
          if (totalFiles > MAX_BUNDLE_FILES) {
            sendBadInput(res, pathname, `Bundle exceeds maximum file limit (${totalFiles} > ${MAX_BUNDLE_FILES} files).`, 413);
            return;
          }
          const maxTokens = parseFiniteNumber(body.maxTokens, 4000, {
            name: 'maxTokens',
            min: 1,
            max: 100_000_000,
            integer: true,
          });
          const report = auditRepoBundle({
            mcpConfigs,
            rulesFiles,
            targetName: body.targetName || 'bundle',
            maxTokens,
          });
          responseData = {
            ...report,
            ...(body.format === 'sarif' || body.sarif ? { sarif: repoReportToSarif(report) } : {}),
            ...(body.format === 'markdown' || body.markdown ? { markdown: repoReportToMarkdown(report) } : {}),
          };
        } else if (pathname === '/api/v1/circuit-break') {
          const arrAlias = resolveInputAliases(body, ['records', 'events', 'runs', 'logs'], pathname);
          const strAlias = resolveInputAliases(body, ['rawLog', 'log', 'trace', 'text'], pathname);
          if (arrAlias.found && strAlias.found) {
            sendBadInput(res, pathname, 'Conflicting circuit-break inputs: provide either structured array ("records"/"events"/"runs"/"logs") OR raw string ("rawLog"/"log"/"trace"/"text"), not both.');
            return;
          }
          const records =
            arrAlias.found && Array.isArray(arrAlias.value)
              ? arrAlias.value
              : strAlias.found && typeof strAlias.value === 'string'
                ? parseRunLog(strAlias.value)
                : null;
          if (!records) {
            sendBadInput(res, pathname, 'Provide either "records" (array; aliases: events, runs, logs) or "rawLog" (JSONL/JSON string; aliases: log, trace, text).');
            return;
          }
          const maxUsd = parseFiniteNumber(body.maxUsd, 5.0, { name: 'maxUsd', min: 0 });
          const maxTokens =
            body.maxTokens === undefined || body.maxTokens === null || body.maxTokens === ''
              ? Infinity
              : parseFiniteNumber(body.maxTokens, Infinity, {
                  name: 'maxTokens',
                  min: 1,
                  max: 100_000_000,
                  integer: true,
                });
          const maxPingPong = parseFiniteNumber(body.maxPingPong, 4, {
            name: 'maxPingPong',
            min: 1,
            max: 10000,
            integer: true,
          });
          const pingPongWindowSec = parseFiniteNumber(body.pingPongWindowSec, 300, {
            name: 'pingPongWindowSec',
            min: 1,
            max: 86400,
            integer: true,
          });
          responseData = evaluateCircuitBreaker(records, {
            maxUsd,
            maxTokens,
            maxPingPong,
            pingPongWindowSec,
          });
        } else if (pathname === '/api/v1/screen-prompt') {
          const resolved = resolveInputAliases(
            body,
            ['text', 'prompt', 'input', 'content', 'html', 'payload'],
            pathname
          );
          if (!resolved.found || typeof resolved.value !== 'string' || !resolved.value.trim()) {
            sendBadInput(res, pathname, 'Provide a non-empty UTF-8 string in "text" (or alias: prompt, input, content, html, payload).');
            return;
          }
          responseData = screenPromptText(resolved.value, { sourceName: body.sourceName || 'prompt.txt' });
        }
      } catch (err) {
        const meta = getEndpointMeta(pathname);
        sendJson(res, err.statusCode || 400, {
          error: err.message,
          acceptedFields: err.acceptedFields || meta.acceptedFields,
          exampleBody: err.exampleBody || meta.exampleBody,
          settled: false,
        });
        return;
      }

      // Settle via facilitator ONLY after valid computation succeeded
      if (payTo) {
        const settleRes = await settleX402WithFacilitator({
          facilitatorUrl,
          paymentPayload: gate.paymentPayload,
          paymentRequirements: gate.challenge.payload.accepts[0],
          fetchImpl,
        });
        if (!settleRes.settled) {
          const status = settleRes.statusCode || 402;
          sendJson(
            res,
            status,
            status === 402
              ? buildPayApiCompatible402Body(gate.challenge.payload, 'x402 settlement failed', settleRes.reason)
              : { error: 'x402 settlement failed', reason: settleRes.reason },
            status === 402 ? { 'PAYMENT-REQUIRED': gate.challenge.headers['PAYMENT-REQUIRED'] } : {}
          );
          return;
        }
        sendJson(res, 200, responseData, { 'PAYMENT-RESPONSE': settleRes.paymentResponseHeader });
        return;
      }

      sendJson(res, 200, responseData);
      return;
    }

    sendJson(res, 404, { error: 'Not Found' });
  };
}
