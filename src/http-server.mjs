/**
 * http-server.mjs — Zero-dependency HTTP Micro-API + Optional x402 (v2 Base USDC) Gate (v1.1.1)
 * Exposes MCPGuard's audit, sanitize, and circuit-break engines over HTTP.
 *
 * Security & honesty guarantees:
 *  - Route whitelist checked BEFORE x402 auth/settlement (V11-02: unknown paths return 404 immediately)
 *  - Hard 1 MiB body limit checked BEFORE settlement
 *  - When x402PayTo is configured, POST /api/v1/* enforces BOTH facilitator `/verify` AND `/settle`
 *    (V11-01: prevents replay/free-riding) and emits `PAYMENT-RESPONSE` header on confirmed settlement.
 *    If facilitatorUrl is omitted, fails closed with HTTP 503.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { auditMcpConfig, sanitizeMcpConfig, toSarifReport } from './scanner.mjs';
import { auditRulesText, sanitizeRulesText, rulesReportToSarif } from './rules-auditor.mjs';
import { auditRepoBundle, repoReportToSarif, repoReportToMarkdown } from './repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog } from './breaker.mjs';
import { auditDependencies } from './deps-auditor.mjs';
import { handleJsonRpcMessage } from './mcp-server.mjs';
import {
  buildX402PaymentRequired,
  parseX402PaymentSignature,
  verifyX402WithFacilitator,
  settleX402WithFacilitator,
} from './payment-hooks.mjs';
import {
  resolveCanonicalBaseUrl,
  resolveCanonicalResourceUrl,
  buildX402DiscoveryManifest,
  buildOpenApiSpec,
  buildLlmsTxt,
  buildBazaarExtension,
} from './discovery.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_INDEX_PATH = path.resolve(__dirname, '..', 'web', 'index.html');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const SUPPORTED_POST_ROUTES = new Set([
  '/api/v1/audit-mcp',
  '/api/v1/sanitize-mcp',
  '/api/v1/audit-rules',
  '/api/v1/audit-repo-bundle',
  '/api/v1/circuit-break',
  '/api/v1/audit-deps',
]);

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(Object.assign(new Error(`Invalid JSON body: ${err.message}`), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, PAYMENT-SIGNATURE, X-PAYMENT',
    'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
    ...extraHeaders,
  });
  res.end(payload);
}

async function verifyX402Gate(req, res, pathname, opts) {
  if (!opts.x402PayTo) return { allowed: true, challenge: null, paymentPayload: null };

  const resourceUrl = resolveCanonicalResourceUrl(pathname, {
    hostHeader: req.headers.host,
    forwardedProto: req.headers['x-forwarded-proto'],
    publicBaseUrl: opts.publicBaseUrl,
  });

  const x402Challenge = buildX402PaymentRequired({
    recipientAddress: opts.x402PayTo,
    amountUsdcAtomic: opts.x402AmountUsdc || '100000',
    network: opts.x402Network || 'eip155:8453',
    resource: resourceUrl,
    description: `MCPGuard API ${pathname}`,
  });

  const sigHeader = req.headers['payment-signature'] || req.headers['x-payment'];
  if (!sigHeader) {
    sendJson(
      res,
      402,
      {
        error: 'Payment Required',
        protocol: 'x402-v2',
        paymentRequired: x402Challenge.payload,
      },
      { 'PAYMENT-REQUIRED': x402Challenge.headers['PAYMENT-REQUIRED'] }
    );
    return { allowed: false };
  }

  const parsed = parseX402PaymentSignature(Array.isArray(sigHeader) ? sigHeader[0] : sigHeader);
  if (!parsed.ok) {
    sendJson(
      res,
      402,
      { error: 'Invalid x402 payment header', reason: parsed.reason },
      { 'PAYMENT-REQUIRED': x402Challenge.headers['PAYMENT-REQUIRED'] }
    );
    return { allowed: false };
  }

  if (!opts.facilitatorUrl && opts.allowUnverifiedDev) {
    return { allowed: true, devUnverified: true, challenge: x402Challenge, paymentPayload: parsed.paymentPayload };
  }

  const verification = await verifyX402WithFacilitator({
    facilitatorUrl: opts.facilitatorUrl,
    paymentPayload: parsed.paymentPayload,
    paymentRequirements: x402Challenge.payload.accepts[0],
    fetchImpl: opts.fetchImpl,
  });

  if (!verification.verified) {
    sendJson(
      res,
      verification.statusCode || 402,
      { error: 'x402 verification failed', reason: verification.reason },
      verification.statusCode === 402 ? { 'PAYMENT-REQUIRED': x402Challenge.headers['PAYMENT-REQUIRED'] } : {}
    );
    return { allowed: false };
  }

  return {
    allowed: true,
    payer: verification.payer,
    challenge: x402Challenge,
    paymentPayload: parsed.paymentPayload,
  };
}

async function settleX402BeforeRelease(res, gate, opts) {
  if (!opts.x402PayTo || gate.devUnverified) {
    return { ok: true, extraHeaders: {} };
  }

  const settlement = await settleX402WithFacilitator({
    facilitatorUrl: opts.facilitatorUrl,
    paymentPayload: gate.paymentPayload,
    paymentRequirements: gate.challenge.payload.accepts[0],
    fetchImpl: opts.fetchImpl,
  });

  if (!settlement.settled) {
    sendJson(
      res,
      settlement.statusCode || 402,
      { error: 'x402 settlement failed', reason: settlement.reason },
      settlement.statusCode === 402 ? { 'PAYMENT-REQUIRED': gate.challenge.headers['PAYMENT-REQUIRED'] } : {}
    );
    return { ok: false };
  }

  return {
    ok: true,
    extraHeaders: { 'PAYMENT-RESPONSE': settlement.paymentResponseHeader },
  };
}

export function createApiHandler(opts = {}) {
  if (opts.x402PayTo && !/^0x[a-fA-F0-9]{40}$/.test(opts.x402PayTo)) {
    throw new Error('Invalid x402PayTo EVM address (must be 0x + 40 hex chars).');
  }

  return async function handleRequest(req, res) {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, PAYMENT-SIGNATURE, X-PAYMENT',
        'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
      });
      res.end();
      return;
    }

    if (pathname === '/mcp') {
      if (req.method !== 'POST') {
        sendJson(res, 405, { error: 'Method Not Allowed', method: 'POST', allowedMethod: 'POST' }, { Allow: 'POST' });
        return;
      }
      try {
        const message = await readJsonBody(req);
        const response = await handleJsonRpcMessage(message);
        if (response === null) { res.writeHead(202, { 'Access-Control-Allow-Origin': '*' }); res.end(); return; }
        sendJson(res, 200, response);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    const baseUrl = resolveCanonicalBaseUrl({
      hostHeader: req.headers.host,
      forwardedProto: req.headers['x-forwarded-proto'],
      publicBaseUrl: opts.publicBaseUrl,
    });

    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: 'mcpguard-loopbreaker',
        version: '1.3.0',
        x402Enabled: Boolean(opts.x402PayTo),
        x402Network: opts.x402Network || 'eip155:8453',
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/.well-known/x402') {
      sendJson(
        res,
        200,
        buildX402DiscoveryManifest({
          baseUrl,
          payTo: opts.x402PayTo || null,
          amountUsdcAtomic: opts.x402AmountUsdc || '100000',
          network: opts.x402Network || 'eip155:8453',
        })
      );
      return;
    }

    if (req.method === 'GET' && pathname === '/openapi.json') {
      sendJson(res, 200, buildOpenApiSpec({ baseUrl, x402Enabled: Boolean(opts.x402PayTo) }));
      return;
    }

    if (req.method === 'GET' && pathname === '/llms.txt') {
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(
        buildLlmsTxt({
          baseUrl,
          x402Enabled: Boolean(opts.x402PayTo),
          amountUsdcAtomic: opts.x402AmountUsdc || '100000',
        })
      );
      return;
    }

    if (req.method === 'GET' && pathname === '/') {
      const accept = String(req.headers.accept || '');
      if (accept.includes('text/html') && fs.existsSync(WEB_INDEX_PATH)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(fs.readFileSync(WEB_INDEX_PATH, 'utf8'));
        return;
      }
      sendJson(res, 200, {
        name: 'mcpguard-loopbreaker',
        version: '1.3.0',
        x402Enabled: Boolean(opts.x402PayTo),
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
      return;
    }

    // Aegis / x402 directory compatibility: allow GET/HEAD probing on paid POST routes without ever settling
    if ((req.method === 'GET' || req.method === 'HEAD') && SUPPORTED_POST_ROUTES.has(pathname)) {
      const sigHeader = req.headers['payment-signature'] || req.headers['x-payment'];
      if (sigHeader || !opts.x402PayTo) {
        if (req.method === 'HEAD') {
          res.writeHead(405, {
            'Content-Type': 'application/json; charset=utf-8',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
            Allow: 'POST',
          });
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
        hostHeader: req.headers.host,
        forwardedProto: req.headers['x-forwarded-proto'],
        publicBaseUrl: opts.publicBaseUrl,
      });
      const bazaarExt = buildBazaarExtension(pathname);
      const x402Challenge = buildX402PaymentRequired({
        recipientAddress: opts.x402PayTo,
        amountUsdcAtomic: opts.x402AmountUsdc || '100000',
        network: opts.x402Network || 'eip155:8453',
        resource: resourceUrl,
        description: `MCPGuard API ${pathname}`,
        extensions: bazaarExt,
      });
      const extraHeaders = {
        'PAYMENT-REQUIRED': x402Challenge.headers['PAYMENT-REQUIRED'],
        Allow: 'POST',
      };
      if (req.method === 'HEAD') {
        res.writeHead(402, {
          'Content-Type': 'application/json; charset=utf-8',
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
          'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
          ...extraHeaders,
        });
        res.end();
        return;
      }
      sendJson(
        res,
        402,
        {
          error: 'Payment Required',
          protocol: 'x402-v2',
          ...x402Challenge.payload,
          paymentRequired: x402Challenge.payload,
          method: 'POST',
          allowedMethod: 'POST',
          exampleBody: bazaarExt?.bazaar?.info?.input?.body ?? {},
        },
        extraHeaders
      );
      return;
    }

    // V11-02: Validate route against explicit whitelist BEFORE x402 verification/settlement
    if (req.method === 'POST' && SUPPORTED_POST_ROUTES.has(pathname)) {
      const gate = await verifyX402Gate(req, res, pathname, opts);
      if (!gate.allowed) return;

      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
        return;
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
            sendJson(res, 400, { error: 'Provide "content" (UTF-8 string of rules file).' });
            return;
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
            sendJson(res, 400, { error: 'Provide at least one array: "mcpConfigs" and/or "rulesFiles".' });
            return;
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
            sendJson(res, 400, { error: 'Provide either "records" (array) or "rawLog" (JSONL/JSON string).' });
            return;
          }
          responseData = evaluateCircuitBreaker(records, {
            maxUsd: body.maxUsd !== undefined ? Number(body.maxUsd) : 5.0,
            maxTokens: body.maxTokens !== undefined ? Number(body.maxTokens) : Infinity,
            maxPingPong: body.maxPingPong !== undefined ? Number(body.maxPingPong) : 4,
            pingPongWindowSec: body.pingPongWindowSec !== undefined ? Number(body.pingPongWindowSec) : 300,
          });
        } else if (pathname === '/api/v1/audit-deps') {
          responseData = await auditDependencies(body.packages || body.dependencies, { fetchImpl: opts.fetchImpl });
        }
      } catch (err) {
        sendJson(res, 400, { error: err.message });
        return;
      }

      // V11-01: Settle payment via facilitator /settle ONLY for valid computed results, before releasing response
      const settled = await settleX402BeforeRelease(res, gate, opts);
      if (!settled.ok) return;

      sendJson(res, 200, responseData, settled.extraHeaders);
      return;
    }

    sendJson(res, 404, { error: 'Not Found' });
  };
}

export function startHttpServer(opts = {}) {
  const host = opts.host || '127.0.0.1';
  const port = opts.port !== undefined ? Number(opts.port) : 8787;
  const handler = createApiHandler(opts);
  const server = http.createServer(handler);

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        server,
        host,
        port: typeof addr === 'object' && addr ? addr.port : port,
        close: () => new Promise((resClose) => server.close(() => resClose())),
      });
    });
  });
}
