#!/usr/bin/env node
/**
 * apify-actor.mjs — Zero-Dependency Apify Pay-Per-Event (PPE) Actor Entrypoint (v1.3.0)
 *
 * Wraps MCPGuard's deterministic engines (audit-mcp, audit-rules, audit-repo-bundle, circuit-break)
 * into an ultra-lightweight node:24-alpine Apify Actor compatible with `apify-mcp-server`.
 *
 * Security, honesty & billing guarantees:
 *  - Hard 1 MiB input byte limit checked BEFORE parsing or charging
 *  - Hard 100-file bundle limit for audit-repo-bundle checked BEFORE computation or charging
 *  - Strict input validation & full deterministic audit execution happen BEFORE Actor.charge()
 *    so malformed, empty, unsupported, or oversized inputs NEVER incur a charge (0 false charges)
 *  - Respects ACTOR_MAX_TOTAL_CHARGE_USD / APIFY_MAX_TOTAL_CHARGE_USD budget ceiling
 *  - Sends deterministic `idempotency-key` header on POST /v2/actor-runs/:runId/charge to prevent double-billing
 *  - Zero external npm dependencies (native Node.js 24 fetch + node:crypto + node:fs)
 *  - Clean dual mode: live Apify Container API when APIFY_IS_AT_HOME=1 (or APIFY_TOKEN+APIFY_ACTOR_RUN_ID),
 *    or local/offline dry-run mode via --input-file / --input-json / APIFY_LOCAL_STORAGE_DIR / dependency injection.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { auditMcpConfig, parseJsonc, sanitizeMcpConfig, toSarifReport } from './scanner.mjs';
import { auditRulesText, sanitizeRulesText, rulesReportToSarif } from './rules-auditor.mjs';
import {
  auditRepoBundle,
  computeSecurityScore,
  repoReportToMarkdown,
  repoReportToSarif,
} from './repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog } from './breaker.mjs';

export const ACTOR_VERSION = '1.3.0';
export const MAX_INPUT_BYTES = 1024 * 1024; // 1 MiB hard cap
export const MAX_BUNDLE_FILES = 100;
// Platform automatically bills the synthetic start event (covers first 5s of compute);
// Actor code MUST NEVER manually charge it, only account for it against ACTOR_MAX_TOTAL_CHARGE_USD.
export const PLATFORM_START_CHARGE_USD = 0.001;

export const PPE_EVENTS = Object.freeze({
  'audit-mcp': Object.freeze({
    eventName: 'mcp-config-audit',
    eventPriceUsd: 0.02,
  }),
  'audit-rules': Object.freeze({
    eventName: 'agent-rules-audit',
    eventPriceUsd: 0.02,
  }),
  'audit-repo-bundle': Object.freeze({
    eventName: 'repo-bundle-audit',
    eventPriceUsd: 0.04,
  }),
  'circuit-break': Object.freeze({
    eventName: 'circuit-breaker-eval',
    eventPriceUsd: 0.01,
  }),
});

export const SUPPORTED_ACTIONS = Object.freeze(Object.keys(PPE_EVENTS));

export class ActorInputError extends Error {
  constructor(message, code = 'INVALID_INPUT', statusCode = 400) {
    super(message);
    this.name = 'ActorInputError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class ActorBudgetError extends Error {
  constructor(message, requiredUsd, maxTotalChargeUsd) {
    super(message);
    this.name = 'ActorBudgetError';
    this.code = 'MAX_TOTAL_CHARGE_EXCEEDED';
    this.statusCode = 402;
    this.requiredUsd = requiredUsd;
    this.maxTotalChargeUsd = maxTotalChargeUsd;
  }
}

export class ActorChargeError extends Error {
  constructor(message, statusCode = 502, responseBody = null) {
    super(message);
    this.name = 'ActorChargeError';
    this.code = 'CHARGE_FAILED';
    this.statusCode = statusCode;
    this.responseBody = responseBody;
  }
}

function assertBoundedBytes(rawStringOrObj) {
  const serialized =
    typeof rawStringOrObj === 'string'
      ? rawStringOrObj
      : JSON.stringify(rawStringOrObj ?? null);
  const bytes = Buffer.byteLength(serialized, 'utf8');
  if (bytes > MAX_INPUT_BYTES) {
    throw new ActorInputError(
      `Actor input exceeds 1 MiB limit (${bytes} > ${MAX_INPUT_BYTES} bytes).`,
      'INPUT_TOO_LARGE',
      413
    );
  }
  return { serialized, bytes };
}

function assertPlainObject(val, label) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new ActorInputError(`${label} must be a non-null JSON object.`);
  }
}

function parseFiniteNumber(val, defaultVal, { name, min = -Infinity, max = Infinity, integer = false } = {}) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const num = Number(val);
  if (!Number.isFinite(num)) {
    throw new ActorInputError(`Parameter "${name}" must be a finite number.`);
  }
  if (integer && !Number.isInteger(num)) {
    throw new ActorInputError(`Parameter "${name}" must be an integer.`);
  }
  if (num < min || num > max) {
    throw new ActorInputError(`Parameter "${name}" must be between ${min} and ${max}.`);
  }
  return num;
}

/**
 * Strictly validates input and executes the requested deterministic MCPGuard engine.
 * Pure computation only — ZERO network or billing side effects.
 */
export function executeAuditAction(rawInput) {
  const { serialized, bytes } = assertBoundedBytes(rawInput);

  let input = rawInput;
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) {
      throw new ActorInputError('Actor input JSON is empty.');
    }
    try {
      input = JSON.parse(trimmed);
    } catch (err) {
      throw new ActorInputError(`Invalid Actor input JSON: ${err.message}`);
    }
  }

  assertPlainObject(input, 'Actor input');

  const action = String(input.action || '').trim();
  if (!Object.prototype.hasOwnProperty.call(PPE_EVENTS, action)) {
    throw new ActorInputError(
      `Unsupported or missing "action": "${action}". Supported actions: ${SUPPORTED_ACTIONS.join(', ')}.`
    );
  }

  const eventMeta = PPE_EVENTS[action];
  const startedAt = Date.now();
  const inputHash = crypto.createHash('sha256').update(serialized).digest('hex').slice(0, 16);

  if (action === 'audit-mcp') {
    const rawCfg = input.mcpConfig ?? input.config;
    if (rawCfg === undefined || rawCfg === null || rawCfg === '') {
      throw new ActorInputError('Action "audit-mcp" requires "mcpConfig" (JSON/JSONC string or object).');
    }
    let parsedCfg;
    if (typeof rawCfg === 'string') {
      if (!rawCfg.trim()) {
        throw new ActorInputError('Action "audit-mcp" received empty "mcpConfig" string.');
      }
      try {
        parsedCfg = parseJsonc(rawCfg);
      } catch (err) {
        throw new ActorInputError(`Invalid MCP JSON/JSONC config: ${err.message}`);
      }
    } else {
      parsedCfg = rawCfg;
    }
    assertPlainObject(parsedCfg, 'mcpConfig');

    const sourceName = String(input.sourceName || 'mcp.json');
    const report = auditMcpConfig(parsedCfg, sourceName);
    const { score, grade } = computeSecurityScore(report.summary);
    const durationMs = Math.max(1, Date.now() - startedAt);

    return {
      eventMeta,
      inputHash,
      inputBytes: bytes,
      item: {
        schemaVersion: 1,
        service: 'mcpguard-security-auditor',
        version: ACTOR_VERSION,
        action,
        target: sourceName,
        passed: report.passed,
        securityScore: score,
        grade,
        findingCount: report.summary.total,
        summary: report.summary,
        durationMs,
        report,
        ...(input.includeSanitized ? { sanitizedConfig: sanitizeMcpConfig(parsedCfg) } : {}),
        ...(input.includeSarif ? { sarif: toSarifReport(report) } : {}),
      },
    };
  }

  if (action === 'audit-rules') {
    const rawRules = input.rulesContent ?? input.content;
    if (typeof rawRules !== 'string' || rawRules.trim().length === 0) {
      throw new ActorInputError('Action "audit-rules" requires non-empty UTF-8 string "rulesContent".');
    }
    const fileName = String(input.fileName || 'AGENTS.md');
    const maxTokens = parseFiniteNumber(input.maxTokens, 4000, {
      name: 'maxTokens',
      min: 1,
      max: 100_000_000,
      integer: true,
    });
    const report = auditRulesText(rawRules, fileName, { maxTokens });
    const { score, grade } = computeSecurityScore(report.summary);
    const durationMs = Math.max(1, Date.now() - startedAt);

    return {
      eventMeta,
      inputHash,
      inputBytes: bytes,
      item: {
        schemaVersion: 1,
        service: 'mcpguard-security-auditor',
        version: ACTOR_VERSION,
        action,
        target: fileName,
        passed: report.passed,
        securityScore: score,
        grade,
        findingCount: report.summary.total,
        summary: report.summary,
        contextTax: {
          estTokens: report.estTokens,
          estUsdPer1kTurns: report.estUsdPer1kTurns,
          bloated: report.bloated,
        },
        durationMs,
        report,
        ...(input.includeSanitized ? { sanitizedContent: sanitizeRulesText(rawRules) } : {}),
        ...(input.includeSarif ? { sarif: rulesReportToSarif(report) } : {}),
      },
    };
  }

  if (action === 'audit-repo-bundle') {
    const hasMcp = Array.isArray(input.mcpConfigs);
    const hasRules = Array.isArray(input.rulesFiles);
    if (!hasMcp && !hasRules) {
      throw new ActorInputError(
        'Action "audit-repo-bundle" requires at least one array: "mcpConfigs" and/or "rulesFiles".'
      );
    }
    const mcpConfigs = hasMcp ? input.mcpConfigs : [];
    const rulesFiles = hasRules ? input.rulesFiles : [];
    const totalFiles = mcpConfigs.length + rulesFiles.length;
    if (totalFiles === 0) {
      throw new ActorInputError(
        'Action "audit-repo-bundle" requires at least 1 file across "mcpConfigs" and "rulesFiles".'
      );
    }
    if (totalFiles > MAX_BUNDLE_FILES) {
      throw new ActorInputError(
        `Bundle exceeds maximum file limit (${totalFiles} > ${MAX_BUNDLE_FILES} files).`,
        'BUNDLE_TOO_MANY_FILES',
        413
      );
    }

    for (let i = 0; i < mcpConfigs.length; i++) {
      const entry = mcpConfigs[i];
      if (!entry || typeof entry !== 'object' || entry.content === undefined) {
        throw new ActorInputError(`mcpConfigs[${i}] must be an object with a "content" field.`);
      }
    }
    for (let i = 0; i < rulesFiles.length; i++) {
      const entry = rulesFiles[i];
      if (!entry || typeof entry !== 'object' || typeof entry.content !== 'string') {
        throw new ActorInputError(`rulesFiles[${i}] must be an object with a string "content" field.`);
      }
    }

    const targetName = String(input.targetName || 'repo-bundle');
    const maxTokens = parseFiniteNumber(input.maxTokens, 4000, {
      name: 'maxTokens',
      min: 1,
      max: 100_000_000,
      integer: true,
    });

    const report = auditRepoBundle({
      mcpConfigs,
      rulesFiles,
      targetName,
      maxTokens,
    });
    const durationMs = Math.max(1, Date.now() - startedAt);

    return {
      eventMeta,
      inputHash,
      inputBytes: bytes,
      item: {
        schemaVersion: 1,
        service: 'mcpguard-security-auditor',
        version: ACTOR_VERSION,
        action,
        target: targetName,
        passed: report.passed,
        securityScore: report.securityScore,
        grade: report.grade,
        findingCount: report.summary.total,
        summary: report.summary,
        counts: report.counts,
        contextTax: report.contextTax,
        durationMs,
        report,
        ...(input.includeSarif ? { sarif: repoReportToSarif(report) } : {}),
        ...(input.includeMarkdown ? { markdown: repoReportToMarkdown(report) } : {}),
      },
    };
  }

  // action === 'circuit-break'
  let records = null;
  if (Array.isArray(input.records)) {
    records = input.records;
  } else if (typeof input.rawLog === 'string' && input.rawLog.trim().length > 0) {
    try {
      records = parseRunLog(input.rawLog);
    } catch (err) {
      throw new ActorInputError(`Invalid circuit-break "rawLog": ${err.message}`);
    }
  } else {
    throw new ActorInputError(
      'Action "circuit-break" requires either "records" (non-empty array) or "rawLog" (non-empty JSON/JSONL string).'
    );
  }

  if (records.length === 0) {
    throw new ActorInputError('Action "circuit-break" requires at least 1 run record to evaluate.');
  }

  const maxUsd = parseFiniteNumber(input.maxUsd, 5.0, { name: 'maxUsd', min: 0 });
  const maxTokens =
    input.maxTokens === undefined || input.maxTokens === null
      ? Infinity
      : parseFiniteNumber(input.maxTokens, Infinity, { name: 'maxTokens', min: 1, integer: true });
  const maxPingPong = parseFiniteNumber(input.maxPingPong, 4, {
    name: 'maxPingPong',
    min: 1,
    max: 10000,
    integer: true,
  });
  const pingPongWindowSec = parseFiniteNumber(input.pingPongWindowSec, 300, {
    name: 'pingPongWindowSec',
    min: 1,
    max: 86400,
    integer: true,
  });

  const report = evaluateCircuitBreaker(records, {
    maxUsd,
    maxTokens,
    maxPingPong,
    pingPongWindowSec,
  });
  const durationMs = Math.max(1, Date.now() - startedAt);
  const trippedCount = Array.isArray(report.reasons) ? report.reasons.length : report.exitCode === 0 ? 0 : 1;

  return {
    eventMeta,
    inputHash,
    inputBytes: bytes,
    item: {
      schemaVersion: 1,
      service: 'mcpguard-security-auditor',
      version: ACTOR_VERSION,
      action,
      target: `run-log (${records.length} records)`,
      passed: report.exitCode === 0,
      securityScore: report.exitCode === 0 ? 100 : report.exitCode === 2 ? 40 : 25,
      grade: report.exitCode === 0 ? 'A' : report.exitCode === 2 ? 'D' : 'F',
      findingCount: trippedCount,
      exitCode: report.exitCode,
      status: report.status,
      durationMs,
      report,
    },
  };
}

/**
 * Checks ACTOR_MAX_TOTAL_CHARGE_USD / APIFY_MAX_TOTAL_CHARGE_USD before charging.
 */
export function resolveMaxTotalChargeUsd(env = process.env) {
  const raw = env?.ACTOR_MAX_TOTAL_CHARGE_USD ?? env?.APIFY_MAX_TOTAL_CHARGE_USD;
  if (raw === undefined || raw === null || raw === '') return null;
  const num = Number(raw);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

/**
 * Resolves already-incurred USD charges in this run (e.g. platform auto-billed apify-actor-start).
 * Uses ACTOR_CHARGED_USD / APIFY_CHARGED_USD when provided; otherwise defaults to PLATFORM_START_CHARGE_USD ($0.001)
 * so budget ceiling checks remain strictly protective in both live Apify runs and local/CI simulations.
 */
export function resolvePriorChargedUsd(env = process.env) {
  const raw = env?.ACTOR_CHARGED_USD ?? env?.APIFY_CHARGED_USD;
  if (raw !== undefined && raw !== null && raw !== '') {
    const num = Number(raw);
    if (Number.isFinite(num) && num >= 0) return num;
  }
  return PLATFORM_START_CHARGE_USD;
}

/**
 * Builds the zero-dependency Apify Container API client using standard Apify env vars.
 */
export function createApifyRuntimeClient({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const apiBase = String(env.APIFY_API_BASE_URL || 'https://api.apify.com').replace(/\/+$/, '');
  const token = env.APIFY_TOKEN || '';
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || '';
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || env.ACTOR_DEFAULT_DATASET_ID || '';
  const kvStoreId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || env.ACTOR_DEFAULT_KEY_VALUE_STORE_ID || '';
  const inputKey = env.APIFY_INPUT_KEY || env.ACTOR_INPUT_KEY || 'INPUT';
  const isAtHome = env.APIFY_IS_AT_HOME === '1' || Boolean(token && runId);

  const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};

  return {
    isAtHome,
    runId,
    datasetId,
    kvStoreId,
    inputKey,

    async getInput() {
      if (!isAtHome || !kvStoreId) return null;
      const url = `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvStoreId)}/records/${encodeURIComponent(inputKey)}`;
      const resp = await fetchImpl(url, { method: 'GET', headers: authHeaders });
      if (resp.status === 404) {
        throw new ActorInputError(`Input record "${inputKey}" not found in key-value store.`, 'MISSING_INPUT', 400);
      }
      if (!resp.ok) {
        throw new Error(`Failed to fetch Apify input (HTTP ${resp.status})`);
      }
      const rawText = await resp.text();
      assertBoundedBytes(rawText);
      return rawText;
    },

    async charge({ eventName, count = 1, idempotencyKey }) {
      if (!isAtHome) {
        return {
          charged: true,
          mode: 'local-dry-run',
          eventName,
          count,
          idempotencyKey,
        };
      }
      if (!token || !runId) {
        throw new ActorChargeError('Missing APIFY_TOKEN or APIFY_ACTOR_RUN_ID for live PPE charge.', 500);
      }
      const url = `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`;
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
          'idempotency-key': idempotencyKey,
        },
        body: JSON.stringify({ eventName, count }),
      });
      let body = null;
      try {
        body = await resp.json();
      } catch {
        body = null;
      }
      if (!resp.ok) {
        throw new ActorChargeError(
          body?.error?.message || `Apify charge API failed for "${eventName}" (HTTP ${resp.status})`,
          resp.status,
          body
        );
      }
      return {
        charged: true,
        mode: 'apify-live',
        eventName,
        count,
        idempotencyKey,
        apiResponse: body,
      };
    },

    async pushDatasetItem(item) {
      if (!isAtHome || !datasetId) {
        return { pushed: false, mode: 'local-dry-run' };
      }
      const url = `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`;
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify([item]),
      });
      if (!resp.ok) {
        throw new Error(`Failed to push item to Apify dataset (HTTP ${resp.status})`);
      }
      return { pushed: true, mode: 'apify-live', datasetId };
    },

    async setOutput(item) {
      if (!isAtHome || !kvStoreId) {
        return { saved: false, mode: 'local-dry-run' };
      }
      const url = `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvStoreId)}/records/OUTPUT`;
      const resp = await fetchImpl(url, {
        method: 'PUT',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(item),
      });
      if (!resp.ok) {
        throw new Error(`Failed to save OUTPUT record to Apify key-value store (HTTP ${resp.status})`);
      }
      return { saved: true, mode: 'apify-live', kvStoreId };
    },
  };
}

/**
 * Full end-to-end Actor run lifecycle with strict validate -> compute -> budget check -> charge -> persist ordering.
 */
export async function runApifyActor({
  input,
  env = process.env,
  fetchImpl = globalThis.fetch,
  client = null,
} = {}) {
  const runtime = client || createApifyRuntimeClient({ env, fetchImpl });

  // Step 1: Load raw input (if not passed directly)
  const rawInput = input !== undefined ? input : await runtime.getInput();

  // Step 2: Validate bounds + schema AND run full deterministic audit BEFORE any billing call
  const { eventMeta, inputHash, inputBytes, item } = executeAuditAction(rawInput);

  // Step 3: Respect user's max total charge ceiling BEFORE calling charge API
  // Note: Apify REST /charge does not enforce ACTOR_MAX_TOTAL_CHARGE_USD, and platform auto-bills apify-actor-start.
  const maxTotalChargeUsd = resolveMaxTotalChargeUsd(env);
  const priorChargedUsd = resolvePriorChargedUsd(env);
  const projectedTotalUsd = Math.round((priorChargedUsd + eventMeta.eventPriceUsd) * 1_000_000) / 1_000_000;
  if (maxTotalChargeUsd !== null && projectedTotalUsd > maxTotalChargeUsd + 1e-9) {
    throw new ActorBudgetError(
      `Projected run charge $${projectedTotalUsd} USD (prior/start $${priorChargedUsd} + "${eventMeta.eventName}" $${eventMeta.eventPriceUsd}) exceeds max total charge limit ($${maxTotalChargeUsd} USD).`,
      projectedTotalUsd,
      maxTotalChargeUsd
    );
  }

  // Step 4: Charge PPE event with deterministic idempotency key
  const runIdPart = runtime.runId || 'local';
  const idempotencyKey = `mcpguard-${runIdPart}-${eventMeta.eventName}-${inputHash}`;
  const chargeReceipt = await runtime.charge({
    eventName: eventMeta.eventName,
    count: 1,
    idempotencyKey,
  });

  // Step 5: Attach transparent billing metadata & publish output to Dataset + KV Store
  const finalItem = {
    ...item,
    chargedEvent: eventMeta.eventName,
    chargedUsd: eventMeta.eventPriceUsd,
    platformStartChargeUsd: priorChargedUsd,
    projectedTotalRunUsd: projectedTotalUsd,
    billingMode: chargeReceipt.mode,
    inputBytes,
  };

  await runtime.pushDatasetItem(finalItem);
  await runtime.setOutput(finalItem);

  return {
    ok: true,
    item: finalItem,
    chargeReceipt,
  };
}

function loadLocalInputFromCliOrDisk(argv, env) {
  const jsonIdx = argv.indexOf('--input-json');
  if (jsonIdx !== -1 && argv[jsonIdx + 1] !== undefined) {
    return argv[jsonIdx + 1];
  }
  const fileIdx = argv.indexOf('--input-file');
  if (fileIdx !== -1 && argv[fileIdx + 1]) {
    return fs.readFileSync(path.resolve(argv[fileIdx + 1]), 'utf8');
  }
  if (env.MCPGUARD_ACTOR_INPUT) {
    return env.MCPGUARD_ACTOR_INPUT;
  }
  const storageDir = env.APIFY_LOCAL_STORAGE_DIR || env.CRAWLEE_STORAGE_DIR;
  if (storageDir) {
    const candidate = path.join(storageDir, 'key_value_stores', 'default', 'INPUT.json');
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  return undefined;
}

async function main() {
  const env = process.env;
  const runtime = createApifyRuntimeClient({ env });
  const localInput = runtime.isAtHome ? undefined : loadLocalInputFromCliOrDisk(process.argv.slice(2), env);

  try {
    const result = await runApifyActor({ input: localInput, env, client: runtime });

    // In local dry-run mode, also write OUTPUT.json if local storage dir is configured
    const storageDir = env.APIFY_LOCAL_STORAGE_DIR || env.CRAWLEE_STORAGE_DIR;
    if (!runtime.isAtHome && storageDir) {
      const kvDir = path.join(storageDir, 'key_value_stores', 'default');
      const dsDir = path.join(storageDir, 'datasets', 'default');
      fs.mkdirSync(kvDir, { recursive: true });
      fs.mkdirSync(dsDir, { recursive: true });
      fs.writeFileSync(path.join(kvDir, 'OUTPUT.json'), JSON.stringify(result.item, null, 2));
      fs.writeFileSync(path.join(dsDir, '000000001.json'), JSON.stringify(result.item, null, 2));
    }

    process.stdout.write(`${JSON.stringify(result.item, null, 2)}\n`);
  } catch (err) {
    const payload = {
      ok: false,
      error: err.message,
      code: err.code || 'ACTOR_ERROR',
      statusCode: err.statusCode || 500,
      charged: false,
    };
    process.stderr.write(`${JSON.stringify(payload, null, 2)}\n`);
    process.exitCode = 1;
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await main();
}
