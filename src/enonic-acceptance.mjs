/**
 * Deterministic validation for redacted Enonic XP MCP production-acceptance evidence.
 *
 * The caller supplies evidence captured by its own Enonic staging/production tests.
 * This module never starts XP, calls an OAuth provider, probes a target, or treats
 * a JSON document as proof that a live system was actually exercised.
 */

import { SECRET_RULES } from './scanner.mjs';

export const ENONIC_ACCEPTANCE_EXIT_CODES = Object.freeze({
  OK: 0,
  INVALID_INPUT: 1,
  SECURITY_VIOLATION: 4,
});

const CONTRACT = 'enonic-mcp-production-acceptance-evidence-v1';
const OUTCOMES = new Set(['allow', 'deny', 'error']);
const REDACTED_RE = /^(?:\[REDACTED\]|<REDACTED>|REDACTED|MASKED|REMOVED|HASH:[A-F0-9]{8,})$/i;
const SENSITIVE_KEYS = new Set([
  'authorization',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'secret',
  'token',
  'passwd',
  'apikey',
  'privatekey',
  'bearer',
]);

function addFinding(findings, { ruleId, path, message, remediation }) {
  findings.push({ ruleId, severity: 'HIGH', path, message, remediation });
}

function addCheck(checks, findings, id, passed, message, evidencePath, remediation) {
  checks.push({ id, status: passed ? 'pass' : 'fail', message, evidencePath });
  if (!passed) {
    addFinding(findings, {
      ruleId: `ENONIC_ACCEPT_${id.toUpperCase()}`,
      path: evidencePath,
      message,
      remediation,
    });
  }
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isRedacted(value) {
  if (typeof value !== 'string') return false;
  const normalized = value.trim().replace(/^(?:Bearer|Token|Basic)\s+/i, '');
  return REDACTED_RE.test(normalized);
}

function isFiniteNonNegative(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function isSensitiveKey(key) {
  return SENSITIVE_KEYS.has(String(key).replaceAll('_', '').replaceAll('-', '').toLowerCase());
}

function scanSensitiveValues(value, currentPath, findings) {
  if (Array.isArray(value)) {
    value.forEach((item, index) => scanSensitiveValues(item, `${currentPath}[${index}]`, findings));
    return;
  }
  if (typeof value === 'string') {
    for (const rule of SECRET_RULES) {
      rule.re.lastIndex = 0;
      if (rule.re.test(value)) {
        addFinding(findings, {
          ruleId: `ENONIC_ACCEPT_${rule.id}`,
          path: currentPath,
          message: 'Evidence contains a credential-like literal; the value is omitted from this report.',
          remediation: 'Replace credentials with [REDACTED] before exporting acceptance evidence.',
        });
      }
    }
    return;
  }
  if (!isObject(value)) return;
  for (const [key, child] of Object.entries(value)) {
    const childPath = `${currentPath}.${key}`;
    if (isSensitiveKey(key) && typeof child === 'string' && child.trim() && !isRedacted(child)) {
      addFinding(findings, {
        ruleId: 'ENONIC_ACCEPT_UNREDACTED_FIELD',
        path: childPath,
        message: 'A sensitive field is not redacted; the value is omitted from this report.',
        remediation: 'Use [REDACTED], a stable hash, or remove the sensitive field before sharing evidence.',
      });
    }
    scanSensitiveValues(child, childPath, findings);
  }
}

function validHttpsUrl(value) {
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

function validateLogRecords(logs, findings) {
  if (!Array.isArray(logs) || logs.length === 0) return false;
  let valid = true;
  logs.forEach((record, index) => {
    const recordPath = `logs[${index}]`;
    if (!isObject(record)) {
      valid = false;
      addFinding(findings, {
        ruleId: 'ENONIC_ACCEPT_LOG_SHAPE',
        path: recordPath,
        message: 'Audit log record must be an object.',
        remediation: 'Emit one structured record per MCP request with the required redacted fields.',
      });
      return;
    }
    const required = ['timestamp', 'requestId', 'outcome', 'tool', 'actor'];
    const missing = required.filter((key) => typeof record[key] !== 'string' || !record[key].trim());
    const timestampValid = !Number.isNaN(Date.parse(record.timestamp));
    const outcomeValid = OUTCOMES.has(record.outcome);
    if (missing.length || !timestampValid || !outcomeValid) {
      valid = false;
      addFinding(findings, {
        ruleId: 'ENONIC_ACCEPT_LOG_FIELDS',
        path: recordPath,
        message: `Audit log record is missing required fields or uses an invalid outcome (${missing.join(', ') || 'timestamp/outcome'}).`,
        remediation: 'Include timestamp, requestId, outcome (allow|deny|error), tool and actor in every redacted record.',
      });
    }
  });
  return valid;
}

export function validateEnonicAcceptanceEvidence(input) {
  if (!isObject(input)) throw new TypeError('acceptance evidence must be a JSON object');

  const findings = [];
  const checks = [];
  const target = typeof input.target === 'string' && input.target.trim() ? input.target : 'unknown';

  addCheck(
    checks,
    findings,
    'contract',
    input.contract === CONTRACT,
    `Evidence contract is ${input.contract === CONTRACT ? CONTRACT : 'missing or unsupported'}.`,
    'contract',
    `Set contract to ${CONTRACT}.`,
  );

  const logsValid = validateLogRecords(input.logs, findings);
  addCheck(
    checks,
    findings,
    'redacted-audit-logs',
    logsValid,
    logsValid ? `${input.logs.length} structured audit log record(s) have the required fields.` : 'Audit logs are missing, empty, or structurally invalid.',
    'logs',
    'Export structured records with requestId, outcome, tool and actor; redact credentials before sharing.',
  );

  const safety = input.safety;
  const unauthorized = safety?.unauthorized;
  const failClosed =
    isObject(safety) &&
    safety.failureMode === 'closed' &&
    isObject(unauthorized) &&
    unauthorized.allowed === false &&
    [401, 403].includes(unauthorized.status) &&
    Number.isInteger(unauthorized.sampleCount) &&
    unauthorized.sampleCount > 0;
  addCheck(
    checks,
    findings,
    'fail-closed',
    failClosed,
    failClosed ? 'Unauthorized requests are evidenced as denied under a fail-closed policy.' : 'Fail-closed behavior is not evidenced for an unauthorized request.',
    'safety',
    'Record failureMode=closed and at least one unauthorized sample with HTTP 401/403 and allowed=false.',
  );

  const counters = input.metrics?.counters;
  const metricsValid =
    isObject(counters) &&
    ['mcp_requests_total', 'mcp_denied_total', 'mcp_errors_total'].every((key) => isFiniteNonNegative(counters[key]));
  addCheck(
    checks,
    findings,
    'metrics',
    metricsValid,
    metricsValid ? 'Request, denial and error counters are present and numeric.' : 'Required MCP request, denial and error counters are missing or invalid.',
    'metrics.counters',
    'Export non-negative numeric mcp_requests_total, mcp_denied_total and mcp_errors_total counters.',
  );

  const cluster = input.isolation?.cluster;
  const clusterValid =
    isObject(cluster) &&
    Array.isArray(cluster.nodes) &&
    cluster.nodes.length > 0 &&
    new Set(cluster.nodes.filter((node) => typeof node === 'string')).size === cluster.nodes.length &&
    cluster.consistentConfiguration === true;
  addCheck(
    checks,
    findings,
    'cluster-isolation',
    clusterValid,
    clusterValid ? `Cluster evidence covers ${cluster.nodes.length} node(s) with consistent configuration.` : 'Cluster node coverage or configuration consistency is not evidenced.',
    'isolation.cluster',
    'List each observed node and set consistentConfiguration=true only after comparing the deployed contribution on every node.',
  );

  const context = input.isolation?.context;
  const contextValid =
    isObject(context) &&
    Number.isInteger(context.sampledContexts) &&
    context.sampledContexts >= 2 &&
    Number.isInteger(context.crossContextAccesses) &&
    context.crossContextAccesses === 0 &&
    Number.isInteger(context.crossTenantAccesses) &&
    context.crossTenantAccesses === 0;
  addCheck(
    checks,
    findings,
    'context-isolation',
    contextValid,
    contextValid ? `Context isolation covers ${context.sampledContexts} sampled context(s) with no cross-context or cross-tenant access.` : 'Context isolation evidence is missing, undersampled, or records cross-context access.',
    'isolation.context',
    'Exercise at least two contexts and record zero crossContextAccesses and crossTenantAccesses.',
  );

  const discovery = input.oauth?.discovery;
  const exchange = input.oauth?.tokenExchange;
  const oauthValid =
    isObject(discovery) &&
    validHttpsUrl(discovery.issuer) &&
    validHttpsUrl(discovery.authorizationEndpoint) &&
    validHttpsUrl(discovery.tokenEndpoint) &&
    discovery.authorizationEndpointStatus === 200 &&
    discovery.tokenEndpointStatus === 200 &&
    isObject(exchange) &&
    exchange.status === 200 &&
    exchange.audienceChecked === true &&
    exchange.stateChecked === true &&
    exchange.pkceS256 === true;
  addCheck(
    checks,
    findings,
    'oauth-interoperability',
    oauthValid,
    oauthValid ? 'OAuth discovery and token exchange evidence passes HTTPS, status, audience, state and PKCE checks.' : 'OAuth discovery or interoperability evidence is incomplete.',
    'oauth',
    'Provide HTTPS discovery endpoints, HTTP 200 responses, and explicit audience/state/PKCE-S256 checks.',
  );

  scanSensitiveValues(input, 'evidence', findings);

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const item of findings) summary[item.severity] += 1;
  return {
    target,
    contract: CONTRACT,
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    summary,
    checks,
    findings,
    limitations: [
      'Evidence validation only; this command does not start Enonic XP or send requests.',
      'The operator must capture and retain the original test run, deployment identity and redaction procedure separately.',
      'A passing document is not proof of an independent production audit or an on-chain payment.',
    ],
  };
}

export function acceptanceReportToSarif(report) {
  const rules = new Map();
  for (const item of report.findings) {
    if (!rules.has(item.ruleId)) {
      rules.set(item.ruleId, {
        id: item.ruleId,
        shortDescription: { text: item.ruleId },
        help: { text: item.remediation },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'mcpguard-enonic-acceptance', version: '1.3.0', informationUri: 'https://github.com/Zluowa/mcpguard-kit', rules: [...rules.values()] } },
      results: report.findings.map((item) => ({
        ruleId: item.ruleId,
        level: 'error',
        message: { text: item.message },
        locations: [{ physicalLocation: { artifactLocation: { uri: item.path } } }],
      })),
    }],
  };
}

export function acceptanceReportToMarkdown(report) {
  const lines = [
    '# Enonic MCP production-acceptance evidence',
    '',
    `- Status: **${report.passed ? 'PASS' : 'FAIL'}**`,
    `- Target: \`${report.target}\``,
    `- Contract: \`${report.contract}\``,
    `- Findings: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW}`,
    '',
    '## Checks',
    '',
  ];
  for (const check of report.checks) lines.push(`- **${check.status.toUpperCase()} ${check.id}** (${check.evidencePath}): ${check.message}`);
  if (report.findings.length) {
    lines.push('', '## Findings', '');
    for (const item of report.findings) lines.push(`- **${item.severity} ${item.ruleId}** (${item.path}): ${item.message}`);
  }
  lines.push('', '## Scope', '', ...report.limitations.map((item) => `- ${item}`), '');
  return lines.join('\n');
}

\n