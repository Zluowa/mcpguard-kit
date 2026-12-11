/**
 * Strix integration boundary for MCPGuard's deterministic passive audit.
 *
 * This adapter deliberately reports static findings only. It never claims an
 * exploit, never performs network probing, and leaves active confirmation to
 * the consuming Strix workflow after explicit authorization.
 */

import { auditRepoBundle, repoReportToSarif } from './repo-auditor.mjs';

export const STRIX_PASSIVE_TOOL = {
  name: 'mcpguard_passive_preflight',
  description:
    'Run MCPGuard static MCP-config and agent-rules checks before an authorized Strix active probe.',
  inputSchema: {
    type: 'object',
    properties: {
      targetName: { type: 'string' },
      mcpConfigs: { type: 'array' },
      rulesFiles: { type: 'array' },
      maxTokens: { type: 'number' },
    },
  },
};

function decisionFor(summary) {
  if (Number(summary?.CRITICAL || 0) > 0 || Number(summary?.HIGH || 0) > 0) return 'block';
  if (Number(summary?.MEDIUM || 0) > 0 || Number(summary?.LOW || 0) > 0) return 'review';
  return 'allow';
}

/**
 * Build a stable handoff for a Strix passive stage.
 *
 * @param {object} args
 * @param {string} [args.targetName='.']
 * @param {Array<{path?: string, content: string|object}>} [args.mcpConfigs]
 * @param {Array<{path?: string, content: string}>} [args.rulesFiles]
 * @param {number} [args.maxTokens=4000]
 * @returns {object}
 */
export function buildStrixPassiveHandoff({
  targetName = '.',
  mcpConfigs = [],
  rulesFiles = [],
  maxTokens = 4000,
} = {}) {
  const report = auditRepoBundle({ targetName, mcpConfigs, rulesFiles, maxTokens });
  const findings = (report.findings || []).map((finding) => ({
    category: finding.category,
    file: finding.file,
    line: finding.line,
    path: finding.path,
    ruleId: finding.ruleId,
    severity: finding.severity,
    message: finding.message,
    remediation: finding.remediation,
    evidenceMode: 'static',
    exploitConfirmed: false,
  }));

  return {
    schemaVersion: 'mcpguard.strix.passive.v1',
    source: { name: 'mcpguard-loopbreaker', version: report.version, mode: 'passive' },
    target: report.target,
    decision: decisionFor(report.summary),
    securityScore: report.securityScore,
    grade: report.grade,
    counts: report.counts,
    summary: report.summary,
    findings,
    sarif: repoReportToSarif(report),
    activeProbe: {
      performed: false,
      authorizationRequired: findings.length > 0,
      note: 'Static findings are not exploit confirmation; any active probe belongs to the consuming Strix workflow.',
    },
  };
}

export function executeStrixPassive(args = {}) {
  return buildStrixPassiveHandoff(args);
}
