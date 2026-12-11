/**
 * repo-auditor.mjs — Zero-dependency Unified Repo & Agent Supply-Chain Auditor (v1.3.0)
 * Combines MCP JSON/JSONC config auditing and AI Agent Rules/SKILL.md backdoor & Context Tax auditing
 * into a single deterministic Security Score (0–100), Grade (A–F), SARIF 2.1.0, and PR Markdown report.
 * Pure ESM (Node.js, Cloudflare Workers & Browser compatible; zero node:* imports).
 */

import { auditMcpConfig, parseJsonc } from './scanner.mjs';
import { auditRulesText, aggregateRulesReports } from './rules-auditor.mjs';

export const MCP_CONFIG_FILE_PATTERNS = [
  /^(?:.*\/)?mcp\.json$/i,
  /^(?:.*\/)?\.mcp\.json$/i,
  /^(?:.*\/)?mcp-config\.json$/i,
  /^(?:.*\/)?claude_desktop_config\.json$/i,
  /^(?:.*\/)?opencode\.json$/i,
  /(?:^|\/)\.(?:cursor|vscode|windsurf|roo)\/mcp\.json$/i,
];

export function isMcpConfigFilePath(relPath) {
  const normalized = String(relPath ?? '').replace(/\\/g, '/').replace(/^\.\//, '');
  return MCP_CONFIG_FILE_PATTERNS.some((re) => re.test(normalized));
}

export function computeSecurityScore(summary) {
  const crit = Number(summary?.CRITICAL || 0);
  const high = Number(summary?.HIGH || 0);
  const med = Number(summary?.MEDIUM || 0);
  const low = Number(summary?.LOW || 0);
  const score = Math.max(0, 100 - crit * 30 - high * 15 - med * 5 - low * 1);
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';
  return { score, grade };
}

/**
 * Stateless multi-file repository bundle audit usable from CLI, Stdio MCP, HTTP API, or Cloudflare Workers.
 * @param {object} params
 * @param {Array<{path?: string, content: string|object}>} params.mcpConfigs
 * @param {Array<{path?: string, content: string}>} params.rulesFiles
 * @param {string} [params.targetName='.']
 * @param {number} [params.maxTokens=4000]
 */
export function auditRepoBundle({
  mcpConfigs = [],
  rulesFiles = [],
  targetName = '.',
  maxTokens = 4000,
} = {}) {
  const mcpReports = [];
  const unifiedFindings = [];

  for (const item of mcpConfigs) {
    const fileLabel = String(item?.path || item?.sourceName || 'mcp.json');
    let parsed;
    try {
      parsed = typeof item?.content === 'string' ? parseJsonc(item.content) : item?.content;
      if (!parsed || typeof parsed !== 'object') {
        throw new Error('MCP config did not parse to a JSON object.');
      }
    } catch (err) {
      const parseFinding = {
        category: 'mcp',
        file: fileLabel,
        line: 1,
        path: fileLabel,
        server: null,
        ruleId: 'MCP_PARSE_ERROR',
        severity: 'HIGH',
        message: `Failed to parse MCP JSON/JSONC config (${fileLabel}): ${err.message}`,
        remediation: 'Fix JSON/JSONC syntax errors so security checks can verify all MCP servers.',
      };
      mcpReports.push({
        source: fileLabel,
        serverCount: 0,
        summary: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, total: 1 },
        passed: false,
        findings: [parseFinding],
      });
      unifiedFindings.push(parseFinding);
      continue;
    }

    const report = auditMcpConfig(parsed, fileLabel);
    mcpReports.push(report);
    for (const f of report.findings) {
      unifiedFindings.push({
        category: 'mcp',
        file: fileLabel,
        line: 1,
        path: f.path,
        server: f.server,
        ruleId: f.ruleId,
        severity: f.severity,
        message: f.message,
        remediation: f.remediation,
      });
    }
  }

  const singleRulesReports = rulesFiles.map((item) =>
    auditRulesText(String(item?.content ?? ''), String(item?.path || item?.fileName || 'AGENTS.md'), {
      maxTokens,
    })
  );
  const rulesReport = aggregateRulesReports(singleRulesReports, targetName);

  for (const f of rulesReport.findings) {
    unifiedFindings.push({
      category: 'rules',
      file: f.file,
      line: f.line || 1,
      path: `${f.file}:${f.line || 1}`,
      server: null,
      ruleId: f.ruleId,
      ...(f.subRuleId ? { subRuleId: f.subRuleId } : {}),
      severity: f.severity,
      message: f.message,
      remediation: f.remediation,
    });
  }

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: unifiedFindings.length };
  for (const f of unifiedFindings) {
    if (summary[f.severity] !== undefined) summary[f.severity] += 1;
  }

  const { score, grade } = computeSecurityScore(summary);
  const totalServers = mcpReports.reduce((acc, r) => acc + (r.serverCount || 0), 0);

  return {
    target: targetName,
    version: '1.3.0',
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    securityScore: score,
    grade,
    counts: {
      mcpConfigFiles: mcpReports.length,
      mcpServers: totalServers,
      rulesFiles: rulesReport.fileCount,
    },
    contextTax: rulesReport.totals,
    summary,
    findings: unifiedFindings,
    mcpReports,
    rulesReport,
  };
}

export function repoReportToSarif(report) {
  const severityToLevel = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
  };

  const findings = report.findings || [];
  const uniqueRules = new Map();
  for (const f of findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.ruleId.replace(/_/g, ' ') },
        help: { text: f.remediation },
        properties: { securitySeverity: f.severity, category: f.category },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'MCPGuard',
            version: '1.3.0',
            informationUri: 'https://github.com/modelcontextprotocol',
            rules: [...uniqueRules.values()],
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: severityToLevel[f.severity] || 'warning',
          message: { text: `${f.message} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || report.target || '.' },
                region: { startLine: f.line || 1 },
              },
            },
          ],
          properties: {
            category: f.category,
            severity: f.severity,
            ...(f.server ? { server: f.server } : {}),
            ...(f.subRuleId ? { subRuleId: f.subRuleId } : {}),
          },
        })),
      },
    ],
  };
}

export function repoReportToMarkdown(report) {
  const statusBadge = report.passed ? 'PASS' : 'FAIL (exit 4)';
  const lines = [
    `## MCPGuard Repo Security Report — Grade **${report.grade}** (${report.securityScore}/100) · ${statusBadge}`,
    '',
    `- **Target**: \`${report.target}\``,
    `- **Scanned**: ${report.counts.mcpConfigFiles} MCP config(s) (${report.counts.mcpServers} server(s)) · ${report.counts.rulesFiles} Agent Rules/Skill file(s)`,
    `- **Agent Rules Context Tax**: ~${report.contextTax.estTokens.toLocaleString()} tokens (~$${report.contextTax.estUsdPer1kTurns.toFixed(2)} / 1k uncached turns)`,
    '',
    '| Severity | Count |',
    '| --- | ---: |',
    `| CRITICAL | ${report.summary.CRITICAL} |`,
    `| HIGH | ${report.summary.HIGH} |`,
    `| MEDIUM | ${report.summary.MEDIUM} |`,
    `| LOW | ${report.summary.LOW} |`,
    `| **Total** | **${report.summary.total}** |`,
  ];

  if (report.findings.length > 0) {
    lines.push('', '### Findings', '', '| Severity | Rule | Location | Detail |', '| --- | --- | --- | --- |');
    for (const f of report.findings.slice(0, 50)) {
      const safeMsg = String(f.message).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${f.path}\` | ${safeMsg} |`);
    }
    if (report.findings.length > 50) {
      lines.push('', `_Showing 50 of ${report.findings.length} findings. Run with \`--json\` or \`--sarif\` for full output._`);
    }
  } else {
    lines.push('', 'No security or Context Bloat issues detected.');
  }

  return lines.join('\n') + '\n';
}
