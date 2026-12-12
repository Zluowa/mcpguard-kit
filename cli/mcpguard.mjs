#!/usr/bin/env node
/**
 * mcpguard.mjs — Unified Zero-Dependency CLI, Stdio MCP Server & HTTP x402 Micro-API (v1.2.0)
 * 3-in-1 AI Agent Security & Cost Gate:
 *   - audit-mcp     : MCP config secret/Docker/JSONC/supply-chain auditor (exit 0/4)
 *   - audit-enonic  : Enonic XP MCP descriptor/controller contract preflight (exit 0/4)
 *   - audit-enonic-acceptance : Validate redacted Enonic production-acceptance evidence (exit 0/4)
 *   - audit-rules   : AI Agent rules file (AGENTS.md/CLAUDE.md/.cursorrules/SKILL.md) backdoor & Context Bloat auditor (exit 0/4)
 *   - circuit-break : Agent JSONL/JSON USD budget & ping-pong loop circuit breaker (exit 0/2/3)
 *   - init-k8s      : Generate Civo/Kubernetes CronJob budget guard manifest
 *   - mcp-server    : Native JSON-RPC 2.0 Stdio MCP Server (4 tools)
 *   - serve         : Local HTTP Micro-API + fail-closed x402 v2 Base USDC gate
 */

import fs from 'node:fs';
import path from 'node:path';
import { auditMcpConfig, sanitizeMcpConfig, toSarifReport, parseJsonc } from '../src/scanner.mjs';
import {
  auditRulesText,
  sanitizeRulesText,
  aggregateRulesReports,
  rulesReportToSarif,
  isRulesFilePath,
} from '../src/rules-auditor.mjs';
import {
  auditRepoBundle,
  isMcpConfigFilePath,
  repoReportToSarif,
  repoReportToMarkdown,
} from '../src/repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog, EXIT_CODES } from '../src/breaker.mjs';
import { startStdioMcpServer } from '../src/mcp-server.mjs';
import { startHttpServer } from '../src/http-server.mjs';
import {
  auditEnonicMcp,
  enonicReportToSarif,
  enonicReportToMarkdown,
  ENONIC_EXIT_CODES,
} from '../src/enonic-auditor.mjs';
import {
  validateEnonicAcceptanceEvidence,
  acceptanceReportToSarif,
  acceptanceReportToMarkdown,
  ENONIC_ACCEPTANCE_EXIT_CODES,
} from '../src/enonic-acceptance.mjs';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function discoverRulesFiles(rootDir) {
  const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);
  const found = [];
  function walk(dir, relPrefix = '') {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(full, rel);
      } else if (ent.isFile() && isRulesFilePath(rel)) {
        found.push({ full, rel });
      }
    }
  }
  walk(rootDir);
  return found.sort((a, b) => a.rel.localeCompare(b.rel));
}

function discoverRepoTargets(rootDir) {
  const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);
  const mcpFiles = [];
  const rulesFiles = [];
  function walk(dir, relPrefix = '') {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(full, rel);
      } else if (ent.isFile()) {
        if (isMcpConfigFilePath(rel)) mcpFiles.push({ full, rel });
        if (isRulesFilePath(rel)) rulesFiles.push({ full, rel });
      }
    }
  }
  walk(rootDir);
  mcpFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  rulesFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  return { mcpFiles, rulesFiles };
}

function renderK8sTemplate() {
  return `apiVersion: batch/v1
kind: CronJob
metadata:
  name: ai-agent-budget-guard
spec:
  schedule: "*/5 * * * *"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      backoffLimit: 0
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: mcpguard
              image: node:24-alpine
              command:
                - node
                - /opt/mcpguard/cli/mcpguard.mjs
                - circuit-break
                - /var/log/agent/runs.jsonl
                - --max-usd
                - "5.00"
                - --max-pingpong
                - "4"
              volumeMounts:
                - name: agent-logs
                  mountPath: /var/log/agent
                  readOnly: true
                - name: mcpguard-bin
                  mountPath: /opt/mcpguard
                  readOnly: true
          volumes:
            - name: agent-logs
              persistentVolumeClaim:
                claimName: agent-logs-pvc
            - name: mcpguard-bin
              configMap:
                name: mcpguard-kit
`;
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || cmd === 'help' || flags.help) {
    console.log(`mcpguard v1.3.0 — Zero-dependency AI Agent Security & Cost Gate (CLI, MCP Server & x402 API)

Commands:
  audit-repo <dir>       One-command repository audit: discovers all MCP configs & Agent Rules/SKILL.md files
                         and computes unified Security Score (0-100), Grade (A-F), SARIF 2.1.0 & PR Markdown
                         Options: --max-tokens <n>, --json, --sarif, --markdown
                         Exit code: 0 (clean/medium only), 4 (CRITICAL/HIGH findings)

  audit-mcp <path>       Audit mcp.json/JSONC for secrets, risky Docker/FS scopes & unpinned npx/uvx
                         Options: --json, --sarif, --sanitize <out.json>
                         Exit code: 0 (clean/medium only), 4 (CRITICAL/HIGH findings)

  audit-enonic <dir>     Audit Enonic XP /mcp/<group>/<group>.yaml|yml + .js contributions
                         for explicit allow policy, deterministic tool names, safe controller boundaries
                         and credential literals. Static only; no XP or network calls.
                         Options: --json, --sarif, --markdown
                         Exit code: 0 (clean/medium only), 4 (CRITICAL/HIGH findings)

  audit-enonic-acceptance <json>
                         Validate redacted Enonic production-acceptance evidence for audit logs,
                         fail-closed behavior, metrics, cluster/context isolation and OAuth checks.
                         Evidence-only; no XP start, network calls or active probing.
                         Options: --json, --sarif, --markdown
                         Exit code: 0 (all checks pass), 4 (review required), 1 (invalid JSON)

  audit-rules <path>     Audit AGENTS.md / CLAUDE.md / .cursorrules / SKILL.md (file or dir)
                         for invisible Unicode Tag/Bidi backdoors, secrets, dangerous exec & Context Bloat
                         Options: --max-tokens <n>, --json, --sarif, --sanitize <out-file>
                         Exit code: 0 (clean/bloat warning only), 4 (CRITICAL/HIGH findings)

  circuit-break <path>   Evaluate agent JSONL/JSON logs against USD/token caps & ping-pong loops
                         Options: --max-usd <n>, --max-tokens <n>, --max-pingpong <n>, --window-sec <n>, --json
                         Exit code: 0 (OK), 2 (budget tripped), 3 (loop tripped)

  init-k8s <dir>         Write a ready-to-use Kubernetes CronJob manifest for Civo/K8s clusters

  mcp-server             Run zero-dependency JSON-RPC 2.0 MCP Server over stdio (5 tools)

  serve                  Start HTTP Micro-API (+ /.well-known/x402, /openapi.json, /llms.txt & x402 Base USDC gate)
                         Options: --port <n>, --host <ip>, --public-base-url <url>, --x402-payto <0x...>, --x402-amount-usdc <atomic>, --x402-facilitator <url>`);
    process.exit(EXIT_CODES.OK);
  }

  if (cmd === 'audit-repo') {
    const target = positional[1] || '.';
    const maxTokens = flags['max-tokens'] !== undefined ? Number(flags['max-tokens']) : 4000;
    const stat = fs.statSync(target);
    if (!stat.isDirectory()) {
      console.error('Error: audit-repo requires a directory path');
      process.exit(EXIT_CODES.INVALID_INPUT);
    }
    const { mcpFiles, rulesFiles } = discoverRepoTargets(target);
    const report = auditRepoBundle({
      targetName: target,
      maxTokens,
      mcpConfigs: mcpFiles.map((f) => ({ path: f.rel, content: fs.readFileSync(f.full, 'utf8') })),
      rulesFiles: rulesFiles.map((f) => ({ path: f.rel, content: fs.readFileSync(f.full, 'utf8') })),
    });

    if (flags.sarif) {
      console.log(JSON.stringify(repoReportToSarif(report), null, 2));
    } else if (flags.markdown) {
      process.stdout.write(repoReportToMarkdown(report));
    } else if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `MCPGuard Repo Audit: ${report.target} | Grade ${report.grade} (${report.securityScore}/100) | Status=${report.passed ? 'PASS' : 'FAIL'}`
      );
      console.log(
        `Scanned: ${report.counts.mcpConfigFiles} MCP config(s) (${report.counts.mcpServers} server(s)), ${report.counts.rulesFiles} Rules/Skill file(s) (~${report.contextTax.estTokens.toLocaleString()} tokens)`
      );
      console.log(
        `Summary: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW}`
      );
      for (const f of report.findings) {
        console.log(`- [${f.severity}] ${f.ruleId} (${f.path}): ${f.message}`);
        console.log(`  Fix: ${f.remediation}`);
      }
    }
    process.exit(report.passed ? EXIT_CODES.OK : EXIT_CODES.SECURITY_VIOLATION);
  }

  if (cmd === 'audit-mcp') {
    const target = positional[1];
    if (!target) {
      console.error('Error: missing path to mcp.json');
      process.exit(EXIT_CODES.INVALID_INPUT);
    }
    const raw = fs.readFileSync(target, 'utf8');
    const parsed = parseJsonc(raw);
    const report = auditMcpConfig(parsed, path.basename(target));

    if (typeof flags.sanitize === 'string') {
      const safe = sanitizeMcpConfig(parsed);
      fs.writeFileSync(flags.sanitize, JSON.stringify(safe, null, 2) + '\n', 'utf8');
    }

    if (flags.sarif) {
      console.log(JSON.stringify(toSarifReport(report), null, 2));
    } else if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`MCP Security Audit: ${report.source} (${report.serverCount} servers)`);
      console.log(
        `Summary: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW} | Status=${report.passed ? 'PASS' : 'FAIL'}`
      );
      for (const f of report.findings) {
        console.log(`- [${f.severity}] ${f.ruleId} (${f.path}): ${f.message}`);
        console.log(`  Fix: ${f.remediation}`);
      }
    }
    process.exit(report.passed ? EXIT_CODES.OK : EXIT_CODES.SECURITY_VIOLATION);
  }

  if (cmd === 'audit-enonic') {
    const target = positional[1] || '.';
    let report;
    try {
      report = auditEnonicMcp(target);
    } catch (error) {
      console.error(`Error: ${error.message}`);
      process.exit(ENONIC_EXIT_CODES.INVALID_INPUT);
    }
    if (flags.sarif) {
      console.log(JSON.stringify(enonicReportToSarif(report), null, 2));
    } else if (flags.markdown) {
      process.stdout.write(enonicReportToMarkdown(report));
    } else if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `Enonic MCP preflight: ${report.target} | Status=${report.passed ? 'PASS' : 'FAIL'}`
      );
      console.log(
        `Scanned: ${report.counts.descriptors} descriptor(s), ${report.counts.controllers} controller(s)`
      );
      console.log(
        `Summary: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW}`
      );
      for (const item of report.findings) {
        console.log(`- [${item.severity}] ${item.ruleId} (${item.path}): ${item.message}`);
        console.log(`  Fix: ${item.remediation}`);
      }
    }
    process.exit(report.passed ? ENONIC_EXIT_CODES.OK : ENONIC_EXIT_CODES.SECURITY_VIOLATION);
  }

  if (cmd === 'audit-enonic-acceptance') {
    const target = positional[1];
    if (!target) {
      console.error('Error: missing JSON acceptance evidence path');
      process.exit(ENONIC_ACCEPTANCE_EXIT_CODES.INVALID_INPUT);
    }
    let evidence;
    try {
      evidence = JSON.parse(fs.readFileSync(target, 'utf8'));
    } catch (error) {
      console.error(`Error: invalid acceptance evidence JSON: ${error.message}`);
      process.exit(ENONIC_ACCEPTANCE_EXIT_CODES.INVALID_INPUT);
    }
    let report;
    try {
      report = validateEnonicAcceptanceEvidence(evidence);
    } catch (error) {
      console.error(`Error: ${error.message}`);
      process.exit(ENONIC_ACCEPTANCE_EXIT_CODES.INVALID_INPUT);
    }
    if (flags.sarif) {
      console.log(JSON.stringify(acceptanceReportToSarif(report), null, 2));
    } else if (flags.markdown) {
      process.stdout.write(acceptanceReportToMarkdown(report));
    } else if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Enonic MCP acceptance evidence: ${report.target} | Status=${report.passed ? 'PASS' : 'FAIL'}`);
      console.log(`Summary: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW}`);
      for (const check of report.checks) console.log(`- [${check.status.toUpperCase()}] ${check.id}: ${check.message}`);
      for (const item of report.findings) console.log(`  Finding: [${item.severity}] ${item.ruleId} (${item.path}): ${item.message}`);
    }
    process.exit(report.passed ? ENONIC_ACCEPTANCE_EXIT_CODES.OK : ENONIC_ACCEPTANCE_EXIT_CODES.SECURITY_VIOLATION);
  }

  if (cmd === 'audit-rules') {
    const target = positional[1];
    if (!target) {
      console.error('Error: missing path to rules file or directory');
      process.exit(EXIT_CODES.INVALID_INPUT);
    }
    const maxTokens = flags['max-tokens'] !== undefined ? Number(flags['max-tokens']) : 4000;
    const stat = fs.statSync(target);

    if (stat.isDirectory()) {
      const files = discoverRulesFiles(target);
      const reports = files.map((f) => auditRulesText(fs.readFileSync(f.full, 'utf8'), f.rel, { maxTokens }));
      const agg = aggregateRulesReports(reports, target);

      if (flags.sarif) {
        console.log(JSON.stringify(rulesReportToSarif(agg), null, 2));
      } else if (flags.json) {
        console.log(JSON.stringify(agg, null, 2));
      } else {
        console.log(
          `Agent Rules Audit: ${target} (${agg.fileCount} files | ~${agg.totals.estTokens.toLocaleString()} tokens | ~$${agg.totals.estUsdPer1kTurns.toFixed(2)}/1k turns)`
        );
        console.log(
          `Summary: CRITICAL=${agg.summary.CRITICAL} HIGH=${agg.summary.HIGH} MEDIUM=${agg.summary.MEDIUM} LOW=${agg.summary.LOW} | Status=${agg.passed ? 'PASS' : 'FAIL'}`
        );
        for (const f of agg.findings) {
          console.log(`- [${f.severity}] ${f.ruleId} (${f.file}:${f.line}): ${f.message}`);
          console.log(`  Fix: ${f.remediation}`);
        }
      }
      process.exit(agg.passed ? EXIT_CODES.OK : EXIT_CODES.SECURITY_VIOLATION);
    }

    const raw = fs.readFileSync(target, 'utf8');
    const report = auditRulesText(raw, path.basename(target), { maxTokens });

    if (typeof flags.sanitize === 'string') {
      fs.writeFileSync(flags.sanitize, sanitizeRulesText(raw), 'utf8');
    }

    if (flags.sarif) {
      console.log(JSON.stringify(rulesReportToSarif(report), null, 2));
    } else if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `Agent Rules Audit: ${report.file} (${report.metrics.lines} lines | ~${report.metrics.estTokens.toLocaleString()} tokens | ~$${report.metrics.estUsdPer1kTurns.toFixed(2)}/1k turns)`
      );
      console.log(
        `Summary: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW} | Status=${report.passed ? 'PASS' : 'FAIL'}`
      );
      for (const f of report.findings) {
        console.log(`- [${f.severity}] ${f.ruleId} (${f.file}:${f.line}): ${f.message}`);
        console.log(`  Fix: ${f.remediation}`);
      }
    }
    process.exit(report.passed ? EXIT_CODES.OK : EXIT_CODES.SECURITY_VIOLATION);
  }

  if (cmd === 'circuit-break') {
    const target = positional[1];
    if (!target) {
      console.error('Error: missing path to agent runs JSONL/JSON');
      process.exit(EXIT_CODES.INVALID_INPUT);
    }
    const raw = fs.readFileSync(target, 'utf8');
    const records = parseRunLog(raw);
    const report = evaluateCircuitBreaker(records, {
      maxUsd: flags['max-usd'] !== undefined ? Number(flags['max-usd']) : 5.0,
      maxTokens: flags['max-tokens'] !== undefined ? Number(flags['max-tokens']) : Infinity,
      maxPingPong: flags['max-pingpong'] !== undefined ? Number(flags['max-pingpong']) : 4,
      pingPongWindowSec: flags['window-sec'] !== undefined ? Number(flags['window-sec']) : 300,
    });

    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Circuit Breaker Status: ${report.status} (exit=${report.exitCode})`);
      console.log(
        `Totals: turns=${report.totals.turns} tokens=${report.totals.tokens.toLocaleString()} spend=$${report.totals.costUsd.toFixed(4)} (cap=$${report.totals.maxUsd.toFixed(2)})`
      );
      if (report.reasons.length) {
        for (const r of report.reasons) console.log(`- TRIP: ${r}`);
      }
      console.log('By Agent:');
      for (const a of report.byAgent) {
        console.log(`  * ${a.agent}: ${a.turns} turns | ${a.tokens.toLocaleString()} tokens | $${a.costUsd.toFixed(4)}`);
      }
    }
    process.exit(report.exitCode);
  }

  if (cmd === 'init-k8s') {
    const outDir = positional[1] || '.';
    fs.mkdirSync(outDir, { recursive: true });
    const outFile = path.join(outDir, 'k8s-agent-budget-guard.yaml');
    fs.writeFileSync(outFile, renderK8sTemplate(), 'utf8');
    console.log(`Wrote Kubernetes CronJob manifest: ${outFile}`);
    process.exit(EXIT_CODES.OK);
  }

  if (cmd === 'mcp-server') {
    startStdioMcpServer(process.stdin, process.stdout);
    return;
  }

  if (cmd === 'serve') {
    const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
    const port = flags.port !== undefined ? Number(flags.port) : 8787;
    const x402PayTo = typeof flags['x402-payto'] === 'string' ? flags['x402-payto'] : process.env.X402_PAY_TO || '';
    const x402AmountUsdc =
      typeof flags['x402-amount-usdc'] === 'string'
        ? flags['x402-amount-usdc']
        : process.env.X402_AMOUNT_USDC || '100000';
    const facilitatorUrl =
      typeof flags['x402-facilitator'] === 'string'
        ? flags['x402-facilitator']
        : process.env.X402_FACILITATOR_URL || '';

    const publicBaseUrl =
      typeof flags['public-base-url'] === 'string'
        ? flags['public-base-url']
        : process.env.PUBLIC_BASE_URL || '';

    const started = await startHttpServer({
      host,
      port,
      publicBaseUrl: publicBaseUrl || undefined,
      x402PayTo: x402PayTo || undefined,
      x402AmountUsdc,
      facilitatorUrl: facilitatorUrl || undefined,
      allowUnverifiedDev: Boolean(flags['allow-unverified-x402-dev']),
    });
    console.log(
      `MCPGuard HTTP API listening on http://${started.host}:${started.port} (x402=${Boolean(x402PayTo)})`
    );
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  process.exit(EXIT_CODES.INVALID_INPUT);
}

main().catch((err) => {
  console.error(`Fatal: ${err.message}`);
  process.exit(EXIT_CODES.INVALID_INPUT);
});
