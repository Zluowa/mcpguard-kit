/**
 * Deterministic static checks for the Enonic XP MCP contribution contract.
 *
 * This is intentionally a preflight: it checks resource naming, descriptor
 * shape, controller boundaries and credential literals. It does not start XP,
 * call an MCP endpoint, exercise OAuth, or claim runtime isolation.
 */

import fs from 'node:fs';
import path from 'node:path';
import { SECRET_RULES } from './scanner.mjs';

export const ENONIC_EXIT_CODES = Object.freeze({
  OK: 0,
  INVALID_INPUT: 1,
  SECURITY_VIOLATION: 4,
});

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const RESOURCE_RE = /(?:^|[/\\])mcp[/\\]([^/\\]+)[/\\]([^/\\]+)\.(yaml|yml)$/i;
const SECRET_FIELD_RE = /(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization)/i;
const DANGEROUS_CONTROLLER_RE = /\b(?:child_process|spawn|execFile|eval|runAs|sudo)\b|\bprocess\.env\b|\bFunction\s*\(/;
const NETWORK_CONTROLLER_RE = /\b(?:fetch|XMLHttpRequest|WebSocket|http\.request|https\.request)\s*\(/i;

function finding({ ruleId, severity, path: findingPath, message, remediation }) {
  return { ruleId, severity, path: findingPath, message, remediation };
}

function addFinding(findings, data) {
  findings.push(finding(data));
}

function stripYamlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquote(value) {
  const text = String(value ?? '').trim();
  if (text.length >= 2 && ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'")))) {
    return text.slice(1, -1);
  }
  return text;
}

function parseDescriptorShape(raw) {
  const lines = String(raw ?? '').split(/\r?\n/).map(stripYamlComment);
  const topKeys = new Set();
  const tools = [];
  let inTools = false;
  let currentTool = null;
  let currentToolIndent = -1;
  let currentToolFieldIndent = -1;
  for (const [index, original] of lines.entries()) {
    const line = original.replace(/\s+$/, '');
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();
    const top = /^(allow|tools)\s*:\s*(.*)$/.exec(trimmed);
    if (indent === 0 && top) {
      topKeys.add(top[1]);
      inTools = top[1] === 'tools';
      currentTool = null;
      currentToolIndent = -1;
      currentToolFieldIndent = -1;
      continue;
    }
    if (inTools && /^-\s+name\s*:\s*/.test(trimmed)) {
      const value = trimmed.replace(/^-\s+name\s*:\s*/, '');
      currentTool = { name: unquote(value), line: index + 1, hasInputSchema: false };
      currentToolIndent = indent;
      currentToolFieldIndent = -1;
      tools.push(currentTool);
      continue;
    }
    if (inTools && currentTool && indent <= currentToolIndent && /^-\s+/.test(trimmed)) {
      currentTool = null;
      currentToolIndent = -1;
      currentToolFieldIndent = -1;
      continue;
    }
    if (inTools && currentTool && currentToolFieldIndent === -1 && indent > currentToolIndent) {
      currentToolFieldIndent = indent;
    }
    const directToolField = indent === currentToolFieldIndent;
    if (inTools && currentTool && directToolField && /^name\s*:\s*/.test(trimmed)) {
      currentTool.name = unquote(trimmed.replace(/^name\s*:\s*/, ''));
    }
    if (inTools && currentTool && directToolField && /^inputSchema\s*:/i.test(trimmed)) {
      currentTool.hasInputSchema = true;
    }
  }
  return { lines, topKeys, tools };
}

function scanSecrets(text, relPath, findings) {
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    if (rule.re.test(text)) {
      addFinding(findings, {
        ruleId: `ENONIC_${rule.id}`,
        severity: rule.severity,
        path: relPath,
        message: `Credential-like literal matches ${rule.label}; value is not included in this report.`,
        remediation: 'Use XP/secret-provider references and keep credentials outside descriptors and controllers.',
      });
    }
  }
}

function inspectDescriptor(relPath, group, stem, raw, findings) {
  const shape = parseDescriptorShape(raw);
  const base = relPath.replace(/\\/g, '/');
  if (stem !== group) {
    addFinding(findings, {
      ruleId: 'ENONIC_DESCRIPTOR_NAME', severity: 'HIGH', path: relPath,
      message: `Descriptor file stem "${stem}" must match its MCP group directory "${group}".`,
      remediation: `Rename the resource to mcp/${group}/${group}.yaml (or .yml).`,
    });
  }
  if (!shape.topKeys.has('allow')) {
    addFinding(findings, {
      ruleId: 'ENONIC_ALLOW_MISSING', severity: 'MEDIUM', path: base,
      message: 'Descriptor omits the optional top-level allow policy.',
      remediation: 'Declare an explicit allow list when the contribution needs iteration-2 access enforcement.',
    });
  } else if (/^\s*allow\s*:\s*(?:\*|all|true)\s*$/im.test(raw)) {
    addFinding(findings, {
      ruleId: 'ENONIC_ALLOW_WILDCARD', severity: 'HIGH', path: base,
      message: 'Descriptor uses a wildcard or boolean allow policy.',
      remediation: 'List the smallest explicit roles required by the contribution.',
    });
  }
  if (!shape.topKeys.has('tools')) {
    addFinding(findings, {
      ruleId: 'ENONIC_TOOLS_MISSING', severity: 'HIGH', path: base,
      message: 'Descriptor has no top-level tools list.',
      remediation: 'Declare standard MCP tool definitions under tools.',
    });
  } else if (shape.tools.length === 0) {
    addFinding(findings, {
      ruleId: 'ENONIC_TOOLS_EMPTY', severity: 'MEDIUM', path: base,
      message: 'Descriptor declares tools but no tool name was found.',
      remediation: 'Add at least one named tool or remove the unused descriptor.',
    });
  }
  const names = new Set();
  for (const tool of shape.tools) {
    if (!tool.name) {
      addFinding(findings, {
        ruleId: 'ENONIC_TOOL_NAME_MISSING', severity: 'HIGH', path: `${base}:${tool.line}`,
        message: 'Tool entry has no name.',
        remediation: 'Give every tool a stable local name for deterministic XP namespacing.',
      });
    } else if (names.has(tool.name)) {
      addFinding(findings, {
        ruleId: 'ENONIC_TOOL_DUPLICATE', severity: 'HIGH', path: `${base}:${tool.line}`,
        message: `Tool name "${tool.name}" is declared more than once in this group.`,
        remediation: 'Use unique local names; XP combines app, group and local name for the public name.',
      });
    } else {
      names.add(tool.name);
    }
    if (tool.name && !tool.hasInputSchema) {
      addFinding(findings, {
        ruleId: 'ENONIC_INPUT_SCHEMA_MISSING', severity: 'HIGH', path: `${base}:${tool.line}`,
        message: `Tool "${tool.name}" has no inputSchema declaration.`,
        remediation: 'Declare a standard MCP inputSchema for every tool so XP and clients can validate arguments explicitly.',
      });
    }
  }
  scanSecrets(raw, base, findings);
  if (SECRET_FIELD_RE.test(raw) && /:\s*[^${}\s][^\n]*/i.test(raw)) {
    addFinding(findings, {
      ruleId: 'ENONIC_SENSITIVE_LITERAL', severity: 'HIGH', path: base,
      message: 'Descriptor contains a value under a credential-like field.',
      remediation: 'Reference a secret by provider name; never put a password or token in a committed descriptor.',
    });
  }
}

function inspectController(relPath, raw, findings) {
  const base = relPath.replace(/\\/g, '/');
  const hasExecuteExport = /\bexports\.execute\s*=\s*(?:async\s+)?function\b/.test(raw)
    || /\bmodule\.exports\.execute\s*=\s*(?:async\s+)?function\b/.test(raw)
    || /\bexport\s+(?:async\s+)?function\s+execute\s*\(/.test(raw)
    || /\b(?:export\s+)?(?:const|let|var)\s+execute\s*=/.test(raw);
  if (!hasExecuteExport) {
    addFinding(findings, {
      ruleId: 'ENONIC_CONTROLLER_EXPORT', severity: 'HIGH', path: base,
      message: 'Controller does not expose the contract execute(name, args) entry point.',
      remediation: 'Export execute(name, args) and keep protocol adaptation in XP.',
    });
  }
  if (DANGEROUS_CONTROLLER_RE.test(raw)) {
    addFinding(findings, {
      ruleId: 'ENONIC_CONTROLLER_ESCAPE', severity: 'HIGH', path: base,
      message: 'Controller contains a process, shell, dynamic-code or admin-elevation escape.',
      remediation: 'Keep controllers side-effect bounded; do not elevate identity or execute arbitrary host commands.',
    });
  }
  if (NETWORK_CONTROLLER_RE.test(raw)) {
    addFinding(findings, {
      ruleId: 'ENONIC_CONTROLLER_NETWORK', severity: 'HIGH', path: base,
      message: 'Controller performs an outbound network call during tool execution.',
      remediation: 'Keep this preflight fixture credential-free and network-free; document authorized integration separately.',
    });
  }
  if (/\bhttp:\/\//i.test(raw)) {
    addFinding(findings, {
      ruleId: 'ENONIC_PLAINTEXT_HTTP', severity: 'HIGH', path: base,
      message: 'Controller contains a plaintext HTTP URL.',
      remediation: 'Use HTTPS for any explicitly authorized integration and keep it outside this fixture.',
    });
  }
  scanSecrets(raw, base, findings);
}

function walk(rootDir) {
  const files = [];
  function visit(dir, relPrefix = '') {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) visit(full, rel);
      else if (entry.isFile()) files.push({ full, rel: rel.replace(/\\/g, '/') });
    }
  }
  visit(rootDir);
  return files.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function discoverEnonicResources(rootDir) {
  const all = walk(rootDir);
  const descriptors = [];
  for (const file of all) {
    const match = RESOURCE_RE.exec(file.rel);
    if (!match) continue;
    descriptors.push({
      ...file,
      group: match[1],
      stem: match[2],
      ext: match[3].toLowerCase(),
      controller: all.find((candidate) => candidate.rel === file.rel.replace(/\.(?:yaml|yml)$/i, '.js')) ?? null,
    });
  }
  return { descriptors, all };
}

export function auditEnonicMcp(rootDir) {
  const absolute = path.resolve(rootDir);
  const stat = fs.statSync(absolute);
  if (!stat.isDirectory()) throw new Error('audit-enonic requires a directory path');
  const { descriptors } = discoverEnonicResources(absolute);
  const findings = [];
  let controllers = 0;
  for (const descriptor of descriptors) {
    const descriptorText = fs.readFileSync(descriptor.full, 'utf8');
    inspectDescriptor(descriptor.rel, descriptor.group, descriptor.stem, descriptorText, findings);
    if (!descriptor.controller) {
      addFinding(findings, {
        ruleId: 'ENONIC_CONTROLLER_MISSING', severity: 'HIGH', path: descriptor.rel,
        message: 'Descriptor has no colocated controller with the same stem.',
        remediation: `Add ${descriptor.rel.replace(/\.(?:yaml|yml)$/i, '.js')} exporting execute(name, args).`,
      });
    } else {
      controllers += 1;
      inspectController(descriptor.controller.rel, fs.readFileSync(descriptor.controller.full, 'utf8'), findings);
    }
  }
  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const item of findings) summary[item.severity] = (summary[item.severity] ?? 0) + 1;
  return {
    target: absolute,
    contract: 'enonic-xp-mcp-contribution-v1-static',
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    counts: { descriptors: descriptors.length, controllers },
    summary,
    findings,
    limitations: [
      'Static preflight only; it does not start Enonic XP or send MCP requests.',
      'OAuth/client interoperability, runtime audit logs, metrics and cluster/context isolation remain integration gates.',
    ],
  };
}

export function enonicReportToSarif(report) {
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
  const level = { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'mcpguard-enonic', version: '1.3.0', informationUri: 'https://github.com/Zluowa/mcpguard-kit', rules: [...rules.values()] } },
      results: report.findings.map((item) => ({
        ruleId: item.ruleId,
        level: level[item.severity] ?? 'warning',
        message: { text: item.message },
        locations: [{ physicalLocation: { artifactLocation: { uri: item.path } } }],
      })),
    }],
  };
}

export function enonicReportToMarkdown(report) {
  const lines = [
    `# Enonic MCP static preflight`,
    '',
    `- Status: **${report.passed ? 'PASS' : 'FAIL'}**`,
    `- Contract: \`${report.contract}\``,
    `- Descriptors: ${report.counts.descriptors}; controllers: ${report.counts.controllers}`,
    `- Findings: CRITICAL=${report.summary.CRITICAL} HIGH=${report.summary.HIGH} MEDIUM=${report.summary.MEDIUM} LOW=${report.summary.LOW}`,
    '',
  ];
  for (const item of report.findings) lines.push(`- **${item.severity} ${item.ruleId}** (${item.path}): ${item.message}`);
  lines.push('', '## Scope', '', ...report.limitations.map((item) => `- ${item}`), '');
  return lines.join('\n');
}
