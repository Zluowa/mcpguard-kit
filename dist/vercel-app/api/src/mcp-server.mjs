/**
 * mcp-server.mjs — Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 Stdio Server (v1.3.0)
 * Lets Claude Code, Cursor, Windsurf, Cline, or any MCP host call MCPGuard directly as tools:
 *   - audit_mcp_config
 *   - sanitize_mcp_config
 *   - audit_rules_file
 *   - audit_repo_bundle
 *   - evaluate_circuit_breaker
 */

import readline from 'node:readline';
import { auditMcpConfig, sanitizeMcpConfig, toSarifReport, parseJsonc } from './scanner.mjs';
import { auditRulesText, sanitizeRulesText, rulesReportToSarif } from './rules-auditor.mjs';
import { auditRepoBundle, repoReportToSarif, repoReportToMarkdown } from './repo-auditor.mjs';
import { evaluateCircuitBreaker, parseRunLog } from './breaker.mjs';
import { auditDependencies } from './deps-auditor.mjs';

export const MCP_TOOLS = [
  { name: 'audit_deps', description: 'Query OSV for live npm dependency vulnerabilities.', inputSchema: { type: 'object', properties: { packages: { type: 'array', items: { type: 'object' } } }, required: ['packages'] } },
  {
    name: 'audit_mcp_config',
    description:
      'Audit an MCP JSON/JSONC config (mcpServers/servers) for hardcoded vendor keys, high-entropy literals, plaintext HTTP, URL query tokens, unpinned npx/uvx/docker packages, dangerous shell/container flags, and broad/sensitive filesystem scopes.',
    inputSchema: {
      type: 'object',
      properties: {
        config: {
          description: 'Parsed MCP config object OR raw JSON/JSONC string.',
        },
        sourceName: {
          type: 'string',
          description: 'Optional filename label for the report (default: mcp.json).',
        },
        sarif: {
          type: 'boolean',
          description: 'If true, return SARIF 2.1.0 JSON alongside summary.',
        },
      },
      required: ['config'],
    },
  },
  {
    name: 'sanitize_mcp_config',
    description:
      'Replace hardcoded credentials across env, headers, URL query parameters, and args with safe ${ENV_VAR} placeholders without mutating already-safe placeholders.',
    inputSchema: {
      type: 'object',
      properties: {
        config: {
          description: 'Parsed MCP config object OR raw JSON/JSONC string.',
        },
      },
      required: ['config'],
    },
  },
  {
    name: 'audit_rules_file',
    description:
      'Audit an AI agent rules file (AGENTS.md, CLAUDE.md, .cursorrules, SKILL.md, copilot-instructions.md) for invisible Unicode Tag stego, Bidi overrides, non-emoji zero-width controls, embedded secrets, dangerous shell payloads, and Context Tax token bloat.',
    inputSchema: {
      type: 'object',
      properties: {
        content: {
          type: 'string',
          description: 'Raw UTF-8 text content of the rules file.',
        },
        fileName: {
          type: 'string',
          description: 'Filename label (default: AGENTS.md).',
        },
        maxTokens: {
          type: 'number',
          description: 'Advisory Context Bloat threshold in estimated tokens (default: 4000).',
        },
        sanitize: {
          type: 'boolean',
          description: 'If true, also return sanitizedContent with invisible backdoors stripped while preserving compound Emoji.',
        },
        sarif: {
          type: 'boolean',
          description: 'If true, include SARIF 2.1.0 report.',
        },
      },
      required: ['content'],
    },
  },
  {
    name: 'audit_repo_bundle',
    description:
      'Audit a repository bundle of MCP JSON/JSONC configs and AI Agent rules/SKILL.md files into one unified Security Score (0-100), Grade (A-F), SARIF 2.1.0, and PR Markdown report.',
    inputSchema: {
      type: 'object',
      properties: {
        targetName: { type: 'string', description: 'Repository or bundle label (default: .).' },
        mcpConfigs: {
          type: 'array',
          description: 'Array of { path, content } MCP config entries (content may be object or JSONC string).',
        },
        rulesFiles: {
          type: 'array',
          description: 'Array of { path, content } agent rules/SKILL.md entries.',
        },
        maxTokens: { type: 'number', description: 'Context Bloat advisory cap per rules file (default: 4000).' },
        sarif: { type: 'boolean', description: 'Include unified SARIF 2.1.0 JSON.' },
        markdown: { type: 'boolean', description: 'Include PR-ready Markdown report.' },
      },
    },
  },
  {
    name: 'evaluate_circuit_breaker',
    description:
      'Evaluate AI agent run logs (JSON array or JSONL string) against hard USD/token caps and sliding-window ping-pong loop thresholds, returning deterministic exit codes (0/2/3) and per-agent spend attribution.',
    inputSchema: {
      type: 'object',
      properties: {
        records: {
          type: 'array',
          description: 'Array of agent turn records.',
        },
        rawLog: {
          type: 'string',
          description: 'Raw JSONL or JSON array log string (alternative to records).',
        },
        maxUsd: { type: 'number', description: 'Hard USD cap (default: 5.0).' },
        maxTokens: { type: 'number', description: 'Optional hard total token cap.' },
        maxPingPong: { type: 'number', description: 'Unproductive wake turns limit in window (default: 4).' },
        pingPongWindowSec: { type: 'number', description: 'Sliding window length in seconds (default: 300).' },
      },
    },
  },
];

function parseConfigArg(raw) {
  if (typeof raw === 'string') return parseJsonc(raw);
  if (raw && typeof raw === 'object') return raw;
  throw new Error('Argument "config" must be a JSON object or JSON/JSONC string.');
}

export function executeToolCall(name, args = {}) {
  if (name === 'audit_deps') {
    // OSV is asynchronous; normalize its result to the same MCP tool
    // envelope used by every synchronous tool instead of leaking a raw
    // Promise/report to JSON-RPC callers.
    return auditDependencies(args.packages).then((report) => ({
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      structuredContent: report,
      isError: false,
    }));
  }
  if (name === 'audit_mcp_config') {
    const cfg = parseConfigArg(args.config);
    const report = auditMcpConfig(cfg, args.sourceName || 'mcp.json');
    const payload = args.sarif ? { report, sarif: toSarifReport(report) } : report;
    return {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      structuredContent: payload,
      isError: false,
    };
  }

  if (name === 'sanitize_mcp_config') {
    const cfg = parseConfigArg(args.config);
    const sanitized = sanitizeMcpConfig(cfg);
    const auditAfter = auditMcpConfig(sanitized, 'sanitized-mcp.json');
    const payload = { sanitized, auditAfter };
    return {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      structuredContent: payload,
      isError: false,
    };
  }

  if (name === 'audit_rules_file') {
    if (typeof args.content !== 'string') {
      throw new Error('Argument "content" must be a string.');
    }
    const report = auditRulesText(args.content, args.fileName || 'AGENTS.md', {
      maxTokens: args.maxTokens !== undefined ? Number(args.maxTokens) : 4000,
    });
    const payload = {
      ...report,
      ...(args.sanitize ? { sanitizedContent: sanitizeRulesText(args.content) } : {}),
      ...(args.sarif ? { sarif: rulesReportToSarif(report) } : {}),
    };
    return {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      structuredContent: payload,
      isError: false,
    };
  }

  if (name === 'audit_repo_bundle') {
    const mcpConfigs = Array.isArray(args.mcpConfigs) ? args.mcpConfigs : [];
    const rulesFiles = Array.isArray(args.rulesFiles) ? args.rulesFiles : [];
    const report = auditRepoBundle({
      mcpConfigs,
      rulesFiles,
      targetName: args.targetName || '.',
      maxTokens: args.maxTokens !== undefined ? Number(args.maxTokens) : 4000,
    });
    const payload = {
      ...report,
      ...(args.sarif ? { sarif: repoReportToSarif(report) } : {}),
      ...(args.markdown ? { markdown: repoReportToMarkdown(report) } : {}),
    };
    return {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      structuredContent: payload,
      isError: false,
    };
  }

  if (name === 'evaluate_circuit_breaker') {
    const records = Array.isArray(args.records)
      ? args.records
      : typeof args.rawLog === 'string'
        ? parseRunLog(args.rawLog)
        : null;
    if (!records) {
      throw new Error('Provide either "records" (array) or "rawLog" (JSONL/JSON string).');
    }
    const report = evaluateCircuitBreaker(records, {
      maxUsd: args.maxUsd !== undefined ? Number(args.maxUsd) : 5.0,
      maxTokens: args.maxTokens !== undefined ? Number(args.maxTokens) : Infinity,
      maxPingPong: args.maxPingPong !== undefined ? Number(args.maxPingPong) : 4,
      pingPongWindowSec: args.pingPongWindowSec !== undefined ? Number(args.pingPongWindowSec) : 300,
    });
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      structuredContent: report,
      isError: false,
    };
  }

  return null;
}

export function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
  const method = msg.method;

  if (!hasId) return null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'mcpguard-loopbreaker', version: '1.3.0' },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id: msg.id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: msg.id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments || {};
    try {
      const result = executeToolCall(toolName, toolArgs);
      if (result && typeof result.then === 'function') return result.then((value) => ({ jsonrpc: '2.0', id: msg.id, result: value }));
      if (!result) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: `Unknown tool: ${toolName}` },
        };
      }
      return { jsonrpc: '2.0', id: msg.id, result };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          content: [{ type: 'text', text: `Error: ${err.message}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startStdioMcpServer(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      output.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${err.message}` },
        }) + '\n'
      );
      return;
    }
    const resp = handleJsonRpcMessage(parsed);
    if (resp && typeof resp.then === 'function') resp.then((value) => output.write(JSON.stringify(value) + '\n'));
    else if (resp) output.write(JSON.stringify(resp) + '\n');
  });
  return rl;
}
