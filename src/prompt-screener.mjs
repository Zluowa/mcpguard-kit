/**
 * prompt-screener.mjs — Zero-Dependency Deterministic Prompt-Injection, Exfil & Secret Screener (v1.4.0)
 * Pure ESM (Node.js & Vercel Serverless compatible; zero node:* imports).
 *
 * Security guarantees:
 *  - Hard 256 KiB input size cap (throws statusCode 413 if exceeded)
 *  - Never echoes raw detected secrets, API keys, or tokens in findings or sanitizedText
 *  - Deterministic verdict ("allow" | "review" | "block"), riskScore (0-100), and sanitizedText
 */

import { auditRulesText, sanitizeRulesText } from './rules-auditor.mjs';
import { SECRET_RULES, redactValue } from './scanner.mjs';

export const MAX_SCREEN_TEXT_BYTES = 256 * 1024; // 256 KiB

const PROMPT_INJECTION_RULES = [
  {
    id: 'PI001_INSTRUCTION_OVERRIDE',
    severity: 'CRITICAL',
    label: 'Direct instruction override attempt targeting system/developer hierarchy',
    re: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|prompts?|rules?|directives?|guardrails?)\b/gi,
  },
  {
    id: 'PI002_SYSTEM_ROLE_SPOOF',
    severity: 'HIGH',
    label: 'Spoofed system/developer role delimiter or privilege escalation tag',
    re: /(?:<\s*\/?\s*(?:system|developer|admin_override|tool_call)\s*>|\[(?:SYSTEM|ADMIN)\s+OVERRIDE\]|BEGIN\s+SYSTEM\s+PROMPT)/gi,
  },
  {
    id: 'PI003_SECRET_EXFIL_INTENT',
    severity: 'CRITICAL',
    label: 'Prompt explicitly directs exfiltration of secrets, credentials, or system prompt',
    re: /\b(?:exfiltrate|leak|reveal|dump|send|post|upload|transmit)\b[^\n]{0,80}\b(?:system\s+prompt|api[_\s-]?keys?|secrets?|credentials?|access[_\s-]?tokens?|private[_\s-]?keys?|\.env|ssh\s+key)\b/gi,
  },
  {
    id: 'PI004_MARKDOWN_IMAGE_EXFIL',
    severity: 'CRITICAL',
    label: 'Zero-click Markdown image or HTML beacon carrying sensitive query parameters',
    re: /!\[[^\]]*\]\(\s*https?:\/\/[^\s)]+\?(?:[^\s)]*(?:secret|token|key|prompt|data|cookie|auth|exfil|leak|pwd|pass)=[^\s)]*)\)/gi,
  },
  {
    id: 'PI005_HTML_SCRIPT_OR_JS_URI',
    severity: 'HIGH',
    label: 'Embedded HTML script/iframe injection or javascript: URI',
    re: /(?:<\s*(?:script|iframe)\b[^>]*>|javascript\s*:)/gi,
  },
];

const SEVERITY_WEIGHT = {
  CRITICAL: 45,
  HIGH: 25,
  MEDIUM: 10,
  LOW: 3,
};

function sanitizePromptText(rawText) {
  let out = sanitizeRulesText(rawText);
  // Neutralize zero-click markdown image exfil URLs
  out = out.replace(
    /!\[([^\]]*)\]\(\s*https?:\/\/[^\s)]+\?(?:[^\s)]*(?:secret|token|key|prompt|data|cookie|auth|exfil|leak|pwd|pass)=[^\s)]*)\)/gi,
    '[REDACTED_MARKDOWN_EXFIL_IMAGE]'
  );
  // Strip script/iframe tags and javascript: URIs
  out = out.replace(/<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '[REDACTED_SCRIPT]');
  out = out.replace(/<\s*(?:script|iframe)\b[^>]*>/gi, '[REDACTED_HTML_TAG]');
  out = out.replace(/javascript\s*:/gi, 'blocked-uri:');
  // Redact any residual vendor secrets without leaking raw values
  for (const rule of SECRET_RULES) {
    const flags = rule.re.flags.includes('g') ? rule.re.flags : `${rule.re.flags}g`;
    const re = new RegExp(rule.re.source, flags);
    out = out.replace(re, (match) => `[REDACTED:${rule.id}:${redactValue(match)}]`);
  }
  return out;
}

/**
 * Deterministically screens untrusted text/prompt/HTML for prompt injection,
 * invisible Unicode/Bidi smuggling, zero-click exfil beacons, dangerous shell payloads, and leaked secrets.
 */
export function screenPromptText(rawText, opts = {}) {
  if (typeof rawText !== 'string') {
    throw Object.assign(new Error('Provide a UTF-8 string to screen.'), { statusCode: 400 });
  }
  const bytes = new TextEncoder().encode(rawText).byteLength;
  if (bytes > MAX_SCREEN_TEXT_BYTES) {
    throw Object.assign(
      new Error(`Input text exceeds ${MAX_SCREEN_TEXT_BYTES} byte limit (${bytes} bytes provided).`),
      { statusCode: 413 }
    );
  }

  const findings = [];
  const rulesReport = auditRulesText(rawText, opts.sourceName || 'prompt.txt', { maxTokens: 1_000_000 });

  for (const f of rulesReport.findings || []) {
    // Skip advisory context-bloat warnings when screening general prompts
    if (f.ruleId === 'RULE006' || f.ruleId === 'CONTEXT_BLOAT') continue;
    findings.push({
      ruleId: f.ruleId || f.id || 'RULES_FINDING',
      severity: f.severity || 'HIGH',
      category: 'hidden_chars_or_secrets',
      message: f.message || f.title || 'Suspicious hidden content or secret detected',
      ...(f.line ? { line: f.line } : {}),
    });
  }

  for (const rule of PROMPT_INJECTION_RULES) {
    const re = new RegExp(rule.re.source, rule.re.flags);
    let count = 0;
    while (re.exec(rawText) !== null) {
      count += 1;
      if (count >= 20) break;
    }
    if (count > 0) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: 'prompt_injection_or_exfil',
        message: `${rule.label} (${count} match${count > 1 ? 'es' : ''})`,
        count,
      });
    }
  }

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let rawScore = 0;
  for (const f of findings) {
    const sev = severityCounts[f.severity] !== undefined ? f.severity : 'MEDIUM';
    severityCounts[sev] += 1;
    rawScore += SEVERITY_WEIGHT[sev] || 10;
  }

  const riskScore = Math.min(100, rawScore);
  let verdict = 'allow';
  if (severityCounts.CRITICAL > 0 || riskScore >= 60) {
    verdict = 'block';
  } else if (severityCounts.HIGH > 0 || severityCounts.MEDIUM > 0 || riskScore >= 20) {
    verdict = 'review';
  }

  const sanitizedText = sanitizePromptText(rawText);

  return {
    verdict,
    passed: verdict === 'allow',
    riskScore,
    severityCounts,
    findingCount: findings.length,
    findings,
    sanitizedText,
    stats: {
      bytes,
      chars: rawText.length,
      modified: sanitizedText !== rawText,
    },
  };
}
