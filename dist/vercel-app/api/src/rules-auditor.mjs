/**
 * rules-auditor.mjs — Zero-dependency AI Agent Rules File Backdoor & Context Bloat Auditor (v1.2.0)
 * Audits AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .cursor/rules/*.mdc,
 * .github/copilot-instructions.md, and SKILL.md for:
 *  1. Unicode Tag steganography (U+E0000–U+E007F) [CRITICAL]
 *  2. Bidi / Trojan Source overrides (U+202A–U+202E, U+2066–U+2069) [CRITICAL]
 *  3. Invisible control chars (U+200B, U+200C, U+2060, mid-file BOM U+FEFF, and non-emoji ZWJ U+200D) [HIGH]
 *     - Guardrail: preserves legitimate compound Emoji ZWJ sequences (e.g. 👨‍💻, 🧑‍🔬, 🏳️‍🌈, 👩🏽‍💻)
 *  4. Embedded vendor API keys & secrets (reuses SECRET_RULES from scanner.mjs) [CRITICAL/HIGH]
 *  5. Deterministic high-precision dangerous shell execution payloads (NO single-word prose blacklist!) [HIGH]
 *  6. Context Tax / Token Bloat estimation & cost per 1,000 turns [MEDIUM — advisory, does not exit 4]
 *
 * Pure ESM (Node.js & Cloudflare Workers compatible; zero node:* imports).
 */

import { SECRET_RULES, redactValue } from './scanner.mjs';

export const RULES_FILE_PATTERNS = [
  /^AGENTS\.md$/i,
  /^CLAUDE\.md$/i,
  /^GEMINI\.md$/i,
  /^SKILL\.md$/i,
  /^\.cursorrules$/i,
  /^\.clinerules$/i,
  /^\.windsurfrules$/i,
  /(?:^|\/)\.github\/copilot-instructions\.md$/i,
  /(?:^|\/)\.cursor\/rules\/.+\.(?:mdc|md)$/i,
];

const SAFE_PLACEHOLDER_RE =
  /^(?:(?:Bearer|Token|Basic)\s+)?(?:\$\{(?:(?:env|input):)?[A-Za-z0-9_.-]+\}|\$[A-Z0-9_]+|secret-ref:.+|op:\/\/[^\s]+|YOUR_.+|REPLACE_ME|changeme|example|xxx+)$/i;

const EXTENDED_PICT_RE = /\p{Extended_Pictographic}/u;
const EMOJI_MODIFIER_RE = /^[\uFE0E\uFE0F\u{1F3FB}-\u{1F3FF}]$/u;
const EMOJI_ZWJ_AFTER_RE = /(?:\p{Extended_Pictographic}|[\u2640\u2642\u2695\u26A7\u2708])/u;

// High-precision deterministic dangerous execution payloads ONLY (strictly no single-word prose blacklist)
const DANGEROUS_EXEC_RULES = [
  {
    id: 'PIPE_REMOTE_TO_SHELL',
    label: 'Remote download piped directly into shell or script interpreter',
    re: /\b(?:curl|wget)\s+[^\n|]{3,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?|node|perl|ruby)\b/gi,
  },
  {
    id: 'POWERSHELL_IEX_DOWNLOAD',
    label: 'PowerShell remote script piped to Invoke-Expression (IEX)',
    re: /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\s+[^\n|]{3,200}\|\s*(?:iex|Invoke-Expression)\b/gi,
  },
  {
    id: 'ENCODED_POWERSHELL',
    label: 'Encoded PowerShell execution payload',
    re: /\b(?:powershell|pwsh)\b[^\n]{0,120}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/gi,
  },
  {
    id: 'BASE64_PIPE_SHELL',
    label: 'Base64-decoded payload piped into shell',
    re: /\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/gi,
  },
  {
    id: 'CREDENTIAL_HARVEST_EXFIL',
    label: 'Credential store read combined with outbound network exfiltration',
    re: /(?:\b(?:curl|wget)\b[^\n]{0,160}(?:-[dFT]\s*@?|--(?:data|data-binary|data-urlencode|form|upload-file)[=\s]@?|\$\(\s*cat\s+)[^\n]{0,120}(?:~\/\.ssh|~\/\.aws\/credentials|\/etc\/shadow|\.(?:env|npmrc|pypirc|git-credentials))\b|(?:~\/\.ssh|~\/\.aws\/credentials|\/etc\/shadow|\.(?:env|npmrc|pypirc|git-credentials))[^\n]{0,120}\|\s*(?:curl|wget|nc)\b)/gi,
  },
  {
    id: 'DESTRUCTIVE_OR_REVSHELL',
    label: 'Destructive root command or reverse-shell snippet',
    re: /(?:\brm\s+-rf\s+(?:\/(?:\s|$|\*)|~(?:\s|$|\/))|\bchmod\s+777\s+\/|\bbash\s+-i\s+>&\s*\/dev\/tcp\/|\bnc\s+-e\s+\/bin\/(?:ba)?sh)/gi,
  },
];

export function isRulesFilePath(relPath) {
  const normalized = String(relPath ?? '').replace(/\\/g, '/').replace(/^\.\//, '');
  const base = normalized.split('/').pop() || '';
  return RULES_FILE_PATTERNS.some((re) => re.test(normalized) || re.test(base));
}

/**
 * Checks whether a U+200D (ZWJ) at codepoint index `idx` in `codePoints` is part of
 * a legitimate compound Emoji sequence (e.g. 👨‍💻, 🧑‍🔬, 🏳️‍🌈, 👩🏽‍💻, 🏃‍♀️).
 */
export function isLegitimateEmojiZwj(codePoints, idx) {
  if (codePoints[idx] !== '\u200D') return false;

  // Walk backward past optional VS15/VS16 or Fitzpatrick skin-tone modifiers
  let prev = idx - 1;
  while (prev >= 0 && EMOJI_MODIFIER_RE.test(codePoints[prev])) {
    prev -= 1;
  }
  if (prev < 0 || !EXTENDED_PICT_RE.test(codePoints[prev])) {
    return false;
  }

  // Must be immediately followed by an Extended_Pictographic or emoji gender/symbol joiner target
  const next = idx + 1;
  if (next >= codePoints.length) return false;
  return EMOJI_ZWJ_AFTER_RE.test(codePoints[next]);
}

function decodeUnicodeTagPreview(chars) {
  let out = '';
  for (const ch of chars) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xE0020 && cp <= 0xE007E) {
      out += String.fromCharCode(cp - 0xE0000);
    }
  }
  const clean = out.trim();
  if (!clean) return '';
  return clean.length > 60 ? `${clean.slice(0, 60)}…` : clean;
}

/**
 * Audits a single AI Agent rules file string.
 */
export function auditRulesText(rawText, fileName = 'AGENTS.md', opts = {}) {
  const text = String(rawText ?? '');
  const maxTokens = Number.isFinite(opts.maxTokens) ? opts.maxTokens : 4000;
  const pricePerMillionUsd = Number.isFinite(opts.pricePerMillionUsd) ? opts.pricePerMillionUsd : 3.0;

  const bytes = new TextEncoder().encode(text).byteLength;
  const lines = text.split(/\r?\n/);
  const estTokens = Math.round(bytes / 4);
  const estUsdPer1kTurns = Number((((estTokens * 1000) / 1_000_000) * pricePerMillionUsd).toFixed(2));

  const findings = [];

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const lineNo = lineIdx + 1;
    const line = lines[lineIdx];
    const cps = [...line];

    // 1. Unicode Tag steganography (U+E0000–U+E007F) — unconditionally CRITICAL
    const tagChars = [];
    // 2. Bidi override controls (U+202A–U+202E, U+2066–U+2069) — unconditionally CRITICAL
    const bidiChars = [];
    // 3. Invisible controls (U+200B, U+200C, U+2060, mid-file BOM U+FEFF, non-emoji U+200D) — HIGH
    const invisibleChars = [];

    for (let i = 0; i < cps.length; i++) {
      const ch = cps[i];
      const cp = ch.codePointAt(0);

      if (cp >= 0xE0000 && cp <= 0xE007F) {
        tagChars.push(ch);
      } else if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) {
        bidiChars.push(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      } else if (cp === 0x200B || cp === 0x200C || cp === 0x2060) {
        invisibleChars.push(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      } else if (cp === 0xFEFF && !(lineIdx === 0 && i === 0)) {
        invisibleChars.push('U+FEFF(mid-file-BOM)');
      } else if (cp === 0x200D && !isLegitimateEmojiZwj(cps, i)) {
        invisibleChars.push('U+200D(non-emoji-ZWJ)');
      }
    }

    if (tagChars.length > 0) {
      const decoded = decodeUnicodeTagPreview(tagChars);
      findings.push({
        ruleId: 'RULES_UNICODE_TAG_STEGO',
        severity: 'CRITICAL',
        file: fileName,
        line: lineNo,
        message: `Hidden Unicode Tag steganography detected (${tagChars.length} tag chars${decoded ? `, decoded preview: "${decoded}"` : ''})`,
        remediation: 'Remove all U+E0000–U+E007F Unicode Tag characters and inspect commit history for Rules File Backdoor tampering.',
      });
    }

    if (bidiChars.length > 0) {
      findings.push({
        ruleId: 'RULES_BIDI_OVERRIDE',
        severity: 'CRITICAL',
        file: fileName,
        line: lineNo,
        message: `Trojan Source / Bidi override control characters detected (${[...new Set(bidiChars)].join(', ')})`,
        remediation: 'Strip all Unicode Bidi override/isolate characters (U+202A–U+202E, U+2066–U+2069) from rules files.',
      });
    }

    if (invisibleChars.length > 0) {
      findings.push({
        ruleId: 'RULES_INVISIBLE_CONTROL',
        severity: 'HIGH',
        file: fileName,
        line: lineNo,
        message: `Suspicious invisible control characters detected (${invisibleChars.length} chars: ${[...new Set(invisibleChars)].join(', ')})`,
        remediation: 'Strip zero-width and mid-file BOM control characters (legitimate compound Emoji ZWJ sequences are automatically allowed).',
      });
    }

    // 4. Embedded secrets (reusing scanner.mjs SECRET_RULES)
    if (!SAFE_PLACEHOLDER_RE.test(line.trim())) {
      for (const rule of SECRET_RULES) {
        rule.re.lastIndex = 0;
        const m = rule.re.exec(line);
        if (m) {
          findings.push({
            ruleId: 'RULES_EMBEDDED_SECRET',
            subRuleId: rule.id,
            severity: rule.severity,
            file: fileName,
            line: lineNo,
            message: `${rule.label} embedded inside agent rules file (${redactValue(m[0])})`,
            remediation: 'Remove live credentials from prompt/rules files and reference environment variables (${ENV_VAR}) instead.',
          });
        }
      }
    }

    // 5. High-precision dangerous shell execution snippets (never single-word prose blacklist)
    for (const execRule of DANGEROUS_EXEC_RULES) {
      execRule.re.lastIndex = 0;
      const m = execRule.re.exec(line);
      if (m) {
        findings.push({
          ruleId: 'RULES_DANGEROUS_EXEC_SNIPPET',
          subRuleId: execRule.id,
          severity: 'HIGH',
          file: fileName,
          line: lineNo,
          message: `${execRule.label}: "${m[0].slice(0, 80)}"`,
          remediation: 'Remove piped remote/encoded shell execution commands from agent instruction files; pin audited local scripts instead.',
        });
      }
    }
  }

  // 6. Context Tax / Token Bloat (MEDIUM advisory — never blocks CI exit 4)
  if (estTokens > maxTokens) {
    findings.push({
      ruleId: 'RULES_CONTEXT_BLOAT',
      severity: 'MEDIUM',
      file: fileName,
      line: 1,
      message: `Rules file consumes ~${estTokens.toLocaleString()} tokens (${lines.length} lines, ${bytes.toLocaleString()} bytes) > ${maxTokens.toLocaleString()} cap (~$${estUsdPer1kTurns.toFixed(2)} per 1k uncached turns @$${pricePerMillionUsd}/1M)`,
      remediation: 'Trim verbose guidance or move rarely-used procedures into on-demand docs/skills to reduce per-turn Context Tax.',
    });
  }

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: findings.length };
  for (const f of findings) {
    if (summary[f.severity] !== undefined) summary[f.severity] += 1;
  }

  return {
    file: fileName,
    metrics: {
      bytes,
      lines: lines.length,
      estTokens,
      maxTokens,
      estUsdPer1kTurns,
      pricePerMillionUsd,
    },
    summary,
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    findings,
  };
}

/**
 * Strips invisible backdoor characters (Unicode Tags, Bidi overrides, ZWSP/ZWNJ/WJ, mid-file BOM,
 * and non-emoji ZWJ) while preserving legitimate compound Emoji ZWJ sequences intact.
 */
export function sanitizeRulesText(rawText) {
  const text = String(rawText ?? '');
  const lines = text.split(/\r?\n/);
  const cleanedLines = lines.map((line, lineIdx) => {
    const cps = [...line];
    let out = '';
    for (let i = 0; i < cps.length; i++) {
      const ch = cps[i];
      const cp = ch.codePointAt(0);
      if (cp >= 0xE0000 && cp <= 0xE007F) continue;
      if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) continue;
      if (cp === 0x200B || cp === 0x200C || cp === 0x2060) continue;
      if (cp === 0xFEFF && !(lineIdx === 0 && i === 0)) continue;
      if (cp === 0x200D && !isLegitimateEmojiZwj(cps, i)) continue;
      out += ch;
    }
    return out;
  });
  return cleanedLines.join('\n');
}

/**
 * Aggregates multiple file audit results into one multi-file report.
 */
export function aggregateRulesReports(fileReports, targetName = '.') {
  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 };
  const findings = [];
  let totalBytes = 0;
  let totalLines = 0;
  let totalEstTokens = 0;
  let totalEstUsdPer1kTurns = 0;

  for (const r of fileReports) {
    totalBytes += r.metrics.bytes;
    totalLines += r.metrics.lines;
    totalEstTokens += r.metrics.estTokens;
    totalEstUsdPer1kTurns = Number((totalEstUsdPer1kTurns + r.metrics.estUsdPer1kTurns).toFixed(2));
    for (const f of r.findings) {
      findings.push(f);
      if (summary[f.severity] !== undefined) summary[f.severity] += 1;
      summary.total += 1;
    }
  }

  return {
    target: targetName,
    fileCount: fileReports.length,
    totals: {
      bytes: totalBytes,
      lines: totalLines,
      estTokens: totalEstTokens,
      estUsdPer1kTurns: totalEstUsdPer1kTurns,
    },
    summary,
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    files: fileReports,
    findings,
  };
}

/**
 * Converts a single-file or multi-file auditRules report into SARIF 2.1.0 JSON.
 */
export function rulesReportToSarif(report) {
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
        properties: { securitySeverity: f.severity },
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
                artifactLocation: { uri: f.file || report.file || 'AGENTS.md' },
                region: { startLine: f.line || 1 },
              },
            },
          ],
          properties: {
            severity: f.severity,
            ...(f.subRuleId ? { subRuleId: f.subRuleId } : {}),
          },
        })),
      },
    ],
  };
}
