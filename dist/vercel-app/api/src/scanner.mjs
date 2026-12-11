/**
 * scanner.mjs — Zero-dependency MCP Configuration Security & Secret Auditor (v1.1.0)
 * Audits Claude Desktop / Cursor / Windsurf / VS Code / Cline / OpenMausBot mcpServers JSON/JSONC configs
 * for hardcoded credentials, high-entropy secrets, dangerous shell/Docker/filesystem scopes,
 * and unpinned remote execution risks. Pure ESM (Node.js & Cloudflare Workers compatible).
 */

export const SECRET_RULES = [
  { id: 'ANTHROPIC_KEY', severity: 'CRITICAL', label: 'Anthropic API Key', re: /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'OPENAI_KEY', severity: 'CRITICAL', label: 'OpenAI API Key', re: /\bsk-(?!ant-)(?:proj-|live-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'GITHUB_PAT', severity: 'CRITICAL', label: 'GitHub Personal Access Token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { id: 'AWS_ACCESS_KEY', severity: 'CRITICAL', label: 'AWS Access Key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'STRIPE_SECRET', severity: 'CRITICAL', label: 'Stripe Live/Test Secret Key', re: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  { id: 'SLACK_TOKEN', severity: 'CRITICAL', label: 'Slack Bot/User Token', re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  { id: 'GOOGLE_API_KEY', severity: 'HIGH', label: 'Google / Gemini API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'PRIVATE_KEY_BLOCK', severity: 'CRITICAL', label: 'PEM Private Key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { id: 'BEARER_LITERAL', severity: 'HIGH', label: 'Hardcoded Bearer Token', re: /Bearer\s+(?!\$\{)(?!secret-ref:)(?!op:\/\/)[A-Za-z0-9._-]{20,}/g },
  { id: 'DB_CONN_CREDS', severity: 'CRITICAL', label: 'Database URL With Inline Password', re: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s/]+@[^\s"']+/gi },
];

const SENSITIVE_ENV_KEY_RE = /(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL)/i;
const SAFE_PLACEHOLDER_RE =
  /^(?:(?:Bearer|Token|Basic)\s+)?(?:\$\{(?:(?:env|input):)?[A-Za-z0-9_.-]+\}|\$[A-Z0-9_]+|secret-ref:.+|op:\/\/[^\s]+|YOUR_.+|REPLACE_ME|changeme|example|xxx+)$/i;
const DANGEROUS_CMD_RE = /\b(?:sudo|rm\s+-rf|curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|powershell.*-enc|eval\s*\(|chmod\s+777)\b/i;
const BROAD_PATH_SET = new Set([
  '/',
  '/*',
  '~',
  '$HOME',
  '%USERPROFILE%',
  'C:\\',
  'C:/',
  'D:\\',
  'D:/',
  '/etc',
  '/root',
  '/var',
  '/home',
  '/Users',
]);
const SENSITIVE_FS_RE =
  /(?:^|[\\/])(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config[\\/]gcloud|\.azure|\.npmrc|\.pypirc|\.git-credentials)(?:$|[\\/])|^\/etc\/(?:shadow|passwd)$|^\/var\/run\/docker\.sock$/i;
const QUERY_SECRET_PARAM_RE = /^(?:key|api_key|apikey|token|access_token|secret|auth|password)$/i;

const DOCKER_VALUE_FLAGS = new Set([
  '-e', '--env', '--env-file',
  '-v', '--volume', '--mount',
  '-p', '--publish',
  '-w', '--workdir',
  '-u', '--user',
  '--name', '--network', '--net', '--entrypoint',
  '--platform', '--cap-add', '--cap-drop',
  '-l', '--label', '--restart',
  '-m', '--memory', '--cpus',
  '--add-host', '-h', '--hostname', '--ip',
  '--log-driver', '--log-opt', '--security-opt',
  '--tmpfs', '--ulimit', '--device', '--pull', '--pid', '--ipc', '--uts',
]);
const FLOATING_DOCKER_TAGS = new Set(['latest', 'main', 'master', 'edge', 'nightly', 'dev', 'canary']);

/**
 * Zero-dependency string-aware JSONC parser.
 * Safely strips // line comments, /* block comments * /, and trailing commas before } or ]
 * while preserving URLs (https://...) and comment-like tokens inside string literals.
 */
export function parseJsonc(rawText) {
  const input = String(rawText ?? '');
  let noComments = '';
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inString) {
      noComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < input.length && input[i] !== '\n') i++;
      if (i < input.length) noComments += '\n';
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < input.length && !(input[i] === '*' && input[i + 1] === '/')) {
        if (input[i] === '\n') noComments += '\n';
        i++;
      }
      i += 1; // skip closing '/'
      continue;
    }

    noComments += ch;
  }

  // Strip trailing commas outside string literals
  let cleaned = '';
  inString = false;
  escaped = false;
  for (let i = 0; i < noComments.length; i++) {
    const ch = noComments[i];
    if (inString) {
      cleaned += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j])) j++;
      if (noComments[j] === '}' || noComments[j] === ']') {
        continue; // drop trailing comma
      }
    }
    cleaned += ch;
  }

  return JSON.parse(cleaned);
}

function normalizePathToken(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '';
  if (trimmed === '/' || trimmed === '/*' || /^[A-Za-z]:[\\/]$/.test(trimmed)) {
    return trimmed;
  }
  return trimmed.replace(/[\\/]+$/, '');
}

function classifyPathRisk(rawPath) {
  const trimmed = String(rawPath ?? '').trim();
  if (!trimmed) return null;
  const norm = normalizePathToken(trimmed);
  if (SENSITIVE_FS_RE.test(norm) || SENSITIVE_FS_RE.test(trimmed)) {
    return {
      ruleId: 'SENSITIVE_FS_MOUNT',
      severity: 'CRITICAL',
      message: `MCP server granted access to sensitive credential/system path: "${trimmed}"`,
      remediation: 'Never expose SSH/cloud credential directories or Docker sockets to an MCP server; scope to a dedicated project directory.',
    };
  }
  if (BROAD_PATH_SET.has(norm) || BROAD_PATH_SET.has(trimmed)) {
    return {
      ruleId: 'OVERBROAD_FS_ROOT',
      severity: 'HIGH',
      message: `MCP server granted overly broad filesystem scope: "${trimmed}"`,
      remediation: 'Scope filesystem MCP servers to a dedicated project subdirectory with least-privilege permissions.',
    };
  }
  return null;
}

function extractDockerMountHostPath(spec) {
  const s = String(spec ?? '').trim();
  if (!s) return '';
  // --mount type=bind,source=/...,target=/...
  if (/(?:^|,)source=|src=/i.test(s)) {
    const m = /(?:^|,)(?:source|src)=([^,]+)/i.exec(s);
    return m ? m[1].trim() : '';
  }
  // -v C:\path:/dest or -v /:/host or -v ~/.ssh:/root/.ssh:ro
  if (/^[A-Za-z]:[\\/]/.test(s)) {
    const idx = s.indexOf(':', 2);
    return idx === -1 ? s : s.slice(0, idx);
  }
  const idx = s.indexOf(':');
  return idx === -1 ? s : s.slice(0, idx);
}

function auditDockerInvocation(name, args, findings) {
  const runIdx = args.indexOf('run');
  if (runIdx === -1) return;

  let imageToken = null;
  for (let i = runIdx + 1; i < args.length; i++) {
    const tok = args[i];
    if (!tok) continue;

    if (tok === '--privileged' || tok === '--network=host' || tok === '--net=host' || tok === '--pid=host') {
      findings.push({
        ruleId: 'DOCKER_PRIVILEGED_MODE',
        severity: 'CRITICAL',
        server: name,
        path: `mcpServers.${name}.args`,
        message: `Docker MCP container runs with dangerous privilege/host-namespace flag "${tok}"`,
        remediation: 'Drop --privileged and host namespace flags; run container with --read-only and least privileges.',
      });
      continue;
    }

    if (/^--cap-add=(?:SYS_ADMIN|ALL)$/i.test(tok)) {
      findings.push({
        ruleId: 'DOCKER_PRIVILEGED_MODE',
        severity: 'CRITICAL',
        server: name,
        path: `mcpServers.${name}.args`,
        message: `Docker MCP container adds dangerous Linux capability "${tok}"`,
        remediation: 'Remove --cap-add=SYS_ADMIN/ALL and run with minimal Linux capabilities.',
      });
      continue;
    }

    if (tok === '--cap-add' && args[i + 1]) {
      const cap = args[i + 1];
      if (/^(?:SYS_ADMIN|ALL)$/i.test(cap)) {
        findings.push({
          ruleId: 'DOCKER_PRIVILEGED_MODE',
          severity: 'CRITICAL',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Docker MCP container adds dangerous Linux capability "--cap-add ${cap}"`,
          remediation: 'Remove --cap-add SYS_ADMIN/ALL and run with minimal Linux capabilities.',
        });
      }
      i += 1;
      continue;
    }

    if ((tok === '--network' || tok === '--net' || tok === '--pid') && args[i + 1]) {
      const val = args[i + 1];
      if (val === 'host') {
        findings.push({
          ruleId: 'DOCKER_PRIVILEGED_MODE',
          severity: 'CRITICAL',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Docker MCP container uses host namespace "${tok} host"`,
          remediation: 'Use isolated bridge/none container networking and PID namespaces.',
        });
      }
      i += 1;
      continue;
    }

    // Volume / mount host-path risk check
    let mountSpec = null;
    if ((tok === '-v' || tok === '--volume' || tok === '--mount') && args[i + 1]) {
      mountSpec = args[i + 1];
      i += 1;
    } else if (/^(?:--volume|--mount)=/.test(tok)) {
      mountSpec = tok.slice(tok.indexOf('=') + 1);
    }

    if (mountSpec !== null) {
      const hostPath = extractDockerMountHostPath(mountSpec);
      const risk = classifyPathRisk(hostPath);
      if (risk) {
        findings.push({
          ruleId: 'DOCKER_HOST_FS_MOUNT',
          severity: 'CRITICAL',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Docker MCP container mounts sensitive or overly broad host path "${hostPath}" (${mountSpec})`,
          remediation: 'Bind-mount only a dedicated project subdirectory with :ro whenever possible.',
        });
      }
      continue;
    }

    if (DOCKER_VALUE_FLAGS.has(tok)) {
      i += 1; // skip value of known flag
      continue;
    }

    if (tok.startsWith('-')) {
      continue;
    }

    // First positional token after `docker run [flags]` is the container image
    if (!imageToken) {
      imageToken = tok;
      break;
    }
  }

  if (imageToken) {
    const hasDigest = /@sha256:[a-f0-9]{64}$/i.test(imageToken);
    if (!hasDigest) {
      const lastSlash = imageToken.lastIndexOf('/');
      const colonIdx = imageToken.indexOf(':', lastSlash + 1);
      const tag = colonIdx === -1 ? '' : imageToken.slice(colonIdx + 1).toLowerCase();
      if (!tag || FLOATING_DOCKER_TAGS.has(tag)) {
        findings.push({
          ruleId: 'DOCKER_UNPINNED_IMAGE',
          severity: 'MEDIUM',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Docker MCP image "${imageToken}" is unpinned or uses floating tag "${tag || 'implicit :latest'}"`,
          remediation: `Pin an explicit immutable version tag or digest (e.g. "${imageToken.split(':')[0]}@sha256:<digest>").`,
        });
      }
    }
  }
}

export function shannonEntropy(str) {
  if (!str || str.length < 16) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(2));
}

export function redactValue(val) {
  const s = String(val);
  if (s.length <= 8) return '***';
  return `${s.slice(0, 4)}…${s.slice(-4)}`;
}

function scanStringForSecrets(text, serverName, fieldPath, findings) {
  if (typeof text !== 'string' || !text.trim()) return;
  if (SAFE_PLACEHOLDER_RE.test(text.trim())) return;

  let matchedRule = false;
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    const m = rule.re.exec(text);
    if (m) {
      matchedRule = true;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        server: serverName,
        path: fieldPath,
        message: `${rule.label} hardcoded in MCP config (${redactValue(m[0])})`,
        remediation: `Move credential out of mcp.json and reference an environment variable (\${ENV_VAR}) or secret manager.`,
      });
    }
  }

  // Sensitive env/header key with literal non-placeholder value
  const keyTail = fieldPath.split('.').pop() || '';
  if (!matchedRule && SENSITIVE_ENV_KEY_RE.test(keyTail) && text.length >= 12) {
    const entropy = shannonEntropy(text);
    if (entropy >= 3.3 || text.length >= 20) {
      findings.push({
        ruleId: 'HARDCODED_SENSITIVE_ENV',
        severity: 'HIGH',
        server: serverName,
        path: fieldPath,
        message: `Sensitive field "${keyTail}" contains literal value (entropy=${entropy}, value=${redactValue(text)})`,
        remediation: `Replace literal value with a secret reference or runtime environment injection.`,
      });
    }
  }
}

export function auditMcpConfig(configObj, sourceName = 'mcp.json') {
  const findings = [];
  const servers = configObj?.mcpServers || configObj?.servers || configObj?.mcp?.servers || null;

  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
    return {
      source: sourceName,
      serverCount: 0,
      summary: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 },
      passed: true,
      findings: [],
      warning: 'No mcpServers / servers object detected in JSON.',
    };
  }

  const serverNames = Object.keys(servers);
  for (const name of serverNames) {
    const cfg = servers[name];
    if (!cfg || typeof cfg !== 'object') continue;

    // 1. Scan env & headers for secrets
    if (cfg.env && typeof cfg.env === 'object') {
      for (const [k, v] of Object.entries(cfg.env)) {
        scanStringForSecrets(String(v ?? ''), name, `mcpServers.${name}.env.${k}`, findings);
      }
    }
    if (cfg.headers && typeof cfg.headers === 'object') {
      for (const [k, v] of Object.entries(cfg.headers)) {
        scanStringForSecrets(String(v ?? ''), name, `mcpServers.${name}.headers.${k}`, findings);
      }
    }

    // 2. Check remote URL transport security & inline query tokens
    if (typeof cfg.url === 'string') {
      scanStringForSecrets(cfg.url, name, `mcpServers.${name}.url`, findings);
      if (/^http:\/\//i.test(cfg.url) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?/i.test(cfg.url)) {
        findings.push({
          ruleId: 'INSECURE_HTTP_TRANSPORT',
          severity: 'HIGH',
          server: name,
          path: `mcpServers.${name}.url`,
          message: `Remote MCP server uses plaintext HTTP (${cfg.url})`,
          remediation: 'Switch remote MCP endpoint to HTTPS/TLS.',
        });
      }
      if (/[?&](?:key|api_key|apikey|token|access_token|secret|auth)=(?!\$\{)[^&]{8,}/i.test(cfg.url)) {
        findings.push({
          ruleId: 'URL_QUERY_SECRET',
          severity: 'CRITICAL',
          server: name,
          path: `mcpServers.${name}.url`,
          message: 'Secret/API key embedded in MCP URL query string',
          remediation: 'Move credentials to encrypted request headers or OAuth flow; never place secrets in query strings.',
        });
      }
    }

    // 3. Check command & args for dangerous patterns, unpinned npx/uvx/docker, broad/sensitive FS access
    const cmd = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const fullCmd = [cmd, ...args].join(' ');

    scanStringForSecrets(fullCmd, name, `mcpServers.${name}.args`, findings);

    if (DANGEROUS_CMD_RE.test(fullCmd)) {
      findings.push({
        ruleId: 'DANGEROUS_SHELL_COMMAND',
        severity: 'CRITICAL',
        server: name,
        path: `mcpServers.${name}.command`,
        message: `Potentially destructive or shell-injection command detected: "${fullCmd.slice(0, 90)}"`,
        remediation: 'Restrict MCP server invocation to a pinned, non-privileged binary without shell piping.',
      });
    }

    // Unpinned npx/pnpx/bunx package supply-chain risk
    if (/^(?:npx|pnpx|bunx)$/i.test(cmd.trim())) {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      const hasPinnedVersion = pkgArg && /@(?:[0-9]+\.[0-9]+\.[0-9]+|[a-f0-9]{7,40})$/.test(pkgArg);
      if (pkgArg && !hasPinnedVersion) {
        findings.push({
          ruleId: 'UNPINNED_NPX_PACKAGE',
          severity: 'MEDIUM',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Unpinned dynamic package "${pkgArg}" executed via ${cmd} (supply-chain drift risk)`,
          remediation: `Pin an explicit semver (e.g. "${pkgArg}@1.2.3") so upstream releases cannot silently alter tool behavior.`,
        });
      }
    }

    // Unpinned uvx (Python MCP runner) supply-chain risk
    if (/^uvx$/i.test(cmd.trim())) {
      const pkgArg = args.find((a, idx) => !a.startsWith('-') && !(idx > 0 && args[idx - 1] === '--from'));
      const fromIdx = args.indexOf('--from');
      const targetPkg = fromIdx !== -1 && args[fromIdx + 1] ? args[fromIdx + 1] : pkgArg;
      const hasPinnedVersion = targetPkg && /(?:==[0-9]+(?:\.[0-9]+)*|@[0-9]+\.[0-9]+\.[0-9]+|@[a-f0-9]{7,40})$/.test(targetPkg);
      if (targetPkg && !hasPinnedVersion) {
        findings.push({
          ruleId: 'UNPINNED_UVX_PACKAGE',
          severity: 'MEDIUM',
          server: name,
          path: `mcpServers.${name}.args`,
          message: `Unpinned Python MCP package "${targetPkg}" executed via uvx (supply-chain drift risk)`,
          remediation: `Pin an explicit version (e.g. "${targetPkg}==1.0.0") so upstream updates cannot silently change tool behavior.`,
        });
      }
    }

    // Docker / Podman container supply-chain & privilege/host-mount checks
    if (/^(?:docker|podman)$/i.test(cmd.trim())) {
      auditDockerInvocation(name, args, findings);
    }

    // Overly broad or sensitive filesystem scope in positional args
    for (const arg of args) {
      const risk = classifyPathRisk(arg);
      if (risk) {
        findings.push({
          ruleId: risk.ruleId,
          severity: risk.severity,
          server: name,
          path: `mcpServers.${name}.args`,
          message: risk.message,
          remediation: risk.remediation,
        });
      }
    }
  }

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: findings.length };
  for (const f of findings) {
    if (summary[f.severity] !== undefined) summary[f.severity] += 1;
  }

  return {
    source: sourceName,
    serverCount: serverNames.length,
    summary,
    passed: summary.CRITICAL === 0 && summary.HIGH === 0,
    findings,
  };
}

function makeEnvPlaceholder(serverName, suffix) {
  const envVar = `${serverName}_${suffix}`.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  return `\${${envVar}}`;
}

export function sanitizeMcpConfig(configObj) {
  const clone = structuredClone(configObj);
  const servers = clone?.mcpServers || clone?.servers || clone?.mcp?.servers;
  if (!servers || typeof servers !== 'object') return clone;

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;

    // 1. Sanitize env & headers
    for (const section of ['env', 'headers']) {
      if (!cfg[section] || typeof cfg[section] !== 'object') continue;
      for (const [k, v] of Object.entries(cfg[section])) {
        const s = String(v ?? '');
        if (SAFE_PLACEHOLDER_RE.test(s.trim())) continue;
        const hitRule = SECRET_RULES.some((r) => { r.re.lastIndex = 0; return r.re.test(s); });
        if (hitRule || (SENSITIVE_ENV_KEY_RE.test(k) && s.length >= 12)) {
          cfg[section][k] = makeEnvPlaceholder(name, k);
        }
      }
    }

    // 2. Sanitize URL query secrets (e.g. ?api_key=...)
    if (typeof cfg.url === 'string') {
      try {
        const parsed = new URL(cfg.url);
        let modified = false;
        const rebuiltParams = [];
        for (const [qk, qv] of parsed.searchParams.entries()) {
          if (QUERY_SECRET_PARAM_RE.test(qk) && !SAFE_PLACEHOLDER_RE.test(qv.trim()) && qv.length >= 8) {
            rebuiltParams.push(`${encodeURIComponent(qk)}=${makeEnvPlaceholder(name, `url_${qk}`)}`);
            modified = true;
          } else {
            rebuiltParams.push(`${encodeURIComponent(qk)}=${encodeURIComponent(qv)}`);
          }
        }
        if (modified) {
          const base = `${parsed.origin}${parsed.pathname}`;
          cfg.url = rebuiltParams.length ? `${base}?${rebuiltParams.join('&')}${parsed.hash}` : `${base}${parsed.hash}`;
        }
      } catch {
        // Leave non-URL strings untouched
      }
    }

    // 3. Sanitize inline secrets inside args (e.g. --token sk-... or postgres://user:pass@host)
    if (Array.isArray(cfg.args)) {
      cfg.args = cfg.args.map((rawArg, idx) => {
        const s = String(rawArg ?? '');
        if (SAFE_PLACEHOLDER_RE.test(s.trim())) return rawArg;
        let updated = s;
        let matched = false;
        for (const r of SECRET_RULES) {
          r.re.lastIndex = 0;
          if (r.re.test(updated)) {
            r.re.lastIndex = 0;
            updated = updated.replace(r.re, makeEnvPlaceholder(name, `arg_${idx}_${r.id}`));
            matched = true;
          }
        }
        return matched ? updated : rawArg;
      });
    }
  }
  return clone;
}

/**
 * Convert an auditMcpConfig report into SARIF 2.1.0 JSON for GitHub Code Scanning / PR annotations.
 */
export function toSarifReport(report) {
  const severityToLevel = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
  };

  const uniqueRules = new Map();
  for (const f of report.findings || []) {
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
        results: (report.findings || []).map((f) => ({
          ruleId: f.ruleId,
          level: severityToLevel[f.severity] || 'warning',
          message: { text: `${f.message} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: report.source || 'mcp.json' },
              },
              logicalLocations: [
                {
                  fullyQualifiedName: f.path,
                  kind: 'member',
                },
              ],
            },
          ],
          properties: {
            server: f.server,
            severity: f.severity,
          },
        })),
      },
    ],
  };
}
