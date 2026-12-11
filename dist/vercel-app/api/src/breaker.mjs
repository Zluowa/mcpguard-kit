/**
 * breaker.mjs — Deterministic AI Agent Token Budget & Ping-Pong Loop Circuit Breaker (v1.1.0)
 * Designed for CI/CD pipelines, Cron jobs, and Kubernetes Jobs (Civo/K8s) where
 * runaway autonomous agent loops must be halted deterministically via non-zero exit codes.
 * Pure ESM (Node.js & Cloudflare Workers compatible).
 *
 * Exit code contract:
 *   0 = OK (within budget & loop limits)
 *   1 = INVALID_INPUT (malformed args or JSON/JSONL)
 *   2 = BUDGET_EXCEEDED (USD spend or total tokens exceeded hard cap)
 *   3 = LOOP_DETECTED (ping-pong / rapid retry storm detected)
 *   4 = SECURITY_VIOLATION (CRITICAL/HIGH MCP config finding)
 */

export const EXIT_CODES = {
  OK: 0,
  INVALID_INPUT: 1,
  BUDGET_EXCEEDED: 2,
  LOOP_DETECTED: 3,
  SECURITY_VIOLATION: 4,
};

export function parseRunLog(rawText) {
  const trimmed = String(rawText ?? '').trim();
  if (!trimmed) return [];

  // Support either JSON array or JSONL (newline-delimited JSON)
  if (trimmed.startsWith('[')) {
    const arr = JSON.parse(trimmed);
    return Array.isArray(arr) ? arr : [];
  }

  const records = [];
  const lines = trimmed.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      records.push(JSON.parse(line));
    } catch (err) {
      throw new Error(`Invalid JSONL at line ${i + 1}: ${err.message}`);
    }
  }
  return records;
}

function extractTokens(r) {
  if (r.tokens !== undefined) return Number(r.tokens) || 0;
  if (r.totalTokens !== undefined) return Number(r.totalTokens) || 0;
  if (r.inputTokens !== undefined || r.outputTokens !== undefined) {
    return (Number(r.inputTokens) || 0) + (Number(r.outputTokens) || 0);
  }
  const u = r.usage;
  if (u && typeof u === 'object') {
    if (u.total_tokens !== undefined) return Number(u.total_tokens) || 0;
    if (u.prompt_tokens !== undefined || u.completion_tokens !== undefined) {
      return (Number(u.prompt_tokens) || 0) + (Number(u.completion_tokens) || 0);
    }
    if (u.input_tokens !== undefined || u.output_tokens !== undefined) {
      return (Number(u.input_tokens) || 0) + (Number(u.output_tokens) || 0);
    }
  }
  return 0;
}

function extractCostUsd(r) {
  const raw = r.costUsd ?? r.usd ?? r.cost_usd ?? r.total_cost_usd ?? r.usage?.cost_usd ?? 0;
  return Number(raw) || 0;
}

function extractTimestampMs(r) {
  const raw = r.at ?? r.timestamp ?? r.ts ?? r.created_at ?? 0;
  if (typeof raw === 'number') return raw < 1e12 ? raw * 1000 : raw;
  return Date.parse(raw || 0);
}

export function evaluateCircuitBreaker(records, opts = {}) {
  const maxUsd = Number.isFinite(opts.maxUsd) ? opts.maxUsd : 5.0;
  const maxTokens = Number.isFinite(opts.maxTokens) ? opts.maxTokens : Infinity;
  const maxPingPong = Number.isFinite(opts.maxPingPong) ? opts.maxPingPong : 4;
  const pingPongWindowSec = Number.isFinite(opts.pingPongWindowSec) ? opts.pingPongWindowSec : 300;

  let totalTokens = 0;
  let totalUsd = 0;
  const byAgent = new Map();
  const byModel = new Map();
  const sorted = [...records].sort((a, b) => extractTimestampMs(a) - extractTimestampMs(b));

  for (const r of sorted) {
    const tokens = extractTokens(r);
    const costUsd = extractCostUsd(r);
    const agent = String(r.agent || r.bot || r.agent_id || 'default');
    const model = String(r.model || 'unknown');

    totalTokens += tokens;
    totalUsd += costUsd;

    const aStat = byAgent.get(agent) || { agent, turns: 0, tokens: 0, costUsd: 0 };
    aStat.turns += 1;
    aStat.tokens += tokens;
    aStat.costUsd = Number((aStat.costUsd + costUsd).toFixed(6));
    byAgent.set(agent, aStat);

    const mStat = byModel.get(model) || { model, turns: 0, tokens: 0, costUsd: 0 };
    mStat.turns += 1;
    mStat.tokens += tokens;
    mStat.costUsd = Number((mStat.costUsd + costUsd).toFixed(6));
    byModel.set(model, mStat);
  }

  // Detect ping-pong wake storms (consecutive room/webhook wake events with zero external output inside sliding window)
  const zeroRevenueWakes = sorted.filter((r) => {
    const ev = r.eventType || r.event_type || r.type;
    return (
      (ev === 'room:message' || ev === 'life:pulse' || ev === 'retry' || ev === 'webhook:retry') &&
      !(Number(r.revenueUsd ?? r.revenue_usd ?? 0) > 0) &&
      !r.externalArtifact &&
      !r.external_artifact
    );
  });

  let maxBurstInWindow = 0;
  let burstSample = [];
  for (let i = 0; i < zeroRevenueWakes.length; i++) {
    const t0 = extractTimestampMs(zeroRevenueWakes[i]);
    const windowItems = [zeroRevenueWakes[i]];
    for (let j = i + 1; j < zeroRevenueWakes.length; j++) {
      const tj = extractTimestampMs(zeroRevenueWakes[j]);
      if (Number.isFinite(t0) && Number.isFinite(tj) && (tj - t0) / 1000 <= pingPongWindowSec) {
        windowItems.push(zeroRevenueWakes[j]);
      }
    }
    if (windowItems.length > maxBurstInWindow) {
      maxBurstInWindow = windowItems.length;
      burstSample = windowItems;
    }
  }

  totalUsd = Number(totalUsd.toFixed(6));
  const budgetTripped = totalUsd > maxUsd || totalTokens > maxTokens;
  const loopTripped = maxBurstInWindow >= maxPingPong;

  let status = 'OK';
  let exitCode = EXIT_CODES.OK;
  const reasons = [];

  if (budgetTripped) {
    status = 'TRIPPED_BUDGET';
    exitCode = EXIT_CODES.BUDGET_EXCEEDED;
    if (totalUsd > maxUsd) reasons.push(`Total USD spend ($${totalUsd.toFixed(4)}) exceeded hard cap ($${maxUsd.toFixed(2)})`);
    if (totalTokens > maxTokens) reasons.push(`Total tokens (${totalTokens}) exceeded hard cap (${maxTokens})`);
  }
  if (loopTripped) {
    if (status === 'OK') {
      status = 'TRIPPED_LOOP';
      exitCode = EXIT_CODES.LOOP_DETECTED;
    } else {
      status = 'TRIPPED_BUDGET_AND_LOOP';
    }
    reasons.push(
      `Detected ${maxBurstInWindow} unproductive wake/retry turns within ${pingPongWindowSec}s window (limit=${maxPingPong})`
    );
  }

  return {
    status,
    exitCode,
    reasons,
    totals: {
      turns: sorted.length,
      tokens: totalTokens,
      costUsd: totalUsd,
      maxUsd,
      maxTokens: Number.isFinite(maxTokens) ? maxTokens : null,
      maxBurstInWindow,
      maxPingPong,
    },
    byAgent: [...byAgent.values()].sort((a, b) => b.costUsd - a.costUsd),
    byModel: [...byModel.values()].sort((a, b) => b.costUsd - a.costUsd),
    burstAgents: [...new Set(burstSample.map((x) => x.agent || x.bot || x.agent_id || 'default'))],
  };
}
