# MCPGuard & LoopBreaker Kit (`v1.2.0`)

**Zero-dependency Node.js 24 3-in-1 AI Agent Security & Cost Gate** — Unified CLI, Stdio MCP Server (4 tools), HTTP/Cloudflare Workers x402 Micro-API & 100% Offline Single-File Browser Tool:

1. **MCP Configuration Security Auditing (`audit-mcp`)** — catches hardcoded OpenAI/Anthropic (non-overlapping)/GitHub/AWS/Stripe/Slack/PEM/DB secrets, plaintext remote HTTP endpoints, URL query tokens, dangerous shell commands, unpinned `npx`/`pnpx`/`bunx`/`uvx` packages, risky Docker MCP invocations (`--privileged`, host namespaces, host root/credential mounts, `:latest`/unpinned images), and broad/sensitive filesystem scopes (`/`, `~/`, `/etc/`, `~/.ssh`, `~/.aws`, `C:\`) across JSON **and JSONC** (`.vscode/mcp.json` comments & trailing commas). Supports safe placeholders (`${ENV}`, `${input:...}`, `${env:...}`, `op://...`), full sanitization across `env`, `headers`, `url` query strings & `args`, and **SARIF 2.1.0** output.
2. **AI Agent Rules File Backdoor & Context Bloat Auditing (`audit-rules`)** — scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, and `SKILL.md` (single file or directory) for invisible **Unicode Tag steganography (`U+E0000–U+E007F`)**, **Trojan Source Bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`)**, **invisible zero-width controls** (while **preserving legitimate compound Emoji ZWJ sequences** like `👨‍💻`, `🧑‍🔬`, `🏳️‍🌈`), embedded vendor secrets, high-precision dangerous shell execution payloads (zero single-word prose blacklist), and **Context Tax / Token Bloat** (`MEDIUM` advisory with per-1k-turns cost estimate). Supports `--sanitize` (strips hidden backdoors while keeping Emoji intact) and `--sarif` (SARIF 2.1.0 with line numbers).
3. **Deterministic AI Agent Budget & Ping-Pong Loop Circuit Breaking (`circuit-break`)** — attributes token and USD spend from JSONL/JSON agent logs (including nested OpenAI/Anthropic `usage` + `cost_usd` + Unix epoch schemas) and halts runaway loops or budget spikes in **CI/CD pipelines and Kubernetes (Civo/K8s) CronJobs** with deterministic exit codes.
4. **Native MCP Tool Server (`mcp-server`) & x402 Micro-API (`serve` + `deploy/cloudflare-worker.mjs`)** — JSON-RPC 2.0 stdio MCP server exposing 4 tools (`audit_mcp_config`, `sanitize_mcp_config`, `audit_rules_file`, `evaluate_circuit_breaker`), plus stateless HTTP & Cloudflare Workers Free Tier (`100k req/day`) edge API with route-before-auth validation, 1 MiB body caps, and full fail-closed `x402` v2 Base USDC `/verify` + `/settle` + `PAYMENT-RESPONSE` receipts.

---

## Deterministic Exit Code Contract

| Exit Code | Meaning | Typical CI / K8s Action |
|---:|---|---|
| `0` | `OK` / Clean audit (or advisory `MEDIUM` only) | Allow pipeline or agent job to continue |
| `1` | `INVALID_INPUT` | Bad CLI args or malformed JSON/JSONL |
| `2` | `BUDGET_EXCEEDED` | Hard USD or token cap breached — halt job / alert operator |
| `3` | `LOOP_DETECTED` | Unproductive wake/retry/ping-pong burst detected inside sliding window |
| `4` | `SECURITY_VIOLATION` | `CRITICAL` or `HIGH` MCP config or Agent Rules backdoor/secret finding — block PR merge |

---

## Quick Start (Requires Only Node.js >= 20, Zero `npm install`)

```bash
# 1. Run full automated unit, CLI, Rules Auditor, MCP Server, HTTP x402 & Cloudflare Worker test suite
node --test test/*.test.mjs

# 2. Audit an MCP config (JSON/JSONC), emit SARIF 2.1.0, and generate a sanitized copy
node cli/mcpguard.mjs audit-mcp examples/sample-mcp.json --sanitize /tmp/safe-mcp.json
node cli/mcpguard.mjs audit-mcp examples/sample-mcp.json --sarif > mcpguard-mcp.sarif

# 3. Audit AI Agent rules files (file or repository directory) for backdoors & Context Bloat
node cli/mcpguard.mjs audit-rules examples/sample-rules-backdoor.md --sanitize /tmp/clean-rules.md
node cli/mcpguard.mjs audit-rules . --max-tokens 4000 --sarif > mcpguard-rules.sarif

# 4. Run the budget & ping-pong circuit breaker against agent JSONL logs
node cli/mcpguard.mjs circuit-break examples/sample-agent-runs.jsonl --max-usd 5.00 --max-pingpong 4

# 5. Generate a Kubernetes CronJob manifest (ready for Civo K8s / standard K8s)
node cli/mcpguard.mjs init-k8s ./deploy

# 6. Run as a native stdio MCP Server (mount directly in Claude / Cursor / Windsurf mcp.json)
node cli/mcpguard.mjs mcp-server

# 7. Run as a local HTTP Micro-API (free mode, or add --x402-payto 0x... --x402-facilitator https://...)
node cli/mcpguard.mjs serve --port 8787
```

---

## Project Layout

```text
mcpguard-kit/
├── cli/mcpguard.mjs                 # Unified zero-dependency CLI (audit-mcp, audit-rules, circuit-break, init-k8s, mcp-server, serve)
├── src/scanner.mjs                  # MCP secret/Docker/JSONC/supply-chain auditor + sanitizer + SARIF 2.1.0
├── src/rules-auditor.mjs            # AI Agent rules backdoor (Unicode Tag/Bidi/ZWJ-safe) & Context Bloat auditor + SARIF 2.1.0
├── src/breaker.mjs                  # USD/token cap & sliding-window ping-pong loop detector (nested telemetry compatible)
├── src/payment-hooks.mjs            # Isomorphic HTTP x402 (v2 Base USDC) /verify + /settle & Stripe/Gumroad link validator
├── src/mcp-server.mjs               # Zero-dependency JSON-RPC 2.0 stdio MCP Server (4 tools)
├── src/http-server.mjs              # Zero-dependency Node HTTP API + route-first + fail-closed x402 v2 /verify & /settle gate
├── web/index.html                   # 100% offline single-file browser 3-in-1 auditor & simulator
├── deploy/cloudflare-worker.mjs     # Pure Web-Standard Cloudflare Workers edge API (100k req/day free tier, 1 MiB cap)
├── deploy/wrangler.toml             # Cloudflare Workers configuration (x402 env bindings)
├── deploy/k8s-job-guard.yaml        # Ready-to-apply Kubernetes CronJob manifest (Civo/K8s)
├── deploy/github-action.yml         # GitHub Actions PR gate (MCP + Agent Rules SARIF Code Scanning upload)
├── examples/sample-mcp.json         # Safe vs. unsafe MCP config fixture (synthetic test strings only)
├── examples/sample-rules-backdoor.md # Synthetic Rules File Backdoor + Emoji ZWJ + exfiltrate zero-FP fixture
├── examples/sample-agent-runs.jsonl # Real-structure multi-agent ping-pong burn trace fixture
├── test/mcpguard.test.mjs           # Full node:test regression suite
├── BENCHMARK_AND_POSITIONING.md     # 14-repo 81-config real-world MCP benchmark & competitive matrix
├── CHANGELOG.md                     # Versioned upgrade record with verified test results
└── LAUNCH_KIT.md                    # Civo article draft, community launch posts & 60-second human launch checklist
```

---

## Offline Web UI & Monetization Rail Hooks

- Open `web/index.html` directly in any browser — zero server, zero cookies, zero uploads.
- Configure `CHECKOUT_CONFIG` in `web/index.html` with a verified **Stripe Payment Link**, **Gumroad** product URL, or **Base USDC (`x402`)** address, or deploy `deploy/cloudflare-worker.mjs` to Cloudflare Workers (`npx wrangler deploy` after setting `X402_PAY_TO` and `X402_FACILITATOR_URL`).
- **Important deprecation guard**: `src/payment-hooks.mjs` explicitly rejects Lemon Squeezy checkout URLs due to Lemon Squeezy's announced payment cutoff on **2027-03-31**.
