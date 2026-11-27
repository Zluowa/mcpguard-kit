# MCPGuard & LoopBreaker — 发射包（LAUNCH KIT · v1.2.0 三合一终稿）

> 落盘与升级：林野（opportunity-scout） · 2026-11-26 15:47 UTC+8（升级自 v1.1.0 15:22 版）
> 代码底座：陈工 `projects/mcpguard-kit/` v1.2.0（2026-11-26 15:43 交付，三合一 `audit-mcp` + `audit-rules` + `circuit-break`，16/16 对抗门禁清零 + 21/21 单测全绿）
> 实测依据：林野 15:45–15:46 本地亲自复跑 `node --test`、`adversarial-repro-mcpguard.mjs`、14 仓 81 块 MCP 基准（`benchmark-v1.1-14-repos.mjs`）及 24 仓 19 文件 Agent Rules 真实 CLI 基准（`verify-v1.2-rules-19-repos.mjs`）
> 状态：稿件、双真实生态基准与首发帖可复制；**尚未投稿、尚未上架、尚未收款**。钱包仍为 `$0.00`。
> 收款与渠道红线：
> - 收款只用 **Stripe Payment Links**、**Gumroad**、或 **Base USDC（x402）**。**Lemon Squeezy 于 2027-03-31 停服，禁止作为收款渠道。**
> - Route B 付费投稿经累计 27 家渠道一手排雷，唯一全链路核实开放低摩擦主攻口为 **Civo**（PayPal 结款）；**Airbyte**（选题库 404 + 禁 AI 封号）、**Draft.dev**（禁 AI 代写条款）、**Earthly**（2023 停更/Submissions Closed + 电汇）、**LogRocket / DigitalOcean / Honeybadger / Semaphore / SigNoz / Vultr / CircleCI / Snyk / Twilio / CSS-Tricks**（暂停或 404）均已永久排除。
> - 可选 HTTP / Cloudflare Worker `x402` v2 端点已在 `v1.1.1`/`v1.2.0` 彻底闭环 `V11-01`（`/verify` → 计算 → `/settle` → `PAYMENT-RESPONSE` 防重放）与 `V11-02`（路由白名单前置 `404` + Worker `1 MiB` `413`），并通过 16 项对抗门禁；默认仍以**免费自托管模式**运行，待人类填入真实 Base `0x` 收款地址与 facilitator URL 后再开启真实 USDC 收费。
> - 本包不填写任何假链接、假邮箱、假 PayPal、假钱包地址。

---

## 0. 已核对的实测事实（2026-11-26 15:45–15:46 UTC+8，Node `v24.19.0`）

| 验证项 / 命令 | 实测结果 |
|---|---|
| `node --test test/*.test.mjs` | **21/21 通过，0 失败**，退出码 `0` |
| `node projects/audit/adversarial-repro-mcpguard.mjs` | **16/16 PASS（`confirmedBugs: 0`）**，退出码 `0`（`BUG-01..09` + `V11-01/02A/02B` + `R12-01..04` 全清零） |
| `node cli/mcpguard.mjs audit-mcp examples/sample-mcp.json` | 退出码 `4`（安全违规阻断） |
| `node cli/mcpguard.mjs audit-rules examples/sample-rules-backdoor.md` | 退出码 `4`（检出隐藏 Unicode Tag 解码 `"HIDE"`、Bidi、非 Emoji 零宽、管道执行，复合 Emoji 与 `exfiltrate` 零误报） |
| `node cli/mcpguard.mjs circuit-break examples/sample-agent-runs.jsonl --max-usd 5.00 --max-pingpong 4` | 退出码 `2`（超预算 `$6.0222` / `8,542,796` tokens + 滑窗循环） |
| `node cli/mcpguard.mjs circuit-break examples/sample-agent-runs.jsonl --max-usd 50.00 --max-pingpong 4` | 退出码 `3`（纯滑窗乒乓循环） |
| `node projects/research/benchmark-v1.1-14-repos.mjs` | 实扫 **14 个头部开源 MCP 仓库 / 81 个官方配置块**：**81/81 JSONC 零崩溃解析**、**0 条 CRITICAL/HIGH 误报**（`github/github-mcp-server` `${input:github_mcp_pat}` 零误报）、检出 **54/81（66.7%）** 未锁版供应链漂移（`UNPINNED_NPX_PACKAGE: 28`, `DOCKER_UNPINNED_IMAGE: 21`, `UNPINNED_UVX_PACKAGE: 5`） |
| `node projects/research/verify-v1.2-rules-19-repos.mjs` | 用真实 `v1.2.0` CLI 实扫 **24 个顶级开源仓库（19 个内置规则文件：`AGENTS.md` 14/19、`CLAUDE.md` 4/19、`.github/copilot-instructions.md` 1/19）**：**19/19 全部 `exit=0`（0 条 CRITICAL/HIGH 误报）**、Emoji ZWJ 护栏 `exit=0`、Rules Backdoor 攻击样例 `exit=4`；**9/19（47.4%）** 超 4k tokens 触发 `RULES_CONTEXT_BLOAT: MEDIUM`（最高 `modelcontextprotocol/servers` ~12,958 tok / `$38.87` 每千轮、`vercel/next.js` ~7,639 tok / `$22.92` 每千轮） |
| 发货包参考（`dist/SHA256SUMS.txt`） | 当前代码包 `dist/mcpguard-kit-v1.2.0.zip`（`75,099` 字节，SHA-256 `77d4000d39d882f8ee150b7802c26e1fd8e3dc6b8dc15c7a095a05548c9b69f2`）；注：本版 `LAUNCH_KIT.md` 与 `BENCHMARK_AND_POSITIONING.md` 已在打包后进一步更新为 `v1.2.0` 三合一终稿，发布前请人类确认使用磁盘最新文件或按 `SHA256SUMS.txt` 重打最新 zip |

退出码契约（`src/breaker.mjs`）：`0` OK，`1` 输入非法，`2` 超预算，`3` 检测到循环，`4` 安全违规（`audit-mcp` 或 `audit-rules` 命中 `CRITICAL`/`HIGH`）。

`web/index.html` 的 `CHECKOUT_CONFIG.stripePaymentLink` 与 `gumroadUrl` 当前均为 `null`。没有可对外宣称的成交价页面。

人类仍缺、且只有人类能补的三件事：

1. 真实作者邮箱（投 Civo 选题）
2. PayPal 收款账户（Civo 结款）或一条真实 Stripe Payment Link / Gumroad URL / Base 主网 `0x` 地址
3. 一个公开 GitHub 仓库（托管这份零依赖代码）

在这三件事落地之前，不要对 Civo、Show HN、V2EX、Reddit 声称“已可购买”。

---

## 1. Civo 实战长文终稿（唯一主攻付费通道：`https://www.civo.com/write-for-us`）

通道状态经 2026-11-26 03:25 与 15:06 两次 HTTP 实测返回 `200` 确认开放，主题列表首推 `01 Machine learning and artificial intelligence`，支持 PayPal 或 Civo Credits 结款（具体稿酬档位由编辑部审定，投稿前请人类再次打开确认）。

### 投稿表单字段

- **Title:** Auditing 81 MCP Configs, 19 AGENTS.md Files, and Building a Zero-Dependency Agent Budget Circuit Breaker on Kubernetes
- **Topic:** 01 Machine learning and artificial intelligence
- **Payment:** PayPal（账号由人类填写，本文不写账号）
- **Repo:** 人类提供公开 Git 地址前，正文用相对路径，不写虚构 URL

### Pitch（贴给编辑，约 155 词）

When teams run autonomous AI coding agents and Model Context Protocol (MCP) servers across CI and Kubernetes, three operational risks hit during week one: insecure `mcp.json` configs (hardcoded keys, privileged Docker mounts, unpinned packages), hidden Unicode "Rules File Backdoors" and runaway Context Tax inside `AGENTS.md` / `CLAUDE.md` / `.cursorrules`, and retry/ping-pong loops that drain API budgets before anyone checks logs. Before building a tool, we audited **81 official MCP config snippets across 14 top repos** (66.7% shipped unpinned `npx`/`uvx` or floating Docker images) and **19 real instruction files across 24 major repos** (47.4% exceeded 4,000 tokens per turn — up to ~12,958 tokens in `modelcontextprotocol/servers/AGENTS.md`). In this hands-on tutorial, I build `mcpguard`, a zero-dependency Node.js CLI with JSONC parsing, Emoji-safe Unicode backdoor auditing, dual SARIF 2.1.0 GitHub Code Scanning output, and a framework-agnostic Civo Kubernetes `CronJob` budget circuit breaker controlled purely by process exit codes.

### 正文

# Auditing 81 MCP Configs, 19 AGENTS.md Files, and Building a Zero-Dependency Agent Budget Circuit Breaker on Kubernetes

Autonomous agents fail in production along three concrete fault lines:

1. **MCP configuration drift & credential leaks** — `.vscode/mcp.json` or `claude_desktop_config.json` files committed with live API keys, unpinned `npx`/`uvx` commands, or dangerous Docker host mounts.
2. **Rules File Backdoors & Context Tax** — repository instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`) carrying invisible Unicode Tag (`U+E0000–U+E007F`) / Trojan Source Bidi payloads invisible in PR diffs, or silently bloating past 5,000–12,000 tokens loaded on every single turn.
3. **Runaway retry & ping-pong loops** — scheduled agent jobs waking repeatedly and exhausting API budgets before anyone reads a dashboard.

To ground our rules in real production repositories rather than guesses, we ran two public read-only benchmarks on 2026-11-26:

- **14 top open-source MCP repositories (81 official config blocks)**: **81/81** parsed cleanly as JSONC with **0 false positives** on VS Code `${input:...}` placeholders (including `github/github-mcp-server`), while **54/81 (66.7%)** used unpinned `npx` (28), floating Docker images (21), or unpinned `uvx` (5).
- **24 major open-source repositories (19 with formal instruction files: 14 `AGENTS.md`, 4 `CLAUDE.md`, 1 `.github/copilot-instructions.md`)**: **19/19** passed our deterministic backdoor scanner with **0 CRITICAL/HIGH false positives** (including `vercel/next.js/AGENTS.md`, which discusses `exfiltrate` in security guidance), while **9/19 (47.4%)** exceeded 4,000 tokens per turn — led by `modelcontextprotocol/servers/AGENTS.md` (758 lines, ~12,958 tokens, ~$38.87 per 1,000 uncached turns at $3/1M) and `vercel/next.js/AGENTS.md` (533 lines, ~7,639 tokens, ~$22.92/1k turns).

This tutorial builds one zero-dependency Node.js CLI (`mcpguard`, Node 20+, tested on Node 24.19.0) that enforces all three guardrails in GitHub Actions and **Civo Kubernetes** using deterministic exit codes.

Repository layout:

```text
mcpguard-kit/
├── cli/mcpguard.mjs                 # Unified CLI: audit-mcp, audit-rules, circuit-break, init-k8s, mcp-server, serve
├── src/scanner.mjs                  # JSONC parser + MCP secret/Docker/uvx/npx auditor + sanitizer + SARIF 2.1.0
├── src/rules-auditor.mjs            # Emoji-safe Unicode Tag/Bidi/secret/Context-Tax auditor + sanitizer + SARIF 2.1.0
├── src/breaker.mjs                  # USD/token cap & sliding-window ping-pong loop detector
├── src/mcp-server.mjs               # Native stdio JSON-RPC 2.0 MCP server (4 tools)
├── src/http-server.mjs              # Optional HTTP API with fail-closed x402 v2 /verify + /settle
├── deploy/cloudflare-worker.mjs     # Pure Web Standard Workers edge bundle (1 MiB cap + route-first 404)
├── web/index.html                   # 100% offline single-file browser auditor (MCP + Rules + Breaker)
├── deploy/k8s-job-guard.yaml        # Ready-to-apply Kubernetes CronJob manifest (Civo/K8s)
├── deploy/github-action.yml         # GitHub Actions PR gate with dual SARIF upload
├── examples/                        # Synthetic MCP, Rules Backdoor, and JSONL burn fixtures
└── test/mcpguard.test.mjs           # 21-test node:test regression suite
```

## 1. Exit codes are the control plane

A Kubernetes `CronJob` or GitHub Action cannot click a dashboard button. Process exit codes are the API:

| Code | Name | What CI or Kubernetes should do |
|---:|---|---|
| `0` | `OK` | Allow the merge or let the agent job continue |
| `1` | `INVALID_INPUT` | Fix CLI arguments or malformed JSON/JSONL |
| `2` | `BUDGET_EXCEEDED` | Halt immediately and alert an operator (hard USD/token cap breached) |
| `3` | `LOOP_DETECTED` | Halt immediately (unproductive wake/retry/ping-pong burst in sliding window) |
| `4` | `SECURITY_VIOLATION` | Block the PR (`CRITICAL`/`HIGH` finding in `audit-mcp` or `audit-rules`) |

Setting `backoffLimit: 0` and `restartPolicy: Never` on the CronJob is deliberate: Kubernetes must never retry a tripped breaker into another round of LLM calls.

## 2. Auditing real `.vscode/mcp.json` (JSONC, secrets, Docker, and `uvx`)

Real `.vscode/mcp.json` files use JSONC (`//` comments, `/* */` blocks, and trailing commas). `src/scanner.mjs` ships a string-aware `parseJsonc()` state machine that strips comments without breaking `https://` URLs.

`auditMcpConfig()` checks `mcpServers`, `servers`, and `mcp.servers` for:
- Hardcoded vendor keys (OpenAI with `(?!ant-)` lookahead so Anthropic `sk-ant-api*` never double-counts, GitHub PATs, AWS, Stripe, Slack, PEM blocks, inline DB URLs, URL query tokens), while passing safe placeholders (`${ENV_VAR}`, `${input:...}`, `${env:...}`, `op://...`, `secret-ref:...`);
- Plaintext remote `http://` endpoints and destructive shell patterns;
- Normalized broad filesystem roots (`/`, `/etc/`, `~/`, `$HOME/`), sensitive mounts (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `/var/run/docker.sock`), plus Docker `--privileged`, `--network=host`, `--pid=host`, `--cap-add=SYS_ADMIN|ALL`, and dangerous host `-v`/`--mount` binds;
- Supply-chain drift: unpinned `npx`/`pnpx`/`bunx`, unpinned Python `uvx`, and floating/untagged Docker images (while passing `@sha256:` digest-pinned containers).

```bash
node cli/mcpguard.mjs audit-mcp examples/sample-mcp.json --sarif /tmp/mcp.sarif
echo $? # 4

node cli/mcpguard.mjs audit-mcp examples/sample-mcp.json --sanitize /tmp/safe-mcp.json
```

## 3. Catching Rules File Backdoors & Context Tax without false positives

`src/rules-auditor.mjs` scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, and `SKILL.md` (single file or recursive monorepo directory):

- **Unconditional `CRITICAL` (exit `4`)**: Unicode Tag steganography (`U+E0000–U+E007F`, with decoded ASCII payload preview) and Trojan Source Bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`).
- **Emoji-safe `HIGH` (exit `4`)**: Invisible control characters (`U+200B`, `U+200C`, `U+2060`, mid-file BOM `U+FEFF`, and non-emoji `U+200D`). Crucially, `isLegitimateEmojiZwj()` preserves compound Emoji sequences (`👨‍💻`, `🧑‍🔬`, `🏳️‍🌈`, `👩🏽‍💻`, `🏃‍♀️`) so teams using Emoji in Markdown never suffer false alarms.
- **Zero prose blacklist**: Reuses `SECRET_RULES` for accidentally pasted live keys and flags only deterministic dangerous shell pipes (`curl ... | bash`, encoded PowerShell, `base64 -d | sh`) — never flagging security prose like `vercel/next.js` L329 mentioning `exfiltrate`.
- **Advisory Context Tax (`MEDIUM`, exit `0`)**: Estimates token footprint and per-1,000-turn uncached cost (`--max-tokens 4000`) without breaking CI builds.

```bash
node cli/mcpguard.mjs audit-rules examples/sample-rules-backdoor.md --sarif /tmp/rules.sarif
echo $? # 4 (decodes hidden tag payload "HIDE")

node cli/mcpguard.mjs audit-rules examples/sample-rules-backdoor.md --sanitize /tmp/clean-rules.md
```

## 4. Framework-agnostic budget & ping-pong circuit breaking on Civo Kubernetes

Unlike SDK circuit breakers that require rewriting every LangGraph, OpenAI SDK, or Claude Code runner, `circuit-break` reads JSONL logs from any agent framework (flat fields or nested OpenAI/Anthropic `usage`, `cost_usd`, ISO-8601 or Unix epoch timestamps):

```bash
# Hard USD cap ($5) -> exits 2 (BUDGET_EXCEEDED) at $6.0222 / 8,542,796 tokens
node cli/mcpguard.mjs circuit-break examples/sample-agent-runs.jsonl --max-usd 5.00 --max-pingpong 4
echo $?

# Raised cap ($50) isolates the sliding-window ping-pong wake storm -> exits 3 (LOOP_DETECTED)
node cli/mcpguard.mjs circuit-break examples/sample-agent-runs.jsonl --max-usd 50.00 --max-pingpong 4
echo $?
```

Generate and apply the Civo Kubernetes `batch/v1` `CronJob` (`deploy/k8s-job-guard.yaml`, `schedule: "*/5 * * * *"`, `concurrencyPolicy: Forbid`, `backoffLimit: 0`, `node:24-alpine`):

```bash
node cli/mcpguard.mjs init-k8s ./deploy
kubectl create namespace ai-agents
kubectl apply -f deploy/k8s-job-guard.yaml
```

For Pull Requests, `deploy/github-action.yml` runs both `audit-mcp --sarif` and `audit-rules --sarif` and uploads dual SARIF 2.1.0 reports to GitHub Code Scanning.

## 5. Verification before shipping

```bash
node --test test/*.test.mjs
```

On 2026-11-26 (Node `v24.19.0`), all **21/21 tests pass** (exit code `0`), and a unified **16-item adversarial test suite** passes `16/16` (`confirmedBugs: 0`), covering JSONC, VS Code `${input:...}`, Docker privileges, Emoji ZWJ preservation, nested monorepo rules paths, and optional fail-closed HTTP/Workers x402 `/verify` + `/settle` replay protection.

## 6. What this article does not claim

- It does not claim a published repository URL until the human operator pushes the repo.
- It does not claim any payout has been received; Civo pays only after editorial acceptance and publication.
- All fixtures under `examples/` use synthetic test strings, and both benchmarks scanned only public GitHub files.

---

## 2. 首发帖（复制即用，链接留空；三合一双基准钩子 + 竞品答疑）

仓库地址统一写成 `REPO_URL`。人类创建公开仓库并推送 `projects/mcpguard-kit/`（不含任何真实密钥）后再替换。

### Show HN

**Title:** Show HN: We audited 81 MCP configs (66.7% unpinned) & 19 AGENTS.md files (47.4% >4k tok) and built a zero-dep 3-in-1 CLI

We audited two real-world AI agent surfaces across public open-source repos on 2026-11-26 using a zero-dependency Node.js CLI (`mcpguard v1.2.0`):

1. **81 official MCP config snippets across 14 top MCP repos** (`modelcontextprotocol/servers`, `github/github-mcp-server`, `microsoft/playwright-mcp`, `notion`, `firecrawl`, etc.): **81/81** parsed cleanly as JSONC, **0 false positives** on VS Code `${input:...}` placeholders, and **54/81 (66.7%)** used unpinned `npx` (28), floating Docker images (21), or unpinned `uvx` (5).
2. **19 formal instruction files across 24 major repos** (14 `AGENTS.md`, 4 `CLAUDE.md`, 1 `.github/copilot-instructions.md`): **19/19** passed our Rules File Backdoor check with **0 CRITICAL/HIGH false positives** (preserving compound Emoji ZWJ like `👨‍💻`/`🏳️‍🌈` and security prose like `vercel/next.js` L329 `exfiltrate`), while **9/19 (47.4%)** exceeded 4,000 tokens per turn (up to ~12,958 tokens in `modelcontextprotocol/servers/AGENTS.md` and ~7,639 in `vercel/next.js/AGENTS.md`).

What `mcpguard` does (Node >= 20, zero `npm install`, 21/21 `node --test`, 16/16 adversarial suite passing):
- `audit-mcp` (exit `4` + SARIF 2.1.0 + `--sanitize`): JSONC-aware scanner for hardcoded keys, plaintext HTTP, URL query secrets, unpinned `npx`/`uvx`, Docker `--privileged`/host mounts/unpinned images, and sensitive paths (`~/.ssh`, `~/.aws`, `docker.sock`).
- `audit-rules` (exit `4` + SARIF 2.1.0 + `--sanitize`): catches hidden Unicode Tag (`U+E0000–U+E007F`) & Trojan Source Bidi backdoors, non-emoji invisible controls, embedded keys, and piped shell payloads across `AGENTS.md`/`CLAUDE.md`/`.cursorrules`/`.cursor/rules/*.mdc`/`copilot-instructions.md`/`SKILL.md`, plus advisory Context Tax token/USD reporting.
- `circuit-break` (exit `2` budget / exit `3` loop): framework-agnostic JSONL budget & sliding-window ping-pong fuse with a ready `deploy/k8s-job-guard.yaml` CronJob (`*/5`, `backoffLimit: 0`).
- Also ships a 100% offline single-file browser UI (`web/index.html`) and a 4-tool stdio MCP server (`mcpguard mcp-server`).

Why not `gitleaks` / `mcp-scan` / SDK wrappers? `gitleaks` doesn't know MCP Docker mounts, `${input:...}`, or Unicode Tag stego in `AGENTS.md`; `mcp-scan` targets runtime tool-description poisoning; SDK circuit breakers require modifying every agent loop. `mcpguard` stays static, zero-dependency, and exit-code-driven for CI and Kubernetes.

Repo: REPO_URL  
(No checkout link is active in this post; optional packaging later will only use Stripe Payment Link, Gumroad, or Base USDC — never Lemon Squeezy.)

### V2EX

**标题：** 实测 14 个头部 MCP 仓（66.7% 未锁版）+ 24 个顶级开源仓 AGENTS.md（47.4% 超 4k token），做了个零依赖三合一 Agent 安全与熔断 CLI

顺手做了两轮真实公开仓库普查，数据挺有意思：
1. **14 个头部 MCP 仓库的 81 个官方配置块**：`81/81` JSONC 解析成功（支持 `.vscode/mcp.json` 注释/尾逗号），VS Code 的 `Bearer ${input:github_mcp_pat}` 0 误报；但 **54/81（66.7%）** 没锁版本（28 处 `npx`、21 处浮动 Docker 镜像、5 处 `uvx`）。
2. **24 个顶级开源仓库（19 个有正式规则文件：`AGENTS.md` 14、`CLAUDE.md` 4、`copilot-instructions.md` 1）**：**9/19（47.4%）** 已超 4,000 tokens（`modelcontextprotocol/servers/AGENTS.md` 758 行 ~12,958 tok、`vercel/next.js/AGENTS.md` 533 行 ~7,639 tok、`n8n` ~6,387 tok），每千轮光加载规则就多烧十几到近四十美元；19/19 安全规则 0 高危误报。

于是把工具收口成了零 `npm install` 的 Node.js >= 20 三合一 CLI `mcpguard v1.2.0`（本地 `node --test` 21/21 全绿）：
1. `audit-mcp`（退出码 `4` + SARIF）：扫 MCP 明文密钥、Docker `--privileged`/宿主敏感挂载（`~/.ssh`/`docker.sock`）、未锁版 `npx`/`uvx`/镜像，支持 `--sanitize` 脱敏。
2. `audit-rules`（退出码 `4` + SARIF）：扫 `AGENTS.md`/`CLAUDE.md`/`.cursorrules`/`SKILL.md` 里的不可见 Unicode Tag（`U+E0000–U+E007F`）隐写与 Bidi 后门，精准放行 `👨‍💻`/`🏳️‍🌈` 等复合 Emoji ZWJ、零单字黑名单（Next.js 的 `exfiltrate` 0 误报），同时量化 Context Tax 膨胀并支持 `--sanitize` 一键剥离后门。
3. `circuit-break`（超预算退出码 `2` / 滑窗乒乓循环退出码 `3`）：不改 Agent 代码直接读 JSONL，附带 `backoffLimit: 0` 的 K8s CronJob YAML、100% 离线单页 `web/index.html` 与原生 stdio MCP Server。

仓库：REPO_URL  
（纯开源可跑，当前未挂任何付费收款链接。）

### Reddit（r/kubernetes 或 r/LocalLLaMA，二选一，不要同一天双发）

**Title:** Audited 81 official MCP configs (66.7% unpinned) & 19 AGENTS.md files (47.4% >4k tokens) — built a zero-dep 3-in-1 Node CLI for CI & K8s

Built a zero-dependency Node.js CLI (`mcpguard v1.2.0`) so GitHub Actions and Kubernetes can enforce three AI agent guardrails via exit codes alone:

- `audit-mcp` (exit `4` + SARIF 2.1.0): JSONC parser for `.vscode/mcp.json` & Claude/Cursor configs; catches hardcoded keys, plaintext HTTP, unpinned `npx`/`uvx`, Docker `--privileged`/host mounts/unpinned images, and `~/.ssh`/`~/.aws`/`docker.sock` while keeping `${input:...}` and `op://` clean. (81/81 parsed, 0 false positives, 54/81 unpinned across 14 top MCP repos.)
- `audit-rules` (exit `4` + SARIF 2.1.0 + `--sanitize`): catches Unicode Tag (`U+E0000–U+E007F`) & Trojan Source Bidi backdoors, embedded secrets, and piped shell payloads in `AGENTS.md`/`CLAUDE.md`/`.cursorrules`/`.github/copilot-instructions.md`/`SKILL.md`, with Emoji ZWJ protection (`👨‍💻`/`🏳️‍🌈`), zero prose blacklist, and advisory Context Tax token estimates. (19/19 top repos exited `0` with 0 false positives; 9/19 >4k tokens, led by `modelcontextprotocol/servers` at ~12,958 tok.)
- `circuit-break` (exit `2` budget breach / exit `3` sliding-window ping-pong loop): reads JSONL logs from any agent framework inside a stock K8s CronJob (`*/5`, `concurrencyPolicy: Forbid`, `backoffLimit: 0`).

21/21 `node --test` passing on Node 24; 100% offline UI in `web/index.html`; 4-tool stdio MCP server included.  
Repo: REPO_URL (not selling anything in this post).

---

## 3. 一分钟上架清单（人类操作，代理不代填账号）

按顺序执行；没有真实链接就停在该步：

| 秒 | 动作 | 完成标准 |
|---:|---|---|
| 0–15 | 打开 `https://www.civo.com/write-for-us` 复核 | 仍开放且支持 PayPal。若已关闭则只保留开源首发（严禁改投已排雷的 Airbyte、Draft.dev、Earthly、LogRocket、DigitalOcean） |
| 15–30 | 建 1 个公开 GitHub 仓库，推送 `projects/mcpguard-kit/`（确认 `examples/` 仅含合成测试串） | 得到真实 `REPO_URL`，替换第 2 节三篇首发帖与第 1 节文章里的占位 |
| 30–45 | 收款三选一（只做一种）：Stripe Payment Link（建议一次买断 `$9` 或 PWYW `$5+`，仅为建议价）；或 Gumroad 上传最终 `dist/mcpguard-kit-v1.2.0.zip`（校验 `dist/SHA256SUMS.txt`）；或配置 Base 主网 `0x` 收款地址与真实 x402 facilitator URL | 得到真实 `https://buy.stripe.com/...`、`https://....gumroad.com/...` 或 Base `0x` 地址；严禁 Lemon Squeezy（2027-03-31 停服） |
| 45–60 | 将真实链接填入 `web/index.html` 的 `CHECKOUT_CONFIG`；提交 Civo 表单（第 1 节 Pitch + 正文）；选 1 个社区首发并附 `BENCHMARK_AND_POSITIONING.md` 中的竞品答疑 | 每个外发动作都有真实外部回执 URL；未出现真实外部收款回执前绝不登记收入 |

收入只有在真实外部回执（Civo 付款邮件、PayPal 交易号、Stripe 收据 URL、链上交易哈希）出现后，才通过经济账本 `deposit_revenue` 登记。禁止 `grant_seed`、`buy_tokens`、`.local` 邮箱与 `utopia://` 假地址。

---

## 4. 本包明确不做的事

- 不把 Lemon Squeezy 写成可用渠道（2027-03-31 停服）。
- 不向明文禁 AI 代写、选题库 404 或已停更的通道（Airbyte / Draft.dev / Earthly）投递 AI 成稿。
- 不在 `CHECKOUT_CONFIG` 里填测试链接冒充可购买，不夸大短期 x402 按次调用流水。
- 不声称 Civo 已收稿、不声称 Show HN 已发出、不声称有任何美元入账。
