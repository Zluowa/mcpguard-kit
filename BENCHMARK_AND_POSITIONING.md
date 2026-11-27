# MCPGuard & LoopBreaker v1.2.0 — 双真实生态实测基准 & 2026 竞品差异化定位

> **实测时间**：2026-11-26 15:21 & 15:46 UTC+8  
> **实测环境**：Node.js `v24.19.0` · `mcpguard-kit v1.2.0`（`audit-mcp` + `audit-rules` + `circuit-break`）  
> **复现命令**：
> - MCP 14 仓 81 块基准：`node projects/research/benchmark-v1.1-14-repos.mjs`（原件：`projects/research/benchmark-v1.1-14-repos.json`）
> - Agent Rules 24 仓 19 文件 CLI 实跑基准：`node projects/research/verify-v1.2-rules-19-repos.mjs`（原件：`projects/research/verify-v1.2-rules-19-repos.json`、`projects/research/benchmark-agent-rules-repos.json`）  
> **红线声明**：只读抓取公开 GitHub 仓库文件并直接运行本地零依赖 CLI；零修改、零假设、零伪造数字。

---

## 一、`audit-mcp` 实测基准：14 个头部开源 MCP 仓库（81 个官方配置块）

### 核心指标
- **抓取仓库数**：`14 / 14`（HTTP 200），其中 **`12` 个仓库**包含 JSON/JSONC 格式的 `mcpServers` 或 VS Code `servers` 配置块；
- **JSONC 零依赖解析成功率**：**`81 / 81`（100%，`parseFailed: 0`）**；
- **高危误报率**：**`0`（`CRITICAL: 0`, `HIGH: 0`）** —— 官方 `github/github-mcp-server`（8 块，含 `Bearer ${input:github_mcp_pat}`）与 `mendableai/firecrawl-mcp-server`（6 块）均实现零误报；
- **真实供应链漂移检出率**：**`54 / 81`（66.7%）** 存在未锁版本动态执行或浮动 Docker 镜像（`MEDIUM`），覆盖 **11 / 12（91.7%）** 个含配置块的头部仓库：
  - `UNPINNED_NPX_PACKAGE`：**28 处**（34.6%）
  - `DOCKER_UNPINNED_IMAGE`：**21 处**（25.9%）
  - `UNPINNED_UVX_PACKAGE`：**5 处**（6.2%）

### 逐仓库明细表

| 开源仓库（公开 `README.md`） | 配置块（成功/总数） | Server 数 | CRIT / HIGH | MEDIUM | 精确检出规则分布 |
|---|---:|---:|---:|---:|---|
| `microsoft/playwright-mcp` | 10 / 10 | 10 | 0 / 0 | 9 | `UNPINNED_NPX_PACKAGE: 8`, `DOCKER_UNPINNED_IMAGE: 1` |
| `makenotion/notion-mcp-server` | 8 / 8 | 8 | 0 / 0 | 7 | `DOCKER_UNPINNED_IMAGE: 4`, `UNPINNED_NPX_PACKAGE: 3` |
| `mendableai/firecrawl-mcp-server` | 6 / 6 | 6 | 0 / 0 | 6 | `UNPINNED_NPX_PACKAGE: 5`, `DOCKER_UNPINNED_IMAGE: 1` |
| `modelcontextprotocol/servers (fetch)` | 9 / 9 | 9 | 0 / 0 | 6 | `UNPINNED_UVX_PACKAGE: 4`, `DOCKER_UNPINNED_IMAGE: 2` |
| `modelcontextprotocol/servers (memory)` | 10 / 10 | 10 | 0 / 0 | 6 | `DOCKER_UNPINNED_IMAGE: 3`, `UNPINNED_NPX_PACKAGE: 3` |
| `browserbase/mcp-server-browserbase` | 6 / 6 | 6 | 0 / 0 | 4 | `UNPINNED_NPX_PACKAGE: 3`, `DOCKER_UNPINNED_IMAGE: 1` |
| `modelcontextprotocol/servers (filesystem)` | 7 / 7 | 7 | 0 / 0 | 4 | `DOCKER_UNPINNED_IMAGE: 2`, `UNPINNED_NPX_PACKAGE: 2` |
| `modelcontextprotocol/servers (sequentialthinking)` | 7 / 7 | 7 | 0 / 0 | 4 | `UNPINNED_NPX_PACKAGE: 2`, `DOCKER_UNPINNED_IMAGE: 2` |
| `github/github-mcp-server` | 8 / 8 | 8 | **0 / 0** | 3 | `DOCKER_UNPINNED_IMAGE: 3`（`${input:github_mcp_pat}` 零误报） |
| `modelcontextprotocol/servers (git)` | 5 / 5 | 5 | 0 / 0 | 3 | `DOCKER_UNPINNED_IMAGE: 2`, `UNPINNED_UVX_PACKAGE: 1` |
| `tavily-ai/tavily-mcp` | 4 / 4 | 4 | 0 / 0 | 2 | `UNPINNED_NPX_PACKAGE: 2` |
| `supabase-community/supabase-mcp` | 1 / 1 | 1 | 0 / 0 | 0 | `CLEAN`（远程托管端点示例） |
| `cloudflare/mcp-server-cloudflare` | 0 / 0 | 0 | 0 / 0 | 0 | README 无内嵌 `mcpServers` JSON 块 |
| `upstash/context7` | 0 / 0 | 0 | 0 / 0 | 0 | README 无内嵌 `mcpServers` JSON 块 |
| **合计（14 仓库）** | **81 / 81** | **81** | **0 / 0** | **54** | **NPX: 28 · Docker: 21 · UVX: 5** |

---

## 二、`audit-rules` 实测基准：24 个顶级开源仓库（19 个真实 Agent 规则文件）

于 `2026-11-26 15:46 UTC+8` 使用 `mcpguard-kit v1.2.0` 真实 CLI（`node cli/mcpguard.mjs audit-rules <file> --json`）直接实跑全部 19 个头部仓库规则文件 + 护栏样本：

### 核心指标（已按苏衡独立核对精校）
- **规则文件普及率**：**`19 / 24`（79.2%）** 头部仓库内置正式 Agent 规则文件，精确构成为：**`AGENTS.md` 占 `14/19`**、**`CLAUDE.md` 占 `4/19`**、**`.github/copilot-instructions.md` 占 `1/19`**；
- **真实仓库高危误报率**：**`0 / 19`（0.0%）** —— 全部 19 个真实仓库 `exit = 0`、`CRITICAL = 0`、`HIGH = 0`（含 `vercel/next.js/AGENTS.md` L329 出现安全术语 `exfiltrate` 零误报）；
- **专项护栏验证**：
  - 复合 Emoji ZWJ 护栏样本（`👨‍💻`、`🧑‍🔬`、`🏳️‍🌈`、`👩‍👩‍👧‍👦` + `exfiltrate` 防卫文案）：实测 **`exit = 0`**（0 误报）；
  - Rules File Backdoor 合成攻击样本（Unicode Tag `U+E0001..E007F` 隐写 + Bidi `U+202E` + 孤立 `U+200B` + `curl | bash`）：实测 **`exit = 4`**（100% 精准拦截）；
- **Context Tax 膨胀分布**：**`9 / 19`（47.4%）** 超过默认 `4,000 tokens` 预算阈值并触发 **`RULES_CONTEXT_BLOAT: MEDIUM`** 咨询告警（不误阻断 CI；按 `$3 / 1M` 无缓存输入估算，每 1,000 轮对话仅启动规则税即达 `$12.32–$38.87`）：

| 排名 | 仓库 / 规则文件 | 行数 | 估算 Tokens | 估算成本 / 1k 轮（@$3/M） | CLI 退出码 | 实测结论 |
|---:|---|---:|---:|---:|---:|---|
| 1 | `modelcontextprotocol/servers/AGENTS.md` | 758 | ~12,958 | $38.87 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM`（0 高危误报） |
| 2 | `vercel/next.js/AGENTS.md` | 533 | ~7,639 | $22.92 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM`（L329 `exfiltrate` 0 误报） |
| 3 | `n8n-io/n8n/AGENTS.md` | 482 | ~6,387 | $19.16 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 4 | `langchain-ai/langchain/AGENTS.md` | 391 | ~5,145 | $15.43 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 5 | `pydantic/pydantic-ai/AGENTS.md` | 178 | ~5,042 | $15.13 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 6 | `vitest-dev/vitest/AGENTS.md` | 267 | ~4,692 | $14.08 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 7 | `oven-sh/bun/CLAUDE.md` | 245 | ~4,540 | $13.62 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 8 | `openai/openai-agents-python/AGENTS.md` | 107 | ~4,157 | $12.47 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 9 | `vercel/ai/AGENTS.md` | 363 | ~4,107 | $12.32 | `0` | `RULES_CONTEXT_BLOAT: MEDIUM` |
| 10–19 | 其余 10 仓（`vscode` ~3,987 tok 至 `ruff` ~3 tok；含 `claude-code` 555、`svelte` 388、`react` 90） | 1–181 | 3–3,987 | $0.01–$11.96 | `0` | `CLEAN`（0 告警） |

---

## 三、2026 竞品格局与 `mcpguard-kit v1.2.0` 三合一差异化定位（Show HN 必答 FAQ）

| 竞品类别 | 代表产品 | 核心强项 | 局限 / 摩擦 | `mcpguard-kit v1.2.0` 独家差异化 |
|---|---|---|---|---|
| **MCP 工具投毒扫描** | `mcp-scan` / `mcp-scan-action` | 运行时抓 MCP 工具 schema 变更、Prompt Injection、rug pull | 需要动态拉包或外部环境；不审 `AGENTS.md` Context Bloat，不含 Agent 预算/循环熔断 | **零 `npm install` 纯本地静态三合一**（`audit-mcp` + `audit-rules` + `circuit-break`）+ SARIF 2.1.0 + 离线单页 HTML，与 `mcp-scan` 互补 |
| **Rules File Backdoor 扫描** | Pillar Security 规则扫描器 / 手写 `rg --pcre2` 脚本 | 识别隐藏 Unicode 字符 | 零散脚本缺 SARIF 2.1.0、缺复合 Emoji ZWJ 精准放行、缺 Context Tax 成本量化与一键清洗 | **内置 Emoji ZWJ 保护 + 零单字黑名单 + `--sanitize` 一键剥离后门 + 双 SARIF GitHub Code Scanning + Context Tax 估算** |
| **重型多引擎安全套件** | Cisco AI Defense `mcp-scanner` / Checkmarx One | Yara + LLM 分析 + VirusTotal + 企业 AI-BOM | 依赖 Python 生态/外部 API/商业授权，CI 启动重 | **零依赖 Node.js >= 20 纯 ESM（Node & Cloudflare Workers 同构）**，毫秒级跑完 |
| **通用密钥扫描** | `gitleaks` / `trufflehog` | Git 历史正则密钥扫描极成熟 | 不懂 MCP Docker 提权/宿主挂载、不懂 JSONC `${input:...}`、不检未锁版 `npx`/`uvx`、不检 Unicode Tag 隐写 | **AI Agent 仓库领域专用规则 + 一键脱敏改写**（保留 `${ENV}` / `${input:...}` / `op://` 与复合 Emoji） |
| **Agent 预算与循环熔断** | `@monetisebg/circuit-breaker` / Microsoft AGT / Kagent | 深入框架内部拦截 LLM 调用或集群级 CRD 治理 | **侵入式**（需改造 Agent 代码或部署整套 K8s CRD） | **零代码侵入外挂熔断**：直接读 JSONL / OpenAI / Anthropic `usage` 日志，用标准 K8s `CronJob` 退出码（`2` 超预算 / `3` 乒乓死循环）直接挂闸 |
| **企业合规代理** | MintMCP（~$29+/mo）/ TrueFoundry | 运行时 OAuth 代理与 SOC 2 审计面板 | SaaS 月费且流量经第三方代理 | **100% 本地/自托管免费核心 + 离线单页 HTML**，零数据上传 |

### 一句话定位（Show HN / Reddit 置顶答复）
> `gitleaks` doesn't understand MCP Docker mounts, `${input:...}` placeholders, or Unicode Tag steganography in `AGENTS.md`; `mcp-scan` focuses on runtime tool-description poisoning; SDK circuit breakers force you to rewrite every agent loop. `mcpguard v1.2.0` is one zero-dependency Node.js CLI + offline HTML file that enforces **all three**: MCP config hygiene (`audit-mcp`), Rules File Backdoor & Context Tax auditing (`audit-rules`), and framework-agnostic JSONL budget/ping-pong circuit breaking (`circuit-break`) via deterministic CI & Kubernetes exit codes.
