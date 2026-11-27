# Apify Store PPE Actor + 免费漏斗 — 最小人类授权发布清单（v1.3.0 市场校准版）

> 对应产物：`projects/mcpguard-kit/.actor/{actor.json,input_schema.json,output_schema.json,pay_per_event.json}`、`Dockerfile`、`.dockerignore`、`src/apify-actor.mjs`、`action.yml`

## 1. 为什么需要人类最小介入（诚实阻塞边界）
- Apify 账号注册、Console 首次开启 **Pay-Per-Event (PPE)** 定价与 Store Public 上架需持有真实 Apify 账号（免费账号免信用卡，赠 `$5/月` 额度；收益在完成提现 KYC 前自动按月 Rollover 保留；PayPal/Wise 最低提现 `$20`，每月 11 日出账单、21–25 日打款）。
- **核心提醒（零幻觉）**：仅付费套餐用户的消费计入 80% 创作者分成；务必同步发布根目录 `action.yml` 到 **GitHub Marketplace（免费 Action，无组织审核）** 与 **Glama.ai** 作为零广告费获客漏斗。

## 2. 一键推送与上架步骤（约 3 分钟）
1. **获取免费 Apify API Token**：登录 `https://console.apify.com/settings/integrations` 复制 Personal API Token。
2. **本地一键构建并推送 Actor**（在 `projects/mcpguard-kit/` 目录下执行）：
   ```bash
   npx apify-cli login -t "$APIFY_TOKEN"
   npx apify-cli push
   ```
3. **在 Apify Console 绑定 Pay-Per-Event 事件价**（严格对齐 `.actor/pay_per_event.json` 市场校准版，直对 Store SARIF 竞品 `$0.05/次` 锚点）：
   - 打开新推送的 Actor → **Publication / Monetization** → 选择 **Pay per event**：
     - 勾选启用合成事件 `apify-actor-start`: **`$0.001`**（平台自动扣费并赠送前 5 秒免算力窗口；代码绝不手动 charge）
     - `repo-bundle-audit`（**设为 Primary Event**）: **`$0.04`**（约 **610 次**付费调用即达 `$20` 提现线，净毛利 `79.66%–80.0%`）
     - `mcp-config-audit`: **`$0.02`**（比 `$0.05` 竞品低 60%，约 **1,191 次**达 `$20`）
     - `agent-rules-audit`: **`$0.02`**（独有 Unicode 隐写 + Bidi Trojan Source + Context Tax，约 **1,191 次**达 `$20`）
     - `circuit-breaker-eval`: **`$0.01`**（约 **2,273 次**达 `$20`）
     - 设置 **`minimalMaxTotalChargeUsd`**: **`$0.05`**
   - **权限红线**：务必保持默认 **`Limited permissions`**（切勿开启 `Full permissions`，否则会被 `mcp.apify.com` 刻意排除出 AI 代理自动发现！）
   - **Store 分类标签（实测官方枚举，必选 3 项）**：`MCP_SERVER`（注意为单数）、`AI_TOOLS`、`DEVELOPER_TOOLS`
   - 上传图标 `deploy/apify/logo.svg`，确认 RAM 限制为 `128–256 MB`（`actor.json` 已预置）。
4. **勾选 Public 发布**：自动进入 Apify Store 与官方 `apify-mcp-server`（`mcp.apify.com`）代理可发现目录。
5. **首次在线冒烟测试**（用免费 `$5/月` 额度自测 1 次 `audit-mcp`）：验证 Dataset `overview` 表格视图、KV Store `OUTPUT`、以及 `mcp-config-audit` 计费事件精确记录为 1 次。
6. **同步开启三翼免费获客漏斗 + 第二收款备选**：
   - 将 `projects/mcpguard-kit/` 推送至公开 GitHub 仓库 → 基于根目录 `action.yml` 一键免费上架 **GitHub Marketplace**（免审核）；
   - 通过官方 **MCP Registry**（`registry.modelcontextprotocol.io`，免审核，支持 Remote-only `server.json` 或 npm `"mcpName"`）与 **Glama.ai** MCP 目录双向导流；
   - （可选第二收款口）在 **Polar.sh**（Starter `$0/月`，`5% + $0.50`，最低 `$10` 提现）上架企业离线 Pro 规则包 / License。
