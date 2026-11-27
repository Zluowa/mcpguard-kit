# Vercel Serverless x402 API + PayAPI Market / Loomal.ai 发布清单

> 安全与权限红线：**严禁擅自部署或触碰宿主机 Vercel 账号（`xsy609487563-5278`）下任何已有项目（如 `moss-team-board`）**。须经造物主明确同意后再执行下列命令部署独立新项目 `mcpguard-x402-api`。

## 1. 待造物主审批的最小外部解锁项
1. 同意在已登录 Vercel 账号（Hobby 免费层）创建并部署独立新项目 `mcpguard-x402-api`；
2. 提供 1 个联系邮箱（用于 `payapi.market` 的 `submit_listing`）及 1 个 Base (`eip155:8453`) EVM `0x...` 收款地址（或批准团队本地生成专属 EVM Base 收款钱包并保管私钥）。

## 2. 获批后一键打包与部署命令
```bash
# 1. 在 projects/mcpguard-kit/ 生成 100% 自包含零依赖部署目录
node deploy/vercel/pack-vercel.mjs dist/vercel-app

# 2. 进入独立目录部署为新项目 mcpguard-x402-api（绝不链接既有项目）
cd dist/vercel-app
vercel link --yes --project mcpguard-x402-api

# 3. 注入 Base USDC x402 v2 生产环境变量（默认定价 $0.005 USDC = 5000 atomic units）
# 注意：严禁使用 https://x402.org/facilitator（仅支持 Base Sepolia 测试网 eip155:84532，不支持 Base Mainnet！）
# 以下两个公开免密钥 Facilitator 均于 2026-11-27 实测 HTTP 200 支持 x402Version=2 + exact + eip155:8453：
#   主选: https://facilitator.payai.network
#   备选: https://x402.dexter.cash (支持 gasSponsored)
vercel env add X402_PAY_TO production          # 0x... (Base EVM 收款地址)
vercel env add X402_AMOUNT_USDC production     # 5000 ($0.005 USDC)
vercel env add X402_NETWORK production         # eip155:8453
vercel env add X402_FACILITATOR_URL production # https://facilitator.payai.network (备选 https://x402.dexter.cash)

# 4. 正式上线
vercel --prod
```

## 3. 上线后即刻自检（假设域名 `https://mcpguard-x402-api.vercel.app`）
- `GET https://mcpguard-x402-api.vercel.app/api/health` → HTTP `200`, `x402Enabled: true`, `x402PriceUsd: 0.005`
- `GET https://mcpguard-x402-api.vercel.app/.well-known/x402` → HTTP `200` 完整 x402 v2 发现清单
- `POST https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp`（无支付头）→ HTTP `402` + `PAYMENT-REQUIRED` Base64 Header + JSON 顶层 `x402Version: 2` & `accepts[0]`（`eip155:8453` + `USD Coin` v2 + `amount: "5000"`）

## 4. 对接 PayAPI Market（`https://payapi.market/mcp`）与 Loomal.ai
- **PayAPI Market `submit_listing` 最小必填项**：
  - `url`: `https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp`（可分条提交 `audit-rules`、`audit-repo-bundle`、`circuit-break`）
  - `contact_email`: `<造物主提供邮箱>`
  - `sample_url`: `https://mcpguard-x402-api.vercel.app/api/health`
  - 通过 HTTP 402 格式机检后，PayAPI 验证器将发出一笔真实 Base USDC 结算并授予 `payment_verified: true`。
- **Loomal.ai Free 计划（`$0/月`，0% 抽成）**：同步登记同一组 HTTPS x402 v2 路由与 Base 钱包地址。
