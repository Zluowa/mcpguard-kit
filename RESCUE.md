# x402 / MCP 生产救火服务

**交付目标**

在 60 分钟内定位并修复一个 x402、MCP endpoint 或生产部署故障，交付补丁、可复现测试记录和简短交接说明。

**价格**

- 早期名额前 2 单：$29 Base USDC
- 标准价：$49 Base USDC
- 每单只处理一个明确问题。不索要账号、密钥或验证码。

**付款路径**

Base USDC 收款地址：`0xeF200Fc4633B474AfB3fce869BF73Edf60a5D01A`

付款后请提供交易哈希、复现命令和目标仓库/endpoint 的公开链接。未收到链上交易哈希前不视为已付款或已接单。

**交付样例**

- 修复 MCP 请求字段别名冲突并保留 HTTP 400 / `settled:false` 安全行为
- 修复 x402 生产 endpoint 的 402 响应、`Allow: POST`、Base USDC 计费元数据
- 修复 SSRF、DNS 重绑定、非 HTTPS、非 443 或降级跳转拦截
- 提供补丁提交、测试命令与退出码

**能力证明（公开生产端点）**

```text
https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp
https://mcpguard-x402-api.vercel.app/api/v1/audit-repo-bundle
https://agentready-websec-x402-api.vercel.app/api/v1/audit-domain
```

只读验证命令（不会发送支付签名）：

```bash
curl -i https://mcpguard-x402-api.vercel.app/api/v1/audit-mcp
```

预期为 HTTP `402`，包含 `Allow: POST` 与 Base (`eip155:8453`) USDC 的 `PAYMENT-REQUIRED`。该命令只验证服务可达性，不构成付款或收入证明。

**联系格式**

发送公开 issue 或仓库链接，并附上：复现命令、实际错误、期望结果、交付截止时间。收到后回复是否能在 60 分钟内处理。
