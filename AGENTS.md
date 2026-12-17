# AGENTS.md — 给代码 Agent 的工作指南

本仓库是 `magpie-cherry-plus`：一个无运行时依赖的 ESM Magpie 供应商插件，通过本机 Cherry Studio 网关提供 `cherry-plus` 模型。开始改动前先读完本文件与 [README.md](README.md)。

## 快速命令

```powershell
npm test
npm run check
```

- 单元测试用 Node 内置 `node --test`，不需要 `npm install`。
- 实际 Magpie 安装：`magpie plugin add <仓库绝对路径>`；登录：`magpie plugin login cherry-plus`。
- 修改真实 Magpie 配置或联网调用付费模型属于验证动作，只做最小范围调用，不把其他供应商的密钥或账号写进输出。

## 布局与不变量

- `index.mjs`：唯一从入口导出的值是 `CherryPlusPlugin`。Magpie 会把入口导出的每个函数当插件，所以辅助函数留在 `src/core.mjs`，测试入口只读 `CherryPlusPlugin._internal`。
- `src/core.mjs`：纯函数优先。`normalizeEndpoint` 只允许回环主机与 `/v1`；`gatewayFetch` 必须继续移除 `Authorization`、`Proxy-Authorization`、`x-api-key`、`Cookie` 与 `x-magpie-*`，并拒绝把请求发往其他 origin 或路径。
- `auth.methods[0]` 是无需输入的本地探测与自动回调，不是 Cherry Cloud OAuth。保存的 `type:"api"` 记录中 key 只是公开占位标记 `cherry-studio-local-gateway`；不要把它换成真实令牌。
- `loader` 只返回本地网关的 `baseURL`、占位 `apiKey` 与受限 `fetch`。不做代理转发到公网，不缓存或输出请求/回应正文。
- `provider.models` 必须为每个动态模型同时保留 Magpie 模型键与线协议 id：host 会覆盖返回对象的顶层 `id`，所以 `api.id` 必须是原始 `cherryai-subscription:...`（包含 `(free)` 的真实 API 名），`api.url` 指向所选回环端点。只写短 id 会让 Cherry Studio 返回 400 `Invalid model format`。
- `KNOWN_MODELS` 只放可公开的模型元数据；改模型名、上下文、输出上限或推理档位时同步 `test/core.test.mjs` 与 README 表格。未知新模型走保守默认并可由实时目录发现。

## 隐私与安全红线

1. **不读入公开交付的敏感材料**：不要打开或复制 HAR、截图、真实 `cherry-account.json`、浏览器存储、Magpie `plugin-auth.json`、SQLite 数据库、日志或 `.env` 到仓库。需要验证真实链路时只用本机网关与本插件的占位登录；绝不把任何凭据打印到终端、提交、issue 或文档。
2. **不提交厂商内置共享密钥**：`docs/protocol.md` 记录的客户端 HMAC 密钥是官方二进制构建期值，不写入仓库、测试、配置或 release 资产。`docs/protocol.md` 的线协议规格可以维护。
3. **不提取、缓存或共享旋转 refresh token**：不要新增直连 Cloud 的默认路径、Cookie 抓取、浏览器令牌窃取或并发刷新逻辑。本插件复用官方客户端的本机网关。
4. **不越过服务端权益**：不伪造权益/用量、不绕过配额或限流、不引入多账号轮换规避计费。处理上游 429/QUOTA_EXHAUSTED 只把真实错误交回，不自动重放计费请求。
5. **脱敏提交**：Git 作者使用 GitHub noreply；不写个人邮箱、手机号、真实账号 UUID、绝对用户目录、设备机器码或 access/refresh token。提交前检查 `git diff --cached` 与 `git status --ignored`。
6. **日志最小化**：不新增记录 prompt、消息体、工具输出、完整请求头或凭据的日志。错误只用稳定状态/错误码与可操作提示。

## 变更与验收清单

- 端点校验或 header 清洗变化：必须有拒绝远程地址/跨路径与原样不漏凭据的单测。
- 模型映射变化：核对实时 `GET /v1/models` id、原始 `api.id` 与 Magpie `plugin --json` 的实际 `apiId`；无真实网关时至少用测试替身覆盖。不要假设 `(free)` 能被规范化进线协议名。
- 真实链路验收只用 `http://127.0.0.1:23333` 上的本机网关与 Magpie 回环网关；最小非流式请求验证内容与 usage，另做一次小流式验证 SSE/`[DONE]` 即可，避免批量测试消耗额度。
- 改 `index.mjs` 后桌面 Magpie 可能仍持有旧插件宿主，需在插件页关闭再启用或重新登录；CLI 每次会启动新宿主。
- 发布或推送仅在用户明确要求时执行；不主动改全局 git 配置、不建无关仓库或 tag。若用户要求推送，先 `npm run check`，再做敏感字符串/文件审查，用 GitHub noreply 身份推送到 `main`，并核对远端内容。

## 文档分工

- `README.md`：用户安装、模型、端口、故障排查与隐私承诺。
- `docs/protocol.md`：逆向证据、线协议规格与桥接取舍；不要加入任何实际密钥或个人令牌。
- `SECURITY.md`：报告与凭据处理约定。
