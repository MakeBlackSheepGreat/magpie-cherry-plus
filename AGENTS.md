# AGENTS.md — 给代码 Agent 的工作指南

本仓库是 `magpie-cherry-plus` 0.2.x：**Cherry Plus 独立直连 Magpie 插件**。首选登录是插件自己发起的浏览器授权（新 Ed25519 设备密钥 + PKCE + 回环回调），会话完全独立于 Cherry Studio；运行时只依赖 Magpie，不依赖 Cherry Studio 进程或 `:23333` 网关。客户端资源只在浏览器登录握手中用于在内存里临时解析官方客户端 HMAC 签名；已有 `cherry-account.json` 仅作签名不可用时的兼容导入。

开始前读 [README.md](README.md) 与 [docs/protocol.md](docs/protocol.md)。

## 命令

```powershell
npm test
npm run check
```

- Node 22+ 原生测试，无 npm 安装步骤；Magpie 用自带 Bun 运行。
- 本地安装 `magpie plugin add <仓库绝对路径>`，登录 `magpie plugin login cherry-plus`。
- 发布到 npm：`npm publish --registry=https://registry.npmjs.org --access public`；推送 `v*` tag 时 `.github/workflows/publish.yml` 会用 npm trusted publishing 自动发布（需先在 npmjs.com 包设置里配置 trusted publisher）。
- 修改代码后桌面 Magpie 或 CLI 宿主可能是旧进程；插件页关开或重新登录。真实推理只做最小次数。

## 布局与硬性不变量

- `index.mjs`：只导出 `CherryPlusPlugin`（测试仅经 `._internal`）。Magpie 会把每个导出函数当插件。
- `src/cloud.mjs`：
  - origins 仅允许 `https://cloud.cherryai.com.cn` / `https://cloud.cherryai.com`；拒绝其他 origin、重定向、URL 凭据。
  - `computeMachineCode` = HMAC-SHA256(key=`cherry-studio:cloud-machine-code:v1`, data=`process.platform + "\0" + 去连字符机器UUID`)，base64url。读取 Windows `System32\reg.exe` 的 MachineGuid；原始标识只作 HMAC 输入，不存不输出，只保存派生的 43 字符 machineCode。
  - `createDeviceSignatureHeaders` 固定 8 行无尾换行：`cherry-device-signature-v2`、大写法、pathname+search、秒时间戳、新 UUID、实际 body 字节 sha256 hex、Idempotency-Key 或空、machineCode。Ed25519 签 UTF-8 规范串，base64url。
  - `refreshProductSession`：POST `/api/v1/product-sessions/refresh`，无 Bearer，有设备签名；轮换 access/refresh。网络错误/5xx/`409 REQUEST_REPLAYED` 重新签名重试；错误无 token/响应体。实测 access 600s，`refreshLead=120000`。
  - `cloudRequest`：持续剥离入站 Authorization、Proxy-Authorization、x-api-key、Cookie、Origin、Referer、x-magpie-*、cherry-*、Idempotency-Key，再重建 Bearer/幂等键/签名。哈希与签名必须针对实际发送的同一份字节。推理 `timeoutMs:0`，流式不得设 30s 总超时。
  - 导入凭证校验公私钥匹配与到期；仅在 `CLIENT_SIGNER_UNAVAILABLE` 且显式设置 `CHERRY_STUDIO_CREDENTIAL_FILE` 或 `CHERRY_PLUS_ALLOW_IMPORT=1`（`true`/`yes`）时才允许导入已有 `cherry-account.json`。`mirrorCredential` 原子回写原文件，写前及 rename 前核对 `refreshToken`/`devicePublicKey`/`accountId`，返回 `{ok,changed}` 或 `{ok:false,reason}`。浏览器独立会话不设 `credentialPath`、不读写官方凭证。显式凭证路径写错不可回退其他账号文件。
- `src/browser-login.mjs`：
  - **不得把从官方客户端提取的客户端 HMAC secret 硬编码、提交、写日志或存入 auth**。运行时 `resolveClientSigner` 先读 `CHERRY_STUDIO_CLIENT_SECRET`（仅支持 64hex）；否则只读官方安装的 `resources/app.asar`，Windows 便携版用系统 `tar.exe -xf ... resources/app.asar` 在 cwd 临时目录展开后提取，finally 删除临时目录。临时文件不留在仓库。
  - `createClientHmacHeaders` 仅用于 `POST /api/v1/desktop/authorizations` 与 `/exchange`：6 行大写方法/path/query/`cherry-studio`/秒时间戳/精确 body 的 HMAC-SHA256 hex；头 X-Client-ID、X-Timestamp、X-Signature。不得用于设备推理/续期。
  - 浏览器授权必须生成自己的新 Ed25519 设备密钥；随机 state、verifier、challenge=SHA256(ascii verifier) base64url；只监听 127.0.0.1 随机端口 `/cloud-auth/callback`，校验 `Host` 为 `127.0.0.1:<port>` 与 state+authorization_id+handoff_code（不匹配不消耗流程）；`complete()` 单次消费；授权 URL 仅官方 `accounts.cherryai.com(.cn)/desktop/authorize`；PKCE verifier 不放 URL。超时/取消关闭监听。回调 HTML 不加载外部资源、不输出敏感信息。
  - 提取签名耗时实测约 12s；签名值只在一次 authorize 闭包内存里使用，不持久化。
- `src/core.mjs`：
  - `createCherryPlusPlugin(deps)` 可注入 `fetchImpl/getMachineCode/resolveClientSigner/startBrowserAuthorization/now/env/home/credentialPath` 供测试。
  - 单一 oauth method 的 `authorize` 优先浏览器流程：返回 `{url,instructions,method:"auto",callback}`，callback 等 `started.complete()` 后返回 `{type:"success",refresh,access,expires,sessionId,sessionExpiresAt,apiOrigin,deviceId,devicePrivateKey,devicePublicKey,machineCode,vendorAccountId,accountId,displayName}`（多余字段由 Magpie 保存）。Magpie 剥离 type 保存为 oauth。
  - 仅 `resolveClientSigner` 抛 `CLIENT_SIGNER_UNAVAILABLE` 且满足显式导入开关时回退导入已有 `cherry-account.json`；导入先 refresh 换新令牌、立即镜像再请求账号快照。不要在浏览器流程失败时无条件导入。
  - 账号标签：`alias = options.accountLabel || env.CHERRY_PLUS_ACCOUNT_NAME || friendlyNameFromAccount(snapshot)`，别名只在导入/登录时读取。实际桌面 Cloud 默认 display_name 是脱敏手机号；仓库测试禁止写真实昵称/号码。
  - `auth.refresh(auth)` 返回 `{access,refresh,expires,sessionId,sessionExpiresAt}`；仅 auth.credentialPath 存在时镜像文件；失败不得丢已轮换令牌。`auth.usage` 用 `fetchAccountSnapshot` + `usageFromAccount`。
  - `loader` 仅接受已保存 `type:"oauth"` 有 access/devicePrivateKey 的记录。`baseURL=<origin>/v1`，apiKey 可传当前 access，但自定义 fetch 会剥离再重签。只允许 POST `/v1/chat/completions`、`/v1/messages`，每次新 Idempotency-Key，传 AbortSignal，`timeoutMs:0`。
  - `provider.models` 认证请求 `/api/v1/account` 与 `/v1/models?limit=1000&catalog=full`，过滤账号可用模型。真实 `endpoint_type` 用连字符 `openai-chat-completions`/`anthropic-messages`，兼容下划线；映射 `@ai-sdk/anthropic` 或 `@ai-sdk/openai-compatible`。模型必须保留原始 `api.id`（`deepseek-v4.1-flash(free)` 括号）、`api.npm`、`api.url`；顶层 id 会被 host 覆盖为键。
  - 可用：活跃 entitlement 的 `model_ids`，或 `standalone:true`，或 AMD 且 `activation_required!==true`。目录可能包含锁定或未激活模型，按权益过滤后只暴露当前账号可用的模型。能力：caps `reasoning`/`function-call`/`image-recognition`。目录无推理档位，`KNOWN_MODELS` 只补充已公开档位。
  - `usageFromAccount`：真实快照 `entitlements[]` 有 `status,is_free,plan_name,expires_at,model_ids`；共享额度在**顶层** `account.quota_pools[].windows[]`（`limit_units,used_units,duration_seconds,period_end,next_recovery_at,currency`）。保留嵌套兼容但主路径必须读顶层。按真实比值显示，不编造用量。

## 隐私与安全红线

1. 不提交/打印：真实 `cherry-account.json`、Magpie `plugin-auth.json`、token、私钥、machineCode、原始机器 UUID、账号/会话/设备 UUID、手机号/邮箱/昵称、HAR、截图、Cookie、日志/DB、绝对用户目录。测试只用临时生成密钥、合成 UUID、`Tester`。
2. **厂商客户端签名值不进仓库**：只在浏览器握手运行时从本机官方资源只读提取到内存；测试只用合成 64hex 假值。不要打印真实提取结果，不缓存外部文件。
3. 不绕权益/计费、不伪造响应/用量/机器码。查询/推理使用对应自己的设备会话；导入会话与官方共享令牌，浏览器新会话独立。
4. 改协议或认证后先 `npm run check`；真实测试只用少量短请求。验证自动 refresh 时可临时调近 Magpie 的 expires 后 `magpie quota cherry-plus`，检查指纹改变与有效期恢复；不要留下含真实令牌的备份在工作区。
5. 桌面 Magpie 可能缓存旧宿主；必要时关闭/重开插件或重新 CLI login。真实独立登录若 CLI 长时间等待浏览器，用后台任务与 `--no-open` 查 URL/状态，别重复发起多个待授权请求。
6. 推送仅在用户明确要求时；local git 用 noreply 作者，不改全局配置，不建无关仓库/tag。推送前跑隐私扫描并核对 staged。

## 验收清单

- `npm run check`：21+ 测试，含独立 HMAC 向量、真实 Ed25519 verify、原始 body 哈希、refresh 重试/拒绝无泄漏、凭证、目录/额度映射、合成源的签名解析、客户端 HMAC、回环 PKCE 成功与错误 state、插件浏览器回调、兼容导入。
- 实机：官方客户端未运行且 23333 无监听；`magpie plugin login cherry-plus` 应自行打开浏览器并保存 `hasCredentialPath=false` 的独立 oauth；`magpie plugin --json` 检查 accountId、apiId（free 括号）、usage true；通过 Magpie 网关做非流式/流式；`magpie quota cherry-plus` 显示真实账号/套餐/额度；强制到期触发续期验证。
- 实机测试后清理 `.private` 备份；Git 只含脱敏源码、测试、README/AGENTS/SECURITY/docs/workflow/LICENSE。
