# Cherry Plus 协议逆向记录

分析日期：2026-12-17。证据来自本机可读的 Cherry Studio 2.2.8 桌面端主进程包，以及 CherryHQ/cherry-studio 公开仓库的同期实现作交叉核对。这里只记录互操作所需的线协议规格与公开模型元数据；不包含任何账号令牌、设备私钥、个人标识或厂商内置的登录签名密钥原文。

## 1. 两条容易混淆的链路

### 1.1 账号中心网页（HAR 能看到的）

浏览器里的 `https://cloud.cherryai.com.cn/account/` 是账号与订阅管理页面。页面脚本调用的是：

- `GET /api/v1/web-account/me`：网页登录账号信息。
- `GET /api/v1/web-account/plans`：套餐与权益展示。
- `GET /api/v1/web-account/billing/cn-subscriptions`：订阅计费页数据。

这些是**账号中心 Web API**，不是模型推理接口，也没有给出 Plus 模型的调用凭据。只在账号网页里抓 HAR 不会看到 Cherry Studio 桌面端的模型调用。

### 1.2 桌面端托管订阅（Cherry Cloud）

Cherry Studio 把内置供应商 `cherryai` / `cherryai-subscription` 的 Cherry Cloud 订阅模型交给主进程的 `CherryCloudService`。主进程向区域 API origin 发设备签名请求：

| 区域 | API origin |
| --- | --- |
| 中国大陆 `cn` | `https://cloud.cherryai.com.cn` |
| 国际 `global` | `https://cloud.cherryai.com` |

网页的 `web-account` Cookie 属于上一节；桌面端 Cloud 会话则是另一套设备绑定的产品会话，以本机 `userData/Credentials/cherry-account.json` 保存。两者不能互换。

模型调用路径最终仍是标准协议：

- `POST /v1/chat/completions`：OpenAI Chat Completions 格式，模型目录里 `endpoint_type` 为 `openai-chat-completions` 的模型走这里。
- `POST /v1/messages`：Anthropic Messages 格式，对应 `anthropic-messages`。实测 2.2.8 线上目录使用连字符，插件同时兼容下划线旧写法。

主进程 `buildCherryCloudProviderConfig` 把这两种 endpoint 映射到上述路径，并把 SDK 的占位 API key 换成设备签名 + Cloud 会话 Bearer。请求必须留在当前 Cloud API origin，且路径必须匹配。

## 2. 设备绑定会话

### 2.1 设备密钥

首次登录时客户端生成 Ed25519 密钥对：

- 公钥：SPKI DER 的最后 32 字节，base64url 无填充，作为 `device_public_key` 提交。
- 私钥：PKCS#8 DER，base64（不是 base64url），保存在本机凭证文件供后续请求签名。

每条认证请求额外带设备 id、机器码与临时请求 id。机器码由客户端用本机系统 UUID 做域分离 HMAC 得出：

```text
machineCode = base64url(HMAC-SHA256(
  key = UTF-8("cherry-studio:cloud-machine-code:v1"),
  data = UTF-8(platform) || 0x00 || UTF-8(小写且去连字符的机器 UUID)
))
```

这里参与 HMAC 的是 Node 的 `process.platform` 原值（官方 Windows 构建为 `win32`，另有 `darwin`、`linux`）；授权请求 JSON 里的 `platform` 映射为 `windows`/`darwin`/`linux`（官方 `CherryCloudService.platformName()` 在 macOS 返回 `darwin`；`macos` 只属于另一个 portal 登录接口，不能混用）。机器码避免把原始系统 UUID 直接发给云端；新实现应生成并持久化自己的设备密钥和机器标识，不要记录或输出本机原始 UUID。

### 2.2 请求签名 v2

认证请求使用的头：

| 请求头 | 值 |
| --- | --- |
| `Authorization` | `Bearer <access_token>`（需要 Bearer 的接口；刷新接口不带） |
| `Cherry-Device-ID` | 绑定到该设备的 UUID |
| `Cherry-Machine-Code` | 登录时提交的机器码 |
| `Cherry-Timestamp` | Unix 秒，十进制字符串 |
| `Cherry-Request-ID` | 每次请求新生成的 UUID |
| `Cherry-Body-SHA256` | 实际发送 body 字节的 SHA-256，小写十六进制 |
| `Cherry-Signature-Version` | `2` |
| `Cherry-Signature` | 下述规范串的 Ed25519 签名，base64url 无填充 |
| `Idempotency-Key` | `/v1/chat/completions` 或 `/v1/messages` 需要时为随机 32 字节 base64url；重试同一请求沿用同一值 |

签名输入是 UTF-8 编码的 8 行，以 `\n` 连接，无尾随换行：

```text
cherry-device-signature-v2
<大写的 HTTP 方法>
<URL 的 pathname + "?" + search，无查询时只有 pathname>
<Cherry-Timestamp>
<Cherry-Request-ID>
<Cherry-Body-SHA256 的十六进制>
<Idempotency-Key，或空字符串>
<Cherry-Machine-Code>
```

签名算法 Ed25519 对规范串本身签名（不先哈希，Ed25519 内部处理）。请求体哈希覆盖实际发送的精确字节，JSON 必须只序列化一次。重放或重试时用新的时间戳与 `Cherry-Request-ID` 重新签名，但幂等键保持一致。

### 2.3 从授权码到产品会话

客户端登录是浏览器授权码式流程，最终换取一个与本设备绑定的产品会话：

1. 客户端生成一次性 `state`、PKCE 的 `code_verifier`（均为随机 32 字节 base64url）与 `code_challenge = base64url(SHA-256(ASCII(code_verifier)))`，算法 `S256`。
2. 启动本地回环 HTTP 监听，在 `127.0.0.1:<随机端口>` 接收 `/cloud-auth/callback`，以收到的 port 作为 `callback_port`。
3. 向 `{apiOrigin}/api/v1/desktop/authorizations` POST：

   ```json
   {
     "state": "<state>",
     "code_challenge": "<S256 challenge>",
     "code_challenge_method": "S256",
     "device_public_key": "<raw 32-byte public key, base64url>",
     "machine_code": "<machineCode>",
     "platform": "windows",
     "client_version": "2.2.8",
     "callback_port": 12345
   }
   ```

   回应含 `authorization_id`、`authorization_url`、`expires_at`。
4. 客户端用系统浏览器打开 `authorization_url`。用户登录/确认后浏览器被重定向到本地回调，带 `authorization_id`、`state`、`handoff_code`，出错时带 `error`。实现必须校验 `state` 与挂起授权的 `authorization_id` 相同，只监听回环地址，并拒绝 `Host` 头不是 `127.0.0.1:<port>` 的请求（防 DNS rebinding）。
5. 向 `{apiOrigin}/api/v1/desktop/authorizations/{authorization_id}/exchange` POST：

   ```json
   {
     "state": "<state>",
     "handoff_code": "<callback handoff_code>",
     "code_verifier": "<code_verifier>"
   }
   ```

   回应含 `token_set` 与 `account` 快照（账号、会话、设备、权益、额度池）。

注意：上述创建授权与兑换接口不是设备签名，而是由 Cherry Studio 用内置的客户端 HMAC 签名：

```text
X-Client-ID: cherry-studio
X-Timestamp: <Unix 秒>
X-Signature: hex(HMAC-SHA256(clientSecret, 六行规范串))
```

六行规范串为：大写方法、URL 路径、查询串（无则为空）、`cherry-studio`、时间戳、精确请求体。这里的 `clientSecret` 是官方桌面构建时注入的共享密钥；本仓库不包含、不发布它。0.2.0 插件为了自己拉起浏览器授权，在登录时从本机已安装的官方客户端资源只读解析这个签名到内存（或由用户通过本机环境指定），只用于创建授权与兑换两个握手请求，不落盘、不进 auth、不用于设备推理。浏览器流程用官方接口真实创建授权成功（HTTP 201）。

### 2.4 token_set 与轮换

`token_set` 字段：

- `token_type`: `Bearer`
- `access_token`: 32 字节随机量，base64url
- `expires_in`: 秒
- `refresh_token`: 32 字节随机量，base64url
- `session_id`: UUID
- `session_expires_at`: ISO 时间

官方客户端在 `expires_at` 前 60 秒主动续期。本地磁盘只保存 refresh token、session id、设备 id、账号 id、显示名、session 到期时间与设备私钥等，**不保存 access token**；每次进程重启后用 refresh token 换 access token。

续期接口：

```http
POST {apiOrigin}/api/v1/product-sessions/refresh
Content-Type: application/json

{"session_id":"<session_id>","refresh_token":"<refresh_token>"}
```

它同样用 2.2 的设备签名，但**不带** `Authorization` 头。成功回应是新的 `token_set`，access 与 refresh 都会轮换。设计要点：

- 服务端在轮换后约 60 秒内对已被消费的旧 refresh token 重放同一结果（新请求 id 也接受）；之后旧 token 失效。
- 若回应丢失、断连或收到 `409 Cherry-Error-Code: REQUEST_REPLAYED`，应在宽限窗口内重新签名并重试，以取回轮换结果。
- 两个长期运行的进程不能各自持有同一份旧 refresh token 自行轮换：一个成功就会让另一个手里的旧 token 过期，表现为客户端被登出。
- 插件首选的浏览器登录创建**另一把设备密钥与另一个独立会话**，不与官方客户端共享 refresh token；它在 Magpie 私有存储中单飞续期。只有兼容回退的“导入已有会话”模式（显式设置 `CHERRY_STUDIO_CREDENTIAL_FILE` 指向凭证文件，或设置 `CHERRY_PLUS_ALLOW_IMPORT=1` 允许按默认路径发现）才复用同一条会话并把轮换结果原子镜像回原文件；镜像前会核对文件当前 `refreshToken`、`devicePublicKey` 和 `accountId` 是否仍与当前会话一致，若已被其他进程轮换或切换则不覆盖并返回 `warning`（是否展示取决于宿主是否读取该字段）。因此导入后应避免两个客户端并发刷新。

### 2.5 鉴权错误与续期信号

响应头 `Cherry-Error-Code` 给出机器可读原因，常见值：

| 状态 | code | 含义 |
| --- | --- | --- |
| 401 | `AUTH_REQUIRED` | 当前 access token 需刷新后重试；设备签名本身有效时先强制刷新一次 |
| 401 | `SESSION_EXPIRED` / `REAUTH_REQUIRED` | 会话失效/需重新登录，官方客户端清除本地会话 |
| 响应头 | `ACCOUNT_DISABLED` | 账号被禁用；客户端清除本地会话 |
| 409 | `REQUEST_REPLAYED` | 同一续期请求重放，可重签名再取结果 |
| 429 | `QUOTA_EXHAUSTED` | 套餐额度耗尽；不自动重试计费请求，刷新套餐快照 |
| 403 | `ENTITLEMENT_INACTIVE` | 权益不可用，模型同步应失效重取 |

成功模型请求后网关会清除账号的失效标记。模型不可用与登录无效不同，不要把上游模型 401 当成 Cloud 会话过期。

插件对外只保留形如 `^[A-Z][A-Z0-9_]{0,63}$` 的 `Cherry-Error-Code`；空或纯空白头返回 `undefined` 以便保留默认兜底码，其他不符合格式的值统一归为 `UPSTREAM_ERROR`，且不回显响应体。

## 3. 订阅、模型目录与用量

认证请求（Bearer + 设备签名）：

- `GET /api/v1/account`：账号快照。实测顶层为 `measured_at, account, session, device, entitlements, quota_pools`。`account` 有 `id,status,display_name`（实测桌面接口返回脱敏手机号，不提供网页昵称）；`entitlements[]` 含 `plan_id,plan_name,is_free,status,model_ids,starts_at,expires_at`。**共享额度池在顶层 `quota_pools[]`**，不是嵌套在 entitlement 内。
- 顶层额度对象示例：`{allocation_id,display_name:"Plus 月度共享额度",measurement_kind:"money",currency:"CNY",model_ids:[...],windows:[{window_type:"subscription_month",duration_seconds,limit_units,used_units,active_reserved_units,remaining_units,period_start,period_end,next_recovery_at}]}`。真实余额百分比 = `(limit_units-used_units)/limit_units`；不能把嵌套空数组误当作“无额度”。
- `GET /v1/models?limit=1000&catalog=full`：完整已发布模型目录。旧客户端不带 `catalog=full` 时服务端只给已有权益的旧列表。客户端请求可选带 `anthropic-version: 2023-06-01`。
- `GET /api/v1/account/plans`：账号套餐权益的展示数据。
- `GET /api/v1/public/plans`：无需会话的公开套餐说明。

模型目录条目（宽松对象，可能新增字段）：

```json
{
  "id": "deepseek-v4.1-flash",
  "display_name": "DeepSeek V4.1 Flash 1017",
  "endpoint_type": "openai-chat-completions",
  "context_window": 1000000,
  "max_output_tokens": 393216,
  "capabilities": ["function-call", "reasoning", "image-recognition"],
  "available_features": ["agent", "chat", "translate"],
  "provider": null,
  "gateway_enabled": true,
  "activation_required": false,
  "requires_login": true,
  "requires_plan": false,
  "is_free": false,
  "standalone": false,
  "is_default": false
}
```

哪些模型对本账号可用：AMD 独立免费模型看 `provider == "amd"` 与 `activation_required`；`standalone: true` 的模型登录即用或满足 `requires_login: false`；其余需要有活跃 entitlement 的 `model_ids` 包含该模型。套餐的额度池由多个模型共享；某个模型的池已用满只是该模型额度耗尽，其他池不因此获得额度。客户端据此展示和筛选，真正放行与扣额仍由服务端在推理请求时决定。

模型调用通过 `modelFetch`：有会话时走上面的 Bearer + v2 设备签名，并附加 `Idempotency-Key`；未登录时只有一小部分独立/游客模型，请求走另一套客户端 HMAC（不是付费 Plus 的路径）。插件使用自己的完整设备会话，不走游客路径。

## 4. 0.2.0 插件实现：独立浏览器登录与直连

### 4.1 用自己的设备走官方浏览器授权

`src/browser-login.mjs` 复现官方登录的三段式：

1. `POST {origin}/api/v1/desktop/authorizations`，JSON 含 `state`、`code_challenge`（S256）、`device_public_key`（插件新生成的 Ed25519 raw 32 字节 base64url）、`machine_code`、`platform`、`client_version`、`callback_port`。客户端 HMAC 头见 2.3。实测成功返回 `201`，含 UUID `authorization_id`、`authorization_url`（`https://accounts.cherryai.com.cn/desktop/authorize?...`）和 `expires_at`。
2. 浏览器打开 `authorization_url` 完成登录/确认，随后重定向到 `http://127.0.0.1:<callback_port>/cloud-auth/callback?authorization_id=...&state=...&handoff_code=...`（错误时为 `error`）。插件只在回环随机端口接收回调；请求 `Host` 必须是 `127.0.0.1:<callback_port>`，且只有 `state` 与 `authorization_id` 都匹配的请求才会被接受，无效请求不会消耗待登录流程；一次登录的 `complete()` 只能消费一次。
3. `POST {origin}/api/v1/desktop/authorizations/{authorization_id}/exchange`，JSON 是 `{state,handoff_code,code_verifier}`，同样用客户端 HMAC。成功回复 `{token_set, account}`；`account.device.id` 是服务端给这把新设备的 UUID。

Magpie 宿主打开浏览器并自动执行 callback，插件把新会话以 `type:"oauth"` 保存到自己的 `plugin-auth.json`，不含 `credentialPath`。这是与官方客户端并存的第二把设备密钥/会话。实测 `magpie plugin login cherry-plus`：Magpie 自动打开默认浏览器，浏览器已有会话自动确认，命令行随后显示登录成功；保存的新 device id 与导入会话不同，`hasCredentialPath=false`。强制到期后 `magpie quota cherry-plus` 触发 `auth.refresh`，成功轮换且有效期恢复到约 600 秒。

**客户端 HMAC secret 的处理**：需要握手但 secret 是官方发行物。插件仓库不含该值。运行时从本机官方客户端资源在内存中解析签名：

- 安装版：对 `resources/app.asar` 做只读 ASAR header 解析，读取 `package.json.main` 指向的主进程入口，在内存中匹配客户端签名常量。
- Windows 便携版：在桌面/下载等目录发现 `Cherry-Studio-*-portable.exe`，调用系统 `tar.exe -xO -f <exe> resources/app.asar` 只把该成员输出到 stdout（不落盘解包、不写临时文件），在内存中解析，避免压缩包控制落盘路径。（已在 Windows `bsdtar 3.8.9` 上用合成 tar/7z 归档验证 `-xO` 二进制字节无损输出；但真实厂商 NSIS7z 便携版 `.exe` 尚待实机复测。历史展开实现实测约 12–13 秒；当时用 `cwd` 而非 `-C`，因为 Windows bsdtar 的 7z 解析器把 `-C` 当归档成员。）
- 环境覆盖：`CHERRY_STUDIO_APP_ASAR` 指定官方资源；`CHERRY_STUDIO_CLIENT_SECRET` 指定本机已有 64 位 hex。该值只在一次 authorize 闭包的内存生存期使用，不写入 auth、日志或仓库。
- 若官方签名不可用，且显式设置 `CHERRY_STUDIO_CREDENTIAL_FILE` 指向凭证文件，或设置 `CHERRY_PLUS_ALLOW_IMPORT=1` 允许按默认路径查找时，才会回退读取已有 `cherry-account.json` 并复用其设备会话（先 refresh、核对文件当前 refresh token 仍是本次刷新使用的值后，把新 refresh 镜像回原文件，再保存 Magpie 记录；冲突时不覆盖并给出 warning）。该兼容路径才共享令牌；独立浏览器路径不碰该文件。

### 4.2 模型目录、权益与额度（真实字段）

认证 `GET /api/v1/account` 与 `GET /v1/models?limit=1000&catalog=full`。实测目录包含付费 Plus、`standalone:true` 的免费模型以及 `provider:"amd"` 的模型；插件按活跃 entitlement 的 `model_ids` + standalone/AMD 可用性过滤。当时观察到 5 个可用模型：

| 线协议 id | 显示名 | 上下文 | 最大输出 | capabilities |
| --- | --- | --- | --- | --- |
| `deepseek-v4.1-flash` | DeepSeek V4.1 Flash 1017 | 1,000,000 | 393,216 | function-call、reasoning、image-recognition |
| `deepseek-v4.1-flash-1214` | DeepSeek V4.1 Flash 1214 | 1,000,000 | 393,216 | function-call、reasoning、image-recognition |
| `glm-5.3-flash` | GLM 5.3 Flash | 1,000,000 | 128,000 | function-call、reasoning、image-recognition、video-recognition |
| `qwen3.8-flash` | Qwen 3.8 Flash | 1,000,000 | 128,000 | function-call（上线目录未标 reasoning） |
| `deepseek-v4.1-flash(free)` | DeepSeek V4.1 Flash 1214 Free | 1,000,000 | 384,000 | function-call、reasoning、image-recognition |

目录不含推理档位。插件为已知 Plus 模型补充档位（DeepSeek 四个含 none、GLM 三个、Qwen 不列），并映射实时 `capabilities`。`endpoint_type` 实测为连字符：`openai-chat-completions` → `@ai-sdk/openai-compatible`，`anthropic-messages` → `@ai-sdk/anthropic`。Magpie host 用模型键覆盖顶层 id，故返回对象必须带原始 `api.id` 与 `api.npm`、`api.url`；`deepseek-v4.1-flash-free` 的线协议 id 必须保留 `(free)`。

真实用量字段与投影已在第 3 节记录：顶层 `quota_pools[].windows[]` 为 money/CNY 单位，`used_units/limit_units` 得出已用百分比；`resetsAt=next_recovery_at`，`until=entitlement.expires_at`，`plan=plan_name`。具体数值与重置时间随账号和周期变化，不在文档中固定。

### 4.3 实测推理与边界

- 浏览器独立会话建立后，Cherry Studio 进程数量为 0、`:23333` 无监听；经 Magpie 网关调用 `cherry-plus/deepseek-v4.1-flash` 仍 `HTTP 200`、`finish_reason: stop`、正文 `PONG`，usage 含 reasoning token 明细。
- 流式 `stream:true` 返回 `text/event-stream`，增量 `1 2 3 4 5`，收到 `[DONE]`。
- `/api/v1/product-sessions/refresh` 真实调用成功，旧 refresh 被新对替换；独立会话仅更新 Magpie 记录，导入会话同步更新原 `cherry-account.json`。
- 额度扣减、429/QUOTA_EXHAUSTED、会话最终有效期/撤销仍由服务端决定；插件不伪造或绕过。若服务端撤销独立会话，重新浏览器登录即可生成新设备。
- 0.1.x 使用过的 `:23333` 本机网关不再是运行时依赖；其 `cherryai-subscription:` 前缀也只属于旧网关，直连时不能带到原始模型 id 上。

## 5. 复核索引

公开上游源码可用于核对本文协议（版本更新后行号可能移动）：

- `src/main/services/cherryCloud/CherryCloudService.ts`：API origin、授权/兑换、设备签名请求、刷新、模型同步与错误分类。
- `src/main/services/cherryCloud/crypto.ts`：Ed25519 密钥、幂等键、v2 规范串与签名头。
- `src/main/services/cherryCloud/machineCode.ts`：机器码域分离 HMAC。
- `src/main/services/cherryCloud/contracts.ts`、`src/shared/ipc/schemas/cherryCloud.ts`：请求/回应与模型字段约束。
- `src/main/services/cherryCloud/CherryCloudLoopbackCallback.ts`：回环监听、回调路径、完成页跳转。
- `src/main/services/cherryCloud/README.md`：会话轮换宽限、重试与模型同步策略的官方说明。
- `src/main/ai/provider/cherryCloud.ts`：Cloud 模型如何映射到 `/v1/chat/completions` 与 `/v1/messages`。

上游仓库：<https://github.com/CherryHQ/cherry-studio>。本机 2.2.8 的主进程包与同期公开实现相互印证；本文不承诺其他版本保持相同登录参数或签名算法。
