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

- `POST /v1/chat/completions`：OpenAI Chat Completions 格式，模型目录里 `endpoint_type` 为 `openai_chat_completions` 的模型走这里。
- `POST /v1/messages`：Anthropic Messages 格式，对应 `anthropic_messages`。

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

这里参与 HMAC 的是 Node 的 `process.platform` 原值（官方 Windows 构建为 `win32`，另有 `darwin`、`linux`）；授权请求 JSON 里的 `platform` 才使用映射后的 `windows`/`macos`/`linux`。机器码避免把原始系统 UUID 直接发给云端；新实现应生成并持久化自己的设备密钥和机器标识，不要记录或输出本机原始 UUID。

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
4. 客户端用系统浏览器打开 `authorization_url`。用户登录/确认后浏览器被重定向到本地回调，带 `authorization_id`、`state`、`handoff_code`，出错时带 `error`。实现必须校验 `state` 与挂起授权的 `authorization_id` 相同，并只监听回环地址。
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

六行规范串为：大写方法、URL 路径、查询串（无则为空）、`cherry-studio`、时间戳、精确请求体。这里的 `clientSecret` 是官方桌面构建时注入的共享密钥；本仓库不包含、不提取、不发布它。因此本插件没有实现独立的浏览器授权端点。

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
- 选择共享 `cherry-account.json` 的直连模式时，需要与官方客户端协同持久化轮换结果并处理并发刷新；本插件刻意避开这个故障面，改用下面的本机网关。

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

## 3. 订阅、模型目录与用量

认证请求（Bearer + 设备签名）：

- `GET /api/v1/account`：账号快照，`entitlements` 列出权益 `status`（`active`/`inactive`/`expired`）、`is_free`、`plan` 与 `model_ids`；`quota_pools` 列出共享额度池的 `model_ids` 与每个窗口的 `limit_units` / `used_units`。
- `GET /v1/models?limit=1000&catalog=full`：完整已发布模型目录。旧客户端不带 `catalog=full` 时服务端只给已有权益的旧列表。客户端请求可选带 `anthropic-version: 2023-06-01`。
- `GET /api/v1/account/plans`：账号套餐权益的展示数据。
- `GET /api/v1/public/plans`：无需会话的公开套餐说明。

模型目录条目（宽松对象，可能新增字段）：

```json
{
  "id": "deepseek-v4.1-flash",
  "display_name": "DeepSeek V4.1 Flash 1017",
  "endpoint_type": "openai_chat_completions",
  "context_window": 1000000,
  "max_output_tokens": 393216,
  "capabilities": ["function-call", "reasoning", "image-recognition"],
  "available_features": ["agent", "chat", "translate"],
  "provider": null,
  "standalone": false,
  "is_default": false
}
```

哪些模型对本账号可用：AMD 独立免费模型看 `provider == "amd"` 与 `activation_required`；`standalone: true` 的模型登录即用或满足 `requires_login: false`；其余需要有活跃 entitlement 的 `model_ids` 包含该模型。套餐的额度池由多个模型共享；某个模型的池已用满只是该模型额度耗尽，其他池不因此获得额度。客户端据此展示和筛选，真正放行与扣额仍由服务端在推理请求时决定。

模型调用通过 `modelFetch`：有会话时走上面的 Bearer + v2 设备签名，并附加 `Idempotency-Key`；未登录时只有一小部分独立/游客模型，请求走另一套客户端 HMAC（不是付费 Plus 的路径）。这也是为什么本插件不把免费游客接口当作 Plus 直连。

## 4. 本地 OpenAI 兼容网关（本插件采用的接入点）

Cherry Studio 2.2.8 启动后，主进程的 `ApiGatewayService` 在本机 `23333` 端口提供 API。实测其公开说明文档在 `/openapi/json`，`/health` 返回正常；本地回环请求不需要额外 API key。它复用了 Cherry Studio 内已登录的供应商与 Cloud 会话，因此插件可以直接把它当作本机上游。

实测 `GET http://127.0.0.1:23333/v1/models` 返回：

```json
{
  "object": "list",
  "data": [
    {"id":"cherryai-subscription:deepseek-v4.1-flash","object":"model","owned_by":"deepseek"},
    {"id":"cherryai-subscription:deepseek-v4.1-flash-1214","object":"model","owned_by":"deepseek"},
    {"id":"cherryai-subscription:glm-5.3-flash","object":"model","owned_by":"zhipu"},
    {"id":"cherryai-subscription:qwen3.8-flash","object":"model","owned_by":"alibaba"},
    {"id":"cherryai-subscription:deepseek-v4.1-flash(free)","object":"model","owned_by":"deepseek"}
  ]
}
```

相关端点（以该版本 `/openapi/json` 为准）包括：

- `POST /v1/chat/completions`：OpenAI Chat Completions，支持 `stream: true` 的 SSE。
- `POST /v1/messages/`、`POST /v1/messages/count_tokens`：Anthropic Messages。
- `POST /v1/responses/`：OpenAI Responses。
- `POST /v1beta/models/*`：Gemini。
- `GET /v1/models/` 或 `/v1/models`：已启用模型的 OpenAI 列表。

Cherry Studio 会把网关传来的 OpenAI 请求转成供应商实际格式；`cherryai-subscription:*` 的 `model` 是它路由到 Cherry Plus 的完整模型名。若直接把内部短名（如 `deepseek-v4.1-flash`）发给网关，会得到类似 `Invalid model format: "...". Expected "providerId:apiModelId"` 的 400，所以插件在 Magpie 模型上保留两套 id：Magpie 路由用的短键与线协议用的 `api.id`。

### 4.1 模型元数据来源

网关的 `/v1/models` 只给 id、owner、创建时间，不返回上下文长度、输出上限、工具/图片/推理档位。Cherry Studio 会在同步 Cloud 目录后把元数据落到本地 `user_model`（`provider_id = cherryai-subscription`）。只读核对到的 5 个 Cherry Plus 模型公开元数据如下：

| 裸 id | 显示名 | 上下文 | 最大输出 | 能力 | 推理可选档位 |
| --- | --- | --- | --- | --- | --- |
| `deepseek-v4.1-flash` | DeepSeek V4.1 Flash 1017 | 1,000,000 | 393,216 | function-call、reasoning、image-recognition | none、low、high、max |
| `deepseek-v4.1-flash-1214` | DeepSeek V4.1 Flash 1214 | 1,000,000 | 393,216 | function-call、reasoning、image-recognition | none、low、high、max |
| `glm-5.3-flash` | GLM 5.3 Flash | 1,000,000 | 128,000 | function-call、reasoning、image-recognition、video-recognition | low、high、max |
| `qwen3.8-flash` | Qwen 3.8 Flash | 1,000,000 | 128,000 | function-call | 能力表未标 reasoning；插件不暴露推理档位 |
| `deepseek-v4.1-flash(free)` | DeepSeek V4.1 Flash 1214 Free | 1,000,000 | 384,000 | function-call、reasoning、image-recognition | none、low、high、max |

插件使用 OpenAI 兼容路径，因此图片输入只标 `text`、`image`，不把上游元数据里的视频识别直接当作 Chat Completions 已适配的视频多模态能力。模型或服务端更新后，以实时 `/v1/models` 与真实调用为准。

### 4.2 实测边界与观察

- 直接向 `:23333/v1/chat/completions` 请求免费模型时，网关一度返回上游的 `429 The request rate is too high.`；这不是模型 id 格式错误，也不是插件生成本地限流。
- 经 Magpie 网关调用付费 Plus 模型 `cherry-plus/deepseek-v4.1-flash` 成功：非流式 `finish_reason: stop`，正文 `PONG`，usage 包含 completion 的 reasoning token 明细；流式收到增量与 `[DONE]`。说明签名/计费由 Cherry Studio 正常完成，插件只做本机适配。
- 官方 `/v1/models` 是否列出某模型是本地已启用目录；最终可用性、配额扣减、超额拒绝仍由 Cherry Cloud 服务端决定。
- 本地网关未向插件提供可直接映射为 Magpie `auth.usage` 的套餐剩余窗口，因此本插件当前不在 Magpie 用量卡里显示 Cloud 剩余百分比；以 Cherry Studio 个人信息页为准。
- 不同 Cherry Studio 版本的网关地址、路径或是否启用该端口可能变化；可通过插件端点配置适配回环端口，异常时先以该版本 `/openapi/json` 与 `/health` 为准。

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
