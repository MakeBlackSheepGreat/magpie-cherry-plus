# magpie-cherry-plus

把 **Cherry Studio 里已登录的 Cherry Plus 订阅**接入 [Magpie](https://github.com/yetone/magpie) 的供应商插件。安装后，Magpie 中会出现 `cherry-plus` 供应商，以及 `cherry-plus/<模型>` 形式的模型，可供 Codex、Claude Code、OpenCode 等接入 Magpie 网关的 Agent 使用。

> 非官方社区插件，与 Cherry Studio、Cherry AI 或 Magpie 官方无隶属关系。当前实现是**本机网关桥接模式**：请求仍由已登录的 Cherry Studio 发往 Cherry Cloud，插件不保存你的 Cherry 账号令牌，也不改变套餐权益或计费。

## 为什么采用本机网关

Cherry Plus 的桌面端协议已经过逆向并记录在 [docs/protocol.md](docs/protocol.md)：它使用绑定设备的 Ed25519 会话、每次请求签名，以及**会轮换的 refresh token**。把 `cherry-account.json` 里的会话复制到另一个长期运行的插件里，两个程序会争用同一个一次性 refresh token，可能把官方客户端挤下线；把厂商内置的登录签名密钥发布到公开仓库也不合适。

因此本插件复用 Cherry Studio 自己启动的**本机回环 API 网关**（默认 `http://127.0.0.1:23333/v1`）：

```text
Agent → Magpie 网关(:3425) → cherry-plus 插件 → Cherry Studio 本机网关(:23333)
                                                   → Cherry Cloud → Cherry Plus 模型
```

- **不复制凭据**：不读取 `cherry-account.json`，不读取浏览器 Cookie/HAR，不保存 access token 或 refresh token。
- **只走回环**：只允许 `127.0.0.1`、`localhost`、`::1` 上的 `/v1` 基地址。
- **不泄漏请求头**：插件发出的 fetch 会移除 `Authorization`、`x-api-key`、`Cookie`、`x-magpie-*` 等头。
- **不接管登录**：Cherry Studio 保持登录与续期，插件里保存的只是本地占位标记与网关地址。
- **不绕过配额**：额度、限流、模型权限仍由 Cherry Studio 和 Cherry Cloud 服务端判定。

如果你需要不启动 Cherry Studio 的独立直连实现，[docs/protocol.md](docs/protocol.md) 给出了可复现的协议分析，也说明了为何本仓库默认不采用共享旋转令牌的路线。

## 已验证环境

| 组件 | 版本 |
| --- | --- |
| Magpie | 0.1.6649（Windows） |
| Cherry Studio 便携版 | 2.2.8 |
| Node.js（仅开发测试） | 24.11.1 |

2026-12-17 在本机实际安装、登录并验证：

- `npm test`：10 项测试全部通过。
- Magpie 供应商列表出现 `cherry-plus`，模型目录返回 5 个模型。
- 经 Magpie 网关调用 `cherry-plus/deepseek-v4.1-flash`，非流式返回 `HTTP 200`、正文 `PONG`；
- 同一模型 `stream: true` 返回 `text/event-stream`，收到增量内容 `1 2 3 4 5` 与 `[DONE]`。

## 前置条件

1. 本机已安装并启动 Cherry Studio，且已登录拥有 Cherry Plus 的账号（在 Cherry Studio 里能正常用 Plus 模型聊天）。
2. Cherry Studio 的本地 API 网关正在运行，默认监听 `127.0.0.1:23333`。实测 2.2.8 启动后会开启该网关，`GET http://127.0.0.1:23333/health` 返回 `{"status":"ok",...}`。
3. 已安装 Magpie；其 Agent 页面或 CLI 能正常使用其他供应商。

Cherry Studio 不在本机运行时，本插件会明确报网关不可达；它不是离线服务。

## 安装

从 GitHub 安装（Magpie 会通过 Bun 拉取仓库并加载根目录的 `package.json`）：

```powershell
magpie plugin add github:MakeBlackSheepGreat/magpie-cherry-plus
magpie plugin login cherry-plus
```

也可以把本仓库克隆到本地后就地加载：

```powershell
git clone https://github.com/MakeBlackSheepGreat/magpie-cherry-plus.git
magpie plugin add .\magpie-cherry-plus
magpie plugin login cherry-plus
```

或者在 Magpie 的「插件 → 添加插件」中以文件夹路径或 `github:MakeBlackSheepGreat/magpie-cherry-plus` 添加，然后在供应商 `Cherry Plus` 那一行点登录。登录不会要求输入 API Key，也不会弹出网页：它只探测本机网关并保存一个非机密的本地占位标记。

确认状态（请只查看 `cherry-plus` 这一项，输出还包含你其他供应商的账号名）：

```powershell
magpie plugin --json
```

预期 `cherry-plus` 的 `signedIn` 为 `true`，模型数为 5。

## 使用

在 Magpie 的 Agent 页面为要用的 Agent 选择 `Cherry Plus` 下的模型，或使用 CLI，例如：

```powershell
magpie codex cherry-plus/deepseek-v4.1-flash
```

模型选择器里显示 `cherry-plus/<模型键>`。插件把模型键映射为 Cherry Studio 网关要求的完整 `cherryai-subscription:<模型名>` 再发出请求；Agent 和 Magpie 路由只需要使用较短、URL 友好的键。

### 模型目录（Cherry Plus，实测 2026-12-17）

| Magpie 模型键 | 发给 Cherry Studio 的 API id | 显示名 | 上下文 / 最大输出 | 工具调用 | 推理档位 | 图片输入 |
| --- | --- | --- | --- | --- | --- | --- |
| `deepseek-v4.1-flash` | `cherryai-subscription:deepseek-v4.1-flash` | DeepSeek V4.1 Flash 1017 | 1,000,000 / 393,216 | 支持 | none、low、high、max | 支持 |
| `deepseek-v4.1-flash-1214` | `cherryai-subscription:deepseek-v4.1-flash-1214` | DeepSeek V4.1 Flash 1214 | 1,000,000 / 393,216 | 支持 | none、low、high、max | 支持 |
| `glm-5.3-flash` | `cherryai-subscription:glm-5.3-flash` | GLM 5.3 Flash | 1,000,000 / 128,000 | 支持 | low、high、max | 支持 |
| `qwen3.8-flash` | `cherryai-subscription:qwen3.8-flash` | Qwen 3.8 Flash | 1,000,000 / 128,000 | 支持 | — | 不支持 |
| `deepseek-v4.1-flash-free` | `cherryai-subscription:deepseek-v4.1-flash(free)` | DeepSeek V4.1 Flash 1214 Free | 1,000,000 / 384,000 | 支持 | none、low、high、max | 支持 |

模型清单每次由本机网关的 `GET /v1/models` 动态读取；上表是截至验证时的 Plus 目录与从 Cherry Studio 本地模型元数据核对出的能力。云端新增模型时无需改插件即可被发现；新模型在插件里先用保守的默认元数据（128K 上下文、16K 输出、工具调用、无图片输入），要准确暴露新模型的能力再更新 [src/core.mjs](src/core.mjs) 的 `KNOWN_MODELS`。以网关实际返回为准。

## 自定义网关端口

默认地址是 `http://127.0.0.1:23333/v1`。若 Cherry Studio 网关端口被修改，在启动 Magpie 前设置环境变量：

```powershell
$env:CHERRY_PLUS_GATEWAY_URL = "http://127.0.0.1:24444/v1"
```

也可以在 `plugins.json` 中该插件的条目加 `"options": {"endpoint":"http://127.0.0.1:24444/v1"}`，或创建插件时把 `{ endpoint }` 作为第二参数传入。优先级：`options.endpoint` > `CHERRY_PLUS_GATEWAY_URL` > 登录时保存的地址 > 默认值。服务器地址只接受回环主机、`http`/`https` 与 `/v1` 路径，不允许远程主机、URL 凭据、查询串或片段。

## 故障排查

| 现象 | 处理 |
| --- | --- |
| 登录提示无法连接本地网关 | 先启动 Cherry Studio；确认 Plus 账号仍登录；确认网关端口是 23333。若曾修改端口，按上一节设置后重新在 Magpie 启动网关。 |
| 插件已登录但列模型失败 | 本机网关需要保持运行。直接访问 `http://127.0.0.1:23333/v1/models` 应返回带 `data` 的 JSON；否则问题在 Cherry Studio 侧。 |
| 模型调用返回 `429` / `QUOTA_EXHAUSTED` / 限流文案 | 这是 Cherry Studio → Cherry Cloud 的回答。到 Cherry Studio 里查看套餐剩余额度、超额或限流原因；插件不缓存额度也不重试计费请求。 |
| 模型调用返回 `Invalid model format ... Expected "providerId:apiModelId"` | 确认使用 `magpie plugin --json` 查看到的当前插件，并且每个模型同时有正确的 `id`（Magpie 键）与 `apiId`（`cherryai-subscription:...`）。不要只给模型写短 id。 |
| 刚修改插件源码但桌面 Magpie 行为未变 | 在 Magpie 插件页把 `Cherry Plus` 关掉再打开，或重新执行登录/更新，让宿主重启并加载新代码。 |
| 想确认 Magpie 确实路由了请求 | Magpie 的日志/用量页按 `cherry-plus` 查看；Cherry Studio 侧也会出现相应的模型调用记录。 |

## 隐私说明

公开仓库的文档和代码只包含协议规格、公开模型元数据与占位符。以下内容从不进入 Git：

- 你提供的 HAR、截图或浏览器会话；
- `cherry-account.json`、设备私钥、refresh token、Cookie；
- Magpie 的 `plugin-auth.json`、其他供应商的账号与密钥；
- 本机用户名路径、日志、SQLite 数据库、`.env`。

插件的 `auth` 记录是 `{type:"api", key:"cherry-studio-local-gateway", metadata:{endpoint, modelCount}}`：这个 key 是公开的占位字符串，不是 Cherry Cloud 的凭据，loader 的 fetch 还会主动移除它。测试与文档不放真实会话。提交者邮箱使用 GitHub noreply 地址。

更多约定见 [SECURITY.md](SECURITY.md) 与 [AGENTS.md](AGENTS.md)。

## 开发与测试

插件无需构建、无运行时 npm 依赖，只用 Node/Bun 自带的标准模块（`fetch`、`Headers`、`AbortSignal` 等）。Magpie 自带 Bun；本机 Node 只用于单元测试。

```powershell
npm test
npm run check
```

目录：

```text
index.mjs              Magpie / OpenCode 插件钩子
src/core.mjs           纯函数：端点校验、模型映射、动态目录、安全转发
test/core.test.mjs     单元测试与模拟网关
docs/protocol.md       Cherry Cloud 直连协议与本机网关逆向记录
AGENTS.md              给代码 Agent 的仓库规则与验收清单
SECURITY.md            隐私与漏洞报告约定
```

本地开发时 `magpie plugin add <仓库绝对路径>` 即可就地加载；每次 CLI 命令会启动新的插件宿主，直接读取最新源码。修改后运行 `npm run check`。

卸载或登出：

```powershell
magpie plugin logout cherry-plus
magpie plugin rm magpie-cherry-plus
```

## 许可证

[MIT](LICENSE)。Cherry Studio、Cherry Plus、Magpie 及相关标识归各自权利人所有；本项目仅提供互操作性适配。
