import os from "node:os";

import { CLIENT_VERSION, resolveClientSigner, startBrowserAuthorization } from "./browser-login.mjs";
import {
  API_ORIGIN_ENV,
  CATALOG_PATH,
  CREDENTIAL_ENV,
  DEFAULT_API_ORIGIN,
  IMPORT_OPT_IN_ENV,
  PROVIDER_ID,
  CloudError,
  cloudRequest,
  createIdempotencyKey,
  explicitCredentialPath,
  fetchAccountSnapshot,
  fetchModelCatalog,
  findCredentialFile,
  getMachineCode,
  mirrorCredential,
  normalizeApiOrigin,
  readCredential,
  refreshProductSession,
} from "./cloud.mjs";

export { PROVIDER_ID };

const RAW_PREFIX = /^cherryai-subscription:+/i;

/**
 * Public metadata observed for the Cherry Plus catalog. The live catalog
 * supplies names and limits; this table fills reasoning levels (which the
 * catalog does not carry) and supplies useful defaults before first sign-in.
 */
export const KNOWN_MODELS = {
  "deepseek-v4.1-flash": {
    name: "DeepSeek V4.1 Flash 1017",
    context: 1_000_000,
    output: 393_216,
    toolCall: true,
    reasoning: true,
    image: true,
    variants: ["none", "low", "high", "max"],
  },
  "deepseek-v4.1-flash-1214": {
    name: "DeepSeek V4.1 Flash 1214",
    context: 1_000_000,
    output: 393_216,
    toolCall: true,
    reasoning: true,
    image: true,
    variants: ["none", "low", "high", "max"],
  },
  "glm-5.3-flash": {
    name: "GLM 5.3 Flash",
    context: 1_000_000,
    output: 128_000,
    toolCall: true,
    reasoning: true,
    image: true,
    variants: ["low", "high", "max"],
  },
  "qwen3.8-flash": {
    name: "Qwen 3.8 Flash",
    context: 1_000_000,
    output: 128_000,
    toolCall: true,
    reasoning: false,
    image: false,
    variants: [],
  },
  "deepseek-v4.1-flash(free)": {
    name: "DeepSeek V4.1 Flash 1214 Free",
    context: 1_000_000,
    output: 384_000,
    toolCall: true,
    reasoning: true,
    image: true,
    variants: ["none", "low", "high", "max"],
  },
};

export const FALLBACK_RAW_MODELS = [
  "deepseek-v4.1-flash",
  "deepseek-v4.1-flash-1214",
  "glm-5.3-flash",
  "qwen3.8-flash",
  "deepseek-v4.1-flash(free)",
];

export function modelKeyFromRawId(rawId) {
  const stripped = String(rawId).trim().replace(RAW_PREFIX, "");
  const key = stripped
    .replace(/\(free\)$/i, "-free")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .toLowerCase();
  return key || "model";
}

function positiveInt(value) {
  return Number.isInteger(value) && value > 0 ? value : undefined;
}

function isUsableOAuthAuth(auth) {
  return auth?.type === "oauth" && typeof auth.access === "string" && typeof auth.devicePrivateKey === "string";
}

function importAllowed(env) {
  if (explicitCredentialPath(env)) return true;
  const value = env[IMPORT_OPT_IN_ENV];
  return typeof value === "string" && /^(1|true|yes)$/i.test(value.trim());
}

async function requestBodyBytes(body) {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return body;
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (typeof body === "object" && typeof body[Symbol.asyncIterator] === "function") {
    const chunks = [];
    for await (const chunk of body) chunks.push(await requestBodyBytes(chunk));
    return Buffer.concat(chunks);
  }
  return Buffer.from(String(body), "utf8");
}

function variantsObject(levels) {
  return levels?.length ? Object.fromEntries(levels.map((level) => [level, {}])) : undefined;
}

function baseModelShape({ rawId, name, context, output, reasoning, toolCall, image, variants, npm, apiOrigin }) {
  return {
    // In config hooks Magpie reads top-level `id` as the vendor model id.
    // provider.models gets its top-level id overwritten by the map key, so
    // api.id is the authoritative wire id and is always kept exact.
    id: rawId,
    api: { id: rawId, npm, url: `${apiOrigin}/v1` },
    name,
    limit: { context, output },
    reasoning: Boolean(reasoning),
    tool_call: Boolean(toolCall),
    modalities: {
      input: image ? ["text", "image"] : ["text"],
      output: ["text"],
    },
    ...(variants?.length ? { variants: variantsObject(variants) } : {}),
  };
}

export function buildFallbackModels(apiOrigin = DEFAULT_API_ORIGIN) {
  return Object.fromEntries(
    Object.entries(KNOWN_MODELS).map(([rawId, meta]) => [
      modelKeyFromRawId(rawId),
      baseModelShape({
        rawId,
        name: meta.name,
        context: meta.context,
        output: meta.output,
        reasoning: meta.reasoning,
        toolCall: meta.toolCall,
        image: meta.image,
        variants: meta.variants,
        npm: "@ai-sdk/openai-compatible",
        apiOrigin,
      }),
    ])
  );
}

export function activeEntitlements(account) {
  const list = Array.isArray(account?.entitlements) ? account.entitlements : [];
  return list.filter((item) => item && (item.status === "active" || item.state === "active"));
}

export function entitlementModelIds(account) {
  const active = activeEntitlements(account);
  const all = new Set();
  const free = new Set();
  const paid = new Set();
  for (const entitlement of active) {
    if (!Array.isArray(entitlement.model_ids)) continue;
    for (const id of entitlement.model_ids) {
      if (typeof id !== "string") continue;
      all.add(id);
      if (entitlement.is_free === true) free.add(id);
      else if (entitlement.is_free === false) paid.add(id);
    }
  }
  return { all, free, paid };
}

/**
 * Convert the authenticated Cloud catalog into the OpenCode/Magpie model
 * shape. Only models usable by this account are returned; the service
 * remains the authority on quotas and refusals at request time.
 */
export function buildModelsFromCatalog(catalog, account, { apiOrigin = DEFAULT_API_ORIGIN } = {}) {
  const ids = entitlementModelIds(account);
  const usable = (model) => {
    if (model.provider === "amd") return model.activation_required !== true;
    if (model.standalone === true) return true;
    return ids.all.has(model.id);
  };
  const result = {};
  const used = new Set();
  for (const model of Array.isArray(catalog) ? catalog : []) {
    if (!model || typeof model.id !== "string" || !model.id || !usable(model)) continue;
    const bareId = model.id.replace(RAW_PREFIX, "");
    const known = Object.hasOwn(KNOWN_MODELS, bareId) ? KNOWN_MODELS[bareId] : undefined;
    const baseKey = modelKeyFromRawId(model.id);
    let key = baseKey;
    let suffix = 2;
    while (used.has(key)) key = `${baseKey}-${suffix++}`;
    used.add(key);

    const capabilities = Array.isArray(model.capabilities) ? new Set(model.capabilities) : null;
    const reasoning = capabilities ? capabilities.has("reasoning") : Boolean(known?.reasoning);
    const toolCall = capabilities ? capabilities.has("function-call") : Boolean(known?.toolCall ?? true);
    const image = capabilities ? capabilities.has("image-recognition") : Boolean(known?.image);
    const npm =
      model.endpoint_type === "anthropic_messages" || model.endpoint_type === "anthropic-messages"
        ? "@ai-sdk/anthropic"
        : "@ai-sdk/openai-compatible";
    const variants = reasoning ? (known?.variants ?? []) : [];
    const shape = baseModelShape({
      rawId: model.id,
      name: typeof model.display_name === "string" && model.display_name ? model.display_name : known?.name ?? bareId,
      context: positiveInt(model.context_window) ?? known?.context ?? 128_000,
      output: positiveInt(model.max_output_tokens) ?? known?.output ?? 16_384,
      reasoning,
      toolCall,
      image,
      variants,
      npm,
      apiOrigin,
    });
    const isFree = model.provider === "amd" || model.standalone === true || (ids.free.has(model.id) && !ids.paid.has(model.id));
    if (isFree) shape.free = true;
    shape.status = "active";
    Object.defineProperty(result, key, { value: shape, enumerable: true, writable: true, configurable: true });
  }
  return result;
}

export function friendlyNameFromAccount(account, fallback) {
  const candidate =
    account?.account?.display_name ??
    account?.account?.name ??
    account?.account?.nickname ??
    account?.display_name ??
    account?.name;
  if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
  if (typeof fallback === "string" && fallback.trim()) return fallback.trim();
  return "Cherry Plus";
}

/**
 * Translate account entitlement quota pools into Magpie usage windows.
 * Fields vary between backend releases, so known aliases are accepted and
 * unknown shapes simply yield fewer fields instead of invented numbers.
 */
export function usageFromAccount(account, auth = {}) {
  const active = activeEntitlements(account);
  const paid = active.filter((item) => item.is_free !== true);
  const primary = paid.find((item) => item.plan?.name === "Cherry Plus") ?? paid[0] ?? active[0];
  const plan =
    primary?.plan?.display_name ??
    primary?.plan?.name ??
    primary?.plan_name ??
    primary?.plan?.title;
  const until = primary?.expires_at ?? primary?.period_end ?? undefined;
  const windows = [];
  // Cherry Cloud 2.2.8 returns shared quota pools at account.quota_pools.
  // Older/synthetic snapshots may nest them under active entitlements.
  const pools = [
    ...(Array.isArray(account?.quota_pools) ? account.quota_pools : []),
    ...active.flatMap((entitlement) =>
      entitlement.is_free === true && paid.length > 0
        ? []
        : Array.isArray(entitlement.quota_pools)
          ? entitlement.quota_pools
          : []
    ),
  ];
  const seenPools = new Set();
  for (const pool of pools) {
    if (!pool || !Array.isArray(pool.windows)) continue;
    if (pool.allocation_id && seenPools.has(pool.allocation_id)) continue;
    if (pool.allocation_id) seenPools.add(pool.allocation_id);
    const covered = Array.isArray(pool.model_ids) ? pool.model_ids.length : 0;
    pool.windows.forEach((window, index) => {
      const limit = Number(window?.limit_units);
      const usedUnits = Number(window?.used_units);
      if (!Number.isFinite(limit) || limit <= 0 || !Number.isFinite(usedUnits)) return;
      const used = Math.max(0, (usedUnits / limit) * 100);
      const remaining = Math.max(0, Math.ceil(((limit - usedUnits) / limit) * 100));
      const entry = {
        name:
          pool.display_name ||
          window.name ||
          window.label ||
          (pool.windows.length > 1 ? `月度额度 ${index + 1}` : "月度额度"),
        used,
        display: `剩余 ${remaining}%`,
      };
      const span = Number(window?.duration_seconds);
      if (Number.isFinite(span) && span > 0) entry.span = Math.round(span);
      const resetsAt = window.next_recovery_at ?? window.resets_at ?? window.resetsAt ?? window.period_end ?? primary?.expires_at;
      if (resetsAt) entry.resetsAt = resetsAt;
      if (covered > 0) entry.display += ` · 覆盖 ${covered} 个模型`;
      windows.push(entry);
    });
  }
  const result = { windows };
  if (plan) result.plan = String(plan);
  if (typeof until === "string" && until) result.until = until;
  if (auth.displayName) result.user = String(auth.displayName);
  return result;
}

function importErrorMessage(error) {
  if (error instanceof CloudError) {
    if (error.code === "INVALID_CREDENTIALS" || error.code === "CREDENTIAL_UNREADABLE") {
      return "Cherry Studio 登录凭证不可用。请先退出并重新登录一次 Cherry Studio，或设置 CHERRY_STUDIO_CREDENTIAL_FILE。";
    }
    if (error.code === "SESSION_EXPIRED") {
      return "Cherry Studio 的 Cherry Cloud 会话已经过期，请先在 Cherry Studio 重新登录一次再导入。";
    }
    if (error.code === "NETWORK") {
      return "无法连接 Cherry Cloud。请检查当前网络或代理后重试导入。";
    }
    return `导入 Cherry Cloud 会话失败：${error.message}。`;
  }
  return "导入 Cherry Cloud 会话时出现内部错误，请重试。";
}

function browserLoginErrorMessage(error) {
  if (error instanceof CloudError) {
    if (error.code === "NETWORK") return "无法连接 Cherry Cloud。请检查当前网络或代理后重试浏览器登录。";
    if (error.code === "AUTHORIZATION_DENIED") return "Cherry Cloud 浏览器登录未获确认或已取消，请在浏览器中允许授权后重试。";
    if (error.code === "AUTHORIZATION_EXPIRED") return "浏览器登录等待超时，请在 Magpie 中重新点击登录。";
    if (error.code === "AUTHORIZATION_CANCELLED") return "浏览器登录已取消。";
    if (error.code === "CLIENT_SIGNER_UNAVAILABLE" || error.code === "AUTHORIZATION_INVALID") return error.message;
    return `${error.message}（${error.code}）。`;
  }
  return "浏览器登录过程中出现内部错误，请重试。";
}

/**
 * Factory keeps network/OS dependencies injectable for unit tests. The real
 * entry point calls this with no overrides.
 */
export function createCherryPlusPlugin(deps = {}) {
  const fetchImpl = deps.fetchImpl ?? ((input, init) => fetch(input, init));
  const getMachine = deps.getMachineCode ?? getMachineCode;
  const now = deps.now ?? (() => Date.now());
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const refreshOptions = { fetchImpl, now, ...(deps.sleep ? { sleep: deps.sleep } : {}) };
  const configuredApiOrigin =
    typeof env[API_ORIGIN_ENV] === "string" ? env[API_ORIGIN_ENV].trim() : "";
  const apiOrigin = normalizeApiOrigin(deps.apiOrigin ?? (configuredApiOrigin || DEFAULT_API_ORIGIN));

  return async function CherryPlusPlugin(input, options) {
    const alias =
      (typeof options?.accountLabel === "string" && options.accountLabel.trim()) ||
      (typeof env.CHERRY_PLUS_ACCOUNT_NAME === "string" && env.CHERRY_PLUS_ACCOUNT_NAME.trim()) ||
      "";

    const refreshAndMirror = async (auth) => {
      const updates = await refreshProductSession(auth, refreshOptions);
      const next = { ...auth, ...updates };
      let warning;
      if (auth.credentialPath) {
        try {
          const mirror = mirrorCredential(auth.credentialPath, auth, updates);
          if (!mirror.ok) {
            warning = `回写 cherry-account.json 失败（${mirror.reason}），Cherry Studio 可能需要重新登录`;
          }
        } catch {
          warning = "回写 cherry-account.json 失败，Cherry Studio 可能需要重新登录";
        }
      }
      return { next, warning };
    };

    const authorizeByImport = async ({ signal } = {}) => {
      try {
                const credentialPath =
                  deps.credentialPath ?? findCredentialFile({ env, platform, home: deps.home ?? os.homedir() });
                if (!credentialPath) {
                  return {
                    type: "failed",
                    error:
                      "没有找到 Cherry Studio 登录凭证。首次迁移请在 Cherry Studio 登录一次，或设置 " +
                      CREDENTIAL_ENV +
                      " 指向 cherry-account.json；导入完成后运行插件不再需要 Cherry Studio。",
                  };
                }
                const credential = readCredential(credentialPath);
                const machineCode = await getMachine();
                if (!/^[A-Za-z0-9_-]{43}$/.test(machineCode)) {
                  throw new CloudError("无法生成 Cherry Cloud 设备机器码", { code: "MACHINE_ID_UNAVAILABLE" });
                }
                const baseAuth = {
                  refresh: credential.session.refreshToken,
                  sessionId: credential.session.sessionId,
                  apiOrigin: credential.session.apiOrigin,
                  deviceId: credential.session.deviceId,
                  devicePrivateKey: credential.devicePrivateKey,
                  devicePublicKey: credential.devicePublicKey,
                  vendorAccountId: credential.session.accountId,
                  machineCode,
                };
                // Exchange the imported rotating refresh token once and mirror
                // it back immediately before any extra network call, so a
                // failure or exit afterward does not lose the rotated token.
                const updates = await refreshProductSession(baseAuth, { ...refreshOptions, signal });
                let mirrorWarning = "";
                try {
                  const mirror = mirrorCredential(credentialPath, baseAuth, updates);
                  if (!mirror.ok) {
                    mirrorWarning = `；但回写 cherry-account.json 失败（${mirror.reason}），Cherry Studio 可能需要重新登录`;
                  }
                } catch {
                  mirrorWarning = "；但回写 cherry-account.json 失败，Cherry Studio 可能需要重新登录";
                }
                const activeAuth = { ...baseAuth, ...updates };
                let account = null;
                try {
                  account = await fetchAccountSnapshot(activeAuth, { fetchImpl, signal });
                } catch {
                  // The credential file still has a usable label; the account
                  // hook will retry on its next invocation.
                }
                const label = alias || friendlyNameFromAccount(account, credential.session.displayName);
                return {
                  url: "",
                  instructions: `已导入 ${label} 的 Cherry Cloud 会话；后续调用不再需要 Cherry Studio 运行${mirrorWarning}`,
                  method: "auto",
                  async callback() {
                    return {
                      type: "success",
                      refresh: updates.refresh,
                      access: updates.access,
                      expires: updates.expires,
                      sessionId: updates.sessionId,
                      sessionExpiresAt: updates.sessionExpiresAt,
                      apiOrigin: credential.session.apiOrigin,
                      deviceId: credential.session.deviceId,
                      devicePrivateKey: credential.devicePrivateKey,
                      devicePublicKey: credential.devicePublicKey,
                      machineCode,
                      vendorAccountId: credential.session.accountId,
                      accountId: label,
                      displayName: label,
                      credentialPath,
                    };
                  },
                };
      } catch (error) {
        return { type: "failed", error: importErrorMessage(error).slice(0, 500) };
      }
    };

    const authorizeByBrowser = async (_inputs, { signal } = {}) => {
      let signer;
      try {
        signer = (deps.resolveClientSigner ?? resolveClientSigner)({
          platform,
          env,
          home: deps.home ?? os.homedir(),
        });
      } catch (error) {
        if (!(error instanceof CloudError) || error.code !== "CLIENT_SIGNER_UNAVAILABLE") {
          return { type: "failed", error: browserLoginErrorMessage(error).slice(0, 500) };
        }
        if (!importAllowed(env)) {
          return {
            type: "failed",
            error:
              `独立浏览器登录需要官方 Cherry Studio 客户端自带的登录签名：请安装官方桌面版一次，或用 CHERRY_STUDIO_APP_ASAR / CHERRY_STUDIO_CLIENT_SECRET 指定其资源。如确实要导入已有 Cherry Studio 会话（会与官方客户端共享会话），请设置 ${CREDENTIAL_ENV} 指向 cherry-account.json，或设置 ${IMPORT_OPT_IN_ENV}=1 允许按默认路径查找后重试。`.slice(0, 500),
          };
        }
        // Only an explicit opt-in may reuse and rotate the official session.
        const imported = await authorizeByImport({ signal });
        if (imported.type !== "failed") return imported;
        const why =
          "独立浏览器登录需要官方 Cherry Studio 客户端自带的登录签名：请安装官方桌面版一次，或用 CHERRY_STUDIO_APP_ASAR / CHERRY_STUDIO_CLIENT_SECRET 指定其资源。";
        return { type: "failed", error: `${why} ${imported.error ?? ""}`.trim().slice(0, 500) };
      }
      try {
        const machineCode = await getMachine();
        const started = await (deps.startBrowserAuthorization ?? startBrowserAuthorization)({
          apiOrigin,
          clientSecret: signer.secret,
          machineCode,
          platform,
          clientVersion: CLIENT_VERSION,
          fetchImpl,
          now,
          signal,
        });
        let onAbort;
        if (signal) {
          if (signal.aborted) started.cancel?.();
          else if (typeof signal.addEventListener === "function") {
            onAbort = () => started.cancel?.();
            signal.addEventListener("abort", onAbort, { once: true });
          }
        }
        return {
          url: started.url,
          instructions: "请在浏览器中登录或确认 Cherry Cloud 授权；完成后回到 Magpie，插件会建立独立的设备会话。",
          method: "auto",
          async callback(_code, { signal: callbackSignal } = {}) {
            try {
              const result = await started.complete(callbackSignal ?? signal);
              const account = result.accountSnapshot;
              const label = alias || friendlyNameFromAccount(account);
              return {
                type: "success",
                refresh: result.updates.refresh,
                access: result.updates.access,
                expires: result.updates.expires,
                sessionId: result.updates.sessionId,
                sessionExpiresAt: result.updates.sessionExpiresAt,
                apiOrigin: result.apiOrigin,
                deviceId: result.deviceId,
                devicePrivateKey: result.device.privateKey,
                devicePublicKey: result.device.publicKey,
                machineCode,
                vendorAccountId: account?.account?.id,
                accountId: label,
                displayName: label,
              };
            } catch (error) {
              return { type: "failed", error: browserLoginErrorMessage(error).slice(0, 500) };
            } finally {
              if (onAbort && typeof signal?.removeEventListener === "function") {
                signal.removeEventListener("abort", onAbort);
              }
            }
          },
        };
      } catch (error) {
        return { type: "failed", error: browserLoginErrorMessage(error).slice(0, 500) };
      }
    };

    return {
      config: async (cfg) => {
        cfg.provider ??= {};
        cfg.provider[PROVIDER_ID] ??= {
          name: "Cherry Plus",
          npm: "@ai-sdk/openai-compatible",
          api: `${apiOrigin}/v1`,
          models: buildFallbackModels(apiOrigin),
        };
      },

      auth: {
        provider: PROVIDER_ID,
        refreshLead: 120_000,
        methods: [
          {
            type: "oauth",
            label: "浏览器登录 Cherry Cloud（独立设备会话）",
            authorize: authorizeByBrowser,
          },
        ],

        async refresh(auth) {
          const { next, warning } = await refreshAndMirror(auth);
          return {
            access: next.access,
            refresh: next.refresh,
            expires: next.expires,
            sessionId: next.sessionId,
            sessionExpiresAt: next.sessionExpiresAt,
            ...(warning ? { warning } : {}),
          };
        },

        async loader(getAuth) {
          const initialAuth = await getAuth();
          if (!isUsableOAuthAuth(initialAuth)) {
            return {};
          }
          const origin = normalizeApiOrigin(initialAuth.apiOrigin);
          const currentAuth = async (fallback) => {
            try {
              const next = await getAuth();
              return isUsableOAuthAuth(next) ? next : fallback;
            } catch {
              return fallback;
            }
          };
          return {
            baseURL: `${origin}/v1`,
            apiKey: initialAuth.access,
            async fetch(request, init) {
              const requestObject =
                request &&
                typeof request === "object" &&
                !(request instanceof URL) &&
                typeof request.url === "string" &&
                typeof request.method === "string"
                  ? request
                  : null;
              const raw = typeof request === "string" ? request : request instanceof URL ? request.href : requestObject?.url;
              if (typeof raw !== "string") throw new CloudError("Cherry Cloud 只接受 HTTP 请求", { code: "REQUEST_INVALID" });
              let target;
              try {
                target = new URL(raw);
              } catch {
                throw new CloudError("Cherry Cloud 请求地址无效", { code: "REQUEST_INVALID" });
              }
              if (target.username || target.password) {
                throw new CloudError("Cherry Cloud 请求地址不能包含凭据", { code: "REQUEST_INVALID" });
              }
              if (target.origin !== origin || !["/v1/chat/completions", "/v1/messages"].includes(target.pathname)) {
                throw new CloudError("拒绝转发到 Cherry Cloud 推理接口之外的地址", { code: "ORIGIN_MISMATCH" });
              }
              const method = String(init?.method ?? requestObject?.method ?? "GET").toUpperCase();
              if (method !== "POST") throw new CloudError("Cherry Cloud 推理请求必须使用 POST", { code: "REQUEST_INVALID" });
              const headers =
                init?.headers !== undefined ? new Headers(init.headers) : new Headers(requestObject?.headers);
              let bodyInput = init?.body;
              if (
                bodyInput === undefined &&
                requestObject &&
                typeof requestObject.arrayBuffer === "function" &&
                requestObject.body !== null
              ) {
                bodyInput = await requestObject.arrayBuffer();
              }
              // A request can be sent with an access token that is then rotated
              // before the response arrives. Re-read the host's latest auth on
              // 401 and replay once with the same body and idempotency key.
              const body = await requestBodyBytes(bodyInput);
              const idempotencyKey = createIdempotencyKey();
              const signal = init?.signal ?? requestObject?.signal;
              const send = (auth) =>
                cloudRequest(auth, target.href, {
                  method,
                  body,
                  headers,
                  bearer: true,
                  idempotencyKey,
                  fetchImpl,
                  signal,
                  timeoutMs: 0,
                });
              let auth = await currentAuth(initialAuth);
              const usedAccess = auth.access;
              let response = await send(auth);
              if (response.status === 401) {
                const refreshed = await currentAuth(auth);
                if (
                  refreshed.access !== usedAccess &&
                  normalizeApiOrigin(refreshed.apiOrigin) === origin
                ) {
                  try {
                    await response.body?.cancel?.();
                  } catch {
                    // The failed response no longer matters once it is replayed.
                  }
                  auth = refreshed;
                  response = await send(auth);
                }
              }
              return response;
            },
          };
        },

        async usage(getAuth) {
          const auth = await getAuth();
          if (auth?.type !== "oauth" || !auth.access) return { windows: [] };
          try {
            const account = await fetchAccountSnapshot(auth, { fetchImpl });
            return usageFromAccount(account, auth);
          } catch (error) {
            return {
              windows: [],
              error: error instanceof CloudError ? error.message : "暂时无法读取 Cherry Cloud 用量",
            };
          }
        },
      },

      provider: {
        id: PROVIDER_ID,
        async models(provider, { auth } = {}) {
          if (auth?.type !== "oauth" || !auth.access) return provider.models;
          const account = await fetchAccountSnapshot(auth, { fetchImpl });
          const catalog = await fetchModelCatalog(auth, { fetchImpl });
          const models = buildModelsFromCatalog(catalog, account, {
            apiOrigin: normalizeApiOrigin(auth.apiOrigin),
          });
          if (Object.keys(models).length === 0) {
            throw new CloudError("Cherry Cloud 目录中没有当前账号可用的模型", { code: "NO_ENTITLED_MODELS" });
          }
          return models;
        },
      },
    };
  };
}

export const _internal = {
  CATALOG_PATH,
  CREDENTIAL_ENV,
  CloudError,
  cloudRequest,
  createCherryPlusPlugin,
  createIdempotencyKey,
  entitlementModelIds,
  fetchAccountSnapshot,
  fetchModelCatalog,
  friendlyNameFromAccount,
  buildFallbackModels,
  buildModelsFromCatalog,
  modelKeyFromRawId,
  usageFromAccount,
};
