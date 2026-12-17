export const PROVIDER_ID = "cherry-plus";
export const DEFAULT_ENDPOINT = "http://127.0.0.1:23333/v1";
export const GATEWAY_ENV = "CHERRY_PLUS_GATEWAY_URL";
export const LOCAL_API_KEY = "cherry-studio-local-gateway";

const RAW_PREFIX = /^cherryai-subscription:+/i;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

export class GatewayError extends Error {
  constructor(message, code = "GATEWAY_ERROR", status) {
    super(message);
    this.name = "GatewayError";
    this.code = code;
    if (status !== undefined) this.status = status;
  }
}

/**
 * Only loopback addresses on the fixed /v1 base are accepted. This keeps the
 * dummy local credential and conversation data away from arbitrary origins.
 */
export function normalizeEndpoint(value) {
  let url;
  try {
    url = new URL(String(value).trim());
  } catch {
    throw new GatewayError("网关地址不是有效的 URL", "GATEWAY_CONFIG");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new GatewayError("网关地址只允许 http 或 https", "GATEWAY_CONFIG");
  }
  if (!LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) {
    throw new GatewayError("Cherry Studio 网关地址必须是本机回环地址", "GATEWAY_CONFIG");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new GatewayError("网关地址不能包含凭据、查询串或片段", "GATEWAY_CONFIG");
  }
  const path = url.pathname.replace(/\/+$/, "");
  if (path !== "/v1") {
    throw new GatewayError("Cherry Studio 网关路径必须以 /v1 为基地址", "GATEWAY_CONFIG");
  }
  return `${url.protocol}//${url.host}/v1`;
}

export function resolveEndpoint({ auth, options, env = process.env } = {}) {
  const value =
    options?.endpoint ??
    env?.[GATEWAY_ENV] ??
    auth?.metadata?.endpoint ??
    DEFAULT_ENDPOINT;
  return normalizeEndpoint(value);
}

function withTimeout(signal, timeoutMs) {
  const timeout = AbortSignal.timeout(timeoutMs);
  if (!signal) return timeout;
  return typeof AbortSignal.any === "function" ? AbortSignal.any([signal, timeout]) : timeout;
}

/**
 * Read the live model list from Cherry Studio's local OpenAI-compatible
 * gateway. Nothing is cached here; Magpie controls when it asks for models.
 */
export async function listGatewayModels(
  endpoint,
  { fetchImpl = fetch, signal, timeoutMs = 5_000 } = {}
) {
  const base = normalizeEndpoint(endpoint);
  let response;
  try {
    response = await fetchImpl(`${base}/models`, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "error",
      signal: withTimeout(signal, timeoutMs),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new GatewayError("无法连接 Cherry Studio 本地网关", "GATEWAY_UNAVAILABLE");
  }
  if (!response.ok) {
    throw new GatewayError(
      `Cherry Studio 本地网关返回 HTTP ${response.status}`,
      "GATEWAY_HTTP",
      response.status
    );
  }

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new GatewayError("Cherry Studio 本地网关返回了无效 JSON", "GATEWAY_INVALID");
  }
  if (!payload || !Array.isArray(payload.data)) {
    throw new GatewayError("Cherry Studio 本地网关的模型列表格式不正确", "GATEWAY_INVALID");
  }

  const seen = new Set();
  const models = [];
  for (const item of payload.data) {
    const id = typeof item === "string" ? item : item?.id;
    if (typeof id !== "string" || id.trim() === "" || seen.has(id)) continue;
    seen.add(id);
    models.push({
      id,
      owned_by: typeof item === "object" && typeof item?.owned_by === "string" ? item.owned_by : undefined,
    });
  }
  if (models.length === 0) {
    throw new GatewayError("Cherry Studio 本地网关没有返回任何模型", "GATEWAY_INVALID");
  }
  return models;
}

/**
 * Model limits and capabilities observed in Cherry Studio 2.2.8 for the
 * China Cherry Plus catalog. The gateway's /v1/models response carries only
 * ids, so this table supplies the metadata Magpie and OpenCode expect.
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
  "cherryai-subscription:deepseek-v4.1-flash",
  "cherryai-subscription:deepseek-v4.1-flash-1214",
  "cherryai-subscription:glm-5.3-flash",
  "cherryai-subscription:qwen3.8-flash",
  "cherryai-subscription:deepseek-v4.1-flash(free)",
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

function modelFromRaw(raw) {
  const rawId = typeof raw === "string" ? raw : raw?.id;
  const bareId = rawId.replace(RAW_PREFIX, "");
  const meta = KNOWN_MODELS[bareId] ?? {
    name: bareId.replace(/\(free\)$/i, " (Free)"),
    context: 128_000,
    output: 16_384,
    toolCall: true,
    reasoning: false,
    image: false,
    variants: [],
  };
  const variants = meta.variants.length
    ? { variants: Object.fromEntries(meta.variants.map((level) => [level, {}])) }
    : {};

  return {
    // The key is the stable, URL-friendly Magpie model id. `id` is the exact
    // model name expected by Cherry Studio's gateway on the wire. In config
    // hooks Magpie reads the top-level `id`; in provider.models hooks it
    // overrides the top-level id with the key and keeps `api.id` for the wire.
    id: rawId,
    api: { id: rawId, npm: "@ai-sdk/openai-compatible" },
    name: meta.name,
    limit: { context: meta.context, output: meta.output },
    reasoning: meta.reasoning,
    tool_call: meta.toolCall,
    modalities: {
      input: meta.image ? ["text", "image"] : ["text"],
      output: ["text"],
    },
    ...variants,
  };
}

export function buildModels(rawModels) {
  const result = {};
  const used = new Set();
  const seenRaw = new Set();
  for (const raw of rawModels) {
    const rawId = typeof raw === "string" ? raw : raw?.id;
    if (typeof rawId !== "string" || rawId.trim() === "") continue;
    if (seenRaw.has(rawId)) continue;
    seenRaw.add(rawId);
    const baseKey = modelKeyFromRawId(rawId);
    let key = baseKey;
    let suffix = 2;
    while (used.has(key)) key = `${baseKey}-${suffix++}`;
    used.add(key);
    result[key] = modelFromRaw({ id: rawId });
  }
  return result;
}

/**
 * Calls the loopback gateway with only the request headers a model call
 * needs. Credentials supplied by Magpie or an upstream agent never reach it.
 */
export async function gatewayFetch(endpoint, input, init, { fetchImpl = fetch } = {}) {
  const base = normalizeEndpoint(endpoint);
  const rawInput =
    typeof input === "string" ? input : input instanceof URL ? input.href : input?.url;
  if (typeof rawInput !== "string") {
    throw new GatewayError("Cherry Plus 网关只接受 HTTP 请求", "GATEWAY_REQUEST");
  }
  let target;
  try {
    target = new URL(rawInput, `${base}/`);
  } catch {
    throw new GatewayError("无法解析发往 Cherry Studio 网关的请求地址", "GATEWAY_REQUEST");
  }
  const origin = new URL(base).origin;
  if (target.origin !== origin || !(target.pathname === "/v1" || target.pathname.startsWith("/v1/"))) {
    throw new GatewayError("拒绝把请求转发到 Cherry Studio 网关之外的地址", "GATEWAY_ORIGIN");
  }

  const headers = new Headers(init?.headers);
  for (const name of [...headers.keys()]) {
    const lower = name.toLowerCase();
    if (
      lower === "authorization" ||
      lower === "proxy-authorization" ||
      lower === "x-api-key" ||
      lower === "cookie" ||
      lower.startsWith("x-magpie-")
    ) {
      headers.delete(name);
    }
  }

  return fetchImpl(target.href, {
    ...init,
    headers,
    redirect: "error",
  });
}

export function gatewayHelp(endpoint, error) {
  const detail = error instanceof Error ? error.message : "未知错误";
  return (
    `未连接到 Cherry Studio 本地网关（${endpoint}）：${detail}。` +
    `请先启动 Cherry Studio 并确认 API 网关已开启（默认端口 23333）。` +
    `如果改过端口，请设置 ${GATEWAY_ENV} 后重新登录。`
  );
}
