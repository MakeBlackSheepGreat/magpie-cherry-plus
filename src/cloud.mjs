import { execFileSync } from "node:child_process";
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import {
  chmodSync,
  existsSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";

export const PROVIDER_ID = "cherry-plus";
export const API_ORIGINS = Object.freeze([
  "https://cloud.cherryai.com.cn",
  "https://cloud.cherryai.com",
]);
export const DEFAULT_API_ORIGIN = API_ORIGINS[0];
export const CREDENTIAL_ENV = "CHERRY_STUDIO_CREDENTIAL_FILE";
export const USER_DATA_ENV = "CHERRY_STUDIO_USER_DATA";
export const IMPORT_OPT_IN_ENV = "CHERRY_PLUS_ALLOW_IMPORT";
export const CATALOG_PATH = "/v1/models?limit=1000&catalog=full";

const ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
const MAX_TOKEN_EXPIRES_IN = 30 * 24 * 60 * 60;

const STRIPPED_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-goog-api-key",
  "anthropic-api-key",
  "openai-api-key",
  "x-openai-api-key",
  "x-session-token",
  "x-refresh-token",
  "x-csrf-token",
  "x-amz-security-token",
  "cookie",
  "origin",
  "referer",
  "forwarded",
  "x-real-ip",
  "x-client-ip",
  "true-client-ip",
  "cf-connecting-ip",
  "traceparent",
  "tracestate",
  "baggage",
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "expect",
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
  "x-original-url",
  "x-rewrite-url",
  "x-magpie",
  "idempotency-key",
]);

const STRIPPED_HEADER_PREFIXES = ["x-forwarded-", "x-magpie-", "x-opencode-", "cherry-"];

function shouldStripHeader(name) {
  const lower = name.toLowerCase();
  return STRIPPED_HEADERS.has(lower) || STRIPPED_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function sanitizeErrorCode(value) {
  if (typeof value !== "string") return undefined;
  const code = value.trim();
  if (!code) return undefined;
  return ERROR_CODE_PATTERN.test(code) ? code : "UPSTREAM_ERROR";
}

export function responseErrorCode(response, fallback) {
  return sanitizeErrorCode(response.headers.get("cherry-error-code")) ?? fallback;
}

export class CloudError extends Error {
  constructor(message, { code = "CLOUD_ERROR", status, signIn } = {}) {
    super(message);
    this.name = "CloudError";
    this.code = code;
    if (status !== undefined) this.status = status;
    if (signIn) this.signIn = signIn;
  }
}

export function normalizeApiOrigin(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new CloudError("Cherry Cloud API origin 无效", { code: "INVALID_ORIGIN" });
  }
  const origin = url.origin;
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash ||
    !API_ORIGINS.includes(origin)
  ) {
    throw new CloudError("不支持的 Cherry Cloud API origin", { code: "INVALID_ORIGIN" });
  }
  return origin;
}

export function normalizeMachineId(value) {
  const id = String(value ?? "").trim().toLowerCase();
  if (
    !/^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.test(id) ||
    /^(?:0+|f+)$/.test(id.replaceAll("-", ""))
  ) {
    throw new CloudError("系统没有提供有效的机器标识", { code: "INVALID_MACHINE_ID" });
  }
  return id;
}

/**
 * Reads the same OS machine id that Cherry Studio's systeminformation call
 * uses. The raw identifier is used only as HMAC input and is never returned
 * to callers or written into auth metadata; only the derived code is kept.
 */
export function readOsMachineId({ platform = process.platform, env = process.env } = {}) {
  if (platform === "win32") {
    const sysroot = env.windir || env.SystemRoot || "C:\\Windows";
    const regExe = path.join(sysroot, "System32", "reg.exe");
    let output;
    try {
      output = execFileSync(
        regExe,
        ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"],
        { encoding: "utf8", windowsHide: true, timeout: 8_000 }
      );
    } catch {
      throw new CloudError("无法读取 Windows 机器标识", { code: "MACHINE_ID_UNAVAILABLE" });
    }
    const match = output.match(/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]+)/);
    if (!match) throw new CloudError("Windows 机器标识格式不正确", { code: "MACHINE_ID_UNAVAILABLE" });
    return normalizeMachineId(match[1]);
  }
  if (platform === "darwin") {
    let output;
    try {
      output = execFileSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
        encoding: "utf8",
        timeout: 8_000,
      });
    } catch {
      throw new CloudError("无法读取 macOS 机器标识", { code: "MACHINE_ID_UNAVAILABLE" });
    }
    const match = output.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
    if (!match) throw new CloudError("macOS 机器标识格式不正确", { code: "MACHINE_ID_UNAVAILABLE" });
    return normalizeMachineId(match[1]);
  }
  if (platform === "linux") {
    for (const file of ["/var/lib/dbus/machine-id", "/etc/machine-id"]) {
      try {
        return normalizeMachineId(readFileSync(file, "utf8").trim());
      } catch {
        // Try the next standard location.
      }
    }
    throw new CloudError("无法读取 Linux machine-id", { code: "MACHINE_ID_UNAVAILABLE" });
  }
  throw new CloudError("当前平台没有可用的机器标识来源", { code: "MACHINE_ID_UNAVAILABLE" });
}

export function computeMachineCode({ platform = process.platform, machineId } = {}) {
  const normalized = normalizeMachineId(machineId).replaceAll("-", "");
  return createHmac("sha256", "cherry-studio:cloud-machine-code:v1")
    .update(platform)
    .update("\0")
    .update(normalized)
    .digest("base64url");
}

export function getMachineCode() {
  return computeMachineCode({ platform: process.platform, machineId: readOsMachineId() });
}

export function createDeviceSignatureHeaders({
  privateKey,
  machineCode,
  method,
  requestTarget,
  body = Buffer.alloc(0),
  idempotencyKey,
  timestamp = Math.floor(Date.now() / 1000).toString(),
  requestId = randomUUID(),
}) {
  const keyObject = createPrivateKey({
    key: Buffer.from(privateKey, "base64"),
    format: "der",
    type: "pkcs8",
  });
  if (keyObject.asymmetricKeyType !== "ed25519") {
    throw new CloudError("设备私钥不是 Ed25519", { code: "INVALID_CREDENTIALS" });
  }
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
  const bodyHash = createHash("sha256").update(bytes).digest("hex");
  const canonical = [
    "cherry-device-signature-v2",
    method.toUpperCase(),
    requestTarget,
    String(timestamp),
    requestId,
    bodyHash,
    idempotencyKey ?? "",
    machineCode,
  ].join("\n");
  return {
    "Cherry-Request-ID": requestId,
    "Cherry-Timestamp": String(timestamp),
    "Cherry-Body-SHA256": bodyHash,
    "Cherry-Signature-Version": "2",
    "Cherry-Machine-Code": machineCode,
    "Cherry-Signature": sign(null, Buffer.from(canonical, "utf8"), keyObject).toString("base64url"),
  };
}

function publicKeyFromPrivate(privateKey) {
  const keyObject = createPrivateKey({
    key: Buffer.from(privateKey, "base64"),
    format: "der",
    type: "pkcs8",
  });
  if (keyObject.asymmetricKeyType !== "ed25519") {
    throw new CloudError("设备私钥不是 Ed25519", { code: "INVALID_CREDENTIALS" });
  }
  return Buffer.from(createPublicKey(keyObject).export({ format: "der", type: "spki" }))
    .subarray(-32)
    .toString("base64url");
}

export function explicitCredentialPath(env = process.env) {
  const value = env?.[CREDENTIAL_ENV];
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

export function credentialCandidates({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  // An explicit path is authoritative: a typo must fail visibly instead of
  // silently importing a different account from a discovered file.
  const explicit = explicitCredentialPath(env);
  if (explicit) return [path.resolve(explicit)];
  const dirs = [];
  if (env[USER_DATA_ENV]) dirs.push(env[USER_DATA_ENV]);
  if (platform === "win32") {
    const appData = env.APPDATA || path.join(home, "AppData", "Roaming");
    for (const name of ["CherryStudio", "CherryStudioIntel", "Cherry Studio"]) dirs.push(path.join(appData, name));
    if (env.LOCALAPPDATA) dirs.push(path.join(env.LOCALAPPDATA, "Programs", "CherryStudio", "data"));
    // Cherry Studio portable sets userData to "<portable exe dir>/data".
    for (const base of [home, path.join(home, "Desktop"), path.join(home, "Downloads"), path.join(home, "OneDrive", "Desktop")]) {
      dirs.push(path.join(base, "data"));
    }
  } else if (platform === "darwin") {
    const support = path.join(home, "Library", "Application Support");
    for (const name of ["CherryStudio", "CherryStudioIntel", "Cherry Studio"]) dirs.push(path.join(support, name));
    dirs.push(path.join(home, "Downloads", "data"));
  } else {
    const config = env.XDG_CONFIG_HOME || path.join(home, ".config");
    for (const name of ["CherryStudio", "CherryStudioIntel", "cherry-studio"]) dirs.push(path.join(config, name));
  }
  const candidates = dirs.map((dir) =>
    path.basename(dir) === "cherry-account.json" ? dir : path.join(dir, "Credentials", "cherry-account.json")
  );
  return [...new Set(candidates.map((item) => path.resolve(item)))];
}

export function findCredentialFile(options = {}) {
  for (const candidate of credentialCandidates(options)) {
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      // Ignore inaccessible discovery candidates.
    }
  }
  return null;
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

export function parseCredential(raw) {
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new CloudError("Cherry Studio 凭证文件不是有效 JSON", { code: "INVALID_CREDENTIALS" });
  }
  const session = value?.session;
  if (
    value?.version !== 1 ||
    !isNonEmptyString(value.devicePrivateKey) ||
    !isNonEmptyString(value.devicePublicKey) ||
    !session ||
    !isNonEmptyString(session.refreshToken) ||
    !isNonEmptyString(session.sessionId) ||
    !isNonEmptyString(session.deviceId) ||
    !isNonEmptyString(session.accountId) ||
    !Number.isFinite(session.sessionExpiresAt)
  ) {
    throw new CloudError("没有可导入的 Cherry Cloud 登录会话", { code: "INVALID_CREDENTIALS" });
  }
  if (session.sessionExpiresAt <= Date.now()) {
    throw new CloudError("Cherry Cloud 会话已过期，请先在 Cherry Studio 重新登录一次", {
      code: "SESSION_EXPIRED",
      signIn: "expired",
    });
  }
  let derivedPublicKey;
  try {
    derivedPublicKey = publicKeyFromPrivate(value.devicePrivateKey);
  } catch {
    throw new CloudError("Cherry Studio 设备密钥格式不正确", { code: "INVALID_CREDENTIALS" });
  }
  if (derivedPublicKey !== value.devicePublicKey) {
    throw new CloudError("Cherry Studio 设备密钥不匹配", { code: "INVALID_CREDENTIALS" });
  }
  return {
    version: 1,
    devicePrivateKey: value.devicePrivateKey,
    devicePublicKey: value.devicePublicKey,
    session: {
      apiOrigin: normalizeApiOrigin(session.apiOrigin || DEFAULT_API_ORIGIN),
      accountId: session.accountId,
      sessionId: session.sessionId,
      refreshToken: session.refreshToken,
      sessionExpiresAt: session.sessionExpiresAt,
      deviceId: session.deviceId,
      displayName: typeof session.displayName === "string" ? session.displayName : null,
    },
  };
}

export function readCredential(filePath) {
  try {
    return parseCredential(readFileSync(filePath, "utf8"));
  } catch (error) {
    if (error instanceof CloudError) throw error;
    throw new CloudError("无法读取 Cherry Studio 凭证文件", { code: "CREDENTIAL_UNREADABLE" });
  }
}

function sessionMatches(credential, expected) {
  if (expected.devicePublicKey && credential.devicePublicKey !== expected.devicePublicKey) return false;
  if (expected.vendorAccountId && credential.session.accountId !== expected.vendorAccountId) return false;
  if (expected.refresh && credential.session.refreshToken !== expected.refresh) return false;
  return true;
}

export function mirrorCredential(filePath, auth, updates) {
  if (!filePath) return { ok: false, reason: "missing-path" };
  if (!existsSync(filePath)) return { ok: false, reason: "missing-file" };
  const current = parseCredential(readFileSync(filePath, "utf8"));
  const nextRefresh = updates.refresh ?? auth.refresh ?? current.session.refreshToken;
  const nextSessionId = updates.sessionId ?? auth.sessionId ?? current.session.sessionId;
  const nextSessionExpiresAt =
    updates.sessionExpiresAt ?? auth.sessionExpiresAt ?? current.session.sessionExpiresAt;

  const isNoOp =
    current.session.refreshToken === nextRefresh &&
    current.session.sessionId === nextSessionId &&
    current.session.sessionExpiresAt === nextSessionExpiresAt;
  if (!sessionMatches(current, { ...auth, refresh: isNoOp ? undefined : auth.refresh })) {
    return { ok: false, reason: "conflict" };
  }
  if (isNoOp) return { ok: true, changed: false };

  const next = {
    version: 1,
    devicePublicKey: current.devicePublicKey,
    devicePrivateKey: current.devicePrivateKey,
    session: {
      ...current.session,
      sessionId: nextSessionId,
      refreshToken: nextRefresh,
      sessionExpiresAt: nextSessionExpiresAt,
    },
  };
  const temporary = path.join(path.dirname(filePath), `.cherry-account.${randomUUID()}.tmp`);
  try {
    writeFileSync(temporary, `${JSON.stringify(next, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(temporary, 0o600);
    } catch {
      // Windows does not expose POSIX modes; the user's profile ACL applies.
    }
    let latest;
    try {
      latest = parseCredential(readFileSync(filePath, "utf8"));
    } catch {
      return { ok: false, reason: "conflict" };
    }
    if (
      !sessionMatches(latest, {
        devicePublicKey: current.devicePublicKey,
        vendorAccountId: current.session.accountId,
        refresh: current.session.refreshToken,
      })
    ) {
      return { ok: false, reason: "conflict" };
    }
    renameSync(temporary, filePath);
    return { ok: true, changed: true };
  } finally {
    try {
      rmSync(temporary, { force: true });
    } catch {
      // Best-effort temp cleanup.
    }
  }
}

export function createIdempotencyKey() {
  return randomBytes(32).toString("base64url");
}

export function createDeviceKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: Buffer.from(publicKey.export({ format: "der", type: "spki" })).subarray(-32).toString("base64url"),
    privateKey: Buffer.from(privateKey.export({ format: "der", type: "pkcs8" })).toString("base64"),
  };
}

function withTimeout(signal, timeoutMs) {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal && typeof AbortSignal.any === "function" ? AbortSignal.any([signal, timeout]) : timeout;
}

export function validateTokenSet(payload) {
  const tokens = payload?.token_set;
  if (
    !tokens ||
    tokens.token_type !== "Bearer" ||
    !isNonEmptyString(tokens.access_token) ||
    !isNonEmptyString(tokens.refresh_token) ||
    !Number.isInteger(tokens.expires_in) ||
    tokens.expires_in <= 0 ||
    tokens.expires_in > MAX_TOKEN_EXPIRES_IN ||
    !isNonEmptyString(tokens.session_id) ||
    !Number.isFinite(Date.parse(tokens.session_expires_at))
  ) {
    throw new CloudError("Cherry Cloud 刷新回应格式不正确", { code: "REFRESH_INVALID" });
  }
  return tokens;
}

/**
 * Rotates a product session with Cherry Cloud's device signature. Tokens are
 * never included in error messages. A missed, replayed or truncated response is
 * retried with a fresh request id within the server's short grace window.
 */
export async function refreshProductSession(
  auth,
  { fetchImpl = fetch, signal, attempts = 4, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), now = () => Date.now() } = {}
) {
  if (!auth?.refresh || !auth?.sessionId || !auth?.devicePrivateKey || !auth?.machineCode) {
    throw new CloudError("Cherry Cloud 会话资料不完整", { code: "SESSION_INVALID", signIn: "expired" });
  }
  const apiOrigin = normalizeApiOrigin(auth.apiOrigin);
  const body = Buffer.from(JSON.stringify({ session_id: auth.sessionId, refresh_token: auth.refresh }), "utf8");
  const url = new URL("/api/v1/product-sessions/refresh", apiOrigin);
  let lastError = new CloudError("无法刷新 Cherry Cloud 会话", { code: "REFRESH_FAILED", signIn: "expired" });

  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const retryOrThrow = async (error) => {
      lastError = error;
      if (attempt < attempts) {
        await sleep(350 * 2 ** (attempt - 1));
        return true;
      }
      throw error;
    };

    const headers = {
      "content-type": "application/json",
      "Cherry-Device-ID": auth.deviceId,
      ...createDeviceSignatureHeaders({
        privateKey: auth.devicePrivateKey,
        machineCode: auth.machineCode,
        method: "POST",
        requestTarget: `${url.pathname}${url.search}`,
        body,
      }),
    };
    let response;
    try {
      response = await fetchImpl(url.href, {
        method: "POST",
        headers,
        body,
        redirect: "error",
        signal: withTimeout(signal, 10_000),
      });
    } catch {
      if (signal?.aborted) throw new CloudError("登录或刷新已取消", { code: "ABORTED" });
      await retryOrThrow(new CloudError("无法连接 Cherry Cloud 刷新会话", { code: "NETWORK" }));
      continue;
    }

    const headerCode = sanitizeErrorCode(response.headers.get("cherry-error-code"));
    if (response.status === 409 && headerCode === "REQUEST_REPLAYED") {
      await response.body?.cancel?.().catch(() => {});
      await retryOrThrow(
        new CloudError(
          attempt < attempts ? "Cherry Cloud 正在完成上一次令牌轮换" : "Cherry Cloud 令牌轮换仍在处理中，请稍后重试",
          { code: "REQUEST_REPLAYED" }
        )
      );
      continue;
    }
    if (response.status >= 500) {
      await response.body?.cancel?.().catch(() => {});
      await retryOrThrow(
        new CloudError(`Cherry Cloud 暂时不可用（HTTP ${response.status}）`, {
          code: "UPSTREAM",
          status: response.status,
        })
      );
      continue;
    }
    if (!response.ok) {
      await response.body?.cancel?.().catch(() => {});
      const code = headerCode ?? "REFRESH_REJECTED";
      throw new CloudError(`Cherry Cloud 拒绝了会话刷新（HTTP ${response.status}${headerCode ? `, ${headerCode}` : ""}）`, {
        code,
        status: response.status,
        signIn: response.status === 401 || response.status === 403 ? "expired" : undefined,
      });
    }
    let payload;
    try {
      payload = await response.json();
    } catch {
      if (signal?.aborted) throw new CloudError("登录或刷新已取消", { code: "ABORTED" });
      await retryOrThrow(new CloudError("Cherry Cloud 刷新回应不是有效 JSON", { code: "REFRESH_INVALID" }));
      continue;
    }
    const tokens = validateTokenSet(payload);
    return {
      access: tokens.access_token,
      refresh: tokens.refresh_token,
      expires: now() + tokens.expires_in * 1000,
      sessionId: tokens.session_id,
      sessionExpiresAt: Date.parse(tokens.session_expires_at),
    };
  }
  throw lastError;
}

/**
 * Sends one device-signed request to the exact Cherry Cloud API origin bound
 * to this account. Caller-supplied credentials/cookies are always discarded.
 */
export async function cloudRequest(
  auth,
  target,
  { method = "GET", body, headers = {}, bearer = true, idempotencyKey, fetchImpl = fetch, signal, timeoutMs = 30_000 } = {}
) {
  const apiOrigin = normalizeApiOrigin(auth.apiOrigin);
  const url = new URL(target, `${apiOrigin}/`);
  if (url.username || url.password) {
    throw new CloudError("拒绝携带凭据的 Cherry Cloud 请求地址", { code: "INVALID_URL" });
  }
  if (url.origin !== apiOrigin) {
    throw new CloudError("拒绝把请求发往 Cherry Cloud 之外的 origin", { code: "ORIGIN_MISMATCH" });
  }
  const bodyBytes =
    body === undefined || body === null
      ? Buffer.alloc(0)
      : typeof body === "string"
        ? Buffer.from(body, "utf8")
        : Buffer.from(body);
  const requestHeaders = new Headers(headers);
  for (const name of [...requestHeaders.keys()]) {
    if (shouldStripHeader(name)) requestHeaders.delete(name);
  }
  if (bearer) requestHeaders.set("authorization", `Bearer ${auth.access}`);
  if (idempotencyKey) requestHeaders.set("idempotency-key", idempotencyKey);
  requestHeaders.set("Cherry-Device-ID", auth.deviceId);
  const signature = createDeviceSignatureHeaders({
    privateKey: auth.devicePrivateKey,
    machineCode: auth.machineCode,
    method: method.toUpperCase(),
    requestTarget: `${url.pathname}${url.search}`,
    body: bodyBytes,
    idempotencyKey,
  });
  for (const [name, value] of Object.entries(signature)) requestHeaders.set(name, value);
  return fetchImpl(url.href, {
    method: method.toUpperCase(),
    headers: requestHeaders,
    body: bodyBytes.length > 0 ? bodyBytes : undefined,
    redirect: "error",
    signal: timeoutMs > 0 ? withTimeout(signal, timeoutMs) : signal,
  });
}

export async function fetchAccountSnapshot(auth, options = {}) {
  const response = await cloudRequest(auth, "/api/v1/account", options);
  if (!response.ok) {
    throw new CloudError(`Cherry Cloud 账号资料请求失败（HTTP ${response.status}）`, {
      code: responseErrorCode(response, "ACCOUNT_HTTP"),
      status: response.status,
    });
  }
  try {
    return await response.json();
  } catch {
    throw new CloudError("Cherry Cloud 账号资料格式不正确", { code: "ACCOUNT_INVALID" });
  }
}

export async function fetchModelCatalog(auth, options = {}) {
  const response = await cloudRequest(auth, CATALOG_PATH, {
    ...options,
    headers: { ...(options.headers || {}), "anthropic-version": "2023-06-01" },
  });
  if (!response.ok) {
    throw new CloudError(`Cherry Cloud 模型目录请求失败（HTTP ${response.status}）`, {
      code: responseErrorCode(response, "CATALOG_HTTP"),
      status: response.status,
    });
  }
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new CloudError("Cherry Cloud 模型目录不是有效 JSON", { code: "CATALOG_INVALID" });
  }
  if (!payload || !Array.isArray(payload.data)) {
    throw new CloudError("Cherry Cloud 模型目录格式不正确", { code: "CATALOG_INVALID" });
  }
  return payload.data.filter((model) => model && typeof model.id === "string" && model.id);
}
