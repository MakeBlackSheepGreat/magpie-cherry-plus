import { spawnSync } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fstatSync,
  openSync,
  readSync,
  readdirSync,
} from "node:fs";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";

import {
  CloudError,
  createDeviceKeyPair,
  DEFAULT_API_ORIGIN,
  normalizeApiOrigin,
  sanitizeErrorCode,
  validateTokenSet,
} from "./cloud.mjs";

export const CLIENT_SECRET_ENV = "CHERRY_STUDIO_CLIENT_SECRET";
export const APP_ASAR_ENV = "CHERRY_STUDIO_APP_ASAR";
export const CLIENT_VERSION = "2.2.8";
export const CLIENT_ID = "cherry-studio";

const LOOPBACK_HOST = "127.0.0.1";
const CALLBACK_PATH = "/cloud-auth/callback";

const COMPLETION_HTML = [
  "<!doctype html>",
  '<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
  "<title>Cherry Plus 登录完成</title>",
  '<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1.5rem;color:#202124}h1{font-size:1.4rem}</style>',
  "</head><body><h1>Cherry Plus 登录完成</h1><p>授权已交给 Magpie。可以关闭这个标签页，返回 Magpie 继续使用。</p></body></html>",
].join("");

export function platformName(platform = process.platform) {
  if (platform === "win32") return "windows";
  if (platform === "darwin") return "darwin";
  if (platform === "linux") return "linux";
  throw new CloudError("当前平台不支持 Cherry Cloud 浏览器登录", { code: "PLATFORM_UNSUPPORTED" });
}

/**
 * The official desktop client signs only the pre-login authorization handshake
 * with a build-time client HMAC. This helper never prints, logs, or persists
 * the shared client secret.
 */
export function createClientHmacHeaders({
  clientSecret,
  method = "POST",
  pathname,
  query = "",
  body = "",
  timestamp = Math.floor(Date.now() / 1000).toString(),
}) {
  const canonical = [method.toUpperCase(), pathname, query, CLIENT_ID, String(timestamp), body].join("\n");
  const signature = createHmac("sha256", Buffer.from(clientSecret, "utf8"))
    .update(canonical, "utf8")
    .digest("hex");
  return {
    "X-Client-ID": CLIENT_ID,
    "X-Timestamp": String(timestamp),
    "X-Signature": signature,
  };
}

export function extractClientSecretFromSource(source) {
  const match = String(source).match(
    /SignatureClient\(\s*["']cherry-studio["']\s*,\s*["']([0-9a-f]{64})["']\s*\)/i
  );
  return match ? match[1].toLowerCase() : null;
}

const MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024;
const MAX_ASAR_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_PORTABLE_ASAR_BYTES = 512 * 1024 * 1024;

function readExact(fd, buffer, position) {
  const bytesRead = readSync(fd, buffer, 0, buffer.length, position);
  if (bytesRead !== buffer.length) throw new Error("short read");
}

function readAsarEntryFromSource(fileSize, readAt, entryName) {
  if (!Number.isSafeInteger(fileSize) || fileSize < 16) throw new Error("bad asar size");
  const prefix = Buffer.alloc(16);
  readAt(prefix, 0);
  if (prefix.readUInt32LE(0) !== 4) throw new Error("bad pickle");
  const headerSize = prefix.readUInt32LE(4);
  const jsonLength = prefix.readUInt32LE(12);
  if (
    headerSize < 8 + jsonLength ||
    jsonLength <= 0 ||
    jsonLength > MAX_ASAR_HEADER_BYTES ||
    16 + jsonLength > fileSize ||
    8 + headerSize > fileSize
  ) {
    throw new Error("bad asar header bounds");
  }
  const jsonBuffer = Buffer.alloc(jsonLength);
  readAt(jsonBuffer, 16);
  const header = JSON.parse(jsonBuffer.toString("utf8"));
  let node = header;
  for (const part of entryName.replace(/^\/+/, "").split("/").filter(Boolean)) {
    if (part === "." || part === ".." || !node?.files || typeof node.files !== "object" || !Object.hasOwn(node.files, part)) {
      throw new Error("entry missing");
    }
    node = node.files[part];
    if (!node || typeof node !== "object") throw new Error("entry missing");
  }
  if (
    node.unpacked ||
    node.link !== undefined ||
    typeof node.size !== "number" ||
    !Number.isSafeInteger(node.size) ||
    node.size < 0 ||
    node.size > MAX_ASAR_ENTRY_BYTES ||
    typeof node.offset !== "string" ||
    !/^\d+$/.test(node.offset)
  ) {
    throw new Error("entry unavailable");
  }
  const size = node.size;
  const offset = Number(node.offset);
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("entry unavailable");
  }
  const dataOffset = 8 + headerSize + offset;
  if (dataOffset < 16 || dataOffset > fileSize || size > fileSize - dataOffset) {
    throw new Error("entry out of bounds");
  }
  const data = Buffer.alloc(size);
  if (size > 0) readAt(data, dataOffset);
  return data;
}

/**
 * Minimal read-only ASAR entry reader. The official desktop package is the
 * user's own installed client; only its main-process text is inspected in
 * memory to locate the client signer already shipped with that app.
 */
export function readAsarEntry(asarPath, entryName) {
  let fd;
  try {
    fd = openSync(asarPath, "r");
    const fileSize = fstatSync(fd).size;
    return readAsarEntryFromSource(fileSize, (buffer, position) => readExact(fd, buffer, position), entryName);
  } catch {
    throw new CloudError("无法读取 Cherry Studio 官方客户端资源", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Already closed or inaccessible.
      }
    }
  }
}

function readAsarEntryFromBuffer(source, entryName) {
  try {
    return readAsarEntryFromSource(
      source.length,
      (buffer, position) => {
        if (position < 0 || position + buffer.length > source.length) throw new Error("short read");
        source.copy(buffer, 0, position, position + buffer.length);
      },
      entryName
    );
  } catch {
    throw new CloudError("无法读取 Cherry Studio 官方客户端资源", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  }
}

function extractClientSecretFromAsarReader(readEntry) {
  let packageJson;
  try {
    packageJson = JSON.parse(readEntry("package.json").toString("utf8"));
  } catch (error) {
    if (error instanceof CloudError) throw error;
    throw new CloudError("无法解析 Cherry Studio 客户端清单", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  }
  const main = String(packageJson?.main || "out/main/main.js").replace(/^\.\//, "");
  const source = readEntry(main).toString("utf8");
  const secret = extractClientSecretFromSource(source);
  if (!secret) {
    throw new CloudError("已安装的 Cherry Studio 版本没有可识别的登录签名", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  }
  return secret;
}

export function extractClientSecretFromAsar(asarPath) {
  return extractClientSecretFromAsarReader((entryName) => readAsarEntry(asarPath, entryName));
}

export function extractClientSecretFromAsarBuffer(source) {
  const buffer = Buffer.isBuffer(source) ? source : Buffer.from(source);
  return extractClientSecretFromAsarReader((entryName) => readAsarEntryFromBuffer(buffer, entryName));
}

export function officialAsarCandidates({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const candidates = [];
  if (env[APP_ASAR_ENV]) candidates.push(path.resolve(env[APP_ASAR_ENV]));
  if (platform === "win32") {
    const local = env.LOCALAPPDATA || path.join(home, "AppData", "Local");
    const programFiles = env.ProgramFiles || "C:\\Program Files";
    const programFilesX86 = env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
    const parents = [path.join(local, "Programs"), local, programFiles, programFilesX86];
    for (const parent of parents) {
      for (const name of ["Cherry Studio", "CherryStudio", "CherryStudioIntel", "cherry-studio"]) {
        candidates.push(path.join(parent, name, "resources", "app.asar"));
      }
    }
  } else if (platform === "darwin") {
    for (const name of ["Cherry Studio.app", "CherryStudio.app"]) {
      candidates.push(path.join("/Applications", name, "Contents", "Resources", "app.asar"));
    }
  } else {
    for (const name of ["cherry-studio", "CherryStudio"]) {
      candidates.push(path.join("/opt", name, "resources", "app.asar"));
      candidates.push(path.join("/usr/lib", name, "resources", "app.asar"));
    }
  }
  return [...new Set(candidates)];
}

export function portableExecutableCandidates({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  if (platform !== "win32") return [];
  const directories = [
    home,
    path.join(home, "Desktop"),
    path.join(home, "Downloads"),
    path.join(home, "OneDrive", "Desktop"),
    path.join(home, "OneDrive", "Downloads"),
  ];
  const found = [];
  for (const dir of directories) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isFile() && /^Cherry[-_ ]?Studio.*portable.*\.exe$/i.test(entry.name)) {
        found.push(path.join(dir, entry.name));
      }
    }
  }
  return [...new Set(found)];
}

/**
 * Last-resort read-only signer discovery for the portable build. Windows tar
 * (libarchive) can read NSIS7z; -xO writes only resources/app.asar to stdout,
 * so the archive never controls a path on disk and nothing is extracted.
 */
export function extractClientSecretFromPortable(exePath, { env = process.env } = {}) {
  const sysroot = env.windir || env.SystemRoot || "C:\\Windows";
  const tarExe = path.join(sysroot, "System32", "tar.exe");
  const extraction = spawnSync(tarExe, ["-xO", "-f", exePath, "resources/app.asar"], {
    encoding: "buffer",
    windowsHide: true,
    timeout: 90_000,
    maxBuffer: MAX_PORTABLE_ASAR_BYTES,
  });
  if (
    extraction.error ||
    extraction.status !== 0 ||
    !Buffer.isBuffer(extraction.stdout) ||
    extraction.stdout.length === 0
  ) {
    throw new CloudError("无法只读展开 Cherry Studio 便携版以复用登录签名", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  }
  return extractClientSecretFromAsarBuffer(extraction.stdout);
}

/**
 * Resolve the official desktop client's pre-login signer at runtime. No
 * vendor shared secret is included in this repository or saved to auth.
 */
export function resolveClientSigner({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const configured = env[CLIENT_SECRET_ENV];
  if (configured) {
    const value = configured.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(value)) {
      throw new CloudError("CHERRY_STUDIO_CLIENT_SECRET 格式不正确", { code: "CLIENT_SIGNER_INVALID" });
    }
    return { secret: value, source: "environment" };
  }
  for (const asarPath of officialAsarCandidates({ platform, env, home })) {
    try {
      if (!existsSync(asarPath)) continue;
      return { secret: extractClientSecretFromAsar(asarPath), source: "installed-client" };
    } catch {
      // Try the next discovered official installation.
    }
  }
  for (const exePath of portableExecutableCandidates({ platform, env, home })) {
    try {
      return { secret: extractClientSecretFromPortable(exePath, { env }), source: "portable-client" };
    } catch {
      // Try the next portable archive.
    }
  }
  throw new CloudError(
    "浏览器登录需要从已安装的官方 Cherry Studio 客户端复用登录签名。请安装一次官方桌面版，或用 CHERRY_STUDIO_APP_ASAR / CHERRY_STUDIO_CLIENT_SECRET 指定其资源。",
    { code: "CLIENT_SIGNER_UNAVAILABLE" }
  );
}

function withTimeout(signal, timeoutMs) {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal && typeof AbortSignal.any === "function" ? AbortSignal.any([signal, timeout]) : timeout;
}

async function postClientSigned({ origin, pathname, bodyObject, clientSecret, fetchImpl, signal, timeoutMs = 30_000 }) {
  const apiOrigin = normalizeApiOrigin(origin);
  const body = JSON.stringify(bodyObject);
  const url = new URL(pathname, apiOrigin);
  const response = await fetchImpl(url.href, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      ...createClientHmacHeaders({ clientSecret, method: "POST", pathname: url.pathname, query: url.search.slice(1), body }),
    },
    body,
    signal: withTimeout(signal, timeoutMs),
  });
  return response;
}

function validateAuthorizationUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new CloudError("Cherry Cloud 返回的登录地址无效", { code: "AUTHORIZATION_INVALID" });
  }
  const host = url.hostname.toLowerCase();
  const trusted = host === "accounts.cherryai.com.cn" || host === "accounts.cherryai.com";
  if (url.protocol !== "https:" || url.username || url.password || url.port || !trusted || url.pathname !== "/desktop/authorize") {
    throw new CloudError("Cherry Cloud 返回了不可信的登录地址", { code: "AUTHORIZATION_INVALID" });
  }
  return url.href;
}

/**
 * Starts a genuine browser authorization for a brand-new device key generated
 * by this plugin. The Magpie host opens the returned URL; the browser redirects
 * to an ephemeral 127.0.0.1 listener, then the plugin exchanges the PKCE
 * handoff for its own independent product session.
 */
export async function startBrowserAuthorization({
  apiOrigin = DEFAULT_API_ORIGIN,
  clientSecret,
  machineCode,
  platform = process.platform,
  clientVersion = CLIENT_VERSION,
  fetchImpl = fetch,
  now = () => Date.now(),
  signal,
} = {}) {
  const origin = normalizeApiOrigin(apiOrigin);
  if (typeof clientSecret !== "string" || !/^[0-9a-f]{64}$/i.test(clientSecret)) {
    throw new CloudError("缺少官方客户端的登录签名", { code: "CLIENT_SIGNER_UNAVAILABLE" });
  }
  if (typeof machineCode !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(machineCode)) {
    throw new CloudError("无法为浏览器登录生成设备机器码", { code: "MACHINE_ID_UNAVAILABLE" });
  }

  const device = createDeviceKeyPair();
  const state = randomBytes(32).toString("base64url");
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");

  let expected = null;
  let handled = false;
  let completed = false;
  let closed = false;
  let timer;
  let resolveHandoff;
  let rejectHandoff;
  const handoff = new Promise((resolve, reject) => {
    resolveHandoff = resolve;
    rejectHandoff = reject;
  });
  // If authorization creation fails before a consumer waits, this prevents an
  // unhandled rejection; the real consumer still observes the rejection.
  handoff.catch(() => {});

  const server = createServer((request, response) => {
    let target;
    try {
      target = new URL(request.url || "/", `http://${LOOPBACK_HOST}`);
    } catch {
      response.writeHead(400, { connection: "close" }).end();
      return;
    }
    const bound = server.address();
    const expectedHost =
      bound && typeof bound === "object" ? `${LOOPBACK_HOST}:${bound.port}` : null;
    if (!expectedHost || String(request.headers.host || "").toLowerCase() !== expectedHost) {
      // A DNS-rebinding page can reach 127.0.0.1 with a foreign Host header.
      response
        .writeHead(400, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", connection: "close" })
        .end("Bad request");
      return;
    }
    if (request.method !== "GET" || target.pathname !== CALLBACK_PATH) {
      response.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
      return;
    }
    if (handled) {
      response.writeHead(410, { "content-type": "text/plain; charset=utf-8" }).end("Already handled");
      return;
    }
    const callbackState = target.searchParams.get("state");
    const authorizationId = target.searchParams.get("authorization_id");
    const handoffCode = target.searchParams.get("handoff_code");
    const failed = target.searchParams.get("error");
    if (!expected || callbackState !== expected.state || authorizationId !== expected.authorizationId) {
      // A stray or forged request must not consume the one-shot callback or
      // abort the pending authorization; only a request bound to this login
      // (state + authorization_id) can finish it.
      response
        .writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", connection: "close" })
        .end("<!doctype html><meta charset=utf-8><p>Cherry Plus 登录未完成或回调无效，请回到 Magpie 重试。</p>");
      return;
    }
    handled = true;
    if (failed || !handoffCode) {
      response
        .writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", connection: "close" })
        .end("<!doctype html><meta charset=utf-8><p>Cherry Plus 登录未完成或回调无效，请回到 Magpie 重试。</p>");
      rejectHandoff(
        new CloudError(
          failed ? "浏览器中的 Cherry Cloud 登录未获确认" : "Cherry Cloud 登录回调校验失败",
          { code: failed ? "AUTHORIZATION_DENIED" : "AUTHORIZATION_INVALID" }
        )
      );
      return;
    }
    response
      .writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        connection: "close",
      })
      .end(COMPLETION_HTML);
    resolveHandoff({ handoffCode });
  });
  server.unref();

  const close = () => {
    if (closed) return;
    closed = true;
    if (timer) clearTimeout(timer);
    try {
      server.close();
    } catch {
      // Already closed.
    }
  };
  const fail = (error) => {
    close();
    rejectHandoff(error);
  };

  try {
    await new Promise((resolve, reject) => {
      const onError = () => reject(new CloudError("无法启动本地登录回调监听", { code: "LOOPBACK_UNAVAILABLE" }));
      server.once("error", onError);
      server.listen(0, LOOPBACK_HOST, () => {
        server.removeListener("error", onError);
        // Keep late server errors (accept/close races) from becoming uncaught
        // exceptions after startup succeeded.
        server.on("error", () => {});
        resolve();
      });
    });
  } catch (error) {
    close();
    throw error;
  }
  const address = server.address();
  if (!address || typeof address === "string") {
    close();
    throw new CloudError("本地登录回调没有分配到端口", { code: "LOOPBACK_UNAVAILABLE" });
  }

  let created;
  try {
    const response = await postClientSigned({
      origin,
      pathname: "/api/v1/desktop/authorizations",
      bodyObject: {
        state,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        device_public_key: device.publicKey,
        machine_code: machineCode,
        platform: platformName(platform),
        client_version: clientVersion,
        callback_port: address.port,
      },
      clientSecret,
      fetchImpl,
      signal,
    });
    if (!response.ok) {
      const code = sanitizeErrorCode(response.headers.get("cherry-error-code")) || "AUTHORIZATION_HTTP";
      await response.body?.cancel?.().catch(() => {});
      throw new CloudError(`Cherry Cloud 没有开始浏览器授权（HTTP ${response.status}${code ? `, ${code}` : ""}）`, {
        code,
        status: response.status,
      });
    }
    try {
      created = await response.json();
    } catch {
      throw new CloudError("Cherry Cloud 的授权回应不是有效 JSON", { code: "AUTHORIZATION_INVALID" });
    }
    if (
      typeof created?.authorization_id !== "string" ||
      typeof created?.authorization_url !== "string" ||
      !Number.isFinite(Date.parse(created?.expires_at))
    ) {
      throw new CloudError("Cherry Cloud 的授权回应缺少必要字段", { code: "AUTHORIZATION_INVALID" });
    }
    created.authorization_url = validateAuthorizationUrl(created.authorization_url);
  } catch (error) {
    close();
    if (signal?.aborted) throw new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" });
    throw error instanceof CloudError
      ? error
      : new CloudError("无法连接 Cherry Cloud 开始浏览器登录", { code: "NETWORK" });
  }

  const expiresAt = Date.parse(created.expires_at);
  if (expiresAt <= now()) {
    close();
    throw new CloudError("Cherry Cloud 授权已过期，请重试", { code: "AUTHORIZATION_EXPIRED" });
  }
  expected = { state, authorizationId: created.authorization_id };
  timer = setTimeout(() => {
    fail(new CloudError("浏览器登录等待超时，请回到 Magpie 重试", { code: "AUTHORIZATION_EXPIRED" }));
  }, Math.max(1_000, Math.min(expiresAt - now() + 2_000, 2_147_000_000)));
  timer.unref?.();

  return {
    url: created.authorization_url,
    authorizationId: created.authorization_id,
    expiresAt,
    device,
    async complete(completeSignal) {
      if (completed) {
        throw new CloudError("浏览器登录流程已结束，不能重复调用", { code: "AUTHORIZATION_COMPLETED" });
      }
      completed = true;
      let abortHandler;
      try {
        if (completeSignal?.aborted) {
          throw new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" });
        }
        const wait = handoff;
        let result;
        if (completeSignal && typeof completeSignal.addEventListener === "function") {
          result = await Promise.race([
            wait,
            new Promise((_, reject) => {
              abortHandler = () =>
                reject(new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" }));
              completeSignal.addEventListener("abort", abortHandler, { once: true });
            }),
          ]);
        } else {
          result = await wait;
        }
        const exchangePath = `/api/v1/desktop/authorizations/${encodeURIComponent(created.authorization_id)}/exchange`;
        let response;
        try {
          response = await postClientSigned({
            origin,
            pathname: exchangePath,
            bodyObject: { state, handoff_code: result.handoffCode, code_verifier: codeVerifier },
            clientSecret,
            fetchImpl,
            signal: completeSignal,
          });
        } catch (error) {
          if (completeSignal?.aborted || error?.name === "AbortError") {
            throw new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" });
          }
          throw error;
        }
        if (!response.ok) {
          const code = sanitizeErrorCode(response.headers.get("cherry-error-code")) || "AUTHORIZATION_EXCHANGE_FAILED";
          await response.body?.cancel?.().catch(() => {});
          throw new CloudError(`Cherry Cloud 没有完成登录兑换（HTTP ${response.status}${code ? `, ${code}` : ""}）`, {
            code,
            status: response.status,
            signIn: response.status === 400 || response.status === 401 ? "expired" : undefined,
          });
        }
        let payload;
        try {
          payload = await response.json();
        } catch {
          if (completeSignal?.aborted) {
            throw new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" });
          }
          throw new CloudError("Cherry Cloud 的登录兑换回应不是有效 JSON", { code: "AUTHORIZATION_INVALID" });
        }
        const tokens = validateTokenSet(payload);
        const deviceId = payload?.account?.device?.id;
        if (typeof deviceId !== "string" || !deviceId) {
          throw new CloudError("Cherry Cloud 的登录回应缺少设备标识", { code: "AUTHORIZATION_INVALID" });
        }
        return {
          updates: {
            access: tokens.access_token,
            refresh: tokens.refresh_token,
            expires: now() + tokens.expires_in * 1000,
            sessionId: tokens.session_id,
            sessionExpiresAt: Date.parse(tokens.session_expires_at),
          },
          deviceId,
          accountSnapshot: payload.account,
          apiOrigin: origin,
          device,
        };
      } finally {
        if (abortHandler) completeSignal.removeEventListener("abort", abortHandler);
        close();
      }
    },
    cancel: () => fail(new CloudError("浏览器登录已取消", { code: "AUTHORIZATION_CANCELLED" })),
  };
}
