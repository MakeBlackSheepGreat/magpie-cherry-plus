import test from "node:test";
import assert from "node:assert/strict";
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  verify,
} from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import os from "node:os";
import path from "node:path";
import { CherryPlusPlugin } from "../index.mjs";

const api = CherryPlusPlugin._internal;
const ORIGIN = "https://cloud.cherryai.com.cn";
const json = (value, init = {}) =>
  new Response(JSON.stringify(value), {
    status: init.status ?? 200,
    headers: { "content-type": "application/json", ...(init.headers || {}) },
  });

function identity(label = "test") {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    label,
    privateKey: Buffer.from(privateKey.export({ format: "der", type: "pkcs8" })).toString("base64"),
    publicKey: Buffer.from(publicKey.export({ format: "der", type: "spki" })).subarray(-32).toString("base64url"),
    publicKeyObject: publicKey,
    machineCode: api.computeMachineCode({
      platform: "win32",
      machineId: "12345678-1234-1234-1234-123456789abc",
    }),
  };
}

function credentialDocument(id, overrides = {}) {
  return {
    version: 1,
    devicePublicKey: id.publicKey,
    devicePrivateKey: id.privateKey,
    session: {
      apiOrigin: ORIGIN,
      accountId: "00000000-0000-4000-8000-000000000001",
      sessionId: "00000000-0000-4000-8000-000000000002",
      refreshToken: "old-refresh-token",
      sessionExpiresAt: Date.now() + 86_400_000,
      deviceId: "00000000-0000-4000-8000-000000000003",
      displayName: "Tester",
      ...overrides,
    },
  };
}

function tokenSet(n, overrides = {}) {
  return {
    token_type: "Bearer",
    access_token: `access-${n}`,
    expires_in: 3600,
    refresh_token: `refresh-${n}`,
    session_id: `00000000-0000-4000-8000-00000000000${n}`,
    session_expires_at: "2028-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function verifyDeviceSignature({ id, headers, method, target, body, idempotencyKey = "" }) {
  const h = headers instanceof Headers ? headers : new Headers(headers);
  assert.equal(h.get("cherry-signature-version"), "2");
  assert.equal(h.get("cherry-machine-code"), id.machineCode);
  const hash = createHash("sha256").update(body).digest("hex");
  assert.equal(h.get("cherry-body-sha256"), hash);
  const canonical = [
    "cherry-device-signature-v2",
    method,
    target,
    h.get("cherry-timestamp"),
    h.get("cherry-request-id"),
    hash,
    idempotencyKey,
    id.machineCode,
  ].join("\n");
  const valid = verify(
    null,
    Buffer.from(canonical, "utf8"),
    id.publicKeyObject,
    Buffer.from(h.get("cherry-signature"), "base64url")
  );
  assert.equal(valid, true, "v2 Ed25519 signature must verify");
  return canonical;
}

const SAMPLE_CATALOG = [
  {
    id: "deepseek-v4.1-flash",
    display_name: "DeepSeek V4.1 Flash 1017",
    endpoint_type: "openai-chat-completions",
    context_window: 1_000_000,
    max_output_tokens: 393_216,
    capabilities: ["function-call", "reasoning", "image-recognition"],
    available_features: ["agent", "chat", "translate"],
  },
  {
    id: "deepseek-v4.1-flash-1214",
    display_name: "DeepSeek V4.1 Flash 1214",
    endpoint_type: "openai-chat-completions",
    context_window: 1_000_000,
    max_output_tokens: 393_216,
    capabilities: ["function-call", "reasoning", "image-recognition"],
    available_features: ["agent", "chat", "translate"],
  },
  {
    id: "glm-5.3-flash",
    display_name: "GLM 5.3 Flash",
    endpoint_type: "openai-chat-completions",
    context_window: 1_000_000,
    max_output_tokens: 128_000,
    capabilities: ["function-call", "reasoning", "image-recognition", "video-recognition"],
    available_features: ["agent", "chat", "translate"],
  },
  {
    id: "qwen3.8-flash",
    display_name: "Qwen 3.8 Flash",
    endpoint_type: "openai-chat-completions",
    context_window: 1_000_000,
    max_output_tokens: 128_000,
    capabilities: ["function-call"],
    available_features: ["agent", "chat", "translate"],
  },
  {
    id: "deepseek-v4.1-flash(free)",
    display_name: "DeepSeek V4.1 Flash 1214 Free",
    endpoint_type: "openai-chat-completions",
    context_window: 1_000_000,
    max_output_tokens: 384_000,
    capabilities: ["function-call", "reasoning", "image-recognition"],
    available_features: ["chat", "translate"],
  },
  {
    id: "claude-on-plus",
    display_name: "Claude Test",
    endpoint_type: "anthropic-messages",
    context_window: 200_000,
    max_output_tokens: 64_000,
    capabilities: ["function-call", "reasoning"],
    available_features: ["agent", "chat"],
  },
  {
    id: "not-entitled",
    display_name: "Expensive Model",
    endpoint_type: "openai-chat-completions",
    context_window: 500_000,
    max_output_tokens: 50_000,
    capabilities: ["function-call"],
    available_features: ["chat"],
  },
  {
    id: "standalone-free",
    display_name: "Standalone Free",
    endpoint_type: "openai-chat-completions",
    context_window: 128_000,
    max_output_tokens: 8_000,
    capabilities: ["function-call"],
    standalone: true,
    available_features: ["chat"],
  },
];

const PAID_IDS = [
  "deepseek-v4.1-flash",
  "deepseek-v4.1-flash-1214",
  "glm-5.3-flash",
  "qwen3.8-flash",
  "claude-on-plus",
];

const noClientSigner = () => {
  throw new api.CloudError("synthetic: no desktop signer in import test", { code: "CLIENT_SIGNER_UNAVAILABLE" });
};

const SAMPLE_ACCOUNT = {
  account: { id: "00000000-0000-4000-8000-000000000001", display_name: "Tester" },
  session: { id: "00000000-0000-4000-8000-000000000002", expires_at: "2027-12-17T00:00:00Z" },
  device: { id: "00000000-0000-4000-8000-000000000003" },
  entitlements: [
    {
      id: "00000000-0000-4000-8000-000000000010",
      source: "subscription",
      state: "active",
      status: "active",
      plan_name: "Cherry Plus",
      starts_at: "2026-12-01T00:00:00Z",
      expires_at: "2027-06-01T00:00:00Z",
      is_free: false,
      model_ids: PAID_IDS,
    },
    {
      id: "00000000-0000-4000-8000-000000000011",
      plan: { name: "Free" },
      state: "active",
      status: "active",
      is_free: true,
      model_ids: ["deepseek-v4.1-flash(free)"],
    },
  ],
  quota_pools: [
    {
      allocation_id: "00000000-0000-4000-8000-000000000020",
      display_name: "Plus 月度共享额度",
      measurement_kind: "money",
      currency: "CNY",
      model_ids: PAID_IDS.slice(0, 4),
      windows: [
        {
          window_type: "subscription_month",
          duration_seconds: 2_700_000,
          limit_units: 160_000_000,
          used_units: 40_000_000,
          remaining_units: 120_000_000,
          period_end: "2027-06-01T00:00:00Z",
          next_recovery_at: "2027-06-01T00:00:00Z",
        },
      ],
    },
  ],
};

test("entry module exports exactly one plugin function", async () => {
  const module = await import("../index.mjs");
  assert.deepEqual(Object.keys(module), ["CherryPlusPlugin"]);
  assert.equal(typeof module.CherryPlusPlugin, "function");
  const hooks = await module.CherryPlusPlugin({}, undefined);
  assert.equal(hooks.auth.provider, "cherry-plus");
  assert.equal(hooks.provider.id, "cherry-plus");
});

test("machine-code derivation matches an independent HMAC vector and rejects bad ids", () => {
  assert.equal(
    api.computeMachineCode({ platform: "win32", machineId: "12345678-1234-1234-1234-123456789ABC" }),
    "h4Reb4A3zsm-VG-HdwuNYvnprUmR1mDafVmBbDyXiwo"
  );
  assert.equal(
    api.computeMachineCode({ platform: "win32", machineId: "12345678123412341234123456789abc" }),
    "h4Reb4A3zsm-VG-HdwuNYvnprUmR1mDafVmBbDyXiwo"
  );
  for (const bad of ["", "not-a-uuid", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"]) {
    assert.throws(() => api.normalizeMachineId(bad), api.CloudError);
  }
});

test("v2 signature headers verify with the Ed25519 public key and bind exact bytes", () => {
  const id = identity();
  const body = Buffer.from('{"model":"qwen3.8-flash", "messages":[]}', "utf8");
  const headers = api.createDeviceSignatureHeaders({
    privateKey: id.privateKey,
    machineCode: id.machineCode,
    method: "post",
    requestTarget: "/v1/chat/completions?beta=1",
    body,
    idempotencyKey: "idem-key",
    timestamp: "1700000000",
    requestId: "00000000-0000-4000-8000-00000000abcd",
  });
  assert.equal(headers["Cherry-Timestamp"], "1700000000");
  assert.equal(headers["Cherry-Request-ID"], "00000000-0000-4000-8000-00000000abcd");
  assert.equal("Cherry-Device-ID" in headers, false);
  const canonical = verifyDeviceSignature({
    id,
    headers,
    method: "POST",
    target: "/v1/chat/completions?beta=1",
    body,
    idempotencyKey: "idem-key",
  });
  assert.match(canonical, /^cherry-device-signature-v2\nPOST\n\/v1\/chat\/completions\?beta=1\n/);
  assert.throws(
    () =>
      verifyDeviceSignature({
        id,
        headers,
        method: "POST",
        target: "/v1/chat/completions?beta=1",
        body: Buffer.from('{ "model":"qwen3.8-flash", "messages":[]}', "utf8"),
        idempotencyKey: "idem-key",
      }),
    assert.AssertionError
  );
});

test("credential parser validates keypair, session shape and expiry", () => {
  const id = identity();
  const doc = credentialDocument(id);
  const parsed = api.parseCredential(JSON.stringify(doc));
  assert.equal(parsed.devicePublicKey, id.publicKey);
  assert.equal(parsed.session.refreshToken, "old-refresh-token");
  assert.equal(parsed.session.apiOrigin, ORIGIN);
  assert.throws(
    () => api.parseCredential(JSON.stringify({ ...doc, devicePublicKey: identity().publicKey })),
    (error) => error.code === "INVALID_CREDENTIALS"
  );
  assert.throws(
    () => api.parseCredential(JSON.stringify(credentialDocument(id, { sessionExpiresAt: Date.now() - 1 }))),
    (error) => error.code === "SESSION_EXPIRED"
  );
  assert.throws(
    () => api.parseCredential(JSON.stringify(credentialDocument(id, { apiOrigin: "https://evil.example" }))),
    (error) => error.code === "INVALID_ORIGIN"
  );
  assert.throws(() => api.parseCredential("not json"), (error) => error.code === "INVALID_CREDENTIALS");
  const rawInfinity = JSON.stringify(credentialDocument(id)).replace(/"sessionExpiresAt":\d+/, '"sessionExpiresAt":1e999');
  assert.throws(() => api.parseCredential(rawInfinity), (error) => error.code === "INVALID_CREDENTIALS");
  assert.throws(
    () => api.parseCredential(JSON.stringify(credentialDocument(id, { refreshToken: "" }))),
    (error) => error.code === "INVALID_CREDENTIALS"
  );
});

test("credential discovery honors explicit env and portable data candidates", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-discovery-"));
  const explicit = path.join(dir, "custom.json");
  writeFileSync(explicit, JSON.stringify(credentialDocument(identity())));
  assert.equal(api.findCredentialFile({ env: { [api.CREDENTIAL_ENV]: explicit } }), path.resolve(explicit));
  assert.deepEqual(
    api.credentialCandidates({
      platform: "linux",
      env: { [api.CREDENTIAL_ENV]: `  ${explicit}  ` },
      home: dir,
    }),
    [path.resolve(explicit)]
  );
  const candidates = api.credentialCandidates({
    platform: "win32",
    env: {},
    home: "C:\\Users\\Example",
  });
  assert.ok(candidates.some((item) => item.endsWith(path.join("data", "Credentials", "cherry-account.json"))));
  assert.equal(api.findCredentialFile({ env: { [api.CREDENTIAL_ENV]: path.join(dir, "missing.json") } }), null);
});

test("credential mirror writes rotated tokens atomically and keeps device identity", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-mirror-"));
  const file = path.join(dir, "cherry-account.json");
  const id = identity();
  const doc = credentialDocument(id);
  writeFileSync(file, JSON.stringify(doc));
  const updated = {
    refresh: "refresh-2",
    sessionId: "00000000-0000-4000-8000-000000000022",
    sessionExpiresAt: Date.now() + 172_800_000,
  };
  assert.deepEqual(api.mirrorCredential(file, { refresh: "old-refresh-token" }, updated), { ok: true, changed: true });
  const next = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(next.session.refreshToken, "refresh-2");
  assert.equal(next.session.sessionId, updated.sessionId);
  assert.equal(next.devicePrivateKey, id.privateKey);
  assert.equal(next.devicePublicKey, id.publicKey);
  assert.equal(next.session.accountId, doc.session.accountId);
  // A second call with tokens already present is a no-op.
  assert.deepEqual(api.mirrorCredential(file, {}, updated), { ok: true, changed: false });
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), next);
  // A stale writer must not overwrite a session rotated by another process.
  assert.deepEqual(
    api.mirrorCredential(
      file,
      { refresh: "old-refresh-token" },
      {
        refresh: "stale-refresh-token",
        sessionId: "00000000-0000-4000-8000-000000000023",
        sessionExpiresAt: Date.now() + 200_000_000,
      }
    ),
    { ok: false, reason: "conflict" }
  );
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), next);
  assert.deepEqual(api.mirrorCredential(path.join(dir, "missing.json"), {}, updated), { ok: false, reason: "missing-file" });
  assert.deepEqual(api.mirrorCredential("", {}, updated), { ok: false, reason: "missing-path" });
  const otherId = identity("other");
  assert.deepEqual(
    api.mirrorCredential(file, { refresh: "refresh-2", devicePublicKey: otherId.publicKey }, updated),
    { ok: false, reason: "conflict" }
  );
  assert.deepEqual(
    api.mirrorCredential(file, { refresh: "refresh-2", vendorAccountId: "00000000-0000-4000-8000-999999999999" }, updated),
    { ok: false, reason: "conflict" }
  );
});

test("refresh rotates tokens with a device-signed body, no Bearer, and exact timestamps", async () => {
  const id = identity();
  let seen;
  const fixedNow = 1_800_000_000_000;
  const result = await api.refreshProductSession(
    {
      refresh: "old-refresh-token",
      sessionId: "00000000-0000-4000-8000-000000000002",
      apiOrigin: ORIGIN,
      deviceId: "00000000-0000-4000-8000-000000000003",
      devicePrivateKey: id.privateKey,
      machineCode: id.machineCode,
    },
    {
      now: () => fixedNow,
      fetchImpl: async (url, init) => {
        seen = { url, init };
        return json({ token_set: tokenSet(2) });
      },
    }
  );
  assert.equal(seen.url, `${ORIGIN}/api/v1/product-sessions/refresh`);
  assert.equal(seen.init.method, "POST");
  assert.equal(seen.init.redirect, "error");
  assert.equal(new Headers(seen.init.headers).get("authorization"), null);
  assert.equal(new Headers(seen.init.headers).get("cherry-device-id"), "00000000-0000-4000-8000-000000000003");
  assert.deepEqual(JSON.parse(Buffer.from(seen.init.body).toString("utf8")), {
    session_id: "00000000-0000-4000-8000-000000000002",
    refresh_token: "old-refresh-token",
  });
  verifyDeviceSignature({
    id,
    headers: seen.init.headers,
    method: "POST",
    target: "/api/v1/product-sessions/refresh",
    body: seen.init.body,
  });
  assert.deepEqual(result, {
    access: "access-2",
    refresh: "refresh-2",
    expires: fixedNow + 3_600_000,
    sessionId: "00000000-0000-4000-8000-000000000002",
    sessionExpiresAt: Date.parse(tokenSet(2).session_expires_at),
  });
});

test("refresh retries replay and transient network errors with freshly signed requests", async () => {
  const id = identity();
  const auth = {
    refresh: "old-refresh-token",
    sessionId: "00000000-0000-4000-8000-000000000002",
    apiOrigin: ORIGIN,
    deviceId: "00000000-0000-4000-8000-000000000003",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  const requestIds = [];
  const sleeps = [];
  let call = 0;
  const result = await api.refreshProductSession(auth, {
    sleep: async (ms) => sleeps.push(ms),
    fetchImpl: async (url, init) => {
      call += 1;
      requestIds.push(new Headers(init.headers).get("cherry-request-id"));
      if (call === 1) throw new TypeError("socket reset");
      if (call === 2) return new Response("", { status: 409, headers: { "Cherry-Error-Code": "REQUEST_REPLAYED" } });
      return json({ token_set: tokenSet(3) });
    },
  });
  assert.equal(result.refresh, "refresh-3");
  assert.equal(call, 3);
  assert.equal(new Set(requestIds).size, 3);
  assert.deepEqual(sleeps, [350, 700]);
});

test("refresh retries an incomplete success response within the replay window", async () => {
  const id = identity();
  const auth = {
    refresh: "old-refresh-token",
    sessionId: "00000000-0000-4000-8000-000000000002",
    apiOrigin: ORIGIN,
    deviceId: "00000000-0000-4000-8000-000000000003",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  let call = 0;
  const sleeps = [];
  const result = await api.refreshProductSession(auth, {
    sleep: async (ms) => sleeps.push(ms),
    fetchImpl: async () => {
      call += 1;
      if (call === 1) return new Response('{"token_set":', { status: 200 });
      return json({ token_set: tokenSet(9) });
    },
  });
  assert.equal(result.refresh, "refresh-9");
  assert.equal(call, 2);
  assert.deepEqual(sleeps, [350]);
});

test("token set and expiry limits are validated", () => {
  assert.equal(api.validateTokenSet({ token_set: tokenSet(11) }).access_token, "access-11");
  assert.throws(
    () => api.validateTokenSet({ token_set: tokenSet(11, { expires_in: 31 * 24 * 3600 }) }),
    (error) => error.code === "REFRESH_INVALID"
  );
});

test("refresh reports rejected sessions without exposing response bodies or tokens", async () => {
  const id = identity();
  const auth = {
    refresh: "very-secret-refresh",
    sessionId: "session",
    apiOrigin: ORIGIN,
    deviceId: "device",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  await assert.rejects(
    () =>
      api.refreshProductSession(auth, {
        fetchImpl: async () =>
          new Response('{"detail":"secret body"}', {
            status: 401,
            headers: { "Cherry-Error-Code": "SESSION_EXPIRED" },
          }),
      }),
    (error) => {
      assert.equal(error.code, "SESSION_EXPIRED");
      assert.equal(error.status, 401);
      assert.equal(error.signIn, "expired");
      assert.doesNotMatch(error.message, /very-secret-refresh|secret body/);
      return true;
    }
  );
  await assert.rejects(
    () => api.refreshProductSession(auth, { fetchImpl: async () => json({ token_set: { token_type: "Bearer" } }) }),
    (error) => error.code === "REFRESH_INVALID"
  );
});

test("signed inference request uses raw model id, strips inbound credentials and signs exact body", async () => {
  const id = identity();
  const auth = {
    access: "short-lived-access",
    apiOrigin: ORIGIN,
    deviceId: "00000000-0000-4000-8000-000000000003",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  const body = '{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}';
  let seen;
  const result = await api.cloudRequest(auth, `${ORIGIN}/v1/chat/completions?beta=1`, {
    method: "POST",
    body,
    idempotencyKey: "fixed-idempotency",
    headers: {
      Authorization: "Bearer should-not-leak",
      "x-api-key": "should-not-leak",
      "api-key": "should-not-leak",
      "X-Auth-Token": "should-not-leak",
      "anthropic-api-key": "should-not-leak",
      "x-access-token": "should-not-leak",
      "x-goog-api-key": "should-not-leak",
      "openai-api-key": "should-not-leak",
      "X-Session-Token": "should-not-leak",
      "X-Refresh-Token": "should-not-leak",
      "True-Client-IP": "10.0.0.2",
      "Traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "X-Opencode-Session": "session-id",
      "X-HTTP-Method-Override": "GET",
      "X-Original-URL": "/admin",
      "Forwarded": "for=10.0.0.1",
      "X-Forwarded-Proto": "https",
      "X-Forwarded-For": "10.0.0.1",
      "X-Real-IP": "10.0.0.1",
      Cookie: "should-not-leak",
      "x-magpie-account": "private-pin",
      "X-Stainless-Client": "keep-me",
      "Content-Type": "application/json",
    },
    fetchImpl: async (url, init) => {
      seen = { url, init };
      return new Response('{"ok":true}', { status: 200 });
    },
  });
  assert.equal(await result.json().then((value) => value.ok), true);
  assert.equal(seen.url, `${ORIGIN}/v1/chat/completions?beta=1`);
  const h = new Headers(seen.init.headers);
  assert.equal(h.get("authorization"), "Bearer short-lived-access");
  assert.equal(h.get("x-api-key"), null);
  assert.equal(h.get("api-key"), null);
  assert.equal(h.get("x-auth-token"), null);
  assert.equal(h.get("anthropic-api-key"), null);
  assert.equal(h.get("x-forwarded-for"), null);
  assert.equal(h.get("x-real-ip"), null);
  assert.equal(h.get("x-access-token"), null);
  assert.equal(h.get("x-goog-api-key"), null);
  assert.equal(h.get("openai-api-key"), null);
  assert.equal(h.get("x-session-token"), null);
  assert.equal(h.get("x-refresh-token"), null);
  assert.equal(h.get("true-client-ip"), null);
  assert.equal(h.get("traceparent"), null);
  assert.equal(h.get("x-opencode-session"), null);
  assert.equal(h.get("x-http-method-override"), null);
  assert.equal(h.get("x-original-url"), null);
  assert.equal(h.get("forwarded"), null);
  assert.equal(h.get("x-forwarded-proto"), null);
  assert.equal(h.get("cookie"), null);
  assert.equal(h.get("x-magpie-account"), null);
  assert.equal(h.get("x-stainless-client"), "keep-me");
  assert.equal(h.get("idempotency-key"), "fixed-idempotency");
  assert.equal(h.get("cherry-device-id"), auth.deviceId);
  assert.equal(Buffer.from(seen.init.body).toString("utf8"), body);
  verifyDeviceSignature({
    id,
    headers: seen.init.headers,
    method: "POST",
    target: "/v1/chat/completions?beta=1",
    body: Buffer.from(body, "utf8"),
    idempotencyKey: "fixed-idempotency",
  });
  await assert.rejects(
    () => api.cloudRequest(auth, "https://cloud.cherryai.com.cn.evil.example/v1/chat/completions", { fetchImpl: async () => new Response("x") }),
    (error) => error.code === "ORIGIN_MISMATCH"
  );
  await assert.rejects(
    () => api.cloudRequest({ ...auth, apiOrigin: "https://evil.example" }, "/v1/chat/completions", { fetchImpl: async () => new Response("x") }),
    (error) => error.code === "INVALID_ORIGIN"
  );
  await assert.rejects(
    () => api.cloudRequest(auth, "https://user:pass@cloud.cherryai.com.cn/v1/chat/completions", { fetchImpl: async () => new Response("x") }),
    (error) => error.code === "INVALID_URL"
  );
});

test("catalog projection filters by entitlement and maps Chat plus Anthropic capabilities", () => {
  const models = api.buildModelsFromCatalog(SAMPLE_CATALOG, SAMPLE_ACCOUNT, { apiOrigin: ORIGIN });
  assert.deepEqual(Object.keys(models), [
    "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-1214",
    "glm-5.3-flash",
    "qwen3.8-flash",
    "deepseek-v4.1-flash-free",
    "claude-on-plus",
    "standalone-free",
  ]);
  assert.deepEqual(models["deepseek-v4.1-flash"].api, {
    id: "deepseek-v4.1-flash",
    npm: "@ai-sdk/openai-compatible",
    url: `${ORIGIN}/v1`,
  });
  assert.equal(models["deepseek-v4.1-flash"].name, "DeepSeek V4.1 Flash 1017");
  assert.equal(models["deepseek-v4.1-flash"].reasoning, true);
  assert.equal(models["deepseek-v4.1-flash"].tool_call, true);
  assert.deepEqual(models["deepseek-v4.1-flash"].modalities.input, ["text", "image"]);
  assert.deepEqual(models["deepseek-v4.1-flash"].limit, { context: 1_000_000, output: 393_216 });
  assert.deepEqual(Object.keys(models["deepseek-v4.1-flash"].variants), ["none", "low", "high", "max"]);
  assert.equal(models["deepseek-v4.1-flash-free"].api.id, "deepseek-v4.1-flash(free)");
  assert.equal(models["deepseek-v4.1-flash-free"].free, true);
  assert.equal(models["deepseek-v4.1-flash-free"].limit.output, 384_000);
  assert.equal(models["qwen3.8-flash"].reasoning, false);
  assert.equal(models["qwen3.8-flash"].variants, undefined);
  assert.deepEqual(models["qwen3.8-flash"].modalities.input, ["text"]);
  assert.equal(models["claude-on-plus"].api.npm, "@ai-sdk/anthropic");
  assert.equal(models["claude-on-plus"].api.id, "claude-on-plus");
  assert.equal(models["standalone-free"].free, true);
  assert.equal(models["not-entitled"], undefined);
});

test("usage projection shows plan, reset date and percentage from real quota fields", () => {
  const usage = api.usageFromAccount(SAMPLE_ACCOUNT, { displayName: "Tester" });
  assert.equal(usage.plan, "Cherry Plus");
  assert.equal(usage.user, "Tester");
  assert.equal(usage.until, "2027-06-01T00:00:00Z");
  assert.equal(usage.windows.length, 1);
  assert.equal(usage.windows[0].name, "Plus 月度共享额度");
  assert.equal(usage.windows[0].used, 25);
  assert.equal(usage.windows[0].display, "剩余 75% · 覆盖 4 个模型");
  assert.equal(usage.windows[0].span, 2_700_000);
  assert.equal(usage.windows[0].resetsAt, "2027-06-01T00:00:00Z");
  assert.equal(api.friendlyNameFromAccount(SAMPLE_ACCOUNT, "fallback"), "Tester");
  assert.equal(api.friendlyNameFromAccount(null, "masked-user"), "masked-user");
});

test("plugin imports credentials, rotates/mirrors, lists models and signs inference without Cherry Studio", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-plugin-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, `${JSON.stringify(credentialDocument(id), null, 2)}\n`);
  let refreshCounter = 0;
  const calls = [];
  const fakeFetch = async (url, init) => {
    const target = new URL(String(url));
    const h = new Headers(init.headers);
    calls.push({ path: target.pathname, method: init.method, headers: h, body: init.body });
    if (target.pathname === "/api/v1/product-sessions/refresh") {
      refreshCounter += 1;
      const sent = JSON.parse(Buffer.from(init.body).toString("utf8"));
      assert.equal(h.get("authorization"), null);
      verifyDeviceSignature({
        id,
        headers: h,
        method: "POST",
        target: target.pathname,
        body: Buffer.from(init.body),
      });
      assert.equal(sent.refresh_token, refreshCounter === 1 ? "old-refresh-token" : "refresh-2");
      return json({ token_set: tokenSet(refreshCounter + 1) });
    }
    if (target.pathname === "/api/v1/account") {
      assert.equal(h.get("authorization"), `Bearer access-${refreshCounter + 1}`);
      verifyDeviceSignature({ id, headers: h, method: "GET", target: target.pathname, body: Buffer.alloc(0) });
      return json(SAMPLE_ACCOUNT);
    }
    if (target.pathname === "/v1/models") {
      assert.equal(h.get("authorization"), `Bearer access-${refreshCounter + 1}`);
      verifyDeviceSignature({
        id,
        headers: h,
        method: "GET",
        target: `${target.pathname}${target.search}`,
        body: Buffer.alloc(0),
      });
      return json({ data: SAMPLE_CATALOG });
    }
    if (target.pathname === "/v1/chat/completions") {
      assert.equal(h.get("authorization"), `Bearer access-${refreshCounter + 1}`);
      assert.equal(h.get("x-api-key"), null);
      assert.equal(h.get("x-magpie-account"), null);
      const body = Buffer.from(init.body);
      verifyDeviceSignature({
        id,
        headers: h,
        method: "POST",
        target: target.pathname,
        body,
        idempotencyKey: h.get("idempotency-key"),
      });
      assert.equal(JSON.parse(body.toString("utf8")).model, "deepseek-v4.1-flash");
      return new Response(
        'data: {"choices":[{"delta":{"content":"PONG"}}]}\n\ndata: [DONE]\n\n',
        { status: 200, headers: { "content-type": "text/event-stream" } }
      );
    }
    throw new Error(`unexpected URL ${target.href}`);
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl: fakeFetch,
    getMachineCode: async () => id.machineCode,
    credentialPath,
    resolveClientSigner: noClientSigner,
    env: { [api.IMPORT_OPT_IN_ENV]: "1" },
    now: () => 1_800_000_000_000,
  });
  const hooks = await factory({}, {});
  const cfg = {};
  await hooks.config(cfg);
  assert.equal(cfg.provider["cherry-plus"].api, `${ORIGIN}/v1`);
  assert.equal(Object.keys(cfg.provider["cherry-plus"].models).length, 5);
  assert.equal(hooks.auth.provider, "cherry-plus");
  assert.equal(hooks.auth.refreshLead, 120_000);

  const authorization = await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(authorization.method, "auto");
  assert.match(authorization.instructions, /Tester/);
  const signedIn = await authorization.callback();
  assert.equal(signedIn.type, "success");
  assert.equal(signedIn.refresh, "refresh-2");
  assert.equal(signedIn.access, "access-2");
  assert.equal(signedIn.accountId, "Tester");
  assert.equal(signedIn.displayName, "Tester");
  assert.equal(signedIn.credentialPath, credentialPath);
  assert.equal(signedIn.machineCode, id.machineCode);
  assert.equal(signedIn.vendorAccountId, "00000000-0000-4000-8000-000000000001");
  // The imported rotating token was mirrored to disk before Magpie saved it.
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "refresh-2");

  // Magpie's save() strips the callback's `type:"success"` and stores oauth.
  const auth = { ...signedIn, type: "oauth" };
  // Simulate Magpie's renewal hook: rotates again and mirrors to disk.
  const renewed = await hooks.auth.refresh(auth);
  assert.deepEqual(renewed, {
    access: "access-3",
    refresh: "refresh-3",
    expires: 1_800_003_600_000,
    sessionId: tokenSet(3).session_id,
    sessionExpiresAt: Date.parse(tokenSet(3).session_expires_at),
  });
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "refresh-3");
  const currentAuth = { ...auth, ...renewed };

  const loader = await hooks.auth.loader(async () => currentAuth);
  assert.equal(loader.baseURL, `${ORIGIN}/v1`);
  const response = await loader.fetch(`${ORIGIN}/v1/chat/completions`, {
    method: "POST",
    headers: {
      Authorization: "Bearer stale-or-inbound",
      "x-api-key": "must-be-removed",
      "x-magpie-account": "private-pin",
      "content-type": "application/json",
    },
    body: JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "ping" }], stream: true }),
  });
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /text\/event-stream/);
  assert.match(await response.text(), /PONG[\s\S]*\[DONE\]/);
  await assert.rejects(
    () => loader.fetch(`${ORIGIN}/api/v1/account`, { method: "POST" }),
    (error) => error.code === "ORIGIN_MISMATCH"
  );

  const provider = { models: cfg.provider["cherry-plus"].models };
  const listed = await hooks.provider.models(provider, { auth: currentAuth });
  assert.deepEqual(Object.keys(listed), [
    "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-1214",
    "glm-5.3-flash",
    "qwen3.8-flash",
    "deepseek-v4.1-flash-free",
    "claude-on-plus",
    "standalone-free",
  ]);
  assert.equal(listed["deepseek-v4.1-flash"].api.id, "deepseek-v4.1-flash");
  assert.equal(listed["deepseek-v4.1-flash"].name, "DeepSeek V4.1 Flash 1017");
  assert.equal(await hooks.provider.models(provider, {}), provider.models);
  assert.deepEqual(await hooks.auth.loader(async () => ({ type: "api", key: "old-local-bridge" })), {});

  const usage = await hooks.auth.usage(async () => currentAuth);
  assert.equal(usage.plan, "Cherry Plus");
  assert.equal(usage.user, "Tester");
  assert.equal(usage.windows[0].used, 25);
  assert.ok(calls.filter((call) => call.path === "/api/v1/product-sessions/refresh").length >= 2);
});

test("import failure is actionable and does not claim the local gateway is required", async () => {
  const factory = api.createCherryPlusPlugin({
    credentialPath: path.join(os.tmpdir(), "definitely-missing-cherry-account.json"),
    getMachineCode: async () => identity().machineCode,
    resolveClientSigner: noClientSigner,
    env: { [api.IMPORT_OPT_IN_ENV]: "1" },
    fetchImpl: async () => {
      throw new Error("must not be called without credentials");
    },
  });
  const hooks = await factory({}, {});
  const result = await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(result.type, "failed");
  assert.ok(result.error.length <= 500);
  assert.match(result.error, /Cherry Studio/);
  assert.match(result.error, /CHERRY_STUDIO_CREDENTIAL_FILE/);
  assert.doesNotMatch(result.error, /23333/);
});

test("browser authorize only falls back to import when the client signer is unavailable", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-fallback-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, `${JSON.stringify(credentialDocument(id), null, 2)}\n`);
  let fetches = 0;
  for (const error of [
    new TypeError("unexpected signer bug"),
    new api.CloudError("bad secret", { code: "CLIENT_SIGNER_INVALID" }),
  ]) {
    const factory = api.createCherryPlusPlugin({
      credentialPath,
      fetchImpl: async () => {
        fetches += 1;
        throw new Error("must not fetch");
      },
      getMachineCode: async () => id.machineCode,
      resolveClientSigner: () => {
        throw error;
      },
    });
    const hooks = await factory({}, {});
    const result = await hooks.auth.methods[0].authorize(undefined, {});
    assert.equal(result.type, "failed");
    assert.doesNotMatch(result.error, /已导入/);
  }
  assert.equal(fetches, 0);
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "old-refresh-token");
});

test("account and catalog URLs stay on the bound origin and requests carry signatures", async () => {
  const id = identity();
  const auth = {
    access: "access",
    apiOrigin: ORIGIN,
    deviceId: "device-id",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  const paths = [];
  const fetchImpl = async (url, init) => {
    const target = new URL(String(url));
    paths.push(`${target.origin}${target.pathname}${target.search}`);
    const h = new Headers(init.headers);
    verifyDeviceSignature({
      id,
      headers: h,
      method: init.method,
      target: `${target.pathname}${target.search}`,
      body: init.body ? Buffer.from(init.body) : Buffer.alloc(0),
    });
    assert.equal(h.get("authorization"), "Bearer access");
    if (target.pathname === "/api/v1/account") return json(SAMPLE_ACCOUNT);
    if (target.pathname === "/v1/models") return json({ data: SAMPLE_CATALOG });
    throw new Error("unexpected path");
  };
  assert.equal((await api.fetchAccountSnapshot(auth, { fetchImpl })).account.display_name, "Tester");
  const catalog = await api.fetchModelCatalog(auth, { fetchImpl });
  assert.equal(catalog.length, SAMPLE_CATALOG.length);
  assert.deepEqual(paths, [
    `${ORIGIN}/api/v1/account`,
    `${ORIGIN}/v1/models?limit=1000&catalog=full`,
  ]);
});

test("fallback and model key mapping remain stable for the observed Plus catalog", () => {
  const fallback = api.buildFallbackModels(ORIGIN);
  assert.deepEqual(Object.keys(fallback), [
    "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-1214",
    "glm-5.3-flash",
    "qwen3.8-flash",
    "deepseek-v4.1-flash-free",
  ]);
  assert.equal(fallback["deepseek-v4.1-flash-free"].api.id, "deepseek-v4.1-flash(free)");
  assert.equal(api.modelKeyFromRawId("deepseek-v4.1-flash(free)"), "deepseek-v4.1-flash-free");
  assert.equal(api.modelKeyFromRawId("cherryai-subscription:glm-5.3-flash"), "glm-5.3-flash");
});

test("official client signer is read from synthetic source or environment without hardcoding a vendor secret", () => {
  const fake = "0123456789abcdef".repeat(4);
  assert.equal(api.extractClientSecretFromSource(`new require_streamManager.SignatureClient("cherry-studio", "${fake}")`), fake);
  assert.equal(api.extractClientSecretFromSource("SignatureClient without a secret"), null);
  assert.equal(api.createClientSecret !== undefined, false);
  const resolved = api.resolveClientSigner({
    platform: "linux",
    env: { [api.CLIENT_SECRET_ENV]: fake },
    home: "/nonexistent-home-for-signer-test",
  });
  assert.equal(resolved.source, "environment");
  assert.equal(resolved.secret, fake);
  assert.throws(
    () => api.resolveClientSigner({ platform: "linux", env: { [api.CLIENT_SECRET_ENV]: "not-hex" }, home: "/tmp" }),
    (error) => error.code === "CLIENT_SIGNER_INVALID"
  );
});

test("pre-login client HMAC binds method, path, query, client id, timestamp and exact body", () => {
  const fake = "ab".repeat(32);
  const body = '{"state":"abc","code_challenge":"def"}';
  const headers = api.createClientHmacHeaders({
    clientSecret: fake,
    method: "POST",
    pathname: "/api/v1/desktop/authorizations",
    query: "",
    body,
    timestamp: "1700000000",
  });
  const canonical = ["POST", "/api/v1/desktop/authorizations", "", "cherry-studio", "1700000000", body].join("\n");
  const expected = createHmac("sha256", Buffer.from(fake, "utf8")).update(canonical, "utf8").digest("hex");
  assert.equal(headers["X-Client-ID"], "cherry-studio");
  assert.equal(headers["X-Timestamp"], "1700000000");
  assert.equal(headers["X-Signature"], expected);
  const altered = api.createClientHmacHeaders({ clientSecret: fake, pathname: "/api/v1/desktop/authorizations", body: `${body} `, timestamp: "1700000000" });
  assert.notEqual(altered["X-Signature"], expected);
});

test("browser authorization owns a fresh device key, PKCE handoff, loopback callback and exchange", async () => {
  const fake = "ab".repeat(32);
  const machineCode = identity().machineCode;
  const authorizationId = "00000000-0000-4000-8000-0000000000aa";
  let createdBody;
  let exchangeBody;
  let calls = 0;
  const fetchImpl = async (url, init) => {
    calls += 1;
    const target = new URL(String(url));
    const h = new Headers(init.headers);
    assert.equal(target.origin, ORIGIN);
    assert.equal(init.method, "POST");
    const body = Buffer.from(init.body).toString("utf8");
    const canonical = ["POST", target.pathname, "", "cherry-studio", h.get("x-timestamp"), body].join("\n");
    const expected = createHmac("sha256", Buffer.from(fake, "utf8")).update(canonical, "utf8").digest("hex");
    assert.equal(h.get("x-client-id"), "cherry-studio");
    assert.equal(h.get("x-signature"), expected);
    if (target.pathname === "/api/v1/desktop/authorizations") {
      createdBody = JSON.parse(body);
      assert.equal(createdBody.code_challenge_method, "S256");
      assert.equal(createdBody.device_public_key.length, 43);
      assert.equal(createdBody.machine_code, machineCode);
      assert.equal(createdBody.platform, "windows");
      assert.equal(createdBody.client_version, "2.2.8");
      assert.ok(Number.isInteger(createdBody.callback_port) && createdBody.callback_port > 1024);
      return json(
        {
          authorization_id: authorizationId,
          authorization_url: `https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=${authorizationId}&state=${createdBody.state}`,
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    }
    if (target.pathname === `/api/v1/desktop/authorizations/${authorizationId}/exchange`) {
      exchangeBody = JSON.parse(body);
      assert.equal(exchangeBody.state, createdBody.state);
      assert.equal(exchangeBody.handoff_code, "one-time-handoff");
      const derivedChallenge = createHash("sha256").update(exchangeBody.code_verifier, "ascii").digest("base64url");
      assert.equal(derivedChallenge, createdBody.code_challenge);
      return json({
        token_set: tokenSet(5),
        account: {
          account: { id: "00000000-0000-4000-8000-000000000001", display_name: "Browser Tester" },
          device: { id: "00000000-0000-4000-8000-000000000099" },
        },
      });
    }
    throw new Error(`unexpected browser-login URL ${target.pathname}`);
  };
  const started = await api.startBrowserAuthorization({
    apiOrigin: ORIGIN,
    clientSecret: fake,
    machineCode,
    platform: "win32",
    fetchImpl,
  });
  assert.equal(started.authorizationId, authorizationId);
  assert.equal(started.device.privateKey.length > 40, true);
  assert.equal(started.device.publicKey.length, 43);
  assert.match(started.url, /^https:\/\/accounts\.cherryai\.com\.cn\/desktop\/authorize\?/);

  const completion = started.complete();
  await assert.rejects(() => started.complete(), (error) => error.code === "AUTHORIZATION_COMPLETED");
  const callback = new URL(`http://127.0.0.1:${createdBody.callback_port}/cloud-auth/callback`);
  callback.searchParams.set("authorization_id", authorizationId);
  callback.searchParams.set("state", createdBody.state);
  callback.searchParams.set("handoff_code", "one-time-handoff");
  const callbackResponse = await fetch(callback);
  assert.equal(callbackResponse.status, 200);
  assert.match(await callbackResponse.text(), /Cherry Plus 登录完成/);
  const result = await completion;
  assert.equal(calls, 2);
  assert.equal(exchangeBody.code_verifier.length >= 42, true);
  assert.deepEqual(result.updates, {
    access: "access-5",
    refresh: "refresh-5",
    expires: result.updates.expires,
    sessionId: tokenSet(5).session_id,
    sessionExpiresAt: Date.parse(tokenSet(5).session_expires_at),
  });
  assert.ok(result.updates.expires > Date.now());
  assert.equal(result.deviceId, "00000000-0000-4000-8000-000000000099");
  assert.equal(result.accountSnapshot.account.display_name, "Browser Tester");
  assert.equal(result.device.publicKey, started.device.publicKey);
  await assert.rejects(() => started.complete(), (error) => error.code === "AUTHORIZATION_COMPLETED");
});

test("browser callback ignores a mismatched state and still accepts the real callback", async () => {
  const fake = "cd".repeat(32);
  const authorizationId = "00000000-0000-4000-8000-0000000000bb";
  let createdBody;
  let calls = 0;
  const fetchImpl = async (url, init) => {
    calls += 1;
    const target = new URL(String(url));
    const body = Buffer.from(init.body).toString("utf8");
    if (target.pathname === "/api/v1/desktop/authorizations") {
      createdBody = JSON.parse(body);
      return json(
        {
          authorization_id: authorizationId,
          authorization_url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=x",
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    }
    if (target.pathname === `/api/v1/desktop/authorizations/${authorizationId}/exchange`) {
      const exchangeBody = JSON.parse(body);
      assert.equal(exchangeBody.state, createdBody.state);
      assert.equal(exchangeBody.handoff_code, "one-time-handoff");
      return json({
        token_set: tokenSet(5),
        account: { device: { id: "00000000-0000-4000-8000-000000000099" } },
      });
    }
    throw new Error(`unexpected browser-login URL ${target.pathname}`);
  };
  const started = await api.startBrowserAuthorization({
    apiOrigin: ORIGIN,
    clientSecret: fake,
    machineCode: identity().machineCode,
    platform: "win32",
    fetchImpl,
  });
  const completion = started.complete();
  const badCallback = new URL(`http://127.0.0.1:${createdBody.callback_port}/cloud-auth/callback`);
  badCallback.searchParams.set("authorization_id", authorizationId);
  badCallback.searchParams.set("state", "wrong-state");
  badCallback.searchParams.set("handoff_code", "attacker-code");
  const badResponse = await fetch(badCallback);
  assert.equal(badResponse.status, 400);
  await badResponse.text();

  const callback = new URL(`http://127.0.0.1:${createdBody.callback_port}/cloud-auth/callback`);
  callback.searchParams.set("authorization_id", authorizationId);
  callback.searchParams.set("state", createdBody.state);
  callback.searchParams.set("handoff_code", "one-time-handoff");
  const callbackResponse = await fetch(callback);
  assert.equal(callbackResponse.status, 200);
  await callbackResponse.text();

  const result = await completion;
  assert.equal(result.updates.access, "access-5");
  assert.equal(result.deviceId, "00000000-0000-4000-8000-000000000099");
  assert.equal(calls, 2);
});

test("plugin browser authorize returns the host URL and saves its own session with the chosen label", async () => {
  const id = identity();
  const fake = "ef".repeat(32);
  let received;
  const updates = {
    access: "browser-access",
    refresh: "browser-refresh",
    expires: 1_800_000_600_000,
    sessionId: "00000000-0000-4000-8000-0000000000cc",
    sessionExpiresAt: Date.parse("2028-01-01T00:00:00.000Z"),
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async () => {
      throw new Error("authorize should only use the injected browser starter");
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: () => ({ secret: fake, source: "synthetic-test" }),
    env: { CHERRY_PLUS_ACCOUNT_NAME: "Browser Alias" },
    startBrowserAuthorization: async (args) => {
      received = args;
      return {
        url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=test",
        async complete(signal) {
          assert.ok(signal === undefined || typeof signal.aborted === "boolean");
          return {
            updates,
            deviceId: "00000000-0000-4000-8000-000000000099",
            accountSnapshot: SAMPLE_ACCOUNT,
            apiOrigin: ORIGIN,
            device: { privateKey: id.privateKey, publicKey: id.publicKey },
          };
        },
        cancel() {},
      };
    },
  });
  const hooks = await factory({}, {});
  const method = hooks.auth.methods[0];
  assert.equal(method.type, "oauth");
  assert.match(method.label, /浏览器登录/);
  const authorization = await method.authorize(undefined, {});
  assert.equal(authorization.method, "auto");
  assert.match(authorization.url, /^https:\/\/accounts\.cherryai\.com\.cn\//);
  assert.equal(received.clientSecret, fake);
  assert.equal(received.machineCode, id.machineCode);
  assert.equal(received.platform, process.platform);
  const saved = await authorization.callback(undefined, {});
  assert.equal(saved.type, "success");
  assert.equal(saved.refresh, "browser-refresh");
  assert.equal(saved.access, "browser-access");
  assert.equal(saved.accountId, "Browser Alias");
  assert.equal(saved.displayName, "Browser Alias");
  assert.equal(saved.vendorAccountId, SAMPLE_ACCOUNT.account.id);
  assert.equal(saved.devicePrivateKey, id.privateKey);
  assert.equal(saved.credentialPath, undefined);
  assert.equal(saved.machineCode, id.machineCode);
  assert.equal(saved.expires, updates.expires);
});

test("platformName maps desktop OS identifiers expected by Cherry Cloud", () => {
  assert.equal(api.platformName("win32"), "windows");
  assert.equal(api.platformName("darwin"), "darwin");
  assert.equal(api.platformName("linux"), "linux");
  assert.throws(() => api.platformName("freebsd"), (error) => error.code === "PLATFORM_UNSUPPORTED");
});

function oauthRecord(id, access, refresh) {
  return {
    type: "oauth",
    access,
    refresh,
    apiOrigin: ORIGIN,
    deviceId: "00000000-0000-4000-8000-000000000003",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
    sessionId: "00000000-0000-4000-8000-000000000002",
    accountId: "Tester",
  };
}

test("loader replays an in-flight request once with the refreshed auth after a 401", async () => {
  const id = identity();
  let stored = oauthRecord(id, "access-1", "refresh-1");
  const renewed = oauthRecord(id, "access-2", "refresh-2");
  const sent = [];
  const fetchImpl = async (url, init) => {
    const target = new URL(String(url));
    const h = new Headers(init.headers);
    const body = Buffer.from(init.body);
    sent.push({ auth: h.get("authorization"), body, key: h.get("idempotency-key") });
    verifyDeviceSignature({
      id,
      headers: h,
      method: init.method,
      target: target.pathname,
      body,
      idempotencyKey: h.get("idempotency-key"),
    });
    if (sent.length === 1) {
      // The host rotated tokens while this request was in flight.
      stored = renewed;
      return json(
        { error: { message: "Cherry Plus: Authentication is required." } },
        { status: 401, headers: { "Cherry-Error-Code": "AUTH_REQUIRED" } }
      );
    }
    return new Response('data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n', {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl,
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => stored);
  const body = JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "ping" }], stream: true });
  const response = await loader.fetch(`${ORIGIN}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", Authorization: "Bearer inbound" },
    body,
  });
  assert.equal(response.status, 200);
  assert.equal(sent.length, 2);
  assert.equal(sent[0].auth, "Bearer access-1");
  assert.equal(sent[1].auth, "Bearer access-2");
  assert.deepEqual(sent[1].body, sent[0].body);
  assert.equal(sent[1].key, sent[0].key);
  assert.match(await response.text(), /ok/);
});

test("loader uses the host's latest auth snapshot for each new request", async () => {
  const id = identity();
  let stored = oauthRecord(id, "access-1", "refresh-1");
  const fetchImpl = async (url, init) => {
    const h = new Headers(init.headers);
    assert.equal(h.get("authorization"), "Bearer access-2");
    return json({ ok: true });
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl,
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => stored);
  stored = oauthRecord(id, "access-2", "refresh-2");
  const response = await loader.fetch(`${ORIGIN}/v1/chat/completions`, { method: "POST", body: "{}" });
  assert.equal(response.status, 200);
});

test("loader does not loop on 401 when the host has no newer auth snapshot", async () => {
  const id = identity();
  const auth = oauthRecord(id, "access-only", "refresh-only");
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return json(
      { error: { message: "Cherry Plus: Authentication is required." } },
      { status: 401, headers: { "Cherry-Error-Code": "AUTH_REQUIRED" } }
    );
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl,
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => auth);
  const response = await loader.fetch(`${ORIGIN}/v1/chat/completions`, { method: "POST", body: "{}" });
  assert.equal(response.status, 401);
  assert.equal(calls, 1);
  assert.match(await response.text(), /Authentication is required/);
});

test("loader returns the second 401 instead of retrying indefinitely", async () => {
  const id = identity();
  let stored = oauthRecord(id, "access-1", "refresh-1");
  const renewed = oauthRecord(id, "access-2", "refresh-2");
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    stored = renewed;
    return json({ error: { message: "Cherry Plus: Authentication is required." } }, { status: 401 });
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl,
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => stored);
  // First attempt starts with the older snapshot, the replay uses the new one, then stops.
  const first = await loader.fetch(`${ORIGIN}/v1/chat/completions`, { method: "POST", body: "{}" });
  assert.equal(first.status, 401);
  assert.equal(calls, 2);
  // Subsequent request starts with the new snapshot and fails once, no loop.
  calls = 0;
  const second = await loader.fetch(`${ORIGIN}/v1/chat/completions`, { method: "POST", body: "{}" });
  assert.equal(second.status, 401);
  assert.equal(calls, 1);
});

test("refresh reports exhausted replay without marking the session expired", async () => {
  const id = identity();
  const auth = {
    refresh: "old-refresh-token",
    sessionId: "00000000-0000-4000-8000-000000000002",
    apiOrigin: ORIGIN,
    deviceId: "00000000-0000-4000-8000-000000000003",
    devicePrivateKey: id.privateKey,
    machineCode: id.machineCode,
  };
  let calls = 0;
  await assert.rejects(
    () =>
      api.refreshProductSession(auth, {
        attempts: 3,
        sleep: async () => {},
        fetchImpl: async () => {
          calls += 1;
          return new Response("", { status: 409, headers: { "Cherry-Error-Code": "REQUEST_REPLAYED" } });
        },
      }),
    (error) => {
      assert.equal(error.code, "REQUEST_REPLAYED");
      assert.equal(error.signIn, undefined);
      return true;
    }
  );
  assert.equal(calls, 3);
});

test("browser authorization rejects untrusted authorization URLs", async () => {
  const fake = "ab".repeat(32);
  for (const authorizationUrl of [
    "https://evil.cherryai.com.cn/desktop/authorize?x=1",
    "https://accounts.cherryai.com.cn/other/path",
    "https://accounts.cherryai.com.evil.example/desktop/authorize",
    "http://accounts.cherryai.com.cn/desktop/authorize",
  ]) {
    const fetchImpl = async () =>
      json(
        {
          authorization_id: "00000000-0000-4000-8000-0000000000dd",
          authorization_url: authorizationUrl,
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    await assert.rejects(
      () =>
        api.startBrowserAuthorization({
          apiOrigin: ORIGIN,
          clientSecret: fake,
          machineCode: identity().machineCode,
          platform: "win32",
          fetchImpl,
        }),
      (error) => error.code === "AUTHORIZATION_INVALID"
    );
  }
});

test("ASAR reader bounds-checks header and entry sizes", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-asar-"));
  const payload = Buffer.from("console.log('ok')", "utf8");
  const header = Buffer.from(JSON.stringify({ files: { "main.js": { size: payload.length, offset: "0" } } }), "utf8");
  const prefix = Buffer.alloc(16);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(8 + header.length, 4);
  prefix.writeUInt32LE(header.length, 12);
  const good = path.join(dir, "good.asar");
  writeFileSync(good, Buffer.concat([prefix, header, payload]));
  assert.equal(api.readAsarEntry(good, "main.js").toString("utf8"), payload.toString("utf8"));

  const hugeJson = path.join(dir, "huge-json.asar");
  const badPrefix = Buffer.alloc(16);
  badPrefix.writeUInt32LE(4, 0);
  badPrefix.writeUInt32LE(8, 4);
  badPrefix.writeUInt32LE(0xffffffff, 12);
  writeFileSync(hugeJson, Buffer.concat([badPrefix, Buffer.alloc(16)]));
  assert.throws(() => api.readAsarEntry(hugeJson, "main.js"), (error) => error.code === "CLIENT_SIGNER_UNAVAILABLE");

  const hugeHeader = Buffer.from(JSON.stringify({ files: { "main.js": { size: 1e12, offset: "0" } } }), "utf8");
  const hp = Buffer.alloc(16);
  hp.writeUInt32LE(4, 0);
  hp.writeUInt32LE(8 + hugeHeader.length, 4);
  hp.writeUInt32LE(hugeHeader.length, 12);
  const hugeEntry = path.join(dir, "huge-entry.asar");
  writeFileSync(hugeEntry, Buffer.concat([hp, hugeHeader]));
  assert.throws(() => api.readAsarEntry(hugeEntry, "main.js"), (error) => error.code === "CLIENT_SIGNER_UNAVAILABLE");

  const overlapPrefix = Buffer.alloc(16);
  overlapPrefix.writeUInt32LE(4, 0);
  overlapPrefix.writeUInt32LE(8, 4);
  overlapPrefix.writeUInt32LE(header.length, 12);
  const overlap = path.join(dir, "overlap.asar");
  writeFileSync(overlap, Buffer.concat([overlapPrefix, header, payload]));
  assert.throws(() => api.readAsarEntry(overlap, "main.js"), (error) => error.code === "CLIENT_SIGNER_UNAVAILABLE");
});

test("ASAR buffer reader extracts the client signer from in-memory archive bytes", () => {
  const fake = "0123456789abcdef".repeat(4);
  const pkg = Buffer.from(JSON.stringify({ main: "out/main/main.js" }), "utf8");
  const main = Buffer.from(`new SignatureClient("cherry-studio", "${fake}")`, "utf8");
  const header = Buffer.from(
    JSON.stringify({
      files: {
        "package.json": { size: pkg.length, offset: "0" },
        out: { files: { main: { files: { "main.js": { size: main.length, offset: String(pkg.length) } } } } },
      },
    }),
    "utf8"
  );
  const prefix = Buffer.alloc(16);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(8 + header.length, 4);
  prefix.writeUInt32LE(header.length, 12);
  const archive = Buffer.concat([prefix, header, pkg, main]);
  assert.equal(api.extractClientSecretFromAsarBuffer(archive), fake);
});

test("loader accepts a Request object with its method, headers and body", async () => {
  const id = identity();
  const auth = oauthRecord(id, "access-1", "refresh-1");
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return json({ ok: true });
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl,
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => auth);
  const request = new Request(`${ORIGIN}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", Authorization: "Bearer inbound", "x-magpie-account": "private" },
    body: '{"model":"deepseek-v4.1-flash"}',
  });
  const response = await loader.fetch(request);
  assert.equal(response.status, 200);
  const h = new Headers(seen.init.headers);
  assert.equal(h.get("authorization"), "Bearer access-1");
  assert.equal(h.get("x-magpie-account"), null);
  assert.equal(h.get("content-type"), "application/json");
  assert.equal(Buffer.from(seen.init.body).toString("utf8"), '{"model":"deepseek-v4.1-flash"}');
  verifyDeviceSignature({
    id,
    headers: seen.init.headers,
    method: "POST",
    target: "/v1/chat/completions",
    body: Buffer.from(seen.init.body),
    idempotencyKey: h.get("idempotency-key"),
  });
  await assert.rejects(
    () =>
      loader.fetch("https://user:pass@cloud.cherryai.com.cn/v1/chat/completions", {
        method: "POST",
        body: "{}",
      }),
    (error) => error.code === "REQUEST_INVALID"
  );
});

test("plugin accepts the global API origin from the environment", async () => {
  const id = identity();
  let received;
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async () => {
      throw new Error("authorize should only use the injected browser starter");
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: () => ({ secret: "ab".repeat(32), source: "synthetic-test" }),
    startBrowserAuthorization: async (args) => {
      received = args;
      return {
        url: "https://accounts.cherryai.com/desktop/authorize?authorization_id=test",
        async complete() {
          throw new Error("not used");
        },
        cancel() {},
      };
    },
    env: { [api.API_ORIGIN_ENV]: "https://cloud.cherryai.com" },
  });
  const hooks = await factory({}, {});
  const cfg = {};
  await hooks.config(cfg);
  assert.equal(cfg.provider["cherry-plus"].api, "https://cloud.cherryai.com/v1");
  await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(received.apiOrigin, "https://cloud.cherryai.com");
  const blankFactory = api.createCherryPlusPlugin({
    fetchImpl: async () => {
      throw new Error("no fetch");
    },
    getMachineCode: async () => id.machineCode,
    env: { [api.API_ORIGIN_ENV]: "   " },
  });
  const blankHooks = await blankFactory({}, {});
  const blankCfg = {};
  await blankHooks.config(blankCfg);
  assert.equal(blankCfg.provider["cherry-plus"].api, `${ORIGIN}/v1`);
  assert.throws(
    () => api.createCherryPlusPlugin({ env: { [api.API_ORIGIN_ENV]: "https://evil.example" } }),
    (error) => error.code === "INVALID_ORIGIN"
  );
});

test("browser signer fallback requires an explicit credential path or CHERRY_PLUS_ALLOW_IMPORT opt-in", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-optin-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
  let fetches = 0;
  const factory = api.createCherryPlusPlugin({
    credentialPath,
    fetchImpl: async () => {
      fetches += 1;
      return json({});
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const result = await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(result.type, "failed");
  assert.match(result.error, /CHERRY_PLUS_ALLOW_IMPORT=1/);
  assert.match(result.error, /CHERRY_STUDIO_CREDENTIAL_FILE/);
  assert.doesNotMatch(result.error, /已导入/);
  assert.equal(fetches, 0);
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "old-refresh-token");
});

test("explicit CHERRY_STUDIO_CREDENTIAL_FILE enables import fallback without CHERRY_PLUS_ALLOW_IMPORT", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-explicit-import-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async (url) => {
      const target = new URL(String(url));
      if (target.pathname === "/api/v1/product-sessions/refresh") return json({ token_set: tokenSet(8) });
      if (target.pathname === "/api/v1/account") return json(SAMPLE_ACCOUNT);
      throw new Error(`unexpected URL ${target.pathname}`);
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
    env: { [api.CREDENTIAL_ENV]: credentialPath },
    now: () => 1_800_000_000_000,
  });
  const hooks = await factory({}, {});
  const authorization = await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(authorization.type, undefined);
  assert.match(authorization.instructions, /已导入/);
  assert.doesNotMatch(authorization.instructions, /回写 cherry-account\.json 失败/);
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "refresh-8");
});

test("CHERRY_PLUS_ALLOW_IMPORT gates default-path discovery", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-default-import-"));
  mkdirSync(path.join(dir, "Credentials"), { recursive: true });
  const credentialPath = path.join(dir, "Credentials", "cherry-account.json");
  const id = identity();
  const fetchImpl = async (url) => {
    const target = new URL(String(url));
    if (target.pathname === "/api/v1/product-sessions/refresh") return json({ token_set: tokenSet(10) });
    if (target.pathname === "/api/v1/account") return json(SAMPLE_ACCOUNT);
    throw new Error(`unexpected URL ${target.pathname}`);
  };
  for (const [value, shouldImport] of [
    ["1", true],
    ["true", true],
    ["yes", true],
    ["0", false],
    ["false", false],
  ]) {
    writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
    let fetches = 0;
    const factory = api.createCherryPlusPlugin({
      fetchImpl: async (url, init) => {
        fetches += 1;
        return fetchImpl(url, init);
      },
      getMachineCode: async () => id.machineCode,
      resolveClientSigner: noClientSigner,
      env: { [api.USER_DATA_ENV]: dir, [api.IMPORT_OPT_IN_ENV]: value },
      now: () => 1_800_000_000_000,
    });
    const hooks = await factory({}, {});
    const authorization = await hooks.auth.methods[0].authorize(undefined, {});
    if (shouldImport) {
      assert.match(authorization.instructions, /已导入/, `value ${value}`);
      assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "refresh-10");
    } else {
      assert.equal(authorization.type, "failed", `value ${value}`);
      assert.equal(fetches, 0, `value ${value}`);
    }
  }
});

test("upstream error codes are sanitized before surfacing", () => {
  assert.equal(api.sanitizeErrorCode("SESSION_EXPIRED"), "SESSION_EXPIRED");
  assert.equal(api.sanitizeErrorCode("  REQUEST_REPLAYED  "), "REQUEST_REPLAYED");
  assert.equal(api.sanitizeErrorCode("bad code <script>"), "UPSTREAM_ERROR");
  assert.equal(api.sanitizeErrorCode(""), undefined);
  assert.equal(api.sanitizeErrorCode("   "), undefined);
  assert.equal(api.sanitizeErrorCode(null), undefined);
  assert.equal(api.sanitizeErrorCode(42), undefined);
});

test("browser authorization normalizes untrusted upstream error codes", async () => {
  const fake = "ab".repeat(32);
  await assert.rejects(
    () =>
      api.startBrowserAuthorization({
        apiOrigin: ORIGIN,
        clientSecret: fake,
        machineCode: identity().machineCode,
        platform: "win32",
        fetchImpl: async () =>
          new Response("", { status: 403, headers: { "cherry-error-code": "bad code <script>" } }),
      }),
    (error) => {
      assert.equal(error.code, "UPSTREAM_ERROR");
      assert.equal(error.status, 403);
      assert.match(error.message, /UPSTREAM_ERROR/);
      assert.doesNotMatch(error.message, /<script>|bad code/);
      return true;
    }
  );
});

test("browser authorization sanitizes exchange error codes", async () => {
  const fake = "cd".repeat(32);
  const authorizationId = "00000000-0000-4000-8000-0000000000ff";
  let createdBody;
  const fetchImpl = async (url, init) => {
    const target = new URL(String(url));
    if (target.pathname === "/api/v1/desktop/authorizations") {
      createdBody = JSON.parse(Buffer.from(init.body).toString("utf8"));
      return json(
        {
          authorization_id: authorizationId,
          authorization_url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=x",
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    }
    if (target.pathname === `/api/v1/desktop/authorizations/${authorizationId}/exchange`) {
      return new Response("", { status: 403, headers: { "cherry-error-code": "bad exchange code" } });
    }
    throw new Error(`unexpected browser-login URL ${target.pathname}`);
  };
  const started = await api.startBrowserAuthorization({
    apiOrigin: ORIGIN,
    clientSecret: fake,
    machineCode: identity().machineCode,
    platform: "win32",
    fetchImpl,
  });
  const completion = started.complete();
  completion.catch(() => {});
  const callback = new URL(`http://127.0.0.1:${createdBody.callback_port}/cloud-auth/callback`);
  callback.searchParams.set("authorization_id", authorizationId);
  callback.searchParams.set("state", createdBody.state);
  callback.searchParams.set("handoff_code", "one-time-handoff");
  const callbackResponse = await fetch(callback);
  assert.equal(callbackResponse.status, 200);
  await callbackResponse.text();
  await assert.rejects(completion, (error) => {
    assert.equal(error.code, "UPSTREAM_ERROR");
    assert.equal(error.status, 403);
    assert.doesNotMatch(error.message, /bad exchange code/);
    return true;
  });
});

test("catalog projection keeps hostile model ids as own data properties", () => {
  const catalog = [
    {
      id: "__proto__",
      display_name: "Proto",
      endpoint_type: "openai-chat-completions",
      capabilities: [],
      standalone: true,
    },
    {
      id: "constructor",
      display_name: "Ctor",
      endpoint_type: "openai-chat-completions",
      capabilities: [],
      standalone: true,
    },
  ];
  const models = api.buildModelsFromCatalog(catalog, { entitlements: [], quota_pools: [] }, { apiOrigin: ORIGIN });
  assert.equal(Object.getPrototypeOf(models), Object.prototype);
  assert.equal(Object.hasOwn(models, "__proto__"), true);
  assert.equal(models["__proto__"].api.id, "__proto__");
  assert.equal(Object.hasOwn(models, "constructor"), true);
  assert.equal(models.constructor.api.id, "constructor");
  assert.equal({}.polluted, undefined);
});

test("browser callback rejects a foreign Host header without consuming the login", async () => {
  const fake = "cd".repeat(32);
  const authorizationId = "00000000-0000-4000-8000-0000000000ee";
  let createdBody;
  const fetchImpl = async (url, init) => {
    const target = new URL(String(url));
    const body = Buffer.from(init.body).toString("utf8");
    if (target.pathname === "/api/v1/desktop/authorizations") {
      createdBody = JSON.parse(body);
      return json(
        {
          authorization_id: authorizationId,
          authorization_url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=x",
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    }
    if (target.pathname === `/api/v1/desktop/authorizations/${authorizationId}/exchange`) {
      return json({
        token_set: tokenSet(6),
        account: { device: { id: "00000000-0000-4000-8000-000000000099" } },
      });
    }
    throw new Error(`unexpected browser-login URL ${target.pathname}`);
  };
  const started = await api.startBrowserAuthorization({
    apiOrigin: ORIGIN,
    clientSecret: fake,
    machineCode: identity().machineCode,
    platform: "win32",
    fetchImpl,
  });
  const completion = started.complete();
  const port = createdBody.callback_port;
  const query = new URLSearchParams({
    authorization_id: authorizationId,
    state: createdBody.state,
    handoff_code: "one-time-handoff",
  });
  const requestWithHost = (host) =>
    new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: "127.0.0.1", port, path: `/cloud-auth/callback?${query}`, method: "GET", headers: { host } },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode));
        }
      );
      req.on("error", reject);
      req.end();
    });
  assert.equal(await requestWithHost("evil.example"), 400);
  assert.equal(await requestWithHost(`127.0.0.1:${port}`), 200);
  const result = await completion;
  assert.equal(result.updates.access, "access-6");
});

test("import mirror conflict is reported in instructions without overwriting the newer session", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-mirror-warning-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async (url) => {
      const target = new URL(String(url));
      if (target.pathname === "/api/v1/product-sessions/refresh") {
        // Cherry Studio rotates the file while our refresh is in flight.
        writeFileSync(credentialPath, JSON.stringify(credentialDocument(id, { refreshToken: "newer-refresh-token" })));
        return json({ token_set: tokenSet(4) });
      }
      if (target.pathname === "/api/v1/account") return json(SAMPLE_ACCOUNT);
      throw new Error(`unexpected URL ${target.pathname}`);
    },
    getMachineCode: async () => id.machineCode,
    credentialPath,
    resolveClientSigner: noClientSigner,
    env: { [api.IMPORT_OPT_IN_ENV]: "1" },
    now: () => 1_800_000_000_000,
  });
  const hooks = await factory({}, {});
  const authorization = await hooks.auth.methods[0].authorize(undefined, {});
  assert.equal(authorization.type, undefined);
  assert.match(authorization.instructions, /已导入/);
  assert.match(authorization.instructions, /回写 cherry-account\.json 失败（conflict）/);
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "newer-refresh-token");
});

test("auth.refresh reports a mirror conflict and still returns the rotated tokens", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-refresh-warning-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
  const auth = {
    ...oauthRecord(id, "access-1", "stale-refresh"),
    credentialPath,
    sessionExpiresAt: Date.now() + 100_000,
  };
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async () => json({ token_set: tokenSet(7) }),
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const renewed = await hooks.auth.refresh(auth);
  assert.equal(renewed.access, "access-7");
  assert.equal(renewed.refresh, "refresh-7");
  assert.match(renewed.warning, /回写 cherry-account\.json 失败/);
  assert.equal(JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken, "old-refresh-token");
});

test("empty cherry-error-code header preserves fallback error code on refresh", async () => {
  const id = identity();
  const auth = {
    ...oauthRecord(id, "access-1", "refresh-1"),
    sessionExpiresAt: Date.now() + 100_000,
  };
  await assert.rejects(
    () =>
      api.refreshProductSession(auth, {
        fetchImpl: async () => new Response("", { status: 401, headers: { "cherry-error-code": "   " } }),
      }),
    (error) => {
      assert.equal(error.code, "REFRESH_REJECTED");
      assert.equal(error.signIn, "expired");
      return true;
    }
  );
});

test("authorizeByImport mirrors rotated refresh token before fetching account snapshot", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-mirror-order-"));
  const credentialPath = path.join(dir, "cherry-account.json");
  const id = identity();
  writeFileSync(credentialPath, JSON.stringify(credentialDocument(id)));
  let tokenOnDiskDuringAccountFetch = null;
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async (url) => {
      const target = new URL(String(url));
      if (target.pathname === "/api/v1/product-sessions/refresh") return json({ token_set: tokenSet(12) });
      if (target.pathname === "/api/v1/account") {
        tokenOnDiskDuringAccountFetch = JSON.parse(readFileSync(credentialPath, "utf8")).session.refreshToken;
        return json(SAMPLE_ACCOUNT);
      }
      throw new Error(`unexpected URL ${target.pathname}`);
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
    env: { [api.CREDENTIAL_ENV]: credentialPath },
    now: () => 1_800_000_000_000,
  });
  const hooks = await factory({}, {});
  const authorization = await hooks.auth.methods[0].authorize(undefined, {});
  assert.match(authorization.instructions, /已导入/);
  assert.equal(tokenOnDiskDuringAccountFetch, "refresh-12");
});

test("loader replaces Request headers when init.headers is provided", async () => {
  const id = identity();
  const auth = oauthRecord(id, "access-1", "refresh-1");
  const seen = [];
  const factory = api.createCherryPlusPlugin({
    fetchImpl: async (url, init) => {
      seen.push(new Headers(init.headers));
      return json({ ok: true });
    },
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: noClientSigner,
  });
  const hooks = await factory({}, {});
  const loader = await hooks.auth.loader(async () => auth);
  const req1 = new Request(`${ORIGIN}/v1/chat/completions`, {
    method: "POST",
    headers: { "x-from-request": "old", "content-type": "application/json" },
    body: "{}",
  });
  await loader.fetch(req1, { headers: { "x-from-init": "new" } });
  assert.equal(seen[0].get("x-from-request"), null);
  assert.equal(seen[0].get("x-from-init"), "new");

  const req2 = new Request(`${ORIGIN}/v1/chat/completions`, {
    method: "POST",
    headers: { "x-from-request": "old" },
    body: "{}",
  });
  await loader.fetch(req2, { headers: {} });
  assert.equal(seen[1].get("x-from-request"), null);
});

test("browser authorization maps exchange AbortError to AUTHORIZATION_CANCELLED and cleans up caller abort listener", async () => {
  const fake = "ef".repeat(32);
  const authorizationId = "00000000-0000-4000-8000-000000000123";
  let createdBody;
  const fetchImpl = async (url, init) => {
    const target = new URL(String(url));
    if (target.pathname === "/api/v1/desktop/authorizations") {
      createdBody = JSON.parse(Buffer.from(init.body).toString("utf8"));
      return json(
        {
          authorization_id: authorizationId,
          authorization_url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=x",
          expires_at: new Date(Date.now() + 120_000).toISOString(),
        },
        { status: 201 }
      );
    }
    if (target.pathname === `/api/v1/desktop/authorizations/${authorizationId}/exchange`) {
      const error = new Error("aborted");
      error.name = "AbortError";
      throw error;
    }
    throw new Error(`unexpected URL ${target.pathname}`);
  };
  const started = await api.startBrowserAuthorization({
    apiOrigin: ORIGIN,
    clientSecret: fake,
    machineCode: identity().machineCode,
    platform: "win32",
    fetchImpl,
  });
  const completion = started.complete();
  completion.catch(() => {});
  const callback = new URL(`http://127.0.0.1:${createdBody.callback_port}/cloud-auth/callback`);
  callback.searchParams.set("authorization_id", authorizationId);
  callback.searchParams.set("state", createdBody.state);
  callback.searchParams.set("handoff_code", "one-time-handoff");
  const response = await fetch(callback);
  assert.equal(response.status, 200);
  await response.text();
  await assert.rejects(completion, (error) => error.code === "AUTHORIZATION_CANCELLED");

  let removed = 0;
  let addedListener;
  const fakeSignal = {
    aborted: false,
    addEventListener(type, listener) {
      if (type === "abort") addedListener = listener;
    },
    removeEventListener(type, listener) {
      if (type === "abort" && listener === addedListener) removed += 1;
    },
  };
  const id = identity();
  const factory = api.createCherryPlusPlugin({
    getMachineCode: async () => id.machineCode,
    resolveClientSigner: () => ({ secret: fake, source: "synthetic-test" }),
    startBrowserAuthorization: async () => ({
      url: "https://accounts.cherryai.com.cn/desktop/authorize?authorization_id=cleanup",
      async complete() {
        return {
          updates: {
            access: "a",
            refresh: "r",
            expires: Date.now() + 60_000,
            sessionId: "s",
            sessionExpiresAt: Date.now() + 120_000,
          },
          deviceId: "d",
          accountSnapshot: SAMPLE_ACCOUNT,
          apiOrigin: ORIGIN,
          device: { privateKey: id.privateKey, publicKey: id.publicKey },
        };
      },
      cancel() {},
    }),
  });
  const hooks = await factory({}, {});
  const authz = await hooks.auth.methods[0].authorize(undefined, { signal: fakeSignal });
  assert.equal(typeof addedListener, "function");
  const saved = await authz.callback(undefined, {});
  assert.equal(saved.type, "success");
  assert.equal(removed, 1);
});

test("ASAR reader rejects prototype lookups, non-numeric sizes, non-digit offsets and links", () => {
  const makeAsar = (files) => {
    const header = Buffer.from(JSON.stringify({ files }), "utf8");
    const prefix = Buffer.alloc(16);
    prefix.writeUInt32LE(4, 0);
    prefix.writeUInt32LE(8 + header.length, 4);
    prefix.writeUInt32LE(header.length, 12);
    return Buffer.concat([prefix, header, Buffer.from("payload", "utf8")]);
  };
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-asar-strict-"));
  try {
    const cases = [
      [{ "main.js": { size: 4, offset: "0" } }, "constructor"],
      [{ "main.js": { size: 4, offset: "0" } }, "__proto__"],
      [{ "main.js": { size: 4, offset: "0" } }, "../main.js"],
      [{ "main.js": { size: "4", offset: "0" } }, "main.js"],
      [{ "main.js": { size: null, offset: "0" } }, "main.js"],
      [{ "main.js": { size: 4, offset: "" } }, "main.js"],
      [{ "main.js": { size: 4, offset: "0x0" } }, "main.js"],
      [{ "main.js": { size: 4, offset: "0", link: "other.js" } }, "main.js"],
    ];
    cases.forEach(([files, entryName], index) => {
      const file = path.join(dir, `case-${index}.asar`);
      writeFileSync(file, makeAsar(files));
      assert.throws(
        () => api.readAsarEntry(file, entryName),
        (error) => error.code === "CLIENT_SIGNER_UNAVAILABLE",
        `case ${index} (${entryName})`
      );
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows portable extractor reads synthetic 7z archive via tar.exe -xO without extracting to disk", (t) => {
  if (process.platform !== "win32") {
    t.skip("Windows bsdtar check only runs on win32");
    return;
  }
  const sysroot = process.env.windir || process.env.SystemRoot || "C:\\Windows";
  const tarExe = path.join(sysroot, "System32", "tar.exe");
  const fake = "fedcba9876543210".repeat(4);
  const pkg = Buffer.from(JSON.stringify({ main: "out/main/main.js" }), "utf8");
  const main = Buffer.concat([
    Buffer.from([0x00, 0x0d, 0x0a, 0x1a, 0xff]),
    Buffer.from(`new SignatureClient("cherry-studio", "${fake}")`, "utf8"),
  ]);
  const header = Buffer.from(
    JSON.stringify({
      files: {
        "package.json": { size: pkg.length, offset: "0" },
        out: { files: { main: { files: { "main.js": { size: main.length, offset: String(pkg.length) } } } } },
      },
    }),
    "utf8"
  );
  const prefix = Buffer.alloc(16);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(8 + header.length, 4);
  prefix.writeUInt32LE(header.length, 12);
  const dir = mkdtempSync(path.join(os.tmpdir(), "cherry-plus-portable-"));
  try {
    mkdirSync(path.join(dir, "resources"), { recursive: true });
    writeFileSync(path.join(dir, "resources", "app.asar"), Buffer.concat([prefix, header, pkg, main]));
    const archivePath = path.join(dir, "synthetic-portable.7z");
    const created = spawnSync(tarExe, ["--format=7zip", "-cf", archivePath, "-C", dir, "resources/app.asar"], {
      windowsHide: true,
    });
    assert.equal(created.status, 0, created.stderr?.toString());
    assert.equal(api.extractClientSecretFromPortable(archivePath), fake);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
