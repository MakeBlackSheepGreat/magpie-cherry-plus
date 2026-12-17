import test from "node:test";
import assert from "node:assert/strict";
import { CherryPlusPlugin } from "../index.mjs";

const {
  DEFAULT_ENDPOINT,
  FALLBACK_RAW_MODELS,
  GATEWAY_ENV,
  GatewayError,
  LOCAL_API_KEY,
  PROVIDER_ID,
  buildModels,
  gatewayFetch,
  listGatewayModels,
  modelKeyFromRawId,
  normalizeEndpoint,
  resolveEndpoint,
} = CherryPlusPlugin._internal;

const OBSERVED_RAW = [
  "cherryai-subscription:deepseek-v4.1-flash",
  "cherryai-subscription:deepseek-v4.1-flash-1214",
  "cherryai-subscription:glm-5.3-flash",
  "cherryai-subscription:qwen3.8-flash",
  "cherryai-subscription:deepseek-v4.1-flash(free)",
];

const jsonResponse = (value, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });

async function withMockFetch(mock, fn) {
  const original = globalThis.fetch;
  globalThis.fetch = mock;
  try {
    return await fn();
  } finally {
    globalThis.fetch = original;
  }
}

test("exports only the plugin function", async () => {
  const module = await import("../index.mjs");
  assert.deepEqual(Object.keys(module), ["CherryPlusPlugin"]);
  assert.equal(typeof module.CherryPlusPlugin, "function");
  const hooks = await module.CherryPlusPlugin({}, undefined);
  assert.equal(hooks.auth.provider, PROVIDER_ID);
  assert.equal(hooks.provider.id, PROVIDER_ID);
});

test("normalizes the observed Cherry Studio catalog into portable Magpie model ids", () => {
  const models = buildModels(OBSERVED_RAW);
  assert.deepEqual(Object.keys(models), [
    "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-1214",
    "glm-5.3-flash",
    "qwen3.8-flash",
    "deepseek-v4.1-flash-free",
  ]);

  assert.equal(models["deepseek-v4.1-flash"].id, OBSERVED_RAW[0]);
  assert.deepEqual(models["deepseek-v4.1-flash"].api, {
    id: OBSERVED_RAW[0],
    npm: "@ai-sdk/openai-compatible",
  });
  assert.equal(models["deepseek-v4.1-flash"].name, "DeepSeek V4.1 Flash 1017");
  assert.deepEqual(models["deepseek-v4.1-flash"].limit, { context: 1_000_000, output: 393_216 });
  assert.deepEqual(Object.keys(models["deepseek-v4.1-flash"].variants), ["none", "low", "high", "max"]);
  assert.deepEqual(models["deepseek-v4.1-flash"].modalities.input, ["text", "image"]);

  assert.equal(models["glm-5.3-flash"].reasoning, true);
  assert.equal(models["glm-5.3-flash"].tool_call, true);
  assert.deepEqual(models["glm-5.3-flash"].limit, { context: 1_000_000, output: 128_000 });

  assert.equal(models["qwen3.8-flash"].reasoning, false);
  assert.equal(models["qwen3.8-flash"].variants, undefined);
  assert.deepEqual(models["qwen3.8-flash"].modalities.input, ["text"]);

  assert.equal(models["deepseek-v4.1-flash-free"].name, "DeepSeek V4.1 Flash 1214 Free");
  assert.equal(models["deepseek-v4.1-flash-free"].id, OBSERVED_RAW[4]);
  assert.equal(models["deepseek-v4.1-flash-free"].limit.output, 384_000);
});

test("fallback metadata covers every observed model", () => {
  assert.deepEqual(FALLBACK_RAW_MODELS, OBSERVED_RAW);
  assert.equal(Object.keys(buildModels(FALLBACK_RAW_MODELS)).length, 5);
});

test("handles unknown, duplicate and colliding model ids without losing the raw id", () => {
  const models = buildModels([
    "cherryai-subscription:future/model (preview)",
    "cherryai-subscription:future/model (preview)",
    "future-model-preview",
    { invalid: true },
  ]);
  assert.deepEqual(Object.keys(models), ["future-model-preview", "future-model-preview-2"]);
  assert.equal(models["future-model-preview"].id, "cherryai-subscription:future/model (preview)");
  assert.equal(models["future-model-preview"].name, "future/model (preview)");
  assert.equal(models["future-model-preview"].reasoning, false);
  assert.deepEqual(models["future-model-preview"].limit, { context: 128_000, output: 16_384 });
  assert.equal(modelKeyFromRawId(""), "model");
});

test("endpoint configuration is loopback-only and normalized", () => {
  assert.equal(normalizeEndpoint("http://127.0.0.1:23333/v1/"), DEFAULT_ENDPOINT);
  assert.equal(normalizeEndpoint("http://localhost:23333/v1"), "http://localhost:23333/v1");
  assert.equal(normalizeEndpoint("http://[::1]:23333/v1"), "http://[::1]:23333/v1");
  assert.equal(
    resolveEndpoint({ env: { [GATEWAY_ENV]: "http://127.0.0.1:24444/v1/" } }),
    "http://127.0.0.1:24444/v1"
  );
  assert.equal(
    resolveEndpoint({
      auth: { metadata: { endpoint: "http://127.0.0.1:25555/v1" } },
      env: {},
    }),
    "http://127.0.0.1:25555/v1"
  );
  assert.equal(
    resolveEndpoint({
      auth: { metadata: { endpoint: "http://127.0.0.1:25555/v1" } },
      env: { [GATEWAY_ENV]: "http://127.0.0.1:26666/v1" },
    }),
    "http://127.0.0.1:26666/v1"
  );
  assert.equal(
    resolveEndpoint({
      auth: { metadata: { endpoint: "http://127.0.0.1:25555/v1" } },
      options: { endpoint: "http://127.0.0.1:27777/v1" },
      env: { [GATEWAY_ENV]: "http://127.0.0.1:26666/v1" },
    }),
    "http://127.0.0.1:27777/v1"
  );

  for (const bad of [
    "https://example.com/v1",
    "http://192.168.1.2:23333/v1",
    "http://127.0.0.1:23333/v1/extra",
    "http://127.0.0.1:23333/",
    "http://user:pass@127.0.0.1:23333/v1",
    "http://127.0.0.1:23333/v1?target=other",
    "http://127.0.0.1:23333/v1#fragment",
    "file:///v1",
    "not a url",
  ]) {
    assert.throws(() => normalizeEndpoint(bad), GatewayError, bad);
  }
});

test("lists models from the gateway and rejects malformed or failed responses", async () => {
  let request;
  const models = await listGatewayModels(DEFAULT_ENDPOINT, {
    fetchImpl: async (url, init) => {
      request = { url, init };
      return jsonResponse({ object: "list", data: [{ id: OBSERVED_RAW[0], owned_by: "deepseek" }] });
    },
  });
  assert.equal(request.url, `${DEFAULT_ENDPOINT}/models`);
  assert.equal(request.init.method, "GET");
  assert.equal(request.init.redirect, "error");
  assert.deepEqual(models, [{ id: OBSERVED_RAW[0], owned_by: "deepseek" }]);

  await assert.rejects(
    () => listGatewayModels(DEFAULT_ENDPOINT, { fetchImpl: async () => jsonResponse({}, 503) }),
    (error) => error.code === "GATEWAY_HTTP" && error.status === 503
  );
  await assert.rejects(
    () => listGatewayModels(DEFAULT_ENDPOINT, { fetchImpl: async () => new Response("oops") }),
    (error) => error.code === "GATEWAY_INVALID"
  );
  await assert.rejects(
    () => listGatewayModels(DEFAULT_ENDPOINT, { fetchImpl: async () => jsonResponse({ data: [] }) }),
    (error) => error.code === "GATEWAY_INVALID"
  );
  await assert.rejects(
    () => listGatewayModels(DEFAULT_ENDPOINT, { fetchImpl: async () => { throw new TypeError("refused"); } }),
    (error) => error.code === "GATEWAY_UNAVAILABLE"
  );
});

test("loader forwards only to the loopback gateway and strips credentials", async () => {
  let forwarded;
  await withMockFetch(
    async (url, init) => {
      forwarded = { url, init };
      return jsonResponse({ ok: true });
    },
    async () => {
      await gatewayFetch(
        DEFAULT_ENDPOINT,
        `${DEFAULT_ENDPOINT}/chat/completions`,
        {
          method: "POST",
          headers: {
            authorization: "Bearer must-not-leak",
            "x-api-key": "must-not-leak",
            cookie: "must-not-leak",
            "x-magpie-account": "private-account-ref",
            "content-type": "application/json",
            "x-request-id": "request-123",
          },
          body: JSON.stringify({ model: "cherryai-subscription:qwen3.8-flash", messages: [] }),
        }
      );
    }
  );
  assert.equal(forwarded.url, `${DEFAULT_ENDPOINT}/chat/completions`);
  assert.equal(forwarded.init.method, "POST");
  assert.equal(forwarded.init.redirect, "error");
  const headers = new Headers(forwarded.init.headers);
  assert.equal(headers.get("authorization"), null);
  assert.equal(headers.get("x-api-key"), null);
  assert.equal(headers.get("cookie"), null);
  assert.equal(headers.get("x-magpie-account"), null);
  assert.equal(headers.get("content-type"), "application/json");
  assert.equal(headers.get("x-request-id"), "request-123");

  await assert.rejects(
    () => gatewayFetch(DEFAULT_ENDPOINT, "https://example.com/v1/chat/completions", { method: "POST" }),
    (error) => error.code === "GATEWAY_ORIGIN"
  );
  await assert.rejects(
    () => gatewayFetch(DEFAULT_ENDPOINT, "http://127.0.0.1:23333/other", {}),
    (error) => error.code === "GATEWAY_ORIGIN"
  );
});

test("config, one-click sign-in, model listing and fetch work as a hook set", async () => {
  const hooks = await CherryPlusPlugin({}, undefined);
  const cfg = {};
  await hooks.config(cfg);
  assert.equal(cfg.provider[PROVIDER_ID].name, "Cherry Plus");
  assert.equal(cfg.provider[PROVIDER_ID].npm, "@ai-sdk/openai-compatible");
  assert.equal(cfg.provider[PROVIDER_ID].api, DEFAULT_ENDPOINT);
  assert.equal(Object.keys(cfg.provider[PROVIDER_ID].models).length, 5);

  await withMockFetch(
    async () => jsonResponse({ data: OBSERVED_RAW.map((id) => ({ id, object: "model" })) }),
    async () => {
      const method = hooks.auth.methods[0];
      assert.equal(method.type, "oauth");
      const authorization = await method.authorize(undefined, {});
      assert.equal(authorization.method, "auto");
      assert.equal(typeof authorization.callback, "function");
      const signedIn = await authorization.callback();
      assert.equal(signedIn.type, "success");
      assert.equal(signedIn.key, LOCAL_API_KEY);
      assert.equal(signedIn.metadata.endpoint, DEFAULT_ENDPOINT);
      assert.equal(signedIn.metadata.modelCount, 5);

      const auth = { type: "api", key: signedIn.key, metadata: signedIn.metadata };
      const loader = await hooks.auth.loader(async () => auth);
      assert.equal(loader.baseURL, DEFAULT_ENDPOINT);
      assert.equal(loader.apiKey, LOCAL_API_KEY);
      const provider = { models: cfg.provider[PROVIDER_ID].models };
      const listed = await hooks.provider.models(provider, { auth });
      assert.deepEqual(Object.keys(listed), Object.keys(buildModels(OBSERVED_RAW)));
      assert.equal(listed["glm-5.3-flash"].id, "cherryai-subscription:glm-5.3-flash");
      assert.deepEqual(listed["glm-5.3-flash"].api, {
        id: "cherryai-subscription:glm-5.3-flash",
        npm: "@ai-sdk/openai-compatible",
        url: DEFAULT_ENDPOINT,
      });

      assert.equal(await hooks.provider.models(provider, {}), provider.models);
      assert.deepEqual(await hooks.auth.loader(async () => undefined), {});
    }
  );
});

test("sign-in failure explains how to start the local gateway without leaking internals", async () => {
  const hooks = await CherryPlusPlugin({}, undefined);
  const result = await withMockFetch(
    async () => {
      throw new TypeError("connection refused to a-private-host");
    },
    () => hooks.auth.methods[0].authorize({}, {})
  );
  assert.equal(result.type, "failed");
  assert.ok(result.error.length <= 500);
  assert.match(result.error, /Cherry Studio/);
  assert.match(result.error, /23333/);
  assert.doesNotMatch(result.error, /a-private-host/);
});

test("a custom loopback endpoint is persisted on sign-in", async () => {
  const custom = "http://127.0.0.1:24444/v1/";
  const hooks = await CherryPlusPlugin({}, { endpoint: custom });
  await withMockFetch(
    async () => jsonResponse({ data: [{ id: OBSERVED_RAW[2] }] }),
    async () => {
      const authorization = await hooks.auth.methods[0].authorize(undefined, {});
      const result = await authorization.callback();
      assert.equal(result.metadata.endpoint, "http://127.0.0.1:24444/v1");
      assert.equal(result.metadata.modelCount, 1);
      const loader = await hooks.auth.loader(async () => ({
        type: "api",
        key: result.key,
        metadata: result.metadata,
      }));
      assert.equal(loader.baseURL, "http://127.0.0.1:24444/v1");
    }
  );
});
