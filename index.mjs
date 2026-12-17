import {
  DEFAULT_ENDPOINT,
  FALLBACK_RAW_MODELS,
  GATEWAY_ENV,
  GatewayError,
  KNOWN_MODELS,
  LOCAL_API_KEY,
  PROVIDER_ID,
  buildModels,
  gatewayFetch,
  gatewayHelp,
  listGatewayModels,
  modelKeyFromRawId,
  normalizeEndpoint,
  resolveEndpoint,
} from "./src/core.mjs";

/**
 * Magpie / OpenCode provider plugin for Cherry Plus, backed by Cherry Studio's
 * authenticated loopback API gateway. This function is the module's only
 * exported value so Magpie never mistakes a helper for another plugin.
 */
export async function CherryPlusPlugin(input, options) {
  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[PROVIDER_ID] ??= {
        name: "Cherry Plus",
        npm: "@ai-sdk/openai-compatible",
        api: normalizeEndpoint(options?.endpoint ?? DEFAULT_ENDPOINT),
        models: buildModels(FALLBACK_RAW_MODELS),
      };
    },

    auth: {
      provider: PROVIDER_ID,
      methods: [
        {
          // An OAuth-shaped method gives Magpie a one-click, no-typing
          // sign-in. Its callback only returns the non-secret marker above;
          // there is no remote authorization server for this local bridge.
          type: "oauth",
          label: "连接本机 Cherry Studio 网关",
          async authorize(_inputs, { signal } = {}) {
            try {
              const endpoint = resolveEndpoint({ options });
              const models = await listGatewayModels(endpoint, { signal, timeoutMs: 4_000 });
              return {
                url: "",
                instructions: "已连接本机 Cherry Studio 网关",
                method: "auto",
                async callback() {
                  return {
                    type: "success",
                    key: LOCAL_API_KEY,
                    metadata: { endpoint, modelCount: models.length },
                  };
                },
              };
            } catch (error) {
              let endpoint = DEFAULT_ENDPOINT;
              try {
                endpoint = resolveEndpoint({ options });
              } catch {
                // Keep a readable placeholder in the error below.
              }
              return { type: "failed", error: gatewayHelp(endpoint, error).slice(0, 500) };
            }
          },
        },
      ],

      async loader(getAuth) {
        const auth = await getAuth();
        if (auth?.type !== "api") return {};
        const endpoint = resolveEndpoint({ auth, options });
        return {
          baseURL: endpoint,
          apiKey: LOCAL_API_KEY,
          fetch: (request, init) => gatewayFetch(endpoint, request, init),
        };
      },
    },

    provider: {
      id: PROVIDER_ID,
      async models(provider, { auth } = {}) {
        if (auth?.type !== "api") return provider.models;
        const endpoint = resolveEndpoint({ auth, options });
        const raw = await listGatewayModels(endpoint);
        const models = buildModels(raw);
        for (const model of Object.values(models)) model.api.url = endpoint;
        return models;
      },
    },
  };
}

// Test-only surface. Magpie loads exported functions as plugins, so helpers
// remain reachable from tests through this non-function property.
CherryPlusPlugin._internal = {
  DEFAULT_ENDPOINT,
  FALLBACK_RAW_MODELS,
  GATEWAY_ENV,
  GatewayError,
  KNOWN_MODELS,
  LOCAL_API_KEY,
  PROVIDER_ID,
  buildModels,
  gatewayFetch,
  gatewayHelp,
  listGatewayModels,
  modelKeyFromRawId,
  normalizeEndpoint,
  resolveEndpoint,
};
