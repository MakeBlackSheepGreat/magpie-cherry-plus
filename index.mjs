import * as cloud from "./src/cloud.mjs";
import * as browserLogin from "./src/browser-login.mjs";
import { _internal as coreInternal, createCherryPlusPlugin } from "./src/core.mjs";

/**
 * Magpie / OpenCode provider plugin for Cherry Plus.
 *
 * A one-time import bootstraps a device-bound Cherry Cloud session from the
 * official Cherry Studio login. From then on this plugin refreshes and signs
 * requests itself; Cherry Studio does not need to be running.
 */
export const CherryPlusPlugin = createCherryPlusPlugin();

// Only the plugin function is exported as a value Magpie loads. Helpers are
// reachable from unit tests here, not treated as additional plugins.
CherryPlusPlugin._internal = { ...cloud, ...browserLogin, ...coreInternal };
