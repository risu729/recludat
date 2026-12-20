import * as sdk from "@bitwarden/sdk-internal/index.js";
import * as bindings from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.js";
import asset from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm?url";
import type { LocalCryptoSdk } from "./local-crypto.js";

let initialized: Promise<LocalCryptoSdk> | undefined;

/**
 * Load the packaged native WASM in a dedicated extension Worker. Disable console
 * output before calling this function. The SDK can log decrypted data even at
 * Error level. Deny further network access after the asset loads. Terminate
 * the Worker on timeout or disposal and expose only bounded, typed failures.
 */
export function loadBrowserCryptoSdk(): Promise<LocalCryptoSdk> {
  initialized ??= initialize();
  return initialized;
}

async function initialize(): Promise<LocalCryptoSdk> {
  const url = new URL(asset, location.href);
  if (url.protocol !== "chrome-extension:" || url.host !== location.host)
    throw new Error("Crypto asset must belong to this extension");
  const response = await fetch(url, { credentials: "omit", redirect: "error", cache: "no-store" });
  if (!response.ok || response.redirected) throw new Error("Crypto asset unavailable");
  const bytes = await response.arrayBuffer();
  const result = await WebAssembly.instantiate(bytes, {
    "./bitwarden_wasm_internal_bg.js": bindings,
  });
  sdk.init(result.instance.exports);
  return sdk;
}
