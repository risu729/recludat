import { bundle } from "./bundle.mjs";
import { copyFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
const client = await bundle("packages/client/src/index.ts", "connection", "browser");
if (
  client.length !== 2 ||
  !client.includes(".build/credential_client.js") ||
  !client.includes("packages/client/src/index.ts")
) {
  throw new Error("Unexpected dependency in the standalone client");
}
// Bundle the provider's browser code independently. Only a disposable
// Worker may load the browser SDK or the password authentication transport.
const launcher = await bundle("enrollment/provider.mjs", "provider", "browser");
if (launcher.some((path) => path !== "enrollment/provider.mjs" && path !== "workers/wire.mjs"))
  throw new Error("Unexpected owner launcher dependency");
const registration = await bundle("enrollment/provider-worker.mjs", "provider-worker", "browser");
if (
  !registration.some((path) => path.includes("@bitwarden/sdk-internal/")) ||
  registration.some(
    (path) =>
      path.includes("__fixtures__") ||
      path.startsWith("packages/client/") ||
      (path.startsWith("workers/") && path !== "workers/wire.mjs"),
  )
)
  throw new Error("Unexpected owner Worker dependency");

// The owner page receives a browser build. Keep unrelated files out of the assets.
const page = await bundle("enrollment/page/index.mjs", "owner-ui", "browser");
if (
  page.some(
    (path) =>
      path.includes("sdk-internal") ||
      path.includes(".reference/") ||
      path.startsWith("workers/vault/") ||
      path.includes("__fixtures__"),
  )
)
  throw new Error("Unexpected owner UI dependency");
const directory = "workers/recludat/public";
mkdirSync(directory + "/enroll", { recursive: true });
const files = {
  "index.html": "enrollment/page/index.html",
  "style.css": "enrollment/page/style.css",
  "index.mjs": ".build/owner-ui.mjs",
  "provider-worker.mjs": ".build/provider-worker.mjs",
  "provider.wasm": "node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm",
};
if (
  readdirSync(directory).some((name) => name !== "enroll") ||
  readdirSync(directory + "/enroll").some((name) => !Object.hasOwn(files, name))
)
  throw new Error("Unexpected static asset");
for (const [name, source] of Object.entries(files)) {
  copyFileSync(source, directory + "/enroll/" + name);
}

const relay = await bundle("enrollment/provider-relay.mjs", "provider-relay");
if (
  relay.some(
    (path) =>
      path.includes("sdk-internal") ||
      path.includes("local-crypto.ts") ||
      path.includes("/__fixtures__/") ||
      path.includes("workers/vault/"),
  ) ||
  /WebAssembly/u.test(readFileSync(".build/provider-relay.mjs", "utf8"))
) {
  throw new Error("The relay cannot unlock the vault");
}
const syncProvider = await bundle("enrollment/provider-sync.mjs", "provider-sync");
if (
  syncProvider.some(
    (path) =>
      path.includes("sdk-internal") ||
      path.includes("local-crypto.ts") ||
      path.includes("/auth-crypto.ts") ||
      path.includes("/auth-models.ts") ||
      path.includes("/transport.ts") ||
      path.includes("/__fixtures__/") ||
      (path.startsWith("workers/") && path !== "workers/wire.mjs" && path !== "workers/cipher.mjs"),
  ) ||
  /WebAssembly|masterPasswordHash/u.test(readFileSync(".build/provider-sync.mjs", "utf8"))
) {
  throw new Error("The provider session cannot acquire any unlock or password-grant code");
}

const inputs = await bundle("workers/recludat/index.mjs", "recludat");
if (
  inputs.some(
    (path) =>
      path.includes("__fixtures__") ||
      path.includes("/tests/") ||
      path.startsWith(".reference/") ||
      (path.startsWith("enrollment/") &&
        !/^enrollment\/provider-(?:sync|session|protocol|relay|order)\.mjs$/u.test(path)) ||
      // The browser's SDK and the code that handles the master password.
      path.includes("sdk-internal") ||
      path.includes("local-crypto.ts") ||
      path.includes("/auth-crypto.ts") ||
      // Dependencies of the provider for the local vault in the browser.
      /node_modules\/(?:otpauth|cbor2)\//u.test(path),
  )
)
  throw new Error("Disallowed provider or fixture import");
if (!readFileSync(".build/recludat.mjs", "utf8").includes("bw_client_bg.wasm"))
  throw new Error("Missing Wasm");
writeFileSync(".build/recludat.inputs.json", JSON.stringify(inputs));
