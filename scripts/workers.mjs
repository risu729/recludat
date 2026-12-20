import { bundle } from "./bundle.mjs";
import { copyFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
const client = await bundle("client/connection.mjs", "connection", "browser");
if (
  client.length !== 2 ||
  !client.includes(".build/credential_client.js") ||
  !client.includes("client/connection.mjs")
) {
  throw new Error("Unexpected dependency in the standalone client");
}
// Build the extension adapter with a narrow public metadata API. Importing
// the full Bitwarden barrel can retain auth and transport initializers.
const managed = await bundle("client/pateat.mjs", "pateat", "browser");
const metadataOnly = new Set(["catalog.ts", "uri.ts", "passkeys.ts", "errors.ts"]);
for (const path of managed) {
  if (
    (path.includes("packages/bitwarden/src/") && !metadataOnly.has(path.split("/").at(-1))) ||
    path.includes("sdk-internal") ||
    path.includes("bw_client") ||
    path.includes("__fixtures__") ||
    path.startsWith("enrollment/") ||
    path.startsWith("workers/")
  ) {
    throw new Error("Unexpected dependency in the managed extension: " + path);
  }
}
writeFileSync(".build/pateat.inputs.json", JSON.stringify(managed));
const regexEntry = ".reference/apps/extension/src/crypto/regex-worker.ts";
const regexInputs = await bundle(regexEntry, "regex-worker", "browser");
if (regexInputs.length !== 1 || regexInputs[0] !== regexEntry) {
  throw new Error("The isolated regex Worker must remain self-contained");
}
// The lower-level unlock comparison stays local to the test harness.
const owner = await bundle("enrollment/owner.mjs", "owner", "browser");
if (
  owner.length !== 2 ||
  !owner.includes("enrollment/owner.mjs") ||
  !owner.includes("workers/wire.mjs")
)
  throw new Error("Unexpected owner page dependency");
const unlock = await bundle("enrollment/unlock-worker.mjs", "unlock-worker", "browser");
if (
  !unlock.some((path) => path.includes("@bitwarden/sdk-internal/")) ||
  unlock.some(
    (path) =>
      path.includes("__fixtures__") ||
      path.includes("/transport.ts") ||
      path.startsWith("client/") ||
      (path.startsWith("workers/") && path !== "workers/wire.mjs"),
  )
) {
  throw new Error("Unexpected unlock Worker dependency");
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
      path.startsWith("client/") ||
      (path.startsWith("workers/") && path !== "workers/wire.mjs"),
  )
)
  throw new Error("Unexpected owner Worker dependency");

// The owner page receives a browser build. No SDK or transport code ever
// executes in the MCP runtime. Keep unrelated files out of static assets.
const page = await bundle("enrollment/page/index.mjs", "owner-ui", "browser");
if (
  page.some(
    (path) =>
      path.includes("sdk-internal") ||
      path.includes(".reference/") ||
      path.startsWith("workers/sync/") ||
      path.startsWith("workers/vault/") ||
      path.includes("__fixtures__"),
  )
)
  throw new Error("Unexpected owner UI dependency");
const directory = "workers/mcp/public";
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
  throw new Error("Unexpected static asset in MCP output");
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
      (path.startsWith("workers/") && path !== "workers/wire.mjs"),
  ) ||
  /WebAssembly|masterPasswordHash/u.test(readFileSync(".build/provider-sync.mjs", "utf8"))
) {
  throw new Error("Sync cannot acquire any unlock or password-grant code");
}

for (const name of ["vault", "sync", "mcp"]) {
  const inputs = await bundle(`workers/${name}/index.mjs`, name);
  const file = `.build/${name}.mjs`;
  const source = readFileSync(file, "utf8");
  if (
    inputs.some(
      (path) =>
        path.includes("__fixtures__") ||
        path.includes("/tests/") ||
        (path.startsWith("enrollment/") &&
          (name !== "sync" ||
            !/^enrollment\/provider-(?:sync|session|protocol|relay|order)\.mjs$/u.test(path))) ||
        path.includes("sdk-internal") ||
        path.includes("local-crypto.ts") ||
        path.includes("/auth-crypto.ts") ||
        (name !== "sync" && path.includes("/transport.ts")),
    )
  )
    throw new Error("Disallowed provider or fixture import");
  if (
    name === "sync" &&
    (inputs.some(
      (path) =>
        path === "workers/provider.mjs" ||
        path.includes("/vault/") ||
        path.startsWith("workers/mcp/") ||
        path.includes("bw_client"),
    ) ||
      source.includes("WebAssembly"))
  ) {
    throw new Error("Sync must stay independent of Vault");
  }
  if (
    name === "mcp" &&
    (inputs.some(
      (path) =>
        path.startsWith(".reference/") ||
        path.startsWith("workers/vault/") ||
        path.startsWith("workers/sync/") ||
        path.includes("bw_client") ||
        path.includes("provider.mjs"),
    ) ||
      source.includes("WebAssembly"))
  )
    throw new Error("MCP must stay independent of provider secrets");
  if (name === "vault" && !source.includes("bw_client_bg.wasm")) throw new Error("Missing Wasm");
  writeFileSync(`.build/${name}.inputs.json`, JSON.stringify(inputs));
}
