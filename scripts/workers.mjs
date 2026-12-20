import { bundle } from "./bundle.mjs";
import { readFileSync, writeFileSync } from "node:fs";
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
for (const name of ["vault", "sync"]) {
  const inputs = await bundle(`workers/${name}/index.mjs`, name);
  const file = `.build/${name}.mjs`;
  const source = readFileSync(file, "utf8");
  if (
    inputs.some(
      (path) =>
        path.includes("__fixtures__") ||
        path.includes("/tests/") ||
        path.includes("sdk-internal") ||
        path.includes("local-crypto.ts") ||
        path.includes("/transport.ts"),
    )
  )
    throw new Error("Disallowed provider or fixture import");
  if (
    name === "sync" &&
    (inputs.some(
      (path) =>
        !path.startsWith("workers/") || path.includes("provider") || path.includes("/vault/"),
    ) ||
      source.includes("WebAssembly"))
  ) {
    throw new Error("Sync must stay independent of Vault");
  }
  if (name === "vault" && !source.includes("bw_client_bg.wasm")) throw new Error("Missing Wasm");
  writeFileSync(`.build/${name}.inputs.json`, JSON.stringify(inputs));
}
