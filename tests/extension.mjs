// Runs in the temporary extension page, never included in an app deployment.
import { createManagedBackend, initSync } from "./pateat.mjs";

const packaged = chrome.runtime.getURL("credential_client_bg.wasm");
const response = await fetch(packaged);
initSync({ module: await WebAssembly.compile(await response.arrayBuffer()) });

const password = { kind: "field", slot: "login.password", code: false };
let backend;
let choice;
globalThis.startProbe = async ({ account, context, expectedId }) => {
  backend = createManagedBackend({
    ...account,
    server: "cloud-us",
    current: async () => structuredClone(context),
    exchange: (raw, assertion) => globalThis.syntheticExchange(raw, assertion),
  });
  const options = await backend.candidates(password);
  choice = options.preferred;
  return options.kind === "ready" && options.choices.length === 1 && choice.id === expectedId;
};
globalThis.useProbe = async () => {
  const value = await backend.use(choice);
  if (value.kind !== "text") return value.kind;
  // Do not print or persist even the synthetic field.
  return value.value.length > 0 ? "received" : "empty";
};
