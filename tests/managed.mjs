import { readFileSync } from "node:fs";
import { openSnapshot } from "../.build/bw_client.js";
import { createRecludatBackend } from "pateat/apps/extension/src/vault/recludat";
import { createDefaultSettings } from "@pateat/contracts";
import { createClient, initSync } from "../packages/client/src/index.ts";
import { exchange } from "../workers/vault/operations.mjs";
import { nextPage, startScan } from "../workers/vault/managed.mjs";
import { check, fingerprint } from "../workers/wire.mjs";
import { now, origin, page, snapshot } from "./fixtures.mjs";

initSync({ module: new WebAssembly.Module(readFileSync(".build/credential_client_bg.wasm")) });
// Only the fixed, local fixture patterns run here. Real extension traffic
// uses Pateat's existing terminating Regex Worker.
export const fixtureRegex = {
  run: async (patterns, target) =>
    new Map(patterns.map((pattern) => [pattern, new RegExp(pattern, "i").test(target)])),
};
export const keyGeneration = "70000000-0000-4000-8000-000000000001";
export function makeBackend(client, account, url = page, instant = () => now) {
  const { connectionId, userId, server = "cloud-us" } = account;
  const settings = createDefaultSettings({ connections: [] });
  settings.accountPolicies = [
    {
      provider: "bitwarden",
      server,
      userId,
      accountName: "Synthetic",
      enabled: true,
      selection: { mode: "all" },
    },
  ];
  settings.repromptSites.push({ hostname: new URL(page).hostname, includeSubdomains: false });
  const context = {
    tabId: 1,
    frameId: 0,
    documentId: "first",
    topDocumentId: "first",
    url,
    topUrl: url,
    destination: new URL(url).origin,
    ready: true,
    settings,
    incognito: false,
    attempt: null,
    quarantinedItemIds: [],
  };
  const backend = createRecludatBackend({
    connectionId,
    userId,
    server,
    current: async () => structuredClone(context),
    client,
    nowMs: instant,
    regex: fixtureRegex,
  });
  return { backend, context };
}

// One state of an account without a provider behind it. `access` is what every
// operation on a state takes. `revoke` ends the state.
export async function setupSnapshot(prepared, enrollment, snapshotId = snapshot) {
  const ciphertext = JSON.stringify(prepared);
  const { connectionId, userId } = enrollment.metadata;
  const stamp = { snapshotId, keyGeneration };
  const digest = await fingerprint(ciphertext);
  const state = { ...stamp, digest, userId, enrollment, data: JSON.parse(ciphertext) };
  let holds = true;
  const confirm = (read) => check(holds && read === state);
  const access = { state, confirm, openSnapshot };
  const revoke = () => {
    holds = false;
  };
  const account = { connectionId, userId };
  const host = {
    openSnapshot,
    account: {
      expect: async () => check(holds),
      use: (run) => run(state),
      confirm: ({ snapshotId: read }) => check(holds && read === snapshotId),
    },
  };
  let scan;
  const send = async (raw, assertion) => {
    const { action } = JSON.parse(raw);
    if (action.op !== "catalog") return await exchange(access, raw, assertion, () => now);
    if (action.offset === 0) scan = await startScan(host, { ...account, keyGeneration }, null);
    return nextPage(host, scan, raw);
  };
  const client = createClient({ ...account, exchange: send });
  return { stamp, account, client, send, access, state, revoke, ciphertext };
}

export const password = { kind: "field", slot: "login.password", code: false };
export const unavailable = { kind: "unavailable" };
export const assertion = {
  kind: "assertion",
  userActivation: false,
  request: {
    challenge: Buffer.alloc(32, 42).toString("base64url"),
    rpId: new URL(origin).hostname,
    allowCredentials: [],
    userVerification: "required",
  },
};
