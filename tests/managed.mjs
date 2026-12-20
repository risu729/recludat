import { readFileSync } from "node:fs";
import { initSync } from "../.build/credential_client.js";
import { openSnapshot } from "../.build/bw_client.js";
import { createRecludatBackend } from "pateat/apps/extension/src/vault/recludat";
import { createDefaultSettings } from "@pateat/contracts";
import { createClient } from "../client/connection.mjs";
import { exchange, publish } from "../workers/vault/operations.mjs";
import { fingerprint } from "../workers/wire.mjs";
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

export async function setupSnapshot(prepared, enrollment, snapshotId = snapshot) {
  const ciphertext = JSON.stringify(prepared);
  const { connectionId, userId } = enrollment.metadata;
  const stamp = { snapshotId, keyGeneration };
  const account = { connectionId, userId };
  const digest = await fingerprint(ciphertext);
  const record = { ...account, ...stamp, digest, enrollment, active: true };
  let committed;
  let consumed = false;
  const live = (id, s, d) =>
    !!committed &&
    record.active &&
    id === connectionId &&
    s.snapshotId === record.snapshotId &&
    s.keyGeneration === record.keyGeneration &&
    d === record.digest;
  const control = {
    async pending() {
      return consumed ? null : structuredClone(record);
    },
    async commit(id, s, d, data) {
      if (
        consumed ||
        id !== connectionId ||
        s.snapshotId !== snapshotId ||
        s.keyGeneration !== keyGeneration ||
        d !== digest ||
        !record.active
      )
        return false;
      consumed = true;
      committed = { ...record, ciphertext: data };
      return true;
    },
    async current(id) {
      return live(id, stamp, digest) ? structuredClone(committed) : null;
    },
    async confirm(id, s, d) {
      return live(id, s, d);
    },
  };
  const stage = (data = ciphertext) => publish(control, openSnapshot, connectionId, stamp, data);
  const send = (raw, assertion) => exchange(control, openSnapshot, raw, assertion, () => now);
  const client = createClient({ ...account, exchange: send });
  return { stamp, account, client, send, control, record, stage, ciphertext };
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
