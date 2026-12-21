// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
// One comparison inside a synthetic, single-process host. It has no service binding.
import { createClient } from "recludat/packages/client/src/index.ts";
import { connectionId } from "recludat/workers/ticket.mjs";
import { prepareTrial } from "recludat/workers/vault/managed.mjs";
import { canonicalJson } from "@pateat/contracts";
import { admitField } from "pateat/apps/extension/src/vault/recludat-fields";
import { acceptReply } from "recludat/.build/credential_client.js";
import { readField } from "recludat/workers/provider.mjs";
import {
  encodeReply,
  exchange,
  openVerified,
  parseRequest,
} from "recludat/workers/vault/operations.mjs";
import { sameStamp } from "recludat/workers/wire.mjs";

export const username = "login.username";
export const requireMatch = (ok) => {
  if (!ok) throw new Error("unavailable");
};
export const equal = (a, b) => canonicalJson(a) === canonicalJson(b);

function verifyRequest(raw, session, stamp, grant) {
  const { request } = parseRequest(raw);
  requireMatch(request.connectionId === session.connectionId && request.userId === session.userId);
  sameStamp(request.stamp, stamp);
  const { action } = request;
  requireMatch(
    action.op === "field" &&
      action.item === grant.id &&
      action.slot === username &&
      action.code === false,
  );
  return request;
}

// This simulated Vault accepts a one-use ordered plan issued by this one
// comparison. The ordinary registered exchange, RPC and grants do not change.
async function compareBatch({
  deps,
  session,
  revision,
  guard,
  metrics,
  plan,
  commands,
  mode,
  intervene,
}) {
  guard();
  requireMatch(plan.length > 0 && plan.length <= 32 && commands.length === plan.length);
  requireMatch(new Set(plan.map((g) => g.id)).size === plan.length);
  const requests = plan.map((grant, i) => verifyRequest(commands[i], session, revision, grant));
  requireMatch(new Set(requests.map((r) => r.id)).size === requests.length);
  async function fresh() {
    guard();
    const account = await prepareTrial(deps, session, revision, false);
    guard();
    if (!account.unchanged) metrics.providerChanged = true;
    requireMatch(account.unchanged && equal(revision, account.revision));
    return account;
  }
  async function confirmBoth({ control, stamp, record }) {
    requireMatch(await control.confirm(connectionId, stamp, record.digest));
    guard();
  }
  const start = await fresh();
  await confirmBoth(start);
  const replies = [];
  let provider;
  let complete = false;
  try {
    if (mode === "selected") {
      // Restrict input to the WASM SDK after the normal envelope verification
      // and full-account admission. Reject missing, duplicate or reordered IDs.
      const { provider: bounded } = await openVerified(
        (raw, ...args) => {
          const input = JSON.parse(raw);
          const index = new Map(input.ciphers.map((c) => [c.id, c]));
          requireMatch(index.size === input.ciphers.length);
          input.ciphers = plan.map((g) => index.get(g.id));
          requireMatch(input.ciphers.every(Boolean));
          return deps.openSnapshot(JSON.stringify(input), ...args);
        },
        start.record,
        start.record.ciphertext,
      );
      provider = bounded;
      requireMatch(provider.securityVersion === start.record.enrollment.metadata.securityVersion);
      requireMatch(provider.items.length === plan.length);
      requireMatch(
        provider.items.every(
          (item, i) => item.id === plan[i].id && item.type === 1 && !item.inactive && item.username,
        ),
      );
    }
    for (const [i, request] of requests.entries()) {
      guard();
      await confirmBoth(start);
      if (i === 1) await intervene("second");
      guard();
      if (provider) {
        const result = await readField(provider, plan[i].id, username, false, Date.now());
        replies.push(encodeReply(request, start.stamp, result));
        await confirmBoth(start);
      } else {
        replies.push(await exchange(start.control, deps.openSnapshot, commands[i]));
      }
      metrics.reads++;
      requireMatch(replies.reduce((sum, x) => sum + Buffer.byteLength(x), 0) <= 2 * 1024 * 1024);
      guard();
    }
    provider?.close();
    provider = undefined;
    await intervene("before-final", start);
    guard();
    // A second authenticated pull is essential. A local version check alone
    // cannot see a provider change made while reading the selected fields.
    const end = await fresh();
    requireMatch(start.record.digest === end.record.digest);
    await confirmBoth(end);
    await intervene("after-final", replies);
    guard();
    await confirmBoth(start);
    requireMatch(replies.length === requests.length);
    for (const [i, response] of replies.entries()) {
      acceptReply(commands[i], response);
      const parsed = JSON.parse(response);
      admitField(parsed.result, { kind: "field", expected: "text", slot: username }, Date.now());
    }
    guard();
    complete = true;
    return { replies, confirm: () => confirmBoth(end) };
  } finally {
    provider?.close();
    if (!complete) replies.fill("");
  }
}

// Buffer the existing client's *requests*, not field values. Each promise
// stays pending until every authorized reply has passed the final fresh read.
export async function requestAll(options) {
  const { session, revision, plan, guard, intervene, metrics } = options;
  const pending = [];
  const commands = [];
  const client = createClient({
    ...session,
    exchange(raw) {
      const gate = Promise.withResolvers();
      commands.push(raw);
      pending.push(gate);
      return gate.promise;
    },
  });
  const stamp = {
    connectionId,
    userId: session.userId,
    snapshotId: revision.snapshotId,
    keyGeneration: revision.keyGeneration,
  };
  const results = Promise.allSettled(
    plan.map((grant) => client.field(stamp, grant.id, username, false)),
  );
  let response;
  try {
    await intervene("requests", commands);
    guard();
    metrics.batches++;
    response = await compareBatch({ ...options, commands });
    await intervene("host");
    guard();
    metrics.hostReplies = pending.length;
    for (const [i, gate] of pending.entries()) gate.resolve(response.replies[i]);
    const all = await results;
    guard();
    requireMatch(all.every((r) => r.status === "fulfilled"));
    const values = all.map(
      (r) =>
        admitField(r.value, { kind: "field", slot: username, expected: "text" }, Date.now()).value,
    );
    return { values, confirm: response.confirm };
  } finally {
    for (const gate of pending) gate.resolve(null);
    response?.replies.fill("");
    commands.fill("");
  }
}
