import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { initSync } from "../.build/credential_client.js";
import { createClient } from "../client/connection.mjs";

initSync({ module: new WebAssembly.Module(readFileSync(".build/credential_client_bg.wasm")) });

const account = { connectionId: "local", userId: "fixture" };
const stamp = { snapshotId: "current", keyGeneration: "epoch" };
const context = { defaultMatch: 0, equivalentDomains: [] };
function item(index) {
  return {
    id: "item-" + index,
    name: "Sample",
    type: 1,
    folder: null,
    collections: [],
    inactive: false,
    reprompt: false,
    username: true,
    password: true,
    totp: false,
    fields: [],
    uris: [],
    credentials: [],
    evidence: null,
    revisionDate: null,
  };
}
function pages(total, adjust = () => {}) {
  const calls = [];
  const client = createClient({
    ...account,
    exchange: async (raw) => {
      const { v, id, connectionId, userId, action, stamp: requested } = JSON.parse(raw);
      const { offset } = action;
      calls.push({ offset, requested });
      const items = Array.from({ length: Math.min(64, total - offset) }, (_, index) =>
        item(index + offset),
      );
      const reply = {
        v,
        id,
        connectionId,
        userId,
        stamp: { ...stamp },
        result: { kind: "page", offset, total, items, uriContext: { ...context } },
      };
      adjust(reply, offset);
      return JSON.stringify(reply);
    },
  });
  return { client, calls };
}
test("The client accepts an empty catalog and assembles all pages from one generation", async () => {
  assert.deepEqual(await pages(0).client.catalog(), {
    ...account,
    ...stamp,
    items: [],
    uriContext: context,
  });
  const { client, calls } = pages(129);
  assert.deepEqual(await client.catalog(), {
    ...account,
    ...stamp,
    items: Array.from({ length: 129 }, (_, i) => item(i)),
    uriContext: context,
  });
  assert.deepEqual(calls, [
    { offset: 0, requested: null },
    { offset: 64, requested: stamp },
    { offset: 128, requested: stamp },
  ]);
});
test("Invalid envelope, duplicate, partial or changed pages never yield a partial selection", async () => {
  for (const change of [
    (reply) => {
      reply.v = 2;
    },
    (reply) => {
      reply.id = "different";
    },
    (reply) => {
      reply.userId = "other";
    },
    (reply) => {
      reply.connectionId = "other";
    },
    (reply) => {
      reply.stamp.snapshotId = "old";
    },
    (reply) => {
      reply.stamp.keyGeneration = "next";
    },
    (reply) => {
      reply.result.offset++;
    },
    (reply) => {
      reply.result.total++;
    },
    (reply) => {
      reply.result.items = [];
    },
    (reply) => {
      reply.result.items[0].id = "ITEM-0";
    },
    (reply) => {
      reply.result.uriContext.defaultMatch = 1;
    },
    (reply) => {
      reply.result.items[0].type = 5;
    },
    (reply) => {
      reply.result.items[0].unexpected = "test";
    },
    (reply) => {
      reply.result.items[0].fields = [
        { name: "private", type: 0, linkedId: null, code: false, value: "redacted" },
      ];
    },
  ]) {
    const { client, calls } = pages(65, (reply, offset) => {
      if (offset > 0) change(reply);
    });
    await assert.rejects(client.catalog(), /^Error: unavailable$/u);
    assert.equal(calls.length, 2);
  }
  for (const [total, adjust] of [
    [10001, () => {}],
    [65, (reply) => reply.result.items.push(item(64))],
  ]) {
    const { client, calls } = pages(total, adjust);
    await assert.rejects(client.catalog());
    assert.equal(calls.length, 1);
  }
});
test("Transport failures and cancellation expose only the same public error", async () => {
  for (const exchange of [
    async () => {
      throw new Error("provider diagnostic");
    },
    async () => null,
    async () => "{",
    async () => " ".repeat(2 ** 21 + 1),
  ]) {
    const client = createClient({ ...account, exchange });
    await assert.rejects(client.catalog(), /^Error: unavailable$/u);
  }
  let calls = 0;
  const abort = new AbortController();
  const client = createClient({
    ...account,
    exchange: async (raw) => {
      calls++;
      const { id } = JSON.parse(raw);
      abort.abort();
      return JSON.stringify({
        v: 1,
        id,
        ...account,
        stamp,
        result: { kind: "text", value: "discard" },
      });
    },
  });
  const field = () =>
    client.field({ ...account, ...stamp }, "item-0", "login.username", false, abort.signal);
  await assert.rejects(field(), /^Error: unavailable$/u);
  await assert.rejects(field(), /^Error: unavailable$/u);
  assert.equal(calls, 1);
});
