import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createClient, initSync } from "../packages/client/src/index.ts";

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
function pages(total, adjust = () => {}, size = 64) {
  const calls = [];
  const client = createClient({
    ...account,
    exchange: async (raw) => {
      const { v, id, connectionId, userId, action, stamp: requested } = JSON.parse(raw);
      const { offset } = action;
      calls.push({ offset, requested });
      const items = Array.from({ length: Math.min(size, total - offset) }, (_, index) =>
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
test("The client accepts up to 1,000 items in one page", async () => {
  const full = pages(1001, undefined, 1000);
  assert.equal((await full.client.catalog()).items.length, 1001);
  assert.deepEqual(full.calls, [
    { offset: 0, requested: null },
    { offset: 1000, requested: stamp },
  ]);
  const over = pages(1001, undefined, 1001);
  await assert.rejects(over.client.catalog(), /^Error: unavailable$/u);
  assert.equal(over.calls.length, 1);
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
    [64, (reply) => reply.result.items.push(item(64))],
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

test("A group of usernames is complete, ordered and validated per request, or refused", async () => {
  const snapshot = { ...account, ...stamp };
  const items = ["item-0", "item-1"];
  const calls = [];
  function group(adjust = (replies) => replies, signal) {
    return createClient({
      ...account,
      exchange: () => assert.fail("The single exchange must stay unused"),
      async exchangeUsernames(raws) {
        const requests = raws.map((raw) => JSON.parse(raw));
        calls.push(requests);
        const replies = requests.map(({ v, id, action, stamp: requested }) => ({
          v,
          id,
          ...account,
          stamp: requested,
          result: { kind: "text", value: "user of " + action.item },
        }));
        return adjust(replies)?.map((reply) => JSON.stringify(reply));
      },
    }).usernames(snapshot, items, signal);
  }
  assert.deepEqual(await group(), [
    { kind: "text", value: "user of item-0" },
    { kind: "text", value: "user of item-1" },
  ]);
  const [requests] = calls;
  assert.deepEqual(
    requests.map(({ action }) => action),
    items.map((item) => ({ op: "field", item, slot: "login.username", code: false })),
  );
  assert.notEqual(requests[0].id, requests[1].id);
  const abort = new AbortController();
  for (const adjust of [
    () => null,
    (replies) => replies.slice(1),
    (replies) => [...replies, replies[0]],
    (replies) => replies.toReversed(),
    ([first, second]) => [first, { ...second, stamp: { ...stamp, snapshotId: "other" } }],
    ([first, second]) => [first, { ...second, userId: "other" }],
    ([first, second]) => [first, { ...second, result: { kind: "boolean", checked: true } }],
    ([first, second]) => [
      first,
      { ...second, result: { kind: "text", value: "a".repeat(2 ** 20 + 1) } },
    ],
    (replies) => {
      abort.abort();
      return replies;
    },
  ])
    await assert.rejects(group(adjust, abort.signal), /^Error: unavailable$/u);
  const count = calls.length;
  await assert.rejects(group(undefined, abort.signal), /^Error: unavailable$/u);
  assert.equal(calls.length, count);
  const single = createClient({ ...account, exchange: () => assert.fail("Unused") });
  await assert.rejects(single.usernames(snapshot, items), /^Error: unavailable$/u);
  await assert.rejects(single.usernames({ ...snapshot, userId: "x" }, items), /unavailable/u);
});
