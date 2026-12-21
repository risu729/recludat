// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
import assert from "node:assert/strict";
import { openSnapshot } from "recludat/.build/bw_client.js";
import { createClient } from "recludat/packages/client/src/index.ts";
import { connectionId } from "recludat/workers/ticket.mjs";
import { exchangeManaged, scanManaged } from "recludat/workers/vault/managed.mjs";
import { origin, page } from "recludat/tests/fixtures.mjs";
import { fixtureRegex, makeBackend, password } from "recludat/tests/managed.mjs";
import { siteAccount } from "pateat/apps/extension/src/login/runtime/choice-save";
import { admitCatalog } from "pateat/apps/extension/src/vault/recludat-catalog";
import { createRecludatSession } from "pateat/apps/extension/src/vault/recludat-session";

import { register, runCases } from "./fixtures.mjs";

async function trial(t, enrollment, { size, count, reuse = true, interrupt }) {
  const { session, sync, store, source } = await register(t, enrollment, size, count);
  const { context } = makeBackend({}, session);
  const stats = () => ({ offsets: [], scans: 0, unchanged: 0, fields: 0, opened: 0 });
  let metrics = stats();
  let latest;
  let interrupted = false;
  sync.calls.length = 0;
  const deps = {
    store,
    source,
    openSnapshot(raw, ...args) {
      metrics.opened++;
      return openSnapshot(raw, ...args);
    },
  };
  async function scan(previous, signal) {
    if (interrupt && !interrupted && metrics.fields === 1) {
      interrupted = true;
      if (interrupt === "revoke") sync.store.revoke(sync.id);
      if (interrupt === "snapshot") sync.raw.sync.ciphers = [];
      if (interrupt === "navigation") context.documentId = context.topDocumentId = "another";
      if (interrupt === "quarantine") context.quarantinedItemIds = [sync.raw.sync.ciphers[1].id];
    }
    metrics.scans++;
    const result = await scanManaged(deps, session, previous, (send) =>
      createClient({
        ...session,
        exchange(raw, assertion) {
          metrics.offsets.push(JSON.parse(raw).action.offset);
          return send(raw, assertion);
        },
      }).catalog(signal),
    );
    if (result.kind === "catalog") latest = result;
    else metrics.unchanged++;
    return result;
  }
  function selection(revision) {
    return createClient({
      ...session,
      exchange(raw, input) {
        const { action } = JSON.parse(raw);
        assert.equal(action.op, "field");
        assert.equal(action.slot, "login.username");
        metrics.fields++;
        return exchangeManaged(deps, session, revision, raw, input);
      },
    });
  }

  const account = { ...session, server: "cloud-us" };
  const managed = createRecludatSession({ ...account, scan, selection });
  t.after(() => managed.close());
  // Control: the same selector and registered operations, requesting every page afresh.
  const client = {
    async catalog(signal) {
      return (await scan(null, signal)).catalog;
    },
    field(...args) {
      return selection(latest.revision).field(...args);
    },
  };
  const legacy = makeBackend(client, session);
  const backend = reuse
    ? managed.backend({ current: async () => structuredClone(context), regex: fixtureRegex })
    : legacy.backend;
  const result = await backend.candidates(password);
  assert.equal(result.kind, "ready");
  assert.equal(result.choices.length, count);
  assert.equal(result.preferred, undefined);
  const { catalog } = admitCatalog(latest.catalog, account, context);
  const candidates = result.choices.map(({ id }) => ({ connectionId, itemId: id }));
  const cold = { ...metrics, sync: sync.calls.length };
  assert.equal(cold.scans, 1);
  assert.equal(cold.sync, 1);
  assert.equal(cold.opened, 1);
  assert.deepEqual(
    cold.offsets,
    Array.from({ length: Math.ceil(size / 64) }, (_, i) => i * 64),
  );

  let messages = 0;
  let received = 0;
  let distinct = 0;
  let retained;
  globalThis.compareDocument = (_tab, message) => {
    messages++;
    assert.equal(message.type, "login.site.account");
    received = message.usernames.length;
    distinct = new Set(message.usernames).size;
    assert.ok(message.usernames.every(Boolean));
    retained = message.usernames;
    return { ok: false, spent: true };
  };
  metrics = stats();
  sync.calls.length = 0;
  const selected = await siteAccount(
    { fields: backend.loginField },
    { ok: true, snapshot: { settings: context.settings }, catalog },
    {
      document: { tabId: 1, frameId: 0, documentId: "first", origin },
      path: new URL(page).pathname,
      token: "synthetic",
    },
    candidates,
    [{}],
  );
  assert.equal(selected, undefined);
  const warm = {
    scans: metrics.scans,
    unchanged: metrics.unchanged,
    pages: metrics.offsets.length,
    fields: metrics.fields,
    opened: metrics.opened,
    sync: sync.calls.length,
    messages,
    received,
    distinct,
    cleared: !retained || retained.every((s) => s === ""),
  };
  // With no message this historical flag is vacuously true.
  assert.ok(warm.cleared);
  if (interrupt) {
    assert(interrupted);
    assert.equal(warm.fields, 1);
    assert.equal(messages, 0);
  } else {
    const expected = count <= 32 ? count : 0;
    assert.equal(warm.fields, expected);
    assert.equal(warm.scans, 2 * expected);
    assert.equal(warm.pages, reuse ? 0 : 2 * expected * Math.ceil(size / 64));
    assert.equal(warm.unchanged, reuse ? 2 * expected : 0);
    assert.equal(warm.opened, reuse ? expected : 3 * expected);
    assert.equal(warm.sync, 3 * expected);
    assert.equal(messages, Number(expected > 0));
    assert.equal(received, expected);
    assert.equal(distinct, Number(expected > 0));
  }
  return { size, count, reuse, interrupt, cold, warm };
}

const cases = [
  { size: 129, count: 32, reuse: false },
  { size: 129, count: 32 },
  { size: 129, count: 2 },
  { size: 129, count: 33 },
  ...["revoke", "snapshot", "navigation", "quarantine"].map((interrupt) => ({
    size: 2,
    count: 2,
    interrupt,
  })),
];
await runCases(cases, trial);
