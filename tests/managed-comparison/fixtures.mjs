// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
import assert from "node:assert/strict";
import { openSnapshot } from "recludat/.build/bw_client.js";
import { seal } from "recludat/workers/protection.mjs";
import { confirm, pull } from "recludat/workers/sync/session.mjs";
import { binding, connectionId } from "recludat/workers/ticket.mjs";
import { activate } from "recludat/workers/vault/account.mjs";
import { database, setup } from "recludat/tests/registered.mjs";
import { rawFixture, repeatCipher } from "recludat/tests/fixtures.mjs";
import { compare } from "recludat/tests/setup.mjs";

globalThis.fetch = () => {
  throw new Error("external fetch forbidden");
};

// Mirror tests/registered.test.mjs with two in-memory SQLite stores.
// The registered enrollment and all provider replies use synthetic data.
export async function register(t, enrollment, size, eligible) {
  const sync = await setup(t, "uri-totp");
  const store = database(t, "vault");
  const publicKey = await store.begin(store.status().id, sync.ticket);
  await sync.activate();
  const payload = await seal(publicKey, "vault", binding(sync.ticket, "stage"), {
    enrollment: {
      ...enrollment,
      profile: sync.session.profile,
      metadata: { ...enrollment.metadata, connectionId },
    },
    digest: sync.digest,
  });
  const source = {
    pull: (...args) => pull(sync.store, ...args),
    confirm: (...args) => confirm(sync.store, ...args),
  };
  assert.equal(await activate(store, source, openSnapshot, sync.id, payload), true);
  const session = { connectionId, userId: sync.session.userId, keyGeneration: sync.id };
  const never = rawFixture("never").sync.ciphers[0];
  sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, size).ciphers.map((cipher, i) =>
    i < eligible ? cipher : { ...never, id: cipher.id },
  );
  return { session, sync, store, source };
}

export async function runCases(cases, sample) {
  await compare("uri-totp", async ({ enrollment, local }) => {
    for (const parameters of cases) {
      const cleanup = [];
      try {
        const counters = await sample(
          { after: (f) => cleanup.unshift(f) },
          enrollment,
          parameters,
          local,
        );
        console.log(JSON.stringify(counters));
      } finally {
        delete globalThis.compareDocument;
        for (const release of cleanup) release();
      }
    }
  });
}
