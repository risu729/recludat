import assert from "node:assert/strict";
import { openSnapshot } from "../.build/bw_client.js";
import { createClient } from "../packages/client/src/index.ts";
import { seal } from "../workers/protection.mjs";
import { confirm, pull } from "../workers/sync/session.mjs";
import { binding, connectionId } from "../workers/ticket.mjs";
import { activate } from "../workers/vault/account.mjs";
import { exchangeManaged, scanManaged, usernamesManaged } from "../workers/vault/managed.mjs";
import { database, setup } from "./registered.mjs";

// Use both protected SQLite stores, the actual Sync and Vault operations
// and the packaged client's wire validator. Only the upstream is synthetic.
export async function register(t, name, enrollment) {
  const sync = await setup(t, name);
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
  const opened = [];
  const deps = {
    store,
    source,
    openSnapshot(raw, ...args) {
      opened.push(JSON.parse(raw).ciphers.length);
      return openSnapshot(raw, ...args);
    },
  };
  sync.calls.length = 0;
  const offsets = [];
  function consume(send) {
    return createClient({
      ...session,
      exchange(raw, assertion) {
        offsets.push(JSON.parse(raw).action.offset);
        return send(raw, assertion);
      },
    }).catalog();
  }
  const scan = (previous = null, reader = consume) => scanManaged(deps, session, previous, reader);
  const selection = (revision) =>
    createClient({
      ...session,
      exchange: (raw, input) => exchangeManaged(deps, session, revision, raw, input),
      exchangeUsernames: (raws) => usernamesManaged(deps, session, revision, raws),
    });
  const field = ({ catalog, revision }, slot = "login.password") =>
    selection(revision).field(catalog, catalog.items.at(-1).id, slot, slot === "login.totp-code");
  return { sync, session, deps, opened, offsets, consume, scan, selection, field };
}
