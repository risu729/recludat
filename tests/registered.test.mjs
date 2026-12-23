import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { openSnapshot } from "../.build/bw_client.js";
import { createClient } from "../packages/client/src/index.ts";
import { seal } from "../workers/protection.mjs";
import { confirm, pull } from "../workers/sync/session.mjs";
import { binding, connectionId } from "../workers/ticket.mjs";
import { activate, readAccount } from "../workers/vault/account.mjs";
import { exchangeManaged, scanManaged, usernamesManaged } from "../workers/vault/managed.mjs";
import { catalogPages } from "../workers/vault/operations.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { assertion, makeBackend, password, unavailable as blocked } from "./managed.mjs";
import { database, setup } from "./registered.mjs";
import { compare } from "./setup.mjs";

const unavailable = { name: "Error", message: "unavailable" };

// Use both protected SQLite stores, the actual Sync and Vault operations
// and the packaged client's wire validator. Only the upstream is synthetic.
async function register(t, name, enrollment) {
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

test("A registered scan verifies once for three pages and rechecks a held revision without reopening it", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const { sync, opened, offsets, scan, field } = await register(t, "uri-totp", enrollment);
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync).ciphers;
    const first = await scan();
    assert.equal(first.kind, "catalog");
    assert.deepEqual(
      first.catalog.items.map(({ id }) => id),
      sync.raw.sync.ciphers.map(({ id }) => id),
    );
    assert.deepEqual(offsets, [0, 64, 128]);
    assert.deepEqual(opened, [129]);
    assert.deepEqual(sync.calls, ["sync"]);
    assert.deepEqual(await scan(first.revision), { kind: "unchanged", revision: first.revision });
    assert.deepEqual(offsets, [0, 64, 128]);
    assert.deepEqual(opened, [129]);
    assert.deepEqual(sync.calls, ["sync", "sync"]);
    const cold = await scan();
    assert.deepEqual(cold, first);
    assert.deepEqual(opened, [129, 129]);
    const secret = await field(first);
    assert.ok(secret.value === local.items[0].login.password);
    const before = Date.now();
    t.mock.method(Date, "now", () => before);
    const otp = await field(first, "login.totp-code");
    assert.equal(otp.kind, "otp");
    assert.ok(otp.validUntilMs > before);
    assert.deepEqual(opened, [129, 129, 1, 1]);
    assert.deepEqual(sync.calls, Array(5).fill("sync"));
  }));

const usernames = ({ selection }, { catalog, revision }, items = catalog.items) =>
  selection(revision).usernames(
    catalog,
    items.map(({ id }) => id),
  );

test("Thirty-two usernames need two provider reads and open only the selected ciphers", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const account = await register(t, "uri-totp", enrollment);
    const { sync, scan, opened, selection } = account;
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 40).ciphers;
    const first = await scan();
    sync.calls.length = 0;
    opened.length = 0;
    // The caller's order holds, whatever the order in the account.
    const items = first.catalog.items.slice(0, 32).reverse();
    const answers = await usernames(account, first, items);
    assert.deepEqual(
      answers,
      items.map(() => ({ kind: "text", value: local.items[0].login.username })),
    );
    assert.deepEqual(sync.calls, ["sync", "sync"]);
    assert.deepEqual(opened, [32]);
    const { items: all } = first.catalog;
    const client = selection(first.revision);
    for (const ids of [
      [],
      all.slice(0, 33).map(({ id }) => id),
      [all[0].id, all[0].id],
      [all[0].id, crypto.randomUUID()],
    ])
      await assert.rejects(client.usernames(first.catalog, ids), unavailable);
  }));

test("A group of usernames refuses every other request", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { deps, session, sync, scan } = await register(t, "uri-totp", enrollment);
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 2).ciphers;
    const { catalog, revision } = await scan();
    sync.calls.length = 0;
    const [one, two] = catalog.items;
    const { snapshotId, keyGeneration } = catalog;
    const request = (item, changes = {}, action = {}) => ({
      v: 1,
      id: crypto.randomUUID(),
      connectionId,
      userId: session.userId,
      stamp: { snapshotId, keyGeneration },
      action: { op: "field", item: item.id, slot: "login.username", code: false, ...action },
      ...changes,
    });
    const good = request(one);
    const ask = (requests, held = revision, caller = session) =>
      usernamesManaged(
        deps,
        caller,
        held,
        requests.map((entry) => JSON.stringify(entry)),
      );
    for (const other of [
      request(two, {}, { slot: "login.password" }),
      request(two, {}, { slot: "custom.0" }),
      request(two, {}, { slot: "login.totp-code", code: true }),
      request(two, {}, { code: true }),
      request(two, { action: { op: "catalog", offset: 0 }, stamp: null }),
      request(two, { action: { op: "assertion", item: two.id, credential: "x" } }),
      request(two, { id: good.id }),
      request(two, { userId: crypto.randomUUID() }),
      request(two, { connectionId: "other" }),
      request(two, { stamp: { snapshotId: crypto.randomUUID(), keyGeneration } }),
      request(two, { stamp: { snapshotId, keyGeneration: crypto.randomUUID() } }),
      request(one),
    ])
      await assert.rejects(ask([good, other]), unavailable);
    await assert.rejects(ask([good], null), unavailable);
    await assert.rejects(
      usernamesManaged(deps, session, revision, JSON.stringify(good)),
      unavailable,
    );
    assert.equal(sync.calls.length, 0);
    await assert.rejects(ask([good], { ...revision, content: "0".repeat(64) }), unavailable);
    await assert.rejects(
      ask([good], revision, { ...session, keyGeneration: crypto.randomUUID() }),
      unavailable,
    );
    assert.equal((await ask([good, request(two)])).length, 2);
    // Thirty-three valid requests, sent without the client's own limit.
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 33).ciphers;
    const larger = await scan(revision);
    const { snapshotId: next } = larger.revision;
    const every = larger.catalog.items.map((entry) =>
      request(entry, { stamp: { snapshotId: next, keyGeneration } }),
    );
    assert.equal(every.length, 33);
    await assert.rejects(ask(every, larger.revision), unavailable);
    assert.equal((await ask(every.slice(1), larger.revision)).length, 32);
    // The account changes before the first read of a held selection.
    sync.raw.sync.ciphers.pop();
    await assert.rejects(ask(every.slice(1, 3), larger.revision), unavailable);
  }));

test("A change, outage or revocation before the second read withholds every username", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await register(t, "uri-totp", enrollment);
    const { deps, sync, scan } = account;
    const original = repeatCipher(sync.raw.sync, 3).ciphers;
    const { source, openSnapshot: open } = deps;
    let live = 0;
    const { fetch } = sync.store;
    for (const late of [
      // An item that the group does not contain.
      () => sync.raw.sync.ciphers.pop(),
      () => {
        sync.store.fetch = async () => new Response(null, { status: 503 });
      },
      () => {
        deps.source = { ...source, confirm: async () => false };
      },
      () => sync.store.revoke(sync.id),
    ]) {
      sync.raw.sync.ciphers = [...original];
      sync.store.fetch = fetch;
      deps.source = source;
      deps.openSnapshot = open;
      const first = await scan();
      const items = first.catalog.items.slice(0, 2);
      assert.equal((await usernames(account, first, items)).length, 2);
      deps.openSnapshot = async (...args) => {
        const provider = await open(...args);
        const free = provider.free.bind(provider);
        live++;
        provider.free = () => {
          live--;
          free();
        };
        late();
        return provider;
      };
      await assert.rejects(usernames(account, first, items), unavailable);
      assert.equal(live, 0);
    }
  }));

test("A managed session cannot cross users, connections, enrollment generations or revision contents", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { deps, session, scan, sync, field, selection, consume } = await register(
      t,
      "uri-totp",
      enrollment,
    );
    for (const patch of [
      { userId: crypto.randomUUID() },
      { keyGeneration: crypto.randomUUID() },
      { connectionId: "another" },
      { consumer: "recludat-mcp" },
    ]) {
      await assert.rejects(scanManaged(deps, { ...session, ...patch }, null, consume), unavailable);
    }
    assert.equal(sync.calls.length, 0);
    const first = await scan();
    for (const patch of [{ userId: crypto.randomUUID() }, { connectionId: "other" }]) {
      const raw = JSON.stringify({
        v: 1,
        id: crypto.randomUUID(),
        connectionId,
        userId: session.userId,
        ...patch,
        stamp: { keyGeneration: session.keyGeneration, snapshotId: first.revision.snapshotId },
        action: {
          op: "field",
          item: first.catalog.items[0].id,
          slot: "login.password",
          code: false,
        },
      });
      await assert.rejects(exchangeManaged(deps, session, first.revision, raw), unavailable);
    }
    assert.deepEqual(sync.calls, ["sync"]);
    for (const patch of [
      { keyGeneration: crypto.randomUUID() },
      { content: "0".repeat(64) },
      { content: null },
      { op: "catalog" },
    ]) {
      const revision = { ...first.revision, ...patch };
      await assert.rejects(scan(revision), unavailable);
      await assert.rejects(field({ ...first, revision }), unavailable);
    }
    await assert.rejects(selection(first.revision).catalog(), unavailable);
    await assert.rejects(field({ ...first, revision: null }), unavailable);
    const original = sync.raw.sync.ciphers;
    sync.raw.sync.ciphers = [];
    const empty = await scan(first.revision);
    assert.equal(empty.catalog.items.length, 0);
    assert.notEqual(empty.revision.snapshotId, first.revision.snapshotId);
    await assert.rejects(field(first), unavailable);
    assert.equal((await scan(empty.revision)).kind, "unchanged");
    sync.raw.sync.ciphers = original;
    await assert.rejects(field(first), unavailable);
    const restored = await scan(empty.revision);
    assert.equal(restored.catalog.items.length, 1);
    assert.notEqual(restored.revision.snapshotId, first.revision.snapshotId);
    await assert.rejects(field(first), unavailable);
  }));

test("An incomplete account advances the generation for management but supplies no managed choices", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, scan, field, deps, offsets } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    sync.raw.sync.ciphers.push({
      object: "cipherDetails",
      id: crypto.randomUUID(),
      name: sync.raw.sync.ciphers[0].name,
      organizationId: null,
      folderId: null,
      type: 99,
    });
    await assert.rejects(scan(first.revision), unavailable);
    await assert.rejects(scan(), unavailable);
    assert.deepEqual(offsets, [0]);
    const result = await readAccount(deps.store, deps.source, openSnapshot, {
      op: "items",
      snapshot: null,
      offset: 0,
    });
    assert.equal(result.unsupportedCount, 1);
    assert.equal(result.items.length, 1);
    sync.raw.sync.ciphers.pop();
    await assert.rejects(field(first), unavailable);
    const restored = await scan(first.revision);
    assert.equal(restored.kind, "catalog");
    assert.notEqual(restored.revision.snapshotId, first.revision.snapshotId);
  }));

test("A failed sync, failed confirmation or Vault revoke withholds a result even after selection", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { deps, scan, field, sync, opened } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const { source } = deps;
    const fetch = sync.store.fetch;
    sync.store.fetch = async () => new Response(null, { status: 503 });
    await assert.rejects(scan(first.revision), unavailable);
    await assert.rejects(field(first), unavailable);
    sync.store.fetch = fetch;
    const confirm = source.confirm;
    source.confirm = async () => false;
    await assert.rejects(scan(first.revision), unavailable);
    await assert.rejects(field(first), unavailable);
    assert.deepEqual(opened, [1, 1]);
    source.confirm = async (...args) => {
      const valid = await confirm(...args);
      deps.store.revoke(sync.id);
      return valid;
    };
    await assert.rejects(field(first), unavailable);
    assert.deepEqual(opened, [1, 1, 1]);
    assert.equal(deps.store.status().phase, "empty");
    await assert.rejects(scan(), unavailable);
  }));

test("Changing the last cipher, revoking Sync or stopping mid-scan yields no usable revision", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, session, offsets, scan, consume } = await register(t, "uri-totp", enrollment);
    const original = sync.raw.sync.ciphers;
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 65).ciphers;
    const first = await scan();
    const last = sync.raw.sync.ciphers.at(-1);
    // Sync orders ciphers by ID. Keep the edited record on the last page.
    last.id = "f0000000-0000-4000-8000-000000000001";
    const changed = await scan(first.revision);
    assert.equal(changed.catalog.items.at(-1).id, last.id);
    assert.notEqual(changed.revision.snapshotId, first.revision.snapshotId);
    const id = crypto.randomUUID();
    const ask = (offset, stamp = null) =>
      JSON.stringify({
        v: 1,
        id,
        connectionId,
        userId: session.userId,
        stamp,
        action: { op: "catalog", offset },
      });
    await assert.rejects(
      scan(null, (send) => send(ask(0))),
      unavailable,
    );
    for (const offset of [0, 63]) {
      await assert.rejects(
        scan(null, async (send) => {
          const { stamp } = JSON.parse(await send(ask(0)));
          await send(ask(offset, offset ? stamp : null));
        }),
        unavailable,
      );
    }
    let retained;
    const result = await scan(null, (send) => {
      retained = send;
      return consume(send);
    });
    assert.equal(result.kind, "catalog");
    await assert.rejects(retained(ask(0)), unavailable);
    sync.raw.sync.ciphers = original;
    await assert.rejects(
      scan(null, async (send) => {
        const catalog = await consume(send);
        sync.store.revoke(sync.id);
        return catalog;
      }),
      unavailable,
    );
    assert.equal(sync.store.status().phase, "empty");
    assert.equal(offsets.at(-1), 0);
  }));

for (const name of ["passkey", "uri-totp"]) {
  test(`The Pateat adapter rechecks a registered ${name} choice and rejects a later change`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { sync, session, scan, selection, offsets } = await register(t, name, enrollment);
      let held;
      // Only the extension-side test host retains a complete accepted catalog.
      const client = {
        async catalog() {
          const result = await scan(held?.revision);
          if (result.kind === "catalog") held = result;
          return held.catalog;
        },
        field(...args) {
          return selection(held.revision).field(...args);
        },
        assertion(...args) {
          return selection(held.revision).assertion(...args);
        },
      };
      const { backend } = makeBackend(client, session);
      const intent = name === "passkey" ? assertion : password;
      const initial = await backend.candidates(intent);
      assert.equal(initial.kind, "ready");
      const selected = await backend.use(initial.preferred);
      assert.equal(selected.kind, name === "passkey" ? "assertion" : "text");
      assert.deepEqual(offsets, [0]);
      const again = await backend.candidates(intent);
      sync.raw.sync.ciphers = [];
      assert.deepEqual(await backend.use(again.preferred), blocked);
      assert.deepEqual(offsets, [0, 0]);
    }));
}

test("An inconsistent Vault row reusing an old generation cannot validate a different catalog", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { deps, sync, scan, field } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const original = sync.raw.sync.ciphers;
    for (const ciphers of [repeatCipher(sync.raw.sync, 2).ciphers, original]) {
      sync.raw.sync.ciphers = ciphers;
      const changed = await scan(first.revision);
      assert.equal(changed.catalog.items.length, ciphers.length);
      // Reusing an ID is invalid both for an edit and for a later restore
      // with the same digest but a different generation from Sync.
      const current = await deps.store.load();
      await deps.store.swap(current, "active", {
        ...current.value,
        snapshotId: first.revision.snapshotId,
      });
      await assert.rejects(scan(first.revision), unavailable);
      await assert.rejects(field(first), unavailable);
    }
  }));

test("A scan must withhold the last page if Sync is revoked between pages", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, session, scan } = await register(t, "uri-totp", enrollment);
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 65).ciphers;
    let received = 0;
    await assert.rejects(
      scan(null, (send) =>
        createClient({
          ...session,
          async exchange(raw) {
            const response = await send(raw);
            received++;
            sync.store.revoke(sync.id);
            return response;
          },
        }).catalog(),
      ),
      unavailable,
    );
    assert.equal(received, 1);
  }));

test("The registered encoder bounds metadata by UTF-8 bytes and refuses an oversized last item", async () => {
  const ciphers = Array.from({ length: 2 }, () => ({ id: crypto.randomUUID() }));
  const items = ciphers.map(({ id }) => ({ id, name: "中".repeat(180_000) }));
  const pages = await catalogPages({ items, ciphers });
  assert.deepEqual(
    pages.map(({ offset, items }) => [offset, items.length]),
    [
      [0, 1],
      [1, 1],
    ],
  );
  items[1].name = "中".repeat(350_000);
  await assert.rejects(catalogPages({ items, ciphers }), unavailable);
});

test("Vault withholds a one-time code if confirmation crosses a time window", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { scan, field, deps } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const { confirm } = deps.source;
    const base = Date.now();
    let now = base;
    t.mock.method(Date, "now", () => now);
    const { period, validUntilMs } = await field(first, "login.totp-code");
    for (const time of [validUntilMs, validUntilMs - period * 1000 - 1]) {
      now = base;
      deps.source.confirm = async (...args) => {
        const valid = await confirm(...args);
        now = time;
        return valid;
      };
      await assert.rejects(field(first, "login.totp-code"), unavailable);
    }
  }));

test("An admitted change retires the old snapshot even if a new item exceeds the page budget", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, scan, field, deps } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const original = sync.raw.sync.ciphers;
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 2).ciphers;
    // Escaping doubles the serialized length. Both ciphertexts still fit
    // the provider's limit for an individual field.
    const last = sync.raw.sync.ciphers.at(-1);
    const key = Uint8Array.fromBase64(enrollment.userKey);
    try {
      last.name = nodeSdk.PureCrypto.symmetric_encrypt_string("\\".repeat(530_000), key);
    } finally {
      key.fill(0);
    }
    last.data = JSON.stringify({ ...JSON.parse(last.data), name: last.name });
    await assert.rejects(scan(first.revision), unavailable);
    assert.notEqual((await deps.store.load()).value.snapshotId, first.revision.snapshotId);
    sync.raw.sync.ciphers = original;
    await assert.rejects(field(first), unavailable);
  }));

for (const interruption of ["open", "confirm", "commit", "lost", "malformed", "rejected"]) {
  test(`An intervening provider edit invalidates a restored selection on ${interruption}`, (t) =>
    compare("uri-totp", async ({ enrollment }) => {
      const { sync, scan, field, deps } = await register(t, "uri-totp", enrollment);
      const first = await scan();
      const original = sync.raw.sync.ciphers;
      sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 2).ciphers;
      const { source, openSnapshot } = deps;
      const { pull, confirm } = source;
      const { fetch } = sync.store;
      let nested;
      if (interruption === "open") {
        deps.openSnapshot = async (...args) => {
          deps.openSnapshot = openSnapshot;
          const opened = await openSnapshot(...args);
          sync.raw.sync.ciphers = original;
          try {
            nested = (await scan(first.revision)).kind;
            return opened;
          } catch (error) {
            opened.free();
            throw error;
          }
        };
      } else if (interruption === "confirm" || interruption === "commit") {
        source.confirm = async (...args) => {
          source.confirm = confirm;
          const before = interruption === "commit" && (await confirm(...args));
          sync.raw.sync.ciphers = original;
          nested = await field(first).then(
            () => "released",
            () => "denied",
          );
          return before || confirm(...args);
        };
      } else if (interruption === "malformed") {
        sync.store.fetch = async () => Response.json({});
      } else if (interruption === "lost") {
        source.pull = async (...args) => {
          await pull(...args);
          throw new Error("unreceived");
        };
      } else {
        deps.openSnapshot = () => {
          throw new Error("SDK failure");
        };
      }
      await assert.rejects(scan(first.revision), unavailable);
      if (interruption === "open") assert.equal(nested, "catalog");
      if (["confirm", "commit"].includes(interruption)) assert.equal(nested, "denied");
      source.pull = pull;
      sync.store.fetch = fetch;
      deps.openSnapshot = openSnapshot;
      sync.raw.sync.ciphers = original;
      await assert.rejects(field(first), unavailable);
      const restored = await scan(first.revision);
      assert.equal(restored.kind, "catalog");
      assert.notEqual(restored.revision.snapshotId, first.revision.snapshotId);
    }));
}

test("Concurrent identical reads, provider recovery and token rotation preserve the data generation", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, scan, deps, opened } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const { confirm } = deps.source;
    let nested;
    deps.source.confirm = async (...args) => {
      deps.source.confirm = confirm;
      nested = await scan(first.revision);
      return confirm(...args);
    };
    const same = { kind: "unchanged", revision: first.revision };
    assert.deepEqual(await scan(first.revision), same);
    assert.deepEqual(nested, same);
    const fetch = sync.store.fetch;
    sync.store.fetch = async () => new Response(null, { status: 503 });
    await assert.rejects(scan(first.revision), unavailable);
    sync.store.fetch = fetch;
    const prior = await sync.store.load();
    prior.value.session.expiresAt = Date.now() + 10_000;
    await sync.store.swap(prior, "active", prior.value);
    assert.deepEqual(await scan(first.revision), same);
    assert.deepEqual(sync.calls.slice(-2), ["refresh", "sync"]);
    assert.deepEqual(opened, [1]);
  }));

test("Only management can read unversioned rows during rollout and a pinned record rejects downgrade", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, deps, scan, consume, session } = await register(t, "uri-totp", enrollment);
    for (const store of [sync.store, deps.store]) {
      const prior = await store.load();
      delete prior.value.sourceId;
      await store.swap(prior, "active", prior.value);
    }
    const legacy = {
      pull: (id) => pull(sync.store, id),
      confirm: (id, digest) => confirm(sync.store, id, digest),
    };
    const read = (source) =>
      readAccount(deps.store, source, openSnapshot, {
        op: "items",
        snapshot: null,
        offset: 0,
      });
    assert.equal((await read(legacy)).total, 1);
    await assert.rejects(
      scanManaged({ ...deps, source: legacy }, session, null, consume),
      unavailable,
    );
    const first = await scan();
    assert.equal(first.catalog.items.length, 1);
    assert.equal((await read(deps.source)).total, 1);
    await assert.rejects(read(legacy), unavailable);
    const { source } = deps;
    deps.source = { ...source, confirm: legacy.confirm };
    await assert.rejects(scan(first.revision), unavailable);
    deps.source = {
      ...source,
      pull: async (...args) => ({ ...(await source.pull(...args)), sourceId: null }),
    };
    await assert.rejects(scan(first.revision), unavailable);
    deps.source = source;
    const legacyBytes = await legacy.pull(sync.id);
    assert.equal(typeof legacyBytes, "string");
    assert.equal(await legacy.confirm(sync.id, sync.digest), true);
    const prior = await sync.store.load();
    await sync.store.swap(prior, "active", { ...prior.value, sourceId: "" });
    await assert.rejects(scan(first.revision), unavailable);
  }));
