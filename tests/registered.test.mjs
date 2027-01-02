import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { openSnapshot } from "../.build/bw_client.js";
import { createClient } from "../packages/client/src/index.ts";
import { cipherFieldEvidence } from "../packages/provider/src/field-evidence.ts";
import { connectionId } from "../workers/ticket.mjs";
import { exchangeManaged, startScan, usernamesManaged } from "../workers/vault/managed.mjs";
import { manage } from "../workers/vault/management.mjs";
import { openCatalog } from "../workers/provider.mjs";
import { register, slowReads } from "./account.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { assertion, makeBackend, password, unavailable as blocked } from "./managed.mjs";
import { compare } from "./setup.mjs";

const newId = (index) => "40000000-0000-4000-8000-" + String(index + 900).padStart(12, "0");
const plain = ({ evidence: _evidence, revisionDate: _revisionDate, ...item }) => item;

const unavailable = { name: "Error", message: "unavailable" };

// No provider read is used again here. The browser host's tests cover that.
async function started(...args) {
  const account = await register(...args);
  slowReads(args[0], account.sync);
  return account;
}

test("A registered scan verifies once for two pages and rechecks a held revision without reopening it", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const { sync, opened, offsets, scan, field } = await started(t, "uri-totp", enrollment);
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 1001).ciphers;
    const first = await scan();
    assert.equal(first.kind, "catalog");
    assert.deepEqual(
      first.catalog.items.map(({ id }) => id),
      sync.raw.sync.ciphers.map(({ id }) => id),
    );
    assert.deepEqual(offsets, [0, 1000]);
    assert.deepEqual(opened, [1001]);
    assert.deepEqual(sync.calls, ["sync"]);
    assert.deepEqual(await scan(first.revision), { kind: "unchanged", revision: first.revision });
    assert.deepEqual(offsets, [0, 1000]);
    assert.deepEqual(opened, [1001]);
    assert.deepEqual(sync.calls, ["sync", "sync"]);
    const cold = await scan();
    assert.deepEqual(cold, first);
    assert.deepEqual(opened, [1001, 1001]);
    const secret = await field(first);
    assert.ok(secret.value === local.items[0].login.password);
    const before = Date.now();
    t.mock.method(Date, "now", () => before);
    const otp = await field(first, "login.totp-code");
    assert.equal(otp.kind, "otp");
    assert.ok(otp.validUntilMs > before);
    assert.deepEqual(opened, [1001, 1001, 1, 1]);
    assert.deepEqual(sync.calls, Array(5).fill("sync"));
  }));

const usernames = ({ selection }, { catalog, revision }, items = catalog.items) =>
  selection(revision).usernames(
    catalog,
    items.map(({ id }) => id),
  );

test("Thirty-two usernames need two provider reads and open only the selected ciphers", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const account = await started(t, "uri-totp", enrollment);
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
    const { deps, session, sync, scan } = await started(t, "uri-totp", enrollment);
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
    const account = await started(t, "uri-totp", enrollment);
    const { sync, scan } = account;
    const original = repeatCipher(sync.raw.sync, 3).ciphers;
    const { openSnapshot: open } = sync.upstream;
    let live = 0;
    const { fetch } = sync.upstream;
    for (const late of [
      // An item that the group does not contain.
      () => sync.raw.sync.ciphers.pop(),
      () => {
        sync.upstream.fetch = async () => new Response(null, { status: 503 });
      },
      () => sync.account.revoke(sync.id),
    ]) {
      sync.raw.sync.ciphers = [...original];
      sync.upstream.fetch = fetch;
      sync.upstream.openSnapshot = open;
      const first = await scan();
      const items = first.catalog.items.slice(0, 2);
      assert.equal((await usernames(account, first, items)).length, 2);
      sync.upstream.openSnapshot = async (...args) => {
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
    const { deps, session, scan, sync, field, selection } = await started(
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
      await assert.rejects(startScan(deps, { ...session, ...patch }, null), unavailable);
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
    const { sync, scan, field, deps, offsets } = await started(t, "uri-totp", enrollment);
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
    const result = await deps.account.use((state) =>
      manage(
        { ...deps, state, confirm: (read) => deps.account.confirm(read) },
        { op: "search", snapshot: null, offset: 0, filter: {} },
      ),
    );
    assert.equal(result.unsupportedCount, 1);
    assert.equal(result.items.length, 1);
    sync.raw.sync.ciphers.pop();
    await assert.rejects(field(first), unavailable);
    const restored = await scan(first.revision);
    assert.equal(restored.kind, "catalog");
    assert.notEqual(restored.revision.snapshotId, first.revision.snapshotId);
  }));

test("A failed provider read or a revocation withholds a result even after selection", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { scan, field, sync, opened } = await started(t, "uri-totp", enrollment);
    const first = await scan();
    const { fetch, openSnapshot } = sync.upstream;
    sync.upstream.fetch = async () => new Response(null, { status: 503 });
    await assert.rejects(scan(first.revision), unavailable);
    await assert.rejects(field(first), unavailable);
    sync.upstream.fetch = fetch;
    // Nothing arrived, so nothing changed either.
    assert.equal((await scan(first.revision)).kind, "unchanged");
    sync.upstream.openSnapshot = (...args) => {
      sync.account.revoke(sync.id);
      return openSnapshot(...args);
    };
    await assert.rejects(field(first), unavailable);
    assert.deepEqual(opened, [1, 1]);
    assert.equal(sync.store.status().phase, "empty");
    await assert.rejects(scan(), unavailable);
  }));

test("Changing the last cipher, revoking the connection or stopping mid-scan yields no usable revision", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, session, offsets, scan, consume } = await started(t, "uri-totp", enrollment);
    const original = sync.raw.sync.ciphers;
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 1001).ciphers;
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
    for (const offset of [0, 999]) {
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
        sync.account.revoke(sync.id);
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
      const { sync, session, scan, selection, offsets } = await started(t, name, enrollment);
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

test("A row that gives another catalog an old snapshot ID releases nothing", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { deps, sync, scan, field } = await started(t, "uri-totp", enrollment);
    const first = await scan();
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 2).ciphers;
    assert.equal((await scan(first.revision)).catalog.items.length, 2);
    const current = await deps.store.load();
    await deps.store.swap(current, "active", {
      ...current.value,
      snapshotId: first.revision.snapshotId,
    });
    await assert.rejects(scan(first.revision), unavailable);
    await assert.rejects(field(first), unavailable);
  }));

test("A scan must withhold the last page if the connection is revoked between pages", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, session, scan } = await started(t, "uri-totp", enrollment);
    sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 1001).ciphers;
    let received = 0;
    await assert.rejects(
      scan(null, (send) =>
        createClient({
          ...session,
          async exchange(raw) {
            const response = await send(raw);
            received++;
            sync.account.revoke(sync.id);
            return response;
          },
        }).catalog(),
      ),
      unavailable,
    );
    assert.equal(received, 1);
  }));

test("The registered encoder bounds metadata by UTF-8 bytes and refuses an oversized last item", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const data = repeatCipher(prepared, 2);
    const user = Uint8Array.fromBase64(enrollment.userKey);
    const own = data.ciphers[0].key;
    const key = own ? nodeSdk.PureCrypto.unwrap_symmetric_key(own, user) : user;
    const rename = (cipher, name) => {
      cipher.name = nodeSdk.PureCrypto.symmetric_encrypt_string(name, key);
    };
    for (const cipher of data.ciphers) rename(cipher, "中".repeat(180_000));
    const { pages } = await openCatalog(openSnapshot, data, enrollment);
    assert.deepEqual(
      pages.map(({ kind, offset, total, items }) => [kind, offset, total, items.length]),
      [
        ["page", 0, 2, 1],
        ["page", 1, 2, 1],
      ],
    );
    // Escaping doubles the serialized length. One page takes an item of exactly 1 MiB.
    const limit = 1024 * 1024;
    const { length } = JSON.stringify({ ...pages[1].items[0], name: "" });
    const longest = "\\".repeat((limit - length) >> 1) + "a".repeat((limit - length) % 2);
    rename(data.ciphers[1], longest);
    const full = (await openCatalog(openSnapshot, data, enrollment)).pages[1].items;
    assert.equal(new TextEncoder().encode(JSON.stringify(full[0])).byteLength, limit);
    rename(data.ciphers[1], longest + "a");
    assert.equal((await openCatalog(openSnapshot, data, enrollment)).pages, null);
  }));

test("A page has at most 1000 items, and an empty account has one page", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const shape = async (count) => {
      const data = repeatCipher(prepared, count);
      const { pages, securityVersion } = await openCatalog(openSnapshot, data, enrollment);
      assert.equal(securityVersion, enrollment.metadata.securityVersion);
      assert.deepEqual(
        pages.flatMap(({ items }) => items.map(({ id }) => id)),
        data.ciphers.map(({ id }) => id),
      );
      return pages.map(({ offset, total, items }) => [offset, total, items.length]);
    };
    assert.deepEqual(await shape(0), [[0, 0, 0]]);
    assert.deepEqual(await shape(1000), [[0, 1000, 1000]]);
    assert.deepEqual(await shape(1001), [
      [0, 1001, 1000],
      [1000, 1001, 1],
    ]);
  }));

for (const name of ["v1", "modern", "v2", "org", "uri-totp", "passkey"])
  test(`The catalog has the evidence that the provider package makes: ${name}`, () =>
    compare(name, async ({ prepared, remote, enrollment }) => {
      const [first] = prepared.ciphers;
      const more = [{ ...first, revisionDate: "2024-02-29T00:00:00.1234567+09:00" }];
      if (!first.data) {
        const { name: label } = first;
        more.push(
          { ...first, fields: null },
          { ...first, fields: [{ name: label, type: 0, value: null, linkedId: null }] },
          { ...first, fields: [{ type: 1, value: label, name: null }], data: null },
        );
      }
      const added = more.map((cipher, index) => ({ ...cipher, id: newId(index) }));
      const data = { ...prepared, ciphers: [...prepared.ciphers, ...added] };
      const { pages } = await openCatalog(openSnapshot, data, enrollment);
      const { items } = pages[0];
      assert.deepEqual(items.slice(0, remote.items.length).map(plain), remote.items);
      for (const [index, { evidence, revisionDate }] of items.entries())
        assert.deepEqual(
          JSON.parse(JSON.stringify({ evidence, revisionDate })),
          await cipherFieldEvidence(data.ciphers[index]),
        );
    }));

test("Vault withholds a one-time code if confirmation crosses a time window", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { scan, field, sync } = await register(t, "uri-totp", enrollment);
    const first = await scan();
    const { confirm } = sync.account;
    const base = Date.now();
    let now = base;
    t.mock.method(Date, "now", () => now);
    const { period, validUntilMs } = await field(first, "login.totp-code");
    for (const time of [validUntilMs, validUntilMs - period * 1000 - 1]) {
      now = base;
      sync.account.confirm = (state) => {
        confirm.call(sync.account, state);
        now = time;
      };
      await assert.rejects(field(first, "login.totp-code"), unavailable);
    }
  }));

test("An admitted change retires the old snapshot even if a new item exceeds the page budget", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, scan, field, deps } = await started(t, "uri-totp", enrollment);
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

for (const failure of ["lost", "malformed", "rejected"]) {
  test(`An edit in between ends a selection even if it is undone after a ${failure} answer`, (t) =>
    compare("uri-totp", async ({ enrollment }) => {
      const { sync, scan, field } = await started(t, "uri-totp", enrollment);
      const first = await scan();
      const original = sync.raw.sync.ciphers;
      sync.raw.sync.ciphers = repeatCipher(sync.raw.sync, 2).ciphers;
      const { fetch, openSnapshot } = sync.upstream;
      const malformed = { lost: "{", malformed: "{}" }[failure];
      if (malformed) sync.upstream.fetch = async () => new Response(malformed);
      else
        sync.upstream.openSnapshot = () => {
          throw new Error("SDK failure");
        };
      await assert.rejects(scan(first.revision), unavailable);
      Object.assign(sync.upstream, { fetch, openSnapshot });
      sync.raw.sync.ciphers = original;
      await assert.rejects(field(first), unavailable);
      const restored = await scan(first.revision);
      assert.equal(restored.kind, "catalog");
      assert.notEqual(restored.revision.snapshotId, first.revision.snapshotId);
    }));
}

test("Identical reads, provider recovery and token rotation preserve the data generation", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync, scan, opened } = await started(t, "uri-totp", enrollment);
    const first = await scan();
    const same = { kind: "unchanged", revision: first.revision };
    assert.deepEqual(await Promise.all([scan(first.revision), scan(first.revision)]), [same, same]);
    const { fetch } = sync.upstream;
    sync.upstream.fetch = async () => new Response(null, { status: 503 });
    await assert.rejects(scan(first.revision), unavailable);
    sync.upstream.fetch = fetch;
    const prior = await sync.store.load();
    prior.value.session.expiresAt = Date.now() + 10_000;
    await sync.store.swap(prior, "active", prior.value);
    assert.deepEqual(await scan(first.revision), same);
    assert.deepEqual(sync.calls.slice(-2), ["refresh", "sync"]);
    assert.deepEqual(opened, [1]);
  }));
