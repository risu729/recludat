import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { connectionId } from "../workers/ticket.mjs";
import { createHost, createTurns } from "../workers/vault/host.mjs";
import { check } from "../workers/wire.mjs";
import { register } from "./account.mjs";
import { origin, repeatCipher } from "./fixtures.mjs";
import { guest } from "./guest.mjs";
import { assertion, makeBackend } from "./managed.mjs";
import { compare } from "./setup.mjs";

setFlagsFromString("--expose-gc");
const collectGarbage = runInNewContext("gc");

const unavailable = { name: "Error", message: "unavailable" };

async function launched(t, enrollment, count, name = "uri-totp") {
  const account = await register(t, name, enrollment);
  if (name === "uri-totp")
    account.sync.raw.sync.ciphers = repeatCipher(account.sync.raw.sync, count).ciphers;
  const host = createHost(account.deps);
  const { region, ...pinned } = await host.session();
  assert.equal(region, "us");
  const session = { launchId: crypto.randomUUID(), ...pinned };
  return { ...account, host, session };
}

// Each provider read takes 5 seconds on the clock, so none is used again.
function slowReads(t, source) {
  const { pull } = source;
  const { now } = Date;
  let ms = 0;
  t.mock.method(Date, "now", () => now() + ms);
  source.pull = async (...args) => {
    try {
      return await pull(...args);
    } finally {
      ms += 5000;
    }
  };
}

test("A launch reads the catalog, usernames, a value and a held revision over single messages", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const { host, session, sync } = await launched(t, enrollment, 1001);
    const seen = [];
    const { scan, selection } = guest(host, session, seen);
    const first = await scan();
    assert.deepEqual(
      first.catalog.items.map(({ id }) => id),
      sync.raw.sync.ciphers.map(({ id }) => id),
    );
    assert.deepEqual(seen, ["scan", "page", "page", "finish"]);
    const { login } = local.items[0];
    const { catalog, revision } = first;
    const [{ id }, other] = catalog.items;
    assert.deepEqual(await selection(revision).usernames(catalog, [id, other.id]), [
      { kind: "text", value: login.username },
      { kind: "text", value: login.username },
    ]);
    const secret = await selection(revision).field(catalog, id, "login.password", false);
    assert.ok(secret.value === login.password);
    assert.deepEqual(await scan(revision), { kind: "unchanged", revision });
  }));

test("A request cannot name an account, a launch, another operation or an extra field", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, sync } = await launched(t, enrollment, 2);
    sync.calls.length = 0;
    for (const body of [
      null,
      "scan",
      { op: "session" },
      { op: "constructor" },
      { op: ["scan"], previous: null },
      { op: "scan" },
      { op: "scan", previous: null, userId: session.userId },
      { op: "scan", previous: null, launchId: session.launchId },
      { op: "page", scan: crypto.randomUUID(), raw: "{}" },
      { op: "finish", scan: crypto.randomUUID() },
    ])
      await assert.rejects(host.request(session, body), unavailable);
    assert.deepEqual(sync.calls, []);
    for (const wrong of [
      null,
      { ...session, launchId: "1" },
      { ...session, extra: 1 },
      { ...session, userId: crypto.randomUUID() },
      { ...session, keyGeneration: crypto.randomUUID() },
    ])
      await assert.rejects(host.request(wrong, { op: "scan", previous: null }), unavailable);
    assert.deepEqual(sync.calls, []);
  }));

test("A scan belongs to its launch and ends with it, with a newer scan or with a failed page", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session } = await launched(t, enrollment, 2);
    const other = { ...session, launchId: crypto.randomUUID() };
    const start = { op: "scan", previous: null };
    const { scan } = await host.request(session, start);
    await assert.rejects(host.request(other, { op: "finish", scan }), unavailable);
    const newer = await host.request(session, start);
    assert.notEqual(newer.scan, scan);
    await assert.rejects(host.request(session, { op: "finish", scan }), unavailable);
    // A page the protocol refuses closes the scan, and so does finishing early.
    await assert.rejects(
      host.request(session, { op: "page", scan: newer.scan, raw: "{}" }),
      unavailable,
    );
    await assert.rejects(host.request(session, { op: "finish", scan: newer.scan }), unavailable);
    const early = await host.request(session, start);
    await assert.rejects(host.request(session, { op: "finish", scan: early.scan }), unavailable);
    const last = await host.request(session, start);
    host.end(session.launchId);
    await assert.rejects(host.request(session, { op: "finish", scan: last.scan }), unavailable);
    // The other launch and a fresh scan still work.
    assert.equal((await guest(host, other).scan()).catalog.items.length, 2);
    assert.equal((await guest(host, session).scan()).catalog.items.length, 2);
  }));

test("Overlapping reads of two launches take turns, up to four waiting for each launch", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const { host, session, sync, deps } = await launched(t, enrollment, 2);
    slowReads(t, deps.source);
    const other = { ...session, launchId: crypto.randomUUID() };
    // Sync refuses a second read while one runs.
    const { fetch } = sync.store;
    let running = 0;
    sync.store.fetch = async (...args) => {
      assert.equal(++running, 1);
      await setImmediate();
      running--;
      return fetch(...args);
    };
    const scans = await Promise.all([guest(host, session).scan(), guest(host, other).scan()]);
    assert.deepEqual(scans[0], scans[1]);
    const [{ catalog, revision }] = scans;
    const read = () =>
      guest(host, session)
        .selection(revision)
        .field(catalog, catalog.items[0].id, "login.password", false);
    const answers = await Promise.allSettled(Array.from({ length: 5 }, read));
    assert.deepEqual(
      answers.map(({ status }) => status),
      [...Array(4).fill("fulfilled"), "rejected"],
    );
    assert.ok((await read()).value === local.items[0].login.password);
  }));

for (const [name, stop] of [
  ["the end of its launch", ({ host, session }) => host.end(session.launchId)],
  ["its time limit", ({ timers }) => timers.tick(15_000)],
])
  test(`A provider read that outlives ${name} keeps its turn`, (t) =>
    compare("uri-totp", async ({ enrollment }) => {
      const { host, session, deps } = await launched(t, enrollment, 2);
      slowReads(t, deps.source);
      const other = { ...session, launchId: crypto.randomUUID() };
      const healthy = await host.request(other, { op: "scan", previous: null });
      t.mock.timers.enable({ apis: ["setTimeout"] });
      // Block outside Sync, whose own request limit would end at the same time.
      const { pull } = deps.source;
      const reached = Promise.withResolvers();
      const answered = Promise.withResolvers();
      let running = 0;
      let most = 0;
      deps.source.pull = async (...args) => {
        most = Math.max(most, ++running);
        reached.resolve();
        try {
          await answered.promise;
          return await pull(...args);
        } finally {
          running--;
        }
      };
      const start = { op: "scan", previous: null };
      const slow = host.request(session, start);
      await reached.promise;
      stop({ host, session, timers: t.mock.timers });
      // Its own caller learns at once.
      await assert.rejects(slow, unavailable);
      const next = host.request({ ...session, launchId: crypto.randomUUID() }, start);
      const page = guest(host, other).page(healthy.scan);
      await setImmediate();
      answered.resolve();
      assert.equal((await next).kind, "scan");
      assert.equal((await page).items.length, 2);
      assert.equal(most, 1);
    }));

test("At most 32 reads wait or run, and each gives its place back", async () => {
  const turns = createTurns();
  const gate = Promise.withResolvers();
  const reads = Array.from({ length: 33 }, () => turns(() => gate.promise));
  await assert.rejects(reads.pop());
  // The rest of a group whose first scan failed was admitted before.
  const rest = turns(() => "rest", { next: true });
  gate.resolve("read");
  assert.equal(await rest, "rest");
  assert.deepEqual(await Promise.all(reads), Array(32).fill("read"));
  for (let read = 0; read < 40; read++) {
    // Alternate failed and successful reads, some of them side by side.
    const failed = read % 2 === 0;
    const turn = turns(async () => check(!failed), { together: read % 3 === 0 });
    if (failed) await assert.rejects(turn);
    else await turn;
  }
});

test("Confirmations run side by side, before the waiting reads and never beside one", async () => {
  const turns = createTurns();
  const running = new Set();
  const seen = [];
  const gates = {};
  const ask = (name, options) => {
    gates[name] = Promise.withResolvers();
    return turns(async () => {
      running.add(name);
      seen.push([...running].join(" "));
      await gates[name].promise;
      running.delete(name);
    }, options);
  };
  const together = { together: true };
  const all = [ask("read 1"), ask("read 2"), ask("page 1", together), ask("page 2", together)];
  await setImmediate();
  gates["read 1"].resolve();
  await setImmediate();
  all.push(ask("page 3", together));
  await setImmediate();
  for (const name of ["page 1", "page 2"]) gates[name].resolve();
  await setImmediate();
  assert.deepEqual([...running], ["page 3"]);
  gates["page 3"].resolve();
  gates["read 2"].resolve();
  await Promise.all(all);
  assert.deepEqual(seen, ["read 1", "page 1", "page 1 page 2", "page 1 page 2 page 3", "read 2"]);
});

// In production a provider read takes about 1.4 seconds and a page 0.4. With a turn
// for each, no scan of five browsers ended within its 15 seconds.
test("Browsers that wait for the vault share the next read and get their pages side by side", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, deps } = await launched(t, enrollment, 380);
    slowReads(t, deps.source);
    const { pull, confirm } = deps.source;
    let reads = 0;
    let confirming = 0;
    let most = 0;
    deps.source.pull = async (...args) => {
      reads++;
      assert.equal(confirming, 0);
      return await pull(...args);
    };
    deps.source.confirm = async (...args) => {
      most = Math.max(most, ++confirming);
      await setImmediate();
      try {
        return await confirm(...args);
      } finally {
        confirming--;
      }
    };
    const scans = await Promise.all(
      Array.from({ length: 5 }, () =>
        guest(host, { ...session, launchId: crypto.randomUUID() }).scan(),
      ),
    );
    assert.deepEqual(
      scans.map(({ catalog }) => catalog.items.length),
      Array(5).fill(380),
    );
    assert.equal(reads, 1);
    assert.equal(most, 5);
    // One that asks while a read runs does not get its answer.
    const gate = Promise.withResolvers();
    deps.source.pull = async (...args) => {
      reads++;
      await gate.promise;
      return await pull(...args);
    };
    const { revision } = scans[0];
    const ask = () => guest(host, { ...session, launchId: crypto.randomUUID() }).scan(revision);
    const early = ask();
    await setImmediate();
    const late = [ask(), ask(), ask()];
    gate.resolve();
    for (const { kind } of await Promise.all([early, ...late])) assert.equal(kind, "unchanged");
    assert.equal(reads, 3);
  }));

// A clock that stands still until the test moves it.
function clock(t) {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  return (ms) => {
    now += ms;
  };
}

test("All browsers use a provider read again for 5 seconds from its start", (t) =>
  compare("uri-totp", async ({ enrollment, local }) => {
    const { host, session, sync, deps } = await launched(t, enrollment, 2);
    const pass = clock(t);
    const { pull } = deps.source;
    deps.source.pull = async (...args) => {
      pass(1000);
      return await pull(...args);
    };
    sync.calls.length = 0;
    const { scan, selection } = guest(host, session);
    const first = await scan();
    const { catalog, revision } = first;
    const [{ id }, other] = catalog.items;
    assert.deepEqual(await scan(revision), { kind: "unchanged", revision });
    const { value } = await selection(revision).field(catalog, id, "login.password", false);
    assert.ok(value === local.items[0].login.password);
    assert.equal((await selection(revision).usernames(catalog, [id, other.id])).length, 2);
    // Another client of the owner removes an item.
    sync.raw.sync.ciphers.pop();
    pass(3999);
    const launch = guest(host, { ...session, launchId: crypto.randomUUID() });
    assert.deepEqual(await launch.scan(), first);
    assert.deepEqual(sync.calls, ["sync"]);
    pass(1);
    await assert.rejects(
      selection(revision).field(catalog, id, "login.password", false),
      unavailable,
    );
    assert.deepEqual(sync.calls, ["sync", "sync"]);
    assert.equal((await launch.scan(revision)).catalog.items.length, 1);
    assert.deepEqual(sync.calls, ["sync", "sync"]);
  }));

for (const [name, end, outcome] of [
  [
    "a newer read by another caller",
    async ({ sync, deps, session }) => {
      sync.raw.sync.ciphers.pop();
      await deps.source.pull(session.keyGeneration, "snapshot-v1");
    },
    1,
  ],
  [
    "a call to Sync that fails",
    ({ sync, deps }) => {
      sync.raw.sync.ciphers.pop();
      const { confirm } = deps.source;
      let calls = 0;
      deps.source.confirm = async (...args) => {
        check(++calls > 1);
        return await confirm(...args);
      };
    },
    1,
  ],
  ["a revocation at Sync", ({ sync, session }) => sync.store.revoke(session.keyGeneration)],
  ["a revocation at Vault", ({ deps, session }) => deps.store.revoke(session.keyGeneration)],
])
  test(`No browser uses a provider read again after ${name}`, (t) =>
    compare("uri-totp", async ({ enrollment }) => {
      const backend = await launched(t, enrollment, 2);
      clock(t);
      const { scan } = guest(backend.host, backend.session);
      const { revision } = await scan();
      await end(backend);
      const next = scan(revision);
      if (outcome === undefined) await assert.rejects(next, unavailable);
      else assert.equal((await next).catalog.items.length, outcome);
    }));

for (const [name, spoil] of [
  [
    "whose read fails",
    ({ deps }) => {
      const { pull } = deps.source;
      let reads = 0;
      deps.source.pull = async (...args) => {
        check(++reads !== 2);
        return await pull(...args);
      };
    },
  ],
  [
    // Sync then retires the state that all of them would have found.
    "whose answer is malformed",
    ({ sync }) => {
      const { fetch } = sync.store;
      let reads = 0;
      sync.store.fetch = async (url, init) =>
        init.method === "GET" && ++reads === 2 ? Response.json({}) : await fetch(url, init);
    },
  ],
  ["of another user", () => {}],
])
  test(`A scan ${name} does not fail the ones that wait with it`, (t) =>
    compare("uri-totp", async ({ enrollment }) => {
      const backend = await launched(t, enrollment, 2);
      const { host, session, deps } = backend;
      slowReads(t, deps.source);
      spoil(backend);
      const gate = Promise.withResolvers();
      const { pull } = deps.source;
      deps.source.pull = async (...args) => {
        await gate.promise;
        return await pull(...args);
      };
      const launch = () => ({ ...session, launchId: crypto.randomUUID() });
      const start = { op: "scan", previous: null };
      const running = host.request(session, start);
      await setImmediate();
      const bad = name === "of another user" ? { userId: crypto.randomUUID() } : {};
      const waiting = [{ ...launch(), ...bad }, launch(), launch(), launch()];
      const answers = Promise.allSettled([
        ...waiting.map((each) => host.request(each, start)),
        // A second scan of one launch waits for the first and replaces it.
        host.request(waiting[3], start),
      ]);
      // The account changes before the waiting ones read it.
      const change = () => backend.sync.raw.sync.ciphers.pop();
      gate.resolve();
      assert.equal((await running).kind, "scan");
      change();
      const settled = await answers;
      assert.deepEqual(
        settled.map(({ status }) => status),
        ["rejected", ...Array(4).fill("fulfilled")],
      );
      const [, second, , older, newer] = settled.map(({ value }) => value);
      assert.equal((await guest(host, waiting[1]).page(second.scan)).items.length, 1);
      await assert.rejects(guest(host, waiting[3]).page(older.scan));
      assert.equal((await guest(host, waiting[3]).page(newer.scan)).items.length, 1);
      for (const { launchId } of [session, ...waiting]) host.end(launchId);
    }));

test("An open scan keeps neither the enrollment with its user key nor the ciphertext", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, deps } = await launched(t, enrollment, 2);
    const { load } = deps.store;
    const loaded = [];
    deps.store.load = async () => {
      const value = await load.call(deps.store);
      loaded.push(new WeakRef(value.value.enrollment));
      return value;
    };
    const { pull } = deps.source;
    deps.source.pull = async (...args) => {
      const answer = await pull(...args);
      loaded.push(new WeakRef(answer));
      return answer;
    };
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const { scan } = await host.request(session, { op: "scan", previous: null });
    assert.ok(loaded.length > 1);
    // Until then the next reads can use the ciphertext again.
    t.mock.timers.tick(5000);
    await setImmediate();
    collectGarbage();
    assert.ok(loaded.every((value) => value.deref() === undefined));
    assert.equal((await guest(host, session).page(scan)).items.length, 2);
    host.end(session.launchId);
  }));

test("Pateat signs with a passkey over the same messages", (t) =>
  compare("passkey", async ({ enrollment }) => {
    const { host, session } = await launched(t, enrollment, undefined, "passkey");
    const { scan, selection } = guest(host, session);
    let held;
    const client = {
      async catalog() {
        held = await scan();
        return held.catalog;
      },
      assertion: (...args) => selection(held.revision).assertion(...args),
    };
    const { backend } = makeBackend(client, { ...session, connectionId });
    const { kind, preferred } = await backend.candidates(assertion);
    assert.equal(kind, "ready");
    assert.equal((await backend.use(preferred)).kind, "assertion");
  }));

test("Pateat signs a conditional request and one of a related origin", (t) =>
  compare("passkey", async ({ enrollment }) => {
    const { host, session } = await launched(t, enrollment, undefined, "passkey");
    const { scan, selection } = guest(host, session);
    const { catalog, revision } = await scan();
    const { id, credentials } = catalog.items.find((item) => item.credentials.length > 0);
    const credentialId = Buffer.from(
      credentials[0].credentialId.replaceAll("-", ""),
      "hex",
    ).toString("base64url");
    const { request, userActivation } = assertion;
    const sign = (patch) =>
      selection(revision).assertion(catalog, id, {
        origin,
        request,
        userActivation,
        policy: { presence: "always", verification: "always" },
        credentialId,
        ...patch,
      });
    const signer = ({ clientDataJSON }) =>
      JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8")).origin;

    const conditional = await sign({ request: { ...request, mediation: "conditional" } });
    assert.equal(signer(conditional), origin);

    const related = "https://related.example";
    const signed = await sign({ origin: related, relatedRpId: request.rpId });
    assert.equal(signer(signed), related);
    assert.deepEqual(signed.authenticatorData, conditional.authenticatorData);
    for (const patch of [
      { origin: related },
      { origin: related, relatedRpId: "other.example" },
      { origin: related, relatedRpId: null },
      { origin: "http://related.example", relatedRpId: request.rpId },
      { relatedOrigin: related },
      { request: { ...request, mediation: "silent" } },
    ])
      await assert.rejects(sign(patch));
  }));

test("An abandoned scan expires after 15 seconds and frees its place", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session } = await launched(t, enrollment, 2);
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const start = { op: "scan", previous: null };
    const launches = Array.from({ length: 8 }, () => ({
      ...session,
      launchId: crypto.randomUUID(),
    }));
    const open = [];
    for (const launch of launches) open.push(await host.request(launch, start));
    await assert.rejects(host.request(session, start), unavailable);
    // Starting again replaces the launch's own scan, also with every place taken.
    open[7] = await host.request(launches[7], start);
    assert.equal(open[7].kind, "scan");
    t.mock.timers.tick(14_999);
    await assert.rejects(host.request(session, start), unavailable);
    t.mock.timers.tick(1);
    await assert.rejects(
      host.request(launches[0], { op: "finish", scan: open[0].scan }),
      unavailable,
    );
    assert.equal((await host.request(session, start)).kind, "scan");
    host.end(session.launchId);
  }));

test("A revoked or replaced enrollment ends the launch", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, deps } = await launched(t, enrollment, 2);
    const { scan, selection } = guest(host, session);
    const { catalog, revision } = await scan();
    const { scan: running } = await host.request(session, { op: "scan", previous: null });
    deps.store.revoke(session.keyGeneration);
    await assert.rejects(host.request(session, { op: "finish", scan: running }), unavailable);
    await assert.rejects(scan(revision), unavailable);
    await assert.rejects(
      selection(revision).field(catalog, catalog.items[0].id, "login.password", false),
      unavailable,
    );
    assert.equal(await host.session(), null);
  }));

test("A launch on the owner's own server learns its origin, and none starts without an enrollment", async () => {
  const id = crypto.randomUUID();
  const userId = crypto.randomUUID();
  const environment = { kind: "self-hosted", baseUrl: "https://vault.example.test" };
  const enrollment = { metadata: { userId }, profile: { environment } };
  const sessionOf = (record) => createHost({ store: { load: async () => record } }).session();
  assert.deepEqual(await sessionOf({ id, phase: "active", value: { enrollment } }), {
    userId,
    keyGeneration: id,
    server: "https://vault.example.test",
  });
  assert.equal(await sessionOf({ id, phase: "empty", value: null }), null);
});
