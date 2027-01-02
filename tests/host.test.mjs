import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { connectionId } from "../workers/ticket.mjs";
import { Gate } from "../workers/vault/gate.mjs";
import { createHost } from "../workers/vault/host.mjs";
import { register, slowReads } from "./account.mjs";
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
    const { host, session, sync } = await launched(t, enrollment, 2);
    slowReads(t, sync);
    const other = { ...session, launchId: crypto.randomUUID() };
    const { fetch } = sync.upstream;
    let running = 0;
    sync.upstream.fetch = async (...args) => {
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
      const { host, session, sync } = await launched(t, enrollment, 2);
      slowReads(t, sync);
      const other = { ...session, launchId: crypto.randomUUID() };
      const healthy = await host.request(other, { op: "scan", previous: null });
      t.mock.timers.enable({ apis: ["setTimeout"] });
      const { fetch } = sync.upstream;
      const reached = Promise.withResolvers();
      const answered = Promise.withResolvers();
      let running = 0;
      let most = 0;
      sync.upstream.fetch = async (...args) => {
        most = Math.max(most, ++running);
        reached.resolve();
        try {
          await answered.promise;
          return await fetch(...args);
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

test("At most 32 requests wait or run, and each gives its place back", async () => {
  const gate = new Gate();
  const held = Promise.withResolvers();
  const all = Array.from({ length: 33 }, () => gate.admit(() => held.promise));
  await assert.rejects(all.pop(), unavailable);
  held.resolve("read");
  assert.deepEqual(await Promise.all(all), Array(32).fill("read"));
  for (let request = 0; request < 40; request++) {
    const failed = request % 2 === 0;
    const answer = gate.admit(() =>
      gate.alone(async () => {
        if (failed) throw new Error("unavailable");
      }),
    );
    if (failed) await assert.rejects(answer);
    else await answer;
  }
});

test("Reads and changes run alone, and wait for every reader that is in", async () => {
  const gate = new Gate();
  const running = new Set();
  const seen = [];
  const ends = {};
  const ask = (name, readers) => {
    ends[name] = Promise.withResolvers();
    return gate.alone(async () => {
      running.add(name);
      seen.push([...running].join(" "));
      await ends[name].promise;
      running.delete(name);
      gate.enter(readers);
    });
  };
  const all = [ask("read", 2), ask("change", 0), ask("next read", 0)];
  await setImmediate();
  ends.read.resolve();
  await all[0];
  // A reader of a kept state joins while others read, although a change waits.
  gate.enter();
  for (const _ of [1, 2, 3]) {
    await setImmediate();
    assert.deepEqual(seen, ["read"]);
    gate.leave();
  }
  await setImmediate();
  assert.deepEqual(seen, ["read", "change"]);
  ends.change.resolve();
  ends["next read"].resolve();
  await Promise.all(all);
  assert.deepEqual(seen, ["read", "change", "next read"]);
});

// In production a provider read takes about 1.4 seconds and a page 0.4. With a turn
// for each, no scan of five browsers ended within its 15 seconds.
test("Browsers that wait for the vault share the next read and get their pages side by side", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, sync } = await launched(t, enrollment, 380);
    slowReads(t, sync);
    const { fetch } = sync.upstream;
    const launch = () => guest(host, { ...session, launchId: crypto.randomUUID() });
    const held = Promise.withResolvers();
    sync.upstream.fetch = async (...args) => {
      await held.promise;
      return await fetch(...args);
    };
    sync.calls.length = 0;
    const all = Array.from({ length: 5 }, () => launch().scan());
    await setImmediate();
    held.resolve();
    const scans = await Promise.all(all);
    assert.deepEqual(
      scans.map(({ catalog }) => catalog.items.length),
      Array(5).fill(380),
    );
    assert.deepEqual(sync.calls, ["sync"]);
    // A change waits until each of them has read, and the next browser for the change.
    const order = [];
    const reading = Promise.withResolvers();
    const { account } = sync;
    const reader = account.use(async () => {
      await reading.promise;
      order.push("reader");
    });
    await setImmediate();
    const change = account.change(async () => order.push("change"));
    const next = launch()
      .scan(scans[0].revision)
      .then(({ kind }) => order.push(kind));
    await setImmediate();
    assert.deepEqual(order, []);
    reading.resolve();
    await Promise.all([reader, change, next]);
    assert.deepEqual(order, ["reader", "change", "unchanged"]);
  }));

test("A tool never gets a provider read that began before its call", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync } = await launched(t, enrollment, 2);
    const { account, upstream } = sync;
    const { fetch } = upstream;
    const asked = Promise.withResolvers();
    const held = Promise.withResolvers();
    upstream.fetch = async (...args) => {
      const answer = await fetch(...args);
      asked.resolve();
      await held.promise;
      return answer;
    };
    sync.calls.length = 0;
    const count = (options) => account.use(({ data }) => data.ciphers.length, options);
    const first = count();
    await asked.promise;
    sync.raw.sync.ciphers.pop();
    // The browser accepts the read that runs. Both tools share the next one.
    const browser = count({ maxAge: 5000 });
    const tools = [count(), count()];
    held.resolve();
    assert.deepEqual(await Promise.all([first, browser, ...tools]), [2, 2, 1, 1]);
    assert.deepEqual(sync.calls, ["sync", "sync"]);
    // The state is kept for browsers only.
    assert.equal(await count({ maxAge: 5000 }), 1);
    assert.equal(sync.calls.length, 2);
    assert.equal(await count(), 1);
    assert.equal(sync.calls.length, 3);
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
    const { host, session, sync } = await launched(t, enrollment, 2);
    const pass = clock(t);
    const { fetch } = sync.upstream;
    sync.upstream.fetch = async (...args) => {
      pass(1000);
      return await fetch(...args);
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
    "a newer read by a tool",
    async ({ sync }) => {
      sync.raw.sync.ciphers.pop();
      await sync.account.use(() => null);
    },
    1,
  ],
  [
    "a change that was sent",
    async ({ sync }) => {
      sync.raw.sync.ciphers.pop();
      await sync.account.change(async ({ read, submit }) => await submit(await read(), null));
    },
    1,
  ],
  ["a revocation", ({ sync, session }) => sync.account.revoke(session.keyGeneration)],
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

test("A scan of another user does not fail the ones that wait with it", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, sync } = await launched(t, enrollment, 2);
    slowReads(t, sync);
    const launch = () => ({ ...session, launchId: crypto.randomUUID() });
    const start = { op: "scan", previous: null };
    const waiting = [{ ...launch(), userId: crypto.randomUUID() }, launch(), launch()];
    const settled = await Promise.allSettled([
      ...waiting.map((each) => host.request(each, start)),
      // A second scan of one launch replaces the first.
      host.request(waiting[2], start),
    ]);
    assert.deepEqual(
      settled.map(({ status }) => status),
      ["rejected", "fulfilled", "rejected", "fulfilled"],
    );
    for (const index of [1, 3]) {
      const page = guest(host, waiting[Math.min(index, 2)]).page(settled[index].value.scan);
      assert.equal((await page).items.length, 2);
    }
    for (const { launchId } of waiting) host.end(launchId);
  }));

test("A failed provider read fails those who share it, and the next one asks again", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, sync } = await launched(t, enrollment, 2);
    slowReads(t, sync);
    const { fetch } = sync.upstream;
    const launch = () => guest(host, { ...session, launchId: crypto.randomUUID() });
    sync.calls.length = 0;
    for (const answer of ["", "{}"]) {
      sync.upstream.fetch = async () => {
        sync.calls.push("failed");
        return new Response(answer, { status: answer ? 200 : 503 });
      };
      const scans = await Promise.allSettled([launch().scan(), launch().scan()]);
      assert.deepEqual(
        scans.map(({ status }) => status),
        ["rejected", "rejected"],
      );
      sync.upstream.fetch = fetch;
      assert.equal((await launch().scan()).catalog.items.length, 2);
    }
    assert.deepEqual(sync.calls, ["failed", "sync", "failed", "sync"]);
  }));

test("A launch that restarts its scan keeps its places until the earlier work ends", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { host, session, sync } = await launched(t, enrollment, 2);
    slowReads(t, sync);
    const ask = (asked) => host.request(asked, { op: "scan", previous: null });
    // From now on the account is known, so each scan opens the items itself.
    await ask(session);
    host.end(session.launchId);
    const { promise: gate, resolve } = Promise.withResolvers();
    const { fetch } = sync.upstream;
    sync.upstream.fetch = async (...args) => {
      await gate;
      return await fetch(...args);
    };
    const scans = Array.from({ length: 6 }, () => ask(session));
    const refused = Promise.allSettled([...scans.slice(0, 3), ...scans.slice(4)]);
    // Their answers leave at once, but their work still waits for the provider.
    assert.ok((await refused).every(({ status }) => status === "rejected"));
    await assert.rejects(ask(session), unavailable);
    // Other launches share what is left of the eight.
    const launches = Array.from({ length: 5 }, () => ({
      ...session,
      launchId: crypto.randomUUID(),
    }));
    const others = launches.map(ask);
    await assert.rejects(others.pop(), unavailable);
    sync.opened.length = 0;
    resolve();
    assert.equal((await scans[3]).kind, "scan");
    for (const { kind } of await Promise.all(others)) assert.equal(kind, "scan");
    // What was closed before it opened anything never does.
    assert.equal(sync.opened.length, 5);
    await setImmediate();
    assert.equal((await ask(session)).kind, "scan");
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
    // The state holds the parsed account.
    const { use } = deps.account;
    deps.account.use = (run, options) =>
      use.call(
        deps.account,
        (state) => {
          loaded.push(new WeakRef(state.data), new WeakRef(state.enrollment));
          return run(state);
        },
        options,
      );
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
    deps.account.revoke(session.keyGeneration);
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
