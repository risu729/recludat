// What the connected account reads, keeps and gives up.
import assert from "node:assert/strict";
import { test } from "node:test";
import { openSnapshot } from "../.build/bw_client.js";
import { openProvider } from "../workers/provider.mjs";
import { lost } from "../workers/state.mjs";
import { setup } from "./registered.mjs";
import { compare } from "./setup.mjs";

const denied = { name: "Error", message: "unavailable" };
const run = (name, check) =>
  test(name, (t) =>
    compare("v1", async ({ enrollment }) => {
      const connected = await setup(t, "v1", enrollment);
      const { account, activate, calls } = connected;
      // The session counts as about to expire from the next read on.
      const expire = async () => {
        const row = await connected.store.load();
        const session = { ...row.value.session, expiresAt: Date.now() + 10_000 };
        await connected.store.swap(row, "active", { ...row.value, session });
      };
      await activate();
      calls.length = 0;
      await check({ ...connected, t, expire, read: () => account.use((state) => state) });
    }),
  );
const unreachable = () => {
  throw new Error("private failure");
};
const edit = ({ sync }) => {
  sync.ciphers[0].favorite = !sync.ciphers[0].favorite;
};

run("An unchanged account keeps its snapshot, and each content has its own", async (connected) => {
  const { raw, read, account, opened, digest } = connected;
  const first = await read();
  assert.equal(first.digest, digest);
  opened.length = 0;
  const again = await read();
  assert.ok(account.holds(first) && again.snapshotId === first.snapshotId);
  assert.deepEqual(opened, []);
  edit(raw);
  const changed = await read();
  assert.ok(changed.digest !== digest && changed.snapshotId !== first.snapshotId);
  assert.equal(changed.data.ciphers[0].favorite, raw.sync.ciphers[0].favorite);
  assert.ok(account.holds(changed) && !account.holds(first));
  assert.throws(() => account.confirm(first), denied);
  // The same content later is not the same state.
  edit(raw);
  const back = await read();
  assert.ok(back.digest === digest && back.snapshotId !== first.snapshotId);
  raw.sync.ciphers = [];
  assert.equal((await read()).data.ciphers.length, 0);
  assert.deepEqual(opened, [1, 1, 0]);
});

run("The order of the provider's rows makes no difference", async ({ raw, read }) => {
  raw.sync.ciphers.push(
    { id: crypto.randomUUID(), type: 5 },
    { id: crypto.randomUUID(), type: 9 },
    { ...structuredClone(raw.sync.ciphers[0]), id: crypto.randomUUID() },
  );
  const first = await read();
  assert.equal(first.data.unavailableItems.length, 2);
  raw.sync.ciphers.reverse();
  assert.equal((await read()).snapshotId, first.snapshotId);
});

run("Another user in the answer releases nothing, and the connection stays", async (connected) => {
  const { raw, read, account } = connected;
  const first = await read();
  const { id } = raw.sync.profile;
  raw.sync.profile.id = crypto.randomUUID();
  await assert.rejects(read(), denied);
  assert.ok(!account.holds(first));
  raw.sync.profile.id = id;
  const next = await read();
  assert.ok(next.digest === first.digest && next.snapshotId !== first.snapshotId);
});

run("An account with another key ends the connection for good", async (connected) => {
  const { raw, read, store, account, calls, id } = connected;
  const first = await read();
  const original = raw.sync.profile.privateKey;
  raw.sync.profile.privateKey = raw.sync.ciphers[0].name;
  await assert.rejects(read(), denied);
  assert.ok(!account.holds(first));
  // The key is gone, so a provider that answers as before helps nobody.
  raw.sync.profile.privateKey = original;
  const { length } = calls;
  await assert.rejects(read(), denied);
  assert.equal(calls.length, length);
  const { phase, value } = await store.load();
  assert.deepEqual([phase, value.enrollment, value.session], ["active", undefined, undefined]);
  assert.deepEqual(await store.ownerStatus(), { phase: "unusable", id });
  assert.equal(await account.lost(), true);
});

run("An outage ends nothing, and an answer that is no account does", async (connected) => {
  const { upstream, read, account } = connected;
  const { fetch } = upstream;
  const first = await read();
  for (const offline of [unreachable, async () => new Response(null, { status: 503 })]) {
    upstream.fetch = offline;
    await assert.rejects(read(), denied);
    // Who reads from the state that was there before the outage may go on.
    assert.ok(account.holds(first));
    upstream.fetch = fetch;
    assert.equal((await read()).snapshotId, first.snapshotId);
  }
  upstream.fetch = async () => Response.json({});
  await assert.rejects(read(), denied);
  assert.ok(!account.holds(first));
  upstream.fetch = fetch;
  const next = await read();
  assert.ok(next.digest === first.digest && next.snapshotId !== first.snapshotId);
});

run("A revocation during a read wins over the answer", async (connected) => {
  const { upstream, raw, read, store, account, id } = connected;
  const { fetch } = upstream;
  const first = await read();
  edit(raw);
  upstream.fetch = async (...args) => {
    const reply = await fetch(...args);
    assert.ok(account.revoke(id));
    return reply;
  };
  await assert.rejects(read(), denied);
  assert.ok(!account.holds(first));
  assert.equal(store.status().phase, "empty");
  assert.equal(account.revoke(id), false);
});

run("A new session is stored before it is used, and an outage keeps it", async (connected) => {
  const { upstream, expire, read, store, calls, rotated } = connected;
  const { fetch } = upstream;
  await expire();
  const { snapshotId } = (await store.load()).value;
  upstream.fetch = async (url, init) => {
    if (init.method === "POST") return fetch(url, init);
    const { session, until } = (await store.load()).value;
    assert.ok(session.refreshToken === rotated.refresh_token && until === undefined);
    return unreachable();
  };
  await assert.rejects(read(), denied);
  upstream.fetch = fetch;
  assert.equal((await read()).snapshotId, snapshotId);
  assert.deepEqual(calls, ["refresh", "sync"]);
});

for (const end of ["has no clear end", "the owner revokes"])
  run(`A session refresh that ${end} is never sent again`, async (connected) => {
    const { upstream, expire, read, store, account, id, rotated } = connected;
    await expire();
    let attempts = 0;
    assert.equal(await account.lost(), false);
    upstream.fetch = async () => {
      attempts++;
      const { value } = await store.load();
      assert.ok(value.until > Date.now() && !value.session);
      assert.equal(await account.lost(), false);
      if (end === "has no clear end") return unreachable();
      account.revoke(id);
      return Response.json(rotated);
    };
    await assert.rejects(read(), denied);
    await assert.rejects(read(), denied);
    assert.equal(attempts, 1);
    assert.equal(await account.lost(), true);
  });

run(
  "A refresh that a crash interrupted counts as lost once its time is over",
  async (connected) => {
    const { t, store, account, read, calls } = connected;
    t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const row = await store.load();
    const { session: _spent, ...rest } = row.value;
    await store.swap(row, "active", { ...rest, until: Date.now() + 1000 });
    assert.equal(await account.lost(), false);
    await assert.rejects(read(), denied);
    t.mock.timers.tick(1000);
    assert.equal(await account.lost(), true);
    assert.equal((await store.ownerStatus()).phase, "unusable");
    assert.deepEqual(calls, []);
    assert.ok(lost({ session: {} }) && lost({ enrollment: {} }));
  },
);

run(
  "Only an unused state can send a change, and sending one ends every state",
  async (connected) => {
    const { account, upstream, calls, read } = connected;
    const first = await read();
    const sent = [];
    const { fetch } = upstream;
    upstream.fetch = async (url, init) => {
      if (init.method === "GET" && url.endsWith("/sync")) return fetch(url, init);
      sent.push(init.method);
      return new Response(null, { status: 400 });
    };
    const body = { name: "2.a|b|c" };
    const answers = await account.change(async ({ read: fresh, submit, renew }) => {
      const old = await submit(
        { ...first, snapshotId: crypto.randomUUID() },
        { op: "create-folder", body },
      );
      const state = await fresh();
      const answer = await submit(state, { op: "create-folder", body });
      const again = await submit(state, { op: "create-folder", body });
      const next = await fresh();
      const renewed = await renew(next);
      assert.ok(renewed.snapshotId !== next.snapshotId && renewed.data === next.data);
      return [old, answer, again, state.snapshotId === next.snapshotId, account.holds(renewed)];
    });
    assert.deepEqual(answers, ["refused", "rejected", "refused", false, true]);
    assert.deepEqual(sent, ["POST"]);
    assert.ok(!account.holds(first));
    assert.ok(calls.every((call) => call === "sync"));
  },
);

run("Who reads a state again gets no opened item with it", async ({ raw, account }) => {
  edit(raw);
  const given = await account.use((state) => state);
  assert.ok(given.listing[0].items.length > 0);
  const again = await account.use((state) => state, { maxAge: 5000 });
  assert.ok(again.data === given.data && again.listing === undefined);
});

run("All readers share one admission of a received account", async (connected) => {
  const { data, enrollment } = await connected.read();
  const open = (account) =>
    openProvider(openSnapshot, account, enrollment, { op: "folders", offset: 0 });
  // Only a second admission would notice this.
  data.coverage = "other";
  (await open(data)).close();
  await assert.rejects(open({ ...data }));
});

run("Who accepts an older state still waits for a change that runs", async (connected) => {
  const { raw, read, account } = connected;
  const first = await read();
  const seen = [];
  let recent;
  await account.change(async ({ read: fresh }) => {
    recent = account.use((state) => seen.push(state.snapshotId), { maxAge: 5000 });
    edit(raw);
    await fresh();
    assert.deepEqual(seen, []);
  });
  await recent;
  assert.ok(seen.length === 1 && seen[0] !== first.snapshotId);
});

run("A record that no longer opens counts as lost", async (connected) => {
  const { store, account } = connected;
  const load = store.load.bind(store);
  store.load = async () => {
    await load();
    throw new Error("private failure");
  };
  assert.equal(await account.lost(), true);
});
