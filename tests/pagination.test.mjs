import assert from "node:assert/strict";
import { test } from "node:test";
import { openSnapshot } from "../.build/bw_client.js";
import { createClient } from "../packages/client/src/index.ts";
import { exchange } from "../workers/vault/operations.mjs";
import { publish } from "./harness/publish.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { compare } from "./setup.mjs";
import { setupSnapshot } from "./managed.mjs";
import { repeatCipher } from "./fixtures.mjs";

test("Publication checks the full snapshot, then opens each requested page or item", () =>
  compare("uri-totp", async ({ prepared, local, enrollment }) => {
    const data = repeatCipher(prepared);
    const ids = data.ciphers.map((row) => row.id);
    const { control, account, stamp, ciphertext, record } = await setupSnapshot(data, enrollment);
    const opened = [];
    const observe = (raw, ...args) => {
      opened.push(JSON.parse(raw).ciphers.map((row) => row.id));
      return openSnapshot(raw, ...args);
    };
    const client = createClient({
      ...account,
      exchange: (raw, auth) => exchange(control, observe, raw, auth),
    });
    assert.equal(await publish(control, observe, account.connectionId, stamp, ciphertext), true);
    const catalog = await client.catalog();
    assert.deepEqual(
      catalog.items.map((row) => row.id),
      ids,
    );
    const field = (id) => client.field(catalog, id, "login.password", false);
    const last = await field(ids.at(-1));
    assert.ok(last.value === local.items[0].login.password);
    assert.deepEqual(opened, [
      ids,
      ids.slice(0, 64),
      ids.slice(64, 128),
      ids.slice(128),
      ids.slice(128),
    ]);
    await assert.rejects(field(crypto.randomUUID()));

    // The last item is outside the first page. A change there must still
    // invalidate the first page and an individual read of the first item.
    const original = control.current;
    data.ciphers.at(-1).id = crypto.randomUUID();
    control.current = async (id) => ({ ...(await original(id)), ciphertext: JSON.stringify(data) });
    await assert.rejects(client.catalog());
    await assert.rejects(field(ids[0]));
    control.current = original;
    record.active = false;
    await assert.rejects(field(ids[0]));
    assert.equal(opened.length, 5);
  }));

test("A duplicate across page boundaries prevents publication", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const data = repeatCipher(prepared);
    data.ciphers.at(-1).id = data.ciphers[0].id;
    const { stage, client } = await setupSnapshot(data, enrollment);
    await assert.rejects(stage());
    await assert.rejects(client.catalog());
  }));

test("The envelope limit counts UTF-8 bytes", async () => {
  await assert.rejects(fingerprint("中".repeat(6 * 1024 * 1024)));
});
