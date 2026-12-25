// Drive the real Worker outputs through the SDK. Only this fixture writes
// to the disposable upstream. Its account and response bodies stay local.
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { prepare, rawFixture } from "./fixtures.mjs";
import { localAccount } from "./local.mjs";
import { changeTools, checkAnnotations, checkChanges, readTools } from "./vaultwarden-changes.mjs";
import { personalItem } from "./vaultwarden.mjs";

// Use the same public test key as the seeded login. Put a common marker
// in the protected test fields to catch leaks through aliases.
async function examples(input) {
  const fixture = await localAccount(prepare(rawFixture("uri-totp")), nodeSdk);
  const key = Uint8Array.fromBase64(fixture.material.userKey);
  fixture.close();
  const seal = (text) => nodeSdk.PureCrypto.symmetric_encrypt_string(text, key);
  const hidden = (label) => seal("private-marker-" + label);
  const field = (type, value, linkedId = null) => ({
    name: seal("Example"),
    type,
    value,
    linkedId,
  });
  try {
    const first = {
      ...input,
      name: seal("Demo initial"),
      notes: seal("Visible note"),
      login: { ...input.login, username: seal("Example user"), password: hidden("password") },
      fields: [
        field(0, seal("Visible text")),
        field(1, hidden("field")),
        field(2, seal("true")),
        field(3, null, 101),
      ],
      passwordHistory: [{ password: hidden("history"), lastUsedDate: "2025-01-01T00:00:00.000Z" }],
    };
    return {
      first,
      update: {
        ...first,
        name: seal("Demo changed"),
        notes: seal("Updated note"),
        login: { ...first.login, username: seal("New user") },
        fields: [field(0, seal("Updated text")), ...first.fields.slice(1)],
        favorite: true,
      },
      folder: { name: seal("New folder") },
      note: { type: 2, name: seal("Note"), secureNote: { type: 0 }, notes: seal("Secure note") },
      card: {
        type: 3,
        name: seal("Card"),
        card: {
          cardholderName: seal("Example holder"),
          brand: seal("Example"),
          expMonth: seal("11"),
          expYear: seal("2030"),
          number: seal("4111 1122 3344 1234"),
          code: hidden("code"),
        },
        fields: [300, 301, 302, 303, 304, 305].map((id) => field(3, null, id)),
      },
      identity: {
        type: 4,
        name: seal("Identity"),
        identity: {
          firstName: seal("Example"),
          ssn: seal("Example ID"),
          passportNumber: seal("Example passport"),
          licenseNumber: seal("Example license"),
        },
      },
      ssh: {
        type: 5,
        name: seal("SSH key"),
        sshKey: {
          privateKey: hidden("key"),
          publicKey: seal("ssh-ed25519 example"),
          keyFingerprint: seal("SHA256:example"),
        },
      },
      passkey: {
        type: 1,
        name: seal("Passkey"),
        login: rawFixture("uri-passkey").sync.ciphers[0].login,
      },
    };
  } finally {
    key.fill(0);
  }
}

function reader(client, ops) {
  return async (name, args = {}, unavailable = false) => {
    const count = ops.length;
    const response = await client.callTool({ name, arguments: args });
    assert.deepEqual(ops.slice(count), ["sync"]);
    // Compare predicates so failures never print a tool result or a current code.
    assert.ok(!/private-marker-|otpauth:\/\//iu.test(JSON.stringify(response)));
    assert.equal(Boolean(response.isError), unavailable);
    if (unavailable) return;
    try {
      return JSON.parse(response.content[0].text);
    } catch {
      assert.fail("Expected an MCP tool result in JSON");
    }
  };
}

async function checkKinds(tool, create, data) {
  const note = create(data.note);
  const card = create(data.card);
  const identity = create(data.identity);
  const ssh = create(data.ssh);
  const passkey = create(data.passkey);
  const active = await tool("search_items");
  assert.ok(active.items.length === 5 && active.unsupportedCount === 0 && active.complete);
  const get = async ({ id }) => (await tool("get_item", { id, snapshot: active.snapshot })).item;
  assert.ok((await get(note)).notes === "Secure note");
  const payment = await get(card);
  const parts = { first6: "411111", last4: "1234" };
  const listed = active.items.find(({ id }) => id === card.id);
  assert.ok(
    isDeepStrictEqual(listed.cardNumber, parts) && isDeepStrictEqual(payment.cardNumber, parts),
  );
  // Random IDs and dates could contain the middle digits by chance.
  const visible = [listed, payment].map((row) => ({ ...row, id: null, revisionDate: null }));
  assert.ok(!/112233|1122 33/u.test(JSON.stringify(visible)));
  assert.ok(
    isDeepStrictEqual(payment.card, {
      cardholderName: "Example holder",
      brand: "Example",
      expMonth: "11",
      expYear: "2030",
    }),
  );
  assert.ok(
    isDeepStrictEqual(
      payment.fields.filter((f) => "value" in f).map((f) => f.linkedId),
      [300, 301, 302, 304],
    ),
  );
  assert.equal(payment.hidden.code.length, "private-marker-code".length);
  const { identity: person } = await get(identity);
  assert.ok(
    person.ssn === "Example ID" &&
      person.passportNumber === "Example passport" &&
      person.licenseNumber === "Example license",
  );
  const { passkeys } = await get(passkey);
  assert.ok(
    passkeys.length === 1 &&
      isDeepStrictEqual(Object.keys(passkeys[0]).sort(), [
        "creationDate",
        "rpId",
        "rpName",
        "userDisplayName",
        "userName",
      ]),
  );
  const { sshKey, hidden } = await get(ssh);
  assert.ok(
    isDeepStrictEqual(sshKey, {
      publicKey: "ssh-ed25519 example",
      fingerprint: "SHA256:example",
    }),
  );
  assert.equal(hidden.privateKey.length, "private-marker-key".length);
  // Changes of the values of an SSH key are not there yet.
  return [note, card, identity, passkey].map(({ id }) => id);
}

export async function mcpFixture(t) {
  const { input, target, put, call, read } = await personalItem(t);
  const data = await examples(input);
  put(target, { ...data.first, lastKnownRevisionDate: read().revisionDate });
  const original = read();
  assert.ok(
    original.fields.length === 4 &&
      original.fields[1].type === 1 &&
      original.passwordHistory.length === 1 &&
      original.login.totp,
  );
  const { id } = original;
  const create = (fields) =>
    call("/api/ciphers", {
      ...fields,
      encryptedFor: input.encryptedFor,
      favorite: false,
      reprompt: 0,
    });
  const records = () => call("/api/sync");
  // Pass a request of Sync on to the local server. The simulated session has
  // another user ID, so name the local owner of the same key instead.
  const forwarding = {
    lose: false,
    send(method, path, raw, userId) {
      const body = raw ? JSON.parse(raw) : undefined;
      if (body && /^\/ciphers(?:\/[0-9a-f-]{36})?$/u.test(path)) {
        assert.equal(body.encryptedFor, userId);
        body.encryptedFor = input.encryptedFor;
      }
      return call("/api" + path, body, method);
    },
  };
  async function check({ client, ops }) {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((tool) => tool.name).sort(), [...changeTools, ...readTools].sort());
    checkAnnotations(tools);
    const beforeReads = ops.length;
    const tool = reader(client, ops);
    const search = (args) => tool("search_items", args);
    const get = async ({ snapshot }, totp = false) =>
      (await tool("get_item", { id, snapshot, totp })).item;
    const stale = ({ snapshot }) => tool("get_item", { id, snapshot }, true);

    const first = await search();
    const [row] = first.items;
    assert.ok(
      first.items.length === 1 &&
        row.name === "Demo initial" &&
        row.username === "Example user" &&
        row.id === id &&
        !row.favorite &&
        row.hasTotp,
    );
    const item = await get(first);
    assert.ok(
      item.notes === "Visible note" &&
        item.totp === null &&
        !("password" in item) &&
        item.passwordHistory.length === 1 &&
        item.passwordHistory[0].hidden.length === "private-marker-history".length,
    );
    assert.ok(
      item.fields.length === 4 &&
        item.fields[0].value === "Visible text" &&
        item.fields[1].hidden.length === "private-marker-field".length,
    );
    assert.ok((await tool("list_folders", { snapshot: first.snapshot })).folders.length === 0);
    const { totp } = await get(first, true);
    assert.ok(/^[0-9]{6}$/u.test(totp.value));
    assert.ok((await search({ query: "private-marker" })).items.length === 0);

    put(target, { ...data.update, lastKnownRevisionDate: original.revisionDate });
    const edited = read();
    assert.ok(edited.favorite && edited.revisionDate !== original.revisionDate);
    await stale(first);
    const fresh = await search({
      favorite: true,
      queryMode: "allTerms",
      query: "changed New user",
    });
    assert.ok(
      fresh.items.length === 1 &&
        fresh.items[0].id === id &&
        fresh.snapshot !== first.snapshot &&
        fresh.items[0].name === "Demo changed",
    );
    const detail = await get(fresh);
    assert.ok(
      detail.notes === "Updated note" &&
        detail.fields[0].value === "Updated text" &&
        detail.fields.length === 4,
    );
    assert.ok((await search({ query: "Demo initial" })).items.length === 0);

    const { id: folderId } = call("/api/folders", data.folder);
    await tool("list_folders", { snapshot: fresh.snapshot }, true);
    const folders = await tool("list_folders");
    assert.ok(
      folders.folders.length === 1 &&
        folders.folders[0].id === folderId &&
        folders.folders[0].name === "New folder",
    );
    put("/api/ciphers/move", { ids: [id], folderId });
    assert.ok(read().revisionDate === edited.revisionDate);
    await stale(folders);
    const moved = await search({ folderId });
    assert.ok(
      moved.snapshot !== folders.snapshot &&
        moved.items.length === 1 &&
        moved.items[0].folderId === folderId,
    );
    assert.ok((await search({ folderId: null })).items.length === 0);

    put(target + "/archive");
    await stale(moved);
    assert.equal((await search()).items.length, 0);
    const archived = await search({ state: "archived" });
    assert.ok(archived.items.length === 1 && archived.items[0].state === "archived");
    assert.ok((await get(archived)).archived);
    const inactive = await get(archived, true);
    assert.ok(!inactive.hasTotp && inactive.totp === null);
    put(target + "/delete");
    const trash = await search({ state: "trash" });
    assert.ok(trash.items.length === 1 && trash.items[0].state === "trash");
    const deleted = await get(trash, true);
    assert.ok(!deleted.hasTotp && deleted.totp === null);
    put(target + "/restore");
    assert.ok((await search({ state: "archived" })).items.length === 1);
    const kinds = await checkKinds(tool, create, data);
    t.diagnostic(`Checked ${ops.length - beforeReads} tool calls with one sync each`);
    await checkChanges({ client, ops, forwarding, call, items: [id, ...kinds] });
  }
  return { check, upstream: { records, forwarding } };
}
