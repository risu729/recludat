// Change isolated Vaultwarden through the packaged MCP tools and compare its
// own encrypted records before and after each call.
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";

export const changeTools = [
  "add_field",
  "archive_item",
  "create_folder",
  "create_item",
  "create_login",
  "create_note",
  "delete_folder",
  "edit_item_uris",
  "move_item",
  "rename_folder",
  "restore_item",
  "restore_item_uris",
  "restore_item_values",
  "set_favorite",
  "set_item_values",
  "trash_item",
  "unarchive_item",
];

export const readTools = [
  "get_item",
  "list_changes",
  "list_folders",
  "list_item_history",
  "search_items",
];

const destructive = [
  "delete_folder",
  "edit_item_uris",
  "rename_folder",
  "restore_item_uris",
  "restore_item_values",
  "set_item_values",
  "trash_item",
];

export function checkAnnotations(tools) {
  for (const { name, annotations, inputSchema } of tools) {
    assert.equal(inputSchema.additionalProperties, false);
    assert.equal(annotations.readOnlyHint, !changeTools.includes(name));
    assert.equal(annotations.destructiveHint, destructive.includes(name));
    if (!annotations.readOnlyHint) assert.ok(inputSchema.required.includes("snapshot"));
  }
}

const addresses = ({ uris }) => uris.map(({ uri }) => uri);
const seed = "JBSWY3DPEHPK3PXP";

// Replace values and bring them back. The server must keep the item's own
// history as it was sent, and Recludat every earlier state.
async function checkOverwrites({ invoke, ops, change, stored, detail, id }) {
  const requests = ["GET item", "PUT item"];
  const before = stored(id);
  await change("set_item_values", { id, values: [{ field: "totp", value: seed }] }, requests);
  const values = [
    { field: "password", generate: { length: 32 } },
    { field: "username", value: "next@example.test" },
    { field: "custom", name: "Region", value: "Next region" },
  ];
  const refused = await change("set_item_values", { id, values }, [], "refused");
  assert.equal(refused.reason, "not-empty");
  await change("set_item_values", { id, values, overwrite: true }, requests);
  const replaced = stored(id);
  assert.notEqual(replaced.login.password, before.login.password);
  assert.equal(replaced.passwordHistory.length, 1);
  assert.match(replaced.passwordHistory[0].password, /^2\./u);
  assert.equal(replaced.key, before.key);
  assert.equal(replaced.name, before.name);
  assert.equal((await detail(id)).username, "next@example.test");
  assert.ok((await detail(id)).hasTotp);
  const add = ["https://accounts.example.test/"];
  await change("edit_item_uris", { id, add }, requests);
  assert.deepEqual(addresses(await detail(id)), ["https://shop.example.test/register", ...add]);

  const { versions, nextBefore } = await invoke("list_item_history", { id });
  assert.equal(nextBefore, null);
  assert.deepEqual(
    versions.map(({ written }) => written.map(({ field }) => field)),
    [["uris"], ["password", "username", "custom"], ["totp"]],
  );
  const [password, username, region] = versions[1].written;
  const { hidden, ...entry } = password;
  assert.deepEqual(entry, { field: "password", withheld: true });
  assert.equal(hidden.length, 20);
  assert.equal(username.oldValue, "shop@example.test");
  assert.equal(region.oldValue, "Example region");
  const { version } = versions[1];
  const fields = [{ field: "password" }, { field: "username" }];
  await change("restore_item_values", { id, version, fields }, requests);
  assert.equal((await detail(id)).username, "shop@example.test");
  assert.equal(stored(id).passwordHistory.length, 2);
  await change("restore_item_uris", { id, version: versions[0].version }, requests);
  assert.deepEqual(addresses(await detail(id)), ["https://shop.example.test/register"]);

  const sent = ops.length;
  const { changes } = await invoke("list_changes", { id });
  assert.equal(ops.length, sent);
  assert.deepEqual(
    changes.slice(0, 2).map(({ operation, status, changedBy }) => [operation, status, changedBy]),
    [
      ["restore-uris", "done", "recludat"],
      ["restore-values", "done", "recludat"],
    ],
  );
  assert.equal(changes[0].revisionBefore, changes[1].revisionAfter);
  assert.ok(changes.some(({ operationId }) => operationId === version));
}

export async function checkChanges({ client, ops, forwarding, call, items }) {
  const invoke = async (name, args) => {
    const response = await client.callTool({ name, arguments: args });
    assert.ok(!response.isError, name);
    assert.ok(!/private-marker-|otpauth:\/\//iu.test(JSON.stringify(response)));
    return JSON.parse(response.content[0].text);
  };
  let snapshot;
  // Name the provider requests of each call. A change reads the account
  // before and after it, and compares an existing item just before it. A
  // refused one reads the account only before it.
  const change = async (name, args, requests, status = "done") => {
    const count = ops.length;
    const result = await invoke(name, { ...args, snapshot });
    assert.equal(result.status, status, name + " " + result.reason);
    const last = requests.length && status !== "refused" ? ["sync"] : [];
    assert.deepEqual(ops.slice(count), ["sync", ...requests, ...last]);
    if (result.snapshot) snapshot = result.snapshot;
    return result;
  };
  const stored = (id) => call("/api/ciphers/" + id);
  const detail = async (id) => (await invoke("get_item", { id, snapshot })).item;
  ({ snapshot } = await invoke("search_items", {}));

  const created = await change(
    "create_login",
    {
      name: "Example shop",
      username: "shop@example.test",
      uris: ["https://shop.example.test/register"],
    },
    ["POST /ciphers"],
  );
  const { id } = created;
  const record = stored(id);
  assert.match(record.login.password, /^2\./u);
  assert.ok(!record.organizationId && record.type === 1);
  const item = await detail(id);
  assert.ok(item.name === "Example shop" && item.username === "shop@example.test");
  assert.deepEqual(addresses(item), ["https://shop.example.test/register"]);

  const folder = await change("create_folder", { name: "Example folder" }, ["POST /folders"]);
  const repeated = await change("create_folder", { name: "Example folder" }, [], "refused");
  assert.equal(repeated.reason, "name-in-use");
  await change("move_item", { id, folderId: folder.id }, ["GET item", "PUT /ciphers/move"]);
  assert.equal(stored(id).folderId, folder.id);
  assert.equal(stored(id).revisionDate, record.revisionDate);
  // The server sets the folder together with the favorite.
  for (const favorite of [true, false]) {
    await change("set_favorite", { id, favorite }, ["GET item", "PUT item/partial"]);
    const { folderId, favorite: now, revisionDate } = stored(id);
    assert.deepEqual([folderId, now, revisionDate], [folder.id, favorite, record.revisionDate]);
  }
  const renaming = { id: folder.id, name: "Renamed folder" };
  await change("rename_folder", renaming, ["GET folder", "PUT folder"]);
  const { folders } = await invoke("list_folders", {});
  assert.equal(folders.find((entry) => entry.id === folder.id).name, "Renamed folder");
  assert.equal(stored(id).folderId, folder.id);
  const [earlier] = (await invoke("list_item_history", { id: folder.id })).versions;
  assert.equal(earlier.written[0].oldValue, "Example folder");
  const text = { name: "Example note", notes: "Example text" };
  const note = await change("create_note", { ...text, folderId: folder.id }, ["POST /ciphers"]);
  const saved = await detail(note.id);
  assert.ok(saved.kind === "note" && saved.notes === text.notes);
  assert.equal(stored(note.id).folderId, folder.id);
  // Only an empty folder can be deleted. An item in the trash counts too.
  const occupied = async () => {
    const { reason } = await change("delete_folder", { id: folder.id }, [], "refused");
    assert.equal(reason, "folder-not-empty");
  };
  await occupied();
  await change("move_item", { id, folderId: null }, ["GET item", "PUT /ciphers/move"]);
  await change("trash_item", { id: note.id }, ["GET item", "PUT item/delete"]);
  await occupied();
  await change("restore_item", { id: note.id }, ["GET item", "PUT item/restore"]);
  await change("move_item", { id: note.id, folderId: null }, ["GET item", "PUT /ciphers/move"]);
  const contents = [stored(id), stored(note.id)];
  await change("delete_folder", { id: folder.id }, ["sync", "DELETE folder"]);
  const left = (await invoke("list_folders", {})).folders;
  assert.ok(!left.some((entry) => entry.id === folder.id));
  assert.ok(isDeepStrictEqual([stored(id), stored(note.id)], contents));
  const gone = await change("delete_folder", { id: folder.id }, [], "refused");
  assert.equal(gone.reason, "folder-not-found");

  const made = [];
  for (const content of [
    { card: { cardholderName: "Example Person", number: "4111111111111111", code: "987" } },
    { identity: { firstName: "Example", city: "Tokyo" } },
  ]) {
    const [[kind, values]] = Object.entries(content);
    const { id: added } = await change("create_item", { name: "Example " + kind, ...content }, [
      "POST /ciphers",
    ]);
    const encrypted = Object.entries(stored(added)[kind]).filter(([, value]) => value);
    assert.deepEqual(encrypted.map(([key]) => key).toSorted(), Object.keys(values).toSorted());
    assert.ok(encrypted.every(([, value]) => value.startsWith("2.")));
    const { number, code: _code, ...visible } = values;
    const shown = await detail(added);
    assert.equal(shown.kind, kind);
    for (const [key, value] of Object.entries(visible)) assert.equal(shown[kind][key], value);
    if (number) assert.deepEqual(shown.cardNumber, { first6: "411111", last4: "1111" });
    made.push(added);
  }
  const { id: key } = await change("create_item", { name: "Example key", sshKey: {} }, [
    "POST /ciphers",
  ]);
  assert.equal(stored(key).type, 5);
  assert.ok(Object.values(stored(key).sshKey).every((value) => value.startsWith("2.")));
  assert.match((await detail(key)).sshKey.publicKey, /^ssh-ed25519 /u);
  made.push(key);
  // This server has not turned the newer types on.
  const account = { name: "Example account", bankAccount: { bankName: "Example" } };
  const unoffered = await change("create_item", account, ["GET /config"], "refused");
  assert.equal(unoffered.reason, "type-not-offered");
  // The claim of that attempt retired the snapshot.
  assert.equal(unoffered.snapshot, null);
  ({ snapshot } = await invoke("search_items", {}));
  const secret = { id, name: "Secret", value: "private-marker-hidden", hidden: true };
  await change("add_field", secret, ["GET item", "PUT item"]);
  assert.equal(stored(id).fields.at(-1).type, 1);
  await detail(id);

  // Vaultwarden replaces the entire item. Everything except the new field
  // must be the text that it had before, for every supported kind.
  for (const target of [id, ...made, ...items]) {
    const before = stored(target);
    const args = { id: target, name: "Region", value: "Example region" };
    await change("add_field", args, ["GET item", "PUT item"]);
    await change("add_field", { id: target, name: "Checked", value: true }, [
      "GET item",
      "PUT item",
    ]);
    const after = stored(target);
    const { fields } = after;
    assert.equal(fields.length, (before.fields?.length ?? 0) + 2);
    const comparable = ({ fields: _fields, revisionDate: _revision, data: _data, ...rest }) => rest;
    // Compare predicates, so that a failure never prints a record.
    assert.ok(isDeepStrictEqual(comparable(after), comparable(before)));
    assert.ok(isDeepStrictEqual(fields.slice(0, -2), before.fields ?? []));
    const visible = (await detail(target)).fields.slice(-2);
    assert.deepEqual(
      visible.map(({ name, value }) => [name, value]),
      [
        ["Region", "Example region"],
        ["Checked", true],
      ],
    );
    const again = await change("add_field", args, [], "refused");
    assert.equal(again.reason, "name-in-use");
  }

  const states = [
    ["archive_item", "archive", ({ archivedDate }) => archivedDate],
    ["unarchive_item", "unarchive", ({ archivedDate }) => !archivedDate],
    ["trash_item", "delete", ({ deletedDate }) => deletedDate],
    ["restore_item", "restore", ({ deletedDate }) => !deletedDate],
  ];
  const content = ({ revisionDate: _r, archivedDate: _a, deletedDate: _d, ...rest }) => rest;
  const kept = content(stored(id));
  for (const [name, action, reached] of states) {
    await change(name, { id }, ["GET item", "PUT item/" + action]);
    assert.ok(reached(stored(id)), name);
    assert.ok(isDeepStrictEqual(content(stored(id)), kept));
    await change(name, { id }, [], "unchanged");
  }

  await checkOverwrites({ invoke, ops, change, stored, detail, id });

  // The server applies the change, and the answer never arrives.
  const stale = snapshot;
  forwarding.lose = true;
  const args = { name: "Lost answer", username: "lost@example.test" };
  const lost = await change("create_login", args, ["POST /ciphers"]);
  forwarding.lose = false;
  const count = ops.length;
  const repeat = await invoke("create_login", { ...args, snapshot: stale });
  assert.deepEqual([repeat.status, repeat.id], ["done", lost.id]);
  assert.deepEqual(ops.slice(count), ["sync"]);
  const { reason } = await invoke("trash_item", { id: lost.id, snapshot: stale });
  assert.equal(reason, "stale-snapshot");

  // An edit by another client retires the snapshot of every later change.
  call("/api/ciphers/" + id + "/archive", undefined, "PUT");
  const refused = await change("trash_item", { id }, [], "refused");
  assert.equal(refused.reason, "stale-snapshot");
  assert.ok(!stored(id).deletedDate);
}
