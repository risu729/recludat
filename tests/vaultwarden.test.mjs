import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { v1Password, legacyUsername } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { baseUrl, email, mapAccount, personalItem, seed, start } from "./vaultwarden.mjs";
import { now, page } from "./fixtures.mjs";
import { localAccount, localCandidates, localValue } from "./local.mjs";
import { restore } from "./setup.mjs";
import { createClient } from "../packages/client/src/index.ts";
import { makeBackend, setupSnapshot, password, unavailable } from "./managed.mjs";
import {
  checkVaultwardenEnrollment,
  vaultwardenOrigin,
} from "./enrollment-provider-vaultwarden.mjs";
import { isTotpSeed } from "pateat/packages/bitwarden/src/totp";

test("Vaultwarden preserves only the history supplied with a full replacement", async (t) => {
  const { input, target, read, put } = await personalItem(t);
  const original = read();
  assert.ok(
    original.login.password &&
      new Set([input.name, original.login.password, legacyUsername]).size === 3,
  );
  const previous = { password: input.name, lastUsedDate: "2024-01-30T17:55:36.150000Z" };
  const fields = [{ type: 1, name: input.name, value: legacyUsername, linkedId: null }];
  const stored = { ...input, fields, passwordHistory: [previous] };
  put(target, { ...stored, lastKnownRevisionDate: original.revisionDate });
  const before = read();
  assert.ok(before.fields[0].value === legacyUsername && before.passwordHistory.length === 1);

  // Exercise server persistence only. An official client can build its own history.
  const change = {
    ...stored,
    fields: [{ ...fields[0], value: input.name }],
    login: { ...input.login, password: legacyUsername },
  };
  put(target, { ...change, lastKnownRevisionDate: before.revisionDate });
  const updated = read();
  assert.ok(updated.login.password === legacyUsername && updated.fields[0].value === input.name);
  assert.ok(
    updated.passwordHistory.length === 1 &&
      updated.passwordHistory[0].password === previous.password &&
      updated.passwordHistory[0].lastUsedDate === previous.lastUsedDate,
  );
  const notesEdit = { ...change, notes: input.name, lastKnownRevisionDate: updated.revisionDate };
  delete notesEdit.passwordHistory;
  put(target, notesEdit);
  const after = read();
  assert.ok(after.notes === input.name && after.passwordHistory === null);
});

test("Vaultwarden moves and archives can be lost despite a matching item revision", async (t) => {
  const { input, target, read, call, put } = await personalItem(t);
  const { id: folderId } = call("/api/folders", { name: input.name });
  const before = read();
  const ids = [before.id];
  const revision = call("/api/accounts/revision-date");
  put("/api/ciphers/move", { ids, folderId });
  const moved = read();
  assert.ok(moved.folderId === folderId && moved.revisionDate === before.revisionDate);
  const movedRevision = call("/api/accounts/revision-date");
  assert.ok(movedRevision > revision);
  put(target + "/archive");
  const archived = read();
  assert.ok(
    archived.archivedDate &&
      archived.folderId === folderId &&
      archived.revisionDate === before.revisionDate,
  );
  assert.ok(call("/api/accounts/revision-date") > movedRevision);

  put(target, {
    ...input,
    folderId: before.folderId,
    archivedDate: before.archivedDate,
    notes: input.name,
    lastKnownRevisionDate: before.revisionDate,
  });
  const after = read();
  assert.ok(after.notes === input.name && !after.folderId && !after.archivedDate);

  // An error is not evidence that every member of a batch was left alone.
  assert.throws(
    () => put("/api/ciphers/move", { ids: [before.id, randomUUID()], folderId }),
    /returned 400$/u,
  );
  assert.ok(read().folderId === folderId);
  put(target + "/archive");
  const archiveDate = read().archivedDate;
  put(target + "/delete");
  const trashed = read();
  assert.ok(
    archiveDate &&
      trashed.deletedDate &&
      trashed.archivedDate === archiveDate &&
      trashed.folderId === folderId,
  );
  put(target + "/restore");
  const restored = read();
  assert.ok(
    !restored.deletedDate &&
      restored.archivedDate === archiveDate &&
      restored.folderId === folderId,
  );
});

for (const accountVersion of ["v1", "v2"]) {
  test(`The owner browser enrolls a pinned Vaultwarden ${accountVersion} session and Sync refreshes it`, async (t) => {
    const server = start(vaultwardenOrigin);
    t.after(server.stop);
    const { created } = await seed(server.send, accountVersion);
    await checkVaultwardenEnrollment(server.request, {
      email,
      password: v1Password,
      itemId: created.id,
      accountVersion,
    });
  });
}

test("Vaultwarden accepts synthetic creation, encrypted update and a new managed selection", async (t) => {
  const server = start();
  t.after(server.stop);
  const { send } = server;
  const { token, input, created } = await seed(send);
  const data = mapAccount(token, send("/api/sync", undefined, token.access_token));
  assert.equal(data.ciphers.length, 1);
  const local = await localAccount(data, nodeSdk);
  t.after(local.close);
  const enrollment = { ...local.material, email, profile: data.binding.profile };
  const remote = await restore(data, enrollment);
  t.after(remote.close);
  assert.deepEqual(localCandidates(local.items, data, page), [created.id]);
  assert.equal(remote.items[0].id, created.id);
  for (const slot of ["login.username", "login.password", "login.totp-code"]) {
    const code = slot === "login.totp-code";
    const actual = JSON.parse(await remote.opened.field(created.id, slot, code, now, isTotpSeed));
    assert.deepEqual(actual, localValue(local.items[0], data, slot, code));
  }
  // Keep the same client and extension instance across the generation change.
  let live = await setupSnapshot(data, enrollment, randomUUID());
  assert.equal(await live.stage(), true);
  const client = createClient({ ...live.account, exchange: (...args) => live.send(...args) });
  const { backend } = makeBackend(client, { ...live.account, server: baseUrl });
  async function managedChoice() {
    const { preferred } = await backend.candidates(password);
    assert.equal(preferred?.id, created.id);
    return preferred;
  }
  assert.deepEqual(
    await backend.use(await managedChoice()),
    localValue(local.items[0], data, password.slot),
  );
  const retained = await managedChoice();
  const firstCatalog = await client.catalog();
  const revision = send("/api/accounts/revision-date", undefined, token.access_token);
  // Replace just one encrypted fixture field. This isolated upstream test
  // exercises mapping after an edit. It is not the product's write handler.
  const change = {
    ...input,
    login: { ...input.login, password: legacyUsername },
    lastKnownRevisionDate: created.revisionDate,
  };
  const updated = send("/api/ciphers/" + created.id, change, token.access_token, "PUT");
  assert.equal(updated.id, created.id);
  const nextRevision = send("/api/accounts/revision-date", undefined, token.access_token);
  assert.ok(typeof revision === "number" && nextRevision > revision);
  const changed = mapAccount(token, send("/api/sync", undefined, token.access_token));
  const reopened = await localAccount(changed, nodeSdk);
  t.after(reopened.close);
  assert.equal(reopened.items.length, 1);
  assert.equal(reopened.items[0].login.username, local.items[0].login.username);
  assert.notEqual(reopened.items[0].login.password, local.items[0].login.password);
  assert.deepEqual(
    localValue(reopened.items[0], changed, "login.totp-code", true),
    localValue(local.items[0], data, "login.totp-code", true),
  );
  live.record.active = false;
  const next = await setupSnapshot(changed, enrollment, randomUUID());
  assert.equal(await next.stage(), true);
  live = next;
  assert.deepEqual(await backend.use(retained), unavailable);
  await assert.rejects(client.field(firstCatalog, created.id, password.slot, false));
  assert.deepEqual(
    await backend.use(await managedChoice()),
    localValue(reopened.items[0], changed, password.slot),
  );
});
