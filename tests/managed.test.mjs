import assert from "node:assert/strict";
import { test } from "node:test";
import { compare } from "./setup.mjs";
import { cases, page, snapshot, origin } from "./fixtures.mjs";
import { matchLoginUris } from "pateat/apps/extension/src/crypto/uri-candidates";
import { localCandidates, localValue } from "./local.mjs";
import {
  assertion,
  fixtureRegex,
  makeBackend,
  password,
  setupSnapshot,
  unavailable,
} from "./managed.mjs";

for (const name of cases) {
  test(`Real managed Pateat and both WASM clients: ${name}`, () =>
    compare(name, async ({ prepared, local, enrollment }) => {
      const mock = await setupSnapshot(prepared, enrollment);
      await assert.rejects(mock.client.catalog());
      assert.equal(await mock.stage(), true);
      const catalog = await mock.client.catalog();
      assert.deepEqual(
        catalog.items.map((item) => item.id),
        local.items.map((item) => item.id),
      );
      assert.equal(JSON.stringify(catalog).includes(enrollment.userKey), false);
      if (name === "equivalent" || name === "uri-totp") {
        const destination = "https://synthetic.equivalent.test/login";
        const expected = name === "equivalent" ? [local.items[0].id] : [];
        assert.deepEqual(localCandidates(local.items, prepared, destination), expected);
        const alternate = makeBackend(mock.client, mock.account, destination).backend;
        const candidates = await alternate.candidates(password);
        assert.equal(candidates.kind, "ready");
        assert.deepEqual(
          candidates.choices.map((i) => i.id),
          expected,
        );
        if (name === "equivalent") {
          assert.equal(candidates.preferred.id, expected[0]);
          assert.deepEqual(
            await alternate.use(candidates.preferred),
            localValue(local.items[0], prepared, password.slot),
          );
        } else assert.equal(candidates.preferred, undefined);
      }
      const { backend } = makeBackend(mock.client, mock.account);
      const result = await backend.candidates(password);
      assert.equal(result.kind, "ready");
      // Local host evaluates regular expressions in a second pass. The original
      // standalone parser baseline deliberately had no such callback.
      const loginUris = new Map(
        local.items
          .filter((i) => i.type === 1 && !i.deletedDate && !i.archivedDate)
          .map((i) => [i.id, i.login.uris ?? []]),
      );
      const live = await matchLoginUris(
        { ...mock.account, snapshotId: snapshot },
        page,
        prepared.uriMatchContext,
        loginUris,
        fixtureRegex,
      );
      assert.equal(live.ok, true);
      const ids = live.data.candidates.map((c) => c.itemId);
      if (name === "regex" || name === "mixed") assert.equal(ids.length, local.items.length);
      assert.deepEqual(
        result.choices.map((item) => item.id),
        ids,
      );
      if (ids.length > 1) assert.equal(result.preferred, undefined);
      const [first] = result.choices;
      if (first) {
        const localItem = local.items.find((i) => i.id === first.id);
        assert.deepEqual(await backend.use(first), localValue(localItem, prepared, password.slot));
        assert.deepEqual(await backend.use(first), unavailable);
        assert.equal(
          await backend.loginField({
            account: { itemId: first.id, connectionId: mock.account.connectionId, origin },
            connection: {
              id: mock.account.connectionId,
              userId: mock.account.userId,
              server: "cloud-us",
              provider: "bitwarden",
              state: "ready",
              snapshotId: snapshot,
            },
            fieldId: "login.username",
          }),
          localItem.login.username,
        );
        if (name === "uri-totp" || name === "custom-code") {
          for (const [slot, code] of [
            ["login.totp-code", true],
            [`custom.${snapshot}.0`, name === "custom-code"],
            [`custom.${snapshot}.1`, false],
            [`custom.${snapshot}.2`, false],
            [`custom.${snapshot}.3`, false],
          ]) {
            const { preferred } = await backend.candidates({ kind: "field", slot, code });
            assert.deepEqual(
              await backend.use(preferred),
              localValue(localItem, prepared, slot, code),
            );
          }
        }
      }
      if (name === "passkey" || name === "uri-passkey") {
        const list = await backend.candidates(assertion);
        assert.equal(list.kind, "ready");
        const reply = await backend.use(list.preferred);
        assert.equal(reply.kind, "assertion");
        const data = JSON.parse(Buffer.from(reply.clientDataJSON, "base64url").toString("utf8"));
        assert.equal(data.origin, origin);
        assert.equal(data.challenge, assertion.request.challenge);
      }
    }));
}

test("Only an authorized ciphertext can become current; aborts, changes and revocations stop release", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const { stage, client, control, record, account, ciphertext } = await setupSnapshot(
      prepared,
      enrollment,
    );
    await assert.rejects(stage(ciphertext + " "));
    await assert.rejects(client.catalog());
    assert.equal(await stage(), true);
    await assert.rejects(stage());
    const { backend, context } = makeBackend(client, account);
    const get = async () => (await backend.candidates(password)).preferred;
    const first = await get();
    context.documentId = context.topDocumentId = "new-page";
    assert.deepEqual(await backend.use(first), unavailable);
    const second = await get();
    const restarted = makeBackend(client, account).backend;
    assert.deepEqual(await restarted.use(second), unavailable);
    const { preferred } = await restarted.candidates(password);
    assert.ok(preferred);
    record.active = false;
    assert.deepEqual(await restarted.use(preferred), unavailable);
    await assert.rejects(client.catalog());
    record.active = true;
    const catalog = await client.catalog();
    const before = control.confirm;
    control.confirm = async () => false;
    await assert.rejects(client.field(catalog, first.id, password.slot, false));
    control.confirm = before;
    record.keyGeneration = crypto.randomUUID();
    await assert.rejects(client.field(catalog, first.id, password.slot, false));
    await assert.rejects(client.catalog());
  }));
