import { test, after } from "node:test";
import assert from "node:assert/strict";
import { cases, now, snapshot, requireOk } from "./fixtures.mjs";
import { compare, restore } from "./setup.mjs";
import { localValue } from "./local.mjs";
import { isTotpSeed } from "pateat/packages/bitwarden/src/totp";

let attempts = 0;
globalThis.fetch = () => {
  attempts++;
  throw new Error("Blocked network");
};
after(() => assert.equal(attempts, 0));
for (const name of cases) {
  test(`Strict Rust provider reopens ${name} from the enrolled test key`, () =>
    compare(name, async ({ prepared, local, remote }) => {
      assert.equal(remote.securityVersion, local.material.metadata.securityVersion);
      assert.deepEqual(
        remote.items.map((i) => i.id),
        local.items.map((i) => i.id),
      );
      for (const [index, item] of local.items.entries()) {
        const meta = remote.items[index];
        assert.equal(meta.name, item.name);
        assert.equal(meta.type, item.type);
        assert.equal(meta.inactive, !!(item.archivedDate || item.deletedDate));
        assert.equal(meta.reprompt, item.reprompt === 1);
        // The display path deliberately omits separately encrypted credentials.
        // Compare with the passkey operation, including its identity and RP.
        const credentials = requireOk(
          await local.session.decryptFido2Credentials({
            connectionId: prepared.binding.profile.connectionId,
            cipher: prepared.ciphers[index],
          }),
        );
        assert.deepEqual(
          meta.credentials,
          credentials.map((c) => ({
            credentialId: c.credentialId,
            keyType: c.keyType,
            keyAlgorithm: c.keyAlgorithm,
            keyCurve: c.keyCurve,
            rpId: c.rpId,
            userHandle: c.userHandle ?? null,
            userName: c.userName ?? null,
            counter: c.counter,
            discoverable: c.discoverable,
          })),
        );
        assert.equal(meta.fields.length, item.fields?.length ?? 0);
        assert.deepEqual(
          meta.uris,
          (item.login?.uris ?? []).map((u) => ({ uri: u.uri, match: u.match ?? null })),
        );
        if (item.type !== 1 || meta.inactive) {
          await assert.rejects(
            remote.opened.field(item.id, "login.password", false, now, isTotpSeed),
          );
          continue;
        }
        for (const secret of [
          item.login.username,
          item.login.password,
          item.login.totp,
          local.material.userKey,
        ]) {
          if (secret) assert.equal(JSON.stringify(meta).includes(secret), false);
        }
        for (const field of [
          "login.username",
          "login.password",
          "login.totp-code",
          "custom.0",
          "custom.1",
          "custom.2",
        ]) {
          const custom = field.startsWith("custom.");
          const index = custom ? Number(field.slice(7)) : 0;
          if (custom && !item.fields?.[index]) continue;
          if (field === "login.totp-code" && !item.login.totp) continue;
          const code =
            field === "login.totp-code" || (custom && isTotpSeed(item.fields[index].value));
          const localId = custom ? `custom.${snapshot}.${index}` : field;
          const value = await remote.opened.field(item.id, field, code, now, isTotpSeed);
          assert.deepEqual(JSON.parse(value), localValue(item, prepared, localId, code));
        }
      }
    }));
}
test("Reject an inconsistent encrypted snapshot and an invalid enrollment", () =>
  compare("uri-totp", async ({ prepared, enrollment, remote }) => {
    for (const change of [
      (data) => {
        data.binding.userId = "00000000-0000-4000-8000-000000000003";
      },
      (data) => {
        data.binding.email = "other@example.test";
      },
      (data) => {
        data.binding.profile.environment.region = "eu";
      },
      (data) => {
        data.minimumSecurityVersion = 2;
      },
      (data) => {
        data.ciphers.push(structuredClone(data.ciphers[0]));
      },
      (data) => {
        const login = data.ciphers[0].login;
        login.password = login.password.slice(0, 3);
      },
      (data) => {
        data.ciphers[0].login.password = data.ciphers[0].login.password.replace(/^2\..{2}/, "2.DF");
      },
      (data) => {
        data.unavailableItems.push({
          itemId: "00000000-0000-4000-8000-000000000003",
          reason: "malformed-item",
        });
      },
      (data) => {
        delete data.uriMatchContext;
      },
      (data) => {
        data.tokens = {};
      },
    ]) {
      const data = structuredClone(prepared);
      change(data);
      await assert.rejects(restore(data, enrollment));
    }
    const key = Buffer.from(enrollment.userKey, "base64");
    key[0] ^= 1;
    await assert.rejects(restore(prepared, { ...enrollment, userKey: key.toString("base64") }));
    const id = remote.items[0].id;
    for (const field of [
      "login.totp",
      "login.totp-code",
      "secret",
      "custom.3",
      "login.fido2Credentials",
      "custom.7",
    ]) {
      await assert.rejects(remote.opened.field(id, field, false, now, isTotpSeed));
    }
  }));
test("A custom field saved without a value reads as an empty one", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const changed = JSON.parse(JSON.stringify(prepared));
    const [cipher] = changed.ciphers;
    for (const field of cipher.fields) field.value = null;
    const remote = await restore(changed, enrollment);
    try {
      const read = (index, code) =>
        remote.opened.field(cipher.id, "custom." + index, code, now, isTotpSeed);
      const named = [...cipher.fields.entries()].filter(([, { type }]) => type === 0 || type === 1);
      assert.ok(named.length > 0);
      for (const [index] of named) {
        assert.deepEqual(JSON.parse(await read(index, false)), { kind: "text", value: "" });
        await assert.rejects(read(index, true));
      }
    } finally {
      remote.close();
    }
  }));
test("A custom field holding a seed releases only a code", () =>
  compare("custom-code", async ({ remote }) => {
    const id = remote.items[0].id;
    await assert.rejects(remote.opened.field(id, "custom.0", false, now, isTotpSeed));
    await assert.rejects(remote.opened.field(id, "custom.1", true, now, isTotpSeed));
  }));
