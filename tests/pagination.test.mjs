import assert from "node:assert/strict";
import { test } from "node:test";
import { fingerprint } from "../workers/wire.mjs";
import { compare } from "./setup.mjs";
import { setupSnapshot } from "./managed.mjs";
import { repeatCipher } from "./fixtures.mjs";

test("A duplicate across page boundaries prevents a catalog", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const data = repeatCipher(prepared, 1001);
    data.ciphers.at(-1).id = data.ciphers[0].id;
    const { client } = await setupSnapshot(data, enrollment);
    await assert.rejects(client.catalog());
  }));

test("The envelope limit counts UTF-8 bytes", async () => {
  await assert.rejects(fingerprint("中".repeat(6 * 1024 * 1024)));
});
