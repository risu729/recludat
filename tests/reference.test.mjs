import { test, after } from "node:test";
import assert from "node:assert/strict";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { cases, rawFixture, prepare, page, now, second, snapshot } from "./fixtures.mjs";
import { localAccount, localCandidates, localValue } from "./local.mjs";

let calls = 0;
globalThis.fetch = () => {
  calls++;
  throw new Error("Network disabled");
};
after(() => assert.equal(calls, 0));

for (const name of cases) {
  test(`Pateat • ${name}`, async () => {
    const prepared = prepare(rawFixture(name));
    const ref = await localAccount(prepared, nodeSdk);
    try {
      const item = ref.items[0];
      const none = [
        "v1",
        "modern",
        "v2",
        "org",
        "passkey",
        "never",
        "regex",
        "deleted",
        "archived",
      ];
      const ids = none.includes(name) ? [] : name === "multiple" ? [item.id, second] : [item.id];
      assert.deepEqual(localCandidates(ref.items, prepared, page), ids);
      assert.equal(ref.material.metadata.securityVersion, name === "v2" ? 2 : 1);
      if (name === "v2") {
        assert.equal(item.name, "Test Cipher");
        assert.equal(item.type, 2);
      } else {
        if (name === "org") assert.equal(item.login.password, "synthetic-org-password");
        else assert.equal(item.login.password, "test_password");
      }
      if (name === "uri-totp" || name === "custom-code") {
        const code = localValue(
          item,
          prepared,
          name === "uri-totp" ? "login.totp-code" : `custom.${snapshot}.0`,
          true,
        );
        assert.deepEqual(code, {
          kind: "otp",
          value: "194506",
          validUntilMs: now + 30000,
          period: 30,
        });
      }
    } finally {
      ref.close();
    }
  });
}
