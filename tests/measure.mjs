import { compare } from "./setup.mjs";
import { setupSnapshot } from "./managed.mjs";
import { createClient } from "../packages/client/src/index.ts";
import { performance } from "node:perf_hooks";
import { strict as assert } from "node:assert";
import { repeatCipher } from "./fixtures.mjs";
const n = Number(process.argv[2]);
let where = "start";
try {
  await compare("uri-totp", async ({ prepared, enrollment, local }) => {
    assert.ok(Number.isSafeInteger(n) && n > 0 && n <= 10_000);
    const data = repeatCipher(prepared, n);
    const { ciphers } = data;
    const snapshot = await setupSnapshot(data, enrollment);
    const queries = [];
    const client = createClient({
      ...snapshot.account,
      exchange: async (raw, auth) => {
        const begin = performance.now();
        const value = await snapshot.send(raw, auth);
        queries.push([
          JSON.parse(raw).action.op,
          Math.round(performance.now() - begin),
          Buffer.byteLength(value),
        ]);
        return value;
      },
    });
    const stamp = [performance.now()];
    const elapsed = () => {
      const dt = performance.now() - stamp.at(-1);
      stamp.push(performance.now());
      return Math.round(dt);
    };
    where = "stage";
    assert.equal(await snapshot.stage(), true);
    const stage = elapsed();
    where = "catalog";
    const catalog = await client.catalog();
    assert.equal(catalog.items.length, n);
    const list = elapsed();
    where = "use";
    const v = await client.field(catalog, ciphers.at(-1).id, "login.password", false);
    assert.ok(v.value === local.items[0].login.password);
    const use = elapsed();
    snapshot.record.active = false;
    await assert.rejects(client.field(catalog, ciphers.at(-1).id, "login.password", false));
    console.log(
      JSON.stringify({
        n,
        bytes: Buffer.byteLength(snapshot.ciphertext),
        stage,
        list,
        use,
        pages: queries.length - 1,
        maxPageBytes: Math.max(...queries.map((q) => q[2])),
        rss: process.resourceUsage().maxRSS,
        revoked: true,
      }),
    );
  });
} catch {
  console.log(JSON.stringify({ n, error: where }));
  process.exitCode = 1;
}
