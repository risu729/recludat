import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Miniflare, Log, LogLevel } from "miniflare";
import { compare } from "./setup.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { assertion, makeBackend, password, setupSnapshot, unavailable } from "./managed.mjs";
import { createClient } from "../client/connection.mjs";

const compatibilityDate = "2026-12-17";
const dev = {
  outboundService: {
    type: "fetcher",
    handler: () => {
      throw new Error("Outbound HTTP disabled");
    },
  },
};
const service = (worker, exportName) => ({ type: "worker", worker, exportName });
const text = (value) => ({ type: "text", value });

function output(worker, bindings, name = "recludat-" + worker) {
  const path = resolve(`workers/${worker}/.cloudflare/output/v1/workers/default`);
  const config = JSON.parse(readFileSync(path + "/worker.config.json", "utf8"));
  assert.equal(config.name, "recludat-" + worker);
  assert.equal(config.workersDev, false);
  assert.equal(config.previewUrls, false);
  assert.equal(config.compatibilityDate, compatibilityDate);
  assert.equal(config.routes, undefined);
  assert.equal(config.domains, undefined);
  assert.deepEqual(
    config.env ?? {},
    worker === "sync"
      ? {
          INGEST: service("recludat-vault", "SyncIngress"),
        }
      : {},
  );
  const modulesRoot = path + "/bundle";
  const { mainModule } = config.manifest;
  const modules = {
    [mainModule]: { type: "esm", contents: readFileSync(modulesRoot + "/" + mainModule, "utf8") },
  };
  for (const [file, module] of Object.entries(config.manifest.modules)) {
    assert.equal(module.type, "wasm");
    modules[file] = { type: "wasm", contents: readFileSync(modulesRoot + "/" + file) };
  }
  assert.equal(Object.keys(modules).length, worker === "sync" ? 1 : 2);
  const env = { ...config.env, ...bindings };
  return {
    config: {
      name,
      compatibilityDate,
      manifest: { modulesRoot, modules, mainModule },
      env,
      exports: config.exports,
    },
    dev,
  };
}
function fixture(name, source, env) {
  const manifest = {
    mainModule: "index.mjs",
    modules: { "index.mjs": { type: "esm", contents: source } },
  };
  return { config: { name, compatibilityDate, manifest, env }, dev };
}

function suite({ stamp, account, record, ciphertext }) {
  return new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      fixture("host", "export default {fetch(){return new Response(null,{status:404})}}", {
        BROWSE: service("recludat-vault", "Pateat"),
        REFRESH: service("recludat-sync", "Refresh"),
        AUTH: service("authority"),
        SOURCE: service("source"),
        INGEST: service("recludat-vault", "SyncIngress"),
        EMPTY: service("empty", "Pateat"),
      }),
      output("vault", { CONTROL: service("authority", "Control") }),
      output("sync", { SOURCE: service("source", "Provider") }),
      output("vault", {}, "empty"),
      fixture("authority", readFileSync("tests/control.mjs", "utf8"), {
        FIXTURE: text(JSON.stringify(record)),
        OLD: text(ciphertext),
      }),
      fixture("source", readFileSync("tests/source.mjs", "utf8"), {
        CONNECTION: text(account.connectionId),
        ENCRYPTED: text(JSON.stringify({ ...stamp, ciphertext })),
      }),
    ],
  });
}

for (const scenario of ["revocation", "interrupted", "offline", "before-publication"]) {
  test(`Built Workers and private service bindings: ${scenario}`, () =>
    compare("uri-passkey", async ({ prepared, enrollment, local }) => {
      const mock = await setupSnapshot(prepared, enrollment);
      const mf = suite(mock);
      try {
        const { connectionId } = mock.account;
        const env = await mf.getBindings("host");
        const client = createClient({
          ...mock.account,
          exchange: (raw, auth) => env.BROWSE.exchange(raw, auth),
        });
        const { backend } = makeBackend(client, mock.account);
        assert.deepEqual(await backend.candidates(password), unavailable);
        assert.equal(await env.INGEST.publish(connectionId, mock.stamp, mock.ciphertext), false);
        if (scenario === "before-publication") {
          await env.AUTH.stopBeforePublication();
          assert.equal(await env.REFRESH.refresh(connectionId), false);
          assert.equal(await env.AUTH.interrupted(), 1);
          assert.deepEqual(await backend.candidates(password), unavailable);
          await assert.rejects(client.catalog());
          assert.equal(await env.INGEST.publish(connectionId, mock.stamp, mock.ciphertext), false);
          await assert.rejects(client.catalog());
        }
        assert.equal(await env.REFRESH.refresh(connectionId), true);
        let { preferred } = await backend.candidates(password);
        assert.ok(preferred);
        if (scenario === "before-publication") {
          assert.deepEqual(await backend.use(preferred), {
            kind: "text",
            value: local.items[0].login.password,
          });
          return;
        }
        if (scenario === "revocation") {
          assert.deepEqual(await backend.use(preferred), {
            kind: "text",
            value: local.items[0].login.password,
          });
          const keys = await backend.candidates(assertion);
          const answer = await backend.use(keys.preferred);
          assert.equal(answer.kind, "assertion");
          assert.equal(
            JSON.parse(Buffer.from(answer.clientDataJSON, "base64url")).challenge,
            assertion.request.challenge,
          );
          for (const name of ["vault", "sync"]) {
            const worker = await mf.getWorker("recludat-" + name);
            const reply = await worker.fetch("https://unit.invalid/");
            assert.equal(reply.status, 404);
            assert.equal(await reply.text(), "");
          }
          // Sync has only the publish interface. Attempting a client operation
          // there cannot return anything from Pateat.
          await assert.rejects(async () => env.INGEST.exchange("{}", undefined));
          assert.equal(await env.BROWSE.exchange('{"consumer":"pateat"}'), null);
          const empty = createClient({
            ...mock.account,
            exchange: (raw) => env.EMPTY.exchange(raw),
          });
          await assert.rejects(empty.catalog());
          const held = await client.catalog();
          preferred = (await backend.candidates(password)).preferred;
          assert.ok(preferred);
          await env.AUTH.revoke();
          await env.AUTH.restoreOldData();
          await assert.rejects(client.field(held, preferred.id, password.slot, false));
        } else if (scenario === "offline") {
          await env.SOURCE.fail();
          assert.equal(await env.REFRESH.refresh(connectionId), false);
        } else {
          await env.AUTH.interrupt();
        }
        assert.deepEqual(await backend.use(preferred), unavailable);
        await assert.rejects(client.catalog());
      } finally {
        await mf.dispose();
      }
    }));
}

test("Built Workers publish 129 encrypted items and serve three ordered pages", () =>
  compare("uri-totp", async ({ prepared, enrollment, local }) => {
    const data = repeatCipher(prepared);
    const mock = await setupSnapshot(data, enrollment);
    const mf = suite(mock);
    try {
      const env = await mf.getBindings("host");
      assert.equal(await env.REFRESH.refresh(mock.account.connectionId), true);
      const offsets = [];
      const client = createClient({
        ...mock.account,
        exchange: (raw) => {
          const { action } = JSON.parse(raw);
          if (action.op === "catalog") offsets.push(action.offset);
          return env.BROWSE.exchange(raw);
        },
      });
      const catalog = await client.catalog();
      assert.deepEqual(offsets, [0, 64, 128]);
      assert.deepEqual(
        catalog.items.map((item) => item.id),
        data.ciphers.map((item) => item.id),
      );
      const read = () => client.field(catalog, catalog.items.at(-1).id, password.slot, false);
      const reply = await read();
      assert.ok(reply.value === local.items[0].login.password);
      await env.AUTH.revoke();
      await assert.rejects(read());
    } finally {
      await mf.dispose();
    }
  }));
