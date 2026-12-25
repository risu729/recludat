import assert from "node:assert/strict";
import { test } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { fixture, output, service, text } from "./runtime.mjs";

// Cloudflare signs these tokens only for deployed Workers. The signer stands in
// for it and takes the claims from the test.
const account = "a".repeat(32);
const mcp = "b".repeat(32);
const vault = "c".repeat(32);
const issuer = "https://oidc.cloudflare.com/accounts/" + account;
const { privateKey, publicKey } = await generateKeyPair("ES256");
const other = await generateKeyPair("ES256");
const rsa = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), kid: "test", alg: "ES256", use: "sig" };
// Cloudflare publishes RSA keys next to these for other receivers.
const rsaJwk = { ...(await exportJWK(rsa.publicKey)), kid: "rsa", alg: "RS256", use: "sig" };

async function issue(audience, worker, { key = privateKey, skew = 0, header, ...claims } = {}) {
  const now = Math.floor(Date.now() / 1000) + skew;
  return await new SignJWT({
    iss: issuer,
    aud: audience,
    sub: "worker:" + worker,
    execution: "deployed",
    iat: now,
    nbf: now,
    exp: now + 300,
    jti: crypto.randomUUID(),
    ...claims,
  })
    .setProtectedHeader({ alg: "ES256", kid: "test", typ: "JWT", ...header })
    .sign(key);
}

const signer = `import { WorkerEntrypoint } from "cloudflare:workers";
export class Signer extends WorkerEntrypoint {
  async getToken() {
    const { audience, worker } = this.ctx.props;
    return await (await fetch("https://signer.invalid/" + worker + "/" + audience)).text();
  }
}
export default { fetch() { return new Response(null, { status: 404 }); } };`;
const relay = `export default {
  async fetch(request, env) {
    const [binding, method, ...args] = await request.json();
    const target = binding.endsWith("_STATE") ? env[binding].getByName("primary") : env[binding];
    return Response.json(await target[method](...args));
  },
};`;

function network(state) {
  return {
    outboundService: {
      type: "fetcher",
      async handler(request) {
        assert.equal(request.url, issuer + "/.well-known/jwks.json");
        assert.equal(request.headers.get("authorization"), null);
        state.fetched++;
        if (state.offline) return new Response(null, { status: 503 });
        return Response.json({ keys: [rsaJwk, jwk] });
      },
    },
  };
}
function suite(state) {
  const signing = (audience, worker) => ({
    ...service("signer", "Signer"),
    props: { audience, worker },
  });
  const ids = { ACCOUNT_ID: text(account), MCP_WORKER_ID: text(mcp) };
  const key = () =>
    text(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"));
  const bound = (worker, exportName, consumer, scope) => ({
    ...service("recludat-" + worker, exportName),
    props: { consumer, scope },
  });
  const issuing = fixture("signer", signer, {});
  issuing.config.exports = { Signer: { type: "worker" } };
  issuing.dev = {
    outboundService: {
      type: "fetcher",
      async handler(request) {
        const [, worker, ...audience] = new URL(request.url).pathname.split("/");
        const name = audience.join("/");
        return new Response(await issue(name, worker, state.claims?.[name]?.()));
      },
    },
  };
  return new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      output("mcp", {
        READ_TOKEN: signing("recludat-vault/read-v1", mcp),
        WRITE_TOKEN: signing("recludat-vault/write-v1", mcp),
        ENROLL_VAULT_TOKEN: signing("recludat-vault/enroll-v1", mcp),
        ENROLL_SYNC_TOKEN: signing("recludat-sync/enroll-v1", mcp),
      }),
      output(
        "vault",
        { PROTECTION_KEY: key(), ...ids, SOURCE_TOKEN: signing("recludat-sync/source-v1", vault) },
        "recludat-vault",
        network(state),
      ),
      output(
        "sync",
        { PROTECTION_KEY: key(), ...ids, VAULT_WORKER_ID: text(vault) },
        "recludat-sync",
        network(state),
      ),
      issuing,
      fixture("tester", relay, {
        READ: bound("vault", "Management", "recludat-mcp", "read-v1"),
        READ_NO_PROPS: service("recludat-vault", "Management"),
        WRITE_NO_PROPS: service("recludat-vault", "Changes"),
        ENROLL_VAULT_NO_PROPS: service("recludat-vault", "Enrollment"),
        ENROLL_SYNC_NO_PROPS: service("recludat-sync", "Enrollment"),
        SOURCE_NO_PROPS: service("recludat-sync", "Refresh"),
        WRITE: bound("vault", "Changes", "recludat-mcp", "write-v1"),
        ENROLL_VAULT: bound("vault", "Enrollment", "recludat-owner", "enroll-v1"),
        ENROLL_SYNC: bound("sync", "Enrollment", "recludat-owner", "enroll-v1"),
        SOURCE: bound("sync", "Refresh", "recludat-vault", "source-v1"),
        VAULT_STATE: { type: "durable-object", worker: "recludat-vault", exportName: "VaultState" },
        SYNC_STATE: { type: "durable-object", worker: "recludat-sync", exportName: "SyncState" },
      }),
    ],
  });
}
async function running(state, check) {
  const mf = suite(state);
  try {
    const tester = await mf.getWorker("tester");
    const caller = await mf.getWorker("recludat-mcp");
    await check({
      scheduled: async () => (await caller.scheduled({ cron: "*/15 * * * *" })).outcome,
      call: async (...message) => {
        const body = JSON.stringify(message);
        const answer = await tester.fetch("https://unit.invalid/", { method: "POST", body });
        return await answer.json();
      },
    });
  } finally {
    await mf.dispose();
  }
}

test("Each private entrypoint recognizes exactly the Worker that may call it", () =>
  running({ fetched: 0 }, async ({ call, scheduled }) => {
    assert.equal(await scheduled(), "ok");
    const legs = [
      ["READ", "recludat-vault/read-v1", mcp],
      ["WRITE", "recludat-vault/write-v1", mcp],
      ["ENROLL_VAULT", "recludat-vault/enroll-v1", mcp],
      ["ENROLL_SYNC", "recludat-sync/enroll-v1", mcp],
      ["SOURCE", "recludat-sync/source-v1", vault],
    ];
    for (const [target, audience, worker] of legs) {
      assert.equal(await call(target, "probe", await issue(audience, worker)), true);
      const wrong = [
        undefined,
        null,
        "",
        {},
        "a.b.c",
        await issue(audience, "d".repeat(32)),
        await issue(audience, worker === mcp ? vault : mcp),
        await issue(audience, worker + ":preview:" + "d".repeat(32)),
        await issue(audience, worker, { execution: "preview" }),
        await issue(audience, worker, { execution: undefined }),
        await issue(audience, worker, { iss: issuer.replace("aaaa", "bbbb") }),
        await issue(audience, worker, { skew: -400 }),
        await issue(audience, worker, { skew: 60 }),
        await issue(audience, worker, { exp: undefined }),
        await issue(audience, worker, { iat: undefined }),
        await issue(audience, worker, {
          key: rsa.privateKey,
          header: { alg: "RS256", kid: "rsa" },
        }),
        await issue(audience, worker, { key: other.privateKey }),
        await issue(audience, worker, { header: { kid: "other" } }),
        await issue([audience, "other"], worker),
      ];
      for (const [, elsewhere] of legs)
        if (elsewhere !== audience) wrong.push(await issue(elsewhere, worker));
      for (const token of wrong) assert.equal(await call(target, "probe", token), false);
    }
    // A clock that runs slightly behind Cloudflare's must not refuse a new token.
    assert.equal(await call("WRITE", "probe", await issue(legs[1][1], mcp, { skew: 3 })), true);
    // The object itself checks the token.
    for (const [state, scope, audience, worker] of [
      ["VAULT_STATE", "write-v1", "recludat-vault/write-v1", mcp],
      ["SYNC_STATE", "source-v1", "recludat-sync/source-v1", vault],
    ]) {
      assert.equal(await call(state, "probe", scope, await issue(audience, worker)), true);
      assert.equal(await call(state, "probe", scope), false);
      assert.equal(await call(state, "probe", scope, await issue(audience, account)), false);
      assert.equal(await call(state, "probe", "other", await issue(audience, worker)), false);
    }
    for (const [target, audience, worker] of legs)
      assert.equal(await call(target + "_NO_PROPS", "probe", await issue(audience, worker)), false);
  }));

test("The scheduled check fails if one Worker is not recognized", async () => {
  for (const audience of [
    "recludat-vault/read-v1",
    "recludat-vault/write-v1",
    "recludat-vault/enroll-v1",
    "recludat-sync/enroll-v1",
    "recludat-sync/source-v1",
  ]) {
    const state = { fetched: 0, claims: { [audience]: () => ({ sub: "worker:" + account }) } };
    await running(state, async ({ scheduled }) => {
      assert.equal(await scheduled(), "exception");
    });
  }
  // The last leg asks for a second read token, which must not allow a write.
  let read = 0;
  const audience = "recludat-vault/read-v1";
  const claims = {
    [audience]: () => (++read === 2 ? { aud: "recludat-vault/write-v1" } : {}),
  };
  await running({ fetched: 0, claims }, async ({ scheduled }) => {
    assert.equal(await scheduled(), "exception");
    assert.equal(read, 2);
  });
  const state = { fetched: 0, offline: true };
  await running(state, async ({ scheduled }) => {
    assert.equal(await scheduled(), "exception");
    assert.ok(state.fetched > 0);
  });
});
