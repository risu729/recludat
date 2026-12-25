import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { fixture, output, service, text } from "./runtime.mjs";
import {
  account,
  callers,
  collectors,
  issue,
  issuer,
  mcp,
  network,
  relay,
  rsa,
  signer,
  signingKeys,
  tester,
  vault,
} from "./signer.mjs";

const other = await generateKeyPair("ES256");
const legs = [
  ["READ", "recludat-vault/read-v1", mcp, ["read", "connected"]],
  ["WRITE", "recludat-vault/write-v1", mcp, ["change"]],
  [
    "ENROLL_VAULT",
    "recludat-vault/enroll-v1",
    mcp,
    ["status", "begin", "stage", "revoke", "receiptCount", "clearReceipts"],
  ],
  [
    "ENROLL_SYNC",
    "recludat-sync/enroll-v1",
    mcp,
    ["status", "begin", "relay", "stage", "revoke", "account", "versionCount", "clearVersions"],
  ],
  [
    "SOURCE",
    "recludat-sync/source-v1",
    vault,
    ["pull", "confirm", "lost", "submit", "replace", "versions", "version", "discard"],
  ],
];
const every = legs.flatMap(([, , , methods]) => methods);
// Lists the methods of each class that a private Worker exports.
function inspector(worker) {
  const built = output(worker, {});
  const { manifest } = built.config;
  const source = `import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import * as worker from "./${manifest.mainModule}";
const names = ({ prototype }) => {
  const parent = Object.getPrototypeOf(prototype);
  const own = Object.getOwnPropertyNames(prototype);
  return [WorkerEntrypoint, DurableObject].some((base) => base.prototype === parent)
    ? own
    : [...own, ...names({ prototype: parent })];
};
export default { fetch() {
  const classes = Object.entries(worker).filter(([, value]) => typeof value === "function");
  return Response.json(Object.fromEntries(classes.map(([name, value]) => [name, [...new Set(names(value))].sort()])));
} };`;
  const modules = { ...manifest.modules, "inspect.mjs": { type: "esm", contents: source } };
  const config = { ...built.config, name: "inspect", env: {}, exports: undefined };
  return {
    ...built,
    config: { ...config, manifest: { ...manifest, modules, mainModule: "inspect.mjs" } },
  };
}

async function running({ claims, keys = signingKeys }, check) {
  const key = () =>
    text(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"));
  const bound = (worker, exportName, consumer, scope) => ({
    ...service("recludat-" + worker, exportName),
    props: { consumer, scope },
  });
  const login = (props) => ({ ...service("recludat-vault", "KoganeLogin"), props });
  const targets = {
    READ: bound("vault", "Management", "recludat-mcp", "read-v1"),
    WRITE: bound("vault", "Changes", "recludat-mcp", "write-v1"),
    ENROLL_VAULT: bound("vault", "Enrollment", "recludat-owner", "enroll-v1"),
    ENROLL_SYNC: bound("sync", "Enrollment", "recludat-owner", "enroll-v1"),
    SOURCE: bound("sync", "Refresh", "recludat-vault", "source-v1"),
    VAULT_STATE: { type: "durable-object", worker: "recludat-vault", exportName: "VaultState" },
    SYNC_STATE: { type: "durable-object", worker: "recludat-sync", exportName: "SyncState" },
  };
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      output("mcp", callers.mcp),
      output("vault", { PROTECTION_KEY: key(), ...callers.vault }, "recludat-vault", network(keys)),
      output("sync", { PROTECTION_KEY: key(), ...callers.sync }, "recludat-sync", network(keys)),
      signer(claims),
      fixture("tester", relay, {
        ...targets,
        READ_BOTH: { ...service("both", "Management"), props: targets.READ.props },
        READ_NO_PROPS: service("recludat-vault", "Management"),
        WRITE_NO_PROPS: service("recludat-vault", "Changes"),
        ENROLL_VAULT_NO_PROPS: service("recludat-vault", "Enrollment"),
        ENROLL_SYNC_NO_PROPS: service("recludat-sync", "Enrollment"),
        SOURCE_NO_PROPS: service("recludat-sync", "Refresh"),
        LOGIN: login({ consumer: "kogane", url: "https://bank.example.test/login" }),
        LOGIN_NO_PROPS: login(undefined),
        LOGIN_OTHER: login({ consumer: "other", url: "https://bank.example.test/login" }),
        LOGIN_WRONG: login({ consumer: "kogane", url: "http://bank.example.test/login" }),
      }),
      output(
        "vault",
        { PROTECTION_KEY: key(), CONTROL: service("tester"), ...callers.vault },
        "both",
        network(keys),
      ),
    ],
  });
  try {
    const caller = await mf.getWorker("recludat-mcp");
    await check({
      call: await tester(mf),
      scheduled: async () => (await caller.scheduled({ cron: "*/15 * * * *" })).outcome,
    });
  } finally {
    await mf.dispose();
  }
}

const refused = { refused: true };
const opened = { answer: null };
test("Each private entrypoint opens only for the Worker that may call it", () =>
  running({}, async ({ call, scheduled }) => {
    assert.equal(await scheduled(), "ok");
    for (const [target, audience, worker] of legs) {
      assert.deepEqual(await call({ target, token: await issue(audience, worker) }), opened);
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
          signer: rsa.privateKey,
          header: { alg: "RS256", kid: "rsa" },
        }),
        await issue(audience, worker, { signer: other.privateKey }),
        await issue(audience, worker, { header: { kid: "other" } }),
        await issue([audience, "other"], worker),
      ];
      for (const [, elsewhere] of legs)
        if (elsewhere !== audience) wrong.push(await issue(elsewhere, worker));
      for (const token of wrong) assert.deepEqual(await call({ target, token }), refused);
      const token = await issue(audience, worker);
      assert.deepEqual(await call({ target: target + "_NO_PROPS", token }), refused);
      // A clock that runs slightly behind Cloudflare's must not refuse a new token.
      const early = await issue(audience, worker, { skew: 3 });
      assert.deepEqual(await call({ target, token: early }), opened);
    }
    // The object itself checks the token.
    for (const [target, scope, audience, worker] of [
      ["VAULT_STATE", "write-v1", "recludat-vault/write-v1", mcp],
      ["SYNC_STATE", "source-v1", "recludat-sync/source-v1", vault],
    ]) {
      const token = await issue(audience, worker);
      assert.deepEqual(await call({ target, scope, token }), opened);
      for (const wrong of [
        { target, scope },
        { target, scope, token: await issue(audience, account) },
        { target, scope: "other", token },
        { target, scope: "constructor", token },
        { target, scope: "enroll-v1", token },
      ])
        assert.deepEqual(await call(wrong), refused);
    }
  }));

test("The exported classes have no other remote method", async () => {
  // These do nothing in production, where their bindings do not exist.
  const harness = { SyncIngress: ["begin", "publish"], Pateat: ["exchange"] };
  const open = ["constructor", "open"];
  const expected = {
    vault: {
      Changes: open,
      Enrollment: open,
      KoganeLogin: ["constructor", "login"],
      Management: open,
      VaultState: ["alarm", "constructor", "login", "open"],
      ...Object.fromEntries(
        Object.entries(harness).map(([name, methods]) => [
          name,
          ["constructor", ...methods].sort(),
        ]),
      ),
    },
    sync: { Enrollment: open, Refresh: [...open, "refresh"], SyncState: ["alarm", ...open] },
  };
  for (const [worker, classes] of Object.entries(expected)) {
    const mf = new Miniflare({
      log: new Log(LogLevel.ERROR),
      cf: false,
      workers: [inspector(worker)],
    });
    try {
      const answer = await mf.dispatchFetch("https://unit.invalid/");
      assert.deepEqual(await answer.json(), classes);
    } finally {
      await mf.dispose();
    }
  }
});

test("An accepted caller gets the operations of its scope only", () =>
  running({}, async ({ call }) => {
    // The data of the local harness never replaces the token of a real account.
    assert.deepEqual(await call({ target: "READ_BOTH" }), { refused: true });
    const status = await call({
      target: "ENROLL_VAULT",
      token: await issue("recludat-vault/enroll-v1", mcp),
      method: "status",
    });
    assert.equal(status.answer.phase, "empty");
    for (const [target, audience, worker, methods] of legs) {
      const token = await issue(audience, worker);
      for (const method of every)
        if (!methods.includes(method))
          assert.deepEqual(await call({ target, token, method }), { failed: true });
    }
    for (const [target, audience, worker, method] of [
      ["READ", "recludat-vault/read-v1", mcp, "read"],
      ["ENROLL_VAULT", "recludat-vault/enroll-v1", mcp, "receiptCount"],
      ["ENROLL_SYNC", "recludat-sync/enroll-v1", mcp, "versionCount"],
    ]) {
      const { answer } = await call({ target, token: await issue(audience, worker), method });
      assert.equal(answer, method === "read" ? null : 0);
    }
  }));

const audience = "recludat-vault/kogane-login-v1";
test("Only a listed Worker can ask for a login, and it always gets an answer", () =>
  running({}, async ({ call }) => {
    const ask = async (token, target = "LOGIN", rest = {}) =>
      (await call({ target, token, method: "login", ...rest })).answer;
    // No account is connected in this test.
    for (const worker of collectors)
      assert.deepEqual(await ask(await issue(audience, worker)), { status: "disconnected" });
    const [worker] = collectors;
    const token = await issue(audience, worker);
    for (const wrong of [
      undefined,
      "a.b.c",
      await issue(audience, mcp),
      await issue(audience, vault),
      await issue(audience, collectors.join(",")),
      await issue(audience, worker, { sub: undefined }),
      await issue(audience, worker, { execution: "preview" }),
      await issue(audience, worker, { skew: -400 }),
      await issue(audience, worker, { signer: other.privateKey }),
      await issue("recludat-vault/read-v1", worker),
    ])
      assert.deepEqual(await ask(wrong), { status: "refused" });
    for (const target of ["LOGIN_NO_PROPS", "LOGIN_OTHER", "LOGIN_WRONG"])
      assert.deepEqual(await ask(token, target), { status: "refused" });
    // The object itself checks the token.
    const args = [{ url: "https://bank.example.test/login" }];
    const direct = { state: true, args };
    const unlisted = await issue(audience, mcp);
    assert.deepEqual(await ask(token, "VAULT_STATE", direct), { status: "disconnected" });
    assert.deepEqual(await ask(unlisted, "VAULT_STATE", direct), { status: "refused" });
    // The token opens nothing else.
    for (const [target] of legs) assert.deepEqual(await call({ target, token }), refused);
  }));

test("Without the signing keys a login is unavailable, not refused", () =>
  running({ keys: () => new Response(null, { status: 503 }) }, async ({ call }) => {
    const token = await issue(audience, collectors[0]);
    const { answer } = await call({ target: "LOGIN", token, method: "login" });
    assert.deepEqual(answer, { status: "unavailable" });
  }));

test("A change is refused if Sync does not recognize Vault", async () => {
  const claims = { "recludat-sync/source-v1": () => ({ sub: "worker:" + account }) };
  await running({ claims }, async ({ call }) => {
    const args = { id: "90000000-0000-4000-8000-000000000001" };
    const { answer } = await call({
      target: "WRITE",
      token: await issue("recludat-vault/write-v1", mcp),
      method: "change",
      args: [{ op: "archive", snapshot: "a".repeat(64), args }],
    });
    assert.deepEqual([answer.status, answer.reason], ["refused", "unavailable"]);
  });
});

test("The scheduled check fails if one Worker is not recognized", async () => {
  for (const [, audience] of legs) {
    const claims = { [audience]: () => ({ sub: "worker:" + account }) };
    await running({ claims }, async ({ scheduled }) => {
      assert.equal(await scheduled(), "exception");
    });
  }
  // The last leg asks for a third read token, which must not allow a write.
  let read = 0;
  const claims = {
    "recludat-vault/read-v1": () => (++read === 3 ? { aud: "recludat-vault/write-v1" } : {}),
  };
  await running({ claims }, async ({ scheduled }) => {
    assert.equal(await scheduled(), "exception");
    assert.equal(read, 3);
  });
  let asked = 0;
  const keys = () => {
    asked++;
    return new Response(null, { status: 503 });
  };
  await running({ keys }, async ({ scheduled }) => {
    assert.equal(await scheduled(), "exception");
    assert.ok(asked > 0);
  });
});
