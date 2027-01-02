import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { fixture, output, service, text } from "./runtime.mjs";
import {
  callers,
  collectors,
  issue,
  issuer,
  lustret,
  mcp,
  network,
  relay,
  rsa,
  signer,
  signingKeys,
  tester,
} from "./signer.mjs";

const other = await generateKeyPair("ES256");
// Each permission with its audience and its caller. The object has one method for it.
// The operation there needs no connected account.
const legs = [
  ["READ", "read", "recludat-vault/read-v1", mcp, { method: "read", args: [{}] }],
  ["WRITE", "change", "recludat-vault/write-v1", mcp, { method: "change", args: [{}] }],
  ["ENROLL", "owner", "recludat-vault/enroll-v1", mcp, { method: "owner", args: ["status"] }],
  ["BROWSER", "browser", "recludat-vault/browser-v1", lustret, { method: "session" }],
];
// Whether a call got an answer. A caller cannot tell why it got none.
function accepted(reply) {
  const [state] = Object.keys(reply);
  assert.ok(["answer", "failed"].includes(state));
  return state === "answer";
}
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

async function running({ keys = signingKeys }, check) {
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
    ENROLL: bound("vault", "Enrollment", "recludat-owner", "enroll-v1"),
    BROWSER: bound("vault", "Browser", "lustret-runtime", "browser-v1"),
    VAULT_STATE: { type: "durable-object", worker: "recludat-vault", exportName: "VaultState" },
  };
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      output("vault", { PROTECTION_KEY: key(), ...callers.vault }, "recludat-vault", network(keys)),
      signer(),
      fixture("tester", relay, {
        ...targets,
        READ_NO_PROPS: service("recludat-vault", "Management"),
        WRITE_NO_PROPS: service("recludat-vault", "Changes"),
        ENROLL_NO_PROPS: service("recludat-vault", "Enrollment"),
        BROWSER_NO_PROPS: service("recludat-vault", "Browser"),
        LOGIN: login({ consumer: "kogane", url: "https://bank.example.test/login" }),
        LOGIN_NO_PROPS: login(undefined),
        LOGIN_OTHER: login({ consumer: "other", url: "https://bank.example.test/login" }),
        LOGIN_WRONG: login({ consumer: "kogane", url: "http://bank.example.test/login" }),
      }),
    ],
  });
  try {
    await check({ call: await tester(mf) });
  } finally {
    await mf.dispose();
  }
}

test("Each private entrypoint opens only for the Worker that may call it", () =>
  running({}, async ({ call }) => {
    for (const [target, method, audience, worker, harmless] of legs) {
      const asks = [
        { target, ...harmless },
        // The object itself checks the token.
        {
          target: "VAULT_STATE",
          state: true,
          method,
          args: harmless.args ?? [harmless.method],
        },
      ];
      const ask = async (token) => {
        const answers = [];
        for (const each of asks) answers.push(accepted(await call({ ...each, token })));
        assert.equal(answers[0], answers[1]);
        return answers[0];
      };
      assert.ok(await ask(await issue(audience, worker)));
      const wrong = [
        undefined,
        null,
        "",
        {},
        "a.b.c",
        await issue(audience, "d".repeat(32)),
        await issue(audience, worker === mcp ? lustret : mcp),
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
      for (const [, , elsewhere] of legs)
        if (elsewhere !== audience) wrong.push(await issue(elsewhere, worker));
      for (const token of wrong) assert.ok(!(await ask(token)));
      const token = await issue(audience, worker);
      const unnamed = await call({ target: target + "_NO_PROPS", token, ...harmless });
      assert.ok(!accepted(unnamed));
      // A clock that runs slightly behind Cloudflare's must not refuse a new token.
      const early = await issue(audience, worker, { skew: 3 });
      assert.ok(await ask(early));
    }
  }));

test("The exported classes have no other remote method", async () => {
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [inspector("vault")],
  });
  try {
    const answer = await mf.dispatchFetch("https://unit.invalid/");
    assert.deepEqual(await answer.json(), {
      Browser: ["constructor", "open"],
      Changes: ["change", "constructor"],
      Enrollment: ["constructor", "owner"],
      KoganeLogin: ["assertion", "constructor", "login"],
      Management: ["constructor", "read"],
      VaultState: [
        "alarm",
        "assertion",
        "browser",
        "change",
        "constructor",
        "login",
        "owner",
        "read",
      ],
    });
  } finally {
    await mf.dispose();
  }
});

test("An accepted caller gets the operations of its permission only", () =>
  running({}, async ({ call }) => {
    const owner = async (...args) =>
      await call({
        target: "ENROLL",
        token: await issue("recludat-vault/enroll-v1", mcp),
        method: "owner",
        args,
      });
    assert.equal((await owner("status")).answer.phase, "empty");
    assert.deepEqual((await owner("saved")).answer, { versions: 0, changes: 0 });
    for (const operation of ["read", "constructor", "toString", undefined])
      assert.ok(!accepted(await owner(operation)));
    const host = { target: "BROWSER", token: await issue("recludat-vault/browser-v1", lustret) };
    assert.deepEqual(await call({ ...host, method: "session" }), { answer: null });
    assert.deepEqual(await call({ ...host, method: "owner" }), { failed: true, missing: true });
    const direct = { ...host, target: "VAULT_STATE", state: true, method: "browser" };
    for (const operation of ["status", "constructor", undefined])
      assert.ok(!accepted(await call({ ...direct, args: [operation] })));
  }));

const audience = "recludat-vault/kogane-login-v1";
test("Only a listed Worker can ask for a login, and it always gets an answer", () =>
  running({}, async ({ call }) => {
    const ask = async (token, target = "LOGIN", rest = {}) =>
      (await call({ target, token, method: "login", ...rest })).answer;
    const options = { challenge: "A".repeat(43), rpId: "example.test", allowCredentials: [] };
    const passkey = { method: "assertion", args: [options] };
    // No account is connected in this test.
    for (const worker of collectors)
      assert.deepEqual(await ask(await issue(audience, worker)), { status: "disconnected" });
    const [worker] = collectors;
    const token = await issue(audience, worker);
    for (const wrong of [
      undefined,
      "a.b.c",
      await issue(audience, mcp),
      await issue(audience, lustret),
      await issue(audience, collectors.join(",")),
      await issue(audience, worker, { sub: undefined }),
      await issue(audience, worker, { execution: "preview" }),
      await issue(audience, worker, { skew: -400 }),
      await issue(audience, worker, { signer: other.privateKey }),
      await issue("recludat-vault/read-v1", worker),
    ])
      for (const rest of [{}, passkey])
        assert.deepEqual(await ask(wrong, "LOGIN", rest), { status: "refused" });
    for (const target of ["LOGIN_NO_PROPS", "LOGIN_OTHER", "LOGIN_WRONG"])
      for (const rest of [{}, passkey])
        assert.deepEqual(await ask(token, target, rest), { status: "refused" });
    assert.deepEqual(await ask(token, "LOGIN", passkey), { status: "disconnected" });
    const elsewhere = { ...options, rpId: "other.test" };
    for (const args of [[], [null], [elsewhere]])
      assert.deepEqual(await ask(token, "LOGIN", { ...passkey, args }), { status: "refused" });
    // The object itself checks the token.
    const args = [{ url: "https://bank.example.test/login" }];
    const direct = { state: true, args };
    const unlisted = await issue(audience, mcp);
    assert.deepEqual(await ask(token, "VAULT_STATE", direct), { status: "disconnected" });
    assert.deepEqual(await ask(unlisted, "VAULT_STATE", direct), { status: "refused" });
    // The token opens nothing else.
    for (const [target, , , , harmless] of legs)
      assert.ok(!accepted(await call({ target, token, ...harmless })));
  }));

test("Without the signing keys nothing opens, and a login is unavailable, not refused", () =>
  running({ keys: () => new Response(null, { status: 503 }) }, async ({ call }) => {
    const token = await issue(audience, collectors[0]);
    const { answer } = await call({ target: "LOGIN", token, method: "login" });
    assert.deepEqual(answer, { status: "unavailable" });
    for (const [target, , scope, worker, harmless] of legs) {
      const request = { target, token: await issue(scope, worker), ...harmless };
      assert.ok(!accepted(await call(request)));
    }
  }));
