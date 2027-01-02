import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { accessBindings, accessKeys, certificates, enrollment, tools } from "./access.mjs";
import { assertClean, recorder, settled } from "./logs.mjs";
import { fixture, output, service, text } from "./runtime.mjs";
import {
  callers,
  collectors,
  issue,
  issuer,
  lustret,
  network,
  relay,
  rsa,
  signingKeys,
  tester,
} from "./signer.mjs";

const other = await generateKeyPair("ES256");
const stranger = "b".repeat(32);
const answers = (request) =>
  request.url === certificates ? accessKeys(request) : signingKeys(request);
// Whether a call got an answer. A caller cannot tell why it got none.
function accepted(reply) {
  const [state] = Object.keys(reply);
  assert.ok(["answer", "failed"].includes(state));
  return state === "answer";
}
// The methods of the object for the owner, each with its own sign-in. None of these
// requests needs a connected account.
const owned = [
  ["read", tools, enrollment, {}],
  ["change", tools, enrollment, {}],
  ["owner", enrollment, tools, { op: "saved" }],
];
const browserAudience = "recludat/browser-v1";
const loginAudience = "recludat/kogane-login-v1";
const direct = (method, token, ...args) => ({ target: "VAULT", state: true, method, token, args });
// Lists the methods of each class that the Worker exports.
function inspector() {
  const built = output({});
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
  const classes = Object.entries(worker).filter(([, value]) => typeof value === "function" && value.prototype);
  return Response.json(Object.fromEntries(classes.map(([name, value]) => [name, [...new Set(names(value))].sort()])));
} };`;
  const modules = { ...manifest.modules, "inspect.mjs": { type: "esm", contents: source } };
  const config = {
    ...built.config,
    name: "inspect",
    env: {},
    exports: undefined,
    assets: undefined,
  };
  return {
    ...built,
    config: { ...config, manifest: { ...manifest, modules, mainModule: "inspect.mjs" } },
  };
}

async function running({ keys = answers }, check) {
  const key = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  const entry = (exportName, props) => ({ ...service("recludat", exportName), props });
  const url = "https://bank.example.test/login";
  const built = output(
    { PROTECTION_KEY: text(key), ...accessBindings(), ...callers },
    "recludat",
    network(keys),
  );
  const { worker, events } = recorder(built);
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      built,
      worker,
      fixture("tester", relay, {
        VAULT: { type: "durable-object", worker: "recludat", exportName: "Vault" },
        BROWSER: entry("Browser", { consumer: "lustret-runtime", scope: "browser-v1" }),
        BROWSER_NO_PROPS: entry("Browser"),
        LOGIN: entry("KoganeLogin", { consumer: "kogane", url }),
        LOGIN_NO_PROPS: entry("KoganeLogin"),
        LOGIN_OTHER: entry("KoganeLogin", { consumer: "other", url }),
        LOGIN_WRONG: entry("KoganeLogin", {
          consumer: "kogane",
          url: "http://bank.example.test/login",
        }),
      }),
    ],
  });
  try {
    await check({ call: await tester(mf), events });
  } finally {
    await mf.dispose();
  }
}

test("The object itself asks for the owner's sign-in to the right application", () =>
  running({}, async ({ call, events }) => {
    const sent = [];
    const now = Math.floor(Date.now() / 1000);
    const foreign = (await generateKeyPair("RS256")).privateKey;
    for (const [method, issued, otherApplication, request] of owned) {
      const ask = async (jwt) => {
        sent.push(jwt);
        return accepted(await call(direct(method, jwt, request)));
      };
      assert.ok(await ask(await issued()));
      for (const wrong of [
        undefined,
        null,
        "",
        {},
        "a.b.c",
        await otherApplication(),
        await issued({ aud: ["tools-app", "setup-app"] }),
        await issued({ sub: "other" }),
        await issued({ common_name: "service" }),
        await issued({ type: "org" }),
        await issued({ iss: "https://other.cloudflareaccess.com" }),
        await issued({ exp: now - 60 }),
        await issued({ iat: now + 120 }),
        await issued({ signer: foreign }),
        // A Worker that may call an entrypoint is not the owner.
        await issue(browserAudience, lustret),
        await issue(loginAudience, collectors[0]),
      ])
        assert.ok(!(await ask(wrong)), method);
    }
    // Each refusal has its line, and no line has a token. The runtime hands over the
    // lines of a call with the next one.
    await call(direct("owner", await enrollment(), { op: "saved" }));
    await settled(events);
    const lines = assertClean(
      events,
      sent.filter((jwt) => typeof jwt === "string" && jwt.length > 8),
    );
    const refused = lines.filter(({ message }) => message === "caller refused");
    assert.equal(refused.length, sent.length - owned.length);
    assert.deepEqual([...new Set(refused.map(({ status }) => status))].sort(), [401, 403]);
  }));

test("The browser entrypoint opens only for the Worker that may call it", () =>
  running({}, async ({ call }) => {
    const audience = browserAudience;
    const ask = async (token) => {
      const through = accepted(await call({ target: "BROWSER", token, method: "session" }));
      assert.equal(accepted(await call(direct("browser", token, "session"))), through);
      return through;
    };
    const token = await issue(audience, lustret);
    assert.ok(await ask(token));
    for (const wrong of [
      undefined,
      null,
      "",
      {},
      "a.b.c",
      await tools(),
      await enrollment(),
      await issue(audience, stranger),
      await issue(audience, collectors[0]),
      await issue(audience, lustret + ":preview:" + "d".repeat(32)),
      await issue(audience, lustret, { execution: "preview" }),
      await issue(audience, lustret, { execution: undefined }),
      await issue(audience, lustret, { iss: issuer.replace("aaaa", "bbbb") }),
      await issue(audience, lustret, { skew: -400 }),
      await issue(audience, lustret, { skew: 60 }),
      await issue(audience, lustret, { exp: undefined }),
      await issue(audience, lustret, { iat: undefined }),
      await issue(audience, lustret, {
        signer: rsa.privateKey,
        header: { alg: "RS256", kid: "rsa" },
      }),
      await issue(audience, lustret, { signer: other.privateKey }),
      await issue(audience, lustret, { header: { kid: "other" } }),
      await issue([audience, "other"], lustret),
      await issue(loginAudience, lustret),
      // The audience of the Worker that this one replaces.
      await issue("recludat-vault/browser-v1", lustret),
    ])
      assert.ok(!(await ask(wrong)));
    const unnamed = await call({ target: "BROWSER_NO_PROPS", token, method: "session" });
    assert.ok(!accepted(unnamed));
    // A clock that runs slightly behind Cloudflare's must not refuse a new token.
    assert.ok(await ask(await issue(audience, lustret, { skew: 3 })));
    assert.deepEqual(await call({ target: "BROWSER", token, method: "session" }), { answer: null });
    assert.deepEqual(await call({ target: "BROWSER", token, method: "owner" }), {
      failed: true,
      missing: true,
    });
    for (const operation of ["status", "constructor", undefined])
      assert.ok(!accepted(await call(direct("browser", token, operation))));
  }));

test("The exported classes have no other remote method", async () => {
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [inspector()],
  });
  try {
    const answer = await mf.dispatchFetch("https://unit.invalid/");
    assert.deepEqual(await answer.json(), {
      Browser: ["constructor", "open"],
      KoganeLogin: ["assertion", "constructor", "login"],
      Vault: ["alarm", "assertion", "browser", "change", "constructor", "login", "owner", "read"],
    });
  } finally {
    await mf.dispose();
  }
});

test("The owner page's operations are a closed list", () =>
  running({}, async ({ call }) => {
    const owner = async (message) => await call(direct("owner", await enrollment(), message));
    const { state, account } = (await owner({ op: "state" })).answer;
    assert.deepEqual([state, account], ["empty", null]);
    assert.deepEqual((await owner({ op: "saved" })).answer, { versions: 0, changes: 0 });
    for (const message of [
      undefined,
      null,
      "state",
      {},
      { op: "read" },
      { op: "constructor" },
      { op: "toString" },
      { op: "state", role: "other" },
    ])
      assert.ok(!accepted(await owner(message)));
  }));

const audience = loginAudience;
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
      await issue(audience, stranger),
      await issue(audience, lustret),
      await issue(audience, collectors.join(",")),
      await issue(audience, worker, { sub: undefined }),
      await issue(audience, worker, { execution: "preview" }),
      await issue(audience, worker, { skew: -400 }),
      await issue(audience, worker, { signer: other.privateKey }),
      await issue(browserAudience, worker),
      await issue("recludat-vault/kogane-login-v1", worker),
      await tools(),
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
    const input = { url: "https://bank.example.test/login" };
    const unlisted = await issue(audience, stranger);
    const straight = async (jwt) => (await call(direct("login", jwt, input))).answer;
    assert.deepEqual(await straight(token), { status: "disconnected" });
    assert.deepEqual(await straight(unlisted), { status: "refused" });
    // The token opens nothing else.
    assert.ok(!accepted(await call({ target: "BROWSER", token, method: "session" })));
  }));

test("Without the signing keys nothing opens, and a login is unavailable, not refused", () =>
  running({ keys: () => new Response(null, { status: 503 }) }, async ({ call }) => {
    const token = await issue(audience, collectors[0]);
    const { answer } = await call({ target: "LOGIN", token, method: "login" });
    assert.deepEqual(answer, { status: "unavailable" });
    const host = await issue(browserAudience, lustret);
    assert.ok(!accepted(await call({ target: "BROWSER", token: host, method: "session" })));
    for (const [method, issued, , request] of owned)
      assert.ok(!accepted(await call(direct(method, await issued(), request))));
  }));
