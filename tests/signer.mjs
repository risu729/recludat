import assert from "node:assert/strict";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { fixture, service, text } from "./runtime.mjs";

// Cloudflare signs these tokens only for deployed Workers. This signer stands
// in for it with a synthetic key and synthetic IDs.
export const account = "a".repeat(32);
export const mcp = "b".repeat(32);
export const vault = "c".repeat(32);
export const lustret = "f".repeat(32);
export const recludat = "9".repeat(32);
export const collectors = ["d".repeat(32), "e".repeat(32)];
export const issuer = "https://oidc.cloudflare.com/accounts/" + account;
export const keysAddress = issuer + "/.well-known/jwks.json";
const { privateKey, publicKey } = await generateKeyPair("ES256");
export const rsa = await generateKeyPair("RS256");
const key = async (value, kid, alg) => ({ ...(await exportJWK(value)), kid, alg, use: "sig" });
// Cloudflare publishes RSA keys next to the others, for other receivers.
const keys = [await key(rsa.publicKey, "rsa", "RS256"), await key(publicKey, "test", "ES256")];

export async function issue(
  audience,
  worker,
  { signer = privateKey, skew = 0, header, ...claims } = {},
) {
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
    .sign(signer);
}

// Answers the only request that Vault makes, and Sync's request for the keys.
export function signingKeys(request) {
  assert.equal(request.url, keysAddress);
  assert.equal(request.headers.get("authorization"), null);
  return Response.json({ keys });
}
export const network = (handler = signingKeys) => ({
  outboundService: { type: "fetcher", handler },
});

const source = `import { WorkerEntrypoint } from "cloudflare:workers";
export class Signer extends WorkerEntrypoint {
  async getToken() {
    const { audience, worker } = this.ctx.props;
    return await (await fetch("https://signer.invalid/" + worker + "/" + audience)).text();
  }
}
export default { fetch() { return new Response(null, { status: 404 }); } };`;
export function signer(claims = {}) {
  const worker = fixture("signer", source, {});
  worker.config.exports = { Signer: { type: "worker" } };
  worker.dev = network(async (request) => {
    const [, id, ...audience] = new URL(request.url).pathname.split("/");
    const name = audience.join("/");
    return new Response(await issue(name, id, claims[name]?.()));
  });
  return worker;
}

const token = (audience, worker) => ({
  ...service("signer", "Signer"),
  props: { audience, worker },
});
const known = { ACCOUNT_ID: text(account), MCP_WORKER_ID: text(mcp) };
// Bindings that replace the ones of the build.
export const callers = {
  mcp: {
    READ_TOKEN: token("recludat-vault/read-v1", mcp),
    WRITE_TOKEN: token("recludat-vault/write-v1", mcp),
    ENROLL_VAULT_TOKEN: token("recludat-vault/enroll-v1", mcp),
    ENROLL_SYNC_TOKEN: token("recludat-sync/enroll-v1", mcp),
  },
  vault: {
    ...known,
    LUSTRET_WORKER_ID: text(lustret),
    RECLUDAT_WORKER_ID: text(recludat),
    KOGANE_WORKER_IDS: text(collectors.join(",")),
    SOURCE_TOKEN: token("recludat-sync/source-v1", vault),
  },
  sync: { ...known, VAULT_WORKER_ID: text(vault) },
};

// Opens an entrypoint, or with a scope the object itself, and then calls one
// operation. A plain call names no operation to open for. The proxy of
// getBindings would block this thread, which also has to answer the Workers'
// requests.
export const relay = `export default {
  async fetch(request, env) {
    const { target, scope, state, token, method, args = [] } = await request.json();
    const bound = scope || state ? env[target].getByName("primary") : env[target];
    if (["login", "assertion"].includes(method))
      return Response.json({ answer: await bound[method](token, ...args) });
    let operations;
    try {
      operations = scope ? await bound.open(scope, token) : await bound.open(token);
    } catch {
      return Response.json({ refused: true });
    }
    try {
      return Response.json({ answer: method ? await operations[method](...args) : null });
    } catch ({ message }) {
      const missing = message.includes("does not implement");
      return Response.json({ failed: true, ...(missing && { missing }) });
    }
  },
};`;
export async function tester(mf) {
  const worker = await mf.getWorker("tester");
  return async (message) => {
    const body = JSON.stringify(message);
    const answer = await worker.fetch("https://unit.invalid/", { method: "POST", body });
    return await answer.json();
  };
}
