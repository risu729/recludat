import assert from "node:assert/strict";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { text } from "./runtime.mjs";

// Cloudflare signs these tokens only for deployed Workers. This signer stands
// in for it with a synthetic key and synthetic IDs.
export const account = "a".repeat(32);
export const lustret = "f".repeat(32);
export const collectors = ["d".repeat(32), "e".repeat(32)];
export const aliases = ["vpass", "chat-2"];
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

// Answers the only request that the object makes without a connected account.
export function signingKeys(request) {
  assert.equal(request.url, keysAddress);
  assert.equal(request.headers.get("authorization"), null);
  return Response.json({ keys });
}
export const network = (handler = signingKeys) => ({
  outboundService: { type: "fetcher", handler },
});

/** The settings that name the callers. */
export const callers = {
  ACCOUNT_ID: text(account),
  LUSTRET_WORKER_ID: text(lustret),
  LOGIN_WORKERS: text(aliases.map((alias, i) => alias + "=" + collectors[i]).join(",")),
};

// Calls one method of an entrypoint or, with `state`, of the object itself. The proxy
// of getBindings would block this thread, which also has to answer the Workers'
// requests.
export const relay = `export default {
  async fetch(request, env) {
    const { target, state, token, method, args = [] } = await request.json();
    const bound = state ? env[target].getByName("apac-ne") : env[target];
    try {
      const answer =
        target === "BROWSER"
          ? await (await bound.open(token))[method](...args)
          : await bound[method](token, ...args);
      return Response.json({ answer: answer ?? null });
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
