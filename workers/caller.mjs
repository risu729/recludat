import { RpcTarget } from "cloudflare:workers";
import { createRemoteJWKSet, jwtVerify } from "jose";

// Cloudflare signs a token that names the Worker it was issued to. Only that
// Worker's binding can ask for one, so the token identifies the calling Worker.
// A caller holds one binding for each audience, which names the receiving
// Worker and a permission. Never log, store or return a token.
const hex = /^[0-9a-f]{32}$/u;
let cached;
function signingKeys(issuer) {
  if (cached?.issuer !== issuer) {
    const address = new URL(issuer + "/.well-known/jwks.json");
    // A key that is not known yet is fetched, at most every 30 seconds. The
    // cache bridges a short failure of the address. A withdrawn key stays valid
    // here for up to an hour.
    const options = { timeoutDuration: 5000, cacheMaxAge: 60 * 60 * 1000 };
    cached = { issuer, keys: createRemoteJWKSet(address, options) };
  }
  return cached.keys;
}

// True only for a current token of this deployed Worker and for this audience.
export async function calledBy(token, { account, worker, audience }) {
  try {
    if (!hex.test(account) || !hex.test(worker)) return false;
    if (typeof token !== "string" || token.length > 8192) return false;
    const issuer = "https://oidc.cloudflare.com/accounts/" + account;
    const { payload } = await jwtVerify(token, signingKeys(issuer), {
      issuer,
      audience,
      subject: "worker:" + worker,
      algorithms: ["ES256"],
      requiredClaims: ["exp", "iat", "sub"],
      // Tokens are valid from the second in which they are issued.
      clockTolerance: 10,
    });
    return [payload.aud].flat().length === 1 && payload.execution === "deployed";
  } catch {
    return false;
  }
}

// What an accepted caller gets. It can call these operations and nothing else.
export function grant(operations) {
  class Grant extends RpcTarget {}
  Object.assign(Grant.prototype, operations);
  return new Grant();
}
