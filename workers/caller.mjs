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
    cached = { issuer, keys: createRemoteJWKSet(address, { timeoutDuration: 5000 }) };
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
