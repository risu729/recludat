import { createRemoteJWKSet, jwtVerify } from "jose";
import { log } from "../log.mjs";

// Reuse only public signing keys. Every request still needs a current
// application claim for this audience and this user.
let cached;
function signingKeys(issuer) {
  if (cached?.issuer !== issuer) {
    const address = new URL("/cdn-cgi/access/certs", issuer);
    cached = { issuer, keys: createRemoteJWKSet(address, { timeoutDuration: 5000 }) };
  }
  return cached.keys;
}

export async function authorize(request, env, resolve = signingKeys) {
  const { ACCESS_ISSUER: issuer, ACCESS_AUDIENCE: audience, OWNER_SUBJECT: owner } = env;
  if (
    typeof issuer !== "string" ||
    !/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/u.test(issuer) ||
    typeof audience !== "string" ||
    !/^[a-zA-Z0-9_-]{1,256}$/u.test(audience) ||
    typeof owner !== "string" ||
    !/^\S{1,256}$/u.test(owner)
  )
    return 503;
  const jwt = request.headers.get("cf-access-jwt-assertion");
  if (!jwt || jwt.length > 16384) return 401;
  try {
    const { payload } = await jwtVerify(jwt, resolve(issuer), {
      issuer,
      audience,
      algorithms: ["RS256"],
      requiredClaims: ["exp", "iat", "sub"],
    });
    if (
      [payload.aud].flat().length !== 1 ||
      payload.type !== "app" ||
      !Number.isSafeInteger(payload.iat) ||
      payload.iat > Math.floor(Date.now() / 1000) + 30 ||
      !Number.isSafeInteger(payload.exp) ||
      payload.exp <= payload.iat
    )
      return 401;
    if (payload.sub !== owner || payload.common_name) return 403;
    return 200;
  } catch (error) {
    log("sign-in refused", { error });
    return 401;
  }
}
