import { createRemoteJWKSet, jwtVerify } from "jose";
import { log } from "./log.mjs";

// The two Access applications, by the setting that holds the audience of each. A
// token of one never opens the other.
export const applications = { tools: "ACCESS_AUDIENCE", enrollment: "ENROLL_AUDIENCE" };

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

function settingsOf(env, application) {
  const { ACCESS_ISSUER: issuer, OWNER_SUBJECT: owner } = env;
  const audiences = Object.values(applications).map((name) => env[name]);
  const audience = env[applications[application]];
  const valid =
    typeof issuer === "string" &&
    /^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/u.test(issuer) &&
    audiences.every((name) => typeof name === "string" && /^[a-zA-Z0-9_-]{1,256}$/u.test(name)) &&
    new Set(audiences).size === audiences.length &&
    typeof owner === "string" &&
    /^\S{1,256}$/u.test(owner);
  return valid ? { issuer, audience, owner } : null;
}

/**
 * The HTTP status for a token of Access: 200 only for the owner, signed in to this
 * application. The router and the Durable Object both ask, because other code can
 * reach the object without the router.
 */
export async function authorize(jwt, env, application, resolve = signingKeys) {
  const settings = settingsOf(env, application);
  if (!settings) return 503;
  const { issuer, audience, owner } = settings;
  if (typeof jwt !== "string" || !jwt || jwt.length > 16384) return 401;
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
