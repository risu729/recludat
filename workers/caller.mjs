import { RpcTarget } from "cloudflare:workers";
import { createRemoteJWKSet, errors, jwtVerify } from "jose";
import { log } from "./log.mjs";
import { unavailable } from "./wire.mjs";

// Cloudflare signs a token that names the Worker it was issued to. Only that
// Worker's binding can ask for one, so the token identifies the calling Worker.
// A caller holds one binding for each audience, which names the receiving
// Worker and a permission. Never log, store or return a token.
const hex = /^[0-9a-f]{32}$/u;
class Unavailable extends Error {}
let cached;
function signingKeys(issuer) {
  if (cached?.issuer !== issuer) {
    const address = new URL(issuer + "/.well-known/jwks.json");
    // A key that is not known yet is fetched, at most every 30 seconds. The
    // cache bridges a short failure of the address. A withdrawn key stays valid
    // here for up to an hour.
    const options = { timeoutDuration: 5000, cacheMaxAge: 60 * 60 * 1000 };
    const remote = createRemoteJWKSet(address, options);
    const keys = async (...args) => {
      try {
        return await remote(...args);
      } catch (error) {
        if (error instanceof errors.JWKSNoMatchingKey) throw error;
        throw new Unavailable("unavailable");
      }
    };
    cached = { issuer, keys };
  }
  return cached.keys;
}

// The ID of the calling Worker, only for a current token of one of these
// deployed Workers and for this audience. Otherwise undefined. Throws if the
// keys cannot be read, which says nothing about the caller.
export async function calledBy(token, { account, workers, audience }) {
  const refuse = (error) => {
    log("caller refused", { audience, error });
  };
  try {
    if (![account, ...workers].every((id) => hex.test(id))) return refuse(unavailable("no ID"));
    if (typeof token !== "string" || token.length > 8192) return refuse(unavailable("no token"));
    const issuer = "https://oidc.cloudflare.com/accounts/" + account;
    const { payload } = await jwtVerify(token, signingKeys(issuer), {
      issuer,
      audience,
      algorithms: ["ES256"],
      requiredClaims: ["exp", "iat", "sub"],
      // Tokens are valid from the second in which they are issued.
      clockTolerance: 10,
    });
    if ([payload.aud].flat().length !== 1 || payload.execution !== "deployed")
      return refuse(unavailable("not a deployed Worker"));
    const worker = workers.find((id) => payload.sub === "worker:" + id);
    return worker ?? refuse(unavailable("not a listed Worker"));
  } catch (error) {
    if (error instanceof Unavailable) {
      log("signing keys not read", { audience, error });
      throw error;
    }
    return refuse(error);
  }
}

// What an accepted caller gets. It can call these operations and nothing else.
export function grant(operations) {
  class Grant extends RpcTarget {}
  Object.assign(Grant.prototype, operations);
  return new Grant();
}

// For an entrypoint that passes the token on to its Durable Object. It does not wait
// for the object's answer, but calls these operations on it right away. The object
// can stand far away, and this saves a round trip to it on each first call. The
// object still runs an operation only once it has accepted the token.
export function forward(pending, names) {
  // A refusal fails the calls. Do not report it once more as unhandled.
  pending.catch(() => {});
  const operations = names.map((name) => [name, (...args) => pending[name](...args)]);
  return grant({
    ...Object.fromEntries(operations),
    [Symbol.dispose]: () => pending[Symbol.dispose](),
  });
}
