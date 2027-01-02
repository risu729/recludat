import assert from "node:assert/strict";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createApp } from "../workers/http.mjs";
import { text } from "./runtime.mjs";

// Access signs the owner in. This stands in for it with a synthetic key.
export const settings = {
  MCP_HOST: "owner.example.test",
  ACCESS_ISSUER: "https://owner-test.cloudflareaccess.com",
  ACCESS_AUDIENCE: "tools-app",
  ENROLL_AUDIENCE: "setup-app",
  OWNER_SUBJECT: "test-owner",
};
export const origin = "https://" + settings.MCP_HOST;
const { privateKey, publicKey } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), kid: "access", alg: "RS256", use: "sig" };
export const certificates = settings.ACCESS_ISSUER + "/cdn-cgi/access/certs";

/** A sign-in to the application with this audience. */
export function signIn(audience, { signer = privateKey, ...claims } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    type: "app",
    iss: settings.ACCESS_ISSUER,
    aud: [audience],
    sub: settings.OWNER_SUBJECT,
    iat: now,
    exp: now + 600,
    ...claims,
  })
    .setProtectedHeader({ alg: "RS256", kid: jwk.kid })
    .sign(signer);
}
export const tools = (claims) => signIn(settings.ACCESS_AUDIENCE, claims);
export const enrollment = (claims) => signIn(settings.ENROLL_AUDIENCE, claims);

/** Answers the request for the public keys of Access. */
export function accessKeys(request) {
  assert.equal(request.url, certificates);
  assert.equal(request.headers.get("cf-access-jwt-assertion"), null);
  return Response.json({ keys: [jwk] });
}

/** The settings as bindings of the built Worker. */
export const accessBindings = (changes = {}) =>
  Object.fromEntries(
    Object.entries({ ...settings, ...changes }).map(([name, value]) => [name, text(value)]),
  );

/** The router alone, in front of `vault` in place of the Durable Object. */
export function router(vault, changes = {}) {
  const app = createApp(
    () => vault,
    () => async () => publicKey,
  );
  const env = { ...settings, ...changes };
  return async (request) => await app.fetch(request, env);
}
