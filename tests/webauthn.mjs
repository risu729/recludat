import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { fidoPrivateKey } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { origin, rp } from "./fixtures.mjs";

export const encode = (bytes) => Buffer.from(bytes).toString("base64url");
export const decode = (text) => Buffer.from(text, "base64url");
const digest = (bytes) => createHash("sha256").update(bytes).digest();
const challenge = encode(new Uint8Array(32).fill(42));
export const request = { challenge, rpId: rp, allowCredentials: [], userVerification: "required" };
const publicKey = createPublicKey(
  createPrivateKey({ format: "der", type: "pkcs8", key: decode(fidoPrivateKey) }),
);

export function checkAssertion(assertion, credential) {
  const client = decode(assertion.clientDataJSON);
  const auth = decode(assertion.authenticatorData);
  assert.equal(assertion.credentialId, credential.credentialId);
  assert.equal(assertion.userHandle, credential.userHandle);
  assert.deepEqual(JSON.parse(client), {
    type: "webauthn.get",
    origin,
    challenge,
    crossOrigin: false,
  });
  assert.deepEqual(auth, Buffer.concat([digest(rp), Buffer.from([0x1d, 0, 0, 0, 0])]));
  const check = (bytes) =>
    verify("sha256", Buffer.concat([auth, digest(bytes)]), publicKey, decode(assertion.signature));
  assert.equal(check(client), true);
  assert.equal(
    check(Buffer.from(client.toString().replace(challenge, encode(new Uint8Array(32))))),
    false,
  );
}
