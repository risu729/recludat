import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { findStoredPasskeys, signStoredPasskey } from "pateat/apps/extension/src/crypto/passkey";
import { selectPasskey } from "pateat/apps/extension/src/passkeys/select";
import { INITIAL_PASSKEY_POLICY } from "pateat/apps/extension/src/passkeys/policy";
import { admitGetRequest } from "pateat/apps/extension/src/passkeys/request";
import { createPasskeyAssertion } from "pateat/apps/extension/src/passkeys/assertion";
import { fidoPrivateKey } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { origin, rp, requireOk } from "./fixtures.mjs";
import { compare } from "./setup.mjs";
import { makeBackend, setupSnapshot } from "./managed.mjs";
import { signSelection } from "../workers/provider.mjs";
import { snapshot } from "./fixtures.mjs";

const encode = (bytes) => Buffer.from(bytes).toString("base64url");
const decode = (text) => Buffer.from(text, "base64url");
const digest = (bytes) => createHash("sha256").update(bytes).digest();
const challenge = encode(new Uint8Array(32).fill(42));
const request = { challenge, rpId: rp, allowCredentials: [], userVerification: "required" };
const publicKey = createPublicKey(
  createPrivateKey({ format: "der", type: "pkcs8", key: decode(fidoPrivateKey) }),
);

function checkAssertion(assertion, credential) {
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
for (const name of ["uri-passkey", "passkey"]) {
  test(`Local and remote ${name} verify without a new activation`, () =>
    compare(name, async ({ prepared, local, remote, enrollment }) => {
      const mock = await setupSnapshot(prepared, enrollment);
      assert.equal(await mock.stage(), true);
      const { backend, context } = makeBackend(mock.client, mock.account);
      const binding = { ...mock.account, snapshotId: snapshot };
      const source = {
        verified: true,
        loginUris: new Map(local.items.map((i) => [i.id, i.login.uris])),
        ciphers: new Map(prepared.ciphers.map((c) => [c.id, c])),
      };
      const found = requireOk(await findStoredPasskeys(local.session, binding, source, rp));
      const accepted = admitGetRequest({
        origin,
        request,
        userActivation: false,
        policy: INITIAL_PASSKEY_POLICY,
      });
      assert.equal(accepted.kind, "claim");
      const chosen = selectPasskey(accepted.request, {
        ...found,
        complete: !found.unavailableItemIds.length,
      });
      assert.equal(chosen.kind, "credential");
      const { credential } = chosen;
      const { itemId, credentialId, rpId } = credential;
      const expected = await createPasskeyAssertion(
        accepted.request,
        credential,
        async (auth, hash) => {
          const signed = requireOk(
            await signStoredPasskey(local.session, binding, itemId, source.ciphers.get(itemId), {
              credentialId,
              rpId,
              authenticatorData: encode(auth),
              clientDataHash: encode(hash),
            }),
          );
          return decode(signed.signature);
        },
      );
      checkAssertion(expected, credential);
      const intent = { kind: "assertion", userActivation: false, request };
      const choices = await backend.candidates(intent);
      assert.equal(choices.choices.length, 1);
      const choice = choices.preferred;
      assert.equal(choice.id, itemId);
      const sign = (patch) =>
        signSelection(remote, binding, choice.id, {
          origin,
          request,
          userActivation: false,
          policy: INITIAL_PASSKEY_POLICY,
          credentialId,
          ...patch,
        });
      const actual = await backend.use(choice);
      checkAssertion(actual, credential);
      for (const key of ["credentialId", "clientDataJSON", "authenticatorData", "userHandle"]) {
        assert.equal(actual[key], expected[key]);
      }
      for (const patch of [
        { origin: "https://unrelated.test" },
        { origin: origin + "/forged" },
        { credentialId: encode([0]) },
        { request: { ...request, rpId: "unrelated.test" } },
        { request: { ...request, challenge: "short" } },
        { request: { ...request, allowCredentials: [{ type: "public-key", id: encode([0]) }] } },
        { request: { ...request, hash: "untrusted" } },
        { policy: { presence: "activation", verification: "always" } },
        { policy: { presence: "always", verification: "never" } },
      ])
        await assert.rejects(sign(patch));
      context.frameId = 1;
      context.documentId = "child";
      assert.deepEqual(await backend.candidates(intent), { kind: "unavailable" });
    }));
}
