// Vault only. Neither Sync nor the credential client imports this module.
import { admitPreparedBitwardenAccount } from "pateat/packages/bitwarden/src/account";
import { isTotpSeed } from "pateat/packages/bitwarden/src/totp";
import { mapLocalPasskeyCredentials } from "pateat/packages/bitwarden/src/passkeys";
import { admitGetRequest } from "pateat/apps/extension/src/passkeys/request";
import { INITIAL_PASSKEY_POLICY } from "pateat/apps/extension/src/passkeys/policy";
import { matchingPasskeys } from "pateat/apps/extension/src/passkeys/select";
import { createPasskeyAssertion } from "pateat/apps/extension/src/passkeys/assertion";

function requireValue(result) {
  if (!result?.ok) throw new Error("unavailable");
  return result.data;
}

export async function openProvider(openSnapshot, envelope, enrollment, selection) {
  const data = requireValue(admitPreparedBitwardenAccount(envelope, enrollment.profile));
  const own = enrollment.metadata;
  if (
    data.binding.profile.connectionId !== own.connectionId ||
    data.binding.userId !== own.userId ||
    data.binding.accountVersion !== own.accountVersion ||
    data.binding.email !== enrollment.email ||
    ![1, 2].includes(own.securityVersion) ||
    data.unavailableItems.length ||
    !data.uriMatchContext
  )
    throw new Error("unavailable");
  // Admission above covers the whole envelope, including duplicate IDs and
  // missing organization keys. Publication opens every cipher. A read of
  // that verified generation opens only its page or selected item.
  let ciphers = data.ciphers;
  if (selection !== undefined) {
    if (selection.op === "catalog") {
      ciphers = ciphers.slice(selection.offset, selection.offset + 64);
    } else {
      ciphers = ciphers.filter((cipher) => cipher.id === selection.item);
      if (ciphers.length !== 1) throw new Error("unavailable");
    }
  }
  const args = {
    user: {
      userId: own.userId,
      email: data.binding.email,
      accountCryptographicState: data.accountCryptographicState,
      kdfParams: data.kdf,
      method: { decryptedKey: { decrypted_user_key: enrollment.userKey } },
    },
    organizations: {
      organizationKeys: Object.fromEntries(
        data.organizationKeys.map((o) => [o.organizationId, o.key]),
      ),
    },
    minimumSecurityVersion: Math.max(data.minimumSecurityVersion, own.securityVersion),
    ciphers,
  };
  const opened = await openSnapshot(JSON.stringify(args), isTotpSeed);
  try {
    const { securityVersion, items } = JSON.parse(opened.describe());
    return {
      items,
      securityVersion,
      uriContext: data.uriMatchContext,
      opened,
      close: () => opened.free(),
    };
  } catch {
    opened.free();
    throw new Error("unavailable");
  }
}

// The authenticated Pateat adapter has already selected an item. Validate the
// WebAuthn request again here, on the same revision that contains its key.
export async function signSelection(provider, binding, id, input) {
  const { origin, request, userActivation, policy = INITIAL_PASSKEY_POLICY, credentialId } = input;
  if (
    new URL(origin).origin !== origin ||
    typeof userActivation !== "boolean" ||
    !["always", "activation"].includes(policy.presence) ||
    !["always", "never"].includes(policy.verification)
  )
    throw new Error("denied");
  const admission = admitGetRequest({ origin, request, userActivation, policy });
  if (admission.kind !== "claim") throw new Error("denied");
  const item = provider.items.find((row) => row.id === id && row.type === 1 && !row.inactive);
  const list = requireValue(
    mapLocalPasskeyCredentials({ ...binding, itemId: id, credentials: item?.credentials }),
  );
  const [credential] = matchingPasskeys(admission.request, list);
  if (list.length !== 1 || !credential || credential.credentialId !== credentialId)
    throw new Error("denied");
  const assertion = await createPasskeyAssertion(admission.request, credential, (auth, hash) =>
    provider.opened.signAssertion(id, admission.request.rpId, auth, hash),
  );
  return { kind: "assertion", ...assertion };
}

export async function readField(provider, id, slot, code, now) {
  const raw = await provider.opened.field(id, slot, code, now, isTotpSeed);
  return JSON.parse(raw);
}
