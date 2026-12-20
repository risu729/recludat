// The reference path uses Pateat's existing JS/SDK implementation. It does
// not link either Recludat module or use the remote adapter's projections.
import { createLocalCryptoSession } from "pateat/packages/bitwarden/src/local-crypto";
import { matchBitwardenLoginUris } from "pateat/packages/bitwarden/src/uri";
import { createLocalFieldSnapshot } from "pateat/packages/bitwarden/src/fields";
import { v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { pageMatches } from "pateat/apps/extension/src/crypto/http-page";
import { requireOk, snapshot, now } from "./fixtures.mjs";

export async function localAccount(prepared, sdk, password = v1Password) {
  const { binding, kdf, accountCryptographicState, organizationKeys, minimumSecurityVersion } =
    prepared;
  const {
    profile: { connectionId },
    userId,
    email,
  } = binding;
  const session = requireOk(
    await createLocalCryptoSession(
      {
        connectionId,
        userId,
        email,
        kdf,
        accountCryptographicState,
        organizationKeys,
        minimumSecurityVersion,
        unlock: { kind: "password", password, masterPasswordUnlock: prepared.masterPasswordUnlock },
      },
      sdk,
    ),
  );
  try {
    const items = [];
    for (const cipher of prepared.ciphers) {
      const item = requireOk(await session.decryptCipher({ connectionId, cipher }));
      items.push(item);
    }
    const material = requireOk(session.exportUnlockMaterial());
    return { items, material, session, close: () => session.dispose() };
  } catch (error) {
    session.dispose();
    throw error;
  }
}

export function localCandidates(items, prepared, url) {
  return items
    .filter((item) => {
      if (item.type !== 1 || item.archivedDate || item.deletedDate) return false;
      const uris = item.login.uris ?? [];
      const match = requireOk(
        matchBitwardenLoginUris(uris, url, { context: prepared.uriMatchContext }),
      );
      return pageMatches(match.targetOrigin, match.matches, uris).length > 0;
    })
    .map((item) => item.id);
}

export function localValue(item, prepared, slot, asCode = false, clock = now) {
  const fields = requireOk(
    createLocalFieldSnapshot({
      connectionId: prepared.binding.profile.connectionId,
      userId: prepared.binding.userId,
      snapshotId: snapshot,
      item,
    }),
  );
  try {
    const ids = fields.list().map((field) => field.ref.fieldId);
    const target = fields.list().find((field) => field.ref.fieldId === slot);
    return requireOk(
      fields.resolve(target?.ref, {
        allowedFieldIds: ids,
        nowMs: () => clock,
        ...(asCode ? { code: true } : {}),
      }),
    );
  } finally {
    fields.dispose();
  }
}
