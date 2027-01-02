// The only module that opens items. Neither the MCP Worker nor the credential client
// imports it.
import { admitPreparedBitwardenAccount } from "../packages/provider/src/account.ts";
import { mapLocalPasskeyCredentials } from "../packages/provider/src/passkeys.ts";
import {
  INITIAL_PASSKEY_POLICY,
  admitGetRequest,
  createPasskeyAssertion,
  matchingPasskeys,
} from "../packages/provider/src/passkeys/index.ts";
import { concealed, dataOf, unavailable } from "./wire.mjs";

// Opening items costs memory and CPU time. One search opens at most this many.
export const scanLimit = 2000;

// This metadata comes exclusively from the verified envelope. Never accept
// permission flags, folder ciphertexts or a clock from a management caller.
function managementRead({ encryptedMetadata: { folders, collections } }, selection) {
  const ids = new Set();
  for (const group of [...folders, ...collections]) {
    const id = group.id.toLowerCase();
    if (ids.has(id)) throw unavailable();
    ids.add(id);
  }
  const { op, offset } = selection;
  if (op === "folders") return { op, folders: folders.slice(offset, offset + 64) };
  const permitted = Object.fromEntries(
    collections
      .filter((group) => group.hidePasswords === false)
      .map((group) => [group.id.toLowerCase(), group.organizationId.toLowerCase()]),
  );
  if (op === "search") return { op, collections: permitted, filter: selection.filter };
  return { op, collections: permitted, totp: selection.totp, nowMs: selection.nowMs };
}

function admit(envelope, enrollment, allowUnsupported) {
  const data = dataOf(admitPreparedBitwardenAccount(envelope, enrollment.profile));
  const own = enrollment.metadata;
  // The pinned mapper strips unsupported kinds to unique ID/reason markers.
  // Only the management channel can report those omissions to the caller.
  // Account admission normalizes IDs and checks duplicates across both lists.
  if (
    data.binding.profile.connectionId !== own.connectionId ||
    data.binding.userId !== own.userId ||
    data.binding.accountVersion !== own.accountVersion ||
    data.binding.email !== enrollment.email ||
    ![1, 2].includes(own.securityVersion) ||
    data.ciphers.length + data.unavailableItems.length > 10_000 ||
    data.unavailableItems.some(
      ({ reason }) => !allowUnsupported || reason !== "unsupported-cipher-type",
    ) ||
    !data.uriMatchContext
  )
    throw unavailable();
  return data;
}

function unlockInput(data, { metadata: own, userKey }) {
  return {
    user: {
      userId: own.userId,
      email: data.binding.email,
      accountCryptographicState: data.accountCryptographicState,
      kdfParams: data.kdf,
      method: { decryptedKey: { decrypted_user_key: userKey } },
    },
    minimumSecurityVersion: Math.max(data.minimumSecurityVersion, own.securityVersion),
  };
}

function organizationsOf({ organizationKeys }) {
  const keys = organizationKeys.map(({ organizationId, key }) => [organizationId, key]);
  return { organizationKeys: Object.fromEntries(keys) };
}

// Encrypt one change to the personal vault. The item comes from the verified
// envelope. No organization key is loaded, and nothing stays open afterwards.
export async function encryptChange(prepareChange, envelope, enrollment, change, item) {
  const data = admit(envelope, enrollment, true);
  const args = {
    ...unlockInput(data, enrollment),
    organizations: { organizationKeys: {} },
    ciphers: item ? [item] : [],
    change,
  };
  return JSON.parse(await prepareChange(JSON.stringify(args)));
}

// Project copies of one personal item as a client may read them. The caller
// has tied each copy to this enrollment. A copy that cannot be opened, such as
// one from before a change of the account key, yields null.
export async function openCopies(openSnapshot, envelope, enrollment, copies) {
  const data = admit(envelope, enrollment, true);
  const shared = {
    ...unlockInput(data, enrollment),
    organizations: { organizationKeys: {} },
    management: { op: "item", collections: {}, totp: false, nowMs: 0, repeated: true },
  };
  const views = [];
  for (const copy of copies) {
    if (copy.organizationId) throw unavailable();
    let opened;
    try {
      opened = await openSnapshot(JSON.stringify({ ...shared, ciphers: [copy] }));
      const { items } = JSON.parse(opened.describe());
      views.push(items.length === 1 ? items[0] : null);
    } catch {
      views.push(null);
    } finally {
      opened?.free();
    }
  }
  return views;
}

// The names in copies of folders, each opened alone, or null like above.
export async function openNames(openSnapshot, envelope, enrollment, copies) {
  const data = admit(envelope, enrollment, true);
  const shared = {
    ...unlockInput(data, enrollment),
    organizations: { organizationKeys: {} },
    ciphers: [],
  };
  const names = [];
  for (const copy of copies) {
    let opened;
    try {
      const management = { op: "folders", folders: [copy] };
      opened = await openSnapshot(JSON.stringify({ ...shared, management }));
      names.push(JSON.parse(opened.describe()).items[0].name);
    } catch {
      names.push(null);
    } finally {
      opened?.free();
    }
  }
  return names;
}

// Open every item once for managed Pateat. Returns the pages of its catalog, which
// has only the item types that Pateat knows, or null instead of them if an item is
// too large for a page. Keeps nothing open.
export async function openCatalog(openSnapshot, envelope, enrollment) {
  const data = admit(envelope, enrollment, false);
  const opened = await openSnapshot(
    JSON.stringify({
      ...unlockInput(data, enrollment),
      organizations: organizationsOf(data),
      ciphers: data.ciphers,
      catalog: true,
    }),
  );
  try {
    const { securityVersion, pages } = JSON.parse(opened.describe());
    const uriContext = data.uriMatchContext;
    return { securityVersion, pages: pages && pages.map((page) => ({ ...page, uriContext })) };
  } finally {
    opened.free();
  }
}

export async function openProvider(openSnapshot, envelope, enrollment, selection) {
  const verifyManagement = selection?.op === "verify-management";
  const managementReadOnly = ["folders", "search", "item"].includes(selection?.op);
  const logins = selection?.op === "logins";
  const data = admit(envelope, enrollment, verifyManagement || managementReadOnly || logins);
  // Admission above covers the whole envelope, including duplicate IDs and
  // missing organization keys. Publication opens every cipher. A read of
  // that verified generation opens only its page or selected item.
  let ciphers = data.ciphers;
  let management;
  if (selection !== undefined && !verifyManagement) {
    if (managementReadOnly) {
      management = managementRead(data, selection);
    }
    if (selection.op === "folders") {
      ciphers = [];
    } else if (selection.op === "catalog") {
      ciphers = ciphers.slice(selection.offset, selection.offset + 64);
    } else if (logins) {
      // The personal logins only. No other item is opened.
      ciphers = ciphers.filter(({ type, organizationId }) => type === 1 && !organizationId);
      if (ciphers.length > scanLimit) throw unavailable("too many logins");
    } else if (selection.op === "search") {
      ciphers = ciphers.slice(selection.offset, selection.offset + scanLimit);
    } else if (["field", "assertion", "item"].includes(selection.op)) {
      ciphers = ciphers.filter((cipher) => cipher.id === selection.item);
      if (ciphers.length !== 1) throw unavailable("no such item");
    } else if (selection.op === "fields") {
      const wanted = new Set(selection.items);
      ciphers = ciphers.filter((cipher) => wanted.has(cipher.id));
      if (ciphers.length !== selection.items.length) throw unavailable();
    } else throw unavailable();
  }
  const args = {
    ...unlockInput(data, enrollment),
    organizations: organizationsOf(data),
    ciphers,
    management,
  };
  const opened = await openSnapshot(JSON.stringify(args));
  try {
    // Only a search has the last two.
    const { securityVersion, items, scanned, unopened } = JSON.parse(opened.describe());
    if (verifyManagement) {
      // Verify every supported cipher before activation. Never hand this
      // unrestricted verification handle to the management read path.
      if (
        items.length !== ciphers.length ||
        // Null stands for an item of a newer type that does not open.
        items.some((item, index) => item !== null && item.id !== ciphers[index].id)
      )
        throw unavailable();
      return { securityVersion, close: () => opened.free() };
    }
    return {
      items,
      scanned,
      unopened,
      securityVersion,
      uriContext: data.uriMatchContext,
      opened,
      close: () => opened.free(),
    };
  } catch (error) {
    opened.free();
    throw concealed(error);
  }
}

// The authenticated Pateat adapter has already selected an item. Validate the
// WebAuthn request again here, on the same revision that contains its key.
// Only managed Pateat may also answer a conditional request or one of a related
// origin. It chose the passkey for its login and read the relying party's list.
export async function signSelection(provider, binding, id, input, managed = false) {
  const { origin, request, userActivation, policy = INITIAL_PASSKEY_POLICY, credentialId } = input;
  if (
    new URL(origin).origin !== origin ||
    typeof userActivation !== "boolean" ||
    !["always", "activation"].includes(policy.presence) ||
    !["always", "never"].includes(policy.verification)
  )
    throw unavailable("denied");
  const asked = { origin, request, userActivation, policy };
  const admission = admitGetRequest(
    managed ? { ...asked, conditional: true, relatedRpId: input.relatedRpId } : asked,
  );
  if (admission.kind !== "claim") throw unavailable("denied");
  const item = provider.items.find((row) => row.id === id && row.type === 1 && !row.inactive);
  const list = dataOf(
    mapLocalPasskeyCredentials({ ...binding, itemId: id, credentials: item?.credentials }),
  );
  const [credential] = matchingPasskeys(admission.request, list);
  if (list.length !== 1 || !credential || credential.credentialId !== credentialId)
    throw unavailable("denied");
  const assertion = await createPasskeyAssertion(admission.request, credential, (auth, hash) =>
    provider.opened.signAssertion(id, admission.request.rpId, auth, hash),
  );
  return { kind: "assertion", ...assertion };
}

export async function readField(provider, id, slot, code, now) {
  const raw = await provider.opened.field(id, slot, code, now);
  return JSON.parse(raw);
}
