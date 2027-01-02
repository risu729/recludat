// Only public, fixed synthetic provider replies. The fixture name is not a
// general-purpose selector for external vaults or URLs.
// The provider's copies differ from the pinned Pateat accounts in two ways. Their
// tokens have Bitwarden's claims, with the API in scope and no audience. The V2
// account uses upstream's ML-DSA-44 keys instead of an Ed25519 signing key, which
// the provider SDK no longer opens. The reference SDK opens both.
import {
  accountNow,
  accountProfile,
  rawV1Account,
  rawModernV1Account,
  rawV2Account,
  rawOrganizationAccount,
} from "../packages/provider/src/__fixtures__/account";
import { rawCustomAccount } from "../packages/provider/src/__fixtures__/connection";
import {
  totpCiphertext,
  v1Email,
  regexUriCiphertexts,
  legacyUsername,
} from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { createBitwardenAccountMapper } from "pateat/packages/bitwarden/src/account";
import { parsePasswordTokenOutcome } from "pateat/packages/bitwarden/src/auth-models";
import { connectionId } from "../workers/ticket.mjs";

export const page = "https://synthetic.example.test/login";
export const origin = new URL(page).origin;
export const rp = new URL(page).hostname;
export const now = 1672531200000;
export const snapshot = "50000000-0000-4000-8000-000000000001";
export const second = "40000000-0000-4000-8000-000000000002";
export const cases = [
  "v1",
  "modern",
  "v2",
  "org",
  "uri-totp",
  "uri-passkey",
  "passkey",
  "multiple",
  "exact",
  "prefix",
  "never",
  "equivalent",
  "regex",
  "mixed",
  "custom-code",
  "archived",
  "deleted",
  "reprompt",
  "changed",
  "reordered",
];

// Vary only the ID of an existing, encrypted, synthetic login.
export function repeatCipher(prepared, count = 129) {
  const ciphers = Array.from({ length: count }, (_, index) => ({
    ...prepared.ciphers[0],
    id: "40000000-0000-4000-8000-" + String(index + 1).padStart(12, "0"),
  }));
  return { ...prepared, ciphers };
}

export function rawFixture(name) {
  if (!cases.includes(name)) throw new Error("Unknown fixture");
  if (name === "v1") return rawV1Account();
  if (name === "modern") return rawModernV1Account();
  if (name === "v2") return rawV2Account();
  if (name === "org") return rawOrganizationAccount();
  if (["uri-passkey", "passkey"].includes(name)) return rawCustomAccount(name);
  const raw = rawCustomAccount("uri-totp");
  const item = raw.sync.ciphers[0];
  const mode = { exact: 3, prefix: 2, never: 5 }[name];
  if (mode !== undefined) item.login.uris[0].match = mode;
  if (name === "equivalent") {
    raw.sync.domains = {
      equivalentDomains: [["example.test", "equivalent.test"]],
      globalEquivalentDomains: [],
    };
  }
  if (name === "archived") item.archivedDate = item.revisionDate;
  if (name === "deleted") item.deletedDate = item.revisionDate;
  if (name === "reprompt") item.reprompt = 1;
  if (name === "custom-code") item.fields[0].value = totpCiphertext;
  if (name === "reordered" || name === "changed") {
    item.fields = rawCustomAccount(name).sync.ciphers[0].fields;
  }
  if (name === "multiple" || name === "mixed") {
    const other = structuredClone(item);
    other.id = second;
    other.login.password = legacyUsername;
    raw.sync.ciphers.push(other);
  }
  if (name === "regex" || name === "mixed") {
    const { uri, checksum } = regexUriCiphertexts.exact;
    raw.sync.ciphers.at(-1).login.uris = [{ uri, uriChecksum: checksum, match: 4 }];
  }
  for (const cipher of raw.sync.ciphers) {
    cipher.data = JSON.stringify({
      ...JSON.parse(cipher.data),
      fields: cipher.fields,
      ...cipher.login,
    });
  }
  return raw;
}

export function requireOk(result) {
  if (!result?.ok) throw new Error("Synthetic provider rejected input");
  return result.data;
}

// Recludat's own mapper can take the place of the pinned one.
export function prepare(raw, createMapper = createBitwardenAccountMapper, options = {}) {
  const mapper = requireOk(
    createMapper(
      { ...accountProfile, connectionId },
      { kind: "bootstrap", email: v1Email },
      { nowSeconds: () => accountNow, ...options },
    ),
  );
  return requireOk(
    mapper.map({
      connectionId,
      authenticated: parsePasswordTokenOutcome(raw.token, 200),
      sync: raw.sync,
    }),
  );
}
