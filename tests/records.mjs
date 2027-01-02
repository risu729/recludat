import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { rawFixture } from "./fixtures.mjs";

// The provider's record of a login that the SDK encrypted for a synthetic
// account. It replaces the content of the account's first item.
export async function loginRecord(prepared, enrollment, { login, fields }) {
  const client = new nodeSdk.PasswordManagerClient(
    { get_access_token: async () => undefined },
    undefined,
    new nodeSdk.ManagedSettingsClient(),
  );
  try {
    await client.crypto().initialize_user_crypto({
      userId: enrollment.metadata.userId,
      email: enrollment.email,
      kdfParams: prepared.kdf,
      accountCryptographicState: prepared.accountCryptographicState,
      method: { decryptedKey: { decrypted_user_key: enrollment.userKey } },
    });
    const [{ id, creationDate, revisionDate }] = prepared.ciphers;
    const { cipher } = await client.vault().ciphers().encrypt({
      id,
      creationDate,
      revisionDate,
      login,
      fields,
      collectionIds: [],
      name: "Bank",
      type: 1,
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
    });
    const { key, name, notes, data, fields: sealed, login: saved } = cipher;
    const record = { type: 1, key, name, notes, data, fields: sealed, login: saved };
    return JSON.parse(JSON.stringify(record, (_, value) => value ?? null));
  } finally {
    client.free();
  }
}

// The V1 fixture with a passkey, with other values and the mark of the owner.
export function passkeyRecord({ userKey }, { username, password, mark }) {
  const key = Uint8Array.fromBase64(userKey);
  const seal = (text) => nodeSdk.PureCrypto.symmetric_encrypt_string(text, key);
  const [saved] = rawFixture("uri-passkey").sync.ciphers;
  const { totp } = rawFixture("uri-totp").sync.ciphers[0].login;
  const login = { ...saved.login, username: seal(username), password: seal(password), totp };
  const fields = [{ name: seal("recludat"), value: seal(mark), type: 0, linkedId: null }];
  return { ...saved, data: null, login, fields };
}
