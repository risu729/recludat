import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";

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
