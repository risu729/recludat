import { readFileSync } from "node:fs";
import { initSync, openSnapshot } from "../.build/bw_client.js";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { prepare, rawFixture } from "./fixtures.mjs";
import { localAccount } from "./local.mjs";
import { openProvider } from "../workers/provider.mjs";

initSync({ module: new WebAssembly.Module(readFileSync(".build/bw_client_bg.wasm")) });
export const restore = (prepared, key) => openProvider(openSnapshot, prepared, key);

export async function compare(name, run) {
  const prepared = prepare(rawFixture(name));
  const local = await localAccount(prepared, nodeSdk);
  const enrollment = {
    ...local.material,
    profile: prepared.binding.profile,
    email: prepared.binding.email,
  };
  try {
    const remote = await restore(JSON.parse(JSON.stringify(prepared)), enrollment);
    try {
      return await run({ prepared, local, remote, enrollment });
    } finally {
      remote.close();
    }
  } finally {
    local.close();
  }
}

// The pinned Bitwarden SDK with the key of the account, to write items.
export async function sdkOf(t, prepared, enrollment) {
  const settings = new nodeSdk.ManagedSettingsClient();
  const client = new nodeSdk.PasswordManagerClient(
    { get_access_token: async () => undefined },
    undefined,
    settings,
  );
  t.after(() => client.free());
  await client.crypto().initialize_user_crypto({
    userId: enrollment.metadata.userId,
    email: enrollment.email,
    kdfParams: prepared.kdf,
    accountCryptographicState: prepared.accountCryptographicState,
    method: { decryptedKey: { decrypted_user_key: enrollment.userKey } },
  });
  return client.vault().ciphers();
}
