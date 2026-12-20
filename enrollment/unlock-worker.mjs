// One dedicated Worker per owner attempt. No network or diagnostic sink.
// The SDK's lowest verbosity still emits errors on incorrect credentials.
import * as sdk from "@bitwarden/sdk-internal/index.js";
import { admitPreparedBitwardenAccount } from "pateat/packages/bitwarden/src/account";
import { createLocalCryptoSession } from "pateat/packages/bitwarden/src/local-crypto";
import { check } from "../workers/wire.mjs";

for (const method of ["log", "info", "warn", "error", "debug", "trace"]) {
  console[method] = () => {};
}
globalThis.fetch = () => Promise.reject(new Error("unavailable"));

async function derive({ module, snapshot, binding, minimumSecurityVersion, password }) {
  const instance = await WebAssembly.instantiate(module, {
    "./bitwarden_wasm_internal_bg.js": sdk,
  });
  sdk.init(instance.exports);
  let session;
  try {
    const result = admitPreparedBitwardenAccount(snapshot, binding.profile);
    check(result.ok);
    const account = result.data;
    const { profile, userId, email, accountVersion } = account.binding;
    check(userId === binding.userId && email === binding.email);
    check(accountVersion === binding.accountVersion);
    check(account.uriMatchContext && !account.unavailableItems.length);
    const { connectionId } = profile;
    const initialized = await createLocalCryptoSession(
      {
        connectionId,
        userId,
        email,
        accountCryptographicState: account.accountCryptographicState,
        kdf: account.kdf,
        organizationKeys: account.organizationKeys,
        minimumSecurityVersion: Math.max(minimumSecurityVersion, account.minimumSecurityVersion),
        unlock: { kind: "password", password, masterPasswordUnlock: account.masterPasswordUnlock },
      },
      sdk,
    );
    check(initialized.ok);
    session = initialized.data;
    // Vault still verifies the whole encrypted snapshot before publication.
    const material = session.exportUnlockMaterial();
    check(material.ok && material.data.metadata.accountVersion === accountVersion);

    return {
      profile,
      email,
      userKey: material.data.userKey,
      metadata: material.data.metadata,
    };
  } finally {
    session?.dispose();
  }
}

globalThis.onmessage = async ({ data }) => {
  globalThis.onmessage = null;
  try {
    globalThis.postMessage(await derive(data));
  } catch {
    globalThis.postMessage(null);
  }
};
