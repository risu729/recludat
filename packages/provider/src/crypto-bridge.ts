import type { BridgeSlots, WasmStateBridge } from "./crypto-sdk.js";

/** One SDK session owns all slots. Only the user key is read outside the bridge. */
export function memoryBridge() {
  const values: Partial<BridgeSlots> = {};
  // As with a Map, inherited properties must never act as key material.
  Object.setPrototypeOf(values, null);
  const set =
    <K extends keyof BridgeSlots>(slot: K) =>
    async (value: BridgeSlots[K]) => {
      values[slot] = value;
    };
  const get =
    <K extends keyof BridgeSlots>(slot: K) =>
    async () =>
      values[slot] ?? null;
  const clear = (slot: keyof BridgeSlots) => async () => {
    delete values[slot];
  };

  // Keep the method table explicit so a changed slot or value type fails at
  // compile time, before native code tries to call an absent method.
  const bridge: WasmStateBridge = {
    set_user_key: set("user_key"),
    get_user_key: get("user_key"),
    clear_user_key: clear("user_key"),
    set_user_key_id: set("user_key_id"),
    get_user_key_id: get("user_key_id"),
    clear_user_key_id: clear("user_key_id"),
    set_persistent_pin_envelope: set("persistent_pin_envelope"),
    get_persistent_pin_envelope: get("persistent_pin_envelope"),
    clear_persistent_pin_envelope: clear("persistent_pin_envelope"),
    set_ephemeral_pin_envelope: set("ephemeral_pin_envelope"),
    get_ephemeral_pin_envelope: get("ephemeral_pin_envelope"),
    clear_ephemeral_pin_envelope: clear("ephemeral_pin_envelope"),
    set_encrypted_pin: set("encrypted_pin"),
    get_encrypted_pin: get("encrypted_pin"),
    clear_encrypted_pin: clear("encrypted_pin"),
    set_pin_length: set("pin_length"),
    get_pin_length: get("pin_length"),
    clear_pin_length: clear("pin_length"),
    set_v2_upgrade_token: set("v2_upgrade_token"),
    get_v2_upgrade_token: get("v2_upgrade_token"),
    clear_v2_upgrade_token: clear("v2_upgrade_token"),
    set_account_cryptographic_state: set("account_cryptographic_state"),
    get_account_cryptographic_state: get("account_cryptographic_state"),
    clear_account_cryptographic_state: clear("account_cryptographic_state"),
    set_masterpassword_unlock_data: set("masterpassword_unlock_data"),
    get_masterpassword_unlock_data: get("masterpassword_unlock_data"),
    clear_masterpassword_unlock_data: clear("masterpassword_unlock_data"),
    set_webauthn_prf_unlock_data: set("webauthn_prf_unlock_data"),
    get_webauthn_prf_unlock_data: get("webauthn_prf_unlock_data"),
    clear_webauthn_prf_unlock_data: clear("webauthn_prf_unlock_data"),
    set_kdf_config: set("kdf_config"),
    get_kdf_config: get("kdf_config"),
    clear_kdf_config: clear("kdf_config"),
    set_v2_encrypted_migrations_grace_period_start: set(
      "v2_encrypted_migrations_grace_period_start",
    ),
    get_v2_encrypted_migrations_grace_period_start: get(
      "v2_encrypted_migrations_grace_period_start",
    ),
    clear_v2_encrypted_migrations_grace_period_start: clear(
      "v2_encrypted_migrations_grace_period_start",
    ),
  };

  return {
    bridge,
    readUserKey: () => values.user_key,
    clear: () => {
      for (const slot of Object.keys(values)) Reflect.deleteProperty(values, slot);
    },
  };
}
