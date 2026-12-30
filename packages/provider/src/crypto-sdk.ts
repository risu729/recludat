import type { Tagged } from "type-fest";
import type {
  Cipher,
  CipherView,
  Collection,
  EncString,
  Folder,
  InitOrgCryptoRequest,
  Kdf,
  KeyId,
  MasterPasswordUnlockData,
  SymmetricKey,
  UnsignedSharedKey,
  UserId,
  WrappedAccountCryptographicState,
} from "./crypto-types.js";

type PinEnvelope = Tagged<string, "PasswordProtectedKeyEnvelope">;
export type BridgeSlots = {
  user_key: SymmetricKey;
  user_key_id: KeyId;
  persistent_pin_envelope: PinEnvelope;
  ephemeral_pin_envelope: PinEnvelope;
  encrypted_pin: EncString;
  pin_length: number;
  v2_upgrade_token: { wrapped_user_key_1: EncString; wrapped_user_key_2: EncString };
  account_cryptographic_state: WrappedAccountCryptographicState;
  masterpassword_unlock_data: MasterPasswordUnlockData;
  webauthn_prf_unlock_data: {
    options: {
      encryptedPrivateKey: EncString;
      encryptedUserKey: UnsignedSharedKey;
      credentialId: string | undefined;
      transports: string[] | undefined;
    }[];
  };
  kdf_config: Kdf;
  v2_encrypted_migrations_grace_period_start: string;
};

export type WasmStateBridge = {
  [K in keyof BridgeSlots as `set_${K}`]: (value: BridgeSlots[K]) => Promise<void>;
} & {
  [K in keyof BridgeSlots as `get_${K}`]: () => Promise<BridgeSlots[K] | null>;
} & {
  [K in keyof BridgeSlots as `clear_${K}`]: () => Promise<void>;
};

type Handle = { free(): void };
// The host passes the settings handle back to the SDK. Include its disposer
// when the consumer has the explicit resource management library enabled.
type DisposableHandle = typeof Symbol extends { readonly dispose: infer D extends symbol }
  ? Record<D, () => void>
  : unknown;
type ManagedSettings = Handle &
  DisposableHandle & {
    get(key: string): string | undefined;
    is_managed(key: string): boolean;
    update_profile(
      profile?: { version: number; updatedAt: number; settings: Map<string, string> } | null,
    ): void;
  };

// Only the two unlock paths used here. The upgrade token and state-changing
// initialization options are intentionally outside the provider's contract.
type InitializeUser = {
  userId: UserId;
  email: string;
  kdfParams: Kdf;
  accountCryptographicState: WrappedAccountCryptographicState;
  method:
    | {
        masterPasswordUnlock: {
          password: string;
          master_password_unlock: MasterPasswordUnlockData;
        };
      }
    | { decryptedKey: { decrypted_user_key: string } };
};

type LocalClient = Handle & {
  platform(): Handle & { load_flags(flags: Map<string, boolean>): Promise<void> };
  km_state_bridge(): Handle & { register_bridge_impl(bridge: WasmStateBridge): void };
  crypto(): Handle & {
    disable_local_unlock_migrations(): void;
    initialize_user_crypto(request: InitializeUser): Promise<void>;
    initialize_org_crypto(request: InitOrgCryptoRequest): Promise<void>;
  };
  vault(): Handle & {
    ciphers(): Handle & { decrypt(cipher: Cipher): Promise<CipherView> };
    folders(): Handle & { decrypt(folder: Folder): { name: string } };
  };
  collections(): Handle & { decrypt(collection: Collection): { name: string } };
};

type Bytes = Uint8Array | number[];

/** Host binds packaged WASM before calling the local factory. No SDK network APIs are exposed. */
export type LocalCryptoSdk = {
  readonly LogLevel: { readonly Error: 4 };
  init_sdk(level: 4, recorderLevel: 4, bufferSize: 0): void;
  readonly ManagedSettingsClient: new () => ManagedSettings;
  readonly PasswordManagerClient: new (
    provider: { get_access_token(): Promise<undefined> },
    settings: undefined,
    managed: ManagedSettings,
  ) => LocalClient;
  readonly PureCrypto: {
    derive_kdf_material(password: Bytes, salt: Bytes, kdf: Kdf): Uint8Array;
    decrypt_user_key_with_master_password(
      key: string,
      password: string,
      salt: string,
      kdf: Kdf,
    ): Uint8Array;
    make_user_key_aes256_cbc_hmac(): Uint8Array;
    wrap_symmetric_key(key: Bytes, wrappingKey: Bytes): string;
    unwrap_public_key_encryption_private_key(key: string, wrappingKey: Bytes): Uint8Array;
    derive_public_key_encryption_public_key(privateKey: Bytes): Uint8Array;
    decapsulate_key_unsigned(key: string, privateKey: Bytes, namespace: 1): SymmetricKey;
  };
  readonly UnsignedSharedKeyNamespace: { readonly OrganizationKey: 1 };
};
