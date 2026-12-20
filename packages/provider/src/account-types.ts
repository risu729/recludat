import type * as Sdk from "./crypto-types.js";
import type * as v from "valibot";
import type { BitwardenProfile } from "./environment.js";
import type { BitwardenResult, BitwardenUnavailableItemReason } from "./errors.js";
import type { encryptedCatalogContextSchema } from "./local-crypto.js";
import type { BitwardenUriMatchContext } from "./uri.js";

export type BitwardenAccountBinding =
  | { kind: "bootstrap"; email: string }
  | {
      kind: "known";
      profile: BitwardenProfile;
      email: string;
      userId: string;
      accountVersion: "v1" | "v2";
      /** Previously verified by local crypto, never read from unsigned profile metadata. */
      minimumSecurityVersion: 1 | 2;
    };
export type PreparedBitwardenAccount = {
  binding: {
    profile: BitwardenProfile;
    userId: string;
    email: string;
    accountVersion: "v1" | "v2";
  };
  accountCryptographicState: Sdk.WrappedAccountCryptographicState;
  /** This local-only session context uses the UNLOCK KDF, not the authentication prelogin KDF. */
  kdf: Sdk.Kdf;
  masterPasswordUnlock: Sdk.MasterPasswordUnlockData;
  organizationKeys: { organizationId: string; key: string }[];
  ciphers: Sdk.Cipher[];
  /** Received items left out before decryption: a type Pateat does not read, an organization
   * without a key, a shape that does not admit, or content the server withheld (ADR 0006). */
  unavailableItems: { itemId: string; reason: BitwardenUnavailableItemReason }[];
  minimumSecurityVersion: 1 | 2;
  coverage: "received-envelope";
  encryptedMetadata: v.InferOutput<typeof encryptedCatalogContextSchema>;
  /**
   * Always retained at acceptance. Admission drops one that no longer readmits (for example
   * after an IDNA table change), and a record rewritten from that admitted copy, such as
   * when auto-unlock is disabled, keeps it absent; URI matching then stays unavailable.
   */
  uriMatchContext?: BitwardenUriMatchContext;
};
export interface BitwardenAccountMapper {
  readonly profile: BitwardenProfile;
  /** Only call with results obtained by the trusted host's fixed provider transport.
   * JWT decoding correlates those responses; it performs no signature verification.
   * Success is preparation, not an unlocked account or usable/authoritative cache.
   */
  map(input: unknown): BitwardenResult<PreparedBitwardenAccount>;
}
