// Managed consumers only need the rules for interpreting public metadata.
export { vaultDisplayLabel, vaultFieldName } from "./catalog.js";
export { mapLocalPasskeyCredentials, type LocalPasskeyCredential } from "./passkeys.js";
export {
  admitBitwardenUriMatchContext,
  createBitwardenUriMatcher,
  maxTargetUrlLength,
  type BitwardenUriMatchContext,
  type RegexUriAnswer,
} from "./uri.js";
