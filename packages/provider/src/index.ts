export { decodeBase64 } from "./base64.js";
export { bitwardenEmail } from "./email.js";
export {
  BITWARDEN_READ_PROTOCOL,
  normalizeBitwardenProfile,
  type BitwardenProfile,
} from "./environment.js";
export {
  createBitwardenAccountMapper,
  admitPreparedBitwardenAccount,
  type BitwardenAccountMapper,
  type BitwardenAccountBinding,
  type PreparedBitwardenAccount,
} from "./account.js";
export {
  BITWARDEN_DECRYPT_CHECKS,
  type BitwardenDecryptCheck,
  type BitwardenErrorCode,
  type BitwardenMismatchCheck,
  type BitwardenResult,
} from "./errors.js";
export {
  createLocalFieldSnapshot,
  type LocalFieldSnapshot,
  type LocalFieldReference,
  type LocalFieldMetadata,
  type LocalFieldGrant,
  type LocalFieldValue,
} from "./fields.js";
export {
  generateLocalTotp,
  isTotpSeed,
  type LocalOtpValue,
  type LocalTotpOptions,
} from "./totp.js";
export {
  admitBitwardenUriMatchContext,
  createBitwardenUriMatcher,
  domainKey,
  matchBitwardenLoginUris,
  maxTargetUrlLength,
  type BitwardenUriMatchContext,
  type RegexUriAnswer,
  type UriMatchEvaluation,
  type UriMatchOptions,
} from "./uri.js";
export type { BitwardenServerConfig, EncryptedSyncEnvelope, PreloginResponse } from "./models.js";
export { derivePasswordAuthentication, derivesAuthenticationWithArgon2id } from "./auth-crypto.js";
export {
  parsePasswordTokenOutcome,
  type AuthenticationTokens,
  type EmailLoginCodeOutcome,
  type PasswordTokenOutcome,
  type RefreshTokenOutcome,
} from "./auth-models.js";
export {
  createLocalCryptoSession,
  type LocalCryptoSdk,
  type LocalCryptoSession,
} from "./local-crypto.js";
export {
  createBitwardenTransport,
  type BitwardenTransport,
  type BitwardenTransportOptions,
} from "./transport.js";
export * from "./catalog.js";
export { bitwardenEndpoints } from "./environment.js";
export {
  decodeBitwardenCredentialId,
  decodeLocalPasskeyPrivateKey,
  mapLocalPasskeyCredentials,
  type LocalPasskeyCredential,
} from "./passkeys.js";
