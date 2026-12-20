// Limit the managed bundle to the public Pateat functions needed to
// interpret the catalog. The provider entrypoint also loads transport.
export { vaultDisplayLabel, vaultFieldName } from "pateat/packages/bitwarden/src/catalog";
export { mapLocalPasskeyCredentials } from "pateat/packages/bitwarden/src/passkeys";
export {
  admitBitwardenUriMatchContext,
  createBitwardenUriMatcher,
  maxTargetUrlLength,
} from "pateat/packages/bitwarden/src/uri";
