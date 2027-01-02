// Public interface for encrypted answers of the provider. Keep both directions on
// the same closed JOSE codec with distinct, non-interchangeable profiles.
export { sealResponse, unsealResponse } from "./protection.mjs";
